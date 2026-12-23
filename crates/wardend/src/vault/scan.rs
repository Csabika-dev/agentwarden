//! The search for keys lying in plain text: only when the person asks, in one project folder.
//!
//! Read-only, through `crate::fsafe`: a folder on this PC's own disk, links and junctions are
//! never followed, cloud placeholders are never opened (that would download them). It stops
//! at fixed limits and then says that it stopped, and what it left out.
//!
//! An AI tool may change the project meanwhile. A folder that was swapped for a link after it
//! was found is noticed: each folder's real place is checked before and after it is listed,
//! and again before anything found in one of its files is reported.
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::secretscan as core;

use super::{inside, keys_in, part, shown, Part, DIR};
use crate::fsafe::{self, Kind};
use crate::state::AppRef;

#[derive(Debug, Clone, Copy)]
pub struct Caps {
    pub files: usize,
    pub file_bytes: u64,
    pub total_bytes: u64,
    pub time: Duration,
    /// Entries looked at in one folder.
    pub entries: usize,
    pub depth: usize,
    /// Places listed; the rest are counted.
    pub findings: usize,
}

pub const CAPS: Caps = Caps { files: 20_000, file_bytes: 2 << 20, total_bytes: 1 << 30, time: Duration::from_secs(60), entries: 20_000, depth: 40, findings: 500 };

impl Caps {
    pub fn json(&self) -> Value {
        json!({ "files": self.files, "file_mb": self.file_bytes >> 20, "seconds": self.time.as_secs() })
    }
}

/// Folders of other people's code and build output: not looked at, and named in the result.
const SKIP: [&str; 14] = ["node_modules", "target", "dist", "build", ".venv", "venv", "__pycache__", "vendor", ".next", ".nuxt", ".gradle", ".cache", "Pods", ".svn"];

/// One key in one file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Place {
    /// The key's fingerprint.
    pub key: String,
    pub kind: String,
    /// Below the folder, with `/`.
    pub file: String,
    pub line: usize,
    /// How often this key is in this file.
    pub count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Skipped {
    pub links: usize,
    /// Kept by a cloud service, not on this disk.
    pub cloud: usize,
    pub too_big: usize,
    pub binary: usize,
    /// Files and folders that could not be opened.
    pub unreadable: usize,
    /// AgentWarden's own decoys and data.
    pub own: usize,
    /// Folder names left out, and how often.
    pub folders: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub folder: String,
    pub started: String,
    pub ms: u64,
    pub files: usize,
    /// Why it stopped early: "files", "bytes", "time", "entries", "depth". Empty: it finished.
    pub stopped: String,
    pub findings: Vec<Place>,
    /// Places found beyond the listed ones.
    pub more: usize,
    pub skipped: Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Running {
    folder: String,
    since: String,
}

#[derive(Debug, Default)]
pub struct State {
    pub last: Option<Report>,
    pub running: Option<Running>,
}

/// The folder to search, or why not, in a sentence for the person.
pub fn pick(app: &AppRef, folder: &str) -> Result<PathBuf, String> {
    let folder = folder.trim().trim_matches('"');
    let p = fsafe::plain_dir(folder).ok_or("AgentWarden can only look in a folder that is on this PC's own disk and is not reached through a link. Check the path, or choose the folder the link leads to.")?;
    let real = crate::guard::real_path(&p);
    let home = crate::guard::context(app, false, vec![]).home;
    if inside(&home, &real) || real.parent().is_none() {
        return Err("Choose the folder of one project, not your whole home folder or disk.".into());
    }
    if inside(&real, &crate::guard::real_path(&app.data)) {
        return Err("That folder is AgentWarden's own.".into());
    }
    Ok(p)
}

/// Starts a search in the background. Err: (another one is running, why).
pub fn start(app: &AppRef, folder: &str) -> Result<(), (bool, String)> {
    let dir = pick(app, folder).map_err(|e| (false, e))?;
    let p = part(app);
    {
        let mut s = p.scan.lock().unwrap();
        if let Some(r) = &s.running {
            return Err((true, format!("AgentWarden is still looking in {}. Wait until that is done.", r.folder)));
        }
        s.running = Some(Running { folder: shown(&dir.display().to_string()), since: warden_core::now_rfc3339() });
    }
    let (app, p2) = (app.clone(), p.clone());
    let work = move || {
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&app, &p2, &dir, CAPS)));
        match done {
            Ok(r) => finished(&app, &p2, r),
            Err(_) => drop(app.record(Draft::new("vault", "vault.scan_failed", "daemon").severity(Severity::Low))),
        }
        p2.scan.lock().unwrap_or_else(|e| e.into_inner()).running = None;
    };
    if std::thread::Builder::new().name("key-search".into()).spawn(work).is_err() {
        p.scan.lock().unwrap().running = None;
        return Err((false, "The search could not start.".into()));
    }
    Ok(())
}

fn finished(app: &AppRef, p: &Part, r: Report) {
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    let mut keys: std::collections::HashSet<&str> = Default::default();
    for f in &r.findings {
        if keys.insert(&f.key) {
            *kinds.entry(&f.kind).or_default() += 1;
        }
    }
    let severity = if keys.is_empty() { Severity::Info } else { Severity::Low };
    app.record(Draft::new("vault", "vault.scan", "user").resource(r.folder.clone()).severity(severity).details(json!({
        "files": r.files, "keys": keys.len(), "places": r.findings.len() + r.more, "stopped": r.stopped, "kinds": kinds,
    })));
    if let Err(e) = crate::follow::save(&p.data.join(DIR).join("scan.json"), &Some(&r)) {
        super::not_saved(app, "scan.json", &e);
    }
    p.scan.lock().unwrap().last = Some(r);
}

/// Text as people save it: UTF-8, or UTF-16 with its mark (Windows PowerShell writes that).
/// None: not text.
fn text_of(b: &[u8]) -> Option<String> {
    let wide = |le: bool| {
        let u: Vec<u16> = b[2..].chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        String::from_utf16_lossy(&u)
    };
    match b {
        [0xff, 0xfe, ..] => Some(wide(true)),
        [0xfe, 0xff, ..] => Some(wide(false)),
        _ if b[..b.len().min(4096)].contains(&0) => None,
        _ => Some(String::from_utf8_lossy(b).into_owned()),
    }
}

/// In tests: called with each folder before it is looked at and each file before it is read
/// (for the daemon with this data folder), to change the project meanwhile.
#[cfg(test)]
pub type Meanwhile = (PathBuf, Box<dyn FnMut(&Path) + Send>);
#[cfg(test)]
pub static MEANWHILE: std::sync::Mutex<Vec<Meanwhile>> = std::sync::Mutex::new(Vec::new());

/// One search, while it runs.
struct Search<'a> {
    part: &'a Part,
    root: &'a Path,
    /// `root` by its name on disk when the search began.
    real: PathBuf,
    caps: Caps,
    bytes: u64,
    r: Report,
}

pub fn run(app: &AppRef, part: &Part, root: &Path, caps: Caps) -> Report {
    let t = Instant::now();
    let r = Report { folder: shown(&root.display().to_string()), started: warden_core::now_rfc3339(), ..Default::default() };
    // The folder may be written with a short name (`RUNNER~1`): what is AgentWarden's own is
    // compared by the names on disk.
    let real = crate::guard::real_path(root);
    let own = crate::guard::real_path(&app.data);
    let mut s = Search { part, root, real: real.clone(), caps, bytes: 0, r };
    // Looked at once more: it was chosen a moment ago.
    if root.to_str().and_then(fsafe::plain_dir).is_none() {
        s.r.skipped.links += 1;
        return s.r;
    }
    let mut folders = vec![(root.to_path_buf(), 0usize)];
    'all: while let Some((at, depth)) = folders.pop() {
        s.meanwhile(&at);
        if !s.in_place(&at) {
            s.r.skipped.links += 1;
            continue;
        }
        let (mut list, failed) = match fsafe::list(&at, caps.entries) {
            Ok((l, failed)) => (l, failed.len()),
            // Deleted since it was found: there is nothing to leave out.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                s.r.skipped.unreadable += 1;
                continue;
            }
        };
        if !s.in_place(&at) {
            s.r.skipped.links += 1;
            continue;
        }
        s.r.skipped.unreadable += failed;
        if list.len() + failed >= caps.entries {
            s.r.stopped = "entries".into();
        }
        // Listings come in no fixed order; the result must not depend on it.
        list.sort_by(|a, b| a.0.cmp(&b.0));
        let mut below = vec![];
        for (path, kind) in list {
            if t.elapsed() >= caps.time {
                s.r.stopped = "time".into();
                break 'all;
            }
            let by_name = path.strip_prefix(root).map_or_else(|_| path.clone(), |below| real.join(below));
            if inside(&by_name, &own) || crate::decoy::is_decoy_path(&path) || crate::decoy::is_decoy_path(&by_name) {
                s.r.skipped.own += 1;
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let look_at = match kind {
                Kind::Link => {
                    s.r.skipped.links += 1;
                    None
                }
                Kind::Elsewhere => {
                    s.r.skipped.cloud += 1;
                    None
                }
                Kind::Other => None,
                Kind::File { size, .. } => Some((path, size)),
                Kind::Folder if name == ".git" => {
                    // Its settings can hold an address with a token in it; the rest is history.
                    *s.r.skipped.folders.entry(name).or_default() += 1;
                    let config = path.join("config");
                    match fsafe::entry(&config) {
                        Some(Kind::File { size, .. }) => Some((config, size)),
                        _ => None,
                    }
                }
                Kind::Folder if SKIP.iter().any(|x| x.eq_ignore_ascii_case(&name)) => {
                    *s.r.skipped.folders.entry(name.to_lowercase()).or_default() += 1;
                    None
                }
                Kind::Folder if depth + 1 >= caps.depth => {
                    s.r.stopped = "depth".into();
                    None
                }
                Kind::Folder => {
                    below.push((path, depth + 1));
                    None
                }
            };
            if let Some((path, size)) = look_at {
                if !s.file(&path, size) {
                    break 'all;
                }
            }
        }
        folders.extend(below.into_iter().rev());
    }
    s.r.ms = t.elapsed().as_millis() as u64;
    s.r
}

impl Search<'_> {
    #[cfg(not(test))]
    fn meanwhile(&self, _: &Path) {}
    #[cfg(test)]
    fn meanwhile(&self, at: &Path) {
        for (data, f) in MEANWHILE.lock().unwrap().iter_mut() {
            if *data == self.part.data {
                f(at);
            }
        }
    }

    /// Whether a folder of the project is still where it was found, and no part of the way
    /// to it has become a link.
    fn in_place(&self, folder: &Path) -> bool {
        let root = crate::guard::real_path(self.root);
        folder.starts_with(self.root)
            && inside(&root, &self.real)
            && inside(&self.real, &root)
            && folder.ancestors().take_while(|a| *a != self.root).all(|a| fsafe::entry(a) != Some(Kind::Link))
    }

    /// Looks through one file. False: a limit is reached and the search ends.
    fn file(&mut self, path: &Path, size: u64) -> bool {
        self.meanwhile(path);
        let (r, caps) = (&mut self.r, &self.caps);
        if size > caps.file_bytes {
            r.skipped.too_big += 1;
            return true;
        }
        if r.files >= caps.files || self.bytes + size > caps.total_bytes {
            r.stopped = if r.files >= caps.files { "files" } else { "bytes" }.into();
            return false;
        }
        let Some(b) = fsafe::read_file(path, caps.file_bytes) else {
            r.skipped.unreadable += 1;
            return true;
        };
        self.bytes += b.len() as u64;
        r.files += 1;
        // Leave the disk and the processor to the person's own work.
        if r.files % 64 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let Some(text) = text_of(&b) else {
            r.skipped.binary += 1;
            return true;
        };
        // Every different key of the file, however often one is repeated.
        let mut here: Vec<Place> = vec![];
        let mut known: HashMap<String, usize> = HashMap::new();
        let below = shown(&path.strip_prefix(self.root).unwrap_or(path).to_string_lossy().replace('\\', "/"));
        let (mut line, mut counted) = (1, 0);
        for f in keys_in(&text) {
            let key = self.part.fingerprint(&f, &text);
            if let Some(i) = known.get(&key) {
                here[*i].count += 1;
                continue;
            }
            line += text.as_bytes()[counted..f.start].iter().filter(|b| **b == b'\n').count();
            counted = f.start;
            known.insert(key.clone(), here.len());
            here.push(Place { key, kind: f.kind.id.into(), file: below.clone(), line, count: 1 });
        }
        if !here.is_empty() && !path.parent().is_some_and(|dir| self.in_place(dir)) {
            self.r.skipped.links += 1;
            return true;
        }
        // What is certain comes first, also where the list is full: then it takes the place of
        // the last one that is only likely.
        let sure = |x: &Place| core::kind(&x.kind).is_some_and(|k| k.sure);
        here.sort_by_key(|x| !sure(x));
        let r = &mut self.r;
        for x in here {
            if r.findings.len() >= self.caps.findings {
                r.more += 1;
                let Some(i) = r.findings.iter().rposition(|y| !sure(y)).filter(|_| sure(&x)) else { continue };
                r.findings.remove(i);
            }
            r.findings.push(x);
        }
        true
    }
}
