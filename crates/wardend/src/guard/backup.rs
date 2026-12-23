//! Copies of files before an AI tool changes or deletes them, and putting them back.
//!
//! One copy per file and session: the file as it was before the session first touched it,
//! in `<data>/guard/sessions/<key>/backup/<n>.bin`. Only what an action announces is
//! copied (the file of an edit, the targets of an `rm`); a script that changes files
//! without naming them is not seen.
//!
//! Never copied: links, files that count as secrets (also when a link in the path leads
//! to them), files over 20 MB, anything once a session's copies reach 500 MB, and folders
//! a command rebuilds (`node_modules`, build output). Of a deleted folder the first 300
//! files are copied, the nearest first; the list of changes then names the folder as
//! not fully copied. Copies are kept for the 20 newest sessions, and take at most 2 GB
//! together: the oldest session's go first, never those of a session that is still running.
//!
//! Putting a file back first keeps the present version (`<n>.now.bin`), so it can be
//! undone, and refuses when the file changed again after the tool's own change unless
//! the person insists.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::guard::{self as core, Action, Announced, Context, GuardConfig, Way};
use warden_core::runlater as later;

use super::deletes::Found;
use super::store::{Guard, Session};
use warden_core::deletes::Why;
use crate::state::AppRef;

/// A link of any kind (on Windows also a junction): never followed, never copied.
fn is_link(md: &std::fs::Metadata) -> bool {
    md.file_type().is_symlink()
}

pub const MAX_FILE: u64 = 20 * 1024 * 1024;
pub const MAX_SESSION: u64 = 500 * 1024 * 1024;
pub const MAX_SESSIONS_WITH_COPIES: usize = 20;
/// What the copies of all sessions may take together.
const MAX_TOTAL: u64 = 2 * 1024 * 1024 * 1024;
/// Files copied from one folder that is about to be deleted.
const MAX_FOLDER_FILES: usize = 300;
/// Files looked at for one action.
const MAX_PER_ACTION: usize = 50;

/// One file a session changed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileRec {
    pub n: u32,
    pub ts: String,
    /// The file, as shown and as used.
    pub path: PathBuf,
    /// The name the tool used, when that is what makes the file one that runs later and
    /// `path`, where a link leads, does not say so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named: Option<PathBuf>,
    /// The same in the form `assess` compares paths in.
    pub norm: String,
    /// Whether it was there before the session touched it.
    pub existed: bool,
    /// Size and time of change before the session touched it.
    pub size: u64,
    pub mtime: u64,
    /// A copy was taken.
    pub copy: bool,
    /// Why there is no copy.
    pub why_not: Option<String>,
    /// What the file looked like after the tool's last change, or after it was put back.
    pub after: Option<Now>,
    /// It was put back; the kind of change that was undone.
    pub restored: Option<String>,
    /// When put back: whether a file was there (its content is kept for undoing).
    pub kept_present: Option<bool>,
    /// The size of that kept version.
    pub kept_size: u64,
}

impl FileRec {
    /// Whether AgentWarden holds a version of the file.
    pub fn on_disk(&self) -> bool {
        self.copy || self.kept_present == Some(true)
    }

    /// A new file that the tool was seen to have made. One it only announced can be someone else's:
    /// the person may have said no to the tool, and then made a file of that name themselves.
    pub fn made(&self) -> bool {
        !self.existed && matches!(self.after, Some(Now::File { .. }))
    }

    /// What its versions take on the disk.
    pub fn kept_bytes(&self) -> u64 {
        (if self.copy { self.size } else { 0 }) + (if self.kept_present == Some(true) { self.kept_size } else { 0 })
    }
}

/// A smaller total for the test daemon with this data folder.
#[cfg(test)]
pub static TEST_TOTAL: std::sync::Mutex<Vec<(PathBuf, u64)>> = std::sync::Mutex::new(Vec::new());

/// What the copies of all sessions of one daemon may take together.
pub fn max_total(_data: &Path) -> u64 {
    #[cfg(test)]
    if let Some((_, n)) = TEST_TOTAL.lock().unwrap().iter().rev().find(|(d, _)| d == _data) {
        return *n;
    }
    MAX_TOTAL
}

/// What is at a path right now.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Now {
    Missing,
    File { size: u64, mtime: u64 },
    /// A link or a folder.
    Other,
}

fn now_at(p: &Path) -> Now {
    match std::fs::symlink_metadata(p).or_else(|e| by_listed_name(p).ok_or(e).and_then(std::fs::symlink_metadata)) {
        Err(_) => Now::Missing,
        Ok(md) if md.is_file() && !is_link(&md) => Now::File { size: md.len(), mtime: mtime(&md) },
        Ok(_) => Now::Other,
    }
}

/// The name a file has on the session's list, which is kept as text. A name that is none (a file
/// from an old Linux system, for example) is shown with `\u{FFFD}` for what cannot be written; no
/// copy is kept of such a file, because it could not be put back under its own name.
fn listed(p: &Path) -> PathBuf {
    let p = pretty(p);
    if p.to_str().is_some() { p } else { PathBuf::from(p.to_string_lossy().into_owned()) }
}

/// The file with a name of that kind: the one in its folder that is shown the same way.
fn by_listed_name(p: &Path) -> Option<PathBuf> {
    if !p.to_string_lossy().contains('\u{FFFD}') {
        return None;
    }
    let (dir, name) = (p.parent()?, p.file_name()?);
    let dir = if dir.is_dir() { dir.to_path_buf() } else { by_listed_name(dir)? };
    let mut names = std::fs::read_dir(&dir).ok()?.flatten().map(|e| e.file_name());
    names.find(|n| n.to_string_lossy() == name.to_string_lossy()).map(|n| dir.join(n))
}

fn mtime(md: &std::fs::Metadata) -> u64 {
    md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as u64)
}

/// What `canonicalize` answers, in the form paths are written in.
fn clean(c: PathBuf) -> PathBuf {
    let s = c.to_string_lossy();
    match s.strip_prefix(r"\\?\UNC\") {
        Some(rest) => PathBuf::from(format!(r"\\{rest}")),
        None => PathBuf::from(s.trim_start_matches(r"\\?\").to_string()),
    }
}

/// Whether a path lies on a local fixed disk, judged from its text and the drive's type
/// alone. A path a tool reported can name a network share, and opening that would make
/// Windows sign in to someone else's server with the person's account: such a path is
/// only ever text here.
#[cfg(windows)]
pub fn on_local_disk(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') && crate::fsafe::local_path(&s[..3]).is_some()
}

/// Linux and macOS: an absolute path outside the kernel's own file systems (`fsafe`). A `.`
/// or `..` in it (a search in `.` is `<cwd>/.`) is judged by where it leads as text; as on
/// Windows, where only the drive is looked at, it does not make the path "not local", which
/// would leave it unresolved (`/var/...` where everything else says `/private/var/...`).
#[cfg(not(windows))]
pub fn on_local_disk(p: &Path) -> bool {
    use std::path::Component;
    let mut parts: Vec<&std::ffi::OsStr> = vec![];
    for c in p.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(n) => parts.push(n),
            Component::Prefix(_) => return false,
        }
    }
    if !p.has_root() {
        return false;
    }
    let text: PathBuf = std::iter::once(std::ffi::OsStr::new("/")).chain(parts).collect();
    text.to_str().and_then(crate::fsafe::local_path).is_some()
}

/// The file a path really leads to: links and the short names Windows keeps for old
/// programs (`SSH~1`) resolved, as far as the path exists. `assess` compares paths as
/// text, so another name for a protected file has to be turned into its own first.
pub fn real_path(p: &Path) -> PathBuf {
    if !on_local_disk(p) {
        return p.to_path_buf();
    }
    let mut rest = vec![];
    let mut at = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(at) {
            return rest.iter().rev().fold(clean(c), |path, name| path.join(name));
        }
        match (at.parent(), at.file_name()) {
            (Some(dir), Some(name)) if !dir.as_os_str().is_empty() => {
                rest.push(name);
                at = dir;
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// The path with the names as they are on disk (`assess` compares in lowercase): its folders
/// resolved, the last part by its own name. A link named last is never followed.
pub(super) fn pretty(p: &Path) -> PathBuf {
    if !on_local_disk(p) {
        return p.to_path_buf();
    }
    if matches!(now_at(p), Now::File { .. }) {
        if let Ok(c) = std::fs::canonicalize(p) {
            return clean(c);
        }
    }
    match (p.parent().filter(|d| !d.as_os_str().is_empty()), p.file_name()) {
        (Some(dir), Some(name)) => match std::fs::canonicalize(dir) {
            Ok(d) => crate::fsafe::as_on_disk(&clean(d).join(name)),
            Err(_) => pretty(dir).join(name),
        },
        _ => p.to_path_buf(),
    }
}

fn why_text(why: &str) -> &'static str {
    match why {
        "link" => "it is a link to another place",
        "secret" => "it holds secrets, which are never copied",
        "too_big" => "it is larger than 20 MB",
        "session_full" => "this session's copies already take 500 MB",
        "cloud" => "it is kept in the cloud, not on this PC",
        "not_local" => "it is not on this PC's own disk",
        "disk_full" => "there was not enough free disk space for a copy",
        "no_folder" => "the folder AgentWarden keeps copies in could not be written",
        "name" => "its name has characters AgentWarden cannot write down",
        _ => "the copy could not be made",
    }
}

/// The word for why a file a delete hits is not saved (as in `guard.backup`'s `skipped`).
fn why_word(why: Why) -> &'static str {
    match why {
        Why::TooBig => "too_big",
        Why::Secret => "secret",
        Why::Link => "link",
        Why::Cloud => "cloud",
        Why::NotLocal => "not_local",
        Why::SessionFull => "session_full",
        Why::DiskFull => "disk_full",
        Why::NoFolder => "no_folder",
        Why::TooMany => "too_many",
        Why::Error => "error",
    }
}

/// Whether a copy can be put into this folder: tried, not guessed. A folder that was made
/// read-only, a full disk or a program that guards it all look fine from the outside.
pub(super) fn can_write(dir: &Path) -> bool {
    let probe = dir.join("probe.tmp");
    let ok = std::fs::create_dir_all(dir).and_then(|()| std::fs::write(&probe, b"AgentWarden")).is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Copies made for one delete that are recorded one by one; more are recorded as one.
const SAID_ONE_BY_ONE: usize = 20;

/// The plain files in a folder, the nearest first, without following links and without
/// the folders a command rebuilds (`skip`). False if there were more than are copied.
fn walk(dir: &Path, skip: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) -> bool {
    let mut folders = std::collections::VecDeque::from([dir.to_path_buf()]);
    while let Some(folder) = folders.pop_front() {
        for e in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let Ok(md) = std::fs::symlink_metadata(e.path()) else { continue };
            if is_link(&md) {
                continue;
            }
            if md.is_dir() {
                if !skip(&e.path()) {
                    folders.push_back(e.path());
                }
            } else if out.len() >= MAX_FOLDER_FILES {
                return false;
            } else {
                out.push(e.path());
            }
        }
    }
    true
}

/// A session's copies were removed to make room: said once, with how many files.
pub fn record_removed(app: &AppRef, key: &str, copies: usize) {
    app.record(Draft::new("guard", "guard.backup", "daemon").result("error").severity(Severity::Low).details(json!({ "session": key, "files": copies, "skipped": "room" })));
}

/// The files that run later among what is copied as a whole (a folder, or `*.json`), as they
/// will be named at `to`.
fn coming(c: &Announced, to: &Path, skip: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let Some(from) = c.from.as_deref().filter(|f| on_local_disk(f)) else { return vec![] };
    let name = from.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mut out = vec![];
    if name.contains(['*', '?']) {
        let folder = to.parent().unwrap_or(to);
        let files = from.parent().and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten().take(5000);
        out.extend(files.map(|e| e.file_name()).filter(|n| later::fits_name(&name, &n.to_string_lossy())).map(|n| folder.join(n)));
    } else if std::fs::symlink_metadata(from).is_ok_and(|m| m.is_dir() && !is_link(&m)) {
        let mut files = vec![];
        walk(from, skip, &mut files);
        out.extend(files.iter().filter_map(|f| f.strip_prefix(from).ok()).map(|f| to.join(f)));
    }
    out.retain(|p| later::by_path(&p.to_string_lossy()).is_some());
    out.sort_by_key(|p| later::by_path(&p.to_string_lossy()).map(|h| later::rank(h.entry.id)));
    out.truncate(MAX_PER_ACTION);
    out
}

/// Copies the files an action is about to change or delete. Blocking file work. `planned`:
/// what a delete hits, worked out first (`deletes::look`); its list replaces the action's own.
/// Answers how many of a delete's files were to be saved and could not be: the person has not
/// been told that these are gone for good.
pub fn before_change(app: &AppRef, g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context, planned: Option<&Found>) -> u64 {
    if !cfg.backups {
        return 0;
    }
    let cwd = action.cwd.as_deref();
    // Build output and package folders are remade by a command: no copy.
    let rebuilt = |p: &Path| core::is_junk_path(p, cwd, cfg, ctx);
    let mut files: Vec<PathBuf> = vec![];
    let mut partly: Vec<PathBuf> = vec![];
    let mut announced = core::announced_changes(action, cfg, ctx);
    // Should there be too many: the ones that run later are not the ones left out.
    announced.sort_by_key(|c| !c.delete && later::by_path(&c.path.to_string_lossy()).is_none());
    for c in announced.into_iter().take(MAX_PER_ACTION) {
        // The name as the action wrote it: on Linux `New.txt` and `new.txt` are two files.
        // A delete that was worked out on disk first, and taken there in full, is saved from
        // that plan instead; one the plan took less of (a misread `-r`) is walked here as before.
        // Compared by the name on disk: the command may have used a short name or a link. The
        // name it did use goes along, for what runs later under that name.
        let path = pretty(&c.named);
        let covered = c.delete && planned.is_some_and(|f| f.covered.contains(&norm_of(&c.path)) || f.covered.contains(&norm_of(&path)));
        if rebuilt(&path) || !on_local_disk(&path) || covered {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(md) if md.is_dir() && !is_link(&md) => {
                if c.delete {
                    if !walk(&path, &rebuilt, &mut files) {
                        partly.push(path);
                    }
                    continue;
                }
                // A copy to a folder: the files get their own names in it.
                for name in c.into.iter().filter(|n| !n.contains(['*', '?'])) {
                    let to = c.named.join(name);
                    if !std::fs::symlink_metadata(&to).is_ok_and(|m| m.is_dir()) {
                        files.push(to.clone());
                    }
                    files.extend(coming(&c, &to, &rebuilt));
                }
                if c.into.is_empty() || c.way == Way::Whole {
                    files.extend(coming(&c, &c.named, &rebuilt));
                }
            }
            _ if c.delete => files.push(path),
            _ => {
                files.extend(coming(&c, &c.named, &rebuilt));
                // `*.json` is no file of its own.
                if !path.file_name().is_some_and(|n| n.to_string_lossy().contains(['*', '?'])) {
                    files.push(c.named);
                }
            }
        }
    }
    if files.is_empty() && partly.is_empty() && planned.is_none_or(|f| f.save.is_empty() && f.lost.is_empty()) {
        return 0;
    }
    for p in files {
        copy_one(app, g, key, action, cfg, ctx, &p, true);
    }
    let unsaved = planned.map_or(0, |f| save_planned(app, g, key, action, cfg, ctx, f));
    // A folder with more files than are copied is on the list itself, as not restorable,
    // so the list never looks complete when it is not.
    for dir in partly {
        let rec = FileRec { ts: warden_core::now_rfc3339(), path: listed(&dir), norm: key_of(&dir), existed: true, why_not: Some(format!("only the first {MAX_FOLDER_FILES} files in it were copied")), ..Default::default() };
        if g.session(key, |s| add(s, rec.clone())).flatten().is_some() {
            app.record(Draft::new("guard", "guard.backup", "daemon").resource(rec.path.to_string_lossy()).result("error").severity(Severity::Low)
                .details(json!({ "session": key, "tool_id": action.app, "path": rec.path, "skipped": "too_many" })));
        }
    }
    make_room(app, g, key);
    // The record of a copy is all that leads back to it: saved now, not a moment later.
    g.flush();
    unsaved
}

/// Copies are kept for the newest sessions only, and up to a total: the oldest session's go
/// first. Never those of `key`, the session that is changing files or being put back, and of
/// any other that is still running: the person was told that they can undo what it does.
fn make_room(app: &AppRef, g: &Guard, key: &str) {
    let with_copies = g.sessions_with_copies();
    let mut holding = with_copies.len();
    let limit = max_total(app.data.as_path());
    for (old, _) in with_copies.iter().filter(|(old, running)| old != key && !running) {
        if holding <= MAX_SESSIONS_WITH_COPIES && g.copied() <= limit {
            break;
        }
        holding -= 1;
        let _ = std::fs::remove_dir_all(g.session_dir(old).join("backup"));
        let removed = g.session(old, |s| {
            let copies = s.files.iter_mut().filter(|f| f.on_disk());
            copies.map(|f| {
                // The version from before an Undo went with it.
                if f.kept_present == Some(true) {
                    (f.kept_present, f.kept_size) = (None, 0);
                }
                if std::mem::take(&mut f.copy) {
                    f.why_not = Some("its copy was removed to make room for newer sessions".into());
                }
            })
            .count()
        });
        record_removed(app, old, removed.unwrap_or(0));
    }
}

/// Puts a file on the session's list of changes, unless it is there. Answers its number.
fn add(s: &mut Session, mut rec: FileRec) -> Option<u32> {
    if s.files.iter().any(|f| f.norm == rec.norm && f.restored.is_none()) {
        return None;
    }
    s.next_n = s.next_n.max(1) + 1;
    rec.n = s.next_n - 1;
    let n = rec.n;
    s.files.push(rec);
    Some(n)
}

/// The one name a file has on the session's list, however the tool wrote it: [`norm_of`] its
/// name on disk. The same file by its short name or through a link is the same file there.
fn key_of(p: &Path) -> String {
    norm_of(&pretty(p))
}

/// A path as text for comparing: only paths named as they are on disk (see [`pretty`],
/// [`real_path`]) may be compared with each other.
pub(crate) fn norm_of(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// What a delete hits: copied (said one by one for the first few, then once for all), and
/// what cannot be copied put on the list of changes as such, so the list never looks
/// complete when it is not. Answers how many that were to be copied could not be.
fn save_planned(app: &AppRef, g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context, f: &Found) -> u64 {
    let (mut copied, mut bytes, mut unsaved) = (0u64, 0u64, 0u64);
    for (i, p) in f.save.iter().enumerate() {
        match copy_one(app, g, key, action, cfg, ctx, p, i < SAID_ONE_BY_ONE) {
            Some((true, size)) if i >= SAID_ONE_BY_ONE => {
                copied += 1;
                bytes += size;
            }
            Some((false, _)) => unsaved += 1,
            _ => {}
        }
    }
    if copied > 0 {
        let at = f.folder.as_deref().map(listed);
        app.record(Draft::new("guard", "guard.backup", "daemon").resource(at.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()).result("ok").severity(Severity::Info)
            .details(json!({ "session": key, "tool_id": action.app, "path": at, "files": copied, "size": bytes, "more": true })));
    }
    for (p, why) in &f.lost {
        let md = std::fs::symlink_metadata(p).ok();
        let rec = FileRec {
            ts: warden_core::now_rfc3339(),
            path: listed(p),
            norm: key_of(p),
            existed: true,
            size: md.as_ref().map_or(0, |m| m.len()),
            mtime: md.as_ref().map_or(0, mtime),
            why_not: Some(match why {
                Why::TooMany => format!("AgentWarden saves at most {} files for one command", warden_core::deletes::thousands(f.scope.limit_saved)),
                w => why_text(why_word(*w)).to_string(),
            }),
            ..Default::default()
        };
        g.session(key, |s| add(s, rec));
    }
    // More than is listed one by one, or not all counted: the folder says so itself.
    let unlisted = f.scope.lost.iter().map(|l| l.files).sum::<u64>().saturating_sub(f.lost.len() as u64);
    if let (Some(dir), true) = (&f.folder, unlisted > 0 || f.scope.stopped.is_some()) {
        let why = if f.scope.stopped.is_some() { "AgentWarden stopped counting the files in it, so not all of them were saved".to_string() } else { format!("{} more files in it were not saved", warden_core::deletes::thousands(unlisted)) };
        let rec = FileRec { ts: warden_core::now_rfc3339(), path: listed(dir), norm: key_of(dir), existed: true, why_not: Some(why), ..Default::default() };
        g.session(key, |s| add(s, rec));
    }
    unsaved
}

/// One run's hold on a file while it copies it. The run of an action that was stopped for its
/// slow copies goes on, and the AI may try the same again meanwhile. That second run must not
/// copy the file as well (it would be on the list twice, the second time perhaps as the tool
/// is changing it), nor let the tool go on before the first copy is whole: it waits here.
struct Copying<'a> {
    g: &'a Guard,
    file: (String, String),
}

impl<'a> Copying<'a> {
    fn wait_for(g: &'a Guard, key: &str, norm: &str) -> Self {
        let file = (key.to_string(), norm.to_string());
        while !g.copying.lock().unwrap_or_else(|e| e.into_inner()).insert(file.clone()) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Self { g, file }
    }
}

impl Drop for Copying<'_> {
    fn drop(&mut self) {
        self.g.copying.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.file);
    }
}

/// Copies one file, unless the session has it already. `say`: record the copy on its own.
/// Answers whether there is a copy now, and the file's size; None when nothing was to be done.
#[allow(clippy::too_many_arguments)]
fn copy_one(app: &AppRef, g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context, p: &Path, say: bool) -> Option<(bool, u64)> {
    let path = listed(p);
    let norm = norm_of(&path); // as `key_of`
    let _mine = Copying::wait_for(g, key, &norm);
    let present = std::fs::symlink_metadata(p).is_ok();
    let (there, used) = g.session(key, |s| {
        // Listed as new, never seen to be made by the tool, and there is a file now: it may be the
        // person's own, so it is saved like any other.
        s.files.retain(|f| !present || f.norm != norm || f.restored.is_some() || f.existed || f.made());
        let there = s.files.iter().find(|f| f.norm == norm && f.restored.is_none()).map(|f| (f.existed && !f.copy, f.size));
        (there, s.files.iter().filter(|f| f.copy).map(|f| f.size).sum::<u64>())
    })?;
    if let Some((lost, size)) = there {
        // On the list without a copy: it could not be saved then, and is not saved now.
        return lost.then_some((false, size));
    }
    // One that was put back and is changed again gets a line of its own, with its own copy.
    let mut rec = FileRec { ts: warden_core::now_rfc3339(), path, norm, ..Default::default() };
    rec.named = (runs_later_name(&rec.path).is_none() && runs_later_name(p).is_some()).then(|| PathBuf::from(p.to_string_lossy().into_owned()));
    let mut skipped = None;
    match std::fs::symlink_metadata(p) {
        Err(_) => {} // about to be created
        Ok(md) if is_link(&md) => {
            rec.existed = true;
            skipped = Some("link");
        }
        Ok(md) if !md.is_file() => return None,
        Ok(md) => {
            rec.existed = true;
            rec.size = md.len();
            rec.mtime = mtime(&md);
            // Also a secret that a link somewhere in the path leads to.
            if core::is_secret_path(p, action.cwd.as_deref(), cfg, ctx) || core::is_secret_path(&real_path(p), action.cwd.as_deref(), cfg, ctx) {
                skipped = Some("secret");
            } else if p.to_str().is_none() {
                skipped = Some("name");
            } else if md.len() > MAX_FILE {
                skipped = Some("too_big");
            } else if used + md.len() > MAX_SESSION {
                skipped = Some("session_full");
            }
        }
    }
    let n = g.session(key, |s| {
        s.next_n = s.next_n.max(1) + 1;
        s.next_n - 1
    })?;
    rec.n = n;
    if rec.existed && skipped.is_none() {
        let dir = g.copies_dir(key);
        let to = dir.join(format!("{n}.bin"));
        match std::fs::create_dir_all(&dir).and_then(|()| std::fs::copy(p, &to)) {
            Ok(_) => {
                rec.copy = true;
                g.mended("copies");
            }
            Err(e) => {
                // Half a copy (a full disk) is of no use and only takes room.
                let _ = std::fs::remove_file(&to);
                // AgentWarden's own trouble goes on the light: it will be the same for the next
                // file. One file that another program holds does not.
                let full = matches!(e.kind(), std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded);
                skipped = Some(if full { "disk_full" } else if can_write(&dir) { "error" } else { "no_folder" });
                if skipped != Some("error") {
                    g.warn("copies");
                }
            }
        }
    }
    rec.why_not = skipped.map(|w| why_text(w).to_string());
    g.session(key, |s| s.files.push(rec.clone()));
    if rec.existed && (say || !rec.copy) {
        app.record(Draft::new("guard", "guard.backup", "daemon").resource(rec.path.to_string_lossy()).result(if rec.copy { "ok" } else { "error" })
            .severity(if rec.copy { Severity::Info } else { Severity::Low })
            .details(json!({ "session": key, "tool_id": action.app, "path": rec.path, "n": n, "size": rec.size, "skipped": skipped })));
    }
    Some((rec.copy, rec.size))
}

/// After the action: notes what the changed files look like now, so a later change by
/// someone else can be told apart from the tool's own.
pub fn after_change(g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context) {
    // What goes into a folder is announced on its own: the rest of it is not the tool's.
    let changed: Vec<(String, bool)> = core::announced_changes(action, cfg, ctx).iter().map(|c| (key_of(&c.named), c.delete || c.way != Way::Folder)).collect();
    if changed.is_empty() {
        return;
    }
    g.session(key, |s| {
        for f in s.files.iter_mut().filter(|f| f.restored.is_none() && changed.iter().any(|(c, in_it)| f.norm == *c || (*in_it && f.norm.starts_with(&format!("{c}/"))))) {
            if !f.existed {
                f.path = pretty(&f.path);
            }
            f.after = Some(now_at(&f.path));
        }
    });
    g.changes_noted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// How the file differs from before the session touched it. None: it does not.
fn op(f: &FileRec) -> Option<&'static str> {
    match (f.existed, now_at(&f.path)) {
        (false, Now::Missing) => None,
        (false, _) => Some("create"),
        (true, Now::Missing) => Some("delete"),
        (true, Now::File { size, mtime }) => (size != f.size || mtime != f.mtime).then_some("modify"),
        (true, Now::Other) => f.copy.then_some("modify"),
    }
}

/// The catalogue entry (`runlater`) of a name as a tool or the disk gives it.
fn runs_later_name(p: &Path) -> Option<later::Hit> {
    later::by_path(&p.to_string_lossy())
}

/// The change that was undone, as long as it still is: the file can have been changed again
/// since, in a way AgentWarden did not see. A later change it did see has its own line.
fn undone<'a>(f: &'a FileRec, all: &[FileRec]) -> Option<&'a str> {
    let was = f.restored.as_deref()?;
    let again = f.after.is_some_and(|a| a != now_at(&f.path)) && op(f).is_some() && !all.iter().any(|x| x.n > f.n && x.norm == f.norm);
    (!again).then_some(was)
}

fn shown<'a>(f: &'a FileRec, all: &[FileRec]) -> Option<&'a str> {
    undone(f, all).or_else(|| op(f))
}

/// Why a change that was not put back yet cannot be.
fn no_copy(f: &FileRec) -> Option<String> {
    (f.existed && !f.copy).then(|| f.why_not.clone().unwrap_or_else(|| "no copy was kept".into()))
}

/// How many changes a session has to show, and how many of them Undo can still put back: as
/// [`changes`] lists them.
pub fn count(files: &[FileRec]) -> (usize, usize) {
    let (mut all, mut left) = (0, 0);
    for f in files {
        let back = undone(f, files).is_some();
        if back || op(f).is_some() {
            all += 1;
            left += usize::from(!back && no_copy(f).is_none());
        }
    }
    (all, left)
}

/// `GET /api/guard/sessions/{key}/changes`.
pub fn changes(g: &Guard, key: &str) -> Option<Vec<Value>> {
    let files = g.session(key, |s| s.files.clone())?;
    Some(
        files.iter().filter_map(|f| {
            let op = shown(f, &files)?;
            let back = undone(f, &files).is_some();
            let size = match now_at(&f.path) {
                Now::File { size, .. } => size,
                _ => f.size,
            };
            let why_not = if back { f.kept_present.is_none().then(|| "the version from before it was put back was not kept".to_string()) } else { no_copy(f) };
            Some(json!({ "n": f.n, "ts": f.ts, "path": f.path, "op": op, "size": size, "can_restore": why_not.is_none(), "why_not": why_not, "restored": back }))
        })
        .collect(),
    )
}

/// Text files on the "Runs later" list are read up to this size.
const MAX_LATER_TEXT: u64 = 1024 * 1024;
/// Lines on the "Runs later" list of one session, and bytes read for one answer: past
/// either, files are only counted by their names.
const MAX_LATER: usize = 200;
const MAX_LATER_READ: u64 = 64 * 1024 * 1024;

/// `GET /api/guard/sessions/{key}/runs-later`: the changed files that a program runs by
/// itself later, or that change what an AI tool may do. What is new in them is worked out
/// from the copy and the file as it is now (for one that was put back: as it was then).
pub fn runs_later(g: &Guard, key: &str) -> Option<Value> {
    runs_later_read(g, key).map(|(list, _)| list)
}

/// [`runs_later`], and how many bytes were read for it.
pub(super) fn runs_later_read(g: &Guard, key: &str) -> Option<(Value, u64)> {
    let files = g.session(key, |s| s.files.clone())?;
    let dir = g.session_dir(key).join("backup");
    let mut items: Vec<Value> = vec![];
    let (mut more, mut read) = (0usize, 0u64);
    // By name: what runs by itself on everyday work first, so it is never what is cut.
    let mut mine: Vec<(&FileRec, later::Hit)> = files.iter().filter_map(|f| {
        let hit = runs_later_name(f.named.as_ref().unwrap_or(&f.path)).or_else(|| later::as_folder(&f.path.to_string_lossy()).filter(|_| std::fs::symlink_metadata(&f.path).is_ok_and(|m| is_link(&m))))?;
        // Several changes of one file: the last one says what it is now.
        (!files.iter().any(|x| x.n > f.n && x.norm == f.norm && shown(x, &files).is_some())).then_some((f, hit))
    })
    .collect();
    mine.sort_by_key(|(_, h)| later::rank(h.entry.id));
    for (f, hit) in mine {
        let Some(op) = shown(f, &files) else { continue };
        if items.len() >= MAX_LATER || (hit.entry.reads && read >= MAX_LATER_READ) {
            more += 1;
            continue;
        }
        let path = f.named.as_ref().unwrap_or(&f.path);
        let back = undone(f, &files).is_some();
        let now = now_at(&f.path);
        let link = later::by_path(&path.to_string_lossy()).is_none();
        // A folder (`.husky`) counts by the files in it: on its own only when none of them
        // is known.
        let folder = std::fs::symlink_metadata(&f.path).is_ok_and(|m| m.is_dir() && !is_link(&m));
        if folder && (files.iter().any(|x| x.norm.starts_with(&format!("{}/", f.norm))) || std::fs::read_dir(&f.path).is_ok_and(|mut d| d.next().is_none())) {
            continue;
        }
        let (there, kept) = if back { (f.kept_present.unwrap_or(op != "delete"), true) } else { (op != "delete", false) };
        // What is in it matters for some files; for the others only whether it is another
        // file at all, which their sizes can already tell.
        let present = if kept { std::fs::metadata(dir.join(format!("{}.now.bin", f.n))).map_or(0, |m| m.len()) } else if let Now::File { size, .. } = now { size } else { 0 };
        let wanted = !link && !folder && (hit.entry.reads || (f.existed && there && present == f.size)) && read < MAX_LATER_READ;
        let mut own = |d: &Path, name: &std::ffi::OsStr, size: u64| {
            read += size.min(MAX_LATER_TEXT);
            crate::fsafe::read_file(&d.join(name), MAX_LATER_TEXT)
        };
        let old = if wanted && f.copy { own(&dir, format!("{}.bin", f.n).as_ref(), f.size) } else { None };
        let new = match (wanted && there, kept) {
            (false, _) => None,
            (true, true) if f.kept_present.is_none() => None,
            (true, true) => own(&dir, format!("{}.now.bin", f.n).as_ref(), present),
            (true, false) => f.path.parent().and_then(Path::to_str).and_then(crate::fsafe::plain_dir).zip(f.path.file_name()).and_then(|(d, n)| own(&d, n, present)),
        };
        let text = |there: bool, b: Option<Vec<u8>>| -> Option<Option<String>> { there.then(|| b.and_then(|b| String::from_utf8(b).ok())) };
        let (old, new) = (text(f.existed, old), text(there, new));
        let line = if link {
            Some(later::Later { entry: hit.entry, detail: "A link to another folder: what is in that folder counts".into() })
        } else if folder {
            Some(later::Later { entry: hit.entry, detail: "A folder: AgentWarden did not see each file in it".into() })
        } else {
            later::look(&path.to_string_lossy(), crate::runlater::text(&old), crate::runlater::text(&new))
        };
        let Some(line) = line else { continue };
        let why_not = if !back && now == Now::Other { Some("there is a link or a folder in its place now".to_string()) } else if f.existed && !f.copy { Some(f.why_not.clone().unwrap_or_else(|| "no copy was kept".into())) } else { None };
        let mut v = crate::runlater::line(&line);
        v["n"] = json!(f.n);
        v["ts"] = json!(f.ts);
        v["path"] = json!(path);
        v["leads_to"] = json!(f.named.as_ref().map(|_| &f.path));
        v["op"] = json!(op);
        v["restored"] = json!(back);
        v["can_restore"] = json!(!back && why_not.is_none());
        v["why_not"] = json!(why_not);
        items.push(v);
    }
    Some((json!({ "items": items, "more": more }), read))
}

/// Copies `from` over `to` in one step (a temporary file next to it, then a rename).
fn replace(from: &Path, to: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("the file could not be written: {e}");
    if let Some(dir) = to.parent() {
        std::fs::create_dir_all(dir).map_err(fail)?;
    }
    let name = to.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = to.with_file_name(format!(".{name}.agentwarden.tmp"));
    std::fs::copy(from, &tmp).and_then(|_| std::fs::rename(&tmp, to)).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

/// Puts one file back the way it was. Answers what was undone and whether the present
/// version was kept.
fn put_back(f: &FileRec, dir: &Path, secret: bool, force: bool) -> Result<(String, Option<bool>), String> {
    if f.existed && !f.copy {
        return Err(format!("no copy was kept: {}", f.why_not.as_deref().unwrap_or("the copy could not be made")));
    }
    let Some(op) = op(f) else { return Err("it is already the way it was".into()) };
    let now = now_at(&f.path);
    if now == Now::Other {
        return Err("there is a link or a folder in its place now".into());
    }
    if !force && !f.existed && f.after.is_none() {
        return Err("AgentWarden did not see the AI tool make this file, so it may be yours".into());
    }
    if !force && f.after.is_some_and(|after| after != now) {
        let last = if f.restored.is_some() { "it was put back" } else { "the AI tool changed it" };
        return Err(format!("it was changed again after {last}; putting it back would lose that change"));
    }
    // Keep the present version first, so this can be undone.
    let kept = match now {
        Now::Missing => Some(false),
        Now::File { size, .. } if secret || size > MAX_FILE => {
            if !force {
                return Err(if secret { "the present version holds secrets, which are never copied, so this could not be undone" } else { "the present version is larger than 20 MB, so this could not be undone" }.into());
            }
            None
        }
        _ => {
            std::fs::create_dir_all(dir).and_then(|_| std::fs::copy(&f.path, dir.join(format!("{}.now.bin", f.n)))).map_err(|e| format!("the present version could not be kept: {e}"))?;
            Some(true)
        }
    };
    if f.existed {
        replace(&dir.join(format!("{}.bin", f.n)), &f.path)?;
        // The file is as it was, also by its date.
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&f.path) {
            let _ = file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(f.mtime));
        }
    } else {
        std::fs::remove_file(&f.path).map_err(|e| format!("the file could not be removed: {e}"))?;
    }
    Ok((op.to_string(), kept))
}

/// Undoes [`put_back`]: the version from just before it comes back.
fn undo(f: &FileRec, dir: &Path, force: bool) -> Result<(), String> {
    let Some(kept) = f.kept_present else { return Err("the version from before it was put back was not kept".into()) };
    let now = now_at(&f.path);
    if now == Now::Other {
        return Err("there is a link or a folder in its place now".into());
    }
    if !force && f.after.is_some_and(|after| after != now) {
        return Err("it was changed again after it was put back; undoing would lose that change".into());
    }
    if kept {
        let version = dir.join(format!("{}.now.bin", f.n));
        replace(&version, &f.path)?;
        let _ = std::fs::remove_file(&version); // it is the file again
        Ok(())
    } else if now == Now::Missing {
        Ok(())
    } else {
        std::fs::remove_file(&f.path).map_err(|e| format!("the file could not be removed: {e}"))
    }
}

/// `POST /api/guard/sessions/{key}/restore`. `items`: the changes to put back (one that
/// was already put back is undone, except during lockdown), or None for every change not put back yet. Answers
/// `{restored: changes, files: distinct files, skipped: [{n, why}]}`.
pub fn restore(app: &AppRef, g: &Guard, key: &str, items: Option<Vec<u32>>, force: bool) -> Option<Value> {
    let (files, tool, cwd) = g.session(key, |s| (s.files.clone(), s.tool.clone(), s.cwd.clone()))?;
    let cfg = g.config();
    let ctx = super::context(app, false, vec![]);
    let dir = g.session_dir(key).join("backup");
    let (mut done, mut skipped): (Vec<PathBuf>, Vec<Value>) = (vec![], vec![]);
    let wanted: Vec<u32> = match &items {
        Some(list) => list.clone(),
        None => files.iter().filter(|f| undone(f, &files).is_none() && op(f).is_some()).map(|f| f.n).collect(),
    };
    for n in wanted {
        let Some(f) = files.iter().find(|f| f.n == n) else {
            skipped.push(json!({ "n": n, "why": "there is no such change" }));
            continue;
        };
        let back = undone(f, &files).is_some();
        let result = if back {
            // Undoing an undo brings back what the AI tool wrote: not while lockdown is on,
            // which lets restore through only because putting files back makes things safer.
            if crate::lockdown::is_on(app) {
                Err("lockdown is on: undoing this would bring back what the AI tool wrote".to_string())
            } else {
                undo(f, &dir, force).map(|()| (None, None))
            }
        } else {
            let secret = core::is_secret_path(&f.path, cwd.as_deref(), &cfg, &ctx);
            put_back(f, &dir, secret, force).map(|(op, kept)| (Some(op), kept))
        };
        match result {
            Ok((restored, kept)) => {
                let kept_size = if kept == Some(true) { std::fs::metadata(dir.join(format!("{n}.now.bin"))).map_or(0, |m| m.len()) } else { 0 };
                g.session(key, |s| {
                    if let Some(rec) = s.files.iter_mut().find(|r| r.n == n) {
                        rec.restored = restored;
                        (rec.kept_present, rec.kept_size) = (kept, kept_size);
                        rec.after = Some(now_at(&rec.path));
                    }
                    // Taken back by the person: whoever writes such a file again is asked again.
                    let name = f.named.as_ref().unwrap_or(&f.path);
                    if !back && runs_later_name(name).is_some_and(|h| h.entry.asks) {
                        s.yes.retain(|(source, _)| source != crate::runlater::SOURCE);
                    }
                });
                done.push(f.path.clone());
            }
            Err(why) => skipped.push(json!({ "n": n, "why": why })),
        }
    }
    make_room(app, g, key);
    g.flush();
    app.record(Draft::new("guard", "guard.restore", "user").details(json!({
        "session": key, "tool_id": tool, "restored": done.len(), "skipped": skipped.len(), "paths": done.iter().take(20).collect::<Vec<_>>(), "force": force,
    })));
    // `restored` counts changes; `files` the files they belong to (one file can have several).
    let mut files: Vec<String> = done.iter().map(|p| p.to_string_lossy().to_lowercase()).collect();
    files.sort();
    files.dedup();
    Some(json!({ "restored": done.len(), "files": files.len(), "skipped": skipped }))
}
