//! Projects in which Claude Code runs no hooks, because their own settings say so.
//!
//! `"disableAllHooks": true` in a project's `.claude/settings.json` or `.claude/settings.local.json`
//! goes before the person's settings. AgentWarden's check is a hook, so nothing ever tells it that
//! Claude Code works there: it has to look by itself. Only the folder Claude Code is started in
//! counts, and none above or below it. Such folders are known from AgentWarden's own sessions and
//! project checks, from Claude Code's session files (the only trace of a start with `-p`, or in a
//! folder inside a repository) and from its list in `<home>/.claude.json`.
//!
//! A project can come from anywhere, so somebody may have written its files for this very look.
//! Only those two files are opened, and nothing of them is kept but where the switch is. Where a
//! link leads out of the project nothing is read, and it is said that this is not known. The look
//! has a thread of its own: a disk that does not answer holds nobody up.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::{json, Value};

use super::claudefile::{members, says, text, Says};
use super::{same_file, Env};
use crate::fsafe::{self, Kind};

/// The local file goes before the other one.
const FILES: [&str; 2] = ["settings.local.json", "settings.json"];
/// More projects than this are not looked at: AgentWarden's own first, then those Claude Code
/// worked in last.
const MAX_PROJECTS: usize = 300;
/// The largest settings file read. (Nobody needs a hundredth of it.)
const MAX_SETTINGS: u64 = 4 << 20;
/// The same for Claude Code's list, which holds much else and grows.
const MAX_LIST: u64 = 32 << 20;
/// How far a session file is read to find where it began. What the person asked first stands
/// before it, and can be long.
const MAX_BEGINNING: u64 = 1 << 20;
/// No system follows more links than this to open a file (Windows 63, Linux 40, macOS 32). With
/// fewer here, a chain of them would hide a file that Claude Code reads.
const MAX_LINKS: usize = 64;

/// Why it is not sure that Claude Code starts no hooks in a folder. The settings file is so large
/// that it was not read.
const TOO_LARGE: &str = "too_large";
/// A link on the way to the settings file leads out of the project.
const ELSEWHERE: &str = "elsewhere";
/// One settings file switches them off. The local one goes before it, and may switch them on.
const LOCAL: &str = "local";

/// A folder in which Claude Code starts no hooks, or perhaps none.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Off {
    /// Its name for a sentence. Empty: the home folder itself.
    pub name: String,
    /// The settings file that says so.
    pub file: PathBuf,
    /// The line it says so in. None: the file was not read.
    pub line: Option<usize>,
    /// Why this is not sure, in one of the words above.
    unsure: Option<&'static str>,
    /// The folder's real place.
    root: PathBuf,
}

impl Off {
    /// As it stands in the tool's entry. `meant`: the projects the person wants it so in.
    pub fn json(&self, meant: &[String]) -> Value {
        let shown = |p: &Path| p.display().to_string();
        let on_purpose = meant.iter().any(|m| same_file(Path::new(m), &self.root));
        json!({ "name": self.name, "folder": shown(&self.root), "file": shown(&self.file), "line": self.line, "unsure": self.unsure, "on_purpose": on_purpose })
    }
}

/// The parts of a way through folders, the last one first. None: it begins somewhere of its own.
fn parts(way: &Path) -> Option<Vec<OsString>> {
    let steps = way.components().rev().filter(|c| *c != Component::CurDir);
    steps.map(|c| matches!(c, Component::Normal(_) | Component::ParentDir).then(|| c.as_os_str().to_owned())).collect()
}

/// Where a way through folders and links ends.
enum End {
    /// At this file or folder.
    At(PathBuf),
    /// Nothing is there that could be read.
    Nowhere,
    /// At a place that is not looked at: on another computer, or among the system's own files.
    Unseen,
}

/// Where a path really leads. `base` is there and no link. Every link on the way is read here and
/// not left to the system: behind it may be another computer, which does not answer, or which gets
/// to know who asks.
fn follow(base: &Path, way: &Path) -> End {
    let Some(mut to_go) = parts(way) else { return End::Nowhere };
    let (mut at, mut links) = (base.to_path_buf(), 0);
    while let Some(part) = to_go.pop() {
        if part == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&part);
        match fsafe::entry(&next) {
            Some(Kind::Link) if links < MAX_LINKS => {
                links += 1;
                let Ok(mut to) = std::fs::read_link(&next) else { return End::Nowhere };
                if to.has_root() {
                    let Some(local) = to.to_str().and_then(fsafe::local_path) else { return End::Unseen };
                    at = local.ancestors().last().unwrap_or(&local).to_path_buf();
                    to = local.strip_prefix(&at).unwrap_or(&local).to_path_buf();
                }
                let Some(more) = parts(&to) else { return End::Unseen };
                to_go.extend(more);
            }
            // (With ".." a link gets there, too. What /proc/self is depends on who asks.)
            Some(Kind::Folder) if cfg!(unix) && fsafe::local_path(&next.to_string_lossy()).is_none() => return End::Unseen,
            Some(Kind::File { .. } | Kind::Folder) => at = next,
            _ => return End::Nowhere,
        }
    }
    End::At(at)
}

/// A folder's real place on this computer's own disks.
fn real(folder: &Path) -> Option<PathBuf> {
    let root = folder.ancestors().last()?;
    match follow(root, folder.strip_prefix(root).ok()?) {
        End::At(place) => Some(place),
        End::Nowhere | End::Unseen => None,
    }
}

/// The bytes of a file that [`follow`] found.
fn read(file: &Path, max: u64) -> Option<Vec<u8>> {
    let mut bytes = vec![];
    std::fs::File::open(file).ok()?.take(max).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// Whether the settings in `folder` switch the hooks off for whoever starts Claude Code there.
fn off_in(folder: &Path, home: Option<&Path>) -> Option<Off> {
    let root = real(folder)?;
    let at_home = home.is_some_and(|h| same_file(h, &root));
    // Err: why it is not known what this file says.
    let look = |name: &str| {
        let file = match follow(&root, &Path::new(".claude").join(name)) {
            End::At(file) => file,
            End::Nowhere => return Ok(None),
            End::Unseen => return Err(ELSEWHERE),
        };
        match fsafe::entry(&file) {
            // Whoever made the project made its links, too. In the home folder they are the person's own.
            Some(Kind::File { .. }) if !at_home && !file.starts_with(&root) => Err(ELSEWHERE),
            Some(Kind::File { size, .. }) if size > MAX_SETTINGS => Err(TOO_LARGE),
            Some(Kind::File { .. }) => Ok(read(&file, MAX_SETTINGS).and_then(|bytes| says(&text(bytes)))),
            _ => Ok(None),
        }
    };
    let off = |name: &str, line, unsure| {
        let called = folder.file_name().map_or_else(|| folder.display().to_string(), |n| n.to_string_lossy().into_owned());
        Off { name: if at_home { String::new() } else { called }, file: folder.join(".claude").join(name), line, unsure, root: root.clone() }
    };
    let (mut open, mut unknown) = (false, None);
    // In the home folder the second file is the person's own, which `ClaudeCode::problems` reads.
    for name in FILES.into_iter().take(if at_home { 1 } else { 2 }) {
        match look(name) {
            Ok(None) => {}
            Ok(Some(Says::Off(line))) => return Some(off(name, Some(line), open.then_some(LOCAL))),
            Ok(Some(Says::On)) => break,
            Ok(Some(Says::PerhapsOn)) => open = true,
            Err(why) => (open, unknown) = (true, Some((name, why))),
        }
    }
    unknown.map(|(name, why)| off(name, None, Some(why)))
}

/// The folders Claude Code keeps notes about, the latest first. Nothing else is taken from the file.
fn listed(home: &Path) -> Vec<String> {
    type Known = (u64, SystemTime, Vec<String>);
    // (By file: in the tests, several services share one process.)
    static LAST: Mutex<BTreeMap<PathBuf, Known>> = Mutex::new(BTreeMap::new());
    let file = home.join(".claude.json");
    // (The person's own file, wherever they keep it: read as every tool's own settings are.)
    let Ok(md) = std::fs::metadata(&file) else { return vec![] };
    let (size, changed) = (md.len(), md.modified().unwrap_or(SystemTime::UNIX_EPOCH));
    let last = LAST.lock().unwrap_or_else(|e| e.into_inner()).get(&file).cloned();
    if let Some((.., folders)) = last.as_ref().filter(|(s, c, _)| (*s, *c) == (size, changed)) {
        return folders.clone();
    }
    let new = || {
        let text = read(&file, MAX_LIST).map(text)?;
        serde_json::from_str::<IgnoredAny>(&text).ok()?;
        let projects = members(&text).into_iter().rfind(|(name, ..)| name == "projects").map_or("", |(.., value)| value);
        Some(members(projects).into_iter().rev().map(|(folder, ..)| folder).collect::<Vec<_>>())
    };
    match new() {
        Some(folders) => {
            LAST.lock().unwrap_or_else(|e| e.into_inner()).insert(file, (size, changed, folders.clone()));
            folders
        }
        // Claude Code is writing it, or another program has it open: what it said before still counts.
        None => last.map(|(.., folders)| folders).unwrap_or_default(),
    }
}

/// The folders Claude Code was started in lately, the latest first. It keeps its sessions by that
/// folder (for a month, unless the person set something else), and each says near its beginning
/// where it began. Nothing else is taken from it.
fn started(home: &Path) -> Vec<String> {
    /// The folder of each folder of sessions. That does not change.
    static KNOWN: Mutex<Option<HashMap<PathBuf, String>>> = Mutex::new(None);
    let kept = std::fs::read_dir(home.join(".claude").join("projects")).into_iter().flatten().flatten();
    let mut kept: Vec<(SystemTime, PathBuf)> = kept.filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path()))).collect();
    kept.sort_by(|a, b| b.cmp(a));
    kept.truncate(MAX_PROJECTS);
    let known = KNOWN.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default();
    let found: Vec<(PathBuf, String)> = kept.into_iter().filter_map(|(_, at)| Some((at.clone(), known.get(&at).cloned().or_else(|| began_in(&at))?))).collect();
    let folders = found.iter().map(|(_, folder)| folder.clone()).collect();
    *KNOWN.lock().unwrap_or_else(|e| e.into_inner()) = Some(found.into_iter().collect());
    folders
}

/// The folder in which the sessions in here began.
fn began_in(sessions: &Path) -> Option<String> {
    #[derive(Deserialize)]
    struct Line {
        cwd: Option<String>,
    }
    let files = std::fs::read_dir(sessions).ok()?.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "jsonl"));
    files.take(3).find_map(|file| {
        let lines = BufReader::new(std::fs::File::open(file).ok()?.take(MAX_BEGINNING)).split(b'\n');
        lines.map_while(Result::ok).find_map(|line| serde_json::from_slice::<Line>(&line).ok()?.cwd)
    })
}

/// What to do with the folder that is next.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Next {
    Look,
    /// It did not answer before.
    Skip,
    /// Nobody waits for this look any more.
    Stop,
}

/// Looks at every known project now, and asks before each.
fn look(home: &Path, known: Vec<String>, mut next: impl FnMut(&Path) -> Next) -> Vec<Off> {
    let (mut folders, mut home_folder) = (known, None);
    if next(home) == Next::Look {
        home_folder = home.to_str().and_then(fsafe::local_path).and_then(|h| real(&h));
        // People start Claude Code in their home folder, too.
        folders.extend(home.to_str().map(String::from));
        folders.extend(started(home));
        folders.extend(listed(home));
    }
    let mut seen = HashSet::new();
    let mut out: Vec<Off> = vec![];
    for folder in folders.iter().filter_map(|f| fsafe::local_path(f)) {
        let key = folder.to_string_lossy().into_owned();
        if seen.len() == MAX_PROJECTS || !seen.insert(if cfg!(windows) { key.to_lowercase() } else { key }) {
            continue;
        }
        match next(&folder) {
            // (Two ways can lead to one project.)
            Next::Look => out.extend(off_in(&folder, home_folder.as_deref()).filter(|off| !out.iter().any(|o| same_file(&o.root, &off.root)))),
            Next::Skip => {}
            Next::Stop => return vec![],
        }
    }
    // Not in the order they were used in: the same projects make the same sentence.
    out.sort_by(|a, b| (a.unsure.is_some(), &a.file).cmp(&(b.unsure.is_some(), &b.file)));
    out
}

// ---- one look at a time ----

struct Times {
    /// The projects are looked at no more often than this, however often somebody asks.
    again: Duration,
    /// How long the first one who asks waits. Everybody after that gets what the last look found.
    patience: Duration,
    /// Nobody has asked for so long (the computer slept) that the next one counts as the first.
    old: Duration,
    /// A folder that takes longer than this does not answer: a network disk (Linux, macOS) that is
    /// gone, a drive that is broken. The next looks leave it out until it does.
    silent: Duration,
}

const TIMES: Times = Times { again: Duration::from_secs(10), patience: Duration::from_millis(500), old: Duration::from_secs(60), silent: Duration::from_secs(20) };
/// Each folder that does not answer holds a thread. With this many there is no further look.
const MAX_SILENT: usize = 8;

#[derive(Default)]
struct Looks {
    found: Vec<Off>,
    ended: Option<Instant>,
    /// The look that is running: its number, and the folder it is at since when.
    running: Option<(u64, PathBuf, Instant)>,
    begun: u64,
    silent: Vec<PathBuf>,
}

/// By AgentWarden's data folder.
static LOOKS: Mutex<BTreeMap<PathBuf, Looks>> = Mutex::new(BTreeMap::new());
static ENDED: Condvar = Condvar::new();

fn looks() -> MutexGuard<'static, BTreeMap<PathBuf, Looks>> {
    LOOKS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The look a thread is at. It ends when this is dropped, however that happens: otherwise there
/// would never be another one.
struct Running {
    data: PathBuf,
    number: u64,
    at: PathBuf,
    /// None until it is through: then what the look before it found still counts.
    found: Option<Vec<Off>>,
}

impl Running {
    fn next(&mut self, folder: &Path) -> Next {
        let mut all = looks();
        let Some(mine) = all.get_mut(&self.data) else { return Next::Stop };
        let Some((_, at, since)) = mine.running.as_mut().filter(|(number, ..)| *number == self.number) else { return Next::Stop };
        if mine.silent.iter().any(|s| s == folder) {
            return Next::Skip;
        }
        (*at, *since) = (folder.to_path_buf(), Instant::now());
        self.at = folder.to_path_buf();
        Next::Look
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mine) = looks().get_mut(&self.data) {
            if mine.running.as_ref().is_some_and(|(number, ..)| *number == self.number) {
                (mine.running, mine.ended) = (None, Some(Instant::now()));
                if let Some(found) = self.found.take() {
                    mine.found = found;
                }
            } else {
                // The folder this one was given up for has answered after all.
                mine.silent.retain(|s| *s != self.at);
            }
        }
        ENDED.notify_all();
    }
}

/// The projects in which Claude Code runs no hooks, as seen not long ago.
pub(super) fn switched_off(env: &Env) -> Vec<Off> {
    let (home, known) = (env.home.clone(), env.projects.clone());
    if cfg!(test) {
        // A test changes a file and asks at once. Never in the projects of whoever runs the tests.
        let theirs = ["USERPROFILE", "HOME"].iter().filter_map(std::env::var_os).any(|h| same_file(Path::new(&h), &home));
        return if theirs { vec![] } else { look(&home, known, |_| Next::Look) };
    }
    kept(&env.data, &TIMES, move |run| look(&home, known, |folder| run.next(folder)))
}

/// What the last look found. A new one begins when that was long enough ago.
fn kept(data: &Path, times: &Times, look: impl FnOnce(&mut Running) -> Vec<Off> + Send + 'static) -> Vec<Off> {
    let new = {
        let mut all = looks();
        let mine = all.entry(data.to_path_buf()).or_default();
        let stuck = mine.running.as_ref().filter(|(.., since)| since.elapsed() >= times.silent && mine.silent.len() < MAX_SILENT);
        if let Some(at) = stuck.map(|(_, at, _)| at.clone()) {
            mine.silent.push(at);
            mine.running = None;
        }
        let begin = mine.running.is_none() && mine.ended.is_none_or(|t| t.elapsed() >= times.again);
        if begin {
            mine.begun += 1;
            mine.running = Some((mine.begun, PathBuf::new(), Instant::now()));
        }
        begin.then(|| Running { data: data.to_path_buf(), number: mine.begun, at: PathBuf::new(), found: None })
    };
    if let Some(mut run) = new {
        // (Without a thread `run` is dropped here, which ends it. The next one who asks tries again.)
        let _ = std::thread::Builder::new().name("claude-projects".into()).spawn(move || {
            run.found = Some(look(&mut run));
            drop(run);
        });
    }
    // The light must not be green after a start only because nobody has looked yet.
    let first = |all: &mut BTreeMap<PathBuf, Looks>| all.get(data).is_some_and(|mine| mine.running.is_some() && mine.silent.is_empty() && mine.ended.is_none_or(|t| t.elapsed() >= times.old));
    let all = ENDED.wait_timeout_while(looks(), times.patience, first).unwrap_or_else(|e| e.into_inner()).0;
    all.get(data).map(|mine| mine.found.clone()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrations::tests::{scratch, Scratch};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    const OFF: &str = "{\n  \"disableAllHooks\": true\n}\n";
    const ON: &str = "{ \"disableAllHooks\": false }";

    fn write(file: &Path, text: &str) {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }

    /// A project folder in the made-up home, with this in its settings file.
    fn project(s: &Scratch, name: &str, file: &str, text: &str) -> PathBuf {
        let folder = s.env.home.join("code").join(name);
        write(&folder.join(".claude").join(file), text);
        folder
    }

    fn shown(p: &Path) -> String {
        p.display().to_string()
    }

    /// The names of the projects a look finds, and in which file and line.
    fn found(s: &Scratch, known: &[&Path]) -> Vec<(String, String, Option<usize>)> {
        let off = look(&s.env.home, known.iter().map(|p| shown(p)).collect(), |_| Next::Look);
        off.into_iter().map(|o| (o.name, o.file.file_name().unwrap().to_string_lossy().into_owned(), o.line)).collect()
    }

    /// Why each of them is not sure.
    fn doubts(s: &Scratch, known: &[&Path]) -> Vec<Option<&'static str>> {
        look(&s.env.home, known.iter().map(|p| shown(p)).collect(), |_| Next::Look).into_iter().map(|o| o.unsure).collect()
    }

    fn one(name: &str, file: &str, line: usize) -> Vec<(String, String, Option<usize>)> {
        vec![(name.to_string(), file.to_string(), Some(line))]
    }

    /// False: this system does not let us make one.
    fn link(to: &Path, at: &Path) -> bool {
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        #[cfg(windows)]
        return std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(at).arg(to).output().is_ok_and(|o| o.status.success());
        #[cfg(unix)]
        return std::os::unix::fs::symlink(to, at).is_ok();
    }

    #[test]
    fn either_file_switches_a_project_off_and_the_local_one_goes_first() {
        let s = scratch("off-files");
        let (shop, web) = (project(&s, "shop", "settings.json", OFF), project(&s, "web", "settings.local.json", OFF));
        assert_eq!(found(&s, &[&shop]), one("shop", "settings.json", 2));
        assert_eq!(found(&s, &[&web]), one("web", "settings.local.json", 2));
        assert_eq!(found(&s, &[&web, &shop]).len(), 2);
        assert_eq!(found(&s, &[&web, &shop]), found(&s, &[&shop, &web]), "always in the same order");
        // Both files.
        write(&shop.join(".claude").join("settings.local.json"), ON);
        assert_eq!(found(&s, &[&shop]), []);
        write(&shop.join(".claude").join("settings.local.json"), "{ damaged");
        assert_eq!(found(&s, &[&shop]), one("shop", "settings.json", 2));
        write(&web.join(".claude").join("settings.json"), ON);
        assert_eq!(found(&s, &[&web]), one("web", "settings.local.json", 2));
        assert_eq!(doubts(&s, &[&web, &shop]), [None, None]);
        // The local file says that they are on, and Claude Code itself wrote something beside it.
        write(&shop.join(".claude").join("settings.local.json"), "{ \"disableAllHooks\": false, \"enabledPlugins\": { \"notes@team\": true } }");
        assert_eq!(found(&s, &[&shop]), []);
        // Beside something unknown that is not sure: the sentence says so. The line is the one to change.
        write(&shop.join(".claude").join("settings.local.json"), "{ \"disableAllHooks\": false, \"effortLevel\": \"high\" }");
        assert_eq!((found(&s, &[&shop]), doubts(&s, &[&web, &shop])), (one("shop", "settings.json", 2), vec![None, Some(LOCAL)]));
        // Nothing switches them off there, so there is nothing to say.
        write(&web.join(".claude").join("settings.local.json"), "{ \"disableAllHooks\": false, \"effortLevel\": \"high\" }");
        assert_eq!(found(&s, &[&web]), []);
        write(&web.join(".claude").join("settings.local.json"), OFF);
        // Only the folder itself counts, and not one above or below it.
        let inside = shop.join("server");
        std::fs::create_dir_all(&inside).unwrap();
        assert_eq!(found(&s, &[&inside, shop.parent().unwrap()]), []);
        // Gone, nothing in it, no project at all.
        assert_eq!(found(&s, &[&s.env.home.join("code").join("gone"), &s.env.home.join("code"), Path::new("shop"), Path::new(""), Path::new(r"\\192.0.2.1\share\shop")]), []);
        // The setting is taken out: at once nothing is said any more.
        write(&web.join(".claude").join("settings.local.json"), "{}");
        assert_eq!(found(&s, &[&web]), []);
    }

    #[test]
    fn a_settings_file_too_large_to_be_one_is_named_and_not_read() {
        let s = scratch("off-large");
        let small = project(&s, "small", "settings.json", OFF);
        let huge = project(&s, "huge", "settings.json", &format!("{{ \"a\": \"{}\" }}", "a".repeat(MAX_SETTINGS as usize)));
        assert_eq!(found(&s, &[&huge, &small]), [one("small", "settings.json", 2)[0].clone(), ("huge".into(), "settings.json".into(), None)], "last, because it is not sure");
        assert_eq!(doubts(&s, &[&huge, &small]), [None, Some(TOO_LARGE)]);
        // The local one goes first, and could say anything.
        let both = project(&s, "both", "settings.local.json", &"a".repeat(MAX_SETTINGS as usize + 1));
        assert_eq!((found(&s, &[&both]), doubts(&s, &[&both])), (vec![("both".into(), "settings.local.json".into(), None)], vec![Some(TOO_LARGE)]));
        write(&both.join(".claude").join("settings.json"), OFF);
        assert_eq!((found(&s, &[&both]), doubts(&s, &[&both])), (one("both", "settings.json", 2), vec![Some(LOCAL)]));
        // Up to there it is read.
        let much = project(&s, "much", "settings.json", &format!("{{ \"a\": \"{}\",\n\n \"disableAllHooks\": true }}", "a".repeat(2 << 20)));
        assert_eq!(found(&s, &[&much]), one("much", "settings.json", 3));
    }

    #[test]
    fn a_link_is_followed_inside_the_project_and_named_when_it_leads_out() {
        let s = scratch("off-links");
        let shop = project(&s, "shop", "settings.json", OFF);
        // The settings folder is a link to another folder of the project: Claude Code reads it.
        let kept = s.env.home.join("code").join("kept");
        write(&kept.join("config").join("settings.json"), OFF);
        // Another one leads to somebody else's folder.
        let out = s.env.home.join("code").join("out");
        std::fs::create_dir_all(&out).unwrap();
        if !link(&kept.join("config"), &kept.join(".claude")) || !link(&shop.join(".claude"), &out.join(".claude")) {
            return eprintln!("skipped: no link could be made here");
        }
        assert_eq!(found(&s, &[&kept]), one("kept", "settings.json", 2));
        // Claude Code follows that, too. What is there is not read, so nothing is sure.
        let leads_out = |name: &str| (vec![(name.to_string(), "settings.json".to_string(), None)], vec![Some(ELSEWHERE)]);
        assert_eq!((found(&s, &[&out]), doubts(&s, &[&out])), leads_out("out"));
        // Behind as many links as a system follows.
        let deep = s.env.home.join("code").join("deep");
        for n in 0..30 {
            assert!(link(&if n == 0 { shop.join(".claude") } else { deep.join(format!("l{}", n - 1)) }, &deep.join(format!("l{n}"))));
        }
        assert!(link(&deep.join("l29"), &deep.join(".claude")));
        assert_eq!((found(&s, &[&deep]), doubts(&s, &[&deep])), leads_out("deep"));
        // There are no settings behind this one, and nothing at all behind that one.
        let (empty, gone) = (s.env.home.join("code").join("empty"), s.env.home.join("code").join("gone"));
        std::fs::create_dir_all(s.env.home.join("nothing")).unwrap();
        assert!(link(&s.env.home.join("nothing"), &empty.join(".claude")) && link(&s.env.home.join("missing"), &gone.join(".claude")));
        assert_eq!(found(&s, &[&empty, &gone]), []);
        // To a place that is not looked at. (Each program sees another folder there.)
        if cfg!(target_os = "linux") {
            for (name, to) in [("own", "/proc/self/cwd/conf"), ("up", "../../../../../../../../../../../../proc/self/cwd/conf")] {
                let folder = s.env.home.join("code").join(name);
                assert!(link(Path::new(to), &folder.join(".claude")));
                assert_eq!(doubts(&s, &[&folder]), [Some(ELSEWHERE)], "{to}");
            }
        }
        // Two ways to one project are one project. (The first way is the one that is named.)
        let other = s.env.home.join("other");
        assert!(link(&shop, &other));
        assert_eq!(found(&s, &[&other, &shop]), one("other", "settings.json", 2));
        // A link that leads to itself.
        let ring = s.env.home.join("ring");
        assert!(link(&s.env.home.join("ring2"), &ring) && link(&ring, &s.env.home.join("ring2")));
        assert_eq!(found(&s, &[&ring, &ring.join("shop")]), []);
    }

    #[test]
    fn in_the_home_folder_only_the_local_file_is_a_projects() {
        let s = scratch("off-home");
        let file = |name: &str| s.env.home.join(".claude").join(name);
        // The person's own settings file: `ClaudeCode::problems` reads that one.
        write(&file("settings.json"), OFF);
        assert_eq!(found(&s, &[&s.env.home]), []);
        write(&file("settings.local.json"), OFF);
        assert_eq!(found(&s, &[]), one("", "settings.local.json", 2), "without anybody naming it");
        // The person's settings folder is a link to where they keep all of theirs: it is their own.
        let kept = s.dir.join("dotfiles");
        std::fs::rename(s.env.home.join(".claude"), &kept).unwrap();
        if link(&kept, &s.env.home.join(".claude")) {
            assert_eq!((found(&s, &[]), doubts(&s, &[])), (one("", "settings.local.json", 2), vec![None]));
        }
    }

    #[test]
    fn claude_codes_own_list_and_its_sessions_name_the_projects() {
        let s = scratch("off-listed");
        let names = |s: &Scratch| found(s, &[]).into_iter().map(|(name, ..)| name).collect::<Vec<_>>();
        let (a, b, c) = (project(&s, "a", "settings.json", OFF), project(&s, "b", "settings.json", OFF), project(&s, "c", "settings.json", OFF));
        assert_eq!(names(&s), Vec::<String>::new());
        // With "/" on Windows, too, as Claude Code writes them there.
        let entry = |p: &Path| format!("{}: {{ \"hasTrustDialogAccepted\": true, \"history\": [\"projects\"] }}", serde_json::to_string(&shown(p).replace('\\', "/")).unwrap());
        let list = s.env.home.join(".claude.json");
        write(&list, &format!("{{ \"numStartups\": 5, \"tips\": {{ \"projects\": {{ {} }} }}, \"projects\": {{ {} }}, \"userID\": \"x\" }}", entry(&c), entry(&a)));
        assert_eq!(names(&s), ["a"]);
        // Claude Code is in the middle of writing it: what it said before still counts.
        write(&list, "{ \"numStartups\": 5, \"projects\": { \"");
        assert_eq!(names(&s), ["a"]);
        write(&list, "{ \"numStartups\": 6 }");
        assert_eq!(names(&s), Vec::<String>::new());

        // A session file. What comes before its first folder can be long, damaged, or without one.
        let sessions = |name: &str| s.env.home.join(".claude").join("projects").join(name);
        let line = |cwd: &Path, more: &str| serde_json::json!({ "type": "user", "message": { "content": more }, "cwd": cwd }).to_string();
        write(&sessions("1").join("s.jsonl"), &format!("{{\"type\":\"queue\",\"cwd\":null}}\nnot JSON\n{{\"content\":\"cwd\"}}\n{}\n{}\n", line(&b, &"long ".repeat(40_000)), line(&a, "")));
        assert_eq!(names(&s), ["b"]);
        write(&sessions("2").join("notes.txt"), &line(&a, ""));
        write(&sessions("3").join("s.jsonl"), "");
        write(&sessions("4"), "a file");
        assert_eq!(names(&s), ["b"]);
        std::fs::remove_dir_all(sessions("1")).unwrap();
        assert_eq!(names(&s), Vec::<String>::new(), "the sessions are gone, and so is what they said");
    }

    #[test]
    fn a_look_has_an_end() {
        let s = scratch("off-many");
        let shop = project(&s, "shop", "settings.json", OFF);
        let many: Vec<PathBuf> = (0..MAX_PROJECTS).map(|n| s.env.home.join(format!("gone{n}"))).collect();
        let known = |shop_at: usize| {
            let mut all: Vec<&Path> = many.iter().map(PathBuf::as_path).collect();
            all.insert(shop_at, &shop);
            // The same folder again takes no place.
            [vec![many[0].as_path(); 50], all].concat()
        };
        assert_eq!(found(&s, &known(MAX_PROJECTS - 1)).len(), 1);
        assert_eq!(found(&s, &known(MAX_PROJECTS)).len(), 0);
    }

    // ---- one look at a time ----

    const HOUR: Duration = Duration::from_secs(3600);

    fn off(name: &str) -> Off {
        Off { name: name.into(), file: PathBuf::new(), line: Some(1), unsure: None, root: PathBuf::from(name) }
    }

    fn names(found: Vec<Off>) -> Vec<String> {
        found.into_iter().map(|o| o.name).collect()
    }

    fn until(done: impl Fn() -> bool) {
        let begun = Instant::now();
        while !done() {
            assert!(begun.elapsed() < Duration::from_secs(20), "this never happened");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn the_first_one_waits_for_the_look_and_nobody_after_that() {
        let data = PathBuf::from("kept-first");
        let times = Times { again: Duration::ZERO, patience: Duration::from_secs(20), old: HOUR, silent: Duration::from_secs(20) };
        assert_eq!(names(kept(&data, &times, |_| vec![off("a")])), ["a"]);
        // The next look takes long. Whoever asks meanwhile gets the last answer at once.
        let go = Arc::new(AtomicBool::new(false));
        let (wait, looks) = (go.clone(), Arc::new(AtomicUsize::new(0)));
        let count = looks.clone();
        let begun = Instant::now();
        assert_eq!(names(kept(&data, &times, move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            until(|| wait.load(Ordering::SeqCst));
            vec![off("b")]
        })), ["a"]);
        let count = looks.clone();
        assert_eq!(names(kept(&data, &times, move |_| { count.fetch_add(1, Ordering::SeqCst); vec![] })), ["a"]);
        assert!(begun.elapsed() < Duration::from_secs(10), "somebody waited");
        go.store(true, Ordering::SeqCst);
        let slow = Times { again: HOUR, ..times };
        until(|| names(kept(&data, &slow, |_| vec![])) == ["b"]);
        assert_eq!(looks.load(Ordering::SeqCst), 1, "one look at a time, and no more often than allowed");
        // After a long time without a question, that answer is too old to be given again.
        assert_eq!(names(kept(&data, &Times { old: Duration::ZERO, ..times }, |_| vec![off("c")])), ["c"]);
        // Another data folder has looks of its own.
        assert_eq!(names(kept(Path::new("kept-other"), &slow, |_| vec![])), Vec::<String>::new());
    }

    #[test]
    fn a_look_that_fails_clears_nothing() {
        let data = PathBuf::from("kept-fails");
        let times = Times { again: Duration::ZERO, patience: Duration::from_secs(20), old: HOUR, silent: Duration::from_secs(20) };
        assert_eq!(names(kept(&data, &times, |_| vec![off("a")])), ["a"]);
        let (began, tried) = (Arc::new(AtomicBool::new(false)), Times { again: Duration::ZERO, ..times });
        let said = began.clone();
        kept(&data, &tried, move |_| { said.store(true, Ordering::SeqCst); panic!("on purpose, in a test") });
        until(|| began.load(Ordering::SeqCst) && looks().get(&data).is_some_and(|mine| mine.running.is_none()));
        assert_eq!(names(kept(&data, &Times { again: HOUR, ..tried }, |_| vec![])), ["a"]);
        // And there is a next one.
        kept(&data, &tried, |_| vec![]);
        until(|| looks().get(&data).is_some_and(|mine| mine.found.is_empty()));
    }

    #[test]
    fn a_folder_that_does_not_answer_is_left_out_until_it_does() {
        let data = PathBuf::from("kept-silent");
        let folders = ["good", "hangs", "last"];
        let answers = Arc::new(AtomicBool::new(false));
        let walk = |answers: Arc<AtomicBool>| move |run: &mut Running| {
            let mut out = vec![];
            for name in folders {
                match run.next(Path::new(name)) {
                    Next::Look => {
                        if name == "hangs" {
                            until(|| answers.load(Ordering::SeqCst));
                        }
                        out.push(off(name));
                    }
                    Next::Skip => {}
                    Next::Stop => return vec![],
                }
            }
            out
        };
        let times = Times { again: Duration::ZERO, patience: Duration::from_millis(50), old: HOUR, silent: Duration::from_millis(300) };
        assert_eq!(names(kept(&data, &times, walk(answers.clone()))), Vec::<String>::new(), "nobody waits long");
        // Given up after a while. The next look leaves that folder out and finds the others.
        until(|| names(kept(&data, &times, walk(answers.clone()))) == ["good", "last"]);
        assert_eq!(looks()[&data].silent, [PathBuf::from("hangs")]);
        // It answers after all: from then on it is looked at again.
        answers.store(true, Ordering::SeqCst);
        until(|| looks()[&data].silent.is_empty());
        until(|| names(kept(&data, &times, walk(answers.clone()))) == folders);
    }
}
