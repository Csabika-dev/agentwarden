//! Publish guard: one question before a project goes somewhere it has never gone, is made
//! public, or a step outside this PC cannot be taken back.
//!
//! The rules are `warden_core::publish`; this part gives them what they compare with:
//!
//! - **Where the project went before**: the remotes in the repository's `.git/config` when
//!   the session started. The file is read once, in the background, as the session starts,
//!   through `fsafe` (no links, nothing on a network drive, git is never run), and only if
//!   it was not changed after the session started. A session that writes the file itself, or
//!   whose commands point a remote elsewhere, gets no help from it any more: what it changed
//!   is never a known destination.
//! - **What the person said yes to**: an address in a yes to this adviser's question becomes
//!   known for the project (`<data>/publish/known.json`, a follower of the audit log learns it).
//!   The person sees and forgets them on the Settings page.
//!
//! The question goes through `crate::advise` like every other opinion: one question per
//! action, whatever else asks. It only ever makes an answer stricter.
//!
//! Sandboxed Claude Code: its commands pass `agents.rs`, which asks [`in_sandbox`] in one
//! block of its own. Other sandboxed programs are only limited by the sandbox's network rules.
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Event};
use warden_core::guard::{Action, ActionKind, Assessment, Rule};
use warden_core::memory as mem;
use warden_core::publish::{self as core, Changes, Concern, Known, Unchecked};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::fsafe;
use crate::state::AppRef;

pub const SOURCE: &str = "publish";
/// Sessions (and sandboxes) kept in memory; the least recently used is dropped first.
const MAX_SESSIONS: usize = 500;
/// Projects with destinations the person said yes to, and destinations per project.
pub const MAX_PROJECTS: usize = 200;
pub const MAX_DESTINATIONS: usize = 50;
/// A `.git/config` larger than this is not read (it is then "unreadable": pushes ask).
const GIT_CONFIG_BYTES: u64 = 256 * 1024;
/// How long a push waits for the session's start read (it takes milliseconds; the first
/// command of a session can come sooner).
const WAIT_FOR_READ: Duration = Duration::from_millis(1500);
/// Concerns put in one question; the rest are counted.
const SHOWN: usize = 3;
/// The longest sentence one question gets (Guard mode shows up to 400 characters of a reason).
const MAX_REASON: usize = 390;
/// Concerns whose keys a question carries word for word; the others are in it as a fingerprint.
const KEYED: usize = 6;

/// What `.git/config` says about where code goes.
#[derive(Debug, Clone, Default, PartialEq)]
struct Settings {
    remotes: Vec<(String, Vec<String>)>,
    /// Lines that rewrite addresses, read other files, or change which program reaches the
    /// server (`insteadOf`, `include`, `receivepack`, `vcs`, `sshCommand`).
    other: Vec<String>,
    /// What decides where a plain push goes (`remote.pushDefault`, `branch.x.remote`).
    usual: Vec<String>,
    /// Some of those lines can send an address elsewhere (`insteadOf`, `pushInsteadOf`,
    /// `include`, an `sshCommand` that picks the host): no remote is known by its address.
    rewrites: bool,
    /// Remotes whose push replaces or deletes what is there.
    rules: Vec<String>,
    /// Git aliases (what `git <name>` runs).
    aliases: Vec<(String, String)>,
}

/// A repository: its top folder, AgentWarden's key for it, and its settings files.
#[derive(Debug, Clone, PartialEq)]
struct Repo {
    top: PathBuf,
    key: String,
    /// The shared `config` first, then a worktree's own `config.worktree`.
    configs: Vec<PathBuf>,
}

enum Snap {
    Pending,
    Ready(Settings),
    Failed(Unchecked),
}

struct Sess {
    repo: Option<Repo>,
    snap: Snap,
    changes: Changes,
    /// The settings files' modification times when last looked at.
    stamps: Vec<Option<SystemTime>>,
    checking: bool,
    used: u64,
}

struct Sessions {
    map: HashMap<String, Sess>,
    /// [attack lab] The running security tests among them: they are not counted and never
    /// push out a real session.
    tests: HashSet<String>,
    n: u64,
}

impl Sessions {
    fn put(&mut self, key: &str, s: Sess) {
        if !self.map.contains_key(key) && !self.tests.contains(key) {
            let real = || self.map.iter().filter(|(k, _)| !self.tests.contains(*k));
            let old = if real().count() >= MAX_SESSIONS { real().min_by_key(|(_, s)| s.used).map(|(k, _)| k.clone()) } else { None };
            if let Some(old) = old {
                self.map.remove(&old);
            }
        }
        self.map.insert(key.to_string(), s);
    }
}

/// The first format of `known.json` in which only a yes adds a destination. Up to version 0.2.1
/// a no in Guard mode added one too, and a file from then does not tell the two apart.
const YES_ONLY: u32 = 1;

/// Destinations the person said yes to, per project.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct KnownFile {
    /// 0 when an older version wrote the file (see [`YES_ONLY`]).
    #[serde(default)]
    format: u32,
    #[serde(default)]
    projects: Vec<KnownProject>,
    /// What was left out of an older version's list, for the Settings page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forgotten: Option<Forgotten>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Forgotten {
    removed: usize,
    ts: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KnownProject {
    /// `memory::path_key` of the repository's top folder.
    key: String,
    /// The folder as it is shown.
    folder: String,
    #[serde(default)]
    destinations: Vec<KnownDest>,
    #[serde(default)]
    last: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KnownDest {
    address: String,
    added: String,
    /// "guard" or "sandbox": where the yes was given.
    #[serde(default)]
    from: String,
}

struct Shared {
    file: PathBuf,
    sessions: Mutex<Sessions>,
    read: Condvar,
    known: Mutex<KnownFile>,
}

impl Shared {
    fn approved(&self, repo: Option<&Repo>) -> Vec<String> {
        let Some(r) = repo else { return vec![] };
        let k = self.known.lock().unwrap();
        k.projects.iter().find(|p| p.key == r.key).map(|p| p.destinations.iter().map(|d| d.address.clone()).collect()).unwrap_or_default()
    }
}

fn all() -> &'static Mutex<HashMap<PathBuf, Arc<Shared>>> {
    static ALL: OnceLock<Mutex<HashMap<PathBuf, Arc<Shared>>>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

fn shared(app: &AppRef) -> Option<Arc<Shared>> {
    all().lock().ok()?.get(&app.data).cloned()
}

/// The saved destinations, checked: a damaged or edited file never adds an address that
/// does not look like one, nor more than the caps. The second value says that some were left
/// out because an older version may have saved them after a no (see [`YES_ONLY`]).
fn checked(mut k: KnownFile) -> (KnownFile, bool) {
    k.projects.retain(|p| !p.key.is_empty() && p.key.len() <= 1000);
    k.projects.truncate(MAX_PROJECTS);
    let mut left_out = 0;
    for p in &mut k.projects {
        p.destinations.retain(|d| core::approved_addresses(&format!("dest:{}", d.address)) == [d.address.clone()]);
        p.destinations.truncate(MAX_DESTINATIONS);
        p.folder = core::folder_shown(&p.folder);
        if k.format < YES_ONLY {
            let before = p.destinations.len();
            // A sandbox's destinations were only ever saved after a yes.
            p.destinations.retain(|d| d.from == "sandbox");
            left_out += before - p.destinations.len();
        }
    }
    if left_out > 0 {
        k.projects.retain(|p| !p.destinations.is_empty());
        k.forgotten = Some(Forgotten { removed: left_out, ts: warden_core::now_rfc3339() });
    }
    k.format = YES_ONLY;
    (k, left_out > 0)
}

fn install(app: &AppRef) -> Arc<Shared> {
    let file = app.data.join("publish").join("known.json");
    let (known, some_left_out) = checked(crate::follow::load(app, &file));
    let removed = known.forgotten.as_ref().map_or(0, |f| f.removed);
    let sh = Arc::new(Shared { file, sessions: Mutex::new(Sessions { map: HashMap::new(), tests: HashSet::new(), n: 0 }), read: Condvar::new(), known: Mutex::new(known) });
    all().lock().unwrap().insert(app.data.clone(), sh.clone());
    if some_left_out {
        save(app, &sh);
        app.record(Draft::new("publish", "publish.asks_again", "daemon").details(json!({ "removed": removed })));
    }
    sh
}

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(app: &AppRef) {
    install(app);
    crate::advise::register(Arc::new(PublishAdviser));
    crate::follow::spawn(app, "publish", on_event);
}

// ---- Finding the repository and reading its settings ----

/// Folders that hold far more than a project: a drive, the home folder or one above it,
/// Documents, Desktop, Downloads, OneDrive; on Linux and macOS what Guard mode takes for one.
fn is_broad(dir: &Path) -> bool {
    let d = mem::path_key(&dir.to_string_lossy());
    // Also by its name on disk, which is how `dir` is written.
    let home = crate::guard::home();
    let on_disk = crate::guard::real_path(&home);
    if !cfg!(windows) && crate::guard::too_broad(&on_disk, dir) {
        return true;
    }
    let homes = [mem::path_key(&on_disk.to_string_lossy()), mem::path_key(&home.to_string_lossy())];
    let of_home = |home: &String| home.len() > 3 && (mem::inside(home, &d) || ["documents", "desktop", "downloads", "onedrive"].iter().any(|n| d == format!("{home}\\{n}")));
    dir.parent().is_none() || d.len() <= 3 || homes.iter().any(of_home)
}

/// `base` joined with `rel` (or `rel` itself when it is absolute), `.` and `..` resolved by name.
fn joined(base: &Path, rel: &str) -> PathBuf {
    let rel = rel.trim();
    let p = Path::new(rel);
    let full = if p.is_absolute() || p.has_root() { p.to_path_buf() } else { base.join(p) };
    let mut out = PathBuf::new();
    for c in full.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c.as_os_str()),
        }
    }
    out
}

/// A folder through `fsafe`, named by text.
fn plain(p: &Path) -> Option<PathBuf> {
    fsafe::plain_dir(p.to_str()?)
}

/// The repository a folder is in (at most 8 folders up, never a broad folder), and its
/// settings files. A worktree's `.git` file is read (never followed as a link) to find them.
/// Everything in it is named as it is on disk: the folder a tool reports may be a short name
/// or lead through a link, while the actions Guard mode judges have the real one.
fn find_repo(dir: &Path) -> Option<Repo> {
    let dir = plain(&crate::guard::real_path(dir))?;
    if is_broad(&dir) {
        return None;
    }
    for top in dir.ancestors().take(8).take_while(|d| !is_broad(d)) {
        let dot = top.join(".git");
        let key = mem::path_key(&top.to_string_lossy());
        if let Some(g) = plain(&dot) {
            return Some(Repo { top: top.to_path_buf(), key, configs: vec![g.join("config"), g.join("config.worktree")] });
        }
        let Some(text) = fsafe::read_file(&dot, 4096) else { continue };
        let text = String::from_utf8_lossy(&text);
        let gitdir = text.lines().find_map(|l| l.trim().strip_prefix("gitdir:")).map(|g| joined(top, g))?;
        let gitdir = plain(&crate::guard::real_path(&gitdir))?;
        let common = match fsafe::read_file(&gitdir.join("commondir"), 4096) {
            Some(c) => plain(&joined(&gitdir, String::from_utf8_lossy(&c).lines().next().unwrap_or("")))?,
            None => gitdir.clone(),
        };
        return Some(Repo { top: top.to_path_buf(), key, configs: vec![common.join("config"), gitdir.join("config.worktree")] });
    }
    None
}

fn settings_of(text: &str) -> Settings {
    let remotes = core::remotes_from_git_config(text);
    let (mut other, mut usual, mut rewrites) = (vec![], vec![], false);
    let mut section = String::new();
    for line in text.lines().take(5000) {
        let t = line.trim();
        if let Some(h) = t.strip_prefix('[') {
            section = h.split(']').next().unwrap_or("").trim().to_lowercase();
            if section.starts_with("include") {
                other.push(format!("[{}]", core::shown(&section)));
                rewrites = true;
            }
            continue;
        }
        let Some((k, v)) = t.split_once('=') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = core::shown(v.trim().trim_matches('"'));
        let rewrite = section.starts_with("include") || (section.starts_with("url") && (k == "insteadof" || k == "pushinsteadof"));
        // An ssh program that picks the host or goes through another computer.
        let ssh_elsewhere = section == "core" && (k == "sshcommand" || k == "gitproxy") && (k == "gitproxy" || ["hostname", "proxy", "-j "].iter().any(|w| v.to_ascii_lowercase().contains(w)));
        rewrites |= rewrite || ssh_elsewhere;
        if rewrite || (section.starts_with("remote") && matches!(k.as_str(), "receivepack" | "vcs")) || (section == "core" && (k == "sshcommand" || k == "gitproxy")) {
            other.push(format!("{}.{k}={v}", core::shown(&section)));
        }
        if (section == "remote" && k == "pushdefault") || (section.starts_with("branch") && (k == "remote" || k == "pushremote")) {
            usual.push(v);
        }
        if other.len() > 200 || usual.len() > 200 {
            break;
        }
    }
    other.sort();
    other.dedup();
    usual.sort();
    usual.dedup();
    Settings { remotes, other, usual, rewrites, rules: core::push_rules_from_git_config(text), aliases: core::aliases_from_git_config(text) }
}

fn stamps_of(repo: &Repo) -> Vec<Option<SystemTime>> {
    repo.configs.iter().map(|c| std::fs::symlink_metadata(c).ok().and_then(|m| m.modified().ok())).collect()
}

/// The settings now. With `started`, a file changed after that is not used (`Changed`).
fn read_settings(repo: &Repo, started: Option<SystemTime>) -> Result<Settings, Unchecked> {
    let mut text = String::new();
    for (i, c) in repo.configs.iter().enumerate() {
        match std::fs::symlink_metadata(c) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && i > 0 => continue,
            Err(_) => return Err(Unchecked::Unreadable),
            Ok(md) => {
                if let (Some(s), Ok(m)) = (started, md.modified()) {
                    if m > s {
                        return Err(Unchecked::Changed);
                    }
                }
                let b = fsafe::read_file(c, GIT_CONFIG_BYTES).ok_or(Unchecked::Unreadable)?;
                text.push_str(&String::from_utf8_lossy(&b));
                text.push('\n');
            }
        }
    }
    Ok(settings_of(&text))
}

fn started_of(app: &AppRef, key: &str) -> SystemTime {
    crate::guard::session_started_at(app, key).and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok()).map(SystemTime::from).unwrap_or_else(SystemTime::now)
}

/// A session starts: its repository and settings are read in the background.
fn begin(sh: &Arc<Shared>, key: &str, project: Option<PathBuf>, started: SystemTime) {
    {
        let mut ss = sh.sessions.lock().unwrap();
        ss.n += 1;
        let used = ss.n;
        // A session that goes on (after a restart, or resumed) keeps what it changed.
        let changes = ss.map.remove(key).map(|s| s.changes).unwrap_or_default();
        ss.put(key, Sess { repo: None, snap: Snap::Pending, changes, stamps: vec![], checking: false, used });
    }
    let (sh, key) = (sh.clone(), key.to_string());
    let work = move || {
        let repo = project.as_deref().and_then(find_repo);
        let (snap, stamps) = match &repo {
            None => (Snap::Failed(Unchecked::NoRepository), vec![]),
            Some(r) => {
                let stamps = stamps_of(r);
                (read_settings(r, Some(started)).map_or_else(Snap::Failed, Snap::Ready), stamps)
            }
        };
        let mut ss = sh.sessions.lock().unwrap();
        if let Some(s) = ss.map.get_mut(&key) {
            (s.repo, s.snap, s.stamps) = (repo, snap, stamps);
        }
        sh.read.notify_all();
    };
    if std::thread::Builder::new().name("publish-read".into()).spawn(work).is_err() {
        // No thread to spare: the session's pushes ask (Pending), nothing is loosened.
    }
}

/// What the settings files say now, after the session (or anything else) changed them: it
/// can only add to what the session changed, never make an address known.
fn merge_changed(start: &Settings, now: &Settings, known: &dyn Fn(&str) -> bool, c: &mut Changes) {
    if start.other != now.other {
        c.rewritten = true;
    }
    for r in &now.rules {
        if !start.rules.contains(r) && !c.rules.contains(r) && c.rules.len() < 100 {
            c.rules.push(r.clone());
        }
    }
    for a in &now.aliases {
        if !start.aliases.contains(a) && !c.aliases.contains(a) && c.aliases.len() < 200 {
            c.aliases.push(a.clone());
        }
    }
    for (name, urls) in &now.remotes {
        let before = start.remotes.iter().find(|(n, _)| n == name).map(|(_, u)| u);
        let last = c.remotes.iter().rev().find(|(n, _)| n == name).map(|(_, t)| t.clone());
        if before != Some(urls) && last != Some(Some(urls.clone())) && c.remotes.len() < 100 {
            c.remotes.push((name.clone(), Some(urls.clone())));
        }
    }
    for v in now.usual.iter().filter(|v| !start.usual.contains(v)) {
        let same = start.remotes.iter().find(|(n, _)| n == v).is_some_and(|(_, u)| now.remotes.iter().any(|(n, w)| n == v && w == u));
        let all_known = now.remotes.iter().find(|(n, _)| n == v).is_some_and(|(_, w)| !w.is_empty() && w.iter().all(|a| known(a)));
        if !same && !all_known {
            c.usual = true;
        }
    }
}

/// After an action ran: if the settings files changed, what they say now is taken in.
fn recheck(sh: &Arc<Shared>, key: &str) {
    let (repo, start, stamps) = {
        let mut ss = sh.sessions.lock().unwrap();
        let Some(s) = ss.map.get_mut(key) else { return };
        let (Some(repo), Snap::Ready(start)) = (&s.repo, &s.snap) else {
            s.checking = false;
            sh.read.notify_all();
            return;
        };
        (repo.clone(), start.clone(), s.stamps.clone())
    };
    let now_stamps = stamps_of(&repo);
    let changed = now_stamps != stamps;
    let now = if changed { read_settings(&repo, None) } else { Ok(start.clone()) };
    let known_list = sh.approved(Some(&repo));
    let known = |a: &str| known_list.iter().any(|k| k == a) || start.remotes.iter().any(|(_, u)| u.iter().any(|x| x == a));
    let mut ss = sh.sessions.lock().unwrap();
    sh.read.notify_all();
    let Some(s) = ss.map.get_mut(key) else { return };
    s.checking = false;
    if !changed {
        return;
    }
    s.stamps = now_stamps;
    match now {
        Ok(now) => merge_changed(&start, &now, &known, &mut s.changes),
        // Changed into something that cannot be read: nothing can be told any more.
        Err(_) => s.changes.rewritten = true,
    }
}

// ---- The adviser ----

struct PublishAdviser;

fn tool_label(id: &str) -> String {
    let n = warden_core::guard::tool_name(id);
    if n.is_empty() { "The AI tool".into() } else { n.to_string() }
}

/// A path written by a tool or a command is one of the repository's settings files.
fn is_settings_file(path: &str, repo: Option<&Repo>) -> bool {
    let p = path.replace('\\', "/").to_lowercase();
    let p = p.trim_end_matches('/');
    p.ends_with(".git/config") || p.ends_with(".git/config.worktree") || p == ".git" || p.ends_with("/.git")
        || repo.is_some_and(|r| r.configs.iter().any(|c| c.to_string_lossy().replace('\\', "/").to_lowercase() == p))
}

/// The folder `git -C <dir>` names is in the session's repository.
fn same_repo(dir: &str, base: Option<&Path>, repo: Option<&Repo>) -> bool {
    if dir == "." {
        return true;
    }
    let (Some(base), Some(repo)) = (base, repo) else { return false };
    let p = crate::guard::real_path(&joined(base, dir));
    mem::inside(&mem::path_key(&p.to_string_lossy()), &repo.key)
}

/// The first `n` reasons in one text, each fixed sentence about what cannot be undone said
/// once, after the last step it is about.
fn joined_reasons(cs: &[Concern], n: usize) -> String {
    let mut shown: Vec<String> = cs.iter().take(n).map(|c| c.reason.clone()).collect();
    for end in [core::CANNOT_UNSEND, core::CANNOT_UNPUBLISH, core::CANNOT_TAKE_OFFLINE, core::CANNOT_UNDO_OUTSIDE, core::CANNOT_UNDO_DATABASE] {
        let last = shown.iter().rposition(|r| r.ends_with(end));
        for (i, r) in shown.iter_mut().enumerate() {
            if Some(i) != last && r.ends_with(end) {
                *r = r[..r.len() - end.len()].trim_end().to_string();
            }
        }
    }
    let mut text = shown.join(" ");
    if cs.len() > n {
        let more = cs.len() - n;
        text.push_str(&format!(" AgentWarden has {more} more reason{} to ask about this command.", if more == 1 { "" } else { "s" }));
    }
    text
}

/// One question's sentence and key from the concerns of one action. The sentence stays
/// within what a question shows of one reason (Guard mode cuts it at 400 characters), so the
/// fixed sentence at its end is never cut off.
fn advice_of(cs: &[Concern]) -> Option<(String, String)> {
    if cs.is_empty() {
        return None;
    }
    let mut n = cs.len().min(SHOWN);
    let mut reason = joined_reasons(cs, n);
    while n > 1 && reason.chars().count() > MAX_REASON {
        n -= 1;
        reason = joined_reasons(cs, n);
    }
    // A yes makes known only the addresses the person was shown: the steps that were only
    // counted are in the key (so the same command is not asked twice) under another name.
    let mut keys: Vec<String> = cs.iter().take(KEYED).enumerate().map(|(i, c)| if i < n { c.key.clone() } else { format!("more-{}", c.key) }).collect();
    // A yes covers this command and not another one that only begins like it.
    if cs.len() > KEYED {
        let rest: Vec<&str> = cs[KEYED..].iter().map(|c| c.key.as_str()).collect();
        keys.push(format!("rest-{}", &warden_core::memory::sha256_hex(rest.join("\n").as_bytes())[..16]));
    }
    Some((reason, keys.join("+")))
}

/// Whether a command may hold steps: it has some without the project's aliases, or runs git.
fn may_have_steps(command: &str, tool: &str) -> bool {
    !core::steps(command, tool).is_empty() || command.to_ascii_lowercase().contains("git")
}

/// The concerns of one command in one session (Guard mode or a sandbox), with what the
/// session changed taken in. `writes_settings`: the command writes a settings file itself.
/// `base`: the folder the command runs in (a push from a folder outside the repository is
/// another folder's push).
fn judge_command(sh: &Arc<Shared>, key: &str, tool: &str, command: &str, label: &str, writes_settings: bool, base: Option<&Path>) -> Vec<Concern> {
    if !may_have_steps(command, tool) && !writes_settings {
        return vec![];
    }
    let mut ss = sh.sessions.lock().unwrap();
    // The start read takes milliseconds; the first command can come sooner. So can the next
    // command after one that changed the settings, while they are looked at again.
    let deadline = std::time::Instant::now() + WAIT_FOR_READ;
    while ss.map.get(key).is_some_and(|s| matches!(s.snap, Snap::Pending) || s.checking) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        ss = sh.read.wait_timeout(ss, left).unwrap().0;
    }
    ss.n += 1;
    let used = ss.n;
    // Pushed out by many later sessions: what it changed is gone, so nothing is known any
    // more and its pushes ask.
    if !ss.map.contains_key(key) {
        ss.put(key, Sess { repo: None, snap: Snap::Failed(Unchecked::Forgotten), changes: Changes::default(), stamps: vec![], checking: false, used });
    }
    let Some(s) = ss.map.get_mut(key) else { return vec![] };
    s.used = used;
    if writes_settings {
        s.changes.rewritten = true;
    }
    let mut aliases = match &s.snap {
        Snap::Ready(st) => st.aliases.clone(),
        _ => vec![],
    };
    aliases.extend(s.changes.aliases.iter().cloned());
    let cwd = base.map(|b| b.to_string_lossy().into_owned()).unwrap_or_default();
    let mut steps = core::steps_with(command, tool, &aliases, &cwd);
    if steps.is_empty() {
        return vec![];
    }
    let repo = s.repo.clone();
    // The command runs outside the repository (the AI tool's shell went elsewhere): its git
    // steps are another folder's.
    if let (Some(b), Some(r)) = (base, &repo) {
        let at = crate::guard::real_path(b);
        if !mem::inside(&mem::path_key(&at.to_string_lossy()), &r.key) {
            for st in steps.iter_mut().filter(|st| matches!(st.kind, core::Kind::Push | core::Kind::ForcePush | core::Kind::DeleteRemoteBranch | core::Kind::Retarget | core::Kind::Rules | core::Kind::Alias)) {
                let here = b.to_string_lossy().into_owned();
                st.other_repo = Some(match st.other_repo.take() {
                    Some(o) => joined(b, &o).to_string_lossy().into_owned(),
                    None => here,
                });
            }
        }
    }
    let approved = sh.approved(repo.as_ref());
    let (remotes, rules) = match &s.snap {
        Snap::Ready(st) if st.rewrites => (Err(Unchecked::Rewritten), st.rules.clone()),
        Snap::Ready(st) => (Ok(st.remotes.as_slice()), st.rules.clone()),
        Snap::Pending => (Err(Unchecked::Pending), vec![]),
        Snap::Failed(u) => (Err(*u), vec![]),
    };
    let same = |d: &str| same_repo(d, base, repo.as_ref());
    let k = Known { remotes, approved: &approved, rules: &rules, changes: &s.changes, same_project: &same };
    let mut next = Changes::default();
    let cs = core::concerns(&steps, &k, label, &mut next);
    // Recorded before the command runs, also when the person then says no: a remote that
    // may lead elsewhere is never known again in this session.
    s.changes = next;
    cs
}

/// Whether a command announces a write to a settings file (`echo … >> .git/config`).
fn command_writes_settings(app: &AppRef, s: &SessionView, a: &Action, repo: Option<&Repo>) -> bool {
    let ActionKind::Shell { command } = &a.kind else { return false };
    if !command.to_ascii_lowercase().contains("config") && !command.contains(".git") {
        return false;
    }
    let cfg = crate::guard::settings(app);
    let ctx = crate::guard::context_in(app, false, vec![], s.cwd.as_deref());
    let mut a = a.clone();
    if a.cwd.is_none() {
        a.cwd = s.project.clone();
    }
    warden_core::guard::announced_changes(&a, &cfg, &ctx).iter().any(|c| is_settings_file(&c.path.to_string_lossy(), repo) || is_settings_file(&crate::guard::real_path(&c.named).to_string_lossy(), repo))
}

impl Adviser for PublishAdviser {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn session_started(&self, app: &AppRef, s: &SessionView) {
        if s.origin != Origin::Guard {
            return;
        }
        let Some(sh) = shared(app) else { return };
        if s.lab {
            sh.sessions.lock().unwrap().tests.insert(s.key.clone());
        }
        // A folder reached through a link is no `project` to the other parts; its repository is
        // looked up by its real name (`find_repo`).
        begin(&sh, &s.key, s.project.clone().or_else(|| s.cwd.clone()), started_of(app, &s.key));
    }

    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        if s.origin != Origin::Guard || fixed.rule == Rule::Block {
            return None;
        }
        let sh = shared(app)?;
        let repo = || sh.sessions.lock().unwrap().map.get(&s.key).and_then(|x| x.repo.clone());
        match &a.kind {
            // A file tool writing the settings: nothing they say can be relied on any more.
            ActionKind::Write { paths } | ActionKind::Delete { paths } => {
                let r = repo();
                if paths.iter().any(|p| is_settings_file(p, r.as_ref())) {
                    if let Some(x) = sh.sessions.lock().unwrap().map.get_mut(&s.key) {
                        x.changes.rewritten = true;
                    }
                }
                None
            }
            ActionKind::Shell { command } => {
                let writes = command_writes_settings(app, s, a, repo().as_ref());
                let base = a.cwd.as_deref().or(s.project.as_deref());
                let cs = judge_command(&sh, &s.key, &a.tool, command, &tool_label(&s.tool_id), writes, base);
                let (reason, key) = advice_of(&cs)?;
                Some(Advice { source: SOURCE, floor: Rule::Ask, reason, key, evidence_seq: vec![] })
            }
            _ => None,
        }
    }

    fn observed(&self, app: &AppRef, s: &SessionView, a: &Action, _output: &str, _scan: Option<&warden_core::inject::Scan>) {
        if s.origin != Origin::Guard || !matches!(a.kind, ActionKind::Shell { .. } | ActionKind::Write { .. } | ActionKind::Delete { .. }) {
            return;
        }
        let Some(sh) = shared(app) else { return };
        {
            let mut ss = sh.sessions.lock().unwrap();
            let Some(x) = ss.map.get_mut(&s.key) else { return };
            if x.checking || !matches!(x.snap, Snap::Ready(_)) {
                return;
            }
            x.checking = true;
        }
        let key = s.key.clone();
        if std::thread::Builder::new().name("publish-recheck".into()).spawn(move || recheck(&sh, &key)).is_err() {
            // Checked after the next action instead.
        }
    }

    /// Nothing of a security test is kept. (A session of the person's stays: the tool may go
    /// on with it, and what it changed still counts then.)
    fn session_ended(&self, app: &AppRef, s: &SessionView) {
        let Some(sh) = shared(app).filter(|_| s.lab) else { return };
        let mut ss = sh.sessions.lock().unwrap();
        ss.map.remove(&s.key);
        ss.tests.remove(&s.key);
    }
}

// ---- What the person said yes to ----

/// The audit log's guard checks: a yes to this adviser's question makes its addresses known
/// for the project. Only the daemon's own records count; the addresses are checked again.
/// "Decided by you" alone is not a yes: a no is recorded with the same word.
fn on_event(app: &AppRef, ev: &Event) {
    if ev.action != "guard.check" || ev.source != "daemon" || ev.result != "ok" {
        return;
    }
    let d = &ev.details;
    let is = |field: &str, word: &str| d.get(field).and_then(Value::as_str) == Some(word);
    if !is("decided_by", "you") || !is("rule", "allow") {
        return;
    }
    let mut addrs: Vec<String> = vec![];
    for a in d.get("advice").and_then(Value::as_array).into_iter().flatten() {
        if a.get("source").and_then(Value::as_str) == Some(SOURCE) {
            addrs.extend(core::approved_addresses(a.get("key").and_then(Value::as_str).unwrap_or("")));
        }
    }
    if addrs.is_empty() {
        return;
    }
    let Some(sh) = shared(app) else { return };
    let session = d.get("session").and_then(Value::as_str).unwrap_or("");
    let repo = sh.sessions.lock().unwrap().map.get(session).and_then(|s| s.repo.clone());
    let repo = repo.or_else(|| d.get("cwd").and_then(Value::as_str).map(PathBuf::from).and_then(|p| find_repo(&p)));
    if let Some(r) = repo {
        learn(app, &sh, &r, &addrs, "guard");
    }
}

fn learn(app: &AppRef, sh: &Arc<Shared>, repo: &Repo, addrs: &[String], from: &str) {
    let now = warden_core::now_rfc3339();
    let folder = core::folder_shown(&repo.top.to_string_lossy());
    let mut added = vec![];
    {
        let mut k = sh.known.lock().unwrap();
        let i = match k.projects.iter().position(|p| p.key == repo.key) {
            Some(i) => i,
            None => {
                if k.projects.len() >= MAX_PROJECTS {
                    // The project used longest ago makes room.
                    if let Some(old) = k.projects.iter().enumerate().min_by(|a, b| a.1.last.cmp(&b.1.last)).map(|(i, _)| i) {
                        k.projects.remove(old);
                    }
                }
                k.projects.push(KnownProject { key: repo.key.clone(), folder: folder.clone(), destinations: vec![], last: now.clone() });
                k.projects.len() - 1
            }
        };
        let p = &mut k.projects[i];
        p.last = now.clone();
        for a in addrs {
            if p.destinations.iter().any(|d| &d.address == a) {
                continue;
            }
            if p.destinations.len() >= MAX_DESTINATIONS {
                p.destinations.remove(0);
            }
            p.destinations.push(KnownDest { address: a.clone(), added: now.clone(), from: from.into() });
            added.push(a.clone());
        }
    }
    if added.is_empty() {
        return;
    }
    save(app, sh);
    for a in added {
        app.record(Draft::new("publish", "publish.learned", "daemon").resource(folder.clone()).details(json!({ "destination": a, "shown": core::address_shown(&a), "from": from })));
    }
}

fn save(app: &AppRef, sh: &Arc<Shared>) {
    let k = sh.known.lock().unwrap().clone();
    if let Err(e) = crate::follow::save(&sh.file, &k) {
        eprintln!("publish: could not save the known destinations: {e:#}");
        app.record(Draft::new("publish", "publish.not_saved", "daemon").details(json!({ "error": core::shown(&format!("{e:#}")) })));
    }
}

// ---- Sandboxed Claude Code (agents.rs) ----

/// What [`in_sandbox`] found in a sandboxed command: the sentence to put first in the
/// approval, and what a yes makes known.
pub struct SandboxNote {
    pub line: String,
    addresses: Vec<String>,
    repo: Option<Repo>,
}

/// Sandboxed Claude Code's command: what it would send away or do outside this PC, compared
/// with the project's settings when the sandbox was created (`created`, RFC 3339).
pub fn in_sandbox(app: &AppRef, sandbox_id: &str, created: &str, tool: &str, command: &str) -> Option<SandboxNote> {
    // (Without a project the drive shows the sandbox's own workspace: no settings of the person there.)
    let own = app.sandboxes.read().unwrap().get(sandbox_id).is_some_and(|s| s.meta.read().unwrap().agent.project.is_none());
    let project = crate::agents::project_drive(sandbox_id).map(|(_, p)| p).filter(|_| !own);
    sandbox_check(app, sandbox_id, created, project, tool, command)
}

fn sandbox_check(app: &AppRef, sandbox_id: &str, created: &str, project: Option<PathBuf>, tool: &str, command: &str) -> Option<SandboxNote> {
    let sh = shared(app)?;
    if !may_have_steps(command, tool) {
        return None;
    }
    let key = format!("sandbox:{sandbox_id}");
    let started = chrono::DateTime::parse_from_rfc3339(created).ok().map(SystemTime::from).unwrap_or_else(SystemTime::now);
    let first = !sh.sessions.lock().unwrap().map.contains_key(&key);
    if first {
        begin(&sh, &key, project, started);
    } else {
        // No hook after the command here: the files are looked at before the next one.
        let ready = {
            let mut ss = sh.sessions.lock().unwrap();
            ss.map.get_mut(&key).is_some_and(|x| matches!(x.snap, Snap::Ready(_)) && !std::mem::replace(&mut x.checking, true))
        };
        if ready {
            recheck(&sh, &key);
        }
    }
    let cs = judge_command(&sh, &key, tool, command, "Claude Code in the sandbox", false, None);
    let (line, k) = advice_of(&cs)?;
    let repo = sh.sessions.lock().unwrap().map.get(&key).and_then(|s| s.repo.clone());
    Some(SandboxNote { line, addresses: core::approved_addresses(&k), repo })
}

/// The person allowed a sandboxed command [`in_sandbox`] asked about.
pub fn sandbox_said_yes(app: &AppRef, note: &SandboxNote) {
    let (Some(sh), Some(repo)) = (shared(app), &note.repo) else { return };
    if !note.addresses.is_empty() {
        learn(app, &sh, repo, &note.addresses, "sandbox");
    }
}

// ---- Settings page ----

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn refuse(code: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg })))
}

fn listing(sh: &Shared) -> Value {
    let k = sh.known.lock().unwrap();
    let mut projects: Vec<&KnownProject> = k.projects.iter().filter(|p| !p.destinations.is_empty()).collect();
    projects.sort_by(|a, b| b.last.cmp(&a.last));
    json!({
        "projects": projects.iter().map(|p| json!({
            "key": p.key, "folder": p.folder, "last": p.last,
            "destinations": p.destinations.iter().map(|d| json!({ "address": d.address, "shown": core::address_shown(&d.address), "added": d.added, "from": d.from })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "max_projects": MAX_PROJECTS, "max_destinations": MAX_DESTINATIONS, "forgotten": k.forgotten,
    })
}

async fn list(State(app): State<AppRef>) -> ApiResult {
    let sh = shared(&app).ok_or_else(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "The publish guard is not running."))?;
    Ok(Json(listing(&sh)))
}

#[derive(Deserialize)]
struct ForgetReq {
    project: String,
    /// One destination; without it, every destination of the project.
    #[serde(default)]
    address: Option<String>,
}

fn forget_in(app: &AppRef, sh: &Arc<Shared>, b: &ForgetReq) -> Result<usize, &'static str> {
    let (removed, folder) = {
        let mut k = sh.known.lock().unwrap();
        let Some(i) = k.projects.iter().position(|p| p.key == b.project) else { return Err("This project has no destinations you said yes to.") };
        let p = &mut k.projects[i];
        let before = p.destinations.len();
        match &b.address {
            Some(a) => p.destinations.retain(|d| &d.address != a),
            None => p.destinations.clear(),
        }
        let removed = before - p.destinations.len();
        let folder = p.folder.clone();
        if p.destinations.is_empty() {
            k.projects.remove(i);
        }
        (removed, folder)
    };
    if removed == 0 {
        return Err("That destination is not in the list.");
    }
    save(app, sh);
    let address = b.address.as_deref().map(core::shown);
    app.record(Draft::new("publish", "publish.forgotten", "user").resource(folder).details(json!({ "destination": address, "removed": removed })));
    Ok(removed)
}

async fn forget(State(app): State<AppRef>, Json(b): Json<ForgetReq>) -> ApiResult {
    let sh = shared(&app).ok_or_else(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "The publish guard is not running."))?;
    let removed = forget_in(&app, &sh, &b).map_err(|m| refuse(StatusCode::NOT_FOUND, m))?;
    Ok(Json(json!({ "removed": removed })))
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/publish", get(list)).route("/api/publish/forget", post(forget))
}

#[cfg(test)]
mod tests;
