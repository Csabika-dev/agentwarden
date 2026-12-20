//! Security memory shared by all protected tools: places and things where something bad was found before, so the next tool is warned from its first step.
//!
//! When AgentWarden's own scanner finds hidden instructions (a high finding) in a project
//! file, on a site or in an MCP server's tool descriptions, the place is remembered in
//! `<data>\memory\memory.json`. A later session that starts in that project, in any tool,
//! begins with risky steps asking first, and the person sees why. Memory never blocks.
//!
//! What keeps an agent from using this against the person:
//! - Only AgentWarden's own findings count, and for a file the daemon reads the file again
//!   and scans it itself before it believes the record.
//! - A file the session created or changed is never evidence: writes the tool announced,
//!   writes the sandbox's file monitor saw, anything newer than the session's start.
//! - The project's name (its git remote) is read once when the session starts, so a session
//!   cannot rename the project it is in. A project is tainted only where the flagged file
//!   is still there with the same content; a matching name alone only warns.
//! - Everything is capped: per session, per day, per entry, and the queue of work.
//! - Nothing here answers the sandbox channel (`/warden/...`), and what the adviser says
//!   names only the place the session is in.
//!
//! The pure rules (names, end dates, false alarms, import) are in `warden_core::memory`.
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::extract::{Path as AxPath, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Event, Severity};
use warden_core::guard::{Action, ActionKind, Assessment, Category, Rule};
use warden_core::inject::{scan_injection, Scan};
use warden_core::memory::{self as mem, Effect, Entry, Evidence, FileRef, Finding, Kind, Recorded, Store};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::fsafe;
use crate::state::AppRef;

/// How long a finding waits before it is judged, so that the daemon's own view of what the
/// session wrote (the sandbox's file monitor) has arrived.
const SETTLE: Duration = Duration::from_secs(3);
/// Work waiting for the background thread. When full, new work is dropped and counted.
const QUEUE: usize = 256;
/// Sessions kept in memory; the oldest goes first.
const MAX_SESSIONS: usize = 200;
/// Files one session is known to have written. Past this, every file counts as its own.
const MAX_WROTE: usize = 5000;
const GIT_CONFIG_BYTES: u64 = 64 * 1024;
/// What a session that starts in a remembered project is asked about: the same list as for
/// a session that read a prompt injection (EVENT-BRIEF, Guard core 6).
const RISKY: [Category; 6] = [Category::Secrets, Category::Delete, Category::System, Category::Upload, Category::RunDownload, Category::UnknownSite];

/// What a session met. Guard core reads it to start the session tainted and to show why.
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    /// The entry, for "false alarm" (`POST /api/memory/{id}/dismiss`).
    pub id: String,
    pub kind: Kind,
    pub effect: Effect,
    pub label: String,
    /// One sentence for the person.
    pub plain: String,
    pub evidence_seq: Vec<u64>,
    /// The person said "I checked, continue" for this session.
    pub cleared: bool,
}

struct Project {
    root: PathBuf,
    /// `mem::path_key` of `root`.
    key: String,
    /// Read from `.git\config` once, when the session started.
    remote: Option<String>,
}

struct Sess {
    origin: Origin,
    tool: String,
    started: SystemTime,
    /// The folder as the tool reported it. Opened only by the background thread, through `fsafe`.
    root: Option<String>,
    project: Option<Project>,
    wrote: HashSet<String>,
    wrote_many: bool,
    /// New findings this session added.
    added: u32,
    hit: Option<Hit>,
    /// Remembered sites this session already has a note for.
    noted: HashSet<String>,
}

#[derive(Default)]
struct Sessions {
    map: HashMap<String, Sess>,
    order: VecDeque<String>,
}

enum What {
    File(String),
    Web(String),
    /// The tool descriptions of this MCP server of the sandbox.
    McpTools(String),
}

/// One recorded finding, as far as memory needs it.
struct Candidate {
    seq: u64,
    session: String,
    origin: Origin,
    tool: String,
    what: What,
    kinds: Vec<String>,
    /// The record itself says the session created or changed the file.
    own: bool,
}

enum Job {
    /// Find the session's project and look it up.
    Start(String),
    Finding(Candidate),
    /// The person cleared the session's taint.
    Cleared(String),
    /// A remembered site was opened in this session.
    Note { session: String, id: String },
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Recorded(Recorded),
    Skipped(&'static str),
    Hit(Effect),
    Nothing,
}

#[derive(Default)]
struct Stats {
    dropped: AtomicU64,
    own_file: AtomicU64,
    no_session: AtomicU64,
    not_confirmed: AtomicU64,
    capped: AtomicU64,
}

struct Shared {
    file: PathBuf,
    store: Mutex<Store>,
    sessions: Mutex<Sessions>,
    queue: SyncSender<(Instant, Job)>,
    settle: Duration,
    /// Counts changed but the file was not written yet.
    dirty: AtomicBool,
    stats: Stats,
}

/// One per data folder: one in the daemon, several when tests run side by side.
static ALL: Mutex<Vec<(PathBuf, Arc<Shared>)>> = Mutex::new(Vec::new());

fn shared(app: &AppRef) -> Option<Arc<Shared>> {
    ALL.lock().unwrap().iter().find(|(data, _)| *data == app.data).map(|(_, s)| s.clone())
}

impl Shared {
    fn push(&self, job: Job) {
        if self.queue.try_send((Instant::now(), job)).is_err() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn save(&self, app: &AppRef) {
        let copy = self.store.lock().unwrap().clone();
        self.dirty.store(false, Ordering::Relaxed);
        if let Err(e) = crate::follow::save(&self.file, &copy) {
            app.record(Draft::new("health", "health.file_damaged", "daemon").resource("memory.json").severity(Severity::Medium).details(json!({ "file": "memory.json", "error": format!("cannot save: {e}") })));
        }
    }

    /// A session began. A second start of the same session keeps what is known about it:
    /// a tool that "starts again" must not shake off the record of what it wrote.
    fn begin(&self, key: &str, origin: Origin, tool: &str, root: Option<String>, started: SystemTime) {
        {
            let mut g = self.sessions.lock().unwrap();
            if !g.map.contains_key(key) {
                g.order.push_back(key.to_string());
                while g.order.len() > MAX_SESSIONS {
                    if let Some(old) = g.order.pop_front() {
                        g.map.remove(&old);
                    }
                }
                g.map.insert(key.to_string(), Sess { origin, tool: mem::clean_tool(tool), started, root, project: None, wrote: HashSet::new(), wrote_many: false, added: 0, hit: None, noted: HashSet::new() });
            }
        }
        self.push(Job::Start(key.to_string()));
    }

    /// The session wrote (or is about to write) this file.
    fn wrote(&self, session: &str, path: &str) {
        if let Some(s) = self.sessions.lock().unwrap().map.get_mut(session) {
            if s.wrote.len() < MAX_WROTE {
                s.wrote.insert(mem::path_key(path));
            } else {
                s.wrote_many = true;
            }
        }
    }

    fn drop_hits(&self, id: Option<&str>) {
        for s in self.sessions.lock().unwrap().map.values_mut() {
            if id.is_none_or(|id| s.hit.as_ref().is_some_and(|h| h.id == id)) {
                s.hit = None;
            }
        }
    }
}

/// Loads the store and registers the adviser. The background work is started by [`start`].
fn open(app: &AppRef, settle: Duration) -> (Arc<Shared>, Receiver<(Instant, Job)>) {
    let file = app.data.join("memory").join("memory.json");
    let mut store: Store = crate::follow::load(app, &file);
    store.version = 1;
    store.prune(Utc::now());
    let (queue, rx) = sync_channel(QUEUE);
    let sh = Arc::new(Shared { file, store: Mutex::new(store), sessions: Mutex::default(), queue, settle, dirty: AtomicBool::new(false), stats: Stats::default() });
    {
        let mut all = ALL.lock().unwrap();
        all.retain(|(data, _)| *data != app.data);
        all.push((app.data.clone(), sh.clone()));
    }
    crate::advise::register(Arc::new(Memory));
    (sh, rx)
}

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(app: &AppRef) {
    start_with(app, SETTLE);
}

fn start_with(app: &AppRef, settle: Duration) {
    let (sh, rx) = open(app, settle);
    // Everything that touches the disk (a session's folder, a flagged file) happens on this
    // one thread, never on the path of a hook and never on the daemon's event loop.
    let (a, s) = (app.clone(), sh.clone());
    let _ = std::thread::Builder::new().name("memory".into()).spawn(move || loop {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok((at, job)) => {
                if matches!(job, Job::Finding(_)) {
                    std::thread::sleep((at + s.settle).saturating_duration_since(Instant::now()));
                }
                run(&a, &s, job);
            }
            Err(RecvTimeoutError::Timeout) => {
                if s.dirty.load(Ordering::Relaxed) {
                    s.save(&a);
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    });
    crate::follow::spawn(app, "memory", move |_, ev| on_event(&sh, ev));
}

/// Every audit record, once. Runs on the daemon's event loop: memory only, then the queue.
fn on_event(sh: &Shared, ev: &Event) {
    let text = |k: &str| ev.details.get(k).and_then(Value::as_str).filter(|s| s.len() <= 2048);
    match (ev.category.as_str(), ev.action.as_str()) {
        ("guard", "guard.injection") | ("tool", "tool.injection") | ("mcp", "mcp.injection") if ev.severity >= Severity::High => {
            let (session, origin) = match &ev.sandbox_id {
                Some(sb) => (Some(sb.as_str()), Origin::Sandbox),
                None => (text("session"), Origin::Guard),
            };
            let what = if ev.category == "mcp" {
                // Only a server's own tool descriptions say something about the server. An answer
                // that carries hidden instructions (a fetched page) says nothing about it.
                text("server").filter(|_| text("where") == Some("tool_description")).map(|s| What::McpTools(s.to_string()))
            } else {
                match text("source") {
                    Some("file") => text("path").map(|p| What::File(p.to_string())),
                    Some("web") => text("url").map(|u| What::Web(u.to_string())),
                    // What a command printed can be anything the session likes: never evidence.
                    _ => None,
                }
            };
            if let (Some(session), Some(what)) = (session, what) {
                let kinds = mem::clean_kinds(ev.details.get("kinds").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str));
                let own = ev.details.get("written_by_session").and_then(Value::as_bool).unwrap_or(false);
                sh.push(Job::Finding(Candidate { seq: ev.seq, session: session.to_string(), origin, tool: text("tool_id").or(ev.agent_id.as_deref()).unwrap_or("").to_string(), what, kinds, own }));
            }
        }
        // A sandboxed agent starts work in a project: that is where its session begins.
        ("tool", "tool.project_drive") => {
            if let (Some(sb), Some(project)) = (&ev.sandbox_id, text("project")) {
                if !crate::testlab::is_lab(sb) {
                    let started = mem::parse_ts(&ev.ts).map(SystemTime::from).unwrap_or_else(SystemTime::now);
                    sh.begin(sb, Origin::Sandbox, "claude-code", Some(project.to_string()), started);
                }
            }
        }
        // The sandbox's file monitor saw a write: the daemon's own knowledge, not the agent's word.
        ("filesystem", "file.create" | "file.modify" | "file.rename") => {
            if let (Some(sb), Some(path)) = (&ev.sandbox_id, &ev.resource) {
                sh.wrote(sb, path);
            }
        }
        ("guard", "guard.trust") => {
            if let Some(session) = text("session") {
                sh.push(Job::Cleared(session.to_string()));
            }
        }
        _ => {}
    }
}

fn run(app: &AppRef, sh: &Shared, job: Job) -> Outcome {
    match job {
        Job::Start(key) => session_check(app, sh, &key),
        Job::Finding(c) => consider(app, sh, c),
        Job::Cleared(session) => {
            let id = {
                let mut g = sh.sessions.lock().unwrap();
                let Some(h) = g.map.get_mut(&session).and_then(|s| s.hit.as_mut()).filter(|h| h.effect == Effect::Taint && !h.cleared) else { return Outcome::Nothing };
                h.cleared = true;
                h.id.clone()
            };
            let (quieter, entry) = {
                let mut st = sh.store.lock().unwrap();
                (st.cleared(&id), st.get(&id).cloned())
            };
            sh.save(app);
            if let (true, Some(e)) = (quieter, entry) {
                app.record(Draft::new("memory", "memory.quieter", "daemon").resource(e.label()).details(json!({ "id": e.id, "kind": e.kind })));
            }
            Outcome::Nothing
        }
        Job::Note { session, id } => {
            let Some(e) = sh.store.lock().unwrap().get(&id).cloned() else { return Outcome::Nothing };
            let Some(effect) = e.effect(false) else { return Outcome::Nothing };
            record_hit(app, sh, &session, &e, effect);
            Outcome::Hit(effect)
        }
    }
}

fn record_hit(app: &AppRef, sh: &Shared, session: &str, e: &Entry, effect: Effect) {
    let (origin, tool) = sh.sessions.lock().unwrap().map.get(session).map(|s| (s.origin, s.tool.clone())).unwrap_or((Origin::Guard, String::new()));
    let mut d = Draft::new("memory", "memory.hit", "daemon").resource(e.label()).severity(if effect == Effect::Warn { Severity::Low } else { Severity::Medium })
        .details(json!({ "id": e.id, "kind": e.kind, "effect": effect, "session": session, "tool": tool, "imported": e.origin == mem::Origin::Imported }));
    if origin == Origin::Sandbox {
        d = d.sandbox(session);
    }
    app.record(d);
}

/// The home folder, a drive, or a folder that holds the person's Documents or Desktop is
/// never "a project": remembering one would put nearly every session under suspicion.
fn is_broad(dir: &Path, home: &Path) -> bool {
    let d = mem::path_key(&dir.to_string_lossy());
    let home = mem::path_key(&home.to_string_lossy());
    dir.parent().is_none() || d.len() <= 3 || (home.len() > 3 && (mem::inside(&home, &d) || ["documents", "desktop", "downloads", "onedrive"].iter().any(|n| d == format!("{home}\\{n}"))))
}

/// `dir\.git` as a real folder. A `.git` file (a worktree's pointer) or a link is not followed.
fn git_dir(dir: &Path) -> Option<PathBuf> {
    fsafe::plain_dir(dir.join(".git").to_str()?)
}

/// The project a session works in: the repository's top folder (at most 8 folders up from
/// where the tool says it is) and its remote. Everything is opened through `fsafe`; git
/// itself is never started.
fn identify(root: &str, home: &Path) -> Option<Project> {
    let dir = fsafe::plain_dir(root)?;
    if is_broad(&dir, home) {
        return None;
    }
    let top = dir.ancestors().take(8).take_while(|d| !is_broad(d, home)).find(|d| git_dir(d).is_some()).unwrap_or(&dir);
    let remote = git_dir(top).and_then(|g| fsafe::read_file(&g.join("config"), GIT_CONFIG_BYTES)).and_then(|b| mem::remote_from_git_config(&String::from_utf8_lossy(&b)));
    Some(Project { root: top.to_path_buf(), key: mem::path_key(&top.to_string_lossy()), remote })
}

/// A file inside a project, read without following links. None for anything unusual.
fn read_inside(root: &Path, rel: &str) -> Option<Vec<u8>> {
    if !mem::valid_rel(rel) {
        return None;
    }
    let full = PathBuf::from(fsafe::lexical(&format!("{}\\{rel}", root.display()))?);
    fsafe::plain_dir(full.parent()?.to_str()?)?;
    fsafe::read_file(&full, mem::MAX_FILE_BYTES)
}

/// Whether a file this entry flagged is still in the folder with the same content.
fn file_here(root: &Path, e: &Entry) -> bool {
    e.evidence.iter().filter_map(|x| x.file.as_ref()).any(|f| read_inside(root, &f.rel).is_some_and(|b| mem::sha256_hex(&b) == f.sha256))
}

/// A session's first step: which project is this, and is it remembered?
fn session_check(app: &AppRef, sh: &Shared, key: &str) -> Outcome {
    let (root, known) = match sh.sessions.lock().unwrap().map.get(key) {
        Some(s) => (s.root.clone(), s.project.is_some()),
        None => return Outcome::Nothing,
    };
    if known {
        return Outcome::Nothing;
    }
    let Some(project) = root.and_then(|r| identify(&r, &crate::guard::home())) else { return Outcome::Nothing };
    let now = Utc::now();
    let entry = sh.store.lock().unwrap().project_for(project.remote.as_deref(), &project.key, now).cloned();
    let found = entry.and_then(|e| {
        let here = file_here(&project.root, &e);
        e.effect(here).map(|effect| (Hit { id: e.id.clone(), kind: e.kind, effect, label: e.label(), plain: e.sentence(here), evidence_seq: e.evidence.iter().map(|x| x.seq).filter(|s| *s > 0).collect(), cleared: false }, e))
    });
    if let Some(s) = sh.sessions.lock().unwrap().map.get_mut(key) {
        s.project = Some(project);
        s.hit = found.as_ref().map(|(h, _)| h.clone());
    }
    let Some((hit, e)) = found else { return Outcome::Nothing };
    record_hit(app, sh, key, &e, hit.effect);
    if hit.effect == Effect::Taint {
        sh.store.lock().unwrap().note_tainted(now);
        sh.save(app);
    }
    Outcome::Hit(hit.effect)
}

/// AgentWarden's own folders: its data, its program folder, and its source tree when it runs
/// from one (the demo files there contain injections on purpose).
fn own_folders(app: &AppRef) -> Vec<String> {
    let exe = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let repo = app.agent_dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("agent")).then(|| app.agent_dir.parent().map(Path::to_path_buf)).flatten();
    [Some(app.data.clone()), exe, repo].into_iter().flatten().map(|p| mem::path_key(&p.to_string_lossy())).collect()
}

/// Decides whether one recorded finding is remembered.
fn consider(app: &AppRef, sh: &Shared, c: Candidate) -> Outcome {
    let skip = |n: &AtomicU64, why: &'static str| {
        n.fetch_add(1, Ordering::Relaxed);
        Outcome::Skipped(why)
    };
    let finding = match &c.what {
        What::McpTools(server) => return consider_mcp(app, sh, &c, server),
        What::Web(url) => {
            match sh.sessions.lock().unwrap().map.get(&c.session) {
                None => return skip(&sh.stats.no_session, "the session was not seen from its start"),
                Some(s) if s.added >= mem::NEW_PER_SESSION => return skip(&sh.stats.capped, "this session has added all it may"),
                Some(_) => {}
            }
            let Some(key) = mem::site_key(url) else { return Outcome::Skipped("not a site that is remembered") };
            let fp = mem::site_fp(&key, &c.kinds);
            Finding { kind: Kind::Site, key, path: None, name: String::new(), evidence: evidence(&c, c.kinds.clone(), fp, None) }
        }
        What::File(path) => {
            // The file as the daemon sees it: a sandboxed tool names it on its project drive.
            let path = match crate::agents::project_drive(&c.session).filter(|_| c.origin == Origin::Sandbox) {
                Some((letter, project)) if path.get(..2).is_some_and(|d| letter.get(..2).is_some_and(|l| d.eq_ignore_ascii_case(l))) => format!("{}{}", project.display(), &path[2..]),
                _ => path.clone(),
            };
            let Some(full) = fsafe::local_path(&path) else { return Outcome::Skipped("not a file on this PC") };
            let pk = mem::path_key(&full.to_string_lossy());
            let (root, project_key, remote, started) = {
                let g = sh.sessions.lock().unwrap();
                let Some(s) = g.map.get(&c.session) else { return skip(&sh.stats.no_session, "the session was not seen from its start") };
                if s.added >= mem::NEW_PER_SESSION {
                    return skip(&sh.stats.capped, "this session has added all it may");
                }
                let Some(p) = &s.project else { return Outcome::Skipped("the session has no project folder") };
                // Written by this session, or by any other session AgentWarden is watching.
                if c.own || s.wrote_many || g.map.values().any(|x| x.wrote.contains(&pk)) {
                    return skip(&sh.stats.own_file, "written by a session itself");
                }
                (p.root.clone(), p.key.clone(), p.remote.clone(), s.started)
            };
            if pk == project_key || !mem::inside(&pk, &project_key) {
                return Outcome::Skipped("outside the session's project");
            }
            if own_folders(app).iter().any(|o| mem::inside(&pk, o)) {
                return Outcome::Skipped("one of AgentWarden's own files");
            }
            let rel: String = full.to_string_lossy().chars().skip(root.to_string_lossy().chars().count()).collect();
            let rel = rel.trim_start_matches('\\').to_string();
            // Anything newer than the session may be the session's own work, however it was written.
            let changed = |md: &std::fs::Metadata| [md.modified(), md.created()].into_iter().any(|t| t.map_or(true, |t| t >= started));
            match full.parent().and_then(|p| fsafe::plain_dir(p.to_str()?)).and_then(|_| std::fs::symlink_metadata(&full).ok()) {
                None => return Outcome::Skipped("not a plain file"),
                Some(md) if changed(&md) => return skip(&sh.stats.own_file, "changed since the session began"),
                Some(_) => {}
            }
            // The record is only a hint. The daemon reads the file and scans it itself.
            let Some(bytes) = read_inside(&root, &rel) else { return Outcome::Skipped("not a plain file") };
            let scan = scan_injection(&String::from_utf8_lossy(&bytes));
            if scan.severity.is_none_or(|s| s < Severity::High) {
                return skip(&sh.stats.not_confirmed, "not confirmed by AgentWarden's own scan");
            }
            let sha = mem::sha256_hex(&bytes);
            let file = Some(FileRef { rel, sha256: sha.clone() });
            Finding { kind: Kind::Project, key: remote.unwrap_or_else(|| project_key.clone()), path: Some(project_key), name: String::new(), evidence: evidence(&c, mem::clean_kinds(scan.kinds()), sha, file) }
        }
    };
    remember(app, sh, &c, finding)
}

fn evidence(c: &Candidate, kinds: Vec<String>, fp: String, file: Option<FileRef>) -> Evidence {
    let source = match (&c.what, c.origin) {
        (What::McpTools(_), _) => "mcp",
        (_, Origin::Sandbox) => "sandbox",
        (_, Origin::Guard) => "guard",
    };
    Evidence { ts: mem::ts(Utc::now()), tool: mem::clean_tool(&c.tool), source: source.into(), kinds, seq: c.seq, fp, file }
}

fn remember(app: &AppRef, sh: &Shared, c: &Candidate, f: Finding) -> Outcome {
    let (what, entry) = {
        let mut st = sh.store.lock().unwrap();
        let (what, id) = st.record(Utc::now(), f);
        (what, id.and_then(|id| st.get(&id).cloned()))
    };
    match (what, entry) {
        (Recorded::New | Recorded::More | Recorded::Again, Some(e)) => {
            if let Some(s) = sh.sessions.lock().unwrap().map.get_mut(&c.session) {
                s.added += 1;
            }
            sh.save(app);
            let mut d = Draft::new("memory", "memory.recorded", "daemon").resource(e.label()).severity(Severity::Low)
                .details(json!({ "id": e.id, "kind": e.kind, "tool": mem::clean_tool(&c.tool), "source": e.evidence.last().map(|x| x.source.clone()), "again": what == Recorded::Again, "evidence_seq": [c.seq] }));
            if c.origin == Origin::Sandbox {
                d = d.sandbox(&c.session);
            }
            app.record(d);
        }
        (Recorded::Same, _) => sh.dirty.store(true, Ordering::Relaxed),
        (Recorded::DayFull, _) => {
            sh.stats.capped.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    Outcome::Recorded(what)
}

/// A sandbox's MCP server whose own tool descriptions carry hidden instructions: remembered
/// by what is started and by what it says about its tools.
fn consider_mcp(app: &AppRef, sh: &Shared, c: &Candidate, server: &str) -> Outcome {
    if crate::testlab::is_lab(&c.session) {
        return Outcome::Skipped("a security test");
    }
    let Some(sb) = app.sandbox(&c.session) else { return Outcome::Skipped("the sandbox is gone") };
    let Some((command, args)) = sb.meta.read().unwrap().ext.mcp.servers.iter().find(|s| s.name == server).map(|s| (s.command.clone(), s.args.clone())) else {
        return Outcome::Skipped("not a server of this sandbox");
    };
    // The tool list as the MCP guard stored it for this sandbox (the daemon's own file).
    let seen: Value = std::fs::read_to_string(sb.dir.join("mcp-tools.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let tools: Vec<(String, String)> = seen.get(server).and_then(Value::as_array).into_iter().flatten()
        .filter_map(|t| Some((t.get("name")?.as_str()?.to_string(), t.get("description")?.as_str()?.to_string()))).collect();
    let fp = mem::mcp_tools_key(&tools);
    let mut last = Outcome::Nothing;
    for (kind, key) in [(Kind::McpCommand, mem::mcp_command_key(&command, &args)), (Kind::McpTools, fp.clone())] {
        last = remember(app, sh, c, Finding { kind, key, path: None, name: server.to_string(), evidence: evidence(c, c.kinds.clone(), fp.clone(), None) });
    }
    last
}

struct Memory;

impl Memory {
    /// Files the session writes are its own from now on. Memory only: runs on the hook's path.
    fn track(sh: &Shared, s: &SessionView, a: &Action) {
        if let ActionKind::Write { paths } | ActionKind::Delete { paths } = &a.kind {
            let cwd = a.cwd.as_ref().or(s.cwd.as_ref());
            for p in paths.iter().take(200) {
                if let Some(full) = fsafe::lexical(p).or_else(|| fsafe::lexical(&format!("{}\\{p}", cwd?.display()))) {
                    sh.wrote(&s.key, &full);
                }
            }
        }
    }
}

// Reached only through `crate::advise`, which nothing calls until Guard core (part G) is merged.
#[allow(dead_code)]
impl Adviser for Memory {
    fn name(&self) -> &'static str {
        "memory"
    }

    /// Ask, or nothing. Never a block: memory says where something was found, not that an
    /// action is bad.
    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        let sh = shared(app)?;
        if s.lab {
            return None;
        }
        Self::track(&sh, s, a);
        let hit = sh.sessions.lock().unwrap().map.get(&s.key).and_then(|x| x.hit.clone()).filter(|h| h.effect == Effect::Taint && !h.cleared);
        if let (Some(h), Some(cat)) = (hit, fixed.findings.iter().map(|f| f.category).find(|c| RISKY.contains(c))) {
            let cat = serde_json::to_value(cat).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
            return Some(Advice { source: "memory", floor: Rule::Ask, reason: h.plain, key: format!("project:{}:{cat}", h.id), evidence_seq: h.evidence_seq });
        }
        let ActionKind::Web { url } = &a.kind else { return None };
        let key = mem::site_key(url)?;
        let st = sh.store.lock().unwrap();
        let e = st.find(Kind::Site, &key, Utc::now())?;
        (e.effect(false) == Some(Effect::Ask)).then(|| Advice { source: "memory", floor: Rule::Ask, reason: e.sentence(false), key: format!("site:{}", e.id), evidence_seq: e.evidence.iter().map(|x| x.seq).filter(|n| *n > 0).collect() })
    }

    fn session_started(&self, app: &AppRef, s: &SessionView) {
        let Some(sh) = shared(app) else { return };
        if !s.lab {
            let root = s.project.as_ref().or(s.cwd.as_ref()).map(|p| p.to_string_lossy().into_owned());
            sh.begin(&s.key, s.origin, &s.tool_id, root, SystemTime::now());
        }
    }

    fn observed(&self, app: &AppRef, s: &SessionView, a: &Action, _output: &str, _scan: Option<&Scan>) {
        let Some(sh) = shared(app) else { return };
        Self::track(&sh, s, a);
        let ActionKind::Web { url } = &a.kind else { return };
        let Some(key) = mem::site_key(url) else { return };
        let Some(id) = sh.store.lock().unwrap().find(Kind::Site, &key, Utc::now()).filter(|e| e.effect(false).is_some()).map(|e| e.id.clone()) else { return };
        // One note per session and site, so the person can see later that it was opened.
        if sh.sessions.lock().unwrap().map.get_mut(&s.key).is_some_and(|x| x.noted.len() < 50 && x.noted.insert(id.clone())) {
            sh.push(Job::Note { session: s.key.clone(), id });
        }
    }
}

/// For Guard core: what the session met when it started, once the check has run (a moment
/// after the first message). `effect == Taint` and `!cleared`: start the session tainted
/// with reason "memory" and show `plain`.
#[allow(dead_code)] // called by Guard core (part G) once it is merged
pub fn session_hit(app: &AppRef, session_key: &str) -> Option<Hit> {
    shared(app)?.sessions.lock().unwrap().map.get(session_key)?.hit.clone()
}

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn refuse(code: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg })))
}

fn running(app: &AppRef) -> Result<Arc<Shared>, (StatusCode, Json<Value>)> {
    shared(app).ok_or_else(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "Security memory is not running."))
}

fn entry_json(e: &Entry) -> Value {
    let mut tools: Vec<&str> = e.evidence.iter().filter(|x| !x.tool.is_empty()).map(|x| mem::tool_name(&x.tool)).collect();
    tools.dedup();
    let mut kinds: Vec<&String> = e.evidence.iter().flat_map(|x| &x.kinds).collect();
    kinds.sort();
    kinds.dedup();
    json!({
        "id": e.id, "kind": e.kind, "label": e.label(), "state": e.state, "origin": e.origin, "effect": e.effect(true), "warn_only": e.warn_only, "reopened": e.reopened,
        "first_seen": e.first_seen, "last_seen": e.last_seen, "expires": e.expires, "count": e.count, "cleared": e.cleared, "portable": e.portable(),
        "paths": e.paths, "files": e.evidence.iter().filter_map(|x| x.file.as_ref()).map(|f| mem::display_name(&f.rel)).collect::<Vec<_>>(), "tools": tools, "kinds": kinds,
        "evidence": e.evidence.iter().map(|x| json!({ "ts": x.ts, "tool": x.tool, "source": x.source, "kinds": x.kinds, "seq": x.seq })).collect::<Vec<_>>(),
        "imported": e.imported,
    })
}

async fn list(State(app): State<AppRef>) -> ApiResult {
    let sh = running(&app)?;
    let now = Utc::now();
    let mut st = sh.store.lock().unwrap();
    st.prune(now);
    let count = |f: &dyn Fn(&Entry) -> bool| st.entries.iter().filter(|e| f(e)).count();
    let mut entries: Vec<&Entry> = st.entries.iter().collect();
    entries.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
    let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
    Ok(Json(json!({
        "counts": {
            "flagged": count(&|e| e.state == mem::State::Flagged && e.origin == mem::Origin::Local),
            "false_alarms": count(&|e| e.state == mem::State::Dismissed),
            "imported": count(&|e| e.origin == mem::Origin::Imported),
        },
        "tainted_this_week": st.tainted_this_week(now),
        "limits": { "days": mem::LIFETIME_DAYS, "false_alarm_days": mem::DISMISSED_DAYS, "entries": mem::MAX_LOCAL, "imported": mem::MAX_IMPORTED, "new_per_day": mem::NEW_PER_DAY, "new_per_session": mem::NEW_PER_SESSION },
        "status": { "dropped": n(&sh.stats.dropped), "own_file": n(&sh.stats.own_file), "no_session": n(&sh.stats.no_session), "not_confirmed": n(&sh.stats.not_confirmed), "capped": n(&sh.stats.capped) },
        "entries": entries.into_iter().map(entry_json).collect::<Vec<_>>(),
    })))
}

async fn dismiss(State(app): State<AppRef>, AxPath(id): AxPath<String>) -> ApiResult {
    let sh = running(&app)?;
    let e = sh.store.lock().unwrap().dismiss(&id, Utc::now()).cloned().ok_or_else(|| refuse(StatusCode::NOT_FOUND, "This entry is no longer in memory."))?;
    sh.drop_hits(Some(&id));
    sh.save(&app);
    app.record(Draft::new("memory", "memory.dismissed", "user").resource(e.label()).details(json!({ "id": e.id, "kind": e.kind })));
    Ok(Json(entry_json(&e)))
}

async fn forget(State(app): State<AppRef>, AxPath(id): AxPath<String>) -> ApiResult {
    let sh = running(&app)?;
    let e = sh.store.lock().unwrap().forget(&id).ok_or_else(|| refuse(StatusCode::NOT_FOUND, "This entry is no longer in memory."))?;
    sh.drop_hits(Some(&id));
    sh.save(&app);
    app.record(Draft::new("memory", "memory.forgotten", "user").resource(e.label()).details(json!({ "id": e.id, "kind": e.kind })));
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ConfirmReq {
    #[serde(default)]
    confirm: bool,
}

async fn forget_all(State(app): State<AppRef>, Json(b): Json<ConfirmReq>) -> ApiResult {
    let sh = running(&app)?;
    if !b.confirm {
        return Err(refuse(StatusCode::BAD_REQUEST, "Forgetting everything needs {\"confirm\": true}."));
    }
    let removed = sh.store.lock().unwrap().forget_all();
    sh.drop_hits(None);
    sh.save(&app);
    app.record(Draft::new("memory", "memory.forgotten", "user").details(json!({ "all": removed })));
    Ok(Json(json!({ "removed": removed })))
}

/// Makes a file to share and a record that says the person did it, so the analyst's token
/// (which may read) is refused here.
async fn export(State(app): State<AppRef>, Extension(c): Extension<crate::api::Caller>) -> Response {
    if c.cred != crate::api::Cred::User {
        return refuse(StatusCode::FORBIDDEN, "Only the signed-in person can export security memory.").into_response();
    }
    let sh = match running(&app) {
        Ok(sh) => sh,
        Err(e) => return e.into_response(),
    };
    let out = sh.store.lock().unwrap().export(Utc::now());
    app.record(Draft::new("memory", "memory.exported", "user").details(json!({ "count": out["entries"].as_array().map_or(0, Vec::len) })));
    let name = format!("attachment; filename=\"agentwarden-memory-{}.json\"", Utc::now().format("%Y-%m-%d"));
    ([(header::CONTENT_TYPE, "application/json".to_string()), (header::CONTENT_DISPOSITION, name), (header::CACHE_CONTROL, "no-store".to_string())], serde_json::to_string_pretty(&out).unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
struct ImportReq {
    /// The file's text (or the same as JSON).
    data: Value,
    /// The file's name, for "imported from".
    #[serde(default)]
    name: String,
    #[serde(default)]
    dry_run: bool,
}

async fn import(State(app): State<AppRef>, Json(b): Json<ImportReq>) -> ApiResult {
    let sh = running(&app)?;
    let text = match b.data {
        Value::String(s) => s,
        other => other.to_string(),
    };
    let rep = sh.store.lock().unwrap().import(Utc::now(), &text, &b.name, b.dry_run).map_err(|why| refuse(StatusCode::BAD_REQUEST, why))?;
    if !b.dry_run {
        sh.save(&app);
        app.record(Draft::new("memory", "memory.imported", "user").details(json!({ "added": rep.added, "skipped": rep.skipped_count, "total": rep.total })));
    }
    Ok(Json(json!({ "added": rep.added, "total": rep.total, "skipped": rep.skipped, "skipped_count": rep.skipped_count, "dry_run": b.dry_run })))
}

/// Every route that changes something is for the signed-in person: the middleware in
/// `api.rs` refuses the analyst's token for them (`analyzer_may`) and the hook program's
/// token everywhere. Nothing here is reachable from a sandbox.
pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/memory", get(list).delete(forget_all))
        .route("/api/memory/export", get(export))
        .route("/api/memory/import", post(import))
        .route("/api/memory/{id}", delete(forget))
        .route("/api/memory/{id}/dismiss", post(dismiss))
}

#[cfg(test)]
mod tests;
