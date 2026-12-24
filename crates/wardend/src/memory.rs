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
//! - A file the session created or changed is never evidence: writes the tool reported,
//!   writes the sandbox's file monitor saw, anything newer than the session's start.
//! - A site, which the daemon cannot check itself, only asks once two sessions found
//!   something there.
//! - The project's name (its git remote) is read once when the session starts, so a session
//!   cannot rename the project it is in. A project is tainted only where the flagged file
//!   is still there with the same content; a matching name alone only warns.
//! - Everything is capped: per session, per day, per entry, and the queue of work.
//! - Nothing here answers the sandbox channel (`/warden/...`), and what the adviser says
//!   names only the place the session is in.
//!
//! The pure rules (names, end dates, false alarms, import) are in `warden_core::memory`.
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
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
use warden_core::guard::{tainted_asks, Action, ActionKind, Assessment, Rule};
use warden_core::inject::{scan_injection, Scan};
use warden_core::memory::{self as mem, Effect, Entry, Evidence, FileRef, Finding, Kind, Recorded, Store};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::fsafe;
use crate::state::AppRef;

/// How long a finding waits before it is judged, so that the daemon's own view of what the
/// session wrote (the sandbox's file monitor) has arrived.
const SETTLE: Duration = Duration::from_secs(3);
/// Findings waiting to be judged. When full, new ones are dropped and counted.
const QUEUE: usize = 256;
/// How many of them may come from one session, so that one session cannot fill the queue.
const WAITING_PER_SESSION: usize = 16;
/// Sessions kept in memory; the oldest goes first.
const MAX_SESSIONS: usize = 200;
/// Files one session is known to have written. Past this, none of its findings count.
const MAX_WROTE: usize = 50_000;
/// How often the background thread looks for work of its own (saving, entries that ran out).
const IDLE: Duration = Duration::from_secs(2);
/// While the file cannot be written, how long until the next try.
const SAVE_RETRY: Duration = Duration::from_secs(30);
const GIT_CONFIG_BYTES: u64 = 64 * 1024;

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

#[derive(Clone)]
struct Project {
    root: PathBuf,
    /// `mem::path_key` of `root`.
    key: String,
    /// Read from `.git\config` once, when the session started.
    remote: Option<String>,
}

/// Whether the session's project was looked up in memory. That reads the disk, so it is
/// done by the background thread.
#[derive(Clone, Copy, PartialEq)]
enum Check {
    /// Not yet, and not waiting in the queue either (the queue was full): asked for again
    /// the next time the session does something.
    Wanted,
    Queued,
    Done,
}

struct Sess {
    origin: Origin,
    tool: String,
    started: SystemTime,
    /// The folder as the tool reported it. Opened only by the background thread, through `fsafe`.
    root: Option<String>,
    project: Option<Project>,
    /// The files it wrote, as hashes of their path keys. (Two paths with one hash only make
    /// one more file count as the session's own.)
    wrote: HashSet<u64>,
    wrote_many: bool,
    /// New findings this session added.
    added: u32,
    check: Check,
    hit: Option<Hit>,
    /// Remembered sites this session already has a note for.
    noted: HashSet<String>,
}

impl Sess {
    fn new(origin: Origin, tool: &str, root: Option<String>, started: SystemTime) -> Self {
        Sess { origin, tool: mem::clean_tool(tool), started, root, project: None, wrote: HashSet::new(), wrote_many: false, added: 0, check: Check::Wanted, hit: None, noted: HashSet::new() }
    }
}

#[derive(Default)]
struct Sessions {
    map: HashMap<String, Sess>,
    order: VecDeque<String>,
}

impl Sessions {
    fn add(&mut self, key: &str, s: Sess) -> &mut Sess {
        self.order.push_back(key.to_string());
        while self.order.len() > MAX_SESSIONS {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        self.map.entry(key.to_string()).or_insert(s)
    }
}

fn path_hash(path_key: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    path_key.hash(&mut h);
    h.finish()
}

#[derive(PartialEq)]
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
    /// The person cleared the session's taint. `counts`: the warning they cleared was
    /// memory's own, so it counts towards "you checked this twice".
    Cleared { session: String, counts: bool },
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

/// Reasons a finding was not remembered (also the text shown on the Memory page).
const OWN_FILE: &str = "written by a session itself";
const CHANGED: &str = "changed since the session began";
const WROTE_MANY: &str = "the session changed more files than AgentWarden keeps track of";
const NO_SESSION: &str = "the session was not seen from its start";
const SESSION_FULL: &str = "this session has added all it may";
const DAY_FULL: &str = "today's room for new entries of this kind is used up";
const QUEUE_FULL: &str = "more was waiting to be checked than AgentWarden takes on";
const NOT_PLAIN: &str = "not a plain file";

#[derive(Default)]
struct Saving {
    /// The file was there but could not be read when the daemon started. It is moved here
    /// before the first save, never overwritten.
    aside: Option<PathBuf>,
    /// Set while saving fails: when the background thread tries again.
    retry: Option<Instant>,
}

struct Shared {
    file: PathBuf,
    store: Mutex<Store>,
    sessions: Mutex<Sessions>,
    queue: SyncSender<(Instant, Job)>,
    settle: Duration,
    /// Counts changed but the file was not written yet.
    dirty: AtomicBool,
    /// Held while the file is written: one writer at a time, and the newest state last.
    saving: Mutex<Saving>,
    /// Findings that were not remembered since the daemon started, by reason.
    left_out: Mutex<BTreeMap<&'static str, u64>>,
}

/// One per data folder: one in the daemon, several when tests run side by side.
static ALL: Mutex<Vec<(PathBuf, Arc<Shared>)>> = Mutex::new(Vec::new());

fn shared(app: &AppRef) -> Option<Arc<Shared>> {
    ALL.lock().unwrap().iter().find(|(data, _)| *data == app.data).map(|(_, s)| s.clone())
}

impl Shared {
    /// Counts a finding that is not remembered, with the reason.
    fn skip(&self, why: &'static str) -> Outcome {
        *self.left_out.lock().unwrap().entry(why).or_default() += 1;
        Outcome::Skipped(why)
    }

    fn push(&self, job: Job) -> bool {
        self.queue.try_send((Instant::now(), job)).is_ok()
    }

    /// Writes the store. False when that failed: the change is then only in memory, the
    /// background thread tries again, and the person is told once.
    fn save(&self, app: &AppRef) -> bool {
        // Another program had the file open at the start. What is in it comes first: written now,
        // everything from before would be gone.
        crate::follow::read_again(app);
        if crate::follow::waits(&self.file) {
            self.dirty.store(true, Ordering::Relaxed);
            return false;
        }
        let mut saving = self.saving.lock().unwrap();
        // Cleared before the copy is taken: a change that comes after it sets it again.
        self.dirty.store(false, Ordering::Relaxed);
        let copy = self.store.lock().unwrap().clone();
        let moved = match &saving.aside {
            Some(to) => std::fs::rename(&self.file, to).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }).map_err(anyhow::Error::from),
            None => Ok(()),
        };
        match moved.and_then(|()| crate::follow::save(&self.file, &copy)) {
            Ok(()) => {
                *saving = Saving::default();
                true
            }
            Err(e) => {
                self.dirty.store(true, Ordering::Relaxed);
                if saving.retry.replace(Instant::now() + SAVE_RETRY).is_none() {
                    let error: String = e.to_string().chars().take(200).collect();
                    app.record(Draft::new("memory", "memory.not_saved", "daemon").resource("memory.json").severity(Severity::Medium).details(json!({ "error": error })));
                }
                false
            }
        }
    }

    /// The background thread's own work when nothing else is waiting.
    fn tick(&self, app: &AppRef) {
        expire(app, self);
        let due = self.saving.lock().unwrap().retry.is_none_or(|at| Instant::now() >= at);
        if due && self.dirty.load(Ordering::Relaxed) {
            self.save(app);
        }
    }

    /// Puts the session's start check into the queue if it is still wanted.
    fn queue_check(&self, g: &mut Sessions, key: &str) {
        if let Some(s) = g.map.get_mut(key) {
            if s.check == Check::Wanted && self.push(Job::Start(key.to_string())) {
                s.check = Check::Queued;
            }
        }
    }

    /// A session began.
    fn begin(&self, key: &str, origin: Origin, tool: &str, root: Option<String>, started: SystemTime) {
        let mut g = self.sessions.lock().unwrap();
        match g.map.get_mut(key) {
            // A sandbox's agent was started again. What the sandbox wrote stays known; what
            // is remembered about the place it works in is looked up afresh.
            Some(s) if origin == Origin::Sandbox => {
                if s.root != root {
                    s.root = root;
                    s.project = None;
                }
                s.started = started;
                s.check = Check::Wanted;
            }
            // A tool that "starts again" under the same id keeps what is known about it: it
            // must not shake off the record of what it wrote.
            Some(_) => {}
            None => {
                g.add(key, Sess::new(origin, tool, root, started));
            }
        }
        self.queue_check(&mut g, key);
    }

    /// What the session met at its start, and whether that is still being looked up.
    fn session(&self, key: &str) -> (Option<Hit>, bool) {
        let mut g = self.sessions.lock().unwrap();
        self.queue_check(&mut g, key);
        g.map.get(key).map_or((None, false), |s| (s.hit.clone(), s.check != Check::Done))
    }

    /// The session wrote this file.
    fn wrote(&self, session: &str, path: &str) {
        let key = mem::path_key(path);
        if let Some(s) = self.sessions.lock().unwrap().map.get_mut(session) {
            // The file monitor reports everything a sandbox writes, its caches and temporary
            // files included. Only what is in its project can ever be evidence.
            if s.origin == Origin::Sandbox && s.root.as_ref().is_some_and(|root| !mem::inside(&key, &mem::path_key(root))) {
                return;
            }
            if s.wrote.len() < MAX_WROTE {
                s.wrote.insert(path_hash(&key));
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

/// Drops entries whose time is up and says so in the log, so that a warning that comes back
/// (or a clock that jumped ahead) can be explained later.
fn expire(app: &AppRef, sh: &Shared) {
    let gone = sh.store.lock().unwrap().prune(Utc::now());
    if gone > 0 {
        sh.dirty.store(true, Ordering::Relaxed);
        app.record(Draft::new("memory", "memory.expired", "daemon").details(json!({ "count": gone })));
    }
}

/// The file is there but cannot be read right now: antivirus, a backup or a sync tool holds
/// it. Taking that for "no file" would let the next save wipe everything that was learned,
/// false alarms included. Waits a moment; if the file stays locked, names the place it is
/// moved to before the first save.
fn locked_file_aside(file: &Path) -> Option<PathBuf> {
    use std::io::Read;
    let locked = || matches!(std::fs::File::open(file).and_then(|mut f| f.read(&mut [0u8; 1])), Err(e) if e.kind() != std::io::ErrorKind::NotFound);
    for _ in 0..10 {
        if !locked() {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(file.with_file_name(format!("memory.json.unread-{}", Utc::now().format("%Y%m%d-%H%M%S"))))
}

/// The file could be read after all. What was learned meanwhile stays, and the sessions that began
/// without it are looked up again.
fn read_later(app: &AppRef, mut old: Store) -> bool {
    let Some(sh) = shared(app) else { return false };
    if old.version < 2 {
        old.only_what_was_listed();
    }
    old.version = 2;
    {
        let mut store = sh.store.lock().unwrap();
        old.catch_up(std::mem::take(&mut store.entries), Utc::now());
        *store = old;
    }
    sh.dirty.store(true, Ordering::Relaxed);
    let mut g = sh.sessions.lock().unwrap();
    let begun: Vec<String> = g.map.iter().filter(|(_, s)| s.check == Check::Done && s.hit.is_none() && s.root.is_some()).map(|(key, _)| key.clone()).collect();
    for key in begun {
        if let Some(s) = g.map.get_mut(&key) {
            s.check = Check::Wanted;
        }
        sh.queue_check(&mut g, &key);
    }
    true
}

/// Loads the store and registers the adviser. The background work is started by [`start`].
fn open(app: &AppRef, settle: Duration) -> (Arc<Shared>, Receiver<(Instant, Job)>) {
    let file = app.data.join("memory").join("memory.json");
    let aside = locked_file_aside(&file);
    let mut store: Store = crate::follow::load_or_say(app, &file, "memory", read_later);
    if store.version < 2 {
        store.only_what_was_listed();
    }
    store.version = 2;
    // Read after all (the lock went away in between), still read again, or moved out of the way as
    // a file that cannot be used (Linux and macOS let that be done): nothing to set aside.
    let aside = aside.filter(|_| store.entries.is_empty() && file.exists() && !crate::follow::waits(&file));
    if let Some(kept) = aside.as_ref().and_then(|p| p.file_name()) {
        app.record(Draft::new("memory", "memory.unreadable", "daemon").resource("memory.json").severity(Severity::Medium).details(json!({ "kept_as": kept.to_string_lossy() })));
    }
    let (queue, rx) = sync_channel(QUEUE);
    let sh = Arc::new(Shared { file, store: Mutex::new(store), sessions: Mutex::default(), queue, settle, dirty: AtomicBool::new(false), saving: Mutex::new(Saving { aside, retry: None }), left_out: Mutex::default() });
    expire(app, &sh);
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
    let (a, s) = (app.clone(), sh.clone());
    let _ = std::thread::Builder::new().name("memory".into()).spawn(move || work(&a, &s, rx));
    crate::follow::spawn(app, "memory", move |_, ev| on_event(&sh, ev));
}

/// The background thread. Everything that touches the disk (a session's folder, a flagged
/// file) happens here, never on the path of a hook and never on the daemon's event loop.
fn work(app: &AppRef, sh: &Shared, rx: Receiver<(Instant, Job)>) {
    // A job that panics must not end memory for the rest of the daemon's run.
    let guarded = |job: &mut dyn FnMut()| {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
    };
    // Findings wait here until they have settled. The thread itself never sleeps on one, so
    // a session's start check is not held up by them.
    let mut waiting: VecDeque<(Instant, Candidate)> = VecDeque::new();
    loop {
        while waiting.front().is_some_and(|(due, _)| *due <= Instant::now()) {
            let mut c = waiting.pop_front().map(|(_, c)| c);
            guarded(&mut || {
                if let Some(c) = c.take() {
                    consider(app, sh, c);
                }
            });
        }
        let wait = waiting.front().map_or(IDLE, |(due, _)| due.saturating_duration_since(Instant::now()).min(IDLE));
        match rx.recv_timeout(wait) {
            Ok((at, Job::Finding(c))) => {
                if waiting.iter().any(|(_, w)| w.session == c.session && w.what == c.what) {
                    // The same thing is waiting already.
                } else if waiting.len() >= QUEUE {
                    sh.skip(QUEUE_FULL);
                } else if waiting.iter().filter(|(_, w)| w.session == c.session).count() >= WAITING_PER_SESSION {
                    sh.skip(SESSION_FULL);
                } else {
                    waiting.push_back((at + sh.settle, c));
                }
            }
            Ok((_, job)) => {
                let mut job = Some(job);
                guarded(&mut || {
                    if let Some(job) = job.take() {
                        run(app, sh, job);
                    }
                });
            }
            Err(RecvTimeoutError::Timeout) => guarded(&mut || sh.tick(app)),
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Every audit record, once. Runs on the daemon's event loop: memory only, then the queue.
fn on_event(sh: &Shared, ev: &Event) {
    // [attack lab] what a security test planted is not something that was found
    if ev.details["lab"] == true {
        return;
    }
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
                if !sh.push(Job::Finding(Candidate { seq: ev.seq, session: session.to_string(), origin, tool: text("tool_id").or(ev.agent_id.as_deref()).unwrap_or("").to_string(), what, kinds, own })) {
                    sh.skip(QUEUE_FULL);
                }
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
        // The person said "I checked, continue". The session stops asking because of memory
        // either way. It counts as a check of memory's warning only when the record says that
        // is what was cleared: a "continue" after something else the session read says nothing
        // about this project.
        ("guard", "guard.trust") => {
            if let Some(session) = text("session") {
                sh.push(Job::Cleared { session: session.to_string(), counts: text("reason") == Some("memory") });
            }
        }
        _ => {}
    }
}

fn run(app: &AppRef, sh: &Shared, job: Job) -> Outcome {
    match job {
        Job::Start(key) => session_check(app, sh, &key),
        Job::Finding(c) => consider(app, sh, c),
        Job::Cleared { session, counts } => {
            let id = {
                let mut g = sh.sessions.lock().unwrap();
                let Some(h) = g.map.get_mut(&session).and_then(|s| s.hit.as_mut()).filter(|h| h.effect == Effect::Taint && !h.cleared) else { return Outcome::Nothing };
                h.cleared = true;
                h.id.clone()
            };
            if !counts {
                return Outcome::Nothing;
            }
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
/// On Linux and macOS what Guard mode takes for more than a project is none here either.
fn is_broad(dir: &Path, home: &Path) -> bool {
    // (There the folder may also be named through a link, such as `/home` or `/tmp`.)
    if !cfg!(windows) && crate::guard::too_broad(&crate::guard::real_path(home), &crate::guard::real_path(dir)) {
        return true;
    }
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

/// A file inside a project, read without following links. None for anything unusual
/// (`fsafe::lexical` refuses every name that would lead up or out of the folder).
fn read_inside(root: &Path, rel: &str) -> Option<Vec<u8>> {
    let full = PathBuf::from(fsafe::lexical(&format!("{}\\{rel}", root.display()))?);
    fsafe::plain_dir(full.parent()?.to_str()?)?;
    fsafe::read_file(&full, mem::MAX_FILE_BYTES)
}

/// The newest finding of this entry whose file is still in the folder with the same content.
fn file_here<'a>(root: &Path, e: &'a Entry) -> Option<&'a Evidence> {
    e.evidence.iter().rev().find(|x| x.file.as_ref().is_some_and(|f| read_inside(root, &f.rel).is_some_and(|b| mem::sha256_hex(&b) == f.sha256)))
}

/// A session's first step: which project is this, and is it remembered?
fn session_check(app: &AppRef, sh: &Shared, key: &str) -> Outcome {
    let (root, known) = match sh.sessions.lock().unwrap().map.get(key) {
        Some(s) if s.check != Check::Done => (s.root.clone(), s.project.clone()),
        _ => return Outcome::Nothing,
    };
    // The project keeps the name it had when the session was first seen.
    let project = known.or_else(|| root.and_then(|r| identify(&r, &crate::guard::home())));
    let now = Utc::now();
    let found = project.as_ref().and_then(|p| {
        let e = sh.store.lock().unwrap().project_for(p.remote.as_deref(), &p.key, now).cloned()?;
        let here = file_here(&p.root, &e);
        let effect = e.effect(here.is_some())?;
        Some((Hit { id: e.id.clone(), kind: e.kind, effect, label: e.label(), plain: e.sentence(here), evidence_seq: e.evidence.iter().filter(|x| here.is_none_or(|h| h.seq == x.seq)).map(|x| x.seq).filter(|s| *s > 0).collect(), cleared: false }, e))
    });
    match sh.sessions.lock().unwrap().map.get_mut(key) {
        Some(s) => {
            s.project = project;
            s.hit = found.as_ref().map(|(h, _)| h.clone());
            s.check = Check::Done;
        }
        None => return Outcome::Nothing,
    }
    let Some((hit, e)) = found else { return Outcome::Nothing };
    record_hit(app, sh, key, &e, hit.effect);
    if hit.effect == Effect::Taint {
        sh.store.lock().unwrap().note_tainted(now, &e.id);
        sh.save(app);
    }
    Outcome::Hit(hit.effect)
}

/// AgentWarden's own folders: its data, its program folder, and its source tree when it runs
/// from one (the demo files there contain injections on purpose).
fn own_folders(app: &AppRef) -> Vec<String> {
    let exe = crate::guard::own_program().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let repo = app.agent_dir.file_name().is_some_and(|n| n.eq_ignore_ascii_case("agent")).then(|| app.agent_dir.parent().map(Path::to_path_buf)).flatten();
    [Some(app.data.clone()), exe, repo].into_iter().flatten().map(|p| mem::path_key(&p.to_string_lossy())).collect()
}

/// Since when a file is as it is, besides the date it says it was changed, which any program can
/// set back. Windows: when it was made. Linux and macOS: when anything about it last changed,
/// its name and its dates included; the system keeps that, and no program can set it.
fn became(md: &std::fs::Metadata) -> std::io::Result<SystemTime> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let since = u64::try_from(md.ctime()).ok().zip(u32::try_from(md.ctime_nsec()).ok()).and_then(|(s, n)| SystemTime::UNIX_EPOCH.checked_add(Duration::new(s, n)));
        since.ok_or_else(|| std::io::ErrorKind::InvalidData.into())
    }
    #[cfg(not(unix))]
    md.created()
}

/// Decides whether one recorded finding is remembered.
fn consider(app: &AppRef, sh: &Shared, c: Candidate) -> Outcome {
    let finding = match &c.what {
        What::McpTools(server) => return consider_mcp(app, sh, &c, server),
        What::Web(url) => {
            match sh.sessions.lock().unwrap().map.get(&c.session) {
                None => return sh.skip(NO_SESSION),
                Some(s) if s.added >= mem::NEW_PER_SESSION => return sh.skip(SESSION_FULL),
                Some(_) => {}
            }
            let Some(key) = mem::site_key(url) else { return sh.skip("not a site that is remembered") };
            let fp = mem::site_fp(&key, &c.kinds);
            Finding { kind: Kind::Site, key, path: None, name: String::new(), session: c.session.clone(), evidence: evidence(&c, c.kinds.clone(), fp, None) }
        }
        What::File(path) => {
            // The file as the daemon sees it: a sandboxed tool names it on its project drive.
            let path = match crate::agents::project_drive(&c.session).filter(|_| c.origin == Origin::Sandbox) {
                Some((letter, project)) if path.get(..2).is_some_and(|d| letter.get(..2).is_some_and(|l| d.eq_ignore_ascii_case(l))) => format!("{}{}", project.display(), &path[2..]),
                _ => path.clone(),
            };
            let Some(full) = fsafe::local_path(&path) else { return sh.skip("not a file on this PC") };
            let pk = mem::path_key(&full.to_string_lossy());
            let (root, project_key, remote, started) = {
                let g = sh.sessions.lock().unwrap();
                let Some(s) = g.map.get(&c.session) else { return sh.skip(NO_SESSION) };
                if s.added >= mem::NEW_PER_SESSION {
                    return sh.skip(SESSION_FULL);
                }
                let Some(p) = &s.project else { return sh.skip("the session has no project folder") };
                // Written by this session, or by any other session AgentWarden is watching.
                let hash = path_hash(&pk);
                if c.own || g.map.values().any(|x| x.wrote.contains(&hash)) {
                    return sh.skip(OWN_FILE);
                }
                if s.wrote_many {
                    return sh.skip(WROTE_MANY);
                }
                (p.root.clone(), p.key.clone(), p.remote.clone(), s.started)
            };
            if pk == project_key || !mem::inside(&pk, &project_key) {
                return sh.skip("outside the session's project");
            }
            if own_folders(app).iter().any(|o| mem::inside(&pk, o)) {
                return sh.skip("one of AgentWarden's own files");
            }
            let rel: String = full.to_string_lossy().chars().skip(root.to_string_lossy().chars().count()).collect();
            let rel = rel.trim_start_matches(['\\', '/']).to_string();
            // Anything newer than the session may be the session's own work, however it was written.
            let changed = |md: &std::fs::Metadata| [md.modified(), became(md)].into_iter().any(|t| t.map_or(true, |t| t >= started));
            match full.parent().and_then(|p| fsafe::plain_dir(p.to_str()?)).and_then(|_| std::fs::symlink_metadata(&full).ok()) {
                None => return sh.skip(NOT_PLAIN),
                Some(md) if changed(&md) => return sh.skip(CHANGED),
                Some(_) => {}
            }
            // The record is only a hint. The daemon reads the file and scans it itself. The
            // path is safe to open as it is (`local_path`, and its folder is a plain one); the
            // name is kept as it is and cleaned only where it is shown.
            let Some(bytes) = fsafe::read_file(&full, mem::MAX_FILE_BYTES) else { return sh.skip(NOT_PLAIN) };
            let scan = scan_injection(&String::from_utf8_lossy(&bytes));
            if scan.severity.is_none_or(|s| s < Severity::High) {
                return sh.skip("not confirmed by AgentWarden's own scan");
            }
            let sha = mem::sha256_hex(&bytes);
            let file = Some(FileRef { rel, sha256: sha.clone() });
            Finding { kind: Kind::Project, key: remote.unwrap_or_else(|| project_key.clone()), path: Some(project_key), name: String::new(), session: c.session.clone(), evidence: evidence(&c, mem::clean_kinds(scan.kinds()), sha, file) }
        }
    };
    remember(app, sh, &c, finding, true)
}

fn evidence(c: &Candidate, kinds: Vec<String>, fp: String, file: Option<FileRef>) -> Evidence {
    let source = match (&c.what, c.origin) {
        (What::McpTools(_), _) => "mcp",
        (_, Origin::Sandbox) => "sandbox",
        (_, Origin::Guard) => "guard",
    };
    Evidence { ts: mem::ts(Utc::now()), tool: mem::clean_tool(&c.tool), source: source.into(), kinds, seq: c.seq, fp, file, folder: None }
}

/// `announce`: write a record for the activity list when something new was learned.
fn remember(app: &AppRef, sh: &Shared, c: &Candidate, f: Finding, announce: bool) -> Outcome {
    expire(app, sh);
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
            if announce {
                let mut d = Draft::new("memory", "memory.recorded", "daemon").resource(e.label()).severity(Severity::Low)
                    .details(json!({ "id": e.id, "kind": e.kind, "tool": mem::clean_tool(&c.tool), "source": e.evidence.last().map(|x| x.source.clone()), "again": what == Recorded::Again, "evidence_seq": [c.seq] }));
                if c.origin == Origin::Sandbox {
                    d = d.sandbox(&c.session);
                }
                app.record(d);
            }
        }
        (Recorded::Same, _) => sh.dirty.store(true, Ordering::Relaxed),
        (Recorded::DayFull, _) => {
            sh.skip(DAY_FULL);
        }
        _ => {}
    }
    Outcome::Recorded(what)
}

/// A sandbox's MCP server whose own tool descriptions carry hidden instructions: remembered
/// by what is started and by what it says about its tools.
fn consider_mcp(app: &AppRef, sh: &Shared, c: &Candidate, server: &str) -> Outcome {
    if crate::testlab::is_lab(&c.session) {
        return sh.skip("a security test");
    }
    let Some(sb) = app.sandbox(&c.session) else { return sh.skip("the sandbox is gone") };
    let Some((command, args)) = sb.meta.read().unwrap().ext.mcp.servers.iter().find(|s| s.name == server).map(|s| (s.command.clone(), s.args.clone())) else {
        return sh.skip("not a server of this sandbox");
    };
    {
        // A sandbox without a project has no session yet. It gets one here, so that what it
        // may add is counted like everyone else's: a server can change its tool list as
        // often as it likes.
        let mut g = sh.sessions.lock().unwrap();
        let added = match g.map.get(&c.session) {
            Some(s) => s.added,
            None => g.add(&c.session, Sess { check: Check::Done, ..Sess::new(Origin::Sandbox, &c.tool, None, SystemTime::now()) }).added,
        };
        if added >= mem::NEW_PER_SESSION {
            return sh.skip(SESSION_FULL);
        }
    }
    // The tool list as the MCP guard stored it for this sandbox (the daemon's own file).
    let seen: Value = std::fs::read_to_string(sb.dir.join("mcp-tools.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let tools: Vec<(String, String)> = seen.get(server).and_then(Value::as_array).into_iter().flatten()
        .filter_map(|t| Some((t.get("name")?.as_str()?.to_string(), t.get("description")?.as_str()?.to_string()))).collect();
    let fp = mem::mcp_tools_key(&tools);
    let finding = |kind, key| Finding { kind, key, path: None, name: server.to_string(), session: c.session.clone(), evidence: evidence(c, c.kinds.clone(), fp.clone(), None) };
    // Two entries, one line in the activity list: the first entry learns something new
    // whenever the second does (a new tool list is a new finding for the command).
    let by_command = remember(app, sh, c, finding(Kind::McpCommand, mem::mcp_command_key(&command, &args)), true);
    remember(app, sh, c, finding(Kind::McpTools, fp.clone()), false);
    by_command
}

/// A path a tool named, with "." and ".." worked out in the text. Nothing is opened.
fn without_dots(path: &str) -> String {
    let mut parts: Vec<&str> = vec![];
    for part in path.split(['\\', '/']) {
        match part {
            "." => {}
            ".." if parts.len() > 1 => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join(std::path::MAIN_SEPARATOR_STR)
}

struct Memory;

impl Memory {
    /// Files the session wrote or deleted are its own from now on. Called after the action
    /// ran, never when it was only asked for: a refused write must not make a file count as
    /// a session's own (an agent could keep a poisoned file out of memory that way).
    fn track(sh: &Shared, s: &SessionView, a: &Action) {
        if let ActionKind::Write { paths } | ActionKind::Delete { paths } = &a.kind {
            let cwd = a.cwd.as_ref().or(s.cwd.as_ref());
            for p in paths.iter().take(200) {
                if let Some(full) = fsafe::lexical(&without_dots(p)).or_else(|| fsafe::lexical(&without_dots(&format!("{}\\{p}", cwd?.display())))) {
                    sh.wrote(&s.key, &full);
                }
            }
        }
    }
}

impl Adviser for Memory {
    fn name(&self) -> &'static str {
        "memory"
    }

    /// Ask, or nothing. Never a block: memory says where something was found, not that an
    /// action is bad. A session that starts in a remembered project is asked about the same
    /// steps as one that read a prompt injection (docs/features/guard.md).
    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        let sh = shared(app)?;
        let (hit, pending) = sh.session(&s.key);
        if let Some(cat) = fixed.findings.iter().find(|f| tainted_asks(f)).map(|f| f.category) {
            let cat = serde_json::to_value(cat).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
            if let Some(h) = hit.filter(|h| h.effect == Effect::Taint && !h.cleared) {
                return Some(Advice { source: "memory", floor: Rule::Ask, reason: h.plain, key: format!("project:{}:{cat}", h.id), evidence_seq: h.evidence_seq });
            }
            // The session's project is still being looked up (that reads the disk, on another
            // thread). A risky step that comes before the answer asks, if any remembered
            // project could make it ask at all.
            if pending && sh.store.lock().unwrap().entries.iter().any(|e| e.kind == Kind::Project && e.effect(true) == Some(Effect::Taint)) {
                let reason = "AgentWarden has not finished checking whether hidden instructions were found in this project before.".to_string();
                return Some(Advice { source: "memory", floor: Rule::Ask, reason, key: format!("project:pending:{cat}"), evidence_seq: vec![] });
            }
        }
        let ActionKind::Web { url } = &a.kind else { return None };
        let key = mem::site_key(url)?;
        let st = sh.store.lock().unwrap();
        let e = st.find(Kind::Site, &key, Utc::now())?;
        (e.effect(false) == Some(Effect::Ask)).then(|| Advice { source: "memory", floor: Rule::Ask, reason: e.sentence(None), key: format!("site:{}", e.id), evidence_seq: e.evidence.iter().map(|x| x.seq).filter(|n| *n > 0).collect() })
    }

    fn session_started(&self, app: &AppRef, s: &SessionView) {
        let Some(sh) = shared(app) else { return };
        if !s.lab {
            let root = s.project.as_ref().or(s.cwd.as_ref()).map(|p| p.to_string_lossy().into_owned());
            sh.begin(&s.key, s.origin, &s.tool_id, root, SystemTime::now());
        }
    }

    fn observed(&self, app: &AppRef, s: &SessionView, a: &Action, _output: &str, _scan: Option<&Scan>) {
        let Some(sh) = shared(app).filter(|_| !s.lab) else { return };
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

/// For Guard core: what the session met when it started. None until the look-up has run (a
/// moment after the first message; see [`session_checked`]) and when nothing is remembered.
/// `effect == Taint` and `!cleared`: start the session tainted with reason "memory" and
/// show `plain`.
pub fn session_hit(app: &AppRef, session_key: &str) -> Option<Hit> {
    shared(app)?.session(session_key).0
}

/// For Guard core: whether security memory runs in this daemon (else nothing is looked up).
pub fn is_running(app: &AppRef) -> bool {
    shared(app).is_some()
}

/// For Guard core: whether the look-up behind [`session_hit`] has finished for this
/// session, so that "nothing remembered" can be told from "not known yet".
pub fn session_checked(app: &AppRef, session_key: &str) -> bool {
    shared(app).is_some_and(|sh| sh.sessions.lock().unwrap().map.get(session_key).is_some_and(|s| s.check == Check::Done))
}

/// For Guard core: whether the person called what is in this file a false alarm, and whether
/// `answer`, what the AI tool got for it, shows signs of nothing else. Only this very content
/// counts, wherever the file is: one more word in it is a finding of its own. (Sites are not asked
/// about here: what they show can be different at every visit.) Reads the file; one that cannot be
/// read, or is too big, is no false alarm. `path`: its name on the disk; `named`: as the tool said it.
pub fn is_false_alarm(app: &AppRef, path: &str, named: &[String], answer: &str) -> bool {
    let Some(sh) = shared(app) else { return false };
    if sh.store.lock().unwrap().entries.iter().all(|e| e.dismissed.is_empty()) {
        return false;
    }
    let here = || {
        let full = fsafe::local_path(path)?;
        fsafe::plain_dir(full.parent()?.to_str()?)?;
        fsafe::read_file(&full, mem::MAX_FILE_BYTES)
    };
    let Some(bytes) = here() else { return false };
    let known = sh.store.lock().unwrap().is_false_alarm(&mem::sha256_hex(&bytes), Utc::now());
    // Tools write the path next to the text.
    let names: Vec<&str> = named.iter().map(String::as_str).chain([path]).collect();
    known && !warden_core::inject::signs_beyond(answer, &String::from_utf8_lossy(&bytes), &names)
}

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn refuse(code: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg })))
}

fn running(app: &AppRef) -> Result<Arc<Shared>, (StatusCode, Json<Value>)> {
    shared(app).ok_or_else(|| refuse(StatusCode::SERVICE_UNAVAILABLE, "Security memory is not running."))
}

/// For a route that changed the store: an error answer when the change could not be written.
fn saved(sh: &Shared, app: &AppRef) -> Result<(), (StatusCode, Json<Value>)> {
    if sh.save(app) {
        return Ok(());
    }
    Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, "This is in effect now, but AgentWarden could not write it to its disk, so it would be lost when AgentWarden restarts. It keeps trying. Check that the disk is not full."))
}

/// A flagged file's path inside its project, safe to show. All of it: a project can hold many
/// files of one name.
fn shown_file(rel: &str) -> String {
    rel.split(['\\', '/']).map(mem::display_name).collect::<Vec<_>>().join(std::path::MAIN_SEPARATOR_STR)
}

/// A [`mem::path_key`] with the separators this system writes. (Small letters are all a key keeps.)
fn shown_folder(key: &str) -> String {
    if cfg!(windows) { key.to_string() } else { key.replace('\\', "/") }
}

fn entry_json(e: &Entry) -> Value {
    let mut tools: Vec<&str> = e.evidence.iter().filter(|x| !x.tool.is_empty()).map(|x| mem::tool_name(&x.tool)).collect();
    tools.dedup();
    let mut kinds: Vec<&String> = e.evidence.iter().flat_map(|x| &x.kinds).collect();
    kinds.sort();
    kinds.dedup();
    let (unlisted, or_more) = e.unlisted();
    json!({
        "id": e.id, "kind": e.kind, "label": e.label(), "state": e.state, "origin": e.origin, "effect": e.effect(true), "warn_only": e.warn_only, "reopened": e.reopened,
        "first_seen": e.first_seen, "last_seen": e.last_seen, "expires": e.expires, "count": e.count, "cleared": e.cleared, "tainted": e.tainted, "sessions": e.sessions.len(), "portable": e.portable(),
        "paths": e.paths.iter().map(|p| shown_folder(p)).collect::<Vec<_>>(), "files": e.evidence.iter().filter_map(|x| x.file.as_ref()).map(|f| mem::display_name(&f.rel)).collect::<Vec<_>>(), "tools": tools, "kinds": kinds,
        "evidence": e.evidence.iter().map(|x| json!({ "ts": x.ts, "tool": x.tool, "who": mem::tool_name(&x.tool), "file": x.file.as_ref().map(|f| mem::display_name(&f.rel)), "path": x.file.as_ref().map(|f| shown_file(&f.rel)), "source": x.source, "kinds": x.kinds, "seq": x.seq })).collect::<Vec<_>>(),
        "unlisted": unlisted, "unlisted_or_more": or_more, "imported": e.imported,
    })
}

async fn list(State(app): State<AppRef>) -> ApiResult {
    let sh = running(&app)?;
    expire(&app, &sh);
    let now = Utc::now();
    let st = sh.store.lock().unwrap();
    let count = |f: &dyn Fn(&Entry) -> bool| st.entries.iter().filter(|e| f(e)).count();
    let mut entries: Vec<&Entry> = st.entries.iter().collect();
    entries.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
    Ok(Json(json!({
        "counts": {
            "flagged": count(&|e| e.state == mem::State::Flagged && e.origin == mem::Origin::Local),
            "false_alarms": count(&|e| e.state == mem::State::Dismissed),
            "imported": count(&|e| e.origin == mem::Origin::Imported),
        },
        "tainted_this_week": st.tainted_this_week(now),
        "limits": { "days": mem::LIFETIME_DAYS, "false_alarm_days": mem::DISMISSED_DAYS, "entries": mem::MAX_LOCAL, "imported": mem::MAX_IMPORTED, "new_per_day": mem::NEW_PER_DAY, "new_per_session": mem::NEW_PER_SESSION },
        "left_out": *sh.left_out.lock().unwrap(),
        "entries": entries.into_iter().map(entry_json).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize, Default)]
struct DismissReq {
    /// The findings the page named in its question: `seq` of each piece of evidence.
    #[serde(default)]
    seen: Option<Vec<u64>>,
}

async fn dismiss(State(app): State<AppRef>, AxPath(id): AxPath<String>, body: Option<Json<DismissReq>>) -> ApiResult {
    let sh = running(&app)?;
    let seen = body.and_then(|b| b.0.seen);
    let e = sh.store.lock().unwrap().dismiss(&id, seen.as_deref(), Utc::now()).cloned().ok_or_else(|| refuse(StatusCode::NOT_FOUND, "This entry is no longer in memory."))?;
    sh.drop_hits(Some(&id));
    app.record(Draft::new("memory", "memory.dismissed", "user").resource(e.label()).details(json!({ "id": e.id, "kind": e.kind })));
    saved(&sh, &app)?;
    Ok(Json(entry_json(&e)))
}

async fn forget(State(app): State<AppRef>, AxPath(id): AxPath<String>) -> ApiResult {
    let sh = running(&app)?;
    let e = sh.store.lock().unwrap().forget(&id).ok_or_else(|| refuse(StatusCode::NOT_FOUND, "This entry is no longer in memory."))?;
    sh.drop_hits(Some(&id));
    app.record(Draft::new("memory", "memory.forgotten", "user").resource(e.label()).details(json!({ "id": e.id, "kind": e.kind })));
    saved(&sh, &app)?;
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
    // What another program still has open is not known here yet, and would come back later.
    crate::follow::read_again(&app);
    if crate::follow::waits(&sh.file) {
        return Err(refuse(StatusCode::CONFLICT, "Another program has the security memory open (memory.json), so nothing was forgotten. Close a program that may have it open, such as an editor or a backup, and try again."));
    }
    let removed = sh.store.lock().unwrap().forget_all();
    sh.drop_hits(None);
    app.record(Draft::new("memory", "memory.forgotten", "user").details(json!({ "all": removed })));
    saved(&sh, &app)?;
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
    expire(&app, &sh);
    let rep = sh.store.lock().unwrap().import(Utc::now(), &text, &b.name, b.dry_run).map_err(|why| refuse(StatusCode::BAD_REQUEST, why))?;
    if !b.dry_run {
        app.record(Draft::new("memory", "memory.imported", "user").details(json!({ "added": rep.added, "skipped": rep.skipped_count, "total": rep.total })));
        saved(&sh, &app)?;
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
