//! Emergency lockdown: one switch that freezes every sandbox, refuses new actions from protected AI tools, and takes back what was allowed, until the person ends it.
//!
//! What happens when it starts ([`begin`]), the fast and important things first:
//! 1. the in-memory flag is set, then `<data>\lockdown.json` is written (the hook program reads
//!    that file when the daemon is down). Nothing slow comes before the flag;
//! 2. every sandbox is frozen (suspended, not killed: unsaved work survives), each on its own
//!    thread with a time limit. Its network and AI access are cut by the flag alone
//!    ([`holds`]), with no setting changed, so nothing has to be put back afterwards. Its
//!    MCP servers run outside the frozen agent, so they are stopped;
//! 3. every question that waits in AgentWarden is answered "no". One that an AI tool shows on
//!    its own screen cannot be closed from here: the page says to answer it there with no;
//! 4. `lockdown.started` is recorded and the audit log anchored, on a thread of its own, so a
//!    slow log or Event Log can never delay 1 to 3.
//!
//! While it is on, Guard mode refuses everything that is not known to be read-only (the
//! adviser below), and the dashboard's own requests are refused unless they make things
//! safer ([`refuses`]). Ending it lifts the switch and nothing else: sandboxes stay frozen
//! until the person resumes each one.
//!
//! **Never lock the person out.** At startup only a file that can be read and says "on"
//! means ON; a damaged or missing file means OFF and is reported. Nothing rewrites the file
//! behind the person's back: deleting it and starting AgentWarden again is the manual way out.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{json, Value};
use warden_core::audit::Filter;
use warden_core::event::{Draft, Severity};
use warden_core::guard::{Action, Assessment, Rule};
use warden_core::lockdown::{self as file, Lock, LockFile};

use crate::advise::{Advice, Adviser, SessionView};
use crate::api::{Caller, Cred};
use crate::state::{AppRef, Sandbox};

/// The promise: this long after the request at the latest, the answer says for every
/// sandbox whether it is frozen. A sandbox that takes longer is reported, never waited for.
pub const FREEZE_LIMIT: Duration = Duration::from_secs(2);

/// What the dashboard is told when lockdown refuses one of its requests (HTTP 423).
pub const LOCKED: &str = "Lockdown is on, so this is switched off. End lockdown first.";

/// How long a start of the daemon waits for a lockdown file that another program holds.
const BUSY_FILE_WAIT: Duration = Duration::from_secs(2);

const DENIED_WHY: &str = "lockdown is on: every waiting question was answered \"no\"";

/// One daemon's lockdown state. There is one per data folder (exactly one in a running
/// daemon; tests run several daemons' worth of state in one process).
struct Switch {
    data: PathBuf,
    /// The switch itself. Read on every request, hook call and connection.
    on: AtomicBool,
    /// Held while lockdown starts or ends, so the two never interleave.
    busy: Mutex<()>,
    ctl: Mutex<Ctl>,
    /// Sandboxes that were running and that this lockdown froze: what the person may want
    /// to resume after it ends.
    froze: Mutex<BTreeSet<String>>,
    /// The audit record of `lockdown.started` (0: not recorded yet).
    started_seq: AtomicU64,
    /// The thread that writes that record, until `end` has waited for it.
    recording: Mutex<Option<JoinHandle<()>>>,
    refused_actions: AtomicU64,
    refused_requests: AtomicU64,
}

#[derive(Default)]
struct Ctl {
    now: Option<LockFile>,
    file_step: Option<Step>,
    run: Option<Arc<Run>>,
    /// Lockdown had been on, but its file could not be used at startup: `{cause, at, seq}`.
    lost: Option<Value>,
    /// This lockdown comes from a file found at startup that AgentWarden's own records do
    /// not explain.
    found: bool,
    /// The last lockdown has ended, but its file could not be deleted.
    file_left: bool,
}

/// One pass over the sandboxes. The workers put their results here; a result that arrives
/// after the time limit still shows up in `GET /api/lockdown`.
struct Run {
    t0: Instant,
    sandboxes: Vec<String>,
    done: Mutex<BTreeMap<String, Step>>,
    cv: Condvar,
}

const QUESTIONS: &str = "questions";

#[derive(Clone, Serialize)]
struct Step {
    /// "file" | "questions" | "sandbox"
    name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox: Option<String>,
    /// For a sandbox: "frozen" | "stopped" | "idle" | "failed" | "no_answer".
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<&'static str>,
    ok: bool,
    /// Milliseconds from the request until this was done, rounded up; `us` is the same in microseconds.
    ms: u64,
    us: u64,
    note: String,
    /// For "questions": how many were answered "no". For a sandbox: how many of its MCP
    /// servers were stopped.
    #[serde(skip)]
    count: usize,
}

/// What one pass did, in numbers, for the `lockdown.started` record.
struct Tally {
    frozen: usize,
    stopped: usize,
    idle: usize,
    /// Sandboxes that were not dealt with in time.
    failed: usize,
    questions: usize,
    mcp_stopped: usize,
}

static SWITCHES: RwLock<Vec<Arc<Switch>>> = RwLock::new(Vec::new());

/// The emergency path must keep working after some other thread panicked with a lock held.
fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn find(data: &Path) -> Option<Arc<Switch>> {
    SWITCHES.read().unwrap_or_else(|e| e.into_inner()).iter().find(|s| s.data == data).cloned()
}

fn switch(app: &AppRef) -> Arc<Switch> {
    if let Some(s) = find(&app.data) {
        return s;
    }
    let mut all = SWITCHES.write().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = all.iter().find(|s| s.data == app.data) {
        return s.clone();
    }
    let s = Arc::new(Switch {
        data: app.data.clone(),
        on: AtomicBool::new(false),
        busy: Mutex::new(()),
        ctl: Mutex::default(),
        froze: Mutex::default(),
        started_seq: AtomicU64::new(0),
        recording: Mutex::default(),
        refused_actions: AtomicU64::new(0),
        refused_requests: AtomicU64::new(0),
    });
    all.push(s.clone());
    s
}

/// Whether lockdown is on. Cheap enough for every request and hook call.
pub fn is_on(app: &AppRef) -> bool {
    SWITCHES.read().unwrap_or_else(|e| e.into_inner()).iter().any(|s| s.on.load(Ordering::SeqCst) && s.data == app.data)
}

/// Whether lockdown cuts this sandbox off: no network, no AI access, no answers to its
/// questions. For the places that only have the sandbox at hand (its folder is inside the
/// data folder of the daemon it belongs to).
pub fn holds(sb: &Sandbox) -> bool {
    SWITCHES.read().unwrap_or_else(|e| e.into_inner()).iter().any(|s| s.on.load(Ordering::SeqCst) && sb.dir.starts_with(&s.data))
}

/// For `sandbox::start` and `sandbox::resume`, right after they set an agent running. The
/// sandbox no longer counts as "still paused from the lockdown". True if lockdown is on:
/// it was pressed in this very moment, and its pass over the sandboxes looked at this one
/// before there was anything to freeze. The caller must then stop or freeze the agent.
pub fn runs_again(app: &AppRef, sb: &Sandbox) -> bool {
    let Some(sw) = find(&app.data) else { return false };
    locked(&sw.froze).remove(&sb.id);
    sw.on.load(Ordering::SeqCst)
}

/// Whether a request of the signed-in person is refused because lockdown is on. Looking is
/// always fine (every GET). Changing something is fine only where it makes things safer or
/// ends the lockdown: the lockdown routes, pausing or stopping a sandbox, answering a
/// question (the answer is "no" whatever was clicked), marking alerts as seen, the test lab's
/// pretend messages (nothing is run, and its report says that lockdown is on), opening the
/// dashboard in a browser, undoing what
/// an AI tool changed (Guard mode's restore puts files back and saves the present version
/// first; while lockdown is on it refuses to undo an undo, which would bring back the AI
/// tool's version), and removing protection from a tool, so that a tool the person needs is never
/// held hostage.
pub fn refuses(app: &AppRef, method: &Method, path: &str) -> bool {
    if method == Method::GET || method == Method::HEAD || !is_on(app) {
        return false;
    }
    let one = |part: &str| !part.is_empty() && !part.contains('/');
    let verb_of = |prefix: &str| path.strip_prefix(prefix).and_then(|rest| rest.split_once('/')).filter(|(id, _)| one(id)).map(|(_, verb)| verb);
    let fine = method == Method::POST
        && (matches!(path, "/api/lockdown/start" | "/api/lockdown/end" | "/api/testlab/guard" | "/api/guard/seen" | "/api/dashboard/link" | "/api/auditcheck/check")
            || path.strip_prefix("/api/approvals/").is_some_and(one)
            || matches!(verb_of("/api/sandboxes/"), Some("pause" | "terminate"))
            || verb_of("/api/integrations/") == Some("unprotect")
            || verb_of("/api/guard/sessions/") == Some("restore"));
    if !fine {
        switch(app).refused_requests.fetch_add(1, Ordering::Relaxed);
    }
    !fine
}

/// Guard mode's part of lockdown: refuse everything that is not known to be read-only.
struct Stop;

impl Adviser for Stop {
    fn name(&self) -> &'static str {
        "lockdown"
    }

    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        let sw = find(&app.data).filter(|s| s.on.load(Ordering::SeqCst))?;
        if file::allows(&a.kind, fixed.rule) {
            return None;
        }
        if !s.lab {
            sw.refused_actions.fetch_add(1, Ordering::Relaxed);
        }
        let seq = sw.started_seq.load(Ordering::Relaxed);
        let reason = "Lockdown is on: you pressed the emergency stop, so AgentWarden refuses everything except reading until you end lockdown.";
        Some(Advice { source: "lockdown", floor: Rule::Block, reason: reason.into(), key: "lockdown".into(), evidence_seq: if seq > 0 { vec![seq] } else { vec![] } })
    }
}

/// Starts this part's background work and registers its adviser (see `crate::advise`).
/// Runs after the sandboxes are loaded and before the first request is served, so a
/// restart never opens a gap in a lockdown.
pub fn start(app: &AppRef) {
    crate::advise::register(Arc::new(Stop));
    let sw = switch(app);
    let path = file::path(&app.data);
    // The audit log's last word on lockdown.
    let last = app.audit.query(&Filter { category: Some("lockdown".into()), limit: Some(1), ..Default::default() }).into_iter().next();
    let was_on = last.as_ref().is_some_and(|e| matches!(e.action.as_str(), "lockdown.started" | "lockdown.kept"));
    let cause = match read_patiently(&app.data, BUSY_FILE_WAIT) {
        // The person ended exactly this lockdown, but its file could not be deleted then.
        // Ended is ended: a leftover file must not bring it back.
        Lock::On(now) if !now.id.is_empty() && last.as_ref().is_some_and(|e| e.action == "lockdown.ended" && e.details["id"] == now.id.as_str()) => {
            locked(&sw.ctl).file_left = !remove(&path);
            None
        }
        Lock::On(now) => {
            sw.on.store(true, Ordering::SeqCst);
            app.record(Draft::new("lockdown", "lockdown.kept", "daemon").severity(Severity::High).details(json!({ "id": now.id, "since": now.since, "found": !was_on })));
            let mut ctl = locked(&sw.ctl);
            ctl.now = Some(now);
            ctl.found = !was_on;
            return;
        }
        Lock::Off => {
            let said_off = path.exists();
            // A leftover file that says "off" is not needed for anything.
            let _ = std::fs::remove_file(&path);
            was_on.then_some(json!({ "cause": if said_off { "changed" } else { "missing" } }))
        }
        // Off. Never locked out by a broken file.
        unusable => {
            // Sets a file with damaged content aside and records `health.file_damaged`. For one that
            // another program still has open, this start has waited long enough.
            if matches!(unusable, Lock::Damaged(_)) {
                let _: LockFile = crate::follow::load(app, &path);
            }
            if path.exists() {
                let _ = std::fs::rename(&path, path.with_file_name(format!("lockdown.json.bad-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"))));
            }
            // The number of Windows' error tells "another program held it" from "damaged".
            Some(json!({ "cause": "damaged", "os_error": if let Lock::Unreadable(code) = unusable { code } else { None } }))
        }
    };
    // Said loudly: the person may believe the emergency stop still holds.
    if let Some(mut lost) = cause {
        let ev = app.record(Draft::new("lockdown", "lockdown.lost", "daemon").severity(Severity::High).details(lost.clone()));
        lost["at"] = json!(ev.ts);
        lost["seq"] = json!(ev.seq);
        locked(&sw.ctl).lost = Some(lost);
    }
}

/// Reads the lockdown file when the daemon starts. Another program (a virus scanner, a
/// backup) can hold a file for a moment, and a lockdown must not be dropped for that: a
/// file that cannot be opened is tried again until `limit` has passed.
fn read_patiently(data: &Path, limit: Duration) -> Lock {
    let give_up = Instant::now() + limit;
    loop {
        match file::read(data) {
            Lock::Unreadable(_) if Instant::now() < give_up => std::thread::sleep(Duration::from_millis(100)),
            lock => return lock,
        }
    }
}

/// Where a lockdown was started or ended, as one of the words the records use: the tray
/// icon, AgentWarden's setup (it ends a lockdown before it updates or removes AgentWarden),
/// or the dashboard.
fn by_word(by: &str) -> &'static str {
    match by {
        "tray" => "tray",
        "setup" => "setup",
        _ => "dashboard",
    }
}

/// Starts lockdown, or, if it is already on, freezes whatever is not frozen yet. Returns
/// what `GET /api/lockdown` returns. Blocks for at most [`FREEZE_LIMIT`] (plus the file
/// write), so call it from a thread of its own.
pub fn begin(app: &AppRef, by: &str) -> Value {
    let t0 = Instant::now();
    let sw = switch(app);
    // 1. The flag. From here on every gate refuses; nothing slow may come before this line.
    sw.on.store(true, Ordering::SeqCst);
    let _one_at_a_time = locked(&sw.busy);
    // An `end` that held `busy` until now has just cleared the flag again.
    sw.on.store(true, Ordering::SeqCst);
    let (fresh, now) = {
        let mut ctl = locked(&sw.ctl);
        let fresh = ctl.now.is_none();
        if fresh {
            *ctl = Ctl { now: Some(LockFile { v: 1, on: true, id: warden_core::short_id(), since: warden_core::now_rfc3339(), by: by_word(by).into() }), ..Default::default() };
        }
        (fresh, ctl.now.clone().unwrap_or_default())
    };
    if fresh {
        locked(&sw.froze).clear();
        sw.started_seq.store(0, Ordering::Relaxed);
        sw.refused_actions.store(0, Ordering::Relaxed);
        sw.refused_requests.store(0, Ordering::Relaxed);
    }

    // 2 and 3 start now, each on its own thread: one stuck sandbox or a slow audit write
    // holds up nothing else.
    let sbs: Vec<Arc<Sandbox>> = app.sandboxes.read().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
    // Counted here: a network question also gives up by itself as soon as its sandbox is cut off.
    let waiting = questions(app);
    let run = Arc::new(Run { t0, sandboxes: sbs.iter().map(|s| s.id.clone()).collect(), done: Mutex::default(), cv: Condvar::new() });
    for sb in sbs {
        let (app, sw, run) = (app.clone(), sw.clone(), run.clone());
        std::thread::spawn(move || {
            let (outcome, ok, note, servers) = freeze(&app, &sw, &sb);
            run.finish(sb.id.clone(), Step { name: "sandbox", sandbox: Some(sb.id.clone()), outcome: Some(outcome), ok, ms: 0, us: 0, note, count: servers });
        });
    }
    {
        let (app, run) = (app.clone(), run.clone());
        std::thread::spawn(move || {
            // Every sandbox, not only the ones counted: a question may have arrived since.
            for id in &run.sandboxes {
                crate::approvals::cancel_for(&app, id, DENIED_WHY);
                crate::asks::cancel_for(&app, id, DENIED_WHY);
            }
            // Those about AI tools outside a sandbox are counted as they are answered: no
            // sandbox that is cut off takes them away before.
            let n = waiting.values().sum::<usize>() + crate::guard::lockdown_began(&app, DENIED_WHY);
            run.finish(QUESTIONS.into(), Step { name: "questions", sandbox: None, outcome: None, ok: true, ms: 0, us: 0, note: format!("{n} waiting question{} answered \"no\".", if n == 1 { " was" } else { "s were" }), count: n });
        });
    }
    locked(&sw.ctl).run = Some(run.clone());

    // 1, second half: the file, for the hook program and for the next start of the daemon.
    let saved = crate::follow::save(&file::path(&app.data), &now);
    let note = match &saved {
        Ok(()) => String::new(),
        Err(e) => format!("lockdown.json could not be written ({e:#}). Lockdown is on now, but it would not survive a restart of AgentWarden."),
    };
    let us = t0.elapsed().as_micros() as u64;
    locked(&sw.ctl).file_step = Some(Step { name: "file", sandbox: None, outcome: None, ok: saved.is_ok(), ms: us.div_ceil(1000), us, note, count: 0 });

    let n = run.wait(t0 + FREEZE_LIMIT);

    // 4. The record, off this thread: the answer never waits for the audit log or the Event Log.
    if fresh {
        let (app, sw2, frozen_ms) = (app.clone(), sw.clone(), run.frozen_us().map(|us| us.div_ceil(1000)));
        let recording = std::thread::spawn(move || {
            let (seq, hash) = app.audit.head();
            let ev = app.record(Draft::new("lockdown", "lockdown.started", "user").severity(if n.failed > 0 { Severity::Critical } else { Severity::High }).details(json!({
                "id": now.id, "by": now.by, "frozen": n.frozen, "stopped": n.stopped, "idle": n.idle, "failed": n.failed, "mcp_stopped": n.mcp_stopped,
                "questions_denied": n.questions, "frozen_ms": frozen_ms, "head": { "seq": seq, "hash": hash } })));
            sw2.started_seq.store(ev.seq, Ordering::Relaxed);
            app.audit.anchor_now("lockdown");
        });
        *locked(&sw.recording) = Some(recording);
    }
    view(app)
}

impl Run {
    fn finish(&self, key: String, mut step: Step) {
        step.us = self.t0.elapsed().as_micros() as u64;
        step.ms = step.us.div_ceil(1000);
        locked(&self.done).insert(key, step);
        self.cv.notify_all();
    }

    /// Waits until every worker is done or the deadline has passed.
    fn wait(&self, deadline: Instant) -> Tally {
        let mut done = locked(&self.done);
        while done.len() < self.sandboxes.len() + 1 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            done = self.cv.wait_timeout(done, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        let count = |what: &str| done.values().filter(|s| s.outcome == Some(what)).count();
        let (frozen, stopped, idle) = (count("frozen"), count("stopped"), count("idle"));
        let questions = done.get(QUESTIONS).map(|s| s.count).unwrap_or(0);
        let mcp_stopped = done.values().filter(|s| s.name == "sandbox").map(|s| s.count).sum();
        Tally { frozen, stopped, idle, failed: self.sandboxes.len() - frozen - stopped - idle, questions, mcp_stopped }
    }

    /// The step of every sandbox, in a fixed order; "no_answer" for one whose worker is not done.
    fn sandbox_steps(&self) -> Vec<Step> {
        let done = locked(&self.done);
        let waited = self.t0.elapsed().as_micros() as u64;
        self.sandboxes
            .iter()
            .map(|id| {
                done.get(id).cloned().unwrap_or_else(|| Step {
                    name: "sandbox",
                    sandbox: Some(id.clone()),
                    outcome: Some("no_answer"),
                    ok: false,
                    ms: waited.div_ceil(1000),
                    us: waited,
                    note: format!("It did not freeze within {} seconds. Its network and AI access are cut; stop it yourself if it is still running.", FREEZE_LIMIT.as_secs()),
                    count: 0,
                })
            })
            .collect()
    }

    /// Microseconds from the request until every sandbox was dealt with; None while one is not.
    fn frozen_us(&self) -> Option<u64> {
        let steps = self.sandbox_steps();
        steps.iter().all(|s| s.ok).then(|| steps.iter().map(|s| s.us).max().unwrap_or(0))
    }
}

/// Freezes one sandbox. Returns the outcome word, whether that is good enough, a note, and
/// how many of its MCP servers were stopped.
fn freeze(app: &AppRef, sw: &Switch, sb: &Arc<Sandbox>) -> (&'static str, bool, String, usize) {
    // Open connections first: their watchers re-check `approvals::sandbox_live`, which is
    // false from the moment the flag was set. The stored setting is not touched.
    let connected = sb.meta.read().unwrap_or_else(|e| e.into_inner()).network.connected;
    let _ = sb.connected.send(connected);
    let (outcome, ok, mut note) = freeze_agent(app, sw, sb);
    // The sandbox's MCP servers run in a job of their own, so freezing the agent does not
    // reach a tool call one of them is working on. They are stopped: a frozen server would
    // have to be woken again with its agent, and no new one is started during lockdown.
    let servers = crate::mcp::host::stop_sessions(&sb.id, |_| true);
    if servers > 0 {
        note += &format!(" {servers} MCP server{} of this sandbox {} stopped.", if servers == 1 { "" } else { "s" }, if servers == 1 { "was" } else { "were" });
    }
    (outcome, ok, note, servers)
}

fn freeze_agent(app: &AppRef, sw: &Switch, sb: &Arc<Sandbox>) -> (&'static str, bool, String) {
    let alive = |sb: &Sandbox| sb.running_agent().is_some_and(|a| a.alive());
    if !alive(sb) {
        return ("idle", true, "Nothing was running.".into());
    }
    let was_running = sb.status() == "running";
    match crate::sandbox::pause(app, sb, "emergency lockdown", "user") {
        Ok(()) => {
            if was_running {
                locked(&sw.froze).insert(sb.id.clone());
            }
            ("frozen", true, "Paused. Network and AI access are cut.".into())
        }
        // `pause` fails closed: an agent that cannot be frozen is stopped instead.
        Err(_) if sb.status() == "stopped" => ("stopped", true, "It could not be paused, so it was stopped instead.".into()),
        Err(_) if !alive(sb) => ("idle", true, "It ended by itself.".into()),
        Err(e) => ("failed", false, format!("It could not be paused or stopped ({e:#}). Its network and AI access are cut; stop it yourself.")),
    }
}

/// How many questions each sandbox of this daemon is waiting on. Memory only.
fn questions(app: &AppRef) -> BTreeMap<String, usize> {
    let mut waiting = BTreeMap::new();
    for q in crate::approvals::list(app).iter().chain(crate::asks::list().iter()) {
        // `asks` keeps one list for the whole process; only this daemon's sandboxes are ours.
        if let Some(id) = q["sandbox_id"].as_str().filter(|id| app.sandbox(id).is_some()) {
            *waiting.entry(id.to_string()).or_insert(0) += 1;
        }
    }
    waiting
}

/// Ends lockdown. Lifts the switch and nothing else: sandboxes stay frozen until the person
/// resumes each one. Returns what `GET /api/lockdown` returns. Can block for a few seconds
/// (a start that is still freezing sandboxes, a file another program holds), so call it
/// from a thread of its own.
pub fn end(app: &AppRef, by: &str) -> Value {
    let sw = switch(app);
    let _one_at_a_time = locked(&sw.busy);
    let path = file::path(&app.data);
    // `lockdown.started` first: the log must never say "ended" before it says "started",
    // or the next start of the daemon would report a lockdown that went missing.
    if let Some(recording) = locked(&sw.recording).take() {
        let _ = recording.join();
    }
    let Some(was) = locked(&sw.ctl).now.take() else {
        // Not on. If the last lockdown's file could not be deleted, it may be possible now.
        let mut ctl = locked(&sw.ctl);
        ctl.file_left = ctl.file_left && std::fs::remove_file(&path).is_err() && path.exists();
        drop(ctl);
        return view(app);
    };
    // The file first: if the daemon stops right here, the next start must not bring back a
    // lockdown the person has just ended.
    let file_left = !remove(&path) && crate::follow::save(&path, &LockFile { on: false, ..was.clone() }).is_err();
    crate::guard::lockdown_ends(app);
    sw.on.store(false, Ordering::SeqCst);
    {
        let mut ctl = locked(&sw.ctl);
        ctl.run = None;
        ctl.file_step = None;
        ctl.found = false;
        ctl.file_left = file_left;
    }
    let lasted_s = chrono::DateTime::parse_from_rfc3339(&was.since).map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds().max(0)).unwrap_or(0);
    app.record(Draft::new("lockdown", "lockdown.ended", "user").severity(Severity::High).details(json!({
        "id": was.id, "by": by_word(by), "lasted_s": lasted_s, "still_paused": still_paused(app, &sw).len(),
        "refused_actions": sw.refused_actions.load(Ordering::Relaxed), "refused_requests": sw.refused_requests.load(Ordering::Relaxed), "file_left": file_left })));
    app.audit.anchor_now("lockdown-end");
    view(app)
}

/// Deletes the lockdown file. Windows refuses while another program has it open, so try
/// for a moment. True if the file is gone.
fn remove(path: &Path) -> bool {
    for _ in 0..20 {
        match std::fs::remove_file(path) {
            Ok(()) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    false
}

/// The sandboxes this lockdown froze that are still paused.
fn still_paused(app: &AppRef, sw: &Switch) -> Vec<String> {
    locked(&sw.froze).iter().filter(|id| app.sandbox(id).is_some_and(|sb| sb.status() == "paused")).cloned().collect()
}

fn view(app: &AppRef) -> Value {
    let sw = switch(app);
    let ctl = locked(&sw.ctl);
    let mut steps: Vec<Step> = ctl.file_step.iter().cloned().collect();
    let mut frozen_us = None;
    if let Some(run) = &ctl.run {
        steps.extend(locked(&run.done).get(QUESTIONS).cloned());
        steps.extend(run.sandbox_steps());
        frozen_us = run.frozen_us();
    }
    let mut sandboxes: Vec<Value> = app
        .sandboxes
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|sb| !crate::testlab::is_lab(&sb.id))
        .map(|sb| json!({ "id": sb.id, "name": sb.meta.read().unwrap_or_else(|e| e.into_inner()).name, "status": sb.status() }))
        .collect();
    sandboxes.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let now = ctl.now.as_ref();
    let seq = sw.started_seq.load(Ordering::Relaxed);
    json!({
        "on": now.is_some(),
        "id": now.map(|n| n.id.clone()),
        // A file that did not come from AgentWarden may say neither.
        "since": now.map(|n| n.since.clone()).filter(|t| !t.is_empty()),
        "by": now.filter(|n| !n.by.is_empty()).map(|n| by_word(&n.by)),
        "found": ctl.found,
        "promise_ms": FREEZE_LIMIT.as_millis() as u64,
        "frozen_ms": frozen_us.map(|us| us.div_ceil(1000)),
        "frozen_us": frozen_us,
        "steps": steps,
        "sandboxes": sandboxes,
        "still_paused": still_paused(app, &sw),
        "refused": { "actions": sw.refused_actions.load(Ordering::Relaxed), "requests": sw.refused_requests.load(Ordering::Relaxed) },
        "record": (seq > 0).then_some(seq),
        "lost": ctl.lost,
        "file_left": ctl.file_left,
    })
}

/// Where a request says it comes from: `{"by":"tray"}` from the tray icon, `{"by":"setup"}`
/// from AgentWarden's setup (ending only: setup never starts a lockdown, so a start that says
/// so counts as the dashboard), anything else counts as the dashboard. The body is only this label, so whatever arrives (nothing,
/// something that is not JSON) must never make the emergency stop fail.
fn origin(body: &[u8]) -> &'static str {
    serde_json::from_slice::<Value>(body).map_or("dashboard", |v| by_word(v["by"].as_str().unwrap_or("")))
}

/// The middleware already keeps the analyst's and the hook program's tokens away from these
/// routes; this is the second lock on the same door.
fn person_only(c: &Caller) -> Result<(), Response> {
    if c.cred == Cred::User {
        return Ok(());
    }
    Err((StatusCode::FORBIDDEN, Json(json!({ "error": "only the signed-in person can start or end lockdown" }))).into_response())
}

/// Runs `work` on a thread of its own and answers with its result. Starting and ending wait
/// (for sandboxes, a file, the audit log), and must neither hold up the workers that serve
/// every other request nor queue behind slow work on the blocking pool.
async fn on_its_own_thread(app: AppRef, work: impl FnOnce(&AppRef) -> Value + Send + 'static) -> Response {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let a2 = app.clone();
    std::thread::spawn(move || {
        let _ = tx.send(work(&a2));
    });
    Json(rx.await.unwrap_or_else(|_| view(&app))).into_response()
}

async fn get_state(State(app): State<AppRef>) -> Json<Value> {
    Json(view(&app))
}

async fn post_start(State(app): State<AppRef>, Extension(c): Extension<Caller>, body: Bytes) -> Response {
    if let Err(no) = person_only(&c) {
        return no;
    }
    let by = match origin(&body) {
        "setup" => "dashboard",
        by => by,
    };
    on_its_own_thread(app, move |app| begin(app, by)).await
}

async fn post_end(State(app): State<AppRef>, Extension(c): Extension<Caller>, body: Bytes) -> Response {
    if let Err(no) = person_only(&c) {
        return no;
    }
    let by = origin(&body);
    on_its_own_thread(app, move |app| end(app, by)).await
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/lockdown", get(get_state)).route("/api/lockdown/start", post(post_start)).route("/api/lockdown/end", post(post_end))
}

/// How many actions of AI tools were refused since lockdown began.
#[cfg(test)]
pub fn refused_for_test(app: &AppRef) -> u64 {
    switch(app).refused_actions.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::testutil;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    use warden_core::guard::ActionKind;
    use warden_core::platform::{Access, AclReport, Capability, Identity, Isolator, LaunchSpec, PauseFailed, RunningAgent, Sink, Stats};

    /// A stand-in for a sandboxed agent's processes.
    #[derive(Default)]
    struct Fake {
        paused: AtomicBool,
        dead: AtomicBool,
        /// `pause` does not return until this is cleared.
        stuck: AtomicBool,
        /// `pause` fails, and the platform stops the agent instead (fail closed).
        cannot_freeze: bool,
        /// `resume` does not return until this is cleared; `in_resume` says it got that far.
        resume_held: AtomicBool,
        in_resume: AtomicBool,
    }

    impl RunningAgent for Fake {
        fn pid(&self) -> u32 {
            1
        }
        fn pause(&self) -> anyhow::Result<()> {
            while self.stuck.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            if self.cannot_freeze {
                self.dead.store(true, Ordering::SeqCst);
                return Err(PauseFailed { detail: "test".into(), terminated: true, terminate_error: None }.into());
            }
            self.paused.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn resume(&self) -> anyhow::Result<()> {
            self.in_resume.store(true, Ordering::SeqCst);
            while self.resume_held.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            self.paused.store(false, Ordering::SeqCst);
            Ok(())
        }
        fn terminate(&self) -> anyhow::Result<()> {
            self.dead.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn alive(&self) -> bool {
            !self.dead.load(Ordering::SeqCst)
        }
        fn stats(&self) -> Stats {
            Stats::default()
        }
    }

    fn running(app: &AppRef, id: &str, fake: Fake) -> (Arc<Sandbox>, Arc<Fake>) {
        let sb = testutil::sandbox(app, id, Default::default());
        let fake = Arc::new(fake);
        *sb.agent.lock().unwrap() = Some(fake.clone());
        (sb, fake)
    }

    fn lockdown_events(app: &AppRef, action: &str) -> Vec<warden_core::event::Event> {
        app.audit.query(&Filter { category: Some("lockdown".into()), ..Default::default() }).into_iter().filter(|e| e.action == action).collect()
    }

    /// Waits for something another thread does. Generous: the build PC is busy.
    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !f() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    static NOTHING: Value = Value::Null;

    fn step<'a>(v: &'a Value, sandbox: &str) -> &'a Value {
        v["steps"].as_array().unwrap().iter().find(|s| s["sandbox"] == sandbox).unwrap_or(&NOTHING)
    }

    fn ask_spec(sid: &str) -> crate::asks::AskSpec {
        crate::asks::AskSpec {
            sandbox_id: sid.into(), kind: "tool".into(), title: "run a command: npm install".into(), detail: String::new(),
            kind_label: "test".into(), can_remember: true, timeout: Duration::from_secs(600), resource: "Bash: npm install".into(),
        }
    }

    #[tokio::test]
    async fn lockdown_freezes_cuts_and_takes_back_and_ending_resumes_nothing() {
        let app = testutil::app("lockdown-main");
        let (a, fa) = running(&app, "lkmaina001", Fake::default());
        let (b, fb) = running(&app, "lkmainb002", Fake::default());
        let (c, fc) = running(&app, "lkmainc003", Fake { cannot_freeze: true, ..Default::default() });
        let idle = testutil::sandbox(&app, "lkmaind004", Default::default());
        idle.set_status("stopped");
        let settings = |sb: &Sandbox| serde_json::to_value((&sb.meta.read().unwrap().network, &sb.meta.read().unwrap().gateway)).unwrap();
        let before = settings(&a);

        // A network question and a tool question are waiting for the person.
        let a2 = app.clone();
        let net = tokio::spawn(async move { crate::approvals::ask(&a2, "lkmaina001", "files.example", 443, Draft::new("approval", "approval.requested", "proxy").sandbox("lkmaina001")).await });
        let a2 = app.clone();
        let tool = tokio::spawn(async move { crate::asks::ask(&a2, ask_spec("lkmainb002")).await });
        testutil::wait_pending(&app, 1).await;
        while !crate::asks::list().iter().any(|q| q["sandbox_id"] == "lkmainb002") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!is_on(&app) && !holds(&a));

        let v = begin(&app, "dashboard");
        assert_eq!(v["on"], true);
        assert!(is_on(&app) && holds(&a) && holds(&idle));
        assert!(fa.paused.load(Ordering::SeqCst) && fb.paused.load(Ordering::SeqCst), "the agents are frozen, not killed");
        assert!(fa.alive() && fb.alive());
        assert_eq!((a.status(), b.status(), c.status(), idle.status()), ("paused".into(), "paused".into(), "stopped".into(), "stopped".into()));
        assert!(!fc.alive(), "an agent that cannot be frozen is stopped instead");
        assert_eq!(step(&v, "lkmaina001")["outcome"], "frozen");
        assert_eq!(step(&v, "lkmainc003")["outcome"], "stopped");
        assert_eq!(step(&v, "lkmaind004")["outcome"], "idle");
        assert!(v["steps"].as_array().unwrap().iter().all(|s| s["ok"] == true), "{v}");
        assert!(v["frozen_ms"].as_u64().is_some_and(|ms| ms <= FREEZE_LIMIT.as_millis() as u64), "{v}");

        // The file the hook program reads says the same.
        assert!(file::is_on(&app.data));
        assert_eq!(Some(file::read(&app.data)), locked(&switch(&app).ctl).now.clone().map(Lock::On));

        // Both waiting questions were answered "no".
        assert!(net.await.unwrap().is_err());
        let answer = tool.await.unwrap();
        assert!(!answer.allow && !answer.remember);
        assert!(crate::approvals::list(&app).is_empty());

        // Network and AI access are cut without touching a setting, and no new question is shown.
        assert!(!crate::approvals::sandbox_live(&a));
        assert_eq!(crate::asks::closed_reason(&app, "lkmaina001"), Some("lockdown is on"));
        assert_eq!(settings(&a), before, "no setting was changed, so nothing has to be put back");
        assert!(!crate::asks::ask(&app, ask_spec("lkmaina001")).await.allow);
        assert!(crate::approvals::ask(&app, "lkmaina001", "later.example", 443, Draft::new("approval", "approval.requested", "proxy").sandbox("lkmaina001")).await.is_err());
        assert!(crate::approvals::list(&app).is_empty() && !crate::asks::list().iter().any(|q| q["sandbox_id"] == "lkmaina001"));

        // Nothing can be resumed or started while it is on.
        assert!(crate::sandbox::resume(&app, &a).unwrap_err().to_string().contains("ockdown"));
        assert!(crate::sandbox::start(&app, &idle, None).unwrap_err().to_string().contains("ockdown"));
        assert!(fa.paused.load(Ordering::SeqCst));

        // One record, with the numbers.
        wait_until("lockdown.started", || !lockdown_events(&app, "lockdown.started").is_empty());
        let started = lockdown_events(&app, "lockdown.started").remove(0);
        assert_eq!(started.severity, Severity::High);
        assert_eq!((started.details["frozen"].as_u64(), started.details["stopped"].as_u64(), started.details["idle"].as_u64(), started.details["failed"].as_u64()), (Some(2), Some(1), Some(1), Some(0)));
        assert_eq!(started.details["questions_denied"], 2);
        assert!(started.details["head"]["hash"].as_str().is_some_and(|h| !h.is_empty()));

        // Pressing it again changes nothing and records nothing new.
        let again = begin(&app, "tray");
        assert_eq!((again["id"].clone(), again["by"].clone()), (v["id"].clone(), json!("dashboard")));
        wait_until("the record number", || view(&app)["record"].as_u64() == Some(started.seq));
        assert_eq!(lockdown_events(&app, "lockdown.started").len(), 1);

        // Ending lifts the switch and nothing else.
        let v = end(&app, "dashboard");
        assert_eq!(v["on"], false);
        assert!(!is_on(&app) && !holds(&a) && !file::path(&app.data).exists());
        assert_eq!((a.status(), b.status()), ("paused".into(), "paused".into()), "ending lockdown resumes nothing");
        assert!(fa.paused.load(Ordering::SeqCst) && fb.paused.load(Ordering::SeqCst));
        assert_eq!(v["still_paused"], json!(["lkmaina001", "lkmainb002"]));
        assert!(crate::approvals::sandbox_live(&a) && crate::asks::closed_reason(&app, "lkmaina001").is_none());
        let ended = lockdown_events(&app, "lockdown.ended").remove(0);
        assert_eq!((ended.details["still_paused"].as_u64(), ended.details["file_left"].as_bool()), (Some(2), Some(false)));

        // The person resumes each one.
        crate::sandbox::resume(&app, &a).unwrap();
        assert!(!fa.paused.load(Ordering::SeqCst));
        assert_eq!(view(&app)["still_paused"], json!(["lkmainb002"]));
        // Paused again later for another reason: that is no longer "paused from the lockdown".
        crate::sandbox::pause(&app, &a, "the analyst saw it read a key", "analyzer").unwrap();
        assert_eq!(view(&app)["still_paused"], json!(["lkmainb002"]));
        assert_eq!(end(&app, "dashboard")["on"], false, "ending twice is harmless");
        assert_eq!(lockdown_events(&app, "lockdown.ended").len(), 1);
    }

    #[test]
    fn a_stuck_sandbox_does_not_hold_up_the_others() {
        let app = testutil::app("lockdown-stuck");
        let (slow, fslow) = running(&app, "lkstucka01", Fake { stuck: AtomicBool::new(true), ..Default::default() });
        let (_fast, ffast) = running(&app, "lkstuckb02", Fake::default());
        let t0 = Instant::now();
        let v = begin(&app, "dashboard");
        // The stuck one would block for ever; the answer came back anyway.
        assert!(t0.elapsed() >= FREEZE_LIMIT && t0.elapsed() < FREEZE_LIMIT + Duration::from_secs(30), "{:?}", t0.elapsed());
        assert!(ffast.paused.load(Ordering::SeqCst), "the other sandbox is frozen");
        assert_eq!(step(&v, "lkstuckb02")["outcome"], "frozen");
        assert_eq!((step(&v, "lkstucka01")["outcome"].clone(), step(&v, "lkstucka01")["ok"].clone()), (json!("no_answer"), json!(false)));
        assert_eq!(v["frozen_ms"], Value::Null, "not every sandbox is frozen, and the answer says so");
        assert!(is_on(&app) && holds(&slow), "its network and AI access are cut all the same");
        wait_until("lockdown.started", || !lockdown_events(&app, "lockdown.started").is_empty());
        let started = lockdown_events(&app, "lockdown.started").remove(0);
        assert_eq!((started.details["failed"].as_u64(), started.severity), (Some(1), Severity::Critical));
        // When it does freeze after all, the state shows it.
        fslow.stuck.store(false, Ordering::SeqCst);
        wait_until("the late freeze", || step(&view(&app), "lkstucka01")["outcome"] == "frozen");
        assert!(view(&app)["frozen_ms"].as_u64().is_some());
        end(&app, "dashboard");
    }

    fn app_at(data: &Path) -> AppRef {
        let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        Arc::new(crate::state::App::new(data.to_path_buf(), crate::state::ApiTokens::generate().unwrap(), audit, Arc::new(warden_core::platform::UnsupportedIsolator("test")), data.join("agent"), None).unwrap())
    }

    /// Lockdown on, then the daemon goes away: everything in memory is gone, the folder stays.
    fn stopped_while_locked(tag: &str) -> PathBuf {
        let data = testutil::temp_dir(tag);
        let app = app_at(&data);
        start(&app);
        begin(&app, "dashboard");
        wait_until("lockdown.started", || !lockdown_events(&app, "lockdown.started").is_empty());
        wait_until("the record thread", || Arc::strong_count(&app) == 1);
        SWITCHES.write().unwrap().retain(|s| s.data != data);
        data
    }

    #[test]
    fn lockdown_survives_a_restart() {
        let data = stopped_while_locked("lockdown-restart");
        let app = app_at(&data);
        let sb = testutil::sandbox(&app, "lkrestart1", Default::default());
        sb.set_status("stopped");
        assert!(!is_on(&app));
        start(&app);
        assert!(is_on(&app) && holds(&sb));
        assert_eq!(lockdown_events(&app, "lockdown.kept").len(), 1);
        assert_eq!(lockdown_events(&app, "lockdown.kept")[0].details["found"], false);
        let v = view(&app);
        assert_eq!((v["on"].clone(), v["lost"].clone()), (json!(true), Value::Null));
        assert!(crate::sandbox::start(&app, &sb, None).is_err());
        // And it can be ended as usual.
        assert_eq!(end(&app, "tray")["on"], false);
        assert!(!is_on(&app) && !file::path(&data).exists());
        assert_eq!(lockdown_events(&app, "lockdown.ended")[0].details["by"], "tray");
    }

    #[test]
    fn a_damaged_or_deleted_file_means_off_and_is_reported() {
        // Damaged while AgentWarden was not running.
        let data = stopped_while_locked("lockdown-damaged");
        std::fs::write(file::path(&data), b"{ \"v\": 1, \"on\": tr").unwrap();
        let app = app_at(&data);
        start(&app);
        assert!(!is_on(&app), "a damaged file never locks the person out");
        assert_eq!(view(&app)["lost"]["cause"], "damaged");
        assert_eq!(lockdown_events(&app, "lockdown.lost")[0].details["cause"], "damaged");
        assert!(!file::path(&data).exists());
        let kept: Vec<String> = std::fs::read_dir(&data).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("lockdown.json.bad-")).collect();
        assert_eq!(kept.len(), 1, "the damaged file is set aside, not thrown away");
        assert!(app.audit.query(&Filter { category: Some("health".into()), ..Default::default() }).iter().any(|e| e.action == "health.file_damaged"));
        // Starting it again works and clears the notice.
        assert_eq!(begin(&app, "dashboard")["lost"], Value::Null);
        assert!(is_on(&app) && file::is_on(&data));
        end(&app, "dashboard");

        // Deleted while AgentWarden was not running.
        let data = stopped_while_locked("lockdown-deleted");
        std::fs::remove_file(file::path(&data)).unwrap();
        let app = app_at(&data);
        start(&app);
        assert!(!is_on(&app));
        assert_eq!(view(&app)["lost"]["cause"], "missing");
        assert_eq!(lockdown_events(&app, "lockdown.lost").len(), 1);

        // Changed to "off" by hand.
        let data = stopped_while_locked("lockdown-changed");
        std::fs::write(file::path(&data), br#"{"v":1,"on":false}"#).unwrap();
        let app = app_at(&data);
        start(&app);
        assert!(!is_on(&app));
        assert_eq!(view(&app)["lost"]["cause"], "changed");

        // The ordinary cases stay quiet: never on, and ended properly before the restart.
        let data = testutil::temp_dir("lockdown-quiet");
        let app = app_at(&data);
        start(&app);
        begin(&app, "dashboard");
        wait_until("lockdown.started", || !lockdown_events(&app, "lockdown.started").is_empty());
        end(&app, "dashboard");
        wait_until("the record thread", || Arc::strong_count(&app) == 1);
        SWITCHES.write().unwrap().retain(|s| s.data != data);
        drop(app);
        let app = app_at(&data);
        start(&app);
        assert!(!is_on(&app));
        assert_eq!(view(&app)["lost"], Value::Null);
        assert!(lockdown_events(&app, "lockdown.lost").is_empty());
    }

    #[test]
    fn guard_mode_refuses_everything_but_reading_and_only_ever_gets_stricter() {
        let app = testutil::app("lockdown-advise");
        start(&app);
        let s = SessionView { origin: crate::advise::Origin::Guard, key: "s1".into(), tool_id: "claude-code".into(), cwd: None, project: None, task: None, tainted: false, lab: false };
        let act = |kind: ActionKind| Action { app: "claude-code".into(), session: "x".into(), cwd: None, tool: "T".into(), kind };
        let allow = Assessment::default();
        let never = |_: &str, _: &str| false;
        let always = |_: &str, _: &str| true;
        let mine = |a: &Action, fixed: &Assessment, quiet: &dyn Fn(&str, &str) -> bool| crate::advise::advise(&app, &s, a, fixed, quiet).advice.into_iter().filter(|x| x.source == "lockdown").collect::<Vec<_>>();
        let changing = [
            ActionKind::Shell { command: "git status".into() },
            ActionKind::Write { paths: vec!["a.txt".into()] },
            ActionKind::Delete { paths: vec!["a.txt".into()] },
            ActionKind::Web { url: "https://example.com".into() },
            ActionKind::Mcp { server: "s".into(), tool: "t".into(), arguments: "{}".into() },
            ActionKind::Other,
        ];
        let reading = [ActionKind::Read { paths: vec!["a.txt".into()] }, ActionKind::Search { query: "todo".into() }];

        // Off: no opinion at all.
        for kind in changing.iter().chain(&reading) {
            assert!(mine(&act(kind.clone()), &allow, &never).is_empty());
        }

        begin(&app, "dashboard");
        for kind in &changing {
            let c = crate::advise::advise(&app, &s, &act(kind.clone()), &allow, &never);
            assert_eq!(c.rule, Rule::Block, "{kind:?}");
            let a = c.advice.iter().find(|x| x.source == "lockdown").unwrap();
            assert_eq!((a.floor, a.key.as_str()), (Rule::Block, "lockdown"));
            assert!(a.reason.contains("Lockdown is on"));
            // An earlier "yes" from the person does not get around it.
            assert_eq!(crate::advise::advise(&app, &s, &act(kind.clone()), &allow, &always).rule, Rule::Block, "{kind:?}");
        }
        for kind in &reading {
            assert!(mine(&act(kind.clone()), &allow, &never).is_empty(), "reading stays possible: {kind:?}");
            // Only stricter: lockdown never turns the fixed rules' "ask" or "block" into less.
            for fixed in [Rule::Ask, Rule::Block] {
                let c = crate::advise::advise(&app, &s, &act(kind.clone()), &Assessment { rule: fixed, findings: vec![] }, &never);
                assert_eq!(c.rule, Rule::Block, "a read that would have been a question is refused, never allowed");
            }
        }
        assert_eq!(view(&app)["refused"]["actions"], 2 * changing.len() as u64 + 2 * reading.len() as u64);

        end(&app, "dashboard");
        for kind in changing.iter().chain(&reading) {
            assert!(mine(&act(kind.clone()), &allow, &never).is_empty(), "after it ended there is no opinion again");
        }
        // Ending lockdown gives nothing back: the fixed rules' answer stands as it was.
        assert_eq!(crate::advise::advise(&app, &s, &act(ActionKind::Other), &Assessment { rule: Rule::Block, findings: vec![] }, &always).rule, Rule::Block);
    }

    #[tokio::test]
    async fn a_locked_sandbox_reaches_no_site() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let app = testutil::app("lockdown-proxy");
        let sb = testutil::sandbox(&app, "lkproxya01", Default::default());
        begin(&app, "dashboard");
        let (mut agent, proxy) = tokio::io::duplex(4096);
        tokio::spawn(crate::proxy::handle(app.clone(), sb.clone(), proxy, "pipe", false));
        agent.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").await.unwrap();
        let mut answer = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(60), agent.read_to_string(&mut answer)).await;
        assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("lockdown is on"), "{answer}");
        // Refused before any question was shown and before anything was looked up or connected.
        assert!(crate::approvals::list(&app).is_empty());
        let evs = app.audit.query(&Filter { sandbox: Some("lkproxya01".into()), ..Default::default() });
        assert!(evs.iter().any(|e| e.action == "network.blocked" && e.details["reason"].as_str().unwrap_or("").contains("lockdown is on")));
        assert!(!evs.iter().any(|e| matches!(e.action.as_str(), "approval.requested" | "network.connect" | "dns.lookup")));
        end(&app, "dashboard");
    }

    /// An isolation backend whose `launch` waits until the test lets it go, so that lockdown
    /// can be pressed in the middle of a sandbox start.
    #[derive(Default)]
    struct SlowLaunch {
        launching: AtomicBool,
        go: AtomicBool,
        agent: Arc<Fake>,
    }

    impl Isolator for SlowLaunch {
        fn os(&self) -> &'static str {
            "test"
        }
        fn capabilities(&self) -> Vec<Capability> {
            vec![]
        }
        fn create_identity(&self, id: &str) -> anyhow::Result<Identity> {
            Ok(Identity { name: format!("aw-test-{id}"), sid: "S-1-15-2-424242".into() })
        }
        fn delete_identity(&self, _: &Identity) -> anyhow::Result<()> {
            Ok(())
        }
        fn grant(&self, _: &Identity, _: &Path, _: Access) -> anyhow::Result<()> {
            Ok(())
        }
        fn revoke(&self, _: &Identity, _: &Path) -> anyhow::Result<AclReport> {
            Ok(AclReport::default())
        }
        fn launch(&self, _: &Identity, _: LaunchSpec, _: Sink) -> anyhow::Result<Arc<dyn RunningAgent>> {
            self.launching.store(true, Ordering::SeqCst);
            while !self.go.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(self.agent.clone())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lockdown_pressed_while_an_agent_is_starting_stops_that_agent() {
        let data = testutil::temp_dir("lockdown-starting");
        let iso = Arc::new(SlowLaunch::default());
        let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        let app: AppRef = Arc::new(crate::state::App::new(data.clone(), crate::state::ApiTokens::generate().unwrap(), audit, iso.clone(), data.join("agent"), None).unwrap());
        let sb = crate::sandbox::create(&app, crate::sandbox::CreateReq {
            name: "starting".into(),
            agent: crate::state::AgentSpec { kind: "command".into(), command: "cmd.exe /c rem".into(), ..Default::default() },
            grants: vec![], network: None, gateway: None, limits: None, tools: None, mcp: None, profile: None,
        })
        .unwrap();
        let (a2, s2) = (app.clone(), sb.clone());
        let starting = tokio::task::spawn_blocking(move || crate::sandbox::start(&a2, &s2, None));
        wait_until("the launch", || iso.launching.load(Ordering::SeqCst));

        // Pressed now: the start is past its own check, and there is no agent to freeze yet.
        let v = begin(&app, "dashboard");
        assert_eq!(step(&v, &sb.id)["outcome"], "idle");
        iso.go.store(true, Ordering::SeqCst);

        let refused = starting.await.unwrap().unwrap_err().to_string();
        assert!(refused.contains("Lockdown is on"), "{refused}");
        assert!(!iso.agent.alive(), "the agent that came up during lockdown was stopped before it did anything");
        assert_ne!(sb.status(), "running");
        end(&app, "dashboard");
        let _ = crate::sandbox::destroy(&app, &sb);
    }

    #[test]
    fn lockdown_pressed_while_an_agent_is_being_resumed_freezes_it_again() {
        let app = testutil::app("lockdown-resuming");
        let (sb, fake) = running(&app, "lkresumea1", Fake { resume_held: AtomicBool::new(true), ..Default::default() });
        crate::sandbox::pause(&app, &sb, "paused by the person", "user").unwrap();
        let (a2, s2) = (app.clone(), sb.clone());
        let resuming = std::thread::spawn(move || crate::sandbox::resume(&a2, &s2));
        wait_until("the resume", || fake.in_resume.load(Ordering::SeqCst));

        // Pressed now: the resume is past its own check, and lockdown finds the sandbox still paused.
        begin(&app, "dashboard");
        fake.resume_held.store(false, Ordering::SeqCst);

        assert!(resuming.join().unwrap().unwrap_err().to_string().contains("Lockdown is on"));
        assert!(fake.paused.load(Ordering::SeqCst), "nothing runs while lockdown is on");
        assert_eq!(sb.status(), "paused");
        end(&app, "dashboard");
    }

    #[test]
    fn a_snapshot_that_finishes_during_lockdown_leaves_the_agent_frozen() {
        let app = testutil::app("lockdown-snapshot");
        let (sb, fake) = running(&app, "lksnapa001", Fake::default());
        std::fs::create_dir_all(&sb.meta.read().unwrap().workspace).unwrap();
        // A snapshot freezes the agent for its copy and lets it go afterwards. Here lockdown
        // is pressed during the copy, and the copy is done before lockdown gets to this sandbox.
        switch(&app).on.store(true, Ordering::SeqCst);
        crate::sandbox::snapshot(&app, &sb, "during lockdown").unwrap();
        assert!(fake.paused.load(Ordering::SeqCst), "the snapshot must not let the agent run again while lockdown is on");
        switch(&app).on.store(false, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn every_decision_a_sandbox_asks_for_is_no() {
        let app = testutil::app("lockdown-decisions");
        let sb = testutil::sandbox(&app, "lkdecide01", Default::default());
        // A security test's sandbox is exempt from the "closed sandbox" rule, but not from lockdown.
        let lab = testutil::sandbox(&app, "lkdecide02", Default::default());
        crate::testlab::mark_lab_for_test("lkdecide02");
        begin(&app, "dashboard");
        for sb in [&sb, &lab] {
            sb.meta.write().unwrap().agent.kind = "claude-code".into();
            let hook = json!({ "event": "PreToolUse", "payload": { "tool_name": "Read", "tool_input": { "file_path": "notes.txt" } } });
            let (_, v) = crate::sbcall::dispatch(&app, sb, "/warden/agent/hook", hook.to_string().as_bytes()).await;
            assert_eq!(v.pointer("/output/hookSpecificOutput/permissionDecision"), Some(&json!("deny")), "{}: {v}", sb.id);
            let (_, v) = crate::sbcall::dispatch(&app, sb, "/warden/mcp/check", json!({ "server": "files", "tool": "read_note" }).to_string().as_bytes()).await;
            assert_eq!((v["decision"].clone(), v["reason"].clone()), (json!("block"), json!("lockdown is on")), "{}", sb.id);
        }
        end(&app, "dashboard");
    }

    #[test]
    fn started_is_always_recorded_before_ended() {
        let data = testutil::temp_dir("lockdown-order");
        let app = app_at(&data);
        start(&app);
        for round in 1..=40 {
            let id = begin(&app, "dashboard")["id"].clone();
            end(&app, "dashboard");
            wait_until("lockdown.started", || lockdown_events(&app, "lockdown.started").len() == round);
            let mut mine: Vec<_> = app.audit.query(&Filter { category: Some("lockdown".into()), ..Default::default() }).into_iter().filter(|e| e.details["id"] == id).collect();
            mine.sort_by_key(|e| e.seq);
            assert_eq!(mine.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(), ["lockdown.started", "lockdown.ended"], "round {round}");
        }
        // So the next start has nothing to report.
        wait_until("the record thread", || Arc::strong_count(&app) == 1);
        SWITCHES.write().unwrap().retain(|s| s.data != data);
        drop(app);
        let app = app_at(&data);
        start(&app);
        assert_eq!((is_on(&app), view(&app)["lost"].clone()), (false, Value::Null));
    }

    /// Opens the lockdown file the way a program does that shares it with nobody.
    #[cfg(windows)]
    fn held_by_another_program(data: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(0).open(file::path(data)).unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn a_lockdown_file_that_cannot_be_deleted_is_reported_and_does_not_bring_lockdown_back() {
        let data = testutil::temp_dir("lockdown-file-left");
        let app = app_at(&data);
        start(&app);
        begin(&app, "dashboard");
        let held = held_by_another_program(&data);
        let v = end(&app, "dashboard");
        assert_eq!((v["on"].clone(), v["file_left"].clone()), (json!(false), json!(true)), "ended, and the answer says the file is still there");
        assert!(!is_on(&app));
        assert_eq!(lockdown_events(&app, "lockdown.ended")[0].details["file_left"], true);
        drop(held);
        assert!(file::is_on(&data), "the file still says on");

        wait_until("the record thread", || Arc::strong_count(&app) == 1);
        SWITCHES.write().unwrap().retain(|s| s.data != data);
        drop(app);
        let app = app_at(&data);
        start(&app);
        assert!(!is_on(&app), "the person ended this lockdown: a leftover file does not bring it back");
        assert!(lockdown_events(&app, "lockdown.kept").is_empty() && lockdown_events(&app, "lockdown.lost").is_empty());
        assert!(!file::path(&data).exists(), "and the leftover file is gone now");
        assert_eq!(view(&app)["file_left"], false);
    }

    #[cfg(windows)]
    #[test]
    fn a_file_that_is_busy_for_a_moment_at_startup_does_not_end_lockdown() {
        let data = stopped_while_locked("lockdown-busy");
        let held = held_by_another_program(&data);
        assert!(matches!(file::read(&data), Lock::Unreadable(Some(_))), "{:?}", file::read(&data));
        // The other program lets go while the daemon's start is waiting for the file.
        let d2 = data.clone();
        let reading = std::thread::spawn(move || read_patiently(&d2, Duration::from_secs(120)));
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
        assert!(matches!(reading.join().unwrap(), Lock::On(_)));
        let app = app_at(&data);
        start(&app);
        assert!(is_on(&app), "lockdown is still on");
        assert_eq!(lockdown_events(&app, "lockdown.kept").len(), 1);
        assert!(lockdown_events(&app, "lockdown.lost").is_empty());
        end(&app, "dashboard");

        // Held for longer than a start waits: off (never locked out), and the record says what it was.
        let data = stopped_while_locked("lockdown-held");
        let held = held_by_another_program(&data);
        let app = app_at(&data);
        start(&app);
        assert!(!is_on(&app));
        let lost = lockdown_events(&app, "lockdown.lost").remove(0);
        assert_eq!((lost.details["cause"].clone(), lost.details["os_error"].clone()), (json!("damaged"), json!(32)), "32 is Windows' number for \"another program is using the file\"");
        assert_eq!(view(&app)["lost"]["cause"], "damaged");
        drop(held);
    }

    #[test]
    fn a_lockdown_file_from_somewhere_else_counts_as_on_and_is_called_what_it_is() {
        let data = testutil::temp_dir("lockdown-found");
        std::fs::write(file::path(&data), br#"{"on":true}"#).unwrap();
        let app = app_at(&data);
        start(&app);
        assert!(is_on(&app), "the careful direction: the person can end it");
        let v = view(&app);
        assert_eq!((v["on"].clone(), v["by"].clone(), v["since"].clone()), (json!(true), Value::Null, Value::Null), "nobody is named who did not start it");
        assert_eq!(v["found"], true);
        assert_eq!(lockdown_events(&app, "lockdown.kept")[0].details["found"], true);
        assert_eq!(end(&app, "dashboard")["on"], false);
    }

    async fn send_body(r: &Router, uri: &str, token: &str, content_type: Option<&str>, body: &str) -> (StatusCode, Value) {
        let mut b = Request::builder().method("POST").uri(uri).header("host", "127.0.0.1:7904").header("authorization", format!("Bearer {token}")).header("x-warden", "1");
        if let Some(ct) = content_type {
            b = b.header("content-type", ct);
        }
        let res = r.clone().oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn the_switch_works_whatever_the_request_body_is() {
        let app = testutil::app("lockdown-body");
        let r = crate::api::router(app.clone());
        let user = app.tokens.user.clone();
        // The body only carries a label. Nothing in it may keep the emergency stop from working.
        for (content_type, body, by) in [
            (Some("application/json"), "", "dashboard"),
            (Some("application/json"), r#"{"by":5}"#, "dashboard"),
            (Some("application/json"), r#"{"by":"tr"#, "dashboard"),
            (Some("application/json"), "[]", "dashboard"),
            (Some("text/plain"), "now", "dashboard"),
            (Some("application/x-www-form-urlencoded"), "by=tray", "dashboard"),
            (None, "", "dashboard"),
            (None, r#"{"by":"tray"}"#, "tray"),
            (Some("application/json"), r#"{"by":"tray","more":1}"#, "tray"),
            // Setup only ends a lockdown: a start that names it is the dashboard's.
            (Some("application/json"), r#"{"by":"setup"}"#, "dashboard"),
        ] {
            let (st, v) = send_body(&r, "/api/lockdown/start", &user, content_type, body).await;
            assert_eq!((st, v["on"].clone(), v["by"].clone()), (StatusCode::OK, json!(true), json!(by)), "start with {content_type:?} {body:?}");
            let (st, v) = send_body(&r, "/api/lockdown/end", &user, content_type, body).await;
            assert_eq!((st, v["on"].clone()), (StatusCode::OK, json!(false)), "end with {content_type:?} {body:?}");
        }
    }

    #[tokio::test]
    async fn setup_ending_a_lockdown_is_recorded_as_setup() {
        let app = testutil::app("lockdown-setup");
        let r = crate::api::router(app.clone());
        let user = app.tokens.user.clone();
        let (st, v) = send_body(&r, "/api/lockdown/start", &user, Some("application/json"), r#"{"by":"dashboard"}"#).await;
        assert_eq!((st, v["on"].clone()), (StatusCode::OK, json!(true)));
        let (st, v) = send_body(&r, "/api/lockdown/end", &user, Some("application/json"), r#"{"by":"setup"}"#).await;
        assert_eq!((st, v["on"].clone()), (StatusCode::OK, json!(false)));
        let ended = lockdown_events(&app, "lockdown.ended");
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].details["by"], "setup");
        let said = warden_core::humanize::describe(&ended[0]).summary;
        assert!(said.contains("AgentWarden's setup") && !said.contains("in the dashboard"), "{said}");
    }

    /// One worker serves every request here, as on a PC with a single free core.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn ending_does_not_hold_up_other_requests() {
        let app = testutil::app("lockdown-end-waits");
        begin(&app, "dashboard");
        let r = crate::api::router(app.clone());
        let user = app.tokens.user.clone();
        // Something keeps `end` waiting (a start that is still freezing sandboxes, a slow disk).
        let sw = switch(&app);
        let kept_waiting = locked(&sw.busy);
        let (r2, u2) = (r.clone(), user.clone());
        let ending = tokio::spawn(async move { send(&r2, "POST", "/api/lockdown/end", &u2, "{}").await });
        let looking = tokio::spawn(async move { send(&r, "GET", "/api/status", &user, "").await });
        // Waited for with the clock of this thread: the runtime's own timers stand still when its worker is blocked.
        let give_up = Instant::now() + Duration::from_secs(30);
        while !looking.is_finished() && Instant::now() < give_up {
            std::thread::sleep(Duration::from_millis(10));
        }
        let answered = looking.is_finished();
        drop(kept_waiting);
        assert!(answered, "the dashboard still gets answers while lockdown is ending");
        assert_eq!(looking.await.unwrap().0, StatusCode::OK);
        assert_eq!(ending.await.unwrap().1["on"], false);
    }

    async fn send(r: &Router, method: &str, uri: &str, token: &str, body: &str) -> (StatusCode, Value) {
        let b = Request::builder().method(method).uri(uri).header("host", "127.0.0.1:7904").header("authorization", format!("Bearer {token}")).header("x-warden", "1").header("content-type", "application/json");
        let res = r.clone().oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = res.status();
        let bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn the_request_gate_and_who_may_use_the_switch() {
        let app = testutil::app("lockdown-gate");
        let (sb, fake) = running(&app, "lkgatea001", Fake::default());
        let r = crate::api::router(app.clone());
        let (user, analyst, hook) = (app.tokens.user.clone(), app.tokens.analyzer.clone(), app.tokens.guard.clone());
        let cfg = r#"{"mode":"alert_only","ai_enabled":false,"model":"m","max_calls_per_hour":1}"#;
        let alert = r#"{"severity":"low","title":"t","explanation":"e"}"#;

        // Only the signed-in person can start it: not the analyst (it reads hostile text), not the hook program.
        assert_eq!(send(&r, "POST", "/api/lockdown/start", &analyst, "{}").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/lockdown/start", &hook, "{}").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "GET", "/api/lockdown", &user, "").await.1["on"], false);
        assert_eq!(send(&r, "PUT", "/api/analyzer/config", &user, cfg).await.0, StatusCode::OK, "off: nothing is refused");

        let (st, v) = send(&r, "POST", "/api/lockdown/start", &user, r#"{"by":"tray"}"#).await;
        assert_eq!((st, v["on"].clone(), v["by"].clone()), (StatusCode::OK, json!(true), json!("tray")));
        assert!(fake.paused.load(Ordering::SeqCst));

        // Looking is always possible.
        for get in ["/api/lockdown", "/api/status", "/api/sandboxes", "/api/events", "/api/approvals", "/api/guard/state"] {
            assert_eq!(send(&r, "GET", get, &user, "").await.0, StatusCode::OK, "{get}");
        }
        // Changing things is not.
        for (m, p, body) in [
            ("POST", "/api/sandboxes", r#"{"name":"x"}"#), ("POST", "/api/sandboxes/lkgatea001/start", "{}"), ("POST", "/api/sandboxes/lkgatea001/resume", "{}"),
            ("POST", "/api/sandboxes/lkgatea001/network", r#"{"connected":true}"#), ("POST", "/api/sandboxes/lkgatea001/loopback", "{}"),
            ("PUT", "/api/sandboxes/lkgatea001/policy", "{}"), ("DELETE", "/api/sandboxes/lkgatea001", ""), ("PUT", "/api/analyzer/config", cfg),
            ("POST", "/api/settings/api-key", r#"{"key":"x"}"#), ("PUT", "/api/guard/config", "{}"), ("POST", "/api/guard/pause", r#"{"minutes":15}"#),
            ("POST", "/api/integrations/claude-code/protect", "{}"), ("POST", "/api/update/install", "{}"), ("POST", "/api/lockdown/anything-else", "{}"),
        ] {
            let (st, v) = send(&r, m, p, &user, body).await;
            assert_eq!(st, StatusCode::LOCKED, "{m} {p}");
            assert_eq!(v["error"], LOCKED);
        }
        assert_eq!(sb.status(), "paused");
        assert!(view(&app)["refused"]["requests"].as_u64().unwrap() >= 14);
        // What makes things safer still gets through the gate (404: these routes or ids do not exist here).
        assert_eq!(send(&r, "POST", "/api/sandboxes/lkgatea001/pause", &user, "{}").await.0, StatusCode::OK);
        assert_eq!(send(&r, "POST", "/api/approvals/nothing", &user, r#"{"allow":true}"#).await.0, StatusCode::NOT_FOUND);
        assert_ne!(send(&r, "POST", "/api/integrations/claude-code/unprotect", &user, "{}").await.0, StatusCode::LOCKED);
        assert_ne!(send(&r, "POST", "/api/guard/seen", &user, "{}").await.0, StatusCode::LOCKED);
        // Undo puts back what an AI tool changed: that makes things safer, so it stays allowed.
        assert_ne!(send(&r, "POST", "/api/guard/sessions/abcdefghij/restore", &user, r#"{"items":null}"#).await.0, StatusCode::LOCKED);
        // But only Undo: the other session routes that change something are refused.
        for p in ["/api/guard/sessions/abcdefghij/trust", "/api/guard/sessions/abcdefghij/restore/x", "/api/guard/sessions/a/b/restore"] {
            assert_eq!(send(&r, "POST", p, &user, "{}").await.0, StatusCode::LOCKED, "{p}");
        }
        // The hook program and the analyst keep working: refusals are answered, alerts arrive.
        assert_eq!(send(&r, "POST", "/guard/hook", &hook, "{}").await.0, StatusCode::OK);
        assert_eq!(send(&r, "POST", "/api/alerts", &analyst, alert).await.0, StatusCode::OK);
        assert_eq!(send(&r, "POST", "/api/analyzer/heartbeat", &analyst, "{}").await.0, StatusCode::OK);

        // Ending: the person only. Never the hook program, never the analyst.
        assert_eq!(send(&r, "POST", "/api/lockdown/end", &hook, "{}").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/lockdown/end", &analyst, "{}").await.0, StatusCode::FORBIDDEN);
        assert!(is_on(&app));
        let (st, v) = send(&r, "POST", "/api/lockdown/end", &user, "{}").await;
        assert_eq!((st, v["on"].clone()), (StatusCode::OK, json!(false)));
        assert_eq!(send(&r, "PUT", "/api/analyzer/config", &user, cfg).await.0, StatusCode::OK);
        assert_eq!(sb.status(), "paused", "still frozen");
        assert_eq!(send(&r, "POST", "/api/sandboxes/lkgatea001/resume", &user, "{}").await.0, StatusCode::OK);
        assert!(!fake.paused.load(Ordering::SeqCst));
        assert_eq!(person_only(&Caller { cred: Cred::Analyzer, actor: "user" }).unwrap_err().status(), StatusCode::FORBIDDEN);
    }
}
