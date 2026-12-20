//! Emergency lockdown: one switch that freezes every sandbox, refuses new actions from protected AI tools, and takes back what was allowed, until the person ends it.
//!
//! What happens when it starts ([`begin`]), the fast and important things first:
//! 1. the in-memory flag is set, then `<data>\lockdown.json` is written (the hook program reads
//!    that file when the daemon is down). Nothing slow comes before the flag;
//! 2. every sandbox is frozen (suspended, not killed: unsaved work survives), each on its own
//!    thread with a time limit. Its network and AI access are cut by the flag alone
//!    ([`holds`]), with no setting changed, so nothing has to be put back afterwards;
//! 3. every waiting question is answered "no";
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
//! behind the person's back: stopping AgentWarden and deleting it is the manual way out.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use axum::extract::{Extension, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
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
pub const LOCKED: &str = "Lockdown is on, so this is switched off. End lockdown first, then try again.";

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
    refused_actions: AtomicU64,
    refused_requests: AtomicU64,
}

#[derive(Default)]
struct Ctl {
    now: Option<LockFile>,
    file_step: Option<Step>,
    run: Option<Arc<Run>>,
    /// Lockdown had been on, but its file could not be used at startup: `{cause, at}`.
    lost: Option<Value>,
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
    /// For "questions": how many were answered "no".
    #[serde(skip)]
    count: usize,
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

/// Whether a request of the signed-in person is refused because lockdown is on. Looking is
/// always fine (every GET). Changing something is fine only where it makes things safer or
/// ends the lockdown: the lockdown routes, pausing or stopping a sandbox, answering a
/// question (the answer is "no" whatever was clicked), marking alerts as seen, and removing
/// protection from a tool, so that a tool the person needs is never held hostage.
pub fn refuses(app: &AppRef, method: &Method, path: &str) -> bool {
    if method == Method::GET || method == Method::HEAD || !is_on(app) {
        return false;
    }
    let one = |part: &str| !part.is_empty() && !part.contains('/');
    let verb_of = |prefix: &str| path.strip_prefix(prefix).and_then(|rest| rest.split_once('/')).filter(|(id, _)| one(id)).map(|(_, verb)| verb);
    let fine = method == Method::POST
        && (matches!(path, "/api/lockdown/start" | "/api/lockdown/end" | "/api/guard/seen")
            || path.strip_prefix("/api/approvals/").is_some_and(one)
            || matches!(verb_of("/api/sandboxes/"), Some("pause" | "terminate"))
            || verb_of("/api/integrations/") == Some("unprotect"));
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

    fn advise(&self, app: &AppRef, _s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        let sw = find(&app.data).filter(|s| s.on.load(Ordering::SeqCst))?;
        if file::allows(&a.kind, fixed.rule) {
            return None;
        }
        sw.refused_actions.fetch_add(1, Ordering::Relaxed);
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
    let lock = file::read(&app.data);
    if let Lock::On(now) = lock {
        sw.on.store(true, Ordering::SeqCst);
        app.record(Draft::new("lockdown", "lockdown.kept", "daemon").severity(Severity::High).details(json!({ "id": now.id, "since": now.since, "by": by_word(&now.by) })));
        locked(&sw.ctl).now = Some(now);
        return;
    }
    // Off. Say so loudly if that is not how the last run ended: the person may believe
    // the emergency stop still holds.
    let cause = match lock {
        Lock::Damaged(_) => {
            // Sets the file aside and records `health.file_damaged`.
            let _: LockFile = crate::follow::load(app, &path);
            if path.exists() {
                let _ = std::fs::rename(&path, path.with_file_name(format!("lockdown.json.bad-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"))));
            }
            Some("damaged")
        }
        _ if !was_on_last(app) => None,
        _ if path.exists() => Some("changed"),
        _ => Some("missing"),
    };
    // A leftover file that says "off" is not needed for anything.
    let _ = std::fs::remove_file(&path);
    if let Some(cause) = cause {
        let ev = app.record(Draft::new("lockdown", "lockdown.lost", "daemon").severity(Severity::High).details(json!({ "cause": cause })));
        locked(&sw.ctl).lost = Some(json!({ "cause": cause, "at": ev.ts, "seq": ev.seq }));
    }
}

/// Whether the audit log's last word on lockdown is that it is on.
fn was_on_last(app: &AppRef) -> bool {
    app.audit.query(&Filter { category: Some("lockdown".into()), limit: Some(1), ..Default::default() }).first().is_some_and(|e| matches!(e.action.as_str(), "lockdown.started" | "lockdown.kept"))
}

/// Where a lockdown was started or ended, as one of the two words the records use.
fn by_word(by: &str) -> &'static str {
    if by == "tray" { "tray" } else { "dashboard" }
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
            let (outcome, ok, note) = freeze(&app, &sw, &sb);
            run.finish(sb.id.clone(), Step { name: "sandbox", sandbox: Some(sb.id.clone()), outcome: Some(outcome), ok, ms: 0, us: 0, note, count: 0 });
        });
    }
    {
        let (app, run) = (app.clone(), run.clone());
        std::thread::spawn(move || {
            for (id, _) in &waiting {
                crate::approvals::cancel_for(&app, id, DENIED_WHY);
                crate::asks::cancel_for(&app, id, DENIED_WHY);
            }
            let n: usize = waiting.values().sum();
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

    let (frozen, stopped, idle, failed, questions) = run.wait(t0 + FREEZE_LIMIT);

    // 4. The record, off this thread: the answer never waits for the audit log or the Event Log.
    if fresh {
        let (app, sw, frozen_ms) = (app.clone(), sw.clone(), run.frozen_us().map(|us| us.div_ceil(1000)));
        std::thread::spawn(move || {
            let (seq, hash) = app.audit.head();
            let ev = app.record(Draft::new("lockdown", "lockdown.started", "user").severity(if failed > 0 { Severity::Critical } else { Severity::High }).details(json!({
                "id": now.id, "by": now.by, "frozen": frozen, "stopped": stopped, "idle": idle, "failed": failed,
                "questions_denied": questions, "frozen_ms": frozen_ms, "head": { "seq": seq, "hash": hash } })));
            sw.started_seq.store(ev.seq, Ordering::Relaxed);
            app.audit.anchor_now("lockdown");
        });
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

    /// Waits until every worker is done or the deadline has passed. Returns how many
    /// sandboxes were frozen, stopped instead, not running, and not dealt with, and how
    /// many questions were answered "no".
    fn wait(&self, deadline: Instant) -> (usize, usize, usize, usize, usize) {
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
        (frozen, stopped, idle, self.sandboxes.len() - frozen - stopped - idle, questions)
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

/// Freezes one sandbox. Returns the outcome word, whether that is good enough, and a note.
fn freeze(app: &AppRef, sw: &Switch, sb: &Arc<Sandbox>) -> (&'static str, bool, String) {
    // Open connections first: their watchers re-check `approvals::sandbox_live`, which is
    // false from the moment the flag was set. The stored setting is not touched.
    let connected = sb.meta.read().unwrap_or_else(|e| e.into_inner()).network.connected;
    let _ = sb.connected.send(connected);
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
            ("frozen", true, "Frozen. Network and AI access are cut.".into())
        }
        // `pause` fails closed: an agent that cannot be frozen is stopped instead.
        Err(_) if sb.status() == "stopped" => ("stopped", true, "It could not be frozen, so it was stopped instead.".into()),
        Err(_) if !alive(sb) => ("idle", true, "It ended by itself.".into()),
        Err(e) => ("failed", false, format!("It could not be frozen or stopped ({e:#}). Its network and AI access are cut; stop it yourself.")),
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
/// resumes each one. Returns what `GET /api/lockdown` returns.
pub fn end(app: &AppRef, by: &str) -> Value {
    let sw = switch(app);
    let _one_at_a_time = locked(&sw.busy);
    let Some(was) = locked(&sw.ctl).now.take() else { return view(app) };
    // The file first: if the daemon stops right here, the next start must not bring back a
    // lockdown the person has just ended.
    let path = file::path(&app.data);
    let file_left = !remove(&path) && crate::follow::save(&path, &LockFile { on: false, ..was.clone() }).is_err();
    sw.on.store(false, Ordering::SeqCst);
    {
        let mut ctl = locked(&sw.ctl);
        ctl.run = None;
        ctl.file_step = None;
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
        "since": now.map(|n| n.since.clone()),
        "by": now.map(|n| by_word(&n.by)),
        "promise_ms": FREEZE_LIMIT.as_millis() as u64,
        "frozen_ms": frozen_us.map(|us| us.div_ceil(1000)),
        "frozen_us": frozen_us,
        "steps": steps,
        "sandboxes": sandboxes,
        "still_paused": still_paused(app, &sw),
        "refused": { "actions": sw.refused_actions.load(Ordering::Relaxed), "requests": sw.refused_requests.load(Ordering::Relaxed) },
        "record": (seq > 0).then_some(seq),
        "lost": ctl.lost,
    })
}

#[derive(Deserialize, Default)]
struct Req {
    /// "tray" when the tray icon sent it; anything else counts as the dashboard.
    by: Option<String>,
}

fn origin(b: Option<Json<Req>>) -> &'static str {
    by_word(b.and_then(|j| j.0.by).as_deref().unwrap_or(""))
}

/// The middleware already keeps the analyst's and the hook program's tokens away from these
/// routes; this is the second lock on the same door.
fn person_only(c: &Caller) -> Result<(), Response> {
    if c.cred == Cred::User {
        return Ok(());
    }
    Err((StatusCode::FORBIDDEN, Json(json!({ "error": "only the signed-in person can start or end lockdown" }))).into_response())
}

async fn get_state(State(app): State<AppRef>) -> Json<Value> {
    Json(view(&app))
}

async fn post_start(State(app): State<AppRef>, Extension(c): Extension<Caller>, b: Option<Json<Req>>) -> Response {
    if let Err(no) = person_only(&c) {
        return no;
    }
    let by = origin(b);
    // On a thread of its own: it waits for the sandboxes, and must neither hold up the
    // workers that serve everything else nor queue behind slow work on the blocking pool.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let a2 = app.clone();
    std::thread::spawn(move || {
        let _ = tx.send(begin(&a2, by));
    });
    Json(rx.await.unwrap_or_else(|_| view(&app))).into_response()
}

async fn post_end(State(app): State<AppRef>, Extension(c): Extension<Caller>, b: Option<Json<Req>>) -> Response {
    if let Err(no) = person_only(&c) {
        return no;
    }
    Json(end(&app, origin(b))).into_response()
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/lockdown", get(get_state)).route("/api/lockdown/start", post(post_start)).route("/api/lockdown/end", post(post_end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::testutil;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    use warden_core::guard::ActionKind;
    use warden_core::platform::{PauseFailed, RunningAgent, Stats};

    /// A stand-in for a sandboxed agent's processes.
    #[derive(Default)]
    struct Fake {
        paused: AtomicBool,
        dead: AtomicBool,
        /// `pause` does not return until this is cleared.
        stuck: AtomicBool,
        /// `pause` fails, and the platform stops the agent instead (fail closed).
        cannot_freeze: bool,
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
