//! The activity record checks itself against the fingerprints AgentWarden wrote into the
//! system's own log (Windows event log, systemd journal, macOS log), at every start and on
//! request.
//!
//! The comparison is `warden_core::auditcheck`; reading the system's log back is
//! `warden_platform::oslog`. This module runs both in the background, so a start never waits
//! for them, and turns what they find into:
//! - `GET /api/auditcheck`: "checking", then the last result in plain sentences;
//! - a critical `auditcheck.mismatch` record and a red light, once per finding and start,
//!   until the person says "I know about this" (which is recorded, and hides nothing: the
//!   page keeps saying what is wrong);
//! - `GET /api/auditcheck/try`: one changed character in a copy in memory, caught.
//!
//! What it holds against: someone who edits, cuts or replaces the files while AgentWarden is
//! stopped. What it does not: a program running as the user can also stop AgentWarden, or add
//! lines of its own to the system's log (that causes a false alarm; it hides nothing).
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::auditcheck::{self as core, Anchor, Verdict};
use warden_core::event::{Draft, Severity};

use crate::api::Caller;
use crate::state::AppRef;

/// Fingerprints read back from somewhere, and a sentence when that was not all of them.
pub struct Found {
    pub anchors: Vec<Anchor>,
    pub limit: Option<String>,
}

/// Where fingerprints are read from. Tests use a list in memory.
pub trait Source: Send + Sync {
    fn read(&self) -> Result<Found, String>;
}

struct SystemLog;

impl Source for SystemLog {
    fn read(&self) -> Result<Found, String> {
        // Unit tests never depend on, or look into, the log of the PC they run on.
        if cfg!(test) {
            return Err("tests do not read it".into());
        }
        let r = warden_platform::oslog::read(core::ANCHOR_PREFIX)?;
        let anchors = r.lines.iter().filter_map(|l| core::parse_anchor(&l.text, DateTime::from_timestamp_micros(l.at_us)?)).collect();
        Ok(Found { anchors, limit: r.limit })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Known {
    key: String,
    at: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    /// The finding the person said they know about.
    known: Option<Known>,
    /// The deleted earlier record that was already reported (see `Verdict::earlier_gone`).
    told: Option<String>,
}

#[derive(Default)]
struct Now {
    started: Option<String>,
    finished: Option<String>,
    ms: u64,
    verdict: Option<Verdict>,
    error: Option<String>,
    /// The mismatch recorded last in this run: its key and the record's number.
    recorded: Option<(String, u64)>,
}

struct Part {
    file: PathBuf,
    /// When the daemon started, as far as this part is concerned.
    since: DateTime<Utc>,
    source: RwLock<Arc<dyn Source>>,
    busy: AtomicBool,
    now: Mutex<Now>,
    saved: Mutex<Saved>,
}

fn all() -> &'static Mutex<HashMap<PathBuf, Arc<Part>>> {
    static ALL: OnceLock<Mutex<HashMap<PathBuf, Arc<Part>>>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

/// One per data folder: exactly one in a daemon, several in a test run.
fn part(app: &AppRef) -> Arc<Part> {
    if let Some(p) = all().lock().unwrap().get(&app.data) {
        return p.clone();
    }
    // Loaded outside the lock: a damaged file is recorded, which may call other parts.
    let file = app.data.join("auditcheck").join("state.json");
    let saved = crate::follow::load(app, &file);
    let p = Arc::new(Part { file, since: Utc::now(), source: RwLock::new(Arc::new(SystemLog)), busy: AtomicBool::new(false), now: Mutex::default(), saved: Mutex::new(saved) });
    all().lock().unwrap().entry(app.data.clone()).or_insert(p).clone()
}

impl Part {
    fn is_known(&self, key: Option<&str>) -> bool {
        key.is_some() && self.saved.lock().unwrap().known.as_ref().map(|k| k.key.as_str()) == key
    }

    fn save(&self) {
        if let Err(e) = crate::follow::save(&self.file, &*self.saved.lock().unwrap()) {
            eprintln!("record check: cannot save {}: {e}", self.file.display());
        }
    }
}

/// Starts this part's background work: the check of this start.
pub fn start(app: &AppRef) {
    begin(app, true);
}

/// Begins a check on a thread of its own, unless one is running.
fn begin(app: &AppRef, at_start: bool) {
    let p = part(app);
    if p.busy.swap(true, Ordering::SeqCst) {
        return;
    }
    p.now.lock().unwrap().started = Some(warden_core::now_rfc3339());
    let (app, q) = (app.clone(), p.clone());
    let spawned = std::thread::Builder::new().name("record-check".into()).spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&app, &q, at_start)));
        {
            let mut n = q.now.lock().unwrap_or_else(|e| e.into_inner());
            if r.is_err() {
                n.verdict = None;
                n.error = Some("The check broke off because of a fault in AgentWarden, so the record was not checked.".into());
            }
            n.finished = Some(warden_core::now_rfc3339());
        }
        q.busy.store(false, Ordering::SeqCst);
    });
    if spawned.is_err() {
        p.now.lock().unwrap().error = Some("The check could not be started.".into());
        p.busy.store(false, Ordering::SeqCst);
    }
}

fn run(app: &AppRef, p: &Part, at_start: bool) {
    let t = std::time::Instant::now();
    let source = p.source.read().unwrap().clone();
    // The fingerprints first and the record's length after them: a fingerprint is never newer
    // than the part of the record that is compared.
    let (found, unreadable) = match source.read() {
        Ok(f) => (f, None),
        Err(why) => (Found { anchors: vec![], limit: None }, Some(why)),
    };
    let snap = app.audit.snapshot();
    let path = app.audit.path();
    let v = core::check(&core::Input {
        path,
        len: snap.len,
        head: Some((snap.seq, snap.hash.clone())),
        pending: snap.pending,
        anchors: &found.anchors,
        log: &core::log_id(&app.data),
        source: warden_platform::oslog::name(),
        unreadable: unreadable.as_deref(),
        limit: found.limit.as_deref(),
        empty_hint: warden_platform::oslog::empty_hint(),
        older_files: older_files(&app.data, path),
        started: Some(p.since),
        startup_problem: snap.startup_problem.as_deref(),
        now: Utc::now(),
    });
    let ms = t.elapsed().as_millis() as u64;
    let mismatch = v.state == core::State::Mismatch;
    let known = mismatch && p.is_known(v.key.as_deref());
    let already = p.now.lock().unwrap().recorded.as_ref().is_some_and(|(k, _)| Some(k) == v.key.as_ref());
    let details = json!({
        "sentence": v.sentence, "state": v.state, "kind": v.kind, "from_seq": v.from_seq, "to_seq": v.to_seq, "records": v.records,
        "fingerprints_matched": v.matched, "fingerprints_mismatched": v.mismatched, "back_to": v.back_to, "known": known,
        "at": if at_start { "start" } else { "request" }, "ms": ms,
    });
    let mut recorded = None;
    if mismatch && !known && !already {
        let ev = app.record(Draft::new("auditcheck", "auditcheck.mismatch", "daemon").severity(Severity::Critical).result("error").details(details));
        recorded = v.key.clone().map(|k| (k, ev.seq));
    } else if at_start {
        app.record(Draft::new("auditcheck", "auditcheck.checked", "daemon").details(details));
    }
    if v.earlier_gone {
        let new = std::mem::replace(&mut p.saved.lock().unwrap().told, v.key.clone()) != v.key;
        if new {
            let note = v.notes.iter().find(|n| n.starts_with("The earlier record is gone")).cloned().unwrap_or_default();
            app.record(Draft::new("auditcheck", "auditcheck.earlier_gone", "daemon").severity(Severity::Medium).details(json!({ "sentence": note })));
            p.save();
        }
    }
    let mut n = p.now.lock().unwrap();
    if recorded.is_some() {
        n.recorded = recorded;
    }
    n.ms = ms;
    n.error = None;
    n.verdict = Some(v);
}

/// The folders of `<data>` that hold the parts' own small files. (Not the sandboxes, whose
/// copies of other people's files keep their old times.)
const OWN: [&str; 16] = ["anomaly", "audit", "auditcheck", "chain", "decoy", "guard", "jobs", "logs", "memory", "netwatch", "publish", "review", "secrets", "taskplan", "trust", "vault"];

/// Whether AgentWarden's own files say that this folder was in use well before the record
/// begins: then the record alone was deleted, not the whole folder.
fn older_files(data: &Path, log: &Path) -> bool {
    use std::io::{BufRead, Read};
    let first = std::fs::File::open(log).ok().and_then(|f| {
        let mut l = String::new();
        std::io::BufReader::new(f.take(1 << 20)).read_line(&mut l).ok()?;
        let v: Value = serde_json::from_str(&l).ok()?;
        DateTime::parse_from_rfc3339(v["ts"].as_str()?).ok()
    });
    // Nothing can be older than a record that does not say when it begins: assume the worse.
    let Some(begins) = first else { return true };
    let limit = std::time::SystemTime::from(begins) - std::time::Duration::from_secs(600);
    let old = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten().take(500).any(|e| e.metadata().is_ok_and(|m| m.is_file() && m.modified().is_ok_and(|t| t < limit)));
    old(data.to_path_buf()) || OWN.iter().any(|d| old(data.join(d)))
}

/// What turns the light red: a mismatch that was found, that the person does not know about.
/// The number is that of its record: "Mark as seen" ends the red light until the next start.
pub fn alarm(app: &AppRef) -> Option<(u64, String)> {
    let p = all().lock().unwrap().get(&app.data)?.clone();
    let (key, seq, sentence) = {
        let n = p.now.lock().unwrap();
        let v = n.verdict.as_ref().filter(|v| v.state == core::State::Mismatch)?;
        let (key, seq) = n.recorded.clone().filter(|(k, _)| Some(k) == v.key.as_ref())?;
        (key, seq, v.sentence.clone())
    };
    (!p.is_known(Some(&key))).then(|| (seq, format!("The activity record is not what AgentWarden wrote. {sentence}")))
}

fn view(app: &AppRef) -> Value {
    let p = part(app);
    // Read before the result: "done" is never said about an older one.
    let checking = p.busy.load(Ordering::SeqCst);
    let program = std::env::current_exe().ok().map(|e| e.with_file_name(format!("warden-verify{}", std::env::consts::EXE_SUFFIX))).filter(|f| f.is_file());
    let n = p.now.lock().unwrap();
    let known = p.is_known(n.verdict.as_ref().and_then(|v| v.key.as_deref()));
    json!({
        "phase": if checking { "checking" } else if n.finished.is_some() || n.error.is_some() { "done" } else { "not_started" },
        "started": n.started, "finished": n.finished, "ms": n.ms, "error": n.error, "verdict": n.verdict,
        "known": known, "source": warden_platform::oslog::name(), "program": program,
    })
}

async fn show(State(app): State<AppRef>) -> Json<Value> {
    Json(view(&app))
}

async fn check_now(State(app): State<AppRef>) -> Json<Value> {
    begin(&app, false);
    Json(view(&app))
}

fn refuse(st: StatusCode, why: String) -> Response {
    (st, Json(json!({ "error": why }))).into_response()
}

#[derive(Deserialize)]
struct KnownReq {
    key: String,
}

/// "I know about this": the same finding raises no alarm any more. Another change does.
async fn known(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(q): Json<KnownReq>) -> Response {
    let p = part(&app);
    let sentence = {
        let n = p.now.lock().unwrap();
        n.verdict.as_ref().filter(|v| v.state == core::State::Mismatch && v.key.as_deref() == Some(q.key.as_str())).map(|v| v.sentence.clone())
    };
    let Some(sentence) = sentence else {
        return refuse(StatusCode::CONFLICT, "The result has changed since this page was loaded. Have a look at it again.".into());
    };
    if !p.is_known(Some(&q.key)) {
        p.saved.lock().unwrap().known = Some(Known { key: q.key, at: warden_core::now_rfc3339() });
        p.save();
        app.record(Draft::new("auditcheck", "auditcheck.known", c.actor).severity(Severity::Medium).details(json!({ "sentence": sentence })));
    }
    Json(view(&app)).into_response()
}

async fn try_it(State(app): State<AppRef>) -> Response {
    match tokio::task::spawn_blocking(move || core::try_change(app.audit.path(), app.audit.snapshot().len)).await {
        Ok(Ok(Some(t))) => Json(json!(t)).into_response(),
        Ok(Ok(None)) => refuse(StatusCode::CONFLICT, "The end of the record cannot be read, so there is nothing to try this on.".into()),
        Ok(Err(e)) => refuse(StatusCode::INTERNAL_SERVER_ERROR, format!("The record could not be read: {e}")),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "The trial broke off because of a fault in AgentWarden.".into()),
    }
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/auditcheck", get(show))
        .route("/api/auditcheck/try", get(try_it))
        .route("/api/auditcheck/check", post(check_now))
        .route("/api/auditcheck/known", post(known))
}

#[cfg(test)]
mod tests;
