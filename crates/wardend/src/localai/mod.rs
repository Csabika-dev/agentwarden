//! Optional local AI (Ollama on this PC): says what a task normally needs, so Guard mode can
//! point out actions that do not fit. Nothing leaves the computer, and its answer can only
//! make Guard mode stricter, never looser.
//!
//! Off by default; the user turns it on and picks one of the models they already have
//! (`local_ai` in `<data>/guard.json`). AgentWarden never downloads a model and never starts,
//! stops or configures Ollama. One question at a time: a newer task replaces one still being
//! answered, and an answer that takes longer than 30 seconds is given up.
mod ollama;
mod plan;

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::watch;
use warden_core::event::{Draft, Severity};
use warden_core::guard::{GuardConfig, LocalAiConfig};

use crate::api::{Caller, Cred};
use crate::guard::Expectation;
use crate::state::AppRef;
use ollama::Ollama;
use plan::{Plan, Question};

/// Longest wait for one answer, loading the model included.
const TIME_LIMIT: Duration = Duration::from_secs(30);
/// Sessions remembered; the oldest is forgotten first.
const MAX_SESSIONS: usize = 200;
/// Longest task the "Try it" box accepts (Guard mode shortens longer prompts itself).
const MAX_TRY_CHARS: usize = 8000;

/// The local AI settings, as the user saved them. A missing or damaged file means off.
pub fn config(data: &Path) -> LocalAiConfig {
    std::fs::read_to_string(data.join("guard.json")).ok().and_then(|s| serde_json::from_str::<GuardConfig>(&s).ok()).map(|c| c.local_ai).unwrap_or_default()
}

#[derive(Default)]
struct Session {
    key: String,
    /// What all tasks of the session so far normally need.
    plan: Option<Plan>,
    /// The plan fits the newest task. False while that task is being looked at, and when it
    /// could not be: then no expectation is given, rather than one for an older task.
    current: bool,
    /// Number of the newest question asked for this session.
    asked: u64,
}

#[derive(Default)]
struct Shared {
    /// Data folder, to read the settings from.
    data: Option<PathBuf>,
    sessions: Vec<Session>,
    last_error: Option<String>,
}

pub struct LocalAi {
    ollama: Ollama,
    limit: Duration,
    /// Number of the newest question. A question still running stops when it changes.
    newest: watch::Sender<u64>,
    /// Held while a question is with Ollama.
    turn: tokio::sync::Mutex<()>,
    shared: Mutex<Shared>,
}

enum Failure {
    /// A newer task came in.
    Replaced,
    Failed(String),
}

impl LocalAi {
    fn new(ollama: Ollama) -> Self {
        Self { ollama, limit: TIME_LIMIT, newest: watch::Sender::new(0), turn: tokio::sync::Mutex::new(()), shared: Mutex::default() }
    }

    fn global() -> &'static LocalAi {
        static ONE: OnceLock<LocalAi> = OnceLock::new();
        ONE.get_or_init(|| LocalAi::new(Ollama::new()))
    }

    fn busy(&self) -> bool {
        self.turn.try_lock().is_err()
    }

    fn next_number(&self) -> u64 {
        self.newest.send_modify(|n| *n += 1);
        *self.newest.borrow()
    }

    /// Asks the model about one task, unless a newer question arrives first.
    async fn ask(&self, number: u64, model: &str, task: &str) -> Result<Option<Plan>, Failure> {
        let mut newest = self.newest.subscribe();
        let work = async {
            let _turn = self.turn.lock().await;
            // Checked every time: the list may have changed since the user chose the model.
            let models = self.ollama.models().await?;
            if !models.local.iter().any(|m| m == model) {
                return Err(format!("Ollama no longer has the model “{model}” on this PC. Choose another one."));
            }
            let q = Question::new(&redacted(task));
            let answer = self.ollama.ask(model, &q.system, &q.text, &q.schema).await?;
            q.check(&answer)
        };
        tokio::select! {
            biased;
            _ = newest.wait_for(|n| *n != number) => Err(Failure::Replaced),
            r = tokio::time::timeout(self.limit, work) => match r {
                Ok(r) => r.map_err(Failure::Failed),
                Err(_) => Err(Failure::Failed(format!("The model took longer than {} seconds to answer.", self.limit.as_secs()))),
            },
        }
    }

    fn start(&self, data: &Path, session_key: &str) -> u64 {
        let number = self.next_number();
        let mut s = self.shared.lock().unwrap();
        s.data = Some(data.to_path_buf());
        let i = match s.sessions.iter().position(|x| x.key == session_key) {
            Some(i) => i,
            None => {
                if s.sessions.len() >= MAX_SESSIONS {
                    s.sessions.remove(0);
                }
                s.sessions.push(Session { key: session_key.into(), ..Default::default() });
                s.sessions.len() - 1
            }
        };
        s.sessions[i].current = false;
        s.sessions[i].asked = number;
        number
    }

    /// Stores the answer for a session; returns the session's expectation if it changed.
    fn finish(&self, session_key: &str, number: u64, result: &Result<Option<Plan>, Failure>) -> Option<Expectation> {
        let mut s = self.shared.lock().unwrap();
        match result {
            Ok(_) => s.last_error = None,
            Err(Failure::Failed(e)) => s.last_error = Some(e.clone()),
            Err(Failure::Replaced) => {}
        }
        let session = s.sessions.iter_mut().find(|x| x.key == session_key && x.asked == number)?;
        match result {
            Ok(Some(plan)) => {
                session.plan.get_or_insert_with(Plan::default).add(plan.clone());
                session.current = true;
                session.plan.as_ref().map(Plan::expectation)
            }
            // No task in the message ("yes, go on"): what was expected before still holds.
            Ok(None) => {
                session.current = session.plan.is_some();
                None
            }
            Err(_) => None,
        }
    }

    fn expectation(&self, session_key: &str) -> Option<Expectation> {
        let s = self.shared.lock().unwrap();
        let session = s.sessions.iter().find(|x| x.key == session_key && x.current)?;
        // Turning the local AI off takes effect at once, also for sessions already running.
        if !config(s.data.as_deref()?).enabled {
            return None;
        }
        session.plan.as_ref().map(Plan::expectation)
    }
}

/// Secrets pasted into a prompt are not passed on, not even to a program on this PC.
fn redacted(task: &str) -> String {
    let mut v = Value::String(task.to_string());
    crate::gateway::redact(&mut v, &mut Default::default());
    v.as_str().unwrap_or_default().to_string()
}

/// Messages with no task in them, such as "ok", are not worth a question to the model.
fn worth_asking(task: &str) -> bool {
    task.chars().filter(|c| c.is_alphanumeric()).count() > 3
}

/// Starts working out what `task` normally needs (in the background). Cheap to call; does
/// nothing when local AI is off.
#[allow(dead_code)] // called by Guard mode (guard/)
pub fn expect_in_background(app: &AppRef, session_key: &str, task: &str) {
    let cfg = config(&app.data);
    if !cfg.enabled || cfg.model.is_empty() || !worth_asking(task) {
        return;
    }
    // The hook must never fail because of the local AI, also when called outside the runtime.
    let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
    let number = LocalAi::global().start(&app.data, session_key);
    runtime.spawn(answer(app.clone(), number, session_key.to_string(), cfg.model, task.to_string()));
}

/// Asks the model about a session's task and records the result.
async fn answer(app: AppRef, number: u64, key: String, model: String, task: String) {
    let ai = LocalAi::global();
    let started = Instant::now();
    let result = ai.ask(number, &model, &task).await;
    let had_error = ai.shared.lock().unwrap().last_error.clone();
    let changed = ai.finish(&key, number, &result);
    let base = json!({ "session": key, "model": model, "ms": started.elapsed().as_millis() as u64 });
    match (&result, changed) {
        (Ok(_), Some(e)) => {
            let mut details = base;
            details["expectation"] = json!(e);
            app.record(Draft::new("expect", "expect.ready", "daemon").details(details));
        }
        // The same problem again (Ollama is still not running) is recorded only once.
        (Err(Failure::Failed(error)), _) if had_error.as_ref() != Some(error) => {
            let mut details = base;
            details["error"] = json!(error);
            app.record(Draft::new("expect", "expect.failed", "daemon").result("error").severity(Severity::Low).details(details));
        }
        _ => {}
    }
}

/// The expectation for a session, once it is ready.
#[allow(dead_code)] // called by Guard mode (guard/)
pub fn expectation(session_key: &str) -> Option<Expectation> {
    LocalAi::global().expectation(session_key)
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/localai", get(status)).route("/api/localai/try", post(try_task))
}

type Reply = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn refuse(code: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (code, Json(json!({ "error": msg })))
}

async fn status(State(app): State<AppRef>) -> Json<Value> {
    let cfg = config(&app.data);
    let ai = LocalAi::global();
    let models = ai.ollama.models().await;
    let last_error = if cfg.enabled { ai.shared.lock().unwrap().last_error.clone() } else { None };
    let (running, models) = match models {
        Ok(m) => (true, m),
        Err(_) => (false, Default::default()),
    };
    Json(json!({
        "enabled": cfg.enabled, "model": cfg.model, "running": running,
        "models": models.local, "online_models": models.online,
        "busy": ai.busy(), "last_error": last_error,
    }))
}

#[derive(Deserialize)]
struct TryReq {
    task: String,
}

/// `POST /api/localai/try {task}`: what the chosen model expects for a task the user typed.
/// Changes nothing and is not recorded: it is only a preview.
async fn try_task(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(req): Json<TryReq>) -> Reply {
    if c.cred != Cred::User {
        return Err(refuse(StatusCode::FORBIDDEN, "Only the person at the dashboard can try the local AI."));
    }
    let task = req.task.trim();
    if task.is_empty() {
        return Err(refuse(StatusCode::BAD_REQUEST, "Describe a task first."));
    }
    if task.chars().count() > MAX_TRY_CHARS {
        return Err(refuse(StatusCode::BAD_REQUEST, "That task is too long to try here. Use a shorter description."));
    }
    let cfg = config(&app.data);
    if !cfg.enabled || cfg.model.is_empty() {
        return Err(refuse(StatusCode::CONFLICT, "Turn the local AI on and choose a model first."));
    }
    let ai = LocalAi::global();
    let started = Instant::now();
    let number = ai.next_number();
    let result = ai.ask(number, &cfg.model, task).await;
    ai.finish("", number, &result);
    let ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(plan) => Ok(Json(json!({ "expectation": plan.map(|p| p.expectation()), "ms": ms }))),
        Err(Failure::Replaced) => Err(refuse(StatusCode::CONFLICT, "Your AI tool gave a new task at the same moment, and that comes first. Try again in a few seconds.")),
        Err(Failure::Failed(e)) => Err(refuse(StatusCode::SERVICE_UNAVAILABLE, &e)),
    }
}

#[cfg(test)]
mod tests;
