//! Optional local AI (Ollama on this PC): says what a task normally needs, so Guard mode can
//! point out actions that do not fit. Nothing leaves the computer, and its answer can only
//! make Guard mode stricter, never looser.
//!
//! Off by default; the user turns it on and picks one of the models they already have
//! (`local_ai` in `<data>/guard.json`). AgentWarden never downloads a model and never starts,
//! stops or configures Ollama. One question at a time: a newer task of a session replaces its
//! older one still being answered, tasks of other sessions wait their turn, and an answer that
//! takes longer than 30 seconds is given up.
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

/// Longest wait for one answer.
const TIME_LIMIT: Duration = Duration::from_secs(30);
/// Longest wait for Ollama to load the model. Loading is mostly reading the disk and can take
/// much longer than answering while the PC is busy. A load that is given up stops in Ollama
/// too, so with one shared limit a slower PC would start the same load again for every task
/// and never finish it.
const LOAD_LIMIT: Duration = Duration::from_secs(120);
/// Sessions remembered; the one unused the longest is forgotten first.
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
    /// The one unused the longest comes first.
    sessions: Vec<Session>,
    last_error: Option<String>,
    /// Questions asked so far; each question's number.
    count: u64,
    /// Number of the newest preview ("Try it" on the dashboard).
    preview: u64,
}

pub struct LocalAi {
    ollama: Ollama,
    limit: Duration,
    load_limit: Duration,
    /// Rings when a question is asked, so that an older one for the same session can stop.
    bell: watch::Sender<u64>,
    /// Held while a question is with Ollama.
    turn: tokio::sync::Mutex<()>,
    /// A load for the second opinion is under way (part V, see the end of this file).
    warming: std::sync::atomic::AtomicBool,
    shared: Mutex<Shared>,
}

enum Failure {
    /// A newer task of the same session came in.
    Replaced,
    Failed(String),
}

impl LocalAi {
    fn new(ollama: Ollama) -> Self {
        Self { ollama, limit: TIME_LIMIT, load_limit: LOAD_LIMIT, bell: watch::Sender::new(0), turn: tokio::sync::Mutex::new(()), warming: Default::default(), shared: Mutex::default() }
    }

    fn global() -> &'static LocalAi {
        static ONE: OnceLock<LocalAi> = OnceLock::new();
        ONE.get_or_init(|| LocalAi::new(Ollama::new()))
    }

    fn busy(&self) -> bool {
        self.turn.try_lock().is_err()
    }

    /// Numbers a new question for a session (`""`: a preview). An older question for the same
    /// session is given up; questions of other sessions are not touched.
    fn start(&self, data: &Path, session_key: &str) -> u64 {
        let number = {
            let mut s = self.shared.lock().unwrap();
            s.count += 1;
            let number = s.count;
            s.data = Some(data.to_path_buf());
            if session_key.is_empty() {
                s.preview = number;
            } else {
                let mut session = match s.sessions.iter().position(|x| x.key == session_key) {
                    Some(i) => s.sessions.remove(i),
                    None => Session { key: session_key.into(), ..Default::default() },
                };
                if s.sessions.len() >= MAX_SESSIONS {
                    s.sessions.remove(0);
                }
                session.current = false;
                session.asked = number;
                s.sessions.push(session);
            }
            number
        };
        // Only after the change above, so a question that wakes up sees it.
        self.bell.send_replace(number);
        number
    }

    fn replaced(&self, session_key: &str, number: u64) -> bool {
        let s = self.shared.lock().unwrap();
        if session_key.is_empty() {
            return s.preview != number;
        }
        s.sessions.iter().find(|x| x.key == session_key).is_none_or(|x| x.asked != number)
    }

    /// Asks the model about one task, unless a newer task of the same session arrives first.
    async fn ask(&self, session_key: &str, number: u64, model: &str, task: &str) -> Result<Option<Plan>, Failure> {
        let mut bell = self.bell.subscribe();
        // The time limits start with the turn: waiting for another session is not Ollama being slow.
        let work = async {
            let _turn = self.turn.lock().await;
            let keep_longer = self.second_opinion_is_on();
            self.ready(model, keep_longer).await?;
            let q = Question::new(&redacted(task));
            let too_slow = format!("The model took longer than {} seconds to answer.", self.limit.as_secs());
            let answer = within(self.limit, self.ollama.ask(model, &q.system, &q.text, &q.schema, keep_longer), too_slow).await?;
            q.check(&answer)
        };
        tokio::select! {
            biased;
            _ = bell.wait_for(|_| self.replaced(session_key, number)) => Err(Failure::Replaced),
            r = work => r.map_err(Failure::Failed),
        }
    }

    /// Makes sure Ollama still has the model and loads it if it is not in memory. For the
    /// one whose turn it is.
    async fn ready(&self, model: &str, keep_longer: bool) -> Result<(), String> {
        // Checked every time: the list may have changed since the user chose the model.
        let models = self.ollama.models().await?;
        if !models.local.iter().any(|m| m == model) {
            return Err(format!("Ollama no longer has the model “{model}” on this PC. Choose another one."));
        }
        let too_slow = format!("Ollama took longer than {} seconds to load the model. A smaller model loads faster.", self.load_limit.as_secs());
        within(self.load_limit, self.ollama.load(model, keep_longer), too_slow).await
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
        let (data, plan) = {
            let s = self.shared.lock().unwrap();
            let session = s.sessions.iter().find(|x| x.key == session_key && x.current)?;
            (s.data.clone()?, session.plan.clone()?)
        };
        // Turning the local AI off takes effect at once, also for sessions already running.
        config(&data).enabled.then(|| plan.expectation())
    }
}

async fn within<T>(limit: Duration, work: impl std::future::Future<Output = Result<T, String>>, too_slow: String) -> Result<T, String> {
    tokio::time::timeout(limit, work).await.unwrap_or(Err(too_slow))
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
    let result = ai.ask(&key, number, &model, &task).await;
    let had_error = ai.shared.lock().unwrap().last_error.clone();
    let changed = ai.finish(&key, number, &result);
    // The answer may narrow this request's permission plan (never widen it).
    if let Ok(Some(plan)) = &result {
        if let Some(kind) = plan.kind() {
            crate::taskplan::local_ai_answered(&app, &key, &task, kind, &plan.needs());
        }
    }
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
    let number = ai.start(&app.data, "");
    let result = ai.ask("", number, &cfg.model, task).await;
    ai.finish("", number, &result);
    let ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(plan) => Ok(Json(json!({ "expectation": plan.map(|p| p.expectation()), "ms": ms }))),
        Err(Failure::Replaced) => Err(refuse(StatusCode::CONFLICT, "You asked again before the answer came, so only the newer question is answered.")),
        Err(Failure::Failed(e)) => Err(refuse(StatusCode::SERVICE_UNAVAILABLE, &e)),
    }
}

// ---- Second opinion (part V, `crate::review`) -------------------------------------------
// A second kind of question through the same client and the same turn: "is this action,
// which the person is about to be asked about, harmful or out of place?". It belongs to no
// session and replaces nothing. When its time is up the request is dropped, which closes
// the connection and so tells Ollama to stop.

/// Longest wait for a turn: enough for another session's answer from a loaded model to
/// finish, not long enough to hold up the question to the person.
const TURN_WAIT: Duration = Duration::from_secs(3);

/// Why a second-opinion question got no answer.
pub(crate) enum NoAnswer {
    /// The model is not in memory, and loading it takes far longer than a hook can wait.
    NotLoaded,
    /// Another question is with Ollama: the local AI answers one at a time.
    Busy,
    /// The model had the whole time and did not answer within it.
    TooSlow,
    /// The model answered with nothing that can be used; why, in a plain sentence.
    Unusable(String),
    /// Ollama could not be asked; why, in a plain sentence.
    Failed(String),
}

/// The one local AI of this daemon.
pub(crate) fn shared() -> &'static LocalAi {
    LocalAi::global()
}

impl LocalAi {
    /// While the person has Second opinion turned on, the local AI's own requests keep the
    /// model in memory longer too (see `ollama::keep_alive`).
    fn second_opinion_is_on(&self) -> bool {
        let data = self.shared.lock().unwrap().data.clone();
        data.is_some_and(|data| crate::review::is_on(&data))
    }

    /// Asks one second-opinion question, with `limit` for all of it: the look whether the
    /// model is in memory, the wait for a turn and the answer.
    pub(crate) async fn second_question(&self, model: &str, system: &str, question: &str, schema: &Value, limit: Duration) -> Result<Value, NoAnswer> {
        let end = tokio::time::Instant::now() + limit;
        // Asked first, and without a turn: while another session's task loads the model, the
        // answer is "not loaded" at once instead of a wait that ends the same way.
        let loaded = tokio::time::timeout_at(end, self.ollama.loaded(model)).await.unwrap_or_else(|_| Err("Ollama did not answer.".into()));
        if !loaded.map_err(NoAnswer::Failed)? {
            return Err(NoAnswer::NotLoaded);
        }
        let (_turn, waited) = match self.turn.try_lock() {
            Ok(turn) => (turn, false),
            Err(_) => (tokio::time::timeout_at(end.min(tokio::time::Instant::now() + TURN_WAIT), self.turn.lock()).await.map_err(|_| NoAnswer::Busy)?, true),
        };
        match tokio::time::timeout_at(end, self.ollama.ask_for_review(model, system, question, schema)).await {
            Ok(answer) => answer.map_err(NoAnswer::Failed)?.map_err(NoAnswer::Unusable),
            // After a wait for the turn the model had only part of the time, which says
            // nothing about how fast it is.
            Err(_) => Err(if waited { NoAnswer::Busy } else { NoAnswer::TooSlow }),
        }
    }

    /// Loads the model, so that the next second-opinion question finds it in memory. Only
    /// one of these runs at a time (a call during another returns at once), and it takes
    /// its turn like every question.
    pub(crate) async fn warm_up(&self, model: &str) -> Result<(), String> {
        if self.warming.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        let loaded = {
            let _turn = self.turn.lock().await;
            self.ready(model, true).await
        };
        self.warming.store(false, std::sync::atomic::Ordering::SeqCst);
        loaded
    }

    #[cfg(test)]
    pub(crate) fn at_port(port: u16) -> LocalAi {
        LocalAi::new(Ollama::at_port(port))
    }
}

// ---- end of the second opinion's part ---------------------------------------------------

#[cfg(test)]
pub(crate) mod tests;
