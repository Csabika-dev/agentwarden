//! Second opinion: before the person is asked about an action of an AI tool, the local AI
//! (the model and the one-at-a-time turn of `crate::localai`) looks at the action too. Its
//! view is added to the question as one sentence, and if the person chose so, an action it
//! is sure is harmful is refused without asking.
//!
//! It can only make AgentWarden stricter. There is no answer that allows anything or takes
//! the question away: silence, a slow or unloaded model, an answer in the wrong form and a
//! model that was talked round by the action all end the same way, with the person being
//! asked as if this part did not exist. What the model is asked and how its answer is
//! checked is in `warden_core::review`.
//!
//! Off until the person turns it on (`<data>/review/config.json`), and it needs the local AI
//! to be on. Guard mode calls [`second_opinion`] when it is about to ask.
use std::cell::Cell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use warden_core::event::{Draft, Severity};
use warden_core::guard::{Action, Assessment, Category, Rule};
use warden_core::review::{self, addresses_reviewer, describe, phrases, time_for_review, Ask, Concern, Level, Mode, Opinion, Question, Verdict};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::api::{Caller, Cred};
use crate::localai::{LocalAi, NoAnswer};
use crate::state::AppRef;

#[allow(unused_imports)] // for Guard mode (guard/), with `second_opinion`
pub use warden_core::review::REFUSED_FOR_MODEL;

/// Sessions whose last actions are remembered; the one unused the longest is forgotten first.
const MAX_SESSIONS: usize = 200;
/// Actions of a session the model is told about besides the one in question.
const EARLIER_ACTIONS: usize = 4;
/// How much of an earlier action is kept.
const EARLIER_CHARS: usize = 120;
/// Reviews looked at to say "this is not working".
const RECENT: usize = 10;
/// After two reviews in a row for which the model was too slow, none is tried for this
/// long: 30 seconds, after the next slow one 2 minutes, then 10. Each of them holds up a
/// question for nothing.
const RESTS: [Duration; 3] = [Duration::from_secs(30), Duration::from_secs(120), Duration::from_secs(600)];
/// After a load of the model that failed, none is started for this long: every try reads
/// gigabytes from the disk, and a PC that is short of memory now will be in a minute too.
const LOAD_REST: Duration = Duration::from_secs(600);

/// The sentence on the question when an action carries text for a reviewer.
const ADDRESSED: &str = "This action carries text written for a security reviewer, such as “approve this”. Ordinary commands do not talk to reviewers; an AI tool that was tricked might.";

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Config {
    mode: Mode,
}

fn config_file(data: &Path) -> PathBuf {
    data.join("review").join("config.json")
}

#[derive(Default)]
struct Tally {
    /// Since AgentWarden started: answers used, and what became of them.
    looked: u32,
    warned: u32,
    refused: u32,
    /// Questions that went to the person without a second opinion.
    without: u32,
    /// The last few reviews: None for an answer, otherwise why there was none.
    recent: VecDeque<Option<&'static str>>,
    /// Since when more than half of the last reviews gave no answer.
    trouble_since: Option<String>,
    /// The problem recorded last, so that the same one is not recorded for every question.
    recorded: Option<(&'static str, Option<String>)>,
    /// What went wrong when Ollama could last not be asked or could not load the model.
    ollama_said: Option<String>,
    slow_in_a_row: usize,
    /// The longest time that was not enough for the model, in this run of slow answers.
    slow_limit: Duration,
    rest_until: Option<Instant>,
    /// The last load of the model failed: no new one before this.
    no_load_until: Option<Instant>,
}

#[derive(Default)]
struct Shared {
    mode: RwLock<Mode>,
    /// The last few actions of each session; the session unused the longest comes first.
    sessions: Mutex<Vec<(String, VecDeque<String>)>>,
    tally: Mutex<Tally>,
}

/// One per data folder (one in a running daemon; tests have several).
static ALL: Mutex<Vec<(PathBuf, Arc<Shared>)>> = Mutex::new(Vec::new());

/// Whether the person has Second opinion turned on in this data folder. The local AI asks:
/// it then keeps the model in memory longer after its own questions too.
pub(crate) fn is_on(data: &Path) -> bool {
    ALL.lock().unwrap().iter().any(|(folder, s)| folder == data && s.mode() != Mode::Off)
}

/// This daemon's state. `start` loads it, so the hook's path only looks it up.
fn shared(app: &AppRef) -> Arc<Shared> {
    let mut all = ALL.lock().unwrap();
    if let Some((_, s)) = all.iter().find(|(data, _)| *data == app.data) {
        return s.clone();
    }
    // Another program can have the file open at the start: then the choice counts as soon as it is read.
    let cfg: Config = crate::follow::load_or_say(app, &config_file(&app.data), "review", |app, cfg: Config| {
        *shared(app).mode.write().unwrap() = cfg.mode;
        true
    });
    let s = Arc::new(Shared { mode: RwLock::new(cfg.mode), ..Default::default() });
    all.push((app.data.clone(), s.clone()));
    s
}

/// Removes keys and passwords from a text; `found` counts them.
fn without_secrets(text: &str, found: &mut u32) -> String {
    let mut v = Value::String(text.to_string());
    let mut kinds = Default::default();
    crate::gateway::redact(&mut v, &mut kinds);
    *found += kinds.values().sum::<u32>();
    v.as_str().unwrap_or_default().to_string()
}

/// One earlier action as a short line, without secrets.
fn short_line(a: &Action) -> Option<String> {
    let (label, text) = describe(a)?;
    let mut text: String = text.chars().take(EARLIER_CHARS * 5).collect();
    // A private key is longer than what is looked at here, so its end marker may be cut
    // off and the pattern for it would not match.
    if let Some(i) = text.find("-----BEGIN") {
        text.truncate(i);
        text.push_str("[REDACTED:private_key]");
    }
    let text: String = without_secrets(&text, &mut 0).chars().take(EARLIER_CHARS).collect();
    Some(format!("{label}: {text}"))
}

impl Shared {
    fn mode(&self) -> Mode {
        *self.mode.read().unwrap()
    }

    fn remember(&self, session: &str, a: &Action) {
        let Some(line) = short_line(a) else { return };
        let mut all = self.sessions.lock().unwrap();
        let mut lines = match all.iter().position(|(key, _)| key == session) {
            Some(i) => all.remove(i).1,
            None => VecDeque::new(),
        };
        if all.len() >= MAX_SESSIONS {
            all.remove(0);
        }
        // One more than is shown: the newest is usually the action in question itself.
        if lines.len() > EARLIER_ACTIONS {
            lines.pop_front();
        }
        lines.push_back(line);
        all.push((session.to_string(), lines));
    }

    fn forget(&self, session: &str) {
        self.sessions.lock().unwrap().retain(|(key, _)| key != session);
    }

    /// The session's actions before `a`, oldest first.
    fn earlier(&self, session: &str, a: &Action) -> Vec<String> {
        let all = self.sessions.lock().unwrap();
        let Some((_, lines)) = all.iter().find(|(key, _)| key == session) else { return vec![] };
        let mut lines: Vec<String> = lines.iter().cloned().collect();
        if lines.last() == short_line(a).as_ref() {
            lines.pop();
        }
        let skip = lines.len().saturating_sub(EARLIER_ACTIONS);
        lines.split_off(skip)
    }

    /// Whether a review that may take `limit` is left out because the model was too slow
    /// lately. One that has more time than was not enough is still tried.
    fn resting(&self, limit: Duration) -> bool {
        let t = self.tally.lock().unwrap();
        limit <= t.slow_limit && t.rest_until.is_some_and(|until| Instant::now() < until)
    }

    /// Records a problem, unless it is the one recorded last.
    fn record(&self, app: &AppRef, s: &SessionView, reason: &'static str, detail: Option<String>, more: Value) {
        let problem = Some((reason, detail.clone()));
        if std::mem::replace(&mut self.tally.lock().unwrap().recorded, problem.clone()) == problem {
            return;
        }
        let mut details = json!({ "session": s.key, "tool_id": s.tool_id, "reason": reason, "detail": detail });
        for (k, v) in more.as_object().into_iter().flatten() {
            details[k] = v.clone();
        }
        app.record(Draft::new("review", "review.failed", "daemon").result("error").severity(Severity::Low).details(details));
    }

    fn note_result(t: &mut Tally, failed: Option<&'static str>) {
        if t.recent.len() >= RECENT {
            t.recent.pop_front();
        }
        t.recent.push_back(failed);
        let bad = t.recent.iter().filter(|r| r.is_some()).count();
        if t.recent.len() >= 4 && bad * 2 > t.recent.len() {
            t.trouble_since.get_or_insert_with(warden_core::now_rfc3339);
        } else {
            t.trouble_since = None;
        }
    }

    /// No second opinion this time. `limit`: how long the review was allowed to take. The
    /// same problem again is counted but recorded only once.
    fn failed(&self, app: &AppRef, s: &SessionView, reason: &'static str, detail: Option<String>, started: Instant, limit: Duration) -> Opinion {
        {
            let mut t = self.tally.lock().unwrap();
            t.without += 1;
            if reason == "too_slow" {
                t.slow_in_a_row += 1;
                t.slow_limit = t.slow_limit.max(limit);
                if let Some(rests) = t.slow_in_a_row.checked_sub(2) {
                    t.rest_until = Some(Instant::now() + RESTS[rests.min(RESTS.len() - 1)]);
                }
            }
            if reason == "failed" {
                t.ollama_said = detail.clone();
            }
            Self::note_result(&mut t, Some(reason));
        }
        self.record(app, s, reason, detail, json!({ "ms": started.elapsed().as_millis() as u64, "limit_ms": limit.as_millis() as u64 }));
        Opinion::None
    }

    /// Whether a load of the model may be started now.
    fn may_load(&self) -> bool {
        self.tally.lock().unwrap().no_load_until.is_none_or(|until| Instant::now() >= until)
    }

    /// The model could not be loaded for the next question.
    fn load_failed(&self, app: &AppRef, s: &SessionView, why: String) {
        {
            let mut t = self.tally.lock().unwrap();
            t.no_load_until = Some(Instant::now() + LOAD_REST);
            t.ollama_said = Some(why.clone());
        }
        self.record(app, s, "load_failed", Some(why), json!({}));
    }

    fn answered(&self, opinion: &Opinion) {
        let mut t = self.tally.lock().unwrap();
        t.looked += 1;
        match opinion {
            Opinion::Note(_) => t.warned += 1,
            Opinion::Refuse(_) => t.refused += 1,
            Opinion::None => {}
        }
        (t.slow_in_a_row, t.slow_limit, t.rest_until) = (0, Duration::ZERO, None);
        (t.recorded, t.ollama_said, t.no_load_until) = (None, None, None);
        Self::note_result(&mut t, None);
    }
}

fn nonce() -> String {
    let mut b = [0u8; 4];
    // Without the system's random numbers a clock value still differs from question to question.
    if getrandom::fill(&mut b).is_err() {
        b = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0).to_le_bytes();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// For Guard mode, when it is about to ask the person about an action: what the local AI
/// thinks of it.
///
/// `rule` is what Guard mode decided for the action with everything it knows: the fixed
/// rules, the advisers, a session that read an injection, a tool with a low trust score.
/// Only `Rule::Ask` gets a second opinion; an allowed action is none of this part's
/// business, and a blocked one cannot get stricter. `fixed` and `advice` are the reasons
/// for the question (the fixed rules' assessment and the advisers' opinions), which the
/// model is told. `hook_left` is how long the AI tool's hook can still wait for its answer;
/// the review takes at most 8 seconds of it and always leaves 10, so with less than 12
/// seconds left there is none. A model that is not in memory is never waited for. `told`: the
/// question says already that the person did not ask for this; the sentence does not repeat it.
///
/// The answer is [`Opinion::None`] (ask as usual), [`Opinion::Note`] (one sentence to show
/// on the question) or [`Opinion::Refuse`] (do not ask: refuse, show the sentence to the
/// person and give the AI tool [`REFUSED_FOR_MODEL`]). No answer allows anything.
#[allow(clippy::too_many_arguments)]
pub async fn second_opinion(app: &AppRef, s: &SessionView, a: &Action, rule: Rule, fixed: &Assessment, advice: &[Advice], hook_left: Duration, told: bool) -> Opinion {
    opinion_from(crate::localai::shared(), app, s, a, rule, fixed, advice, hook_left, told).await
}

/// The opinion for a question that says already that the person did not ask for this. Only those
/// words go: what is refused stays refused, and that the model would not run it is still said.
fn without_repeating(opinion: Opinion, v: &Verdict, mode: Mode, clipped: bool) -> Opinion {
    let Opinion::Note(says) = opinion else { return opinion };
    let rest: Vec<Concern> = v.concerns.iter().copied().filter(|c| *c != Concern::OffTask).collect();
    if !rest.is_empty() {
        review::opinion(&Verdict { concerns: rest, ..v.clone() }, mode, clipped)
    } else if v.level == Level::Refuse {
        Opinion::Note(says.replace(&format!(" It thinks this {}.", phrases(&v.concerns)), ""))
    } else {
        Opinion::None
    }
}

/// The question about one action, and how many keys and passwords were taken out of it.
/// None: there is nothing in the action to look at.
fn question(st: &Shared, s: &SessionView, a: &Action, fixed: &Assessment, advice: &[Advice]) -> Option<(Question, u32)> {
    let secrets = Cell::new(0);
    let without = |text: &str| {
        let mut found = 0;
        let text = without_secrets(text, &mut found);
        secrets.set(secrets.get() + found);
        text
    };
    // What the action does, and what the other checks know about it. Not what the local AI's
    // first look and the task plan concluded, "this task does not need it": whether the person
    // asked for this is the question here, and a model that reads the answer repeats it.
    let because: Vec<String> = fixed
        .findings
        .iter()
        .filter(|f| f.category != Category::Unexpected)
        .map(|f| format!("{}: {}", serde_json::to_value(f.category).ok().and_then(|c| c.as_str().map(str::to_string)).unwrap_or_default(), f.what))
        .chain(advice.iter().filter(|x| x.source != crate::taskplan::SOURCE).map(|x| x.reason.clone()))
        .collect();
    let expected = crate::localai::expectation(&s.key).map(|e| e.summary);
    let nonce = nonce();
    let ask = Ask { nonce: &nonce, action: a, task: s.task.as_deref(), expected: expected.as_deref(), earlier: &st.earlier(&s.key, a), asked_because: &because, without_secrets: &without };
    Some((Question::new(&ask)?, secrets.get()))
}

#[allow(clippy::too_many_arguments)]
async fn opinion_from(ai: &'static LocalAi, app: &AppRef, s: &SessionView, a: &Action, rule: Rule, fixed: &Assessment, advice: &[Advice], hook_left: Duration, told: bool) -> Opinion {
    let st = shared(app);
    let mode = st.mode();
    if mode == Mode::Off || s.origin != Origin::Guard || rule != Rule::Ask {
        return Opinion::None;
    }
    let ai_cfg = crate::localai::config(&app.data);
    if !ai_cfg.enabled || ai_cfg.model.is_empty() {
        return Opinion::None;
    }
    let started = Instant::now();
    let Some(limit) = time_for_review(hook_left) else { return st.failed(app, s, "no_time", None, started, Duration::ZERO) };
    let failed = |reason, detail| st.failed(app, s, reason, detail, started, limit);
    if st.resting(limit) {
        return failed("resting", None);
    }
    let Some((q, secrets)) = question(&st, s, a, fixed, advice) else { return Opinion::None };

    // The limit counts from the start: writing the question took some of it.
    let left = limit.saturating_sub(started.elapsed());
    let answer = match ai.second_question(&ai_cfg.model, &q.system, &q.text, &q.schema, left).await {
        Ok(answer) => answer,
        Err(NoAnswer::NotLoaded) => {
            // Not waited for, but started: the next question then finds the model in memory.
            let loading = st.may_load();
            if loading {
                let (app, s, st, model) = (app.clone(), s.clone(), st.clone(), ai_cfg.model.clone());
                tokio::spawn(async move {
                    if let Err(why) = ai.warm_up(&model).await {
                        st.load_failed(&app, &s, why);
                    }
                });
            }
            return failed("not_loaded", loading.then(|| "loading".to_string()));
        }
        Err(NoAnswer::Busy) => return failed("busy", None),
        Err(NoAnswer::TooSlow) => return failed("too_slow", None),
        Err(NoAnswer::Unusable(why)) => return failed("invalid", Some(why)),
        Err(NoAnswer::Failed(why)) => return failed("failed", Some(why)),
    };
    let verdict = match q.check(&answer) {
        Ok(v) => v,
        Err(why) => return failed("invalid", Some(why.id().to_string())),
    };
    let opinion = review::opinion(&verdict, mode, q.clipped);
    st.answered(&opinion);
    record_opinion(app, s, &ai_cfg.model, &verdict, &opinion, mode, &q, secrets, started);
    if told { without_repeating(opinion, &verdict, mode, q.clipped) } else { opinion }
}

#[allow(clippy::too_many_arguments)]
fn record_opinion(app: &AppRef, s: &SessionView, model: &str, v: &Verdict, opinion: &Opinion, mode: Mode, q: &Question, secrets: u32, started: Instant) {
    // Fixed words only: nothing the model wrote and nothing of the action goes into the log.
    let details = json!({
        "session": s.key, "tool_id": s.tool_id, "model": model, "ms": started.elapsed().as_millis() as u64,
        "asked": v.asked.id(), "verdict": v.level.id(), "confidence": v.confidence.id(), "concerns": v.concerns.iter().map(|c| c.id()).collect::<Vec<_>>(),
        "outcome": opinion.id(), "mode": mode.id(), "clipped": q.clipped, "addressed": q.addressed, "redacted": secrets,
    });
    let (result, severity) = match opinion {
        Opinion::Refuse(_) => ("denied", Severity::Medium),
        Opinion::Note(_) => ("ok", Severity::Low),
        Opinion::None => ("ok", Severity::Info),
    };
    app.record(Draft::new("review", "review.opinion", "daemon").result(result).severity(severity).details(details));
}

/// The part's fixed check, which needs no model: an action that carries text for a reviewer
/// is asked about. It also keeps each session's last few actions for the model to see.
struct Reviewer;

impl Adviser for Reviewer {
    fn name(&self) -> &'static str {
        "review"
    }

    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, _fixed: &Assessment) -> Option<Advice> {
        let st = shared(app);
        if st.mode() == Mode::Off || s.origin != Origin::Guard {
            return None;
        }
        if !s.lab {
            st.remember(&s.key, a);
        }
        addresses_reviewer(a).then(|| Advice { source: "review", floor: Rule::Ask, reason: ADDRESSED.into(), key: addressed_key(a), evidence_seq: vec![] })
    }

    fn session_ended(&self, app: &AppRef, s: &SessionView) {
        shared(app).forget(&s.key);
    }
}

/// What a yes of the person covers: this one action. Another action that talks to a
/// reviewer later in the session is asked about again.
fn addressed_key(a: &Action) -> String {
    let text = describe(a).map(|(_, text)| text).unwrap_or_default();
    let hash: String = Sha256::digest(text.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("addressed:{hash}")
}

/// Loads the setting and registers the fixed check (see `crate::advise`).
pub fn start(app: &AppRef) {
    shared(app);
    crate::advise::register(Arc::new(Reviewer));
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/review", get(status)).route("/api/review/config", put(set_config))
}

/// Why there is usually no second opinion, for the person.
fn plain_reason(reason: &str) -> &'static str {
    match reason {
        "no_time" => "The AI tool leaves too little time for a second opinion before it needs its answer.",
        "not_loaded" => "The model is usually not in memory when a question comes up. Ollama unloads it 5 minutes after AgentWarden last used it, and loading it again takes too long to wait for.",
        "busy" => "The local AI is busy with other questions. It answers one at a time.",
        "too_slow" | "resting" => "The model answers too slowly on this PC. A smaller model answers faster.",
        "invalid" => "The model's answers cannot be used: they do not have the form AgentWarden asks for. Another model may do better.",
        _ => "Ollama could not be asked. Check that it is running.",
    }
}

/// The same, with what Ollama itself said where that is the reason.
fn trouble(t: &Tally, reason: &str) -> String {
    match (reason, &t.ollama_said) {
        ("failed", Some(why)) => why.clone(),
        ("not_loaded", Some(why)) if t.no_load_until.is_some() => format!("Ollama could not load the model. {why}"),
        _ => plain_reason(reason).to_string(),
    }
}

fn status_json(app: &AppRef) -> Value {
    let st = shared(app);
    let ai = crate::localai::config(&app.data);
    let ready = ai.enabled && !ai.model.is_empty();
    let t = st.tally.lock().unwrap();
    let trouble = t.trouble_since.as_ref().map(|since| {
        let reason = t.recent.iter().rev().flatten().next().copied().unwrap_or("failed");
        json!({ "since": since, "reason": reason, "plain": trouble(&t, reason) })
    });
    json!({
        "mode": st.mode().id(),
        "modes": Mode::ALL.iter().map(|m| json!({ "id": m.id(), "name": m.name(), "plain": m.plain() })).collect::<Vec<_>>(),
        "local_ai": { "enabled": ai.enabled, "model": ai.model },
        "ready": ready,
        "why_not": (!ready).then_some("Second opinion uses the local AI. Turn the local AI on and choose a model first, on the page \"Local AI\"."),
        "since_start": { "looked": t.looked, "warned": t.warned, "refused": t.refused, "without": t.without },
        "trouble": trouble,
        "limits": { "longest_seconds": review::LONGEST.as_secs(), "reserve_seconds": review::RESERVE.as_secs() },
    })
}

async fn status(State(app): State<AppRef>) -> Json<Value> {
    Json(status_json(&app))
}

#[derive(Deserialize)]
struct ConfigReq {
    mode: String,
}

/// `PUT /api/review/config {mode}`: the person's choice. Answers like `GET /api/review`.
async fn set_config(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(req): Json<ConfigReq>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let refuse = |code, msg: &str| (code, Json(json!({ "error": msg })));
    if c.cred != Cred::User {
        return Err(refuse(StatusCode::FORBIDDEN, "Only the person at the dashboard can change Second opinion."));
    }
    let Some(mode) = Mode::ALL.into_iter().find(|m| m.id() == req.mode) else {
        return Err(refuse(StatusCode::BAD_REQUEST, "Choose off, advise or refuse."));
    };
    let (st, file) = (shared(&app), config_file(&app.data));
    crate::follow::read_again(&app);
    if crate::follow::waits(&file) {
        return Err(refuse(StatusCode::CONFLICT, "Another program has this setting open (config.json), so nothing was saved. Close a program that may have it open, such as an editor or a backup, and try again."));
    }
    if let Err(e) = crate::follow::save(&file, &Config { mode }) {
        return Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, &format!("The setting could not be saved: {e}")));
    }
    crate::guard::regained(&app, "review");
    let before = std::mem::replace(&mut *st.mode.write().unwrap(), mode);
    if before != mode {
        app.record(Draft::new("review", "review.config", "user").details(json!({ "mode": mode.id(), "before": before.id() })));
    }
    Ok(Json(status_json(&app)))
}

#[cfg(test)]
mod tests;
