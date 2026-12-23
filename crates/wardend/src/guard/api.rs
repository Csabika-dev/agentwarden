//! Guard mode's routes. Everything under `/api/guard` is for the dashboard (behind its
//! sign-in); `/guard/hook` takes only the hook program's own token (see `api::guard`).
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use warden_core::event::Draft;
use warden_core::guard::{self as core, GuardConfig};

use super::store::{of, valid_key, PAUSE_CHOICES};
use crate::state::AppRef;

type Fail = (StatusCode, Json<Value>);
type R = Result<Json<Value>, Fail>;

fn fail(code: StatusCode, why: impl Into<String>) -> Fail {
    (code, Json(json!({ "error": why.into() })))
}

fn no_session() -> Fail {
    fail(StatusCode::NOT_FOUND, "There is no such session (old sessions are forgotten).")
}

/// The largest hook message taken: a tool's message holds the whole file it writes.
const MAX_HOOK_BODY: usize = 16 * 1024 * 1024;

async fn state(State(app): State<AppRef>) -> Json<Value> {
    Json(of(&app).state(&app))
}

fn config_json(cfg: &GuardConfig) -> Value {
    json!({ "config": cfg, "profiles": core::profiles(cfg), "categories": core::categories() })
}

async fn config(State(app): State<AppRef>) -> Json<Value> {
    Json(config_json(&of(&app).config()))
}

/// Takes the settings as `GET` gives them (`{config: {...}}`, or the settings alone).
/// Fields that are left out keep their value.
async fn put_config(State(app): State<AppRef>, Json(b): Json<Value>) -> R {
    let g = of(&app);
    let new = b.get("config").unwrap_or(&b);
    let Some(new) = new.as_object() else { return Err(fail(StatusCode::BAD_REQUEST, "The settings must be a JSON object.")) };
    let mut merged = serde_json::to_value(g.config()).unwrap_or_default();
    for (k, v) in new {
        if merged.get(k).is_none() {
            return Err(fail(StatusCode::BAD_REQUEST, format!("\"{}\" is not a protection setting.", super::store::clip(k, 40))));
        }
        merged[k] = v.clone();
    }
    let cfg: GuardConfig = serde_json::from_value(merged).map_err(|e| fail(StatusCode::BAD_REQUEST, format!("These settings are not valid: {e}")))?;
    g.set_config(&app, cfg).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(config_json(&g.config())))
}

async fn pause(State(app): State<AppRef>, Json(b): Json<Value>) -> R {
    let minutes = b.get("minutes").and_then(Value::as_u64).filter(|m| PAUSE_CHOICES.contains(m));
    let Some(minutes) = minutes else { return Err(fail(StatusCode::BAD_REQUEST, "Protection can be paused for 15 minutes, 1 hour or 8 hours.")) };
    let tool = match b.get("tool").filter(|t| !t.is_null()) {
        None => None,
        Some(t) => match t.as_str().filter(|id| super::dialect(id).is_some()) {
            Some(id) => Some(id.to_string()),
            None => return Err(fail(StatusCode::BAD_REQUEST, "AgentWarden does not know this AI tool.")),
        },
    };
    let g = of(&app);
    g.pause(&app, minutes, tool);
    Ok(Json(g.state(&app)))
}

async fn resume(State(app): State<AppRef>) -> Json<Value> {
    let g = of(&app);
    g.resume(&app);
    Json(g.state(&app))
}

async fn seen(State(app): State<AppRef>) -> Json<Value> {
    let g = of(&app);
    g.seen(&app);
    Json(g.state(&app))
}

async fn sessions(State(app): State<AppRef>) -> Json<Value> {
    let g = of(&app);
    // Counting a session's changes looks at its files.
    Json(json!(tokio::task::spawn_blocking(move || g.sessions_json(&app)).await.unwrap_or_default()))
}

async fn session(State(app): State<AppRef>, Path(key): Path<String>) -> R {
    let g = of(&app);
    let found = if valid_key(&key) { tokio::task::spawn_blocking(move || g.session_json(&app, &key)).await.ok().flatten() } else { None };
    found.map(Json).ok_or_else(no_session)
}

/// The person looked at what the session read and says it may go on as before.
async fn trust(State(app): State<AppRef>, Path(key): Path<String>) -> R {
    let g = of(&app);
    let Some((was, by, tool)) = g.session(&key, |s| {
        s.memory_note.clear();
        (std::mem::take(&mut s.tainted), std::mem::take(&mut s.tainted_by), s.tool.clone())
    })
    .filter(|_| valid_key(&key)) else { return Err(no_session()) };
    if was {
        // Security memory counts this as a check of its own warning only when that was
        // the one the person looked at; something the session read is another matter.
        let reason = if by.iter().all(|b| b == "memory") && !by.is_empty() { "memory" } else { "injection" };
        app.record(Draft::new("guard", "guard.trust", "user").details(json!({ "session": key, "tool_id": tool, "reason": reason })));
        g.flush();
    }
    g.session_json(&app, &key).map(Json).ok_or_else(no_session)
}

async fn changes(State(app): State<AppRef>, Path(key): Path<String>) -> R {
    let g = of(&app);
    let found = if valid_key(&key) { tokio::task::spawn_blocking(move || super::backup::changes(&g, &key)).await.ok().flatten() } else { None };
    found.map(|v| Json(json!(v))).ok_or_else(no_session)
}

async fn restore(State(app): State<AppRef>, Path(key): Path<String>, Json(b): Json<Value>) -> R {
    if !valid_key(&key) {
        return Err(no_session());
    }
    let items = match b.get("items").filter(|i| !i.is_null()) {
        None => None,
        Some(i) => match i.as_array().map(|a| a.iter().map(|n| n.as_u64().and_then(|n| u32::try_from(n).ok())).collect::<Option<Vec<u32>>>()) {
            Some(Some(list)) if list.len() <= 10_000 => Some(list),
            _ => return Err(fail(StatusCode::BAD_REQUEST, "\"items\" must be a list of change numbers, or left out for every change.")),
        },
    };
    let force = b.get("force").and_then(Value::as_bool).unwrap_or(false);
    let g = of(&app);
    let cwd = g.session(&key, |s| s.cwd.clone()).flatten();
    let cfg = super::protected::rules(&app, &g, cwd.as_deref()).await;
    let done = tokio::task::spawn_blocking(move || super::backup::restore(&app, &g, &key, &cfg, items, force)).await.ok().flatten();
    done.map(Json).ok_or_else(no_session)
}

/// The body as bytes: a message that is no proper JSON still gets an answer that decides.
async fn hook(State(app): State<AppRef>, body: Bytes) -> Result<Json<Value>, StatusCode> {
    super::hook::receive(&app, &body).await.map(Json).ok_or(StatusCode::BAD_REQUEST)
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/guard/state", get(state))
        .route("/api/guard/config", get(config).put(put_config))
        .route("/api/guard/pause", post(pause))
        .route("/api/guard/resume", post(resume))
        .route("/api/guard/seen", post(seen))
        .route("/api/guard/sessions", get(sessions))
        .route("/api/guard/sessions/{key}", get(session))
        .route("/api/guard/sessions/{key}/trust", post(trust))
        .route("/api/guard/sessions/{key}/changes", get(changes))
        .route("/api/guard/sessions/{key}/restore", post(restore))
        .route("/guard/hook", post(hook).layer(DefaultBodyLimit::max(MAX_HOOK_BODY)))
}
