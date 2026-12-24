//! Guard mode's routes. Everything under `/api/guard` is for the dashboard (behind its
//! sign-in); `/guard/hook` takes only the hook program's own token (see `api::guard`).
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use warden_core::event::Draft;
use warden_core::guard::{self as core, GuardConfig};

use super::proof;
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
    let Some((was, remembered, tool)) = g.session(&key, |s| {
        let remembered = s.remembered_warning();
        (s.clear_warning(), remembered, s.tool.clone())
    })
    .filter(|_| valid_key(&key)) else { return Err(no_session()) };
    if was {
        let record = |key: &str, tool: &str, reason: &str| app.record(Draft::new("guard", "guard.trust", "user").details(json!({ "session": key, "tool_id": tool, "reason": reason })));
        // Security memory counts this as a check of its own warning only when that was
        // the one the person looked at; something the session read is another matter.
        record(&key, &tool, if remembered.is_some() { "memory" } else { "injection" });
        // The page shows that warning once for all sessions of the folder: it is cleared in all of
        // them, and was looked at once.
        for (key, tool) in remembered.map(|w| g.clear_same_warning(&w)).unwrap_or_default() {
            record(&key, &tool, "same_warning");
        }
        g.not_called_out(&key);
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

/// The proof that this is AgentWarden (see [`proof`]), which the hook program asks for before it
/// shows its key; so anybody may ask, and nothing else is said and nothing recorded. A web page can
/// neither send the number nor read the answer. Another user of this computer can, but an answer
/// is worth something only to whoever listens on this port, and this daemon does: it stops
/// answering before it lets the port go (`App::port_let_go`), and the key cannot be found out from
/// answers.
async fn hello(State(app): State<AppRef>, method: Method, h: HeaderMap) -> Response {
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if app.port_let_go.load(std::sync::atomic::Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    match h.get(proof::HEADER).and_then(|n| n.to_str().ok()).filter(|n| proof::is_number(n)) {
        Some(number) => ([(header::CACHE_CONTROL, "no-store")], proof::answer(&app.tokens.guard, number, super::own_port())).into_response(),
        None => StatusCode::BAD_REQUEST.into_response(),
    }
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
        .route(proof::PATH, any(hello))
        .route("/guard/hook", post(hook).layer(DefaultBodyLimit::max(MAX_HOOK_BODY)))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tower::ServiceExt;

    use super::super::own_port;
    use super::*;
    use crate::api::{router, serve, test_app_for};

    const NUMBER: &str = "00112233445566778899aabbccddeeff00112233445566778899AABBCCDDEEFF";

    async fn ask(r: &Router, method: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
        let mut b = Request::builder().method(method).uri(proof::PATH);
        for (name, value) in headers {
            b = b.header(*name, *value);
        }
        let res = r.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
        (res.status(), String::from_utf8(to_bytes(res.into_body(), 10_000).await.unwrap().to_vec()).unwrap())
    }

    #[tokio::test]
    async fn who_has_no_token_gets_the_proof_and_nothing_else() {
        let app = test_app_for("hello");
        let r = router(app.clone());
        let recorded = || std::fs::read_to_string(app.audit.path()).unwrap_or_default();
        let before = recorded();
        let (here, number) = (("host", "127.0.0.1:7878"), (proof::HEADER, NUMBER));
        let right = proof::answer(&app.tokens.guard, NUMBER, own_port());
        assert_eq!(ask(&r, "GET", &[here, number]).await, (StatusCode::OK, right.clone()));
        for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
            assert_eq!(ask(&r, method, &[here, number, ("x-warden", "1")]).await, (StatusCode::METHOD_NOT_ALLOWED, String::new()), "{method}");
        }
        for bad in ["", "1", &NUMBER[1..], &format!("{NUMBER}0"), &format!("{} ", &NUMBER[1..]), &format!("g{}", &NUMBER[1..])] {
            assert_eq!(ask(&r, "GET", &[here, (proof::HEADER, bad)]).await, (StatusCode::BAD_REQUEST, String::new()), "{bad:?}");
        }
        assert_eq!(ask(&r, "GET", &[here]).await, (StatusCode::BAD_REQUEST, String::new()));
        // The checks for web pages are the same as for every other address.
        for page in [[("host", "evil.example:7878"), number], [("host", "127.0.0.1.evil.example"), number]] {
            assert_eq!(ask(&r, "GET", &page).await.0, StatusCode::FORBIDDEN, "{page:?}");
        }
        for page in [("sec-fetch-site", "cross-site"), ("sec-fetch-site", "same-site"), ("origin", "http://evil.example"), ("origin", "null")] {
            assert_eq!(ask(&r, "GET", &[here, number, page]).await.0, StatusCode::FORBIDDEN, "{page:?}");
        }
        assert_eq!(recorded(), before, "nothing of it is recorded");
        // During an emergency stop the hook program still has to know whom it asks.
        crate::lockdown::begin(&app, "test");
        assert_eq!(ask(&r, "GET", &[here, number]).await, (StatusCode::OK, right));
    }

    /// A service on a port of its own, until the first part of what this returns is used.
    async fn service(app: &AppRef) -> (oneshot::Sender<()>, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (end, ended) = oneshot::channel();
        tokio::spawn(serve(listener, app.clone(), async move { drop(ended.await) }));
        (end, at)
    }

    /// One answer, exactly as long as it says itself: its first lines, and the rest.
    async fn answer(c: &mut TcpStream) -> (String, String) {
        let (mut got, mut buf) = (String::new(), [0; 1000]);
        loop {
            if let Some((head, rest)) = got.split_once("\r\n\r\n") {
                let length = head.to_lowercase().lines().find_map(|l| l.strip_prefix("content-length: ").map(|n| n.parse().unwrap())).unwrap();
                if rest.len() >= length {
                    assert_eq!(rest.len(), length, "nothing after it");
                    return (head.to_lowercase(), rest.to_string());
                }
            }
            let n = c.read(&mut buf).await.unwrap();
            assert!(n > 0, "it ended early: {got}");
            got.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
    }

    /// The hook program sends its question on the connection on which it got the proof.
    #[tokio::test]
    async fn the_connection_stays_open_after_the_proof() {
        let app = test_app_for("hello-then-ask");
        let (_end, at) = service(&app).await;
        let mut c = TcpStream::connect(at).await.unwrap();
        c.write_all(format!("GET {} HTTP/1.1\r\nHost: {at}\r\n{}: {NUMBER}\r\n\r\n", proof::PATH, proof::HEADER).as_bytes()).await.unwrap();
        let (head, said) = answer(&mut c).await;
        assert!(head.starts_with("http/1.1 200 ok") && !head.contains("transfer-encoding") && !head.contains("connection: close"), "{head}");
        assert_eq!(said, proof::answer(&app.tokens.guard, NUMBER, own_port()));
        let body = json!({ "payload": { "session_id": "s1", "tool_name": "Read" }, "tool": "claude-code", "event": "PostToolUse", "limit": null }).to_string();
        c.write_all(format!("POST /guard/hook HTTP/1.1\r\nHost: {at}\r\nAuthorization: Bearer {}\r\nX-Warden: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", app.tokens.guard, body.len()).as_bytes()).await.unwrap();
        let (head, said) = answer(&mut c).await;
        assert!(head.starts_with("http/1.1 200 ok"), "{head}");
        assert_eq!(serde_json::from_str::<Value>(&said).unwrap()["exit"], 0, "{said}");
    }

    /// Anybody can listen on the port once this daemon does not any more. A question that was half
    /// asked before must not get its answer then: they could pass it on.
    #[tokio::test]
    async fn there_is_no_proof_once_the_port_is_free() {
        let (end, at) = service(&test_app_for("hello-end")).await;
        let mut c = TcpStream::connect(at).await.unwrap();
        let hello = format!("GET {} HTTP/1.1\r\nHost: {at}\r\n{}: {NUMBER}\r\n\r\n", proof::PATH, proof::HEADER);
        // The server lets a request end that it has begun to read.
        let (first, rest) = hello.split_at(hello.len() / 2);
        c.write_all(first.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        end.send(()).unwrap();
        let free = async { while TcpListener::bind(at).await.is_err() { tokio::time::sleep(Duration::from_millis(10)).await } };
        tokio::time::timeout(Duration::from_secs(10), free).await.expect("the port is free");
        let _ = c.write_all(rest.as_bytes()).await;
        let mut said = String::new();
        let _ = c.read_to_string(&mut said).await;
        assert!(said.is_empty() || said.starts_with("HTTP/1.1 503"), "{said}");
    }
}
