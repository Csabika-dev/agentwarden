//! HTTP API + dashboard (loopback only). See docs/API.md.
use std::convert::Infallible;
use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};
use warden_core::audit::Filter;
use warden_core::event::{Draft, Severity};

use crate::sandbox;
use crate::state::{AnalyzerConfig, AppRef, Sandbox};

pub struct ApiErr(StatusCode, String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiErr {
    fn from(e: anyhow::Error) -> Self {
        ApiErr(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

type R<T> = Result<T, ApiErr>;

fn find(app: &AppRef, id: &str) -> R<Arc<Sandbox>> {
    app.sandbox(id).ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, format!("no sandbox with id {id}")))
}

/// Which per-run token authenticated the request (see `state::ApiTokens`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cred {
    User,
    Analyzer,
    /// The hook program: may only post to /guard/hook.
    Guard,
}

/// Inserted into every authenticated /api request by `guard`.
#[derive(Clone, Copy, Debug)]
pub struct Caller {
    pub cred: Cred,
    /// "analyzer" only when the analyzer token is used AND the request says
    /// `X-Warden-Actor: analyzer`; otherwise "user".
    pub actor: &'static str,
}

const SESSION_COOKIE: &str = "warden_session";

/// Constant-time comparison (the length of our tokens is public: 64 hex chars).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

/// Exact Host match: `127.0.0.1`, `localhost` or `[::1]`, optionally `:port`.
/// (A prefix match would accept `127.0.0.1.attacker.com` after a DNS rebind.)
fn host_ok(h: &str) -> bool {
    let (name, port) = if h.starts_with('[') {
        match h.find(']') {
            Some(i) => (&h[..=i], &h[i + 1..]),
            None => return false,
        }
    } else {
        match h.rfind(':') {
            Some(i) => (&h[..i], &h[i..]),
            None => (h, ""),
        }
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok());
    port_ok && (name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost") || name == "[::1]")
}

/// All values of cookie `name` across every Cookie header.
fn cookie_values<'a>(h: &'a HeaderMap, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).filter_map(move |kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k.trim() == name).then(|| v.trim().trim_matches('"'))
    })
}

fn has_session_cookie(h: &HeaderMap, user_token: &str) -> bool {
    cookie_values(h, SESSION_COOKIE).any(|v| ct_eq(v.as_bytes(), user_token.as_bytes()))
}

/// Cookie `warden_session=<api token>` or `Authorization: Bearer <api|analyzer token>`.
fn credential(h: &HeaderMap, user_token: &str, analyzer_token: &str, guard_token: &str) -> Option<Cred> {
    if let Some(auth) = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some((scheme, tok)) = auth.trim().split_once(' ') {
            if scheme.eq_ignore_ascii_case("bearer") {
                let tok = tok.trim().as_bytes();
                if ct_eq(tok, analyzer_token.as_bytes()) {
                    return Some(Cred::Analyzer);
                }
                if ct_eq(tok, user_token.as_bytes()) {
                    return Some(Cred::User);
                }
                if ct_eq(tok, guard_token.as_bytes()) {
                    return Some(Cred::Guard);
                }
            }
        }
    }
    has_session_cookie(h, user_token).then_some(Cred::User)
}

/// `X-Warden-Actor: analyzer` is honoured only with the analyzer's own token.
fn actor_for(cred: Cred, h: &HeaderMap) -> &'static str {
    let wants_analyzer = h.get("x-warden-actor").and_then(|v| v.to_str().ok()) == Some("analyzer");
    if cred == Cred::Analyzer && wants_analyzer {
        "analyzer"
    } else {
        "user"
    }
}

/// DNS-rebinding guard, CSRF guard and authentication for every request.
async fn guard(State(app): State<AppRef>, mut req: Request, next: Next) -> Response {
    let h = req.headers();
    let host = h.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if !host_ok(host) {
        return ApiErr(StatusCode::FORBIDDEN, "requests must target 127.0.0.1 (DNS-rebinding guard)".into()).into_response();
    }
    if let Some(o) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if o != format!("http://{host}") {
            return ApiErr(StatusCode::FORBIDDEN, "cross-origin request refused".into()).into_response();
        }
    }
    let mutating = req.method() != Method::GET && req.method() != Method::HEAD;
    if mutating && h.get("x-warden").is_none() {
        return ApiErr(StatusCode::FORBIDDEN, "missing X-Warden header".into()).into_response();
    }
    // Fail closed: everything except the sign-in page and the dashboard shell
    // (which checks the cookie itself) needs a token.
    let public = matches!(req.uri().path(), "/" | "/auth");
    if !public {
        // Fetch metadata: refuse anything another site started (img, iframe,
        // no-cors fetch), GETs included. Non-browser clients send no such header.
        if let Some(sfs) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if sfs != "same-origin" && sfs != "none" {
                return ApiErr(StatusCode::FORBIDDEN, "cross-site request refused".into()).into_response();
            }
        }
        // The hook program asks here who is listening, before it shows its token to anybody.
        if req.uri().path() == crate::guard::HELLO {
            return next.run(req).await;
        }
        let Some(cred) = credential(h, &app.tokens.user, &app.tokens.analyzer, &app.tokens.guard) else {
            return ApiErr(StatusCode::UNAUTHORIZED, "missing or invalid AgentWarden API token: open the dashboard from the link wardend prints at startup".into()).into_response();
        };
        // The hook program's token opens its one endpoint and nothing else, and that endpoint
        // takes no other token.
        if (cred == Cred::Guard) != (req.uri().path() == "/guard/hook") {
            return ApiErr(StatusCode::FORBIDDEN, "this token cannot be used here".into()).into_response();
        }
        if cred == Cred::Analyzer && !analyzer_may(req.method(), req.uri().path()) {
            return ApiErr(StatusCode::FORBIDDEN, "the alert watcher cannot change this".into()).into_response();
        }
        // [lockdown] While the emergency stop is on, the person can look at everything but
        // change only what makes things safer. The hook program and the analyst keep working.
        if cred == Cred::User && crate::lockdown::refuses(&app, req.method(), req.uri().path()) {
            return ApiErr(StatusCode::LOCKED, crate::lockdown::LOCKED.into()).into_response();
        }
        let actor = actor_for(cred, h);
        req.extensions_mut().insert(Caller { cred, actor });
    }
    next.run(req).await
}

/// What the alert watcher's token may do. The analyst reads hostile event text and can
/// pass it to a model, so it gets exactly what its job needs: read everything, raise alerts,
/// report its health, and pause or stop one sandbox. No settings, no approvals, nothing else.
fn analyzer_may(method: &Method, path: &str) -> bool {
    if method == Method::GET || method == Method::HEAD {
        return true;
    }
    if method != Method::POST {
        return false;
    }
    matches!(path, "/api/alerts" | "/api/analyzer/heartbeat")
        || path.strip_prefix("/api/sandboxes/").and_then(|rest| rest.split_once('/')).is_some_and(|(id, verb)| valid_sandbox_id(id) && matches!(verb, "pause" | "terminate"))
}

/// A daemon state in its own temporary folder, for tests anywhere in the crate.
#[cfg(test)]
pub fn test_app_for(tag: &str) -> AppRef {
    let dir = std::env::temp_dir().join(format!("wardend-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    crate::testdir::remove_after_test(&dir);
    let iso: Arc<dyn warden_core::platform::Isolator> = Arc::new(warden_core::platform::UnsupportedIsolator("test"));
    let audit = warden_core::audit::AuditLog::open(&dir.join("audit").join("audit.jsonl"), "test").unwrap();
    let tokens = crate::state::ApiTokens { user: "1".repeat(64), analyzer: "2".repeat(64), guard: "9".repeat(64) };
    Arc::new(crate::state::App::new(dir.clone(), tokens, audit, iso, dir.clone(), None).unwrap())
}

/// Answers on this port until `end` is over. Then the port is free, while a connection that is
/// still open may stay so for a while.
pub async fn serve(listener: tokio::net::TcpListener, app: AppRef, end: impl Future<Output = ()> + Send + 'static) -> std::io::Result<()> {
    let daemon = app.clone();
    axum::serve(listener, router(app))
        .with_graceful_shutdown(async move {
            end.await;
            // Whoever listens there next must not get this daemon's proof through such a
            // connection (`guard::HELLO`), so this comes last.
            daemon.port_let_go.store(true, Ordering::SeqCst);
        })
        .await
}

pub fn router(app: AppRef) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/auth", get(auth))
        .route("/api/status", get(status))
        .route("/api/agents/detect", get(|| async { Json(crate::detect::detect()) }))
        .route("/api/sandboxes", get(list).post(create))
        .route("/api/sandboxes/{id}", get(one).delete(destroy))
        .route("/api/sandboxes/{id}/policy", put(policy))
        .route("/api/sandboxes/{id}/start", post(start))
        .route("/api/sandboxes/{id}/pause", post(pause))
        .route("/api/sandboxes/{id}/resume", post(resume))
        .route("/api/sandboxes/{id}/terminate", post(terminate))
        .route("/api/sandboxes/{id}/revoke", post(revoke))
        .route("/api/sandboxes/{id}/loopback", post(loopback))
        .route("/api/sandboxes/{id}/network", post(network))
        .route("/api/sandboxes/{id}/snapshot", post(snapshot))
        .route("/api/sandboxes/{id}/restore", post(restore))
        .route("/api/sandboxes/{id}/files", get(files))
        .route("/api/events", get(events))
        .route("/api/events/stream", get(stream))
        .route("/api/audit/verify", get(verify))
        .route("/api/audit/export", get(export))
        .route("/api/approvals", get(approvals))
        .route("/api/approvals/{id}", post(decide))
        .route("/api/alerts", get(alerts).post(raise_alert))
        .route("/api/settings/api-key", post(set_key).delete(del_key))
        .route("/api/analyzer/config", get(get_cfg).put(put_cfg))
        .route("/api/analyzer/heartbeat", post(heartbeat))
        .route("/ui/{file}", get(ui_file))
        .merge(crate::agents::routes())
        .merge(crate::mcp::routes())
        .merge(crate::changes::routes())
        .merge(crate::testlab::routes())
        .merge(crate::setup::routes())
        .merge(crate::guard::routes())
        .merge(crate::integrations::routes())
        .merge(crate::incident::routes())
        .merge(crate::localai::routes())
        .merge(crate::trust::routes())
        .merge(crate::update::routes())
        .merge(crate::follow::routes())
        .merge(crate::lockdown::routes())
        .merge(crate::anomaly::routes())
        .merge(crate::review::routes())
        .merge(crate::vault::routes())
        .merge(crate::netwatch::routes())
        .merge(crate::chain::routes())
        .merge(crate::memory::routes())
        .merge(crate::decoy::routes())
        .merge(crate::runlater::routes())
        .merge(crate::publish::routes())
        .merge(crate::auditcheck::routes())
        .merge(crate::signin::routes())
        .merge(crate::notify::routes())
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// What a browser without a session gets, in the dashboard's colours: what happened, and the way
/// back in the words of the dashboard's own banner. {open} is that way on this system, {how} is how a
/// person starts AgentWarden by hand there.
const NO_SESSION_PAGE: &str = r##"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>AgentWarden</title>
<style>
body { margin: 0; padding: 64px 16px; background: #f5f6f8; color: #1b1f24; font: 15px/1.5 system-ui, "Segoe UI", sans-serif; }
main { max-width: 520px; margin: 0 auto; padding: 24px; background: #fff; border: 1px solid #dde1e7; border-radius: 8px; }
.brand { display: flex; align-items: center; gap: 8px; font-weight: 650; }
svg { width: 24px; height: 24px; color: #0d7f72; }
h1 { margin: 16px 0 8px; font-size: 20px; } p { margin: 0 0 12px; }
details { color: #57606a; font-size: 13px; } summary { cursor: pointer; } details p { margin: 8px 0 0; }
@media (prefers-color-scheme: dark) { body { background: #0e1014; color: #e7e9ed; } main { background: #171a20; border-color: #2a2f38; } svg { color: #3fb6a8; } details { color: #a3aab5; } }
</style>
<main><div class="brand"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>AgentWarden</div>
<h1>This page is not signed in</h1>
<p>AgentWarden was restarted, or it was never opened in this browser. Open it again: {open}. You can close this tab.</p>
<details><summary>Details</summary><p>If you started AgentWarden yourself{how}, open the Dashboard link it printed there. That link is new every time AgentWarden starts.</p></details></main></html>"##;

fn no_session_page() -> Response {
    let open = if cfg!(windows) { "click the AgentWarden icon next to the clock (maybe behind the small arrow ^), or Start menu &gt; AgentWarden" } else { "run setup.sh --open in AgentWarden's bin folder" };
    let how = if cfg!(windows) { ", with AgentWarden.ps1 or in a console window" } else { " in a terminal" };
    (StatusCode::UNAUTHORIZED, [(header::CACHE_CONTROL, "no-store")], Html(NO_SESSION_PAGE.replace("{open}", open).replace("{how}", how))).into_response()
}

async fn index(State(app): State<AppRef>, h: HeaderMap) -> Response {
    if !has_session_cookie(&h, &app.tokens.user) {
        return no_session_page();
    }
    (
        [(header::CACHE_CONTROL, "no-store"), (header::HeaderName::from_static("content-security-policy"), "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")],
        Html(include_str!("../static/index.html")),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AuthQ {
    t: Option<String>,
    c: Option<String>,
}

/// `GET /auth?t=<api token>`: exchanges the token from the startup link for an
/// HttpOnly, SameSite=Strict session cookie, then redirects to the dashboard.
/// `GET /auth?c=<code>` does the same once for a code of `crate::signin`.
async fn auth(State(app): State<AppRef>, Query(q): Query<AuthQ>) -> Response {
    let signed_in = match (q.t, q.c) {
        (Some(tok), _) => ct_eq(tok.as_bytes(), app.tokens.user.as_bytes()),
        (None, Some(code)) => crate::signin::take(&app, &code),
        (None, None) => false,
    };
    if !signed_in {
        return no_session_page();
    }
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/".to_string()),
            (header::SET_COOKIE, format!("{SESSION_COOKIE}={}; HttpOnly; SameSite=Strict; Path=/", app.tokens.user)),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::REFERRER_POLICY, "no-referrer".to_string()),
        ],
    )
        .into_response()
}

/// Runs slow Win32 / filesystem work (ACL propagation, process creation) off
/// the async workers that also carry the proxy, gateway and SSE traffic.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> anyhow::Result<T> + Send + 'static) -> R<T> {
    Ok(tokio::task::spawn_blocking(f).await.map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??)
}

async fn status(State(app): State<AppRef>) -> Json<Value> {
    let mut audit = app.audit.standing();
    // The fingerprints outside the data folder show changes that the record's own chain cannot.
    if crate::auditcheck::mismatch(&app) {
        audit.state = warden_core::audit::Condition::Changed;
    }
    // Whoever keeps looking is not shown a state that is much older than a minute.
    if app.audit.check_due() {
        let app = app.clone();
        tokio::task::spawn_blocking(move || app.audit.check());
    }
    let damaged = app.damaged();
    let a = app.analyzer.lock().unwrap();
    let online = a.last_seen.map(|t| t.elapsed() < Duration::from_secs(30)).unwrap_or(false);
    let mut st = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "os": app.iso.os(),
        "capabilities": app.iso.capabilities(),
        "api_key_configured": warden_secrets::has_api_key(&app.data),
        "analyzer": {
            "online": online, "last_seen": a.last_seen_ts,
            "ai_available": a.report.get("ai_available").cloned().unwrap_or(json!(false)),
            "calls_last_hour": a.report.get("calls_last_hour").cloned().unwrap_or(json!(0)),
            "last_error": a.report.get("last_error").cloned().unwrap_or(Value::Null),
            "config": *app.analyzer_cfg.read().unwrap(),
        },
        "audit": audit,
        "damaged_sandboxes": damaged,
        "data_dir": app.data,
    });
    if let Some(problem) = warden_secrets::key_problem(&app.data) {
        st["api_key_problem"] = json!(problem);
    }
    if crate::state::is_demo(&app.data) {
        st["demo"] = json!(true);
    }
    Json(st)
}

async fn list(State(app): State<AppRef>) -> Json<Vec<Value>> {
    let sbs: Vec<Arc<Sandbox>> = app.sandboxes.read().unwrap().values().cloned().collect();
    // [feature D] Security test-lab sandboxes are temporary and hidden from the list.
    let mut v: Vec<Value> = sbs.iter().filter(|s| !crate::testlab::is_lab(&s.id)).map(|s| app.sandbox_json(s)).collect();
    v.sort_by(|a, b| b["created"].as_str().cmp(&a["created"].as_str()));
    Json(v)
}

async fn one(State(app): State<AppRef>, Path(id): Path<String>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn create(State(app): State<AppRef>, Json(req): Json<sandbox::CreateReq>) -> R<Json<Value>> {
    let app2 = app.clone();
    let sb = tokio::task::spawn_blocking(move || sandbox::create(&app2, req)).await.map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn policy(State(app): State<AppRef>, Path(id): Path<String>, Json(req): Json<sandbox::PolicyReq>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let (a2, s2) = (app.clone(), sb.clone());
    blocking(move || sandbox::update_policy(&a2, &s2, req)).await?;
    Ok(Json(app.sandbox_json(&sb)))
}

#[derive(Deserialize, Default)]
struct Opt {
    task: Option<String>,
    reason: Option<String>,
    label: Option<String>,
    snapshot_id: Option<String>,
    connected: Option<bool>,
}

fn opt(b: Option<Json<Opt>>) -> Opt {
    b.map(|j| j.0).unwrap_or_default()
}

async fn start(State(app): State<AppRef>, Path(id): Path<String>, b: Option<Json<Opt>>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let (a2, s2, task) = (app.clone(), sb.clone(), opt(b).task);
    blocking(move || sandbox::start(&a2, &s2, task)).await?;
    Ok(Json(app.sandbox_json(&sb)))
}

// pause / resume / terminate stay inline: they are quick Job Object calls and
// must not queue behind slow ACL work on the blocking pool (emergency path).
async fn pause(State(app): State<AppRef>, Extension(c): Extension<Caller>, Path(id): Path<String>, b: Option<Json<Opt>>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    sandbox::pause(&app, &sb, &opt(b).reason.unwrap_or_else(|| "paused from dashboard".into()), c.actor)?;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn resume(State(app): State<AppRef>, Path(id): Path<String>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    sandbox::resume(&app, &sb)?;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn terminate(State(app): State<AppRef>, Extension(c): Extension<Caller>, Path(id): Path<String>, b: Option<Json<Opt>>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    sandbox::terminate(&app, &sb, &opt(b).reason.unwrap_or_else(|| "terminated from dashboard".into()), c.actor)?;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn revoke(State(app): State<AppRef>, Path(id): Path<String>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let (a2, s2) = (app.clone(), sb.clone());
    blocking(move || sandbox::revoke(&a2, &s2)).await?;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn loopback(State(app): State<AppRef>, Extension(c): Extension<Caller>, Path(id): Path<String>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let ident = sb.meta.read().unwrap().identity.clone();
    let iso = app.iso.clone();
    blocking(move || iso.request_loopback(&ident)).await?;
    app.record(Draft::new("policy", "policy.update", c.actor).sandbox(&id).details(json!({ "loopback_exemption": if cfg!(windows) { "requested (Windows administrator prompt shown)" } else { "allowed from the next start on" } })));
    // The elevated CheckNetIsolation runs only once the UAC prompt is answered,
    // so re-check a few times; "loopback_enabled" follows from the cache.
    app.refresh_loopback_after(&[3, 10, 25, 60]);
    Ok(Json(app.sandbox_json(&sb)))
}

async fn network(State(app): State<AppRef>, Path(id): Path<String>, b: Option<Json<Opt>>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let c = opt(b).connected.ok_or_else(|| ApiErr(StatusCode::BAD_REQUEST, "body must include {\"connected\": true|false}".into()))?;
    sandbox::set_connected(&app, &sb, c);
    Ok(Json(app.sandbox_json(&sb)))
}

async fn snapshot(State(app): State<AppRef>, Path(id): Path<String>, b: Option<Json<Opt>>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let label = opt(b).label.unwrap_or_default();
    let (a2, s2) = (app.clone(), sb.clone());
    tokio::task::spawn_blocking(move || sandbox::snapshot(&a2, &s2, &label)).await.map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn restore(State(app): State<AppRef>, Path(id): Path<String>, b: Option<Json<Opt>>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let snap = opt(b).snapshot_id.ok_or_else(|| ApiErr(StatusCode::BAD_REQUEST, "snapshot_id is required".into()))?;
    let (a2, s2) = (app.clone(), sb.clone());
    tokio::task::spawn_blocking(move || sandbox::restore(&a2, &s2, &snap)).await.map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(app.sandbox_json(&sb)))
}

async fn destroy(State(app): State<AppRef>, Path(id): Path<String>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let a2 = app.clone();
    tokio::task::spawn_blocking(move || sandbox::destroy(&a2, &sb)).await.map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct FilesQ {
    path: Option<String>,
}

async fn files(State(app): State<AppRef>, Path(id): Path<String>, Query(q): Query<FilesQ>) -> R<Json<Vec<Value>>> {
    let sb = find(&app, &id)?;
    Ok(Json(sandbox::list_files(&sb, q.path.as_deref().unwrap_or(""))?))
}

/// An event as served to clients: the exact audit record plus `summary` and
/// `tone`, a plain-language sentence computed on read (not part of the hash).
/// [feature D] Events of security test-lab sandboxes also carry `"lab": true`, so the
/// dashboard keeps their alerts out of the alert list on every path (stream, catch-up, feed).
fn explained(ev: &warden_core::event::Event) -> Value {
    let mut v = serde_json::to_value(ev).unwrap_or(Value::Null);
    let h = warden_core::humanize::describe(ev);
    if let Some(o) = v.as_object_mut() {
        o.insert("summary".into(), Value::String(h.summary));
        o.insert("tone".into(), Value::String(h.tone.into()));
        // [attack lab] and those of the Guard wiring check, which the daemon marked itself
        if ev.sandbox_id.as_deref().is_some_and(crate::testlab::is_lab) || ev.details["lab"] == true {
            o.insert("lab".into(), Value::Bool(true));
        }
    }
    v
}

async fn events(State(app): State<AppRef>, Query(f): Query<Filter>) -> Json<Value> {
    // On a thread that may wait: older records are read from the file.
    Json(Value::Array(tokio::task::spawn_blocking(move || app.audit.query(&f).iter().map(explained).collect()).await.unwrap()))
}

async fn stream(State(app): State<AppRef>) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = app.audit.subscribe();
    // A slow client that falls more than the channel capacity behind gets an
    // explicit `lagged` event (never a silent gap) and should backfill with
    // GET /api/events?since_seq=<last seen seq>.
    let s = BroadcastStream::new(rx).map(|r| {
        Ok(match r {
            Ok(ev) => SseEvent::default().data(explained(&ev).to_string()),
            Err(BroadcastStreamRecvError::Lagged(n)) => SseEvent::default().event("lagged").data(json!({ "missed": n }).to_string()),
        })
    });
    Sse::new(s).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

#[derive(Deserialize)]
struct VerifyQ {
    quick: Option<String>,
}

/// Reads and checks the whole record, as a person expects who asks for it. `quick=1`, for a page
/// that asks again and again, reads what was added since the last check, and the whole record
/// only when it is time for that or when something does not fit. `full` says which it was.
async fn verify(State(app): State<AppRef>, Query(q): Query<VerifyQ>) -> Json<Value> {
    let quick = q.quick.is_some_and(|q| !matches!(q.as_str(), "0" | "false"));
    let r = tokio::task::spawn_blocking(move || if quick { app.audit.check() } else { app.audit.check_full() }).await.unwrap();
    Json(json!(r))
}

#[derive(Deserialize)]
struct ExportQ {
    sandbox: Option<String>,
    /// "report" for a plain-language text report instead of the raw records.
    format: Option<String>,
}

fn valid_sandbox_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Forensic export. Authenticated like every /api route (a SameSite=Strict
/// cookie is never sent by other sites), and streamed: the log is not held in
/// memory. The export covers the log as it was when verification started.
async fn export(State(app): State<AppRef>, Extension(c): Extension<Caller>, Query(q): Query<ExportQ>) -> R<Response> {
    let sb = q.sandbox.filter(|s| !s.is_empty());
    if let Some(s) = &sb {
        if !valid_sandbox_id(s) {
            return Err(ApiErr(StatusCode::BAD_REQUEST, "sandbox must be a sandbox id".into()));
        }
    }
    let path = app.audit.path().to_path_buf();
    let a2 = app.clone();
    // Both at one moment: `warden-verify` compares the exported records with the count and
    // the last hash in the first line.
    let (verify, len) = tokio::task::spawn_blocking(move || a2.audit.verify_with_len())
        .await
        .map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let report = q.format.as_deref() == Some("report");
    let mut head = json!({ "export": "agentwarden-forensic-log", "generated": warden_core::now_rfc3339(), "sandbox": sb, "chain_verification": verify,
        "note": "Lines are original audit records. Each carries prev_hash/hash; a filtered export keeps each record's original hashes, so verify against the full log." }).to_string();
    head.push('\n');
    if report {
        let title = match &sb {
            Some(id) => match app.sandbox(id) { Some(x) => format!("sandbox \"{}\" ({id})", x.meta.read().unwrap().name), None => format!("sandbox {id}") },
            None => "all sandboxes".to_string(),
        };
        head = format!(
            "AgentWarden activity report: {title}\nGenerated: {}\nActivity record: {}\n\nEach line: time (UTC), importance, what happened. The exact records are in the exported record.\n\n",
            warden_core::now_rfc3339(),
            if verify.ok { format!("unchanged, {} records checked", verify.records) } else { format!("PROBLEM: {}", verify.reason.clone().unwrap_or_else(|| "the records do not fit each other".into())) }
        );
    }
    app.record(Draft::new("control", "audit.export", c.actor).details(json!({ "sandbox": sb, "format": if report { "report" } else { "records" } })));
    let name = format!("agentwarden-{}-{}-{}.{}", if report { "report" } else { "forensics" }, sb.as_deref().unwrap_or("all"), chrono::Utc::now().format("%Y%m%d-%H%M%S"), if report { "txt" } else { "ndjson" });
    let needle = sb.as_ref().map(|s| format!("\"sandbox_id\":\"{s}\""));
    let body = async_stream::stream! {
        yield Ok::<Bytes, std::io::Error>(Bytes::from(head));
        let f = match tokio::fs::File::open(&path).await {
            Ok(f) => f,
            Err(e) => { yield Err(e); return; }
        };
        let mut r = tokio::io::BufReader::new(f.take(len));
        let mut line = Vec::new();
        let mut chunk = Vec::with_capacity(64 * 1024);
        loop {
            line.clear();
            match r.read_until(b'\n', &mut line).await {
                Ok(0) => break,
                // A record still being appended when `len` was taken: not part of this export.
                Ok(_) if line.last() != Some(&b'\n') => break,
                Ok(_) => {
                    if needle.as_ref().is_none_or(|n| std::str::from_utf8(&line).is_ok_and(|l| l.contains(n.as_str()))) {
                        if report {
                            if let Ok(ev) = serde_json::from_slice::<warden_core::event::Event>(&line) {
                                let h = warden_core::humanize::describe(&ev);
                                let t = ev.ts.get(11..19).unwrap_or(&ev.ts);
                                let imp = match ev.severity { Severity::Critical => "CRITICAL", Severity::High => "HIGH    ", Severity::Medium => "medium  ", Severity::Low => "low     ", Severity::Info => "        " };
                                chunk.extend_from_slice(format!("{t}  {imp}  {}\n", h.summary).as_bytes());
                            }
                        } else {
                            chunk.extend_from_slice(&line);
                        }
                    }
                    if chunk.len() >= 64 * 1024 {
                        yield Ok(Bytes::from(std::mem::take(&mut chunk)));
                    }
                }
                Err(e) => { yield Err(e); return; }
            }
        }
        if !chunk.is_empty() {
            yield Ok(Bytes::from(chunk));
        }
    };
    let ctype = if report { "text/plain; charset=utf-8" } else { "application/x-ndjson" };
    Ok(([(header::CONTENT_TYPE, ctype.to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")), (header::CACHE_CONTROL, "no-store".to_string())], Body::from_stream(body)).into_response())
}

async fn approvals(State(app): State<AppRef>) -> Json<Vec<Value>> {
    let mut v = crate::approvals::list(&app);
    v.extend(crate::asks::list());
    v.sort_by(|a, b| a["created"].as_str().cmp(&b["created"].as_str()).then(a["id"].as_str().cmp(&b["id"].as_str())));
    Json(v)
}

/// Dashboard add-on scripts, one per feature (static/ui-<name>.js).
async fn ui_file(State(app): State<AppRef>, h: HeaderMap, Path(file): Path<String>) -> Response {
    if !has_session_cookie(&h, &app.tokens.user) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let body = match file.as_str() {
        "agents.js" => include_str!("../static/ui-agents.js"),
        "mcp.js" => include_str!("../static/ui-mcp.js"),
        "changes.js" => include_str!("../static/ui-changes.js"),
        "testlab.js" => include_str!("../static/ui-testlab.js"),
        "setup.js" => include_str!("../static/ui-setup.js"),
        "guard.js" => include_str!("../static/ui-guard.js"),
        "integrations.js" => include_str!("../static/ui-integrations.js"),
        "incident.js" => include_str!("../static/ui-incident.js"),
        "localai.js" => include_str!("../static/ui-localai.js"),
        "trust.js" => include_str!("../static/ui-trust.js"),
        "update.js" => include_str!("../static/ui-update.js"),
        "lockdown.js" => include_str!("../static/ui-lockdown.js"),
        "anomaly.js" => include_str!("../static/ui-anomaly.js"),
        "review.js" => include_str!("../static/ui-review.js"),
        "vault.js" => include_str!("../static/ui-vault.js"),
        "netwatch.js" => include_str!("../static/ui-netwatch.js"),
        "chain.js" => include_str!("../static/ui-chain.js"),
        "memory.js" => include_str!("../static/ui-memory.js"),
        "attacklab.js" => include_str!("../static/ui-attacklab.js"),
        "decoy.js" => include_str!("../static/ui-decoy.js"),
        "runlater.js" => include_str!("../static/ui-runlater.js"),
        "publish.js" => include_str!("../static/ui-publish.js"),
        "notify.js" => include_str!("../static/ui-notify.js"),
        "auditcheck.js" => include_str!("../static/ui-auditcheck.js"),
        "plan.js" => include_str!("../static/ui-plan.js"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], body).into_response()
}

#[derive(Deserialize)]
struct DecideReq {
    allow: bool,
    #[serde(default)]
    remember: bool,
}

async fn decide(State(app): State<AppRef>, Path(id): Path<String>, Json(d): Json<DecideReq>) -> R<Json<Value>> {
    if !(crate::asks::decide(&app, &id, d.allow, d.remember) || crate::approvals::decide(&app, &id, d.allow, d.remember)) {
        return Err(ApiErr(StatusCode::NOT_FOUND, "this request already expired or was answered".into()));
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct LimitQ {
    limit: Option<usize>,
}

async fn alerts(State(app): State<AppRef>, Query(q): Query<LimitQ>) -> Json<Value> {
    let f = Filter { category: Some("alert".into()), limit: Some(q.limit.unwrap_or(200)), ..Default::default() };
    // [feature D] Alerts about security test-lab sandboxes belong to the test report, not to the alert list.
    Json(Value::Array(tokio::task::spawn_blocking(move || app.audit.query(&f).iter()
        .filter(|e| !e.sandbox_id.as_deref().is_some_and(crate::testlab::is_lab)).map(explained).collect()).await.unwrap()))
}

#[derive(Deserialize)]
struct AlertReq {
    sandbox_id: Option<String>,
    severity: String,
    title: String,
    explanation: String,
    #[serde(default)]
    rule: String,
    #[serde(default)]
    evidence_seq: Vec<u64>,
    #[serde(default)]
    recommended_action: String,
    #[serde(default)]
    ai: bool,
    #[serde(default)]
    action_taken: String,
    // The same in parts, for the page. An alert without them is shown from its explanation.
    #[serde(default)]
    happened: String,
    #[serde(default)]
    why: String,
    #[serde(default)]
    todo: String,
    #[serde(default)]
    technical: String,
}

fn analyzer_only(c: &Caller) -> R<()> {
    if c.cred != Cred::Analyzer {
        return Err(ApiErr(StatusCode::FORBIDDEN, "only the AgentWarden analyzer (analyzer token) may call this endpoint".into()));
    }
    Ok(())
}

async fn raise_alert(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(a): Json<AlertReq>) -> R<Json<Value>> {
    analyzer_only(&c)?;
    let mut details = json!({ "title": a.title, "explanation": a.explanation, "rule": a.rule, "evidence_seq": a.evidence_seq,
        "recommended_action": a.recommended_action, "ai": a.ai, "action_taken": a.action_taken });
    for (k, v) in [("happened", a.happened), ("why", a.why), ("todo", a.todo), ("technical", a.technical)] {
        if !v.trim().is_empty() {
            details[k] = json!(v);
        }
    }
    let mut d = Draft::new("alert", "alert.raised", "analyzer").severity(Severity::parse(&a.severity).unwrap_or(Severity::Medium)).resource(a.title.clone()).details(details);
    if let Some(s) = &a.sandbox_id {
        d = d.sandbox(s);
    }
    Ok(Json(json!(app.record(d))))
}

#[derive(Deserialize)]
struct KeyReq {
    key: String,
}

async fn set_key(State(app): State<AppRef>, Json(k): Json<KeyReq>) -> R<Json<Value>> {
    let k = k.key.trim().to_string();
    if k.len() < 20 || k.contains(char::is_whitespace) {
        return Err(ApiErr(StatusCode::BAD_REQUEST, "that doesn't look like an API key; paste the full key starting with sk-ant-".into()));
    }
    let data = app.data.clone();
    blocking(move || warden_secrets::store_api_key(&data, &k)).await?;
    crate::apikey::changed();
    app.record(Draft::new("control", "settings.api_key", "user").details(json!({ "stored": true, "protection": warden_secrets::protection() })));
    Ok(Json(json!({ "ok": true })))
}

async fn del_key(State(app): State<AppRef>) -> R<Json<Value>> {
    let data = app.data.clone();
    blocking(move || warden_secrets::delete_api_key(&data)).await?;
    crate::apikey::changed();
    app.record(Draft::new("control", "settings.api_key", "user").details(json!({ "stored": false })));
    Ok(Json(json!({ "ok": true })))
}

async fn get_cfg(State(app): State<AppRef>) -> Json<AnalyzerConfig> {
    Json(app.analyzer_cfg.read().unwrap().clone())
}

async fn put_cfg(State(app): State<AppRef>, Json(c): Json<AnalyzerConfig>) -> R<Json<AnalyzerConfig>> {
    if !["alert_only", "suspend_on_high", "terminate_on_critical"].contains(&c.mode.as_str()) {
        return Err(ApiErr(StatusCode::BAD_REQUEST, "mode must be alert_only, suspend_on_high or terminate_on_critical".into()));
    }
    app.set_analyzer_cfg(c.clone()).map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, format!("the settings could not be saved: {e:#}")))?;
    app.record(Draft::new("policy", "analyzer.config", "user").details(json!(c)));
    Ok(Json(c))
}

async fn heartbeat(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(v): Json<Value>) -> R<Json<Value>> {
    analyzer_only(&c)?;
    let mut a = app.analyzer.lock().unwrap();
    let was_online = a.last_seen.map(|t| t.elapsed() < Duration::from_secs(30)).unwrap_or(false);
    a.last_seen = Some(Instant::now());
    a.last_seen_ts = Some(warden_core::now_rfc3339());
    a.report = v;
    drop(a);
    if !was_online {
        app.record(Draft::new("control", "analyzer.online", "analyzer").details(json!({ "message": "independent security analyzer connected" })));
    }
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ApiTokens, App};
    use axum::http::HeaderValue;
    use tower::ServiceExt;

    const U: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const A: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const G: &str = "9999999999999999999999999999999999999999999999999999999999999999";

    #[test]
    fn host_must_match_exactly() {
        for ok in ["127.0.0.1", "127.0.0.1:7878", "localhost", "LOCALHOST:7878", "[::1]", "[::1]:7878"] {
            assert!(host_ok(ok), "{ok}");
        }
        for bad in ["127.0.0.1.attacker.com:7878", "localhost.attacker.com", "localhostevil.com", "127.0.0.1:", "127.0.0.1:abc", "127.0.0.1:+80",
            "127.0.0.1:99999", "[::1].evil.com", "[::1", "evil.com", "", "127.0.0.2:7878", "[::2]:7878"] {
            assert!(!host_ok(bad), "{bad}");
        }
    }

    #[test]
    fn lab_events_are_marked() {
        let mut ev: warden_core::event::Event = serde_json::from_value(json!({
            "seq": 1, "id": "e1", "ts": "2026-12-11T10:00:00Z", "sandbox_id": "apitestlab1", "os": "windows",
            "category": "alert", "action": "alert.raised", "result": "ok", "severity": "critical", "source": "analyzer",
            "details": {}, "prev_hash": "", "hash": ""
        }))
        .unwrap();
        assert!(explained(&ev).get("lab").is_none(), "a normal sandbox's event is not marked");
        crate::testlab::mark_lab_for_test("apitestlab1");
        assert_eq!(explained(&ev)["lab"], json!(true));
        ev.sandbox_id = None;
        assert!(explained(&ev).get("lab").is_none());
        ev.details = json!({ "session": "abcdefghij", "lab": true });
        assert_eq!(explained(&ev)["lab"], json!(true));
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"", b"a"));
    }

    fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn credentials_and_actor() {
        assert_eq!(credential(&hdrs(&[]), U, A, G), None);
        assert_eq!(credential(&hdrs(&[("authorization", &format!("Bearer {U}"))]), U, A, G), Some(Cred::User));
        assert_eq!(credential(&hdrs(&[("authorization", &format!("bearer {A}"))]), U, A, G), Some(Cred::Analyzer));
        assert_eq!(credential(&hdrs(&[("authorization", "Bearer nope")]), U, A, G), None);
        // The analyzer token is a bearer credential only, never a cookie.
        assert_eq!(credential(&hdrs(&[("cookie", &format!("warden_session={A}"))]), U, A, G), None);
        assert_eq!(credential(&hdrs(&[("cookie", &format!("other=1; warden_session={U}; x=y"))]), U, A, G), Some(Cred::User));
        // A stale cookie from another localhost app with the same name does not hide ours.
        assert_eq!(credential(&hdrs(&[("cookie", "warden_session=old"), ("cookie", &format!("warden_session={U}"))]), U, A, G), Some(Cred::User));
        let claim = hdrs(&[("x-warden-actor", "analyzer")]);
        assert_eq!(actor_for(Cred::Analyzer, &claim), "analyzer");
        assert_eq!(actor_for(Cred::User, &claim), "user");
        assert_eq!(actor_for(Cred::Analyzer, &hdrs(&[])), "user");
    }

    #[test]
    fn sandbox_id_validation() {
        assert!(valid_sandbox_id("a1b2c3d4e5"));
        assert!(!valid_sandbox_id("x\"\r\nSet-Cookie: a=b"));
        assert!(!valid_sandbox_id(""));
    }

    fn test_app() -> AppRef {
        let dir = std::env::temp_dir().join(format!("wardend-api-test-{}-{}", std::process::id(), U.len()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        crate::testdir::remove_after_test(&dir);
        let iso: Arc<dyn warden_core::platform::Isolator> = Arc::new(warden_core::platform::UnsupportedIsolator("test"));
        let audit = warden_core::audit::AuditLog::open(&dir.join("audit").join("audit.jsonl"), "test").unwrap();
        let tokens = ApiTokens { user: U.into(), analyzer: A.into(), guard: G.into() };
        Arc::new(App::new(dir.clone(), tokens, audit, iso, dir.clone(), None).unwrap())
    }

    async fn send(r: &Router, method: &str, uri: &str, pairs: &[(&'static str, &str)], body: &str) -> (StatusCode, HeaderMap) {
        let mut b = Request::builder().method(method).uri(uri).header("host", "127.0.0.1:7878");
        for (k, v) in pairs {
            b = b.header(*k, *v);
        }
        if !body.is_empty() {
            b = b.header("content-type", "application/json");
        }
        let res = r.clone().oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        (res.status(), res.headers().clone())
    }

    #[tokio::test]
    async fn api_authentication() {
        let app = test_app();
        let r = router(app.clone());
        let cookie = format!("warden_session={U}");
        let user = format!("Bearer {U}");
        let analyzer = format!("Bearer {A}");

        // Every /api route, GETs and the SSE stream included, needs a token.
        assert_eq!(send(&r, "GET", "/api/status", &[], "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/api/events/stream", &[], "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/api/audit/export", &[], "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/%61pi/status", &[], "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/api/status", &[("cookie", &cookie)], "").await.0, StatusCode::OK);
        assert_eq!(send(&r, "GET", "/api/status", &[("authorization", &user)], "").await.0, StatusCode::OK);
        assert_eq!(send(&r, "GET", "/api/status", &[("authorization", &analyzer)], "").await.0, StatusCode::OK);

        // The hook program's token posts to /guard/hook and nothing else, GETs and approvals included;
        // /guard/hook takes no other token (a web page with the user's cookie cannot call it).
        let guard = format!("Bearer {G}");
        assert_eq!(send(&r, "POST", "/guard/hook", &[("authorization", &guard), ("x-warden", "1")], "{}").await.0, StatusCode::OK);
        assert_eq!(send(&r, "POST", "/guard/hook", &[("cookie", &cookie), ("x-warden", "1")], "{}").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/guard/hook", &[("x-warden", "1")], "{}").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/api/status", &[("authorization", &guard)], "").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/approvals/x", &[("authorization", &guard), ("x-warden", "1")], r#"{"allow":true}"#).await.0, StatusCode::FORBIDDEN);

        // DNS-rebinding guard and fetch-metadata guard.
        let rb = Request::builder().uri("/api/status").header("host", "127.0.0.1.attacker.com:7878").header("cookie", &cookie);
        assert_eq!(r.clone().oneshot(rb.body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "GET", "/api/status", &[("cookie", &cookie), ("sec-fetch-site", "cross-site")], "").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "GET", "/api/status", &[("cookie", &cookie), ("sec-fetch-site", "same-origin")], "").await.0, StatusCode::OK);

        // Mutations still need X-Warden, and a foreign Origin is refused.
        let cfg = r#"{"mode":"alert_only","ai_enabled":false,"model":"m","max_calls_per_hour":1}"#;
        assert_eq!(send(&r, "PUT", "/api/analyzer/config", &[("cookie", &cookie)], cfg).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "PUT", "/api/analyzer/config", &[("cookie", &cookie), ("x-warden", "1"), ("origin", "http://evil.com")], cfg).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "PUT", "/api/analyzer/config", &[("cookie", &cookie), ("x-warden", "1"), ("origin", "http://127.0.0.1:7878")], cfg).await.0, StatusCode::OK);

        // Analyzer-only endpoints.
        let alert = r#"{"severity":"low","title":"t","explanation":"e"}"#;
        assert_eq!(send(&r, "POST", "/api/alerts", &[("cookie", &cookie), ("x-warden", "1")], alert).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/alerts", &[("authorization", &user), ("x-warden", "1"), ("x-warden-actor", "analyzer")], alert).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/alerts", &[("authorization", &analyzer), ("x-warden", "1")], alert).await.0, StatusCode::OK);
        // An alert in parts: kept as sent, with keys taken out as in the explanation; one without them stays as it was.
        let text = "It read ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8 from a file.";
        let parts = json!({ "severity": "high", "title": "t2", "explanation": text, "happened": text, "why": text, "todo": text, "technical": text }).to_string();
        assert_eq!(send(&r, "POST", "/api/alerts", &[("authorization", &user), ("x-warden", "1")], &parts).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/alerts", &[("authorization", &analyzer), ("x-warden", "1")], &parts).await.0, StatusCode::OK);
        let log = std::fs::read_to_string(app.audit.path()).unwrap();
        let alerts: Vec<Value> = log.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(|e| e["action"] == "alert.raised").collect();
        assert_eq!(alerts.len(), 2, "only the alert watcher's own");
        for k in ["happened", "why", "todo", "technical"] {
            assert!(alerts[0]["details"].get(k).is_none(), "{:?}", alerts[0]);
            assert_eq!(alerts[1]["details"][k], alerts[1]["details"]["explanation"]);
        }
        assert!(!log.contains("ghp_a1B2c3"), "{:?}", alerts[1]);
        assert_eq!(send(&r, "POST", "/api/analyzer/heartbeat", &[("cookie", &cookie), ("x-warden", "1")], "{}").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/analyzer/heartbeat", &[("authorization", &analyzer), ("x-warden", "1")], "{}").await.0, StatusCode::OK);

        // The analyst's token reads everything but changes only what its job needs.
        assert_eq!(send(&r, "PUT", "/api/analyzer/config", &[("authorization", &analyzer), ("x-warden", "1")], cfg).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/approvals/x", &[("authorization", &analyzer), ("x-warden", "1")], r#"{"allow":true}"#).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/settings/api-key", &[("authorization", &analyzer), ("x-warden", "1")], r#"{"key":"x"}"#).await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "DELETE", "/api/sandboxes/abc", &[("authorization", &analyzer), ("x-warden", "1")], "").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/sandboxes/abc/resume", &[("authorization", &analyzer), ("x-warden", "1")], "{}").await.0, StatusCode::FORBIDDEN);
        assert_eq!(send(&r, "POST", "/api/sandboxes/abc/pause", &[("authorization", &analyzer), ("x-warden", "1")], "{}").await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(&r, "POST", "/api/sandboxes/abc/terminate", &[("authorization", &analyzer), ("x-warden", "1")], "{}").await.0, StatusCode::NOT_FOUND);
        assert!(analyzer_may(&Method::GET, "/api/anything"));
        // [lockdown] the switch belongs to the signed-in person: the analyst's and the hook program's tokens can neither start nor end it.
        for tok in [&analyzer, &guard] {
            assert_eq!(send(&r, "POST", "/api/lockdown/start", &[("authorization", tok), ("x-warden", "1")], "{}").await.0, StatusCode::FORBIDDEN);
            assert_eq!(send(&r, "POST", "/api/lockdown/end", &[("authorization", tok), ("x-warden", "1")], "{}").await.0, StatusCode::FORBIDDEN);
            // [attack lab] nor can they start the Guard wiring check or the attack stories.
            assert_eq!(send(&r, "POST", "/api/testlab/guard", &[("authorization", tok), ("x-warden", "1")], "{}").await.0, StatusCode::FORBIDDEN);
            assert_eq!(send(&r, "POST", "/api/sandboxes/abc/testlab/stories", &[("authorization", tok), ("x-warden", "1")], "{}").await.0, StatusCode::FORBIDDEN);
        }
        for (m, p) in [(Method::PUT, "/api/guard/config"), (Method::POST, "/api/guard/pause"), (Method::POST, "/api/lockdown/end"), (Method::POST, "/api/lockdown/start"), (Method::PUT, "/api/review/config"), (Method::POST, "/api/sandboxes/a/pause/x"),
            (Method::POST, "/api/anomaly/profiles/a/normal"), (Method::DELETE, "/api/anomaly/profiles/a/normal/read:personal"), (Method::POST, "/api/anomaly/profiles/a/reset"),
            (Method::POST, "/api/sandboxes/a%2F..%2Fb/pause"), (Method::POST, "/api/sandboxes//pause"), (Method::DELETE, "/api/alerts"), (Method::PATCH, "/api/alerts"),
            (Method::POST, "/api/chain/scan"), (Method::POST, "/api/chain/ignore"), (Method::DELETE, "/api/chain/ignore/x"), (Method::PUT, "/api/chain/projects"),
            (Method::POST, "/api/testlab/guard"), (Method::PUT, "/api/decoy/guard"), (Method::POST, "/api/auditcheck/check"), (Method::POST, "/api/auditcheck/known"),
            (Method::POST, "/api/vault/scan"), (Method::PUT, "/api/vault/settings"), (Method::PUT, "/api/vault/keys/x")] {
            assert!(!analyzer_may(&m, p), "{m} {p}");
        }
        assert!([(Method::POST, "/api/memory/import"), (Method::POST, "/api/memory/abc/dismiss"), (Method::DELETE, "/api/memory/abc"), (Method::DELETE, "/api/memory")].iter().all(|(m, p)| !analyzer_may(m, p)), "security memory is changed only by the signed-in person");
        assert!(!analyzer_may(&Method::POST, "/api/publish/forget"), "the publish guard's destinations are forgotten only by the signed-in person");
        for tok in [&analyzer, &guard] {
            assert_eq!(send(&r, "POST", "/api/publish/forget", &[("authorization", tok), ("x-warden", "1")], "{\"project\":\"x\"}").await.0, StatusCode::FORBIDDEN);
        }

        for tok in [&analyzer, &guard] {
            assert_eq!(send(&r, "POST", "/api/vault/scan", &[("authorization", tok), ("x-warden", "1")], "{\"folder\":\"x\"}").await.0, StatusCode::FORBIDDEN);
            assert_eq!(send(&r, "PUT", "/api/vault/settings", &[("authorization", tok), ("x-warden", "1")], "{\"hide\":false}").await.0, StatusCode::FORBIDDEN);
        }

        // Dashboard bootstrap: / needs the cookie, /auth sets it.
        assert_eq!(send(&r, "GET", "/", &[], "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/", &[("cookie", &cookie)], "").await.0, StatusCode::OK);
        assert_eq!(send(&r, "GET", "/auth?t=wrong", &[], "").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/auth", &[], "").await.0, StatusCode::UNAUTHORIZED);
        let (st, h) = send(&r, "GET", &format!("/auth?t={U}"), &[], "").await;
        assert_eq!(st, StatusCode::SEE_OTHER);
        assert_eq!(h.get(header::LOCATION).unwrap(), "/");
        assert_eq!(h.get(header::SET_COOKIE).unwrap().to_str().unwrap(), format!("warden_session={U}; HttpOnly; SameSite=Strict; Path=/"));
        // The analyzer token is not a dashboard login.
        assert_eq!(send(&r, "GET", &format!("/auth?t={A}"), &[], "").await.0, StatusCode::UNAUTHORIZED);

        // Export: bad sandbox parameter refused; a valid export streams the log.
        assert_eq!(send(&r, "GET", "/api/audit/export?sandbox=a%22b", &[("cookie", &cookie)], "").await.0, StatusCode::BAD_REQUEST);
        let res = r.clone().oneshot(Request::builder().uri("/api/audit/export").header("host", "localhost:7878").header("cookie", &cookie).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        let mut lines = text.lines();
        let head: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(head["export"], "agentwarden-forensic-log");
        assert!(lines.clone().count() >= 2, "records recorded before the export are included: {text}");
        for l in lines {
            serde_json::from_str::<Value>(l).unwrap();
        }
        let _ = std::fs::remove_dir_all(&app.data);
    }
}
