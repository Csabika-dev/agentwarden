//! Opening the dashboard without its token on a command line. Other users of a computer can
//! read the arguments of every program (`ps`; /proc on Linux), and the token signs in for as
//! long as the daemon runs. So the browser is started with a code instead: it signs in once,
//! within [`LASTS`], and is worth nothing afterwards. Someone who reads the process list in the
//! moment before the browser uses the code could still be faster; the browser then says that it
//! is not signed in.
use std::io::IsTerminal;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use serde_json::json;

use crate::api::{ct_eq, Caller, Cred};
use crate::state::{random_hex32, App, AppRef};

/// Long enough for a browser that first has to start.
pub const LASTS: Duration = Duration::from_secs(60);
/// Only the newest ones count.
const MOST: usize = 8;

struct Code {
    code: String,
    /// The dashboard token it stands for: it signs in to the daemon that made it, no other.
    token: String,
    made: Instant,
}

static CODES: Mutex<Vec<Code>> = Mutex::new(Vec::new());

/// A new code for `/auth?c=<code>`.
pub fn new_code(app: &App) -> anyhow::Result<String> {
    let code = random_hex32()?;
    let mut codes = CODES.lock().unwrap();
    let extra = (codes.len() + 1).saturating_sub(MOST);
    codes.drain(..extra);
    codes.push(Code { code: code.clone(), token: app.tokens.user.clone(), made: Instant::now() });
    Ok(code)
}

/// Whether `code` signs in to this daemon now. It never does again.
pub fn take(app: &App, code: &str) -> bool {
    take_at(app, code, Instant::now())
}

fn take_at(app: &App, code: &str, now: Instant) -> bool {
    let mut codes = CODES.lock().unwrap();
    codes.retain(|c| now.saturating_duration_since(c.made) < LASTS);
    let found = codes.iter().position(|c| ct_eq(c.code.as_bytes(), code.as_bytes()) && c.token == app.tokens.user);
    found.map(|i| codes.remove(i)).is_some()
}

/// What the daemon prints about the dashboard when it starts. The link that signs in is only for a
/// terminal, where the person sees it and nobody else. Everywhere else the output is kept: systemd
/// puts it into the system's journal, which the groups adm and systemd-journal may read too. Every
/// user of the computer reaches 127.0.0.1, and the link signs in until the daemon starts again.
/// (Windows as before: the log is in the data folder, which is closed to other users.)
pub fn startup_line(app: &App, url: &str) -> String {
    let setup = std::env::current_exe().ok().map(|p| p.with_file_name("setup.sh")).filter(|p| p.is_file());
    line(url, &app.tokens.user, cfg!(windows) || std::io::stdout().is_terminal(), setup.as_deref())
}

fn line(url: &str, token: &str, terminal: bool, setup: Option<&Path>) -> String {
    match setup {
        _ if terminal => format!("Dashboard: {url}/auth?t={token}"),
        Some(s) => format!("Dashboard: {url} (to open it: {} --open)", crate::agents::quote_arg(&s.display().to_string())),
        None => format!("Dashboard: {url} (its link that signs in is shown only in a terminal)"),
    }
}

/// `POST /api/dashboard/link`: for a program that has the token (setup.sh) and opens the browser.
async fn link(State(app): State<AppRef>, Extension(caller): Extension<Caller>) -> Response {
    if caller.cred != Cred::User {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "only the dashboard user can sign a browser in" }))).into_response();
    }
    match new_code(&app) {
        Ok(code) => Json(json!({ "code": code, "seconds": LASTS.as_secs() })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("{e:#}") }))).into_response(),
    }
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/dashboard/link", post(link))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn send(r: &Router, method: &str, path: &str, token: Option<&str>) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut b = Request::builder().method(method).uri(path).header("host", "127.0.0.1:7878").header("x-warden", "1");
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let res = r.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn a_code_signs_a_browser_in_once() {
        let app = crate::api::test_app_for("signin");
        let r = crate::api::router(app.clone());
        let (user, analyzer, guard) = (app.tokens.user.clone(), app.tokens.analyzer.clone(), app.tokens.guard.clone());
        for (token, answer) in [(None, StatusCode::UNAUTHORIZED), (Some(analyzer.as_str()), StatusCode::FORBIDDEN), (Some(guard.as_str()), StatusCode::FORBIDDEN)] {
            assert_eq!(send(&r, "POST", "/api/dashboard/link", token).await.0, answer);
        }
        let (st, _, body) = send(&r, "POST", "/api/dashboard/link", Some(&user)).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let code = serde_json::from_str::<serde_json::Value>(&body).unwrap()["code"].as_str().unwrap().to_string();
        assert!(code.len() == 64 && code != user, "the code is not the token");

        assert_eq!(send(&r, "GET", "/auth?c=wrong", None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", "/auth?c=", None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send(&r, "GET", &format!("/auth?t={code}"), None).await.0, StatusCode::UNAUTHORIZED, "a code is not a token");
        assert_eq!(send(&r, "GET", "/api/status", Some(&code)).await.0, StatusCode::UNAUTHORIZED);
        let (st, h, _) = send(&r, "GET", &format!("/auth?c={code}"), None).await;
        assert_eq!((st, h.get(header::LOCATION).unwrap().to_str().unwrap()), (StatusCode::SEE_OTHER, "/"));
        assert!(h.get(header::SET_COOKIE).unwrap().to_str().unwrap().contains(&user));
        assert_eq!(send(&r, "GET", &format!("/auth?c={code}"), None).await.0, StatusCode::UNAUTHORIZED, "works once");
    }

    #[test]
    fn the_link_that_signs_in_is_printed_only_in_a_terminal() {
        let (url, token, setup) = ("http://127.0.0.1:7878", "5ec2e7", Path::new("/home/me/a b/setup.sh"));
        assert_eq!(line(url, token, true, Some(setup)), "Dashboard: http://127.0.0.1:7878/auth?t=5ec2e7");
        for s in [None, Some(setup)] {
            let l = line(url, token, false, s);
            assert!(l.starts_with("Dashboard: http://127.0.0.1:7878 (") && !l.contains(token) && !l.contains("auth"), "{l}");
            assert_eq!(l.contains("/home/me/a b/setup.sh") && l.ends_with(" --open)"), s.is_some(), "{l}");
        }
        // This test's own output is what a daemon's is under systemd: no terminal.
        let app = crate::api::test_app_for("signin-line");
        assert!(cfg!(windows) || std::io::stdout().is_terminal() || !startup_line(&app, url).contains(&app.tokens.user));
    }

    #[test]
    fn a_code_ends_by_itself_and_belongs_to_one_daemon() {
        let app = crate::api::test_app_for("signin-ends");
        let code = new_code(&app).unwrap();
        assert!(!take_at(&app, &code, Instant::now() + LASTS), "too late");
        let mine = Code { code: "a".repeat(64), token: "another daemon's".into(), made: Instant::now() };
        CODES.lock().unwrap().push(mine);
        assert!(!take(&app, &"a".repeat(64)));
    }
}
