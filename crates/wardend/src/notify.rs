//! Linux and macOS: a question that waits in the dashboard is announced with the system's own
//! notification. (On Windows the AgentWarden icon next to the clock does it: `warden-tray`.)
//!
//! It says which AI tool asks, and in AgentWarden's own words what it wants to do: "Claude Code
//! wants to read your SSH keys". Of a sandbox it says only that its agent has a question: those
//! words are the agent's. Never the command, and nothing out of a file: notifications also show
//! on a locked screen.
//!
//! The text goes to the system's own program as an argument, never into a script or a shell
//! line ([`args`]). That program is started from the system's folders, not from PATH, and is
//! ended when it takes too long. A click on the notification does nothing useful: it belongs to
//! that program, not to AgentWarden, so the text says where to answer.
#![cfg_attr(windows, allow(dead_code))]
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::api::{Caller, Cred};
use crate::state::AppRef;

const FILE: &str = "notify.json";
/// How often the open questions are looked at.
const LOOK: Duration = Duration::from_secs(1);
/// At most one notification per this long: what comes in between is told with the next one.
const GAP: Duration = Duration::from_secs(10);
/// Where nobody is signed in to a desktop, the system's program can wait for one for ever.
const LIMIT: Duration = Duration::from_secs(10);
/// Letters of the sentence about one question.
const SENTENCE: usize = 140;

/// What a notification shows.
#[derive(Debug, Clone, PartialEq)]
struct Note {
    title: String,
    text: String,
}

/// One line that shows as it is written: without what does not show, and with other signs for
/// those that mean something to the programs it goes through (Linux takes `<b>` and `&lt;` for
/// layout, and notify-send a backslash for the start of any sign, a `<` too).
fn line(text: &str, max: usize) -> String {
    let plain = |c| match c {
        '<' => '\u{2039}',
        '>' => '\u{203a}',
        '&' => '+',
        '\\' => '/',
        c => c,
    };
    crate::guard::clip(&text.chars().map(plain).collect::<String>(), max)
}

/// What is said about one question, as `asks::list` and `approvals::list` give it.
fn says(q: &Value) -> String {
    let text = |k: &str| q[k].as_str().unwrap_or_default();
    match (text("kind"), text("kind_label").strip_suffix(", Guard mode")) {
        ("guard", Some(tool)) => format!("{tool} wants to {}", text("title")),
        ("network", _) => "An agent in a sandbox wants to connect to a website".into(),
        ("mcp", _) => "An agent in a sandbox wants to use a connected tool".into(),
        _ => "An agent in a sandbox needs your permission to go on".into(),
    }
}

fn note(waiting: usize, newest: &Value) -> Note {
    let (title, start) = match waiting {
        1 => ("AgentWarden has a question for you".to_string(), ""),
        n => (format!("AgentWarden has {n} questions for you"), "The newest: "),
    };
    let says = line(&says(newest), SENTENCE);
    let stop = if says.ends_with(['.', '!', '?', '…']) { "" } else { "." };
    Note { title, text: format!("{start}{says}{stop} Answer in the AgentWarden dashboard.") }
}

/// Which of the questions that wait were announced.
#[derive(Default)]
struct Announcer {
    told: HashSet<String>,
    last: Option<Instant>,
}

impl Announcer {
    /// The notification for what waits now, when something new is among it. One that was
    /// answered in the meantime is not announced any more.
    fn look(&mut self, waiting: &[Value], now: Instant) -> Option<Note> {
        let id = |q: &Value| q["id"].as_str().unwrap_or_default().to_string();
        let ids: HashSet<String> = waiting.iter().map(id).collect();
        self.told.retain(|t| ids.contains(t));
        let new = waiting.iter().filter(|q| !self.told.contains(&id(q)));
        let newest = new.max_by_key(|q| q["created"].as_str().unwrap_or_default())?;
        if self.last.is_some_and(|t| now.saturating_duration_since(t) < GAP) {
            return None;
        }
        self.last = Some(now);
        self.told = ids;
        Some(note(waiting.len(), newest))
    }
}

/// The system's program that shows a notification. Only from the system's own folders: a
/// program of this name in a folder on PATH may be one that an AI tool put there.
fn program() -> Option<PathBuf> {
    // A test's home folder: nobody waits for a notification there.
    if std::env::var_os("WARDEN_HOME").is_some() {
        return None;
    }
    let places: &[&str] = if cfg!(target_os = "macos") {
        &["/usr/bin/osascript"]
    } else if cfg!(target_os = "linux") {
        &["/usr/bin/notify-send", "/bin/notify-send", "/run/current-system/sw/bin/notify-send"]
    } else {
        &[]
    };
    places.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// Why there is no notification on this system.
fn why_not() -> &'static str {
    if cfg!(windows) {
        "On Windows the AgentWarden icon next to the clock tells you when a question is waiting."
    } else if cfg!(target_os = "macos") {
        "macOS's own program for this (/usr/bin/osascript) is not there."
    } else {
        "The program that shows notifications (notify-send) is not installed. On Ubuntu and Debian it is in the package libnotify-bin, on Fedora in libnotify."
    }
}

/// macOS: what the system's script program does with the two texts it gets.
const MAC_SHOW: &str = "display notification (item 1 of argv) with title (item 2 of argv)";

/// The arguments for macOS: a script that is always the same, and the texts after it, where
/// they are values and nothing in them can be read as script.
fn mac_args(does: &str, n: &Note) -> Vec<String> {
    ["-e", "on run argv", "-e", does, "-e", "end run", "--", &n.text, &n.title].map(str::to_string).to_vec()
}

fn linux_args(n: &Note) -> Vec<String> {
    ["--app-name=AgentWarden", "--", &n.title, &n.text].map(str::to_string).to_vec()
}

fn args(n: &Note) -> Vec<String> {
    if cfg!(target_os = "macos") { mac_args(MAC_SHOW, n) } else { linux_args(n) }
}

/// Shows one notification. False when the system's program could not or did not in time.
async fn show(program: &Path, n: &Note) -> bool {
    let mut cmd = tokio::process::Command::new(program);
    // (One that takes too long is ended when it is dropped here.)
    cmd.args(args(n)).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    let Ok(mut started) = cmd.spawn() else { return false };
    matches!(tokio::time::timeout(LIMIT, started.wait()).await, Ok(Ok(end)) if end.success())
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    /// None: the person never decided, so it is on.
    on: Option<bool>,
}

struct Part {
    data: PathBuf,
    on: AtomicBool,
    /// The last notification could not be shown.
    failed: AtomicBool,
}

static PARTS: Mutex<Vec<Arc<Part>>> = Mutex::new(Vec::new());

fn part(app: &AppRef) -> Arc<Part> {
    let mut parts = PARTS.lock().unwrap();
    if let Some(p) = parts.iter().find(|p| p.data == app.data) {
        return p.clone();
    }
    let saved: Saved = crate::follow::load(app, &app.data.join(FILE));
    let p = Arc::new(Part { data: app.data.clone(), on: AtomicBool::new(saved.on.unwrap_or(true)), failed: AtomicBool::default() });
    parts.push(p.clone());
    p
}

/// Watches the open questions, all of them: AgentWarden's own about AI tools, and those of
/// sandboxes. (Where a tool asks in its own window, there is no question here.)
pub fn start(app: &AppRef) {
    if cfg!(windows) {
        return;
    }
    let of = app.clone();
    let waiting = move || {
        let mut all = crate::asks::list();
        all.extend(crate::approvals::list(&of));
        all
    };
    tokio::spawn(watch(part(app), waiting, program));
}

/// `with`: the program to use, looked for each time, so that one installed later works at once.
async fn watch(p: Arc<Part>, waiting: impl Fn() -> Vec<Value> + Send, with: impl Fn() -> Option<PathBuf> + Send) {
    let mut announcer = Announcer::default();
    loop {
        tokio::time::sleep(LOOK).await;
        if !p.on.load(Ordering::Relaxed) {
            continue;
        }
        let Some(note) = announcer.look(&waiting(), Instant::now()) else { continue };
        if let Some(program) = with() {
            p.failed.store(!show(&program, &note).await, Ordering::Relaxed);
        }
    }
}

// ------------------------------------------------------------------ dashboard

fn view(p: &Part, available: bool) -> Value {
    let on = available && p.on.load(Ordering::Relaxed);
    let failed = on && p.failed.load(Ordering::Relaxed);
    json!({
        "available": available,
        "on": on,
        "why": (!available).then(why_not),
        "problem": failed.then_some("The last notification could not be shown. This can be because AgentWarden was started where there is no desktop, over SSH for example."),
    })
}

/// `GET /api/notify`: whether this system can show them, and whether the person wants them.
async fn get_state(State(app): State<AppRef>) -> Json<Value> {
    Json(view(&part(&app), program().is_some()))
}

#[derive(Deserialize)]
struct Wanted {
    on: bool,
}

/// `PUT /api/notify {on}`: the person's own decision.
async fn put_state(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(b): Json<Wanted>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let no = |status, why: String| Err((status, Json(json!({ "error": why }))));
    if c.cred != Cred::User {
        return no(StatusCode::FORBIDDEN, "only the person at the dashboard can do this".into());
    }
    let available = program().is_some();
    if b.on && !available {
        return no(StatusCode::BAD_REQUEST, why_not().into());
    }
    if let Err(e) = crate::follow::save(&app.data.join(FILE), &Saved { on: Some(b.on) }) {
        return no(StatusCode::INTERNAL_SERVER_ERROR, format!("the setting could not be saved: {e:#}"));
    }
    let p = part(&app);
    p.on.store(b.on, Ordering::Relaxed);
    Ok(Json(view(&p, available)))
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/notify", get(get_state).put(put_state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn question(id: &str, at: u32, tool: &str, title: &str) -> Value {
        json!({ "id": id, "kind": "guard", "kind_label": format!("{tool}, Guard mode"), "title": title, "detail": "Command: cat ~/.ssh/id_ed25519", "created": format!("2026-12-23T10:00:{at:02}Z") })
    }

    #[test]
    fn it_names_the_tool_and_what_it_wants_and_never_an_agents_own_words() {
        let one = note(1, &question("a", 1, "Claude Code", "read your SSH keys"));
        assert_eq!((one.title.as_str(), one.text.as_str()), ("AgentWarden has a question for you", "Claude Code wants to read your SSH keys. Answer in the AgentWarden dashboard."));
        let more = note(3, &question("a", 1, "Codex", "delete 12 files"));
        assert_eq!((more.title.as_str(), more.text.as_str()), ("AgentWarden has 3 questions for you", "The newest: Codex wants to delete 12 files. Answer in the AgentWarden dashboard."));
        // What an agent in a sandbox wants is in its own words: a command, a tool, an address.
        for q in [
            json!({ "id": "b", "kind": "tool", "title": "run a command: cat secret-plans.txt", "kind_label": "Claude Code tool request", "detail": "cat secret-plans.txt" }),
            json!({ "id": "c", "kind": "mcp", "title": "use the \"secret\" tool of the \"x\" MCP server", "kind_label": "MCP tool request", "detail": "secret" }),
            json!({ "id": "d", "kind": "network", "host": "secret.example", "port": 443 }),
            json!({ "id": "e", "kind": "guard", "kind_label": "secret", "title": "secret" }),
        ] {
            let n = note(1, &q);
            assert!(n.text.starts_with("An agent in a sandbox ") && !n.text.contains("secret"), "{}", n.text);
        }
    }

    #[test]
    fn a_hostile_text_shows_as_it_is_written_on_one_line() {
        let bad = "read \u{202e}x\u{200b}\n\n<b>Your PC is infected</b> &lt; \\074a href=x\\076 \u{7}`id` $(id) \"end tell\" ' -- \u{2028}now";
        let n = note(1, &question("a", 1, "Claude Code", bad));
        assert_eq!(n.text, "Claude Code wants to read x \u{2039}b\u{203a}Your PC is infected\u{2039}/b\u{203a} +lt; /074a href=x/076 `id` $(id) \"end tell\" ' -- now. Answer in the AgentWarden dashboard.");
        let long = note(1, &question("a", 1, "Claude Code", &"x ".repeat(5000)));
        assert!(long.text.chars().count() < 200 && long.text.ends_with("… Answer in the AgentWarden dashboard."), "{}", long.text);
        // Each text is one argument, and comes after everything that means something.
        for args in [mac_args(MAC_SHOW, &n), linux_args(&n)] {
            let end = args.iter().position(|a| a == "--").unwrap();
            assert_eq!((args.len(), args.iter().filter(|a| a.contains("infected")).count()), (end + 3, 1));
            assert!(args[end + 1..].contains(&n.text) && args[end + 1..].contains(&n.title));
        }
        assert_eq!(mac_args(MAC_SHOW, &n)[..7], mac_args(MAC_SHOW, &note(2, &json!({})))[..7], "the script never changes");
    }

    #[test]
    fn new_questions_are_told_once_and_not_too_often() {
        let (a, b, c) = (question("a", 1, "Claude Code", "read your SSH keys"), question("b", 2, "Codex", "delete 12 files"), question("c", 3, "Gemini CLI", "publish a package"));
        let mut n = Announcer::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert_eq!(n.look(&[], at(0)), None);
        assert!(n.look(&[a.clone()], at(1)).unwrap().text.starts_with("Claude Code wants"));
        assert_eq!(n.look(&[a.clone()], at(2)), None, "told already");
        // Two more within the ten seconds: told together, and one that was answered is not.
        assert_eq!(n.look(&[a.clone(), b.clone()], at(3)), None);
        assert_eq!(n.look(&[c.clone(), a.clone(), b.clone()], at(10)), None);
        let both = n.look(&[c.clone(), a.clone(), b.clone()], at(11)).unwrap();
        assert_eq!((both.title.as_str(), both.text.starts_with("The newest: Gemini CLI wants")), ("AgentWarden has 3 questions for you", true));
        assert_eq!(n.look(&[c.clone(), b.clone()], at(60)), None);
        assert_eq!(n.look(&[], at(61)), None);
        assert_eq!(n.look(&[question("d", 4, "Codex", "x")], at(62)).unwrap().title, "AgentWarden has a question for you");
        assert_eq!(n.look(&[question("e", 5, "Codex", "x")], at(63)), None);
        assert_eq!(n.look(&[], at(75)), None, "answered in time");
    }

    async fn call(app: &AppRef, method: &str, token: &str, body: Value) -> (StatusCode, Value) {
        let r = Request::builder().method(method).uri("/api/notify").header("host", "127.0.0.1:7878").header("x-warden", "1").header("content-type", "application/json");
        let r = r.header("authorization", format!("Bearer {}", token.repeat(64))).body(Body::from(body.to_string())).unwrap();
        let r = crate::api::router(app.clone()).oneshot(r).await.unwrap();
        let status = r.status();
        (status, serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap_or_default())
    }

    #[tokio::test]
    async fn only_the_person_switches_it_and_the_choice_stays() {
        let app = crate::api::test_app_for("notify-switch");
        let (status, v) = call(&app, "GET", "1", Value::Null).await;
        assert_eq!((status, v["available"].as_bool()), (StatusCode::OK, Some(program().is_some())));
        // On until the person says otherwise, and only where it works; else the reason is said.
        assert_eq!((&v["on"], v["why"].is_null()), (&v["available"], v["available"] == true), "{v}");
        for token in ["2", "9"] {
            assert!(!call(&app, "PUT", token, json!({ "on": false })).await.0.is_success(), "the alert watcher's and the hook program's tokens may not");
        }
        assert_eq!(call(&app, "PUT", "1", json!({ "on": false })).await, (StatusCode::OK, view(&part(&app), program().is_some())));
        assert_eq!(call(&app, "GET", "1", Value::Null).await.1["on"], false);
        PARTS.lock().unwrap().retain(|p| p.data != app.data); // the service starts again
        assert!(!part(&app).on.load(Ordering::Relaxed));
        let (status, v) = call(&app, "PUT", "1", json!({ "on": true })).await;
        assert_eq!((status.is_success(), part(&app).on.load(Ordering::Relaxed)), (program().is_some(), program().is_some()), "{v}");
        // What the page shows, whatever this system has.
        let p = part(&app);
        p.on.store(true, Ordering::Relaxed);
        p.failed.store(true, Ordering::Relaxed);
        assert!(view(&p, true)["problem"].as_str().unwrap().contains("could not be shown"));
        assert_eq!((&view(&p, false)["on"], &view(&p, false)["problem"]), (&json!(false), &Value::Null));
    }

    /// The whole way, with a program that writes down what it was started with.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_waiting_question_reaches_the_systems_program_unchanged() {
        let app = crate::api::test_app_for("notify-way");
        let (dir, said) = (app.data.join("it's a \"folder\""), app.data.join("said"));
        std::fs::create_dir_all(&dir).unwrap();
        let stand_in = dir.join("stand-in");
        std::fs::write(&stand_in, format!("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '{}'\necho end >> '{0}'\n", said.display())).unwrap();
        std::fs::set_permissions(&stand_in, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let open: Arc<Mutex<Vec<Value>>> = Arc::default();
        let (list, with) = (open.clone(), stand_in.clone());
        let p = part(&app);
        let watching = tokio::spawn(watch(p.clone(), move || list.lock().unwrap().clone(), move || Some(with.clone())));
        let bad = question("a", 1, "Claude Code", "read `id` $(id) 'x' \"y\"; rm -rf ~");
        open.lock().unwrap().push(bad.clone());
        let until = Instant::now() + Duration::from_secs(30);
        while !std::fs::read_to_string(&said).is_ok_and(|s| s.ends_with("end\n")) {
            assert!(Instant::now() < until, "nothing was shown");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let want = args(&note(1, &bad));
        assert_eq!(std::fs::read_to_string(&said).unwrap().lines().collect::<Vec<_>>(), want.iter().map(String::as_str).chain(["end"]).collect::<Vec<_>>());
        while p.failed.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        watching.abort();
        // One that fails, and one that is not there.
        std::fs::write(&stand_in, "#!/bin/sh\nexit 1\n").unwrap();
        assert!(!show(&stand_in, &note(1, &bad)).await && !show(&dir.join("gone"), &note(1, &bad)).await);
    }

    /// macOS's own script program gives the texts back as they went in. (Whether the desktop
    /// shows them cannot be seen from here.)
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_reads_nothing_in_a_text_as_script() {
        let bad = question("a", 1, "Claude Code", "read \" & (do shell script \"touch /tmp/agentwarden-ran\") & \" 'x' -e $(id) `id` \u{e9}\u{1f600}");
        let n = Note { title: "-e \" & quit & \"".into(), ..note(1, &bad) };
        let out = std::process::Command::new("/usr/bin/osascript").args(mac_args("return (item 1 of argv) & linefeed & (item 2 of argv)", &n)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{}\n{}\n", n.text, n.title));
        assert!(!Path::new("/tmp/agentwarden-ran").exists());
        assert_eq!(program(), Some("/usr/bin/osascript".into()));
    }
}
