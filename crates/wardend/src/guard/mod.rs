//! Guard mode: checks the AI tools a person already uses, where they use them.
//!
//! Each protected tool runs `warden-guard.exe hook <tool> <event>` before and after its
//! actions (the tool's own "hooks"). That program posts the message to `POST /guard/hook`;
//! this module turns it into an [`warden_core::guard::Action`], decides, records, backs up
//! files about to change, scans what was read for prompt injection, and answers in the
//! tool's own format.
//!
//! Guard mode is not a sandbox: the tool runs as the user and asks AgentWarden voluntarily.
//!
//! - `dialect.rs`, `claude.rs`: one tool's hook format (the others live in `integrations`).
//! - `store.rs`: settings, pause, the light, sessions and their counters.
//! - `backup.rs`: copies of files before they change, and putting them back.
//! - `deletes.rs`: what a delete would hit, saved first, and a question when it cannot be.
//! - `hook.rs`: what happens on one hook call.
//! - `lab.rs`: the test lab's pretend messages: what makes them tests, and what that changes.
//! - `api.rs`: the dashboard's routes.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};

use axum::Router;
use serde_json::json;
use warden_core::guard::Context;

use crate::state::AppRef;

mod api;
mod backup;
mod claude;
mod deletes;
mod dialect;
mod hook;
mod lab;
mod store;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub use tests::use_home;

#[allow(unused_imports)] // the contract the dialects in `integrations` are written against
pub use dialect::{Dialect, HookEvent, HookReply, Outcome};

/// The home folder whose AI tools are protected. Tests point it at a temporary folder with
/// `WARDEN_HOME`; everything that reads or writes a tool's settings must go through here.
pub fn home() -> PathBuf {
    std::env::var_os("WARDEN_HOME").or_else(|| std::env::var_os("USERPROFILE")).or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default()
}

/// `%APPDATA%` of [`home`].
pub fn appdata() -> PathBuf {
    if std::env::var_os("WARDEN_HOME").is_some() { home().join("AppData").join("Roaming") } else { std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| home().join("AppData").join("Roaming")) }
}

/// `%LOCALAPPDATA%` of [`home`].
pub fn local_appdata() -> PathBuf {
    if std::env::var_os("WARDEN_HOME").is_some() { home().join("AppData").join("Local") } else { std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| home().join("AppData").join("Local")) }
}

/// The dialect for a tool id: Claude Code's is built in (the reference); the others come
/// from `crate::integrations`.
pub fn dialect(id: &str) -> Option<&'static dyn Dialect> {
    if id == claude::Claude.id() {
        return Some(&claude::Claude);
    }
    crate::integrations::dialect(id)
}

pub use lab::{mark_tests, TestSession};

/// The answer to one hook message, for the test lab's own tests (the daemon's real messages
/// all come in through the hook program).
#[cfg(test)]
pub async fn answer_for_test(app: &AppRef, tool: &str, event: &str, payload: serde_json::Value) -> serde_json::Value {
    hook::handle(app, json!({ "tool": tool, "event": event, "payload": payload })).await
}

/// Whether this is the key of a security test session that is running (see `lab`).
pub fn is_test_session(app: &AppRef, key: &str) -> bool {
    lab::guard_of(app, key).is_some()
}

/// Whether Guard mode is paused for this tool right now.
pub fn is_paused(app: &AppRef, tool: &str) -> bool {
    store::of(app).paused(app, Some(tool)).is_some()
}

/// Which AI tool a pause that is on now is for: "every AI tool", or the tool's name.
pub fn paused_for(app: &AppRef) -> Option<String> {
    store::of(app).paused(app, None).map(|p| p.tool.as_deref().map_or("every AI tool", warden_core::guard::tool_name).to_string())
}

/// The port this daemon listens on (0 until [`start`] ran, as in unit tests).
static PORT: AtomicU16 = AtomicU16::new(0);

pub fn own_port() -> u16 {
    PORT.load(Ordering::Relaxed)
}

/// The name of the small file next to warden-guard.exe.
const HOOK_FILE: &str = "warden-guard.json";

/// Why no AI tool can be protected on this system. None: it can (Windows).
pub const UNSUPPORTED: Option<&str> = if cfg!(windows) { None } else { Some("Guard mode works on Windows only in this build, so AgentWarden cannot check what this tool does here.") };

/// The hook program every protected tool runs: `<this>` + `["hook", <tool id>, <event>]`.
/// It sits next to wardend.exe and finds this daemon through a small file next to itself,
/// so the command line needs no folder or port (and no quoting beyond its own path).
/// Each call writes that file again, so it always names this daemon.
pub fn hook_program() -> anyhow::Result<PathBuf> {
    if let Some(why) = UNSUPPORTED {
        anyhow::bail!(why);
    }
    let exe = std::env::current_exe()?.with_file_name("warden-guard.exe");
    anyhow::ensure!(exe.is_file(), "warden-guard.exe is missing next to wardend.exe");
    if let Some(data) = store::started_data() {
        write_hook_file(&exe, &data, PORT.load(Ordering::Relaxed))?;
    }
    Ok(exe)
}

/// What the hook program needs to find this daemon, and to decide the same way when the
/// daemon is not running: the data folder (token and settings), the port, this process
/// (so it need not wait for a daemon that is gone) and the files AgentWarden protects.
/// One at a time: several parts ask for the program at once, and two writes of the same file
/// would take each other's temporary file away.
fn write_hook_file(exe: &Path, data: &Path, port: u16) -> anyhow::Result<()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let own: Vec<PathBuf> = own_paths(data);
    let body = json!({ "data": data, "port": port, "pid": std::process::id(), "own": own });
    crate::state::write_atomic(&exe.with_file_name(HOOK_FILE), serde_json::to_string_pretty(&body)?.as_bytes())
}

/// AgentWarden's own folders and the hook files it manages: never an AI tool's to change.
/// Each also by the name it has on disk, where that differs from how it was given.
fn own_paths(data: &Path) -> Vec<PathBuf> {
    let mut own = vec![data.to_path_buf()];
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        own.push(dir);
    }
    own.extend(crate::integrations::managed_paths());
    let real: Vec<PathBuf> = own.iter().map(|p| backup::real_path(p)).filter(|p| !own.contains(p)).collect();
    own.extend(real);
    own
}

/// The home folder whose AI tools this daemon protects: [`home`]. Each test daemon has one of
/// its own, without changing the environment.
pub fn home_of(app: &AppRef) -> PathBuf {
    #[cfg(test)]
    if let Some(h) = tests::home_of(&app.data) {
        return h;
    }
    let _ = app;
    home()
}

/// The facts about this PC that `assess` cannot look up itself.
pub(crate) fn context(app: &AppRef, tainted: bool, session_files: Vec<PathBuf>) -> Context {
    let home = home_of(app);
    let real = backup::real_path(&home);
    Context { home: real.clone(), own_paths: own_paths(&app.data), own_port: PORT.load(Ordering::Relaxed), own_pid: std::process::id(), tainted, session_files, other_names: vec![] }.also_named(&home, real)
}

/// As [`context`], for a tool that works in `cwd` as it said so: a command may name its own
/// folder by that name, also when it leads there through a link or a short name.
pub(crate) fn context_in(app: &AppRef, tainted: bool, session_files: Vec<PathBuf>, cwd: Option<&Path>) -> Context {
    let ctx = context(app, tainted, session_files);
    match cwd {
        Some(c) => ctx.also_named(c, backup::real_path(c)),
        None => ctx,
    }
}

/// The path with its folders named as they are on disk (links and short names resolved),
/// for parts that compare a folder a tool reported with one found on disk.
pub(crate) fn real_path(p: &Path) -> PathBuf {
    backup::real_path(p)
}

/// Called once when the daemon starts: remembers the port, writes the hook program's
/// small file, takes in what the hook program decided while the daemon was off, and
/// keeps sessions saved and the pause on time.
pub fn start(app: &AppRef, port: u16) {
    PORT.store(port, Ordering::Relaxed);
    store::set_started(&app.data);
    deletes::register();
    let g = store::of(app);
    g.seen_within(app.audit.head().0);
    // Without that file no tool's hook finds this daemon: nothing would be checked while
    // everything looked fine. So it is recorded and shown on the light. Where Guard mode does
    // not work at all, that is no problem to repair: the list of AI tools says it.
    if let Err(e) = hook_program().map(|_| ()).or_else(|e| if UNSUPPORTED.is_some() { Ok(()) } else { Err(e) }) {
        eprintln!("Guard mode: the hook program is not ready: {e:#}");
        g.problem(app, "hook_file", json!({ "error": store::clip(&format!("{e:#}"), 300) }));
    }
    hook::take_in_offline_log(app);
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            g.tick(&app);
            // What a hook did without an answer (the daemon was busy) is taken in soon.
            hook::take_in_offline_log(&app);
        }
    });
}

/// Guard mode's settings as Guard core uses them, for the parts that follow them. An error
/// when the person's settings file could not be used: then the standard ones are in use, and
/// a part that keeps its own copy should keep what it had rather than loosen anything.
pub fn settings(app: &AppRef) -> Result<warden_core::guard::GuardConfig, String> {
    let g = store::of(app);
    if g.settings_unusable() {
        return Err("Guard mode's settings file could not be used; it was kept as guard.json.bad".into());
    }
    Ok(g.config())
}

/// When a Guard session started (RFC 3339), for the parts that must tell what was there
/// before it from what it changed (the publish guard).
pub fn session_started_at(app: &AppRef, key: &str) -> Option<String> {
    store::of_session(app, key).session(key, |s| s.started.clone())
}

/// What the person already said yes to in this session, of one adviser's questions: for an
/// adviser whose question can name several things (files that run later). Nothing for a tool
/// that names no session, as no yes is kept there.
pub fn yes_keys(app: &AppRef, key: &str, source: &str) -> Vec<String> {
    store::of_session(app, key).session(key, |s| if s.id.is_empty() { vec![] } else { s.yes.iter().filter(|(src, _)| src == source).map(|(_, k)| k.clone()).collect() }).unwrap_or_default()
}

/// The session's changes to files that run later (see `runlater`), from its backups. Reads
/// files; None for an unknown session.
pub fn runs_later(app: &AppRef, key: &str) -> Option<serde_json::Value> {
    store::valid_key(key).then(|| backup::runs_later(&store::of(app), key)).flatten()
}

/// The project folders of Guard mode's sessions, the latest first, for a list to choose from.
/// Each was checked with `fsafe::plain_dir` when its session started.
pub fn projects(app: &AppRef) -> Vec<PathBuf> {
    store::of(app).projects()
}

/// What the light, today's numbers and the list of sessions are made from.
#[cfg(test)]
pub fn state_for_test(app: &AppRef) -> serde_json::Value {
    let g = store::of(app);
    let s = g.state(app);
    json!({ "light": s["light"], "today": s["today"], "last": s["last"], "pending": s["pending"], "sessions": g.sessions_json(app), "projects": g.projects() })
}

#[cfg(test)]
pub fn pause_for_test(app: &AppRef, tool: Option<&str>) {
    store::of(app).pause(app, 15, tool.map(str::to_string));
}

/// Guard core's own adviser (what a delete hits), as the daemon's start registers it.
#[cfg(test)]
pub fn register_for_test() {
    deletes::register();
}

#[cfg(test)]
pub fn set_config_for_test(app: &AppRef, cfg: warden_core::guard::GuardConfig) {
    store::of(app).set_config(app, cfg).unwrap();
}

/// Something in AgentWarden failed (a panic) while an action was checked: that action may
/// have gone ahead without every check, so it is recorded and shown on the light.
pub fn failed(app: &AppRef, part: &'static str) {
    store::of(app).failed(app, part);
}

/// Another part saw this session do what only a misled agent does (part Y: it reached for a
/// decoy key). From now on it is asked about like a session that read hidden instructions,
/// with `note` on its questions, until the person clears it. False for an unknown session.
pub fn taint(app: &AppRef, key: &str, by: &str, note: &str) -> bool {
    store::of_session(app, key)
        .session(key, |s| {
            s.tainted = true;
            if !s.tainted_by.iter().any(|b| b == by) {
                s.tainted_by.push(by.to_string());
            }
            s.memory_note = note.to_string();
        })
        .is_some()
}

/// Lockdown started: a pause ends, every yes the person gave in a Guard session is taken
/// back, and the questions AgentWarden is asking for a tool are answered no.
pub fn lockdown_began(app: &AppRef, why: &str) {
    store::of(app).take_back_yeses(app, why);
}

/// What the local AI expects a task to need; see `localai`.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Expectation {
    /// One plain sentence: "Building a website normally needs: changing files in this project, npm."
    pub summary: String,
    /// Categories that are normal for this task.
    pub normal: Vec<warden_core::guard::Category>,
    /// Sites that are normal for this task.
    pub sites: Vec<String>,
    /// Programs that are normal for this task ("npm", "git").
    pub programs: Vec<String>,
    /// Whether changing files is normal at all.
    pub writes: bool,
}

pub fn routes() -> Router<AppRef> {
    api::routes()
}
