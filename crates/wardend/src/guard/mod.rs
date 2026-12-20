//! Guard mode: checks the AI tools a person already uses, where they use them.
//!
//! Each protected tool runs `warden-guard.exe hook <tool> <event>` before and after its
//! actions (the tool's own "hooks"). That program posts the message to `POST /guard/hook`;
//! this module turns it into an [`warden_core::guard::Action`], decides, records, backs up
//! files about to change, scans what was read for prompt injection, and answers in the
//! tool's own format.
//!
//! Guard mode is not a sandbox: the tool runs as the user and asks AgentWarden voluntarily.
use std::path::PathBuf;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::state::AppRef;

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

/// What a tool's hook message means, in one shape for every tool.
#[derive(Debug, Clone)]
pub enum HookEvent {
    /// The tool is about to do something and waits for the answer.
    Before(warden_core::guard::Action),
    /// The tool did something. `output` is what the AI is about to read (a file's text, a
    /// page, a command's output), as far as the tool reports it.
    After { action: warden_core::guard::Action, output: String, failed: bool },
    /// The person's own request to the tool.
    Prompt { session: String, cwd: Option<PathBuf>, text: String },
    SessionStart { session: String, cwd: Option<PathBuf> },
    SessionEnd { session: String },
}

/// What Guard mode decided, for a dialect to put into the tool's own answer.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// Allow: say nothing, so the tool's own permission questions still apply (never answer
    /// "allow" where that would skip them). Ask: only when [`Dialect::asks_natively`]; otherwise
    /// Guard mode has already asked the person itself and passes Allow or Block. Block: refuse.
    pub rule: warden_core::guard::Rule,
    /// For the AI: why it was refused and what to do instead (stop, tell the user).
    pub for_model: String,
    /// For the person, where the tool shows hook messages.
    pub for_user: String,
    /// After an action: a notice to put in front of what the AI reads (possible prompt injection).
    pub warning: Option<String>,
}

/// What the hook program prints and how it exits.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HookReply {
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub exit: i32,
}

/// One AI tool's hook format: reads its messages, writes its answers. No I/O.
pub trait Dialect: Send + Sync {
    /// Integration id, as in the hook command line: `warden-guard.exe hook <id> <event>`.
    fn id(&self) -> &'static str;
    /// None: an event Guard mode does not handle (answer with nothing, exit 0).
    fn parse(&self, event: &str, payload: &Value) -> Option<HookEvent>;
    /// Whether the tool can put a question to the person itself when a hook says "ask".
    fn asks_natively(&self, event: &str, payload: &Value) -> bool;
    fn reply(&self, event: &str, payload: &Value, outcome: &Outcome) -> HookReply;
}

/// The dialect for a tool id: Claude Code's is built in (the reference); the others come
/// from `crate::integrations`.
pub fn dialect(id: &str) -> Option<&'static dyn Dialect> {
    crate::integrations::dialect(id)
}

/// The hook program every protected tool runs: `<this>` + `["hook", <tool id>, <event>]`.
/// It sits next to wardend.exe and finds this daemon through a small file next to itself,
/// so the command line needs no folder or port (and no quoting beyond its own path).
pub fn hook_program() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe()?.with_file_name("warden-guard.exe");
    anyhow::ensure!(exe.is_file(), "warden-guard.exe is missing next to wardend.exe");
    Ok(exe)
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

async fn state(State(_app): State<AppRef>) -> Json<Value> {
    Json(json!({ "light": "green", "light_reason": "Guard mode is not set up yet.", "paused": null, "profile": "casual" }))
}

async fn hook(State(_app): State<AppRef>, Json(_b): Json<Value>) -> Json<Value> {
    Json(json!({ "stdout": null, "exit": 0 }))
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/guard/state", get(state)).route("/guard/hook", post(hook))
}
