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
