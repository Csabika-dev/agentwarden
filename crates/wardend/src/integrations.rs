//! One-click protection for the AI tools on this PC: finds them, adds (and removes)
//! AgentWarden's hook, safety skill and rules in each tool's own settings.
//! Every path comes from `crate::guard::home()` / `appdata()` / `local_appdata()`.
use std::path::PathBuf;

use axum::routing::get;
use axum::{Json, Router};
use serde_json::Value;

use crate::state::AppRef;

/// Files and folders this module manages (hook settings, skills), for self-protection.
pub fn managed_paths() -> Vec<PathBuf> {
    vec![]
}

/// The hook dialect of a tool other than Claude Code.
pub fn dialect(_id: &str) -> Option<&'static dyn crate::guard::Dialect> {
    None
}

/// Every known tool with its protection status.
pub fn list(_app: &AppRef) -> Vec<Value> {
    vec![]
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/integrations", get(|| async { Json(Vec::<Value>::new()) }))
}
