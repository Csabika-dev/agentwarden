//! Easy setup: "Protect my PC" quick start, security profiles, friendly folder
//! choices, low-impact (gaming) mode, and task-based permission proposals.
//! OWNER: feature E (setup). Scaffolding only; the feature fills this in.
use axum::Router;
use serde::{Deserialize, Serialize};

use crate::state::AppRef;

/// Which profile / mode the sandbox was created with.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileMeta {
    /// "casual" | "developer" | "strict" | "research" | "custom"; None for sandboxes made without a profile.
    #[serde(default)]
    pub name: Option<String>,
    /// Low-impact (gaming) mode: small CPU and memory share, lower process priority.
    #[serde(default)]
    pub low_impact: bool,
    /// The task-based permission proposal the user approved, if any (for the record and the UI).
    #[serde(default)]
    pub proposal: Option<serde_json::Value>,
}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
