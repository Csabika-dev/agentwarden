//! Third-party agents (Claude Code first, then Codex, Gemini and other CLI agents):
//! launching them inside a sandbox through the in-sandbox network bridge, Claude
//! Code hooks for tool activity and approvals, and readable output.
//! OWNER: feature A (agents). Scaffolding only; the feature fills this in.
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};
use axum::Router;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use warden_core::platform::Identity;

use crate::state::{AgentSpec, AppRef, Sandbox, SandboxMeta};

/// Per-sandbox rules for an agent's own tools (e.g. Claude Code's Bash, Edit, WebFetch).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolPolicy {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}

/// Checks (and may normalise) the agent spec at sandbox creation. Accepts the
/// agent kinds this build can launch.
pub fn validate_agent(_app: &AppRef, agent: &mut AgentSpec) -> Result<()> {
    match agent.kind.as_str() {
        "reference" => Ok(()),
        "command" if agent.command.trim().is_empty() => bail!("a command is required for a custom-command agent"),
        "command" => Ok(()),
        _ => bail!("agent kind must be 'reference' or 'command'"),
    }
}

/// Grants the sandbox identity read access to whatever the agent needs to run
/// (e.g. the Claude Code executable). Called at creation and before every start.
pub fn grant_runtime(_app: &AppRef, _identity: &Identity, _agent: &AgentSpec) -> Result<()> {
    Ok(())
}

/// Last chance to change how the agent is launched: command line, working folder
/// and environment. Called by sandbox::start right before launch.
pub fn prepare_launch(_app: &AppRef, _sb: &Arc<Sandbox>, _m: &SandboxMeta, _cmdline: &mut String, _cwd: &mut PathBuf, _env: &mut Vec<(String, String)>) -> Result<()> {
    Ok(())
}

/// Calls from inside the sandbox to `/warden/agent/<sub>` on the gateway pipe or port
/// (already authenticated with the sandbox's gateway token).
pub async fn sb_call(_app: &AppRef, _sb: &Arc<Sandbox>, _sub: &str, _body: Value) -> (StatusCode, Value) {
    (StatusCode::NOT_FOUND, serde_json::json!({ "error": "not implemented" }))
}
