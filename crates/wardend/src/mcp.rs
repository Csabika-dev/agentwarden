//! MCP security gateway: wraps a sandboxed agent's MCP servers so every tool call
//! is checked (allow / ask / block per server and tool), recorded, and its result
//! scanned for secrets and prompt injection.
//! OWNER: feature B (mcp). Scaffolding only; the feature fills this in.
use std::sync::Arc;

use axum::Router;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::{AppRef, Sandbox};

/// Per-sandbox MCP servers and their rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpPolicy {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}

/// The `--mcp-config` JSON (Claude Code format: {"mcpServers": {...}}) for this
/// sandbox, with every server wrapped by the AgentWarden MCP guard; None when the
/// sandbox has no MCP servers. Used by agents::prepare_launch.
#[allow(dead_code)] // called by agents.rs once feature A uses it
pub fn claude_mcp_config(_app: &AppRef, _sb: &Arc<Sandbox>) -> Option<Value> {
    None
}

/// Grants the sandbox identity read access to what the MCP guard needs to run
/// (the warden-mcp executable). Called at creation and before every start.
pub fn grant_runtime(_app: &AppRef, _identity: &warden_core::platform::Identity, _policy: &McpPolicy) -> anyhow::Result<()> {
    Ok(())
}

/// Calls from inside the sandbox to `/warden/mcp/<sub>`.
pub async fn sb_call(_app: &AppRef, _sb: &Arc<Sandbox>, _sub: &str, _body: Value) -> (StatusCode, Value) {
    (StatusCode::NOT_FOUND, serde_json::json!({ "error": "not implemented" }))
}
