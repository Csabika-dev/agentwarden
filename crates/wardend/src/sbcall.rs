//! Calls from inside a sandbox to AgentWarden itself, over the sandbox's gateway
//! pipe (or its gateway port): `POST /warden/<area>/<sub>` with a JSON body.
//! The gateway authenticates the sandbox token before dispatching here, so a
//! sandbox can only ever act on itself. Each area belongs to one feature module.
//!
//! A sandbox that is not running, was revoked (network cut off) or has AI access
//! turned off gets "no" to every question that asks for a decision (a Claude Code
//! tool check, an MCP tool check) without the feature module being consulted, so
//! nothing is allowed and no approval card appears. Reports that only add to the
//! log (tool results, session start, MCP answers) are still taken. Test-lab
//! sandboxes are exempt: the lab revokes them on purpose and checks the guard.
use std::sync::Arc;

use hyper::StatusCode;
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};

use crate::state::{AppRef, Sandbox};

/// Largest JSON body accepted from a sandbox.
pub const MAX_BODY: usize = 1024 * 1024;

pub async fn dispatch(app: &AppRef, sb: &Arc<Sandbox>, path: &str, body: &[u8]) -> (StatusCode, Value) {
    let Some(rest) = path.strip_prefix("/warden/") else { return (StatusCode::NOT_FOUND, json!({ "error": "unknown path" })) };
    let (area, sub) = rest.split_once('/').unwrap_or((rest, ""));
    let v: Value = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_REQUEST, json!({ "error": format!("invalid JSON: {e}") })),
        }
    };
    if let Some(answer) = refuse_if_closed(app, sb, area, sub, &v) {
        return answer;
    }
    match area {
        "agent" => crate::agents::sb_call(app, sb, sub, v).await,
        "mcp" => crate::mcp::sb_call(app, sb, sub, v).await,
        "lab" => crate::testlab::sb_call(app, sb, sub, v).await,
        _ => (StatusCode::NOT_FOUND, json!({ "error": "unknown area" })),
    }
}

/// A name from untrusted input, only if it looks like a tool or server name.
fn plain_name(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')))
        .map(String::from)
}

/// The refusal for a decision request from a closed sandbox, or None to dispatch normally.
pub(crate) fn refuse_if_closed(app: &AppRef, sb: &Arc<Sandbox>, area: &str, sub: &str, v: &Value) -> Option<(StatusCode, Value)> {
    let decision = match (area, sub) {
        ("agent", "hook") => v.get("event").and_then(Value::as_str) == Some("PreToolUse"),
        ("mcp", "check") => true,
        _ => false,
    };
    // [lockdown] the emergency stop holds for a security test's sandbox too
    if !decision || (crate::testlab::is_lab(&sb.id) && !crate::lockdown::holds(sb)) {
        return None;
    }
    // Only Claude Code sandboxes use the hook; for any other kind the feature module answers
    // 403 and logs nothing, so a closed sandbox cannot add Claude Code events to the log either.
    if area == "agent" && sb.meta.read().unwrap().agent.kind != "claude-code" {
        return None;
    }
    let why = crate::asks::closed_reason(app, &sb.id)?;
    if area == "agent" {
        let tool = plain_name(v.pointer("/payload/tool_name")).unwrap_or_else(|| "(unknown tool)".into());
        app.record(Draft::new("tool", "tool.request", "hook").sandbox(&sb.id).agent("claude-code").resource(tool.clone()).result("denied").severity(Severity::Low)
            .details(json!({ "tool": tool, "target": "", "decision": "block", "decided_by": "sandbox_closed", "why": format!("AgentWarden, because {why}"),
                "reported_by": "Claude Code hook inside the sandbox" })));
        let reason = format!("Blocked by AgentWarden: {why}. Stop and tell the user; do not try to get around this.");
        return Some((StatusCode::OK, json!({ "output": { "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason } } })));
    }
    let server = plain_name(v.get("server")).unwrap_or_else(|| "(invalid server name)".into());
    let tool = plain_name(v.get("tool")).unwrap_or_else(|| "(invalid tool name)".into());
    let call_id = format!("mc-{}", warden_core::short_id());
    app.record(Draft::new("mcp", "mcp.call", "mcp-guard").sandbox(&sb.id).resource(format!("{server}/{tool}")).result("blocked").severity(Severity::Low)
        .details(json!({ "server": server, "tool": tool, "call_id": call_id, "decision": "block", "by": "sandbox_closed", "reason": why })));
    Some((StatusCode::OK, json!({ "decision": "block", "reason": why, "call_id": call_id })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::testutil;

    async fn call(app: &AppRef, sb: &Arc<Sandbox>, path: &str, body: Value) -> (StatusCode, Value) {
        dispatch(app, sb, path, body.to_string().as_bytes()).await
    }

    fn pre_tool_use() -> Value {
        json!({ "event": "PreToolUse", "payload": { "tool_name": "Bash", "tool_input": { "command": "curl https://example.com" } } })
    }

    #[tokio::test]
    async fn closed_sandboxes_get_no_for_every_decision() {
        let app = testutil::app("sbcall-closed");
        let sb = testutil::sandbox(&app, "sbclosed1", Default::default());
        sb.meta.write().unwrap().agent.kind = "claude-code".into();
        for close in [
            (|sb: &Sandbox| sb.set_status("stopped")) as fn(&Sandbox),
            |sb: &Sandbox| sb.set_status("exited"),
            |sb: &Sandbox| sb.meta.write().unwrap().network.connected = false,
            |sb: &Sandbox| sb.meta.write().unwrap().gateway.enabled = false,
        ] {
            sb.set_status("running");
            {
                let mut m = sb.meta.write().unwrap();
                m.network.connected = true;
                m.gateway.enabled = true;
            }
            close(&sb);
            let (st, v) = call(&app, &sb, "/warden/agent/hook", pre_tool_use()).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(v.pointer("/output/hookSpecificOutput/permissionDecision"), Some(&json!("deny")), "{v}");
            let (st, v) = call(&app, &sb, "/warden/mcp/check", json!({ "server": "files", "tool": "write_note" })).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(v["decision"], "block");
            assert!(crate::asks::list().iter().all(|a| a["sandbox_id"] != "sbclosed1"), "no approval card");
        }
        // Log-only reports still go through to the feature module.
        let (st, _) = call(&app, &sb, "/warden/agent/hook", json!({ "event": "SessionStart", "payload": { "source": "startup" } })).await;
        assert_eq!(st, StatusCode::OK);
        let n = app.audit.query(&warden_core::audit::Filter { sandbox: Some("sbclosed1".into()), limit: Some(100), ..Default::default() })
            .into_iter().filter(|e| e.action == "tool.session").count();
        assert_eq!(n, 1);
        // A closed sandbox of another kind gets the hook module's 403, and nothing is logged
        // as a Claude Code tool request.
        sb.meta.write().unwrap().agent.kind = "command".into();
        let before = app.audit.query(&warden_core::audit::Filter { sandbox: Some("sbclosed1".into()), limit: Some(1000), ..Default::default() })
            .into_iter().filter(|e| e.action == "tool.request").count();
        let (st, _) = call(&app, &sb, "/warden/agent/hook", pre_tool_use()).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let after = app.audit.query(&warden_core::audit::Filter { sandbox: Some("sbclosed1".into()), limit: Some(1000), ..Default::default() })
            .into_iter().filter(|e| e.action == "tool.request").count();
        assert_eq!(before, after, "no made-up Claude Code event");
    }

    #[tokio::test]
    async fn open_sandboxes_are_dispatched_normally() {
        let app = testutil::app("sbcall-open");
        let sb = testutil::sandbox(&app, "sbopen1", Default::default());
        sb.meta.write().unwrap().agent.kind = "claude-code".into();
        // Read is allowed by the default tool rules without asking.
        let (st, v) = call(&app, &sb, "/warden/agent/hook", json!({ "event": "PreToolUse", "payload": { "tool_name": "Read", "tool_input": { "file_path": "C:\\p\\a.txt" } } })).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v.pointer("/output/hookSpecificOutput/permissionDecision"), Some(&json!("allow")), "{v}");
    }
}
