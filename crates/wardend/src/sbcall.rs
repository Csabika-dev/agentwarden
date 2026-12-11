//! Calls from inside a sandbox to AgentWarden itself, over the sandbox's gateway
//! pipe (or its gateway port): `POST /warden/<area>/<sub>` with a JSON body.
//! The gateway authenticates the sandbox token before dispatching here, so a
//! sandbox can only ever act on itself. Each area belongs to one feature module.
use std::sync::Arc;

use hyper::StatusCode;
use serde_json::{json, Value};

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
    match area {
        "agent" => crate::agents::sb_call(app, sb, sub, v).await,
        "mcp" => crate::mcp::sb_call(app, sb, sub, v).await,
        "lab" => crate::testlab::sb_call(app, sb, sub, v).await,
        _ => (StatusCode::NOT_FOUND, json!({ "error": "unknown area" })),
    }
}
