//! Security test lab: runs safe, simulated attacks against a sandbox's settings in
//! a throwaway copy of that sandbox and reports which protections held.
//! OWNER: feature D (testlab). Scaffolding only; the feature fills this in.
use std::sync::Arc;

use axum::Router;
use hyper::StatusCode;
use serde_json::Value;

use crate::state::{AppRef, Sandbox};

pub fn routes() -> Router<AppRef> {
    Router::new()
}

/// Calls from inside the sandbox to `/warden/lab/<sub>` (the probe reports results).
pub async fn sb_call(_app: &AppRef, _sb: &Arc<Sandbox>, _sub: &str, _body: Value) -> (StatusCode, Value) {
    (StatusCode::NOT_FOUND, serde_json::json!({ "error": "not implemented" }))
}
