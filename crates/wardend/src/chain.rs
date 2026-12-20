//! Supply chain check: reads (never runs) the MCP servers, skills, hooks and rules files that AI tools load, and reports what is risky.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
