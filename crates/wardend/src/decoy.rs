//! Decoy keys: fake credentials that nothing honest ever uses. When one is opened through a tool or its value shows up in a command, a prompt or a request, the agent is stopped.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
