//! Behaviour that is unusual for an AI tool in a project, learned from AgentWarden's own records. Can only make Guard mode ask more.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
