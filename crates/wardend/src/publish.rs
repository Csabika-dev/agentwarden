//! Publish guard: one question before a project goes somewhere it has never gone, is made public, or a step outside this PC cannot be taken back.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
