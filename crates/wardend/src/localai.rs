//! Optional local AI (Ollama on this PC): says what a task normally needs, so Guard mode can
//! point out actions that do not fit. Nothing leaves the computer, and its answer can only
//! make Guard mode stricter, never looser.
use axum::Router;

use crate::guard::Expectation;
use crate::state::AppRef;

/// Starts working out what `task` normally needs (in the background). Cheap to call; does
/// nothing when local AI is off.
pub fn expect_in_background(_app: &AppRef, _session_key: &str, _task: &str) {}

/// The expectation for a session, once it is ready.
pub fn expectation(_session_key: &str) -> Option<Expectation> {
    None
}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
