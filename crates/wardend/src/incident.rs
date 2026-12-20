//! One-click incident report: one page that says what happened, what was blocked, what
//! changed and how to undo it, for a sandbox or a Guard mode session.
use axum::Router;

use crate::state::AppRef;

pub fn routes() -> Router<AppRef> {
    Router::new()
}
