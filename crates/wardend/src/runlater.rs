//! Files that run later or change what AI tools may do: git hooks and settings, install scripts, editor tasks, the tools' own permission files. Asks before an AI tool changes one.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
