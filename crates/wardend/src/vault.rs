//! Credential protection: finds keys lying in plain text, keeps a record of which session saw which key, and hides keys in what an AI tool reads where the tool allows it.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
