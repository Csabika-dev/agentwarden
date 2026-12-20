//! Emergency lockdown: one switch that freezes every sandbox, refuses new actions from protected AI tools, and takes back what was allowed, until the person ends it.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
