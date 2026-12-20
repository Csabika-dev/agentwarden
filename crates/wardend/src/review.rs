//! Second opinion: an independent model looks at an action the person is about to be asked about. It can add a reason or refuse; it can never approve.
use axum::Router;

use crate::state::AppRef;

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
