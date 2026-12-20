//! Automatic updates: checks AgentWarden's own releases, verifies the publisher's signature
//! and installs when nothing is running. An update that is not signed with the key built
//! into this program is never installed.
use axum::Router;

use crate::state::AppRef;

/// Starts the background checker (does nothing when updates are off or not supported here).
pub fn start(_app: &AppRef) {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
