//! Trust scores for AI tools, Guard mode sessions, sandboxes and MCP servers, worked out
//! from the audit log. A low score makes Guard mode ask more often; a high score never
//! makes it ask less than the user's profile says.
use axum::Router;

use crate::state::AppRef;

/// Whether the subject's score is "risky" right now. Guard mode then asks about risky
/// actions it would otherwise allow. Cheap (cached); never blocks on the audit log.
pub fn is_risky(_kind: &str, _id: &str) -> bool {
    false
}

pub fn routes() -> Router<AppRef> {
    Router::new()
}
