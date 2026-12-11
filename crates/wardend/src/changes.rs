//! What the agent changed, and Undo: an automatic checkpoint before every run of
//! the workspace and every folder the agent may write, a per-file change list with
//! text diffs, restore one file or everything, and export as a patch.
//! OWNER: feature C (changes). Scaffolding only; the feature fills this in.
use std::sync::Arc;

use anyhow::Result;
use axum::Router;
use serde::{Deserialize, Serialize};

use crate::state::{AppRef, Sandbox};

/// Checkpoint bookkeeping stored with the sandbox.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChangesMeta {}

pub fn routes() -> Router<AppRef> {
    Router::new()
}

/// Called by sandbox::start right before the agent is launched.
pub fn before_start(_app: &AppRef, _sb: &Arc<Sandbox>) -> Result<()> {
    Ok(())
}
