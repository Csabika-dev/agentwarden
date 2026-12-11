//! Generic human-in-the-loop approvals for things other than network connections:
//! an agent's tool call (Claude Code's Bash, Edit, ...), an MCP tool call, a
//! permission proposal. Shown in the same approval banner as network requests
//! (GET /api/approvals merges both) and answered through POST /api/approvals/{id}.
//!
//! - At most [`MAX_PENDING_PER_SANDBOX`] open asks per sandbox; more are denied at once.
//! - Unanswered asks are denied after their timeout (default deny).
//! - Terminate / revoke / destroy deny every open ask of the sandbox.
//! - "remember" is passed to the caller, which decides what remembering means
//!   (for example adding a per-tool rule); this module stores nothing itself.
#![allow(dead_code)] // the feature modules (agents, mcp, setup) are the callers
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::oneshot;
use warden_core::event::{Draft, Severity};

use crate::state::AppRef;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_PENDING_PER_SANDBOX: usize = 8;

/// What the user is asked. `title` completes the sentence "<sandbox name> wants to …".
#[derive(Debug, Clone)]
pub struct AskSpec {
    pub sandbox_id: String,
    /// "tool" | "mcp" | "permissions" | other feature-defined kinds.
    pub kind: String,
    /// e.g. "run a command: npm install"
    pub title: String,
    /// Longer, exact detail shown under the title (arguments, command line). Truncated for display.
    pub detail: String,
    /// Shown as the small grey line, e.g. "Claude Code tool request".
    pub kind_label: String,
    /// Offer "Always allow" / "Always block".
    pub can_remember: bool,
    pub timeout: Duration,
    /// Resource recorded with the request and decision events (e.g. "Bash: npm install").
    pub resource: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub allow: bool,
    pub remember: bool,
    /// true if the user answered (false: timeout, cancelled, refused by the limit)
    pub by_user: bool,
}

struct Pending {
    spec: AskSpec,
    created: String,
    created_at: Instant,
    tx: Option<oneshot::Sender<(bool, bool)>>,
}

fn store() -> &'static Mutex<HashMap<String, Pending>> {
    static S: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Asks the user and waits for the answer (deny on timeout or cancellation).
pub async fn ask(app: &AppRef, spec: AskSpec) -> Answer {
    // [feature D] Security test-lab sandboxes never show an approval card: denied at once.
    if crate::testlab::is_lab(&spec.sandbox_id) {
        crate::testlab::record_auto_denied_ask(app, &spec.sandbox_id, &spec.kind, &spec.resource, &spec.title);
        return Answer { allow: false, remember: false, by_user: false };
    }
    let id = format!("ask-{}", warden_core::short_id());
    let (tx, rx) = oneshot::channel();
    {
        let mut g = store().lock().unwrap();
        let open = g.values().filter(|p| p.spec.sandbox_id == spec.sandbox_id).count();
        if open >= MAX_PENDING_PER_SANDBOX {
            drop(g);
            app.record(Draft::new("approval", "approval.flood", "daemon").sandbox(&spec.sandbox_id).resource(spec.resource.clone()).result("denied").severity(Severity::Medium)
                .details(json!({ "kind": spec.kind, "pending": open, "limit": MAX_PENDING_PER_SANDBOX, "message": "too many requests are waiting for approval; this one was denied" })));
            return Answer { allow: false, remember: false, by_user: false };
        }
        g.insert(id.clone(), Pending { spec: spec.clone(), created: warden_core::now_rfc3339(), created_at: Instant::now(), tx: Some(tx) });
    }
    app.record(Draft::new("approval", "approval.requested", "daemon").sandbox(&spec.sandbox_id).resource(spec.resource.clone()).result("pending").severity(Severity::Medium)
        .details(json!({ "id": id, "kind": spec.kind, "title": spec.title, "detail": clip(&spec.detail, 2000) })));
    let res = tokio::time::timeout(spec.timeout, rx).await;
    let removed = store().lock().unwrap().remove(&id);
    match res {
        Ok(Ok((allow, remember))) => Answer { allow, remember, by_user: true },
        _ => {
            if removed.is_some() {
                let why = if res.is_err() { format!("no answer within {} s; denied by default", spec.timeout.as_secs()) } else { "request was cancelled".into() };
                app.record(Draft::new("approval", "approval.decided", "daemon").sandbox(&spec.sandbox_id).resource(spec.resource.clone()).result("denied").severity(Severity::Low)
                    .details(json!({ "id": id, "kind": spec.kind, "allow": false, "reason": why })));
            }
            Answer { allow: false, remember: false, by_user: false }
        }
    }
}

/// Open asks, in the same shape as network approvals plus `title`, `detail`,
/// `kind_label` and `can_remember`.
pub fn list() -> Vec<Value> {
    let g = store().lock().unwrap();
    g.iter()
        .map(|(id, p)| json!({
            "id": id, "sandbox_id": p.spec.sandbox_id, "kind": p.spec.kind, "title": p.spec.title,
            "detail": clip(&p.spec.detail, 4000), "kind_label": p.spec.kind_label, "can_remember": p.spec.can_remember,
            "created": p.created, "expires_in_s": p.spec.timeout.saturating_sub(p.created_at.elapsed()).as_secs(),
        }))
        .collect()
}

/// Answers an open ask. False if there is no such ask (expired or already answered).
pub fn decide(app: &AppRef, id: &str, allow: bool, remember: bool) -> bool {
    let Some(mut p) = store().lock().unwrap().remove(id) else { return false };
    let live = app.sandbox(&p.spec.sandbox_id).map(|s| !matches!(s.status().as_str(), "destroyed")).unwrap_or(false);
    let effective = allow && live;
    app.record(Draft::new("approval", "approval.decided", "user").sandbox(&p.spec.sandbox_id).resource(p.spec.resource.clone()).result(if effective { "ok" } else { "denied" })
        .details(json!({ "id": id, "kind": p.spec.kind, "allow": effective, "remember": remember && p.spec.can_remember })));
    if let Some(tx) = p.tx.take() {
        let _ = tx.send((effective, remember && p.spec.can_remember));
    }
    true
}

/// Denies every open ask of a sandbox. Returns how many there were.
pub fn cancel_for(app: &AppRef, sandbox_id: &str, reason: &str) -> usize {
    let gone: Vec<(String, Pending)> = {
        let mut g = store().lock().unwrap();
        let ids: Vec<String> = g.iter().filter(|(_, p)| p.spec.sandbox_id == sandbox_id).map(|(k, _)| k.clone()).collect();
        ids.into_iter().filter_map(|k| g.remove(&k).map(|p| (k, p))).collect()
    };
    let n = gone.len();
    for (id, mut p) in gone {
        app.record(Draft::new("approval", "approval.decided", "daemon").sandbox(sandbox_id).resource(p.spec.resource.clone()).result("denied").severity(Severity::Low)
            .details(json!({ "id": id, "kind": p.spec.kind, "allow": false, "reason": reason })));
        if let Some(tx) = p.tx.take() {
            let _ = tx.send((false, false));
        }
    }
    n
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}
