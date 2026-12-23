//! Generic human-in-the-loop approvals for things other than network connections:
//! an agent's tool call (Claude Code's Bash, Edit, ...), an MCP tool call, a
//! permission proposal. Shown in the same approval banner as network requests
//! (GET /api/approvals merges both) and answered through POST /api/approvals/{id}.
//!
//! - At most [`MAX_PENDING_PER_SANDBOX`] open asks per sandbox; more are denied at once.
//! - Unanswered asks are denied after their timeout (default deny).
//! - Terminate / revoke / destroy deny every open ask of the sandbox. A sandbox that is not
//!   running, is revoked (network cut off) or has AI access turned off cannot open new asks,
//!   and an answer that arrives after that allows nothing and saves no rule.
//! - An ask whose caller stops waiting (the sandbox closed the connection) is removed.
//! - "remember" is passed to the caller, which decides what remembering means
//!   (for example adding a per-tool rule); this module stores nothing itself.
#![allow(dead_code)] // the feature modules (agents, mcp, setup) are the callers
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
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

/// Whether a question stands in the activity record yet. It can be seen, and so answered, a moment
/// before that. The answer waits here, so the record always has the question before its answer.
#[derive(Clone, Default)]
pub struct Written(Arc<(Mutex<bool>, Condvar)>);

impl Written {
    pub fn done(&self) {
        *self.0 .0.lock().unwrap() = true;
        self.0 .1.notify_all();
    }

    /// Not for ever: a record that cannot be written must not hold an answer back.
    pub fn wait(&self) {
        let _ = self.0 .1.wait_timeout_while(self.0 .0.lock().unwrap(), Duration::from_secs(3), |done| !*done);
    }
}

struct Pending {
    spec: AskSpec,
    /// [Guard mode] The opinions the question carries, `{source, key}` (see `ask_advised`).
    advice: Vec<Value>,
    /// [Guard mode] How long a yes holds: "once", "task" or "session".
    scope: Option<&'static str>,
    created: String,
    created_at: Instant,
    written: Written,
    tx: Option<oneshot::Sender<(bool, bool)>>,
}

fn store() -> &'static Mutex<HashMap<String, Pending>> {
    static S: OnceLock<Mutex<HashMap<String, Pending>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Why a sandbox may not raise a new ask, or have an open one allowed: it no longer exists,
/// its agent is not running, it was revoked (its network is cut off), or its AI access is
/// turned off. None if it may.
pub fn closed_reason(app: &AppRef, sandbox_id: &str) -> Option<&'static str> {
    // [lockdown] nobody is asked, and no answer counts, while the emergency stop is on
    if crate::lockdown::is_on(app) {
        return Some("lockdown is on");
    }
    // [Guard mode] A question about an AI tool outside any sandbox ("guard:<session key>"):
    // there is no sandbox whose state could close it.
    if sandbox_id.starts_with("guard:") {
        return None;
    }
    let Some(sb) = app.sandbox(sandbox_id) else { return Some("the sandbox no longer exists") };
    if !matches!(sb.status().as_str(), "running" | "paused") {
        return Some("the sandbox is not running");
    }
    let m = sb.meta.read().unwrap();
    if !m.network.connected {
        return Some("the sandbox's access was revoked or its network was cut off");
    }
    if !m.gateway.enabled {
        return Some("AI access is turned off for this sandbox");
    }
    None
}

/// Removes the ask from the store if the waiting caller goes away (for example the sandbox
/// closed the connection, so the request future was dropped). Without it the card would stay
/// on screen forever and count against the per-sandbox limit.
struct PendingGuard<'a> {
    app: &'a AppRef,
    id: String,
    spec: &'a AskSpec,
    armed: bool,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if store().lock().unwrap().remove(&self.id).is_some() {
            self.app.record(Draft::new("approval", "approval.decided", "daemon").sandbox(&self.spec.sandbox_id).resource(self.spec.resource.clone()).result("denied").severity(Severity::Low)
                .details(json!({ "id": self.id, "kind": self.spec.kind, "allow": false, "reason": "the request was withdrawn (the sandbox stopped waiting for the answer)" })));
        }
    }
}

/// Asks the user and waits for the answer (deny on timeout or cancellation).
pub async fn ask(app: &AppRef, spec: AskSpec) -> Answer {
    ask_advised(app, spec, vec![], None).await
}

/// [Guard mode] `ask`, and the card also lists which advisers' opinions (`source`, `key`)
/// the question carries, so the dashboard can offer what fits one (the supply chain part's
/// "not trusted" mark: "Trust this project again"), and how long a yes to it holds. Only fixed
/// words from AgentWarden's own parts, never text from a tool.
pub async fn ask_advised(app: &AppRef, spec: AskSpec, advice: Vec<(String, String)>, scope: Option<&'static str>) -> Answer {
    let advice: Vec<Value> = advice.into_iter().take(16).map(|(source, key)| json!({ "source": source, "key": key })).collect();
    // [feature D] Security test-lab sandboxes never show an approval card: denied at once.
    if crate::testlab::is_lab(&spec.sandbox_id) {
        crate::testlab::record_auto_denied_ask(app, &spec.sandbox_id, &spec.kind, &spec.resource, &spec.title);
        return Answer { allow: false, remember: false, by_user: false };
    }
    // A revoked, stopped or AI-disabled sandbox does not get to show approval cards.
    if let Some(why) = closed_reason(app, &spec.sandbox_id) {
        app.record(Draft::new("approval", "approval.decided", "daemon").sandbox(&spec.sandbox_id).resource(spec.resource.clone()).result("denied").severity(Severity::Low)
            .details(json!({ "kind": spec.kind, "title": spec.title, "allow": false, "reason": format!("it was not shown to you because {why}") })));
        return Answer { allow: false, remember: false, by_user: false };
    }
    let id = format!("ask-{}", warden_core::short_id());
    let (tx, rx) = oneshot::channel();
    let written = Written::default();
    {
        let mut g = store().lock().unwrap();
        let open = g.values().filter(|p| p.spec.sandbox_id == spec.sandbox_id).count();
        if open >= MAX_PENDING_PER_SANDBOX {
            drop(g);
            app.record(Draft::new("approval", "approval.flood", "daemon").sandbox(&spec.sandbox_id).resource(spec.resource.clone()).result("denied").severity(Severity::Medium)
                .details(json!({ "kind": spec.kind, "pending": open, "limit": MAX_PENDING_PER_SANDBOX, "message": "too many requests are waiting for approval; this one was denied" })));
            return Answer { allow: false, remember: false, by_user: false };
        }
        g.insert(id.clone(), Pending { spec: spec.clone(), advice, scope, created: warden_core::now_rfc3339(), created_at: Instant::now(), written: written.clone(), tx: Some(tx) });
    }
    let mut guard = PendingGuard { app, id: id.clone(), spec: &spec, armed: true };
    app.record(Draft::new("approval", "approval.requested", "daemon").sandbox(&spec.sandbox_id).resource(spec.resource.clone()).result("pending").severity(Severity::Medium)
        .details(json!({ "id": id, "kind": spec.kind, "title": spec.title, "detail": clip(&spec.detail, 2000) })));
    written.done();
    let res = tokio::time::timeout(spec.timeout, rx).await;
    guard.armed = false;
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
/// `kind_label`, `can_remember`, `advice` (`[{source, key}]`, empty but for Guard mode) and
/// `scope` ("once", "task" or "session", null but for Guard mode).
pub fn list() -> Vec<Value> {
    let g = store().lock().unwrap();
    g.iter()
        .map(|(id, p)| json!({
            "id": id, "sandbox_id": p.spec.sandbox_id, "kind": p.spec.kind, "title": p.spec.title,
            "detail": clip(&p.spec.detail, 4000), "kind_label": p.spec.kind_label, "can_remember": p.spec.can_remember, "advice": p.advice, "scope": p.scope,
            "created": p.created, "expires_in_s": p.spec.timeout.saturating_sub(p.created_at.elapsed()).as_secs(),
        }))
        .collect()
}

/// Answers an open ask. False if there is no such ask (expired or already answered).
pub fn decide(app: &AppRef, id: &str, allow: bool, remember: bool) -> bool {
    let Some(mut p) = store().lock().unwrap().remove(id) else { return false };
    p.written.wait();
    // An answer that arrives after the sandbox was revoked or stopped allows nothing and
    // saves no rule (the same rule as network approvals).
    let closed = if crate::testlab::is_lab(&p.spec.sandbox_id) { None } else { closed_reason(app, &p.spec.sandbox_id) };
    let effective = allow && closed.is_none();
    let remember = remember && p.spec.can_remember && closed.is_none();
    let reason = closed.map(|why| format!("{why}, so your answer was not applied"));
    app.record(Draft::new("approval", "approval.decided", if closed.is_some() { "daemon" } else { "user" }).sandbox(&p.spec.sandbox_id).resource(p.spec.resource.clone())
        .result(if effective { "ok" } else { "denied" })
        .details(json!({ "id": id, "kind": p.spec.kind, "allow": effective, "remember": remember, "reason": reason, "user_allowed": allow })));
    if let Some(tx) = p.tx.take() {
        let _ = tx.send((effective, remember));
    }
    true
}

/// Takes back every open ask of a sandbox: whoever waits gets a no that nobody gave
/// (`by_user` is false). Returns how many there were.
pub fn cancel_for(app: &AppRef, sandbox_id: &str, reason: &str) -> usize {
    let gone: Vec<(String, Pending)> = {
        let mut g = store().lock().unwrap();
        let ids: Vec<String> = g.iter().filter(|(_, p)| p.spec.sandbox_id == sandbox_id).map(|(k, _)| k.clone()).collect();
        ids.into_iter().filter_map(|k| g.remove(&k).map(|p| (k, p))).collect()
    };
    let n = gone.len();
    for (id, mut p) in gone {
        p.written.wait();
        app.record(Draft::new("approval", "approval.decided", "daemon").sandbox(sandbox_id).resource(p.spec.resource.clone()).result("denied").severity(Severity::Low)
            .details(json!({ "id": id, "kind": p.spec.kind, "allow": false, "reason": reason })));
        drop(p.tx.take());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::testutil;

    fn spec(sid: &str) -> AskSpec {
        AskSpec {
            sandbox_id: sid.into(), kind: "tool".into(), title: "run a command: ls".into(), detail: String::new(),
            kind_label: "test".into(), can_remember: true, timeout: Duration::from_secs(60), resource: "Bash: ls".into(),
        }
    }

    fn open_for(sid: &str) -> Vec<Value> {
        list().into_iter().filter(|a| a["sandbox_id"] == sid).collect()
    }

    async fn wait_for_card(sid: &str) -> String {
        loop {
            if let Some(a) = open_for(sid).first() {
                return a["id"].as_str().unwrap().to_string();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn a_guard_question_lists_the_advice_it_carries() {
        let app = testutil::app("asks-advice");
        let sid = "guard:advicekey1";
        let a2 = app.clone();
        let t = tokio::spawn(async move { ask_advised(&a2, spec(sid), vec![("chain".into(), "untrusted:upload".into())], Some("session")).await });
        let id = wait_for_card(sid).await;
        assert_eq!(open_for(sid)[0]["advice"], json!([{ "source": "chain", "key": "untrusted:upload" }]));
        assert_eq!(open_for(sid)[0]["scope"], "session");
        assert!(decide(&app, &id, false, false));
        assert!(!t.await.unwrap().allow);
        // A question without opinions says so with an empty list.
        testutil::sandbox(&app, "askadv2", Default::default());
        let a3 = app.clone();
        let t = tokio::spawn(async move { ask(&a3, spec("askadv2")).await });
        let id = wait_for_card("askadv2").await;
        assert_eq!((&open_for("askadv2")[0]["advice"], &open_for("askadv2")[0]["scope"]), (&json!([]), &Value::Null));
        assert!(decide(&app, &id, false, false));
        t.await.unwrap();
    }

    /// A question can be seen, and answered, a moment before it stands in the record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_record_has_a_question_before_its_answer() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let app = testutil::app("asks-order");
        testutil::sandbox(&app, "askorder1", Default::default());
        let over = Arc::new(AtomicBool::new(false));
        // Says yes to everything the moment it can be seen, in both lists.
        let (a2, o2) = (app.clone(), over.clone());
        let fast = std::thread::spawn(move || {
            while !o2.load(Ordering::Relaxed) {
                for a in open_for("askorder1") {
                    decide(&a2, a["id"].as_str().unwrap(), true, false);
                }
                for a in crate::approvals::list(&a2) {
                    crate::approvals::decide(&a2, a["id"].as_str().unwrap(), true, false);
                }
            }
        });
        for n in 0..100 {
            assert!(ask(&app, spec("askorder1")).await.allow);
            let site = format!("n{n}.example");
            let asked = Draft::new("approval", "approval.requested", "proxy").sandbox("askorder1").resource(format!("{site}:443"));
            assert_eq!(crate::approvals::ask(&app, "askorder1", &site, 443, asked).await, Ok(()));
        }
        over.store(true, Ordering::Relaxed);
        fast.join().unwrap();
        let mut all = app.audit.query(&warden_core::audit::Filter { sandbox: Some("askorder1".into()), category: Some("approval".into()), limit: Some(1000), ..Default::default() });
        all.sort_by_key(|e| e.seq);
        assert_eq!(all.len(), 400);
        for pair in all.chunks(2) {
            assert_eq!([&*pair[0].action, &*pair[1].action], ["approval.requested", "approval.decided"], "record {}", pair[0].seq);
        }
    }

    #[tokio::test]
    async fn a_dropped_waiter_removes_its_card() {
        let app = testutil::app("asks-drop");
        testutil::sandbox(&app, "askdrop1", Default::default());
        let a2 = app.clone();
        let t = tokio::spawn(async move { ask(&a2, spec("askdrop1")).await });
        let id = wait_for_card("askdrop1").await;
        // The sandbox closes the connection: the request future is dropped.
        t.abort();
        let _ = t.await;
        assert!(open_for("askdrop1").is_empty(), "card removed");
        assert!(!decide(&app, &id, true, true), "nothing left to answer");
        let ev = app.audit.query(&warden_core::audit::Filter { sandbox: Some("askdrop1".into()), limit: Some(50), ..Default::default() });
        assert!(ev.iter().any(|e| e.action == "approval.decided" && e.details["reason"].as_str().unwrap_or("").contains("withdrawn")));
        // The slot is free again: MAX_PENDING_PER_SANDBOX withdrawn asks do not block new ones.
        for _ in 0..MAX_PENDING_PER_SANDBOX {
            let a2 = app.clone();
            let t = tokio::spawn(async move { ask(&a2, spec("askdrop1")).await });
            wait_for_card("askdrop1").await;
            t.abort();
            let _ = t.await;
        }
        let a2 = app.clone();
        let t = tokio::spawn(async move { ask(&a2, spec("askdrop1")).await });
        let id = wait_for_card("askdrop1").await;
        assert!(decide(&app, &id, true, false));
        assert_eq!(t.await.unwrap(), Answer { allow: true, remember: false, by_user: true });
    }

    #[tokio::test]
    async fn closed_sandboxes_cannot_ask_or_be_allowed() {
        let app = testutil::app("asks-closed");
        let sb = testutil::sandbox(&app, "askclosed1", Default::default());
        // Revoked: asked nothing, denied at once.
        sb.meta.write().unwrap().network.connected = false;
        assert_eq!(ask(&app, spec("askclosed1")).await, Answer { allow: false, remember: false, by_user: false });
        assert!(open_for("askclosed1").is_empty());
        sb.meta.write().unwrap().network.connected = true;
        sb.set_status("stopped");
        assert!(!ask(&app, spec("askclosed1")).await.allow);
        sb.set_status("running");
        // An answer that arrives after the revoke allows nothing and remembers nothing.
        let a2 = app.clone();
        let t = tokio::spawn(async move { ask(&a2, spec("askclosed1")).await });
        let id = wait_for_card("askclosed1").await;
        sb.meta.write().unwrap().gateway.enabled = false;
        assert!(decide(&app, &id, true, true));
        assert_eq!(t.await.unwrap(), Answer { allow: false, remember: false, by_user: true });
        assert!(closed_reason(&app, "no-such-sandbox").is_some());
    }
}
