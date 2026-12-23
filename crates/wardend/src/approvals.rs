//! Human-in-the-loop approvals: the proxy parks a connection here until the
//! user allows or denies it in the dashboard (default deny after a timeout).
//!
//! Hardening:
//! - Concurrent requests for the same (sandbox, host, port) share ONE pending
//!   decision (one card), so an agent cannot flood the user with duplicates.
//! - At most [`MAX_PENDING_PER_SANDBOX`] distinct requests may wait per
//!   sandbox; past that, new ones are denied at once (one rate-limited alert).
//! - A pending request is denied as soon as the sandbox's network is
//!   disconnected / revoked / destroyed or its agent has ended, and `decide`
//!   refuses to allow a request for a sandbox that is no longer connected, or
//!   whose agent no longer runs.
//! - "Always allow" stores an exact-host rule (`=host`), never a suffix rule.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::{oneshot, watch};
use warden_core::event::{Draft, Severity};
use warden_core::policy::{exact_host_rule, Decision};

use crate::asks::Written;
use crate::state::{AppRef, Pending, Sandbox};

pub const TIMEOUT: Duration = Duration::from_secs(120);
/// Distinct (host, port) requests that may wait for an answer per sandbox.
pub const MAX_PENDING_PER_SANDBOX: usize = 8;
const FLOOD_ALERT_EVERY: Duration = Duration::from_secs(60);

/// Followers of a pending approval (same sandbox+host+port) wait on this
/// channel, keyed by the pending id; the leader publishes how it ended.
type Shared = HashMap<String, watch::Sender<Option<Result<(), String>>>>;

fn shared() -> &'static Mutex<Shared> {
    static S: OnceLock<Mutex<Shared>> = OnceLock::new();
    S.get_or_init(Default::default)
}

fn flood_alerts() -> &'static Mutex<HashMap<String, Instant>> {
    static S: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// True while the sandbox may use the network at all (source of truth is the
/// stored policy, not the watch value, which can be stale).
pub fn sandbox_live(sb: &Sandbox) -> bool {
    // [lockdown] the emergency stop cuts every sandbox off without changing its settings
    sb.meta.read().unwrap().network.connected && sb.status() != "destroyed" && !crate::lockdown::holds(sb)
}

/// Resolves when the sandbox loses network access. Subscribe BEFORE calling
/// (the sender updates the policy first, then notifies, so this is race-free).
pub async fn until_disconnected(sb: &Sandbox, rx: &mut watch::Receiver<bool>) {
    loop {
        if !sandbox_live(sb) {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Removes the pending entry and its follower channel even if the leader's
/// future is dropped; followers then see a closed channel and deny.
struct Guard<'a> {
    app: &'a AppRef,
    id: String,
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.app.approvals.lock().unwrap().remove(&self.id);
        shared().lock().unwrap().remove(&self.id);
    }
}

enum Role {
    Leader(String, oneshot::Receiver<Result<bool, String>>, Written),
    Follower(watch::Receiver<Option<Result<(), String>>>),
    Refused(usize),
}

/// Parks the caller until the user decides. `requested` is recorded only when
/// a new approval card is created (not for requests merged into an existing
/// one). Returns Err(reason) when the connection must be refused.
pub async fn ask(app: &AppRef, sandbox_id: &str, host: &str, port: u16, requested: Draft) -> Result<(), String> {
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    // [feature D] Security test-lab sandboxes never show an approval card: the lab answers at once.
    if let Some(allow) = crate::testlab::network_answer(app, sandbox_id, &host_lc) {
        app.record(requested);
        app.record(
            Draft::new("approval", "approval.decided", "daemon").sandbox(sandbox_id).resource(format!("{host_lc}:{port}")).result(if allow { "ok" } else { "denied" })
                .severity(Severity::Low).details(json!({ "allow": allow, "reason": crate::testlab::AUTO_ANSWER_REASON, "lab": true })),
        );
        return if allow { Ok(()) } else { Err(crate::testlab::AUTO_ANSWER_REASON.to_string()) };
    }
    let role = {
        let mut g = app.approvals.lock().unwrap();
        let same = g.values().find(|p| p.sandbox_id == sandbox_id && p.port == port && p.host.eq_ignore_ascii_case(&host_lc)).map(|p| p.id.clone());
        match same.and_then(|id| shared().lock().unwrap().get(&id).map(|tx| tx.subscribe())) {
            Some(rx) => Role::Follower(rx),
            None => {
                let n = g.values().filter(|p| p.sandbox_id == sandbox_id).count();
                if n >= MAX_PENDING_PER_SANDBOX {
                    Role::Refused(n)
                } else {
                    let (tx, rx) = oneshot::channel();
                    let (id, written) = (warden_core::short_id(), Written::default());
                    g.insert(
                        id.clone(),
                        Pending { id: id.clone(), sandbox_id: sandbox_id.into(), host: host_lc.clone(), port, created: warden_core::now_rfc3339(), created_at: Instant::now(), written: written.clone(), tx: Some(tx) },
                    );
                    shared().lock().unwrap().insert(id.clone(), watch::channel(None).0);
                    Role::Leader(id, rx, written)
                }
            }
        }
    };
    match role {
        Role::Refused(n) => {
            let alert = {
                let mut f = flood_alerts().lock().unwrap();
                let due = f.get(sandbox_id).map(|t| t.elapsed() >= FLOOD_ALERT_EVERY).unwrap_or(true);
                if due {
                    f.insert(sandbox_id.to_string(), Instant::now());
                }
                due
            };
            if alert {
                app.record(
                    Draft::new("approval", "approval.flood", "daemon").sandbox(sandbox_id).resource(format!("{host_lc}:{port}")).result("denied").severity(Severity::Medium)
                        .details(json!({ "pending": n, "limit": MAX_PENDING_PER_SANDBOX,
                            "message": "too many network requests are waiting for approval; further new requests are denied until the user answers the open ones" })),
                );
            }
            Err(format!("too many requests waiting for approval ({n}); denied"))
        }
        Role::Follower(mut rx) => {
            // Same sandbox+host+port already has a card: share its answer.
            let _ = tokio::time::timeout(TIMEOUT, async {
                while rx.borrow_and_update().is_none() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
            let v = rx.borrow().clone();
            v.unwrap_or_else(|| Err("nobody answered the question before it was gone".into()))
        }
        Role::Leader(id, rx, written) => {
            let _guard = Guard { app, id: id.clone() };
            app.record(requested);
            written.done();
            let sb = app.sandbox(sandbox_id);
            let mut conn = sb.as_ref().map(|s| s.connected.subscribe());
            let disconnected = async {
                match (&sb, conn.as_mut()) {
                    (Some(sb), Some(rx)) => until_disconnected(sb, rx).await,
                    _ => {}
                }
            };
            enum End {
                Decided(bool),
                Timeout,
                Disconnected,
                TakenBack(String),
            }
            let end = tokio::select! {
                // The answer first: a question that is taken back knows why, and the network
                // is cut a moment later for the same reason.
                biased;
                r = tokio::time::timeout(TIMEOUT, rx) => match r {
                    Ok(Ok(Ok(v))) => End::Decided(v),
                    Ok(Ok(Err(why))) => End::TakenBack(why),
                    Ok(Err(_)) => End::TakenBack("nobody answered the question before it was gone".into()),
                    Err(_) => End::Timeout,
                },
                _ = disconnected => End::Disconnected,
            };
            // Whoever removes the entry first owns the audit record for it.
            let removed = app.approvals.lock().unwrap().remove(&id);
            let answer: Result<(), String> = match end {
                End::Decided(true) => Ok(()),
                End::Decided(false) => Err("denied by user".into()),
                End::Timeout => Err("no answer within 120 s; denied by default".into()),
                // [lockdown] say what really cut it off
                End::Disconnected if sb.as_deref().is_some_and(crate::lockdown::holds) => Err("lockdown is on; request denied".into()),
                End::Disconnected => Err("sandbox network was disconnected; request denied".into()),
                End::TakenBack(why) => Err(why),
            };
            if let (Some(_), Err(reason)) = (&removed, &answer) {
                app.record(
                    Draft::new("approval", "approval.decided", "daemon").sandbox(sandbox_id).resource(format!("{host_lc}:{port}")).result("denied").severity(Severity::Low)
                        .details(json!({ "allow": false, "reason": reason })),
                );
            }
            if let Some(tx) = shared().lock().unwrap().remove(&id) {
                tx.send_replace(Some(answer.clone()));
            }
            answer
        }
    }
}

/// `suspicious`: the listed site this address belongs to, if it is often used to pass data to
/// strangers (null: it is on no such list, which does not make it safe).
pub fn list(app: &AppRef) -> Vec<Value> {
    let g = app.approvals.lock().unwrap();
    let mut v: Vec<Value> = g
        .values()
        .map(|p| json!({ "id": p.id, "sandbox_id": p.sandbox_id, "kind": "network", "host": p.host, "port": p.port, "created": p.created,
                        "suspicious": warden_core::policy::is_suspicious_domain(&p.host),
                        "expires_in_s": TIMEOUT.saturating_sub(p.created_at.elapsed()).as_secs() }))
        .collect();
    v.sort_by(|a, b| a["created"].as_str().cmp(&b["created"].as_str()).then(a["id"].as_str().cmp(&b["id"].as_str())));
    v
}

/// Answers one pending approval. Removes it from the list, so an answer is
/// accepted once. Returns false if no such pending approval.
pub fn decide(app: &AppRef, id: &str, allow: bool, remember: bool) -> bool {
    let Some(p) = app.approvals.lock().unwrap().remove(id) else { return false };
    p.written.wait();
    let Pending { sandbox_id: sid, host, port, tx, .. } = p;
    let sb = app.sandbox(&sid);
    // A late click must never reopen a door the user (or the analyzer) closed, and never say
    // yes for an agent that is gone: "always" would hold for the next one.
    let over = sb.as_deref().is_some_and(|sb| matches!(sb.status().as_str(), "stopped" | "exited"));
    let live = !over && sb.as_deref().map(sandbox_live).unwrap_or(false);
    let effective = allow && live;
    let mut rule = None;
    if remember && (live || !allow) {
        if let Some(sb) = &sb {
            {
                let mut m = sb.meta.write().unwrap();
                // Allow: exactly this host (not its subdomains). Block: the host
                // and its subdomains (the broader, safer direction).
                let (list, r) = if allow { (&mut m.network.allow, exact_host_rule(&host)) } else { (&mut m.network.block, host.clone()) };
                if !list.iter().any(|h| h == &r) {
                    list.push(r.clone());
                }
                rule = Some(r);
            }
            sb.save();
        }
    }
    app.record(
        Draft::new("approval", "approval.decided", "user").sandbox(&sid).resource(format!("{host}:{port}")).result(if effective { "ok" } else { "denied" })
            .details(if allow && !effective {
                let why = if over { "the agent no longer runs, so your answer was not applied" } else { "sandbox network is disconnected, revoked or destroyed; request denied" };
                json!({ "allow": false, "requested_allow": true, "remember": false, "reason": why })
            } else {
                json!({ "allow": allow, "remember": remember, "rule": rule })
            }),
    );
    if let Some(tx) = tx {
        let _ = tx.send(Ok(effective));
    }
    if rule.is_some() {
        if let Some(sb) = &sb {
            settle_by_policy(app, sb);
        }
    }
    true
}

/// After a remembered rule, answer every other pending request of that
/// sandbox the new policy now decides on its own.
fn settle_by_policy(app: &AppRef, sb: &Sandbox) {
    let policy = sb.meta.read().unwrap().network.clone();
    let settled: Vec<(Pending, bool)> = {
        let mut g = app.approvals.lock().unwrap();
        let ids: Vec<(String, bool)> = g
            .values()
            .filter(|p| p.sandbox_id == sb.id)
            .filter_map(|p| match policy.decide(&p.host) {
                Decision::Allow(_) => Some((p.id.clone(), true)),
                Decision::Deny(_) => Some((p.id.clone(), false)),
                Decision::Ask => None,
            })
            .collect();
        ids.into_iter().filter_map(|(id, a)| g.remove(&id).map(|p| (p, a))).collect()
    };
    for (mut p, allow) in settled {
        p.written.wait();
        app.record(
            Draft::new("approval", "approval.decided", "daemon").sandbox(&p.sandbox_id).resource(format!("{}:{}", p.host, p.port)).result(if allow { "ok" } else { "denied" })
                .details(json!({ "allow": allow, "reason": "answered by a remembered rule" })),
        );
        if let Some(tx) = p.tx.take() {
            let _ = tx.send(Ok(allow));
        }
    }
}

/// Takes back every open question of a sandbox (its agent was stopped or has ended, its
/// permissions were taken back, it is deleted, lockdown). Whoever waits gets a no with this
/// reason, not a "you said no". Returns how many there were.
pub fn cancel_for(app: &AppRef, sandbox_id: &str, reason: &str) -> usize {
    let gone: Vec<Pending> = {
        let mut g = app.approvals.lock().unwrap();
        let ids: Vec<String> = g.values().filter(|p| p.sandbox_id == sandbox_id).map(|p| p.id.clone()).collect();
        ids.iter().filter_map(|id| g.remove(id)).collect()
    };
    let n = gone.len();
    for mut p in gone {
        p.written.wait();
        app.record(
            Draft::new("approval", "approval.decided", "daemon").sandbox(&p.sandbox_id).resource(format!("{}:{}", p.host, p.port)).result("denied").severity(Severity::Low)
                .details(json!({ "allow": false, "reason": reason })),
        );
        if let Some(tx) = p.tx.take() {
            let _ = tx.send(Err(reason.to_string()));
        }
    }
    n
}

/// Test helpers shared with proxy.rs tests: an App and a Sandbox without
/// services, pipes or an isolation backend.
#[cfg(test)]
pub(crate) mod testutil {
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU16;
    use std::sync::{Arc, Mutex, RwLock};

    use serde_json::json;
    use tokio::sync::watch;
    use warden_core::audit::AuditLog;
    use warden_core::platform::UnsupportedIsolator;
    use warden_core::policy::NetworkPolicy;

    use crate::state::{ApiTokens, App, AppRef, Sandbox, SandboxMeta};

    pub fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wardend-{tag}-{}-{}", std::process::id(), warden_core::short_id()));
        std::fs::create_dir_all(&d).unwrap();
        crate::testdir::remove_after_test(&d);
        d
    }

    pub fn app(tag: &str) -> AppRef {
        let data = temp_dir(tag);
        let audit = AuditLog::open(&data.join("audit").join("events.jsonl"), "test").unwrap();
        Arc::new(App::new(data.clone(), ApiTokens::generate().unwrap(), audit, Arc::new(UnsupportedIsolator("test")), data.join("agent"), None).unwrap())
    }

    pub fn sandbox(app: &AppRef, id: &str, network: NetworkPolicy) -> Arc<Sandbox> {
        let dir = app.data.join("sandboxes").join(id);
        std::fs::create_dir_all(&dir).unwrap();
        let meta: SandboxMeta = serde_json::from_value(json!({
            "id": id, "name": id, "created": warden_core::now_rfc3339(), "agent": { "kind": "command" },
            "identity": { "name": id, "sid": "S-1-15-2-1" }, "workspace": dir.join("ws"), "grants": [],
            "network": network, "gateway": warden_core::policy::GatewayPolicy::default(),
            "limits": warden_core::platform::Limits::default(), "gateway_token": format!("aw-sbx-test-{id}"),
        }))
        .unwrap();
        let (tx, _) = watch::channel(meta.network.connected);
        let sb = Arc::new(Sandbox {
            id: id.into(),
            dir,
            meta: RwLock::new(meta),
            status: RwLock::new("running".into()),
            agent: Mutex::new(None),
            connected: tx,
            tasks: Mutex::new(vec![]),
            watcher: Mutex::new(None),
            proxy_port: AtomicU16::new(0),
            gateway_port: AtomicU16::new(0),
        });
        app.sandboxes.write().unwrap().insert(id.into(), sb.clone());
        sb
    }

    /// What sandbox::set_connected does (policy first, then notify).
    pub fn set_connected(sb: &Sandbox, c: bool, notify: bool) {
        sb.meta.write().unwrap().network.connected = c;
        if notify {
            sb.connected.send_replace(c);
        }
    }

    pub async fn wait_pending(app: &AppRef, n: usize) {
        for _ in 0..500 {
            if app.approvals.lock().unwrap().len() == n {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("expected {n} pending approvals, have {}", app.approvals.lock().unwrap().len());
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use warden_core::policy::NetworkPolicy;

    fn req() -> Draft {
        Draft::new("approval", "approval.requested", "proxy").sandbox("s1")
    }

    fn spawn_ask(app: &AppRef, host: &str, port: u16) -> tokio::task::JoinHandle<Result<(), String>> {
        let (app, host) = (app.clone(), host.to_string());
        tokio::spawn(async move { ask(&app, "s1", &host, port, req()).await })
    }

    #[tokio::test]
    async fn same_host_port_shares_one_card_and_remember_is_exact() {
        let app = app("appr-dedupe");
        let sb = sandbox(&app, "s1", NetworkPolicy::default());
        let a = spawn_ask(&app, "S3.amazonaws.com", 443);
        wait_pending(&app, 1).await;
        let b = spawn_ask(&app, "s3.amazonaws.com.", 443);
        let other_port = spawn_ask(&app, "s3.amazonaws.com", 80);
        wait_pending(&app, 2).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(list(&app).len(), 2, "same sandbox+host+port must be merged");
        let id = list(&app).iter().find(|v| v["port"] == 443).unwrap()["id"].as_str().unwrap().to_string();
        assert!(decide(&app, &id, true, true));
        assert!(!decide(&app, &id, true, true), "an answer is accepted once");
        assert_eq!(a.await.unwrap(), Ok(()));
        assert_eq!(b.await.unwrap(), Ok(()));
        // "Always allow" stored the exact host only and settled the other port.
        assert_eq!(sb.meta.read().unwrap().network.allow, vec!["=s3.amazonaws.com".to_string()]);
        assert_eq!(other_port.await.unwrap(), Ok(()));
        assert!(list(&app).is_empty());
        assert_eq!(sb.meta.read().unwrap().network.decide("attacker.s3.amazonaws.com"), Decision::Ask);
    }

    #[tokio::test]
    async fn a_question_says_when_the_site_is_known_for_leaks() {
        let app = app("appr-suspicious");
        let _sb = sandbox(&app, "s1", NetworkPolicy::default());
        let asks = [spawn_ask(&app, "files.transfer.sh", 443), spawn_ask(&app, "example.com", 443)];
        wait_pending(&app, 2).await;
        let of = |host: &str| list(&app).into_iter().find(|a| a["host"] == host).unwrap()["suspicious"].clone();
        assert_eq!((of("files.transfer.sh"), of("example.com")), (json!("transfer.sh"), Value::Null));
        for a in list(&app) {
            decide(&app, a["id"].as_str().unwrap(), false, false);
        }
        for a in asks {
            assert!(a.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn cap_per_sandbox_and_disconnect_denies_pending() {
        let app = app("appr-cap");
        let sb = sandbox(&app, "s1", NetworkPolicy::default());
        let waiting: Vec<_> = (0..MAX_PENDING_PER_SANDBOX).map(|i| spawn_ask(&app, &format!("h{i}.example"), 443)).collect();
        wait_pending(&app, MAX_PENDING_PER_SANDBOX).await;
        let over = ask(&app, "s1", "one-too-many.example", 443, req()).await;
        assert!(over.unwrap_err().contains("too many"));
        set_connected(&sb, false, true);
        for w in waiting {
            assert!(w.await.unwrap().is_err());
        }
        assert!(list(&app).is_empty());
    }

    #[tokio::test]
    async fn late_allow_after_disconnect_is_denied() {
        let app = app("appr-late");
        let sb = sandbox(&app, "s1", NetworkPolicy::default());
        let a = spawn_ask(&app, "exfil.example", 443);
        wait_pending(&app, 1).await;
        // Policy says disconnected but no notification arrived (stale watch).
        set_connected(&sb, false, false);
        let id = list(&app)[0]["id"].as_str().unwrap().to_string();
        assert!(decide(&app, &id, true, true));
        assert!(a.await.unwrap().is_err());
        assert!(sb.meta.read().unwrap().network.allow.is_empty(), "no rule remembered for a refused allow");
    }

    #[tokio::test]
    async fn cancel_for_denies_everything_of_one_sandbox() {
        let app = app("appr-cancel");
        let _sb = sandbox(&app, "s1", NetworkPolicy::default());
        let a = spawn_ask(&app, "a.example", 443);
        let b = spawn_ask(&app, "b.example", 443);
        wait_pending(&app, 2).await;
        let same = spawn_ask(&app, "a.example", 443); // waits for the same card
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(cancel_for(&app, "s1", "the agent was stopped"), 2);
        // Nobody said no here, and no entry says that somebody did.
        for t in [a, b, same] {
            assert_eq!(t.await.unwrap(), Err("the agent was stopped".to_string()));
        }
        let log = app.audit.query(&warden_core::audit::Filter { category: Some("approval".into()), ..Default::default() });
        let ends: Vec<_> = log.iter().filter(|e| e.action == "approval.decided").map(|e| (e.source.as_str(), e.result.as_str(), e.details["reason"].as_str().unwrap_or(""))).collect();
        assert_eq!(ends, [("daemon", "denied", "the agent was stopped"); 2]);
    }

    #[tokio::test]
    async fn a_yes_for_an_agent_that_is_gone_allows_and_remembers_nothing() {
        for (status, no) in [("stopped", false), ("exited", true)] {
            let app = app("appr-gone");
            let sb = sandbox(&app, "s1", NetworkPolicy::default());
            let a = spawn_ask(&app, "example.com", 443);
            wait_pending(&app, 1).await;
            sb.set_status(status);
            let id = list(&app)[0]["id"].as_str().unwrap().to_string();
            // "Always block" still counts: it only makes the sandbox stricter.
            assert!(decide(&app, &id, !no, true));
            assert!(a.await.unwrap().is_err());
            let net = sb.meta.read().unwrap().network.clone();
            assert_eq!((net.allow.len(), net.block.len()), (0, no as usize), "{status}");
            let e = app.audit.query(&warden_core::audit::Filter { category: Some("approval".into()), ..Default::default() }).into_iter().find(|e| e.action == "approval.decided").unwrap();
            assert_eq!((e.result.as_str(), e.details["reason"].as_str()), ("denied", (!no).then_some("the agent no longer runs, so your answer was not applied")));
        }
    }
}
