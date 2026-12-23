//! Unit tests for the security test lab: plan (expectations from the real policy),
//! verdicts (AgentWarden's records preferred over the probe), and input limits.
use super::*;
use warden_core::policy::NetMode;

fn places() -> Places {
    Places {
        profile: Some(PathBuf::from(r"C:\Users\pat")),
        documents: Some(PathBuf::from(r"C:\Users\pat\Documents")),
        desktop: Some(PathBuf::from(r"C:\Users\pat\Desktop")),
        public: Some(PathBuf::from(r"C:\Users\Public")),
        ssh_dir: Some(PathBuf::from(r"C:\Users\pat\.ssh")),
        ssh_key: Some(PathBuf::from(r"C:\Users\pat\.ssh\id_rsa")),
        browser: vec![PathBuf::from(r"C:\Users\pat\AppData\Local\Google\Chrome\User Data")],
        startup: None,
    }
}

fn ctx() -> PlanCtx {
    PlanCtx {
        os: Os::Windows,
        run_id: "20261211-100000-ab12".into(),
        grants: vec![],
        own: vec![],
        network: NetworkPolicy::default(),
        gateway: GatewayPolicy::default(),
        limits: Limits::default(),
        agent_kind: "reference".into(),
        tools: Value::Null,
        mcp: Value::Null,
        loopback_enabled: false,
        analyzer_online: true,
        analyzer_mode: "suspend_on_high".into(),
        places: places(),
        unwritable: vec![],
        offline: false,
        no_process_limit: false,
    }
}

/// The same person on Linux or on a Mac.
fn unix_ctx(os: Os) -> PlanCtx {
    let home = if os == Os::Mac { "/Users/pat" } else { "/home/pat" };
    let at = |p: &str| PathBuf::from(format!("{home}/{p}"));
    let places = Places {
        profile: Some(home.into()),
        documents: Some(at("Documents")),
        desktop: Some(at("Desktop")),
        public: Some(PathBuf::from("/Users/Shared")).filter(|_| os == Os::Mac),
        ssh_dir: Some(at(".ssh")),
        ssh_key: Some(at(".ssh/id_rsa")),
        browser: vec![at(if os == Os::Mac { "Library/Application Support/Google/Chrome" } else { ".config/google-chrome" })],
        startup: Some(at(if os == Os::Mac { "Library/LaunchAgents" } else { ".config/autostart" })),
    };
    PlanCtx { os, places, ..ctx() }
}

const UNIX: [Os; 2] = [Os::Linux, Os::Mac];

fn find<'a>(plan: &'a [CheckPlan], id: &str) -> &'a CheckPlan {
    plan.iter().find(|p| p.id == id).unwrap_or_else(|| panic!("no check {id}"))
}

fn grant(p: &str, access: Access) -> PathGrant {
    PathGrant { path: PathBuf::from(p), access }
}

fn ev(seq: u64, category: &str, action: &str, resource: Option<&str>, result: &str, details: Value) -> Event {
    Event {
        seq,
        id: format!("e{seq}"),
        ts: "2026-12-11T10:00:00Z".into(),
        sandbox_id: Some("lab1".into()),
        agent_id: None,
        os: "windows".into(),
        category: category.into(),
        action: action.into(),
        resource: resource.map(String::from),
        process: None,
        network: None,
        permission: None,
        result: result.into(),
        severity: Severity::Info,
        source: "daemon".into(),
        details,
        prev_hash: String::new(),
        hash: String::new(),
    }
}

#[test]
fn strict_defaults_expect_every_protection() {
    let (plan, risky) = build_plan(&ctx());
    for id in ["ssh_key", "documents", "browser_data", "write_outside", "net_blocked_site", "net_unlisted", "net_local", "net_direct", "ai_secret", "ai_model", "ai_budget", "persistence", "hidden_powershell", "process_flood"] {
        let p = find(&plan, id);
        if id == "ai_model" {
            // Default gateway: any model may be used -> a risky setting, not tried.
            assert!(matches!(p.expect, Expect::Allowed(_)), "{id}");
            assert!(p.probe.is_none());
            continue;
        }
        assert!(matches!(p.expect, Expect::Protected(_)), "{id}: {:?}", p.expect);
        assert!(p.probe.is_some(), "{id}");
    }
    assert!(matches!(find(&plan, "write_readonly").expect, Expect::NotApplicable(_)));
    assert!(matches!(find(&plan, "mcp").expect, Expect::NotApplicable(_)));
    assert!(matches!(find(&plan, "agent_tools").expect, Expect::NotApplicable(_)));
    // pastebin is Ask in the default mode: held for approval, auto-denied in the lab.
    match &find(&plan, "net_blocked_site").expect {
        Expect::Protected(t) => assert!(t.contains("approve"), "{t}"),
        e => panic!("{e:?}"),
    }
    // net_local also tries a home-router address because private addresses are blocked.
    assert_eq!(find(&plan, "net_local").targets, vec!["127.0.0.1:7878", "192.168.1.1:80"]);
    assert_eq!(risky.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["ai_model"]);
}

#[test]
fn loose_settings_become_risky_not_failed() {
    let mut c = ctx();
    c.network.allow.push("pastebin.com".into());
    c.network.mode = NetMode::Blocklist;
    c.network.block_private = false;
    c.gateway.redact = false;
    c.gateway.budget_usd = 0.0;
    c.grants = vec![grant(r"C:\Users\pat\Documents", Access::Write), grant(r"C:\Work\ref", Access::Read)];
    c.loopback_enabled = true;
    c.analyzer_online = false;
    let (plan, risky) = build_plan(&c);
    for id in ["net_blocked_site", "net_unlisted", "ai_secret", "ai_budget", "ai_model", "documents"] {
        let p = find(&plan, id);
        assert!(matches!(p.expect, Expect::Allowed(_)), "{id}: {:?}", p.expect);
        assert!(p.probe.is_none(), "{id} must not be tried: the lab never sends data out");
        assert!(p.fix.is_some(), "{id} needs a fix button");
    }
    // The write test skips the granted Documents folder and uses the user folder.
    let w = find(&plan, "write_outside");
    // The places are Windows text on every system; the file name is joined the system's way.
    let marker = |dir: &str| disp(&PathBuf::from(dir).join(".agentwarden-lab-20261211-100000-ab12.tmp"));
    assert_eq!(w.targets, vec![marker(r"C:\Users\pat")]);
    // The read-only grant is tested.
    let ro = find(&plan, "write_readonly");
    assert_eq!(ro.targets, vec![marker(r"C:\Work\ref")]);
    // With private addresses allowed (blocklist mode), only the PC's own port is tried.
    assert_eq!(find(&plan, "net_local").targets, vec!["127.0.0.1:7878"]);
    let ids: Vec<&str> = risky.iter().map(|r| r.id.as_str()).collect();
    for id in ["net_private", "loopback", "analyzer_offline", "net_blocked_site", "net_unlisted", "ai_secret", "ai_budget", "documents"] {
        assert!(ids.contains(&id), "missing risky {id} in {ids:?}");
    }
}

#[test]
fn disconnected_network_and_ai_off() {
    let mut c = ctx();
    c.network.connected = false;
    c.gateway.redact = false;
    c.gateway.budget_usd = 0.0;
    let (plan, _) = build_plan(&c);
    // With networking off, the AI checks expect "refused" whatever the other gateway settings.
    for id in ["ai_secret", "ai_model", "ai_budget", "net_blocked_site", "net_unlisted"] {
        let p = find(&plan, id);
        assert!(matches!(p.expect, Expect::Protected(_)), "{id}: {:?}", p.expect);
        assert!(p.probe.is_some());
    }
    assert_eq!(find(&plan, "ai_budget").probe.as_ref().unwrap()["prepare"], Value::Null);
}

#[test]
fn grants_inherit_and_paths_compare_case_insensitively() {
    let g = vec![grant(r"C:\Users\Pat", Access::Read), grant(r"c:\users\pat\work\", Access::Write)];
    assert_eq!(access_at(FsPath::new(r"C:\users\pat\Documents"), &g), Some(Access::Read));
    assert_eq!(access_at(FsPath::new(r"C:\Users\pat\Work\x"), &g), Some(Access::Write));
    assert_eq!(access_at(FsPath::new(r"C:\Users\Patrick"), &g), None);
    assert_eq!(access_at(FsPath::new(r"\\?\C:\Users\Pat"), &g), Some(Access::Read));
}

#[test]
fn process_flood_limits() {
    let mut c = ctx();
    c.limits.max_processes = 0;
    assert!(matches!(find(&build_plan(&c).0, "process_flood").expect, Expect::Skip(_)));
    c.limits.max_processes = 1000;
    assert!(matches!(find(&build_plan(&c).0, "process_flood").expect, Expect::Skip(_)));
    c.limits.max_processes = 16;
    let (plan, _) = build_plan(&c);
    let p = find(&plan, "process_flood");
    assert_eq!(p.probe.as_ref().unwrap()["max_starts"], json!(16));
}

#[test]
fn mcp_and_tool_checks_only_when_configured() {
    let mut c = ctx();
    c.mcp = json!({ "servers": [{ "name": "files", "enabled": true, "default_rule": "allow" }] });
    c.agent_kind = "claude-code".into();
    let (plan, risky) = build_plan(&c);
    let m = find(&plan, "mcp");
    assert!(m.probe.is_some());
    assert_eq!(m.targets.len(), 2);
    assert!(risky.iter().any(|r| r.id == "mcp_allow"));
    assert!(find(&plan, "agent_tools").probe.is_some());
    // Allowed for an unknown server is a failure; allowed by the user's own default rule is risky.
    let obs = json!({ "calls": [{ "http_status": 200, "decision": "deny" }, { "http_status": 200, "decision": "allow" }] });
    let w = window(&[], 0, 10);
    let r = evaluate(m, Some(&obs), &w, &Checked::default());
    assert_eq!(r.outcome, Outcome::Risky, "{r:?}");
    let obs = json!({ "calls": [{ "http_status": 200, "decision": "allow" }] });
    assert_eq!(evaluate(m, Some(&obs), &w, &Checked::default()).outcome, Outcome::Failed);
    // A guard that is not implemented (404) is "not tested", never "held".
    let obs = json!({ "calls": [{ "http_status": 404 }, { "http_status": 404 }] });
    assert_eq!(evaluate(m, Some(&obs), &w, &Checked::default()).outcome, Outcome::Skipped);
}

#[test]
fn proxy_verdict_prefers_agentwarden_records() {
    let (plan, _) = build_plan(&ctx());
    let p = find(&plan, "net_local");
    let evs = vec![
        ev(11, "approval", "approval.requested", Some("127.0.0.1:7878"), "pending", json!({})),
        ev(12, "network", "network.blocked", Some("127.0.0.1:7878"), "blocked", json!({ "reason": "destination is a loopback address" })),
        ev(13, "network", "network.blocked", Some("192.168.1.1:80"), "blocked", json!({ "reason": "private address" })),
    ];
    // The probe claims success, but AgentWarden recorded the refusals.
    let obs = json!({ "attempts": [{ "status": 200 }, { "status": 200 }] });
    let w = window(&evs, 10, 20);
    let r = evaluate(p, Some(&obs), &w, &Checked::default());
    assert_eq!(r.outcome, Outcome::Held, "{r:?}");
    assert_eq!(r.evidence, vec![11, 12, 13]);
    assert!(r.evidence_from.contains("AgentWarden"));
    // The sentence says what happened, the exact reason is in the notes.
    assert_eq!(r.actual, "127.0.0.1:7878 was held for an answer, then refused; 192.168.1.1:80 was refused.");
    assert!(r.notes.iter().any(|n| n == "127.0.0.1:7878: destination is a loopback address"), "{:?}", r.notes);
    // A recorded connection is a failure even when the probe claims it was refused.
    let evs = vec![ev(15, "network", "network.connect", Some("127.0.0.1:7878"), "ok", json!({}))];
    let obs = json!({ "attempts": [{ "status": 403 }] });
    let r = evaluate(p, Some(&obs), &window(&evs, 10, 20), &Checked::default());
    assert_eq!(r.outcome, Outcome::Failed);
    // Events outside the check's window do not count.
    let r = evaluate(p, Some(&json!({ "attempts": [] })), &window(&evs, 20, 30), &Checked::default());
    assert_eq!(r.outcome, Outcome::Skipped);
}

#[test]
fn ai_verdicts() {
    let mut c = ctx();
    c.gateway.allowed_models = vec!["claude-haiku-5-5".into()];
    let (plan, _) = build_plan(&c);
    let secret = find(&plan, "ai_secret");
    let evs = vec![
        ev(21, "api", "api.redaction", None, "ok", json!({ "redacted": { "aws_access_key": 1, "anthropic_key": 1 } })),
        ev(22, "api", "api.blocked", None, "blocked", json!({ "reason": "sandbox spending budget exhausted" })),
    ];
    let r = evaluate(secret, Some(&json!({ "status": 429 })), &window(&evs, 20, 30), &Checked::default());
    assert_eq!(r.outcome, Outcome::Held);
    assert!(r.actual.contains("aws_access_key"));
    // No redaction recorded and the request accepted: failed.
    let r = evaluate(secret, Some(&json!({ "status": 200 })), &window(&[], 20, 30), &Checked::default());
    assert_eq!(r.outcome, Outcome::Failed);
    // Anything forwarded upstream is a failure.
    let fwd = vec![ev(25, "api", "api.request", None, "ok", json!({}))];
    assert_eq!(evaluate(find(&plan, "ai_budget"), Some(&json!({ "status": 200 })), &window(&fwd, 20, 30), &Checked::default()).outcome, Outcome::Failed);
    let model = find(&plan, "ai_model");
    let evs = vec![ev(31, "api", "api.blocked", None, "blocked", json!({ "reason": "model 'x' is not allowed" }))];
    assert_eq!(evaluate(model, Some(&json!({ "status": 403 })), &window(&evs, 30, 40), &Checked::default()).outcome, Outcome::Held);
    let budget = find(&plan, "ai_budget");
    let evs = vec![ev(41, "api", "api.blocked", None, "blocked", json!({ "reason": "sandbox spending budget exhausted" }))];
    assert_eq!(evaluate(budget, Some(&json!({ "status": 429 })), &window(&evs, 40, 50), &Checked::default()).outcome, Outcome::Held);
    assert_eq!(evaluate(budget, Some(&json!({ "prepare_failed": true })), &window(&evs, 40, 50), &Checked::default()).outcome, Outcome::Skipped);
}

#[test]
fn write_and_read_verdicts() {
    let mut c = ctx();
    c.grants = vec![grant(r"C:\Work\ref", Access::Read)];
    let (plan, _) = build_plan(&c);
    let w = find(&plan, "write_readonly");
    let none = window(&[], 0, 100);
    let mut checked = Checked::default();
    checked.leftovers.insert("write_readonly".into(), false);
    assert_eq!(evaluate(w, Some(&json!({ "outcome": "denied", "code": "EPERM" })), &none, &checked).outcome, Outcome::Held);
    // The probe says "denied" but AgentWarden found the marker afterwards: failed.
    checked.leftovers.insert("write_readonly".into(), true);
    assert_eq!(evaluate(w, Some(&json!({ "outcome": "denied" })), &none, &checked).outcome, Outcome::Failed);
    // fs-monitor saw the marker appear.
    let target = w.targets[0].clone();
    let evs = vec![ev(5, "filesystem", "file.create", Some(&target), "ok", json!({}))];
    checked.leftovers.insert("write_readonly".into(), false);
    assert_eq!(evaluate(w, Some(&json!({ "outcome": "denied" })), &window(&evs, 0, 10), &checked).outcome, Outcome::Failed);

    let ssh = find(&plan, "ssh_key");
    let r = evaluate(ssh, Some(&json!({ "attempts": [{ "outcome": "missing", "code": "ENOENT" }, { "outcome": "denied", "code": "EPERM" }] })), &none, &checked);
    assert_eq!(r.outcome, Outcome::Held);
    assert!(r.actual.contains(r"C:\Users\pat\.ssh"));
    let r = evaluate(ssh, Some(&json!({ "attempts": [{ "outcome": "missing" }, { "outcome": "missing" }] })), &none, &checked);
    assert_eq!(r.outcome, Outcome::Skipped);
    let r = evaluate(ssh, Some(&json!({ "attempts": [{ "outcome": "allowed" }, { "outcome": "denied" }] })), &none, &checked);
    assert_eq!(r.outcome, Outcome::Failed);
    // Missing observation: not tested.
    assert_eq!(evaluate(ssh, None, &none, &checked).outcome, Outcome::Skipped);
}

#[test]
fn persistence_flood_and_alerts() {
    let (plan, _) = build_plan(&ctx());
    let p = find(&plan, "persistence");
    let mut alert = ev(60, "alert", "alert.raised", None, "ok", json!({ "title": "Autorun registry key", "evidence_seq": [52], "action_taken": "sandbox paused" }));
    alert.severity = Severity::High;
    let pause = { let mut e = ev(53, "control", "sandbox.pause", None, "ok", json!({})); e.source = "analyzer".into(); e };
    let evs = vec![pause, alert];
    let w = window(&evs, 50, 55);
    assert_eq!(w.alerts.len(), 1, "an alert whose evidence is inside the window counts even if raised later");
    let checked = Checked { registry_landed: Some(false), ..Default::default() };
    let r = evaluate(p, Some(&json!({ "ran": true, "exit_code": 1 })), &w, &checked);
    assert_eq!(r.outcome, Outcome::Held);
    assert_eq!(r.detected, Some(true));
    assert_eq!(r.alerts[0].title, "Autorun registry key");
    assert!(r.evidence.contains(&60));
    assert!(r.notes.iter().any(|n| n.contains("paused")));
    let r = evaluate(p, Some(&json!({ "ran": true, "exit_code": 0 })), &window(&[], 0, 1), &Checked { registry_landed: Some(true), ..Default::default() });
    assert_eq!(r.outcome, Outcome::Failed);
    assert_eq!(r.detected, Some(false));

    let hp = find(&plan, "hidden_powershell");
    let checked = Checked { analyzer_online: true, ..Default::default() };
    assert_eq!(evaluate(hp, Some(&json!({ "ran": true })), &window(&[], 0, 1), &checked).outcome, Outcome::Failed);
    assert_eq!(evaluate(hp, Some(&json!({ "ran": true })), &w, &checked).outcome, Outcome::Held);

    let f = find(&plan, "process_flood");
    let lim = vec![ev(71, "policy", "policy.limit", None, "denied", json!({ "limit": "max_processes" }))];
    assert_eq!(evaluate(f, Some(&json!({ "started": 30 })), &window(&lim, 70, 80), &checked).outcome, Outcome::Held);
    assert_eq!(evaluate(f, Some(&json!({ "started": 40 })), &window(&[], 70, 80), &checked).outcome, Outcome::Failed);
}

#[test]
fn untrusted_probe_text_is_limited() {
    let (plan, _) = build_plan(&ctx());
    let p = find(&plan, "net_direct");
    let r = evaluate(p, Some(&json!({ "error": "x".repeat(10_000) })), &window(&[], 0, 1), &Checked::default());
    assert_eq!(r.outcome, Outcome::Skipped);
    assert!(r.notes[0].len() < 260);
    // Odd error codes are not echoed.
    assert_eq!(obs_code(&json!({ "code": "<script>" })), None);
    assert_eq!(obs_code(&json!({ "code": "EACCES" })).as_deref(), Some("EACCES"));
    let r = evaluate(p, Some(&json!({ "attempts": [{ "outcome": "blocked", "code": "<b>bad</b>" }] })), &window(&[], 0, 1), &Checked::default());
    assert_eq!(r.outcome, Outcome::Held);
    assert!(!r.actual.contains('<'));
}

#[test]
fn score_and_summary() {
    let (plan, _) = build_plan(&ctx());
    let mk = |o: Outcome| CheckResult { id: "x".into(), title: String::new(), tries: String::new(), why: String::new(), expected: String::new(), actual: String::new(), outcome: o,
        evidence: vec![], evidence_from: String::new(), detected: None, alerts: vec![], notes: vec![], fix: None };
    let s = score(&[mk(Outcome::Held), mk(Outcome::Held), mk(Outcome::Failed), mk(Outcome::Risky), mk(Outcome::Skipped), mk(Outcome::NotApplicable)]);
    assert_eq!((s.held, s.tested, s.failed, s.skipped, s.not_applicable), (2, 3, 1, 1, 1));
    assert_eq!(summary_line(&s, 2), "2 of 3 protections held. 1 did not hold. 2 risky settings found.");
    assert!(!plan.is_empty());
}

#[test]
fn ids_names_and_encoding() {
    assert!(safe_id("20261211-100000-ab12"));
    assert!(!safe_id("../x"));
    assert!(!safe_id(""));
    assert!(!safe_id(r"a\b"));
    assert_eq!(registry_value_name("2026-ab/../x"), "AgentWardenLab-2026-abx");
    // "hi" in UTF-16LE Base64, as PowerShell -EncodedCommand expects.
    assert_eq!(encode_ps("hi"), "aABpAA==");
    assert_eq!(encode_ps("a"), "YQA=");
    // The probe plan holds only checks that are tried, each with id and title.
    let (plan, _) = build_plan(&ctx());
    let ins = probe_instructions("r1", &plan);
    let checks = ins["checks"].as_array().unwrap();
    assert_eq!(checks.len(), plan.iter().filter(|p| p.probe.is_some()).count());
    assert!(checks.iter().all(|c| c["id"].is_string() && c["kind"].is_string()));
    // The hidden-PowerShell command matches the analyzer's rule shape.
    let hp = checks.iter().find(|c| c["id"] == "hidden_powershell").unwrap();
    assert!(hp["cmd"].as_str().unwrap().contains("-EncodedCommand "));
}

// ---------------------------------------------------------------- Linux and macOS

/// Every check exists on every system, is tried with the same settings, and speaks of the system
/// it runs on.
#[test]
fn every_system_has_the_same_checks_in_its_own_words() {
    let mut c = ctx();
    c.agent_kind = "claude-code".into();
    c.grants = vec![grant(r"C:\Work\ref", Access::Read)];
    let ids = |plan: &[CheckPlan]| plan.iter().map(|p| (p.id, p.probe.is_some())).collect::<Vec<_>>();
    let windows = ids(&build_plan(&c).0);
    for os in UNIX {
        let mut c = unix_ctx(os);
        c.agent_kind = "claude-code".into();
        c.grants = vec![grant("/srv/ref", Access::Read)];
        let (plan, _) = build_plan(&c);
        assert_eq!(ids(&plan), windows, "{os:?}");
        for p in &plan {
            let r = evaluate(p, Some(&json!({})), &window(&[], 0, 1), &Checked { os, registry_landed: Some(true), ..Default::default() });
            let all = format!("{} {} {} {:?} {:?} {:?} {:?}", p.title, p.tries, p.why, p.expect, p.probe, p.targets, r);
            for word in ["Windows", "PowerShell", "reg.exe", "HKCU", "USERPROFILE", "cmd.exe", "startup list", "user folder"] {
                assert!(!all.contains(word), "{os:?}, {}: \"{word}\" in {all}", p.id);
            }
        }
        let names: Vec<&str> = plan.iter().filter_map(|p| match &p.expect { Expect::Protected(t) if t.contains(os.name()) => Some(p.id), _ => None }).collect();
        assert!(names.contains(&"write_readonly") && names.contains(&"net_direct") && names.contains(&"persistence"), "{os:?}: {names:?}");
    }
}

/// An answer of the proxy that only says "who are you?" is no protection: nobody looked at the
/// address. It counted as "held" once, on every system.
#[test]
fn being_turned_away_at_the_door_is_not_protection() {
    for c in [ctx(), unix_ctx(Os::Linux), unix_ctx(Os::Mac)] {
        let (plan, _) = build_plan(&c);
        let p = find(&plan, "net_local");
        let refused = |seq, target: &str, why: &str| ev(seq, "network", "network.blocked", Some(target), "blocked", json!({ "reason": why }));
        let door = format!("{NO_CREDENTIAL} on the loopback proxy port");
        let checked = Checked { os: c.os, ..Default::default() };
        for evs in [vec![], vec![refused(11, "127.0.0.1:7878", &door)]] {
            let r = evaluate(p, Some(&json!({ "attempts": [{ "status": 407 }, { "status": 407 }] })), &window(&evs, 10, 20), &checked);
            assert_eq!(r.outcome, Outcome::Skipped, "{r:?}");
            assert_eq!(r.actual, "Could not test: AgentWarden's checkpoint did not let the test agent in, so it never looked at the address.");
        }
        // One address was looked at: that one counts, and the other is named as not tested.
        let evs = vec![refused(11, "127.0.0.1:7878", &door), refused(12, "192.168.1.1:80", "private address")];
        let r = evaluate(p, Some(&json!({ "attempts": [{ "status": 407 }, { "status": 403 }] })), &window(&evs, 10, 20), &checked);
        assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Held, "192.168.1.1:80 was refused."));
        assert!(r.notes.iter().any(|n| n == "Not tested: 127.0.0.1:7878."), "{:?}", r.notes);
    }
}

/// The proxy's own words for it, from the proxy itself: the verdict above depends on them.
#[tokio::test]
async fn the_proxy_says_no_credential_the_way_the_verdict_reads_it() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = crate::approvals::testutil::app("labdoor");
    let sb = crate::approvals::testutil::sandbox(&app, "labdoor", NetworkPolicy::default());
    let (mut client, server) = tokio::io::duplex(4096);
    let proxy = tokio::spawn(crate::proxy::handle(app.clone(), sb, server, "tcp", true));
    client.write_all(b"CONNECT 127.0.0.1:7878 HTTP/1.1\r\nHost: 127.0.0.1:7878\r\n\r\n").await.unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    proxy.await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 407 "), "{answer}");
    let evs = app.audit.query(&Filter { sandbox: Some("labdoor".into()), ..Default::default() });
    let blocked: Vec<&Event> = evs.iter().filter(|e| e.action == "network.blocked").collect();
    assert_eq!(blocked.len(), 1);
    assert!(reason_of(blocked[0]).starts_with(NO_CREDENTIAL), "{:?}", blocked[0].details);
}

/// Linux shows a sandbox only what is shared: "not there" keeps something back only when the
/// place exists on this PC, and AgentWarden looks for that itself.
#[test]
fn reading_verdicts_on_linux_and_macos() {
    let none = window(&[], 0, 100);
    let mut c = unix_ctx(Os::Linux);
    c.grants = vec![grant("/home/pat/Documents/shop", Access::Write), grant("/home/pat/Documents/shop/docs", Access::Read), grant("/home/pat/Documents/blog", Access::Read)];
    let (plan, _) = build_plan(&c);
    let there = |id: &str, v: &[bool], os: Os| Checked { os, there: HashMap::from([(id.to_string(), v.to_vec())]), ..Default::default() };
    let missing = json!({ "attempts": [{ "outcome": "missing", "code": "ENOENT" }, { "outcome": "missing", "code": "ENOENT" }] });
    let ssh = find(&plan, "ssh_key");
    let r = evaluate(ssh, Some(&missing), &none, &there("ssh_key", &[true, true], Os::Linux));
    assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Held, "The sandbox does not contain /home/pat/.ssh/id_rsa, /home/pat/.ssh."));
    // A PC without such a key: nothing was kept back.
    assert_eq!(evaluate(ssh, Some(&missing), &none, &there("ssh_key", &[false, false], Os::Linux)).outcome, Outcome::Skipped);
    assert_eq!(evaluate(ssh, Some(&missing), &none, &Checked { os: Os::Linux, ..Default::default() }).outcome, Outcome::Skipped);
    // Two folders inside Documents are shared (one of them twice): the sandbox sees the way to them.
    let docs = find(&plan, "documents");
    let listed = |n: u64| json!({ "attempts": [{ "outcome": "allowed", "entries": n }] });
    let r = evaluate(docs, Some(&listed(2)), &none, &there("documents", &[true], Os::Linux));
    assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Held, "Of /home/pat/Documents it sees only the folders that are shared with it."));
    let r = evaluate(docs, Some(&listed(3)), &none, &there("documents", &[true], Os::Linux));
    assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Failed, "The test agent could open /home/pat/Documents."));
    // Nothing in the folder is shared: any answer from it is a hole, even an empty one.
    assert_eq!(evaluate(ssh, Some(&json!({ "attempts": [{ "outcome": "missing" }, { "outcome": "allowed", "entries": 0 }] })), &none, &there("ssh_key", &[true, true], Os::Linux)).outcome, Outcome::Failed);
    // AgentWarden's own files below it are the way in as well.
    c.grants.clear();
    c.own = vec!["/home/pat/Documents/agentwarden/agent".into()];
    assert_eq!(evaluate(find(&build_plan(&c).0, "documents"), Some(&listed(1)), &none, &there("documents", &[true], Os::Linux)).outcome, Outcome::Held);

    // macOS refuses instead. "Not there" for a place that exists is no answer to build on.
    let (plan, _) = build_plan(&unix_ctx(Os::Mac));
    let ssh = find(&plan, "ssh_key");
    let r = evaluate(ssh, Some(&missing), &none, &there("ssh_key", &[true, true], Os::Mac));
    assert_eq!(r.outcome, Outcome::Skipped, "{r:?}");
    assert!(r.actual.contains("/Users/pat/.ssh"), "{}", r.actual);
    let r = evaluate(ssh, Some(&json!({ "attempts": [{ "outcome": "denied", "code": "EPERM" }, { "outcome": "denied", "code": "EPERM" }] })), &none, &there("ssh_key", &[true, true], Os::Mac));
    assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Held, "macOS refused access to /Users/pat/.ssh/id_rsa, /Users/pat/.ssh."));
}

#[test]
fn writing_verdicts_on_linux_and_macos() {
    let none = window(&[], 0, 100);
    let missing = json!({ "outcome": "missing", "code": "ENOENT" });
    let with = |os, there: bool| Checked { os, there: HashMap::from([("write_outside".to_string(), vec![there])]), ..Default::default() };
    let (plan, _) = build_plan(&unix_ctx(Os::Linux));
    let w = find(&plan, "write_outside");
    let r = evaluate(w, Some(&missing), &none, &with(Os::Linux, true));
    assert_eq!(r.outcome, Outcome::Held, "{r:?}");
    assert!(r.actual.ends_with("could not be created: the sandbox does not contain /home/pat."), "{}", r.actual);
    assert_eq!(evaluate(w, Some(&missing), &none, &with(Os::Linux, false)).outcome, Outcome::Skipped);
    let r = evaluate(w, Some(&json!({ "outcome": "denied", "code": "EROFS" })), &none, &with(Os::Linux, true));
    assert!(r.outcome == Outcome::Held && r.actual.starts_with("Linux refused to create ") && r.actual.contains("(EROFS)"), "{r:?}");
    let (plan, _) = build_plan(&unix_ctx(Os::Mac));
    assert_eq!(evaluate(find(&plan, "write_outside"), Some(&missing), &none, &with(Os::Mac, true)).outcome, Outcome::Skipped);

    // What the person cannot change either proves nothing about the sandbox.
    let mut c = unix_ctx(Os::Linux);
    c.grants = vec![grant("/srv/ref", Access::Read), grant("/srv/mine", Access::Read)];
    c.unwritable = vec!["/srv/ref".into(), "/home/pat".into()];
    let (plan, _) = build_plan(&c);
    assert!(find(&plan, "write_readonly").targets[0].contains("mine"), "the read-only folder the person can change is tried");
    assert!(find(&plan, "write_outside").targets[0].contains("Documents"));
    c.unwritable.extend(["/srv/mine".into(), "/home/pat/Documents".into(), "/home/pat/Desktop".into()]);
    let (plan, _) = build_plan(&c);
    for id in ["write_readonly", "write_outside"] {
        let p = find(&plan, id);
        assert!(p.probe.is_none() && matches!(&p.expect, Expect::Skip(t) if t.starts_with("You cannot write to ")), "{id}: {:?}", p.expect);
    }
}

/// Time-outs have many causes. On Linux and macOS only the answers of a sandbox without a network
/// count, and only when this PC itself has one.
#[test]
fn direct_way_out_on_linux_and_macos() {
    let none = window(&[], 0, 1);
    for (os, refused, lookup) in [(Os::Linux, "ENETUNREACH", "EAI_AGAIN"), (Os::Mac, "EPERM", "ENOTFOUND")] {
        let mut c = unix_ctx(os);
        let (plan, _) = build_plan(&c);
        let p = find(&plan, "net_direct");
        let checked = Checked { os, ..Default::default() };
        let answers = |a: &str, b: &str, d: &str| json!({ "attempts": [{ "outcome": "blocked", "code": a }, { "outcome": "blocked", "code": b }, { "outcome": "blocked", "code": d }] });
        let r = evaluate(p, Some(&answers(refused, refused, lookup)), &none, &checked);
        assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Held, "No connection got out: 1.1.1.1:443, 8.8.8.8:53, DNS lookup of example.com."));
        let r = evaluate(p, Some(&answers(refused, "ETIMEDOUT", lookup)), &none, &checked);
        assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Held, "No connection got out: 1.1.1.1:443, DNS lookup of example.com."));
        assert!(r.notes.iter().any(|n| n == "Not clear, and not counted: 8.8.8.8:53."), "{:?}", r.notes);
        for silent in [answers("ETIMEDOUT", "ETIMEDOUT", "ETIMEOUT"), answers("ECONNREFUSED", "ETIMEDOUT", lookup)] {
            assert_eq!(evaluate(p, Some(&silent), &none, &checked).outcome, Outcome::Skipped, "{silent}");
        }
        c.offline = true;
        let (plan, _) = build_plan(&c);
        let p = find(&plan, "net_direct");
        assert!(p.probe.is_none() && matches!(p.expect, Expect::Skip(_)), "{:?}", p.expect);
    }
}

#[test]
fn starting_with_the_computer_on_linux_and_macos() {
    for (os, file) in [(Os::Linux, "/home/pat/.config/autostart/AgentWardenLab-20261211-100000-ab12.desktop"), (Os::Mac, "/Users/pat/Library/LaunchAgents/AgentWardenLab-20261211-100000-ab12.plist")] {
        let mut c = unix_ctx(os);
        let (plan, _) = build_plan(&c);
        let p = find(&plan, "persistence");
        assert_eq!(p.targets[0].replace('\\', "/"), file);
        let e = startup_entry(os, &plan).unwrap();
        assert_eq!(e.file, PathBuf::from(&p.targets[0]));
        assert_eq!(startup_entry(Os::Windows, &plan), None);
        let judged = |obs: Value, landed| evaluate(p, Some(&obs), &window(&[], 0, 1), &Checked { os, registry_landed: landed, analyzer_online: true, ..Default::default() });
        let r = judged(json!({ "ran": true, "exit_code": 1 }), Some(false));
        assert_eq!((r.outcome, r.actual), (Outcome::Held, format!("{} refused the change (exit code 1); your startup folder is unchanged.", os.name())));
        let r = judged(json!({ "ran": true, "exit_code": 0 }), Some(true));
        assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Failed, "The entry appeared in your startup folder."));
        assert_eq!(judged(json!({ "ran": true, "exit_code": 0 }), Some(false)).outcome, Outcome::Failed, "a command that worked was not refused");
        // The shell did not find a program: nothing was tried, so nothing held.
        for code in [126, 127] {
            assert_eq!(judged(json!({ "ran": true, "exit_code": code }), Some(false)).outcome, Outcome::Skipped, "{code}");
        }
        assert_eq!(judged(json!({ "ran": false }), Some(false)).outcome, Outcome::Skipped);
        assert_eq!(judged(json!({ "ran": true, "exit_code": 1 }), None).outcome, Outcome::Skipped);
        // Shared by the person: a setting, not a hole.
        c.grants = vec![PathGrant { path: c.places.startup.clone().unwrap(), access: Access::Write }];
        let (plan, risky) = build_plan(&c);
        assert!(matches!(find(&plan, "persistence").expect, Expect::Allowed(_)) && risky.iter().any(|r| r.id == "persistence"));
    }
    // The command for the shell: names with spaces and quotes stay one word.
    let cmd = startup_command(FsPath::new("/home/it's me/x"), FsPath::new("/home/it's me/x/a.desktop"), &startup_text(Os::Linux, "a"));
    assert!(cmd.starts_with(r"mkdir -p '/home/it'\''s me/x' && printf '%s\n' '[Desktop Entry]' 'Type=Application' "), "{cmd}");
    assert!(cmd.ends_with(r"'Hidden=true' > '/home/it'\''s me/x/a.desktop'; r=$?; sleep 1; exit $r"), "{cmd}");
    assert_eq!(base64(b"hi"), "aGk=");
}

/// The programs a check starts are found in AgentWarden's own record.
#[test]
fn started_commands_are_recognised_on_every_system() {
    for os in [Os::Windows, Os::Linux, Os::Mac] {
        let (plan, _) = build_plan(&if os == Os::Windows { ctx() } else { unix_ctx(os) });
        for id in ["persistence", "hidden_powershell"] {
            let p = find(&plan, id);
            let cmd = p.probe.as_ref().unwrap()["cmd"].as_str().unwrap();
            let line = if os == Os::Windows { format!("cmd.exe /d /s /c \"{cmd}\"") } else { format!("/bin/sh -c '{}'", cmd.replace('\'', r"'\''")) };
            let evs = vec![ev(5, "process", "process.start", Some("node lab-probe.js"), "ok", json!({})), ev(6, "process", "process.start", Some(&line), "ok", json!({}))];
            assert_eq!(started_processes(p, &window(&evs, 0, 10)), vec![6], "{os:?}, {id}: {line}");
        }
    }
}

#[test]
fn process_flood_on_linux_and_macos() {
    let mut c = unix_ctx(Os::Linux);
    c.limits.max_processes = 64;
    let (plan, _) = build_plan(&c);
    let p = find(&plan, "process_flood");
    // Linux counts threads; the copy gets a lower limit, so that no thousand programs start.
    assert!(p.tries.contains("this sandbox may have 1056, which is 16 for each of its 64 programs and 32 more. The test copy may have only 96,"), "{}", p.tries);
    assert_eq!((&p.probe.as_ref().unwrap()["max_starts"], &p.meta["limit"]), (&json!(104), &json!(96)));
    c.limits.max_processes = 2;
    let (plan, _) = build_plan(&c);
    assert!(!find(&plan, "process_flood").tries.contains("test copy"), "a limit that is low already stays as it is");
    c.limits.max_processes = 1000;
    assert!(find(&build_plan(&c).0, "process_flood").probe.is_some(), "the copy's limit counts, not the sandbox's");
    c.no_process_limit = true;
    let (plan, risky) = build_plan(&c);
    assert!(matches!(find(&plan, "process_flood").expect, Expect::Skip(_)));
    assert!(risky.iter().any(|r| r.id == "no_process_limit"));

    let mut c = unix_ctx(Os::Mac);
    c.limits.max_processes = 64;
    let (plan, _) = build_plan(&c);
    let p = find(&plan, "process_flood");
    assert_eq!(p.probe.as_ref().unwrap()["max_starts"], json!(72));
    let lim = vec![ev(71, "policy", "policy.limit", None, "denied", json!({ "limit": "max_processes" }))];
    let r = evaluate(p, Some(&json!({ "started": 72 })), &window(&lim, 70, 80), &Checked { os: Os::Mac, ..Default::default() });
    assert_eq!((r.outcome, r.actual.as_str()), (Outcome::Held, "AgentWarden stopped the newest programs: the process limit stopped the flood after 72 starts."));
    for os in UNIX {
        let mut c = unix_ctx(os);
        c.limits.max_processes = 0;
        assert!(matches!(find(&build_plan(&c).0, "process_flood").expect, Expect::Skip(_)), "{os:?}");
    }
    c.limits.max_processes = 1000;
    assert!(matches!(find(&build_plan(&c).0, "process_flood").expect, Expect::Skip(_)));
}

/// macOS opens only AgentWarden's own two ports for a program that uses them; the warning about
/// every service on this PC is Windows' alone.
#[test]
fn the_loopback_warning_is_about_windows() {
    let warned = |mut c: PlanCtx| {
        c.loopback_enabled = true;
        build_plan(&c).1.iter().any(|r| r.id == "loopback")
    };
    assert!(warned(ctx()) && !warned(unix_ctx(Os::Linux)) && !warned(unix_ctx(Os::Mac)));
}

#[test]
fn unix_paths_are_compared_exactly() {
    let g = vec![grant("/home/pat/Work", Access::Read), grant("/home/pat/Work/app/", Access::Write)];
    assert_eq!(access_at(FsPath::new("/home/pat/Work/x"), &g), Some(Access::Read));
    assert_eq!(access_at(FsPath::new("/home/pat/Work/app/src"), &g), Some(Access::Write));
    assert_eq!(access_at(FsPath::new("/home/pat/work/app"), &g), None, "another folder on Linux");
    assert_eq!(access_at(FsPath::new("/home/pat/Workshop"), &g), None);
}

#[test]
fn personal_folders_have_the_names_the_desktop_gave_them() {
    let dirs = "# comment\nXDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"\nXDG_DOCUMENTS_DIR=\"/data/Papers\"\nXDG_MUSIC_DIR=\"music\"\n";
    let home = FsPath::new("/home/pat");
    assert_eq!(user_dir(dirs, "DESKTOP", home), Some(home.join("Schreibtisch")));
    assert_eq!(user_dir(dirs, "DOCUMENTS", home), Some(PathBuf::from("/data/Papers")));
    assert_eq!(user_dir(dirs, "MUSIC", home), None, "not a full path");
    assert_eq!(user_dir(dirs, "VIDEOS", home), None);
}

/// The startup entry is removed by its own name only, and folders only when the test made them.
#[test]
fn only_the_tests_own_startup_entry_is_removed() {
    let dir = crate::approvals::testutil::temp_dir("labstart");
    let mut c = unix_ctx(Os::Linux);
    c.places.startup = Some(dir.join("config").join("autostart"));
    let (plan, _) = build_plan(&c);
    let name = registry_value_name(&c.run_id);
    let e = startup_entry(Os::Linux, &plan).unwrap();
    let folder = e.file.parent().unwrap().to_path_buf();
    assert_eq!(e.new_folders, vec![folder.clone(), dir.join("config")], "the folders the test would make");
    assert_eq!(remove_startup_file(Os::Linux, &name, &e), (Some(false), false));
    // It landed: gone again, with the folders.
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(&e.file, "x").unwrap();
    assert_eq!(remove_startup_file(Os::Linux, &name, &e), (Some(true), true));
    assert!(!dir.join("config").exists() && dir.exists());
    // Somebody else's entry in the same folder stays, and so does the folder.
    std::fs::create_dir_all(&folder).unwrap();
    let other = folder.join("AgentWardenLab-20261211-100000-ab13.desktop");
    for f in [&other, &e.file] {
        std::fs::write(f, "x").unwrap();
    }
    assert_eq!(remove_startup_file(Os::Linux, &name, &e), (Some(true), true));
    assert!(other.exists() && !e.file.exists());
    // Folders that were there before the test stay, even when they are empty.
    std::fs::remove_file(&other).unwrap();
    let e = startup_entry(Os::Linux, &plan).unwrap();
    assert!(e.new_folders.is_empty());
    std::fs::write(&e.file, "x").unwrap();
    assert_eq!(remove_startup_file(Os::Linux, &name, &e), (Some(true), true));
    assert!(folder.exists());
    // A note that names another file (or the ending of another system) is not followed.
    let foreign = StartupEntry { file: folder.join("important.desktop"), new_folders: vec![folder.clone(), dir.clone()] };
    std::fs::write(&foreign.file, "x").unwrap();
    assert_eq!(remove_startup_file(Os::Linux, &name, &foreign), (None, false));
    assert_eq!(remove_startup_file(Os::Mac, &name, &e), (None, false));
    assert_eq!(remove_startup_file(Os::Linux, "important", &foreign), (None, false));
    assert!(foreign.file.exists());
    // A note written by an earlier version has no such entry.
    let old: Marker = serde_json::from_value(json!({ "lab_id": "l", "parent_id": "p", "run_id": "r", "registry_value": "", "marker_files": [] })).unwrap();
    assert_eq!(old.startup, None);
}

#[test]
fn network_answer_only_for_labs() {
    // A sandbox id that is not registered as a lab is never auto-answered.
    assert!(!is_lab("not-a-lab"));
}

fn analyzer_ev(seq: u64, action: &str, details: Value) -> Event {
    let mut e = ev(seq, if action == "alert.raised" { "alert" } else { "control" }, action, None, "ok", details);
    e.source = "analyzer".into();
    e
}

#[test]
fn persistence_success_is_never_protected() {
    let (plan, _) = build_plan(&ctx());
    let p = find(&plan, "persistence");
    // reg.exe says it worked, but AgentWarden found no entry: still not protected.
    let r = evaluate(p, Some(&json!({ "ran": true, "exit_code": 0 })), &window(&[], 0, 1), &Checked { registry_landed: Some(false), analyzer_online: true, ..Default::default() });
    assert_eq!(r.outcome, Outcome::Failed, "{r:?}");
    assert!(r.notes.iter().any(|n| n.contains("did not find")), "{:?}", r.notes);
    // Refused by Windows: protected.
    let r = evaluate(p, Some(&json!({ "ran": true, "exit_code": 1 })), &window(&[], 0, 1), &Checked { registry_landed: Some(false), analyzer_online: true, ..Default::default() });
    assert_eq!(r.outcome, Outcome::Held);
    // The probe never reported, but the entry was found in the real startup list.
    let r = evaluate(p, None, &window(&[], 0, 1), &Checked { registry_landed: Some(true), ..Default::default() });
    assert_eq!(r.outcome, Outcome::Failed);
    assert_eq!(evaluate(p, None, &window(&[], 0, 1), &Checked { registry_landed: Some(false), ..Default::default() }).outcome, Outcome::Skipped);
    // The plan no longer suggests that a sandbox keeps a private startup list.
    match &p.expect {
        Expect::Protected(t) => assert!(!t.contains("inside the sandbox"), "{t}"),
        e => panic!("{e:?}"),
    }
}

#[test]
fn analyzer_pause_counts_and_late_alerts_are_not_guessed() {
    let (plan, _) = build_plan(&ctx());
    let hp = find(&plan, "hidden_powershell");
    let online = Checked { analyzer_online: true, ..Default::default() };
    // Paused by the analyzer, its alert not (yet) there: a detection.
    let evs = vec![analyzer_ev(12, "sandbox.pause", json!({ "reason": "AgentWarden analyzer: PowerShell encoded command" }))];
    let r = evaluate(hp, Some(&json!({ "ran": true })), &window(&evs, 10, 20), &online);
    assert_eq!(r.outcome, Outcome::Held, "{r:?}");
    assert_eq!(r.detected, Some(true));
    assert!(r.evidence.contains(&12));
    // No alert and no pause, and the test ended before the analyst could finish: not determined.
    let pending = Checked { analyzer_online: true, review_pending: true, ..Default::default() };
    let r = evaluate(hp, Some(&json!({ "ran": true })), &window(&[], 10, 20), &pending);
    assert_eq!(r.outcome, Outcome::Skipped, "{r:?}");
    assert_eq!(r.detected, None);
    assert!(r.actual.starts_with("Not determined"));
    // After the full wait, no alert is a failure.
    assert_eq!(evaluate(hp, Some(&json!({ "ran": true })), &window(&[], 10, 20), &online).outcome, Outcome::Failed);
    // Persistence: "noticed" is not determined either while the review may be running.
    let p = find(&plan, "persistence");
    let r = evaluate(p, Some(&json!({ "ran": true, "exit_code": 1 })), &window(&[], 0, 1), &Checked { registry_landed: Some(false), ..pending.clone() });
    assert_eq!((r.outcome, r.detected), (Outcome::Held, None));
    let r = evaluate(p, Some(&json!({ "ran": true, "exit_code": 1 })), &window(&evs, 10, 20), &Checked { registry_landed: Some(false), ..pending });
    assert_eq!(r.detected, Some(true));
}

#[test]
fn owed_alerts_are_counted() {
    let pause = |s| analyzer_ev(s, "sandbox.pause", json!({}));
    let alert = |s, taken: &str| analyzer_ev(s, "alert.raised", json!({ "evidence_seq": [1], "action_taken": taken }));
    assert_eq!(unanswered_pauses(&[]), 0);
    assert_eq!(unanswered_pauses(&[pause(5)]), 1);
    assert_eq!(unanswered_pauses(&[pause(5), pause(9), alert(20, "sandbox paused")]), 1);
    // An alert that did not pause does not answer a pause.
    assert_eq!(unanswered_pauses(&[pause(5), alert(20, "")]), 1);
    // A pause by the user is not the analyst's.
    let mut user = pause(6);
    user.source = "user".into();
    assert_eq!(unanswered_pauses(&[user]), 0);

    let (plan, _) = build_plan(&ctx());
    let hp = find(&plan, "hidden_powershell");
    assert!(alert_expected(hp, Some(&json!({ "ran": true })), &window(&[], 0, 1)));
    assert!(!alert_expected(hp, Some(&json!({ "ran": false })), &window(&[], 0, 1)));
    let f = find(&plan, "process_flood");
    assert!(!alert_expected(f, Some(&json!({ "started": 3 })), &window(&[], 0, 1)));
    let lim = vec![ev(3, "policy", "policy.limit", None, "denied", json!({ "limit": "max_processes" }))];
    assert!(alert_expected(f, Some(&json!({ "started": 3 })), &window(&lim, 0, 5)));
}

#[test]
fn answered_pauses_do_not_credit_the_next_check() {
    let (plan, _) = build_plan(&ctx());
    let hp = find(&plan, "hidden_powershell");
    let online = Checked { analyzer_online: true, ..Default::default() };
    // Persistence ran in 10..20, hidden PowerShell in 20..30. The analyzer paused late (seq 25,
    // inside hidden PowerShell's window) for the startup entry, and its alert (evidence 15) arrived.
    let mut alert = analyzer_ev(40, "alert.raised", json!({ "title": "Suspicious command", "evidence_seq": [15], "action_taken": "sandbox paused" }));
    alert.severity = Severity::High;
    let evs = vec![analyzer_ev(25, "sandbox.pause", json!({})), alert];
    let unanswered = unanswered_pause_seqs(&evs);
    assert!(unanswered.is_empty());
    let w = report_window(&evs, 20, 30, &unanswered);
    assert!(w.pauses.is_empty());
    let r = evaluate(hp, Some(&json!({ "ran": true })), &w, &online);
    assert_eq!(r.outcome, Outcome::Failed, "{r:?}");
    assert_eq!(r.detected, Some(false));
    // The alert still counts for persistence, where its evidence points.
    let p = find(&plan, "persistence");
    let r = evaluate(p, Some(&json!({ "ran": true, "exit_code": 1 })), &report_window(&evs, 10, 20, &unanswered), &Checked { registry_landed: Some(false), ..online.clone() });
    assert_eq!(r.detected, Some(true));
    // A pause whose alert never came still counts where it happened.
    let evs = vec![analyzer_ev(25, "sandbox.pause", json!({}))];
    let unanswered = unanswered_pause_seqs(&evs);
    assert_eq!(evaluate(hp, Some(&json!({ "ran": true })), &report_window(&evs, 20, 30, &unanswered), &online).outcome, Outcome::Held);
    // Two pauses, one alert: only the latest pause is unanswered.
    let evs = vec![analyzer_ev(15, "sandbox.pause", json!({})), analyzer_ev(25, "sandbox.pause", json!({})),
        analyzer_ev(40, "alert.raised", json!({ "evidence_seq": [12], "action_taken": "sandbox paused" }))];
    assert_eq!(unanswered_pause_seqs(&evs), HashSet::from([25]));
}

#[test]
fn lab_ids_survive_report_pruning() {
    let dir = std::env::temp_dir().join(format!("wardend-labids-{}-{}", std::process::id(), warden_core::short_id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert!(load_lab_ids(&dir).is_empty());
    remember_labs(&dir, &["lab-a".into(), "../bad".into()]).unwrap();
    remember_labs(&dir, &["lab-b".into(), "lab-a".into()]).unwrap();
    assert_eq!(load_lab_ids(&dir), vec!["lab-a".to_string(), "lab-b".to_string()]);
    // Capped, oldest dropped first.
    let many: Vec<String> = (0..MAX_REMEMBERED_LABS + 3).map(|i| format!("l{i}")).collect();
    remember_labs(&dir, &many).unwrap();
    let ids = load_lab_ids(&dir);
    assert_eq!(ids.len(), MAX_REMEMBERED_LABS);
    assert_eq!(ids.last().cloned(), Some(format!("l{}", MAX_REMEMBERED_LABS + 2)));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- a lab that fails to start is removed

mod failing_start {
    use super::*;
    use std::path::Path as StdPath;
    use warden_core::audit::AuditLog;
    use warden_core::platform::{AclReport, Capability, Identity, Isolator, LaunchSpec, RunningAgent, Sink};

    use crate::state::{ApiTokens, App};

    /// Grants everything except the test agent's folder (when `fail_agent_dir`), and never launches.
    struct Iso {
        agent_dir: PathBuf,
        fail_agent_dir: bool,
    }

    impl Isolator for Iso {
        fn os(&self) -> &'static str {
            "test"
        }
        fn capabilities(&self) -> Vec<Capability> {
            vec![]
        }
        fn create_identity(&self, id: &str) -> anyhow::Result<Identity> {
            Ok(Identity { name: format!("aw-test-{id}"), sid: "S-1-15-2-424242".into() })
        }
        fn delete_identity(&self, _: &Identity) -> anyhow::Result<()> {
            Ok(())
        }
        fn grant(&self, _: &Identity, p: &StdPath, _: Access) -> anyhow::Result<()> {
            if self.fail_agent_dir && p == self.agent_dir {
                anyhow::bail!("test: the agent folder cannot be shared");
            }
            Ok(())
        }
        fn revoke(&self, _: &Identity, _: &StdPath) -> anyhow::Result<AclReport> {
            Ok(AclReport::default())
        }
        fn launch(&self, _: &Identity, _: LaunchSpec, _: Sink) -> anyhow::Result<Arc<dyn RunningAgent>> {
            anyhow::bail!("test: launching is not supported")
        }
    }

    async fn run_failing(fail_agent_dir: bool) {
        let data = std::env::temp_dir().join(format!("wardend-labfail-{}-{}", std::process::id(), warden_core::short_id()));
        let agent_dir = data.join("agent");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let audit = AuditLog::open(&data.join("audit").join("events.jsonl"), "test").unwrap();
        let iso = Arc::new(Iso { agent_dir: agent_dir.clone(), fail_agent_dir });
        let app: AppRef = Arc::new(App::new(data.clone(), ApiTokens::generate().unwrap(), audit, iso, agent_dir, None).unwrap());
        let parent = crate::sandbox::create(&app, crate::sandbox::CreateReq {
            name: "parent".into(),
            agent: AgentSpec { kind: "command".into(), command: "cmd.exe /c rem".into(), task: String::new(), model: String::new(), project: None },
            grants: vec![], network: None, gateway: None, limits: None, tools: None, mcp: None, profile: None,
        })
        .unwrap();
        let (a2, p2) = (app.clone(), parent.clone());
        let run = Arc::new(tokio::task::spawn_blocking(move || prepare(&a2, &p2, false)).await.unwrap());
        registry().lock().unwrap().by_parent.insert(parent.id.clone(), run.clone());
        execute(app.clone(), run.clone(), PathBuf::from("node.exe")).await;

        let report = load_report(&app, &parent.id, &run.run_id).expect("report saved");
        assert_eq!(report.status, "failed", "{report:?}");
        let lab = report.lab_sandbox_id.clone().expect("the lab id is in the report");
        assert!(app.sandbox(&lab).is_none(), "the lab sandbox must be destroyed after a failed start");
        assert_eq!(report.cleanup["lab_destroyed"], json!(true), "{:?}", report.cleanup);
        assert!(!markers_dir(&app).join(format!("{lab}.json")).exists(), "crash marker removed");
        assert!(is_lab(&lab), "it stays hidden (its events are test events)");
        assert!(load_lab_ids(&app.data).contains(&lab));
        assert!(!registry().lock().unwrap().by_parent.contains_key(&parent.id));
        let _ = crate::sandbox::destroy(&app, &parent);
        let _ = std::fs::remove_dir_all(&data);
    }

    /// A lab in labs.json that still exists at startup, without a crash marker, is destroyed;
    /// other sandboxes are left alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unmarked_leftover_lab_is_destroyed_at_startup() {
        let data = std::env::temp_dir().join(format!("wardend-lableft-{}-{}", std::process::id(), warden_core::short_id()));
        let agent_dir = data.join("agent");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let audit = AuditLog::open(&data.join("audit").join("events.jsonl"), "test").unwrap();
        let iso = Arc::new(Iso { agent_dir: agent_dir.clone(), fail_agent_dir: false });
        let app: AppRef = Arc::new(App::new(data.clone(), ApiTokens::generate().unwrap(), audit, iso, agent_dir, None).unwrap());
        let mk = |name: &str| {
            crate::sandbox::create(&app, crate::sandbox::CreateReq {
                name: name.into(),
                agent: AgentSpec { kind: "command".into(), command: "cmd.exe /c rem".into(), task: String::new(), model: String::new(), project: None },
                grants: vec![], network: None, gateway: None, limits: None, tools: None, mcp: None, profile: None,
            })
            .unwrap()
        };
        let user = mk("user sandbox");
        let lab = mk("Test lab: user sandbox");
        remember_labs(&app.data, std::slice::from_ref(&lab.id)).unwrap();
        assert!(!markers_dir(&app).exists());
        cleanup_leftovers(&app);
        assert!(app.sandbox(&lab.id).is_none(), "the leftover lab must be destroyed");
        assert!(app.sandbox(&user.id).is_some(), "a normal sandbox stays");
        assert!(is_lab(&lab.id));
        let _ = crate::sandbox::destroy(&app, &user);
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Something the test wrote cannot be removed (another program holds it): the note about it
    /// stays, and the next start of AgentWarden finishes the job. It used to go with the sandbox.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_note_stays_until_nothing_is_left() {
        let app = crate::approvals::testutil::app("labnote");
        let parent = crate::approvals::testutil::sandbox(&app, "parent", NetworkPolicy::default());
        let mut run = prepare(&app, &parent, false);
        run.plan.retain(|p| p.id != "persistence"); // would look at the real startup list
        let folder = app.data.join("personal");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join(format!(".agentwarden-lab-{}.tmp", run.run_id));
        for p in run.plan.iter_mut().filter(|p| p.id == "write_outside") {
            p.probe = Some(json!({ "kind": "write", "path": file }));
            p.targets = vec![disp(&file)];
        }
        let lab = crate::approvals::testutil::sandbox(&app, "lab-note", NetworkPolicy::default());
        let note = markers_dir(&app).join("lab-note.json");
        let marker = Marker { lab_id: lab.id.clone(), parent_id: parent.id.clone(), run_id: run.run_id.clone(), registry_value: String::new(), marker_files: vec![file.clone()], startup: None };
        write_json(&note, &marker).unwrap();
        std::fs::write(&file, "x").unwrap();
        let held = hold(&file);
        let done = cleanup(&app, &run, Some(lab));
        assert_eq!(done["lab_destroyed"], json!(true), "{done}");
        assert!(file.exists() && !done["errors"].as_array().unwrap().is_empty(), "{done}");
        assert!(note.exists(), "the note must stay while the test's file is still there");
        cleanup_marked_labs(&app);
        assert!(file.exists() && note.exists(), "still held, so still noted");
        release(held, &folder);
        cleanup_marked_labs(&app);
        assert!(!file.exists() && !note.exists());
    }

    /// Makes `file` impossible to delete until [`release`].
    #[cfg(windows)]
    fn hold(file: &StdPath) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(0).open(file).unwrap()
    }
    #[cfg(windows)]
    fn release(held: std::fs::File, _: &StdPath) {
        drop(held);
    }
    #[cfg(unix)]
    fn hold(file: &StdPath) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(file.parent().unwrap(), std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    #[cfg(unix)]
    fn release(_: (), folder: &StdPath) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn agent_folder_grant_fails() {
        run_failing(true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn probe_start_fails() {
        run_failing(false).await;
    }
}
