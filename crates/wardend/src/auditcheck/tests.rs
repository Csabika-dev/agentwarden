//! A daemon's state in a temporary folder, with a list in memory in place of the system's log.
use super::*;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use tower::ServiceExt;
use warden_core::audit::{AuditLog, AuditNotifier, Filter};
use warden_core::event::Event;

/// Takes the daemon's fingerprints as the system's log does, and gives them back.
#[derive(Default, Clone)]
struct StandIn {
    lines: Arc<Mutex<Vec<(String, DateTime<Utc>)>>>,
    refuse: Arc<AtomicBool>,
    /// Held by a test to keep a check from getting on.
    gate: Arc<Mutex<()>>,
}

impl Source for StandIn {
    fn read(&self) -> Result<Found, String> {
        let _wait = self.gate.lock().unwrap_or_else(|e| e.into_inner());
        if self.refuse.load(Ordering::SeqCst) {
            return Err("this account may not read it".into());
        }
        Ok(Found { anchors: self.lines.lock().unwrap().iter().filter_map(|(l, t)| core::parse_anchor(l, *t)).collect(), limit: None })
    }
}

struct Writes(StandIn, String);

impl AuditNotifier for Writes {
    fn internal_event(&self, _: &Event) {}
    fn anchor(&self, seq: u64, hash: &str, reason: &str) {
        self.0.lines.lock().unwrap().push((core::anchor_text(reason, seq, hash, &self.1), Utc::now()));
    }
}

/// A start of the daemon on this folder.
fn open(data: &Path, log: &StandIn) -> AppRef {
    all().lock().unwrap().remove(data);
    let audit = AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
    audit.set_notifier(Arc::new(Writes(log.clone(), core::log_id(data))));
    let tokens = crate::state::ApiTokens { user: "1".repeat(64), analyzer: "2".repeat(64), guard: "9".repeat(64) };
    let iso: Arc<dyn warden_core::platform::Isolator> = Arc::new(warden_core::platform::UnsupportedIsolator("test"));
    Arc::new(crate::state::App::new(data.to_path_buf(), tokens, audit, iso, data.to_path_buf(), None).unwrap())
}

fn restart(old: AppRef, log: &StandIn) -> AppRef {
    let data = old.data.clone();
    drop(old);
    open(&data, log)
}

/// What an earlier run left behind: `n` records from `minutes` ago, with a fingerprint after
/// every tenth. The daemon is stopped.
fn earlier_run(tag: &str, n: u64, minutes: i64) -> (PathBuf, StandIn) {
    let data = std::env::temp_dir().join(format!("wardend-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let path = data.join("audit").join("audit.jsonl");
    let log = AuditLog::open(&path, "test").unwrap();
    for i in 1..=n {
        log.record(Draft::new("process", "process.start", "test").resource(format!("program-{i}.")));
    }
    drop(log);
    let then = Utc::now() - chrono::Duration::minutes(minutes);
    forge(&path, |e| e.ts = then.to_rfc3339(), usize::MAX);
    let log = StandIn::default();
    for e in lines(&path).iter().filter(|e| e.seq % 10 == 0) {
        log.lines.lock().unwrap().push((core::anchor_text("periodic", e.seq, &e.hash, &core::log_id(&data)), then));
    }
    (data, log)
}

fn lines(path: &Path) -> Vec<Event> {
    std::fs::read_to_string(path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Everything recomputed after a change, and the head file made to fit: a forger's best work.
fn forge(path: &Path, change: impl Fn(&mut Event), keep: usize) {
    let mut prev = warden_core::audit::GENESIS.to_string();
    let (mut out, mut seq) = (String::new(), 0);
    for mut e in lines(path).into_iter().take(keep) {
        change(&mut e);
        e.prev_hash = prev;
        e.hash = String::new();
        e.hash = warden_core::audit::compute_hash(&e);
        prev = e.hash.clone();
        seq = e.seq;
        out += &(serde_json::to_string(&e).unwrap() + "\n");
    }
    std::fs::write(path, out).unwrap();
    std::fs::write(path.with_extension("head"), format!("{seq:020} {prev}\n")).unwrap();
}

fn started(app: &AppRef, log: &StandIn) -> Value {
    *part(app).source.write().unwrap() = Arc::new(log.clone());
    start(app);
    wait(app)
}

fn wait(app: &AppRef) -> Value {
    for _ in 0..1000 {
        let v = view(app);
        if v["phase"] == "done" {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("the check did not end: {}", view(app));
}

fn events(app: &AppRef, action: &str) -> Vec<Event> {
    app.audit.query(&Filter { category: Some("auditcheck".into()), ..Default::default() }).into_iter().filter(|e| e.action == action).collect()
}

async fn call_as(app: &AppRef, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder().method(method).uri(uri).header("host", "127.0.0.1:7910").header("authorization", format!("Bearer {token}")).header("x-warden", "1").header("content-type", "application/json");
    let res = crate::api::router(app.clone()).oneshot(req.body(body.map_or(Body::empty(), |b| Body::from(b.to_string()))).unwrap()).await.unwrap();
    let st = res.status();
    (st, serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap_or(Value::Null))
}

async fn call(app: &AppRef, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call_as(app, &app.tokens.user.clone(), method, uri, body).await
}

async fn light(app: &AppRef) -> (String, String) {
    let s = call(app, "GET", "/api/guard/state", None).await.1;
    (s["light"].as_str().unwrap().into(), s["light_reason"].as_str().unwrap().into())
}

fn done(app: AppRef) {
    let d = app.data.clone();
    drop(app);
    let _ = std::fs::remove_dir_all(d);
}

#[tokio::test]
async fn an_untouched_record_is_intact_and_calm() {
    let (data, log) = earlier_run("ac-intact", 25, 5);
    let app = open(&data, &log);
    // A start does not wait for the check: it says "checking" until there is a result.
    let gate = log.gate.clone();
    let hold = gate.lock().unwrap();
    *part(&app).source.write().unwrap() = Arc::new(log.clone());
    start(&app);
    let v = view(&app);
    assert_eq!((v["phase"].as_str(), v["verdict"].is_null()), (Some("checking"), true));
    drop(hold);
    let v = wait(&app);
    assert_eq!((v["verdict"]["state"].as_str(), v["verdict"]["matched"].as_u64(), v["verdict"]["mismatched"].as_u64()), (Some("intact"), Some(3), Some(0)), "{v}");
    assert!(v["verdict"]["sentence"].as_str().unwrap().starts_with("The record is intact back to "), "{v}");
    let evs = events(&app, "auditcheck.checked");
    assert_eq!(evs.len(), 1);
    assert!(warden_core::humanize::describe(&evs[0]).summary.starts_with("AgentWarden checked its activity record. The record is intact back to "));
    assert!(events(&app, "auditcheck.mismatch").is_empty());
    assert_eq!(light(&app).await.0, "green");
    // A check on request answers at once and adds no record when all is well.
    let (st, v) = call(&app, "POST", "/api/auditcheck/check", Some(json!({}))).await;
    assert_eq!((st, v["source"].as_str()), (StatusCode::OK, Some(warden_platform::oslog::name())));
    assert_eq!(wait(&app)["verdict"]["state"], "intact");
    assert_eq!(events(&app, "auditcheck.checked").len(), 1);
    done(app);
}

#[tokio::test]
async fn a_forged_record_is_a_critical_event_and_a_red_light() {
    let (data, log) = earlier_run("ac-forged", 35, 5);
    let path = data.join("audit").join("audit.jsonl");
    let change = |seq: u64, to: &'static str| forge(&path, |e| if e.seq == seq { e.resource = Some(to.into()) }, usize::MAX);
    change(15, "harmless");
    let app = open(&data, &log);
    assert!(app.audit.verify().ok, "neither the chain nor the head file notices");
    let v = started(&app, &log);
    assert_eq!((v["verdict"]["state"].as_str(), v["verdict"]["kind"].as_str(), v["known"].as_bool()), (Some("mismatch"), Some("rewritten"), Some(false)), "{v}");
    assert_eq!((v["verdict"]["from_seq"].as_u64(), v["verdict"]["to_seq"].as_u64()), (Some(11), Some(20)));
    let evs = events(&app, "auditcheck.mismatch");
    assert_eq!((evs.len(), evs[0].severity, evs[0].result.as_str()), (1, Severity::Critical, "error"));
    let h = warden_core::humanize::describe(&evs[0]);
    assert!(h.summary.contains("The record was rewritten after ") && h.tone == "danger", "{h:?}");
    let (l, why) = light(&app).await;
    assert!(l == "red" && why.starts_with("The activity record is not what AgentWarden wrote. The record was rewritten after "), "{l} {why}");

    // The same finding on request is not recorded again. Looking ends the red light for now.
    call(&app, "POST", "/api/auditcheck/check", Some(json!({}))).await;
    wait(&app);
    assert_eq!(events(&app, "auditcheck.mismatch").len(), 1);
    call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
    assert_eq!(light(&app).await.0, "green");
    // The next start says it again, until the person says that they know.
    let app = restart(app, &log);
    let v = started(&app, &log);
    assert_eq!((events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (2, "red"));
    assert_eq!(call(&app, "POST", "/api/auditcheck/known", Some(json!({ "key": "another" }))).await.0, StatusCode::CONFLICT);
    let (st, k) = call(&app, "POST", "/api/auditcheck/known", Some(json!({ "key": v["verdict"]["key"] }))).await;
    assert_eq!((st, k["known"].as_bool(), k["verdict"]["state"].as_str()), (StatusCode::OK, Some(true), Some("mismatch")), "it still says what is wrong");
    assert_eq!((light(&app).await.0.as_str(), events(&app, "auditcheck.known")[0].source.as_str()), ("green", "user"));
    let app = restart(app, &log);
    let v = started(&app, &log);
    assert_eq!((v["known"].as_bool(), v["verdict"]["state"].as_str(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (Some(true), Some("mismatch"), 2, "green"));

    // Another change is another finding, whatever the person knew before.
    drop(app);
    change(5, "harmless too");
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((v["known"].as_bool(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (Some(false), 3, "red"), "{v}");
    done(app);
}

#[tokio::test]
async fn records_cut_off_while_the_daemon_was_stopped() {
    let (data, log) = earlier_run("ac-cut", 40, 5);
    forge(&data.join("audit").join("audit.jsonl"), |_| {}, 33);
    let app = open(&data, &log);
    assert!(app.audit.verify().ok);
    app.record(Draft::new("control", "daemon.start", "daemon"));
    let v = started(&app, &log);
    assert_eq!((v["verdict"]["state"].as_str(), v["verdict"]["kind"].as_str(), v["verdict"]["from_seq"].as_u64(), v["verdict"]["to_seq"].as_u64()), (Some("mismatch"), Some("cut_and_continued"), Some(34), Some(40)), "{v}");
    assert_eq!((light(&app).await.0.as_str(), events(&app, "auditcheck.mismatch").len()), ("red", 1));
    done(app);
}

#[tokio::test]
async fn a_changed_character_and_a_log_that_cannot_be_read() {
    let (data, log) = earlier_run("ac-char", 30, 5);
    log.refuse.store(true, Ordering::SeqCst);
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((v["verdict"]["state"].as_str(), v["verdict"]["matched"].as_u64()), (Some("unconfirmed"), Some(0)), "not called intact: {v}");
    assert!(v["verdict"]["sentence"].as_str().unwrap().ends_with(": this account may not read it."), "{v}");
    assert_eq!((light(&app).await.0.as_str(), events(&app, "auditcheck.checked").len()), ("green", 1));
    drop(app);
    // A changed character shows in the chain itself.
    let path = data.join("audit").join("audit.jsonl");
    std::fs::write(&path, std::fs::read_to_string(&path).unwrap().replacen("program-25.", "program-26.", 1)).unwrap();
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((v["verdict"]["kind"].as_str(), v["verdict"]["from_seq"].as_u64()), (Some("changed"), Some(25)), "{v}");
    assert_eq!(light(&app).await.0, "red");
    done(app);
}

#[tokio::test]
async fn a_deleted_record_with_and_without_the_rest_of_the_folder() {
    let gone = |tag: &str, rest_is_old: bool| {
        let (data, log) = earlier_run(tag, 30, 120);
        std::fs::remove_dir_all(data.join("audit")).unwrap();
        let settings = data.join("guard").join("guard.json");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        std::fs::write(&settings, "{}").unwrap();
        if rest_is_old {
            let f = std::fs::File::options().write(true).open(&settings).unwrap();
            f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 3600)).unwrap();
        }
        let app = open(&data, &log);
        app.record(Draft::new("control", "daemon.start", "daemon"));
        let v = started(&app, &log);
        (app, log, v)
    };
    let (app, _, v) = gone("ac-gone", true);
    assert_eq!((v["verdict"]["state"].as_str(), v["verdict"]["kind"].as_str()), (Some("mismatch"), Some("started_over")), "{v}");
    assert_eq!(light(&app).await.0, "red");
    done(app);
    // As after removing AgentWarden together with its data: said once, no alarm.
    let (app, log, v) = gone("ac-fresh", false);
    assert_eq!((v["verdict"]["state"].as_str(), v["verdict"]["earlier_gone"].as_bool()), (Some("new"), Some(true)), "{v}");
    assert_eq!((events(&app, "auditcheck.earlier_gone").len(), light(&app).await.0.as_str()), (1, "green"));
    let app = restart(app, &log);
    started(&app, &log);
    assert_eq!(events(&app, "auditcheck.earlier_gone").len(), 1);
    done(app);
}

#[tokio::test]
async fn try_it_and_who_may_do_what() {
    let (data, log) = earlier_run("ac-try", 12, 5);
    let app = open(&data, &log);
    started(&app, &log);
    let before = std::fs::read(app.audit.path()).unwrap();
    let (st, t) = call(&app, "GET", "/api/auditcheck/try", None).await;
    assert_eq!((st, t["caught"].as_bool(), t["intact_before"].as_bool()), (StatusCode::OK, Some(true), Some(true)), "{t}");
    assert_ne!(t["before"], t["after"]);
    assert_eq!(std::fs::read(app.audit.path()).unwrap(), before, "the record itself is not touched");
    // The analyst's token may look, and nothing else.
    let analyst = app.tokens.analyzer.clone();
    for (m, uri, want) in [("GET", "/api/auditcheck", StatusCode::OK), ("POST", "/api/auditcheck/check", StatusCode::FORBIDDEN), ("POST", "/api/auditcheck/known", StatusCode::FORBIDDEN)] {
        assert_eq!(call_as(&app, &analyst, m, uri, Some(json!({ "key": "x" }))).await.0, want, "{m} {uri}");
    }
    done(app);
}
