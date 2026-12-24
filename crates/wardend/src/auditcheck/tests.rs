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
        // Newest first, through the same sieve as the real one.
        let keep = |l: &str| core::parse_anchor(l, Utc::now()).is_some();
        let mut sieve = warden_platform::oslog::Sieve::new(&keep);
        for (text, t) in self.lines.lock().unwrap().iter().rev() {
            if !sieve.take(warden_platform::oslog::Line { at_us: t.timestamp_micros(), text: text.clone() }) {
                break;
            }
        }
        let anchors = sieve.read.lines.iter().filter_map(|l| core::parse_anchor(&l.text, DateTime::from_timestamp_micros(l.at_us)?)).collect();
        Ok(Found { anchors, limit: sieve.read.limit, crowded: sieve.read.crowded })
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
    end(old);
    open(&data, log)
}

/// A real daemon takes a check that is under way with it. Here it would go on in the next one.
fn end(app: AppRef) {
    let p = part(&app);
    while p.busy.load(Ordering::SeqCst) || p.again.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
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
    started_as(app, log, &app.data)
}

/// `given`: the data folder as it was named on the command line.
fn started_as(app: &AppRef, log: &StandIn, given: &Path) -> Value {
    *part(app).source.write().unwrap() = Arc::new(log.clone());
    start(app, given);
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
    end(app);
    let _ = std::fs::remove_dir_all(d);
}

/// "I know about this", and the check that follows it.
async fn know(app: &AppRef, v: &Value) -> Value {
    let (st, k) = call(app, "POST", "/api/auditcheck/known", Some(json!({ "key": v["verdict"]["key"] }))).await;
    assert_eq!((st, k["known"].as_bool()), (StatusCode::OK, Some(true)), "{k}");
    end(app.clone());
    wait(app)
}

#[tokio::test]
async fn an_untouched_record_is_intact_and_calm() {
    let (data, log) = earlier_run("ac-intact", 25, 5);
    let app = open(&data, &log);
    // A start does not wait for the check: it says "checking" until there is a result.
    let gate = log.gate.clone();
    let hold = gate.lock().unwrap();
    *part(&app).source.write().unwrap() = Arc::new(log.clone());
    start(&app, &data);
    let v = view(&app);
    assert_eq!((v["phase"].as_str(), v["verdict"].is_null()), (Some("checking"), true));
    drop(hold);
    let v = wait(&app);
    assert_eq!((v["verdict"]["state"].as_str(), v["verdict"]["matched"].as_u64(), v["verdict"]["mismatched"].as_u64()), (Some("intact"), Some(3), Some(0)), "{v}");
    assert!(v["verdict"]["sentence"].as_str().unwrap().starts_with("The record is unchanged since "), "{v}");
    let evs = events(&app, "auditcheck.checked");
    assert_eq!(evs.len(), 1);
    assert!(warden_core::humanize::describe(&evs[0]).summary.starts_with("AgentWarden checked its activity record. The record is unchanged since "));
    assert!(events(&app, "auditcheck.mismatch").is_empty());
    assert_eq!(light(&app).await.0, "green");
    // A check on request answers at once and adds no record when all is well.
    let (st, v) = call(&app, "POST", "/api/auditcheck/check", Some(json!({}))).await;
    assert_eq!((st, v["source"].as_str()), (StatusCode::OK, Some(warden_platform::oslog::name())));
    assert_eq!(wait(&app)["verdict"]["state"], "intact");
    assert_eq!(events(&app, "auditcheck.checked").len(), 1);
    done(app);
}

/// The record's state and the time of its last full check, as the page's status shows them.
async fn standing(app: &AppRef) -> (String, Option<String>) {
    let s = call(app, "GET", "/api/status", None).await.1;
    assert_eq!((s["audit"]["seq"].as_u64(), s["audit"]["head_hash"].as_str()), (Some(app.audit.head().0), Some(app.audit.head().1.as_str())));
    assert_eq!(s["audit"]["bytes"].as_u64(), Some(std::fs::metadata(app.audit.path()).unwrap().len()));
    (s["audit"]["state"].as_str().unwrap().into(), s["audit"]["checked"].as_str().map(str::to_string))
}

/// A record longer than what a start reads of it. Nothing is claimed before the rest has been
/// read, and then a change is found wherever it is.
#[tokio::test]
async fn a_long_record_is_being_checked_until_all_of_it_was_read() {
    let (data, log) = earlier_run("ac-long", 10_500, 5);
    let path = record_of(&data);
    let good = std::fs::read(&path).unwrap();
    let head = std::fs::read(path.with_extension("head")).unwrap();
    let app = open(&data, &log);
    assert!(app.audit.rest_unread());
    let gate = log.gate.clone();
    let hold = gate.lock().unwrap();
    *part(&app).source.write().unwrap() = Arc::new(log.clone());
    start(&app, &data);
    assert_eq!(standing(&app).await, ("checking".into(), None));
    drop(hold);
    let v = wait(&app);
    assert_eq!((state(&v).0, v["verdict"]["records"].as_u64()), ("intact", Some(10_500)), "{v}");
    let (now, checked) = standing(&app).await;
    assert!(now == "intact" && checked.is_some());
    // What is no longer in memory is still found.
    let old = call(&app, "GET", "/api/events?since_seq=99&limit=1", None).await.1;
    assert_eq!(old[0]["resource"], "program-100.");
    drop(app);

    // One character, in the part that a start does not read and in the part that it does.
    let mut key = String::new();
    for seq in [10_400, 100] {
        let mut text = good.clone();
        let old = format!("program-{seq}.");
        let at = text.windows(old.len()).position(|w| w == old.as_bytes()).unwrap();
        text[at] = b'P';
        std::fs::write(&path, &text).unwrap();
        std::fs::write(path.with_extension("head"), &head).unwrap();
        let app = open(&data, &log);
        assert_eq!(app.audit.rest_unread(), seq == 100);
        let v = started(&app, &log);
        assert_eq!((state(&v), v["verdict"]["from_seq"].as_u64()), (("mismatch", "changed"), Some(seq)), "{v}");
        assert_eq!((events(&app, "auditcheck.mismatch")[0].severity, light(&app).await.0.as_str(), standing(&app).await.0.as_str()), (Severity::Critical, "red", "changed"));
        key = v["verdict"]["key"].as_str().unwrap().into();
        if seq == 100 {
            know(&app, &v).await;
        }
        end(app);
    }
    assert!(!key.is_empty());
    // The person knows about it. Every start still says it as loudly as the start of a short
    // record does, whose own entry is critical then.
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((v["known"].as_bool(), light(&app).await.0.as_str(), standing(&app).await.0.as_str()), (Some(true), "green", "changed"));
    let said = &events(&app, "auditcheck.checked")[0];
    assert_eq!((said.severity, said.details["known"].as_bool()), (Severity::Critical, Some(true)));
    done(app);
}

/// What each place that a person reads or hands to others says about the record.
struct Everywhere {
    /// `GET /api/audit/verify`.
    verify: Value,
    /// The export's first line, and what `warden-verify` makes of the file.
    export: Value,
    program: core::FileCheck,
    /// The third line of the readable report.
    readable: String,
    /// The incident report: for the page, and as a file.
    incident: Value,
    page: String,
}

async fn text(app: &AppRef, uri: &str) -> String {
    let req = Request::builder().uri(uri).header("host", "127.0.0.1:7910").header("authorization", format!("Bearer {}", app.tokens.user));
    let res = crate::api::router(app.clone()).oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn everywhere(app: &AppRef) -> Everywhere {
    app.record(Draft::new("sandbox", "sandbox.start", "user").sandbox("sb1"));
    let export = text(app, "/api/audit/export").await;
    let file = app.data.join("export.ndjson");
    std::fs::write(&file, &export).unwrap();
    Everywhere {
        verify: call(app, "GET", "/api/audit/verify", None).await.1,
        export: serde_json::from_str::<Value>(export.lines().next().unwrap()).unwrap()["chain_verification"].clone(),
        program: core::check_file(&file),
        readable: text(app, "/api/audit/export?format=report").await.lines().nth(2).unwrap().to_string(),
        incident: call(app, "GET", "/api/incident/sandbox/sb1", None).await.1["record"].clone(),
        page: text(app, "/api/incident/sandbox/sb1?format=html").await,
    }
}

impl Everywhere {
    /// All of them call the record `state` (`words` in a report), and give the same reason.
    fn say(&self, ok: bool, state: &str, words: &str, why: &str) {
        for v in [&self.verify, &self.export] {
            assert_eq!((v["ok"].as_bool(), v["state"].as_str()), (Some(ok), Some(state)), "{v}");
            assert!(v["says"].as_str().unwrap().contains(why), "{v}");
        }
        assert!(self.readable.starts_with(&format!("Activity record: {words}. ")) && self.readable.contains(why), "{}", self.readable);
        assert_eq!((self.incident["chain_ok"].as_bool(), self.incident["chain_state"].as_str()), (Some(ok), Some(words)), "{}", self.incident);
        assert!(self.incident["chain_says"].as_str().unwrap().contains(why), "{}", self.incident);
        assert!(self.page.contains(&format!("<strong>Activity record: {words}.</strong>")) && self.page.contains(why));
        // Nothing that is handed to others claims more than that.
        let all = format!("{} {} {} {}", self.export, self.program.text, self.readable, self.page);
        for claim in ["none was", "nothing was removed", "tamper"] {
            assert!(!all.contains(claim), "{claim}: {all}");
        }
        assert!(words == "unchanged" || !(self.readable.contains("unchanged") || self.page.contains("record: unchanged")), "{}", self.readable);
        // warden-verify: 0 only for a record that AgentWarden itself called unchanged.
        assert_eq!((self.program.result == core::FileResult::Fits, self.program.text.starts_with("INTACT: ")), (words == "unchanged", ok), "{}", self.program.text);
        assert!(words == "unchanged" || self.program.text.contains(why), "{}", self.program.text);
    }
}

/// The light, the page, both exports, `warden-verify` and the incident report say the same.
#[tokio::test]
async fn every_report_says_what_the_comparison_knows() {
    // Before there is a result.
    let (data, log) = earlier_run("ac-told", 40, 5);
    let path = record_of(&data);
    let good = std::fs::read_to_string(&path).unwrap();
    let app = open(&data, &log);
    let gate = log.gate.clone();
    let hold = gate.lock().unwrap();
    *part(&app).source.write().unwrap() = Arc::new(log.clone());
    start(&app, &data);
    everywhere(&app).await.say(true, "not_compared_yet", "not compared yet", "not been compared yet with the fingerprints");
    assert_eq!(standing(&app).await.0, "checking");
    drop(hold);
    wait(&app);
    let said = everywhere(&app).await;
    said.say(true, "unchanged", "unchanged", "entries fit together and match the fingerprints that AgentWarden keeps in ");
    assert!(said.page.contains(&format!("Fingerprint of the newest entry when this report was made: {}.", said.incident["chain_head"].as_str().unwrap())));
    assert_eq!(standing(&app).await.0, "intact");
    drop(app);

    // Entries were cut off the end and everything else was made to fit: only the comparison knows.
    std::fs::write(&path, &good).unwrap();
    forge(&path, |_| {}, 33);
    let app = open(&data, &log);
    app.record(Draft::new("control", "daemon.start", "daemon"));
    let v = started(&app, &log);
    assert!(app.audit.verify().ok && light(&app).await.0 == "red");
    let why = v["verdict"]["sentence"].as_str().unwrap();
    let said = everywhere(&app).await;
    said.say(false, "not_complete", "not complete", why);
    assert!(said.export["fits"] == true && said.program.text.contains(&format!("all {} records fit together", said.export["records"])), "{}: so that an export that lost lines is noticed", said.program.text);
    assert!(said.page.contains("Treat the list below with care."));
    assert_eq!((&said.verify["first_bad_seq"], said.verify["reason"].as_str()), (&v["verdict"]["from_seq"], Some(why)));
    assert_eq!(standing(&app).await.0, "changed");
    // Others do not know what the person knows: the reports go on saying it.
    know(&app, &v).await;
    let said = everywhere(&app).await;
    said.say(false, "not_complete", "not complete", why);
    assert!(light(&app).await.0 == "green" && said.readable.ends_with("It was marked as known here."), "{}", said.readable);
    assert_eq!(standing(&app).await.0, "gap");
    end(app);

    // An entry was changed: other words than for missing ones.
    std::fs::write(&path, &good).unwrap();
    forge(&path, |e| if e.seq == 15 { e.resource = Some("harmless".into()) }, usize::MAX);
    let app = open(&data, &log);
    let v = started(&app, &log);
    everywhere(&app).await.say(false, "changed", "changed or damaged", v["verdict"]["sentence"].as_str().unwrap());
    end(app);

    // No log to compare with.
    std::fs::write(&path, &good).unwrap();
    forge(&path, |_| {}, usize::MAX);
    log.refuse.store(true, Ordering::SeqCst);
    let app = open(&data, &log);
    started(&app, &log);
    everywhere(&app).await.say(true, "not_confirmed", "not confirmed", "this account may not read it. So AgentWarden cannot say whether entries were changed or removed");
    assert_eq!((standing(&app).await.0.as_str(), light(&app).await.0.as_str()), ("unconfirmed", "green"));
    drop(app);

    // The same with a record that this run began itself: nobody can have changed it before.
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    let app = open(&data, &log);
    app.record(Draft::new("control", "daemon.start", "daemon"));
    started(&app, &log);
    everywhere(&app).await.say(true, "unchanged", "unchanged", "entries fit together. The record begins on ");
    assert_eq!(standing(&app).await.0, "intact");
    done(app);
}

/// The newest entries were gone when the daemon started, and only its head file knew: no
/// fingerprint names them.
fn cut_after_a_kill(tag: &str) -> (PathBuf, StandIn) {
    let (data, log) = earlier_run(tag, 38, 5);
    let path = record_of(&data);
    let s = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, s.lines().take(33).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
    (data, log)
}

/// Light, page, reports and files, at that start and at every later one, until the person knows.
#[tokio::test]
async fn what_a_start_found_is_an_alarm_at_every_start_until_the_person_knows() {
    let (data, log) = cut_after_a_kill("ac-head");
    let mut app = open(&data, &log);
    let mut why = String::new();
    for n in 1..=4 {
        app.record(Draft::new("control", "daemon.start", "daemon"));
        let v = started(&app, &log);
        assert_eq!((state(&v), v["verdict"]["from_seq"].as_u64(), v["verdict"]["to_seq"].as_u64()), (("mismatch", "cut"), Some(34), Some(38)), "start {n}: {v}");
        let said = v["verdict"]["sentence"].as_str().unwrap().to_string();
        assert!(said.starts_with("The newest entries are missing: AgentWarden had written up to #38, but when it started on ") && said.contains(", the record ended at #33. A power cut, "), "{said}");
        assert!(n == 1 || said == why, "the same finding: {said}");
        why = said;
        assert_eq!((light(&app).await, standing(&app).await.0.as_str()), (("red".into(), format!("The activity record is not complete. {why}")), "changed"));
        let evs = events(&app, "auditcheck.mismatch");
        assert_eq!((evs.len(), evs[0].severity), (n, Severity::Critical));
        assert_eq!(warden_core::humanize::describe(evs.last().unwrap()).summary, format!("Warning: the activity record is not complete. {why}"));
        everywhere(&app).await.say(false, "not_complete", "not complete", &why);
        // "Mark as seen" is for this run only.
        call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
        assert_eq!(light(&app).await.0, "green");
        // An orderly end, a kill, an orderly end: none of them makes it go away.
        if n % 2 == 1 {
            app.audit.anchor_now("shutdown");
        }
        app = restart(app, &log);
    }
    let v = started(&app, &log);
    let v = know(&app, &v).await;
    for n in 0..2 {
        assert_eq!((state(&v).0, v["known"].as_bool(), v["verdict"]["past"][0]["sentence"].as_str()), ("intact", Some(false), Some(why.as_str())), "{v}");
        assert!(v["verdict"]["sentence"].as_str().unwrap().starts_with("Apart from what you know about, the record is unchanged since "), "{v}");
        assert_eq!((light(&app).await.0.as_str(), standing(&app).await.0.as_str(), app.audit.write_health().ok), ("green", "gap", true));
        assert_eq!(events(&app, "auditcheck.mismatch").len(), 5);
        // No alarm, and still true: whoever gets a file is told.
        let said = everywhere(&app).await;
        said.say(false, "not_complete", "not complete", &why);
        assert!(said.readable.contains("It was marked as known here. Apart from that: All ") && said.program.text.starts_with("HAVE A LOOK: "), "{} {}", said.readable, said.program.text);
        if n == 0 {
            app = restart(app, &log);
            started(&app, &log);
        }
    }
    done(app);
}

/// The other way round: a head file that is gone or damaged, and nothing else.
#[tokio::test]
async fn the_closing_fingerprint_ends_an_alarm_about_nothing() {
    for head in [None, Some("")] {
        let (data, log) = earlier_run("ac-closed", 34, 5);
        let path = record_of(&data);
        let last = lines(&path).pop().unwrap();
        let damage = || match head {
            Some(s) => std::fs::write(path.with_extension("head"), s).unwrap(),
            None => std::fs::remove_file(path.with_extension("head")).unwrap(),
        };
        let kept = std::fs::read(&path).unwrap();
        damage();
        log.lines.lock().unwrap().push((core::anchor_text("shutdown", 34, &last.hash, &core::log_id(&data)), Utc::now()));
        let app = open(&data, &log);
        assert!(!app.audit.write_health().ok && !app.audit.verify().ok, "the log alone cannot know");
        assert_eq!(standing(&app).await.0, "changed");
        let v = started(&app, &log);
        assert_eq!((state(&v).0, light(&app).await.0.as_str(), standing(&app).await.0.as_str()), ("intact", "green", "intact"), "{v}");
        assert!(app.audit.write_health().ok && events(&app, "auditcheck.unclear").is_empty());
        everywhere(&app).await.say(true, "unchanged", "unchanged", "entries fit together and match the fingerprints");
        let said = &events(&app, "auditcheck.checked")[0];
        assert!(said.details["settled"][0].as_str().unwrap().starts_with("nohead:34:") && warden_core::humanize::describe(said).summary.ends_with("shows that no entry is gone."), "{said:?}");
        // The system's log drops that fingerprint one day. What it had shown is written down.
        log.lines.lock().unwrap().retain(|(l, _)| !l.contains("(shutdown)"));
        let app = restart(app, &log);
        let v = started(&app, &log);
        assert_eq!((state(&v).0, light(&app).await.0.as_str(), standing(&app).await.0.as_str()), ("intact", "green", "intact"), "{v}");
        end(app);

        // Without such a fingerprint nobody can say it: the person is asked, once.
        std::fs::write(&path, &kept).unwrap();
        damage();
        log.lines.lock().unwrap().truncate(3);
        let app = open(&data, &log);
        let v = started(&app, &log);
        assert_eq!((state(&v), light(&app).await.0.as_str(), standing(&app).await.0.as_str()), (("unclear", "no_head"), "yellow", "unclear"), "{v}");
        let why = v["verdict"]["sentence"].as_str().unwrap().to_string();
        everywhere(&app).await.say(false, "needs_a_look", "needs a look", &why);
        know(&app, &v).await;
        let app = restart(app, &log);
        let v = started(&app, &log);
        assert_eq!((state(&v).0, light(&app).await.0.as_str(), standing(&app).await.0.as_str()), ("intact", "green", "gap"), "{v}");
        everywhere(&app).await.say(true, "not_confirmed", "not confirmed", &why);
        done(app);
    }
}

/// Only the small file cannot be written: every entry is there, and nobody says that one was changed.
#[tokio::test]
async fn a_small_file_that_cannot_be_written_is_said_everywhere_alike() {
    let (data, log) = earlier_run("ac-nohead", 34, 5);
    let path = record_of(&data);
    let last = lines(&path).pop().unwrap();
    // A folder has its name, with something in it.
    std::fs::remove_file(path.with_extension("head")).unwrap();
    std::fs::create_dir_all(path.with_extension("head").join("x")).unwrap();
    log.lines.lock().unwrap().push((core::anchor_text("shutdown", 34, &last.hash, &core::log_id(&data)), Utc::now()));
    let app = open(&data, &log);
    app.record(Draft::new("control", "daemon.start", "daemon"));
    let v = started(&app, &log);
    let (colour, reason) = light(&app).await;
    assert_eq!((state(&v).0, colour.as_str(), standing(&app).await.0.as_str()), ("intact", "yellow", "unclear"), "{v}");
    assert!(reason.starts_with("AgentWarden cannot write the small file that remembers where its activity record ends (audit.head). No entry is missing."), "{reason}");
    everywhere(&app).await.say(false, "needs_a_look", "needs a look", "fit together and none is missing, but AgentWarden cannot write the small file that remembers where the record ends (audit.head: ");
    done(app);
}

/// Whoever finds it, a page, a file or a report: light, card and an entry follow, once.
#[tokio::test]
async fn what_is_found_while_it_runs_reaches_the_light_and_the_record() {
    let ways: [(&str, &str); 5] = [
        ("verify", "/api/audit/verify"), ("quick", "/api/audit/verify?quick=1"), ("export", "/api/audit/export"),
        ("report", "/api/audit/export?format=report"), ("incident", "/api/incident/sandbox/sb1"),
    ];
    for (tag, uri) in ways {
        let (data, log) = earlier_run(&format!("ac-found-{tag}"), 35, 5);
        let path = record_of(&data);
        let app = open(&data, &log);
        app.record(Draft::new("sandbox", "sandbox.start", "user").sandbox("sb1"));
        started(&app, &log);
        // Asked without a change: nothing is compared again and nothing is written.
        let look = || { let app = app.clone(); async move { text(&app, uri).await; end(app.clone()); wait(&app) } };
        let at = look().await["finished"].clone();
        assert_eq!((look().await["finished"].clone(), light(&app).await.0.as_str()), (at, "green"), "{tag}");

        let good = std::fs::read_to_string(&path).unwrap();
        let change = |seq: u64| std::fs::write(&path, good.replacen(&format!("program-{seq}."), &format!("Program-{seq}."), 1)).unwrap();
        // A page that asks again and again reads only what is new, so for it the end is changed.
        let n = lines(&path).len();
        if tag == "quick" { std::fs::write(&path, good.lines().take(n - 1).map(|l| format!("{l}\n")).collect::<String>()).unwrap() } else { change(15) }
        for _ in 0..3 {
            let v = look().await;
            assert_eq!(state(&v), if tag == "quick" { ("mismatch", "cut") } else { ("mismatch", "changed") }, "{tag}: {v}");
            assert_eq!((light(&app).await.0.as_str(), super::standing(&app).state, events(&app, "auditcheck.mismatch").len()), ("red", Condition::Changed, 1), "{tag}");
        }
        if tag != "quick" {
            // More damage is another finding.
            let now = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, now.replacen("program-5.", "Program-5.", 1)).unwrap();
            assert_eq!((look().await["verdict"]["from_seq"].as_u64(), events(&app, "auditcheck.mismatch").len()), (Some(5), 2), "{tag}");
            // As it was again, with all that was written since: the light goes, and the entries stay.
            std::fs::write(&path, std::fs::read_to_string(&path).unwrap().replace("Program-", "program-")).unwrap();
            let v = look().await;
            assert_eq!((state(&v).0, light(&app).await.0.as_str(), events(&app, "auditcheck.mismatch").len()), ("intact", "green", 2), "{tag}: {v}");
        }
        done(app);
    }
}

/// The daemon's own files are held on Windows, so there nobody gets that far. Here they are open
/// in the ordinary way, as on the other systems.
#[tokio::test]
async fn a_file_that_is_taken_away_turns_the_light_red_until_the_person_knows() {
    for (tag, files, what) in [("log", &["audit.jsonl"][..], "the file of its activity record"), ("head", &["audit.head"], "the small file that remembers"), ("both", &["audit.jsonl", "audit.head"], "the file of its activity record")] {
        let (data, log) = earlier_run(&format!("ac-away-{tag}"), 35, 5);
        let path = record_of(&data);
        let app = open(&data, &log);
        let at = started(&app, &log)["finished"].clone();
        let look = || { let app = app.clone(); async move { tend(&app); end(app.clone()); wait(&app) } };
        assert_eq!((look().await["finished"].clone(), light(&app).await.0.as_str()), (at, "green"), "{tag}: nothing happened, so nothing is compared again");

        // No page is open and nothing is recorded: the look every few seconds finds it.
        let before = lines(&path);
        for f in files {
            std::fs::remove_file(path.with_file_name(f)).unwrap();
        }
        let v = look().await;
        assert_eq!(state(&v), ("mismatch", "put_back"), "{tag}: {v}");
        let why = v["verdict"]["sentence"].as_str().unwrap().to_string();
        assert!(why.starts_with(&format!("While AgentWarden was running, {what}")) && why.contains(" is missing. "), "{why}");
        assert_eq!((light(&app).await, standing(&app).await.0.as_str()), (("red".into(), why.clone()), "unclear"), "{tag}");
        let now = lines(&path);
        assert!(now[..before.len()].iter().zip(&before).all(|(a, b)| a.hash == b.hash) && now.len() > before.len(), "{tag}: every entry is there");
        assert_eq!(now.iter().filter(|e| (e.action.as_str(), e.severity) == ("audit.file_replaced", Severity::Critical)).count(), 1, "{tag}");
        everywhere(&app).await.say(false, "needs_a_look", "needs a look", &why);
        // One finding, however often it is looked at.
        for _ in 0..3 {
            text(&app, "/api/audit/verify?quick=1").await;
            look().await;
        }
        assert_eq!((events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (1, "red"), "{tag}");

        let app = restart(app, &log);
        let v = started(&app, &log);
        assert_eq!((state(&v), light(&app).await.1.as_str()), (("mismatch", "put_back"), why.as_str()), "{tag}: {v}");
        let v = know(&app, &v).await;
        assert_eq!((state(&v).0, light(&app).await.0.as_str(), standing(&app).await.0.as_str()), ("intact", "green", "gap"), "{tag}: {v}");
        everywhere(&app).await.say(true, "unchanged", "unchanged", &why);
        done(app);
    }
}

#[tokio::test]
async fn a_record_that_is_emptied_turns_the_light_red_although_no_page_is_open() {
    let (data, log) = earlier_run("ac-emptied", 35, 5);
    let path = record_of(&data);
    let app = open(&data, &log);
    started(&app, &log);
    std::fs::write(&path, "").unwrap();
    for n in 0..3 {
        tend(&app);
        let v = wait(&app);
        let status = call(&app, "GET", "/api/status", None).await.1;
        assert_eq!((v["verdict"]["state"].as_str(), light(&app).await.0.as_str(), status["audit"]["state"].as_str()), (Some("mismatch"), "red", Some("changed")), "{n}: {v}");
        assert_eq!(events(&app, "auditcheck.mismatch").len(), 1, "{n}: one finding");
    }
    assert!(light(&app).await.1.starts_with("The activity record is not complete. "), "{}", light(&app).await.1);
    done(app);
}

/// Found in the first seconds, while the comparison of the start is still at work and has read
/// the file already: it is not lost.
#[tokio::test]
async fn what_is_found_during_a_comparison_is_compared_after_it() {
    let (data, log) = earlier_run("ac-found-busy", 35, 5);
    let path = record_of(&data);
    let app = open(&data, &log);
    let p = part(&app);
    started(&app, &log);
    let good = std::fs::read_to_string(&path).unwrap();
    // As if one were running: it has read the record, and only has to say so.
    p.busy.store(true, Ordering::SeqCst);
    std::fs::write(&path, good.replacen("program-15.", "Program-15.", 1)).unwrap();
    call(&app, "GET", "/api/audit/verify", None).await;
    assert!(p.again.load(Ordering::SeqCst) && light(&app).await.0 == "green");
    p.busy.store(false, Ordering::SeqCst);
    begin(&app, false);
    end(app.clone());
    let v = wait(&app);
    assert_eq!((state(&v), light(&app).await.0.as_str(), events(&app, "auditcheck.mismatch").len()), (("mismatch", "changed"), "red", 1), "{v}");
    done(app);
}

/// An answer that comes while the record is being read is not lost, and what it hid is shown.
#[tokio::test]
async fn an_answer_uncovers_the_next_finding() {
    let (data, log) = cut_after_a_kill("ac-two");
    let path = record_of(&data);
    std::fs::write(&path, std::fs::read_to_string(&path).unwrap().replacen("program-5.", "program-X.", 1)).unwrap();
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!(state(&v), ("mismatch", "changed"), "{v}");
    let gate = log.gate.clone();
    let hold = gate.lock().unwrap();
    call(&app, "POST", "/api/auditcheck/check", Some(json!({}))).await;
    let (_, k) = call(&app, "POST", "/api/auditcheck/known", Some(json!({ "key": v["verdict"]["key"] }))).await;
    assert_eq!((k["phase"].as_str(), k["known"].as_bool(), light(&app).await.0.as_str()), (Some("checking"), Some(true), "green"));
    drop(hold);
    end(app.clone());
    let v = wait(&app);
    assert_eq!((state(&v), v["known"].as_bool(), light(&app).await.0.as_str()), (("mismatch", "cut"), Some(false), "red"), "{v}");
    assert!(v["verdict"]["notes"][0].as_str().unwrap().starts_with("Record #5 was changed after "), "{v}");
    let v = know(&app, &v).await;
    assert_eq!((state(&v), v["known"].as_bool(), light(&app).await.0.as_str()), (("mismatch", "changed"), Some(true), "green"), "{v}");
    let s = call(&app, "GET", "/api/status", None).await.1["audit"].clone();
    assert_eq!((s["state"].as_str(), s["known"].as_bool()), (Some("changed"), Some(true)), "{s}");
    done(app);
}

/// A finding with a harmless explanation is not called "changed", and not "unchanged" either.
#[tokio::test]
async fn a_report_about_a_record_that_needs_a_look() {
    let (data, log) = earlier_run("ac-told-look", 30, 120);
    std::fs::remove_dir_all(data.join("audit")).unwrap();
    let app = open(&data, &log);
    app.record(Draft::new("control", "daemon.start", "daemon"));
    let v = started(&app, &log);
    assert_eq!((state(&v), standing(&app).await.0.as_str(), light(&app).await.0.as_str()), (("unclear", "started_over"), "unclear", "yellow"), "{v}");
    everywhere(&app).await.say(false, "needs_a_look", "needs a look", "Either AgentWarden was removed together with its data, or somebody replaced the record.");
    // What the chain itself shows is more than that.
    let path = record_of(&data);
    std::fs::write(&path, std::fs::read_to_string(&path).unwrap().replacen("daemon.start", "daemon.stort", 1)).unwrap();
    let t = with_comparison(&app, app.audit.verify());
    assert_eq!((t.report.ok, t.state, t.report.first_bad_seq), (false, Called::Changed, Some(1)), "{t:?}");
    done(app);
}

/// The page says "the first 12 checked 5 minutes ago, 66 written since".
#[tokio::test]
async fn the_status_says_how_far_the_last_full_check_went() {
    let (data, log) = earlier_run("ac-reach", 30, 5);
    let app = open(&data, &log);
    started(&app, &log);
    for i in 0..5 {
        app.record(Draft::new("process", "process.start", "test").resource(format!("later-{i}.")));
    }
    app.audit.check();
    let s = call(&app, "GET", "/api/status", None).await.1["audit"].clone();
    // #31 is the entry about the comparison itself.
    assert_eq!((s["state"].as_str(), s["seq"].as_u64(), s["checked_seq"].as_u64()), (Some("intact"), Some(36), Some(30)), "{s}");
    app.audit.check_full();
    assert_eq!(call(&app, "GET", "/api/status", None).await.1["audit"]["checked_seq"], 36);
    done(app);
}

/// The answers of `GET /api/audit/verify`: all of it for a person, what is new for a page that
/// asks again and again, and which of the two it was.
#[tokio::test]
async fn the_answer_says_how_much_was_read() {
    let (data, log) = earlier_run("ac-verify", 30, 5);
    let app = open(&data, &log);
    let get = |q: &'static str| { let app = app.clone(); async move { call(&app, "GET", &format!("/api/audit/verify{q}"), None).await.1 } };
    let v = get("").await;
    assert_eq!(v.as_object().unwrap().keys().cloned().collect::<Vec<_>>(), ["bytes", "checked", "first_bad_seq", "fits", "full", "head_hash", "ok", "reason", "records", "says", "state"]);
    assert_eq!((v["ok"].as_bool(), v["full"].as_bool(), v["records"].as_u64(), v["bytes"].as_u64()), (Some(true), Some(true), Some(30), Some(std::fs::metadata(record_of(&data)).unwrap().len())));
    app.record(Draft::new("process", "process.start", "test").resource("later."));
    let q = get("?quick=1").await;
    assert_eq!((q["ok"].as_bool(), q["full"].as_bool(), q["records"].as_u64(), &q["checked"]), (Some(true), Some(false), Some(31), &v["checked"]));
    // Changed in the part that was read before. The quick answer says that it did not read it
    // again; everything that a person relies on does.
    let path = record_of(&data);
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let at = std::fs::read(&path).unwrap().windows(11).position(|w| w == b"program-12.").unwrap();
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(at as u64)).unwrap();
    std::io::Write::write_all(&mut f, b"P").unwrap();
    let q = get("?quick=1").await;
    assert_eq!((q["ok"].as_bool(), q["full"].as_bool(), &q["checked"]), (Some(true), Some(false), &v["checked"]));
    let req = Request::builder().uri("/api/audit/export").header("host", "127.0.0.1:7910").header("authorization", format!("Bearer {}", app.tokens.user));
    let text = crate::api::router(app.clone()).oneshot(req.body(Body::empty()).unwrap()).await.unwrap().into_body().collect().await.unwrap().to_bytes();
    let first: Value = serde_json::from_slice(text.split(|b| *b == b'\n').next().unwrap()).unwrap();
    assert_eq!((first["chain_verification"]["ok"].as_bool(), first["chain_verification"]["first_bad_seq"].as_u64()), (Some(false), Some(12)), "an export reads all of it: {first}");
    for q in ["?quick=1", "", "?quick=0", "?quick"] {
        let v = get(q).await;
        assert_eq!((v["ok"].as_bool(), v["first_bad_seq"].as_u64(), v["full"].as_bool()), (Some(false), Some(12), Some(matches!(q, "" | "?quick=0"))), "{q}: {v}");
    }
    assert_eq!(standing(&app).await.0, "changed");
    drop(f);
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
    // Its own chain fits, so only this comparison shows it: the page is told that it was changed.
    assert_eq!((app.audit.verify().ok, call(&app, "GET", "/api/audit/verify", None).await.1["ok"].as_bool(), standing(&app).await.0.as_str()), (true, Some(false), "changed"));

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
    assert_eq!((events(&app, "auditcheck.checked")[0].severity, v["verdict"]["known"].is_string()), (Severity::Medium, true), "still said at every start, and when the person said so");
    // Without the fingerprint of the answer it is only a line in a file: the alarm is back.
    let all_lines = log.lines.lock().unwrap().clone();
    log.lines.lock().unwrap().retain(|(l, _)| !l.contains("(known)"));
    let app = restart(app, &log);
    let v = started(&app, &log);
    assert_eq!((v["known"].as_bool(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (Some(false), 3, "red"));
    *log.lines.lock().unwrap() = all_lines;

    // Another change is another finding, whatever the person knew before.
    drop(app);
    change(5, "harmless too");
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((v["known"].as_bool(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (Some(false), 4, "red"), "{v}");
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
    // As after removing AgentWarden together with its data: no alarm, but the person has to say
    // that it was them, because only the files' times tell it from the other case.
    let (app, log, v) = gone("ac-fresh", false);
    assert_eq!(state(&v), ("unclear", "started_over"), "{v}");
    assert_eq!((events(&app, "auditcheck.unclear").len(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (1, 0, "yellow"));
    know(&app, &v).await;
    assert_eq!(light(&app).await.0, "green");
    // From then on it is a note.
    let app = restart(app, &log);
    let v = started(&app, &log);
    assert_eq!((state(&v).0, events(&app, "auditcheck.unclear").len(), light(&app).await.0.as_str()), ("intact", 1, "green"), "{v}");
    assert!(v["verdict"]["notes"].to_string().contains("that you know about this"), "{v}");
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

// ---------------------------------------------------------------- what a forger may try

fn record_of(data: &Path) -> PathBuf {
    data.join("audit").join("audit.jsonl")
}

fn state(v: &Value) -> (&str, &str) {
    (v["verdict"]["state"].as_str().unwrap_or(""), v["verdict"]["kind"].as_str().unwrap_or(""))
}

/// "Mark as seen" once, long ago, must not swallow what happens to a shorter record later.
#[tokio::test]
async fn seen_once_does_not_hide_a_record_that_became_shorter() {
    for (tag, keep) in [("ac-seen-cut", 50usize), ("ac-seen-gone", 0)] {
        let (data, log) = earlier_run(tag, 200, 120);
        let app = open(&data, &log);
        started(&app, &log);
        call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
        drop(app);
        if keep > 0 {
            forge(&record_of(&data), |_| {}, keep);
        } else {
            std::fs::remove_dir_all(data.join("audit")).unwrap();
            let old = data.join("guard").join("state.json");
            std::fs::File::options().write(true).open(&old).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 3600)).unwrap();
        }
        let app = open(&data, &log);
        app.record(Draft::new("control", "daemon.start", "daemon"));
        let v = started(&app, &log);
        assert_eq!(state(&v).0, "mismatch", "{v}");
        assert_eq!((events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (1, "red"), "{tag}");
        // Looking ends it for this run, and only for this finding.
        call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
        assert_eq!(light(&app).await.0, "green");
        done(app);
    }
}

/// Nothing in the data folder alone can say that the person knows.
#[tokio::test]
async fn a_forged_yes_does_not_silence_the_alarm() {
    let (data, log) = earlier_run("ac-forged-yes", 35, 5);
    let path = record_of(&data);
    forge(&path, |e| if e.seq == 15 { e.resource = Some("harmless".into()) }, usize::MAX);
    let kept = std::fs::read_to_string(&path).unwrap();
    let real = log.lines.lock().unwrap().clone();
    let app = open(&data, &log);
    let key = started(&app, &log)["verdict"]["key"].as_str().unwrap().to_string();
    drop(app);

    // A small file that says so.
    let put_back = |extra: bool| {
        std::fs::write(&path, &kept).unwrap();
        if extra {
            let mut e = lines(&path).last().unwrap().clone();
            (e.seq, e.category, e.action, e.source) = (36, "auditcheck".into(), "auditcheck.known".into(), "user".into());
            e.details = json!({ "sentence": "x", "key": key });
            std::fs::write(&path, kept.clone() + &serde_json::to_string(&e).unwrap() + "\n").unwrap();
        }
        forge(&path, |_| {}, usize::MAX);
        *log.lines.lock().unwrap() = real.clone();
    };
    put_back(false);
    std::fs::create_dir_all(data.join("auditcheck")).unwrap();
    std::fs::write(data.join("auditcheck").join("state.json"), json!({ "known": { "key": key, "at": "2026-12-20T10:00:00Z" } }).to_string()).unwrap();
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((v["known"].as_bool(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (Some(false), 1, "red"), "{v}");
    drop(app);

    // The answer itself, written into the record. A later start writes a fingerprint that
    // covers it: that does not make it the person's either.
    put_back(true);
    for n in 1..=2 {
        let app = open(&data, &log);
        let v = started(&app, &log);
        assert_eq!((v["known"].as_bool(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (Some(false), n, "red"), "{v}");
        drop(app);
    }
    let _ = std::fs::remove_dir_all(data);
}

/// The same folder behind a link: another real path, and so another name.
#[tokio::test]
async fn a_folder_moved_behind_a_link_is_still_the_same_record() {
    let (data, log) = earlier_run("ac-link", 35, 5);
    let moved = data.with_file_name(format!("{}-x", data.file_name().unwrap().to_string_lossy()));
    let _ = std::fs::remove_dir_all(&moved);
    forge(&record_of(&data), |e| if e.seq == 15 { e.resource = Some("harmless".into()) }, usize::MAX);
    std::fs::rename(&data, &moved).unwrap();
    // Started with the same --data as before.
    let app = open(&moved, &log);
    let v = started_as(&app, &log, Path::new(&(data.to_string_lossy().replace('\\', "/") + "/")));
    assert_eq!(state(&v), ("mismatch", "rewritten"), "{v}");
    assert_eq!(light(&app).await.0, "red");
    drop(app);
    // Started with the new path: the record alone cannot tell a moved folder from a copy.
    log.lines.lock().unwrap().truncate(3);
    let app = open(&moved, &log);
    let v = started(&app, &log);
    assert_eq!(state(&v), ("unclear", "other_name"), "{v}");
    let (l, why) = light(&app).await;
    assert_eq!((l.as_str(), events(&app, "auditcheck.unclear").len()), ("yellow", 1), "{why}");
    done(app);
}

/// Lines that only look like fingerprints do not push the real ones out.
#[tokio::test]
async fn a_flood_of_lines_hides_nothing_quietly() {
    let (data, log) = earlier_run("ac-flood", 35, 5);
    forge(&record_of(&data), |e| if e.seq == 15 { e.resource = Some("harmless".into()) }, usize::MAX);
    let junk = |n: usize| {
        let t = Utc::now();
        log.lines.lock().unwrap().extend((0..n).map(|_| ("AgentWarden audit anchor (x".to_string(), t)));
    };
    junk(20_000);
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((state(&v), light(&app).await.0.as_str()), (("mismatch", "rewritten"), "red"), "{v}");
    drop(app);
    // More than is ever looked at: then it says that it does not know.
    junk(warden_platform::oslog::MAX_LINES);
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!((state(&v), light(&app).await.0.as_str(), events(&app, "auditcheck.unclear").len()), (("unclear", "crowded"), "yellow", 1), "{v}");
    assert_eq!(events(&app, "auditcheck.unclear")[0].severity, Severity::Medium);
    done(app);
}

/// Every time in the record set to now, and every file touched.
#[tokio::test]
async fn times_that_say_everything_is_new_do_not_make_it_intact() {
    let (data, log) = earlier_run("ac-times", 35, 120);
    let now = Utc::now().to_rfc3339();
    forge(&record_of(&data), |e| { e.ts = now.clone(); if e.seq == 15 { e.resource = Some("harmless".into()) } }, usize::MAX);
    let app = open(&data, &log);
    let v = started(&app, &log);
    assert_eq!(state(&v), ("unclear", "started_over"), "{v}");
    let said = v["verdict"]["sentence"].as_str().unwrap();
    assert!(said.contains("up to #30") && said.contains("removed together with its data") && said.contains("somebody"), "{said}");
    let (l, why) = light(&app).await;
    assert!(l == "yellow" && why.contains(said), "{l} {why}");
    done(app);
}

/// Not being able to look is not the same as nothing being there.
#[tokio::test]
async fn a_new_record_and_a_log_that_cannot_be_read() {
    for (tag, old) in [("ac-blind-gone", true), ("ac-blind-first", false)] {
        let (data, log) = earlier_run(tag, 30, 180);
        log.refuse.store(true, Ordering::SeqCst);
        std::fs::remove_dir_all(data.join("audit")).unwrap();
        std::fs::write(data.join("guard.json"), "{}").unwrap();
        if old {
            std::fs::File::options().write(true).open(data.join("guard.json")).unwrap().set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 3600)).unwrap();
        }
        let app = open(&data, &log);
        app.record(Draft::new("control", "daemon.start", "daemon"));
        let v = started(&app, &log);
        let said = v["verdict"]["sentence"].as_str().unwrap();
        assert!(!said.contains("no older fingerprint") && said.contains("this account may not read it"), "{said}");
        assert_eq!(state(&v), if old { ("unclear", "started_over") } else { ("unconfirmed", "") }, "{v}");
        assert_eq!((light(&app).await.0.as_str(), said.contains("older than the record")), if old { ("yellow", true) } else { ("green", false) });
        done(app);
    }
}

/// AgentWarden's own entries after a gap are no second change.
#[tokio::test]
async fn one_change_while_running_is_one_alarm() {
    let (data, log) = earlier_run("ac-live", 32, 5);
    let app = open(&data, &log);
    for i in 0..3 {
        app.record(Draft::new("process", "process.start", "test").resource(format!("later-{i}.")));
    }
    app.audit.anchor_now("periodic");
    started(&app, &log);
    let path = record_of(&data);
    let text = std::fs::read_to_string(&path).unwrap();
    let n = text.lines().count();
    std::fs::write(&path, text.lines().take(n - 2).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
    call(&app, "POST", "/api/auditcheck/check", Some(json!({}))).await;
    let v = wait(&app);
    assert_eq!(state(&v), ("mismatch", "cut"), "{v}");
    know(&app, &v).await;
    assert_eq!(light(&app).await.0, "green");
    for _ in 0..2 {
        app.record(Draft::new("process", "process.start", "test").resource("more."));
        call(&app, "POST", "/api/auditcheck/check", Some(json!({}))).await;
        let v = wait(&app);
        assert_eq!((v["verdict"]["state"].as_str(), v["known"].as_bool(), events(&app, "auditcheck.mismatch").len(), light(&app).await.0.as_str()), (Some("mismatch"), Some(true), 1, "green"), "{v}");
    }
    // Also after a restart: the answer is in the record, and its fingerprint outside it.
    let app = restart(app, &log);
    let v = started(&app, &log);
    assert_eq!((v["known"].as_bool(), events(&app, "auditcheck.mismatch").len()), (Some(true), 1), "{v}");
    done(app);
}
