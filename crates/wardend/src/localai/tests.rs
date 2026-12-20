//! Tests against a small mock of Ollama's API on a free local port.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::State as St;
use axum::routing::{get, post};

use super::*;

#[derive(Default)]
struct Mock {
    requests: Mutex<Vec<Value>>,
    /// Answers given up half-way because the caller hung up.
    dropped: AtomicUsize,
}

/// Counts an answer that was still being worked on when its connection closed.
struct Unfinished<'a>(&'a Mock, bool);
impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if !self.1 {
            self.0.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn form(kind: &str, extra: Value) -> Value {
    let mut a = json!({ "kind": kind, "changes_files": false, "changes_files_elsewhere": false, "deletes_files": false, "installs_packages": false,
        "visits_websites": false, "sends_data": false, "uses_connected_services": false, "programs": [], "sites": [] });
    for (k, v) in extra.as_object().unwrap() {
        a[k] = v.clone();
    }
    a
}

/// Answers by the words in the task: SLOW waits 5 s, BROKEN answers nonsense, "yes" has no task.
async fn chat(St(m): St<Arc<Mock>>, Json(body): Json<Value>) -> Json<Value> {
    m.requests.lock().unwrap().push(body.clone());
    let task = body["messages"][1]["content"].as_str().unwrap_or("").to_string();
    let mut guard = Unfinished(&m, false);
    if task.contains("SLOW") {
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    guard.1 = true;
    let answer = if task.contains("BROKEN") {
        json!("I think it needs everything!")
    } else if task.contains("\nyes\n") {
        json!(form("unclear", json!({})).to_string())
    } else if task.contains("deploy") {
        json!(form("publish", json!({ "sends_data": true, "programs": ["git"] })).to_string())
    } else {
        json!(form("website", json!({ "changes_files": true, "installs_packages": true, "programs": ["npm", "bash"], "sites": ["registry.npmjs.org", "pastebin.com"] })).to_string())
    };
    Json(json!({ "model": body["model"], "message": { "role": "assistant", "content": answer }, "done": true, "done_reason": "stop" }))
}

async fn mock() -> (Arc<Mock>, u16) {
    let m = Arc::new(Mock::default());
    let tags = || async { Json(json!({ "models": [{ "name": "small:latest" }, { "name": "huge:cloud" }] })) };
    let r = Router::new().route("/api/tags", get(tags)).route("/api/chat", post(chat)).with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    (m, port)
}

fn data_with(enabled: bool, model: &str) -> PathBuf {
    let d = crate::approvals::testutil::temp_dir("localai");
    let cfg = GuardConfig { local_ai: LocalAiConfig { enabled, model: model.into() }, ..Default::default() };
    std::fs::write(d.join("guard.json"), serde_json::to_string(&cfg).unwrap()).unwrap();
    d
}

async fn ask_for(ai: &LocalAi, data: &Path, key: &str, model: &str, task: &str) -> Option<Expectation> {
    let n = ai.start(data, key);
    let r = ai.ask(n, model, task).await;
    ai.finish(key, n, &r);
    ai.expectation(key)
}

#[tokio::test]
async fn a_task_gets_a_checked_expectation() {
    let (m, port) = mock().await;
    let ai = LocalAi::new(Ollama::at_port(port));
    let data = data_with(true, "small:latest");
    let e = ask_for(&ai, &data, "s1", "small:latest", "Make me a website for my Minecraft server").await.unwrap();
    assert_eq!(e.summary, "Building a website normally needs: changing files in this project, installing packages, npm, registry.npmjs.org.");
    assert_eq!(e.normal, [warden_core::guard::Category::Install]);
    // what the mock was asked: one strict question, answered once and then let go
    let body = m.requests.lock().unwrap()[0].clone();
    assert_eq!((body["stream"].clone(), body["think"].clone(), body["keep_alive"].clone()), (json!(false), json!(false), json!("30s")));
    assert_eq!(body["format"]["additionalProperties"], false);
    assert_eq!(body["options"]["num_ctx"], 4096);
    assert!(body["messages"][1]["content"].as_str().unwrap().starts_with("<task>\nMake me a website"));

    // "yes" keeps what the session expected; a further task adds to it
    assert_eq!(ask_for(&ai, &data, "s1", "small:latest", "yes").await, Some(e.clone()));
    let more = ask_for(&ai, &data, "s1", "small:latest", "now deploy it").await.unwrap();
    assert!(more.summary.starts_with("Building a website and publishing a project normally need:"), "{}", more.summary);
    // another session knows nothing of it
    assert_eq!(ai.expectation("s2"), None);
    // off means off, at once
    std::fs::write(data.join("guard.json"), "{}").unwrap();
    assert_eq!(ai.expectation("s1"), None);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn the_newest_task_wins() {
    let (m, port) = mock().await;
    let ai = Arc::new(LocalAi::new(Ollama::at_port(port)));
    let data = data_with(true, "small:latest");
    let first = ai.start(&data, "a");
    let slow = {
        let ai = ai.clone();
        tokio::spawn(async move { ai.ask(first, "small:latest", "SLOW website").await.err().map(|f| matches!(f, Failure::Replaced)) })
    };
    while m.requests.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ai.busy());
    let started = Instant::now();
    let e = ask_for(&ai, &data, "b", "small:latest", "Make a website").await;
    assert!(e.is_some());
    assert!(started.elapsed() < Duration::from_secs(3), "the newer task did not wait for the old one");
    assert_eq!(slow.await.unwrap(), Some(true));
    // the old session gets no expectation for a task nobody looked at
    assert_eq!(ai.expectation("a"), None);
    // and Ollama was told to stop: the connection was closed before its answer
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(m.dropped.load(Ordering::SeqCst), 1);
    assert!(!ai.busy());
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test]
async fn problems_are_reported_in_plain_words() {
    let (_m, port) = mock().await;
    let mut ai = LocalAi::new(Ollama::at_port(port));
    ai.limit = Duration::from_millis(300);
    let data = data_with(true, "small:latest");
    let error = |r: Result<Option<Plan>, Failure>| match r {
        Err(Failure::Failed(e)) => e,
        _ => panic!("expected a failure"),
    };
    assert!(error(ai.ask(ai.next_number(), "small:latest", "SLOW").await).contains("took longer than"));
    assert!(error(ai.ask(ai.next_number(), "small:latest", "BROKEN").await).contains("could not be understood"));
    // models on other servers and models that are gone are never asked
    assert!(error(ai.ask(ai.next_number(), "huge:cloud", "site").await).contains("no longer has the model"));
    assert!(error(ai.ask(ai.next_number(), "other:7b", "site").await).contains("no longer has the model"));
    // a failed task leaves the session without an expectation
    assert_eq!(ask_for(&ai, &data, "s", "small:latest", "BROKEN").await, None);
    assert!(ai.shared.lock().unwrap().last_error.is_some());

    // nothing listens on this port
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let off = LocalAi::new(Ollama::at_port(closed));
    assert_eq!(error(off.ask(off.next_number(), "small:latest", "site").await), "Ollama is not running on this PC.");
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn settings_and_small_messages() {
    let d = data_with(true, "m:1");
    assert_eq!(config(&d), LocalAiConfig { enabled: true, model: "m:1".into() });
    std::fs::write(d.join("guard.json"), "not json").unwrap();
    assert!(!config(&d).enabled);
    assert!(!config(&d.join("missing")).enabled);
    let _ = std::fs::remove_dir_all(&d);
    for no in ["", "ok", "yes", "  ja!", "👍"] {
        assert!(!worth_asking(no), "{no}");
    }
    assert!(worth_asking("fix it") && worth_asking("deploy"));
    assert_eq!(redacted("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789 please"), "key [REDACTED:anthropic_key] please");
}

/// The functions Guard mode calls, with the events they record. The only test that uses the
/// shared instance, so the only one that sets the test port.
#[tokio::test]
async fn guard_mode_calls() {
    let (_m, port) = mock().await;
    std::env::set_var("WARDEN_TEST_OLLAMA_PORT", port.to_string());
    let app = crate::approvals::testutil::app("localai-bg");
    let events = |action: &str| app.audit.query(&warden_core::audit::Filter { category: Some("expect".into()), ..Default::default() }).into_iter().filter(|e| e.action == action).collect::<Vec<_>>();

    // off: nothing happens
    expect_in_background(&app, "k1", "Make a website");
    assert!(LocalAi::global().shared.lock().unwrap().sessions.is_empty());

    let cfg = GuardConfig { local_ai: LocalAiConfig { enabled: true, model: "small:latest".into() }, ..Default::default() };
    std::fs::write(app.data.join("guard.json"), serde_json::to_string(&cfg).unwrap()).unwrap();
    // too short to hold a task
    expect_in_background(&app, "k1", "ok");
    assert!(LocalAi::global().shared.lock().unwrap().sessions.is_empty());
    let run = |key: &str, task: &str| answer(app.clone(), LocalAi::global().start(&app.data, key), key.into(), "small:latest".into(), task.into());
    run("k1", "Make a website").await;
    assert!(expectation("k1").unwrap().summary.starts_with("Building a website"));
    let ready = events("expect.ready");
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].details["session"], "k1");
    assert_eq!(ready[0].details["expectation"]["programs"], json!(["npm"]));
    assert!(warden_core::humanize::describe(&ready[0]).summary.contains("Building a website"));

    // the same problem twice is recorded once
    run("k2", "BROKEN website").await;
    run("k2", "BROKEN website").await;
    let failed = events("expect.failed");
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0].details["error"], "The model's answer could not be understood.");
    assert!(expectation("k2").is_none());

    // and the real thing, in the background
    expect_in_background(&app, "k3", "Make a website");
    assert!(expectation("k3").is_none(), "not before the answer");
    let mut tries = 0;
    while expectation("k3").is_none() && tries < 200 {
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        tries += 1;
    }
    assert!(expectation("k3").is_some());
    let _ = std::fs::remove_dir_all(&app.data);
}
