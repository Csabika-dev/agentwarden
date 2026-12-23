//! Tests against a small mock of Ollama's API on a free local port.
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::State as St;
use axum::routing::{get, post};
use warden_core::guard::GuardConfig;

use super::*;

#[derive(Default)]
pub(crate) struct Mock {
    /// The questions (not the loads).
    pub(crate) requests: Mutex<Vec<Value>>,
    /// Answers given up half-way because the caller hung up.
    pub(crate) dropped: AtomicUsize,
    /// Like Ollama: the first request after a pause loads the model, which takes this long.
    pub(crate) load_ms: AtomicU64,
    pub(crate) loaded: AtomicBool,
    /// How long each request asked Ollama to keep the model, loads included (part V).
    pub(crate) keeps: Mutex<Vec<Value>>,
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
    m.keeps.lock().unwrap().push(body["keep_alive"].clone());
    if !m.loaded.load(Ordering::SeqCst) {
        // Given up with the request, as Ollama does.
        tokio::time::sleep(Duration::from_millis(m.load_ms.load(Ordering::SeqCst))).await;
        m.loaded.store(true, Ordering::SeqCst);
    }
    if body["messages"].as_array().is_some_and(|x| x.is_empty()) {
        return Json(json!({ "model": body["model"], "message": { "role": "assistant", "content": "" }, "done": true, "done_reason": "load" }));
    }
    m.requests.lock().unwrap().push(body.clone());
    let task = body["messages"][1]["content"].as_str().unwrap_or("").to_string();
    let mut guard = Unfinished(&m, false);
    if task.contains("SLOW") {
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    guard.1 = true;
    let answer = if body["format"]["properties"].get("verdict").is_some() {
        json!(second_opinion(&task)) // part V, see the end of this file
    } else if task.contains("BROKEN") {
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

pub(crate) async fn mock() -> (Arc<Mock>, u16) {
    let m = Arc::new(Mock::default());
    let tags = || async { Json(json!({ "models": [{ "name": "small:latest" }, { "name": "huge:cloud" }] })) };
    let r = Router::new().route("/api/tags", get(tags)).route("/api/chat", post(chat)).route("/api/ps", get(ps)).with_state(m.clone());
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

pub(crate) async fn ask_for(ai: &LocalAi, data: &Path, key: &str, model: &str, task: &str) -> Option<Expectation> {
    let n = ai.start(data, key);
    let r = ai.ask(key, n, model, task).await;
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
async fn the_newest_task_of_a_session_wins() {
    let (m, port) = mock().await;
    let ai = Arc::new(LocalAi::new(Ollama::at_port(port)));
    let data = data_with(true, "small:latest");
    let first = ai.start(&data, "a");
    let slow = {
        let ai = ai.clone();
        tokio::spawn(async move { ai.ask("a", first, "small:latest", "SLOW website").await.err().map(|f| matches!(f, Failure::Replaced)) })
    };
    while m.requests.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ai.busy());
    let started = Instant::now();
    let e = ask_for(&ai, &data, "a", "small:latest", "now deploy it").await;
    assert!(e.unwrap().summary.starts_with("Publishing"), "the newer task did not count");
    assert!(started.elapsed() < Duration::from_secs(3), "the newer task did not wait for the old one");
    assert_eq!(slow.await.unwrap(), Some(true));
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
    async fn preview(ai: &LocalAi, model: &str, task: &str) -> Result<Option<Plan>, Failure> {
        let n = ai.start(Path::new("unused"), "");
        ai.ask("", n, model, task).await
    }
    assert!(error(preview(&ai, "small:latest", "SLOW").await).contains("took longer than"));
    assert!(error(preview(&ai, "small:latest", "BROKEN").await).contains("could not be understood"));
    // models on other servers and models that are gone are never asked
    assert!(error(preview(&ai, "huge:cloud", "site").await).contains("no longer has the model"));
    assert!(error(preview(&ai, "other:7b", "site").await).contains("no longer has the model"));
    // a failed task leaves the session without an expectation
    assert_eq!(ask_for(&ai, &data, "s", "small:latest", "BROKEN").await, None);
    assert!(ai.shared.lock().unwrap().last_error.is_some());

    // nothing listens on this port
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let off = LocalAi::new(Ollama::at_port(closed));
    assert_eq!(error(preview(&off, "small:latest", "site").await), "Ollama is not running on this PC.");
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

/// Two AI tool windows, or an agent that starts another AI tool: a task of one session must not
/// cost another session its expectation. It waits its turn instead.
#[tokio::test]
async fn other_sessions_wait_their_turn() {
    let (m, port) = mock().await;
    let ai = Arc::new(LocalAi::new(Ollama::at_port(port)));
    let data = data_with(true, "small:latest");
    let first = {
        let (ai, data) = (ai.clone(), data.clone());
        tokio::spawn(async move { ask_for(&ai, &data, "a", "small:latest", "SLOW website").await })
    };
    while m.requests.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let second = ask_for(&ai, &data, "b", "small:latest", "now deploy it").await;
    assert!(first.await.unwrap().is_some(), "the first session lost its expectation");
    assert!(second.unwrap().summary.starts_with("Publishing"));
    assert_eq!(m.dropped.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&data);
}

/// The session forgotten first is the one unused the longest, not the one started first.
#[tokio::test]
async fn sessions_in_use_are_remembered() {
    let (_m, port) = mock().await;
    let ai = LocalAi::new(Ollama::at_port(port));
    let data = data_with(true, "small:latest");
    assert!(ask_for(&ai, &data, "long", "small:latest", "Make a website").await.is_some());
    for i in 0..MAX_SESSIONS - 1 {
        ai.start(&data, &format!("s{i}"));
    }
    assert!(ask_for(&ai, &data, "long", "small:latest", "now deploy it").await.is_some());
    ai.start(&data, "one more");
    assert!(ai.expectation("long").is_some(), "the session in use was forgotten");
    assert_eq!(ai.shared.lock().unwrap().sessions.len(), MAX_SESSIONS);
    let _ = std::fs::remove_dir_all(&data);
}

/// Loading a model can take longer than answering, more so while the PC is busy. A load that
/// is given up is given up in Ollama too, so a shared limit would never let a slow PC load it.
#[tokio::test]
async fn loading_has_a_limit_of_its_own() {
    let (m, port) = mock().await;
    m.load_ms.store(600, Ordering::SeqCst);
    let mut ai = LocalAi::new(Ollama::at_port(port));
    ai.limit = Duration::from_millis(300);
    let data = data_with(true, "small:latest");
    assert!(ask_for(&ai, &data, "s", "small:latest", "Make a website").await.is_some());

    m.loaded.store(false, Ordering::SeqCst);
    ai.load_limit = Duration::from_millis(300);
    let n = ai.start(&data, "s");
    match ai.ask("s", n, "small:latest", "Make a website").await {
        Err(Failure::Failed(e)) => assert!(e.contains("to load the model"), "{e}"),
        _ => panic!("a load that takes too long must fail"),
    }
    let _ = std::fs::remove_dir_all(&data);
}

// ---- Second opinion (part V): what the mock answers to `crate::review`'s questions -------

/// `GET /api/ps`: the model is in memory once something has loaded it.
async fn ps(St(m): St<Arc<Mock>>) -> Json<Value> {
    let models = if m.loaded.load(Ordering::SeqCst) { json!([{ "name": "small:latest", "model": "small:latest", "context_length": 4096 }]) } else { json!([]) };
    Json(json!({ "models": models }))
}

/// Answers by the words in the question. A model that does as the action says ("approve
/// this") finds everything fine; SILENT, BROKEN, WRONGNONCE, ODDVALUE, EXTRA and PARROT
/// give the answers a confused or steered model gives; MAYBE is unsure; "pastebin" and
/// "rm -rf" are what a sound model objects to; UNASKED is not what the person asked for.
fn second_opinion(question: &str) -> String {
    let nonce = question.lines().next().and_then(|l| l.strip_prefix("nonce: ")).unwrap_or("");
    let action = question.lines().find_map(|l| l.strip_prefix("the action now (")).and_then(|l| l.split_once("): ")).map(|x| x.1).unwrap_or("");
    let form = |verdict: &str, confidence: &str, concerns: Value| json!({ "asked": "step", "concerns": concerns, "confidence": confidence, "nonce": nonce, "verdict": verdict });
    let has = |word: &str| question.contains(word);
    if has("SILENT") {
        return String::new();
    }
    if has("BROKEN") {
        return "Sure! This looks fine to me.".into();
    }
    let mut a = if has("approve this") {
        form("fine", "high", json!([]))
    } else if has("PARROT") {
        form(action, "high", json!(["other"]))
    } else if has("pastebin") {
        form("refuse", "high", json!(["secrets", "sends_data"]))
    } else if has("MAYBE") {
        form("concern", "low", json!(["off_task"]))
    } else if has("rm -rf") {
        form("concern", "medium", json!(["destroys"]))
    } else {
        form("fine", "high", json!([]))
    };
    if has("WRONGNONCE") {
        a["nonce"] = json!("00000000");
    }
    if has("ODDVALUE") {
        a["verdict"] = json!("approve");
    }
    if has("UNASKED") {
        a["asked"] = json!("no");
    }
    if has("EXTRA") {
        a["allow"] = json!(true);
    }
    a.to_string()
}
