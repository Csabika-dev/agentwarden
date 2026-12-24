//! Sandboxes whose settings file cannot be used at a start: kept, said and listed, never left
//! out in silence.
use super::*;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;
use warden_core::audit::Filter;
use warden_core::event::Event;

/// A start of the service on this data folder.
fn start(data: &Path) -> AppRef {
    let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
    let tokens = crate::state::ApiTokens { user: "1".repeat(64), analyzer: "2".repeat(64), guard: "9".repeat(64) };
    let iso = Arc::new(warden_core::platform::UnsupportedIsolator("test"));
    let app: AppRef = Arc::new(crate::state::App::new(data.to_path_buf(), tokens, audit, iso, data.to_path_buf(), None).unwrap());
    load_all(&app);
    app
}

fn data(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wardend-load-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    crate::testdir::remove_after_test(&d);
    d
}

/// A sandbox's folder and what its file says.
fn put(data: &Path, id: &str) -> (PathBuf, String) {
    let dir = data.join("sandboxes").join(id);
    let ws = dir.join("workspace");
    std::fs::create_dir_all(&ws).unwrap();
    let meta: SandboxMeta = serde_json::from_value(json!({
        "id": id, "name": "Shop \"helper\"", "created": warden_core::now_rfc3339(), "agent": { "kind": "command", "command": "cmd" },
        "identity": { "name": id, "sid": "S-1-15-2-1" }, "workspace": ws, "grants": [{ "path": "C:/code/shop", "access": "read" }],
        "network": NetworkPolicy::default(), "gateway": GatewayPolicy::default(), "limits": Limits::default(), "gateway_token": "aw-sbx-test",
    }))
    .unwrap();
    let text = serde_json::to_string_pretty(&meta).unwrap();
    std::fs::write(dir.join("sandbox.json"), &text).unwrap();
    (dir, text)
}

async fn get(app: &AppRef, uri: &str) -> Value {
    let req = Request::builder().uri(uri).header("host", "127.0.0.1:7910").header("authorization", format!("Bearer {}", app.tokens.user));
    let res = crate::api::router(app.clone()).oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

fn told(app: &AppRef) -> Vec<Event> {
    app.audit.query(&Filter { category: Some("health".into()), since_seq: Some(0), ..Default::default() }).into_iter().filter(|e| e.action == "health.file_damaged").collect()
}

#[tokio::test]
async fn a_damaged_sandbox_is_kept_said_and_listed() {
    let data = data("bad");
    let tag = std::process::id();
    let (_, good) = put(&data, &format!("fine{tag}"));
    let (ran_dir, ran) = put(&data, &format!("ran{tag}"));
    let mut meta: Value = serde_json::from_str(&ran).unwrap();
    meta["ext"]["changes"]["checkpoints"] = json!([{ "id": "c1", "created": warden_core::now_rfc3339(), "reason": "run", "roots": [], "files": 0, "bytes": 0, "stored_bytes": 0, "uncovered": 0, "complete": true, "duration_ms": 0 }]);
    std::fs::write(ran_dir.join("sandbox.json"), meta.to_string()).unwrap();
    std::fs::create_dir_all(data.join("sandboxes").join("never-finished").join("workspace")).unwrap();
    let line = |n: usize, to: &str| good.lines().enumerate().map(|(i, l)| if i + 1 == n { to } else { l }).collect::<Vec<_>>().join("\n");
    let cases: Vec<(&str, Vec<u8>, &str, &str)> = vec![
        ("bad-1", good.as_bytes()[..good.len() / 2].to_vec(), "Its settings file ends in the middle.", "Shop \"helper\""),
        ("bad-2", vec![], "Its settings file is empty.", ""),
        ("bad-3", vec![0; good.len()], "Its settings file is empty.", ""),
        ("bad-4", line(9, "  \"command\": <<<").into_bytes(), "Its settings file is damaged in line 9.", "Shop \"helper\""),
        ("bad-5", vec![0xff, 0xfe, 0x80, b'x'], "Its settings file is damaged in line 1.", ""),
        ("bad-6", b"{}".to_vec(), "Its settings file is damaged in line 1.", ""),
    ];
    for (id, bytes, ..) in &cases {
        let (dir, _) = put(&data, id);
        std::fs::write(dir.join("sandbox.json"), bytes).unwrap();
    }

    let mut listed = vec![];
    for run in 1..=2 {
        let app = start(&data);
        let s = get(&app, "/api/status").await;
        let list = s["damaged_sandboxes"].as_array().unwrap().iter().filter(|d| d["id"].as_str().unwrap().starts_with("bad-")).cloned().collect::<Vec<_>>();
        assert_eq!(list.len(), cases.len(), "{s}");
        for (id, bytes, reason, name) in &cases {
            let d = list.iter().find(|d| d["id"] == *id).unwrap();
            let dir = data.join("sandboxes").join(id);
            assert_eq!(d.as_object().unwrap().keys().cloned().collect::<Vec<_>>(), ["folder", "id", "name", "reason", "ts"]);
            assert_eq!((d["name"].as_str().unwrap(), d["folder"].as_str().unwrap()), (*name, dir.to_str().unwrap()));
            assert_eq!(d["reason"], format!("{reason} It is kept as sandbox.json.bad."), "start {run}");
            assert!(!dir.join("sandbox.json").exists() && std::fs::read(dir.join("sandbox.json.bad")).unwrap() == *bytes, "{id}: the file is kept as it was");
        }
        // Said once, with the folder, and not again at every start.
        let evs = told(&app);
        assert_eq!(evs.len(), cases.len(), "start {run}");
        for (id, ..) in &cases {
            let e = evs.iter().find(|e| e.details["folder"] == data.join("sandboxes").join(id).to_str().unwrap()).unwrap();
            assert_eq!((e.severity, e.details["file"].as_str(), e.details["kept_as"].as_str(), e.details["error"].is_string()), (Severity::Medium, Some("sandbox.json"), Some("sandbox.json.bad"), true));
        }
        if run == 1 {
            // The others are opened as ever, and the list of sandboxes holds only them.
            let l = get(&app, "/api/sandboxes").await;
            let mut ids: Vec<_> = l.as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap().to_string()).collect();
            ids.sort();
            assert_eq!(ids, [format!("fine{tag}"), format!("ran{tag}")]);
            // One whose agent never ran has not "finished": it still waits for its first start.
            assert_eq!(app.sandbox(&format!("fine{tag}")).unwrap().status(), "created");
            assert_eq!(app.sandbox(&format!("ran{tag}")).unwrap().status(), "stopped");
            assert_eq!(s["damaged_sandboxes"].as_array().unwrap().len(), cases.len(), "neither the good one nor one that was never finished");
        }
        listed = list;
        // A folder that the person has deleted is no longer listed.
        if run == 2 {
            std::fs::remove_dir_all(data.join("sandboxes").join("bad-6")).unwrap();
            assert_eq!(app.damaged().iter().filter(|d| d.id.starts_with("bad-")).count(), cases.len() - 1);
        }
    }
    assert!(!listed.is_empty());

    // Damaged once more after the person put something back: the first file is not overwritten.
    let dir = data.join("sandboxes").join("bad-1");
    std::fs::write(dir.join("sandbox.json"), "{ again").unwrap();
    let app = start(&data);
    assert_eq!(std::fs::read(dir.join("sandbox.json.bad")).unwrap(), cases[0].1);
    let kept = told(&app).last().unwrap().details["kept_as"].as_str().unwrap().to_string();
    assert!(kept.starts_with("sandbox.json.bad-2"), "{kept}");
    assert_eq!(std::fs::read_to_string(dir.join(&kept)).unwrap(), "{ again");
}

/// Written by a later version, or changed by hand: not ours to put aside.
#[tokio::test]
async fn a_whole_file_that_this_version_cannot_use_stays_in_place() {
    let data = data("other");
    let (dir, good) = put(&data, "later");
    let text = good.replace("\"access\": \"read\"", "\"access\": \"look-only\"");
    assert_ne!(text, good);
    std::fs::write(dir.join("sandbox.json"), &text).unwrap();
    let app = start(&data);
    let d = app.damaged().remove(0);
    assert!(d.name == "Shop \"helper\"" && d.reason.starts_with("This version of AgentWarden cannot use its settings file: unknown variant `look-only`"), "{d:?}");
    assert_eq!(std::fs::read_to_string(dir.join("sandbox.json")).unwrap(), text);
    assert!(told(&app).is_empty() && !dir.join("sandbox.json.bad").exists());
}

/// A backup or a virus scanner holds the file.
#[cfg(windows)]
#[tokio::test]
async fn a_file_that_is_in_use_is_not_a_damaged_one() {
    use std::os::windows::fs::OpenOptionsExt;
    let data = data("busy");
    let id = format!("busy{}", std::process::id());
    let (dir, good) = put(&data, &id);
    let file = dir.join("sandbox.json");
    let hold = || std::fs::OpenOptions::new().read(true).share_mode(0).open(&file).unwrap();
    let held = hold();
    let app = start(&data);
    let d = app.damaged().remove(0);
    assert!(d.reason.starts_with("Its settings file could not be read: ") && d.id == id, "{d:?}");
    assert!(told(&app).is_empty() && app.sandbox(&id).is_none());
    drop(held);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), good, "left alone");
    // Only for a moment: the start waits for it.
    let held = hold();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
    });
    let app = start(&data);
    assert!(app.damaged().is_empty() && app.sandbox(&id).is_some());
    // What keeps a good file from being opened is said as well. (Its pipes are taken: by the start above.)
    let app = start(&data);
    let d = app.damaged().remove(0);
    assert!(d.reason.starts_with("Its settings file is fine, but AgentWarden could not set the sandbox up: ") && d.name == "Shop \"helper\"", "{d:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), good);
}
