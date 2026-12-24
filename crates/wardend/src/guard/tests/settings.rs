//! The person's settings file, and what holds while it cannot be read.
use super::*;
use crate::guard::store::forget_for_test;

const BEGIN: &str = "AgentWarden could not read your protection settings:";

async fn state(app: &AppRef) -> Value {
    call(app, "GET", "/api/guard/state", None).await.1
}

/// A folder the person protects.
fn letters(app: &AppRef) -> PathBuf {
    home_of(&app.data).unwrap().join("Letters")
}

/// The settings of somebody who is careful, saved on the page.
async fn careful(app: &AppRef) -> Value {
    let (st, v) = call(app, "PUT", "/api/guard/config", Some(json!({ "profile": "strict", "protected_paths": [letters(app)], "when_off": "block_risky" }))).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v["config"].clone()
}

async fn config(app: &AppRef) -> Value {
    call(app, "GET", "/api/guard/config", None).await.1["config"].clone()
}

fn on_disk(app: &AppRef) -> Value {
    serde_json::from_str(&std::fs::read_to_string(app.data.join("guard.json")).unwrap()).unwrap()
}

/// What was recorded about the settings file itself.
fn told(app: &AppRef) -> Vec<Event> {
    events(app, "guard.config").into_iter().filter(|e| e.source == "daemon").collect()
}

#[tokio::test]
async fn settings_that_cannot_be_read_are_kept_and_the_last_ones_stay_in_use() {
    let (app, proj) = setup("g-badcfg");
    let saved = careful(&app).await;
    let file = app.data.join("guard.json");
    // Written by a program that saves "Büro" in the code page of this computer.
    std::fs::write(&file, b"{ \"profile\": \"strict\", \"protected_paths\": [\"D:\\\\B\xFCro\"] }").unwrap();
    forget_for_test(&app);
    let s = state(&app).await;
    assert_eq!(s["light_reason"], format!("{BEGIN} guard.json is not saved as UTF-8 text. It uses the last ones it could read. Your file was kept as guard.json.bad. Check that they are right."));
    assert_eq!((s["light"].as_str(), s["problem"].as_str(), s["problem_stays"].as_bool()), (Some("yellow"), Some("settings"), Some(false)));
    assert_eq!((config(&app).await, on_disk(&app)), (saved.clone(), saved.clone()), "also for the parts that read the file themselves");
    assert!(std::fs::read(app.data.join("guard.json.bad")).unwrap().contains(&0xFC), "the file is kept");
    // The folder the person protects still is, as strictly as they chose.
    let read = message("s1", &proj, "Read", json!({ "file_path": letters(&app).join("a.txt") }));
    assert_eq!(printed(&hook(&app, "PreToolUse", read).await)["hookSpecificOutput"]["permissionDecision"], "deny");
    // The copy decides what holds after a damaged file, so an AI tool cannot change it either.
    let write = message("s1", &proj, "Write", json!({ "file_path": app.data.join("guard").join("last-settings.json"), "content": "{}" }));
    assert_eq!(printed(&hook(&app, "PreToolUse", write).await)["hookSpecificOutput"]["permissionDecision"], "deny");
    let t = told(&app);
    assert_eq!((t.len(), t[0].details["problem"].as_str(), t[0].details["kept_as"].as_str()), (1, Some("settings"), Some("guard.json.bad")));
    let said = warden_core::humanize::describe(&t[0]);
    assert_eq!((said.summary, said.tone), (s["light_reason"].as_str().unwrap().to_string(), "warning"));

    // The next start still has it to say, and records it once only.
    forget_for_test(&app);
    assert_eq!((state(&app).await["light_reason"].clone(), told(&app).len()), (s["light_reason"].clone(), 1));
    call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
    assert_eq!(state(&app).await["light"], "green");
    forget_for_test(&app);
    assert_eq!((state(&app).await["light"].clone(), config(&app).await), (json!("green"), saved.clone()));

    // A second damaged file does not push out the first one, and a file that is gone is no
    // reason to start from nothing either.
    std::fs::write(&file, "{ \"profile\": \"casual\", ").unwrap();
    forget_for_test(&app);
    assert_eq!(state(&app).await["light"], "yellow");
    let kept: Vec<String> = std::fs::read_dir(&app.data).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("guard.json.bad")).collect();
    assert_eq!(kept.len(), 2, "{kept:?}");
    std::fs::remove_file(&file).unwrap();
    forget_for_test(&app);
    assert_eq!((state(&app).await["light"].clone(), config(&app).await), (json!("yellow"), saved.clone()));
    call(&app, "PUT", "/api/guard/config", Some(json!({ "profile": "casual" }))).await;
    assert_eq!(state(&app).await["light"], "green", "choosing again settles it");
    std::fs::remove_file(&file).unwrap();
    forget_for_test(&app);
    let s = state(&app).await;
    assert_eq!((s["profile"].as_str(), s["light_reason"].as_str()), (Some("casual"), Some(format!("{BEGIN} guard.json is gone. It uses the last ones it could read. Check that they are right.").as_str())));
}

#[tokio::test]
async fn settings_nobody_knows_any_more_are_strict_until_the_person_chooses() {
    // The first start of a version that keeps the last settings finds the file damaged already.
    let lost = |tag: &'static str| async move {
        let (app, _) = setup(tag);
        std::fs::write(app.data.join("guard.json"), "{ \"profile\": \"strict\", \"when_off\": ").unwrap();
        app
    };
    let app = lost("g-lostcfg").await;
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), s["profile"].as_str()), (Some("yellow"), Some("strict")));
    assert_eq!(s["light_reason"], format!("{BEGIN} guard.json ends in the middle. It uses the Strict level, which asks more often. Your file was kept as guard.json.bad. Choose your settings again."));
    // Before the repair the next start found no file, took that for "nothing chosen yet", and
    // was casual under a green light.
    forget_for_test(&app);
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), s["profile"].as_str(), told(&app).len()), (Some("yellow"), Some("strict"), 1));
    call(&app, "PUT", "/api/guard/config", Some(json!({ "profile": "casual" }))).await;
    forget_for_test(&app);
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), s["profile"].as_str()), (Some("green"), Some("casual")));

    // "Got it" takes the level the person was shown.
    let app = lost("g-lostcfg2").await;
    state(&app).await;
    call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
    assert_eq!((state(&app).await["light"].clone(), on_disk(&app)["profile"].clone()), (json!("green"), json!("strict")));
    // Nothing chosen yet is no problem.
    let (app, _) = setup("g-nocfg");
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), s["profile"].as_str(), told(&app).len()), (Some("green"), Some("casual"), 0));
}

#[tokio::test]
async fn settings_saved_with_another_editor_are_used() {
    let (app, _) = setup("g-utf16");
    let saved = careful(&app).await;
    let file = app.data.join("guard.json");
    // Notepad's "UTF-16 LE" and what PowerShell's `>` writes; "UTF-8 with BOM".
    let text = r#"{ "profile": "developer", "protected_paths": ["D:\\Büro"] }"#;
    let utf16 = [vec![0xFF, 0xFE], text.encode_utf16().flat_map(u16::to_le_bytes).collect()].concat();
    for bytes in [utf16, [&[0xEF, 0xBB, 0xBF], text.as_bytes()].concat()] {
        std::fs::write(&file, bytes).unwrap();
        forget_for_test(&app);
        let s = state(&app).await;
        assert_eq!((s["light"].as_str(), s["profile"].as_str()), (Some("green"), Some("developer")), "{s}");
        assert_eq!((config(&app).await["protected_paths"][0].as_str(), on_disk(&app)["profile"].as_str()), (Some("D:\\Büro"), Some("developer")), "the hook program reads it, too");
        std::fs::write(&file, saved.to_string()).unwrap();
    }
    assert_eq!(told(&app).len(), 0);
}

/// Any page of the service, as the person at the dashboard.
async fn page(app: &AppRef, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder().method(method).uri(uri).header("host", "127.0.0.1:7878").header("x-warden", "1").header("content-type", "application/json").header("authorization", format!("Bearer {}", app.tokens.user));
    let res = crate::api::router(app.clone()).oneshot(req.body(Body::from(body.map(|b| b.to_string()).unwrap_or_default())).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 4 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn write(file: &Path, text: &str) {
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
}

/// The marks of projects and the choice for Second opinion, in the data folder.
fn choices(app: &AppRef) -> (PathBuf, PathBuf) {
    (app.data.join("chain").join("projects.json"), app.data.join("review").join("config.json"))
}

/// Without these files AgentWarden asks about less than the person chose.
#[tokio::test]
async fn a_choice_of_the_person_that_was_lost_is_on_the_light_until_it_is_seen() {
    let (app, _) = setup("g-lost");
    let (marks, review) = choices(&app);
    write(&marks, "[{ \"path\": ");
    write(&review, "{ \"mode\": \"ref");
    // Both parts read their file when AgentWarden starts.
    let v = page(&app, "GET", "/api/chain", None).await.1;
    assert!(v["problems"][0].as_str().unwrap().ends_with("has been started again. Mark those projects again."), "{v}");
    page(&app, "GET", "/api/review", None).await;
    let light = || async {
        let s = state(&app).await;
        (s["light"].as_str().unwrap().to_string(), s["problem"].as_str().unwrap_or_default().to_string(), s["problem_stays"] == true)
    };
    let yellow = |problem: &str| ("yellow".to_string(), problem.to_string(), false);
    assert_eq!(light().await, yellow("marks"));
    assert!(state(&app).await["light_reason"].as_str().unwrap().starts_with("AgentWarden could not read which projects you marked as not trusted, so it does not ask more there."));
    // After the next start the damaged file is not there any more to tell.
    forget_for_test(&app);
    assert_eq!(light().await, yellow("marks"));
    call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
    assert_eq!(light().await, yellow("review"));
    // Whoever chooses anew needs no more telling.
    assert_eq!(page(&app, "PUT", "/api/review/config", Some(json!({ "mode": "refuse" }))).await.0, StatusCode::OK);
    assert_eq!(state(&app).await["light"], "green");
    forget_for_test(&app);
    assert_eq!(state(&app).await["light"], "green");
}

/// A held file is whole. The page said "Mark those projects again", and whoever did lost the others.
#[cfg(windows)]
#[tokio::test]
async fn choices_another_program_has_open_are_not_lost_and_count_once_they_are_read() {
    use std::os::windows::fs::OpenOptionsExt;
    let hold = |file: &Path| std::fs::OpenOptions::new().read(true).share_mode(0).open(file).unwrap();
    let mark = |folder: &Path| Some(json!({ "path": folder, "state": "untrusted" }));
    let marked = |v: &Value| v["projects"].as_array().unwrap().iter().filter(|p| p["state"] == "untrusted").count();
    let (before, proj) = setup("g-marks");
    let folder = |name: &str| {
        let folder = proj.join(name);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    };
    for name in ["shop", "web"] {
        let (st, v) = page(&before, "PUT", "/api/chain/projects", mark(&folder(name))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
    }
    let whole = std::fs::read_to_string(choices(&before).0).unwrap();

    let (app, _) = setup("g-heldmarks");
    let (marks, review) = choices(&app);
    write(&marks, &whole);
    write(&review, "{ \"mode\": \"refuse\" }");
    let open = (hold(&marks), hold(&review));
    let v = page(&app, "GET", "/api/chain", None).await.1;
    let said = v["problems"][0].as_str().unwrap();
    assert!(said.contains("Your marks are not lost") && !said.contains("again."), "{said}");
    assert_eq!(page(&app, "GET", "/api/review", None).await.1["mode"], "off");
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), s["problem"].as_str(), s["problem_stays"].as_bool()), (Some("yellow"), Some("marks_held"), Some(true)));
    // Nothing is saved over them.
    let (st, v) = page(&app, "PUT", "/api/chain/projects", mark(&folder("third"))).await;
    assert!(st == StatusCode::CONFLICT && v["error"].as_str().unwrap().contains("so nothing was saved"), "{v}");
    assert_eq!(page(&app, "PUT", "/api/review/config", Some(json!({ "mode": "advise" }))).await.0, StatusCode::CONFLICT);
    of(&app).tick(&app);
    assert_eq!(state(&app).await["problem"], "marks_held");
    drop(open);
    assert_eq!(std::fs::read_to_string(&marks).unwrap(), whole);

    // Free again. The next change comes before AgentWarden looked by itself: nothing is lost.
    assert_eq!(page(&app, "PUT", "/api/chain/projects", mark(&folder("third"))).await.0, StatusCode::OK);
    let v = page(&app, "GET", "/api/chain", None).await.1;
    assert_eq!((marked(&v), &v["problems"]), (3, &json!([])));
    assert_eq!(serde_json::from_str::<Value>(&std::fs::read_to_string(&marks).unwrap()).unwrap().as_array().unwrap().len(), 3);
    assert_eq!((page(&app, "GET", "/api/review", None).await.1["mode"].clone(), state(&app).await["light"].clone()), (json!("refuse"), json!("green")));
    assert_eq!(std::fs::read_dir(marks.parent().unwrap()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("projects.json")).count(), 1, "nothing was set aside");

    // By itself, and damaged after all.
    let (app, _) = setup("g-heldthen");
    let (marks, review) = choices(&app);
    write(&marks, &whole);
    write(&review, "{ \"mode\": \"refuse\" }");
    let open = (hold(&marks), hold(&review));
    page(&app, "GET", "/api/chain", None).await;
    page(&app, "GET", "/api/review", None).await;
    drop(open);
    write(&review, "{ \"mode\"");
    of(&app).tick(&app);
    assert_eq!(marked(&page(&app, "GET", "/api/chain", None).await.1), 2);
    let s = state(&app).await;
    assert_eq!((s["problem"].as_str(), s["problem_stays"].as_bool()), (Some("review"), Some(false)));
    let mut health: Vec<_> = app.audit.query(&Filter { category: Some("health".into()), ..Default::default() }).iter().map(|e| (e.resource.clone().unwrap(), e.action.clone(), e.details["held"] == true)).collect();
    health.sort();
    let at = |file: &str, action: &str, held: bool| (file.to_string(), format!("health.{action}"), held);
    assert_eq!(health, [at("config.json", "file_damaged", false), at("config.json", "file_damaged", true), at("projects.json", "file_damaged", true), at("projects.json", "file_read", false)]);
}

/// A backup, a virus scanner or an editor has the file open and lets nobody else read it.
#[cfg(windows)]
#[tokio::test]
async fn settings_another_program_has_open_are_left_alone_and_read_later() {
    use std::os::windows::fs::OpenOptionsExt;
    let hold = |file: &Path| std::fs::OpenOptions::new().read(true).share_mode(0).open(file).unwrap();
    let (app, _) = setup("g-heldcfg");
    let saved = careful(&app).await;
    let file = app.data.join("guard.json");
    // What the person changed by hand while AgentWarden was off.
    let theirs = r#"{ "profile": "strict", "protected_paths": ["D:\\Letters", "D:\\Taxes"], "when_off": "block_risky" }"#;
    std::fs::write(&file, theirs).unwrap();
    let open = hold(&file);
    forget_for_test(&app);
    let s = state(&app).await;
    assert_eq!(s["light_reason"], format!("{BEGIN} another program has guard.json open. It uses the last ones it could read, and keeps trying. Close a program that may have the file open, such as an editor or a backup."));
    assert_eq!((s["light"].as_str(), s["problem_stays"].as_bool()), (Some("yellow"), Some(true)));
    assert_eq!(config(&app).await, saved);
    // Nothing is saved over it, not even by a click on "Got it".
    let (st, v) = call(&app, "PUT", "/api/guard/config", Some(json!({ "profile": "casual" }))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().starts_with("Another program has your protection settings (guard.json) open, so nothing was saved."), "{v}");
    call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
    of(&app).tick(&app);
    assert_eq!((state(&app).await["light"].clone(), config(&app).await), (json!("yellow"), saved.clone()));
    drop(open);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), theirs);

    // Free again: AgentWarden finds out by itself.
    of(&app).tick(&app);
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), config(&app).await["protected_paths"][1].as_str()), (Some("green"), Some("D:\\Taxes")));
    let t: Vec<String> = told(&app).iter().map(|e| warden_core::humanize::describe(e).summary).collect();
    assert_eq!(t.len(), 2);
    assert_eq!(t[1], "AgentWarden could read your protection settings now, and uses them. This changed with it: protected files and folders.");
    assert!(!app.data.join("guard.json.bad").exists());

    // Without earlier settings, and read again by the click on "Save": what the person saw was not
    // their own yet, so that click changes nothing.
    std::fs::remove_file(app.data.join("guard").join("last-settings.json")).unwrap();
    let open = hold(&file);
    forget_for_test(&app);
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), s["profile"].as_str()), (Some("yellow"), Some("strict")));
    assert_eq!(config(&app).await["protected_paths"], json!([]));
    drop(open);
    let (st, v) = call(&app, "PUT", "/api/guard/config", Some(json!({ "when_off": "allow" }))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().starts_with("AgentWarden could read your own settings again just now"), "{v}");
    assert_eq!((config(&app).await["protected_paths"][1].as_str(), state(&app).await["light"].as_str()), (Some("D:\\Taxes"), Some("green")));
    let (st, v) = call(&app, "PUT", "/api/guard/config", Some(json!({ "when_off": "allow" }))).await;
    assert_eq!((st, v["config"]["protected_paths"][1].as_str()), (StatusCode::OK, Some("D:\\Taxes")));

    // The program that had it open deleted it in the end: nothing to wait for any more.
    let open = hold(&file);
    forget_for_test(&app);
    assert_eq!(state(&app).await["problem"], "settings_held");
    drop(open);
    std::fs::remove_file(&file).unwrap();
    of(&app).tick(&app);
    let s = state(&app).await;
    assert_eq!((s["problem"].as_str(), s["light_reason"].as_str()), (Some("settings"), Some(format!("{BEGIN} guard.json is gone. It uses the last ones it could read. Check that they are right.").as_str())));
    assert_eq!(on_disk(&app)["protected_paths"][1], "D:\\Taxes");
}

#[tokio::test]
async fn notes_of_the_light_that_cannot_be_read_are_said() {
    let (app, _) = setup("g-badstate");
    of(&app).missed(warden_core::hz_light::Missed { off: 2, tools: vec!["codex".into()], ..Default::default() });
    std::fs::write(app.data.join("guard").join("state.json"), "{ \"missed\": { \"off\"").unwrap();
    forget_for_test(&app);
    let s = state(&app).await;
    assert_eq!((s["light"].as_str(), s["problem"].as_str(), s["problem_stays"].as_bool()), (Some("yellow"), Some("state"), Some(false)));
    assert!(s["light_reason"].as_str().unwrap().starts_with("AgentWarden could not read its notes from before it started"), "{s}");
    assert_eq!(told(&app).len(), 1);
    call(&app, "POST", "/api/guard/seen", Some(json!({}))).await;
    assert_eq!(state(&app).await["light"], "green");
}
