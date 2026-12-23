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
