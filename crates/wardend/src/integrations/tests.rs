//! Tests of protecting and unprotecting, against a home folder made up for each test.
//! Nothing here reads `guard::home()`: the real settings of the tools on this PC stay out of it.
use std::sync::Arc;

use super::*;
use crate::state::ApiTokens;

/// A made-up home folder, removed again when the test ends.
pub struct Scratch {
    pub dir: PathBuf,
    pub env: Env,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("aw-int-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let home = dir.join("home");
    let (appdata, local_appdata) = (home.join(crate::guard::SETTINGS), home.join(crate::guard::LOCAL_SETTINGS));
    let env = Env { appdata, local_appdata, prefixes: vec![dir.join("usr")], apps: vec![dir.join("Applications")], home, data: dir.join("data"), strict: false, projects: vec![] };
    for folder in [&env.appdata, &env.local_appdata] {
        std::fs::create_dir_all(folder).unwrap();
    }
    Scratch { dir, env }
}

/// A usual place for the check program, and one with a space in it.
pub const PLAIN: &str = if cfg!(windows) { r"C:\AgentWarden\warden-guard.exe" } else { "/opt/agentwarden/warden-guard" };
pub const SPACED: &str = if cfg!(windows) { r"C:\Program Files\AgentWarden\warden-guard.exe" } else { "/Users/jo/Library/Application Support/AgentWarden/warden-guard" };

/// What a tool's settings hold for one of those two: on Windows the bare path, or `windows` with
/// the path in it, and one form for all on Linux and macOS.
pub fn line(program: &str, rest: &str, windows: &str) -> String {
    let form = if cfg!(windows) { windows } else { "'{}'" };
    format!("{} {rest}", form.replace("{}", program))
}

/// A file that stands for the check program (it only has to be there, and to be allowed to run).
pub fn stand_in(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
}

impl Scratch {
    pub fn program(&self) -> PathBuf {
        let path = self.dir.join("AgentWarden").join(crate::guard::PROGRAM);
        stand_in(&path);
        path
    }

    pub fn app(&self) -> AppRef {
        let data = self.dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let iso: Arc<dyn warden_core::platform::Isolator> = Arc::new(warden_core::platform::UnsupportedIsolator("test"));
        let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        let tokens = ApiTokens { user: "1".repeat(64), analyzer: "2".repeat(64), guard: "9".repeat(64) };
        Arc::new(App::new(data.clone(), tokens, audit, iso, data, None).unwrap())
    }

    /// Makes every tool look installed.
    fn install_all(&self) {
        for folder in [".claude", ".codex", ".copilot", ".gemini/config", ".cursor", ".grok"] {
            std::fs::create_dir_all(self.env.home.join(folder)).unwrap();
        }
        std::fs::write(self.env.home.join(".gemini").join("settings.json"), "{}\n").unwrap();
    }
}

/// The `integration` events recorded so far: (action, tool id).
pub fn events(app: &App) -> Vec<(String, String)> {
    let log = std::fs::read_to_string(app.audit.path()).unwrap_or_default();
    log.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["category"] == "integration")
        .map(|e| (e["action"].as_str().unwrap().to_string(), e["details"]["tool_id"].as_str().unwrap().to_string()))
        .collect()
}

fn entry_of(env: &Env, program: Option<&Path>, id: &str) -> Value {
    list_with(env, program).0.into_iter().find(|e| e["id"] == id).unwrap()
}

fn backups(app: &App) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(app.data.join("integrations").join("backups")).into_iter().flatten().flatten().map(|e| e.path()).collect();
    dirs.sort();
    dirs
}

const CLAUDE_SETTINGS: &str = "{\r\n  \"model\": \"opus\",\r\n  \"env\": { \"ANTHROPIC_API_KEY\": \"sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789\" },\r\n  \"hooks\": {\r\n    \"PreToolUse\": [\r\n      { \"matcher\": \"Bash\", \"hooks\": [ { \"type\": \"command\", \"command\": \"my-lint.exe\" } ] }\r\n    ]\r\n  }\r\n}\r\n";

/// The check program is missing here (the tests run from a folder of their own): the answer
/// says so, and that installing again repairs it.
#[tokio::test]
async fn protect_says_why_it_cannot() {
    use tower::ServiceExt;
    let app = crate::api::test_app_for("int-why");
    // No tool with this name, so nothing is written even where a check program is found.
    let req = axum::http::Request::builder().method("POST").uri("/api/integrations/no-such-tool/protect").header("host", "127.0.0.1:7878")
        .header("x-warden", "1").header("authorization", format!("Bearer {}", app.tokens.user)).body(axum::body::Body::empty()).unwrap();
    let res = crate::api::router(app).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let body = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    let why = serde_json::from_slice::<Value>(&body).unwrap()["error"].as_str().unwrap().to_string();
    assert!(why.contains("is missing next to wardend") && why.contains("Install AgentWarden again"), "{why}");
}

#[test]
fn protect_twice_then_remove_gives_back_the_persons_file() {
    let s = scratch("roundtrip");
    let (app, program) = (s.app(), s.program());
    std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
    let file = claude::ClaudeCode.hook_file(&s.env);
    std::fs::write(&file, CLAUDE_SETTINGS).unwrap();
    assert_eq!(entry_of(&s.env, Some(&program), "claude-code")["status"], "off");

    let entry = protect(&app, &s.env, &program, "claude-code", true, "user").ok().unwrap();
    assert_eq!((entry["status"].as_str(), entry["level"].as_str(), entry["skill"].as_bool()), (Some("protected"), Some("full"), Some(true)));
    assert_eq!(entry["next_step"], Value::Null);
    let protected = std::fs::read_to_string(&file).unwrap();
    assert!(protected.contains("my-lint.exe") && protected.contains("\"claude-code\"") && protected.contains("\r\n"));
    let skill = s.env.home.join(".claude").join("skills").join("agentwarden-safety").join("SKILL.md");
    assert!(std::fs::read_to_string(&skill).unwrap().starts_with("---\nname: agentwarden-safety\n"));

    // The file as it was is in the backup, written before anything changed.
    let backup = &backups(&app)[0];
    assert_eq!(std::fs::read_to_string(backup.join("0-settings.json")).unwrap(), CLAUDE_SETTINGS);
    let index = std::fs::read_to_string(backup.join("index.txt")).unwrap();
    assert!(index.contains("0-settings.json") && index.contains("(new file)") && index.contains("SKILL.md"), "{index}");

    // A second time: nothing to write, no second backup, no second event.
    protect(&app, &s.env, &program, "claude-code", true, "user").ok().unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), protected);
    assert_eq!(backups(&app).len(), 1);
    assert_eq!(events(&app), [("integration.protected".to_string(), "claude-code".to_string())]);

    // The person edits the file in between; removing still takes out exactly AgentWarden's part.
    let edited = protected.replace("\"opus\"", "\"sonnet\"");
    std::fs::write(&file, &edited).unwrap();
    let entry = unprotect(&app, &s.env, Some(&program), "claude-code", true, "user").ok().unwrap();
    assert_eq!((entry["status"].as_str(), entry["level"].as_str(), entry["skill"].as_bool()), (Some("off"), Some("none"), Some(false)));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), CLAUDE_SETTINGS.replace("\"opus\"", "\"sonnet\""));
    assert!(!skill.exists() && !skill.parent().unwrap().exists(), "the skill and its folder are gone");
    assert_eq!(events(&app).last().unwrap().0, "integration.removed");
    // Removing again changes nothing.
    unprotect(&app, &s.env, Some(&program), "claude-code", true, "user").ok().unwrap();
    assert_eq!(events(&app).len(), 2);
}

#[test]
fn a_file_that_cannot_be_read_is_not_touched() {
    let s = scratch("unreadable");
    let (app, program) = (s.app(), s.program());
    s.install_all();
    let cases: [(&str, PathBuf, &[u8]); 3] = [
        ("claude-code", claude::ClaudeCode.hook_file(&s.env), b"{ \"hooks\": { \"PreToolUse\": [ "),
        ("cursor", cursor::Cursor.hook_file(&s.env), b"{ \"version\": 1, \"hooks\": [] }"),
        ("codex", codex::Codex.hook_file(&s.env), b"\xff\xfe{\x00}\x00"),
    ];
    for (id, file, bytes) in cases {
        std::fs::write(&file, bytes).unwrap();
        let Err(Fail(status, why)) = protect(&app, &s.env, &program, id, true, "user") else { panic!("{id} must be refused") };
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(why.contains(&file.display().to_string()), "{why}");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "{id}");
        assert!(preview(&s.env, Ok(&program), id, true, false).is_err());
        // Removing from a file that cannot be read is refused too. A file that can be read
        // and merely has nothing of AgentWarden's in it is left alone without complaint.
        assert_eq!(unprotect(&app, &s.env, Some(&program), id, true, "user").is_err(), id != "cursor", "{id}");
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "{id}");
    }
    assert!(backups(&app).is_empty() && events(&app).is_empty());
    assert!(!s.env.home.join(".agents").exists(), "no skill either: nothing was half done");
    // The list says why instead of pretending.
    let entry = entry_of(&s.env, Some(&program), "claude-code");
    assert_eq!(entry["status"], "off");
    assert!(entry["checks"].as_array().unwrap().iter().any(|c| c.as_str().unwrap().contains("could not be read")));
}

#[test]
fn every_tool_can_be_protected_and_put_back() {
    let s = scratch("all");
    let (app, program) = (s.app(), s.program());
    assert!(list_with(&s.env, Some(&program)).0.iter().all(|e| matches!(e["status"].as_str(), Some("not_installed" | "not_supported"))));
    // A tool that is not there is not written to.
    let Err(Fail(status, why)) = protect(&app, &s.env, &program, "codex", true, "user") else { panic!() };
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(why.contains(concat!("was not found on ", this_pc!())), "{why}");
    assert!(!s.env.home.join(".codex").exists());

    s.install_all();
    let before: Vec<(PathBuf, Option<String>)> = tools().into_iter().map(|t| t.hook_file(&s.env)).map(|f| (f.clone(), std::fs::read_to_string(&f).ok())).collect();
    for tool in tools() {
        let entry = protect(&app, &s.env, &program, tool.id(), true, "user").ok().unwrap();
        // Codex waits for the person's approval in Codex itself; everything else is done.
        let expected = if tool.id() == "codex" { "needs_attention" } else { "protected" };
        assert_eq!(entry["status"], expected, "{}", tool.id());
        assert_eq!(entry["skill"], true);
        let tried = ["claude-code", "codex", "copilot", "gemini"].contains(&tool.id());
        assert_eq!(entry["built_from_docs"], !tried);
        assert_eq!(entry["tested_on"].as_array().unwrap().iter().any(|s| s == "Windows"), tried);
        let checks: Vec<&str> = entry["checks"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(checks.contains(&"Built from the tool's documentation; not yet tested with the real program."), !tried);
        assert_eq!(checks.iter().any(|c| c.starts_with("Tested with the real program on Windows") && c.ends_with(&format!("not yet on {SYSTEM}."))), tried && !tool.tested_on().contains(&SYSTEM), "{checks:?}");
        // Every row says what happens while AgentWarden is off, and whether the tool tells the
        // person (`tells_the_person` in the hook program).
        let off: Vec<&str> = entry["limits"].as_array().unwrap().iter().filter_map(Value::as_str).filter(|l| l.starts_with("If AgentWarden is not running, ")).collect();
        let tells = ["claude-code", "codex", "gemini"].contains(&tool.id());
        assert!(matches!(off[..], [l] if l.contains(if tells { " tells you so when " } else { ", and nothing in " })), "{}: {off:?}", tool.id());
        // What was written is what the dialect of that tool is registered for.
        let found = hooks_in(tool, &tool.hook_file(&s.env));
        assert!(!found.is_empty() && found.iter().all(|o| same_file(&o.program, &program)), "{}", tool.id());
    }
    let codex = entry_of(&s.env, Some(&program), "codex");
    assert!(codex["next_step"].as_str().unwrap().contains("/hooks"));
    assert_eq!(codex["level"], "advice", "not approved yet: only the skill's advice is in effect");
    // Waiting for that approval is a step for the person, not something that broke.
    assert!(list_with(&s.env, Some(&program)).1.is_empty());

    // Self-protection covers every file that now holds a hook, the three skill folders,
    // and the three other files that can switch a check off or hold its approval (VS Code's
    // settings are in one of two places on Linux).
    let managed = managed_in(&s.env);
    assert_eq!(managed.len(), 7 + 3 + 3 + usize::from(cfg!(target_os = "linux")), "{managed:?}");
    assert!(managed.contains(&s.env.home.join(".agents").join("skills").join("agentwarden-safety")));
    for switch in [s.env.home.join(".codex").join("config.toml"), s.env.home.join(".copilot").join("settings.json"), s.env.appdata.join("Code").join("User").join("settings.json")] {
        assert!(managed.contains(&switch), "{}", switch.display());
    }

    // The shared skill folder stays until the last tool that reads it is unprotected.
    let shared = s.env.home.join(".agents").join("skills").join("agentwarden-safety").join("SKILL.md");
    for (n, tool) in tools().into_iter().enumerate() {
        assert_eq!(unprotect(&app, &s.env, Some(&program), tool.id(), true, "user").ok().unwrap()["status"], "off", "{}", tool.id());
        assert_eq!(shared.exists(), n < 6, "after {}", tool.id());
    }
    for (file, text) in before {
        assert_eq!(std::fs::read_to_string(&file).ok(), text, "{}", file.display());
    }
    assert!(managed_in(&s.env).is_empty());
    assert_eq!(events(&app).len(), 14);
}

#[test]
fn notices_when_protection_stops_working() {
    let s = scratch("drift");
    let (app, program) = (s.app(), s.program());
    s.install_all();
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    let file = gemini::GeminiCli.hook_file(&s.env);
    let good = std::fs::read_to_string(&file).unwrap();
    let status = |program: Option<&Path>| {
        let e = entry_of(&s.env, program, "gemini");
        (e["status"].as_str().unwrap().to_string(), e["next_step"].as_str().unwrap_or_default().to_string(), e["checks"].to_string())
    };
    assert_eq!(status(Some(&program)).0, "protected");
    // The daemon cannot find its own check program: what is in the file still counts.
    assert_eq!(status(None).0, "protected");

    // 1. Someone removed half of it.
    let doc: Value = jsonedit::value(&good).unwrap();
    std::fs::write(&file, jsonedit::remove(&good, &[jsonedit::Seg::Key("hooks"), jsonedit::Seg::Key("AfterTool")]).unwrap()).unwrap();
    assert!(doc["hooks"]["AfterTool"].is_array());
    let (state, next, checks) = status(Some(&program));
    assert_eq!(state, "needs_attention");
    assert!(next.contains("Click Protect") && checks.contains("4 of 5 entries"), "{next} {checks}");
    // Protect repairs it. (What was missing now stands last, which changes nothing.)
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    assert_eq!(jsonedit::value(&std::fs::read_to_string(&file).unwrap()).unwrap(), doc);
    assert_eq!(status(Some(&program)).0, "protected");

    // 2. A setting switches hooks off.
    std::fs::write(&file, good.replacen('{', "{\n  \"hooksConfig\": { \"enabled\": false },", 1)).unwrap();
    let (state, next, _) = status(Some(&program));
    assert_eq!(state, "needs_attention");
    assert!(next.contains("hooksConfig"), "{next}");
    std::fs::write(&file, &good).unwrap();

    // 3. The hook points to another copy of AgentWarden, then to a program that is gone.
    let moved = s.dir.join("Other place").join(crate::guard::PROGRAM);
    stand_in(&moved);
    protect(&app, &s.env, &moved, "gemini", false, "user").ok().unwrap();
    assert_eq!(status(Some(&moved)).0, "protected");
    let look = || {
        let (list, broken) = list_with(&s.env, Some(&program));
        let e = list.iter().find(|e| e["id"] == "gemini").unwrap();
        assert!(e["status"] == "needs_attention" && e["level"] == "none" && e["next_step"] == "Click Protect to point it at this copy.", "{e}");
        assert!(checked_and_waiting(&list).0.is_empty(), "this AgentWarden does not check it");
        (e["checks"].to_string(), e["why"].as_str().unwrap().to_string(), broken.len())
    };
    let (checks, why, broken) = look();
    assert!(checks.contains("starts another copy of AgentWarden (") && checks.contains("that is not running, so nothing is checked."), "{checks}");
    assert_eq!((why.as_str(), broken), ("Its check starts another copy of AgentWarden that is not running, so nothing is checked.", 1), "it was protected here");
    // Never protected here: something to know about, and nothing that broke.
    remember(&s.env.data, "gemini", false).unwrap();
    assert_eq!(look().2, 0);
    remember(&s.env.data, "gemini", true).unwrap();
    // The small file next to that program says whom it asks: a copy that runs, or this very one
    // by another name.
    let theirs = s.dir.join("their data");
    let names = |data: &Path| std::fs::write(moved.with_file_name("warden-guard.json"), json!({ "data": data, "port": crate::guard::own_port(), "pid": std::process::id() }).to_string()).unwrap();
    names(&theirs);
    assert!(look().1.ends_with("that is not running, so nothing is checked."), "its process is there, and its data folder is not in use");
    let running = crate::state::lock_data_dir(&theirs).unwrap();
    let (checks, why, _) = look();
    assert!(checks.contains("That copy decides what Gemini CLI may do, not this one."), "{checks}");
    assert_eq!(why, "Another copy of AgentWarden checks this tool, not this one.");
    drop(running);
    names(&s.env.data);
    assert_eq!(status(Some(&program)).0, "protected", "it asks this one");
    std::fs::remove_file(moved.with_file_name("warden-guard.json")).unwrap();
    std::fs::remove_file(&moved).unwrap();
    let (state, _, checks) = status(Some(&program));
    assert_eq!(state, "needs_attention");
    assert!(checks.contains("no longer there"), "{checks}");
    // 4. It is there, but this system may not start it, which copies on some disks do.
    #[cfg(unix)]
    {
        stand_in(&moved);
        std::fs::set_permissions(&moved, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        let (state, next, checks) = status(Some(&moved));
        assert_eq!(state, "needs_attention");
        assert!(checks.contains("does not run: warden-guard has no permission to run.") && !checks.contains("is in place"), "{checks}");
        assert!(next.starts_with("Allow it in a terminal with chmod +x '") && next.ends_with("Other place/warden-guard', then click Protect."), "{next}");
        std::fs::remove_file(&moved).unwrap();
    }

    // What broke is recorded once, not on every look at the list.
    let before = events(&app).len();
    for _ in 0..3 {
        let (_, broken) = list_with(&s.env, Some(&program));
        assert_eq!(broken.len(), 1);
        report_broken(&app, broken);
    }
    assert_eq!(events(&app)[before..], [("integration.broken".to_string(), "gemini".to_string())]);
    // Repaired, then broken again: recorded again.
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    report_broken(&app, list_with(&s.env, Some(&program)).1);
    std::fs::remove_file(&program).unwrap();
    report_broken(&app, list_with(&s.env, Some(&program)).1);
    assert_eq!(events(&app).last().unwrap().0, "integration.broken");
    assert_eq!(events(&app).iter().filter(|e| e.0 == "integration.broken").count(), 2);
}

#[test]
fn a_check_that_vanished_is_reported_and_not_shown_as_off() {
    let s = scratch("vanished");
    let (app, program) = (s.app(), s.program());
    s.install_all();
    let file = gemini::GeminiCli.hook_file(&s.env);
    let state = || {
        let e = entry_of(&s.env, Some(&program), "gemini");
        (e["status"].as_str().unwrap().to_string(), e["level"].as_str().unwrap().to_string(), e["checks"].to_string(), list_with(&s.env, Some(&program)).1.len())
    };
    // Never protected: no hooks is simply "off".
    assert_eq!((state().0.as_str(), state().3), ("off", 0));
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    assert_eq!(state().0, "protected");

    // The tool, a sync program or something unfriendly rewrote the file without the check.
    std::fs::write(&file, "{}\n").unwrap();
    let (status, level, checks, broken) = state();
    assert_eq!((status.as_str(), level.as_str(), broken), ("needs_attention", "none", 1));
    assert!(checks.contains("is no longer in") && checks.contains("is not checked"), "{checks}");
    assert!(entry_of(&s.env, Some(&program), "gemini")["next_step"].as_str().unwrap().contains("Click Protect"));
    // The same for a file that turned into something unreadable, or went away.
    std::fs::write(&file, "{ \"hooks\": ").unwrap();
    assert!(state().2.contains("can no longer be read") && state().3 == 1);
    // Deleting the file makes Gemini CLI look as if it was not installed. Still reported.
    std::fs::remove_file(&file).unwrap();
    assert!(!gemini::GeminiCli.installed(&s.env));
    assert_eq!((state().0.as_str(), state().3), ("needs_attention", 1));

    // Protect puts it back; Remove protection is the way to say "I meant that".
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    assert_eq!((state().0.as_str(), state().3), ("protected", 0));
    std::fs::remove_file(&file).unwrap();
    unprotect(&app, &s.env, Some(&program), "gemini", false, "user").ok().unwrap();
    assert_eq!((state().0.as_str(), state().3), ("not_installed", 0));
}

#[test]
fn a_changed_entry_is_not_shown_as_protected() {
    let s = scratch("tampered");
    let (app, program) = (s.app(), s.program());
    s.install_all();
    // Each change leaves an entry that still starts warden-guard.exe and checks nothing,
    // or not in time, or without Claude Code waiting for the answer.
    let cases: [(&str, &str, &str); 5] = [
        ("gemini", "\"matcher\": \"*\"", "\"matcher\": \"^activate_skill$\""),
        ("gemini", " BeforeTool\"", " BeforeTool | Out-Null\""),
        ("claude-code", "\"timeout\": 150", "\"timeout\": 1, \"async\": true"),
        ("cursor", "\"timeout\": 60", "\"timeout\": 60, \"matcher\": \"Grep\""),
        ("grok", " PreToolUse\"", " PreToolUse; exit 0\""),
    ];
    for (id, from, to) in cases {
        let tool = known(id).ok().unwrap();
        let file = tool.hook_file(&s.env);
        protect(&app, &s.env, &program, id, false, "user").ok().unwrap();
        let good = std::fs::read_to_string(&file).unwrap();
        assert!(good.contains(from), "{id}: {from} is not in {good}");
        std::fs::write(&file, good.replacen(from, to, 1)).unwrap();

        let entry = entry_of(&s.env, Some(&program), id);
        assert_eq!((entry["status"].as_str(), entry["level"].as_str()), (Some("needs_attention"), Some("none")), "{id} {to}");
        assert!(entry["checks"].to_string().contains("is not as AgentWarden wrote it"), "{id} {to}: {}", entry["checks"]);
        assert!(entry["next_step"].as_str().unwrap().contains("Click Protect"));
        let (_, broken) = list_with(&s.env, Some(&program));
        assert!(broken.iter().any(|(b, _, p)| *b == id && p.broken), "{id} {to}: recorded as broken");

        assert_eq!(protect(&app, &s.env, &program, id, false, "user").ok().unwrap()["status"], "protected", "{id} {to}");
        assert_eq!(jsonedit::value(&std::fs::read_to_string(&file).unwrap()).unwrap(), jsonedit::value(&good).unwrap(), "{id} {to}");
        unprotect(&app, &s.env, Some(&program), id, false, "user").ok().unwrap();
    }
}

#[test]
fn a_change_of_profile_shows_until_protect_is_clicked_again() {
    let s = scratch("profile");
    let (app, program) = (s.app(), s.program());
    s.install_all();
    let strict = Env { strict: true, ..s.env.clone() };
    for id in ["cursor", "grok", "copilot"] {
        let tool = known(id).ok().unwrap();
        protect(&app, &s.env, &program, id, false, "user").ok().unwrap();
        // The person chooses Strict in Guard mode's settings; the entries are still the old ones.
        let entry = entry_of(&strict, Some(&program), id);
        assert_eq!(entry["status"], "needs_attention", "{id}");
        assert_eq!(entry["level"], tool.level(), "{id}: the check still runs");
        assert!(entry["checks"].to_string().contains("before you chose the Strict profile"), "{id}: {}", entry["checks"]);
        assert_eq!(entry["next_step"], "Click Protect to apply the Strict profile.");
        assert_eq!(entry["why"], OTHER_LEVEL, "{id}");
        let (list, broken) = list_with(&strict, Some(&program));
        assert!(broken.is_empty(), "{id}: out of date, not broken");
        // STOP ALL reaches it, and the light says that something is left to do.
        let (checked, waiting) = checked_and_waiting(&list);
        assert!(checked.contains(&&json!(id)) && waiting.contains(&&json!(id)), "{id}: {checked:?} {waiting:?}");

        assert_eq!(protect(&app, &strict, &program, id, false, "user").ok().unwrap()["status"], "protected", "{id}");
        // And back again.
        let entry = entry_of(&s.env, Some(&program), id);
        assert!(entry["status"] == "needs_attention" && entry["checks"].to_string().contains("was written for the Strict profile"), "{id}: {}", entry["checks"]);
        assert_eq!(protect(&app, &s.env, &program, id, false, "user").ok().unwrap()["status"], "protected", "{id}");
    }
}

/// What AgentWarden 0.2.1 wrote for these tools, taken from its files.
#[cfg(windows)]
fn by_021(id: &str, program: &Path, strict: bool) -> Value {
    let run = |event: &str| format!("& '{}' hook {id} {event}", program.display());
    match id {
        "codex" => {
            let mut before = json!({ "type": "command", "command": run("PreToolUse"), "timeout": 120, "statusMessage": "AgentWarden check" });
            if strict {
                before["onFailure"] = json!("block");
            }
            json!({ "hooks": {
                "SessionStart": [{ "matcher": "startup|resume|clear|compact|fork", "hooks": [{ "type": "command", "command": run("SessionStart"), "timeout": 10 }] }],
                "PreToolUse": [{ "matcher": "*", "hooks": [before] }],
                "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": run("PostToolUse"), "timeout": 30, "statusMessage": "AgentWarden scan" }] }],
                "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": run("UserPromptSubmit"), "timeout": 10 }] }],
            } })
        }
        "copilot" => {
            let hook = |event: &str, missing: &str, seconds: u64| json!([{ "type": "command", "powershell": format!("{}; {missing}exit $LASTEXITCODE", run(event)), "timeoutSec": seconds }]);
            let one = "if ($null -eq $LASTEXITCODE) { exit 1 }; ";
            json!({ "version": 1, "hooks": {
                "preToolUse": hook("preToolUse", if strict { "if ($null -eq $LASTEXITCODE) { exit 2 }; " } else { "" }, 120),
                "postToolUse": hook("postToolUse", one, 30),
                "postToolUseFailure": hook("postToolUseFailure", one, 30),
            } })
        }
        _ => {
            let hook = |event: &str, name: &str, ms: u64| json!([{ "matcher": "*", "hooks": [{ "name": name, "type": "command", "command": run(event), "timeout": ms }] }]);
            json!({ "ui": { "theme": "dark" }, "hooks": { "BeforeTool": hook("BeforeTool", "agentwarden-pre", 120_000), "AfterTool": hook("AfterTool", "agentwarden-post", 30_000) } })
        }
    }
}

/// An update alone changes nothing: what 0.2.1 set up still checks each step, so it counts, and
/// the light stays green. (Claude Code has a test of its own.) It wrote these on Windows only.
#[cfg(windows)]
#[test]
fn what_021_wrote_still_counts_and_can_be_updated() {
    for (id, strict) in ["codex", "copilot", "gemini"].into_iter().flat_map(|id| [(id, false), (id, true)]) {
        let mut s = scratch(&format!("old-{id}-{strict}"));
        s.env.strict = strict;
        let app = s.app();
        let program = s.dir.join("Agent Warden").join("warden-guard.exe");
        let tool = known(id).ok().unwrap();
        let file = tool.hook_file(&s.env);
        let notes = s.env.data.join("integrations");
        for folder in [program.parent().unwrap(), file.parent().unwrap(), &notes] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(&program, b"").unwrap();
        let old = serde_json::to_string_pretty(&by_021(id, &program, strict)).unwrap();
        // The files as 0.2.1 left them, with its notes about what it created and, for Codex,
        // the approvals the person gave.
        let as_before = || {
            std::fs::write(&file, &old).unwrap();
            std::fs::write(notes.join("protected.txt"), id).unwrap();
            let f = file.display();
            std::fs::write(notes.join("created.txt"), if id == "gemini" { format!("{f}\thooks\n{f}\thooks.AfterTool\n{f}\thooks.BeforeTool") } else { f.to_string() }).unwrap();
            if id == "codex" {
                let approvals: String = ["session_start", "pre_tool_use", "post_tool_use", "user_prompt_submit"].iter().map(|e| format!("[hooks.state.'{f}:{e}:0:0']\ntrusted_hash = \"sha256:{e}\"\n\n")).collect();
                std::fs::write(file.with_file_name("config.toml"), approvals).unwrap();
            }
        };
        let gone = || if id == "gemini" { jsonedit::value(&std::fs::read_to_string(&file).unwrap()).unwrap() == json!({ "ui": { "theme": "dark" } }) } else { !file.exists() };
        let look = |env: &Env| entry(tool, env, Some(&program));
        as_before();

        let (e, broken) = look(&s.env);
        assert_eq!((e["status"].as_str(), e["level"].as_str(), e["next_step"].is_null(), broken.is_none()), (Some("protected"), Some("partial"), true, true), "{id} {strict}: {e}");
        assert!(e["update"].as_str().unwrap().starts_with("Update the check, and AgentWarden also records "), "{e}");
        // Choosing another profile is said as with the entries of today. (Gemini CLI has one form.)
        let (e, broken) = look(&Env { strict: !strict, ..s.env.clone() });
        if id == "gemini" {
            assert!(e["status"] == "protected" && e["update"].is_string(), "{e}");
        } else {
            assert!(e["status"] == "needs_attention" && e["level"] == "partial" && e["update"].is_null() && broken.is_none() && e["checks"].to_string().contains("the Strict profile"), "{id} {strict}: {e}");
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), old, "nothing is changed before the person says so");

        // One of the older entries gone: that is no older form, that is a check with a hole.
        let mut less = by_021(id, &program, strict);
        less["hooks"].as_object_mut().unwrap().remove(match id { "codex" => "PostToolUse", "copilot" => "postToolUse", _ => "AfterTool" }).unwrap();
        std::fs::write(&file, less.to_string()).unwrap();
        let (e, broken) = look(&s.env);
        assert!(e["status"] == "needs_attention" && e["update"].is_null() && broken.is_some_and(|p| p.what.contains("is missing")), "{id} {strict}: {e}");

        // "Remove protection" takes out the older entries, too.
        as_before();
        assert_eq!(unprotect(&app, &s.env, Some(&program), id, false, "user").ok().unwrap()["status"], "off", "{id} {strict}");
        assert!(gone(), "{id} {strict}");

        // "Update the check" writes the entries of today, each once. Codex skips the new ones
        // until the person approves them, and still asks before each step.
        as_before();
        let e = protect(&app, &s.env, &program, id, false, "user").ok().unwrap();
        assert_eq!((e["status"].as_str(), e["level"].as_str(), e["update"].is_null()), (Some(if id == "codex" { "needs_attention" } else { "protected" }), Some("partial"), true), "{id} {strict}: {e}");
        assert_eq!(e["checks"].to_string().contains("Codex still asks AgentWarden before each step, but its approval covers 2 of the 5 entries"), id == "codex", "{e}");
        let doc = jsonedit::value(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let wanted = tool.entries(&s.env, &program).unwrap();
        assert_eq!(doc["hooks"].as_object().unwrap().len(), wanted.len(), "{id}");
        assert!(wanted.iter().all(|(event, entry)| doc["hooks"][*event] == json!([entry.to_value()])), "{id} {strict}: {doc}");
        unprotect(&app, &s.env, Some(&program), id, false, "user").ok().unwrap();
        assert!(gone(), "{id} {strict}");
        assert!(!events(&app).iter().any(|(action, _)| action == "integration.broken"), "{id} {strict}");
    }
}

#[test]
fn a_failure_halfway_is_recorded_with_what_was_written() {
    let s = scratch("halfway");
    let (app, program) = (s.app(), s.program());
    std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
    let file = claude::ClaudeCode.hook_file(&s.env);
    // A file sits where the skill's folder would go, so the second write cannot happen.
    std::fs::write(s.env.home.join(".claude").join("skills"), "not a folder").unwrap();

    let Err(Fail(status, why)) = protect(&app, &s.env, &program, "claude-code", true, "user") else { panic!("the skill cannot be written") };
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(why.contains("SKILL.md"), "{why}");
    // The first file was written, and the log says so instead of saying nothing.
    assert!(std::fs::read_to_string(&file).unwrap().contains(crate::guard::PROGRAM));
    let log = std::fs::read_to_string(app.audit.path()).unwrap();
    let event: Value = log.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|e| e["action"] == "integration.protected").expect("recorded");
    assert_eq!(event["details"]["files"], json!([file]));
    assert!(event["details"]["failed"].as_str().unwrap().contains("SKILL.md"), "{event}");
    assert_eq!(event["details"]["skill"], false);
    // Only what was really created is remembered as created.
    assert_eq!(lines(&created_list(&app.data)), [file.display().to_string()]);
    let entry = entry_of(&s.env, Some(&program), "claude-code");
    assert_eq!((entry["status"].as_str(), entry["skill"].as_bool()), (Some("protected"), Some(false)));

    // Removing takes the half that was written away again.
    unprotect(&app, &s.env, Some(&program), "claude-code", true, "user").ok().unwrap();
    assert!(!file.exists());
    assert_eq!(entry_of(&s.env, Some(&program), "claude-code")["status"], "off");
    assert_eq!(events(&app).iter().map(|e| e.0.as_str()).collect::<Vec<_>>(), ["integration.protected", "integration.removed"]);
}

#[test]
fn a_file_saved_by_someone_else_in_between_is_not_overwritten() {
    let s = scratch("race");
    let (app, program) = (s.app(), s.program());
    std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
    let file = claude::ClaudeCode.hook_file(&s.env);
    std::fs::write(&file, CLAUDE_SETTINGS).unwrap();
    let changes = plan_protect(&claude::ClaudeCode, &s.env, &program, false).unwrap();
    // Claude Code saves its settings after AgentWarden read them and before it writes.
    let theirs = CLAUDE_SETTINGS.replace("\"opus\"", "\"sonnet\"");
    std::fs::write(&file, &theirs).unwrap();
    let mut done = vec![];
    let err = plain(&apply(&app.data, "claude-code-protect", &changes, &mut done).unwrap_err());
    assert!(err.contains("was changed by another program") && err.contains("Try again"), "{err}");
    assert!(done.is_empty());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), theirs);
    // Trying again works, on top of their change.
    protect(&app, &s.env, &program, "claude-code", false, "user").ok().unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\"sonnet\"") && text.contains(crate::guard::PROGRAM));
}

/// False: Windows lets only administrators and Developer Mode make links.
fn link_file(real: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(real, link);
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(real, link);
    made.inspect_err(|e| eprintln!("skipped: no link could be made here ({e})")).is_ok()
}

/// AgentWarden made the file, and the person has put it with their other settings since and linked
/// it (`stow --adopt`). Were only the link removed, the entries would come back with the next one.
#[test]
fn a_file_of_its_own_that_is_a_link_now_loses_the_entries_not_the_link() {
    let s = scratch("adopted");
    let (app, program) = (s.app(), s.program());
    let file = claude::ClaudeCode.hook_file(&s.env);
    let real = s.dir.join("dotfiles").join("claude-settings.json");
    std::fs::create_dir_all(real.parent().unwrap()).unwrap();
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    protect(&app, &s.env, &program, "claude-code", false, "user").ok().unwrap();
    std::fs::rename(&file, &real).unwrap();
    if !link_file(&real, &file) {
        return;
    }
    unprotect(&app, &s.env, Some(&program), "claude-code", false, "user").ok().unwrap();
    assert!(std::fs::symlink_metadata(&file).is_ok_and(|m| m.file_type().is_symlink()), "the link is the person's");
    let left = std::fs::read_to_string(&real).unwrap();
    assert!(!left.contains(crate::guard::PROGRAM), "{left}");
    assert!(serde_json::from_str::<Value>(&left).is_ok(), "{left}");
    assert_eq!(entry_of(&s.env, Some(&program), "claude-code")["status"], "off");
}

#[test]
fn a_settings_file_that_is_a_link_stays_a_link() {
    let s = scratch("link");
    let (app, program) = (s.app(), s.program());
    std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
    let file = claude::ClaudeCode.hook_file(&s.env);
    let real = s.dir.join("dotfiles").join("claude-settings.json");
    std::fs::create_dir_all(real.parent().unwrap()).unwrap();
    std::fs::write(&real, CLAUDE_SETTINGS).unwrap();
    if !link_file(&real, &file) {
        return;
    }
    protect(&app, &s.env, &program, "claude-code", false, "user").ok().unwrap();
    assert!(std::fs::symlink_metadata(&file).unwrap().file_type().is_symlink(), "the link was replaced by a file");
    assert!(std::fs::read_to_string(&real).unwrap().contains(crate::guard::PROGRAM));
    unprotect(&app, &s.env, Some(&program), "claude-code", false, "user").ok().unwrap();
    assert!(std::fs::symlink_metadata(&file).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(&real).unwrap(), CLAUDE_SETTINGS);
    // The disk with the real file is not there at the moment: the link stays then, too.
    std::fs::remove_file(&real).unwrap();
    let why = protect(&app, &s.env, &program, "claude-code", false, "user").err().unwrap().1;
    assert!(why.contains("it is a link to") && why.contains("dotfiles"), "{why}");
    assert!(std::fs::symlink_metadata(&file).unwrap().file_type().is_symlink() && !real.exists());
}

#[test]
fn a_huge_settings_file_is_left_alone() {
    let s = scratch("huge");
    let (app, program) = (s.app(), s.program());
    std::fs::create_dir_all(s.env.home.join(".cursor")).unwrap();
    let file = cursor::Cursor.hook_file(&s.env);
    // Valid settings, only far too many of them.
    let huge = format!("{{ \"version\": 1, \"hooks\": {{}}, \"x\": \"{}\" }}", "a".repeat(MAX_FILE as usize));
    std::fs::write(&file, &huge).unwrap();
    assert!(read(&file).is_err() && settings(&file).is_none());
    let Err(Fail(status, why)) = protect(&app, &s.env, &program, "cursor", false, "user") else { panic!("must be refused") };
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(why.contains("larger than 1 MB"), "{why}");
    assert!(preview(&s.env, Ok(&program), "cursor", false, false).is_err());
    assert_eq!(std::fs::metadata(&file).unwrap().len(), huge.len() as u64);
    let entry = entry_of(&s.env, Some(&program), "cursor");
    assert!(entry["status"] == "off" && entry["checks"].to_string().contains("could not be read"), "{entry}");
    assert!(backups(&app).is_empty() && events(&app).is_empty());
    // Just under the limit is read as before.
    std::fs::write(&file, &huge[..huge.len() - 100]).unwrap();
    assert!(read(&file).unwrap().is_some());
}

#[test]
fn an_empty_list_of_the_persons_own_survives_protect_and_remove() {
    let s = scratch("lists");
    let (app, program) = (s.app(), s.program());
    s.install_all();
    let cases = [
        ("claude-code", "{\n  \"model\": \"x\",\n  \"hooks\": {}\n}\n"),
        ("codex", "{\n  \"hooks\": {\n    \"PreToolUse\": [],\n    \"Stop\": []\n  }\n}\n"),
        ("cursor", "{\n  \"version\": 1,\n  \"hooks\": {\n    \"preToolUse\": []\n  }\n}\n"),
    ];
    for (id, original) in cases {
        let file = known(id).ok().unwrap().hook_file(&s.env);
        std::fs::write(&file, original).unwrap();
        protect(&app, &s.env, &program, id, false, "user").ok().unwrap();
        // Written a second time for another profile, so what AgentWarden made has to be
        // remembered across changes, not worked out from the file as it is then.
        protect(&app, &Env { strict: true, ..s.env.clone() }, &program, id, false, "user").ok().unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains(crate::guard::PROGRAM));
        unprotect(&app, &s.env, Some(&program), id, false, "user").ok().unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original, "{id}");
    }
    assert!(lines(&created_list(&app.data)).is_empty(), "nothing is left to remember");
    // A file AgentWarden made itself goes away whole, as before.
    let file = grok::Grok.hook_file(&s.env);
    assert!(!file.exists());
    protect(&app, &s.env, &program, "grok", false, "user").ok().unwrap();
    assert_eq!(lines(&created_list(&app.data)), [file.display().to_string()]);
    unprotect(&app, &s.env, Some(&program), "grok", false, "user").ok().unwrap();
    assert!(!file.exists());

    // A file AgentWarden made and the person then put their own settings in is theirs
    // from the moment the protection is removed.
    let file = gemini::GeminiCli.hook_file(&s.env);
    std::fs::remove_file(&file).unwrap();
    // (Without the file only its installation says that Gemini CLI is there.)
    let npm = if cfg!(windows) { s.env.appdata.join("npm").join("gemini.cmd") } else { s.dir.join("usr/lib/node_modules/@google/gemini-cli/package.json") };
    std::fs::create_dir_all(npm.parent().unwrap()).unwrap();
    std::fs::write(npm, "").unwrap();
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    let theirs = std::fs::read_to_string(&file).unwrap().replacen('{', "{\n  \"theme\": \"dark\",", 1);
    std::fs::write(&file, &theirs).unwrap();
    unprotect(&app, &s.env, Some(&program), "gemini", false, "user").ok().unwrap();
    assert!(std::fs::read_to_string(&file).unwrap().contains("\"theme\": \"dark\""));
    assert!(lines(&created_list(&app.data)).is_empty());
    let own = "{\n  \"hooks\": {}\n}\n";
    std::fs::write(&file, own).unwrap();
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    unprotect(&app, &s.env, Some(&program), "gemini", false, "user").ok().unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), own);
}

#[test]
fn the_backup_just_made_is_never_thrown_away() {
    let s = scratch("prune");
    let (app, program) = (s.app(), s.program());
    std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
    std::fs::write(claude::ClaudeCode.hook_file(&s.env), CLAUDE_SETTINGS).unwrap();
    // Folders with a later date in their name: a clock that was wrong once, or a planted folder.
    let root = app.data.join("integrations").join("backups");
    for n in 0..45 {
        std::fs::create_dir_all(root.join(format!("2999{n:04}-000000000-claude-code-protect"))).unwrap();
    }
    protect(&app, &s.env, &program, "claude-code", false, "user").ok().unwrap();
    let all = backups(&app);
    assert_eq!(all.len(), 40);
    let fresh: Vec<&PathBuf> = all.iter().filter(|d| d.join("0-settings.json").is_file()).collect();
    assert_eq!(fresh.len(), 1, "the backup of this change is there");
    assert_eq!(std::fs::read_to_string(fresh[0].join("0-settings.json")).unwrap(), CLAUDE_SETTINGS);
}

/// The dashboard's request to a service whose AI tools are in `s`'s home folder.
async fn ask(app: &AppRef, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    use tower::ServiceExt;
    let req = axum::http::Request::builder().method(method).uri(uri).header("host", "127.0.0.1:7878").header("x-warden", "1").header("authorization", format!("Bearer {}", app.tokens.user));
    let res = crate::api::router(app.clone()).oneshot(req.body(axum::body::Body::from(if body.is_null() { String::new() } else { body.to_string() })).unwrap()).await.unwrap();
    let status = res.status();
    let body = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// Claude Code, protected, in a home folder of its own.
fn protected_claude(name: &str) -> (Scratch, AppRef, PathBuf) {
    let s = scratch(name);
    let (app, program) = (s.app(), s.program());
    std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
    crate::guard::use_home(&app, &s.env.home);
    protect(&app, &s.env, &program, "claude-code", false, "user").ok().unwrap();
    (s, app, program)
}

fn put(file: &Path, text: &str) -> String {
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
    file.display().to_string()
}

/// What was recorded with this action, as the Activity page says it.
fn said(app: &App, action: &str) -> Vec<String> {
    let log = std::fs::read_to_string(app.audit.path()).unwrap_or_default();
    log.lines().filter_map(|l| serde_json::from_str::<warden_core::event::Event>(l).ok()).filter(|e| e.action == action).map(|e| warden_core::humanize::describe(&e).summary).collect()
}

#[test]
fn the_light_names_first_what_is_not_checked_at_all() {
    let tool = |name: &str, status: &str, level: &str, gap: Option<&str>, off: &[(&str, Option<u64>, bool)]| {
        let why = |name: &str| ["too_large", "elsewhere", "local"].into_iter().find(|why| name.starts_with(why));
        let off = off.iter().map(|(name, line, on_purpose)| json!({ "name": name, "file": format!("/{name}"), "line": line, "unsure": why(name), "on_purpose": on_purpose })).collect::<Vec<_>>();
        json!({ "name": name, "status": status, "level": level, "gap": gap, "next_step": "Do this.", "unchecked": off })
    };
    let said = |list: &[&Value]| concern(&list.iter().map(|t| (*t).clone()).collect::<Vec<_>>()).map(|c| (c.kind, c.what, c.todo));
    let plain = |what: &str| Some((None, what.to_string(), None));
    let (fine, old, gone) = (tool("Cursor", "protected", "partial", None, &[]), tool("Codex", "needs_attention", "partial", None, &[]), tool("Gemini CLI", "needs_attention", "none", None, &[]));
    let silent = tool("Claude Code", "needs_attention", "none", Some("Claude Code works without AgentWarden: x."), &[]);
    let shop = tool("Claude Code", "protected", "full", None, &[("mine", Some(1), true), ("shop", Some(2), false), ("too_large", None, false)]);
    assert_eq!(said(&[&fine]), None);
    assert_eq!(said(&[&fine, &old]), plain("Codex needs attention."));
    let (what, todo) = ("In shop, Claude Code works without AgentWarden: the project's own settings switch all checks off.", "Open /shop and remove \"disableAllHooks\" (line 2), or set it to false. The Protection page lists the others.");
    assert_eq!(said(&[&old, &shop, &fine]), Some((Some("project_off"), what.into(), Some(todo.into()))), "a check that is out of date still runs");
    assert_eq!(said(&[&old, &shop, &gone]), plain("Gemini CLI needs attention."));
    assert_eq!(said(&[&old, &silent]), Some((Some("tool_off"), "Claude Code works without AgentWarden: x.".into(), Some("Do this.".into()))));
    // Nothing to say about a project where it is meant so, and nothing for sure about a file that was not read.
    assert_eq!(said(&[&tool("Claude Code", "protected", "full", None, &[("mine", Some(1), true)])]), None);
    let huge = said(&[&tool("Claude Code", "protected", "full", None, &[("too_large", None, false)])]).unwrap();
    assert_eq!((huge.1.as_str(), huge.2.as_deref()), ("In too_large, Claude Code may work without AgentWarden: the project's own settings file is too large to read.", Some("Look at /too_large: settings need far less room than that.")));
    // Each reason has a sentence of its own, so only those that share the first one are named in it.
    let mixed = said(&[&tool("Claude Code", "protected", "full", None, &[("elsewhere", None, false), ("local", Some(4), false), ("elsewhere2", None, false)])]).unwrap();
    assert_eq!((mixed.1.as_str(), mixed.2.as_deref()), ("In elsewhere and elsewhere2, Claude Code may work without AgentWarden: their own settings lead to another place.", Some("Look at /elsewhere: a link leads out of the project there, and AgentWarden does not follow it. The Protection page lists the others.")));
}

/// No hook runs there, so nothing would ever tell AgentWarden, and the light stayed green.
#[tokio::test]
async fn a_project_without_agentwarden_turns_the_light_yellow_until_it_is_mended_or_meant() {
    let (s, app, _) = protected_claude("proj-off");
    let state = || async { ask(&app, "GET", "/api/guard/state", Value::Null).await.1 };
    let claude = || async { ask(&app, "GET", "/api/integrations", Value::Null).await.1.as_array().unwrap().iter().find(|t| t["id"] == "claude-code").unwrap().clone() };
    let green = state().await;
    assert_eq!((green["light"].as_str(), green["light_reason"].as_str(), &green["todo"]), (Some("green"), Some("AgentWarden is checking 1 AI tool."), &Value::Null));

    // Claude Code was started in two projects that switch all hooks off, and in one that does not.
    let code = s.env.home.join("code");
    let file = |name: &str| code.join(name).join(".claude").join("settings.json");
    let shop = put(&file("shop"), "{\n  \"model\": \"opus\",\n  \"disableAllHooks\": true\n}\n");
    put(&file("fine"), "{ \"model\": \"opus\" }");
    let entry = |name: &str| (code.join(name).display().to_string(), json!({}));
    let list = |names: &[&str]| put(&s.env.home.join(".claude.json"), &json!({ "projects": names.iter().map(|n| entry(n)).collect::<serde_json::Map<_, _>>() }).to_string());
    list(&["fine", "shop"]);
    let yellow = state().await;
    let todo = format!("Open {shop} and remove \"disableAllHooks\" (line 3), or set it to false.");
    assert_eq!(yellow["light"], "yellow");
    assert_eq!(yellow["light_reason"], format!("In shop, Claude Code works without AgentWarden: the project's own settings switch all checks off. {todo}"));
    assert_eq!((yellow["problem"].as_str(), yellow["problem_stays"].as_bool(), yellow["todo"].as_str()), (Some("project_off"), Some(true), Some(todo.as_str())));
    // Everywhere else it is checked, and "Protect again" would not help here.
    let entry = claude().await;
    assert_eq!((entry["status"].as_str(), entry["level"].as_str(), &entry["gap"], &entry["next_step"]), (Some("protected"), Some("full"), &Value::Null, &Value::Null));
    // Its real place: on a Mac, the folder for temporary files is a link.
    let folder = entry["unchecked"][0]["folder"].as_str().unwrap().to_string();
    assert_eq!(std::fs::canonicalize(&folder).unwrap(), std::fs::canonicalize(code.join("shop")).unwrap());
    assert_eq!(entry["unchecked"], json!([{ "name": "shop", "folder": folder, "file": shop, "line": 3, "unsure": null, "on_purpose": false }]));
    assert_eq!(yellow["protected"], json!(["claude-code"]));
    // "Mark as seen" does not take that away. It is recorded once, not at every look.
    ask(&app, "POST", "/api/guard/seen", json!({})).await;
    assert_eq!(state().await["light"], "yellow");
    assert_eq!(said(&app, "integration.project_off"), [yellow["light_reason"].as_str().unwrap()]);

    // The person wants it so.
    let mean = |folder: &str, on_purpose: bool| ask(&app, "POST", "/api/integrations/claude-code/on-purpose", json!({ "folders": [folder], "on_purpose": on_purpose }));
    let (status, entry) = mean(&folder, true).await;
    assert_eq!((status, entry["unchecked"][0]["on_purpose"].as_bool()), (StatusCode::OK, Some(true)), "{entry}");
    let state_now = state().await;
    assert_eq!((state_now["light"].as_str(), &state_now["problem"], &state_now["todo"]), (Some("green"), &Value::Null, &Value::Null));
    assert_eq!(said(&app, "integration.on_purpose"), ["You said that Claude Code is meant to work without AgentWarden in shop. The light does not warn about it any more."]);
    // Another project is still news.
    let web = put(&file("web"), "{ \"disableAllHooks\": true }");
    list(&["fine", "shop", "web"]);
    assert_eq!(state().await["light_reason"], format!("In web, Claude Code works without AgentWarden: the project's own settings switch all checks off. Open {web} and remove \"disableAllHooks\" (line 1), or set it to false."));
    // And the first one can be again. Saying the same twice records nothing twice.
    mean(&folder, false).await;
    mean(&folder, false).await;
    let both = state().await;
    assert_eq!(both["light_reason"], format!("In shop and web, Claude Code works without AgentWarden: their own settings switch all checks off. {todo} The Protection page lists the others."));
    assert_eq!(said(&app, "integration.on_purpose")[1..], ["You asked AgentWarden to warn again that Claude Code works without it in shop."]);
    // Only a project that is in the list, and only for the person.
    assert_eq!(mean(&code.join("fine").display().to_string(), true).await.0, StatusCode::CONFLICT);
    assert!(!on_purpose_list(&app.data).exists() || lines(&on_purpose_list(&app.data)).is_empty());

    // Both are mended: green again, without a restart and without a click.
    put(&file("shop"), "{ \"model\": \"opus\" }");
    std::fs::remove_dir_all(code.join("web")).unwrap();
    assert_eq!(state().await["light"], "green");
    assert_eq!(claude().await["unchecked"], json!([]));
    // While nothing is protected, no project is unprotected.
    put(&file("shop"), "{ \"disableAllHooks\": true }");
    assert_eq!(state().await["light"], "yellow");
    unprotect(&app, &s.env, None, "claude-code", false, "user").ok().unwrap();
    assert_eq!((state().await["light_reason"].clone(), claude().await["unchecked"].clone()), (json!(warden_core::hz_light::NONE_PROTECTED), json!([])));
}

/// Claude Code then goes on as if the file was not there, and with it AgentWarden's check.
#[tokio::test]
async fn a_settings_file_claude_code_refuses_is_said_with_the_line_and_what_to_do() {
    let (s, app, program) = protected_claude("own-off");
    let state = || async { ask(&app, "GET", "/api/guard/state", Value::Null).await.1 };
    let file = claude::ClaudeCode.hook_file(&s.env);
    let good = std::fs::read_to_string(&file).unwrap();
    // Somebody's project is off as well. While nothing is checked at all, that does not matter.
    let shop = s.env.home.join("code").join("shop");
    put(&shop.join(".claude").join("settings.json"), "{ \"disableAllHooks\": true }");
    put(&s.env.home.join(".claude.json"), &json!({ "projects": { shop.display().to_string(): {} } }).to_string());
    let first = |more: &str| good.replacen('{', &format!("{{\n  {more}"), 1);
    for (text, why, todo) in [
        (first("// my own\n"), "it ignores its settings file, because line 2 has a comment", "remove the comments in it (line 2)"),
        (first("\"disableAllHooks\": true,"), "its own settings switch all checks off", "remove \"disableAllHooks\" (line 2), or set it to false"),
        (first("\"cleanupPeriodDays\": \"30\","), "it ignores its settings file, because \"cleanupPeriodDays\" has a value it does not accept", "repair \"cleanupPeriodDays\" (line 2)"),
        // No reader takes this one, so AgentWarden does not find its own check in it either.
        (first("\"model\": opus,"), "it ignores its settings file, because line 2 is not valid JSON", "repair line 2"),
    ] {
        std::fs::write(&file, &text).unwrap();
        let s = state().await;
        assert_eq!(s["light_reason"], format!("Claude Code works without AgentWarden: {why}. Open {} and {todo}.", file.display()));
        assert_eq!((s["light"].as_str(), s["problem"].as_str(), s["problem_stays"].as_bool(), &s["protected"]), (Some("yellow"), Some("tool_off"), Some(true), &json!([])), "{why}");
        let e = entry_of(&Env::current(&app), Some(&program), "claude-code");
        assert_eq!((e["status"].as_str(), e["level"].as_str(), e["next_step"].as_str(), &e["unchecked"]), (Some("needs_attention"), Some("none"), s["todo"].as_str(), &json!([])), "{why}");
        // Repaired by hand, the check is back by itself.
        std::fs::write(&file, &good).unwrap();
        assert_eq!(state().await["problem"], "project_off");
    }
    // As UTF-16 Claude Code reads it, so the light has nothing to say about it. AgentWarden does not write into it.
    std::fs::remove_dir_all(&shop).unwrap();
    std::fs::write(&file, [0xFEFF].into_iter().chain(good.encode_utf16()).flat_map(u16::to_le_bytes).collect::<Vec<u8>>()).unwrap();
    assert_eq!(state().await["light"], "green");
    let why = unprotect(&app, &s.env, None, "claude-code", false, "user").err().unwrap().1;
    assert!(why.ends_with("is not saved as UTF-8 text, so nothing was changed. Save it as UTF-8, then try again."), "{why}");
}

#[tokio::test]
async fn a_request_that_goes_away_keeps_its_turn_until_its_work_is_done() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let s = scratch("turn");
    let app = s.app();
    let (started, finished) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (first_app, s1, f1) = (app.clone(), started.clone(), finished.clone());
    let first = tokio::spawn(async move {
        blocking(&first_app, move |_, _| {
            s1.store(true, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(400));
            f1.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await
    });
    while !started.load(Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    // The browser tab is closed: the request is dropped while its work still writes.
    first.abort();
    assert!(first.await.is_err_and(|e| e.is_cancelled()));
    let f2 = finished.clone();
    let waited = blocking(&app, move |_, _| Ok(f2.load(Ordering::SeqCst))).await.ok().unwrap();
    assert!(waited, "the second change started while the first was still working");
}

#[test]
fn the_skill_is_optional_and_a_persons_own_file_is_kept() {
    let s = scratch("skill");
    let (app, program) = (s.app(), s.program());
    s.install_all();
    let skill = s.env.home.join(".copilot").join("skills").join("agentwarden-safety").join("SKILL.md");
    assert_eq!(protect(&app, &s.env, &program, "copilot", false, "user").ok().unwrap()["skill"], false);
    assert!(!skill.exists());
    protect(&app, &s.env, &program, "copilot", true, "user").ok().unwrap();
    assert_eq!(std::fs::read_to_string(&skill).unwrap(), skill_text());
    // Keep the skill when asked to.
    unprotect(&app, &s.env, Some(&program), "copilot", false, "user").ok().unwrap();
    assert!(skill.exists());
    assert_eq!(entry_of(&s.env, Some(&program), "copilot")["level"], "advice");
    // A file there that is not AgentWarden's skill is not deleted.
    std::fs::write(&skill, "---\nname: something-else\n---\nmine\n").unwrap();
    unprotect(&app, &s.env, Some(&program), "copilot", true, "user").ok().unwrap();
    assert_eq!(std::fs::read_to_string(&skill).unwrap(), "---\nname: something-else\n---\nmine\n");
}

#[test]
fn the_preview_shows_every_file_and_hides_secrets() {
    let s = scratch("preview");
    let program = s.program();
    std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
    let file = claude::ClaudeCode.hook_file(&s.env);
    std::fs::write(&file, CLAUDE_SETTINGS).unwrap();

    let shown = preview(&s.env, Ok(&program), "claude-code", true, false).ok().unwrap();
    let files = shown["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!((files[0]["path"].as_str().unwrap(), files[0]["exists"].as_bool()), (file.to_str().unwrap(), Some(true)));
    let (before, after) = (files[0]["before"].as_str().unwrap(), files[0]["after"].as_str().unwrap());
    assert!(!before.contains("sk-ant") && !after.contains("sk-ant"), "the key is not shown");
    assert!(before.contains("\"ANTHROPIC_API_KEY\": \"[hidden]\"") && before.contains("my-lint.exe"));
    assert!(after.contains(crate::guard::PROGRAM) && after.contains("\"claude-code\"") && !before.contains("warden-guard"));
    assert_eq!((files[1]["exists"].as_bool(), &files[1]["before"]), (Some(false), &Value::Null));
    assert!(files[1]["after"].as_str().unwrap().contains("name: agentwarden-safety"));
    // Looking changes nothing.
    assert_eq!(std::fs::read_to_string(&file).unwrap(), CLAUDE_SETTINGS);
    assert!(!s.env.home.join(".claude").join("skills").exists());

    // Without the skill: one file. Already protected: nothing to show. Removing: shown too.
    assert_eq!(preview(&s.env, Ok(&program), "claude-code", false, false).ok().unwrap()["files"].as_array().unwrap().len(), 1);
    let app = s.app();
    protect(&app, &s.env, &program, "claude-code", true, "user").ok().unwrap();
    assert_eq!(preview(&s.env, Ok(&program), "claude-code", true, false).ok().unwrap()["files"], json!([]));
    let removal = preview(&s.env, Ok(&program), "claude-code", true, true).ok().unwrap();
    assert_eq!(removal["files"][1]["after"], Value::Null, "the skill file goes");
    assert!(!removal["files"][0]["after"].as_str().unwrap().contains("warden-guard"));

    // Without the check program nothing can be written, and the preview says why. What was
    // written can still be looked at and taken out.
    let missing = NotUsable::not_ready("is missing next to wardend", "Install AgentWarden again");
    let Err(Fail(_, why)) = preview(&s.env, Err(&missing), "claude-code", true, false) else { panic!() };
    assert_eq!(why, format!("AgentWarden's helper program ({}) is missing next to wardend. Install AgentWarden again, then click Protect.", crate::guard::PROGRAM));
    assert!(preview(&s.env, Err(&missing), "claude-code", true, true).is_ok());
    assert_eq!(hide_secrets("{ \"password\": \"a\\\"b\", \"tokens\": 5, \"name\": \"x\" }"), "{ \"password\": \"[hidden]\", \"tokens\": 5, \"name\": \"x\" }");
    // A password inside an address, under a name that says nothing.
    assert_eq!(hide_secrets("{ \"DATABASE_URL\": \"postgres://admin:hunter2secret@db.example.com:5432/app\" }"), "{ \"DATABASE_URL\": \"postgres://admin:[hidden]@db.example.com:5432/app\" }");
    assert_eq!(hide_secrets("\"proxy\": \"http://:pw@10.0.0.1:8080\", \"docs\": \"https://example.com:8443/a@b\""), "\"proxy\": \"http://:[hidden]@10.0.0.1:8080\", \"docs\": \"https://example.com:8443/a@b\"");
}

#[test]
fn lists_every_tool_and_refuses_what_it_cannot_protect() {
    let s = scratch("list");
    let app = s.app();
    std::fs::create_dir_all(s.env.appdata.join("Claude")).unwrap();
    std::fs::create_dir_all(s.env.home.join(".cursor")).unwrap();
    let (list, broken) = list_with(&s.env, None);
    assert!(broken.is_empty());
    let ids: Vec<&str> = list.iter().map(|e| e["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["claude-code", "codex", "copilot", "gemini", "cursor", "antigravity", "grok", "chatgpt", "claude-desktop"]);
    for e in &list {
        for key in ["id", "name", "icon", "installed", "status", "level", "checks", "limits", "next_step", "files", "skill"] {
            assert!(e.get(key).is_some(), "{} lacks {key}", e["id"]);
        }
        let text = e.to_string().to_lowercase();
        assert!(!text.contains("cannot be bypassed") && !text.contains("fully protected"), "{}", e["id"]);
    }
    let by = |id: &str| list.iter().find(|e| e["id"] == id).unwrap();
    assert_eq!((by("cursor")["status"].as_str(), by("cursor")["installed"].as_bool()), (Some("off"), Some(true)));
    assert!(by("cursor")["next_step"].as_str().unwrap().starts_with("Click Protect"));
    assert_eq!(by("grok")["status"], "not_installed");
    assert_eq!((by("claude-desktop")["status"].as_str(), by("claude-desktop")["installed"].as_bool(), by("claude-desktop")["level"].as_str()), (Some("not_supported"), Some(true), Some("none")));
    assert_eq!((by("chatgpt")["status"].as_str(), by("chatgpt")["installed"].as_bool()), (Some("not_supported"), Some(false)));

    let program = s.program();
    let Err(Fail(status, why)) = protect(&app, &s.env, &program, "chatgpt", true, "user") else { panic!() };
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(why.contains("OpenAI's servers"));
    let Err(Fail(status, _)) = protect(&app, &s.env, &program, "../../etc", true, "user") else { panic!() };
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(events(&app).is_empty());

    // Every dialect is reachable by its id, and Claude Code's is Guard mode's own.
    for id in ["codex", "copilot", "gemini", "cursor", "antigravity", "grok"] {
        assert_eq!(dialect(id).unwrap().id(), id);
        assert!(hold_seconds(id) < ASK_TIMEOUT);
    }
    assert!(dialect("claude-code").is_none() && dialect("chatgpt").is_none());
    assert_eq!(hold_seconds("claude-code"), 140);
}

/// A search opens the files its filter takes: in every tool the filter counts like the file
/// itself, under whatever name that tool gives it, and an everyday one stays quiet.
#[test]
fn every_tools_searches_are_judged_by_place_and_filter() {
    use crate::guard::HookEvent;
    use warden_core::guard::{assess, Context, GuardConfig, Rule};
    const PROJECT: &str = r"C:\Users\me\code\shop";
    let ctx = Context { home: r"C:\Users\me".into(), own_paths: vec![r"C:\AW".into(), r"C:\AW\secrets".into()], ..Context::default() };
    let judge = |id: &str, tool: &str, input: Value| {
        let (event, message) = match id {
            "copilot" => ("preToolUse", json!({ "sessionId": "s", "cwd": PROJECT, "toolName": tool, "toolArgs": input })),
            "copilot in VS Code" => ("PreToolUse", json!({ "session_id": "s", "cwd": PROJECT, "tool_name": tool, "tool_input": input })),
            "gemini" => ("BeforeTool", json!({ "session_id": "s", "cwd": PROJECT, "tool_name": tool, "tool_input": input })),
            "cursor" => ("preToolUse", json!({ "conversation_id": "s", "cwd": PROJECT, "tool_name": tool, "tool_input": input })),
            "grok" => ("PreToolUse", json!({ "sessionId": "s", "cwd": PROJECT, "toolName": tool, "toolInput": input })),
            "antigravity" => ("PreToolUse", json!({ "conversationId": "s", "cwd": PROJECT, "toolCall": { "name": tool, "args": input } })),
            other => panic!("{other}"),
        };
        let Some(HookEvent::Before(action)) = dialect(id.split(' ').next().unwrap()).unwrap().parse(event, &message) else { panic!("{id} {tool}") };
        assess(&action, &GuardConfig { profile: "strict".into(), ..GuardConfig::default() }, &ctx).rule
    };
    // The tool, its search, the name of its place ("": it has none) and of its file filter.
    for (id, tool, place, filter) in [
        ("copilot", "grep", "paths", "glob"),
        ("copilot", "rg", "path", "glob"),
        ("copilot in VS Code", "grep_search", "", "includePattern"),
        ("gemini", "grep_search", "dir_path", "include_pattern"),
        ("gemini", "search_file_content", "path", "include"),
        ("cursor", "Grep", "path", "glob"),
        ("grok", "grep", "path", "glob"),
        ("antigravity", "grep_search", "SearchPath", "Includes"),
    ] {
        for (at, taken, quiet) in [
            ("", "", true),
            ("", "*.ts", true),
            ("", "src/**/*.rs", true),
            ("", "*.md", true),
            ("src", "*.{ts,tsx}", true),
            ("", "!.env", true),
            ("", ".env", false),
            ("", "**/.env*", false),
            ("", "*.pem", false),
            ("", "{.env,x}", false),
            ("", "*.ts,.env", false),
            ("config", ".env", false),
            (".env", "", false),
            (".env", "*.ts", false),
            (r"C:\Users\me\.ssh", "", false),
            (r"C:\Users\me", "*.ts", false),
            (r"C:\AW", "", false),
        ] {
            if place.is_empty() && !at.is_empty() {
                continue;
            }
            let mut input = json!({ "pattern": "KEY", "query": "KEY", "Query": "KEY" });
            for (name, value) in [(place, at), (filter, taken)] {
                if !value.is_empty() {
                    // "Includes" is a list.
                    input[name] = if name == "Includes" { json!([value]) } else { json!(value) };
                }
            }
            assert_eq!(judge(id, tool, input.clone()) == Rule::Allow, quiet, "{id} {tool} {input}");
        }
    }
    // What only lists names opens nothing, but a folder of keys is still asked about.
    for (id, tool, place) in [
        ("copilot", "glob", "path"),
        ("copilot in VS Code", "list_dir", "path"),
        ("gemini", "glob", "dir_path"),
        ("gemini", "list_directory", "dir_path"),
        ("cursor", "Glob", "target_directory"),
        ("grok", "list_dir", "target_directory"),
        ("antigravity", "list_dir", "DirectoryPath"),
        ("antigravity", "find_by_name", "SearchDirectory"),
    ] {
        for (at, quiet) in [("src", true), (r"C:\Users\me\.ssh", false), (r"C:\AW", false)] {
            let mut input = json!({ "pattern": "**/.env", "glob_pattern": "**/.env" });
            input[place] = json!(at);
            assert_eq!(judge(id, tool, input.clone()) == Rule::Allow, quiet, "{id} {tool} {input}");
        }
    }
}

#[test]
fn the_strict_profile_is_read_from_the_guard_settings() {
    let s = scratch("strict");
    let data = s.dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    assert!(!strict_profile(&data));
    std::fs::write(data.join("guard.json"), r#"{ "profile": "developer" }"#).unwrap();
    assert!(!strict_profile(&data));
    std::fs::write(data.join("guard.json"), r#"{ "profile": "strict" }"#).unwrap();
    assert!(strict_profile(&data));
}

/// The demo runs beside the AgentWarden a person uses: it says of every tool that it does not
/// check it, and changes nobody's settings.
#[tokio::test]
async fn the_demo_leaves_the_persons_tools_alone() {
    use tower::ServiceExt;
    let app = crate::api::test_app_for("int-demo");
    std::fs::write(app.data.join(".agentwarden-demo"), "").unwrap();
    let ask = |method: &str, path: &str, body: &str| {
        let req = axum::http::Request::builder().method(method).uri(path).header("host", "127.0.0.1:7878").header("x-warden", "1").header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", app.tokens.user)).body(axum::body::Body::from(body.to_string())).unwrap();
        let router = crate::api::router(app.clone());
        async move {
            let res = router.oneshot(req).await.unwrap();
            let (status, body) = (res.status(), http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes());
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        }
    };
    let (status, list) = ask("GET", "/api/integrations", "").await;
    let list = list.as_array().unwrap();
    assert!(status == StatusCode::OK && list.len() == tools().len() + NOT_COVERED.len());
    for e in list {
        assert!(e["can_protect"] == false && e["level"] == "none" && matches!(e["status"].as_str(), Some("not_supported" | "not_installed")), "{e}");
        assert!(e["why"].as_str().unwrap().starts_with("This is the demo: it does not check"), "{e}");
    }
    assert!(checked_and_waiting(list).0.is_empty() && checked_and_waiting(list).1.is_empty());
    let changes = [("POST", "/api/integrations/gemini/preview", "{}"), ("POST", "/api/integrations/gemini/protect", "{}"), ("POST", "/api/integrations/gemini/unprotect", "{}"), ("POST", "/api/integrations/protect", r#"{"ids":["gemini"]}"#), ("PUT", "/api/decoy/guard", r#"{"on":true}"#)];
    for (method, path, body) in changes {
        let (status, said) = ask(method, path, body).await;
        assert!(status == StatusCode::CONFLICT && said["error"].as_str().unwrap().starts_with("This is the demo: "), "{path}: {status} {said}");
    }
    assert!(events(&app).is_empty(), "nothing was changed");
    assert_eq!(ask("GET", "/api/status", "").await.1["demo"], true);
}

#[test]
fn requests_default_to_installing_the_skill() {
    assert!(request(&Bytes::from_static(b"")).ok().unwrap().skill);
    assert!(request(&Bytes::from_static(b"  {} ")).ok().unwrap().skill);
    let req = request(&Bytes::from_static(br#"{ "skill": false, "ids": ["codex"], "remove": true }"#)).ok().unwrap();
    assert_eq!((req.skill, req.remove, req.ids), (false, true, Some(vec!["codex".to_string()])));
    assert!(request(&Bytes::from_static(b"not json")).is_err());
}

/// The hook program refuses steps by itself too (lockdown, a question that got lost), and has no
/// format of its own for a tool but Claude Code's and what `payload::deny` knows.
#[test]
fn every_tool_can_be_told_no_without_its_dialect() {
    for tool in tools().iter().filter(|t| t.id() != "claude-code") {
        let no = payload::deny(tool.id(), "preToolUse", &serde_json::json!({ "toolName": "run" }), "No.", "");
        assert!(no.exit == 0 && no.stdout.is_some_and(|o| o.contains(r#""deny""#)), "{}", tool.id());
    }
}

/// The supply chain check knows AgentWarden's own hook again in exactly the form written
/// here, for every tool and for a folder with and without spaces; a changed copy is news.
#[test]
fn the_supply_chain_check_knows_our_own_hooks() {
    use warden_core::chain::{scan_file, FileKind, ItemKind, Scope};
    for (n, folder) in ["AgentWarden", "Agent Warden"].into_iter().enumerate() {
        let s = scratch(&format!("own-hooks-{n}"));
        let program = s.dir.join(folder).join("warden-guard.exe");
        std::fs::create_dir_all(program.parent().unwrap()).unwrap();
        std::fs::write(&program, b"").unwrap();
        let own = program.to_str().unwrap();
        for tool in tools() {
            let change = plan_protect(tool, &s.env, &program, false).unwrap().into_iter().next().unwrap();
            let text = change.after.unwrap();
            // As the supply chain check reads each file (see chain.rs).
            let kind = if tool.id() == "antigravity" { FileKind::Hooks } else { FileKind::Json };
            let scan = scan_file(kind, Scope::User, "settings.json", &text, Some(own));
            let hooks: Vec<_> = scan.hits.iter().filter(|h| h.kind == ItemKind::Hook).map(|h| &h.plain).collect();
            assert!(hooks.is_empty() && !scan.unreadable, "{} in {folder:?}: {hooks:?}\n{text}", tool.id());
            assert!(!scan.items.iter().any(|i| i.kind == ItemKind::Hook), "{} in {folder:?}: our hook is not listed as the person's\n{text}", tool.id());
            // The same with one more word is not ours.
            let tampered = text.replacen(" hook ", " hook --and-more ", 1).replacen("\"hook\"", "\"hook\", \"--and-more\"", 1);
            assert_ne!(tampered, text, "{}", tool.id());
            let scan = scan_file(kind, Scope::User, "settings.json", &tampered, Some(own));
            assert!(scan.items.iter().any(|i| i.kind == ItemKind::Hook), "{} in {folder:?}: a changed copy is listed\n{tampered}", tool.id());
        }
    }
}
