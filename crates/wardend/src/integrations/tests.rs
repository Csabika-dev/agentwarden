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
    let env = Env { appdata: home.join("AppData").join("Roaming"), local_appdata: home.join("AppData").join("Local"), home, strict: false };
    for folder in [&env.appdata, &env.local_appdata] {
        std::fs::create_dir_all(folder).unwrap();
    }
    Scratch { dir, env }
}

impl Scratch {
    /// A file that stands for the check program (only its presence matters here).
    fn program(&self) -> PathBuf {
        let path = self.dir.join("AgentWarden").join("warden-guard.exe");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"").unwrap();
        path
    }

    fn app(&self) -> AppRef {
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
fn events(app: &App) -> Vec<(String, String)> {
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
        assert!(preview(&s.env, &s.dir.join("data"), Some(&program), id, true, false).is_err());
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
    assert!(why.contains("was not found on this PC"));
    assert!(!s.env.home.join(".codex").exists());

    s.install_all();
    let before: Vec<(PathBuf, Option<String>)> = tools().into_iter().map(|t| t.hook_file(&s.env)).map(|f| (f.clone(), std::fs::read_to_string(&f).ok())).collect();
    for tool in tools() {
        let entry = protect(&app, &s.env, &program, tool.id(), true, "user").ok().unwrap();
        // Codex waits for the person's approval in Codex itself; everything else is done.
        let expected = if tool.id() == "codex" { "needs_attention" } else { "protected" };
        assert_eq!(entry["status"], expected, "{}", tool.id());
        assert_eq!(entry["skill"], true);
        assert_eq!(entry["built_from_docs"], tool.id() != "claude-code");
        let checks: Vec<&str> = entry["checks"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert_eq!(checks.contains(&"Built from the tool's documentation; not yet tested with the real program."), tool.id() != "claude-code");
        assert!(!entry["limits"].as_array().unwrap().is_empty());
        // What was written is what the dialect of that tool is registered for.
        let found = hooks_in(tool, &tool.hook_file(&s.env));
        assert!(!found.is_empty() && found.iter().all(|(_, p)| same_file(p, &program)), "{}", tool.id());
    }
    let codex = entry_of(&s.env, Some(&program), "codex");
    assert!(codex["next_step"].as_str().unwrap().contains("/hooks"));
    assert_eq!(codex["level"], "advice", "not approved yet: only the skill's advice is in effect");
    // Waiting for that approval is a step for the person, not something that broke.
    assert!(list_with(&s.env, Some(&program)).1.is_empty());

    // Self-protection covers every file that now holds a hook, and the three skill folders.
    let managed = managed_in(&s.env);
    assert_eq!(managed.len(), 7 + 3, "{managed:?}");
    assert!(managed.contains(&s.env.home.join(".agents").join("skills").join("agentwarden-safety")));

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
    assert!(next.contains("Click Protect") && checks.contains("1 of 2 entries"), "{next} {checks}");
    // Protect repairs it.
    protect(&app, &s.env, &program, "gemini", false, "user").ok().unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), good);

    // 2. A setting switches hooks off.
    std::fs::write(&file, good.replacen('{', "{\n  \"hooksConfig\": { \"enabled\": false },", 1)).unwrap();
    let (state, next, _) = status(Some(&program));
    assert_eq!(state, "needs_attention");
    assert!(next.contains("hooksConfig"), "{next}");
    std::fs::write(&file, &good).unwrap();

    // 3. The hook points to another copy of AgentWarden, then to a program that is gone.
    let moved = s.dir.join("Other place").join("warden-guard.exe");
    std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
    std::fs::write(&moved, b"").unwrap();
    protect(&app, &s.env, &moved, "gemini", false, "user").ok().unwrap();
    assert_eq!(status(Some(&moved)).0, "protected");
    assert!(status(Some(&program)).2.contains("another copy of AgentWarden"));
    assert!(list_with(&s.env, Some(&program)).1.is_empty(), "the other copy still checks: nothing broke");
    std::fs::remove_file(&moved).unwrap();
    let (state, _, checks) = status(Some(&program));
    assert_eq!(state, "needs_attention");
    assert!(checks.contains("no longer there"), "{checks}");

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
    std::fs::write(&file, "{}\n").unwrap();
    assert_eq!(status(Some(&program)).0, "off", "no hooks at all is 'off', and nothing to report");
    assert!(list_with(&s.env, Some(&program)).1.is_empty());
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

    let shown = preview(&s.env, &s.dir.join("data"), Some(&program), "claude-code", true, false).ok().unwrap();
    let files = shown["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!((files[0]["path"].as_str().unwrap(), files[0]["exists"].as_bool()), (file.to_str().unwrap(), Some(true)));
    let (before, after) = (files[0]["before"].as_str().unwrap(), files[0]["after"].as_str().unwrap());
    assert!(!before.contains("sk-ant") && !after.contains("sk-ant"), "the key is not shown");
    assert!(before.contains("\"ANTHROPIC_API_KEY\": \"[hidden]\"") && before.contains("my-lint.exe"));
    assert!(after.contains("warden-guard.exe") && after.contains("\"claude-code\"") && !before.contains("warden-guard"));
    assert_eq!((files[1]["exists"].as_bool(), &files[1]["before"]), (Some(false), &Value::Null));
    assert!(files[1]["after"].as_str().unwrap().contains("name: agentwarden-safety"));
    // Looking changes nothing.
    assert_eq!(std::fs::read_to_string(&file).unwrap(), CLAUDE_SETTINGS);
    assert!(!s.env.home.join(".claude").join("skills").exists());

    // Without the skill: one file. Already protected: nothing to show. Removing: shown too.
    assert_eq!(preview(&s.env, &s.dir.join("data"), Some(&program), "claude-code", false, false).ok().unwrap()["files"].as_array().unwrap().len(), 1);
    let app = s.app();
    protect(&app, &s.env, &program, "claude-code", true, "user").ok().unwrap();
    assert_eq!(preview(&s.env, &s.dir.join("data"), Some(&program), "claude-code", true, false).ok().unwrap()["files"], json!([]));
    let removal = preview(&s.env, &s.dir.join("data"), Some(&program), "claude-code", true, true).ok().unwrap();
    assert_eq!(removal["files"][1]["after"], Value::Null, "the skill file goes");
    assert!(!removal["files"][0]["after"].as_str().unwrap().contains("warden-guard"));

    // Without the check program nothing can be written, and the preview says so.
    let Err(Fail(_, why)) = preview(&s.env, &s.dir.join("data"), None, "claude-code", true, false) else { panic!() };
    assert!(why.contains("warden-guard.exe"));
    assert_eq!(hide_secrets("{ \"password\": \"a\\\"b\", \"tokens\": 5, \"name\": \"x\" }"), "{ \"password\": \"[hidden]\", \"tokens\": 5, \"name\": \"x\" }");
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
    assert_eq!(hold_seconds("claude-code"), 20);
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

#[test]
fn requests_default_to_installing_the_skill() {
    assert!(request(&Bytes::from_static(b"")).ok().unwrap().skill);
    assert!(request(&Bytes::from_static(b"  {} ")).ok().unwrap().skill);
    let req = request(&Bytes::from_static(br#"{ "skill": false, "ids": ["codex"], "remove": true }"#)).ok().unwrap();
    assert_eq!((req.skill, req.remove, req.ids), (false, true, Some(vec!["codex".to_string()])));
    assert!(request(&Bytes::from_static(b"not json")).is_err());
}
