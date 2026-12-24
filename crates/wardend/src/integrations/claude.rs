//! Claude Code: `<home>\.claude\settings.json`.
//!
//! Its hook format is Guard mode's own reference dialect, so this file holds only the
//! settings writer. The entries start the check program directly (`command` + `args`), with
//! no shell in between, so the program's folder needs no quoting.
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use super::hookfile::{group, Layout};
use super::jsonedit::{arr, J};
use super::places::{self, Traces};
use super::projects::{self, Off};
use super::{claudefile, Env, Problem, Tool};
use crate::guard::{HOOK_TIMEOUT_SECS, OLD_TIMEOUT_SECS};

pub struct ClaudeCode;

const ID: &str = "claude-code";

type Version = (u32, u32, u32);
/// Starting a program without a shell (`args`).
const EXEC_FORM: Version = (2, 1, 139);
/// `onFailure: "block"`.
const ON_FAILURE: Version = (2, 1, 295);
/// The PreSkillShellCommand event. Older versions show a warning window at every start
/// when the settings name an event they do not know.
const SKILL_COMMANDS: Version = (2, 1, 332);

fn parse_version(text: &str) -> Option<Version> {
    let mut parts = text.trim().splitn(3, '.').map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>());
    Some((parts.next()?.ok()?, parts.next()?.ok()?, parts.next()?.ok()?))
}

/// The newest version named by the entries of a folder, after `prefix`.
fn newest_in(dir: &Path, prefix: &str) -> Option<Version> {
    std::fs::read_dir(dir).ok()?.flatten().filter_map(|e| parse_version(e.file_name().to_string_lossy().strip_prefix(prefix)?)).max()
}

const NPM: &str = "@anthropic-ai/claude-code";
/// The second follows every new version.
const HOMEBREW: [&str; 2] = ["Caskroom/claude-code", "Caskroom/claude-code@latest"];

/// The installed version and the folder it was found in, read from where Claude Code
/// keeps its program files (nothing is started). Several copies can be installed; the
/// oldest of them decides what is written.
fn version(env: &Env) -> Option<(Version, PathBuf)> {
    let native = env.home.join(".local").join("share").join("claude").join("versions");
    let vscode = env.home.join(".vscode").join("extensions");
    let mut copies = vec![(newest_in(&native, ""), native), (newest_in(&vscode, "anthropic.claude-code-"), vscode)];
    copies.extend(HOMEBREW.iter().flat_map(|name| places::homebrew(env, name)).map(|cask| (newest_in(&cask, ""), cask)));
    copies.extend(places::npm_packages(env, NPM).into_iter().map(|npm| (places::npm_version(&npm).and_then(|v| parse_version(&v)), npm)));
    copies.into_iter().filter_map(|(version, folder)| Some((version?, folder))).min()
}

fn shown(v: Version) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

/// Often a forgotten second copy, so the message says where it is.
fn too_old(oldest: Option<&(Version, PathBuf)>) -> Option<String> {
    let (v, folder) = oldest.filter(|(v, _)| *v < EXEC_FORM)?;
    Some(format!("Claude Code {} is too old for AgentWarden's check, which needs version 2.1.139 or newer. That copy is in {}.", shown(*v), folder.display()))
}

/// The entries for the installed version. `limit`: how long Claude Code waits before an action,
/// and whether the entry says so to the check program too. (AgentWarden up to 0.2.1 did not.)
fn entries_with(env: &Env, program: &Path, limit: u64, named: bool) -> Result<Vec<(&'static str, J)>> {
    let oldest = version(env);
    if let Some(why) = too_old(oldest.as_ref()) {
        bail!("{why} Update it, or remove it if you no longer use it, then click Protect again.");
    }
    let version = oldest.map(|(v, _)| v);
    // Claude Code goes on without the check when the check itself fails. Only the Strict
    // profile asks it to refuse instead: with that, a removed AgentWarden stops Claude Code.
    let block = env.strict && version.is_some_and(|v| v >= ON_FAILURE);
    let hook = |event: &'static str, matcher: Option<&str>, seconds: u64, decides: bool| {
        // A session can go on with the hooks it read when it began. So the time the check has is
        // said to the program itself, and not only looked up in the settings.
        let args = if decides && named { arr(["hook".into(), ID.into(), event.into(), "--limit".into(), seconds.to_string().into()]) } else { arr(["hook".into(), ID.into(), event.into()]) };
        let mut pairs = vec![
            ("type".to_string(), J::from("command")),
            ("command".to_string(), J::from(program.display().to_string())),
            ("args".to_string(), args),
            ("timeout".to_string(), J::from(seconds)),
        ];
        if decides && block {
            pairs.push(("onFailure".to_string(), J::from("block")));
        }
        (event, group(matcher, J::Obj(pairs)))
    };
    // "*" and not a list of tool names: a list would miss tools added later.
    let mut entries = vec![
        hook("PreToolUse", Some("*"), limit, true),
        hook("PostToolUse", Some("*"), 30, false),
        hook("PostToolUseFailure", Some("*"), 30, false),
        hook("UserPromptSubmit", None, 10, false),
        hook("SessionStart", None, 10, false),
        hook("SessionEnd", None, 5, false),
    ];
    if version.is_some_and(|v| v >= SKILL_COMMANDS) {
        entries.push(hook("PreSkillShellCommand", Some("Bash|PowerShell"), limit, true));
    }
    Ok(entries)
}

impl Tool for ClaudeCode {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "Claude Code"
    }

    fn level(&self) -> &'static str {
        "full"
    }

    /// Tried with the real program (2.1.337, with its settings folder in a temporary place):
    /// the entries written here started the check program at the start of a session, for a
    /// prompt, before and after a shell command and at the end (tests/guard-e2e.mjs; on Linux and
    /// macOS on GitHub's Ubuntu 24.04 and macOS 15). Each of the other tools says for itself
    /// whether it was tried.
    fn tested_on(&self) -> &'static [&'static str] {
        &["Windows", "Linux", "macOS"]
    }

    fn installed(&self, env: &Env) -> bool {
        let native = env.home.join(".local").join("bin");
        env.home.join(".claude").is_dir()
            || native.join("claude.exe").is_file()
            || native.join("claude").is_file()
            || env.appdata.join("npm").join("claude.cmd").is_file()
            || !places::npm_packages(env, NPM).is_empty()
            || places::found(env, &Traces { homebrew: &HOMEBREW, programs: &["claude"], ..Traces::default() })
    }

    fn hook_file(&self, env: &Env) -> PathBuf {
        env.home.join(".claude").join("settings.json")
    }

    fn layout(&self) -> Layout {
        Layout { id: ID, root: "hooks", head: &[] }
    }

    fn entries(&self, env: &Env, program: &Path) -> Result<Vec<(&'static str, J)>> {
        entries_with(env, program, HOOK_TIMEOUT_SECS, true)
    }

    /// Up to 0.2.1 the check had 30 seconds, and the entry did not say so.
    fn earlier(&self, env: &Env, program: &Path) -> Option<(Vec<(&'static str, J)>, &'static str)> {
        let entries = entries_with(env, program, OLD_TIMEOUT_SECS, false).ok()?;
        Some((entries, "Where Claude Code cannot ask you itself, AgentWarden's question waits 20 seconds for your answer. Update the check, and it waits 2 minutes."))
    }

    fn text_of(&self, bytes: Vec<u8>) -> Option<String> {
        Some(claudefile::text(bytes))
    }

    fn problems(&self, env: &Env) -> Vec<Problem> {
        let file = self.hook_file(env);
        let why = super::read_as(&file, |bytes| self.text_of(bytes)).ok().flatten().and_then(|text| claudefile::silent(&text));
        let said = |why: claudefile::Why| {
            let what = format!("Claude Code works without AgentWarden: {}.", why.what);
            Problem { said: true, ..Problem::broken(what, format!("Open {} and {}.", file.display(), why.todo)) }
        };
        why.map(said).into_iter().collect()
    }

    fn unchecked(&self, env: &Env) -> Vec<Off> {
        projects::switched_off(env)
    }

    fn too_old(&self, env: &Env) -> Option<String> {
        too_old(version(env).as_ref()).map(|why| format!("{why} Update it, or remove it if you no longer use it, then click Protect."))
    }

    fn notes(&self, env: &Env) -> Vec<String> {
        match version(env).map(|(v, _)| v) {
            Some(v) if v >= SKILL_COMMANDS => vec![format!("Claude Code {} was found.", shown(v))],
            Some(v) => vec![format!("Claude Code {} was found. Commands that a skill runs while it loads are checked from version 2.1.332 on.", shown(v))],
            None => vec!["AgentWarden could not tell which version of Claude Code is installed. The check needs version 2.1.139 or newer, and commands that a skill runs while it loads are not checked.".into()],
        }
    }

    fn limits(&self) -> Vec<&'static str> {
        vec![
            "A file you mention with @ goes into the conversation without a check.",
            "In a folder you have not marked as trusted in Claude Code, Claude Code runs no checks at all.",
            "A project's own settings can switch all checks off. The light says so once AgentWarden knows the project: after a first start in a new folder that can take a moment.",
            "One wrong value in its settings file makes Claude Code ignore the whole file, with AgentWarden's check in it. AgentWarden notices the usual mistakes, but not every one.",
            "Started with --bare or --safe-mode, Claude Code works without AgentWarden. Other start options that leave your own settings out, and an organization's settings, can do the same.",
            "If the check itself fails or takes too long, Claude Code goes on without it (the Strict profile makes it stop instead).",
            "If AgentWarden is not running, Claude Code goes on without the check, unless you chose to block risky steps then. It tells you so when a session starts.",
            "An installed mod can approve a step that AgentWarden refused.",
            "Sessions that run in Anthropic's cloud, and ordinary chats in the Claude desktop app, are not covered.",
            "If you moved Claude Code's settings folder (CLAUDE_CONFIG_DIR), AgentWarden does not find it.",
        ]
    }

    fn restart_hint(&self) -> &'static str {
        "Claude Code normally picks the change up at once. Type /hooks in Claude Code to see AgentWarden's entries."
    }

    fn skill_dir(&self, env: &Env) -> PathBuf {
        env.home.join(".claude").join("skills").join(super::SKILL)
    }

    /// With the entries written now. Guard mode looks at the ones that are there (an older
    /// entry, or one the person changed, leaves less time).
    fn hold_seconds(&self) -> u64 {
        HOOK_TIMEOUT_SECS - 10
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrations::jsonedit;
    use crate::integrations::tests::{scratch, Scratch, SPACED};
    use serde_json::{json, Value};

    fn with_version(s: &Scratch, v: &str) {
        let dir = s.env.home.join(".local/share/claude/versions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(v), "").unwrap();
    }

    fn written(s: &Scratch) -> Value {
        let entries = ClaudeCode.entries(&s.env, Path::new(SPACED)).unwrap();
        jsonedit::value(&ClaudeCode.layout().add(None, &entries, &[]).unwrap()).unwrap()
    }

    #[test]
    fn writes_the_entries_of_the_fact_sheet() {
        let mut s = scratch("claude-entries");
        with_version(&s, "2.1.261");
        with_version(&s, "2.1.337");
        let hook = |event: &str, seconds: u64| json!({ "type": "command", "command": SPACED, "args": ["hook", "claude-code", event], "timeout": seconds });
        let decides = |event: &str| json!({ "type": "command", "command": SPACED, "args": ["hook", "claude-code", event, "--limit", "150"], "timeout": 150 });
        let all = |event: &str, seconds: u64| json!([{ "matcher": "*", "hooks": [hook(event, seconds)] }]);
        let plain = |event: &str, seconds: u64| json!([{ "hooks": [hook(event, seconds)] }]);
        assert_eq!(
            written(&s),
            json!({ "hooks": {
                "PreToolUse": [{ "matcher": "*", "hooks": [decides("PreToolUse")] }],
                "PostToolUse": all("PostToolUse", 30),
                "PostToolUseFailure": all("PostToolUseFailure", 30),
                "UserPromptSubmit": plain("UserPromptSubmit", 10),
                "SessionStart": plain("SessionStart", 10),
                "SessionEnd": plain("SessionEnd", 5),
                "PreSkillShellCommand": [{ "matcher": "Bash|PowerShell", "hooks": [decides("PreSkillShellCommand")] }],
            } })
        );

        // Strict: refuse when the check fails, on the two events that decide.
        s.env.strict = true;
        let doc = written(&s);
        for (event, block) in [("PreToolUse", true), ("PreSkillShellCommand", true), ("PostToolUse", false), ("UserPromptSubmit", false)] {
            assert_eq!(doc["hooks"][event][0]["hooks"][0].get("onFailure"), block.then_some(&json!("block")), "{event}");
        }
        // The matcher is text, never a list (a list stops all the file's hooks).
        assert!(doc["hooks"].as_object().unwrap().values().all(|groups| groups[0].get("matcher").is_none_or(Value::is_string)));
    }

    /// What AgentWarden 0.2.1 wrote, word for word. (On Windows only: elsewhere it wrote nothing.)
    #[cfg(windows)]
    fn old_settings(program: &Path) -> String {
        let p = json!(program.display().to_string());
        let hook = |event: &str, matcher: &str, seconds: u64| format!(r#"    "{event}": [ {{ {matcher}"hooks": [ {{ "type": "command", "command": {p}, "args": ["hook", "claude-code", "{event}"], "timeout": {seconds} }} ] }} ]"#);
        let all = r#""matcher": "*", "#;
        let entries = [
            hook("PreToolUse", all, 30),
            hook("PostToolUse", all, 30),
            hook("PostToolUseFailure", all, 30),
            hook("UserPromptSubmit", "", 10),
            hook("SessionStart", "", 10),
            hook("SessionEnd", "", 5),
            hook("PreSkillShellCommand", r#""matcher": "Bash|PowerShell", "#, 30),
        ];
        format!("{{\n  \"model\": \"opus\",\n  \"hooks\": {{\n{}\n  }}\n}}\n", entries.join(",\n"))
    }

    #[cfg(windows)]
    #[test]
    fn an_entry_of_an_older_agentwarden_still_counts_and_can_be_updated() {
        use crate::integrations::{entry, protect, unprotect};
        let mut s = scratch("claude-old");
        with_version(&s, "2.1.340");
        let (app, program) = (s.app(), s.program());
        let file = ClaudeCode.hook_file(&s.env);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let old = old_settings(&program);
        std::fs::write(&file, &old).unwrap();
        let look = |env: &Env| entry(&ClaudeCode, env, Some(&program));

        // Protected as before, nothing to repair or to record, and the offer.
        let (e, broken) = look(&s.env);
        assert_eq!((e["status"].as_str(), e["level"].as_str(), e["next_step"].is_null(), broken.is_none()), (Some("protected"), Some("full"), true, true), "{e}");
        assert_eq!(e["update"], "Where Claude Code cannot ask you itself, AgentWarden's question waits 20 seconds for your answer. Update the check, and it waits 2 minutes.");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), old, "nothing is changed before the person says so");
        // A change of profile is said as with new entries.
        s.env.strict = true;
        let (e, broken) = look(&s.env);
        assert!(e["status"] == "needs_attention" && e["update"].is_null() && broken.is_none() && e["checks"].to_string().contains("before you chose the Strict profile"), "{e}");
        s.env.strict = false;

        // Older entries that were changed, or are not all there, are no older form.
        for (from, to) in [("\"timeout\": 30", "\"timeout\": 5"), ("\"SessionEnd\": [ {", "\"Stop\": [ {"), ("\"matcher\": \"*\", ", "")] {
            std::fs::write(&file, old.replacen(from, to, 1)).unwrap();
            let (e, broken) = look(&s.env);
            assert!(old.contains(from) && e["status"] == "needs_attention" && e["update"].is_null() && broken.is_some(), "{from}: {e}");
        }

        // Removing the protection takes the older entries out as well, all of them.
        std::fs::write(&file, &old).unwrap();
        unprotect(&app, &s.env, Some(&program), ID, false, "user").ok().unwrap();
        let left = std::fs::read_to_string(&file).unwrap();
        assert!(!left.contains("warden-guard") && left.contains("\"model\": \"opus\""), "{left}");
        assert_eq!(look(&s.env).0["status"], "off");

        // "Update the check": the new entries and nothing of the old ones, the rest as it was.
        std::fs::write(&file, &old).unwrap();
        let e = protect(&app, &s.env, &program, ID, false, "user").ok().unwrap();
        assert!(e["status"] == "protected" && e["update"].is_null(), "{e}");
        let new = std::fs::read_to_string(&file).unwrap();
        let doc = jsonedit::value(&new).unwrap();
        for (event, seconds) in [("PreToolUse", 150), ("PreSkillShellCommand", 150), ("PostToolUse", 30), ("SessionEnd", 5)] {
            assert_eq!(doc["hooks"][event].as_array().unwrap().len(), 1, "{event}");
            let hook = &doc["hooks"][event][0]["hooks"][0];
            assert_eq!((hook["timeout"].as_u64(), hook["args"].get(4)), (Some(seconds), (seconds == 150).then_some(&json!("150"))), "{event}");
        }
        assert!(doc["model"] == "opus");
        unprotect(&app, &s.env, Some(&program), ID, false, "user").ok().unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), left, "both forms are taken out completely");
    }

    #[test]
    fn writes_only_what_the_installed_version_knows() {
        // Unknown version: no event an older Claude Code would complain about, no onFailure.
        let mut s = scratch("claude-versions");
        s.env.strict = true;
        let doc = written(&s);
        assert!(doc["hooks"].get("PreSkillShellCommand").is_none());
        assert!(doc["hooks"]["PreToolUse"][0]["hooks"][0].get("onFailure").is_none());
        assert!(ClaudeCode.notes(&s.env)[0].contains("could not tell"));

        // The oldest installed copy decides: here the one inside VS Code.
        with_version(&s, "2.1.340");
        std::fs::create_dir_all(s.env.home.join(".vscode/extensions/anthropic.claude-code-2.1.300-win32-x64")).unwrap();
        let doc = written(&s);
        assert!(doc["hooks"].get("PreSkillShellCommand").is_none());
        assert_eq!(doc["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"], "block");
        assert!(ClaudeCode.notes(&s.env)[0].starts_with("Claude Code 2.1.300 was found."));

        // Too old to start a program without a shell: refuse instead of writing something it may misread.
        let npm = s.env.appdata.join("npm").join("node_modules").join("@anthropic-ai").join("claude-code");
        std::fs::create_dir_all(&npm).unwrap();
        std::fs::write(npm.join("package.json"), r#"{ "name": "@anthropic-ai/claude-code", "version": "2.0.76" }"#).unwrap();
        let err = ClaudeCode.entries(&s.env, Path::new(r"C:\AW\warden-guard.exe")).unwrap_err().to_string();
        // The message names the copy, which is not the one the person thinks of first.
        assert!(err.contains("Claude Code 2.0.76 is too old") && err.contains(&npm.display().to_string()) && err.contains("2.1.139"), "{err}");
        // The same is said in the tool's row, before anybody clicks Protect.
        let row = super::super::entry(&ClaudeCode, &s.env, None).0;
        assert_eq!(row["status"], "off", "{row}");
        assert!(row["next_step"].as_str().is_some_and(|n| n == row["too_old"] && n.contains("Claude Code 2.0.76 is too old") && n.ends_with("then click Protect.")), "{row}");
    }

    /// (Every place there is: places.rs. Here: the version that counts.)
    #[test]
    fn the_oldest_copy_that_npm_installed_decides() {
        let s = scratch("claude-npm-places");
        assert!(!ClaudeCode.installed(&s.env) && version(&s.env).is_none());
        // One for each Node.js version of nvm.
        for (node, v) in [("v20.1.0", "2.1.200"), ("v22.11.0", "2.1.341")] {
            let npm = s.env.home.join(".nvm/versions/node").join(node).join("lib/node_modules/@anthropic-ai/claude-code");
            std::fs::create_dir_all(&npm).unwrap();
            std::fs::write(npm.join("package.json"), format!(r#"{{ "version": "{v}" }}"#)).unwrap();
        }
        let (v, folder) = version(&s.env).unwrap();
        assert!(v == (2, 1, 200) && folder.to_string_lossy().contains("v20.1.0"), "{v:?} {}", folder.display());
        assert!(ClaudeCode.installed(&s.env));
        // Homebrew keeps one folder for each version.
        let cask = s.dir.join("usr/Caskroom/claude-code@latest/2.1.150");
        std::fs::create_dir_all(&cask).unwrap();
        assert_eq!(version(&s.env).map(|(v, folder)| (v, folder == cask.parent().unwrap())), Some(((2, 1, 150), true)));

        // The native installer's program, with no settings folder yet.
        let s = scratch("claude-native-place");
        std::fs::create_dir_all(s.env.home.join(".local/bin")).unwrap();
        assert!(!ClaudeCode.installed(&s.env));
        std::fs::write(s.env.home.join(".local/bin/claude"), "").unwrap();
        assert!(ClaudeCode.installed(&s.env));
    }

    #[test]
    fn reads_versions_and_the_off_switch() {
        assert_eq!(parse_version("2.1.337"), Some((2, 1, 337)));
        assert_eq!(parse_version("2.1.300-win32-x64"), Some((2, 1, 300)));
        assert_eq!(parse_version("2.1"), None);
        assert_eq!(parse_version("latest"), None);
        assert!((2, 1, 99) < (2, 1, 139) && (2, 2, 0) > (2, 1, 999));

        let s = scratch("claude-off");
        assert!(!ClaudeCode.installed(&s.env));
        std::fs::create_dir_all(s.env.home.join(".claude")).unwrap();
        assert!(ClaudeCode.installed(&s.env));
        assert!(ClaudeCode.problems(&s.env).is_empty());
        std::fs::write(ClaudeCode.hook_file(&s.env), "{\n  \"disableAllHooks\": true\n}\n").unwrap();
        let problems = ClaudeCode.problems(&s.env);
        assert!(problems[0].broken && !problems[0].checks && problems[0].next_step.contains("remove \"disableAllHooks\" (line 2)"));
        std::fs::write(ClaudeCode.hook_file(&s.env), "{ \"disableAllHooks\": false }").unwrap();
        assert!(ClaudeCode.problems(&s.env).is_empty());
    }
}
