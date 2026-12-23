//! Claude Code: `<home>\.claude\settings.json`.
//!
//! Its hook format is Guard mode's own reference dialect, so this file holds only the
//! settings writer. The entries start the check program directly (`command` + `args`), with
//! no shell in between, so the program's folder needs no quoting.
use std::path::{Path, PathBuf};

use anyhow::{ensure, Result};
use serde_json::Value;

use super::hookfile::{group, Layout};
use super::jsonedit::{arr, J};
use super::{settings, Env, Problem, Tool};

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

/// Where npm can have put Claude Code: its folder on Windows, a prefix in the home folder, one
/// for each Node.js version of nvm, and the folders for every user. Not all of them exist.
fn npm_packages(env: &Env) -> Vec<PathBuf> {
    let mut roots = vec![env.appdata.join("npm").join("node_modules"), env.home.join(".npm-global").join("lib").join("node_modules")];
    roots.extend(env.npm_global.iter().cloned());
    let nvm = env.home.join(".nvm").join("versions").join("node");
    roots.extend(std::fs::read_dir(nvm).into_iter().flatten().flatten().map(|e| e.path().join("lib").join("node_modules")));
    roots.into_iter().map(|r| r.join("@anthropic-ai").join("claude-code")).collect()
}

/// The installed version and the folder it was found in, read from where Claude Code
/// keeps its program files (nothing is started). Several copies can be installed; the
/// oldest of them decides what is written.
fn version(env: &Env) -> Option<(Version, PathBuf)> {
    let native = env.home.join(".local").join("share").join("claude").join("versions");
    let vscode = env.home.join(".vscode").join("extensions");
    let mut copies = vec![(newest_in(&native, ""), native), (newest_in(&vscode, "anthropic.claude-code-"), vscode)];
    copies.extend(npm_packages(env).into_iter().map(|npm| (settings(&npm.join("package.json")).and_then(|p| parse_version(p.get("version")?.as_str()?)), npm)));
    copies.into_iter().filter_map(|(version, folder)| Some((version?, folder))).min()
}

fn shown(v: Version) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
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
    /// prompt, before and after a shell command and at the end. Each of the other tools says for
    /// itself whether it was tried.
    fn tested(&self) -> bool {
        true
    }

    fn installed(&self, env: &Env) -> bool {
        let native = env.home.join(".local").join("bin");
        env.home.join(".claude").is_dir()
            || native.join("claude.exe").is_file()
            || native.join("claude").is_file() // the native installer on Linux and macOS
            || env.appdata.join("npm").join("claude.cmd").is_file()
            || npm_packages(env).iter().any(|p| p.join("package.json").is_file())
    }

    fn hook_file(&self, env: &Env) -> PathBuf {
        env.home.join(".claude").join("settings.json")
    }

    fn layout(&self) -> Layout {
        Layout { id: ID, root: "hooks", head: &[] }
    }

    fn entries(&self, env: &Env, program: &Path) -> Result<Vec<(&'static str, J)>> {
        let oldest = version(env);
        if let Some((v, folder)) = &oldest {
            // Often a forgotten second copy, so the message says where it is.
            ensure!(
                *v >= EXEC_FORM,
                "Claude Code {} is too old for AgentWarden's check, which needs version 2.1.139 or newer. That copy is in {}. Update it, or remove it if you no longer use it, then click Protect again.",
                shown(*v),
                folder.display()
            );
        }
        let version = oldest.map(|(v, _)| v);
        // Claude Code goes on without the check when the check itself fails. Only the Strict
        // profile asks it to refuse instead: with that, a removed AgentWarden stops Claude Code.
        let block = env.strict && version.is_some_and(|v| v >= ON_FAILURE);
        let hook = |event: &'static str, matcher: Option<&str>, seconds: u64, block: bool| {
            let mut pairs = vec![
                ("type".to_string(), J::from("command")),
                ("command".to_string(), J::from(program.display().to_string())),
                ("args".to_string(), arr(["hook".into(), ID.into(), event.into()])),
                ("timeout".to_string(), J::from(seconds)),
            ];
            if block {
                pairs.push(("onFailure".to_string(), J::from("block")));
            }
            (event, group(matcher, J::Obj(pairs)))
        };
        // "*" and not a list of tool names: a list would miss tools added later.
        let mut entries = vec![
            hook("PreToolUse", Some("*"), 30, block),
            hook("PostToolUse", Some("*"), 30, false),
            hook("PostToolUseFailure", Some("*"), 30, false),
            hook("UserPromptSubmit", None, 10, false),
            hook("SessionStart", None, 10, false),
            hook("SessionEnd", None, 5, false),
        ];
        if version.is_some_and(|v| v >= SKILL_COMMANDS) {
            entries.push(hook("PreSkillShellCommand", Some("Bash|PowerShell"), 30, block));
        }
        Ok(entries)
    }

    fn problems(&self, env: &Env) -> Vec<Problem> {
        let off = settings(&self.hook_file(env)).is_some_and(|s| s.get("disableAllHooks") == Some(&Value::Bool(true)));
        off.then(|| Problem::broken(
            "Claude Code's settings switch all hooks off (\"disableAllHooks\": true), so AgentWarden's check does not run.",
            format!("Open {} and remove the line \"disableAllHooks\": true, or set it to false.", self.hook_file(env).display()),
        ))
        .into_iter()
        .collect()
    }

    fn notes(&self, env: &Env) -> Vec<String> {
        match version(env).map(|(v, _)| v) {
            Some(v) if v >= SKILL_COMMANDS => vec![format!("Claude Code {} was found.", shown(v))],
            Some(v) => vec![format!("Claude Code {} was found. Commands that a skill runs while it loads are checked from version 2.1.332 on.", shown(v))],
            None => vec!["AgentWarden could not tell which version of Claude Code is installed. The check needs version 2.1.139 or newer, and commands that a skill runs while it loads are not checked.".into()],
        }
    }

    fn limits(&self) -> &'static [&'static str] {
        &[
            "A file you mention with @ goes into the conversation without a check.",
            "In a folder you have not marked as trusted in Claude Code, Claude Code runs no checks at all.",
            "A project's own settings can switch all hooks off, and so does starting Claude Code with --bare.",
            "If the check itself fails or takes too long, Claude Code goes on without it (the Strict profile makes it stop instead).",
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

    /// Claude Code asks the person in its own window; its check has 30 seconds.
    fn hold_seconds(&self) -> u64 {
        20
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrations::jsonedit;
    use crate::integrations::tests::{scratch, Scratch};
    use serde_json::json;

    fn with_version(s: &Scratch, v: &str) {
        let dir = s.env.home.join(".local/share/claude/versions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(v), "").unwrap();
    }

    fn written(s: &Scratch) -> Value {
        let entries = ClaudeCode.entries(&s.env, Path::new(r"C:\Program Files\AgentWarden\warden-guard.exe")).unwrap();
        jsonedit::value(&ClaudeCode.layout().add(None, &entries, &[]).unwrap()).unwrap()
    }

    #[test]
    fn writes_the_entries_of_the_fact_sheet() {
        let mut s = scratch("claude-entries");
        with_version(&s, "2.1.261");
        with_version(&s, "2.1.337");
        let hook = |event: &str, seconds: u64| json!({ "type": "command", "command": r"C:\Program Files\AgentWarden\warden-guard.exe", "args": ["hook", "claude-code", event], "timeout": seconds });
        let all = |event: &str, seconds: u64| json!([{ "matcher": "*", "hooks": [hook(event, seconds)] }]);
        let plain = |event: &str, seconds: u64| json!([{ "hooks": [hook(event, seconds)] }]);
        assert_eq!(
            written(&s),
            json!({ "hooks": {
                "PreToolUse": all("PreToolUse", 30),
                "PostToolUse": all("PostToolUse", 30),
                "PostToolUseFailure": all("PostToolUseFailure", 30),
                "UserPromptSubmit": plain("UserPromptSubmit", 10),
                "SessionStart": plain("SessionStart", 10),
                "SessionEnd": plain("SessionEnd", 5),
                "PreSkillShellCommand": [{ "matcher": "Bash|PowerShell", "hooks": [hook("PreSkillShellCommand", 30)] }],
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
    }

    #[test]
    fn finds_npm_and_native_installs_on_linux_and_macos() {
        let s = scratch("claude-npm-places");
        assert!(!ClaudeCode.installed(&s.env) && version(&s.env).is_none());
        // Every place alone is found, with its version and its folder.
        let places = [
            s.env.home.join(".npm-global/lib/node_modules"),
            s.env.home.join(".nvm/versions/node/v22.11.0/lib/node_modules"),
            s.env.npm_global[0].clone(),
        ];
        for root in &places {
            let npm = root.join("@anthropic-ai").join("claude-code");
            std::fs::create_dir_all(&npm).unwrap();
            assert!(!ClaudeCode.installed(&s.env), "an empty folder is no install: {}", npm.display());
            std::fs::write(npm.join("package.json"), r#"{ "version": "2.1.340" }"#).unwrap();
            assert!(ClaudeCode.installed(&s.env), "{}", npm.display());
            assert_eq!(version(&s.env), Some(((2, 1, 340), npm.clone())));
            std::fs::remove_dir_all(&npm).unwrap();
        }
        // A copy for each Node.js version of nvm: the oldest decides.
        for (node, v) in [("v20.1.0", "2.1.200"), ("v22.11.0", "2.1.341")] {
            let npm = s.env.home.join(".nvm/versions/node").join(node).join("lib/node_modules/@anthropic-ai/claude-code");
            std::fs::create_dir_all(&npm).unwrap();
            std::fs::write(npm.join("package.json"), format!(r#"{{ "version": "{v}" }}"#)).unwrap();
        }
        let (v, folder) = version(&s.env).unwrap();
        assert!(v == (2, 1, 200) && folder.to_string_lossy().contains("v20.1.0"), "{v:?} {}", folder.display());

        // The native installer's program, with no settings folder yet.
        let s = scratch("claude-native-place");
        std::fs::create_dir_all(s.env.home.join(".local/bin")).unwrap();
        assert!(!ClaudeCode.installed(&s.env));
        std::fs::write(s.env.home.join(".local/bin/claude"), "").unwrap();
        assert!(ClaudeCode.installed(&s.env));
    }

    #[test]
    fn the_folders_for_every_user_are_the_usual_ones() {
        let all = crate::integrations::npm_global();
        assert_eq!(all.is_empty(), cfg!(windows));
        if cfg!(not(windows)) {
            for p in ["/usr/local/lib/node_modules", "/usr/lib/node_modules", "/opt/homebrew/lib/node_modules"] {
                assert!(all.iter().any(|a| a == Path::new(p)), "{p}");
            }
        }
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
        std::fs::write(ClaudeCode.hook_file(&s.env), "{\n  // mine\n  \"disableAllHooks\": true,\n}\n").unwrap();
        let problems = ClaudeCode.problems(&s.env);
        assert!(problems[0].broken && problems[0].what.contains("disableAllHooks"));
        std::fs::write(ClaudeCode.hook_file(&s.env), "{ \"disableAllHooks\": false }").unwrap();
        assert!(ClaudeCode.problems(&s.env).is_empty());
    }
}
