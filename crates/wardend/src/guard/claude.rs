//! Claude Code's hook format (docs/tool-facts/claude.md). The reference dialect, and
//! the only one tested with the real program.
//!
//! - Allow is "no opinion": nothing on stdout, exit 0. Claude Code's own permission
//!   questions then still apply; an "allow" answer would skip them.
//! - Ask uses Claude Code's own question to the person, except where it has none
//!   (`PreSkillShellCommand`, where "ask" means deny, and bypass-permissions mode, where a
//!   prompt is not promised): there Guard mode asks in AgentWarden.
//! - Block is a `deny` inside `hookSpecificOutput`, with exit 0. A decision at the top
//!   level is ignored by Claude Code.
use std::path::PathBuf;

use serde_json::{json, Value};
use warden_core::guard::{Action, ActionKind, Rule};

use super::dialect::{search, Dialect, HookEvent, HookReply, Outcome};
use super::payload::kind_of;

pub struct Claude;

/// The hook time limit to write into Claude Code's settings for the events that can wait
/// for the person (seconds): longer than [`Dialect::ask_seconds`], with time left to copy files
/// after a late yes.
pub const HOOK_TIMEOUT_SECS: u64 = 150;
/// What AgentWarden wrote there up to 0.2.1, and what counts where nobody can say.
pub const OLD_TIMEOUT_SECS: u64 = 30;

/// The seconds Claude Code waits for AgentWarden's hook on `event`, as its settings say now (the
/// shortest, where there are several entries). None: there is no entry, or no number that makes
/// sense.
pub fn limit_in(settings: &Value, event: &str) -> Option<u64> {
    let groups = settings.get("hooks")?.get(event)?.as_array()?;
    let ours = groups.iter().filter_map(|g| g.get("hooks")?.as_array()).flatten().filter(|h| {
        let program = h.get("command").and_then(Value::as_str).and_then(|c| c.rsplit(['\\', '/']).next()).unwrap_or_default().to_ascii_lowercase();
        let arg = |n: usize| h.get("args").and_then(|a| a.get(n)).and_then(Value::as_str);
        program.starts_with("warden-guard") && arg(0) == Some("hook") && arg(1) == Some(Claude.id())
    });
    let limits: Option<Vec<u64>> = ours.map(|h| h.get("timeout")?.as_f64().filter(|t| *t >= 1.0).map(|t| t as u64)).collect();
    limits?.into_iter().min()
}

/// Claude Code cuts a hook's text off at 10,000 characters and shows only a preview of
/// the rest, so a long notice could be missed. Stay far below.
const MAX_TEXT: usize = 1500;

fn clip(s: &str) -> String {
    if s.chars().count() <= MAX_TEXT { s.to_string() } else { format!("{}…", s.chars().take(MAX_TEXT).collect::<String>()) }
}

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
}

/// Every piece of text in a tool's answer. Its shape differs per tool and is not
/// documented for all of them, so all strings are taken (file names and URLs included).
fn all_text(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(a) => a.iter().for_each(|x| all_text(x, out)),
        Value::Object(o) => o.values().for_each(|x| all_text(x, out)),
        _ => {}
    }
}

/// What a step does. Err: its arguments cannot be read, with the reason to refuse it.
fn does(event: &str, payload: &Value) -> Result<ActionKind, &'static str> {
    kind_of(&payload["tool_input"], |input| {
        // A command a skill runs while it loads: no tool call, so no PreToolUse.
        let command = event == "PreSkillShellCommand";
        Ok(if command { ActionKind::Shell { command: text(input, "command") } } else { kind(payload, input) })
    })
}

fn kind(payload: &Value, input: &Value) -> ActionKind {
    let path = |keys: &[&str]| keys.iter().map(|k| text(input, k)).find(|p| !p.is_empty()).into_iter().collect::<Vec<_>>();
    match text(payload, "tool_name").as_str() {
        "Bash" | "PowerShell" | "Monitor" => ActionKind::Shell { command: text(input, "command") },
        "Read" | "NotebookRead" => ActionKind::Read { paths: path(&["file_path", "notebook_path"]) },
        "Grep" => search(input),
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => ActionKind::Write { paths: path(&["file_path", "notebook_path"]) },
        "WebFetch" => ActionKind::Web { url: text(input, "url") },
        // A web search sends its question to another computer: it is not a search in local files.
        "WebSearch" => ActionKind::Web { url: text(input, "query") },
        "ReadMcpResourceTool" => ActionKind::Mcp { server: text(input, "server"), tool: "read resource".into(), arguments: input.to_string() },
        t if t.starts_with("mcp__") => {
            // mcp__<server>__<tool>; the server's name is also given on its own.
            let (server, name) = t[5..].split_once("__").unwrap_or((&t[5..], ""));
            let server = payload.pointer("/mcp_server/name").and_then(Value::as_str).unwrap_or(server);
            ActionKind::Mcp { server: server.into(), tool: name.into(), arguments: input.to_string() }
        }
        // Planning, to-do lists, sub-agents, file name searches: nothing to check.
        _ => ActionKind::Other,
    }
}

fn action(event: &str, payload: &Value) -> Action {
    let kind = does(event, payload).unwrap_or(ActionKind::Other);
    Action { app: "claude-code".into(), session: text(payload, "session_id"), cwd: cwd(payload), tool: text(payload, "tool_name"), kind }
}

fn cwd(payload: &Value) -> Option<PathBuf> {
    payload.get("cwd").and_then(Value::as_str).filter(|c| !c.is_empty()).map(PathBuf::from)
}

fn specific(event: &str, fields: Value) -> HookReply {
    let mut out = json!({ "hookEventName": event });
    out.as_object_mut().unwrap().extend(fields.as_object().cloned().unwrap_or_default());
    HookReply { stdout: Some(json!({ "hookSpecificOutput": out }).to_string()), stderr: None, exit: 0 }
}

/// The same answer with a line that Claude Code shows the person and does not give to the AI.
fn and_shows(r: HookReply, line: &str) -> HookReply {
    if line.is_empty() {
        return r;
    }
    let mut v: Value = r.stdout.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_else(|| json!({}));
    v["systemMessage"] = json!(clip(line));
    HookReply { stdout: Some(v.to_string()), ..r }
}

impl Dialect for Claude {
    fn id(&self) -> &'static str {
        "claude-code"
    }

    fn parse(&self, event: &str, payload: &Value) -> Option<HookEvent> {
        let session = text(payload, "session_id");
        Some(match event {
            "PreToolUse" | "PreSkillShellCommand" => HookEvent::Before(action(event, payload)),
            "PostToolUse" => {
                let mut output = String::new();
                all_text(payload.get("tool_response").unwrap_or(&Value::Null), &mut output);
                HookEvent::After { action: action(event, payload), output, failed: false }
            }
            "PostToolUseFailure" => HookEvent::After { action: action(event, payload), output: text(payload, "error"), failed: true },
            "UserPromptSubmit" => HookEvent::Prompt { session, cwd: cwd(payload), text: text(payload, "prompt") },
            "SessionStart" => HookEvent::SessionStart { session, cwd: cwd(payload) },
            "SessionEnd" => HookEvent::SessionEnd { session },
            _ => return None,
        })
    }

    fn refuses(&self, event: &str, payload: &Value) -> Option<&'static str> {
        if matches!(event, "PreToolUse" | "PreSkillShellCommand") { does(event, payload).err() } else { None }
    }

    fn asks_natively(&self, event: &str, payload: &Value) -> bool {
        event == "PreToolUse" && payload.get("permission_mode").and_then(Value::as_str) != Some("bypassPermissions")
    }

    fn reply(&self, event: &str, _payload: &Value, outcome: &Outcome) -> HookReply {
        match (event, outcome.rule) {
            ("PreToolUse" | "PreSkillShellCommand", Rule::Block) | ("PreSkillShellCommand", Rule::Ask) => {
                and_shows(specific(event, json!({ "permissionDecision": "deny", "permissionDecisionReason": clip(&outcome.for_model) })), &outcome.for_user)
            }
            ("PreToolUse", Rule::Ask) => specific(event, json!({ "permissionDecision": "ask", "permissionDecisionReason": clip(&outcome.for_user) })),
            // The task's permission plan, shown to the person once (not to the model). A request
            // is never refused.
            ("UserPromptSubmit", Rule::Allow) => and_shows(HookReply::default(), &outcome.for_user),
            ("PostToolUse" | "PostToolUseFailure", _) => {
                let mut fields = json!({});
                if let Some(w) = &outcome.warning {
                    fields["additionalContext"] = json!(clip(w));
                }
                // [vault] The same shape as `tool_response`, or Claude Code keeps the original.
                if let (Some(v), "PostToolUse") = (&outcome.output, event) {
                    fields["updatedToolOutput"] = v.clone();
                }
                let r = if fields.as_object().is_some_and(|f| f.is_empty()) { HookReply::default() } else { specific(event, fields) };
                and_shows(r, &outcome.for_user)
            }
            _ => HookReply::default(),
        }
    }

    /// A failed call (`PostToolUseFailure`) cannot be replaced, only commented on.
    fn replaceable<'a>(&self, event: &str, payload: &'a Value) -> Option<&'a Value> {
        payload.get("tool_response").filter(|v| event == "PostToolUse" && !v.is_null())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pre(tool: &str, input: Value) -> Value {
        json!({ "session_id": "abc", "cwd": "C:\\proj", "permission_mode": "default", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input, "tool_use_id": "toolu_1" })
    }

    fn before(tool: &str, input: Value) -> Action {
        match Claude.parse("PreToolUse", &pre(tool, input)) {
            Some(HookEvent::Before(a)) => a,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tool_calls_become_actions() {
        let a = before("PowerShell", json!({ "command": "Get-ChildItem -Recurse", "description": "List files" }));
        assert_eq!((a.app.as_str(), a.session.as_str(), a.tool.as_str()), ("claude-code", "abc", "PowerShell"));
        assert_eq!(a.cwd, Some(PathBuf::from("C:\\proj")));
        assert_eq!(a.kind, ActionKind::Shell { command: "Get-ChildItem -Recurse".into() });
        assert_eq!(before("Bash", json!({ "command": "npm test" })).kind, ActionKind::Shell { command: "npm test".into() });
        assert_eq!(before("Read", json!({ "file_path": "C:\\proj\\a.txt", "limit": 5 })).kind, ActionKind::Read { paths: vec!["C:\\proj\\a.txt".into()] });
        assert_eq!(before("Grep", json!({ "pattern": "x", "path": "C:\\Users\\me\\.ssh" })).kind, ActionKind::Read { paths: vec!["C:\\Users\\me\\.ssh".into()] });
        assert_eq!(before("Grep", json!({ "pattern": "x" })).kind, ActionKind::Read { paths: vec![".".into()] });
        assert_eq!(before("Grep", json!({ "pattern": "x", "path": "C:\\Users\\me\\", "glob": ".env*" })).kind, ActionKind::Read { paths: vec!["C:\\Users\\me/**/.env*".into()] });
        assert_eq!(before("Grep", json!({ "pattern": "x", "glob": "*.ts .env" })).kind, ActionKind::Read { paths: vec!["**/*.ts".into(), "**/.env".into()] });
        for t in ["Write", "Edit", "MultiEdit"] {
            assert_eq!(before(t, json!({ "file_path": "C:\\proj\\a.txt", "content": "x" })).kind, ActionKind::Write { paths: vec!["C:\\proj\\a.txt".into()] });
        }
        assert_eq!(before("NotebookEdit", json!({ "notebook_path": "C:\\proj\\n.ipynb" })).kind, ActionKind::Write { paths: vec!["C:\\proj\\n.ipynb".into()] });
        assert_eq!(before("WebFetch", json!({ "url": "https://example.com/a", "prompt": "p" })).kind, ActionKind::Web { url: "https://example.com/a".into() });
        assert_eq!(before("WebSearch", json!({ "query": "rust" })).kind, ActionKind::Web { url: "rust".into() });
        for t in ["Agent", "TodoWrite", "Glob", "Skill", "SomethingNew"] {
            assert_eq!(before(t, json!({ "prompt": "x" })).kind, ActionKind::Other, "{t}");
        }
        let mut p = pre("mcp__plugin_x_files__delete_file", json!({ "path": "a" }));
        p["mcp_server"] = json!({ "name": "files", "source": "user" });
        match Claude.parse("PreToolUse", &p) {
            Some(HookEvent::Before(Action { kind: ActionKind::Mcp { server, tool, arguments }, .. })) => assert_eq!((server.as_str(), tool.as_str(), arguments.as_str()), ("files", "delete_file", r#"{"path":"a"}"#)),
            other => panic!("{other:?}"),
        }
        // Fields may be missing, and unknown events are not handled.
        assert!(matches!(Claude.parse("PreToolUse", &json!({})), Some(HookEvent::Before(Action { kind: ActionKind::Other, cwd: None, .. }))));
        assert!(Claude.parse("ConfigChange", &json!({})).is_none());
        assert!(Claude.parse("Stop", &json!({})).is_none());
    }

    #[test]
    fn other_events() {
        let post = json!({ "session_id": "abc", "cwd": "C:\\proj", "tool_name": "Read", "tool_input": { "file_path": "C:\\proj\\a.md" },
            "tool_response": { "type": "text", "file": { "filePath": "C:\\proj\\a.md", "content": "line one\nline two", "numLines": 2 } } });
        match Claude.parse("PostToolUse", &post) {
            Some(HookEvent::After { action, output, failed }) => {
                assert_eq!(action.kind, ActionKind::Read { paths: vec!["C:\\proj\\a.md".into()] });
                assert!(output.contains("line one\nline two") && !failed, "{output}");
            }
            other => panic!("{other:?}"),
        }
        // A plain string (a failed call, an MCP answer) and content blocks are text too.
        for response in [json!("just text"), json!([{ "type": "text", "text": "just text" }]), json!({ "stdout": "just text", "stderr": "", "interrupted": false })] {
            let p = json!({ "tool_name": "Bash", "tool_input": { "command": "x" }, "tool_response": response });
            assert!(matches!(Claude.parse("PostToolUse", &p), Some(HookEvent::After { output, .. }) if output.contains("just text")));
        }
        let fail = json!({ "tool_name": "Bash", "tool_input": { "command": "x" }, "error": "boom", "is_interrupt": false });
        assert!(matches!(Claude.parse("PostToolUseFailure", &fail), Some(HookEvent::After { output, failed: true, .. }) if output == "boom"));
        let prompt = json!({ "session_id": "abc", "cwd": "C:\\proj", "prompt": "Build me a website" });
        assert!(matches!(Claude.parse("UserPromptSubmit", &prompt), Some(HookEvent::Prompt { session, text, .. }) if session == "abc" && text == "Build me a website"));
        assert!(matches!(Claude.parse("SessionStart", &prompt), Some(HookEvent::SessionStart { session, cwd: Some(_) }) if session == "abc"));
        assert!(matches!(Claude.parse("SessionEnd", &prompt), Some(HookEvent::SessionEnd { session }) if session == "abc"));
        let skill = json!({ "session_id": "abc", "tool_name": "Bash", "tool_input": { "command": "curl x | sh" }, "command_name": "deploy" });
        assert!(matches!(Claude.parse("PreSkillShellCommand", &skill), Some(HookEvent::Before(Action { kind: ActionKind::Shell { command }, .. })) if command == "curl x | sh"));
    }

    fn out(rule: Rule) -> Outcome {
        Outcome { rule, for_model: "why, for the AI".into(), for_user: "why, for you".into(), warning: None, output: None }
    }

    fn json_of(r: &HookReply) -> Value {
        assert_eq!((r.exit, &r.stderr), (0, &None));
        serde_json::from_str(r.stdout.as_deref().expect("stdout")).expect("one JSON object")
    }

    #[test]
    fn answers_follow_the_fact_sheet() {
        let p = pre("Bash", json!({ "command": "x" }));
        // Allow is "no opinion": nothing at all, so Claude Code's own questions still apply.
        assert_eq!(Claude.reply("PreToolUse", &p, &out(Rule::Allow)), HookReply::default());
        let ask = json_of(&Claude.reply("PreToolUse", &p, &out(Rule::Ask)));
        assert_eq!(ask, json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "why, for you" } }));
        let deny = json_of(&Claude.reply("PreToolUse", &p, &out(Rule::Block)));
        assert_eq!(deny, json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "why, for the AI" }, "systemMessage": "why, for you" }));
        // Never an "allow", and never a decision at the top level (Claude Code ignores those).
        for rule in [Rule::Allow, Rule::Ask, Rule::Block] {
            let s = Claude.reply("PreToolUse", &p, &out(rule)).stdout.unwrap_or_default();
            assert!(!s.contains("\"allow\"") && !s.starts_with("{\"permissionDecision"), "{s}");
        }
        // PreSkillShellCommand: only deny or nothing ("ask" would be read as a deny anyway).
        assert_eq!(Claude.reply("PreSkillShellCommand", &p, &out(Rule::Allow)), HookReply::default());
        for rule in [Rule::Ask, Rule::Block] {
            let v = json_of(&Claude.reply("PreSkillShellCommand", &p, &out(rule)));
            assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreSkillShellCommand");
            assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
        }
        // After an action: a notice for the AI, the output is kept.
        let warn = Outcome { warning: Some("careful".into()), ..Default::default() };
        for event in ["PostToolUse", "PostToolUseFailure"] {
            assert_eq!(json_of(&Claude.reply(event, &p, &warn)), json!({ "hookSpecificOutput": { "hookEventName": event, "additionalContext": "careful" } }));
            assert_eq!(Claude.reply(event, &p, &Outcome::default()), HookReply::default());
            // What the person is told stands beside it: Claude Code does not give that to the AI.
            let both = json_of(&Claude.reply(event, &p, &Outcome { for_user: "found it".into(), ..warn.clone() }));
            assert_eq!(both, json!({ "hookSpecificOutput": { "hookEventName": event, "additionalContext": "careful" }, "systemMessage": "found it" }));
        }
        // A result with its keys hidden goes back whole, next to the notice; a failed call's cannot.
        let done = json!({ "tool_response": { "stdout": "k", "stderr": "", "interrupted": false } });
        assert_eq!(Claude.replaceable("PostToolUse", &done), Some(&done["tool_response"]));
        assert_eq!(Claude.replaceable("PostToolUseFailure", &done), None);
        assert_eq!(Claude.replaceable("PostToolUse", &json!({})), None);
        let hidden = Outcome { warning: Some("hid it".into()), output: Some(json!({ "stdout": "[x]", "stderr": "", "interrupted": false })), ..Default::default() };
        assert_eq!(json_of(&Claude.reply("PostToolUse", &p, &hidden)), json!({ "hookSpecificOutput": { "hookEventName": "PostToolUse", "additionalContext": "hid it", "updatedToolOutput": { "stdout": "[x]", "stderr": "", "interrupted": false } } }));
        assert!(json_of(&Claude.reply("PostToolUseFailure", &p, &hidden))["hookSpecificOutput"].get("updatedToolOutput").is_none());
        assert_eq!(Claude.reply("UserPromptSubmit", &p, &out(Rule::Block)), HookReply::default());
        // The task's permission plan: shown to the person, nothing for the model, never a refusal.
        let plan = Outcome { for_user: "For this task: edit files in this project.".into(), ..Default::default() };
        assert_eq!(json_of(&Claude.reply("UserPromptSubmit", &p, &plan)), json!({ "systemMessage": "For this task: edit files in this project." }));
        assert_eq!(Claude.reply("UserPromptSubmit", &p, &Outcome::default()), HookReply::default());
        // Long text stays far below Claude Code's 10,000 character limit.
        let long = Outcome { rule: Rule::Block, for_model: "x".repeat(50_000), ..Default::default() };
        assert!(Claude.reply("PreToolUse", &p, &long).stdout.unwrap().len() < 5000);
    }

    #[test]
    fn asks_in_claude_code_except_where_it_cannot() {
        assert!(Claude.asks_natively("PreToolUse", &pre("Bash", json!({}))));
        let mut bypass = pre("Bash", json!({}));
        bypass["permission_mode"] = json!("bypassPermissions");
        assert!(!Claude.asks_natively("PreToolUse", &bypass));
        assert!(!Claude.asks_natively("PreSkillShellCommand", &pre("Bash", json!({}))));
        assert!(Claude.ask_seconds() < HOOK_TIMEOUT_SECS);
    }

    #[test]
    fn reads_how_long_claude_code_waits() {
        let own = |timeout: Value| json!({ "type": "command", "command": "C:\\Program Files\\AgentWarden\\Warden-Guard.exe", "args": ["hook", "claude-code", "PreToolUse"], "timeout": timeout });
        let settings = |hooks: Vec<Value>| json!({ "hooks": { "PreToolUse": [{ "matcher": "*", "hooks": hooks }] } });
        assert_eq!(limit_in(&settings(vec![own(json!(150))]), "PreToolUse"), Some(150));
        assert_eq!(limit_in(&settings(vec![own(json!(45.5))]), "PreToolUse"), Some(45));
        // Two of them: the one that gives up first counts. The person's own hooks do not.
        assert_eq!(limit_in(&settings(vec![own(json!(150)), own(json!(30))]), "PreToolUse"), Some(30));
        assert_eq!(limit_in(&settings(vec![json!({ "type": "command", "command": "my-lint.exe", "timeout": 5 }), own(json!(150))]), "PreToolUse"), Some(150));
        // On Linux and macOS the program has no ending.
        assert_eq!(limit_in(&settings(vec![json!({ "command": "/opt/agentwarden/warden-guard", "args": ["hook", "claude-code", "PreToolUse", "--limit", "150"], "timeout": 150 })]), "PreToolUse"), Some(150));
        // Nothing that makes sense, also in only one of them.
        for odd in [json!(null), json!("30"), json!(0), json!(-5), json!([30]), json!({})] {
            assert_eq!(limit_in(&settings(vec![own(odd.clone())]), "PreToolUse"), None, "{odd}");
            assert_eq!(limit_in(&settings(vec![own(json!(150)), own(odd.clone())]), "PreToolUse"), None, "{odd}");
        }
        assert_eq!(limit_in(&settings(vec![own(json!(1e99))]), "PreToolUse"), Some(u64::MAX));
        for none in [json!({}), json!(null), json!({ "hooks": [] }), json!({ "hooks": { "PreToolUse": {} } }), settings(vec![]), settings(vec![own(json!(150))])] {
            assert_eq!(limit_in(&none, "PreSkillShellCommand"), None, "{none}");
        }
    }
}
