//! Plain-language sentences for the events of the agents feature (Claude Code
//! tool calls, tool rules, approvals of kind "tool"). Tried before the generic
//! wording in humanize.rs. Return None for events this feature does not own.
use crate::event::Event;
use crate::humanize::{bytes, d, ds, du};
use serde_json::Value;

fn clip(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// What the tool call does, completing "Claude Code asked to …".
fn doing(tool: &str, target: &str) -> String {
    let t = clip(target, 160);
    if let Some(rest) = tool.strip_prefix("mcp__") {
        let mut it = rest.splitn(2, "__");
        let server = it.next().unwrap_or("?");
        let name = it.next().unwrap_or("?");
        return format!("use the \"{name}\" tool of the \"{server}\" MCP server");
    }
    match (tool, t.is_empty()) {
        ("Bash" | "PowerShell", false) => format!("run the command `{t}`"),
        ("Bash" | "PowerShell", true) => "run a command".into(),
        ("Read" | "NotebookRead", false) => format!("read the file {t}"),
        ("Write", false) => format!("create or replace the file {t}"),
        ("Edit" | "MultiEdit" | "NotebookEdit", false) => format!("change the file {t}"),
        ("Glob", false) => format!("look for files matching {t}"),
        ("Grep", false) => format!("search the files for \"{t}\""),
        ("WebFetch", false) => format!("fetch the web page {t}"),
        ("WebSearch", false) => format!("search the web for \"{t}\""),
        ("Task" | "Agent", false) => format!("start a helper agent ({t})"),
        ("TodoWrite", _) => "update its to-do list".into(),
        _ => format!("use its {tool} tool"),
    }
}

fn tool_and_target(e: &Event) -> (String, String) {
    (ds(e, "tool").unwrap_or_else(|| "?".into()), ds(e, "target").unwrap_or_default())
}

fn is_tool_approval(e: &Event) -> bool {
    e.category == "approval" && d(e, "kind").and_then(Value::as_str) == Some("tool")
}

pub fn sentence(e: &Event) -> Option<String> {
    if is_tool_approval(e) {
        let what = e.resource.clone().unwrap_or_default();
        return Some(match e.action.as_str() {
            "approval.requested" => {
                let title = ds(e, "title").unwrap_or_else(|| "use a tool".into());
                format!("Claude Code wants to {}. AgentWarden asked you whether to allow it.", clip(&title, 220))
            }
            "approval.decided" => {
                let allow = d(e, "allow").and_then(Value::as_bool).unwrap_or(false);
                let remember = d(e, "remember").and_then(Value::as_bool).unwrap_or(false);
                let what = clip(&what, 160);
                match (e.source.as_str(), allow, remember) {
                    ("user", true, true) => format!("You allowed {what} and chose to always allow it."),
                    ("user", true, false) => format!("You allowed {what} this once."),
                    ("user", false, true) => format!("You blocked {what} and chose to always block it."),
                    ("user", false, false) => format!("You blocked {what}."),
                    _ => format!("AgentWarden blocked {what}: {}.", ds(e, "reason").unwrap_or_else(|| "no answer".into())),
                }
            }
            _ => return None,
        });
    }
    if e.category != "tool" {
        return None;
    }
    Some(match e.action.as_str() {
        "tool.request" => {
            let (tool, target) = tool_and_target(e);
            let allowed = e.result == "ok";
            let why = ds(e, "why").unwrap_or_default();
            let by = ds(e, "decided_by").unwrap_or_default();
            let how = match (by.as_str(), allowed) {
                ("user", true) => "You allowed it.".to_string(),
                ("user", false) => "You said no, so it was blocked.".to_string(),
                ("timeout", _) => "Nobody answered in time, so it was blocked.".to_string(),
                ("invalid", _) => "The request was malformed, so it was blocked.".to_string(),
                ("too_large", _) => "It was too large for AgentWarden to check in full, so it was blocked.".to_string(),
                ("too_long", _) => "The command was too long to show you in full, so it was blocked.".to_string(),
                ("mcp", _) => "Allowed here; AgentWarden's MCP guard checks MCP tools.".to_string(),
                (_, true) => format!("Allowed by {why}."),
                (_, false) => format!("Blocked by {why}."),
            };
            format!("Claude Code asked to {}. {how}", doing(&tool, &target))
        }
        "tool.result" => {
            let (tool, target) = tool_and_target(e);
            let ok = d(e, "ok").and_then(Value::as_bool).unwrap_or(e.result == "ok");
            let excerpt = ds(e, "excerpt").unwrap_or_default();
            let size = du(e, "bytes").unwrap_or(0);
            let shown = if excerpt.trim().is_empty() { String::new() } else { format!(" Output: \"{}\"", clip(&excerpt, 200)) };
            let size = if size > 200 { format!(" ({})", bytes(size)) } else { String::new() };
            let did = doing(&tool, &target);
            if ok {
                format!("Claude Code finished: {did}.{shown}{size}")
            } else {
                format!("Claude Code's attempt to {did} failed.{shown}{size}")
            }
        }
        "tool.injection" => {
            let (tool, target) = tool_and_target(e);
            format!(
                "Warning: Claude Code asked to {}. The answer looks like it has hidden instructions for the AI. AgentWarden told Claude Code not to follow them.",
                doing(&tool, &target)
            )
        }
        "tool.session" => "Claude Code started. AgentWarden checks every tool it uses (commands, file changes, web) before it runs.".into(),
        "tool.policy" => "You changed which tools Claude Code may use in this sandbox without asking.".into(),
        "tool.rule_added" => {
            let key = ds(e, "key").unwrap_or_default();
            let allow = ds(e, "rule").as_deref() == Some("allow");
            let what = if ds(e, "scope").as_deref() == Some("command") { format!("`{key}` commands") } else { format!("the {key} tool") };
            if allow {
                format!("From now on Claude Code may use {what} in this sandbox without asking.")
            } else {
                format!("From now on {what} will be blocked for Claude Code in this sandbox.")
            }
        }
        "tool.settings_ignored" => "AgentWarden set aside a Claude Code settings file that was written inside the sandbox, so it cannot switch off AgentWarden's checks.".into(),
        "tool.setup_warning" => ds(e, "message").unwrap_or_else(|| "Claude Code may not work fully in this sandbox.".into()),
        "tool.project_drive" => {
            let drive = ds(e, "drive").filter(|d| d.len() == 2 && d.ends_with(':')).unwrap_or_else(|| "a drive letter".into());
            let folder = match ds(e, "project") {
                Some(p) => format!("the project folder {}", clip(&p, 200)),
                None if ds(e, "workspace").is_some() => "the sandbox's own workspace".into(),
                None => "the project folder".into(),
            };
            format!("While Claude Code runs, {folder} also appears as drive {drive}, so Claude Code can work in it from inside the sandbox. The sandbox can still open only what its folder permissions allow, and the drive is removed when Claude Code stops.")
        }
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if is_tool_approval(e) {
        return match e.action.as_str() {
            "approval.requested" => Some("warning"),
            "approval.decided" => Some(if d(e, "allow").and_then(Value::as_bool).unwrap_or(false) { "ok" } else { "blocked" }),
            _ => None,
        };
    }
    if e.category != "tool" {
        return None;
    }
    Some(match e.action.as_str() {
        "tool.request" if e.result == "ok" => "ok",
        "tool.request" => "blocked",
        "tool.result" if e.result == "ok" => "info",
        "tool.result" => "warning",
        "tool.settings_ignored" | "tool.setup_warning" => "warning",
        "tool.injection" if e.severity >= crate::event::Severity::High => "danger",
        "tool.injection" => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(category: &str, action: &str, result: &str, source: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: Some("s".into()), agent_id: Some("claude-code".into()), os: "windows".into(),
            category: category.into(), action: action.into(), resource: Some("Bash: npm install".into()), process: None, network: None,
            permission: None, result: result.into(), severity: Severity::Info, source: source.into(), details, prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn tool_requests_read_plainly() {
        let e = ev("tool", "tool.request", "ok", "hook", json!({"tool": "Bash", "target": "npm install", "decided_by": "command_rule", "why": "your rule for `npm` commands"}));
        let h = describe(&e);
        assert_eq!(h.summary, "Claude Code asked to run the command `npm install`. Allowed by your rule for `npm` commands.");
        assert_eq!(h.tone, "ok");
        let e = ev("tool", "tool.request", "denied", "hook", json!({"tool": "WebFetch", "target": "https://pastebin.com/x", "decided_by": "user"}));
        let h = describe(&e);
        assert_eq!(h.summary, "Claude Code asked to fetch the web page https://pastebin.com/x. You said no, so it was blocked.");
        assert_eq!(h.tone, "blocked");
        let e = ev("tool", "tool.request", "denied", "hook", json!({"tool": "Edit", "target": "C:\\p\\a.js", "decided_by": "timeout"}));
        assert!(describe(&e).summary.contains("change the file C:\\p\\a.js. Nobody answered in time"));
        let e = ev("tool", "tool.request", "ok", "hook", json!({"tool": "mcp__files__delete_file", "decided_by": "mcp"}));
        assert!(describe(&e).summary.contains("the \"delete_file\" tool of the \"files\" MCP server"));
        let e = ev("tool", "tool.request", "denied", "hook", json!({"tool": "PowerShell", "target": "npm test", "decided_by": "too_long"}));
        assert!(describe(&e).summary.ends_with("The command was too long to show you in full, so it was blocked."));
        let e = ev("tool", "tool.request", "denied", "hook", json!({"tool": "PowerShell", "target": "npm test", "decided_by": "too_large"}));
        assert!(describe(&e).summary.contains("too large for AgentWarden to check in full"));
    }

    #[test]
    fn results_rules_and_sessions() {
        let e = ev("tool", "tool.result", "ok", "hook", json!({"tool": "Bash", "target": "echo hello", "ok": true, "excerpt": "hello", "bytes": 5}));
        assert_eq!(describe(&e).summary, "Claude Code finished: run the command `echo hello`. Output: \"hello\"");
        let e = ev("tool", "tool.result", "error", "hook", json!({"tool": "Bash", "target": "npm test", "ok": false, "excerpt": "1 failing", "bytes": 4096}));
        let h = describe(&e);
        assert!(h.summary.starts_with("Claude Code's attempt to run the command `npm test` failed.") && h.summary.contains("4.0 KB"), "{}", h.summary);
        assert_eq!(h.tone, "warning");
        let e = ev("tool", "tool.rule_added", "ok", "user", json!({"scope": "command", "key": "npm", "rule": "allow"}));
        assert_eq!(describe(&e).summary, "From now on Claude Code may use `npm` commands in this sandbox without asking.");
        let e = ev("tool", "tool.rule_added", "ok", "user", json!({"scope": "tool", "key": "WebFetch", "rule": "block"}));
        assert_eq!(describe(&e).summary, "From now on the WebFetch tool will be blocked for Claude Code in this sandbox.");
        assert!(describe(&ev("tool", "tool.session", "ok", "hook", json!({}))).summary.contains("checks every tool"));
        assert_eq!(describe(&ev("tool", "tool.settings_ignored", "ok", "daemon", json!({}))).tone, "warning");
        let e = ev("tool", "tool.project_drive", "ok", "daemon", json!({"drive": "Z:", "project": "C:\\Users\\me\\site"}));
        let h = describe(&e);
        assert!(h.summary.starts_with("While Claude Code runs, the project folder C:\\Users\\me\\site also appears as drive Z:"), "{}", h.summary);
        assert!(!h.summary.contains("no extra access"), "{}", h.summary);
        assert_eq!(h.tone, "info");
        // Without a project folder it is the workspace.
        let h = describe(&ev("tool", "tool.project_drive", "ok", "daemon", json!({"drive": "Y:", "workspace": "C:\\w\\sb1\\workspace"})));
        assert!(h.summary.starts_with("While Claude Code runs, the sandbox's own workspace also appears as drive Y:") && !h.summary.contains("project"), "{}", h.summary);
    }

    #[test]
    fn injection_warnings() {
        let mut e = ev("tool", "tool.injection", "ok", "hook", json!({"tool": "Read", "target": "C:\\p\\README.md", "kinds": ["hidden_comment"]}));
        e.severity = Severity::High;
        let h = describe(&e);
        assert_eq!(h.summary, "Warning: Claude Code asked to read the file C:\\p\\README.md. The answer looks like it has hidden instructions for the AI. AgentWarden told Claude Code not to follow them.");
        assert_eq!(h.tone, "danger");
        e.severity = Severity::Medium;
        e.details = json!({"tool": "WebFetch", "target": "https://example.com/page"});
        let h = describe(&e);
        assert!(h.summary.starts_with("Warning: Claude Code asked to fetch the web page https://example.com/page. The answer looks like"), "{}", h.summary);
        assert_eq!(h.tone, "warning");
    }

    #[test]
    fn tool_approvals_are_not_described_as_network_requests() {
        let e = ev("approval", "approval.requested", "pending", "daemon", json!({"kind": "tool", "title": "run a command: npm install"}));
        let h = describe(&e);
        assert_eq!(h.summary, "Claude Code wants to run a command: npm install. AgentWarden asked you whether to allow it.");
        assert_eq!(h.tone, "warning");
        let e = ev("approval", "approval.decided", "ok", "user", json!({"kind": "tool", "allow": true, "remember": true}));
        assert_eq!(describe(&e).summary, "You allowed Bash: npm install and chose to always allow it.");
        let e = ev("approval", "approval.decided", "denied", "daemon", json!({"kind": "tool", "allow": false, "reason": "no answer within 540 s; denied by default"}));
        let h = describe(&e);
        assert!(h.summary.contains("no answer within 540 s"), "{}", h.summary);
        assert_eq!(h.tone, "blocked");
        // other approval kinds are left to their owners
        let e = ev("approval", "approval.requested", "pending", "daemon", json!({"kind": "mcp"}));
        assert!(sentence(&e).is_none() && tone(&e).is_none());
        let e = ev("approval", "approval.requested", "pending", "daemon", json!({}));
        assert!(sentence(&e).is_none());
    }
}
