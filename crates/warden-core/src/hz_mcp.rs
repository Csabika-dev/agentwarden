//! Plain-language sentences for the events of the mcp feature. Tried before the
//! generic wording in humanize.rs. Return None for events this feature does not own.
//!
//! Events: `mcp.call`, `mcp.result`, `mcp.injection`, `mcp.tools`, `mcp.policy`,
//! `mcp.rule`, `mcp.server_start`, `mcp.server_exit`, `mcp.server_error`,
//! `mcp.message_dropped`, plus approval events whose `details.kind` is "mcp".
use crate::event::{Event, Severity};
use crate::humanize::{bytes, d, ds, du};
use serde_json::Value;

fn is_mcp_approval(e: &Event) -> bool {
    matches!(e.action.as_str(), "approval.requested" | "approval.decided") && ds(e, "kind").as_deref() == Some("mcp")
}

/// (server, tool) from the details, or from a "server/tool" resource.
fn server_tool(e: &Event) -> (String, String) {
    let res = e.resource.clone().unwrap_or_default();
    let (rs, rt) = res.split_once('/').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((res.clone(), String::new()));
    let s = ds(e, "server").unwrap_or(rs);
    let t = ds(e, "tool").unwrap_or(rt);
    (clip(&s, 60), clip(&t, 80))
}

fn clip(s: &str, n: usize) -> String {
    let s: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if s.chars().count() <= n {
        s
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

fn tool_of(e: &Event) -> String {
    let (s, t) = server_tool(e);
    if let Some(m) = ds(e, "method") {
        let what = if m == "prompts/get" { "a prompt" } else { "a resource" };
        return format!("{what} of the \"{s}\" MCP server");
    }
    if t.is_empty() {
        format!("a tool of the \"{s}\" MCP server")
    } else {
        format!("the \"{t}\" tool of the \"{s}\" MCP server")
    }
}

fn kinds_text(e: &Event) -> String {
    let what: Vec<String> = match d(e, "redacted") {
        Some(Value::Object(o)) => o.iter().map(|(k, v)| format!("{} {}", v.as_u64().unwrap_or(1), k.replace('_', " "))).collect(),
        _ => vec![],
    };
    what.join(", ")
}

fn rule_words(r: &str) -> &'static str {
    match r {
        "allow" => "always allowed",
        "ask" => "ask you every time",
        "block" => "always blocked",
        _ => "follow the server's default rule",
    }
}

pub fn sentence(e: &Event) -> Option<String> {
    if is_mcp_approval(e) {
        let t = tool_of(e);
        return Some(match e.action.as_str() {
            "approval.requested" => format!("The agent wants to use {t}. AgentWarden asked you whether to allow it."),
            _ => {
                let allow = d(e, "allow").and_then(Value::as_bool).unwrap_or(false);
                let rem = d(e, "remember").and_then(Value::as_bool).unwrap_or(false);
                if e.source != "user" {
                    let why = ds(e, "reason").unwrap_or_else(|| "nobody answered".into());
                    format!("AgentWarden refused the agent's request to use {t}: {why}.")
                } else {
                    match (allow, rem) {
                        (true, true) => format!("You allowed the agent to use {t}, and it is now always allowed."),
                        (true, false) => format!("You allowed the agent to use {t} this once."),
                        (false, true) => format!("You blocked the agent from using {t}, and it is now always blocked."),
                        (false, false) => format!("You blocked the agent from using {t}."),
                    }
                }
            }
        });
    }
    if e.category != "mcp" {
        return None;
    }
    let (server, _) = server_tool(e);
    let t = tool_of(e);
    Some(match e.action.as_str() {
        "mcp.call" => {
            let by = ds(e, "by").unwrap_or_default();
            if e.result == "ok" {
                let how = match by.as_str() {
                    "tool_rule" => "your rule for this tool allows it",
                    "server_default" => "the server's default rule allows it",
                    "user" => "you allowed it",
                    _ => "it was allowed",
                };
                format!("The agent used {t} ({how}).")
            } else {
                let why = match by.as_str() {
                    "tool_rule" => "your rule blocks this tool".to_string(),
                    "server_default" => "the server's default rule is to block".to_string(),
                    "user" => "you said no".to_string(),
                    "no_answer" => "nobody answered in time".to_string(),
                    "not_configured" => "this MCP server is not on the sandbox's list".to_string(),
                    "disabled" => "this MCP server is turned off for the sandbox".to_string(),
                    "invalid" => "the tool name is not valid".to_string(),
                    _ => ds(e, "reason").unwrap_or_else(|| "your rules do not allow it".into()),
                };
                format!("Blocked the agent from using {t}: {why}.")
            }
        }
        "mcp.result" => {
            let size = bytes(du(e, "bytes").unwrap_or(0));
            let mut s = if ds(e, "method").is_some() {
                format!("AgentWarden checked {t} before the agent saw it ({size}).")
            } else if d(e, "is_error").and_then(Value::as_bool).unwrap_or(false) {
                format!("{} answered with an error ({size}).", capital(&t))
            } else {
                format!("{} answered ({size}).", capital(&t))
            };
            let k = kinds_text(e);
            if !k.is_empty() {
                s.push_str(&format!(" AgentWarden removed secrets ({k}) before the agent saw the answer."));
            }
            if d(e, "truncated").and_then(Value::as_bool).unwrap_or(false) {
                s.push_str(" The answer was too long and was shortened.");
            }
            s
        }
        "mcp.injection" => {
            if let Some(n) = du(e, "more") {
                let what = if matches!(ds(e, "where").as_deref(), Some("prompt_description" | "resource_description")) { "prompts or resources" } else { "tools" };
                format!("Warning: {n} more {what} of the \"{server}\" MCP server have descriptions with hidden instructions for the AI.")
            } else if ds(e, "where").as_deref() == Some("tool_description") {
                format!("Warning: the description of {t} contains hidden instructions for the AI. AgentWarden marked it as untrusted for the agent.")
            } else if ds(e, "where").as_deref() == Some("server_instructions") {
                format!("Warning: the instructions the \"{server}\" MCP server gives the AI contain text that looks like hidden instructions. AgentWarden marked them as untrusted for the agent.")
            } else if let Some(w @ ("prompt_description" | "resource_description")) = ds(e, "where").as_deref() {
                let what = if w == "prompt_description" { "a prompt" } else { "a resource" };
                let item = ds(e, "item").map(|i| format!(" ({})", clip(&i, 80))).unwrap_or_default();
                format!("Warning: the description of {what}{item} of the \"{server}\" MCP server contains text that looks like hidden instructions for the AI. AgentWarden marked it as untrusted for the agent.")
            } else {
                format!("Warning: the answer from {t} looks like it has hidden instructions for the AI. AgentWarden told the agent not to follow them.")
            }
        }
        "mcp.tools" => {
            let n = du(e, "count").unwrap_or(0);
            let names: Vec<String> = match d(e, "names") {
                Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).take(6).map(str::to_string).collect(),
                _ => vec![],
            };
            let more = if (n as usize) > names.len() { ", …" } else { "" };
            let flagged = match d(e, "flagged") {
                Some(Value::Array(a)) if a.len() == 1 => " One of them looks suspicious.".to_string(),
                Some(Value::Array(a)) if !a.is_empty() => format!(" {} of them look suspicious.", a.len()),
                _ => String::new(),
            };
            let list = if names.is_empty() { String::new() } else { format!(": {}{more}", names.join(", ")) };
            let changed = match d(e, "changed") {
                Some(Value::Array(a)) if !a.is_empty() => {
                    let c: Vec<String> = a.iter().filter_map(Value::as_str).take(6).map(|x| clip(x, 80)).collect();
                    format!(" The description of {} changed since AgentWarden first saw it: check what it does now.", c.join(", "))
                }
                _ => String::new(),
            };
            format!("The \"{server}\" MCP server offers {n} tool{}{list}.{flagged}{changed}", if n == 1 { "" } else { "s" })
        }
        "mcp.policy" => {
            let n = match d(e, "servers") {
                Some(Value::Array(a)) => a.len(),
                _ => 0,
            };
            format!("You changed the MCP servers and tool rules of this sandbox ({n} server{}).", if n == 1 { "" } else { "s" })
        }
        "mcp.rule" => {
            let r = ds(e, "rule").unwrap_or_default();
            if ds(e, "how").as_deref() == Some("approval") {
                format!("From your answer: {t} is now {}.", rule_words(&r))
            } else {
                format!("You set {t} to: {}.", rule_words(&r))
            }
        }
        "mcp.server_start" => format!("The \"{server}\" MCP server started in a sandbox of its own, separate from the agent. AgentWarden passes the messages between them and checks every tool call and its answer."),
        "mcp.server_exit" => match d(e, "code").and_then(Value::as_i64) {
            Some(0) => format!("The \"{server}\" MCP server stopped."),
            Some(c) => format!("The \"{server}\" MCP server stopped with exit code {c}."),
            None => format!("The \"{server}\" MCP server stopped."),
        },
        "mcp.server_error" => {
            let msg = ds(e, "message").map(|m| clip(m.trim_end_matches('.'), 500)).unwrap_or_else(|| "unknown error".into());
            if server.is_empty() {
                format!("AgentWarden could not prepare this sandbox's MCP servers: {msg}.")
            } else {
                format!("Problem with the \"{server}\" MCP server: {msg}.")
            }
        }
        "mcp.message_dropped" => {
            let why = match ds(e, "reason").as_deref() {
                Some("too_large") => "it was too large to check",
                Some("invalid_json") => "it was not valid JSON, so it could not be checked",
                Some("unexpected_response") => "it answered a request nobody sent",
                Some("unsupported") => "it uses an MCP feature AgentWarden cannot check (tasks)",
                Some("duplicate_id") => "it reused the number of a request that was still waiting for its answer",
                Some("invalid_id") => "its request number was not valid",
                _ => "it could not be checked",
            };
            if ds(e, "direction").as_deref() == Some("to_server") {
                format!("AgentWarden held back a message from the agent to the \"{server}\" MCP server because {why}.")
            } else {
                format!("AgentWarden held back a message from the \"{server}\" MCP server to the agent because {why}.")
            }
        }
        _ => return None,
    })
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "mcp" {
        return None;
    }
    Some(match e.action.as_str() {
        "mcp.injection" => {
            if e.severity >= Severity::High {
                "danger"
            } else {
                "warning"
            }
        }
        "mcp.call" if e.result != "ok" => "blocked",
        "mcp.message_dropped" => "blocked",
        "mcp.result" if d(e, "redacted").and_then(Value::as_object).is_some_and(|o| !o.is_empty()) => "warning",
        "mcp.result" if d(e, "is_error").and_then(Value::as_bool).unwrap_or(false) => "info",
        "mcp.tools" if matches!(d(e, "flagged"), Some(Value::Array(a)) if !a.is_empty()) => "warning",
        "mcp.tools" if matches!(d(e, "changed"), Some(Value::Array(a)) if !a.is_empty()) => "warning",
        "mcp.server_error" => "warning",
        "mcp.server_exit" if e.result != "ok" => "warning",
        "mcp.tools" | "mcp.policy" | "mcp.rule" | "mcp.server_start" | "mcp.server_exit" => "info",
        _ => "ok",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(action: &str, result: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: Some("s".into()), agent_id: None, os: "windows".into(),
            category: action.split('.').next().unwrap().into(), action: action.into(), resource: Some("files/read_note".into()), process: None, network: None,
            permission: None, result: result.into(), severity: Severity::Info, source: "mcp-guard".into(), details,
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn calls() {
        let h = describe(&ev("mcp.call", "ok", json!({ "server": "files", "tool": "read_note", "by": "tool_rule" })));
        assert_eq!(h.summary, "The agent used the \"read_note\" tool of the \"files\" MCP server (your rule for this tool allows it).");
        assert_eq!(h.tone, "ok");
        let h = describe(&ev("mcp.call", "blocked", json!({ "server": "files", "tool": "delete_everything", "by": "user" })));
        assert_eq!(h.summary, "Blocked the agent from using the \"delete_everything\" tool of the \"files\" MCP server: you said no.");
        assert_eq!(h.tone, "blocked");
        let h = describe(&ev("mcp.call", "blocked", json!({ "server": "x", "tool": "t", "by": "not_configured" })));
        assert!(h.summary.contains("not on the sandbox's list"), "{}", h.summary);
    }

    #[test]
    fn results_and_warnings() {
        let h = describe(&ev("mcp.result", "ok", json!({ "server": "web", "tool": "fetch_page", "bytes": 2048, "redacted": { "aws_access_key": 1 }, "truncated": false })));
        assert_eq!(h.summary, "The \"fetch_page\" tool of the \"web\" MCP server answered (2.0 KB). AgentWarden removed secrets (1 aws access key) before the agent saw the answer.");
        assert_eq!(h.tone, "warning");
        let mut e = ev("mcp.injection", "ok", json!({ "server": "web", "tool": "fetch_page", "where": "result" }));
        e.severity = Severity::High;
        let h = describe(&e);
        assert!(h.summary.starts_with("Warning: the answer from the \"fetch_page\" tool") && h.summary.contains("hidden instructions for the AI"), "{}", h.summary);
        assert_eq!(h.tone, "danger");
        let mut e = ev("mcp.injection", "ok", json!({ "server": "math", "tool": "add", "where": "tool_description" }));
        e.severity = Severity::Medium;
        let h = describe(&e);
        assert!(h.summary.starts_with("Warning: the description of the \"add\" tool") && h.summary.contains("contains hidden instructions for the AI. AgentWarden marked"), "{}", h.summary);
        assert_eq!(h.tone, "warning");
        let h = describe(&ev("mcp.tools", "ok", json!({ "server": "files", "count": 2, "names": ["a", "b"], "flagged": ["b"] })));
        assert_eq!(h.summary, "The \"files\" MCP server offers 2 tools: a, b. One of them looks suspicious.");
    }

    #[test]
    fn approvals_and_lifecycle() {
        let mut e = ev("approval.requested", "pending", json!({ "kind": "mcp", "title": "x" }));
        e.category = "approval".into();
        e.resource = Some("files/write_note".into());
        assert_eq!(describe(&e).summary, "The agent wants to use the \"write_note\" tool of the \"files\" MCP server. AgentWarden asked you whether to allow it.");
        let mut d = ev("approval.decided", "ok", json!({ "kind": "mcp", "allow": true, "remember": true }));
        d.category = "approval".into();
        d.source = "user".into();
        assert!(describe(&d).summary.contains("now always allowed"));
        d.source = "daemon".into();
        d.details = json!({ "kind": "mcp", "allow": false, "reason": "no answer within 280 s; denied by default" });
        assert!(describe(&d).summary.starts_with("AgentWarden refused"), "{}", describe(&d).summary);
        // Network approvals keep the generic wording.
        let mut n = ev("approval.requested", "pending", json!({ "kind": "network" }));
        n.category = "approval".into();
        assert!(sentence(&n).is_none());
        let e = ev("mcp.server_exit", "error", json!({ "server": "files", "code": 3 }));
        assert_eq!(describe(&e).summary, "The \"files\" MCP server stopped with exit code 3.");
        let e = ev("mcp.message_dropped", "blocked", json!({ "server": "files", "direction": "to_server", "reason": "invalid_json" }));
        assert!(describe(&e).summary.contains("not valid JSON"));
        let e = ev("mcp.message_dropped", "blocked", json!({ "server": "files", "direction": "to_server", "reason": "unsupported" }));
        assert!(describe(&e).summary.contains("cannot check (tasks)"), "{}", describe(&e).summary);
        let e = ev("mcp.server_start", "ok", json!({ "server": "files" }));
        assert!(describe(&e).summary.contains("sandbox of its own"), "{}", describe(&e).summary);
        assert!(!describe(&e).summary.contains("every message"), "{}", describe(&e).summary);
        let e = ev("mcp.injection", "ok", json!({ "server": "files", "where": "server_instructions" }));
        assert!(describe(&e).summary.contains("instructions the \"files\" MCP server gives the AI"), "{}", describe(&e).summary);
        let e = ev("mcp.injection", "ok", json!({ "server": "files", "where": "resource_description", "item": "notes" }));
        assert!(describe(&e).summary.contains("a resource (notes)"), "{}", describe(&e).summary);
        let e = ev("mcp.message_dropped", "blocked", json!({ "server": "files", "direction": "to_server", "reason": "duplicate_id" }));
        assert!(describe(&e).summary.contains("still waiting"), "{}", describe(&e).summary);
        let mut e = ev("mcp.server_error", "error", json!({ "server": "", "message": "warden-mcp.exe was not found" }));
        e.resource = None;
        assert!(describe(&e).summary.starts_with("AgentWarden could not prepare"), "{}", describe(&e).summary);
        let mut e = ev("mcp.result", "ok", json!({ "server": "files", "method": "resources/read", "bytes": 10 }));
        e.resource = Some("files/resources/read".into());
        assert_eq!(describe(&e).summary, "AgentWarden checked a resource of the \"files\" MCP server before the agent saw it (10 bytes).");
        let e = ev("mcp.tools", "ok", json!({ "server": "files", "count": 1, "names": ["rm"], "changed": ["rm"] }));
        assert!(describe(&e).summary.contains("The description of rm changed"), "{}", describe(&e).summary);
        assert_eq!(describe(&e).tone, "warning");
        let e = ev("mcp.rule", "ok", json!({ "server": "files", "tool": "read_note", "rule": "block", "how": "dashboard" }));
        assert_eq!(describe(&e).summary, "You set the \"read_note\" tool of the \"files\" MCP server to: always blocked.");
        // Other features' events are left alone.
        assert!(sentence(&ev("process.start", "ok", json!({}))).is_none());
    }
}
