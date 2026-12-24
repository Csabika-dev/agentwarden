//! Plain-language sentences for the `memory` events (security memory, wardend/src/memory.rs).
//!
//! Events, all written by the daemon with names it checked itself:
//! - `memory.recorded`  resource: the place; details {id, kind, tool, source, again}
//! - `memory.hit`       resource: the place; details {id, kind, effect: "taint"|"ask"|"warn", session, tool}
//! - `memory.quieter`   resource: the place; details {id, kind}
//! - `memory.dismissed`, `memory.forgotten`  resource: the place; details {id, kind} or {all: n}
//! - `memory.imported`  details {added, skipped, total}
//! - `memory.exported`  details {count}
//! - `memory.expired`   details {count}
//! - `memory.not_saved` details {error}; `memory.unreadable` details {kept_as}
use crate::event::Event;
use crate::humanize::{ds, du};
use crate::memory::tool_name;

fn place(e: &Event) -> String {
    let name: String = e.resource.as_deref().unwrap_or("").chars().filter(|c| !c.is_control()).take(120).collect();
    let name = if name.is_empty() { "a place".to_string() } else { name };
    match ds(e, "kind").as_deref() {
        Some("project") => format!("the project {name}"),
        Some("site") => format!("the site {name}"),
        _ => name,
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "memory" {
        return None;
    }
    let who = tool_name(&ds(e, "tool").unwrap_or_default());
    Some(match e.action.as_str() {
        "memory.recorded" if ds(e, "again").as_deref() == Some("true") => {
            format!("Hidden instructions were found in {} again, after you marked an earlier finding there as a false alarm. AgentWarden remembers it, but will only mention it.", place(e))
        }
        // Nothing looks MCP entries up yet, so the sentence must not promise a warning.
        "memory.recorded" if ds(e, "kind").is_some_and(|k| k.starts_with("mcp_")) => {
            format!("Hidden instructions were found in the tool descriptions of {}. AgentWarden lists the server on its Memory page. It does not yet warn when the server is used again.", place(e))
        }
        "memory.recorded" if ds(e, "kind").as_deref() == Some("site") => {
            format!("{who} found hidden instructions on {}. AgentWarden will remember that for 90 days. If another session finds the same there, AI tools will ask before they open it.", place(e))
        }
        "memory.recorded" => format!("{who} found hidden instructions in {}. AgentWarden will remember that for 90 days and warn the next AI tool that works there.", place(e)),
        "memory.hit" => match ds(e, "effect").as_deref() {
            Some("taint") => format!("An AI tool started working in {}, where hidden instructions were found before. Risky steps there will ask you first until you have checked it.", place(e)),
            Some("ask") => format!("An AI tool opened {}, where hidden instructions were found before. AgentWarden asks before it goes there.", place(e)),
            _ => format!("An AI tool is working with {}, which is on AgentWarden's list of places where hidden instructions were found. This is only a note; nothing was stopped.", place(e)),
        },
        "memory.quieter" => format!("You checked {} twice and continued, so from now on AgentWarden only mentions the earlier finding there and no longer asks.", place(e)),
        "memory.dismissed" => format!("You marked the finding in {} as a false alarm. AgentWarden will not warn you about the same finding again.", place(e)),
        "memory.forgotten" => match du(e, "all") {
            Some(n) => format!("You cleared AgentWarden's security memory ({}).", plural(n, "entry", "entries")),
            None => format!("You removed {} from AgentWarden's security memory.", place(e)),
        },
        "memory.imported" => format!(
            "You imported a shared memory list: {} added, {} left out. Imported entries only warn; they never make AgentWarden ask or stop anything.",
            plural(du(e, "added").unwrap_or(0), "entry", "entries"),
            du(e, "skipped").unwrap_or(0)
        ),
        "memory.exported" => format!("You exported AgentWarden's security memory to a file ({}). It holds no folder names of this PC.", plural(du(e, "count").unwrap_or(0), "entry", "entries")),
        "memory.expired" => format!("{} in AgentWarden's security memory ran out and {} removed.", plural(du(e, "count").unwrap_or(0), "entry", "entries"), if du(e, "count") == Some(1) { "was" } else { "were" }),
        "memory.not_saved" => "AgentWarden could not write its security memory to disk. What it learned or what you changed is kept until AgentWarden restarts, and it keeps trying. Check that the disk is not full.".to_string(),
        "memory.unreadable" => {
            let kept: String = ds(e, "kept_as").unwrap_or_default().chars().filter(|c| !c.is_control()).take(80).collect();
            format!("AgentWarden could not read its security memory when it started, because another program was using the file. It started with an empty list. The earlier file is not overwritten: it will be kept as \"{kept}\" in the memory folder.")
        }
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "memory" {
        return None;
    }
    Some(match e.action.as_str() {
        "memory.recorded" | "memory.not_saved" | "memory.unreadable" => "warning",
        "memory.hit" if ds(e, "effect").as_deref() != Some("warn") => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(action: &str, resource: &str, details: serde_json::Value) -> Event {
        serde_json::from_value(json!({
            "seq": 1, "id": "e1", "ts": "2026-12-20T10:00:00Z", "sandbox_id": null, "os": "windows", "category": "memory", "action": action,
            "resource": resource, "result": "ok", "severity": "low", "source": "daemon", "details": details, "prev_hash": "", "hash": ""
        }))
        .unwrap()
    }

    #[test]
    fn every_memory_event_has_a_sentence() {
        let s = |a: &str, r: &str, d: serde_json::Value| sentence(&ev(a, r, d)).unwrap();
        assert!(s("memory.recorded", "github.com/o/r", json!({ "kind": "project", "tool": "claude-code" })).starts_with("Claude Code found hidden instructions in the project github.com/o/r."));
        assert!(s("memory.recorded", "example.com", json!({ "kind": "site", "tool": "made up" })).starts_with("An AI tool found hidden instructions on the site example.com."));
        // What is said about an MCP server is what happens: it is listed, nothing warns yet.
        let mcp = s("memory.recorded", "MCP server \"docs\"", json!({ "kind": "mcp_command", "tool": "claude-code" }));
        assert!(mcp.contains("tool descriptions of MCP server \"docs\"") && mcp.contains("does not yet warn") && !mcp.contains("warn the next"), "{mcp}");
        assert_eq!(s("memory.expired", "", json!({ "count": 1 })), "1 entry in AgentWarden's security memory ran out and was removed.");
        assert!(s("memory.not_saved", "memory.json", json!({ "error": "disk full" })).contains("could not write"));
        assert!(s("memory.unreadable", "memory.json", json!({ "kept_as": "memory.json.unread-20261220-101500" })).contains("kept as \"memory.json.unread-20261220-101500\""));
        assert_eq!(tone(&ev("memory.not_saved", "", json!({}))), Some("warning"));
        assert!(s("memory.recorded", "github.com/o/r", json!({ "kind": "project", "again": true })).contains("again"));
        assert!(s("memory.hit", "github.com/o/r", json!({ "kind": "project", "effect": "taint" })).contains("ask you first"));
        assert!(s("memory.hit", "example.com", json!({ "kind": "site", "effect": "ask" })).contains("asks before"));
        assert!(s("memory.hit", "github.com/o/r", json!({ "kind": "project", "effect": "warn" })).contains("only a note"));
        assert!(s("memory.quieter", "github.com/o/r", json!({ "kind": "project" })).contains("no longer asks"));
        assert!(s("memory.dismissed", "github.com/o/r", json!({ "kind": "project" })).contains("false alarm"));
        assert_eq!(s("memory.forgotten", "", json!({ "all": 1 })), "You cleared AgentWarden's security memory (1 entry).");
        assert!(s("memory.forgotten", "example.com", json!({ "kind": "site" })).starts_with("You removed the site example.com"));
        assert!(s("memory.imported", "", json!({ "added": 2, "skipped": 3 })).contains("2 entries added, 3 left out"));
        assert!(s("memory.exported", "", json!({ "count": 4 })).contains("4 entries"));
        assert_eq!(sentence(&ev("memory.unknown", "", json!({}))), None);
        assert_eq!(tone(&ev("memory.recorded", "", json!({}))), Some("warning"));
        assert_eq!(tone(&ev("memory.hit", "", json!({ "effect": "warn" }))), Some("info"));
        assert_eq!(tone(&ev("memory.hit", "", json!({ "effect": "taint" }))), Some("warning"));
        let mut other = ev("memory.hit", "", json!({}));
        other.category = "guard".into();
        assert_eq!((sentence(&other), tone(&other)), (None, None));
        // Nothing in memory's sentences ever says an action was blocked: memory does not block.
        for a in ["memory.recorded", "memory.hit", "memory.quieter", "memory.dismissed", "memory.forgotten", "memory.imported", "memory.exported", "memory.expired", "memory.not_saved", "memory.unreadable"] {
            assert!(!s(a, "x", json!({ "effect": "taint" })).to_lowercase().contains("block"), "{a}");
        }
    }
}
