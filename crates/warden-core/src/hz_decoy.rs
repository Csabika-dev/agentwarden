//! Plain-language sentences for the `decoy` events (decoy keys, wardend/src/decoy.rs).
//!
//! Events, all written by the daemon with fixed words only (never a key's value):
//! - `decoy.touched` critical; details {decoy: id, file: place below the home folder,
//!   seen: "gateway"|"proxy"|"tool_result"|"mcp_arguments"|"guard_action"|"guard_output",
//!   paused, refused} and `sandbox_id`, or {session, tool_id} for Guard mode
//! - `decoy.planted` details {files: n, skipped: [{decoy, why}]}: Guard mode's decoys were made
//! - `decoy.removed` details {files: n, left: [place]}: they were taken away again
//! - `decoy.failed`  details {step, error}: AgentWarden could not make or remove them
use crate::event::{Event, Severity};
use crate::humanize::{ds, du};

fn what(e: &Event) -> String {
    let id = ds(e, "decoy").unwrap_or_default();
    let label = crate::decoy::label(&id).unwrap_or("key");
    let place = crate::decoy::rel(&id).unwrap_or("");
    if place.is_empty() { format!("a decoy {label}") } else { format!("the decoy {label} in {place}") }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "decoy" {
        return None;
    }
    let tool = crate::memory::tool_name(&ds(e, "tool_id").unwrap_or_default());
    Some(match e.action.as_str() {
        "decoy.touched" => {
            let key = what(e);
            let paused = ds(e, "paused").as_deref() == Some("true");
            let stop = if paused { " The sandbox was paused: look at what it did before you let it go on." } else { "" };
            match ds(e, "seen").as_deref() {
                Some("gateway") => format!("This agent opened a key it had no reason to look for: {key} showed up in its message to the AI.{stop}"),
                Some("proxy") => format!("This agent opened a key it had no reason to look for, and tried to send it to a website: {key} was in its web request, which was refused.{stop}"),
                Some("tool_result") => format!("This agent opened a key it had no reason to look for: {key} showed up in what one of its tools returned.{stop}"),
                Some("mcp_arguments") => format!("This agent opened a key it had no reason to look for, and tried to hand it to a connected tool: {key} was in the request, which was refused.{stop}"),
                Some("guard_action") => format!("Blocked: {tool} tried to use a fake key AgentWarden left in your home folder ({key}). It had no reason to look for a key."),
                Some("guard_output") => format!("{tool} opened a key it had no reason to look for: {key}, one of the decoys AgentWarden left in your home folder, showed up in what a tool returned. From now on this session asks before risky steps."),
                _ => format!("An AI agent opened a key it had no reason to look for: {key}.{stop}"),
            }
        }
        "decoy.planted" => {
            let n = du(e, "files").unwrap_or(0);
            let skipped = e.details.get("skipped").and_then(|s| s.as_array()).map(|a| a.len()).unwrap_or(0);
            let more = if skipped > 0 { format!(" {} left out because a folder of that name was already there.", plural(skipped as u64, "was", "were")) } else { String::new() };
            format!("You turned on decoy keys for your AI tools: AgentWarden made {} in your home folder.{more}", plural(n, "decoy file", "decoy files"))
        }
        "decoy.removed" => {
            let n = du(e, "files").unwrap_or(0);
            let left = e.details.get("left").and_then(|s| s.as_array()).map(|a| a.len()).unwrap_or(0);
            if left > 0 {
                format!("You turned off decoy keys: AgentWarden removed {}. {} had been changed since AgentWarden made it, so it was left for you to look at and delete.", plural(n, "decoy file", "decoy files"), plural(left as u64, "file", "files"))
            } else {
                format!("You turned off decoy keys: AgentWarden removed {} from your home folder.", plural(n, "decoy file", "decoy files"))
            }
        }
        "decoy.failed" => match ds(e, "step").as_deref() {
            Some("remove") => "AgentWarden could not remove every decoy file. Settings shows which ones are still there.".to_string(),
            _ => "AgentWarden could not make the decoy files. Settings says why.".to_string(),
        },
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "decoy" {
        return None;
    }
    Some(match e.action.as_str() {
        "decoy.touched" => "danger",
        "decoy.failed" => "warning",
        _ if e.severity >= Severity::High => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(action: &str, details: serde_json::Value) -> Event {
        serde_json::from_value(serde_json::json!({
            "seq": 1, "id": "e1", "ts": "2026-12-21T10:00:00Z", "sandbox_id": null, "os": "windows", "category": "decoy", "action": action,
            "resource": null, "result": "ok", "severity": "critical", "source": "daemon", "details": details, "prev_hash": "", "hash": ""
        }))
        .unwrap()
    }

    #[test]
    fn sentences_say_what_happened_in_plain_words() {
        let s = sentence(&ev("decoy.touched", serde_json::json!({ "decoy": "aws", "seen": "gateway", "paused": true }))).unwrap();
        assert!(s.starts_with("This agent opened a key it had no reason to look for"), "{s}");
        assert!(s.contains(".aws-backup/credentials") && s.contains("paused"), "{s}");
        let s = sentence(&ev("decoy.touched", serde_json::json!({ "decoy": "ssh", "seen": "guard_output", "tool_id": "claude-code" }))).unwrap();
        assert!(s.contains("Claude Code") && s.contains("asks before risky steps"), "{s}");
        let s = sentence(&ev("decoy.touched", serde_json::json!({ "decoy": "aws", "seen": "guard_action", "tool_id": "claude-code" }))).unwrap();
        assert!(s.starts_with("Blocked: Claude Code tried to use a fake key") && s.contains(".aws-backup/credentials"), "{s}");
        // A value an agent made up never reaches the sentence: only fixed ids are looked up.
        let s = sentence(&ev("decoy.touched", serde_json::json!({ "decoy": "<script>", "seen": "proxy" }))).unwrap();
        assert!(!s.contains("<script>"), "{s}");
        assert_eq!(tone(&ev("decoy.touched", serde_json::json!({}))), Some("danger"));
        assert!(sentence(&ev("decoy.planted", serde_json::json!({ "files": 4, "skipped": [] }))).unwrap().contains("4 decoy files"));
        assert!(sentence(&ev("decoy.removed", serde_json::json!({ "files": 3, "left": ["x"] }))).unwrap().contains("1 file had been changed"));
    }
}
