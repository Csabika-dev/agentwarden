//! Plain-language sentences for the `netwatch` events.
//!
//! - `netwatch.flagged`: an AI tool that runs outside a sandbox opened a connection that
//!   stands out. It was seen in Windows' connection table after it existed; nothing was
//!   stopped. details: tool_id, tool, program, pid, ip, port, flag ("metadata" |
//!   "link_local" | "own_port"), answered (false: a connection request that nothing had
//!   answered when it was seen)
//! - `netwatch.limit`: more connections with one flag were seen in an hour than are
//!   written to the audit log. details: flag, per_hour
use crate::event::Event;

/// A text detail, safe to put in a sentence: the program name comes from the computer's
/// process list and could be anything.
fn text(e: &Event, key: &str, max: usize) -> String {
    e.details.get(key).and_then(|v| v.as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(max).collect()
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "netwatch" {
        return None;
    }
    let flag = text(e, "flag", 20);
    if e.action == "netwatch.limit" {
        let what = match flag.as_str() {
            "metadata" => "the cloud metadata address",
            "link_local" => "addresses that only exist on your own network cable or Wi-Fi",
            "own_port" => "AgentWarden's own port",
            _ => "addresses that stand out",
        };
        let per_hour = e.details.get("per_hour").and_then(|v| v.as_u64()).unwrap_or(0);
        return Some(format!("AI tools made more connections to {what} than AgentWarden writes down in one hour ({per_hour}). The rest are on the Connections page and are written down when the hour is over."));
    }
    if e.action != "netwatch.flagged" {
        return None;
    }
    let tool = Some(text(e, "tool", 40)).filter(|t| !t.is_empty()).unwrap_or_else(|| "An AI tool".into());
    let ip = text(e, "ip", 45);
    let program = text(e, "program", 60);
    let through = if program.is_empty() { String::new() } else { format!(", through the program {program}") };
    let place = match flag.as_str() {
        "metadata" => format!("the cloud metadata address ({ip}), which hands out the keys of a cloud account"),
        "link_local" => format!("{ip}, an address that only exists on your own network cable or Wi-Fi"),
        "own_port" => "AgentWarden's own port on this computer".to_string(),
        _ => format!("{ip}, which stands out"),
    };
    // A request that nobody answered is not a connection: on a PC at home nothing answers at
    // the metadata address.
    Some(if e.details.get("answered").and_then(|v| v.as_bool()) == Some(false) {
        format!("{tool} tried to connect to {place}{through}. Nothing had answered when AgentWarden saw the attempt. AgentWarden did not stop it.")
    } else {
        format!("{tool} connected to {place}{through}. AgentWarden saw this after it happened and did not stop it.")
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "netwatch" || !matches!(e.action.as_str(), "netwatch.flagged" | "netwatch.limit") {
        return None;
    }
    Some(match e.details.get("flag").and_then(|v| v.as_str()) {
        Some("metadata" | "own_port") if e.action == "netwatch.flagged" => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(details: serde_json::Value) -> crate::event::Event {
        act("netwatch.flagged", details)
    }

    fn act(action: &str, details: serde_json::Value) -> crate::event::Event {
        serde_json::from_value(json!({ "seq": 1, "id": "e", "ts": "2026-12-20T10:00:00Z", "os": "windows", "category": "netwatch", "action": action,
            "result": "ok", "severity": Severity::Medium, "source": "daemon", "details": details, "prev_hash": "", "hash": "" }))
        .unwrap()
    }

    #[test]
    fn flagged_connections_read_plainly_and_never_claim_a_block() {
        let h = describe(&ev(json!({ "tool": "Claude", "program": "curl.exe", "ip": "169.254.169.254", "port": 80, "flag": "metadata" })));
        assert_eq!(h.summary, "Claude connected to the cloud metadata address (169.254.169.254), which hands out the keys of a cloud account, through the program curl.exe. AgentWarden saw this after it happened and did not stop it.");
        assert_eq!(h.tone, "warning");
        let h = describe(&ev(json!({ "tool": "Cursor", "program": "node.exe", "ip": "fe80::1", "flag": "link_local" })));
        assert!(h.summary.starts_with("Cursor connected to fe80::1, an address that only exists on your own network cable or Wi-Fi"), "{}", h.summary);
        assert_eq!(h.tone, "info");
        assert!(describe(&ev(json!({ "tool": "Claude", "program": "curl.exe", "ip": "127.0.0.1", "flag": "own_port" }))).summary.contains("AgentWarden's own port"));
        for flag in ["metadata", "link_local", "own_port", "something_new"] {
            let s = describe(&ev(json!({ "flag": flag, "ip": "10.0.0.1" }))).summary;
            assert!(s.starts_with("An AI tool connected to") && s.ends_with("did not stop it."), "{s}");
            assert!(!s.to_lowercase().contains("blocked"), "{s}");
        }
        // A program name is whatever the file is called: control characters go, length is capped.
        let s = describe(&ev(json!({ "tool": "Claude", "program": format!("evil\r\n{}.exe", "x".repeat(200)), "ip": "169.254.7.7", "flag": "link_local" }))).summary;
        assert!(!s.contains('\n') && s.len() < 260, "{s}");
    }

    #[test]
    fn an_attempt_nobody_answered_is_not_called_a_connection() {
        let h = describe(&ev(json!({ "tool": "Codex", "program": "codex.exe", "ip": "169.254.169.254", "port": 80, "flag": "metadata", "answered": false })));
        assert_eq!(h.summary, "Codex tried to connect to the cloud metadata address (169.254.169.254), which hands out the keys of a cloud account, through the program codex.exe. Nothing had answered when AgentWarden saw the attempt. AgentWarden did not stop it.");
        assert!(!h.summary.contains("connected to"));
        assert_eq!(h.tone, "warning");
        assert!(describe(&ev(json!({ "tool": "Codex", "ip": "169.254.169.254", "flag": "metadata", "answered": true }))).summary.starts_with("Codex connected to"));
    }

    #[test]
    fn the_hourly_limit_is_said_in_plain_words() {
        let h = describe(&act("netwatch.limit", json!({ "flag": "link_local", "per_hour": 20 })));
        assert_eq!(h.summary, "AI tools made more connections to addresses that only exist on your own network cable or Wi-Fi than AgentWarden writes down in one hour (20). The rest are on the Connections page and are written down when the hour is over.");
        assert_eq!(h.tone, "info");
        assert!(describe(&act("netwatch.limit", json!({ "flag": "metadata", "per_hour": 20 }))).summary.contains("the cloud metadata address"));
    }
}
