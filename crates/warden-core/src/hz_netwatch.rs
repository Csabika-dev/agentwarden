//! Plain-language sentences for the `netwatch` events.
//!
//! - `netwatch.flagged`: an AI tool that runs outside a sandbox opened a connection that
//!   stands out. It was seen in Windows' connection table after it existed; nothing was
//!   stopped. details: tool_id, tool, program, pid, ip, port, flag ("metadata" |
//!   "link_local" | "own_port")
use crate::event::Event;

/// A text detail, safe to put in a sentence: the program name comes from the computer's
/// process list and could be anything.
fn text(e: &Event, key: &str, max: usize) -> String {
    e.details.get(key).and_then(|v| v.as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(max).collect()
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "netwatch" || e.action != "netwatch.flagged" {
        return None;
    }
    let tool = Some(text(e, "tool", 40)).filter(|t| !t.is_empty()).unwrap_or_else(|| "An AI tool".into());
    let ip = text(e, "ip", 45);
    let program = text(e, "program", 60);
    let through = if program.is_empty() { String::new() } else { format!(", through the program {program}") };
    let place = match text(e, "flag", 20).as_str() {
        "metadata" => format!("the cloud metadata address ({ip}), which hands out the keys of a cloud account"),
        "link_local" => format!("{ip}, an address that only exists on your own network cable or Wi-Fi"),
        "own_port" => "AgentWarden's own port on this computer".to_string(),
        _ => format!("{ip}, which stands out"),
    };
    Some(format!("{tool} connected to {place}{through}. AgentWarden saw this after it happened and did not stop it."))
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "netwatch" || e.action != "netwatch.flagged" {
        return None;
    }
    Some(match e.details.get("flag").and_then(|v| v.as_str()) {
        Some("metadata" | "own_port") => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(details: serde_json::Value) -> crate::event::Event {
        serde_json::from_value(json!({ "seq": 1, "id": "e", "ts": "2026-12-20T10:00:00Z", "os": "windows", "category": "netwatch", "action": "netwatch.flagged",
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
}
