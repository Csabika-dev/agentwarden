//! Plain-language sentences for the `lockdown` events.
//!
//! - `lockdown.started`: the person pressed the emergency stop. details: id, by ("dashboard" |
//!   "tray"), frozen, stopped, idle, failed (sandbox counts), mcp_stopped, questions_denied,
//!   frozen_ms, head
//! - `lockdown.ended`: details: id, by ("dashboard" | "tray" | "setup"), lasted_s, still_paused, refused_actions, refused_requests, file_left
//! - `lockdown.kept`: AgentWarden started and lockdown was still on. details: id, since,
//!   found (true: the file says on, but AgentWarden's records do not show a lockdown)
//! - `lockdown.lost`: AgentWarden started, lockdown had been on, but its file could not be
//!   used, so lockdown is off. details: cause ("damaged" | "missing" | "changed"), os_error
//!   (Windows' error number when the file could not be opened)
use crate::event::Event;
use crate::humanize::{ds, du};

fn n(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn took(ms: u64) -> String {
    if ms < 1000 { format!("{ms} ms") } else { format!("{:.1} seconds", ms as f64 / 1000.0) }
}

fn lasted(s: u64) -> String {
    match s {
        0..=89 => n(s, "second", "seconds"),
        90..=5399 => n((s + 30) / 60, "minute", "minutes"),
        _ => n((s + 1800) / 3600, "hour", "hours"),
    }
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "lockdown" {
        return None;
    }
    let from = |e: &Event| match ds(e, "by").as_deref() {
        Some("tray") => "from the tray icon",
        // Setup ends a lockdown before it updates or removes AgentWarden; the person ran it.
        Some("setup") => "through AgentWarden's setup",
        _ => "in the dashboard",
    };
    Some(match e.action.as_str() {
        "lockdown.started" => {
            let (frozen, stopped, failed) = (du(e, "frozen").unwrap_or(0), du(e, "stopped").unwrap_or(0), du(e, "failed").unwrap_or(0));
            let mut s = format!("You started lockdown {}.", from(e));
            if frozen > 0 {
                s += &format!(" {} frozen and cut off", n(frozen, "sandbox was", "sandboxes were"));
                s += &du(e, "frozen_ms").map(|ms| format!(" within {}.", took(ms))).unwrap_or_else(|| ".".into());
            } else if stopped + failed == 0 {
                s += " No sandbox was running.";
            }
            if stopped > 0 {
                s += &format!(" {} could not be frozen and {} stopped instead.", n(stopped, "sandbox", "sandboxes"), if stopped == 1 { "was" } else { "were" });
            }
            if failed > 0 {
                s += &format!(" {} could NOT be frozen in time: look at {} and stop {} yourself.", n(failed, "sandbox", "sandboxes"), if failed == 1 { "it" } else { "them" }, if failed == 1 { "it" } else { "them" });
            }
            match du(e, "mcp_stopped").unwrap_or(0) {
                0 => {}
                m => s += &format!(" {} stopped.", n(m, "MCP server of a sandbox was", "MCP servers of sandboxes were")),
            }
            match du(e, "questions_denied").unwrap_or(0) {
                0 => {}
                q => s += &format!(" {} answered \"no\".", n(q, "waiting question was", "waiting questions were")),
            }
            s + " Protected AI tools are told to stop until you end lockdown."
        }
        "lockdown.ended" => {
            let mut s = format!("You ended lockdown {}", from(e));
            s += &du(e, "lasted_s").map(|t| format!(" after {}.", lasted(t))).unwrap_or_else(|| ".".into());
            match du(e, "still_paused").unwrap_or(0) {
                0 => {}
                p => s += &format!(" {} still paused until you resume {}.", n(p, "sandbox is", "sandboxes are"), if p == 1 { "it" } else { "them" }),
            }
            match du(e, "refused_actions").unwrap_or(0) {
                0 => {}
                a => s += &format!(" During lockdown {} refused.", n(a, "action of an AI tool was", "actions of AI tools were")),
            }
            if e.details.get("file_left").and_then(|v| v.as_bool()) == Some(true) {
                s += " AgentWarden could not delete its lockdown file: delete lockdown.json in the data folder, or lockdown comes back at the next start.";
            }
            s
        }
        "lockdown.kept" if e.details.get("found").and_then(|v| v.as_bool()) == Some(true) => {
            "Lockdown is on: a lockdown file was in AgentWarden's data folder when it started. AgentWarden's own records do not show that you started this lockdown. End it if you do not want it.".into()
        }
        "lockdown.kept" => "Lockdown is still on: it was on when AgentWarden last stopped. Agents in sandboxes ended when AgentWarden stopped; protected AI tools are still told to stop.".into(),
        "lockdown.lost" => {
            let what = match ds(e, "cause").as_deref() {
                Some("damaged") => "The lockdown file could not be read",
                Some("changed") => "Lockdown was on when AgentWarden last stopped, but its file was changed to \"off\" in the meantime",
                _ => "Lockdown was on when AgentWarden last stopped, but its file is gone",
            };
            format!("{what}, so lockdown is now OFF. If you did not end it yourself, start lockdown again.")
        }
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "lockdown" {
        return None;
    }
    match e.action.as_str() {
        "lockdown.started" | "lockdown.kept" | "lockdown.lost" => Some("danger"),
        "lockdown.ended" if e.details.get("file_left").and_then(|v| v.as_bool()) == Some(true) => Some("warning"),
        "lockdown.ended" => Some("info"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(action: &str, details: serde_json::Value) -> crate::event::Event {
        serde_json::from_value(json!({ "seq": 1, "id": "e", "ts": "2026-12-20T14:03:00Z", "os": "windows", "category": "lockdown", "action": action,
            "result": "ok", "severity": Severity::High, "source": "user", "details": details, "prev_hash": "", "hash": "" }))
        .unwrap()
    }

    #[test]
    fn lockdown_events_read_plainly() {
        let h = describe(&ev("lockdown.started", json!({ "by": "tray", "frozen": 3, "stopped": 0, "idle": 1, "failed": 0, "questions_denied": 1, "frozen_ms": 41 })));
        assert_eq!(h.summary, "You started lockdown from the tray icon. 3 sandboxes were frozen and cut off within 41 ms. 1 waiting question was answered \"no\". Protected AI tools are told to stop until you end lockdown.");
        assert_eq!(h.tone, "danger");
        let s = describe(&ev("lockdown.started", json!({ "by": "dashboard", "frozen": 0, "stopped": 0, "idle": 2, "failed": 0, "questions_denied": 0, "frozen_ms": 0 }))).summary;
        assert_eq!(s, "You started lockdown in the dashboard. No sandbox was running. Protected AI tools are told to stop until you end lockdown.");
        let s = describe(&ev("lockdown.started", json!({ "by": "dashboard", "frozen": 1, "mcp_stopped": 1, "questions_denied": 0, "frozen_ms": 2 }))).summary;
        assert_eq!(s, "You started lockdown in the dashboard. 1 sandbox was frozen and cut off within 2 ms. 1 MCP server of a sandbox was stopped. Protected AI tools are told to stop until you end lockdown.");
        let s = describe(&ev("lockdown.started", json!({ "by": "dashboard", "frozen": 1, "stopped": 1, "failed": 1, "questions_denied": 2 }))).summary;
        assert!(s.contains("1 sandbox was frozen and cut off.") && s.contains("1 sandbox could not be frozen and was stopped instead.") && s.contains("could NOT be frozen in time: look at it and stop it yourself."), "{s}");

        let h = describe(&ev("lockdown.ended", json!({ "by": "dashboard", "lasted_s": 200, "still_paused": 2, "refused_actions": 5, "refused_requests": 1 })));
        assert_eq!(h.summary, "You ended lockdown in the dashboard after 3 minutes. 2 sandboxes are still paused until you resume them. During lockdown 5 actions of AI tools were refused.");
        assert_eq!(h.tone, "info");
        let h = describe(&ev("lockdown.ended", json!({ "by": "tray", "lasted_s": 1, "still_paused": 0, "refused_actions": 0, "file_left": true })));
        assert!(h.summary.starts_with("You ended lockdown from the tray icon after 1 second.") && h.summary.contains("delete lockdown.json"), "{}", h.summary);
        assert_eq!(h.tone, "warning");
        let s = describe(&ev("lockdown.ended", json!({ "by": "setup", "lasted_s": 30 }))).summary;
        assert_eq!(s, "You ended lockdown through AgentWarden's setup after 30 seconds.");

        assert!(describe(&ev("lockdown.kept", json!({ "id": "abcdefghij", "found": false }))).summary.starts_with("Lockdown is still on"));
        let s = describe(&ev("lockdown.kept", json!({ "id": "", "found": true }))).summary;
        assert!(s.starts_with("Lockdown is on: a lockdown file was in AgentWarden's data folder") && !s.contains("last stopped"), "{s}");
        for (cause, part) in [("damaged", "could not be read"), ("missing", "its file is gone"), ("changed", "changed to \"off\"")] {
            let h = describe(&ev("lockdown.lost", json!({ "cause": cause })));
            assert!(h.summary.contains(part) && h.summary.contains("lockdown is now OFF"), "{}", h.summary);
            assert_eq!(h.tone, "danger");
        }
        // Text in the details is never copied into a sentence: only fixed words and numbers.
        let s = describe(&ev("lockdown.started", json!({ "by": "<script>", "frozen": 1 }))).summary;
        assert!(!s.contains('<'), "{s}");
    }
}
