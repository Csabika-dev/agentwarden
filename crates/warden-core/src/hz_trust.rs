//! Plain-language sentences for the `trust` events.
//!
//! - `trust.changed`: the level of a trust score changed (`details`: `kind`, `id`, `name`,
//!   `from`, `to`, `score`, `reason`). Medium severity when it dropped to "risky".
use crate::event::Event;
use crate::humanize::{ds, du};

/// "The sandbox "Demo"", "Claude Code", "The Claude Code session".
fn who(e: &Event) -> String {
    let name: String = ds(e, "name").unwrap_or_default().chars().take(80).collect();
    let name = if name.is_empty() { ds(e, "id").unwrap_or_else(|| "it".into()) } else { name };
    match ds(e, "kind").as_deref() {
        Some("sandbox") => format!("The sandbox \"{name}\""),
        Some("session") => format!("The {name}"),
        Some("mcp") => format!("The MCP server {name}"),
        _ => name,
    }
}

fn went_down(e: &Event) -> bool {
    let rank = |l: Option<String>| match l.as_deref() {
        Some("risky") => 0,
        Some("watch") => 1,
        _ => 2,
    };
    rank(ds(e, "to")) < rank(ds(e, "from"))
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "trust" || e.action != "trust.changed" {
        return None;
    }
    let who = who(e);
    let score = du(e, "score").map(|s| format!(" (trust score {s} of 100)")).unwrap_or_default();
    let reason = ds(e, "reason").filter(|r| !r.is_empty()).map(|r| format!(" Main reason: {r}.")).unwrap_or_default();
    let guarded = matches!(ds(e, "kind").as_deref(), Some("tool" | "session"));
    Some(match (ds(e, "to").as_deref(), went_down(e)) {
        (Some("risky"), _) => format!(
            "{who} now counts as risky{score}.{reason} {}",
            if guarded { "AgentWarden will ask you before its risky actions." } else { "Look at what it did before you let it continue." }
        ),
        (Some("watch"), true) => format!("{who} is now one to keep an eye on{score}.{reason}"),
        (Some("watch"), false) => format!("{who} is no longer risky{score}: its older problems count for less as time passes."),
        (Some("good"), _) if ds(e, "from").as_deref() == Some("new") => format!("{who} has enough history for a trust score now: it is good{score}."),
        (Some("good"), _) => format!("{who} is back to good{score}: its older problems count for less as time passes."),
        _ => format!("{who} has no open problems any more. There is not enough history yet for a trust score."),
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "trust" || e.action != "trust.changed" {
        return None;
    }
    Some(match (ds(e, "to").as_deref(), went_down(e)) {
        (Some("risky"), _) => "warning",
        (_, true) => "info",
        _ => "ok",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use serde_json::{json, Value};

    fn changed(details: Value) -> Event {
        serde_json::from_value(json!({
            "seq": 1, "id": "e1", "ts": "2026-12-21T10:00:00Z", "sandbox_id": null, "agent_id": null, "os": "windows",
            "category": "trust", "action": "trust.changed", "resource": null, "process": null, "network": null, "permission": null,
            "result": "ok", "severity": "info", "source": "daemon", "details": details, "prev_hash": "", "hash": ""
        }))
        .unwrap()
    }

    fn told(details: Value) -> (String, &'static str) {
        let h = crate::humanize::describe(&changed(details));
        (h.summary, h.tone)
    }

    #[test]
    fn a_drop_to_risky_says_why_and_what_happens_next() {
        let (s, tone) = told(json!({ "kind": "sandbox", "id": "ab12", "name": "Compromised coding agent", "from": "new", "to": "risky", "score": 12,
            "reason": "the security analyst raised a critical alert" }));
        assert_eq!(s, "The sandbox \"Compromised coding agent\" now counts as risky (trust score 12 of 100). Main reason: the security analyst raised a critical alert. Look at what it did before you let it continue.");
        assert_eq!(tone, "warning");
        let (s, _) = told(json!({ "kind": "tool", "id": "codex", "name": "Codex", "from": "good", "to": "risky", "score": 40, "reason": "tried to read passwords or keys (blocked)" }));
        assert_eq!(s, "Codex now counts as risky (trust score 40 of 100). Main reason: tried to read passwords or keys (blocked). AgentWarden will ask you before its risky actions.");
        let (s, _) = told(json!({ "kind": "session", "id": "k3v9x2m4qa", "name": "Claude Code session", "from": "watch", "to": "risky", "score": 30 }));
        assert_eq!(s, "The Claude Code session now counts as risky (trust score 30 of 100). AgentWarden will ask you before its risky actions.");
    }

    #[test]
    fn the_other_changes() {
        let (s, tone) = told(json!({ "kind": "mcp", "id": "ab12.files", "name": "files", "from": "good", "to": "watch", "score": 70, "reason": "gave the AI hidden instructions" }));
        assert_eq!(s, "The MCP server files is now one to keep an eye on (trust score 70 of 100). Main reason: gave the AI hidden instructions.");
        assert_eq!(tone, "info");
        let (s, tone) = told(json!({ "kind": "tool", "id": "codex", "name": "Codex", "from": "risky", "to": "watch", "score": 55 }));
        assert_eq!(s, "Codex is no longer risky (trust score 55 of 100): its older problems count for less as time passes.");
        assert_eq!(tone, "ok");
        let (s, _) = told(json!({ "kind": "tool", "id": "codex", "name": "Codex", "from": "new", "to": "good", "score": 100 }));
        assert_eq!(s, "Codex has enough history for a trust score now: it is good (trust score 100 of 100).");
        let (s, _) = told(json!({ "kind": "tool", "id": "codex", "name": "Codex", "from": "watch", "to": "good", "score": 81 }));
        assert_eq!(s, "Codex is back to good (trust score 81 of 100): its older problems count for less as time passes.");
        let (s, tone) = told(json!({ "kind": "sandbox", "id": "ab12", "name": "", "from": "watch", "to": "new" }));
        assert_eq!(s, "The sandbox \"ab12\" has no open problems any more. There is not enough history yet for a trust score.");
        assert_eq!(tone, "ok");
    }

    #[test]
    fn other_events_are_left_to_the_other_modules() {
        let mut e = changed(json!({}));
        e.action = "trust.other".into();
        assert!(sentence(&e).is_none() && tone(&e).is_none());
        e.action = "trust.changed".into();
        e.category = "guard".into();
        e.severity = Severity::Medium;
        assert!(sentence(&e).is_none() && tone(&e).is_none());
    }
}
