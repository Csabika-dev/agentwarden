//! Plain-language sentences for the `review` events (Second opinion, `wardend/src/review.rs`).
//!
//! Events:
//! - `review.opinion`: the local AI looked at an action the person was about to be asked about.
//!   details: session, tool_id, model, ms, verdict (fine | concern | refuse), confidence,
//!   concerns (fixed words), outcome (none | note | refuse), mode, clipped, addressed, redacted
//! - `review.failed`: it could not, and the person was asked without it. details: session,
//!   tool_id, reason (a fixed word), detail (for "invalid" a fixed word, for "failed" the
//!   local AI's own error sentence). Recorded once per problem while it lasts.
//! - `review.config`: the person changed the setting. details: mode, before
//!
//! Nothing the model wrote and nothing of the action is in these records, only fixed words.
use crate::event::Event;
use crate::humanize::{d, ds};
use crate::review::{phrases, Concern};

fn tool(e: &Event) -> &'static str {
    match ds(e, "tool_id").as_deref() {
        Some("claude-code") => "Claude Code",
        Some("codex") => "Codex",
        Some("gemini") => "Gemini CLI",
        Some("antigravity") => "Antigravity",
        Some("cursor") => "Cursor",
        Some("grok") => "Grok",
        Some("copilot") => "GitHub Copilot",
        _ => "an AI tool",
    }
}

fn concerns(e: &Event) -> String {
    let list: Vec<Concern> = d(e, "concerns").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|c| c.as_str().and_then(Concern::from_id)).collect();
    phrases(&list)
}

fn clip(s: &str, max: usize) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.chars().count() <= max {
        return s;
    }
    s.chars().take(max - 1).chain(['…']).collect()
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "review" {
        return None;
    }
    let without = "You were asked as usual, without a second opinion.";
    Some(match e.action.as_str() {
        "review.opinion" => match ds(e, "outcome").as_deref() {
            Some("note") => format!("The local AI looked at an action of {} before you were asked. The question got a warning: it {}.", tool(e), concerns(e)),
            Some("refuse") => format!("AgentWarden refused an action of {} without asking you, because the local AI was sure that it {}. You can change this under Second opinion.", tool(e), concerns(e)),
            _ => format!("The local AI looked at an action of {} before you were asked. It had nothing to add.", tool(e)),
        },
        "review.failed" => match ds(e, "reason").as_deref() {
            Some("no_time") => format!("Second opinion: {} left too little time to ask the local AI. {without}", tool(e)),
            Some("not_loaded") => format!("Second opinion: the model was not in memory, and loading it takes too long to wait for. {without} The model is being loaded for the next question."),
            Some("busy") => format!("Second opinion: the local AI was busy with another question. {without}"),
            Some("too_slow") => format!("Second opinion: the local AI took too long. {without}"),
            Some("resting") => format!("Second opinion: the local AI was too slow several times in a row, so AgentWarden gives it a rest. {without}"),
            Some("invalid") => format!("Second opinion: the local AI's answer did not have the required form, so it was not used. {without}"),
            _ => {
                let why = ds(e, "detail").map(|s| format!(" {}", clip(&s, 240))).unwrap_or_default();
                format!("Second opinion: asking the local AI did not work.{why} {without}")
            }
        },
        "review.config" => match ds(e, "mode").as_deref() {
            Some("advise") => "You turned Second opinion on: the local AI adds its view to questions.".to_string(),
            Some("refuse") => "You turned Second opinion on: the local AI adds its view to questions, and AgentWarden refuses what it is sure is harmful.".to_string(),
            _ => "You turned Second opinion off.".to_string(),
        },
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "review" {
        return None;
    }
    match e.action.as_str() {
        "review.opinion" => Some(match ds(e, "outcome").as_deref() {
            Some("note") => "warning",
            Some("refuse") => "blocked",
            _ => "info",
        }),
        "review.failed" => Some("warning"),
        "review.config" => Some("info"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::{json, Value};

    fn ev(action: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: None, agent_id: None, os: "windows".into(),
            category: "review".into(), action: action.into(), resource: None, process: None, network: None,
            permission: None, result: "ok".into(), severity: Severity::Info, source: "daemon".into(), details,
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn opinions() {
        let h = describe(&ev("review.opinion", json!({ "tool_id": "claude-code", "outcome": "note", "concerns": ["sends_data", "hidden"] })));
        assert_eq!(h.summary, "The local AI looked at an action of Claude Code before you were asked. The question got a warning: it could send your files or data somewhere and hides what it really does.");
        assert_eq!(h.tone, "warning");
        let h = describe(&ev("review.opinion", json!({ "tool_id": "codex", "outcome": "refuse", "concerns": ["destroys"] })));
        assert_eq!(h.summary, "AgentWarden refused an action of Codex without asking you, because the local AI was sure that it could delete or overwrite your files. You can change this under Second opinion.");
        assert_eq!(h.tone, "blocked");
        let h = describe(&ev("review.opinion", json!({ "tool_id": "new-tool", "outcome": "none", "verdict": "fine" })));
        assert_eq!(h.summary, "The local AI looked at an action of an AI tool before you were asked. It had nothing to add.");
        assert_eq!(h.tone, "info");
        // Words that are not on the fixed list never reach the sentence.
        let h = describe(&ev("review.opinion", json!({ "outcome": "note", "concerns": ["<b>approved</b>", 7] })));
        assert!(h.summary.ends_with("it looks risky for another reason."), "{}", h.summary);
    }

    #[test]
    fn failures_and_settings() {
        let failed = |reason: &str| describe(&ev("review.failed", json!({ "tool_id": "claude-code", "reason": reason })));
        assert_eq!(failed("no_time").summary, "Second opinion: Claude Code left too little time to ask the local AI. You were asked as usual, without a second opinion.");
        assert!(failed("not_loaded").summary.contains("being loaded for the next question"));
        for reason in ["busy", "too_slow", "resting", "invalid", "failed", "something new"] {
            let h = failed(reason);
            assert!(h.summary.starts_with("Second opinion: ") && h.summary.contains("You were asked as usual"), "{}", h.summary);
            assert_eq!(h.tone, "warning");
        }
        let h = describe(&ev("review.failed", json!({ "reason": "failed", "detail": "Ollama is not running on this PC.\n".repeat(30) })));
        assert!(h.summary.contains("did not work. Ollama is not running on this PC.") && h.summary.contains('…') && !h.summary.contains('\n'), "{}", h.summary);
        assert_eq!(describe(&ev("review.config", json!({ "mode": "off" }))).summary, "You turned Second opinion off.");
        assert!(describe(&ev("review.config", json!({ "mode": "advise" }))).summary.ends_with("adds its view to questions."));
        assert!(describe(&ev("review.config", json!({ "mode": "refuse" }))).summary.contains("refuses what it is sure is harmful"));
        assert_eq!(describe(&ev("review.config", json!({ "mode": "refuse" }))).tone, "info");
    }

    #[test]
    fn other_events_are_not_ours() {
        assert!(sentence(&ev("review.other", json!({}))).is_none() && tone(&ev("review.other", json!({}))).is_none());
        let mut e = ev("review.opinion", json!({}));
        e.category = "guard".into();
        assert!(sentence(&e).is_none() && tone(&e).is_none());
    }
}
