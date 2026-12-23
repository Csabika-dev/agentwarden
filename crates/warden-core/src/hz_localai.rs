//! Plain-language sentences for the `expect` events (local AI, `wardend/src/localai`).
//!
//! Events:
//! - `expect.ready`: the local AI worked out what a Guard mode session's task normally needs.
//!   details: session, model, ms, expectation {summary, normal, sites, programs, writes}
//! - `expect.failed`: it could not. details: session, model, ms, error (a plain sentence).
//!   Recorded once per problem, not again for every task while it lasts.
use crate::event::Event;
use crate::humanize::{d, ds};

fn clip(s: &str, max: usize) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.chars().count() <= max {
        return s;
    }
    s.chars().take(max - 1).chain(['…']).collect()
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "expect" {
        return None;
    }
    let model = ds(e, "model").map(|m| format!(" ({})", clip(&m, 60))).unwrap_or_default();
    match e.action.as_str() {
        "expect.ready" => {
            let summary = d(e, "expectation").and_then(|x| x.get("summary")).and_then(|s| s.as_str()).map(|s| clip(s, 400));
            Some(match summary {
                Some(s) => format!("The local AI{model} read the task. {s} Risky steps that do not fit can now be pointed out."),
                None => format!("The local AI{model} read the task."),
            })
        }
        "expect.failed" => {
            let why = ds(e, "error").map(|s| format!(" {}", clip(&s, 240))).unwrap_or_default();
            Some(format!("The local AI{model} could not read the task.{why} AgentWarden keeps checking as usual without it."))
        }
        _ => None,
    }
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "expect" {
        return None;
    }
    match e.action.as_str() {
        "expect.ready" => Some("info"),
        "expect.failed" => Some("warning"),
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
            category: "expect".into(), action: action.into(), resource: None, process: None, network: None,
            permission: None, result: "ok".into(), severity: Severity::Info, source: "daemon".into(), details,
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn ready() {
        let e = ev("expect.ready", json!({ "session": "abc", "model": "gemma4:12b", "ms": 2100,
            "expectation": { "summary": "Building a website normally needs: changing files in this project, npm.", "normal": [], "writes": true } }));
        let h = describe(&e);
        assert_eq!(h.summary, "The local AI (gemma4:12b) read the task. Building a website normally needs: changing files in this project, npm. Risky steps that do not fit can now be pointed out.");
        assert_eq!(h.tone, "info");
        assert_eq!(describe(&ev("expect.ready", json!({}))).summary, "The local AI read the task.");
    }

    #[test]
    fn failed() {
        let e = ev("expect.failed", json!({ "model": "gemma4:12b", "error": "Ollama is not running on this PC." }));
        let h = describe(&e);
        assert_eq!(h.summary, "The local AI (gemma4:12b) could not read the task. Ollama is not running on this PC. AgentWarden keeps checking as usual without it.");
        assert_eq!(h.tone, "warning");
        let long = describe(&ev("expect.failed", json!({ "error": "x\n".repeat(400) }))).summary;
        assert!(long.contains('…') && !long.contains('\n'), "{long}");
    }

    #[test]
    fn other_events_are_not_ours() {
        assert!(sentence(&ev("expect.other", json!({}))).is_none());
        let mut e = ev("expect.ready", json!({}));
        e.category = "guard".into();
        assert!(sentence(&e).is_none() && tone(&e).is_none());
    }
}
