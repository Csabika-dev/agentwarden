//! Plain-language sentences for AgentWarden's own health events.
//!
//! - `health.file_damaged`: one of AgentWarden's own files could not be read and was set
//!   aside. details: file, error, kept_as
//! - `health.job_gap`: a background job was away so long that older records had already
//!   left memory. details: job, from, to, records
use crate::event::Event;

/// A text detail without control characters (file and job names are AgentWarden's own, but
/// the sentence still must not carry anything odd).
fn text(e: &Event, key: &str) -> String {
    e.details.get(key).and_then(|v| v.as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(80).collect()
}

pub fn sentence(e: &Event) -> Option<String> {
    match e.action.as_str() {
        "health.file_damaged" => {
            let file = text(e, "file");
            Some(match e.details.get("kept_as").and_then(|v| v.as_str()) {
                Some(kept) => format!("AgentWarden could not read its own file \"{file}\" and started it afresh. The damaged file was kept as \"{kept}\"."),
                None => format!("AgentWarden could not read its own file \"{file}\" and started it afresh."),
            })
        }
        "health.job_gap" => {
            let n = e.details.get("records").and_then(|v| v.as_u64()).unwrap_or(0);
            Some(format!("A background check (\"{}\") was not running for a while and did not see {n} older record{}.", text(e, "job"), if n == 1 { "" } else { "s" }))
        }
        _ => None,
    }
}

pub fn tone(e: &Event) -> Option<&'static str> {
    match e.action.as_str() {
        "health.file_damaged" => Some("warning"),
        "health.job_gap" => Some("info"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::json;

    #[test]
    fn health_events_read_plainly() {
        let ev = |action: &str, details| -> crate::event::Event {
            serde_json::from_value(json!({ "seq": 1, "id": "e", "ts": "2026-12-20T10:00:00Z", "os": "windows", "category": "health", "action": action,
                "result": "ok", "severity": Severity::Low, "source": "daemon", "details": details, "prev_hash": "", "hash": "" })).unwrap()
        };
        let s = describe(&ev("health.file_damaged", json!({ "file": "memory.json", "kept_as": "memory.json.bad-20261220-101500" }))).summary;
        assert!(s.contains("memory.json") && s.contains("kept as"), "{s}");
        let s = describe(&ev("health.job_gap", json!({ "job": "anomaly", "records": 1 }))).summary;
        assert!(s.contains("1 older record."), "{s}");
    }
}
