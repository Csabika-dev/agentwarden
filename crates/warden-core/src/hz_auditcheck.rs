//! Plain-language sentences for the `auditcheck` events (the record checks itself,
//! wardend/src/auditcheck.rs).
//!
//! - `auditcheck.checked`      details {sentence, state, records, fingerprints_matched, known, settled?, ...}
//! - `auditcheck.mismatch`     critical; the same details
//! - `auditcheck.known`        the person said that they know about a mismatch; {sentence}
//! - `auditcheck.unclear`      a harmless explanation cannot be told from the other one; the same details
//!
//! `sentence` is written by `crate::auditcheck` when the check ends: it holds dates as the PC
//! showed them then, and nothing that came from an agent.
use crate::event::Event;
use crate::humanize::{d, ds};

fn known(e: &Event) -> bool {
    d(e, "known").and_then(|v| v.as_bool()) == Some(true)
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "auditcheck" {
        return None;
    }
    let said: String = ds(e, "sentence").unwrap_or_default().chars().filter(|c| !c.is_control()).take(600).collect();
    // What looked wrong at a start and was explained by a fingerprint.
    let settled = if d(e, "settled").is_some() { format!(" {}", crate::auditcheck::EXPLAINED) } else { String::new() };
    Some(match e.action.as_str() {
        "auditcheck.checked" if known(e) => format!("AgentWarden checked its activity record. {said} You said that you know about this.{settled}"),
        "auditcheck.checked" => format!("AgentWarden checked its activity record. {said}{settled}"),
        "auditcheck.mismatch" if ds(e, "kind").is_some_and(|k| crate::auditcheck::gap(&k)) => format!("Warning: the activity record is not complete. {said}"),
        "auditcheck.mismatch" if ds(e, "kind").as_deref() == Some(crate::auditcheck::PUT_BACK) => format!("Warning: {said}"),
        "auditcheck.mismatch" => format!("Warning: the activity record is not what AgentWarden wrote. {said}"),
        "auditcheck.known" => format!("You said that you know about this: {said} It raises no alarm any more; another change will."),
        "auditcheck.unclear" => format!("The activity record needs a look. {said}"),
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "auditcheck" {
        return None;
    }
    Some(match e.action.as_str() {
        "auditcheck.mismatch" => "danger",
        "auditcheck.unclear" => "warning",
        "auditcheck.checked" if known(e) => "warning",
        "auditcheck.checked" if ds(e, "state").as_deref() == Some("intact") => "ok",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(action: &str, details: serde_json::Value) -> Event {
        serde_json::from_value(serde_json::json!({
            "seq": 1, "id": "e1", "ts": "2026-12-21T10:00:00Z", "sandbox_id": null, "os": "windows", "category": "auditcheck", "action": action,
            "resource": null, "result": "ok", "severity": "info", "source": "daemon", "details": details, "prev_hash": "", "hash": ""
        }))
        .unwrap()
    }

    #[test]
    fn sentences_and_tones() {
        let e = ev("auditcheck.checked", serde_json::json!({ "sentence": "The record is unchanged since Dec 3.", "state": "intact" }));
        assert_eq!((sentence(&e).unwrap().as_str(), tone(&e)), ("AgentWarden checked its activity record. The record is unchanged since Dec 3.", Some("ok")));
        let e = ev("auditcheck.checked", serde_json::json!({ "sentence": "It could not be compared.", "state": "unconfirmed" }));
        assert_eq!(tone(&e), Some("info"), "not confirmed is not shown as fine");
        let e = ev("auditcheck.checked", serde_json::json!({ "sentence": "Record #4 was changed.", "state": "mismatch", "known": true }));
        assert_eq!((sentence(&e).unwrap().ends_with("You said that you know about this."), tone(&e)), (true, Some("warning")));
        let e = ev("auditcheck.mismatch", serde_json::json!({ "sentence": "Record #1234 was changed after Dec 5, 14:02." }));
        assert_eq!((sentence(&e).unwrap().as_str(), tone(&e)), ("Warning: the activity record is not what AgentWarden wrote. Record #1234 was changed after Dec 5, 14:02.", Some("danger")));
        let e = ev("auditcheck.unclear", serde_json::json!({ "sentence": "An earlier record is gone." }));
        assert_eq!((sentence(&e).unwrap().as_str(), tone(&e)), ("The activity record needs a look. An earlier record is gone.", Some("warning")));
        let e = ev("auditcheck.mismatch", serde_json::json!({ "sentence": "The newest entries are missing.", "kind": "cut" }));
        assert_eq!((sentence(&e).unwrap().as_str(), tone(&e)), ("Warning: the activity record is not complete. The newest entries are missing.", Some("danger")));
        let e = ev("auditcheck.mismatch", serde_json::json!({ "sentence": "Its file was deleted. No entry is missing.", "kind": "put_back" }));
        assert_eq!((sentence(&e).unwrap().as_str(), tone(&e)), ("Warning: Its file was deleted. No entry is missing.", Some("danger")));
        let e = ev("auditcheck.checked", serde_json::json!({ "sentence": "The record is unchanged.", "state": "intact", "settled": ["nohead:4:ab"] }));
        assert_eq!((sentence(&e).unwrap(), tone(&e)), (format!("AgentWarden checked its activity record. The record is unchanged. {}", crate::auditcheck::EXPLAINED), Some("ok")));
        assert!(sentence(&ev("auditcheck.known", serde_json::json!({ "sentence": "X." }))).unwrap().contains("another change will"));
        assert!(sentence(&ev("auditcheck.other", serde_json::json!({}))).is_none());
    }
}
