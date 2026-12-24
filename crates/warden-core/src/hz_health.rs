//! Plain-language sentences for AgentWarden's own health events.
//!
//! - `health.file_damaged`: one of AgentWarden's own files could not be read and was set
//!   aside. details: file, error, kept_as, held (another program had it open, so it stayed where
//!   it is), again (it is read again until that works); for the settings file of a sandbox
//!   (`sandbox.json`) also the sandbox's folder, and
//!   its name if the file still says it
//! - `health.file_read`: such a file could be read after all. details: file
//! - `health.job_gap`: a background job was away so long that older records had already
//!   left memory. details: job, from, to, records
use crate::event::Event;

/// The settings file of a sandbox: without it only that sandbox is closed, nothing else.
const SANDBOX: &str = "sandbox.json";
/// The settings of the sandboxes' alert watcher: without them its AI part stays off.
const WATCHER: &str = "analyzer.json";

/// A text detail without control characters (file and job names are AgentWarden's own, but
/// the sentence still must not carry anything odd).
fn text(e: &Event, key: &str) -> String {
    e.details.get(key).and_then(|v| v.as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(80).collect()
}

pub fn sentence(e: &Event) -> Option<String> {
    match e.action.as_str() {
        "health.file_damaged" if text(e, "file") == SANDBOX => {
            let path = |key: &str| crate::hz_guard::clip(e.details.get(key).and_then(|v| v.as_str()).unwrap_or(""), 200);
            let (name, folder) = (crate::hz_guard::clip(&path("name"), 60), path("folder"));
            let which = if name.is_empty() { "a sandbox".into() } else { format!("the sandbox \"{name}\"") };
            let files = if folder.is_empty() { "Its files are still there.".into() } else { format!("Its files are still in {folder}.") };
            Some(format!("AgentWarden could not open {which}, because its settings file is damaged. {files}"))
        }
        "health.file_damaged" if text(e, "file") == WATCHER => Some(if crate::hz_guard::flag(e, "held") {
            "AgentWarden could not read the settings of its alert watcher, because another program had the file open. The watcher works without AI for now. Restart AgentWarden to read them again.".into()
        } else {
            let kept = e.details.get("kept_as").and_then(|v| v.as_str()).map(|name| format!(" The damaged file was kept as \"{name}\".")).unwrap_or_default();
            format!("AgentWarden could not read the settings of its alert watcher. The watcher works without AI until you save them again, on the Alerts page of a sandbox.{kept}")
        }),
        "health.file_damaged" => {
            let file = text(e, "file");
            if crate::hz_guard::flag(e, "again") {
                return Some(format!("AgentWarden could not read its own file \"{file}\", because another program had it open. It goes on without what is in it for now, and keeps trying to read it."));
            }
            if crate::hz_guard::flag(e, "held") {
                return Some(format!("AgentWarden could not read its own file \"{file}\", because another program had it open. It went on without what is in it. Restart AgentWarden to read it again."));
            }
            Some(match e.details.get("kept_as").and_then(|v| v.as_str()) {
                Some(kept) => format!("AgentWarden could not read its own file \"{file}\" and started it afresh. The damaged file was kept as \"{kept}\"."),
                None => format!("AgentWarden could not read its own file \"{file}\" and started it afresh."),
            })
        }
        "health.file_read" => Some(format!("AgentWarden could read its own file \"{}\" now, and uses what is in it again.", text(e, "file"))),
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
        "health.file_read" | "health.job_gap" => Some("info"),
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
        let held = describe(&ev("health.file_damaged", json!({ "file": "projects.json", "held": true, "kept_as": null })));
        assert_eq!((held.summary.as_str(), held.tone), ("AgentWarden could not read its own file \"projects.json\", because another program had it open. It went on without what is in it. Restart AgentWarden to read it again.", "warning"));
        let again = |action: &str| describe(&ev(action, json!({ "file": "projects.json", "held": true, "again": true, "kept_as": null }))).summary;
        assert_eq!(again("health.file_damaged"), "AgentWarden could not read its own file \"projects.json\", because another program had it open. It goes on without what is in it for now, and keeps trying to read it.");
        assert_eq!(again("health.file_read"), "AgentWarden could read its own file \"projects.json\" now, and uses what is in it again.");
        let watcher = |more: serde_json::Value| {
            let mut d = json!({ "file": "analyzer.json", "error": "EOF" });
            d.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            describe(&ev("health.file_damaged", d)).summary
        };
        assert_eq!(watcher(json!({ "held": false, "kept_as": "analyzer.json.bad-1" })), "AgentWarden could not read the settings of its alert watcher. The watcher works without AI until you save them again, on the Alerts page of a sandbox. The damaged file was kept as \"analyzer.json.bad-1\".");
        assert!(watcher(json!({ "held": true })).ends_with("Restart AgentWarden to read them again."));
        // Without its settings file a sandbox stays closed: nothing was "started afresh".
        let sandbox = |more: serde_json::Value| {
            let mut d = json!({ "file": "sandbox.json", "error": "EOF", "kept_as": "sandbox.json.bad" });
            d.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            describe(&ev("health.file_damaged", d)).summary
        };
        assert_eq!(sandbox(json!({ "name": "Web\n demo", "folder": "C:\\data\\sandboxes\\k3m9x2p0qa" })), "AgentWarden could not open the sandbox \"Web demo\", because its settings file is damaged. Its files are still in C:\\data\\sandboxes\\k3m9x2p0qa.");
        assert_eq!(sandbox(json!({ "name": "" })), "AgentWarden could not open a sandbox, because its settings file is damaged. Its files are still there.");
        let s = describe(&ev("health.job_gap", json!({ "job": "anomaly", "records": 1 }))).summary;
        assert!(s.contains("1 older record."), "{s}");
    }
}
