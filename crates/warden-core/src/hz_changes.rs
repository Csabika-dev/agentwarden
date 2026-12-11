//! Plain-language sentences for the events of the changes feature. Tried before the
//! generic wording in humanize.rs. Return None for events this feature does not own.
//!
//! Events (all category `changes`):
//! - `changes.checkpoint`: a checkpoint was saved before the agent started (or, with
//!   result `error`, could not be saved; the agent was started anyway).
//! - `changes.checkpoint_partial`: saved, but some files could not be included.
//! - `changes.restore_file`: one file was put back or removed (`blocked` when refused).
//! - `changes.undo`: everything was put back to a checkpoint.
use serde_json::Value;

use crate::event::Event;
use crate::humanize::{bytes, d, ds, du};

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn file_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

/// "the workspace" / "the folder Project".
fn folder(label: Option<String>) -> String {
    match label.as_deref() {
        None | Some("") => "its folder".into(),
        Some(l) if l.eq_ignore_ascii_case("workspace") => "the agent's workspace".into(),
        Some(l) => format!("the folder {l}"),
    }
}

/// "the agent's workspace and 2 other folders"
fn folders_phrase(e: &Event) -> String {
    let fs = d(e, "folders").and_then(Value::as_array).cloned().unwrap_or_default();
    let others = fs.iter().filter(|f| f.get("label").and_then(Value::as_str).map(|l| !l.eq_ignore_ascii_case("workspace")).unwrap_or(false)).count() as u64;
    match others {
        0 => "the agent's workspace".into(),
        n => format!("the agent's workspace and {} it may change", plural(n, "other folder", "other folders")),
    }
}

/// Counts and plain reasons for what a partial checkpoint left out (links and
/// temporary files are never saved by design and are not mentioned).
fn left_out(e: &Event) -> (u64, Vec<String>) {
    let mut total = 0;
    let mut why: Vec<String> = vec![];
    for f in d(e, "folders").and_then(Value::as_array).into_iter().flatten() {
        let label = f.get("label").and_then(Value::as_str).unwrap_or("");
        for r in f.pointer("/not_covered/by_reason").and_then(Value::as_array).into_iter().flatten() {
            let reason = r.get("reason").and_then(Value::as_str).unwrap_or("");
            if matches!(reason, "link" | "temporary") {
                continue;
            }
            let n = r.get("count").and_then(Value::as_u64).unwrap_or(0);
            total += n;
            if why.len() < 2 {
                let text = r.get("text").and_then(Value::as_str).unwrap_or("could not be saved");
                why.push(format!("{} in {} ({text})", plural(n, "item", "items"), folder(Some(label.to_string()))));
            }
        }
    }
    (total, why)
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "changes" {
        return None;
    }
    Some(match e.action.as_str() {
        "changes.checkpoint" if e.result == "error" => format!(
            "AgentWarden could not save a checkpoint before the agent started{}. The agent was started anyway, but what it changes during this run cannot be undone.",
            ds(e, "error").map(|x| format!(" ({x})")).unwrap_or_default()
        ),
        "changes.checkpoint" => format!(
            "AgentWarden saved a checkpoint of {} before the agent started ({}, {}), so you can see and undo what it changes.",
            folders_phrase(e),
            plural(du(e, "files").unwrap_or(0), "file", "files"),
            bytes(du(e, "bytes").unwrap_or(0))
        ),
        "changes.checkpoint_partial" => {
            let (n, why) = left_out(e);
            let mut s = format!(
                "AgentWarden saved a checkpoint of {} before the agent started ({}), but {} could not be included{}. Changes to those cannot be undone; the Changes tab lists them.",
                folders_phrase(e),
                plural(du(e, "files").unwrap_or(0), "file", "files"),
                plural(n, "item", "items"),
                if why.is_empty() { String::new() } else { format!(": {}", why.join("; ")) }
            );
            if let Some(k) = du(e, "previously_covered_left_out").filter(|k| *k > 0) {
                s.push_str(&format!(
                    " {} the previous checkpoint saved {} not in this one, for example because a folder suddenly holds far more files.",
                    plural(k, "item", "items"),
                    if k == 1 { "is" } else { "are" }
                ));
            }
            s
        }
        "changes.restore_file" => {
            let path = ds(e, "path").unwrap_or_default();
            let name = file_name(&path);
            let place = folder(ds(e, "folder"));
            match (e.result.as_str(), ds(e, "action").as_deref()) {
                ("blocked", _) => format!(
                    "AgentWarden refused to restore {name} in {place} to protect your files{}.",
                    ds(e, "reason").map(|r| format!(": {r}")).unwrap_or_default()
                ),
                (_, Some("removed")) => format!("You removed {name} from {place}. The agent had created it during the run."),
                (_, _) => format!("You put {name} in {place} back the way it was before the agent's run."),
            }
        }
        "changes.undo" if d(e, "error").is_some() => format!(
            "Undoing the agent's changes did not work, and nothing was changed: {}.",
            ds(e, "error").unwrap_or_default()
        ),
        "changes.undo" => {
            let restored = du(e, "restored").unwrap_or(0);
            let removed = du(e, "removed").unwrap_or(0);
            let kept = d(e, "kept").and_then(Value::as_array).map(|a| a.len() as u64).unwrap_or(0);
            let errors = d(e, "errors").and_then(Value::as_array).map(|a| a.len() as u64).unwrap_or(0);
            let target = if ds(e, "checkpoint_reason").as_deref() == Some("before_undo") { "how they were before your earlier undo" } else { "how they were before the agent's run" };
            let mut s = if restored + removed == 0 {
                format!("You asked to undo the agent's changes; there was nothing to put back to {target}.")
            } else {
                format!(
                    "You undid the agent's changes: {} put back and {} the agent had created removed, to {target}.",
                    plural(restored, "file", "files"),
                    plural(removed, "item", "items")
                )
            };
            let recreated: Vec<&str> = d(e, "folders_recreated").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
            if !recreated.is_empty() {
                // Neutral wording: the agent, the user or another program may have removed it.
                let names = recreated.iter().map(|l| folder(Some(l.to_string()))).collect::<Vec<_>>().join(" and ");
                let mut c = names.chars();
                let names: String = c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default();
                s.push_str(&format!(" {names} had been deleted or moved away; {} created again.", if recreated.len() == 1 { "it was" } else { "they were" }));
            }
            if kept > 0 {
                s.push_str(&format!(" {} left as {} to avoid losing data.", plural(kept, "item was", "items were"), if kept == 1 { "it was" } else { "they were" }));
            }
            if errors > 0 {
                s.push_str(&format!(" {} could not be undone (see details).", plural(errors, "item", "items")));
            }
            if d(e, "before_undo_checkpoint").is_some() && restored + removed > 0 {
                s.push_str(" The state before the undo was saved, so this can be reversed.");
            }
            s
        }
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "changes" {
        return None;
    }
    Some(match e.action.as_str() {
        "changes.checkpoint" if e.result == "error" => "warning",
        "changes.checkpoint" => "ok",
        "changes.checkpoint_partial" => "warning",
        "changes.restore_file" if e.result == "blocked" => "blocked",
        "changes.restore_file" => "ok",
        "changes.undo" if e.result != "ok" => "warning",
        "changes.undo" if d(e, "kept").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) => "warning",
        "changes.undo" => "ok",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(action: &str, result: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: Some("s".into()), agent_id: None, os: "windows".into(),
            category: "changes".into(), action: action.into(), resource: None, process: None, network: None,
            permission: None, result: result.into(), severity: Severity::Info, source: "daemon".into(), details,
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn checkpoint_sentences() {
        let e = ev("changes.checkpoint", "ok", json!({ "files": 12, "bytes": 2048, "folders": [{ "label": "Workspace" }, { "label": "Project" }] }));
        let h = describe(&e);
        assert_eq!(h.summary, "AgentWarden saved a checkpoint of the agent's workspace and 1 other folder it may change before the agent started (12 files, 2.0 KB), so you can see and undo what it changes.");
        assert_eq!(h.tone, "ok");
        let e = ev("changes.checkpoint", "error", json!({ "error": "disk full" }));
        let h = describe(&e);
        assert!(h.summary.contains("could not save a checkpoint") && h.summary.contains("(disk full)") && h.summary.contains("cannot be undone"), "{}", h.summary);
        assert_eq!(h.tone, "warning");
    }

    #[test]
    fn partial_checkpoint_says_what_is_missing() {
        let e = ev("changes.checkpoint_partial", "ok", json!({ "files": 20000, "folders": [
            { "label": "Workspace", "not_covered": { "by_reason": [{ "reason": "temporary", "count": 1, "text": "temporary files" }] } },
            { "label": "Game", "not_covered": { "by_reason": [{ "reason": "too_many_files", "count": 340, "text": "more files than a checkpoint saves per folder" }, { "reason": "link", "count": 2, "text": "a link" }] } },
        ] }));
        let h = describe(&e);
        assert!(h.summary.contains("but 340 items could not be included: 340 items in the folder Game (more files than a checkpoint saves per folder)"), "{}", h.summary);
        assert!(!h.summary.contains("link"), "{}", h.summary);
        assert!(!h.summary.contains("previous checkpoint"), "{}", h.summary);
        assert_eq!(h.tone, "warning");
        let e = ev("changes.checkpoint_partial", "ok", json!({ "files": 10, "previously_covered_left_out": 7, "folders": [] }));
        let s = describe(&e).summary;
        assert!(s.ends_with(" 7 items the previous checkpoint saved are not in this one, for example because a folder suddenly holds far more files."), "{s}");
    }

    #[test]
    fn restore_and_undo_sentences() {
        let e = ev("changes.restore_file", "ok", json!({ "folder": "Project", "path": "src/app.js", "action": "restored" }));
        assert_eq!(describe(&e).summary, "You put app.js in the folder Project back the way it was before the agent's run.");
        let e = ev("changes.restore_file", "ok", json!({ "folder": "Workspace", "path": "evil.ps1", "action": "removed" }));
        assert_eq!(describe(&e).summary, "You removed evil.ps1 from the agent's workspace. The agent had created it during the run.");
        let e = ev("changes.restore_file", "blocked", json!({ "folder": "Project", "path": "docs/a.txt", "reason": "docs is a link" }));
        let h = describe(&e);
        assert_eq!(h.summary, "AgentWarden refused to restore a.txt in the folder Project to protect your files: docs is a link.");
        assert_eq!(h.tone, "blocked");
        let e = ev("changes.undo", "ok", json!({ "restored": 3, "removed": 1, "kept": [], "errors": [], "checkpoint_reason": "run", "before_undo_checkpoint": "c1" }));
        let h = describe(&e);
        assert_eq!(h.summary, "You undid the agent's changes: 3 files put back and 1 item the agent had created removed, to how they were before the agent's run. The state before the undo was saved, so this can be reversed.");
        assert_eq!(h.tone, "ok");
        let e = ev("changes.undo", "ok", json!({ "restored": 1, "removed": 0, "kept": [{ "path": "x" }], "errors": [] }));
        let h = describe(&e);
        assert!(h.summary.contains("1 item was left as it was to avoid losing data."), "{}", h.summary);
        assert_eq!(h.tone, "warning");
        let e = ev("changes.undo", "error", json!({ "error": "could not save the current state first" }));
        let h = describe(&e);
        assert!(h.summary.starts_with("Undoing the agent's changes did not work, and nothing was changed"), "{}", h.summary);
        assert_eq!(h.tone, "warning");
        let e = ev("changes.undo", "ok", json!({ "restored": 2, "removed": 0, "kept": [], "errors": [], "folders_recreated": ["Project"] }));
        assert!(describe(&e).summary.contains("The folder Project had been deleted or moved away; it was created again."), "{}", describe(&e).summary);
        let e = ev("changes.undo", "ok", json!({ "restored": 0, "removed": 0, "kept": [], "errors": [] }));
        assert!(describe(&e).summary.contains("nothing to put back"));
    }

    #[test]
    fn other_events_are_not_ours() {
        let mut e = ev("sandbox.start", "ok", json!({}));
        e.category = "sandbox".into();
        assert!(sentence(&e).is_none() && tone(&e).is_none());
    }
}
