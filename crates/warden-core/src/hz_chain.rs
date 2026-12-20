//! Plain-language sentences for the `chain` events (the check of what AI tools load).
//!
//! Events: `chain.scan`, `chain.finding`, `chain.ignored`, `chain.project`, `chain.save_failed`.
use crate::event::Event;
use crate::humanize::{d, ds, du};

fn file_name(e: &Event) -> String {
    let path = e.resource.clone().unwrap_or_default();
    let name = path.rsplit(['\\', '/']).next().unwrap_or("").to_string();
    crate::chain::clean(&name, 80)
}

/// "the "github" server", "a hook (PreToolUse)", "the skill "pdf"", "a rules file".
fn thing(e: &Event) -> String {
    let item = crate::chain::clean(&ds(e, "item").unwrap_or_default(), 64);
    match ds(e, "kind").as_deref() {
        Some("mcp_server") => format!("the \"{item}\" server"),
        Some("hook") => format!("a hook ({item})"),
        Some("skill") => format!("the skill \"{item}\""),
        Some("script") => format!("the script \"{item}\""),
        Some("rules_file") => "a rules file".into(),
        _ => "a settings file".into(),
    }
}

fn finding(e: &Event) -> String {
    let (thing, file) = (thing(e), file_name(e));
    let what = match ds(e, "rule").as_deref().unwrap_or("") {
        "fetch_run" => format!("{thing} in {file} downloads code from the internet and runs it"),
        "hidden_command" => format!("{thing} in {file} runs a command that is written in a hidden form"),
        "auto_approve" => format!("{file} lets an AI tool act without asking you"),
        "hooks_off" => format!("{file} switches off the checks that run before an AI tool acts"),
        "hidden_text" => format!("{file} has instructions for the AI that a person reading it cannot see"),
        "injected_text" => format!("{file} has wording that tells the AI to ignore its instructions or to keep something from you, and names a web address to send data to"),
        "could_not_read" => format!("{file} could not be checked: it is too big, a link to another place, or was locked by another program"),
        "unpinned_launcher" => format!("{thing} in {file} runs a package without a fixed version"),
        "look_alike" => format!("{thing} in {file} runs a package whose name is almost that of a well-known one"),
        "net_destination" => format!("{thing} in {file} uses an unusual web address"),
        "changed" if ds(e, "change").as_deref() == Some("new") => format!("{thing} in {file} is new since the last check"),
        "changed" => format!("{thing} in {file} changed since the last check"),
        _ => format!("something in {file} needs a look"),
    };
    let place = match ds(e, "project") {
        Some(p) => format!(" (project {})", crate::chain::clean(p.rsplit(['\\', '/']).next().unwrap_or(""), 60)),
        None => String::new(),
    };
    format!("AI add-ons check: {what}{place}.")
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "chain" {
        return None;
    }
    Some(match e.action.as_str() {
        "chain.scan" => {
            let (high, medium) = (du(e, "high").unwrap_or(0), du(e, "medium").unwrap_or(0));
            let found = match (high, medium) {
                (0, 0) => "nothing risky found".to_string(),
                (h, 0) => format!("{h} serious"),
                (0, m) => format!("{m} to look at"),
                (h, m) => format!("{h} serious, {m} to look at"),
            };
            let stopped = if d(e, "stopped").and_then(|v| v.as_bool()) == Some(true) { " The check stopped at its limits before it was through." } else { "" };
            format!("Checked what your AI tools load ({} files): {found}.{stopped}", du(e, "files").unwrap_or(0))
        }
        "chain.finding" => finding(e),
        "chain.ignored" => format!("You chose to ignore a finding of the AI add-ons check about {}.", file_name(e)),
        "chain.project" => {
            let name = file_name(e);
            if ds(e, "state").as_deref() == Some("untrusted") {
                format!("You marked the project \"{name}\" as not trusted. AgentWarden asks before an AI tool does something risky there.")
            } else {
                format!("You took the \"not trusted\" mark off the project \"{name}\".")
            }
        }
        "chain.save_failed" => "AgentWarden could not write to its own folder. What the AI add-ons check finds and what you decide there will be forgotten when AgentWarden restarts.".to_string(),
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "chain" {
        return None;
    }
    Some(match e.action.as_str() {
        "chain.finding" if e.severity >= crate::event::Severity::High => "danger",
        "chain.finding" => "warning",
        "chain.scan" if du(e, "high").unwrap_or(0) > 0 => "warning",
        "chain.scan" => "ok",
        "chain.save_failed" => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use crate::event::{Event, Severity};
    use crate::humanize::describe;
    use serde_json::{json, Value};

    fn ev(action: &str, resource: &str, severity: Severity, details: Value) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: None, agent_id: None, os: "windows".into(), category: "chain".into(), action: action.into(),
            resource: Some(resource.into()), process: None, network: None, permission: None, result: "ok".into(), severity, source: "chain-scan".into(), details,
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn sentences() {
        let h = describe(&ev("chain.scan", "your own AI tool settings", Severity::Info, json!({ "files": 14, "high": 0, "medium": 0, "stopped": false })));
        assert_eq!((h.summary.as_str(), h.tone), ("Checked what your AI tools load (14 files): nothing risky found.", "ok"));
        let h = describe(&ev("chain.scan", r"C:\code\shop", Severity::Info, json!({ "files": 9, "high": 2, "medium": 1, "stopped": true })));
        assert_eq!(h.summary, "Checked what your AI tools load (9 files): 2 serious, 1 to look at. The check stopped at its limits before it was through.");
        assert_eq!(h.tone, "warning");

        let h = describe(&ev("chain.finding", r"C:\code\shop\.mcp.json", Severity::High, json!({ "rule": "fetch_run", "kind": "mcp_server", "item": "helper", "scope": "project", "project": r"C:\code\shop" })));
        assert_eq!(h.summary, "AI add-ons check: the \"helper\" server in .mcp.json downloads code from the internet and runs it (project shop).");
        assert_eq!(h.tone, "danger");
        let h = describe(&ev("chain.finding", r"C:\Users\me\.claude.json", Severity::Medium, json!({ "rule": "changed", "kind": "mcp_server", "item": "github", "scope": "user", "change": "new" })));
        assert_eq!(h.summary, "AI add-ons check: the \"github\" server in .claude.json is new since the last check.");
        assert_eq!(h.tone, "warning");
        let h = describe(&ev("chain.finding", r"C:\code\shop\AGENTS.md", Severity::High, json!({ "rule": "hidden_text", "kind": "rules_file", "item": "AGENTS.md", "project": r"C:\code\shop" })));
        assert_eq!(h.summary, "AI add-ons check: AGENTS.md has instructions for the AI that a person reading it cannot see (project shop).");

        let h = describe(&ev("chain.ignored", r"C:\code\shop\.mcp.json", Severity::Info, json!({ "rule": "unpinned_launcher" })));
        assert_eq!((h.summary.as_str(), h.tone), ("You chose to ignore a finding of the AI add-ons check about .mcp.json.", "info"));
        let h = describe(&ev("chain.project", r"C:\code\shop", Severity::Medium, json!({ "state": "untrusted" })));
        assert_eq!(h.summary, "You marked the project \"shop\" as not trusted. AgentWarden asks before an AI tool does something risky there.");
        let h = describe(&ev("chain.project", r"C:\code\shop", Severity::Info, json!({ "state": "trusted" })));
        assert_eq!(h.summary, "You took the \"not trusted\" mark off the project \"shop\".");

        let h = describe(&ev("chain.finding", r"C:\Users\me\.claude.json", Severity::Medium, json!({ "rule": "could_not_read", "kind": "settings", "item": ".claude.json", "scope": "user" })));
        assert_eq!(h.summary, "AI add-ons check: .claude.json could not be checked: it is too big, a link to another place, or was locked by another program.");
        let h = describe(&ev("chain.save_failed", r"C:\ProgramData\AgentWarden\chain", Severity::Medium, json!({ "error": "Access is denied." })));
        assert_eq!(h.tone, "warning");
        assert!(h.summary.starts_with("AgentWarden could not write to its own folder."), "{}", h.summary);
    }

    #[test]
    fn every_rule_has_its_own_sentence_and_names_are_cleaned() {
        for rule in crate::chain::RULES {
            let h = describe(&ev("chain.finding", r"C:\p\f.json", Severity::Medium, json!({ "rule": rule, "kind": "hook", "item": "PreToolUse" })));
            assert!(!h.summary.contains("needs a look"), "{rule}: {}", h.summary);
        }
        let h = describe(&ev("chain.finding", "C:\\p\\a\u{202e}\n<b>.json", Severity::High, json!({ "rule": "fetch_run", "kind": "mcp_server", "item": "x\u{202e}\ny" })));
        assert!(!h.summary.contains(['\u{202e}', '\n']), "{}", h.summary);
    }
}
