//! Plain-language sentences for the events of the setup feature. Tried before the
//! generic wording in humanize.rs. Return None for events this feature does not own.
//!
//! Events:
//! - `setup.proposed`: AgentWarden suggested permissions for a task (nothing applied).
//!   details: task, source ("ai" | "rules"), profile, folders [{label, access, checked}],
//!   allow [domain], low_impact, removed [{what, why}], ai_error, ai {model, cost_usd, …}
//! - `setup.approved`: the user approved permissions and the sandbox was created.
//!   details: name, approved {profile, folders [{label, access}], allow, low_impact, source}
use serde_json::Value;

use crate::event::Event;
use crate::humanize::{d, ds};

fn profile_label(id: &str) -> &'static str {
    match id {
        "casual" => "Casual",
        "developer" => "Developer",
        "strict" => "Strict",
        "research" => "Research",
        _ => "Custom",
    }
}

fn clip(s: &str, max: usize) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.chars().count() <= max {
        s
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn arr<'a>(v: Option<&'a Value>) -> &'a [Value] {
    v.and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

fn folder_counts(list: &[Value], only_checked: bool) -> (usize, usize) {
    let mut change = 0;
    let mut read = 0;
    for f in list {
        if only_checked && f.get("checked").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        match f.get("access").and_then(Value::as_str) {
            Some("write") => change += 1,
            Some("read") => read += 1,
            _ => {}
        }
    }
    (change, read)
}

fn folders_phrase(change: usize, read: usize) -> String {
    match (change, read) {
        (0, 0) => "no folders".into(),
        (c, 0) => format!("changes in {}", plural(c, "folder", "folders")),
        (0, r) => format!("read-only access to {}", plural(r, "folder", "folders")),
        (c, r) => format!("changes in {} and read-only access to {}", plural(c, "folder", "folders"), r),
    }
}

fn sites_phrase(n: usize) -> String {
    if n == 0 {
        "no extra websites".into()
    } else {
        plural(n, "website", "websites")
    }
}

pub fn sentence(e: &Event) -> Option<String> {
    match e.action.as_str() {
        "setup.proposed" => {
            let task = ds(e, "task").map(|t| clip(&t, 80)).unwrap_or_default();
            let by = match ds(e, "source").as_deref() {
                Some("ai") => "Claude suggested",
                _ => "AgentWarden suggested",
            };
            let (c, r) = folder_counts(arr(d(e, "folders")), true);
            let sites = arr(d(e, "allow")).len();
            let profile = profile_label(ds(e, "profile").as_deref().unwrap_or(""));
            let mut s = if task.is_empty() {
                format!("{by} permissions for a new agent ({profile} profile): {}, {}.", folders_phrase(c, r), sites_phrase(sites))
            } else {
                format!("{by} permissions for “{task}” ({profile} profile): {}, {}.", folders_phrase(c, r), sites_phrase(sites))
            };
            let removed = arr(d(e, "removed")).len();
            if removed > 0 {
                s.push_str(&format!(" {} left out because {} not safe or not valid.", plural(removed, "suggestion was", "suggestions were"), if removed == 1 { "it was" } else { "they were" }));
            }
            if d(e, "ai_error").is_some() {
                s.push_str(" Claude could not be asked, so the built-in rules were used.");
            }
            s.push_str(" Nothing was changed yet.");
            Some(s)
        }
        "setup.approved" => {
            let name = ds(e, "name").or_else(|| e.resource.clone()).map(|n| clip(&n, 60)).unwrap_or_else(|| "a sandbox".into());
            let a = d(e, "approved");
            let (c, r) = folder_counts(arr(a.and_then(|a| a.get("folders"))), false);
            let sites = arr(a.and_then(|a| a.get("allow"))).len();
            let profile = profile_label(a.and_then(|a| a.get("profile")).and_then(Value::as_str).unwrap_or(""));
            let low = a.and_then(|a| a.get("low_impact")).and_then(Value::as_bool).unwrap_or(false);
            Some(format!(
                "You approved the permissions for “{name}” ({profile} profile): {}, {}{}.",
                folders_phrase(c, r),
                sites_phrase(sites),
                if low { ", low-impact mode on" } else { "" }
            ))
        }
        _ => None,
    }
}

pub fn tone(e: &Event) -> Option<&'static str> {
    match e.action.as_str() {
        "setup.proposed" if !arr(d(e, "removed")).is_empty() => Some("warning"),
        "setup.proposed" => Some("info"),
        "setup.approved" => Some("ok"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(action: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: None, agent_id: None, os: "windows".into(),
            category: "setup".into(), action: action.into(), resource: None, process: None, network: None,
            permission: None, result: "ok".into(), severity: Severity::Info, source: "daemon".into(), details,
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn proposed_rules() {
        let e = ev("setup.proposed", json!({
            "task": "Make me a website for my Minecraft server", "source": "rules", "profile": "developer",
            "folders": [{"label": "Minecraft-site", "access": "write", "checked": true}, {"label": "Pictures", "access": "read", "checked": false}],
            "allow": ["registry.npmjs.org", "github.com"], "removed": []
        }));
        let h = describe(&e);
        assert_eq!(h.summary, "AgentWarden suggested permissions for “Make me a website for my Minecraft server” (Developer profile): changes in 1 folder, 2 websites. Nothing was changed yet.");
        assert_eq!(h.tone, "info");
    }

    #[test]
    fn proposed_ai_with_removals() {
        let e = ev("setup.proposed", json!({
            "task": "x".repeat(500), "source": "ai", "profile": "strict",
            "folders": [], "allow": [], "removed": [{"what": "*", "why": "every website"}, {"what": "pastebin.com", "why": "leak"}]
        }));
        let h = describe(&e);
        assert!(h.summary.starts_with("Claude suggested permissions for “xxx"), "{}", h.summary);
        assert!(h.summary.contains("…”"), "long tasks are shortened: {}", h.summary);
        assert!(h.summary.contains("no folders, no extra websites"), "{}", h.summary);
        assert!(h.summary.contains("2 suggestions were left out because they were not safe"), "{}", h.summary);
        assert_eq!(h.tone, "warning");

        let fallback = ev("setup.proposed", json!({ "source": "rules", "profile": "casual", "ai_error": "timeout" }));
        let s = describe(&fallback).summary;
        assert!(s.contains("for a new agent (Casual profile)"), "{s}");
        assert!(s.contains("built-in rules were used"), "{s}");
    }

    #[test]
    fn approved() {
        let e = ev("setup.approved", json!({
            "name": "Minecraft site",
            "approved": {"profile": "developer", "folders": [{"label": "a", "access": "write"}, {"label": "b", "access": "read"}, {"label": "c", "access": "read"}],
                "allow": ["github.com"], "low_impact": true}
        }));
        let h = describe(&e);
        assert_eq!(h.summary, "You approved the permissions for “Minecraft site” (Developer profile): changes in 1 folder and read-only access to 2, 1 website, low-impact mode on.");
        assert_eq!(h.tone, "ok");
        let bare = describe(&ev("setup.approved", json!({}))).summary;
        assert_eq!(bare, "You approved the permissions for “a sandbox” (Custom profile): no folders, no extra websites.");
    }

    #[test]
    fn other_events_are_not_ours() {
        assert!(sentence(&ev("setup.unknown", json!({}))).is_none());
        assert!(tone(&ev("net.connect", json!({}))).is_none());
    }
}
