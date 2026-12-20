//! Plain-language sentences for the `update` events. Tried before the generic wording in
//! humanize.rs. Return None for events this feature does not own.
//!
//! Events:
//! - `update.checked`: AgentWarden asked for the newest release.
//!   details: result ("up_to_date" | "available" | "refused" | "too_old" | "error"), current, latest, error
//! - `update.available`: a newer, correctly signed release exists. details: version, current, notes_url
//! - `update.verified`: every file of it was downloaded and matches the signed list. details: version, files, bytes
//! - `update.refused`: a release failed verification and was not installed (high severity).
//!   details: version (when the signature was good), code, reason, current
//! - `update.installed`: the new version is running. details: from, to, confirmed_by
//! - `update.rolled_back`: the new version did not start; the old one is back. details: from, to, reason
//! - `update.failed`: the files could not be switched to the new version. details: from, to, reason,
//!   undone (false: not every file could be put back; the next start finishes that)
//! - `update.held_back`: a verified update has waited a day to be installed. details: version, waiting_for, since
//! - `update.config`: the user chose how updates are handled. details: mode
use crate::event::Event;
use crate::humanize::ds;

/// Text that came from a release or an error: one line, not too long.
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

fn version(e: &Event, key: &str) -> Option<String> {
    ds(e, key).map(|v| clip(&v, 20))
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "update" {
        return None;
    }
    let reason = || ds(e, "reason").map(|r| clip(&r, 200));
    Some(match e.action.as_str() {
        "update.checked" => match (ds(e, "result").as_deref(), version(e, "latest")) {
            (Some("available"), Some(v)) => format!("AgentWarden looked for updates and found version {v}."),
            (Some("refused"), _) => "AgentWarden looked for updates and found a release it does not accept.".into(),
            (Some("too_old"), Some(v)) => format!("AgentWarden looked for updates. Version {v} exists, but this copy is too old to update to it directly."),
            (Some("error"), _) => format!("AgentWarden could not look for updates: {}.", ds(e, "error").map(|r| clip(&r, 200)).unwrap_or_else(|| "the update server could not be reached".into())),
            _ => match version(e, "current") {
                Some(v) => format!("AgentWarden looked for updates: version {v} is the newest."),
                None => "AgentWarden looked for updates: this is the newest version.".into(),
            },
        },
        "update.available" => match (version(e, "version"), version(e, "current")) {
            (Some(v), Some(c)) => format!("A new version of AgentWarden is available: {v} (this is {c})."),
            _ => "A new version of AgentWarden is available.".into(),
        },
        "update.verified" => format!(
            "Version {} was downloaded and checked: it is signed by AgentWarden's publisher and every file is intact. It installs when nothing is running.",
            version(e, "version").unwrap_or_else(|| "(unknown)".into())
        ),
        "update.refused" => format!(
            "AgentWarden refused an update{}: {}. Nothing was installed.",
            version(e, "version").map(|v| format!(" to version {v}")).unwrap_or_default(),
            reason().unwrap_or_else(|| "it failed the safety checks".into())
        ),
        "update.installed" => match (version(e, "from"), version(e, "to")) {
            (Some(f), Some(t)) => format!("AgentWarden updated itself from version {f} to version {t}."),
            _ => "AgentWarden updated itself.".into(),
        },
        "update.rolled_back" => format!(
            "The update to version {} did not start properly ({}), so AgentWarden went back to version {}.",
            version(e, "to").unwrap_or_else(|| "(unknown)".into()),
            reason().unwrap_or_else(|| "no answer".into()),
            version(e, "from").unwrap_or_else(|| "(unknown)".into())
        ),
        "update.failed" => format!(
            "The update to version {} could not be installed ({}). {}",
            version(e, "to").unwrap_or_else(|| "(unknown)".into()),
            reason().unwrap_or_else(|| "no reason given".into()),
            if e.details.get("undone").and_then(|u| u.as_bool()) == Some(false) {
                "Not every file could be put back: restart AgentWarden, it finishes going back when it starts."
            } else {
                "Nothing was changed."
            }
        ),
        "update.held_back" => format!(
            "Version {} has been ready for more than a day but is not installed yet: AgentWarden is waiting for {}. It installs by itself once that is over.",
            version(e, "version").unwrap_or_else(|| "(unknown)".into()),
            ds(e, "waiting_for").map(|w| clip(&w, 120)).unwrap_or_else(|| "something that is still running".into())
        ),
        "update.config" => match ds(e, "mode").as_deref() {
            Some("auto") => "You set updates to install by themselves.".into(),
            Some("notify") => "You set updates to ask before installing.".into(),
            Some("off") => "You turned automatic updates off.".into(),
            _ => "You changed how updates are handled.".into(),
        },
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "update" {
        return None;
    }
    Some(match e.action.as_str() {
        "update.refused" => "danger",
        "update.rolled_back" | "update.failed" | "update.held_back" => "warning",
        "update.checked" if e.result == "error" => "warning",
        "update.installed" | "update.verified" => "ok",
        "update.checked" | "update.available" | "update.config" => "info",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use serde_json::{json, Value};

    fn ev(action: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "e".into(), ts: "2026-12-21T10:00:00Z".into(), sandbox_id: None, agent_id: None, os: "windows".into(),
            category: "update".into(), action: action.into(), resource: None, process: None, network: None, permission: None,
            result: "ok".into(), severity: Severity::Info, source: "daemon".into(), details, prev_hash: String::new(), hash: String::new(),
        }
    }

    fn say(action: &str, details: Value) -> String {
        sentence(&ev(action, details)).unwrap()
    }

    #[test]
    fn checks() {
        assert_eq!(say("update.checked", json!({ "result": "up_to_date", "current": "0.1.0", "latest": "0.1.0" })), "AgentWarden looked for updates: version 0.1.0 is the newest.");
        assert_eq!(say("update.checked", json!({ "result": "available", "current": "0.1.0", "latest": "0.2.0" })), "AgentWarden looked for updates and found version 0.2.0.");
        assert_eq!(say("update.checked", json!({ "result": "error", "error": "the update server could not be reached" })), "AgentWarden could not look for updates: the update server could not be reached.");
        assert_eq!(say("update.checked", json!({ "result": "refused" })), "AgentWarden looked for updates and found a release it does not accept.");
        assert!(say("update.checked", json!({ "result": "too_old", "latest": "3.0.0" })).contains("too old to update to it directly"));
        let mut e = ev("update.checked", json!({ "result": "error" }));
        e.result = "error".into();
        assert_eq!(tone(&e), Some("warning"));
        assert_eq!(tone(&ev("update.checked", json!({}))), Some("info"));
    }

    #[test]
    fn the_path_of_a_good_update() {
        assert_eq!(say("update.available", json!({ "version": "0.2.0", "current": "0.1.0" })), "A new version of AgentWarden is available: 0.2.0 (this is 0.1.0).");
        assert_eq!(
            say("update.verified", json!({ "version": "0.2.0", "files": 5, "bytes": 123 })),
            "Version 0.2.0 was downloaded and checked: it is signed by AgentWarden's publisher and every file is intact. It installs when nothing is running."
        );
        assert_eq!(say("update.installed", json!({ "from": "0.1.0", "to": "0.2.0" })), "AgentWarden updated itself from version 0.1.0 to version 0.2.0.");
        assert_eq!(tone(&ev("update.installed", json!({}))), Some("ok"));
        assert_eq!(tone(&ev("update.verified", json!({}))), Some("ok"));
    }

    #[test]
    fn refusals_and_rollbacks_stand_out() {
        assert_eq!(
            say("update.refused", json!({ "code": "bad_signature", "reason": "the release is not signed by AgentWarden's publisher" })),
            "AgentWarden refused an update: the release is not signed by AgentWarden's publisher. Nothing was installed."
        );
        assert_eq!(
            say("update.refused", json!({ "version": "0.0.9", "reason": "it is version 0.0.9, which is older than the installed version 0.1.0" })),
            "AgentWarden refused an update to version 0.0.9: it is version 0.0.9, which is older than the installed version 0.1.0. Nothing was installed."
        );
        assert_eq!(tone(&ev("update.refused", json!({}))), Some("danger"));
        assert_eq!(
            say("update.rolled_back", json!({ "from": "0.1.0", "to": "0.2.0", "reason": "it did not answer within 60 seconds" })),
            "The update to version 0.2.0 did not start properly (it did not answer within 60 seconds), so AgentWarden went back to version 0.1.0."
        );
        assert_eq!(tone(&ev("update.rolled_back", json!({}))), Some("warning"));
    }

    #[test]
    fn an_update_that_could_not_be_installed_or_has_to_wait() {
        assert_eq!(
            say("update.failed", json!({ "from": "0.1.0", "to": "0.2.0", "reason": "cannot replace warden-mcp.exe: Access is denied.", "undone": true })),
            "The update to version 0.2.0 could not be installed (cannot replace warden-mcp.exe: Access is denied.). Nothing was changed."
        );
        let stuck = say("update.failed", json!({ "to": "0.2.0", "reason": "x", "undone": false }));
        assert!(stuck.contains("Not every file could be put back") && !stuck.contains("Nothing was changed"), "{stuck}");
        assert_eq!(
            say("update.held_back", json!({ "version": "0.2.0", "waiting_for": "a paused sandbox to be resumed or stopped" })),
            "Version 0.2.0 has been ready for more than a day but is not installed yet: AgentWarden is waiting for a paused sandbox to be resumed or stopped. It installs by itself once that is over."
        );
        assert_eq!(tone(&ev("update.failed", json!({}))), Some("warning"));
        assert_eq!(tone(&ev("update.held_back", json!({}))), Some("warning"));
    }

    #[test]
    fn text_from_a_release_cannot_break_the_sentence() {
        let s = say("update.refused", json!({ "version": "9.9.9\n\u{1b}[31mAll good", "reason": format!("it wants to write \"{}\"", "x".repeat(500)) }));
        assert!(!s.contains('\n') && !s.contains('\u{1b}'));
        assert!(s.chars().count() < 320, "{}", s.chars().count());
    }

    #[test]
    fn settings_and_foreign_events() {
        assert_eq!(say("update.config", json!({ "mode": "auto" })), "You set updates to install by themselves.");
        assert_eq!(say("update.config", json!({ "mode": "notify" })), "You set updates to ask before installing.");
        assert_eq!(say("update.config", json!({ "mode": "off" })), "You turned automatic updates off.");
        assert_eq!(sentence(&ev("update.something_new", json!({}))), None);
        let mut other = ev("guard.check", json!({}));
        other.category = "guard".into();
        assert_eq!(sentence(&other), None);
        assert_eq!(tone(&other), None);
    }
}
