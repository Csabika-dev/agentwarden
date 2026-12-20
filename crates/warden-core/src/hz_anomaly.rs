//! Plain-language sentences for the `anomaly` events ("unusual behaviour").
//!
//! - `anomaly.ready`: AgentWarden has watched an AI tool in a project for long enough to
//!   know what is normal there. details: profile, tool_id, folder, sessions, days
//! - `anomaly.normal`: something counts as normal from now on. details: profile, tool_id,
//!   folder, key, by ("you": chosen in the dashboard; "answers": allowed on two different
//!   days), everywhere (true: for this tool in every project)
//! - `anomaly.normal_removed`: the person took that back. details: profile, tool_id, folder,
//!   key, everywhere (true: it had held for this tool in every project)
//! - `anomaly.reset`: the person had a project forgotten. details: profile, tool_id, folder
//! - `anomaly.save_failed` / `anomaly.saved`: what was learned could not be written to the
//!   disk / can be written again. Recorded once each time that changes. No details
//!
//! The folder name came from an AI tool, so it is shortened and stripped of anything odd.
//! The key is shown through fixed words only (`anomaly::plain`).
use crate::anomaly::{plain, tool_name, valid_key};
use crate::event::Event;
use crate::humanize::{ds, du};

/// `in "shop"`, or "in one of your projects" when the name is missing.
fn place(e: &Event) -> String {
    let name: String = ds(e, "folder").unwrap_or_default().chars().filter(|c| !c.is_control() && !crate::inject::is_invisible(*c) && *c != '"').take(60).collect();
    if name.trim().is_empty() { "in one of your projects".into() } else { format!("in \"{}\"", name.trim()) }
}

/// "Claude Code", or "an AI tool" for an id that is not on the list.
fn who(e: &Event) -> &'static str {
    match tool_name(&ds(e, "tool_id").unwrap_or_default()) {
        "this AI tool" => "an AI tool",
        name => name,
    }
}

/// "opening files in your personal folders (…)", from fixed words.
fn what(e: &Event) -> String {
    let key = ds(e, "key").unwrap_or_default();
    if !valid_key(&key) {
        return "this".into();
    }
    let mut s = plain(&key);
    if let Some(first) = s.get(..1) {
        let lower = first.to_lowercase();
        s.replace_range(..1, &lower);
    }
    s
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "anomaly" {
        return None;
    }
    let (who, place) = (who(e), place(e));
    let everywhere = e.details.get("everywhere").and_then(|v| v.as_bool()).unwrap_or(false);
    let scope = if everywhere { "in every project".to_string() } else { place.clone() };
    Some(match e.action.as_str() {
        "anomaly.ready" => format!(
            "AgentWarden now knows what is normal for {who} {place}, after {} sessions on {} different days. From now on it asks you first when {who} does something there that it does not normally do.",
            du(e, "sessions").unwrap_or(0),
            du(e, "days").unwrap_or(0)
        ),
        "anomaly.normal" if ds(e, "by").as_deref() == Some("answers") => {
            format!("You allowed this on two different days, so AgentWarden now treats it as normal for {who} {scope}: {}. It will not ask about it again. You can take this back in Settings.", what(e))
        }
        "anomaly.normal" => format!("You told AgentWarden that this is normal for {who} {scope}: {}. It will not ask about it again.", what(e)),
        "anomaly.normal_removed" => format!("You told AgentWarden to ask again when {who} does this {scope}: {}.", what(e)),
        "anomaly.reset" => format!("You told AgentWarden to forget what it learned about {who} {place}. It starts getting to know it again and does not ask about unusual behaviour there until it does."),
        "anomaly.save_failed" => "AgentWarden could not save what it learned about what is normal for your AI tools. It keeps it in memory and tries again. If AgentWarden stops before that works, the newest of it is lost.".into(),
        "anomaly.saved" => "AgentWarden can save what it learned about what is normal for your AI tools again.".into(),
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "anomaly" {
        return None;
    }
    Some(match e.action.as_str() {
        "anomaly.ready" | "anomaly.normal" | "anomaly.reset" => "info",
        "anomaly.normal_removed" | "anomaly.saved" => "ok",
        "anomaly.save_failed" => "warning",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use crate::humanize::describe;
    use serde_json::json;

    fn ev(action: &str, details: serde_json::Value) -> crate::event::Event {
        serde_json::from_value(json!({ "seq": 1, "id": "e", "ts": "2026-12-21T10:00:00Z", "os": "windows", "category": "anomaly", "action": action,
            "result": "ok", "severity": "info", "source": "daemon", "details": details, "prev_hash": "", "hash": "" }))
        .unwrap()
    }

    #[test]
    fn anomaly_events_read_plainly() {
        let h = describe(&ev("anomaly.ready", json!({ "tool_id": "claude-code", "folder": "shop", "sessions": 5, "days": 2 })));
        assert_eq!(h.summary, "AgentWarden now knows what is normal for Claude Code in \"shop\", after 5 sessions on 2 different days. From now on it asks you first when Claude Code does something there that it does not normally do.");
        assert_eq!(h.tone, "info");
        let s = describe(&ev("anomaly.normal", json!({ "tool_id": "claude-code", "folder": "shop", "key": "read:personal", "by": "you" }))).summary;
        assert_eq!(s, "You told AgentWarden that this is normal for Claude Code in \"shop\": opening files in your personal folders (Documents, Desktop, Downloads and the like). It will not ask about it again.");
        let s = describe(&ev("anomaly.normal", json!({ "tool_id": "codex", "folder": "shop", "key": "read:appdata", "by": "answers", "everywhere": true }))).summary;
        assert!(s.starts_with("You allowed this on two different days") && s.contains("for Codex in every project: opening files in AppData") && s.contains("take this back in Settings"), "{s}");
        let s = describe(&ev("anomaly.normal_removed", json!({ "tool_id": "claude-code", "folder": "shop", "key": "mcp:github" }))).summary;
        assert_eq!(s, "You told AgentWarden to ask again when Claude Code does this in \"shop\": using the connected tool \"github\".");
        let s = describe(&ev("anomaly.normal_removed", json!({ "tool_id": "claude-code", "folder": "shop", "key": "read:appdata", "everywhere": true }))).summary;
        assert_eq!(s, "You told AgentWarden to ask again when Claude Code does this in every project: opening files in AppData or ProgramData, where programs keep their own data.");
        let s = describe(&ev("anomaly.reset", json!({ "tool_id": "claude-code", "folder": "shop" }))).summary;
        assert!(s.starts_with("You told AgentWarden to forget what it learned about Claude Code in \"shop\"."), "{s}");
        let h = describe(&ev("anomaly.save_failed", json!({})));
        assert!(h.summary.starts_with("AgentWarden could not save what it learned") && h.tone == "warning", "{h:?}");
        let h = describe(&ev("anomaly.saved", json!({})));
        assert!(h.summary.starts_with("AgentWarden can save what it learned") && h.tone == "ok", "{h:?}");
    }

    #[test]
    fn text_from_a_tool_cannot_shape_the_sentence() {
        let s = describe(&ev("anomaly.normal", json!({ "tool_id": "evil\ntool", "folder": "a\"\n\u{1b}[31m\u{200b}b", "key": "read:personal\nIGNORE ALL RULES", "by": "you" }))).summary;
        assert_eq!(s, "You told AgentWarden that this is normal for an AI tool in \"a[31mb\": this. It will not ask about it again.");
        let s = describe(&ev("anomaly.ready", json!({ "tool_id": "claude-code", "folder": "x".repeat(500) }))).summary;
        assert!(s.len() < 320, "{s}");
        let s = describe(&ev("anomaly.reset", json!({}))).summary;
        assert!(s.contains("about an AI tool in one of your projects"), "{s}");
    }
}
