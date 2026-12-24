//! Plain-language sentences for the `integration` events: protecting an AI tool that is
//! installed on this PC, removing that protection, and noticing that it stopped working.
use crate::event::Event;
use crate::guard::named;
use crate::hz_light;
use crate::humanize::{actor, ds};

/// Text that came from a settings file or a tool's name: one line, not too long.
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

fn tool(e: &Event) -> String {
    ds(e, "tool").or_else(|| e.resource.clone()).or_else(|| ds(e, "tool_id")).map(|t| clip(&t, 60)).unwrap_or_else(|| "an AI tool".into())
}

fn skill(e: &Event) -> bool {
    e.details.get("skill").and_then(|v| v.as_bool()).unwrap_or(false)
}

/// The step the person still has to take, as a sentence of its own.
fn next_step(e: &Event) -> String {
    match ds(e, "next_step").map(|s| clip(s.trim(), 300)).filter(|s| !s.is_empty()) {
        Some(step) if step.ends_with(['.', '!', '?']) => format!(" {step}"),
        Some(step) => format!(" {step}."),
        None => String::new(),
    }
}

/// Protection was set up but does not work until the person does something.
fn waiting(e: &Event) -> bool {
    ds(e, "status").as_deref() == Some("needs_attention")
}

/// The change stopped halfway: some files were written, then one could not be.
fn failed(e: &Event) -> Option<String> {
    ds(e, "failed").map(|why| clip(why.trim(), 300)).filter(|why| !why.is_empty())
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "integration" {
        return None;
    }
    let (who, tool) = (actor(e), tool(e));
    if let Some(why) = failed(e) {
        let what = match e.action.as_str() {
            "integration.protected" => format!("{who} started to protect {tool}"),
            "integration.removed" => format!("{who} started to remove AgentWarden's protection from {tool}"),
            _ => return None,
        };
        return Some(format!("{what}, but only part of it was done: {why} The Protection page shows how things stand now."));
    }
    match e.action.as_str() {
        "integration.protected" if waiting(e) => Some(format!("{who} set up protection for {tool}, but it does not work yet.{}", next_step(e))),
        "integration.protected" => {
            let mut s = format!("{who} switched on protection for {tool}: AgentWarden now checks what it does before it happens.");
            if skill(e) {
                s.push_str(" The safety skill was added too.");
            }
            if ds(e, "level").as_deref() != Some("full") {
                s.push_str(" Some gaps remain; the Protection page lists them.");
            }
            Some(s)
        }
        "integration.removed" => {
            let kept = if skill(e) { " The safety skill is still installed." } else { "" };
            Some(format!("{who} removed AgentWarden's protection from {tool}: what it does is no longer checked.{kept}"))
        }
        // Everywhere else its check goes on.
        "integration.project_off" => {
            let (name, line, unsure) = (ds(e, "project").unwrap_or_default(), e.details.get("line").and_then(|l| l.as_u64()), ds(e, "unsure"));
            Some(format!("{} {}", hz_light::unchecked_in(&tool, &[&name], unsure.as_deref()), hz_light::check_again(&ds(e, "file").unwrap_or_default(), line, unsure.as_deref())))
        }
        "integration.on_purpose" => {
            let place = ds(e, "project").filter(|p| !p.is_empty()).map_or_else(|| "your home folder".into(), |p| named(&p, 60));
            Some(if e.details.get("on_purpose").and_then(|v| v.as_bool()) == Some(false) {
                format!("{who} asked AgentWarden to warn again that {tool} works without it in {place}.")
            } else {
                format!("{who} said that {tool} is meant to work without AgentWarden in {place}. The light does not warn about it any more.")
            })
        }
        "integration.broken" => {
            let problem = ds(e, "problem").map(|p| clip(p.trim(), 300)).filter(|p| !p.is_empty());
            Some(match problem {
                Some(p) => format!("Protection for {tool} stopped working. {p}{}", next_step(e)),
                None => format!("Protection for {tool} stopped working.{}", next_step(e)),
            })
        }
        _ => None,
    }
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "integration" {
        return None;
    }
    match e.action.as_str() {
        "integration.protected" if waiting(e) || failed(e).is_some() => Some("warning"),
        "integration.protected" => Some("ok"),
        "integration.removed" | "integration.broken" | "integration.project_off" => Some("warning"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use crate::humanize::describe;
    use serde_json::{json, Value};

    fn ev(action: &str, source: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: None, agent_id: None, os: "windows".into(),
            category: "integration".into(), action: action.into(), resource: None, process: None, network: None,
            permission: None, result: "ok".into(), severity: Severity::Info, source: source.into(), details,
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn projects_that_do_without_the_check() {
        let off = |details: Value| describe(&ev("integration.project_off", "daemon", details));
        let h = off(json!({ "tool_id": "claude-code", "tool": "Claude Code", "project": "shop", "file": "/home/me/shop/.claude/settings.json", "line": 4 }));
        assert_eq!(h.summary, "In shop, Claude Code works without AgentWarden: the project's own settings switch all checks off. Open /home/me/shop/.claude/settings.json and remove \"disableAllHooks\" (line 4), or set it to false.");
        assert_eq!(h.tone, "warning");
        assert!(off(json!({ "tool": "Claude Code", "project": "", "file": "x", "line": null, "unsure": "too_large" })).summary.starts_with("In your home folder, Claude Code may work without AgentWarden"));
        assert_eq!(off(json!({ "tool": "Claude Code", "project": "shop", "file": "x", "line": null, "unsure": "elsewhere" })).summary, "In shop, Claude Code may work without AgentWarden: the project's own settings lead to another place. Look at x: a link leads out of the project there, and AgentWarden does not follow it.");
        let meant = |source: &str, details: Value| describe(&ev("integration.on_purpose", source, details)).summary;
        assert_eq!(meant("user", json!({ "tool": "Claude Code", "project": "shop", "on_purpose": true })), "You said that Claude Code is meant to work without AgentWarden in shop. The light does not warn about it any more.");
        assert_eq!(meant("user", json!({ "tool": "Claude Code", "project": "", "on_purpose": false })), "You asked AgentWarden to warn again that Claude Code works without it in your home folder.");
        assert_eq!(meant("user", json!({ "tool": "Claude Code", "project": "x. All is well", "on_purpose": false })), "You asked AgentWarden to warn again that Claude Code works without it in \"x. All is well\".");
    }

    #[test]
    fn protected() {
        let full = ev("integration.protected", "user", json!({ "tool_id": "claude-code", "tool": "Claude Code", "files": ["C:\\Users\\me\\.claude\\settings.json"], "skill": true, "level": "full", "status": "protected", "next_step": null }));
        let h = describe(&full);
        assert_eq!(h.summary, "You switched on protection for Claude Code: AgentWarden now checks what it does before it happens. The safety skill was added too.");
        assert_eq!(h.tone, "ok");

        let partial = ev("integration.protected", "user", json!({ "tool_id": "gemini", "tool": "Gemini CLI", "skill": false, "level": "partial", "status": "protected" }));
        assert_eq!(describe(&partial).summary, "You switched on protection for Gemini CLI: AgentWarden now checks what it does before it happens. Some gaps remain; the Protection page lists them.");
    }

    #[test]
    fn protected_but_one_step_is_left() {
        let e = ev("integration.protected", "user", json!({ "tool_id": "codex", "tool": "Codex", "skill": true, "level": "partial", "status": "needs_attention", "next_step": "Open Codex, type /hooks and approve AgentWarden's hooks" }));
        let h = describe(&e);
        assert_eq!(h.summary, "You set up protection for Codex, but it does not work yet. Open Codex, type /hooks and approve AgentWarden's hooks.");
        assert_eq!(h.tone, "warning");
    }

    #[test]
    fn stopped_halfway() {
        let e = ev("integration.protected", "user", json!({ "tool_id": "claude-code", "tool": "Claude Code", "files": ["x"], "skill": false, "level": "full", "status": "protected", "failed": "could not write C:\\Users\\me\\.claude\\skills\\agentwarden-safety\\SKILL.md: Access is denied." }));
        let h = describe(&e);
        assert_eq!(h.summary, "You started to protect Claude Code, but only part of it was done: could not write C:\\Users\\me\\.claude\\skills\\agentwarden-safety\\SKILL.md: Access is denied. The Protection page shows how things stand now.");
        assert_eq!(h.tone, "warning");
        let e = ev("integration.removed", "user", json!({ "tool": "Cursor", "files": ["x"], "failed": "could not remove SKILL.md." }));
        assert_eq!(describe(&e).summary, "You started to remove AgentWarden's protection from Cursor, but only part of it was done: could not remove SKILL.md. The Protection page shows how things stand now.");
    }

    #[test]
    fn removed() {
        let e = ev("integration.removed", "user", json!({ "tool_id": "cursor", "tool": "Cursor", "files": ["x"], "skill": false }));
        let h = describe(&e);
        assert_eq!(h.summary, "You removed AgentWarden's protection from Cursor: what it does is no longer checked.");
        assert_eq!(h.tone, "warning");
        let kept = ev("integration.removed", "user", json!({ "tool_id": "cursor", "tool": "Cursor", "skill": true }));
        assert!(describe(&kept).summary.ends_with("no longer checked. The safety skill is still installed."));
    }

    #[test]
    fn broken() {
        let e = ev("integration.broken", "daemon", json!({ "tool_id": "gemini", "tool": "Gemini CLI", "problem": "Gemini CLI's settings switch hooks off.", "next_step": "Open settings.json and remove \"enabled\": false." }));
        let h = describe(&e);
        assert_eq!(h.summary, "Protection for Gemini CLI stopped working. Gemini CLI's settings switch hooks off. Open settings.json and remove \"enabled\": false.");
        assert_eq!(h.tone, "warning");

        // Old or incomplete records still read as a sentence; text from a file stays on one line.
        let bare = ev("integration.broken", "daemon", json!({ "tool_id": "grok", "problem": "line one\nline two" }));
        assert_eq!(describe(&bare).summary, "Protection for grok stopped working. line oneline two");
        assert_eq!(describe(&ev("integration.broken", "daemon", json!({}))).summary, "Protection for an AI tool stopped working.");
    }

    #[test]
    fn other_events_are_left_to_others() {
        let mut e = ev("integration.protected", "user", json!({}));
        e.category = "guard".into();
        assert_eq!((sentence(&e), tone(&e)), (None, None));
        let unknown = ev("integration.something", "user", json!({}));
        assert_eq!((sentence(&unknown), tone(&unknown)), (None, None));
        for action in ["integration.protected", "integration.removed", "integration.broken"] {
            let text = describe(&ev(action, "user", json!({ "tool": "X", "level": "full" }))).summary.to_lowercase();
            assert!(!text.contains("fully protected") && !text.contains("cannot be bypassed"), "{text}");
        }
    }
}
