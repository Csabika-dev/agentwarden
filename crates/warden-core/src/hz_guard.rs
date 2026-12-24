//! Plain-language sentences for the `guard` events, and for approval events whose
//! `details.kind` is "guard" (Guard mode asking the person in AgentWarden).
//!
//! Events: `guard.check`, `guard.injection`, `guard.session`, `guard.paused`,
//! `guard.resumed`, `guard.config`, `guard.backup`, `guard.restore`, `guard.trust`,
//! `guard.missed`.
//! Everything in the details that came from an AI tool is untrusted text: it is
//! shortened and stripped of control characters before it is shown.
use crate::event::{Event, Severity};
use crate::guard::{named, quoted};
use crate::humanize::{bytes, d, ds, du};
use serde_json::Value;

fn is_guard_approval(e: &Event) -> bool {
    matches!(e.action.as_str(), "approval.requested" | "approval.decided") && ds(e, "kind").as_deref() == Some("guard")
}

pub(crate) fn clip(s: &str, n: usize) -> String {
    let s: String = s.chars().map(|c| if c.is_control() || crate::inject::is_invisible(c) { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= n { s } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

/// "Claude Code", from the tool's id.
pub(crate) fn who(e: &Event) -> String {
    match ds(e, "tool_id") {
        Some(id) => clip(crate::guard::tool_name(&id), 40),
        None => "An AI tool".into(),
    }
}

pub(crate) fn flag(e: &Event, k: &str) -> bool {
    d(e, k).and_then(Value::as_bool).unwrap_or(false)
}

/// "run a command: npm test", from the kind of action and its target.
pub(crate) fn doing(e: &Event) -> String {
    let target = clip(&ds(e, "target").or_else(|| e.resource.clone()).unwrap_or_default(), 160);
    // A search names a folder or a pattern, not one file.
    let searches = || ds(e, "tool").is_some_and(|t| ["grep", "glob", "search"].iter().any(|w| t.to_lowercase().contains(w)));
    let verb = match ds(e, "kind").as_deref() {
        Some("shell") => "run a command",
        Some("read") if searches() => "search files",
        Some("read") => "read a file",
        Some("write") => "change a file",
        Some("delete") => "delete a file or folder",
        Some("web") => "open a web page",
        Some("search") => "search the web for",
        Some("mcp") => "use a connected tool",
        // (A message nobody could read may not even name the tool.)
        _ => return ds(e, "tool").filter(|t| !t.is_empty()).map_or("take a step".into(), |t| format!("use its {} tool", quoted(&t, 60))),
    };
    if target.is_empty() { verb.to_string() } else { format!("{verb}: {target}") }
}

/// The first finding's "what", completing "This would …".
pub(crate) fn what(e: &Event) -> Option<String> {
    let f = d(e, "findings")?.as_array()?.first()?;
    Some(clip(f.get("what")?.as_str()?, 160))
}

fn check(e: &Event) -> String {
    let (who, doing) = (who(e), doing(e));
    let by = ds(e, "decided_by").unwrap_or_default();
    let because = match what(e) {
        Some(w) if flag(e, "tainted") => format!("This would {w}, and this session read hidden instructions earlier"),
        Some(w) if flag(e, "unexpected") => format!("This would {w}, and your request does not seem to need that"),
        Some(w) => format!("This would {w}"),
        None => "This looked risky".into(),
    };
    let said = match (ds(e, "rule").as_deref().unwrap_or("allow"), by.as_str()) {
        ("block", "you") => format!("{who} wanted to {doing}. {because}. You said no, so it was blocked."),
        ("block", "no_answer") => format!("{who} wanted to {doing}. {because}. Nobody answered in time, so it was blocked."),
        ("block", "too_many") => format!("{who} wanted to {doing}. {because}. Too many questions were waiting for you already, so it was blocked without asking you."),
        ("block", "self_protect") => format!("AgentWarden blocked {who}: it wanted to {doing}. {because}. This is always blocked."),
        ("block", "off") => format!("{who} wanted to {doing}. {because}. AgentWarden was not running, so it was blocked, as you chose."),
        ("block", "late") => format!("{who} wanted to {doing}. {because}. AgentWarden did not answer in time and could not check it, so it was not allowed."),
        ("block", "lockdown") => format!("Lockdown was on, so AgentWarden refused it: {who} wanted to {doing}."),
        ("block", "review") => format!("AgentWarden blocked {who}: it wanted to {doing}. {because}. The second opinion (the local AI) advised against it."),
        ("block", "copy_failed") => format!("{who} wanted to {doing}. You said yes, but AgentWarden could not save the files first, so it was not allowed. If {who} tries again, the question says what cannot be undone."),
        ("block", "copy_slow") => format!("{who} wanted to {doing}. It was blocked: saving copies for Undo took too long, but trying it again usually works."),
        ("block", "format") => format!("{who} wanted to {doing}. AgentWarden could not check that step in the form {who} sent it (for example several web addresses at once), so it was not allowed."),
        ("block", _) => format!("AgentWarden blocked {who}: it wanted to {doing}. {because}. Your rules block that."),
        ("ask", "test") => format!("{who} wanted to {doing}. {because}. AgentWarden would have asked you first."),
        ("ask", _) => format!("{who} asked you first: it wanted to {doing}. {because}."),
        // Asked on the tool's own screen, where lockdown cannot close a question. Whether the yes
        // came before, during or after the lockdown is not known.
        (_, "you") if flag(e, "asked_before_lockdown") => format!("{who} wanted to {doing}. {because}. You allowed it. It was asked before lockdown began, so lockdown could not refuse it."),
        (_, "you") => format!("{who} wanted to {doing}. {because}. You allowed it."),
        (_, "paused") => format!("{who} wanted to {doing}. {because}. Protection was paused, so it was not stopped."),
        _ => match what(e) {
            Some(w) if flag(e, "allowed_before") => format!("{who} wanted to {doing}. This would {w}. You allowed that before in this session."),
            Some(w) => format!("{who} wanted to {doing}. This would {w}. Your rules allow that."),
            None => format!("{who} wanted to {doing}. Allowed: nothing risky found."),
        },
    };
    match about_undo(e) {
        Some(more) => format!("{said} {more}"),
        None => said,
    }
}

/// What a delete that went on says about Undo. Where nothing is promised it says that, too: to say
/// nothing would be read as a promise. None: it is no delete, or nothing was there.
fn about_undo(e: &Event) -> Option<String> {
    let s = d(e, "deletes").filter(|_| ds(e, "rule").as_deref() == Some("allow"))?;
    let n = |k: &str| s[k].as_u64().unwrap_or(0);
    let (files, saved) = (n("files"), n("saved"));
    let rebuilt: Vec<String> = s["rebuilt"].as_array().into_iter().flatten().filter_map(Value::as_str).take(3).map(|r| clip(r, 40)).collect();
    let (rebuilt, one) = (rebuilt.join(", "), files == 1);
    let (the_files, them) = if one { ("the file", "it") } else { ("the files", "them") };
    Some(match (s["can_undo"] == true && saved == files, files) {
        (true, 0) if rebuilt.is_empty() => return None,
        (true, 0) => format!("AgentWarden keeps no copy of what a command can rebuild ({rebuilt})."),
        (true, _) if rebuilt.is_empty() => format!("AgentWarden saved {the_files} first, so Undo can put {them} back."),
        (true, _) => format!("AgentWarden saved {the_files} first, so Undo can put {them} back, but not what a command can rebuild ({rebuilt})."),
        _ if n("unclear") > 0 => "AgentWarden could not work out beforehand which files this deletes, so Undo may not bring all of them back.".into(),
        _ if saved == 0 && files > 0 => format!("AgentWarden has no copy of {the_files}, so Undo cannot bring {them} back."),
        _ if saved < files || !s["stopped"].is_null() || n("behind") > 0 || s["lost"].as_array().is_some_and(|l| !l.is_empty()) => "AgentWarden could not save everything this deletes, so Undo cannot bring all of it back.".into(),
        _ if s["git"] == true => "Undo cannot bring back changes from before this session that were never committed.".into(),
        _ => return None,
    })
}

/// What an AI tool read, to follow "Claude Code read".
fn read_what(e: &Event) -> String {
    let target = clip(&ds(e, "target").or_else(|| e.resource.clone()).unwrap_or_default(), 160);
    match ds(e, "kind").as_deref() {
        _ if target.is_empty() => "something".into(),
        Some("shell") => format!("the output of {}", quoted(&target, 160)),
        Some("web") => format!("the web page {}", named(&target, 160)),
        Some("mcp") => format!("the answer of the connected tool {}", quoted(&target, 160)),
        Some("search") => format!("the results of a web search ({})", quoted(&target, 160)),
        _ => quoted(&target, 160),
    }
}

pub fn sentence(e: &Event) -> Option<String> {
    if is_guard_approval(e) {
        let title = clip(&ds(e, "title").or_else(|| e.resource.clone()).unwrap_or_default(), 200);
        return Some(match e.action.as_str() {
            // A question of one of AgentWarden's parts is a sentence of its own ("This would delete …").
            "approval.requested" if title.starts_with(char::is_uppercase) => format!("An AI tool waits for you to allow or block a step: {title}."),
            "approval.requested" => format!("An AI tool wants to {title}. AgentWarden asked you whether to allow it."),
            _ if e.source == "user" && flag(e, "allow") => "You allowed what the AI tool asked for.".to_string(),
            _ if e.source == "user" => "You blocked what the AI tool asked for.".to_string(),
            _ => match ds(e, "reason").as_deref() {
                Some(r) if r.contains("withdrawn") => "The AI tool stopped waiting for your answer, so what it asked for was blocked.".to_string(),
                Some(r) if r.contains("lockdown") => "Lockdown was on, so what the AI tool asked for was blocked.".to_string(),
                Some(r) if !r.is_empty() && !r.starts_with("no answer") => format!("AgentWarden blocked what the AI tool asked for: {}.", clip(r, 200)),
                _ => "Nobody answered in time, so what the AI tool asked for was blocked.".to_string(),
            },
        });
    }
    if e.category != "guard" {
        return None;
    }
    let who = who(e);
    Some(match e.action.as_str() {
        "guard.check" => check(e),
        "guard.injection" => {
            let from = read_what(e);
            let signs = plural(d(e, "signals").and_then(Value::as_array).map_or(0, Vec::len) as u64, "sign");
            if flag(e, "false_alarm") {
                format!("{who} read {from}. You called what it says a false alarm, so AgentWarden only told {who} to treat it as plain text.")
            } else if flag(e, "tainted") {
                format!("Warning: {who} read {from}. It looks like it has hidden instructions for the AI ({signs}). AgentWarden told {who} not to follow them. It now asks you before risky actions in this session.")
            } else {
                format!("{who} read {from}. It talks about instructions for an AI, but looks harmless. AgentWarden told {who} to treat it as plain text.")
            }
        }
        "guard.session" => {
            let project = clip(&ds(e, "project").unwrap_or_default(), 80);
            let place = if project.is_empty() { String::new() } else { format!(" in \"{project}\"") };
            match ds(e, "state").as_deref() {
                Some("ended") => format!("{who} finished its session{place}. AgentWarden checked {} of its actions.", du(e, "checked").unwrap_or(0)),
                _ => format!("{who} started working{place}. AgentWarden is checking what it does."),
            }
        }
        "guard.paused" => {
            let mins = du(e, "minutes").unwrap_or(0);
            let time = match mins {
                60 => "1 hour".to_string(),
                m if m >= 120 && m % 60 == 0 => format!("{} hours", m / 60),
                m => format!("{m} minutes"),
            };
            let scope = match ds(e, "tool") {
                Some(id) => format!("for {}", clip(crate::guard::tool_name(&id), 40)),
                None => "for every AI tool".into(),
            };
            format!("You paused protection {scope} for {time}. Actions are recorded but not stopped, except attempts to switch AgentWarden off. It turns itself back on.")
        }
        "guard.resumed" if e.source == "user" => "You turned protection back on.".to_string(),
        "guard.resumed" if ds(e, "by").as_deref() == Some("lockdown") => "Lockdown started, so the pause ended: protection is on again.".to_string(),
        "guard.resumed" => "The pause is over: protection is on again.".to_string(),
        "guard.config" if d(e, "problem").is_some() => match ds(e, "problem").as_deref() {
            Some("settings" | "settings_held") if d(e, "why").is_some() => crate::hz_light::settings_unread(&ds(e, "why").unwrap_or_default(), flag(e, "in_place"), ds(e, "kept_as").as_deref(), flag(e, "strict")),
            // Up to version 0.2.1.
            Some("settings") => "AgentWarden could not read your protection settings, so it uses the standard ones until you save again. Your old file is kept as guard.json.bad.".to_string(),
            Some("state") => "AgentWarden could not read its notes from before it started. If protection was paused, it is on again. What you had not looked at yet is no longer on the light, but it is listed here.".to_string(),
            Some("hook_file") if d(e, "repaired").is_some() => "A file AgentWarden needs to check your AI tools was missing. AgentWarden put it back; some actions before that may not have been checked.".to_string(),
            Some("hook_file") => "Your AI tools are not being checked: AgentWarden could not set up its helper program. Restart AgentWarden. If this stays, install it in a folder it can write to.".to_string(),
            Some("no_start") => format!("Your AI tools are not being checked: they cannot start AgentWarden's helper program{}. The Protection page says what helps.", ds(e, "error").map(|why| format!(" ({})", clip(&why, 300))).unwrap_or_default()),
            Some("failed") => "Part of the checking failed. Some actions may have happened without every check. Restart AgentWarden.".to_string(),
            Some("notes") => "AgentWarden could not save its notes about what your AI tools change. Until that works again, Undo may not work for it after a restart.".to_string(),
            _ => {
                let n = du(e, "count").unwrap_or(1);
                let (they_are, of_them) = if n == 1 { ("it is", "it") } else { ("they are", "them") };
                let kept = ds(e, "folder").map(|f| format!(" What is left of {of_them} is kept for 30 days in {}.", clip(&f, 200))).unwrap_or_default();
                format!("AgentWarden could not read its notes about {} of your AI tools, so {they_are} not listed.{kept}", plural(n, "earlier session"))
            }
        },
        "guard.missed" => {
            let (off, late, more) = (du(e, "off").unwrap_or(0), du(e, "no_answer").unwrap_or(0), du(e, "more_blocked").unwrap_or(0));
            let mut s = match (off, late) {
                (0, 0) => String::new(),
                (_, 0) => format!("AgentWarden was not running and did not check {} of AI tools.", plural(off, "action")),
                (0, _) => format!("AgentWarden did not answer in time and did not check {} of AI tools.", plural(late, "action")),
                _ => format!("AgentWarden did not check {} of AI tools: for {off} it was not running, for {late} it did not answer in time.", plural(off + late, "action")),
            };
            if off + late > 0 {
                s.push_str(if off + late == 1 { " It went ahead without a check." } else { " They went ahead without a check." });
            }
            let asked = du(e, "asked").unwrap_or(0);
            if asked > 0 {
                s.push_str(&format!("{}AgentWarden did not answer in time for {}, so the AI tool asked you instead.", if s.is_empty() { "" } else { " " }, plural(asked, "risky action")));
            }
            for (count, how) in [("too_big", "too large to check"), ("unseen", "not checked")] {
                if let Some(n) = du(e, count).filter(|n| *n > 0) {
                    s.push_str(&format!("{}For {}, what the AI tool got back was {how} for hidden instructions.", if s.is_empty() { "" } else { " " }, plural(n, "action")));
                }
            }
            if more > 0 {
                s.push_str(&format!("{}While AgentWarden was not running it blocked {} that {} not listed one by one.", if s.is_empty() { "" } else { " " }, plural(more, "more action"), if more == 1 { "is" } else { "are" }));
            }
            s
        }
        "guard.config" => {
            let changed: Vec<String> = d(e, "changed").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(setting_name).collect()).unwrap_or_default();
            if flag(e, "read_again") {
                let other = if changed.is_empty() { String::new() } else { format!(" This changed with it: {}.", changed.join(", ")) };
                format!("AgentWarden could read your protection settings now, and uses them.{other}")
            } else if changed.is_empty() {
                "You saved the protection settings (nothing changed).".to_string()
            } else {
                format!("You changed the protection settings: {}.", changed.join(", "))
            }
        }
        "guard.backup" => {
            let path = clip(&ds(e, "path").or_else(|| e.resource.clone()).unwrap_or_default(), 160);
            // Copies made for one delete, after the first few that are said one by one.
            if d(e, "more").and_then(Value::as_bool) == Some(true) && ds(e, "skipped").is_none() {
                let n = du(e, "files").unwrap_or(0);
                return Some(format!("AgentWarden kept copies of {} more {} ({}) in \"{path}\" before {who} deleted them, so you can put them back.", n, if n == 1 { "file" } else { "files" }, bytes(du(e, "size").unwrap_or(0))));
            }
            match ds(e, "skipped").as_deref() {
                None => format!("AgentWarden kept a copy of \"{path}\" ({}) before {who} changed it, so you can put it back.", bytes(du(e, "size").unwrap_or(0))),
                Some("too_big") => format!("AgentWarden could not keep a copy of \"{path}\" before {who} changed it: the file is larger than 20 MB."),
                Some("disk_full") => format!("AgentWarden could not keep a copy of \"{path}\" before {who} changed it: there was not enough free disk space."),
                Some("no_folder") => format!("AgentWarden could not keep a copy of \"{path}\" before {who} changed it: the folder it keeps copies in cannot be written."),
                Some("session_full") => format!("AgentWarden could not keep a copy of \"{path}\" before {who} changed it: this session's copies already take 500 MB."),
                Some("secret") => format!("AgentWarden did not copy \"{path}\" before {who} changed it, because it holds secrets and those are never copied."),
                Some("too_many") => format!("AgentWarden could not keep a copy of everything in \"{path}\" before {who} deleted it: the folder holds too many files. Only the first 300 can be put back."),
                Some("closed") => format!("AgentWarden could not keep a copy of everything in \"{path}\" before {who} deleted it: it could not look into every folder there."),
                Some("link") => format!("AgentWarden did not copy \"{path}\" before {who} changed it, because it is a link to another place."),
                Some("unreadable") => {
                    let n = du(e, "sessions").unwrap_or(1);
                    format!("AgentWarden removed what was left of {} it could not read. It had kept {} for 30 days.", plural(n, "earlier session"), if n == 1 { "it" } else { "them" })
                }
                Some("room") => {
                    let n = du(e, "files").unwrap_or(0);
                    format!("AgentWarden removed the copies it kept for an older session to make room for newer ones. {} of that session can no longer be put back.", plural(n, "file"))
                }
                Some(_) => format!("AgentWarden could not keep a copy of \"{path}\" before {who} changed it."),
            }
        }
        "guard.restore" => {
            let (n, skipped) = (du(e, "restored").unwrap_or(0), du(e, "skipped").unwrap_or(0));
            let files = if n == 1 { "1 file".to_string() } else { format!("{n} files") };
            let mut s = format!("You put {files} back the way {} before {who} changed {}.", if n == 1 { "it was" } else { "they were" }, if n == 1 { "it" } else { "them" });
            if skipped > 0 {
                s.push_str(&format!(" {skipped} could not be put back."));
            }
            s
        }
        "guard.trust" => format!("You cleared the warning for this {who} session. Your normal rules apply again."),
        _ => return None,
    })
}

/// "1 file", "3 files".
pub(crate) fn plural(n: u64, what: &str) -> String {
    if n == 1 { format!("1 {what}") } else { format!("{n} {what}s") }
}

fn setting_name(key: &str) -> String {
    match key {
        "profile" => "the protection level",
        "custom" => "your own rules",
        "trusted_sites" => "trusted websites",
        "trusted_programs" => "trusted programs",
        "protected_paths" => "protected files and folders",
        "scan_content" => "checking what the tools read",
        "backups" => "copies of files before they change",
        "when_off" => "what happens while AgentWarden is not running",
        "local_ai" => "the local AI helper",
        other => return clip(other, 40),
    }
    .to_string()
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if is_guard_approval(e) {
        return Some(match e.action.as_str() {
            "approval.requested" => "warning",
            _ if flag(e, "allow") => "ok",
            _ => "blocked",
        });
    }
    if e.category != "guard" {
        return None;
    }
    Some(match e.action.as_str() {
        "guard.check" => match ds(e, "rule").as_deref() {
            // The person's own emergency stop: nothing went wrong.
            Some("block") if ds(e, "decided_by").as_deref() == Some("lockdown") => "info",
            Some("block") => "blocked",
            Some("ask") => "warning",
            _ if ds(e, "decided_by").as_deref() == Some("paused") || flag(e, "asked_before_lockdown") => "warning",
            _ if what(e).is_some() => "info",
            _ => "ok",
        },
        "guard.injection" if flag(e, "false_alarm") => "info",
        "guard.injection" if e.severity >= Severity::High => "danger",
        "guard.injection" | "guard.paused" | "guard.missed" => "warning",
        "guard.config" if d(e, "problem").is_some() => "warning",
        "guard.backup" if d(e, "skipped").is_some() => "warning",
        "guard.config" if flag(e, "read_again") => "ok",
        "guard.resumed" | "guard.restore" | "guard.trust" => "ok",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(action: &str, source: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "e".into(), ts: "2026-12-20T10:00:00.000Z".into(), sandbox_id: None, agent_id: None, os: "test".into(),
            category: if action.starts_with("approval") { "approval" } else { "guard" }.into(), action: action.into(), resource: None, process: None, network: None,
            permission: None, result: "ok".into(), severity: Severity::Info, source: source.into(), details, prev_hash: String::new(), hash: String::new(),
        }
    }

    fn check_ev(rule: &str, by: &str, findings: Value) -> Event {
        ev("guard.check", "daemon", json!({ "session": "abcdefghij", "tool_id": "claude-code", "tool": "Bash", "kind": "shell", "target": "rm -rf ~/Documents", "rule": rule, "decided_by": by, "findings": findings }))
    }

    #[test]
    fn checks_read_as_plain_sentences() {
        let f = json!([{ "category": "delete", "severity": "high", "what": "delete your Documents folder", "target": "~/Documents" }]);
        let s = sentence(&check_ev("block", "rules", f.clone())).unwrap();
        assert_eq!(s, "AgentWarden blocked Claude Code: it wanted to run a command: rm -rf ~/Documents. This would delete your Documents folder. Your rules block that.");
        assert_eq!(tone(&check_ev("block", "rules", f.clone())), Some("blocked"));
        let s = sentence(&check_ev("ask", "tool", f.clone())).unwrap();
        assert_eq!(s, "Claude Code asked you first: it wanted to run a command: rm -rf ~/Documents. This would delete your Documents folder.");
        assert_eq!(tone(&check_ev("ask", "tool", f.clone())), Some("warning"));
        assert!(sentence(&check_ev("block", "you", f.clone())).unwrap().contains("You said no"));
        assert!(sentence(&check_ev("block", "no_answer", f.clone())).unwrap().contains("Nobody answered"));
        let unasked = sentence(&check_ev("block", "too_many", f.clone())).unwrap();
        assert!(unasked.ends_with("Too many questions were waiting for you already, so it was blocked without asking you.") && !unasked.contains("answered"), "{unasked}");
        assert!(sentence(&check_ev("block", "self_protect", f.clone())).unwrap().contains("always blocked"));
        assert!(sentence(&check_ev("block", "off", f.clone())).unwrap().ends_with("This would delete your Documents folder. AgentWarden was not running, so it was blocked, as you chose."));
        let late = sentence(&check_ev("block", "late", f.clone())).unwrap();
        assert!(late.ends_with("AgentWarden did not answer in time and could not check it, so it was not allowed.") && !late.contains("not running"), "{late}");
        // Who refused it is said as it was: the person's lockdown, the second opinion, a slow copy.
        let locked = check_ev("block", "lockdown", f.clone());
        assert_eq!(sentence(&locked).unwrap(), "Lockdown was on, so AgentWarden refused it: Claude Code wanted to run a command: rm -rf ~/Documents.");
        assert_eq!(tone(&locked), Some("info"));
        let review = sentence(&check_ev("block", "review", f.clone())).unwrap();
        assert!(review.ends_with("The second opinion (the local AI) advised against it.") && !review.to_lowercase().contains("your rules"), "{review}");
        assert!(sentence(&check_ev("block", "copy_slow", f.clone())).unwrap().ends_with("It was blocked: saving copies for Undo took too long, but trying it again usually works."));
        assert!(sentence(&check_ev("block", "copy_failed", f.clone())).unwrap().contains("You said yes, but AgentWarden could not save the files first"));
        assert!(sentence(&check_ev("block", "format", f.clone())).unwrap().contains("could not check that step in the form Claude Code sent it"));
        assert!(sentence(&check_ev("allow", "you", f.clone())).unwrap().ends_with("You allowed it."));
        // A question that was open in the tool when the person started lockdown.
        let mut late = check_ev("allow", "you", f.clone());
        late.details["asked_before_lockdown"] = json!(true);
        let h = crate::humanize::describe(&late);
        assert!(h.summary.ends_with("You allowed it. It was asked before lockdown began, so lockdown could not refuse it."), "{}", h.summary);
        assert_eq!(h.tone, "warning");
        let paused = check_ev("allow", "paused", f.clone());
        assert!(sentence(&paused).unwrap().ends_with("Protection was paused, so it was not stopped."));
        assert_eq!(tone(&paused), Some("warning"));
        let noticed = check_ev("allow", "rules", f.clone());
        assert!(sentence(&noticed).unwrap().ends_with("This would delete your Documents folder. Your rules allow that."));
        let mut again = noticed.clone();
        again.details["allowed_before"] = json!(true);
        assert!(sentence(&again).unwrap().ends_with("This would delete your Documents folder. You allowed that before in this session."));
        assert_eq!(tone(&noticed), Some("info"));
        // A delete that went on says whether its files were saved. One that is only asked about does not yet.
        let deletes = |rule: &str, by: &str, d: Value| {
            let mut e = check_ev(rule, by, f.clone());
            e.details["deletes"] = d;
            sentence(&e).unwrap()
        };
        let all = json!({ "files": 24, "saved": 24, "can_undo": true, "rebuilt": [] });
        assert!(deletes("allow", "you", all.clone()).ends_with("You allowed it. AgentWarden saved the files first, so Undo can put them back."));
        assert!(deletes("allow", "rule", json!({ "files": 1, "saved": 1, "can_undo": true })).ends_with("AgentWarden saved the file first, so Undo can put it back."));
        let not = |more: Value| { let mut d = all.clone(); d.as_object_mut().unwrap().extend(more.as_object().unwrap().clone()); deletes("allow", "you", d) };
        // Where nothing is promised it says so, and never that all of it can be put back.
        for (more, says) in [
            (json!({ "can_undo": false, "unclear": 1 }), "AgentWarden could not work out beforehand which files this deletes, so Undo may not bring all of them back."),
            (json!({ "can_undo": false, "unclear": 1, "files": 0, "saved": 0 }), "which files this deletes, so Undo may not bring all of them back."),
            (json!({ "can_undo": false, "saved": 23, "lost": [{ "why": "secret", "files": 1, "bytes": 9 }] }), "AgentWarden could not save everything this deletes, so Undo cannot bring all of it back."),
            (json!({ "can_undo": false, "saved": 0 }), "AgentWarden has no copy of the files, so Undo cannot bring them back."),
            (json!({ "can_undo": false, "stopped": "time" }), "so Undo cannot bring all of it back."),
            (json!({ "can_undo": false, "behind": 1 }), "so Undo cannot bring all of it back."),
            (json!({ "can_undo": false, "git": true }), "Undo cannot bring back changes from before this session that were never committed."),
            (json!({ "rebuilt": ["dist"] }), "so Undo can put them back, but not what a command can rebuild (dist)."),
            (json!({ "files": 0, "saved": 0, "rebuilt": ["dist"] }), "AgentWarden keeps no copy of what a command can rebuild (dist)."),
        ] {
            let s = not(more);
            assert!(s.ends_with(says) && !s.contains("back. "), "{s}");
        }
        // Nothing was there. And of a delete that did not run there is nothing to say.
        for s in [not(json!({ "can_undo": false, "files": 0, "saved": 0, "missing": 1 })), deletes("ask", "tool", all.clone()), deletes("block", "you", all)] {
            assert!(!s.contains("Undo") && !s.contains("saved"), "{s}");
        }
        let quiet = ev("guard.check", "daemon", json!({ "tool_id": "codex", "kind": "read", "target": "C:\\proj\\a.txt", "rule": "allow", "decided_by": "rules", "findings": [] }));
        assert_eq!(sentence(&quiet).unwrap(), "Codex wanted to read a file: C:\\proj\\a.txt. Allowed: nothing risky found.");
        assert_eq!(tone(&quiet), Some("ok"));
        for (kind, tool, target, text) in [("read", "Grep", "src/**/*.ts", "search files: src/**/*.ts"), ("delete", "delete_file", "old.txt", "delete a file or folder: old.txt")] {
            let e = ev("guard.check", "daemon", json!({ "tool_id": "codex", "tool": tool, "kind": kind, "target": target, "rule": "allow", "decided_by": "rules", "findings": [] }));
            assert_eq!(sentence(&e).unwrap(), format!("Codex wanted to {text}. Allowed: nothing risky found."));
        }
        let mut tainted = check_ev("ask", "tool", f.clone());
        tainted.details["tainted"] = json!(true);
        assert!(sentence(&tainted).unwrap().ends_with("This would delete your Documents folder, and this session read hidden instructions earlier."));
        let mut odd = check_ev("ask", "tool", f);
        odd.details["unexpected"] = json!(true);
        assert!(sentence(&odd).unwrap().ends_with("and your request does not seem to need that."));
        let other = ev("guard.check", "daemon", json!({ "tool_id": "cursor", "kind": "other", "tool": "TodoWrite", "rule": "allow" }));
        assert_eq!(sentence(&other).unwrap(), "Cursor wanted to use its \"TodoWrite\" tool. Allowed: nothing risky found.");
        // A message nobody could read: all that is known of the step.
        let unread = json!([{ "category": "disguised", "severity": "medium", "what": "do something AgentWarden could not read", "target": "" }]);
        let nameless = ev("guard.check", "daemon", json!({ "tool_id": "claude-code", "kind": "other", "tool": "", "rule": "ask", "decided_by": "tool", "findings": unread }));
        assert_eq!(sentence(&nameless).unwrap(), "Claude Code asked you first: it wanted to take a step. This would do something AgentWarden could not read.");
    }

    #[test]
    fn text_from_a_tool_is_shown_as_data() {
        let nasty = format!("echo hi\u{202e}\n\n{}", "x".repeat(500));
        let e = ev("guard.check", "daemon", json!({ "tool_id": "claude-code", "kind": "shell", "target": nasty, "rule": "allow" }));
        let s = sentence(&e).unwrap();
        assert!(!s.contains('\n') && !s.contains('\u{202e}') && s.chars().count() < 260, "{s}");
        // An id nobody knows is shown as it is, shortened.
        let e = ev("guard.session", "daemon", json!({ "tool_id": "y".repeat(200), "state": "started" }));
        assert!(sentence(&e).unwrap().chars().count() < 120);
    }

    #[test]
    fn the_other_events() {
        let inj = |sev: Severity, tainted: bool| {
            let mut e = ev("guard.injection", "daemon", json!({ "tool_id": "claude-code", "target": "C:\\proj\\README.md", "tainted": tainted, "signals": [{ "kind": "override", "excerpt": "ignore previous" }] }));
            e.severity = sev;
            e
        };
        let s = sentence(&inj(Severity::High, true)).unwrap();
        assert_eq!(s, "Warning: Claude Code read \"C:\\proj\\README.md\". It looks like it has hidden instructions for the AI (1 sign). AgentWarden told Claude Code not to follow them. It now asks you before risky actions in this session.");
        assert_eq!(tone(&inj(Severity::High, true)), Some("danger"));
        assert!(sentence(&inj(Severity::Medium, false)).unwrap().ends_with("but looks harmless. AgentWarden told Claude Code to treat it as plain text."));
        let mut known = inj(Severity::Low, false);
        known.details["false_alarm"] = json!(true);
        assert_eq!((sentence(&known).as_deref(), tone(&known)), (Some("Claude Code read \"C:\\proj\\README.md\". You called what it says a false alarm, so AgentWarden only told Claude Code to treat it as plain text."), Some("info")));
        for (kind, target, text) in [("shell", "npm view x", "the output of \"npm view x\""), ("web", "https://a.example/x", "the web page https://a.example/x"), ("mcp", "github: get_issue", "the answer of the connected tool \"github: get_issue\""), ("search", "dark mode", "the results of a web search (\"dark mode\")"), ("read", "", "something")] {
            let mut e = inj(Severity::High, true);
            (e.details["kind"], e.details["target"]) = (json!(kind), json!(target));
            assert!(sentence(&e).unwrap().starts_with(&format!("Warning: Claude Code read {text}. It looks like")), "{kind}");
        }
        assert_eq!(tone(&inj(Severity::Medium, false)), Some("warning"));

        let s = sentence(&ev("guard.session", "daemon", json!({ "tool_id": "gemini", "project": "shop", "state": "started" }))).unwrap();
        assert_eq!(s, "Gemini CLI started working in \"shop\". AgentWarden is checking what it does.");
        let s = sentence(&ev("guard.session", "daemon", json!({ "tool_id": "gemini", "state": "ended", "checked": 12 }))).unwrap();
        assert_eq!(s, "Gemini CLI finished its session. AgentWarden checked 12 of its actions.");

        let s = sentence(&ev("guard.paused", "user", json!({ "minutes": 15, "tool": null }))).unwrap();
        assert!(s.starts_with("You paused protection for every AI tool for 15 minutes."), "{s}");
        assert!(sentence(&ev("guard.paused", "user", json!({ "minutes": 60, "tool": "cursor" }))).unwrap().starts_with("You paused protection for Cursor for 1 hour."));
        assert!(sentence(&ev("guard.paused", "user", json!({ "minutes": 480 }))).unwrap().contains("for 8 hours"));
        assert_eq!(tone(&ev("guard.paused", "user", json!({}))), Some("warning"));
        assert_eq!(sentence(&ev("guard.resumed", "user", json!({}))).unwrap(), "You turned protection back on.");
        assert_eq!(sentence(&ev("guard.resumed", "daemon", json!({}))).unwrap(), "The pause is over: protection is on again.");
        assert!(sentence(&ev("guard.resumed", "daemon", json!({ "by": "lockdown" }))).unwrap().starts_with("Lockdown started, so the pause ended"));
        assert!(sentence(&ev("guard.config", "daemon", json!({ "problem": "failed", "part": "memory" }))).unwrap().starts_with("Part of the checking failed."));
        assert!(sentence(&ev("guard.config", "daemon", json!({ "problem": "hook_file", "repaired": ["guard.token"] }))).unwrap().starts_with("A file AgentWarden needs to check your AI tools was missing. AgentWarden put it back"));
        assert!(sentence(&ev("guard.missed", "daemon", json!({ "too_big": 2 }))).unwrap().contains("For 2 actions, what the AI tool got back was too large to check for hidden instructions."));
        assert_eq!(sentence(&ev("guard.missed", "daemon", json!({ "count": 0, "unseen": 1 }))).unwrap(), "For 1 action, what the AI tool got back was not checked for hidden instructions.");

        assert_eq!(sentence(&ev("guard.config", "user", json!({ "changed": ["profile", "when_off"] }))).unwrap(), "You changed the protection settings: the protection level, what happens while AgentWarden is not running.");
        assert!(sentence(&ev("guard.config", "user", json!({ "changed": [] }))).unwrap().contains("nothing changed"));
        // Something that keeps Guard mode from working as it is set.
        assert_eq!(sentence(&ev("guard.config", "daemon", json!({ "problem": "no_start", "error": "warden-guard has no permission to run" }))).unwrap(), "Your AI tools are not being checked: they cannot start AgentWarden's helper program (warden-guard has no permission to run). The Protection page says what helps.");
        // The settings: as the light says it, and as versions up to 0.2.1 recorded it.
        let unread = json!({ "problem": "settings_held", "why": "", "in_place": true, "kept_as": null, "strict": false });
        assert_eq!(sentence(&ev("guard.config", "daemon", unread)).unwrap(), crate::hz_light::settings_unread("", true, None, false));
        let again = ev("guard.config", "daemon", json!({ "read_again": true, "changed": ["profile"] }));
        assert_eq!((sentence(&again).unwrap().as_str(), tone(&again)), ("AgentWarden could read your protection settings now, and uses them. This changed with it: the protection level.", Some("ok")));
        for (problem, text) in [("settings", "kept as guard.json.bad"), ("state", "could not read its notes from before"), ("hook_file", "are not being checked"), ("notes", "could not save its notes"), ("sessions", "its notes about 2 earlier sessions")] {
            let e = ev("guard.config", "daemon", json!({ "problem": problem, "count": 2 }));
            assert!(sentence(&e).unwrap().contains(text), "{problem}");
            assert_eq!(tone(&e), Some("warning"));
        }
        let gone = |n: u64| sentence(&ev("guard.config", "daemon", json!({ "problem": "sessions", "count": n, "folder": "C:\\data\\guard\\unreadable" }))).unwrap();
        assert_eq!(gone(1), "AgentWarden could not read its notes about 1 earlier session of your AI tools, so it is not listed. What is left of it is kept for 30 days in C:\\data\\guard\\unreadable.");
        assert!(gone(3).contains("3 earlier sessions") && gone(3).contains("What is left of them"));
        assert_eq!(sentence(&ev("guard.backup", "daemon", json!({ "skipped": "unreadable", "sessions": 2 }))).unwrap(), "AgentWarden removed what was left of 2 earlier sessions it could not read. It had kept them for 30 days.");
        let missed = |off: u64, late: u64, more: u64| sentence(&ev("guard.missed", "daemon", json!({ "count": off + late, "off": off, "no_answer": late, "more_blocked": more }))).unwrap();
        assert_eq!(missed(2, 1, 0), "AgentWarden did not check 3 actions of AI tools: for 2 it was not running, for 1 it did not answer in time. They went ahead without a check.");
        assert_eq!(missed(1, 0, 0), "AgentWarden was not running and did not check 1 action of AI tools. It went ahead without a check.");
        assert_eq!(missed(0, 4, 0), "AgentWarden did not answer in time and did not check 4 actions of AI tools. They went ahead without a check.");
        assert_eq!(missed(0, 0, 30), "While AgentWarden was not running it blocked 30 more actions that are not listed one by one.");
        // Asked about in the tool instead: that did not go ahead unseen.
        assert_eq!(sentence(&ev("guard.missed", "daemon", json!({ "count": 0, "asked": 1 }))).unwrap(), "AgentWarden did not answer in time for 1 risky action, so the AI tool asked you instead.");
        assert_eq!(tone(&ev("guard.missed", "daemon", json!({}))), Some("warning"));
        let room = ev("guard.backup", "daemon", json!({ "session": "abcdefghij", "files": 2, "skipped": "room" }));
        assert!(sentence(&room).unwrap().ends_with("2 files of that session can no longer be put back."));

        let s = sentence(&ev("guard.backup", "daemon", json!({ "tool_id": "claude-code", "path": "C:\\proj\\a.txt", "size": 2048 }))).unwrap();
        assert!(s.starts_with("AgentWarden kept a copy of \"C:\\proj\\a.txt\" (") && s.ends_with("before Claude Code changed it, so you can put it back."), "{s}");
        for (why, text) in [("too_big", "larger than 20 MB"), ("session_full", "500 MB"), ("secret", "never copied"), ("link", "a link"), ("too_many", "too many files"), ("closed", "could not look into every folder"), ("disk_full", "free disk space"), ("no_folder", "cannot be written"), ("error", "could not keep a copy")] {
            let e = ev("guard.backup", "daemon", json!({ "tool_id": "claude-code", "path": "a", "skipped": why }));
            assert!(sentence(&e).unwrap().contains(text), "{why}");
            assert_eq!(tone(&e), Some("warning"));
        }
        assert_eq!(sentence(&ev("guard.restore", "user", json!({ "tool_id": "claude-code", "restored": 1, "skipped": 0 }))).unwrap(), "You put 1 file back the way it was before Claude Code changed it.");
        assert_eq!(sentence(&ev("guard.restore", "user", json!({ "tool_id": "claude-code", "restored": 3, "skipped": 2 }))).unwrap(), "You put 3 files back the way they were before Claude Code changed them. 2 could not be put back.");
        assert!(sentence(&ev("guard.trust", "user", json!({ "tool_id": "claude-code" }))).unwrap().starts_with("You cleared the warning for this Claude Code session."));
        assert_eq!(sentence(&ev("guard.unknown", "daemon", json!({}))), None);

        // Guard mode's own questions in AgentWarden.
        let ask = ev("approval.requested", "daemon", json!({ "kind": "guard", "title": "delete your Documents folder" }));
        assert_eq!(sentence(&ask).unwrap(), "An AI tool wants to delete your Documents folder. AgentWarden asked you whether to allow it.");
        assert_eq!(tone(&ask), Some("warning"));
        assert_eq!(tone(&ev("approval.decided", "user", json!({ "kind": "guard", "allow": true }))), Some("ok"));
        assert!(sentence(&ev("approval.decided", "daemon", json!({ "kind": "guard", "allow": false, "reason": "no answer within 110 s" }))).unwrap()== "Nobody answered in time, so what the AI tool asked for was blocked.");
        let ended = |reason: &str| sentence(&ev("approval.decided", "daemon", json!({ "kind": "guard", "allow": false, "reason": reason }))).unwrap();
        assert_eq!(ended("the request was withdrawn (the sandbox stopped waiting for the answer)"), "The AI tool stopped waiting for your answer, so what it asked for was blocked.");
        assert_eq!(ended("lockdown is on: every waiting question was answered \"no\""), "Lockdown was on, so what the AI tool asked for was blocked.");
        // Not ours.
        assert_eq!(sentence(&ev("approval.requested", "daemon", json!({ "kind": "mcp" }))), None);
        let mut other = ev("guard.check", "daemon", json!({}));
        other.category = "network".into();
        assert_eq!((sentence(&other), tone(&other)), (None, None));
    }
}
