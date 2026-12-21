//! Plain-language sentences for the `vault` events (credential protection, wardend/src/vault.rs).
//!
//! No event holds a key or a part of one, only its kind and its fingerprint (`key`):
//! - `vault.key_seen`    resource: the file, when it was one; details {kind, key, place, hidden,
//!   sure, tool_id, session (Guard mode)}. Once per key and session, and again when a key that
//!   was hidden before was read after all.
//! - `vault.many_keys`   details {limit, tool_id, session}: further keys of the session are not listed
//! - `vault.scan`        resource: the folder; details {files, keys, places, stopped, kinds {kind: n}}
//! - `vault.scan_failed`, `vault.not_saved` details {file, error}
//! - `vault.hiding`      details {on}
//! - `vault.replaced`    details {key, kind, replaced}
use crate::event::Event;
use crate::humanize::{ds, du};
use crate::secretscan;

fn label(e: &Event) -> String {
    let id = ds(e, "kind").unwrap_or_default();
    let l = secretscan::kind(&id).map_or("key", |k| k.label);
    let a = if l.starts_with(['a', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O']) || l.starts_with("npm") { "an" } else { "a" };
    format!("{a} {l}")
}

fn resource(e: &Event) -> String {
    e.resource.as_deref().unwrap_or("").chars().filter(|c| !c.is_control()).take(200).collect()
}

fn place(e: &Event) -> String {
    let r = resource(e);
    match ds(e, "place").as_deref() {
        Some("file") if !r.is_empty() => format!("the file {r}"),
        Some("file") => "a file".into(),
        Some("search") if !r.is_empty() => format!("a search in {r}"),
        Some("search") => "a search".into(),
        Some("command") => "the output of a command".into(),
        Some("web") => "a web page".into(),
        Some("mcp") => "the answer of a connected tool".into(),
        _ => "what a tool returned".into(),
    }
}

fn bool_of(e: &Event, key: &str) -> bool {
    e.details.get(key).and_then(serde_json::Value::as_bool).unwrap_or(false)
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "vault" {
        return None;
    }
    let sandbox = e.sandbox_id.is_some();
    let who = if sandbox { "The agent".to_string() } else { ds(e, "tool_id").map_or("An AI tool".into(), |t| crate::guard::tool_name(&t).to_string()) };
    Some(match e.action.as_str() {
        "vault.key_seen" if bool_of(e, "hidden") => format!("There was {} in {}. AgentWarden hid it before the AI read it.", label(e), place(e)),
        "vault.key_seen" if bool_of(e, "sure") => format!("{who} read {} in {}. If you do not trust what it did next, replace that key.", label(e), place(e)),
        "vault.key_seen" => format!("{who} read what looks like {} in {}.", label(e), place(e)),
        "vault.many_keys" => format!("{who} got more than {} different keys back in one session. AgentWarden does not list the rest one by one.", du(e, "limit").unwrap_or(0)),
        "vault.scan" => {
            let (files, keys) = (du(e, "files").unwrap_or(0), du(e, "keys").unwrap_or(0));
            let found = match keys {
                0 => "found no key it knows".to_string(),
                1 => "found 1 key lying in plain text".to_string(),
                n => format!("found {n} keys lying in plain text"),
            };
            let early = if ds(e, "stopped").is_some_and(|s| !s.is_empty()) { " It stopped at a limit before it had seen everything." } else { "" };
            format!("You had AgentWarden look for keys in {}. It looked through {files} {} and {found}.{early}", resource(e), if files == 1 { "file" } else { "files" })
        }
        "vault.scan_failed" => "The search for keys stopped because of an error in AgentWarden. Nothing was changed.".into(),
        "vault.not_saved" => "AgentWarden could not save its list of keys that AI tools have seen. The list may be shorter after a restart.".into(),
        "vault.hiding" if bool_of(e, "on") => "You turned on hiding keys in what Claude Code reads.".into(),
        "vault.hiding" => "You turned off hiding keys in what Claude Code reads. Keys it reads are still recorded.".into(),
        "vault.replaced" if bool_of(e, "replaced") => format!("You marked {} as replaced.", label(e)),
        "vault.replaced" => format!("You put {} back on the list of keys to replace.", label(e)),
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "vault" {
        return None;
    }
    Some(match e.action.as_str() {
        "vault.key_seen" if bool_of(e, "sure") && !bool_of(e, "hidden") => "warning",
        "vault.many_keys" | "vault.not_saved" | "vault.scan_failed" => "warning",
        "vault.scan" if du(e, "keys").unwrap_or(0) > 0 => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn ev(action: &str, sandbox: Option<&str>, resource: Option<&str>, details: Value) -> Event {
        serde_json::from_value(json!({
            "seq": 1, "id": "e1", "ts": "2026-12-21T10:00:00Z", "sandbox_id": sandbox, "os": "windows", "category": "vault", "action": action,
            "resource": resource, "result": "ok", "severity": "info", "source": "daemon", "details": details, "prev_hash": "", "hash": ""
        }))
        .unwrap()
    }

    #[test]
    fn every_event_has_a_plain_sentence() {
        let seen = |hidden: bool, kind: &str| ev("vault.key_seen", None, Some("C:\\code\\shop\\.env"), json!({ "kind": kind, "key": "0123456789", "place": "file", "hidden": hidden, "sure": secretscan::kind(kind).unwrap().sure, "tool_id": "claude-code", "session": "k" }));
        assert_eq!(sentence(&seen(true, "github_token")).unwrap(), "There was a GitHub token in the file C:\\code\\shop\\.env. AgentWarden hid it before the AI read it.");
        assert_eq!(sentence(&seen(false, "npm_token")).unwrap(), "Claude Code read an npm token in the file C:\\code\\shop\\.env. If you do not trust what it did next, replace that key.");
        assert_eq!(sentence(&seen(false, "named_secret")).unwrap(), "Claude Code read what looks like a key or password in a setting in the file C:\\code\\shop\\.env.");
        assert_eq!((tone(&seen(true, "github_token")), tone(&seen(false, "github_token")), tone(&seen(false, "named_secret"))), (Some("info"), Some("warning"), Some("info")));
        let sb = ev("vault.key_seen", Some("sb1"), None, json!({ "kind": "private_key", "key": "0123456789", "place": "command", "hidden": false, "sure": true, "tool_id": "claude-code" }));
        assert!(sentence(&sb).unwrap().starts_with("The agent read a private key (for example an SSH key) in the output of a command."));
        let scan = ev("vault.scan", None, Some("C:\\code\\shop"), json!({ "files": 20000, "keys": 2, "places": 3, "stopped": "files", "kinds": {} }));
        assert_eq!(sentence(&scan).unwrap(), "You had AgentWarden look for keys in C:\\code\\shop. It looked through 20000 files and found 2 keys lying in plain text. It stopped at a limit before it had seen everything.");
        for (action, details) in [
            ("vault.many_keys", json!({ "limit": 100, "tool_id": "codex" })), ("vault.scan_failed", json!({})), ("vault.not_saved", json!({ "file": "seen.json", "error": "x" })),
            ("vault.hiding", json!({ "on": true })), ("vault.hiding", json!({ "on": false })), ("vault.replaced", json!({ "kind": "jwt", "replaced": true })), ("vault.replaced", json!({ "kind": "jwt", "replaced": false })),
        ] {
            let e = ev(action, None, None, details);
            assert!(sentence(&e).is_some_and(|s| s.ends_with('.')) && tone(&e).is_some(), "{action}");
        }
        assert!(sentence(&ev("vault.other", None, None, json!({}))).is_none());
    }
}
