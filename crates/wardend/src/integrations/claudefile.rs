//! What Claude Code makes of a settings file: whether it accepts the file at all, and whether the
//! file switches the hooks off.
//!
//! It wants strict JSON and looks at the values, too. Where something is not as it should be, it
//! goes on as if the whole file was not there: none of the hooks in it run, AgentWarden's
//! included, and nothing tells AgentWarden. Everything here was seen with the real program
//! (2.1.337, docs/tool-facts/claude.md), in both directions: a file it accepts must not be called
//! damaged. So this knows the usual mistakes, and not every one there is.
use serde::de::IgnoredAny;
use serde_json::Value;

use super::jsonedit::{self, Seg};

const SWITCH: &str = "disableAllHooks";
/// With one of these under "env" in the person's own settings Claude Code starts without hooks.
/// (Under "env" in a project's settings they do nothing.)
const BARE: [&str; 2] = ["CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE"];
/// The events whose hooks decide. One damaged entry there, and the whole file does not count.
/// Under any other event only that entry is left out.
const DECIDE: [&str; 3] = ["PreToolUse", "PermissionRequest", "PreSkillShellCommand"];
/// The kinds of hooks, and the texts each has to have.
const HOOKS: [(&str, &[&str]); 5] = [("command", &["command"]), ("prompt", &["prompt"]), ("agent", &["prompt"]), ("http", &["url"]), ("mcp_tool", &["server", "tool"])];

/// The words Claude Code 2.1.337 accepts as "defaultMode". A newer one can know more, so another
/// word is not called wrong here.
const MODES: [&str; 7] = ["default", "acceptEdits", "plan", "bypassPermissions", "dontAsk", "auto", "manual"];

type Fits = fn(&Value) -> bool;

/// Settings that are often changed by hand, and what each has to be. ("hooks" is not among them:
/// with a list, a text or null there Claude Code takes the file, and it only has no hooks.)
const KINDS: [(&[&str], Fits); 16] = [
    (&[SWITCH], Value::is_boolean),
    (&["permissions"], Value::is_object),
    (&["permissions", "allow"], Value::is_array),
    (&["permissions", "ask"], Value::is_array),
    (&["permissions", "deny"], Value::is_array),
    (&["permissions", "additionalDirectories"], texts),
    (&["env"], Value::is_object),
    (&["model"], Value::is_string),
    (&["statusLine"], Value::is_object),
    (&["outputStyle"], Value::is_string),
    (&["apiKeyHelper"], Value::is_string),
    (&["enabledPlugins"], Value::is_object),
    (&["includeCoAuthoredBy"], Value::is_boolean),
    (&["alwaysThinkingEnabled"], Value::is_boolean),
    (&["enableAllProjectMcpServers"], |v| v.is_boolean() || v.is_null()),
    (&["cleanupPeriodDays"], |v| v.as_f64().is_some_and(|n| n >= 1.0 && n.fract() == 0.0)),
];

fn texts(v: &Value) -> bool {
    v.as_array().is_some_and(|list| list.iter().all(Value::is_string))
}

/// Why hooks do not run, and what to do about it.
#[derive(Debug, PartialEq)]
pub struct Why {
    /// Follows "because" or a colon.
    pub what: String,
    /// Follows "Open <file> and".
    pub todo: String,
}

fn why(what: String, todo: String) -> Option<Why> {
    Some(Why { what, todo })
}

/// A settings file's text as Claude Code reads it: UTF-8, where bytes that are none are replaced,
/// or UTF-16 in the usual byte order with its mark in front.
pub fn text(bytes: Vec<u8>) -> String {
    let text = match bytes.strip_prefix(&[0xFF, 0xFE]) {
        Some(rest) => String::from_utf16_lossy(&rest.chunks_exact(2).map(|two| u16::from_le_bytes([two[0], two[1]])).collect::<Vec<_>>()),
        None => String::from_utf8_lossy(&bytes).into_owned(),
    };
    text.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(text)
}

/// Why none of the hooks in the person's own settings file run. None: they run, as far as this knows.
pub fn silent(text: &str) -> Option<Why> {
    if let Some(Why { what, todo }) = refused(text) {
        return why(format!("it ignores its settings file, because {what}"), todo);
    }
    if let Some((true, line)) = switch(text) {
        return why("its own settings switch all checks off".into(), format!("remove \"{SWITCH}\" (line {line}), or set it to false"));
    }
    let doc = serde_json::from_str::<Value>(text).ok()?;
    let name = BARE.into_iter().find(|name| on(&doc["env"][*name]))?;
    let line = jsonedit::line(text, &[Seg::Key("env"), Seg::Key(name)]).map_or(String::new(), |n| format!(" (line {n})"));
    why(format!("\"{name}\" in its settings switches all checks off"), format!("remove \"{name}\"{line}"))
}

/// What a project's settings file says about the hooks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Says {
    /// They are off. The line that says so.
    Off(usize),
    /// They are on, whatever the project's other file says.
    On,
    /// The same, but beside something this does not know. If Claude Code does not accept that, it
    /// passes over the whole file, and the other file counts.
    PerhapsOn,
}

/// None: it says nothing about the hooks, or Claude Code goes on as if the file was not there.
pub fn says(text: &str) -> Option<Says> {
    if refused(text).is_some() {
        return None;
    }
    Some(match switch(text)? {
        (true, line) => Says::Off(line),
        (false, _) if only_usual(text) => Says::On,
        (false, _) => Says::PerhapsOn,
    })
}

/// Why Claude Code would go on as if the file was not there.
fn refused(text: &str) -> Option<Why> {
    // (This way of reading has no limit for the depth, so nothing can hide behind one.)
    if let Err(e) = serde_json::from_str::<IgnoredAny>(text) {
        // Another form of UTF-16 is read as text with one of these beside each letter.
        if text.contains('\0') {
            return why("it is not saved as UTF-8 text".into(), "save it as UTF-8".into());
        }
        return match extra(text) {
            Some((true, line)) => why(format!("line {line} has a comment"), format!("remove the comments in it (line {line})")),
            Some((false, line)) => why(format!("line {line} has a comma too many"), format!("remove the last comma in line {line}")),
            None => why(format!("line {} is not valid JSON", e.line()), format!("repair line {}", e.line())),
        };
    }
    let doc = serde_json::from_str::<Value>(text).ok()?;
    let at = |path: &[Seg]| jsonedit::line(text, path).map_or(String::new(), |n| format!(" (line {n})"));
    let wrong = |path: &[&str]| {
        let name = path.last().copied().unwrap_or_default();
        why(format!("\"{name}\" has a value it does not accept"), format!("repair \"{name}\"{}", at(&path.iter().map(|k| Seg::Key(k)).collect::<Vec<_>>())))
    };
    if let Some((path, _)) = KINDS.iter().find(|(path, fits)| path.iter().try_fold(&doc, |v, key| v.get(key)).is_some_and(|v| !fits(v))) {
        return wrong(path);
    }
    DECIDE.into_iter().find_map(|event| {
        let entries = match doc["hooks"].get(event)? {
            Value::Array(entries) => entries,
            Value::Null => return None,
            _ => return wrong(&["hooks", event]),
        };
        let (n, what) = entries.iter().enumerate().find_map(|(n, entry)| Some((n, damaged(entry)?)))?;
        why(
            format!("a hook under \"{event}\" is damaged"),
            format!("repair or remove entry {} under \"{event}\"{}: {what}", n + 1, at(&[Seg::Key("hooks"), Seg::Key(event), Seg::Idx(n)])),
        )
    })
}

/// What is wrong with an entry under one of the events that [`DECIDE`].
fn damaged(entry: &Value) -> Option<String> {
    let Some(entry) = entry.as_object() else { return Some("it is no group of hooks".into()) };
    if entry.get("matcher").is_some_and(|m| !m.is_string()) {
        return Some("its \"matcher\" is not text".into());
    }
    let Some(hooks) = entry.get("hooks").and_then(Value::as_array) else { return Some("its list \"hooks\" is missing".into()) };
    hooks.iter().find_map(|hook| {
        let Some((_, needs)) = HOOKS.iter().find(|(kind, _)| hook["type"] == *kind) else {
            return Some("a hook in it has no \"type\" that Claude Code knows".into());
        };
        if let Some(name) = needs.iter().find(|name| !hook[**name].is_string()) {
            return Some(format!("a hook in it has no \"{name}\""));
        }
        let more: [(&str, Fits); 4] = [("timeout", |v| v.as_f64().is_some_and(|n| n > 0.0)), ("args", texts), ("async", Value::is_boolean), ("onFailure", Value::is_string)];
        let (name, _) = more.into_iter().find(|(name, fits)| hook.get(name).is_some_and(|v| !fits(v)))?;
        Some(format!("\"{name}\" of a hook in it has a wrong value"))
    })
}

/// Whether a variable is switched on, as Claude Code reads it.
fn on(value: &Value) -> bool {
    let text = value.as_str().map_or_else(|| value.to_string(), str::to_string);
    matches!(text.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// The switch in a text that is valid JSON, and its line. Of a name that is there twice the last
/// one counts.
fn switch(text: &str) -> Option<(bool, usize)> {
    let (_, at, value) = members(text).into_iter().rfind(|(name, ..)| name == SWITCH)?;
    let off = match value {
        "true" => true,
        "false" => false,
        _ => return None,
    };
    Some((off, 1 + text[..at].matches('\n').count()))
}

/// Whether a file holds only settings of which this knows all values Claude Code accepts: those it
/// writes into a project's local file itself, and what people often add. Beside anything else a
/// wrong value could make it pass over the file, and over the "false" in it.
fn only_usual(text: &str) -> bool {
    serde_json::from_str::<Value>(text).ok().and_then(|doc| doc.as_object().cloned()).is_some_and(|all| {
        all.iter().all(|(name, v)| match name.as_str() {
            SWITCH | "includeCoAuthoredBy" | "alwaysThinkingEnabled" => v.is_boolean(),
            "enableAllProjectMcpServers" => v.is_boolean() || v.is_null(),
            "model" | "outputStyle" | "$schema" => v.is_string(),
            "env" => v.is_object(),
            "enabledPlugins" => v.as_object().is_some_and(|all| all.values().all(Value::is_boolean)),
            "statusLine" => v["type"] == "command" && v["command"].is_string(),
            // Only a hook for one of the events that decide can spoil the file.
            "hooks" => DECIDE.iter().all(|event| v.get(event).is_none_or(|list| list.is_null() || list.as_array().is_some_and(Vec::is_empty))),
            "enabledMcpjsonServers" | "disabledMcpjsonServers" => texts(v),
            "permissions" => v.as_object().is_some_and(|p| p.iter().all(|(name, v)| match name.as_str() {
                "allow" | "ask" | "deny" | "additionalDirectories" => texts(v),
                "defaultMode" => MODES.iter().any(|word| v == word),
                _ => false,
            })),
            _ => false,
        })
    })
}

/// The first thing in a text that some programs allow in JSON and Claude Code does not: a comment
/// (true) or a comma after the last item of a list (false), and its line.
fn extra(text: &str) -> Option<(bool, usize)> {
    let s = text.as_bytes();
    let line = |at: usize| 1 + s[..at].iter().filter(|b| **b == b'\n').count();
    let (mut i, mut comma) = (0, None);
    while i < s.len() {
        match s[i] {
            b'"' => {
                i = string_end(s, i);
                comma = None;
            }
            b'/' => return Some((true, line(i))),
            b',' => comma = Some(i),
            b'}' | b']' if comma.is_some() => return comma.map(|at| (false, line(at))),
            b if b.is_ascii_whitespace() => {}
            _ => comma = None,
        }
        i += 1;
    }
    None
}

/// Where the text that begins with the quote at `i` ends: at its other quote.
fn string_end(s: &[u8], i: usize) -> usize {
    let mut i = i + 1;
    while i < s.len() && s[i] != b'"' {
        i += if s[i] == b'\\' { 2 } else { 1 };
    }
    i
}

/// The members of the outermost object of a text that is known to be valid JSON, in their order:
/// the name, where it begins, and the text of the value.
pub fn members(text: &str) -> Vec<(String, usize, &str)> {
    let s = text.as_bytes();
    let (mut out, mut depth, mut i) = (vec![], 0, 0);
    let (mut name, mut value) = (None, None);
    while i < s.len() {
        match s[i] {
            b'"' => {
                let start = i;
                i = string_end(s, i);
                if depth == 1 && name.is_none() {
                    // (A name that is no proper Unicode is still a name: the next text is not one.)
                    let read = text.get(start..=i).and_then(|t| serde_json::from_str::<String>(t).ok());
                    name = Some((read.unwrap_or_default(), start));
                }
            }
            b':' if depth == 1 && value.is_none() => value = Some(i + 1),
            b'{' | b'[' => depth += 1,
            end @ (b',' | b'}' | b']') => {
                if depth == 1 {
                    if let (Some((name, at)), Some(from)) = (name.take(), value.take()) {
                        out.push((name, at, text.get(from..i).unwrap_or_default().trim()));
                    }
                }
                if end != b',' {
                    depth -= 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A person's file with a check in it that stands for AgentWarden's, and `more` beside it.
    fn own(more: Value) -> String {
        let mut doc = json!({ "hooks": { "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "guard", "args": ["x"], "timeout": 150 }] }] } });
        doc.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        serde_json::to_string_pretty(&doc).unwrap()
    }

    /// The same with another program's entry behind it.
    fn beside(event: &str, entry: Value) -> String {
        let mut doc: Value = serde_json::from_str(&own(json!({}))).unwrap();
        match doc["hooks"].get_mut(event) {
            Some(list) => list.as_array_mut().unwrap().push(entry),
            None => doc["hooks"][event] = json!([entry]),
        }
        serde_json::to_string_pretty(&doc).unwrap()
    }

    fn hook(more: Value) -> Value {
        let mut hook = json!({ "type": "command", "command": "other" });
        hook.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        json!({ "matcher": "Bash", "hooks": [hook] })
    }

    /// Each of these was tried: Claude Code 2.1.337 ran the hooks of the file.
    #[test]
    fn a_file_claude_code_accepts_is_not_called_damaged() {
        let rich = {
            let mut doc: Value = serde_json::from_str(&own(json!({
                "$schema": "https://json.schemastore.org/claude-code-settings.json", "model": "opus", "cleanupPeriodDays": 30, "includeCoAuthoredBy": false,
                "disableAllHooks": false, "somethingNew": { "a": [1] }, "statusLine": { "type": "command", "command": "other" }, "enabledPlugins": { "a@b": false },
                "permissions": { "allow": ["Bash(npm run test:*)", "Read(~/x)"], "deny": ["WebFetch"], "ask": [], "additionalDirectories": ["C:/x"], "defaultMode": "acceptEdits" },
                "env": { "A": "1", "B": 2, "CLAUDE_CODE_SIMPLE": "0", "CLAUDE_CODE_SAFE_MODE": "" },
            })))
            .unwrap();
            let hooks = doc["hooks"].as_object_mut().unwrap();
            hooks["PreToolUse"].as_array_mut().unwrap().extend([
                json!({ "matcher": "Nothing|Else", "hooks": [{ "type": "command", "command": "other", "timeout": 5, "mine": 1 }, { "type": "command", "command": "" }] }),
                json!({ "hooks": [] }),
            ]);
            hooks.insert("Stop".into(), json!([{ "hooks": [{ "type": "command", "command": "other", "timeout": 10 }] }]));
            hooks.insert("Notification".into(), json!([{ "matcher": ["a"], "hooks": "x" }]));
            hooks.insert("SomethingNew".into(), json!([{ "a": 1 }]));
            hooks.insert("PermissionRequest".into(), Value::Null);
            serde_json::to_string_pretty(&doc).unwrap()
        };
        let accepted = [
            rich.clone(),
            own(json!({})),
            own(json!({ "permissions": { "allow": [5], "mine": 5 } })),
            own(json!({ "env": { "A": {} } })),
            own(json!({ "env": { "CLAUDE_CODE_SIMPLE": "2" } })),
            own(json!({ "env": { "CLAUDE_CODE_SAFE_MODE": "false" } })),
            own(json!({ "model": "" })),
            beside("PreToolUse", json!({ "matcher": "(Bash", "hooks": [{ "type": "command", "command": "other" }] })),
            beside("PreToolUse", json!({ "matcher": "", "hooks": [{ "type": "prompt", "prompt": "ok?" }, { "type": "agent", "prompt": "ok?" }] })),
            beside("PreToolUse", json!({ "hooks": [{ "type": "http", "url": "http://127.0.0.1:9/x" }, { "type": "mcp_tool", "server": "a", "tool": "b" }] })),
            beside("PreToolUse", hook(json!({ "timeout": 1.5, "onFailure": "block" }))),
            beside("SessionStart", json!({ "matcher": ["startup"], "hooks": [{ "type": "command", "command": "other" }] })),
            beside("PostToolUse", json!({ "matcher": "Bash", "hooks": [{ "command": "x" }] })),
            beside("Stop", json!({ "matcher": "x" })),
            beside("Stop", json!({ "hooks": [{ "type": "command" }, { "type": "prompt" }] })),
            own(json!({})).replacen("\"PreToolUse\"", "\"PermissionRequest\": [], \"Stop\": {}, \"PreToolUse\"", 1),
        ];
        for text in accepted {
            assert_eq!(silent(&text), None, "{text}");
        }
        // Saved by another program: as UTF-16, with a mark in front, or with a letter in an old code page.
        let utf16 = |to_bytes: fn(u16) -> [u8; 2]| [0xFEFF].into_iter().chain(rich.encode_utf16()).flat_map(to_bytes).collect::<Vec<u8>>();
        let marked = "\u{feff}".to_string() + &rich.replace('\n', "\r\n");
        let ansi = [b"{ \"a\": \"B\xFCro\", ", &rich.as_bytes()[1..]].concat();
        for bytes in [utf16(u16::to_le_bytes), marked.into_bytes(), ansi] {
            assert_eq!(silent(&text(bytes)), None);
        }
        // UTF-16 in the other byte order, or without the mark, it cannot read.
        for bytes in [utf16(u16::to_be_bytes), utf16(u16::to_le_bytes)[2..].to_vec()] {
            assert_eq!(silent(&text(bytes)), Some(Why { what: "it ignores its settings file, because it is not saved as UTF-8 text".into(), todo: "save it as UTF-8".into() }));
        }
    }

    /// And with each of these it ran none of them.
    #[test]
    fn a_file_claude_code_refuses_is_named_with_the_place_and_what_to_do() {
        let text = own(json!({ "model": "opus" }));
        let said = |text: &str| silent(text).map(|why| (why.what, why.todo));
        let refused = |what: &str, todo: &str| Some((format!("it ignores its settings file, because {what}"), todo.to_string()));
        assert_eq!(said(&text.replacen('{', "{\n  // mine", 1)), refused("line 2 has a comment", "remove the comments in it (line 2)"));
        assert_eq!(said(&text.replacen("  \"model\"", "  /* \"not this\", */ \"model\"", 1)), refused("line 19 has a comment", "remove the comments in it (line 19)"));
        assert_eq!(said(&text.replace("\"opus\"", "\"opus\",")), refused("line 19 has a comma too many", "remove the last comma in line 19"));
        assert_eq!(said(&text.replacen("\"x\"", "\"//x\",\n\n", 1)), refused("line 8 has a comma too many", "remove the last comma in line 8"));
        assert_eq!(said(&text.replacen("\"matcher\"", "\"mat\tcher\"", 1)), refused("line 15 is not valid JSON", "repair line 15"));
        assert_eq!(said(&own(json!({ "permissions": [] }))), refused("\"permissions\" has a value it does not accept", "repair \"permissions\" (line 19)"));
        assert_eq!(said(&own(json!({ "permissions": { "allow": "Bash" } }))), refused("\"allow\" has a value it does not accept", "repair \"allow\" (line 20)"));

        // Another program's entry beside AgentWarden's.
        let entry = |event: &str, what: &str| refused(&format!("a hook under \"{event}\" is damaged"), what);
        assert_eq!(said(&beside("PreToolUse", json!({ "matcher": ["Bash"], "hooks": [] }))), entry("PreToolUse", "repair or remove entry 2 under \"PreToolUse\" (line 17): its \"matcher\" is not text"));
        assert_eq!(said(&beside("PermissionRequest", json!({ "matcher": "Bash" }))), entry("PermissionRequest", "repair or remove entry 1 under \"PermissionRequest\" (line 4): its list \"hooks\" is missing"));
        assert_eq!(said(&beside("PreSkillShellCommand", json!({ "hooks": [{ "command": "x" }] }))), entry("PreSkillShellCommand", "repair or remove entry 1 under \"PreSkillShellCommand\" (line 4): a hook in it has no \"type\" that Claude Code knows"));
        assert_eq!(said(&beside("PreToolUse", hook(json!({ "timeout": 0 })))), entry("PreToolUse", "repair or remove entry 2 under \"PreToolUse\" (line 17): \"timeout\" of a hook in it has a wrong value"));

        for (what, more) in [
            ("disableAllHooks", json!("true")), ("disableAllHooks", Value::Null), ("env", json!([])), ("env", Value::Null), ("env", json!("A=1")), ("model", json!(5)), ("model", Value::Null),
            ("permissions", Value::Null), ("cleanupPeriodDays", json!("x")), ("cleanupPeriodDays", json!(0)), ("cleanupPeriodDays", json!(1.5)), ("cleanupPeriodDays", json!(-1)), ("statusLine", json!("x")),
            ("includeCoAuthoredBy", json!("no")), ("alwaysThinkingEnabled", json!("yes")), ("outputStyle", json!(5)), ("enabledPlugins", json!(["a"])), ("enableAllProjectMcpServers", json!("yes")), ("apiKeyHelper", json!(5)),
        ] {
            assert!(said(&own(json!({ what: more }))).is_some_and(|(_, todo)| todo == format!("repair \"{what}\" (line {})", if what < "hooks" { 2 } else { 19 })), "{what}: {more}");
        }
        for (what, more) in [("allow", Value::Null), ("deny", json!("Bash")), ("ask", json!("Bash")), ("additionalDirectories", json!("C:/x")), ("additionalDirectories", json!([5]))] {
            assert!(said(&own(json!({ "permissions": { what: more } }))).is_some(), "{what}: {more}");
        }
        for entry in [
            Value::Null, json!("x"), json!({ "matcher": null, "hooks": [] }), json!({ "matcher": 5, "hooks": [] }), json!({ "matcher": "Bash", "hooks": {} }), json!({ "hooks": ["other"] }), json!({ "hooks": [{ "type": "new", "command": "x" }] }),
            json!({ "hooks": [{ "type": "command" }] }), json!({ "hooks": [{ "type": "command", "command": ["x"] }] }), json!({ "hooks": [{ "type": "prompt" }] }), json!({ "hooks": [{ "type": "agent" }] }), json!({ "hooks": [{ "type": "http", "url": 5 }] }),
            json!({ "hooks": [{ "type": "mcp_tool", "tool": "b" }] }), json!({ "hooks": [{ "type": "mcp_tool", "server": "a" }] }), hook(json!({ "timeout": "30" })), hook(json!({ "timeout": null })), hook(json!({ "timeout": -5 })), hook(json!({ "args": "x" })),
            hook(json!({ "args": ["a", 5] })), hook(json!({ "args": null })), hook(json!({ "async": "yes" })), hook(json!({ "async": null })), hook(json!({ "onFailure": 5 })),
        ] {
            assert!(said(&beside("PreToolUse", entry.clone())).is_some(), "{entry}");
        }
        for list in ["{}", "\"x\""] {
            let text = own(json!({})).replacen("\"PreToolUse\"", &format!("\"PermissionRequest\": {list}, \"PreToolUse\""), 1);
            assert_eq!(said(&text), refused("\"PermissionRequest\" has a value it does not accept", "repair \"PermissionRequest\" (line 3)"));
        }
    }

    #[test]
    fn the_persons_own_switches_are_named() {
        let said = |text: &str| silent(text).map(|why| (why.what, why.todo));
        let off = |todo: &str| Some(("its own settings switch all checks off".to_string(), todo.to_string()));
        assert_eq!(said("{\n  \"disableAllHooks\": true\n}"), off("remove \"disableAllHooks\" (line 2), or set it to false"));
        // The last one counts, however its name is written.
        assert_eq!(said("{\n  \"disableAllHooks\": false,\n  \"disable\\u0041llHooks\": true\n}"), off("remove \"disableAllHooks\" (line 3), or set it to false"));
        assert_eq!(said("{ \"disableAllHooks\": true, \"disableAllHooks\": false }"), None);
        for value in [json!("1"), json!("true"), json!("TRUE"), json!("yes"), json!("on"), json!(" 1 "), json!(1), json!(true)] {
            for name in BARE {
                let text = serde_json::to_string_pretty(&json!({ "env": { "A": "1", name: value } })).unwrap();
                assert_eq!(said(&text), Some((format!("\"{name}\" in its settings switches all checks off"), format!("remove \"{name}\" (line 4)"))), "{value}");
            }
        }
    }

    #[test]
    fn a_projects_file_counts_as_claude_code_takes_it() {
        let off = |line| Some(Says::Off(line));
        assert_eq!(says("{ \"disableAllHooks\": true }"), off(1));
        assert_eq!(says("{\r\n  \"hooks\": { \"disableAllHooks\": false },\r\n  \"a\": [\"disableAllHooks\", \"}\"],\r\n  \"disableAllHooks\"\r\n  : true\r\n}"), off(4));
        assert_eq!(says("{ \"disable\\u0041llHooks\": true }"), off(1));
        assert_eq!(says("{ \"disableAllHooks\": false, \"disableAllHooks\": true }"), off(1));
        // Beside these it takes the file, too. A project could hide its switch behind them.
        for beside in ["\"hooks\": []", "\"hooks\": null", "\"hooks\": true", "\"hooks\": \"x\"", "\"hooks\": 5", "\"hooks\": {}", "\"hooks\": { \"PreToolUse\": null }", "\"enableAllProjectMcpServers\": null"] {
            assert_eq!(says(&format!("{{\n{beside},\n\"disableAllHooks\": true }}")), off(3), "{beside}");
            assert_eq!(says(&format!("{{ \"disableAllHooks\": true,\n{beside} }}")), off(1), "{beside}");
        }
        // Written so that a reader stumbles, and Claude Code does not.
        assert_eq!(says("{ \"disableAllHooks\": true, \"\\ud800\": \"disableAllHooks\" }"), off(1));
        assert_eq!(says(&format!("{{ \"a\": {}{}, \"disableAllHooks\": true }}", "[".repeat(5000), "]".repeat(5000))), off(1));
        // In these it takes nothing, or not the whole file.
        for text in [
            "", "x", "[\"disableAllHooks\", true]", "{ \"disableAllHooks\": \"true\" }", "{ \"disableAllHooks\": 1 }", "{ \"disableAllHooks\": null }", "{ \"hooks\": { \"disableAllHooks\": true } }", "{ \"disableAllHooks\": true, }",
            "{ // no\n \"disableAllHooks\": true }", "{ \"disableAllHooks\": true, \"permissions\": [] }", "{ \"disableAllHooks\": true, \"disableAllHooks\": false }", "\u{a0}{ \"disableAllHooks\": true }", "{ \"__proto__\": { \"disableAllHooks\": true } }",
            "{ \"disableAllHooks\": true, \"hooks\": { \"PreToolUse\": [{ \"matcher\": [\"Bash\"], \"hooks\": [] }] } }",
        ] {
            assert!(!matches!(says(text), Some(Says::Off(_))), "{text}");
        }
        // A "false" is sure only beside what this knows: with a wrong value next to it the whole
        // file does not count, and the project's other file does.
        let on = r#"{ "permissions": { "allow": ["Bash(ls:*)", "("], "deny": [], "ask": ["WebFetch"], "additionalDirectories": ["C:/x"], "defaultMode": "acceptEdits" }, "enabledMcpjsonServers": ["a"], "disabledMcpjsonServers": [], "enableAllProjectMcpServers": false, "model": "opus", "env": { "A": "1", "B": null }, "includeCoAuthoredBy": false, "alwaysThinkingEnabled": true, "outputStyle": "x", "disableAllHooks": false }"#;
        assert_eq!(says(on), Some(Says::On));
        // What Claude Code writes there itself (a plugin for this project), and what people add.
        for beside in [
            "\"enabledPlugins\": { \"notes@team\": true, \"b@team\": false }", "\"$schema\": \"https://json.schemastore.org/claude-code-settings.json\"", "\"statusLine\": { \"type\": \"command\", \"command\": \"x\", \"padding\": 0 }",
            "\"enableAllProjectMcpServers\": null", "\"hooks\": {}", "\"hooks\": []", "\"hooks\": { \"PreToolUse\": null, \"PermissionRequest\": [], \"Stop\": [{ \"hooks\": [{ \"type\": \"command\", \"command\": \"x\" }] }], \"Notification\": 5 }",
        ] {
            assert_eq!(says(&format!("{{ \"disableAllHooks\": false, {beside} }}")), Some(Says::On), "{beside}");
        }
        for beside in ["\"permissions\": []", "\"permissions\": { \"allow\": \"Bash\" }", "\"enabledPlugins\": []", "\"statusLine\": \"x\"", "\"hooks\": { \"PreToolUse\": [{ \"matcher\": 5, \"hooks\": [] }] }"] {
            assert_eq!(says(&format!("{{ \"disableAllHooks\": false, {beside} }}")), None, "{beside}");
        }
        for beside in ["\"effortLevel\": \"high\"", "\"enabledPlugins\": { \"a@b\": 5 }", "\"statusLine\": { \"type\": \"new\" }", "\"permissions\": { \"defaultMode\": \"explode\" }", "\"theme\": 5", "\"hooks\": { \"PreToolUse\": [{ \"hooks\": [{ \"type\": \"command\", \"command\": \"x\", \"onFailure\": \"explode\" }] }] }"] {
            assert_eq!(says(&format!("{{ \"disableAllHooks\": false, {beside} }}")), Some(Says::PerhapsOn), "{beside}");
        }
    }
}
