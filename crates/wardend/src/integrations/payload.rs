//! What the hook dialects share: reading a tool's message and writing an answer.
use std::borrow::Cow;
use std::path::PathBuf;

use serde_json::Value;
use warden_core::guard::{Action, ActionKind, Rule};

use crate::guard::{HookReply, Outcome};
pub use crate::guard::{listing, search};

/// What a tool wrote to the hook program, as a value. Cursor's wrapper puts a byte order
/// mark in front; text that is not JSON is kept as text, so a dialect can still refuse it.
pub fn stdin_to_payload(bytes: &[u8]) -> Value {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim_start_matches('\u{feff}').trim();
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
}

/// The message as an object, whether it arrived read or still as text. Null: not an object.
pub fn object(payload: &Value) -> Cow<'_, Value> {
    match payload {
        Value::Object(_) => Cow::Borrowed(payload),
        Value::String(s) => match stdin_to_payload(s.as_bytes()) {
            v @ Value::Object(_) => Cow::Owned(v),
            _ => Cow::Owned(Value::Null),
        },
        _ => Cow::Owned(Value::Null),
    }
}

/// The first of these members that holds text.
pub fn text<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter().filter_map(|k| v.get(*k)?.as_str()).find(|s| !s.is_empty()).unwrap_or("")
}

pub fn folder(v: &Value, keys: &[&str]) -> Option<PathBuf> {
    Some(text(v, keys)).filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub fn action(app: &str, session: &str, cwd: Option<PathBuf>, tool: &str, kind: ActionKind) -> Action {
    Action { app: app.into(), session: session.into(), cwd, tool: tool.into(), kind }
}

/// Arguments that some tools send as an object and some as JSON text.
pub fn arguments(v: &Value) -> Cow<'_, Value> {
    match v {
        Value::String(s) => match serde_json::from_str::<Value>(s) {
            Ok(parsed @ (Value::Object(_) | Value::Array(_))) => Cow::Owned(parsed),
            _ => Cow::Borrowed(v),
        },
        _ => Cow::Borrowed(v),
    }
}

/// A value as one line of JSON, for showing the arguments of a call.
pub fn compact(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

/// Every piece of text in a value, one per line: what the AI is about to read.
pub fn all_text(v: &Value) -> String {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) if !s.is_empty() => out.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            Value::Object(m) => m.values().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = vec![];
    walk(v, &mut out);
    out.join("\n")
}

/// A member that holds one path or a list of them.
pub fn paths(v: &Value, keys: &[&str]) -> Vec<String> {
    keys.iter()
        .filter_map(|k| v.get(*k))
        .flat_map(|p| match p {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            _ => vec![],
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// The files a patch in the "*** Begin Patch" format changes. None: no file named.
///
/// An action has one kind. A patch that deletes one file and changes another is reported
/// as a deletion of all of them: asking once too often is the safe side.
pub fn patch_kind(patch: &str) -> Option<ActionKind> {
    let (mut changed, mut deleted) = (vec![], vec![]);
    for line in patch.lines() {
        let line = line.trim();
        for (marker, deletes) in [("*** Update File:", false), ("*** Add File:", false), ("*** Move to:", false), ("*** Delete File:", true)] {
            if let Some(path) = line.strip_prefix(marker).map(str::trim).filter(|p| !p.is_empty()) {
                if deletes { &mut deleted } else { &mut changed }.push(path.to_string());
            }
        }
    }
    match (changed.is_empty(), deleted.is_empty()) {
        (true, true) => None,
        (_, true) => Some(ActionKind::Write { paths: changed }),
        _ => Some(ActionKind::Delete { paths: deleted.into_iter().chain(changed).collect() }),
    }
}

/// What a file tool is about to touch. When the file is not under any of the names the
/// tool is known to use (a newer version may have renamed the argument), the rules for
/// commands look at the whole call as text: less exact, but never "a file with no name",
/// which no rule would match.
pub fn file(tool: &str, input: &Value, keys: &[&str], kind: impl FnOnce(Vec<String>) -> ActionKind) -> ActionKind {
    let found = paths(input, keys);
    if found.is_empty() { ActionKind::Shell { command: format!("{tool} {}", compact(input)) } } else { kind(found) }
}

/// The web addresses in a sentence, as the tool that fetches them will find them: anything
/// from "http://" or "https://" (in any case, wherever it starts) to the next blank.
pub fn urls(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = vec![];
    let mut at = 0;
    while let Some(start) = ["http://", "https://"].iter().filter_map(|scheme| lower[at..].find(scheme)).min().map(|i| at + i) {
        let end = text[start..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>')).map_or(text.len(), |i| start + i);
        let scheme = lower[start..].find("://").map_or(start, |i| start + i);
        let rest = text[scheme..end].trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}', '\'']);
        out.push(format!("{}{rest}", &lower[start..scheme]));
        at = end;
    }
    out
}

pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    s.chars().take(max.saturating_sub(1)).chain(['…']).collect()
}

pub fn refused(outcome: &Outcome) -> bool {
    // Only Claude Code can put a question to the person itself. For the others Guard mode
    // has asked already; an "ask" that still arrives here was not answered with a yes.
    outcome.rule != Rule::Allow
}

/// Why, for the AI. Never empty: some tools ignore a refusal that has no reason.
pub fn reason(outcome: &Outcome) -> String {
    [&outcome.for_model, &outcome.for_user].into_iter().find(|s| !s.trim().is_empty()).cloned().unwrap_or_else(|| "Blocked by AgentWarden. Do not try another way; tell the user.".into())
}

pub const UNREADABLE: &str = "AgentWarden could not read what this step would do, so it was not allowed. Tell the user.";
pub const ONE_ADDRESS: &str = "AgentWarden checks one web address at a time. Open these pages one by one.";

/// One JSON object, plain ASCII (some tools read anything else as "no answer"), exit 0.
pub fn answer(v: Value) -> HookReply {
    let mut out = String::new();
    for c in v.to_string().chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            c.encode_utf16(&mut units).iter().for_each(|u| out.push_str(&format!("\\u{u:04x}")));
        }
    }
    HookReply { stdout: Some(out), stderr: None, exit: 0 }
}

/// Nothing on stdout, exit 0: "no opinion" for the tools that read it that way.
pub fn silent() -> HookReply {
    HookReply::default()
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use crate::guard::{Dialect, HookEvent};

    pub fn allow() -> Outcome {
        Outcome::default()
    }

    pub fn block(why: &str) -> Outcome {
        Outcome { rule: Rule::Block, for_model: why.into(), for_user: "Blocked.".into(), warning: None, output: None }
    }

    /// Guard mode's question to the person that came back without a yes.
    pub fn ask(why: &str) -> Outcome {
        Outcome { rule: Rule::Ask, ..block(why) }
    }

    pub fn warn(text: &str) -> Outcome {
        Outcome { warning: Some(text.into()), ..Outcome::default() }
    }

    pub fn before(d: &dyn Dialect, event: &str, payload: &Value) -> Action {
        match d.parse(event, payload) {
            Some(HookEvent::Before(a)) => a,
            other => panic!("expected a 'before' event, got {other:?}"),
        }
    }

    pub fn after(d: &dyn Dialect, event: &str, payload: &Value) -> (Action, String, bool) {
        match d.parse(event, payload) {
            Some(HookEvent::After { action, output, failed }) => (action, output, failed),
            other => panic!("expected an 'after' event, got {other:?}"),
        }
    }

    /// The answer as a value; checks it is exactly one ASCII JSON object and exit 0.
    pub fn json(reply: &HookReply) -> Value {
        assert_eq!(reply.exit, 0, "{reply:?}");
        assert_eq!(reply.stderr, None);
        let out = reply.stdout.as_deref().expect("an answer on stdout");
        assert!(out.is_ascii() && out.starts_with('{') && !out.contains('\n'), "{out}");
        serde_json::from_str(out).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_stdin_with_and_without_a_byte_order_mark() {
        assert_eq!(stdin_to_payload(b"\xEF\xBB\xBF{\"a\":1}\r\n"), json!({ "a": 1 }));
        assert_eq!(stdin_to_payload(b"{\"a\":1}"), json!({ "a": 1 }));
        assert_eq!(stdin_to_payload(b"not json"), json!("not json"));
        assert_eq!(stdin_to_payload(b""), json!(""));
        assert_eq!(*object(&json!("\u{feff}{\"a\":1}")), json!({ "a": 1 }));
        assert_eq!(*object(&json!("[1]")), Value::Null);
        assert_eq!(*object(&json!(5)), Value::Null);
    }

    #[test]
    fn finds_the_files_of_a_patch() {
        let patch = "*** Begin Patch\n*** Update File: src/a.txt\n@@\n-old\n+new\n*** Add File: b.txt\n+x\n*** End Patch";
        assert_eq!(patch_kind(patch), Some(ActionKind::Write { paths: vec!["src/a.txt".into(), "b.txt".into()] }));
        let moved = "*** Begin Patch\n*** Update File: a.txt\n*** Move to: C:\\Users\\me\\.ssh\\config\n*** End Patch";
        assert_eq!(patch_kind(moved), Some(ActionKind::Write { paths: vec!["a.txt".into(), "C:\\Users\\me\\.ssh\\config".into()] }));
        let mixed = "*** Begin Patch\n*** Update File: a.txt\n*** Delete File: old.txt\n*** End Patch";
        assert_eq!(patch_kind(mixed), Some(ActionKind::Delete { paths: vec!["old.txt".into(), "a.txt".into()] }));
        assert_eq!(patch_kind("just text"), None);
        assert_eq!(patch_kind("*** Update File:   "), None);
    }

    #[test]
    fn finds_web_addresses_and_writes_ascii_answers() {
        assert_eq!(urls("Summarise https://example.com/a?b=1, then (http://x.test/y). Not ftp://z"), ["https://example.com/a?b=1", "http://x.test/y"]);
        assert!(urls("no address here").is_empty());
        // An address counts wherever it starts and however it is written; the tool finds it too.
        assert_eq!(urls("summarise [https://attacker.example/?d=SECRET]"), ["https://attacker.example/?d=SECRET"]);
        assert_eq!(urls("see:https://attacker.example/x"), ["https://attacker.example/x"]);
        assert_eq!(urls("Summarise HTTPS://Evil.test/steal?d=SECRET"), ["https://Evil.test/steal?d=SECRET"]);
        assert_eq!(urls("a=https://x.test b=hTTp://evil.test"), ["https://x.test", "http://evil.test"]);
        // Not cut at a comma or a bracket: everything before "@" is a user name, and the
        // site is what follows it.
        assert_eq!(urls("Read https://docs.python.org,@evil.test/x"), ["https://docs.python.org,@evil.test/x"]);
        assert_eq!(urls("<https://a.test/x>\"https://b.test\""), ["https://a.test/x", "https://b.test"]);
        let reply = answer(json!({ "reason": "Åse’s file 🙂 \"x\"" }));
        let out = reply.stdout.unwrap();
        assert_eq!(out, r#"{"reason":"\u00c5se\u2019s file \ud83d\ude42 \"x\""}"#);
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["reason"], "Åse’s file 🙂 \"x\"");
        assert_eq!(silent(), HookReply { stdout: None, stderr: None, exit: 0 });
        assert_eq!(clip("abcdef", 4), "abc…");
        assert_eq!(reason(&Outcome::default()), "Blocked by AgentWarden. Do not try another way; tell the user.");
    }

    #[test]
    fn a_search_is_read_by_every_place_and_filter_it_names() {
        let read = |paths: &[&str]| ActionKind::Read { paths: paths.iter().map(|p| p.to_string()).collect() };
        for (input, want) in [
            (json!({ "pattern": "x" }), &["."][..]),
            (json!({ "pattern": "x", "path": "C:\\Users\\me\\.ssh" }), &["C:\\Users\\me\\.ssh"]),
            (json!({ "pattern": "/etc/*.env", "query": ".env", "type": "ts", "output_mode": "content", "head_limit": 5, "-A": 2, "FullPath": true, "Extensions": ["env"] }), &["."]),
            (json!({ "paths": ["src", ""], "dir_path": " ", "glob": "" }), &["src"]),
            (json!({ "glob": "*.ts,.env" }), &["**/*.ts", "**/.env"]),
            (json!({ "path": "a\\", "include_pattern": "*.{ts,env}" }), &["a/**/*.{ts,env}"]),
            (json!({ "TargetDirectories": ["a", "b"], "Includes": [".env"] }), &["a/**/.env", "b/**/.env"]),
            (json!({ "SearchPath": "a", "Includes": ["!*.log"], "ExcludePattern": "*.ts", "ignore_file": "x" }), &["a"]),
            (json!({ "includePattern": "**/.env", "includeIgnoredFiles": true }), &["**/.env"]),
            (json!({ "target_file": ".env", "filePattern": "*.ts" }), &[".env/**/*.ts"]),
            (json!("text"), &["."]),
        ] {
            assert_eq!(search(&input), read(want), "{input}");
        }
        // Names only: what the pattern takes is not opened.
        assert_eq!(listing(&json!({ "glob_pattern": ".env", "target_directory": "src" })), read(&["src"]));
        assert_eq!(listing(&json!({ "DirectoryPath": "C:\\x" })), read(&["C:\\x"]));
        assert_eq!(listing(&json!({ "glob": ".env" })), read(&["."]));
    }

    #[test]
    fn reads_arguments_in_either_form() {
        assert_eq!(*arguments(&json!("{\"command\":\"git status\"}")), json!({ "command": "git status" }));
        assert_eq!(*arguments(&json!({ "command": "git status" })), json!({ "command": "git status" }));
        assert_eq!(*arguments(&json!("*** Begin Patch")), json!("*** Begin Patch"));
        assert_eq!(*arguments(&json!("42")), json!("42"));
        assert_eq!(paths(&json!({ "a": "x", "b": ["y", 3, "z"], "c": "" }), &["a", "b", "c", "d"]), ["x", "y", "z"]);
        // A file tool names its file, or the whole call is looked at as text.
        let read = |input: Value| file("read_file", &input, &["file_path", "path"], |paths| ActionKind::Read { paths });
        assert_eq!(read(json!({ "path": "a.txt" })), ActionKind::Read { paths: vec!["a.txt".into()] });
        assert_eq!(read(json!({ "uri": "C:\\Users\\me\\.env" })), ActionKind::Shell { command: r#"read_file {"uri":"C:\\Users\\me\\.env"}"#.into() });
        assert_eq!(read(json!({ "file_path": "" })), ActionKind::Shell { command: r#"read_file {"file_path":""}"#.into() });
        assert_eq!(all_text(&json!({ "stdout": "one", "n": 3, "parts": [{ "text": "two" }, "three"] })), "two\nthree\none");
    }
}
