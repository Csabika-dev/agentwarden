//! AgentWarden's entries in a tool's own hook settings file (a file that also holds the
//! person's other settings and hooks): adds them, finds them and takes them out again.
//!
//! Two shapes exist, and a file may mix them. Grouped (Claude Code, Codex, Gemini CLI, Grok):
//! `hooks.<Event>` is a list of `{matcher, hooks: [entry]}`. Flat (Cursor, Copilot):
//! `hooks.<event>` is a list of entries. Antigravity keeps the events under a name of our
//! own (`agentwarden.<Event>`) instead of `hooks`.
//!
//! An entry is ours when it starts warden-guard.exe with `hook <this tool's id>`; nothing
//! else is ever changed. Each result is read back and compared before it is accepted.
use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use serde_json::Value;

use super::jsonedit::{self, obj, Seg, J};
use super::shell::handler_program;

pub struct Layout {
    pub id: &'static str,
    /// The member that holds the events: `hooks`, or our own name in Antigravity's file.
    pub root: &'static str,
    /// Members the file must have besides `hooks` (Cursor: `version`).
    pub head: &'static [(&'static str, u64)],
}

pub struct Removed {
    pub text: String,
    /// Nothing is left but what AgentWarden itself put there (the file can go, if
    /// AgentWarden made it).
    pub empty: bool,
}

/// One of our entries: where it is and what it starts.
struct Ours {
    event: String,
    /// Position in `hooks.<event>`.
    index: usize,
    /// In a group that also holds someone else's entry: our position inside the group.
    inner: Option<usize>,
    program: PathBuf,
}

impl Layout {
    fn ours(&self, doc: &Value) -> Vec<Ours> {
        let mut out = vec![];
        let events = doc.get(self.root).and_then(Value::as_object).into_iter().flatten();
        for (event, list) in events {
            for (index, item) in list.as_array().into_iter().flatten().enumerate() {
                let Some(handlers) = item.get("hooks").and_then(Value::as_array) else {
                    out.extend(handler_program(item, self.id).map(|program| Ours { event: event.clone(), index, inner: None, program }));
                    continue;
                };
                let mine: Vec<(usize, PathBuf)> = handlers.iter().enumerate().filter_map(|(i, h)| Some((i, handler_program(h, self.id)?))).collect();
                let whole_group = mine.len() == handlers.len();
                out.extend(mine.into_iter().map(|(i, program)| Ours { event: event.clone(), index, inner: (!whole_group).then_some(i), program }));
            }
        }
        out
    }

    /// The events that have an entry of ours, with the program each starts.
    pub fn found(&self, doc: &Value) -> Vec<(String, PathBuf)> {
        self.ours(doc).into_iter().map(|o| (o.event, o.program)).collect()
    }

    /// The document without our entries and without what only we put there, for comparing.
    fn rest(&self, doc: &Value) -> Value {
        let mut doc = doc.clone();
        for o in self.ours(&doc).iter().rev() {
            let list = &mut doc[self.root][&o.event];
            match o.inner {
                Some(i) => drop(list[o.index]["hooks"].as_array_mut().map(|h| h.remove(i))),
                None => drop(list.as_array_mut().map(|l| l.remove(o.index))),
            }
        }
        if let Some(root) = doc.as_object_mut() {
            if let Some(hooks) = root.get_mut(self.root).and_then(Value::as_object_mut) {
                hooks.retain(|_, list| list.as_array().is_none_or(|l| !l.is_empty()));
            }
            root.retain(|key, v| !(key == self.root && v.as_object().is_some_and(|h| h.is_empty())) && !self.head.iter().any(|(k, _)| k == key));
        }
        doc
    }

    /// Takes our entries out of the text, except those of the events in `keep`.
    fn strip(&self, text: &str, keep: &BTreeSet<String>) -> Result<String> {
        let mut text = text.to_string();
        let mut touched = BTreeSet::new();
        // One at a time, last first, reading the text again after each change.
        while let Some(o) = self.ours(&jsonedit::value(&text)?).into_iter().rev().find(|o| !keep.contains(&o.event)) {
            let mut path = vec![Seg::Key(self.root), Seg::Key(&o.event), Seg::Idx(o.index)];
            if let Some(i) = o.inner {
                path.extend([Seg::Key("hooks"), Seg::Idx(i)]);
            }
            text = jsonedit::remove(&text, &path)?;
            touched.insert(o.event);
        }
        for event in &touched {
            text = jsonedit::remove_if_empty(&text, &[Seg::Key(self.root), Seg::Key(event)])?;
        }
        if !touched.is_empty() {
            text = jsonedit::remove_if_empty(&text, &[Seg::Key(self.root)])?;
        }
        Ok(text)
    }

    /// The file's text with our entries in it: one per event in `wanted`, at the end of that
    /// event's list. An entry that is already right stays where it is.
    pub fn add(&self, existing: Option<&str>, wanted: &[(&str, J)]) -> Result<String> {
        let head = self.head.iter().map(|(k, v)| (k.to_string(), J::from(*v)));
        let Some(original) = existing.filter(|t| !t.trim().is_empty()) else {
            let events = wanted.iter().map(|(event, entry)| (event.to_string(), J::Arr(vec![entry.clone()]))).collect();
            return Ok(J::Obj(head.chain([(self.root.to_string(), J::Obj(events))]).collect()).file());
        };
        let before = jsonedit::value(original)?;
        ensure!(before.is_object(), "the file does not hold a settings object");
        let all = self.ours(&before);
        let keep: BTreeSet<String> = wanted
            .iter()
            .filter(|(event, entry)| {
                let mut here = all.iter().filter(|o| o.event == *event);
                matches!((here.next(), here.next()), (Some(o), None) if o.inner.is_none() && before[self.root][*event][o.index] == entry.to_value())
            })
            .map(|(event, _)| event.to_string())
            .collect();

        let mut text = self.strip(original, &keep)?;
        for (key, value) in head {
            if jsonedit::value(&text)?.get(&key).is_none() {
                text = jsonedit::set_member(&text, &[], &key, &value)?;
            }
        }
        for (event, entry) in wanted.iter().filter(|(event, _)| !keep.contains(*event)) {
            text = jsonedit::append(&text, &[Seg::Key(self.root), Seg::Key(event)], entry)?;
        }

        let after = jsonedit::value(&text).context("the changed file could not be read back")?;
        ensure!(self.rest(&after) == self.rest(&before), "the change would have altered other settings");
        let now = self.ours(&after);
        ensure!(now.len() == wanted.len() && wanted.iter().all(|(event, _)| now.iter().any(|o| o.event == *event)), "the change did not come out as planned");
        Ok(text)
    }

    /// The file's text without our entries.
    pub fn remove(&self, original: &str) -> Result<Removed> {
        let before = jsonedit::value(original)?;
        let text = self.strip(original, &BTreeSet::new())?;
        let after = jsonedit::value(&text).context("the changed file could not be read back")?;
        ensure!(self.ours(&after).is_empty() && self.rest(&after) == self.rest(&before), "the change would have altered other settings");
        let only_head = after.as_object().is_some_and(|root| root.iter().all(|(k, v)| self.head.iter().any(|(hk, hv)| k == hk && v == hv)));
        let has_comment = text.contains("//") || text.contains("/*");
        Ok(Removed { empty: text != original && only_head && !has_comment, text })
    }
}

/// One `{type: "command", …}` entry, the usual shape.
pub fn command_entry<const N: usize>(command: String, more: [(&str, J); N]) -> J {
    let J::Obj(mut pairs) = obj([("type", "command".into()), ("command", command.into())]) else { unreachable!() };
    pairs.extend(more.into_iter().map(|(k, v)| (k.to_string(), v)));
    J::Obj(pairs)
}

/// A group holding one entry: `{matcher?, hooks: [entry]}`.
pub fn group(matcher: Option<&str>, entry: J) -> J {
    let mut pairs = vec![];
    pairs.extend(matcher.map(|m| ("matcher".to_string(), J::from(m))));
    pairs.push(("hooks".to_string(), J::Arr(vec![entry])));
    J::Obj(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const GROUPED: Layout = Layout { id: "codex", root: "hooks", head: &[] };
    const FLAT: Layout = Layout { id: "cursor", root: "hooks", head: &[("version", 1)] };

    fn entry(id: &str, event: &str, timeout: u64) -> J {
        command_entry(format!(r"C:\AW\warden-guard.exe hook {id} {event}"), [("timeout", timeout.into())])
    }

    fn wanted(timeout: u64) -> Vec<(&'static str, J)> {
        vec![("PreToolUse", group(Some("*"), entry("codex", "PreToolUse", timeout))), ("PostToolUse", group(Some("*"), entry("codex", "PostToolUse", 30)))]
    }

    #[test]
    fn a_new_file_holds_only_our_entries() {
        let text = GROUPED.add(None, &wanted(120)).unwrap();
        assert_eq!(
            jsonedit::value(&text).unwrap(),
            json!({ "hooks": {
                "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": r"C:\AW\warden-guard.exe hook codex PreToolUse", "timeout": 120 }] }],
                "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": r"C:\AW\warden-guard.exe hook codex PostToolUse", "timeout": 30 }] }],
            } })
        );
        assert!(text.find("PreToolUse").unwrap() < text.find("PostToolUse").unwrap(), "events in the order given");
        assert_eq!(GROUPED.add(Some("  \n"), &wanted(120)).unwrap(), text, "an empty file counts as none");
        // Twice is the same as once, and removing leaves nothing worth keeping.
        assert_eq!(GROUPED.add(Some(&text), &wanted(120)).unwrap(), text);
        assert!(GROUPED.remove(&text).unwrap().empty);
        assert_eq!(GROUPED.found(&jsonedit::value(&text).unwrap()).len(), 2);

        let flat = FLAT.add(None, &[("preToolUse", entry("cursor", "preToolUse", 60))]).unwrap();
        assert_eq!(jsonedit::value(&flat).unwrap(), json!({ "version": 1, "hooks": { "preToolUse": [{ "type": "command", "command": r"C:\AW\warden-guard.exe hook cursor preToolUse", "timeout": 60 }] } }));
        let removed = FLAT.remove(&flat).unwrap();
        assert!(removed.empty);
        assert_eq!(jsonedit::value(&removed.text).unwrap(), json!({ "version": 1 }));
    }

    #[test]
    fn the_persons_file_comes_back_byte_for_byte() {
        let files = [
            "{}\n",
            "{\n    \"model\": \"gpt\",\n    \"description\": \"mine\"\n}\n",
            "{\r\n  \"hooks\": {\r\n    \"PreToolUse\": [\r\n      { \"matcher\": \"Bash\", \"hooks\": [ { \"type\": \"command\", \"command\": \"my-lint.exe\" } ] }\r\n    ],\r\n    \"Stop\": [ { \"hooks\": [ { \"type\": \"command\", \"command\": \"beep.exe\" } ] } ]\r\n  }\r\n}\r\n",
            "// my notes\n{\n  \"theme\": \"dark\", // keep me\n  \"hooks\": { /* none yet */ },\n}\n",
        ];
        for original in files {
            let added = GROUPED.add(Some(original), &wanted(120)).unwrap();
            let doc = jsonedit::value(&added).unwrap();
            assert_eq!(GROUPED.found(&doc).len(), 2, "{added}");
            assert_eq!(GROUPED.add(Some(&added), &wanted(120)).unwrap(), added, "twice is the same as once");
            // Ours is the last in each list.
            let pre = doc["hooks"]["PreToolUse"].as_array().unwrap();
            assert!(pre.last().unwrap()["hooks"][0]["command"].as_str().unwrap().contains("warden-guard"));
            // A setting changed (the time limit): the entry is replaced, not doubled.
            let changed = GROUPED.add(Some(&added), &wanted(60)).unwrap();
            let doc = jsonedit::value(&changed).unwrap();
            assert_eq!(GROUPED.found(&doc).len(), 2);
            assert_eq!(doc["hooks"]["PreToolUse"].as_array().unwrap().last().unwrap()["hooks"][0]["timeout"], 60);
            // An event we no longer use is taken out.
            let fewer = GROUPED.add(Some(&changed), &wanted(60)[..1]).unwrap();
            assert_eq!(GROUPED.found(&jsonedit::value(&fewer).unwrap()).len(), 1);

            for text in [&added, &changed, &fewer] {
                let removed = GROUPED.remove(text).unwrap();
                assert_eq!(removed.text, original, "from:\n{text}");
                assert_eq!(removed.empty, original == "{}\n");
            }
        }
    }

    #[test]
    fn removes_only_ours_even_after_the_person_edited_the_file() {
        // The person moved our entry into their own group, added a hook after ours and a new event.
        let edited = r#"{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [
        { "type": "command", "command": "my-lint.exe" },
        { "type": "command", "command": "C:\\AW\\warden-guard.exe hook codex PreToolUse", "timeout": 5 }
      ] },
      { "matcher": "*", "hooks": [ { "type": "command", "command": "C:\\AW\\warden-guard.exe hook codex PreToolUse" } ] },
      { "matcher": "Write", "hooks": [ { "type": "command", "command": "fmt.exe" } ] }
    ],
    "PostToolUse": [ { "hooks": [ { "type": "command", "command": "C:\\OLD\\warden-guard.exe hook codex PostToolUse" } ] } ],
    "Stop": [ { "hooks": [ { "type": "command", "command": "C:\\AW\\warden-guard.exe hook grok Stop" } ] } ]
  }
}
"#;
        let doc = jsonedit::value(edited).unwrap();
        assert_eq!(GROUPED.found(&doc).iter().map(|(e, _)| e.as_str()).collect::<Vec<_>>(), ["PostToolUse", "PreToolUse", "PreToolUse"]);
        let removed = GROUPED.remove(edited).unwrap().text;
        assert_eq!(
            jsonedit::value(&removed).unwrap(),
            json!({ "hooks": {
                "PreToolUse": [
                    { "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-lint.exe" }] },
                    { "matcher": "Write", "hooks": [{ "type": "command", "command": "fmt.exe" }] },
                ],
                "Stop": [{ "hooks": [{ "type": "command", "command": r"C:\AW\warden-guard.exe hook grok Stop" }] }],
            } })
        );
        // Protecting again tidies the two old entries into one, at the end.
        let again = GROUPED.add(Some(edited), &wanted(120)).unwrap();
        let doc = jsonedit::value(&again).unwrap();
        assert_eq!(GROUPED.found(&doc).len(), 2);
        assert_eq!(doc["hooks"]["PreToolUse"].as_array().unwrap().len(), 3);
        assert_eq!(doc["hooks"]["PreToolUse"][0]["hooks"], json!([{ "type": "command", "command": "my-lint.exe" }]));
        // Nothing of ours in it: nothing to do.
        let again = GROUPED.remove(&removed).unwrap();
        assert!(again.text == removed && !again.empty);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_left_alone() {
        for bad in ["{ \"hooks\": ", "not json", "[]", "{\"hooks\": []}", "{\"hooks\": {\"PreToolUse\": {}}}"] {
            assert!(GROUPED.add(Some(bad), &wanted(120)).is_err(), "{bad}");
        }
        assert!(GROUPED.remove("{ \"hooks\": ").is_err());
    }

    #[test]
    fn works_under_a_name_of_its_own_with_both_shapes() {
        const NAMED: Layout = Layout { id: "antigravity", root: "agentwarden", head: &[] };
        let command = |event: &str| format!(r#""C:\AW\warden-guard.exe" hook antigravity {event}"#);
        let wanted = [("PreToolUse", group(Some("*"), command_entry(command("PreToolUse"), [("timeout", 120u64.into())]))), ("SessionStart", command_entry(command("SessionStart"), []))];
        let original = "{\n  \"mine\": {\n    \"PreToolUse\": [ { \"matcher\": \"run_command\", \"hooks\": [ { \"command\": \"audit.exe\" } ] } ]\n  }\n}\n";
        let added = NAMED.add(Some(original), &wanted).unwrap();
        let doc = jsonedit::value(&added).unwrap();
        assert_eq!(doc["mine"], jsonedit::value(original).unwrap()["mine"]);
        assert_eq!(doc["agentwarden"]["SessionStart"][0]["type"], "command");
        assert_eq!(NAMED.found(&doc).len(), 2);
        assert_eq!(NAMED.add(Some(&added), &wanted).unwrap(), added);
        assert_eq!(NAMED.remove(&added).unwrap().text, original);
        // The person switched our block off by hand: that line is theirs and stays.
        let off = added.replace("\"agentwarden\": {", "\"agentwarden\": {\n    \"enabled\": false,");
        assert_eq!(jsonedit::value(&NAMED.remove(&off).unwrap().text).unwrap()["agentwarden"], json!({ "enabled": false }));
    }

    #[test]
    fn flat_files_keep_the_persons_entries_and_version() {
        let original = "{\n  \"version\": 1,\n  \"hooks\": {\n    \"preToolUse\": [\n      { \"command\": \"./hooks/audit.sh\" }\n    ]\n  }\n}\n";
        let wanted = [("preToolUse", entry("cursor", "preToolUse", 60)), ("postToolUse", entry("cursor", "postToolUse", 60))];
        let added = FLAT.add(Some(original), &wanted).unwrap();
        let doc = jsonedit::value(&added).unwrap();
        assert_eq!(doc["hooks"]["preToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(doc["hooks"]["preToolUse"][0], json!({ "command": "./hooks/audit.sh" }));
        assert_eq!(FLAT.found(&doc).len(), 2);
        assert_eq!(FLAT.remove(&added).unwrap().text, original);
        // No version in the person's file: it is added, since Cursor needs one, and stays.
        let added = FLAT.add(Some("{\n  \"hooks\": {}\n}\n"), &wanted).unwrap();
        assert_eq!(jsonedit::value(&added).unwrap()["version"], 1);
    }
}
