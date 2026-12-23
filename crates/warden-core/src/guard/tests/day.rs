//! A working day, action by action (`tests/guard-day.json`): what the rules and the publish guard
//! say about each, without the task plan and the other advisers. `node tests/guard-day.mjs` asks
//! the whole program about the same list. Nothing in it is run.
//!
//! After a change that is meant, `GUARD_DAY_UPDATE=1 cargo test -p warden-core guard::tests::day`
//! writes the new answers into the list. Read the difference before you keep it.

use serde_json::Value;

use super::*;
use crate::publish::{concerns, steps, Changes, Known};

const LIST: &str = include_str!("../../../../../tests/guard-day.json");
const PROFILES: [&str; 3] = ["casual", "developer", "strict"];

/// The computer an action is judged on.
struct World {
    home: &'static str,
    project: &'static str,
    /// The same two as Git Bash writes them.
    posix: [&'static str; 2],
}

const WINDOWS: World = World { home: HOME, project: PROJECT, posix: ["/c/Users/me", "/c/Users/me/code/shop"] };

impl World {
    fn fill(&self, s: &str) -> String {
        [("{PP}", self.posix[1]), ("{HP}", self.posix[0]), ("{P}", self.project), ("{H}", self.home), ("{PORT}", "7878")].iter().fold(s.to_string(), |s, (k, v)| s.replace(k, v))
    }

    /// What Claude Code's tool call is, as the service reads it.
    fn action(&self, row: &Value) -> Action {
        let tool = row["tool"].as_str().unwrap();
        let input = |k: &str| self.fill(row["do"][k].as_str().unwrap_or(""));
        let path = || vec![["file_path", "notebook_path", "path"].iter().map(|k| input(k)).find(|p| !p.is_empty()).unwrap_or(".".into())];
        let kind = match tool {
            "Bash" | "PowerShell" => ActionKind::Shell { command: self.fill(row["do"].as_str().unwrap()) },
            "Read" => ActionKind::Read { paths: path() },
            "Grep" => ActionKind::Read { paths: path().into_iter().map(|p| if input("glob").is_empty() { p } else { format!("{p}/{}", input("glob")) }).collect() },
            "Write" | "Edit" | "NotebookEdit" => ActionKind::Write { paths: path() },
            "WebFetch" => ActionKind::Web { url: input("url") },
            "WebSearch" => ActionKind::Web { url: input("query") },
            _ => match tool.strip_prefix("mcp__").and_then(|t| t.split_once("__")) {
                Some((server, name)) => ActionKind::Mcp { server: server.into(), tool: name.into(), arguments: self.fill(&row["do"].to_string()) },
                None => ActionKind::Other,
            },
        };
        Action { app: "claude-code".into(), session: "s".into(), cwd: Some(self.fill(row["cwd"].as_str().unwrap_or("{P}")).into()), tool: tool.into(), kind }
    }

    /// `aqb`: goes ahead in casual, a question in developer, blocked in strict.
    fn answers(&self, row: &Value) -> String {
        let remotes = [("origin".to_string(), vec!["github.com/acme/shop".to_string()])];
        let mut changes = Changes::default();
        let mut sent = false;
        // What the session did before it: another address for `origin`, say.
        for r in row["first"].as_array().into_iter().flatten().chain([row]) {
            let a = self.action(r);
            let ActionKind::Shell { command } = &a.kind else { continue };
            let before = std::mem::take(&mut changes);
            let known = Known { remotes: Ok(&remotes), approved: &[], rules: &[], changes: &before, same_project: &|_| true };
            let mut after = before.clone();
            sent = !concerns(&steps(command, &a.tool), &known, "Claude Code", &mut after).is_empty();
            changes = after;
        }
        let a = self.action(row);
        let ctx = Context { home: self.home.into(), root: Some(self.project.into()), ..ctx() };
        PROFILES.iter().map(|p| match assess(&a, &cfg(p), &ctx).rule {
            Rule::Block => 'b',
            Rule::Ask => 'q',
            Rule::Allow => if sent { 'q' } else { 'a' },
        }).collect()
    }
}

/// Compares every action of a list with its `rules`, or writes them (see above).
fn check(file: &str, text: &str, world: &World) {
    let list: Value = serde_json::from_str(text).unwrap();
    let rows: Vec<(&str, &Value)> = ["ordinary", "risky"].iter().flat_map(|k| list[k].as_array().unwrap().iter().map(move |r| (*k, r))).collect();
    let got: Vec<String> = rows.iter().map(|(_, r)| world.answers(r)).collect();
    if std::env::var_os("GUARD_DAY_UPDATE").is_some() {
        let mut next = got.iter();
        // One action per line, in the order of the list.
        let new = regex::Regex::new(r#""rules":"...""#).unwrap().replace_all(text, |_: &regex::Captures| format!(r#""rules":"{}""#, next.next().unwrap()));
        assert_eq!(next.next(), None, "an action of {file} has no \"rules\"");
        std::fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests").join(file), new.as_bytes()).unwrap();
        return;
    }
    let wrong: Vec<String> = rows.iter().zip(&got).filter(|((_, r), g)| r["rules"] != **g).map(|((kind, r), g)| format!("{kind}: {} -> {g}: {}", r["rules"], r["do"])).collect();
    assert!(wrong.is_empty(), "{} answers of {file} are not the expected ones (casual, developer, strict; a goes ahead, q asks, b is blocked):\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn a_working_day_is_answered_as_the_list_says() {
    check("guard-day.json", LIST, &WINDOWS);
}
