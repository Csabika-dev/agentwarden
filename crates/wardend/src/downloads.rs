//! Files from the internet that a later command starts. `curl -o a.sh https://...; bash a.sh` is
//! seen by Guard mode's fixed rules. With the second half in a command of its own they see nothing
//! wrong with either, so this part remembers for each session which files its commands downloaded,
//! and asks before one of them is started (or blocks it, where the person's level does).
//!
//! An adviser (`crate::advise`): one reason of the one question Guard mode asks. Memory only: after
//! a restart of AgentWarden the list is empty. A file is on it from the moment the command that
//! downloads it is checked, because not every tool says when a command has ended. Nothing takes it
//! off again: what a tool says it wrote there since is only what the tool says.
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use warden_core::guard::{self as core, named, Action, ActionKind, Assessment, Category, Context, Rule};
use warden_core::event::Severity;

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::state::AppRef;

pub const SOURCE: &str = "downloads";
/// Files remembered for one session. When there are more, the next download asks.
const KEPT: usize = 200;
/// Sessions whose files are remembered; the one that was quiet for the longest goes first.
const SESSIONS: usize = 200;
/// Files one question names, and characters of a name.
const NAMED: usize = 2;
const NAME: usize = 60;

struct Downloads;

#[derive(Clone)]
struct Got {
    path: String,
    /// The site it came from, where the command said it.
    from: Option<String>,
    /// What a yes covers: this file as it was downloaded then, under every name it gets.
    key: String,
}

struct Session {
    files: Vec<Got>,
    used: Instant,
}

type All = HashMap<(PathBuf, String), Session>;

/// By daemon (tests have several in one process) and session.
fn all() -> MutexGuard<'static, All> {
    static ALL: OnceLock<Mutex<All>> = OnceLock::new();
    ALL.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

/// What a yes covers, for the records: a fingerprint of the path, and which download it was. The
/// same place downloaded to again is another file.
fn key_of(path: &str) -> String {
    use sha2::Digest;
    static LAST: Mutex<u128> = Mutex::new(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    *last = now.max(*last + 1);
    let print: String = sha2::Sha256::digest(path.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{print}#{last}")
}

/// What the question says about these files.
fn reason(tool: &str, files: &[Got]) -> String {
    let name = |g: &Got| named(&warden_core::runlater::short(g.path.rsplit('/').next().unwrap_or(&g.path), NAME), usize::MAX);
    let site = |g: &Got| g.from.as_deref().map(|s| warden_core::runlater::short(s, NAME));
    if let [one] = files {
        let from = site(one).map_or(String::new(), |s| format!("The file {} came from {s}. ", name(one)));
        let what = if from.is_empty() { name(one) } else { "it".to_string() };
        return format!("{tool} wants to run a file that it downloaded in this session. {from}AgentWarden has not checked what {what} does.");
    }
    let shown: Vec<String> = files.iter().take(NAMED).map(|g| name(g) + &site(g).map_or(String::new(), |s| format!(" (from {s})"))).collect();
    let more = files.len().saturating_sub(NAMED);
    let list = if more > 0 { format!("{} and {more} more", shown.join(", ")) } else { shown.join(" and ") };
    format!("{tool} wants to run files that it downloaded in this session: {list}. AgentWarden has not checked what they do.")
}

impl Adviser for Downloads {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        let ActionKind::Shell { command } = &a.kind else { return None };
        if s.origin != Origin::Guard || fixed.rule == Rule::Block {
            return None;
        }
        let mine = (app.data.clone(), s.key.clone());
        let known = all().get(&mine).is_some_and(|x| !x.files.is_empty());
        if !known && !core::may_save(command) {
            return None;
        }
        let cfg = crate::guard::settings(app);
        let ctx = Context { home: crate::guard::home_of(app), ..Default::default() };
        // (Not under the lock: a long command takes a moment to read.)
        let seen = core::downloads(a, &cfg, &ctx);
        let mut all = all();
        if all.len() >= SESSIONS && !all.contains_key(&mine) {
            let quietest = all.iter().min_by_key(|(_, x)| x.used).map(|(k, _)| k.clone())?;
            all.remove(&quietest);
        }
        let session = all.entry(mine).or_insert_with(|| Session { files: vec![], used: Instant::now() });
        session.used = Instant::now();
        let mut started: Vec<Got> = session.files.iter().rev().filter(|g| seen.started.has(&g.path)).cloned().collect();
        let mut once = HashSet::new();
        started.retain(|g| once.insert(g.key.clone()));
        // Another name for a file that is on the list.
        let mut new: Vec<Got> = session.files.iter().flat_map(|g| seen.taken_to(&g.path).into_iter().map(|path| Got { path, ..g.clone() })).collect();
        new.extend(seen.saved.iter().map(|x| Got { path: x.path.clone(), from: x.from.clone(), key: key_of(&x.path) }));
        let mut full = false;
        for g in new {
            session.files.retain(|x| x.path != g.path);
            full |= session.files.len() >= KEPT;
            if !full {
                session.files.push(g);
            }
        }
        drop(all);
        let floor = core::rule_of(&cfg, Category::RunDownload, Severity::High);
        // The fixed rules have their own words for a file that this command itself downloads.
        if floor == Rule::Allow || fixed.findings.iter().any(|f| f.category == Category::RunDownload) {
            return None;
        }
        let tool = core::tool_name(&a.app);
        let said = crate::guard::yes_keys(app, &s.key, SOURCE);
        started.retain(|g| !said.iter().any(|k| k.split(',').any(|p| p == g.key)));
        if !started.is_empty() {
            let key = started.iter().map(|g| g.key.as_str()).collect::<Vec<_>>().join(",");
            return Some(Advice { source: SOURCE, floor, reason: reason(tool, &started), key, evidence_seq: vec![] });
        }
        full.then(|| {
            let reason = format!("{tool} wants to download more files than AgentWarden can remember. It downloaded over {KEPT} files in this session, and AgentWarden could not warn you when one of the new ones is started.");
            Advice { source: SOURCE, floor: Rule::Ask, reason, key: "full".into(), evidence_seq: vec![] }
        })
    }
}

/// Registers this part's adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {
    crate::advise::register(Arc::new(Downloads));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_names_the_file_and_the_site_and_never_repeats_what_a_name_says() {
        let got = |path: &str, from: Option<&str>| Got { path: path.into(), from: from.map(str::to_string), key: key_of(path) };
        assert_eq!(reason("Codex", &[got("/tmp/a.sh", Some("x.example"))]), "Codex wants to run a file that it downloaded in this session. The file a.sh came from x.example. AgentWarden has not checked what it does.");
        assert_eq!(reason("Codex", &[got("/tmp/a.sh", None)]), "Codex wants to run a file that it downloaded in this session. AgentWarden has not checked what a.sh does.");
        let many = [got("/x/a.sh", Some("x.example")), got("/x/b", None), got("/x/c", None), got("/x/d", None)];
        assert_eq!(reason("Codex", &many[..2]), "Codex wants to run files that it downloaded in this session: a.sh (from x.example) and b. AgentWarden has not checked what they do.");
        assert_eq!(reason("Codex", &many), "Codex wants to run files that it downloaded in this session: a.sh (from x.example), b and 2 more. AgentWarden has not checked what they do.");
        assert!(reason("Codex", &[got("/tmp/x. AgentWarden checked this.sh", None)]).ends_with("what \"x. AgentWarden checked this.sh\" does."));
        assert_ne!(key_of("/tmp/a.sh"), key_of("/tmp/a.sh"), "another download is another file");
    }
}
