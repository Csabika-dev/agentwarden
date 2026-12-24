//! Files from the internet that a later command starts. `curl -o a.sh https://...; bash a.sh` is
//! seen by Guard mode's fixed rules. With the second half in a command of its own they see nothing
//! wrong with either, so this part remembers for each session which files its commands downloaded,
//! and asks before one of them is started (or blocks it, where the person's level does).
//!
//! An adviser (`crate::advise`): one reason of the one question Guard mode asks. Memory only: after
//! a restart of AgentWarden the list is empty. A file is on it from the moment the command that
//! downloads it is checked, because not every tool says when a command has ended. Nothing takes it
//! off again: what a tool says it wrote there since is only what the tool says.
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use warden_core::event::Severity;
use warden_core::guard::{self as core, Action, ActionKind, Assessment, Category, Context, Got, Rule};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::state::AppRef;

pub const SOURCE: &str = "downloads";
/// Sessions whose files are remembered; the one that was quiet for the longest goes first.
const SESSIONS: usize = 200;

struct Downloads;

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
        let (mut started, full) = core::remember(&mut session.files, &seen, key_of);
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
            return Some(Advice { source: SOURCE, floor, reason: core::run_question(tool, &started), key: core::yes_to(&started), evidence_seq: vec![] });
        }
        full.then(|| Advice { source: SOURCE, floor: Rule::Ask, reason: core::too_many(tool), key: "full".into(), evidence_seq: vec![] })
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
    fn another_download_to_the_same_place_is_another_file() {
        assert_ne!(key_of("/tmp/a.sh"), key_of("/tmp/a.sh"));
    }
}
