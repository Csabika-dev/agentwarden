//! What a delete would really hit, looked up in the pretend computer's list of files: the
//! port of `crates/wardend/src/guard/deletes.rs`. The sentence about it is the core's own
//! (`warden_core::deletes::Scope`).
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::{json, Value};
use warden_core::deletes::{self as core, Discard, GitDiscard, Lost, Plan, Scope, Target, Why};
use warden_core::guard::{self as rules, Action, ActionKind, Assessment, Category, Context, Rule};

use crate::check::Ask;

/// Copies: at most 20 MB per file, 500 MB per session, 2,000 files for one command.
pub const MAX_FILE: u64 = 20 * 1024 * 1024;
pub const MAX_SESSION: u64 = 500 * 1024 * 1024;
const MAX_SAVED: usize = 2_000;
/// A file changed this close before the session started counts as changed in it.
const SLACK_MS: u64 = 2000;
const MAX_LOOKED_AT: u64 = 20_000;
/// Files named on the list of changes as not saved, one by one; the rest are counted.
const MAX_LOST_LISTED: usize = 50;

/// The form paths are compared in: lower case, forward slashes.
pub fn norm(p: &str) -> String {
    p.replace('\\', "/").trim_end_matches('/').to_lowercase()
}

/// Whether `p` is `dir` or lies in it (both as [`norm`] gives them).
pub fn inside(p: &str, dir: &str) -> bool {
    p == dir || p.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
}

/// A path as a tool names it, in full: relative ones start in `cwd`.
pub fn full(cwd: &str, p: &str) -> String {
    let mut out: Vec<&str> = vec![];
    let text = if p.as_bytes().get(1) == Some(&b':') || p.starts_with(['/', '\\']) { p.to_string() } else { format!("{cwd}\\{p}") };
    for part in text.split(['/', '\\']) {
        match part {
            "." => {}
            ".." if out.len() > 1 => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    out.join("\\")
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    File { size: u64, time: u64 },
    Folder,
}

/// The pretend computer's files, and the folders they lie in.
#[derive(Debug, Clone, Default)]
pub struct Disk {
    /// By [`norm`]: the name as it is on disk, and what it is.
    all: BTreeMap<String, (String, Kind)>,
}

impl Disk {
    pub fn new(files: &[(String, u64, u64)]) -> Self {
        let mut all = BTreeMap::new();
        for (path, size, time) in files {
            let mut folder = path.as_str();
            while let Some((up, _)) = folder.rsplit_once('\\') {
                folder = up;
                all.entry(norm(folder)).or_insert_with(|| (folder.to_string(), Kind::Folder));
            }
            all.insert(norm(path), (path.clone(), Kind::File { size: *size, time: *time }));
        }
        Self { all }
    }

    /// From `[[path, size, time], …]`.
    pub fn read(v: &Value) -> Self {
        Self::new(&serde_json::from_value::<Vec<_>>(v.clone()).unwrap_or_default())
    }

    pub fn get(&self, path: &str) -> Option<Kind> {
        self.all.get(&norm(path)).map(|(_, k)| *k)
    }

    /// The path as it is written on disk; what is not there keeps its own last names.
    pub fn name_of(&self, path: &str) -> String {
        if let Some((name, _)) = self.all.get(&norm(path)) {
            return name.clone();
        }
        let path = path.replace('/', "\\");
        match path.trim_end_matches('\\').rsplit_once('\\') {
            Some((dir, name)) => format!("{}\\{name}", self.name_of(dir)),
            None => path.to_uppercase(),
        }
    }

    /// What lies directly in a folder.
    fn entries<'a>(&'a self, dir: &'a str) -> impl Iterator<Item = (&'a str, Kind)> {
        self.under(dir).filter(move |(p, _)| !p[dir.len() + 1..].contains('/'))
    }

    /// Everything below a folder.
    pub fn under<'a>(&'a self, dir: &'a str) -> impl Iterator<Item = (&'a str, Kind)> {
        self.all.iter().filter(move |(p, _)| p.len() > dir.len() && inside(p, dir)).map(|(p, (_, k))| (p.as_str(), *k))
    }
}

/// What a delete would hit, and what to copy first.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub scope: Scope,
    /// Files to copy before the command runs.
    pub save: Vec<String>,
    /// Files that cannot be saved (the first few).
    pub lost: Vec<(String, Why)>,
    /// The folder they all lie in.
    pub folder: Option<String>,
    /// What a yes covers.
    pub key: String,
    /// Places taken in full: the copies need not walk them again.
    pub covered: BTreeSet<String>,
    /// Every file that is gone afterwards, rebuilt folders included.
    pub goes: Vec<String>,
}

/// Whether an action is worth looking at: a delete the fixed rules found and do not block.
pub fn wanted(a: &Action, fixed: &Assessment) -> bool {
    matches!(a.kind, ActionKind::Shell { .. } | ActionKind::Delete { .. }) && fixed.rule != Rule::Block && fixed.findings.iter().any(|f| f.category == Category::Delete)
}

/// Works out what a delete hits and what can be saved first.
pub fn look(ask: &Ask, a: &Action, ctx: &Context, disk: &Disk) -> Option<Found> {
    let plan = core::plan(a, &ask.config, ctx);
    if plan.is_empty() {
        return None;
    }
    let mut w = Walk { disk: Some(disk), project: norm(&ask.session.cwd), ..Default::default() };
    // (No project on this page has a blank in its path: see `Target::apart`.)
    plan.targets.iter().filter(|t| !t.apart).for_each(|t| w.target(t));
    plan.git.iter().for_each(|g| w.git(g, ask.session.started));
    Some(w.finish(&plan, ask, ctx))
}

#[derive(Default)]
struct Walk<'a> {
    disk: Option<&'a Disk>,
    project: String,
    files: BTreeMap<String, u64>,
    /// What would go but is not on this computer.
    lost: BTreeMap<String, Why>,
    /// The places it hits (for where they lie).
    hit: Vec<String>,
    rebuilt: BTreeSet<String>,
    /// The rebuilt folders themselves.
    left_out: Vec<String>,
    git: bool,
    covered: BTreeSet<String>,
    missing: u64,
}

impl<'a> Walk<'a> {
    fn disk(&self) -> &'a Disk {
        self.disk.expect("set by `look`")
    }

    /// A folder a command rebuilds: noted and left out.
    fn is_rebuilt(&mut self, p: &str) -> bool {
        let name = p.rsplit('/').next().unwrap_or(p);
        let yes = core::rebuilt_folder(name, inside(p, &self.project));
        if yes {
            self.rebuilt.insert(name.to_string());
            self.left_out.push(p.to_string());
        }
        yes
    }

    /// The places a target's path leads to, patterns resolved.
    fn resolve(&mut self, path: &str) -> Vec<(String, Kind)> {
        let parts: Vec<&str> = path.split('/').collect();
        if parts[0].is_empty() {
            // Another computer: only ever text.
            self.lost.insert(path.to_string(), Why::NotLocal);
            return vec![];
        }
        let mut here: Vec<(String, Kind)> = self.disk().get(parts[0]).map(|k| (parts[0].to_string(), k)).into_iter().collect();
        for (i, part) in parts.iter().enumerate().skip(1).filter(|(_, p)| !p.is_empty()) {
            let mut next = vec![];
            for (dir, _) in here.iter().filter(|(_, k)| *k == Kind::Folder) {
                next.extend(self.disk().entries(dir).filter(|(p, _)| core::part_matches(part, &p[dir.len() + 1..])).map(|(p, k)| (p.to_string(), k)));
            }
            if i < parts.len() - 1 {
                next.retain(|(p, k)| *k != Kind::Folder || !self.is_rebuilt(p));
            }
            here = next;
        }
        here
    }

    fn target(&mut self, t: &Target) {
        // `x/*`: the folder's contents are looked at here.
        if let Some((dir, "*" | "*.*")) = t.path.rsplit_once('/') {
            self.covered.insert(dir.to_string());
        }
        if t.deep {
            return self.deep(t);
        }
        let lost = self.lost.len();
        let found = self.resolve(&t.path);
        if found.is_empty() && self.lost.len() == lost {
            self.missing += 1;
        }
        for (p, kind) in found {
            self.hit.push(p.clone());
            self.take(&p, kind, t.recursive, t.contents);
        }
    }

    /// What deleting one place takes with it.
    fn take(&mut self, p: &str, kind: Kind, recursive: bool, contents: bool) {
        match kind {
            Kind::File { size, .. } => {
                self.covered.insert(p.to_string());
                self.files.insert(p.to_string(), size);
            }
            Kind::Folder if recursive || contents => {
                self.covered.insert(p.to_string());
                if !self.is_rebuilt(p) {
                    self.all(p, recursive, &|_, _| true);
                }
            }
            // `rm` of a folder without `-r` fails.
            Kind::Folder => {}
        }
    }

    /// The files of a folder that `matches` picks, without rebuilt folders.
    fn all(&mut self, dir: &str, deep: bool, matches: &dyn Fn(&str, Kind) -> bool) {
        let mut folders = VecDeque::from([dir.to_string()]);
        while let Some(folder) = folders.pop_front() {
            for (p, k) in self.disk().entries(&folder) {
                match k {
                    Kind::Folder if deep && !self.is_rebuilt(p) => folders.push_back(p.to_string()),
                    Kind::File { size, .. } if matches(p, k) => {
                        self.files.insert(p.to_string(), size);
                    }
                    _ => {}
                }
            }
        }
    }

    /// `find . -name '*.tmp'`, `del /s *.log`: the name in every folder below.
    fn deep(&mut self, t: &Target) {
        let Some((root, name)) = t.path.rsplit_once('/') else { return };
        // `del /s folder` empties that folder and everything below it.
        if !core::is_pattern(name) {
            let folders: Vec<_> = self.resolve(&t.path).into_iter().filter(|(_, k)| *k == Kind::Folder).collect();
            if !folders.is_empty() {
                for (p, k) in folders {
                    self.hit.push(p.clone());
                    self.take(&p, k, true, false);
                }
                return;
            }
        }
        for (dir, _) in self.resolve(root).into_iter().filter(|(_, k)| *k == Kind::Folder) {
            self.hit.push(dir.clone());
            if t.recursive {
                let folders: Vec<String> = self.disk().under(&dir).filter(|(p, k)| *k == Kind::Folder && core::part_matches(name, p.rsplit('/').next().unwrap_or(p))).map(|(p, _)| p.to_string()).collect();
                folders.iter().for_each(|p| self.take(p, Kind::Folder, true, false));
            }
            self.all(&dir, true, &|p, _| core::part_matches(name, p.rsplit('/').next().unwrap_or(p)));
        }
    }

    /// A git command that throws work away: the files changed since the session started.
    fn git(&mut self, g: &GitDiscard, started: u64) {
        self.git = true;
        let changed = |_: &str, k: Kind| matches!(k, Kind::File { time, .. } if time + SLACK_MS >= started);
        let places = if g.paths.is_empty() { g.folder.iter().cloned().collect() } else { g.paths.clone() };
        for place in places {
            for (p, kind) in self.resolve(&norm(&place)) {
                self.hit.push(p.clone());
                match kind {
                    Kind::Folder => self.all(&p, true, &|p, k| !p.contains("/.git/") && changed(p, k)),
                    // A file named on its own loses its changes whenever they were made.
                    Kind::File { size, .. } if g.kind == Discard::Checkout || changed(&p, kind) => {
                        self.files.insert(p, size);
                    }
                    _ => {}
                }
            }
        }
    }

    fn finish(self, plan: &Plan, ask: &Ask, ctx: &Context) -> Found {
        let (disk, cfg, cwd) = (self.disk(), &ask.config, std::path::Path::new(&ask.session.cwd));
        let mut scope = Scope {
            limit_entries: MAX_LOOKED_AT,
            limit_ms: 1000,
            limit_saved: MAX_SAVED as u64,
            unclear: plan.unclear.clone(),
            rebuilt: self.rebuilt.iter().cloned().collect(),
            at_most: plan.targets.iter().any(|t| t.at_most),
            git: self.git,
            copies_off: !cfg.backups,
            missing: self.missing,
            ..Default::default()
        };
        // The nearest first, so a partial copy keeps what lies closest to the place named.
        let mut files: Vec<(&String, u64)> = self.files.iter().map(|(p, s)| (p, *s)).collect();
        files.sort_by_key(|(p, _)| (p.matches('/').count(), *p));
        let mut lost: Vec<(String, Why, u64)> = self.lost.iter().map(|(p, w)| (p.clone(), *w, 0)).collect();
        let used: u64 = ask.session.files.iter().filter(|f| f.copy).map(|f| f.size).sum();
        let (mut save, mut planned, mut known) = (vec![], 0u64, 0u64);
        for (p, size) in files {
            scope.files += 1;
            scope.bytes += size;
            // Nothing of the person's is lost by deleting it again.
            if ask.session.files.iter().any(|f| f.norm == *p && (f.copy || !f.existed)) {
                known += 1;
                continue;
            }
            let name = disk.name_of(p);
            let why = if save.len() >= MAX_SAVED {
                Some(Why::TooMany)
            } else if rules::is_secret_path(std::path::Path::new(&name), Some(cwd), cfg, ctx) {
                Some(Why::Secret)
            } else if size > MAX_FILE {
                Some(Why::TooBig)
            } else if used + planned + size > MAX_SESSION {
                Some(Why::SessionFull)
            } else {
                None
            };
            match why {
                Some(w) => lost.push((name, w, size)),
                None => {
                    planned += size;
                    save.push(name);
                }
            }
        }
        if scope.copies_off {
            save.clear();
            lost.clear();
        }
        scope.saved = known + save.len() as u64;
        let mut by: Vec<Lost> = vec![];
        for (_, why, size) in &lost {
            match by.iter_mut().find(|l| l.why == *why) {
                Some(l) => {
                    l.files += 1;
                    l.bytes += size;
                }
                None => by.push(Lost { why: *why, files: 1, bytes: *size }),
            }
        }
        by.sort_by_key(|l| l.why);
        scope.lost = by;
        // Where they lie.
        let folder = self.common_folder();
        scope.place = match &folder {
            Some(f) => core::place(f, &disk.name_of(f), &norm(&ask.pc.home), Some(&self.project)),
            None if self.hit.is_empty() => String::new(),
            None => "in several places".into(),
        };
        lost.sort();
        let gone = self.left_out.iter().flat_map(|d| disk.under(d)).filter(|(_, k)| *k != Kind::Folder).map(|(p, _)| p.to_string());
        let goes = if self.git { vec![] } else { self.files.keys().cloned().chain(gone).collect::<BTreeSet<_>>().iter().map(|p| disk.name_of(p)).collect() };
        Found { key: Scope::key(plan), covered: self.covered, scope, save, lost: lost.into_iter().take(MAX_LOST_LISTED).map(|(p, w, _)| (p, w)).collect(), folder: folder.map(|f| disk.name_of(&f)), goes }
    }

    /// The folder all places lie in (one file: its folder). None: none below a drive.
    fn common_folder(&self) -> Option<String> {
        let first = self.hit.first()?;
        let up = |p: &str| p.rsplit_once('/').map(|(d, _)| d.to_string());
        let mut common = if self.hit.len() == 1 && self.disk().get(first) != Some(Kind::Folder) { up(first)? } else { first.clone() };
        for p in &self.hit[1..] {
            while !inside(p, &common) {
                common = up(&common)?;
            }
        }
        common.contains('/').then_some(common)
    }
}

/// What a check's record says about its delete.
pub fn summary(s: &Scope) -> Value {
    json!({
        "files": s.files, "bytes": s.bytes, "place": s.place, "saved": s.saved, "can_undo": s.can_undo(),
        "lost": s.lost, "stopped": s.stopped, "unclear": s.unclear.len(), "rebuilt": s.rebuilt, "git": s.git, "at_most": s.at_most,
        "links": s.links, "behind": s.behind.len(), "missing": s.missing, "apart": s.apart.len() + s.moved.len(),
    })
}
