//! Supply chain check: reads (never runs) the MCP servers, skills, hooks and rules files
//! that AI tools load, and reports what is risky. The rules are in `warden_core::chain`;
//! this module finds the files, reads them with limits, remembers what it saw last time,
//! and keeps the person's answers (ignore, "do not trust this project").
//!
//! Read-only by construction: files are opened through `crate::fsafe` only (no network
//! paths, links or cloud placeholders), nothing is ever started or opened with a
//! program, and the only folder written to is `<data>\chain\`.
//!
//! The one thing it changes is through `crate::advise`: in a project the person marked
//! "not trusted", risky actions that the settings would allow are asked about instead.
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::extract::{Extension, Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use warden_core::chain::{self as rules, FileKind, FileScan, ItemKind, Level, Scope};
use warden_core::event::{Draft, Severity};
use warden_core::guard::{Action, Assessment, Category, Rule};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::api::{Caller, Cred};
use crate::fsafe;
use crate::state::AppRef;

#[cfg(test)]
mod tests;

/// How far one check goes. Whatever stops a check early is said in its result.
#[derive(Debug, Clone, Copy)]
pub struct Caps {
    /// Files read.
    pub files: usize,
    /// Size of one file; a bigger one is not read at all.
    pub file_bytes: u64,
    /// Bytes read in total.
    pub total_bytes: u64,
    /// Files and folders looked at while searching.
    pub entries: usize,
    /// How many folders below a project folder are searched for rules files.
    pub depth: usize,
    pub time: Duration,
    /// A settings file that does not parse is read once more after this wait: the tool may
    /// have been in the middle of saving it. At most three files per check get that wait.
    pub settle: Duration,
}

/// "Check my AI tools" in the dashboard.
pub const ON_DEMAND: Caps = Caps { files: 400, file_bytes: 256 * 1024, total_bytes: 16 << 20, entries: 20_000, depth: 4, time: Duration::from_secs(10), settle: Duration::from_millis(700) };
/// When an AI tool starts working in a project: smaller, because it runs unasked.
pub const AT_SESSION_START: Caps = Caps { files: 200, file_bytes: 256 * 1024, total_bytes: 8 << 20, entries: 5_000, depth: 2, time: Duration::from_secs(3), settle: Duration::ZERO };

const SCRIPT_BYTES: u64 = 64 * 1024;
const MAX_FINDINGS: usize = 500;
const MAX_PROJECTS: usize = 50;
const MAX_IGNORES: usize = 500;
const MAX_UNTRUSTED: usize = 100;
const MAX_BASELINE: usize = 5000;
const MAX_REPORTED: usize = 2000;
const MAX_EVENTS_PER_CHECK: usize = 20;
const MAX_SKILLS: usize = 100;
const MAX_HOOK_SCRIPTS: usize = 20;
const MAX_CACHE: usize = 5000;
const MAX_SESSIONS: usize = 500;
const MAX_CHECKS_AT_ONCE: usize = 4;

#[derive(Clone, Copy)]
enum DirKind {
    /// One folder per skill: its Markdown is read as instructions, its scripts as scripts.
    Skills,
    /// Markdown files the AI reads as instructions.
    Rules,
    /// One JSON hook file per entry.
    Hooks,
}

use DirKind::{Hooks, Rules, Skills};

const JSON: FileKind = FileKind::Json;
const TOML: FileKind = FileKind::Toml;
/// Text the AI reads as instructions.
const TEXT: FileKind = FileKind::Instructions;

// Where each tool keeps what it loads: docs/dev/tool-facts/<tool>.md. Paths below the home folder.
const USER_FILES: &[(&str, FileKind, &str)] = &[
    (".claude.json", JSON, "claude-code"),
    (".claude/settings.json", JSON, "claude-code"),
    (".claude/settings.local.json", JSON, "claude-code"),
    (".claude/CLAUDE.md", TEXT, "claude-code"),
    (".codex/config.toml", TOML, "codex"),
    (".codex/hooks.json", JSON, "codex"),
    (".codex/AGENTS.md", TEXT, "codex"),
    (".codex/AGENTS.override.md", TEXT, "codex"),
    (".copilot/mcp-config.json", JSON, "copilot"),
    (".copilot/copilot-instructions.md", TEXT, "copilot"),
    (".cursor/mcp.json", JSON, "cursor"),
    (".cursor/hooks.json", JSON, "cursor"),
    (".grok/config.toml", TOML, "grok"),
    (".grok/AGENTS.md", TEXT, "grok"),
    (".gemini/settings.json", JSON, "gemini"),
    (".gemini/GEMINI.md", TEXT, "gemini"),
    (".gemini/AGENTS.md", TEXT, "antigravity"),
    (".gemini/config/mcp_config.json", JSON, "antigravity"),
    (".gemini/config/hooks.json", JSON, "antigravity"),
];
const USER_DIRS: &[(&str, DirKind, &str)] = &[
    (".claude/skills", Skills, "claude-code"),
    (".claude/rules", Rules, "claude-code"),
    (".claude/commands", Rules, "claude-code"),
    (".claude/agents", Rules, "claude-code"),
    (".agents/skills", Skills, "any"),
    (".codex/skills", Skills, "codex"),
    (".copilot/skills", Skills, "copilot"),
    (".copilot/instructions", Rules, "copilot"),
    (".copilot/hooks", Hooks, "copilot"),
    (".cursor/skills", Skills, "cursor"),
    (".grok/skills", Skills, "grok"),
    (".grok/rules", Rules, "grok"),
    (".grok/hooks", Hooks, "grok"),
    (".gemini/skills", Skills, "gemini"),
    (".gemini/config/skills", Skills, "antigravity"),
    (".gemini/config/rules", Rules, "antigravity"),
];
/// Below `%APPDATA%` (true) or `%LOCALAPPDATA%` (false). Claude Desktop's file has more than
/// one possible place (tool-facts/claude.md), so every one that exists is read.
const APPDATA_FILES: &[(bool, &str, &str)] = &[
    (true, "Claude/claude_desktop_config.json", "claude-desktop"),
    (false, "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude/claude_desktop_config.json", "claude-desktop"),
    (true, "Code/User/mcp.json", "vscode"),
];
const PROJECT_FILES: &[(&str, FileKind, &str)] = &[
    (".mcp.json", JSON, "claude-code"),
    (".claude/settings.json", JSON, "claude-code"),
    (".claude/settings.local.json", JSON, "claude-code"),
    (".claude/CLAUDE.md", TEXT, "claude-code"),
    (".vscode/mcp.json", JSON, "vscode"),
    (".cursor/mcp.json", JSON, "cursor"),
    (".cursor/hooks.json", JSON, "cursor"),
    (".cursorrules", TEXT, "cursor"),
    (".github/copilot/settings.json", JSON, "copilot"),
    (".github/copilot-instructions.md", TEXT, "copilot"),
    (".copilot/mcp-config.json", JSON, "copilot"),
    (".gemini/settings.json", JSON, "gemini"),
    (".codex/config.toml", TOML, "codex"),
    (".codex/hooks.json", JSON, "codex"),
    (".windsurfrules", TEXT, "any"),
    (".clinerules", TEXT, "any"),
];
const PROJECT_DIRS: &[(&str, DirKind, &str)] = &[
    (".claude/skills", Skills, "claude-code"),
    (".claude/rules", Rules, "claude-code"),
    (".claude/commands", Rules, "claude-code"),
    (".claude/agents", Rules, "claude-code"),
    (".agents/skills", Skills, "any"),
    (".codex/skills", Skills, "codex"),
    (".cursor/rules", Rules, "cursor"),
    (".cursor/skills", Skills, "cursor"),
    (".gemini/skills", Skills, "gemini"),
    (".github/instructions", Rules, "copilot"),
    (".github/skills", Skills, "copilot"),
    (".github/hooks", Hooks, "copilot"),
];
/// Rules files that tools pick up from the project folder and from folders below it.
const RULES_NAMES: [(&str, &str); 5] = [("CLAUDE.md", "claude-code"), ("CLAUDE.local.md", "claude-code"), ("AGENTS.md", "any"), ("AGENTS.override.md", "codex"), ("GEMINI.md", "gemini")];
/// Never searched for rules files: other people's packages and build output.
const SKIP_DIRS: [&str; 12] = ["node_modules", "target", "dist", "build", "vendor", "venv", "__pycache__", "out", "bin", "obj", "coverage", "third_party"];
/// Folders directly in the home folder that hold far more than one project.
const BROAD_NAMES: [&str; 9] = ["documents", "desktop", "downloads", "appdata", "pictures", "music", "videos", "onedrive", "source"];
/// The categories a session that read a prompt injection is asked about (EVENT-BRIEF, G.6):
/// a project marked "not trusted" gets the same care from its first step.
const CAREFUL: [Category; 6] = [Category::Upload, Category::Secrets, Category::RunDownload, Category::System, Category::UnknownSite, Category::Delete];

/// The folders a person's own AI tool settings live in.
#[derive(Debug, Clone)]
pub struct Homes {
    pub home: PathBuf,
    pub appdata: PathBuf,
    pub local: PathBuf,
}

impl Homes {
    /// The layout `WARDEN_HOME` gives (see `crate::guard::appdata`).
    #[cfg(test)]
    pub fn under(home: &Path) -> Self {
        Self { home: home.to_path_buf(), appdata: home.join("AppData").join("Roaming"), local: home.join("AppData").join("Local") }
    }
}

#[cfg(not(test))]
fn homes(_app: &AppRef) -> Homes {
    Homes { home: crate::guard::home(), appdata: crate::guard::appdata(), local: crate::guard::local_appdata() }
}

/// In-process tests never look at the real home folder, whatever the environment says.
#[cfg(test)]
fn homes(app: &AppRef) -> Homes {
    Homes::under(&app.data.join("home"))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub severity: Level,
    pub scope: Scope,
    /// The project folder, for a finding in a project.
    pub project: Option<String>,
    pub tool: String,
    pub kind: ItemKind,
    pub item: String,
    pub file: String,
    pub plain: String,
    /// Text from the file. Kept here and shown as text; never put into the audit log.
    pub excerpt: Option<String>,
    /// "new" or "changed" since the last check.
    pub change: Option<String>,
    /// For a "changed" finding: the remembered entry (key, fingerprint) that the person's "I made this change" updates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accept: Option<(String, String)>,
}

/// The result of checking the person's own settings or one project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeResult {
    /// "user", or the project folder's canonical path in lower case.
    pub key: String,
    pub scope: Scope,
    pub root: String,
    pub name: String,
    pub scanned_at: String,
    pub findings: Vec<Finding>,
    /// Findings left out because there were more than the list holds.
    pub more_findings: usize,
    pub checked_files: Vec<String>,
    pub not_checked: Vec<String>,
    /// Why the check ended before it was through, if it did.
    pub stopped: Option<String>,
    pub files: usize,
    /// Files whose content was the same as last time, so the earlier reading was used.
    pub reused: usize,
    pub items: usize,
    pub ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Results {
    user: Option<ScopeResult>,
    projects: Vec<ScopeResult>,
}

/// What was there at an earlier check, to notice what is new or different. Only names
/// and hashes: no command text, so nothing secret from a settings file ends up here.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Baseline {
    /// Scope key → when it was first checked completely.
    scopes: BTreeMap<String, String>,
    /// "scope|file|kind|name" → the fingerprint the person has seen.
    items: BTreeMap<String, String>,
    /// Findings already written to the audit log, so each is recorded once.
    reported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Ignore {
    id: String,
    reason: String,
    ts: String,
    rule: String,
    file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Marked {
    path: String,
    /// Canonical path in lower case.
    key: String,
    ts: String,
    /// The audit record of the person's decision.
    seq: u64,
}

struct Chain {
    dir: PathBuf,
    results: Mutex<Results>,
    baseline: Mutex<Baseline>,
    ignores: Mutex<Vec<Ignore>>,
    untrusted: RwLock<Vec<Marked>>,
    /// Session key → its folder in canonical form. Memory only, for the adviser.
    sessions: RwLock<HashMap<String, String>>,
    /// (scope, file) → (content hash, what was found): an unchanged file is not read into the rules again.
    cache: Mutex<HashMap<(String, String), (String, FileScan)>>,
    /// Checks that are running, by scope key ("demand" for the dashboard's button).
    busy: Mutex<HashSet<String>>,
}

static STATES: Mutex<Vec<(PathBuf, Arc<Chain>)>> = Mutex::new(Vec::new());

/// This daemon's state if it was loaded. No disk access: safe on the hook's path.
fn loaded(app: &AppRef) -> Option<Arc<Chain>> {
    STATES.lock().unwrap().iter().find(|(d, _)| *d == app.data).map(|(_, c)| c.clone())
}

fn chain(app: &AppRef) -> Arc<Chain> {
    let mut states = STATES.lock().unwrap();
    if let Some((_, c)) = states.iter().find(|(d, _)| *d == app.data) {
        return c.clone();
    }
    let dir = app.data.join("chain");
    let c = Arc::new(Chain {
        results: Mutex::new(crate::follow::load(app, &dir.join("last_scan.json"))),
        baseline: Mutex::new(crate::follow::load(app, &dir.join("baseline.json"))),
        ignores: Mutex::new(crate::follow::load(app, &dir.join("ignores.json"))),
        untrusted: RwLock::new(crate::follow::load(app, &dir.join("projects.json"))),
        sessions: RwLock::default(),
        cache: Mutex::default(),
        busy: Mutex::default(),
        dir,
    });
    states.push((app.data.clone(), c.clone()));
    c
}

impl Chain {
    fn save<T: Serialize>(&self, name: &str, value: &T) {
        if let Err(e) = crate::follow::save(&self.dir.join(name), value) {
            eprintln!("chain: cannot save {name}: {e:#}");
        }
    }
}

/// Removes a "check is running" mark when the check ends, however it ends.
struct Busy(Arc<Chain>, String);

impl Busy {
    fn start(chain: &Arc<Chain>, key: &str) -> Option<Busy> {
        let mut busy = chain.busy.lock().unwrap();
        (busy.len() < MAX_CHECKS_AT_ONCE && busy.insert(key.to_string())).then(|| Busy(chain.clone(), key.to_string()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.lock().unwrap().remove(&self.1);
    }
}

fn plain(p: &Path) -> Option<PathBuf> {
    p.to_str().and_then(fsafe::plain_dir)
}

/// A folder's one true spelling in lower case, so that short (8.3) names or another mix of
/// capitals cannot make one folder look like two. Only for folders from `fsafe::plain_dir`.
fn canon(p: &Path) -> String {
    let full = std::fs::canonicalize(p).ok().and_then(|c| c.to_str().map(|s| s.trim_start_matches(r"\\?\").to_string())).unwrap_or_else(|| p.display().to_string());
    full.trim_end_matches('\\').to_lowercase()
}

fn inside(folder: &str, root: &str) -> bool {
    folder == root || folder.strip_prefix(root).is_some_and(|rest| rest.starts_with('\\'))
}

fn name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Why a folder is too much to be "a project", if it is: `home` and `known` are canonical.
fn too_broad(folder: &str, home: &str, data: &str, known: &[String]) -> Option<String> {
    let below_home = folder.strip_prefix(home).and_then(|r| r.strip_prefix('\\'));
    if folder.len() <= 2 {
        Some("That is a whole drive, not a project.".into())
    } else if inside(home, folder) {
        Some("That is your home folder or a folder above it, not a project.".into())
    } else if below_home.is_some_and(|rest| BROAD_NAMES.contains(&rest) || rest.starts_with("onedrive -") && !rest.contains('\\')) {
        Some("That folder holds much more than one project. Choose the project's own folder.".into())
    } else if inside(data, folder) || inside(folder, data) {
        Some("That is AgentWarden's own folder.".into())
    } else if [r"c:\windows", r"c:\program files", r"c:\program files (x86)", r"c:\programdata"].iter().any(|w| inside(folder, w)) {
        Some("That is a Windows folder, not a project.".into())
    } else {
        let below: Vec<&String> = known.iter().filter(|k| *k != folder && inside(k, folder)).collect();
        (below.len() >= 2).then(|| "That folder contains several projects that were checked before. Choose the one you mean.".to_string())
    }
}

/// Counts and limits everything a check reads. Folders are listed and files opened through
/// `fsafe` only, one level at a time, so a link is never followed on the way to a file.
struct Reader {
    caps: Caps,
    started: Instant,
    files: usize,
    bytes: u64,
    entries: usize,
    stopped: Option<String>,
    /// No more folders are listed (some limit was reached).
    no_more_folders: bool,
    /// No more files are read.
    no_more_files: bool,
    not_checked: Vec<String>,
    listings: HashMap<PathBuf, Vec<(PathBuf, bool)>>,
    /// How many more files that do not parse get a second look.
    second_looks: u8,
}

impl Reader {
    fn new(caps: Caps) -> Self {
        Self { caps, started: Instant::now(), files: 0, bytes: 0, entries: 0, stopped: None, no_more_folders: false, no_more_files: false, not_checked: vec![], listings: HashMap::new(), second_looks: 3 }
    }

    fn stop(&mut self, why: String, folders: bool, files: bool) {
        self.stopped.get_or_insert(why);
        self.no_more_folders |= folders;
        self.no_more_files |= files;
    }

    fn in_time(&mut self) -> bool {
        if self.started.elapsed() >= self.caps.time {
            self.stop(format!("The check stopped after {} seconds, before it was through. What it found until then is shown.", self.caps.time.as_secs()), true, true);
        }
        !self.no_more_files
    }

    fn skip(&mut self, path: &Path, why: &str) {
        let line = format!("{}: {why}", path.display());
        if self.not_checked.len() < 200 && !self.not_checked.contains(&line) {
            self.not_checked.push(line);
        }
    }

    /// What is directly in `dir`: `(path, is a folder)`, sorted. Links are not in the list.
    fn list(&mut self, dir: &Path) -> Vec<(PathBuf, bool)> {
        if let Some(l) = self.listings.get(dir) {
            return l.clone();
        }
        if !self.in_time() || self.no_more_folders {
            return vec![];
        }
        let left = self.caps.entries.saturating_sub(self.entries);
        let mut l = fsafe::children(dir, left + 1);
        if l.len() > left {
            l.truncate(left);
            self.stop(format!("The check stopped after looking at {} files and folders: there are more here than it goes through. What it found until then is shown.", self.caps.entries), true, false);
        }
        self.entries += l.len();
        l.sort();
        self.listings.insert(dir.to_path_buf(), l.clone());
        l
    }

    /// The entry called `name` directly in `dir`, if it is a plain file or folder there.
    fn entry(&mut self, dir: &Path, name: &str) -> Option<(PathBuf, bool)> {
        let found = self.list(dir).into_iter().find(|(p, _)| name_of(p).eq_ignore_ascii_case(name));
        // The name exists but is not listed: a link, a junction or a cloud placeholder.
        if found.is_none() && !self.no_more_folders && std::fs::symlink_metadata(dir.join(name)).is_ok() {
            self.skip(&dir.join(name), "a link or a file that is not on this disk, so it was not followed");
        }
        found
    }

    /// Follows `rel` ("a/b/c") below `root` one name at a time.
    fn find(&mut self, root: &Path, rel: &str) -> Option<(PathBuf, bool)> {
        let mut at = (root.to_path_buf(), true);
        for part in rel.split('/') {
            if !at.1 {
                return None;
            }
            at = self.entry(&at.0, part)?;
        }
        Some(at)
    }

    fn read(&mut self, path: &Path, max: u64) -> Option<Vec<u8>> {
        if !self.in_time() {
            return None;
        }
        if self.files >= self.caps.files {
            self.stop(format!("The check stopped after reading {} files: there are more here than it reads. What it found until then is shown.", self.caps.files), true, true);
            return None;
        }
        let Some(bytes) = fsafe::read_file(path, max) else {
            let big = std::fs::symlink_metadata(path).map(|m| m.len() > max).unwrap_or(false);
            self.skip(path, if big { "too big, so it was not read" } else { "could not be read (a link, a cloud file, or in use)" });
            return None;
        };
        self.files += 1;
        self.bytes += bytes.len() as u64;
        if self.bytes > self.caps.total_bytes {
            self.stop(format!("The check stopped after reading {} MB: there is more here than it reads. What it found until then is shown.", self.caps.total_bytes >> 20), true, true);
        }
        Some(bytes)
    }
}

struct Candidate {
    path: PathBuf,
    /// Path below the scope's folder, with forward slashes: stable across checks.
    rel: String,
    kind: FileKind,
    tool: &'static str,
    /// Index into `Found::skills` for a file inside a skill folder.
    skill: Option<usize>,
}

struct Skill {
    name: String,
    rel: String,
    dir: PathBuf,
    tool: &'static str,
    /// Every file in the folder, read or not: a new `install.ps1` changes the skill.
    names: Vec<String>,
}

/// A server, hook or skill that is there now, to compare with what was there before.
struct Seen {
    /// "scope|file|kind|name": what it is remembered under.
    key: String,
    kind: ItemKind,
    name: String,
    fingerprint: String,
    file: String,
    tool: &'static str,
}

#[derive(Default)]
struct Found {
    files: Vec<Candidate>,
    skills: Vec<Skill>,
}

fn ext_of(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Every plain file below `dir`, at most `depth` folders down.
fn walk(r: &mut Reader, dir: &Path, rel: &str, depth: usize, each: &mut dyn FnMut(PathBuf, String)) {
    for (path, is_dir) in r.list(dir) {
        let rel = format!("{rel}/{}", name_of(&path));
        if !is_dir {
            each(path, rel);
        } else if depth > 1 {
            walk(r, &path, &rel, depth - 1, each);
        }
    }
}

fn gather(r: &mut Reader, root: &Path, files: &[(&str, FileKind, &'static str)], dirs: &[(&str, DirKind, &'static str)], out: &mut Found) {
    for &(rel, kind, tool) in files {
        if let Some((path, false)) = r.find(root, rel) {
            out.files.push(Candidate { path, rel: rel.to_string(), kind, tool, skill: None });
        }
    }
    for &(rel, kind, tool) in dirs {
        let Some((dir, true)) = r.find(root, rel) else { continue };
        match kind {
            Skills => {
                for (folder, _) in r.list(&dir).into_iter().filter(|(_, is_dir)| *is_dir).take(MAX_SKILLS) {
                    let skill = out.skills.len();
                    let name = name_of(&folder);
                    out.skills.push(Skill { name: rules::safe_name(&name), rel: format!("{rel}/{name}"), dir: folder.clone(), tool, names: vec![] });
                    let (files, skills) = (&mut out.files, &mut out.skills);
                    walk(r, &folder, &format!("{rel}/{name}"), 3, &mut |path, rel| {
                        let ext = ext_of(&rel);
                        let kind = if ext == "md" { Some(TEXT) } else if rules::READABLE_SCRIPTS.contains(&ext.as_str()) { Some(FileKind::Script) } else { None };
                        skills[skill].names.push(rel.clone());
                        if let Some(kind) = kind {
                            files.push(Candidate { path, rel, kind, tool, skill: Some(skill) });
                        }
                    });
                }
            }
            Rules => walk(r, &dir, rel, 3, &mut |path, rel| {
                if matches!(ext_of(&rel).as_str(), "md" | "mdc") {
                    out.files.push(Candidate { path, rel, kind: TEXT, tool, skill: None });
                }
            }),
            Hooks => walk(r, &dir, rel, 1, &mut |path, rel| {
                if ext_of(&rel) == "json" {
                    out.files.push(Candidate { path, rel, kind: JSON, tool, skill: None });
                }
            }),
        }
    }
}

/// `CLAUDE.md`, `AGENTS.md` and the like in the project folder and the folders below it.
fn rules_below(r: &mut Reader, root: &Path, out: &mut Found) {
    // Level by level, so that when a limit is reached it is the folders furthest down that are left out.
    let mut todo = VecDeque::from([(root.to_path_buf(), String::new(), 0)]);
    let mut too_deep = false;
    while let Some((dir, rel, depth)) = todo.pop_front() {
        for (path, is_dir) in r.list(&dir) {
            let name = name_of(&path);
            let rel = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            if !is_dir {
                if let Some(&(_, tool)) = RULES_NAMES.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                    out.files.push(Candidate { path, rel, kind: TEXT, tool, skill: None });
                }
            } else if name.starts_with('.') || SKIP_DIRS.contains(&name.to_ascii_lowercase().as_str()) {
                // Tool folders are read by name above; packages and build output are not the project's own rules.
            } else if depth < r.caps.depth {
                todo.push_back((path, rel, depth + 1));
            } else {
                too_deep = true;
            }
        }
    }
    if too_deep {
        r.not_checked.push(format!("Folders more than {} levels below the project folder were not searched for rules files.", r.caps.depth));
    }
}

fn hash(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn kind_word(k: ItemKind) -> &'static str {
    match k {
        ItemKind::McpServer => "mcp_server",
        ItemKind::Hook => "hook",
        ItemKind::Settings => "settings",
        ItemKind::RulesFile => "rules_file",
        ItemKind::Skill => "skill",
        ItemKind::Script => "script",
    }
}

/// Text from a file, with anything that looks like a key or password replaced.
fn redacted(s: String) -> String {
    let mut v = Value::String(s);
    crate::gateway::redact(&mut v, &mut BTreeMap::new());
    v.as_str().unwrap_or_default().to_string()
}

/// What to check: the person's own settings, or one project folder (from `fsafe::plain_dir`).
pub enum Where {
    User(Homes),
    Project(PathBuf),
}

/// Reads everything in one scope and says what is risky. Changes nothing outside
/// `<data>\chain\` and records no events (see [`report`]).
fn check(chain: &Chain, at: &Where, caps: Caps) -> ScopeResult {
    let mut r = Reader::new(caps);
    let mut found = Found::default();
    let (scope, key, root) = match at {
        Where::User(_) => (Scope::User, "user".to_string(), None),
        Where::Project(p) => (Scope::Project, canon(p), Some(p.clone())),
    };
    match at {
        Where::User(h) => {
            match plain(&h.home) {
                Some(home) => gather(&mut r, &home, USER_FILES, USER_DIRS, &mut found),
                None => r.not_checked.push("Your home folder is on a network drive or behind a link, so your own AI tool settings were not checked.".into()),
            }
            for &(roaming, rel, tool) in APPDATA_FILES {
                let base = plain(if roaming { &h.appdata } else { &h.local });
                if let Some((path, false)) = base.and_then(|b| r.find(&b, rel)) {
                    found.files.push(Candidate { path, rel: format!("appdata/{rel}"), kind: JSON, tool, skill: None });
                }
            }
        }
        Where::Project(p) => {
            gather(&mut r, p, PROJECT_FILES, PROJECT_DIRS, &mut found);
            rules_below(&mut r, p, &mut found);
        }
    }

    let own_hook = crate::guard::hook_program().ok().and_then(|p| p.to_str().map(str::to_string));
    let project = root.as_ref().map(|p| p.display().to_string());
    let mut findings: Vec<Finding> = vec![];
    let mut checked: Vec<String> = vec![];
    let mut items: Vec<Seen> = vec![];
    let mut hashes: HashMap<String, String> = HashMap::new();
    let mut scripts: Vec<(String, &'static str)> = vec![];
    let mut unreadable = false;
    let mut reused = 0;

    let mut read_one = |r: &mut Reader, c: &Candidate, skills: &[Skill], findings: &mut Vec<Finding>, scripts: &mut Vec<(String, &'static str)>| {
        let max = if c.kind == FileKind::Script { SCRIPT_BYTES.min(r.caps.file_bytes) } else { r.caps.file_bytes };
        let Some(mut bytes) = r.read(&c.path, max) else { return };
        let name = rules::safe_name(if c.kind == FileKind::Script { c.rel.rsplit('/').next().unwrap_or(&c.rel) } else { &c.rel });
        let mut digest = hash(&bytes);
        let cache_key = (key.clone(), c.rel.clone());
        let cached = chain.cache.lock().unwrap().get(&cache_key).filter(|(h, _)| *h == digest).map(|(_, s)| s.clone());
        let scan = match cached {
            Some(s) => {
                reused += 1;
                s
            }
            None => {
                let mut scan = rules::scan_file(c.kind, scope, &name, &String::from_utf8_lossy(&bytes), own_hook.as_deref());
                if scan.unreadable && !r.caps.settle.is_zero() && r.second_looks > 0 {
                    r.second_looks -= 1;
                    std::thread::sleep(r.caps.settle);
                    if let Some(again) = fsafe::read_file(&c.path, max) {
                        bytes = again;
                        digest = hash(&bytes);
                        scan = rules::scan_file(c.kind, scope, &name, &String::from_utf8_lossy(&bytes), own_hook.as_deref());
                    }
                }
                let mut cache = chain.cache.lock().unwrap();
                if cache.len() >= MAX_CACHE {
                    // Full: start over. The files are simply judged again the next time.
                    cache.clear();
                }
                cache.insert(cache_key, (digest.clone(), scan.clone()));
                scan
            }
        };
        checked.push(c.path.display().to_string());
        hashes.insert(c.rel.clone(), digest);
        let file = c.path.display().to_string();
        let finding = |rule: &str, level: Level, kind: ItemKind, item: &str, plain: String, excerpt: Option<String>, evidence: &str| Finding {
            id: rules::fingerprint(&[rule, &key, &c.rel, kind_word(kind), item, evidence])[..16].to_string(),
            rule: rule.to_string(),
            severity: level,
            scope,
            project: project.clone(),
            tool: c.tool.to_string(),
            kind,
            item: item.to_string(),
            file: file.clone(),
            plain,
            excerpt: excerpt.map(redacted),
            change: None,
            accept: None,
        };
        if scan.unreadable {
            unreadable = true;
            findings.push(finding(rules::COULD_NOT_READ, Level::Info, ItemKind::Settings, &name, "This file is not written the way the tool expects, so AgentWarden could not read it and nothing in it was checked.".into(), None, ""));
        }
        for h in &scan.hits {
            // A finding inside a skill folder belongs to the skill.
            let (kind, item) = match c.skill {
                Some(i) => (ItemKind::Skill, skills[i].name.as_str()),
                None => (h.kind, h.item.as_str()),
            };
            findings.push(finding(h.rule, h.level, kind, item, h.plain.clone(), h.excerpt.clone(), &h.evidence));
        }
        for i in &scan.items {
            items.push(Seen { key: format!("{key}|{}|{}|{}", c.rel, kind_word(i.kind), i.name), kind: i.kind, name: i.name.clone(), fingerprint: i.fingerprint.clone(), file: file.clone(), tool: c.tool });
        }
        scripts.extend(scan.scripts.iter().map(|s| (s.clone(), c.tool)));
    };
    for c in &found.files {
        read_one(&mut r, c, &found.skills, &mut findings, &mut scripts);
    }
    // Scripts in the project that its hooks run: what they do is what the hook does.
    if let Some(root) = &root {
        scripts.sort();
        scripts.dedup_by(|a, b| a.0 == b.0);
        for (rel, tool) in scripts.clone().into_iter().take(MAX_HOOK_SCRIPTS) {
            if found.files.iter().any(|c| c.rel == rel) {
                continue;
            }
            if let Some((path, false)) = r.find(root, &rel) {
                let c = Candidate { path, rel, kind: FileKind::Script, tool, skill: None };
                read_one(&mut r, &c, &found.skills, &mut findings, &mut vec![]);
            }
        }
    }
    for s in &found.skills {
        // Every file's name, and the content of those that were read: a script that appears
        // in a skill changes the skill.
        let mut parts: Vec<String> = s.names.iter().map(|n| format!("{n}={}", hashes.get(n).map(String::as_str).unwrap_or("-"))).collect();
        parts.sort();
        let fingerprint = rules::fingerprint(&parts.iter().map(String::as_str).collect::<Vec<_>>());
        items.push(Seen { key: format!("{key}|{}|skill|{}", s.rel, s.name), kind: ItemKind::Skill, name: s.name.clone(), fingerprint, file: s.dir.display().to_string(), tool: s.tool });
    }

    // What is new or different since the person last looked. Not after a check that stopped
    // early: what it did not get to would look like a change.
    if r.stopped.is_none() {
        let mut base = chain.baseline.lock().unwrap();
        let known = base.scopes.contains_key(&key);
        for i in &items {
            let change = match base.items.get(&i.key) {
                Some(seen) if *seen == i.fingerprint => continue,
                Some(_) => "changed",
                None => "new",
            };
            if !known {
                // The first look at this scope is the starting point, not news.
                if base.items.len() < MAX_BASELINE {
                    base.items.insert(i.key.clone(), i.fingerprint.clone());
                }
                continue;
            }
            let name = &i.name;
            let what = match (i.kind, change) {
                (ItemKind::McpServer, "new") => format!("The \"{name}\" server is new since the last check."),
                (ItemKind::McpServer, _) => format!("The \"{name}\" server is not what it was at the last check: its command, address or settings names changed."),
                (ItemKind::Skill, "new") => format!("The skill \"{name}\" is new since the last check."),
                (ItemKind::Skill, _) => format!("The skill \"{name}\" has new or changed files since the last check."),
                (_, "new") => format!("A hook ({name}) is new since the last check."),
                _ => format!("A hook ({name}) runs a different command than at the last check."),
            };
            findings.push(Finding {
                id: rules::fingerprint(&[rules::CHANGED, &i.key, &i.fingerprint])[..16].to_string(),
                rule: rules::CHANGED.to_string(),
                severity: Level::Medium,
                scope,
                project: project.clone(),
                tool: i.tool.to_string(),
                kind: i.kind,
                item: i.name.clone(),
                file: i.file.clone(),
                plain: what,
                excerpt: None,
                change: Some(change.to_string()),
                accept: Some((i.key.clone(), i.fingerprint.clone())),
            });
        }
        if !unreadable {
            // What is gone is forgotten, so it counts as new if it comes back. Not while a
            // settings file cannot be read: its servers and hooks are only out of sight.
            let now: HashSet<&String> = items.iter().map(|i| &i.key).collect();
            let prefix = format!("{key}|");
            base.items.retain(|k, _| !k.starts_with(&prefix) || now.contains(k));
        }
        base.scopes.entry(key.clone()).or_insert_with(warden_core::now_rfc3339);
        chain.save("baseline.json", &*base);
    }

    // A finding in something that is itself new or changed says so.
    let changed: Vec<(ItemKind, String, String, String)> = findings.iter().filter(|f| f.rule == rules::CHANGED).map(|f| (f.kind, f.item.clone(), f.file.clone(), f.change.clone().unwrap_or_default())).collect();
    for f in findings.iter_mut().filter(|f| f.rule != rules::CHANGED) {
        f.change = changed.iter().find(|(k, i, file, _)| *k == f.kind && *i == f.item && (*file == f.file || f.kind == ItemKind::Skill)).map(|c| c.3.clone());
    }
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert(f.id.clone()));
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.file.cmp(&b.file)).then_with(|| a.rule.cmp(&b.rule)));
    let more_findings = findings.len().saturating_sub(MAX_FINDINGS);
    findings.truncate(MAX_FINDINGS);
    checked.sort();
    if let Some(why) = &r.stopped {
        r.not_checked.insert(0, why.clone());
    }
    ScopeResult {
        name: root.as_ref().map(|p| name_of(p)).unwrap_or_else(|| "Your own AI tool settings".into()),
        root: project.unwrap_or_default(),
        key,
        scope,
        scanned_at: warden_core::now_rfc3339(),
        findings,
        more_findings,
        checked_files: checked,
        not_checked: r.not_checked,
        stopped: r.stopped,
        files: r.files,
        reused,
        items: items.len(),
        ms: r.started.elapsed().as_millis() as u64,
    }
}

/// Keeps a result and writes what a person would want to see later into the audit log:
/// one record per finding the first time it is seen (rule, kind, validated name and file;
/// never text from the file), and one per check that the person started.
fn report(app: &AppRef, chain: &Chain, result: ScopeResult, trigger: &'static str) {
    let fresh: Vec<Finding> = {
        let mut base = chain.baseline.lock().unwrap();
        let fresh: Vec<Finding> = result.findings.iter().filter(|f| f.severity >= Level::Medium && !base.reported.contains(&f.id)).take(MAX_EVENTS_PER_CHECK).cloned().collect();
        base.reported.extend(fresh.iter().map(|f| f.id.clone()));
        // The oldest go first; a finding that is still there after that is recorded again.
        let over = base.reported.len().saturating_sub(MAX_REPORTED);
        base.reported.drain(..over);
        if !fresh.is_empty() {
            chain.save("baseline.json", &*base);
        }
        fresh
    };
    for f in &fresh {
        let severity = if f.severity == Level::High { Severity::High } else { Severity::Medium };
        app.record(Draft::new("chain", "chain.finding", "chain-scan").resource(f.file.clone()).severity(severity).details(json!({
            "id": f.id, "rule": f.rule, "kind": kind_word(f.kind), "item": f.item, "scope": f.scope, "project": f.project, "tool": f.tool, "change": f.change,
        })));
    }
    if trigger == "demand" {
        // The same counts as the page shows: without what the person chose to ignore.
        let ignored: HashSet<String> = chain.ignores.lock().unwrap().iter().map(|i| i.id.clone()).collect();
        let count = |level: Level| result.findings.iter().filter(|f| f.severity == level && !ignored.contains(&f.id)).count();
        let what = if result.scope == Scope::User { "your own AI tool settings".to_string() } else { result.root.clone() };
        app.record(Draft::new("chain", "chain.scan", "chain-scan").resource(what).details(json!({
            "scope": result.scope, "files": result.files, "items": result.items, "high": count(Level::High), "medium": count(Level::Medium), "ms": result.ms,
            "stopped": result.stopped.is_some(), "trigger": trigger,
        })));
    }
    let mut all = chain.results.lock().unwrap();
    match result.scope {
        Scope::User => all.user = Some(result),
        Scope::Project => {
            all.projects.retain(|p| p.key != result.key);
            all.projects.push(result);
            // The project checked longest ago makes room.
            while all.projects.len() > MAX_PROJECTS {
                let oldest = all.projects.iter().enumerate().min_by(|a, b| a.1.scanned_at.cmp(&b.1.scanned_at)).map(|(i, _)| i).unwrap_or(0);
                all.projects.remove(oldest);
            }
        }
    }
    chain.save("last_scan.json", &*all);
}

/// A folder the person or a tool named, as a project that may be checked.
fn project_folder(app: &AppRef, path: &str) -> Result<PathBuf, String> {
    let folder = fsafe::plain_dir(path.trim()).ok_or("This folder cannot be checked. It must be a folder on this PC's own disk, written with its full path, and not a network path or a link to another place.")?;
    let home = plain(&homes(app).home).map(|h| canon(&h)).unwrap_or_default();
    match too_broad(&canon(&folder), &home, &canon(&app.data), &[]) {
        Some(why) => Err(format!("{why} Your own AI tool settings are checked by \"Check my AI tools\".")),
        None => Ok(folder),
    }
}

/// A Guard session started in `folder`: remember where it works (for the "not trusted"
/// rule) and look at the project's AI files. Blocking; call it off the hook's path.
fn on_session_start(app: &AppRef, session: &str, folder: &Path) {
    let chain = chain(app);
    // Refused before anything in it is opened: a network path, a link, a folder that is gone.
    let Some(folder) = plain(folder) else { return };
    let key = canon(&folder);
    {
        let mut sessions = chain.sessions.write().unwrap();
        if sessions.len() >= MAX_SESSIONS {
            // The adviser falls back to the folder the tool reports for sessions it no longer knows.
            sessions.clear();
        }
        sessions.insert(session.to_string(), key.clone());
    }
    let home = plain(&homes(app).home).map(|h| canon(&h)).unwrap_or_default();
    if too_broad(&key, &home, &canon(&app.data), &[]).is_some() {
        return;
    }
    let Some(_busy) = Busy::start(&chain, &key) else { return };
    let result = check(&chain, &Where::Project(folder), AT_SESSION_START);
    report(app, &chain, result, "session");
}

struct ChainAdviser;

impl Adviser for ChainAdviser {
    fn name(&self) -> &'static str {
        "chain"
    }

    /// In a project the person marked "not trusted", ask before the actions that are also
    /// asked about after a prompt injection. Never an opinion that loosens anything: the
    /// answer is "ask" or nothing. Memory only.
    fn advise(&self, app: &AppRef, s: &SessionView, _a: &Action, fixed: &Assessment) -> Option<Advice> {
        if s.origin != Origin::Guard || fixed.rule != Rule::Allow {
            return None;
        }
        let category = fixed.findings.iter().map(|f| f.category).find(|c| CAREFUL.contains(c))?;
        let chain = loaded(app)?;
        // Where the session started (its true path, looked up then) and where the tool says it is now.
        let started = chain.sessions.read().unwrap().get(&s.key).cloned();
        let now = [&s.project, &s.cwd].into_iter().flatten().filter_map(|p| fsafe::lexical(p.to_str()?)).map(|p| p.to_lowercase());
        let folders: Vec<String> = started.into_iter().chain(now).collect();
        let untrusted = chain.untrusted.read().unwrap();
        let marked = untrusted.iter().find(|m| folders.iter().any(|f| inside(f, &m.key)))?;
        Some(Advice {
            source: "chain",
            floor: Rule::Ask,
            reason: format!("You marked this project ({}) as not trusted, so AgentWarden asks before an AI tool does this here.", rules::clean(&name_of(Path::new(&marked.path)), 60)),
            key: format!("untrusted:{}", serde_json::to_value(category).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()),
            evidence_seq: vec![marked.seq],
        })
    }

    fn session_started(&self, app: &AppRef, s: &SessionView) {
        let Some(folder) = s.project.clone().or_else(|| s.cwd.clone()) else { return };
        if s.origin != Origin::Guard || s.lab {
            return;
        }
        let (app, key) = (app.clone(), s.key.clone());
        let _ = std::thread::Builder::new().name("chain-check".into()).spawn(move || on_session_start(&app, &key, &folder));
    }

    fn session_ended(&self, app: &AppRef, s: &SessionView) {
        if let Some(chain) = loaded(app) {
            chain.sessions.write().unwrap().remove(&s.key);
        }
    }
}

/// Starts this part: loads what it remembered and registers its adviser (see `crate::advise`).
pub fn start(app: &AppRef) {
    chain(app);
    crate::advise::register(Arc::new(ChainAdviser));
}

// ---------------------------------------------------------------- HTTP API

pub struct ChainErr(StatusCode, String);

impl IntoResponse for ChainErr {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

fn bad(msg: impl Into<String>) -> ChainErr {
    ChainErr(StatusCode::BAD_REQUEST, msg.into())
}

type R<T> = Result<T, ChainErr>;

/// Starting a check, ignoring a finding and marking a project are the person's own
/// decisions. (The middleware already keeps the analyst's and the hook's tokens out.)
fn user_only(c: &Caller) -> R<()> {
    if c.cred != Cred::User {
        return Err(ChainErr(StatusCode::FORBIDDEN, "only the person at the dashboard can do this".into()));
    }
    Ok(())
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> R<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| ChainErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn get_chain(State(app): State<AppRef>, Extension(c): Extension<Caller>) -> Json<Value> {
    let chain = chain(&app);
    // Text from the person's files is for the person: the analyst's token gets the rest.
    let person = c.cred == Cred::User;
    let ignores = chain.ignores.lock().unwrap().clone();
    let untrusted = chain.untrusted.read().unwrap().clone();
    let all = chain.results.lock().unwrap();
    let scopes: Vec<&ScopeResult> = all.user.iter().chain(all.projects.iter()).collect();
    let findings: Vec<Value> = scopes
        .iter()
        .flat_map(|r| &r.findings)
        .map(|f| {
            let (why, todo) = rules::advice(&f.rule);
            let ignored = ignores.iter().find(|i| i.id == f.id).map(|i| json!({ "reason": i.reason, "ts": i.ts }));
            json!({
                "id": f.id, "rule": f.rule, "severity": f.severity, "scope": f.scope, "project": f.project, "tool": f.tool,
                "item": { "kind": kind_word(f.kind), "name": f.item }, "file": f.file, "plain": f.plain, "why": why, "do": todo,
                "excerpt": f.excerpt.as_ref().filter(|_| person), "change": f.change, "ignored": ignored,
            })
        })
        .collect();
    let open = |level: &str| findings.iter().filter(|f| f["severity"] == level && f["ignored"].is_null()).count();
    let mut projects: Vec<Value> = all
        .projects
        .iter()
        .map(|p| {
            let count = |level: Level| p.findings.iter().filter(|f| f.severity == level && !ignores.iter().any(|i| i.id == f.id)).count();
            json!({ "path": p.root, "name": p.name, "state": if untrusted.iter().any(|m| m.key == p.key) { "untrusted" } else { "checked" },
                "last_scan": p.scanned_at, "high": count(Level::High), "medium": count(Level::Medium), "stopped": p.stopped })
        })
        .collect();
    // A project can be marked without ever having been checked.
    for m in untrusted.iter().filter(|m| !all.projects.iter().any(|p| p.key == m.key)) {
        projects.push(json!({ "path": m.path, "name": name_of(Path::new(&m.path)), "state": "untrusted", "last_scan": null, "high": 0, "medium": 0, "stopped": null }));
    }
    Json(json!({
        "scanning": !chain.busy.lock().unwrap().is_empty(),
        "last_scan": scopes.iter().map(|r| r.scanned_at.as_str()).max(),
        "summary": {
            "files": scopes.iter().map(|r| r.files).sum::<usize>(), "items": scopes.iter().map(|r| r.items).sum::<usize>(),
            "high": open("high"), "medium": open("medium"), "info": open("info"),
            "changed": findings.iter().filter(|f| f["rule"] == rules::CHANGED).count(),
            "ignored": findings.iter().filter(|f| !f["ignored"].is_null()).count(),
            "more_findings": scopes.iter().map(|r| r.more_findings).sum::<usize>(),
            "stopped": scopes.iter().any(|r| r.stopped.is_some()),
        },
        "findings": findings,
        "projects": projects,
        "scopes": scopes.iter().map(|r| json!({
            "scope": r.scope, "root": r.root, "name": r.name, "scanned_at": r.scanned_at, "files": r.files, "reused": r.reused, "items": r.items,
            "ms": r.ms, "stopped": r.stopped, "checked_files": r.checked_files, "not_checked": r.not_checked,
        })).collect::<Vec<_>>(),
        "caps": { "files": ON_DEMAND.files, "file_kb": ON_DEMAND.file_bytes / 1024, "total_mb": ON_DEMAND.total_bytes >> 20, "entries": ON_DEMAND.entries, "depth": ON_DEMAND.depth, "seconds": ON_DEMAND.time.as_secs() },
    }))
}

#[derive(Deserialize)]
struct ScanReq {
    project: Option<String>,
}

/// `POST /api/chain/scan {project?}`: checks one project folder, or without one the
/// person's own settings and every project checked before. Answers at once; the result
/// is in `GET /api/chain` when `scanning` is false again.
async fn post_scan(State(app): State<AppRef>, Extension(c): Extension<Caller>, body: Option<Json<ScanReq>>) -> R<Json<Value>> {
    user_only(&c)?;
    let project = body.and_then(|b| b.0.project).filter(|p| !p.trim().is_empty());
    let folder = match project {
        Some(p) => {
            let app = app.clone();
            Some(blocking(move || project_folder(&app, &p)).await?.map_err(bad)?)
        }
        None => None,
    };
    let chain = chain(&app);
    let Some(busy) = Busy::start(&chain, "demand") else { return Ok(Json(json!({ "started": false, "scanning": true }))) };
    let spawned = std::thread::Builder::new().name("chain-check".into()).spawn(move || {
        let _busy = busy;
        let places: Vec<Where> = match folder {
            Some(f) => vec![Where::Project(f)],
            None => {
                let known: Vec<String> = chain.results.lock().unwrap().projects.iter().map(|p| p.root.clone()).collect();
                std::iter::once(Where::User(homes(&app))).chain(known.iter().filter_map(|p| fsafe::plain_dir(p)).map(Where::Project)).collect()
            }
        };
        for place in &places {
            let result = check(&chain, place, ON_DEMAND);
            report(&app, &chain, result, "demand");
        }
    });
    spawned.map_err(|e| ChainErr(StatusCode::INTERNAL_SERVER_ERROR, format!("the check could not be started: {e}")))?;
    Ok(Json(json!({ "started": true })))
}

#[derive(Deserialize)]
struct IgnoreReq {
    id: String,
    reason: String,
}

/// `POST /api/chain/ignore {id, reason}`: hides a finding until the risky part changes.
/// For "new or changed since the last check" it means "I made this change".
async fn post_ignore(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(b): Json<IgnoreReq>) -> R<Json<Value>> {
    user_only(&c)?;
    let reason = rules::clean(&b.reason, 200);
    if reason.chars().count() < 3 {
        return Err(bad("Say in a few words why (at least 3 characters), so you know later."));
    }
    let chain = chain(&app);
    let found = {
        let all = chain.results.lock().unwrap();
        all.user.iter().chain(all.projects.iter()).flat_map(|r| &r.findings).find(|f| f.id == b.id).cloned()
    };
    let f = found.ok_or_else(|| ChainErr(StatusCode::NOT_FOUND, "That finding is no longer in the list. Check again to see the present state.".into()))?;
    let ts = warden_core::now_rfc3339();
    if let Some((key, fp)) = &f.accept {
        {
            let mut base = chain.baseline.lock().unwrap();
            base.items.insert(key.clone(), fp.clone());
            chain.save("baseline.json", &*base);
        }
        let mut all = chain.results.lock().unwrap();
        let Results { user, projects } = &mut *all;
        for r in user.iter_mut().chain(projects.iter_mut()) {
            r.findings.retain(|x| x.id != f.id);
        }
        chain.save("last_scan.json", &*all);
    } else {
        let mut ignores = chain.ignores.lock().unwrap();
        ignores.retain(|i| i.id != f.id);
        ignores.push(Ignore { id: f.id.clone(), reason: reason.clone(), ts: ts.clone(), rule: f.rule.clone(), file: f.file.clone() });
        // The oldest answer goes first; its finding then shows again.
        let over = ignores.len().saturating_sub(MAX_IGNORES);
        ignores.drain(..over);
        chain.save("ignores.json", &*ignores);
    }
    // The reason is the person's own note and stays in AgentWarden's file, not in the log.
    app.record(Draft::new("chain", "chain.ignored", "user").resource(f.file.clone()).details(json!({ "id": f.id, "rule": f.rule, "kind": kind_word(f.kind), "item": f.item, "by": c.actor })));
    Ok(Json(json!({ "ignored": { "reason": reason, "ts": ts } })))
}

async fn delete_ignore(State(app): State<AppRef>, Extension(c): Extension<Caller>, UrlPath(id): UrlPath<String>) -> R<Json<Value>> {
    user_only(&c)?;
    let chain = chain(&app);
    let mut ignores = chain.ignores.lock().unwrap();
    let before = ignores.len();
    ignores.retain(|i| i.id != id);
    if ignores.len() != before {
        chain.save("ignores.json", &*ignores);
    }
    Ok(Json(json!({ "ignored": null })))
}

#[derive(Deserialize)]
struct ProjectReq {
    path: String,
    state: String,
}

/// `PUT /api/chain/projects {path, state: "untrusted" | "trusted"}`. Marking is refused
/// for folders that are more than a project; taking a mark away always works.
async fn put_project(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(b): Json<ProjectReq>) -> R<Json<Value>> {
    user_only(&c)?;
    let chain = chain(&app);
    let state = b.state.as_str();
    let (path, key) = match state {
        "untrusted" => {
            let (app2, chain2, path) = (app.clone(), chain.clone(), b.path.clone());
            blocking(move || -> Result<(String, String), String> {
                let folder = fsafe::plain_dir(path.trim()).ok_or("This folder cannot be marked. It must be a folder on this PC's own disk, written with its full path, and not a network path or a link to another place.")?;
                let key = canon(&folder);
                let home = plain(&homes(&app2).home).map(|h| canon(&h)).unwrap_or_default();
                let known: Vec<String> = chain2.results.lock().unwrap().projects.iter().map(|p| p.key.clone()).collect();
                match too_broad(&key, &home, &canon(&app2.data), &known) {
                    Some(why) => Err(format!("{why} Marking it would make AgentWarden ask about work in every project inside it.")),
                    None => Ok((folder.display().to_string(), key)),
                }
            })
            .await?
            .map_err(bad)?
        }
        // Taking a mark away always works: by the path as written (also for a folder that is
        // gone), or by the folder's true path when it was written differently.
        "trusted" => {
            let written = b.path.trim().trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase();
            let path = b.path.clone();
            let real = blocking(move || fsafe::plain_dir(path.trim()).map(|f| canon(&f))).await?;
            let known = chain.untrusted.read().unwrap().iter().find(|m| m.path.to_lowercase() == written || Some(&m.key) == real.as_ref()).map(|m| m.key.clone());
            (b.path.trim().to_string(), known.unwrap_or(written))
        }
        _ => return Err(bad("state must be \"untrusted\" or \"trusted\"")),
    };
    let marked = state == "untrusted";
    {
        let untrusted = chain.untrusted.read().unwrap();
        let listed = untrusted.iter().any(|m| m.key == key);
        if marked && !listed && untrusted.len() >= MAX_UNTRUSTED {
            return Err(bad(format!("{MAX_UNTRUSTED} projects are already marked as not trusted. Take one off the list first.")));
        }
        if marked == listed {
            return Ok(Json(json!({ "path": path, "state": state })));
        }
    }
    let ev = app.record(
        Draft::new("chain", "chain.project", "user").resource(path.clone()).severity(if marked { Severity::Medium } else { Severity::Info }).details(json!({ "state": state, "by": c.actor })),
    );
    let mut untrusted = chain.untrusted.write().unwrap();
    untrusted.retain(|m| m.key != key);
    if marked {
        untrusted.push(Marked { path: path.clone(), key, ts: ev.ts.clone(), seq: ev.seq });
    }
    chain.save("projects.json", &*untrusted);
    Ok(Json(json!({ "path": path, "state": state })))
}

/// `GET /api/chain/file/{finding id}`: the text of the file a finding is about, for
/// reading in the dashboard. The file is never opened with a program. Invisible
/// characters are written out so hidden parts can be seen.
async fn get_file(State(app): State<AppRef>, Extension(c): Extension<Caller>, UrlPath(id): UrlPath<String>) -> R<Json<Value>> {
    user_only(&c)?;
    let chain = chain(&app);
    let file = {
        let all = chain.results.lock().unwrap();
        all.user.iter().chain(all.projects.iter()).flat_map(|r| &r.findings).find(|f| f.id == id).map(|f| f.file.clone())
    };
    let file = file.ok_or_else(|| ChainErr(StatusCode::NOT_FOUND, "That finding is no longer in the list.".into()))?;
    let shown = file.clone();
    let text = blocking(move || {
        let path = PathBuf::from(&file);
        // Checked again now: a folder on the way may have become a link since the check.
        // A skill is shown by its folder: its SKILL.md is what the AI reads first.
        let target = match plain(&path) {
            Some(skill) => skill.join("SKILL.md"),
            None => plain(path.parent()?)?.join(path.file_name()?),
        };
        fsafe::read_file(&target, ON_DEMAND.file_bytes).map(|b| (target.display().to_string(), rules::visible_text(&String::from_utf8_lossy(&b))))
    })
    .await?;
    match text {
        Some((path, text)) => Ok(Json(json!({ "path": path, "text": redacted(text) }))),
        None => Err(ChainErr(StatusCode::NOT_FOUND, format!("{shown} cannot be shown: it is gone, too big, or no longer a plain file on this disk."))),
    }
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/chain", get(get_chain))
        .route("/api/chain/scan", post(post_scan))
        .route("/api/chain/ignore", post(post_ignore))
        .route("/api/chain/ignore/{id}", delete(delete_ignore))
        .route("/api/chain/projects", put(put_project))
        .route("/api/chain/file/{id}", get(get_file))
}
