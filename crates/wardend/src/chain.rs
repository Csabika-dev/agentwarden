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
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use warden_core::chain::{self as rules, FileKind, FileScan, ItemKind, Level, Scope};
use warden_core::event::{Draft, Severity};
use warden_core::guard::{named, tainted_asks, Action, ActionKind, Assessment, Category, Finding as Risk, Rule};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::api::{Caller, Cred};
use crate::fsafe;
use crate::state::AppRef;

#[cfg(test)]
mod tests;

/// What separates the folders of a path here.
const SEP: char = std::path::MAIN_SEPARATOR;

/// How far one check goes. Whatever stops a check early is said in its result.
#[derive(Debug, Clone, Copy)]
pub struct Caps {
    /// Files read.
    pub files: usize,
    /// Size of one file; a bigger one is not read at all, and that is reported.
    pub file_bytes: u64,
    /// The same for a tool's settings file. `.claude.json` holds everything Claude Code
    /// remembers and grows far past the other limit, and its servers must still be seen.
    pub settings_bytes: u64,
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
    /// The dashboard's full check, as opposed to the quick look when an AI tool starts.
    pub thorough: bool,
}

/// "Check my AI tools" in the dashboard.
pub const ON_DEMAND: Caps =
    Caps { files: 400, file_bytes: 256 * 1024, settings_bytes: 4 << 20, total_bytes: 16 << 20, entries: 20_000, depth: 4, time: Duration::from_secs(10), settle: Duration::from_millis(700), thorough: true };
/// When an AI tool starts working in a project: smaller, because it runs unasked.
pub const AT_SESSION_START: Caps =
    Caps { files: 200, file_bytes: 256 * 1024, settings_bytes: 4 << 20, total_bytes: 8 << 20, entries: 5_000, depth: 2, time: Duration::from_secs(3), settle: Duration::ZERO, thorough: false };

const MAX_FINDINGS: usize = 500;
const MAX_PROJECTS: usize = 50;
const MAX_IGNORES: usize = 500;
const MAX_UNTRUSTED: usize = 100;
const MAX_BASELINE: usize = 5000;
const MAX_REPORTED: usize = 2000;
const MAX_EVENTS_PER_CHECK: usize = 20;
const MAX_SKILLS: usize = 100;
const MAX_SKILL_FILES: usize = 200;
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
/// Antigravity's hook files: free names at the top instead of a "hooks" key.
const HOOKS: FileKind = FileKind::Hooks;
/// Text the AI reads as instructions.
const TEXT: FileKind = FileKind::Instructions;

// Where each tool keeps what it loads: docs/tool-facts/<tool>.md. Paths below the home folder.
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
    (".copilot/settings.json", JSON, "copilot"),
    (".copilot/copilot-instructions.md", TEXT, "copilot"),
    (".cursor/mcp.json", JSON, "cursor"),
    (".cursor/hooks.json", JSON, "cursor"),
    (".grok/config.toml", TOML, "grok"),
    (".grok/AGENTS.md", TEXT, "grok"),
    (".gemini/settings.json", JSON, "gemini"),
    (".gemini/GEMINI.md", TEXT, "gemini"),
    (".gemini/AGENTS.md", TEXT, "antigravity"),
    (".gemini/config/AGENTS.md", TEXT, "antigravity"),
    (".gemini/config/GEMINI.md", TEXT, "antigravity"),
    (".gemini/config/mcp_config.json", JSON, "antigravity"),
    (".gemini/config/hooks.json", HOOKS, "antigravity"),
    // VS Code as a Flatpak (Linux).
    (".var/app/com.visualstudio.code/config/Code/User/mcp.json", JSON, "vscode"),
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
/// Below `%APPDATA%` (true) or `%LOCALAPPDATA%` (false), or what stands for them on Linux and
/// macOS (see `crate::guard::appdata`). Claude Desktop's file has more than one possible place
/// (tool-facts/claude.md), so every one that exists is read.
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
    (".github/copilot/settings.local.json", JSON, "copilot"),
    (".github/copilot-instructions.md", TEXT, "copilot"),
    (".github/mcp.json", JSON, "copilot"),
    (".copilot/mcp-config.json", JSON, "copilot"),
    (".agents/hooks.json", HOOKS, "antigravity"),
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
/// Windows: folders directly in the home folder that hold far more than one project.
#[cfg(windows)]
const BROAD_NAMES: [&str; 9] = ["documents", "desktop", "downloads", "appdata", "pictures", "music", "videos", "onedrive", "source"];

/// The folders a person's own AI tool settings live in.
#[derive(Debug, Clone)]
pub struct Homes {
    pub home: PathBuf,
    pub appdata: PathBuf,
    pub local: PathBuf,
}

impl Homes {
    /// The layout `WARDEN_HOME` gives on Windows; the tests use it everywhere.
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
    /// The file's path for showing: characters that cannot be seen are written out.
    pub file: String,
    /// The path as it is on disk, when showing it changed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_file: Option<String>,
    pub plain: String,
    /// Text from the file. Kept here and shown as text; never put into the audit log.
    pub excerpt: Option<String>,
    /// "new" or "changed" since the last check.
    pub change: Option<String>,
    /// For a "changed" finding: the remembered entry (key, fingerprint) that the person's "I made this change" updates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accept: Option<(String, String)>,
}

/// A path for showing and for the audit log: a name made to look like another one with
/// characters that cannot be seen is written out.
fn shown(path: &Path) -> String {
    rules::visible_text(&path.display().to_string())
}

impl Finding {
    /// A finding about the file or folder at `path`. Who it belongs to is filled in by the caller.
    fn about(path: &Path, rule: &str, severity: Level, kind: ItemKind, item: &str, plain: String) -> Finding {
        let (raw, file) = (path.display().to_string(), shown(path));
        let raw_file = (raw != file).then_some(raw);
        Finding { id: String::new(), rule: rule.to_string(), severity, scope: Scope::User, project: None, tool: String::new(), kind, item: item.to_string(), file, raw_file, plain, excerpt: None, change: None, accept: None }
    }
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
    /// Whether this check could say what is new or changed since the last one.
    #[serde(default)]
    pub changes_checked: bool,
    /// The dashboard's full check; false for the quick look when an AI tool started.
    #[serde(default)]
    pub thorough: bool,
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
    /// One check at a time: two at once would each compare with a memory the other is changing.
    turn: Mutex<()>,
    /// Why the last write to `<data>\chain\` failed, and whether the audit log has it yet.
    save_error: Mutex<Option<(String, bool)>>,
    /// Files of this part that could not be read at start and were begun again, until they are next written.
    lost: Mutex<Vec<&'static str>>,
}

static STATES: Mutex<Vec<(PathBuf, Arc<Chain>)>> = Mutex::new(Vec::new());

/// The projects the person marked as not trusted.
const MARKS: &str = "projects.json";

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
    let mut lost = vec![];
    // Nothing from a file that was there: it is damaged, or another program has it open.
    fn load<T: DeserializeOwned + Default>(app: &AppRef, dir: &Path, name: &'static str, lost: &mut Vec<&'static str>) -> T {
        let path = dir.join(name);
        let was_there = path.is_file();
        let value: Option<T> = crate::follow::load(app, &path);
        if was_there && value.is_none() {
            lost.push(name);
        }
        value.unwrap_or_default()
    }
    let marks = dir.join(MARKS);
    let were_there = marks.is_file();
    let untrusted: Option<Vec<Marked>> = crate::follow::load_or_say(app, &marks, "marks", marks_read);
    if were_there && untrusted.is_none() {
        lost.push(MARKS);
    }
    let c = Arc::new(Chain {
        results: Mutex::new(load(app, &dir, "last_scan.json", &mut lost)),
        baseline: Mutex::new(load(app, &dir, "baseline.json", &mut lost)),
        ignores: Mutex::new(load(app, &dir, "ignores.json", &mut lost)),
        untrusted: RwLock::new(untrusted.unwrap_or_default()),
        sessions: RwLock::default(),
        cache: Mutex::default(),
        busy: Mutex::default(),
        turn: Mutex::default(),
        save_error: Mutex::default(),
        lost: Mutex::new(lost),
        dir,
    });
    states.push((app.data.clone(), c.clone()));
    c
}

/// Another program had the list open at the start, and now it could be read. (Nobody could mark a
/// project meanwhile: see `put_project`.)
fn marks_read(app: &AppRef, list: Option<Vec<Marked>>) -> bool {
    let chain = chain(app);
    *chain.untrusted.write().unwrap() = list.unwrap_or_default();
    chain.lost.lock().unwrap().retain(|n| *n != MARKS);
    true
}

impl Chain {
    /// Writes one of this part's files. A failure is kept, so the page can say that what
    /// was learned and decided will be gone after a restart; the next good write clears it.
    fn save<T: Serialize>(&self, name: &str, value: &T) -> Result<(), String> {
        let done = crate::follow::save(&self.dir.join(name), value).map_err(|e| format!("{e:#}"));
        let mut kept = self.save_error.lock().unwrap();
        match &done {
            Ok(()) => {
                *kept = None;
                self.lost.lock().unwrap().retain(|n| *n != name);
            }
            Err(e) if kept.is_none() => *kept = Some((e.clone(), false)),
            Err(_) => {}
        }
        done
    }

    /// Puts a failed write into the audit log, once each time writing stops working.
    fn tell_save_error(&self, app: &AppRef) {
        let mut kept = self.save_error.lock().unwrap();
        if let Some((why, told)) = kept.as_mut().filter(|(_, told)| !*told) {
            *told = true;
            app.record(Draft::new("chain", "chain.save_failed", "chain-scan").resource(shown(&self.dir)).severity(Severity::Medium).details(json!({ "error": rules::clean(why, 200) })));
        }
    }

    /// One check and its report at a time.
    fn turn(&self) -> std::sync::MutexGuard<'_, ()> {
        self.turn.lock().unwrap_or_else(|e| e.into_inner())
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
/// capitals cannot make one folder look like two. Where the disk tells capital letters apart
/// they are two, and it stays as it is. Only for folders from `fsafe::plain_dir`.
fn canon(p: &Path) -> String {
    let full = std::fs::canonicalize(p).ok().and_then(|c| c.to_str().map(|s| s.trim_start_matches(r"\\?\").to_string())).unwrap_or_else(|| p.display().to_string());
    let full = full.trim_end_matches(SEP);
    if fsafe::tells_case_apart(p) { full.to_string() } else { full.to_lowercase() }
}

fn inside(folder: &str, root: &str) -> bool {
    folder == root || folder.strip_prefix(root).is_some_and(|rest| rest.starts_with(SEP))
}

fn name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// What a folder (from [`canon`]) is that holds far more than one project.
#[cfg(windows)]
fn broad(folder: &str, home: &str) -> Option<fsafe::Broad> {
    let below_home = folder.strip_prefix(home).and_then(|r| r.strip_prefix('\\'));
    if folder.len() <= 2 {
        Some(fsafe::Broad::Disk)
    } else if below_home.is_some_and(|rest| BROAD_NAMES.contains(&rest) || rest.starts_with("onedrive -") && !rest.contains('\\')) {
        Some(fsafe::Broad::Many)
    } else {
        [r"c:\windows", r"c:\program files", r"c:\program files (x86)", r"c:\programdata"].iter().any(|w| inside(folder, w)).then_some(fsafe::Broad::System)
    }
}

#[cfg(not(windows))]
fn broad(folder: &str, home: &str) -> Option<fsafe::Broad> {
    fsafe::unix_broad(if folder.is_empty() { "/" } else { folder }, home)
}

/// Why a folder is too much to be "a project", if it is: `home` and `known` are canonical.
fn too_broad(folder: &str, home: &str, data: &str, known: &[String]) -> Option<String> {
    let what = broad(folder, home);
    if what == Some(fsafe::Broad::Disk) {
        Some("That is a whole drive, not a project.".into())
    } else if inside(home, folder) {
        Some("That is your home folder or a folder above it, not a project.".into())
    } else if what == Some(fsafe::Broad::Many) {
        Some("That folder holds much more than one project. Choose the project's own folder.".into())
    } else if inside(data, folder) || inside(folder, data) {
        Some("That is AgentWarden's own folder.".into())
    } else if what == Some(fsafe::Broad::System) {
        Some(format!("That is a {} folder, not a project.", if cfg!(windows) { "Windows" } else { "system" }))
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
        let line = format!("{}: {why}", shown(path));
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

    /// Waits a moment before a second look at a file, for the few files per check that get one.
    fn wait(&mut self) -> bool {
        if self.caps.settle.is_zero() || self.second_looks == 0 {
            return false;
        }
        self.second_looks -= 1;
        std::thread::sleep(self.caps.settle);
        true
    }

    /// The file's bytes. `Err(Some(why))` when this one file could not be read;
    /// `Err(None)` when the check has reached a limit and reads nothing more.
    fn read(&mut self, path: &Path, max: u64) -> Result<Vec<u8>, Option<String>> {
        if !self.in_time() {
            return Err(None);
        }
        // [decoy] AgentWarden's own decoy keys are not the person's files: passed over.
        if crate::decoy::is_decoy_path(path) {
            return Err(None);
        }
        if self.files >= self.caps.files {
            self.stop(format!("The check stopped after reading {} files: there are more here than it reads. What it found until then is shown.", self.caps.files), true, true);
            return Err(None);
        }
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.len() > max) {
            let limit = if max >= 1 << 20 { format!("{} MB", max >> 20) } else { format!("{} KB", max >> 10) };
            return Err(Some(format!("it is bigger than AgentWarden reads ({limit})")));
        }
        let mut bytes = fsafe::read_file(path, max);
        // Another program may have had it open just then.
        if bytes.is_none() && self.wait() {
            bytes = fsafe::read_file(path, max);
        }
        let Some(bytes) = bytes else {
            let why = if cfg!(windows) { "another program had it locked" } else { "AgentWarden may not read it" };
            return Err(Some(format!("it is a link to another place, is not kept on this disk, or {why}")));
        };
        self.files += 1;
        self.bytes += bytes.len() as u64;
        if self.bytes > self.caps.total_bytes {
            self.stop(format!("The check stopped after reading {} MB: there is more here than it reads. What it found until then is shown.", self.caps.total_bytes >> 20), true, true);
        }
        Ok(bytes)
    }
}

/// What is at a place whose name is known.
enum Look {
    File(PathBuf),
    Folder(PathBuf),
    /// A link or junction (the path is the link itself): reported, never followed.
    Link(PathBuf),
    Nothing,
}

/// Follows `rel` ("a/b/c") below `root` one name at a time. Each name is asked for
/// itself, so however much else is in a folder cannot hide a file whose name is known.
fn look(root: &Path, rel: &str) -> Look {
    let mut at = root.to_path_buf();
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        at.push(part);
        // Says what the name itself is; a link is not followed to answer.
        let Ok(meta) = std::fs::symlink_metadata(&at) else { return Look::Nothing };
        if meta.file_type().is_symlink() {
            return Look::Link(at);
        }
        if parts.peek().is_none() {
            return if meta.is_dir() { Look::Folder(at) } else { Look::File(at) };
        }
        if !meta.is_dir() {
            break;
        }
    }
    Look::Nothing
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
    /// The file it is in (for a skill: its folder), as a path below the scope's folder.
    rel: String,
    kind: ItemKind,
    name: String,
    fingerprint: String,
    path: PathBuf,
    tool: &'static str,
}

#[derive(Default)]
struct Found {
    files: Vec<Candidate>,
    skills: Vec<Skill>,
    /// Known names that are links: not followed, and reported as not checked.
    links: Vec<Candidate>,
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
        } else {
            r.skip(&path, "more folders down than the check goes, so nothing in it was read");
        }
    }
}

fn gather(r: &mut Reader, root: &Path, files: &[(&str, FileKind, &'static str)], dirs: &[(&str, DirKind, &'static str)], out: &mut Found) {
    for &(rel, kind, tool) in files {
        let c = |path| Candidate { path, rel: rel.to_string(), kind, tool, skill: None };
        match look(root, rel) {
            Look::File(path) => out.files.push(c(path)),
            Look::Link(path) => out.links.push(c(path)),
            _ => {}
        }
    }
    for &(rel, kind, tool) in dirs {
        let dir = match look(root, rel) {
            Look::Folder(dir) => dir,
            Look::Link(path) => {
                out.links.push(Candidate { path, rel: rel.to_string(), kind: TEXT, tool, skill: None });
                continue;
            }
            _ => continue,
        };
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
    // The project folder's own rules files are asked for by name: neither a crowd of
    // other files nor a link in their place keeps them out of the result.
    for (name, tool) in RULES_NAMES {
        let c = |path| Candidate { path, rel: name.to_string(), kind: TEXT, tool, skill: None };
        match look(root, name) {
            Look::File(path) => out.files.push(c(path)),
            Look::Link(path) => out.links.push(c(path)),
            _ => {}
        }
    }
    // Level by level, so that when a limit is reached it is the folders furthest down that are left out.
    let mut todo = VecDeque::from([(root.to_path_buf(), String::new(), 0)]);
    let mut too_deep = false;
    while let Some((dir, rel, depth)) = todo.pop_front() {
        for (path, is_dir) in r.list(&dir) {
            let name = name_of(&path);
            let rel = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            if !is_dir {
                if let Some(&(_, tool)) = RULES_NAMES.iter().find(|(n, _)| depth > 0 && n.eq_ignore_ascii_case(&name)) {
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

/// The files of a skill that are new or have other content than `before` remembers
/// (both as lines of "name=hash"). Empty when that cannot be told.
fn changed_files(before: &str, now: &str) -> Vec<String> {
    let old: HashMap<&str, &str> = before.lines().filter_map(|l| l.rsplit_once('=')).collect();
    now.lines().filter_map(|l| l.rsplit_once('=')).filter(|(name, hash)| !old.is_empty() && old.get(name) != Some(hash)).map(|(name, _)| name.to_string()).collect()
}

/// A few names for a sentence, cleaned, with the rest counted.
fn listed(names: &[String]) -> String {
    let first: Vec<String> = names.iter().take(4).map(|n| rules::clean(n, 80)).collect();
    let more = names.len() - first.len();
    format!("{}{}", first.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() })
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
    // [decoy] a decoy key's value is never shown as if it were the person's
    let s = if crate::decoy::contains_decoy(&s) { crate::decoy::hide_decoys(&s) } else { s };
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
                let Some(base) = plain(if roaming { &h.appdata } else { &h.local }) else { continue };
                let c = |path| Candidate { path, rel: format!("appdata/{rel}"), kind: JSON, tool, skill: None };
                match look(&base, rel) {
                    Look::File(path) => found.files.push(c(path)),
                    Look::Link(path) => found.links.push(c(path)),
                    _ => {}
                }
            }
        }
        Where::Project(p) => gather(&mut r, p, PROJECT_FILES, PROJECT_DIRS, &mut found),
    }

    let own_hook = crate::guard::hook_program().ok().and_then(|p| p.to_str().map(str::to_string));
    // The safety skill teaches an AI to spot hidden instructions, and quotes some to do so. As
    // AgentWarden wrote it, it is neither a finding nor news; with one letter changed it is.
    let own_skill = hash(crate::integrations::skill_text().as_bytes());
    let project = root.as_ref().map(|p| p.display().to_string());
    let mut findings: Vec<Finding> = vec![];
    let mut checked: Vec<String> = vec![];
    let mut items: Vec<Seen> = vec![];
    let mut hashes: HashMap<String, String> = HashMap::new();
    let mut scripts: Vec<(String, &'static str)> = vec![];
    let mut unreadable = false;
    let mut reused = 0;

    // `evidence` is what a finding hangs on: when it changes, the finding is a new one,
    // and an earlier "ignore" no longer covers it.
    let finding = |c: &Candidate, rule: &str, level: Level, kind: ItemKind, item: &str, plain: String, evidence: &[&str]| {
        let id: Vec<&str> = [rule, key.as_str(), c.rel.as_str(), kind_word(kind), item].into_iter().chain(evidence.iter().copied()).collect();
        Finding { id: rules::fingerprint(&id)[..16].to_string(), scope, project: project.clone(), tool: c.tool.to_string(), ..Finding::about(&c.path, rule, level, kind, item, plain) }
    };
    let mut read_one = |r: &mut Reader, c: &Candidate, skills: &[Skill], findings: &mut Vec<Finding>, scripts: &mut Vec<(String, &'static str)>| {
        let name = rules::safe_name(if c.kind == FileKind::Script { c.rel.rsplit('/').next().unwrap_or(&c.rel) } else { &c.rel });
        let settings = c.kind != TEXT && c.kind != FileKind::Script;
        let max = if settings { r.caps.settings_bytes } else { r.caps.file_bytes };
        let mut bytes = match r.read(&c.path, max) {
            Ok(bytes) => bytes,
            Err(None) => return,
            Err(Some(why)) => {
                // A known file that stays unread is said, not passed over: the risky part
                // could be in it. What it holds is out of sight, not gone.
                unreadable = true;
                findings.push(finding(c, rules::COULD_NOT_READ, Level::Medium, ItemKind::Settings, &name, format!("This file was not checked: {why}."), &[why.as_str()]));
                return;
            }
        };
        let mut digest = hash(&bytes);
        let cache_key = (key.clone(), c.rel.clone());
        let cached = chain.cache.lock().unwrap().get(&cache_key).filter(|(h, _)| *h == digest).map(|(_, s)| s.clone());
        let scan = match cached {
            Some(s) => {
                reused += 1;
                s
            }
            None if c.skill.is_some() && digest == own_skill => FileScan::default(),
            None => {
                let mut scan = rules::scan_file(c.kind, scope, &name, &String::from_utf8_lossy(&bytes), own_hook.as_deref());
                // The tool may have been in the middle of saving it.
                if scan.unreadable && r.wait() {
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
        checked.push(shown(&c.path));
        hashes.insert(c.rel.clone(), digest.clone());
        if scan.unreadable {
            unreadable = true;
            findings.push(finding(c, rules::COULD_NOT_READ, Level::Info, ItemKind::Settings, &name, "This file is not written the way the tool expects, so AgentWarden could not read it and nothing in it was checked.".into(), &[]));
        }
        for h in &scan.hits {
            // A finding inside a skill folder belongs to the skill.
            let (kind, item) = match c.skill {
                Some(i) => (ItemKind::Skill, skills[i].name.as_str()),
                None => (h.kind, h.item.as_str()),
            };
            // What an "ignore" is tied to besides the risky part itself: the whole file for
            // a script or a rules file (any new line could be the next risky one), else
            // the server or hook the finding is about.
            let version = if settings { scan.items.iter().find(|i| i.kind == h.kind && i.name == h.item).map(|i| i.fingerprint.as_str()).unwrap_or("") } else { digest.as_str() };
            findings.push(Finding { excerpt: h.excerpt.clone().map(redacted), ..finding(c, h.rule, h.level, kind, item, h.plain.clone(), &[h.evidence.as_str(), version]) });
        }
        for i in &scan.items {
            items.push(Seen { rel: c.rel.clone(), kind: i.kind, name: i.name.clone(), fingerprint: i.fingerprint.clone(), path: c.path.clone(), tool: c.tool });
        }
        scripts.extend(scan.scripts.iter().map(|s| (s.clone(), c.tool)));
    };
    // First what is compared with the last check: settings, hook files and skills.
    for c in &found.files {
        read_one(&mut r, c, &found.skills, &mut findings, &mut scripts);
    }
    let changes_checked = r.stopped.is_none();
    if let Some(root) = &root {
        // Then the rules files in the project's folders. A big project ends the check
        // here, and everything above has been read by then.
        let mut below = Found::default();
        rules_below(&mut r, root, &mut below);
        for c in &below.files {
            read_one(&mut r, c, &found.skills, &mut findings, &mut vec![]);
        }
        // Last the scripts in the project that its hooks run: what they do is what the hook does.
        scripts.sort();
        scripts.dedup_by(|a, b| a.0 == b.0);
        for (rel, tool) in scripts.into_iter().take(MAX_HOOK_SCRIPTS) {
            if found.files.iter().chain(&below.files).any(|c| c.rel == rel) {
                continue;
            }
            let c = |path| Candidate { path, rel: rel.clone(), kind: FileKind::Script, tool, skill: None };
            match look(root, &rel) {
                Look::File(path) => read_one(&mut r, &c(path), &found.skills, &mut findings, &mut vec![]),
                Look::Link(path) => below.links.push(c(path)),
                _ => {}
            }
        }
        found.links.append(&mut below.links);
    }
    let mut links = HashSet::new();
    for c in found.links.iter().filter(|c| links.insert(c.path.clone())) {
        unreadable = true;
        let what = "This file or folder was not checked: it is a link to another place, and AgentWarden does not follow links.";
        findings.push(finding(c, rules::COULD_NOT_READ, Level::Medium, ItemKind::Settings, &rules::safe_name(&name_of(&c.path)), what.into(), &["link"]));
    }
    for s in found.skills.iter().filter(|s| !matches!(&s.names[..], [only] if hashes.get(only) == Some(&own_skill))) {
        // Every file's name, and the content of those that were read: a script that
        // appears in a skill changes the skill. Kept by file, to say later which one changed.
        let mut parts: Vec<String> = s.names.iter().take(MAX_SKILL_FILES).map(|n| format!("{}={}", n[s.rel.len()..].trim_start_matches('/'), hashes.get(n).map(|h| &h[..12]).unwrap_or("-"))).collect();
        parts.sort();
        items.push(Seen { rel: s.rel.clone(), kind: ItemKind::Skill, name: s.name.clone(), fingerprint: parts.join("\n"), path: s.dir.clone(), tool: s.tool });
    }

    // What is new or different since the person last looked. Only when everything that
    // is compared was read: what a check did not get to would look like a change.
    if changes_checked {
        let mut base = chain.baseline.lock().unwrap();
        let known = base.scopes.contains_key(&key);
        let mut now = HashSet::new();
        for i in &items {
            let item_key = format!("{key}|{}|{}|{}", i.rel, kind_word(i.kind), i.name);
            now.insert(item_key.clone());
            let (change, files) = match base.items.get(&item_key) {
                Some(seen) if *seen == i.fingerprint => continue,
                Some(seen) if i.kind == ItemKind::Skill => ("changed", changed_files(seen, &i.fingerprint)),
                Some(_) => ("changed", vec![]),
                None => ("new", vec![]),
            };
            if !known {
                // The first look at this scope is the starting point, not news.
                if base.items.len() < MAX_BASELINE {
                    base.items.insert(item_key, i.fingerprint.clone());
                }
                continue;
            }
            let name = &i.name;
            let what = match (i.kind, change) {
                (ItemKind::McpServer, "new") => format!("The \"{name}\" server is new since the last check."),
                (ItemKind::McpServer, _) => format!("The \"{name}\" server is not what it was at the last check: its command, address, working folder or settings changed."),
                (ItemKind::Skill, "new") => format!("The skill \"{name}\" is new since the last check."),
                (ItemKind::Skill, _) if files.is_empty() => format!("The skill \"{name}\" is not what it was at the last check: files were added, changed or taken away."),
                (ItemKind::Skill, _) => format!("The skill \"{name}\" has new or changed files since the last check: {}.", listed(&files)),
                (_, "new") => format!("A hook ({name}) is new since the last check."),
                _ => format!("A hook ({name}) runs a different command than at the last check."),
            };
            // For a skill the finding points at a file that changed, so that is the text the person is shown.
            let path = files.first().map(|f| i.path.join(f.replace('/', std::path::MAIN_SEPARATOR_STR))).unwrap_or_else(|| i.path.clone());
            findings.push(Finding {
                id: rules::fingerprint(&[rules::CHANGED, &item_key, &i.fingerprint])[..16].to_string(),
                scope,
                project: project.clone(),
                tool: i.tool.to_string(),
                change: Some(change.to_string()),
                accept: Some((item_key, i.fingerprint.clone())),
                ..Finding::about(&path, rules::CHANGED, Level::Medium, i.kind, name, what)
            });
        }
        if !unreadable {
            // What is gone is forgotten, so it counts as new if it comes back. Not while a
            // file could not be read: its servers and hooks are only out of sight.
            let prefix = format!("{key}|");
            base.items.retain(|k, _| !k.starts_with(&prefix) || now.contains(k));
        }
        base.scopes.entry(key.clone()).or_insert_with(warden_core::now_rfc3339);
        let _ = chain.save("baseline.json", &*base);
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
    if !changes_checked {
        r.not_checked.insert(0, "Because the check stopped that early, it could not tell what is new or changed since the last check.".into());
    }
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
        changes_checked,
        thorough: caps.thorough,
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
            let _ = chain.save("baseline.json", &*base);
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
            "stopped": result.stopped.is_some(), "changes_checked": result.changes_checked, "trigger": trigger,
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
    let _ = chain.save("last_scan.json", &*all);
    drop(all);
    chain.tell_save_error(app);
}

/// A folder a person or a tool named, if it may be looked at: on this PC's own disk, not
/// reached through a link, and with a name that hides nothing.
fn named_folder(path: &str, verb: &str) -> Result<PathBuf, String> {
    let path = path.trim();
    if path.chars().any(|c| c.is_control() || warden_core::inject::is_invisible(c)) {
        return Err(format!("This folder cannot be {verb}: its name has characters that cannot be seen, so it could be taken for another folder."));
    }
    fsafe::plain_dir(path).ok_or_else(|| format!("This folder cannot be {verb}. It must be a folder on this PC's own disk, written with its full path, and not a network path or a link to another place."))
}

/// A folder without a `.git` of its own that has two or more folders with one directly
/// in it: a place where projects are kept, not a project.
fn holds_projects(folder: &Path) -> bool {
    let has_git = |dir: &Path| std::fs::symlink_metadata(dir.join(".git")).is_ok();
    !has_git(folder) && fsafe::children(folder, 300).iter().filter(|(p, is_dir)| *is_dir && has_git(p)).nth(1).is_some()
}

/// Why `folder` (from [`named_folder`]) is more than one project, if it is.
fn not_a_project(app: &AppRef, folder: &Path, known: &[String]) -> Option<String> {
    let home = plain(&homes(app).home).map(|h| canon(&h)).unwrap_or_default();
    too_broad(&canon(folder), &home, &canon(&app.data), known).or_else(|| holds_projects(folder).then(|| "That folder holds several projects (folders with a .git folder of their own). Choose the one you mean.".to_string()))
}

/// True when nothing is at `path` any more. Asked from the drive downwards and never
/// past a link, so a folder that became a link to another place is left alone.
fn gone(path: &str) -> bool {
    let Some(local) = fsafe::local_path(path) else { return false };
    let on_the_way: Vec<&Path> = local.ancestors().collect();
    for a in on_the_way.into_iter().rev() {
        match std::fs::symlink_metadata(a) {
            Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
            Ok(m) if m.file_type().is_symlink() => return false,
            Ok(_) => {}
        }
    }
    false
}

/// Takes the stored result of a project whose folder is gone off the list.
fn forget(chain: &Chain, root: &str) {
    let mut all = chain.results.lock().unwrap();
    let before = all.projects.len();
    // (Its folder is gone: whether that disk tells letters apart cannot be asked any more.)
    all.projects.retain(|p| if cfg!(target_os = "linux") { p.root != root } else { !p.root.eq_ignore_ascii_case(root) });
    if all.projects.len() != before {
        let _ = chain.save("last_scan.json", &*all);
    }
}

/// A folder the person named, as a project that may be checked.
fn project_folder(app: &AppRef, path: &str) -> Result<PathBuf, String> {
    let folder = match named_folder(path, "checked") {
        Ok(folder) => folder,
        Err(_) if gone(path.trim()) => {
            forget(&chain(app), path.trim());
            return Err("This folder is no longer there, so it was taken off the list.".into());
        }
        Err(why) => return Err(why),
    };
    match not_a_project(app, &folder, &[]) {
        Some(why) => Err(format!("{why} Your own AI tool settings are checked by \"Check my AI tools\".")),
        None => Ok(folder),
    }
}

/// Where a folder that is reached through links really is: each link on the way is
/// replaced by the place it names, read from the link itself. Nothing behind a link is
/// opened, and a link that leads off this PC's own disks ends it.
fn resolved(folder: &str) -> Option<String> {
    let mut path = fsafe::local_path(folder)?;
    for _ in 0..8 {
        let on_the_way: Vec<&Path> = path.ancestors().collect();
        let Some(link) = on_the_way.into_iter().rev().find(|a| std::fs::symlink_metadata(a).is_ok_and(|m| m.file_type().is_symlink())) else {
            return plain(&path).map(|p| canon(&p));
        };
        let target = std::fs::read_link(link).ok()?;
        #[cfg(windows)]
        let target = target.to_str()?.trim_start_matches(r"\\?\").trim_start_matches(r"\??\").to_string();
        #[cfg(not(windows))]
        let target = from_folder(link.parent()?, &target).to_str()?.to_string();
        let rest = path.strip_prefix(link).ok()?.to_path_buf();
        path = fsafe::local_path(&target)?.join(rest);
    }
    None
}

/// Linux and macOS: the place a link names, which is usually written from the folder the link
/// is in (`../shop`). Worked out as text.
#[cfg(not(windows))]
fn from_folder(folder: &Path, target: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for part in folder.join(target).components() {
        match part {
            Component::ParentDir => _ = out.pop(),
            Component::CurDir => {}
            part => out.push(part),
        }
    }
    out
}

/// A Guard session started in `folder`: remember where it works (for the "not trusted"
/// rule) and look at the project's AI files. Blocking; call it off the hook's path.
fn on_session_start(app: &AppRef, session: &str, folder: &Path) {
    let chain = chain(app);
    let Some(text) = folder.to_str() else { return };
    let folder = named_folder(text, "checked").ok();
    // Where the session really works, also when it got there through a link: the
    // "not trusted" mark is kept under the folder's true path.
    let Some(key) = folder.as_deref().map(canon).or_else(|| resolved(text)) else { return };
    {
        let mut sessions = chain.sessions.write().unwrap();
        if sessions.len() >= MAX_SESSIONS {
            // The adviser falls back to the folder the tool reports for sessions it no longer knows.
            sessions.clear();
        }
        sessions.insert(session.to_string(), key.clone());
    }
    // Looked at only as a plain folder: nothing behind a network path or a link is opened.
    let Some(folder) = folder else { return };
    if not_a_project(app, &folder, &[]).is_some() {
        return;
    }
    let Some(_busy) = Busy::start(&chain, &key) else { return };
    let _turn = chain.turn();
    // The quick look must not put less in the place of the person's own, fuller check.
    let thorough = chain.results.lock().unwrap().projects.iter().any(|p| p.key == key && p.thorough);
    let caps = if thorough { Caps { settle: Duration::ZERO, ..ON_DEMAND } } else { AT_SESSION_START };
    let result = check(&chain, &Where::Project(folder), caps);
    report(app, &chain, result, "session");
}

/// The mark of the project a session works in, when the person marked it "not trusted".
fn mark_of(app: &AppRef, s: &SessionView) -> Option<Marked> {
    let chain = loaded(app)?;
    // Where the session started (its true path, looked up then) and where the tool says it is now.
    let started = chain.sessions.read().unwrap().get(&s.key).cloned();
    // In lower case, and as it is written for a disk that tells letters apart (see `canon`).
    let now = [&s.project, &s.cwd].into_iter().flatten().filter_map(|p| fsafe::lexical(p.to_str()?)).flat_map(|p| [p.to_lowercase(), p]);
    let folders: Vec<String> = started.into_iter().chain(now).collect();
    let untrusted = chain.untrusted.read().unwrap();
    untrusted.iter().find(|m| folders.iter().any(|f| inside(f, &m.key))).cloned()
}

/// Whether the person marked the project a session works in as "not trusted". Memory only.
pub fn not_trusted(app: &AppRef, s: &SessionView) -> bool {
    mark_of(app, s).is_some()
}

/// The project folders this part knows: those the person marked as "not trusted", then those that
/// were checked, the latest first. Memory only.
pub fn known_projects(app: &AppRef) -> Vec<String> {
    let Some(chain) = loaded(app) else { return vec![] };
    let mut out: Vec<String> = chain.untrusted.read().unwrap().iter().map(|m| m.path.clone()).collect();
    out.extend(chain.results.lock().unwrap().projects.iter().rev().map(|p| p.root.clone()));
    out
}

/// The person's mark on a project, without the dashboard.
#[cfg(test)]
pub fn mark_for_test(app: &AppRef, folder: &Path, untrusted: bool) {
    let (chain, key) = (chain(app), canon(folder));
    let mut all = chain.untrusted.write().unwrap();
    all.retain(|m| m.key != key);
    if untrusted {
        all.push(Marked { path: folder.display().to_string(), key, ts: String::new(), seq: 0 });
    }
}

struct ChainAdviser;

impl Adviser for ChainAdviser {
    fn name(&self) -> &'static str {
        "chain"
    }

    /// In a project the person marked "not trusted", ask before the actions that are also
    /// asked about after a prompt injection. Never an opinion that loosens anything: the
    /// answer is "ask" or nothing. Memory only.
    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        if s.origin != Origin::Guard || fixed.rule != Rule::Allow {
            return None;
        }
        let careful: Vec<&Risk> = fixed.findings.iter().filter(|f| tainted_asks(f)).collect();
        let category = careful.first()?.category;
        let marked = mark_of(app, s)?;
        let covers = match &a.kind {
            // A yes to one new package is none to the next one: it holds for this command in this
            // folder. (As a hash, because the key is recorded.)
            ActionKind::Shell { command } if careful.iter().any(|f| f.category == Category::Install) => {
                let folder = a.cwd.as_ref().or(s.cwd.as_ref()).map(|p| p.to_string_lossy()).unwrap_or_default();
                format!("install:{}", &rules::fingerprint(&[command, &folder])[..16])
            }
            _ => serde_json::to_value(category).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default(),
        };
        Some(Advice {
            source: "chain",
            floor: Rule::Ask,
            reason: format!("You marked this project ({}) as not trusted.", named(&name_of(Path::new(&marked.path)), 60)),
            key: format!("untrusted:{covers}"),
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

/// The person's decision could not be written to AgentWarden's folder.
fn not_saved(app: &AppRef, chain: &Chain, error: String) -> ChainErr {
    chain.tell_save_error(app);
    ChainErr(StatusCode::INTERNAL_SERVER_ERROR, format!("AgentWarden could not save this in its own folder ({}). It holds for now, but will be forgotten when AgentWarden restarts.", rules::clean(&error, 160)))
}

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
    // (While a file is tried again, it is off the list of those that could not be read for a moment.)
    let held = |name: &str| (|file: &Path| crate::follow::waits(file) || crate::follow::unread(file))(&chain.dir.join(name));
    let mut problems: Vec<String> = chain.lost.lock().unwrap().iter().map(|name| lost_words(name, held(name)).to_string()).collect();
    if let Some((why, _)) = &*chain.save_error.lock().unwrap() {
        problems.push(format!("AgentWarden cannot write to its own folder ({}), so what it finds and what you decide here will be forgotten when it restarts. The reason: {}", shown(&chain.dir), rules::clean(why, 160)));
    }
    let all = chain.results.lock().unwrap();
    let scopes: Vec<&ScopeResult> = all.user.iter().chain(all.projects.iter()).collect();
    // The serious ones first, whichever project they are in.
    let mut by_level: Vec<&Finding> = scopes.iter().flat_map(|r| &r.findings).collect();
    by_level.sort_by(|a, b| b.severity.cmp(&a.severity));
    let findings: Vec<Value> = by_level
        .into_iter()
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
                "last_scan": p.scanned_at, "high": count(Level::High), "medium": count(Level::Medium), "stopped": p.stopped, "thorough": p.thorough })
        })
        .collect();
    // A project can be marked without ever having been checked.
    for m in untrusted.iter().filter(|m| !all.projects.iter().any(|p| p.key == m.key)) {
        projects.push(json!({ "path": m.path, "name": name_of(Path::new(&m.path)), "state": "untrusted", "last_scan": null, "high": 0, "medium": 0, "stopped": null, "thorough": false }));
    }
    Json(json!({
        "scanning": !chain.busy.lock().unwrap().is_empty(),
        "problems": problems,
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
            "ms": r.ms, "stopped": r.stopped, "changes_checked": r.changes_checked, "thorough": r.thorough, "checked_files": r.checked_files, "not_checked": r.not_checked,
        })).collect::<Vec<_>>(),
        "caps": { "files": ON_DEMAND.files, "file_kb": ON_DEMAND.file_bytes / 1024, "settings_mb": ON_DEMAND.settings_bytes >> 20, "total_mb": ON_DEMAND.total_bytes >> 20, "entries": ON_DEMAND.entries, "depth": ON_DEMAND.depth, "seconds": ON_DEMAND.time.as_secs() },
    }))
}

/// What to tell the person when one of this part's files could not be read. `held`: another
/// program has it open. It is whole then, and must not be called lost: whoever makes it again
/// loses what is in it. Otherwise it was begun again.
fn lost_words(name: &str, held: bool) -> &'static str {
    match name {
        MARKS if held => "The list of projects you marked as not trusted cannot be read, because another program has it open. Your marks are not lost: AgentWarden keeps trying, and does not ask more in those projects until then. Close a program that may have the file open, such as an editor or a backup.",
        "ignores.json" if held => "The list of findings you chose to ignore could not be read, because another program had it open, so those findings show again. Restart AgentWarden to read it again.",
        "baseline.json" if held => "What AgentWarden remembered from earlier checks could not be read, because another program had it open, so the next check cannot tell what is new or changed. Restart AgentWarden to read it again.",
        MARKS => "The list of projects you marked as not trusted could not be read and has been started again. Mark those projects again.",
        "ignores.json" => "The list of findings you chose to ignore could not be read and has been started again, so those findings show again.",
        "baseline.json" => "What AgentWarden remembered from earlier checks could not be read and has been started again, so the next check cannot tell what is new or changed.",
        _ => "The results of the last check could not be read. Check again to see the present state.",
    }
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
                // A project whose folder was deleted leaves the list with its findings.
                known.iter().filter(|p| gone(p)).for_each(|p| forget(&chain, p));
                std::iter::once(Where::User(homes(&app))).chain(known.iter().filter_map(|p| fsafe::plain_dir(p)).map(Where::Project)).collect()
            }
        };
        for place in &places {
            let _turn = chain.turn();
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
        let saved = {
            let mut base = chain.baseline.lock().unwrap();
            base.items.insert(key.clone(), fp.clone());
            chain.save("baseline.json", &*base)
        };
        let mut all = chain.results.lock().unwrap();
        let Results { user, projects } = &mut *all;
        for r in user.iter_mut().chain(projects.iter_mut()) {
            r.findings.retain(|x| x.id != f.id);
        }
        let saved = saved.and(chain.save("last_scan.json", &*all));
        drop(all);
        saved.map_err(|e| not_saved(&app, &chain, e))?;
    } else {
        let mut ignores = chain.ignores.lock().unwrap();
        ignores.retain(|i| i.id != f.id);
        ignores.push(Ignore { id: f.id.clone(), reason: reason.clone(), ts: ts.clone(), rule: f.rule.clone(), file: f.file.clone() });
        // The oldest answer goes first; its finding then shows again.
        let over = ignores.len().saturating_sub(MAX_IGNORES);
        ignores.drain(..over);
        let saved = chain.save("ignores.json", &*ignores);
        drop(ignores);
        saved.map_err(|e| not_saved(&app, &chain, e))?;
    }
    // The reason is the person's own note and stays in AgentWarden's file, not in the log.
    app.record(Draft::new("chain", "chain.ignored", "user").resource(f.file.clone()).details(json!({ "id": f.id, "rule": f.rule, "kind": kind_word(f.kind), "item": f.item, "by": c.actor })));
    Ok(Json(json!({ "ignored": { "reason": reason, "ts": ts } })))
}

async fn delete_ignore(State(app): State<AppRef>, Extension(c): Extension<Caller>, UrlPath(id): UrlPath<String>) -> R<Json<Value>> {
    user_only(&c)?;
    let chain = chain(&app);
    let saved = {
        let mut ignores = chain.ignores.lock().unwrap();
        let before = ignores.len();
        ignores.retain(|i| i.id != id);
        if ignores.len() != before { chain.save("ignores.json", &*ignores) } else { Ok(()) }
    };
    saved.map_err(|e| not_saved(&app, &chain, e))?;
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
    // Saved now, a list another program has open would lose the marks that are in it.
    let (again, file) = (app.clone(), chain.dir.join(MARKS));
    blocking(move || crate::follow::read_again(&again)).await?;
    if crate::follow::waits(&file) {
        return Err(ChainErr(StatusCode::CONFLICT, "Another program has the list of projects you do not trust open (projects.json), so nothing was saved. Close a program that may have it open, such as an editor or a backup, and try again.".into()));
    }
    let state = b.state.as_str();
    let (path, key) = match state {
        "untrusted" => {
            let (app2, chain2, path) = (app.clone(), chain.clone(), b.path.clone());
            blocking(move || -> Result<(String, String), String> {
                let folder = named_folder(&path, "marked")?;
                let known: Vec<String> = chain2.results.lock().unwrap().projects.iter().map(|p| p.key.clone()).collect();
                match not_a_project(&app2, &folder, &known) {
                    Some(why) => Err(format!("{why} Marking it would make AgentWarden ask about work in every project inside it.")),
                    None => Ok((folder.display().to_string(), canon(&folder))),
                }
            })
            .await?
            .map_err(bad)?
        }
        // Taking a mark away always works: by the path as written (also for a folder that is
        // gone), or by the folder's true path when it was written differently.
        "trusted" => {
            let as_text = |p: &str| if cfg!(windows) { p.trim_end_matches(['\\', '/']).replace('/', "\\").to_lowercase() } else { p.trim_end_matches('/').to_string() };
            let written = as_text(b.path.trim());
            let path = b.path.clone();
            // `near`: the folder itself or, when it is gone, the nearest one above it that is there.
            // (Its true name counts: where capitals make no difference, SHOP and shop are one.)
            let (real, near) = blocking(move || {
                let mut up = Path::new(path.trim()).ancestors().map(|a| a.to_str().and_then(fsafe::plain_dir).map(|f| canon(&f)));
                let real = up.next().flatten();
                let near = real.clone().or_else(|| up.flatten().next());
                (real, near)
            })
            .await?;
            let known = {
                let all = chain.untrusted.read().unwrap();
                let known = all.iter().find(|m| as_text(&m.path) == written || Some(&m.key) == real.as_ref()).map(|m| m.key.clone());
                // A mark counts for everything in its folder: taking it off a part of it would change nothing.
                let above = all.iter().find(|m| inside(&written, &as_text(&m.path)) || near.as_ref().is_some_and(|f| inside(f, &m.key)));
                if let (None, Some(m)) = (&known, above) {
                    return Err(bad(format!("This folder is part of {}, which is marked as not trusted. Take the mark off there.", m.path)));
                }
                known
            };
            (shown(Path::new(b.path.trim())), known.unwrap_or(written))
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
    // The list is also read each time an AI tool asks to do something, so it is not held
    // while the file is written.
    let list = {
        let mut untrusted = chain.untrusted.write().unwrap();
        untrusted.retain(|m| m.key != key);
        if marked {
            untrusted.push(Marked { path: path.clone(), key, ts: ev.ts.clone(), seq: ev.seq });
        }
        untrusted.clone()
    };
    chain.save(MARKS, &list).map_err(|e| not_saved(&app, &chain, e))?;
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
        all.user.iter().chain(all.projects.iter()).flat_map(|r| &r.findings).find(|f| f.id == id).map(|f| (f.raw_file.clone().unwrap_or_else(|| f.file.clone()), f.file.clone()))
    };
    let (file, name) = file.ok_or_else(|| ChainErr(StatusCode::NOT_FOUND, "That finding is no longer in the list.".into()))?;
    let text = blocking(move || {
        let path = PathBuf::from(&file);
        // Checked again now: a folder on the way may have become a link since the check.
        // A skill is shown by its folder: its SKILL.md is what the AI reads first.
        let target = match plain(&path) {
            Some(skill) => skill.join("SKILL.md"),
            None => plain(path.parent()?)?.join(path.file_name()?),
        };
        fsafe::read_file(&target, ON_DEMAND.settings_bytes).map(|b| (shown(&target), rules::visible_text(&String::from_utf8_lossy(&b))))
    })
    .await?;
    match text {
        Some((path, text)) => Ok(Json(json!({ "path": path, "text": redacted(text) }))),
        None => Err(ChainErr(StatusCode::NOT_FOUND, format!("{name} cannot be shown: it is gone, too big, or no longer a plain file on this disk."))),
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
