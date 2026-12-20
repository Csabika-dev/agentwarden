//! One-click protection for the AI tools on this PC: finds them, adds (and removes)
//! AgentWarden's hook and safety skill in each tool's own settings, and notices when a
//! tool's protection stops working.
//!
//! One file per tool holds what is special about it: where its settings are, what its hook
//! entries look like and (except Claude Code, which Guard mode writes itself) how it talks
//! to a hook. Everything here that touches a settings file follows the same rules:
//! the person's file keeps every other byte, a backup is made first, the write is atomic,
//! doing it twice changes nothing, and a file that cannot be read is left alone.
//!
//! Every path comes from `crate::guard::home()` / `appdata()` / `local_appdata()`.
mod antigravity;
mod claude;
mod codex;
mod copilot;
mod cursor;
mod gemini;
mod grok;
mod hookfile;
#[cfg(test)]
mod hooktest;
mod jsonedit;
mod payload;
mod shell;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};

use crate::api::{Caller, Cred};
use crate::guard::Dialect;
use crate::state::{App, AppRef};
use hookfile::Layout;
use jsonedit::J;

#[allow(unused_imports)] // for Guard mode's hook program: turns what a tool wrote into the payload
pub use payload::stdin_to_payload;

/// The skill's folder name in every tool.
const SKILL: &str = "agentwarden-safety";
const SKILL_TEXT: &str = include_str!("../../../../skills/agentwarden-safety/SKILL.md");

/// Seconds a tool waits for the check before an action, where AgentWarden itself has to
/// ask the person (every tool except Claude Code, which asks in its own window).
const ASK_TIMEOUT: u64 = 120;
/// Seconds a tool waits for the look at what an action returned.
const SCAN_TIMEOUT: u64 = 30;

/// The folders the tools keep their settings in, and what kind of entry to write.
pub(crate) struct Env {
    pub home: PathBuf,
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
    /// The Strict profile: tell each tool to refuse an action when the check itself fails.
    /// Not the default, because a removed or broken AgentWarden would then stop the tool.
    pub strict: bool,
}

impl Env {
    fn current(data: &Path) -> Env {
        Env { home: crate::guard::home(), appdata: crate::guard::appdata(), local_appdata: crate::guard::local_appdata(), strict: strict_profile(data) }
    }
}

/// Whether the person chose the Strict profile (`<data>\guard.json`).
fn strict_profile(data: &Path) -> bool {
    std::fs::read_to_string(data.join("guard.json")).ok().and_then(|s| serde_json::from_str::<warden_core::guard::GuardConfig>(&s).ok()).is_some_and(|c| c.profile == "strict")
}

/// Why a tool's protection does not work as it is.
pub(crate) struct Problem {
    pub what: String,
    pub next_step: String,
    /// Something that worked and stopped (recorded as `integration.broken`), as opposed to
    /// a step the person still has to take after protecting.
    pub broken: bool,
}

/// One AI tool: where its settings are and what AgentWarden writes there.
pub(crate) trait Tool: Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    /// "full": every action is checked before and looked at after. "partial": the same,
    /// with gaps the tool leaves (listed under `limits`).
    fn level(&self) -> &'static str {
        "partial"
    }
    /// Whether the settings format was tried with the real program, not only read in its documentation.
    fn tested(&self) -> bool {
        false
    }
    fn installed(&self, env: &Env) -> bool;
    /// The settings file that holds the tool's hooks.
    fn hook_file(&self, env: &Env) -> PathBuf;
    fn layout(&self) -> Layout;
    /// One hook entry per event, starting `program`.
    fn entries(&self, env: &Env, program: &Path) -> Result<Vec<(&'static str, J)>>;
    /// Settings that stop the hooks from running, and steps only the person can take.
    fn problems(&self, _env: &Env) -> Vec<Problem> {
        vec![]
    }
    /// More to say under "checks" (the version found, for example).
    fn notes(&self, _env: &Env) -> Vec<String> {
        vec![]
    }
    /// What AgentWarden cannot see or stop in this tool, in plain words.
    fn limits(&self) -> &'static [&'static str];
    /// Whether the hook file is AgentWarden's alone (a file of its own in the tool's hooks
    /// folder), as opposed to the tool's or the person's settings file.
    fn owns_file(&self) -> bool {
        false
    }
    /// What the person does after protecting, for the change to take effect.
    fn restart_hint(&self) -> &'static str;
    fn skill_dir(&self, env: &Env) -> PathBuf {
        env.home.join(".agents").join("skills").join(SKILL)
    }
    /// How long Guard mode may wait for the person's answer before the tool gives up on the check.
    fn hold_seconds(&self) -> u64 {
        ASK_TIMEOUT - 15
    }
    fn dialect(&self) -> Option<&'static dyn Dialect> {
        None
    }
}

/// In the order they are shown.
fn tools() -> [&'static dyn Tool; 7] {
    [&claude::ClaudeCode, &codex::Codex, &copilot::Copilot, &gemini::GeminiCli, &cursor::Cursor, &antigravity::Antigravity, &grok::Grok]
}

fn tool(id: &str) -> Option<&'static dyn Tool> {
    tools().into_iter().find(|t| t.id() == id)
}

/// AI tools nothing on this PC can check. Listed so nobody assumes they are covered.
struct NotCovered {
    id: &'static str,
    name: &'static str,
    installed: fn(&Env) -> bool,
    limits: &'static [&'static str],
}

const NOT_COVERED: [NotCovered; 2] = [
    NotCovered {
        id: "chatgpt",
        name: "ChatGPT (app and website)",
        installed: |env| has_entry(&env.local_appdata.join("Packages"), "OpenAI.ChatGPT") || env.local_appdata.join("Programs").join("ChatGPT").is_dir(),
        limits: &[
            "ChatGPT's chats and tasks run on OpenAI's servers. Nothing on this PC sees what they do, so AgentWarden cannot check or stop them.",
            "Codex working on this PC is a separate tool, and AgentWarden can protect it.",
        ],
    },
    NotCovered {
        id: "claude-desktop",
        name: "Claude desktop app (ordinary chat)",
        installed: |env| env.appdata.join("Claude").is_dir() || has_entry(&env.local_appdata.join("Packages"), "Claude_"),
        limits: &[
            "Ordinary chats in the Claude desktop app do not run checks from other programs, so AgentWarden cannot see the tools they use.",
            "The Code tab of the same app, when it works on this PC, is covered by protecting Claude Code.",
        ],
    },
];

/// Whether a folder holds something whose name starts with `prefix`.
pub(crate) fn has_entry(dir: &Path, prefix: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| entries.flatten().any(|e| e.file_name().to_string_lossy().starts_with(prefix)))
}

/// A settings file as a value, if it is there and can be read (comments allowed).
pub(crate) fn settings(path: &Path) -> Option<Value> {
    jsonedit::value(&std::fs::read_to_string(path).ok()?).ok()
}

// ---------------------------------------------------------------------------
// What the other parts call
// ---------------------------------------------------------------------------

/// The hook dialect of a tool other than Claude Code.
#[allow(dead_code)] // for Guard mode's hook program, which is not there yet
pub fn dialect(id: &str) -> Option<&'static dyn Dialect> {
    tool(id)?.dialect()
}

/// Seconds Guard mode may hold a tool's "before" hook while it asks the person, so the
/// answer still arrives before the tool's own time limit (after which most tools just go on).
#[allow(dead_code)] // for Guard mode
pub fn hold_seconds(id: &str) -> u64 {
    tool(id).map_or(ASK_TIMEOUT - 15, |t| t.hold_seconds())
}

static MANAGED: Mutex<Option<(Instant, Vec<PathBuf>)>> = Mutex::new(None);

/// Files and folders this module manages (hook settings, skills), for self-protection:
/// the settings files that hold AgentWarden's hooks right now, and its skill folders.
#[allow(dead_code)] // for Guard mode, which protects these paths from the tools it checks
pub fn managed_paths() -> Vec<PathBuf> {
    // Asked on every action of every tool, so the files are not read again each time.
    let mut cache = MANAGED.lock().unwrap();
    if let Some((at, paths)) = cache.as_ref() {
        if at.elapsed() < Duration::from_secs(3) {
            return paths.clone();
        }
    }
    let paths = managed_in(&Env { home: crate::guard::home(), appdata: crate::guard::appdata(), local_appdata: crate::guard::local_appdata(), strict: false });
    *cache = Some((Instant::now(), paths.clone()));
    paths
}

fn managed_in(env: &Env) -> Vec<PathBuf> {
    let mut paths = vec![];
    for tool in tools() {
        let file = tool.hook_file(env);
        if !hooks_in(tool, &file).is_empty() {
            paths.push(file);
        }
        let skill = tool.skill_dir(env);
        if read(&skill.join("SKILL.md")).ok().flatten().is_some_and(|t| is_our_skill(&t)) && !paths.contains(&skill) {
            paths.push(skill);
        }
    }
    paths
}

/// Every known tool with its protection status.
pub fn list(app: &AppRef) -> Vec<Value> {
    let env = Env::current(&app.data);
    let program = crate::guard::hook_program().ok();
    let (entries, broken) = list_with(&env, program.as_deref());
    report_broken(app, broken);
    entries
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// AgentWarden's hooks in a tool's file: the event and the program each one starts.
fn hooks_in(tool: &dyn Tool, file: &Path) -> Vec<(String, PathBuf)> {
    settings(file).map(|doc| tool.layout().found(&doc)).unwrap_or_default()
}

fn same_file(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
    norm(a) == norm(b)
}

fn is_our_skill(text: &str) -> bool {
    text.lines().take(6).any(|l| l.trim() == format!("name: {SKILL}"))
}

fn skill_text() -> String {
    SKILL_TEXT.replace("\r\n", "\n")
}

/// What is wrong with a tool's hooks, most important first. Empty: they work as far as
/// AgentWarden can see.
fn problems(tool: &dyn Tool, env: &Env, program: Option<&Path>, found: &[(String, PathBuf)]) -> Vec<Problem> {
    let name = tool.name();
    let file = tool.hook_file(env);
    let mut out = vec![];
    let gone: Vec<&PathBuf> = found.iter().map(|(_, p)| p).filter(|p| !p.is_file()).collect();
    if let Some(missing) = gone.first() {
        out.push(Problem {
            what: format!("The check in {name}'s settings starts a program that is no longer there ({}).", missing.display()),
            next_step: "Click Protect to point it at this copy of AgentWarden. If you removed AgentWarden, click Remove protection instead.".into(),
            broken: true,
        });
    } else if let Some(other) = program.and_then(|current| found.iter().map(|(_, p)| p).find(|p| !same_file(p, current))) {
        out.push(Problem {
            what: format!("The check in {name}'s settings starts another copy of AgentWarden ({}).", other.display()),
            next_step: "Click Protect to point it at this copy.".into(),
            broken: false,
        });
    }
    match tool.entries(env, program.unwrap_or(&found[0].1)) {
        Ok(wanted) => {
            let missing = wanted.iter().filter(|(event, _)| !found.iter().any(|(e, _)| e == event)).count();
            if missing > 0 {
                out.push(Problem {
                    what: format!("Part of AgentWarden's check is missing from {} ({} of {} entries are there).", file.display(), wanted.len() - missing, wanted.len()),
                    next_step: "Click Protect to put it back.".into(),
                    broken: true,
                });
            }
        }
        Err(e) => out.push(Problem { what: plain(&e), next_step: String::new(), broken: false }),
    }
    out.extend(tool.problems(env));
    out
}

/// One tool's entry for `GET /api/integrations`, and the problem to record if its
/// protection broke.
fn entry(tool: &dyn Tool, env: &Env, program: Option<&Path>) -> (Value, Option<Problem>) {
    let name = tool.name();
    let installed = tool.installed(env);
    let file = tool.hook_file(env);
    let found = hooks_in(tool, &file);
    let skill_file = tool.skill_dir(env).join("SKILL.md");
    let skill = skill_file.is_file();
    let mut problems = if found.is_empty() { vec![] } else { problems(tool, env, program, &found) };

    let mut checks = vec![if installed { format!("{name} was found on this PC.") } else { format!("{name} was not found on this PC.") }];
    if !found.is_empty() {
        checks.push(format!("AgentWarden's check is in {}.", file.display()));
        if found.iter().all(|(_, p)| p.is_file()) {
            checks.push("The check program is in place.".into());
        }
    } else if installed {
        checks.push(match std::fs::read_to_string(&file).ok().map(|t| jsonedit::value(&t)) {
            Some(Err(_)) => format!("{} could not be read as settings, so AgentWarden will not change it.", file.display()),
            _ => format!("AgentWarden's check is not in {}.", file.display()),
        });
    }
    checks.extend(problems.iter().map(|p| p.what.clone()));
    if installed || !found.is_empty() {
        checks.push(if skill { "The safety skill is installed.".into() } else { "The safety skill is not installed.".into() });
        checks.extend(tool.notes(env));
    }
    if !tool.tested() {
        checks.push("Built from the tool's documentation; not yet tested with the real program.".into());
    }

    let status = match (found.is_empty(), problems.is_empty(), installed) {
        (true, _, true) => "off",
        (true, _, false) => "not_installed",
        (false, true, _) => "protected",
        (false, false, _) => "needs_attention",
    };
    let next_step = match status {
        "off" => Some(format!("Click Protect to add AgentWarden's check to {name}.")),
        "needs_attention" => problems.iter().map(|p| p.next_step.clone()).find(|s| !s.is_empty()),
        _ => None,
    };
    let level = match status {
        "protected" => tool.level(),
        "off" | "needs_attention" if skill => "advice",
        _ => "none",
    };
    let value = json!({
        "id": tool.id(),
        "name": name,
        "icon": "terminal",
        "installed": installed,
        "status": status,
        "level": level,
        "best_level": tool.level(),
        "checks": checks,
        "limits": tool.limits(),
        "next_step": next_step,
        "files": [file, skill_file],
        "skill": skill,
        "built_from_docs": !tool.tested(),
        "restart_hint": tool.restart_hint(),
    });
    let broken = problems.iter().position(|p| p.broken).map(|i| problems.swap_remove(i));
    (value, broken)
}

fn not_covered_entry(tool: &NotCovered, env: &Env) -> Value {
    let installed = (tool.installed)(env);
    json!({
        "id": tool.id,
        "name": tool.name,
        "icon": "globe",
        "installed": installed,
        "status": "not_supported",
        "level": "none",
        "best_level": "none",
        "checks": [if installed { "Found on this PC." } else { "Not found on this PC." }],
        "limits": tool.limits,
        "next_step": null,
        "files": [],
        "skill": false,
        "built_from_docs": false,
        "restart_hint": "",
    })
}

/// The whole list, and the tools whose protection broke (id, name, problem).
fn list_with(env: &Env, program: Option<&Path>) -> (Vec<Value>, Vec<(&'static str, &'static str, Problem)>) {
    let mut broken = vec![];
    let mut out = vec![];
    for tool in tools() {
        let (value, problem) = entry(tool, env, program);
        out.push(value);
        broken.extend(problem.map(|p| (tool.id(), tool.name(), p)));
    }
    out.extend(NOT_COVERED.iter().map(|t| not_covered_entry(t, env)));
    (out, broken)
}

/// Records `integration.broken` once per problem, not on every look at the list.
fn report_broken(app: &App, broken: Vec<(&'static str, &'static str, Problem)>) {
    static REPORTED: OnceLock<Mutex<HashMap<&'static str, String>>> = OnceLock::new();
    let mut reported = REPORTED.get_or_init(Default::default).lock().unwrap();
    reported.retain(|id, _| broken.iter().any(|(b, _, _)| b == id));
    for (id, name, problem) in broken {
        if reported.get(id) == Some(&problem.what) {
            continue;
        }
        reported.insert(id, problem.what.clone());
        app.record(
            Draft::new("integration", "integration.broken", "daemon")
                .resource(name)
                .severity(Severity::Medium)
                .result("needs_attention")
                .details(json!({ "tool_id": id, "tool": name, "problem": problem.what, "next_step": problem.next_step })),
        );
    }
}

// ---------------------------------------------------------------------------
// Changing the tools' files
// ---------------------------------------------------------------------------

/// One file as it is and as it will be. `after` None: the file is removed.
#[derive(Debug, PartialEq)]
pub(crate) struct Change {
    pub path: PathBuf,
    pub before: Option<String>,
    pub after: Option<String>,
}

fn read(path: &Path) -> Result<Option<String>> {
    match std::fs::read(path) {
        Ok(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| anyhow!("{} is not a text file AgentWarden can read, so nothing was changed.", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("{} could not be opened ({e}), so nothing was changed.", path.display())),
    }
}

/// What protecting a tool writes. Empty: everything is in place already.
fn plan_protect(tool: &dyn Tool, env: &Env, program: &Path, skill: bool) -> Result<Vec<Change>> {
    let file = tool.hook_file(env);
    let before = read(&file)?;
    let entries = tool.entries(env, program)?;
    let after = tool.layout().add(before.as_deref(), &entries).with_context(|| format!("AgentWarden could not safely change {} and left it as it is. If the file is damaged, repair it and try again.", file.display()))?;
    let mut changes = vec![Change { path: file, before, after: Some(after) }];
    if skill {
        let path = tool.skill_dir(env).join("SKILL.md");
        changes.push(Change { before: read(&path)?, after: Some(skill_text()), path });
    }
    changes.retain(|c| c.before != c.after);
    Ok(changes)
}

/// The files AgentWarden created (one path per line), so that removing its entries from
/// a file it made takes the file away again, and a file the person had stays.
fn created_list(data: &Path) -> PathBuf {
    data.join("integrations").join("created.txt")
}

fn created(data: &Path, path: &Path) -> bool {
    std::fs::read_to_string(created_list(data)).is_ok_and(|list| list.lines().any(|l| same_file(Path::new(l), path)))
}

/// What removing the protection changes: exactly AgentWarden's own entries and its skill.
fn plan_remove(tool: &dyn Tool, env: &Env, data: &Path, skill: bool) -> Result<Vec<Change>> {
    let file = tool.hook_file(env);
    let mut changes = vec![];
    if let Some(before) = read(&file)? {
        let removed = tool.layout().remove(&before).with_context(|| format!("AgentWarden could not safely change {} and left it as it is. Remove the entries that start warden-guard.exe by hand.", file.display()))?;
        let goes = removed.empty && (tool.owns_file() || created(data, &file));
        changes.push(Change { after: (!goes).then_some(removed.text), path: file, before: Some(before) });
    }
    // Several tools read the same skill folder: it stays while another protected tool uses it.
    let dir = tool.skill_dir(env);
    let shared = tools().into_iter().any(|t| t.id() != tool.id() && t.skill_dir(env) == dir && !hooks_in(t, &t.hook_file(env)).is_empty());
    if skill && !shared {
        let path = dir.join("SKILL.md");
        if let Some(before) = read(&path)?.filter(|t| is_our_skill(t)) {
            changes.push(Change { path, before: Some(before), after: None });
        }
    }
    changes.retain(|c| c.before != c.after);
    Ok(changes)
}

/// Copies every file that is about to change into `<data>\integrations\backups\<time>-<label>`,
/// then writes. Nothing is written if a backup fails.
fn apply(data: &Path, label: &str, changes: &[Change]) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    let root = data.join("integrations").join("backups");
    let dir = root.join(format!("{}-{label}", chrono::Utc::now().format("%Y%m%d-%H%M%S%3f")));
    std::fs::create_dir_all(&dir)?;
    let mut index = String::new();
    for (n, change) in changes.iter().enumerate() {
        let name = format!("{n}-{}", change.path.file_name().unwrap_or_default().to_string_lossy());
        match &change.before {
            Some(text) => std::fs::write(dir.join(&name), text).with_context(|| format!("could not back up {}", change.path.display()))?,
            None => {}
        }
        index.push_str(&format!("{}\t{}\t{}\n", if change.before.is_some() { name.as_str() } else { "(new file)" }, change.path.display(), if change.after.is_some() { "written" } else { "removed" }));
    }
    std::fs::write(dir.join("index.txt"), index)?;
    prune_backups(&root);

    let mut made: Vec<String> = std::fs::read_to_string(created_list(data)).unwrap_or_default().lines().map(String::from).collect();
    made.retain(|l| !changes.iter().any(|c| c.after.is_none() && same_file(Path::new(l), &c.path)));
    made.extend(changes.iter().filter(|c| c.before.is_none()).map(|c| c.path.display().to_string()));
    std::fs::write(created_list(data), made.join("\n"))?;

    for change in changes {
        match &change.after {
            Some(text) => {
                if let Some(parent) = change.path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                crate::state::write_atomic(&change.path, text.as_bytes()).with_context(|| format!("could not write {}", change.path.display()))?;
            }
            None => {
                std::fs::remove_file(&change.path).with_context(|| format!("could not remove {}", change.path.display()))?;
                // The skill's own folder goes with it; a folder the tool or the person owns stays.
                if let Some(parent) = change.path.parent().filter(|p| p.file_name().is_some_and(|n| n == SKILL)) {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
    }
    *MANAGED.lock().unwrap() = None;
    Ok(())
}

fn prune_backups(root: &Path) {
    const KEEP: usize = 40;
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    for old in dirs.iter().rev().skip(KEEP) {
        let _ = std::fs::remove_dir_all(old);
    }
}

/// The message of an error and its cause, as one plain sentence.
fn plain(e: &anyhow::Error) -> String {
    let parts: Vec<String> = e.chain().map(|c| c.to_string()).collect();
    match parts.as_slice() {
        [only] => only.clone(),
        [first, .., last] => format!("{first} ({last})"),
        [] => String::new(),
    }
}

struct Fail(StatusCode, String);

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

type R<T> = Result<T, Fail>;

fn known(id: &str) -> R<&'static dyn Tool> {
    if let Some(t) = NOT_COVERED.iter().find(|t| t.id == id) {
        return Err(Fail(StatusCode::CONFLICT, format!("{} cannot be protected: {}", t.name, t.limits[0])));
    }
    tool(id).ok_or_else(|| Fail(StatusCode::NOT_FOUND, "AgentWarden does not know an AI tool with that name.".into()))
}

fn refuse(e: anyhow::Error) -> Fail {
    Fail(StatusCode::CONFLICT, plain(&e))
}

fn paths_of(changes: &[Change]) -> Vec<String> {
    changes.iter().map(|c| c.path.display().to_string()).collect()
}

fn protect(app: &App, env: &Env, program: &Path, id: &str, skill: bool, actor: &str) -> R<Value> {
    let tool = known(id)?;
    if !tool.installed(env) {
        return Err(Fail(StatusCode::CONFLICT, format!("{} was not found on this PC, so there is nothing to protect.", tool.name())));
    }
    let changes = plan_protect(tool, env, program, skill).map_err(refuse)?;
    apply(&app.data, &format!("{id}-protect"), &changes).map_err(|e| Fail(StatusCode::INTERNAL_SERVER_ERROR, plain(&e)))?;
    let (value, _) = entry(tool, env, Some(program));
    if !changes.is_empty() {
        app.record(Draft::new("integration", "integration.protected", actor).resource(tool.name()).details(json!({
            "tool_id": id, "tool": tool.name(), "files": paths_of(&changes), "skill": value["skill"], "level": tool.level(), "status": value["status"], "next_step": value["next_step"],
        })));
    }
    Ok(value)
}

fn unprotect(app: &App, env: &Env, program: Option<&Path>, id: &str, skill: bool, actor: &str) -> R<Value> {
    let tool = known(id)?;
    let changes = plan_remove(tool, env, &app.data, skill).map_err(refuse)?;
    apply(&app.data, &format!("{id}-remove"), &changes).map_err(|e| Fail(StatusCode::INTERNAL_SERVER_ERROR, plain(&e)))?;
    let (value, _) = entry(tool, env, program);
    if !changes.is_empty() {
        app.record(Draft::new("integration", "integration.removed", actor).resource(tool.name()).details(json!({ "tool_id": id, "tool": tool.name(), "files": paths_of(&changes), "skill": value["skill"] })));
    }
    Ok(value)
}

/// Text for the preview: what looks like a key or password is not shown.
fn hide_secrets(text: &str) -> String {
    static NAMED: OnceLock<Regex> = OnceLock::new();
    let named = NAMED.get_or_init(|| Regex::new(r#"(?i)("[^"\n]*(?:key|token|secret|password|passwd|authorization|credential)[^"\n]*"\s*:\s*)"(?:[^"\\\n]|\\.)*""#).unwrap());
    let mut value = Value::String(named.replace_all(text, "${1}\"[hidden]\"").into_owned());
    crate::gateway::redact(&mut value, &mut BTreeMap::new());
    value.as_str().unwrap_or_default().to_string()
}

fn preview(env: &Env, data: &Path, program: Option<&Path>, id: &str, skill: bool, remove: bool) -> R<Value> {
    let tool = known(id)?;
    let changes = if remove {
        plan_remove(tool, env, data, skill)
    } else {
        let program = program.ok_or_else(|| Fail(StatusCode::CONFLICT, MISSING_PROGRAM.into()))?;
        plan_protect(tool, env, program, skill)
    }
    .map_err(refuse)?;
    let files: Vec<Value> = changes
        .iter()
        .map(|c| json!({ "path": c.path, "exists": c.before.is_some(), "before": c.before.as_deref().map(hide_secrets), "after": c.after.as_deref().map(hide_secrets) }))
        .collect();
    Ok(json!({ "files": files }))
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

const MISSING_PROGRAM: &str = "AgentWarden's check program (warden-guard.exe) is missing next to wardend.exe. Install AgentWarden again, then click Protect.";

/// One change at a time: two clicks must not write the same file at once.
static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Deserialize)]
#[serde(default)]
struct Req {
    /// Also install (or remove) the safety skill.
    skill: bool,
    /// Preview only: show what removing the protection changes.
    remove: bool,
    /// Protect all: which tools; missing means every tool found on this PC.
    ids: Option<Vec<String>>,
}

impl Default for Req {
    fn default() -> Self {
        Req { skill: true, remove: false, ids: None }
    }
}

fn request(body: &Bytes) -> R<Req> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Req::default());
    }
    serde_json::from_slice(body).map_err(|e| Fail(StatusCode::BAD_REQUEST, format!("the request could not be read: {e}")))
}

/// Changing a tool's settings is for the person at the dashboard, not for an AI's token.
fn user_only(c: &Caller) -> R<()> {
    if c.cred != Cred::User {
        return Err(Fail(StatusCode::FORBIDDEN, "only the dashboard user can change the protection of AI tools".into()));
    }
    Ok(())
}

/// Runs file work off the async threads, one request at a time.
async fn blocking<T: Send + 'static>(app: &AppRef, work: impl FnOnce(&App, Env, Option<PathBuf>) -> R<T> + Send + 'static) -> R<T> {
    let _busy = BUSY.lock().await;
    let app = app.clone();
    tokio::task::spawn_blocking(move || {
        let env = Env::current(&app.data);
        work(&app, env, crate::guard::hook_program().ok())
    })
    .await
    .map_err(|e| Fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

async fn get_list(State(app): State<AppRef>) -> R<Json<Vec<Value>>> {
    let shared = app.clone();
    tokio::task::spawn_blocking(move || list(&shared)).await.map(Json).map_err(|e| Fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn post_preview(State(app): State<AppRef>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<String>, body: Bytes) -> R<Json<Value>> {
    user_only(&caller)?;
    let req = request(&body)?;
    blocking(&app, move |app, env, program| preview(&env, &app.data, program.as_deref(), &id, req.skill, req.remove)).await.map(Json)
}

async fn post_protect(State(app): State<AppRef>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<String>, body: Bytes) -> R<Json<Value>> {
    user_only(&caller)?;
    let req = request(&body)?;
    blocking(&app, move |app, env, program| {
        let program = program.ok_or_else(|| Fail(StatusCode::CONFLICT, MISSING_PROGRAM.into()))?;
        protect(app, &env, &program, &id, req.skill, caller.actor)
    })
    .await
    .map(Json)
}

async fn post_unprotect(State(app): State<AppRef>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<String>, body: Bytes) -> R<Json<Value>> {
    user_only(&caller)?;
    let req = request(&body)?;
    blocking(&app, move |app, env, program| unprotect(app, &env, program.as_deref(), &id, req.skill, caller.actor)).await.map(Json)
}

async fn post_protect_all(State(app): State<AppRef>, Extension(caller): Extension<Caller>, body: Bytes) -> R<Json<Vec<Value>>> {
    user_only(&caller)?;
    let req = request(&body)?;
    blocking(&app, move |app, env, program| {
        let ids = req.ids.unwrap_or_else(|| tools().into_iter().filter(|t| t.installed(&env)).map(|t| t.id().to_string()).collect());
        Ok(ids
            .iter()
            .map(|id| {
                let done = program.as_deref().ok_or_else(|| Fail(StatusCode::CONFLICT, MISSING_PROGRAM.into())).and_then(|program| protect(app, &env, program, id, req.skill, caller.actor));
                match done {
                    Ok(_) => json!({ "id": id, "ok": true, "error": null }),
                    Err(Fail(_, why)) => json!({ "id": id, "ok": false, "error": why }),
                }
            })
            .collect())
    })
    .await
    .map(Json)
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/integrations", get(get_list))
        .route("/api/integrations/protect", post(post_protect_all))
        .route("/api/integrations/{id}/preview", post(post_preview))
        .route("/api/integrations/{id}/protect", post(post_protect))
        .route("/api/integrations/{id}/unprotect", post(post_unprotect))
}

#[cfg(test)]
mod tests;
