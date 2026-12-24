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
//! A tool counts as protected only while its entries are in the file exactly as AgentWarden
//! would write them now. An entry that still starts the check program but was changed (a
//! matcher, a word after the command) may check nothing, so it is reported, not trusted.
//!
//! Every path comes from `crate::guard::home()` / `appdata()` / `local_appdata()`.
mod antigravity;
mod claude;
mod claudefile;
mod codex;
mod copilot;
mod cursor;
mod gemini;
mod grok;
mod hookfile;
// Starts the shells the tools use, on each system.
#[cfg(test)]
mod hooktest;
mod jsonedit;
pub(crate) mod payload;
mod places;
mod projects;
mod shell;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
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
use warden_core::hz_light;
use warden_core::ownfile::{self, Found};

use crate::api::{Caller, Cred};
use crate::guard::{hook_program, hook_program_now, Dialect, NotUsable};
use crate::state::{App, AppRef};
use hookfile::{Layout, Ours};
use jsonedit::J;
use places::this_pc;
use projects::Off;

/// The skill's folder name in every tool.
const SKILL: &str = "agentwarden-safety";
const SKILL_TEXT: &str = include_str!("../../../../skills/agentwarden-safety/SKILL.md");

/// Seconds a tool waits for the check before an action, where AgentWarden itself has to
/// ask the person (every tool except Claude Code, which asks in its own window).
const ASK_TIMEOUT: u64 = 120;
/// Seconds a tool waits for the look at what an action returned.
const SCAN_TIMEOUT: u64 = 30;
/// What the entries of today bring where the older ones only checked each action ([`Tool::earlier`]).
const MORE_RECORDED: &str = "Update the check, and AgentWarden also records what you asked for and when a session ends.";

/// This system, as a person calls it.
const SYSTEM: &str = if cfg!(windows) { "Windows" } else if cfg!(target_os = "macos") { "macOS" } else { "Linux" };

/// The folders the tools keep their settings in, and what kind of entry to write.
#[derive(Clone)]
pub(crate) struct Env {
    pub home: PathBuf,
    /// See `guard::SETTINGS` and `guard::LOCAL_SETTINGS`.
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
    /// Where programs for every user are installed (Linux, macOS), and a Mac's apps.
    pub prefixes: Vec<PathBuf>,
    pub apps: Vec<PathBuf>,
    /// AgentWarden's own data folder: what it remembers about the changes it made.
    pub data: PathBuf,
    /// The Strict profile: tell each tool to refuse an action when the check itself fails.
    /// Not the default, because a removed or broken AgentWarden would then stop the tool.
    pub strict: bool,
    /// The project folders AgentWarden knows, from its sessions and its project checks.
    pub projects: Vec<String>,
}

impl Env {
    fn current(app: &AppRef) -> Env {
        let (home, data) = (crate::guard::home_of(app), app.data.clone());
        let sessions = crate::guard::projects(app).into_iter().map(|p| p.display().to_string());
        let projects = sessions.chain(crate::chain::known_projects(app)).collect();
        Env { prefixes: places::shared_prefixes(), apps: places::app_folders(&home), strict: strict_profile(&data), data, projects, ..Env::settings_only(home) }
    }

    /// Only where the settings are: enough to say which files are AgentWarden's to protect.
    fn settings_only(home: PathBuf) -> Env {
        Env { appdata: crate::guard::appdata(), local_appdata: crate::guard::local_appdata(), prefixes: vec![], apps: vec![], data: PathBuf::new(), strict: false, projects: vec![], home }
    }
}

/// Whether the person chose the Strict profile (`<data>\guard.json`).
fn strict_profile(data: &Path) -> bool {
    ownfile::settings(data).is_some_and(|c| c.profile == "strict")
}

/// Why a tool's protection does not work as it should.
pub(crate) struct Problem {
    pub what: String,
    pub next_step: String,
    /// Something that worked and stopped (recorded as `integration.broken`).
    pub broken: bool,
    /// The check still runs; it is only not set up the way it should be now.
    pub checks: bool,
    /// What that means for the tool in one sentence, where it is not simply out of order.
    pub why: Option<&'static str>,
    /// The light says `what` and `next_step` themselves, and not only that the tool needs attention.
    pub said: bool,
}

impl Problem {
    /// The check worked and stopped.
    pub fn broken(what: impl Into<String>, next_step: impl Into<String>) -> Problem {
        Problem { what: what.into(), next_step: next_step.into(), broken: true, checks: false, why: None, said: false }
    }

    /// A step the person has to take before the check runs at all.
    pub fn waiting(what: impl Into<String>, next_step: impl Into<String>) -> Problem {
        Problem { broken: false, ..Problem::broken(what, next_step) }
    }

    /// The check runs, but not the way it should be set up now.
    pub fn out_of_date(what: impl Into<String>, next_step: impl Into<String>) -> Problem {
        Problem { broken: false, checks: true, ..Problem::broken(what, next_step) }
    }

    fn because(self, why: &'static str) -> Problem {
        Problem { why: Some(why), ..self }
    }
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
    /// The systems on which the settings format was tried with the real program, and not only
    /// read in its documentation (`notes` says how).
    fn tested_on(&self) -> &'static [&'static str] {
        &[]
    }
    fn installed(&self, env: &Env) -> bool;
    /// The settings file that holds the tool's hooks.
    fn hook_file(&self, env: &Env) -> PathBuf;
    /// That file's text, as the tool itself reads it. (To change a file, AgentWarden wants UTF-8:
    /// what it writes back must be the same but for its own lines.)
    fn text_of(&self, bytes: Vec<u8>) -> Option<String> {
        String::from_utf8(bytes).ok()
    }
    fn layout(&self) -> Layout;
    /// One hook entry per event, starting `program`.
    fn entries(&self, env: &Env, program: &Path) -> Result<Vec<(&'static str, J)>>;
    /// The entries an earlier version of AgentWarden wrote, if they still check what they checked
    /// then, and in one sentence for the person what the new ones bring. A tool with exactly these
    /// entries stays protected, and "update" in its entry offers the new ones ([`entry`]).
    fn earlier(&self, _env: &Env, _program: &Path) -> Option<(Vec<(&'static str, J)>, &'static str)> {
        None
    }
    /// Settings that stop the hooks from running, and steps only the person can take.
    fn problems(&self, _env: &Env) -> Vec<Problem> {
        vec![]
    }
    /// The projects in which the tool works without AgentWarden, although its check is in place.
    fn unchecked(&self, _env: &Env) -> Vec<Off> {
        vec![]
    }
    /// Other files that can switch this tool's hooks off or hold its approval of them.
    /// While the tool is protected, Guard mode keeps the checked tools from changing these too.
    fn switches(&self, _env: &Env) -> Vec<PathBuf> {
        vec![]
    }
    /// Called before AgentWarden changes the hook file, with its text before and after.
    fn changing(&self, _env: &Env, _before: Option<&str>, _after: Option<&str>) {}
    /// More to say under "checks" (the version found, for example).
    fn notes(&self, _env: &Env) -> Vec<String> {
        vec![]
    }
    /// Why Protect would refuse this version, and what to do. Said before the click.
    fn too_old(&self, _env: &Env) -> Option<String> {
        None
    }
    /// What AgentWarden cannot see or stop in this tool on this system, in plain words.
    fn limits(&self) -> Vec<&'static str>;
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
        installed: |env| has_entry(&env.local_appdata.join("Packages"), "OpenAI.ChatGPT") || env.local_appdata.join("Programs").join("ChatGPT").is_dir() || places::app(env, "ChatGPT"),
        limits: &[
            concat!("ChatGPT's chats and tasks run on OpenAI's servers. Nothing on ", this_pc!(), " sees what they do, so AgentWarden cannot check or stop them."),
            concat!("Codex working on ", this_pc!(), " is a separate tool, and AgentWarden can protect it."),
        ],
    },
    NotCovered {
        id: "claude-desktop",
        name: "Claude desktop app (ordinary chat)",
        installed: |env| env.appdata.join("Claude").is_dir() || has_entry(&env.local_appdata.join("Packages"), "Claude_") || places::app(env, "Claude"),
        limits: &[
            "Ordinary chats in the Claude desktop app do not run checks from other programs, so AgentWarden cannot see the tools they use.",
            concat!("The Code tab of the same app, when it works on ", this_pc!(), ", is covered by protecting Claude Code."),
        ],
    },
];

/// Whether a folder holds something whose name starts with `prefix`.
pub(crate) fn has_entry(dir: &Path, prefix: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| entries.flatten().any(|e| e.file_name().to_string_lossy().starts_with(prefix)))
}

/// A settings file as a value, if it is there and can be read (comments allowed).
pub(crate) fn settings(path: &Path) -> Option<Value> {
    jsonedit::value(&read(path).ok()??).ok()
}

/// No settings file comes near this size. A larger one is left alone, so that a file
/// someone blew up cannot keep the service busy reading it again and again.
const MAX_FILE: u64 = 1 << 20;

/// A file's text. None: there is no such file. A file that is too large or not text is an error.
pub(crate) fn read(path: &Path) -> Result<Option<String>> {
    read_as(path, |bytes| String::from_utf8(bytes).ok())
}

fn read_as(path: &Path, text: impl Fn(Vec<u8>) -> Option<String>) -> Result<Option<String>> {
    let unopened = |e: std::io::Error| anyhow!("{} could not be opened ({e}), so nothing was changed.", path.display());
    let size = match std::fs::metadata(path) {
        Ok(found) => found.len(),
        // A file below something that is not a folder is not there either. Windows says
        // "not found" for that; Linux and macOS say "not a directory".
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => return Ok(None),
        Err(e) => return Err(unopened(e)),
    };
    ensure!(size <= MAX_FILE, "{} is larger than 1 MB, far more than settings need, so AgentWarden left it alone.", path.display());
    let bytes = std::fs::read(path).map_err(unopened)?;
    text(bytes).map(Some).ok_or_else(|| anyhow!("{} is not saved as UTF-8 text, so nothing was changed. Save it as UTF-8, then try again.", path.display()))
}

/// A small list AgentWarden keeps in its data folder, one item per line.
fn lines(file: &Path) -> Vec<String> {
    split(&ownfile::text(file).good().unwrap_or_default())
}

/// The same list, to save it again with a change. An error while another program has it open:
/// what is in it would be lost. One that is damaged is kept under another name.
fn lines_to_change(file: &Path) -> Result<Vec<String>> {
    match ownfile::text_patiently(file, ownfile::WAIT) {
        Found::Good(text) => Ok(split(&text)),
        Found::Held => bail!("another program has {} open. Try again in a moment.", file.display()),
        Found::Bad(_) => {
            crate::follow::set_aside(file);
            Ok(vec![])
        }
        Found::Nothing => Ok(vec![]),
    }
}

fn split(text: &str) -> Vec<String> {
    text.lines().map(String::from).collect()
}

fn save_lines(file: &Path, lines: &[String]) -> Result<()> {
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder)?;
    }
    crate::state::write_atomic(file, lines.join("\n").as_bytes())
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

/// Files and folders this module manages, for self-protection: the settings files that
/// hold AgentWarden's hooks right now, the files that could switch those hooks off, and
/// its skill folders.
#[allow(dead_code)] // for Guard mode, which protects these paths from the tools it checks
pub fn managed_paths() -> Vec<PathBuf> {
    // Asked on every action of every tool, so the files are not read again each time.
    let mut cache = MANAGED.lock().unwrap();
    if let Some((at, paths)) = cache.as_ref() {
        if at.elapsed() < Duration::from_secs(3) {
            return paths.clone();
        }
    }
    let paths = managed_in(&Env::settings_only(crate::guard::home()));
    *cache = Some((Instant::now(), paths.clone()));
    paths
}

fn managed_in(env: &Env) -> Vec<PathBuf> {
    let mut paths = vec![];
    for tool in tools() {
        let file = tool.hook_file(env);
        if !hooks_in(tool, &file).is_empty() {
            paths.push(file);
            paths.extend(tool.switches(env));
        }
        let skill = tool.skill_dir(env);
        if read(&skill.join("SKILL.md")).ok().flatten().is_some_and(|t| is_our_skill(&t)) {
            paths.push(skill);
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Every known tool with its protection status.
pub fn list(app: &AppRef) -> Vec<Value> {
    let env = Env::current(app);
    if crate::state::is_demo(&app.data) {
        return list_in_demo(&env);
    }
    let (entries, broken) = list_with(&env, hook_program().ok().as_deref());
    report_broken(app, broken);
    report_unchecked(app, &entries);
    entries
}

/// Of the entries of [`list`]: the ids of the tools whose steps AgentWarden checks right now, and
/// of those that need attention. A tool can be among both: a check that has to be written again
/// (for another profile) still checks every step.
pub fn checked_and_waiting(list: &[Value]) -> (Vec<&Value>, Vec<&Value>) {
    let ids = |of: fn(&Value) -> bool| list.iter().filter(|e| of(e)).map(|e| &e["id"]).collect();
    (ids(|e| matches!(e["level"].as_str(), Some("full" | "partial"))), ids(|e| e["status"] == "needs_attention"))
}

/// What the demo says about every tool. It runs beside the AgentWarden a person uses, and must
/// not take their AI tools from it: once the demo is over, nothing would check them.
const DEMO: &str = "This is the demo: it does not check the AI tools you use, and it changes none of their settings.";

fn list_in_demo(env: &Env) -> Vec<Value> {
    let known = tools().into_iter().map(|t| not_checked(t.id(), t.name(), "terminal", t.installed(env), &[]));
    let others = NOT_COVERED.iter().map(|t| not_covered_entry(t, env));
    let mut list: Vec<Value> = known.chain(others).collect();
    for e in &mut list {
        (e["can_protect"], e["why"]) = (json!(false), json!(DEMO));
        if e["installed"] == false {
            e["status"] = json!("not_installed");
        }
    }
    list
}

/// What the light says about the tools in a [`list`], when something is not as it should be.
pub struct Concern {
    /// The kind of gap, as in the state's `problem`. None: the page of the tool says what it is.
    pub kind: Option<&'static str>,
    pub what: String,
    pub todo: Option<String>,
}

/// What matters most: a tool that is not checked at all, then projects in which one is not, then a
/// check that is out of date.
pub fn concern(list: &[Value]) -> Option<Concern> {
    let text = |t: &Value, key: &str| t[key].as_str().map(str::to_string);
    let hurt = |runs: bool| list.iter().filter(|t| t["status"] == "needs_attention").find(|t| matches!(t["level"].as_str(), Some("full" | "partial")) == runs);
    let plain = |t: &Value| Concern { kind: None, what: format!("{} needs attention.", t["name"].as_str().unwrap_or("An AI tool")), todo: None };
    let off = |t: &Value| match text(t, "gap") {
        Some(what) => Concern { kind: Some("tool_off"), what, todo: text(t, "next_step") },
        None => plain(t),
    };
    let projects = |t: &Value| {
        let open: Vec<&Value> = t["unchecked"].as_array()?.iter().filter(|p| p["on_purpose"] == false).collect();
        // Those where it is not sure come last, and are named only where there is no other.
        let unsure = open.first()?["unsure"].as_str();
        let names: Vec<&str> = open.iter().filter(|p| p["unsure"].as_str() == unsure).filter_map(|p| p["name"].as_str()).collect();
        let mut todo = hz_light::check_again(open[0]["file"].as_str()?, open[0]["line"].as_u64(), unsure);
        if open.len() > 1 {
            todo.push_str(" The Protection page lists the others.");
        }
        Some(Concern { kind: Some("project_off"), what: hz_light::unchecked_in(t["name"].as_str()?, &names, unsure), todo: Some(todo) })
    };
    hurt(false).map(off).or_else(|| list.iter().find_map(projects)).or_else(|| hurt(true).map(plain))
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// AgentWarden's hooks in a tool's file.
fn hooks_in(tool: &dyn Tool, file: &Path) -> Vec<Ours> {
    let text = read_as(file, |bytes| tool.text_of(bytes)).ok().flatten();
    text.and_then(|t| jsonedit::value(&t).ok()).map(|doc| tool.layout().found(&doc)).unwrap_or_default()
}

/// The tools the person protected (one id per line). With it, a check that vanished from
/// a tool's settings can be told apart from a tool that was never protected.
fn protected_list(data: &Path) -> PathBuf {
    data.join("integrations").join("protected.txt")
}

fn remembered(data: &Path, id: &str) -> bool {
    lines(&protected_list(data)).iter().any(|l| l == id)
}

fn remember(data: &Path, id: &str, protected: bool) -> Result<()> {
    let mut ids = lines_to_change(&protected_list(data))?;
    ids.retain(|l| l != id);
    ids.extend(protected.then(|| id.to_string()));
    save_lines(&protected_list(data), &ids)
}

/// The projects the person said are meant to work without AgentWarden, one folder per line.
fn on_purpose_list(data: &Path) -> PathBuf {
    data.join("integrations").join("on-purpose.txt")
}

/// Whether two paths that AgentWarden wrote down name the same file. Only Windows writes one
/// in several ways: on Linux `Aw` and `aw` are two folders.
fn same_file(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| if cfg!(windows) { p.to_string_lossy().replace('/', "\\").to_lowercase() } else { p.to_string_lossy().into_owned() };
    norm(a) == norm(b)
}

fn is_our_skill(text: &str) -> bool {
    text.lines().take(6).any(|l| l.trim() == format!("name: {SKILL}"))
}

/// The safety skill exactly as AgentWarden writes it.
pub(crate) fn skill_text() -> String {
    SKILL_TEXT.replace("\r\n", "\n")
}

/// What updating the check brings, when AgentWarden's entries in the file are exactly those an
/// earlier version wrote (see [`Tool::earlier`]). Up to 0.2.1 it wrote some on Windows only.
fn update_offer(tool: &dyn Tool, env: &Env, doc: &Value, found: &[Ours]) -> Option<&'static str> {
    if !cfg!(windows) {
        return None;
    }
    let (entries, brings) = tool.earlier(env, &found.first()?.program)?;
    (found.len() == entries.len() && tool.layout().in_place(doc, &entries).len() == entries.len()).then_some(brings)
}

/// After a change to or from the Strict profile.
const OTHER_LEVEL: &str = "AgentWarden still checks this tool, but the check was written for another level.";

/// What is wrong with a tool's hooks, most important first. Empty: they work as far as
/// AgentWarden can see.
fn problems(tool: &dyn Tool, env: &Env, program: Option<&Path>, doc: &Value, found: &[Ours]) -> Vec<Problem> {
    let name = tool.name();
    let file = tool.hook_file(env).display().to_string();
    let mut out = vec![];
    if let Some(missing) = found.iter().map(|o| &o.program).find(|p| !p.is_file()) {
        out.push(Problem::broken(
            format!("The check in {name}'s settings starts a program that is no longer there ({}).", missing.display()),
            "Click Protect to point it at this copy of AgentWarden. If you removed AgentWarden, click Remove protection instead.",
        ));
    } else if let Some(why) = found.iter().find_map(|o| crate::guard::cannot_start(&o.program)) {
        out.push(Problem::broken(format!("The check in {name}'s settings does not run: {why}."), format!("{}, then click Protect.", why.fix)));
    } else if let Some(other) = program.and_then(|current| found.iter().map(|o| &o.program).find(|p| !same_file(p, current) && !crate::guard::asks_here(p, &env.data))) {
        // That one decides and asks. When it is not running nobody does, whatever this one says.
        let copy = format!("The check in {name}'s settings starts another copy of AgentWarden ({})", other.display());
        let (what, why) = if crate::guard::is_answered(other) {
            (format!("{copy}. That copy decides what {name} may do, not this one."), "Another copy of AgentWarden checks this tool, not this one.")
        } else {
            (format!("{copy} that is not running, so nothing is checked."), "Its check starts another copy of AgentWarden that is not running, so nothing is checked.")
        };
        let next = "Click Protect to point it at this copy.";
        let was_here = remembered(&env.data, tool.id());
        out.push(if was_here { Problem::broken(what, next) } else { Problem::waiting(what, next) }.because(why));
    }
    // Compared with what AgentWarden would write for the program the entries name: where
    // the program is was looked at above, this is about everything else in the entries.
    let layout = tool.layout();
    // What an earlier version wrote is as good, where the tool says so: that is only an offer.
    let as_written = |env: &Env| tool.entries(env, &found[0].program).is_ok_and(|wanted| layout.in_place(doc, &wanted).len() == wanted.len()) || update_offer(tool, env, doc, found).is_some();
    match tool.entries(env, &found[0].program) {
        Err(e) => out.push(Problem::waiting(plain(&e), "")),
        Ok(wanted) => {
            let there = wanted.iter().filter(|(event, _)| found.iter().any(|o| o.event == *event)).count();
            if there < wanted.len() && !as_written(env) && !as_written(&Env { strict: !env.strict, ..env.clone() }) {
                out.push(Problem::broken(format!("Part of AgentWarden's check is missing from {file} ({there} of {} entries are there).", wanted.len()), "Click Protect to put it back."));
            } else if !as_written(env) {
                // The entries differ between the Strict profile and the others, so a change of profile shows here.
                out.push(match (as_written(&Env { strict: !env.strict, ..env.clone() }), env.strict) {
                    (true, true) => Problem::out_of_date(
                        format!("AgentWarden's check in {file} was written before you chose the Strict profile. If the check itself fails, {name} still goes on without it."),
                        "Click Protect to apply the Strict profile.",
                    )
                    .because(OTHER_LEVEL),
                    (true, false) => Problem::out_of_date(
                        format!("AgentWarden's check in {file} was written for the Strict profile. If the check itself fails, or AgentWarden is removed, {name} stops working."),
                        "Click Protect to write it for the profile you use now.",
                    )
                    .because(OTHER_LEVEL),
                    (false, _) => Problem::broken(format!("AgentWarden's check in {file} is not as AgentWarden wrote it. Something changed it, and it may not check anything now."), "Click Protect to put it back."),
                });
            }
        }
    }
    out.extend(tool.problems(env));
    // What the light says in its own words comes first: nothing is checked before that is settled.
    out.sort_by_key(|p| !p.said);
    out
}

/// One tool's entry for `GET /api/integrations`, and the problem to record if its
/// protection broke.
fn entry(tool: &dyn Tool, env: &Env, program: Option<&Path>) -> (Value, Option<Problem>) {
    let name = tool.name();
    let installed = tool.installed(env);
    let file = tool.hook_file(env);
    let text = read_as(&file, |bytes| tool.text_of(bytes));
    let doc = text.as_ref().ok().and_then(|t| jsonedit::value(t.as_deref()?).ok());
    let found = doc.as_ref().map(|d| tool.layout().found(d)).unwrap_or_default();
    let skill_file = tool.skill_dir(env).join("SKILL.md");
    let skill = skill_file.is_file();
    // An empty file is as good as none: Protect writes it.
    let blank = matches!(&text, Ok(None)) || matches!(&text, Ok(Some(t)) if t.trim().is_empty());
    let unreadable = !blank && doc.is_none();
    // The tool may be able to say what is wrong with such a file.
    let known = if unreadable && remembered(&env.data, tool.id()) { tool.problems(env) } else { vec![] };
    let mut problems = match &doc {
        Some(doc) if !found.is_empty() => problems(tool, env, program, doc, &found),
        _ if known.iter().any(|p| p.said) => known,
        // Gone without "Remove protection": a tool that rewrote its settings, a restored
        // old copy of the file, or something that wanted the check out of the way.
        // Also when the tool now looks as if it was not installed: for some tools that
        // only takes deleting the settings file.
        _ if remembered(&env.data, tool.id()) => vec![if unreadable {
            Problem::broken(
                format!("You protected {name}, but {} can no longer be read as settings, so AgentWarden cannot tell whether {name} is still checked.", file.display()),
                "Repair the file, then click Protect.",
            )
        } else {
            Problem::broken(
                format!("You protected {name}, but AgentWarden's check is no longer in {}. Something took it out, so {name} is not checked.", file.display()),
                format!("Click Protect to put it back. If you no longer want {name} checked, click Remove protection."),
            )
        }],
        _ => vec![],
    };

    let mut checks = vec![format!(concat!("{} was {} on ", this_pc!(), "."), name, if installed { "found" } else { "not found" })];
    if !found.is_empty() {
        checks.push(format!("AgentWarden's check is in {}.", file.display()));
        if found.iter().all(|o| o.program.is_file() && crate::guard::cannot_start(&o.program).is_none()) {
            checks.push("AgentWarden's helper program is in place.".into());
        }
    } else if installed {
        checks.push(if unreadable {
            format!("{} could not be read as settings, so AgentWarden will not change it.", file.display())
        } else {
            format!("AgentWarden's check is not in {}.", file.display())
        });
    }
    checks.extend(problems.iter().map(|p| p.what.clone()));
    if installed || !found.is_empty() {
        checks.push(if skill { "The safety skill is installed.".into() } else { "The safety skill is not installed.".into() });
        checks.extend(tool.notes(env));
    }
    let tried = tool.tested_on();
    if tried.is_empty() {
        checks.push("Built from the tool's documentation; not yet tested with the real program.".into());
    } else if !tried.contains(&SYSTEM) {
        checks.push(format!("Tested with the real program on {}, not yet on {SYSTEM}.", tried.join(" and ")));
    }

    let status = match (problems.is_empty(), found.is_empty(), installed) {
        (false, ..) => "needs_attention",
        (true, false, _) => "protected",
        (true, true, true) => "off",
        (true, true, false) => "not_installed",
    };
    let too_old = tool.too_old(env).filter(|_| status == "off");
    let next_step = match status {
        "off" => Some(too_old.clone().unwrap_or_else(|| format!("Click Protect to add AgentWarden's check to {name}."))),
        "needs_attention" => problems.iter().map(|p| p.next_step.clone()).find(|s| !s.is_empty()),
        _ => None,
    };
    let runs = !found.is_empty() && problems.iter().all(|p| p.checks);
    // What is in effect now. A check that runs but is out of date still counts.
    let level = match status {
        "protected" => tool.level(),
        "needs_attention" if runs => tool.level(),
        "off" | "needs_attention" if skill => "advice",
        _ => "none",
    };
    // The check runs as it was written, and a newer one is there: said quietly, no problem.
    let update = doc.as_ref().filter(|_| status == "protected").and_then(|doc| update_offer(tool, env, doc, &found));
    let meant = lines(&on_purpose_list(&env.data));
    let unchecked = if runs { tool.unchecked(env) } else { vec![] }.into_iter().map(|off| off.json(&meant)).collect::<Vec<_>>();
    let value = json!({
        "id": tool.id(),
        "name": name,
        "icon": "terminal",
        "installed": installed,
        "status": status,
        // Why nothing it does is checked, in the words of the light.
        "gap": problems.first().filter(|p| p.said).map(|p| &p.what),
        "unchecked": unchecked,
        "update": update,
        "level": level,
        "best_level": tool.level(),
        "checks": checks,
        "limits": tool.limits(),
        "next_step": next_step,
        "why": problems.iter().find_map(|p| p.why),
        "too_old": too_old,
        "files": [file, skill_file],
        "skill": skill,
        "built_from_docs": tried.is_empty(),
        "tested_on": tried,
        "restart_hint": tool.restart_hint(),
    });
    let broken = problems.iter().position(|p| p.broken).map(|i| problems.swap_remove(i));
    (value, broken)
}

fn not_covered_entry(tool: &NotCovered, env: &Env) -> Value {
    not_checked(tool.id, tool.name, "globe", (tool.installed)(env), tool.limits)
}

/// The entry of a tool that this AgentWarden does not check.
fn not_checked(id: &str, name: &str, icon: &str, installed: bool, limits: &[&str]) -> Value {
    json!({
        "id": id,
        "name": name,
        "icon": icon,
        "installed": installed,
        "status": "not_supported",
        "gap": null,
        "unchecked": [],
        "update": null,
        "level": "none",
        "best_level": "none",
        "checks": [if installed { concat!("Found on ", this_pc!(), ".") } else { concat!("Not found on ", this_pc!(), ".") }],
        "limits": limits,
        "next_step": null,
        "why": null,
        "files": [],
        "skill": false,
        "built_from_docs": false,
        "tested_on": [],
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
    // (By data folder: in the tests, several services share one process.)
    static REPORTED: Mutex<BTreeMap<(PathBuf, &'static str), String>> = Mutex::new(BTreeMap::new());
    let mut reported = REPORTED.lock().unwrap_or_else(|e| e.into_inner());
    reported.retain(|(data, id), _| *data != app.data || broken.iter().any(|(b, _, _)| b == id));
    for (id, name, problem) in broken {
        let key = (app.data.clone(), id);
        if reported.get(&key) == Some(&problem.what) {
            continue;
        }
        reported.insert(key, problem.what.clone());
        app.record(
            Draft::new("integration", "integration.broken", "daemon")
                .resource(name)
                .severity(Severity::Medium)
                .result("needs_attention")
                .details(json!({ "tool_id": id, "tool": name, "problem": problem.what, "next_step": problem.next_step })),
        );
    }
}

/// Records each project in which a tool works without AgentWarden once, unless it is meant to.
fn report_unchecked(app: &App, list: &[Value]) {
    static REPORTED: Mutex<BTreeSet<(PathBuf, String, String)>> = Mutex::new(BTreeSet::new());
    let mut open = vec![];
    for t in list {
        for p in t["unchecked"].as_array().into_iter().flatten().filter(|p| p["on_purpose"] == false) {
            open.push(((app.data.clone(), t["id"].to_string(), p["folder"].to_string()), t, p));
        }
    }
    let new: Vec<_> = {
        let mut reported = REPORTED.lock().unwrap_or_else(|e| e.into_inner());
        reported.retain(|r| r.0 != app.data || open.iter().any(|(key, ..)| key == r));
        open.into_iter().filter(|(key, ..)| reported.insert(key.clone())).collect()
    };
    for (_, t, p) in new {
        app.record(
            Draft::new("integration", "integration.project_off", "daemon")
                .resource(p["folder"].as_str().unwrap_or_default())
                .severity(Severity::Medium)
                .result("needs_attention")
                .details(json!({ "tool_id": t["id"], "tool": t["name"], "project": p["name"], "file": p["file"], "line": p["line"], "unsure": p["unsure"] })),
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
    /// The lists inside the file that are AgentWarden's own once this is written
    /// (see `Layout::absent`).
    pub made: Vec<String>,
}

/// What protecting a tool writes. Empty: everything is in place already.
fn plan_protect(tool: &dyn Tool, env: &Env, program: &Path, skill: bool) -> Result<Vec<Change>> {
    let file = tool.hook_file(env);
    let before = read(&file)?;
    let entries = tool.entries(env, program)?;
    let layout = tool.layout();
    let (whole, mut made) = before.as_deref().map_or((true, vec![]), |text| own_lists(tool, env, &file, text));
    let after = layout.add(before.as_deref(), &entries, &made).with_context(|| format!("AgentWarden could not safely change {} and left it as it is. If the file is damaged, repair it and try again.", file.display()))?;
    if whole {
        made = vec![String::new()];
    } else {
        made.extend(layout.absent(before.as_deref(), &entries));
        made.sort();
        made.dedup();
    }
    let mut changes = vec![Change { path: file, before, after: Some(after), made }];
    if skill {
        let path = tool.skill_dir(env).join("SKILL.md");
        changes.push(Change { before: read(&path)?, after: Some(skill_text()), path, made: vec![] });
    }
    changes.retain(|c| c.before != c.after);
    Ok(changes)
}

/// What AgentWarden created, one per line, so that removing takes exactly that away
/// again and nothing the person had: a file (`<path>`), or a list inside a file that
/// was already there (`<path>`, a tab, the list's name).
fn created_list(data: &Path) -> PathBuf {
    data.join("integrations").join("created.txt")
}

/// What in a file is AgentWarden's own: the lists it created there, and "" for the file itself.
fn created(data: &Path, path: &Path) -> Vec<String> {
    let all = lines(&created_list(data));
    all.iter().map(|line| line.split_once('\t').unwrap_or((line, ""))).filter(|(file, _)| same_file(Path::new(file), path)).map(|(_, list)| list.to_string()).collect()
}

/// Brings that list up to date with one change that was written.
fn note_created(data: &Path, change: &Change) -> Result<()> {
    let mut all = lines_to_change(&created_list(data))?;
    all.retain(|line| !same_file(Path::new(line.split('\t').next().unwrap_or_default()), &change.path));
    if change.after.is_some() {
        let path = change.path.display().to_string();
        all.extend(change.made.iter().map(|list| if list.is_empty() { path.clone() } else { format!("{path}\t{list}") }));
    }
    save_lines(&created_list(data), &all)
}

/// Whether a file is AgentWarden's own as a whole, and the lists in it that removing
/// takes away once they are empty: every list in its own file, otherwise the ones it created.
fn own_lists(tool: &dyn Tool, env: &Env, file: &Path, text: &str) -> (bool, Vec<String>) {
    let made = created(&env.data, file);
    if tool.owns_file() || made.iter().any(String::is_empty) {
        (true, tool.layout().lists(text))
    } else {
        (false, made)
    }
}

/// What removing the protection changes: exactly AgentWarden's own entries and its skill.
fn plan_remove(tool: &dyn Tool, env: &Env, skill: bool) -> Result<Vec<Change>> {
    let file = tool.hook_file(env);
    let mut changes = vec![];
    if let Some(before) = read(&file)? {
        let (whole, made) = own_lists(tool, env, &file, &before);
        let removed = tool.layout().remove(&before, &made).with_context(|| format!("AgentWarden could not safely change {} and left it as it is. Remove the entries that start {} by hand.", file.display(), crate::guard::PROGRAM))?;
        // Where the person has put the file elsewhere since, and left a link: with the link gone
        // the entries would stay in the file, and come back with the next link to it.
        let link = std::fs::symlink_metadata(&file).is_ok_and(|m| m.file_type().is_symlink());
        let goes = removed.empty && whole && !link;
        changes.push(Change { after: (!goes).then_some(removed.text), path: file, before: Some(before), made: vec![] });
    }
    // Several tools read the same skill folder: it stays while another protected tool uses it.
    let dir = tool.skill_dir(env);
    let shared = tools().into_iter().any(|t| t.id() != tool.id() && t.skill_dir(env) == dir && !hooks_in(t, &t.hook_file(env)).is_empty());
    if skill && !shared {
        let path = dir.join("SKILL.md");
        if let Some(before) = read(&path)?.filter(|t| is_our_skill(t)) {
            changes.push(Change { path, before: Some(before), after: None, made: vec![] });
        }
    }
    changes.retain(|c| c.before != c.after);
    Ok(changes)
}

/// Copies every file that is about to change into `<data>\integrations\backups\<time>-<label>`.
fn back_up(data: &Path, label: &str, changes: &[Change]) -> Result<()> {
    let root = data.join("integrations").join("backups");
    let dir = root.join(format!("{}-{label}", chrono::Utc::now().format("%Y%m%d-%H%M%S%3f")));
    crate::state::private_dir(&dir)?; // settings can hold a person's keys
    let mut index = String::new();
    for (n, change) in changes.iter().enumerate() {
        let name = format!("{n}-{}", change.path.file_name().unwrap_or_default().to_string_lossy());
        if let Some(text) = &change.before {
            std::fs::write(dir.join(&name), text).with_context(|| format!("could not back up {}", change.path.display()))?;
        }
        index.push_str(&format!("{}\t{}\t{}\n", if change.before.is_some() { name.as_str() } else { "(new file)" }, change.path.display(), if change.after.is_some() { "written" } else { "removed" }));
    }
    std::fs::write(dir.join("index.txt"), index)?;

    // The oldest go, by name (a name starts with its time). Never the one just made,
    // whatever the clock said when the others were named.
    const KEEP: usize = 40;
    let mut older: Vec<PathBuf> = std::fs::read_dir(&root).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir() && *p != dir).collect();
    older.sort();
    for old in older.iter().rev().skip(KEEP - 1) {
        let _ = std::fs::remove_dir_all(old);
    }
    Ok(())
}

fn write(path: &Path, text: &str) -> Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    // Where the file is a link (into a dotfiles folder, say), the file it leads to is
    // written. Replacing the link would cut the person's own file off from the tool.
    let target = match std::fs::canonicalize(path) {
        Ok(file) => file,
        Err(_) => {
            let link = std::fs::read_link(path);
            ensure!(link.is_err(), "it is a link to {}, and nothing is there now", link.unwrap_or_default().display());
            path.to_path_buf()
        }
    };
    crate::state::write_atomic_as_it_was(&target, text.as_bytes())
}

/// Backs the files up, then writes them one after the other, adding each to `done` once
/// it is written. Nothing is written if the backup fails. A file that fails leaves the
/// ones before it written, so the caller records `done` also when this returns an error.
fn apply(data: &Path, label: &str, changes: &[Change], done: &mut Vec<String>) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    back_up(data, label, changes)?;
    for change in changes {
        let path = &change.path;
        // The tool itself or a sync program may have saved the file since AgentWarden
        // read it. Writing now would undo that without a word.
        ensure!(read(path)? == change.before, "{} was changed by another program while AgentWarden was working, so it was left as it is. Try again.", path.display());
        match &change.after {
            Some(text) => write(path, text).with_context(|| format!("could not write {}", path.display()))?,
            None => {
                std::fs::remove_file(path).with_context(|| format!("could not remove {}", path.display()))?;
                // The skill's own folder goes with it; a folder the tool or the person owns stays.
                if let Some(parent) = path.parent().filter(|p| p.file_name().is_some_and(|n| n == SKILL)) {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
        *MANAGED.lock().unwrap() = None;
        done.push(path.display().to_string());
        note_created(data, change)?;
    }
    Ok(())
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

/// Writes a planned change and records it. What was written is recorded even when a
/// later file failed, so the log never misses a change that did happen.
fn carry_out(app: &App, tool: &dyn Tool, env: &Env, program: Option<&Path>, changes: &[Change], removing: bool, actor: &str) -> R<Value> {
    let id = tool.id();
    if let Some(hooks) = changes.iter().find(|c| c.path == tool.hook_file(env)) {
        tool.changing(env, hooks.before.as_deref(), hooks.after.as_deref());
    }
    let mut done = vec![];
    let result = apply(&app.data, &format!("{id}-{}", if removing { "remove" } else { "protect" }), changes, &mut done);
    // Remembered as protected from the first file written; forgotten when all of it is out.
    if removing && result.is_ok() {
        let _ = remember(&app.data, id, false);
    } else if !removing && (result.is_ok() || !done.is_empty()) {
        let _ = remember(&app.data, id, true);
    }
    let (value, _) = entry(tool, env, program);
    if !done.is_empty() {
        let mut details = json!({ "tool_id": id, "tool": tool.name(), "files": done, "skill": value["skill"] });
        if !removing {
            details["level"] = json!(tool.level());
            details["status"] = value["status"].clone();
            details["next_step"] = value["next_step"].clone();
        }
        if let Err(e) = &result {
            details["failed"] = json!(plain(e));
        }
        app.record(Draft::new("integration", if removing { "integration.removed" } else { "integration.protected" }, actor).resource(tool.name()).details(details));
    }
    result.map_err(|e| Fail(StatusCode::INTERNAL_SERVER_ERROR, plain(&e)))?;
    Ok(value)
}

fn protect(app: &App, env: &Env, program: &Path, id: &str, skill: bool, actor: &str) -> R<Value> {
    let tool = known(id)?;
    // A tool that was protected before can be protected again even if it no longer looks
    // installed: its settings file may be what went missing.
    if !tool.installed(env) && !remembered(&env.data, id) {
        return Err(Fail(StatusCode::CONFLICT, format!(concat!("{} was not found on ", this_pc!(), ", so there is nothing to protect."), tool.name())));
    }
    let changes = plan_protect(tool, env, program, skill).map_err(refuse)?;
    carry_out(app, tool, env, Some(program), &changes, false, actor)
}

fn unprotect(app: &App, env: &Env, program: Option<&Path>, id: &str, skill: bool, actor: &str) -> R<Value> {
    let tool = known(id)?;
    let changes = plan_remove(tool, env, skill).map_err(refuse)?;
    carry_out(app, tool, env, program, &changes, true, actor)
}

/// Text for the preview: what looks like a key or password is not shown. That is a value
/// under a name such as key, token or password, a password inside an address
/// (`scheme://user:password@host`), and what the AI gateway knows as a secret by its form.
fn hide_secrets(text: &str) -> String {
    static NAMED: OnceLock<Regex> = OnceLock::new();
    static IN_ADDRESS: OnceLock<Regex> = OnceLock::new();
    let in_address = IN_ADDRESS.get_or_init(|| Regex::new(r#"(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@"']*:)[^\s/@"']+@"#).unwrap());
    let named = NAMED.get_or_init(|| Regex::new(r#"(?i)("[^"\n]*(?:key|token|secret|password|passwd|authorization|credential)[^"\n]*"\s*:\s*)"(?:[^"\\\n]|\\.)*""#).unwrap());
    let text = named.replace_all(text, "${1}\"[hidden]\"");
    let mut value = Value::String(in_address.replace_all(&text, "${1}[hidden]@").into_owned());
    crate::gateway::redact(&mut value, &mut BTreeMap::new());
    value.as_str().unwrap_or_default().to_string()
}

fn preview(env: &Env, program: Result<&Path, &NotUsable>, id: &str, skill: bool, remove: bool) -> R<Value> {
    let tool = known(id)?;
    let changes = if remove { plan_remove(tool, env, skill) } else { plan_protect(tool, env, program.map_err(no_program)?, skill) }.map_err(refuse)?;
    let files: Vec<Value> = changes
        .iter()
        .map(|c| json!({ "path": c.path, "exists": c.before.is_some(), "before": c.before.as_deref().map(hide_secrets), "after": c.after.as_deref().map(hide_secrets) }))
        .collect();
    Ok(json!({ "files": files }))
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/// Why nothing can be protected: what is wrong with the program every tool would start.
fn no_program(why: &NotUsable) -> Fail {
    Fail(StatusCode::CONFLICT, format!("AgentWarden's helper program ({}) {}. {}, then click Protect.", crate::guard::PROGRAM, why.what, why.fix))
}

/// One change at a time: two clicks must not write the same file at once.
static BUSY: Mutex<()> = Mutex::new(());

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

#[derive(Deserialize)]
struct Meant {
    /// As they stand under "unchecked".
    folders: Vec<String>,
    on_purpose: bool,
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

/// Changing a tool's settings is for the person at the dashboard, not for an AI's token, and
/// nothing the demo does (see [`DEMO`]).
fn may_change(app: &App, c: &Caller) -> R<()> {
    if c.cred != Cred::User {
        return Err(Fail(StatusCode::FORBIDDEN, "only the dashboard user can change the protection of AI tools".into()));
    }
    if crate::state::is_demo(&app.data) {
        return Err(Fail(StatusCode::CONFLICT, format!("{DEMO} Open AgentWarden itself for that.")));
    }
    Ok(())
}

/// Notes that a tool is meant to work without AgentWarden in these projects, or that the person
/// wants to be warned about them again. Answers the tool's entry.
fn mean(app: &App, env: &Env, program: Option<&Path>, id: &str, req: &Meant, by: &str) -> R<Value> {
    let tool = known(id)?;
    let now = entry(tool, env, program).0;
    let chosen: Vec<&Value> = now["unchecked"].as_array().into_iter().flatten().filter(|p| req.folders.iter().any(|f| p["folder"] == f.as_str())).collect();
    if chosen.is_empty() {
        return Err(Fail(StatusCode::CONFLICT, "This project is not in the list any more. The list shows how things stand now.".into()));
    }
    let file = on_purpose_list(&env.data);
    let mut all = lines_to_change(&file).map_err(refuse)?;
    for p in chosen.iter().filter(|p| p["on_purpose"] != req.on_purpose) {
        let folder = p["folder"].as_str().unwrap_or_default();
        // One folder is one line there, and the name of a folder can hold a line of its own.
        if folder.chars().any(char::is_control) {
            return Err(Fail(StatusCode::CONFLICT, "The name of this folder has a character AgentWarden cannot write down, so it stays in the list.".into()));
        }
        all.retain(|l| !same_file(Path::new(l), Path::new(folder)));
        all.extend(req.on_purpose.then(|| folder.to_string()));
    }
    save_lines(&file, &all).map_err(refuse)?;
    for p in chosen.iter().filter(|p| p["on_purpose"] != req.on_purpose) {
        app.record(
            Draft::new("integration", "integration.on_purpose", by)
                .resource(p["folder"].as_str().unwrap_or_default())
                .severity(if req.on_purpose { Severity::Medium } else { Severity::Info })
                .details(json!({ "tool_id": id, "tool": tool.name(), "project": p["name"], "file": p["file"], "on_purpose": req.on_purpose })),
        );
    }
    Ok(entry(tool, env, program).0)
}

/// Runs file work off the async threads, one request at a time. The turn is taken inside
/// the work itself: a request that goes away (a closed tab) leaves its work running, and
/// the next one must still wait for it.
async fn blocking<T: Send + 'static>(app: &AppRef, work: impl FnOnce(&App, Env) -> R<T> + Send + 'static) -> R<T> {
    let app = app.clone();
    tokio::task::spawn_blocking(move || {
        let _busy = BUSY.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let env = Env::current(&app);
        work(&app, env)
    })
    .await
    .map_err(|e| Fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

async fn get_list(State(app): State<AppRef>) -> R<Json<Vec<Value>>> {
    let shared = app.clone();
    tokio::task::spawn_blocking(move || list(&shared)).await.map(Json).map_err(|e| Fail(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn post_preview(State(app): State<AppRef>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<String>, body: Bytes) -> R<Json<Value>> {
    may_change(&app, &caller)?;
    let req = request(&body)?;
    blocking(&app, move |_, env| preview(&env, hook_program().as_deref(), &id, req.skill, req.remove)).await.map(Json)
}

async fn post_protect(State(app): State<AppRef>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<String>, body: Bytes) -> R<Json<Value>> {
    may_change(&app, &caller)?;
    let req = request(&body)?;
    blocking(&app, move |app, env| protect(app, &env, hook_program_now().as_deref().map_err(no_program)?, &id, req.skill, caller.actor)).await.map(Json)
}

async fn post_unprotect(State(app): State<AppRef>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<String>, body: Bytes) -> R<Json<Value>> {
    may_change(&app, &caller)?;
    let req = request(&body)?;
    blocking(&app, move |app, env| unprotect(app, &env, hook_program().ok().as_deref(), &id, req.skill, caller.actor)).await.map(Json)
}

async fn post_on_purpose(State(app): State<AppRef>, Extension(caller): Extension<Caller>, UrlPath(id): UrlPath<String>, body: Bytes) -> R<Json<Value>> {
    may_change(&app, &caller)?;
    let req: Meant = serde_json::from_slice(&body).map_err(|e| Fail(StatusCode::BAD_REQUEST, format!("the request could not be read: {e}")))?;
    blocking(&app, move |app, env| mean(app, &env, hook_program().ok().as_deref(), &id, &req, caller.actor)).await.map(Json)
}

async fn post_protect_all(State(app): State<AppRef>, Extension(caller): Extension<Caller>, body: Bytes) -> R<Json<Vec<Value>>> {
    may_change(&app, &caller)?;
    let req = request(&body)?;
    blocking(&app, move |app, env| {
        let program = hook_program_now();
        let ids = req.ids.unwrap_or_else(|| tools().into_iter().filter(|t| t.installed(&env)).map(|t| t.id().to_string()).collect());
        Ok(ids
            .iter()
            .map(|id| {
                let done = program.as_deref().map_err(no_program).and_then(|program| protect(app, &env, program, id, req.skill, caller.actor));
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
        .route("/api/integrations/{id}/on-purpose", post(post_on_purpose))
}

#[cfg(test)]
mod tests;
