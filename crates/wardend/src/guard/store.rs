//! Guard mode's memory: the settings, the pause, the light, and one record per session
//! of an AI tool. Kept in memory and saved under `<data>`:
//!
//! - `guard.json`: the settings (also read by the hook program when the daemon is off); how it is
//!   read, and what holds while it cannot be, is in `settings.rs`.
//! - `guard/state.json`: the pause, today's counters, what the light calls out.
//! - `guard/sessions/<key>/session.json`: one session; its file copies sit next to it.
//! - `guard/unreadable/<day>_<key>`: what is left of a session whose notes cannot be read.
//!
//! Counters change on every hook call, so they are saved a moment later (see `tick`),
//! not on the call itself. What matters after a crash (settings, pause, a file copy that
//! was just taken) is saved at once.
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Event, Severity};
use warden_core::guard::{self as core, GuardConfig};
use warden_core::hz_light::{self, Called, Missed};
use warden_core::ownfile::{self, Found, SETTINGS};

use super::backup::FileRec;
use super::settings::{self, Unread};
use crate::state::{write_atomic, AppRef};

/// Sessions kept (the oldest are forgotten, with their file copies).
pub const MAX_SESSIONS: usize = 200;
/// Helpers (sub-agents) known by the session they work for.
const MAX_HELPERS: usize = 2_000;
/// Actions kept per session.
pub const MAX_ACTIONS: usize = 200;
/// How long an alarm stays on the light, unless the person has seen it.
const ALARM_MINUTES: i64 = 15;
/// Alarms kept at a time: the light shows the newest and counts the others.
const MAX_ALARMS: usize = 100;
/// A session that was not said to be over is still running for this long after its last sign.
const RUNNING_MINUTES: i64 = 30;
/// How long the rest of a session that cannot be read is kept.
const UNREADABLE_DAYS: i64 = 30;
/// How long saving the notes may go wrong before the light says so: a program that looks at
/// new files holds one for a moment, a full disk stays full.
const UNSAVED_FOR: Duration = Duration::from_secs(30);
/// The pauses a person can choose (minutes). Nothing longer is ever kept.
pub const PAUSE_CHOICES: [u64; 3] = [15, 60, 480];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pause {
    pub until: String,
    /// One tool's id, or every tool.
    pub tool: Option<String>,
    /// When it ends by the time this PC has been running, which does not jump when the
    /// clock is set: a pause never lasts longer than it was chosen for.
    #[serde(skip)]
    ends: Option<Instant>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Today {
    checked: u64,
    asked: u64,
    blocked: u64,
    injections: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    pause: Option<Pause>,
    /// Written by AgentWarden 0.2.1 and older: the number and time of the newest block or
    /// warning, without what it was.
    #[serde(skip_serializing)]
    alarm: Option<(u64, String)>,
    /// What the light calls out, the newest last.
    alarms: Vec<Called>,
    /// What went ahead unchecked since the person last looked.
    missed: Missed,
    /// The newest event the person has seen (`POST /api/guard/seen`).
    seen_seq: u64,
    today: Today,
    today_date: String,
    last: Option<Value>,
    /// Why the settings in use are not the ones in the person's file, until that is settled.
    #[serde(skip_serializing_if = "Option::is_none")]
    settings_unread: Option<Unread>,
    /// Which of the files in [`LOST`] were damaged, until the person has seen it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    lost: Vec<String>,
}

/// Whether something happened so lately that the light still calls it out.
fn fresh(ts: &str) -> bool {
    parse_time(ts).is_some_and(|t| Utc::now() - t < chrono::Duration::minutes(ALARM_MINUTES))
}

impl Saved {
    /// The alarm the light shows, and how many others there are.
    fn called(&self) -> Option<(&Called, usize)> {
        hz_light::shown(&self.alarms.iter().filter(|c| fresh(&c.ts)).collect::<Vec<_>>())
    }

    fn call_out(&mut self, c: Called) {
        self.alarms.retain(|c| fresh(&c.ts));
        self.alarms.push(c);
        let extra = self.alarms.len().saturating_sub(MAX_ALARMS);
        self.alarms.drain(..extra);
    }

    /// The person has seen the alarms.
    fn calm(&mut self, head: u64) {
        self.alarms.clear();
        self.alarm = None;
        self.seen_seq = head;
    }
}

/// What the light is about: "Mark as seen" takes that off it, and nothing it did not show.
#[derive(Debug, Clone, Copy, PartialEq)]
enum About {
    Alarm,
    /// The activity record (see `auditcheck`).
    Record,
    Problem(&'static str),
    /// Lockdown, or a question that is open: nothing to be marked as seen.
    Now,
}

/// One session of an AI tool, as Guard mode saw it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    /// AgentWarden's own name for it: ten lowercase letters and digits.
    pub key: String,
    /// Integration id.
    pub tool: String,
    /// The tool's own session id (untrusted, shortened).
    pub id: String,
    /// The folder the session started in.
    pub cwd: Option<PathBuf>,
    /// What the person last asked the tool to do.
    pub task: String,
    pub started: String,
    pub last_seen: String,
    pub ended: bool,
    /// When it ended (not known for one that ended before AgentWarden 0.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    pub checked: u64,
    pub asked: u64,
    pub blocked: u64,
    pub injections: u64,
    /// It read something that looked like a prompt injection, or started in a project where
    /// one was found before (until the person clears it).
    pub tainted: bool,
    /// What tainted it: "injection" (something it read), "memory" (where it works).
    pub tainted_by: Vec<String>,
    /// Security memory's warning about its project was taken in (it taints only once).
    pub memory_seen: bool,
    /// What security memory said about the project, when that tainted the session.
    pub memory_note: String,
    /// The session's folder, checked with `fsafe::plain_dir`: what the advisers call its project.
    pub project: Option<PathBuf>,
    pub actions: VecDeque<Value>,
    /// Files it changed, with the copies taken first (see `backup`).
    pub files: Vec<FileRec>,
    pub next_n: u32,
    /// Prompts the AI scheduled for itself, as numbers (see `said`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub later: Vec<String>,
    /// Set once the advisers heard of this session in this run of the daemon
    /// (`advise::session_started`); every call of the session waits for that.
    #[serde(skip)]
    pub told: Arc<tokio::sync::OnceCell<()>>,
    /// A risky action already waited for security memory's start look-up (once per session).
    #[serde(skip)]
    pub memory_waited: bool,
    /// The person's yes to a question, by (source, key), for this session only.
    #[serde(skip)]
    pub yes: HashSet<(String, String)>,
    /// Files AgentWarden protects itself by, whose edit it refused (see `hook::tried_before`).
    #[serde(skip)]
    pub refused: HashSet<String>,
    /// Questions Claude Code put to the person for AgentWarden, waiting for their answer.
    #[serde(skip)]
    pub waiting: VecDeque<Waiting>,
}

/// A question the tool asked the person itself. The action's "after" message is the yes.
#[derive(Debug, Clone)]
pub struct Waiting {
    /// The tool's id for the call, or what the action was.
    pub call: String,
    /// The audit record of the question, and its details.
    pub seq: u64,
    pub details: Value,
    /// The (source, key) a yes keeps: none when it counts once.
    pub advice: Vec<(String, String)>,
}

impl Waiting {
    /// Lockdown came after the question. It is on the tool's own screen, so nothing here can
    /// close it: a yes there still runs the step. That yes is recorded with what is known (it
    /// may have been given before, during or after the lockdown) and holds for this step only.
    fn asked_before_lockdown(&mut self) {
        self.advice.clear();
        self.details["asked_before_lockdown"] = json!(true);
    }
}

/// Questions kept per session while the tool waits for the person.
pub const MAX_WAITING: usize = 64;

impl Session {
    /// Files the session created itself: deleting them again is not worth a question. Only those
    /// that were seen after the tool made them: the person may have said no to the tool.
    pub fn created(&self) -> Vec<PathBuf> {
        self.files.iter().filter(|f| f.made()).map(|f| f.path.clone()).collect()
    }

    /// What makes this session ask, when that is only what security memory remembers of its folder:
    /// the folder and what was found there. None for one that read something of the kind itself.
    pub fn remembered_warning(&self) -> Option<(String, String)> {
        let only = self.tainted && !self.tainted_by.is_empty() && self.tainted_by.iter().all(|by| by == "memory");
        only.then(|| (self.cwd.as_deref().map_or_else(|| self.key.clone(), super::backup::norm_of), self.memory_note.clone()))
    }

    /// The person says that the warning was looked at. False: there was none.
    pub fn clear_warning(&mut self) -> bool {
        self.memory_note.clear();
        self.tainted_by.clear();
        std::mem::take(&mut self.tainted)
    }

    /// Whether its tool is still at work on it, as far as AgentWarden can tell.
    fn running(&self) -> bool {
        !self.ended && parse_time(&self.last_seen).is_some_and(|t| Utc::now() - t < chrono::Duration::minutes(RUNNING_MINUTES))
    }

    /// Without what its files look like now: see [`with_changes`].
    fn summary(&self) -> Value {
        let project = self.cwd.as_ref().and_then(|c| c.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        // For `known_about`, which takes it out again.
        let note = (self.tainted && !self.memory_note.is_empty()).then_some(&self.memory_note);
        json!({
            "memory_note": note, "key": self.key, "tool": self.tool, "tool_name": core::tool_name(&self.tool), "cwd": self.cwd, "project": project, "task": self.task,
            "started": self.started, "last_seen": self.last_seen, "ended": self.ended.then(|| self.ended_at.as_ref().unwrap_or(&self.last_seen)),
            "checked": self.checked, "asked": self.asked, "blocked": self.blocked, "injections": self.injections, "tainted": self.tainted, "tainted_by": self.tainted_by,
        })
    }
}

/// How many changes a session has to show, and how many of them Undo can still put back.
/// Looks at its files on disk, so it is never done while the sessions are locked: a hook of
/// an AI tool would wait for it.
fn with_changes(v: &mut Value, files: &[FileRec]) {
    let (changes, undoable) = super::backup::count(files);
    v["changes"] = json!(changes);
    v["undoable"] = json!(undoable);
}

/// What the other parts know about a session: whether security memory remembers its
/// project (`checked` false: not looked up yet), its trust score, and what the local AI
/// expects its task to need.
fn known_about(app: &AppRef, v: &mut Value) {
    let key = v["key"].as_str().unwrap_or_default().to_string();
    let note = v.as_object_mut().and_then(|o| o.remove("memory_note"));
    let mut hit = json!(crate::memory::session_hit(app, &key));
    // After a restart memory does not know the session any more, but the session still knows
    // what it was told. Without an id: "false alarm" is said on the Memory page then.
    if let (true, Some(Value::String(plain))) = (hit.is_null(), note) {
        hit = json!({ "id": "", "kind": null, "effect": "taint", "label": "", "plain": plain, "evidence_seq": [], "cleared": false });
    }
    v["memory"] = json!({ "checked": crate::memory::session_checked(app, &key), "hit": hit });
    v["trust"] = json!(crate::trust::brief(app, "session", &key));
    v["expected"] = json!(crate::localai::expectation(&key));
    v["plan"] = crate::taskplan::brief(app, &key);
}

#[derive(Default)]
struct Sessions {
    all: HashMap<String, Session>,
    /// (tool id, the tool's session id) -> key.
    index: HashMap<(String, String), String>,
    /// Changed since they were last saved.
    dirty: HashSet<String>,
}

pub struct Guard {
    data: PathBuf,
    /// Set for one security test session (see `lab`): kept in memory only.
    test: Option<TestOf>,
    cfg: RwLock<GuardConfig>,
    saved: Mutex<Saved>,
    saved_dirty: AtomicBool,
    sessions: Mutex<Sessions>,
    /// Grows each time an action that may have changed files has finished. No event says so,
    /// and the dashboard fetches the sessions again by it, to offer Undo. In this run only.
    pub(super) changes_noted: AtomicU64,
    /// One save at a time: two would write the same temporary file.
    saving: Mutex<()>,
    /// The settings are read again or saved, one after the other.
    settling: Mutex<()>,
    /// Files being copied right now, by session and name (see `backup::Copying`).
    pub(super) copying: Mutex<HashSet<(String, String)>>,
    /// Where the places the person protected really are.
    pub(super) names: super::protected::Names,
    /// What keeps Guard mode from working as it is set; shown on the light.
    problems: Mutex<Vec<&'static str>>,
    /// What went wrong while loading or saving, to be recorded by the daemon that uses this.
    found: Mutex<Vec<(&'static str, Value)>>,
    /// Since when the notes about a session cannot be saved.
    unsaved: Mutex<Option<Instant>>,
    /// The parts whose failure on the hook's path was recorded in this run.
    failed: Mutex<Vec<&'static str>>,
    /// Questions put to the person in AgentWarden whose hook is still waiting (see `hook`).
    pub holds: Mutex<HashMap<String, super::hook::Hold>>,
}

/// What a security test session's own [`Guard`] stands on.
struct TestOf {
    /// The person's: its settings and pause are the ones that count.
    real: Arc<Guard>,
    /// The key the one session in it gets.
    key: String,
}

/// What one hook call adds to the counters.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Counted {
    Checked,
    Asked,
    Blocked,
    /// Hidden instructions: the session is asked about more, and the light turns red.
    Injection,
    /// A text that only talks about instructions for an AI (notes about security, a prompt in
    /// the person's own code): counted and listed, but nothing the light should call out.
    InjectionHint,
}

fn all() -> &'static Mutex<HashMap<PathBuf, Arc<Guard>>> {
    static ALL: OnceLock<Mutex<HashMap<PathBuf, Arc<Guard>>>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

/// Guard mode's memory for this daemon (loaded on first use). One per data folder, so
/// tests with their own folders do not share it.
pub fn of(app: &AppRef) -> Arc<Guard> {
    let g = {
        let mut all = all().lock().unwrap();
        if let Some(g) = all.get(&app.data) {
            return g.clone();
        }
        let g = Arc::new(Guard::load(&app.data));
        all.insert(app.data.clone(), g.clone());
        g
    };
    for (kind, details) in std::mem::take(&mut *g.found.lock().unwrap()) {
        g.problem(app, kind, details);
    }
    g
}

/// As after a restart: the next [`of`] loads what is in the data folder.
#[cfg(test)]
pub fn forget_for_test(app: &AppRef) {
    all().lock().unwrap().remove(&app.data);
}

/// The memory a session is kept in: the daemon's, or a security test session's own.
pub fn of_session(app: &AppRef, key: &str) -> Arc<Guard> {
    super::lab::guard_of(app, key).unwrap_or_else(|| of(app))
}

/// Files without which less is asked about than the person chose. The light's word for one that
/// another program has open, and for one that was damaged.
const LOST: [(&str, &str); 3] = [("marks_held", "marks"), ("memory_held", "memory"), ("review_held", "review")];

/// What the light says about a problem.
fn problem_text(kind: &str) -> &'static str {
    match kind {
        // (Which settings are in use instead, and where the file is now: `settings::Unread`.)
        "settings" | "settings_held" => "AgentWarden could not read your protection settings. Check that they are right.",
        "state" => "AgentWarden could not read its notes from before it started, so something you have not looked at yet may be missing here. Have a look at the activity. If protection was paused, it is on again.",
        "marks" => "AgentWarden could not read which projects you marked as not trusted, so it does not ask more there. Mark them again on the AI add-ons page.",
        "marks_held" => "AgentWarden cannot read which projects you marked as not trusted, because another program has the file open (projects.json). It keeps trying, and does not ask more there until then. Close a program that may have the file open, such as an editor or a backup.",
        "memory" => "AgentWarden could not read its security memory, so it no longer knows which files and sites held hidden instructions. It learns them again when it meets them.",
        "memory_held" => "AgentWarden cannot read its security memory, because another program has the file open (memory.json). It keeps trying. Until then it does not know which files and sites held hidden instructions. Close a program that may have the file open, such as an editor or a backup.",
        "review" => "AgentWarden could not read your choice for Second opinion, so it is off. If you use it, turn it on again on the Local AI page.",
        "review_held" => "AgentWarden cannot read your choice for Second opinion, because another program has the file open (config.json). It keeps trying, and Second opinion is off until then. Close a program that may have the file open, such as an editor or a backup.",
        "hook_file" => "Your AI tools are not being checked: AgentWarden could not set up its helper program. Restart AgentWarden. If this stays, install it in a folder it can write to.",
        "no_start" => "Your AI tools are not being checked: they cannot start AgentWarden's helper program. The list of AI tools on the Protection page says why, and what helps.",
        "missed" => "Some actions of your AI tools were not checked: AgentWarden was not running, or did not answer in time. Have a look at the activity.",
        "failed" => "Part of the checking failed. Some actions may have happened without every check. Restart AgentWarden.",
        "put_back" => "A file AgentWarden needs to check your AI tools was missing. AgentWarden put it back; some actions before that may not have been checked.",
        "copies" => "AgentWarden could not save copies of files before your AI tools changed them, so Undo will not work for those. Check that the disk is not full and that AgentWarden's data folder can be written.",
        "record_end" => "AgentWarden cannot write the small file that remembers where its activity record ends (audit.head). No entry is missing. But as long as that lasts, AgentWarden may not notice when somebody removes the newest entries while it is stopped. Check that the file is not write-protected and not open in another program.",
        "record" => "AgentWarden cannot write its activity record, so what your AI tools do may be missing from it. Check that the disk is not full and that AgentWarden's data folder can be written.",
        "notes" => "AgentWarden cannot save its notes about what your AI tools change, so after a restart Undo may not work for it. Check that the disk is not full and that AgentWarden's data folder can be written.",
        _ => "AgentWarden could not read its notes about some earlier sessions of your AI tools. They are not listed, and what they changed cannot be undone here. The activity record says where the rest of them is.",
    }
}

/// A problem that stays on the light after the person has looked ("Mark as seen"): it lasts
/// until it is mended (for most of these, by a restart).
fn stays(kind: &str) -> bool {
    matches!(kind, "hook_file" | "no_start" | "failed" | "record" | "record_end" | "notes" | "settings_held") || LOST.iter().any(|(held, _)| *held == kind)
}

/// Whether records do not reach the disk right now, or some never will, or only the small file
/// cannot be written that says where the record ends. (A record that was found damaged at the start
/// is `auditcheck`'s to report.)
fn record_fails(h: &warden_core::audit::WriteHealth) -> Option<&'static str> {
    if h.failing_since.is_some() || h.dropped > 0 {
        return Some("record");
    }
    h.head_error.is_some().then_some("record_end")
}

static STARTED: OnceLock<PathBuf> = OnceLock::new();

/// The data folder of the daemon that called `guard::start` (none in unit tests).
pub fn started_data() -> Option<PathBuf> {
    STARTED.get().cloned()
}

pub fn set_started(data: &Path) {
    let _ = STARTED.set(data.to_path_buf());
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.with_timezone(&Utc))
}

/// "14:05", in this PC's own time: when a pause ends, as the person reads it.
pub fn clock(until: &str) -> String {
    parse_time(until).map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string()).unwrap_or_default()
}

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn valid_key(key: &str) -> bool {
    key.len() == 10 && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Saves one of the files AgentWarden keeps its notes in. What cannot be written as JSON leaves
/// the old file as it is: an empty one would lose everything it says.
fn save_notes(file: &Path, notes: &impl Serialize) -> anyhow::Result<()> {
    write_atomic(file, &serde_json::to_vec(notes)?)
}

fn unreadable(data: &Path) -> PathBuf {
    data.join("guard").join("unreadable")
}

/// Moves the rest of a session whose notes are gone or damaged out of the way, so that it is
/// said once and not at every start. Answers whether there is anything left of it: a folder in
/// which nothing was saved yet is only removed.
fn set_aside(data: &Path, session: &std::fs::DirEntry) -> bool {
    if !session.file_type().is_ok_and(|t| t.is_dir()) {
        return false; // no session: each of them is a folder
    }
    let dir = session.path();
    // (Neither call removes a folder that holds something.)
    let _ = std::fs::remove_dir(dir.join("backup"));
    if std::fs::remove_dir(&dir).is_ok() {
        return false;
    }
    let to = unreadable(data);
    let _ = std::fs::create_dir_all(&to);
    let _ = std::fs::rename(&dir, to.join(format!("{}_{}", Utc::now().format("%Y-%m-%d"), session.file_name().to_string_lossy())));
    true
}

/// The names of the settings that differ.
fn changed(before: &GuardConfig, after: &GuardConfig) -> Vec<String> {
    let (before, after) = (serde_json::to_value(before).unwrap_or_default(), serde_json::to_value(after).unwrap_or_default());
    after.as_object().into_iter().flatten().filter(|(k, v)| before.get(k.as_str()) != Some(v)).map(|(k, _)| k.clone()).collect()
}

/// One short line of text from a tool: no control or invisible characters.
pub fn clip(s: &str, n: usize) -> String {
    let s: String = s.chars().map(|c| if c.is_control() || warden_core::inject::is_invisible(c) { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= n { s } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

impl Guard {
    pub(super) fn load(data: &Path) -> Self {
        let (mut found, mut problems) = (vec![], vec![]);
        let mut saved: Saved = match ownfile::json(&data.join("guard").join("state.json"), ownfile::WAIT) {
            Found::Good(saved) => saved,
            Found::Nothing => Saved::default(),
            // What went unchecked and was not seen yet was in it, too: that is said.
            Found::Bad(why) => {
                found.push(("state", json!({ "error": clip(&why, 200) })));
                Saved::default()
            }
            Found::Held => {
                found.push(("state", json!({ "error": "is held by another program" })));
                Saved::default()
            }
        };
        let before = saved.settings_unread.take();
        let (cfg, unread) = settings::read(data, ownfile::WAIT, before.as_ref());
        if let Some(u) = &unread {
            problems.push(u.problem());
            // Said at an earlier start and not seen yet: on the light, but not recorded again.
            if before.as_ref() != Some(u) {
                found.push((u.problem(), json!(u)));
            }
        }
        saved.settings_unread = unread;
        // A pause always ends by itself: one whose time cannot be read, or lies further away
        // than the longest choice (a damaged file, a changed clock), is not kept.
        saved.pause = saved.pause.take().and_then(|p| {
            let left = parse_time(&p.until)? - Utc::now();
            (left <= chrono::Duration::minutes(PAUSE_CHOICES[2] as i64)).then(|| Pause { ends: Some(Instant::now() + left.to_std().unwrap_or_default()), ..p })
        });
        let mut sessions = Sessions::default();
        let mut unread = 0;
        for entry in std::fs::read_dir(data.join("guard").join("sessions")).into_iter().flatten().flatten() {
            let key = entry.file_name().to_string_lossy().into_owned();
            let notes = match std::fs::read(entry.path().join("session.json")) {
                Ok(b) => serde_json::from_slice::<Session>(&b).ok(),
                // Another program holds the file at this moment: the session is whole, and is
                // read again at the next start.
                Err(e) if !matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => {
                    unread += 1;
                    continue;
                }
                Err(_) => None,
            };
            let Some(mut s) = notes else {
                unread += usize::from(set_aside(data, &entry));
                continue;
            };
            // AgentWarden 0.2.1 did not note how large a version kept for undoing an Undo is.
            for f in s.files.iter_mut().filter(|f| f.kept_present == Some(true) && f.kept_size == 0) {
                f.kept_size = std::fs::metadata(entry.path().join("backup").join(format!("{}.now.bin", f.n))).map_or(0, |m| m.len());
            }
            if valid_key(&key) && s.key == key {
                sessions.index.insert((s.tool.clone(), s.id.clone()), key.clone());
                sessions.all.insert(key, s);
            }
        }
        if unread > 0 {
            found.push(("sessions", json!({ "count": unread, "folder": unreadable(data) })));
        }
        // What went unchecked and was not seen yet is still on the light after a restart.
        if !saved.missed.is_empty() {
            problems.push("missed");
        }
        problems.extend(LOST.into_iter().map(|(_, gone)| gone).filter(|gone| saved.lost.iter().any(|l| l == gone)));
        let to_note = saved.settings_unread != before;
        let g = Self {
            data: data.to_path_buf(), test: None, cfg: RwLock::new(cfg), saved: Mutex::new(saved), saved_dirty: AtomicBool::new(false), sessions: Mutex::new(sessions),
            changes_noted: AtomicU64::new(0), saving: Mutex::default(), settling: Mutex::default(), problems: Mutex::new(problems), found: Mutex::new(found), unsaved: Mutex::default(), failed: Mutex::default(), holds: Mutex::default(), copying: Mutex::default(), names: Default::default(),
        };
        // At once: a file that was set aside is not there any more to tell the next start.
        if to_note {
            g.save_state();
        }
        g
    }

    /// The memory of one security test session: the person's settings and pause, and nothing
    /// that is counted, shown or saved.
    pub(super) fn for_test_session(real: Arc<Guard>, key: &str) -> Self {
        Self {
            data: real.data.clone(), test: Some(TestOf { real, key: key.to_string() }), cfg: RwLock::default(), saved: Mutex::default(), saved_dirty: AtomicBool::new(false), sessions: Mutex::default(),
            changes_noted: AtomicU64::new(0), saving: Mutex::default(), settling: Mutex::default(), problems: Mutex::default(), found: Mutex::default(), unsaved: Mutex::default(), failed: Mutex::default(), holds: Mutex::default(), copying: Mutex::default(), names: Default::default(),
        }
    }

    /// Whether this holds a security test session (see `lab`).
    pub fn is_test(&self) -> bool {
        self.test.is_some()
    }

    pub fn session_dir(&self, key: &str) -> PathBuf {
        self.data.join("guard").join("sessions").join(key)
    }

    /// Where a session's copies go. The session itself is saved before its first copy: were
    /// AgentWarden stopped halfway, the copies would belong to nobody.
    pub fn copies_dir(&self, key: &str) -> PathBuf {
        let dir = self.session_dir(key).join("backup");
        if !dir.exists() {
            self.flush();
        }
        dir
    }

    // ---- settings ----

    pub fn config(&self) -> GuardConfig {
        if let Some(t) = &self.test {
            return t.real.config();
        }
        self.cfg.read().unwrap().clone()
    }

    /// The person's settings could not be read, and there were no earlier ones to go on with:
    /// the Strict level stands in for them until they choose again.
    pub fn settings_lost(&self) -> bool {
        self.saved.lock().unwrap().settings_unread.as_ref().is_some_and(|u| u.strict)
    }

    /// The settings file could not be read so far, and is still in its place.
    fn in_the_way(&self) -> Option<Unread> {
        self.saved.lock().unwrap().settings_unread.clone().filter(|u| u.in_place)
    }

    /// Checks and saves new settings. Answers the names of what changed.
    pub fn set_config(&self, app: &AppRef, new: GuardConfig) -> Result<Vec<String>, String> {
        let new = core::validate(new)?;
        let _one = self.settling.lock().unwrap();
        // What the person changed on the page was not their own settings while those could not be
        // read: saved now, that would write over them.
        let shown = self.config();
        self.read_again(app);
        if self.in_the_way().is_some() {
            return Err("Another program has your protection settings (guard.json) open, so nothing was saved. Close a program that may have it open, such as an editor or a backup, and try again.".into());
        }
        if self.config() != shown {
            return Err("AgentWarden could read your own settings again just now, so this change was not saved. Look at your settings, then change them.".into());
        }
        let changed = changed(&shown, &new);
        let saved = serde_json::to_vec_pretty(&new).map_err(anyhow::Error::from).and_then(|text| write_atomic(&self.data.join(SETTINGS), &text));
        saved.map_err(|e| format!("the settings could not be saved: {e:#}"))?;
        settings::keep(&self.data, &new);
        *self.cfg.write().unwrap() = new.clone();
        if self.saved.lock().unwrap().settings_unread.take().is_some() {
            self.save_state();
        }
        self.mended("settings");
        self.mended("settings_held");
        app.record(Draft::new("guard", "guard.config", "user").details(json!({ "changed": changed, "profile": new.profile })));
        Ok(changed)
    }

    /// Tries once more to read settings that another program had open, and uses them from now on.
    /// (`settling` is held meanwhile.)
    fn read_again(&self, app: &AppRef) {
        let Some(before) = self.in_the_way() else { return };
        let (cfg, unread) = settings::read(&self.data, Duration::ZERO, Some(&before));
        if unread.as_ref() == Some(&before) {
            return;
        }
        let changed = changed(&self.config(), &cfg);
        let profile = cfg.profile.clone();
        *self.cfg.write().unwrap() = cfg;
        self.saved.lock().unwrap().settings_unread = unread.clone();
        self.mended("settings_held");
        match unread {
            Some(u) => self.problem(app, u.problem(), json!(u)),
            None => {
                app.record(Draft::new("guard", "guard.config", "daemon").details(json!({ "read_again": true, "changed": changed, "profile": profile })));
            }
        }
        self.save_state();
    }

    // ---- pause ----

    /// The pause that covers this tool right now. A pause whose time is up ends here.
    pub fn paused(&self, app: &AppRef, tool: Option<&str>) -> Option<Pause> {
        if let Some(t) = &self.test {
            return t.real.paused(app, tool);
        }
        let mut over = false;
        let p = {
            let mut s = self.saved.lock().unwrap();
            if s.pause.as_ref().is_some_and(|p| parse_time(&p.until).is_none_or(|t| t <= Utc::now()) || p.ends.is_some_and(|t| t <= Instant::now())) {
                s.pause = None;
                over = true;
            }
            s.pause.clone()
        };
        if over {
            self.save_state();
            app.record(Draft::new("guard", "guard.resumed", "daemon").details(json!({ "by": "time" })));
        }
        p.filter(|p| match (&p.tool, tool) {
            (Some(only), Some(tool)) => only == tool,
            _ => true,
        })
    }

    pub fn pause(&self, app: &AppRef, minutes: u64, tool: Option<String>) -> Pause {
        let p = Pause { until: rfc3339(Utc::now() + chrono::Duration::minutes(minutes as i64)), tool, ends: Some(Instant::now() + Duration::from_secs(minutes * 60)) };
        self.saved.lock().unwrap().pause = Some(p.clone());
        self.save_state();
        app.record(Draft::new("guard", "guard.paused", "user").severity(Severity::Low).details(json!({ "minutes": minutes, "until": p.until, "tool": p.tool })));
        p
    }

    pub fn resume(&self, app: &AppRef) {
        if self.saved.lock().unwrap().pause.take().is_some() {
            self.save_state();
            app.record(Draft::new("guard", "guard.resumed", "user").details(json!({ "by": "you" })));
        }
    }

    // ---- the light ----

    /// The person has looked: what the light is about right now goes off it. Only that: what
    /// is waiting behind it was not shown yet, and comes next. (A hook program that is not set
    /// up, or checking that failed, stays until a restart mends it.)
    pub fn seen(&self, app: &AppRef) {
        let s = self.saved.lock().unwrap().clone();
        match self.first(app, &s, self.pending()).map(|(_, _, about)| about) {
            Some(About::Alarm) => self.saved.lock().unwrap().calm(app.audit.head().0),
            Some(About::Record) => crate::auditcheck::seen(app), // [auditcheck] by what was found, not by its number
            Some(About::Problem(kind)) => {
                if kind == "missed" {
                    self.saved.lock().unwrap().missed = Missed::default();
                }
                if kind == "settings" {
                    // The level that stands in for theirs is their choice from now on. Were it not
                    // saved, the standard one would be back after the next start without a word.
                    if self.settings_lost() && self.set_config(app, self.config()).is_err() {
                        return;
                    }
                    self.saved.lock().unwrap().settings_unread = None;
                }
                self.saved.lock().unwrap().lost.retain(|l| l != kind);
                self.problems.lock().unwrap().retain(|k| *k != kind || stays(k));
            }
            Some(About::Now) | None => {}
        }
        self.save_state();
    }

    /// Removes what was set aside long ago (see [`set_aside`]; the day is in the name). Answers
    /// how many sessions that was.
    pub fn drop_unreadable(&self) -> usize {
        let day = |e: &std::fs::DirEntry| chrono::NaiveDate::parse_from_str(e.file_name().to_string_lossy().split_once('_')?.0, "%Y-%m-%d").ok();
        let old = std::fs::read_dir(unreadable(&self.data)).into_iter().flatten().flatten();
        old.filter(|e| day(e).is_some_and(|d| (Utc::now().date_naive() - d).num_days() > UNREADABLE_DAYS)).filter(|e| std::fs::remove_dir_all(e.path()).is_ok()).count()
    }

    /// At a start: "seen up to #200" says nothing about a record that ends at #50 now, because
    /// it was cut, replaced or begun again. Its next numbers have not been seen.
    pub fn seen_within(&self, head: u64) {
        let mut s = self.saved.lock().unwrap();
        if s.seen_seq > head {
            if s.alarm.as_ref().is_some_and(|(seq, _)| *seq <= s.seen_seq) {
                s.alarm = None;
            }
            s.seen_seq = head;
        }
    }

    /// Something keeps Guard mode from working as it is set: recorded, and on the light.
    pub fn problem(&self, app: &AppRef, kind: &'static str, mut details: Value) {
        details["problem"] = json!(kind);
        app.record(Draft::new("guard", "guard.config", "daemon").result("error").severity(Severity::Medium).details(details));
        self.warn(kind);
    }

    /// A part failed on the hook's path (see `guard::failed`): recorded once per part.
    pub fn failed(&self, app: &AppRef, part: &'static str) {
        {
            let mut f = self.failed.lock().unwrap();
            if f.contains(&part) {
                return;
            }
            f.push(part);
        }
        eprintln!("Guard mode: {part} failed while checking an action");
        self.problem(app, "failed", json!({ "part": part }));
    }

    /// Actions went ahead without a check: counted until the person has seen it, also over a
    /// restart.
    pub fn missed(&self, m: Missed) {
        self.saved.lock().unwrap().missed.add(m);
        self.warn("missed");
        self.save_state();
    }

    /// Puts a problem on the light (see `problem_text`).
    pub fn warn(&self, kind: &'static str) {
        let mut p = self.problems.lock().unwrap();
        if !p.contains(&kind) {
            p.push(kind);
        }
    }

    pub fn has_problem(&self, kind: &str) -> bool {
        self.problems.lock().unwrap().iter().any(|k| *k == kind)
    }

    /// Takes a problem off the light: what it said is no longer so.
    pub fn mended(&self, kind: &'static str) {
        self.problems.lock().unwrap().retain(|k| *k != kind);
    }

    /// See `guard::lost`. What was damaged stays on the light until the person has seen it, also
    /// after a restart: the file is not there any more to tell.
    pub fn lost(&self, what: &str, held: bool) {
        let Some((open, gone)) = LOST.into_iter().find(|(_, gone)| *gone == what) else { return };
        self.mended(open);
        self.warn(if held { open } else { gone });
        if !held {
            {
                let mut s = self.saved.lock().unwrap();
                s.lost.retain(|l| l != gone);
                s.lost.push(gone.to_string());
            }
            self.save_state();
        }
    }

    /// See `guard::regained`.
    pub fn regained(&self, what: &str) {
        let Some((open, gone)) = LOST.into_iter().find(|(_, gone)| *gone == what) else { return };
        self.mended(open);
        self.mended(gone);
        self.saved.lock().unwrap().lost.retain(|l| l != gone);
        self.save_state();
    }

    /// Adds one recorded check or injection to the counters, and remembers it as the latest.
    pub fn note(&self, ev: &Event, key: &str, what: &[Counted]) {
        let human = warden_core::humanize::describe(ev);
        let cwd = self.session(key, |s| s.cwd.clone()).flatten();
        let alarm = hz_light::alarm(ev, cwd.as_deref().and_then(Path::to_str));
        {
            let mut s = self.saved.lock().unwrap();
            let date = chrono::Local::now().format("%Y-%m-%d").to_string();
            if s.today_date != date {
                s.today = Today::default();
                s.today_date = date;
            }
            for w in what {
                match w {
                    Counted::Checked => s.today.checked += 1,
                    Counted::Asked => s.today.asked += 1,
                    Counted::Blocked => s.today.blocked += 1,
                    Counted::Injection | Counted::InjectionHint => s.today.injections += 1,
                }
            }
            if let Some(alarm) = alarm {
                s.call_out(Called { seq: ev.seq, ts: ev.ts.clone(), session: key.to_string(), alarm });
            }
            s.last = Some(json!({ "seq": ev.seq, "ts": ev.ts, "tone": human.tone, "summary": human.summary, "session": key }));
        }
        self.saved_dirty.store(true, Ordering::Relaxed);
        self.session(key, |s| {
            for w in what {
                match w {
                    Counted::Checked => s.checked += 1,
                    Counted::Asked => s.asked += 1,
                    Counted::Blocked => s.blocked += 1,
                    Counted::Injection | Counted::InjectionHint => s.injections += 1,
                }
            }
            let d = &ev.details;
            s.actions.extend(match ev.action.as_str() {
                "guard.check" => Some(json!({
                    "ts": ev.ts, "tool": d["tool"], "kind": d["kind"], "target": d["target"], "rule": d["rule"], "decided_by": d["decided_by"],
                    "findings": d["findings"], "summary": human.summary, "tone": human.tone,
                })),
                // What it read, with the words that speak to an AI (short, and without keys): the
                // person has to see them to say that they are harmless.
                "guard.injection" => Some(json!({
                    "ts": ev.ts, "tool": d["tool"], "kind": "injection", "target": d["target"], "rule": "allow", "decided_by": "rule",
                    "findings": [], "signals": d["signals"], "summary": human.summary, "tone": human.tone,
                })),
                _ => None,
            });
            while s.actions.len() > MAX_ACTIONS {
                s.actions.pop_front();
            }
        });
    }

    /// Questions about a protected tool that wait for the person.
    fn pending(&self) -> usize {
        let asks = crate::asks::list();
        let ss = self.sessions.lock().unwrap();
        asks.iter().filter(|a| a["sandbox_id"].as_str().and_then(|s| s.strip_prefix("guard:")).is_some_and(|key| ss.all.contains_key(key))).count()
    }

    /// What the light says first, and what that is about. None: nothing happened that comes
    /// before a pause and the state of the tools.
    fn first(&self, app: &AppRef, s: &Saved, pending: usize) -> Option<(&'static str, String, About)> {
        if crate::lockdown::is_on(app) {
            return Some(("red", hz_light::LOCKDOWN.into(), About::Now));
        }
        let record = crate::auditcheck::light(app); // [auditcheck] the record and its fingerprints
        let is = |tone: &str| record.as_ref().filter(|(t, _)| *t == tone).map(|(_, why)| why.clone());
        if let Some(why) = is("red") {
            return Some(("red", why, About::Record));
        }
        let called = s.called().map(|(c, more)| (c.alarm.is_red(), c.sentence(more)));
        match &called {
            Some((true, why)) => return Some(("red", why.clone(), About::Alarm)),
            _ if s.alarm.as_ref().is_some_and(|(seq, ts)| *seq > s.seen_seq && fresh(ts)) => {
                return Some(("red", "AgentWarden stopped something, or found hidden instructions, in the last 15 minutes. Have a look.".into(), About::Alarm));
            }
            _ => {}
        }
        if pending > 0 {
            return Some(("yellow", hz_light::questions(pending), About::Now));
        }
        if let Some((_, why)) = called {
            return Some(("yellow", why, About::Alarm));
        }
        if let Some(why) = is("yellow") {
            return Some(("yellow", why, About::Record));
        }
        // What is still wrong comes before what is over.
        let known = || {
            let p = self.problems.lock().unwrap();
            p.iter().find(|k| stays(k)).or(p.first()).copied()
        };
        let kind = record_fails(&app.audit.write_health()).or_else(known)?;
        let why = match (kind, &s.settings_unread) {
            ("missed", _) if !s.missed.is_empty() => s.missed.sentence(),
            ("settings" | "settings_held", Some(u)) => u.sentence(),
            _ => problem_text(kind).to_string(),
        };
        Some(("yellow", why, About::Problem(kind)))
    }

    /// `GET /api/guard/state`.
    pub fn state(&self, app: &AppRef) -> Value {
        let paused = self.paused(app, None);
        let tools = crate::integrations::list(app);
        let (protected, attention) = crate::integrations::checked_and_waiting(&tools);
        let pending = self.pending();
        let s = self.saved.lock().unwrap().clone();
        let first = self.first(app, &s, pending);
        // The problem the light shows, if any: the page offers "Mark as seen" only where
        // looking changes the light.
        let problem = first.as_ref().and_then(|(_, _, about)| if let About::Problem(kind) = about { Some(*kind) } else { None });
        // What the light says about a tool stays until something is done about it.
        let mut concern = None;
        let (light, reason) = if let Some((light, why, _)) = first {
            (light, why)
        } else if let Some(p) = &paused {
            ("yellow", hz_light::paused(p.tool.as_deref(), &clock(&p.until)))
        } else if let Some(c) = crate::integrations::concern(&tools) {
            let c = concern.insert(c);
            ("yellow", c.todo.iter().fold(c.what.clone(), |said, todo| format!("{said} {todo}")))
        } else if protected.is_empty() {
            ("green", hz_light::NONE_PROTECTED.to_string())
        } else {
            ("green", hz_light::checking(protected.len()))
        };
        let alarm = s.called().map(|(c, more)| c.view(more));
        let today = if s.today_date == chrono::Local::now().format("%Y-%m-%d").to_string() { s.today } else { Today::default() };
        json!({
            "light": light, "light_reason": reason, "alarm": alarm, "paused": paused, "profile": self.config().profile, "protected": protected, "attention": attention,
            "pending": pending, "today": today, "last": s.last, "lockdown": crate::lockdown::is_on(app),
            "problem": problem.or(concern.as_ref().and_then(|c| c.kind)), "problem_stays": problem.is_some_and(stays) || concern.as_ref().is_some_and(|c| c.kind.is_some()), "todo": concern.and_then(|c| c.todo),
            "changes_noted": self.changes_noted.load(Ordering::Relaxed),
            "copies": { "bytes": self.copied(), "limit_bytes": super::backup::max_total(&self.data) },
        })
    }

    /// What the copies for Undo take on the disk, of all sessions together.
    pub fn copied(&self) -> u64 {
        self.sessions.lock().unwrap().all.values().flat_map(|s| &s.files).map(FileRec::kept_bytes).sum()
    }

    // ---- sessions ----

    /// A helper (sub-agent) works for the session that started it: what that session read, was
    /// asked for and was allowed counts for the helper, too. The parent may be a helper itself
    /// and then stands for its own parent's session here. A parent nobody has seen changes nothing.
    pub fn adopt(&self, tool: &str, helper: &str, parent: &str) {
        let id = |s: &str| (tool.to_string(), clip(s, 200));
        let mut ss = self.sessions.lock().unwrap();
        if ss.index.contains_key(&id(helper)) || ss.index.len() >= MAX_SESSIONS + MAX_HELPERS {
            return;
        }
        if let Some(key) = ss.index.get(&id(parent)).cloned() {
            ss.index.insert(id(helper), key);
        }
    }

    /// Whether the AI scheduled this prompt for itself, in any session AgentWarden still knows.
    pub fn scheduled(&self, number: &str) -> bool {
        self.sessions.lock().unwrap().all.values().any(|s| s.later.iter().any(|n| n == number))
    }

    /// Finds the session of a tool's own session id, or opens one. Answers its key. A
    /// session the advisers have not heard of in this run (a new one, one that ended and
    /// goes on again, or one from before a restart) has an empty `told`: the caller tells
    /// them, and records the start.
    pub fn touch(&self, app: &AppRef, tool: &str, id: &str, cwd: Option<&Path>) -> String {
        let id = clip(id, 200);
        let now = warden_core::now_rfc3339();
        let (key, forgotten) = {
            let mut ss = self.sessions.lock().unwrap();
            if let Some(key) = ss.index.get(&(tool.to_string(), id.clone())).cloned() {
                let s = ss.all.get_mut(&key).expect("indexed sessions exist");
                if s.ended {
                    // Going on after it ended (days later, perhaps): the answers were for then.
                    s.told = Arc::default();
                    s.yes.clear();
                    s.waiting.clear();
                    s.refused.clear();
                }
                s.last_seen = now;
                (s.ended, s.ended_at) = (false, None);
                if s.cwd.is_none() {
                    s.cwd = cwd.map(Path::to_path_buf);
                }
                ss.dirty.insert(key.clone());
                (key, vec![])
            } else {
                let key = self.test.as_ref().map_or_else(warden_core::short_id, |t| t.key.clone());
                let s = Session { key: key.clone(), tool: tool.to_string(), id: id.clone(), cwd: cwd.map(Path::to_path_buf), started: now.clone(), last_seen: now, next_n: 1, ..Default::default() };
                ss.index.insert((tool.to_string(), id), key.clone());
                ss.all.insert(key.clone(), s);
                ss.dirty.insert(key.clone());
                // Forget the oldest sessions beyond the limit.
                let mut by_age: Vec<(String, String)> = ss.all.values().map(|s| (s.last_seen.clone(), s.key.clone())).collect();
                by_age.sort();
                let extra = by_age.len().saturating_sub(MAX_SESSIONS);
                let mut forgotten: Vec<(String, usize)> = vec![];
                for (_, k) in by_age.into_iter().take(extra) {
                    if let Some(old) = ss.all.remove(&k) {
                        forgotten.push((k.clone(), old.files.iter().filter(|f| f.on_disk()).count()));
                        // Under its own id and those of its helpers.
                        ss.index.retain(|_, key| *key != k);
                    }
                    ss.dirty.remove(&k);
                }
                (key, forgotten)
            }
        };
        for (k, copies) in forgotten {
            let _ = std::fs::remove_dir_all(self.session_dir(&k));
            if copies > 0 {
                super::backup::record_removed(app, &k, copies);
            }
        }
        key
    }

    /// Records that a session started (or goes on again after it ended).
    pub fn record_start(&self, app: &AppRef, key: &str) {
        let Some((tool, cwd)) = self.session(key, |s| (s.tool.clone(), s.cwd.clone())) else { return };
        let project = cwd.as_ref().and_then(|c| c.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        app.record(Draft::new("guard", "guard.session", "daemon").details(json!({ "session": key, "tool_id": tool, "tool_name": core::tool_name(&tool), "cwd": cwd, "project": project, "state": "started" })));
    }

    /// Lockdown started: a pause ends, every yes the person gave is taken back, and the
    /// questions AgentWarden asks for a tool are answered no. Ending lockdown later brings
    /// none of them back. The answer: how many questions there were.
    pub fn lockdown_began(&self, app: &AppRef, why: &str) -> usize {
        if self.saved.lock().unwrap().pause.take().is_some() {
            self.save_state();
            app.record(Draft::new("guard", "guard.resumed", "daemon").details(json!({ "by": "lockdown" })));
        }
        let keys = self.take_back_yeses(app);
        keys.iter().map(|key| crate::asks::cancel_for(app, &format!("guard:{key}"), why)).sum()
    }

    /// Every yes the person gave in a session is taken back, and one to a question that is
    /// still open in a tool will count only once. The answer: the keys of the sessions.
    pub fn take_back_yeses(&self, app: &AppRef) -> Vec<String> {
        let keys = {
            let mut ss = self.sessions.lock().unwrap();
            ss.all.values_mut().for_each(|s| {
                s.yes.clear();
                s.waiting.iter_mut().for_each(Waiting::asked_before_lockdown);
            });
            ss.all.keys().cloned().collect()
        };
        // What the person allowed outside a task's plan is a yes too.
        crate::taskplan::take_back(app);
        keys
    }

    /// Reads or changes one session. None if there is no such session.
    pub fn session<T>(&self, key: &str, f: impl FnOnce(&mut Session) -> T) -> Option<T> {
        let mut ss = self.sessions.lock().unwrap();
        let out = f(ss.all.get_mut(key)?);
        ss.dirty.insert(key.to_string());
        Some(out)
    }

    /// Clears a warning from security memory in every session that has it. Returns them: key and tool.
    pub fn clear_same_warning(&self, warning: &(String, String)) -> Vec<(String, String)> {
        let mut ss = self.sessions.lock().unwrap();
        let Sessions { all, dirty, .. } = &mut *ss;
        let same = all.values_mut().filter(|s| s.remembered_warning().as_ref() == Some(warning));
        same.map(|s| {
            s.clear_warning();
            dirty.insert(s.key.clone());
            (s.key.clone(), s.tool.clone())
        })
        .collect()
    }

    /// The person cleared the warning about what this session read: the light no longer calls it
    /// out. Whatever else it calls out stays.
    pub fn not_called_out(&self, key: &str) {
        self.saved.lock().unwrap().alarms.retain(|c| c.session != key || c.alarm.kind != hz_light::Kind::Injection);
        self.saved_dirty.store(true, Ordering::Relaxed);
    }

    /// The key of a tool's session, if Guard mode has seen it.
    pub fn find(&self, tool: &str, id: &str) -> Option<String> {
        self.sessions.lock().unwrap().index.get(&(tool.to_string(), clip(id, 200))).cloned()
    }

    /// `GET /api/guard/sessions`: newest first.
    pub fn sessions_json(&self, app: &AppRef) -> Vec<Value> {
        let list: Vec<(Value, Vec<FileRec>)> = {
            let ss = self.sessions.lock().unwrap();
            let mut v: Vec<&Session> = ss.all.values().collect();
            v.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
            v.into_iter().map(|s| (s.summary(), s.files.clone())).collect()
        };
        list.into_iter().map(|(mut v, files)| {
            with_changes(&mut v, &files);
            known_about(app, &mut v);
            v
        })
        .collect()
    }

    /// `GET /api/guard/sessions/{key}`.
    pub fn session_json(&self, app: &AppRef, key: &str) -> Option<Value> {
        let (mut v, files) = {
            let ss = self.sessions.lock().unwrap();
            let s = ss.all.get(key)?;
            let mut v = s.summary();
            v["actions"] = json!(s.actions);
            (v, s.files.clone())
        };
        with_changes(&mut v, &files);
        known_about(app, &mut v);
        Some(v)
    }

    /// The sessions' project folders, the latest first, each once.
    pub fn projects(&self) -> Vec<PathBuf> {
        let ss = self.sessions.lock().unwrap();
        let mut v: Vec<&Session> = ss.all.values().collect();
        v.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        let mut out: Vec<PathBuf> = vec![];
        for p in v.into_iter().filter_map(|s| s.project.clone()) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// The sessions that hold file copies, oldest first, and whether each is still running.
    pub fn sessions_with_copies(&self) -> Vec<(String, bool)> {
        let ss = self.sessions.lock().unwrap();
        let mut v: Vec<&Session> = ss.all.values().filter(|s| s.files.iter().any(FileRec::on_disk)).collect();
        v.sort_by(|a, b| (&a.last_seen, &a.key).cmp(&(&b.last_seen, &b.key)));
        v.into_iter().map(|s| (s.key.clone(), s.running())).collect()
    }

    // ---- saving ----

    fn save_state(&self) {
        if self.is_test() {
            return;
        }
        let _one = self.saving.lock().unwrap();
        self.saved_dirty.store(false, Ordering::Relaxed);
        let s = self.saved.lock().unwrap().clone();
        let dir = self.data.join("guard");
        let _ = crate::state::private_dir(&dir);
        // What could not be saved (a full disk, a file another program holds) is tried again.
        if save_notes(&dir.join("state.json"), &s).is_err() {
            self.saved_dirty.store(true, Ordering::Relaxed);
        }
    }

    /// Saves what changed since the last time.
    pub fn flush(&self) {
        if self.is_test() {
            return;
        }
        if self.saved_dirty.load(Ordering::Relaxed) {
            self.save_state();
        }
        let _one = self.saving.lock().unwrap();
        let changed: Vec<Session> = {
            let mut ss = self.sessions.lock().unwrap();
            let keys: Vec<String> = ss.dirty.drain().collect();
            keys.iter().filter_map(|k| ss.all.get(k).cloned()).collect()
        };
        if changed.is_empty() {
            return;
        }
        let mut failed = None;
        for s in changed {
            let dir = self.session_dir(&s.key);
            let _ = crate::state::private_dir(&dir);
            if let Err(e) = save_notes(&dir.join("session.json"), &s) {
                failed = Some(format!("{e:#}"));
                self.sessions.lock().unwrap().dirty.insert(s.key);
            }
        }
        self.saving_went(failed, Instant::now());
    }

    /// After saving the sessions that changed: whether one of them could not be (it is tried
    /// again with the next). When that lasts, the light says so, until it works again.
    fn saving_went(&self, failed: Option<String>, now: Instant) {
        let mut since = self.unsaved.lock().unwrap();
        let Some(error) = failed else {
            if since.take().is_some() {
                self.mended("notes");
            }
            return;
        };
        if now.duration_since(*since.get_or_insert(now)) >= UNSAVED_FOR && !self.has_problem("notes") {
            self.warn("notes");
            self.found.lock().unwrap().push(("notes", json!({ "error": clip(&error, 200) })));
        }
    }

    /// Every two seconds: ends a pause whose time is up, reads settings and other files another
    /// program had open, saves, and records what went wrong with that.
    pub fn tick(&self, app: &AppRef) {
        self.paused(app, None);
        {
            let _one = self.settling.lock().unwrap();
            self.read_again(app);
        }
        crate::follow::read_again(app);
        self.flush();
        for (kind, details) in std::mem::take(&mut *self.found.lock().unwrap()) {
            self.problem(app, kind, details);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_that_does_not_reach_the_disk_is_a_problem_of_the_light() {
        let app = crate::approvals::testutil::app("g-record");
        let fine = app.audit.write_health();
        let head_error = Some("audit.head: refused".to_string());
        assert_eq!(record_fails(&fine), None);
        assert_eq!(record_fails(&warden_core::audit::WriteHealth { ok: false, pending: 3, failing_since: Some("2026-12-20T10:00:00Z".into()), head_error: head_error.clone(), ..fine.clone() }), Some("record"));
        assert_eq!(record_fails(&warden_core::audit::WriteHealth { ok: false, dropped: 1, ..fine.clone() }), Some("record"));
        assert_eq!(record_fails(&warden_core::audit::WriteHealth { head_error, ..fine.clone() }), Some("record_end"));
        // Damage found at the start is said by the check of the record itself.
        assert_eq!(record_fails(&warden_core::audit::WriteHealth { ok: false, startup_problem: Some("x".into()), ..fine }), None);
        assert!(stays("record") && problem_text("record").starts_with("AgentWarden cannot write its activity record"));
        assert!(stays("record_end") && problem_text("record_end").contains("audit.head"));
    }

    #[test]
    fn notes_that_cannot_be_saved_keep_the_old_file_and_reach_the_light() {
        let app = crate::approvals::testutil::app("g-notes");
        let file = app.data.join("notes.json");
        save_notes(&file, &json!({ "files": 3 })).unwrap();
        // Something JSON has no form for.
        assert!(save_notes(&file, &HashMap::from([((1, 2), 3)])).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"files":3}"#);

        let g = Guard::load(&app.data);
        let (start, on_light) = (Instant::now(), || g.state(&app)["problem"].clone());
        let went = |failed: Option<&str>, after: u64| g.saving_went(failed.map(str::to_string), start + Duration::from_secs(after));
        // One that works the next time is nothing to be told.
        went(Some("held by another program"), 0);
        went(Some("held by another program"), 28);
        went(None, 30);
        went(Some("the disk is full"), 32);
        assert_eq!(on_light(), Value::Null);
        for after in [62, 64, 66] {
            went(Some("the disk is full"), after);
        }
        assert_eq!(on_light(), "notes");
        let said = || app.audit.query(&warden_core::audit::Filter { limit: Some(50), ..Default::default() }).into_iter().filter(|e| e.details["problem"] == "notes").count();
        g.tick(&app);
        g.tick(&app);
        assert_eq!(said(), 1, "recorded once");
        // It lasts: looking at it changes nothing. When saving works again, it goes.
        g.seen(&app);
        assert_eq!(on_light(), "notes");
        went(None, 70);
        assert_eq!((on_light(), said()), (Value::Null, 1));
    }

    #[test]
    fn a_pause_ends_on_time_even_when_the_clock_was_wrong() {
        let app = crate::approvals::testutil::app("g-clock");
        let g = Guard::load(&app.data);
        g.pause(&app, 15, None);
        assert!(g.paused(&app, None).is_some());
        // The PC's clock was a day ahead when the pause began, and is right again: by the
        // clock the pause would last another day. Its 15 minutes are over all the same.
        if let Some(p) = g.saved.lock().unwrap().pause.as_mut() {
            p.until = rfc3339(Utc::now() + chrono::Duration::days(1));
            p.ends = Some(Instant::now());
        }
        assert!(g.paused(&app, None).is_none());
    }
}
