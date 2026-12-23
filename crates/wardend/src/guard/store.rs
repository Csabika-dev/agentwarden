//! Guard mode's memory: the settings, the pause, the light, and one record per session
//! of an AI tool. Kept in memory and saved under `<data>`:
//!
//! - `guard.json`: the settings (also read by the hook program when the daemon is off).
//! - `guard/state.json`: the pause, today's counters, what the light last showed.
//! - `guard/sessions/<key>/session.json`: one session; its file copies sit next to it.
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

use super::backup::FileRec;
use crate::state::{write_atomic, AppRef};

/// Sessions kept (the oldest are forgotten, with their file copies).
pub const MAX_SESSIONS: usize = 200;
/// Helpers (sub-agents) known by the session they work for.
const MAX_HELPERS: usize = 2_000;
/// Actions kept per session.
pub const MAX_ACTIONS: usize = 200;
/// How long a block or an injection keeps the light red, unless the person has seen it.
const ALARM_MINUTES: i64 = 15;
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
    /// The newest block or injection: (event number, time).
    alarm: Option<(u64, String)>,
    /// The newest event the person has seen (`POST /api/guard/seen`).
    seen_seq: u64,
    today: Today,
    today_date: String,
    last: Option<Value>,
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
    /// Set once the advisers heard of this session in this run of the daemon
    /// (`advise::session_started`); every call of the session waits for that.
    #[serde(skip)]
    pub told: Arc<tokio::sync::OnceCell<()>>,
    /// A risky action already waited for security memory's start look-up (once per session).
    #[serde(skip)]
    pub memory_waited: bool,
    /// The person's yes to an adviser's question, by (source, key), for this session only.
    #[serde(skip)]
    pub yes: HashSet<(String, String)>,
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
    /// The advisers' (source, key) on the question.
    pub advice: Vec<(String, String)>,
}

/// Questions kept per session while the tool waits for the person.
pub const MAX_WAITING: usize = 64;

impl Session {
    /// Files the session created itself: deleting them again is not worth a question.
    pub fn created(&self) -> Vec<PathBuf> {
        self.files.iter().filter(|f| !f.existed).map(|f| f.path.clone()).collect()
    }

    fn summary(&self) -> Value {
        let project = self.cwd.as_ref().and_then(|c| c.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        json!({
            "key": self.key, "tool": self.tool, "tool_name": core::tool_name(&self.tool), "cwd": self.cwd, "project": project, "task": self.task,
            "started": self.started, "last_seen": self.last_seen, "checked": self.checked, "asked": self.asked, "blocked": self.blocked,
            "injections": self.injections, "tainted": self.tainted, "tainted_by": self.tainted_by, "changes": super::backup::count(self),
        })
    }
}

/// What the other parts know about a session: whether security memory remembers its
/// project (`checked` false: not looked up yet), its trust score, and what the local AI
/// expects its task to need.
fn known_about(app: &AppRef, v: &mut Value) {
    let key = v["key"].as_str().unwrap_or_default().to_string();
    v["memory"] = json!({ "checked": crate::memory::session_checked(app, &key), "hit": crate::memory::session_hit(app, &key) });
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
    /// What keeps Guard mode from working as it is set; shown on the light.
    problems: Mutex<Vec<&'static str>>,
    /// What went wrong while loading, to be recorded once a daemon uses this.
    found: Mutex<Vec<(&'static str, Value)>>,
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

/// The memory a session is kept in: the daemon's, or a security test session's own.
pub fn of_session(app: &AppRef, key: &str) -> Arc<Guard> {
    super::lab::guard_of(app, key).unwrap_or_else(|| of(app))
}

/// What the light says about a problem.
fn problem_text(kind: &str) -> &'static str {
    match kind {
        "settings" => "AgentWarden could not read your Guard mode settings, so it uses the standard ones. Your file was kept as guard.json.bad. Check the settings and save them.",
        "hook_file" => "AgentWarden could not set up the program your AI tools call, so their actions are not being checked. Restart AgentWarden; if this stays, it may be installed in a folder it cannot write to.",
        "missed" => "Some actions of your AI tools were not checked: AgentWarden was not running, or did not answer in time. Have a look at the activity.",
        "failed" => "Part of AgentWarden's checking failed, so some actions of your AI tools may have gone ahead without every check. Restart AgentWarden; if this comes back, have a look at the activity.",
        "put_back" => "A file AgentWarden needs to check your AI tools was missing. AgentWarden put it back; some actions before that may not have been checked.",
        "copies" => "AgentWarden could not save copies of files before your AI tools changed them, so Undo will not work for those. Check that the disk is not full and that AgentWarden's data folder can be written.",
        "record" => "AgentWarden cannot write its activity record, so what your AI tools do may be missing from it. Check that the disk is not full and that AgentWarden's data folder can be written.",
        _ => "AgentWarden could not read its notes about some earlier sessions of your AI tools, so they are not listed.",
    }
}

/// A problem that stays on the light after the person has looked ("Mark as seen"): it lasts
/// until it is mended (for most of these, by a restart).
fn stays(kind: &str) -> bool {
    matches!(kind, "hook_file" | "failed" | "record")
}

/// Whether records do not reach the disk right now, or some never will. (A record that was
/// found damaged at the start is `auditcheck`'s to report.)
fn record_fails(h: &warden_core::audit::WriteHealth) -> bool {
    h.failing_since.is_some() || h.dropped > 0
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

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn valid_key(key: &str) -> bool {
    key.len() == 10 && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// One short line of text from a tool: no control or invisible characters.
pub fn clip(s: &str, n: usize) -> String {
    let s: String = s.chars().map(|c| if c.is_control() || warden_core::inject::is_invisible(c) { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= n { s } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

impl Guard {
    pub(super) fn load(data: &Path) -> Self {
        let read = |p: PathBuf| std::fs::read_to_string(p).ok();
        let mut found = vec![];
        // Settings that cannot be used are not thrown away: the person may have set a
        // stricter level in them. The file is kept, and the light says so.
        let file = data.join("guard.json");
        let cfg = match read(file.clone()).map(|s| serde_json::from_str::<GuardConfig>(&s).map_err(|e| e.to_string()).and_then(core::validate)) {
            Some(Ok(cfg)) => cfg,
            Some(Err(why)) => {
                let _ = std::fs::rename(&file, data.join("guard.json.bad"));
                found.push(("settings", json!({ "error": clip(&why, 200) })));
                GuardConfig::default()
            }
            None => GuardConfig::default(),
        };
        let mut saved: Saved = read(data.join("guard").join("state.json")).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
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
            let Some(s) = read(entry.path().join("session.json")).and_then(|s| serde_json::from_str::<Session>(&s).ok()) else {
                unread += 1;
                continue;
            };
            if valid_key(&key) && s.key == key {
                sessions.index.insert((s.tool.clone(), s.id.clone()), key.clone());
                sessions.all.insert(key, s);
            }
        }
        if unread > 0 {
            found.push(("sessions", json!({ "count": unread })));
        }
        Self {
            data: data.to_path_buf(), test: None, cfg: RwLock::new(cfg), saved: Mutex::new(saved), saved_dirty: AtomicBool::new(false), sessions: Mutex::new(sessions),
            changes_noted: AtomicU64::new(0), saving: Mutex::default(), problems: Mutex::default(), found: Mutex::new(found), failed: Mutex::default(), holds: Mutex::default(),
        }
    }

    /// The memory of one security test session: the person's settings and pause, and nothing
    /// that is counted, shown or saved.
    pub(super) fn for_test_session(real: Arc<Guard>, key: &str) -> Self {
        Self {
            data: real.data.clone(), test: Some(TestOf { real, key: key.to_string() }), cfg: RwLock::default(), saved: Mutex::default(), saved_dirty: AtomicBool::new(false), sessions: Mutex::default(),
            changes_noted: AtomicU64::new(0), saving: Mutex::default(), problems: Mutex::default(), found: Mutex::default(), failed: Mutex::default(), holds: Mutex::default(),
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

    /// The settings file could not be used when it was loaded, and none was saved since:
    /// the settings in use are the standard ones, not the person's.
    pub fn settings_unusable(&self) -> bool {
        self.problems.lock().unwrap().contains(&"settings") || self.found.lock().unwrap().iter().any(|(k, _)| *k == "settings")
    }

    /// Checks and saves new settings. Answers the names of what changed.
    pub fn set_config(&self, app: &AppRef, new: GuardConfig) -> Result<Vec<String>, String> {
        let new = core::validate(new)?;
        let (before, after) = (serde_json::to_value(self.config()).unwrap_or_default(), serde_json::to_value(&new).unwrap_or_default());
        let changed: Vec<String> = after.as_object().into_iter().flatten().filter(|(k, v)| before.get(k.as_str()) != Some(v)).map(|(k, _)| k.clone()).collect();
        write_atomic(&self.data.join("guard.json"), serde_json::to_string_pretty(&new).unwrap_or_default().as_bytes()).map_err(|e| format!("the settings could not be saved: {e:#}"))?;
        *self.cfg.write().unwrap() = new.clone();
        self.problems.lock().unwrap().retain(|k| *k != "settings");
        app.record(Draft::new("guard", "guard.config", "user").details(json!({ "changed": changed, "profile": new.profile })));
        Ok(changed)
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

    /// The person has looked: what happened so far no longer keeps the light red or
    /// yellow. (A hook program that is not set up, or checking that failed, stays a
    /// problem until a restart mends it.)
    pub fn seen(&self, app: &AppRef) {
        self.saved.lock().unwrap().seen_seq = app.audit.head().0;
        self.problems.lock().unwrap().retain(|k| stays(k));
        self.save_state();
        crate::auditcheck::seen(app); // [auditcheck] by what was found, not by its number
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

    /// Adds one recorded check or injection to the counters, and remembers it as the latest.
    pub fn note(&self, ev: &Event, key: &str, what: &[Counted]) {
        let human = warden_core::humanize::describe(ev);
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
            if what.iter().any(|w| matches!(w, Counted::Blocked | Counted::Injection)) {
                s.alarm = Some((ev.seq, ev.ts.clone()));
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
            if ev.action == "guard.check" {
                let d = &ev.details;
                s.actions.push_back(json!({
                    "ts": ev.ts, "tool": d["tool"], "kind": d["kind"], "target": d["target"], "rule": d["rule"], "decided_by": d["decided_by"],
                    "findings": d["findings"], "summary": human.summary, "tone": human.tone,
                }));
                while s.actions.len() > MAX_ACTIONS {
                    s.actions.pop_front();
                }
            }
        });
    }

    /// `GET /api/guard/state`.
    pub fn state(&self, app: &AppRef) -> Value {
        let paused = self.paused(app, None);
        let tools = crate::integrations::list(app);
        let with_status = |status: &str| tools.iter().filter(|t| t["status"] == status).collect::<Vec<_>>();
        let protected: Vec<&Value> = with_status("protected").iter().map(|t| &t["id"]).collect();
        let asks = crate::asks::list();
        let pending = {
            let ss = self.sessions.lock().unwrap();
            asks.iter().filter(|a| a["sandbox_id"].as_str().and_then(|s| s.strip_prefix("guard:")).is_some_and(|key| ss.all.contains_key(key))).count()
        };
        let s = self.saved.lock().unwrap().clone();
        let fresh = |ts: &str| parse_time(ts).is_some_and(|t| Utc::now() - t < chrono::Duration::minutes(ALARM_MINUTES));
        let lockdown = crate::lockdown::is_on(app);
        // The problem the light shows, if any: the page offers "Mark as seen" only where
        // looking changes the light.
        let mut problem: Option<&'static str> = None;
        let record = crate::auditcheck::light(app); // [auditcheck] the record and its fingerprints
        let is = |tone: &str| record.as_ref().filter(|(t, _)| *t == tone).map(|(_, why)| why.clone());
        let (light, reason) = if lockdown {
            ("red", "Lockdown is on: AgentWarden refuses everything your AI tools try except reading, until you end it.".to_string())
        } else if let Some(why) = is("red") {
            ("red", why)
        } else if s.alarm.as_ref().is_some_and(|(seq, ts)| *seq > s.seen_seq && fresh(ts)) {
            ("red", "AgentWarden stopped something, or found hidden instructions, in the last 15 minutes. Have a look.".to_string())
        } else if pending > 0 {
            ("yellow", "An AI tool is waiting for your answer.".to_string())
        } else if let Some(why) = is("yellow") {
            ("yellow", why)
        } else if let Some(kind) = record_fails(&app.audit.write_health()).then_some("record").or_else(|| self.problems.lock().unwrap().first().copied()) {
            problem = Some(kind);
            ("yellow", problem_text(kind).to_string())
        } else if let Some(p) = &paused {
            let whom = p.tool.as_deref().map(core::tool_name).unwrap_or("every AI tool");
            let until = parse_time(&p.until).map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string()).unwrap_or_default();
            ("yellow", format!("Guard mode is paused for {whom} until {until}."))
        } else if let Some(t) = with_status("needs_attention").first() {
            ("yellow", format!("{} needs attention.", clip(t["name"].as_str().unwrap_or("An AI tool"), 60)))
        } else if protected.is_empty() {
            ("green", "Guard mode is ready. No AI tool is protected yet.".to_string())
        } else {
            ("green", format!("AgentWarden is checking {} AI tool{}.", protected.len(), if protected.len() == 1 { "" } else { "s" }))
        };
        let today = if s.today_date == chrono::Local::now().format("%Y-%m-%d").to_string() { s.today } else { Today::default() };
        json!({
            "light": light, "light_reason": reason, "paused": paused, "profile": self.config().profile, "protected": protected,
            "pending": pending, "today": today, "last": s.last, "lockdown": lockdown,
            "problem": problem, "problem_stays": problem.is_some_and(stays), "changes_noted": self.changes_noted.load(Ordering::Relaxed),
        })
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
                    // Going on after it ended (days later, perhaps): the yes answers were for then.
                    s.told = Arc::default();
                    s.yes.clear();
                    s.waiting.clear();
                }
                s.last_seen = now;
                s.ended = false;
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
                        forgotten.push((k.clone(), old.files.iter().filter(|f| f.copy).count()));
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
    /// questions the tools are waiting on are answered no. Ending lockdown later brings
    /// none of them back.
    pub fn take_back_yeses(&self, app: &AppRef, why: &str) {
        if self.saved.lock().unwrap().pause.take().is_some() {
            self.save_state();
            app.record(Draft::new("guard", "guard.resumed", "daemon").details(json!({ "by": "lockdown" })));
        }
        let keys: Vec<String> = {
            let mut ss = self.sessions.lock().unwrap();
            ss.all.values_mut().for_each(|s| {
                s.yes.clear();
                s.waiting.clear();
            });
            ss.all.keys().cloned().collect()
        };
        // What the person allowed outside a task's plan is a yes too.
        crate::taskplan::take_back(app);
        for key in keys {
            crate::asks::cancel_for(app, &format!("guard:{key}"), why);
        }
    }

    /// Reads or changes one session. None if there is no such session.
    pub fn session<T>(&self, key: &str, f: impl FnOnce(&mut Session) -> T) -> Option<T> {
        let mut ss = self.sessions.lock().unwrap();
        let out = f(ss.all.get_mut(key)?);
        ss.dirty.insert(key.to_string());
        Some(out)
    }

    /// The key of a tool's session, if Guard mode has seen it.
    pub fn find(&self, tool: &str, id: &str) -> Option<String> {
        self.sessions.lock().unwrap().index.get(&(tool.to_string(), clip(id, 200))).cloned()
    }

    /// `GET /api/guard/sessions`: newest first.
    pub fn sessions_json(&self, app: &AppRef) -> Vec<Value> {
        let mut list: Vec<Value> = {
            let ss = self.sessions.lock().unwrap();
            let mut v: Vec<&Session> = ss.all.values().collect();
            v.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
            v.into_iter().map(Session::summary).collect()
        };
        list.iter_mut().for_each(|v| known_about(app, v));
        list
    }

    /// `GET /api/guard/sessions/{key}`.
    pub fn session_json(&self, app: &AppRef, key: &str) -> Option<Value> {
        let mut v = {
            let ss = self.sessions.lock().unwrap();
            let s = ss.all.get(key)?;
            let mut v = s.summary();
            v["actions"] = json!(s.actions);
            v
        };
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

    /// The sessions that hold file copies, oldest first.
    pub fn sessions_with_copies(&self) -> Vec<String> {
        let ss = self.sessions.lock().unwrap();
        let mut v: Vec<(&str, &str)> = ss.all.values().filter(|s| s.files.iter().any(|f| f.copy)).map(|s| (s.last_seen.as_str(), s.key.as_str())).collect();
        v.sort();
        v.into_iter().map(|(_, k)| k.to_string()).collect()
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
        let _ = std::fs::create_dir_all(&dir);
        // What could not be saved (a full disk, a file another program holds) is tried again.
        if write_atomic(&dir.join("state.json"), serde_json::to_string(&s).unwrap_or_default().as_bytes()).is_err() {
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
        for s in changed {
            let dir = self.session_dir(&s.key);
            let _ = std::fs::create_dir_all(&dir);
            if write_atomic(&dir.join("session.json"), serde_json::to_string(&s).unwrap_or_default().as_bytes()).is_err() {
                self.sessions.lock().unwrap().dirty.insert(s.key);
            }
        }
    }

    /// Every two seconds: ends a pause whose time is up, and saves.
    pub fn tick(&self, app: &AppRef) {
        self.paused(app, None);
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_that_does_not_reach_the_disk_is_a_problem_of_the_light() {
        let app = crate::approvals::testutil::app("g-record");
        let fine = app.audit.write_health();
        assert!(!record_fails(&fine));
        assert!(record_fails(&warden_core::audit::WriteHealth { ok: false, pending: 3, failing_since: Some("2026-12-20T10:00:00Z".into()), ..fine.clone() }));
        assert!(record_fails(&warden_core::audit::WriteHealth { ok: false, dropped: 1, ..fine.clone() }));
        // Damage found at the start is said by the check of the record itself.
        assert!(!record_fails(&warden_core::audit::WriteHealth { ok: false, startup_problem: Some("x".into()), ..fine }));
        assert!(stays("record") && problem_text("record").starts_with("AgentWarden cannot write its activity record"));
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
