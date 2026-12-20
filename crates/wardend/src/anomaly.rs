//! Behaviour that is unusual for an AI tool in a project, learned from AgentWarden's own
//! records. Can only make Guard mode ask more.
//!
//! - The **adviser** (`crate::advise`): once a profile counts, an action the tool does not
//!   normally do in that project turns an "allow" into one question. It also notes, in
//!   memory, which kinds of thing a session did (fixed words from `warden_core::anomaly`,
//!   never a command or a file name).
//! - The **learner** (`crate::follow`): reads the audit log to know when a session ended and
//!   whether it was clean, and only then adds what the session did to the profile.
//! - The **file** `<data>\anomaly\profiles.json`: the durable copy of what was learned.
//!
//! Records the learner reads, all written by Guard core: `guard.session` (details: session,
//! tool_id, cwd, state "started" | "ended"), `guard.check` (session, tool_id, cwd, kind,
//! categories, rule, decided_by; where they apply: tainted, lab, asked, advice),
//! `guard.injection` (session), `guard.paused` (tool) and `lockdown.started`.
//!
//! Caps: 200 profiles (first one that never came to count, then the one not used for the
//! longest time, is forgotten, and counted), 200 open sessions (the one quiet for the
//! longest time is dropped and teaches nothing), 2,000 remembered session ids, 48 kinds of
//! thing per profile and per session, and what was not seen for 90 days is forgotten.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use warden_core::anomaly::{self as core, Accepted, Feature, Home, Place, Profile};
use warden_core::audit::Filter;
use warden_core::event::{Draft, Event, Severity};
use warden_core::guard::{Action, Assessment, Rule};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::state::AppRef;

const MAX_PROFILES: usize = 200;
const MAX_OPEN: usize = 200;
const MAX_CLOSED: usize = 2000;
const MAX_TOOLS: usize = 32;
/// Sessions whose folder is known, and folder checks running at once.
const MAX_ROOTS: usize = 512;
const MAX_CHECKING: usize = 8;
/// Questions of one session whose answer is not known yet.
const MAX_WAITING: usize = 64;
/// A session that reported nothing for this long is over.
const IDLE_SECS: i64 = 30 * 60;
const SAVE_EVERY: Duration = Duration::from_secs(5);
/// The card says so when the learner is this many records behind.
const BEHIND: u64 = 1000;

/// Why a session that is over taught nothing (`Open::spoiled`, `Part::learn_from`), with
/// the words the card uses, in the order it lists them.
const NOT_LEARNED: [(&str, &str); 17] = [
    ("short", "it was too short to say anything (fewer than 10 checked actions)"),
    ("answer", "a question was asked and AgentWarden never learned the answer"),
    ("blocked", "something was blocked"),
    ("refused", "you said no to a question, or nobody answered it"),
    ("tainted", "the AI tool read something with hidden instructions in it"),
    ("paused", "protection was paused or switched off"),
    ("lockdown", "a lockdown was on"),
    ("test", "it was a security test"),
    ("risky", "its trust score ended low"),
    ("restart", "AgentWarden was restarted in the middle of it"),
    ("gap", "AgentWarden missed some of its own records"),
    ("reset", "you had its project forgotten in the middle of it"),
    ("no_folder", "the AI tool did not say which folder it worked in"),
    ("folder", "its folder was not a plain folder on this PC (a network path, a link, or a folder that is gone)"),
    ("broad", "its folder was too wide to be a project (your home folder, Documents, a whole drive and the like)"),
    ("tool", "the AI tool's name was not one AgentWarden accepts"),
    ("dropped", "more than 200 sessions were open at once"),
];

/// A session that is still going on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Open {
    tool_id: String,
    /// The folder the tool said it works in. Untrusted until checked.
    cwd: Option<String>,
    /// Seconds since 1970 of the last sign of life.
    last: i64,
    /// Checked actions that count: nothing found by the fixed rules, or allowed by the person.
    actions: u64,
    /// What the session did, in the fixed vocabulary.
    keys: BTreeSet<String>,
    /// Unusual things the person allowed when asked.
    yes: BTreeSet<String>,
    /// Records of questions whose answer is not known.
    waiting: BTreeSet<u64>,
    /// Why this session teaches nothing (one of `NOT_LEARNED`).
    spoiled: Option<String>,
}

impl Open {
    fn spoil(&mut self, why: &str) {
        self.spoiled.get_or_insert_with(|| why.to_string());
    }

    /// Nothing so far says that this session must not be learned from.
    fn clean(&self) -> bool {
        self.spoiled.is_none() && self.waiting.is_empty()
    }

    fn idle(&self, now: i64) -> bool {
        self.last + IDLE_SECS < now
    }

    fn record(&mut self, ev: &Event, now: Option<i64>) {
        let d = &ev.details;
        if self.tool_id.is_empty() {
            self.tool_id = d["tool_id"].as_str().filter(|t| valid_tool(t)).unwrap_or_default().to_string();
        }
        if self.cwd.is_none() {
            self.cwd = d["cwd"].as_str().filter(|c| c.len() <= 1024).map(str::to_string);
        }
        self.last = now.unwrap_or(self.last);
        if d["lab"] == true {
            self.spoil("test");
        }
        if d["tainted"] == true || ev.action == "guard.injection" {
            self.spoil("tainted");
        }
        if ev.action == "guard.check" {
            self.check(ev.seq, d);
        }
    }

    fn check(&mut self, seq: u64, d: &Value) {
        let by = d["decided_by"].as_str().unwrap_or("");
        match d["rule"].as_str().unwrap_or("") {
            // The checks were not in force, so "allowed" says nothing.
            _ if by == "lockdown" => self.spoil("lockdown"),
            _ if matches!(by, "paused" | "off") => self.spoil("paused"),
            "allow" => {
                if by == "you" {
                    if let Some(question) = d["asked"].as_u64() {
                        self.waiting.remove(&question);
                    }
                    let mine = d["advice"].as_array().into_iter().flatten().filter(|a| a["source"] == "anomaly").filter_map(|a| a["key"].as_str());
                    for key in mine.flat_map(core::yes_keys) {
                        if self.yes.len() < core::MAX_KEYS {
                            self.yes.insert(key.to_string());
                        }
                    }
                }
                // Guard core lists what the fixed rules found as `categories`; its session view calls it `findings`.
                let found = ["categories", "findings"].iter().any(|f| d[f].as_array().is_some_and(|a| !a.is_empty()));
                if by == "you" || !found {
                    self.actions += 1;
                }
            }
            // The tool asks the person itself. Until a later record says "yes", the answer is not known.
            "ask" if self.waiting.len() < MAX_WAITING => {
                self.waiting.insert(seq);
            }
            "ask" => self.spoil("answer"),
            "block" if matches!(by, "you" | "no_answer") => self.spoil("refused"),
            _ => self.spoil("blocked"),
        }
    }
}

/// `<data>\anomaly\profiles.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Store {
    /// The last audit record taken in when this was saved.
    last_seq: u64,
    profiles: BTreeMap<String, Profile>,
    /// What the person accepted for a tool in every project (see `core::tool_wide`).
    tools: BTreeMap<String, Accepted>,
    open: BTreeMap<String, Open>,
    /// Sessions that will not be taken up again: ended, or not clean when they went quiet.
    closed: VecDeque<String>,
    /// Profiles dropped because there were more than `MAX_PROFILES`.
    forgotten: u64,
    /// Sessions that are over, by what became of them: "counted", or a reason from `NOT_LEARNED`.
    outcomes: BTreeMap<String, u64>,
    /// Guard records ignored because their session id was not a plain one.
    odd_ids: u64,
    /// When the file could not be read and learning started again (seconds since 1970).
    restarted: Option<i64>,
}

/// What was read from the file is not taken on trust: any program running as the person
/// can edit it. This drops what cannot be right. It cannot tell whether a "normal" entry
/// that could be right was really the person's choice.
fn tidy(store: &mut Store, home: &Home, head: u64) {
    // A position ahead of the log would make the learner skip every record from now on.
    store.last_seq = store.last_seq.min(head);
    store.profiles.retain(|id, p| valid_tool(&p.tool_id) && *id == profile_id(&p.tool_id, &p.project) && Place::new(&p.project, home, &p.tool_id).is_ok_and(|place| place.project == p.project));
    store.profiles.values_mut().for_each(Profile::tidy);
    store.tools.retain(|tool, _| valid_tool(tool));
    store.tools.values_mut().for_each(|a| a.tidy(core::tool_wide));
    store.open.retain(|key, _| valid_session(key));
    store.closed.retain(|key| valid_session(key));
    store.closed.truncate(MAX_CLOSED);
    store.outcomes.retain(|why, _| why == "counted" || NOT_LEARNED.iter().any(|(w, _)| w == why));
    while store.profiles.len() > MAX_PROFILES {
        store.profiles.pop_last();
    }
    while store.tools.len() > MAX_TOOLS {
        store.tools.pop_last();
    }
    while store.open.len() > MAX_OPEN {
        store.open.pop_last();
    }
}

/// AgentWarden was not running for a while. What an AI tool did in that time was not
/// checked, so the sessions that were going on teach nothing: the ones open at the last
/// save, and the ones with records after it (up to five seconds are not saved at a stop).
fn spoil_open_at_restart(store: &mut Store, app: &AppRef) {
    let unsaved = app.audit.query(&Filter { since_seq: Some(store.last_seq), category: Some("guard".into()), limit: Some(5000), ..Default::default() });
    for key in unsaved.iter().filter_map(|ev| ev.details["session"].as_str()).filter(|key| valid_session(key)) {
        if !store.closed.iter().any(|c| c == key) && (store.open.len() < MAX_OPEN || store.open.contains_key(key)) {
            store.open.entry(key.to_string()).or_default();
        }
    }
    store.open.values_mut().for_each(|o| o.spoiled = Some("restart".into()));
}

/// The project of a session, after its folder was checked.
struct Root {
    place: Place,
    /// Id of the profile for this tool in this project.
    id: String,
}

enum Checked {
    Busy,
    /// No project, as found at that time.
    No(Instant),
    Yes(Arc<Root>),
}

struct St {
    store: Store,
    closed: HashSet<String>,
    /// Per session: its project. Memory only; worked out off the hook's path.
    roots: HashMap<String, Checked>,
    changed: bool,
    save_error: Option<String>,
    /// The file from before could not be read and could not be moved aside either. It is
    /// never overwritten: it may hold everything that was learned.
    in_the_way: bool,
}

struct Part {
    file: PathBuf,
    home: Home,
    st: Mutex<St>,
}

/// One per daemon state (tests run several in one process), found by the data folder.
static PARTS: Mutex<Vec<(PathBuf, Arc<Part>)>> = Mutex::new(Vec::new());

fn part_of(app: &AppRef) -> Option<Arc<Part>> {
    PARTS.lock().unwrap_or_else(PoisonError::into_inner).iter().find(|(data, _)| *data == app.data).map(|(_, p)| p.clone())
}

fn valid_tool(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_session(key: &str) -> bool {
    (1..=64).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

fn profile_id(tool_id: &str, project: &str) -> String {
    Sha256::digest(format!("{tool_id}\n{project}")).iter().take(5).map(|b| format!("{b:02x}")).collect()
}

/// The last part of a project's path, for sentences.
fn folder_name(project: &str) -> String {
    project.rsplit('\\').next().unwrap_or("").chars().take(60).collect()
}

fn event(action: &str, source: &str, id: &str, p: &Profile) -> Draft {
    Draft::new("anomaly", action, source).resource(id).details(json!({ "profile": id, "tool_id": p.tool_id, "folder": folder_name(&p.project) }))
}

/// The home folder `dir` with what Windows knows about it: its short name, and (when
/// `ask_windows`) where Documents, Desktop and the like really are. Tests have a home
/// folder of their own (`WARDEN_HOME`) and must not look at the real one.
fn home_of(dir: &std::path::Path, ask_windows: bool) -> Home {
    let text = |p: &std::path::Path| p.to_str().and_then(|s| core::norm(s, None));
    let mut home = Home::new(&dir.to_string_lossy());
    home.short = short_name(dir).map(|s| s.replace('/', "\\").to_lowercase()).filter(|s| *s != home.dir && !home.dir.is_empty());
    if ask_windows {
        home.personal = crate::setup::known_folders().iter().filter_map(|f| f.path.as_deref().and_then(text)).collect();
    }
    home
}

/// `C:\Users\JOHNDO~1` for `C:\Users\John Doe`, if the folder exists and has such a name.
#[cfg(windows)]
fn short_name(dir: &std::path::Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut buf = [0u16; 512];
    // SAFETY: `wide` ends with NUL, and `buf` is valid for the length given.
    let n = unsafe { windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
}

#[cfg(not(windows))]
fn short_name(_dir: &std::path::Path) -> Option<String> {
    None
}

/// Moves a file that could not be used out of the way, as `<name>.bad-<time>`. Returns the new name.
fn set_aside(file: &std::path::Path) -> Option<String> {
    let name = format!("{}.bad-{}", file.file_name()?.to_string_lossy(), chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    std::fs::rename(file, file.with_file_name(&name)).ok().map(|()| name)
}

impl St {
    fn count(&mut self, outcome: &str) {
        *self.store.outcomes.entry(outcome.to_string()).or_default() += 1;
        self.changed = true;
    }

    /// From now on records of session `key` are ignored.
    fn close(&mut self, key: &str) {
        self.roots.remove(key);
        if self.closed.insert(key.to_string()) {
            self.store.closed.push_back(key.to_string());
            if self.store.closed.len() > MAX_CLOSED {
                if let Some(old) = self.store.closed.pop_front() {
                    self.closed.remove(&old);
                }
            }
        }
    }

    /// The open session `key`, started if need be. None for a session that is closed.
    fn open(&mut self, key: &str) -> Option<&mut Open> {
        if self.closed.contains(key) {
            return None;
        }
        if !self.store.open.contains_key(key) && self.store.open.len() >= MAX_OPEN {
            // Too many at once: the quietest one is dropped and teaches nothing.
            let quietest = self.store.open.iter().min_by_key(|(_, o)| o.last).map(|(k, _)| k.clone())?;
            self.store.open.remove(&quietest);
            self.close(&quietest);
            self.count("dropped");
        }
        Some(self.store.open.entry(key.to_string()).or_default())
    }

    /// Takes a session that went quiet out of the open ones. If it was clean and goes on
    /// later, that counts as a new session; one that was not clean is closed for good.
    fn retire(&mut self, key: &str) -> Option<(String, Open)> {
        let o = self.store.open.remove(key)?;
        if !o.clean() {
            self.close(key);
        }
        self.changed = true;
        Some((key.to_string(), o))
    }

    /// What the adviser saw of a session: the kinds of thing it did, and reasons not to learn from it.
    fn note(&mut self, s: &SessionView, fixed: &Assessment, found: &[Feature]) {
        let Some(o) = self.open(&s.key) else { return };
        let before = (o.keys.len(), o.spoiled.is_some(), o.tool_id.is_empty());
        if o.tool_id.is_empty() {
            o.tool_id = s.tool_id.clone();
        }
        if o.cwd.is_none() {
            o.cwd = s.cwd.as_ref().or(s.project.as_ref()).and_then(|p| p.to_str()).map(str::to_string);
        }
        // The records set the time of the last sign of life; this is only for a session without any yet.
        if o.last == 0 {
            o.last = now_secs();
        }
        if s.tainted {
            o.spoil("tainted");
        }
        if s.lab {
            o.spoil("test");
        }
        if fixed.rule == Rule::Block {
            o.spoil("blocked");
        }
        for f in found.iter().filter(|f| f.teaches) {
            if o.keys.len() < core::MAX_KEYS {
                o.keys.insert(f.key.clone());
            }
        }
        if before != (o.keys.len(), o.spoiled.is_some(), o.tool_id.is_empty()) {
            self.changed = true;
        }
    }

    /// Takes in one audit record. Returns the sessions that came to an end with it.
    fn follow(&mut self, ev: &Event) -> Vec<(String, Open)> {
        let last = self.store.last_seq;
        if ev.seq <= last {
            return vec![];
        }
        if last > 0 && ev.seq > last + 1 && !self.store.open.is_empty() {
            // Records were missed. What the open sessions did meanwhile is not known, so they teach nothing.
            self.store.open.values_mut().for_each(|o| o.spoil("gap"));
            self.changed = true;
        }
        // The position alone is not worth writing the file for: it is saved with the next
        // thing learned, and a record that taught nothing can be taken in again.
        self.store.last_seq = ev.seq;
        let now = core::secs_of(&ev.ts);
        let d = &ev.details;
        let mut ended = Vec::new();
        match ev.action.as_str() {
            "guard.session" | "guard.check" | "guard.injection" => match d["session"].as_str().filter(|k| valid_session(k)) {
                None => {
                    self.store.odd_ids += 1;
                    self.changed = true;
                }
                Some(key) if ev.action == "guard.session" && d["state"] == "ended" => {
                    ended.extend(self.store.open.remove(key).map(|o| (key.to_string(), o)));
                    self.close(key);
                    self.changed = true;
                }
                Some(key) => {
                    // Quiet for half an hour and now going on: what it did before is one session, what comes now another.
                    if now.is_some_and(|now| self.store.open.get(key).is_some_and(|o| o.idle(now))) {
                        ended.extend(self.retire(key));
                    }
                    if let Some(o) = self.open(key) {
                        o.record(ev, now);
                        self.changed = true;
                    }
                }
            },
            "guard.paused" => {
                let tool = d["tool"].as_str();
                self.store.open.values_mut().filter(|o| tool.is_none_or(|t| o.tool_id == t)).for_each(|o| o.spoil("paused"));
                self.changed |= !self.store.open.is_empty();
            }
            "lockdown.started" => {
                self.store.open.values_mut().for_each(|o| o.spoil("lockdown"));
                self.changed |= !self.store.open.is_empty();
            }
            _ => {}
        }
        if let Some(now) = now {
            ended.extend(self.take_idle(now));
        }
        ended
    }

    fn take_idle(&mut self, now: i64) -> Vec<(String, Open)> {
        let idle: Vec<String> = self.store.open.iter().filter(|(_, o)| o.idle(now)).map(|(k, _)| k.clone()).collect();
        idle.iter().filter_map(|key| self.retire(key)).collect()
    }

    /// The profile for `root`, made if need be. The 201st pushes one out: first one that
    /// never came to count (a folder used once), then the one not used for the longest time.
    fn profile(&mut self, root: &Root, tool_id: &str, at: i64) -> &mut Profile {
        if !self.store.profiles.contains_key(&root.id) && self.store.profiles.len() >= MAX_PROFILES {
            if let Some(oldest) = self.store.profiles.iter().min_by_key(|(_, p)| (p.ready(), p.last)).map(|(id, _)| id.clone()) {
                self.store.profiles.remove(&oldest);
                self.store.forgotten += 1;
            }
        }
        self.store.profiles.entry(root.id.clone()).or_insert_with(|| Profile::new(tool_id, &root.place.project, at))
    }
}

impl Part {
    /// A panic while the lock was held must not switch this part off until the next start:
    /// what is in memory is still the best there is.
    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the file and makes this the part for `app`. A file that cannot be used is set
    /// aside and reported, and learning starts again.
    fn load(app: &AppRef, home: Home) -> Arc<Part> {
        let file = app.data.join("anomaly").join("profiles.json");
        let existed = file.exists();
        // None: there was no file, or it could not be used.
        let loaded: Option<Store> = crate::follow::load(app, &file);
        let lost = existed && loaded.is_none();
        // `follow::load` sets aside and reports a file whose text is damaged. One it cannot
        // read at all (in use by another program, not text) it takes for a missing one, and
        // that file is still here. The next save must not wipe it.
        let mut in_the_way = false;
        if lost && file.exists() {
            let unreadable = std::fs::read_to_string(&file).err();
            let kept_as = set_aside(&file);
            in_the_way = kept_as.is_none();
            if let Some(e) = unreadable {
                app.record(Draft::new("health", "health.file_damaged", "daemon").resource("profiles.json").severity(Severity::Medium).details(json!({ "file": "profiles.json", "error": e.to_string(), "kept_as": kept_as })));
            }
        }
        let head = app.audit.head().0;
        // With nothing learned so far, learning starts now: the records from before do not
        // say what a session did, so they cannot bring a profile back.
        let mut store = loaded.unwrap_or_else(|| Store { last_seq: head, ..Store::default() });
        if lost {
            store.restarted = Some(now_secs());
        }
        tidy(&mut store, &home, head);
        spoil_open_at_restart(&mut store, app);
        let closed = store.closed.iter().cloned().collect();
        let part = Arc::new(Part { file, home, st: Mutex::new(St { store, closed, roots: HashMap::new(), changed: lost, save_error: None, in_the_way }) });
        let mut parts = PARTS.lock().unwrap_or_else(PoisonError::into_inner);
        parts.retain(|(data, _)| *data != app.data);
        parts.push((app.data.clone(), part.clone()));
        part
    }

    /// The project a session works in: the folder the tool reported, when it is a real folder
    /// on a local disk (no link, no network path) and not too wide. Never a folder found by
    /// looking for `.git`. Err is the reason from `NOT_LEARNED`. Touches the disk: not for
    /// the hook's path.
    fn root_of(&self, tool_id: &str, cwd: &str) -> Result<Root, &'static str> {
        let dir = crate::fsafe::plain_dir(cwd).ok_or("folder")?;
        let place = Place::new(dir.to_str().ok_or("folder")?, &self.home, tool_id).map_err(|why| if why == "unclear" { "folder" } else { "broad" })?;
        let id = profile_id(tool_id, &place.project);
        Ok(Root { place, id })
    }

    /// The session's project, from memory. The first time a session is seen its folder is
    /// checked on another thread, and there is no opinion until that is done: nothing on
    /// the disk is touched while the AI tool waits.
    fn root_for(self: &Arc<Self>, s: &SessionView) -> Option<Arc<Root>> {
        // A folder that was no project is looked at again after this long: a drive may not
        // have been ready, or the folder was made in the meantime.
        const RECHECK: Duration = Duration::from_secs(5 * 60);
        if s.origin != Origin::Guard || !valid_tool(&s.tool_id) || !valid_session(&s.key) {
            return None;
        }
        let mut st = self.lock();
        match st.roots.get(&s.key) {
            Some(Checked::Yes(root)) => return Some(root.clone()),
            Some(Checked::No(at)) if at.elapsed() >= RECHECK => {}
            Some(_) => return None,
            None => {}
        }
        if st.roots.len() >= MAX_ROOTS {
            st.roots.clear();
        }
        let Some(cwd) = s.cwd.as_ref().or(s.project.as_ref()).and_then(|p| p.to_str()).map(str::to_string) else {
            st.roots.insert(s.key.clone(), Checked::No(Instant::now()));
            return None;
        };
        if st.roots.values().filter(|c| matches!(c, Checked::Busy)).count() >= MAX_CHECKING {
            return None;
        }
        st.roots.insert(s.key.clone(), Checked::Busy);
        drop(st);
        let (me, key, tool) = (self.clone(), s.key.clone(), s.tool_id.clone());
        let check = move || {
            let found = me.root_of(&tool, &cwd).map_or(Checked::No(Instant::now()), |r| Checked::Yes(Arc::new(r)));
            me.lock().roots.insert(key, found);
        };
        if std::thread::Builder::new().name("anomaly-folder".into()).spawn(check).is_err() {
            self.lock().roots.remove(&s.key);
        }
        None
    }

    /// A session is over: if it was clean, what it did goes into the profile. Either way
    /// what became of it is counted, so the card can say why nothing was learned.
    fn finish(&self, app: &AppRef, key: &str, o: Open) {
        let outcome = self.learn_from(app, key, &o);
        self.lock().count(&outcome);
    }

    /// "counted", or the reason from `NOT_LEARNED` why the session taught nothing.
    fn learn_from(&self, app: &AppRef, key: &str, o: &Open) -> String {
        if let Some(why) = &o.spoiled {
            return why.clone();
        }
        if !o.waiting.is_empty() {
            return "answer".into();
        }
        if !valid_tool(&o.tool_id) {
            return "tool".into();
        }
        if crate::trust::is_risky("session", key) {
            return "risky".into();
        }
        let Some(cwd) = o.cwd.as_deref() else { return "no_folder".into() };
        let root = match self.root_of(&o.tool_id, cwd) {
            Ok(root) => root,
            Err(why) => return why.into(),
        };
        let counts = o.actions >= core::MIN_ACTIONS;
        let mut drafts = Vec::new();
        let mut ready = None;
        {
            let mut st = self.lock();
            for yes in &o.yes {
                let wide = core::tool_wide(yes);
                let made = if !wide {
                    st.profile(&root, &o.tool_id, o.last).accepted.add_yes(yes, o.last)
                } else if st.store.tools.len() < MAX_TOOLS || st.store.tools.contains_key(&o.tool_id) {
                    st.store.tools.entry(o.tool_id.clone()).or_default().add_yes(yes, o.last)
                } else {
                    false
                };
                if made {
                    let mut d = event("anomaly.normal", "daemon", &root.id, &Profile::new(&o.tool_id, &root.place.project, o.last));
                    d.details["key"] = json!(yes);
                    d.details["by"] = json!("answers");
                    d.details["everywhere"] = json!(wide);
                    drafts.push(d);
                }
            }
            if counts {
                let p = st.profile(&root, &o.tool_id, o.last);
                let was_ready = p.ready();
                p.fold(o.last, o.actions, &o.keys);
                if !was_ready && p.ready() {
                    let mut d = event("anomaly.ready", "daemon", &root.id, p);
                    d.details["sessions"] = json!(p.sessions);
                    d.details["days"] = json!(p.days.len());
                    ready = Some(d);
                }
            }
        }
        for d in drafts {
            app.record(d);
        }
        if let Some(d) = ready {
            let seq = app.record(d).seq;
            if let Some(p) = self.lock().store.profiles.get_mut(&root.id) {
                p.ready_seq = Some(seq);
            }
        }
        if counts { "counted" } else { "short" }.into()
    }

    /// Writes the file if something changed. A failure is kept for the card, recorded once,
    /// and tried again.
    fn save(&self, app: &AppRef) {
        let (copy, in_the_way) = {
            let mut st = self.lock();
            if !st.changed {
                return;
            }
            st.changed = false;
            (st.store.clone(), st.in_the_way)
        };
        let result = if in_the_way && set_aside(&self.file).is_none() {
            Err(anyhow::anyhow!("the file from before could not be read and cannot be moved aside, and AgentWarden does not overwrite it"))
        } else {
            crate::follow::save(&self.file, &copy)
        };
        let mut st = self.lock();
        st.in_the_way &= result.is_err();
        st.changed |= result.is_err();
        let failed_before = st.save_error.is_some();
        st.save_error = result.err().map(|e| format!("{e:#}"));
        let failed = st.save_error.is_some();
        drop(st);
        if failed != failed_before {
            let (action, severity) = if failed { ("anomaly.save_failed", Severity::Low) } else { ("anomaly.saved", Severity::Info) };
            app.record(Draft::new("anomaly", action, "daemon").severity(severity));
        }
    }

    /// Every few seconds: end the sessions that went quiet, and save.
    fn tick(&self, app: &AppRef, now: i64) {
        let idle = {
            let mut st = self.lock();
            // While the learner is catching up, the last record it saw of a session is not
            // the last there is: "quiet" cannot be told yet.
            if app.audit.head().0 > st.store.last_seq { vec![] } else { st.take_idle(now) }
        };
        for (key, o) in idle {
            self.finish(app, &key, o);
        }
        self.save(app);
    }

    /// What the card shows.
    fn overview(&self, app: &AppRef) -> Value {
        let st = self.lock();
        let s = &st.store;
        let behind = app.audit.head().0.saturating_sub(s.last_seq);
        let mut notes = Vec::new();
        let mut degraded = false;
        if self.home.dir.is_empty() {
            degraded = true;
            notes.push("AgentWarden could not work out where your home folder is, so it cannot tell a project from your personal folders. It does not ask about unusual behaviour until that is fixed. The fixed rules are not affected.".to_string());
        }
        if let Some(at) = s.restarted.filter(|at| now_secs() - at <= 30 * 86_400) {
            degraded = true;
            notes.push(format!("On {} AgentWarden could not read what it had learned about your AI tools and started again. Until it knows a tool again, it does not ask about unusual behaviour there. The fixed rules are not affected.", core::date_text(at)));
        }
        if behind > BEHIND {
            degraded = true;
            notes.push(format!("AgentWarden is still catching up on {behind} records, so what it shows here may be out of date."));
        }
        if let Some(e) = &st.save_error {
            degraded = true;
            notes.push(format!("AgentWarden could not save what it learned ({e}). It keeps it in memory and tries again."));
        }
        if s.odd_ids > 0 {
            notes.push(format!("{} record{} from an AI tool could not be used, because the session's name was not one AgentWarden accepts.", s.odd_ids, if s.odd_ids == 1 { "" } else { "s" }));
        }
        if s.forgotten > 0 {
            notes.push(format!("AgentWarden remembers {MAX_PROFILES} projects. {} {} forgotten to make room: first folders it never got to know, then the ones not used for the longest time.", s.forgotten, if s.forgotten == 1 { "was" } else { "were" }));
        }
        let count = |why: &str| s.outcomes.get(why).copied().unwrap_or(0);
        let not_learned: Vec<Value> = NOT_LEARNED.iter().filter(|(why, _)| count(why) > 0).map(|(why, plain)| json!({ "why": why, "plain": plain, "count": count(why) })).collect();
        let line = |key: &str, n: &core::Normal, everywhere: bool| json!({ "key": key, "plain": core::plain(key), "by": n.by, "since": core::date_text(n.at), "everywhere": everywhere });
        let mut profiles: Vec<(&String, &Profile)> = s.profiles.iter().collect();
        profiles.sort_by(|a, b| b.1.last.cmp(&a.1.last).then(a.0.cmp(b.0)));
        let profiles: Vec<Value> = profiles
            .into_iter()
            .map(|(id, p)| {
                let wide = s.tools.get(&p.tool_id);
                let is_normal = |k: &str| p.accepted.normal.contains_key(k) || wide.is_some_and(|w| w.normal.contains_key(k));
                let mut normal: Vec<Value> = p.accepted.normal.iter().map(|(k, n)| line(k, n, false)).collect();
                normal.extend(wide.into_iter().flat_map(|w| w.normal.iter()).map(|(k, n)| line(k, n, true)));
                let learned: Vec<String> = p.seen.keys().filter(|k| core::learned_by_watching(k) && p.expects(k) && !is_normal(k)).map(|k| core::plain(k)).collect();
                // What the person may mark: the fixed kinds, and the connected tools seen here.
                let fixed = ["read", "write", "delete"].into_iter().flat_map(|op| ["neighbour", "personal", "dotfolder", "appdata", "other", "unclear"].map(|z| format!("{op}:{z}"))).chain(["delete:project".to_string()]);
                let can_mark: Vec<Value> = fixed.chain(p.seen.keys().filter(|k| k.starts_with("mcp:")).cloned()).filter(|k| !is_normal(k)).map(|k| json!({ "key": k, "plain": core::plain(&k) })).collect();
                json!({
                    "id": id, "tool": p.tool_id, "tool_name": core::tool_name(&p.tool_id), "project": p.project, "folder": folder_name(&p.project),
                    "state": if p.ready() { "ready" } else { "learning" }, "sessions": p.sessions, "days": p.days.len(),
                    "need": { "sessions": core::NEED_SESSIONS, "days": core::NEED_DAYS },
                    "since": core::date_text(p.since), "last": core::date_text(p.last), "learned": learned, "normal": normal, "can_mark": can_mark,
                })
            })
            .collect();
        json!({
            "state": if degraded { "degraded" } else { "ok" }, "notes": notes, "profiles": profiles,
            "sessions": { "counted": count("counted"), "not_learned": not_learned }, "open_sessions": s.open.len(), "behind": behind,
        })
    }
}

/// Takes in one audit record. Returns the work that is left when sessions came to an end
/// with it: adding them to their profiles, which looks at their folders on the disk.
fn take_in(app: &AppRef, ev: &Event) -> Option<impl FnOnce() + Send + 'static> {
    let part = part_of(app)?;
    let ended = part.lock().follow(ev);
    let app = app.clone();
    (!ended.is_empty()).then(|| move || ended.into_iter().for_each(|(key, o)| part.finish(&app, &key, o)))
}

/// The audit log's follower: one record at a time, in order. It runs on the daemon's event
/// loop, so what touches the disk is handed to another thread.
fn learn(app: &AppRef, ev: &Event) {
    if let Some(finish) = take_in(app, ev) {
        tokio::task::spawn_blocking(finish);
    }
}

struct Unusual;

impl Adviser for Unusual {
    fn name(&self) -> &'static str {
        "anomaly"
    }

    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        let part = part_of(app)?;
        let root = part.root_for(s)?;
        let found = core::features_of(a, fixed, &root.place);
        let mut st = part.lock();
        st.note(s, fixed, &found);
        let p = st.store.profiles.get(&root.id)?;
        let wide = st.store.tools.get(&s.tool_id);
        // Every unusual kind of thing the action does goes into the one question, so that a
        // "yes" to one of them earlier in the session cannot hide another.
        let mut unusual: Vec<&Feature> = found.iter().filter(|f| p.unusual(&f.key) && !wide.is_some_and(|w| w.normal.contains_key(&f.key))).collect();
        if unusual.is_empty() {
            return None;
        }
        unusual.sort_by(|a, b| (core::rank(&a.key), &a.key).cmp(&(core::rank(&b.key), &b.key)));
        let keys: Vec<&str> = unusual.iter().map(|f| f.key.as_str()).collect();
        let mut reason = core::reason(&s.tool_id, &keys, keys.iter().any(|k| p.seen.contains_key(*k)));
        // The second yes is the one that stops the question for good: the person should know.
        let now = now_secs();
        let accepted = |key: &str| if core::tool_wide(key) { wide } else { Some(&p.accepted) };
        if unusual.iter().all(|f| f.teaches && accepted(&f.key).is_some_and(|a| a.one_yes_short(&f.key, now))) {
            reason.push_str(" You allowed this on another day before. If you allow it again, AgentWarden treats it as normal from then on and stops asking about it.");
        }
        Some(Advice { source: "anomaly", floor: Rule::Ask, reason, key: core::ask_key(&unusual), evidence_seq: p.ready_seq.into_iter().collect() })
    }

    fn session_started(&self, app: &AppRef, s: &SessionView) {
        if let Some(part) = part_of(app) {
            part.root_for(s);
        }
    }

    fn session_ended(&self, app: &AppRef, s: &SessionView) {
        if let Some(part) = part_of(app) {
            part.lock().roots.remove(&s.key);
        }
    }
}

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(app: &AppRef) {
    let part = Part::load(app, home_of(&crate::guard::home(), std::env::var_os("WARDEN_HOME").is_none()));
    crate::advise::register(Arc::new(Unusual));
    crate::follow::spawn(app, "anomaly", learn);
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SAVE_EVERY).await;
            let (part, app) = (part.clone(), app.clone());
            let _ = tokio::task::spawn_blocking(move || part.tick(&app, now_secs())).await;
        }
    });
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

const NOT_KNOWN: &str = "AgentWarden does not know this project (any more).";

async fn overview(State(app): State<AppRef>) -> Response {
    match part_of(&app) {
        Some(part) => Json(part.overview(&app)).into_response(),
        None => refuse(StatusCode::SERVICE_UNAVAILABLE, "This part of AgentWarden is not running."),
    }
}

#[derive(Deserialize)]
struct KeyReq {
    key: String,
}

/// Changes one profile on the person's request, saves, and answers with the new overview.
async fn change(app: AppRef, id: String, what: impl FnOnce(&mut St, &str, Profile) -> Result<Draft, Response> + Send + 'static) -> Response {
    let Some(part) = part_of(&app) else { return refuse(StatusCode::SERVICE_UNAVAILABLE, "This part of AgentWarden is not running.") };
    let draft = {
        let mut st = part.lock();
        let Some(p) = st.store.profiles.get(&id).cloned() else { return refuse(StatusCode::NOT_FOUND, NOT_KNOWN) };
        match what(&mut st, &id, p) {
            Ok(d) => d,
            Err(r) => return r,
        }
    };
    part.lock().changed = true;
    app.record(draft);
    let (saver, saver_app) = (part.clone(), app.clone());
    let _ = tokio::task::spawn_blocking(move || saver.save(&saver_app)).await;
    Json(part.overview(&app)).into_response()
}

async fn mark_normal(State(app): State<AppRef>, Path(id): Path<String>, Json(b): Json<KeyReq>) -> Response {
    change(app, id, move |st, id, p| {
        let now = now_secs();
        let wide = core::tool_wide(&b.key);
        let done = if !wide {
            st.store.profiles.get_mut(id).is_some_and(|p| p.accepted.set(&b.key, now))
        } else if st.store.tools.len() < MAX_TOOLS || st.store.tools.contains_key(&p.tool_id) {
            st.store.tools.entry(p.tool_id.clone()).or_default().set(&b.key, now)
        } else {
            false
        };
        if !done {
            return Err(refuse(StatusCode::BAD_REQUEST, "This cannot be marked as normal. Reading keys and passwords, changing system settings and the like are always checked by the fixed rules, whatever is normal for a tool."));
        }
        let mut d = event("anomaly.normal", "user", id, &p);
        d.details["key"] = json!(b.key);
        d.details["by"] = json!("you");
        d.details["everywhere"] = json!(wide);
        Ok(d)
    })
    .await
}

async fn unmark_normal(State(app): State<AppRef>, Path((id, key)): Path<(String, String)>) -> Response {
    change(app, id, move |st, id, p| {
        let here = st.store.profiles.get_mut(id).is_some_and(|p| p.accepted.remove(&key));
        let everywhere = st.store.tools.get_mut(&p.tool_id).is_some_and(|t| t.remove(&key));
        if !here && !everywhere {
            return Err(refuse(StatusCode::NOT_FOUND, "This was not marked as normal."));
        }
        let mut d = event("anomaly.normal_removed", "user", id, &p);
        d.details["key"] = json!(key);
        d.details["everywhere"] = json!(everywhere);
        Ok(d)
    })
    .await
}

async fn reset(State(app): State<AppRef>, Path(id): Path<String>) -> Response {
    let home = part_of(&app).map(|part| part.home.clone()).unwrap_or_default();
    change(app, id, move |st, id, p| {
        st.store.profiles.remove(id);
        // A session that is open there now would bring the project straight back.
        let here = |o: &&mut Open| o.tool_id == p.tool_id && o.cwd.as_deref().is_some_and(|c| Place::new(c, &home, &o.tool_id).is_ok_and(|place| place.project == p.project));
        st.store.open.values_mut().filter(here).for_each(|o| o.spoil("reset"));
        Ok(event("anomaly.reset", "user", id, &p))
    })
    .await
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/anomaly", get(overview))
        .route("/api/anomaly/profiles/{id}/normal", post(mark_normal))
        .route("/api/anomaly/profiles/{id}/normal/{key}", delete(unmark_normal))
        .route("/api/anomaly/profiles/{id}/reset", post(reset))
}

#[cfg(test)]
mod tests;
