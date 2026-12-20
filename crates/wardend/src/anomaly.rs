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
//! Caps: 200 profiles (the one not used for the longest time is forgotten, and counted),
//! 200 open sessions (the one quiet for the longest time is dropped and teaches nothing),
//! 2,000 remembered session ids, 48 kinds of thing per profile and per session, and what
//! was not seen for 90 days is forgotten.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use warden_core::anomaly::{self as core, Accepted, Feature, Place, Profile};
use warden_core::event::{Draft, Event};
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
    /// Why this session teaches nothing.
    spoiled: Option<String>,
}

impl Open {
    fn spoil(&mut self, why: &str) {
        self.spoiled.get_or_insert_with(|| why.to_string());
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
        if d["tainted"] == true {
            self.spoil("tainted");
        }
        match ev.action.as_str() {
            "guard.injection" => self.spoil("injection"),
            "guard.check" => self.check(ev.seq, d),
            _ => {}
        }
    }

    fn check(&mut self, seq: u64, d: &Value) {
        let by = d["decided_by"].as_str().unwrap_or("");
        match d["rule"].as_str().unwrap_or("") {
            // The checks were not in force, so "allowed" says nothing.
            _ if matches!(by, "paused" | "lockdown" | "off") => self.spoil("paused"),
            "allow" => {
                if by == "you" {
                    if let Some(question) = d["asked"].as_u64() {
                        self.waiting.remove(&question);
                    }
                    let mine = d["advice"].as_array().into_iter().flatten().filter(|a| a["source"] == "anomaly").filter_map(|a| a["key"].as_str());
                    for key in mine.filter(|k| core::valid_key(k)) {
                        if self.yes.len() < core::MAX_KEYS {
                            self.yes.insert(key.to_string());
                        }
                    }
                }
                if by == "you" || d["categories"].as_array().is_none_or(Vec::is_empty) {
                    self.actions += 1;
                }
            }
            // The tool asks the person itself. Until a later record says "yes", the answer is not known.
            "ask" if self.waiting.len() < MAX_WAITING => {
                self.waiting.insert(seq);
            }
            "ask" => self.spoil("unanswered"),
            "block" if matches!(by, "you" | "no_answer") => self.spoil("refused"),
            _ => self.spoil("blocked"),
        }
    }
}

/// `<data>\anomaly\profiles.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Store {
    /// The last audit record taken in.
    last_seq: u64,
    profiles: BTreeMap<String, Profile>,
    /// What the person accepted for a tool in every project (see `core::tool_wide`).
    tools: BTreeMap<String, Accepted>,
    open: BTreeMap<String, Open>,
    /// Sessions that are over. A session counts once: later records with its id are ignored.
    closed: VecDeque<String>,
    /// Profiles dropped because there were more than `MAX_PROFILES`.
    forgotten: u64,
    /// Sessions that could not be learned from because no folder was reported.
    no_folder: u64,
    /// Day the file could not be read and learning started again.
    restarted: Option<i64>,
}

/// The project of a session, after its folder was checked.
struct Root {
    place: Place,
    /// Id of the profile for this tool in this project.
    id: String,
}

enum Checked {
    Busy,
    No,
    Yes(Arc<Root>),
}

struct St {
    store: Store,
    closed: HashSet<String>,
    /// Per session: its project. Memory only; worked out off the hook's path.
    roots: HashMap<String, Checked>,
    changed: bool,
    save_error: Option<String>,
}

struct Part {
    file: PathBuf,
    /// The person's home folder, as `core::norm` text.
    home: String,
    st: Mutex<St>,
}

/// One per daemon state (tests run several in one process), found by the data folder.
static PARTS: Mutex<Vec<(PathBuf, Arc<Part>)>> = Mutex::new(Vec::new());

fn part_of(app: &AppRef) -> Option<Arc<Part>> {
    PARTS.lock().unwrap().iter().find(|(data, _)| *data == app.data).map(|(_, p)| p.clone())
}

fn valid_tool(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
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

impl St {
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

    /// The open session `key`, started if need be. None for a session that is over.
    fn open(&mut self, key: &str) -> Option<&mut Open> {
        if self.closed.contains(key) {
            return None;
        }
        if !self.store.open.contains_key(key) && self.store.open.len() >= MAX_OPEN {
            // Too many at once: the quietest one is dropped and teaches nothing.
            let quietest = self.store.open.iter().min_by_key(|(_, o)| o.last).map(|(k, _)| k.clone())?;
            self.store.open.remove(&quietest);
            self.close(&quietest);
        }
        Some(self.store.open.entry(key.to_string()).or_default())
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

    /// Takes in one audit record. Returns the sessions that ended with it.
    fn follow(&mut self, ev: &Event) -> Vec<(String, Open)> {
        let last = self.store.last_seq;
        if ev.seq <= last {
            return vec![];
        }
        if last > 0 && ev.seq > last + 1 {
            // Records were missed (the daemon stopped in the middle, or the job was away too
            // long). What the open sessions did meanwhile is not known, so they teach nothing.
            self.store.open.values_mut().for_each(|o| o.spoil("gap"));
        }
        self.store.last_seq = ev.seq;
        self.changed = true;
        let now = core::secs_of(&ev.ts);
        let d = &ev.details;
        let mut ended = Vec::new();
        match ev.action.as_str() {
            "guard.session" | "guard.check" | "guard.injection" => {
                if let Some(key) = d["session"].as_str().filter(|k| valid_session(k)) {
                    if ev.action == "guard.session" && d["state"] == "ended" {
                        if let Some(o) = self.store.open.remove(key) {
                            ended.push((key.to_string(), o));
                        }
                        self.close(key);
                    } else if let Some(o) = self.open(key) {
                        o.record(ev, now);
                    }
                }
            }
            "guard.paused" => {
                let tool = d["tool"].as_str();
                self.store.open.values_mut().filter(|o| tool.is_none_or(|t| o.tool_id == t)).for_each(|o| o.spoil("paused"));
            }
            "lockdown.started" => self.store.open.values_mut().for_each(|o| o.spoil("lockdown")),
            _ => {}
        }
        if let Some(now) = now {
            ended.extend(self.take_idle(now));
        }
        ended
    }

    fn take_idle(&mut self, now: i64) -> Vec<(String, Open)> {
        let idle: Vec<String> = self.store.open.iter().filter(|(_, o)| o.last + IDLE_SECS < now).map(|(k, _)| k.clone()).collect();
        idle.into_iter()
            .filter_map(|key| {
                let o = self.store.open.remove(&key)?;
                self.close(&key);
                self.changed = true;
                Some((key, o))
            })
            .collect()
    }

    /// The profile for `root`, made if need be. The 201st pushes out the one not used for the longest time.
    fn profile(&mut self, root: &Root, tool_id: &str) -> &mut Profile {
        if !self.store.profiles.contains_key(&root.id) && self.store.profiles.len() >= MAX_PROFILES {
            if let Some(oldest) = self.store.profiles.iter().min_by_key(|(_, p)| p.last).map(|(id, _)| id.clone()) {
                self.store.profiles.remove(&oldest);
                self.store.forgotten += 1;
            }
        }
        self.store.profiles.entry(root.id.clone()).or_insert_with(|| Profile::new(tool_id, &root.place.project))
    }
}

impl Part {
    /// Reads the file (a damaged one is set aside and reported by `follow::load`) and makes
    /// this the part for `app`.
    fn load(app: &AppRef, home: &std::path::Path) -> Arc<Part> {
        let file = app.data.join("anomaly").join("profiles.json");
        let was_there = file.exists();
        let mut store: Store = crate::follow::load(app, &file);
        let damaged = was_there && !file.exists();
        if damaged {
            store.restarted = Some(now_secs().div_euclid(86_400));
        }
        let closed = store.closed.iter().cloned().collect();
        let home = home.to_str().and_then(|h| core::norm(h, None)).unwrap_or_default();
        let part = Arc::new(Part { file, home, st: Mutex::new(St { store, closed, roots: HashMap::new(), changed: damaged, save_error: None }) });
        let mut parts = PARTS.lock().unwrap();
        parts.retain(|(data, _)| *data != app.data);
        parts.push((app.data.clone(), part.clone()));
        part
    }

    /// The project a session works in: the folder the tool reported, when it is a real folder
    /// on a local disk (no link, no network path) and not too wide. Never a folder found by
    /// looking for `.git`. Touches the disk: not for the hook's path.
    fn root_of(&self, tool_id: &str, cwd: &str) -> Option<Root> {
        let dir = crate::fsafe::plain_dir(cwd)?;
        let place = Place::new(dir.to_str()?, &self.home)?;
        let id = profile_id(tool_id, &place.project);
        Some(Root { place, id })
    }

    /// The session's project, from memory. The first time a session is seen its folder is
    /// checked on another thread, and there is no opinion until that is done: nothing on
    /// the disk is touched while the AI tool waits.
    fn root_for(self: &Arc<Self>, s: &SessionView) -> Option<Arc<Root>> {
        if s.origin != Origin::Guard || !valid_tool(&s.tool_id) || !valid_session(&s.key) {
            return None;
        }
        let mut st = self.st.lock().unwrap();
        match st.roots.get(&s.key) {
            Some(Checked::Yes(root)) => return Some(root.clone()),
            Some(_) => return None,
            None => {}
        }
        if st.roots.len() >= MAX_ROOTS {
            st.roots.clear();
        }
        let Some(cwd) = s.cwd.as_ref().or(s.project.as_ref()).and_then(|p| p.to_str()).map(str::to_string) else {
            st.roots.insert(s.key.clone(), Checked::No);
            return None;
        };
        if st.roots.values().filter(|c| matches!(c, Checked::Busy)).count() >= MAX_CHECKING {
            return None;
        }
        st.roots.insert(s.key.clone(), Checked::Busy);
        drop(st);
        let (me, key, tool) = (self.clone(), s.key.clone(), s.tool_id.clone());
        let check = move || {
            let found = me.root_of(&tool, &cwd).map_or(Checked::No, |r| Checked::Yes(Arc::new(r)));
            me.st.lock().unwrap().roots.insert(key, found);
        };
        if std::thread::Builder::new().name("anomaly-folder".into()).spawn(check).is_err() {
            self.st.lock().unwrap().roots.remove(&s.key);
        }
        None
    }

    /// A session is over: if it was clean, what it did goes into the profile.
    fn finish(&self, app: &AppRef, key: &str, o: Open) {
        if o.spoiled.is_some() || !o.waiting.is_empty() || !valid_tool(&o.tool_id) || crate::trust::is_risky("session", key) {
            return;
        }
        let Some(cwd) = o.cwd.as_deref() else {
            let mut st = self.st.lock().unwrap();
            st.store.no_folder += 1;
            st.changed = true;
            return;
        };
        let Some(root) = self.root_of(&o.tool_id, cwd) else { return };
        let day = o.last.div_euclid(86_400);
        let mut drafts = Vec::new();
        let mut ready = None;
        {
            let mut st = self.st.lock().unwrap();
            for yes in &o.yes {
                let wide = core::tool_wide(yes);
                let made = if !wide {
                    st.profile(&root, &o.tool_id).accepted.add_yes(yes, day)
                } else if st.store.tools.len() < MAX_TOOLS || st.store.tools.contains_key(&o.tool_id) {
                    st.store.tools.entry(o.tool_id.clone()).or_default().add_yes(yes, day)
                } else {
                    false
                };
                if made {
                    let mut d = event("anomaly.normal", "daemon", &root.id, &Profile::new(&o.tool_id, &root.place.project));
                    d.details["key"] = json!(yes);
                    d.details["by"] = json!("answers");
                    d.details["everywhere"] = json!(wide);
                    drafts.push(d);
                }
            }
            if o.actions >= core::MIN_ACTIONS {
                let p = st.profile(&root, &o.tool_id);
                let was_ready = p.ready();
                p.fold(day, o.actions, &o.keys);
                if !was_ready && p.ready() {
                    let mut d = event("anomaly.ready", "daemon", &root.id, p);
                    d.details["sessions"] = json!(p.sessions);
                    d.details["days"] = json!(p.days.len());
                    ready = Some(d);
                }
            }
            st.changed = true;
        }
        for d in drafts {
            app.record(d);
        }
        if let Some(d) = ready {
            let seq = app.record(d).seq;
            if let Some(p) = self.st.lock().unwrap().store.profiles.get_mut(&root.id) {
                p.ready_seq = Some(seq);
            }
        }
    }

    /// Writes the file if something changed. A failure is kept for the card and tried again.
    fn save(&self) {
        let copy = {
            let mut st = self.st.lock().unwrap();
            if !st.changed {
                return;
            }
            st.changed = false;
            st.store.clone()
        };
        let result = crate::follow::save(&self.file, &copy);
        let mut st = self.st.lock().unwrap();
        st.changed |= result.is_err();
        st.save_error = result.err().map(|e| format!("{e:#}"));
    }

    /// Every few seconds: end the sessions that went quiet, and save.
    fn tick(&self, app: &AppRef) {
        let idle = self.st.lock().unwrap().take_idle(now_secs());
        for (key, o) in idle {
            self.finish(app, &key, o);
        }
        self.save();
    }

    /// What the card shows.
    fn overview(&self, app: &AppRef) -> Value {
        let st = self.st.lock().unwrap();
        let s = &st.store;
        let today = now_secs().div_euclid(86_400);
        let behind = app.audit.head().0.saturating_sub(s.last_seq);
        let mut notes = Vec::new();
        let mut degraded = false;
        if self.home.is_empty() {
            degraded = true;
            notes.push("AgentWarden could not work out where your home folder is, so it cannot tell a project from your personal folders. It does not ask about unusual behaviour until that is fixed. The fixed rules are not affected.".to_string());
        }
        if let Some(day) = s.restarted.filter(|d| today - d <= 30) {
            degraded = true;
            notes.push(format!("On {} AgentWarden could not read what it had learned about your AI tools and started again. Until it knows a tool again, it does not ask about unusual behaviour there. The fixed rules are not affected.", core::date_text(day)));
        }
        if behind > BEHIND {
            degraded = true;
            notes.push(format!("AgentWarden is still catching up on {behind} records, so what it shows here may be out of date."));
        }
        if let Some(e) = &st.save_error {
            degraded = true;
            notes.push(format!("AgentWarden could not save what it learned ({e}). It keeps it in memory and tries again."));
        }
        if s.no_folder > 0 {
            notes.push(format!("{} session{} could not be learned from, because the AI tool did not say which folder it worked in.", s.no_folder, if s.no_folder == 1 { "" } else { "s" }));
        }
        if s.forgotten > 0 {
            notes.push(format!("AgentWarden remembers {MAX_PROFILES} projects. {} that had not been used for the longest time {} forgotten.", s.forgotten, if s.forgotten == 1 { "was" } else { "were" }));
        }
        let line = |key: &str, n: &core::Normal, everywhere: bool| json!({ "key": key, "plain": core::plain(key), "by": n.by, "since": core::date_text(n.day), "everywhere": everywhere });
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
                let fixed = ["read", "write", "delete"].into_iter().flat_map(|op| ["neighbour", "personal", "dotfolder", "appdata", "other"].map(|z| format!("{op}:{z}"))).chain(["delete:project".to_string()]);
                let can_mark: Vec<Value> = fixed.chain(p.seen.keys().filter(|k| k.starts_with("mcp:")).cloned()).filter(|k| !is_normal(k)).map(|k| json!({ "key": k, "plain": core::plain(&k) })).collect();
                json!({
                    "id": id, "tool": p.tool_id, "tool_name": core::tool_name(&p.tool_id), "project": p.project, "folder": folder_name(&p.project),
                    "state": if p.ready() { "ready" } else { "learning" }, "sessions": p.sessions, "days": p.days.len(),
                    "need": { "sessions": core::NEED_SESSIONS, "days": core::NEED_DAYS },
                    "since": core::date_text(p.since), "last": core::date_text(p.last), "learned": learned, "normal": normal, "can_mark": can_mark,
                })
            })
            .collect();
        json!({ "state": if degraded { "degraded" } else { "ok" }, "notes": notes, "profiles": profiles, "open_sessions": s.open.len(), "behind": behind })
    }
}

/// The audit log's follower: one record at a time, in order.
fn learn(app: &AppRef, ev: &Event) {
    let Some(part) = part_of(app) else { return };
    let ended = part.st.lock().unwrap().follow(ev);
    for (key, o) in ended {
        part.finish(app, &key, o);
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
        let mut st = part.st.lock().unwrap();
        st.note(s, fixed, &found);
        let p = st.store.profiles.get(&root.id)?;
        let wide = st.store.tools.get(&s.tool_id);
        let key = found.iter().map(|f| f.key.as_str()).filter(|k| p.unusual(k) && !wide.is_some_and(|w| w.normal.contains_key(*k))).min_by_key(|k| core::rank(k))?;
        Some(Advice { source: "anomaly", floor: Rule::Ask, reason: core::reason(&s.tool_id, key), key: key.to_string(), evidence_seq: p.ready_seq.into_iter().collect() })
    }

    fn session_started(&self, app: &AppRef, s: &SessionView) {
        if let Some(part) = part_of(app) {
            part.root_for(s);
        }
    }

    fn session_ended(&self, app: &AppRef, s: &SessionView) {
        if let Some(part) = part_of(app) {
            part.st.lock().unwrap().roots.remove(&s.key);
        }
    }
}

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(app: &AppRef) {
    let part = Part::load(app, &crate::guard::home());
    crate::advise::register(Arc::new(Unusual));
    crate::follow::spawn(app, "anomaly", learn);
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SAVE_EVERY).await;
            let (part, app) = (part.clone(), app.clone());
            let _ = tokio::task::spawn_blocking(move || part.tick(&app)).await;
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
        let mut st = part.st.lock().unwrap();
        let Some(p) = st.store.profiles.get(&id).cloned() else { return refuse(StatusCode::NOT_FOUND, NOT_KNOWN) };
        match what(&mut *st, &id, p) {
            Ok(d) => d,
            Err(r) => return r,
        }
    };
    part.st.lock().unwrap().changed = true;
    app.record(draft);
    let saver = part.clone();
    let _ = tokio::task::spawn_blocking(move || saver.save()).await;
    Json(part.overview(&app)).into_response()
}

async fn mark_normal(State(app): State<AppRef>, Path(id): Path<String>, Json(b): Json<KeyReq>) -> Response {
    change(app, id, move |st, id, p| {
        let day = now_secs().div_euclid(86_400);
        let wide = core::tool_wide(&b.key);
        let done = if !wide {
            st.store.profiles.get_mut(id).is_some_and(|p| p.accepted.set(&b.key, day))
        } else if st.store.tools.len() < MAX_TOOLS || st.store.tools.contains_key(&p.tool_id) {
            st.store.tools.entry(p.tool_id.clone()).or_default().set(&b.key, day)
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
        Ok(d)
    })
    .await
}

async fn reset(State(app): State<AppRef>, Path(id): Path<String>) -> Response {
    change(app, id, |st, id, p| {
        st.store.profiles.remove(id);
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
