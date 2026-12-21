//! Credential protection: finds keys lying in plain text, keeps a record of which session saw
//! which key, and hides keys in what Claude Code reads.
//!
//! - **The search** (`scan.rs`): only when the person asks, one project folder at a time.
//! - **The record**: which session got which key back from a tool, by a fingerprint. It feeds
//!   the list "keys to replace" here and in the incident report.
//! - **Hiding**: Claude Code lets a hook replace what a tool returned, so a key of a sure kind
//!   is replaced by a note before the AI reads it. For the other tools a key is recorded and
//!   the AI is told not to pass it on. A failed call's output cannot be replaced.
//!
//! No value of a key leaves the functions that look for it: what is kept, recorded, shown and
//! answered is its kind, where it was, and a fingerprint (10 hex digits of a hash salted with
//! a random number of this installation).
//!
//! Decoy keys (`crate::decoy`) are never counted, listed or hidden here: they must still be
//! recognised when an agent uses one. Test lab sandboxes use fake keys and are left out.
//!
//! Files (through `crate::follow`), in `<data>\vault\`: `salt.json` (the random number;
//! damaged: a new one, and old fingerprints no longer match), `settings.json` (hiding on or
//! off; damaged: on), `seen.json` (at most 2,000 entries, the longest unseen dropped first,
//! and at most 100 different keys per session, where a sure one takes the place of a likely
//! one), `scan.json` (the last search only).
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::guard::{hide_secrets, Action, ActionKind, Rule};
use warden_core::secretscan::{self as core, Found};

use crate::advise::{Advice, SessionView};
use crate::state::{AppRef, Sandbox};

mod scan;
#[cfg(test)]
mod tests;

const DIR: &str = "vault";
const MAX_SEEN: usize = 2000;
const MAX_PER_SESSION: usize = 100;
const MAX_REPLACED: usize = 2000;
/// Tool results looked through at once. The rest wait their turn, so that many big ones do
/// not take the whole processor from the checks of other actions.
const AT_ONCE: usize = 4;
/// Places shown per key.
const MAX_PLACES: usize = 10;

type Kind = &'static core::Kind;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct SaltFile {
    salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    /// Hide keys in what Claude Code reads.
    hide: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { hide: true }
    }
}

/// One key in one session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Exposure {
    /// The key's fingerprint.
    key: String,
    kind: String,
    /// "guard" or "sandbox".
    origin: String,
    /// Guard mode's session key, or the sandbox's id.
    session: String,
    tool_id: String,
    /// The sandbox's name.
    name: String,
    /// "file", "command", "search", "web", "mcp" or "tool".
    place: String,
    /// The file, when it was one.
    file: String,
    first: String,
    last: String,
    count: u64,
    /// The process id of the sandbox's agent: a new run of it is told about again, so the
    /// report on the latest run is complete. 0 in Guard mode.
    run: u32,
    /// Every time so far, the AI tool was asked to hide it before the AI read it.
    hidden: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Book {
    seen: Vec<Exposure>,
    /// Keys the person marked as replaced: fingerprint and when.
    replaced: BTreeMap<String, String>,
    /// Entries dropped because the list was full.
    dropped: u64,
}

/// This part's state for one data folder.
struct Part {
    data: PathBuf,
    salt: Vec<u8>,
    settings: RwLock<Settings>,
    book: Mutex<Book>,
    dirty: AtomicBool,
    saving: Mutex<()>,
    /// Sessions that reached the limit of different keys (recorded once each).
    full: Mutex<HashSet<String>>,
    scan: Mutex<scan::State>,
}

static PARTS: Mutex<Vec<Arc<Part>>> = Mutex::new(Vec::new());
static MAKING: Mutex<()> = Mutex::new(());

fn part(app: &AppRef) -> Arc<Part> {
    let loaded = || PARTS.lock().unwrap().iter().find(|p| p.data == app.data).cloned();
    if let Some(p) = loaded() {
        return p;
    }
    let _one = MAKING.lock().unwrap();
    if let Some(p) = loaded() {
        return p;
    }
    let dir = app.data.join(DIR);
    let saved: SaltFile = crate::follow::load(app, &dir.join("salt.json"));
    let salt = unhex(&saved.salt).unwrap_or_else(|| {
        let mut s = [0u8; 32];
        // Without the system's random numbers a fingerprint could be worked out by others.
        // Then there are none: every key gets the same one, and keys are still hidden.
        if getrandom::fill(&mut s).is_err() {
            return vec![];
        }
        let text: String = s.iter().map(|b| format!("{b:02x}")).collect();
        if let Err(e) = crate::follow::save(&dir.join("salt.json"), &SaltFile { salt: text }) {
            not_saved(app, "salt.json", &e);
        }
        s.to_vec()
    });
    let p = Arc::new(Part {
        salt,
        settings: RwLock::new(crate::follow::load(app, &dir.join("settings.json"))),
        book: Mutex::new(crate::follow::load(app, &dir.join("seen.json"))),
        dirty: AtomicBool::new(false),
        saving: Mutex::new(()),
        full: Mutex::new(HashSet::new()),
        scan: Mutex::new(scan::State { last: crate::follow::load(app, &dir.join("scan.json")), running: None }),
        data: app.data.clone(),
    });
    PARTS.lock().unwrap().push(p.clone());
    p
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..32).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

fn not_saved(app: &AppRef, file: &str, e: &anyhow::Error) {
    app.record(Draft::new("vault", "vault.not_saved", "daemon").severity(Severity::Low).details(json!({ "file": file, "error": format!("{e:#}").chars().take(200).collect::<String>() })));
}

impl Part {
    fn fingerprint(&self, f: &Found, text: &str) -> String {
        if self.salt.is_empty() { "0000000000".into() } else { f.fingerprint(text, &self.salt) }
    }

    /// Writes the record if it changed. Never while an AI tool waits.
    fn flush(&self, app: &AppRef) {
        let _one = self.saving.lock().unwrap();
        if !self.dirty.swap(false, Ordering::SeqCst) {
            return;
        }
        let book = self.book.lock().unwrap().clone();
        if let Err(e) = crate::follow::save(&self.data.join(DIR).join("seen.json"), &book) {
            not_saved(app, "seen.json", &e);
        }
    }
}

/// One of AgentWarden's own decoys, in any form that part knows. A private key is also
/// compared without its line breaks, however it was wrapped.
fn is_decoy(f: &Found, text: &str) -> bool {
    crate::decoy::contains_decoy(f.value(text)) || (f.kind.id == "private_key" && crate::decoy::contains_decoy(&f.unbroken(text)))
}

/// The keys in a text that are the person's: AgentWarden's own decoys are left out. Every
/// one, also when it is repeated.
fn keys_in(text: &str) -> Vec<Found> {
    core::scan(text).into_iter().filter(|f| !is_decoy(f, text)).collect()
}

/// A text that is kept, without the keys in it (the likely ones too).
pub fn without_keys(text: &str) -> std::borrow::Cow<'_, str> {
    core::mask_all(text).map_or(std::borrow::Cow::Borrowed(text), std::borrow::Cow::Owned)
}

/// An event about to go into the permanent audit log, with every key this part knows by its
/// format replaced by `[hidden]`. `AppState::record` passes every event through here, so no
/// part (a command's text, the start of a tool's output, a file name) keeps one.
pub fn scrub(mut d: Draft) -> Draft {
    crate::decoy::each_text(&mut d, &|s| {
        if let Some(new) = core::mask_all(s) {
            *s = new;
        }
    });
    d
}

/// A path or a name as it is kept and shown: no keys in it, nothing invisible, not too long.
fn shown(path: &str) -> String {
    warden_core::chain::visible_text(&hide_secrets(path)).replace(['\n', '\t'], " ").chars().take(300).collect()
}

// ------------------------------------------------------------------ what a tool returned

/// Where a tool result came from.
struct Whence<'a> {
    origin: &'static str,
    session: &'a str,
    tool_id: &'a str,
    name: &'a str,
    run: u32,
    place: &'static str,
    file: String,
}

impl Whence<'_> {
    fn draft(&self, action: &str, severity: Severity, mut details: Value) -> Draft {
        details["tool_id"] = json!(self.tool_id);
        let d = if self.origin == "sandbox" {
            Draft::new("vault", action, "hook").sandbox(self.session)
        } else {
            details["session"] = json!(self.session);
            Draft::new("vault", action, "daemon")
        };
        let d = if self.file.is_empty() { d } else { d.resource(self.file.clone()) };
        d.severity(severity).details(details)
    }
}

/// Notes the keys of one tool result: (kind, fingerprint, hidden from the AI). Returns the
/// kinds of those the AI has now read for the first time in this session.
fn note_keys(app: &AppRef, p: &Part, w: &Whence, keys: &[(Kind, String, bool)]) -> Vec<Kind> {
    let now = warden_core::now_rfc3339();
    let mut to_record: Vec<(Kind, &str, bool)> = vec![];
    let mut too_many = false;
    {
        let mut book = p.book.lock().unwrap();
        let mut in_session = book.seen.iter().filter(|e| e.origin == w.origin && e.session == w.session).count();
        let mut done: HashSet<&str> = HashSet::new();
        for (kind, key, hidden) in keys {
            if !done.insert(key) {
                continue;
            }
            if let Some(e) = book.seen.iter_mut().find(|e| e.key == *key && e.session == w.session && e.origin == w.origin) {
                e.last = now.clone();
                e.count += 1;
                let new_run = std::mem::replace(&mut e.run, w.run) != w.run;
                if new_run || (e.hidden && !hidden) {
                    // Hidden before, read now: that changes what the person should do.
                    e.hidden = e.hidden && *hidden;
                    (e.place, e.file) = (w.place.into(), w.file.clone());
                    to_record.push((kind, key, *hidden));
                }
                continue;
            }
            if in_session >= MAX_PER_SESSION {
                // A guess makes room for a key that is certain, so that many of them cannot
                // keep one off the list.
                let guess = book.seen.iter().position(|e| e.origin == w.origin && e.session == w.session && !core::kind(&e.kind).is_some_and(|k| k.sure));
                too_many = true;
                let Some(i) = guess.filter(|_| kind.sure) else { continue };
                book.seen.remove(i);
                book.dropped += 1;
                in_session -= 1;
            }
            in_session += 1;
            book.seen.push(Exposure {
                key: key.clone(),
                kind: kind.id.into(),
                origin: w.origin.into(),
                session: w.session.into(),
                tool_id: w.tool_id.into(),
                name: w.name.into(),
                run: w.run,
                place: w.place.into(),
                file: w.file.clone(),
                first: now.clone(),
                last: now.clone(),
                count: 1,
                hidden: *hidden,
            });
            to_record.push((kind, key, *hidden));
        }
        while book.seen.len() > MAX_SEEN {
            let Some(i) = (0..book.seen.len()).min_by(|a, b| book.seen[*a].last.cmp(&book.seen[*b].last)) else { break };
            book.seen.remove(i);
            book.dropped += 1;
        }
    }
    p.dirty.store(true, Ordering::SeqCst);
    for (kind, key, hidden) in &to_record {
        let severity = if *hidden || !kind.sure { Severity::Low } else { Severity::Medium };
        app.record(w.draft("vault.key_seen", severity, json!({ "kind": kind.id, "key": key, "place": w.place, "hidden": hidden, "sure": kind.sure })));
    }
    if too_many && p.full.lock().unwrap().insert(format!("{}:{}", w.origin, w.session)) {
        app.record(w.draft("vault.many_keys", Severity::Medium, json!({ "limit": MAX_PER_SESSION })));
    }
    to_record.into_iter().filter(|(_, _, hidden)| !hidden).map(|(k, _, _)| k).collect()
}

/// "GitHub token, private key (2 different ones)", from the kinds of the keys.
fn listed(kinds: &[Kind]) -> String {
    let mut n: Vec<(&str, usize)> = vec![];
    for k in kinds {
        match n.iter_mut().find(|(l, _)| *l == k.label) {
            Some(x) => x.1 += 1,
            None => n.push((k.label, 1)),
        }
    }
    n.iter().map(|(l, c)| if *c == 1 { (*l).to_string() } else { format!("{l} ({c} different ones)") }).collect::<Vec<_>>().join(", ")
}

/// Whether keys are hidden from Claude Code (the person's setting), for the test lab.
pub fn hides(app: &AppRef) -> bool {
    part(app).settings.read().unwrap().hide
}

/// How many keys are on the list.
#[cfg(test)]
pub fn seen_for_test(app: &AppRef) -> usize {
    part(app).book.lock().unwrap().seen.len()
}

/// What Guard mode does with a tool's result, once its keys are noted.
#[derive(Debug, Default)]
pub struct Saw {
    /// The result with its keys hidden, for a tool that lets a hook replace it.
    pub replaced: Option<Value>,
    /// One fixed notice for the AI.
    pub notice: Option<String>,
}

/// Every text in a tool's result with its keys replaced; everything else stays.
fn hide_in(v: &mut Value, p: &Part, hidden: &mut Vec<(Kind, String)>) {
    match v {
        Value::String(s) => {
            let new = core::replace(s, &mut |f| {
                if is_decoy(f, s) {
                    return None;
                }
                let key = p.fingerprint(f, s);
                let note = core::note(f.kind, &key);
                hidden.push((f.kind, key));
                Some(note)
            });
            if let Some(new) = new {
                *s = new;
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| hide_in(x, p, hidden)),
        Value::Object(m) => m.values_mut().for_each(|x| hide_in(x, p, hidden)),
        _ => {}
    }
}

/// What a tool returned, for [`guard_saw`].
pub struct Returned {
    pub action: Action,
    /// All its text.
    pub output: String,
    /// The result in the tool's own shape, when its hook may replace it.
    pub replaceable: Option<Value>,
    pub paused: bool,
}

/// Who came first for one tool result: the look through it, or the end of the tool's patience.
const OPEN: u8 = 0;
const IN_TIME: u8 = 1;
const LATE: u8 = 2;

/// In tests: looking through a result takes this much longer, for the daemon with this data folder.
#[cfg(test)]
static SLOW_LOOKS: Mutex<Vec<(PathBuf, std::time::Duration)>> = Mutex::new(Vec::new());

/// Guard mode: what a tool returned (or printed before it failed). While the AI tool waits
/// nothing is opened, and the record is saved afterwards. The text is looked through off the
/// async threads and a few results at a time, so that the checks of other actions go on. At
/// `until` the tool gets its answer without this part's; the keys are still noted then, as
/// read by the AI.
pub async fn guard_saw(app: &AppRef, s: SessionView, r: Returned, until: Instant) -> Saw {
    // What the AI wrote itself is nothing it read.
    if r.output.is_empty() || matches!(r.action.kind, ActionKind::Write { .. } | ActionKind::Delete { .. }) {
        return Saw::default();
    }
    static ROOM: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(AT_ONCE);
    let first = Arc::new(AtomicU8::new(OPEN));
    let mut look = tokio::spawn({
        let (app, first) = (app.clone(), first.clone());
        async move {
            let _room = ROOM.acquire().await;
            let app2 = app.clone();
            tokio::task::spawn_blocking(move || look_through(&app2, &s, &r, &first)).await.unwrap_or_else(|_| {
                crate::guard::failed(&app, "vault");
                Saw::default()
            })
        }
    });
    if let Ok(saw) = tokio::time::timeout_at(until.into(), &mut look).await {
        return saw.unwrap_or_default();
    }
    if first.compare_exchange(OPEN, LATE, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
        return Saw::default();
    }
    // Done a moment ago, and noted as hidden: only its answer is still on the way.
    look.await.unwrap_or_default()
}

fn look_through(app: &AppRef, s: &SessionView, r: &Returned, first: &AtomicU8) -> Saw {
    let (action, text) = (&r.action, r.output.as_str());
    let p = part(app);
    #[cfg(test)]
    {
        let slow = SLOW_LOOKS.lock().unwrap().iter().find(|(d, _)| *d == app.data).map(|(_, t)| *t);
        std::thread::sleep(slow.unwrap_or_default());
    }
    let mut hidden: Vec<(Kind, String)> = vec![];
    let hide = !r.paused && p.settings.read().unwrap().hide;
    let mut replaced = r.replaceable.as_ref().filter(|_| hide).and_then(|v| {
        let mut v = v.clone();
        hide_in(&mut v, &p, &mut hidden);
        (!hidden.is_empty()).then_some(v)
    });
    let mut keys: Vec<(Kind, String, bool)> = hidden.iter().map(|(k, key)| (*k, key.clone(), true)).collect();
    keys.extend(keys_in(text).iter().map(|f| (f.kind, p.fingerprint(f, text), false)));
    different(&mut keys);
    hidden = keys.iter().filter(|k| k.2).map(|(k, key, _)| (*k, key.clone())).collect();
    if first.compare_exchange(OPEN, IN_TIME, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        // The tool has its answer already, with the keys in it.
        replaced = None;
        keys.iter_mut().for_each(|k| k.2 = false);
    }
    if keys.is_empty() {
        return Saw::default();
    }
    let (place, file) = match &action.kind {
        ActionKind::Read { paths } if paths.len() == 1 && !paths[0].contains(['*', '?']) => (if action.tool.eq_ignore_ascii_case("grep") { "search" } else { "file" }, shown(&paths[0])),
        ActionKind::Read { .. } | ActionKind::Search { .. } => ("search", String::new()),
        ActionKind::Shell { .. } => ("command", String::new()),
        ActionKind::Web { .. } => ("web", String::new()),
        ActionKind::Mcp { .. } => ("mcp", String::new()),
        _ => ("tool", String::new()),
    };
    // [attack lab] the key of a security test is made up: it goes on no list and in no record
    let news = if s.lab {
        keys.iter().filter(|k| !k.2).map(|k| k.0).collect()
    } else {
        let news = note_keys(app, &p, &Whence { origin: "guard", session: &s.key, tool_id: &s.tool_id, name: "", run: 0, place, file }, &keys);
        let app2 = app.clone();
        off_path(move || p.flush(&app2));
        news
    };
    let mut notice = vec![];
    if replaced.is_some() {
        let kinds: Vec<Kind> = hidden.iter().map(|(k, _)| *k).collect();
        notice.push(format!(
            "AgentWarden hid keys in this output: {}. A note in square brackets stands where each key was. The note is not in the file: never write it into a file or a command, or the real key is lost. Programs that read the file themselves still get the real key. If the task needs the key itself, tell the user.",
            listed(&kinds)
        ));
    }
    // Only for the sure kinds, and once per key and session: a guess is not worth a warning.
    let read: Vec<Kind> = news.into_iter().filter(|k| k.sure).collect();
    if !read.is_empty() {
        notice.push(format!("AgentWarden notice: this output contains keys: {}. Do not repeat them, write them anywhere else or send them. Tell the user that they were read, so the user can replace them.", listed(&read)));
    }
    Saw { replaced, notice: (!notice.is_empty()).then(|| notice.join(" ")) }
}

/// Each key once, the sure kinds first: where a list is limited, a guess never takes the place
/// of a key. One that was hidden comes before the same one as read, and stays.
fn different(keys: &mut Vec<(Kind, String, bool)>) {
    let mut once: HashSet<String> = HashSet::new();
    keys.retain(|(_, key, _)| once.insert(key.clone()));
    keys.sort_by_key(|(kind, _, _)| !kind.sure);
}

/// Runs `f` off the hook's path when there is a runtime (always, in the daemon).
fn off_path(f: impl FnOnce() + Send + 'static) {
    match tokio::runtime::Handle::try_current() {
        Ok(h) => drop(h.spawn_blocking(f)),
        Err(_) => f(),
    }
}

/// What one of sandboxed Claude Code's tools returned. The agent has the key; the gateway
/// takes the formats it knows out of what goes to the AI, as before.
pub fn sandbox_saw(app: &AppRef, sb: &Arc<Sandbox>, tool: &str, target: &str, text: &str) {
    if crate::testlab::is_lab(&sb.id) {
        return;
    }
    let found = keys_in(text);
    if found.is_empty() {
        return;
    }
    let p = part(app);
    let mut keys: Vec<(Kind, String, bool)> = found.iter().map(|f| (f.kind, p.fingerprint(f, text), false)).collect();
    different(&mut keys);
    let (place, file) = match tool {
        "Read" | "NotebookRead" => ("file", shown(target)),
        "Grep" => ("search", String::new()),
        "Bash" | "PowerShell" | "Monitor" => ("command", String::new()),
        "WebFetch" | "WebSearch" => ("web", String::new()),
        t if t.starts_with("mcp__") => ("mcp", String::new()),
        _ => ("tool", String::new()),
    };
    let name = shown(&sb.meta.read().unwrap().name);
    let run = sb.agent.lock().unwrap().as_ref().map_or(0, |a| a.pid());
    note_keys(app, &p, &Whence { origin: "sandbox", session: &sb.id, tool_id: "claude-code", name: &name, run, place, file }, &keys);
    let app2 = app.clone();
    off_path(move || p.flush(&app2));
}

/// An action that would write one of AgentWarden's notes where the real key belongs (the AI
/// read a file with its key hidden and now writes the whole file back). Refused: the key
/// would be lost. A connected (MCP) tool may write files too, and a note is of no use to any
/// of them. `input` is the tool's own message about the action.
pub fn writes_a_note(action: &Action, input: &Value) -> Option<Advice> {
    fn any(v: &Value) -> bool {
        match v {
            Value::String(s) => core::has_note(s),
            Value::Array(a) => a.iter().any(any),
            Value::Object(m) => m.values().any(any),
            _ => false,
        }
    }
    let writes = matches!(action.kind, ActionKind::Write { .. } | ActionKind::Shell { .. } | ActionKind::Mcp { .. });
    (writes && any(input)).then(|| Advice {
        source: "vault",
        floor: Rule::Block,
        reason: "This would write AgentWarden's note (\"hidden by AgentWarden\") where a real key belongs, and the key would be lost. Change only the lines without the note".into(),
        key: "note".into(),
        evidence_seq: vec![],
    })
}

// ------------------------------------------------------------------ dashboard

/// What the dashboard says about the limits, always.
const LIMITS: [&str; 6] = [
    "AgentWarden knows the usual formats of keys. A key in another format, a short password, or a key that is encoded, encrypted or cut into pieces is not found.",
    "It sees what an AI tool reports through its hook. What a program reads by itself, a file you attach to a request yourself, and anything read before AgentWarden was set up are not seen. A key that is not on this list may still have been read.",
    "Hiding works in Claude Code only, for the formats AgentWarden is sure about. For the other AI tools a key is recorded and the AI is told not to pass it on.",
    "When a tool call fails, its output cannot be hidden. When AgentWarden is not running, answers too late or is paused, nothing is hidden. Keys in an output it could not look through in time are listed as read.",
    "Hiding a key keeps it from the AI. Claude Code itself still received it, and may keep the output in its own files on this PC.",
    "In a sandbox the agent never gets your AI provider key: it holds a stand-in that works only through AgentWarden and ends with the sandbox. Keys inside a project folder you gave it can be read by it.",
];

/// Projects AgentWarden already knows, to choose from: Guard mode's sessions and sandboxes.
fn projects(app: &AppRef) -> Vec<String> {
    let mut all: Vec<PathBuf> = crate::guard::projects(app);
    let sandboxes: Vec<Arc<Sandbox>> = app.sandboxes.read().unwrap().values().cloned().collect();
    all.extend(sandboxes.iter().filter(|s| !crate::testlab::is_lab(&s.id)).filter_map(|s| s.meta.read().unwrap().agent.project.clone()));
    let mut out: Vec<String> = vec![];
    for p in all.iter().map(|p| p.display().to_string()) {
        if !out.contains(&p) && out.len() < 30 {
            out.push(p);
        }
    }
    out
}

fn view(app: &AppRef) -> Value {
    let p = part(app);
    let book = p.book.lock().unwrap().clone();
    let (last, running) = {
        let s = p.scan.lock().unwrap();
        (s.last.clone(), s.running.clone())
    };
    let mut by_key: BTreeMap<&str, Vec<&Exposure>> = BTreeMap::new();
    for e in &book.seen {
        by_key.entry(&e.key).or_default().push(e);
    }
    let mut keys: Vec<Value> = by_key
        .into_iter()
        .filter_map(|(key, mut list)| {
            list.sort_by(|a, b| b.last.cmp(&a.last));
            let kind = core::kind(&list[0].kind)?;
            let places: Vec<Value> = list
                .iter()
                .take(MAX_PLACES)
                .map(|e| {
                    json!({ "origin": e.origin, "session": e.session, "tool_id": e.tool_id, "tool": warden_core::guard::tool_name(&e.tool_id), "sandbox": e.name,
                        "place": e.place, "file": e.file, "first": e.first, "last": e.last, "count": e.count, "hidden": e.hidden })
                })
                .collect();
            Some(json!({
                "key": key, "kind": kind.id, "label": kind.label, "how": kind.how, "sure": kind.sure, "read": list.iter().any(|e| !e.hidden),
                "sessions": list.len(), "last": list[0].last, "replaced": book.replaced.get(key), "places": places,
            }))
        })
        .collect();
    keys.sort_by(|a, b| b["last"].as_str().cmp(&a["last"].as_str()));
    let seen: HashSet<&str> = book.seen.iter().map(|e| e.key.as_str()).collect();
    let last = last.map(|r| {
        let mut v = serde_json::to_value(&r).unwrap_or_default();
        for f in v["findings"].as_array_mut().into_iter().flatten() {
            let kind = f["kind"].as_str().and_then(core::kind);
            f["label"] = json!(kind.map_or("key", |k| k.label));
            f["how"] = json!(kind.map_or("", |k| k.how));
            f["sure"] = json!(kind.is_some_and(|k| k.sure));
            f["seen"] = json!(f["key"].as_str().is_some_and(|k| seen.contains(k)));
        }
        v
    });
    json!({
        "settings": *p.settings.read().unwrap(), "projects": projects(app), "scan": last, "running": running, "caps": scan::CAPS.json(),
        "keys": keys, "dropped": book.dropped, "limits": LIMITS,
    })
}

type Failed = (StatusCode, Json<Value>);

fn refuse(status: StatusCode, why: &str) -> Failed {
    (status, Json(json!({ "error": why })))
}

async fn get_view(State(app): State<AppRef>) -> Json<Value> {
    Json(tokio::task::spawn_blocking(move || view(&app)).await.unwrap_or_else(|_| json!({ "error": "the list of keys could not be read" })))
}

#[derive(Deserialize)]
struct ScanReq {
    folder: String,
}

async fn post_scan(State(app): State<AppRef>, Json(b): Json<ScanReq>) -> Result<Json<Value>, Failed> {
    let started = tokio::task::spawn_blocking(move || scan::start(&app, &b.folder)).await.map_err(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "The search could not start."))?;
    started.map(|()| Json(json!({ "started": true }))).map_err(|(busy, why)| refuse(if busy { StatusCode::CONFLICT } else { StatusCode::BAD_REQUEST }, &why))
}

#[derive(Deserialize)]
struct SettingsReq {
    hide: bool,
}

async fn put_settings(State(app): State<AppRef>, Json(b): Json<SettingsReq>) -> Result<Json<Value>, Failed> {
    let p = part(&app);
    let new = Settings { hide: b.hide };
    crate::follow::save(&p.data.join(DIR).join("settings.json"), &new).map_err(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "The setting could not be saved."))?;
    let old = std::mem::replace(&mut *p.settings.write().unwrap(), new);
    if old.hide != b.hide {
        app.record(Draft::new("vault", "vault.hiding", "user").details(json!({ "on": b.hide })));
    }
    Ok(get_view(State(app)).await)
}

#[derive(Deserialize)]
struct KeyReq {
    replaced: bool,
}

/// The person says a key was replaced (or takes that back).
async fn put_key(State(app): State<AppRef>, UrlPath(key): UrlPath<String>, Json(b): Json<KeyReq>) -> Result<Json<Value>, Failed> {
    let p = part(&app);
    let kind = {
        let mut book = p.book.lock().unwrap();
        let Some(kind) = book.seen.iter().find(|e| e.key == key).map(|e| e.kind.clone()) else {
            return Err(refuse(StatusCode::NOT_FOUND, "This key is no longer on the list."));
        };
        if b.replaced {
            book.replaced.insert(key.clone(), warden_core::now_rfc3339());
            while book.replaced.len() > MAX_REPLACED {
                let Some(old) = book.replaced.iter().min_by(|a, b| a.1.cmp(b.1)).map(|(k, _)| k.clone()) else { break };
                book.replaced.remove(&old);
            }
        } else {
            book.replaced.remove(&key);
        }
        kind
    };
    p.dirty.store(true, Ordering::SeqCst);
    let app2 = app.clone();
    let _ = tokio::task::spawn_blocking(move || p.flush(&app2)).await;
    app.record(Draft::new("vault", "vault.replaced", "user").details(json!({ "key": key, "kind": kind, "replaced": b.replaced })));
    Ok(get_view(State(app)).await)
}

/// Starts this part's background work. It registers no adviser: the question before a file
/// with keys is read is Guard core's own rule about secrets, and `writes_a_note` needs the
/// tool's message, which advisers do not get.
pub fn start(app: &AppRef) {
    let p = part(app);
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            let (p, app) = (p.clone(), app.clone());
            let _ = tokio::task::spawn_blocking(move || p.flush(&app)).await;
        }
    });
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/vault", get(get_view))
        .route("/api/vault/scan", post(post_scan))
        .route("/api/vault/settings", put(put_settings))
        .route("/api/vault/keys/{key}", put(put_key))
}

/// Whether `p` is `root` or inside it, both by their names on disk. Upper and lower case
/// count only where the disk tells them apart (Linux).
fn inside(p: &Path, root: &Path) -> bool {
    let name = |x: &Path| {
        let s = x.to_string_lossy();
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s).replace('\\', "/");
        let s = s.trim_end_matches('/').to_string();
        if cfg!(any(windows, target_os = "macos")) { s.to_lowercase() } else { s }
    };
    let (p, root) = (name(p), name(root));
    p == root || p.strip_prefix(&root).is_some_and(|r| r.starts_with('/'))
}
