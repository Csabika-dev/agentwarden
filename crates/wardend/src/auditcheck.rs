//! The activity record checks itself against the fingerprints AgentWarden wrote into the
//! system's own log (Windows event log, systemd journal, macOS log), at every start and on
//! request.
//!
//! The same reading checks the record's own chain. For a long record, which is opened by its
//! end, it is the first one of this run that sees all of it (`AuditLog::rest_unread`).
//!
//! The comparison is `warden_core::auditcheck`; reading the system's log back is
//! `warden_platform::oslog`. This module runs both in the background, so a start never waits
//! for them. It also runs them when a check of the chain alone, which a page, an export or a report
//! asked for, finds the file in another state than the last comparison did ([`noticed`]), and when
//! the record had to be written again because somebody took its file away ([`tend`]). It turns what
//! they find into:
//! - `GET /api/auditcheck`: "checking", then the last result in plain sentences;
//! - a critical `auditcheck.mismatch` record and a red light, once per finding and start,
//!   until the person says "I know about this" (which is recorded, and hides nothing: the
//!   page keeps saying what is wrong);
//! - a medium `auditcheck.unclear` record and a yellow light where a harmless explanation
//!   cannot be told from the other one;
//! - what the log noticed itself, when it was opened (its head file did not fit) or later (its file
//!   was taken away), stays a finding over any number of starts, until the person knows about it
//!   or, for the first, a fingerprint shows that no entry is missing. That is recorded too, because
//!   fingerprints are dropped one day;
//! - `GET /api/auditcheck/try`: one changed character in a copy in memory, caught.
//!
//! Every place that says something about the record (the page, both exports, the incident report)
//! asks [`with_comparison`] for it, so that none calls it unchanged while the light is red.
//!
//! That the person knows about a finding is kept in no file of this part, because whoever can
//! change the record can change such a file too. It counts when the record holds their answer
//! and the system's log the fingerprint that was written together with it.
//!
//! What it holds against: someone who edits, cuts or replaces the files while AgentWarden is
//! stopped. What it does not: a program running as the user can also stop AgentWarden, or write
//! lines of its own into the system's log. That can cause a false alarm. It can also push old
//! fingerprints out, because the log drops its oldest lines when it is full, and it can imitate
//! the fingerprint of an "I know about this".
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::audit::{Check, Condition, Standing, VerifyReport};
use warden_core::auditcheck::{self as core, Anchor, Answered, Verdict};
use warden_core::event::{Draft, Severity};

use crate::api::Caller;
use crate::state::AppRef;

/// Fingerprints read back from somewhere, and a sentence when that was not all of them.
pub struct Found {
    pub anchors: Vec<Anchor>,
    pub limit: Option<String>,
    /// See `warden_platform::oslog::Read::crowded`.
    pub crowded: bool,
}

/// Where fingerprints are read from. Tests use a list in memory.
pub trait Source: Send + Sync {
    fn read(&self) -> Result<Found, String>;
}

struct SystemLog;

impl Source for SystemLog {
    fn read(&self) -> Result<Found, String> {
        // Unit tests never depend on, or look into, the log of the PC they run on.
        if cfg!(test) {
            return Err("tests do not read it".into());
        }
        let r = warden_platform::oslog::read(core::ANCHOR_PREFIX, &|l| core::parse_anchor(l, Utc::now()).is_some())?;
        let anchors = r.lines.iter().filter_map(|l| core::parse_anchor(&l.text, DateTime::from_timestamp_micros(l.at_us)?)).collect();
        Ok(Found { anchors, limit: r.limit, crowded: r.crowded })
    }
}

#[derive(Default)]
struct Now {
    started: Option<String>,
    finished: Option<String>,
    ms: u64,
    verdict: Option<Verdict>,
    error: Option<String>,
    /// The findings recorded in this run (see `name_of`).
    recorded: Vec<String>,
    /// How the file was when it was last compared, or when somebody noticed that it is not like
    /// that any more: `Check::mark`.
    mark: Option<String>,
    /// How often the record had been written again when that was last compared: `AuditLog::look`.
    back: u64,
    /// The finding that was on the light when the person clicked "Mark as seen". In this run
    /// only, and by what was found, not by a record's number: a record that became shorter
    /// uses the same numbers again.
    seen: Option<String>,
    /// What was dealt with in this run: the person said so, or a fingerprint explains it.
    answered: Vec<Answered>,
}

/// Which finding a result is, or `None` when nothing was found.
fn name_of(v: &Verdict) -> Option<String> {
    matches!(v.state, core::State::Mismatch | core::State::Unclear).then(|| v.key.clone().or(v.kind.map(str::to_string)).unwrap_or_default())
}

impl Now {
    /// Whether the person said, now or in an earlier run, that they know about this finding.
    fn knows(&self, v: &Verdict, name: &str) -> bool {
        v.known.is_some() || self.answered.iter().any(|a| a.person && a.key == name)
    }

    /// What the last check found, unless the person said that they know about it.
    fn open(&self) -> Option<(&Verdict, String)> {
        let v = self.verdict.as_ref()?;
        name_of(v).filter(|n| !self.knows(v, n)).map(|n| (v, n))
    }
}

struct Part {
    /// This record's names in the system's log.
    names: Mutex<Vec<String>>,
    /// When the daemon started, as far as this part is concerned.
    since: DateTime<Utc>,
    source: RwLock<Arc<dyn Source>>,
    busy: AtomicBool,
    /// Asked for while one was running, which may have missed the reason: once more after it.
    again: AtomicBool,
    now: Mutex<Now>,
}

fn all() -> &'static Mutex<HashMap<PathBuf, Arc<Part>>> {
    static ALL: OnceLock<Mutex<HashMap<PathBuf, Arc<Part>>>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

/// One per data folder: exactly one in a daemon, several in a test run.
fn part(app: &AppRef) -> Arc<Part> {
    all().lock().unwrap().entry(app.data.clone()).or_insert_with(|| Arc::new(Part {
        names: Mutex::new(vec![core::log_id(&app.data)]), since: Utc::now(), source: RwLock::new(Arc::new(SystemLog)),
        busy: AtomicBool::new(false), again: AtomicBool::new(false), now: Mutex::default(),
    })).clone()
}

/// The part of this data folder, if it was asked for anything yet.
fn there(app: &AppRef) -> Option<Arc<Part>> {
    all().lock().unwrap().get(&app.data).cloned()
}

/// Starts this part's background work: the check of this start. `given` is the data folder as
/// it was named on the command line: with a link on the way, `app.data` is another path, and
/// fingerprints under either name are this record's.
pub fn start(app: &AppRef, given: &Path) {
    if let Some(name) = std::path::absolute(given).ok().map(|g| core::log_id(&g)) {
        let p = part(app);
        let mut names = p.names.lock().unwrap();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    begin(app, true);
}

/// Begins a check on a thread of its own, unless one is running.
fn begin(app: &AppRef, at_start: bool) {
    let p = part(app);
    if p.busy.swap(true, Ordering::SeqCst) {
        return;
    }
    p.again.store(false, Ordering::SeqCst);
    p.now.lock().unwrap().started = Some(warden_core::now_rfc3339());
    let (app, q) = (app.clone(), p.clone());
    let spawned = std::thread::Builder::new().name("record-check".into()).spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&app, &q, at_start)));
        {
            let mut n = q.now.lock().unwrap_or_else(|e| e.into_inner());
            if r.is_err() {
                n.verdict = None;
                n.error = Some("The check broke off because of a fault in AgentWarden, so the record was not checked.".into());
            }
            n.finished = Some(warden_core::now_rfc3339());
        }
        q.busy.store(false, Ordering::SeqCst);
        if q.again.load(Ordering::SeqCst) {
            begin(&app, false);
        }
    });
    if spawned.is_err() {
        p.now.lock().unwrap().error = Some("The check could not be started.".into());
        p.busy.store(false, Ordering::SeqCst);
    }
}

/// Begins a check for a reason that one already running may not have seen.
fn begin_anew(app: &AppRef) {
    part(app).again.store(true, Ordering::SeqCst);
    begin(app, false);
}

/// A check of the chain has read the file. If it is damaged in a way that the last comparison did
/// not know, or not any more, that is compared now, once: only the comparison writes a finding
/// down and turns the light on and off. What needs no comparison is not in the mark: records that
/// wait for the disk, and what the start found.
fn noticed(app: &AppRef, c: &Check) {
    written_again(app);
    let Some(p) = there(app) else { return };
    {
        let mut n = p.now.lock().unwrap();
        // The one that belongs to the start is still to come.
        let as_known = n.mark.as_ref().map_or(c.mark.is_empty(), |m| *m == c.mark);
        if as_known {
            return;
        }
        n.mark = Some(c.mark.clone());
    }
    begin_anew(app);
}

/// Every few seconds, because perhaps no page is open whose checks would find it: whether the
/// record's files are still where they belong, and whether somebody emptied or cut the record.
/// The rest of the checks reads the file, so that is for whoever asks.
pub fn tend(app: &AppRef) {
    written_again(app);
    if app.audit.cut_short() {
        noticed(app, &app.audit.check());
    }
}

/// Where a file was taken away, the log has written it again and recorded that. The comparison
/// tells the person.
fn written_again(app: &AppRef) {
    let back = app.audit.look();
    let Some(p) = there(app) else { return };
    let before = std::mem::replace(&mut p.now.lock().unwrap().back, back);
    if before != back {
        begin_anew(app);
    }
}

fn run(app: &AppRef, p: &Part, at_start: bool) {
    let t = std::time::Instant::now();
    let source = p.source.read().unwrap().clone();
    // The fingerprints first and the record after them: a fingerprint is never newer than the
    // part of the record that is compared.
    let (found, unreadable) = match source.read() {
        Ok(f) => (f, None),
        Err(why) => (Found { anchors: vec![], limit: None, crowded: false }, Some(why)),
    };
    let mut seen = core::Reading::new(&found.anchors);
    let (own, snap, read) = app.audit.check_full_with(|l| seen.see(l));
    let path = app.audit.path();
    let names = p.names.lock().unwrap().clone();
    let answered = p.now.lock().unwrap().answered.clone();
    let input = core::Input {
        path,
        len: snap.len,
        head: Some((snap.seq, snap.hash.clone())),
        pending: snap.pending,
        anchors: &found.anchors,
        logs: &names,
        source: warden_platform::oslog::name(),
        unreadable: unreadable.as_deref(),
        limit: found.limit.as_deref(),
        crowded: found.crowded,
        empty_hint: warden_platform::oslog::empty_hint(),
        older_files: older_files(&app.data, path),
        started: Some(p.since),
        found: snap.found.as_ref(),
        answered: &answered,
        now: Utc::now(),
    };
    let v = core::verdict(&input, seen, &read);
    let ms = t.elapsed().as_millis() as u64;
    let name = name_of(&v);
    let (known, already) = {
        let n = p.now.lock().unwrap();
        name.as_ref().map_or((false, false), |name| (n.knows(&v, name), n.recorded.contains(name)))
    };
    let mut details = json!({
        "sentence": v.sentence, "state": v.state, "kind": v.kind, "from_seq": v.from_seq, "to_seq": v.to_seq, "records": v.records,
        "fingerprints_matched": v.matched, "fingerprints_mismatched": v.mismatched, "back_to": v.back_to, "known": known, "known_at": v.known,
        "at": if at_start { "start" } else { "request" }, "ms": ms,
    });
    if !v.explained.is_empty() {
        details["settled"] = json!(v.explained);
    }
    let found = name.is_some() && !known && !already;
    let entry = if found {
        let (action, severity) = if v.state == core::State::Mismatch { ("auditcheck.mismatch", Severity::Critical) } else { ("auditcheck.unclear", Severity::Medium) };
        Some(Draft::new("auditcheck", action, "daemon").severity(severity).result("error"))
    } else if at_start || !v.explained.is_empty() {
        // A finding the person knows about is still said at every start, and not in passing.
        let severity = match known {
            // A broken chain makes the entry of the start itself critical (see `main`). For a
            // record that nobody had read yet at that moment, this one stands in for it.
            true if app.audit.rest_unread() && !own.report.ok => Severity::Critical,
            true => Severity::Medium,
            false => Severity::Info,
        };
        Some(Draft::new("auditcheck", "auditcheck.checked", "daemon").severity(severity))
    } else {
        None
    };
    if let Some(d) = entry.map(|d| d.details(details)) {
        let ev = app.record(d);
        // What a fingerprint explained is an answer, and counts like one: with its own.
        if !v.explained.is_empty() {
            app.audit.anchor_of(&ev, core::KNOWN);
        }
    }
    app.audit.settle(&v.closed);
    let mut n = p.now.lock().unwrap();
    n.answered.extend(v.explained.iter().map(|k| Answered { key: k.clone(), at: Utc::now(), person: false }));
    if found {
        n.recorded.extend(name);
    }
    n.mark = Some(own.mark);
    n.ms = ms;
    n.error = None;
    n.verdict = Some(v);
}

/// The folders of `<data>` that hold the parts' own small files. (Not the sandboxes, whose
/// copies of other people's files keep their old times.)
const OWN: [&str; 15] = ["anomaly", "audit", "chain", "decoy", "guard", "jobs", "logs", "memory", "netwatch", "publish", "review", "secrets", "taskplan", "trust", "vault"];

/// Whether AgentWarden's own files say that this folder was in use well before the record
/// begins: then the record alone was deleted, not the whole folder.
fn older_files(data: &Path, log: &Path) -> bool {
    use std::io::{BufRead, Read};
    let first = std::fs::File::open(log).ok().and_then(|f| {
        let mut l = String::new();
        std::io::BufReader::new(f.take(1 << 20)).read_line(&mut l).ok()?;
        let v: Value = serde_json::from_str(&l).ok()?;
        DateTime::parse_from_rfc3339(v["ts"].as_str()?).ok()
    });
    // Nothing can be older than a record that does not say when it begins: assume the worse.
    let Some(begins) = first else { return true };
    let limit = std::time::SystemTime::from(begins) - std::time::Duration::from_secs(600);
    let old = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten().take(500).any(|e| e.metadata().is_ok_and(|m| m.is_file() && m.modified().is_ok_and(|t| t < limit)));
    old(data.to_path_buf()) || OWN.iter().any(|d| old(data.join(d)))
}

/// What turns the light red (a mismatch) or yellow (unclear), until the person knows about it
/// or has marked it as seen. The next start says it again.
pub fn light(app: &AppRef) -> Option<(&'static str, String)> {
    let p = there(app)?;
    let n = p.now.lock().unwrap();
    let (v, _) = n.open().filter(|(_, name)| n.seen.as_ref() != Some(name))?;
    Some(match v.state {
        core::State::Mismatch if v.put_back() => ("red", v.sentence.clone()),
        core::State::Mismatch if v.gap() => ("red", format!("The activity record is not complete. {}", v.sentence)),
        core::State::Mismatch => ("red", format!("The activity record is not what AgentWarden wrote. {}", v.sentence)),
        _ => ("yellow", format!("The activity record needs a look. {}", v.sentence)),
    })
}

/// The record's state for the page, without reading anything: what its own chain says, and what
/// the comparison knows beyond that. Also when the person knows about it.
pub fn standing(app: &AppRef) -> Standing {
    let mut s = app.audit.standing();
    let Some(p) = there(app) else { return s };
    let n = p.now.lock().unwrap();
    let v = n.verdict.as_ref();
    s.known = v.is_some_and(|v| name_of(v).is_some()) && n.open().is_none();
    let gap = v.is_some_and(|v| (s.known && v.gap()) || !v.past.is_empty());
    s.state = match (s.state, v.map(|v| v.state)) {
        (Condition::Changed, _) if !s.only_from_start => Condition::Changed,
        (_, Some(core::State::Mismatch)) if gap && s.known && v.is_some_and(Verdict::gap) => Condition::Gap,
        // The entries are what they were.
        (_, Some(core::State::Mismatch)) if v.is_some_and(Verdict::put_back) => Condition::Unclear,
        (_, Some(core::State::Mismatch)) => Condition::Changed,
        (_, Some(core::State::Unclear)) => Condition::Unclear,
        // Nothing is claimed before the first comparison of this start is finished.
        (_, None) if n.error.is_none() => Condition::Checking,
        (Condition::Intact, None | Some(core::State::Unconfirmed)) if !app.audit.begun_here() => Condition::Unconfirmed,
        (Condition::Intact, Some(_)) if gap => Condition::Gap,
        (chain, _) => chain,
    };
    s
}

// ---------------------------------------------------------------- what a report says

/// What AgentWarden calls its record in a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Called {
    Unchanged,
    /// The comparison of this start is not finished.
    NotComparedYet,
    /// It fits by itself, but there is nothing outside to compare it with.
    NotConfirmed,
    /// Something does not fit that can have a harmless reason.
    NeedsALook,
    Changed,
    /// Entries are missing, or do not reach the disk.
    NotComplete,
}

impl Called {
    /// As in "Activity record: unchanged."
    pub fn words(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::NotComparedYet => "not compared yet",
            Self::NotConfirmed => "not confirmed",
            Self::NeedsALook => "needs a look",
            Self::Changed => "changed or damaged",
            Self::NotComplete => "not complete",
        }
    }

    /// ok | warning | danger, as in an incident report.
    pub fn tone(self) -> &'static str {
        match self {
            Self::Unchanged => "ok",
            Self::Changed | Self::NotComplete => "danger",
            _ => "warning",
        }
    }
}

/// A check of the record together with what the comparison with the fingerprints outside knows.
#[derive(Debug, Clone, Serialize)]
pub struct Told {
    /// `ok` only when neither of the two found anything.
    #[serde(flatten)]
    pub report: VerifyReport,
    /// The entries fit each other up to the last one, whatever the comparison found. `records` and
    /// `head_hash` are then the record's end, and `warden-verify` holds an export against them.
    pub fits: bool,
    pub state: Called,
    /// The same for a person, in a sentence or two. It ends up in files that are read later.
    pub says: String,
}

/// "Dec 20, 2026, 16:20".
fn date(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%b %-d, %Y, %H:%M").to_string()
}

/// What to say about the record after a check of its own chain. That alone does not know about
/// entries that were removed while the daemon was stopped; the comparison does.
pub fn with_comparison(app: &AppRef, mut r: VerifyReport) -> Told {
    let source = warden_platform::oslog::name();
    let (verdict, broke_off, known) = there(app).map_or((None, false, false), |p| {
        let n = p.now.lock().unwrap();
        (n.verdict.clone(), n.error.is_some(), n.verdict.is_some() && n.open().is_none())
    });
    let now = !r.ok && !r.only_from_start();
    let at_start = r.only_from_start().then(|| r.reason.take().unwrap_or_default());
    // What the start found is what the comparison was made for: its answer counts.
    if at_start.is_some() && verdict.is_some() {
        r.ok = true;
    }
    let h = app.audit.write_health();
    let behind = h.failing_since.is_some() || h.pending > 0 || h.dropped > 0;
    let all = match r.records {
        1 => "The one entry fits".to_string(),
        n => format!("All {n} entries fit together"),
    };
    let unsure = "So AgentWarden cannot say whether entries were changed or removed while it was stopped.";
    let (state, says) = match verdict {
        Some(v) if (v.state == core::State::Mismatch && !(now && v.put_back())) || (v.state == core::State::Unclear && !now) => {
            if !now {
                (r.ok, r.first_bad_seq, r.reason) = (false, v.from_seq, Some(v.sentence.clone()));
            }
            let state = match v.state {
                core::State::Mismatch if v.put_back() => Called::NeedsALook,
                core::State::Mismatch if v.gap() => Called::NotComplete,
                core::State::Mismatch => Called::Changed,
                _ => Called::NeedsALook,
            };
            (state, if known { format!("{} It was marked as known here.", v.sentence) } else { v.sentence })
        }
        _ if now && behind => (Called::NotComplete, format!("New entries do not reach the disk{}. Those that are not written yet are lost when AgentWarden stops.", h.last_error.map(|e| format!(" ({e})")).unwrap_or_default())),
        _ if r.head_unwritable().is_some() => (Called::NeedsALook, format!(
            "{all} and none is missing, but AgentWarden cannot write the small file that remembers where the record ends ({}).", r.head_unwritable().unwrap_or_default())),
        _ if now => (Called::Changed, match (r.first_bad_seq, &r.reason) {
            (Some(n), _) => format!("Something is wrong from entry #{n} on: entries were changed, removed, added or moved."),
            (None, why) => format!("It is not as AgentWarden left it{}.", why.as_ref().map(|w| format!(" ({w})")).unwrap_or_default()),
        }),
        None if at_start.is_some() => {
            r.reason = at_start;
            (Called::NeedsALook, format!("When AgentWarden started, its end did not fit what AgentWarden had noted about it. {}", if broke_off {
                format!("The comparison with the fingerprints in {source} broke off because of a fault in AgentWarden.")
            } else {
                format!("It has not been compared yet with the fingerprints in {source}. Try again in a moment.")
            }))
        }
        None if broke_off => (Called::NotConfirmed, format!("{all}, but the comparison with the fingerprints in {source} broke off because of a fault in AgentWarden. {unsure}")),
        None => (Called::NotComparedYet, format!("{all}, but they have not been compared yet with the fingerprints in {source}. {unsure} Try again in a moment.")),
        Some(v) => {
            let (state, says) = if v.state == core::State::Unconfirmed && !app.audit.begun_here() {
                (Called::NotConfirmed, format!("{} {unsure}", v.sentence))
            } else {
                (Called::Unchanged, match (v.back_to.as_deref().and_then(|t| DateTime::parse_from_rfc3339(t).ok()), v.begins) {
                    (Some(t), _) => format!("{all} and match the fingerprints that AgentWarden keeps in {source}, back to {}.", date(t.to_utc())),
                    (None, Some(t)) => format!("{all}. The record begins on {}.", date(t)),
                    (None, None) => format!("{all}."),
                })
            };
            // What the person knows about is no alarm any more, but it is still true.
            match v.past.iter().rev().max_by_key(|p| (p.certain(), !p.put_back())) {
                None => (state, says),
                Some(p) => {
                    if p.certain() {
                        (r.ok, r.reason) = (false, Some(p.sentence.clone()));
                    }
                    let more = if v.past.len() > 1 { format!(" Something like that was found {} times in all.", v.past.len()) } else { String::new() };
                    let told = format!("{} It was marked as known here.{more}", p.sentence);
                    match p.certain() {
                        // No entry was missing at any time.
                        _ if p.put_back() => (state, format!("{says} {told}")),
                        _ if p.gap() => (Called::NotComplete, format!("{told} Apart from that: {says}")),
                        true => (Called::Changed, format!("{told} Apart from that: {says}")),
                        false => (Called::NotConfirmed, format!("{told} Apart from that: {says}")),
                    }
                }
            }
        }
    };
    Told { report: r, fits: !now, state, says }
}

/// How long a report waits for a comparison that is under way. Longer than it takes for a
/// record of a usual length.
const PATIENCE: std::time::Duration = std::time::Duration::from_millis(if cfg!(test) { 300 } else { 5000 });

/// Reads and checks the whole record for a person, an export or a report. Blocking.
pub fn full(app: &AppRef) -> (Told, Check) {
    let c = app.audit.check_full();
    noticed(app, &c);
    if let Some(p) = there(app) {
        let t = std::time::Instant::now();
        while (p.busy.load(Ordering::SeqCst) || p.again.load(Ordering::SeqCst)) && t.elapsed() < PATIENCE {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    (with_comparison(app, c.report.clone()), c)
}

/// The check that is repeated while a page is open: mostly reads only what was added. Blocking.
pub fn quick(app: &AppRef) -> (Told, Check) {
    let c = app.audit.check();
    noticed(app, &c);
    (with_comparison(app, c.report.clone()), c)
}

/// "Mark as seen": what was found so far is off the light until the next start.
pub fn seen(app: &AppRef) {
    let Some(p) = there(app) else { return };
    let mut n = p.now.lock().unwrap();
    n.seen = n.verdict.as_ref().and_then(name_of);
}

fn view(app: &AppRef) -> Value {
    let p = part(app);
    // Read before the result: "done" is never said about an older one.
    let checking = p.busy.load(Ordering::SeqCst);
    let program = std::env::current_exe().ok().map(|e| e.with_file_name(format!("warden-verify{}", std::env::consts::EXE_SUFFIX))).filter(|f| f.is_file());
    let n = p.now.lock().unwrap();
    let open = n.open().map(|(_, name)| name);
    let known = open.is_none() && n.verdict.as_ref().and_then(name_of).is_some();
    json!({
        "phase": if checking { "checking" } else if n.finished.is_some() || n.error.is_some() { "done" } else { "not_started" },
        "started": n.started, "finished": n.finished, "ms": n.ms, "error": n.error, "verdict": n.verdict,
        "known": known, "seen": open.is_some() && n.seen == open, "source": warden_platform::oslog::name(), "program": program,
    })
}

async fn show(State(app): State<AppRef>) -> Json<Value> {
    Json(view(&app))
}

async fn check_now(State(app): State<AppRef>) -> Json<Value> {
    begin(&app, false);
    Json(view(&app))
}

fn refuse(st: StatusCode, why: String) -> Response {
    (st, Json(json!({ "error": why }))).into_response()
}

#[derive(Deserialize)]
struct KnownReq {
    key: String,
}

/// "I know about this": the same finding raises no alarm any more. Another change does.
async fn known(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(q): Json<KnownReq>) -> Response {
    let p = part(&app);
    let answer = {
        let mut n = p.now.lock().unwrap();
        // Only what was found, and only what can be known once and for all (it has a key).
        let found = n.verdict.as_ref().filter(|v| name_of(v).is_some() && v.key.as_deref() == Some(q.key.as_str())).map(|v| (v.sentence.clone(), v.also.clone()));
        let Some((sentence, also)) = found else {
            drop(n);
            return refuse(StatusCode::CONFLICT, "The result has changed since this page was loaded. Have a look at it again.".into());
        };
        let new = n.open().is_some();
        if new {
            let at = Utc::now();
            n.answered.extend(also.iter().chain([&q.key]).map(|key| Answered { key: key.clone(), at, person: true }));
        }
        new.then_some((sentence, also))
    };
    if let Some((sentence, also)) = answer {
        // The answer and its fingerprint outside the data folder: later starts need both.
        let mut details = json!({ "sentence": sentence, "key": q.key });
        if !also.is_empty() {
            details["also"] = json!(also);
        }
        app.audit.record_anchored(crate::decoy::scrub(Draft::new("auditcheck", core::KNOWN_ACTION, c.actor).severity(Severity::Medium).details(details)), core::KNOWN);
        // What there is to say about the record apart from that, or what this one had hidden.
        begin_anew(&app);
    }
    Json(view(&app)).into_response()
}

async fn try_it(State(app): State<AppRef>) -> Response {
    match tokio::task::spawn_blocking(move || core::try_change(app.audit.path(), app.audit.snapshot().len)).await {
        Ok(Ok(Some(t))) => Json(json!(t)).into_response(),
        Ok(Ok(None)) => refuse(StatusCode::CONFLICT, "The end of the record cannot be read, so there is nothing to try this on.".into()),
        Ok(Err(e)) => refuse(StatusCode::INTERNAL_SERVER_ERROR, format!("The record could not be read: {e}")),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "The trial broke off because of a fault in AgentWarden.".into()),
    }
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/auditcheck", get(show))
        .route("/api/auditcheck/try", get(try_it))
        .route("/api/auditcheck/check", post(check_now))
        .route("/api/auditcheck/known", post(known))
}

#[cfg(test)]
mod tests;
