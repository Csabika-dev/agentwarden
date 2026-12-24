//! Append-only JSON-lines audit log. Each record carries `prev_hash` and
//! `hash = sha256(body)`, where `body` is the record serialized (struct field
//! order) without its `hash` field. The line on disk is exactly `body` with
//! `,"hash":"<hex>"` inserted before the closing brace, so verification hashes
//! the bytes that were written and never depends on a JSON parse/print
//! round-trip (floats).
//!
//! Editing, inserting, deleting or reordering any line breaks the chain from
//! that point on. Removing records from the *end* of the file is caught by
//! comparing the file with the head the daemon holds in memory and with the
//! head file (`audit.head`, rewritten on every record). Deleting the head file
//! is reported as a Critical integrity problem when the log was written by a
//! version that keeps one.
//!
//! What must not look like that: a daemon that is killed. Every record is
//! written before the head file names it, with one write each, so whenever the
//! process ends the head file names the last record or the one before. The head
//! file is never empty and never short: it is overwritten in place, and a new
//! one gets its name only when its content is on the disk. When opening the log
//! finds that the two do not fit, that is the first thing written into the log,
//! before the head file is touched: ended in between, the next start finds the
//! same again. A power cut is different, because nothing here waits for the
//! disk: records can be lost then although the head file names them, and that
//! is said, with this explanation too (`crate::auditcheck`).
//!
//! While the daemon runs, a log whose file was deleted, moved or replaced would
//! go on taking records into a file without a name, and all of them would be
//! gone with the daemon. On Windows the two files are opened so that the system
//! refuses that ([`AuditLog::open_held`]). Elsewhere one look at the name before
//! every record notices it: the log is written again from the file that is still
//! open, another one in its place is kept under another name, and a critical
//! record says what happened.
//!
//! Opening a long log reads only its newest records, when they fit together and
//! end with the record that the head file names. The rest is then unread
//! ([`AuditLog::rest_unread`]) until somebody checks it, and nothing calls the
//! record intact before that. Anything that does not fit is read from the
//! first record to the last before a new one is written.
//!
//! A check never holds back new records: what it compares with is copied under
//! the lock, and the file is read without it ([`AuditLog::check_full`]). Up to
//! where the file was found to fit, a repeated check ([`AuditLog::check`])
//! reads it again only now and then, and otherwise only what was added.
//!
//! Limits: the chain is not keyed and the head file lives next to the log, so
//! someone who can write the data directory while the daemon is stopped can
//! still replace both files with a consistent forgery (or delete both, which
//! looks like a first start). Only a copy of the head kept outside the data
//! directory can catch that: the log hands its head to an [`AuditNotifier`]
//! (at start, every [`ANCHOR_EVERY`] records or [`ANCHOR_INTERVAL`], and on
//! [`AuditLog::anchor_now`]) for the daemon to write to the OS log, together
//! with the events the log records about itself (write failures, repairs,
//! head mismatches). `crate::auditcheck` compares those anchors with the log.
use crate::event::{Draft, Event, Severity};
use anyhow::Result;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Records kept in memory. Older ones are read from the file when somebody asks for them.
const RECENT_CAP: usize = 10_000;
/// How many records back a [`Filter`] looks unless it asks for all of them. The parts that
/// follow the log build on it: one that was away for longer reports a gap, instead of
/// replaying months of records.
const REACH: u64 = 50_000;
/// A repeated check reads the whole file again when the last such reading is older than this...
const FULL_AFTER: Duration = Duration::from_secs(300);
/// ...and than this many times what it took: a huge log must not keep the PC busy.
const FULL_SHARE: u32 = 300;
/// How old the state may be that a status display shows (see [`AuditLog::check_due`]).
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// Records kept in memory while the disk refuses writes. Past this, new
/// records are dropped from the file (still chained in memory) and counted.
const PENDING_CAP: usize = 100_000;
/// Hand the head to the notifier after this many records...
pub const ANCHOR_EVERY: u64 = 1000;
/// ...or when a record is written this long after the last anchor.
pub const ANCHOR_INTERVAL: Duration = Duration::from_secs(600);
/// Notices kept for a notifier that has not been set yet.
const OUTBOX_CAP: usize = 1000;
/// How long to wait before a file that could not be made is tried again, and before a log that was
/// taken away is written once more: a program that does so all the time must not keep the PC busy.
const AGAIN: Duration = Duration::from_secs(10);
/// How long the start waits for a program that has the head file open and lets nobody read it.
const PATIENCE: Duration = Duration::from_secs(8);

/// Receives what the audit log cannot keep safe on its own: the events it
/// records about itself (they do not pass through the daemon's own record
/// path) and copies of its head, so the daemon can write them somewhere the
/// data directory's owner cannot rewrite, such as the Windows event log.
/// Called outside the log's lock; it may call back into the log.
pub trait AuditNotifier: Send + Sync {
    /// An event in category "audit" that the log recorded about itself:
    /// audit.write_failed (Critical), audit.write_recovered (High),
    /// audit.recovered (High), audit.head_mismatch (Critical/High),
    /// audit.head_missing (Critical: the head file was deleted),
    /// audit.file_replaced (Critical: deleted, moved or replaced while it was open here).
    fn internal_event(&self, ev: &Event);
    /// The log's head (last seq and its hash). `reason` is "start",
    /// "periodic" or whatever was passed to `anchor_now` (e.g. "shutdown").
    fn anchor(&self, seq: u64, head_hash: &str, reason: &str);
}

enum Notice {
    Event(Event),
    /// `keep`: no later anchor may take its place while it waits.
    Anchor { seq: u64, hash: String, reason: String, keep: bool },
}

pub struct AuditLog {
    path: PathBuf,
    head_path: PathBuf,
    os: String,
    inner: Mutex<Inner>,
    tx: broadcast::Sender<Event>,
    notifier: Mutex<Option<Arc<dyn AuditNotifier>>>,
    /// Held while notices are handed to the notifier, so they arrive in order.
    delivering: Mutex<()>,
    limits: Limits,
    /// The files are opened so that nobody else can take them away.
    hold: bool,
    /// Held while a log that was taken away is written again.
    bringing: Mutex<()>,
    opened: Instant,
    rest_unread: bool,
    begun_here: bool,
    /// Held while the file is checked: one reader at a time. Never together with `inner` for
    /// longer than it takes to copy a few values.
    turn: Mutex<()>,
    checks: Mutex<Checks>,
}

/// The sizes above, smaller in tests.
#[derive(Clone, Copy)]
struct Limits {
    recent: usize,
    reach: u64,
    full_after: Duration,
    again: Duration,
    patience: Duration,
}

const LIMITS: Limits = Limits { recent: RECENT_CAP, reach: REACH, full_after: FULL_AFTER, again: AGAIN, patience: PATIENCE };

/// One of the log's files, open for as long as the daemon runs.
struct Opened {
    file: File,
    /// The system lets nobody delete, move or replace it meanwhile.
    held: bool,
    /// What tells it from any other file: its device, and its number there. `None`: nothing does.
    #[cfg(unix)]
    id: Option<(u64, u64)>,
}

#[cfg(unix)]
fn id_of(m: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

impl Opened {
    fn new(o: &OpenOptions, path: &Path, hold: bool) -> std::io::Result<Self> {
        #[cfg(windows)]
        if hold {
            use std::os::windows::fs::OpenOptionsExt;
            // Others may read and write it, as backups and virus scanners do (FILE_SHARE_READ,
            // FILE_SHARE_WRITE), but not delete it, and that covers moving and replacing.
            let mut o = o.clone();
            o.share_mode(1 | 2);
            // Refused (ERROR_SHARING_VIOLATION) while somebody has it open to do just that.
            for _ in 0..20 {
                match o.open(path) {
                    Err(e) if e.raw_os_error() == Some(32) => std::thread::sleep(Duration::from_millis(50)),
                    r => return r.map(|file| Self { file, held: true }),
                }
            }
        }
        // A log that somebody could take away is still better than no daemon.
        let _ = hold;
        let file = o.open(path)?;
        // Some network file systems give one file several numbers: then only a missing one counts.
        #[cfg(unix)]
        let id = file.metadata().ok().map(|m| id_of(&m)).filter(|id| std::fs::metadata(path).is_ok_and(|m| id_of(&m) == *id));
        Ok(Self {
            file,
            held: false,
            #[cfg(unix)]
            id,
        })
    }

    /// Whether its name leads to nothing any more, or to another file.
    fn gone(&self, path: &Path) -> bool {
        if self.held {
            return false;
        }
        match std::fs::metadata(path) {
            #[cfg(unix)]
            Ok(m) => self.id.is_some_and(|id| id != id_of(&m)),
            #[cfg(not(unix))]
            Ok(_) => false,
            Err(e) => matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory),
        }
    }
}

/// Copies a file that has no name any more, as far as it is still there. How long the copy is.
fn copy_open(mut old: &File, to: &Path) -> std::io::Result<u64> {
    if let Some(dir) = to.parent() {
        let mut d = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut d, 0o700);
        d.recursive(true).create(dir)?;
    }
    let _ = std::fs::remove_file(to);
    step();
    let mut new = OpenOptions::new().read(true).write(true).create_new(true).open(to)?;
    old.seek(SeekFrom::Start(0))?;
    let mut n = std::io::copy(&mut old, &mut new)?;
    if n > 0 {
        // What follows must not be added to half a line, in case somebody cut it as well.
        let mut last = [0];
        new.seek(SeekFrom::End(-1))?;
        new.read_exact(&mut last)?;
        if last != *b"\n" {
            new.write_all(b"\n")?;
            n += 1;
        }
    }
    new.set_permissions(old.metadata()?.permissions())?;
    new.sync_all()?;
    Ok(n)
}

/// Another file that lies where one of the log's belongs is not ours to delete: its new name.
fn set_aside(path: &Path) -> std::io::Result<Option<String>> {
    if std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = format!("{name}.replaced-{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ"), crate::short_id());
    step();
    std::fs::rename(path, path.with_file_name(&name))?;
    Ok(Some(name))
}

/// What the checks of the file have found in this run.
#[derive(Default)]
struct Checks {
    seen: Seen,
    /// The last time that the whole file was read.
    full: Option<Full>,
    last: Option<Check>,
    ended: Option<Instant>,
}

struct Full {
    began: Instant,
    took: Duration,
    check: Check,
}

/// How far the file is known to fit.
#[derive(Default, Clone)]
enum Seen {
    /// Not read yet, or not to be relied on: what was wrong may be over at the next look.
    #[default]
    Nothing,
    /// Every link up to here: the length, and the number and hash of the last record in it.
    UpTo { len: u64, seq: u64, hash: String },
    /// It does not fit. Nothing that is added later can make that good.
    Broken,
}

struct Inner {
    /// The last line of the file is an incomplete record that could not be
    /// removed yet; nothing is appended until it is.
    tail_dirty: bool,
    /// Notices waiting for the notifier, oldest first.
    outbox: VecDeque<Notice>,
    anchored_seq: u64,
    anchored_at: Instant,
    file: Opened,
    head_file: Option<Opened>,
    /// The name of `file` does not lead to it any more. Records wait in `pending` until it has
    /// been written again.
    lost: bool,
    /// When that was last tried, for one of the two files, and how often it was done in this run.
    brought_back: Option<Instant>,
    back: u64,
    last_hash: String,
    seq: u64,
    recent: VecDeque<Event>,
    /// File length after the last record that was written completely.
    good_len: u64,
    /// Serialized records (with '\n') not yet on disk, oldest first.
    pending: VecDeque<Vec<u8>>,
    /// Records that could not even be queued (PENDING_CAP reached).
    dropped: u64,
    degraded: Option<Degraded>,
    /// The record about what opening the log found (head file mismatch), until it is settled.
    found: Option<Event>,
    /// The head file on the disk is longer or shorter than what is written over it.
    head_uneven: bool,
    /// When a head file could last not be made.
    head_failed: Option<Instant>,
    /// Why it could last not be written. None: it could.
    head_error: Option<String>,
    /// The daemon has said its last word: whatever still follows gets a fingerprint of its own,
    /// so that the last one always names the last record.
    closing: bool,
}

impl Inner {
    fn startup_problem(&self) -> Option<String> {
        self.found.as_ref().map(|e| e.details["problem"].as_str().unwrap_or("the log does not end where it did").to_string())
    }
}

struct Degraded {
    since: String,
    first_seq: u64,
    error: String,
}

#[derive(Debug, Default, Clone, serde::Deserialize)]
pub struct Filter {
    pub q: Option<String>,
    pub category: Option<String>,
    pub sandbox: Option<String>,
    pub min_severity: Option<String>,
    pub since_seq: Option<u64>,
    pub before_seq: Option<u64>,
    pub limit: Option<usize>,
    /// Look at every record there is, not only at the newest 50,000.
    pub all: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub records: u64,
    pub first_bad_seq: Option<u64>,
    pub reason: Option<String>,
    pub head_hash: String,
}

/// How the reason begins that only repeats what opening the log found. Nothing else is wrong then.
const FROM_START: &str = "problem found when the daemon started: ";
/// The same for a log that is whole and on the disk, when only its head file cannot be written.
const NO_HEAD: &str = "the audit head file cannot be written: ";

impl VerifyReport {
    /// Whether everything fits now, and all that is wrong is what opening the log found.
    pub fn only_from_start(&self) -> bool {
        !self.ok && self.reason.as_ref().is_some_and(|r| r.starts_with(FROM_START))
    }

    /// Why the head file cannot be written, when that is all that is wrong: every record fits, and
    /// is on the disk.
    pub fn head_unwritable(&self) -> Option<&str> {
        self.reason.as_deref().filter(|_| !self.ok)?.strip_prefix(NO_HEAD)
    }
}

/// What a check of the file found, and how much of the file was read for it.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    #[serde(flatten)]
    pub report: VerifyReport,
    /// The whole file was read for this answer. Otherwise only what was added since the check
    /// before: a change in the older part shows at the next full one.
    pub full: bool,
    /// When the whole file was last read (RFC 3339).
    pub checked: String,
    /// How much of the file the answer covers.
    pub bytes: u64,
    /// The last record that was there at that full reading.
    #[serde(skip)]
    pub checked_seq: u64,
    /// Names the damage to the file: the same for the same damage, whatever is written after it.
    /// Empty when the file is as it was left, also while records wait for the disk.
    #[serde(skip)]
    pub mark: String,
}

/// What is known about the record without reading anything (see [`AuditLog::standing`]).
#[derive(Debug, Clone, Serialize)]
pub struct Standing {
    pub seq: u64,
    pub head_hash: String,
    /// The file's size.
    pub bytes: u64,
    pub state: Condition,
    /// When the whole file was last read. `None`: not yet since the daemon started.
    pub checked: Option<String>,
    /// The last record that was there then. Those after it were written by this daemon since.
    pub checked_seq: Option<u64>,
    /// `Changed` only for what opening the log found: everything fits now.
    #[serde(skip)]
    pub only_from_start: bool,
    /// The person said that they know about what is wrong. Set by the comparison, not here.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub known: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    Intact,
    /// The first check since the start is not finished: nothing is claimed.
    Checking,
    /// The last check found something, or records are not reaching the disk.
    Changed,
    /// Something does not fit that can have a harmless reason. From here: only the head file cannot
    /// be written. The rest of these, like the next one, comes from the comparison with the
    /// fingerprints outside (`crate::auditcheck`).
    Unclear,
    /// It fits by itself, but there was nothing outside to compare it with.
    Unconfirmed,
    /// Everything fits now, but it is not all that was ever written, and the person knows that.
    Gap,
}

/// Whether records are reaching the disk. Not `ok` means the durable log is
/// behind the in-memory chain (or was found damaged at startup).
#[derive(Debug, Clone, Serialize)]
pub struct WriteHealth {
    pub ok: bool,
    /// Records chained in memory but not yet written to the file.
    pub pending: usize,
    /// Records that will never reach the file (memory cap hit while failing).
    pub dropped: u64,
    pub failing_since: Option<String>,
    pub first_unwritten_seq: Option<u64>,
    pub last_error: Option<String>,
    pub startup_problem: Option<String>,
    /// Why the head file, which says where the log ends, cannot be written. No record is missing.
    pub head_error: Option<String>,
}

/// See [`AuditLog::snapshot`].
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// How far the file is to be read.
    pub len: u64,
    /// The log's head as the daemon holds it in memory.
    pub seq: u64,
    pub hash: String,
    /// Records the disk does not hold (yet).
    pub pending: u64,
    /// Those among them that it will never hold.
    dropped: u64,
    /// Since when writes have been failing, why, and from which record on.
    failing: Option<(String, String, u64)>,
    /// Why the head file cannot be written.
    head_error: Option<String>,
    pub startup_problem: Option<String>,
    /// The record about it.
    pub found: Option<Event>,
}

/// The record serialized without its `hash` field; what the hash covers.
/// Fields keep the struct order (`hash` is the last field of `Event`).
fn body_of(ev: &Event) -> String {
    const EMPTY_HASH: &str = ",\"hash\":\"\"}";
    let mut e = ev.clone();
    e.hash.clear();
    let s = serde_json::to_string(&e).expect("event serializes");
    assert!(s.ends_with(EMPTY_HASH), "`hash` must be the last field of Event");
    let mut body = s[..s.len() - EMPTY_HASH.len()].to_string();
    body.push('}');
    body
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn compute_hash(ev: &Event) -> String {
    sha256_hex(body_of(ev).as_bytes())
}

/// The exact line written for a record: `body` with the hash as last field.
fn line_bytes(body: &str, hash: &str) -> Vec<u8> {
    debug_assert!(body.ends_with('}') && body.len() > 2);
    let mut s = String::with_capacity(body.len() + 80);
    s.push_str(&body[..body.len() - 1]);
    s.push_str(",\"hash\":\"");
    s.push_str(hash);
    s.push_str("\"}\n");
    s.into_bytes()
}

/// Hash of the legacy format (re-serialized parsed value, sorted keys). Only
/// used to keep verifying records written before the exact-bytes format.
fn legacy_hash(mut v: serde_json::Value) -> String {
    if let Some(m) = v.as_object_mut() {
        m.remove("hash");
    }
    sha256_hex(serde_json::to_string(&v).unwrap_or_default().as_bytes())
}

fn trim_ws(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !c.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(s);
    &b[s..e.max(s)]
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Checks a raw line against the `hash` it claims. Returns the claimed hash if
/// the line's bytes (current format) or its parsed content (legacy) match.
/// Whether a line is in the exact-bytes format (written by a version that also
/// keeps the head file) and its bytes match the hash it claims.
fn exact_line_ok(raw: &[u8], claimed: &str) -> bool {
    if !is_hex64(claimed) {
        return false;
    }
    let t = trim_ws(raw);
    let suffix = format!(",\"hash\":\"{claimed}\"}}");
    if t.len() <= suffix.len() || !t.ends_with(suffix.as_bytes()) {
        return false;
    }
    let mut body = t[..t.len() - suffix.len()].to_vec();
    body.push(b'}');
    sha256_hex(&body) == claimed
}

fn line_hash_ok(raw: &[u8], v: &serde_json::Value) -> Option<String> {
    let claimed = v.get("hash").and_then(|h| h.as_str())?.to_string();
    if exact_line_ok(raw, &claimed) {
        return Some(claimed);
    }
    if legacy_hash(v.clone()) == claimed {
        return Some(claimed);
    }
    None
}

/// What the head file says about where the log ends.
#[derive(Debug, Clone, PartialEq)]
enum Head {
    /// There is none.
    Missing,
    /// The number and hash of the last record.
    Names(u64, String),
    /// There is one, and it says nothing.
    Unreadable,
    /// Another program had it open for long, so nobody knows what it says.
    Held,
}

/// The head file's only line, always as long.
fn head_line(seq: u64, hash: &str) -> String {
    format!("{seq:020} {hash}\n")
}

fn read_head_file(p: &Path) -> std::io::Result<Head> {
    let b = match std::fs::read(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Head::Missing),
        r => r?,
    };
    let named = || {
        let mut it = std::str::from_utf8(&b).ok()?.split_whitespace();
        let seq = it.next()?.parse::<u64>().ok()?;
        let hash = it.next()?.to_string();
        is_hex64(&hash).then_some(Head::Names(seq, hash))
    };
    Ok(named().unwrap_or(Head::Unreadable))
}

/// The same at the start. A virus scanner or a backup can hold a file for a moment, and that must
/// not look like a damaged one.
fn read_head_file_at_start(p: &Path, patience: Duration) -> Head {
    let began = Instant::now();
    loop {
        let (head, patience) = match read_head_file(p) {
            Ok(h) => return h,
            Err(_) if p.is_dir() => return Head::Unreadable,
            // ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
            Err(e) if cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33)) => (Head::Held, patience),
            Err(_) => (Head::Unreadable, Duration::from_secs(1)),
        };
        if began.elapsed() >= patience {
            return head;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Called before every change to a file. The tests end the "process" at any one of them.
#[cfg(not(test))]
fn step() {}
#[cfg(test)]
use tests::step;

/// The name of a file while it is made.
fn unfinished(path: &Path) -> PathBuf {
    path.with_file_name(format!("{}.new", path.file_name().unwrap_or_default().to_string_lossy()))
}

/// Makes a head file. It gets its name only when its content is on the disk, so that there is
/// never one that says nothing.
fn new_head_file(p: &Path, line: &str, hold: bool) -> std::io::Result<Opened> {
    let tmp = unfinished(p);
    let made = (|| {
        step();
        let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
        step();
        f.write_all(line.as_bytes())?;
        f.sync_all()?;
        drop(f);
        #[cfg(windows)]
        take_write_protection_off(p);
        step();
        std::fs::rename(&tmp, p)?;
        Opened::new(OpenOptions::new().read(true).write(true), p, hold)
    })();
    if made.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    made
}

/// Windows puts nothing in the place of a write-protected file. This one is AgentWarden's own, and it
/// is protected when somebody put the folder back from a backup that leaves files like that.
#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn take_write_protection_off(p: &Path) {
    let Ok(m) = std::fs::symlink_metadata(p) else { return };
    let mut may = m.permissions();
    if m.is_file() && may.readonly() {
        may.set_readonly(false);
        let _ = std::fs::set_permissions(p, may);
    }
}

/// What is wrong when the log ends with record `seq` (its hash: `hash`) and the head file says
/// `head`; `at_head` is the hash of the record that the head file names. It becomes a record, which
/// holds all that is needed to tell it to the person later, at any start (`crate::auditcheck`).
fn head_finding(head: &Head, seq: u64, hash: &str, at_head: Option<&str>, last_is_current: bool) -> Option<Draft> {
    let draft = |action: &str, severity: Severity, problem: String, key: String| {
        Draft::new("audit", action, "daemon").severity(severity).result("error")
            .details(json!({ "problem": problem, "key": key, "log_seq": seq, "log_head_hash": hash }))
    };
    let without = |action: &str, severity: Severity, problem: &str| draft(action, severity, problem.to_string(), format!("nohead:{seq}:{hash}"));
    Some(match head {
        Head::Names(hs, hh) => {
            let problem = if *hs > seq {
                format!("head file says the log reached seq {hs} but the log ends at seq {seq}: records were removed from the end of the log, the file was replaced, or records were lost while writes were failing or when the PC lost power")
            } else if *hs > 0 && at_head != Some(hh.as_str()) {
                format!("record #{hs} in the log does not match the head file: the log was rewritten or replaced")
            } else {
                return None;
            };
            let mut d = draft("audit.head_mismatch", Severity::Critical, problem, format!("head:{hs}:{hh}"));
            (d.details["head_file_seq"], d.details["head_file_hash"]) = (json!(hs), json!(hh));
            d
        }
        // Nothing was ever written: there is nothing that could be missing.
        _ if seq == 0 => return None,
        Head::Unreadable => without("audit.head_mismatch", Severity::High, "the audit head file is unreadable, so truncation of the log before this start cannot be ruled out"),
        Head::Held => {
            let mut d = without("audit.head_mismatch", Severity::High, "another program had the audit head file open, so truncation of the log before this start cannot be ruled out");
            d.details["held"] = json!(true);
            d
        }
        Head::Missing if last_is_current => without("audit.head_mismatch", Severity::Critical, "the audit head file is missing although the log was written by a version that keeps one: it was deleted, so records removed from the end of the log (or a replaced log) before this start cannot be ruled out"),
        // Every version that writes a log also writes its head file, so a missing head next to a
        // non-empty log means it was deleted.
        Head::Missing => without("audit.head_missing", Severity::Critical, "the log's head checkpoint file is missing; records may have been removed from the end of the log or the log replaced while AgentWarden was stopped"),
    })
}

/// Finds the start of the bytes after the last '\n' (0 if there is none).
fn tail_start(f: &mut File, len: u64) -> std::io::Result<u64> {
    let mut end = len;
    let mut buf = vec![0u8; 64 * 1024];
    while end > 0 {
        let start = end.saturating_sub(buf.len() as u64);
        let n = (end - start) as usize;
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut buf[..n])?;
        if let Some(i) = buf[..n].iter().rposition(|&b| b == b'\n') {
            return Ok(start + i as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

/// Repairs a torn last line left by a crash mid-write. A complete record that
/// only lacks its '\n' gets one; a partial record is moved to a quarantine
/// file and cut off. Returns what was done, for an `audit.recovered` event.
fn repair_tail(path: &Path) -> Result<Option<serde_json::Value>> {
    let Ok(mut f) = File::open(path) else { return Ok(None) };
    let len = f.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    let cut = tail_start(&mut f, len)?;
    if cut == len {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(cut))?;
    let mut tail = Vec::new();
    f.read_to_end(&mut tail)?;
    drop(f);
    #[cfg(test)]
    if tests::FAIL_REPAIR.with(|f| f.get()) {
        anyhow::bail!("injected repair failure");
    }
    step();
    if trim_ws(&tail).is_empty() {
        OpenOptions::new().write(true).open(path)?.set_len(cut)?;
        return Ok(None);
    }
    if serde_json::from_slice::<Event>(&tail).is_ok() {
        OpenOptions::new().append(true).open(path)?.write_all(b"\n")?;
        return Ok(Some(json!({ "repair": "newline_added", "line_bytes": tail.len(),
            "note": "the last record was complete but its line terminator was missing (daemon stopped mid-write)" })));
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "audit.jsonl".into());
    let q = path.with_file_name(format!("{name}.torn-{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%SZ"), crate::short_id()));
    std::fs::write(&q, &tail)?;
    step();
    OpenOptions::new().write(true).open(path)?.set_len(cut)?;
    Ok(Some(json!({ "repair": "partial_record_removed", "dropped_bytes": tail.len(), "fragment_sha256": sha256_hex(&tail),
        "quarantine": q.to_string_lossy(),
        "note": "the last line was an incomplete record (daemon stopped mid-write); it was moved to the quarantine file and the chain continues from the last complete record" })))
}

/// A lock that a panic elsewhere must not close for good: what it guards is only ever
/// replaced as a whole.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Read at a time from a file that may be large.
const BLOCK: usize = 256 * 1024;

/// Hands out the lines of the first `end` bytes, the last one first, until `each` has enough.
fn lines_back(f: &mut File, mut end: u64, mut each: impl FnMut(&[u8]) -> bool) -> std::io::Result<()> {
    // The end of a line that begins further up in the file.
    let mut rest: Vec<u8> = vec![];
    let mut size = BLOCK as u64;
    while end > 0 {
        let start = end.saturating_sub(size);
        let mut buf = vec![0u8; (end - start) as usize];
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut buf)?;
        let begins = buf.iter().position(|b| *b == b'\n');
        // Twice as much next time where no line begins, or a damaged file that is one endless
        // line would be copied over and over.
        size = if begins.is_none() { size * 2 } else { BLOCK as u64 };
        buf.append(&mut rest);
        let whole = if start == 0 { 0 } else { begins.map_or(buf.len(), |i| i + 1) };
        for line in buf[whole..].rsplit(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            if !each(line) {
                return Ok(());
            }
        }
        buf.truncate(whole);
        rest = buf;
        end = start;
    }
    Ok(())
}

/// The number of the record in a line.
fn seq_of(line: &[u8]) -> Option<u64> {
    // It is the first thing in every line that AgentWarden writes.
    if let Some(rest) = line.strip_prefix(b"{\"seq\":") {
        let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        return std::str::from_utf8(&rest[..digits]).ok()?.parse().ok();
    }
    serde_json::from_slice::<serde_json::Value>(line).ok()?.get("seq")?.as_u64()
}

/// Where the first record begins that is numbered `seq` or higher (`len`: there is none in the
/// first `len` bytes). The numbers rise from line to line, so a few looks are enough, however
/// long the file is.
fn find_seq(f: &mut File, len: u64, seq: u64) -> std::io::Result<u64> {
    let mut r = BufReader::new(f);
    let mut line = vec![];
    // The first record that begins at `at` or later: where, and its number.
    let mut next = |at: u64| -> std::io::Result<Option<(u64, u64)>> {
        r.seek(SeekFrom::Start(at.saturating_sub(1)))?;
        let mut pos = at.saturating_sub(1);
        if at > 0 {
            line.clear();
            pos += r.read_until(b'\n', &mut line)? as u64;
        }
        while pos < len {
            line.clear();
            let n = r.read_until(b'\n', &mut line)? as u64;
            match seq_of(&line) {
                Some(s) => return Ok(Some((pos, s))),
                None if n == 0 => break,
                None => pos += n,
            }
        }
        Ok(None)
    };
    let (mut low, mut high) = (0, len);
    while low < high {
        let mid = low + (high - low) / 2;
        match next(mid)? {
            Some((at, s)) if s < seq => low = at + 1,
            _ => high = mid,
        }
    }
    Ok(next(low)?.map_or(len, |(at, _)| at))
}

/// The newest records of a log, read from the end of its file.
struct End {
    recent: VecDeque<Event>,
    /// That was all of it: the first record is among them.
    whole: bool,
    len: u64,
}

/// The newest `n` records, when every one of them fits the next and the last is the one that
/// the head file names. `None`: something does not fit, so everything has to be read.
fn read_end(path: &Path, head: (u64, &str), n: usize) -> Option<End> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut recent = VecDeque::new();
    // What the next record further up must be: its number and hash. Record #0 is the beginning.
    let (mut seq, mut hash) = (head.0, head.1.to_string());
    let (mut fits, mut enough) = (true, false);
    lines_back(&mut f, len, |raw| {
        // At the first record nothing may be left. Otherwise this many are enough.
        enough = recent.len() >= n && seq > 0;
        if enough {
            return false;
        }
        fits = match serde_json::from_slice::<Event>(raw) {
            Ok(ev) if seq > 0 && ev.seq == seq && ev.hash == hash && exact_line_ok(raw, &ev.hash) => {
                (seq, hash) = (seq - 1, ev.prev_hash.clone());
                recent.push_front(ev);
                true
            }
            _ => false,
        };
        fits
    })
    .ok()?;
    let whole = seq == 0 && hash == GENESIS;
    (fits && (enough || whole)).then_some(End { recent, whole, len })
}

impl AuditLog {
    pub fn open(path: &Path, os: &str) -> Result<Arc<Self>> {
        Self::open_with(path, os, LIMITS, false)
    }

    /// For the daemon: while the log is open, Windows lets nobody delete, move or replace its
    /// files. (On other systems this is [`Self::open`], and somebody who does is noticed.)
    pub fn open_held(path: &Path, os: &str) -> Result<Arc<Self>> {
        Self::open_with(path, os, LIMITS, true)
    }

    fn open_with(path: &Path, os: &str, limits: Limits, hold: bool) -> Result<Arc<Self>> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Left by a run that was ended while it wrote a log again. It is all there is of the log
        // when that has no file any more, and nothing otherwise.
        let _ = if path.exists() { std::fs::remove_file(unfinished(path)) } else { std::fs::rename(unfinished(path), path) };
        let head_path = path.with_extension("head");
        let head_on_disk = read_head_file_at_start(&head_path, limits.patience);
        // A torn tail that cannot be removed now (e.g. disk full) must not stop
        // the daemon: nothing is appended until a later write removes it.
        let (recovered, repair_error) = match repair_tail(path) {
            Ok(r) => (r, None),
            Err(e) => (None, Some(e.to_string())),
        };
        // The usual start of a long log. Nothing was repaired, and its end is what the head file
        // says: then every record is read once the daemon answers, and not before.
        let end = match &head_on_disk {
            Head::Names(seq, hash) if recovered.is_none() && repair_error.is_none() => read_end(path, (*seq, hash.as_str()), limits.recent),
            _ => None,
        };
        let rest_unread = end.as_ref().is_some_and(|e| !e.whole);
        // A short log is read to its first record that way.
        let all_read = end.as_ref().filter(|e| e.whole).map(|e| e.len);

        let mut recent = VecDeque::new();
        let mut last_hash = GENESIS.to_string();
        let mut seq = 0;
        let mut skipped_lines = 0u64;
        let head_seq = if let Head::Names(seq, _) = &head_on_disk { Some(*seq) } else { None };
        let mut hash_at_head_seq: Option<String> = None;
        // Whether the last record is in the exact-bytes format, i.e. was
        // written by a version that keeps a head file.
        let mut last_is_current = false;
        if let Some(end) = end {
            (seq, last_hash) = end.recent.back().map_or((0, GENESIS.into()), |ev| (ev.seq, ev.hash.clone()));
            hash_at_head_seq = Some(last_hash.clone());
            recent = end.recent;
        } else if path.exists() {
            for raw in BufReader::new(File::open(path)?).split(b'\n') {
                let raw = raw?;
                if trim_ws(&raw).is_empty() {
                    continue;
                }
                match serde_json::from_slice::<Event>(&raw) {
                    Ok(ev) => {
                        if Some(ev.seq) == head_seq {
                            hash_at_head_seq = Some(ev.hash.clone());
                        }
                        last_is_current = exact_line_ok(&raw, &ev.hash);
                        last_hash = ev.hash.clone();
                        seq = ev.seq;
                        recent.push_back(ev);
                        if recent.len() > limits.recent {
                            recent.pop_front();
                        }
                    }
                    // Unreadable lines (bad JSON or UTF-8) are skipped here; verify() reports them.
                    Err(_) => skipped_lines += 1,
                }
            }
        }

        // Compare the log with the head written by the previous run.
        let head_event = head_finding(&head_on_disk, seq, &last_hash, hash_at_head_seq.as_deref(), last_is_current);

        let begun_here = seq == 0 && skipped_lines == 0 && head_event.is_none();
        step();
        // To be read as well, in case it has to be written again from here.
        let file = Opened::new(OpenOptions::new().read(true).create(true).append(true), path, hold)?;
        let good_len = file.file.metadata()?.len();
        // Opened as it is. A missing one is made when there is something to say.
        let head_file = Opened::new(OpenOptions::new().read(true).write(true), &head_path, hold).ok();
        let _ = std::fs::remove_file(unfinished(&head_path));
        let head_uneven = head_file.as_ref().is_some_and(|f| f.file.metadata().map_or(true, |m| m.len() != head_line(0, GENESIS).len() as u64));
        let (tx, _) = broadcast::channel(4096);
        let mut checks = Checks::default();
        if all_read == Some(good_len) {
            let report = VerifyReport { ok: true, records: seq, first_bad_seq: None, reason: None, head_hash: last_hash.clone() };
            let check = Check { report, full: true, checked: crate::now_rfc3339(), bytes: good_len, checked_seq: seq, mark: String::new() };
            checks = Checks {
                seen: Seen::UpTo { len: good_len, seq, hash: last_hash.clone() },
                full: Some(Full { began: Instant::now(), took: Duration::ZERO, check: check.clone() }),
                last: Some(check),
                ended: Some(Instant::now()),
            };
        }
        let log = Arc::new(Self {
            path: path.to_path_buf(),
            head_path,
            os: os.to_string(),
            inner: Mutex::new(Inner {
                tail_dirty: repair_error.is_some(),
                outbox: VecDeque::new(),
                anchored_seq: seq,
                anchored_at: Instant::now(),
                file,
                head_file,
                lost: false,
                brought_back: None,
                back: 0,
                last_hash,
                seq,
                recent,
                good_len,
                pending: VecDeque::new(),
                dropped: 0,
                degraded: None,
                found: None,
                head_uneven,
                head_failed: None,
                head_error: None,
                closing: false,
            }),
            tx,
            notifier: Mutex::new(None),
            delivering: Mutex::new(()),
            limits,
            hold,
            bringing: Mutex::new(()),
            opened: Instant::now(),
            rest_unread,
            begun_here,
            turn: Mutex::new(()),
            checks: Mutex::new(checks),
        });
        {
            let mut g = log.inner.lock().unwrap();
            let found = head_event.is_some() || recovered.is_some();
            // First of all, and before the head file is written: whoever ends the daemon between
            // the two leaves the head file that shows it for the next start.
            if let Some(d) = head_event {
                g.found = Some(log.record_internal(&mut g, d));
            }
            if let Some(mut details) = recovered {
                details["skipped_unreadable_lines"] = json!(skipped_lines);
                log.record_internal(&mut g, Draft::new("audit", "audit.recovered", "daemon").severity(Severity::High).result("error").details(details));
            }
            // It may name the record before the last one, when the last run was ended between two writes.
            if let Some(d) = log.write_head(&mut g) {
                log.record_internal(&mut g, d);
            }
            if found {
                // Rare, and worth waiting for: a power cut must not take this away again.
                Self::sync(&g);
            }
            if let Some(e) = repair_error {
                // Held in memory; its write retries the repair and reports
                // audit.write_failed (or audit.recovered) as the outcome.
                log.record_internal(&mut g, Draft::new("audit", "audit.repair_failed", "daemon").severity(Severity::High).result("error")
                    .details(json!({ "error": e, "skipped_unreadable_lines": skipped_lines,
                        "note": "the last line of the log is an incomplete record (daemon stopped mid-write) and could not be removed; new records are held in memory and written once it is" })));
            }
        }
        Ok(log)
    }

    /// Sets the receiver for the log's own events and head anchors. Events the
    /// log recorded before this (e.g. while opening) are delivered now,
    /// followed by an anchor with reason "start".
    pub fn set_notifier(&self, n: Arc<dyn AuditNotifier>) {
        *self.notifier.lock().unwrap() = Some(n);
        self.anchor_now("start");
    }

    /// Hands the current head to the notifier (e.g. reason "shutdown").
    pub fn anchor_now(&self, reason: &str) {
        let closing = reason == crate::auditcheck::SHUTDOWN;
        if closing && self.inner.lock().unwrap().lost {
            self.bring_back(true);
        }
        {
            let mut g = self.inner.lock().unwrap();
            g.closing |= closing;
            Self::push_anchor(&mut g, reason);
        }
        self.deliver();
        if closing {
            // The PC may be switched off next.
            Self::sync(&self.inner.lock().unwrap());
        }
    }

    fn sync(g: &Inner) {
        let _ = g.file.file.sync_data();
        let _ = g.head_file.as_ref().map(|f| f.file.sync_data());
    }

    /// What opening the log found is explained, when it is one of these findings (their keys): the
    /// person knows about it, or a fingerprint outside shows that no record is missing. It is not
    /// held against the record any more.
    pub fn settle(&self, keys: &[String]) {
        // A check that is under way may still say it: after that.
        let _turn = lock(&self.turn);
        {
            let mut g = self.inner.lock().unwrap();
            if !g.found.as_ref().is_some_and(|e| keys.iter().any(|k| e.details["key"] == json!(k))) {
                return;
            }
            g.found = None;
        }
        let mut c = lock(&self.checks);
        let Checks { full, last, .. } = &mut *c;
        for r in full.iter_mut().map(|f| &mut f.check.report).chain(last.iter_mut().map(|l| &mut l.report)) {
            if r.only_from_start() {
                (r.ok, r.reason) = (true, None);
            }
        }
    }

    /// Records `d` and hands out an anchor of exactly this record, see [`Self::anchor_of`].
    pub fn record_anchored(&self, d: Draft, reason: &str) -> Event {
        let ev = self.record(d);
        self.anchor_of(&ev, reason);
        ev
    }

    /// Hands out an anchor of exactly this record, whatever was recorded after it: proof
    /// outside the data folder that it was written, and when.
    pub fn anchor_of(&self, ev: &Event, reason: &str) {
        self.inner.lock().unwrap().outbox.push_back(Notice::Anchor { seq: ev.seq, hash: ev.hash.clone(), reason: reason.to_string(), keep: true });
        self.deliver();
    }

    fn push_anchor(g: &mut Inner, reason: &str) {
        g.outbox.retain(|n| !matches!(n, Notice::Anchor { keep: false, .. }));
        g.outbox.push_back(Notice::Anchor { seq: g.seq, hash: g.last_hash.clone(), reason: reason.to_string(), keep: false });
        g.anchored_seq = g.seq;
        g.anchored_at = Instant::now();
    }

    /// Hands queued notices to the notifier, in order, outside the log lock.
    fn deliver(&self) {
        loop {
            {
                // Someone else is delivering (or the notifier called back into
                // the log): they pick up what is queued.
                let Ok(_d) = self.delivering.try_lock() else { return };
                loop {
                    let Some(n) = self.notifier.lock().unwrap().clone() else { return };
                    let batch: Vec<Notice> = self.inner.lock().unwrap().outbox.drain(..).collect();
                    if batch.is_empty() {
                        break;
                    }
                    for x in batch {
                        match x {
                            Notice::Event(ev) => n.internal_event(&ev),
                            Notice::Anchor { seq, hash, reason, .. } => n.anchor(seq, &hash, &reason),
                        }
                    }
                }
            }
            // A notice queued while we held `delivering` would otherwise wait
            // for the next record.
            if self.inner.lock().unwrap().outbox.is_empty() {
                return;
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record(&self, d: Draft) -> Event {
        let (ev, lost) = {
            let mut g = self.inner.lock().unwrap();
            let ev = self.record_locked(&mut g, d);
            (ev, g.lost)
        };
        if lost {
            self.bring_back(false);
        }
        self.deliver();
        ev
    }

    /// Whether the two files are still where they belong, and what to do when not, or when the head
    /// file could not be written. Every record asks that too; this is for times without one, and for
    /// whoever is going to read the files.
    /// Answers how often one had to be written again in this run.
    pub fn look(&self) -> u64 {
        let lost = {
            let mut g = self.inner.lock().unwrap();
            g.lost |= g.file.gone(&self.path);
            if !g.lost && (g.head_error.is_some() || g.head_file.as_ref().is_some_and(|f| f.gone(&self.head_path))) {
                if let Some(d) = self.write_head(&mut g) {
                    self.record_internal(&mut g, d);
                }
            }
            g.lost
        };
        if lost {
            self.bring_back(false);
        }
        self.deliver();
        self.inner.lock().unwrap().back
    }

    /// Whether somebody emptied the log's file or cut it: it is shorter than what was written
    /// into it. That is gone, so there is nothing to write again. Cheap, unlike a check.
    pub fn cut_short(&self) -> bool {
        let g = self.inner.lock().unwrap();
        !g.lost && g.degraded.is_none() && std::fs::metadata(&self.path).is_ok_and(|m| m.len() < g.good_len)
    }

    /// The log's file was deleted, moved or replaced while it was open here. Whoever has it open
    /// still has all of it, so it is copied into a new one, and what was recorded meanwhile is
    /// added. The copy is made without the lock: a long log takes a moment, and no record waits
    /// for that. `last`: there is no later time to do it.
    fn bring_back(&self, last: bool) {
        // One at a time. Whoever comes meanwhile finds its record written by the one at work.
        let _one = match self.bringing.try_lock() {
            Ok(one) => one,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) if last => lock(&self.bringing),
            Err(TryLockError::WouldBlock) => return,
        };
        let old = {
            let g = self.inner.lock().unwrap();
            if !g.lost || !(last || g.brought_back.is_none_or(|t| t.elapsed() >= self.limits.again)) {
                return;
            }
            g.file.file.try_clone()
        };
        let new = unfinished(&self.path);
        let copied = old.and_then(|old| copy_open(&old, &new));
        {
            let mut g = self.inner.lock().unwrap();
            g.brought_back = Some(Instant::now());
            let back = copied.and_then(|len| {
                let kept = set_aside(&self.path)?;
                step();
                std::fs::rename(&new, &self.path)?;
                Ok((len, kept, Opened::new(OpenOptions::new().read(true).append(true), &self.path, self.hold)?))
            });
            match back {
                Ok((len, kept, file)) => {
                    let complete = len >= g.good_len;
                    (g.file, g.good_len, g.lost) = (file, len, false);
                    let mut files = vec![&self.path];
                    let mut kept: Vec<String> = kept.into_iter().collect();
                    if g.head_file.as_ref().is_some_and(|f| f.gone(&self.head_path)) {
                        files.push(&self.head_path);
                        kept.extend(set_aside(&self.head_path).ok().flatten());
                        (g.head_file, g.head_failed) = (None, None);
                    }
                    let d = Self::taken_away(&mut g, &files, &kept, complete);
                    self.record_internal(&mut g, d);
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&new);
                    let first = g.seq.saturating_add(1).saturating_sub(g.pending.len() as u64);
                    if let Some(d) = Self::failed(&mut g, first, format!("the log's file was deleted or replaced while it was open here, and could not be written again: {e}")) {
                        self.record_internal(&mut g, d);
                    }
                }
            }
        }
        // What a check has seen meanwhile was another file, or none.
        lock(&self.checks).seen = Seen::Nothing;
    }

    /// The record about files that somebody took away while they were open here, and that are
    /// there again. `kept`: the names of others that lay in their place.
    fn taken_away(g: &mut Inner, files: &[&PathBuf], kept: &[String], complete: bool) -> Draft {
        g.back += 1;
        let names: Vec<_> = files.iter().filter_map(|p| p.file_name()).map(|n| n.to_string_lossy()).collect();
        Draft::new("audit", "audit.file_replaced", "daemon").severity(Severity::Critical).result("error").details(json!({
            "files": names, "kept": kept, "complete": complete,
            "key": format!("file:{}:{}", g.seq, g.last_hash), "log_seq": g.seq, "log_head_hash": g.last_hash,
            "note": "deleted, moved or replaced while AgentWarden had it open; written again from the open file"
        }))
    }

    /// Records an event the log raises about itself and queues it for the
    /// notifier (these never pass through the daemon's own record path).
    fn record_internal(&self, g: &mut Inner, d: Draft) -> Event {
        let ev = self.record_locked(g, d);
        if g.outbox.len() < OUTBOX_CAP {
            g.outbox.push_back(Notice::Event(ev.clone()));
        }
        ev
    }

    fn record_locked(&self, g: &mut Inner, d: Draft) -> Event {
        // (Saturating, here and below: a number as high as numbers go can only be planted.)
        g.seq = g.seq.saturating_add(1);
        let mut ev = Event {
            seq: g.seq,
            id: uuid::Uuid::new_v4().to_string(),
            ts: crate::now_rfc3339(),
            sandbox_id: d.sandbox_id,
            agent_id: d.agent_id,
            os: self.os.clone(),
            category: d.category,
            action: d.action,
            resource: d.resource,
            process: d.process,
            network: d.network,
            permission: d.permission,
            result: d.result,
            severity: d.severity,
            source: d.source,
            details: d.details,
            prev_hash: g.last_hash.clone(),
            hash: String::new(),
        };
        let body = body_of(&ev);
        ev.hash = sha256_hex(body.as_bytes());
        let line = line_bytes(&body, &ev.hash);
        g.last_hash = ev.hash.clone();
        g.recent.push_back(ev.clone());
        // Records that the disk does not have yet can only be found here.
        let keep = if g.pending.is_empty() { self.limits.recent } else { self.limits.reach as usize };
        while g.recent.len() > keep {
            g.recent.pop_front();
        }
        let mut follow_ups = self.persist(g, line, ev.seq);
        follow_ups.extend(self.write_head(g));
        // Broadcast under the lock so subscribers always see strictly increasing seq.
        // broadcast::Sender::send never blocks.
        let _ = self.tx.send(ev.clone());
        if g.closing {
            Self::push_anchor(g, crate::auditcheck::SHUTDOWN);
        } else if g.seq - g.anchored_seq >= ANCHOR_EVERY || g.anchored_at.elapsed() >= ANCHOR_INTERVAL {
            Self::push_anchor(g, "periodic");
        }
        for d in follow_ups {
            self.record_internal(g, d);
        }
        ev
    }

    /// Writes queued records in order, each with a single write. On failure
    /// the torn bytes are cut off, the record stays queued and the log is
    /// marked degraded; returns events to chain when the state changes.
    fn persist(&self, g: &mut Inner, line: Vec<u8>, seq: u64) -> Vec<Draft> {
        if g.pending.len() >= PENDING_CAP {
            g.dropped += 1;
        } else {
            g.pending.push_back(line);
        }
        g.lost |= g.file.gone(&self.path);
        if g.lost {
            // In a file without a name it would be gone with the daemon. `bring_back` follows as
            // soon as the lock is free.
            return vec![];
        }
        let mut out = Vec::new();
        let mut err: Option<String> = None;
        if g.tail_dirty {
            // Retry removing the torn last line found at startup before appending.
            match repair_tail(&self.path) {
                Ok(rep) => {
                    g.tail_dirty = false;
                    match g.file.file.metadata() {
                        Ok(m) => g.good_len = m.len(),
                        Err(e) => err = Some(e.to_string()),
                    }
                    if let Some(details) = rep {
                        out.push(Draft::new("audit", "audit.recovered", "daemon").severity(Severity::High).result("error").details(details));
                    }
                }
                Err(e) => err = Some(format!("could not remove the incomplete last line of the log: {e}")),
            }
        }
        if err.is_none() {
            while let Some(l) = g.pending.front() {
                step();
                match g.file.file.write_all(l) {
                    Ok(()) => {
                        g.good_len += l.len() as u64;
                        g.pending.pop_front();
                    }
                    Err(e) => {
                        err = Some(e.to_string());
                        break;
                    }
                }
            }
        }
        if let Some(msg) = err {
            // Remove any partial line so the retry starts on a clean line boundary.
            if !g.tail_dirty {
                if let Ok(f) = OpenOptions::new().write(true).open(&self.path) {
                    let _ = f.set_len(g.good_len);
                }
            }
            out.extend(Self::failed(g, seq, msg));
            return out;
        }
        if let Some(d) = g.degraded.take() {
            let dropped = std::mem::take(&mut g.dropped);
            eprintln!("audit log writes recovered (failing since {})", d.since);
            let note = if dropped > 0 {
                "some records could not be kept in memory and are missing from the file; verification will report a break at that point"
            } else {
                "all delayed records were written in order"
            };
            out.push(Draft::new("audit", "audit.write_recovered", "daemon").severity(Severity::High).details(json!({
                "failing_since": d.since, "first_unwritten_seq": d.first_seq, "last_delayed_seq": seq, "last_error": d.error,
                "dropped_records": dropped, "note": note
            })));
        }
        out
    }

    /// Records do not reach the disk, from number `first` on. What to record about it: once.
    fn failed(g: &mut Inner, first: u64, msg: String) -> Option<Draft> {
        if let Some(d) = g.degraded.as_mut() {
            d.error = msg;
            return None;
        }
        eprintln!("AUDIT LOG WRITE FAILED at seq {first}: {msg}; records are held in memory until the disk accepts writes");
        g.degraded = Some(Degraded { since: crate::now_rfc3339(), first_seq: first, error: msg.clone() });
        Some(Draft::new("audit", "audit.write_failed", "daemon").severity(Severity::Critical).result("error").details(json!({
            "error": msg, "first_unwritten_seq": first,
            "note": "audit records are held in memory and written in order once the disk accepts writes again; if the daemon stops before then they are lost and the next start reports the gap"
        })))
    }

    /// Writes down where the log ends. Answers what to record when that file had been taken away.
    fn write_head(&self, g: &mut Inner) -> Option<Draft> {
        if g.lost {
            return None; // first the log, or it would name records that the disk does not have
        }
        let mut said = None;
        if g.head_file.as_ref().is_some_and(|f| f.gone(&self.head_path)) {
            let kept: Vec<String> = set_aside(&self.head_path).ok().flatten().into_iter().collect();
            (g.head_file, g.head_failed) = (None, None);
            // It is made again at once, but a record about it each time would be too many.
            if g.brought_back.is_none_or(|t| t.elapsed() >= self.limits.again) {
                said = Some(Self::taken_away(g, &[&self.head_path], &kept, true));
                g.brought_back = Some(Instant::now());
            }
        }
        let line = head_line(g.seq, &g.last_hash);
        let went = if let Some(f) = g.head_file.as_mut().map(|f| &mut f.file) {
            step();
            let written = f.seek(SeekFrom::Start(0)).and_then(|_| f.write_all(line.as_bytes()));
            if written.is_ok() && g.head_uneven {
                step();
                g.head_uneven = f.set_len(line.len() as u64).is_err();
            }
            written
        } else if g.head_failed.is_none_or(|t| t.elapsed() >= self.limits.again) {
            // Not at every record: where it cannot be made, trying takes its time.
            let made = new_head_file(&self.head_path, &line, self.hold);
            g.head_failed = made.is_err().then(Instant::now);
            made.map(|f| g.head_file = Some(f))
        } else {
            return said;
        };
        // The name only: this ends up in reports for others, and the folder says whose it is.
        g.head_error = went.err().map(|e| format!("{}: {e}", self.head_path.file_name().unwrap_or_default().to_string_lossy()));
        said
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }

    pub fn head(&self) -> (u64, String) {
        let g = self.inner.lock().unwrap();
        (g.seq, g.last_hash.clone())
    }

    /// Whether records are reaching the disk (for status displays).
    pub fn write_health(&self) -> WriteHealth {
        let g = self.inner.lock().unwrap();
        WriteHealth {
            ok: g.degraded.is_none() && g.pending.is_empty() && g.dropped == 0 && g.found.is_none(),
            pending: g.pending.len(),
            dropped: g.dropped,
            failing_since: g.degraded.as_ref().map(|d| d.since.clone()),
            first_unwritten_seq: g.degraded.as_ref().map(|d| d.first_seq),
            last_error: g.degraded.as_ref().map(|d| d.error.clone()),
            startup_problem: g.startup_problem(),
            head_error: g.head_error.clone(),
        }
    }

    /// Looks through the newest 50,000 records, or through all of them (`all`). Without
    /// `since_seq` results are newest-first. With `since_seq` they are the oldest `limit`
    /// matching events with seq > since_seq, in ascending seq order (for backfill).
    ///
    /// What is no longer in memory is read from the file, without holding up new records. That
    /// can take a moment: call it from a thread that may wait when much has to be looked through.
    pub fn query(&self, f: &Filter) -> Vec<Event> {
        let w = Wanted::new(f);
        if w.limit == 0 {
            return vec![];
        }
        match f.since_seq {
            Some(s) => self.query_up(&w, s),
            None => self.query_back(&w),
        }
    }

    fn query_back(&self, w: &Wanted) -> Vec<Event> {
        let (mut out, lowest, in_memory) = {
            let g = self.inner.lock().unwrap();
            let out: Vec<Event> = g.recent.iter().rev().filter(|ev| ev.seq < w.before && w.takes(ev)).take(w.limit).cloned().collect();
            (out, self.lowest(w, &g), g.recent.front().map_or(0, |ev| ev.seq))
        };
        let below = in_memory.min(w.before);
        if out.len() < w.limit && lowest < below {
            let read = (|| {
                let mut file = File::open(&self.path)?;
                let len = file.metadata()?.len();
                let end = find_seq(&mut file, len, below)?;
                lines_back(&mut file, end, |line| match seq_of(line) {
                    Some(seq) if seq < lowest => false,
                    Some(_) => {
                        out.extend(w.pick(line));
                        out.len() < w.limit
                    }
                    None => true,
                })
            })();
            // What was found up to here is right; a file that cannot be read is what a check says.
            if let Err(e) = read {
                eprintln!("the audit log could not be read back: {e}");
            }
        }
        out
    }

    fn query_up(&self, w: &Wanted, since: u64) -> Vec<Event> {
        let mut out = vec![];
        let mut next = since.saturating_add(1);
        loop {
            let in_memory = {
                let g = self.inner.lock().unwrap();
                next = next.max(self.lowest(w, &g));
                let first = g.recent.front().map_or(0, |ev| ev.seq);
                if next >= first {
                    let more = w.limit - out.len();
                    out.extend(g.recent.iter().filter(|ev| ev.seq >= next && ev.seq < w.before && w.takes(ev)).take(more).cloned());
                    return out;
                }
                first
            };
            // Older than what is in memory. When that is read, memory may have moved on: look again.
            let below = in_memory.min(w.before);
            if let Err(e) = self.read_up(w, next, below, &mut out) {
                eprintln!("the audit log could not be read back: {e}");
            }
            if out.len() >= w.limit || in_memory >= w.before {
                return out;
            }
            next = in_memory;
        }
    }

    /// The records from number `from` up to `below` (not included) that are wanted, from the file.
    fn read_up(&self, w: &Wanted, from: u64, below: u64, out: &mut Vec<Event>) -> std::io::Result<()> {
        let mut file = File::open(&self.path)?;
        let len = file.metadata()?.len();
        let start = find_seq(&mut file, len, from)?;
        file.seek(SeekFrom::Start(start))?;
        let mut r = BufReader::with_capacity(BLOCK, file);
        let mut line = vec![];
        while out.len() < w.limit {
            line.clear();
            if r.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            match seq_of(&line) {
                Some(seq) if seq >= below => break,
                Some(_) => out.extend(w.pick(&line)),
                None => {}
            }
        }
        Ok(())
    }

    /// The oldest record that a query looks at.
    fn lowest(&self, w: &Wanted, g: &Inner) -> u64 {
        if w.all { 1 } else { g.seq.saturating_add(1).saturating_sub(self.limits.reach).max(1) }
    }

    /// What a check of the file compares with, taken at one moment: the file can then be read up
    /// to `len` without holding back new records (the log is only ever appended to).
    pub fn snapshot(&self) -> Snapshot {
        let g = self.inner.lock().unwrap();
        // The file's own length, so that lines which somebody else added are looked at too. While
        // writes fail, part of a record may stand behind the last whole one: that is no damage.
        let len = match std::fs::metadata(&self.path) {
            Ok(m) if g.degraded.is_none() => m.len(),
            _ => g.good_len,
        };
        Snapshot {
            len,
            seq: g.seq,
            hash: g.last_hash.clone(),
            pending: g.pending.len() as u64 + g.dropped,
            dropped: g.dropped,
            failing: g.degraded.as_ref().map(|d| (d.since.clone(), d.error.clone(), d.first_seq)),
            head_error: g.head_error.clone(),
            startup_problem: g.startup_problem(),
            found: g.found.clone(),
        }
    }

    /// Whether opening it read only the newest records of a long log, because they fit the head
    /// file. Nobody knows yet then whether the rest is unchanged: a check has to follow.
    pub fn rest_unread(&self) -> bool {
        self.rest_unread
    }

    /// Whether the record begins with this run: nothing in it was written before, so nobody can
    /// have changed it while the daemon was stopped.
    pub fn begun_here(&self) -> bool {
        self.begun_here
    }

    /// What is wrong that can be seen without reading the log: records that do not reach the
    /// disk, a head file that cannot be kept, or what opening it found.
    pub fn trouble(&self) -> Option<String> {
        let at = self.snapshot();
        let mut r = VerifyReport { ok: true, records: at.seq, first_bad_seq: None, reason: None, head_hash: at.hash.clone() };
        self.judge(&mut r, &at);
        r.reason
    }

    /// Re-reads the file on disk and re-verifies every link of the chain, then
    /// checks that the file reaches the head the daemon holds in memory and the
    /// head file, and that writes are not failing.
    pub fn verify(&self) -> VerifyReport {
        self.check_full().report
    }

    /// [`Self::verify`], and the length of the file it covers.
    pub fn verify_with_len(&self) -> (VerifyReport, u64) {
        let c = self.check_full();
        (c.report, c.bytes)
    }

    /// Reads and checks the whole file, for a person who asks for it, an export or a report.
    /// Several may ask at once: a reading that began after they asked answers them all.
    pub fn check_full(&self) -> Check {
        self.look();
        let asked = Instant::now();
        let _turn = lock(&self.turn);
        if let Some(f) = lock(&self.checks).full.as_ref().filter(|f| f.began >= asked) {
            return f.check.clone();
        }
        self.read_all(|_| {}).0
    }

    /// [`Self::check_full`] for somebody who looks at every record on the way: also what it
    /// compared with, and what the reading found. `each` must not ask for a check itself.
    pub fn check_full_with(&self, each: impl FnMut(&ScanLine)) -> (Check, Snapshot, std::io::Result<ScanReport>) {
        self.look();
        let _turn = lock(&self.turn);
        self.read_all(each)
    }

    /// The check to repeat while somebody watches: reads what was added since the last one, and
    /// the whole file when that has not been done for a while or when anything is not as it was.
    pub fn check(&self) -> Check {
        self.look();
        let _turn = lock(&self.turn);
        self.read_new().unwrap_or_else(|| self.read_all(|_| {}).0)
    }

    /// Whether it is time to look again, so that nobody is shown a state older than about a
    /// minute. Not while a check is running: its result is on the way.
    pub fn check_due(&self) -> bool {
        if matches!(self.turn.try_lock(), Err(TryLockError::WouldBlock)) {
            return false;
        }
        lock(&self.checks).ended.unwrap_or(self.opened).elapsed() >= CHECK_EVERY
    }

    /// What is known about the record without reading anything, for status displays.
    pub fn standing(&self) -> Standing {
        let (seq, head_hash, bytes, failing, at_start) = {
            let g = self.inner.lock().unwrap();
            (g.seq, g.last_hash.clone(), g.good_len, g.degraded.is_some(), g.found.is_some())
        };
        let c = lock(&self.checks);
        let found = c.last.as_ref().map(|l| &l.report).filter(|r| !r.ok);
        let only_head = found.is_some_and(|r| r.head_unwritable().is_some());
        let state = match &c.last {
            _ if failing || at_start || (found.is_some() && !only_head) => Condition::Changed,
            _ if only_head => Condition::Unclear,
            Some(_) => Condition::Intact,
            None => Condition::Checking,
        };
        Standing {
            seq,
            head_hash,
            bytes,
            state,
            checked: c.full.as_ref().map(|f| f.check.checked.clone()),
            checked_seq: c.full.as_ref().map(|f| f.check.checked_seq),
            only_from_start: state == Condition::Changed && !failing && (only_head || found.is_none_or(VerifyReport::only_from_start)),
            known: false,
        }
    }

    /// The whole file, from the first record on. Only with the turn taken.
    fn read_all(&self, each: impl FnMut(&ScanLine)) -> (Check, Snapshot, std::io::Result<ScanReport>) {
        let (began, checked) = (Instant::now(), crate::now_rfc3339());
        let at = self.snapshot();
        let read = File::open(&self.path).map(|f| scan(BufReader::with_capacity(BLOCK, f.take(at.len)), ScanFrom::Genesis, false, each));
        let mut report = VerifyReport::of(&read);
        // Records that are still waiting for the disk are missing from the file, not removed.
        let fits = report.ok && (at.pending > 0 || (report.records == at.seq && report.head_hash == at.hash));
        let passing = at.pending > 0 || read.as_ref().map_or(true, |r| r.failed);
        let seen = match fits {
            true => Seen::UpTo { len: at.len, seq: report.records, hash: report.head_hash.clone() },
            false if passing => Seen::Nothing,
            false => Seen::Broken,
        };
        self.judge(&mut report, &at);
        let checked_seq = read.as_ref().ok().and_then(|r| r.last.as_ref()).map_or(0, |l| l.0.min(at.seq));
        let mark = read.as_ref().map_or_else(|_| "file".into(), |r| r.digest((at.pending == 0).then_some((at.seq, at.hash.as_str()))));
        let check = Check { report, full: true, checked, bytes: at.len, checked_seq, mark };
        let full = Some(Full { began, took: began.elapsed(), check: check.clone() });
        *lock(&self.checks) = Checks { seen, full, last: Some(check.clone()), ended: Some(Instant::now()) };
        (check, at, read)
    }

    /// What was added since the last check. `None`: the whole file has to be read, because it
    /// is time for that or because something is not as it was. Only with the turn taken.
    fn read_new(&self) -> Option<Check> {
        let (seen, checked, checked_seq, last) = {
            let c = lock(&self.checks);
            let full = c.full.as_ref().filter(|f| f.began.elapsed() < self.limits.full_after.max(f.took * FULL_SHARE))?;
            (c.seen.clone(), full.check.checked.clone(), full.check.checked_seq, c.last.clone())
        };
        let check = match seen {
            Seen::Nothing => return None,
            Seen::Broken => Check { full: false, ..last? },
            Seen::UpTo { len, seq, hash } => {
                let at = self.snapshot();
                let (seq, hash) = read_after(&self.path, (len, seq, hash), at.len).ok()??;
                if at.pending == 0 && (seq != at.seq || hash != at.hash) {
                    return None;
                }
                let mut report = VerifyReport { ok: true, records: seq, first_bad_seq: None, reason: None, head_hash: hash.clone() };
                self.judge(&mut report, &at);
                lock(&self.checks).seen = Seen::UpTo { len: at.len, seq, hash };
                Check { report, full: false, checked, bytes: at.len, checked_seq, mark: String::new() }
            }
        };
        let mut c = lock(&self.checks);
        (c.last, c.ended) = (Some(check.clone()), Some(Instant::now()));
        Some(check)
    }

    /// What is wrong although every link in the file fits.
    fn judge(&self, r: &mut VerifyReport, at: &Snapshot) {
        if !r.ok {
            return;
        }
        let short = |h: &str| h.chars().take(12).collect::<String>();
        let queued = at.pending - at.dropped;
        let problem: Option<(Option<u64>, String)> = if let Some((since, error, first)) = &at.failing {
            Some((Some(*first), format!(
                "audit log writes have been failing since {since} ({error}): {queued} record(s) from #{first} exist only in memory and are not on disk yet")))
        } else if at.pending > 0 {
            Some((Some(r.records.saturating_add(1)), format!("{queued} record(s) not written to disk ({} dropped)", at.dropped)))
        } else if r.records != at.seq || r.head_hash != at.hash {
            Some((Some(r.records.min(at.seq).saturating_add(1)), format!(
                "the log on disk ends at #{} ({}) but the daemon's head is #{} ({}): records were removed from the end of the log or the file was replaced",
                r.records, short(&r.head_hash), at.seq, short(&at.hash))))
        } else if !self.head_file_fits() {
            Some((None, match &at.head_error {
                Some(why) => format!("{NO_HEAD}{why}"),
                None => "the audit head file does not match the log head (head file modified or deleted)".into(),
            }))
        } else {
            at.startup_problem.as_ref().map(|p| (None, format!("{FROM_START}{p}")))
        };
        if let Some((first, why)) = problem {
            r.ok = false;
            r.first_bad_seq = first;
            r.reason = Some(why);
        }
    }

    /// Whether the head file names the log's newest record. New ones may be written meanwhile,
    /// so only what does not fit is looked at again with the lock held.
    fn head_file_fits(&self) -> bool {
        let first = read_head_file(&self.head_path).ok();
        let g = self.inner.lock().unwrap();
        let now = Some(Head::Names(g.seq, g.last_hash.clone()));
        first == now || read_head_file(&self.head_path).ok() == now
    }
}

/// A [`Filter`], ready to be held against many records.
struct Wanted<'a> {
    category: Option<&'a str>,
    sandbox: Option<&'a str>,
    min: Option<Severity>,
    q: Option<String>,
    before: u64,
    limit: usize,
    all: bool,
    /// What a line of the file must contain to be worth parsing: one of each group.
    needles: Vec<Vec<String>>,
}

impl<'a> Wanted<'a> {
    fn new(f: &'a Filter) -> Self {
        let set = |s: &'a Option<String>| s.as_deref().filter(|s| !s.is_empty());
        let (category, sandbox, min) = (set(&f.category), set(&f.sandbox), f.min_severity.as_deref().and_then(Severity::parse));
        // As the log writes it. The same words can also stand elsewhere in a record, so a record
        // that has them is still looked at properly.
        let field = |name: &str, value: serde_json::Value| format!("\"{name}\":{value}");
        let mut needles = vec![];
        needles.extend(category.map(|c| vec![field("category", json!(c))]));
        needles.extend(sandbox.map(|s| vec![field("sandbox_id", json!(s))]));
        needles.extend(min.map(|m| {
            use Severity::*;
            [Info, Low, Medium, High, Critical].into_iter().filter(|s| *s >= m).map(|s| field("severity", json!(s))).collect()
        }));
        Self {
            category,
            sandbox,
            min,
            q: f.q.as_ref().map(|s| s.to_lowercase()).filter(|s| !s.is_empty()),
            before: f.before_seq.unwrap_or(u64::MAX),
            limit: f.limit.unwrap_or(500).min(5000),
            all: f.all == Some(true),
            needles,
        }
    }

    fn fits(&self, ev: &Event) -> bool {
        self.category.is_none_or(|c| ev.category == c)
            && self.sandbox.is_none_or(|s| ev.sandbox_id.as_deref() == Some(s))
            && self.min.is_none_or(|m| ev.severity >= m)
    }

    fn says(&self, text: &str) -> bool {
        self.q.as_ref().is_none_or(|q| text.to_lowercase().contains(q.as_str()))
    }

    /// Whether a record in memory is wanted.
    fn takes(&self, ev: &Event) -> bool {
        self.fits(ev) && (self.q.is_none() || self.says(&serde_json::to_string(ev).unwrap_or_default()))
    }

    /// The record in a line of the file, if it is wanted. Most lines are not, and are not parsed.
    fn pick(&self, line: &[u8]) -> Option<Event> {
        let text = std::str::from_utf8(line).ok()?;
        if !self.needles.iter().all(|group| group.iter().any(|n| text.contains(n.as_str()))) || !self.says(text) {
            return None;
        }
        serde_json::from_str::<Event>(text).ok().filter(|ev| self.fits(ev))
    }
}

/// Goes on where an earlier check stopped, `from` (the length read then, and the number and hash
/// of the last record), and reads up to `len`. The record it now ends with; `None`: that
/// earlier part does not end as it did, or something after it does not fit.
fn read_after(path: &Path, from: (u64, u64, String), len: u64) -> std::io::Result<Option<(u64, String)>> {
    let (start, seq, hash) = from;
    if len < start {
        return Ok(None);
    }
    let mut f = File::open(path)?;
    if start > 0 {
        let at = tail_start(&mut f, start - 1)?;
        let mut line = vec![0u8; (start - at) as usize];
        f.seek(SeekFrom::Start(at))?;
        f.read_exact(&mut line)?;
        let own = serde_json::from_slice(&line).ok().and_then(|v| line_hash_ok(&line, &v));
        if line.last() != Some(&b'\n') || own.as_ref() != Some(&hash) {
            return Ok(None);
        }
    }
    let r = scan(BufReader::with_capacity(BLOCK, f.take(len - start)), ScanFrom::After(seq, hash.clone()), true, |_| {});
    Ok(r.first.is_none().then(|| r.last.unwrap_or((seq, hash))))
}

/// What is wrong at one place of the chain (see [`scan`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakKind {
    /// The record's content does not match its own hash.
    Changed,
    /// The record does not follow the one before it: removed, inserted or moved records.
    Order,
    /// The line is no record any more (or could not be read).
    Unreadable,
}

/// The first place where the chain breaks, and how many places there are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    pub kind: BreakKind,
    /// The number the record claims (`None`: it has none).
    pub seq: Option<u64>,
    /// The number a record at this place must have.
    pub expected: u64,
    pub reason: String,
}

/// One readable record, as [`scan`] hands it on.
pub struct ScanLine<'a> {
    pub seq: u64,
    pub hash: &'a str,
    pub ts: &'a str,
    /// The content matches the hash.
    pub own: bool,
    pub value: &'a serde_json::Value,
}

/// Where a scan starts, and what it takes for granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanFrom {
    /// The log's first record.
    Genesis,
    /// The record after this one (its number and hash), for a part of a log.
    After(u64, String),
    /// Records picked from a log: only each record's own hash and that the numbers rise.
    Picked,
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    /// Records read before the first break (all of them when there is none).
    pub good: u64,
    /// Records read in all.
    pub records: u64,
    pub first: Option<Break>,
    /// The last one, where that is another.
    pub newest: Option<Break>,
    pub breaks: u64,
    /// The last readable record's number and the hash it claims.
    pub last: Option<(u64, String)>,
    /// The last record before the first break (the genesis hash before the first record).
    pub good_hash: String,
    /// The last record as the next one must name it. `None`: the file ends with a line that
    /// could not be read.
    pub tail: Option<(u64, String)>,
    /// It ended early because the disk or the system refused to read on.
    pub failed: bool,
    marks: Sha256,
}

/// Names a place where one record does not follow the other. AgentWarden's own next entry
/// after records were removed is such a place, so it can be named before that entry is written.
fn link_mark(last: (u64, &str), next: (u64, &str)) -> String {
    format!("link {} {} {} {}\n", last.0, last.1, next.0, next.1)
}

impl ScanReport {
    /// One hash over every break: the same for the same damage, whatever intact records follow.
    /// Empty: no break. `head`: the newest record as the daemon knows it; when the file ends
    /// elsewhere, that is a break too, and the one its next entry will show.
    pub fn digest(&self, head: Option<(u64, &str)>) -> String {
        let mut marks = self.marks.clone();
        let ahead = match (&self.tail, head) {
            (Some((seq, hash)), Some((s, h))) if *seq <= s && (*seq != s || hash != h) => Some(link_mark((*seq, hash), (s.saturating_add(1), h))),
            _ => None,
        };
        if self.breaks == 0 && ahead.is_none() {
            return String::new();
        }
        marks.update(ahead.unwrap_or_default());
        hex::encode(marks.finalize())
    }
}

/// Reads records and checks every link of the chain. After a break it goes on with the next
/// record (`stop` ends it there instead), so that the records behind it can still be compared
/// with fingerprints kept elsewhere. `each` sees every record that can be read, broken or not.
pub fn scan<R: BufRead>(r: R, from: ScanFrom, stop: bool, mut each: impl FnMut(&ScanLine)) -> ScanReport {
    let picked = from == ScanFrom::Picked;
    // What the next record must link to; `None` after a line that could not be read.
    let (mut last_seq, mut prev) = match from {
        ScanFrom::Genesis => (0, Some(GENESIS.to_string())),
        ScanFrom::After(seq, hash) => (seq, Some(hash)),
        ScanFrom::Picked => (0, None),
    };
    let mut out = ScanReport { good_hash: prev.clone().unwrap_or_else(|| GENESIS.into()), ..Default::default() };
    for (i, raw) in r.split(b'\n').enumerate() {
        let mut found: Option<Break> = None;
        let next = last_seq.saturating_add(1);
        let mut fail = |kind, seq, reason: String| {
            if found.is_none() {
                found = Some(Break { kind, seq, expected: next, reason });
            }
        };
        let (raw, dead) = match raw {
            Ok(b) => (b, None),
            Err(e) => (vec![], Some(e)),
        };
        if dead.is_none() && trim_ws(&raw).is_empty() {
            continue;
        }
        let parsed = match &dead {
            Some(e) => Err(format!("line {} could not be read: {e}", i + 1)),
            None => serde_json::from_slice::<serde_json::Value>(&raw).map_err(|e| format!("line {} is not valid JSON/UTF-8: {e}", i + 1)),
        };
        let (mut line, mut link) = (None, None);
        match &parsed {
            Err(why) => {
                fail(BreakKind::Unreadable, Some(next), why.clone());
                prev = None;
            }
            Ok(v) => {
                let seq = v.get("seq").and_then(|s| s.as_u64());
                let resync = prev.is_none() && !picked && out.breaks > 0;
                if picked {
                    if seq.is_none_or(|s| s <= last_seq) {
                        fail(BreakKind::Order, seq, format!("sequence out of order: {seq:?} after {last_seq}"));
                    }
                } else if !resync && seq != Some(next) {
                    fail(BreakKind::Order, seq, format!("sequence gap: expected {next} got {seq:?}"));
                }
                let claimed_prev = v.get("prev_hash").and_then(|h| h.as_str());
                if prev.is_some() && claimed_prev != prev.as_deref() {
                    fail(BreakKind::Order, seq, "prev_hash does not match previous record (record removed, inserted or reordered)".into());
                }
                let own = line_hash_ok(&raw, v);
                if own.is_none() {
                    fail(BreakKind::Changed, seq, "record content does not match its hash (record modified)".into());
                }
                if let (true, Some(s), Some(p), Some(c)) = (own.is_some(), seq, &prev, claimed_prev) {
                    link = Some(link_mark((last_seq, p), (s, c)));
                }
                let good = own.is_some();
                let hash = own.or_else(|| v.get("hash").and_then(|h| h.as_str()).map(str::to_string)).unwrap_or_default();
                last_seq = seq.unwrap_or(next);
                prev = if picked { None } else { Some(hash.clone()) };
                line = Some((last_seq, hash, v.get("ts").and_then(|t| t.as_str()).unwrap_or(""), good));
            }
        }
        if let Some(b) = found {
            out.breaks += 1;
            match link {
                // A sound record in the wrong place: named by what it does not follow.
                Some(l) => out.marks.update(l),
                None => {
                    out.marks.update((i as u64).to_le_bytes());
                    out.marks.update(Sha256::digest(trim_ws(&raw)));
                }
            }
            if out.first.is_none() {
                out.good = out.records;
                out.first = Some(b);
            } else {
                out.newest = Some(b);
            }
        }
        if let (Some((seq, hash, ts, own)), Ok(value)) = (&line, &parsed) {
            out.records += 1;
            each(&ScanLine { seq: *seq, hash, ts, own: *own, value });
            out.last = Some((*seq, hash.clone()));
            if out.first.is_none() {
                out.good_hash = hash.clone();
            }
        }
        out.failed = dead.is_some();
        if out.failed || (stop && out.first.is_some()) {
            break;
        }
    }
    if out.first.is_none() {
        out.good = out.records;
    }
    out.tail = prev.map(|h| (last_seq, h));
    out
}

impl VerifyReport {
    /// What reading a file from its first record on says about its chain.
    fn of(read: &std::io::Result<ScanReport>) -> Self {
        match read {
            Ok(r) => Self {
                ok: r.first.is_none(),
                records: r.good,
                first_bad_seq: r.first.as_ref().and_then(|b| b.seq),
                reason: r.first.as_ref().map(|b| b.reason.clone()),
                head_hash: r.good_hash.clone(),
            },
            Err(e) => Self { ok: false, records: 0, first_bad_seq: None, reason: Some(e.to_string()), head_hash: GENESIS.into() },
        }
    }
}

pub fn verify_file(path: &Path) -> VerifyReport {
    VerifyReport::of(&File::open(path).map(|f| scan(BufReader::with_capacity(BLOCK, f), ScanFrom::Genesis, true, |_| {})))
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod long_log_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        pub(crate) static FAIL_REPAIR: Cell<bool> = const { Cell::new(false) };
        /// How many more changes to files there are before the "process" ends.
        static STEPS: Cell<usize> = const { Cell::new(usize::MAX) };
    }

    pub(super) fn step() {
        STEPS.with(|s| match s.get() {
            usize::MAX => {}
            0 => {
                s.set(usize::MAX);
                std::panic::resume_unwind(Box::new("killed"))
            }
            n => s.set(n - 1),
        });
    }

    /// A start, three records and an orderly end, killed before the change to a file number `n`.
    /// Answers whether there were that many.
    fn killed_at(n: usize, p: &Path) -> bool {
        STEPS.with(|s| s.set(n));
        let r = std::panic::catch_unwind(|| {
            let log = AuditLog::open(p, "test").unwrap();
            for _ in 0..3 {
                log.record(Draft::new("process", "process.start", "test"));
            }
            log.anchor_now("shutdown");
        });
        STEPS.with(|s| s.set(usize::MAX));
        r.is_err()
    }

    /// The keys of what the starts so far have found.
    fn found(p: &Path) -> Vec<String> {
        lines(p).iter().filter(|e| e.action.starts_with("audit.head_")).map(|e| e.details["key"].as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn killed_between_any_two_changes_no_start_reports_a_loss_that_was_none() {
        type Prepare = fn(&Path);
        let run = |p: &Path, n: usize| {
            let log = AuditLog::open(p, "test").unwrap();
            for _ in 0..n {
                log.record(Draft::new("process", "process.start", "test"));
            }
        };
        fn append(p: &Path, b: &[u8]) {
            OpenOptions::new().append(true).open(p).unwrap().write_all(b).unwrap();
        }
        fn keep(p: &Path, n: usize) {
            let s = std::fs::read_to_string(p).unwrap();
            std::fs::write(p, s.lines().take(n).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
        }
        // What a start can find, and the beginning of the key when something is really wrong.
        let cases: [(&str, Prepare, Option<&str>); 10] = [
            ("the first start ever", |p| std::fs::remove_dir_all(p.parent().unwrap()).unwrap(), None),
            ("an ordinary one", |_| {}, None),
            ("a record that a power cut tore", |p| append(p, br#"{"seq":11,"id":"x","ts"#), None),
            ("zeros that a power cut left", |p| append(p, &[0; 300]), None),
            ("no line end", |p| { let b = std::fs::read(p).unwrap(); std::fs::write(p, &b[..b.len() - 1]).unwrap() }, None),
            ("a head file that is too long", |p| append(&p.with_extension("head"), b"0000\n"), None),
            ("the newest are missing", |p| keep(p, 6), Some("head:10:")),
            ("another record", |p| { std::fs::remove_file(p).unwrap(); let h = std::fs::read(p.with_extension("head")).unwrap(); let log = AuditLog::open(p, "other").unwrap(); (0..12).for_each(|_| { log.record(Draft::new("process", "x", "test")); }); drop(log); keep(p, 12); std::fs::write(p.with_extension("head"), h).unwrap() }, Some("head:10:")),
            ("no head file", |p| std::fs::remove_file(p.with_extension("head")).unwrap(), Some("nohead:")),
            ("a head file that says nothing", |p| std::fs::write(p.with_extension("head"), [0; 86]).unwrap(), Some("nohead:")),
        ];
        for (what, prepare, wrong) in cases {
            let mut n = 0;
            loop {
                let (dir, p) = tmp();
                run(&p, 10);
                prepare(&p);
                let killed = killed_at(n, &p);
                // The next one too, at some other place. Then two that end as they should.
                killed_at(n * 5 % 7, &p);
                run(&p, 1);
                run(&p, 1);
                let (f, v) = (found(&p), verify_file(&p));
                match wrong {
                    None => assert_eq!(f, [""; 0], "{what}, killed before change {n}"),
                    // Never forgotten, whatever moment the first start got to.
                    Some(key) => assert!(!f.is_empty() && f.iter().all(|k| k.starts_with(key)), "{what}, killed before change {n}: {f:?}"),
                }
                if wrong == Some("head:10:") {
                    // Found twice because the first was killed right then: one key, one finding.
                    assert!(f.iter().all(|k| *k == f[0]), "{what}, {n}: {f:?}");
                }
                assert!(v.ok, "{what}, killed before change {n}: {v:?}");
                assert_eq!(std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".new")).count(), 0);
                let _ = std::fs::remove_dir_all(dir);
                if !killed {
                    break;
                }
                n += 1;
            }
            assert!(n >= 7, "{what}: only {n} changes");
        }
    }

    /// The same while a log is written again that somebody took away.
    #[test]
    fn killed_while_the_log_is_written_again_the_next_start_has_it_or_says_so() {
        for n in 0.. {
            let (dir, p) = tmp();
            let log = AuditLog::open(&p, "test").unwrap();
            for _ in 0..10 {
                log.record(Draft::new("process", "process.start", "test"));
            }
            std::fs::remove_file(&p).unwrap();
            STEPS.with(|s| s.set(n));
            let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(log.record(Draft::new("process", "process.start", "test"))))).is_err();
            STEPS.with(|s| s.set(usize::MAX));
            drop(log);
            let log = AuditLog::open(&p, "test").unwrap();
            let (said, r) = (found(&p), log.verify());
            if n == 0 {
                // It had not begun yet: they are gone, and the next start knows that.
                assert!(killed && said.len() == 1 && said[0].starts_with("head:10:"), "{said:?}");
            } else {
                assert!(said.is_empty() && r.ok && r.records >= if killed { 10 } else { 12 }, "killed before change {n}: {said:?} {r:?}");
            }
            drop(log);
            let _ = std::fs::remove_dir_all(dir);
            if !killed {
                assert!(n >= 5, "{n} changes");
                return;
            }
        }
    }

    /// The process that the next test kills.
    #[test]
    #[ignore = "started by the test below"]
    fn writes_until_it_is_killed() {
        let Some(p) = std::env::var_os("WARDEN_TEST_KILLED_LOG").map(PathBuf::from) else { return };
        for round in 0u64.. {
            let log = AuditLog::open(&p, "test").unwrap();
            log.set_notifier(Arc::new(Collect::default()));
            for i in 0..round % 17 {
                log.record(Draft::new("process", "process.start", "test").details(json!({ "text": "x".repeat(i as usize * 90) })));
            }
            // (It waits for the disk, which takes longer than all the rest together.)
            if round % 8 == 5 {
                log.anchor_now("shutdown");
            }
        }
    }

    #[test]
    fn a_killed_process_loses_nothing_and_no_start_says_so() {
        // More with WARDEN_TEST_KILLS=500.
        let rounds = std::env::var("WARDEN_TEST_KILLS").ok().and_then(|n| n.parse().ok()).unwrap_or(25u32);
        let (dir, p) = tmp();
        let mut before = 0;
        for n in 0..rounds {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            c.args(["--exact", "audit::tests::writes_until_it_is_killed", "--ignored"]).env("WARDEN_TEST_KILLED_LOG", &p);
            c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            #[cfg(windows)]
            std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // no window
            let mut child = c.spawn().unwrap();
            let len = || std::fs::metadata(&p).map_or(0, |m| m.len());
            let (began, t) = (len(), Instant::now());
            while len() == began && t.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_micros((uuid::Uuid::new_v4().as_u128() % 60_000) as u64));
            child.kill().unwrap();
            child.wait().unwrap();
            let log = AuditLog::open(&p, "test").unwrap();
            assert_eq!(log.snapshot().startup_problem, None, "round {n}");
            let r = log.verify();
            assert!(r.ok && r.records > before, "round {n}: {r:?}");
            before = r.records;
        }
        assert_eq!(found(&p), [""; 0]);
        println!("killed {rounds} times, {before} records");
        let _ = std::fs::remove_dir_all(dir);
    }

    fn tmp() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("warden-test-{}", crate::short_id()));
        let p = dir.join("audit.jsonl");
        (dir, p)
    }

    fn lines(p: &Path) -> Vec<Event> {
        std::fs::read_to_string(p).unwrap().lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[test]
    fn chain_detects_tampering() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for i in 0..5 {
            log.record(Draft::new("process", "process.start", "test").resource(format!("p{i}")));
        }
        assert!(verify_file(&p).ok);
        assert!(log.verify().ok);
        let text = std::fs::read_to_string(&p).unwrap().replace("p3", "pX");
        std::fs::write(&p, text).unwrap();
        let r = verify_file(&p);
        assert!(!r.ok);
        assert_eq!(r.first_bad_seq, Some(4));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn floats_verify_after_round_trip() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        let vals = [0.0108, 1e-7, 0.1 + 0.2, 0.23966400000000002, 1.0479935999999999, 0.021897200000000002, 3.0e-6 * 7.0];
        for v in vals {
            log.record(Draft::new("api", "api.response", "test").details(json!({ "cost_usd": v, "nested": { "x": [v, v * 3.3] } })));
        }
        let mut total = 0.0f64;
        for i in 0..300 {
            let c = i as f64 * 0.000003 + 0.0000153 * (i % 7) as f64;
            total += c;
            log.record(Draft::new("api", "api.response", "test").details(json!({ "cost_usd": c, "sandbox_total_usd": total })));
        }
        let r = verify_file(&p);
        assert!(r.ok, "{:?}", r.reason);
        assert!(log.verify().ok);
        // The old parse-and-reprint scheme fails on some of these records.
        let legacy_failures = std::fs::read_to_string(&p).unwrap().lines()
            .filter(|l| { let v: serde_json::Value = serde_json::from_str(l).unwrap(); legacy_hash(v.clone()) != v["hash"].as_str().unwrap() })
            .count();
        assert!(legacy_failures > 0, "test values no longer exercise the float round-trip problem");
        drop(log);
        // Reopen (parses the floats back) and keep chaining.
        let log = AuditLog::open(&p, "test").unwrap();
        log.record(Draft::new("api", "api.response", "test").details(json!({ "cost_usd": 0.1 + 0.2 })));
        let r = log.verify();
        assert!(r.ok, "{:?}", r.reason);
        // Changing a float digit is still detected.
        let text = std::fs::read_to_string(&p).unwrap().replacen("0.0108", "0.0109", 1);
        std::fs::write(&p, text).unwrap();
        assert_eq!(verify_file(&p).first_bad_seq, Some(1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_format_still_verifies() {
        let (dir, p) = tmp();
        std::fs::create_dir_all(&dir).unwrap();
        let mut prev = GENESIS.to_string();
        let mut text = String::new();
        for i in 1..=3u64 {
            let mut ev: Event = serde_json::from_value(json!({
                "seq": i, "id": format!("id{i}"), "ts": "2026-01-01T00:00:00.000Z", "sandbox_id": null, "agent_id": null, "os": "test",
                "category": "process", "action": "process.start", "resource": format!("p{i}"), "process": null, "network": null,
                "permission": null, "result": "ok", "severity": "info", "source": "test", "details": null, "prev_hash": prev, "hash": ""
            })).unwrap();
            // Old writer: struct field order, hash over the sorted re-serialization.
            ev.hash = legacy_hash(serde_json::to_value(&ev).unwrap());
            prev = ev.hash.clone();
            text.push_str(&serde_json::to_string(&ev).unwrap());
            text.push('\n');
        }
        std::fs::write(&p, text).unwrap();
        let r = verify_file(&p);
        assert!(r.ok, "{:?}", r.reason);
        let log = AuditLog::open(&p, "test").unwrap();
        assert_eq!(log.head().0, 4); // 3 records + audit.head_missing
        log.record(Draft::new("process", "process.start", "test"));
        let r = log.verify();
        assert!(!r.ok, "a deleted head file must not verify as intact");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn write_failure_is_surfaced_and_recovered() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        log.record(Draft::new("process", "process.start", "test"));
        // Swap in a read-only handle so writes fail.
        let saved = {
            let mut g = log.inner.lock().unwrap();
            std::mem::replace(&mut g.file, Opened::new(OpenOptions::new().read(true), &p, false).unwrap())
        };
        log.record(Draft::new("process", "process.start", "test").resource("hidden"));
        log.record(Draft::new("process", "process.start", "test"));
        let h = log.write_health();
        assert!(!h.ok);
        assert_eq!(h.first_unwritten_seq, Some(2));
        assert_eq!(h.pending, 3); // two records + audit.write_failed
        let r = log.verify();
        assert!(!r.ok);
        assert_eq!(r.first_bad_seq, Some(2));
        assert_eq!(lines(&p).len(), 1);
        log.inner.lock().unwrap().file = saved;
        log.record(Draft::new("process", "process.start", "test"));
        assert!(log.write_health().ok);
        let r = log.verify();
        assert!(r.ok, "{:?}", r.reason);
        let evs = lines(&p);
        let actions: Vec<_> = evs.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(actions, ["process.start", "process.start", "audit.write_failed", "process.start", "process.start", "audit.write_recovered"]);
        assert_eq!(evs[1].resource.as_deref(), Some("hidden"));
        assert!(evs.iter().enumerate().all(|(i, e)| e.seq == i as u64 + 1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn torn_tail_is_quarantined() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for _ in 0..3 {
            log.record(Draft::new("process", "process.start", "test"));
        }
        drop(log);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"seq\":4,\"id\":\"abc\",\"ts\":\"20").unwrap();
        drop(f);
        let log = AuditLog::open(&p, "test").unwrap();
        let rec = log.query(&Filter { category: Some("audit".into()), ..Default::default() });
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].action, "audit.recovered");
        assert_eq!(rec[0].seq, 4);
        let q = rec[0].details["quarantine"].as_str().unwrap();
        assert_eq!(std::fs::read(q).unwrap(), b"{\"seq\":4,\"id\":\"abc\",\"ts\":\"20");
        log.record(Draft::new("control", "daemon.start", "test"));
        let r = log.verify();
        assert!(r.ok, "{:?}", r.reason);
        assert_eq!(r.records, 5);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_newline_is_repaired() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for _ in 0..3 {
            log.record(Draft::new("process", "process.start", "test"));
        }
        drop(log);
        let t = std::fs::read(&p).unwrap();
        std::fs::write(&p, &t[..t.len() - 1]).unwrap();
        let log = AuditLog::open(&p, "test").unwrap();
        log.record(Draft::new("control", "daemon.start", "test"));
        let r = log.verify();
        assert!(r.ok, "{:?}", r.reason);
        assert_eq!(lines(&p).iter().map(|e| e.action.as_str()).collect::<Vec<_>>()[3], "audit.recovered");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn non_utf8_line_fails_verification_but_open_works() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for i in 0..4 {
            log.record(Draft::new("process", "process.start", "test").resource(format!("p{i}")));
        }
        drop(log);
        let mut b = std::fs::read(&p).unwrap();
        let pos = b.windows(2).position(|w| w == b"p2").unwrap();
        b[pos] = 0xFF;
        std::fs::write(&p, b).unwrap();
        let r = verify_file(&p);
        assert!(!r.ok);
        assert_eq!(r.first_bad_seq, Some(3));
        let log = AuditLog::open(&p, "test").unwrap();
        assert!(!log.verify().ok);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tail_truncation_is_detected() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for _ in 0..5 {
            log.record(Draft::new("process", "process.start", "test"));
        }
        let text = std::fs::read_to_string(&p).unwrap();
        let keep: String = text.lines().take(3).map(|l| format!("{l}\n")).collect();
        std::fs::write(&p, &keep).unwrap();
        assert!(verify_file(&p).ok);
        // While running: the in-memory head catches it.
        let r = log.verify();
        assert!(!r.ok);
        assert_eq!(r.first_bad_seq, Some(4));
        drop(log);
        // Across a restart: the head file catches it.
        std::fs::write(&p, &keep).unwrap();
        let log = AuditLog::open(&p, "test").unwrap();
        let ev = log.query(&Filter::default());
        assert_eq!(ev[0].action, "audit.head_mismatch");
        assert_eq!(ev[0].severity, Severity::Critical);
        let r = log.verify();
        assert!(!r.ok);
        assert!(r.reason.unwrap().contains("started"));
        drop(log);
        // A clean restart after that is fine again.
        let log = AuditLog::open(&p, "test").unwrap();
        assert!(log.verify().ok);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn since_seq_is_oldest_first() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for i in 0..10 {
            log.record(Draft::new(if i % 2 == 0 { "process" } else { "network" }, "x", "test"));
        }
        let seqs = |f: Filter| log.query(&f).iter().map(|e| e.seq).collect::<Vec<_>>();
        assert_eq!(seqs(Filter { limit: Some(3), ..Default::default() }), [10, 9, 8]);
        assert_eq!(seqs(Filter { since_seq: Some(3), limit: Some(2), ..Default::default() }), [4, 5]);
        assert_eq!(seqs(Filter { since_seq: Some(3), limit: Some(100), category: Some("process".into()), ..Default::default() }), [5, 7, 9]);
        assert_eq!(seqs(Filter { since_seq: Some(3), before_seq: Some(6), ..Default::default() }), [4, 5]);
        assert_eq!(seqs(Filter { before_seq: Some(6), limit: Some(2), ..Default::default() }), [5, 4]);
        assert!(seqs(Filter { since_seq: Some(10), ..Default::default() }).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn broadcast_order_matches_seq() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        let mut rx = log.subscribe();
        let hs: Vec<_> = (0..4)
            .map(|_| {
                let log = log.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        log.record(Draft::new("process", "x", "test"));
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let mut last = 0;
        let mut n = 0;
        while let Ok(ev) = rx.try_recv() {
            assert_eq!(ev.seq, last + 1);
            last = ev.seq;
            n += 1;
        }
        assert_eq!(n, 800);
        assert!(log.verify().ok);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn line_keeps_struct_field_order() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        let ev = log.record(Draft::new("process", "process.start", "test").details(json!({ "z": 1, "a": 2 })));
        let line = std::fs::read_to_string(&p).unwrap();
        assert!(line.starts_with("{\"seq\":1,\"id\":"), "{line}");
        assert!(line.trim_end().ends_with(&format!(",\"prev_hash\":\"{GENESIS}\",\"hash\":\"{}\"}}", ev.hash)), "{line}");
        assert_eq!(compute_hash(&ev), ev.hash);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn deleted_head_file_is_detected() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for _ in 0..5 {
            log.record(Draft::new("process", "process.start", "test"));
        }
        drop(log);
        let hp = p.with_extension("head");
        // Delete the head file and cut records off the end of the log.
        std::fs::remove_file(&hp).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        let keep: String = text.lines().take(3).map(|l| format!("{l}\n")).collect();
        std::fs::write(&p, &keep).unwrap();
        assert!(verify_file(&p).ok);
        let log = AuditLog::open(&p, "test").unwrap();
        let ev = log.query(&Filter::default());
        assert_eq!(ev[0].action, "audit.head_mismatch");
        assert_eq!(ev[0].severity, Severity::Critical);
        assert!(!log.write_health().ok);
        let r = log.verify();
        assert!(!r.ok);
        assert!(r.reason.unwrap().contains("missing"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_tail_repair_does_not_block_start() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for _ in 0..3 {
            log.record(Draft::new("process", "process.start", "test"));
        }
        drop(log);
        let torn = b"{\"seq\":4,\"id\":\"abc\",\"ts\":\"20";
        OpenOptions::new().append(true).open(&p).unwrap().write_all(torn).unwrap();
        FAIL_REPAIR.with(|f| f.set(true));
        let log = AuditLog::open(&p, "test").unwrap();
        log.record(Draft::new("control", "daemon.start", "test"));
        let h = log.write_health();
        assert!(!h.ok);
        assert_eq!(h.first_unwritten_seq, Some(4));
        assert!(h.last_error.unwrap().contains("incomplete last line"));
        assert!(!log.verify().ok);
        // Nothing was appended to the torn line.
        assert!(std::fs::read(&p).unwrap().ends_with(torn));
        // The disk recovers: the tail is quarantined and the held records follow.
        FAIL_REPAIR.with(|f| f.set(false));
        log.record(Draft::new("process", "process.start", "test"));
        assert!(log.write_health().ok);
        let r = log.verify();
        assert!(r.ok, "{:?}", r.reason);
        let actions: Vec<_> = lines(&p).into_iter().map(|e| e.action).collect();
        assert_eq!(&actions[3..], ["audit.repair_failed", "audit.write_failed", "daemon.start", "process.start", "audit.recovered", "audit.write_recovered"]);
        drop(log);
        let log = AuditLog::open(&p, "test").unwrap();
        assert!(log.verify().ok);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[derive(Default)]
    struct Collect(Mutex<Vec<String>>);
    impl AuditNotifier for Collect {
        fn internal_event(&self, ev: &Event) {
            self.0.lock().unwrap().push(format!("event {} {}", ev.seq, ev.action));
        }
        fn anchor(&self, seq: u64, head_hash: &str, reason: &str) {
            assert!(is_hex64(head_hash));
            self.0.lock().unwrap().push(format!("anchor {seq} {reason}"));
        }
    }

    #[test]
    fn notifier_gets_internal_events_and_anchors() {
        let (dir, p) = tmp();
        let log = AuditLog::open(&p, "test").unwrap();
        for _ in 0..3 {
            log.record(Draft::new("process", "process.start", "test"));
        }
        drop(log);
        std::fs::remove_file(p.with_extension("head")).unwrap();
        // Recorded while opening, before any notifier exists.
        let log = AuditLog::open(&p, "test").unwrap();
        let c = Arc::new(Collect::default());
        log.set_notifier(c.clone());
        assert_eq!(*c.0.lock().unwrap(), ["event 4 audit.head_mismatch", "anchor 4 start"]);
        for _ in 0..ANCHOR_EVERY {
            log.record(Draft::new("process", "process.start", "test"));
        }
        log.anchor_now("shutdown");
        let n = 4 + ANCHOR_EVERY;
        assert_eq!(c.0.lock().unwrap()[2..], [format!("anchor {n} periodic"), format!("anchor {n} shutdown")]);
        // Ordinary records are not handed over (the daemon mirrors those itself).
        assert_eq!(c.0.lock().unwrap().len(), 4);
        // One that is anchored itself is handed over at once, and none takes its place.
        *log.notifier.lock().unwrap() = None;
        let ev = log.record_anchored(Draft::new("auditcheck", "auditcheck.known", "user"), "known");
        log.anchor_now("periodic");
        log.anchor_now("periodic");
        log.set_notifier(c.clone());
        assert_eq!(c.0.lock().unwrap()[4..], [format!("anchor {} known", ev.seq), format!("anchor {} start", ev.seq)]);
        let _ = std::fs::remove_dir_all(dir);
    }
}
