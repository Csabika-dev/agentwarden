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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const RECENT_CAP: usize = 50_000;
/// Records kept in memory while the disk refuses writes. Past this, new
/// records are dropped from the file (still chained in memory) and counted.
const PENDING_CAP: usize = 100_000;
/// Hand the head to the notifier after this many records...
pub const ANCHOR_EVERY: u64 = 1000;
/// ...or when a record is written this long after the last anchor.
pub const ANCHOR_INTERVAL: Duration = Duration::from_secs(600);
/// Notices kept for a notifier that has not been set yet.
const OUTBOX_CAP: usize = 1000;

/// Receives what the audit log cannot keep safe on its own: the events it
/// records about itself (they do not pass through the daemon's own record
/// path) and copies of its head, so the daemon can write them somewhere the
/// data directory's owner cannot rewrite, such as the Windows event log.
/// Called outside the log's lock; it may call back into the log.
pub trait AuditNotifier: Send + Sync {
    /// An event in category "audit" that the log recorded about itself:
    /// audit.write_failed (Critical), audit.write_recovered (High),
    /// audit.recovered (High), audit.head_mismatch (Critical/High),
    /// audit.head_missing (Critical: the head file was deleted).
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
}

struct Inner {
    /// The last line of the file is an incomplete record that could not be
    /// removed yet; nothing is appended until it is.
    tail_dirty: bool,
    /// Notices waiting for the notifier, oldest first.
    outbox: VecDeque<Notice>,
    anchored_seq: u64,
    anchored_at: Instant,
    file: File,
    head_file: Option<File>,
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
    /// Integrity problem found when the log was opened (head file mismatch).
    startup_problem: Option<String>,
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
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub records: u64,
    pub first_bad_seq: Option<u64>,
    pub reason: Option<String>,
    pub head_hash: String,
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
}

/// See [`AuditLog::snapshot`].
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub len: u64,
    /// The log's head as the daemon holds it in memory.
    pub seq: u64,
    pub hash: String,
    /// Records the disk does not hold (yet).
    pub pending: u64,
    pub startup_problem: Option<String>,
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

fn read_head_file(p: &Path) -> Option<Option<(u64, String)>> {
    let s = std::fs::read_to_string(p).ok()?;
    let mut it = s.split_whitespace();
    let parsed = (|| {
        let seq = it.next()?.parse::<u64>().ok()?;
        let hash = it.next()?.to_string();
        (hash == GENESIS || is_hex64(&hash)).then_some((seq, hash))
    })();
    Some(parsed)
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
    OpenOptions::new().write(true).open(path)?.set_len(cut)?;
    Ok(Some(json!({ "repair": "partial_record_removed", "dropped_bytes": tail.len(), "fragment_sha256": sha256_hex(&tail),
        "quarantine": q.to_string_lossy(),
        "note": "the last line was an incomplete record (daemon stopped mid-write); it was moved to the quarantine file and the chain continues from the last complete record" })))
}

impl AuditLog {
    pub fn open(path: &Path, os: &str) -> Result<Arc<Self>> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let head_path = path.with_extension("head");
        let head_on_disk = read_head_file(&head_path);
        // A torn tail that cannot be removed now (e.g. disk full) must not stop
        // the daemon: nothing is appended until a later write removes it.
        let (recovered, repair_error) = match repair_tail(path) {
            Ok(r) => (r, None),
            Err(e) => (None, Some(e.to_string())),
        };

        let mut recent = VecDeque::new();
        let mut last_hash = GENESIS.to_string();
        let mut seq = 0;
        let mut skipped_lines = 0u64;
        let head_seq = head_on_disk.as_ref().and_then(|h| h.as_ref()).map(|h| h.0);
        let mut hash_at_head_seq: Option<String> = None;
        // Whether the last record is in the exact-bytes format, i.e. was
        // written by a version that keeps a head file.
        let mut last_is_current = false;
        if path.exists() {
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
                        if recent.len() > RECENT_CAP {
                            recent.pop_front();
                        }
                    }
                    // Unreadable lines (bad JSON or UTF-8) are skipped here; verify() reports them.
                    Err(_) => skipped_lines += 1,
                }
            }
        }

        // Compare the log with the head written by the previous run.
        let mut head_event: Option<Draft> = None;
        let mut startup_problem = None;
        match &head_on_disk {
            Some(Some((hs, hh))) => {
                let problem = if *hs > seq {
                    Some(format!("head file says the log reached seq {hs} but the log ends at seq {seq}: records were removed from the end of the log, the file was replaced, or records were lost while writes were failing"))
                } else if *hs > 0 && hash_at_head_seq.as_deref() != Some(hh.as_str()) {
                    Some(format!("record #{hs} in the log does not match the head file: the log was rewritten or replaced"))
                } else {
                    None
                };
                if let Some(p) = problem {
                    head_event = Some(Draft::new("audit", "audit.head_mismatch", "daemon").severity(Severity::Critical).result("error")
                        .details(json!({ "problem": p, "head_file_seq": hs, "head_file_hash": hh, "log_seq": seq, "log_head_hash": last_hash })));
                    startup_problem = Some(p);
                }
            }
            Some(None) => {
                let p = "the audit head file is unreadable, so truncation of the log before this start cannot be ruled out".to_string();
                head_event = Some(Draft::new("audit", "audit.head_mismatch", "daemon").severity(Severity::High).result("error")
                    .details(json!({ "problem": p, "log_seq": seq })));
                startup_problem = Some(p);
            }
            None if seq > 0 && last_is_current => {
                let p = "the audit head file is missing although the log was written by a version that keeps one: it was deleted, so records removed from the end of the log (or a replaced log) before this start cannot be ruled out".to_string();
                head_event = Some(Draft::new("audit", "audit.head_mismatch", "daemon").severity(Severity::Critical).result("error")
                    .details(json!({ "problem": p, "log_seq": seq, "log_head_hash": last_hash })));
                startup_problem = Some(p);
            }
            None if seq > 0 => {
                // Every version that writes a log also writes its head file, so a
                // missing head next to a non-empty log means it was deleted.
                let p = "the log's head checkpoint file is missing; records may have been removed from the end of the log or the log replaced while AgentWarden was stopped".to_string();
                head_event = Some(Draft::new("audit", "audit.head_missing", "daemon").severity(Severity::Critical)
                    .details(json!({ "log_seq": seq, "problem": p })));
                startup_problem = Some(p);
            }
            None => {}
        }

        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let good_len = file.metadata()?.len();
        let head_file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&head_path).ok();
        let (tx, _) = broadcast::channel(4096);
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
                last_hash,
                seq,
                recent,
                good_len,
                pending: VecDeque::new(),
                dropped: 0,
                degraded: None,
                startup_problem,
            }),
            tx,
            notifier: Mutex::new(None),
            delivering: Mutex::new(()),
        });
        {
            let mut g = log.inner.lock().unwrap();
            if let Some(hf) = g.head_file.as_mut() {
                let _ = hf.set_len(0);
            }
            log.write_head(&mut g);
            if let Some(mut details) = recovered {
                details["skipped_unreadable_lines"] = json!(skipped_lines);
                log.record_internal(&mut g, Draft::new("audit", "audit.recovered", "daemon").severity(Severity::High).result("error").details(details));
            }
            if let Some(d) = head_event {
                log.record_internal(&mut g, d);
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
        {
            let mut g = self.inner.lock().unwrap();
            Self::push_anchor(&mut g, reason, false);
        }
        self.deliver();
    }

    /// Records `d` and hands out an anchor of exactly this record, with `reason`: proof
    /// outside the data folder that the record was written, and when.
    pub fn record_anchored(&self, d: Draft, reason: &str) -> Event {
        let ev = {
            let mut g = self.inner.lock().unwrap();
            let before = g.seq;
            let ev = self.record_locked(&mut g, d);
            if g.seq == before + 1 {
                Self::push_anchor(&mut g, reason, true);
            } else {
                // Records about the log itself followed in the same moment: the anchor is
                // still this record's.
                g.outbox.push_back(Notice::Anchor { seq: ev.seq, hash: ev.hash.clone(), reason: reason.to_string(), keep: true });
            }
            ev
        };
        self.deliver();
        ev
    }

    fn push_anchor(g: &mut Inner, reason: &str, keep: bool) {
        g.outbox.retain(|n| !matches!(n, Notice::Anchor { keep: false, .. }));
        g.outbox.push_back(Notice::Anchor { seq: g.seq, hash: g.last_hash.clone(), reason: reason.to_string(), keep });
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
        let ev = {
            let mut g = self.inner.lock().unwrap();
            self.record_locked(&mut g, d)
        };
        self.deliver();
        ev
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
        g.seq += 1;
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
        if g.recent.len() > RECENT_CAP {
            g.recent.pop_front();
        }
        let follow_ups = self.persist(g, line, ev.seq);
        self.write_head(g);
        // Broadcast under the lock so subscribers always see strictly increasing seq.
        // broadcast::Sender::send never blocks.
        let _ = self.tx.send(ev.clone());
        if g.seq - g.anchored_seq >= ANCHOR_EVERY || g.anchored_at.elapsed() >= ANCHOR_INTERVAL {
            Self::push_anchor(g, "periodic", false);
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
        let mut out = Vec::new();
        let mut err: Option<String> = None;
        if g.tail_dirty {
            // Retry removing the torn last line found at startup before appending.
            match repair_tail(&self.path) {
                Ok(rep) => {
                    g.tail_dirty = false;
                    match g.file.metadata() {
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
                match g.file.write_all(l) {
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
            if let Some(d) = g.degraded.as_mut() {
                d.error = msg;
                return out;
            }
            eprintln!("AUDIT LOG WRITE FAILED at seq {seq}: {msg}; records are held in memory until the disk accepts writes");
            g.degraded = Some(Degraded { since: crate::now_rfc3339(), first_seq: seq, error: msg.clone() });
            out.push(Draft::new("audit", "audit.write_failed", "daemon").severity(Severity::Critical).result("error").details(json!({
                "error": msg, "first_unwritten_seq": seq,
                "note": "audit records are held in memory and written in order once the disk accepts writes again; if the daemon stops before then they are lost and the next start reports the gap"
            })));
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

    fn write_head(&self, g: &mut Inner) {
        let line = format!("{:020} {}\n", g.seq, g.last_hash);
        if let Some(f) = g.head_file.as_mut() {
            let _ = f.seek(SeekFrom::Start(0)).and_then(|_| f.write_all(line.as_bytes()));
        }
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
            ok: g.degraded.is_none() && g.pending.is_empty() && g.dropped == 0 && g.startup_problem.is_none(),
            pending: g.pending.len(),
            dropped: g.dropped,
            failing_since: g.degraded.as_ref().map(|d| d.since.clone()),
            first_unwritten_seq: g.degraded.as_ref().map(|d| d.first_seq),
            last_error: g.degraded.as_ref().map(|d| d.error.clone()),
            startup_problem: g.startup_problem.clone(),
        }
    }

    /// Query over the in-memory window. Without `since_seq` results are
    /// newest-first. With `since_seq` they are the oldest `limit` matching
    /// events with seq > since_seq, in ascending seq order (for backfill).
    pub fn query(&self, f: &Filter) -> Vec<Event> {
        let g = self.inner.lock().unwrap();
        let min = f.min_severity.as_deref().and_then(Severity::parse);
        let q = f.q.as_ref().map(|s| s.to_lowercase()).filter(|s| !s.is_empty());
        let limit = f.limit.unwrap_or(500).min(5000);
        let matches = |ev: &Event| -> bool {
            if let Some(c) = &f.category {
                if !c.is_empty() && &ev.category != c {
                    return false;
                }
            }
            if let Some(sb) = &f.sandbox {
                if !sb.is_empty() && ev.sandbox_id.as_deref() != Some(sb.as_str()) {
                    return false;
                }
            }
            if let Some(m) = min {
                if ev.severity < m {
                    return false;
                }
            }
            if let Some(q) = &q {
                let s = serde_json::to_string(ev).unwrap_or_default().to_lowercase();
                if !s.contains(q.as_str()) {
                    return false;
                }
            }
            true
        };
        let mut out = Vec::new();
        if limit == 0 {
            return out;
        }
        if let Some(s) = f.since_seq {
            let start = g.recent.partition_point(|e| e.seq <= s);
            for ev in g.recent.range(start..) {
                if ev.seq <= s {
                    continue;
                }
                if let Some(b) = f.before_seq {
                    if ev.seq >= b {
                        break;
                    }
                }
                if !matches(ev) {
                    continue;
                }
                out.push(ev.clone());
                if out.len() >= limit {
                    break;
                }
            }
            return out;
        }
        for ev in g.recent.iter().rev() {
            if let Some(b) = f.before_seq {
                if ev.seq >= b {
                    continue;
                }
            }
            if !matches(ev) {
                continue;
            }
            out.push(ev.clone());
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    /// What a check of the file needs to know, taken at one moment: the file can then be read
    /// up to `len` without holding back new records (the log is only ever appended to).
    pub fn snapshot(&self) -> Snapshot {
        let g = self.inner.lock().unwrap();
        Snapshot { len: g.good_len, seq: g.seq, hash: g.last_hash.clone(), pending: g.pending.len() as u64 + g.dropped, startup_problem: g.startup_problem.clone() }
    }

    /// Re-reads the file on disk and re-verifies every link of the chain, then
    /// checks that the file reaches the head the daemon holds in memory and the
    /// head file, and that writes are not failing.
    pub fn verify(&self) -> VerifyReport {
        self.verify_with_len().0
    }

    /// [`Self::verify`], and the length of the file it covers.
    pub fn verify_with_len(&self) -> (VerifyReport, u64) {
        let g = self.inner.lock().unwrap(); // block writers while verifying
        let len = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        (self.verify_locked(&g), len)
    }

    fn verify_locked(&self, g: &Inner) -> VerifyReport {
        let mut r = verify_file(&self.path);
        if !r.ok {
            return r;
        }
        let short = |h: &str| h.chars().take(12).collect::<String>();
        let problem: Option<(Option<u64>, String)> = if let Some(d) = &g.degraded {
            Some((Some(d.first_seq), format!(
                "audit log writes have been failing since {} ({}): {} record(s) from #{} exist only in memory and are not on disk yet",
                d.since, d.error, g.pending.len(), d.first_seq)))
        } else if !g.pending.is_empty() || g.dropped > 0 {
            Some((Some(r.records + 1), format!("{} record(s) not written to disk ({} dropped)", g.pending.len(), g.dropped)))
        } else if r.records != g.seq || r.head_hash != g.last_hash {
            Some((Some(r.records.min(g.seq) + 1), format!(
                "the log on disk ends at #{} ({}) but the daemon's head is #{} ({}): records were removed from the end of the log or the file was replaced",
                r.records, short(&r.head_hash), g.seq, short(&g.last_hash))))
        } else if read_head_file(&self.head_path) != Some(Some((g.seq, g.last_hash.clone()))) {
            Some((None, "the audit head file does not match the log head (head file modified, deleted or unwritable)".into()))
        } else {
            g.startup_problem.as_ref().map(|p| (None, format!("problem found when the daemon started: {p}")))
        };
        if let Some((first, why)) = problem {
            r.ok = false;
            r.first_bad_seq = first;
            r.reason = Some(why);
        }
        r
    }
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
    pub breaks: u64,
    /// The last readable record's number and the hash it claims.
    pub last: Option<(u64, String)>,
    /// The last record before the first break (the genesis hash before the first record).
    pub good_hash: String,
    /// The last record as the next one must name it. `None`: the file ends with a line that
    /// could not be read.
    pub tail: Option<(u64, String)>,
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
            (Some((seq, hash)), Some((s, h))) if *seq <= s && (*seq != s || hash != h) => Some(link_mark((*seq, hash), (s + 1, h))),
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
        let mut fail = |kind, seq, reason: String| {
            if found.is_none() {
                found = Some(Break { kind, seq, expected: last_seq + 1, reason });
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
                fail(BreakKind::Unreadable, Some(last_seq + 1), why.clone());
                prev = None;
            }
            Ok(v) => {
                let seq = v.get("seq").and_then(|s| s.as_u64());
                let resync = prev.is_none() && !picked && out.breaks > 0;
                if picked {
                    if seq.is_none_or(|s| s <= last_seq) {
                        fail(BreakKind::Order, seq, format!("sequence out of order: {seq:?} after {last_seq}"));
                    }
                } else if !resync && seq != Some(last_seq + 1) {
                    fail(BreakKind::Order, seq, format!("sequence gap: expected {} got {:?}", last_seq + 1, seq));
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
                last_seq = seq.unwrap_or(last_seq + 1);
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
        if dead.is_some() || (stop && out.first.is_some()) {
            break;
        }
    }
    if out.first.is_none() {
        out.good = out.records;
    }
    out.tail = prev.map(|h| (last_seq, h));
    out
}

pub fn verify_file(path: &Path) -> VerifyReport {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return VerifyReport { ok: false, records: 0, first_bad_seq: None, reason: Some(e.to_string()), head_hash: GENESIS.into() }
        }
    };
    let r = scan(BufReader::new(file), ScanFrom::Genesis, true, |_| {});
    VerifyReport { ok: r.first.is_none(), records: r.good, first_bad_seq: r.first.as_ref().and_then(|b| b.seq), reason: r.first.map(|b| b.reason), head_hash: r.good_hash }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        pub(crate) static FAIL_REPAIR: Cell<bool> = const { Cell::new(false) };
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
            std::mem::replace(&mut g.file, File::open(&p).unwrap())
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
