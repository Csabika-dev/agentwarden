//! Compares the activity record (the hash-chained log, see `audit`) with the fingerprints of
//! it that AgentWarden wrote into the system's own log ("audit anchors"), and says in one
//! true sentence what came out. Also the check of an exported record (`warden-verify`).
//!
//! What a fingerprint proves: it holds the number and hash of the newest record at one
//! moment. When the record still has that hash at that number, everything up to it is what it
//! was then, because each hash covers every record before it. What it cannot prove: that the
//! record was complete or true when it was written, or anything about records written after
//! the newest fingerprint. Any program on the PC can write lines into the system's log, so a
//! false alarm can be caused; and old lines drop out of it as it fills up, which such a program
//! can bring about too.
//!
//! What the data folder itself says (the times in the record, the times of the files, where it
//! was kept) can be written by whoever changes the record. So it never makes a finding go away:
//! where only that speaks for a harmless explanation, the answer is [`State::Unclear`].
//!
//! A fingerprint is not written after every record. What the log finds itself when it is opened,
//! because its head file does not fit, is therefore a finding too ([`Own`]). It is a record of its
//! own, so it is still there at every later start, and it stays open until the person has said
//! that they know about it, or until a fingerprint shows that nothing was missing. So is a file
//! that was taken away while the log had it open, although the log wrote it again.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use chrono::{DateTime, Duration, Local, SubsecRound, TimeZone, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::audit::{scan, BreakKind, ScanFrom, ScanLine, ScanReport, GENESIS};
use crate::event::Event;

// ---------------------------------------------------------------- fingerprints

/// What every fingerprint starts with in the system's log.
pub const ANCHOR_PREFIX: &str = "AgentWarden audit anchor (";

/// One fingerprint of the record, as read back from the system's log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub seq: u64,
    pub hash: String,
    /// When the system's log received it.
    pub time: DateTime<Utc>,
    /// Which record it belongs to (see [`log_id`]). `None`: written by a version that did not
    /// say so.
    pub log: Option<String>,
    pub why: Why,
}

/// Why a fingerprint was written, as far as the comparison has to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// A run began, and this was the last record then.
    Start,
    /// A run ended in order, and this was its last record.
    End,
    /// Together with an answer about a finding.
    Known,
    Other,
}

/// The reasons that a fingerprint gives for these.
pub const START: &str = "start";
pub const SHUTDOWN: &str = "shutdown";
pub const KNOWN: &str = "known";
/// The record of the person's "I know about this".
pub const KNOWN_ACTION: &str = "auditcheck.known";

/// The line the daemon writes.
pub fn anchor_text(reason: &str, seq: u64, hash: &str, log: &str) -> String {
    format!("{ANCHOR_PREFIX}{reason}): record #{seq}, head hash {hash}, log {log}")
}

/// Reads one line back. Anything that is not exactly such a line is no fingerprint.
pub fn parse_anchor(text: &str, time: DateTime<Utc>) -> Option<Anchor> {
    let (reason, rest) = text.trim().strip_prefix(ANCHOR_PREFIX)?.split_once("): record #")?;
    let (seq, rest) = rest.split_once(", head hash ")?;
    let (hash, log) = match rest.split_once(", log ") {
        Some((h, l)) => (h, Some(l)),
        None => (rest, None),
    };
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    if !hex(hash, 64) || log.is_some_and(|l| !hex(l, 12)) {
        return None;
    }
    let why = match reason {
        START => Why::Start,
        SHUTDOWN => Why::End,
        KNOWN => Why::Known,
        _ => Why::Other,
    };
    Some(Anchor { seq: seq.parse().ok()?, hash: hash.into(), time, log: log.map(str::to_string), why })
}

/// Names the record of one data folder without telling where it is: several installations and
/// data folders on a PC write into the same system log. It comes from the folder, not from the
/// record, so a record that was rewritten or replaced does not get a new name.
pub fn log_id(data: &Path) -> String {
    let mut p = data.to_string_lossy().trim_end_matches(['\\', '/']).to_string();
    if cfg!(windows) {
        p = p.to_lowercase();
    }
    hex::encode(Sha256::digest(format!("agentwarden-log:{p}")))[..12].to_string()
}

// ---------------------------------------------------------------- comparing

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Everything that could be compared matches, and something could be.
    Intact,
    /// The record has just begun: there is nothing older to compare it with.
    New,
    /// The chain fits together, but there was no fingerprint to compare it with.
    Unconfirmed,
    /// Something does not fit, and there is a harmless explanation that cannot be told from
    /// the other one: a person has to look.
    Unclear,
    /// The record is not what it was.
    Mismatch,
}

/// What a check found, for the dashboard and for the event.
#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    pub state: State,
    /// Mismatch only: changed | order | unreadable | rewritten | cut | cut_and_continued |
    /// started_over | file (the record itself could not be read) | replaced (it held another
    /// record than the head file named) | put_back (its file was deleted, moved or replaced while
    /// it was in use, and written again: no record is missing).
    /// Unclear only: started_over | other_name (fingerprints under another folder's name fit
    /// only a part of it) | crowded (not every fingerprint could be read) | no_head (nothing said
    /// where the record had ended).
    pub kind: Option<&'static str>,
    /// One sentence for the person.
    pub sentence: String,
    /// What else is true and worth knowing, in plain sentences.
    pub notes: Vec<String>,
    /// Records read.
    pub records: u64,
    /// Fingerprints that match the record.
    pub matched: u64,
    /// Fingerprints of this record that do not match it.
    pub mismatched: u64,
    /// The time of the oldest fingerprint that matches, and of the one that covers most.
    pub back_to: Option<String>,
    pub newest: Option<String>,
    /// The records in question, when known.
    pub from_seq: Option<u64>,
    pub to_seq: Option<u64>,
    /// Same finding, same key: how a finding the person knows about is recognised. `None`:
    /// nothing that could be known once and for all.
    pub key: Option<String>,
    /// When the person said that they know about this finding: from their answer in the
    /// record, with the fingerprint in the system's log that was written together with it.
    pub known: Option<String>,
    /// Keys of what belongs to the same finding: an answer covers them too.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
    /// What happened to the record before, and the person knows about. It has not gone away:
    /// records that were missing are still missing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub past: Vec<Past>,
    /// The time of the record's first entry.
    #[serde(skip)]
    pub begins: Option<DateTime<Utc>>,
    /// Keys of what the log noticed and a fingerprint explains: no record is missing. New ones
    /// only; they have to be kept, because that fingerprint is dropped one day.
    #[serde(skip)]
    pub explained: Vec<String>,
    /// All keys of what the log noticed and is not open any more.
    #[serde(skip)]
    pub closed: Vec<String>,
}

impl Verdict {
    /// Entries are missing. That can have a harmless reason, and nothing says that somebody
    /// changed one.
    pub fn gap(&self) -> bool {
        self.state == State::Mismatch && self.kind.is_some_and(gap)
    }

    /// Somebody took the record's file away, but the record is what it was.
    pub fn put_back(&self) -> bool {
        self.state == State::Mismatch && self.kind == Some(PUT_BACK)
    }
}

pub(crate) const PUT_BACK: &str = "put_back";

pub(crate) fn gap(kind: &str) -> bool {
    matches!(kind, "cut" | "cut_and_continued")
}

/// See [`Verdict::past`]. `kind` and `sentence` as there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Past {
    pub kind: &'static str,
    pub sentence: String,
    /// When the person said that they know about it.
    pub known: String,
}

impl Past {
    /// Entries are missing, or were others. Otherwise it is only not known whether some are, or
    /// none is ([`Self::put_back`]).
    pub fn certain(&self) -> bool {
        self.kind != "no_head" && !self.put_back()
    }

    /// As [`Verdict::put_back`].
    pub fn put_back(&self) -> bool {
        self.kind == PUT_BACK
    }

    pub fn gap(&self) -> bool {
        gap(self.kind)
    }
}

/// A finding that was dealt with in this run. The record says so too, but its fingerprint may not
/// be readable yet, or never.
#[derive(Debug, Clone)]
pub struct Answered {
    pub key: String,
    pub at: DateTime<Utc>,
    /// The person said so. Otherwise a fingerprint explained it.
    pub person: bool,
}

/// What a check needs. The record's file is read up to `len`.
pub struct Input<'a> {
    pub path: &'a Path,
    pub len: u64,
    /// The daemon's own idea of the newest record.
    pub head: Option<(u64, String)>,
    /// Records the disk does not hold yet.
    pub pending: u64,
    pub anchors: &'a [Anchor],
    /// This record's names (see [`log_id`]): of the folder's real path, and of the path that
    /// AgentWarden was started with. They differ when there is a link on the way.
    pub logs: &'a [String],
    /// "the Windows event log", "the system journal", "the macOS log".
    pub source: &'a str,
    /// Why the system's log could not be read.
    pub unreadable: Option<&'a str>,
    /// How far the reading got, when it did not see everything.
    pub limit: Option<&'a str>,
    /// That limit is not a usual one: older fingerprints may be hidden (see `State::Unclear`).
    pub crowded: bool,
    /// Why nothing may have been found although something is there (macOS).
    pub empty_hint: Option<&'a str>,
    /// The data folder holds something older than the record's first entry.
    pub older_files: bool,
    /// When this daemon started.
    pub started: Option<DateTime<Utc>>,
    /// The record about what the log noticed when it was opened, in case the disk does not have it.
    pub found: Option<&'a Event>,
    pub answered: &'a [Answered],
    pub now: DateTime<Utc>,
}

/// Allowed between a record's own time and the time of its fingerprint.
const SLACK: Duration = Duration::seconds(2);

/// The time of a fingerprint as the record would have written it: with milliseconds, the rest cut
/// off. Compared as it is, it would seem to be later than an entry of the same millisecond.
fn as_recorded(t: DateTime<Utc>) -> DateTime<Utc> {
    t.trunc_subsecs(3)
}

fn local(t: DateTime<Utc>) -> DateTime<Local> {
    t.with_timezone(&Local)
}

/// "Dec 5, 14:02", with the year when it is not this one: dates as the dashboard writes them.
fn moment<Tz: TimeZone>(t: DateTime<Tz>, now: DateTime<Tz>) -> String
where
    Tz::Offset: std::fmt::Display,
{
    use chrono::Datelike;
    t.format(if t.year() == now.year() { "%b %-d, %H:%M" } else { "%b %-d, %Y, %H:%M" }).to_string()
}

/// "Dec 3", or "today, 10:02".
fn day<Tz: TimeZone>(t: DateTime<Tz>, now: DateTime<Tz>) -> String
where
    Tz::Offset: std::fmt::Display,
{
    use chrono::Datelike;
    if t.date_naive() == now.date_naive() {
        return t.format("today, %H:%M").to_string();
    }
    t.format(if t.year() == now.year() { "%b %-d" } else { "%b %-d, %Y" }).to_string()
}

fn count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn n_of(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", count(n), if n == 1 { one } else { many })
}

fn records(from: u64, to: u64) -> String {
    if from >= to { format!("record #{to}") } else { format!("records #{from} to #{to}") }
}

fn ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.with_timezone(&Utc))
}

fn rfc(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

fn read_part(path: &Path, len: u64) -> std::io::Result<BufReader<std::io::Take<File>>> {
    Ok(BufReader::new(File::open(path)?.take(len)))
}

/// The number of the last record written at or before `t`, counted from the start.
fn last_until(path: &Path, len: u64, t: DateTime<Utc>) -> u64 {
    let (mut last, mut past) = (0, false);
    if let Ok(r) = read_part(path, len) {
        scan(r, ScanFrom::Genesis, false, |l| {
            past = past || ts(l.ts).is_some_and(|x| x > t);
            if !past {
                last = l.seq;
            }
        });
    }
    last
}

/// The sentence for an earlier record of the same folder that is not there any more.
fn gone(earlier: &[&Anchor], first: Option<DateTime<Utc>>, when: &dyn Fn(DateTime<Utc>) -> String) -> String {
    let last = earlier.iter().map(|a| a.time).max().unwrap_or_default();
    let reached = earlier.iter().map(|a| a.seq).max().unwrap_or(0);
    let begins = first.map_or("the present one is empty".into(), |f| format!("the present one begins {}", when(f)));
    format!("An earlier record is gone: on {}, it went up to #{reached}, {begins}.", when(last))
}

// ---------------------------------------------------------------- what the log noticed itself

/// Something the log noticed about itself, when it was opened or while it was in use, and wrote
/// down as a record, with a key. (Earlier versions wrote no key, so what they noticed is only a
/// line in the record.)
#[derive(Debug, Clone, PartialEq, Eq)]
struct Own {
    key: String,
    at: Option<DateTime<Utc>>,
    what: What,
    /// The last record that was there then.
    end: (u64, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// The head file named a later record than the last one.
    Missing { up_to: u64 },
    /// The record that the head file named was another one.
    Another { seq: u64 },
    /// There was no head file, or it said nothing. `held`: another program had it open.
    NoHead { held: bool },
    /// A file was deleted, moved or replaced while the log had it open, and written again.
    /// `head`: only the head file. `whole`: with every record.
    PutBack { head: bool, whole: bool },
}

/// Both explanations, for the person to choose from: nothing here can tell them apart.
const LOST: &str = "A power cut, a full disk or an older copy that was put back can cause that, and so can somebody who removes entries.";

impl Own {
    fn read(at: &str, action: &str, d: &serde_json::Value) -> Option<Self> {
        if !matches!(action, "audit.head_mismatch" | "audit.head_missing" | "audit.file_replaced") {
            return None;
        }
        let end = (d["log_seq"].as_u64()?, d["log_head_hash"].as_str()?.to_string());
        let what = match d["head_file_seq"].as_u64() {
            _ if action == "audit.file_replaced" => What::PutBack {
                head: d["files"].as_array().is_some_and(|f| f.iter().all(|f| f.as_str().is_some_and(|f| f.ends_with(".head")))),
                whole: d["complete"] == true,
            },
            Some(s) if s > end.0 => What::Missing { up_to: s },
            Some(seq) => What::Another { seq },
            None => What::NoHead { held: d["held"] == true },
        };
        Some(Self { key: d["key"].as_str()?.to_string(), at: ts(at), what, end })
    }

    /// 2: records are gone or were others. 1: none is, but somebody took a file away. 0: whether
    /// any is gone is what nobody knows. What counts more is shown first.
    fn weight(&self) -> u8 {
        match self.what {
            What::NoHead { .. } => 0,
            What::PutBack { whole: true, .. } => 1,
            _ => 2,
        }
    }

    fn put_back(&self) -> bool {
        matches!(self.what, What::PutBack { .. })
    }

    fn kind(&self) -> &'static str {
        match self.what {
            What::Missing { .. } | What::PutBack { whole: false, .. } => "cut",
            What::Another { .. } => "replaced",
            What::NoHead { .. } => "no_head",
            What::PutBack { .. } => PUT_BACK,
        }
    }

    /// The records in question.
    fn range(&self) -> (Option<u64>, Option<u64>) {
        match self.what {
            What::Missing { up_to } => (Some(self.end.0.saturating_add(1)), Some(up_to)),
            What::Another { seq } => (None, Some(seq)),
            What::NoHead { .. } | What::PutBack { .. } => (None, None),
        }
    }

    /// Whether it can be the same event as a finding about the records `from` to `to`.
    fn meets(&self, from: u64, to: u64) -> bool {
        match self.what {
            What::Missing { up_to } => up_to >= from && self.end.0 < to,
            What::Another { seq } => seq >= from,
            What::NoHead { .. } => self.end.0 < to,
            What::PutBack { .. } => false,
        }
    }

    fn sentence(&self, when: &dyn Fn(DateTime<Utc>) -> String) -> String {
        let on = self.at.map(|t| format!(" on {}", when(t))).unwrap_or_default();
        match self.what {
            What::Missing { up_to } => {
                let ended = if self.end.0 == 0 { "was empty".into() } else { format!("ended at #{}", self.end.0) };
                format!("{}: AgentWarden had written up to #{up_to}, but when it started{on}, the record {ended}. {LOST}",
                    if up_to == self.end.0.saturating_add(1) { "The newest entry is missing" } else { "The newest entries are missing" })
            }
            What::Another { seq } => format!("The record is not the one that AgentWarden left: when it started{on}, entry #{seq} was another one than it had noted. An older copy that was put back can cause that, and so can somebody who changes the record."),
            What::NoHead { held: false } => format!("When AgentWarden started{on}, the small file that remembers where the record ends was missing or damaged. So it cannot say whether the newest entries were all there. A power cut can cause that, and so can somebody who removes entries."),
            What::NoHead { held: true } => format!("When AgentWarden started{on}, another program had the small file open that remembers where the record ends, so AgentWarden could not read it. So it cannot say whether the newest entries were all there. A backup or a virus scanner can cause that, and so can somebody who removes entries."),
            What::PutBack { head, whole } => {
                let noticed = self.at.map(|t| format!(" (noticed on {})", when(t))).unwrap_or_default();
                let (file, then) = match (head, whole) {
                    (true, _) => ("the small file that remembers where its activity record ends", "AgentWarden wrote it again, so nothing is missing."),
                    (_, true) => ("the file of its activity record", "AgentWarden still had it open and wrote it again, so no entry is missing."),
                    _ => ("the file of its activity record", "A part of it had been removed before that. AgentWarden wrote the rest again, so entries are missing."),
                };
                format!("While AgentWarden was running, {file} was deleted, moved or replaced{noticed}. {then} A clean-up program or an older copy that was put back can cause that, and so can somebody who wants entries gone.")
            }
        }
    }
}

/// An answer to a finding, as the record holds it.
struct Answer {
    at: Option<DateTime<Utc>>,
    /// When the system's log received the fingerprint that was written together with it.
    proof: Option<DateTime<Utc>>,
    person: bool,
}

/// What the comparison notes about each record while the file is read, so that one reading
/// serves the check of the chain as well.
pub struct Reading<'a> {
    anchors: Vec<&'a Anchor>,
    /// The fingerprints of a record, by its number.
    at: HashMap<u64, Vec<usize>>,
    hit: Vec<bool>,
    time_at: HashMap<u64, Option<DateTime<Utc>>>,
    first_ts: Option<DateTime<Utc>>,
    first_hash: String,
    /// Other names this record has or claims.
    names: HashSet<String>,
    /// What was said about earlier findings, by their keys.
    answers: HashMap<String, Answer>,
    own: Vec<Own>,
}

impl<'a> Reading<'a> {
    pub fn new(anchors: &'a [Anchor]) -> Self {
        // Record #0 is "nothing recorded yet": it matches every record and proves nothing.
        let anchors: Vec<&Anchor> = anchors.iter().filter(|a| a.seq > 0).collect();
        let mut at: HashMap<u64, Vec<usize>> = HashMap::new();
        for (n, a) in anchors.iter().enumerate() {
            at.entry(a.seq).or_default().push(n);
        }
        Self {
            hit: vec![false; anchors.len()], anchors, at, time_at: HashMap::new(), first_ts: None, first_hash: String::new(),
            names: HashSet::new(), answers: HashMap::new(), own: vec![],
        }
    }

    pub fn see(&mut self, l: &ScanLine) {
        if self.first_ts.is_none() {
            self.first_ts = ts(l.ts);
        }
        if self.first_hash.is_empty() {
            self.first_hash = l.hash.to_string();
        }
        let here = self.at.get(&l.seq).map(Vec::as_slice).unwrap_or_default();
        let d = &l.value["details"];
        match l.value["action"].as_str() {
            Some("daemon.start") => self.names.extend(d["data_dir"].as_str().map(|d| log_id(Path::new(d)))),
            // The person's answer, or AgentWarden's own about what a fingerprint had explained.
            Some(a) if l.own && a.starts_with("auditcheck.") => {
                let person = a == KNOWN_ACTION;
                let proof = here.iter().map(|&n| self.anchors[n]).find(|a| a.why == Why::Known && a.hash == l.hash).map(|a| a.time);
                let list = d[if person { "also" } else { "settled" }].as_array().into_iter().flatten();
                for key in list.chain(person.then_some(&d["key"])).filter_map(|k| k.as_str()) {
                    if proof.is_some() || !self.answers.contains_key(key) {
                        self.answers.insert(key.to_string(), Answer { at: ts(l.ts), proof, person });
                    }
                }
            }
            Some(a) if l.own => {
                if let Some(o) = Own::read(l.ts, a, d).filter(|o| self.own.iter().all(|x| x.key != o.key)) {
                    self.own.push(o);
                }
            }
            _ => {}
        }
        for &n in here {
            self.hit[n] |= self.anchors[n].hash == l.hash;
            self.time_at.insert(l.seq, ts(l.ts));
        }
    }
}

/// Reads the record and compares it with the fingerprints.
pub fn check(i: &Input) -> Verdict {
    let mut seen = Reading::new(i.anchors);
    let read = read_part(i.path, i.len).map(|f| scan(f, ScanFrom::Genesis, false, |l| seen.see(l)));
    verdict(i, seen, &read)
}

/// The comparison itself, after somebody has read the record from its first entry up to `i.len`
/// (`read`), with `seen` looking on.
pub fn verdict(i: &Input, seen: Reading, read: &std::io::Result<ScanReport>) -> Verdict {
    let mut v = Verdict {
        state: State::Mismatch, kind: None, sentence: String::new(), notes: vec![], records: 0, matched: 0, mismatched: 0,
        back_to: None, newest: None, from_seq: None, to_seq: None, key: None, known: None, also: vec![], past: vec![], begins: seen.first_ts,
        explained: vec![], closed: vec![],
    };
    let r = match read {
        Ok(r) => r,
        Err(e) => {
            v.kind = Some("file");
            v.key = Some("file".into());
            v.sentence = format!("The activity record could not be read ({e}), so it could not be checked.");
            return v;
        }
    };
    let Reading { anchors, hit, time_at, first_ts, first_hash, mut names, mut answers, mut own, .. } = seen;
    for a in i.answered {
        answers.insert(a.key.clone(), Answer { at: Some(a.at), proof: Some(a.at), person: a.person });
    }
    // An answer counts only with the fingerprint that was written together with it. The record
    // alone could have been given one by whoever changed it.
    let yes = |key: &str| answers.get(key).filter(|a| a.person).and_then(|a| a.proof);
    if let Some(o) = i.found.and_then(|e| Own::read(&e.ts, &e.action, &e.details)) {
        if own.iter().all(|x| x.key != o.key) {
            own.push(o);
        }
    }
    let (end, end_hash) = r.last.clone().unwrap_or((0, GENESIS.into()));
    v.records = r.records;

    // A name whose fingerprint fits belongs to this record: no other has that hash.
    names.extend(anchors.iter().zip(&hit).filter(|(_, h)| **h).filter_map(|(a, _)| a.log.clone()));
    // Sort the fingerprints. One counts against the record only when it says that it belongs
    // to it, and when the disk is not known to be behind.
    let (mut good, mut ours, mut earlier, mut elsewhere): (Vec<&Anchor>, Vec<&Anchor>, Vec<&Anchor>, Vec<&Anchor>) = (vec![], vec![], vec![], vec![]);
    let (mut other, mut unnamed) = (0u64, 0u64);
    for (&a, &h) in anchors.iter().zip(&hit) {
        match a.log.as_deref() {
            _ if h => good.push(a),
            None => unnamed += 1,
            Some(l) if !names.contains(l) && !i.logs.iter().any(|m| m == l) => other += 1,
            _ if i.pending > 0 && a.seq > end => {}
            Some(l) if !i.logs.iter().any(|m| m == l) => elsewhere.push(a),
            // From before the present record began.
            _ if first_ts.is_none_or(|f| a.time + SLACK < f) => earlier.push(a),
            _ => ours.push(a),
        }
    }
    good.sort_by_key(|a| (a.seq, a.time));
    v.matched = good.len() as u64;
    v.mismatched = (ours.len() + earlier.len() + elsewhere.len()) as u64;
    let oldest = good.iter().map(|a| a.time).min();
    let newest = good.last().copied();
    v.back_to = oldest.map(rfc);
    v.newest = newest.map(|a| rfc(a.time));

    let now = local(i.now);
    let when = |t: DateTime<Utc>| moment(local(t), now);
    // The newest record before `seq` that is known to be good. `seq` was written later, so
    // whatever happened to it happened later too.
    let known_good = |seq: u64, by: Option<DateTime<Utc>>| good.iter().filter(|a| a.seq < seq && by.is_none_or(|t| a.time <= t)).max_by_key(|a| a.seq).copied();
    // Where the record ended when a later start opened it, if that was before this fingerprint's
    // place: no more than that is left of what there was. Only that tells two seconds apart.
    let ended = |a: &Anchor| {
        let noticed = own.iter().filter(|o| o.at.is_some_and(|t| t >= as_recorded(a.time))).map(|o| o.end.0);
        let began = good.iter().filter(|s| s.why == Why::Start && s.time >= a.time).map(|s| s.seq);
        noticed.chain(began).filter(|end| *end < a.seq).min()
    };
    // Its place now holds a record written after the fingerprint: the old one is gone.
    let written_later = |a: &Anchor| ended(a).is_some() || time_at.get(&a.seq).copied().flatten().is_some_and(|x| x > a.time + SLACK);
    let rewritten: Vec<&Anchor> = ours.iter().filter(|a| a.seq <= end && !written_later(a)).copied().collect();
    let reached = ours.iter().map(|a| a.seq).max().unwrap_or(0);
    // Fingerprints that do not fit show what happened while AgentWarden was stopped, so the head
    // file can have shown the same thing.
    let mut while_stopped = false;

    if let Some(b) = &r.first {
        let seq = b.seq.unwrap_or(b.expected);
        let after = known_good(seq.min(b.expected), None).map(|a| format!(" after {}", when(a.time)));
        (v.from_seq, v.to_seq) = (Some(seq), Some(seq));
        (v.kind, v.sentence) = match b.kind {
            BreakKind::Changed => (Some("changed"), format!("Record #{seq} was changed{}.", after.unwrap_or_else(|| " after it was written".into()))),
            BreakKind::Order => (Some("order"), format!("Records were added, removed or moved around record #{}{}.", b.expected, after.unwrap_or_default())),
            BreakKind::Unreadable => (Some("unreadable"), format!("Record #{} can no longer be read: it was damaged or changed{}.", b.expected, after.unwrap_or_default())),
        };
        if let Some(last) = &r.newest {
            // The person may know about the first one already. This is another.
            let seq = last.seq.unwrap_or(last.expected);
            v.sentence += &match r.breaks - 1 {
                0 | 1 => format!(" Something is wrong in 1 more place too, at #{seq}."),
                n => format!(" Something is wrong in {} more places too, the last one at #{seq}.", count(n)),
            };
            v.notes.push(format!("The chain breaks in {} places.", count(r.breaks)));
        }
        if !ours.is_empty() {
            v.notes.push(format!("{} of this record {} match either.", n_of(ours.len() as u64, "fingerprint", "fingerprints"), if ours.len() == 1 { "does not" } else { "do not" }));
        }
    } else if let Some(low) = rewritten.iter().min_by_key(|a| a.seq) {
        let t = rewritten.iter().map(|a| a.time).max().expect("not empty");
        let from = known_good(low.seq, Some(low.time)).map_or(0, |a| a.seq).saturating_add(1);
        while_stopped = true;
        v.kind = Some("rewritten");
        (v.from_seq, v.to_seq) = (Some(from), Some(low.seq));
        v.sentence = format!("The record was rewritten after {}: something in {} was changed, added or removed.", when(t), records(from, low.seq));
        v.notes.push("Its own chain was recomputed to fit, so only the fingerprint kept outside AgentWarden's folder shows it.".into());
        if reached > end {
            v.notes.push(format!("It also ends too early: it once went up to #{reached}, now it ends at #{end}."));
        }
    } else if let Some(last) = ours.iter().max_by_key(|a| (a.time, a.seq)) {
        let t = last.time;
        let kept = ended(last).unwrap_or_else(|| last_until(i.path, i.len, t + SLACK));
        while_stopped = true;
        if ours.iter().all(|a| a.seq > end) && kept == end {
            v.kind = Some("cut");
            (v.from_seq, v.to_seq) = (Some(end.saturating_add(1)), Some(reached));
            v.sentence = format!("The newest entries are missing: on {}, the record went up to #{reached}, now it ends at #{end}. {LOST}", when(t));
        } else {
            v.kind = Some("cut_and_continued");
            (v.from_seq, v.to_seq) = (Some(kept.saturating_add(1)), Some(reached));
            v.sentence = format!("Entries are missing: on {}, the record went up to #{reached}, but only #1 to #{kept} are left of what it held then. Everything after that is newer. {LOST}", when(t));
        }
    } else if let Some((s, _)) = i.head.as_ref().filter(|(s, h)| i.pending == 0 && (*s != end || *h != end_hash)) {
        if *s > end {
            v.kind = Some("cut");
            (v.from_seq, v.to_seq) = (Some(end.saturating_add(1)), Some(*s));
            v.sentence = format!("The newest records are missing from the file: AgentWarden's own count is at #{s}, but the file ends at #{end}.");
        } else {
            v.kind = Some("rewritten");
            (v.from_seq, v.to_seq) = (Some(1), Some(end));
            v.sentence = "The record's file was replaced while AgentWarden was running: its newest entry is not the one AgentWarden wrote.".into();
        }
    } else if !earlier.is_empty() && i.older_files {
        while_stopped = true;
        v.kind = Some("started_over");
        v.sentence = gone(&earlier, first_ts, &when);
        v.notes.push("AgentWarden's other files in the same folder are older than the present record, so the record alone was removed.".into());
    } else {
        // What has a harmless explanation that rests on the folder alone. The person decides,
        // once; what they know about becomes a note.
        let new = end == 0 || first_ts.zip(i.started).is_some_and(|(f, s)| f + Duration::seconds(60) >= s);
        let why = i.unreadable.map(|w| w.trim_end_matches('.'));
        // With its date where the sentence can end up in a file that is read later.
        let began = first_ts.map_or("now".into(), when);
        let mut open: Vec<(&'static str, String, String)> = vec![];
        if let Some(last) = earlier.iter().max_by_key(|a| (a.time, a.seq)) {
            open.push(("started_over", format!("gone:{}:{}", last.seq, last.hash), gone(&earlier, first_ts, &when)
                + " Either AgentWarden was removed together with its data, or somebody replaced the record."));
        }
        if !elsewhere.is_empty() {
            // Per name, the newest record that fits: it stays when the other folder goes on.
            let mut fits: BTreeMap<&str, u64> = elsewhere.iter().filter_map(|a| Some((a.log.as_deref()?, 0))).collect();
            for a in &good {
                if let Some(n) = a.log.as_deref().and_then(|l| fits.get_mut(l)) {
                    *n = a.seq.max(*n);
                }
            }
            let last = fits.values().copied().max().unwrap_or(0);
            let key = fits.iter().map(|(l, n)| format!("copy:{l}:{n}")).collect::<Vec<_>>().join("+");
            open.push(("other_name", key, format!("{}: either this folder is a copy of one that went on being used, or somebody changed the record.", if last > 0 {
                format!("This record was kept in another folder before, and its fingerprints from there fit only up to #{last}")
            } else {
                "This record says that it was kept in another folder before, but the fingerprints from there do not fit it".into()
            })));
        }
        if let (true, true, true, Some(why)) = (new, i.older_files, earlier.is_empty(), why) {
            open.push(("started_over", format!("older:{first_hash}"), format!("The record begins {began}, but other files in AgentWarden's folder are older than the record: an earlier one may have been deleted. It could not be compared with {}: {why}.", i.source)));
        }
        open.retain(|(_, key, said)| match yes(key) {
            Some(t) => {
                v.notes.push(format!("{said} You said on {} that you know about this.", when(t)));
                false
            }
            None => true,
        });
        let mut open = open.into_iter();
        if let Some((kind, key, said)) = open.next() {
            (v.state, v.kind, v.key, v.sentence) = (State::Unclear, Some(kind), Some(key), said);
            v.notes.extend(open.map(|(_, _, said)| said));
        } else if i.crowded {
            (v.state, v.kind) = (State::Unclear, Some("crowded"));
            v.sentence = format!("{} Older fingerprints may be hidden. {}", i.limit.unwrap_or("Not every fingerprint could be read."),
                if oldest.is_some() { "Those that were read fit the record." } else { "None of those that were read belongs to this record." });
        } else if let Some(t) = oldest {
            v.sentence = format!("The record is unchanged since {}.", day(local(t), now));
            v.state = State::Intact;
        } else if let (true, None) = (new, why) {
            v.sentence = match first_ts {
                Some(f) => format!("The record is new: it begins {}. There is no older fingerprint to compare it with yet.", day(local(f), now)),
                None => "The record is new and still empty.".into(),
            };
            v.state = State::New;
        } else {
            v.sentence = format!("{}, but it could not be compared with {}: {}.", if new { format!("The record begins {began}") } else { "The record's own chain fits together".into() },
                i.source, why.unwrap_or("no fingerprint of this record was found there"));
            v.state = State::Unconfirmed;
        }
        if i.older_files && matches!(v.state, State::New | State::Unconfirmed) {
            v.notes.push("Other files in AgentWarden's folder are older than the record, so an earlier record may have been deleted. No fingerprint of one was read.".into());
        }
    }

    match v.state {
        State::Mismatch => {
            // The newest fingerprint that does not match is the last to drop out of the
            // system's log, so the key stays; a new change makes newer ones fail, so it
            // gets a new key.
            let bad = if ours.is_empty() { &earlier } else { &ours };
            let newest_bad = bad.iter().max_by_key(|a| (a.time, a.seq)).map(|a| format!("{}:{}", a.seq, a.hash));
            // AgentWarden's own next entries are no change: where they will not follow the
            // record's end is already part of the key.
            let digest = r.digest(i.head.as_ref().filter(|_| i.pending == 0).map(|(s, h)| (*s, h.as_str())));
            v.key = Some(match (newest_bad, digest.as_str()) {
                (None, "") => format!("live:{end}:{end_hash}"),
                (a, d) => format!("{}/{d}", a.unwrap_or_default()),
            });
            v.known = v.key.as_deref().and_then(yes).map(rfc);
            if let Some(why) = i.unreadable {
                v.notes.push(format!("It could not be compared with {}: {}.", i.source, why.trim_end_matches('.')));
            }
        }
        State::Intact => {
            let (o, n) = (oldest.expect("intact needs one"), newest.expect("intact needs one"));
            v.notes.insert(0, format!("{} in {} {}: records #1 to #{} are the same as on {}, when the newest was written.",
                n_of(v.matched, "fingerprint", "fingerprints"), i.source, if v.matched == 1 { "matches" } else { "match" }, n.seq, when(n.time)));
            if end > n.seq {
                v.notes.push(format!("The newest {} no fingerprint yet; only the record's own chain covers {}.", n_of(end - n.seq, "record has", "records have"), if end - n.seq == 1 { "it" } else { "them" }));
            }
            if first_ts.is_some_and(|f| f + Duration::hours(1) < o) {
                v.notes.push(format!("{} holds no older fingerprint that names this record. A change made before {} would not be noticed this way.", capital(i.source), when(o)));
            }
            if let (Some(s), Some(last)) = (i.started, good.iter().map(|a| a.time).max()) {
                if last + Duration::minutes(2) < s {
                    v.notes.push(format!("The fingerprint of this start was not found in {}, so new ones may not be kept there.", i.source));
                }
            }
        }
        _ => {}
    }

    // What the log noticed itself, at this start or an earlier one. An answer to that also counts
    // without its fingerprint when the system's log does not reach back that far any more: unlike
    // a fingerprint that does not fit, this finding is not dropped at some time.
    let last = |o: &Own, why: Why| good.iter().any(|a| a.why == why && a.seq == o.end.0 && a.hash == o.end.1);
    let mut open: Vec<&Own> = vec![];
    for o in &own {
        match answers.get(&o.key).filter(|a| a.proof.is_some() || oldest.is_none_or(|t| a.at.is_some_and(|x| x < as_recorded(t)))) {
            Some(a) if a.person => v.past.push(Past { kind: o.kind(), sentence: o.sentence(&when), known: rfc(a.proof.or(a.at).unwrap_or(i.now)) }),
            Some(_) => {}
            // The run before ended in order with exactly this record, and none began after it.
            None if last(o, Why::End) && !last(o, Why::Start) && !o.put_back() => v.explained.push(o.key.clone()),
            None => {
                open.push(o);
                continue;
            }
        }
        v.closed.push(o.key.clone());
    }
    // Seen twice, by the head file and by a fingerprint: one finding, one answer. (An answer that
    // was given already named what belongs to it, so what is still open came later.)
    let (same, mut open): (Vec<&Own>, Vec<&Own>) = open.into_iter().partition(|o| while_stopped && !o.put_back() && v.known.is_none() && match (v.from_seq, v.to_seq) {
        (Some(f), Some(t)) => o.meets(f, t),
        _ => o.end.0 == 0,
    });
    v.also.extend(same.iter().map(|o| o.key.clone()));
    open.sort_by_key(|o| (o.weight(), o.at, o.end.0));
    // An alarm that nobody has answered comes before one that somebody knows about.
    if let Some(o) = open.pop().filter(|o| match v.state {
        State::Mismatch => v.known.is_some(),
        State::Unclear => o.weight() > 0,
        _ => true,
    }) {
        // Whoever knows that entries are missing need not be asked about less. The other way round
        // it is not so: that comes up after this one was answered.
        let (alike, later): (Vec<&Own>, Vec<&Own>) = open.into_iter().partition(|x| o.weight() == 2 || x.kind() == o.kind());
        v.notes.extend(later.iter().map(|x| x.sentence(&when)));
        match (v.kind, v.known.as_deref().and_then(ts)) {
            (Some(_), Some(t)) => v.notes.insert(0, format!("{} You said on {} that you know about this.", v.sentence, when(t))),
            (Some(_), None) => v.notes.insert(0, v.sentence.clone()),
            _ => {}
        }
        v.state = if o.weight() > 0 { State::Mismatch } else { State::Unclear };
        (v.kind, v.key, v.known) = (Some(o.kind()), Some(o.key.clone()), None);
        (v.from_seq, v.to_seq) = o.range();
        v.sentence = o.sentence(&when);
        let mut times: Vec<String> = alike.iter().filter_map(|x| x.at).map(when).collect();
        times.dedup();
        if let Some(newest) = times.pop() {
            v.sentence += &format!(" Something like that was also found on {newest}{}.", if times.is_empty() { String::new() } else { format!(" and {} before that", n_of(times.len() as u64, "time", "times")) });
        }
        v.also = alike.iter().map(|x| x.key.clone()).collect();
    } else if let (State::Intact, Some(t), false) = (v.state, oldest, v.past.is_empty()) {
        v.sentence = format!("Apart from what you know about, the record is unchanged since {}.", day(local(t), now));
    }
    if !v.explained.is_empty() {
        v.notes.push(EXPLAINED.into());
    }

    if other > 0 {
        v.notes.push(format!("{} of AgentWarden with another data folder {} not used.", n_of(other, "fingerprint", "fingerprints"), if other == 1 { "was" } else { "were" }));
    }
    if unnamed > 0 {
        v.notes.push(if unnamed == 1 {
            "1 fingerprint from an earlier version of AgentWarden does not say which record it belongs to, and does not match this one. AgentWarden cannot tell whether that means anything.".into()
        } else {
            format!("{} fingerprints from an earlier version of AgentWarden do not say which record they belong to, and do not match this one. AgentWarden cannot tell whether that means anything.", count(unnamed))
        });
    }
    let mut mine: Vec<&Anchor> = good.iter().chain(&ours).copied().collect();
    mine.sort_by_key(|a| (a.seq, a.time));
    if mine.windows(2).any(|w| w[1].time + Duration::minutes(2) < w[0].time) || mine.iter().any(|a| a.time > i.now + Duration::minutes(5)) {
        v.notes.push("This PC's clock was wrong or was set back while the record was kept, so the dates here may be wrong. Whether the record matches does not depend on the clock.".into());
    }
    if anchors.is_empty() && i.unreadable.is_none() {
        v.notes.extend(i.empty_hint.map(str::to_string));
    }
    if v.kind != Some("crowded") {
        v.notes.extend(i.limit.map(str::to_string));
    }
    if i.pending > 0 {
        v.notes.push(format!("{} not on the disk yet and could not be checked.", n_of(i.pending, "record is", "records are")));
    }
    v
}

/// See [`Verdict::explained`].
pub const EXPLAINED: &str = "When AgentWarden started, the small file that remembers where the record ends was missing, could not be read or did not fit. The fingerprint of the last time it ended shows that no entry is gone.";

// ---------------------------------------------------------------- "Try it"

/// A real part of the record, with one character changed in memory, and whether the check
/// notices. The file is only read.
#[derive(Debug, Clone, Serialize)]
pub struct Trial {
    pub records: u64,
    pub intact_before: bool,
    pub seq: u64,
    pub before: String,
    pub after: String,
    pub caught: bool,
    pub caught_at: Option<u64>,
}

/// Bytes and records at the end of the file that a trial looks at.
const TRIAL_BYTES: u64 = 256 * 1024;
const TRIAL_RECORDS: usize = 50;

pub fn try_change(path: &Path, len: u64) -> std::io::Result<Option<Trial>> {
    let mut f = File::open(path)?;
    let start = len.saturating_sub(TRIAL_BYTES);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = vec![];
    f.take(len - start).read_to_end(&mut buf)?;
    let mut lines: Vec<Vec<u8>> = buf.split(|b| *b == b'\n').map(<[u8]>::to_vec).filter(|l| !l.is_empty()).collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // probably only the end of a record
    }
    let mut lines = lines.split_off(lines.len().saturating_sub(TRIAL_RECORDS));
    let json = |l: &[u8]| serde_json::from_slice::<serde_json::Value>(l).ok();
    let Some(first) = lines.first().and_then(|l| json(l)) else { return Ok(None) };
    let (Some(seq), Some(prev)) = (first["seq"].as_u64().filter(|s| *s > 0), first["prev_hash"].as_str()) else { return Ok(None) };
    let from = ScanFrom::After(seq - 1, prev.to_string());
    let run = |lines: &[Vec<u8>]| scan(lines.join(&b'\n').as_slice(), from.clone(), false, |_| {});
    let intact_before = run(&lines).first.is_none();
    let mid = lines.len() / 2;
    let Some(v) = json(&lines[mid]) else { return Ok(None) };
    let (Some(target), Some(time)) = (v["seq"].as_u64(), v["ts"].as_str()) else { return Ok(None) };
    let needle = format!("\"ts\":\"{time}\"").into_bytes();
    let Some(at) = lines[mid].windows(needle.len()).position(|w| w == needle).map(|p| p + 6) else { return Ok(None) };
    // The last digit of the minutes: "2026-12-05T14:02:07.123Z".
    let Some(c) = lines[mid].get_mut(at + 15).filter(|c| c.is_ascii_digit()) else { return Ok(None) };
    *c = if *c == b'9' { b'0' } else { *c + 1 };
    let after = String::from_utf8_lossy(&lines[mid][at..at + time.len()]).into_owned();
    let caught_at = run(&lines).first.and_then(|b| b.seq);
    Ok(Some(Trial { records: lines.len() as u64, intact_before, seq: target, before: time.into(), after, caught: caught_at == Some(target), caught_at }))
}

// ---------------------------------------------------------------- an exported record

/// What `warden-verify` says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCheck {
    pub result: FileResult,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileResult {
    /// Nothing wrong was found, and the file says how many records it must have.
    Fits,
    /// Nothing wrong was found in what is there. Whether something is missing cannot be told.
    FitsInPart,
    /// Changed, cut short, or put together differently.
    Broken,
    /// Not a record, or not readable.
    NotARecord,
}

const NOT_PROOF: &str = "This compares the file only with itself. Someone who recomputes every fingerprint after a change makes a file that fits again; the check in AgentWarden's dashboard, against the fingerprints in the system's log, is there for that. Nothing protects the file's first line either: someone who edits it can take records out of an export without recomputing anything.";

/// Checks an exported record (or `audit.jsonl` itself) on its own: no daemon, no settings.
pub fn check_file(path: &Path) -> FileCheck {
    let not = |text: String| FileCheck { result: FileResult::NotARecord, text };
    if path.is_dir() {
        return not("That is a folder, not a file.".into());
    }
    let mut r = match File::open(path) {
        Ok(f) => BufReader::new(f),
        Err(e) => return not(format!("The file could not be opened: {e}.")),
    };
    let start = match r.fill_buf() {
        Ok(b) => b[..b.len().min(64)].to_vec(),
        Err(e) => return not(format!("The file could not be read: {e}.")),
    };
    if start.is_empty() {
        return not("The file is empty.".into());
    }
    if start.starts_with(&[0xff, 0xfe]) || start.starts_with(&[0xfe, 0xff]) {
        return not("The file was saved in another text format (UTF-16), so its records cannot be compared. Export it again and save your copy as UTF-8.".into());
    }
    if start.starts_with(&[0xef, 0xbb, 0xbf]) {
        r.consume(3); // a mark some editors put in front; it belongs to no record
    }
    if start.starts_with(b"AgentWarden activity report") {
        return not("This is the readable report, which has no fingerprints. Use \"Export the record\" for a file that can be checked.".into());
    }
    let mut first = vec![];
    if let Err(e) = r.read_until(b'\n', &mut first) {
        return not(format!("The file could not be read: {e}."));
    }
    let header = serde_json::from_slice::<serde_json::Value>(&first).ok().filter(|v| v["export"] == "agentwarden-forensic-log");
    let part = header.as_ref().is_some_and(|h| !h["sandbox"].is_null());
    // What the export's first line says about the record it was made from.
    let chain = header.as_ref().map(|h| &h["chain_verification"]);
    let troubled = chain.is_some_and(|c| c["ok"] != true);
    // Not compared, or not with a clear result: exports of earlier versions do not say so.
    let doubted = !troubled && chain.and_then(|c| c["state"].as_str()).is_some_and(|s| s != "unchanged");
    let said = chain.filter(|_| troubled || doubted).map(|c| {
        // The file can come from anybody: nothing in it may steer the window it is shown in.
        let words: String = c["says"].as_str().or(c["reason"].as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(600).collect();
        format!("AgentWarden said about its record when this was exported: {}", if words.is_empty() { "there was a problem." } else { words.as_str() })
    });
    let from = if part { ScanFrom::Picked } else { ScanFrom::Genesis };
    let body: Box<dyn BufRead> = if header.is_some() { Box::new(r) } else { Box::new(std::io::Cursor::new(first).chain(r)) };
    let (mut begin, mut last_ts) = (None::<(u64, String)>, String::new());
    let s = scan(body, from, false, |l: &ScanLine| {
        begin.get_or_insert_with(|| (l.seq, l.ts.to_string()));
        last_ts = l.ts.to_string();
    });
    // Something that has a number and a hash is a record, changed or not.
    let looks_like_one = s.last.as_ref().is_some_and(|(_, h)| !h.is_empty());
    if s.records == 0 || (header.is_none() && s.good == 0 && !looks_like_one) {
        return not(if header.is_some() && s.breaks == 0 { "The export holds no records.".into() } else { "This is not an AgentWarden record.".into() });
    }
    let broken = |text: String| FileCheck { result: FileResult::Broken, text };
    if let Some(b) = &s.first {
        let named = b.seq.unwrap_or(b.expected);
        let mut t = match b.kind {
            BreakKind::Changed => format!("CHANGED: record #{named} is not what AgentWarden wrote. Its content does not match its own fingerprint."),
            BreakKind::Unreadable if part => "CHANGED: a line can no longer be read as a record.".into(),
            BreakKind::Unreadable => format!("CHANGED: record #{} can no longer be read as a record.", b.expected),
            BreakKind::Order if part => format!("CHANGED: the records around #{named} are not in their order."),
            BreakKind::Order if s.good == 0 => format!("NOT COMPLETE: the file begins with record #{named} instead of #1, or its first record was replaced."),
            BreakKind::Order => format!("CHANGED: records were added, removed or moved around record #{}.", b.expected),
        };
        if s.good > 0 {
            t += &format!("\nThe {} before it {}.", n_of(s.good, "record", "records"), if s.good == 1 { "is fine" } else { "fit together" });
        }
        if s.breaks > 1 {
            t += &format!("\nThe file breaks in {} places; this is the first.", count(s.breaks));
        }
        return broken(t);
    }
    let (b, b_ts) = begin.unwrap_or_default();
    let (e, e_hash) = s.last.clone().unwrap_or_default();
    let said = said.map(|s| format!("\n{s}")).unwrap_or_default();
    if part {
        return FileCheck { result: FileResult::FitsInPart, text: format!(
            "{}: each of the {} in this file (#{b} to #{e}, {b_ts} to {last_ts}) matches its own fingerprint.{said}\nThe export holds one sandbox's records only, so a record missing from it cannot be noticed. Export the full record to check that too.\n{NOT_PROOF}",
            if troubled { "HAVE A LOOK" } else { "UNCHANGED" }, n_of(s.records, "record", "records")) };
    }
    // The number and fingerprint of the last record hold whenever the chain itself was fine, also when
    // AgentWarden knew of something else that was wrong. Earlier versions said only `ok`.
    if let Some(c) = chain.filter(|c| c["ok"] == true || c["fits"] == true) {
        let (n, h) = (c["records"].as_u64().unwrap_or(0), c["head_hash"].as_str().unwrap_or(""));
        if n > e {
            return broken(format!("NOT COMPLETE: the export was made with {}, but the file ends at #{e}. The newest {} missing.{said}", n_of(n, "record", "records"), n_of(n - e, "record is", "records are")));
        }
        if n < e || h != e_hash {
            return broken(format!("CHANGED: the file's first line says that the export ended at record #{n} with another fingerprint than the file has there. The records were rewritten, or some were added.{said}"));
        }
    }
    // The records can fit together although AgentWarden knew that others are gone: that comes first.
    let mut text = format!("{}: all {} fit together, #1 ({b_ts}) to #{e} ({last_ts}).{said}\nFingerprint of the last one: {e_hash}\nTo be sure that none is missing, compare that number and fingerprint with record #{e} in AgentWarden's own activity list, or with what the sender tells you.",
        if troubled { "HAVE A LOOK" } else { "INTACT" }, n_of(s.records, "record", "records"));
    if header.is_none() {
        text += "\nThis file does not say how many records it had, so records missing at its end cannot be noticed.";
    }
    let result = if header.is_none() || troubled || doubted { FileResult::FitsInPart } else { FileResult::Fits };
    FileCheck { result, text: format!("{text}\n{NOT_PROOF}") }
}

#[cfg(test)]
#[path = "auditcheck_tests.rs"]
mod tests;
