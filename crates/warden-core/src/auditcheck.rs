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
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use chrono::{DateTime, Duration, Local, TimeZone, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::audit::{scan, BreakKind, ScanFrom, ScanLine, ScanReport, GENESIS};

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
    /// Written together with the person's "I know about this" ([`KNOWN`]).
    pub known: bool,
}

/// The reason that such a fingerprint gives, and the record's action.
pub const KNOWN: &str = "known";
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
    Some(Anchor { seq: seq.parse().ok()?, hash: hash.into(), time, log: log.map(str::to_string), known: reason == KNOWN })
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
    /// started_over | file (the record itself could not be read).
    /// Unclear only: started_over | other_name (fingerprints under another folder's name fit
    /// only a part of it) | crowded (not every fingerprint could be read).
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
    /// The time of the record's first entry.
    #[serde(skip)]
    pub begins: Option<DateTime<Utc>>,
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
    /// What the log found out about itself when it was opened.
    pub startup_problem: Option<&'a str>,
    pub now: DateTime<Utc>,
}

/// Allowed between a record's own time and the time of its fingerprint.
const SLACK: Duration = Duration::seconds(2);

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
    /// What the person said about earlier findings.
    yes: HashMap<String, DateTime<Utc>>,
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
            names: HashSet::new(), yes: HashMap::new(),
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
        match l.value["action"].as_str() {
            Some("daemon.start") => self.names.extend(l.value["details"]["data_dir"].as_str().map(|d| log_id(Path::new(d)))),
            // An answer counts only with the fingerprint that was written together with it.
            // The record alone could have been given one by whoever changed it.
            Some(KNOWN_ACTION) if l.own => {
                let proof = here.iter().map(|&n| self.anchors[n]).find(|a| a.known && a.hash == l.hash);
                if let (Some(a), Some(key)) = (proof, l.value["details"]["key"].as_str()) {
                    self.yes.insert(key.to_string(), a.time);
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
        back_to: None, newest: None, from_seq: None, to_seq: None, key: None, known: None, begins: seen.first_ts,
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
    let Reading { anchors, hit, time_at, first_ts, first_hash, mut names, yes, .. } = seen;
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
    // Its place now holds a record written after the fingerprint: the old one is gone.
    let written_later = |a: &Anchor| time_at.get(&a.seq).copied().flatten().is_some_and(|x| x > a.time + SLACK);
    let rewritten: Vec<&Anchor> = ours.iter().filter(|a| a.seq <= end && !written_later(a)).copied().collect();
    let reached = ours.iter().map(|a| a.seq).max().unwrap_or(0);
    let mut may_be_a_crash = false;

    if let Some(b) = &r.first {
        let seq = b.seq.unwrap_or(b.expected);
        let after = known_good(seq.min(b.expected), None).map(|a| format!(" after {}", when(a.time)));
        (v.from_seq, v.to_seq) = (Some(seq), Some(seq));
        (v.kind, v.sentence) = match b.kind {
            BreakKind::Changed => (Some("changed"), format!("Record #{seq} was changed{}.", after.unwrap_or_else(|| " after it was written".into()))),
            BreakKind::Order => (Some("order"), format!("Records were added, removed or moved around record #{}{}.", b.expected, after.unwrap_or_default())),
            BreakKind::Unreadable => (Some("unreadable"), format!("Record #{} can no longer be read: it was damaged or changed{}.", b.expected, after.unwrap_or_default())),
        };
        if r.breaks > 1 {
            v.notes.push(format!("The chain breaks in {} places; the first one is named above.", count(r.breaks)));
        }
        if !ours.is_empty() {
            v.notes.push(format!("{} of this record {} match either.", n_of(ours.len() as u64, "fingerprint", "fingerprints"), if ours.len() == 1 { "does not" } else { "do not" }));
        }
    } else if let Some(low) = rewritten.iter().min_by_key(|a| a.seq) {
        let t = rewritten.iter().map(|a| a.time).max().expect("not empty");
        let floor = known_good(low.seq, Some(low.time)).map_or(0, |a| a.seq);
        v.kind = Some("rewritten");
        (v.from_seq, v.to_seq) = (Some(floor + 1), Some(low.seq));
        v.sentence = format!("The record was rewritten after {}: something in {} was changed, added or removed.", when(t), records(floor + 1, low.seq));
        v.notes.push("Its own chain was recomputed to fit, so only the fingerprint kept outside AgentWarden's folder shows it.".into());
        if reached > end {
            v.notes.push(format!("It also ends too early: it once went up to #{reached}, now it ends at #{end}."));
        }
    } else if let Some(t) = ours.iter().map(|a| a.time).max() {
        may_be_a_crash = true;
        let kept = last_until(i.path, i.len, t + SLACK);
        if ours.iter().all(|a| a.seq > end) && kept == end {
            v.kind = Some("cut");
            (v.from_seq, v.to_seq) = (Some(end + 1), Some(reached));
            v.sentence = format!("The newest records are missing: on {}, the record went up to #{reached}, now it ends at #{end}.", when(t));
        } else {
            v.kind = Some("cut_and_continued");
            (v.from_seq, v.to_seq) = (Some(kept + 1), Some(reached));
            v.sentence = format!("Records were removed from the end: on {}, the record went up to #{reached}, but only #1 to #{kept} are left of what it held then. Everything after that is newer.", when(t));
        }
    } else if let Some((s, _)) = i.head.as_ref().filter(|(s, h)| i.pending == 0 && (*s != end || *h != end_hash)) {
        if *s > end {
            v.kind = Some("cut");
            (v.from_seq, v.to_seq) = (Some(end + 1), Some(*s));
            v.sentence = format!("The newest records are missing from the file: AgentWarden's own count is at #{s}, but the file ends at #{end}.");
        } else {
            v.kind = Some("rewritten");
            (v.from_seq, v.to_seq) = (Some(1), Some(end));
            v.sentence = "The record's file was replaced while AgentWarden was running: its newest entry is not the one AgentWarden wrote.".into();
        }
    } else if !earlier.is_empty() && i.older_files {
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
        open.retain(|(_, key, said)| match yes.get(key) {
            Some(t) => {
                v.notes.push(format!("{said} You said on {} that you know about this.", when(*t)));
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
            v.known = v.key.as_ref().and_then(|k| yes.get(k)).map(|t| rfc(*t));
            if may_be_a_crash {
                v.notes.push("Records can also be lost when the PC loses power, or when the disk was full, right after they were written.".into());
            }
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
    if let Some(p) = i.startup_problem {
        v.notes.push(format!("When AgentWarden started, the small file that remembers where the record ends did not fit it: {}.", p.trim_end_matches('.')));
    }
    v
}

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
    if let Some(c) = chain.filter(|_| !troubled) {
        let (n, h) = (c["records"].as_u64().unwrap_or(0), c["head_hash"].as_str().unwrap_or(""));
        if n > e {
            return broken(format!("NOT COMPLETE: the export was made with {}, but the file ends at #{e}. The newest {} missing.", n_of(n, "record", "records"), n_of(n - e, "record is", "records are")));
        }
        if n < e || h != e_hash {
            return broken(format!("CHANGED: the file's first line says that the export ended at record #{n} with another fingerprint than the file has there. The records were rewritten, or some were added."));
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
