//! The system's log is a list in memory here: no test reads or writes the real one.
use super::*;
use crate::audit::{compute_hash, verify_file, AuditLog, AuditNotifier};
use crate::event::{Draft, Event};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct StandIn(Mutex<Vec<(u64, String)>>);
impl AuditNotifier for StandIn {
    fn internal_event(&self, _: &Event) {}
    fn anchor(&self, seq: u64, hash: &str, _: &str) {
        self.0.lock().unwrap().push((seq, hash.into()));
    }
}

const MINE: &str = "aaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbb";

/// A record of 40 entries, one a minute from `t0`, in a folder of its own.
struct World {
    dir: PathBuf,
    path: PathBuf,
    events: Vec<Event>,
    t0: DateTime<Utc>,
    names: Vec<String>,
}

fn chain(events: &mut [Event]) {
    let mut prev = GENESIS.to_string();
    for (i, e) in events.iter_mut().enumerate() {
        e.seq = i as u64 + 1;
        e.prev_hash = prev;
        e.hash = String::new();
        e.hash = compute_hash(e);
        prev = e.hash.clone();
    }
}

impl World {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("aw-auditcheck-{}", crate::short_id()));
        let path = dir.join("audit.jsonl");
        let t0 = Utc::now() - Duration::days(3);
        let log = AuditLog::open(&path, "test").unwrap();
        let mut events: Vec<Event> = (1..=40)
            .map(|i| {
                let mut e = log.record(Draft::new("process", "process.start", "test").resource(format!("program-{i}")));
                e.ts = rfc(t0 + Duration::minutes(i));
                e
            })
            .collect();
        drop(log);
        chain(&mut events);
        let w = Self { dir, path, events, t0, names: vec![MINE.into()] };
        w.write(&w.events);
        w
    }
    fn write(&self, events: &[Event]) {
        let s: String = events.iter().map(|e| serde_json::to_string(e).unwrap() + "\n").collect();
        std::fs::write(&self.path, s).unwrap();
    }
    /// The fingerprint written right after record `seq`.
    fn anchor(&self, seq: u64) -> Anchor {
        Anchor { seq, hash: self.events[seq as usize - 1].hash.clone(), time: self.t0 + Duration::minutes(seq as i64) + Duration::milliseconds(200), log: Some(MINE.into()), why: Why::Other }
    }
    fn input<'a>(&'a self, anchors: &'a [Anchor]) -> Input<'a> {
        Input {
            path: &self.path, len: std::fs::metadata(&self.path).unwrap().len(), head: None, pending: 0, anchors, logs: &self.names, source: "the Windows event log",
            unreadable: None, limit: None, crowded: false, empty_hint: None, older_files: true, started: None, found: None, answered: &[], now: Utc::now(),
        }
    }
    /// How a sentence names the time of that fingerprint.
    fn at(&self, seq: u64) -> String {
        moment(local(self.anchor(seq).time), local(Utc::now()))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_fingerprint_line_is_read_back_exactly() {
    let t = Utc::now();
    let h = "ab".repeat(32);
    let a = Anchor { seq: 1234, hash: h.clone(), time: t, log: Some(MINE.into()), why: Why::Other };
    assert_eq!(parse_anchor(&anchor_text("periodic", 1234, &h, MINE), t), Some(a.clone()));
    for (reason, why) in [("start", Why::Start), ("shutdown", Why::End), ("known", Why::Known), ("lockdown", Why::Other)] {
        assert_eq!(parse_anchor(&anchor_text(reason, 1234, &h, MINE), t), Some(Anchor { why, ..a.clone() }));
    }
    // Written by a version before this one.
    assert_eq!(parse_anchor(&format!("AgentWarden audit anchor (start): record #1234, head hash {h}"), t), Some(Anchor { log: None, why: Why::Start, ..a }));
    for bad in [
        "AgentWarden [HIGH] something".to_string(),
        format!("AgentWarden audit anchor (x): record #x, head hash {h}"),
        "AgentWarden audit anchor (x): record #1, head hash 12".into(),
        format!("AgentWarden audit anchor (x): record #1, head hash {h}, log ../../x"),
        format!("x AgentWarden audit anchor (x): record #1, head hash {h}"),
    ] {
        assert_eq!(parse_anchor(&bad, t), None, "{bad}");
    }
    assert_eq!(log_id(Path::new("/a/b")).len(), 12);
    assert_eq!(log_id(Path::new("/a/b")), log_id(Path::new("/a/b/")));
    assert_ne!(log_id(Path::new("/a/b")), log_id(Path::new("/a/c")));
    // The same folder on Windows; two folders on Linux.
    assert_eq!(log_id(Path::new("/a/B")) == log_id(Path::new("/a/b")), cfg!(windows));
}

#[test]
fn what_the_log_hands_out_matches_what_it_wrote() {
    let w = World::new();
    let p = w.dir.join("live.jsonl");
    let log = AuditLog::open(&p, "test").unwrap();
    let out = Arc::new(StandIn::default());
    log.set_notifier(out.clone());
    for i in 0..5 {
        log.record(Draft::new("process", "process.start", "test").resource(i.to_string()));
    }
    log.anchor_now("shutdown");
    let anchors: Vec<Anchor> = out.0.lock().unwrap().iter().map(|(s, h)| parse_anchor(&anchor_text("x", *s, h, MINE), Utc::now()).unwrap()).collect();
    assert_eq!(anchors.iter().map(|a| a.seq).collect::<Vec<_>>(), [0, 5]);
    let snap = log.snapshot();
    let v = check(&Input { path: &p, len: snap.len, head: Some((snap.seq, snap.hash)), ..w.input(&anchors) });
    assert_eq!((v.state, v.matched, v.records), (State::Intact, 1, 5), "{v:?}");
    // Only "nothing recorded yet" to compare with: that is no confirmation.
    let v = check(&Input { path: &p, len: snap.len, ..w.input(&anchors[..1]) });
    assert_eq!((v.state, v.matched), (State::Unconfirmed, 0), "{v:?}");
    let v = check(&Input { path: &p, len: snap.len, started: Some(Utc::now()), ..w.input(&anchors[..1]) });
    assert_eq!(v.state, State::New, "{v:?}");
}

#[test]
fn intact() {
    let w = World::new();
    let a = [w.anchor(30), w.anchor(10), w.anchor(20)];
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind, v.matched, v.mismatched), (State::Intact, None, 3, 0));
    assert_eq!(v.sentence, format!("The record is unchanged since {}.", day(local(a[1].time), local(Utc::now()))));
    assert!(v.notes[0].starts_with("3 fingerprints in the Windows event log match: records #1 to #30 are the same as on "), "{:?}", v.notes);
    assert!(v.notes.iter().any(|n| n.starts_with("The newest 10 records have no fingerprint yet")), "{:?}", v.notes);
    assert!(v.key.is_none() && !v.notes.iter().any(|n| n.contains("clock")));
    // The system's log reaches back less far than the record.
    let mut e = w.events.clone();
    e[0].ts = rfc(w.t0 - Duration::days(30));
    chain(&mut e);
    w.write(&e);
    let v = check(&w.input(&[Anchor { hash: e[29].hash.clone(), ..w.anchor(30) }]));
    assert_eq!(v.state, State::Intact);
    assert!(v.notes.iter().any(|n| n.starts_with("The Windows event log holds no older fingerprint") && n.contains(&w.at(30))), "{:?}", v.notes);
}

#[test]
fn one_record_changed() {
    let w = World::new();
    let edit = |from: &str, to: &str| std::fs::write(&w.path, std::fs::read_to_string(&w.path).unwrap().replace(from, to)).unwrap();
    edit("program-25", "program-2X");
    let a = [w.anchor(10), w.anchor(20), w.anchor(30)];
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind, v.from_seq), (State::Mismatch, Some("changed"), Some(25)));
    assert_eq!(v.sentence, format!("Record #25 was changed after {}.", w.at(20)));
    // The same damage has the same key; more damage another one.
    assert_eq!(check(&w.input(&a)).key, v.key);
    edit("program-35", "program-3X");
    let v2 = check(&w.input(&a));
    assert_ne!(v2.key, v.key);
    assert_eq!(v2.from_seq, Some(25));
    // The person may know about the first one: the second one is named too.
    assert_eq!(v2.sentence, format!("Record #25 was changed after {}. Something is wrong in 1 more place too, at #35.", w.at(20)));
    assert!(v2.notes.iter().any(|n| n.contains("breaks in 2 places")), "{:?}", v2.notes);
    // Seen without any fingerprint too: the chain is broken.
    let v = check(&Input { unreadable: Some("access was refused"), ..w.input(&[]) });
    assert!(v.sentence.starts_with("Record #25 was changed after it was written. Something is wrong in 1 more place too"), "{}", v.sentence);
    assert!(v.notes.iter().any(|n| n.contains("access was refused")), "{:?}", v.notes);
    // A line that is no record any more.
    let mut lines: Vec<String> = std::fs::read_to_string(&w.path).unwrap().lines().map(str::to_string).collect();
    lines[14] = "gone".into();
    std::fs::write(&w.path, lines.join("\n") + "\n").unwrap();
    let v = check(&w.input(&a));
    assert_eq!(v.sentence, format!("Record #15 can no longer be read: it was damaged or changed after {}. Something is wrong in 2 more places too, the last one at #35.", w.at(10)));
}

#[test]
fn a_small_file_that_another_program_had_open_is_not_called_damaged() {
    for (held, said) in [(false, "was missing or damaged"), (true, "another program had the small file open that remembers where the record ends")] {
        let d = serde_json::json!({ "key": "nohead:30:x", "log_seq": 30, "log_head_hash": "x", "held": held });
        let own = Own::read("2026-12-20T10:00:00Z", "audit.head_mismatch", &d).unwrap();
        let sentence = own.sentence(&|_| "then".into());
        assert!(own.kind() == "no_head" && sentence.contains(said) && sentence.contains("it cannot say whether the newest entries were all there"), "{sentence}");
    }
}

#[test]
fn records_cut_off_at_the_end() {
    let w = World::new();
    w.write(&w.events[..25]);
    assert!(verify_file(&w.path).ok, "the shortened chain is fine by itself");
    let a = [w.anchor(10), w.anchor(20), w.anchor(30), w.anchor(40)];
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind, v.from_seq, v.to_seq), (State::Mismatch, Some("cut"), Some(26), Some(40)));
    // Both explanations, in the sentence itself: nobody can tell them apart from here.
    assert_eq!(v.sentence, format!("The newest entries are missing: on {}, the record went up to #40, now it ends at #25. A power cut, a full disk or an older copy that was put back can cause that, and so can somebody who removes entries.", w.at(40)));
    assert!(v.gap());
    // While records wait for a full disk, the end of the file is behind and nothing is wrong.
    let v = check(&Input { pending: 15, ..w.input(&a) });
    assert_eq!(v.state, State::Intact, "{v:?}");
    assert!(v.notes.iter().any(|n| n.starts_with("15 records are not on the disk yet")));
}

#[test]
fn records_cut_off_and_then_continued() {
    let w = World::new();
    let continued = |new: i64| {
        let mut e = w.events[..25].to_vec();
        for i in 0..new {
            let mut n = w.events[0].clone();
            n.ts = rfc(w.t0 + Duration::minutes(600 + i));
            e.push(n);
        }
        chain(&mut e);
        w.write(&e);
        e
    };
    let said = format!("Entries are missing: on {}, the record went up to #40, but only #1 to #25 are left of what it held then. Everything after that is newer. A power cut, a full disk or an older copy that was put back can cause that, and so can somebody who removes entries.", w.at(40));
    // Past the old end: the next start of AgentWarden wrote a fingerprint of the shortened record.
    let e = continued(30);
    let start = Anchor { seq: 25, time: w.t0 + Duration::minutes(599), ..w.anchor(25) };
    let later = Anchor { seq: 50, hash: e[49].hash.clone(), time: w.t0 + Duration::minutes(625), log: Some(MINE.into()), why: Why::Other };
    let v = check(&w.input(&[w.anchor(10), w.anchor(40), start, later]));
    assert_eq!((v.state, v.kind, v.from_seq, v.to_seq), (State::Mismatch, Some("cut_and_continued"), Some(26), Some(40)), "{v:?}");
    assert_eq!(v.sentence, said);
    // Only a few new ones so far, as right after the start.
    continued(3);
    let v = check(&w.input(&[w.anchor(10), w.anchor(40)]));
    assert_eq!((v.kind, &v.sentence), (Some("cut_and_continued"), &said));

    // Cut and started again within a second: the times say nothing, the start's fingerprint does.
    let mut r = Runs::new();
    r.start(12).kill();
    r.out.0.lock().unwrap().push(Anchor { seq: 12, hash: serde_json::from_str::<Event>(&r.lines()[11]).unwrap().hash, time: Utc::now(), log: Some(MINE.into()), why: Why::Other });
    let seventh = serde_json::from_str::<Event>(&r.lines()[6]).unwrap().hash;
    r.keep(7).head(Some(&format!("{:020} {seventh}\n", 7)));
    for n in [2, 8] {
        r.start(n);
        let v = r.verdict();
        assert!(v.kind == Some("cut_and_continued") && v.sentence.contains("the record went up to #12, but only #1 to #7 are left"), "{v:?}");
        r.kill();
    }
}

#[test]
fn records_inserted_and_removed() {
    let w = World::new();
    let lines: Vec<String> = std::fs::read_to_string(&w.path).unwrap().lines().map(str::to_string).collect();
    // A well-formed record put between #20 and #21.
    let mut extra = w.events[20].clone();
    extra.resource = Some("inserted".into());
    extra.hash = String::new();
    extra.hash = compute_hash(&extra);
    let mut with = lines.clone();
    with.insert(20, serde_json::to_string(&extra).unwrap());
    std::fs::write(&w.path, with.join("\n") + "\n").unwrap();
    let a = [w.anchor(10), w.anchor(40)];
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind), (State::Mismatch, Some("order")));
    assert_eq!(v.sentence, format!("Records were added, removed or moved around record #22 after {}.", w.at(10)));
    // One taken out.
    let mut without = lines;
    without.remove(20);
    std::fs::write(&w.path, without.join("\n") + "\n").unwrap();
    let v = check(&w.input(&a));
    assert_eq!((v.kind, v.sentence.contains("around record #21 after")), (Some("order"), true), "{}", v.sentence);
}

#[test]
fn a_rewritten_chain_is_caught_only_by_the_fingerprint() {
    let w = World::new();
    let mut e = w.events.clone();
    e[24].resource = Some("something else".into());
    chain(&mut e);
    w.write(&e);
    assert!(verify_file(&w.path).ok, "every hash was recomputed: the chain is fine by itself");
    let v = check(&w.input(&[]));
    assert_eq!(v.state, State::Unconfirmed, "without a fingerprint it does not claim to be intact");
    let a = [w.anchor(10), w.anchor(20), w.anchor(30), w.anchor(40)];
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind, v.matched, v.mismatched), (State::Mismatch, Some("rewritten"), 2, 2));
    assert_eq!(v.sentence, format!("The record was rewritten after {}: something in records #21 to #30 was changed, added or removed.", w.at(40)));
    // A start afterwards writes a fingerprint of the forgery; the older ones still tell.
    let forged = Anchor { seq: 40, hash: e[39].hash.clone(), time: Utc::now(), log: Some(MINE.into()), why: Why::Start };
    let v2 = check(&w.input(&[a.to_vec(), vec![forged]].concat()));
    assert_eq!((v2.state, &v2.sentence, &v2.key), (State::Mismatch, &v.sentence, &v.key));
    // When the older fingerprints drop out of the system's log, the key stays the same.
    assert_eq!(check(&w.input(&a[3..])).key, v.key);
}

#[test]
fn a_deleted_record() {
    let w = World::new();
    let mut e: Vec<Event> = w.events[..5].to_vec();
    for (i, x) in e.iter_mut().enumerate() {
        x.ts = rfc(w.t0 + Duration::minutes(900 + i as i64));
    }
    chain(&mut e);
    w.write(&e);
    let a = [w.anchor(3), w.anchor(40)];
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind), (State::Mismatch, Some("started_over")));
    assert!(v.sentence.starts_with(&format!("An earlier record is gone: on {}, it went up to #40, the present one begins ", w.at(40))), "{}", v.sentence);
    // Together with everything else in the folder: said, but not as an attack.
    let v = check(&Input { older_files: false, ..w.input(&a) });
    assert!((v.state, v.kind) == (State::Unclear, Some("started_over")) && v.key.is_some(), "{v:?}");
    assert!(v.sentence.contains("Either AgentWarden was removed together with its data, or somebody replaced the record."), "{}", v.sentence);
    // An empty file.
    std::fs::write(&w.path, "").unwrap();
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind), (State::Mismatch, Some("started_over")), "{v:?}");
    // No file at all.
    std::fs::remove_file(&w.path).unwrap();
    let gone = w.dir.join("no such file");
    std::fs::write(&w.path, "").unwrap();
    let v = check(&Input { path: &gone, len: 10, ..w.input(&a) });
    assert_eq!((v.state, v.kind), (State::Mismatch, Some("file")));
}

#[test]
fn no_source_and_other_installations() {
    let w = World::new();
    let v = check(&Input { unreadable: Some("access was refused"), ..w.input(&[]) });
    assert_eq!((v.state, v.sentence.as_str()), (State::Unconfirmed, "The record's own chain fits together, but it could not be compared with the Windows event log: access was refused."));
    let v = check(&Input { empty_hint: Some("macOS shows its log only to administrators."), ..w.input(&[]) });
    assert_eq!(v.state, State::Unconfirmed);
    assert!(v.notes.iter().any(|n| n.contains("only to administrators")));

    // Another data folder's fingerprints, and some from before they had a name.
    let other = |seq: u64, log: Option<&str>| Anchor { seq, hash: "cd".repeat(32), time: Utc::now(), log: log.map(str::to_string), why: Why::Other };
    let v = check(&w.input(&[other(7, Some("bbbbbbbbbbbb")), other(9000, Some("bbbbbbbbbbbb"))]));
    assert_eq!((v.state, v.matched, v.mismatched), (State::Unconfirmed, 0, 0), "{v:?}");
    let v = check(&w.input(&[other(7, Some("bbbbbbbbbbbb")), other(9000, None), w.anchor(30)]));
    assert_eq!((v.state, v.matched), (State::Intact, 1));
    assert!(v.notes.iter().any(|n| n == "1 fingerprint of AgentWarden with another data folder was not used."), "{:?}", v.notes);
    assert!(v.notes.iter().any(|n| n.contains("from an earlier version of AgentWarden does not say which record it belongs to")), "{:?}", v.notes);
    // One without a name that matches confirms this record: no other has that hash.
    let v = check(&w.input(&[Anchor { log: None, ..w.anchor(30) }]));
    assert_eq!(v.state, State::Intact);
}

#[test]
fn fingerprints_under_another_folders_name() {
    let w = World::new();
    let old = |seq: u64, log: &str| Anchor { log: Some(log.into()), ..w.anchor(seq) };
    // A moved folder: everything written under the old name still fits.
    let v = check(&w.input(&[old(10, OTHER), old(30, OTHER), w.anchor(40)]));
    assert_eq!((v.state, v.matched), (State::Intact, 3), "{v:?}");
    // One of them fits, so the name is this record's; the others count then, but a copy of a
    // folder that went on being used looks the same.
    let bad = |seq: u64, log: &str| Anchor { hash: "cd".repeat(32), ..old(seq, log) };
    let v = check(&w.input(&[old(10, OTHER), bad(20, OTHER), bad(30, OTHER), w.anchor(40)]));
    assert_eq!((v.state, v.kind, v.mismatched), (State::Unclear, Some("other_name"), 2), "{v:?}");
    assert!(v.sentence.contains("fit only up to #10") && v.sentence.contains("a copy") && v.sentence.contains("somebody changed the record"), "{}", v.sentence);
    // The other folder goes on: the same finding.
    let v2 = check(&w.input(&[old(10, OTHER), bad(30, OTHER), Anchor { seq: 3000, ..bad(40, OTHER) }, w.anchor(40)]));
    assert_eq!(v2.key, v.key);
    // Under the name of the path it was started with, there is no such doubt.
    let names = [MINE.to_string(), OTHER.to_string()];
    let a = [old(10, OTHER), bad(20, OTHER), bad(30, OTHER), w.anchor(40)];
    let v = check(&Input { logs: &names, ..w.input(&a) });
    assert_eq!((v.state, v.kind), (State::Mismatch, Some("rewritten")), "{v:?}");
    // The record itself names a folder it was in, and no fingerprint from there fits.
    let mut e = w.events.clone();
    e[4].action = "daemon.start".into();
    e[4].details = serde_json::json!({ "data_dir": "/somewhere/else" });
    chain(&mut e);
    w.write(&e);
    let there = log_id(Path::new("/somewhere/else"));
    let v = check(&w.input(&[bad(20, &there), Anchor { hash: e[39].hash.clone(), ..w.anchor(40) }]));
    assert_eq!((v.state, v.kind), (State::Unclear, Some("other_name")), "{v:?}");
    assert!(v.sentence.contains("do not fit it"), "{}", v.sentence);
}

#[test]
fn an_answer_counts_only_with_its_own_fingerprint() {
    let w = World::new();
    let bad = Anchor { hash: "cd".repeat(32), ..w.anchor(20) };
    let key = check(&w.input(&[bad.clone(), w.anchor(10)])).key.unwrap();
    let mut e = w.events.clone();
    e[38].action = KNOWN_ACTION.into();
    e[38].details = serde_json::json!({ "key": key });
    chain(&mut e);
    w.write(&e);
    let at = |seq: usize, why: Why| Anchor { hash: e[seq - 1].hash.clone(), why, ..w.anchor(seq as u64) };
    let known = |a: Anchor| check(&w.input(&[bad.clone(), w.anchor(10), a])).known;
    assert_eq!(known(at(39, Why::Known)), Some(rfc(w.anchor(39).time)));
    // An ordinary fingerprint, one of the next record, one with another content.
    for a in [at(39, Why::Other), at(40, Why::Known), Anchor { hash: "ef".repeat(32), ..at(39, Why::Known) }] {
        assert_eq!(known(a), None);
    }
}

// ---------------------------------------------------------------- what the log noticed itself

/// A record that is really opened, written, ended and opened again, with the fingerprints that
/// the system's log would hold.
struct Runs {
    dir: PathBuf,
    path: PathBuf,
    names: Vec<String>,
    log: Option<Arc<AuditLog>>,
    out: Arc<Fingerprints>,
}

#[derive(Default)]
struct Fingerprints(Mutex<Vec<Anchor>>);
impl AuditNotifier for Fingerprints {
    fn internal_event(&self, _: &Event) {}
    fn anchor(&self, seq: u64, hash: &str, reason: &str) {
        self.0.lock().unwrap().push(parse_anchor(&anchor_text(reason, seq, hash, MINE), Utc::now()).unwrap());
    }
}

impl Runs {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("aw-auditruns-{}", crate::short_id()));
        Self { path: dir.join("audit.jsonl"), dir, names: vec![MINE.into()], log: None, out: Arc::default() }
    }
    fn log(&self) -> &AuditLog {
        self.log.as_ref().expect("it runs")
    }
    /// Starts the daemon, which writes `n` records.
    fn start(&mut self, n: usize) -> &mut Self {
        let log = AuditLog::open(&self.path, "test").unwrap();
        log.set_notifier(self.out.clone());
        for i in 0..n {
            log.record(Draft::new("process", "process.start", "test").resource(i.to_string()));
        }
        self.log = Some(log);
        self
    }
    /// It ends as it should.
    fn stop(&mut self) -> &mut Self {
        self.log().anchor_now("shutdown");
        self.kill()
    }
    /// It ends without a word.
    fn kill(&mut self) -> &mut Self {
        self.log = None;
        self
    }
    fn lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.path).unwrap().lines().map(str::to_string).collect()
    }
    fn keep(&mut self, n: usize) -> &mut Self {
        std::fs::write(&self.path, self.lines()[..n].join("\n") + "\n").unwrap();
        self
    }
    fn head(&mut self, content: Option<&str>) -> &mut Self {
        let p = self.path.with_extension("head");
        match content {
            Some(c) => std::fs::write(p, c).unwrap(),
            None => std::fs::remove_file(p).unwrap(),
        }
        self
    }
    fn answer(&self, action: &str, details: serde_json::Value) {
        self.log().record_anchored(Draft::new("auditcheck", action, "user").details(details), KNOWN);
    }
    fn anchors(&self) -> Vec<Anchor> {
        self.out.0.lock().unwrap().clone()
    }
    fn verdict_with(&self, anchors: &[Anchor], unreadable: Option<&str>, answered: &[Answered]) -> Verdict {
        let snap = self.log().snapshot();
        check(&Input {
            path: &self.path, len: snap.len, head: Some((snap.seq, snap.hash.clone())), pending: snap.pending, anchors, logs: &self.names, source: "the Windows event log",
            unreadable, limit: None, crowded: false, empty_hint: None, older_files: false, started: None, found: snap.found.as_ref(), answered, now: Utc::now(),
        })
    }
    fn verdict(&self) -> Verdict {
        self.verdict_with(&self.anchors(), None, &[])
    }
}

impl Drop for Runs {
    fn drop(&mut self) {
        self.log = None;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn what_a_start_found_stays_open_until_the_person_knows() {
    let mut r = Runs::new();
    // Ended without a word at #10; the last four are gone at the next start, which goes on.
    r.start(10).kill().keep(6).start(3);
    let found = r.verdict();
    assert_eq!((found.state, found.kind, found.from_seq, found.to_seq), (State::Mismatch, Some("cut"), Some(7), Some(10)), "{found:?}");
    let when = moment(local(ts(&r.log().snapshot().found.unwrap().ts).unwrap()), local(Utc::now()));
    assert_eq!(found.sentence, format!("The newest entries are missing: AgentWarden had written up to #10, but when it started on {when}, the record ended at #6. A power cut, a full disk or an older copy that was put back can cause that, and so can somebody who removes entries."));
    assert!(found.gap() && found.closed.is_empty() && found.explained.is_empty());
    let key = found.key.clone().unwrap();
    // Over any number of starts, however they end, and whatever else is true: the head file fits
    // again, and so do all fingerprints.
    for n in 0..4 {
        if n % 2 == 0 { r.stop() } else { r.kill() };
        r.start(2);
        assert!(r.log().snapshot().found.is_none());
        let v = r.verdict();
        assert_eq!((v.state, v.key.as_deref(), v.known.as_ref(), &v.sentence), (State::Mismatch, Some(key.as_str()), None, &found.sentence), "start {n}");
    }
    // Also when the system's log cannot be read.
    assert_eq!(r.verdict_with(&[], Some("access was refused"), &[]).key.as_deref(), Some(key.as_str()));

    // An answer without its fingerprint is no answer, as long as older fingerprints are there.
    r.log().record(Draft::new("auditcheck", KNOWN_ACTION, "user").details(serde_json::json!({ "key": key })));
    assert_eq!(r.verdict().key.as_deref(), Some(key.as_str()));
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": "head:99:somethingelse" }));
    assert_eq!(r.verdict().key.as_deref(), Some(key.as_str()));
    // With it, the finding is over, but not forgotten: the entries are still missing.
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": key }));
    for _ in 0..2 {
        let v = r.verdict();
        assert_eq!((v.state, v.key.as_ref(), &v.closed), (State::Intact, None, &vec![key.clone()]), "{v:?}");
        assert!(v.sentence.starts_with("Apart from what you know about, the record is unchanged since today"), "{}", v.sentence);
        assert_eq!((v.past.len(), v.past[0].kind, &v.past[0].sentence), (1, "cut", &found.sentence));
        r.stop().start(1);
    }
    // The system's log drops its oldest lines: the answer's own fingerprint goes one day.
    let later: Vec<Anchor> = r.anchors().into_iter().rev().take(2).collect();
    let v = r.verdict_with(&later, None, &[]);
    assert_eq!((v.state, v.past.len()), (State::Intact, 1), "{v:?}");
    let v = r.verdict_with(&[], Some("access was refused"), &[]);
    assert_eq!((v.state, v.past.len()), (State::Unconfirmed, 1), "{v:?}");
}

#[test]
fn an_answer_of_this_run_needs_no_fingerprint() {
    let mut r = Runs::new();
    r.start(10).kill().keep(6).start(1);
    let key = r.verdict().key.unwrap();
    let answered = [Answered { key: key.clone(), at: Utc::now(), person: true }];
    let v = r.verdict_with(&r.anchors(), None, &answered);
    assert_eq!((v.state, v.past.len(), &v.closed), (State::Intact, 1, &vec![key]), "{v:?}");
}

#[test]
fn a_closing_fingerprint_shows_that_nothing_is_missing() {
    let huge = format!("{:020} {}\n", 999, "ab".repeat(32));
    for head in [None, Some(""), Some("not a head file"), Some(huge.as_str())] {
        // Ended in order: the last fingerprint names the last record.
        let mut r = Runs::new();
        r.start(10).stop().head(head).start(1);
        let v = r.verdict();
        assert_eq!((v.state, v.kind, v.explained.len()), (State::Intact, None, 1), "{head:?}: {v:?}");
        assert_eq!((&v.explained, v.notes.last().map(String::as_str)), (&v.closed, Some(EXPLAINED)));
        // Written down with a fingerprint of its own, that also holds when the closing one is dropped.
        let keys = v.explained;
        r.answer("auditcheck.checked", serde_json::json!({ "settled": keys }));
        r.stop().start(1);
        let all = r.anchors();
        let kept: Vec<Anchor> = all.iter().filter(|a| a.seq > 10).cloned().collect();
        assert!(kept.len() < all.len());
        for anchors in [all, kept] {
            let v = r.verdict_with(&anchors, None, &[]);
            assert_eq!((v.state, &v.closed, v.explained.len(), v.past.len()), (State::Intact, &keys, 0, 0), "{head:?}: {v:?}");
        }

        // The same after an end without a word: nobody knows, or something is certainly missing.
        let mut r = Runs::new();
        r.start(10).kill().head(head).start(1);
        let v = r.verdict();
        let expected = if head == Some(&huge) { (State::Mismatch, Some("cut")) } else { (State::Unclear, Some("no_head")) };
        assert_eq!((v.state, v.kind), expected, "{head:?}: {v:?}");
        assert!(v.key.is_some() && v.sentence.contains("A power cut") && v.sentence.contains("somebody who removes entries"), "{}", v.sentence);

        // A run that began after that fingerprint and ended without a word may have written more.
        let mut r = Runs::new();
        r.start(10).stop().start(5).kill().keep(10).head(head).start(1);
        let v = r.verdict();
        assert_eq!((v.state, v.kind), expected, "{head:?}: {v:?}");
    }
}

#[test]
fn what_is_recorded_after_the_closing_fingerprint_gets_one_too() {
    let mut r = Runs::new();
    r.start(10);
    r.log().anchor_now("shutdown");
    // An agent that ends a little later than the daemon wanted to wait.
    r.log().record(Draft::new("control", "sandbox.exited", "daemon"));
    r.kill().head(None).start(1);
    let v = r.verdict();
    assert_eq!((v.state, v.explained.len()), (State::Intact, 1), "{v:?}");
}

#[test]
fn seen_twice_is_one_finding() {
    let mut r = Runs::new();
    r.start(9);
    r.log().anchor_now("periodic");
    r.log().record(Draft::new("process", "process.start", "test"));
    r.kill().keep(6).start(3);
    let v = r.verdict();
    // A fingerprint shows the missing entries up to #9, the head file up to #10.
    assert_eq!((v.state, v.kind, v.also.len()), (State::Mismatch, Some("cut_and_continued"), 1), "{v:?}");
    let left = "the record went up to #9, but only #1 to #6 are left of what it held then";
    assert!(v.sentence.contains(left), "{}", v.sentence);
    // A fast computer does all of that in the millisecond that the entry about it names.
    let named = ts(&r.log().snapshot().found.unwrap().ts).unwrap();
    let mut close = r.anchors();
    assert_eq!(close.iter().map(|a| a.seq).collect::<Vec<_>>(), [0, 9, 7]);
    for (n, a) in close.iter_mut().enumerate() {
        a.time = named + Duration::microseconds(300 * n as i64 + 1);
    }
    let c = r.verdict_with(&close, None, &[]);
    assert!(c.sentence.contains(left), "{}", c.sentence);
    let key = v.key.clone().unwrap();
    assert!(v.also[0].starts_with("head:10:") && v.also[0] != key);
    // One answer closes both.
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": key, "also": v.also }));
    let v = r.verdict();
    assert!(v.state == State::Mismatch && v.known.is_some() && v.gap(), "{v:?}");
    assert_eq!((v.closed.len(), v.past.len()), (1, 1));
    // Also when the fingerprint that showed it is dropped.
    let later: Vec<Anchor> = r.anchors().into_iter().rev().take(1).collect();
    let v = r.verdict_with(&later, None, &[]);
    assert_eq!((v.state, v.past.len()), (State::Intact, 1), "{v:?}");

    // It happens again. That is a new finding, although the old one is known.
    r.start(8).kill();
    let n = r.lines().len();
    r.keep(n - 3).start(1);
    let v = r.verdict();
    assert!(v.state == State::Mismatch && v.known.is_none() && v.to_seq == Some(n as u64), "{v:?}");
    assert!(v.notes[0].contains("You said on "), "{:?}", v.notes);
}

#[test]
fn several_findings_and_one_answer() {
    let mut r = Runs::new();
    r.start(10).kill().keep(8).start(10).kill().keep(15).start(10).kill().head(None).start(1);
    let v = r.verdict();
    // The newest of those where entries are certainly missing, and the others named with it.
    assert_eq!((v.state, v.kind, v.from_seq, v.also.len()), (State::Mismatch, Some("cut"), Some(16), 2), "{v:?}");
    assert!(v.sentence.contains(" Something like that was also found on "), "{}", v.sentence);
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": v.key, "also": v.also }));
    let v = r.verdict();
    assert_eq!((v.state, v.past.len()), (State::Intact, 3), "{v:?}");
    assert_eq!(v.past.iter().filter(|p| p.certain()).count(), 2);
}

#[test]
fn a_file_that_was_taken_away_is_a_finding_although_no_entry_is_missing() {
    let mut r = Runs::new();
    let write = |r: &Runs| drop(r.log().record(Draft::new("process", "process.start", "test")));
    r.start(10);
    std::fs::remove_file(&r.path).unwrap();
    write(&r);
    let found = r.verdict();
    assert_eq!((found.state, found.kind, found.from_seq, found.to_seq, found.gap(), found.put_back()), (State::Mismatch, Some("put_back"), None, None, false, true), "{found:?}");
    assert!(found.sentence.starts_with("While AgentWarden was running, the file of its activity record was deleted, moved or replaced (noticed on ")
        && found.sentence.contains("). AgentWarden still had it open and wrote it again, so no entry is missing. A clean-up program "), "{}", found.sentence);
    let key = found.key.clone().unwrap();
    // As with everything else that the log noticed itself: over any number of starts, and no
    // closing fingerprint explains it, not even one of the record right before it.
    r.out.0.lock().unwrap().push(parse_anchor(&anchor_text(SHUTDOWN, 11, &r.log().query(&crate::audit::Filter::default()).iter().find(|e| e.seq == 11).unwrap().hash, MINE), Utc::now()).unwrap());
    for _ in 0..2 {
        r.stop().start(1);
        let v = r.verdict();
        assert_eq!((v.state, v.key.as_deref(), v.explained.len(), &v.sentence), (State::Mismatch, Some(key.as_str()), 0, &found.sentence));
    }
    // A start that finds no head file is less certain, so it waits for its turn.
    r.kill().head(None).start(1);
    let v = r.verdict();
    assert!(v.put_back() && v.also.is_empty() && v.notes.iter().any(|n| n.contains("the small file that remembers where the record ends was missing")), "{v:?}");
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": key }));
    let v = r.verdict();
    assert_eq!((v.state, v.kind, v.past.len(), v.past[0].put_back(), v.past[0].certain()), (State::Unclear, Some("no_head"), 1, true, false), "{v:?}");
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": v.key }));
    assert_eq!((r.verdict().state, r.verdict().past.len()), (State::Intact, 2));

    // Only the small file, twice; and then entries that are certainly missing: those come first,
    // and one answer is enough.
    std::fs::remove_file(r.path.with_extension("head")).unwrap();
    write(&r);
    r.stop().start(1);
    std::fs::remove_file(r.path.with_extension("head")).unwrap();
    write(&r);
    let v = r.verdict();
    assert!(v.put_back() && v.also.len() == 1 && v.sentence.contains("the small file that remembers where its activity record ends was deleted") && v.sentence.contains("Something like that was also found on "), "{v:?}");
    r.kill();
    let n = r.lines().len();
    r.keep(n - 1).start(1);
    let v = r.verdict();
    assert_eq!((v.state, v.kind, v.also.len()), (State::Mismatch, Some("cut"), 1), "{v:?}");
}

/// It was emptied as well: then the file that is still open does not have them either.
#[test]
fn a_file_that_was_emptied_and_taken_away_is_not_called_complete() {
    let mut r = Runs::new();
    r.start(10);
    r.keep(4);
    std::fs::remove_file(&r.path).unwrap();
    r.log().record(Draft::new("process", "process.start", "test"));
    let v = r.verdict();
    assert_eq!((v.state, v.kind, v.from_seq), (State::Mismatch, Some("order"), Some(11)), "{v:?}");
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": v.key }));
    let v = r.verdict();
    assert!(v.gap() && v.known.is_none() && v.sentence.contains("A part of it had been removed before that. AgentWarden wrote the rest again, so entries are missing."), "{v:?}");
}

/// A number as high as numbers go: there is none after it, and that must not stop anything (a
/// debug build ended there).
#[test]
fn a_planted_number_is_only_a_finding() {
    for (at, name) in [(10, "the last entry"), (5, "one in the middle")] {
        let mut r = Runs::new();
        r.start(10).kill();
        let mut lines = r.lines();
        let mut e: Event = serde_json::from_str(&lines[at - 1]).unwrap();
        e.seq = u64::MAX;
        e.hash = compute_hash(&e);
        lines[at - 1] = serde_json::to_string(&e).unwrap();
        std::fs::write(&r.path, lines.join("\n") + "\n").unwrap();
        r.start(3);
        let v = r.verdict();
        assert_eq!((v.state, v.records), (State::Mismatch, r.lines().len() as u64), "{name}: {v:?}");
        let c = r.log().check_full();
        assert!(!c.report.ok && !c.mark.is_empty() && !verify_file(&r.path).ok && r.log().query(&crate::audit::Filter::default()).len() > 3, "{name}: {c:?}");
        assert_eq!(check_file(&r.path).result, FileResult::Broken, "{name}");
    }
}

#[test]
fn a_changed_entry_is_not_hidden_by_missing_ones() {
    let mut r = Runs::new();
    r.start(10).kill().keep(6).start(3).kill();
    let text = std::fs::read_to_string(&r.path).unwrap();
    std::fs::write(&r.path, text.replacen("\"process.start\"", "\"process.stopx\"", 1)).unwrap();
    r.start(1);
    // The broken chain first; what is missing is a finding of its own, with its own answer.
    let v = r.verdict();
    assert!(v.kind == Some("changed") && v.also.is_empty() && !v.gap(), "{v:?}");
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": v.key }));
    let v2 = r.verdict();
    assert!(v2.kind == Some("cut") && v2.known.is_none() && v2.notes[0].starts_with(&v.sentence), "{v2:?}");
    r.answer(KNOWN_ACTION, serde_json::json!({ "key": v2.key }));
    let v3 = r.verdict();
    assert!(v3.kind == Some("changed") && v3.known.is_some() && v3.past.len() == 1, "{v3:?}");
}

#[test]
fn what_earlier_versions_wrote_about_it_raises_no_alarm() {
    let mut r = Runs::new();
    r.start(3);
    // As 0.2.1 wrote them: no key, so nothing could answer them.
    r.log().record(Draft::new("audit", "audit.head_mismatch", "daemon").details(serde_json::json!({ "problem": "x", "head_file_seq": 9, "head_file_hash": "ab", "log_seq": 3, "log_head_hash": "cd" })));
    r.log().record(Draft::new("audit", "audit.head_missing", "daemon").details(serde_json::json!({ "problem": "x", "log_seq": 3 })));
    // And one that only looks like it.
    r.log().record(Draft::new("audit", "audit.write_failed", "daemon").details(serde_json::json!({ "key": "head:9:ab", "head_file_seq": 9, "log_seq": 3, "log_head_hash": "cd" })));
    r.stop().start(1);
    let v = r.verdict();
    assert_eq!((v.state, v.past.len()), (State::Intact, 0), "{v:?}");
}

#[test]
fn not_everything_could_be_read() {
    let w = World::new();
    let a = [w.anchor(40)];
    let limit = Some("There are more than 200,000 lines.");
    let v = check(&Input { crowded: true, limit, ..w.input(&a) });
    assert_eq!((v.state, v.kind, v.key.as_ref()), (State::Unclear, Some("crowded"), None), "{v:?}");
    assert_eq!(v.sentence, "There are more than 200,000 lines. Older fingerprints may be hidden. Those that were read fit the record.");
    // A usual limit (30 days of the macOS log) is a note.
    let v = check(&Input { limit, ..w.input(&a) });
    assert!(v.state == State::Intact && v.notes.iter().any(|n| n.starts_with("There are more")), "{v:?}");
}

#[test]
fn a_wrong_clock_changes_no_verdict() {
    let w = World::new();
    let mut a = [w.anchor(10), w.anchor(20), w.anchor(30)];
    a[1].time = Utc::now() + Duration::days(400);
    let v = check(&w.input(&a));
    assert_eq!(v.state, State::Intact);
    assert!(v.notes.iter().any(|n| n.contains("clock was wrong")), "{:?}", v.notes);
}

#[test]
fn the_file_and_the_running_daemon_disagree() {
    let w = World::new();
    let v = check(&Input { head: Some((40, w.events[39].hash.clone())), ..w.input(&[w.anchor(20)]) });
    assert_eq!(v.state, State::Intact);
    let v = check(&Input { head: Some((45, "ef".repeat(32))), ..w.input(&[w.anchor(20)]) });
    assert_eq!((v.state, v.kind, v.from_seq), (State::Mismatch, Some("cut"), Some(41)));
    let v = check(&Input { head: Some((40, "ef".repeat(32))), ..w.input(&[w.anchor(20)]) });
    assert_eq!((v.state, v.kind), (State::Mismatch, Some("rewritten")));
}

#[test]
fn one_changed_character_is_caught_in_a_trial_that_changes_nothing() {
    let w = World::new();
    let before = std::fs::read(&w.path).unwrap();
    let t = try_change(&w.path, before.len() as u64).unwrap().unwrap();
    assert!(t.intact_before && t.caught, "{t:?}");
    assert_eq!((t.records, t.caught_at), (40, Some(t.seq)));
    assert_eq!(t.before.chars().zip(t.after.chars()).filter(|(a, b)| a != b).count(), 1, "{t:?}");
    assert_eq!(std::fs::read(&w.path).unwrap(), before);
    std::fs::write(&w.path, "").unwrap();
    assert!(try_change(&w.path, 0).unwrap().is_none());
}

fn export(w: &World, sandbox: Option<&str>, records: &[Event]) -> String {
    let r = verify_file(&w.path);
    let head = serde_json::json!({ "export": "agentwarden-forensic-log", "sandbox": sandbox, "chain_verification": r }).to_string();
    head + "\n" + &records.iter().map(|e| serde_json::to_string(e).unwrap() + "\n").collect::<String>()
}

#[test]
fn an_exported_file() {
    let w = World::new();
    let f = w.dir.join("export.ndjson");
    let run = |text: &str| {
        std::fs::write(&f, text).unwrap();
        let c = check_file(&f);
        (c.result, c.text)
    };
    let full = export(&w, None, &w.events);
    let (r, t) = run(&full);
    assert_eq!(r, FileResult::Fits, "{t}");
    assert!(t.starts_with("INTACT: all 40 records fit together, #1 (") && t.contains("compares the file only with itself"), "{t}");
    // What an editor may do without touching a record.
    assert_eq!(run(&format!("\u{feff}{}", full.replace('\n', "\r\n"))).0, FileResult::Fits);
    // audit.jsonl itself.
    let c = check_file(&w.path);
    assert!(c.result == FileResult::FitsInPart && c.text.contains("records missing at its end cannot be noticed"), "{}", c.text);

    let (r, t) = run(&full.replacen("program-17\"", "program-18\"", 1));
    assert_eq!(r, FileResult::Broken);
    assert!(t.starts_with("CHANGED: record #17 is not what AgentWarden wrote."), "{t}");
    assert!(t.contains("The 16 records before it fit together."), "{t}");
    let (r, t) = run(&export(&w, None, &w.events[..35]));
    assert!(r == FileResult::Broken && t.starts_with("NOT COMPLETE: the export was made with 40 records, but the file ends at #35. The newest 5 records are missing."), "{t}");
    let (r, t) = run(&export(&w, None, &w.events[10..]));
    assert!(r == FileResult::Broken && t.starts_with("NOT COMPLETE: the file begins with record #11"), "{t}");
    let mut e = w.events.clone();
    e[3].resource = Some("x".into());
    chain(&mut e);
    let (r, t) = run(&export(&w, None, &e));
    assert!(r == FileResult::Broken && t.starts_with("CHANGED: the file's first line says"), "{t}");

    let some: Vec<Event> = w.events.iter().step_by(3).cloned().collect();
    let (r, t) = run(&export(&w, Some("sb1"), &some));
    assert!(r == FileResult::FitsInPart && t.contains("a record missing from it cannot be noticed"), "{t}");
    let (r, _) = run(&export(&w, Some("sb1"), &some).replacen("program-4\"", "program-5\"", 1));
    assert_eq!(r, FileResult::Broken);

    // One edit to the first line makes a shorter file fit: said, not hidden.
    let short = export(&w, None, &w.events[..5]).replacen("\"records\":40", "\"records\":5", 1).replacen(&w.events[39].hash, &w.events[4].hash, 1);
    let (r, t) = run(&short);
    assert!(r == FileResult::Fits && t.starts_with("INTACT: all 5 records") && t.contains("Nothing protects the file's first line") && t.contains("compare that number and fingerprint with record #5"), "{t}");
    let (r, t) = run(&short.replacen("\"sandbox\":null", "\"sandbox\":\"demo\"", 1));
    assert!(r == FileResult::FitsInPart && t.starts_with("UNCHANGED: ") && t.contains("Nothing protects the file's first line"), "{t}");

    // What AgentWarden knew about its record when it was exported comes first, for one sandbox's
    // records as well, and cannot steer the window it is shown in.
    let with = |old: &str, sandbox: Option<&str>, events: &[Event], new: &str| run(&export(&w, sandbox, events).replacen(old, new, 1));
    let bad = r#""ok":false,"state":"changed","says":"The newest entries are missing.\u001b[2J""#;
    for (sandbox, events) in [(None, &w.events[..]), (Some("sb1"), &some[..])] {
        let (r, t) = with("\"ok\":true", sandbox, events, bad);
        assert!(r == FileResult::FitsInPart && t.starts_with("HAVE A LOOK: ") && t.contains("when this was exported: The newest entries are missing.[2J\n") && !t.contains("INTACT") && !t.contains("UNCHANGED"), "{t}");
    }
    // A record with a known problem can lose more on the way: that is still counted.
    let fits = r#""ok":false,"fits":true,"state":"not_complete","says":"The newest entries are missing.""#;
    let (r, t) = with("\"ok\":true", None, &w.events, fits);
    assert!(r == FileResult::FitsInPart && t.starts_with("HAVE A LOOK: all 40 records"), "{t}");
    let (r, t) = with("\"ok\":true", None, &w.events[..35], fits);
    assert!(r == FileResult::Broken && t.starts_with("NOT COMPLETE: the export was made with 40 records, but the file ends at #35.") && t.ends_with("when this was exported: The newest entries are missing."), "{t}");
    let (r, t) = with("\"ok\":true", None, &e, fits);
    assert!(r == FileResult::Broken && t.starts_with("CHANGED: the file's first line says"), "{t}");
    let (r, t) = run(&full.replacen("\"ok\":true", "\"ok\":false", 1).replacen("\"reason\":null", "\"reason\":\"it does not fit\"", 1));
    assert!(r == FileResult::FitsInPart && t.starts_with("HAVE A LOOK: ") && t.contains("it does not fit"), "of an earlier version: {t}");
    let (r, t) = with("\"ok\":true", None, &w.events, r#""ok":true,"state":"not_compared_yet","says":"Not compared yet.""#);
    assert!(r == FileResult::FitsInPart && t.starts_with("INTACT: ") && t.contains("Not compared yet."), "{t}");
    assert_eq!(with("\"ok\":true", None, &w.events, r#""ok":true,"state":"unchanged","says":"x""#).0, FileResult::Fits);

    for junk in ["", "hello\n", "{\"a\":1}\n", "AgentWarden activity report: all sandboxes\n"] {
        let (r, t) = run(junk);
        assert_eq!(r, FileResult::NotARecord, "{junk:?}: {t}");
    }
    let utf16: Vec<u8> = [0xff, 0xfe].into_iter().chain(full.encode_utf16().flat_map(u16::to_le_bytes)).collect();
    std::fs::write(&f, utf16).unwrap();
    assert!(check_file(&f).text.contains("UTF-16"));
    assert_eq!(check_file(&w.dir).result, FileResult::NotARecord);
    assert_eq!(check_file(&w.dir.join("no such file")).result, FileResult::NotARecord);
}
