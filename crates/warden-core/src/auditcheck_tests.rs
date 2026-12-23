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
        Anchor { seq, hash: self.events[seq as usize - 1].hash.clone(), time: self.t0 + Duration::minutes(seq as i64) + Duration::milliseconds(200), log: Some(MINE.into()), known: false }
    }
    fn input<'a>(&'a self, anchors: &'a [Anchor]) -> Input<'a> {
        Input {
            path: &self.path, len: std::fs::metadata(&self.path).unwrap().len(), head: None, pending: 0, anchors, logs: &self.names, source: "the Windows event log",
            unreadable: None, limit: None, crowded: false, empty_hint: None, older_files: true, started: None, startup_problem: None, now: Utc::now(),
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
    let a = Anchor { seq: 1234, hash: h.clone(), time: t, log: Some(MINE.into()), known: false };
    assert_eq!(parse_anchor(&anchor_text("periodic", 1234, &h, MINE), t), Some(a.clone()));
    // Written by a version before this one.
    assert_eq!(parse_anchor(&format!("AgentWarden audit anchor (start): record #1234, head hash {h}"), t), Some(Anchor { log: None, ..a }));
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
    assert!(v2.notes.iter().any(|n| n.contains("breaks in 2 places")), "{:?}", v2.notes);
    // Seen without any fingerprint too: the chain is broken.
    let v = check(&Input { unreadable: Some("access was refused"), ..w.input(&[]) });
    assert_eq!(v.sentence, "Record #25 was changed after it was written.");
    assert!(v.notes.iter().any(|n| n.contains("access was refused")), "{:?}", v.notes);
    // A line that is no record any more.
    let mut lines: Vec<String> = std::fs::read_to_string(&w.path).unwrap().lines().map(str::to_string).collect();
    lines[14] = "gone".into();
    std::fs::write(&w.path, lines.join("\n") + "\n").unwrap();
    let v = check(&w.input(&a));
    assert_eq!(v.sentence, format!("Record #15 can no longer be read: it was damaged or changed after {}.", w.at(10)));
}

#[test]
fn records_cut_off_at_the_end() {
    let w = World::new();
    w.write(&w.events[..25]);
    assert!(verify_file(&w.path).ok, "the shortened chain is fine by itself");
    let a = [w.anchor(10), w.anchor(20), w.anchor(30), w.anchor(40)];
    let v = check(&w.input(&a));
    assert_eq!((v.state, v.kind, v.from_seq, v.to_seq), (State::Mismatch, Some("cut"), Some(26), Some(40)));
    assert_eq!(v.sentence, format!("The newest records are missing: on {}, the record went up to #40, now it ends at #25.", w.at(40)));
    assert!(v.notes.iter().any(|n| n.contains("loses power")));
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
    let said = format!("Records were removed from the end: on {}, the record went up to #40, but only #1 to #25 are left of what it held then. Everything after that is newer.", w.at(40));
    // Past the old end: the next start of AgentWarden wrote a fingerprint of the shortened record.
    let e = continued(30);
    let start = Anchor { seq: 25, time: w.t0 + Duration::minutes(599), ..w.anchor(25) };
    let later = Anchor { seq: 50, hash: e[49].hash.clone(), time: w.t0 + Duration::minutes(625), log: Some(MINE.into()), known: false };
    let v = check(&w.input(&[w.anchor(10), w.anchor(40), start, later]));
    assert_eq!((v.state, v.kind, v.from_seq, v.to_seq), (State::Mismatch, Some("cut_and_continued"), Some(26), Some(40)), "{v:?}");
    assert_eq!(v.sentence, said);
    // Only a few new ones so far, as right after the start.
    continued(3);
    let v = check(&w.input(&[w.anchor(10), w.anchor(40)]));
    assert_eq!((v.kind, &v.sentence), (Some("cut_and_continued"), &said));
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
    let forged = Anchor { seq: 40, hash: e[39].hash.clone(), time: Utc::now(), log: Some(MINE.into()), known: false };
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
    let other = |seq: u64, log: Option<&str>| Anchor { seq, hash: "cd".repeat(32), time: Utc::now(), log: log.map(str::to_string), known: false };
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
    let at = |seq: usize, known: bool| Anchor { hash: e[seq - 1].hash.clone(), known, ..w.anchor(seq as u64) };
    let known = |a: Anchor| check(&w.input(&[bad.clone(), w.anchor(10), a])).known;
    assert_eq!(known(at(39, true)), Some(rfc(w.anchor(39).time)));
    // An ordinary fingerprint, one of the next record, one with another content.
    for a in [at(39, false), at(40, true), Anchor { hash: "ef".repeat(32), ..at(39, true) }] {
        assert_eq!(known(a), None);
    }
    let text = anchor_text(KNOWN, 39, &e[38].hash, MINE);
    assert!(parse_anchor(&text, Utc::now()).unwrap().known);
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
