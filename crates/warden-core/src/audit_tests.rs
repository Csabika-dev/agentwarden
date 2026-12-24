//! A long log: opened by its end, searched beyond what memory holds, and checked while records
//! go on being written. Small limits stand in for the real ones.
use super::*;
use std::sync::mpsc;

const SMALL: Limits = Limits { recent: 20, reach: 100, full_after: Duration::from_secs(3600), again: AGAIN, patience: PATIENCE };

struct Dir(PathBuf);

impl Dir {
    /// A log with `n` records, closed again.
    fn with(n: u64) -> Self {
        let d = Self(std::env::temp_dir().join(format!("warden-long-{}", crate::short_id())));
        let log = d.open();
        (1..=n).for_each(|i| drop(log.record(draft(i))));
        d
    }
    fn log(&self) -> PathBuf {
        self.0.join("audit.jsonl")
    }
    fn head(&self) -> PathBuf {
        self.0.join("audit.head")
    }
    fn open(&self) -> Arc<AuditLog> {
        self.open_as(SMALL)
    }
    fn open_as(&self, limits: Limits) -> Arc<AuditLog> {
        AuditLog::open_with(&self.log(), "test", limits, false).unwrap()
    }
    fn events(&self) -> Vec<Event> {
        std::fs::read_to_string(self.log()).unwrap().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }
    /// Another character in one record, in place, as somebody with an editor would do it.
    fn change(&self, seq: u64) {
        let text = std::fs::read(self.log()).unwrap();
        let old = format!("thing-{seq}.");
        let at = text.windows(old.len()).position(|w| w == old.as_bytes()).unwrap();
        let mut f = OpenOptions::new().write(true).open(self.log()).unwrap();
        f.seek(SeekFrom::Start(at as u64)).unwrap();
        f.write_all(b"T").unwrap();
    }
    fn keep_lines(&self, which: impl Fn(usize) -> bool) {
        let text = std::fs::read_to_string(self.log()).unwrap();
        std::fs::write(self.log(), text.lines().enumerate().filter(|(i, _)| which(*i)).map(|(_, l)| format!("{l}\n")).collect::<String>()).unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn draft(i: u64) -> Draft {
    let category = if i == 7 { "lockdown" } else { ["guard", "network", "process", "tool"][(i % 4) as usize] };
    let severity = [Severity::Info, Severity::Low, Severity::Medium, Severity::High, Severity::Critical][(i * i % 5) as usize];
    // What a search for a category must not fall for, and what only the text of a record has.
    let d = Draft::new(category, "test.step", "test").resource(format!("thing-{i}.")).severity(severity)
        .details(json!({ "said": "\"category\":\"lockdown\"", "category": "decoy", "sum": i as f64 * 0.1, "name": format!("ÄRGER {}", i % 9) }));
    if i % 3 == 0 { d.sandbox(if i % 2 == 0 { "sb-a" } else { "sb-b" }) } else { d }
}

fn state(log: &AuditLog) -> Condition {
    log.standing().state
}

#[test]
fn a_long_log_opens_by_its_end_and_claims_nothing_before_the_rest_was_read() {
    let d = Dir::with(300);
    let log = d.open();
    assert!(log.rest_unread());
    assert_eq!(log.inner.lock().unwrap().recent.iter().map(|e| e.seq).collect::<Vec<_>>(), (281..=300).collect::<Vec<_>>());
    let s = log.standing();
    assert_eq!((s.seq, s.state, s.checked, s.bytes), (300, Condition::Checking, None, std::fs::metadata(d.log()).unwrap().len()));
    // It goes on where it was, before anybody has read the rest.
    let ev = log.record(draft(301));
    assert_eq!((ev.seq, &ev.prev_hash), (301, &s.head_hash));
    assert_eq!(state(&log), Condition::Checking);
    let c = log.check();
    assert!(c.full && c.report.ok, "{c:?}");
    assert_eq!((c.report.records, &c.report.head_hash, c.bytes), (301, &ev.hash, std::fs::metadata(d.log()).unwrap().len()));
    let s = log.standing();
    assert_eq!((s.state, s.checked), (Condition::Intact, Some(c.checked)));
    drop(log);

    // One that fits into memory was read to its first record: that is a full check.
    for n in [0, 1, 19, 20] {
        let d = Dir::with(n);
        let log = d.open();
        assert_eq!((log.rest_unread(), state(&log), log.standing().checked.is_some()), (false, Condition::Intact, true), "{n}");
        let c = log.check();
        assert_eq!((c.full, c.report.ok, c.report.records), (false, true, n), "{n}");
    }
    let d = Dir::with(21);
    assert!(d.open().rest_unread());
}

#[test]
fn a_changed_byte_is_found_after_a_start_wherever_it_is() {
    for seq in [1, 50, 150, 279, 280, 281, 299, 300] {
        let d = Dir::with(300);
        d.change(seq);
        let log = d.open();
        // In the part that is read at the start, the start itself notices and reads everything.
        assert_eq!(log.rest_unread(), seq <= 280, "{seq}");
        assert_ne!(state(&log), Condition::Intact, "{seq}");
        log.record(draft(301));
        let c = log.check();
        assert_eq!((c.full, c.report.ok, c.report.first_bad_seq, c.report.records), (true, false, Some(seq), seq - 1), "{c:?}");
        assert_eq!(state(&log), Condition::Changed);
    }
}

/// Each time nothing but the log's own words about it may be added before all of it was read.
#[test]
fn an_end_that_does_not_fit_the_head_file_is_read_in_full_first() {
    let said = |d: &Dir| {
        let log = d.open();
        assert!(!log.rest_unread());
        let new = d.events().into_iter().filter(|e| e.category == "audit").map(|e| (e.seq, e.action, e.severity)).collect::<Vec<_>>();
        (new, state(&log), log.verify())
    };
    let critical = |seq: u64| vec![(seq, "audit.head_mismatch".to_string(), Severity::Critical)];

    // Records cut off at the end.
    let d = Dir::with(300);
    d.keep_lines(|i| i < 290);
    let (new, state, r) = said(&d);
    assert_eq!((new, state), (critical(291), Condition::Changed));
    assert!(!r.ok && r.reason.as_ref().unwrap().contains("reached seq 300 but the log ends at seq 290"), "{r:?}");

    // No head file, with and without records cut off.
    for keep in [300, 200] {
        let d = Dir::with(300);
        d.keep_lines(|i| i < keep);
        std::fs::remove_file(d.head()).unwrap();
        let (new, state, r) = said(&d);
        assert_eq!((new, state), (critical(keep as u64 + 1), Condition::Changed));
        assert!(!r.ok && r.reason.as_ref().unwrap().contains("missing"), "{r:?}");
    }

    // An older head file: AgentWarden stopped between writing the record and the head file.
    let d = Dir::with(300);
    let all = d.events();
    let head = |ev: &Event| format!("{:020} {}\n", ev.seq, ev.hash);
    std::fs::write(d.head(), head(&all[298])).unwrap();
    let (new, _, r) = said(&d);
    assert!(new.is_empty() && r.ok, "{new:?} {r:?}");
    assert_eq!(std::fs::read_to_string(d.head()).unwrap(), head(&all[299]));

    // An older head file next to records that are not the ones it knew, and the head files of
    // another log: as long, shorter and longer.
    let other = Dir::with(400).events();
    for ev in [&other[298], &other[299], &other[399], &other[0]] {
        std::fs::write(d.head(), head(ev)).unwrap();
        d.keep_lines(|i| i < 300);
        let (new, state, r) = said(&d);
        assert_eq!((new, state, r.ok), (critical(301), Condition::Changed, false), "head file at #{}", ev.seq);
    }

    // Something that is no head file.
    std::fs::write(d.head(), "nothing").unwrap();
    d.keep_lines(|i| i < 300);
    assert_eq!(said(&d).0, [(301, "audit.head_mismatch".to_string(), Severity::High)]);

    // The beginning is gone: exactly as many are left as are read at the start, or fewer.
    for from in [280, 285] {
        let d = Dir::with(300);
        d.keep_lines(|i| i >= from);
        let (_, _, r) = said(&d);
        assert_eq!((r.ok, r.records), (false, 0), "{r:?}");
    }
    // Something stands before the first record.
    let d = Dir::with(20);
    std::fs::write(d.log(), format!("{{}}\n{}", std::fs::read_to_string(d.log()).unwrap())).unwrap();
    assert!(!said(&d).2.ok);

    // A line that was cut off by a crash is set aside, as ever.
    let d = Dir::with(300);
    OpenOptions::new().append(true).open(d.log()).unwrap().write_all(b"{\"seq\":301,\"id\":\"ab").unwrap();
    let (new, _, r) = said(&d);
    assert_eq!((new, r.ok), (vec![(301, "audit.recovered".to_string(), Severity::High)], true), "{r:?}");
}

/// Whoever records while the file is being read is not held up. (The check runs on a thread of
/// its own, so that a log which does hold them up fails this test instead of hanging it.)
#[test]
fn records_are_written_while_the_file_is_checked() {
    let d = Dir::with(300);
    let log = d.open();
    let (tx, rx) = mpsc::channel();
    let l = log.clone();
    std::thread::spawn(move || {
        let mut first = true;
        let (c, at, _) = l.check_full_with(|line| {
            if std::mem::take(&mut first) {
                l.record(draft(301));
                assert_eq!((l.head().0, l.query(&Filter { limit: Some(1), ..Default::default() })[0].seq), (301, 301));
            }
            assert!(line.seq <= 300, "it reads up to where the file ended when it began");
        });
        tx.send((c, at.seq)).unwrap();
    });
    let (c, at) = rx.recv_timeout(Duration::from_secs(20)).expect("recording waits for the check");
    assert_eq!((c.report.ok, c.report.records, at), (true, 300, 300), "{c:?}");
    assert_eq!(log.check().report.records, 301);

    // Many at once: no check takes a record on its way to the disk, or a head file that has
    // moved on, for damage.
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| (0..400).for_each(|i| drop(log.record(draft(i)))));
        }
        let checks: Vec<_> = (0..3).map(|n| {
            let (log, stop) = (&log, &stop);
            s.spawn(move || {
                let mut done = 0;
                while done < 5 || !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let c = if n == 0 { log.check_full() } else { log.check() };
                    assert!(c.report.ok, "{c:?}");
                    done += 1;
                }
            })
        }).collect();
        while log.head().0 < 1501 {
            std::thread::sleep(Duration::from_millis(1));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        checks.into_iter().for_each(|c| c.join().unwrap());
    });
    let r = log.verify();
    assert_eq!((r.ok, r.records), (true, 1501), "{r:?}");
}

#[test]
fn a_repeated_check_reads_what_was_added_and_a_full_one_everything() {
    let d = Dir::with(300);
    let log = d.open();
    let full = log.check();
    assert!(full.full && full.report.ok);
    log.record(draft(301));
    let c = log.check();
    assert_eq!((c.full, c.report.ok, c.report.records, &c.checked), (false, true, 301, &full.checked));
    assert_eq!(c.bytes, std::fs::metadata(d.log()).unwrap().len());

    // A change in the part that was read before: the answer says that it was not read again,
    // and when it was. The full check finds it, and from then on every other one says so too.
    d.change(50);
    let c = log.check();
    assert_eq!((c.full, c.report.ok, &c.checked), (false, true, &full.checked));
    for c in [log.check_full(), log.check()] {
        assert_eq!((c.report.ok, c.report.first_bad_seq), (false, Some(50)), "{c:?}");
    }
    log.record(draft(302));
    assert_eq!((log.check().full, log.check().report.first_bad_seq, state(&log)), (false, Some(50), Condition::Changed));
    let (r, len) = log.verify_with_len();
    assert_eq!((r.ok, len), (false, std::fs::metadata(d.log()).unwrap().len()), "an export says so too");

    // When a full reading is due, the repeated check does it.
    let d = Dir::with(300);
    let log = d.open_as(Limits { full_after: Duration::ZERO, ..SMALL });
    assert!(log.check().report.ok);
    d.change(150);
    // Not before a multiple of the time that the last one took: on a busy PC that is long.
    let end = std::time::Instant::now() + Duration::from_secs(180);
    let c = std::iter::from_fn(|| { std::thread::sleep(Duration::from_millis(10)); (std::time::Instant::now() < end).then(|| log.check()) }).find(|c| c.full).unwrap();
    assert_eq!(c.report.first_bad_seq, Some(150));
}

/// What a repeated check has to notice by itself, because it is not in the part it skips.
#[test]
fn a_repeated_check_notices_a_file_that_is_not_as_it_was_left() {
    let next = |d: &Dir, seq: u64| {
        // A record that fits, made by somebody else.
        let last = d.events().pop().unwrap();
        let mut ev = Event { seq, prev_hash: last.hash.clone(), hash: String::new(), ..last };
        ev.hash = compute_hash(&ev);
        serde_json::to_string(&ev).unwrap() + "\n"
    };
    let add = |d: &Dir, text: &str| OpenOptions::new().append(true).open(d.log()).unwrap().write_all(text.as_bytes()).unwrap();
    type Harm<'a> = (&'a str, Box<dyn Fn(&Dir) + 'a>, Option<u64>);
    let harms: Vec<Harm> = vec![
        ("records cut off", Box::new(|d| d.keep_lines(|i| i < 290)), Some(291)),
        ("everything cut off", Box::new(|d| std::fs::write(d.log(), "").unwrap()), Some(1)),
        ("a record added that fits", Box::new(|d| add(d, &next(d, 301))), Some(301)),
        ("a line added that is no record", Box::new(|d| add(d, "hello\n")), Some(301)),
        ("half a line added", Box::new(|d| add(d, "{\"seq\":301")), Some(301)),
        ("the last record changed", Box::new(|d| d.change(300)), Some(300)),
        ("the head file of another log", Box::new(|d| std::fs::write(d.head(), format!("{:020} {}\n", 300, "a".repeat(64))).unwrap()), None),
    ];
    for (what, harm, first) in harms {
        let d = Dir::with(300);
        let log = d.open();
        assert!(log.check().report.ok && !log.check().full);
        harm(&d);
        let c = log.check();
        assert_eq!((c.report.ok, c.report.first_bad_seq, state(&log)), (false, first, Condition::Changed), "{what}: {c:?}");
        assert!(c.report.reason.is_some(), "{what}");
    }
    // Another file in its place, with records that fit each other and as long as this one.
    let d = Dir::with(300);
    let log = d.open();
    assert!(log.check().report.ok);
    std::fs::write(d.log(), std::fs::read(Dir::with(300).log()).unwrap()).unwrap();
    assert_eq!((log.check().report.ok, log.check().full), (false, false), "found, and not forgotten");
}

/// The query as it was when everything it looks at was in memory.
fn by_hand(all: &[Event], f: &Filter) -> Vec<u64> {
    let newest = all.last().map_or(0, |e| e.seq);
    let from = if f.all == Some(true) { 0 } else { newest.saturating_sub(SMALL.reach) };
    let set = |s: &Option<String>| s.clone().filter(|s| !s.is_empty());
    let wanted = |e: &&Event| {
        e.seq > from
            && e.seq > f.since_seq.unwrap_or(0)
            && f.before_seq.is_none_or(|b| e.seq < b)
            && set(&f.category).is_none_or(|c| e.category == c)
            && set(&f.sandbox).is_none_or(|s| e.sandbox_id == Some(s))
            && f.min_severity.as_deref().and_then(Severity::parse).is_none_or(|m| e.severity >= m)
            && set(&f.q).is_none_or(|q| serde_json::to_string(e).unwrap().to_lowercase().contains(&q.to_lowercase()))
    };
    let limit = f.limit.unwrap_or(500).min(5000);
    if f.since_seq.is_some() {
        all.iter().filter(wanted).take(limit).map(|e| e.seq).collect()
    } else {
        all.iter().rev().filter(wanted).take(limit).map(|e| e.seq).collect()
    }
}

#[test]
fn a_query_finds_the_same_records_whether_memory_has_them_or_the_file() {
    let d = Dir::with(300);
    // Lines that are no records do not stop it.
    let text = std::fs::read_to_string(d.log()).unwrap();
    std::fs::write(d.log(), text.lines().enumerate().map(|(i, l)| if i % 40 == 39 { format!("{l}\nnot a record\n\n") } else { format!("{l}\n") }).collect::<String>()).unwrap();
    let all = d.events();
    let log = d.open();
    assert_eq!((all.len(), log.inner.lock().unwrap().recent.len()), (300, 20));

    let (mut seed, mut found, mut old) = (7u64, 0, 0);
    let mut pick = |n: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as usize % n
    };
    let text = |s: &str| (!s.is_empty()).then(|| s.to_string());
    for _ in 0..4000 {
        let f = Filter {
            q: text(["", "", "thing-1", "Ärger 4", "0.30000000000000004", "nowhere"][pick(6)]),
            category: text(["", "", "guard", "network", "lockdown", "decoy", "\"x"][pick(7)]),
            sandbox: text(["", "", "sb-a", "sb-c"][pick(4)]),
            min_severity: text(["", "", "info", "medium", "critical", "nonsense"][pick(6)]),
            since_seq: [None, None, Some(0), Some(6), Some(150), Some(199), Some(200), Some(201), Some(270), Some(279), Some(280), Some(281), Some(300), Some(999)][pick(14)],
            before_seq: [None, None, None, Some(0), Some(1), Some(8), Some(150), Some(201), Some(202), Some(250), Some(280), Some(281), Some(282), Some(300), Some(999)][pick(15)],
            limit: [None, None, Some(0), Some(1), Some(7), Some(30), Some(9999)][pick(7)],
            all: [None, Some(false), Some(true)][pick(3)],
        };
        let got: Vec<u64> = log.query(&f).iter().map(|e| e.seq).collect();
        assert_eq!(got, by_hand(&all, &f), "{f:?}");
        found += got.len();
        old += got.iter().filter(|s| **s <= 280).count();
    }
    assert!(found > 5_000 && old > 4_000, "the questions are worth asking: {found} found, {old} of them in the file");

    // What comes back from the file is the record itself.
    let one = &log.query(&Filter { since_seq: Some(6), limit: Some(1), all: Some(true), ..Default::default() })[0];
    assert_eq!((one.seq, one.category.as_str(), compute_hash(one)), (7, "lockdown", one.hash.clone()));
}

/// Lines longer than what is read at a time.
#[test]
fn very_long_records_are_read_back_too() {
    let d = Dir::with(3);
    let log = d.open();
    let long = |n: usize| Draft::new("tool", "tool.use", "test").details(json!({ "text": "x".repeat(n) }));
    for i in 0..60 {
        log.record(long(if i % 7 == 0 { 2 * BLOCK + i } else { i }));
    }
    drop(log);
    let log = d.open();
    assert!(log.rest_unread(), "opened by its end");
    for f in [Filter::default(), Filter { since_seq: Some(0), ..Default::default() }, Filter { before_seq: Some(30), limit: Some(12), ..Default::default() }] {
        assert_eq!(log.query(&f).iter().map(|e| e.seq).collect::<Vec<_>>(), by_hand(&d.events(), &f), "{f:?}");
    }
    assert!(log.check().report.ok);
}

/// A file that has become one endless line must not hold up the start, and records that another
/// program wrote anew (their fields in another order) are still found.
#[test]
fn a_file_that_somebody_else_rewrote_is_still_read() {
    let d = Dir::with(30);
    let head = std::fs::read(d.head()).unwrap();
    std::fs::write(d.log(), vec![b'x'; 60 << 20]).unwrap();
    let began = Instant::now();
    assert!(read_end(&d.log(), (30, &"a".repeat(64)), 20).is_none());
    assert!(began.elapsed() < Duration::from_secs(10), "{:?}", began.elapsed());

    let d = Dir::with(60);
    let sorted = |l: &str| serde_json::to_string(&serde_json::from_str::<serde_json::Value>(l).unwrap()).unwrap() + "\n";
    std::fs::write(d.log(), std::fs::read_to_string(d.log()).unwrap().lines().map(sorted).collect::<String>()).unwrap();
    assert!(!std::fs::read_to_string(d.log()).unwrap().starts_with("{\"seq\""), "another order");
    std::fs::write(d.head(), head).unwrap();
    let log = d.open();
    for f in [Filter { since_seq: Some(4), limit: Some(9), ..Default::default() }, Filter { before_seq: Some(30), category: Some("guard".into()), ..Default::default() }] {
        let got: Vec<u64> = log.query(&f).iter().map(|e| e.seq).collect();
        assert!(got.len() > 5 && got == by_hand(&d.events(), &f), "{f:?} {got:?}");
    }
}

/// What is over at the next look is not held against the record for longer than that.
#[test]
fn a_file_that_cannot_be_read_for_a_moment_is_read_again() {
    let d = Dir::with(300);
    let log = d.open();
    // It is still the same file, or (Windows) nothing shows that it is not.
    #[cfg(unix)]
    let allow = |mode: u32| std::fs::set_permissions(d.log(), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    #[cfg(unix)]
    allow(0);
    #[cfg(windows)]
    let away = d.0.join("away");
    #[cfg(windows)]
    std::fs::rename(d.log(), &away).and_then(|()| std::fs::create_dir(d.log())).unwrap();
    if File::open(d.log()).is_ok() {
        return; // the administrator may read everything
    }
    for _ in 0..2 {
        let c = log.check();
        assert_eq!((c.report.ok, c.full, state(&log)), (false, true, Condition::Changed), "{c:?}");
    }
    #[cfg(unix)]
    allow(0o600);
    #[cfg(windows)]
    std::fs::remove_dir(d.log()).and_then(|()| std::fs::rename(&away, d.log())).unwrap();
    assert!(log.check().report.ok);
    assert_eq!((state(&log), taken_away(&d).len()), (Condition::Intact, 0));
}

/// What the log wrote down about files that somebody took away.
fn taken_away(d: &Dir) -> Vec<Event> {
    d.events().into_iter().filter(|e| e.action == "audit.file_replaced").collect()
}

fn names(d: &Dir) -> Vec<String> {
    let mut all: Vec<String> = std::fs::read_dir(&d.0).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    all.sort();
    all
}

#[test]
fn a_log_that_is_taken_away_while_it_is_open_is_written_again() {
    type Take = fn(&Dir);
    #[cfg_attr(windows, allow(unused_mut))]
    let mut ways: Vec<(&str, Take, &[&str])> = vec![
        ("deleted", |d| std::fs::remove_file(d.log()).unwrap(), &["audit.jsonl"]),
        ("moved", |d| std::fs::rename(d.log(), std::env::temp_dir().join(d.0.file_name().unwrap()).with_extension("away")).unwrap(), &["audit.jsonl"]),
        ("the head file deleted", |d| std::fs::remove_file(d.head()).unwrap(), &["audit.head"]),
        ("both deleted", |d| std::fs::remove_file(d.log()).and_then(|()| std::fs::remove_file(d.head())).unwrap(), &["audit.jsonl", "audit.head"]),
    ];
    // Windows refuses this while a file in it is open.
    #[cfg(unix)]
    ways.push(("the folder moved", |d| std::fs::rename(&d.0, d.0.with_extension("away")).unwrap(), &["audit.jsonl", "audit.head"]));
    for (what, take, files) in ways {
        for by in ["a record", "a check", "a look"] {
            let d = Dir::with(60);
            let log = d.open();
            log.record(draft(61));
            let before = d.events();
            take(&d);
            match by {
                "a record" => drop(log.record(draft(62))),
                "a check" => assert!(log.check().report.ok),
                _ => assert_eq!(log.look(), 1),
            }
            let said = taken_away(&d);
            assert_eq!(said.len(), 1, "{what}, {by}");
            assert_eq!((said[0].severity, &said[0].details["files"], &said[0].details["complete"], &said[0].details["kept"]), (Severity::Critical, &json!(files), &json!(true), &json!([])), "{what}, {by}");
            // Every record is there, also the one that found it, and new ones follow. It is said once.
            log.record(draft(63));
            let c = log.check_full();
            assert!(c.report.ok && c.mark.is_empty() && state(&log) == Condition::Intact && log.write_health().ok, "{what}, {by}: {c:?}");
            let now = d.events();
            assert!(now.iter().zip(&before).all(|(a, b)| a.hash == b.hash) && now.len() == before.len() + if by == "a record" { 3 } else { 2 }, "{what}, {by}: {}", now.len());
            assert_eq!((log.look(), taken_away(&d).len()), (1, 1), "{what}, {by}");
            drop(log);
            // The next start finds nothing that does not fit, and nothing else lies around.
            let log = d.open();
            assert!(log.snapshot().found.is_none() && log.verify().ok, "{what}, {by}");
            assert_eq!(names(&d), ["audit.head", "audit.jsonl"], "{what}, {by}");
            #[cfg(unix)]
            assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&d.0).unwrap().permissions()) & 0o077, if what == "the folder moved" { 0 } else { std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&d.0).unwrap().permissions()) & 0o077 });
            let away = std::env::temp_dir().join(d.0.file_name().unwrap()).with_extension("away");
            let _ = std::fs::remove_file(&away).or_else(|_| std::fs::remove_dir_all(&away));
        }
    }
}

/// Nothing but the file itself tells them apart. (On Windows the daemon's files are held.)
#[cfg(unix)]
#[test]
fn another_file_in_its_place_is_noticed_and_kept() {
    for file in ["audit.jsonl", "audit.head"] {
        let (d, other) = (Dir::with(60), Dir::with(60));
        let log = d.open();
        let theirs = std::fs::read(other.0.join(file)).unwrap();
        assert_eq!(theirs.len() as u64, std::fs::metadata(d.0.join(file)).unwrap().len());
        std::fs::rename(other.0.join(file), d.0.join(file)).unwrap();
        log.record(draft(61));
        let said = taken_away(&d);
        assert_eq!((said.len(), &said[0].details["files"], said[0].details["kept"].as_array().unwrap().len()), (1, &json!([file]), 1), "{said:?}");
        let kept = said[0].details["kept"][0].as_str().unwrap();
        assert!(kept.starts_with(&format!("{file}.replaced-")) && std::fs::read(d.0.join(kept)).unwrap() == theirs, "{kept}");
        assert!(log.verify().ok && d.events().len() == 62, "{file}: {:?}", log.verify());
        assert_eq!(names(&d).len(), 3);
    }
}

#[cfg(windows)]
#[test]
fn nobody_can_take_away_what_the_daemon_has_open() {
    let d = Dir::with(60);
    let refused = |what: &str| {
        let other = d.0.join("other");
        std::fs::write(&other, "x").unwrap();
        for file in [d.log(), d.head()] {
            for r in [std::fs::remove_file(&file), std::fs::rename(&file, d.0.join("away")), std::fs::rename(&other, &file)] {
                let e = r.unwrap_err();
                // Access is denied, or: it is being used by another process.
                assert!(matches!(e.raw_os_error(), Some(5 | 32)), "{what}: {}: {e}", file.display());
            }
            // Reading and writing is what others may still do.
            assert!(!std::fs::read(&file).unwrap().is_empty() && OpenOptions::new().write(true).open(&file).is_ok());
        }
        assert!(std::fs::rename(&d.0, d.0.with_extension("away")).is_err());
    };
    let log = AuditLog::open_held(&d.log(), "test").unwrap();
    refused("after the start");
    log.record(draft(61));
    refused("after a record");
    assert!(log.verify().ok && log.look() == 0 && d.events().len() == 61);
    drop(log);
    // Also a head file that the log had to make itself.
    std::fs::remove_file(d.head()).unwrap();
    let log = AuditLog::open_held(&d.log(), "test").unwrap();
    log.record(draft(62));
    refused("with a new head file");
    drop(log);
    std::fs::remove_file(d.log()).unwrap();

    // Somebody has it open and may delete it: the daemon starts all the same.
    let d = Dir::with(60);
    let other = std::os::windows::fs::OpenOptionsExt::access_mode(&mut OpenOptions::new(), 0x0001_0000).open(d.log()).unwrap();
    let log = AuditLog::open_held(&d.log(), "test").unwrap();
    drop(other);
    std::fs::remove_file(d.log()).unwrap();
    log.record(draft(61));
    assert_eq!((taken_away(&d).len(), d.events().len()), (1, 62));
}

#[test]
fn a_log_that_is_taken_away_all_the_time_is_written_again_now_and_then() {
    let d = Dir::with(20);
    // Half a minute, which no computer is too slow for. The test itself sets the clock forward.
    let log = d.open_as(Limits { again: Duration::from_secs(30), ..SMALL });
    let half_a_minute_later = || {
        let mut g = log.inner.lock().unwrap();
        g.brought_back = g.brought_back.unwrap().checked_sub(Duration::from_secs(30));
    };
    let take = || std::fs::remove_file(d.log()).unwrap();
    take();
    log.record(draft(21));
    assert_eq!((log.look(), d.events().len()), (1, 22));
    take();
    log.record(draft(23));
    // Not yet: the record waits, and that is no secret.
    assert!(!d.log().exists() && log.look() == 1 && log.write_health().pending == 1 && !log.write_health().ok);
    assert_eq!(log.query(&Filter { limit: Some(1), ..Default::default() })[0].resource.as_deref(), Some("thing-23."));
    half_a_minute_later();
    assert_eq!((log.look(), d.events().len()), (2, 24));
    assert!(log.verify().ok && log.write_health().ok);
    // There is no later time for the last one.
    take();
    log.record(draft(25));
    assert!(!d.log().exists());
    log.anchor_now("shutdown");
    drop(log);
    assert_eq!((d.events().len(), taken_away(&d).len(), verify_file(&d.log()).ok), (26, 3, true));
}

#[test]
fn a_log_that_cannot_be_written_again_waits_in_memory() {
    let d = Dir::with(20);
    let log = d.open_as(Limits { again: Duration::from_millis(200), ..SMALL });
    // Something is in the way.
    std::fs::create_dir(d.0.join("audit.jsonl.new")).unwrap();
    std::fs::remove_file(d.log()).unwrap();
    log.record(draft(21));
    let h = log.write_health();
    assert_eq!((h.ok, h.pending, h.first_unwritten_seq), (false, 2, Some(21)), "{h:?}");
    assert!(h.last_error.unwrap().contains("could not be written again"));
    let c = log.check();
    assert_eq!((c.report.ok, c.mark.as_str(), state(&log)), (false, "file", Condition::Changed));
    std::fs::remove_dir(d.0.join("audit.jsonl.new")).unwrap();
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(log.look(), 1);
    let new: Vec<String> = d.events()[20..].iter().map(|e| e.action.clone()).collect();
    assert_eq!(new, ["test.step", "audit.write_failed", "audit.file_replaced", "audit.write_recovered"]);
    assert!(log.check().report.ok && log.write_health().ok);
}

#[test]
fn a_log_that_was_cut_is_seen_without_reading_it() {
    let d = Dir::with(20);
    let log = d.open();
    log.record(draft(21));
    assert!(!log.cut_short());
    let all = std::fs::read(d.log()).unwrap();
    for left in [all.len() - 1, all.len() / 2, 0] {
        std::fs::write(d.log(), &all[..left]).unwrap();
        assert!(log.cut_short(), "{left} bytes are left");
        std::fs::write(d.log(), &all).unwrap();
        assert!(!log.cut_short());
    }
    // New entries do not cover it up.
    std::fs::write(d.log(), "").unwrap();
    (22..30).for_each(|i| drop(log.record(draft(i))));
    assert!(log.cut_short());
}

/// Then the file that is still open does not have everything either, and that is said.
#[test]
fn a_log_that_was_emptied_before_it_was_taken_away_is_not_called_complete() {
    for (left, lines) in [("", 0), ("half a line", 1)] {
        let d = Dir::with(20);
        let log = d.open();
        std::fs::write(d.log(), left).unwrap();
        std::fs::remove_file(d.log()).unwrap();
        log.record(draft(21));
        let text = std::fs::read_to_string(d.log()).unwrap();
        assert_eq!((text.lines().count(), d.events().len()), (lines + 2, 2), "{text}");
        assert_eq!((taken_away(&d)[0].details["complete"].as_bool(), log.verify().ok), (Some(false), false));
    }
}

#[test]
fn a_log_that_was_being_written_again_when_the_daemon_ended_is_used() {
    let d = Dir::with(20);
    let new = d.0.join("audit.jsonl.new");
    // The daemon ended between the copy and its new name.
    std::fs::rename(d.log(), &new).unwrap();
    let log = d.open();
    assert!(log.verify().ok && log.snapshot().found.is_none() && d.events().len() == 20 && !new.exists());
    drop(log);
    // Next to a log it is of no use.
    std::fs::write(&new, "something").unwrap();
    assert!(d.open().verify().ok && d.events().len() == 20 && !new.exists());
}

/// As after the folder was put back from a backup that leaves its files write-protected.
#[test]
fn a_write_protected_head_file_is_written_all_the_same() {
    let d = Dir::with(30);
    let mut may = std::fs::metadata(d.head()).unwrap().permissions();
    may.set_readonly(true);
    std::fs::set_permissions(d.head(), may).unwrap();
    let log = d.open();
    log.record(draft(31));
    assert_eq!(log.write_health().head_error, None);
    assert!(log.check().report.ok && state(&log) == Condition::Intact);
    assert!(matches!(read_head_file(&d.head()), Ok(Head::Names(31, _))));
}

/// No record is missing then, and nothing was changed: it is not called that.
#[test]
fn a_head_file_that_cannot_be_written_is_tried_again_until_it_can() {
    let d = Dir::with(30);
    let log = d.open_as(Limits { again: Duration::from_millis(100), ..SMALL });
    // A folder has its name, with something in it.
    log.inner.lock().unwrap().head_file = None;
    std::fs::remove_file(d.head()).unwrap();
    std::fs::create_dir_all(d.head().join("x")).unwrap();
    log.record(draft(31));
    let h = log.write_health();
    assert!(h.ok && h.head_error.as_ref().unwrap().starts_with("audit.head: "), "{h:?}");
    let r = log.check().report;
    assert!(!r.ok && r.records == 31 && r.head_unwritable() == h.head_error.as_deref() && !r.only_from_start(), "{r:?}");
    assert_eq!(state(&log), Condition::Unclear);
    // It can again: a look is enough, no record is needed for it.
    std::fs::remove_dir_all(d.head()).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    log.look();
    assert_eq!((log.write_health().head_error, d.events().len()), (None, 31));
    assert!(log.check().report.ok && state(&log) == Condition::Intact);
    assert!(matches!(read_head_file(&d.head()), Ok(Head::Names(31, _))));
}

/// A backup or a virus scanner that lets nobody else read it for a moment is waited for. When it
/// takes longer, that is what the record says, and not that the file was damaged.
#[cfg(windows)]
#[test]
fn a_head_file_that_another_program_has_open_is_waited_for() {
    use std::os::windows::fs::OpenOptionsExt;
    let alone = |d: &Dir| OpenOptions::new().read(true).share_mode(0).open(d.head()).unwrap();
    let d = Dir::with(30);
    let other = alone(&d);
    let gone = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        drop(other);
    });
    let log = d.open();
    gone.join().unwrap();
    assert!(log.snapshot().found.is_none() && log.verify().ok && d.events().len() == 30);

    let d = Dir::with(30);
    let other = alone(&d);
    let log = d.open_as(Limits { patience: Duration::from_millis(100), again: Duration::from_millis(100), ..SMALL });
    let found = log.snapshot().found.unwrap();
    assert_eq!((found.action.as_str(), found.details["held"].as_bool()), ("audit.head_mismatch", Some(true)));
    assert!(found.details["key"].as_str().unwrap().starts_with("nohead:30:"));
    assert!(log.write_health().head_error.is_some());
    drop(other);
    std::thread::sleep(Duration::from_millis(150));
    log.look();
    assert_eq!(log.write_health().head_error, None);
}

/// Said at the start, before the file has been read.
#[test]
fn trouble_that_shows_without_reading_the_file() {
    let d = Dir::with(300);
    let log = d.open();
    assert_eq!(log.trouble(), None);
    std::fs::write(d.head(), "something else").unwrap();
    assert!(log.trouble().unwrap().contains("head file"));
    log.record(draft(301));
    assert_eq!(log.trouble(), None, "every record writes it anew");
    log.inner.lock().unwrap().file = Opened::new(OpenOptions::new().read(true), &d.log(), false).unwrap();
    log.record(draft(302));
    assert!(log.trouble().unwrap().contains("writes have been failing"));
    assert_eq!(log.standing().checked, None, "and none of it was a check");
}

#[test]
fn while_the_disk_refuses_records_memory_keeps_them() {
    let d = Dir::with(50);
    let log = d.open();
    assert!(log.check().report.ok);
    let good = std::mem::replace(&mut log.inner.lock().unwrap().file, Opened::new(OpenOptions::new().read(true), &d.log(), false).unwrap());
    for i in 51..=90 {
        log.record(draft(i));
    }
    let newest = |n| log.query(&Filter { limit: Some(n), ..Default::default() }).iter().map(|e| e.seq).collect::<Vec<_>>();
    // 40 records and the log's own word about it: none of them is on the disk.
    assert_eq!(newest(60), (32..=91).rev().collect::<Vec<_>>());
    let c = log.check();
    assert_eq!((c.report.ok, c.report.first_bad_seq, state(&log)), (false, Some(51), Condition::Changed), "{c:?}");
    assert!(c.report.reason.unwrap().contains("exist only in memory"));
    // The disk takes them again: nothing is missing, and that is not held against the record.
    log.inner.lock().unwrap().file = good;
    log.record(draft(91));
    log.record(draft(92));
    assert_eq!(log.inner.lock().unwrap().recent.len(), SMALL.recent);
    assert_eq!(newest(60), (35..=94).rev().collect::<Vec<_>>());
    let c = log.check();
    assert_eq!((c.report.ok, c.report.records, state(&log)), (true, 94, Condition::Intact), "{c:?}");
}

#[test]
fn a_state_is_looked_at_again_when_it_is_old() {
    let d = Dir::with(300);
    let log = d.open();
    assert!(!log.check_due(), "the first check is on its way");
    log.check();
    assert!(!log.check_due());
    let old = Instant::now().checked_sub(CHECK_EVERY + Duration::from_secs(1)).unwrap();
    lock(&log.checks).ended = Some(old);
    assert!(log.check_due());
    let _ = log.check_full_with(|_| assert!(!log.check_due(), "one is running"));
    assert!(!log.check_due());
}

/// Several ask at the same time: one reading that began after they asked is enough.
#[test]
fn one_reading_answers_all_who_waited_for_it() {
    let d = Dir::with(300);
    let log = d.open();
    let turn = lock(&log.turn);
    // On a busy PC it takes a while until all of them run at all.
    let ready = Arc::new(std::sync::Barrier::new(5));
    let asked: Vec<_> = (0..4).map(|_| {
        let (log, ready) = (log.clone(), ready.clone());
        std::thread::spawn(move || {
            ready.wait();
            log.check_full()
        })
    }).collect();
    ready.wait();
    std::thread::sleep(Duration::from_millis(200));
    d.change(100);
    drop(turn);
    let got: Vec<Check> = asked.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(got.iter().all(|c| c.full && c.report.first_bad_seq == Some(100)), "read after they asked: {got:?}");
    assert!(got.windows(2).all(|w| w[0].checked == w[1].checked), "once");
}
