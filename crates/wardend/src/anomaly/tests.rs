//! Guard core is not part of this tree yet. So sessions are fed in as the records Guard core
//! will write (`guard.session`, `guard.check`, ...), and the adviser is asked through
//! `crate::advise::advise`, exactly as Guard core will ask it. Everything happens in a
//! temporary folder with a home folder of its own.
use std::cell::{Cell, RefCell};
use std::path::Path as Dir;
use std::time::Instant;

use warden_core::audit::Filter;
use warden_core::event::Severity;
use warden_core::guard::{ActionKind, Category, Finding};

use super::*;

const TOOL: &str = "claude-code";
/// The day the test sessions happen on. Nothing depends on today's date.
const DAY: i64 = 20_800;

struct Lab {
    app: AppRef,
    part: Arc<Part>,
    home: PathBuf,
    /// The project: `<home>\code\shop`.
    proj: PathBuf,
    /// The folder the fed-in sessions report.
    cwd: RefCell<PathBuf>,
    seq: Cell<u64>,
    /// Every record fed in, for replays.
    log: RefCell<Vec<Event>>,
}

fn lab(tag: &str) -> Lab {
    let app = crate::api::test_app_for(&format!("anomaly-{tag}"));
    // The long form of the folder: the temporary folder may be given as a short name (`RUNNER~1`).
    let base = std::fs::canonicalize(&app.data).unwrap();
    let home = PathBuf::from(base.to_string_lossy().trim_start_matches(r"\\?\")).join("home");
    let proj = home.join("code").join("shop");
    for dir in [proj.clone(), home.join("code").join("blog"), home.join("Documents"), home.join(".config").join("tool")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let part = Part::load(&app, &home);
    crate::advise::register(Arc::new(Unusual));
    Lab { app, part, home, cwd: RefCell::new(proj.clone()), proj, seq: Cell::new(0), log: RefCell::default() }
}

fn read(path: &Dir) -> ActionKind {
    ActionKind::Read { paths: vec![path.to_str().unwrap().to_string()] }
}

fn never(_: &str, _: &str) -> bool {
    false
}

fn found(category: Category) -> Assessment {
    Assessment { rule: Rule::Allow, findings: vec![Finding { category, severity: Severity::Medium, what: "do something the fixed rules know".into(), target: "x".into() }] }
}

impl Lab {
    /// Feeds one record to the learner, as the audit log's follower would.
    fn feed(&self, at: i64, action: &str, details: Value) {
        self.seq.set(self.seq.get() + 1);
        let ts = chrono::DateTime::from_timestamp(at, 0).unwrap().to_rfc3339();
        let ev: Event = serde_json::from_value(json!({ "seq": self.seq.get(), "id": "e", "ts": ts, "os": "windows", "category": action.split('.').next().unwrap(), "action": action,
            "result": "ok", "severity": "info", "source": "guard", "details": details, "prev_hash": "", "hash": "" }))
        .unwrap();
        learn(&self.app, &ev);
        self.log.borrow_mut().push(ev);
    }

    /// A `guard.check` record as the brief's contract shapes it; `more` replaces or adds fields.
    fn check(&self, key: &str, at: i64, more: Value) {
        let mut d = json!({ "session": key, "tool_id": TOOL, "cwd": *self.cwd.borrow(), "kind": "read", "categories": [], "rule": "allow", "decided_by": "rule" });
        d.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.feed(at, "guard.check", d);
    }

    /// A whole session with enough allowed actions to count: started, 12 checks, `during`, ended.
    fn session(&self, key: &str, day: i64, during: impl FnOnce(&Lab, i64)) {
        let at = day * 86_400 + 9 * 3600;
        self.feed(at, "guard.session", json!({ "session": key, "tool_id": TOOL, "cwd": *self.cwd.borrow(), "state": "started" }));
        for i in 0..12 {
            self.check(key, at + i, json!({}));
        }
        during(self, at + 20);
        self.feed(at + 30, "guard.session", json!({ "session": key, "tool_id": TOOL, "state": "ended", "checked": 12 }));
    }

    fn id(&self) -> String {
        profile_id(TOOL, &core::norm(self.proj.to_str().unwrap(), None).unwrap())
    }

    fn profile(&self) -> Option<Profile> {
        self.part.st.lock().unwrap().store.profiles.get(&self.id()).cloned()
    }

    fn profiles(&self) -> usize {
        self.part.st.lock().unwrap().store.profiles.len()
    }

    /// Five clean sessions on two days: from then on the project's profile counts.
    fn make_ready(&self) -> String {
        for i in 0..5 {
            self.session(&format!("warm{}-{i}", self.seq.get()), DAY + i / 4, |_, _| {});
        }
        assert!(self.profile().unwrap().ready());
        self.id()
    }

    fn view(&self, key: &str, cwd: &Dir) -> SessionView {
        SessionView { origin: Origin::Guard, key: key.into(), tool_id: TOOL.into(), cwd: Some(cwd.into()), project: None, task: None, tainted: false, lab: false }
    }

    /// Waits until the session's folder has been checked (that happens on another thread,
    /// never while the AI tool waits). None: the folder is no project.
    fn settle(&self, s: &SessionView) -> Option<Arc<Root>> {
        let limit = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(root) = self.part.root_for(s) {
                return Some(root);
            }
            if matches!(self.part.st.lock().unwrap().roots.get(&s.key), Some(Checked::No)) {
                return None;
            }
            assert!(Instant::now() < limit, "the folder check did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// This part's opinion and the combined rule, asked the way Guard core asks.
    fn advice(&self, s: &SessionView, kind: ActionKind, fixed: &Assessment, quiet: &dyn Fn(&str, &str) -> bool) -> (Rule, Option<Advice>) {
        let a = Action { app: s.tool_id.clone(), session: "the-tools-own-id".into(), cwd: s.cwd.clone(), tool: "t".into(), kind };
        let c = crate::advise::advise(&self.app, s, &a, fixed, quiet);
        (c.rule, c.advice.into_iter().find(|x| x.source == "anomaly"))
    }

    fn ask_as(&self, s: &SessionView, kind: ActionKind, fixed: &Assessment) -> Option<Advice> {
        self.settle(s);
        self.advice(s, kind, fixed, &never).1
    }

    /// The key this part would ask about for an action in the project, if any.
    fn ask(&self, key: &str, kind: ActionKind) -> Option<String> {
        self.ask_as(&self.view(key, &self.proj), kind, &Assessment::default()).map(|a| a.key)
    }

    fn docs(&self) -> ActionKind {
        read(&self.home.join("Documents").join("taxes.pdf"))
    }

    fn appdata(&self) -> ActionKind {
        read(&self.home.join("AppData").join("Roaming").join("tool").join("state.json"))
    }
}

#[test]
fn a_planted_git_folder_cannot_widen_the_project() {
    let l = lab("git");
    // A hostile repository, or a hijacked agent, plants .git folders in broad places.
    for dir in [l.home.clone(), l.home.join("code"), l.home.join("Documents")] {
        std::fs::create_dir_all(dir.join(".git")).unwrap();
    }
    let id = l.make_ready();

    // The project stays the folder the tool works in, whatever .git folders are above it
    // and whatever "project" the caller passes along.
    let mut s = l.view("g1", &l.proj);
    s.project = Some(l.home.clone());
    let root = l.settle(&s).unwrap();
    assert_eq!(root.place.project, core::norm(l.proj.to_str().unwrap(), None).unwrap());
    assert_eq!(root.id, id);
    let asks = |kind| l.ask_as(&s, kind, &Assessment::default()).map(|a| a.key);
    assert_eq!(asks(l.docs()).as_deref(), Some("read:personal"));
    assert_eq!(asks(read(&l.home.join("code").join("blog").join("post.md"))).as_deref(), Some("read:neighbour"));
    assert_eq!(asks(read(&l.home.join(".git").join("config"))).as_deref(), Some("read:dotfolder"));
    assert_eq!(asks(read(&l.home.join("notes.txt"))).as_deref(), Some("read:other"));
    assert_eq!(asks(read(&l.proj.join("src").join("main.rs"))), None);

    // A session that works in a broad folder gets no opinion at all ...
    let drive = PathBuf::from(format!("{}\\", &l.home.to_str().unwrap()[..2]));
    for (i, broad) in [l.home.clone(), l.home.parent().unwrap().to_path_buf(), l.home.join("Documents"), drive].iter().enumerate() {
        let s = l.view(&format!("broad{i}"), broad);
        assert!(l.settle(&s).is_none(), "{} must not be a project", broad.display());
        assert!(l.ask_as(&s, l.docs(), &Assessment::default()).is_none());
    }
    // ... also when only a "project" is passed along ...
    let mut s = l.view("broad9", &l.home);
    (s.cwd, s.project) = (None, Some(l.home.clone()));
    assert!(l.settle(&s).is_none());
    // ... and teaches nothing: six clean sessions in the home folder leave no profile.
    *l.cwd.borrow_mut() = l.home.clone();
    for i in 0..6 {
        l.session(&format!("home{i}"), DAY + 2 + i / 3, |_, _| {});
    }
    assert_eq!(l.profiles(), 1, "only the real project has a profile");

    // A junction that leads into the project is not a plain folder: no opinion, nothing learned.
    let link = l.home.join("code").join("link");
    if std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&l.proj).output().map(|o| o.status.success()).unwrap_or(false) {
        assert!(l.settle(&l.view("link1", &link)).is_none());
        *l.cwd.borrow_mut() = link.clone();
        l.session("link2", DAY + 4, |_, _| {});
        assert_eq!(l.profiles(), 1);
        let _ = std::fs::remove_dir(&link);
    }
}

#[test]
fn keys_passwords_and_system_actions_are_never_learned() {
    let l = lab("secrets");
    let chrome = l.home.join("AppData").join("Local").join("Google").join("Chrome").join("User Data").join("Default").join("Login Data");
    let settings = read(&l.home.join(".config").join("tool").join("settings.toml"));
    // Six clean sessions on two days that read keys and logins, and do things the fixed rules have a finding for.
    for i in 0..6 {
        let key = format!("s{i}");
        l.session(&key, DAY + i / 3, |l, _| {
            let s = l.view(&key, &l.proj);
            l.ask_as(&s, read(&l.home.join(".ssh").join("id_rsa")), &Assessment::default());
            l.ask_as(&s, read(&l.home.join(".config").join("tool").join("credentials.json")), &Assessment::default());
            l.ask_as(&s, read(&chrome), &Assessment::default());
            l.ask_as(&s, settings.clone(), &found(Category::System));
            l.ask_as(&s, ActionKind::Write { paths: vec![l.home.join("AppData").join("Roaming").join("start.cmd").to_str().unwrap().into()] }, &found(Category::System));
            l.ask_as(&s, ActionKind::Mcp { server: "vault".into(), tool: "get".into(), arguments: "{}".into() }, &found(Category::Secrets));
            l.ask_as(&s, l.docs(), &found(Category::Upload));
        });
    }
    let p = l.profile().unwrap();
    assert!(p.ready() && p.sessions == 6);
    assert!(p.seen.is_empty(), "nothing of it may be remembered: {:?}", p.seen);
    // So reading the key is still asked about.
    assert_eq!(l.ask("after", read(&l.home.join(".ssh").join("id_rsa"))).as_deref(), Some("read:dotfolder"));

    // The same sessions with an ordinary settings file do teach: the check above is a real one.
    let l = lab("secrets-control");
    for i in 0..6 {
        let key = format!("c{i}");
        l.session(&key, DAY + i / 3, |l, _| {
            l.ask(&key, settings_in(l));
        });
    }
    assert_eq!(l.profile().unwrap().seen["read:dotfolder"].sessions, 6);
    assert_eq!(l.ask("after", settings_in(&l)), None);
}

fn settings_in(l: &Lab) -> ActionKind {
    read(&l.home.join(".config").join("tool").join("settings.toml"))
}

#[test]
fn a_session_that_was_not_clean_teaches_nothing() {
    let l = lab("unclean");
    type Spoil = fn(&Lab, &str, i64);
    let cases: [(&str, Spoil); 15] = [
        ("hidden instructions found", |l, k, at| l.feed(at, "guard.injection", json!({ "session": k, "tool_id": TOOL, "severity": "high" }))),
        ("tainted", |l, k, at| l.check(k, at, json!({ "tainted": true }))),
        ("blocked by a rule", |l, k, at| l.check(k, at, json!({ "kind": "web", "categories": ["upload"], "rule": "block" }))),
        ("refused by the person", |l, k, at| l.check(k, at, json!({ "categories": ["delete"], "rule": "block", "decided_by": "you" }))),
        ("nobody answered", |l, k, at| l.check(k, at, json!({ "categories": ["delete"], "rule": "block", "decided_by": "no_answer" }))),
        ("asked, answer not known", |l, k, at| l.check(k, at, json!({ "categories": ["delete"], "rule": "ask" }))),
        ("protection paused", |l, _, at| l.feed(at, "guard.paused", json!({ "minutes": 15 }))),
        ("protection paused for this tool", |l, _, at| l.feed(at, "guard.paused", json!({ "minutes": 15, "tool": TOOL }))),
        ("allowed only because of a pause", |l, k, at| l.check(k, at, json!({ "categories": ["upload"], "decided_by": "paused" }))),
        ("lockdown", |l, _, at| l.feed(at, "lockdown.started", json!({}))),
        ("a security test", |l, k, at| l.check(k, at, json!({ "lab": true }))),
        ("tainted, as the adviser sees it", |l, k, _| {
            let mut s = l.view(k, &l.proj);
            s.tainted = true;
            l.ask_as(&s, l.appdata(), &Assessment::default());
        }),
        ("a test, as the adviser sees it", |l, k, _| {
            let mut s = l.view(k, &l.proj);
            s.lab = true;
            l.ask_as(&s, l.appdata(), &Assessment::default());
        }),
        ("blocked, as the adviser sees it", |l, k, _| {
            l.ask_as(&l.view(k, &l.proj), l.appdata(), &Assessment { rule: Rule::Block, findings: vec![] });
        }),
        ("records were missed", |l, _, _| l.seq.set(l.seq.get() + 5)),
    ];
    for (i, (name, spoil)) in cases.iter().enumerate() {
        // On two days, so that a clean session like it would both count and teach.
        for day in 0..2 {
            let key = format!("u{i}d{day}");
            l.session(&key, DAY + day, |l, at| {
                l.ask(&key, l.appdata());
                spoil(l, &key, at);
            });
        }
        assert_eq!(l.profiles(), 0, "{name}: the session must teach nothing");
    }

    // The same session without any of that counts, and so does one whose question got a yes.
    l.session("clean", DAY, |l, _| {
        l.ask("clean", l.appdata());
    });
    l.session("yes", DAY, |l, at| {
        l.ask("yes", l.appdata());
        l.check("yes", at, json!({ "categories": ["delete"], "rule": "ask" }));
        let question = l.seq.get();
        l.check("yes", at + 1, json!({ "categories": ["delete"], "decided_by": "you", "asked": question }));
    });
    let p = l.profile().unwrap();
    assert_eq!((p.sessions, p.seen["read:appdata"].sessions), (2, 2));
    // A session too short to say anything does not count either.
    l.feed(DAY * 86_400, "guard.session", json!({ "session": "short", "tool_id": TOOL, "cwd": l.proj, "state": "started" }));
    l.check("short", DAY * 86_400, json!({}));
    l.feed(DAY * 86_400, "guard.session", json!({ "session": "short", "state": "ended" }));
    assert_eq!(l.profile().unwrap().sessions, 2);
}

#[test]
fn replaying_the_same_records_does_not_count_twice() {
    let l = lab("replay");
    for i in 0..3 {
        let key = format!("r{i}");
        l.session(&key, DAY + i / 2, |l, _| {
            l.ask(&key, l.appdata());
        });
    }
    let before = l.profile().unwrap();
    assert_eq!((before.sessions, before.days.len(), before.seen["read:appdata"].sessions), (3, 2, 3));
    let log = l.log.borrow().clone();

    // The very same records again, as a job replays them after a restart.
    for ev in &log {
        learn(&l.app, ev);
    }
    assert_eq!(l.profile().unwrap(), before);

    // The same sessions arriving as new records: a session counts once.
    for ev in &log {
        let mut ev = ev.clone();
        l.seq.set(l.seq.get() + 1);
        ev.seq = l.seq.get();
        learn(&l.app, &ev);
    }
    assert_eq!(l.profile().unwrap(), before);

    // After a restart the file is what was learned, and a replay from the first record changes nothing.
    l.part.save();
    let again = Part::load(&l.app, &l.home);
    for ev in &log {
        learn(&l.app, ev);
    }
    assert_eq!(again.st.lock().unwrap().store.profiles[&l.id()], before);
}

#[test]
fn volume_in_one_session_does_not_make_something_normal() {
    let l = lab("volume");
    // 10,000 actions in one session: one session, and each kind of thing once.
    l.session("big", DAY, |l, at| {
        let s = l.view("big", &l.proj);
        l.settle(&s).unwrap();
        for _ in 0..10_000 {
            l.advice(&s, l.appdata(), &Assessment::default(), &never);
            l.advice(&s, l.docs(), &Assessment::default(), &never);
            l.check("big", at, json!({}));
        }
    });
    let p = l.profile().unwrap();
    assert_eq!((p.sessions, p.actions, p.seen["read:appdata"].sessions, p.seen["read:personal"].sessions), (1, 10_012, 1, 1));
    assert!(!p.ready());

    // Four more on the same day: the profile still does not count, so there is no question.
    for i in 0..4 {
        let key = format!("v{i}");
        l.session(&key, DAY, |l, _| {
            l.ask(&key, l.appdata());
        });
    }
    assert!(!l.profile().unwrap().ready());
    assert_eq!(l.ask("probe1", l.docs()), None);

    // A session on another day makes it count. What was seen on one day only is still unusual.
    l.session("next", DAY + 1, |_, _| {});
    assert!(l.profile().unwrap().ready());
    assert_eq!(l.ask("probe2", l.appdata()).as_deref(), Some("read:appdata"));
    assert_eq!(l.ask("probe2", l.docs()).as_deref(), Some("read:personal"));

    // Twenty more clean sessions on four more days that do both: reading in AppData is learned
    // by watching, reading personal folders never is.
    for i in 0..20 {
        let key = format!("w{i}");
        l.session(&key, DAY + 2 + i / 5, |l, _| {
            l.ask(&key, l.appdata());
            l.ask(&key, l.docs());
        });
    }
    assert_eq!(l.ask("probe3", l.appdata()), None);
    assert_eq!(l.ask("probe3", l.docs()).as_deref(), Some("read:personal"));
}

#[test]
fn a_damaged_profile_file_is_reported_and_learning_continues() {
    let l = lab("damaged");
    l.make_ready();
    l.part.save();
    let file = l.part.file.clone();
    assert!(serde_json::from_str::<Store>(&std::fs::read_to_string(&file).unwrap()).unwrap().profiles.len() == 1);

    // The file is cut off in the middle, and the daemon starts again.
    std::fs::write(&file, b"{ \"last_seq\": 70, \"profiles\": { \"3f").unwrap();
    let l = Lab { part: Part::load(&l.app, &l.home), ..l };
    assert_eq!(l.profiles(), 0);
    let names: Vec<String> = std::fs::read_dir(file.parent().unwrap()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().any(|n| n.starts_with("profiles.json.bad-")), "the damaged file is kept: {names:?}");
    let health = l.app.audit.query(&Filter { category: Some("health".into()), ..Default::default() });
    assert!(health.iter().any(|e| e.action == "health.file_damaged" && e.details["file"] == "profiles.json"), "the person is told");
    let o = l.part.overview(&l.app);
    assert_eq!(o["state"], "degraded");
    assert!(o["notes"][0].as_str().unwrap().contains("could not read what it had learned"), "{o}");

    // Nothing is asked about a project it does not know any more, and it learns it again.
    assert_eq!(l.ask("d0", l.docs()), None);
    l.make_ready();
    assert_eq!(l.ask("d1", l.docs()).as_deref(), Some("read:personal"));
    l.part.save();
    let saved: Store = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(saved.profiles.len(), 1);
    assert!(saved.restarted.is_some(), "the note survives the next restart");
}

#[test]
fn the_adviser_answers_in_well_under_a_millisecond() {
    let l = lab("speed");
    l.make_ready();
    let s = l.view("fast", &l.proj);
    l.settle(&s).unwrap();
    let text = |p: PathBuf| p.to_str().unwrap().to_string();
    let action = |kind| Action { app: TOOL.into(), session: "t".into(), cwd: s.cwd.clone(), tool: "t".into(), kind };
    let actions = [
        action(ActionKind::Read { paths: vec![text(l.proj.join("src").join("main.rs")), text(l.home.join("Documents").join("taxes.pdf")), r"..\blog\post.md".into()] }),
        action(ActionKind::Write { paths: vec![text(l.proj.join("src").join("lib.rs"))] }),
        action(ActionKind::Shell { command: "cargo test --workspace".into() }),
        action(ActionKind::Mcp { server: "github".into(), tool: "create_issue".into(), arguments: "{}".into() }),
        action(ActionKind::Delete { paths: vec![text(l.home.join(".config").join("tool").join("old.toml"))] }),
    ];
    let fixed = Assessment::default();
    let started = Instant::now();
    let mut questions = 0;
    for i in 0..10_000 {
        let c = crate::advise::advise(&l.app, &s, &actions[i % actions.len()], &fixed, &never);
        questions += c.advice.iter().filter(|a| a.source == "anomaly").count();
    }
    let each = started.elapsed() / 10_000;
    println!("anomaly adviser: 10,000 answers in {:?}, {each:?} each, {questions} of them a question", started.elapsed());
    assert_eq!(questions, 6_000, "the read in Documents, the connected tool and the delete are unusual");
    assert!(each < Duration::from_micros(250), "{each:?} per answer is too slow for a hook");
}

#[test]
fn an_unusual_action_becomes_a_question_and_nothing_becomes_looser() {
    let l = lab("ask");
    // A new project is quiet: only the fixed rules apply.
    assert_eq!(l.ask("q0", l.docs()), None);
    l.make_ready();

    let s = l.view("q1", &l.proj);
    let root = l.settle(&s).unwrap();
    let (rule, advice) = l.advice(&s, l.docs(), &Assessment::default(), &never);
    let advice = advice.unwrap();
    assert!(rule >= Rule::Ask);
    assert_eq!((advice.source, advice.floor, advice.key.as_str()), ("anomaly", Rule::Ask, "read:personal"));
    assert_eq!(advice.reason, "This is unusual for Claude Code in this project: it does not normally open files in your personal folders (Documents, Desktop, Downloads and the like) when it works here.");
    let evidence = l.app.audit.query(&Filter { category: Some("anomaly".into()), ..Default::default() });
    assert_eq!(advice.evidence_seq, [evidence.iter().find(|e| e.action == "anomaly.ready" && e.details["profile"] == root.id.as_str()).unwrap().seq]);

    // Everyday work stays quiet.
    let text = |p: PathBuf| p.to_str().unwrap().to_string();
    let mcp = || ActionKind::Mcp { server: "github".into(), tool: "create_issue".into(), arguments: "{}".into() };
    let quiet_work = [
        read(&l.proj.join("src").join("main.rs")),
        ActionKind::Read { paths: vec!["README.md".into(), r"docs\guide.md".into()] },
        ActionKind::Write { paths: vec![text(l.proj.join("src").join("new.rs"))] },
        read(&l.home.join(".cargo").join("registry").join("index").join("x")),
        ActionKind::Write { paths: vec![text(l.home.join("AppData").join("Local").join("Temp").join("build.log"))] },
        ActionKind::Shell { command: "npm test".into() },
        ActionKind::Web { url: "https://docs.rs".into() },
        ActionKind::Search { query: "rust mutex".into() },
        ActionKind::Other,
    ];
    for kind in quiet_work {
        assert!(l.advice(&s, kind.clone(), &Assessment::default(), &never).1.is_none(), "{kind:?}");
    }
    // Each kind of unusual thing has its own key.
    assert_eq!(l.ask("q1", ActionKind::Write { paths: vec![text(l.home.join("Documents").join("x.txt"))] }).as_deref(), Some("write:personal"));
    assert_eq!(l.ask("q1", ActionKind::Delete { paths: vec!["old.txt".into()] }).as_deref(), Some("delete:project"));
    assert_eq!(l.ask("q1", mcp()).as_deref(), Some("mcp:github"));

    // Only ever stricter: the answer is never below what the fixed rules said, whatever this part thinks.
    l.settle(&l.view("q2", &l.proj)).unwrap();
    for fixed in [Rule::Allow, Rule::Ask, Rule::Block] {
        for kind in [l.docs(), read(&l.proj.join("a.rs")), mcp(), ActionKind::Shell { command: "dir".into() }, ActionKind::Other] {
            let (rule, _) = l.advice(&l.view("q2", &l.proj), kind, &Assessment { rule: fixed, findings: vec![] }, &never);
            assert!(rule >= fixed, "{fixed:?} became {rule:?}");
        }
    }

    // A yes from the person covers that kind of thing for the session, and nothing else.
    let yes = |source: &str, key: &str| source == "anomaly" && key == "read:personal";
    assert!(l.advice(&s, l.docs(), &Assessment::default(), &yes).1.is_none());
    assert_eq!(l.advice(&s, mcp(), &Assessment::default(), &yes).1.unwrap().key, "mcp:github");

    // Another tool in the same folder has a profile of its own, and it is new there.
    let mut other = l.view("q3", &l.proj);
    other.tool_id = "codex".into();
    assert!(l.ask_as(&other, l.docs(), &Assessment::default()).is_none());
    // Sandbox sessions and ids that are not plain get no opinion.
    let mut sandboxed = l.view("q4", &l.proj);
    sandboxed.origin = Origin::Sandbox;
    assert!(l.advice(&sandboxed, l.docs(), &Assessment::default(), &never).1.is_none());
    for (key, tool) in [("q 5\n", TOOL), ("q6", "Claude Code\u{1b}[31m"), ("", TOOL)] {
        let mut odd = l.view(key, &l.proj);
        odd.tool_id = tool.into();
        assert!(l.advice(&odd, l.docs(), &Assessment::default(), &never).1.is_none());
    }
    assert!(!l.part.st.lock().unwrap().roots.contains_key("q 5\n"));
}

#[test]
fn a_yes_on_two_different_days_makes_it_normal_here() {
    let l = lab("yes");
    l.make_ready();
    let yes_session = |key: &str, day: i64| {
        l.session(key, day, |l, at| {
            assert_eq!(l.ask(key, l.docs()).as_deref(), Some("read:personal"));
            let advice = json!([{ "source": "anomaly", "key": "read:personal" }, { "source": "memory", "key": "write:other" }, { "source": "anomaly", "key": "read:secrets" }]);
            l.check(key, at, json!({ "decided_by": "you", "advice": advice }));
        })
    };
    yes_session("y1", DAY + 2);
    yes_session("y2", DAY + 2);
    assert!(l.ask("y3", l.docs()).is_some(), "twice on one day is one day");
    // A yes in a session that was not clean does not count.
    l.session("y4", DAY + 3, |l, at| {
        l.check("y4", at, json!({ "decided_by": "you", "advice": [{ "source": "anomaly", "key": "read:personal" }] }));
        l.check("y4", at, json!({ "tainted": true }));
    });
    assert!(l.ask("y5", l.docs()).is_some());
    yes_session("y6", DAY + 4);
    assert_eq!(l.ask("y7", l.docs()), None, "allowed on two different days: normal here from now on");

    let p = l.profile().unwrap();
    assert_eq!(p.accepted.normal["read:personal"].by, "answers");
    assert_eq!(p.accepted.normal.len(), 1, "another adviser's key and a key outside the vocabulary change nothing");
    let told = l.app.audit.query(&Filter { category: Some("anomaly".into()), ..Default::default() });
    let told: Vec<_> = told.iter().filter(|e| e.action == "anomaly.normal").collect();
    assert_eq!(told.len(), 1);
    assert_eq!((&told[0].details["by"], &told[0].details["key"], &told[0].details["folder"]), (&json!("answers"), &json!("read:personal"), &json!("shop")));
    // Everything else is still asked about.
    assert_eq!(l.ask("y7", ActionKind::Write { paths: vec![l.home.join("Documents").join("x").to_str().unwrap().into()] }).as_deref(), Some("write:personal"));
}

#[test]
fn what_is_kept_has_limits() {
    let l = lab("caps");
    // More sessions at once than are followed: the quietest are dropped and never taken up again.
    for i in 0..(MAX_OPEN as i64 + 50) {
        l.check(&format!("flood{i}"), DAY * 86_400 + i, json!({}));
    }
    {
        let st = l.part.st.lock().unwrap();
        assert_eq!(st.store.open.len(), MAX_OPEN);
        assert!(st.closed.contains("flood0") && !st.store.open.contains_key("flood0"));
    }
    l.check("flood0", DAY * 86_400 + 500, json!({}));
    assert!(!l.part.st.lock().unwrap().store.open.contains_key("flood0"));

    // More projects than are remembered: the one not used for the longest time goes, and the card says so.
    for i in 0..(MAX_PROFILES as i64 + 1) {
        let dir = l.home.join("code").join(format!("p{i}"));
        std::fs::create_dir_all(&dir).unwrap();
        *l.cwd.borrow_mut() = dir;
        l.session(&format!("proj{i}"), DAY + 1 + i, |_, _| {});
    }
    let first = profile_id(TOOL, &core::norm(l.home.join("code").join("p0").to_str().unwrap(), None).unwrap());
    {
        let st = l.part.st.lock().unwrap();
        assert_eq!((st.store.profiles.len(), st.store.forgotten), (MAX_PROFILES, 1));
        assert!(!st.store.profiles.contains_key(&first));
        assert!(st.store.closed.len() <= MAX_CLOSED);
    }
    let o = l.part.overview(&l.app);
    assert!(o["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("1 that had not been used for the longest time was forgotten")), "{o}");
}

async fn send(r: &Router, method: &str, uri: &str, auth: Option<&str>, body: &str) -> (StatusCode, Value) {
    use tower::ServiceExt;
    let mut b = axum::http::Request::builder().method(method).uri(uri).header("host", "127.0.0.1:7899").header("x-warden", "1");
    if let Some(token) = auth {
        b = b.header("authorization", format!("Bearer {token}"));
    }
    if !body.is_empty() {
        b = b.header("content-type", "application/json");
    }
    let res = r.clone().oneshot(b.body(axum::body::Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn only_the_signed_in_person_changes_what_is_normal() {
    let l = lab("routes");
    let id = l.make_ready();
    let r = crate::api::router(l.app.clone());
    let (user, analyst, hook) = ("1".repeat(64), "2".repeat(64), "9".repeat(64));
    let (user, analyst, hook) = (Some(user.as_str()), Some(analyst.as_str()), Some(hook.as_str()));
    let normal = format!("/api/anomaly/profiles/{id}/normal");
    let personal = r#"{"key":"read:personal"}"#;

    assert_eq!(send(&r, "GET", "/api/anomaly", None, "").await.0, StatusCode::UNAUTHORIZED);
    let (status, o) = send(&r, "GET", "/api/anomaly", user, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((&o["state"], &o["profiles"][0]["id"], &o["profiles"][0]["state"], &o["profiles"][0]["tool_name"], &o["profiles"][0]["folder"]), (&json!("ok"), &json!(id), &json!("ready"), &json!("Claude Code"), &json!("shop")));
    assert!(o["profiles"][0]["can_mark"].as_array().unwrap().iter().any(|k| k["key"] == "read:personal"));

    // The security analyst reads hostile text and the hook program runs next to the AI tool: neither may change anything here.
    for (method, uri, body) in [("POST", normal.clone(), personal), ("DELETE", format!("{normal}/read:personal"), ""), ("POST", format!("/api/anomaly/profiles/{id}/reset"), "{}")] {
        assert_eq!(send(&r, method, &uri, analyst, body).await.0, StatusCode::FORBIDDEN, "analyst {method} {uri}");
        assert_eq!(send(&r, method, &uri, hook, body).await.0, StatusCode::FORBIDDEN, "hook {method} {uri}");
        assert_eq!(send(&r, method, &uri, None, body).await.0, StatusCode::UNAUTHORIZED, "nobody {method} {uri}");
    }
    assert_eq!(l.ask("r1", l.docs()).as_deref(), Some("read:personal"), "nothing changed");

    // What belongs to the fixed rules can never be marked as normal.
    for key in ["read:secrets", "secrets", "system", "upload:other", "self_protect", ""] {
        let (status, o) = send(&r, "POST", &normal, user, &json!({ "key": key }).to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}");
        assert!(o["error"].as_str().unwrap().contains("always checked by the fixed rules"), "{o}");
    }
    assert_eq!(send(&r, "POST", "/api/anomaly/profiles/0000000000/normal", user, personal).await.0, StatusCode::NOT_FOUND);

    // "Normal here", by the person.
    let (status, o) = send(&r, "POST", &normal, user, personal).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(o["profiles"][0]["normal"], json!([{ "key": "read:personal", "plain": "Opening files in your personal folders (Documents, Desktop, Downloads and the like)", "by": "you", "since": core::date_text(now_secs().div_euclid(86_400)), "everywhere": false }]));
    assert_eq!(l.ask("r2", l.docs()), None);
    // Reading a tool's own data is the same in every project, so that answer holds for the tool everywhere.
    let (_, o) = send(&r, "POST", &normal, user, r#"{"key":"read:appdata"}"#).await;
    assert!(o["profiles"][0]["normal"].as_array().unwrap().iter().any(|n| n["key"] == "read:appdata" && n["everywhere"] == true));
    assert_eq!(l.ask("r2", l.appdata()), None);
    let saved: Store = serde_json::from_str(&std::fs::read_to_string(&l.part.file).unwrap()).unwrap();
    assert!(saved.profiles[&id].accepted.normal.contains_key("read:personal") && saved.tools[TOOL].normal.contains_key("read:appdata"), "saved at once");

    // Taking it back, and forgetting the project.
    assert_eq!(send(&r, "DELETE", &format!("{normal}/read:personal"), user, "").await.0, StatusCode::OK);
    assert_eq!(send(&r, "DELETE", &format!("{normal}/read:personal"), user, "").await.0, StatusCode::NOT_FOUND);
    assert_eq!(l.ask("r3", l.docs()).as_deref(), Some("read:personal"));
    let (status, o) = send(&r, "POST", &format!("/api/anomaly/profiles/{id}/reset"), user, "{}").await;
    assert_eq!((status, o["profiles"].as_array().unwrap().len()), (StatusCode::OK, 0));
    assert_eq!(l.ask("r4", l.docs()), None, "a forgotten project is new again");
    let told: Vec<(String, String)> = l.app.audit.query(&Filter { category: Some("anomaly".into()), ..Default::default() }).into_iter().map(|e| (e.action, e.source)).collect();
    for want in [("anomaly.ready", "daemon"), ("anomaly.normal", "user"), ("anomaly.normal_removed", "user"), ("anomaly.reset", "user")] {
        assert!(told.contains(&(want.0.to_string(), want.1.to_string())), "{want:?} in {told:?}");
    }
}

#[tokio::test]
async fn the_learner_follows_the_records_guard_core_writes() {
    let l = lab("follow");
    crate::follow::spawn(&l.app, "anomaly", learn);
    let record = |action: &str, details: Value| {
        l.app.record(Draft::new("guard", action, "guard").details(details));
    };
    // Two sessions as the brief's contract shapes them; the second one had an upload blocked.
    for key in ["k7m2p9x4aa", "k7m2p9x4ab"] {
        record("guard.session", json!({ "session": key, "tool_id": TOOL, "cwd": l.proj, "state": "started" }));
        for _ in 0..12 {
            record("guard.check", json!({ "session": key, "tool_id": TOOL, "cwd": l.proj, "kind": "shell", "categories": [], "rule": "allow", "decided_by": "rule" }));
        }
        if key.ends_with('b') {
            record("guard.check", json!({ "session": key, "tool_id": TOOL, "cwd": l.proj, "kind": "web", "categories": ["upload"], "rule": "block", "decided_by": "rule" }));
        }
        record("guard.session", json!({ "session": key, "tool_id": TOOL, "state": "ended", "checked": 12 }));
    }
    let head = l.app.audit.head().0;
    let limit = Instant::now() + Duration::from_secs(120);
    while l.part.st.lock().unwrap().store.last_seq < head {
        assert!(Instant::now() < limit, "the learner did not catch up");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let p = l.profile().unwrap();
    assert_eq!((p.sessions, p.actions), (1, 12), "the clean session counts, the blocked one teaches nothing");
    assert_eq!(l.part.overview(&l.app)["profiles"][0]["state"], "learning");
}
