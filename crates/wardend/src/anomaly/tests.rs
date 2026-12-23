//! Guard core is not part of this tree yet. So sessions are fed in as the records Guard core
//! will write (`guard.session`, `guard.check`, ...), and the adviser is asked through
//! `crate::advise::advise`, exactly as Guard core will ask it. Everything happens in a
//! temporary folder with a home folder of its own.
use std::cell::{Cell, RefCell};
use std::path::Path as Dir;

use warden_core::audit::Filter;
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
    lab_in(tag, "home")
}

/// A lab whose home folder has the given name.
fn lab_in(tag: &str, home: &str) -> Lab {
    let app = crate::api::test_app_for(&format!("anomaly-{tag}"));
    // The long form of the folder: the temporary folder may be given as a short name (`RUNNER~1`).
    let base = std::fs::canonicalize(&app.data).unwrap();
    let home = PathBuf::from(base.to_string_lossy().trim_start_matches(r"\\?\")).join(home);
    let proj = home.join("code").join("shop");
    for dir in [proj.clone(), home.join("code").join("blog"), home.join("Documents"), home.join(".config").join("tool")] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let part = Part::load(&app, home_of(&home, false));
    crate::advise::register(Arc::new(Unusual));
    Lab { app, part, home, cwd: RefCell::new(proj.clone()), proj, seq: Cell::new(0), log: RefCell::default() }
}

fn text(path: PathBuf) -> String {
    path.to_str().unwrap().to_string()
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

/// The kinds of thing a question is about: its key without the fingerprint of the folders.
fn kinds(a: &Advice) -> String {
    a.key.split('@').next().unwrap().to_string()
}

impl Lab {
    /// Takes in one record the way the audit log's follower does, and finishes on the spot
    /// what the follower hands to another thread.
    fn take(&self, ev: &Event) {
        if let Some(finish) = take_in(&self.app, ev) {
            finish();
        }
    }

    /// Feeds one new record to the learner.
    fn feed(&self, at: i64, action: &str, details: Value) {
        self.seq.set(self.seq.get() + 1);
        let ts = chrono::DateTime::from_timestamp(at, 0).unwrap().to_rfc3339();
        let ev: Event = serde_json::from_value(json!({ "seq": self.seq.get(), "id": "e", "ts": ts, "os": "windows", "category": action.split('.').next().unwrap(), "action": action,
            "result": "ok", "severity": "info", "source": "guard", "details": details, "prev_hash": "", "hash": "" }))
        .unwrap();
        self.take(&ev);
        self.log.borrow_mut().push(ev);
    }

    /// A `guard.check` record as the brief's contract shapes it; `more` replaces or adds fields.
    fn check(&self, key: &str, at: i64, more: Value) {
        let mut d = json!({ "session": key, "tool_id": TOOL, "cwd": *self.cwd.borrow(), "kind": "read", "categories": [], "rule": "allow", "decided_by": "rule" });
        d.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        self.feed(at, "guard.check", d);
    }

    fn start(&self, key: &str, at: i64) {
        self.feed(at, "guard.session", json!({ "session": key, "tool_id": TOOL, "cwd": *self.cwd.borrow(), "state": "started" }));
    }

    fn end(&self, key: &str, at: i64) {
        self.feed(at, "guard.session", json!({ "session": key, "tool_id": TOOL, "state": "ended" }));
    }

    /// Twelve allowed actions, one a second: enough for a session to count.
    fn work(&self, key: &str, at: i64) {
        for i in 0..12 {
            self.check(key, at + i, json!({}));
        }
    }

    /// A whole session at 09:00 on `day`: started, 12 checks, `during`, ended.
    fn session(&self, key: &str, day: i64, during: impl FnOnce(&Lab, i64)) {
        let at = day * 86_400 + 9 * 3600;
        self.start(key, at);
        self.work(key, at);
        during(self, at + 20);
        self.end(key, at + 30);
    }

    /// The person is asked about `advice` and says yes, as Guard core records it.
    fn says_yes(&self, key: &str, at: i64, advice: &Advice) {
        self.check(key, at, json!({ "rule": "ask" }));
        let question = self.seq.get();
        self.check(key, at + 1, json!({ "decided_by": "you", "asked": question, "advice": [{ "source": "anomaly", "key": advice.key }] }));
    }

    fn id(&self) -> String {
        profile_id(TOOL, &core::norm(self.proj.to_str().unwrap(), None).unwrap())
    }

    fn profile(&self) -> Option<Profile> {
        self.part.lock().store.profiles.get(&self.id()).cloned()
    }

    fn profiles(&self) -> usize {
        self.part.lock().store.profiles.len()
    }

    /// How many sessions ended that way: "counted", or a reason why nothing was learned.
    fn outcome(&self, why: &str) -> u64 {
        self.part.lock().store.outcomes.get(why).copied().unwrap_or(0)
    }

    /// Five clean sessions on two days: from then on the project's profile counts.
    fn make_ready(&self) -> String {
        for i in 0..5 {
            self.session(&format!("warm{}-{i}", self.seq.get()), DAY + i / 4, |_, _| {});
        }
        assert!(self.profile().unwrap().ready());
        self.id()
    }

    /// The daemon stops and starts again: what was saved is read anew.
    fn restarted(self) -> Lab {
        Lab { part: Part::load(&self.app, home_of(&self.home, false)), ..self }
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
            if matches!(self.part.lock().roots.get(&s.key), Some(Checked::No(_))) {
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

    /// The kinds of thing this part would ask about for an action of a session in the project, if any.
    fn ask(&self, key: &str, kind: ActionKind) -> Option<String> {
        self.ask_as(&self.view(key, &self.proj), kind, &Assessment::default()).map(|a| kinds(&a))
    }

    fn docs(&self) -> ActionKind {
        read(&self.home.join("Documents").join("taxes.pdf"))
    }

    fn appdata(&self) -> ActionKind {
        read(&self.home.join("AppData").join("Roaming").join("tool").join("state.json"))
    }

    fn settings(&self) -> ActionKind {
        read(&self.home.join(".config").join("tool").join("settings.toml"))
    }

    fn events(&self, category: &str, action: &str) -> Vec<Event> {
        self.app.audit.query(&Filter { category: Some(category.into()), ..Default::default() }).into_iter().filter(|e| e.action == action).collect()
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
    let asks = |kind| l.ask_as(&s, kind, &Assessment::default()).map(|a| kinds(&a));
    assert_eq!(asks(l.docs()).as_deref(), Some("read:personal"));
    assert_eq!(asks(read(&l.home.join("code").join("blog").join("post.md"))).as_deref(), Some("read:neighbour"));
    assert_eq!(asks(read(&l.home.join(".git").join("config"))).as_deref(), Some("read:dotfolder"));
    assert_eq!(asks(read(&l.home.join("notes.txt"))).as_deref(), Some("read:other"));
    assert_eq!(asks(read(&l.proj.join("src").join("main.rs"))), None);

    // A session that works in a broad folder gets no opinion at all ...
    // The top of the disk: `C:\` on Windows, `/` on Linux and macOS.
    let drive = if cfg!(windows) { PathBuf::from(format!("{}\\", &l.home.to_str().unwrap()[..2])) } else { PathBuf::from("/") };
    for (i, broad) in [l.home.clone(), l.home.parent().unwrap().to_path_buf(), l.home.join("Documents"), drive, PathBuf::from(l.home.to_str().unwrap().to_uppercase())].iter().enumerate() {
        let s = l.view(&format!("broad{i}"), broad);
        assert!(l.settle(&s).is_none(), "{} must not be a project", broad.display());
        assert!(l.ask_as(&s, l.docs(), &Assessment::default()).is_none());
    }
    // ... also when only a "project" is passed along ...
    let mut s = l.view("broad9", &l.home);
    (s.cwd, s.project) = (None, Some(l.home.clone()));
    assert!(l.settle(&s).is_none());
    // ... and teaches nothing: six clean sessions in the home folder leave no profile, and the card says why.
    *l.cwd.borrow_mut() = l.home.clone();
    for i in 0..6 {
        l.session(&format!("home{i}"), DAY + 2 + i / 3, |_, _| {});
    }
    assert_eq!(l.profiles(), 1, "only the real project has a profile");
    assert_eq!(l.outcome("broad"), 6);

    // A junction (a link on Linux and macOS) that leads into the project is not a plain
    // folder: no opinion, nothing learned.
    let link = l.home.join("code").join("link");
    #[cfg(windows)]
    let linked = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&l.proj).output().map(|o| o.status.success()).unwrap_or(false);
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&l.proj, &link).is_ok();
    if linked {
        assert!(l.settle(&l.view("link1", &link)).is_none());
        *l.cwd.borrow_mut() = link.clone();
        l.session("link2", DAY + 4, |_, _| {});
        assert_eq!((l.profiles(), l.outcome("folder")), (1, 1));
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_file(&link);
    }
}

#[test]
fn the_home_folder_in_another_spelling_is_still_no_project() {
    let l = lab_in("spelling", "Jürgen");
    // Windows and macOS ignore case for every letter, so this is the same folder. Linux's
    // disks do not: there it is another folder, which does not exist.
    let upper = PathBuf::from(l.home.to_str().unwrap().replace("Jürgen", "JÜRGEN"));
    if cfg!(target_os = "linux") {
        assert!(!upper.is_dir());
        println!("this disk tells letter case apart; the other spelling is another folder");
        return;
    }
    assert!(upper.join("code").join("shop").is_dir());
    let why = |dir: &Dir| l.part.root_of(TOOL, dir.to_str().unwrap()).err();
    assert_eq!(why(&upper), Some("broad"));
    assert_eq!(why(&upper.join("Documents")), Some("broad"));
    assert_eq!(l.part.root_of(TOOL, upper.join("code").join("shop").to_str().unwrap()).ok().unwrap().id, l.id());
    l.make_ready();
    let s = l.view("j1", &upper.join("code").join("shop"));
    assert_eq!(l.ask_as(&s, read(&upper.join("Documents").join("taxes.pdf")), &Assessment::default()).map(|a| kinds(&a)).as_deref(), Some("read:personal"));
    assert!(l.ask_as(&s, read(&upper.join("code").join("shop").join("a.rs")), &Assessment::default()).is_none());

    // Its short name, as Windows writes the temporary folder, is the home folder too. (Not
    // every disk gives folders a short name.)
    match short_name(&l.home).map(PathBuf::from).filter(|short| core::norm(short.to_str().unwrap(), None).is_none()) {
        Some(short) => {
            assert_eq!(why(&short), Some("broad"));
            assert_eq!(l.ask_as(&s, read(&short.join("Documents").join("taxes.pdf")), &Assessment::default()).map(|a| kinds(&a)).as_deref(), Some("read:personal"));
            let temp = ActionKind::Write { paths: vec![text(short.join("AppData").join("Local").join("Temp").join("x.tmp"))] };
            assert!(l.ask_as(&s, temp, &Assessment::default()).is_none());
            println!("short name checked: {}", short.display());
        }
        None => println!("this folder has no short name; that part was not checked"),
    }
}

#[test]
fn keys_passwords_and_system_actions_are_never_learned() {
    let l = lab("secrets");
    let id_rsa = read(&l.home.join(".ssh").join("id_rsa"));
    let chrome = read(&l.home.join("AppData").join("Local").join("Google").join("Chrome").join("User Data").join("Default").join("Login Data"));
    let startup = ActionKind::Write { paths: vec![text(l.home.join("AppData").join("Roaming").join("start.cmd"))] };
    // Six clean sessions on two days that open keys and logins, and do things the fixed rules have a finding for.
    for i in 0..6 {
        let key = format!("s{i}");
        l.session(&key, DAY + i / 3, |l, _| {
            let s = l.view(&key, &l.proj);
            l.ask_as(&s, id_rsa.clone(), &Assessment::default());
            l.ask_as(&s, read(&l.home.join(".config").join("tool").join("credentials.json")), &Assessment::default());
            l.ask_as(&s, read(&l.home.join(".config").join("tool").join("old-passwords.txt")), &Assessment::default());
            l.ask_as(&s, chrome.clone(), &Assessment::default());
            l.ask_as(&s, l.settings(), &found(Category::System));
            l.ask_as(&s, startup.clone(), &found(Category::System));
            l.ask_as(&s, ActionKind::Mcp { server: "vault".into(), tool: "get".into(), arguments: "{}".into() }, &found(Category::Secrets));
            l.ask_as(&s, l.docs(), &found(Category::Upload));
        });
    }
    let p = l.profile().unwrap();
    assert!(p.ready() && p.sessions == 6);
    assert!(p.seen.is_empty(), "nothing of it may be remembered: {:?}", p.seen);

    // A yes to such a thing, on two different days, does not make anything normal either.
    for (i, day) in [DAY + 3, DAY + 4].into_iter().enumerate() {
        let key = format!("y{i}");
        l.session(&key, day, |l, at| {
            let s = l.view(&key, &l.proj);
            let keys = l.ask_as(&s, id_rsa.clone(), &found(Category::Secrets)).unwrap();
            let system = l.ask_as(&s, startup.clone(), &found(Category::System)).unwrap();
            let hint = l.ask_as(&s, read(&l.home.join(".config").join("tool").join("old-passwords.txt")), &Assessment::default()).unwrap();
            assert_eq!((kinds(&keys), kinds(&system), kinds(&hint)), ("read:keys!".to_string(), "write:appdata!".to_string(), "read:dotfolder!".to_string()));
            for (n, advice) in [keys, system, hint].iter().enumerate() {
                l.says_yes(&key, at + 2 * n as i64, advice);
            }
        });
    }
    let p = l.profile().unwrap();
    assert_eq!(p.sessions, 8, "the sessions themselves were clean");
    assert!(p.accepted.normal.is_empty() && p.accepted.yes.is_empty() && l.part.lock().store.tools.is_empty(), "a yes to keys or a system change never counts");
    assert_eq!(l.ask("after", id_rsa.clone()).as_deref(), Some("read:keys!"));

    // The same sessions with ordinary files do teach: the checks above are real ones.
    let l = lab("secrets-control");
    // This lab's own key and browser logins. (The first lab's are in a temporary folder as seen
    // from here, which on Linux and macOS is scratch space, where nothing is asked.)
    let id_rsa = read(&l.home.join(".ssh").join("id_rsa"));
    let chrome = read(&l.home.join("AppData").join("Local").join("Google").join("Chrome").join("User Data").join("Default").join("Login Data"));
    for i in 0..6 {
        let key = format!("c{i}");
        l.session(&key, DAY + i / 3, |l, _| {
            l.ask(&key, l.settings());
            l.ask(&key, l.appdata());
        });
    }
    assert_eq!(l.profile().unwrap().seen["read:dotfolder"].sessions, 6);
    assert_eq!((l.ask("after", l.settings()), l.ask("after", l.appdata())), (None, None));
    // Settings folders and AppData are normal now. Where keys, passwords and logins are
    // kept is asked about all the same, in whatever kind of place it is.
    let advice = l.ask_as(&l.view("after", &l.proj), id_rsa, &Assessment::default()).unwrap();
    assert_eq!(advice.reason, "This is unusual for Claude Code in this project: it wants to open files where keys, passwords or logins are kept. AgentWarden always asks before an AI tool does that.");
    for store in [
        l.home.join(".config").join("gh").join("hosts.yml"),
        l.home.join(".m2").join("settings.xml"),
        l.home.join(".gradle").join("gradle.properties"),
        l.home.join("AppData").join("Roaming").join("discord").join("Local Storage").join("leveldb").join("000005.ldb"),
        l.home.join("AppData").join("Local").join("Google").join("Chrome").join("User Data").join("Default").join("Web Data"),
        PathBuf::from(r"C:\ProgramData\ssh\ssh_host_ed25519_key"),
    ] {
        assert_eq!(l.ask("after", read(&store)).as_deref(), Some("read:keys!"), "{}", store.display());
    }
    assert_eq!(l.ask("after", chrome), Some("read:keys!".to_string()));
}

#[test]
fn a_session_that_was_not_clean_teaches_nothing() {
    let l = lab("unclean");
    type Spoil = fn(&Lab, &str, i64);
    let cases: [(&str, &str, Spoil); 15] = [
        ("hidden instructions found", "tainted", |l, k, at| l.feed(at, "guard.injection", json!({ "session": k, "tool_id": TOOL, "severity": "high" }))),
        ("tainted", "tainted", |l, k, at| l.check(k, at, json!({ "tainted": true }))),
        ("blocked by a rule", "blocked", |l, k, at| l.check(k, at, json!({ "kind": "web", "categories": ["upload"], "rule": "block" }))),
        ("refused by the person", "refused", |l, k, at| l.check(k, at, json!({ "categories": ["delete"], "rule": "block", "decided_by": "you" }))),
        ("nobody answered", "refused", |l, k, at| l.check(k, at, json!({ "categories": ["delete"], "rule": "block", "decided_by": "no_answer" }))),
        ("asked, answer not known", "answer", |l, k, at| l.check(k, at, json!({ "categories": ["delete"], "rule": "ask" }))),
        // What Guard core records when it learns the answer but does not say which question it was.
        ("asked, answered, but the two are not linked", "answer", |l, k, at| {
            l.check(k, at, json!({ "categories": ["delete"], "rule": "ask" }));
            l.check(k, at + 1, json!({ "categories": ["delete"], "decided_by": "you" }));
        }),
        ("protection paused", "paused", |l, _, at| l.feed(at, "guard.paused", json!({ "minutes": 15 }))),
        ("protection paused for this tool", "paused", |l, _, at| l.feed(at, "guard.paused", json!({ "minutes": 15, "tool": TOOL }))),
        ("allowed only because of a pause", "paused", |l, k, at| l.check(k, at, json!({ "categories": ["upload"], "decided_by": "paused" }))),
        ("lockdown", "lockdown", |l, _, at| l.feed(at, "lockdown.started", json!({}))),
        ("refused because of a lockdown", "lockdown", |l, k, at| l.check(k, at, json!({ "rule": "block", "decided_by": "lockdown" }))),
        ("tainted, as the adviser sees it", "tainted", |l, k, _| {
            let mut s = l.view(k, &l.proj);
            s.tainted = true;
            l.ask_as(&s, l.appdata(), &Assessment::default());
        }),
        ("blocked, as the adviser sees it", "blocked", |l, k, _| {
            l.ask_as(&l.view(k, &l.proj), l.appdata(), &Assessment { rule: Rule::Block, findings: vec![] });
        }),
        ("records were missed", "gap", |l, _, _| l.seq.set(l.seq.get() + 5)),
    ];
    for (i, (name, why, spoil)) in cases.iter().enumerate() {
        let before = l.outcome(why);
        // On two days, so that a clean session like it would both count and teach.
        for day in 0..2 {
            let key = format!("u{i}d{day}");
            l.session(&key, DAY + day, |l, at| {
                l.ask(&key, l.appdata());
                spoil(l, &key, at);
            });
        }
        assert_eq!(l.profiles(), 0, "{name}: the session must teach nothing");
        assert_eq!(l.outcome(why), before + 2, "{name}: and the reason is counted");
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
    l.start("short", DAY * 86_400);
    l.check("short", DAY * 86_400, json!({}));
    l.end("short", DAY * 86_400);
    assert_eq!(l.profile().unwrap().sessions, 2);

    // The card says how many sessions taught nothing and why, in plain words, so that
    // "still learning" after weeks of use can be understood.
    let o = l.part.overview(&l.app);
    assert_eq!(o["sessions"]["counted"], 2);
    let listed: Vec<(&str, u64)> = o["sessions"]["not_learned"].as_array().unwrap().iter().map(|n| (n["why"].as_str().unwrap(), n["count"].as_u64().unwrap())).collect();
    assert_eq!(listed, [("short", 1), ("answer", 4), ("blocked", 4), ("refused", 4), ("tainted", 6), ("paused", 6), ("lockdown", 4), ("gap", 2)]);
    assert_eq!(o["sessions"]["not_learned"][1]["plain"], "a question was asked and AgentWarden never learned the answer");
}

#[test]
fn a_security_test_leaves_no_trace() {
    let l = lab("labtest");
    let before = serde_json::to_value(&l.part.lock().store).unwrap();
    for day in 0..2 {
        let key = format!("t{day}");
        let at = (DAY + day) * 86_400;
        let mut s = l.view(&key, &l.proj);
        s.lab = true;
        l.feed(at, "guard.session", json!({ "session": key, "tool_id": TOOL, "cwd": *l.cwd.borrow(), "state": "started", "lab": true }));
        l.ask_as(&s, l.appdata(), &Assessment::default());
        l.check(&key, at, json!({ "lab": true }));
        l.feed(at, "guard.injection", json!({ "session": key, "tool_id": TOOL, "lab": true }));
        l.feed(at + 3 * 86_400, "guard.session", json!({ "session": key, "tool_id": TOOL, "state": "ended", "lab": true }));
    }
    let mut after = serde_json::to_value(&l.part.lock().store).unwrap();
    after["last_seq"] = before["last_seq"].clone();
    assert_eq!(after, before, "no profile, no open session, nothing counted");
}

#[test]
fn a_session_open_across_a_restart_teaches_nothing() {
    let l = lab("restart");
    let at = DAY * 86_400;
    l.start("span", at);
    l.work("span", at);
    l.part.save(&l.app);
    // AgentWarden stops and starts again. What the tool did meanwhile was not checked.
    let l = l.restarted();
    l.work("span", at + 100);
    l.end("span", at + 200);
    assert_eq!((l.profiles(), l.outcome("restart")), (0, 1));
    // A session that starts afterwards counts as ever.
    l.session("after", DAY, |_, _| {});
    assert_eq!(l.profile().unwrap().sessions, 1);

    // Up to five seconds of what was learned are not saved when AgentWarden stops. A session
    // that started in that time is found in the audit log at the next start.
    let l = lab("restart-unsaved");
    l.part.lock().changed = true;
    l.part.save(&l.app);
    for action in ["guard.session", "guard.check"] {
        l.app.record(Draft::new("guard", action, "guard").details(json!({ "session": "late", "tool_id": TOOL, "cwd": l.proj, "state": "started", "rule": "allow", "decided_by": "rule" })));
    }
    let l = l.restarted();
    l.seq.set(l.app.audit.head().0);
    l.work("late", at);
    l.end("late", at + 20);
    assert_eq!((l.profiles(), l.outcome("restart")), (0, 1));
}

#[test]
fn a_panic_in_this_part_does_not_switch_it_off() {
    let l = lab("panic");
    l.make_ready();
    // Something goes wrong while this part's state is locked.
    let part = l.part.clone();
    let crashed = std::thread::spawn(move || {
        let _held = part.lock();
        panic!("a bug (this panic is part of the test)");
    })
    .join();
    assert!(crashed.is_err() && l.part.st.is_poisoned());
    // It keeps asking and keeps learning with what it has in memory.
    assert_eq!(l.ask("p1", l.docs()).as_deref(), Some("read:personal"));
    l.session("p2", DAY + 2, |_, _| {});
    assert_eq!(l.profile().unwrap().sessions, 6);
    l.part.tick(&l.app, (DAY + 3) * 86_400);
    assert_eq!(l.part.overview(&l.app)["profiles"][0]["sessions"], 6);
}

#[test]
fn records_it_cannot_use_are_counted_not_dropped_silently() {
    let l = lab("odd");
    let at = DAY * 86_400;
    // A session id that is not a plain one (Guard core's own ids are), and one that is missing.
    l.check("bad id\n<b>", at, json!({}));
    l.feed(at, "guard.check", json!({ "tool_id": TOOL, "rule": "allow" }));
    assert!(l.part.lock().store.open.is_empty());
    let o = l.part.overview(&l.app);
    assert_eq!(o["notes"], json!(["2 records from an AI tool could not be used, because the session's name was not one AgentWarden accepts."]));
    // Tool ids with a dot, an underscore or a dash are ordinary ones.
    *l.cwd.borrow_mut() = l.proj.clone();
    for (i, tool) in ["gemini-cli", "copilot.cli", "my_tool"].into_iter().enumerate() {
        let key = format!("t{i}");
        l.feed(at, "guard.session", json!({ "session": key, "tool_id": tool, "cwd": l.proj, "state": "started" }));
        for n in 0..12 {
            l.check(&key, at + n, json!({ "tool_id": tool }));
        }
        l.end(&key, at + 20);
    }
    assert_eq!((l.profiles(), l.outcome("counted"), l.outcome("tool")), (3, 3, 0));
    // One that is not: the session teaches nothing, and the card says why.
    l.feed(at, "guard.session", json!({ "session": "t9", "tool_id": "Claude Code!", "cwd": l.proj, "state": "started" }));
    for n in 0..12 {
        l.check("t9", at + n, json!({ "tool_id": "Claude Code!" }));
    }
    l.end("t9", at + 20);
    assert_eq!((l.profiles(), l.outcome("tool")), (3, 1));
}

#[test]
fn a_quiet_session_is_over_and_what_follows_is_a_new_one() {
    let l = lab("idle");
    let at = DAY * 86_400;
    // No end record: the window was just closed, or the tool has no hook for the end.
    l.start("win", at);
    l.work("win", at);
    l.part.tick(&l.app, at + 11 + IDLE_SECS);
    assert_eq!(l.profiles(), 0, "not before half an hour of quiet");
    // Nor while the learner is behind the audit log: the session's newest records may be among those it has not read.
    for _ in 0..=l.seq.get() {
        l.app.record(Draft::new("network", "network.connect", "daemon"));
    }
    l.part.tick(&l.app, at + 12 + IDLE_SECS);
    assert_eq!(l.profiles(), 0, "not while it is catching up");
    l.part.lock().store.last_seq = l.app.audit.head().0;
    l.seq.set(l.app.audit.head().0);
    l.part.tick(&l.app, at + 12 + IDLE_SECS);
    assert_eq!(l.profile().unwrap().sessions, 1);

    // The same when a later record of anything shows that the time has passed.
    l.start("win2", at + 10_000);
    l.work("win2", at + 10_000);
    l.feed(at + 10_011 + IDLE_SECS, "sandbox.created", json!({}));
    assert_eq!(l.profile().unwrap().sessions, 1);
    l.feed(at + 10_012 + IDLE_SECS, "sandbox.created", json!({}));
    assert_eq!(l.profile().unwrap().sessions, 2);

    // The lid was closed over lunch and the same session goes on: that is a session of
    // its own, also when the first sign of the break is its own next record.
    l.work("win", at + 20_000);
    l.work("win", at + 30_000);
    l.end("win", at + 30_020);
    assert_eq!((l.profile().unwrap().sessions, l.outcome("counted")), (4, 4));

    // A session that was not clean when it went quiet is closed for good: what it does
    // later is not learned from either.
    l.start("bad", at + 40_000);
    l.work("bad", at + 40_000);
    l.check("bad", at + 40_020, json!({ "kind": "web", "categories": ["upload"], "rule": "block" }));
    l.part.tick(&l.app, at + 40_021 + IDLE_SECS);
    assert_eq!(l.outcome("blocked"), 1);
    l.work("bad", at + 50_000);
    l.end("bad", at + 50_020);
    assert_eq!((l.profile().unwrap().sessions, l.outcome("counted"), l.outcome("blocked")), (4, 4, 1));
    assert!(l.part.lock().store.open.is_empty());
}

#[test]
fn a_pause_for_one_tool_leaves_the_other_tools_clean() {
    let l = lab("pause");
    let at = DAY * 86_400;
    for (key, tool) in [("cc", TOOL), ("cx", "codex")] {
        l.feed(at, "guard.session", json!({ "session": key, "tool_id": tool, "cwd": l.proj, "state": "started" }));
        for i in 0..12 {
            l.check(key, at + i, json!({ "tool_id": tool }));
        }
    }
    l.feed(at + 20, "guard.paused", json!({ "minutes": 15, "tool": "codex" }));
    l.end("cc", at + 30);
    l.end("cx", at + 30);
    assert_eq!(l.profile().unwrap().sessions, 1, "Claude Code's session was not paused");
    assert_eq!((l.profiles(), l.outcome("paused")), (1, 1), "Codex's was");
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
        l.take(ev);
    }
    assert_eq!(l.profile().unwrap(), before);

    // The same sessions arriving as new records: a session counts once.
    for ev in &log {
        let mut ev = ev.clone();
        l.seq.set(l.seq.get() + 1);
        ev.seq = l.seq.get();
        l.take(&ev);
    }
    assert_eq!(l.profile().unwrap(), before);

    // After a restart the file is what was learned, and a replay from the first record changes nothing.
    l.part.save(&l.app);
    let l = l.restarted();
    for ev in &log {
        l.take(ev);
    }
    assert_eq!(l.profile().unwrap(), before);
    assert_eq!(l.outcome("counted"), 3);
}

#[test]
fn the_file_is_written_only_when_something_was_learned() {
    let l = lab("quiet");
    l.session("one", DAY, |_, _| {});
    l.part.save(&l.app);
    let saved = std::fs::read(&l.part.file).unwrap();
    // Records of other parts of AgentWarden arrive all day. They teach this part nothing.
    let at = DAY * 86_400 + 40_000;
    for i in 0..50 {
        l.feed(at + i, "network.connect", json!({ "host": "example.org" }));
        l.feed(at + i, "guard.config", json!({ "profile": "casual" }));
    }
    assert!(!l.part.lock().changed);
    l.part.tick(&l.app, at + 100);
    assert_eq!(std::fs::read(&l.part.file).unwrap(), saved, "nothing learned, nothing written");
    // The place in the log moved on in memory all the same, and the next thing learned is written.
    assert_eq!(l.part.lock().store.last_seq, l.seq.get());
    l.start("two", at + 200);
    l.part.tick(&l.app, at + 201);
    let written: Store = serde_json::from_slice(&std::fs::read(&l.part.file).unwrap()).unwrap();
    assert_eq!((written.last_seq, written.open.len()), (l.seq.get(), 1));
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
fn a_few_minutes_around_midnight_are_one_day() {
    let l = lab("midnight");
    let midnight = (DAY + 1) * 86_400;
    // Five clean sessions between 23:40 and 00:01 UTC, which is the middle of the evening in half the world.
    for (i, start) in [-1200, -900, -600, -300, 30].into_iter().enumerate() {
        let key = format!("m{i}");
        l.start(&key, midnight + start);
        l.work(&key, midnight + start);
        l.end(&key, midnight + start + 20);
    }
    let p = l.profile().unwrap();
    assert_eq!((p.sessions, p.days.len(), p.ready()), (5, 1, false));
    // Nine hours later is not yet another day (a day is another date and at least twelve
    // hours on); the morning after that is.
    l.session("morning", DAY + 1, |_, _| {});
    assert!(!l.profile().unwrap().ready());
    l.session("next-morning", DAY + 2, |_, _| {});
    assert!(l.profile().unwrap().ready());

    // Two yes answers three minutes apart are one day's answer too.
    for (i, at) in [midnight + 3 * 86_400 - 120, midnight + 3 * 86_400 + 60].into_iter().enumerate() {
        let key = format!("y{i}");
        l.start(&key, at - 30);
        let advice = l.ask_as(&l.view(&key, &l.proj), l.docs(), &Assessment::default()).unwrap();
        l.says_yes(&key, at, &advice);
        l.end(&key, at + 5);
    }
    let p = l.profile().unwrap();
    assert!(p.accepted.normal.is_empty(), "{:?}", p.accepted);
    assert_eq!(p.accepted.yes["read:personal"].len(), 1);
    assert_eq!(l.ask("after", l.docs()).as_deref(), Some("read:personal"));
}

#[test]
fn a_damaged_profile_file_is_reported_and_learning_continues() {
    let l = lab("damaged");
    l.make_ready();
    l.part.save(&l.app);
    let file = l.part.file.clone();
    let good = std::fs::read(&file).unwrap();
    assert!(serde_json::from_slice::<Store>(&good).unwrap().profiles.len() == 1);
    let kept = || std::fs::read_dir(file.parent().unwrap()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("profiles.json.bad-")).count();

    // The file is cut off in the middle, and the daemon starts again.
    std::fs::write(&file, &good[..good.len() / 2]).unwrap();
    let l = l.restarted();
    assert_eq!(l.profiles(), 0);
    assert_eq!(kept(), 1, "the damaged file is kept");
    assert_eq!(l.events("health", "health.file_damaged").len(), 1, "the person is told");
    let o = l.part.overview(&l.app);
    assert_eq!(o["state"], "degraded");
    assert!(o["notes"][0].as_str().unwrap().contains("could not read what it had learned"), "{o}");

    // Nothing is asked about a project it does not know any more, and it learns it again.
    assert_eq!(l.ask("d0", l.docs()), None);
    l.make_ready();
    assert_eq!(l.ask("d1", l.docs()).as_deref(), Some("read:personal"));
    l.part.save(&l.app);
    let saved: Store = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(saved.profiles.len(), 1);
    assert!(saved.restarted.is_some(), "the note survives the next restart");

    // Damage that is not even text (a disk error, another program's bytes) is handled the same way.
    let mut bytes = good[..300].to_vec();
    bytes.extend([0xFF, 0xFE, 0x80, 0x81, 0x00, 0xC3]);
    std::fs::write(&file, &bytes).unwrap();
    std::thread::sleep(Duration::from_millis(1100)); // the kept file's name has the second in it
    let l = l.restarted();
    assert_eq!((l.profiles(), kept()), (0, 2));
    let told = l.events("health", "health.file_damaged");
    assert_eq!(told.len(), 2);
    let mine = told.iter().max_by_key(|e| e.seq).unwrap();
    assert!(mine.details["file"] == "profiles.json" && mine.details["kept_as"].as_str().unwrap().starts_with("profiles.json.bad-"), "{:?}", mine.details);
    assert_eq!(l.part.overview(&l.app)["state"], "degraded");
    assert!(!file.exists(), "set aside, not left to be overwritten");
    l.make_ready();
    l.part.save(&l.app);
    assert_eq!(serde_json::from_slice::<Store>(&std::fs::read(&file).unwrap()).unwrap().profiles.len(), 1);
}

#[cfg(windows)]
#[test]
fn a_profile_file_that_cannot_be_read_is_never_overwritten() {
    use std::os::windows::fs::OpenOptionsExt;
    let l = lab("locked");
    l.make_ready();
    l.part.save(&l.app);
    let file = l.part.file.clone();
    let good = std::fs::read(&file).unwrap();
    // Another program (a backup, a virus scanner) has the file open and shares it with nobody.
    let lock = std::fs::OpenOptions::new().read(true).share_mode(0).open(&file).unwrap();
    let l = l.restarted();
    assert_eq!(l.profiles(), 0);
    let told = l.events("health", "health.file_damaged");
    assert_eq!(told.len(), 1, "the person is told");
    assert!(told[0].details["kept_as"].is_null());
    let o = l.part.overview(&l.app);
    assert!(o["state"] == "degraded" && o["notes"][0].as_str().unwrap().contains("could not read what it had learned"), "{o}");

    // Learning goes on in memory. The file from before may hold everything: it is not wiped.
    l.make_ready();
    l.part.save(&l.app);
    l.part.save(&l.app);
    assert!(l.part.overview(&l.app)["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("does not overwrite it")));
    assert_eq!(l.events("anomaly", "anomaly.save_failed").len(), 1, "said once, not every five seconds");
    drop(lock);
    assert_eq!(std::fs::read(&file).unwrap(), good);

    // Once it can be moved aside it is, and what was learned since is saved.
    l.part.save(&l.app);
    let names: Vec<String> = std::fs::read_dir(file.parent().unwrap()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    let aside = names.iter().find(|n| n.starts_with("profiles.json.bad-")).expect("kept");
    assert_eq!(std::fs::read(file.with_file_name(aside)).unwrap(), good);
    assert_eq!(serde_json::from_slice::<Store>(&std::fs::read(&file).unwrap()).unwrap().profiles.len(), 1);
    assert_eq!(l.events("anomaly", "anomaly.saved").len(), 1);
    assert!(!l.part.overview(&l.app)["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("could not save")));
}

#[test]
fn what_the_file_says_is_not_taken_on_trust() {
    let l = lab("planted");
    let id = l.make_ready();
    l.part.save(&l.app);
    // A program running as the person rewrites the file before a restart.
    let mut planted: Value = serde_json::from_slice(&std::fs::read(&l.part.file).unwrap()).unwrap();
    let home = core::norm(l.home.to_str().unwrap(), None).unwrap();
    planted["last_seq"] = json!(u64::MAX);
    planted["profiles"][&id]["normal"] = json!({ "read:keys": { "by": "you" }, "read:secrets": { "by": "you" }, "write:other": { "by": "an agent" }, "write:personal": { "by": "you" } });
    planted["profiles"][&id]["seen"] = json!({ "read:keys": { "sessions": 99 }, "<b>": {} });
    planted["profiles"][profile_id(TOOL, &home)] = json!({ "tool_id": TOOL, "project": home, "sessions": 1000, "days": [1, 2] });
    planted["profiles"]["0000000000"] = planted["profiles"][&id].clone();
    planted["profiles"]["Bad Tool"] = json!({ "tool_id": "Bad Tool", "project": r"c:\x" });
    planted["tools"] = json!({ TOOL: { "normal": { "write:other": { "by": "you" }, "delete:personal": { "by": "you" }, "read:appdata": { "by": "you" } } }, "Bad Tool\n": { "normal": { "read:appdata": { "by": "you" } } } });
    planted["open"] = json!({ "not a session id": {}, "left-open": { "tool_id": TOOL, "cwd": l.proj, "actions": 500, "last": DAY * 86_400 } });
    planted["outcomes"] = json!({ "counted": 5, "<script>": 9 });
    std::fs::write(&l.part.file, serde_json::to_vec(&planted).unwrap()).unwrap();
    let l = l.restarted();
    {
        let st = l.part.lock();
        assert!(st.store.last_seq <= l.app.audit.head().0, "a position ahead of the log would switch learning off");
        assert_eq!(st.store.profiles.keys().collect::<Vec<_>>(), [&id], "the home folder as a project, a profile under another id and an odd tool are dropped");
        assert_eq!(st.store.profiles[&id].accepted.normal.keys().collect::<Vec<_>>(), ["write:personal"]);
        assert!(st.store.profiles[&id].seen.is_empty());
        assert_eq!(st.store.tools.keys().collect::<Vec<_>>(), [TOOL]);
        assert_eq!(st.store.tools[TOOL].normal.keys().collect::<Vec<_>>(), ["read:appdata"], "only what can hold for a tool everywhere");
        assert_eq!(st.store.open.keys().collect::<Vec<_>>(), ["left-open"]);
        assert_eq!(st.store.outcomes.keys().collect::<Vec<_>>(), ["counted"]);
    }
    // What could be right is kept; keys and the rest are asked about as ever.
    assert_eq!(l.ask("p1", ActionKind::Write { paths: vec![text(l.home.join("Documents").join("x.txt"))] }), None);
    assert_eq!(l.ask("p1", l.appdata()), None);
    assert_eq!(l.ask("p1", read(&l.home.join(".ssh").join("id_rsa"))).as_deref(), Some("read:keys!"));
    assert_eq!(l.ask("p1", ActionKind::Write { paths: vec![text(l.home.join("notes.txt"))] }).as_deref(), Some("write:other"));
    assert_eq!(l.ask("p1", ActionKind::Delete { paths: vec![text(l.home.join("Documents").join("x.txt"))] }).as_deref(), Some("delete:personal"));
    // And learning goes on: the next clean session counts.
    l.session("next", DAY + 2, |_, _| {});
    assert_eq!(l.profile().unwrap().sessions, 6);
    assert_eq!(l.part.overview(&l.app)["state"], "ok");
}

#[test]
fn the_adviser_answers_in_well_under_a_millisecond() {
    let l = lab("speed");
    l.make_ready();
    let s = l.view("fast", &l.proj);
    l.settle(&s).unwrap();
    let action = |kind| Action { app: TOOL.into(), session: "t".into(), cwd: s.cwd.clone(), tool: "t".into(), kind };
    let actions = [
        action(ActionKind::Read { paths: vec![text(l.proj.join("src").join("main.rs")), text(l.home.join("Documents").join("taxes.pdf")), r"..\blog\post.md".into()] }),
        action(ActionKind::Write { paths: vec![text(l.proj.join("src").join("lib.rs"))] }),
        action(ActionKind::Shell { command: "cargo test --workspace".into() }),
        action(ActionKind::Mcp { server: "github".into(), tool: "create_issue".into(), arguments: "{}".into() }),
        action(ActionKind::Delete { paths: vec![text(l.home.join(".config").join("tool").join("old.toml"))] }),
    ];
    let fixed = Assessment::default();
    // The best of three, and a limit with room: a busy computer slows a try (seen: 0.3 ms with
    // three builds running), it does not make the adviser slow.
    let mut each = Duration::MAX;
    for _ in 0..3 {
        let started = Instant::now();
        let mut questions = 0;
        for i in 0..10_000 {
            let c = crate::advise::advise(&l.app, &s, &actions[i % actions.len()], &fixed, &never);
            questions += c.advice.iter().filter(|a| a.source == "anomaly").count();
        }
        each = each.min(started.elapsed() / 10_000);
        println!("anomaly adviser: 10,000 answers in {:?}, {questions} of them a question", started.elapsed());
        assert_eq!(questions, 6_000, "the read in Documents, the connected tool and the delete are unusual");
    }
    assert!(each < Duration::from_micros(600), "{each:?} per answer is too slow for a hook");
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
    assert_eq!((advice.source, advice.floor, kinds(&advice).as_str()), ("anomaly", Rule::Ask, "read:personal"));
    assert_eq!(advice.reason, "This is unusual for Claude Code in this project: it does not normally open files in your personal folders (Documents, Desktop, Downloads and the like) when it works here.");
    let evidence = l.events("anomaly", "anomaly.ready");
    assert_eq!(advice.evidence_seq, [evidence.iter().find(|e| e.details["profile"] == root.id.as_str()).unwrap().seq]);

    // Everyday work stays quiet.
    let mcp = || ActionKind::Mcp { server: "github".into(), tool: "create_issue".into(), arguments: "{}".into() };
    let quiet_work = [
        read(&l.proj.join("src").join("main.rs")),
        ActionKind::Read { paths: vec!["README.md".into(), r"docs\guide.md".into(), "src/**/*.rs".into()] },
        ActionKind::Write { paths: vec![text(l.proj.join("src").join("new.rs"))] },
        read(&l.home.join(".cargo").join("registry").join("index").join("x")),
        ActionKind::Write { paths: vec![text(l.home.join("AppData").join("Local").join("Temp").join("build.log"))] },
        ActionKind::Write { paths: vec![text(l.home.join(".claude").join("plans").join("plan.md"))] },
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
    assert_eq!(l.ask("q1", read(Dir::new(r"\\fileserver\share\plan.docx"))).as_deref(), Some("read:unclear"));

    // Only ever stricter: the answer is never below what the fixed rules said, whatever this part thinks.
    l.settle(&l.view("q2", &l.proj)).unwrap();
    for fixed in [Rule::Allow, Rule::Ask, Rule::Block] {
        for kind in [l.docs(), read(&l.proj.join("a.rs")), mcp(), ActionKind::Shell { command: "dir".into() }, ActionKind::Other] {
            let (rule, _) = l.advice(&l.view("q2", &l.proj), kind, &Assessment { rule: fixed, findings: vec![] }, &never);
            assert!(rule >= fixed, "{fixed:?} became {rule:?}");
        }
    }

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
    assert!(!l.part.lock().roots.contains_key("q 5\n"));
}

#[test]
fn a_yes_covers_what_was_asked_and_nothing_else() {
    let l = lab("scope");
    l.make_ready();
    let s = l.view("y1", &l.proj);
    l.settle(&s).unwrap();
    let fixed = Assessment::default();
    let ask = |kind: ActionKind, quiet: &dyn Fn(&str, &str) -> bool| l.advice(&s, kind, &fixed, quiet);
    let delete = |paths: Vec<PathBuf>| ActionKind::Delete { paths: paths.into_iter().map(text).collect() };
    let taxes = l.home.join("Documents").join("taxes.pdf");

    // The person said yes to deleting files in the project. Guard core remembers that answer by its key.
    let in_project = ask(delete(vec![l.proj.join("old.txt")]), &never).1.unwrap();
    assert_eq!(in_project.key, "delete:project");
    let said_yes = |source: &str, key: &str| source == "anomaly" && key == in_project.key;
    assert_eq!(ask(delete(vec![l.proj.join("src").join("gone.rs")]), &said_yes).0, Rule::Allow, "the same kind of thing is not asked twice");

    // A later action that also deletes a document is another question: the yes cannot hide it,
    // whichever path comes first.
    for paths in [vec![l.proj.join("old.txt"), taxes.clone()], vec![taxes.clone(), l.proj.join("old.txt")]] {
        let (rule, advice) = ask(delete(paths), &said_yes);
        let advice = advice.expect("still asked");
        assert_eq!((rule, kinds(&advice).as_str()), (Rule::Ask, "delete:personal+delete:project"));
        assert_eq!(advice.reason, "This is unusual for Claude Code in this project: it does not normally delete files in your personal folders (Documents, Desktop, Downloads and the like) or delete files in this project when it works here.");
    }
    assert_eq!(kinds(&ask(delete(vec![taxes.clone()]), &said_yes).1.unwrap()), "delete:personal");
    // The same for other kinds that come together in one action.
    let next_door = l.home.join("code").join("blog").join("x.md");
    let write = |paths: Vec<PathBuf>| ActionKind::Write { paths: paths.into_iter().map(text).collect() };
    let neighbour = ask(write(vec![next_door.clone()]), &never).1.unwrap();
    let yes_neighbour = |source: &str, key: &str| source == "anomaly" && key == neighbour.key;
    assert!(ask(write(vec![next_door.clone()]), &yes_neighbour).1.is_none());
    assert_eq!(kinds(&ask(write(vec![next_door, l.home.join("Documents").join("x.docx")]), &yes_neighbour).1.unwrap()), "write:neighbour+write:personal");

    // A yes to opening one document covers the folder it is in, for this session: not the
    // wallet backup on the Desktop, and not another folder in Documents.
    let doc = ask(read(&taxes), &never).1.unwrap();
    let yes_doc = |source: &str, key: &str| source == "anomaly" && key == doc.key;
    assert!(ask(read(&taxes), &yes_doc).1.is_none());
    assert!(ask(read(&l.home.join("Documents").join("letter.docx")), &yes_doc).1.is_none());
    for elsewhere in [l.home.join("Desktop").join("wallet-backup").join("seed.txt"), l.home.join("Documents").join("private").join("diary.txt")] {
        let advice = ask(read(&elsewhere), &yes_doc).1.expect("another folder is another question");
        assert!(kinds(&advice).starts_with("read:personal"), "{}", advice.key);
        assert_ne!(advice.key, doc.key);
    }
}

#[test]
fn a_yes_on_two_different_days_makes_it_normal_here() {
    let l = lab("yes");
    l.make_ready();
    // Relative to today, because the question says when one more yes will settle it.
    let today = now_secs().div_euclid(86_400);
    let heads_up = "You allowed this on another day before. If you allow it again, AgentWarden treats it as normal from then on and stops asking about it.";
    let yes_session = |key: &str, day: i64| {
        l.session(key, day, |l, at| {
            let asked = l.ask_as(&l.view(key, &l.proj), l.docs(), &Assessment::default()).unwrap();
            assert_eq!(kinds(&asked), "read:personal");
            let advice = json!([{ "source": "anomaly", "key": asked.key }, { "source": "memory", "key": "write:other" }, { "source": "anomaly", "key": "read:secrets" }, { "source": "anomaly", "key": "read:keys!+write:other!@00" }]);
            l.check(key, at, json!({ "decided_by": "you", "advice": advice }));
        })
    };
    yes_session("y1", today - 4);
    yes_session("y2", today - 4);
    let again = l.ask_as(&l.view("y3", &l.proj), l.docs(), &Assessment::default()).expect("twice on one day is one day");
    assert!(again.reason.ends_with(heads_up), "the person is told that the next yes settles it: {}", again.reason);
    // A yes in a session that was not clean does not count.
    l.session("y4", today - 3, |l, at| {
        l.check("y4", at, json!({ "decided_by": "you", "advice": [{ "source": "anomaly", "key": again.key }] }));
        l.check("y4", at, json!({ "tainted": true }));
    });
    assert!(l.ask("y5", l.docs()).is_some());
    // Something never allowed before is asked about without that sentence.
    let first = l.ask_as(&l.view("y5", &l.proj), ActionKind::Write { paths: vec![text(l.home.join("Documents").join("x"))] }, &Assessment::default()).unwrap();
    assert!(!first.reason.contains("allowed this"), "{}", first.reason);
    yes_session("y6", today - 2);
    assert_eq!(l.ask("y7", l.docs()), None, "allowed on two different days: normal here from now on");

    let p = l.profile().unwrap();
    assert_eq!(p.accepted.normal["read:personal"].by, "answers");
    assert_eq!(p.accepted.normal.len(), 1, "another adviser's key and keys outside the vocabulary change nothing");
    let told = l.events("anomaly", "anomaly.normal");
    assert_eq!(told.len(), 1);
    assert_eq!((&told[0].details["by"], &told[0].details["key"], &told[0].details["folder"], &told[0].details["everywhere"]), (&json!("answers"), &json!("read:personal"), &json!("shop"), &json!(false)));
    // Everything else is still asked about.
    assert_eq!(l.ask("y7", ActionKind::Write { paths: vec![text(l.home.join("Documents").join("x"))] }).as_deref(), Some("write:personal"));
}

#[test]
fn a_yes_about_a_tools_own_data_holds_in_every_project() {
    let l = lab("wide");
    l.make_ready();
    for (i, day) in [DAY + 2, DAY + 3].into_iter().enumerate() {
        let key = format!("a{i}");
        l.session(&key, day, |l, at| {
            let asked = l.ask_as(&l.view(&key, &l.proj), l.appdata(), &Assessment::default()).unwrap();
            assert_eq!(kinds(&asked), "read:appdata");
            l.says_yes(&key, at, &asked);
        });
    }
    {
        let st = l.part.lock();
        assert_eq!(st.store.tools[TOOL].normal["read:appdata"].by, "answers");
        assert!(st.store.profiles[&l.id()].accepted.normal.is_empty(), "kept for the tool, not for the project");
    }
    let told = l.events("anomaly", "anomaly.normal");
    assert_eq!((told.len(), &told[0].details["everywhere"]), (1, &json!(true)));
    assert_eq!(l.ask("a9", l.appdata()), None);

    // Another project of the same tool: AppData is normal there as well, Documents is not.
    let blog = l.home.join("code").join("blog");
    *l.cwd.borrow_mut() = blog.clone();
    for i in 0..5 {
        l.session(&format!("b{i}"), DAY + 4 + i / 4, |_, _| {});
    }
    let s = l.view("b9", &blog);
    assert!(l.ask_as(&s, l.appdata(), &Assessment::default()).is_none());
    assert_eq!(l.ask_as(&s, l.docs(), &Assessment::default()).map(|a| kinds(&a)).as_deref(), Some("read:personal"));
}

#[test]
fn the_question_does_not_claim_what_is_not_so() {
    let l = lab("words");
    let memory = ActionKind::Write { paths: vec![text(l.home.join(".claude").join("projects").join("shop").join("memory").join("MEMORY.md"))] };
    let dotfile = ActionKind::Write { paths: vec![text(l.home.join(".config").join("tool").join("state.toml"))] };
    // Six clean sessions in which Claude Code writes its own memory file, and a file in a settings folder.
    for i in 0..6 {
        let key = format!("w{i}");
        l.session(&key, DAY + i / 3, |l, _| {
            l.ask(&key, memory.clone());
            l.ask(&key, dotfile.clone());
        });
    }
    let p = l.profile().unwrap();
    assert!(p.ready());
    assert_eq!(p.seen.keys().collect::<Vec<_>>(), ["write:dotfolder"]);
    // The tool's own folder is no sign of anything: never a question.
    assert_eq!(l.ask("w9", memory), None);
    // Changing files in a settings folder stays unusual until the person says otherwise.
    // But the tool did it in every session, so "it does not normally" would be false.
    let advice = l.ask_as(&l.view("w9", &l.proj), dotfile, &Assessment::default()).unwrap();
    assert_eq!(advice.reason, "This is unusual for Claude Code in this project: it wants to change files in a settings folder in your home folder (one whose name starts with a dot). AgentWarden asks about that until you say it is normal here.");
}

#[test]
fn a_folder_that_was_no_project_is_looked_at_again_later() {
    let l = lab("recheck");
    l.make_ready();
    let later = l.home.join("code").join("later");
    let s = l.view("late", &later);
    assert!(l.settle(&s).is_none(), "the folder is not there yet");
    std::fs::create_dir_all(&later).unwrap();
    assert!(l.part.root_for(&s).is_none(), "not on every action: the answer is kept for a while");
    // Five minutes later (the clock cannot be turned in a test, so the note is made older).
    let Some(then) = Instant::now().checked_sub(Duration::from_secs(5 * 60)) else { return };
    l.part.lock().roots.insert("late".into(), Checked::No(then));
    assert!(l.settle(&s).is_some());
}

#[test]
fn what_is_kept_has_limits() {
    let l = lab("caps");
    let shop = l.make_ready();
    // More sessions at once than are followed: the quietest are dropped and never taken up again.
    let at = (DAY + 2) * 86_400;
    for i in 0..(MAX_OPEN as i64 + 50) {
        l.check(&format!("flood{i}"), at + i, json!({}));
    }
    {
        let st = l.part.lock();
        assert_eq!(st.store.open.len(), MAX_OPEN);
        assert!(st.closed.contains("flood0") && !st.store.open.contains_key("flood0"));
    }
    l.check("flood0", at + 500, json!({}));
    assert!(!l.part.lock().store.open.contains_key("flood0"));
    assert_eq!(l.outcome("dropped"), 50);

    // More projects than are remembered. A folder used once (a checkout per task) goes
    // before a project AgentWarden knows, however long ago that one was used; the card says so.
    for i in 0..(MAX_PROFILES as i64 + 1) {
        let dir = l.home.join("code").join(format!("p{i}"));
        std::fs::create_dir_all(&dir).unwrap();
        *l.cwd.borrow_mut() = dir;
        l.session(&format!("proj{i}"), DAY + 3 + i, |_, _| {});
    }
    let once = |i: u32| profile_id(TOOL, &core::norm(l.home.join("code").join(format!("p{i}")).to_str().unwrap(), None).unwrap());
    {
        let st = l.part.lock();
        assert_eq!((st.store.profiles.len(), st.store.forgotten), (MAX_PROFILES, 2));
        assert!(st.store.profiles.contains_key(&shop), "the project that counts is kept");
        assert!(!st.store.profiles.contains_key(&once(0)) && !st.store.profiles.contains_key(&once(1)) && st.store.profiles.contains_key(&once(2)));
        assert!(st.store.closed.len() <= MAX_CLOSED);
    }
    let o = l.part.overview(&l.app);
    assert!(o["notes"].as_array().unwrap().iter().any(|n| n.as_str().unwrap().contains("2 were forgotten to make room")), "{o}");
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
    assert!(!o["profiles"][0]["can_mark"].as_array().unwrap().iter().any(|k| k["key"].as_str().unwrap().ends_with(":keys")));
    assert_eq!(o["sessions"], json!({ "counted": 5, "not_learned": [] }));

    // The security analyst reads hostile text and the hook program runs next to the AI tool: neither may change anything here.
    for (method, uri, body) in [("POST", normal.clone(), personal), ("DELETE", format!("{normal}/read:personal"), ""), ("POST", format!("/api/anomaly/profiles/{id}/reset"), "{}")] {
        assert_eq!(send(&r, method, &uri, analyst, body).await.0, StatusCode::FORBIDDEN, "analyst {method} {uri}");
        assert_eq!(send(&r, method, &uri, hook, body).await.0, StatusCode::FORBIDDEN, "hook {method} {uri}");
        assert_eq!(send(&r, method, &uri, None, body).await.0, StatusCode::UNAUTHORIZED, "nobody {method} {uri}");
    }
    assert_eq!(l.ask("r1", l.docs()).as_deref(), Some("read:personal"), "nothing changed");

    // What belongs to the fixed rules can never be marked as normal.
    for key in ["read:keys", "write:keys", "read:secrets", "secrets", "system", "upload:other", "self_protect", "read:personal!", "read:personal+read:other", ""] {
        let (status, o) = send(&r, "POST", &normal, user, &json!({ "key": key }).to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}");
        assert!(o["error"].as_str().unwrap().contains("always checked by the fixed rules"), "{o}");
    }
    assert_eq!(send(&r, "POST", "/api/anomaly/profiles/0000000000/normal", user, personal).await.0, StatusCode::NOT_FOUND);

    // "Normal here", by the person.
    let (status, o) = send(&r, "POST", &normal, user, personal).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(o["profiles"][0]["normal"], json!([{ "key": "read:personal", "plain": "Opening files in your personal folders (Documents, Desktop, Downloads and the like)", "by": "you", "since": core::date_text(now_secs()), "everywhere": false }]));
    assert_eq!(l.ask("r2", l.docs()), None);
    // Reading a tool's own data is the same in every project, so that answer holds for the tool everywhere.
    let (_, o) = send(&r, "POST", &normal, user, r#"{"key":"read:appdata"}"#).await;
    assert!(o["profiles"][0]["normal"].as_array().unwrap().iter().any(|n| n["key"] == "read:appdata" && n["everywhere"] == true));
    assert_eq!(l.ask("r2", l.appdata()), None);
    let saved: Store = serde_json::from_slice(&std::fs::read(&l.part.file).unwrap()).unwrap();
    assert!(saved.profiles[&id].accepted.normal.contains_key("read:personal") && saved.tools[TOOL].normal.contains_key("read:appdata"), "saved at once");

    // Taking it back.
    assert_eq!(send(&r, "DELETE", &format!("{normal}/read:personal"), user, "").await.0, StatusCode::OK);
    assert_eq!(send(&r, "DELETE", &format!("{normal}/read:personal"), user, "").await.0, StatusCode::NOT_FOUND);
    assert_eq!(l.ask("r3", l.docs()).as_deref(), Some("read:personal"));

    // Forgetting the project, while a session is open in it. That session must not bring it back.
    let at = (DAY + 5) * 86_400;
    l.start("open", at);
    l.work("open", at);
    let (status, o) = send(&r, "POST", &format!("/api/anomaly/profiles/{id}/reset"), user, "{}").await;
    assert_eq!((status, o["profiles"].as_array().unwrap().len()), (StatusCode::OK, 0));
    assert_eq!(l.ask("r4", l.docs()), None, "a forgotten project is new again");
    l.end("open", at + 60);
    assert_eq!((l.profiles(), l.outcome("reset")), (0, 1));
    // What holds for the tool in every project is not this project's to forget: it stays
    // (the dialog says so) until the person makes AgentWarden ask again, and the record says "everywhere".
    assert!(l.part.lock().store.tools[TOOL].normal.contains_key("read:appdata"));
    l.session("new", DAY + 6, |_, _| {});
    let id = l.id();
    assert_eq!(send(&r, "DELETE", &format!("/api/anomaly/profiles/{id}/normal/read:appdata"), user, "").await.0, StatusCode::OK);
    assert!(l.part.lock().store.tools[TOOL].normal.is_empty());
    let mut removed = l.events("anomaly", "anomaly.normal_removed");
    removed.sort_by_key(|e| e.seq);
    assert_eq!((removed.len(), &removed[0].details["everywhere"], &removed[1].details["everywhere"]), (2, &json!(false), &json!(true)));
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
    // The follower runs on the event loop and hands the end of a session to another thread.
    let limit = Instant::now() + Duration::from_secs(120);
    while l.outcome("counted") + l.outcome("blocked") < 2 {
        assert!(Instant::now() < limit, "the learner did not catch up");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let p = l.profile().unwrap();
    assert_eq!((p.sessions, p.actions), (1, 12), "the clean session counts, the blocked one teaches nothing");
    assert_eq!((l.outcome("counted"), l.outcome("blocked")), (1, 1));
    assert_eq!(l.part.overview(&l.app)["profiles"][0]["state"], "learning");
}
