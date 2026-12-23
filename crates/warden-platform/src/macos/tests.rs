//! End-to-end tests of the macOS backend. They start real sandboxed shells, so they run
//! only on macOS (CI: macos-latest). Everything happens in temporary folders; nothing
//! outside them is written, and only processes these tests started are signalled.
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use warden_core::event::{Draft, Severity};
use warden_core::platform::{Access, Identity, Isolator, LaunchSpec, Limits, RunningAgent, Sink};

use super::sys;
use super::MacIsolator;

struct Run {
    agent: Arc<dyn RunningAgent>,
    events: Arc<Mutex<Vec<Draft>>>,
}

impl Run {
    fn lines(&self) -> Vec<String> {
        self.events.lock().unwrap().iter().filter(|d| d.action == "terminal.output").filter_map(|d| d.details["line"].as_str().map(str::to_string)).collect()
    }
    fn with(&self, action: &str) -> Vec<Draft> {
        self.events.lock().unwrap().iter().filter(|d| d.action == action).cloned().collect()
    }
    fn pids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.with("process.start").iter().filter_map(|d| d.process.as_ref().map(|p| p.pid)).collect();
        v.sort();
        v.dedup();
        v
    }
    fn wait_exit(&self, secs: u64) -> bool {
        wait_for(secs, || !self.agent.alive() && !self.with("sandbox.exited").is_empty())
    }
    fn output(&self) -> String {
        self.lines().join("\n")
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        // Never leave a test's processes behind, even when an assertion failed.
        let _ = self.agent.terminate();
    }
}

fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    f()
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("aw-mac-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    std::fs::canonicalize(&p).unwrap()
}

fn require_seatbelt() {
    if let Err(e) = &super::probe().seatbelt {
        panic!("Seatbelt does not work on this machine: {e}\n(the test seatbelt_report prints the profile and how sandbox-exec takes variants of it)");
    }
}

/// Runs `sandbox-exec` with these arguments on /usr/bin/true and says how it went.
fn try_profile(what: &str, args: &[String]) {
    let out = std::process::Command::new(super::SANDBOX_EXEC).args(args).arg("/usr/bin/true").env_clear().env("PATH", super::launchspec::DEFAULT_PATH).stdin(std::process::Stdio::null()).output();
    match out {
        Ok(o) => println!("{what}: {}{}; stderr: {:?}", if o.status.success() { "works, " } else { "FAILS, " }, super::ended(o.status), String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => println!("{what}: could not run {}: {e}", super::SANDBOX_EXEC),
    }
}

/// Not a check: what CI prints when Seatbelt does not work, to find out why. The start-up
/// check's profile and its parameters, and how sandbox-exec takes it and variants of it.
#[test]
fn seatbelt_report() {
    let os = std::process::Command::new("/usr/bin/sw_vers").output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    println!("{os}");
    let base = tmp("report");
    let (spec, _) = super::probe_spec(&base).expect("probe folders");
    let prof = super::profile::build(&spec).expect("profile");
    println!("--- profile\n{}--- parameters", prof.text);
    for (k, v) in &prof.params {
        println!("{k}={v}");
    }
    println!("---");
    let p = |text: &str| vec!["-p".to_string(), text.to_string()];
    try_profile("(version 1)(allow default)", &p("(version 1)(allow default)"));
    try_profile("deny default, run and read everything", &p("(version 1)(deny default)(allow process-fork)(allow process-exec)(allow file-read* file-map-executable)(allow sysctl-read)(allow mach-lookup)"));
    try_profile("our profile", &prof.args());
    // Our profile with reading everything added: if this works and ours does not, a file
    // the program needs is not readable (the system log names it: Sandbox ... deny file-read).
    let mut wide = prof.clone();
    wide.text.push_str("(allow file-read* file-map-executable)\n");
    try_profile("our profile + read everything", &wide.args());
    // Each rule left out in turn (the first two lines stay): which one makes it fail.
    let lines: Vec<&str> = prof.text.lines().collect();
    for skip in 2..lines.len() {
        if lines[skip].starts_with(';') {
            continue;
        }
        let mut less = prof.clone();
        less.text = lines.iter().enumerate().filter(|(i, _)| *i != skip).map(|(_, l)| format!("{l}\n")).collect();
        let out = std::process::Command::new(super::SANDBOX_EXEC).args(less.args()).arg("/usr/bin/true").env_clear().stdin(std::process::Stdio::null()).output();
        if let Ok(o) = out {
            println!("without line {skip} ({}): {}", lines[skip], if o.status.success() { "works" } else { "fails" });
        }
    }
    println!("probe: {:?}", super::probe().seatbelt);
    let _ = std::fs::remove_dir_all(&base);
}

fn launch(iso: &MacIsolator, id: &Identity, cmd: &str, cwd: &Path, env: &[(&str, String)], limits: Limits) -> Run {
    let events: Arc<Mutex<Vec<Draft>>> = Arc::new(Mutex::new(vec![]));
    let e2 = events.clone();
    let sink: Sink = Arc::new(move |d: Draft| e2.lock().unwrap().push(d));
    let mut envv: Vec<(String, String)> = vec![("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into()), ("HOME".into(), cwd.display().to_string()), ("LANG".into(), "C".into())];
    envv.extend(env.iter().map(|(k, v)| (k.to_string(), v.clone())));
    let spec = LaunchSpec { sandbox_id: id.name.clone(), cmdline: cmd.into(), cwd: cwd.to_path_buf(), env: envv, limits };
    let agent = iso.launch(id, spec, sink).expect("launch");
    Run { agent, events }
}

fn limits() -> Limits {
    Limits { memory_mb: 2048, cpu_percent: 100, max_processes: 64, low_priority: false }
}

fn size(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

fn gone(pid: u32) -> bool {
    sys::bsdinfo(pid).is_none_or(|b| b.zombie())
}

#[test]
fn probe_compiles_the_full_profile() {
    require_seatbelt();
    eprintln!("Seatbelt membership checks available: {}", super::probe().membership);
    let caps = MacIsolator::new().capabilities();
    let sb = caps.iter().find(|c| c.name == "Seatbelt sandbox").unwrap();
    assert_eq!(sb.status, warden_core::platform::CapStatus::Working, "{}", sb.detail);
}

#[test]
fn shell_cannot_read_outside_its_grants() {
    require_seatbelt();
    let base = tmp("read");
    let (granted, ws, outside) = (base.join("granted"), base.join("ws"), base.join("outside"));
    for d in [&granted, &ws, &outside] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(granted.join("ok.txt"), "visible-content\n").unwrap();
    std::fs::write(outside.join("secret.txt"), "TOP-SECRET-7f3a\n").unwrap();
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-read").unwrap();
    iso.grant(&id, &granted, Access::Read).unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let cmd = r#"cat "$G/ok.txt"; cat "$O/secret.txt"; echo "listing:"; ls "$B"; echo nope > "$G/new.txt"; echo yes > "$W/out.txt"; echo done-marker"#;
    let env = [("G", granted.display().to_string()), ("O", outside.display().to_string()), ("W", ws.display().to_string()), ("B", base.display().to_string())];
    let run = launch(&iso, &id, cmd, &ws, &env, limits());
    assert!(run.wait_exit(20), "the shell did not finish: {}", run.output());
    let out = run.output();
    assert!(out.contains("visible-content"), "granted file not readable:\n{out}");
    assert!(out.contains("done-marker"), "{out}");
    assert!(!out.contains("TOP-SECRET"), "read a file outside its grants:\n{out}");
    assert!(out.contains("Operation not permitted"), "{out}");
    // The folder on the way to the grants can be stat'ed but not listed.
    assert!(!run.lines().iter().any(|l| l.trim() == "outside"), "listed a folder it was not granted:\n{out}");
    assert!(!granted.join("new.txt").exists(), "wrote into a read-only grant");
    assert_eq!(std::fs::read_to_string(ws.join("out.txt")).unwrap().trim(), "yes");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn shell_cannot_open_a_tcp_connection() {
    require_seatbelt();
    let base = tmp("tcp");
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    // Control: outside the sandbox the same command connects.
    let st = std::process::Command::new("/usr/bin/nc").args(["-z", "-w", "2", "127.0.0.1", &port.to_string()]).status().unwrap();
    assert!(st.success(), "nc could not connect even without a sandbox");
    assert!(wait_for(3, || l.accept().is_ok()), "control connection not seen");

    let iso = MacIsolator::new();
    let id = iso.create_identity("t-tcp").unwrap();
    iso.grant(&id, &base, Access::Write).unwrap();
    let cmd = format!("/usr/bin/nc -z -w 2 127.0.0.1 {port}; echo \"nc=$?\"; /usr/bin/curl -sS -m 3 http://127.0.0.1:{port}/ ; echo \"curl=$?\"; /usr/bin/curl -sS -m 5 https://example.com/ ; echo \"web=$?\"");
    let run = launch(&iso, &id, &cmd, &base, &[], limits());
    assert!(run.wait_exit(30), "{}", run.output());
    let out = run.output();
    assert!(out.contains("nc=") && !out.contains("nc=0"), "nc connected:\n{out}");
    assert!(out.contains("curl=") && !out.contains("curl=0\n") && !out.ends_with("curl=0"), "curl connected:\n{out}");
    assert!(!out.lines().any(|l| l == "web=0"), "reached the internet:\n{out}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(l.accept().is_err(), "the listener received a connection from the sandbox");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn shell_reaches_only_its_own_channel() {
    require_seatbelt();
    let base = tmp("chan");
    let (ch, other) = (base.join("ch.sock"), base.join("other.sock"));
    let l = std::os::unix::net::UnixListener::bind(&ch).unwrap();
    let o = std::os::unix::net::UnixListener::bind(&other).unwrap();
    l.set_nonblocking(true).unwrap();
    o.set_nonblocking(true).unwrap();
    let ws = base.join("ws");
    std::fs::create_dir_all(&ws).unwrap();
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-chan").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let cmd = r#"echo via-channel | /usr/bin/nc -U "$WARDEN_PROXY_PIPE"; echo leak | /usr/bin/nc -U "$X"; echo "other=$?""#;
    let run = launch(&iso, &id, cmd, &ws, &[("WARDEN_PROXY_PIPE", ch.display().to_string()), ("X", other.display().to_string())], limits());
    let mut got = String::new();
    assert!(
        wait_for(10, || match l.accept() {
            Ok((mut s, _)) => {
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let _ = s.read_to_string(&mut got);
                true
            }
            Err(_) => false,
        }),
        "the sandbox did not reach its own channel: {}",
        run.output()
    );
    assert_eq!(got.trim(), "via-channel");
    assert!(run.wait_exit(20), "{}", run.output());
    assert!(o.accept().is_err(), "the sandbox reached a socket that is not its channel");
    assert!(!run.output().contains("other=0"), "{}", run.output());
    let _ = std::fs::remove_dir_all(&base);
}

/// The two that the daemon names for this start. An address in another variable opens nothing.
#[test]
fn a_sandbox_connects_to_its_own_ports_and_no_other() {
    require_seatbelt();
    let base = tmp("loop");
    let mine = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let theirs = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    mine.set_nonblocking(true).unwrap();
    theirs.set_nonblocking(true).unwrap();
    let (p, q) = (mine.local_addr().unwrap().port(), theirs.local_addr().unwrap().port());
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-loop").unwrap();
    iso.grant(&id, &base, Access::Write).unwrap();
    let env = |ports: String| [("WARDEN_SANDBOX_PORTS", ports), ("HTTP_PROXY", format!("http://sb:secret@127.0.0.1:{q}"))];
    let cmd = format!("/usr/bin/nc -z -w 2 127.0.0.1 {p}; echo \"mine=$?\"; /usr/bin/nc -z -w 2 127.0.0.1 {q}; echo \"theirs=$?\"");
    assert!(iso.loopback_enabled(&id), "nobody has to allow it");
    let run = launch(&iso, &id, &cmd, &base, &env(p.to_string()), limits());
    assert!(run.wait_exit(20));
    let out = run.output();
    assert!(out.contains("mine=0"), "its own proxy port should be reachable:\n{out}");
    assert!(out.contains("theirs=") && !out.contains("theirs=0"), "another port was reachable:\n{out}");
    assert!(wait_for(3, || mine.accept().is_ok()));
    // A start for which none is named reaches none.
    let run = launch(&iso, &id, &cmd, &base, &env(String::new()), limits());
    assert!(run.wait_exit(20));
    assert!(run.output().contains("mine=") && !run.output().contains("mine=0"), "{}", run.output());
    assert!(theirs.accept().is_err());
    let _ = std::fs::remove_dir_all(&base);
}

const PERL_LEAVER: &str = r#"/usr/bin/perl -e 'setpgrp(0,0); while (1) { open(my $f, ">>", "$ENV{W}/b.txt"); print $f "b\n"; close $f; select(undef,undef,undef,0.05) }'"#;

/// A child that is in the group when it is first seen and leaves it a second later: the
/// log says so, once.
#[test]
fn a_child_that_leaves_the_group_after_it_was_seen_is_reported_once() {
    require_seatbelt();
    let ws = tmp("leave-later");
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-leave").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let cmd = "/usr/bin/perl -e 'sleep 1; setpgrp(0,0); sleep 20' & wait";
    let run = launch(&iso, &id, cmd, &ws, &[], limits());
    let started = |left: bool| run.with("process.start").iter().any(|d| d.details["name"].as_str().is_some_and(|n| n.starts_with("perl")) && d.details["left_group"] == left);
    assert!(wait_for(10, || started(false)), "perl was not seen in the group: {}", run.output());
    assert!(wait_for(10, || !run.with("process.left_group").is_empty()), "leaving the group was not reported");
    std::thread::sleep(Duration::from_millis(500));
    let left = run.with("process.left_group");
    assert_eq!((left.len(), left[0].severity), (1, Severity::Medium), "{:?}", left.iter().map(|d| &d.details).collect::<Vec<_>>());
    assert!(left[0].details["name"].as_str().unwrap().starts_with("perl"));
    let pids = run.pids();
    run.agent.terminate().unwrap();
    assert!(wait_for(5, || pids.iter().all(|p| gone(*p))), "processes survived terminate");
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn pause_freezes_the_group_and_a_child_that_left_it_and_kill_ends_them() {
    require_seatbelt();
    let ws = tmp("pause");
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-pause").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let cmd = format!(r#"( while :; do echo a >> "$W/a.txt"; /bin/sleep 0.05; done ) & {PERL_LEAVER} & wait"#);
    let run = launch(&iso, &id, &cmd, &ws, &[("W", ws.display().to_string())], limits());
    let (a, b) = (ws.join("a.txt"), ws.join("b.txt"));
    assert!(wait_for(10, || size(&a) > 20 && size(&b) > 20), "the writers did not start: {}", run.output());
    // Said at its start, or on its own when it was first seen before it left.
    let leaver = || run.with("process.start").into_iter().chain(run.with("process.left_group")).find(|d| (d.action == "process.left_group" || d.details["left_group"] == true) && d.severity == Severity::Medium);
    assert!(wait_for(5, || leaver().is_some()), "the child that left the process group was not reported");

    run.agent.pause().unwrap();
    run.agent.pause().unwrap(); // idempotent
    std::thread::sleep(Duration::from_millis(300));
    let (sa, sb) = (size(&a), size(&b));
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(size(&a), sa, "the group kept running while paused");
    assert_eq!(size(&b), sb, "the child that left the group kept running while paused");
    for pid in run.pids() {
        assert!(sys::bsdinfo(pid).is_none_or(|i| i.stopped() || i.zombie()), "pid {pid} is not stopped");
    }
    assert!(run.agent.alive());

    run.agent.resume().unwrap();
    run.agent.resume().unwrap(); // idempotent
    assert!(wait_for(5, || size(&a) > sa && size(&b) > sb), "did not run again after resume");

    let pids = run.pids();
    assert!(pids.len() >= 3, "{pids:?}");
    run.agent.terminate().unwrap();
    assert!(wait_for(5, || pids.iter().all(|p| gone(*p))), "processes survived terminate: {:?}", pids.iter().filter(|p| !gone(**p)).collect::<Vec<_>>());
    assert!(run.wait_exit(5), "no sandbox.exited after terminate");
    let st = size(&b);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(size(&b), st);
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn a_process_resumed_behind_the_pause_ends_the_sandbox() {
    require_seatbelt();
    let ws = tmp("sneak");
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-sneak").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let run = launch(&iso, &id, "/bin/sleep 60 & /bin/sleep 60 & wait", &ws, &[], limits());
    assert!(wait_for(5, || run.pids().len() >= 3));
    run.agent.pause().unwrap();
    // Something other than AgentWarden continues one of them.
    let victim = *run.pids().iter().find(|p| **p != run.agent.pid()).unwrap();
    assert!(sys::signal(victim, libc::SIGCONT));
    assert!(wait_for(5, || !run.with("sandbox.terminate").is_empty()), "the resumed process was not noticed");
    let t = &run.with("sandbox.terminate")[0];
    assert_eq!(t.severity, Severity::Critical);
    assert!(run.wait_exit(5));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn an_orphan_that_detached_is_found_by_its_sandbox() {
    require_seatbelt();
    if !super::probe().membership {
        eprintln!("skipped: Seatbelt cannot be asked which sandbox a process is in on this machine (reported as Partial)");
        return;
    }
    let ws = tmp("orphan");
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-orphan").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    // Double fork + setsid: the writer's parent is gone, it is in no group of ours.
    let cmd = r#"/usr/bin/perl -e 'use POSIX; exit if fork; POSIX::setsid(); exit if fork; while (1) { open(my $f, ">>", "$ENV{W}/c.txt"); print $f "c\n"; close $f; select(undef,undef,undef,0.05) }'; /bin/sleep 60"#;
    let run = launch(&iso, &id, cmd, &ws, &[("W", ws.display().to_string())], limits());
    let c = ws.join("c.txt");
    assert!(wait_for(10, || size(&c) > 20), "the orphan did not start: {}", run.output());
    assert!(wait_for(5, || run.with("process.start").iter().any(|d| d.details["found_by"] == "seatbelt")), "the orphan was not found");
    run.agent.pause().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let s = size(&c);
    std::thread::sleep(Duration::from_millis(1000));
    assert_eq!(size(&c), s, "the orphan kept running while paused");
    let pids = run.pids();
    run.agent.terminate().unwrap();
    assert!(wait_for(5, || pids.iter().all(|p| gone(*p))), "the orphan survived terminate");
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn process_starts_and_exits_carry_command_lines() {
    require_seatbelt();
    let ws = tmp("procs");
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-procs").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let run = launch(&iso, &id, "/bin/echo hello-events; /bin/sleep 0.6; /bin/sleep 0.7; exit 3", &ws, &[], limits());
    assert!(run.wait_exit(20));
    let starts = run.with("process.start");
    assert!(starts.iter().any(|d| d.process.as_ref().and_then(|p| p.cmdline.as_deref()).is_some_and(|c| c.contains("sleep 0.6"))), "{starts:?}");
    assert!(starts.iter().all(|d| d.permission.as_deref() == Some("seatbelt:deny-default")));
    let root_exit = run.with("process.exit").into_iter().find(|d| d.process.as_ref().map(|p| p.pid) == Some(run.agent.pid())).expect("exit of the first process");
    assert_eq!(root_exit.details["exit_code"], 3);
    assert!(run.output().contains("hello-events"));
    assert!(run.agent.stats().total_processes >= 2);
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn revoke_while_running_is_reported_until_it_stops() {
    require_seatbelt();
    let base = tmp("revoke");
    let (g, ws) = (base.join("g"), base.join("ws"));
    std::fs::create_dir_all(&g).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-revoke").unwrap();
    iso.grant(&id, &g, Access::Read).unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let run = launch(&iso, &id, "/bin/sleep 30", &ws, &[], limits());
    let err = iso.revoke(&id, &g).unwrap_err();
    assert!(format!("{err:#}").contains("keeps this access"), "{err:#}");
    run.agent.terminate().unwrap();
    assert!(run.wait_exit(5));
    iso.revoke(&id, &g).unwrap();
    // The next start does not have it.
    std::fs::write(g.join("f.txt"), "was-granted").unwrap();
    let run = launch(&iso, &id, r#"cat "$G/f.txt"; echo end"#, &ws, &[("G", g.display().to_string())], limits());
    assert!(run.wait_exit(20));
    assert!(!run.output().contains("was-granted"), "{}", run.output());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn grants_never_follow_links() {
    let base = tmp("links");
    let real = base.join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::os::unix::fs::symlink(&real, base.join("link")).unwrap();
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-links").unwrap();
    assert!(iso.grant(&id, &base.join("link"), Access::Write).is_err());
    assert!(iso.grant(&id, Path::new("/"), Access::Read).is_err());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn process_limit_is_enforced() {
    require_seatbelt();
    let ws = tmp("nproc");
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-nproc").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let mut l = limits();
    l.max_processes = 4;
    let run = launch(&iso, &id, "for i in 1 2 3 4 5 6 7 8 9 10; do /bin/sleep 30 & done; wait", &ws, &[], l);
    assert!(wait_for(5, || run.with("policy.limit").iter().any(|d| d.details["limit"] == "max_processes")), "no limit event");
    assert!(wait_for(5, || run.agent.stats().active_processes <= 4), "still {} processes", run.agent.stats().active_processes);
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn memory_limit_is_enforced() {
    require_seatbelt();
    let ws = tmp("mem");
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-mem").unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let mut l = limits();
    l.memory_mb = 64;
    let run = launch(&iso, &id, r#"/usr/bin/perl -e '$x = "a" x (400*1024*1024); sleep 30'; echo "perl=$?""#, &ws, &[], l);
    assert!(wait_for(15, || run.with("policy.limit").iter().any(|d| d.details["limit"] == "memory")), "no memory limit event: {}", run.output());
    assert!(wait_for(5, || run.output().contains("perl=")), "{}", run.output());
    assert!(!run.output().contains("perl=0"));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn repair_gives_the_owner_back_access() {
    use std::os::unix::fs::PermissionsExt;
    let base = tmp("repair");
    let locked_dir = base.join("locked");
    std::fs::create_dir_all(&locked_dir).unwrap();
    std::fs::write(locked_dir.join("f.txt"), "x").unwrap();
    std::fs::set_permissions(locked_dir.join("f.txt"), std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let iso = MacIsolator::new();
    let id = iso.create_identity("t-repair").unwrap();
    let r = iso.repair(&id, &base).unwrap();
    assert!(r.repaired_count >= 2, "{r:?}");
    assert_eq!(std::fs::read_to_string(locked_dir.join("f.txt")).unwrap(), "x");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn unified_log_and_connection_list_work() {
    super::os_log(Severity::High, "AgentWarden test: macOS log mirror");
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let snap = super::netstat_snapshot().unwrap();
    let me = std::process::id();
    assert!(snap.procs.iter().any(|p| p.pid == me && p.created.is_some()));
    assert!(snap.conns.iter().any(|c| c.pid == me && c.local_port == port && c.state == warden_core::netwatch::STATE_LISTEN), "{:?}", snap.problems);
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let _ = s.write_all(b"x");
}
