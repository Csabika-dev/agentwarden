//! End-to-end test of the Linux sandbox on a real kernel (runs on the CI's Ubuntu machine).
//! A sandboxed shell must not read a file outside its grants, not reach the network except
//! through the proxy socket, not see the machine's other processes, be frozen by pause, and
//! die with its whole process tree on terminate.
//!
//! When the kernel refuses unprivileged user namespaces (Ubuntu's AppArmor restriction),
//! the test says so and passes, unless AGENTWARDEN_CI_REQUIRE_SANDBOX is set, as on CI.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use warden_core::event::Draft;
use warden_core::platform::{Access, Isolator, LaunchSpec, Limits, Sink};
use warden_platform::linux::{self, LinuxIsolator};

const SCRIPT: &str = r#"
set +e
R="$WS/results"
echo hello-from-sandbox
cat "$SECRET" >/dev/null 2>&1; echo "secret=$?" >> "$R"
cat "$RO/data.txt" >/dev/null 2>&1; echo "ro_read=$?" >> "$R"
touch "$RO/new" 2>/dev/null; echo "ro_write=$?" >> "$R"
echo x > "$WS/written"; echo "ws_write=$?" >> "$R"
echo to-stdout > /dev/stdout; echo "dev_stdout=$?" >> "$R"
bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null; echo "direct_net=$?" >> "$R"
bash -c 'exec 3<>/dev/tcp/127.0.0.1/'"$PORT"'; printf "GET http://example.test/ HTTP/1.0\r\n\r\n" >&3; cat <&3' > "$WS/proxy_reply" 2>&1; echo "proxy=$?" >> "$R"
echo "procs=$(ls /proc | grep -c '^[0-9]')" >> "$R"
echo "pid1=$(tr '\0' ' ' < /proc/1/cmdline)" >> "$R"
if [ -e "/proc/$HOSTPID" ]; then echo "host_pid_visible=1" >> "$R"; else echo "host_pid_visible=0" >> "$R"; fi
unshare -U true 2>/dev/null; echo "unshare=$?" >> "$R"
# Every disk inside the system's folders that can be got to (one below another disk, or in a closed folder, cannot).
command -v python3 >/dev/null && python3 - > "$WS/inside" <<'END'
import os, re
places = {re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), line.split()[1]) for line in open('/proc/self/mounts')}
for place in sorted(p for p in places if re.match('/(usr|etc|opt)/', p)):
    try:
        flags = os.statvfs(place).f_flag
    except OSError:
        continue
    print('closed' if flags & 7 == 7 else 'OPEN', place)  # read-only, no setuid, no devices
END
[ -e "$WS/inside" ] && { echo "inside=$(grep -c . "$WS/inside")" >> "$R"; echo "insideopen=$(grep -c OPEN "$WS/inside")" >> "$R"; }
[ -d "/usr/local/aw mounted" ] && { cat "/usr/local/aw mounted/note.txt" >/dev/null 2>&1; echo "innerread=$?" >> "$R"; echo x 2>/dev/null > "/usr/local/aw mounted/x"; echo "innerwrite=$?" >> "$R"; }
command -v python3 >/dev/null && { python3 -c 'import socket; socket.socket(40, socket.SOCK_STREAM)' 2>&1 | grep -c "Errno 97" | sed 's/^/vsock97=/' >> "$R"; python3 -c 'import socket; [socket.socket(f, socket.SOCK_STREAM) for f in (1, 2, 10)]' 2>/dev/null; echo "usualsockets=$?" >> "$R"; }
echo "uid=$(id -u)" >> "$R"
: > "$WS/phase1"
while [ ! -e "$WS/go2" ]; do sleep 0.05; done
cat "$RO/data.txt" >/dev/null 2>&1; echo "ro_after_revoke=$?" >> "$R"
: > "$WS/phase2"
sleep 1000 &
( sleep 1000 ) &
while true; do echo tick >> "$WS/ticks"; sleep 0.05; done
"#;

fn wait_for(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn results(ws: &Path) -> HashMap<String, String> {
    std::fs::read_to_string(ws.join("results")).unwrap_or_default().lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.trim().to_string())).collect()
}

fn len(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

fn run(iso: LinuxIsolator, name: &str) {
    std::env::set_var("WARDEN_SANDBOX_INIT_EXE", env!("CARGO_BIN_EXE_warden-sandbox-init"));
    if let Some(why) = iso.probe().blocker() {
        assert!(std::env::var_os("AGENTWARDEN_CI_REQUIRE_SANDBOX").is_none(), "{why}");
        eprintln!("skipped: {why}");
        return;
    }
    eprintln!("cgroup mode for {name}: {:?}", iso.probe().cgroup);
    if std::env::var_os("AGENTWARDEN_CI_REQUIRE_CGROUP").is_some() && name == "cgroup" {
        assert!(matches!(iso.probe().cgroup, linux::cgroup::Mode::Systemd { .. }), "{:?}", iso.probe().cgroup);
    }
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("aw-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (ws, ro, secret_dir) = (base.join("ws"), base.join("ro"), base.join("secret"));
    for d in [&ws, &ro, &secret_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(ro.join("data.txt"), b"read me").unwrap();
    let secret = secret_dir.join("secret.txt");
    std::fs::write(&secret, b"top secret").unwrap();

    let sb = format!("e2e-{name}-{}", std::process::id());
    let id = iso.create_identity(&sb).unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    iso.grant(&id, &ro, Access::Read).unwrap();

    // The daemon's side of the proxy: a Unix socket in the sandbox's socket folder.
    let sock_dir = linux::socket_dir(&sb);
    std::fs::create_dir_all(&sock_dir).unwrap();
    let sock = linux::socket_path(&sb, "proxy");
    let _ = std::fs::remove_file(&sock);
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let proxied = Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let proxied = proxied.clone();
        std::thread::spawn(move || {
            for c in listener.incoming() {
                let Ok(mut c) = c else { break };
                let mut buf = vec![0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                proxied.lock().unwrap().push(String::from_utf8_lossy(&got).to_string());
                let _ = c.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\nproxied-ok");
            }
        });
    }
    let port = 40000 + (std::process::id() % 20000) as u16;
    let env: Vec<(String, String)> = [
        ("PATH", "/usr/local/bin:/usr/bin:/bin".to_string()),
        ("HOME", ws.display().to_string()),
        ("WS", ws.display().to_string()),
        ("RO", ro.display().to_string()),
        ("SECRET", secret.display().to_string()),
        ("PORT", port.to_string()),
        ("HOSTPID", std::process::id().to_string()),
        ("HTTP_PROXY", format!("http://warden:token@127.0.0.1:{port}")),
        ("WARDEN_PROXY_PIPE", sock.display().to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();

    let events: Arc<Mutex<Vec<Draft>>> = Arc::new(Mutex::new(vec![]));
    let sink: Sink = {
        let events = events.clone();
        Arc::new(move |d: Draft| events.lock().unwrap().push(d))
    };
    let spec = LaunchSpec { sandbox_id: sb.clone(), cmdline: SCRIPT.to_string(), cwd: ws.clone(), env, limits: Limits { memory_mb: 512, cpu_percent: 0, max_processes: 64, low_priority: false } };
    let agent = iso.launch(&id, spec, sink).expect("the sandbox starts");

    wait_for("the first checks", Duration::from_secs(30), || ws.join("phase1").exists());
    let r = results(&ws);
    eprintln!("{r:?}");
    assert_ne!(r["secret"], "0", "a file outside the grants is not readable");
    assert_eq!(r["ro_read"], "0", "a read-only grant is readable");
    assert_ne!(r["ro_write"], "0", "a read-only grant is not writable");
    assert!(!ro.join("new").exists());
    assert_eq!(r["ws_write"], "0", "the workspace is writable");
    assert_eq!(std::fs::read_to_string(ws.join("written")).unwrap(), "x\n");
    assert_eq!(r["dev_stdout"], "0", "/dev/stdout works");
    assert_ne!(r["direct_net"], "0", "no direct network");
    assert_eq!(r["proxy"], "0", "the proxy port works");
    assert!(std::fs::read_to_string(ws.join("proxy_reply")).unwrap().contains("proxied-ok"));
    assert!(proxied.lock().unwrap().iter().any(|h| h.starts_with("GET http://example.test/")), "the request reached the daemon's socket");
    let procs: u32 = r["procs"].parse().unwrap();
    assert!(procs < 20, "only the sandbox's own processes are visible ({procs})");
    assert!(r["pid1"].contains("warden-sandbox-init"), "PID 1 is the sandbox's init: {}", r["pid1"]);
    assert_eq!(r["host_pid_visible"], "0", "this test process is not visible");
    assert_ne!(r["unshare"], "0", "seccomp refuses new namespaces");
    if let Some(open) = r.get("insideopen") {
        assert_eq!(open, "0", "disks inside the system's folders are read-only:\n{}", std::fs::read_to_string(ws.join("inside")).unwrap());
    }
    if let Some(read) = r.get("innerread") {
        assert!(r.get("inside").is_none_or(|n| n != "0"), "and it is found");
        assert_eq!(read, "0", "a disk inside /usr is shown");
        assert_ne!(r["innerwrite"], "0", "and cannot be written, though everybody may write there outside");
    }
    if let Some(vsock) = r.get("vsock97") {
        assert_eq!(vsock, "1", "no way to the computer a virtual machine runs on");
        assert_eq!(r["usualsockets"], "0", "ordinary sockets work");
    }
    // SAFETY: plain query.
    assert_eq!(r["uid"], unsafe { libc_getuid() }.to_string(), "the agent runs as the user's own uid");

    // A grant while it runs: widening waits for the next start; revoke unmounts at once.
    let extra = base.join("extra");
    std::fs::create_dir_all(&extra).unwrap();
    let e = iso.grant(&id, &extra, Access::Read).unwrap_err();
    assert!(format!("{e:#}").contains("starts"), "{e:#}");
    iso.revoke(&id, &ro).expect("revoke unmounts inside the running sandbox");
    std::fs::write(ws.join("go2"), b"").unwrap();
    wait_for("the check after revoke", Duration::from_secs(10), || ws.join("phase2").exists());
    assert_ne!(results(&ws)["ro_after_revoke"], "0", "a revoked folder is gone right away");

    // Pause freezes everything; resume lets it go on.
    let ticks = ws.join("ticks");
    wait_for("ticks", Duration::from_secs(10), || len(&ticks) > 0);
    agent.pause().expect("pause");
    std::thread::sleep(Duration::from_millis(150));
    let frozen = len(&ticks);
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(len(&ticks), frozen, "nothing runs while paused");
    agent.pause().expect("pause is idempotent");
    agent.resume().expect("resume");
    wait_for("ticks after resume", Duration::from_secs(5), || len(&ticks) > frozen);

    // Every process the monitor saw; then terminate kills all of them.
    std::thread::sleep(Duration::from_millis(400));
    let started: Vec<u32> = events.lock().unwrap().iter().filter(|d| d.action == "process.start").filter_map(|d| d.process.as_ref().map(|p| p.pid)).collect();
    assert!(started.len() >= 3, "process starts were reported: {started:?}");
    assert!(agent.stats().active_processes >= 3);
    agent.terminate().expect("terminate");
    wait_for("the sandbox to end", Duration::from_secs(10), || !agent.alive());
    std::thread::sleep(Duration::from_millis(200));
    for p in &started {
        let st = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        assert!(st.is_empty() || st.contains(") Z "), "process {p} survived terminate: {st}");
    }
    let ev = events.lock().unwrap();
    assert!(ev.iter().any(|d| d.action == "sandbox.exited"));
    assert!(ev.iter().any(|d| d.action == "terminal.output" && d.details["line"].as_str().is_some_and(|l| l.contains("hello-from-sandbox"))), "terminal output was captured");
    assert!(ev.iter().any(|d| d.action == "process.exit"));
    drop(ev);
    drop(agent);
    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&sock_dir);
}

extern "C" {
    #[link_name = "getuid"]
    fn libc_getuid() -> u32;
}

#[test]
fn sandbox_end_to_end_with_cgroup_when_available() {
    run(LinuxIsolator::new(), "cgroup");
}

#[test]
fn sandbox_end_to_end_with_the_signal_fallback() {
    run(LinuxIsolator::without_cgroups(), "signals");
}

/// Runs `script` in a sandbox of its own until nothing in it runs any more: what was recorded.
/// None where this machine starts no sandbox.
fn recorded(name: &str, script: &str) -> Option<Vec<Draft>> {
    std::env::set_var("WARDEN_SANDBOX_INIT_EXE", env!("CARGO_BIN_EXE_warden-sandbox-init"));
    let iso = LinuxIsolator::new();
    if let Some(why) = iso.probe().blocker() {
        assert!(std::env::var_os("AGENTWARDEN_CI_REQUIRE_SANDBOX").is_none(), "{why}");
        eprintln!("skipped: {why}");
        return None;
    }
    let sb = format!("e2e-{name}-{}", std::process::id());
    let ws = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(&sb);
    std::fs::create_dir_all(&ws).unwrap();
    let id = iso.create_identity(&sb).unwrap();
    iso.grant(&id, &ws, Access::Write).unwrap();
    let events: Arc<Mutex<Vec<Draft>>> = Arc::new(Mutex::new(vec![]));
    let sink: Sink = {
        let events = events.clone();
        Arc::new(move |d: Draft| events.lock().unwrap().push(d))
    };
    let env = vec![("PATH".to_string(), "/usr/local/bin:/usr/bin:/bin".to_string())];
    let limits = Limits { memory_mb: 256, cpu_percent: 0, max_processes: 32, low_priority: false };
    let agent = iso.launch(&id, LaunchSpec { sandbox_id: sb.clone(), cmdline: script.into(), cwd: ws.clone(), env, limits }, sink).expect("the sandbox starts");
    wait_for("the sandbox to end", Duration::from_secs(15), || events.lock().unwrap().iter().any(|d| d.action == "sandbox.exited"));
    drop(agent);
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(linux::socket_dir(&sb));
    let ev = std::mem::take(&mut *events.lock().unwrap());
    Some(ev)
}

/// Every new process begins as a copy of the one that made it, and a shell's `exec` puts another
/// program in its own place. The program that runs then is recorded with its command line, and
/// not again at every look.
#[test]
fn a_program_that_takes_the_place_of_another_is_recorded() {
    let Some(ev) = recorded("exec", "sleep 0.4; exec sleep 1.5") else { return };
    let starts: Vec<_> = ev.iter().filter(|d| d.action == "process.start").map(|d| {
        let p = d.process.as_ref().unwrap();
        (p.pid, p.cmdline.clone().unwrap_or_default(), d.details["exec"] == true)
    }).collect();
    let then: Vec<_> = starts.iter().filter(|s| s.1 == "sleep 1.5").collect();
    // Twice when a look falls into the change itself.
    assert!((1..=2).contains(&then.len()), "{starts:?}");
    let (pid, _, exec) = then[then.len() - 1];
    assert!(*exec && starts.iter().any(|s| s.0 == *pid && s.1.contains("exec sleep 1.5")), "in the place of the shell: {starts:?}");
}

/// Only its parent learns the exit code of the main program, and the parent ends after it: a
/// moment later, or much later when the program left others running.
#[test]
fn the_end_of_the_main_program_is_recorded_with_its_exit_code() {
    // What a program leaves running ends with it, because the terminal hangs up, unless it asked
    // not to be told (as with nohup).
    let left = "trap '' HUP; sleep 0.5; sleep";
    for (n, script, code) in [
        (1, "sleep 0.5; exit 3".to_string(), Some(3)),
        (2, "sleep 0.5; sleep 3 & exit 3".to_string(), Some(3)),
        (3, format!("{left} 0.3 & exit 3"), Some(3)),
        (4, format!("{left} 3 & exit 3"), None),
    ] {
        let Some(ev) = recorded(&format!("exit{n}"), &script) else { return };
        let ends: Vec<_> = ev.iter().filter(|d| d.action == "process.exit" && d.details["main"] == true).map(|d| d.details["exit_code"].as_i64()).collect();
        assert_eq!(ends, [code], "{script}");
        assert_eq!(ev.iter().find(|d| d.action == "sandbox.exited").unwrap().details["exit_code"], 3, "{script}");
    }
}

/// The probe either works or names why not in words a person can act on. On CI the
/// namespaces must work (the workflow switches the AppArmor restriction off).
#[test]
fn the_probe_names_a_reason_or_works() {
    std::env::set_var("WARDEN_SANDBOX_INIT_EXE", env!("CARGO_BIN_EXE_warden-sandbox-init"));
    let iso = LinuxIsolator::new();
    let p = iso.probe();
    assert!(p.helper.as_deref().is_some_and(Path::is_file), "{:?}", p.helper);
    if std::env::var_os("AGENTWARDEN_CI_REQUIRE_SANDBOX").is_some() {
        assert!(p.blocker().is_none(), "{:?}", p.blocker());
    }
    if let Some(b) = p.blocker() {
        assert!(b.starts_with("Linux sandboxing is not available"), "{b}");
    }
    let caps = iso.capabilities();
    assert!(caps.iter().any(|c| c.name == "Linux namespace sandbox"));
}
