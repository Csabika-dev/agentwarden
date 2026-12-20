//! cgroup v2 for sandboxes, without root: each launch runs in its own transient systemd
//! scope in the user's own service manager (`systemd-run --user --scope -p Delegate=yes`),
//! which the user owns. Through it AgentWarden freezes the whole sandbox (cgroup.freeze),
//! kills every process in it at once (cgroup.kill) and limits memory, CPU and tasks.
use super::pure::parse;
use super::sys::R;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const ROOT: &str = "/sys/fs/cgroup";
/// Scope names: agentwarden-<daemon pid>-<sandbox>-<nonce>.scope. The daemon pid lets a
/// later daemon find scopes whose daemon is gone (see [`cleanup_leftovers`]).
pub const PREFIX: &str = "agentwarden-";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Controllers {
    pub memory: bool,
    pub pids: bool,
    pub cpu: bool,
    pub io: bool,
}

/// What the probe found out about cgroups for this user.
#[derive(Debug, Clone)]
pub enum Mode {
    /// Transient user scopes work; the controllers listed are available to them.
    Systemd { controllers: Controllers, freeze: bool, kill: bool },
    /// No usable cgroup (no systemd user manager, or cgroup v1 only): the reason.
    None(String),
}

fn controllers_of(dir: &Path) -> Controllers {
    let s = std::fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
    let has = |c: &str| s.split_whitespace().any(|x| x == c);
    Controllers { memory: has("memory"), pids: has("pids"), cpu: has("cpu"), io: has("io") }
}

/// Runs `cmd` with a deadline; Some(stdout) when it ran and succeeded.
fn run_with_deadline(mut cmd: Command, deadline: Duration) -> Result<String, String> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let t = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if t.elapsed() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("did not finish in time".into());
            }
        }
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().chars().take(400).collect());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Environment systemd-run needs to find the user's service manager.
pub fn user_bus_env(cmd: &mut Command) {
    for k in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "PATH", "HOME", "USER", "LOGNAME"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        // SAFETY: plain query.
        cmd.env("XDG_RUNTIME_DIR", format!("/run/user/{}", unsafe { libc::getuid() }));
    }
}

pub fn probe() -> Mode {
    if !Path::new(ROOT).join("cgroup.controllers").is_file() {
        return Mode::None("this system does not use the unified cgroup v2 hierarchy".into());
    }
    let mut cmd = Command::new("systemd-run");
    cmd.env_clear();
    user_bus_env(&mut cmd);
    cmd.args(["--user", "--scope", "--quiet", "--collect", "-p", "Delegate=yes", "--", "/bin/cat", "/proc/self/cgroup"]);
    let out = match run_with_deadline(cmd, Duration::from_secs(15)) {
        Ok(o) => o,
        Err(e) => return Mode::None(format!("your user's systemd service manager could not start a scope ({e}); is this a systemd session, or is lingering off for a user without a login?")),
    };
    let Some(path) = parse::cgroup_v2_path(&out) else { return Mode::None("systemd-run did not report a cgroup".into()) };
    let scope = PathBuf::from(format!("{ROOT}{path}"));
    let Some(parent) = scope.parent() else { return Mode::None("unexpected cgroup path".into()) };
    Mode::Systemd { controllers: controllers_of(parent), freeze: parent.join("cgroup.freeze").exists(), kill: parent.join("cgroup.kill").exists() }
}

/// A sandbox's cgroup.
#[derive(Debug, Clone)]
pub struct Cg {
    pub path: PathBuf,
}

impl Cg {
    pub fn read(&self, file: &str) -> Option<String> {
        std::fs::read_to_string(self.path.join(file)).ok()
    }

    pub fn write(&self, file: &str, v: &str) -> R<()> {
        std::fs::write(self.path.join(file), v).map_err(|e| format!("writing {}: {e}", self.path.join(file).display()))
    }

    pub fn procs(&self) -> Option<Vec<u32>> {
        Some(self.read("cgroup.procs")?.lines().filter_map(|l| l.trim().parse().ok()).collect())
    }

    /// Freezes (or thaws) every process of the sandbox as one unit, including processes
    /// it starts meanwhile, and waits until the kernel reports it done.
    pub fn set_frozen(&self, on: bool, deadline: Duration) -> R<()> {
        self.write("cgroup.freeze", if on { "1" } else { "0" })?;
        let t = Instant::now();
        loop {
            let ev = self.read("cgroup.events").unwrap_or_default();
            if parse::keyed(&ev, "frozen") == Some(on as u64) {
                return Ok(());
            }
            if parse::keyed(&ev, "populated") == Some(0) {
                return Ok(()); // nothing left to freeze
            }
            if t.elapsed() > deadline {
                return Err(format!("the kernel did not report the sandbox {} within {} ms", if on { "frozen" } else { "thawed" }, deadline.as_millis()));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn kill(&self) -> R<()> {
        self.write("cgroup.kill", "1")
    }

    pub fn value(&self, file: &str, key: &str) -> Option<u64> {
        parse::keyed(&self.read(file)?, key)
    }

    pub fn number(&self, file: &str) -> Option<u64> {
        self.read(file)?.trim().parse().ok()
    }
}

/// Kills what is left in scopes of daemons that are no longer running (for example a
/// sandbox that was paused when the daemon stopped: frozen processes cannot notice that
/// their daemon is gone). Searches the user's service manager subtree only.
pub fn cleanup_leftovers() {
    // SAFETY: plain query.
    let uid = unsafe { libc::getuid() };
    let base = PathBuf::from(format!("{ROOT}/user.slice/user-{uid}.slice/user@{uid}.service"));
    let mut stack = vec![(base, 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            if let Some(rest) = name.strip_prefix(PREFIX).and_then(|r| r.strip_suffix(".scope")) {
                let daemon: Option<u32> = rest.split('-').next().and_then(|p| p.parse().ok());
                if daemon.is_some_and(|p| !super::procfs::alive(p)) {
                    let cg = Cg { path: e.path() };
                    let _ = cg.kill();
                    let _ = cg.write("cgroup.freeze", "0");
                }
            } else if depth < 3 {
                stack.push((e.path(), depth + 1));
            }
        }
    }
}
