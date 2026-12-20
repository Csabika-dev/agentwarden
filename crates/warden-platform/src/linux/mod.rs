//! Linux backend.
//!
//! Isolation without root: every launch gets its own **user, mount, PID, network, IPC,
//! UTS and cgroup namespaces** (see `init.rs`). The agent sees a private, read-only file
//! tree holding only system folders and the folders you granted (bind mounts, plus
//! **Landlock** where the kernel has ABI 2+), no other process of yours, and a network
//! namespace with nothing but loopback: its only way out is AgentWarden's proxy and AI
//! gateway, reached over Unix sockets (the counterpart of the Windows named pipes). It runs
//! as your uid with no capabilities, under **seccomp** and no_new_privs. A transient
//! **cgroup v2** scope in your own systemd user manager freezes, kills and limits the whole
//! tree; without one, pause and limits fall back to signals and are reported as degraded.
//!
//! Every capability is probed on this machine (`capabilities()`), and `launch` refuses
//! when the isolation itself cannot be built, instead of running the agent less isolated.
pub mod agent;
pub mod cgroup;
pub mod init;
pub mod journald;
pub mod landlock;
pub mod procfs;
pub mod pure;
pub mod sys;

use std::collections::{BTreeMap, HashMap};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use warden_core::platform::*;

use agent::LinuxAgent;
use pure::config::{Forward, InitConfig, Status, INIT_ENV};
use pure::plan::{self, Kind};
use pure::text::{userns_fix, UsernsKnobs};

/// The label process events carry (the Windows backend says which AppContainer rule applied).
const ISOLATION: &str = "linux:namespaces+seccomp";
const STATUS_DEADLINE: Duration = Duration::from_secs(30);

/// Where AgentWarden keeps per-user runtime files: $XDG_RUNTIME_DIR/agentwarden, or
/// /tmp/agentwarden-<uid> (mode 0700, owned by you, never through a link).
pub fn runtime_dir() -> Result<PathBuf> {
    // SAFETY: plain query.
    let uid = unsafe { libc::getuid() };
    let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| p.is_absolute() && p.is_dir());
    let dir = match base {
        Some(b) => b.join("agentwarden"),
        None => PathBuf::from(format!("/tmp/agentwarden-{uid}")),
    };
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => bail!("{} is not a plain folder; remove it", dir.display()),
        Ok(m) if m.uid() != uid => bail!("{} belongs to another user", dir.display()),
        Ok(_) => {}
        Err(_) => {
            std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        }
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

/// The folder with a sandbox's Unix sockets (made by the daemon's services).
pub fn socket_dir(sandbox_id: &str) -> PathBuf {
    let base = runtime_dir().unwrap_or_else(|_| std::env::temp_dir().join("agentwarden"));
    base.join("s").join(sandbox_id)
}

/// `proxy` or `gateway`: the socket the sandbox's proxy or AI gateway listens on.
pub fn socket_path(sandbox_id: &str, which: &str) -> PathBuf {
    socket_dir(sandbox_id).join(format!("{which}.sock"))
}

/// The sandbox helper: `warden-sandbox-init` next to the running program, or the path in
/// WARDEN_SANDBOX_INIT_EXE.
pub fn helper_path() -> Option<PathBuf> {
    let p = std::env::var_os("WARDEN_SANDBOX_INIT_EXE").map(PathBuf::from).or_else(|| std::env::current_exe().ok().map(|e| e.with_file_name("warden-sandbox-init")))?;
    std::fs::canonicalize(&p).ok().filter(|p| p.is_file())
}

/// What this machine allows, found out once.
#[derive(Debug, Clone)]
pub struct Probe {
    pub helper: Option<PathBuf>,
    /// None: namespaces work. Some(problem, fix).
    pub userns: Option<(String, Option<String>)>,
    pub landlock_abi: u32,
    pub seccomp: bool,
    pub cgroup: cgroup::Mode,
    pub journald: bool,
    pub kernel: String,
}

impl Probe {
    fn run(cgroups: bool) -> Self {
        let helper = helper_path();
        let knobs = UsernsKnobs {
            apparmor_restrict: read_knob("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").map(|v| v == 1),
            unprivileged_clone: read_knob("/proc/sys/kernel/unprivileged_userns_clone").map(|v| v == 1),
            max_user_namespaces: read_knob("/proc/sys/user/max_user_namespaces"),
        };
        let userns = match &helper {
            None => Some(("the sandbox helper warden-sandbox-init is missing next to AgentWarden's programs; rebuild or reinstall AgentWarden".to_string(), None)),
            Some(h) => {
                let mut cmd = Command::new(h);
                cmd.env_clear().env(INIT_ENV, "probe").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
                match cmd.output() {
                    Ok(o) if o.status.success() => None,
                    Ok(o) => {
                        let why = String::from_utf8_lossy(&o.stdout).trim().to_string();
                        Some((if why.is_empty() { format!("the sandbox helper failed ({})", o.status) } else { why }, userns_fix(&knobs, h)))
                    }
                    Err(e) => Some((format!("the sandbox helper could not be started: {e}"), None)),
                }
            }
        };
        let seccomp = std::fs::read_to_string("/proc/self/status").map(|s| s.lines().any(|l| l.starts_with("Seccomp:"))).unwrap_or(false);
        Probe {
            helper,
            userns,
            landlock_abi: landlock::abi(),
            seccomp,
            cgroup: if cgroups { cgroup::probe() } else { cgroup::Mode::None("cgroups were switched off for this isolator".into()) },
            journald: journald::available(),
            kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string(),
        }
    }

    /// Why a sandbox cannot be launched on this machine, if it cannot.
    pub fn blocker(&self) -> Option<String> {
        if let Some((why, fix)) = &self.userns {
            return Some(match fix {
                Some(f) => format!("Linux sandboxing is not available: {why}. {f}"),
                None => format!("Linux sandboxing is not available: {why}"),
            });
        }
        if !self.seccomp {
            return Some("Linux sandboxing is not available: this kernel has no seccomp filter support (CONFIG_SECCOMP_FILTER)".into());
        }
        None
    }
}

fn read_knob(p: &str) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

struct RealFs;
impl plan::Fs for RealFs {
    fn kind(&self, p: &Path) -> Kind {
        match std::fs::symlink_metadata(p) {
            Err(_) => Kind::Missing,
            Ok(m) if m.file_type().is_symlink() => Kind::Symlink(std::fs::read_link(p).unwrap_or_default()),
            Ok(m) if m.is_dir() => Kind::Dir,
            Ok(m) if m.is_file() => Kind::File,
            Ok(_) => Kind::Other,
        }
    }
}

pub struct LinuxIsolator {
    probe: OnceLock<Probe>,
    /// identity name -> granted path -> access. Grants become mounts at the next launch.
    grants: Mutex<HashMap<String, BTreeMap<PathBuf, Access>>>,
    /// identity name -> its running sandboxes.
    running: Mutex<HashMap<String, Vec<Weak<LinuxAgent>>>>,
    /// False: never use cgroups (to test the signal fallback).
    cgroups: bool,
}

impl Default for LinuxIsolator {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxIsolator {
    pub fn new() -> Self {
        cgroup::cleanup_leftovers();
        Self { probe: OnceLock::new(), grants: Mutex::new(HashMap::new()), running: Mutex::new(HashMap::new()), cgroups: true }
    }

    /// An isolator that never uses cgroups: pause, kill and limits take the degraded path a
    /// machine without a systemd user manager gets. For tests.
    pub fn without_cgroups() -> Self {
        Self { cgroups: false, ..Self::new() }
    }

    pub fn probe(&self) -> &Probe {
        self.probe.get_or_init(|| Probe::run(self.cgroups))
    }

    fn live(&self, id: &Identity) -> Vec<Arc<LinuxAgent>> {
        let mut r = self.running.lock().unwrap();
        let v = r.entry(id.name.clone()).or_default();
        v.retain(|w| w.upgrade().is_some_and(|a| a.alive.load(std::sync::atomic::Ordering::SeqCst)));
        v.iter().filter_map(Weak::upgrade).collect()
    }

    /// Runs the helper's `mounts` job inside a running sandbox.
    fn mount_op(&self, a: &LinuxAgent, ops: &[String]) -> Result<()> {
        let helper = self.probe().helper.clone().ok_or_else(|| anyhow!("the sandbox helper is missing"))?;
        let out = Command::new(helper).env_clear().env(INIT_ENV, "mounts").arg(a.pid1.to_string()).args(ops).stdin(Stdio::null()).output()?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }
}

impl Isolator for LinuxIsolator {
    fn os(&self) -> &'static str {
        "linux"
    }

    fn capabilities(&self) -> Vec<Capability> {
        use CapStatus::*;
        let p = self.probe();
        let mut v = vec![];
        let ns_ok = p.blocker().is_none();
        match (&p.userns, ns_ok) {
            (_, true) => v.push(Capability::new("isolation", "Linux namespace sandbox", Working, "Each start gets its own user, mount, PID, network, IPC and UTS namespaces. The agent runs as your user id with no capabilities (a nested user namespace), under no_new_privs and a seccomp filter.")),
            (Some((why, Some(fix))), false) => v.push(Capability::new("isolation", "Linux namespace sandbox", NeedsAdmin, &format!("Not available: {why}. Agents are not started until this is fixed. {fix}"))),
            _ => v.push(Capability::new("isolation", "Linux namespace sandbox", Unsupported, &format!("Not available on this machine: {}. Agents are not started.", p.blocker().unwrap_or_default()))),
        }
        v.push(Capability::new("isolation", "Seccomp filter", if p.seccomp { Working } else { Unsupported },
            "Refuses namespace changes (unshare, setns, clone with namespace flags), mounts, kernel modules, kexec, keyrings, bpf, perf events, userfaultfd, io_uring, ptrace attach and typing into terminals (TIOCSTI)."));
        match &p.cgroup {
            cgroup::Mode::Systemd { controllers: c, freeze, kill } => {
                let mut missing = vec![];
                for (on, name) in [(c.memory, "memory"), (c.cpu, "cpu"), (c.pids, "pids")] {
                    if !on {
                        missing.push(name);
                    }
                }
                let detail = "Each start runs in its own transient systemd user scope (cgroup v2): memory limit (memory.max, no swap; a process that goes over it is stopped by the kernel, where Windows refuses the allocation), CPU quota (cpu.max), low-impact mode (cpu.weight and nice 10), and a task limit (pids.max). Linux counts threads as tasks, so the process limit is applied as 16 tasks per allowed process.";
                if missing.is_empty() {
                    v.push(Capability::new("isolation", "cgroup v2 limits", Working, detail));
                } else {
                    v.push(Capability::new("isolation", "cgroup v2 limits", Partial, &format!("{detail} Not delegated to your user session, so not enforced: {}. One-time fix, as administrator: sudo mkdir -p /etc/systemd/system/user@.service.d && printf '[Service]\\nDelegate=cpu cpuset io memory pids\\n' | sudo tee /etc/systemd/system/user@.service.d/delegate.conf && sudo systemctl daemon-reload, then log out and in again.", missing.join(", "))));
                }
                let pause = if *freeze { Working } else { Partial };
                v.push(Capability::new("process", "Pause / resume / terminate", pause, if *freeze {
                    if *kill { "Pause freezes the sandbox's cgroup as one unit (cgroup.freeze; nothing inside can thaw it). Terminate kills every process at once (cgroup.kill). If the freeze is not confirmed the sandbox is terminated instead." }
                    else { "Pause freezes the sandbox's cgroup (cgroup.freeze). Terminate kills the sandbox's PID 1, which ends every process in its PID namespace (this kernel has no cgroup.kill)." }
                } else { "This kernel has no cgroup freezer (before 5.2): pause stops every process with SIGSTOP and verifies it; if that fails the sandbox is terminated instead. Terminate kills the sandbox's PID 1, which ends every process in it." }));
            }
            cgroup::Mode::None(why) => {
                v.push(Capability::new("isolation", "cgroup v2 limits", Partial, &format!("Not enforced: {why}. Without a cgroup, memory, CPU and process limits are not applied (low-impact mode still lowers priority with nice 10). Fix: run AgentWarden in a systemd user session (or enable lingering: loginctl enable-linger).")));
                v.push(Capability::new("process", "Pause / resume / terminate", Partial, "Degraded without a cgroup: pause stops every process of the sandbox's PID namespace with SIGSTOP and verifies twice that all are stopped and none uses CPU; if that fails the sandbox is terminated instead. Terminate kills the sandbox's PID 1, which ends every process in it."));
            }
        }
        v.push(Capability::new("isolation", "Hardware VM", Unsupported, "Not used: namespaces work without root. A microVM tier is not in this build."));
        v.push(Capability::new("filesystem", "Filesystem grants (private mount tree)", if ns_ok { Working } else { Unsupported },
            "Each start builds a private, read-only root: system folders (/usr, /etc, /opt, ...) read-only, your granted folders read-only or read/write at their own paths, a private /tmp, a minimal /dev and a /proc of the sandbox only. Your home folder, /run (D-Bus, Docker, display sockets), /var and /sys are not there. Grants never go through a symbolic link. A grant added while the agent runs takes effect at its next start (made read-only right away if it was narrowed); revoking unmounts the folder inside the running sandbox at once."));
        v.push(if p.landlock_abi >= 2 {
            Capability::new("filesystem", "Landlock", Working, &format!("Second layer under the mount tree (Landlock ABI {}): the same folders with the same rights, enforced by the kernel's own access checks.", p.landlock_abi))
        } else if p.landlock_abi == 1 {
            Capability::new("filesystem", "Landlock", Unsupported, "This kernel has Landlock ABI 1 (5.13 to 5.18), which refuses moving files between folders and would break tools; not used. The mount tree alone enforces grants. Kernel 5.19 or later enables it.")
        } else {
            Capability::new("filesystem", "Landlock", Unsupported, "This kernel has no Landlock (5.13+, enabled with lsm=landlock); the mount tree alone enforces grants.")
        });
        v.push(Capability::new("filesystem", "File change monitoring", Working, "Creates, modifications, renames and deletes in the workspace and granted folders (inotify). Very large trees can exceed fs.inotify.max_user_watches; that is reported as a monitor error."));
        v.push(Capability::new("filesystem", "File read monitoring", Unsupported, "Seeing individual file reads needs fanotify with administrator rights; not in this build."));
        v.push(Capability::new("filesystem", "Denied-access logging", Partial, "The kernel refuses access outside grants (the files are simply not there), but the refusal itself is only visible when the agent reports it."));
        v.push(Capability::new("process", "Process monitoring", Partial, "Process starts and exits in the sandbox with path, parent and full command line, read every 100 ms from its cgroup (or PID namespace) and /proc. A process that starts and ends within one interval can be missed; exit codes are known for the agent's main program only (Linux tells a process's parent, not an observer)."));
        v.push(Capability::new("process", "Terminal output capture", Working, "The agent runs on a terminal (pty) AgentWarden reads line by line; colour codes are removed."));
        v.push(Capability::new("network", "Network isolation", if ns_ok { Working } else { Unsupported }, "Own network namespace with nothing but loopback: no route to the internet, the LAN or your machine's other services."));
        v.push(Capability::new("network", "Proxy enforcement (Unix socket)", if ns_ok { Working } else { Unsupported }, "The only way out is AgentWarden's proxy and AI gateway, over Unix sockets shown read-only inside the sandbox, so the proxy cannot be bypassed."));
        v.push(Capability::new("network", "TCP proxy for third-party agents", if ns_ok { Working } else { Unsupported }, "HTTP(S)_PROXY and the AI gateway on 127.0.0.1 inside the sandbox are passed on to those sockets by the sandbox's init process; no exemption or administrator step is needed."));
        v.push(Capability::new("logging", "systemd journal mirror", if p.journald { Working } else { Unsupported }, if p.journald { "High and critical events are mirrored to the systemd journal (SYSLOG_IDENTIFIER=agentwarden; journalctl -t agentwarden)." } else { "No systemd journal on this machine; events stay in AgentWarden's own audit log." }));
        v.push(Capability::new("secrets", "API key storage", Partial, "Stored in a file only your user can read (mode 0600, folder 0700). Unlike Windows DPAPI it is not encrypted: any program running as you can read it. Sandboxed agents cannot (the file is not in their file tree) and never receive the key."));
        v.push(Capability::new("monitoring", "Screen snapshots", Unsupported, "Sandboxed agents are headless; no display socket is shown inside the sandbox."));
        v.push(Capability::new("monitoring", "Clipboard monitoring", Unsupported, "Not observable; sandboxed agents have no access to the display server and so no clipboard."));
        v.push(Capability::new("desktop", "Tray icon", Unsupported, "No Linux tray icon in this build; the dashboard runs in any browser."));
        if !p.kernel.is_empty() {
            v.push(Capability::new("system", "Kernel", Working, &format!("Linux {}", p.kernel)));
        }
        v
    }

    fn create_identity(&self, sandbox_id: &str) -> Result<Identity> {
        let short: String = sandbox_id.chars().take(40).collect();
        Ok(Identity { name: format!("agentwarden.{short}"), sid: format!("linux-userns:{short}") })
    }

    fn delete_identity(&self, id: &Identity) -> Result<()> {
        self.grants.lock().unwrap().remove(&id.name);
        let _ = std::fs::remove_dir_all(socket_dir(id.name.trim_start_matches("agentwarden.")));
        Ok(())
    }

    fn grant(&self, id: &Identity, path: &Path, access: Access) -> Result<()> {
        let md = std::fs::symlink_metadata(path).with_context(|| format!("{} not found", path.display()))?;
        if md.file_type().is_symlink() {
            bail!("{} is a link (symbolic link); AgentWarden does not grant access through links", path.display());
        }
        let path = path.to_path_buf();
        // A running sandbox keeps its mount tree: only narrowing works right away.
        for a in self.live(id) {
            let mounted = a.mounted.lock().unwrap().get(&path).copied();
            match (mounted, access) {
                (Some(true), Access::Write) | (Some(false), Access::Read) => {}
                (Some(true), Access::Read) => {
                    self.mount_op(&a, &[format!("r:{}", path.display())]).context("making the folder read-only inside the running sandbox")?;
                    a.mounted.lock().unwrap().insert(path.clone(), false);
                }
                _ => bail!("{} cannot be added while the agent runs: on Linux a new or widened folder grant takes effect when the agent starts. Stop the agent, then grant it", path.display()),
            }
        }
        self.grants.lock().unwrap().entry(id.name.clone()).or_default().insert(path, access);
        Ok(())
    }

    fn revoke(&self, id: &Identity, path: &Path) -> Result<AclReport> {
        let mut rep = AclReport::default();
        let mut errors = vec![];
        for a in self.live(id) {
            let targets: Vec<PathBuf> = a.mounted.lock().unwrap().keys().filter(|m| m.starts_with(path)).cloned().collect();
            if targets.is_empty() {
                if a.mounted.lock().unwrap().keys().any(|m| path.starts_with(m)) {
                    rep.warnings.push(format!("{}: still reachable inside the running sandbox through a granted folder above it", path.display()));
                }
                continue;
            }
            let ops: Vec<String> = targets.iter().map(|t| format!("u:{}", t.display())).collect();
            match self.mount_op(&a, &ops) {
                Ok(()) => {
                    let mut m = a.mounted.lock().unwrap();
                    for t in &targets {
                        m.remove(t);
                    }
                }
                Err(e) => errors.push(format!("unmounting {} inside the running sandbox: {e:#}", path.display())),
            }
        }
        if !errors.is_empty() {
            bail!("revoking {} is incomplete: {}", path.display(), errors.join("; "));
        }
        if let Some(g) = self.grants.lock().unwrap().get_mut(&id.name) {
            g.remove(path);
        }
        Ok(rep)
    }

    fn repair(&self, _id: &Identity, path: &Path) -> Result<AclReport> {
        // The agent runs as you, so whatever it made is yours; it may have taken its own
        // permissions away (a folder with mode 000 cannot be emptied). Give folders back
        // rwx and files rw for you, so the workspace can be wiped or deleted.
        let mut rep = AclReport::default();
        let Ok(md) = std::fs::symlink_metadata(path) else { return Ok(rep) };
        if md.file_type().is_symlink() {
            rep.warnings.push(format!("{}: is now a link (symbolic link); it was not followed, and what it points to was left unchanged", path.display()));
            return Ok(rep);
        }
        // SAFETY: plain query.
        let uid = unsafe { libc::getuid() };
        let mut errors = vec![];
        let mut stack = vec![path.to_path_buf()];
        let mut first = true;
        while let Some(p) = stack.pop() {
            let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
            if m.file_type().is_symlink() || m.uid() != uid {
                continue;
            }
            let want = if m.is_dir() { 0o700 } else { 0o600 };
            let mode = m.permissions().mode() & 0o7777;
            if mode & want != want || mode & 0o6000 != 0 {
                match std::fs::set_permissions(&p, std::fs::Permissions::from_mode((mode | want) & !0o6000)) {
                    Ok(()) => rep.repaired.push(p.display().to_string()),
                    Err(e) => errors.push(format!("{}: {e}", p.display())),
                }
            }
            if m.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&p) {
                    stack.extend(rd.flatten().map(|e| e.path()));
                }
            }
            first = false;
        }
        let _ = first;
        rep.repaired_count = rep.repaired.len();
        if rep.repaired.len() > 25 {
            let more = rep.repaired.len() - 25;
            rep.repaired.truncate(25);
            rep.repaired.push(format!("and {more} more"));
        }
        if !errors.is_empty() {
            bail!("resetting sandbox-made permissions in {} is incomplete: {}", path.display(), errors.join("; "));
        }
        Ok(rep)
    }

    fn launch(&self, id: &Identity, spec: LaunchSpec, sink: Sink) -> Result<Arc<dyn RunningAgent>> {
        let a = self.launch_inner(id, spec, sink)?;
        self.running.lock().unwrap().entry(id.name.clone()).or_default().push(Arc::downgrade(&a));
        Ok(a)
    }

    fn loopback_enabled(&self, _id: &Identity) -> bool {
        // Loopback inside the sandbox reaches the proxy and gateway (see the TCP proxy capability).
        self.probe().blocker().is_none()
    }

    fn request_loopback(&self, _id: &Identity) -> Result<()> {
        bail!("not needed on Linux: HTTP(S)_PROXY on 127.0.0.1 already works inside the sandbox")
    }
}

/// The port in an URL like `http://user:secret@127.0.0.1:4100` or `http://127.0.0.1:4100/`.
fn port_of(url: &str) -> Option<u16> {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let host = rest.split('/').next()?;
    let host = host.rsplit('@').next()?;
    if !host.starts_with("127.0.0.1:") {
        return None;
    }
    host.rsplit(':').next()?.parse().ok()
}

fn env_of<'a>(env: &'a [(String, String)], k: &str) -> Option<&'a str> {
    env.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
}

/// The forwards the daemon's environment asks for: the proxy port to the proxy socket,
/// the gateway port to the gateway socket.
fn forwards(env: &[(String, String)]) -> Vec<Forward> {
    let mut out = vec![];
    for (url_var, sock_var) in [("HTTP_PROXY", "WARDEN_PROXY_PIPE"), ("ANTHROPIC_BASE_URL", "WARDEN_GATEWAY_PIPE")] {
        if let (Some(port), Some(sock)) = (env_of(env, url_var).and_then(port_of), env_of(env, sock_var)) {
            if sock.starts_with('/') && !out.iter().any(|f: &Forward| f.port == port) {
                out.push(Forward { port, socket: sock.into() });
            }
        }
    }
    out
}

/// A pseudo-terminal: (master for the daemon, slave for the sandbox).
fn open_pty() -> Result<(OwnedFd, OwnedFd)> {
    // SAFETY: standard POSIX pty sequence; every descriptor is owned below.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if m < 0 {
            bail!("{}", sys::last_err("opening a terminal for the agent"));
        }
        let master = OwnedFd::from_raw_fd(m);
        if libc::grantpt(m) != 0 || libc::unlockpt(m) != 0 {
            bail!("{}", sys::last_err("preparing the agent's terminal"));
        }
        let mut name = [0 as libc::c_char; 128];
        if libc::ptsname_r(m, name.as_mut_ptr(), name.len()) != 0 {
            bail!("{}", sys::last_err("naming the agent's terminal"));
        }
        let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if s < 0 {
            bail!("{}", sys::last_err("opening the agent's terminal"));
        }
        let slave = OwnedFd::from_raw_fd(s);
        // No "\r\n" for "\n", no echo: the output is read as text, not shown on a screen.
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(s, &mut t) == 0 {
            t.c_oflag &= !libc::ONLCR;
            t.c_lflag &= !(libc::ECHO | libc::ECHONL);
            libc::tcsetattr(s, libc::TCSANOW, &t);
        }
        let ws = libc::winsize { ws_row: 50, ws_col: 200, ws_xpixel: 0, ws_ypixel: 0 };
        libc::ioctl(s, libc::TIOCSWINSZ, &ws);
        Ok((master, slave))
    }
}

/// The main program inside the sandbox: the first child of its PID 1.
fn find_main(pid1: u32) -> u32 {
    for _ in 0..50 {
        if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid1}/task/{pid1}/children")) {
            if let Some(p) = s.split_whitespace().next().and_then(|p| p.parse().ok()) {
                return p;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    0
}

impl LinuxIsolator {
    fn launch_inner(&self, id: &Identity, spec: LaunchSpec, sink: Sink) -> Result<Arc<LinuxAgent>> {
        let probe = self.probe().clone();
        if let Some(why) = probe.blocker() {
            bail!("{why}");
        }
        let helper = probe.helper.clone().ok_or_else(|| anyhow!("the sandbox helper is missing"))?;
        let grants: Vec<(PathBuf, bool)> = self.grants.lock().unwrap().get(&id.name).map(|g| g.iter().map(|(p, a)| (p.clone(), *a == Access::Write)).collect()).unwrap_or_default();
        let sockets = socket_dir(&spec.sandbox_id);
        let mounts = plan::plan(&RealFs, &grants, Some(&sockets)).map_err(|e| anyhow!("{e}"))?;
        let mounted: BTreeMap<PathBuf, bool> = grants.iter().cloned().collect();
        let nonce = format!("{:08x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0) ^ std::process::id());
        let safe_id: String = spec.sandbox_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(40).collect();
        let run_dir = runtime_dir()?.join(format!("run-{safe_id}-{nonce}"));
        std::fs::create_dir_all(run_dir.join("root")).with_context(|| format!("creating {}", run_dir.display()))?;
        // SAFETY: plain queries.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let cfg = InitConfig {
            sandbox_id: spec.sandbox_id.clone(),
            uid,
            gid,
            root: run_dir.join("root"),
            mounts,
            cwd: spec.cwd.clone(),
            argv: vec!["/bin/sh".into(), "-c".into(), spec.cmdline.clone()],
            env: spec.env.clone(),
            forwards: forwards(&spec.env),
            landlock: probe.landlock_abi >= 2,
            seccomp: true,
            low_priority: spec.limits.low_priority,
            hostname: "agentwarden".into(),
        };
        let (master, slave) = open_pty()?;
        let unit = format!("{}{}-{safe_id}-{nonce}", cgroup::PREFIX, std::process::id());
        let mut cmd = match &probe.cgroup {
            cgroup::Mode::Systemd { controllers: c, .. } => {
                let mut cmd = Command::new("systemd-run");
                cmd.env_clear();
                cgroup::user_bus_env(&mut cmd);
                cmd.args(["--user", "--scope", "--quiet", "--collect", "-p", "Delegate=yes"]).arg(format!("--unit={unit}"));
                let l = &spec.limits;
                if c.memory {
                    cmd.args(["-p".to_string(), format!("MemoryMax={}M", l.memory_mb.max(64)), "-p".into(), "MemorySwapMax=0".into()]);
                }
                if c.pids {
                    cmd.args(["-p".to_string(), format!("TasksMax={}", l.max_processes.max(1) as u64 * 16 + 32)]);
                }
                if c.cpu {
                    if l.cpu_percent > 0 && l.cpu_percent < 100 {
                        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as u32;
                        cmd.args(["-p".to_string(), format!("CPUQuota={}%", l.cpu_percent * cpus)]);
                    }
                    if l.low_priority {
                        cmd.args(["-p", "CPUWeight=10"]);
                    }
                }
                cmd.arg("--").arg(&helper);
                cmd
            }
            cgroup::Mode::None(_) => {
                let mut cmd = Command::new(&helper);
                cmd.env_clear();
                cmd
            }
        };
        cmd.env(INIT_ENV, "run").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::from(slave));
        let mut child = cmd.spawn().with_context(|| format!("starting the sandbox helper {}", helper.display()))?;
        let cleanup = |child: &mut std::process::Child| {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir(run_dir.join("root"));
            let _ = std::fs::remove_dir(&run_dir);
        };
        let mut lifeline = child.stdin.take().expect("piped");
        if let Err(e) = std::io::Write::write_all(&mut lifeline, &cfg.encode()) {
            cleanup(&mut child);
            bail!("handing the settings to the sandbox helper failed: {e}");
        }
        // Status lines until the agent runs or something failed.
        let out = child.stdout.take().expect("piped");
        let (tx, rx) = std::sync::mpsc::channel::<Status>();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                if let Ok(s) = serde_json::from_str::<Status>(&line) {
                    if tx.send(s).is_err() {
                        break;
                    }
                }
            }
        });
        let mut pid1 = 0u32;
        let deadline = std::time::Instant::now() + STATUS_DEADLINE;
        let running = loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left) {
                Ok(Status::Forked { pid1: p }) => pid1 = p,
                Ok(Status::Running { landlock_abi, seccomp }) => break Ok((landlock_abi, seccomp)),
                Ok(Status::Error { message }) => break Err(anyhow!("{message}")),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break Err(anyhow!("the sandbox did not start within {} s", STATUS_DEADLINE.as_secs())),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let st = child.try_wait().ok().flatten();
                    break Err(anyhow!("the sandbox helper ended before the agent started{}", st.map(|s| format!(" ({s})")).unwrap_or_default()));
                }
            }
        };
        let (landlock_abi, seccomp) = match running {
            Ok(r) => r,
            Err(e) => {
                cleanup(&mut child);
                return Err(e.context("the sandbox could not be started"));
            }
        };
        // The scope the service manager made for this launch; it must really be ours.
        let cg = match &probe.cgroup {
            cgroup::Mode::Systemd { .. } => {
                let path = std::fs::read_to_string(format!("/proc/{}/cgroup", child.id())).ok().and_then(|s| pure::parse::cgroup_v2_path(&s));
                match path.filter(|p| p.ends_with(&format!("/{unit}.scope"))) {
                    Some(p) => Some(cgroup::Cg { path: PathBuf::from(format!("{}{p}", cgroup::ROOT)) }),
                    None => {
                        cleanup(&mut child);
                        bail!("the sandbox was not placed in its own control group ({unit}.scope), so it could not be paused or limited; it was stopped");
                    }
                }
            }
            cgroup::Mode::None(_) => None,
        };
        let main = find_main(pid1);
        let agent = Arc::new(LinuxAgent::new(child.id(), pid1, main, cg, child, lifeline, mounted, run_dir.clone()));
        if landlock_abi == 0 && probe.landlock_abi >= 2 {
            sink(warden_core::event::Draft::new("sandbox", "monitor.error", "os-monitor").sandbox(&spec.sandbox_id).result("error").severity(warden_core::event::Severity::Medium)
                .details(serde_json::json!({ "message": "Landlock was expected but not applied; the mount tree alone enforces grants for this run" })));
        }
        let _ = seccomp;
        {
            let (sink, sb, pid) = (sink.clone(), spec.sandbox_id.clone(), agent.pid());
            std::thread::Builder::new().name(format!("out-{sb}")).spawn(move || agent::read_output(master, pid, sb, sink))?;
        }
        {
            let (weak, sink, sb) = (Arc::downgrade(&agent), sink.clone(), spec.sandbox_id.clone());
            std::thread::Builder::new().name(format!("mon-{sb}")).spawn(move || agent::monitor(weak, sb, sink, ISOLATION))?;
        }
        Ok(agent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_and_forwards_come_from_the_daemons_environment() {
        assert_eq!(port_of("http://warden:aw-sbx-1@127.0.0.1:4100"), Some(4100));
        assert_eq!(port_of("http://127.0.0.1:4200/"), Some(4200));
        assert_eq!(port_of("http://example.com:80"), None, "only loopback is forwarded");
        let env: Vec<(String, String)> = [("HTTP_PROXY", "http://warden:t@127.0.0.1:4100"), ("WARDEN_PROXY_PIPE", "/run/user/1/agentwarden/s/x/proxy.sock"), ("ANTHROPIC_BASE_URL", "http://127.0.0.1:4200"), ("WARDEN_GATEWAY_PIPE", r"\\.\pipe\x")]
            .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let f = forwards(&env);
        assert_eq!(f, vec![Forward { port: 4100, socket: "/run/user/1/agentwarden/s/x/proxy.sock".into() }], "a Windows pipe name is never a socket");
    }

    #[test]
    fn identities_and_grants() {
        let iso = LinuxIsolator { probe: OnceLock::new(), grants: Mutex::new(HashMap::new()), running: Mutex::new(HashMap::new()), cgroups: false };
        let id = iso.create_identity("abc").unwrap();
        assert_eq!(id.name, "agentwarden.abc");
        let dir = std::env::temp_dir().join(format!("aw-lx-grant-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        iso.grant(&id, &dir, Access::Write).unwrap();
        iso.grant(&id, &dir, Access::Read).unwrap();
        assert_eq!(iso.grants.lock().unwrap()[&id.name][&dir], Access::Read, "a grant replaces the earlier one");
        let link = dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(format!("{:#}", iso.grant(&id, &link, Access::Read).unwrap_err()).contains("is a link"));
        iso.revoke(&id, &dir).unwrap();
        assert!(iso.grants.lock().unwrap()[&id.name].is_empty());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repair_gives_you_back_what_the_agent_locked() {
        let dir = std::env::temp_dir().join(format!("aw-lx-repair-{}", std::process::id()));
        let locked = dir.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("f"), b"x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let iso = LinuxIsolator::new();
        let id = iso.create_identity("r").unwrap();
        let rep = iso.repair(&id, &dir).unwrap();
        assert!(rep.repaired_count >= 1, "{rep:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn seccomp_numbers_match_the_c_library() {
        #[cfg(target_arch = "x86_64")]
        let n = pure::seccomp::numbers(pure::seccomp::Arch::X86_64);
        #[cfg(target_arch = "aarch64")]
        let n = pure::seccomp::numbers(pure::seccomp::Arch::Aarch64);
        assert_eq!(n.clone as libc::c_long, libc::SYS_clone);
        assert_eq!(n.ptrace as libc::c_long, libc::SYS_ptrace);
        assert_eq!(n.ioctl as libc::c_long, libc::SYS_ioctl);
        let want: &[(&str, libc::c_long)] = &[("unshare", libc::SYS_unshare), ("setns", libc::SYS_setns), ("mount", libc::SYS_mount), ("umount2", libc::SYS_umount2), ("pivot_root", libc::SYS_pivot_root), ("keyctl", libc::SYS_keyctl), ("add_key", libc::SYS_add_key), ("bpf", libc::SYS_bpf), ("init_module", libc::SYS_init_module), ("finit_module", libc::SYS_finit_module), ("perf_event_open", libc::SYS_perf_event_open), ("userfaultfd", libc::SYS_userfaultfd), ("open_by_handle_at", libc::SYS_open_by_handle_at), ("kexec_load", libc::SYS_kexec_load), ("reboot", libc::SYS_reboot), ("swapon", libc::SYS_swapon), ("chroot", libc::SYS_chroot)];
        for (name, nr) in want {
            let got = n.denied.iter().find(|d| d.0 == *name).unwrap_or_else(|| panic!("{name} is denied")).1;
            assert_eq!(got as libc::c_long, *nr, "{name}");
        }
    }

    #[test]
    fn the_probe_names_a_reason_or_works() {
        // Unit tests run from target/<profile>/deps; the helper is built one folder up.
        let built = std::env::current_exe().unwrap().parent().and_then(|d| d.parent()).map(|d| d.join("warden-sandbox-init"));
        if let Some(h) = built.filter(|h| h.is_file()) {
            std::env::set_var("WARDEN_SANDBOX_INIT_EXE", h);
        } else if std::env::var_os("AGENTWARDEN_CI_REQUIRE_SANDBOX").is_some() {
            panic!("the sandbox helper was not built next to the tests");
        }
        let p = Probe::run(true);
        // On CI the namespaces must work (the workflow switches the AppArmor restriction off).
        if std::env::var_os("AGENTWARDEN_CI_REQUIRE_SANDBOX").is_some() {
            assert!(p.blocker().is_none(), "{:?}", p.blocker());
        }
        if let Some(b) = p.blocker() {
            assert!(b.starts_with("Linux sandboxing is not available"), "{b}");
        }
        let caps = LinuxIsolator::new().capabilities();
        assert!(caps.iter().any(|c| c.name == "Linux namespace sandbox"));
    }
}
