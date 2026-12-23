//! macOS backend: Seatbelt (`sandbox-exec` with a generated profile) + a process group
//! per launch, everything per user and without administrator rights.
//!
//! | Windows reference          | macOS here                                                      |
//! |----------------------------|-----------------------------------------------------------------|
//! | AppContainer SID           | a named identity whose rules are its own generated SBPL profile |
//! | ACL grants / revoke        | read or read/write rules in the profile (applied at launch)    |
//! | no network capability      | `(deny default)`: no sockets except this sandbox's channels    |
//! | Job Object                 | a new session and process group + tracking of leavers          |
//! | job freeze                 | SIGSTOP of every member, checked, and watched while paused     |
//! | job limits                 | AgentWarden enforces memory and process count on each scan     |
//! | job completion port        | kqueue process events + a 100 ms scan (libproc, sysctl)        |
//! | stdout pipe                | a pty, ANSI escapes removed                                    |
//! | Event Log                  | syslog(3), which macOS stores in Unified Logging              |
//!
//! The pure parts (profile text, launch helpers, lsof parsing, the LaunchAgent file)
//! compile on every OS so their tests run everywhere; the rest only on macOS.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

pub mod launchd;
pub mod launchspec;
pub mod lsof;
pub mod profile;
pub mod sockets;

#[cfg(target_os = "macos")]
mod agent;
#[cfg(target_os = "macos")]
mod sys;
#[cfg(all(test, target_os = "macos"))]
mod tests;

#[cfg(target_os = "macos")]
pub use imp::*;
#[cfg(target_os = "macos")]
pub use sockets::{socket_dir, socket_path};

/// Where Apple ships the Seatbelt command-line front end.
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

#[cfg(target_os = "macos")]
mod imp {
    use std::collections::HashMap;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex, OnceLock, Weak};
    use std::time::Duration;

    use anyhow::{anyhow, bail, Context, Result};
    use warden_core::event::Severity;
    use warden_core::platform::{Access, AclReport, CapStatus, Capability, Identity, Isolator, LaunchSpec, RunningAgent, Sink};

    use super::agent::{self, MacAgent, Root};
    use super::launchspec::{channels, environment};
    use super::profile::{self, Profile, ProfileSpec};
    use super::sys;
    use super::SANDBOX_EXEC;

    // ------------------------------------------------------------ start-up probe

    /// What this Mac proved at first use: that the full profile compiles and confines a
    /// process, and whether Seatbelt can tell which processes belong to a launch.
    pub struct Probe {
        pub seatbelt: std::result::Result<(), String>,
        pub membership: bool,
    }

    fn random_hex(n: usize) -> String {
        use std::io::Read;
        let mut b = vec![0u8; n];
        if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
            // Not secret, only unique: time and pid are enough then.
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            return format!("{:x}{:x}", t, std::process::id());
        }
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn real_home() -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute()).and_then(|h| std::fs::canonicalize(h).ok())
    }

    fn system_paths() -> Vec<PathBuf> {
        let mut v = vec![];
        for p in profile::SYSTEM_READ {
            if let Ok(c) = std::fs::canonicalize(p) {
                if !v.contains(&c) {
                    v.push(c);
                }
            }
        }
        v
    }

    fn run_probe() -> Probe {
        if !Path::new(SANDBOX_EXEC).exists() {
            return Probe { seatbelt: Err(format!("{SANDBOX_EXEC} is missing on this Mac")), membership: false };
        }
        let base = std::env::temp_dir().join(format!("agentwarden-probe-{}-{}", std::process::id(), random_hex(4)));
        let Some((spec, nonce)) = probe_spec(&base) else {
            return Probe { seatbelt: Err("could not create a temporary folder for the Seatbelt check".into()), membership: false };
        };
        let res = probe_with(&spec, &nonce);
        let _ = std::fs::remove_dir_all(&base);
        res
    }

    /// The profile the start-up check runs under, with its folders made below `base`, and
    /// the marker it carries. None: the folders could not be made.
    pub(crate) fn probe_spec(base: &Path) -> Option<(ProfileSpec, String)> {
        let (r, w) = (base.join("r"), base.join("w"));
        std::fs::create_dir_all(&r).and_then(|_| std::fs::create_dir_all(&w)).ok()?;
        let (r, w) = (std::fs::canonicalize(&r).unwrap_or(r), std::fs::canonicalize(&w).unwrap_or(w));
        let nonce = random_hex(12);
        // Every part of the grammar a real launch can use, so a launch never meets a
        // profile this Mac cannot compile.
        let spec = ProfileSpec {
            read: vec![r],
            write: vec![w.clone()],
            sockets: vec![w.join("probe.sock")],
            connect_ports: vec![9],
            tty: Some("/dev/ttys999".into()),
            marker: Some(nonce.clone()),
            home: real_home(),
            system: system_paths(),
        };
        Some((spec, nonce))
    }

    /// How a process ended, in words: its exit code or the signal that ended it.
    pub(crate) fn ended(status: std::process::ExitStatus) -> String {
        use std::os::unix::process::ExitStatusExt;
        match (status.code(), status.signal()) {
            (Some(c), _) => format!("it ended with exit code {c}"),
            (None, Some(s)) => format!("it was ended by signal {s}{}", if s == libc::SIGKILL || s == libc::SIGABRT { " (the system stops a program this way when it cannot load it, for example when the profile hides a system file it needs)" } else { "" }),
            _ => "it ended".to_string(),
        }
    }

    fn probe_with(spec: &ProfileSpec, nonce: &str) -> Probe {
        let prof = match profile::build(spec) {
            Ok(p) => p,
            Err(e) => return Probe { seatbelt: Err(format!("building the profile: {e:#}")), membership: false },
        };
        let mut child = match Command::new(SANDBOX_EXEC).args(prof.args()).arg("/bin/sleep").arg("30").env_clear().env("PATH", super::launchspec::DEFAULT_PATH).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => return Probe { seatbelt: Err(format!("could not run {SANDBOX_EXEC}: {e}")), membership: false },
        };
        let pid = child.id();
        // Running "sleep" means sandbox-exec compiled and applied the profile and exec'd.
        // A busy machine (a CI runner) may take a few seconds for the first start.
        let mut running = false;
        let mut status = None;
        let mut last_name = None;
        for _ in 0..1000 {
            if let Ok(Some(s)) = child.try_wait() {
                status = Some(s);
                break;
            }
            last_name = sys::name(pid).or(last_name);
            if last_name.as_deref() == Some("sleep") {
                running = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !running {
            let how = match status {
                Some(s) => ended(s),
                None => format!("it was still running as \"{}\" after 10 seconds", last_name.as_deref().unwrap_or("?")),
            };
            let _ = child.kill();
            let out = child.wait_with_output().ok();
            let err = out.map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string()).unwrap_or_default();
            let said = if err.is_empty() { "sandbox-exec said nothing".to_string() } else { format!("sandbox-exec said: {err}") };
            return Probe { seatbelt: Err(format!("Seatbelt refused the profile or could not confine a process here: {how}; {said}")), membership: false };
        }
        let (yes, no) = profile::marker_paths(nonce);
        let me = std::process::id();
        let membership = sys::sandboxed(pid) == Some(true) && sys::has_marker(pid, &yes, &no) == Some(true) && sys::has_marker(me, &yes, &no) == Some(false);
        let _ = child.kill();
        let _ = child.wait();
        Probe { seatbelt: Ok(()), membership }
    }

    pub fn probe() -> &'static Probe {
        static P: OnceLock<Probe> = OnceLock::new();
        P.get_or_init(run_probe)
    }

    // ------------------------------------------------------------ identities

    struct Grant {
        /// As given (used to match a later revoke of the same path).
        given: PathBuf,
        /// Links resolved: what the profile names.
        real: PathBuf,
        access: Access,
    }

    #[derive(Default)]
    struct IdState {
        grants: Vec<Grant>,
        /// The daemon's own per-sandbox proxy and gateway ports over TCP.
        tcp: bool,
        running: Vec<Weak<MacAgent>>,
    }

    pub struct MacIsolator {
        ids: Mutex<HashMap<String, IdState>>,
    }

    impl MacIsolator {
        pub fn new() -> Self {
            Self { ids: Mutex::new(HashMap::new()) }
        }
    }

    impl Default for MacIsolator {
        fn default() -> Self {
            Self::new()
        }
    }

    fn sanitize(id: &str) -> String {
        id.chars().take(40).map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }).collect()
    }

    /// Resolves links in every folder on the way, refuses a link at `path` itself (a grant
    /// never follows one, as on Windows).
    fn real_path(path: &Path) -> Result<PathBuf> {
        let md = std::fs::symlink_metadata(path).with_context(|| format!("{} does not exist", path.display()))?;
        if md.file_type().is_symlink() {
            bail!("{} is a link; grants never follow links", path.display());
        }
        let real = std::fs::canonicalize(path).with_context(|| format!("resolving {}", path.display()))?;
        if real == Path::new("/") {
            bail!("granting the whole disk is not allowed");
        }
        real.to_str().ok_or_else(|| anyhow!("{} is not valid UTF-8", real.display()))?;
        Ok(real)
    }

    /// A socket path with its folder's links resolved (the socket itself may not exist yet).
    fn real_socket(p: &Path) -> Option<PathBuf> {
        if let Ok(c) = std::fs::canonicalize(p) {
            return Some(c);
        }
        let dir = std::fs::canonicalize(p.parent()?).ok()?;
        Some(dir.join(p.file_name()?))
    }

    // ------------------------------------------------------------ permission repair

    const CAP: usize = 50;

    #[derive(Default)]
    struct Walk {
        repaired: Vec<String>,
        repaired_count: usize,
        warnings: Vec<String>,
        errors: Vec<String>,
    }

    fn cstr(p: &Path) -> Option<std::ffi::CString> {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(p.as_os_str().as_bytes()).ok()
    }

    /// What the owner needs. `full` (a workspace about to be wiped): read and write, and
    /// list for folders. Otherwise (the user's own granted folders) only read, and list
    /// for folders: read-only files and folders are normal there (git objects, Go's
    /// module cache) and are left as they are.
    fn wanted(dir: bool, full: bool) -> (u32, libc::c_int) {
        match (dir, full) {
            (true, true) => (0o700, libc::R_OK | libc::W_OK | libc::X_OK),
            (false, true) => (0o600, libc::R_OK | libc::W_OK),
            (true, false) => (0o500, libc::R_OK | libc::X_OK),
            (false, false) => (0o400, libc::R_OK),
        }
    }

    /// Called only for entries that are not links (the walk never follows them).
    fn accessible(p: &Path, dir: bool, full: bool) -> bool {
        let Some(c) = cstr(p) else { return true };
        // SAFETY: NUL-terminated path.
        unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), wanted(dir, full).1, 0) == 0 }
    }

    /// Gives the owner (the user) back read/write (and list for folders) on an entry the
    /// sandbox locked them out of: mode bits first, then a blocking access list.
    fn unlock(p: &Path, dir: bool, full: bool, mode: u32, w: &mut Walk) {
        let want = wanted(dir, full).0;
        let mut fixed = false;
        if mode & want != want {
            if let Some(c) = cstr(p) {
                // SAFETY: NUL-terminated path; never follows a link.
                if unsafe { libc::fchmodat(libc::AT_FDCWD, c.as_ptr(), ((mode | want) & 0o7777) as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
                    fixed = true;
                }
            }
        }
        if !accessible(p, dir, full) {
            // An access-control list that denies the owner: remove it (-h: the entry
            // itself, never a link target).
            let ok = Command::new("/bin/chmod").arg("-h").arg("-N").arg(p).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
            fixed |= ok;
        }
        if accessible(p, dir, full) {
            if fixed {
                w.repaired_count += 1;
                if w.repaired.len() < CAP {
                    w.repaired.push(format!("{} (your own access was removed; restored)", p.display()));
                }
            }
        } else {
            w.errors.push(format!("{}: you still cannot open it", p.display()));
        }
    }

    fn walk(root: &Path, uid: u32, full: bool) -> Walk {
        use std::os::unix::fs::MetadataExt;
        let mut w = Walk::default();
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        while let Some((p, depth)) = stack.pop() {
            let md = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    w.errors.push(format!("{}: {e}", p.display()));
                    continue;
                }
            };
            if md.file_type().is_symlink() {
                continue; // links are never followed
            }
            let dir = md.is_dir();
            if md.uid() != uid {
                if w.warnings.len() < CAP {
                    w.warnings.push(format!("{} belongs to another user (left unchanged)", p.display()));
                }
            } else {
                if md.mode() & 0o002 != 0 && !dir && w.warnings.len() < CAP {
                    w.warnings.push(format!("{} can be changed by every user of this Mac (left unchanged)", p.display()));
                }
                let want = wanted(dir, full).0;
                if md.mode() & want != want || !accessible(&p, dir, full) {
                    unlock(&p, dir, full, md.mode(), &mut w);
                }
            }
            if dir && depth < 4096 {
                match std::fs::read_dir(&p) {
                    Ok(rd) => stack.extend(rd.flatten().map(|e| (e.path(), depth + 1))),
                    Err(e) => w.errors.push(format!("listing {}: {e}", p.display())),
                }
            }
        }
        w
    }

    fn walk_result(what: &str, path: &Path, mut errors: Vec<String>, w: Walk) -> Result<AclReport> {
        errors.extend(w.errors);
        if !errors.is_empty() {
            let n = errors.len();
            errors.truncate(5);
            bail!("{what} {}: {}{}", path.display(), errors.join("; "), if n > 5 { format!(" (+{} more)", n - 5) } else { String::new() });
        }
        Ok(AclReport { repaired: w.repaired, repaired_count: w.repaired_count, warnings: w.warnings })
    }

    // ------------------------------------------------------------ the isolator

    impl Isolator for MacIsolator {
        fn os(&self) -> &'static str {
            "macos"
        }

        fn capabilities(&self) -> Vec<Capability> {
            use CapStatus::*;
            let p = probe();
            let (sb, sb_detail) = match &p.seatbelt {
                Ok(()) => (Working, "Each sandbox runs under its own generated Seatbelt profile (sandbox-exec): deny by default, system folders read-only, no access to your files except folders you grant. Apple marks sandbox-exec as deprecated but ships it in every macOS and uses the same mechanism for its own services; other AI command-line tools rely on it too.".to_string()),
                Err(e) => (Unsupported, format!("Seatbelt does not work on this Mac, so AgentWarden refuses to start agents: {e}. It is missing or blocked when wardend itself runs inside another sandbox or container.")),
            };
            let works = p.seatbelt.is_ok();
            let iff = |s: CapStatus| if works { s } else { Unsupported };
            let pause_detail = if p.membership {
                "Pause stops every process of the sandbox (SIGSTOP) and checks each one is stopped; processes that left the sandbox's process group are found through their parent or by asking Seatbelt which sandbox they run in. While paused AgentWarden keeps checking: a process running again ends the sandbox (fail closed). If a pause cannot be completed the sandbox is terminated instead. Terminate kills every process of the sandbox."
            } else {
                "Pause stops every process of the sandbox (SIGSTOP) and checks each one is stopped; while paused a process running again ends the sandbox (fail closed). Limitation on this Mac: Seatbelt cannot be asked which sandbox a process runs in, so a process that left the process group and whose parent already exited can be missed."
            };
            vec![
                Capability::new("isolation", "Seatbelt sandbox", sb, &sb_detail),
                Capability::new("isolation", "Separate account or VM", Unsupported, "Sandboxes run as your own macOS user; the Seatbelt profile is the boundary. A separate user account or a Virtualization.framework VM would need administrator rights or a signed app and is not in this build."),
                Capability::new("isolation", "Memory and process-count limits", iff(Partial), "macOS gives ordinary users no kernel limit for a group of processes, so AgentWarden enforces them itself every 100 ms: over the memory limit the largest process is stopped, over the process limit the newest ones are. A short burst can exceed a limit before the next check."),
                Capability::new("isolation", "CPU limit", Unsupported, "macOS has no CPU cap for a group of processes without administrator rights. Low-impact mode lowers the sandbox's priority (nice 10) instead."),
                Capability::new("filesystem", "Filesystem permissions", iff(Working), "Per-folder read or read/write rules in the sandbox's profile; everything else is refused by macOS. Folders on the way to a grant show only their names and dates, not their contents. Changing permission flags, set-user-id bits and owners is refused, and login items, shell start files, ~/.ssh and ~/.gitconfig stay read-only even inside a granted folder. A running sandbox keeps the rules it started with: a revoke while it runs is reported as not finished until it stops."),
                Capability::new("filesystem", "File change monitoring", Working, "Creates, modifications, renames and deletes in the workspace and granted folders (FSEvents). FSEvents may report several quick changes to one file as one."),
                Capability::new("filesystem", "File read monitoring", Unsupported, "Seeing individual file reads needs Endpoint Security, which requires an entitlement from Apple and approval by an administrator; not in this build."),
                Capability::new("filesystem", "Denied-access logging", Partial, "macOS refuses access outside grants and writes the refusal to the system log; AgentWarden does not read that log in this build, so a denial shows only when the agent reports it (e.g. \"Operation not permitted\" in its output)."),
                Capability::new("process", "Process monitoring", iff(Partial), "Process starts (including a program replacing itself, exec) and exits, with path, parent and full command line, from kqueue process events and a 100 ms scan (no admin). A process that starts and ends between two scans can be missed, and exit codes are known only for the first process and for processes seen before their parent collected them. Endpoint Security would see every process but needs an Apple entitlement."),
                Capability::new("process", "Terminal output capture", iff(Working), "The agent's terminal (a pseudo-terminal) is captured line by line; colour and cursor codes are removed."),
                Capability::new("process", "Pause / resume / terminate", if works { if p.membership { Working } else { Partial } } else { Unsupported }, pause_detail),
                Capability::new("network", "Network isolation", iff(Working), "The profile refuses every network operation: internet, local network, other programs on this Mac (127.0.0.1), DNS lookups, and listening for connections. The only exceptions are connections to this sandbox's own AgentWarden channels: its two sockets, and for Claude Code and command-line agents AgentWarden's own two ports for this sandbox on 127.0.0.1."),
                Capability::new("network", "Proxy enforcement (Unix socket)", iff(Working), "The only way out is AgentWarden itself: this sandbox's own sockets, allowed by exact path, and for Claude Code and command-line agents the daemon's own proxy and AI gateway ports for this sandbox (they require the sandbox's credential and token). A sandbox can never listen on a port, so nothing can reach it past the proxy."),
                Capability::new("network", "TCP proxy for third-party agents", iff(Working), "No administrator rights needed: Claude Code and command-line agents always get exactly this sandbox's two AgentWarden ports on 127.0.0.1 (proxy and AI gateway, which require the sandbox's own credential and token); for other agents, turning it on allows the same two ports from the next start. Connect only, nothing else on 127.0.0.1."),
                Capability::new("logging", "Unified Logging mirror", Working, "High and critical events are written to the macOS log through syslog (Console, or: log show --predicate 'process == \"wardend\"')."),
                Capability::new("secrets", "Keychain key storage", Working, "The AI API key is kept in your login Keychain (generic password, service \"AgentWarden\"); sandboxes cannot reach the Keychain."),
                Capability::new("monitoring", "Screen snapshots", Unsupported, "Sandboxed agents are headless; screen capture is not in this build."),
                Capability::new("monitoring", "Clipboard monitoring", Unsupported, "Not observed. The profile does not let a sandbox reach the clipboard (pasteboard) service at all."),
            ]
        }

        fn create_identity(&self, sandbox_id: &str) -> Result<Identity> {
            let name = format!("agentwarden.{}", sanitize(sandbox_id));
            self.ids.lock().unwrap().entry(name.clone()).or_default();
            Ok(Identity { sid: format!("seatbelt:{name}"), name })
        }

        fn delete_identity(&self, id: &Identity) -> Result<()> {
            self.ids.lock().unwrap().remove(&id.name);
            Ok(())
        }

        fn grant(&self, id: &Identity, path: &Path, access: Access) -> Result<()> {
            let real = real_path(path)?;
            let mut ids = self.ids.lock().unwrap();
            let st = ids.entry(id.name.clone()).or_default();
            st.grants.retain(|g| g.real != real && g.given != path);
            st.grants.push(Grant { given: path.to_path_buf(), real, access });
            Ok(())
        }

        fn revoke(&self, id: &Identity, path: &Path) -> Result<AclReport> {
            let real = std::fs::canonicalize(path).ok();
            let still_running: Vec<PathBuf> = {
                let mut ids = self.ids.lock().unwrap();
                let st = ids.entry(id.name.clone()).or_default();
                let removed: Vec<PathBuf> = st.grants.iter().filter(|g| g.given == path || Some(&g.real) == real.as_ref()).map(|g| g.real.clone()).collect();
                st.grants.retain(|g| !(g.given == path || Some(&g.real) == real.as_ref()));
                st.running.retain(|w| w.strong_count() > 0);
                let live: Vec<Arc<MacAgent>> = st.running.iter().filter_map(Weak::upgrade).filter(|a| a.alive()).collect();
                removed.into_iter().filter(|r| live.iter().any(|a| a.granted.contains(r))).collect()
            };
            let mut errors = vec![];
            if !still_running.is_empty() {
                errors.push("the running agent keeps this access until it stops (macOS cannot change the rules of a running sandbox); it will not have it at its next start".to_string());
            }
            match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return walk_result("revoking the sandbox's access to", path, errors, Walk::default()),
                Ok(md) if md.file_type().is_symlink() => return walk_result("revoking the sandbox's access to", path, errors, Walk::default()),
                _ => {}
            }
            walk_result("revoking the sandbox's access to", path, errors, walk(path, sys::uid(), false))
        }

        fn repair(&self, _id: &Identity, path: &Path) -> Result<AclReport> {
            match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AclReport::default()),
                Ok(md) if md.file_type().is_symlink() => return Ok(AclReport::default()),
                _ => {}
            }
            walk_result("resetting sandbox-made permissions in", path, vec![], walk(path, sys::uid(), true))
        }

        fn launch(&self, id: &Identity, spec: LaunchSpec, sink: Sink) -> Result<Arc<dyn RunningAgent>> {
            let p = probe();
            if let Err(e) = &p.seatbelt {
                bail!("refusing to start: the macOS sandbox does not work on this Mac ({e})");
            }
            let (grants, tcp) = {
                let mut ids = self.ids.lock().unwrap();
                let st = ids.entry(id.name.clone()).or_default();
                (st.grants.iter().map(|g| (g.real.clone(), g.access)).collect::<Vec<_>>(), st.tcp)
            };
            let mut read = vec![];
            let mut write = vec![];
            for (path, access) in &grants {
                // A grant whose folder was swapped for a link since is dropped, never followed.
                match std::fs::symlink_metadata(path) {
                    Ok(md) if !md.file_type().is_symlink() => {}
                    _ => continue,
                }
                match access {
                    Access::Read => read.push(path.clone()),
                    Access::Write => write.push(path.clone()),
                }
            }
            let ch = channels(&spec.env, tcp);
            let sockets: Vec<PathBuf> = ch.sockets.iter().filter_map(|s| real_socket(s)).collect();
            let pty = sys::openpty()?;
            let nonce = random_hex(12);
            let marker = p.membership.then(|| profile::marker_paths(&nonce));
            let pspec = ProfileSpec {
                read,
                write: write.clone(),
                sockets,
                connect_ports: ch.connect_ports,
                tty: Some(PathBuf::from(&pty.slave_path)),
                marker: Some(nonce),
                home: real_home(),
                system: system_paths(),
            };
            let prof: Profile = profile::build(&pspec)?;
            let granted: Vec<PathBuf> = pspec.read.iter().chain(&pspec.write).cloned().collect();

            let mut cmd = Command::new(SANDBOX_EXEC);
            cmd.args(prof.args()).arg("/bin/sh").arg("-c").arg(&spec.cmdline);
            cmd.env_clear().envs(environment(&spec.env)).current_dir(&spec.cwd);
            cmd.stdin(Stdio::null()).stdout(pty.slave.try_clone()?).stderr(pty.slave.try_clone()?);
            let low = spec.limits.low_priority;
            let maxfd = {
                let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                // SAFETY: writes the struct.
                if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
                    rl.rlim_cur.min(65_536) as libc::c_int
                } else {
                    4096
                }
            };
            // SAFETY: only async-signal-safe calls (setsid, ioctl, setrlimit,
            // setpriority, fcntl) and no allocation between fork and exec.
            unsafe {
                use std::os::unix::process::CommandExt;
                cmd.pre_exec(move || {
                    // A new session and process group: the sandbox's own.
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // The pty becomes its controlling terminal (so /dev/tty is the pty).
                    libc::ioctl(1, libc::TIOCSCTTY as libc::c_ulong, 0);
                    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                    libc::setrlimit(libc::RLIMIT_CORE, &none);
                    if low {
                        libc::setpriority(libc::PRIO_PROCESS, 0, 10);
                    }
                    // Nothing of the daemon's (sockets, the audit log, ...) reaches the
                    // sandbox: every descriptor above stderr closes at exec.
                    for fd in 3..maxfd {
                        let fl = libc::fcntl(fd, libc::F_GETFD);
                        if fl >= 0 && fl & libc::FD_CLOEXEC == 0 {
                            libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
                        }
                    }
                    Ok(())
                });
            }
            let not_before = {
                let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                (d.as_secs().saturating_sub(2), 0u64)
            };
            // SAFETY: kqueue returns a new descriptor or -1.
            let kq = unsafe { libc::kqueue() };
            if kq < 0 {
                bail!("kqueue failed: {}", std::io::Error::last_os_error());
            }
            // SAFETY: a fresh descriptor, owned from here on.
            let kq = Arc::new(unsafe { OwnedFd::from_raw_fd(kq) });
            let mut child = cmd.spawn().with_context(|| format!("starting {SANDBOX_EXEC}"))?;
            let sys::Pty { master, slave, .. } = pty;
            drop(slave); // the child holds its own copies
            drop(cmd); // and the two copies held by the command
            let pid = child.id();
            let root = Arc::new(Root::default());
            let a = Arc::new(MacAgent::new(pid, not_before, spec.sandbox_id.clone(), marker, spec.limits.clone(), sink.clone(), root.clone(), kq.clone(), granted));
            {
                let root = root.clone();
                std::thread::Builder::new().name(format!("wait-{}", spec.sandbox_id)).spawn(move || {
                    use std::os::unix::process::ExitStatusExt;
                    let st = child.wait().map(|s| s.into_raw()).ok();
                    *root.status.lock().unwrap() = st;
                    root.reaped.store(true, Ordering::SeqCst);
                })?;
            }
            {
                let (sink, sb) = (sink.clone(), spec.sandbox_id.clone());
                std::thread::Builder::new().name(format!("out-{sb}")).spawn(move || agent::read_output(master, pid, sb, sink))?;
            }
            a.first_scan();
            {
                let w = Arc::downgrade(&a);
                std::thread::Builder::new().name(format!("proc-{}", spec.sandbox_id)).spawn(move || agent::monitor(w, kq))?;
            }
            {
                let mut ids = self.ids.lock().unwrap();
                let st = ids.entry(id.name.clone()).or_default();
                st.running.retain(|w| w.strong_count() > 0);
                st.running.push(Arc::downgrade(&a));
            }
            Ok(a as Arc<dyn RunningAgent>)
        }

        fn loopback_enabled(&self, id: &Identity) -> bool {
            self.ids.lock().unwrap().get(&id.name).is_some_and(|s| s.tcp)
        }

        fn request_loopback(&self, id: &Identity) -> Result<()> {
            // No administrator step on macOS: the profile of the next start names the
            // sandbox's own two ports.
            self.ids.lock().unwrap().entry(id.name.clone()).or_default().tcp = true;
            Ok(())
        }
    }

    /// Mirrors an event to the macOS log (Unified Logging, through syslog).
    pub fn os_log(sev: Severity, message: &str) {
        let prio = if sev >= Severity::Critical {
            libc::LOG_ERR
        } else if sev >= Severity::High {
            libc::LOG_WARNING
        } else {
            libc::LOG_NOTICE
        };
        sys::syslog(prio, message);
    }

    // ------------------------------------------------------------ connections

    /// Programs and TCP connections of this Mac, as an ordinary user sees them: libproc for
    /// the programs, `lsof` (part of macOS) for the connections.
    pub fn netstat_snapshot() -> Result<warden_core::netwatch::Snapshot> {
        use warden_core::netwatch::{Proc, Snapshot};
        let mut procs = vec![];
        for pid in sys::all_pids() {
            let Some(b) = sys::bsdinfo(pid) else { continue };
            let path = sys::path(pid);
            let image = path.as_deref().map(|p| warden_core::netwatch::image_at(p).to_string()).or_else(|| sys::name(pid)).unwrap_or_default();
            // Windows file time (100 ns since 1601), the unit `netwatch` compares.
            let created = Some((b.start.0 + 11_644_473_600) * 10_000_000 + b.start.1 * 10);
            let want_path = image.to_ascii_lowercase().starts_with("warden");
            procs.push(Proc { pid, parent: b.ppid, image, created, path: if want_path { path } else { None } });
        }
        let mut problems = vec![];
        let out = Command::new("/usr/sbin/lsof").args(["-nP", "-w", "-iTCP", "-Ts", "-F", "pnT"]).stdin(Stdio::null()).stderr(Stdio::null()).output();
        let conns = match out {
            // lsof exits with 1 when nothing matched.
            Ok(o) if o.status.success() || o.status.code() == Some(1) => super::lsof::parse(&String::from_utf8_lossy(&o.stdout)),
            Ok(o) => {
                problems.push(format!("lsof exited with {}", o.status));
                vec![]
            }
            Err(e) => {
                problems.push(format!("running lsof: {e}"));
                vec![]
            }
        };
        if procs.is_empty() {
            bail!("the process list could not be read");
        }
        Ok(Snapshot { procs, conns, problems })
    }
}
