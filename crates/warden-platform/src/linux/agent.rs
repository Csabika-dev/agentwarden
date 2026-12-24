//! A running Linux sandbox: pause / resume / terminate of the whole tree, statistics, and
//! the monitor that reports process starts and exits and the terminal output.
use super::cgroup::Cg;
use super::procfs;
use super::pure::text::strip_ansi;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Child, ChildStdin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use warden_core::event::{Draft, ProcInfo, Severity};
use warden_core::platform::{PauseFailed, RunningAgent, Sink, Stats};

/// How often the monitor looks at the sandbox's process list.
pub const POLL: Duration = Duration::from_millis(100);
/// How long the end of the main program waits for its exit code.
const EXIT_CODE_WAIT: Duration = Duration::from_secs(1);
const FREEZE_DEADLINE: Duration = Duration::from_secs(3);

enum Hold {
    /// cgroup.freeze: the kernel holds every task, including ones started meanwhile;
    /// nothing in the sandbox can thaw it (cgroupfs is not even mounted there).
    Frozen,
    /// Fallback without a cgroup: every process got SIGSTOP and was verified stopped.
    Stopped,
}

struct ProcRec {
    image: Option<String>,
    /// See `Stat::args`.
    args: (u64, u64),
}

pub struct LinuxAgent {
    /// Stage 1 (the process the daemon started).
    pub(crate) init: u32,
    /// The sandbox's PID 1 as the host sees it.
    pub(crate) pid1: u32,
    /// The agent's main process as the host sees it (0 if it could not be found).
    pub(crate) main: u32,
    pub(crate) pidns: Option<u64>,
    pub(crate) cg: Option<Cg>,
    pub(crate) child: Mutex<Option<Child>>,
    /// The daemon's end of stage 1's stdin: dropping it makes stage 1 kill the sandbox.
    pub(crate) lifeline: Mutex<Option<ChildStdin>>,
    pub(crate) alive: AtomicBool,
    paused: Mutex<Option<Hold>>,
    procs: Mutex<HashMap<u32, ProcRec>>,
    total: Mutex<u32>,
    peak_memory: Mutex<u64>,
    /// What is mounted: granted path -> write.
    pub(crate) mounted: Mutex<BTreeMap<PathBuf, bool>>,
    pub(crate) run_dir: PathBuf,
}

impl LinuxAgent {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(init: u32, pid1: u32, main: u32, cg: Option<Cg>, child: Child, lifeline: ChildStdin, mounted: BTreeMap<PathBuf, bool>, run_dir: PathBuf) -> Self {
        Self {
            init,
            pid1,
            main,
            pidns: procfs::ns(pid1, "pid"),
            cg,
            child: Mutex::new(Some(child)),
            lifeline: Mutex::new(Some(lifeline)),
            alive: AtomicBool::new(true),
            paused: Mutex::new(None),
            procs: Mutex::new(HashMap::new()),
            total: Mutex::new(0),
            peak_memory: Mutex::new(0),
            mounted: Mutex::new(mounted),
            run_dir,
        }
    }

    /// The sandbox's processes (without AgentWarden's own stage 1 and PID 1).
    pub(crate) fn members(&self) -> Vec<u32> {
        let all = match &self.cg {
            Some(cg) => cg.procs().unwrap_or_default(),
            None => self.pidns.map(procfs::in_pid_ns).unwrap_or_default(),
        };
        all.into_iter().filter(|p| *p != self.init && *p != self.pid1).collect()
    }

    /// Every process in the sandbox's PID namespace, PID 1 included (for signals).
    fn ns_members(&self) -> Vec<u32> {
        let mut v = self.pidns.map(procfs::in_pid_ns).unwrap_or_default();
        if !v.contains(&self.pid1) && procfs::alive(self.pid1) {
            v.push(self.pid1);
        }
        v
    }

    fn kill_all(&self) -> std::result::Result<(), String> {
        if let Some(cg) = &self.cg {
            if cg.kill().is_ok() {
                return Ok(());
            }
        }
        // The sandbox's PID 1 takes every process in its PID namespace with it.
        // SAFETY: plain kill of a process we started.
        let r = unsafe { libc::kill(self.pid1 as libc::pid_t, libc::SIGKILL) };
        let e = std::io::Error::last_os_error();
        // SAFETY: as above.
        unsafe { libc::kill(self.init as libc::pid_t, libc::SIGKILL) };
        if r != 0 && e.raw_os_error() != Some(libc::ESRCH) {
            return Err(format!("killing the sandbox failed: {e}"));
        }
        Ok(())
    }

    fn signal_all(&self, sig: libc::c_int) {
        for p in self.ns_members() {
            // SAFETY: plain kill.
            unsafe { libc::kill(p as libc::pid_t, sig) };
        }
    }

    /// Fallback pause: SIGSTOP to every process until two passes in a row find all of them
    /// stopped and none of them used CPU in between. A process that is still running
    /// could resume a stopped sibling; the second pass and the CPU check catch that.
    fn stop_all(&self) -> std::result::Result<(), String> {
        let cpu = |pids: &[u32]| -> u64 { pids.iter().filter_map(|p| procfs::stat(*p)).map(|s| s.utime + s.stime).sum() };
        let mut clean = 0;
        let mut last_cpu = None;
        for _ in 0..50 {
            self.signal_all(libc::SIGSTOP);
            std::thread::sleep(Duration::from_millis(20));
            let pids = self.ns_members();
            let running: Vec<u32> = pids.iter().copied().filter(|p| procfs::stat(*p).is_some_and(|s| !matches!(s.state, 'T' | 't' | 'Z' | 'X'))).collect();
            let used = cpu(&pids);
            if running.is_empty() && last_cpu == Some(used) {
                clean += 1;
                if clean >= 2 {
                    return Ok(());
                }
            } else {
                clean = 0;
            }
            last_cpu = Some(used);
        }
        Err("processes in the sandbox kept running after being stopped (one may be resuming the others)".into())
    }
}

impl RunningAgent for LinuxAgent {
    fn pid(&self) -> u32 {
        if self.main != 0 {
            self.main
        } else {
            self.init
        }
    }

    fn pause(&self) -> Result<()> {
        let mut st = self.paused.lock().unwrap();
        if st.is_some() {
            return Ok(());
        }
        let attempt = match &self.cg {
            Some(cg) => cg.set_frozen(true, FREEZE_DEADLINE).map(|()| Hold::Frozen),
            None => self.stop_all().map(|()| Hold::Stopped),
        };
        match attempt {
            Ok(h) => {
                *st = Some(h);
                Ok(())
            }
            Err(e) => {
                // Fail closed: nothing keeps running behind a "paused" label.
                let (terminated, terminate_error) = match self.kill_all() {
                    Ok(()) => (true, None),
                    Err(k) => (false, Some(k)),
                };
                if let Some(cg) = &self.cg {
                    let _ = cg.write("cgroup.freeze", "0");
                }
                Err(PauseFailed { detail: e, terminated, terminate_error }.into())
            }
        }
    }

    fn resume(&self) -> Result<()> {
        let mut st = self.paused.lock().unwrap();
        let Some(h) = st.take() else { return Ok(()) };
        match h {
            Hold::Frozen => {
                let cg = self.cg.as_ref().expect("frozen implies a cgroup");
                if let Err(e) = cg.set_frozen(false, FREEZE_DEADLINE) {
                    *st = Some(Hold::Frozen);
                    bail!("resume failed; the sandbox is still paused: {e}");
                }
            }
            Hold::Stopped => self.signal_all(libc::SIGCONT),
        }
        Ok(())
    }

    fn terminate(&self) -> Result<()> {
        let mut st = self.paused.lock().unwrap();
        if let Err(e) = self.kill_all() {
            bail!("{e}");
        }
        match st.take() {
            // Killed tasks in a frozen cgroup die; thawing afterwards only tidies up.
            Some(Hold::Frozen) => {
                if let Some(cg) = &self.cg {
                    let _ = cg.write("cgroup.freeze", "0");
                }
            }
            Some(Hold::Stopped) => self.signal_all(libc::SIGCONT),
            None => {}
        }
        Ok(())
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn stats(&self) -> Stats {
        let mut s = Stats::default();
        let members = self.members();
        s.active_processes = members.len() as u32;
        s.total_processes = *self.total.lock().unwrap();
        if let Some(cg) = &self.cg {
            s.memory_bytes = cg.number("memory.current").unwrap_or(0);
            s.peak_memory_bytes = cg.number("memory.peak").unwrap_or(0);
            s.cpu_time_ms = cg.value("cpu.stat", "usage_usec").unwrap_or(0) / 1000;
            if let Some(io) = cg.read("io.stat") {
                (s.io_read_bytes, s.io_write_bytes) = super::pure::parse::io_stat(&io);
            }
        } else {
            let (page, tick) = (procfs::page_size(), procfs::ticks());
            for p in &members {
                if let Some(st) = procfs::stat(*p) {
                    s.memory_bytes += st.rss_pages * page;
                    s.cpu_time_ms += (st.utime + st.stime) * 1000 / tick;
                }
            }
        }
        let mut peak = self.peak_memory.lock().unwrap();
        *peak = (*peak).max(s.memory_bytes).max(s.peak_memory_bytes);
        s.peak_memory_bytes = *peak;
        s
    }
}

impl Drop for LinuxAgent {
    fn drop(&mut self) {
        // Like a Windows job whose last handle closes: the sandbox does not outlive us.
        if self.alive.load(Ordering::SeqCst) {
            let _ = self.kill_all();
        }
        self.lifeline.lock().unwrap().take();
    }
}

/// Reads the terminal the agent writes to, line by line.
pub(crate) fn read_output(master: OwnedFd, pid: u32, sb: String, sink: Sink) {
    use std::io::Read;
    let mut f = std::fs::File::from(master);
    let mut buf = [0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    let emit = |line: &[u8]| {
        let mut s = strip_ansi(String::from_utf8_lossy(line).trim_end_matches(['\r', '\n']));
        if s.trim().is_empty() {
            return;
        }
        if s.len() > 4000 {
            let mut cut = 4000;
            while !s.is_char_boundary(cut) {
                cut -= 1;
            }
            s.truncate(cut);
            s.push_str(" …[truncated]");
        }
        sink(Draft::new("terminal", "terminal.output", "os-monitor").sandbox(&sb).process(ProcInfo { pid, ..Default::default() }).details(json!({ "line": s })));
    };
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                while let Some(i) = pending.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = pending.drain(..=i).collect();
                    emit(&line);
                }
                if pending.len() > 16_000 {
                    emit(&pending);
                    pending.clear();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break, // EIO: every slave end is closed
        }
    }
    if !pending.is_empty() {
        emit(&pending);
    }
}

/// Polls the sandbox: process starts and exits, limits that were hit, and the end.
pub(crate) fn monitor(agent: Weak<LinuxAgent>, sb: String, sink: Sink, isolation: &'static str) {
    let mut pids_max_seen = 0u64;
    let mut oom_seen = 0u64;
    let mut main_gone: Option<Instant> = None;
    loop {
        let Some(a) = agent.upgrade() else { return };
        let exited = a.child.lock().unwrap().as_mut().map(|c| c.try_wait().ok().flatten()).unwrap_or(None);
        let now: HashSet<u32> = if exited.is_some() { HashSet::new() } else { a.members().into_iter().collect() };
        let mut procs = a.procs.lock().unwrap();
        for pid in &now {
            // Read before its program and command line, so that a change in between is seen the next time.
            let st = procfs::stat(*pid);
            let args = st.as_ref().map_or((0, 0), |s| s.args);
            // A process begins as a copy of the one that made it, and it may start another program
            // in its place at any time (`exec` in a shell). That program counts like a new one.
            let exec = match procs.get(pid) {
                Some(known) if args == (0, 0) || args == known.args => continue,
                known => known.is_some(),
            };
            let image = procfs::exe(*pid);
            let cmdline = procfs::cmdline(*pid);
            let observed = if st.is_some() { if image.is_some() { "full" } else { "partial" } } else { "exited before inspection" };
            let name = image.as_deref().map(|p| p.rsplit('/').next().unwrap_or(p).to_string()).or(st.as_ref().map(|s| s.comm.clone())).unwrap_or_else(|| format!("pid {pid}"));
            sink(Draft::new("process", "process.start", "os-monitor").sandbox(&sb).resource(image.clone().unwrap_or_default())
                .process(ProcInfo { pid: *pid, ppid: st.as_ref().map(|s| s.ppid), image: image.clone(), cmdline })
                .permission(isolation)
                .details(json!({ "name": name, "observed": observed, "exec": exec })));
            procs.insert(*pid, ProcRec { image, args });
            if !exec {
                *a.total.lock().unwrap() += 1;
            }
        }
        // The main program's exit code comes from its parent, which ends a moment after it, or
        // later when the program left others running. Until then it is not reported as ended.
        let no_code_yet = exited.is_none() && procs.contains_key(&a.main) && !now.contains(&a.main)
            && main_gone.get_or_insert_with(Instant::now).elapsed() < EXIT_CODE_WAIT;
        let gone: Vec<u32> = procs.keys().filter(|p| !now.contains(p) && !(no_code_yet && **p == a.main)).copied().collect();
        for pid in gone {
            let rec = procs.remove(&pid);
            let image = rec.and_then(|r| r.image);
            let main = pid == a.main;
            let code = if main { exited.and_then(|s| s.code()) } else { None };
            sink(Draft::new("process", "process.exit", "os-monitor").sandbox(&sb).resource(image.clone().unwrap_or_default())
                .process(ProcInfo { pid, image, ..Default::default() })
                .result(if code.is_some_and(|c| c != 0) { "error" } else { "ok" })
                .details(json!({ "exit_code": code, "main": main,
                    "note": if main { "" } else { "Linux tells only a process's parent its exit code" } })));
        }
        drop(procs);
        if let Some(cg) = &a.cg {
            if let Some(n) = cg.value("pids.events", "max") {
                if n > pids_max_seen {
                    pids_max_seen = n;
                    sink(Draft::new("policy", "policy.limit", "os-monitor").sandbox(&sb).result("blocked").severity(Severity::Medium)
                        .details(json!({ "limit": "max_processes", "message": "process (task) limit reached; new processes and threads were refused" })));
                }
            }
            if let Some(n) = cg.value("memory.events", "oom_kill") {
                if n > oom_seen {
                    oom_seen = n;
                    sink(Draft::new("policy", "policy.limit", "os-monitor").sandbox(&sb).result("blocked").severity(Severity::Medium)
                        .details(json!({ "limit": "memory", "message": "memory limit reached; the kernel stopped a process in the sandbox that went over it" })));
                }
            }
        }
        if let Some(status) = exited {
            a.alive.store(false, Ordering::SeqCst);
            let _ = std::fs::remove_dir(a.run_dir.join("root"));
            let _ = std::fs::remove_dir(&a.run_dir);
            sink(Draft::new("sandbox", "sandbox.exited", "os-monitor").sandbox(&sb)
                .details(json!({ "message": "all agent processes have exited", "exit_code": status.code() })));
            return;
        }
        drop(a);
        std::thread::sleep(POLL);
    }
}

pub(crate) fn _keep(_: &Arc<LinuxAgent>) {}
