//! One running sandbox on macOS: its processes, pause/resume/terminate, limits, the
//! process monitor and the terminal reader.
//!
//! Which processes belong to the sandbox: the launch starts its first process in a new
//! session and process group (setsid). A process counts as a member when
//! - it is in that process group, or
//! - its parent is a member (a child that called setsid/setpgid to leave the group), or
//! - Seatbelt says it runs under this launch's profile (`sys::has_marker`), which also
//!   finds an orphan whose parent already exited (double fork), when the system offers
//!   that check (proved at start-up, see `super::probe`).
//!
//! Members are found by a scan of the user's processes every 100 ms and right after any
//! kqueue process event (fork, exec, exit) of a known member.
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use serde_json::json;
use warden_core::event::{Draft, ProcInfo, Severity};
use warden_core::platform::{Limits, PauseFailed, RunningAgent, Sink, Stats};

use super::launchspec::{clean_line, join_args, truncate_utf8};
use super::sys::{self, Bsd, Usage};

pub const PERMISSION: &str = "seatbelt:deny-default";
const SCAN_EVERY: Duration = Duration::from_millis(100);

struct Member {
    bsd: Bsd,
    image: Option<String>,
    usage: Usage,
    /// The wait status, when known (from kqueue for the first process, or the zombie).
    status: Option<i32>,
    exec_pending: bool,
    /// The first process while it is still `sandbox-exec` (before it runs the agent's
    /// command): reported once it has become the command.
    deferred: bool,
    /// The log says that it is not in the sandbox's process group (said once).
    left: bool,
}

#[derive(Default)]
struct Registry {
    members: HashMap<u32, Member>,
    /// Processes checked and found not to be members (pid, start).
    not_members: HashSet<(u32, (u64, u64))>,
    total: u32,
    peak_memory: u64,
    gone_cpu_ns: u64,
    gone_read: u64,
    gone_write: u64,
    last_limit_event: Option<Instant>,
}

#[derive(Default)]
struct Ctl {
    paused: bool,
    /// Members seen running while paused, with how many scans in a row (only for
    /// processes not yet seen stopped: a stop signal takes a moment to land).
    strikes: HashMap<u32, u32>,
    /// Members seen stopped during this pause: one of them running again means
    /// something resumed it behind the pause.
    held: HashSet<(u32, (u64, u64))>,
}

/// The first process, reaped by its own thread.
#[derive(Default)]
pub(super) struct Root {
    pub status: Mutex<Option<i32>>,
    pub reaped: AtomicBool,
}

pub struct MacAgent {
    pub(super) pid: u32,
    pgid: u32,
    uid: u32,
    /// Nothing that started before this can be a member.
    not_before: (u64, u64),
    sb: String,
    /// (allowed, refused) marker paths, when Seatbelt membership checks work here.
    marker: Option<(String, String)>,
    limits: Limits,
    sink: Sink,
    reg: Mutex<Registry>,
    ctl: Mutex<Ctl>,
    alive: AtomicBool,
    pub(super) root: Arc<Root>,
    kq: Arc<OwnedFd>,
    /// The granted paths the profile of this launch contains (for revoke).
    pub(super) granted: Vec<std::path::PathBuf>,
}

fn wait_status_code(st: i32) -> (i64, bool) {
    if libc::WIFEXITED(st) {
        (libc::WEXITSTATUS(st) as i64, false)
    } else if libc::WIFSIGNALED(st) {
        (128 + libc::WTERMSIG(st) as i64, true)
    } else {
        (st as i64, true)
    }
}

fn base_name(p: &str) -> String {
    p.rsplit('/').next().unwrap_or(p).to_string()
}

impl MacAgent {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(pid: u32, not_before: (u64, u64), sb: String, marker: Option<(String, String)>, limits: Limits, sink: Sink, root: Arc<Root>, kq: Arc<OwnedFd>, granted: Vec<std::path::PathBuf>) -> Self {
        Self { pid, pgid: pid, uid: sys::uid(), not_before, sb, marker, limits, sink, reg: Mutex::new(Registry::default()), ctl: Mutex::new(Ctl::default()), alive: AtomicBool::new(true), root, kq, granted }
    }

    fn emit(&self, drafts: Vec<Draft>) {
        for d in drafts {
            (self.sink)(d);
        }
    }

    fn watch(&self, pid: u32) {
        let mut fflags = libc::NOTE_EXIT | libc::NOTE_FORK | libc::NOTE_EXEC;
        if pid == self.pid {
            // Only the parent may ask for the exit status.
            fflags |= libc::NOTE_EXITSTATUS;
        }
        let ev = libc::kevent { ident: pid as libc::uintptr_t, filter: libc::EVFILT_PROC, flags: libc::EV_ADD | libc::EV_CLEAR, fflags, data: 0, udata: std::ptr::null_mut() };
        let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: one change, no event buffer.
        unsafe { libc::kevent(self.kq.as_raw_fd(), &ev, 1, std::ptr::null_mut(), 0, &zero) };
    }

    /// Rescans the user's processes, updates the members and returns them (live and
    /// zombie). Start, exec and exit events are added to `out`.
    fn scan(&self, out: &mut Vec<Draft>) -> Vec<Bsd> {
        let mut reg = self.reg.lock().unwrap();
        let mut infos: Vec<Bsd> = sys::pids_of_user(self.uid).into_iter().filter_map(sys::bsdinfo).filter(|b| b.start >= self.not_before).collect();
        // Parents start before their children: one pass finds whole chains.
        infos.sort_by_key(|b| b.start);
        let root_unreaped = !self.root.reaped.load(Ordering::SeqCst);
        // While the first process is not reaped its pid (= the group id) cannot be reused.
        let group_live = root_unreaped || reg.members.values().any(|m| m.bsd.pgid == self.pgid);
        let mut current: HashMap<u32, Bsd> = HashMap::new();
        let mut found: Vec<(Bsd, &'static str)> = vec![];
        for b in infos {
            let known = reg.members.get(&b.pid).is_some_and(|m| m.bsd.start == b.start);
            let how = if known {
                Some("known")
            } else if b.pid == self.pid && root_unreaped {
                Some("launch")
            } else if group_live && b.pgid == self.pgid {
                Some("group")
            } else if current.contains_key(&b.ppid) {
                Some("parent")
            } else if let Some((yes, no)) = &self.marker {
                if reg.not_members.contains(&(b.pid, b.start)) {
                    None
                } else {
                    match sys::has_marker(b.pid, yes, no) {
                        Some(true) => Some("seatbelt"),
                        _ => {
                            reg.not_members.insert((b.pid, b.start));
                            None
                        }
                    }
                }
            } else {
                None
            };
            let Some(how) = how else { continue };
            current.insert(b.pid, b);
            if how != "known" {
                found.push((b, how));
            }
        }
        if reg.not_members.len() > 50_000 {
            reg.not_members.clear();
        }
        // Gone (or replaced by a new process with the same pid).
        let gone: Vec<u32> = reg.members.iter().filter(|(pid, m)| current.get(pid).is_none_or(|b| b.start != m.bsd.start || b.zombie())).map(|(p, _)| *p).collect();
        for pid in gone {
            let Some(m) = reg.members.remove(&pid) else { continue };
            reg.gone_cpu_ns += m.usage.cpu_ns;
            reg.gone_read += m.usage.read_bytes;
            reg.gone_write += m.usage.write_bytes;
            let zombie_status = current.get(&pid).filter(|b| b.zombie() && b.start == m.bsd.start).and_then(|_| zombie_xstatus(pid));
            let root_status = if pid == self.pid {
                // The reaper thread stores the status right after collecting it.
                for _ in 0..20 {
                    if self.root.status.lock().unwrap().is_some() || !current.contains_key(&pid) && self.root.reaped.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                *self.root.status.lock().unwrap()
            } else {
                None
            };
            let status = root_status.or(m.status).or(zombie_status);
            let (code, abnormal) = match status {
                Some(st) => {
                    let (c, a) = wait_status_code(st);
                    (Some(c), a)
                }
                None => (None, false),
            };
            out.push(
                Draft::new("process", "process.exit", "os-monitor")
                    .sandbox(&self.sb)
                    .resource(m.image.clone().unwrap_or_default())
                    .process(ProcInfo { pid, image: m.image.clone(), ..Default::default() })
                    .result(if abnormal { "error" } else { "ok" })
                    .severity(Severity::Info)
                    .details(json!({ "exit_code": code, "abnormal": abnormal, "observed": if code.is_some() { "full" } else { "exit status not available (the process was not started by AgentWarden itself)" } })),
            );
        }
        // New members.
        for (b, how) in found {
            if b.zombie() {
                continue;
            }
            self.watch(b.pid);
            let image = sys::path(b.pid);
            if b.pid == self.pid && image.as_deref() == Some(super::SANDBOX_EXEC) {
                reg.total += 1;
                reg.members.insert(b.pid, Member { bsd: b, image, usage: Usage::default(), status: None, exec_pending: false, deferred: true, left: false });
                continue;
            }
            let argv = sys::argv(b.pid);
            let mut cmdline = argv.as_ref().map(|a| join_args(a));
            if let Some(c) = cmdline.as_mut() {
                if truncate_utf8(c, 32_000) {
                    c.push_str(" …[truncated]");
                }
            }
            let observed = if image.is_some() && cmdline.is_some() { "full" } else { "partial" };
            let name = image.as_deref().map(base_name).or_else(|| sys::name(b.pid)).unwrap_or_else(|| format!("pid {}", b.pid));
            let left_group = b.pgid != self.pgid;
            let mut d = Draft::new("process", "process.start", "os-monitor")
                .sandbox(&self.sb)
                .resource(image.clone().unwrap_or_default())
                .process(ProcInfo { pid: b.pid, ppid: Some(b.ppid), image: image.clone(), cmdline: cmdline.clone() })
                .permission(PERMISSION)
                .details(json!({ "name": name, "observed": observed, "found_by": how, "left_group": left_group }));
            if left_group {
                d = d.severity(Severity::Medium).details(json!({
                    "name": name, "observed": observed, "found_by": how, "left_group": true,
                    "message": if how == "seatbelt" { "a sandbox process detached itself from the sandbox's processes (its parent is gone); AgentWarden found it by its sandbox and still pauses and stops it" }
                               else { "a sandbox process left the sandbox's process group; AgentWarden still tracks, pauses and stops it" },
                }));
            }
            out.push(d);
            reg.total += 1;
            reg.members.insert(b.pid, Member { bsd: b, image, usage: Usage::default(), status: None, exec_pending: false, deferred: false, left: left_group });
        }
        // Known members: new state, execs, resource use.
        let (mut execs, mut left) = (vec![], vec![]);
        for (pid, m) in reg.members.iter_mut() {
            if let Some(b) = current.get(pid) {
                m.bsd = *b;
            }
            if let Some(u) = sys::usage(*pid) {
                m.usage = u;
            }
            if m.deferred {
                let image = sys::path(*pid);
                if image.is_some() && image.as_deref() != Some(super::SANDBOX_EXEC) {
                    m.deferred = false;
                    m.exec_pending = false;
                    let cmdline = sys::argv(*pid).map(|a| join_args(&a));
                    m.image = image.clone();
                    execs.push((m.bsd, image, cmdline, false));
                }
            } else if m.exec_pending {
                m.exec_pending = false;
                let image = sys::path(*pid);
                let cmdline = sys::argv(*pid).map(|a| join_args(&a));
                m.image = image.clone().or(m.image.take());
                execs.push((m.bsd, image, cmdline, true));
            }
            // It was in the group when it was first seen and left it afterwards.
            if m.bsd.pgid != self.pgid && !m.left && !m.bsd.zombie() {
                m.left = true;
                left.push((m.bsd, m.image.clone()));
            }
        }
        for (b, image, mut cmdline, exec) in execs {
            if let Some(c) = cmdline.as_mut() {
                if truncate_utf8(c, 32_000) {
                    c.push_str(" …[truncated]");
                }
            }
            let name = image.as_deref().map(base_name).unwrap_or_else(|| format!("pid {}", b.pid));
            out.push(
                Draft::new("process", "process.start", "os-monitor")
                    .sandbox(&self.sb)
                    .resource(image.clone().unwrap_or_default())
                    .process(ProcInfo { pid: b.pid, ppid: Some(b.ppid), image, cmdline })
                    .permission(PERMISSION)
                    .details(json!({ "name": name, "observed": "full", "exec": exec, "found_by": if exec { "known" } else { "launch" }, "left_group": b.pgid != self.pgid })),
            );
        }
        for (b, image) in left {
            let name = image.as_deref().map(base_name).unwrap_or_else(|| format!("pid {}", b.pid));
            out.push(
                Draft::new("process", "process.left_group", "os-monitor")
                    .sandbox(&self.sb)
                    .resource(image.clone().unwrap_or_default())
                    .process(ProcInfo { pid: b.pid, ppid: Some(b.ppid), image, ..Default::default() })
                    .permission(PERMISSION)
                    .severity(Severity::Medium)
                    .details(json!({ "name": name, "message": "a sandbox process left the sandbox's process group; AgentWarden still tracks, pauses and stops it" })),
            );
        }
        let mem: u64 = reg.members.values().map(|m| m.usage.footprint).sum();
        reg.peak_memory = reg.peak_memory.max(mem);
        reg.members.values().map(|m| m.bsd).collect()
    }

    /// Sends `sig` to `b` if it is still the same process (same start time).
    fn signal_member(&self, b: &Bsd, sig: c_int) {
        if sys::bsdinfo(b.pid).is_some_and(|now| now.start == b.start) {
            sys::signal(b.pid, sig);
        }
    }

    fn group_has_members(&self, members: &[Bsd]) -> bool {
        members.iter().any(|b| b.pgid == self.pgid && !b.zombie())
    }

    /// Stops every member. Ok once every member is stopped (or gone) and no new one
    /// appeared since.
    fn stop_all(&self, out: &mut Vec<Draft>) -> std::result::Result<Vec<Bsd>, String> {
        let mut running: Vec<u32> = vec![];
        for round in 0..30 {
            let members = self.scan(out);
            running = members.iter().filter(|b| !b.stopped() && !b.zombie()).map(|b| b.pid).collect();
            if running.is_empty() {
                return Ok(members);
            }
            if self.group_has_members(&members) {
                sys::signal_group(self.pgid, libc::SIGSTOP);
            }
            for b in members.iter().filter(|b| b.pgid != self.pgid && !b.stopped()) {
                self.signal_member(b, libc::SIGSTOP);
            }
            std::thread::sleep(Duration::from_millis(if round < 5 { 5 } else { 20 }));
        }
        Err(format!("{} process(es) did not stop (pids {:?})", running.len(), running))
    }

    /// Kills every member (SIGKILL also ends stopped processes). Ok when none is left.
    fn kill_all(&self, out: &mut Vec<Draft>) -> std::result::Result<(), String> {
        let mut live: Vec<u32> = vec![];
        for _ in 0..50 {
            let members = self.scan(out);
            live = members.iter().filter(|b| !b.zombie()).map(|b| b.pid).collect();
            if live.is_empty() {
                return Ok(());
            }
            if self.group_has_members(&members) {
                sys::signal_group(self.pgid, libc::SIGKILL);
            }
            for b in members.iter().filter(|b| b.pgid != self.pgid) {
                self.signal_member(b, libc::SIGKILL);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(format!("{} process(es) are still running after being killed (pids {:?})", live.len(), live))
    }

    /// Memory and process-count limits. macOS gives an ordinary user no kernel-enforced
    /// per-group limit for either (RLIMIT_NPROC counts every process of the user, and
    /// memory rlimits are not enforced for mmap), so they are enforced here, on each scan.
    fn enforce_limits(&self, members: &[Bsd], out: &mut Vec<Draft>) {
        let mut reg = self.reg.lock().unwrap();
        let now = Instant::now();
        let quiet = reg.last_limit_event.is_some_and(|t| now.duration_since(t) < Duration::from_secs(5));
        let live: Vec<&Member> = members.iter().filter(|b| !b.zombie()).filter_map(|b| reg.members.get(&b.pid)).collect();
        let max = self.limits.max_processes.max(1) as usize;
        let mut acted = false;
        if live.len() > max {
            let mut newest: Vec<&&Member> = live.iter().filter(|m| m.bsd.pid != self.pid).collect();
            newest.sort_by_key(|m| std::cmp::Reverse(m.bsd.start));
            let excess = live.len() - max;
            for m in newest.into_iter().take(excess) {
                self.signal_member(&m.bsd, libc::SIGKILL);
            }
            if !quiet {
                out.push(Draft::new("policy", "policy.limit", "os-monitor").sandbox(&self.sb).result("blocked").severity(Severity::Medium)
                    .details(json!({ "limit": "max_processes", "message": format!("process-count limit ({max}) reached; the newest processes were stopped (macOS checks this every 100 ms, so a burst can exceed it briefly)") })));
            }
            acted = true;
        }
        let limit = self.limits.memory_mb.max(64) * 1024 * 1024;
        let used: u64 = live.iter().map(|m| m.usage.footprint).sum();
        if used > limit {
            if let Some(big) = live.iter().max_by_key(|m| m.usage.footprint) {
                self.signal_member(&big.bsd, libc::SIGKILL);
                if !quiet {
                    out.push(Draft::new("policy", "policy.limit", "os-monitor").sandbox(&self.sb).process(ProcInfo { pid: big.bsd.pid, image: big.image.clone(), ..Default::default() }).result("blocked").severity(Severity::Medium)
                        .details(json!({ "limit": "memory", "used_bytes": used, "limit_bytes": limit, "message": "memory limit reached; the largest process of the sandbox was stopped" })));
                }
                acted = true;
            }
        }
        if acted && !quiet {
            reg.last_limit_event = Some(now);
        }
    }

    /// One monitor round. Returns false when the sandbox has ended.
    fn tick(&self) -> bool {
        let mut out = vec![];
        let ended = {
            let mut ctl = self.ctl.lock().unwrap();
            let members = self.scan(&mut out);
            if ctl.paused {
                // Pause is watched: a member running behind the pause's back (sent
                // SIGCONT by something else, or found only now) ends the sandbox.
                for b in members.iter().filter(|b| b.stopped()) {
                    ctl.held.insert((b.pid, b.start));
                }
                let running: Vec<&Bsd> = members.iter().filter(|b| !b.stopped() && !b.zombie()).collect();
                let mut fail = vec![];
                let mut strikes = HashMap::new();
                for b in &running {
                    let n = ctl.strikes.get(&b.pid).copied().unwrap_or(0) + 1;
                    if ctl.held.contains(&(b.pid, b.start)) || n >= 2 {
                        fail.push(b.pid);
                    } else {
                        self.signal_member(b, libc::SIGSTOP);
                    }
                    strikes.insert(b.pid, n);
                }
                ctl.strikes = strikes;
                if !fail.is_empty() {
                    let r = self.kill_all(&mut out);
                    ctl.paused = false;
                    ctl.strikes.clear();
                    ctl.held.clear();
                    out.push(Draft::new("control", "sandbox.terminate", "os-monitor").sandbox(&self.sb).result(if r.is_ok() { "ok" } else { "error" }).severity(Severity::Critical)
                        .details(json!({ "reason": "a process of the paused sandbox was running again (something other than AgentWarden resumed it); terminated (fail closed)", "pids": fail, "error": r.err() })));
                }
            } else {
                self.enforce_limits(&members, &mut out);
            }
            let none_left = members.iter().all(|b| b.zombie());
            none_left && self.root.reaped.load(Ordering::SeqCst)
        };
        if ended {
            self.alive.store(false, Ordering::SeqCst);
            out.push(Draft::new("sandbox", "sandbox.exited", "os-monitor").sandbox(&self.sb).details(json!({ "message": "all agent processes have exited" })));
        }
        self.emit(out);
        !ended
    }

    fn note_events(&self, evs: &[libc::kevent]) {
        let mut reg = self.reg.lock().unwrap();
        for e in evs {
            let pid = e.ident as u32;
            let Some(m) = reg.members.get_mut(&pid) else { continue };
            if e.fflags & libc::NOTE_EXEC != 0 {
                m.exec_pending = true;
            }
            if e.fflags & libc::NOTE_EXIT != 0 && e.fflags & libc::NOTE_EXITSTATUS != 0 {
                m.status = Some(e.data as i32);
            }
        }
    }

    pub(super) fn first_scan(&self) {
        let mut out = vec![];
        self.scan(&mut out);
        self.emit(out);
    }
}

fn zombie_xstatus(pid: u32) -> Option<i32> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: the buffer is a proc_bsdinfo of exactly `size` bytes.
    let n = unsafe { libc::proc_pidinfo(pid as c_int, libc::PROC_PIDTBSDINFO, 0, &mut info as *mut _ as *mut libc::c_void, size) };
    (n == size && info.pbi_status == libc::SZOMB).then_some(info.pbi_xstatus as i32)
}

/// The monitor thread: waits for kqueue process events (or 100 ms) and scans.
pub(super) fn monitor(agent: Weak<MacAgent>, kq: Arc<OwnedFd>) {
    let mut evs: Vec<libc::kevent> = (0..64).map(|_| libc::kevent { ident: 0, filter: 0, flags: 0, fflags: 0, data: 0, udata: std::ptr::null_mut() }).collect();
    let mut last = Instant::now().checked_sub(SCAN_EVERY).unwrap_or_else(Instant::now);
    loop {
        let wait = SCAN_EVERY.saturating_sub(last.elapsed());
        let ts = libc::timespec { tv_sec: 0, tv_nsec: wait.as_nanos() as libc::c_long };
        // SAFETY: `evs` has room for 64 events.
        let n = unsafe { libc::kevent(kq.as_raw_fd(), std::ptr::null(), 0, evs.as_mut_ptr(), evs.len() as c_int, &ts) };
        let Some(a) = agent.upgrade() else { return };
        if n > 0 {
            a.note_events(&evs[..n as usize]);
        }
        // Do not scan more than every 10 ms, even in a burst of events.
        if last.elapsed() < Duration::from_millis(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        last = Instant::now();
        if !a.tick() {
            return;
        }
    }
}

/// Reads the terminal (the pty's master side) line by line until every process that
/// had it open is gone.
pub(super) fn read_output(mut master: std::fs::File, pid: u32, sb: String, sink: Sink) {
    use std::io::Read;
    let mut buf = [0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    let emit = |line: &[u8]| {
        let mut s = clean_line(line);
        if s.is_empty() {
            return;
        }
        if truncate_utf8(&mut s, 4000) {
            s.push_str(" …[truncated]");
        }
        sink(Draft::new("terminal", "terminal.output", "os-monitor").sandbox(&sb).process(ProcInfo { pid, ..Default::default() }).details(json!({ "line": s })));
    };
    loop {
        match master.read(&mut buf) {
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
            // EIO: the last process holding the terminal is gone.
            Err(_) => break,
        }
    }
    if !pending.is_empty() {
        emit(&pending);
    }
}

impl RunningAgent for MacAgent {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn pause(&self) -> Result<()> {
        let mut out = vec![];
        let r = {
            let mut ctl = self.ctl.lock().unwrap();
            if ctl.paused {
                return Ok(()); // idempotent: signals do not stack
            }
            match self.stop_all(&mut out) {
                Ok(members) => {
                    ctl.paused = true;
                    ctl.strikes.clear();
                    ctl.held = members.iter().filter(|b| b.stopped()).map(|b| (b.pid, b.start)).collect();
                    Ok(())
                }
                Err(detail) => {
                    // Fail closed: kill instead of reporting a pause that does not hold.
                    let k = self.kill_all(&mut out);
                    Err(PauseFailed { detail, terminated: k.is_ok(), terminate_error: k.err() })
                }
            }
        };
        self.emit(out);
        r.map_err(Into::into)
    }

    fn resume(&self) -> Result<()> {
        let mut out = vec![];
        {
            let mut ctl = self.ctl.lock().unwrap();
            if !ctl.paused {
                return Ok(());
            }
            ctl.paused = false;
            ctl.strikes.clear();
            ctl.held.clear();
            let members = self.scan(&mut out);
            if self.group_has_members(&members) {
                sys::signal_group(self.pgid, libc::SIGCONT);
            }
            for b in members.iter().filter(|b| b.pgid != self.pgid) {
                self.signal_member(b, libc::SIGCONT);
            }
        }
        self.emit(out);
        Ok(())
    }

    fn terminate(&self) -> Result<()> {
        let mut out = vec![];
        let r = {
            let mut ctl = self.ctl.lock().unwrap();
            ctl.paused = false;
            ctl.strikes.clear();
            ctl.held.clear();
            self.kill_all(&mut out)
        };
        self.emit(out);
        match r {
            Ok(()) => Ok(()),
            Err(e) => bail!("terminate incomplete: {e}"),
        }
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn stats(&self) -> Stats {
        let reg = self.reg.lock().unwrap();
        let live = reg.members.values().filter(|m| !m.bsd.zombie());
        let mut s = Stats { total_processes: reg.total, peak_memory_bytes: reg.peak_memory, cpu_time_ms: reg.gone_cpu_ns / 1_000_000, io_read_bytes: reg.gone_read, io_write_bytes: reg.gone_write, ..Default::default() };
        for m in live {
            s.active_processes += 1;
            s.memory_bytes += m.usage.footprint;
            s.cpu_time_ms += m.usage.cpu_ns / 1_000_000;
            s.io_read_bytes += m.usage.read_bytes;
            s.io_write_bytes += m.usage.write_bytes;
        }
        s
    }
}

impl Drop for MacAgent {
    fn drop(&mut self) {
        // Like a Windows job closed with kill-on-close: nothing outlives its handle.
        let mut out = vec![];
        let _ = self.kill_all(&mut out);
        self.emit(out);
    }
}
