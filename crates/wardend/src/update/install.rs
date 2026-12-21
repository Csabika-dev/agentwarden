//! Switching the installed program files to a new version and back, so that a power cut
//! or a crash at any point leaves either the old version or the new one, never a mix.
//!
//! Everything lives in `<install folder>\update`:
//! - `staging\<version>\`: the downloaded and verified files of the next version,
//! - `previous\<version>\`: the files of the version that was replaced (kept for going back),
//! - `journal.json`: what the switch in progress is doing. Whoever starts next reads it and
//!   finishes or undoes the switch.
//!
//! The daemon cannot restart itself: it must exit before a new one can take its port and
//! data folder. So it starts a short-lived helper (`wardend --finish-update <install folder>`,
//! run from the copy of the old version), which starts the new daemon, checks that it
//! answers, and puts the old files back if it does not.
//!
//! Only the standard library, no async: the helper must stay small and predictable.
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::manifest::{FileEntry, Version, DAEMON_FILE, PROGRAM_FILES};

/// How long the new daemon gets to answer before the old version is put back. Generous,
/// because a first start can be slow (antivirus looks at the new program, a long audit log
/// is checked); a daemon that stops instead of starting is noticed much sooner.
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(180);
/// A new daemon that sees no helper watching it for this long confirms the update itself.
pub const HELPER_GONE_AFTER: Duration = Duration::from_secs(15);
pub const HELPER_ARG: &str = "--finish-update";

#[derive(Debug, Clone)]
pub struct Layout {
    pub install: PathBuf,
}

impl Layout {
    pub fn dir(&self) -> PathBuf {
        self.install.join("update")
    }
    pub fn staging(&self, version: &str) -> PathBuf {
        self.dir().join("staging").join(version)
    }
    pub fn previous(&self, version: &str) -> PathBuf {
        self.dir().join("previous").join(version)
    }
    /// Files of a version that was taken out again and could not be deleted yet (still running).
    fn discarded(&self) -> PathBuf {
        self.dir().join("discarded")
    }
    pub fn journal(&self) -> PathBuf {
        self.dir().join("journal.json")
    }
    pub fn log(&self) -> PathBuf {
        self.dir().join("update.log")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Files are being switched to the new version.
    Switching,
    /// Every file is the new version; the old daemon is about to hand over to the helper.
    Switched,
    /// The helper is starting the new daemon and waiting for it to answer.
    Starting,
    /// The new daemon answered. The update is complete.
    Done,
    /// The old files are being put back.
    RollingBack,
    /// The old files are back.
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalFile {
    pub path: String,
    /// Checksum of the file before the update; None: it did not exist.
    pub old: Option<String>,
    pub new: String,
}

/// A process of ours, named so that a later process that got the same id is not taken for it
/// (Windows hands ids out again quickly).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Proc {
    pub pid: u32,
    /// When it started, as Windows counts time. None: unknown, the id alone has to do.
    #[serde(default)]
    pub started: Option<u64>,
}

impl Proc {
    pub fn me() -> Self {
        let pid = std::process::id();
        Self { pid, started: os::started(pid) }
    }

    pub fn alive(&self) -> bool {
        !self.wait_gone(0)
    }

    /// Waits up to `ms` for it to end. True: it is gone.
    fn wait_gone(&self, ms: u32) -> bool {
        os::wait_gone(self.pid, self.started, ms)
    }
}

/// How to start the daemon again exactly as it was started.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Restart {
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub data: PathBuf,
    pub port: u16,
    /// The daemon that must be gone before the next one is started.
    pub process: Proc,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    pub from: String,
    pub to: String,
    pub phase: Phase,
    /// In the order they are switched: the daemon itself last, so that until the last step
    /// a restart still runs the old daemon, which undoes the rest.
    pub files: Vec<JournalFile>,
    pub daemon: Restart,
    /// The helper that is finishing this switch, once one has started.
    #[serde(default)]
    pub helper: Option<Proc>,
    /// Why the new version was taken out again.
    #[serde(default)]
    pub error: Option<String>,
}

/// The journal is a plain file that any program of this user could write. Its versions and
/// file names end up in paths, so they must be exactly what a real journal holds: plain
/// versions and AgentWarden's own program files. Then nothing in it points outside the
/// install folder.
fn fits(j: &Journal) -> bool {
    let sum = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    Version::parse(&j.from).is_some()
        && Version::parse(&j.to).is_some()
        && j.files.iter().all(|f| PROGRAM_FILES.contains(&f.path.as_str()) && sum(&f.new) && f.old.as_deref().is_none_or(sum))
}

pub fn read_journal(l: &Layout) -> Option<Journal> {
    let text = fs::read_to_string(l.journal()).ok()?;
    let read = serde_json::from_str::<Journal>(&text).map_err(|e| e.to_string());
    match read.and_then(|j| if fits(&j) { Ok(j) } else { Err("it names something other than versions and AgentWarden's program files".into()) }) {
        Ok(j) => Some(j),
        Err(e) => {
            // Keep it for a look, and carry on without it rather than refuse to start.
            log(l, &format!("the update journal cannot be used ({e}); set aside as journal.bad"));
            let _ = fs::rename(l.journal(), l.dir().join("journal.bad"));
            None
        }
    }
}

/// Replaces the journal in one step. The write is patient (see `write_atomic`): antivirus or
/// the indexer may hold the old journal for a moment.
pub fn write_journal(l: &Layout, j: &Journal) -> anyhow::Result<()> {
    fs::create_dir_all(l.dir())?;
    crate::state::write_atomic(&l.journal(), &serde_json::to_vec_pretty(j)?)
}

pub fn remove_journal(l: &Layout) {
    let _ = fs::remove_file(l.journal());
}

/// A line in `update\update.log`: the helper has no console and writes no audit records.
pub fn log(l: &Layout, line: &str) {
    let _ = fs::create_dir_all(l.dir());
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(l.log()) {
        let _ = writeln!(f, "{} [{}] {line}", chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true), std::process::id());
    }
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(super::manifest::hex(&h.finalize()))
}

fn rel(base: &Path, path: &str) -> PathBuf {
    path.split('/').fold(base.to_path_buf(), |p, part| p.join(part))
}

fn has_sum(path: &Path, sum: &str) -> bool {
    sha256_file(path).map(|s| s == sum).unwrap_or(false)
}

/// Stops at a named step when a test asks for it (see `test_pause` in mod.rs). Does nothing
/// in normal use.
pub type Pause<'a> = &'a dyn Fn(&str);

/// Starts a switch: notes what is there now and writes the journal. Nothing is changed yet.
pub fn begin(l: &Layout, from: &str, to: &str, files: &[FileEntry], daemon: Restart) -> anyhow::Result<Journal> {
    let mut list = Vec::new();
    for f in files {
        let installed = rel(&l.install, &f.path);
        let old = if installed.exists() { Some(sha256_file(&installed)?) } else { None };
        list.push(JournalFile { path: f.path.clone(), old, new: f.sha256.clone() });
    }
    list.sort_by_key(|f| f.path == DAEMON_FILE);
    let j = Journal { from: from.into(), to: to.into(), phase: Phase::Switching, files: list, daemon, helper: None, error: None };
    write_journal(l, &j)?;
    Ok(j)
}

/// Makes `dst` be the file `src`, in one step. Whatever `dst` was stays available as
/// `keep` (same file, second name).
///
/// Windows refuses to replace a program that is running, unless the running file has
/// another name too. So the old file first gets a second name in `keep`; then the new
/// file is renamed over `dst`, which is atomic: at every moment `dst` is a complete file,
/// the old one or the new one. This matters for the hook program, which AI tools start
/// at any time. Where a second name cannot be made (a drive without hard links), the old
/// file is moved aside first, which leaves `dst` missing for an instant.
fn replace(src: &Path, dst: &Path, keep: &Path) -> std::io::Result<()> {
    for p in [dst, keep] {
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir)?;
        }
    }
    if dst.exists() {
        if keep.exists() {
            remove_or_set_aside(keep)?;
        }
        if fs::hard_link(dst, keep).is_err() {
            fs::rename(dst, keep)?;
        }
    }
    fs::rename(src, dst)
}

/// Deletes a file; one that is still running cannot be deleted, so it gets a throwaway name.
fn remove_or_set_aside(path: &Path) -> std::io::Result<()> {
    if fs::remove_file(path).is_ok() || !path.exists() {
        return Ok(());
    }
    let mut n = 0;
    loop {
        let aside = path.with_extension(format!("old{n}"));
        if !aside.exists() {
            return fs::rename(path, aside);
        }
        n += 1;
    }
}

/// Runs one file's step, trying again for a moment when it fails: antivirus, a backup or the
/// indexer may hold a program file for an instant, and that must not fail a whole update.
/// Every step can be run again safely.
fn patiently(step: impl Fn() -> anyhow::Result<()>) -> anyhow::Result<()> {
    let mut tries = 0;
    loop {
        match step() {
            Err(_) if tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            done => return done,
        }
    }
}

/// Switches every file to the new version. Safe to run again after an interruption: files
/// that are already new are skipped. Fails without changing a file whose new version is not
/// in staging with the right checksum.
pub fn switch_forward(l: &Layout, j: &Journal, pause: Pause) -> anyhow::Result<()> {
    let staging = l.staging(&j.to);
    let previous = l.previous(&j.from);
    for (i, f) in j.files.iter().enumerate() {
        let installed = rel(&l.install, &f.path);
        patiently(|| {
            if has_sum(&installed, &f.new) {
                return Ok(());
            }
            let staged = rel(&staging, &f.path);
            anyhow::ensure!(has_sum(&staged, &f.new), "the downloaded copy of {} is missing or changed", f.path);
            replace(&staged, &installed, &rel(&previous, &f.path)).map_err(|e| anyhow::anyhow!("cannot replace {}: {e}", f.path))
        })?;
        pause(&format!("switch-{}", i + 1));
    }
    Ok(())
}

/// Puts every file back as it was before the update, the daemon first. Safe to run again.
pub fn restore(l: &Layout, j: &Journal, pause: Pause) -> anyhow::Result<()> {
    let previous = l.previous(&j.from);
    let discarded = l.discarded().join(&j.to);
    for (i, f) in j.files.iter().rev().enumerate() {
        let installed = rel(&l.install, &f.path);
        patiently(|| {
            match &f.old {
                Some(old) if has_sum(&installed, old) => {}
                Some(old) => {
                    let kept = rel(&previous, &f.path);
                    anyhow::ensure!(has_sum(&kept, old), "the kept copy of {} is missing or changed", f.path);
                    replace(&kept, &installed, &rel(&discarded, &f.path)).map_err(|e| anyhow::anyhow!("cannot put back {}: {e}", f.path))?;
                }
                // The update added this file: take it out again.
                None if installed.exists() => {
                    let aside = rel(&discarded, &f.path);
                    if let Some(dir) = aside.parent() {
                        fs::create_dir_all(dir)?;
                    }
                    if aside.exists() {
                        remove_or_set_aside(&aside)?;
                    }
                    fs::rename(&installed, &aside).map_err(|e| anyhow::anyhow!("cannot remove {}: {e}", f.path))?;
                }
                None => {}
            }
            Ok(())
        })?;
        pause(&format!("restore-{}", i + 1));
    }
    Ok(())
}

/// Whether every file is the new version.
#[cfg(test)]
fn all_new(l: &Layout, j: &Journal) -> bool {
    j.files.iter().all(|f| has_sum(&rel(&l.install, &f.path), &f.new))
}

/// Removes what is no longer needed: downloads, files of versions that were taken out, and
/// kept versions other than `keep_previous`. Best effort: a file still in use stays for next time.
pub fn tidy(l: &Layout, keep_previous: Option<&str>) {
    let _ = fs::remove_dir_all(l.dir().join("staging"));
    let _ = fs::remove_dir_all(l.discarded());
    if let Ok(dirs) = fs::read_dir(l.dir().join("previous")) {
        for d in dirs.flatten() {
            if Some(d.file_name().to_string_lossy().as_ref()) != keep_previous {
                let _ = fs::remove_dir_all(d.path());
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Processes

#[cfg(windows)]
mod os {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};

    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    pub const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    pub const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    unsafe fn start_time(h: HANDLE) -> Option<u64> {
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        (GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) != 0).then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }

    /// When the process with this id started. None: there is none (that this user may look at).
    pub fn started(pid: u32) -> Option<u64> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let t = start_time(h);
            CloseHandle(h);
            t
        }
    }

    /// Waits up to `ms` for the process to end. True: it is gone. That includes: the id
    /// now belongs to a process that started at another time, or to one this user cannot
    /// open, which is then not one of ours (the daemon and the helper run as this user).
    pub fn wait_gone(pid: u32, started: Option<u64>, ms: u32) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return true;
            }
            let gone = started.is_some_and(|s| start_time(h) != Some(s)) || WaitForSingleObject(h, ms) != WAIT_TIMEOUT;
            CloseHandle(h);
            gone
        }
    }
}

/// Linux: the start time is field 22 of /proc/<pid>/stat (clock ticks since boot), which
/// tells a process from a later one that got the same id.
#[cfg(target_os = "linux")]
mod os {
    pub fn started(pid: u32) -> Option<u64> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The program name (field 2) may hold spaces and parentheses: count from the last ')'.
        let rest = &s[s.rfind(')')? + 1..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.first() == Some(&"Z") {
            return None; // ended, only not reaped yet
        }
        f.get(19)?.parse().ok()
    }
    pub fn wait_gone(pid: u32, started: Option<u64>, ms: u32) -> bool {
        let until = std::time::Instant::now() + std::time::Duration::from_millis(u64::from(ms));
        loop {
            let now = self::started(pid);
            if now.is_none() || (started.is_some() && now != started) {
                return true;
            }
            if std::time::Instant::now() >= until {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    pub fn started(_pid: u32) -> Option<u64> {
        None
    }
    pub fn wait_gone(_pid: u32, _started: Option<u64>, _ms: u32) -> bool {
        true
    }
}

/// Starts a program of ours without a window, detached from this process.
fn spawn_hidden(mut cmd: std::process::Command) -> std::io::Result<std::process::Child> {
    cmd.stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Leave a job that would end the new process together with this one, where allowed.
        cmd.creation_flags(os::CREATE_NO_WINDOW | os::CREATE_NEW_PROCESS_GROUP | os::CREATE_BREAKAWAY_FROM_JOB);
        if let Ok(child) = cmd.spawn() {
            return Ok(child);
        }
        cmd.creation_flags(os::CREATE_NO_WINDOW | os::CREATE_NEW_PROCESS_GROUP);
    }
    cmd.spawn()
}

/// Starts the helper that finishes the journal's work once this daemon is gone. It runs
/// from the kept copy of the old version: code that is known to work.
pub fn spawn_helper(l: &Layout, j: &Journal) -> anyhow::Result<u32> {
    let exe = rel(&l.previous(&j.from), DAEMON_FILE);
    anyhow::ensure!(exe.is_file(), "the kept copy of the previous version is missing");
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg(HELPER_ARG).arg(&l.install).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    Ok(spawn_hidden(cmd)?.id())
}

fn spawn_daemon(l: &Layout, d: &Restart) -> std::io::Result<std::process::Child> {
    let mut cmd = std::process::Command::new(rel(&l.install, DAEMON_FILE));
    cmd.args(&d.args).current_dir(&d.cwd);
    // The daemon's own output goes where the launcher put it.
    match fs::OpenOptions::new().create(true).append(true).open(d.data.join("wardend.log")).and_then(|f| Ok((f.try_clone()?, f))) {
        Ok((out, err)) => cmd.stdout(out).stderr(err),
        Err(_) => cmd.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()),
    };
    spawn_hidden(cmd)
}

/// The version of the daemon answering on `port`, asked the way the dashboard asks.
pub fn running_version(port: u16, data: &Path) -> Option<String> {
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    let token = fs::read_to_string(data.join("secrets").join("api.token")).ok()?;
    let mut s = TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    // One write: a request sent in pieces can be answered before all of it has arrived.
    let request = format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n", token.trim());
    s.write_all(request.as_bytes()).ok()?;
    let mut answer = Vec::new();
    s.take(256 * 1024).read_to_end(&mut answer).ok()?;
    let answer = String::from_utf8_lossy(&answer);
    if !answer.starts_with("HTTP/1.1 200") {
        return None;
    }
    let body = &answer[answer.find("\r\n\r\n")? + 4..];
    let json: serde_json::Value = serde_json::from_str(&body[body.find('{')?..=body.rfind('}')?]).ok()?;
    json.get("version")?.as_str().map(str::to_string)
}

/// Waits until a daemon of version `want` answers twice, a little apart (one that starts
/// and falls over at once must not count). `child`: the daemon this helper started; once it
/// has ended there is little point in waiting the full time.
fn wait_healthy(d: &Restart, want: &str, child: &mut Option<std::process::Child>) -> Result<(), String> {
    let mut deadline = Instant::now() + HEALTH_TIMEOUT;
    let mut child_ended = false;
    let mut good = 0;
    loop {
        match running_version(d.port, &d.data) {
            Some(v) if v == want => good += 1,
            Some(v) => return Err(format!("the program that started reports version {v}, not {want}")),
            None => good = 0,
        }
        if good >= 2 {
            return Ok(());
        }
        if !child_ended && child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_)))) {
            // Somebody else (the tray icon) may have started the daemon first: allow a short while.
            child_ended = true;
            deadline = deadline.min(Instant::now() + Duration::from_secs(10));
        }
        if Instant::now() >= deadline {
            return Err(if child_ended { "it stopped right after starting".into() } else { format!("it did not answer within {} seconds", HEALTH_TIMEOUT.as_secs()) });
        }
        std::thread::sleep(Duration::from_millis(if good > 0 { 2000 } else { 500 }));
    }
}

/// Whether `exe` is a kept copy of an earlier version inside this install folder
/// (`<install>\update\previous\<version>\wardend.exe`), which is where the daemon starts
/// its helper from. The helper works on no other folder: otherwise the installed program
/// could be pointed at any folder holding a made-up journal, to start whatever is called
/// wardend.exe there.
pub fn is_kept_copy(l: &Layout, exe: &Path) -> bool {
    let kept_in = exe.parent().and_then(Path::parent).map(fs::canonicalize);
    matches!((kept_in, fs::canonicalize(l.dir().join("previous"))), (Some(Ok(a)), Ok(b)) if a == b)
}

/// `wardend --finish-update <install folder>`: the helper. Returns its exit code.
pub fn helper_main(l: &Layout, pause: Pause) -> i32 {
    let Some(mut j) = read_journal(l) else {
        log(l, "helper: no update in progress");
        return 1;
    };
    let outcome = match j.phase {
        Phase::Switched | Phase::Starting => start_new(l, &mut j, pause),
        Phase::RollingBack => roll_back(l, &mut j, None, pause),
        _ => Err(anyhow::anyhow!("nothing to do in phase {:?}", j.phase)),
    };
    match outcome {
        Ok(()) => 0,
        Err(e) => {
            log(l, &format!("helper: {e:#}"));
            1
        }
    }
}

/// The helper's notes in the journal. The old daemon is gone by now, so the helper goes on
/// even when a note cannot be written: whoever reads the older note still does the right
/// thing, and stopping here would leave no AgentWarden running at all.
fn note(l: &Layout, j: &Journal) {
    if let Err(e) = write_journal(l, j) {
        log(l, &format!("helper: could not write the journal ({e:#}); going on"));
    }
}

fn start_new(l: &Layout, j: &mut Journal, pause: Pause) -> anyhow::Result<()> {
    j.phase = Phase::Starting;
    j.helper = Some(Proc::me());
    note(l, j);
    if !j.daemon.process.wait_gone(30_000) {
        return roll_back(l, j, Some("the running AgentWarden did not stop for the update".into()), pause);
    }
    pause("helper-start");
    let mut child = match spawn_daemon(l, &j.daemon) {
        Ok(c) => Some(c),
        Err(e) => return roll_back(l, j, Some(format!("the new version could not be started ({e})")), pause),
    };
    log(l, &format!("helper: started version {}, waiting for it to answer", j.to));
    pause("helper-wait");
    let started = Instant::now();
    match wait_healthy(&j.daemon, &j.to, &mut child) {
        Ok(()) => {
            j.phase = Phase::Done;
            note(l, j);
            log(l, &format!("helper: version {} is running (it answered after {} s)", j.to, started.elapsed().as_secs()));
            Ok(())
        }
        Err(why) => {
            // Only the daemon this helper started is stopped, by its own handle.
            if let Some(mut c) = child {
                let _ = c.kill();
                let _ = c.wait();
            }
            roll_back(l, j, Some(why), pause)
        }
    }
}

fn roll_back(l: &Layout, j: &mut Journal, why: Option<String>, pause: Pause) -> anyhow::Result<()> {
    j.phase = Phase::RollingBack;
    j.helper = Some(Proc::me());
    if why.is_some() {
        j.error = why;
    }
    note(l, j);
    log(l, &format!("helper: going back to version {} ({})", j.from, j.error.as_deref().unwrap_or("no reason given")));
    j.daemon.process.wait_gone(30_000);
    pause("restore-0");
    let restored = restore(l, j, pause);
    if restored.is_ok() {
        j.phase = Phase::RolledBack;
        note(l, j);
    }
    // The daemon is put back first. Once it is the old one again it is started even if
    // another file is still stuck: it finishes going back (see `after_rollback`), and a
    // running old version is better than no AgentWarden at all.
    let old_daemon = j.files.iter().find(|f| f.path == DAEMON_FILE).and_then(|f| f.old.as_deref());
    if old_daemon.is_some_and(|old| has_sum(&rel(&l.install, DAEMON_FILE), old)) {
        spawn_daemon(l, &j.daemon)?;
        log(l, &format!("helper: version {} was started{}", j.from, if restored.is_ok() { "; every file is back" } else { ", but not every file is back yet" }));
    }
    restored
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> Layout {
        let dir = std::env::temp_dir().join(format!("aw-upd-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Layout { install: dir }
    }

    fn sum(bytes: &[u8]) -> String {
        super::super::manifest::hex(&Sha256::digest(bytes))
    }

    fn put(base: &Path, path: &str, content: &str) {
        let p = rel(base, path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn read(l: &Layout, path: &str) -> Option<String> {
        fs::read_to_string(rel(&l.install, path)).ok()
    }

    const FILES: [&str; 3] = ["wardend.exe", "warden-guard.exe", "agent/agent.mjs"];

    /// An install of version 1 (without agent/agent.mjs, which version 2 adds) and a staged version 2.
    fn prepared(tag: &str) -> (Layout, Journal) {
        let l = temp(tag);
        put(&l.install, "wardend.exe", "daemon 1");
        put(&l.install, "warden-guard.exe", "guard 1");
        put(&l.install, "warden-tray.exe", "tray 1");
        let mut entries = Vec::new();
        for f in FILES {
            let content = format!("{f} 2");
            put(&l.staging("0.2.0"), f, &content);
            entries.push(FileEntry { path: f.into(), size: content.len() as u64, sha256: sum(content.as_bytes()) });
        }
        let d = Restart { args: vec!["--port".into(), "1".into()], cwd: l.install.clone(), data: l.install.join("data"), port: 1, process: Proc { pid: 0, started: None } };
        let j = begin(&l, "0.1.0", "0.2.0", &entries, d).unwrap();
        (l, j)
    }

    fn no_pause(_: &str) {}

    #[test]
    fn journal_survives_a_round_trip_and_switches_the_daemon_last() {
        let (l, j) = prepared("journal");
        assert_eq!(read_journal(&l), Some(j.clone()));
        assert_eq!(j.phase, Phase::Switching);
        assert_eq!(j.files.last().unwrap().path, "wardend.exe");
        assert_eq!(j.files.iter().find(|f| f.path == "agent/agent.mjs").unwrap().old, None);
        assert_eq!(j.files.iter().find(|f| f.path == "warden-guard.exe").unwrap().old, Some(sum(b"guard 1")));
        // Nothing changed yet.
        assert_eq!(read(&l, "wardend.exe").unwrap(), "daemon 1");
        // A damaged journal is set aside, not trusted.
        fs::write(l.journal(), "{ half").unwrap();
        assert_eq!(read_journal(&l), None);
        assert!(l.dir().join("journal.bad").exists());
        let _ = fs::remove_dir_all(&l.install);
    }

    #[test]
    fn switch_then_restore_gives_back_exactly_the_old_files() {
        let (l, j) = prepared("roundtrip");
        switch_forward(&l, &j, &no_pause).unwrap();
        assert!(all_new(&l, &j));
        assert_eq!(read(&l, "wardend.exe").unwrap(), "wardend.exe 2");
        assert_eq!(read(&l, "agent/agent.mjs").unwrap(), "agent/agent.mjs 2");
        assert_eq!(read(&l, "warden-tray.exe").unwrap(), "tray 1", "a file the release does not name is left alone");
        // The previous version is kept.
        assert_eq!(fs::read_to_string(l.previous("0.1.0").join("wardend.exe")).unwrap(), "daemon 1");
        assert_eq!(fs::read_to_string(l.previous("0.1.0").join("warden-guard.exe")).unwrap(), "guard 1");

        restore(&l, &j, &no_pause).unwrap();
        assert_eq!(read(&l, "wardend.exe").unwrap(), "daemon 1");
        assert_eq!(read(&l, "warden-guard.exe").unwrap(), "guard 1");
        assert_eq!(read(&l, "agent/agent.mjs"), None, "a file the update added is taken out again");
        assert!(!all_new(&l, &j));
        // Running either again changes nothing.
        restore(&l, &j, &no_pause).unwrap();
        assert_eq!(read(&l, "wardend.exe").unwrap(), "daemon 1");
        tidy(&l, None);
        assert!(!l.dir().join("staging").exists() && !l.dir().join("discarded").exists());
        let _ = fs::remove_dir_all(&l.install);
    }

    /// Stops a switch or a restore after `n` files, the way a power cut would.
    fn interrupted(n: usize, f: impl FnOnce(Pause) -> anyhow::Result<()>) {
        let stop = format!("-{n}");
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = f(&|step: &str| {
                if step.ends_with(&stop) {
                    std::panic::resume_unwind(Box::new(()));
                }
            });
        }));
        assert!(r.is_err(), "the step to stop at was not reached");
    }

    #[test]
    fn an_interrupted_switch_can_be_finished_or_undone_from_every_step() {
        for n in 1..=FILES.len() {
            // Finished.
            let (l, j) = prepared(&format!("fwd{n}"));
            interrupted(n, |p| switch_forward(&l, &j, p));
            assert_eq!(all_new(&l, &j), n == FILES.len());
            // Until the last step the daemon is still the old one.
            assert_eq!(read(&l, "wardend.exe").unwrap(), if n == FILES.len() { "wardend.exe 2" } else { "daemon 1" });
            switch_forward(&l, &j, &no_pause).unwrap();
            assert!(all_new(&l, &j));
            let _ = fs::remove_dir_all(&l.install);

            // Undone.
            let (l, j) = prepared(&format!("undo{n}"));
            interrupted(n, |p| switch_forward(&l, &j, p));
            restore(&l, &j, &no_pause).unwrap();
            assert_eq!(read(&l, "wardend.exe").unwrap(), "daemon 1");
            assert_eq!(read(&l, "warden-guard.exe").unwrap(), "guard 1");
            assert_eq!(read(&l, "agent/agent.mjs"), None);
            let _ = fs::remove_dir_all(&l.install);
        }
    }

    #[test]
    fn an_interrupted_restore_can_be_finished_from_every_step() {
        for n in 1..=FILES.len() {
            let (l, j) = prepared(&format!("back{n}"));
            switch_forward(&l, &j, &no_pause).unwrap();
            interrupted(n, |p| restore(&l, &j, p));
            // The daemon is put back first.
            assert_eq!(read(&l, "wardend.exe").unwrap(), "daemon 1");
            restore(&l, &j, &no_pause).unwrap();
            assert_eq!(read(&l, "warden-guard.exe").unwrap(), "guard 1");
            assert_eq!(read(&l, "agent/agent.mjs"), None);
            let _ = fs::remove_dir_all(&l.install);
        }
    }

    #[test]
    fn a_changed_download_is_never_switched_in() {
        let (l, j) = prepared("tamper");
        put(&l.staging("0.2.0"), "warden-guard.exe", "something else");
        let e = switch_forward(&l, &j, &no_pause).unwrap_err().to_string();
        assert!(e.contains("warden-guard.exe"), "{e}");
        assert_eq!(read(&l, "warden-guard.exe").unwrap(), "guard 1");
        assert_eq!(read(&l, "wardend.exe").unwrap(), "daemon 1", "the daemon comes last, so it was not reached");
        restore(&l, &j, &no_pause).unwrap();
        assert_eq!(read(&l, "agent/agent.mjs"), None);
        let _ = fs::remove_dir_all(&l.install);
    }

    /// The reason for the second name: a program that is running can be replaced in one step,
    /// without a moment in which its path is missing. Uses a copy of this test program as the
    /// running one.
    #[cfg(windows)]
    #[test]
    fn a_running_program_is_replaced_without_ever_being_missing() {
        let l = temp("running");
        let me = std::env::current_exe().unwrap();
        let running = l.install.join("warden-guard.exe");
        fs::copy(&me, &running).unwrap();
        // The copy runs the ignored test `hold_still`, which only waits.
        let mut holder = std::process::Command::new(&running)
            .args(["--exact", "update::install::tests::hold_still", "--ignored", "--nocapture"])
            .env("AW_UPDATE_TEST_HOLD", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert!(holder.try_wait().unwrap().is_none(), "the copy should still be running");

        // Plainly replacing it is refused by Windows...
        let new = l.install.join("new.exe");
        fs::write(&new, "new guard").unwrap();
        assert!(fs::rename(&new, &running).is_err());
        assert!(running.exists());
        // ...with a second name it works, and the running copy keeps running.
        // (Tried again like in a real update: antivirus may hold the fresh copy for a moment.)
        patiently(|| Ok(replace(&new, &running, &l.previous("0.1.0").join("warden-guard.exe"))?)).unwrap();
        assert_eq!(fs::read_to_string(&running).unwrap(), "new guard");
        assert!(holder.try_wait().unwrap().is_none());
        assert_eq!(fs::metadata(l.previous("0.1.0").join("warden-guard.exe")).unwrap().len(), fs::metadata(&me).unwrap().len());

        let _ = holder.kill();
        let _ = holder.wait();
        let _ = fs::remove_dir_all(&l.install);
    }

    /// Not a test: what the copy in `a_running_program_is_replaced_without_ever_being_missing` runs.
    #[test]
    #[ignore]
    fn hold_still() {
        if std::env::var_os("AW_UPDATE_TEST_HOLD").is_some() {
            std::thread::sleep(Duration::from_secs(20));
        }
    }

    #[test]
    fn nobody_answering_means_no_version() {
        let l = temp("health");
        // Port 9 (discard) on loopback: nothing listens there.
        assert_eq!(running_version(9, &l.install), None);
        fs::create_dir_all(l.install.join("secrets")).unwrap();
        fs::write(l.install.join("secrets").join("api.token"), "t").unwrap();
        assert_eq!(running_version(9, &l.install), None);
        let _ = fs::remove_dir_all(&l.install);
    }

    #[test]
    fn the_health_check_reads_the_version_a_daemon_reports() {
        use std::net::TcpListener;
        let l = temp("health2");
        fs::create_dir_all(l.install.join("secrets")).unwrap();
        fs::write(l.install.join("secrets").join("api.token"), "secret-token\n").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for answer in ["HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 34\r\n\r\n{\"version\":\"0.2.0\",\"os\":\"windows\"}", "HTTP/1.1 401 Unauthorized\r\ncontent-length: 2\r\n\r\n{}"] {
                let (mut s, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 2048];
                while !request.ends_with(b"\r\n\r\n") {
                    let n = s.read(&mut buf).unwrap();
                    request.extend_from_slice(&buf[..n]);
                }
                seen.push(String::from_utf8_lossy(&request).into_owned());
                s.write_all(answer.as_bytes()).unwrap();
            }
            seen
        });
        assert_eq!(running_version(port, &l.install).as_deref(), Some("0.2.0"));
        assert_eq!(running_version(port, &l.install), None, "an answer that is not 200 is not a healthy daemon");
        let seen = server.join().unwrap();
        assert!(seen[0].starts_with("GET /api/status HTTP/1.1\r\n") && seen[0].contains("Authorization: Bearer secret-token\r\n"), "{}", seen[0]);
        let _ = fs::remove_dir_all(&l.install);
    }

    #[test]
    fn the_helper_is_the_kept_copy_inside_the_folder_it_works_on() {
        let (l, j) = prepared("kept");
        switch_forward(&l, &j, &no_pause).unwrap();
        assert!(is_kept_copy(&l, &l.previous("0.1.0").join("wardend.exe")));
        // Not the installed program, not this test program, not a copy kept in another folder.
        assert!(!is_kept_copy(&l, &l.install.join("wardend.exe")));
        assert!(!is_kept_copy(&l, &std::env::current_exe().unwrap()));
        let (other, j2) = prepared("kept-other");
        switch_forward(&other, &j2, &no_pause).unwrap();
        assert!(!is_kept_copy(&l, &other.previous("0.1.0").join("wardend.exe")));
        let _ = fs::remove_dir_all(&l.install);
        let _ = fs::remove_dir_all(&other.install);

        // With no journal there is nothing to finish.
        let l = temp("helper");
        assert_eq!(helper_main(&l, &no_pause), 1);
        let _ = fs::remove_dir_all(&l.install);
    }

    #[test]
    fn a_journal_that_points_outside_the_program_files_is_not_used() {
        let (l, good) = prepared("journal-paths");
        let planted = |change: &dyn Fn(&mut Journal)| {
            let mut j = good.clone();
            change(&mut j);
            write_journal(&l, &j).unwrap();
            let read = read_journal(&l);
            // Set aside, so the next start does not trip over it again.
            assert!(read.is_some() || !l.journal().exists());
            read
        };
        assert!(planted(&|_| {}).is_some());
        assert_eq!(planted(&|j| j.files[0].path = "../outside-the-folder.txt".into()), None);
        assert_eq!(planted(&|j| j.files[0].path = r"C:\Windows\x.exe".into()), None);
        assert_eq!(planted(&|j| j.files[0].path = "agent/other.mjs".into()), None);
        assert_eq!(planted(&|j| j.from = r"..\..\x".into()), None);
        assert_eq!(planted(&|j| j.to = "0.2.0/..".into()), None);
        assert_eq!(planted(&|j| j.files[0].new = "../x".into()), None);
        assert_eq!(planted(&|j| j.files[1].old = Some("x".into())), None);
        let _ = fs::remove_dir_all(&l.install);
    }

    /// Antivirus, a backup or the indexer opens a file for a moment. Stands in for them:
    /// holds `path` open in a way that lets nobody else read, replace or rename it.
    #[cfg(windows)]
    fn held_for_a_moment(path: &Path) -> std::thread::JoinHandle<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let f = fs::OpenOptions::new().read(true).share_mode(0).open(path).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(f);
        })
    }

    #[cfg(windows)]
    #[test]
    fn a_file_held_for_a_moment_fails_neither_the_journal_nor_the_switch() {
        let (l, mut j) = prepared("held");
        let holder = held_for_a_moment(&l.journal());
        j.phase = Phase::Switched;
        write_journal(&l, &j).unwrap();
        holder.join().unwrap();
        assert_eq!(read_journal(&l).unwrap().phase, Phase::Switched);

        let holder = held_for_a_moment(&l.staging("0.2.0").join("warden-guard.exe"));
        switch_forward(&l, &j, &no_pause).unwrap();
        holder.join().unwrap();
        assert!(all_new(&l, &j));

        let holder = held_for_a_moment(&l.previous("0.1.0").join("warden-guard.exe"));
        restore(&l, &j, &no_pause).unwrap();
        holder.join().unwrap();
        assert_eq!(read(&l, "warden-guard.exe").unwrap(), "guard 1");
        let _ = fs::remove_dir_all(&l.install);
    }

    /// The helper cannot put every file back (here: the kept copy of the hook program is
    /// gone). The daemon is the old one again, so it must still be started. The stand-in
    /// "wardend.exe" of these tests is a text file, so the start itself fails, and that
    /// failure is the proof that the helper got as far as starting it.
    #[test]
    fn going_back_starts_the_old_daemon_even_if_another_file_is_stuck() {
        let (l, mut j) = prepared("stuck");
        switch_forward(&l, &j, &no_pause).unwrap();
        fs::remove_file(l.previous("0.1.0").join("warden-guard.exe")).unwrap();
        let e = roll_back(&l, &mut j, Some("it did not answer".into()), &no_pause).unwrap_err();
        assert_eq!(read(&l, "wardend.exe").unwrap(), "daemon 1", "the daemon is put back first");
        assert!(e.downcast_ref::<std::io::Error>().is_some(), "expected the failed start of the daemon, got: {e:#}");
        // The journal still says that going back is not finished, for the daemon that starts next.
        assert_eq!(read_journal(&l).unwrap().phase, Phase::RollingBack);
        let _ = fs::remove_dir_all(&l.install);
    }

    #[cfg(windows)]
    #[test]
    fn a_process_id_that_was_handed_out_again_is_not_the_old_process() {
        let me = Proc::me();
        assert!(me.started.is_some());
        assert!(me.alive());
        // Same id, started at another time: a different program that got the id later.
        assert!(!Proc { pid: me.pid, started: Some(me.started.unwrap() - 1) }.alive());
        // A journal from before the start time was written down: the id alone decides.
        assert!(Proc { pid: me.pid, started: None }.alive());
        assert!(!Proc { pid: 0, started: None }.alive());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_process_tests {
    #[test]
    fn start_times_tell_a_live_process_from_an_ended_one() {
        let me = std::process::id();
        let t = super::os::started(me).expect("this process has a start time");
        assert!(!super::os::wait_gone(me, Some(t), 30), "this process is still running");
        assert!(super::os::wait_gone(me, Some(t + 1), 0), "another start time is another process");
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        let started = super::os::started(pid);
        child.wait().unwrap();
        assert!(super::os::wait_gone(pid, started, 500));
    }
}
