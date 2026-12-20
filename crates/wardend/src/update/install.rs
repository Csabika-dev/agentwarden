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

use super::manifest::{FileEntry, DAEMON_FILE};

/// How long the new daemon gets to answer before the old version is put back.
pub const HEALTH_TIMEOUT: Duration = Duration::from_secs(60);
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

/// How to start the daemon again exactly as it was started.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Restart {
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub data: PathBuf,
    pub port: u16,
    /// The daemon that must be gone before the next one is started.
    pub pid: u32,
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
    #[serde(default)]
    pub helper_pid: Option<u32>,
    /// Why the new version was taken out again.
    #[serde(default)]
    pub error: Option<String>,
}

pub fn read_journal(l: &Layout) -> Option<Journal> {
    let text = fs::read_to_string(l.journal()).ok()?;
    match serde_json::from_str(&text) {
        Ok(j) => Some(j),
        Err(e) => {
            // Written atomically, so this should not happen. Keep it for a look, and carry on
            // without it rather than refuse to start.
            log(l, &format!("the update journal could not be read ({e}); set aside as journal.bad"));
            let _ = fs::rename(l.journal(), l.dir().join("journal.bad"));
            None
        }
    }
}

pub fn write_journal(l: &Layout, j: &Journal) -> std::io::Result<()> {
    fs::create_dir_all(l.dir())?;
    let tmp = l.dir().join("journal.tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(serde_json::to_string_pretty(j).unwrap_or_default().as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, l.journal())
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
    let j = Journal { from: from.into(), to: to.into(), phase: Phase::Switching, files: list, daemon, helper_pid: None, error: None };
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

/// Switches every file to the new version. Safe to run again after an interruption: files
/// that are already new are skipped. Fails without changing a file whose new version is not
/// in staging with the right checksum.
pub fn switch_forward(l: &Layout, j: &Journal, pause: Pause) -> anyhow::Result<()> {
    let staging = l.staging(&j.to);
    let previous = l.previous(&j.from);
    for (i, f) in j.files.iter().enumerate() {
        let installed = rel(&l.install, &f.path);
        if !has_sum(&installed, &f.new) {
            let staged = rel(&staging, &f.path);
            anyhow::ensure!(has_sum(&staged, &f.new), "the downloaded copy of {} is missing or changed", f.path);
            replace(&staged, &installed, &rel(&previous, &f.path)).map_err(|e| anyhow::anyhow!("cannot replace {}: {e}", f.path))?;
        }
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
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};

    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    pub const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    pub const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    /// Waits up to `ms` for the process to end. True: it is gone (or never existed).
    pub fn wait_gone(pid: u32, ms: u32) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return true;
            }
            let gone = WaitForSingleObject(h, ms) != WAIT_TIMEOUT;
            CloseHandle(h);
            gone
        }
    }
}

#[cfg(not(windows))]
mod os {
    pub fn wait_gone(_pid: u32, _ms: u32) -> bool {
        true
    }
}

pub fn process_alive(pid: u32) -> bool {
    !os::wait_gone(pid, 0)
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

/// `wardend --finish-update <install folder>`: the helper. Returns the exit code, or None
/// when the command line is not the helper's.
pub fn helper_main(args: &[String], pause: Pause) -> Option<i32> {
    if args.first().map(String::as_str) != Some(HELPER_ARG) {
        return None;
    }
    let l = Layout { install: PathBuf::from(args.get(1)?) };
    let Some(mut j) = read_journal(&l) else {
        log(&l, "helper: no update in progress");
        return Some(1);
    };
    let outcome = match j.phase {
        Phase::Switched | Phase::Starting => start_new(&l, &mut j, pause),
        Phase::RollingBack => roll_back(&l, &mut j, None, pause),
        _ => Err(anyhow::anyhow!("nothing to do in phase {:?}", j.phase)),
    };
    Some(match outcome {
        Ok(()) => 0,
        Err(e) => {
            log(&l, &format!("helper: {e:#}"));
            1
        }
    })
}

fn start_new(l: &Layout, j: &mut Journal, pause: Pause) -> anyhow::Result<()> {
    j.phase = Phase::Starting;
    j.helper_pid = Some(std::process::id());
    write_journal(l, j)?;
    if !os::wait_gone(j.daemon.pid, 30_000) {
        return roll_back(l, j, Some("the running AgentWarden did not stop for the update".into()), pause);
    }
    pause("helper-start");
    let mut child = match spawn_daemon(l, &j.daemon) {
        Ok(c) => Some(c),
        Err(e) => return roll_back(l, j, Some(format!("the new version could not be started ({e})")), pause),
    };
    log(l, &format!("helper: started version {}, waiting for it to answer", j.to));
    pause("helper-wait");
    match wait_healthy(&j.daemon, &j.to, &mut child) {
        Ok(()) => {
            j.phase = Phase::Done;
            write_journal(l, j)?;
            log(l, &format!("helper: version {} is running", j.to));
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
    j.helper_pid = Some(std::process::id());
    if why.is_some() {
        j.error = why;
    }
    write_journal(l, j)?;
    log(l, &format!("helper: going back to version {} ({})", j.from, j.error.as_deref().unwrap_or("no reason given")));
    os::wait_gone(j.daemon.pid, 30_000);
    pause("restore-0");
    restore(l, j, pause)?;
    j.phase = Phase::RolledBack;
    write_journal(l, j)?;
    spawn_daemon(l, &j.daemon)?;
    log(l, &format!("helper: version {} is back and was started", j.from));
    Ok(())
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
        let d = Restart { args: vec!["--port".into(), "1".into()], cwd: l.install.clone(), data: l.install.join("data"), port: 1, pid: 0 };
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
        replace(&new, &running, &l.previous("0.1.0").join("warden-guard.exe")).unwrap();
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
    fn only_the_helper_command_line_is_the_helper() {
        assert_eq!(helper_main(&[], &no_pause), None);
        assert_eq!(helper_main(&["--data".into(), "x".into()], &no_pause), None);
        let l = temp("helper");
        // With no journal there is nothing to finish.
        assert_eq!(helper_main(&[HELPER_ARG.into(), l.install.display().to_string()], &no_pause), Some(1));
        let _ = fs::remove_dir_all(&l.install);
    }
}
