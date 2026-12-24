//! Starting, watching and stopping wardend. The daemon is started without a window; its
//! output goes to `<data>\wardend.log` (the previous run's to `wardend.previous.log`).
//! `<data>\wardend.run.json` holds its pid and port, in the same format as AgentWarden.ps1, so a
//! tray that is started again finds the daemon it started before.
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT};
use windows_sys::Win32::System::Console::{AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler, CTRL_C_EVENT};
use windows_sys::Win32::System::Threading::*;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// How long a sign-out waits for the daemon at most. With all else the tray needs, about 3 seconds.
pub const SIGN_OUT_WAIT: std::time::Duration = std::time::Duration::from_millis(2500);

/// An open handle to a process: it cannot be confused with a later process that gets the same pid.
pub struct Proc {
    pub pid: u32,
    h: HANDLE,
}

unsafe impl Send for Proc {}

impl Drop for Proc {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.h) };
    }
}

impl Proc {
    pub fn open(pid: u32) -> Option<Proc> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
        (!h.is_null()).then_some(Proc { pid, h })
    }

    pub fn image(&self) -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(self.h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }

    /// Waits up to `ms` for the process to end; true when it has ended.
    pub fn wait(&self, ms: u32) -> bool {
        unsafe { WaitForSingleObject(self.h, ms) != WAIT_TIMEOUT }
    }

    pub fn alive(&self) -> bool {
        !self.wait(0)
    }

    pub fn exit_code(&self) -> u32 {
        let mut code = 0;
        unsafe { GetExitCodeProcess(self.h, &mut code) };
        code
    }

    fn kill(&self) {
        unsafe { TerminateProcess(self.h, 1) };
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase();
    norm(a) == norm(b)
}

/// True when a daemon holds this data folder (the lock wardend takes before anything else).
pub fn data_in_use(data: &Path) -> bool {
    let Ok(f) = std::fs::OpenOptions::new().write(true).open(data.join("secrets").join("wardend.lock")) else { return false };
    matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

pub fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// The last line the daemon wrote, to say why it stopped.
pub fn last_log_line(data: &Path) -> Option<String> {
    let text = std::fs::read(data.join("wardend.log")).ok()?;
    let text = String::from_utf8_lossy(&text[text.len().saturating_sub(4096)..]).to_string();
    text.lines().rev().map(str::trim).find(|l| !l.is_empty() && !l.contains("auth?t=")).map(|l| crate::look::clean(l, 300))
}

pub struct Daemon {
    pub exe: PathBuf,
    pub data: PathBuf,
    pub port: u16,
    pub agent_dir: Option<PathBuf>,
    proc_: Option<Proc>,
}

impl Daemon {
    pub fn new(exe: PathBuf, data: PathBuf, port: u16, agent_dir: Option<PathBuf>) -> Self {
        Daemon { exe, data, port, agent_dir, proc_: None }
    }

    fn run_file(&self) -> PathBuf {
        self.data.join("wardend.run.json")
    }

    /// Takes over the daemon an earlier tray (or AgentWarden.ps1) started from the same
    /// program folder, if it still runs.
    pub fn adopt(&mut self) -> bool {
        let Ok(text) = std::fs::read_to_string(self.run_file()) else { return false };
        let Ok(run) = serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) else { return false };
        let (Some(pid), Some(port)) = (run["pid"].as_u64(), run["port"].as_u64()) else { return false };
        if port != self.port as u64 {
            return false;
        }
        let Some(p) = Proc::open(pid as u32) else { return false };
        if p.alive() && p.image().is_some_and(|img| same_file(&img, &self.exe)) {
            self.proc_ = Some(p);
            return true;
        }
        false
    }

    /// Whether this tray started (or took over) the daemon, so Quit stops it.
    pub fn ours(&self) -> bool {
        self.proc_.is_some()
    }

    pub fn running(&self) -> bool {
        self.proc_.as_ref().is_some_and(Proc::alive)
    }

    /// The daemon this tray watches has ended: its exit code (and it is forgotten).
    pub fn exited(&mut self) -> Option<u32> {
        let code = self.proc_.as_ref().filter(|p| !p.alive()).map(Proc::exit_code)?;
        self.proc_ = None;
        Some(code)
    }

    pub fn start(&mut self) -> Result<(), String> {
        if !self.exe.is_file() {
            return Err(format!("its program is missing ({}). Run Setup again to repair it.", self.exe.display()));
        }
        std::fs::create_dir_all(&self.data).map_err(|e| format!("its data folder cannot be created ({e})."))?;
        let log_path = self.data.join("wardend.log");
        let _ = std::fs::rename(&log_path, self.data.join("wardend.previous.log"));
        let log = std::fs::File::create(&log_path).map_err(|e| format!("its log file cannot be written ({e})."))?;
        let log2 = log.try_clone().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(&self.exe);
        cmd.arg("--data").arg(&self.data).arg("--port").arg(self.port.to_string());
        if let Some(a) = &self.agent_dir {
            cmd.arg("--agent-dir").arg(a);
        }
        if let Some(dir) = self.exe.parent() {
            cmd.current_dir(dir);
        }
        // A program that started the tray may have switched Ctrl+C off for its children (Git Bash
        // does); the daemon would inherit that and could not be stopped cleanly.
        unsafe { SetConsoleCtrlHandler(None, 0) };
        // No window, but a console of its own: the daemon and the analyzer it starts share it,
        // and Ctrl+C sent to it is how they are asked to stop cleanly.
        let child = cmd.stdin(Stdio::null()).stdout(log).stderr(log2).creation_flags(CREATE_NO_WINDOW)
            .spawn().map_err(|e| format!("it could not be started ({e})."))?;
        let p = Proc::open(child.id()).ok_or("it started but cannot be watched.")?;
        let _ = std::fs::write(self.run_file(), json!({ "pid": p.pid, "port": self.port }).to_string());
        self.proc_ = Some(p);
        Ok(())
    }

    /// Asks the daemon to stop (Ctrl+C, so it records that it stopped and closes its audit log),
    /// and ends it after 8 seconds if it is still there (open dashboard pages keep it waiting).
    /// `signing_out`: Windows does that itself then, and must not be held up for long. The daemon
    /// writes its last entry before anything else.
    /// Says how it went, for the log.
    pub fn stop(&mut self, signing_out: bool) -> String {
        let Some(p) = self.proc_.take() else { return String::new() };
        let mut how = "it had already stopped".to_string();
        if p.alive() {
            unsafe {
                if AttachConsole(p.pid) != 0 {
                    SetConsoleCtrlHandler(None, 1); // the tray shares the console for a moment: ignore it here
                    GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
                    FreeConsole();
                }
            }
            how = "it stopped".into();
            if signing_out {
                if !p.wait(SIGN_OUT_WAIT.as_millis() as u32) {
                    how = "it was still busy, and Windows ends it".into();
                }
            } else if !p.wait(8000) {
                p.kill();
                p.wait(3000);
                how = "it did not stop within 8 seconds and was ended".into();
            }
            unsafe { SetConsoleCtrlHandler(None, 0) };
        }
        if std::fs::read_to_string(self.run_file()).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).is_some_and(|r| r["pid"].as_u64() == Some(p.pid as u64)) {
            let _ = std::fs::remove_file(self.run_file());
        }
        how
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_free_port_and_an_unlocked_folder_are_seen_as_free() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(!port_free(port));
        drop(l);
        assert!(port_free(port));

        let data = std::env::temp_dir().join(format!("aw-tray-lock-{}", std::process::id()));
        std::fs::create_dir_all(data.join("secrets")).unwrap();
        assert!(!data_in_use(&data), "no lock file");
        let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(data.join("secrets").join("wardend.lock")).unwrap();
        assert!(!data_in_use(&data), "a lock file nobody holds");
        f.lock().unwrap();
        assert!(data_in_use(&data), "held by a daemon");
        drop(f);
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn does_not_adopt_a_process_that_is_not_its_daemon() {
        let data = std::env::temp_dir().join(format!("aw-tray-adopt-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        // This test process is alive, but it is not wardend.exe from the tray's folder.
        std::fs::write(data.join("wardend.run.json"), json!({ "pid": std::process::id(), "port": 7896 }).to_string()).unwrap();
        let mut d = Daemon::new(PathBuf::from(r"C:\nowhere\wardend.exe"), data.clone(), 7896, None);
        assert!(!d.adopt());
        let me = std::env::current_exe().unwrap();
        let mut d = Daemon::new(me.clone(), data.clone(), 7896, None);
        assert!(d.adopt(), "the same program and port");
        let mut d = Daemon::new(me, data.clone(), 7897, None);
        assert!(!d.adopt(), "another port");
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn the_last_log_line_never_shows_the_sign_in_link() {
        let data = std::env::temp_dir().join(format!("aw-tray-log-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("wardend.log"), "Error: cannot listen on 127.0.0.1:7896: in use\nDashboard: http://127.0.0.1:7896/auth?t=abc\n\n").unwrap();
        assert_eq!(last_log_line(&data).as_deref(), Some("Error: cannot listen on 127.0.0.1:7896: in use"));
        let _ = std::fs::remove_dir_all(&data);
    }
}
