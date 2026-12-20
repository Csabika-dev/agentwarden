//! warden-tray: AgentWarden's icon next to the clock. Shows the protection light, opens the
//! dashboard, pauses and resumes protection, stops sandboxes, and keeps the daemon running
//! (starts it, and starts it again if it stops by itself, a few times at most).
//!
//! warden-tray [--data DIR] [--port N] [--agent-dir DIR] [--run-key KEY] [--background] [--quiet] [--quit]
//!
//! Settings come from `install.json` next to the program (written by Setup.ps1), then from the
//! arguments. `--background`: do not open the dashboard (used at Windows start). `--quit`: ask
//! the running tray for this data folder to quit (and stop the daemon it started), then exit.
//! `--quiet` (tests): no notifications, message boxes or browser; `tray.log` in the data folder
//! says what would have been shown.
#![cfg_attr(not(test), windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

mod api;
mod icon;
mod look;
#[cfg(windows)]
mod daemon;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod win;

use std::path::PathBuf;

/// The registry key (under HKEY_CURRENT_USER) of programs that start with Windows.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "AgentWarden";

#[derive(Debug, Clone)]
pub struct Config {
    pub data: PathBuf,
    pub port: u16,
    pub agent_dir: Option<PathBuf>,
    pub run_key: String,
    pub background: bool,
    pub quiet: bool,
    pub quit: bool,
    pub exe: PathBuf,
    /// Settings given on the command line, repeated in the "start with Windows" command.
    pub explicit: Vec<String>,
}

impl Config {
    pub fn from_args(exe: PathBuf, install_json: Option<&str>, args: &[String]) -> Result<Config, String> {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
        let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
        let mut c = Config {
            data: local.join("AgentWarden"),
            port: 7878,
            agent_dir: Some(dir.join("agent")).filter(|a| a.is_dir()),
            run_key: RUN_KEY.into(),
            background: false,
            quiet: false,
            quit: false,
            exe,
            explicit: vec![],
        };
        if let Some(j) = install_json.and_then(|t| serde_json::from_str::<serde_json::Value>(t.trim_start_matches('\u{feff}')).ok()) {
            if let Some(d) = j["data"].as_str().filter(|d| !d.is_empty()) {
                c.data = PathBuf::from(d);
            }
            if let Some(p) = j["port"].as_u64().and_then(|p| u16::try_from(p).ok()) {
                c.port = p;
            }
            if let Some(k) = j["run_key"].as_str().filter(|k| !k.is_empty()) {
                c.run_key = k.into();
            }
        }
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
            match a.as_str() {
                "--data" => {
                    c.data = PathBuf::from(value("--data")?);
                    c.explicit.extend(["--data".into(), quoted(&c.data)]);
                }
                "--port" => {
                    c.port = value("--port")?.parse().map_err(|_| "--port needs a number".to_string())?;
                    c.explicit.extend(["--port".into(), c.port.to_string()]);
                }
                "--agent-dir" => {
                    let a = PathBuf::from(value("--agent-dir")?);
                    c.explicit.extend(["--agent-dir".into(), quoted(&a)]);
                    c.agent_dir = Some(a);
                }
                "--run-key" => c.run_key = value("--run-key")?,
                "--background" => c.background = true,
                "--quiet" => c.quiet = true,
                "--quit" => c.quit = true,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        Ok(c)
    }

    /// What Windows runs at sign-in when "Start with Windows" is on.
    pub fn startup_command(&self) -> String {
        let mut s = format!("\"{}\" --background", self.exe.display());
        for a in &self.explicit {
            s.push(' ');
            s.push_str(a);
        }
        s
    }
}

/// A path as one argument on a Windows command line. Backslashes right before the closing
/// quote are doubled: `"D:\AW\"` would otherwise be read as `D:\AW"` and the rest of the line.
fn quoted(p: &std::path::Path) -> String {
    let s = p.display().to_string();
    let trailing = s.len() - s.trim_end_matches('\\').len();
    format!("\"{s}{}\"", "\\".repeat(trailing))
}

/// Names the single-instance lock and window after the data folder, so a test tray with its
/// own data never meets the real one.
pub fn instance_name(data: &std::path::Path) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data.to_string_lossy().to_lowercase().bytes() {
        h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
    }
    format!("AgentWardenTray-{h:016x}")
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe = std::env::current_exe().unwrap_or_default();
    let install = exe.parent().and_then(|d| std::fs::read_to_string(d.join("install.json")).ok());
    let code = match Config::from_args(exe, install.as_deref(), &args) {
        Ok(cfg) => tray::run(cfg),
        Err(e) => {
            eprintln!("warden-tray: {e}");
            2
        }
    };
    std::process::exit(code);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("The AgentWarden tray runs on Windows only.");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn settings_come_from_install_json_then_arguments() {
        let exe = PathBuf::from(r"C:\Users\Zoë\AppData\Local\Programs\Agent [W]\warden-tray.exe");
        let c = Config::from_args(exe.clone(), None, &[]).unwrap();
        assert_eq!((c.port, c.run_key.as_str(), c.background), (7878, RUN_KEY, false));
        assert!(c.data.ends_with("AgentWarden"));
        assert_eq!(c.startup_command(), format!("\"{}\" --background", exe.display()));

        let j = r#"{"data": "D:\\AW data", "port": 7896, "run_key": "Software\\AgentWardenTest\\Run"}"#;
        let c = Config::from_args(exe.clone(), Some(&format!("\u{feff}{j}")), &[]).unwrap();
        assert_eq!((c.data.clone(), c.port, c.run_key.as_str()), (PathBuf::from(r"D:\AW data"), 7896, r"Software\AgentWardenTest\Run"));
        assert_eq!(c.startup_command(), format!("\"{}\" --background", exe.display()), "install.json is read again at start");

        let c = Config::from_args(exe.clone(), Some(j), &args(&["--port", "7899", "--data", r"E:\x y", "--quiet", "--background"])).unwrap();
        assert_eq!((c.port, c.quiet, c.background), (7899, true, true));
        assert_eq!(c.startup_command(), format!("\"{}\" --background --port 7899 --data \"E:\\x y\"", exe.display()));
        let c = Config::from_args(exe.clone(), None, &args(&["--data", r"D:\AW\", "--agent-dir", r"C:\"])).unwrap();
        assert!(c.startup_command().ends_with(r#" --data "D:\AW\\" --agent-dir "C:\\""#), "{}", c.startup_command());
        assert!(Config::from_args(exe.clone(), None, &args(&["--port"])).is_err());
        assert!(Config::from_args(exe, None, &args(&["--bogus"])).is_err());
    }

    #[test]
    fn instance_names_depend_on_the_data_folder_only() {
        let a = instance_name(std::path::Path::new(r"C:\Users\x\AppData\Local\AgentWarden"));
        assert_eq!(a, instance_name(std::path::Path::new(r"c:\users\X\appdata\local\agentwarden")));
        assert_ne!(a, instance_name(std::path::Path::new(r"C:\Temp\aw-test")));
        assert!(a.starts_with("AgentWardenTray-") && a.len() == 32);
    }
}
