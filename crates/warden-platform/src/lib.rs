//! OS backends behind the `warden_core::platform::Isolator` trait.
//! Windows: AppContainer + Job Object. Linux: user, mount, PID, network, IPC and UTS
//! namespaces, a private mount tree (+ Landlock), seccomp and cgroup v2 (see `linux`).
//! macOS: a generated Seatbelt profile + a process group per sandbox (see `macos`).
use std::sync::Arc;
use warden_core::platform::Isolator;

// The macOS module's pure parts (profile text, LaunchAgent file, lsof parsing, socket
// layout) build on every OS, so their tests run everywhere and the daemon's LaunchAgent
// code is tested on every OS too; the backend itself is macOS only.
pub mod dnscache;
pub mod macos;
pub mod netstat;
pub mod oslog;
#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "linux")]
pub mod linux;

// The Linux backend's plain logic (mount plan, seccomp program, parsers) needs no Linux
// kernel, so its tests also run on the other systems' test runs.
#[cfg(all(test, not(target_os = "linux")))]
#[path = "linux/pure/mod.rs"]
mod linux_pure;

pub fn native() -> Arc<dyn Isolator> {
    #[cfg(windows)]
    {
        Arc::new(windows::WindowsIsolator::new())
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxIsolator::new())
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacIsolator::new())
    }
}

/// Mirror important events to the OS log: the Windows Event Log, the systemd journal on
/// Linux, Unified Logging on macOS (no-op elsewhere).
pub fn os_log(severity: warden_core::event::Severity, message: &str) {
    #[cfg(windows)]
    windows::event_log(severity, message);
    #[cfg(target_os = "linux")]
    linux::journald::log(severity, message);
    #[cfg(target_os = "macos")]
    macos::os_log(severity, message);
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let _ = (severity, message);
}
