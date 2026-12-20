//! OS backends behind the `warden_core::platform::Isolator` trait.
//! Windows: AppContainer + Job Object. Linux: user, mount, PID, network, IPC and UTS
//! namespaces, a private mount tree (+ Landlock), seccomp and cgroup v2 (see `linux`).
//! macOS: not implemented in this build; it reports itself as unsupported instead of
//! faking it.
use std::sync::Arc;
use warden_core::platform::Isolator;

pub mod netstat;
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
        Arc::new(warden_core::platform::UnsupportedIsolator("macos"))
    }
}

/// Mirror important events to the OS log: the Windows Event Log, the systemd journal on
/// Linux (no-op elsewhere for now).
pub fn os_log(severity: warden_core::event::Severity, message: &str) {
    #[cfg(windows)]
    windows::event_log(severity, message);
    #[cfg(target_os = "linux")]
    linux::journald::log(severity, message);
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = (severity, message);
}
