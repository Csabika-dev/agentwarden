//! OS backends behind the `warden_core::platform::Isolator` trait.
//! Windows: AppContainer + Job Object (real). Linux/macOS: not implemented in
//! this build; they report themselves as unsupported instead of faking it.
use std::sync::Arc;
use warden_core::platform::Isolator;

pub mod netstat;
#[cfg(windows)]
pub mod windows;

pub fn native() -> Arc<dyn Isolator> {
    #[cfg(windows)]
    {
        Arc::new(windows::WindowsIsolator::new())
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(warden_core::platform::UnsupportedIsolator("linux"))
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(warden_core::platform::UnsupportedIsolator("macos"))
    }
}

/// Mirror important events to the OS log (Windows Event Log; no-op elsewhere for now).
pub fn os_log(severity: warden_core::event::Severity, message: &str) {
    #[cfg(windows)]
    windows::event_log(severity, message);
    #[cfg(not(windows))]
    let _ = (severity, message);
}
