//! OS backends behind the `warden_core::platform::Isolator` trait.
//! Windows: AppContainer + Job Object. macOS: Seatbelt profile + process group
//! (`macos/`). Linux: not implemented in this build; it reports itself as unsupported
//! instead of faking it.
use std::sync::Arc;
use warden_core::platform::Isolator;

// The macOS module's pure parts (profile text, LaunchAgent file, lsof parsing) also
// build in test builds elsewhere, so their tests run on every OS.
#[cfg(any(target_os = "macos", test))]
pub mod macos;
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
        Arc::new(macos::MacIsolator::new())
    }
}

/// Mirror important events to the OS log (Windows Event Log; macOS Unified Logging;
/// no-op elsewhere for now).
pub fn os_log(severity: warden_core::event::Severity, message: &str) {
    #[cfg(windows)]
    windows::event_log(severity, message);
    #[cfg(target_os = "macos")]
    macos::os_log(severity, message);
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = (severity, message);
}
