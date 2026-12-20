//! Mirrors important events to the systemd journal (the Linux counterpart of the Windows
//! Event Log), over journald's native socket protocol: no C library, no subprocess.
use super::pure::journal;
use warden_core::event::Severity;

pub const SOCKET: &str = "/run/systemd/journal/socket";

pub fn available() -> bool {
    std::path::Path::new(SOCKET).exists()
}

pub fn log(sev: Severity, message: &str) {
    let prio = if sev >= Severity::Critical {
        journal::PRIO_ERR
    } else if sev >= Severity::High {
        journal::PRIO_WARNING
    } else {
        journal::PRIO_INFO
    };
    let Ok(s) = std::os::unix::net::UnixDatagram::unbound() else { return };
    let _ = s.send_to(&journal::entry(prio, message), SOCKET);
}
