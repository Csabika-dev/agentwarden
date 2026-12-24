//! What the daemon and the hook program must both know about the computer they run on, in one
//! place so that they mean the same: the hook program has this file compiled in as well.
use std::path::PathBuf;

/// The hook program's name. It sits next to wardend.
pub const PROGRAM: &str = if cfg!(windows) { "warden-guard.exe" } else { "warden-guard" };

/// The small file next to the hook program that leads it to the daemon.
pub const HOOK_FILE: &str = "warden-guard.json";

/// The person's home folder. Windows' own name for it counts on Windows only: WSL can be set
/// to pass it on to Linux, where it names a folder on another disk.
pub fn home_folder() -> Option<PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) { set("USERPROFILE").or_else(|| set("HOME")) } else { set("HOME") }
}

/// The file this program was started from, by its own name. macOS answers with the link a
/// program was started through, and next to that link there is nothing of AgentWarden's.
pub fn own_program() -> std::io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(if cfg!(windows) { exe } else { std::fs::canonicalize(&exe).unwrap_or(exe) })
}

/// Which start of which computer this is: another text on every computer, and after every start
/// of the system. None where the system does not say it (Windows).
pub fn boot() -> Option<String> {
    #[cfg(target_os = "linux")]
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    #[cfg(target_os = "macos")]
    let text = {
        let (mut text, mut size) = ([0u8; 64], 64);
        // SAFETY: the name ends with a zero, and the call writes no more than `size` bytes and
        // says how many.
        let r = unsafe { libc::sysctlbyname(c"kern.bootsessionuuid".as_ptr(), text.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) };
        if r == 0 { String::from_utf8_lossy(&text[..size]).into_owned() } else { String::new() }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let text = String::new();
    let text = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    (!text.is_empty()).then(|| text.to_string())
}

/// Which processes this program can see. A tool that runs in a container or as a Flatpak counts
/// its processes by itself, so "there is no process 4711" says nothing about the daemon there.
/// None where every program sees the same ones.
pub fn process_view() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    // Two programs with the same view get the same text, such as "pid:[4026531836]".
    Some(std::fs::read_link("/proc/self/ns/pid").map(|ns| ns.to_string_lossy().into_owned()).unwrap_or_default())
}
