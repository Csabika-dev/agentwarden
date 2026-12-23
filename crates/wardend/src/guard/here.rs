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
