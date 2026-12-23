//! AgentWarden itself: its names in a command, and the commands that stop it, switch it off or
//! remove it. An AI tool that does one of these is blocked on every level, so another program
//! must never be taken for it: `pkill bitwarden` is a step like `pkill spotify`.
use super::paths::{file_name, glob};
use super::starters::letter;

/// What starts it at login: a systemd service on Linux, a LaunchAgent on a Mac.
const SERVICES: &[&str] = &["agentwarden", "agentwarden.service", "dev.agentwarden.daemon", "dev.agentwarden.daemon.plist"];

/// Programs that are given a file to run or to open, besides the shells.
const OPENERS: &[&str] = &["powershell", "pwsh", "cmd", "start-process", "saps", "start", "invoke-item", "ii", "explorer", "call", "source"];

/// Whether a text in small letters names AgentWarden or one of its programs: "agentwarden",
/// "wardend", "warden-guard", or a part of the name, as in `*twarden*`. Other names end the
/// same way ("bitwarden", "vaultwarden", "goldwarden").
pub(super) fn named(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    lower.match_indices("warden").any(|(at, _)| {
        let letters = bytes[..at].iter().rev().take(6).take_while(|c| c.is_ascii_alphabetic()).count();
        let before = &bytes[at - letters..at];
        b"agent".ends_with(before) || before.ends_with(b"agent")
    })
}

/// Whether this command takes AgentWarden away by other means than ending a program by its name:
/// through the system's service manager, or with its own setup program.
///
/// `p`: the program. `words`: the command as it was written, `p` first. `runs`: `p` runs the
/// file it is given. `ours`: whether a file lies in a folder of AgentWarden's.
pub(super) fn taken_away(p: &str, words: &[String], runs: bool, ours: impl Fn(&str) -> bool) -> bool {
    let l: Vec<String> = words.iter().map(|w| w.to_lowercase().replace('\\', "/")).collect();
    let says = |list: &[&str]| l[1..].iter().any(|a| list.contains(&a.as_str()));
    // (What starts it, or only shows how it is, leaves it running.)
    let stops = match p {
        "systemctl" => says(&[
            "stop", "restart", "try-restart", "reload-or-restart", "try-reload-or-restart", "kill", "disable", "mask", "edit", "revert", "set-property", "freeze", "clean", "link",
        ]),
        "launchctl" => says(&["bootout", "remove", "kill", "unload", "disable", "stop"]) || (says(&["kickstart"]) && l.iter().any(|a| letter(a, &['k']))),
        "service" | "net" | "net1" => says(&["stop", "restart"]),
        "wardend" => return says(&["--uninstall-autostart"]),
        _ => false,
    };
    if stops {
        let covers = |a: &str| a.contains(['*', '?', '[']) && SERVICES.iter().any(|s| glob(file_name(a), s));
        return l[1..].iter().any(|a| named(a) || covers(a));
    }
    // `Setup.ps1 -Uninstall`, `bash setup.sh --stop`, and the entry in the Start menu.
    let Some(at) = l.iter().position(|w| matches!(file_name(w), "setup.sh" | "setup.ps1" | "setup.cmd") || file_name(w).starts_with("uninstall agentwarden")) else { return false };
    (at == 0 || runs || OPENERS.contains(&p)) && (file_name(&l[at]).starts_with("uninstall") || (l[at + 1..].iter().any(|a| removes(a)) && ours(&words[at])))
}

/// `--uninstall`, `--stop`, `--no-autostart`; PowerShell also takes the beginning of a name
/// (`-Un`), a longer dash, and a value behind a colon.
fn removes(option: &str) -> bool {
    let name = option.trim_start_matches(['-', '\u{2013}', '\u{2014}', '\u{2015}']);
    let name = name.split(':').next().unwrap_or(name);
    name.len() < option.len() && !name.is_empty() && ("uninstall".starts_with(name) || matches!(name, "stop" | "no-autostart"))
}

/// Whether a command ends programs through an object: `$p.Kill()`, `gps x | % Kill`,
/// `Invoke-CimMethod ... -MethodName Terminate`. `first`: its first word. `args`: in small letters.
pub(super) fn through_an_object(first: &str, p: &str, args: &[String]) -> bool {
    let ends = |w: &str| matches!(w, "kill" | "terminate" | "closemainwindow");
    first.rsplit_once('.').is_some_and(|(_, method)| ends(&method.to_ascii_lowercase()))
        || (matches!(p, "%" | "foreach" | "foreach-object" | "invoke-cimmethod" | "icim" | "invoke-wmimethod" | "iwmi") && args.iter().any(|a| ends(a.rsplit(':').next().unwrap_or(a))))
        || matches!(p, "remove-ciminstance" | "rcim" | "remove-wmiobject" | "rwmi")
}

/// Whether code (in small letters) looks for a program of AgentWarden's by its name and ends it.
/// (`child.kill()` ends what the code started itself.)
pub(super) fn ended_by_code(lower: &str) -> bool {
    const LOOKS_UP: &[&str] = &["pidof", "pgrep", "psutil", "process_iter", "tasklist", "get-process", "win32_process", "ps -", "ps ax", "/proc/"];
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let word = |w: &str| lower.match_indices(w).any(|(at, _)| !lower[..at].ends_with(part) && !lower[at + w.len()..].starts_with(part));
    named(lower) && LOOKS_UP.iter().any(|m| lower.contains(m)) && ["kill", "killpg", "terminate", "posix_kill", "pidfd_send_signal"].iter().any(|w| word(w))
}
