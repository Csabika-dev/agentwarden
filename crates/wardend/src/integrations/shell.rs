//! The command line a tool's settings hold to start AgentWarden's check program:
//! `<warden-guard> hook <tool id> <event>`, written for the shell that tool uses.
//!
//! A quoted path alone is only a piece of text to PowerShell: it prints it and reports
//! success, and the check would be off without anyone noticing. So every form here is
//! tested against a real program in `hooktest.rs`, on Windows and on Linux and macOS.
use std::path::{Path, PathBuf};

use anyhow::{ensure, Result};
use serde_json::Value;

pub use crate::guard::PROGRAM;

/// The command for this system: in `windows`' form there, for sh on Linux and macOS.
pub fn here(program: &Path, id: &str, event: &str, windows: fn(&Path, &str, &str) -> String) -> String {
    if cfg!(windows) { windows(program, id, event) } else { posix(program, id, event) }
}

/// Text for sh in single quotes, where nothing means anything. A quote cannot be in them, and
/// fish reads a backslash there too, so these two stand between the quoted parts. After a `$`
/// the quotes end and begin again: Grok looks for `$NAME` in the text of a command, whatever
/// the quotes say, and does not run a hook with a variable that is not set.
fn sh_quote(path: &Path) -> String {
    let mut out = String::from("'");
    for c in path.to_string_lossy().chars() {
        match c {
            '\'' | '\\' => out.extend(['\'', '\\', c, '\'']),
            '$' => out.push_str("$''"),
            _ => out.push(c),
        }
    }
    out + "'"
}

/// The reverse of [`sh_quote`].
fn sh_unquote(quoted: &str) -> String {
    let (mut out, mut inside) = (String::new(), false);
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => inside = !inside,
            '\\' if !inside => out.extend(chars.next()),
            _ => out.push(c),
        }
    }
    out
}

/// For sh, bash, zsh, dash and fish: `'/…/warden-guard' hook <id> <event>`.
pub fn posix(program: &Path, id: &str, event: &str) -> String {
    format!("{} hook {id} {event}", sh_quote(program))
}

/// As [`posix`], for a tool that takes every failure of the command as a "no": when the program
/// cannot be started, or was ended before it could answer, the command ends with `missing`.
pub fn posix_or(program: &Path, id: &str, event: &str, missing: u8) -> String {
    format!("{}; c=$?; [ $c -lt 126 ] || c={missing}; exit $c", posix(program, id, event))
}

/// A path that means the same with or without quotes, in PowerShell and in cmd.
pub fn plain(path: &Path) -> bool {
    let s = path.to_string_lossy();
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '\\' | '/' | ':' | '.' | '_' | '-'))
}

/// PowerShell also reads the curly quotes as quotes.
fn is_ps_quote(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}')
}

/// PowerShell text in single quotes: a quote inside is written twice.
fn ps_quote(path: &Path) -> String {
    let mut out = String::from("'");
    for c in path.to_string_lossy().chars() {
        out.push(c);
        if is_ps_quote(c) {
            out.push(c);
        }
    }
    out + "'"
}

/// The reverse of [`ps_quote`].
fn ps_unquote(quoted: &str) -> String {
    let inner = quoted.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')).unwrap_or(quoted);
    let mut out = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if is_ps_quote(c) && chars.peek() == Some(&c) {
            chars.next();
        }
    }
    out
}

/// For PowerShell: `& 'C:\…\warden-guard.exe' hook <id> <event>`.
pub fn powershell(program: &Path, id: &str, event: &str) -> String {
    format!("& {} hook {id} {event}", ps_quote(program))
}

/// For tools that use PowerShell but fall back to another shell: the bare path when it needs
/// no quotes (that runs everywhere), otherwise the PowerShell form.
pub fn bare_or_powershell(program: &Path, id: &str, event: &str) -> String {
    if plain(program) { format!("{} hook {id} {event}", program.display()) } else { powershell(program, id, event) }
}

/// For cmd.exe: `"C:\…\warden-guard.exe" hook <id> <event>`. cmd takes the quotes away
/// again when the path holds one of its own special characters, or has no space in it (then
/// `;`, `,` and `=` split the path), so such a folder is refused.
pub fn cmd(program: &Path, id: &str, event: &str) -> Result<String> {
    let s = program.to_string_lossy();
    ensure!(
        !s.contains(['&', '<', '>', '(', ')', '@', '^', '|', '%', '"', ';', ',', '=']),
        "AgentWarden is in a folder whose name contains one of & ( ) < > @ ^ | % ; , =. This tool starts the check through the Windows command prompt, which cannot start a program from such a folder. Move AgentWarden to a folder with a simpler name."
    );
    Ok(format!("\"{s}\" hook {id} {event}"))
}

/// Whether a command line starts AgentWarden's check for this tool.
pub fn is_ours(command: &str, id: &str) -> bool {
    command.to_ascii_lowercase().contains("warden-guard") && command.contains(&format!(" hook {id} "))
}

/// The program a command line of ours starts. Only that: whether the rest of the line is
/// still as AgentWarden wrote it is for the caller to compare. Settings that a person keeps
/// the same on several computers can hold another system's form.
pub fn program_of(command: &str, id: &str) -> Option<PathBuf> {
    let head = command[..command.rfind(&format!(" hook {id} "))?].trim();
    let (unquote, head): (fn(&str) -> String, _) = match head.strip_prefix('&') {
        Some(rest) => (ps_unquote, rest.trim()),
        None => (sh_unquote, head),
    };
    let path = match head.chars().next()? {
        '\'' => unquote(head),
        '"' => head.trim_matches('"').to_string(),
        _ => head.to_string(),
    };
    Some(PathBuf::from(path))
}

/// Whether this is the hook program's name, on Windows or on the other systems. The last part
/// after either separator: a hook file can name a Windows path on any system.
fn named_like_it(program: &Path) -> bool {
    let path = program.to_string_lossy();
    let name = path.rsplit(['\\', '/']).next().unwrap_or_default().to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name) == "warden-guard"
}

/// The program one hook entry starts, if the entry is AgentWarden's for this tool. Reads
/// both the form without a shell (`command` or `exec`, plus `args`) and the shell forms.
pub fn handler_program(handler: &Value, id: &str) -> Option<PathBuf> {
    if let Some(args) = handler.get("args").and_then(Value::as_array) {
        let program = PathBuf::from(handler.get("command").or_else(|| handler.get("exec"))?.as_str()?);
        return (named_like_it(&program) && args.first()? == "hook" && args.get(1)? == id).then_some(program);
    }
    ["command", "powershell", "windows", "bash"].iter().filter_map(|k| handler.get(*k)?.as_str()).find(|c| is_ours(c, id)).and_then(|c| program_of(c, id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn builds_and_reads_back_every_form() {
        let simple = Path::new(r"C:\AgentWarden\warden-guard.exe");
        let odd = Path::new(r"C:\Users\Jo O'Neil (x) & co\Åpp\warden-guard.exe");
        // What Windows writes for a name typed with a "smart" apostrophe.
        let curly = Path::new("C:\\Users\\Jo O\u{2019}Neil\\it\u{2018}s\\warden-guard.exe");
        assert_eq!(bare_or_powershell(simple, "codex", "PreToolUse"), r"C:\AgentWarden\warden-guard.exe hook codex PreToolUse");
        assert_eq!(bare_or_powershell(odd, "codex", "PreToolUse"), r"& 'C:\Users\Jo O''Neil (x) & co\Åpp\warden-guard.exe' hook codex PreToolUse");
        assert_eq!(powershell(simple, "gemini", "BeforeTool"), r"& 'C:\AgentWarden\warden-guard.exe' hook gemini BeforeTool");
        assert_eq!(cmd(simple, "antigravity", "PreToolUse").unwrap(), r#""C:\AgentWarden\warden-guard.exe" hook antigravity PreToolUse"#);
        assert!(cmd(odd, "antigravity", "PreToolUse").is_err());
        assert!(cmd(Path::new(r"C:\Program Files (x86)\AW\warden-guard.exe"), "antigravity", "PreToolUse").is_err());
        assert!(cmd(Path::new(r"C:\Jo O'Neil [1]\Åpp\warden-guard.exe"), "antigravity", "PreToolUse").is_ok());

        assert_eq!(powershell(curly, "codex", "E"), "& 'C:\\Users\\Jo O\u{2019}\u{2019}Neil\\it\u{2018}\u{2018}s\\warden-guard.exe' hook codex E");
        for (program, id) in [(simple, "codex"), (odd, "codex"), (odd, "copilot"), (curly, "codex")] {
            for command in [bare_or_powershell(program, id, "E"), powershell(program, id, "E"), format!("{}; exit $LASTEXITCODE", powershell(program, id, "E"))] {
                assert!(is_ours(&command, id), "{command}");
                assert!(!is_ours(&command, "grok"), "{command}");
                assert_eq!(program_of(&command, id).as_deref(), Some(program), "{command}");
            }
        }
        assert_eq!(program_of(&cmd(simple, "antigravity", "E").unwrap(), "antigravity").as_deref(), Some(simple));
        assert!(!is_ours("node C:\\tools\\lint.js hook codex pre", "codex"));
    }

    #[test]
    fn builds_and_reads_back_the_form_for_sh() {
        let mac = Path::new("/Users/jo/Library/Application Support/AgentWarden/bin/warden-guard");
        let odd = Path::new("/home/jo o'neil/$HOME \"x\" `y` & co; *\\Åpp/warden-guard");
        assert_eq!(posix(mac, "gemini", "BeforeTool"), "'/Users/jo/Library/Application Support/AgentWarden/bin/warden-guard' hook gemini BeforeTool");
        assert_eq!(posix(odd, "codex", "Stop"), r#"'/home/jo o'\''neil/$''HOME "x" `y` & co; *'\\'Åpp/warden-guard' hook codex Stop"#);
        for program in [mac, odd, Path::new("/opt/aw/warden-guard"), Path::new("/'/\\/warden-guard")] {
            for command in [posix(program, "codex", "PreToolUse"), posix_or(program, "codex", "PreToolUse", 2)] {
                assert!(is_ours(&command, "codex") && !is_ours(&command, "grok"), "{command}");
                assert_eq!(program_of(&command, "codex").as_deref(), Some(program), "{command}");
                assert_eq!(handler_program(&json!({ "type": "command", "bash": command }), "codex").as_deref(), Some(program));
            }
        }
        // What this system's tools get.
        let form = here(Path::new("/opt/aw/warden-guard"), "codex", "E", powershell);
        assert_eq!(form.starts_with('&'), cfg!(windows), "{form}");
    }

    #[test]
    fn knows_its_own_entries() {
        let unix = json!({ "type": "command", "command": "/opt/a w/warden-guard", "args": ["hook", "claude-code", "PreToolUse"] });
        assert_eq!(handler_program(&unix, "claude-code"), Some(PathBuf::from("/opt/a w/warden-guard")));
        assert_eq!(handler_program(&json!({ "command": "/opt/not-warden-guard", "args": ["hook", "claude-code", "x"] }), "claude-code"), None);
        let exec = json!({ "type": "command", "command": r"C:\AW\Warden-Guard.exe", "args": ["hook", "claude-code", "PreToolUse"] });
        assert_eq!(handler_program(&exec, "claude-code"), Some(PathBuf::from(r"C:\AW\Warden-Guard.exe")));
        assert_eq!(handler_program(&exec, "codex"), None);
        assert_eq!(handler_program(&json!({ "command": r"C:\other\tool.exe", "args": ["hook", "claude-code", "x"] }), "claude-code"), None);
        assert_eq!(handler_program(&json!({ "command": r"C:\AW\warden-guard.exe", "args": ["mcp"] }), "claude-code"), None);
        let shell = json!({ "type": "command", "powershell": r"& 'C:\A W\warden-guard.exe' hook copilot preToolUse; exit $LASTEXITCODE" });
        assert_eq!(handler_program(&shell, "copilot"), Some(PathBuf::from(r"C:\A W\warden-guard.exe")));
        assert_eq!(handler_program(&json!({ "command": "echo hi" }), "copilot"), None);
        assert_eq!(handler_program(&json!("text"), "copilot"), None);
    }
}
