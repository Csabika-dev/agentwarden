//! Finds AI agents and runtimes installed on this computer, so the user can
//! pick one instead of typing a command line.
//!
//! Each launchable agent carries `launch: {kind, command}`, which the New
//! sandbox dialog uses as is: Claude Code (native build) runs as kind
//! `claude-code` (bridge + hooks + readable output); Codex, Gemini CLI and Aider
//! run as kind `cli` (bridge only). Bridged agents need no administrator step.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn env_path(var: &str, rest: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(|v| PathBuf::from(v).join(rest))
}

fn which(exe: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join(exe)).find(|f| f.is_file()))
}

fn quoted(p: &Path) -> String {
    let s = p.display().to_string();
    if s.contains(' ') { format!("\"{s}\"") } else { s }
}

/// The native Codex program inside its npm package (the `codex.cmd` shim starts
/// it through Node.js, which the sandbox does not need). Bounded search.
fn codex_native(pkg: &Path) -> Option<PathBuf> {
    let mut stack = vec![(pkg.to_path_buf(), 0usize)];
    let mut seen = 0;
    while let Some((d, depth)) = stack.pop() {
        for e in std::fs::read_dir(&d).ok()?.flatten() {
            seen += 1;
            if seen > 5000 {
                return None;
            }
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_file() && e.file_name().to_string_lossy().eq_ignore_ascii_case("codex.exe") {
                return Some(p);
            }
            if ft.is_dir() && !ft.is_symlink() && depth < 8 {
                stack.push((p, depth + 1));
            }
        }
    }
    None
}

pub fn detect() -> Vec<Value> {
    let mut out = vec![];
    let mut add = |id: &str, name: &str, kind: &str, path: Option<PathBuf>, launch: Option<(&str, String)>, note: &str| {
        if let Some(p) = path.filter(|p| p.exists()) {
            let launch_v = launch.as_ref().map(|(k, c)| json!({ "kind": k, "command": c }));
            // Node.js and Python run an agent as a program with their path in front.
            let launchable = launch.is_some() || matches!(id, "node" | "python");
            out.push(json!({ "id": id, "name": name, "kind": kind, "path": p, "launchable": launchable, "launch": launch_v, "note": note }));
        }
    };
    // These sentences stand on the forms and in Settings: plain words, and what to do.
    let own_service = "It uses its own AI service and sign-in: allow the website of that service.";
    let has_windows = "A program with windows of its own cannot run in a sandbox yet.";

    // Claude Code: the native build (claude.exe) runs with hooks, so every tool call is shown and can need your approval.
    let native = env_path("USERPROFILE", r".local\bin\claude.exe").filter(|p| p.is_file()).or_else(|| which("claude.exe"));
    match native {
        Some(p) => add("claude-code", "Claude Code", "cli", Some(p.clone()), Some(("claude-code", p.display().to_string())),
            "AgentWarden shows each tool it uses (commands, file changes, web) and can ask you first. It needs your API key from Settings."),
        None => add("claude-code", "Claude Code (npm)", "cli", env_path("APPDATA", r"npm\claude.cmd"), None,
            "Run \"claude install\" once to get the version that works in a sandbox, then open this page again."),
    }

    let codex_pkg = env_path("APPDATA", r"npm\node_modules\@openai\codex");
    let codex = codex_pkg.as_deref().filter(|p| p.is_dir()).and_then(codex_native).or_else(|| which("codex.exe"));
    match codex {
        Some(p) => add("codex", "OpenAI Codex CLI", "cli", Some(p.clone()), Some(("cli", format!("{} exec --skip-git-repo-check", quoted(&p)))), own_service),
        None => add("codex", "OpenAI Codex CLI", "cli", env_path("APPDATA", r"npm\codex.cmd"), env_path("APPDATA", r"npm\codex.cmd").map(|p| ("cli", quoted(&p))), own_service),
    }
    let gemini = env_path("APPDATA", r"npm\gemini.cmd");
    add("gemini", "Gemini CLI", "cli", gemini.clone(), gemini.as_ref().map(|p| ("cli", quoted(p))),
        "It uses its own AI service and sign-in: allow the website of that service. Commands that it starts itself may not work in a sandbox.");
    let aider = which("aider.exe");
    add("aider", "Aider", "cli", aider.clone(), aider.as_ref().map(|p| ("cli", quoted(p))), own_service);

    add("claude-desktop", "Claude desktop app", "desktop", env_path("LOCALAPPDATA", r"AnthropicClaude").or_else(|| env_path("LOCALAPPDATA", r"Programs\Claude")), None, has_windows);
    add("cursor", "Cursor", "desktop", env_path("LOCALAPPDATA", r"Programs\cursor"), None, has_windows);
    add("vscode", "VS Code (Copilot / agents)", "desktop", env_path("LOCALAPPDATA", r"Programs\Microsoft VS Code"), None, has_windows);
    add("ollama", "Ollama (local models)", "runtime", env_path("LOCALAPPDATA", r"Programs\Ollama"), None, "It runs AI models on this PC. A sandbox reaches it only if you allow it.");
    add("node", "Node.js", "runtime", which("node.exe").or_else(|| Some(PathBuf::from(r"C:\Program Files\nodejs\node.exe"))), None, "For an agent written in JavaScript: put the path of its file behind the command.");
    add("python", "Python", "runtime", which("python.exe").filter(|p| !p.to_string_lossy().contains("WindowsApps")), None, "For an agent written in Python: put the path of its file behind the command.");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launchable_agents_say_how_to_launch() {
        for a in detect() {
            let launch = &a["launch"];
            if !launch.is_null() {
                assert!(matches!(launch["kind"].as_str(), Some("claude-code" | "cli")), "{a}");
                assert!(launch["command"].as_str().is_some_and(|c| !c.is_empty()), "{a}");
                assert_eq!(a["launchable"], true, "{a}");
            }
            if a["kind"] == "desktop" {
                assert_eq!(a["launchable"], false, "{a}");
            }
        }
    }

    #[test]
    fn what_is_said_about_a_program_is_plain() {
        for a in detect() {
            let note = a["note"].as_str().unwrap();
            assert!(note.ends_with('.') && note.len() <= 160, "short, because the forms cut at 160: {a}");
            for word in ["runtime", "bridge", "policy", "GUI", "IDE", "administrator", "custom command", "etected"] {
                assert!(!note.contains(word) && !a["name"].as_str().unwrap().contains(word), "{word}: {a}");
            }
        }
    }

    #[test]
    fn codex_search_is_bounded() {
        let dir = std::env::temp_dir().join(format!("aw-detect-{}", std::process::id()));
        let deep = dir.join("node_modules").join("@openai").join("codex-win32-x64").join("vendor").join("x86_64-pc-windows-msvc").join("codex");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("codex.exe"), b"MZ").unwrap();
        assert_eq!(codex_native(&dir), Some(deep.join("codex.exe")));
        assert_eq!(codex_native(&dir.join("missing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
