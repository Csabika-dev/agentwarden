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
            // Runtimes (Node.js, Python) run agents as a custom command with their path.
            let launchable = launch.is_some() || matches!(id, "node" | "python");
            out.push(json!({ "id": id, "name": name, "kind": kind, "path": p, "launchable": launchable, "launch": launch_v, "note": note }));
        }
    };
    let bridged = "Runs in a sandbox through AgentWarden's bridge: no administrator step needed. It uses its own AI service and sign-in: allow that service's website in the network rules.";

    // Claude Code: the native build (claude.exe) runs with hooks, so every tool call is shown and can need your approval.
    let native = env_path("USERPROFILE", r".local\bin\claude.exe").filter(|p| p.is_file()).or_else(|| which("claude.exe"));
    match native {
        Some(p) => add("claude-code", "Claude Code", "cli", Some(p.clone()), Some(("claude-code", p.display().to_string())),
            "Runs in a sandbox with no administrator step. AgentWarden shows every tool it uses (commands, file edits, web) and can ask you first. It uses the AI through AgentWarden, so add your API key in Settings."),
        None => add("claude-code", "Claude Code (npm)", "cli", env_path("APPDATA", r"npm\claude.cmd"), None,
            "This Claude Code was installed with npm, which can't run in a sandbox yet. Install the native build (run `claude install` once) and reopen this dialog."),
    }

    let codex_pkg = env_path("APPDATA", r"npm\node_modules\@openai\codex");
    let codex = codex_pkg.as_deref().filter(|p| p.is_dir()).and_then(codex_native).or_else(|| which("codex.exe"));
    match codex {
        Some(p) => add("codex", "OpenAI Codex CLI", "cli", Some(p.clone()), Some(("cli", format!("{} exec --skip-git-repo-check", quoted(&p)))), bridged),
        None => add("codex", "OpenAI Codex CLI", "cli", env_path("APPDATA", r"npm\codex.cmd"), env_path("APPDATA", r"npm\codex.cmd").map(|p| ("cli", quoted(&p))), bridged),
    }
    let gemini = env_path("APPDATA", r"npm\gemini.cmd");
    add("gemini", "Gemini CLI", "cli", gemini.clone(), gemini.as_ref().map(|p| ("cli", quoted(p))),
        "Runs in a sandbox through AgentWarden's bridge (no administrator step). It is a Node.js program: commands it starts itself may not work inside the sandbox. It uses its own AI service and sign-in.");
    let aider = which("aider.exe");
    add("aider", "Aider", "cli", aider.clone(), aider.as_ref().map(|p| ("cli", quoted(p))), bridged);

    add("claude-desktop", "Claude desktop app", "desktop", env_path("LOCALAPPDATA", r"AnthropicClaude").or_else(|| env_path("LOCALAPPDATA", r"Programs\Claude")), None, "Desktop app. Detected for visibility; running a full GUI app inside the sandbox isn't supported in this build.");
    add("cursor", "Cursor", "desktop", env_path("LOCALAPPDATA", r"Programs\cursor"), None, "Desktop IDE with an AI agent. Detected only; GUI apps can't be sandboxed in this build.");
    add("vscode", "VS Code (Copilot / agents)", "desktop", env_path("LOCALAPPDATA", r"Programs\Microsoft VS Code"), None, "Detected only.");
    add("ollama", "Ollama (local models)", "runtime", env_path("LOCALAPPDATA", r"Programs\Ollama"), None, "Local model server. A sandbox can be allowed to reach it only via an explicit policy (private addresses are blocked by default).");
    add("node", "Node.js runtime", "runtime", which("node.exe").or_else(|| Some(PathBuf::from(r"C:\Program Files\nodejs\node.exe"))), None, "Used by the built-in reference agent. Can run Node.js agents as a custom command.");
    add("python", "Python runtime", "runtime", which("python.exe").filter(|p| !p.to_string_lossy().contains("WindowsApps")), None, "Can run Python-based agents as a custom command.");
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
