//! Finds AI agents and runtimes installed on this computer, so the user can
//! pick one instead of typing a command line.
use serde_json::{json, Value};
use std::path::PathBuf;

fn env_path(var: &str, rest: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(|v| PathBuf::from(v).join(rest))
}

fn which(exe: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join(exe)).find(|f| f.is_file()))
}

pub fn detect() -> Vec<Value> {
    let mut out = vec![];
    let mut add = |id: &str, name: &str, kind: &str, path: Option<PathBuf>, launchable: bool, note: &str| {
        if let Some(p) = path.filter(|p| p.exists()) {
            out.push(json!({ "id": id, "name": name, "kind": kind, "path": p, "launchable": launchable, "note": note }));
        }
    };
    let cli_note = "Command-line agent. Runs as a custom-command sandbox; it reaches the AI API and web through the loopback proxy, which needs the one-time loopback exemption.";
    add("claude-code", "Claude Code (CLI)", "cli", env_path("USERPROFILE", r".local\bin\claude.exe").or_else(|| env_path("APPDATA", r"npm\claude.cmd")).or_else(|| which("claude.exe")), true, cli_note);
    add("codex", "OpenAI Codex CLI", "cli", env_path("APPDATA", r"npm\codex.cmd").or_else(|| which("codex.exe")), true, cli_note);
    add("gemini", "Gemini CLI", "cli", env_path("APPDATA", r"npm\gemini.cmd"), true, cli_note);
    add("aider", "Aider", "cli", which("aider.exe"), true, cli_note);
    add("claude-desktop", "Claude desktop app", "desktop", env_path("LOCALAPPDATA", r"AnthropicClaude").or_else(|| env_path("LOCALAPPDATA", r"Programs\Claude")), false, "Desktop app. Detected for visibility; running a full GUI app inside the sandbox isn't supported in this build.");
    add("cursor", "Cursor", "desktop", env_path("LOCALAPPDATA", r"Programs\cursor"), false, "Desktop IDE with an AI agent. Detected only; GUI apps can't be sandboxed in this build.");
    add("vscode", "VS Code (Copilot / agents)", "desktop", env_path("LOCALAPPDATA", r"Programs\Microsoft VS Code"), false, "Detected only.");
    add("ollama", "Ollama (local models)", "runtime", env_path("LOCALAPPDATA", r"Programs\Ollama"), false, "Local model server. A sandbox can be allowed to reach it only via an explicit policy (private addresses are blocked by default).");
    add("node", "Node.js runtime", "runtime", which("node.exe").or_else(|| Some(PathBuf::from(r"C:\Program Files\nodejs\node.exe"))), true, "Used by the built-in reference agent.");
    add("python", "Python runtime", "runtime", which("python.exe").filter(|p| !p.to_string_lossy().contains("WindowsApps")), true, "Can run Python-based agents as a custom command.");
    out
}
