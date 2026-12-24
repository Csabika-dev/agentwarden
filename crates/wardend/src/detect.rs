//! Finds AI agents and runtimes installed on this computer, so the user can
//! pick one instead of typing a command line.
//!
//! Each launchable agent carries `launch: {kind, command}`, which the New
//! sandbox dialog uses as is: Claude Code (native build) runs as kind
//! `claude-code` (bridge + hooks + readable output); Codex, Gemini CLI and Aider
//! run as kind `cli` (bridge only). Bridged agents need no administrator step.
//!
//! On Linux and macOS only Claude Code is looked for: no other agent was tried in a sandbox there.
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// These sentences stand on the forms and in Settings: plain words, and what to do.
const EACH_STEP: &str = "AgentWarden shows each tool it uses (commands, file changes, web) and can ask you first. It needs your API key from Settings.";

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

/// Linux and macOS: Claude Code where its installers put it, then in the folders of PATH. The first
/// that a sandbox can start; without one, the first that is there, and what helps.
fn claude_code(home: &Path, path: Option<&OsStr>) -> Option<Value> {
    // Homebrew's folders are named here: a service that starts at login has a PATH without them.
    let folders = std::iter::once(home.join(".local").join("bin"))
        .chain(path.into_iter().flat_map(std::env::split_paths))
        .chain(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
    let there: Vec<PathBuf> = folders.filter(|d| d.is_absolute()).map(|d| d.join("claude")).filter(|f| f.to_str().is_some() && runs(f)).collect();
    let native = there.iter().find(|f| is_claude_itself(f, home));
    let note = if native.is_some() { EACH_STEP } else { "This one only starts Claude Code through another program. Run \"claude install\" once to get the version that works in a sandbox, then open this page again." };
    let launch = native.map(|f| json!({ "kind": "claude-code", "command": f }));
    native.or(there.first()).map(|f| json!({ "id": "claude-code", "name": "Claude Code", "kind": "cli", "path": f, "launchable": launch.is_some(), "launch": launch, "note": note }))
}

/// A file that a shell would start. Links are followed: Claude Code's installer makes one.
fn runs(f: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(f) else { return false };
    #[cfg(unix)]
    if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o111 == 0 {
        return false;
    }
    meta.is_file()
}

/// Whether the file behind a link named `claude` is Claude Code's own program. It is not when it is
/// a script (npm's older versions, a wrapper), and not when the link leads to the program of Volta,
/// mise or snap, which looks at the name it was started with: a sandbox starts the file itself.
fn is_claude_itself(f: &Path, home: &Path) -> bool {
    let Ok(real) = std::fs::canonicalize(f) else { return false };
    // `~/.local/share/claude/versions/2.1.337`, `/opt/homebrew/Caskroom/claude-code/2.1.337/claude`,
    // `.../@anthropic-ai/claude-code/bin/claude.exe`. The home folder does not count: people are
    // called Claude too.
    let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let named = real.strip_prefix(&home).unwrap_or(&real).components().any(|c| c.as_os_str().to_string_lossy().to_lowercase().contains("claude"));
    named && crate::agents::is_program(&real)
}

pub fn detect() -> Vec<Value> {
    if !cfg!(windows) {
        return claude_code(&crate::guard::home(), std::env::var_os("PATH").as_deref()).into_iter().collect();
    }
    let mut out = vec![];
    let mut add = |id: &str, name: &str, kind: &str, path: Option<PathBuf>, launch: Option<(&str, String)>, note: &str| {
        if let Some(p) = path.filter(|p| p.exists()) {
            let launch_v = launch.as_ref().map(|(k, c)| json!({ "kind": k, "command": c }));
            // Node.js and Python run an agent as a program with their path in front.
            let launchable = launch.is_some() || matches!(id, "node" | "python");
            out.push(json!({ "id": id, "name": name, "kind": kind, "path": p, "launchable": launchable, "launch": launch_v, "note": note }));
        }
    };
    let own_service = "It uses its own AI service and sign-in: allow the website of that service.";
    let has_windows = "A program with windows of its own cannot run in a sandbox yet.";

    // Claude Code: the native build (claude.exe) runs with hooks, so every tool call is shown and can need your approval.
    let native = env_path("USERPROFILE", r".local\bin\claude.exe").filter(|p| p.is_file()).or_else(|| which("claude.exe"));
    match native {
        Some(p) => add("claude-code", "Claude Code", "cli", Some(p.clone()), Some(("claude-code", p.display().to_string())), EACH_STEP),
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

    /// Each case alone, as the installers leave it. What is offered has to be what the service then
    /// accepts for a sandbox.
    #[cfg(unix)]
    #[test]
    fn claude_code_is_found_on_linux_and_macos_and_offered_only_when_a_sandbox_can_start_it() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        // Its name counts, not the person's: this one is called Claude.
        let home = std::env::temp_dir().join(format!("aw-detect-home-{}", std::process::id())).join("claude");
        let program: &[u8] = if cfg!(target_os = "macos") { &[0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0] } else { b"\x7fELF\x02\x01\x01\x00" };
        let script: &[u8] = b"#!/usr/bin/env node\nconsole.log(1)\n";
        let put = |rel: &str, content: &[u8], mode: u32| {
            let f = home.join(rel);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, content).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            f
        };
        let link = |rel: &str, to: &Path| {
            let f = home.join(rel);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            symlink(to, &f).unwrap();
            f
        };
        let app = crate::api::test_app_for("detect");
        let nobody = warden_core::platform::Identity { name: "test".into(), sid: "test".into() };
        // A folder of PATH, and one that is no full path: "here" is the service's folder, not the person's.
        let path = std::env::join_paths([Path::new("."), &home.join("tools")]).unwrap();
        let find = || claude_code(&home, Some(&path)).filter(|a| Path::new(a["path"].as_str().unwrap()).starts_with(&home));
        let empty = || {
            let _ = std::fs::remove_dir_all(&home);
            std::fs::create_dir_all(&home).unwrap();
        };

        empty();
        assert_eq!(find(), None, "nothing is there");
        // Nothing that could start: a folder, a link to nothing, a file that is no program for anybody.
        std::fs::create_dir_all(home.join(".local/bin/claude")).unwrap();
        link("tools/claude", &home.join("gone"));
        assert_eq!(find(), None);
        empty();
        put("tools/claude", program, 0o644);
        assert_eq!(find(), None);

        // What can run in a sandbox: its own installer's link, Homebrew's, npm's since it holds the program, a plain copy.
        for (at, real) in [
            (".local/bin/claude", ".local/share/claude/versions/2.1.337"),
            ("tools/claude", "brew/Caskroom/claude-code/2.1.337/claude"),
            ("tools/claude", "lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"),
        ] {
            empty();
            let real = put(real, program, 0o755);
            let link = link(at, &real);
            let a = find().unwrap_or_else(|| panic!("not found: {at}"));
            // A sandbox takes the offer, and keeps the program behind the link.
            let mut agent: crate::state::AgentSpec = serde_json::from_value(a["launch"].clone()).unwrap();
            crate::agents::validate_agent(&app, &mut agent).unwrap();
            assert_eq!(Path::new(&agent.command), std::fs::canonicalize(&real).unwrap());
            // Claude Code updated itself and removed that version: the start says what to do.
            std::fs::remove_file(&real).unwrap();
            let gone = crate::agents::grant_runtime(&app, &nobody, &agent).unwrap_err().to_string();
            assert!(gone.contains(&agent.command) && gone.contains("Make a new sandbox"), "{gone}");
            assert_eq!((a["id"].as_str(), a["launchable"].as_bool(), a["path"].as_str()), (Some("claude-code"), Some(true), link.to_str()), "{a}");
            assert_eq!(a["launch"], json!({ "kind": "claude-code", "command": link }), "{a}");
        }
        empty();
        put("tools/claude", program, 0o755);
        assert_eq!(find().unwrap()["launchable"], true);

        // What is there but cannot: a script, and the programs of Volta, mise and snap behind the name.
        for real in ["lib/node_modules/@anthropic-ai/claude-code/cli.js", "tools/volta-shim", ".local/bin/mise"] {
            empty();
            let real = put(real, if real.ends_with(".js") { script } else { program }, 0o755);
            link("tools/claude", &real);
            let a = find().unwrap_or_else(|| panic!("not found: {}", real.display()));
            assert_eq!((a["launchable"].as_bool(), a["launch"].is_null()), (Some(false), true), "{a}");
            let note = a["note"].as_str().unwrap();
            assert!(note.contains("claude install") && note.ends_with('.') && note.len() <= 160, "what helps, in the length the forms show: {note}");
            // The one that can run is offered, wherever it stands.
            put(".local/bin/claude", program, 0o755);
            assert_eq!(find().unwrap()["launch"]["command"].as_str(), home.join(".local/bin/claude").to_str());
        }
        empty();
        put(".local/bin/claude", script, 0o755);
        let real = put("tools/claude", program, 0o755);
        assert_eq!(find().unwrap()["launch"]["command"].as_str(), real.to_str(), "a script that comes first hides nothing");
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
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
