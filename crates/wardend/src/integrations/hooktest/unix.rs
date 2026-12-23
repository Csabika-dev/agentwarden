//! The commands for Linux and macOS, each through the shell its tool starts it with there.
use super::*;

/// Folder names that break careless quoting, with what only Linux and macOS allow in a name.
pub const FOLDERS: [&str; 15] = [
    "plain", "with space", "brackets [x] {y}", "round (x86)", "amp & co", "o'neil", "grüße ñ 日本", "semi;colon,eq=x", "dollar $HOME `tick` #x", "all [x] (y) & o'neil é", "curly o\u{2019}neil \u{2018}x",
    "double \"quoted\"", "back\\slash \\\\ end\\", "star * ? ~ !x %y ^z", "'",
];

/// The shells that are on this computer. sh and bash are on every one.
fn shells() -> Vec<&'static str> {
    let there = |name: &&str| std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()));
    let found: Vec<&str> = ["sh", "bash", "zsh", "dash", "fish"].into_iter().filter(there).collect();
    assert!(found.contains(&"sh") && found.contains(&"bash"), "{found:?}");
    if cfg!(target_os = "macos") {
        assert!(found.contains(&"zsh"), "the shell every Mac starts with: {found:?}");
    }
    found
}

/// A shell with a command, as a tool starts it. Its home folder is an empty one: a login shell
/// reads the person's own files.
fn sh(s: &Scratch, shell: &str, how: &str, command: &str) -> Command {
    let mut c = Command::new(shell);
    c.args([how, command]).env("HOME", &s.env.home);
    c
}

#[test]
fn every_shell_starts_the_program_from_every_folder() {
    let s = scratch("hook-posix");
    for program in programs(&s) {
        let command = shell::posix(&program, "test", "PreToolUse");
        for name in shells() {
            for (how, exit) in [("-c", 0), ("-c", 2), ("-lc", 2)] {
                let ran = run(&s, &mut sh(&s, name, how, &command), MESSAGE.as_bytes(), exit);
                assert_ran(&ran, "test", "PreToolUse", exit, &format!("{name} {how} {command}"));
            }
        }
    }
}

/// A tool that takes every failure as a "no" gets one only when the program said so.
#[test]
fn a_program_that_is_gone_is_told_from_its_no() {
    let s = scratch("hook-posix-gone");
    let there = programs(&s);
    let gone = s.dir.join("not here").join(PROGRAM);
    // Ended from outside before it could answer, as when memory runs out.
    let killed = s.dir.join("killed").join(PROGRAM);
    // There, but not a program (the disk was full while it was put there).
    let empty = s.dir.join("empty").join(PROGRAM);
    for (path, text, mode) in [(&killed, "#!/bin/sh\nkill -9 $$\n", 0o755), (&empty, "", 0o644)] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    for name in shells().into_iter().filter(|n| *n != "fish") {
        for missing in [0, 2] {
            for program in &there {
                for exit in [0, 1, 2] {
                    let ran = run(&s, &mut sh(&s, name, "-c", &shell::posix_or(program, "test", "E", missing)), MESSAGE.as_bytes(), exit);
                    assert_ran(&ran, "test", "E", exit, &format!("{name}: {}", program.display()));
                }
            }
            for program in [&gone, &killed, &empty] {
                let ran = run(&s, &mut sh(&s, name, "-c", &shell::posix_or(program, "test", "E", missing)), MESSAGE.as_bytes(), 0);
                assert_eq!((ran.started, ran.code, ran.stdout.as_str()), (false, Some(missing.into()), ""), "{name}: {}", program.display());
            }
        }
    }
}

/// What a tool's settings hold, started as that tool starts it (`start`: the shell and its
/// option; `line`: the text it is given), from every folder.
fn starts_from_every_folder(tool: &dyn Tool, start: [&str; 2], line: impl Fn(&Value) -> String) {
    let s = scratch(&format!("hook-{}-{}", tool.id(), start.concat().replace('/', "")));
    for program in programs(&s) {
        let mut seen = vec![];
        for strict in [false, true] {
            for (event, entry) in written(tool, &Env { strict, ..s.env.clone() }, &program).unwrap() {
                let command = line(&entry);
                if seen.contains(&command) {
                    continue; // the Strict profile changed something else of the entry
                }
                // What AgentWarden wrote is what it finds again: this program, for this tool.
                assert_eq!(shell::handler_program(&entry, tool.id()).as_deref(), Some(program.as_path()), "{command}");
                let decides = event.to_lowercase().starts_with("pre") || event.starts_with("before") || event == "BeforeTool";
                for exit in if decides { &[0, 2][..] } else { &[0] } {
                    let ran = run(&s, &mut sh(&s, start[0], start[1], &command), MESSAGE.as_bytes(), *exit);
                    assert_ran(&ran, tool.id(), &event, *exit, &format!("{start:?} {command}"));
                }
                seen.push(command);
            }
        }
    }
}

fn command(entry: &Value) -> String {
    text(entry, "command")
}

/// Codex: the person's own shell if that is sh, bash or zsh. (`-lc`, which it uses where it has
/// no session yet, is among the shells' own test above.)
#[test]
fn codex_starts_the_program() {
    for name in shells().into_iter().filter(|n| matches!(*n, "sh" | "bash" | "zsh")) {
        starts_from_every_folder(&codex::Codex, [name, "-c"], command);
    }
}

#[test]
fn gemini_starts_the_program() {
    starts_from_every_folder(&gemini::GeminiCli, ["bash", "-c"], command);
}

/// The member "bash", which VS Code gives to /bin/sh.
#[test]
fn copilot_starts_the_program_and_keeps_its_exit_code() {
    for name in ["bash", "/bin/sh"] {
        starts_from_every_folder(&copilot::Copilot, [name, "-c"], |entry| {
            assert!(entry.get("powershell").is_none() && entry.get("command").is_none(), "{entry}");
            text(entry, "bash")
        });
    }
}

/// In the terminal program any failure of the check before an action is a refusal. So a check
/// that cannot be started must not look like one, except in the Strict profile.
#[test]
fn copilot_goes_on_when_the_check_program_is_gone_unless_strict() {
    let s = scratch("hook-copilot-gone");
    let gone = s.dir.join("not here").join(PROGRAM);
    for strict in [false, true] {
        for (event, entry) in written(&copilot::Copilot, &Env { strict, ..s.env.clone() }, &gone).unwrap() {
            let ran = run(&s, &mut sh(&s, "bash", "-c", &text(&entry, "bash")), MESSAGE.as_bytes(), 0);
            let code = if event != "preToolUse" { 127 } else if strict { 2 } else { 0 };
            assert_eq!((ran.started, ran.code, ran.stdout.as_str()), (false, Some(code), ""), "{event} {strict}");
        }
    }
}

/// Cursor: the app can put the file with the message behind the command, so a second command
/// after AgentWarden's would get it instead.
#[test]
fn cursor_starts_the_program() {
    starts_from_every_folder(&cursor::Cursor, ["sh", "-c"], command);
    let s = scratch("hook-cursor-message");
    let message = s.dir.join("payload.json");
    std::fs::write(&message, MESSAGE).unwrap();
    for program in programs(&s) {
        for (event, entry) in written(&cursor::Cursor, &s.env, &program).unwrap() {
            let line = format!("{} < '{}'", text(&entry, "command"), message.display());
            assert_ran(&run(&s, &mut sh(&s, "sh", "-c", &line), b"", 0), "cursor", &event, 0, &line);
        }
    }
}

/// Antigravity does not say which shell it uses.
#[test]
fn antigravity_starts_the_program() {
    for name in ["sh", "bash"] {
        starts_from_every_folder(&antigravity::Antigravity, [name, "-c"], command);
    }
}

/// Grok runs a command with a space in it through sh, but first looks for `$NAME` in its text.
#[test]
fn grok_starts_the_program() {
    starts_from_every_folder(&grok::Grok, ["sh", "-c"], |entry| {
        let line = command(entry);
        assert!(line.contains(' ') && !line.as_bytes().windows(2).any(|w| w[0] == b'$' && (w[1].is_ascii_alphanumeric() || matches!(w[1], b'_' | b'{'))), "{line}");
        line
    });
}
