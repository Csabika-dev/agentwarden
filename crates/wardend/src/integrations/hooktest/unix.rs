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
    let gone = s.dir.join("not here").join(shell::PROGRAM);
    // Ended from outside before it could answer, as when memory runs out.
    let killed = s.dir.join("killed").join(shell::PROGRAM);
    // There, but not a program (the disk was full while it was put there).
    let empty = s.dir.join("empty").join(shell::PROGRAM);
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
