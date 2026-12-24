//! Programs that only start another one: `sudo rm x`, `env A=1 rm x`, `su -c "rm x"`,
//! `npx rimraf x`. What they start is judged like a command that is typed alone.
//!
//! Each of them has options of its own in front of the command, and an option can take a value
//! (`sudo -u root rm x`). Counted wrong, the value would pass for the program.
use super::shell::{options, program, Sh, SHELLS};

/// Another name of the same program: `python3.12`, `pip3.11`, `nodejs`, Homebrew's `grm`.
pub(super) fn known_as(name: &str) -> &str {
    let name = crate::packages::unversioned(name);
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let third = name[base.len()..].starts_with('3');
    match base {
        "python" | "pypy" if third => "python3",
        "python" | "pythonw" | "pypy" => "python",
        "pyw" => "py",
        "pip" if third => "pip3",
        "pip" => "pip",
        "node" | "nodejs" => "node",
        "php" => "php",
        "perl" => "perl",
        "ruby" => "ruby",
        "mawk" | "nawk" | "original-awk" => "awk",
        // GNU's own programs next to those of macOS. (Not `gcc`, `git`, `gpg`, or PowerShell's `gci`.)
        "grm" | "gcp" | "gmv" | "gln" | "gdd" | "gsed" | "gtar" | "gfind" | "gcat" | "gawk" | "gtee" | "genv" | "gxargs" | "gtime" | "gnice" | "gnohup" | "gstdbuf" | "gtimeout" | "gchroot" | "gshred"
        | "gunlink" | "gtruncate" | "ginstall" | "gtouch" | "gmkdir" | "grmdir" | "gchmod" | "gchown" | "gchgrp" | "gls" | "gecho" | "gprintf" | "gbase" | "ghead" | "gtail" | "ggrep" | "gegrep" | "gsort"
        | "guniq" | "gwc" | "gcut" | "gtr" | "gstat" | "grealpath" | "greadlink" => &name[1..],
        _ => name,
    }
}

/// How many of `args` are the program's own options, with their values. `short`: the letters a
/// value follows, in the same word or as the next one. `long`: the same for `--names`.
pub(super) fn own(args: &[String], short: &str, long: &[&str]) -> usize {
    let mut k = 0;
    while let Some(a) = args.get(k).and_then(|a| a.strip_prefix('-')) {
        k += match a.strip_prefix('-') {
            Some("") => return k + 1,
            // GNU's programs take a long name cut short: `--us root`.
            Some(name) => 1 + usize::from(name.len() > 1 && long.iter().any(|l| l.starts_with(name))),
            // The letter at the end of `-nu` takes the next word; `-uroot` has its value in it.
            None => 1 + usize::from(a.char_indices().find(|(_, c)| short.contains(*c)).is_some_and(|(at, c)| at + c.len_utf8() == a.len())),
        };
    }
    k.min(args.len())
}

/// The options in front of the command that `args` begins with.
fn flags(args: &[String]) -> impl Iterator<Item = &str> {
    args.iter().map(String::as_str).take_while(|a| a.starts_with('-') && *a != "--")
}

/// `-s`, also in one word with others: `-Es`.
pub(super) fn letter(a: &str, letters: &[char]) -> bool {
    a.strip_prefix('-').is_some_and(|o| !o.starts_with('-') && o.contains(letters))
}

/// How many words of `w` stand in front of the command that its program `p` starts, `p` itself
/// among them. None: it starts none.
pub(super) fn skips(p: &str, w: &[String], sh: Sh) -> Option<usize> {
    let args = &w[1..];
    // The letters and names of the options that take a value, and how many words of its own
    // follow them: `timeout -k 5 10s rm x` has one, the time.
    let (short, long, more): (&str, &[&str], usize) = match p {
        // `sudo -e x` edits the file.
        "sudo" | "doas" if flags(args).any(|a| a == "-e" || a == "--edit") => return None,
        "sudo" | "doas" => ("ughpCrtUTDR", &["user", "group", "host", "prompt", "close-from", "role", "type", "other-user", "command-timeout", "chdir", "chroot"], 0),
        "run0" => ("ugD", &["user", "group", "chdir", "unit", "property", "description", "slice", "setenv", "background", "machine", "nice"], 0),
        "gsudo" => ("ui", &["user", "integrity", "chdir", "loglevel"], 0),
        "pkexec" => ("", &["user"], 0),
        "env" if flags(args).any(|a| letter(a, &['S']) || a.starts_with("--split-string")) => return None,
        "env" | "cross-env" => {
            // Its options and `NAME=value`, in any order.
            let mut k = 0;
            loop {
                let from = k;
                k += own(&args[k..], "uC", &["unset", "chdir"]);
                k += args[k..].iter().take_while(|a| a.contains('=')).count();
                if k == from {
                    return Some(1 + k);
                }
            }
        }
        "xargs" => ("ILnPsdEaJRS", &["arg-file", "delimiter", "max-args", "max-procs", "max-chars", "process-slot-var"], 0),
        // `parallel rm ::: a b` names its arguments itself ([`code_for`]).
        "parallel" if !args.iter().any(|a| a.starts_with(":::")) => (PARALLEL.0, PARALLEL.1, 0),
        "nohup" | "setsid" | "builtin" | "call" | "winpty" | "busybox" | "toybox" | "noglob" | "nocorrect" | "unbuffer" | "valgrind" | "shx" => ("", &[], 0),
        // `command -v rm` only says where it is.
        "command" if flags(args).any(|a| letter(a, &['v', 'V'])) => return None,
        "command" => ("", &[], 0),
        "exec" => ("a", &[], 0),
        // `corepack pnpm@9 add x`. (`corepack enable` starts none.)
        "corepack" => return args.first().is_some_and(|a| matches!(crate::packages::unversioned(a), "npm" | "npx" | "pnpm" | "pnpx" | "yarn")).then_some(1),
        "time" => ("fo", &["format", "output"], 0),
        "nice" => ("n", &["adjustment"], 0),
        "ionice" => ("cnpPu", &["class", "classdata", "pid", "pgid", "uid"], 0),
        // (`watch "rm x"` hands over a text.)
        "watch" => {
            let k = own(args, WATCH.0, WATCH.1);
            return (!args.get(k).is_some_and(|a| args.len() == k + 1 && a.contains(' '))).then_some(1 + k);
        }
        "stdbuf" => ("ioe", &["input", "output", "error"], 0),
        // (Windows has another one: `timeout /t 5`.)
        "timeout" if sh == Sh::Bash => ("ks", &["kill-after", "signal"], 1),
        "wsl" if !args.iter().any(|a| a == "--unregister") => ("du", &["distribution", "distribution-id", "user", "cd", "shell-type"], 0),
        "start" if sh != Sh::Ps => return Some(1 + args.iter().take_while(|a| a.starts_with('/') || a.is_empty()).count()),
        "chroot" => ("", &["userspec", "groups"], 1),
        "taskset" => ("", &[], 1),
        "chrt" => ("TPD", &["sched-runtime", "sched-period", "sched-deadline"], 1),
        "flock" if code_for(p, args).is_none() => ("wE", &["timeout", "wait", "conflict-exit-code"], 1),
        // macOS: `script FILE COMMAND`. (Linux: `script -c "COMMAND" FILE`.)
        "script" if code_for(p, args).is_none() => ("tTEIOBmo", &["log-in", "log-out", "log-io", "log-timing", "echo", "logging-format", "output-limit"], 1),
        "caffeinate" => ("tw", &[], 0),
        "arch" => return Some(1 + options(args, &["-arch", "-d", "-e"])),
        "xcrun" if flags(args).any(|a| a == "-f" || a.contains("-find") || a.contains("-show-")) => return None,
        "xcrun" => return Some(1 + options(args, &["--sdk", "-sdk", "--toolchain", "-toolchain"])),
        "sandbox-exec" => ("fnpD", &[], 0),
        "launchctl" if args.first().is_some_and(|a| a == "asuser" || a == "bsexec") => return Some(3),
        "fakeroot" => ("lsib", &["lib", "faked"], 0),
        "xvfb-run" => ("efnpsw", &["error-file", "auth-file", "server-num", "xauth-protocol", "server-args", "wait"], 0),
        "dbus-run-session" => ("", &["config-file", "dbus-daemon"], 0),
        "strace" | "ltrace" => ("abeEIoOpPsSuUX", &["output"], 0),
        "unshare" => ("RwSG", &["root", "wd", "setuid", "setgid", "map-user", "map-group", "map-users", "map-groups", "propagation", "setgroups", "monotonic", "boottime"], 0),
        "nsenter" => ("tSG", &["target", "setuid", "setgid"], 0),
        "torsocks" | "torify" => ("uapP", &["user", "pass", "address", "port"], 0),
        "proxychains" | "proxychains4" => ("f", &[], 0),
        "systemd-run" => (
            "upEHMC",
            &["unit", "property", "setenv", "host", "machine", "description", "slice", "service-type", "uid", "gid", "nice", "working-directory", "on-active", "on-boot", "on-startup", "on-unit-active", "on-unit-inactive", "on-calendar",
              "path-property", "socket-property", "timer-property", "background", "capsule", "job-mode"],
            0,
        ),
        "systemd-inhibit" => ("", &["what", "who", "why", "mode"], 0),
        "systemd-cat" => ("tp", &["identifier", "priority", "stderr-priority", "level-prefix"], 0),
        // `runuser -l me -c "x"` is `su`; with `-u` it starts a program.
        "runuser" if flags(args).any(|a| a.starts_with("-u") || a.starts_with("--user")) => ("ugGw", &["user", "group", "supp-group", "whitelist-environment"], 0),
        "screen" if !args.iter().any(|a| a == "-X") => ("cehpstTS", &[], 0),
        "entr" if code_for(p, args).is_none() => ("", &[], 0),
        _ => return None,
    };
    Some(1 + own(args, short, long) + more)
}

const PARALLEL: (&str, &[&str]) = (
    "jPnNLISaCds",
    &["jobs", "max-procs", "max-args", "max-replace-args", "max-lines", "max-chars", "arg-file", "colsep", "delay", "timeout", "retries", "joblog", "results", "sshlogin", "sshloginfile", "workdir", "halt", "load", "memfree", "nice", "tmpdir",
      "tagstring", "delimiter", "env", "basefile", "return", "arg-sep"],
);

const WATCH: (&str, &[&str]) = ("nq", &["interval", "equexit"]);

/// The same for what a language's tools start in the project's own environment: `uv run rm x`,
/// `bundle exec rake`. (Not for a list of a line's commands: whoever reads that wants to know
/// how the command was started.)
pub(super) fn manages(p: &str, w: &[String]) -> Option<usize> {
    managed(p, &w[1..]).filter(|(_, says)| !says).map(|(k, _)| 1 + k)
}

/// How many of `args` belong to such a tool, and whether they say something themselves: a
/// package it fetches (`uv run --with x`), a `.env` it loads. Then it is judged as well, and
/// the command is [`inside`].
fn managed(p: &str, args: &[String]) -> Option<(usize, bool)> {
    const UV: &[&str] = &[
        "extra", "no-extra", "group", "no-group", "only-group", "env-file", "with", "with-editable", "with-requirements", "index", "default-index", "index-url", "extra-index-url", "find-links", "upgrade-package", "reinstall-package",
        "index-strategy", "keyring-provider", "resolution", "prerelease", "exclude-newer", "link-mode", "config-setting", "cache-dir", "refresh-package", "package", "python", "color", "directory", "project", "config-file",
    ];
    let first = args.first().map_or("", String::as_str);
    let rest = args.get(1..).unwrap_or_default();
    let more = match (p, first) {
        ("uv", "run") => own(rest, "pPCifw", UV),
        ("poetry" | "pipenv" | "pdm" | "hatch" | "rye" | "pixi" | "devbox", "run") => own(rest, "ep", &["environment", "env-file", "project", "venv", "manifest-path"]),
        ("conda" | "mamba" | "micromamba", "run") => own(rest, "np", &["name", "prefix", "cwd"]),
        ("bundle" | "rbenv" | "pyenv" | "asdf" | "nodenv" | "jenv" | "goenv", "exec") => own(rest, "", &[]),
        // `mise exec node@22 -- npm test`
        ("mise" | "rtx", "exec" | "x") => rest.iter().position(|a| a == "--")? + 1,
        // A folder, a version: one word of their own.
        ("direnv", "exec") => 1,
        ("rustup", "run") | ("nvm", "exec") => own(rest, "", &[]) + 1,
        ("fnm", "exec") => own(rest, "", &["using", "fnm-dir", "arch", "node-dist-mirror"]),
        ("volta", "run") => own(rest, "", &["node", "npm", "pnpm", "yarn"]),
        ("nix", _) => rest.iter().position(|a| a == "-c" || a == "--command")? + 1,
        _ => return None,
    };
    // (`uv run --index https://…` takes packages from there, `uv run https://…` the script itself.)
    let fetches = |a: &String| ["--index", "--default-index", "--extra-index-url", "--find-links"].iter().any(|o| a.starts_with(o)) || letter(a, &['m', 'w', 'i', 'f']);
    let says = |a: &String| ["--with", "--env-file", "--module"].iter().any(|o| a.starts_with(o)) || (p == "uv" && fetches(a));
    let from_the_web = p == "uv" && rest.get(more).is_some_and(|a| a.contains("://"));
    Some((1 + more, from_the_web || rest[..more.min(rest.len())].iter().any(says)))
}

/// The folder a starter goes to first: `env -C x`, `sudo --chdir=x`, `wsl --cd x`. `own`: its
/// own words.
pub(super) fn folder<'a>(p: &str, own: &'a [String]) -> Option<&'a str> {
    let short = match p {
        "env" => "-C",
        "sudo" | "run0" => "-D",
        "unshare" => "-w",
        _ => "\0",
    };
    own.iter().enumerate().find_map(|(k, a)| {
        let next = || own.get(k + 1).map(String::as_str);
        match a.split_once('=').unwrap_or((a.as_str(), "")) {
            ("--chdir" | "--cd" | "--working-directory" | "--directory" | "--cwd" | "--wd", "") => next(),
            ("--chdir" | "--cd" | "--working-directory" | "--directory" | "--cwd" | "--wd", to) => Some(to),
            _ if a.as_str() == short => next(),
            _ => a.strip_prefix(short),
        }
    })
}

/// Programs that start another one as an administrator, or as someone else.
pub(super) fn as_admin(p: &str) -> bool {
    matches!(p, "sudo" | "doas" | "gsudo" | "runas" | "pkexec" | "run0" | "su" | "runuser")
}

/// What an option hands over, and its place: `-c x`, `-qc x`, `--command x`, `--command=x`.
fn given<'a>(args: &'a [String], short: char, long: &[&str]) -> Option<(usize, &'a str)> {
    args.iter().enumerate().find_map(|(k, a)| {
        if let Some((_, text)) = a.split_once('=').filter(|(name, _)| long.contains(name)) {
            return Some((k, text));
        }
        let named = long.contains(&a.as_str()) || a.strip_prefix('-').is_some_and(|o| !o.starts_with('-') && o.ends_with(short));
        args.get(k + 1).filter(|_| named).map(|text| (k + 1, text.as_str()))
    })
}

/// The commands a program is handed as one text, and the shell that reads it: `su -c "rm x"`,
/// `watch "rm x"`, `tmux new-session "rm x"`.
pub(super) fn code_for(p: &str, args: &[String]) -> Option<(String, Sh)> {
    let from = |k: usize| args.get(k..).unwrap_or_default().join(" ");
    let option = |short, long: &[&str]| given(args, short, long).map(|(_, text)| text.to_string());
    let code = match p {
        "su" | "runuser" => option('c', &["--command", "--session-command"])?,
        "sg" => option('c', &[]).or_else(|| args.get(1).cloned())?,
        // Before the file it writes or locks, or right behind it: what comes later belongs to
        // the command (`script log bash -c x`).
        "script" | "flock" => {
            let end = own(args, "tTEIOBmowE", &["log-in", "log-out", "log-io", "log-timing", "echo", "logging-format", "output-limit", "timeout", "wait", "conflict-exit-code"]) + 3;
            given(&args[..end.min(args.len())], 'c', &["--command"])?.1.to_string()
        }
        "nix-shell" => option('\0', &["--run", "--command"])?,
        "doppler" | "infisical" => option('\0', &["--command"])?,
        "npx" | "bunx" | "pnpx" => given(&args[..own(args, "pwc", &["package", "workspace", "call"])], 'c', &["--call"])?.1.to_string(),
        "env" => given(args, 'S', &["--split-string"]).map(|(k, text)| format!("{text} {}", from(k + 1)))?,
        "nodemon" => given(args, 'x', &["--exec"]).map(|(k, text)| format!("{text} {}", from(k + 1)))?,
        "watch" => args.get(own(args, WATCH.0, WATCH.1)).filter(|a| a.contains(' '))?.clone(),
        "entr" if flags(args).any(|a| letter(a, &['s'])) => from(own(args, "", &[])),
        "sops" if args.first().is_some_and(|a| a == "exec-env" || a == "exec-file") => args.last()?.clone(),
        "cross-env-shell" => from(args.iter().take_while(|a| a.contains('=')).count()),
        // Each text is a command.
        "concurrently" | "hyperfine" => args.iter().filter(|a| a.contains(' ')).cloned().collect::<Vec<_>>().join("\n"),
        "parallel" => in_parallel(args)?,
        "git" => in_git(args)?,
        "tmux" => args.split(|a| a == ";").filter_map(in_tmux).collect::<Vec<_>>().join("\n"),
        // `screen -S x -X stuff "rm x\n"` types it.
        "screen" => {
            let k = args.iter().position(|a| a == "-X").filter(|k| args.get(k + 1).is_some_and(|a| a == "stuff"))?;
            ["\\n", "\\r", "\\015", "^M"].iter().fold(from(k + 2), |t, end| t.replace(end, "\n"))
        }
        // The command line is one word, or the rest of them.
        "runas" => return Some((from(args.iter().take_while(|a| a.starts_with(['/', '-'])).count()), Sh::Cmd)).filter(|(c, _)| !c.is_empty()),
        _ => return None,
    };
    (!code.trim().is_empty()).then_some((code, Sh::Bash))
}

/// What git runs when one of these is set for it.
pub(super) const RUN_BY_GIT: &[&str] = &["GIT_SSH_COMMAND", "GIT_SSH", "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND", "GIT_ASKPASS", "PAGER", "EDITOR", "VISUAL"];

/// Where git's own command stands among its words, behind the options for all of them. (Their
/// number, where there is none.)
fn git_command(args: &[String]) -> usize {
    let mut k = 0;
    while let Some(a) = args.get(k).filter(|a| a.starts_with('-')) {
        k += if matches!(a.as_str(), "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" | "--super-prefix") { 2 } else { 1 };
    }
    k.min(args.len())
}

/// The command of `git submodule foreach --recursive git pull`.
fn for_each_submodule(rest: &[String]) -> Option<&[String]> {
    let k = rest.iter().position(|a| !a.starts_with('-')).filter(|k| rest[*k] == "foreach")? + 1;
    rest.get(k + rest[k..].iter().take_while(|a| a.starts_with('-')).count()..)
}

/// The commands git is handed as a text: `rebase -x "npm test"`, `submodule foreach "git pull"`,
/// `-c core.pager=less log`, `-c alias.z='!rm x' z`.
fn in_git(args: &[String]) -> Option<String> {
    let k = git_command(args);
    let mut out: Vec<String> = vec![];
    // What stands behind the name of an alias is for its command. (Of two with one name the last counts.)
    let mut given = args.get(k + 1..).unwrap_or_default().join(" ");
    for (key, value) in args[..k].windows(2).rev().filter(|w| w[0] == "-c").filter_map(|w| w[1].split_once('=')) {
        let (alias, code) = (key.get(..6).filter(|s| s.eq_ignore_ascii_case("alias.")).map(|s| &key[s.len()..]), value.strip_prefix('!'));
        let given = if args.get(k).is_some_and(|name| alias.is_some_and(|a| a.eq_ignore_ascii_case(name))) { std::mem::take(&mut given) } else { String::new() };
        let runs = || crate::runlater::git_setting(key, None).is_some_and(|why| why.contains("run a program"));
        match (alias, code) {
            (Some(_), Some(code)) => out.push(format!("{code} {given}")),
            (Some(_), None) => out.push(format!("git {value} {given}")),
            (None, Some(code)) => out.push(code.to_string()),
            (None, None) if runs() => out.push(value.to_string()),
            _ => {}
        }
    }
    let rest = args.get(k + 1..).unwrap_or_default();
    let long: &[&str] = match args.get(k).map_or("", String::as_str) {
        "rebase" => &["-x", "--exec"],
        "difftool" => &["-x", "--extcmd"],
        "clone" | "fetch" | "pull" | "push" | "ls-remote" | "fetch-pack" | "send-pack" | "archive" => &["--upload-pack", "--receive-pack", "--exec"],
        "filter-branch" => &["--tree-filter", "--index-filter", "--env-filter", "--msg-filter", "--parent-filter", "--commit-filter", "--tag-name-filter", "--setup"],
        _ => &[],
    };
    for (n, a) in rest.iter().enumerate() {
        match a.split_once('=') {
            Some((name, code)) if name.starts_with("--") && long.contains(&name) => out.push(code.to_string()),
            _ if long.contains(&a.as_str()) => out.extend(rest.get(n + 1).cloned()),
            _ => {}
        }
    }
    if args.get(k).is_some_and(|a| a == "submodule") {
        out.extend(for_each_submodule(rest).and_then(|w| <&[String; 1]>::try_from(w).ok()).map(|[code]| code.clone()));
    }
    (!out.is_empty()).then(|| out.join("\n"))
}

/// `parallel rm -rf ::: a b` is `rm -rf a` and `rm -rf b`; `parallel ::: "rm a"` is `rm a`.
fn in_parallel(args: &[String]) -> Option<String> {
    let at = args.iter().position(|a| a.starts_with(":::"))?;
    let command = args[own(&args[..at], PARALLEL.0, PARALLEL.1)..at].join(" ");
    let each = args[at + 1..].iter().filter(|a| !a.starts_with(":::")).map(|a| match command.as_str() {
        "" => a.clone(),
        c if c.contains("{}") => c.replace("{}", a),
        c => format!("{c} {a}"),
    });
    let mut out = String::new();
    for line in each {
        // (Longer than a command is read: then that is said, and more of it changes nothing.)
        if out.len() > super::shell::MAX_COMMAND {
            break;
        }
        out += &line;
        out.push('\n');
    }
    Some(out)
}

/// What one command of tmux runs in a window: `new-session -d "rm x"`, `send-keys "rm x" Enter`.
fn in_tmux(args: &[String]) -> Option<String> {
    let args = &args[own(args, "cfLST", &[])..];
    let short = match args.first()?.as_str() {
        "new-session" | "new" => "cefFnstxy",
        "new-window" | "neww" => "ceFnt",
        "split-window" | "splitw" => "ceFlpt",
        "respawn-window" | "respawnw" | "respawn-pane" | "respawnp" => "cet",
        "run-shell" | "run" => "dt",
        "if-shell" | "if" | "pipe-pane" | "pipep" | "send-keys" | "send" => "tN",
        "display-popup" | "popup" => "bcdehsStTwxy",
        _ => return None,
    };
    let own = own(&args[1..], short, &[]);
    let (options, rest) = args[1..].split_at(own);
    if args[0].starts_with("send") {
        // The words are typed one after the other; some are names of keys.
        return Some(rest.iter().map(|a| match a.as_str() {
            "Enter" | "KPEnter" | "C-m" | "C-j" | "C-c" => "\n",
            "Space" => " ",
            text => text,
        }).collect());
    }
    let code = if args[0].starts_with("if") { rest.join("\n") } else { rest.join(" ") };
    // The window opens in this folder.
    let to = given(options, 'c', &[]).filter(|_| short.contains('c')).map(|(_, to)| if to.contains(' ') { format!("cd '{to}'\n") } else { format!("cd {to}\n") });
    Some(to.unwrap_or_default() + &code)
}

/// A command among the words of `p` that is judged as well as `p` itself: `npx rimraf x`,
/// `op run -- rm x`.
pub(super) fn inside(p: &str, args: &[String]) -> Option<Vec<String>> {
    let first = args.first().map_or("", String::as_str);
    let from = |k: usize| args.get(k..).filter(|w| !w.is_empty()).map(<[String]>::to_vec);
    let dash = || args.iter().position(|a| a == "--");
    match (p, first) {
        ("op" | "doppler" | "infisical" | "teller" | "varlock", "run") | ("launchctl", "submit") => from(dash()? + 1),
        ("aws-vault" | "chamber", "exec") => from(dash().map_or(2, |k| k + 1)),
        ("dotenv" | "dotenv-cli" | "dotenvx" | "env-cmd", _) => {
            const TAKES: (&str, &[&str]) = ("efrvp", &["file", "env-file", "env", "environments", "rc-file"]);
            let mut k = own(args, TAKES.0, TAKES.1);
            if args.get(k).is_some_and(|a| a == "run") {
                k += 1 + own(&args[k + 1..], TAKES.0, TAKES.1);
            }
            from(k)
        }
        ("npx" | "bunx" | "pnpx", _) => known_tool(args),
        ("git", _) => {
            // `git bisect run npm test`, `git submodule foreach git pull`. (One text: [`in_git`].)
            let k = git_command(args);
            let rest = args.get(k + 1..)?;
            match args[k].as_str() {
                "bisect" if rest.first().is_some_and(|a| a == "run") => from(k + 2),
                "submodule" => for_each_submodule(rest).filter(|w| w.len() > 1).map(<[String]>::to_vec),
                _ => None,
            }
        }
        ("npm" | "pnpm" | "yarn" | "bun", _) => {
            // `yarn rimraf x` runs it too; `npm rimraf` is nothing.
            let k = args.iter().position(|a| !a.starts_with('-'))?;
            match args[k].as_str() {
                "dlx" | "exec" | "x" => known_tool(&args[k + 1..]),
                _ if p != "npm" => known_tool(&args[k..]),
                _ => None,
            }
        }
        _ => {
            let (k, _) = managed(p, args).filter(|(_, says)| *says)?;
            let mut inner = from(k)?;
            // `uv run -m pytest` is `python -m pytest`.
            if args[..k].iter().any(|a| a == "-m" || a == "--module") {
                inner.splice(0..0, ["python".to_string(), "-m".to_string()]);
            }
            Some(inner)
        }
    }
}

/// The command a tool with surroundings of its own starts, for whoever only wants to know that:
/// `uv run twine upload x`, `op run -- npm publish`.
pub(crate) fn started(p: &str, args: &[String]) -> Option<Vec<String>> {
    managed(p, args).and_then(|(k, _)| args.get(k..)).filter(|w| !w.is_empty()).map(<[String]>::to_vec).or_else(|| inside(p, args))
}

/// Tools from npm that delete, stop a program or start another command, with what they are given.
fn known_tool(args: &[String]) -> Option<Vec<String>> {
    let mut w = args[own(args, "pw", &["package", "workspace"])..].to_vec();
    let first = w.first_mut()?;
    // `rimraf@6`: the version is no part of the name.
    let end = first.char_indices().skip(1).find(|(_, c)| *c == '@').map_or(first.len(), |(k, _)| k);
    first.truncate(end);
    matches!(
        first.as_str(),
        "rimraf" | "shx" | "del-cli" | "del" | "trash" | "trash-cli" | "kill-port" | "fkill" | "cross-env" | "cross-env-shell" | "env-cmd" | "dotenv" | "dotenv-cli" | "dotenvx" | "@dotenvx/dotenvx" | "nodemon" | "concurrently"
    ).then(|| {
        if w[0].contains('/') {
            w[0] = program(&w[0]);
        }
        w
    })
}

/// The shell that runs what arrives on the program's input: `bash`, `bash -s x`, `sudo -s`,
/// `su - me`, `at now`.
pub(super) fn runs_input(p: &str, args: &[String]) -> Option<Sh> {
    let reads = match p {
        _ if SHELLS.contains(&p) => given_no_file(args),
        "sudo" | "doas" => flags(args).any(|a| letter(a, &['s', 'i']) || a == "--shell" || a == "--login"),
        // A shell as somebody else, unless they are told what to run.
        "su" | "runuser" | "sg" | "nix-shell" => code_for(p, args).is_none(),
        "newgrp" | "batch" | "chroot" => true,
        "source" => args.first().is_some_and(|a| INPUT.contains(&a.as_str())),
        // `. /dev/stdin`: the dot is taken off before.
        "stdin" => args.is_empty(),
        "at" => !args.iter().any(|a| letter(a, &['f', 'l', 'r', 'd', 'c'])),
        _ => false,
    };
    reads.then_some(Sh::Bash)
}

/// The module python is told to run, in small letters, and where its own arguments begin:
/// `-m pip install x`, `-W ignore -um pip`, `-mpip`.
pub(crate) fn module(p: &str, args: &[String]) -> Option<(String, usize)> {
    let mut k = 0;
    while let Some(a) = args.get(k).filter(|_| matches!(p, "python" | "python3" | "py")).and_then(|a| a.strip_prefix('-')) {
        k += 1;
        // The first letter that takes a value has the rest of its word, or the next one.
        let Some((at, letter)) = a.char_indices().find(|(_, c)| matches!(c, 'm' | 'c' | 'W' | 'X' | 'Q')).filter(|_| !a.starts_with('-')) else {
            k += usize::from(a == "-check-hash-based-pycs");
            continue;
        };
        let value = Some(&a[at + 1..]).filter(|v| !v.is_empty());
        match letter {
            'm' => return value.or(args.get(k).map(String::as_str)).map(|m| (m.to_ascii_lowercase(), k + usize::from(value.is_none()))),
            'c' => return None,
            _ => k += usize::from(value.is_none()),
        }
    }
    None
}

/// The code an interpreter is given on the line itself: `python3 -c x`, also `-uc x`, `-E -c x`
/// and `-c"x"`, `node -pe x`, `perl -lane x`, `ruby -rjson -e x -e y`, `awk -F: x file`.
pub(super) fn code_on_the_line<'a>(p: &str, args: &'a [String]) -> Vec<&'a str> {
    // The letters that code follows, those another value follows, in the same word or as the
    // next one, and those that only take what is left of their word.
    let (code, takes, joined) = match p {
        "python" | "python3" | "py" => ("c", "WXm", ""),
        "node" | "deno" | "bun" | "tsx" | "ts-node" => ("ep", "rC", ""),
        "perl" => ("eE", "I", "MmiFCDVx"),
        "ruby" => ("e", "rIEC", "iKFWx"),
        "php" => ("rBRE", "cdzfFtS", ""),
        // Its program is the first word that is no option, unless `-f` names a file with it.
        "awk" if args.iter().any(|a| a.starts_with("-f") || a.starts_with("--file")) => return vec![],
        "awk" => return args.get(own(args, "Fvile", &["field-separator", "assign", "include", "load", "source"])).map(String::as_str).into_iter().collect(),
        _ => return vec![],
    };
    let mut out: Vec<&str> = vec![];
    let mut k = 0;
    while let Some(a) = args.get(k).map(String::as_str) {
        k += 1;
        let next = args.get(k).map(String::as_str);
        if let Some(name) = a.strip_prefix("--") {
            match name.split_once('=').unwrap_or((name, "")) {
                ("eval" | "print" | "run", "") => {
                    out.extend(next);
                    k += 1;
                }
                ("eval" | "print" | "run", text) => out.push(text),
                ("require" | "import" | "loader" | "experimental-loader" | "conditions" | "input-type" | "env-file", "") => k += 1,
                _ => {}
            }
            continue;
        }
        let Some(letters) = a.strip_prefix('-').filter(|l| !l.is_empty()) else {
            // `deno eval x`. Anything else is a script, and what follows is for it.
            if a == "eval" {
                out.extend(args[k..].iter().map(String::as_str).find(|a| !a.starts_with('-')));
            }
            break;
        };
        let Some((at, c)) = letters.char_indices().find(|(_, c)| [code, takes, joined].iter().any(|l| l.contains(*c))) else { continue };
        let rest = &letters[at + c.len_utf8()..];
        if !code.contains(c) {
            k += usize::from(rest.is_empty() && takes.contains(c));
        } else if rest.is_empty() || (code == "ep" && code.contains(rest)) {
            // (`node -p -e x`)
            if !(code == "ep" && matches!(next, Some("-e" | "--eval"))) {
                out.extend(next);
                k += 1;
            }
        } else {
            out.push(rest);
        }
        // What follows Python's `-c x` is for x.
        if code == "c" && !out.is_empty() {
            break;
        }
    }
    out
}

/// The words that stand for a program's own input where a file would be named.
pub(super) const INPUT: &[&str] = &["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];

/// Whether a shell is started without a script: `bash -euo pipefail`, `bash -s stable`,
/// `bash /dev/stdin x`. (`bash -n` only checks the text.)
fn given_no_file(args: &[String]) -> bool {
    if args == ["-n"] {
        return false;
    }
    let mut k = 0;
    while let Some(a) = args.get(k).map(String::as_str) {
        k += match a {
            _ if INPUT.contains(&a) => return true,
            "--" => return k + 1 == args.len(),
            "--rcfile" | "--init-file" => 2,
            _ if a.starts_with("--") => 1,
            _ if letter(a, &['c']) => return false,
            _ if letter(a, &['s']) => return true,
            _ if a.starts_with(['-', '+']) => if a.ends_with(['o', 'O']) { 2 } else { 1 },
            _ => return false,
        };
    }
    true
}

/// The same for `python`, `node` and the others: `python3 -`, `node --import tsx -`.
pub(super) fn runs_code_it_gets(p: &str, args: &[String]) -> bool {
    let run = usize::from(matches!(p, "deno" | "bun") && args.first().is_some_and(|a| a == "run"));
    // (`-` alone counts as an option there.)
    let k = args.iter().position(|a| INPUT.contains(&a.as_str())).unwrap_or(args.len());
    k == run + own(&args[run..k], "XWrI", &["import", "require", "loader", "experimental-loader", "env-file", "conditions"])
}
