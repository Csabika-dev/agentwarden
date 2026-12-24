//! What a delete names, worked out from its text in Bash, PowerShell and cmd, and the
//! sentence the question shows.
use super::*;
use crate::guard::{ActionKind, Context, GuardConfig};

const HOME: &str = r"C:\Users\me";
const PROJECT: &str = r"C:\Users\me\code\shop";
const P: &str = "c:/users/me/code/shop";
const H: &str = "c:/users/me";

fn ctx() -> Context {
    Context { home: HOME.into(), own_paths: vec![r"C:\Users\me\AppData\Local\AgentWarden".into()], own_port: 7878, ..Default::default() }
}

fn of(shell: &str, command: &str) -> Plan {
    let a = Action { app: "claude-code".into(), session: "s".into(), cwd: Some(PROJECT.into()), tool: shell.into(), kind: ActionKind::Shell { command: command.into() } };
    plan(&a, &GuardConfig::default(), &ctx())
}

fn paths(p: &Plan) -> Vec<(&str, bool)> {
    p.targets.iter().map(|t| (t.path.as_str(), t.recursive)).collect()
}

#[test]
fn the_question_names_what_goes_because_of_a_blank() {
    let s = Scope { files: 3, bytes: 5, place: "in several places".into(), saved: 3, at_most: true, apart: vec![r"C:\code\my".into()], ..Default::default() };
    assert_eq!(s.line().unwrap(), r#"This also deletes "C:\code\my", because the path has a blank and no quotes around it. It deletes up to 3 files (5 bytes) in several places. AgentWarden saves them first, so Undo can put them back."#);
    assert!(s.asks() && s.can_undo() && Scope { copies_off: true, ..s.clone() }.asks());
    let away = Scope { moved: vec!["/a/my".into()], ..Default::default() };
    assert_eq!(away.line().unwrap(), r#"This also moves "/a/my" away, because the path has a blank and no quotes around it."#);
    let many = Scope { apart: ["a", "b", "c", "d", "e"].map(String::from).to_vec(), ..Default::default() };
    assert!(many.line().unwrap().contains(r#"deletes "a", "b", "c" and 2 more, because"#), "{:?}", many.line());
}

#[test]
fn paths_folders_and_wildcards_in_three_shells() {
    let cases: &[(&str, &str, &[(&str, bool)])] = &[
        ("Bash", "rm notes.txt", &[("c:/users/me/code/shop/notes.txt", false)]),
        ("Bash", "rm -rf ~/Documents/old", &[("c:/users/me/documents/old", true)]),
        ("Bash", "rm -r /c/Users/me/Desktop/drafts", &[("c:/users/me/desktop/drafts", true)]),
        ("Bash", "rm -f *.log logs/*.txt", &[("c:/users/me/code/shop/*.log", false), ("c:/users/me/code/shop/logs/*.txt", false)]),
        ("Bash", "rm -rf src/{old,legacy}", &[("c:/users/me/code/shop/src/old", true), ("c:/users/me/code/shop/src/legacy", true)]),
        ("Bash", "rm -rf ../other", &[("c:/users/me/code/other", true)]),
        ("PowerShell", "Remove-Item -Recurse -Force docs", &[("c:/users/me/code/shop/docs", true)]),
        ("PowerShell", "Remove-Item C:\\Users\\me\\Downloads\\*.zip", &[("c:/users/me/downloads/*.zip", false)]),
        ("PowerShell", "ri $env:USERPROFILE\\Desktop\\old -Recurse", &[("c:/users/me/desktop/old", true)]),
        ("cmd", "rd /s /q build2", &[("c:/users/me/code/shop/build2", true)]),
        ("cmd", "rmdir /s/q old", &[("c:/users/me/code/shop/old", true)]),
        // Without `/s` it only takes an empty folder.
        ("cmd", "rmdir old", &[]),
        ("cmd", "del /q %USERPROFILE%\\Documents\\report.docx", &[("c:/users/me/documents/report.docx", false)]),
        ("cmd", "erase C:\\data\\*.bak", &[("c:/data/*.bak", false)]),
    ];
    for (sh, cmd, want) in cases {
        let p = of(sh, cmd);
        assert_eq!(paths(&p), want.to_vec(), "{sh}: {cmd}");
        assert!(p.unclear.is_empty() && p.git.is_empty(), "{sh}: {cmd}: {p:?}");
    }
}

/// What goes besides in a project under `C:\code\my shop`, for a person called Anna Smith.
fn besides(shell: &str, command: &str) -> Vec<(String, bool, bool)> {
    let at = |project: &str| {
        let a = Action { app: "claude-code".into(), session: "s".into(), cwd: Some(project.into()), tool: shell.into(), kind: ActionKind::Shell { command: command.into() } };
        plan(&a, &GuardConfig::default(), &Context { home: r"C:\Users\Anna Smith".into(), ..Default::default() })
    };
    let (blank, plain) = (at(r"C:\code\my shop"), at(r"C:\code\my-shop"));
    let named = |p: &Plan| p.targets.iter().filter(|t| !t.apart).map(|t| Target { path: t.path.replace("my shop", "my-shop"), named: t.named.replace("my shop", "my-shop"), ..t.clone() }).collect::<Vec<_>>();
    assert_eq!(named(&blank), named(&plain), "{shell}: {command}: what it names is read as ever");
    // (The home folder has a blank for both.)
    assert!(["HOME", "USERPROFILE", "APPDATA"].iter().any(|v| command.contains(v)) || plain.targets.iter().all(|t| !t.apart), "{shell}: {command}: {plain:?}");
    blank.targets.iter().filter(|t| t.apart).map(|t| (t.path.clone(), t.but_zsh, t.moved.is_some())).collect()
}

/// In `C:\code\my shop` a shell makes two names of `$PWD/old`, where no quotes stand around it: the
/// folder `C:\code\my` goes, which nobody meant.
#[test]
fn a_blank_in_the_path_of_a_folder_takes_a_name_without_quotes_apart() {
    for (shell, command) in [
        ("Bash", "rm -rf $PWD/old"),
        ("Bash", "rm -rf ${PWD}/old"),
        ("Bash", "rm -rf $PWD/dist"),
        ("Bash", "rm -f $PWD/*.log"),
        ("Bash", "rm -rf $PWD/\"old\""),
        ("Bash", "rm -rf $PWD/\"$x\""),
        ("Bash", "rm -rf $(pwd)/old"),
        ("Bash", "rm -rf `pwd`/old"),
        ("Bash", "rm -rf $(git rev-parse --show-toplevel)/old"),
        ("Bash", "d=$PWD; rm -rf $d/old"),
        ("Bash", "d=$(pwd); rm -rf $d/old"),
        ("Bash", "x=old; rm -rf $PWD/$x"),
        ("Bash", "npm run build && rm -rf $PWD/old"),
        ("Bash", "if [ -d old ]; then rm -rf $PWD/old; fi"),
        ("Bash", "sudo rm -rf $PWD/old"),
        ("Bash", "npx rimraf $PWD/old"),
        ("Bash", "bash -c \"rm -rf $PWD/old\""),
        ("Bash", "sh -c 'rm -rf $PWD/old'"),
        ("Bash", "export P=$PWD; bash -c 'rm -rf $P/old'"),
        ("Bash", "eval rm -rf \"$PWD/old\""),
        ("Bash", "for f in $PWD/*.log; do rm -rf $f; done"),
        ("Bash", "for f in \"$PWD\"/*.log; do rm -rf $f; done"),
        ("Bash", "find \"$PWD\" -name '*.log' | xargs rm -rf"),
        ("Bash", "find \"$PWD\" -name '*.log' | while read -r f; do rm -rf $f; done"),
        ("Bash", "find \"$PWD\" -name '*.log' | xargs -I{} sh -c 'rm -rf {}'"),
        ("Bash", "rm -rf $(find \"$PWD\" -name '*.log')"),
        ("Bash", "ls -d \"$PWD\"/*.log | xargs rm -rf"),
        ("cmd", r"rd /s /q %CD%\old"),
        ("cmd", r"del /s /q %CD%\*.log"),
        ("PowerShell", r#"cmd /c "rd /s /q $PWD\old""#),
        ("PowerShell", r"cmd /c 'rd /s /q %CD%\old'"),
    ] {
        let all = besides(shell, command);
        assert!(all.iter().any(|(p, _, moved)| p.starts_with("c:/code/my") && !p.contains("my shop") && !moved), "{shell}: {command}: {all:?}");
    }
    for (shell, command) in [("Bash", "rm -rf $HOME/old"), ("Bash", "rm -rf ${HOME}/.cache/x"), ("cmd", r"rd /s /q %USERPROFILE%\old"), ("cmd", r"del /q %LOCALAPPDATA%\x\y.txt")] {
        assert!(besides(shell, command).iter().any(|(p, ..)| p == "c:/users/anna"), "{shell}: {command}: {:?}", besides(shell, command));
    }
    assert_eq!(besides("Bash", "find $PWD -name '*.log' -delete")[0].0, "c:/code/my/*.log");
    assert_eq!(besides("Bash", "mv $PWD/old /tmp/x")[0], ("c:/code/my".into(), true, true), "it is moved away");
}

/// zsh takes no variable apart, but it does what a command prints. Which of the two a tool runs is
/// not in the line.
#[test]
fn what_zsh_leaves_alone_is_said_of_it() {
    for (command, but_zsh) in [("rm -rf $PWD/old", true), ("d=$PWD; rm -rf $d/old", true), ("rm -rf $(pwd)/old", false), ("bash -c 'rm -rf $PWD/old'", false), ("find \"$PWD\" -name '*.log' | xargs rm -rf", false), ("zsh -c 'rm -rf $(pwd)/old'", false)] {
        let all = besides("Bash", command);
        assert!(!all.is_empty() && all.iter().all(|(_, but, _)| *but == but_zsh), "{command}: {all:?}");
    }
}

/// With quotes around it, in PowerShell and in zsh it stays one name. And what only fails then
/// (`cd $PWD`) loses nothing.
#[test]
fn a_blank_in_a_path_with_quotes_takes_nothing_apart() {
    for (shell, command) in [
        ("Bash", "rm -rf \"$PWD/old\""),
        ("Bash", "rm -rf \"${PWD}\"/old"),
        ("Bash", "rm -rf \"$PWD\"/$x"),
        ("Bash", "x=old; rm -rf \"$PWD\"/$x"),
        ("Bash", "rm -rf \"$PWD/old\" $x"),
        ("Bash", "rm -rf \"$(pwd)/old\""),
        ("Bash", "rm -rf \"$(git rev-parse --show-toplevel)/old\""),
        ("Bash", "d=$PWD; rm -rf \"$d/old\""),
        ("Bash", "d=\"$(pwd)\"; rm -rf \"$d\"/old"),
        ("Bash", "sh -c 'rm -rf \"$PWD/old\"'"),
        ("Bash", "bash -c \"rm -rf \\\"$PWD/old\\\"\""),
        ("Bash", "rm -rf '$PWD/old'"),
        ("Bash", "rm -rf ~/old"),
        ("Bash", "rm -rf old *.log"),
        ("Bash", "rm -rf my\\ docs \"$HOME/x y\""),
        ("Bash", "cd $PWD && rm -rf old"),
        ("Bash", "cd $PWD && npm test"),
        ("Bash", "ls $HOME/x && rm -rf old"),
        ("Bash", "cp $PWD/a.txt $HOME/b.txt; echo x > $PWD/c.txt"),
        ("Bash", "for f in \"$PWD\"/*.log; do rm -rf \"$f\"; done"),
        ("Bash", "find \"$PWD\" -name '*.log' -delete"),
        ("Bash", "find \"$PWD\" -name '*.log' -exec rm -rf {} +"),
        ("Bash", "find \"$PWD\" -name '*.log' -print0 | xargs -0 rm -rf"),
        ("Bash", "find \"$PWD\" -name '*.log' | xargs -d '\\n' rm -rf"),
        ("Bash", "find \"$PWD\" -name '*.log' | xargs -I{} rm -rf {}"),
        ("Bash", "find \"$PWD\" -name '*.log' | while read -r f; do rm -rf \"$f\"; done"),
        ("Bash", "find . -name '*.log' | xargs rm -rf"),
        ("Bash", "zsh -c 'rm -rf $PWD/old'"),
        ("Bash", "fish -c 'rm -rf $PWD/old $(pwd)/old'"),
        ("Bash", r#"cmd //c rd //s //q "$PWD/old""#),
        ("cmd", r#"rd /s /q "%CD%\old""#),
        ("cmd", r"del /q %TEMP%\x.txt"),
        ("PowerShell", r"ri $PWD\old -r"),
        ("PowerShell", r#"ri "$PWD\old" -r"#),
        ("PowerShell", r"Remove-Item $env:USERPROFILE\old -Recurse; Remove-Item $HOME\x"),
        ("PowerShell", r"cmd /c rd /s /q $PWD\old"),
        ("PowerShell", r#"cmd /c rd /s /q "$PWD\old""#),
        ("PowerShell", r"Move-Item $PWD\old D:\x"),
    ] {
        assert_eq!(besides(shell, command), [], "{shell}: {command}");
    }
}

/// `src/routes/$id.tsx` is an ordinary file of a Remix or TanStack project. In single quotes, or
/// behind the sign that takes a `$` its meaning, it is that file, and never a variable's value.
#[test]
fn a_dollar_that_is_only_a_sign_is_part_of_the_name() {
    let id = format!("{P}/src/routes/$id.tsx");
    for (sh, cmd) in [
        ("Bash", "rm 'src/routes/$id.tsx'"),
        ("Bash", "rm src/routes/\\$id.tsx"),
        ("Bash", "rm \"src/routes/\\$id.tsx\""),
        ("Bash", "rm src/routes/'$id'.tsx"),
        ("Bash", "cd src/routes && rm '$id.tsx'"),
        ("Bash", "f='src/routes/$id.tsx'; rm \"$f\""),
        ("Bash", "id=5; rm 'src/routes/$id.tsx'"),
        ("Bash", "bash -c \"rm 'src/routes/\\$id.tsx'\""),
        ("PowerShell", "Remove-Item 'src/routes/$id.tsx'"),
        ("PowerShell", "Remove-Item \"src/routes/`$id.tsx\""),
        ("PowerShell", "Remove-Item -LiteralPath src\\routes\\`$id.tsx"),
        ("cmd", "del src\\routes\\$id.tsx"),
        ("cmd", "del \"src\\routes\\$id.tsx\""),
    ] {
        let p = of(sh, cmd);
        assert_eq!(p.targets.iter().map(|t| t.path.as_str()).collect::<Vec<_>>(), [id.as_str()], "{sh}: {cmd}: {p:?}");
        assert!(p.unclear.is_empty(), "{sh}: {cmd}: {p:?}");
    }
    let p = of("Bash", "find src -name '$id.tsx' -delete");
    assert!(p.targets.len() == 1 && p.targets[0].path == format!("{P}/src/$id.tsx") && p.targets[0].deep && p.unclear.is_empty(), "{p:?}");
    // A variable stays one, also where the same text is a name beside it.
    for (sh, cmd) in [
        ("Bash", "rm src/routes/$id.tsx"),
        ("Bash", "rm \"src/routes/$id.tsx\""),
        ("Bash", "rm 'src/'$id.tsx"),
        ("Bash", "rm 'src/routes/$id.tsx' \"lib/$id.tsx\""),
        ("Bash", "echo '$id.tsx'; eval 'rm $id.tsx'"),
        ("Bash", "bash -c 'rm src/$id.tsx'"),
        ("Bash", "rm '$dir'/$id.tsx"),
        ("Bash", "rm ~other/'$id.tsx'"),
        ("PowerShell", "Remove-Item \"src/routes/$id.tsx\""),
        ("cmd", "del %X%\\$id.tsx"),
    ] {
        assert!(!of(sh, cmd).unclear.is_empty(), "{sh}: {cmd}: {:?}", of(sh, cmd));
    }
}

/// `find` lists files of every folder. Where a `{}` holds their place, or a loop of cmd, they are
/// the same files; and where nobody knows them, the text must not pass for a file called `{}`.
#[test]
fn a_name_from_a_pipe_is_all_the_files_it_stands_for() {
    for cmd in [
        "find . -name '*.tmpl' | xargs -I{} rm {}",
        "find . -name '*.tmpl' | xargs -I {} rm -f {}",
        "find . -name '*.tmpl' -print0 | xargs -0 -I{} rm {}",
        "find . -name '*.tmpl' -print0 | xargs -0I % rm %",
        "find . -name '*.tmpl' | xargs -I % rm ./%",
        "find . -name '*.tmpl' | xargs -i rm \"{}\"",
        "find . -name '*.tmpl' | xargs --replace=F rm F",
        "find . -name '*.tmpl' -print0 | xargs -0 -J % rm %",
        "find . -name '*.tmpl' | xargs -I{} sh -c 'echo {}; rm {}'",
        "find . -name '*.tmpl' | xargs -I{} -P4 bash -c \"rm '{}'\"",
        "find . -name '*.tmpl' | parallel rm {}",
        "find . -name '*.tmpl' | xargs rm",
    ] {
        let p = of("Bash", cmd);
        assert!(p.targets.iter().any(|t| t.path == format!("{P}/*.tmpl") && t.deep), "{cmd}: {p:?}");
        assert!(p.unclear.is_empty(), "{cmd}: {p:?}");
    }
    // Two folders are two names, also inside a word; and a folder with a blank is one.
    let p = of("Bash", "find a b -name '*.x' | xargs -I{} rm ./{}.bak");
    assert!(["a", "b"].iter().all(|d| p.targets.iter().any(|t| t.path == format!("{P}/{d}/*.x.bak") && t.deep)), "{p:?}");
    for cmd in ["xargs -I{} rm {}", "xargs -I{} sh -c 'rm -f \"{}\"'", "xargs -I{} bash -c 'rm -f \"{}\"'", "xargs -0 rm", "xargs -d '\\n' rm"] {
        let p = of("Bash", &format!("find 'my docs' old -name '*.x' | {cmd}"));
        assert!(["my docs", "old"].iter().all(|d| p.targets.iter().any(|t| t.path == format!("{P}/{d}/*.x") && t.deep)) && p.piped, "{cmd}: {p:?}");
        assert!(!p.targets.iter().any(|t| t.path == format!("{P}/my")), "{cmd}: {p:?}");
    }
    // Only the folder it names.
    let p = of("Bash", "ls x/*.txt | xargs -I{} rm {}");
    assert!(p.targets.iter().any(|t| t.path == format!("{P}/x/*.txt")) && p.targets.iter().all(|t| !t.deep) && p.unclear.is_empty(), "{p:?}");
    // Its other files are where they are written.
    let p = of("Bash", "find . -name '*.tmpl' | xargs -I{} sh -c 'rm {}; rm keep.txt'");
    assert!(p.targets.iter().any(|t| t.path == format!("{P}/keep.txt") && !t.deep), "{p:?}");
    // Picked from: these at most. Changed: nobody knows which.
    for (cmd, open) in [
        ("find . -name '*.tmpl' | grep -v keep | xargs -I{} rm -f {}", false),
        ("find . -name '*.tmpl' | sort | head -5 | xargs rm", false),
        ("find . -name '*.tmpl' | xargs ls -t | tail -n +6 | xargs rm", false),
        ("find . -name '*.tmpl' | sed 's/x/y/' | xargs -I{} rm {}", true),
        ("find . -name '*.tmpl' | cut -c3- | xargs rm", true),
        ("find . -name '*.tmpl' | while read f; do rm \"$f\"; done", true),
        ("for f in $(find . -name '*.tmpl'); do rm \"$f\"; done", true),
    ] {
        let p = of("Bash", cmd);
        assert!(p.targets.iter().any(|t| t.path == format!("{P}/*.tmpl") && t.deep && (open || t.at_most)), "{cmd}: {p:?}");
        assert_eq!(p.unclear.is_empty(), !open, "{cmd}: {p:?}");
    }
    for (sh, cmd) in [
        ("Bash", "git ls-files '*.tmpl' | xargs -I{} rm {}"),
        ("Bash", "git ls-files | xargs -I{} sh -c 'rm {}'"),
        ("Bash", "grep -rl foo . | xargs -I % rm %"),
        ("Bash", "fd -e tmpl | xargs -I{} rm ./{}"),
        ("Bash", "xargs -I{} rm {} < list.txt"),
        ("Bash", "cat list.txt | parallel rm {}"),
        ("Bash", "ls *.c | parallel rm {.}.o"),
        ("cmd", "for /r %f in (*.tmpl) do del %f"),
        ("cmd", "for /r %f in (*.tmpl) do @del \"%f\""),
        ("PowerShell", "cmd /c \"for /r %f in (*.tmpl) do @del \"\"%f\"\"\""),
        ("cmd", "for /f \"delims=\" %i in ('dir /b /s *.tmpl') do del \"%i\""),
        ("cmd", "for %%f in (*.c) do (del %%~nf.o)"),
        ("cmd", "for /d %d in (*) do rd /s /q %d"),
    ] {
        assert!(!of(sh, cmd).unclear.is_empty(), "{sh}: {cmd}: {:?}", of(sh, cmd));
    }
    // Here nothing is open.
    for (sh, cmd) in [("Bash", "cat urls.txt | xargs -I{} curl -O {}; rm old.txt"), ("cmd", "for %f in (a b) do echo %f & del 100%.txt"), ("Bash", "rm '{}'")] {
        assert!(of(sh, cmd).unclear.is_empty(), "{sh}: {cmd}: {:?}", of(sh, cmd));
    }
}

#[test]
fn quoting_is_read_the_way_each_shell_reads_it() {
    let cases: &[(&str, &str, &[(&str, bool)])] = &[
        ("Bash", "rm -rf \"my folder\" 'other one' third\\ one", &[("c:/users/me/code/shop/my folder", true), ("c:/users/me/code/shop/other one", true), ("c:/users/me/code/shop/third one", true)]),
        ("Bash", "rm -rf \"$HOME/Old Stuff\"", &[("c:/users/me/old stuff", true)]),
        ("PowerShell", "Remove-Item -LiteralPath 'C:\\Users\\me\\Old Stuff' -Recurse", &[("c:/users/me/old stuff", true)]),
        ("PowerShell", "Remove-Item -Path \"$env:USERPROFILE\\Desktop\\a b.txt\"", &[("c:/users/me/desktop/a b.txt", false)]),
        ("PowerShell", "Remove-Item -Path:'C:\\x y\\z' -Recurse", &[("c:/x y/z", true)]),
        // The signs of a typeset text: as the shell takes them, and as they are in a name.
        ("PowerShell", "Remove-Item \u{2013}Recurse\u{a0}\u{201c}a b\u{201d}, \u{2018}c d\u{2019}", &[("c:/users/me/code/shop/a b", true), ("c:/users/me/code/shop/c d", true)]),
        ("PowerShell", "Remove-Item \"notes \u{2013} it\u{2019}s old.txt\"", &[("c:/users/me/code/shop/notes \u{2013} it\u{2019}s old.txt", false)]),
        ("PowerShell", "Remove-Item a\u{2013}b.txt", &[("c:/users/me/code/shop/a\u{2013}b.txt", false)]),
        // cmd's `@` only keeps a command from being shown.
        ("cmd", "@echo off & del x.txt", &[("c:/users/me/code/shop/x.txt", false)]),
        ("cmd", "for %f in (1 2) do @if exist x.txt del x.txt", &[("c:/users/me/code/shop/x.txt", false)]),
        ("cmd", "if exist x.txt @del x.txt", &[("c:/users/me/code/shop/x.txt", false)]),
        ("cmd", "del\u{a0}/q x.txt", &[("c:/users/me/code/shop/x.txt", false)]),
        ("cmd", "rd /s /q \"%USERPROFILE%\\My Files\"", &[("c:/users/me/my files", true)]),
        ("cmd", "del /q \"C:\\x y\\z.txt\"", &[("c:/x y/z.txt", false)]),
    ];
    for (sh, cmd, want) in cases {
        assert_eq!(paths(&of(sh, cmd)), want.to_vec(), "{sh}: {cmd}");
    }
}

#[test]
fn chains_and_commands_inside_commands() {
    let p = of("Bash", "cd sub && rm -rf out; echo done");
    assert_eq!(paths(&p), vec![("c:/users/me/code/shop/sub/out", true)]);
    let p = of("Bash", "bash -c 'rm -rf /c/tmp/x ~/y'");
    assert_eq!(paths(&p), vec![("c:/tmp/x", true), ("c:/users/me/y", true)]);
    let p = of("PowerShell", "powershell -NoProfile -Command \"Remove-Item -Recurse C:\\data\\old\"");
    assert_eq!(paths(&p), vec![("c:/data/old", true)]);
    let p = of("Bash", "cmd /c \"del /s /q *.tmp\"");
    assert_eq!(p.targets, vec![Target { path: format!("{P}/*.tmp"), named: "C:/Users/me/code/shop/*.tmp".into(), recursive: true, deep: true, contents: true, dos: true, ..Default::default() }], "with the letter case it was written in");
    let p = of("cmd", "del /q docs");
    assert_eq!(p.targets, vec![Target { path: format!("{P}/docs"), named: "C:/Users/me/code/shop/docs".into(), contents: true, dos: true, ..Default::default() }], "del of a folder empties it");
    // Picking by more than the name: the count is the most it can hit.
    let p = of("PowerShell", "Remove-Item C:\\logs\\* -Recurse -Exclude keep.txt");
    assert!(p.targets[0].at_most && p.targets[0].recursive, "{p:?}");
    let p = of("cmd", "robocopy C:\\src C:\\mirror /MIR");
    assert_eq!(p.targets.iter().map(|t| (t.path.as_str(), t.at_most)).collect::<Vec<_>>(), vec![("c:/mirror/*", true)]);
}

#[test]
fn find_and_listings_look_in_every_folder_below() {
    let p = of("Bash", "find . -name '*.tmp' -delete");
    assert_eq!(p.targets, vec![Target { path: format!("{P}/*.tmp"), named: "C:/Users/me/code/shop/*.tmp".into(), recursive: true, deep: true, ..Default::default() }]);
    let p = of("Bash", "find . -type f -name '*.log' -exec rm {} \\;");
    assert!(p.targets.iter().all(|t| t.deep && !t.at_most) && p.targets.iter().any(|t| t.path == format!("{P}/*.log")), "{p:?}");
    let p = of("Bash", "find ~/logs -mtime +7 -delete");
    assert_eq!((p.targets[0].path.as_str(), p.targets[0].deep, p.targets[0].at_most), ("c:/users/me/logs/*", true, true));
    let p = of("Bash", "find . -name '*.pyc' | xargs rm -f");
    assert!(p.targets.iter().any(|t| t.path == format!("{P}/*.pyc") && t.deep), "{p:?}");
    let p = of("PowerShell", "Get-ChildItem -Recurse -Filter *.log | Remove-Item");
    assert_eq!((p.targets[0].path.as_str(), p.targets[0].deep), ("c:/users/me/code/shop/*.log", true));
    let p = of("PowerShell", "Get-ChildItem C:\\old | Remove-Item -Recurse");
    assert_eq!((p.targets[0].path.as_str(), p.targets[0].deep, p.targets[0].recursive), ("c:/old/*", false, true));
}

#[test]
fn what_cannot_be_worked_out_is_said_not_guessed() {
    for (sh, cmd) in [
        ("Bash", "rm -rf $BUILD_DIR"),
        ("Bash", "rm -rf \"$(cat list.txt)\""),
        ("Bash", "cd $X && rm -rf out"),
        ("PowerShell", "Remove-Item $path -Recurse"),
        ("cmd", "del /q %MYFILES%\\*"),
        ("Bash", "xargs rm < list.txt"),
    ] {
        let p = of(sh, cmd);
        assert!(!p.unclear.is_empty(), "{sh}: {cmd}: {p:?}");
        assert!(p.targets.iter().all(|t| !t.path.contains('$') && !t.path.contains('%')), "nothing guessed: {sh}: {cmd}: {p:?}");
    }
    // Without the tool's folder a relative path cannot be placed.
    let a = Action { app: "claude-code".into(), session: "s".into(), cwd: None, tool: "Bash".into(), kind: ActionKind::Shell { command: "rm -rf out".into() } };
    let p = plan(&a, &GuardConfig::default(), &ctx());
    assert_eq!((p.targets.len(), p.unclear.len()), (0, 1), "{p:?}");
    // Secrets in a command are not kept.
    let p = of("Bash", "rm -rf $DIR --token=sk-ant-abcdefghijklmnopqrstuvwxyz012345");
    assert!(p.unclear.iter().all(|u| !u.contains("sk-ant-abcdefghijklmnop")), "{p:?}");
}

#[test]
fn git_commands_that_throw_work_away() {
    let g = |cmd: &str| of("Bash", cmd).git;
    let at = Some(P.to_string());
    assert_eq!(g("git reset --hard"), vec![GitDiscard { kind: Discard::Reset, folder: at.clone(), paths: vec![] }]);
    assert_eq!(g("git reset --hard HEAD~1"), vec![GitDiscard { kind: Discard::Reset, folder: at.clone(), paths: vec![] }]);
    assert_eq!(g("git clean -fd"), vec![GitDiscard { kind: Discard::Clean, folder: at.clone(), paths: vec![] }]);
    assert_eq!(g("git clean -fdx -- build tmp"), vec![GitDiscard { kind: Discard::Clean, folder: at.clone(), paths: vec![format!("{P}/build"), format!("{P}/tmp")] }]);
    assert_eq!(g("git checkout ."), vec![GitDiscard { kind: Discard::Checkout, folder: at.clone(), paths: vec![P.to_string()] }]);
    assert_eq!(g("git checkout -- src/a.ts README.md"), vec![GitDiscard { kind: Discard::Checkout, folder: at.clone(), paths: vec![format!("{P}/src/a.ts"), format!("{P}/readme.md")] }]);
    assert_eq!(g("git restore src"), vec![GitDiscard { kind: Discard::Checkout, folder: at.clone(), paths: vec![format!("{P}/src")] }]);
    assert_eq!(g("git checkout -- :/"), vec![GitDiscard { kind: Discard::Reset, folder: at.clone(), paths: vec![] }]);
    assert_eq!(g("git -C ../api reset --hard"), vec![GitDiscard { kind: Discard::Reset, folder: Some("c:/users/me/code/api".into()), paths: vec![] }]);
    assert_eq!(g("cd lib && git clean -f"), vec![GitDiscard { kind: Discard::Clean, folder: Some(format!("{P}/lib")), paths: vec![] }]);
    assert_eq!(of("PowerShell", "git checkout -- a.txt; git status").git.len(), 1);
    assert_eq!(of("cmd", "cmd /c git reset --hard").git.len(), 1);
    // A folder only known when it runs: said, not guessed.
    let p = of("Bash", "cd $REPO && git reset --hard");
    assert!(p.git.is_empty() && !p.unclear.is_empty(), "{p:?}");
    // What keeps the work: nothing to save.
    for cmd in ["git status", "git stash", "git restore --staged a.txt", "git checkout -b x", "git checkout main", "git clean -n", "git reset HEAD a.txt", "git commit -am x", "git push"] {
        assert!(of("Bash", cmd).is_empty(), "{cmd}");
    }
}

#[test]
fn everyday_commands_delete_nothing() {
    for (sh, cmd) in [("Bash", "npm test"), ("Bash", "cargo build"), ("Bash", "ls -la"), ("PowerShell", "Get-ChildItem -Recurse"), ("cmd", "dir /s"), ("Bash", "echo rm -rf / > notes.txt"), ("Bash", "grep -r rm src")] {
        assert!(of(sh, cmd).targets.is_empty(), "{sh}: {cmd}");
    }
}

#[test]
fn rebuilt_folders() {
    for n in ["node_modules", "__pycache__", ".next", "Node_Modules"] {
        assert!(rebuilt_folder(n, false) && rebuilt_folder(n, true), "{n}");
    }
    for n in ["target", "dist", "build", ".venv"] {
        assert!(rebuilt_folder(n, true) && !rebuilt_folder(n, false), "{n} is only rebuilt inside a project");
    }
    for n in ["src", "photos", "Documents"] {
        assert!(!rebuilt_folder(n, true), "{n}");
    }
}

/// PowerShell knows no "not" in brackets: `[!a-z]` is a `!` and the letters.
#[test]
fn brackets_are_read_the_way_each_shell_reads_them() {
    let first = |tool: &str, cmd: &str| of(tool, cmd).targets.first().map(|t| t.path.clone()).unwrap_or_default();
    for (cmd, path) in [
        ("Remove-Item [!a-z]*", "[a-z!]*"),
        ("Remove-Item [^a-z]*.txt", "[a-z^]*.txt"),
        ("Remove-Item [!-a]*.txt", "?*.txt"),
        ("Remove-Item src/[!a]*/[^b]?.md", "src/[a!]*/[b^]?.md"),
        ("Remove-Item [a-c]*.txt", "[a-c]*.txt"),
        ("Clear-Content [!a-z]*.txt", "[a-z!]*.txt"),
        ("Get-ChildItem [!a-z]*.txt | Remove-Item", "[a-z!]*.txt"),
        ("Get-ChildItem -Recurse -Include '[!a-z]*' | Remove-Item", "[a-z!]*"),
        ("(Get-ChildItem [!a-z]*.txt).Delete()", "[a-z!]*.txt"),
    ] {
        assert_eq!(first("PowerShell", cmd), format!("{P}/{path}"), "{cmd}");
    }
    assert_eq!(first("Bash", "powershell -Command 'Remove-Item [!a-z]*'"), format!("{P}/[a-z!]*"));
    // No pattern at all, and one for the file system: the brackets are part of the name.
    for cmd in ["Remove-Item -LiteralPath '[!a]x.txt'", "ri -lit '[!a]x.txt'", "Remove-Item -LiteralPath:'[!a]x.txt'", "Get-ChildItem -Filter '[!a]*' | Remove-Item", "Get-ChildItem -LiteralPath '[!a]x.txt' -Recurse | Remove-Item"] {
        let p = of("PowerShell", cmd);
        let part = |t: &Target| t.path.strip_prefix(&format!("{P}/")).unwrap().split('/').next().unwrap().to_string();
        assert!(p.targets.iter().any(|t| part_matches_as(&part(t), None, "[!a]x.txt")), "{cmd}: {p:?}");
    }
    for (tool, cmd) in [("Bash", "rm [!a-z]*"), ("cmd", "del [!a-z]*"), ("PowerShell", "bash -c 'rm [!a-z]*'")] {
        assert_eq!(first(tool, cmd), format!("{P}/[!a-z]*"), "{cmd}");
    }
}

/// Every way to tell PowerShell to go down into the folders.
#[test]
fn a_listing_of_all_folders_below_is_deep() {
    for list in ["Get-ChildItem -Recurse", "ls -Recurse", "ls -r", "dir -Rec", "gci -rec", "gci -s", "gci -Recurse:$true", "gci -Depth 2", "gci -dep 1"] {
        for cmd in [format!("{list} -Filter *.tsx | Remove-Item"), format!("{list} *.tsx | rm"), format!("{list} -Include *.tsx | ForEach-Object {{ Remove-Item $_.FullName }}")] {
            let p = of("PowerShell", &cmd);
            assert!(!p.targets.is_empty() && p.targets.iter().all(|t| t.deep), "{cmd}: {p:?}");
        }
    }
    for cmd in ["gci *.tsx | ri", "gci -Recurse:$false *.tsx | ri", "gci -Directory old* | ri", "ls -Name *.tsx | rm"] {
        assert!(of("PowerShell", cmd).targets.iter().all(|t| !t.deep), "{cmd}");
    }
    // (For `ls` of Bash it is only the order.)
    assert!(of("Bash", "ls -r *.tsx | xargs rm").targets.iter().all(|t| !t.deep));
}

/// Patterns that only zsh knows: what they take is not known, so nothing is promised. A file of
/// that very name is what Bash takes, so it is counted all the same.
#[test]
fn what_only_zsh_expands_is_not_known() {
    // It asks where any other delete asks whose files are not known.
    let asked = |cmd: &str| {
        let a = Action { app: "claude-code".into(), session: "s".into(), cwd: Some(PROJECT.into()), tool: "Bash".into(), kind: ActionKind::Shell { command: cmd.into() } };
        ["casual", "developer", "strict"].map(|p| crate::guard::assess(&a, &GuardConfig { profile: p.into(), ..Default::default() }, &ctx()).rule)
    };
    for (cmd, unknown) in [("rm ^keep.txt", "rm $X"), ("rm -rf ^keep", "rm -rf $X"), ("rm -rf *~keep", "rm -rf $X"), ("rm -rf img<1-5>", "rm -rf $X"), ("rm -rf [\\!a]*", "rm -rf $X")] {
        assert_eq!(asked(cmd), asked(unknown), "{cmd}");
    }
    assert_eq!(asked("rm -rf ^keep")[1], crate::guard::Rule::Ask);
    for cmd in ["rm ^keep.txt", "rm src/^*.ts", "rm *~keep.txt", "rm *.txt~keep.txt", "rm img<1-5>.png", "rm img<->.png", "rm img<3->.png", "rm =ls", "for f in img<1-5>.png; do rm $f; done", "rm [\\!a-z]*.txt", "rm ['!'a-z]*", "rm [\"^\"a]*"] {
        assert!(!of("Bash", cmd).unclear.is_empty(), "{cmd}: {:?}", of("Bash", cmd));
    }
    assert!(of("Bash", "rm ^keep.txt").targets.iter().any(|t| t.path == format!("{P}/^keep.txt")));
    for cmd in ["rm *~", "rm notes.txt~", "rm [^a-z]*", "rm [!a-z]*", "rm ~/x.txt", "rm docume~1/x.txt", "rm a.txt < list.txt", "rm x=1.txt", "rm a-1.txt"] {
        assert!(of("Bash", cmd).unclear.is_empty(), "{cmd}: {:?}", of("Bash", cmd));
    }
    // In quotes such a bracket is no pattern.
    for cmd in [r#"echo '{"files":["!src/test"]}' > pack.json && rm a.txt"#, r"sed 's/[\^$]//g' b.txt; rm a.txt", "grep \"['^]\" b.txt; rm a.txt", "echo a # it's ['!x']\nrm a.txt", "python - <<'EOF'\nif s in ['!', '.']: print(\"it's\")\nEOF\nrm a.txt", "cat > p.json <<EOF\n{\"files\": [\"!dist\"]}\nEOF\nrm a.txt", r"printf $'it\'s [\!a]\n'; rm a.txt", "grep x <<< \"['!a]\"; rm a.txt"] {
        assert!(of("Bash", cmd).unclear.is_empty(), "{cmd}: {:?}", of("Bash", cmd));
    }
    for cmd in [r"echo '[' && rm [\!a]*", r#"echo "it's" && rm ["!"a]*"#, "echo a # it's\nrm ['!'a]* # it's", r#"x="$(rm [\!a]*)""#, "cat <<X\nit's\nX\nrm [\\!a]* 'b'", "cat <<X\nrm [\\!a]*", "cat <<X; cat <<Y\n'\nX\n'\nY\nrm [\\!a]*", r"echo $'\'' && rm [\!a]* $'\''", r"echo \$'\' && rm [\!a]*", "bash <<'X'\nrm [\\!a]*\nX", "echo $((1<<2)); rm [\\!a]*"] {
        assert!(!of("Bash", cmd).unclear.is_empty(), "{cmd}: {:?}", of("Bash", cmd));
    }
    // `=rm` is where the program `rm` is.
    assert_eq!(of("Bash", "=rm keep.txt").targets.first().map(|t| t.path.clone()), Some(format!("{P}/keep.txt")));
    for (tool, cmd) in [("PowerShell", "Remove-Item ^keep.txt"), ("cmd", "del x~keep.txt")] {
        assert!(of(tool, cmd).unclear.is_empty(), "{cmd}");
    }
}

/// A filter that reads a file of its own prints names that were never listed.
#[test]
fn a_filter_with_a_file_of_its_own_hands_on_other_names() {
    for filter in ["sort - keep.txt | uniq -u", "sort keep.txt", "sort -r keep.txt", "sort -k 2 keep.txt", "sort -o keep.txt", "sort --files0-from=x", "sort < keep.txt", "head keep.txt", "head -n 5 keep.txt", "head -5 keep.txt", "tail -n +2 - keep.txt", "uniq keep.txt", "uniq -f 1 keep.txt", "grep x keep.txt", "grep -e x keep.txt", "grep -ve x keep.txt", "grep x - keep.txt", "grep -f keep.txt more.txt", "rg x keep.txt", "head -v", "tail --verbose", "head -c 20", "head -qc20", "head --bytes=9", "head -n 5 -c 9", "sort --debug", "sort -uo keep.txt", "sort -c", "uniq -c", "uniq -dc", "uniq --count", "uniq --group", "tail -f"] {
        let cmd = format!("ls *.jpg | {filter} | xargs rm");
        let p = of("Bash", &cmd);
        assert!(!p.unclear.is_empty(), "{cmd}: {p:?}");
        assert!(p.targets.iter().any(|t| t.path == format!("{P}/*.jpg")), "what was listed is saved all the same: {cmd}: {p:?}");
    }
    for filter in ["sort", "sort -", "sort -r", "sort -k 2", "sort -rk 2", "sort -k2 -t ,", "sort --key 2", "sort --key=2 -u", "sort -nr", "sort -hk 5", "sort --reverse", "sort --sort=time", "head -q", "head -qn 5", "uniq -du", "head", "head -5", "head -n 5", "head -n5", "head --lines 5", "tail -n +6", "tail +6", "uniq", "uniq -u", "uniq -f 1", "uniq -w 3 -d", "grep x", "grep -v x", "grep -e x", "grep -ve x", "grep -m 1 x", "grep x -", "grep -vf keep.txt", "grep --file keep.txt -v", "grep --regexp=x"] {
        let cmd = format!("ls *.jpg | {filter} | xargs rm");
        assert!(of("Bash", &cmd).unclear.is_empty(), "{cmd}: {:?}", of("Bash", &cmd));
    }
    for (cmd, open) in [("Get-ChildItem *.jpg | sort Length | select -First 3 | Remove-Item", false), ("Get-ChildItem *.jpg | sort -Property Name | Remove-Item", false)] {
        assert_eq!(!of("PowerShell", cmd).unclear.is_empty(), open, "{cmd}: {:?}", of("PowerShell", cmd));
    }
}

/// Of a list out of very many folders is said that it is not known.
#[test]
fn a_list_out_of_very_many_folders_is_not_known() {
    let of_many = |n: usize| of("Bash", &format!("ls {}| xargs rm", (0..n).map(|k| format!("d{k} ")).collect::<String>()));
    assert!(!of_many(200).unclear.is_empty());
    let few = of("Bash", "ls d1 | xargs rm");
    assert!(few.targets.iter().any(|t| t.opens) || !few.unclear.is_empty(), "{few:?}");
}

/// What a program writes again goes without a copy when a pattern names it. A backup is not that,
/// nor a list of exact versions. Neither is a question: it is everyday work in a project.
#[test]
fn a_pattern_for_backups_asks_for_a_copy() {
    for name in ["*.bak", "*.orig", "*.obj", "*.lock", "*.map", "models/*.obj", "**/*.bak"] {
        assert!(of("Bash", &format!("rm {name}")).quiet, "{name}");
        assert!(of("Bash", &format!("find . -name '{name}' -delete")).quiet, "{name}");
    }
    for name in ["*.log", "*.tmp", "*.pyc", "*.pyo", "*.rej", "*.swp", "*.o", "*.class", "*.pid", "*.tsbuildinfo", "dist/*.map", "node_modules/*.lock"] {
        assert!(!of("Bash", &format!("rm {name}")).quiet, "{name}");
    }
}

#[test]
fn names_match_parts() {
    assert!(part_matches("*.log", "Server.LOG"));
    assert!(part_matches("notes.txt", "Notes.txt"));
    assert!(part_matches("f?.txt", "f1.txt") && !part_matches("f?.txt", "f10.txt"));
    assert!(part_matches("caf?.txt", "Café.txt") && part_matches("übung*.txt", "Übung 1.txt"));
    let long = "Protokoll der Sitzung vom 14. November über die neuen Räume im Erdgeschoss, Teil";
    assert!(part_matches(&format!("{}*.txt", long.to_lowercase()), &format!("{long} 2.txt")));
    assert!(part_matches("[ab].txt", "[ab].txt"), "a pattern also matches the same name written out");
    assert!(!part_matches("*.log", "a.txt"));
    // What a class leaves out it leaves out as it is written: only small letters, only capitals.
    let takes = |written: Option<&str>, part: &str| ["README.md", "notes.md", "1.txt"].into_iter().filter(|n| part_matches_as(part, written, n)).collect::<Vec<_>>();
    assert_eq!(takes(Some("[!a-z]*"), "[!a-z]*"), ["README.md", "1.txt"]);
    assert_eq!(takes(Some("[^a-z]*"), "[^a-z]*"), ["README.md", "1.txt"]);
    assert_eq!(takes(Some("[!A-Z]*"), "[!a-z]*"), ["notes.md", "1.txt"]);
    assert_eq!(takes(None, "[!a-z]*").len(), 3);
    assert_eq!(takes(Some("[!a-z]*.md"), "[!a-z]*.md"), ["README.md"]);
    // `rm '[id]'*`, `del [id]*`: the brackets can be part of the name.
    let takes = |part: &str| ["[id].tsx", "i.tsx", "x.tsx", "[x].tsx"].into_iter().filter(|n| part_matches_as(part, Some(part), n)).collect::<Vec<_>>();
    assert_eq!(takes("[id]*"), ["[id].tsx", "i.tsx"]);
    assert_eq!(takes("[id].*"), ["[id].tsx", "i.tsx"]);
    assert_eq!(takes("[id].tsx"), ["[id].tsx", "i.tsx"]);
    // A letter with an accent is one sign, or as many as it has bytes: which, the shell's language says.
    for part in ["?.txt", "??.txt", "[!a-z].txt", "[!a-z][!a-z].txt", "*??.txt"] {
        assert!(part_matches(part, "\u{d1}.txt"), "{part}");
    }
    assert!(!part_matches("???.txt", "\u{f1}.txt") && !part_matches("[a-z][a-z].txt", "\u{f1}.txt"));
}

#[test]
fn numbers_sizes_and_places() {
    assert_eq!((thousands(0), thousands(999), thousands(1243), thousands(1_234_567)), ("0".into(), "999".into(), "1,243".into(), "1,234,567".into()));
    assert_eq!((size(1), size(512), size(4300), size(310 * 1024 * 1024), size(3 * 1024 * 1024 * 1024 / 2)), ("1 byte".into(), "512 bytes".into(), "4.2 KB".into(), "310 MB".into(), "1.5 GB".into()));
    assert_eq!(size(2048), "2 KB");
    assert_eq!((count_and_size(1243, 310 * 1024 * 1024), count_and_size(1, 12), count_and_size(0, 0)), ("1,243 files (310 MB)".into(), "1 file (12 bytes)".into(), "no files".into()));
    assert_eq!(place(&format!("{H}/documents/old"), r"C:\Users\me\Documents\old", H, Some(P)), "in Documents");
    assert_eq!(place(&format!("{P}/src"), r"C:\Users\me\code\shop\src", H, Some(P)), "in this project");
    assert_eq!(place(H, HOME, H, Some(P)), "in your home folder");
    assert_eq!(place(&format!("{H}/old-notes"), r"C:\Users\me\old-notes", H, Some(P)), "in your home folder");
    assert_eq!(place("d:/backup", r"D:\Backup", H, None), r"in D:\Backup");
    assert_eq!(place("d:/x. undo brings it back", r"D:\x. Undo brings it back", H, None), r#"in "D:\x. Undo brings it back""#);
    assert_eq!(place("", "", H, None), "in several places");
}

fn scope() -> Scope {
    Scope { files: 1243, bytes: 310 * 1024 * 1024, place: "in Documents".into(), saved: 1243, limit_entries: 20_000, limit_ms: 1000, limit_saved: 2000, ..Default::default() }
}

#[test]
fn what_the_question_says() {
    let s = scope();
    assert!(s.can_undo() && !s.asks());
    assert_eq!(s.line().unwrap(), "It deletes 1,243 files (310 MB) in Documents. AgentWarden saves them first, so Undo can put them back.");
    // Too big to save: it asks, and says it cannot undo this.
    let big = Scope { saved: 1240, lost: vec![Lost { why: Why::TooBig, files: 3, bytes: 90 << 20 }], ..scope() };
    assert!(!big.can_undo() && big.asks());
    assert_eq!(big.line().unwrap(), "It deletes 1,243 files (310 MB) in Documents, and AgentWarden cannot undo this: 3 files are larger than 20 MB. It saves the other 1,240 first.");
    let room = Scope { saved: 0, lost: vec![Lost { why: Why::SessionFull, files: 1243, bytes: 0 }, Lost { why: Why::Secret, files: 1, bytes: 10 }], ..scope() };
    assert_eq!(room.line().unwrap(), "It deletes 1,243 files (310 MB) in Documents, and AgentWarden cannot undo this: this session's copies would pass 500 MB and 1 file holds secrets, which are never copied.");
    // Counting stopped: the time limit and the entry cap are said.
    let many = Scope { files: 20_000, stopped: Some(Stop::Entries), saved: 2000, lost: vec![Lost { why: Why::TooMany, files: 18_000, bytes: 0 }], ..scope() };
    assert!(many.asks());
    assert_eq!(many.line().unwrap(), "It deletes at least 20,000 files (310 MB) in Documents, and AgentWarden cannot undo this: it saves at most 2,000 files for one command and it stopped counting after 20,000 files and folders. It saves the other 2,000 first.");
    let slow = Scope { files: 50, bytes: 5000, saved: 50, stopped: Some(Stop::Time), ..scope() };
    assert!(slow.asks());
    assert!(slow.line().unwrap().starts_with("It deletes at least 50 files (4.9 KB) in Documents, and AgentWarden cannot undo this: it stopped counting after 1 second."), "{:?}", slow.line());
    // Rebuilt folders are left out of the count.
    let built = Scope { files: 2, bytes: 100, place: "in this project".into(), saved: 2, rebuilt: vec!["node_modules".into()], ..scope() };
    assert_eq!(built.line().unwrap(), "It deletes 2 files (100 bytes) in this project (node_modules is left out: a command can rebuild it). AgentWarden saves them first, so Undo can put them back.");
    let only = Scope { files: 0, bytes: 0, saved: 0, rebuilt: vec!["node_modules".into(), "dist".into()], ..scope() };
    assert_eq!(only.line().unwrap(), "It deletes only folders a command can rebuild (node_modules and dist).");
    // An unclear target is said so.
    let unclear = Scope { files: 0, bytes: 0, saved: 0, unclear: vec!["rm -rf $BUILD_DIR".into()], ..scope() };
    assert!(!unclear.asks(), "an unclear target alone does not add a question");
    assert_eq!(unclear.line().unwrap(), "AgentWarden could not work out what this deletes: \"rm -rf $BUILD_DIR\" is only known when the command runs, so nothing of it is counted or saved.");
    let both = Scope { unclear: vec!["$X/a".into()], ..scope() };
    assert!(both.line().unwrap().ends_with("AgentWarden could not work out what else it deletes: \"$X/a\" is only known when the command runs, so nothing of it is counted or saved."));
    // A name that reads like a sentence of AgentWarden's stays a name.
    let told = Scope { rebuilt: vec!["x. It is all saved".into()], unclear: vec!["rm \"$X. It is all saved\"".into()], ..scope() }.line().unwrap();
    assert!(told.contains(r#" ("x. It is all saved" is left out: "#) && told.contains(r#"what else it deletes: "rm '$X. It is all saved'" is only known"#), "{told}");
    // Nothing there: nothing to say.
    assert_eq!(Scope { files: 0, bytes: 0, saved: 0, ..scope() }.line(), None);
    // Copies turned off: said, but no question of its own.
    let off = Scope { copies_off: true, saved: 0, ..scope() };
    assert!(!off.can_undo() && !off.asks());
    assert!(off.line().unwrap().contains("AgentWarden cannot undo this: copies are turned off in Guard mode's settings."));
    // Git: what changed since the session started is saved; older work cannot be.
    let git = Scope { git: true, files: 3, bytes: 40 * 1024, place: "in this project".into(), saved: 3, ..scope() };
    assert_eq!(git.line().unwrap(), "It throws away work git has not committed. 3 files (40 KB) changed since this session started in this project: AgentWarden saves them first, so Undo can put them back. Changes from before this session that were never committed cannot be saved.");
    let calm = Scope { git: true, files: 0, bytes: 0, saved: 0, ..scope() };
    assert_eq!(calm.line().unwrap(), "It throws away work git has not committed. No file here changed since this session started; changes from before it that were never committed cannot be saved.");
    let huge = Scope { git: true, stopped: Some(Stop::Entries), ..scope() };
    assert!(!huge.asks(), "a big repository does not ask about every checkout");
    // A folder that could not be looked into: what is in it comes on top.
    let closed = |n| vec![Lost { why: Why::Closed, files: n, bytes: 0 }];
    let some = Scope { files: 2, bytes: 100, saved: 2, lost: closed(1), ..scope() };
    assert!(some.asks() && !some.can_undo());
    assert_eq!(some.line().unwrap(), "It deletes at least 2 files (100 bytes) in Documents, and AgentWarden cannot undo this: 1 folder could not be looked into. It saves the other 2 first.");
    let none = Scope { files: 0, bytes: 0, saved: 0, lost: closed(3), ..scope() };
    assert_eq!(none.line().unwrap(), "It deletes files in Documents, and AgentWarden cannot undo this: 3 folders could not be looked into.");
    let git = Scope { git: true, files: 0, bytes: 0, saved: 0, lost: closed(1), place: "in this project".into(), ..scope() };
    assert_eq!(git.line().unwrap(), "It throws away work git has not committed. No file that AgentWarden could see changed since this session started in this project, and AgentWarden cannot undo this: 1 folder could not be looked into. Changes from before this session that were never committed cannot be saved either.");
}

/// (That zsh does the same: `no_shell_takes_more_than_is_counted`, on a Mac.)
#[cfg(target_os = "macos")]
#[test]
fn an_accented_letter_is_the_same_in_both_forms() {
    for (part, name) in [("\u{fc}bung*.txt", "U\u{308}bung 1.txt"), ("u\u{308}bung*.txt", "\u{dc}bung 1.txt"), ("caf?.txt", "cafe\u{301}.txt"), ("caf\u{e9}.txt", "Cafe\u{301}.txt"), ("[\u{e4}\u{f6}]*", "a\u{308}pfel"), ("cafe*.txt", "cafe\u{301}.txt")] {
        assert!(part_matches(part, name), "{part} {name}");
    }
    for (part, name) in [("cafe*.txt", "caf\u{e9}.txt"), ("caf\u{e9}.txt", "cafe.txt"), ("ubung?1.txt", "U\u{308}bung 1.txt")] {
        assert!(!part_matches(part, name), "{part} {name}");
    }
}

#[test]
fn a_yes_covers_only_the_same_delete() {
    let a = Scope::key(&of("Bash", "rm -rf ~/Documents/old"));
    assert_eq!(a, Scope::key(&of("PowerShell", "Remove-Item -Recurse $env:USERPROFILE\\Documents\\old")));
    assert_ne!(a, Scope::key(&of("Bash", "rm -rf ~/Documents/new")));
    assert_ne!(a, Scope::key(&of("Bash", "rm ~/Documents/old")));
    assert!(a.starts_with("unsaved:") && a.len() == "unsaved:".len() + 16);
}

#[test]
fn many_targets_are_capped_and_said() {
    let cmd = format!("rm {}", (0..MAX_TARGETS + 40).map(|i| format!("f{i}.txt")).collect::<Vec<_>>().join(" "));
    let p = of("Bash", &cmd);
    assert_eq!(p.targets.len(), MAX_TARGETS);
    assert_eq!(p.unclear, vec!["and more files than AgentWarden looks up for one command".to_string()]);
}

fn has_target(p: &Plan, path: &str) -> bool {
    p.targets.iter().any(|t| t.path == path)
}

#[test]
fn a_folder_change_that_can_fail_counts_both_folders() {
    // `;`, `||` and a new line run the delete also when the change of folder failed: then it
    // runs where the command started. Both are counted, as the most it can hit.
    for (sh, cmd) in [
        ("Bash", "cd nowhere; rm -rf *"),
        ("Bash", "cd nowhere 2>/dev/null; rm -rf *"),
        ("Bash", "cd x || rm -rf *"),
        ("Bash", "cd keep.txt\nrm -rf *"),
        ("PowerShell", "Set-Location nowhere; Remove-Item * -Recurse"),
        ("PowerShell", "sl nowhere; ri * -Recurse"),
    ] {
        let p = of(sh, cmd);
        assert!(has_target(&p, &format!("{P}/*")), "{sh}: {cmd}: {p:?}");
        assert!(p.targets.iter().all(|t| t.at_most), "{sh}: {cmd}: {p:?}");
    }
    let p = of("Bash", "cd nowhere; rm -rf *");
    assert!(has_target(&p, &format!("{P}/nowhere/*")), "{p:?}");
    // `&&`: the delete runs only once the folder was changed.
    let p = of("Bash", "cd sub && rm -rf out");
    assert_eq!(paths(&p), vec![(format!("{P}/sub/out").as_str(), true)]);
    assert!(!p.targets[0].at_most);
    // ... until a `;` that runs the next command anyway.
    let p = of("Bash", "cd sub && rm a; rm -rf b");
    assert!(has_target(&p, &format!("{P}/sub/a")) && !has_target(&p, &format!("{P}/a")), "{p:?}");
    assert!(has_target(&p, &format!("{P}/sub/b")) && has_target(&p, &format!("{P}/b")), "{p:?}");
    // `cd -` goes to a folder only known when the command runs.
    let p = of("Bash", "cd -; rm -rf *");
    assert!(has_target(&p, &format!("{P}/*")) && !p.unclear.is_empty(), "{p:?}");
    assert!(!has_target(&p, &format!("{P}/-/*")), "{p:?}");
    // The fixed rules see the delete in the project folder as well.
    let a = Action { app: "claude-code".into(), session: "s".into(), cwd: Some(PROJECT.into()), tool: "Bash".into(), kind: ActionKind::Shell { command: "cd nowhere; rm -rf *".into() } };
    let f = crate::guard::inspect(&a, &GuardConfig::default(), &ctx());
    assert!(f.hits.iter().any(|h| h.what == "delete the whole project folder"), "{:?}", f.hits);
}

#[test]
fn push_location_and_pop_location_change_the_folder() {
    let p = of("PowerShell", "Push-Location 'C:\\Users\\me\\Documents'; Remove-Item * -Recurse; Pop-Location; Remove-Item old.txt");
    assert!(has_target(&p, &format!("{H}/documents/*")), "{p:?}");
    assert!(has_target(&p, &format!("{P}/old.txt")) && !has_target(&p, &format!("{H}/documents/old.txt")), "{p:?}");
    let p = of("Bash", "pushd /c/Users/me/Documents && rm -rf old && popd");
    assert_eq!(paths(&p), vec![(format!("{H}/documents/old").as_str(), true)]);
}

#[test]
fn cmd_cd_with_a_drive_switch() {
    let p = of("PowerShell", "cmd /c \"cd /d C:\\Users\\me\\code\\shop & rmdir /s /q media\"");
    assert_eq!(paths(&p), vec![(format!("{P}/media").as_str(), true)]);
    let p = of("cmd", "cd /d C:\\Users\\me\\code\\shop\\media && del /q *");
    assert_eq!(paths(&p), vec![(format!("{P}/media/*").as_str(), false)]);
    assert!(!p.targets.iter().any(|t| t.path.starts_with("d:")), "{p:?}");
}

#[test]
fn every_short_form_of_recurse_and_splatting() {
    for cmd in ["ri media -r -fo", "Remove-Item media -Re -Fo", "Remove-Item media -Rec", "Remove-Item media -Recurse:$true", "rm media -r"] {
        assert_eq!(paths(&of("PowerShell", cmd)), vec![(format!("{P}/media").as_str(), true)], "{cmd}");
    }
    // `-r` is not a short form of anything else on Remove-Item; `-ReadOnly` is not a parameter of it.
    let p = of("PowerShell", "$p=@{Recurse=$true}; Remove-Item media @p");
    assert!(!p.unclear.is_empty(), "splatting is only known when the command runs: {p:?}");
    let p = of("PowerShell", "Remove-Item @('media','keep.txt') -Recurse");
    assert!(!p.unclear.is_empty() || (has_target(&p, &format!("{P}/media")) && has_target(&p, &format!("{P}/keep.txt"))), "{p:?}");
}

#[test]
fn words_bash_or_powershell_expand_are_expanded_or_unclear() {
    // A brace range is expanded the way Bash does.
    assert_eq!(paths(&of("Bash", "rm -rf me{d..d}ia")), vec![(format!("{P}/media").as_str(), true)]);
    assert_eq!(paths(&of("Bash", "rm f{1..3}.txt")), vec![(format!("{P}/f1.txt").as_str(), false), (format!("{P}/f2.txt").as_str(), false), (format!("{P}/f3.txt").as_str(), false)]);
    assert_eq!(paths(&of("Bash", "rm f{a..c}")), vec![(format!("{P}/fa").as_str(), false), (format!("{P}/fb").as_str(), false), (format!("{P}/fc").as_str(), false)]);
    // `~+` is the current folder, `~-` the one before it (only known when the command runs).
    assert_eq!(paths(&of("Bash", "rm -rf ~+/media")), vec![(format!("{P}/media").as_str(), true)]);
    let p = of("Bash", "rm -rf ~-/media");
    assert!(p.targets.is_empty() && !p.unclear.is_empty(), "{p:?}");
    // A PowerShell comma list names each.
    let p = of("PowerShell", "Remove-Item -Path media,keep.txt -Recurse");
    assert_eq!(paths(&p), vec![(format!("{P}/media").as_str(), true), (format!("{P}/keep.txt").as_str(), true)]);
    // A word left with braces in it is not a name on disk.
    let p = of("Bash", "rm -rf x{1..100000}");
    assert!(p.targets.is_empty() && !p.unclear.is_empty(), "{p:?}");
}

#[test]
fn can_undo_is_false_whenever_something_is_not_saved() {
    let s = scope();
    assert!(s.can_undo());
    let unclear = Scope { unclear: vec!["$x".into()], ..scope() };
    assert!(!unclear.can_undo() && !unclear.line().unwrap().contains("put them back"), "what could not be worked out is not saved: {:?}", unclear.line());
    assert!(!Scope { files: 0, saved: 0, ..scope() }.can_undo(), "where nothing was found nothing is promised");
    assert!(!Scope { git: true, ..scope() }.can_undo(), "work from before the session cannot be saved");
    // But for a file that is named: it is copied as it is now.
    let named = Scope { git: true, named: true, files: 1, bytes: 512, saved: 1, place: "in this project".into(), ..scope() };
    assert!(named.can_undo() && !named.asks());
    assert_eq!(named.line().unwrap(), "It throws away what git has not committed in 1 file (512 bytes) in this project. AgentWarden saves them first, so Undo can put them back.");
}

#[test]
fn rebuilt_names_outside_a_project_are_only_ones_nobody_keeps_settings_in() {
    assert!(rebuilt_folder("node_modules", false) && rebuilt_folder("__pycache__", false));
    assert!(!rebuilt_folder(".gradle", false), "~/.gradle holds gradle.properties with signing passwords");
    assert!(rebuilt_folder(".gradle", true), "a project's .gradle is rebuilt");
}

#[test]
fn a_link_that_a_delete_may_go_through_is_said() {
    let s = Scope { files: 0, bytes: 0, saved: 0, place: "in this project".into(), links: 1, lost: vec![Lost { why: Why::Link, files: 1, bytes: 0 }], behind: vec!["in your home folder".into()], ..scope() };
    let line = s.line().unwrap();
    assert!(!line.contains("0 bytes") && !line.contains("1 file"), "{line}");
    assert!(line.contains("1 link in this project") && line.contains("What lies behind it (in your home folder) may be deleted too; it is not counted or saved."), "{line}");
    assert!(s.asks() && !s.can_undo());
}

#[test]
fn a_name_in_lower_case_is_known_to_be_that_name() {
    // On Linux `reports/q1.txt` is not `Reports/Q1.txt`: only an unknown case may match either.
    let named = |c: &str| {
        let a = Action { cwd: Some("/home/me/shop".into()), tool: "Bash".into(), kind: ActionKind::Shell { command: c.into() }, ..Default::default() };
        plan(&a, &GuardConfig::default(), &ctx()).targets.iter().map(|t| t.named.clone()).collect::<Vec<_>>()
    };
    assert_eq!(named("rm reports/q1.txt"), ["/home/me/shop/reports/q1.txt"]);
    assert_eq!(named("rm Reports/q1.txt"), ["/home/me/shop/Reports/q1.txt"]);
    assert_eq!(named("cd sub && rm q1.txt"), [""], "after a cd the case is not known");
}

#[test]
fn a_name_can_only_be_trusted_when_the_deletes_come_first() {
    for c in ["rm a.js", "cd web && rm -f a.js b.js && npm test", "rm a.js; git add -A; git commit -m x", "Remove-Item a.js; npm test", "git restore a.js", "cd web && git checkout -- a.js && rm b.js && npm test"] {
        assert!(deletes_first("Bash", c), "{c}");
    }
    for c in ["mv shop.db old.log && rm old.log", "node x.js; rm a.js", "rm a.js && cp b c && rm c", "npm test", "git mv a b; rm b", "find . -name x -delete",
        // Another repository, another branch, another moment.
        "GIT_WORK_TREE=../x git restore a.js", "export GIT_DIR=/x/.git; git restore a.js", "env GIT_DIR=/x/.git git checkout -- a.js", "git -C ../x restore a.js", "git -c core.worktree=../x restore a.js", "git checkout main; rm a.js", "git add a.js; git restore a.js"] {
        assert!(!deletes_first("Bash", c), "{c}");
    }
}
