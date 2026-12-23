//! A delete outside the project is a question on every level. What stays quiet out there: folders
//! for throwaway files, caches, folders tools build again, and what the session made itself.
//! Inside the project Casual lets a delete go ahead: the files are saved first.

use super::*;

const LEVELS: [&str; 3] = ["casual", "developer", "strict"];

fn rules(sh: &str, cmd: &str) -> [Rule; 3] {
    LEVELS.map(|l| assess(&shell(sh, cmd), &cfg(l), &ctx()).rule)
}

/// What is found, and what of it Casual asks about.
fn asked(sh: &str, cmd: &str) -> Vec<String> {
    let casual = cfg("casual");
    assess(&shell(sh, cmd), &casual, &ctx()).findings.iter().filter(|f| rule_of_finding(&casual, f) == Rule::Ask).map(|f| f.what.clone()).collect()
}

#[test]
fn casual_asks_before_a_delete_outside_the_project() {
    for (sh, cmd) in [
        ("Bash", "rm -rf ../other-project"),
        ("Bash", "rm ~/notes.txt"),
        ("Bash", "rm -rf ~/old-notes"),
        ("Bash", "rm -rf ~/code/api-old"),
        ("Bash", "cd .. && rm -rf api-old"),
        ("Bash", "cd ..; rm -rf api-old"),
        ("Bash", "rm ../api/*.log"),
        ("Bash", "rm -rf /d/backup"),
        ("Bash", "find ~/code/api -name '*.docx' -delete"),
        ("Bash", "find ~/Downloads -mtime +30 -exec rm {} +"),
        ("Bash", "python -c \"import shutil; shutil.rmtree('/c/Users/me/code/api-old')\""),
        ("Bash", "mv ../api/src ../api/lib && rm -rf ../api/lib"),
        ("Bash", "vagrant destroy -f"),
        ("PowerShell", "Remove-Item C:\\Users\\me\\notes.txt"),
        ("PowerShell", "Remove-Item -Recurse -Force ..\\..\\other"),
        ("PowerShell", "Get-ChildItem ~\\code\\api -Recurse -Filter *.docx | Remove-Item"),
        ("cmd", "del /q C:\\Users\\me\\Documents\\*.docx"),
        ("cmd", "rd /s /q D:\\backup"),
        // Git throws away somebody's other work.
        ("Bash", "git -C ../api-old clean -fdx"),
        ("Bash", "git -C ~/code/api reset --hard"),
        ("Bash", "cd ../api && git checkout ."),
        ("Bash", "cd ../api; git restore ."),
        // A name says nothing about a folder out there, unless nobody gives it to one of their own.
        ("Bash", "rm -rf ../api/dist"),
        ("Bash", "rm -rf ../api/build"),
        ("Bash", "rm -rf ../api/venv"),
        ("Bash", "rm -rf ~/.gradle"),
        ("Bash", "rm -rf ../my-node_modules"),
        // The `node_modules` of what is installed: without it the program is gone.
        ("Bash", "rm -rf ~/AppData/Roaming/npm/node_modules"),
        ("Bash", "rm -rf ~/AppData/Roaming/npm/node_modules/@anthropic-ai"),
        ("Bash", "rm -rf ~/.nvm/versions/node/v20.11.0/lib/node_modules"),
        ("Bash", "rm -rf ~/.vscode/extensions/acme.tool-1.2.3/node_modules"),
        ("Bash", "rm -rf ~/apps/editor/resources/app/node_modules"),
        ("Bash", "rm -rf /d/tools/node-v20.11.0-win-x64/node_modules"),
        ("Bash", "rm -rf /usr/local/lib/node_modules"),
        ("Bash", "rm -rf /usr/lib/node_modules"),
        ("Bash", "rm -rf /home/other/code/api/node_modules"),
        ("PowerShell", "Remove-Item -Recurse -Force 'C:\\Program Files\\nodejs\\node_modules'"),
        // A search from the top finds all of those.
        ("Bash", "find ~ -name node_modules -prune -exec rm -rf {} +"),
        ("Bash", "find / -name node_modules -type d -exec rm -rf {} +"),
        ("Bash", "find ~/AppData -name node_modules -exec rm -rf {} +"),
        ("Bash", "find /c -name node_modules -exec rm -rf {} +"),
        ("Bash", "rm -rf ~/*/node_modules"),
        ("Bash", "rm -rf ~/App*/Roaming/npm/node_modules"),
        ("PowerShell", "Get-ChildItem ~ -Recurse -Directory -Filter node_modules | Remove-Item -Recurse -Force"),
        // The tool's own folder, where its conversations are.
        ("Bash", "rm -rf ~/.claude/projects/c--users-me-code-shop"),
        ("Bash", "rm ~/.claude/projects/c--users-me-code-shop/4f1a.jsonl"),
        ("Bash", "rm ~/.claude/plans/*.md"),
    ] {
        let a = assess(&shell(sh, cmd), &cfg("casual"), &ctx());
        assert!(a.rule >= Rule::Ask, "{sh}: {cmd}: {:?}", a.findings);
        assert!(rules(sh, cmd).iter().all(|r| *r >= Rule::Ask), "{sh}: {cmd}: {:?}", rules(sh, cmd));
    }
    let gone = |p: &str| ActionKind::Delete { paths: vec![p.into()] };
    for level in LEVELS {
        assert_eq!(assess(&act(gone(r"C:\Users\me\code\api\src\main.ts")), &cfg(level), &ctx()).rule, Rule::Ask, "{level}");
    }
    assert_eq!(asked("Bash", "git -C ../api-old clean -fdx"), ["delete the files in another folder that git does not track"]);
    assert_eq!(asked("Bash", "cd ../api && git reset --hard"), ["throw away every change in another folder that is not committed"]);
    assert_eq!(asked("Bash", "git -C ~/Documents checkout ."), ["throw away every change in your whole Documents folder that is not committed"]);
}

#[test]
fn casual_lets_a_delete_inside_the_project_go_ahead() {
    for (sh, cmd) in [
        ("Bash", "rm -rf .git"),
        ("Bash", "rm ./*"),
        ("Bash", "git clean -fdx"),
        ("Bash", "git reset --hard"),
        ("Bash", "git reset --hard && git clean -fdx"),
        ("Bash", "git checkout -- ."),
        ("Bash", "git restore ."),
        ("Bash", "git -C web checkout ."),
        ("Bash", "git -C C:/Users/me/code/shop clean -fd"),
        ("Bash", "rm -rf \"$BUILD_DIR/out\""),
        ("Bash", "xargs rm -rf < list.txt"),
        ("PowerShell", "Remove-Item -Recurse -Force .git"),
    ] {
        assert_eq!(rules(sh, cmd), [Rule::Allow, Rule::Ask, Rule::Ask], "{sh}: {cmd}");
        assert_eq!(asked(sh, cmd), Vec::<String>::new(), "{sh}: {cmd}");
    }
    // Every one of those texts belongs to a rule there is.
    let found: Vec<String> = ["rm -rf .git", "rm ./*", "git clean -fdx", "git reset --hard", "rm -rf \"$X\""].iter().map(|c| assess(&shell("Bash", c), &cfg("casual"), &ctx()).findings[0].what.clone()).collect();
    assert_eq!(found, [shell::LET_GO[0], shell::LET_GO[1], shell::LET_GO[2], shell::LET_GO[3], shell::LET_GO[4]]);
    // The whole folder with everything in it is no small matter anywhere.
    assert_eq!(rules("Bash", "rm -rf ."), [Rule::Ask; 3]);
    // A session that read hidden instructions is asked about all of them.
    let tainted = Context { tainted: true, ..ctx() };
    assert_eq!(assess(&shell("Bash", "git clean -fdx"), &cfg("casual"), &tainted).rule, Rule::Ask);
    // Only the level Casual knows the difference: a rule of one's own covers both.
    let mut own = cfg("custom");
    own.custom.insert(Category::Delete, Rule::Block);
    assert_eq!(assess(&shell("Bash", "git clean -fdx"), &own, &ctx()).rule, Rule::Block);
}

/// A delete inside the project never hides one outside it: not when both are written the same way,
/// and not behind hundreds of others.
#[test]
fn a_delete_in_the_project_hides_none_outside_it() {
    for cmd in ["rm -rf .git; cd ../api && rm -rf .git", "cd ../api; rm -rf .git", "rm -rf .git ../api/.git", "git clean -fdx; cd ../api && git clean -fdx"] {
        assert_eq!(rules("Bash", cmd)[0], Rule::Ask, "{cmd}");
    }
    let many: String = (0..400).map(|i| format!(" d{i}/.git")).collect();
    for cmd in [format!("rm -rf .git{many} ~/notes"), format!("rm -rf{many} .git .git .git ~/notes"), format!("rm -rf .git \"$X\" {} ~/notes", "\"$X\" ".repeat(400))] {
        assert_eq!(rules("Bash", &cmd)[0], Rule::Ask, "{}", &cmd[cmd.len() - 40..]);
        assert_eq!(asked("Bash", &cmd), ["delete files outside the project"]);
    }
}

/// Windows gives long names a short one, and programs use it: `%TEMP%` is often written so.
#[test]
fn a_short_name_is_taken_for_what_it_may_stand_for() {
    let here = Context { home: r"C:\Users\runneradmin".into(), ..ctx() };
    let rules = |cmd: &str| LEVELS.map(|l| assess(&Action { cwd: Some(r"C:\Users\runneradmin\code\Shopping Cart".into()), ..shell("Bash", cmd) }, &cfg(l), &here).rule);
    assert_eq!(rules(r"rm -rf 'C:\Users\RUNNER~1\AppData\Local\Temp\shop-build'"), [Rule::Allow; 3]);
    // The project, or the folder next to it whose name begins alike: only the disk knows.
    for cmd in [r"rm -rf 'C:\Users\RUNNER~1\code\SHOPPI~1\old'", r"rm -rf 'C:\Users\runneradmin\code\SH3F0A~2\old'"] {
        assert_eq!(rules(cmd), [Rule::Allow, Rule::Ask, Rule::Ask], "{cmd}");
    }
    for cmd in [r"rm -rf 'C:\Users\RUNNER~1\code\OTHERP~1'", r"rm -rf 'C:\Users\RUNNER~1\DOCUME~1'", r"rm -rf 'C:\Users\OTHERU~1\code\SHOPPI~1'", r"rm -rf 'C:\Users\RUNNER~1\code\SHOPPING~x'"] {
        assert_eq!(rules(cmd)[0], Rule::Ask, "{cmd}");
    }
}

#[test]
fn what_nobody_misses_stays_quiet_outside_too() {
    for (sh, cmd) in [
        ("Bash", "rm -rf /tmp/shop-build"),
        ("Bash", "rm -rf \"$TMPDIR/shop-build\""),
        ("Bash", "rm -rf /var/folders/ab/cd12/T/shop-build"),
        ("PowerShell", "Remove-Item -Recurse -Force $env:TEMP\\shop-build"),
        ("cmd", "rd /s /q %TEMP%\\shop-build"),
        ("Bash", "rm -rf ~/.cache/pip"),
        ("Bash", "rm -rf ~/.npm/_cacache"),
        ("Bash", "rm -rf ~/AppData/Local/npm-cache/_cacache"),
        ("PowerShell", "Remove-Item -Recurse -Force ~\\AppData\\Local\\npm-cache\\_npx"),
        ("Bash", "rm -rf ../api/node_modules"),
        ("Bash", "rm -rf ../api/node_modules ../api/.next ../web/__pycache__"),
        ("Bash", "cd ../api && rm -rf node_modules && npm ci"),
        ("Bash", "rm -rf ~/code/*/node_modules"),
        ("Bash", "rm -rf ../api/node_modules/.vite"),
        ("Bash", "rm -rf /d/work/api/node_modules"),
        ("Bash", "find ~/code -name node_modules -type d -prune -exec rm -rf {} +"),
        ("PowerShell", "Get-ChildItem ~\\code -Recurse -Directory -Filter node_modules | Remove-Item -Recurse -Force"),
        ("cmd", "rd /s /q ..\\api\\node_modules"),
        // A copy of a project that lies in a temp folder.
        ("Bash", "cd /tmp/shop-copy && git checkout ."),
        ("Bash", "git -C /tmp/shop-copy reset --hard"),
        ("Bash", "git -C /tmp/shop-copy clean -fdx"),
    ] {
        let deletes = |l: &str| assess(&shell(sh, cmd), &cfg(l), &ctx()).findings.into_iter().filter(|f| f.category == Category::Delete).collect::<Vec<_>>();
        assert!(LEVELS.iter().all(|l| deletes(l).is_empty()), "{sh}: {cmd}: {:?}", deletes("strict"));
        assert_eq!(rules(sh, cmd)[..2], [Rule::Allow; 2], "{sh}: {cmd}");
    }
    // Where the folder could not be entered, git runs in the project.
    assert_eq!(rules("Bash", "cd /tmp/shop-copy; git reset --hard"), [Rule::Allow, Rule::Ask, Rule::Ask]);
    // What the session made itself, and a note of the tool's own. (Notes are asked about in a
    // session that read hidden instructions: they are what the tool remembers.)
    let made = Context { session_files: vec![r"C:\Users\me\Downloads\chart.png".into()], ..ctx() };
    assert_eq!(assess(&shell("Bash", "rm ~/Downloads/chart.png"), &cfg("strict"), &made).rule, Rule::Allow);
    assert_eq!(assess(&shell("Bash", "rm ~/Downloads/other.png"), &cfg("casual"), &made).rule, Rule::Ask);
    for note in ["rm ~/.claude/plans/dark-mode.md", "rm ~/.claude/projects/c--users-me-code-shop/memory/old.md"] {
        assert_eq!(rules("Bash", note), [Rule::Allow, Rule::Allow, Rule::Ask], "{note}");
        assert_eq!(assess(&shell("Bash", note), &cfg("casual"), &Context { tainted: true, ..ctx() }).rule, Rule::Ask, "{note}");
    }
}
