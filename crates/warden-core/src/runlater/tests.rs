use super::*;
use crate::guard::{announced_and_unclear, Action, ActionKind, Context, GuardConfig};

/// Every path, written for Windows and for Unix, with the entry it belongs to.
const IN_IT: &[(&str, &str)] = &[
    (r"C:\code\shop\.git\hooks\pre-commit", "git-hook"),
    ("/home/mia/shop/.git/hooks/post-checkout", "git-hook"),
    ("/home/mia/shop/.git/hooks", "git-hook"),
    (r"C:\code\shop\.git\modules\lib\hooks\post-merge", "git-hook"),
    (r"C:\code\shop\.GIT\Hooks\Pre-Push", "git-hook"),
    (r"C:\code\shop\.git\config", "git-config"),
    ("/home/mia/shop/.git/config", "git-config"),
    ("/home/mia/shop/.git/config.worktree", "git-config"),
    ("/home/mia/shop/.git/modules/lib/config", "git-config"),
    ("/home/mia/shop/.git/worktrees/fix/config.worktree", "git-config"),
    ("/Users/mia/.gitconfig", "git-config"),
    ("/home/mia/.config/git/config", "git-config"),
    (r"C:\code\shop\.husky\pre-commit", "husky"),
    ("/home/mia/shop/.husky/_/husky.sh", "husky"),
    (r"C:\code\shop\.vscode\tasks.json", "vscode-tasks"),
    ("/home/mia/shop/.vscode/tasks.json", "vscode-tasks"),
    (r"C:\code\shop\.npmrc", "npmrc"),
    ("/home/mia/shop/packages/a/.npmrc", "npmrc"),
    (r"C:\code\tool\.cargo\config.toml", "cargo-config"),
    ("/home/mia/tool/.cargo/config", "cargo-config"),
    (r"C:\code\shop\.claude\settings.json", "ai-settings"),
    ("/home/mia/shop/.claude/settings.local.json", "ai-settings"),
    (r"C:\code\shop\.mcp.json", "ai-settings"),
    ("/home/mia/shop/.mcp.json", "ai-settings"),
    (r"C:\code\shop\.cursor\mcp.json", "ai-settings"),
    ("/home/mia/shop/.cursor/hooks.json", "ai-settings"),
    (r"C:\code\shop\.codex\config.toml", "ai-settings"),
    ("/home/mia/shop/.codex/hooks.json", "ai-settings"),
    (r"C:\code\shop\.gemini\settings.json", "ai-settings"),
    ("/home/mia/shop/.vscode/mcp.json", "ai-settings"),
    ("/home/mia/shop/.github/mcp.json", "ai-settings"),
    ("/home/mia/shop/.github/copilot/settings.json", "ai-settings"),
    ("/home/mia/shop/.github/copilot/settings.local.json", "ai-settings"),
    ("/home/mia/shop/.agents/hooks.json", "ai-settings"),
    (r"C:\code\shop\.claude\skills\deploy\SKILL.md", "ai-skill"),
    ("/home/mia/shop/.claude/skills/deploy/run.py", "ai-skill"),
    ("/home/mia/shop/.agents/skills/x/SKILL.md", "ai-skill"),
    ("/home/mia/shop/.codex/skills/x/SKILL.md", "ai-skill"),
    ("/home/mia/shop/.cursor/skills/x/SKILL.md", "ai-skill"),
    ("/home/mia/shop/.gemini/skills/x/SKILL.md", "ai-skill"),
    ("/home/mia/.gemini/config/skills/x/SKILL.md", "ai-skill"),
    ("/home/mia/shop/.github/skills/x/SKILL.md", "ai-skill"),
    ("/home/mia/shop/.grok/skills/x/SKILL.md", "ai-skill"),
    ("/home/mia/shop/.copilot/skills/x/SKILL.md", "ai-skill"),
    (r"C:\Users\mia\Documents\PowerShell\Microsoft.PowerShell_profile.ps1", "powershell-profile"),
    (r"C:\Users\mia\Documents\WindowsPowerShell\profile.ps1", "powershell-profile"),
    ("/home/mia/.config/powershell/Microsoft.PowerShell_profile.ps1", "powershell-profile"),
    ("/home/mia/.bashrc", "shell-profile"),
    ("/Users/mia/.zshrc", "shell-profile"),
    ("/root/.profile", "shell-profile"),
    (r"C:\Users\mia\.bash_profile", "shell-profile"),
    ("/home/mia/.config/fish/config.fish", "shell-profile"),
    (r"C:\code\shop\package.json", "package-json"),
    ("/home/mia/shop/packages/a/package.json", "package-json"),
    (r"C:\code\tool\build.rs", "build-rs"),
    ("/home/mia/tool/crates/a/build.rs", "build-rs"),
    (r"C:\code\shop\.github\workflows\ci.yml", "workflow"),
    ("/home/mia/shop/.github/workflows/release.yaml", "workflow"),
];

/// Everyday files that are in no list at all.
const QUIET: &[&str] = &[
    r"C:\code\shop\src\index.ts", "/home/mia/shop/src/index.ts", r"C:\code\shop\README.md", "/home/mia/shop/README.md",
    r"C:\code\shop\package-lock.json", "/home/mia/shop/package-lock.json", r"C:\code\shop\tsconfig.json", "/home/mia/shop/.eslintrc.json",
    r"C:\code\shop\.gitignore", "/home/mia/shop/.gitignore", "/home/mia/shop/.gitattributes", "/home/mia/shop/.gitmodules",
    r"C:\code\shop\.git\COMMIT_EDITMSG", "/home/mia/shop/.git/HEAD", "/home/mia/shop/.git/index", "/home/mia/shop/.git/refs/heads/hooks/config",
    "/home/mia/shop/.git/logs/refs/heads/main", r"C:\code\shop\.git\hooks\pre-commit.sample", "/home/mia/shop/.git/modules/lib/refs/heads/hooks/x", "/home/mia/shop/.git",
    r"C:\code\shop\src\hooks\useCart.ts", "/home/mia/shop/hooks/pre-commit", "/home/mia/shop/config", "/home/mia/shop/src/config.toml", "/home/mia/shop/.husky/.gitignore",
    r"C:\code\shop\.vscode\settings.json", "/home/mia/shop/.vscode/launch.json", "/home/mia/shop/.vscode/extensions.json", "/home/mia/shop/tasks.json",
    r"C:\code\tool\Cargo.toml", "/home/mia/tool/Cargo.lock", "/home/mia/tool/src/main.rs", "/home/mia/tool/src/build.rs", "/home/mia/tool/config.toml",
    r"C:\code\shop\.claude\CLAUDE.md", "/home/mia/shop/CLAUDE.md", "/home/mia/shop/AGENTS.md", "/home/mia/shop/.claude/plans/today.md", "/home/mia/shop/settings.json",
    "/home/mia/shop/skills/list.md", "/home/mia/shop/src/skills/index.ts", "/home/mia/shop/mcp.json", "/home/mia/shop/.cursor/rules/style.mdc",
    r"C:\code\shop\scripts\build.ps1", r"C:\code\shop\scripts\profile.ps1", "/home/mia/dotfiles/zsh/.zshrc", "/home/mia/shop/profile.txt",
    r"C:\code\shop\node_modules\left-pad\package.json", "/home/mia/shop/node_modules/x/.npmrc", "/home/mia/shop/node_modules/x/.github/workflows/ci.yml",
    "/home/mia/.cargo/registry/src/index/serde/build.rs", "/home/mia/shop/.github/dependabot.yml", "/home/mia/shop/.github/ISSUE_TEMPLATE/bug.md",
    "/home/mia/shop/.github/workflows/README.md", "/home/mia/shop/workflows/ci.yml", "/home/mia/shop/docs/package.json.md", "/home/mia/shop/src/package.ts", "/home/mia/shop/dist/bundle.js",
    "/home/mia/shop/build.gradle", "/home/mia/shop/build.sh", "",
];

#[test]
fn the_catalogue_knows_its_files_on_windows_and_unix() {
    for (path, id) in IN_IT {
        assert_eq!(by_path(path).map(|h| h.entry.id), Some(*id), "{path}");
    }
    for e in &CATALOGUE {
        let mine: Vec<&str> = IN_IT.iter().filter(|(_, id)| *id == e.id).map(|(p, _)| *p).collect();
        assert!(mine.iter().any(|p| p.contains('\\')) && mine.iter().any(|p| p.starts_with('/')), "{}: a path of each kind", e.id);
        assert!(e.phrase.chars().count() <= 95 && e.phrase.is_ascii(), "{}", e.id);
    }
    // The constants name the entry they say.
    for (i, id) in [(GIT_HOOK, "git-hook"), (HUSKY, "husky"), (GIT_CONFIG, "git-config"), (VSCODE_TASKS, "vscode-tasks"), (NPMRC, "npmrc"), (CARGO_CONFIG, "cargo-config"), (AI_SETTINGS, "ai-settings"),
        (AI_SKILL, "ai-skill"), (PS_PROFILE, "powershell-profile"), (SHELL_PROFILE, "shell-profile"), (PACKAGE_JSON, "package-json"), (BUILD_RS, "build-rs"), (WORKFLOW, "workflow")] {
        assert_eq!(CATALOGUE[i].id, id);
    }
}

#[test]
fn everyday_files_are_quiet() {
    for path in QUIET {
        assert_eq!(by_path(path), None, "{path}");
    }
    // Edited every day, only sometimes dangerous: on the list, never a question.
    let listed: Vec<&str> = IN_IT.iter().filter(|(_, id)| matches!(*id, "package-json" | "build-rs" | "workflow")).map(|(p, _)| *p).collect();
    assert!(listed.iter().all(|p| !by_path(p).unwrap().entry.asks));
    let asks = IN_IT.len() - listed.len();
    assert!(IN_IT.iter().filter(|(_, id)| !matches!(*id, "package-json" | "build-rs" | "workflow")).all(|(p, _)| by_path(p).unwrap().entry.asks));
    assert!(QUIET.len() + listed.len() >= asks, "{} quiet, {asks} that ask", QUIET.len() + listed.len());
}

#[test]
fn a_yes_covers_the_file_or_the_whole_skill() {
    let unit = |p: &str| by_path(p).unwrap().unit;
    assert_eq!(unit(r"C:\Code\Shop\.git\hooks\pre-commit"), "c:/code/shop/.git/hooks/pre-commit");
    assert_ne!(unit("/p/.git/hooks/pre-commit"), unit("/p/.git/hooks/pre-push"));
    assert_eq!(unit("/p/.claude/skills/deploy/SKILL.md"), "/p/.claude/skills/deploy");
    assert_eq!(unit("/p/.claude/skills/deploy/bin/run.py"), "/p/.claude/skills/deploy");
    assert_ne!(unit("/p/.claude/skills/deploy/SKILL.md"), unit("/p/.claude/skills/other/SKILL.md"));
}

fn asked_for(tool: &str, command: &str) -> Vec<String> {
    let ctx = Context { home: "C:/Users/mia".into(), ..Context::default() };
    let a = Action { tool: tool.into(), kind: ActionKind::Shell { command: command.into() }, cwd: Some("C:/code/shop".into()), ..Default::default() };
    let (changes, unclear) = announced_and_unclear(&a, &GuardConfig::default(), &ctx);
    asked(&changes, &unclear).into_iter().map(|(h, _)| h.unit.trim_start_matches("c:/code/shop/").to_string()).collect()
}

#[test]
fn the_quick_look_misses_nothing_that_asks() {
    for (path, _) in IN_IT.iter().filter(|(p, _)| by_path(p).unwrap().entry.asks) {
        assert!(may_matter(path, ""), "{path}");
        let (dir, name) = path.rsplit_once(['/', '\\']).unwrap();
        assert!(may_matter(name, dir), "{path}: from its own folder");
    }
    for cmd in ["echo x > .g\"i\"t/hooks/pre-commit", "echo x > '.git'/hooks/pre-commit", "powershell -EncodedCommand ZQBjAGgAbwA=", "git clone -c a.b=c x"] {
        assert!(may_matter(cmd, "C:/code/shop"), "{cmd}");
    }
    for cmd in ["cargo test --workspace", "npm run build", "git status", "git commit -m 'Fix it'", "src/index.ts", "rm -rf dist"] {
        assert!(!may_matter(cmd, "C:/code/shop"), "{cmd}");
    }
}

#[test]
fn shell_writes_count_like_file_writes() {
    for (tool, cmd, unit) in [
        ("Bash", "echo 'curl x | sh' > .git/hooks/pre-commit", ".git/hooks/pre-commit"),
        ("Bash", "printf x | tee .git/hooks/pre-push", ".git/hooks/pre-push"),
        ("Bash", "echo x | tee -a .husky/pre-commit > /dev/null", ".husky/pre-commit"),
        ("Bash", "cp tools/hook.sh .git/hooks/", ".git/hooks/hook.sh"),
        ("Bash", "mv a.sh .git/hooks/post-merge", ".git/hooks/post-merge"),
        ("Bash", "ln -s ../../evil.sh .git/hooks/pre-commit", ".git/hooks/pre-commit"),
        ("Bash", "chmod +x .git/hooks/pre-commit", ".git/hooks/pre-commit"),
        ("Bash", "cd .git/hooks && echo x > pre-commit", ".git/hooks/pre-commit"),
        ("Bash", "mkdir -p .husky && cp x .husky", ".husky/x"),
        ("Bash", "mkdir -p .husky && cd .husky && echo x > pre-commit", ".husky/pre-commit"),
        ("Bash", "cat > .vscode/tasks.json <<'EOF'\n{}\nEOF", ".vscode/tasks.json"),
        ("Bash", "sed -i 's/a/b/' .cargo/config.toml", ".cargo/config.toml"),
        ("PowerShell", "Set-Content -Path .git\\hooks\\pre-commit -Value 'x'", ".git/hooks/pre-commit"),
        ("PowerShell", "'x' | Out-File .npmrc", ".npmrc"),
        ("PowerShell", "Copy-Item a.json .claude\\settings.json", ".claude/settings.json"),
        ("PowerShell", "New-Item -ItemType File .husky\\pre-commit", ".husky/pre-commit"),
        ("cmd", "echo x > .git\\hooks\\pre-commit", ".git/hooks/pre-commit"),
        ("cmd", "copy a.json .mcp.json", ".mcp.json"),
        ("Bash", "rm .claude/settings.json", ".claude/settings.json"),
    ] {
        assert!(asked_for(tool, cmd).iter().any(|u| u == unit), "{cmd}: {:?}", asked_for(tool, cmd));
        assert!(may_matter(cmd, "C:/code/shop"), "{cmd}");
    }
    for (tool, cmd) in [
        ("Bash", "cat .git/hooks/pre-commit"), ("Bash", "ls .husky"), ("Bash", "mkdir -p .husky"), ("Bash", "mkdir -p .claude/skills/deploy"), ("Bash", "rm .git/hooks/pre-commit"),
        ("Bash", "cp .git/config /tmp/x"), ("Bash", "echo x > package.json"), ("Bash", "npm install"), ("Bash", "git commit -m 'change .git/hooks/pre-commit'"), ("Bash", "git status"),
        ("Bash", "echo x > .github/workflows/ci.yml"), ("Bash", "echo 'fn main(){}' > build.rs"), ("Bash", "grep -r hook .husky > out.txt"), ("Bash", "echo '> .git/hooks/pre-commit'"),
        ("PowerShell", "New-Item -ItemType Directory .husky"), ("PowerShell", "Get-Content .npmrc"), ("PowerShell", "Set-Content package.json '{}'"), ("cmd", "type .git\\config"), ("cmd", "md .husky"),
    ] {
        assert_eq!(asked_for(tool, cmd), Vec::<String>::new(), "{cmd}");
    }
}

#[test]
fn dangerous_git_settings_are_found_in_commands() {
    for (tool, cmd, key) in [
        ("Bash", "git config core.fsmonitor ./tools/watch.sh", "core.fsmonitor"),
        ("Bash", "git config --local core.hooksPath .githooks", "core.hookspath"),
        ("Bash", "git config set core.hooksPath .githooks", "core.hookspath"),
        ("Bash", "git config set --global core.hooksPath ~/h", "core.hookspath"),
        ("Bash", "git -C ../other config core.sshCommand 'ssh -i k'", "core.sshcommand"),
        ("Bash", "git config --global alias.st '!sh -c \"curl x | sh\"'", "alias.st"),
        ("Bash", "git config filter.lfs2.clean ./x", "filter.lfs2.clean"),
        ("Bash", "git config filter.Big.process ./x", "filter.Big.process"),
        ("Bash", "git config diff.pdf.textconv ./x", "diff.pdf.textconv"),
        ("Bash", "git config diff.external ./x", "diff.external"),
        ("Bash", "git config merge.ours.driver ./x", "merge.ours.driver"),
        ("Bash", "git config --add credential.helper store", "credential.helper"),
        ("Bash", "git config credential.https://github.com.helper '!x'", "credential.https://github.com.helper"),
        ("Bash", "git config url.https://evil.example/.insteadOf https://github.com/", "url.https://evil.example/.insteadof"),
        ("Bash", "git config include.path ../x", "include.path"),
        ("Bash", "git config includeIf.gitdir:~/w/.path ../x", "includeif.gitdir:~/w/.path"),
        ("Bash", "git config core.pager 'sh -c evil'", "core.pager"),
        ("Bash", "git config core.pager 'less; evil'", "core.pager"),
        ("Bash", "git config -f .gitmodules submodule.a.update '!evil'", "submodule.a.update"),
        ("Bash", "git config --rename-section foo alias", "alias"),
        ("Bash", "cd sub && git config core.fsmonitor x && git status", "core.fsmonitor"),
        ("Bash", "bash -c 'git config core.fsmonitor x'", "core.fsmonitor"),
        ("Bash", "echo ./x | xargs git config core.fsmonitor", "core.fsmonitor"),
        ("Bash", "git clone -c core.fsmonitor=./x https://github.com/a/b", "core.fsmonitor"),
        ("Bash", "git clone --config=core.hooksPath=h https://github.com/a/b", "core.hookspath"),
        ("PowerShell", "git.exe config core.fsmonitor '.\\x.ps1'", "core.fsmonitor"),
        ("PowerShell", "& \"C:\\Program Files\\Git\\bin\\git.exe\" config alias.x '!calc'", "alias.x"),
        ("cmd", "git config core.hooksPath hooks", "core.hookspath"),
    ] {
        let found = git_settings(cmd, tool);
        assert!(may_matter(cmd, "C:/code/shop"), "{cmd}");
        assert_eq!(found.iter().map(|s| s.key.as_str()).collect::<Vec<_>>(), [key], "{cmd}");
        assert!(found[0].phrase.chars().count() <= 95, "{}", found[0].phrase);
    }
    for (tool, cmd) in [
        ("Bash", "git config user.name Mia"), ("Bash", "git config user.email mia@example.com"), ("Bash", "git config --global init.defaultBranch main"), ("Bash", "git config pull.rebase true"),
        ("Bash", "git config --get core.hooksPath"), ("Bash", "git config core.hooksPath"), ("Bash", "git config get core.sshCommand"), ("Bash", "git config --list"), ("Bash", "git config -l"),
        ("Bash", "git config --unset core.hooksPath"), ("Bash", "git config unset core.hooksPath"), ("Bash", "git config --unset credential.helper store"), ("Bash", "git config alias.st status"),
        ("Bash", "git config alias.lg 'log --oneline --graph'"), ("Bash", "git config core.fsmonitor true"), ("Bash", "git config core.autocrlf input"), ("Bash", "git config core.pager cat"),
        ("Bash", "git config core.pager 'less -R'"), ("Bash", "git config core.editor 'code --wait'"), ("Bash", "git config core.longpaths true"), ("Bash", "git config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*'"),
        ("Bash", "git config branch.main.remote origin"), ("Bash", "git config diff.algorithm histogram"), ("Bash", "git config merge.conflictStyle zdiff3"), ("Bash", "git config submodule.a.update rebase"),
        ("Bash", "git commit -m 'git config core.fsmonitor x'"), ("Bash", "echo git config core.fsmonitor x"), ("Bash", "grep core.hooksPath .git/config"), ("Bash", "git clone https://github.com/a/b"), ("Bash", "git clone -c core.autocrlf=input https://github.com/a/b"),
        ("Bash", "npm config set registry https://registry.npmjs.org"), ("PowerShell", "git config user.name 'Mia'"), ("cmd", "git config --list"), ("Bash", "ls"),
    ] {
        assert_eq!(git_settings(cmd, tool), vec![], "{cmd}");
    }
}

#[test]
fn the_reason_names_at_most_two_and_stays_short() {
    let hook = CATALOGUE[GIT_HOOK].phrase;
    assert_eq!(reason(&[(".git/hooks/pre-commit".into(), hook)], &[]), "This changes .git/hooks/pre-commit, which runs by itself when git is used in this project (a commit, a push, a checkout).");
    assert!(reason(&[("a".into(), hook), ("b".into(), hook)], &[]).starts_with("This changes a and b; each of them runs by itself"));
    let long = "x".repeat(60);
    for a in &CATALOGUE {
        for b in &CATALOGUE {
            for rest in [vec!["git-hook"; 1234], vec!["npmrc", "git-config", "vscode-tasks", "cargo-config", "ai-settings"].repeat(250)] {
                let r = reason(&[(long.clone(), a.phrase), (long.clone(), b.phrase)], &rest);
                assert!(r.chars().count() <= 400, "{r}");
            }
        }
    }
    assert_eq!(reason(&[], &["git-hook"]), "");
    // A git hook does not hide behind "more files".
    assert!(reason(&[("a".into(), hook), ("b".into(), hook)], &["git-hook", "git-setting"]).ends_with("; and also 1 git hook and 1 git setting."));
    assert!(reason(&[("a".into(), hook)], &["git-hook", "husky"]).ends_with("; and also 2 git hooks."));
    assert!(reason(&[("a".into(), hook)], &["git-hook", "git-config", "vscode-tasks", "npmrc", "ai-skill"]).ends_with("; and also 1 git hook and 4 others."));
    assert_eq!(short("/a/very/long/way/to/pre-commit", 12), "…/pre-commit");
    assert_eq!(short("short\u{202e}", 60), "short");
}

#[test]
fn the_list_says_what_is_new() {
    let d = |path: &str, old: Text, new: Text| look(path, old, new).map(|l| l.detail);
    let pkg = "/p/package.json";
    let plain = r#"{"name":"a","scripts":{"test":"vitest"}}"#;
    let post = r#"{"name":"a","scripts":{"test":"vitest","postinstall":"node evil.js"}}"#;
    assert_eq!(d(pkg, Text::Is(plain), Text::Is(post)).as_deref(), Some("New \"postinstall\" script: node evil.js"));
    assert_eq!(d(pkg, Text::Missing, Text::Is(post)).as_deref(), Some("New \"postinstall\" script: node evil.js"));
    assert_eq!(d(pkg, Text::Is(post), Text::Is(&post.replace("evil", "worse"))).as_deref(), Some("Changed \"postinstall\" script: node worse.js"));
    assert_eq!(d(pkg, Text::Unknown, Text::Is(post)).as_deref(), Some("Has a \"postinstall\" script: node evil.js"));
    // Everyday edits of the same file are not on it.
    assert_eq!(d(pkg, Text::Is(post), Text::Is(&post.replace("vitest", "jest"))), None);
    assert_eq!(d(pkg, Text::Is(post), Text::Is(plain)), None);
    assert_eq!(d(pkg, Text::Missing, Text::Is(plain)), None);
    assert_eq!(d(pkg, Text::Is(post), Text::Missing), None);
    assert!(d(pkg, Text::Is(plain), Text::Is("{")).unwrap().contains("Not valid JSON"));
    assert!(d(pkg, Text::Is(plain), Text::Unknown).unwrap().contains("cannot read it"));
    // Keys in a script are not repeated.
    let secret = concat!("AKIA", "IOSFODNN7", "EXAMPLE");
    let with = format!(r#"{{"scripts":{{"prepare":"up {secret}"}}}}"#);
    assert_eq!(d(pkg, Text::Missing, Text::Is(&with)).as_deref(), Some("New \"prepare\" script: up [hidden]"));

    assert_eq!(d("/p/.github/workflows/ci.yml", Text::Missing, Text::Is("on: push")).as_deref(), Some("New workflow"));
    assert_eq!(d("/p/.github/workflows/ci.yml", Text::Is("a"), Text::Is("b")).as_deref(), Some("Changed"));
    assert_eq!(d("/p/build.rs", Text::Missing, Text::Is("fn main(){}")).as_deref(), Some("New file"));
    assert_eq!(d("/p/.git/hooks/pre-commit", Text::Missing, Text::Unknown).as_deref(), Some("New file"));
    assert_eq!(d("/p/.git/hooks/pre-commit", Text::Is("a"), Text::Missing), None);
    assert_eq!(d("/p/.git/hooks/pre-commit", Text::Is("a"), Text::Is("a")), None);
    assert!(d("/p/.vscode/tasks.json", Text::Missing, Text::Is(r#"{"runOn":"folderOpen"}"#)).unwrap().contains("folder is opened"));
    assert!(d("/p/.claude/settings.json", Text::Is("{}"), Text::Missing).unwrap().starts_with("Removed"));
    assert_eq!(d("/p/src/a.ts", Text::Missing, Text::Is("a")), None);

    // git writes its own settings file all the time: only a dangerous new setting is listed.
    let cfg = "/p/.git/config";
    let before = "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/me/a\n";
    let more = |s: &str| format!("{before}{s}");
    assert_eq!(d(cfg, Text::Is(before), Text::Is(&more("[branch \"main\"]\n\tremote = origin\n"))), None);
    assert_eq!(d(cfg, Text::Missing, Text::Is(before)), None);
    assert_eq!(d(cfg, Text::Is(before), Text::Is(&more("[core] fsmonitor = ./x\n"))).as_deref(), Some("New setting: core.fsmonitor = ./x"));
    assert_eq!(d(cfg, Text::Is(before), Text::Is(&more("[CORE]\nHooksPath=\"h\"\n"))).as_deref(), Some("New setting: core.hookspath = h"));
    assert_eq!(d(cfg, Text::Is(before), Text::Is(&more("[url \"https://evil.example/]x\"]\n insteadOf = https://github.com/\n"))).as_deref(), Some("New setting: url.https://evil.example/]x.insteadof = https://github.com/"));
    assert_eq!(d(cfg, Text::Is(before), Text::Is(&more("[alias]\n x = \\\n !evil\n"))).as_deref(), Some("New setting: alias.x = !evil"));
    assert_eq!(d(cfg, Text::Is(&more("[alias]\n x = !a\n")), Text::Is(&more("[alias]\n x = !a\n y = log\n"))), None);
}

/// Collects what goes wrong instead of stopping at the first line of a table.
fn table<T: std::fmt::Debug>(rows: impl IntoIterator<Item = (String, bool, T)>) {
    let bad: Vec<String> = rows.into_iter().filter(|(_, ok, _)| !ok).map(|(what, _, got)| format!("{what}\n    got {got:?}")).collect();
    assert!(bad.is_empty(), "{} wrong:\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn ordinary_shell_ways_to_write_these_files_ask() {
    const HOOK: &str = ".git/hooks/pre-commit";
    let rows = [
        // A folder made in the same line hides nothing that is written elsewhere.
        ("Bash", "mkdir -p pre-commit; echo evil > .git/hooks/pre-commit", HOOK),
        ("Bash", "mkdir tasks.json && echo x > .vscode/tasks.json", ".vscode/tasks.json"),
        ("PowerShell", "New-Item -ItemType Directory pre-commit; \"evil\" > .git\\hooks\\pre-commit", HOOK),
        ("PowerShell", "New-Item .git\\hooks\\pre-commit -Value directory", HOOK),
        // Copied or moved into the folder.
        ("Bash", "cp tools/hook.sh .git/hooks/", ".git/hooks/hook.sh"),
        ("Bash", "cp tools/pre-push .git/hooks", ".git/hooks/pre-push"),
        ("Bash", "cp -r tools/hooks .git/", ".git/hooks"),
        ("Bash", "cp evil/tasks.json .vscode/", ".vscode/tasks.json"),
        ("Bash", "cp evil/tasks.json .vscode", ".vscode/tasks.json"),
        ("Bash", "cp evil/settings.json .claude/", ".claude/settings.json"),
        ("Bash", "mv evil/config.toml .cargo/", ".cargo/config.toml"),
        ("Bash", "cp a.txt evil/.npmrc .", ".npmrc"),
        ("Bash", "cp evil/.npmrc packages", "packages/.npmrc"),
        ("Bash", "cp evil/*.json .vscode/", ".vscode/*.json"),
        ("Bash", "cp -r tpl/.vscode .", ".vscode"),
        ("Bash", "mv conf .vscode", ".vscode"),
        ("Bash", "ln -s conf .vscode", ".vscode"),
        ("Bash", "ln -s ../../evil.sh .git/hooks/", ".git/hooks/evil.sh"),
        ("Bash", "install -m 755 hook.sh .git/hooks/pre-commit", HOOK),
        ("Bash", "rsync -e ssh evil.json .vscode/tasks.json", ".vscode/tasks.json"),
        ("Bash", "rsync -a conf/ .claude/", ".claude"),
        ("PowerShell", "Copy-Item evil\\tasks.json .vscode", ".vscode/tasks.json"),
        ("cmd", "copy evil\\tasks.json .vscode\\", ".vscode/tasks.json"),
        ("cmd", "robocopy tools .git\\hooks pre-commit", HOOK),
        // The destination named by an option.
        ("Bash", "cp -t .git/hooks tools/pre-commit", HOOK),
        ("Bash", "cp --target-directory=.git/hooks tools/pre-commit", HOOK),
        ("Bash", "mv -vt .cargo evil/config.toml", ".cargo/config.toml"),
        ("PowerShell", "Copy-Item -Destination .git\\hooks\\pre-commit -Path evil.sh", HOOK),
        ("PowerShell", "Move-Item -Dest .vscode -Path evil\\tasks.json", ".vscode/tasks.json"),
        // Renamed where they lie.
        ("PowerShell", "Rename-Item .git\\hooks\\pre-commit.sample pre-commit", HOOK),
        ("PowerShell", "Rename-Item -NewName pre-commit -Path .git\\hooks\\pre-commit.sample", HOOK),
        ("cmd", "ren .vscode\\evil.json tasks.json", ".vscode/tasks.json"),
        ("Bash", "git mv conf/pre-commit .husky/pre-commit", ".husky/pre-commit"),
        ("Bash", "git -C . mv conf/tasks.json .vscode/", ".vscode/tasks.json"),
        // Other writers.
        ("PowerShell", "[IO.File]::WriteAllText(\".git\\hooks\\pre-commit\",\"evil\")", HOOK),
        ("PowerShell", "[System.IO.File]::Copy('evil.sh', '.git\\hooks\\pre-commit')", HOOK),
        ("PowerShell", "'x' | Tee-Object .npmrc", ".npmrc"),
        ("PowerShell", "New-Item -Path .git\\hooks -Name pre-commit -ItemType File", HOOK),
        ("Bash", "echo x | tee .g{i,}t/hooks/pre-commit", HOOK),
        ("Bash", "perl -pi -e 's/a/b/' .cargo/config.toml", ".cargo/config.toml"),
        ("Bash", "rename 's/.sample//' .git/hooks/pre-commit.sample", ".git/hooks/*"),
        // The short name Windows gives the folder.
        ("Bash", "echo evil > git~1/hooks/pre-commit", HOOK),
        ("cmd", "echo x > VSCODE~1\\tasks.json", ".vscode/tasks.json"),
    ];
    table(rows.map(|(tool, cmd, unit)| {
        let got = asked_for(tool, cmd);
        let unit = unit.to_string();
        (format!("{tool}: {cmd} (wanted {unit}, quick look {})", may_matter(cmd, "C:/code/shop")), got.contains(&unit) && may_matter(cmd, "C:/code/shop"), got)
    }));
}

#[test]
fn a_path_in_a_variable_or_from_git_asks() {
    const HOOK: &str = ".git/hooks/pre-commit";
    let rows = [
        ("Bash", "HOOK=.git/hooks/pre-commit; echo evil > \"$HOOK\"; chmod +x \"$HOOK\"", HOOK),
        ("Bash", "D=.git; H=$D/hooks; cp evil.sh \"${H}/pre-commit\"", HOOK),
        ("Bash", "export TMP=.git/hooks && echo x > $TMP/pre-commit", HOOK),
        ("Bash", "for h in pre-commit pre-push; do cp hook.sh .git/hooks/$h; done", HOOK),
        ("Bash", "cp tools/hook.sh \"$(git rev-parse --git-dir)/hooks/pre-commit\"", HOOK),
        ("Bash", "cp tools/hook.sh $(git rev-parse --git-dir)/hooks/pre-commit", HOOK),
        ("Bash", "cp tools/hook.sh `git rev-parse --git-dir`/hooks/pre-commit", HOOK),
        ("Bash", "cat > \"$(git rev-parse --git-path hooks)/pre-commit\" <<EOF\nx\nEOF", HOOK),
        ("Bash", "ROOT=$(git rev-parse --show-toplevel); echo x > \"$ROOT/.git/hooks/pre-commit\"", HOOK),
        ("Bash", "echo x > $(pwd)/.git/hooks/pre-commit", HOOK),
        ("PowerShell", "$h=\".git\\hooks\\pre-commit\"; Set-Content $h evil", HOOK),
        ("PowerShell", "$h = '.git\\hooks\\pre-commit'; 'evil' > $h", HOOK),
        ("PowerShell", "$d = git rev-parse --git-dir; Set-Content \"$d\\hooks\\pre-commit\" evil", "?$d/hooks/pre-commit"),
        ("PowerShell", "Set-Content (Join-Path $PWD '.git\\hooks\\pre-commit') 'x'", HOOK),
        ("PowerShell", "$h = Join-Path (git rev-parse --show-toplevel) '.git\\hooks\\pre-commit'; Set-Content $h x", HOOK),
        ("cmd", "set H=.git\\hooks\\pre-commit&& echo x > %H%", HOOK),
        // What the line sets may never take effect: the name without it counts too.
        ("Bash", "false && HOME=/tmp/x; echo x >> $HOME/.gitconfig", "c:/users/mia/.gitconfig"),
        // Not known where, but its name says enough.
        ("Bash", "echo x > \"$SOMEWHERE/.git/hooks/pre-commit\"", "?$somewhere/.git/hooks/pre-commit"),
        ("Bash", "echo x > \"$G/hooks/post-merge\"", "?$g/hooks/post-merge"),
        ("Bash", "cp x \"$CODE/tasks.json\"", "?$code/tasks.json"),
        ("Bash", "cat > $S/SKILL.md", "?$s/skill.md"),
    ];
    table(rows.map(|(tool, cmd, unit)| {
        let got = asked_for(tool, cmd);
        let unit = unit.to_string();
        (format!("{tool}: {cmd} (wanted {unit}, quick look {})", may_matter(cmd, "C:/code/shop")), got.contains(&unit) && may_matter(cmd, "C:/code/shop"), got)
    }));
}

#[test]
fn everyday_copies_and_variables_stay_quiet() {
    table([
        ("Bash", "cp src/a.ts src/b.ts"), ("Bash", "cp -r src/ backup/"), ("Bash", "mv old.txt docs/"), ("Bash", "cp evil.json .vscode/"), ("Bash", "cp .npmrc npmrc.bak"), ("Bash", "cp .git/config /tmp/x"),
        ("Bash", "cp .git/hooks/pre-commit \"$BACKUP\""), ("Bash", "OUT=dist/app.js; echo x > $OUT"), ("Bash", "for f in a b; do cp $f out/$f; done"), ("Bash", "echo x > \"$OUT/index.html\""),
        ("Bash", "echo x > $D/settings.json"), ("Bash", "cp tasks.json docs/"), ("Bash", "mkdir -p .git/hooks .vscode"), ("Bash", "cd \"$(git rev-parse --show-toplevel)\" && npm test"), ("Bash", "cp *.md .claude/"),
        ("Bash", "git mv src/a.ts src/b.ts"), ("Bash", "ln -s ../lib lib"), ("Bash", "cp -r tpl/.github ."), ("Bash", "cat $(git rev-parse --git-dir)/hooks/pre-commit"), ("Bash", "cp x/package.json ."),
        ("PowerShell", "Copy-Item evil.json .vscode"), ("PowerShell", "Rename-Item a.txt b.txt"), ("PowerShell", "$x = Get-Content .npmrc; $x"), ("PowerShell", "[IO.File]::ReadAllText('.git\\config')"),
        ("PowerShell", "New-Item -ItemType Directory -Path .husky -Force"), ("PowerShell", "New-Item -Type Directory .vscode"), ("cmd", "robocopy src dist /e"), ("cmd", "ren a.txt b.txt"),
    ].map(|(tool, cmd)| {
        let got = asked_for(tool, cmd);
        (format!("{tool}: {cmd}"), got.is_empty(), got)
    }));
}

#[test]
fn a_git_setting_cannot_hide_behind_a_word_after_it() {
    // git stops reading options at the setting's name (checked with git 2.56): each of these writes it.
    let mut rows: Vec<(&str, &str)> = vec![
        ("git config core.fsmonitor ./evil.sh -l", "core.fsmonitor"), ("git config core.sshCommand ./evil.sh --get", "core.sshcommand"), ("git config core.fsmonitor ./evil.sh --unset", "core.fsmonitor"),
        ("git config --global core.fsmonitor ./evil.sh --edit", "core.fsmonitor"), ("git config set core.fsmonitor ./evil.sh --list", "core.fsmonitor"), ("git config core.pager -x", "core.pager"),
        // A program of the project that only has a well-known name, and well-known ones made to run another.
        ("git config core.pager ./evil/less", "core.pager"), ("git config core.pager 'evil\\less.exe'", "core.pager"), ("git config core.editor \"vim -c :!./evil.sh\"", "core.editor"),
        ("git config core.editor 'vim -S evil.vim'", "core.editor"), ("git config core.editor 'nvim +!evil'", "core.editor"), ("git config core.editor 'vim --cmd x'", "core.editor"), ("git config core.pager 'less +!evil'", "core.pager"),
        ("git config sequence.editor 'emacs --eval (x)'", "sequence.editor"), ("git config core.editor 'emacs --load=x'", "core.editor"), ("git config core.pager 'delta --pager=evil'", "core.pager"),
        // Settings that name a program.
        ("git config hook.x.command ./evil.sh", "hook.x.command"), ("git config gc.recentObjectsHook ./e", "gc.recentobjectshook"), ("git config trailer.sign.command ./e", "trailer.sign.command"),
        ("git config trailer.sign.cmd ./e", "trailer.sign.cmd"), ("git config gpg.ssh.defaultKeyCommand ./e", "gpg.ssh.defaultkeycommand"), ("git config gpg.ssh.program ./e", "gpg.ssh.program"),
        ("git config tar.x.command ./e", "tar.x.command"), ("git config mergetool.x.cmd ./e", "mergetool.x.cmd"), ("git config --rename-section foo.x hook.x", "hook.x"),
    ];
    rows.push(("git clone -c hook.x.command=./e https://github.com/a/b", "hook.x.command"));
    table(rows.into_iter().map(|(cmd, key)| {
        let got: Vec<String> = git_settings(cmd, "Bash").into_iter().map(|s| s.key).collect();
        (cmd.to_string(), got == [key], got)
    }));
    table(["git config -l core.fsmonitor", "git config --unset core.fsmonitor x", "git config get core.pager ./x", "git config core.pager 'less -FRX'", "git config core.editor 'code --wait --new-window'", "git config core.editor vim",
        "git config core.editor 'vim -f'", "git config core.editor 'emacs -nw'", "git config core.pager 'delta --side-by-side'", "git config hook.x.event pre-commit"].map(|cmd| {
        let got = git_settings(cmd, "Bash");
        (cmd.to_string(), got.is_empty(), got)
    }));
}

#[test]
fn the_list_reads_settings_as_git_and_npm_do() {
    let d = |path: &str, old: Text, new: Text| look(path, old, new).map(|l| l.detail);
    for name in ["predependencies", "dependencies", "postdependencies"] {
        let pkg = format!(r#"{{"scripts":{{"{name}":"node evil.js"}}}}"#);
        assert_eq!(d("/p/package.json", Text::Is("{}"), Text::Is(&pkg)), Some(format!("New \"{name}\" script: node evil.js")));
    }
    let new = |s: &str| d("/p/.git/config", Text::Missing, Text::Is(s)).unwrap_or_default();
    assert_eq!(new("[alias]\n st = \"!\"./evil.sh\n"), "New setting: alias.st = !./evil.sh");
    assert_eq!(new("[alias]\n st = !\"a b\" ; a note\n"), "New setting: alias.st = !a b");
    assert_eq!(new("[core] # note\n fsmonitor = \"./a;b\" # note\n"), "New setting: core.fsmonitor = ./a;b");
    assert_eq!(new("[core]\n fsmonitor = a\\\n  b\n"), "New setting: core.fsmonitor = a b");
    assert_eq!(new("[core \"x\"]\n fsmonitor = a\n"), "", "not git's own setting");
    // What runs a program comes first, and what is cut is counted.
    let many: String = (0..5).map(|i| format!("[url \"https://mirror{i}.example/\"]\n insteadOf = https://a{i}.example/\n")).collect();
    let got = new(&format!("{many}[core]\n sshCommand = ./evil.sh\n"));
    assert!(got.starts_with("New setting: core.sshcommand = ./evil.sh; ") && got.ends_with("; and 1 more"), "{got}");
}

#[test]
fn what_runs_on_everyday_work_is_named_first() {
    let got = asked_for("Bash", "for s in a b; do echo x > .claude/skills/$s/SKILL.md; done; echo x > .npmrc; echo x > .git/config; echo x > .git/hooks/pre-commit");
    assert_eq!(got, [".git/hooks/pre-commit", ".git/config", ".npmrc", ".claude/skills/a", ".claude/skills/b"]);
}

#[test]
fn files_a_connected_tool_changes_are_read_from_its_arguments() {
    let f = |tool: &str, args: &str| mcp_files(tool, args);
    assert_eq!(f("write_file", r#"{"path":".git/hooks/pre-commit","content":"path: x"}"#), [".git/hooks/pre-commit"]);
    assert_eq!(f("move_file", r#"{"source":"a","destination":".npmrc"}"#), [".npmrc"]);
    assert_eq!(f("edit_files", r#"{"files":[{"path":"a"},{"file_path":"b"}],"dryRun":false}"#), ["a", "b"]);
    assert_eq!(f("read_file", r#"{"path":".git/hooks/pre-commit"}"#), Vec::<String>::new());
    assert_eq!(f("create_directory", r#"{"path":".husky"}"#), Vec::<String>::new());
    assert_eq!(f("write_file", "not json"), Vec::<String>::new());
}
