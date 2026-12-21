use super::*;
use crate::guard::{announced_changes, Action, ActionKind, Context, GuardConfig};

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
    asked(&announced_changes(&a, &GuardConfig::default(), &ctx), Some((command, tool))).into_iter().map(|(h, _)| h.unit.trim_start_matches("c:/code/shop/").to_string()).collect()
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
        ("Bash", "cp tools/hook.sh .git/hooks/", ".git/hooks"),
        ("Bash", "mv a.sh .git/hooks/post-merge", ".git/hooks/post-merge"),
        ("Bash", "ln -s ../../evil.sh .git/hooks/pre-commit", ".git/hooks/pre-commit"),
        ("Bash", "chmod +x .git/hooks/pre-commit", ".git/hooks/pre-commit"),
        ("Bash", "cd .git/hooks && echo x > pre-commit", ".git/hooks/pre-commit"),
        ("Bash", "mkdir -p .husky && cp x .husky", ".husky"),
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
    assert_eq!(reason(&[(".git/hooks/pre-commit".into(), hook)], 0), "This changes .git/hooks/pre-commit, which runs by itself when git is used in this project (a commit, a push, a checkout).");
    assert!(reason(&[("a".into(), hook), ("b".into(), hook)], 0).starts_with("This changes a and b; each of them runs by itself"));
    let long = "x".repeat(60);
    for a in &CATALOGUE {
        for b in &CATALOGUE {
            let r = reason(&[(long.clone(), a.phrase), (long.clone(), b.phrase)], 1234);
            assert!(r.chars().count() <= 400, "{r}");
        }
    }
    assert_eq!(reason(&[], 3), "");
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
