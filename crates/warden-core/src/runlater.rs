//! Files that run later: files that look like ordinary project files, but that a program runs
//! by itself afterwards (a git hook, a package's install script), or that change what an AI
//! tool may do. One catalogue, used in two ways:
//!
//! - **by path alone** ([`by_path`], [`git_settings`]): what Guard mode asks about, because
//!   before a write only the path is known for certain;
//! - **with the content** ([`look`]): the "Runs later" list of a sandbox or a session, where
//!   the file before and after is known. Files that are edited every day and only sometimes
//!   dangerous (`package.json`, `build.rs`, workflows) are on that list only: they never ask.
//!
//! Pure: nothing here opens a file. Paths are compared without case and with either
//! separator. On Linux, where `.GIT` is not `.git`, that can only ask once too often.
use crate::guard::{clip, command_words, hide_secrets, mcp_changes, Announced, Sh, Way};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A program runs it, or a program it names, by itself later.
    Runs,
    /// It changes what an AI tool may do.
    AiTool,
}

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Kind::Runs => "runs",
            Kind::AiTool => "ai_tool",
        }
    }
}

/// One kind of file that runs later.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: &'static str,
    pub kind: Kind,
    /// The fixed words after "This changes <file>, which …".
    pub phrase: &'static str,
    /// Guard mode asks before it is written. Otherwise it is only on the list.
    pub asks: bool,
    /// What the list says about it depends on what is in it ([`look`]).
    pub reads: bool,
}

const fn e(id: &'static str, kind: Kind, phrase: &'static str, asks: bool) -> Entry {
    Entry { id, kind, phrase, asks, reads: matches!(id.as_bytes(), b"package-json" | b"git-config" | b"vscode-tasks") }
}

const GIT_HOOK: usize = 0;
const HUSKY: usize = 1;
const GIT_CONFIG: usize = 2;
const VSCODE_TASKS: usize = 3;
const NPMRC: usize = 4;
const CARGO_CONFIG: usize = 5;
const AI_SETTINGS: usize = 6;
const AI_SKILL: usize = 7;
const PS_PROFILE: usize = 8;
const SHELL_PROFILE: usize = 9;
const PACKAGE_JSON: usize = 10;
const BUILD_RS: usize = 11;
const WORKFLOW: usize = 12;

/// Every kind there is, in the order of the constants above.
pub static CATALOGUE: [Entry; 13] = [
    e("git-hook", Kind::Runs, "runs by itself when git is used in this project (a commit, a push, a checkout)", true),
    e("husky", Kind::Runs, "runs by itself when git is used in this project (a commit, a push)", true),
    e("git-config", Kind::Runs, "can name programs that run by themselves when git is used", true),
    e("vscode-tasks", Kind::Runs, "can run by itself when the folder is opened in VS Code", true),
    e("npmrc", Kind::Runs, "decides where npm gets packages and what runs by itself when it installs them", true),
    e("cargo-config", Kind::Runs, "can name programs that run by themselves when cargo builds here", true),
    e("ai-settings", Kind::AiTool, "changes what an AI tool may do (its permissions, hooks or connected tools)", true),
    e("ai-skill", Kind::AiTool, "changes what an AI tool may do (it follows the skill and can run its programs)", true),
    e("powershell-profile", Kind::Runs, "runs by itself when PowerShell opens", true),
    e("shell-profile", Kind::Runs, "runs by itself when a terminal opens", true),
    e("package-json", Kind::Runs, "runs by itself when npm installs this project's packages", false),
    e("build-rs", Kind::Runs, "runs by itself when cargo builds the package it belongs to", false),
    e("workflow", Kind::Runs, "runs by itself on GitHub, for example when the project is pushed there", false),
];

/// A path that is in the catalogue.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub entry: &'static Entry,
    /// What a yes covers: the file, or the skill's whole folder (its files work together).
    /// Lower case, forward slashes.
    pub unit: String,
}

/// Settings files that say what an AI tool may do: hooks, permissions, connected servers.
const AI_FILES: &[&str] = &[
    ".mcp.json", ".cursor/mcp.json", ".cursor/hooks.json", ".codex/config.toml", ".codex/hooks.json", ".gemini/settings.json", ".vscode/mcp.json",
    ".github/mcp.json", ".github/copilot/settings.json", ".github/copilot/settings.local.json", ".agents/hooks.json",
];
/// Folders that hold one folder per skill.
const SKILL_DIRS: &[&str] = &[
    ".claude/skills", ".agents/skills", ".codex/skills", ".cursor/skills", ".gemini/skills", ".gemini/config/skills", ".github/skills", ".grok/skills", ".copilot/skills",
];
const SHELL_PROFILES: &[&str] = &[".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin"];

/// Whether `dir` is a person's home folder, as far as its text says so.
fn is_home(dir: &[&str]) -> bool {
    matches!(dir, ["root"] | ["home" | "users", _]) || matches!(dir, [d, "users", _] if d.ends_with(':'))
}

/// Folders where such files lie next to others, and what a whole folder put there under that
/// name stands for ("AI settings" for `.claude`). None: nothing worth a question.
const FOLDERS: &[(&str, Option<usize>)] = &[
    (".git", Some(GIT_HOOK)), (".vscode", Some(VSCODE_TASKS)), (".cargo", Some(CARGO_CONFIG)), (".config/git", Some(GIT_CONFIG)), (".config/fish", Some(SHELL_PROFILE)),
    (".claude", Some(AI_SETTINGS)), (".cursor", Some(AI_SETTINGS)), (".codex", Some(AI_SETTINGS)), (".gemini", Some(AI_SETTINGS)), (".agents", Some(AI_SETTINGS)), (".github/copilot", Some(AI_SETTINGS)),
    (".git/hooks", None), (".husky", None), (".github", None), (".grok", None), (".copilot", None),
];

/// Names Windows gives these folders and files beside their own (`GIT~1` for `.git`).
const SHORT_NAMES: &[(&str, &str)] = &[
    ("git~1", ".git"), ("husky~1", ".husky"), ("vscode~1", ".vscode"), ("claude~1", ".claude"), ("cargo~1", ".cargo"), ("cursor~1", ".cursor"), ("codex~1", ".codex"), ("gemini~1", ".gemini"),
    ("agents~1", ".agents"), ("github~1", ".github"), ("copilo~1", ".copilot"), ("grok~1", ".grok"), ("npmrc~1", ".npmrc"), ("tasks~1.jso", "tasks.json"), ("settin~1.jso", "settings.json"),
    ("config~1.tom", "config.toml"), ("mcp~1.jso", ".mcp.json"), ("gitcon~1", ".gitconfig"),
];

/// The parts of a path (lower case, forward slashes), Windows' short names written out.
fn parts(whole: &str) -> Vec<&str> {
    whole.split('/').filter(|p| !p.is_empty() && *p != ".").map(|p| SHORT_NAMES.iter().find(|(s, _)| *s == p).map_or(p, |(_, long)| long)).collect()
}

fn lower(path: &str) -> String {
    path.replace('\\', "/").to_lowercase()
}

fn ends_in(c: &[&str], tail: &str) -> bool {
    let n = tail.split('/').count();
    c.len() >= n && c[c.len() - n..].iter().copied().eq(tail.split('/'))
}

/// Whether a path is a folder that files of the catalogue lie in, by its name.
pub fn is_folder(path: &str) -> bool {
    let whole = lower(path);
    let c = parts(&whole);
    FOLDERS.iter().any(|(f, _)| ends_in(&c, f)) || SKILL_DIRS.iter().any(|f| ends_in(&c, f)) || (c.last() == Some(&"hooks") && by_path(path).is_some())
}

/// The entry a whole folder with this name stands for: what it holds is not known, and it can
/// bring files that run later (`.vscode`, `.claude`).
pub fn as_folder(path: &str) -> Option<Hit> {
    let whole = lower(path);
    let c = parts(&whole);
    if c.contains(&"node_modules") {
        return None;
    }
    let entry = FOLDERS.iter().find(|(f, _)| ends_in(&c, f)).and_then(|(_, i)| *i)?;
    Some(Hit { entry: &CATALOGUE[entry], unit: format!("{}{}", if whole.starts_with('/') { "/" } else { "" }, c.join("/")) })
}

/// `*` and `?` in a file name.
fn fits(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n, mut star) = (0, 0, None);
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(c) if *c == b'?' || *c == name[n] => (p, n) = (p + 1, n + 1),
            // The last star takes one more letter.
            _ => match star {
                Some((at, from)) => {
                    star = Some((at, from + 1));
                    (p, n) = (at + 1, from + 1);
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

/// Whether a file name fits a pattern as a shell reads it (`*`, `?`), without case.
pub fn fits_name(pattern: &str, name: &str) -> bool {
    name.starts_with('.') <= pattern.starts_with('.') && fits(pattern.to_lowercase().as_bytes(), name.to_lowercase().as_bytes())
}

/// The entry of a file a pattern can stand for: `.vscode/*.json`.
fn by_pattern(path: &str) -> Option<Hit> {
    const NAMES: &[&str] = &["tasks.json", "settings.json", "mcp.json", "hooks.json", "config", "config.toml", ".npmrc", ".mcp.json", ".gitconfig", ".bashrc", ".zshrc", ".profile"];
    let whole = lower(path);
    let c = parts(&whole);
    let (name, dir) = c.split_last()?;
    if !name.contains(['*', '?']) || name.len() > 100 {
        return None;
    }
    let start = if whole.starts_with('/') { "/" } else { "" };
    NAMES.iter().filter(|n| n.starts_with('.') == name.starts_with('.') && fits(name.as_bytes(), n.as_bytes()))
        .find_map(|n| by_path(&format!("{start}{}/{n}", dir.join("/"))).filter(|h| h.entry.asks))
        .map(|h| Hit { entry: h.entry, unit: format!("{start}{}", c.join("/")) })
}

/// The entry of a file whose folder is only known when the command runs (`$dir/hooks/x`).
fn by_tail(path: &str) -> Option<Hit> {
    let whole = lower(path);
    let c = parts(&whole);
    let (name, dir) = c.split_last()?;
    let open = dir.last().is_some_and(|d| d.contains(['$', '%', '`', '(', ')']));
    let entry = if let Some(h) = by_path(path).filter(|h| h.entry.asks) {
        h.entry
    } else if GIT_HOOKS.contains(name) && dir.last() == Some(&"hooks") && dir.len() > 1 && dir[dir.len() - 2].contains(['$', '%', '`', '(', ')']) {
        &CATALOGUE[GIT_HOOK]
    } else if open && GIT_HOOKS.contains(name) {
        &CATALOGUE[GIT_HOOK]
    } else if open && *name == "tasks.json" {
        &CATALOGUE[VSCODE_TASKS]
    } else if open && *name == "skill.md" {
        &CATALOGUE[AI_SKILL]
    } else {
        return None;
    };
    Some(Hit { entry, unit: format!("?{}", c.join("/")) })
}

/// The hooks git runs.
const GIT_HOOKS: &[&str] = &[
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push",
    "pre-receive", "update", "proc-receive", "post-receive", "post-update", "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate", "fsmonitor-watchman", "post-index-change",
];

/// The catalogue entry for a path, by the path alone. A folder that holds only such files
/// (`.git/hooks`) counts too: a copy can name it as where the file goes.
pub fn by_path(path: &str) -> Option<Hit> {
    let whole = lower(path);
    let c = parts(&whole);
    let name = *c.last()?;
    // Other people's packages: git, npm and AI tools do not read their settings there, and
    // what a package runs when it is installed is not a file of this project.
    if c.contains(&"node_modules") || c.windows(2).any(|w| w == [".cargo", "registry"]) {
        return None;
    }
    let unit = |n: usize| format!("{}{}", if whole.starts_with('/') { "/" } else { "" }, c[..n].join("/"));
    let hit = |i: usize| Some(Hit { entry: &CATALOGUE[i], unit: unit(c.len()) });
    let ends = |tail: &str| {
        let t: Vec<&str> = tail.split('/').collect();
        c.ends_with(&t)
    };
    if let Some(at) = c.iter().rposition(|p| *p == ".git") {
        let inside = &c[at + 1..];
        // A submodule's or worktree's own part of the repository.
        let hooks = inside.iter().position(|p| *p == "hooks").filter(|i| *i == 0 || (inside[0] == "modules" && !inside[..*i].iter().any(|p| matches!(*p, "refs" | "logs" | "objects"))));
        return match inside {
            // git's own examples: never run under that name.
            _ if hooks.is_some() => if name.ends_with(".sample") { None } else { hit(GIT_HOOK) },
            ["config" | "config.worktree"] => hit(GIT_CONFIG),
            ["modules", _, .., "config"] | ["worktrees", _, "config.worktree"] if !inside.iter().any(|p| matches!(*p, "refs" | "logs" | "objects")) => hit(GIT_CONFIG),
            _ => None,
        };
    }
    if c.contains(&".husky") {
        return if name == ".gitignore" { None } else { hit(HUSKY) };
    }
    for dir in SKILL_DIRS {
        let t: Vec<&str> = dir.split('/').collect();
        if let Some(at) = c.windows(t.len()).position(|w| w == t) {
            return Some(Hit { entry: &CATALOGUE[AI_SKILL], unit: unit((at + t.len() + 1).min(c.len())) });
        }
    }
    if AI_FILES.iter().any(|f| ends(f)) || (c.len() >= 2 && c[c.len() - 2] == ".claude" && name.starts_with("settings") && name.ends_with(".json")) {
        return hit(AI_SETTINGS);
    }
    if name == ".gitconfig" || ends(".config/git/config") {
        return hit(GIT_CONFIG);
    }
    if ends(".vscode/tasks.json") {
        return hit(VSCODE_TASKS);
    }
    if name == ".npmrc" {
        return hit(NPMRC);
    }
    if ends(".cargo/config.toml") || ends(".cargo/config") {
        return hit(CARGO_CONFIG);
    }
    let dir = &c[..c.len() - 1];
    if name.ends_with("_profile.ps1") || (name == "profile.ps1" && dir.last().is_some_and(|d| d.contains("powershell") || *d == "v1.0" || *d == "7")) {
        return hit(PS_PROFILE);
    }
    if (SHELL_PROFILES.contains(&name) && is_home(dir)) || ends(".config/fish/config.fish") {
        return hit(SHELL_PROFILE);
    }
    if name == "package.json" {
        return hit(PACKAGE_JSON);
    }
    // `src/build.rs` is a module, not a build script.
    if name == "build.rs" && dir.last() != Some(&"src") {
        return hit(BUILD_RS);
    }
    if dir.ends_with(&[".github", "workflows"]) && (name.ends_with(".yml") || name.ends_with(".yaml")) {
        return hit(WORKFLOW);
    }
    None
}

// ---- what an action writes ----

/// Part of the name of every file Guard mode asks about.
const MARKS: &[&str] = &[".git", ".husky", ".vscode", ".npmrc", ".cargo", ".claude", ".mcp.json", ".cursor", ".codex", ".gemini", ".agents", ".grok", ".copilot", "profile", ".bash", ".zsh", ".zlogin", ".config"];

/// A quick look before the exact one, for the many actions that have nothing to do with these
/// files: false only when the text of a command, a path and the folder they start in cannot
/// name one, nor a git setting.
pub fn may_matter(text: &str, cwd: &str) -> bool {
    // Quoting inside a name (`.g"i"t`) is taken away by the shell.
    let plain: String = text.chars().filter(|c| !matches!(c, '"' | '\'' | '\\' | '^' | '`')).map(|c| c.to_ascii_lowercase()).collect();
    let cwd = cwd.to_ascii_lowercase();
    MARKS.iter().any(|m| plain.contains(m) || cwd.contains(m))
        || (plain.contains("git") && (plain.contains("config") || plain.contains("clone") || plain.contains("rev-parse")))
        // Names that say enough on their own, and names put together or shortened.
        || ["tasks.json", "skill.md"].iter().any(|m| plain.contains(m))
        || ["hooks/", "hooks\\", "~1", "$(", "`"].iter().any(|m| text.contains(m))
        || (plain.contains('=') && plain.contains(['$', '%']))
        || (plain.contains('{') && plain.split('{').skip(1).any(|r| r.split('}').next().is_some_and(|l| l.contains(',') || l.contains(".."))))
        // An encoded command says nothing about itself.
        || ((plain.contains("powershell") || plain.contains("pwsh")) && plain.contains("-e"))
}

fn plain(word: &str) -> String {
    word.replace('\\', "/").trim_start_matches("./").trim_end_matches('/').to_lowercase()
}

fn program(word: &str) -> String {
    let w = plain(word);
    let w = w.rsplit('/').next().unwrap_or_default();
    w.strip_suffix(".exe").unwrap_or(w).to_string()
}

/// What Guard mode asks about among the files an action is about to change (`changes` and
/// `unclear`, as `guard::announced_and_unclear` worked them out), each unit once, with the
/// file's own name. What runs by itself on everyday work comes first.
pub fn asked(changes: &[Announced], unclear: &[String]) -> Vec<(Hit, String)> {
    let mut out: Vec<(Hit, String)> = vec![];
    let mut add = |h: Hit, name: String| {
        if !out.iter().any(|(x, _)| x.unit == h.unit) {
            out.push((h, name));
        }
    };
    let asks = |p: &str| by_path(p).filter(|h| h.entry.asks);
    for c in changes {
        let path = c.path.to_string_lossy();
        let named = c.named.to_string_lossy();
        if c.delete {
            // Taking a hook away makes nothing run. Taking an AI tool's settings away changes
            // what it may do (the rules in them are gone).
            if let Some(h) = asks(&path).filter(|h| h.entry.id == CATALOGUE[AI_SETTINGS].id) {
                add(h, named.into_owned());
            }
            continue;
        }
        // An empty folder runs nothing; what goes into one is announced on its own.
        if c.way == Way::Folder {
            continue;
        }
        if let Some(h) = asks(&path).or_else(|| by_pattern(&path)).or_else(|| if c.way == Way::Whole { as_folder(&path) } else { None }) {
            add(h, named.into_owned());
        } else if !path.rsplit(['/', '\\']).next().unwrap_or_default().contains('.') {
            // A copy to a name without an ending: it may be a folder the file goes into.
            for n in &c.into {
                if let Some(h) = asks(&format!("{path}/{n}")) {
                    add(h, format!("{}/{n}", named.trim_end_matches(['/', '\\'])));
                }
            }
        }
    }
    for p in unclear {
        if let Some(h) = by_tail(p) {
            add(h, p.clone());
        }
    }
    out.sort_by_key(|(h, _)| rank(h.entry.id));
    out
}

/// The files a call of a connected (MCP) tool changes, as its arguments name them. By the
/// words in the tool's name and the names of its arguments: a guess, only good for asking.
pub fn mcp_files(tool: &str, arguments: &str) -> Vec<String> {
    let low = tool.to_lowercase();
    if !mcp_changes(tool) || ["directory", "folder", "mkdir"].iter().any(|w| low.contains(w)) {
        return vec![];
    }
    fn walk(v: &serde_json::Value, target: bool, depth: usize, out: &mut Vec<String>) {
        use serde_json::Value;
        match v {
            Value::String(s) if target && !s.is_empty() && s.len() < 2000 && !s.contains('\n') && out.len() < 50 => out.push(s.strip_prefix("file://").unwrap_or(s).to_string()),
            Value::Array(a) if depth > 0 => a.iter().for_each(|x| walk(x, target, depth - 1, out)),
            Value::Object(o) if depth > 0 => {
                for (k, x) in o {
                    let k = k.to_lowercase();
                    let read = ["source", "src", "from", "old"].iter().any(|w| k.contains(w));
                    let names = ["path", "file", "dest", "target", "uri", "to"].iter().any(|w| if *w == "to" { k == *w } else { k.contains(w) });
                    walk(x, names && !read, depth - 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = vec![];
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(arguments) {
        walk(&v, false, 5, &mut out);
    }
    out
}

/// What the question names first: what runs by itself on everyday work, AI skills last.
/// `id`: an entry's, or "git-setting" for a setting changed by `git config`.
pub fn rank(id: &str) -> usize {
    const ORDER: &[&str] = &[
        "git-hook", "husky", "git-setting", "git-config", "shell-profile", "powershell-profile", "vscode-tasks", "cargo-config", "npmrc", "ai-settings", "ai-skill",
    ];
    ORDER.iter().position(|x| *x == id).unwrap_or(ORDER.len())
}

/// What the ones that are not named are called.
fn label(id: &str) -> &'static str {
    match id {
        "git-hook" | "husky" => "git hook",
        "git-setting" => "git setting",
        "git-config" => "git settings file",
        "shell-profile" | "powershell-profile" => "terminal profile",
        "vscode-tasks" => "VS Code task file",
        "cargo-config" => "cargo settings file",
        "npmrc" => "npm settings file",
        "ai-settings" => "AI settings file",
        "ai-skill" => "AI skill",
        _ => "such file",
    }
}

/// "1 git hook and 2 others", in at most `max` characters.
fn others(rest: &[&str], max: usize) -> String {
    let mut kinds: Vec<(&str, usize)> = vec![];
    for id in rest {
        let l = label(id);
        match kinds.iter_mut().find(|(x, _)| *x == l) {
            Some((_, n)) => *n += 1,
            None => kinds.push((l, 1)),
        }
    }
    let one = |l: &str, n: usize| format!("{n} {l}{}", if n == 1 { "" } else { "s" });
    for keep in (0..=kinds.len()).rev() {
        let mut v: Vec<String> = kinds[..keep].iter().map(|(l, n)| one(l, *n)).collect();
        let left: usize = kinds[keep..].iter().map(|(_, n)| n).sum();
        if left > 0 {
            v.push(one("other", left));
        }
        let last = v.pop().unwrap_or_default();
        let s = if v.is_empty() { last } else { format!("{} and {last}", v.join(", ")) };
        if s.chars().count() <= max || keep == 0 {
            return s;
        }
    }
    String::new()
}

/// The question's sentence about at most two files or settings, named, with their fixed
/// words. `rest`: the ids of the others the action changes (see [`rank`]): they are counted
/// by kind, so a git hook cannot hide behind "more files".
pub fn reason(named: &[(String, &str)], rest: &[&str]) -> String {
    let named = &named[..named.len().min(2)];
    let mut s = match named {
        [] => return String::new(),
        [(a, x), (b, y)] if x == y => format!("This changes {a} and {b}; each of them {x}"),
        list => format!("This changes {}", list.iter().map(|(n, p)| format!("{n}, which {p}")).collect::<Vec<_>>().join("; and ")),
    };
    if !rest.is_empty() {
        s.push_str(&format!("; and also {}", others(rest, 40)));
    }
    s.push('.');
    s
}

/// A path or value, shortened from the front so its end (the file's name) stays readable.
pub fn short(s: &str, max: usize) -> String {
    let s = clip(s, usize::MAX);
    let n = s.chars().count();
    if n <= max { s } else { format!("…{}", s.chars().skip(n + 1 - max).collect::<String>()) }
}

// ---- git's settings ----

/// A git setting that makes git run a program or go somewhere else by itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Setting {
    /// Section and variable in lower case ("core.hookspath"); a part between them as written.
    pub key: String,
    pub value: String,
    /// The fixed words after "This changes git's setting <key>, which …".
    pub phrase: &'static str,
}

/// Pagers and editors everybody uses, with the options that make none of them run anything:
/// not worth a question. Only by their bare name: `./tools/less` is a program of the project.
const QUIET_PROGRAMS: &[(&str, &[&str])] = &[
    ("cat", &[]), ("more", &[]), ("true", &[]), ("false", &[]), (":", &[]), ("notepad", &[]), ("nano", &["-w", "-l"]),
    ("less", &["-R", "-r", "-F", "-X", "-S", "-FR", "-RF", "-FX", "-RS", "-SR", "-FRX", "-RFX", "-FRSX", "-FRXS", "-iR", "-x4", "-x2", "--raw-control-chars", "--quit-if-one-screen", "--no-init"]),
    ("delta", &["--dark", "--light", "--side-by-side", "--line-numbers", "--navigate", "--color-only", "--paging=never", "--paging=always"]),
    ("vi", &["-f"]), ("vim", &["-f", "-n", "--nofork"]), ("gvim", &["-f", "--nofork"]), ("nvim", &["-f"]), ("emacs", &["-nw", "-q", "-Q", "--no-window-system"]),
    ("code", &["--wait", "-w", "--new-window", "-n", "--reuse-window", "-r"]),
];

/// Whether a pager or editor is one of [`QUIET_PROGRAMS`], started in a harmless way.
fn quiet_program(value: &str) -> bool {
    let mut w = value.split_whitespace();
    let Some(name) = w.next() else { return true };
    let name = name.to_lowercase();
    QUIET_PROGRAMS.iter().any(|(p, flags)| *p == name.strip_suffix(".exe").unwrap_or(&name) && w.clone().all(|a| flags.contains(&a)))
}

/// Section and variable in lower case, what stands between them as written.
fn setting_key(key: &str) -> String {
    match (key.find('.'), key.rfind('.')) {
        (Some(a), Some(b)) if a < b => format!("{}{}{}", key[..a].to_lowercase(), &key[a..b], key[b..].to_lowercase()),
        _ => key.to_lowercase(),
    }
}

const ELSEWHERE: &str = "makes git send to or fetch from another address by itself when it is used";

/// The fixed words for a setting that is dangerous with this value. None: an everyday one.
pub fn git_setting(key: &str, value: Option<&str>) -> Option<&'static str> {
    const RUNS: &str = "makes git run a program by itself when it is used";
    let k = key.to_lowercase();
    let (section, var) = (k.split('.').next().unwrap_or_default(), k.rsplit('.').next().unwrap_or_default());
    let parts = k.split('.').count();
    // Not known (it comes from another command): treated as the worst it can be.
    let v = value.map(|v| v.trim().to_lowercase());
    let everyday = value.is_some_and(quiet_program);
    match (section, var) {
        ("core", "fsmonitor") if matches!(v.as_deref(), Some("true" | "false" | "1" | "0" | "yes" | "no" | "on" | "off" | "")) => None,
        ("core", "fsmonitor" | "sshcommand" | "gitproxy" | "askpass" | "alternaterefscommand") if parts == 2 => Some(RUNS),
        ("core", "hookspath") if parts == 2 => Some("makes git run the programs in another folder by itself (a commit, a push, a checkout)"),
        ("core", "pager" | "editor") | ("pager", _) | ("sequence", "editor") => if everyday { None } else { Some(RUNS) },
        ("alias", _) => match v.as_deref() {
            Some(v) if !v.starts_with('!') => None,
            _ => Some("makes a git command run a program of its own"),
        },
        ("filter", "clean" | "smudge" | "process") | ("diff", "command" | "textconv" | "external") | ("merge", "driver") => Some(RUNS),
        ("credential", "helper") => Some("decides which program git hands your saved logins to"),
        ("url", "insteadof" | "pushinsteadof") => Some(ELSEWHERE),
        ("include", "path") | ("includeif", "path") => Some("makes git read more settings from another file, which can name programs to run"),
        ("hook", "command") | ("trailer", "command" | "cmd") | ("tar", "command") | ("mergetool" | "difftool", "cmd") if parts >= 3 => Some(RUNS),
        ("gc", "recentobjectshook") => Some(RUNS),
        ("gpg", "program" | "defaultkeycommand") | ("interactive", "difffilter") | ("uploadpack", "packobjectshook") | ("remote", "uploadpack" | "receivepack" | "vcs") => Some(RUNS),
        ("init", "templatedir") => Some("puts the hooks of another folder into every new repository, where they run by themselves"),
        ("submodule", "update") if v.as_deref().is_none_or(|v| v.starts_with('!')) => Some(RUNS),
        _ => None,
    }
}

fn setting(key: &str, value: Option<&str>) -> Option<Setting> {
    let phrase = git_setting(key, value)?;
    Some(Setting { key: setting_key(key), value: value.unwrap_or("(from another command)").to_string(), phrase })
}

/// Options of `git config` that a value follows.
const CONFIG_TAKES: &[&str] = &["-f", "--file", "--blob", "--type", "--default", "--comment", "--value", "--url"];
/// What only reads, or takes a setting away.
const CONFIG_READS: &[&str] = &[
    "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool", "--list", "-l", "--unset", "--unset-all", "--remove-section", "--edit", "-e",
];

fn config_command(args: &[String], fed: bool) -> Option<Setting> {
    let (mut rename, mut sub, mut i) = (false, false, 0);
    // git reads options only before the first other word (or right after `set`): what stands
    // behind the setting's name is its value, however it looks.
    while let Some(a) = args.get(i).map(String::as_str) {
        if CONFIG_READS.contains(&a) {
            return None;
        }
        if a.starts_with('-') {
            rename |= a == "--rename-section";
            i += if CONFIG_TAKES.contains(&a) { 2 } else { 1 };
            continue;
        }
        if sub {
            break;
        }
        match a {
            "set" => {}
            "rename-section" => rename = true,
            "get" | "list" | "unset" | "remove-section" | "edit" | "get-color" | "get-colorbool" => return None,
            _ => break,
        }
        (sub, i) = (true, i + 1);
    }
    let rest = args.get(i..).unwrap_or_default();
    if rename {
        // A harmless section turned into one that runs programs.
        let to = rest.get(1)?;
        let section = to.split('.').next().unwrap_or_default().to_lowercase();
        return matches!(
            section.as_str(),
            "alias" | "core" | "filter" | "diff" | "merge" | "credential" | "url" | "include" | "includeif" | "gpg" | "pager" | "sequence" | "hook" | "trailer" | "tar" | "gc" | "mergetool" | "difftool"
        )
        .then(|| Setting { key: setting_key(to), value: format!("(was {})", rest[0]), phrase: "can make git run a program by itself when it is used" });
    }
    match (rest.first(), rest.get(1)) {
        (Some(k), Some(v)) => setting(k, Some(v)),
        (Some(k), None) if fed => setting(k, None),
        _ => None,
    }
}

/// The dangerous git settings a command line makes to stay: `git config …`, and
/// `git clone -c …`, which writes them into the new repository.
pub fn git_settings(command: &str, tool: &str) -> Vec<Setting> {
    if !command.to_ascii_lowercase().contains("git") {
        return vec![];
    }
    let mut out: Vec<Setting> = vec![];
    for w in command_words(command, Sh::guess(tool, command)) {
        if w.words.first().map(|p| program(p)).as_deref() != Some("git") {
            continue;
        }
        let args = &w.words[1..];
        let mut i = 0;
        while i < args.len() && args[i].starts_with('-') {
            i += if matches!(args[i].as_str(), "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env" | "--exec-path") { 2 } else { 1 };
        }
        let Some(sub) = args.get(i) else { continue };
        let rest = &args[i + 1..];
        let mut found: Vec<Setting> = vec![];
        match sub.to_ascii_lowercase().as_str() {
            "config" => found.extend(config_command(rest, w.more_args)),
            "clone" => {
                for (n, a) in rest.iter().enumerate() {
                    let kv = if matches!(a.as_str(), "-c" | "--config") { rest.get(n + 1).map(String::as_str) } else { a.strip_prefix("--config=") };
                    if let Some(kv) = kv {
                        let (k, v) = kv.split_once('=').unwrap_or((kv, "true"));
                        found.extend(setting(k, Some(v)));
                    }
                }
            }
            _ => {}
        }
        for s in found {
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// The settings in the text of a git config file: `(key, value)`, the key as [`Setting`] has
/// it, the value as git reads it: quotes can stand anywhere in it, `#` and `;` start a note
/// outside of them, and a backslash at the end goes on in the next line.
fn config_text(text: &str) -> Vec<(String, String)> {
    let text = text.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let mut c = text.chars().peekable();
    let (mut section, mut out) = (String::new(), vec![]);
    while let Some(ch) = c.next() {
        match ch {
            '#' | ';' => {
                while c.next_if(|x| *x != '\n').is_some() {}
            }
            '[' => {
                let (mut head, mut sub, mut quoted) = (String::new(), None::<String>, false);
                while let Some(x) = c.next_if(|x| *x != '\n') {
                    match x {
                        '"' => {
                            quoted = !quoted;
                            sub.get_or_insert_default();
                        }
                        '\\' if quoted => sub.get_or_insert_default().extend(c.next_if(|x| *x != '\n')),
                        x if quoted => sub.get_or_insert_default().push(x),
                        ']' => break,
                        x => head.push(x),
                    }
                }
                section = match sub {
                    Some(sub) => format!("{}.{sub}", head.trim().to_lowercase()),
                    None => head.trim().to_string(),
                };
            }
            x if x.is_whitespace() => {}
            x => {
                let mut name = x.to_string();
                while let Some(x) = c.next_if(|x| !matches!(x, '=' | '\n' | '#' | ';')) {
                    name.push(x);
                }
                let mut value = String::from("true");
                if c.next_if_eq(&'=').is_some() {
                    value.clear();
                    // `end`: how far the value goes without the spaces behind it.
                    let (mut quoted, mut end) = (false, 0);
                    while let Some(x) = c.next() {
                        match x {
                            '\n' => break,
                            '"' => quoted = !quoted,
                            '#' | ';' if !quoted => {
                                while c.next_if(|x| *x != '\n').is_some() {}
                                continue;
                            }
                            '\\' => match c.next() {
                                None | Some('\n') => continue,
                                Some('n') => value.push('\n'),
                                Some('t') => value.push('\t'),
                                Some('b') => {
                                    value.pop();
                                }
                                Some(x) => value.push(x),
                            },
                            x if x.is_whitespace() && !quoted => {
                                if !value.is_empty() {
                                    value.push(x);
                                }
                                continue;
                            }
                            x => value.push(x),
                        }
                        end = value.len();
                    }
                    value.truncate(end);
                }
                if !section.is_empty() {
                    out.push((setting_key(&format!("{section}.{}", name.trim())), value));
                }
            }
        }
    }
    out
}

// ---- the list, where the content is known ----

/// What is known of a file at one moment.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Text<'a> {
    /// There was no file.
    Missing,
    Is(&'a str),
    /// There was one, but what it holds is not known (too big, not text, no copy).
    Unknown,
}

/// One line of the "Runs later" list.
#[derive(Debug, Clone, PartialEq)]
pub struct Later {
    pub entry: &'static Entry,
    /// What is new in it, in a few words. Can quote the file (shortened, keys hidden).
    pub detail: String,
}

/// npm runs these by itself around `npm install`; the last three when that changes what is
/// installed (checked with npm 11).
const INSTALL_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "predependencies", "dependencies", "postdependencies"];
/// Settings one line of the list names; the others are counted.
const SETTINGS_NAMED: usize = 5;

fn quote(s: &str) -> String {
    clip(&hide_secrets(s), 120)
}

/// The install scripts of a package.json. None: it is not one.
fn install_scripts(text: &str) -> Option<Vec<(&'static str, String)>> {
    let v: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    let v = v.as_object()?;
    Some(INSTALL_SCRIPTS.iter().filter_map(|n| Some((*n, v.get("scripts")?.get(n)?.as_str()?.to_string()))).filter(|(_, s)| !s.trim().is_empty()).collect())
}

/// Whether a file that changed from `old` to `new` belongs on the list, and what is new in
/// it. None: not in the catalogue, or nothing in it runs later that did not before.
pub fn look(path: &str, old: Text, new: Text) -> Option<Later> {
    let entry = by_path(path)?.entry;
    let is = |i: usize| entry.id == CATALOGUE[i].id;
    let later = |detail: String| Some(Later { entry, detail });
    if old == new && old != Text::Unknown {
        return None;
    }
    if new == Text::Missing {
        return if is(AI_SETTINGS) && old != Text::Missing { later("Removed, with the rules in it".into()) } else { None };
    }
    let fresh = old == Text::Missing;
    let state = if fresh { "New file" } else { "Changed" };
    if is(PACKAGE_JSON) {
        let Text::Is(text) = new else { return later("AgentWarden cannot read it, so it cannot tell which scripts it runs".into()) };
        let Some(now) = install_scripts(text) else { return later("Not valid JSON, so AgentWarden cannot tell which scripts it runs".into()) };
        let before = match old {
            Text::Is(t) => install_scripts(t),
            Text::Missing => Some(vec![]),
            Text::Unknown => None,
        };
        let lines: Vec<String> = now.iter().filter_map(|(name, run)| {
            let word = match before.as_ref().map(|b| b.iter().find(|(n, _)| n == name)) {
                None => "Has a",
                Some(None) => "New",
                Some(Some((_, was))) if was != run => "Changed",
                _ => return None,
            };
            Some(format!("{word} \"{name}\" script: {}", quote(run)))
        }).collect();
        return if lines.is_empty() { None } else { later(lines.join("; ")) };
    }
    if is(GIT_CONFIG) {
        let Text::Is(text) = new else { return later(format!("{state}; AgentWarden cannot read it")) };
        let before = if let Text::Is(t) = old { config_text(t) } else { vec![] };
        // git itself writes this file all the time: only what is dangerous and new is listed.
        // What runs a program comes before what only changes an address.
        let mut new: Vec<(bool, String)> = config_text(text).into_iter().filter(|kv| !before.contains(kv))
            .filter_map(|(k, v)| git_setting(&k, Some(&v)).map(|p| (p == ELSEWHERE, format!("{} = {}", quote(&k), quote(&v))))).collect();
        new.sort_by_key(|(elsewhere, _)| *elsewhere);
        let more = new.len().saturating_sub(SETTINGS_NAMED);
        let mut lines: Vec<String> = new.into_iter().take(SETTINGS_NAMED).map(|(_, l)| l).collect();
        if more > 0 {
            lines.push(format!("and {more} more"));
        }
        return if lines.is_empty() { None } else { later(format!("{}: {}", if old == Text::Unknown { "Has" } else { "New setting" }, lines.join("; "))) };
    }
    if is(VSCODE_TASKS) && matches!(new, Text::Is(t) if t.to_ascii_lowercase().contains("folderopen")) {
        return later(format!("{state}; a task in it starts when the folder is opened"));
    }
    if is(WORKFLOW) && fresh {
        return later("New workflow".into());
    }
    later(state.into())
}

#[cfg(test)]
mod tests;
