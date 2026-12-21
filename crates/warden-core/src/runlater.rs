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
use crate::guard::{clip, command_words, hide_secrets, Announced, Sh};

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
}

const fn e(id: &'static str, kind: Kind, phrase: &'static str, asks: bool) -> Entry {
    Entry { id, kind, phrase, asks }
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

/// The catalogue entry for a path, by the path alone. A folder that holds only such files
/// (`.git/hooks`) counts too: a copy can name it as where the file goes.
pub fn by_path(path: &str) -> Option<Hit> {
    let whole = path.replace('\\', "/").to_lowercase();
    let c: Vec<&str> = whole.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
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
        || (plain.contains("git") && (plain.contains("config") || plain.contains("clone")))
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

/// The folders a command only creates: an empty `.husky` runs nothing. Left out when another
/// command of the line may put something into them.
fn only_made(command: &str, tool: &str) -> Vec<String> {
    let all = command_words(command, Sh::guess(tool, command));
    let makes = |w: &[String]| match w.first().map(|p| program(p)).as_deref() {
        Some("mkdir" | "md") => true,
        Some("new-item" | "ni") => w.iter().any(|a| a.eq_ignore_ascii_case("directory")),
        _ => false,
    };
    let others: Vec<String> = all.iter().filter(|w| !makes(&w.words)).flat_map(|w| w.words.iter().skip(1)).map(|w| plain(w)).collect();
    if others.iter().any(|o| o.is_empty() || o == "." || o.contains(['$', '%', '*', '`'])) {
        return vec![];
    }
    let last = |p: &str| p.rsplit('/').next().unwrap_or_default().to_string();
    all.iter()
        .filter(|w| makes(&w.words))
        .flat_map(|w| w.words.iter().skip(1).filter(|a| !a.starts_with('-')).map(|a| plain(a)))
        .filter(|d| !d.is_empty() && !others.iter().any(|o| last(o) == last(d)))
        .collect()
}

/// What Guard mode asks about among the files an action is about to change (`changes`, as
/// `guard::announced_changes` worked them out), each unit once, with the file's own name.
/// `command`: the shell command and the tool's name, when it is one.
pub fn asked(changes: &[Announced], command: Option<(&str, &str)>) -> Vec<(Hit, String)> {
    let mut out: Vec<(Hit, String)> = vec![];
    let mut made: Option<Vec<String>> = None;
    for c in changes {
        let path = c.path.to_string_lossy();
        let Some(h) = by_path(&path).filter(|h| h.entry.asks) else { continue };
        // Taking a hook away makes nothing run. Taking an AI tool's settings away changes
        // what it may do (the rules in them are gone).
        if c.delete && h.entry.id != CATALOGUE[AI_SETTINGS].id {
            continue;
        }
        if let (Some((cmd, tool)), false) = (command, c.delete) {
            let p = plain(&path);
            if made.get_or_insert_with(|| only_made(cmd, tool)).iter().any(|d| p == *d || p.ends_with(&format!("/{d}"))) {
                continue;
            }
        }
        if !out.iter().any(|(x, _)| x.unit == h.unit) {
            out.push((h, c.named.to_string_lossy().into_owned()));
        }
    }
    out
}

/// The question's sentence about at most two files or settings, named, with their fixed
/// words. `more`: how many others the action changes.
pub fn reason(named: &[(String, &str)], more: usize) -> String {
    let named = &named[..named.len().min(2)];
    let mut s = match named {
        [] => return String::new(),
        [(a, x), (b, y)] if x == y => format!("This changes {a} and {b}; each of them {x}"),
        list => format!("This changes {}", list.iter().map(|(n, p)| format!("{n}, which {p}")).collect::<Vec<_>>().join("; and ")),
    };
    match more {
        0 => {}
        1 => s.push_str("; and one more such file"),
        n => s.push_str(&format!("; and {n} more such files")),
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

/// Pagers and editors everybody uses: not worth a question.
const QUIET_PROGRAMS: &[&str] = &["", "cat", "less", "more", "delta", "true", "false", ":", "vi", "vim", "nvim", "nano", "emacs", "notepad", "code"];

/// Section and variable in lower case, what stands between them as written.
fn setting_key(key: &str) -> String {
    match (key.find('.'), key.rfind('.')) {
        (Some(a), Some(b)) if a < b => format!("{}{}{}", key[..a].to_lowercase(), &key[a..b], key[b..].to_lowercase()),
        _ => key.to_lowercase(),
    }
}

/// The fixed words for a setting that is dangerous with this value. None: an everyday one.
pub fn git_setting(key: &str, value: Option<&str>) -> Option<&'static str> {
    const RUNS: &str = "makes git run a program by itself when it is used";
    const ELSEWHERE: &str = "makes git send to or fetch from another address by itself when it is used";
    let k = key.to_lowercase();
    let (section, var) = (k.split('.').next().unwrap_or_default(), k.rsplit('.').next().unwrap_or_default());
    let parts = k.split('.').count();
    // Not known (it comes from another command): treated as the worst it can be.
    let v = value.map(|v| v.trim().to_lowercase());
    let everyday = v.as_deref().is_some_and(|v| QUIET_PROGRAMS.contains(&program(v.split_whitespace().next().unwrap_or_default()).as_str()) && !v.contains([';', '|', '&', '$', '`', '\n', '<', '>', '(']));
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
        ("gpg", "program") | ("interactive", "difffilter") | ("uploadpack", "packobjectshook") | ("remote", "uploadpack" | "receivepack" | "vcs") => Some(RUNS),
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
    let (mut rest, mut rename, mut i) = (Vec::<&str>::new(), false, 0);
    while i < args.len() {
        let a = args[i].as_str();
        if CONFIG_TAKES.contains(&a) {
            i += 2;
            continue;
        }
        if CONFIG_READS.contains(&a) {
            return None;
        }
        rename |= a == "--rename-section";
        // After the setting's name everything is its value, but for an option git knows.
        if !a.starts_with('-') || (!rest.is_empty() && !matches!(a, "--add" | "--replace-all" | "--global" | "--local" | "--system" | "--worktree" | "--append" | "--all" | "--fixed-value" | "--bool" | "--int" | "--path")) && !a.starts_with("--type=") && !a.starts_with("--file=") {
            rest.push(a);
        }
        i += 1;
    }
    match rest.first().copied() {
        Some("set") => {
            rest.remove(0);
        }
        Some("rename-section") => {
            rest.remove(0);
            rename = true;
        }
        Some("get" | "list" | "unset" | "remove-section" | "edit" | "get-color" | "get-colorbool") => return None,
        _ => {}
    }
    if rename {
        // A harmless section turned into one that runs programs.
        let to = rest.get(1)?;
        let section = to.split('.').next().unwrap_or_default().to_lowercase();
        return matches!(section.as_str(), "alias" | "core" | "filter" | "diff" | "merge" | "credential" | "url" | "include" | "includeif" | "gpg" | "pager" | "sequence")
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

/// The settings in the text of a git config file: `(key, value)`, the key as [`Setting`] has it.
fn config_text(text: &str) -> Vec<(String, String)> {
    let (mut section, mut out) = (String::new(), vec![]);
    let text = text.replace("\\\r\n", "").replace("\\\n", "");
    for line in text.lines() {
        let mut l = line.trim();
        if l.starts_with('[') {
            // The first setting may follow on the same line.
            let mut quoted = false;
            let Some(end) = l.char_indices().skip(1).find_map(|(i, c)| {
                quoted ^= c == '"';
                (c == ']' && !quoted).then_some(i)
            }) else { continue };
            let head = &l[1..end];
            section = match head.split_once('"') {
                Some((s, sub)) => format!("{}.{}", s.trim().to_lowercase(), sub.trim_end().trim_end_matches('"').replace("\\\\", "\\")),
                None => head.trim().to_string(),
            };
            l = l[end + 1..].trim();
        }
        if l.is_empty() || l.starts_with(['#', ';']) || section.is_empty() {
            continue;
        }
        let (k, v) = l.split_once('=').unwrap_or((l, "true"));
        let v = v.trim();
        out.push((setting_key(&format!("{section}.{}", k.trim())), v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v).to_string()));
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

/// npm runs these by itself around `npm install`.
const INSTALL_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"];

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
        let lines: Vec<String> = config_text(text).into_iter().filter(|kv| !before.contains(kv)).filter(|(k, v)| git_setting(k, Some(v)).is_some()).take(5)
            .map(|(k, v)| format!("{} = {}", quote(&k), quote(&v))).collect();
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
