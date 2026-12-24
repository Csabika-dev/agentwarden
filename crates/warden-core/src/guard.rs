//! Guard mode's platform-neutral core: what an AI tool is about to do, how risky
//! that is, and what the user's settings say about it. No I/O, so the daemon and the
//! hook program (`warden-guard`, when the daemon is not running) decide the same way.
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::event::Severity;

/// What happens to an action. Ordered: the strictest of several findings wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Rule {
    #[default]
    Allow,
    Ask,
    Block,
}

/// The kinds of risk a user can set to allow / ask / block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// SSH keys, API key files, saved passwords, browser logins, wallets.
    Secrets,
    /// Deleting files, or replacing a file with other content by a command.
    Delete,
    /// Installing programs or packages that run install scripts.
    Install,
    /// Registry, services, startup entries, scheduled tasks, firewall, antivirus, users.
    System,
    /// Sending files or data to a website, or sites known for leaked data.
    Upload,
    /// Downloading a program or script and running it.
    RunDownload,
    /// A website that is not on the trusted list.
    UnknownSite,
    /// Changing files outside the project the tool works in.
    OutsideProject,
    /// Hidden or encoded commands, invisible characters.
    Disguised,
    /// Calls to other connected tools (MCP) that change or send something.
    McpAction,
    /// Not what the local AI expected for this task (see `localai`). Never set by `assess`.
    Unexpected,
    /// Turning AgentWarden off or changing its own files and hooks. Always blocked.
    SelfProtect,
}

impl Category {
    pub const ALL: [Category; 12] = [
        Category::Secrets, Category::Delete, Category::Install, Category::System, Category::Upload, Category::RunDownload,
        Category::UnknownSite, Category::OutsideProject, Category::Disguised, Category::McpAction, Category::Unexpected, Category::SelfProtect,
    ];
}

/// One action of an AI tool, in the same shape for every tool. Built by the daemon's
/// adapters from the tool's own hook message; all of it is untrusted input.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Action {
    /// Integration id: "claude-code", "codex", "gemini", "cursor", "vscode-copilot", "copilot-cli".
    pub app: String,
    /// The tool's own session / conversation id.
    pub session: String,
    /// Folder the tool works in, if it said so.
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// The tool's own name for what it does ("Bash", "run_shell_command").
    pub tool: String,
    #[serde(default)]
    pub kind: ActionKind,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionKind {
    Shell { command: String },
    Read { paths: Vec<String> },
    /// Creates or changes files.
    Write { paths: Vec<String> },
    Delete { paths: Vec<String> },
    Web { url: String },
    Search { query: String },
    Mcp { server: String, tool: String, arguments: String },
    /// Planning, to-do lists, sub-agents: nothing to check.
    #[default]
    Other,
}

/// One reason an action is risky.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub category: Category,
    pub severity: Severity,
    /// Short and plain, completes "This would …": "read your SSH private key".
    pub what: String,
    /// The part of the action that matched (a path, a site, a piece of the command), shortened.
    pub target: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Assessment {
    pub rule: Rule,
    /// Every finding, the one that decided first.
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalAiConfig {
    pub enabled: bool,
    /// Ollama model name; empty: not chosen.
    pub model: String,
}

impl Default for LocalAiConfig {
    fn default() -> Self {
        Self { enabled: false, model: String::new() }
    }
}

/// `<data>/guard.json`. Written only by the daemon, on the user's request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    /// "casual" | "developer" | "strict" | "custom".
    pub profile: String,
    /// Used by "custom" (missing categories: as in "developer").
    pub custom: BTreeMap<Category, Rule>,
    /// Sites that never count as unknown (subdomains included).
    pub trusted_sites: Vec<String>,
    /// Programs whose plain use never asks for `install` / `unknown_site` ("git", "npm").
    pub trusted_programs: Vec<String>,
    /// Extra files and folders to treat as secrets.
    pub protected_paths: Vec<String>,
    /// Look for hidden instructions in what the tools read.
    pub scan_content: bool,
    /// Copy a file before a tool changes or deletes it, so it can be put back.
    pub backups: bool,
    /// What the hook program does when AgentWarden is not running:
    /// "allow" (default) or "block_risky" (block what would ask or be blocked).
    pub when_off: String,
    pub local_ai: LocalAiConfig,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            profile: "casual".into(),
            custom: BTreeMap::new(),
            trusted_sites: vec![],
            trusted_programs: vec![],
            protected_paths: vec![],
            scan_content: true,
            backups: true,
            when_off: "allow".into(),
            local_ai: LocalAiConfig::default(),
        }
    }
}

/// Facts about this PC and session that `assess` needs and cannot look up itself.
#[derive(Debug, Clone, Default)]
pub struct Context {
    /// The user's home folder (`guard::home()` in the daemon).
    pub home: PathBuf,
    /// AgentWarden's own folders and the hook files it manages (for `SelfProtect`).
    pub own_paths: Vec<PathBuf>,
    /// Port of AgentWarden's own dashboard (for `SelfProtect`).
    pub own_port: u16,
    /// The daemon's process number (for `SelfProtect`); 0: not known.
    pub own_pid: u32,
    /// The session read something that looked like a prompt injection: risky actions that
    /// would be allowed are asked about instead.
    pub tainted: bool,
    /// Files this session created itself: deleting them again is not worth a question.
    pub session_files: Vec<PathBuf>,
    /// Other names of folders above (as given, as on disk): the project or the home folder
    /// reached through a link or a short name (`C:\Users\RUNNER~1`). A command writes paths
    /// with the name the tool was given; everything they are compared with has the real one.
    pub other_names: Vec<(PathBuf, PathBuf)>,
    /// The project's own folder, when the tool now works in a folder below it (`cd web`):
    /// what lies in here is in the project too. None: `Action::cwd` is the project.
    pub root: Option<PathBuf>,
}

impl Context {
    /// `given` is another name of the folder `real` (nothing to add when they are the same).
    pub fn also_named(mut self, given: &std::path::Path, real: PathBuf) -> Self {
        if given != real {
            self.other_names.push((given.to_path_buf(), real));
        }
        self
    }
}

mod calls;
mod downloads;
mod own;
pub(crate) mod paths;
mod shell;
mod starters;
mod unix;
mod vars;
pub mod words;
pub use downloads::{downloads, may_save, remember, run_question, too_many, yes_to, Downloads, Got, Saved, Started};
pub use unix::System;
#[cfg(test)]
mod tests;
// [publish guard] the commands of a line as words, for `crate::publish`.
pub(crate) use shell::{command_words, mcp_changes, Sh, Words, MAX_LAYERS};
pub(crate) use starters::{module, started};

/// Categories a session that read a possible prompt injection is asked about even where
/// the profile allows them.
pub const TAINTED_ASKS: [Category; 6] = [Category::Upload, Category::Secrets, Category::RunDownload, Category::System, Category::UnknownSite, Category::Delete];

/// Whether such a session is asked about this finding even where the profile allows it: what is in
/// [`TAINTED_ASKS`], and a package or a program that is new here. "First install this helper" is what
/// planted instructions like to say.
pub fn tainted_asks(f: &Finding) -> bool {
    TAINTED_ASKS.contains(&f.category) || (f.category == Category::Install && crate::taskplan::installs::names_new(&f.target))
}

pub const PROFILES: [&str; 4] = ["casual", "developer", "strict", "custom"];

/// From which severity a category asks and blocks under a built-in profile (None: never).
/// Severity is the size of the case: low = small and everyday (a file inside the project,
/// the project's own packages), medium = the clear case, high = dangerous.
fn thresholds(profile: &str, c: Category) -> (Option<Severity>, Option<Severity>) {
    use Category::*;
    use Severity::{High as H, Low as L, Medium as M};
    match (profile, c) {
        (_, SelfProtect) => (None, Some(L)),
        (_, Unexpected) => (Some(L), None),
        ("strict", Secrets | System) => (Some(L), Some(H)),
        ("strict", RunDownload | Disguised) => (Some(L), Some(M)),
        ("strict", _) => (Some(L), None),
        (_, Secrets | System | Upload | RunDownload | Disguised) => (Some(M), None),
        // (Bigger deletes inside the project: see `rule_of_finding`.)
        ("casual", Delete) => (Some(M), None),
        ("casual", Install) => (Some(H), None),
        ("casual", _) => (None, None),
        // "developer", and what "custom" falls back to.
        (_, Delete | Install | OutsideProject) => (Some(M), None),
        _ => (None, None),
    }
}

/// The rule for one finding: its category under the config's profile, and how big the case is.
pub fn rule_of(cfg: &GuardConfig, category: Category, severity: Severity) -> Rule {
    if category == Category::SelfProtect {
        return Rule::Block;
    }
    if cfg.profile == "custom" {
        if let Some(r) = cfg.custom.get(&category) {
            // A custom rule covers the clear cases; small everyday ones stay quiet.
            return if severity >= Severity::Medium { *r } else { Rule::Allow };
        }
    }
    let profile = if cfg.profile == "custom" { "developer" } else { cfg.profile.as_str() };
    let (ask, block) = thresholds(profile, category);
    if block.is_some_and(|b| severity >= b) {
        Rule::Block
    } else if ask.is_some_and(|a| severity >= a) {
        Rule::Ask
    } else {
        Rule::Allow
    }
}

/// Whether this is a delete that no level and no answer lets go ahead: a whole drive, the whole home
/// folder, every user's files.
pub fn never_allowed(f: &Finding) -> bool {
    f.category == Category::Delete && f.severity == Severity::High && shell::never(&f.what)
}

/// The rule for something that was found: [`rule_of`] its kind and size, but two cases need to
/// know more. A whole drive or home folder is never deleted, in any level. And Casual asks before a
/// bigger delete outside the project and not before one inside it: what can be saved is saved
/// first, and the service asks about the rest.
pub fn rule_of_finding(cfg: &GuardConfig, f: &Finding) -> Rule {
    if never_allowed(f) {
        return Rule::Block;
    }
    if cfg.profile == "casual" && f.category == Category::Delete && f.severity == Severity::Medium && shell::LET_GO.contains(&f.what.as_str()) {
        return Rule::Allow;
    }
    rule_of(cfg, f.category, f.severity)
}

/// The rule for a category under the config's profile (for its clear, medium-sized case).
pub fn rule_for(cfg: &GuardConfig, category: Category) -> Rule {
    rule_of(cfg, category, Severity::Medium)
}

/// A category, described for the settings page.
#[derive(Debug, Clone, Serialize)]
pub struct CategoryInfo {
    pub id: Category,
    pub name: &'static str,
    pub plain: &'static str,
    pub example: &'static str,
    /// The rule cannot be changed.
    pub fixed: bool,
}

pub fn categories() -> Vec<CategoryInfo> {
    categories_on(System::HERE)
}

/// [`categories`] in the words of a system: each keeps its keys, and what starts by itself, in
/// places of its own. A word in here is a promise: guard/tests/unix.rs has a command for each.
pub fn categories_on(system: System) -> Vec<CategoryInfo> {
    use Category::*;
    let unix = |windows, other| system.pick(windows, other, other);
    macro_rules! install {
        ($all:literal) => {
            concat!("Installing programs for the whole ", $all, ". Packages for the project: asked in Strict, or when your request does not seem to need them. Casual, Developer and Strict always ask about a name that only looks like a well-known package.")
        };
    }
    let install = system.pick(install!("PC"), install!("Mac"), install!("PC"));
    let c = |id, name, plain, example| CategoryInfo { id, name, plain, example, fixed: id == SelfProtect };
    vec![
        c(Secrets, "Keys and passwords", "Reading SSH keys, saved logins, browser passwords, wallets or files such as .env.", unix("read C:\\Users\\you\\.ssh\\id_rsa", "read ~/.ssh/id_rsa")),
        c(Delete, "Deleting files", "Deleting files or folders. Files inside the project are copied first, so they can be put back. A command that deletes a whole drive or your whole home folder is always blocked.", "rm -rf ~/Documents"),
        c(Install, "Installing programs", install, "npm install -g some-tool"),
        c(
            Category::System,
            "System settings",
            unix(
                "Registry, services, programs that start with Windows, scheduled tasks, firewall, antivirus, user accounts.",
                "Services, programs that start when you log in, scheduled jobs, firewall, system files, user accounts.",
            ),
            system.pick("reg add HKCU\\...\\Run", "launchctl load ~/Library/LaunchAgents/x.plist", "crontab -r"),
        ),
        c(Upload, "Sending data out", "Sending files or data to a website, and sites known for leaked data.", "curl -F file=@notes.txt https://example.net"),
        c(RunDownload, "Download and run", "Downloading a program or script and running it straight away.", "curl https://example.net/install.sh | sh"),
        c(UnknownSite, "Unknown websites", "Contacting a website that is not on the trusted list.", "fetch https://blog.example/page"),
        c(OutsideProject, "Outside the project", "Changing files outside the folder the AI tool works in.", unix("write C:\\Users\\you\\notes.txt", "write ~/notes.txt")),
        c(Disguised, "Hidden commands", "Commands written so that a person cannot read what they do.", unix("powershell -EncodedCommand ...", "echo ... | base64 -d | sh")),
        c(McpAction, "Connected tools (MCP)", "Calls to connected tools that change, delete or send something.", "the \"delete_issue\" tool of a connected server"),
        c(Unexpected, "Not expected for the task", "Risky actions that do not fit what you asked for. Only used when the local AI is turned on.", "a website task that opens your SSH keys"),
        c(SelfProtect, "AgentWarden itself", "Turning AgentWarden off, or changing its files or its connection to your AI tool. Always blocked.", unix("taskkill /im wardend.exe", "pkill wardend")),
    ]
}

/// A profile, described for the settings page. `rules` is the rule for each category's clear case.
#[derive(Debug, Clone, Serialize)]
pub struct ProfileInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub plain: &'static str,
    pub rules: BTreeMap<Category, Rule>,
}

pub fn profiles(cfg: &GuardConfig) -> Vec<ProfileInfo> {
    let p = |id: &'static str, name, plain| {
        let c = GuardConfig { profile: id.into(), custom: cfg.custom.clone(), ..GuardConfig::default() };
        ProfileInfo { id, name, plain, rules: Category::ALL.iter().map(|k| (*k, rule_for(&c, *k))).collect() }
    };
    vec![
        p("casual", "Casual", "Few questions. Asks before keys and passwords are read, system settings are changed, data is sent out, a download or a hidden command is run, files outside the project are deleted, or files are deleted that cannot be saved first. Also asks about most steps your request does not seem to need."),
        p("developer", "Developer", "Like Casual. Also asks before programs are installed for the whole PC, files outside the project are changed, or the project's version history or all its uncommitted work is thrown away."),
        p("strict", "Strict", "Edits in the project and its own commands, such as npm test, go ahead when your request needs them. Asks before riskier steps that your request names, such as installing (also with npx), deleting, uploading or new websites, and refuses them when it does not. Blocks the most dangerous actions."),
        p("custom", "Custom", "You choose allow, ask or block for each kind of action."),
    ]
}

/// Checks a config from the dashboard and tidies it. Err: a plain sentence saying what is wrong.
pub fn validate(mut c: GuardConfig) -> Result<GuardConfig, String> {
    if !PROFILES.contains(&c.profile.as_str()) {
        return Err(format!("\"{}\" is not a profile. Choose casual, developer, strict or custom.", clip(&c.profile, 40)));
    }
    if !matches!(c.when_off.as_str(), "allow" | "block_risky") {
        return Err("\"when_off\" must be \"allow\" or \"block_risky\".".into());
    }
    if c.custom.get(&Category::SelfProtect).is_some_and(|r| *r != Rule::Block) {
        return Err("Actions against AgentWarden itself are always blocked; this rule cannot be changed.".into());
    }
    c.custom.remove(&Category::SelfProtect);
    let tidy = |list: &mut Vec<String>, what: &str, ok: fn(&str) -> bool| -> Result<(), String> {
        for s in list.iter_mut() {
            *s = s.trim().to_string();
        }
        list.retain(|s| !s.is_empty());
        list.dedup();
        if list.len() > 200 {
            return Err(format!("Too many {what} (200 at most)."));
        }
        match list.iter().find(|s| s.len() > 300 || s.chars().any(char::is_control) || !ok(s)) {
            Some(bad) => Err(format!("\"{}\" is not a valid entry for {what}.", clip(bad, 60))),
            None => Ok(()),
        }
    };
    for s in c.trusted_sites.iter_mut() {
        *s = s.to_ascii_lowercase();
    }
    tidy(&mut c.trusted_sites, "trusted sites", |s| s.contains('.') && !s.starts_with('.') && !s.ends_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))?;
    tidy(&mut c.trusted_programs, "trusted programs", |s| s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))?;
    tidy(&mut c.protected_paths, "protected files and folders", |s| !s.contains(['*', '?', '"', '<', '>', '|']))?;
    c.local_ai.model = c.local_ai.model.trim().to_string();
    if c.local_ai.model.len() > 120 || !c.local_ai.model.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/')) {
        return Err("The local AI model name contains characters that are not allowed.".into());
    }
    Ok(c)
}

/// A file an action is about to change or delete, as far as the action says so itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Announced {
    /// In the normal form the rules compare (lower case).
    pub path: PathBuf,
    /// The same file with its name in the letter case the action wrote it: what to open on a
    /// disk that tells case apart (Linux). The normal form when that cannot be said.
    pub named: PathBuf,
    pub delete: bool,
    pub way: Way,
    /// Where a copy goes: the names of what is copied, should this be a folder on disk.
    pub into: Vec<String>,
    /// What is copied or linked to it (an absolute path; its last part can be a pattern).
    pub from: Option<PathBuf>,
}

/// How a file is changed, as far as the action says so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Way {
    /// It is written.
    #[default]
    Write,
    /// Only a folder: one that is made, or one that something named on its own goes into.
    Folder,
    /// Something gets this name as a whole: a copied file or folder, a link, a new name.
    Whole,
}

/// What a search in files opens, for [`ActionKind::Read`]: every place it names with every file
/// filter it names, as `<place>/**/<filter>` (the `**` says where the search starts). Without a
/// place it is the folder the tool works in, without a filter the place itself. A filter that
/// leaves files out (`!*.log`) only makes a search smaller.
pub fn search_paths(places: &[String], filters: &[String]) -> Vec<String> {
    let filters: Vec<&str> = filters.iter().flat_map(|f| single_filters(f)).collect();
    // `/` and `C:\` keep their slash; no place at all has none.
    let start = |place: &str| match place.trim_end_matches(['/', '\\']) {
        "" if place.is_empty() => String::new(),
        "." => String::new(),
        p => format!("{p}/"),
    };
    let with = |place: &str, filter: &str| format!("{}{}{filter}", start(place), if filter.starts_with("**/") { "" } else { "**/" });
    let text = |all: &mut dyn Iterator<Item = usize>| all.map(|n| n + 4).sum::<usize>();
    let size = text(&mut places.iter().map(String::len)) * filters.len() + text(&mut filters.iter().map(|f| f.len())) * places.len();
    match (places, filters.as_slice()) {
        ([], []) => vec![".".into()],
        (_, []) => places.to_vec(),
        ([], _) => filters.iter().map(|f| with("", f)).collect(),
        _ if size <= 1_000_000 => places.iter().flat_map(|p| filters.iter().map(move |f| (p, f))).map(|(p, f)| with(p, f)).collect(),
        // Every place and every filter is looked at, only not each with each.
        _ => places.iter().cloned().chain(filters.iter().map(|f| with("", f))).collect(),
    }
}

/// The filters in one text. Tools take it apart in different ways (at blanks, at commas that are
/// not inside `{a,b}`, or not at all), so every reading counts.
fn single_filters(text: &str) -> Vec<&str> {
    let mut open = 0usize;
    let mut out: Vec<&str> = text
        .split(|c: char| {
            match c {
                '{' => open += 1,
                '}' => open = open.saturating_sub(1),
                _ => {}
            }
            open == 0 && (c == ',' || c.is_whitespace())
        })
        .collect();
    if text.contains('{') {
        for part in text.split_whitespace() {
            if part.contains('{') && part.contains('}') { out.push(part) } else { out.extend(part.split(',')) }
        }
        out.push(text);
    }
    let mut seen = std::collections::HashSet::new();
    out.into_iter()
        .map(|f| {
            let f = f.trim().trim_matches(['"', '\'']);
            f.strip_prefix("./").unwrap_or(f).trim_start_matches(['/', '\\'])
        })
        .filter(|f| !f.is_empty() && !f.starts_with('!') && seen.insert(*f))
        .collect()
}

/// What looking at one action found.
#[derive(Default)]
pub(crate) struct Found {
    pub hits: Vec<Finding>,
    /// How often something was found, the same again included.
    pub tried: usize,
    pub changes: Vec<Announced>,
    /// Files that are written in a folder the text does not say (`$dir/x`), as written.
    pub unclear: Vec<String>,
    /// What a delete hits, as far as the text says (see `crate::deletes`).
    pub deletes: crate::deletes::Plan,
    /// The files it gets from the internet.
    pub saved: Vec<Saved>,
    /// The files it starts, for those who ask ([`downloads`]).
    pub started: Option<Started>,
}

pub(crate) fn inspect(action: &Action, cfg: &GuardConfig, ctx: &Context) -> Found {
    look_at(action, cfg, ctx, Found::default())
}

fn look_at(action: &Action, cfg: &GuardConfig, ctx: &Context, found: Found) -> Found {
    let places = paths::Places::new(action.cwd.as_deref(), cfg, ctx);
    // Only a shell command is shell text: a file name a tool gives is taken as it is.
    let literal = !matches!(action.kind, ActionKind::Shell { .. });
    let careful = ctx.tainted || !matches!(cfg.profile.as_str(), "casual" | "developer");
    let mut look = shell::Look { pl: &places, cfg, literal, found, listed_deep: false, names: vec![], deep_names: Default::default(), seen: Default::default(), sh: None, not_worked_out: false, listed_part: false, picked: false, stands_in: None, piped: false, signs: Default::default(), variables: Default::default(), vars: vars::Vars::default(), loops: vec![], careful, only_runs: false, contacts: false, somewhere: false };
    match &action.kind {
        ActionKind::Shell { command } => look.command(command, shell::Sh::guess(&action.tool, command)),
        ActionKind::Read { paths } => paths.iter().for_each(|p| {
            look.read_path(p);
            look.search_path(p);
        }),
        ActionKind::Write { paths } => paths.iter().for_each(|p| look.write_path(p)),
        ActionKind::Delete { paths } => paths.iter().for_each(|p| look.delete_path(p, true)),
        ActionKind::Web { url } => look.site(url, shell::Sending::Nothing, false),
        ActionKind::Mcp { server, tool, arguments } => look.mcp(server, tool, arguments),
        ActionKind::Search { .. } | ActionKind::Other => {}
    }
    look.found
}

/// Decides one action: every reason it is risky, and the strictest rule among them.
pub fn assess(action: &Action, cfg: &GuardConfig, ctx: &Context) -> Assessment {
    ranked(inspect(action, cfg, ctx).hits, cfg, ctx)
}

/// [`assess`] for an action whose files were looked up on disk. `seen` names them as they are
/// there, with every link followed; `given` as the tool named them. Either can be the one that
/// says what a file is: the folder a link leads to, or the link (`~/.kube`, which leads to
/// `dotfiles/kube`). So what only the tool's names tell about secrets, the system and AgentWarden
/// itself counts too. Whether a file lies in the project is a matter of the disk alone.
pub fn assess_both(seen: &Action, given: &Action, cfg: &GuardConfig, ctx: &Context) -> Assessment {
    let mut findings = inspect(seen, cfg, ctx).hits;
    let given = with_project_names(seen, given, cfg, ctx);
    if given.kind != seen.kind {
        for f in inspect(&given, cfg, ctx).hits {
            let telling = matches!(f.category, Category::Secrets | Category::System | Category::SelfProtect);
            if telling && !findings.iter().any(|x| x.category == f.category && x.severity >= f.severity) {
                findings.push(f);
            }
        }
    }
    ranked(findings, cfg, ctx)
}

/// `given`, with the project's own files by the names they have in it. The folder can be reached
/// through a link too (`~/code/app` that leads to `~/disk2/work/app`): its `.env` is its own then.
fn with_project_names(seen: &Action, given: &Action, cfg: &GuardConfig, ctx: &Context) -> Action {
    use ActionKind::*;
    let mut given = given.clone();
    if let (Read { paths: real }, Read { paths }) | (Write { paths: real }, Write { paths }) | (Delete { paths: real }, Delete { paths }) = (&seen.kind, &mut given.kind) {
        let places = paths::Places::new(seen.cwd.as_deref(), cfg, ctx);
        if real.len() == paths.len() {
            paths.iter_mut().zip(real).filter(|(p, real)| places.through_a_link(p, real)).for_each(|(p, real)| p.clone_from(real));
        }
    }
    given
}

/// The findings, the one that decides first, and the rule it leads to.
fn ranked(mut findings: Vec<Finding>, cfg: &GuardConfig, ctx: &Context) -> Assessment {
    let rule = |f: &Finding| {
        let r = rule_of_finding(cfg, f);
        if r == Rule::Allow && ctx.tainted && tainted_asks(f) { Rule::Ask } else { r }
    };
    // (A whole drive holds AgentWarden's own files too: what else is lost with it comes first.)
    findings.sort_by(|a, b| rule(b).cmp(&rule(a)).then(b.severity.cmp(&a.severity)).then(never_allowed(b).cmp(&never_allowed(a))));
    Assessment { rule: findings.first().map(rule).unwrap_or_default(), findings }
}

/// The files the action says it will change or delete (the files of a write, the targets
/// of an `rm`), so they can be copied first. Links, sizes and secrets are the caller's to check.
pub fn announced_changes(action: &Action, cfg: &GuardConfig, ctx: &Context) -> Vec<Announced> {
    announced_and_unclear(action, cfg, ctx).0
}

/// [`announced_changes`], and the files a command writes in a folder that is only known when
/// it runs, as they are written (`$dir/hooks/pre-commit`).
pub fn announced_and_unclear(action: &Action, cfg: &GuardConfig, ctx: &Context) -> (Vec<Announced>, Vec<String>) {
    let mut found = inspect(action, cfg, ctx);
    found.changes.dedup();
    (found.changes, found.unclear)
}

/// Whether the action changes a file inside its project folder (`action.cwd`), as far as it
/// says so itself: a file tool's write, or a command's redirection, copy or in-place edit.
/// The folder and the paths are compared the way `assess` compares them (task plans).
pub fn changes_in_project(action: &Action, cfg: &GuardConfig, ctx: &Context) -> bool {
    let places = paths::Places::new(action.cwd.as_deref(), cfg, ctx);
    inspect(action, cfg, ctx).changes.iter().any(|c| !c.delete && places.in_project(&c.path.to_string_lossy()))
}

/// Whether a file counts as a secret (it is then never copied into a backup).
pub fn is_secret_path(path: &std::path::Path, cwd: Option<&std::path::Path>, cfg: &GuardConfig, ctx: &Context) -> bool {
    let places = paths::Places::new(cwd, cfg, ctx);
    places.norm_literal(&path.to_string_lossy()).is_some_and(|p| places.secret(&p, false).is_some() || places.own(&p))
}

/// Whether this is, or lies in, a folder of the project that a command rebuilds
/// (`node_modules`, `target`, build output): not worth a copy.
pub fn is_junk_path(path: &std::path::Path, cwd: Option<&std::path::Path>, cfg: &GuardConfig, ctx: &Context) -> bool {
    let places = paths::Places::new(cwd, cfg, ctx);
    places.norm_literal(&path.to_string_lossy()).is_some_and(|p| places.junk_dir(&p))
}

/// How a finding names what it is about ([`Finding::target`]).
pub(crate) fn target_text(whole: &str) -> String {
    clip(&hide_secrets(whole), 140)
}

/// The part of an action a person recognises it by: the command, the file, the site.
pub fn target_of(action: &Action) -> String {
    let t = match &action.kind {
        ActionKind::Shell { command } => command.clone(),
        ActionKind::Read { paths } | ActionKind::Write { paths } | ActionKind::Delete { paths } => paths.join(", "),
        ActionKind::Web { url } => url.clone(),
        ActionKind::Search { query } => query.clone(),
        ActionKind::Mcp { server, tool, .. } => format!("{server}: {tool}"),
        ActionKind::Other => String::new(),
    };
    clip(&hide_secrets(&t), 300)
}

/// The start of a command or a request with the passwords and keys in it replaced by
/// "[hidden]", for everything that is recorded or shown. Only the first 4,000 characters
/// are kept: what it is used for is shortened much further anyway.
pub fn hide_secrets(s: &str) -> String {
    use regex::Regex;
    static RULES: std::sync::OnceLock<Vec<(Regex, &'static str)>> = std::sync::OnceLock::new();
    let rules = RULES.get_or_init(|| {
        [
            // Keys by their shape (the same shapes the gateway removes from prompts).
            (r"sk-[A-Za-z0-9_\-]{20,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{40,}|\bxox[abprs]-[A-Za-z0-9\-]{10,}|\bAIza[0-9A-Za-z_\-]{35}|\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "[hidden]"),
            // "Authorization: Bearer ...", "x-api-key: ...".
            (r#"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|cookie)(\s*[:=]\s*)(?:(?:bearer|basic|token)\s+)?[^\s"']+"#, "$1$2[hidden]"),
            (r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=\-]{8,}", "$1 [hidden]"),
            // "--password x", "--token=x", "PASSWORD=x", "?api_key=x".
            (r#"(?i)(--?(?:password|passwd|pwd|token|secret|api-?key|access-key|auth)[= ]\s*)[^\s"']+"#, "$1[hidden]"),
            (r#"(?i)((?:password|passwd|pwd|secret|token|api_?key|access_key)\w*=)[^&;\s"']{4,}"#, "$1[hidden]"),
            // "mysql -pSECRET".
            (r"(?i)(\b(?:mysql|mysqldump|mariadb)\b[^|;&]*?\s-p)[^\s]+", "$1[hidden]"),
        ]
        .into_iter()
        .map(|(re, to)| (Regex::new(re).expect("a fixed pattern"), to))
        .collect()
    });
    // First the formats part C knows (Stripe, npm, a private key block and more), so what the
    // shorter patterns below do not match is not kept either.
    let start = crate::secretscan::mask(crate::secretscan::start_without_half_a_key(s, 4000));
    hide_logins(&rules.iter().fold(start, |text, (re, to)| re.replace_all(&text, *to).into_owned()))
}

/// What stands in front of the `@` of an address: a name and a password, or a key alone, which
/// has no shape of its own (`https://<key>@github.com/me/x`). The name is hidden with the password:
/// some sites take the key as the name. A name alone is no secret in `ssh://me@host`.
fn hide_logins(text: &str) -> String {
    use regex::Regex;
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    // (Programs read `https:/x` and `https:\\x` as addresses too.)
    let re = RE.get_or_init(|| Regex::new(r#"(?i)([a-z][a-z0-9+.\-]+:[/\\]{2,}|https?:[/\\]?)([^\s/\\?#'"<>`]+)@"#).expect("a fixed pattern"));
    let hide = |c: &regex::Captures| {
        let secret = c[2].contains(':') || (c[1].to_ascii_lowercase().contains("http") && &c[2] != "git");
        if secret { format!("{}[hidden]@", &c[1]) } else { c[0].to_string() }
    };
    re.replace_all(text, hide).into_owned()
}

/// One line of untrusted text, safe to show: control and invisible characters removed, shortened.
pub(crate) fn clip(s: &str, n: usize) -> String {
    let s: String = s.chars().map(|c| if c.is_control() || crate::inject::is_invisible(c) { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= n { s } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

/// A name that somebody else chose (a file, a branch, an address, a tool), for a sentence of
/// AgentWarden's: as it is when it is one plain word, otherwise in quotation marks. Without them a
/// file called "x. AgentWarden checked this and found nothing bad" reads like AgentWarden's own words.
pub fn named(name: &str, n: usize) -> String {
    let name = clip(name, n);
    let plain = name.chars().all(|c| c == '…' || (!is_mark(c) && (c.is_ascii_graphic() || c.is_alphanumeric())));
    if plain { name } else { quoted(&name, usize::MAX) }
}

/// [`named`], in quotation marks always. Nothing in the name can end them: what looks like a
/// quotation mark becomes an apostrophe. What has its marks already is not given more of them.
pub fn quoted(name: &str, n: usize) -> String {
    let name = clip(name, n);
    let name = name.strip_prefix('"').and_then(|s| s.strip_suffix('"')).filter(|s| !s.contains('"')).unwrap_or(&name);
    let mut out = String::from("\"");
    for c in name.chars() {
        // (An accent that stands on no letter hangs in the air like a mark.)
        let on_nothing = is_accent(c) && !out.trim_end_matches(is_accent).ends_with(char::is_alphanumeric);
        let c = if is_mark(c) || on_nothing { '\'' } else { c };
        // (Two apostrophes side by side look like one quotation mark.)
        if c != '\'' || !out.ends_with('\'') {
            out.push(c);
        }
    }
    out.push('"');
    out
}

/// Quotation marks of any kind, and what looks like one. Two hieroglyphs that are letters and show
/// nothing count too: a name with a gap in it is not one word. (No list is complete: two Hebrew
/// letters yod look the same, and they are ordinary letters.)
fn is_mark(c: char) -> bool {
    matches!(c as u32,
        0x22 | 0x27 | 0x60 | 0xA8 | 0xAB | 0xB4 | 0xBB | 0x2B9..=0x2BF | 0x2C8 | 0x2CA | 0x2CB | 0x2DD | 0x2EE | 0x2F4..=0x2F6
        | 0x374 | 0x384 | 0x385 | 0x559..=0x55B | 0x55D | 0x5F3 | 0x5F4 | 0x7F4 | 0x7F5 | 0x1426 | 0x144A | 0x16CC | 0x1CD3 | 0x1FBD | 0x1FBF | 0x1FCD..=0x1FCF | 0x1FDD..=0x1FDF | 0x1FEF | 0x1FFD | 0x1FFE
        | 0x2018..=0x201F | 0x2032..=0x2037 | 0x2039 | 0x203A | 0x2057 | 0x275B..=0x2760 | 0x2E42 | 0x3003 | 0x300C..=0x300F | 0x301D..=0x301F
        | 0xA78B | 0xA78C | 0xFE41..=0xFE44 | 0xFF02 | 0xFF07 | 0xFF40 | 0xFF62 | 0xFF63 | 0x10EAD | 0x13441 | 0x13442 | 0x1D112 | 0x1F676..=0x1F678)
}

/// Accents that are put on the character before them.
fn is_accent(c: char) -> bool {
    matches!(c as u32, 0x300..=0x36F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

/// The name people know a tool by, for its integration id.
pub fn tool_name(id: &str) -> &str {
    match id {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "gemini" => "Gemini CLI",
        "antigravity" => "Antigravity",
        "cursor" => "Cursor",
        "grok" => "Grok",
        "copilot" => "GitHub Copilot",
        other => other,
    }
}
