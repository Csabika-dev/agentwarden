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
    /// The session read something that looked like a prompt injection: risky actions that
    /// would be allowed are asked about instead.
    pub tainted: bool,
}

/// The rule for a category under the config's profile.
pub fn rule_for(_cfg: &GuardConfig, category: Category) -> Rule {
    if category == Category::SelfProtect { Rule::Block } else { Rule::Allow }
}

/// Decides one action. STUB: builder "guard" implements it.
pub fn assess(_action: &Action, _cfg: &GuardConfig, _ctx: &Context) -> Assessment {
    Assessment::default()
}
