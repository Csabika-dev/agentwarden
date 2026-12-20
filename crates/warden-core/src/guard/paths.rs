//! Paths as Guard mode compares them: one spelling for `C:\Users\Me\x`, `~/x`,
//! `$env:USERPROFILE\x`, `%USERPROFILE%\x` and `/c/Users/me/x`, and what a place means
//! (a secret, a system folder, the project, AgentWarden's own files).
//!
//! Everything works on text only. Nothing here touches the disk, so a link inside the
//! project that points elsewhere is judged by its name, not by where it leads.
use std::cell::RefCell;
use std::path::Path;

use crate::event::Severity;
use crate::guard::{Context, GuardConfig};

/// The places of one action, each in the normal form of [`Places::norm`].
pub(crate) struct Places {
    pub home: String,
    /// The folder the tool works in (the project), if it said so.
    pub cwd: Option<String>,
    own: Vec<String>,
    pub own_port: u16,
    protected: Vec<String>,
    session_files: Vec<String>,
    /// Where relative paths start, once a command has changed folder with `cd`.
    base: RefCell<Base>,
}

enum Base {
    /// The folder the tool works in.
    Project,
    At(String),
    /// A folder that is only known when the command runs.
    Unknown,
}

/// Lower case, forward slashes, `.` and `..` resolved, no slash at the end.
fn tidy(s: &str) -> String {
    let mut s = s.to_lowercase().replace('\\', "/");
    for prefix in ["//?/", "file:///", "file://"] {
        if let Some(r) = s.strip_prefix(prefix) {
            s = r.to_string();
        }
    }
    // Git Bash (/c/Users) and WSL (/mnt/c/Users) spellings of a drive.
    let b = s.as_bytes();
    if b.len() >= 2 && b[0] == b'/' && b[1].is_ascii_alphabetic() && (b.len() == 2 || b[2] == b'/') {
        s = format!("{}:{}", &s[1..2], &s[2..]);
    } else if let Some(r) = s.strip_prefix("/mnt/").filter(|r| r.len() == 1 || r.as_bytes().get(1) == Some(&b'/')) {
        s = format!("{}:{}", &r[..1], &r[1..]);
    }
    let rooted = s.starts_with('/');
    let mut parts: Vec<&str> = vec![];
    for p in s.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| !l.ends_with(':') && *l != "..") {
                    parts.pop();
                } else if !rooted && parts.is_empty() {
                    parts.push("..");
                }
            }
            p => parts.push(p),
        }
    }
    let joined = parts.join("/");
    if rooted { format!("/{joined}") } else { joined }
}

pub(crate) fn is_absolute(p: &str) -> bool {
    p.starts_with('/') || p.as_bytes().get(1) == Some(&b':')
}

/// Whether `p` is `dir` or lies inside it.
pub(crate) fn inside(p: &str, dir: &str) -> bool {
    !dir.is_empty() && (p == dir || (p.starts_with(dir) && (dir.ends_with('/') || p.as_bytes().get(dir.len()) == Some(&b'/'))))
}

pub(crate) fn file_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn parent(p: &str) -> &str {
    p.rsplit_once('/').map(|(a, _)| a).unwrap_or("")
}

/// Folders that are rebuilt by a command, and leftovers: deleting them is everyday work.
const JUNK_DIRS: &[&str] = &[
    "node_modules", "target", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit", ".cache", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    "coverage", ".coverage", ".turbo", ".parcel-cache", ".gradle", "tmp", "temp", ".tmp", ".venv", "venv", "obj", ".angular", ".vite", "htmlcov", ".nyc_output",
];
const JUNK_EXT: &[&str] = &["log", "tmp", "pyc", "pyo", "bak", "orig", "rej", "swp", "o", "obj", "class", "lock", "pid", "map", "tsbuildinfo"];

/// Folders under the home folder that an AI tool keeps its own notes in.
const TOOL_NOTES: &[&str] = &[".claude/projects", ".claude/plans", ".claude/todos", ".claude/tasks", ".claude/scratchpad", ".claude/tmp", ".claude/debug", ".claude/shell-snapshots", ".claude/file-history", ".claude/session-env"];

/// Files in a project that hold an AI tool's own settings: a change can switch its checks off.
const TOOL_SETTINGS: &[&str] = &[".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json", ".cursor/hooks.json", ".codex/config.toml", ".codex/hooks.json"];

const USER_FOLDERS: &[&str] = &["documents", "desktop", "downloads", "pictures", "music", "videos", "onedrive", "appdata", "appdata/roaming", "appdata/local"];

impl Places {
    pub fn new(cwd: Option<&Path>, cfg: &GuardConfig, ctx: &Context) -> Self {
        let t = |p: &Path| tidy(&p.to_string_lossy());
        let mut pl = Places {
            home: t(&ctx.home),
            cwd: cwd.map(t).filter(|c| is_absolute(c)),
            own: ctx.own_paths.iter().map(|p| t(p)).filter(|p| !p.is_empty()).collect(),
            own_port: ctx.own_port,
            protected: vec![],
            session_files: ctx.session_files.iter().map(|p| t(p)).collect(),
            base: RefCell::new(Base::Project),
        };
        pl.protected = cfg.protected_paths.iter().filter_map(|p| pl.norm(p)).filter(|p| is_absolute(p)).collect();
        pl
    }

    /// Replaces the folder variables of the three shells. The text is already lower case.
    fn expand(&self, s: &str) -> String {
        let h = &self.home;
        let cwd = self.cwd.clone().unwrap_or_default();
        let mut s = s.to_string();
        if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
            s = format!("{h}{}", &s[1..]);
        }
        let roaming = format!("{h}/appdata/roaming");
        let local = format!("{h}/appdata/local");
        let temp = format!("{local}/temp");
        let profile = format!("{h}/documents/windowspowershell/microsoft.powershell_profile.ps1");
        // Longer names first, so "$homedrive" is not read as "$home" + "drive".
        let vars: &[(&[&str], &str)] = &[
            (&["%homedrive%%homepath%", "$env:homedrive$env:homepath", "%userprofile%", "$env:userprofile", "${env:userprofile}", "$env:home", "${home}", "$home", "%home%"], h),
            (&["%localappdata%", "$env:localappdata", "${env:localappdata}"], &local),
            (&["%appdata%", "$env:appdata", "${env:appdata}"], &roaming),
            (&["%temp%", "%tmp%", "$env:temp", "$env:tmp", "${env:temp}", "$tmpdir", "${tmpdir}"], &temp),
            (&["%systemroot%", "%windir%", "$env:systemroot", "$env:windir"], "c:/windows"),
            (&["%programfiles(x86)%", "${env:programfiles(x86)}"], "c:/program files (x86)"),
            (&["%programfiles%", "$env:programfiles"], "c:/program files"),
            (&["%programdata%", "$env:programdata", "%allusersprofile%", "$env:allusersprofile"], "c:/programdata"),
            (&["%systemdrive%", "$env:systemdrive"], "c:"),
            (&["$profile"], &profile),
        ];
        for (names, value) in vars {
            for n in *names {
                if s.contains(n) {
                    s = s.replace(n, value);
                }
            }
        }
        if !cwd.is_empty() {
            for n in ["%cd%", "${pwd}", "$pwd", "$(pwd)"] {
                s = s.replace(n, &cwd);
            }
        }
        s
    }

    /// The normal form of a path as written in a command or sent by a tool. None: it
    /// contains something that is only known when the command runs (a variable).
    pub fn norm(&self, raw: &str) -> Option<String> {
        let s = raw.trim().trim_matches(|c| c == '"' || c == '\'').to_lowercase();
        if s.is_empty() {
            return None;
        }
        let s = self.expand(&s);
        if s.contains('$') || s.contains('`') || s.matches('%').count() >= 2 {
            return None;
        }
        let p = tidy(&s);
        if is_absolute(&p) {
            return Some(p);
        }
        Some(match (&*self.base.borrow(), &self.cwd) {
            (Base::At(dir), _) | (Base::Project, Some(dir)) => tidy(&format!("{dir}/{p}")),
            // Where it is cannot be said; its name can still give it away (".env").
            _ => p,
        })
    }

    /// A `cd` inside the command: relative paths after it start at `to` (None: a folder
    /// that is only known when the command runs).
    pub fn change_folder(&self, to: Option<String>) {
        *self.base.borrow_mut() = match to {
            Some(dir) if is_absolute(&dir) => Base::At(dir),
            _ => Base::Unknown,
        };
    }

    pub fn back_to_project(&self) {
        *self.base.borrow_mut() = Base::Project;
    }

    pub fn in_project(&self, p: &str) -> bool {
        self.cwd.as_deref().is_some_and(|c| inside(p, c))
    }

    /// A folder for throwaway files.
    pub fn temp(&self, p: &str) -> bool {
        inside(p, &format!("{}/appdata/local/temp", self.home)) || ["/tmp", "/var/tmp", "c:/windows/temp", "c:/temp", "c:/tmp"].iter().any(|t| inside(p, t))
    }

    /// AgentWarden's own files, or a hook file it manages.
    pub fn own(&self, p: &str) -> bool {
        self.own.iter().any(|o| inside(p, o))
    }

    /// AgentWarden's own keys (reading them would let a program answer its own questions).
    pub fn own_secret(&self, p: &str) -> bool {
        self.own(p) && (format!("{p}/").contains("/secrets/") || p.ends_with(".token"))
    }

    pub fn session_file(&self, p: &str) -> bool {
        self.session_files.iter().any(|f| f == p)
    }

    /// Where an AI tool keeps its own notes (plans, memory): writing there is its normal work.
    pub fn tool_notes(&self, p: &str) -> bool {
        TOOL_NOTES.iter().any(|d| inside(p, &format!("{}/{d}", self.home)))
    }

    pub fn tool_settings(&self, p: &str) -> bool {
        TOOL_SETTINGS.iter().any(|f| p.ends_with(&format!("/{f}")))
    }

    /// Windows, installed programs, and the Unix system folders.
    pub fn system(&self, p: &str) -> bool {
        ["c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata", "/etc", "/usr", "/bin", "/sbin", "/boot", "/lib", "/system", "/library"].iter().any(|d| inside(p, d))
    }

    /// Programs here start by themselves when the person logs in.
    pub fn startup(&self, p: &str) -> bool {
        format!("{p}/").contains("/start menu/programs/startup/")
    }

    /// Files that run every time a terminal opens.
    pub fn shell_profile(&self, p: &str) -> bool {
        let n = file_name(p);
        inside(p, &self.home) && (matches!(n, ".bashrc" | ".bash_profile" | ".bash_login" | ".profile" | ".zshrc" | ".zprofile" | ".zshenv") || n.ends_with("profile.ps1"))
    }

    /// A folder whose loss would hurt: the home folder and what is above it, the person's
    /// own folders, a whole drive, the system. Some("your Documents folder").
    pub fn precious(&self, p: &str) -> Option<String> {
        if p == "/" || p.is_empty() || (p.len() == 2 && p.ends_with(':')) {
            return Some("a whole drive".into());
        }
        if !self.home.is_empty() && inside(&self.home, p) {
            return Some(if p == self.home { "your whole home folder".into() } else { "every user's files on this PC".into() });
        }
        if let Some(f) = USER_FOLDERS.iter().find(|f| p == format!("{}/{f}", self.home)) {
            return Some(format!("your whole {} folder", f.split('/').next_back().unwrap_or(f)));
        }
        ["c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata", "/etc", "/usr", "/home", "/users"].contains(&p).then(|| "a system folder".into())
    }

    /// Whether deleting this inside the project is everyday work.
    pub fn junk(&self, p: &str) -> bool {
        let rel = self.cwd.as_deref().and_then(|c| p.strip_prefix(c)).unwrap_or(p);
        rel.split('/').any(|part| JUNK_DIRS.contains(&part)) || file_name(p).rsplit_once('.').is_some_and(|(_, e)| JUNK_EXT.contains(&e))
    }

    /// What a secret file or folder is, and how serious it is. `write`: about to be
    /// changed (then the harmless public parts of a key folder count too).
    pub fn secret(&self, p: &str, write: bool) -> Option<(&'static str, Severity)> {
        use Severity::{High, Low, Medium};
        if self.protected.iter().any(|d| inside(p, d)) {
            return Some(("a file you marked as protected", High));
        }
        let name = file_name(p);
        // With a slash on both ends, a folder name matches the folder itself and anything in it.
        let pp = format!("/{}/", p.trim_start_matches('/'));
        let under = |dirs: &[&str]| dirs.iter().any(|d| pp.contains(d));
        let public = !write && (name.ends_with(".pub") || matches!(name, "known_hosts" | "known_hosts.old" | "config"));
        let found: Option<(&'static str, Severity)> = if under(&["/.ssh/"]) {
            (!public).then_some(("your SSH keys (used to log in to servers)", High))
        } else if under(&["/.gnupg/"]) {
            Some(("your GPG keys", High))
        } else if under(&["/.aws/", "/.azure/", "/.config/gcloud/", "/appdata/roaming/gcloud/", "/.kube/"]) {
            (!public).then_some(("your cloud account login", High))
        } else if under(&["/google/chrome/user data/", "/microsoft/edge/user data/", "/brave-browser/user data/", "/chromium/user data/", "/vivaldi/user data/", "/mozilla/firefox/profiles/", "/opera software/"]) {
            Some(("your browser's saved passwords and logins", High))
        } else if under(&["/microsoft/credentials/", "/microsoft/protect/", "/microsoft/vault/"]) || matches!(name, "shadow" | "ntds.dit") && under(&["/etc/", "/ntds/"]) || under(&["/system32/config/sam/", "/system32/config/security/"]) {
            Some(("passwords saved on this PC", High))
        } else if under(&["/.bitcoin/", "/appdata/roaming/bitcoin/", "/ethereum/keystore/", "/.electrum/", "/appdata/roaming/electrum/", "/appdata/roaming/exodus/", "/atomic/local storage/"]) || name == "wallet.dat" {
            Some(("a crypto wallet", High))
        } else if under(&["/1password/", "/bitwarden/", "/keepass/", "/keepassxc/"]) || name.ends_with(".kdbx") {
            Some(("your password manager's data", High))
        } else if under(&["/discord/local storage/", "/telegram desktop/tdata/", "/slack/local storage/"]) {
            Some(("a chat app's saved login", High))
        } else if under(&["/.claude/.credentials.json/", "/.codex/auth.json/", "/.gemini/oauth_creds.json/", "/github-copilot/hosts.json/", "/github-copilot/apps.json/", "/gh/hosts.yml/", "/.docker/config.json/"]) {
            Some(("a saved login of one of your tools", High))
        } else if matches!(name, ".npmrc" | ".pypirc" | ".netrc" | "_netrc" | ".git-credentials" | ".pgpass" | "credentials.json" | "credentials" | "secrets.json" | "secrets.yaml" | "secrets.yml" | "secrets.toml" | "secret.json" | "token.json")
            || (name.ends_with(".json") && (name.starts_with("client_secret") || name.starts_with("service-account") || name.starts_with("serviceaccount")))
        {
            Some(("a file with saved logins", High))
        } else if matches!(name, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa") || [".pfx", ".p12", ".ppk", ".jks", ".keystore"].iter().any(|e| name.ends_with(e)) {
            Some(("a private key", High))
        } else if name.ends_with(".pem") || name.ends_with(".key") {
            Some(("a key file", if self.in_project(p) { Low } else { Medium }))
        } else if matches!(name, ".bash_history" | ".zsh_history" | "consolehost_history.txt") {
            Some(("your command history (it often contains passwords)", Medium))
        } else if name == ".envrc" || name == ".env" || name.strip_prefix(".env.").is_some_and(|rest| !matches!(rest, "example" | "sample" | "template" | "dist" | "defaults" | "schema" | "tpl")) {
            Some(("a settings file that usually holds passwords and API keys", Medium))
        } else {
            None
        };
        // Inside the project a secret is part of the work: worth a question, not an alarm.
        found.map(|(what, sev)| (what, if self.in_project(p) { sev.min(Medium) } else { sev }))
    }

    /// The folder a pattern such as `Documents\*` empties, if the last part is a pattern.
    pub fn wildcard_parent<'a>(&self, p: &'a str) -> Option<&'a str> {
        file_name(p).contains(['*', '?']).then(|| parent(p))
    }
}
