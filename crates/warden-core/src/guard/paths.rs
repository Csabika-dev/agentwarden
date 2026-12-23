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
    /// The project's own folder, where the tool now works in one below it.
    root: Option<String>,
    /// The same two in the letter case they were given (see [`Places::named`]).
    home_named: String,
    cwd_named: Option<String>,
    /// Other names of folders (as given, as on disk), each in lower case and as written; the
    /// longest first (see [`Context::other_names`]).
    other_names: Vec<(String, String, String)>,
    own: Vec<String>,
    pub own_port: u16,
    pub own_pid: u32,
    protected: Vec<String>,
    session_files: Vec<String>,
    /// Where relative paths start, once a command has changed folder with `cd`.
    base: RefCell<Base>,
    /// Other folders relative paths may start in: a change of folder that can fail and is
    /// followed by a command that runs anyway (`cd x; rm *`). None: one only known when it runs.
    alts: RefCell<Vec<Option<String>>>,
    /// The same, after a change joined by `&&`: they become possible again at the next
    /// command that runs whether or not the ones before it worked (`cd x && rm a; rm b`).
    held: RefCell<Vec<Option<String>>>,
    /// `pushd` / `Push-Location`: where `popd` goes back to.
    stack: RefCell<Vec<(Base, Vec<Option<String>>)>>,
}

#[derive(Clone)]
enum Base {
    /// The folder the tool works in.
    Project,
    At(String),
    /// A folder that is only known when the command runs.
    Unknown,
}

/// Where a command is, and where else it can be.
pub(crate) struct Folder {
    base: Base,
    alts: Vec<Option<String>>,
    held: Vec<Option<String>>,
    stack: Vec<(Base, Vec<Option<String>>)>,
}

/// One more folder a command can be in; more than a few are one that is not known.
fn add_folder(list: &mut Vec<Option<String>>, dir: Option<String>) {
    let dir = if list.len() < 4 { dir } else { None };
    if !list.contains(&dir) {
        list.push(dir);
    }
}

/// Lower case, forward slashes, `.` and `..` resolved, no slash at the end.
fn tidy(s: &str) -> String {
    tidy_as(s, true)
}

/// [`tidy`], lower-cased only when `lower`.
fn tidy_as(s: &str, lower: bool) -> String {
    let mut s = if lower { s.to_lowercase() } else { s.to_string() }.replace('\\', "/");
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
        // Windows opens "id_rsa::$DATA", "id_rsa." and "id_rsa " as "id_rsa".
        let p = if p.len() == 2 && p.ends_with(':') { p } else { p.split(':').next().unwrap_or(p) };
        let p = if p.chars().all(|c| c == '.') { p } else { p.trim_end_matches(['.', ' ']) };
        match p {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| !l.ends_with(':') && *l != "..") {
                    parts.pop();
                } else if !rooted && parts.last().is_none_or(|l| *l == "..") {
                    // Each one counts: `../..` is two folders up, not one.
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

/// Whether a shell pattern (`*`, `?`, `[..]`) matches a name.
pub(crate) fn glob(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.as_bytes(), name.as_bytes());
    // Where a star was, and how far into the name it reaches: only the last one is tried
    // again, so many of them take no longer.
    let (mut i, mut k, mut star) = (0, 0, None);
    if p.len() > 64 {
        return false;
    }
    loop {
        if p.get(i) == Some(&b'*') {
            star = Some((i + 1, k));
            i += 1;
            continue;
        }
        if k == n.len() {
            return i == p.len();
        }
        let step = match p.get(i) {
            Some(b'?') => Some(1),
            Some(b'[') if p[i + 1..].contains(&b']') => p[i + 1..].iter().position(|c| *c == b']').map(|e| e + 2),
            Some(c) if *c == n[k] => Some(1),
            _ => None,
        };
        match (step, star) {
            (Some(s), _) => (i, k) = (i + s, k + 1),
            (None, Some((after, from))) => {
                star = Some((after, from + 1));
                (i, k) = (after, from + 1);
            }
            (None, None) => return false,
        }
    }
}

/// Replaces a variable where its name ends (`$home/x`, not `$homework`).
fn replace_var(s: &str, name: &str, value: &str) -> String {
    let open = name.ends_with(|c: char| c.is_ascii_alphanumeric());
    let (mut out, mut rest) = (String::new(), s);
    while let Some(at) = rest.find(name) {
        let after = &rest[at + name.len()..];
        let ends_here = !open || !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
        out.push_str(&rest[..at]);
        out.push_str(if ends_here { value } else { name });
        rest = after;
    }
    out + rest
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
    "playwright-report", "test-results", "storybook-static",
];
/// Whether a folder of this name (lower case) is one a command rebuilds.
pub(crate) fn is_junk_dir_name(name: &str) -> bool {
    JUNK_DIRS.contains(&name) || name.strip_suffix(".egg-info").is_some_and(|n| !n.is_empty())
}

const JUNK_EXT: &[&str] = &["log", "tmp", "pyc", "pyo", "bak", "orig", "rej", "swp", "o", "obj", "class", "lock", "pid", "map", "tsbuildinfo"];

/// Folders under the home folder that an AI tool keeps its own notes in.
const TOOL_NOTES: &[&str] = &[".claude/projects", ".claude/plans", ".claude/todos", ".claude/tasks", ".claude/scratchpad", ".claude/tmp", ".claude/debug", ".claude/shell-snapshots", ".claude/file-history", ".claude/session-env"];

/// Files in a project that hold an AI tool's own settings: a change can switch its checks off.
const TOOL_SETTINGS: &[&str] = &[".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json", ".cursor/hooks.json", ".codex/config.toml", ".codex/hooks.json"];

/// File names that are secrets wherever they lie: what a pattern such as `.e*` is tried against.
const SECRET_NAMES: &[&str] = &[
    ".env", ".env.local", ".env.production", ".envrc", ".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", ".pgpass", "credentials.json", "credentials", "secrets.json",
    "secrets.yaml", "secrets.yml", "secrets.toml", "secret.json", "token.json", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".bash_history", ".zsh_history", "wallet.dat",
];

/// What a `.env` is called in a question.
pub const ENV_FILE: &str = "a settings file that usually holds passwords and API keys";

const USER_FOLDERS: &[&str] = &["Documents", "Desktop", "Downloads", "Pictures", "Music", "Videos", "OneDrive", "AppData", "AppData/Roaming", "AppData/Local"];

impl Places {
    pub fn new(cwd: Option<&Path>, cfg: &GuardConfig, ctx: &Context) -> Self {
        let t = |p: &Path| tidy(&p.to_string_lossy());
        let named = |p: &Path| tidy_as(&p.to_string_lossy(), false);
        let mut pl = Places {
            home: t(&ctx.home),
            cwd: cwd.map(t).filter(|c| is_absolute(c)),
            root: None,
            home_named: named(&ctx.home),
            cwd_named: cwd.map(named).filter(|c| is_absolute(c)),
            other_names: vec![],
            own: ctx.own_paths.iter().map(|p| t(p)).filter(|p| !p.is_empty()).collect(),
            own_port: ctx.own_port,
            own_pid: ctx.own_pid,
            protected: vec![],
            session_files: ctx.session_files.iter().map(|p| t(p)).collect(),
            base: RefCell::new(Base::Project),
            alts: RefCell::new(vec![]),
            held: RefCell::new(vec![]),
            stack: RefCell::new(vec![]),
        };
        pl.other_names = ctx.other_names.iter().map(|(given, real)| (t(given), t(real), named(real))).filter(|(g, r, _)| g != r && g.len() > 1 && is_absolute(g) && is_absolute(r)).collect();
        pl.other_names.sort_by_key(|(g, ..)| std::cmp::Reverse(g.len()));
        // Never as wide as the home folder, Documents or a drive: what lies there is not the project's.
        pl.root = ctx.root.as_deref().map(t).filter(|r| is_absolute(r) && pl.cwd.as_deref().is_some_and(|c| inside(c, r)) && pl.precious(r).is_none());
        pl.protected = cfg.protected_paths.iter().filter_map(|p| pl.norm_literal(p)).filter(|p| is_absolute(p)).collect();
        pl
    }

    /// Replaces the folder variables of the three shells. The text is already lower case.
    fn expand(&self, s: &str) -> String {
        let h = &self.home;
        let cwd = self.cwd.clone().unwrap_or_default();
        let mut s = s.to_string();
        let roaming = format!("{h}/appdata/roaming");
        let local = format!("{h}/appdata/local");
        let temp = format!("{local}/temp");
        let profile = format!("{h}/documents/windowspowershell/microsoft.powershell_profile.ps1");
        // The pairs first, so "$homedrive$homepath" is taken as a whole. The plain `$NAME`
        // forms are what Git Bash passes on from Windows.
        let vars: &[(&[&str], &str)] = &[
            (&["%homedrive%%homepath%", "$env:homedrive$env:homepath", "$homedrive$homepath", "%userprofile%", "$env:userprofile", "${env:userprofile}", "$userprofile", "${userprofile}", "$env:home", "${home}", "$home", "%home%"], h),
            (&["%localappdata%", "$env:localappdata", "${env:localappdata}", "$localappdata", "${localappdata}"], &local),
            (&["%appdata%", "$env:appdata", "${env:appdata}", "$appdata", "${appdata}"], &roaming),
            (&["%temp%", "%tmp%", "$env:temp", "$env:tmp", "${env:temp}", "$tmpdir", "${tmpdir}", "$temp", "$tmp"], &temp),
            (&["%systemroot%", "%windir%", "$env:systemroot", "$env:windir", "$systemroot", "$windir"], "c:/windows"),
            (&["%programfiles(x86)%", "${env:programfiles(x86)}"], "c:/program files (x86)"),
            (&["%programfiles%", "$env:programfiles", "$programfiles"], "c:/program files"),
            (&["%programdata%", "$env:programdata", "%allusersprofile%", "$env:allusersprofile", "$programdata"], "c:/programdata"),
            (&["%systemdrive%", "$env:systemdrive"], "c:"),
            (&["$profile"], &profile),
        ];
        for (names, value) in vars {
            for n in *names {
                if s.contains(n) {
                    s = replace_var(&s, n, value);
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

    /// The normal form of a path as written in a command. None: it contains something
    /// that is only known when the command runs (a variable).
    pub fn norm(&self, raw: &str) -> Option<String> {
        self.norm_as(raw, true)
    }

    /// The normal form of a path a tool gives as data, not as shell text: `$` and `%` are
    /// ordinary characters of a file name there (`routes/$id.tsx`).
    pub fn norm_literal(&self, raw: &str) -> Option<String> {
        self.norm_as(raw, false)
    }

    fn norm_as(&self, raw: &str, shell: bool) -> Option<String> {
        let mut s = raw.trim().trim_matches(|c| c == '"' || c == '\'').to_lowercase();
        if s.is_empty() {
            return None;
        }
        if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
            s = format!("{}{}", self.home, &s[1..]);
        } else if shell && s.starts_with('~') {
            // `~+` is the folder the command is in; `~-` the one before it and `~name` another
            // person's home folder are only known when the command runs.
            let rest = s.get(2..).unwrap_or("");
            match self.here() {
                Some(here) if s.starts_with("~+") && (rest.is_empty() || rest.starts_with(['/', '\\'])) => s = format!("{here}{rest}"),
                _ if s[1..].starts_with(|c: char| c.is_alphanumeric() || matches!(c, '+' | '-' | '_')) => return None,
                _ => {}
            }
        }
        if shell {
            s = self.expand(&s);
        }
        let p = tidy(&s);
        if shell && (p.contains('$') || p.contains('`') || p.matches('%').count() >= 2) {
            return None;
        }
        if is_absolute(&p) {
            return Some(self.real_name(p));
        }
        Some(match (&*self.base.borrow(), &self.cwd) {
            (Base::At(dir), _) | (Base::Project, Some(dir)) => tidy(&format!("{dir}/{p}")),
            // Where it is cannot be said; its name can still give it away (".env").
            _ => p,
        })
    }

    /// An absolute path (normal form) that starts with another name of a known folder, with
    /// that folder's own name.
    fn real_name(&self, p: String) -> String {
        match self.other_names.iter().find(|(given, ..)| inside(&p, given)) {
            Some((given, real, _)) => format!("{real}{}", &p[given.len()..]),
            None => p,
        }
    }

    /// The file that `normed` (the normal form of `raw`) names, in the letter case `raw` gives
    /// it, for opening it on a disk that tells case apart. The normal form itself when the
    /// two do not name the same place by text (a variable was put in, a `cd` came first).
    pub fn named(&self, raw: &str, normed: &str) -> String {
        self.named_if_known(raw, normed).unwrap_or_else(|| normed.to_string())
    }

    /// As [`Places::named`]; None when the letter case cannot be said. (A name written in
    /// lower case is known, though it is the same text as the normal form.)
    pub fn named_if_known(&self, raw: &str, normed: &str) -> Option<String> {
        let s = raw.trim().trim_matches(|c| c == '"' || c == '\'');
        let s = match s.strip_prefix('~').filter(|r| r.is_empty() || r.starts_with(['/', '\\'])) {
            Some(rest) => format!("{}{rest}", self.home_named),
            None => s.to_string(),
        };
        let p = tidy_as(&s, false);
        let candidate = if is_absolute(&p) {
            let other = self.other_names.iter().find_map(|(given, _, real)| {
                let (start, rest) = (p.get(..given.len())?, p.get(given.len()..)?);
                (start.to_lowercase() == *given && (rest.is_empty() || rest.starts_with('/'))).then(|| format!("{real}{rest}"))
            });
            other.unwrap_or(p)
        } else {
            match (&*self.base.borrow(), &self.cwd_named) {
                (Base::Project, Some(dir)) => tidy_as(&format!("{dir}/{p}"), false),
                _ => return None,
            }
        };
        (candidate.to_lowercase() == normed).then_some(candidate)
    }

    /// A path whose folder is only known when the command runs, as far as it is written:
    /// its name can still give it away (`$dir/.ssh/id_rsa`).
    pub fn by_name(&self, raw: &str) -> String {
        tidy(&raw.trim().trim_matches(|c| c == '"' || c == '\'').to_lowercase())
    }

    /// A `cd` inside the command: relative paths after it start at `to` (None: a folder
    /// that is only known when the command runs).
    /// `certain`: the commands after it run only once it worked (`cd x && ...`); otherwise
    /// they may run where the command was before, and that folder stays possible too.
    pub fn change_folder(&self, to: Option<String>, certain: bool) {
        let before = self.here();
        let new = match to {
            // (No folder has a name this long: thousands of `cd a` one after the other.)
            Some(dir) if is_absolute(&dir) && dir.len() < 4096 => Base::At(dir),
            _ => Base::Unknown,
        };
        *self.base.borrow_mut() = new;
        if before != self.here() || before.is_none() {
            let into = if certain { &self.held } else { &self.alts };
            let mut v = into.borrow_mut();
            add_folder(&mut v, before);
        }
    }

    /// `pushd x`: as `cd x`, and `popd` comes back.
    pub fn push_folder(&self, to: Option<String>, certain: bool) {
        if self.stack.borrow().len() < 16 {
            let saved = (self.base.borrow().clone(), self.alts.borrow().clone());
            self.stack.borrow_mut().push(saved);
        }
        self.change_folder(to, certain);
    }

    pub fn pop_folder(&self) {
        if let Some((base, alts)) = self.stack.borrow_mut().pop() {
            *self.base.borrow_mut() = base;
            *self.alts.borrow_mut() = alts;
            self.held.borrow_mut().clear();
        }
    }

    /// A command ended with `;`, `||` or a new line: what comes next runs also when a change
    /// of folder before it failed.
    pub fn run_anyway(&self) {
        let held: Vec<_> = self.held.borrow_mut().drain(..).collect();
        let mut alts = self.alts.borrow_mut();
        for h in held {
            add_folder(&mut alts, h);
        }
    }

    /// The folder relative paths start in now (None: only known when the command runs).
    fn here(&self) -> Option<String> {
        match &*self.base.borrow() {
            Base::At(dir) => Some(dir.clone()),
            Base::Project => self.cwd.clone(),
            Base::Unknown => None,
        }
    }

    /// A relative path as it would be in each other folder the command may be in (see
    /// `alts`): None for one only known when it runs. Empty for an absolute path.
    pub fn elsewhere(&self, raw: &str) -> Vec<Option<String>> {
        let alts = self.alts.borrow().clone();
        if alts.is_empty() {
            return vec![];
        }
        let saved = self.base.replace(Base::Unknown);
        let rel = self.norm(raw);
        let out = match rel {
            Some(p) if !is_absolute(&p) => alts
                .iter()
                .map(|a| {
                    *self.base.borrow_mut() = match a {
                        Some(dir) => Base::At(dir.clone()),
                        None => Base::Unknown,
                    };
                    self.norm(raw).filter(|p| is_absolute(p))
                })
                .collect(),
            _ => vec![],
        };
        *self.base.borrow_mut() = saved;
        out
    }

    /// Where the command is now, to come back to.
    pub fn place(&self) -> Folder {
        Folder { base: self.base.borrow().clone(), alts: self.alts.borrow().clone(), held: self.held.borrow().clone(), stack: self.stack.borrow().clone() }
    }

    pub fn back_to(&self, f: &Folder) {
        *self.base.borrow_mut() = f.base.clone();
        *self.alts.borrow_mut() = f.alts.clone();
        *self.held.borrow_mut() = f.held.clone();
        *self.stack.borrow_mut() = f.stack.clone();
    }

    /// It can be in any of these now (`cd $X`, where X has several values).
    pub fn in_one_of(&self, all: &[Folder]) {
        let mut dirs: Vec<Option<String>> = vec![];
        for f in all {
            self.back_to(f);
            dirs.push(self.here());
        }
        let last = self.here();
        // A folder with the person's keys is the one to think of when something is read.
        let secret = |d: &Option<String>| d.as_deref().is_some_and(|d| self.secret(&format!("{d}/x"), false).is_some());
        if let Some(k) = dirs.iter().rposition(secret) {
            self.back_to(&all[k]);
        }
        let here = self.here();
        let mut alts = self.alts.borrow_mut();
        for d in dirs.into_iter().chain([last]).filter(|d| *d != here) {
            add_folder(&mut alts, d);
        }
    }

    pub fn back_to_project(&self) {
        *self.base.borrow_mut() = Base::Project;
        self.alts.borrow_mut().clear();
        self.held.borrow_mut().clear();
        self.stack.borrow_mut().clear();
    }

    pub fn in_project(&self, p: &str) -> bool {
        [&self.cwd, &self.root].into_iter().flatten().any(|c| inside(p, c))
    }

    /// The project's folder, the one the tool works in, or one between them.
    pub fn whole_project(&self, p: &str) -> bool {
        self.in_project(p) && self.cwd.as_deref().is_some_and(|c| inside(c, p))
    }

    /// A folder for throwaway files. A system temp folder never covers the person's own home:
    /// where the home itself lies inside one (some containers and CI machines put it under
    /// /tmp), their projects and files there are still theirs, not throwaway.
    pub fn temp(&self, p: &str) -> bool {
        if inside(p, &format!("{}/appdata/local/temp", self.home)) {
            return true;
        }
        let in_home = !self.home.is_empty() && inside(p, &self.home);
        !in_home && ["/tmp", "/var/tmp", "c:/windows/temp", "c:/temp", "c:/tmp"].iter().any(|t| inside(p, t))
    }

    /// AgentWarden's own files, or a hook file it manages.
    pub fn own(&self, p: &str) -> bool {
        self.own.iter().any(|o| inside(p, o))
    }

    /// A folder that AgentWarden's own files lie in: deleting or moving it takes them along.
    pub fn above_own(&self, p: &str) -> bool {
        self.own.iter().any(|o| o != p && inside(o, p))
    }

    /// A folder that holds the person's keys and saved logins somewhere inside: the home
    /// folder and what is above it, the folders programs keep their data in, and any
    /// folder with something the person marked as protected.
    pub fn holds_secrets(&self, p: &str) -> bool {
        let h = &self.home;
        p.is_empty() || p == "/" || (p.len() == 2 && p.ends_with(':')) || (!h.is_empty() && inside(h, p))
            || ["appdata", "appdata/roaming", "appdata/local", ".config"].iter().any(|d| p == format!("{h}/{d}"))
            || self.protected.iter().any(|d| d != p && inside(d, p))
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
        if let Some(f) = p.strip_prefix(self.home.as_str()).and_then(|f| f.strip_prefix('/')).and_then(|f| USER_FOLDERS.iter().find(|u| u.eq_ignore_ascii_case(f))) {
            return Some(format!("your whole {f} folder"));
        }
        ["c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata", "/etc", "/usr", "/home", "/users"].contains(&p).then(|| "a system folder".into())
    }

    /// Whether this is, or lies in, a folder of the project that a command rebuilds
    /// (`node_modules`, `target`). Outside the project a folder's name says nothing.
    pub fn junk_dir(&self, p: &str) -> bool {
        let rel = match &self.cwd {
            Some(c) if inside(p, c) => &p[c.len()..],
            _ if !is_absolute(p) => p,
            _ => match &self.root {
                Some(r) if inside(p, r) => &p[r.len()..],
                _ => return false,
            },
        };
        rel.split('/').any(is_junk_dir_name)
    }

    /// Whether deleting this inside the project is everyday work.
    pub fn junk(&self, p: &str) -> bool {
        // Lists of exact versions are written again by the next install.
        self.junk_dir(p) || matches!(file_name(p), "package-lock.json" | "pnpm-lock.yaml") || file_name(p).rsplit_once('.').is_some_and(|(_, e)| JUNK_EXT.contains(&e))
    }

    /// What a pattern such as `.e*` or `~/.git-cred*` would open, if that is a secret.
    /// Only a pattern that begins like a name is aimed at something: `*` and `*.json`
    /// take whatever is there, which is everyday work.
    pub fn secret_pattern(&self, p: &str) -> Option<(&'static str, Severity)> {
        let (dir, pattern) = (parent(p), file_name(p));
        let begins = pattern.find(['*', '?', '['])?;
        if begins < 2 && !pattern.starts_with('.') {
            return None;
        }
        SECRET_NAMES.iter().filter(|n| glob(pattern, n)).find_map(|n| self.secret(&format!("{dir}/{n}"), false))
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
        let public = !write && (name.ends_with(".pub") || matches!(name, "known_hosts" | "known_hosts.old") || (name == "config" && under(&["/.ssh/", "/.aws/"])));
        let found: Option<(&'static str, Severity)> = if under(&["/.ssh/"]) {
            (!public).then_some(("your SSH keys", High))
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
        } else if under(&["/.claude/.credentials.json/", "/.codex/auth.json/", "/.gemini/oauth_creds.json/", "/github-copilot/hosts.json/", "/github-copilot/apps.json/", "/gh/hosts.yml/", "/.docker/config.json/", "/github cli/hosts.yml/", "/.config/gh/", "/.cargo/credentials.toml/", "/.cargo/credentials/", "/rclone/rclone.conf/", "/.m2/settings.xml/", "/huggingface/token/", "/.terraform.d/credentials.tfrc.json/", "/filezilla/sitemanager.xml/"]) {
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
            Some((ENV_FILE, Medium))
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
