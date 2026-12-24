//! Paths as Guard mode compares them: one spelling for `C:\Users\Me\x`, `~/x`,
//! `$env:USERPROFILE\x`, `%USERPROFILE%\x` and `/c/Users/me/x`, and what a place means
//! (a secret, a system folder, the project, AgentWarden's own files).
//!
//! Everything works on text only. Nothing here touches the disk, so a link inside the
//! project that points elsewhere is judged by its name, not by where it leads.
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;

use super::unix::{self, meant, System};
use crate::event::Severity;
use crate::guard::{Context, GuardConfig};

/// The places of one action, each in the normal form of [`Places::norm`].
pub(crate) struct Places {
    /// Whose rules for names hold, and whose words a question uses.
    pub system: System,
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
    stack: RefCell<Option<Rc<Left>>>,
    /// A command may be in more folders than are told apart.
    lost: Cell<bool>,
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
    stack: Option<Rc<Left>>,
}

/// A folder left with `pushd`, and the ones left before it.
struct Left {
    base: Base,
    alts: Vec<Option<String>>,
    before: Option<Rc<Left>>,
    count: usize,
}

/// The folders one command may be in that are told apart, and those `pushd` leaves behind. (More
/// than that are said to be too many.)
const MAX_FOLDERS: usize = 64;
const MAX_LEFT: usize = 1_000;

/// Forward slashes, `.` and `..` resolved, no slash at the end; lower case when `lower`. On
/// Windows also what only Windows does with a name.
fn tidy_as(s: &str, lower: bool, system: System) -> String {
    let windows = system == System::Windows;
    let mut s = if lower { s.to_lowercase() } else { s.to_string() }.replace('\\', "/");
    for prefix in ["//?/", "file:///", "file://"] {
        if let Some(r) = s.strip_prefix(prefix) {
            s = r.to_string();
        }
    }
    // Git Bash (/c/Users) and WSL (/mnt/c/Users) spellings of a drive.
    let b = s.as_bytes();
    if windows && b.len() >= 2 && b[0] == b'/' && b[1].is_ascii_alphabetic() && (b.len() == 2 || b[2] == b'/') {
        s = format!("{}:{}", &s[1..2], &s[2..]);
    } else if let Some(r) = s.strip_prefix("/mnt/").filter(|r| windows && (r.len() == 1 || r.as_bytes().get(1) == Some(&b'/'))) {
        s = format!("{}:{}", &r[..1], &r[1..]);
    }
    if s.contains("[:") {
        s = without_named_classes(&s);
    }
    let rooted = s.starts_with('/');
    let mut parts: Vec<&str> = vec![];
    for p in s.split('/') {
        // Windows opens "id_rsa::$DATA", "id_rsa." and "id_rsa " as "id_rsa".
        let p = if !windows || (p.len() == 2 && p.ends_with(':')) { p } else { p.split(':').next().unwrap_or(p) };
        let p = if !windows || p.chars().all(|c| c == '.') { p } else { p.trim_end_matches(['.', ' ']) };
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
    // (`a:b` is a name, on every system but Windows.)
    p.starts_with('/') || matches!(p.as_bytes(), [d, b':'] | [d, b':', b'/', ..] if d.is_ascii_alphabetic())
}

/// Whether `p` is `dir` or lies inside it.
pub(crate) fn inside(p: &str, dir: &str) -> bool {
    !dir.is_empty() && (p == dir || (p.starts_with(dir) && (dir.ends_with('/') || p.as_bytes().get(dir.len()) == Some(&b'/'))))
}

/// [`inside`] for two places that may be written differently (see [`meant`]).
fn within(p: &str, dir: &str) -> bool {
    inside(&meant(p), &meant(dir))
}

/// How many signs are compared for one name before it counts as a match. (The name of a file has
/// at most 255 characters, and is done long before that.)
const MAX_COMPARED: usize = 300_000;

/// Whether a shell pattern (`*`, `?`, `[..]`) matches a name. One that takes too long to compare
/// does: better one file too many in a question than one that is missing.
pub(crate) fn glob(pattern: &str, name: &str) -> bool {
    let (mut p, mut n) = (pattern, name);
    // Where a star was, and how far into the name it reaches: only the last one is tried
    // again, so many of them take no longer.
    let mut star: Option<(&str, &str)> = None;
    let mut left = MAX_COMPARED;
    while left > 0 {
        left -= 1;
        if let Some(rest) = p.strip_prefix('*') {
            (star, p) = (Some((rest, n)), rest);
            continue;
        }
        let Some(c) = n.chars().next() else { return p.is_empty() };
        let step = match p.chars().next() {
            // One character, however many bytes it has: `caf?` takes `café`.
            Some('?') => Some(1),
            Some('[') => {
                let set = class(p);
                left = left.saturating_sub(set.map_or(p.len(), |(len, _)| len));
                match set {
                    Some((len, set)) => in_class(set, c).then_some(len),
                    None => (c == '[').then_some(1),
                }
            }
            Some(x) if x == c => Some(x.len_utf8()),
            _ => None,
        };
        match (step, star) {
            (Some(len), _) => (p, n) = (&p[len..], &n[c.len_utf8()..]),
            (None, Some((after, from))) => {
                let from = &from[from.chars().next().map_or(0, char::len_utf8)..];
                (star, p, n) = (Some((after, from)), after, from);
            }
            (None, None) => return false,
        }
    }
    true
}

/// `[[:alpha:]]` and its like as `?`: a colon would end the name of a file on Windows.
fn without_named_classes(s: &str) -> String {
    let (mut out, mut rest) = (String::new(), s);
    while let Some(at) = rest.find('[') {
        let Some((len, set)) = class(&rest[at..]) else { break };
        let named = set.contains("[:");
        out.push_str(if named { &rest[..at] } else { &rest[..at + len] });
        if named {
            out.push('?');
        }
        rest = &rest[at + len..];
    }
    out + rest
}

/// The pattern with something else for every class that names what it does not take (`[!a-z]`).
fn with_left_out(pattern: &str, other: impl Fn(&str) -> String) -> String {
    let (mut out, mut rest) = (String::new(), pattern);
    while let Some(at) = rest.find('[') {
        let Some((len, set)) = class(&rest[at..]) else { break };
        let left_out = set.starts_with(['!', '^']);
        out.push_str(if left_out { &rest[..at] } else { &rest[..at + len] });
        if left_out {
            out.push_str(&other(set));
        }
        rest = &rest[at + len..];
    }
    out + rest
}

/// A `?` for each of them.
pub(crate) fn any_for_left_out(pattern: &str) -> String {
    with_left_out(pattern, |_| "?".into())
}

/// A pattern of PowerShell the way Bash writes it. There is no "not" in PowerShell's brackets:
/// `[!a-z]` is a `!` and the letters. (`[!-a]` is a range there, and any sign here.)
pub(crate) fn of_powershell(pattern: &str) -> String {
    with_left_out(pattern, |set| match set.split_at(1) {
        (_, rest) if rest.is_empty() || rest.starts_with('-') => "?".into(),
        (sign, rest) => format!("[{rest}{sign}]"),
    })
}

/// The `[..]` a pattern starts with: how long it is, and what is in it.
fn class(pattern: &str) -> Option<(usize, &str)> {
    let p = pattern.as_bytes();
    let first = if matches!(p.get(1), Some(b'!' | b'^')) { 2 } else { 1 };
    let mut i = first;
    loop {
        i += match *p.get(i)? {
            // A bracket right at the start stands for itself: `[]a]`, `[!]a]`.
            b']' if i > first => return Some((i + 1, &pattern[1..i])),
            // `[[:alpha:]]`: the bracket inside does not end it. (No such name is long.)
            b'[' if matches!(p.get(i + 1), Some(b':' | b'.' | b'=')) => p[i + 2..p.len().min(i + 20)].windows(2).position(|w| w == [p[i + 1], b']']).map_or(1, |n| n + 4),
            _ => 1,
        };
    }
}

/// Whether `[abc]`, `[a-z]` or `[!a]` takes a character.
fn in_class(set: &str, c: char) -> bool {
    // `[[:alpha:]]` and its like are not worth a list of their own: any character.
    if ["[:", "[.", "[="].iter().any(|named| set.contains(named)) {
        return true;
    }
    let (not, set) = set.strip_prefix(['!', '^']).map_or((false, set), |rest| (true, rest));
    let mut set = set.chars();
    while let Some(from) = set.next() {
        let mut ahead = set.clone();
        let to = match (ahead.next(), ahead.next()) {
            (Some('-'), Some(to)) => {
                set = ahead;
                to
            }
            _ => from,
        };
        if (from..=to).contains(&c) {
            return !not;
        }
    }
    not
}

/// The certificates of the authorities that programs trust: every program reads them, and there
/// is no key in them. `pp`: the path with a slash on both ends.
fn public_certificates(pp: &str, name: &str) -> bool {
    let under = |dirs: &[&str]| dirs.iter().any(|d| pp.contains(d));
    under(&["/etc/ssl/certs/", "/etc/pki/ca-trust/", "/etc/pki/tls/certs/", "/etc/ca-certificates/", "/usr/share/ca-certificates/", "/usr/local/share/ca-certificates/"])
        || matches!(name, "cacert.pem" | "ca-bundle.pem" | "tls-ca-bundle.pem" | "ca-certificates.pem")
        || (name == "cert.pem" && under(&["/etc/ssl/", "/etc/openssl", "/etc/pki/"]))
}

/// Whether a pattern takes names with this ending, whatever comes before it (`*.pe?` and `.pem`).
fn takes_ending(pattern: &str, ending: &str) -> bool {
    let mut p = pattern;
    for c in ending.chars().rev() {
        p = match p.chars().next_back() {
            Some('*') => return true,
            Some('?') => &p[..p.len() - 1],
            // The `[..]` that ends here.
            Some(']') => {
                let mut starts = (p.len().saturating_sub(64)..p.len()).filter(|at| p.as_bytes()[*at] == b'[');
                match starts.find_map(|at| class(&p[at..]).filter(|(len, _)| at + len == p.len()).map(|(_, set)| (at, set))) {
                    Some((at, set)) if in_class(set, c) => &p[..at],
                    _ => return false,
                }
            }
            Some(x) if x == c => &p[..p.len() - x.len_utf8()],
            _ => return false,
        };
    }
    true
}

/// More names than this behind one file filter are too many to look at.
const MAX_ALTERNATIVES: usize = 64;
/// No file filter is this long.
const MAX_FILTER: usize = 4_000;

/// The names a file filter with `{..}` stands for: `*.{env,pem}` is `*.env` and `*.pem`,
/// `{.env}` is `.env`. None: too many of them.
pub(crate) fn alternatives(filter: &str) -> Option<Vec<String>> {
    if filter.len() > MAX_FILTER && filter.contains('{') {
        return None;
    }
    let (mut out, mut todo) = (vec![], vec![filter.to_string()]);
    for _ in 0..4 * MAX_ALTERNATIVES {
        let Some(f) = todo.pop() else { return Some(out) };
        let Some((from, to)) = first_group(&f) else {
            out.push(f);
            continue;
        };
        let (mut depth, mut start) = (0, from + 1);
        for (i, c) in f[..to].char_indices().skip_while(|(i, _)| *i <= from).chain([(to, ',')]) {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                ',' if depth == 0 => {
                    todo.push(format!("{}{}{}", &f[..from], f[start..i].trim(), &f[to + 1..]));
                    start = i + 1;
                }
                _ => {}
            }
            if out.len() + todo.len() > MAX_ALTERNATIVES {
                return None;
            }
        }
    }
    None
}

/// Where the first `{` that is closed again stands, and its `}`.
fn first_group(f: &str) -> Option<(usize, usize)> {
    let mut open = vec![];
    let mut first: Option<(usize, usize)> = None;
    for (i, c) in f.char_indices() {
        match c {
            '{' => open.push(i),
            '}' => {
                if let Some(from) = open.pop().filter(|from| first.is_none_or(|(a, _)| *from < a)) {
                    first = Some((from, i));
                }
            }
            _ => {}
        }
    }
    first
}

/// The path of a folder as it stands in a text that is taken apart at its blanks (`cut`).
fn as_put(folder: &str, cut: bool) -> String {
    folder.chars().map(|c| if cut && CUT_AT.contains(&c) { c } else { super::vars::kept_of_a_folder(c) }).collect()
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

/// Where a shell takes a text apart. (A blank of another kind is a letter to it.)
const CUT_AT: [char; 3] = [' ', '\t', '\n'];

/// [`replace_var`] in a text that keeps its letter case: `%cd%` is `%CD%`, too.
fn put_in(s: &str, name: &str, value: &str) -> String {
    let low = s.to_ascii_lowercase();
    let open = name.ends_with(|c: char| c.is_ascii_alphanumeric());
    let (mut out, mut from) = (String::new(), 0);
    while let Some(at) = low[from..].find(name).map(|k| from + k) {
        let end = at + name.len();
        let ends_here = !open || !low[end..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
        out.push_str(&s[from..at]);
        out.push_str(if ends_here { value } else { &s[at..end] });
        from = end;
    }
    out + &s[from..]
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

/// Those of them that programs write again by themselves (named in docs/features/deletes.md).
const WRITTEN_AGAIN: &[&str] = &["log", "tmp", "pyc", "pyo", "rej", "swp", "o", "class", "pid", "tsbuildinfo"];

/// AgentWarden's own logs, in its data folder.
const OWN_LOGS: [&str; 3] = ["wardend.log", "wardend.previous.log", "wardend-login.log"];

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

/// Endings of key files: what a pattern such as `*.pe?` is tried against.
const KEY_ENDINGS: &[&str] = &[".pem", ".key", ".pfx", ".p12", ".ppk", ".jks", ".keystore", ".kdbx"];

/// Folders full of keys and logins, for a pattern in a folder's place (`~/.s*/*`).
const SECRET_FOLDERS: &[&str] = &[".ssh", ".gnupg", ".aws", ".azure", ".kube"];

/// What lies in any project. A pattern that takes one of these takes ordinary files too, which
/// is everyday work (`*`, `*.json`, `*rc`). One that takes none of them, and a secret, is aimed
/// at the secret (`*.env`, `*credentials*`).
const EVERYDAY_NAMES: &[&str] = &[
    "readme.md", "notes.txt", "index.ts", "app.js", "main.py", "main.rs", "main.go", "index.html", "style.css", "logo.png", "package.json", "settings.json", "data.yaml", "config.yml",
    "cargo.toml", "cache.dat", "data.csv", "server.log", ".gitignore", ".eslintrc", "history.ts", "local.ts", "production.ts", "wallet.ts", "makefile", "dockerfile", "license",
];
const EVERYDAY_ENDINGS: &[&str] = &[
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".json", ".md", ".txt", ".rs", ".py", ".go", ".java", ".kt", ".cs", ".c", ".cpp", ".h", ".rb", ".php", ".swift", ".html", ".css", ".vue", ".svg", ".png",
    ".yml", ".yaml", ".toml", ".xml", ".sql", ".sh", ".ps1", ".log", ".csv", ".lock",
];
const EVERYDAY_FOLDERS: &[&str] = &["src", "lib", "app", "docs", "test", "tests", "public", "scripts", "packages", "components", "node_modules", ".github", ".vscode"];

/// The names of `secret` that a pattern is aimed at. None for a plain name.
fn aimed_at<'a>(pattern: &'a str, secret: &'static [&'static str], everyday: &[&str]) -> impl Iterator<Item = &'static str> + 'a {
    let aimed = pattern.find(['*', '?', '[']).is_some_and(|at| at >= 2 || pattern.starts_with('.') || !everyday.iter().any(|n| glob(pattern, n)));
    secret.iter().copied().filter(move |n| aimed && glob(pattern, n))
}

const USER_FOLDERS: &[&str] = &[
    "Documents", "Desktop", "Downloads", "Pictures", "Music", "Videos", "OneDrive", "AppData", "AppData/Roaming", "AppData/Local", "Movies", "Library", "Library/Application Support", "Library/Preferences",
    "Library/Containers", "Library/Group Containers", "Library/CloudStorage", ".config", ".local", ".local/share",
];

/// Whether `p` may lie in `dir` and only names it by the short names Windows gives long ones:
/// `RUNNER~1` for `runneradmin`, `WA9650~2` where many names begin alike. The disk knows for certain.
fn may_lie_in(p: &str, dir: &str) -> bool {
    let short_for = |name: &str, long: &str| {
        let Some((start, number)) = name.split_once('~').filter(|(s, _)| s.len() > 1) else { return false };
        let long: String = long.chars().filter(|c| !matches!(c, ' ' | '.')).collect();
        let hashed = start.len() == 6 && long.get(..2) == start.get(..2) && start.bytes().skip(2).all(|b| b.is_ascii_hexdigit());
        number.starts_with(|c: char| c.is_ascii_digit()) && (long.starts_with(start) || hashed)
    };
    let mut names = p.split('/');
    p.contains('~') && dir.split('/').all(|d| names.next().is_some_and(|n| n == d || short_for(n, d)))
}

impl Places {
    pub fn new(cwd: Option<&Path>, cfg: &GuardConfig, ctx: &Context) -> Self {
        let system = System::of(&ctx.home.to_string_lossy());
        let t = |p: &Path| tidy_as(&p.to_string_lossy(), true, system);
        let named = |p: &Path| tidy_as(&p.to_string_lossy(), false, system);
        let mut pl = Places {
            system,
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
            stack: RefCell::new(None),
            lost: Cell::new(false),
        };
        pl.other_names = ctx.other_names.iter().map(|(given, real)| (t(given), t(real), named(real))).filter(|(g, r, _)| g != r && g.len() > 1 && is_absolute(g) && is_absolute(r)).collect();
        pl.other_names.sort_by_key(|(g, ..)| std::cmp::Reverse(g.len()));
        // Never as wide as the home folder, Documents or a drive: what lies there is not the project's.
        pl.root = ctx.root.as_deref().map(t).filter(|r| is_absolute(r) && pl.cwd.as_deref().is_some_and(|c| within(c, r)) && pl.precious(r).is_none());
        pl.protected = cfg.protected_paths.iter().filter_map(|p| pl.norm_literal(p)).filter(|p| is_absolute(p)).collect();
        pl
    }

    /// See [`tidy_as`]: the normal form.
    fn tidy(&self, s: &str) -> String {
        tidy_as(s, true, self.system)
    }

    /// Replaces the folder variables of the three shells. The text is already lower case.
    fn expand(&self, s: &str) -> String {
        let h = &self.home;
        let cwd = self.cwd.clone().unwrap_or_default();
        let mut s = s.to_string();
        let roaming = format!("{h}/appdata/roaming");
        let local = format!("{h}/appdata/local");
        // (A Mac's own is a folder in /var/folders. It is the same to the rules: files to throw away.)
        let temp = if self.system == System::Windows { format!("{local}/temp") } else { "/tmp".into() };
        let profile = if self.system == System::Windows { format!("{h}/documents/windowspowershell/microsoft.powershell_profile.ps1") } else { format!("{h}/.config/powershell/microsoft.powershell_profile.ps1") };
        let (config, data, cache) = (format!("{h}/.config"), format!("{h}/.local/share"), format!("{h}/.cache"));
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
            (&["${xdg_config_home:-$home/.config}", "$xdg_config_home", "${xdg_config_home}"], &config),
            (&["${xdg_data_home:-$home/.local/share}", "$xdg_data_home", "${xdg_data_home}"], &data),
            (&["${xdg_cache_home:-$home/.cache}", "$xdg_cache_home", "${xdg_cache_home}"], &cache),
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

    /// Whether the path of the project or of the home folder has a blank in it.
    pub fn has_a_blank(&self) -> bool {
        std::iter::once(&self.home_named).chain(&self.cwd_named).any(|p| p.contains(CUT_AT))
    }

    /// The text with the folders in it whose path has a blank, as the shell puts them there:
    /// `$PWD/old` is `C:/code/my shop/old`. (`~` is taken apart by none, so it stays.)
    pub fn in_full(&self, text: &str, cut: bool) -> String {
        let h = &self.home_named;
        let folders: [(&[&str], String); 4] = [
            (&["%cd%", "${pwd}", "$pwd", "$(pwd)"], self.cwd_named.clone().unwrap_or_default()),
            (&["%homedrive%%homepath%", "%userprofile%", "$env:userprofile", "${env:userprofile}", "$userprofile", "${userprofile}", "${home}", "$home", "%home%"], h.clone()),
            (&["%localappdata%", "$env:localappdata", "$localappdata", "${localappdata}"], format!("{h}/AppData/Local")),
            (&["%appdata%", "$env:appdata", "$appdata", "${appdata}"], format!("{h}/AppData/Roaming")),
        ];
        let mut out = text.to_string();
        for (names, folder) in folders.iter().filter(|(_, f)| f.contains(CUT_AT)) {
            names.iter().for_each(|n| out = put_in(&out, n, &as_put(folder, cut)));
        }
        out
    }

    /// The same for what a program prints that prints whole paths (`realpath x`).
    pub fn whole(&self, text: &str, cut: bool) -> String {
        let text = self.in_full(text, cut);
        let here = match &*self.base.borrow() {
            Base::At(dir) => Some(dir.clone()),
            Base::Project => self.cwd_named.clone(),
            Base::Unknown => None,
        };
        let relative = !text.starts_with(['$', '~', '%', '`']) && !is_absolute(&tidy_as(&text, false, self.system));
        match here.filter(|h| relative && h.contains(CUT_AT)) {
            Some(here) => format!("{}/{text}", as_put(&here, cut)),
            None => text,
        }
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
        let p = self.tidy(&s);
        // (`C:\$Recycle.Bin` is a folder's name, no variable.)
        if shell && (p.replace("/$recycle.bin", "").contains('$') || p.contains('`') || p.matches('%').count() >= 2) {
            return None;
        }
        if is_absolute(&p) {
            return Some(self.real_name(p));
        }
        Some(match (&*self.base.borrow(), &self.cwd) {
            (Base::At(dir), _) | (Base::Project, Some(dir)) => self.tidy(&format!("{dir}/{p}")),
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
        let p = tidy_as(&s, false, self.system);
        let candidate = if is_absolute(&p) {
            let other = self.other_names.iter().find_map(|(given, _, real)| {
                let (start, rest) = (p.get(..given.len())?, p.get(given.len()..)?);
                (start.to_lowercase() == *given && (rest.is_empty() || rest.starts_with('/'))).then(|| format!("{real}{rest}"))
            });
            other.unwrap_or(p)
        } else {
            match (&*self.base.borrow(), &self.cwd_named) {
                (Base::Project, Some(dir)) => tidy_as(&format!("{dir}/{p}"), false, self.system),
                _ => return None,
            }
        };
        (candidate.to_lowercase() == normed).then_some(candidate)
    }

    /// A path whose folder is only known when the command runs, as far as it is written:
    /// its name can still give it away (`$dir/.ssh/id_rsa`).
    pub fn by_name(&self, raw: &str) -> String {
        self.tidy(&raw.trim().trim_matches(|c| c == '"' || c == '\'').to_lowercase())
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
            self.may_be_in(&mut v, before);
        }
    }

    /// One more folder a command can be in; more than are told apart are one that is not known.
    fn may_be_in(&self, list: &mut Vec<Option<String>>, dir: Option<String>) {
        if list.contains(&dir) {
            return;
        }
        let more = list.len() >= MAX_FOLDERS;
        if more {
            self.lost.set(true);
        }
        if !more || !list.contains(&None) {
            list.push(dir.filter(|_| !more));
        }
    }

    /// Whether a command may have been in more folders than were looked at.
    pub fn lost_count(&self) -> bool {
        self.lost.get()
    }

    /// `pushd x`: as `cd x`, and `popd` comes back.
    pub fn push_folder(&self, to: Option<String>, certain: bool) {
        let before = self.stack.borrow_mut().take();
        let count = before.as_ref().map_or(0, |l| l.count) + 1;
        if count > MAX_LEFT {
            self.lost.set(true);
            *self.stack.borrow_mut() = before;
        } else {
            let left = Left { base: self.base.borrow().clone(), alts: self.alts.borrow().clone(), before, count };
            *self.stack.borrow_mut() = Some(Rc::new(left));
        }
        self.change_folder(to, certain);
    }

    pub fn pop_folder(&self) {
        let Some(left) = self.stack.borrow_mut().take() else { return };
        *self.base.borrow_mut() = left.base.clone();
        *self.alts.borrow_mut() = left.alts.clone();
        self.held.borrow_mut().clear();
        *self.stack.borrow_mut() = left.before.clone();
    }

    /// A command ended with `;`, `||` or a new line: what comes next runs also when a change
    /// of folder before it failed.
    pub fn run_anyway(&self) {
        let held: Vec<_> = self.held.borrow_mut().drain(..).collect();
        let mut alts = self.alts.borrow_mut();
        for h in held {
            self.may_be_in(&mut alts, h);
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
            self.may_be_in(&mut alts, d);
        }
    }

    pub fn back_to_project(&self) {
        *self.base.borrow_mut() = Base::Project;
        self.alts.borrow_mut().clear();
        self.held.borrow_mut().clear();
        *self.stack.borrow_mut() = None;
    }

    pub fn in_project(&self, p: &str) -> bool {
        [&self.cwd, &self.root].into_iter().flatten().any(|c| within(p, c))
    }

    /// The same, where the tool does not simply work in the home folder: what lies in there,
    /// keys and logins too, is no project.
    pub fn in_real_project(&self, p: &str) -> bool {
        self.in_project(p) && !self.cwd.as_deref().is_some_and(|c| within(&self.home, c))
    }

    /// Whether `given` is `real`, a file of the project, by the name of a link to the project's
    /// folder, and says nothing more about it. The links that programs look for in the home folder
    /// do (`~/.npmrc` or `~/.config/gh` that lead to a project with settings): they stay theirs.
    pub fn through_a_link(&self, given: &str, real: &str) -> bool {
        let (Some(given), Some(real)) = (self.norm_literal(given), self.norm_literal(real)) else { return false };
        let kind = |p: &str| [true, false].map(|write| self.secret(p, write).map(|(what, _)| what));
        let programs = ["/.", "/library/", "/appdata/"];
        let link = |dir: &String| given.strip_suffix(real.strip_prefix(dir.as_str()).filter(|rest| rest.starts_with('/'))?);
        given != real
            && self.in_real_project(&real)
            && kind(&given) == kind(&real)
            && [&self.cwd, &self.root].into_iter().flatten().filter_map(link).any(|l| self.precious(l).is_none() && !programs.iter().any(|d| format!("{l}/").contains(d)))
    }

    /// Whether it may lie in the project and only names it by short names (see [`may_lie_in`]):
    /// `SHOPPI~1` can also be the folder next to it.
    pub fn may_be_in_project(&self, p: &str) -> bool {
        [&self.cwd, &self.root].into_iter().flatten().any(|c| may_lie_in(p, c))
    }

    /// The project's folder, the one the tool works in, or one between them.
    pub fn whole_project(&self, p: &str) -> bool {
        self.in_project(p) && self.cwd.as_deref().is_some_and(|c| within(c, p))
    }

    /// A folder for throwaway files. A system temp folder never covers the person's own home:
    /// where the home itself lies inside one (some containers and CI machines put it under
    /// /tmp), their projects and files there are still theirs, not throwaway.
    pub fn temp(&self, p: &str) -> bool {
        let own = format!("{}/appdata/local/temp", self.home);
        if inside(p, &own) || may_lie_in(p, &own) {
            return true;
        }
        let in_home = !self.home.is_empty() && within(p, &self.home);
        !in_home && ["/tmp", "/var/tmp", "/var/folders", "/dev/shm", "c:/windows/temp", "c:/temp", "c:/tmp"].iter().any(|t| within(p, t))
    }

    /// AgentWarden's own files, or a hook file it manages.
    pub fn own(&self, p: &str) -> bool {
        self.own.iter().any(|o| within(p, o))
    }

    /// A folder that AgentWarden's own files lie in: deleting or moving it takes them along.
    pub fn above_own(&self, p: &str) -> bool {
        self.own.iter().any(|o| within(o, p) && !within(p, o))
    }

    /// A folder that holds the person's keys and saved logins somewhere inside: the home
    /// folder and what is above it, the folders programs keep their data in, and any
    /// folder with something the person marked as protected.
    pub fn holds_secrets(&self, p: &str) -> bool {
        const FOLDERS: &[&str] = &["appdata", "appdata/roaming", "appdata/local", ".config", ".local", ".local/share", "library", "library/application support", "library/containers", "library/group containers"];
        let h = &self.home;
        let p = &*meant(p);
        p.is_empty() || matches!(p, "/" | "/home" | "/users" | "/root" | "/var/root") || (p.len() == 2 && p.ends_with(':')) || (!h.is_empty() && within(h, p))
            || unix::below_home(p, &meant(h)).is_some_and(|own| FOLDERS.contains(&own))
            || self.protected.iter().any(|d| within(d, p) && !within(p, d))
    }

    /// AgentWarden's own keys (reading them would let a program answer its own questions).
    pub fn own_secret(&self, p: &str) -> bool {
        self.own(p) && (format!("{p}/").contains("/secrets/") || p.ends_with(".token"))
    }

    /// A log of AgentWarden's, which lies beside its keys. The link that signs in to the dashboard
    /// is in it on Windows, and wherever an earlier version ran.
    pub fn own_log(&self, p: &str) -> bool {
        let folder = parent(p).trim_end_matches("/**");
        OWN_LOGS.iter().any(|l| glob(file_name(p), l)) && self.own.iter().any(|o| file_name(o) == "secrets" && parent(o) == folder)
    }

    pub fn session_file(&self, p: &str) -> bool {
        self.session_files.iter().any(|f| meant(f) == meant(p))
    }

    /// Where an AI tool keeps its own notes (plans, memory): writing there is its normal work.
    pub fn tool_notes(&self, p: &str) -> bool {
        TOOL_NOTES.iter().any(|d| within(p, &format!("{}/{d}", self.home)))
    }

    /// One of those notes. (Not a folder of them, and not a conversation, which is kept in a `.jsonl`.)
    pub fn tool_note(&self, p: &str) -> bool {
        self.tool_notes(p) && [".md", ".json", ".txt"].iter().any(|e| p.ends_with(e)) && !p.contains(['*', '?', '['])
    }

    pub fn tool_settings(&self, p: &str) -> bool {
        TOOL_SETTINGS.iter().any(|f| p.ends_with(&format!("/{f}")))
    }

    /// Windows, installed programs, and the Unix system folders.
    pub fn system(&self, p: &str) -> bool {
        let p = &*meant(p);
        // In a container the project itself often lies in one of these.
        let workplace = ["/usr/src", "/usr/local/src", "/usr/share/nginx/html", "/opt", "/var/www"].iter().any(|d| inside(p, d)) && self.in_real_project(p);
        !workplace && (["c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata"].iter().any(|d| inside(p, d)) || unix::system(p))
    }

    /// Whether what lies here belongs to the system itself, or to a program that came with it:
    /// without it something stops working for everybody.
    pub fn system_file(&self, p: &str) -> bool {
        let p = &*meant(p);
        let kept_apart = ["c:/programdata", "/usr/local", "/usr/src", "/opt", "/home/linuxbrew", "/library/logs"].iter().any(|d| inside(p, d));
        !kept_apart && self.system(p)
    }

    /// Something in a cache, which is loaded or built again (see [`unix::cached`]).
    pub fn cached(&self, p: &str) -> bool {
        unix::cached(&meant(p), &meant(&self.home))
    }

    /// Where every program keeps what it can do without.
    pub fn cache_of_all(&self, p: &str) -> bool {
        unix::cache_of_all(&meant(p), &meant(&self.home))
    }

    /// See [`unix::special_file`].
    pub fn special_file(&self, p: &str) -> Option<(Severity, &'static str)> {
        unix::special_file(&meant(p), &meant(&self.home))
    }

    /// An installed program of a Mac (see [`unix::program_bundle`]).
    pub fn program_bundle(&self, p: &str) -> bool {
        unix::program_bundle(&meant(p), &meant(&self.home))
    }

    /// Programs here start by themselves when the person logs in.
    pub fn startup(&self, p: &str) -> bool {
        format!("{p}/").contains("/start menu/programs/startup/")
    }

    /// Files that run every time a terminal opens.
    pub fn shell_profile(&self, p: &str) -> bool {
        let n = file_name(p);
        within(p, &self.home) && (matches!(n, ".bashrc" | ".bash_profile" | ".bash_login" | ".profile" | ".zshrc" | ".zprofile" | ".zshenv") || n.ends_with("profile.ps1"))
    }

    /// A folder whose loss would hurt: the home folder and what is above it, the person's
    /// own folders, a whole drive, the system. Some("your Documents folder").
    pub fn precious(&self, p: &str) -> Option<String> {
        let (p, home) = (&*meant(p), &*meant(&self.home));
        if p == "/" || p.is_empty() || (p.len() == 2 && p.ends_with(':')) {
            return Some("a whole drive".into());
        }
        if p.ends_with("/$recycle.bin") {
            return Some("everything in the Recycle Bin".into());
        }
        if !home.is_empty() && inside(home, p) {
            return Some(if p == home { "your whole home folder".into() } else { "every user's files on this PC".into() });
        }
        match unix::below_home(p, home) {
            Some(".trash" | ".local/share/trash" | ".local/share/trash/files") => return Some("everything in the Trash".into()),
            Some("library/mobile documents" | "library/mobile documents/com~apple~clouddocs") => return Some("everything in your iCloud Drive".into()),
            Some(f) => {
                if let Some(f) = USER_FOLDERS.iter().find(|u| u.eq_ignore_ascii_case(f)) {
                    return Some(format!("{} whole {f} folder", if inside(p, home) { "your" } else { "a" }));
                }
            }
            None => {}
        }
        if ["c:/windows", "c:/program files", "c:/program files (x86)", "c:/programdata"].contains(&p) {
            return Some("a system folder".into());
        }
        unix::precious(p).map(Into::into)
    }

    /// Whether this is, or lies in, a folder of the project that a command rebuilds
    /// (`node_modules`, `target`). Outside the project a folder's name says nothing.
    pub fn junk_dir(&self, p: &str) -> bool {
        let p = &*meant(p);
        let below = |dir: &Option<String>| dir.as_deref().map(meant).filter(|d| inside(p, d)).map(|d| &p[d.len()..]);
        let rel = match below(&self.cwd) {
            Some(rel) => rel,
            None if !is_absolute(p) => p,
            None => match below(&self.root) {
                Some(rel) => rel,
                None => return false,
            },
        };
        rel.split('/').any(is_junk_dir_name)
    }

    /// Whether this is, or lies in, a folder that tools build again in a project next to this one
    /// (`../api/node_modules`). Only the names nobody gives a folder of their own count, and only
    /// where people keep projects: the `node_modules` of an installed program is the program.
    /// Directly in the home folder or on a drive it is asked about, because a search from there
    /// (`find ~ -name node_modules -exec rm -rf {} +`) reaches the installed ones.
    pub fn rebuilt_elsewhere(&self, p: &str) -> bool {
        const NOT_PROJECTS: &[&str] = &["appdata", "library", "applications", "snap", "users", "home", "root", "mnt", "media", "volumes", "var", "srv", "opt"];
        let (p, home) = (&*meant(p), &*meant(&self.home));
        let below = match unix::below_home(p, home) {
            Some(own) if inside(p, home) => own,
            Some(_) => return false,
            None => p.split_once('/').map_or("", |(_, rest)| rest),
        };
        let dirs: Vec<&str> = below.split('/').collect();
        let Some(k) = dirs.iter().position(|d| crate::deletes::rebuilt_folder(d, false)).filter(|k| *k > 0 && is_absolute(p) && !self.system(p)) else { return false };
        let (top, holder) = (dirs[0], dirs[k - 1]);
        let installed = matches!(holder, "lib" | "npm" | "node" | "nodejs" | "global") || holder.starts_with("node-v") || dirs[..k].ends_with(&["resources", "app"]);
        !installed && !top.starts_with('.') && !top.contains(['*', '?', '[']) && !NOT_PROJECTS.contains(&top)
    }

    /// Whether deleting this inside the project is everyday work.
    pub fn junk(&self, p: &str) -> bool {
        // Lists of exact versions are written again by the next install.
        self.junk_dir(p) || matches!(file_name(p), "package-lock.json" | "pnpm-lock.yaml") || file_name(p).rsplit_once('.').is_some_and(|(_, e)| JUNK_EXT.contains(&e))
    }

    /// Whether a program writes it again by itself: then a pattern for it goes without a count and a
    /// copy. A backup (`*.bak`), a list of exact versions (`*.lock`) and a model (`*.obj`) are not that.
    pub fn written_again(&self, p: &str) -> bool {
        self.junk_dir(p) || file_name(p).rsplit_once('.').is_some_and(|(_, e)| WRITTEN_AGAIN.contains(&e))
    }

    /// What a pattern such as `.e*`, `*.pe?` or `~/.s*/id_*` would open, if that is a secret:
    /// the gravest it can be. Only a pattern that begins like a secret's name, or takes no
    /// everyday file besides, is aimed at something: `*` and `*.json` take whatever is there.
    pub fn secret_pattern(&self, p: &str) -> Option<(&'static str, Severity)> {
        let (dirs, name) = (parent(p), file_name(p));
        // Its name decides here, and whether it lies in the project: a short path says both.
        let at = self.cwd.as_deref().filter(|_| self.in_project(p)).unwrap_or("");
        let judge = |rest: String| self.secret(&format!("{at}/{rest}"), false);
        let names = aimed_at(name, SECRET_NAMES, EVERYDAY_NAMES).filter_map(|n| judge(n.into()));
        let takes = |endings: &[&str]| endings.iter().any(|e| takes_ending(name, e));
        let keys = KEY_ENDINGS.iter().filter(|e| name.contains(['*', '?', '[']) && takes_ending(name, e) && !takes(EVERYDAY_ENDINGS)).filter_map(|e| judge(format!("x{e}")));
        let folders = dirs.split('/').flat_map(|d| aimed_at(d, SECRET_FOLDERS, EVERYDAY_FOLDERS)).filter_map(|d| judge(format!("{d}/{name}")));
        names.chain(keys).chain(folders).reduce(|a, b| if b.1 > a.1 { b } else { a })
    }

    /// A search with a file filter (`src/**/*.ts`): the place it starts in, and the filter.
    pub fn search_in(p: &str) -> Option<(&str, &str)> {
        if let Some(filter) = p.strip_prefix("**/") {
            return Some(("", filter));
        }
        p.split_once("/**/")
    }

    /// A place that is a secret itself: a search opens a file it is pointed at whatever its
    /// filters say. (In a folder full of secrets, `~/.ssh`, the filter decides.)
    pub fn secret_place(&self, p: &str) -> Option<(&'static str, Severity)> {
        let holds = |dir: &str| self.secret(&format!("{dir}/x"), false).is_some();
        self.secret(p, false).filter(|_| !holds(p) || holds(parent(p)))
    }

    /// Whether a search through a folder of AgentWarden's (with a file filter, or through all of
    /// it) comes to AgentWarden's own keys, see [`Places::own_secret`].
    pub fn reaches_own_keys(&self, folder: &str, filter: Option<&str>) -> bool {
        let below = self.own(folder) && self.own.iter().any(|o| file_name(o) == "secrets" && within(o, folder));
        let takes = |f: &str| ["api.token", "guard.token", "analyzer.token"].iter().chain(&OWN_LOGS).any(|t| glob(file_name(f), t));
        below && filter.is_none_or(|f| alternatives(f).is_none_or(|all| all.iter().any(|f| takes(f))))
    }

    /// What a secret file or folder is, and how serious it is. `write`: about to be
    /// changed (then the harmless public parts of a key folder count too).
    pub fn secret(&self, p: &str, write: bool) -> Option<(&'static str, Severity)> {
        use Severity::{High, Low, Medium};
        if self.protected.iter().any(|d| within(p, d)) {
            return Some(("a file you marked as protected", High));
        }
        let p = &*meant(p);
        let name = file_name(p);
        // With a slash on both ends, a folder name matches the folder itself and anything in it.
        let pp = format!("/{}/", p.trim_start_matches('/'));
        let under = |dirs: &[&str]| dirs.iter().any(|d| pp.contains(d));
        let public = !write && (name.ends_with(".pub") || matches!(name, "known_hosts" | "known_hosts.old") || (name == "config" && under(&["/.ssh/", "/.aws/"])));
        let found: Option<(&'static str, Severity)> = if let Some(found) = unix::secret(p, self.in_real_project(p)) {
            Some(found)
        } else if under(&["/.ssh/"]) && !under(&["/.ssh/agent/"]) {
            // (`~/.ssh/agent` holds the sockets a running ssh-agent is asked through.)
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
        } else if (name.ends_with(".pem") && (write || !public_certificates(&pp, name))) || name.ends_with(".key") {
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
