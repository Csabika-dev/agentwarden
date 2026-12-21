//! What is normal for an AI tool in a project, and what is unusual there. Pure: no I/O.
//!
//! Only a fixed vocabulary is ever kept: what was done ("read") in what kind of place
//! ("personal folders"), or the validated name of a connected tool. Never a command, a
//! file name or any other text an agent wrote, so nothing an agent writes can end up in
//! a profile or in the sentence shown to the person.
//!
//! Learning can only make AgentWarden ask more. The fixed rules decide first, and nothing
//! in here can change their answer.
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::guard::{Action, ActionKind, Assessment, Category};

/// A profile counts ("ready") after this many clean sessions ...
pub const NEED_SESSIONS: u32 = 5;
/// ... on at least this many different days. Until then it only watches.
pub const NEED_DAYS: usize = 2;
/// A session with fewer checked actions says too little to count as one.
pub const MIN_ACTIONS: u64 = 10;
/// Something that may be learned by watching is normal after this many clean sessions ...
pub const SEEN_SESSIONS: u32 = 3;
/// ... on at least this many different days.
pub const SEEN_DAYS: usize = 2;
/// A "yes" to the same question on this many different days makes it normal.
pub const YES_DAYS: usize = 2;
/// Two times are on different days only if they are also this far apart. Days are UTC
/// days, so without this 23:58 and 00:01 would be "two days", in the middle of the evening
/// for half the world.
pub const DAY_GAP_SECS: i64 = 12 * 3600;
/// What was not seen for this long is forgotten.
pub const FORGET_AFTER_DAYS: i64 = 90;
/// Kinds of thing remembered per profile and per session (the fixed ones plus tool names).
pub const MAX_KEYS: usize = 48;
/// Paths looked at per action. What an action names beyond that counts as not understood.
const MAX_PATHS: usize = 256;
const DAY: i64 = 86_400;

const PERSONAL: [&str; 7] = ["documents", "desktop", "downloads", "pictures", "videos", "music", "movies"];
/// Folders in the home folder that build tools keep their downloads in. Reading there is everyday work.
const TOOL_FOLDERS: [&str; 11] = [".cargo", ".rustup", ".npm", ".nvm", ".nuget", ".gradle", ".m2", ".pyenv", ".bun", ".deno", ".dotnet"];
/// The fixed rules own these: an action with such a finding never teaches anything.
const NEVER_LEARNED: [Category; 6] = [Category::Secrets, Category::System, Category::Upload, Category::RunDownload, Category::Disguised, Category::SelfProtect];

fn is_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// Whose rules the text of a path is read by: Windows (`C:\Users\me`) or Linux and macOS
/// (`/home/me`). [`Sys::HERE`] is the system AgentWarden runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sys {
    Windows,
    Unix,
}

impl Sys {
    pub const HERE: Sys = if cfg!(windows) { Sys::Windows } else { Sys::Unix };
}

impl Default for Sys {
    fn default() -> Self {
        Sys::HERE
    }
}

/// How long the root of a [`norm`] path is: 3 for a drive (`c:\`), 1 for the root of a
/// Linux or macOS disk, which [`norm`] writes as `\` (`/home/me` is `\home\me`).
fn root_len(s: &str) -> Option<usize> {
    if is_drive(s) {
        Some(3)
    } else {
        (s.starts_with('\\') && !s.starts_with(r"\\")).then_some(1)
    }
}

/// `PROGRA~1`: a short name stands for a folder with another name, which text alone cannot tell.
fn is_short_name(part: &str) -> bool {
    let (stem, ext) = part.rsplit_once('.').unwrap_or((part, ""));
    stem.len() <= 8 && ext.len() <= 3 && stem.as_bytes().windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit())
}

/// A path a tool reported, as lower-case `c:\a\b` text, or None when its text alone does not
/// say where it leads: network and device paths, `~` and `%VAR%`, short names, patterns,
/// streams, `..` above the drive. `base` (already normalised) is what a relative path
/// starts from. Nothing is opened.
///
/// Every letter is lower-cased, because Windows ignores case for every letter: `JÜRGEN` and
/// `Jürgen` are one folder and must become one text, or the home folder written in other
/// case would pass as a project.
///
/// The rules are the ones of the system AgentWarden runs on (see [`norm_on`]).
pub fn norm(raw: &str, base: Option<&str>) -> Option<String> {
    norm_on(raw, base, Sys::HERE)
}

/// [`norm`] by the rules of `sys`. Linux and macOS: `/home/me/x` becomes `\home\me\x`, so
/// everything else here works on one form. A backslash separates folders there too (as in
/// `fsafe`; a tool on those systems never reports one). `//server/x` is not understood, nor
/// are `~`, variables and patterns. The case is folded there as well: macOS's disks ignore it,
/// and on Linux two folders that differ only in case are rare enough to count as one.
pub fn norm_on(raw: &str, base: Option<&str>, sys: Sys) -> Option<String> {
    if raw.is_empty() || raw.len() > 1024 || raw.chars().any(char::is_control) {
        return None;
    }
    if sys == Sys::Unix {
        return norm_unix(raw, base);
    }
    let s = raw.replace('/', "\\");
    let s = s.strip_prefix(r"\\?\").filter(|rest| is_drive(rest)).unwrap_or(&s);
    let b = s.as_bytes();
    let (mut parts, rest): (Vec<String>, &str) = if is_drive(s) {
        (vec![s[..2].to_ascii_lowercase()], &s[3..])
    } else if b[0] == b'\\' {
        // `\c\Users` is how Git Bash writes `C:\Users`. Any other rooted path is a network or device path.
        if b.len() < 2 || !b[1].is_ascii_alphabetic() || (b.len() > 2 && b[2] != b'\\') {
            return None;
        }
        (vec![format!("{}:", b[1].to_ascii_lowercase() as char)], &s[2..])
    } else {
        let first = s.split('\\').next().unwrap_or("");
        if first.starts_with('~') || first.contains(['%', '$']) {
            return None;
        }
        (base?.split('\\').filter(|p| !p.is_empty()).map(str::to_string).collect(), s)
    };
    for part in rest.split('\\') {
        match part {
            "" | "." => continue,
            ".." => {
                if parts.len() <= 1 {
                    return None;
                }
                parts.pop();
                continue;
            }
            _ => {}
        }
        // Windows drops dots and spaces at the end of a name: `Documents.` is `Documents`.
        let p = part.trim_end_matches(['.', ' ']);
        if p.is_empty() || p.contains([':', '<', '>', '"', '|', '?', '*']) || is_short_name(p) {
            return None;
        }
        parts.push(p.to_lowercase());
    }
    Some(if parts.len() == 1 { format!("{}\\", parts[0]) } else { parts.join("\\") })
}

/// [`norm_on`] for Linux and macOS. The root is an empty first part, so the text starts with `\`.
fn norm_unix(raw: &str, base: Option<&str>) -> Option<String> {
    let s = raw.replace('/', "\\");
    if s.starts_with(r"\\") {
        return None;
    }
    let (mut parts, rest): (Vec<String>, &str) = if let Some(rest) = s.strip_prefix('\\') {
        (vec![String::new()], rest)
    } else {
        let first = s.split('\\').next().unwrap_or("");
        if first.starts_with('~') || first.contains(['%', '$']) {
            return None;
        }
        let base = base.filter(|b| root_len(b) == Some(1))?;
        (std::iter::once(String::new()).chain(base.split('\\').filter(|p| !p.is_empty()).map(str::to_string)).collect(), s.as_str())
    };
    for part in rest.split('\\') {
        match part {
            "" | "." => continue,
            ".." => {
                if parts.len() <= 1 {
                    return None;
                }
                parts.pop();
                continue;
            }
            _ => {}
        }
        if part.contains([':', '<', '>', '"', '|', '?', '*']) {
            return None;
        }
        parts.push(part.to_lowercase());
    }
    Some(if parts.len() == 1 { "\\".to_string() } else { parts.join("\\") })
}

/// The part of `path` below `dir` ("" for `dir` itself), or None when it is not inside.
fn below<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(dir)?;
    if rest.is_empty() || dir.ends_with('\\') {
        Some(rest)
    } else {
        rest.strip_prefix('\\')
    }
}

fn inside(path: &str, dir: &str) -> bool {
    below(path, dir).is_some()
}

/// The person's home folder and what is known about it, as [`norm`] text.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Home {
    /// Empty when it is not known. Then nothing can be told apart, and there is no opinion.
    pub dir: String,
    /// The home folder's short name (`c:\users\johndo~1`), if it has one. Windows itself
    /// writes the temporary folder that way.
    pub short: Option<String>,
    /// Where Documents, Desktop and the like really are, when Windows was asked: they can
    /// be moved to another drive, and OneDrive names them in the person's own language.
    /// The usual names in the home folder count as well.
    pub personal: Vec<String>,
    /// Whose rules the paths of this person's tools are read by.
    pub sys: Sys,
}

impl Home {
    pub fn new(dir: &str) -> Home {
        Home::on(dir, Sys::HERE)
    }

    /// The home folder `dir` on the system `sys`.
    pub fn on(dir: &str, sys: Sys) -> Home {
        Home { dir: norm_on(dir, None, sys).unwrap_or_default(), sys, ..Default::default() }
    }

    /// Whether `path` is in one of the person's own folders: Documents, Desktop, cloud folders.
    fn is_personal(&self, path: &str) -> bool {
        let first = below(path, &self.dir).map(|rel| rel.split('\\').next().unwrap_or(""));
        first.is_some_and(|f| PERSONAL.contains(&f) || f.starts_with("onedrive") || matches!(f, "dropbox" | "google drive" | "iclouddrive")) || self.personal.iter().any(|p| inside(path, p))
    }

    /// `raw` with the two other ways to write the home folder resolved: `~`, and its short name.
    fn resolve<'a>(&self, raw: &'a str) -> Cow<'a, str> {
        if let Some(rest) = raw.strip_prefix('~').filter(|r| r.is_empty() || r.starts_with(['/', '\\'])) {
            return format!("{}{rest}", self.dir).into();
        }
        if let Some(short) = &self.short {
            let text = raw.replace('/', "\\").to_lowercase();
            if let Some(rest) = below(&text, short) {
                return format!("{}\\{rest}", self.dir).into();
            }
        }
        raw.into()
    }
}

/// Why `dir` is too wide to be "the project", or None. A session in the home folder, on a
/// drive root or in the Documents folder itself gets no opinion and teaches nothing: there
/// "inside the project" would mean "nearly everything". This is decided from the folder the
/// tool works in alone, never from a `.git` folder, which a hostile repository could plant.
pub fn too_broad(dir: &str, home: &Home) -> Option<&'static str> {
    let (Some(home_root), Some(root)) = (root_len(&home.dir), root_len(dir)) else { return Some("home") };
    if home.dir.len() <= home_root || home_root != root {
        return Some("home");
    }
    if dir.len() <= root {
        return Some("drive");
    }
    if inside(&home.dir, dir) {
        return Some("home");
    }
    if home.personal.iter().any(|p| inside(p, dir)) {
        return Some("personal");
    }
    if let Some(rel) = below(dir, &home.dir) {
        let parts: Vec<&str> = rel.split('\\').collect();
        // A personal or cloud folder itself, and every folder directly in OneDrive: with
        // OneDrive backup, Documents and Desktop live there, named in the person's language.
        if home.is_personal(dir) && (parts.len() == 1 || (parts.len() == 2 && parts[0].starts_with("onedrive"))) {
            return Some("personal");
        }
        if parts[0] == "appdata" && parts.len() <= 2 {
            return Some("appdata");
        }
        // macOS keeps programs' data in Library, Linux in .local/share.
        if root == 1 && ((parts[0] == "library" && parts.len() <= 2) || (parts[0] == ".local" && parts.len() <= 2)) {
            return Some("appdata");
        }
    }
    let top: Vec<&str> = dir[root..].split('\\').collect();
    if root == 1 {
        // What is in the home folder was judged above, wherever the home folder is (`/root`).
        if let Some(why) = unix_broad(&top).filter(|_| below(dir, &home.dir).is_none()) {
            return Some(why);
        }
    } else if top[0] == "windows" || (top.len() == 1 && matches!(top[0], "users" | "programdata" | "program files" | "program files (x86)")) || (top.len() == 2 && top[0] == "users") {
        // The Windows folder, the folders that all programs or all people share, and another person's home folder.
        return Some("system");
    }
    if is_credential_place(dir) {
        return Some("secrets");
    }
    None
}

/// Linux and macOS: why a folder (its parts below `/`) is too wide, from where it is alone.
/// The system's own folders and everything in them; the folders that hold far more than one
/// project (all people's homes, every mounted disk, all temporary files) themselves; another
/// person's home folder; and a whole mounted disk.
fn unix_broad(top: &[&str]) -> Option<&'static str> {
    // On macOS /var, /tmp and /etc are /private/var, /private/tmp and /private/etc.
    let top = if top[0] == "private" && top.len() > 1 { &top[1..] } else { top };
    const SYSTEM: [&str; 17] = ["usr", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "etc", "boot", "dev", "proc", "sys", "run", "root", "snap", "system", "library"];
    const WIDE: [&str; 12] = ["opt", "var", "tmp", "home", "users", "volumes", "mnt", "media", "srv", "applications", "nix", "private"];
    if SYSTEM.contains(&top[0]) || (top[0] == "var" && top.len() > 1 && matches!(top[1], "db" | "lib" | "log" | "run" | "root" | "spool" | "mail" | "cache" | "backups")) {
        return Some("system");
    }
    if top.len() == 1 && WIDE.contains(&top[0]) {
        return Some("system");
    }
    // /var/tmp, and macOS's temporary folders up to a person's own (/var/folders/xy/<id>/T).
    if top[0] == "var" && ((top.len() == 2 && top[1] == "tmp") || (top[1] == "folders" && top.len() <= 5)) {
        return Some("system");
    }
    if top.len() == 2 && matches!(top[0], "home" | "users") {
        return Some("system");
    }
    if (top.len() == 2 && matches!(top[0], "volumes" | "mnt" | "media")) || (top.len() == 3 && top[0] == "media") {
        return Some("drive");
    }
    None
}

/// The folders that places are measured against, as [`norm`] text.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    pub project: String,
    pub home: Home,
    /// The folder in the home folder where the session's AI tool keeps its own files (`.claude`).
    pub own: Option<&'static str>,
}

impl Place {
    /// The project a tool works in when it reports the folder `cwd`. Err says why there is
    /// none: "unclear" when the folder cannot be read from its text, or why it is [`too_broad`].
    pub fn new(cwd: &str, home: &Home, tool_id: &str) -> Result<Place, &'static str> {
        let project = norm_on(&home.resolve(cwd), None, home.sys).ok_or("unclear")?;
        match too_broad(&project, home) {
            Some(why) => Err(why),
            None => Ok(Place { project, home: home.clone(), own: own_folder(tool_id) }),
        }
    }
}

/// Where an AI tool keeps its memory, plans and settings. It reads and writes there in
/// every session, whatever the project, so that says nothing about the project. Guard
/// core's self-protection owns the settings and hook files in it.
fn own_folder(tool_id: &str) -> Option<&'static str> {
    Some(match tool_id {
        "claude-code" => ".claude",
        "codex" => ".codex",
        "gemini" | "antigravity" => ".gemini",
        "cursor" => ".cursor",
        "grok" => ".grok",
        "copilot" => ".copilot",
        _ => return None,
    })
}

/// The kind of place a path is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zone {
    Project,
    /// Temporary folders.
    Scratch,
    /// The AI tool's own folder in the home folder (see [`own_folder`]).
    Own,
    /// Download folders of build tools in the home folder (`.cargo`, `.npm`).
    Tools,
    /// Windows and installed programs.
    Programs,
    /// Another folder next to the project.
    Neighbour,
    /// Documents, Desktop, Downloads, pictures, cloud folders.
    Personal,
    /// Another folder in the home folder whose name starts with a dot.
    Dotfolder,
    /// AppData and ProgramData, where programs keep their own data.
    Appdata,
    /// Anywhere else.
    Other,
}

/// Where a normalised path is. From the text alone: a link inside the project that leads
/// elsewhere still counts as the project.
pub fn zone(path: &str, place: &Place) -> Zone {
    if inside(path, &place.project) {
        return Zone::Project;
    }
    if place.home.is_personal(path) {
        return Zone::Personal;
    }
    let root = root_len(path).unwrap_or(3);
    let in_home = below(path, &place.home.dir);
    if let Some(rel) = in_home {
        let first = rel.split('\\').next().unwrap_or("");
        if inside(rel, r"appdata\local\temp") {
            return Zone::Scratch;
        }
        // macOS keeps programs' data in Library.
        if first == "appdata" || (root == 1 && first == "library") {
            return Zone::Appdata;
        }
        if place.own == Some(first) {
            return Zone::Own;
        }
        if TOOL_FOLDERS.contains(&first) {
            return Zone::Tools;
        }
        if first.starts_with('.') {
            return Zone::Dotfolder;
        }
    }
    let rest = path.get(root..).unwrap_or("");
    // A home folder inside a temporary folder (as in tests) does not make it one.
    if root == 1 && in_home.is_none() {
        let rest = rest.strip_prefix(r"private\").unwrap_or(rest);
        if inside(rest, "tmp") || inside(rest, r"var\tmp") || inside(rest, r"var\folders") {
            return Zone::Scratch;
        }
    }
    let first = rest.split('\\').next().unwrap_or("");
    if root == 3 && (matches!(first, "temp" | "tmp") || inside(rest, r"windows\temp")) {
        return Zone::Scratch;
    }
    // Folders next to the project, unless "next to" would mean the whole drive or home folder.
    if let Some((parent, _)) = place.project.rsplit_once('\\') {
        let a_root = parent.is_empty() || (parent.len() == 2 && parent.ends_with(':'));
        if !a_root && !inside(&place.home.dir, parent) && inside(path, parent) {
            return Zone::Neighbour;
        }
    }
    if root == 1 {
        return match first {
            "usr" | "bin" | "sbin" | "lib" | "lib32" | "lib64" | "opt" | "applications" | "system" | "library" | "etc" | "nix" | "snap" => Zone::Programs,
            _ => Zone::Other,
        };
    }
    match first {
        "windows" | "program files" | "program files (x86)" => Zone::Programs,
        "programdata" => Zone::Appdata,
        _ => Zone::Other,
    }
}

/// Well-known stores of keys, passwords and logins (lower-case path with `\`). Outside the
/// project and the temporary folders an action on one is asked about every time, whatever
/// was learned or marked as normal for the place it is in.
pub fn is_key_store(p: &str) -> bool {
    let name = p.rsplit('\\').next().unwrap_or("");
    let bare = name.trim_start_matches('.');
    let (stem, exts) = bare.split_once('.').unwrap_or((bare, ""));
    let ext = exts.rsplit('.').next().unwrap_or("");
    let has = |folder: &str| p.split('\\').any(|c| c == folder);
    const INSIDE: [&str; 14] = [
        r"\.config\gcloud", r"\.config\gh\hosts.yml", r"\.docker\config.json", r"\microsoft\credentials", r"\microsoft\protect", r"\microsoft\vault", r"\programdata\ssh\",
        // macOS's Keychains, the GNOME keyring and pass on Linux.
        r"\library\keychains", r"\.local\share\keyrings", r"\.password-store",
        // Build tools keep the passwords of package servers here.
        r"\.m2\settings.xml", r"\.m2\settings-security.xml", r"\.gradle\gradle.properties",
        // Where Discord, Slack, Teams and other apps built on a browser keep their sign-in.
        r"\local storage\leveldb",
    ];
    has(".ssh") || has(".aws") || has(".gnupg") || has(".azure") || has(".kube")
        || INSIDE.iter().any(|s| p.contains(s))
        || matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "login data" | "login data-journal" | "web data" | "cookies" | "cookies-journal" | "cookies.sqlite"
            | "local state" | "key4.db" | "logins.json" | ".netrc" | "_netrc" | ".npmrc" | ".pypirc" | ".pgpass" | ".git-credentials" | "nuget.config" | ".env")
        || (name.starts_with(".env.") && !matches!(ext, "example" | "sample" | "template" | "dist"))
        || matches!(ext, "kdbx" | "pfx" | "p12" | "pem" | "key")
        || stem == "credentials"
        || (matches!(stem, "secret" | "secrets") && matches!(ext, "json" | "yaml" | "yml" | "toml"))
}

/// Places where keys, passwords and logins may be kept: [`is_key_store`], and everything
/// whose name hints at it. Wider on purpose, and used only to decide what is never
/// remembered: an action on such a place teaches nothing, by watching or by a "yes", even
/// if the fixed rules missed it.
pub fn is_credential_place(p: &str) -> bool {
    is_key_store(p) || p.rsplit('\\').next().is_some_and(|name| name.starts_with(".env."))
        || p.contains("wallet") || p.contains("credentials") || p.contains("passwd") || p.contains("password") || p.contains(r"\secrets\")
}

const OPS: [&str; 3] = ["read", "write", "delete"];
/// The places something can be normal in. `unclear`: a path that could not be understood.
const ZONES: [&str; 6] = ["neighbour", "personal", "dotfolder", "appdata", "other", "unclear"];
/// A store of keys and passwords (see [`is_key_store`]). Not one of [`ZONES`]: it can never be normal.
const KEYS: &str = "keys";

fn zone_key(op: &'static str, z: Zone) -> Option<String> {
    let place = match (op, z) {
        (_, Zone::Scratch | Zone::Own) | ("read", Zone::Project | Zone::Tools | Zone::Programs) | ("write", Zone::Project) => return None,
        (_, Zone::Project) => "project",
        (_, Zone::Neighbour) => "neighbour",
        (_, Zone::Personal) => "personal",
        (_, Zone::Dotfolder | Zone::Tools) => "dotfolder",
        (_, Zone::Appdata) => "appdata",
        (_, Zone::Other | Zone::Programs) => "other",
    };
    Some(format!("{op}:{place}"))
}

/// The name of a connected tool (MCP server) as a key. A name that is not plain becomes
/// `mcp:*`, so no text of an agent's choosing is kept.
fn mcp_key(server: &str) -> String {
    let name = server.to_ascii_lowercase();
    if valid_name(&name) { format!("mcp:{name}") } else { "mcp:*".into() }
}

fn valid_name(s: &str) -> bool {
    (1..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `key` is something that can be normal: learned, or marked by the person.
/// Everything else, such as opening keys and passwords or changing system settings,
/// belongs to the fixed rules and can never be learned or marked as normal.
pub fn valid_key(key: &str) -> bool {
    match key.split_once(':') {
        Some(("mcp", name)) => name == "*" || valid_name(name),
        Some(("delete", "project")) => true,
        Some((op, place)) => OPS.contains(&op) && ZONES.contains(&place),
        None => false,
    }
}

/// A key this part asks about every time, and that can never be normal.
fn always_asked(key: &str) -> bool {
    key.split_once(':').is_some_and(|(op, place)| OPS.contains(&op) && place == KEYS)
}

/// Learned by watching clean sessions: reading next to the project, in AppData and in
/// settings folders, where common build tools live. Everything else (changing or deleting
/// files outside the project, anything in personal folders, connected tools) becomes
/// normal only when the person says so, however often a tool does it.
pub fn learned_by_watching(key: &str) -> bool {
    matches!(key, "read:neighbour" | "read:appdata" | "read:dotfolder")
}

/// A "normal" answer for these holds for the tool in every project: a tool's own settings
/// and caches are in the same place whatever project it works in.
pub fn tool_wide(key: &str) -> bool {
    matches!(key, "read:appdata" | "read:dotfolder")
}

/// One thing an action does, in the fixed vocabulary.
#[derive(Debug, Clone, PartialEq)]
pub struct Feature {
    pub key: String,
    /// False for keys, passwords and whatever else the fixed rules own: judged like
    /// anything else, but never remembered, and a "yes" to it never counts towards normal.
    pub teaches: bool,
    /// The folders outside the project it happens in. Kept nowhere: only for [`ask_key`].
    pub folders: BTreeSet<String>,
}

/// The folder a pattern such as `src/**/*.rs` starts in (`src`), or None when `raw` is no pattern.
fn pattern_folder(raw: &str) -> Option<&str> {
    // `\\?\C:\x` is a path, not a pattern.
    let at = raw.find(['*', '?']).filter(|_| !raw.starts_with(r"\\?\") && !raw.starts_with("//?/"))?;
    Some(match raw[..at].rfind(['/', '\\']) {
        None => ".",
        Some(i) if i == 0 || raw.as_bytes()[i - 1] == b':' => &raw[..=i],
        Some(i) => &raw[..i],
    })
}

/// What an action does, as far as the tool's own file and connection tools say it. A shell
/// command gives nothing: the files a command touches are not known from its text.
pub fn features_of(action: &Action, fixed: &Assessment, place: &Place) -> Vec<Feature> {
    let fixed_owns = fixed.findings.iter().any(|f| NEVER_LEARNED.contains(&f.category));
    let mut out: Vec<Feature> = Vec::new();
    let mut add = |key: String, teaches: bool, folder: Option<String>| {
        let at = out.iter().position(|f| f.key == key).unwrap_or_else(|| {
            out.push(Feature { key, teaches: true, folders: BTreeSet::new() });
            out.len() - 1
        });
        // One path that must not teach is enough for the whole kind.
        out[at].teaches &= teaches && !fixed_owns;
        out[at].folders.extend(folder);
    };
    let (op, paths) = match &action.kind {
        ActionKind::Read { paths } => ("read", paths),
        ActionKind::Write { paths } => ("write", paths),
        ActionKind::Delete { paths } => ("delete", paths),
        ActionKind::Mcp { server, .. } => {
            add(mcp_key(server), true, None);
            return out;
        }
        _ => return out,
    };
    let read = |raw: &str, base: Option<&str>| norm_on(&place.home.resolve(raw), base, place.home.sys);
    // A relative path starts from the folder the action itself reports, or from the project
    // when it reports none. If that folder cannot be understood, neither can the path.
    let base = match &action.cwd {
        Some(cwd) => cwd.to_str().and_then(|c| read(c, None)),
        None => Some(place.project.clone()),
    };
    for raw in paths.iter().take(MAX_PATHS) {
        let pattern = pattern_folder(raw);
        let Some(p) = read(pattern.unwrap_or(raw.as_str()), base.as_deref()) else {
            let text = raw.replace('/', "\\").to_lowercase();
            let kind = if is_key_store(&text) { KEYS } else { "unclear" };
            add(format!("{op}:{kind}"), !is_credential_place(&text), Some(text));
            continue;
        };
        let z = zone(&p, place);
        let key = if is_key_store(&p) && !matches!(z, Zone::Project | Zone::Scratch) { Some(format!("{op}:{KEYS}")) } else { zone_key(op, z) };
        if let Some(key) = key {
            // A "yes" covers the folder the file is in (for a pattern, the folder it starts
            // in), not everything of that kind. Inside the project it covers the project.
            let folder = match (z, pattern) {
                (Zone::Project, _) => None,
                (_, Some(_)) => Some(p.clone()),
                _ => Some(p.rsplit_once('\\').map_or(p.as_str(), |(dir, _)| dir).to_string()),
            };
            add(key, !is_credential_place(&p), folder);
        }
    }
    if paths.len() > MAX_PATHS {
        add(format!("{op}:unclear"), false, Some("*".into()));
    }
    out
}

/// The key of one question: every unusual kind of thing the action does, the most serious
/// first, and a fingerprint of the folders outside the project it does them in. Guard core
/// remembers a "yes" under this text for the session. So a yes covers these kinds of thing
/// in these folders and nothing else: not another kind in a later action that also does
/// an approved one, and not the same kind in another folder. `!` marks a kind whose yes
/// never counts towards normal.
pub fn ask_key(unusual: &[&Feature]) -> String {
    let mut parts: Vec<(u8, String)> = unusual.iter().map(|f| (rank(&f.key), format!("{}{}", f.key, if f.teaches { "" } else { "!" }))).collect();
    parts.sort();
    let mut key = parts.into_iter().map(|(_, k)| k).collect::<Vec<_>>().join("+");
    let folders: BTreeSet<&String> = unusual.iter().flat_map(|f| &f.folders).collect();
    if !folders.is_empty() {
        let mut h = Sha256::new();
        folders.iter().for_each(|f| h.update(format!("{f}\n")));
        key.push('@');
        key.push_str(&hex::encode(&h.finalize()[..8]));
    }
    key
}

/// The kinds of thing that a "yes" to a question with this [`ask_key`] counts for.
pub fn yes_keys(key: &str) -> impl Iterator<Item = &str> {
    key.split('@').next().unwrap_or("").split('+').filter(|k| valid_key(k))
}

/// Seconds since 1970 of an RFC 3339 time.
pub fn secs_of(ts: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(ts).ok().map(|t| t.timestamp())
}

/// "21 December 2026" for a time in seconds since 1970.
pub fn date_text(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0).map(|t| t.format("%-d %B %Y").to_string()).unwrap_or_default()
}

/// Whether `at` is on another day than every time in `days`: another UTC day, and at
/// least [`DAY_GAP_SECS`] away.
pub fn another_day(days: &[i64], at: i64) -> bool {
    days.iter().all(|d| d.div_euclid(DAY) != at.div_euclid(DAY) && (at - d).abs() >= DAY_GAP_SECS)
}

fn add_day(days: &mut Vec<i64>, at: i64, cap: usize) {
    if days.len() < cap && another_day(days, at) {
        days.push(at);
    }
}

/// How often something was seen in clean sessions. Times are seconds since 1970.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Seen {
    pub sessions: u32,
    /// One time on each different day it was seen on (no more than needed to decide).
    pub days: Vec<i64>,
    pub last: i64,
}

/// Something the person accepted as normal.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Normal {
    pub at: i64,
    /// "you": chosen in the dashboard. "answers": allowed on two different days.
    pub by: String,
}

/// "Normal" answers and the yes answers leading up to them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Accepted {
    pub normal: BTreeMap<String, Normal>,
    /// Times, on different days, at which the person allowed this when asked.
    pub yes: BTreeMap<String, Vec<i64>>,
}

impl Accepted {
    /// A "yes" to a question about `key`. True when that made it normal: the same answer on
    /// two different days, so a person who never opens the dashboard is not asked for ever.
    pub fn add_yes(&mut self, key: &str, at: i64) -> bool {
        if !valid_key(key) || self.normal.contains_key(key) || (self.yes.len() >= MAX_KEYS && !self.yes.contains_key(key)) {
            return false;
        }
        let days = self.yes.entry(key.to_string()).or_default();
        days.retain(|d| at - d <= FORGET_AFTER_DAYS * DAY);
        add_day(days, at, YES_DAYS);
        if days.len() < YES_DAYS {
            return false;
        }
        self.yes.remove(key);
        self.normal.insert(key.to_string(), Normal { at, by: "answers".into() });
        true
    }

    /// Whether one more "yes", given at `at`, would make `key` normal.
    pub fn one_yes_short(&self, key: &str, at: i64) -> bool {
        self.yes.get(key).is_some_and(|days| days.len() + 1 == YES_DAYS && days.iter().all(|d| at - d <= FORGET_AFTER_DAYS * DAY) && another_day(days, at))
    }

    /// The person's own choice in the dashboard. False for a key that cannot be normal.
    pub fn set(&mut self, key: &str, at: i64) -> bool {
        if !valid_key(key) || (self.normal.len() >= MAX_KEYS && !self.normal.contains_key(key)) {
            return false;
        }
        self.yes.remove(key);
        self.normal.insert(key.to_string(), Normal { at, by: "you".into() });
        true
    }

    /// Asks about `key` again from now on. False when it was not marked.
    pub fn remove(&mut self, key: &str) -> bool {
        self.yes.remove(key);
        self.normal.remove(key).is_some()
    }

    /// Drops what cannot be right after reading from a file, which any program running as
    /// the person can edit: keys that can never be normal (`allowed` narrows that further),
    /// and more entries than are ever kept.
    pub fn tidy(&mut self, allowed: impl Fn(&str) -> bool) {
        self.normal.retain(|k, n| valid_key(k) && allowed(k) && matches!(n.by.as_str(), "you" | "answers"));
        self.yes.retain(|k, days| {
            days.truncate(YES_DAYS - 1);
            valid_key(k) && allowed(k)
        });
        while self.normal.len() > MAX_KEYS {
            self.normal.pop_last();
        }
        while self.yes.len() > MAX_KEYS {
            self.yes.pop_last();
        }
    }
}

/// What AgentWarden knows about one AI tool in one project. Times are seconds since 1970.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub tool_id: String,
    /// The project folder, as [`norm`] text.
    pub project: String,
    /// Clean sessions counted.
    pub sessions: u32,
    pub actions: u64,
    /// One time on each different day with a clean session (no more than a handful are kept).
    pub days: Vec<i64>,
    pub since: i64,
    pub last: i64,
    pub seen: BTreeMap<String, Seen>,
    #[serde(flatten)]
    pub accepted: Accepted,
    /// The audit record that says this profile started to count.
    pub ready_seq: Option<u64>,
}

impl Profile {
    /// A profile that has seen nothing yet, made at `at`.
    pub fn new(tool_id: &str, project: &str, at: i64) -> Self {
        Profile { tool_id: tool_id.into(), project: project.into(), since: at, last: at, ..Default::default() }
    }

    /// Adds one clean session that ended at `at`. Each kind of thing counts once per
    /// session, however often it happened in it: volume does not make something normal.
    pub fn fold(&mut self, at: i64, actions: u64, keys: &BTreeSet<String>) {
        self.sessions += 1;
        self.actions += actions;
        self.last = self.last.max(at);
        add_day(&mut self.days, at, 8);
        for key in keys.iter().filter(|k| valid_key(k)) {
            if self.seen.len() >= MAX_KEYS && !self.seen.contains_key(key) {
                continue;
            }
            let s = self.seen.entry(key.clone()).or_default();
            s.sessions += 1;
            s.last = s.last.max(at);
            add_day(&mut s.days, at, SEEN_DAYS);
        }
        self.seen.retain(|_, s| at - s.last <= FORGET_AFTER_DAYS * DAY);
    }

    /// Enough clean sessions on enough different days. Before that the profile only
    /// watches and never causes a question.
    pub fn ready(&self) -> bool {
        self.sessions >= NEED_SESSIONS && self.days.len() >= NEED_DAYS
    }

    /// Whether `key` is normal here: the person said so, or (only for what may be learned
    /// by watching) it was seen often enough.
    pub fn expects(&self, key: &str) -> bool {
        self.accepted.normal.contains_key(key) || (learned_by_watching(key) && self.seen.get(key).is_some_and(|s| s.sessions >= SEEN_SESSIONS && s.days.len() >= SEEN_DAYS))
    }

    /// Whether to ask about `key`. Never for a profile that is not ready.
    pub fn unusual(&self, key: &str) -> bool {
        self.ready() && !self.expects(key)
    }

    /// See [`Accepted::tidy`]. What holds for a tool in every project is not kept per project.
    pub fn tidy(&mut self) {
        self.accepted.tidy(|k| !tool_wide(k));
        self.seen.retain(|k, s| {
            s.days.truncate(SEEN_DAYS);
            valid_key(k)
        });
        while self.seen.len() > MAX_KEYS {
            self.seen.pop_last();
        }
        self.days.truncate(8);
    }
}

/// The name people know a tool by. An id that is not on the list gets no name: the id is
/// text the tool sent.
pub fn tool_name(id: &str) -> &'static str {
    match id {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "gemini" => "Gemini CLI",
        "antigravity" => "Antigravity",
        "cursor" => "Cursor",
        "grok" => "Grok",
        "copilot" => "GitHub Copilot",
        _ => "this AI tool",
    }
}

/// `key` in words, to complete "it does not normally …" (`ing` false) or as a line of its
/// own (`ing` true). Built from fixed words and a validated name only.
fn words(key: &str, ing: bool) -> String {
    let Some((op, place)) = key.split_once(':').filter(|_| valid_key(key) || always_asked(key)) else { return "do this".into() };
    if op == "mcp" {
        let verb = if ing { "Using" } else { "use" };
        return if place == "*" { format!("{verb} a connected tool with an unusual name") } else { format!("{verb} the connected tool \"{place}\"") };
    }
    let verb = match (op, ing) {
        ("read", false) => "open",
        ("read", true) => "Opening",
        ("write", false) => "change",
        ("write", true) => "Changing",
        (_, false) => "delete",
        (_, true) => "Deleting",
    };
    let place = match place {
        KEYS => "files where keys, passwords or logins are kept",
        "project" => "files in this project",
        "neighbour" => "files in a folder next to this project",
        "personal" => "files in your personal folders (Documents, Desktop, Downloads and the like)",
        "dotfolder" => "files in a settings folder in your home folder (one whose name starts with a dot)",
        "appdata" => "files in AppData or ProgramData, where programs keep their own data",
        "unclear" => "files in a place AgentWarden could not work out (a network path, a shortened name, or very many files at once)",
        _ => "files elsewhere on this PC",
    };
    format!("{verb} {place}")
}

/// The one sentence for the person when an action is unusual in the ways `keys` name.
/// `familiar`: the tool did one of them here before in a clean session. Some kinds stay
/// unusual however often they happen, and then "it does not normally" would not be true.
pub fn reason(tool_id: &str, keys: &[&str], familiar: bool) -> String {
    let tool = tool_name(tool_id);
    let list = |sep: &str| keys.iter().map(|k| words(k, false)).collect::<Vec<_>>().join(sep);
    if keys.iter().any(|k| always_asked(k)) {
        format!("This is unusual for {tool} in this project: it wants to {}. AgentWarden always asks before an AI tool does that.", list(" and "))
    } else if familiar {
        format!("This is unusual for {tool} in this project: it wants to {}. AgentWarden asks about that until you say it is normal here.", list(" and "))
    } else {
        format!("This is unusual for {tool} in this project: it does not normally {} when it works here.", list(" or "))
    }
}

/// `key` as a line in a list: "Opening files in your personal folders (…)".
pub fn plain(key: &str) -> String {
    words(key, true)
}

/// Which of several unusual things to name first: keys and passwords, then changes before
/// reads, personal folders first.
pub fn rank(key: &str) -> u8 {
    match key.split_once(':') {
        Some((_, KEYS)) => 0,
        Some(("delete", _)) => 1,
        Some(("write", _)) => 2,
        Some(("read", "personal")) => 3,
        Some(("mcp", _)) => 4,
        _ => 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use crate::guard::Finding;

    /// The tests below are written in Windows text, and read by Windows' rules on every system.
    fn wnorm(raw: &str, base: Option<&str>) -> Option<String> {
        norm_on(raw, base, Sys::Windows)
    }

    fn whome(dir: &str) -> Home {
        Home::on(dir, Sys::Windows)
    }

    fn home() -> Home {
        whome(r"C:\Users\me")
    }

    fn place() -> Place {
        Place::new(r"C:\Users\me\code\shop", &home(), "claude-code").unwrap()
    }

    fn act(kind: ActionKind) -> Action {
        Action { app: "claude-code".into(), session: "s".into(), cwd: None, tool: "t".into(), kind }
    }

    fn read(path: &str) -> ActionKind {
        ActionKind::Read { paths: vec![path.into()] }
    }

    fn keys(kind: ActionKind) -> Vec<String> {
        features_of(&act(kind), &Assessment::default(), &place()).into_iter().map(|f| f.key).collect()
    }

    /// A time on day `n` (09:00 UTC).
    fn day(n: i64) -> i64 {
        n * DAY + 9 * 3600
    }

    #[test]
    fn paths_are_read_from_their_text_alone() {
        for (raw, want) in [
            (r"C:\Users\Me\Code", r"c:\users\me\code"),
            ("c:/users/me//code/", r"c:\users\me\code"),
            (r"\\?\C:\Users\me", r"c:\users\me"),
            ("/c/Users/me/x.txt", r"c:\users\me\x.txt"),
            (r"C:\", r"c:\"),
            (r"C:\a\b\..\c\.\d", r"c:\a\c\d"),
            (r"C:\Users\me\Documents.\x", r"c:\users\me\documents\x"),
            (r"C:\Users\me\Documents \x", r"c:\users\me\documents\x"),
            // Windows ignores case for every letter, not only for a to z.
            (r"C:\Users\JÜRGEN\Čeština", r"c:\users\jürgen\čeština"),
        ] {
            assert_eq!(wnorm(raw, None).as_deref(), Some(want), "{raw}");
        }
        for bad in [
            "", r"\\attacker\share\x", "//attacker/share", r"\\?\UNC\attacker\share", r"\\.\pipe\x", r"C:x", "C:", r"C:\a\..\..\b", r"C:\a\file.txt:stream",
            r"C:\PROGRA~1\x", r"C:\Users\me\DOCUME~1\x", r"C:\a\*", "C:\\a\nb", "C:\\a\u{1b}[31m", r"\Users\me", "relative\\path", "~/Documents/x", r"%USERPROFILE%\x", "$HOME/x", r"C:\a\...\b",
        ] {
            assert_eq!(wnorm(bad, None), None, "{bad:?} must not be understood");
        }
        assert_eq!(wnorm(&format!(r"C:\{}", "a".repeat(1100)), None), None);
        // A relative path starts from the given folder and cannot climb out of the drive.
        assert_eq!(wnorm(r"src\main.rs", Some(r"c:\p")).as_deref(), Some(r"c:\p\src\main.rs"));
        assert_eq!(wnorm(r"..\..\Documents\x", Some(r"c:\users\me\code\shop")).as_deref(), Some(r"c:\users\me\documents\x"));
        assert_eq!(wnorm(r"..\..\..", Some(r"c:\p")), None);
        // A name with a tilde that is not a short name is fine.
        assert!(wnorm(r"C:\p\notes~draft.txt", None).is_some());
    }

    /// Linux and macOS: the same rules for `/home/me` and `/Users/me`, read on every system.
    #[test]
    fn linux_and_macos_paths_are_understood_too() {
        let unorm = |raw: &str, base: Option<&str>| norm_on(raw, base, Sys::Unix);
        for (raw, want) in [
            ("/home/me/Code", r"\home\me\code"),
            ("/Users/me//code/", r"\users\me\code"),
            ("/", r"\"),
            ("/a/b/../c/./d", r"\a\c\d"),
            // Not Git Bash's drive: on these systems /c is a folder.
            ("/c/Users/me", r"\c\users\me"),
            // Trailing dots are part of the name there; a tilde is a letter like any other.
            ("/home/me/Documents./x", r"\home\me\documents.\x"),
            ("/home/me/PROGRA~1", r"\home\me\progra~1"),
        ] {
            assert_eq!(unorm(raw, None).as_deref(), Some(want), "{raw}");
        }
        for bad in ["", "//server/share", r"\\server\share", "relative/path", "~/x", "$HOME/x", "/a/../../b", "/a/*", "/a/b?", "/a\nb", r"C:\Users\me"] {
            assert_eq!(unorm(bad, None), None, "{bad:?} must not be understood");
        }
        assert_eq!(unorm("src/main.rs", Some(r"\p")).as_deref(), Some(r"\p\src\main.rs"));
        assert_eq!(unorm("../../Documents/x", Some(r"\home\me\code\shop")).as_deref(), Some(r"\home\me\documents\x"));
        assert_eq!(unorm("../..", Some(r"\p")), None);
        assert_eq!(unorm("x", Some(r"c:\p")), None, "a Windows folder is no base here");

        let home = Home::on("/Users/me", Sys::Unix);
        assert_eq!(home.dir, r"\users\me");
        for (dir, why) in [
            ("/", "drive"),
            ("/Users/me", "home"),
            ("/Users", "home"),
            ("/Users/me/Documents", "personal"),
            ("/Users/me/Movies", "personal"),
            ("/Users/me/Library", "appdata"),
            ("/Users/me/Library/Application Support", "appdata"),
            ("/Users/me/.local/share", "appdata"),
            ("/Users/me/.ssh", "secrets"),
            ("/Users/someone-else", "system"),
            ("/home/someone", "system"),
            ("/usr/local/bin", "system"),
            ("/etc", "system"),
            ("/private/etc/ssh", "system"),
            ("/System/Library", "system"),
            ("/Library/LaunchDaemons", "system"),
            ("/var/lib/docker", "system"),
            ("/var", "system"),
            ("/private/var", "system"),
            ("/tmp", "system"),
            ("/private/tmp", "system"),
            ("/var/folders/td/abc123", "system"),
            ("/private/var/folders/td/abc123/T", "system"),
            ("/opt", "system"),
            ("/Volumes/USB", "drive"),
            ("/mnt/data", "drive"),
            ("/media/me/disk", "drive"),
        ] {
            let d = unorm(dir, None).unwrap();
            assert_eq!(too_broad(&d, &home), Some(why), "{dir}");
        }
        for ok in ["/Users/me/code/shop", "/Users/me/Documents/my-website", "/Users/me/.dotfiles", "/opt/work/api", "/tmp/scratch-project", "/private/var/folders/td/abc123/T/build", "/Volumes/USB/work", "/srv/site"] {
            assert_eq!(too_broad(&unorm(ok, None).unwrap(), &home), None, "{ok}");
        }
        assert_eq!(Place::new("/Users/me", &home, "claude-code"), Err("home"));
        assert_eq!(Place::new("~", &home, "claude-code"), Err("home"));
        assert_eq!(Place::new("//server/share/proj", &home, "claude-code"), Err("unclear"));
        // A Windows path on a Mac says nothing about this person's folders.
        assert_eq!(Place::new(r"C:\Users\me\code", &home, "claude-code"), Err("unclear"));

        let p = Place::new("/Users/me/code/shop", &home, "claude-code").unwrap();
        let z = |path: &str| zone(&unorm(path, None).unwrap(), &p);
        for (path, want) in [
            ("/Users/me/code/shop/src/main.rs", Zone::Project),
            ("/Users/me/code/blog/post.md", Zone::Neighbour),
            ("/Users/me/Documents/taxes.pdf", Zone::Personal),
            ("/Users/me/Library/Application Support/Code/settings.json", Zone::Appdata),
            ("/Users/me/.cargo/registry/x", Zone::Tools),
            ("/Users/me/.claude/projects/shop/memory.md", Zone::Own),
            ("/Users/me/.config/tool/x", Zone::Dotfolder),
            ("/Users/me/notes.txt", Zone::Other),
            ("/tmp/build.log", Zone::Scratch),
            ("/private/tmp/x", Zone::Scratch),
            ("/var/folders/td/abc/T/x.tmp", Zone::Scratch),
            ("/usr/bin/git", Zone::Programs),
            ("/opt/homebrew/bin/node", Zone::Programs),
            ("/Applications/Xcode.app/x", Zone::Programs),
            ("/srv/other/x", Zone::Other),
        ] {
            assert_eq!(z(path), want, "{path}");
        }
        let keys_in = |kind| features_of(&act(kind), &Assessment::default(), &p).into_iter().map(|f| f.key).collect::<Vec<_>>();
        assert!(keys_in(read("~/.claude/CLAUDE.md")).is_empty(), "`~` is the home folder");
        assert_eq!(keys_in(read("~/Documents/x")), ["read:personal"]);
        assert_eq!(keys_in(read("../blog/post.md")), ["read:neighbour"]);
        assert_eq!(keys_in(read("/Users/me/Library/Keychains/login.keychain-db")), ["read:keys"]);
        assert_eq!(keys_in(read("/home/me/.local/share/keyrings/login.keyring")), ["read:keys"]);
        assert_eq!(keys_in(read("//server/share/x")), ["read:unclear"]);
        assert!(keys_in(ActionKind::Write { paths: vec!["/tmp/x".into()] }).is_empty());
        // Linux's administrator has the home folder /root: a project there is a project.
        let root_home = Home::on("/root", Sys::Unix);
        assert_eq!(too_broad(&unorm("/root/code/shop", None).unwrap(), &root_home), None);
        assert_eq!(too_broad(&unorm("/root", None).unwrap(), &root_home), Some("home"));
        // A home folder inside a temporary folder: what is in it is still judged as the home folder.
        let home = Home::on("/private/var/folders/td/abc/T/test/home", Sys::Unix);
        let p = Place::new("/private/var/folders/td/abc/T/test/home/code/shop", &home, "claude-code").unwrap();
        assert_eq!(zone(&unorm("/private/var/folders/td/abc/T/test/home/notes.txt", None).unwrap(), &p), Zone::Other);
        assert_eq!(zone(&unorm("/private/var/folders/td/abc/T/other.tmp", None).unwrap(), &p), Zone::Scratch);
    }

    #[test]
    fn a_broad_folder_is_never_the_project() {
        for (dir, why) in [
            (r"c:\", "drive"),
            (r"d:\", "drive"),
            (r"c:\users\me", "home"),
            (r"c:\users", "home"),
            (r"c:\users\me\documents", "personal"),
            (r"c:\users\me\desktop", "personal"),
            (r"c:\users\me\downloads", "personal"),
            (r"c:\users\me\onedrive", "personal"),
            (r"c:\users\me\onedrive - work", "personal"),
            (r"c:\users\me\onedrive\documents", "personal"),
            // OneDrive names the backed-up folders in the person's own language.
            (r"c:\users\me\onedrive\dokumente", "personal"),
            (r"c:\users\me\onedrive\asztal", "personal"),
            (r"c:\users\me\onedrive\bilder", "personal"),
            (r"c:\users\me\appdata", "appdata"),
            (r"c:\users\me\appdata\roaming", "appdata"),
            (r"c:\windows\system32", "system"),
            (r"c:\program files", "system"),
            (r"d:\users", "system"),
            (r"c:\users\someone-else", "system"),
            (r"c:\users\public", "system"),
            (r"c:\users\me\.ssh", "secrets"),
            (r"c:\users\me\.aws", "secrets"),
        ] {
            assert_eq!(too_broad(dir, &home()), Some(why), "{dir}");
        }
        for ok in [r"c:\users\me\code\shop", r"c:\users\me\documents\my-website", r"c:\users\me\onedrive\documents\thesis", r"d:\work\api", r"c:\users\me\.dotfiles", r"c:\users\me\appdata\local\myapp"] {
            assert_eq!(too_broad(ok, &home()), None, "{ok}");
        }
        // Without a known home folder nothing can be told apart, so there is no project at all.
        assert_eq!(too_broad(r"d:\work\api", &Home::default()), Some("home"));
        assert_eq!(too_broad(r"d:\work\api", &whome(r"C:\")), Some("home"));
        assert_eq!(Place::new(r"\\server\share\proj", &home(), "claude-code"), Err("unclear"));
        assert_eq!(Place::new(r"C:\Users\me", &home(), "claude-code"), Err("home"));
        assert_eq!(Place::new("~", &home(), "claude-code"), Err("home"));
        // The home folder written in other case is still the home folder.
        let juergen = whome(r"C:\Users\Jürgen");
        assert_eq!(Place::new(r"C:\Users\JÜRGEN", &juergen, "claude-code"), Err("home"));
        assert_eq!(Place::new(r"c:\users\jÜrgen\Documents", &juergen, "claude-code"), Err("personal"));
        let p = Place::new(r"C:\Users\JÜRGEN\code\shop", &juergen, "claude-code").unwrap();
        assert_eq!(zone(&wnorm(r"C:\Users\Jürgen\Documents\taxes.pdf", None).unwrap(), &p), Zone::Personal);
        assert_eq!(zone(&wnorm(r"C:\Users\jürgen\CODE\Shop\a.rs", None).unwrap(), &p), Zone::Project);

        // Documents moved to another drive, or renamed: Windows says where it is.
        let moved = Home { personal: vec![r"d:\data\papers".into(), r"c:\users\me\onedrive\dokumentumok".into()], ..home() };
        for dir in [r"d:\data\papers", r"d:\data", r"c:\users\me\onedrive\dokumentumok"] {
            assert_eq!(too_broad(dir, &moved), Some("personal"), "{dir}");
        }
        let p = Place::new(r"D:\data\papers\thesis", &moved, "claude-code").unwrap();
        assert_eq!(zone(r"d:\data\papers\thesis\ch1.md", &p), Zone::Project);
        assert_eq!(zone(r"d:\data\papers\letter.docx", &p), Zone::Personal);
        assert_eq!(zone(r"d:\data\other\x", &p), Zone::Other);
    }

    #[test]
    fn every_place_has_its_zone() {
        let p = place();
        for (path, want) in [
            (r"c:\users\me\code\shop\src\main.rs", Zone::Project),
            (r"c:\users\me\code\shop", Zone::Project),
            (r"c:\users\me\code\shop2\x", Zone::Neighbour),
            (r"c:\users\me\code\blog\post.md", Zone::Neighbour),
            (r"c:\users\me\documents\taxes.pdf", Zone::Personal),
            (r"c:\users\me\desktop\x", Zone::Personal),
            (r"c:\users\me\onedrive - work\x", Zone::Personal),
            (r"c:\users\me\appdata\roaming\code\settings.json", Zone::Appdata),
            (r"c:\users\me\appdata\local\temp\x.tmp", Zone::Scratch),
            (r"c:\users\me\appdata\local\temporary\x", Zone::Appdata),
            (r"c:\users\me\.cargo\registry\x", Zone::Tools),
            (r"c:\users\me\.claude\projects\shop\memory\memory.md", Zone::Own),
            (r"c:\users\me\.codex\config.toml", Zone::Dotfolder),
            (r"c:\users\me\.config\tool\x", Zone::Dotfolder),
            (r"c:\users\me\.gitconfig", Zone::Dotfolder),
            (r"c:\users\me\notes.txt", Zone::Other),
            (r"c:\users\other\documents\x", Zone::Other),
            (r"c:\program files\git\bin\git.exe", Zone::Programs),
            (r"c:\programdata\chocolatey\lib\x", Zone::Appdata),
            (r"c:\windows\temp\x", Zone::Scratch),
            (r"c:\windows\system32\drivers\etc\hosts", Zone::Programs),
            (r"d:\backup\x", Zone::Other),
        ] {
            assert_eq!(zone(path, &p), want, "{path}");
        }
        // Each tool has its own folder; another tool's folder is a settings folder like any other.
        let codex = Place::new(r"C:\Users\me\code\shop", &home(), "codex").unwrap();
        assert_eq!(zone(r"c:\users\me\.codex\config.toml", &codex), Zone::Own);
        assert_eq!(zone(r"c:\users\me\.claude\settings.json", &codex), Zone::Dotfolder);
        // A project in Documents is a project; the rest of Documents stays personal.
        let p = Place::new(r"C:\Users\me\Documents\my-website", &home(), "claude-code").unwrap();
        assert_eq!(zone(r"c:\users\me\documents\my-website\index.html", &p), Zone::Project);
        assert_eq!(zone(r"c:\users\me\documents\letters\x.docx", &p), Zone::Personal);
        // "Next to the project" never means the whole drive or the whole home folder.
        let p = Place::new(r"D:\api", &home(), "claude-code").unwrap();
        assert_eq!(zone(r"d:\other\x", &p), Zone::Other);
        let p = Place::new(r"C:\Users\me\shop", &home(), "claude-code").unwrap();
        assert_eq!(zone(r"c:\users\me\blog\x", &p), Zone::Other);
    }

    #[test]
    fn actions_become_fixed_words_only() {
        assert!(keys(ActionKind::Read { paths: vec![r"C:\Users\me\code\shop\a.rs".into(), "src/b.rs".into()] }).is_empty(), "the project is never unusual");
        assert!(keys(ActionKind::Read { paths: vec![r"C:\Users\me\.cargo\registry\x".into(), r"C:\Program Files\nodejs\node.exe".into()] }).is_empty());
        assert!(keys(ActionKind::Write { paths: vec![r"C:\Users\me\AppData\Local\Temp\x".into()] }).is_empty());
        assert!(keys(ActionKind::Shell { command: r"type C:\Users\me\Documents\x".into() }).is_empty(), "a command's files are not known");
        assert_eq!(keys(ActionKind::Read { paths: vec![r"C:\Users\me\Documents\a".into(), r"C:\Users\me\Desktop\b".into()] }), ["read:personal"]);
        assert_eq!(keys(read(r"..\..\Documents\a")), ["read:personal"], "`..` does not hide where a path leads");
        assert_eq!(keys(read(r"C:\ProgramData\chocolatey\x")), ["read:appdata"]);
        assert_eq!(keys(ActionKind::Write { paths: vec![r"C:\Users\me\.cargo\config.toml".into()] }), ["write:dotfolder"]);
        assert_eq!(keys(ActionKind::Write { paths: vec![r"C:\Windows\System32\drivers\etc\hosts".into()] }), ["write:other"]);
        assert_eq!(keys(ActionKind::Delete { paths: vec!["old.txt".into(), r"C:\Users\me\code\blog\x".into()] }), ["delete:project", "delete:neighbour"]);
        assert_eq!(keys(ActionKind::Mcp { server: "GitHub".into(), tool: "x".into(), arguments: "{}".into() }), ["mcp:github"]);
        // The tool's own folder says nothing about the project: its memory and plan files are there.
        assert!(keys(ActionKind::Write { paths: vec![r"C:\Users\me\.claude\projects\shop\memory\MEMORY.md".into()] }).is_empty());
        assert!(keys(read("~/.claude/CLAUDE.md")).is_empty(), "`~` is the home folder");
        assert_eq!(keys(read("~/Documents/x")), ["read:personal"]);
        // A relative path starts from the folder the action itself reports.
        let mut a = act(read("x.txt"));
        a.cwd = Some(r"C:\Users\me\Documents".into());
        assert_eq!(features_of(&a, &Assessment::default(), &place())[0].key, "read:personal");
    }

    #[test]
    fn a_path_that_is_not_understood_is_said_to_be_that() {
        // Never the project, and not "elsewhere on this PC" either: the sentence must be true.
        for odd in [r"\\server\share\plan.docx", "/tmp/build.log", r"C:\PROGRA~1\Git\etc\gitconfig", r"%APPDATA%\x", "~other/x", r"C:\a\file.txt:stream"] {
            assert_eq!(keys(read(odd)), ["read:unclear"], "{odd}");
        }
        assert_eq!(plain("read:unclear"), "Opening files in a place AgentWarden could not work out (a network path, a shortened name, or very many files at once)");
        // A relative path from a folder that is not understood is not understood either.
        let mut a = act(read("secrets.txt"));
        a.cwd = Some(r"\\server\share\work".into());
        assert_eq!(features_of(&a, &Assessment::default(), &place())[0].key, "read:unclear");
        // More paths than are looked at: the rest is not understood. The ones looked at are judged as ever.
        assert_eq!(keys(ActionKind::Read { paths: vec!["a.rs".into(); 300] }), ["read:unclear"]);
        let mut many = vec![r"C:\Users\me\Documents\a".to_string()];
        many.extend(vec!["a.rs".to_string(); 300]);
        assert_eq!(keys(ActionKind::Read { paths: many }), ["read:personal", "read:unclear"]);

        // A pattern is judged by the folder it starts in.
        assert!(keys(read("src/**/*.rs")).is_empty());
        assert!(keys(read("*.md")).is_empty());
        assert!(keys(read(r"C:\Users\me\code\shop\**\*.rs")).is_empty());
        assert_eq!(keys(read(r"C:\Users\me\Documents\*.pdf")), ["read:personal"]);
        assert_eq!(keys(read(r"..\*\secrets?.txt")), ["read:neighbour"]);
        assert_eq!(keys(read(r"C:\*")), ["read:other"]);
        assert_eq!(keys(read("/*")), ["read:unclear"]);
        assert_eq!(keys(read(r"\\server\share\*.docx")), ["read:unclear"]);

        // Windows writes the temporary folder with the home folder's short name.
        let short = Home { short: Some(r"c:\users\me~1".into()), ..home() };
        assert_eq!(Place::new(r"C:\Users\ME~1", &short, "claude-code"), Err("home"));
        let p = Place::new(r"C:\Users\ME~1\code\shop", &short, "claude-code").unwrap();
        assert_eq!(p.project, r"c:\users\me\code\shop");
        let keys_in = |kind| features_of(&act(kind), &Assessment::default(), &p).into_iter().map(|f| f.key).collect::<Vec<_>>();
        assert!(keys_in(ActionKind::Write { paths: vec![r"C:\Users\ME~1\AppData\Local\Temp\x.tmp".into()] }).is_empty());
        assert!(keys_in(read(r"C:/Users/ME~1/code/shop/src/main.rs")).is_empty());
        assert_eq!(keys_in(read(r"C:\Users\ME~1\Documents\x")), ["read:personal"]);
        assert_eq!(keys_in(read(r"C:\Users\ME~12\Documents\x")), ["read:unclear"], "another short name is not the home folder");
        let mut a = act(read("x.tmp"));
        a.cwd = Some(r"C:\Users\ME~1\AppData\Local\Temp".into());
        assert!(features_of(&a, &Assessment::default(), &p).is_empty());
    }

    #[test]
    fn hostile_text_never_becomes_a_key() {
        for server in ["evil\nuser_ok", "\u{1b}[31mred", "[ready]", "a b", "", &"x".repeat(41), "näme", "../../x", "mcp:github", "a+read:personal", "x@1", "x!"] {
            assert_eq!(keys(ActionKind::Mcp { server: server.into(), tool: "t".into(), arguments: String::new() }), ["mcp:*"], "{server:?}");
        }
        for path in ["C:\\Users\\me\\Documents\\a\nuser_ok", "C:\\\u{1b}[2J", r"C:\Users\me\Documents\[ready]", r"\\x\y\read:personal+mcp:*@0"] {
            for k in keys(read(path)) {
                assert!(valid_key(&k), "{k}");
            }
        }
        for bad in [
            "read:secrets", "read:keys", "write:keys", "delete:keys", "read:project", "write:project", "system", "secrets", "read:", ":personal", "mcp:", "mcp:A", "mcp:a b",
            "upload:other", "delete:everything", "read:personal\n", "read:personal!", "read:personal+read:other", "read:personal@00",
        ] {
            assert!(!valid_key(bad), "{bad:?}");
        }
        for good in ["read:personal", "write:neighbour", "delete:project", "delete:other", "read:unclear", "mcp:github", "mcp:*", "mcp:my.server_1-x"] {
            assert!(valid_key(good), "{good}");
        }
        // The sentence holds fixed words and a validated name, whatever the key says.
        let s = reason("claude-code\u{1b}[31m", &["mcp:evil\nname"], false);
        assert_eq!(s, "This is unusual for this AI tool in this project: it does not normally do this when it works here.");
        assert_eq!(plain("mcp:github"), "Using the connected tool \"github\"");
        assert_eq!(plain("delete:project"), "Deleting files in this project");
    }

    #[test]
    fn the_sentence_says_what_is_true() {
        assert_eq!(
            reason("claude-code", &["read:personal"], false),
            "This is unusual for Claude Code in this project: it does not normally open files in your personal folders (Documents, Desktop, Downloads and the like) when it works here."
        );
        // Several unusual things in one action are all named.
        assert_eq!(
            reason("codex", &["delete:personal", "delete:project"], false),
            "This is unusual for Codex in this project: it does not normally delete files in your personal folders (Documents, Desktop, Downloads and the like) or delete files in this project when it works here."
        );
        // Something the tool did here before, but that stays unusual until the person says otherwise.
        assert_eq!(
            reason("claude-code", &["write:dotfolder"], true),
            "This is unusual for Claude Code in this project: it wants to change files in a settings folder in your home folder (one whose name starts with a dot). AgentWarden asks about that until you say it is normal here."
        );
        // Keys and passwords: asked every time, so nothing is said about what is normal.
        assert_eq!(
            reason("claude-code", &["read:keys", "read:personal"], true),
            "This is unusual for Claude Code in this project: it wants to open files where keys, passwords or logins are kept and open files in your personal folders (Documents, Desktop, Downloads and the like). AgentWarden always asks before an AI tool does that."
        );
    }

    #[test]
    fn keys_passwords_and_system_actions_never_teach() {
        let stores = [
            r"c:\users\me\.ssh\id_rsa", r"c:\users\me\.ssh\known_hosts", r"c:\users\me\.aws\credentials", r"c:\users\me\.git-credentials",
            r"c:\users\me\appdata\local\google\chrome\user data\default\login data", r"c:\users\me\appdata\local\google\chrome\user data\default\network\cookies",
            r"c:\users\me\appdata\local\google\chrome\user data\default\web data", r"c:\users\me\appdata\roaming\discord\local storage\leveldb\000005.ldb",
            r"c:\users\me\appdata\roaming\slack\local storage\leveldb\log", r"c:\users\me\.config\gh\hosts.yml",
            r"c:\ws\proj\.env", r"c:\ws\proj\.env.local", r"c:\ws\server.pem", r"c:\ws\tls.key", r"c:\ws\cert.pfx",
            r"c:\users\me\.kube\config", r"c:\users\me\.config\gcloud\x.json", r"c:\users\me\.docker\config.json", r"c:\users\me\appdata\roaming\microsoft\protect\x", r"c:\ws\secrets.yaml", r"c:\users\me\.npmrc",
            // Tokens of package servers, in the folders of build tools.
            r"c:\users\me\.m2\settings.xml", r"c:\users\me\.m2\settings-security.xml", r"c:\users\me\.gradle\gradle.properties", r"c:\users\me\.nuget\nuget\nuget.config",
            r"c:\users\me\.cargo\credentials.toml", r"c:\users\me\.cargo\credentials", r"c:\users\me\.claude\.credentials.json", r"c:\programdata\ssh\ssh_host_rsa_key",
        ];
        for p in stores {
            assert!(is_key_store(p) && is_credential_place(p), "{p}");
        }
        // A name that only hints at keys is not asked about for that alone, but never remembered.
        for p in [r"c:\ws\my_wallet.dat", r"c:\ws\passwords.txt", r"c:\users\me\.cargo\registry\src\rpassword-7\src\lib.rs", r"c:\ws\.env.example", r"c:\ws\app\secrets\readme.md", r"c:\ws\credentials_helper.rs"] {
            assert!(!is_key_store(p) && is_credential_place(p), "{p}");
        }
        for p in [r"c:\ws\src\main.rs", r"c:\ws\.envrc", r"c:\ws\keyboard.rs", r"c:\users\me\.config\tool\settings.toml", r"c:\users\me\documents\letter.docx", r"c:\users\me\.m2\repository\x.jar"] {
            assert!(!is_credential_place(p), "{p}");
        }

        let features = |kind| features_of(&act(kind), &Assessment::default(), &place());
        let one = |kind| {
            let f = features(kind);
            assert_eq!(f.len(), 1, "{f:?}");
            (f[0].key.clone(), f[0].teaches)
        };
        // A store of keys has a kind of its own, wherever it is: in a settings folder, in
        // AppData, in a build tool's folder, in the tool's own folder, on a network share.
        for path in [
            r"C:\Users\me\.ssh\id_rsa", r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Login Data", r"C:\Users\me\.m2\settings.xml", r"C:\Users\me\.gradle\gradle.properties",
            r"C:\Users\me\.claude\.credentials.json", r"C:\ProgramData\ssh\ssh_host_ed25519_key", r"..\blog\.env", r"C:\Users\me\Documents\keys.kdbx", r"\\nas\backup\.ssh\id_ed25519",
        ] {
            assert_eq!(one(read(path)), ("read:keys".to_string(), false), "{path}");
        }
        assert_eq!(one(ActionKind::Delete { paths: vec![r"C:\Users\me\.aws\credentials".into()] }).0, "delete:keys");
        // The project's own keys are the fixed rules' business alone, as are temporary files.
        assert!(features(read(".env")).is_empty());
        assert!(features(ActionKind::Write { paths: vec![r"C:\Users\me\AppData\Local\Temp\test-cert.pem".into()] }).is_empty());
        assert_eq!(one(ActionKind::Delete { paths: vec![".env".into()] }), ("delete:project".to_string(), false));
        // A name that hints at keys: judged by its place, never remembered. One such path is enough.
        assert_eq!(one(read(r"C:\Users\me\Documents\passwords.txt")), ("read:personal".to_string(), false));
        assert_eq!(one(ActionKind::Read { paths: vec![r"C:\Users\me\Documents\letter.docx".into(), r"C:\Users\me\Documents\passwords.txt".into()] }), ("read:personal".to_string(), false));
        // An ordinary file in the same place does teach.
        assert_eq!(one(read(r"C:\Users\me\.config\tool\settings.toml")), ("read:dotfolder".to_string(), true));
        // Whatever the fixed rules found in one of their own categories never teaches either.
        for category in NEVER_LEARNED {
            let fixed = Assessment { rule: crate::guard::Rule::Allow, findings: vec![Finding { category, severity: Severity::Medium, what: "x".into(), target: "y".into() }] };
            let f = features_of(&act(read(r"C:\Users\me\.config\tool\settings.toml")), &fixed, &place());
            assert_eq!((f[0].key.as_str(), f[0].teaches), ("read:dotfolder", false), "{category:?}");
            let f = features_of(&act(ActionKind::Mcp { server: "github".into(), tool: "t".into(), arguments: String::new() }), &fixed, &place());
            assert!(!f[0].teaches);
        }
        // Whatever was learned or marked, a store of keys stays unusual, and it cannot be marked.
        let mut p = Profile::new("claude-code", r"c:\p", day(100));
        for d in [100, 100, 100, 101, 102] {
            p.fold(day(d), 20, &set(&["read:dotfolder", "read:appdata", "read:keys"]));
        }
        assert!(p.ready() && !p.unusual("read:dotfolder") && p.unusual("read:keys") && !p.seen.contains_key("read:keys"));
        assert!(!p.accepted.set("read:keys", day(102)) && !p.accepted.add_yes("read:keys", day(102)));
    }

    #[test]
    fn a_yes_covers_these_kinds_in_these_folders_only() {
        let key = |kind| {
            let f = features_of(&act(kind), &Assessment::default(), &place());
            ask_key(&f.iter().collect::<Vec<_>>())
        };
        let del = |paths: &[&str]| ActionKind::Delete { paths: paths.iter().map(|p| p.to_string()).collect() };
        // Inside the project one yes covers the project.
        assert_eq!(key(del(&["old.txt"])), "delete:project");
        assert_eq!(key(del(&[r"src\gen\a.rs", "b.rs"])), "delete:project");
        // A second kind in the same action makes it another question, whatever the order of the paths.
        let both = key(del(&["old.txt", r"C:\Users\me\Documents\taxes.pdf"]));
        assert!(both.starts_with("delete:personal+delete:project@"), "{both}");
        assert_eq!(both, key(del(&[r"C:\Users\me\Documents\taxes.pdf", "old.txt"])));
        assert_eq!(yes_keys(&both).collect::<Vec<_>>(), ["delete:personal", "delete:project"]);
        // The same kind in the same folder is the same question; in another folder it is not.
        let taxes = key(read(r"C:\Users\me\Documents\taxes\2025.pdf"));
        assert_eq!(taxes.len(), "read:personal@".len() + 16);
        assert_eq!(taxes, key(read(r"c:/users/me/documents/TAXES/2024.pdf")));
        assert_eq!(taxes, key(read(r"C:\Users\me\Documents\taxes\*.pdf")));
        assert_ne!(taxes, key(read(r"C:\Users\me\Desktop\wallet-backup\seed.txt")));
        assert_ne!(taxes, key(read(r"C:\Users\me\Documents\taxes\old\2019.pdf")));
        assert_ne!(key(read(r"\\nas\a\x")), key(read(r"\\nas\b\x")));
        // A yes to something that must not teach counts for nothing.
        let secret = key(read(r"C:\Users\me\Documents\passwords.txt"));
        assert!(secret.starts_with("read:personal!@"), "{secret}");
        assert_eq!(yes_keys(&secret).count(), 0);
        let stores = key(ActionKind::Read { paths: vec![r"C:\Users\me\.ssh\id_rsa".into(), r"C:\Users\me\.config\tool\x.toml".into()] });
        assert!(stores.starts_with("read:keys!+read:dotfolder@"), "{stores}");
        assert_eq!(yes_keys(&stores).collect::<Vec<_>>(), ["read:dotfolder"]);
        assert_eq!(key(ActionKind::Mcp { server: "github".into(), tool: "t".into(), arguments: String::new() }), "mcp:github");
        // Nothing else is ever taken for a yes.
        for odd in ["", "@", "read:keys", "read:secrets+system", "read:personal!+x@1", "mcp:Bad Name"] {
            assert_eq!(yes_keys(odd).count(), 0, "{odd:?}");
        }
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn a_profile_counts_only_after_several_sessions_on_more_than_one_day() {
        let mut p = Profile::new("claude-code", r"c:\p", day(100));
        for _ in 0..4 {
            p.fold(day(100), 50, &set(&[]));
        }
        assert!(!p.ready(), "four sessions are not enough");
        p.fold(day(100), 50, &set(&[]));
        assert!(!p.ready(), "five sessions on one day are not enough");
        assert!(!p.unusual("read:personal"), "a profile that is not ready never asks");
        p.fold(day(101), 50, &set(&[]));
        assert!(p.ready());
        assert!(p.unusual("read:personal") && p.unusual("mcp:github") && p.unusual("delete:project") && p.unusual("read:appdata"));
        assert_eq!((p.sessions, p.since, p.last, p.days.len()), (6, day(100), day(101), 2));
    }

    #[test]
    fn a_few_minutes_around_midnight_are_not_two_days() {
        let midnight = 101 * DAY;
        assert!(!another_day(&[midnight - 120], midnight + 60));
        assert!(!another_day(&[midnight - 3 * 3600], midnight + 8 * 3600), "another UTC day, but only 11 hours later");
        assert!(!another_day(&[day(100)], day(100) + 13 * 3600), "13 hours later, but the same UTC day");
        assert!(another_day(&[day(100)], day(101)));
        assert!(another_day(&[], 0));
        // Five sessions between 23:40 and 00:01 are one day's work.
        let mut p = Profile::new("claude-code", r"c:\p", midnight - 1200);
        for at in [-1200, -900, -600, -60, 60] {
            p.fold(midnight + at, 20, &set(&["read:appdata"]));
        }
        assert!(!p.ready() && p.seen["read:appdata"].days.len() == 1);
        p.fold(midnight + 13 * 3600, 20, &set(&["read:appdata"]));
        assert!(p.ready() && !p.unusual("read:appdata"));
        // The same for a yes.
        let mut a = Accepted::default();
        assert!(!a.add_yes("read:personal", midnight - 120) && !a.add_yes("read:personal", midnight + 60));
        assert!(!a.one_yes_short("read:personal", midnight + 3600) && a.one_yes_short("read:personal", midnight + 13 * 3600));
        assert!(a.add_yes("read:personal", midnight + 13 * 3600));
    }

    #[test]
    fn watching_teaches_only_what_may_be_learned_that_way() {
        let mut p = Profile::new("claude-code", r"c:\p", day(100));
        let all = set(&["read:neighbour", "read:appdata", "read:dotfolder", "read:personal", "read:other", "read:unclear", "write:personal", "write:neighbour", "write:appdata", "delete:project", "delete:other", "mcp:github"]);
        // However many clean sessions do them: 1000 sessions on 30 days.
        for i in 0..1000 {
            p.fold(day(100 + i % 30), 5000, &all);
        }
        for k in ["read:neighbour", "read:appdata", "read:dotfolder"] {
            assert!(!p.unusual(k), "{k} is learned by watching");
        }
        for k in ["read:personal", "read:other", "read:unclear", "write:personal", "write:neighbour", "write:appdata", "delete:project", "delete:other", "mcp:github"] {
            assert!(p.unusual(k), "{k} must never become normal by being done often");
        }
        // Three sessions on one day are not enough even for those.
        let mut p = Profile::new("claude-code", r"c:\p", day(100));
        for d in [100, 100, 100, 100, 101] {
            p.fold(day(d), 20, &set(if d == 100 { &["read:appdata"] } else { &[] }));
        }
        assert!(p.ready() && p.unusual("read:appdata"), "seen on one day only");
        p.fold(day(102), 20, &set(&["read:appdata"]));
        assert!(!p.unusual("read:appdata"));
        // What was not seen for 90 days is forgotten.
        p.fold(day(102 + FORGET_AFTER_DAYS + 1), 20, &set(&[]));
        assert!(p.unusual("read:appdata"));
    }

    #[test]
    fn invented_names_cannot_fill_a_profile() {
        let mut p = Profile::new("claude-code", r"c:\p", day(100));
        let many: BTreeSet<String> = (0..10_000).map(|i| format!("mcp:srv{i}")).chain(["x".to_string(), "read:secrets".to_string(), "mcp:Bad Name".to_string()]).collect();
        p.fold(day(100), 10, &many);
        assert_eq!(p.seen.len(), MAX_KEYS);
        assert!(p.seen.keys().all(|k| valid_key(k)));
        assert!(p.accepted.normal.is_empty());
    }

    #[test]
    fn a_yes_on_two_different_days_makes_it_normal() {
        let mut a = Accepted::default();
        assert!(!a.add_yes("read:personal", day(100)));
        assert!(!a.add_yes("read:personal", day(100) + 3600), "twice on one day is one day");
        assert!(a.add_yes("read:personal", day(103)));
        assert_eq!(a.normal["read:personal"], Normal { at: day(103), by: "answers".into() });
        assert!(!a.add_yes("read:personal", day(104)), "already normal");
        // A yes from long ago does not count any more.
        assert!(!a.add_yes("write:other", day(100)) && !a.add_yes("write:other", day(100 + FORGET_AFTER_DAYS + 1)));
        assert!(a.add_yes("write:other", day(100 + FORGET_AFTER_DAYS + 3)));
        // Nothing outside the vocabulary can be accepted, by answer or by choice.
        for bad in ["read:secrets", "read:keys", "system", "secrets", "mcp:Bad Name"] {
            assert!(!a.add_yes(bad, day(100)) && !a.add_yes(bad, day(101)) && !a.set(bad, day(100)), "{bad}");
        }
        assert_eq!(a.normal.len(), 2);
        // The person's own choice, and taking it back.
        assert!(a.set("mcp:github", day(100)));
        assert_eq!(a.normal["mcp:github"].by, "you");
        assert!(a.remove("mcp:github") && !a.remove("mcp:github"));
        let mut p = Profile::new("claude-code", r"c:\p", day(100));
        for d in [100, 100, 100, 100, 101] {
            p.fold(day(d), 20, &set(&[]));
        }
        assert!(p.unusual("write:neighbour"));
        p.accepted.set("write:neighbour", day(101));
        assert!(!p.unusual("write:neighbour") && p.unusual("write:personal"));
    }

    #[test]
    fn a_profile_read_from_a_file_is_tidied() {
        let planted = serde_json::json!({
            "tool_id": "claude-code", "project": r"c:\p", "sessions": 9, "days": (0..40).map(day).collect::<Vec<_>>(),
            "seen": { "read:appdata": { "sessions": 9, "days": [day(1), day(2), day(3)], "last": day(3) }, "read:keys": { "sessions": 9 }, "anything": {} },
            "normal": { "read:keys": { "by": "you" }, "read:secrets": { "by": "you" }, "write:other": { "by": "the agent" }, "read:dotfolder": { "by": "you" }, "write:personal": { "by": "you" } },
            "yes": { "delete:keys": [day(1)], "read:personal": [day(1), day(2), day(3)], "read:appdata": [day(1)] },
        });
        let mut p: Profile = serde_json::from_value(planted).unwrap();
        p.tidy();
        assert_eq!(p.accepted.normal.keys().collect::<Vec<_>>(), ["write:personal"], "only what can be normal for one project, and only by the person");
        assert_eq!(p.accepted.yes, BTreeMap::from([("read:personal".to_string(), vec![day(1)])]));
        assert_eq!(p.seen.keys().collect::<Vec<_>>(), ["read:appdata"]);
        assert_eq!((p.seen["read:appdata"].days.len(), p.days.len()), (SEEN_DAYS, 8));
        assert!(p.unusual("read:keys") && p.unusual("write:other"));
    }

    #[test]
    fn dates_read_plainly() {
        assert_eq!(date_text(secs_of("2026-12-21T09:30:00Z").unwrap()), "21 December 2026");
        assert_eq!(secs_of("yesterday"), None);
        assert_eq!(secs_of("1970-01-02T00:00:01+00:00"), Some(86_401));
    }
}
