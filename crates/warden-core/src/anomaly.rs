//! What is normal for an AI tool in a project, and what is unusual there. Pure: no I/O.
//!
//! Only a fixed vocabulary is ever kept: what was done ("read") in what kind of place
//! ("personal folders"), or the validated name of a connected tool. Never a command, a
//! file name or any other text an agent wrote, so nothing an agent writes can end up in
//! a profile or in the sentence shown to the person.
//!
//! Learning can only make AgentWarden ask more. The fixed rules decide first, and nothing
//! in here can change their answer.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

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
/// What was not seen for this long is forgotten.
pub const FORGET_AFTER_DAYS: i64 = 90;
/// Kinds of thing remembered per profile and per session (the fixed ones plus tool names).
pub const MAX_KEYS: usize = 48;
/// Paths looked at per action; an action that names more is unusual by itself.
const MAX_PATHS: usize = 256;

const PERSONAL: [&str; 6] = ["documents", "desktop", "downloads", "pictures", "videos", "music"];
/// Folders in the home folder that build tools keep their downloads in. Reading there is everyday work.
const TOOL_FOLDERS: [&str; 11] = [".cargo", ".rustup", ".npm", ".nvm", ".nuget", ".gradle", ".m2", ".pyenv", ".bun", ".deno", ".dotnet"];
/// The fixed rules own these: an action with such a finding never teaches anything.
const NEVER_LEARNED: [Category; 6] = [Category::Secrets, Category::System, Category::Upload, Category::RunDownload, Category::Disguised, Category::SelfProtect];

fn is_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// `PROGRA~1`: a short name stands for a folder with another name, which text alone cannot tell.
fn is_short_name(part: &str) -> bool {
    let (stem, ext) = part.rsplit_once('.').unwrap_or((part, ""));
    stem.len() <= 8 && ext.len() <= 3 && stem.as_bytes().windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit())
}

/// A path a tool reported, as lower-case `c:\a\b` text, or None when its text alone does not
/// say where it leads: network and device paths, `~` and `%VAR%`, short names, streams, `..`
/// above the drive. `base` (already normalised) is what a relative path starts from.
/// Nothing is opened. Only ASCII letters are lower-cased, so two different folders can never
/// become the same text.
pub fn norm(raw: &str, base: Option<&str>) -> Option<String> {
    if raw.is_empty() || raw.len() > 1024 || raw.chars().any(char::is_control) {
        return None;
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
        parts.push(p.to_ascii_lowercase());
    }
    Some(if parts.len() == 1 { format!("{}\\", parts[0]) } else { parts.join("\\") })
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

fn is_personal(first: &str) -> bool {
    PERSONAL.contains(&first) || first.starts_with("onedrive") || matches!(first, "dropbox" | "google drive" | "iclouddrive")
}

/// Why `dir` is too wide to be "the project", or None. A session in the home folder, on a
/// drive root or in the Documents folder itself gets no opinion and teaches nothing: there
/// "inside the project" would mean "nearly everything". This is decided from the folder the
/// tool works in alone, never from a `.git` folder, which a hostile repository could plant.
pub fn too_broad(dir: &str, home: &str) -> Option<&'static str> {
    if home.len() <= 3 || !is_drive(home) || !is_drive(dir) {
        return Some("home");
    }
    if dir.len() <= 3 {
        return Some("drive");
    }
    if inside(home, dir) {
        return Some("home");
    }
    if let Some(rel) = below(dir, home) {
        let parts: Vec<&str> = rel.split('\\').collect();
        // With OneDrive backup, Documents and Desktop live in the OneDrive folder.
        if is_personal(parts[0]) && (parts.len() == 1 || (parts.len() == 2 && parts[0].starts_with("onedrive") && PERSONAL.contains(&parts[1]))) {
            return Some("personal");
        }
        if parts[0] == "appdata" && parts.len() <= 2 {
            return Some("appdata");
        }
    }
    let mut top = dir[3..].split('\\');
    let (first, deeper) = (top.next().unwrap_or(""), top.next().is_some());
    if first == "windows" || (!deeper && matches!(first, "users" | "programdata" | "program files" | "program files (x86)")) {
        return Some("system");
    }
    if is_credential_place(dir) {
        return Some("secrets");
    }
    None
}

/// The folders that places are measured against, as [`norm`] text.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    pub project: String,
    pub home: String,
}

impl Place {
    /// None when the folder cannot be read from its text or is [`too_broad`].
    pub fn new(cwd: &str, home: &str) -> Option<Place> {
        let (project, home) = (norm(cwd, None)?, norm(home, None)?);
        too_broad(&project, &home).is_none().then_some(Place { project, home })
    }
}

/// The kind of place a path is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zone {
    Project,
    /// Temporary folders.
    Scratch,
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
    Appdata,
    /// Anywhere else, and every path that could not be read from its text.
    Other,
}

/// Where a normalised path is. From the text alone: a link inside the project that leads
/// elsewhere still counts as the project.
pub fn zone(path: &str, place: &Place) -> Zone {
    if inside(path, &place.project) {
        return Zone::Project;
    }
    if let Some(rel) = below(path, &place.home) {
        let first = rel.split('\\').next().unwrap_or("");
        if inside(rel, r"appdata\local\temp") {
            return Zone::Scratch;
        }
        if is_personal(first) {
            return Zone::Personal;
        }
        if first == "appdata" {
            return Zone::Appdata;
        }
        if TOOL_FOLDERS.contains(&first) {
            return Zone::Tools;
        }
        if first.starts_with('.') {
            return Zone::Dotfolder;
        }
    }
    let rest = path.get(3..).unwrap_or("");
    let first = rest.split('\\').next().unwrap_or("");
    if matches!(first, "temp" | "tmp") || inside(rest, r"windows\temp") {
        return Zone::Scratch;
    }
    // Folders next to the project, unless "next to" would mean the whole drive or home folder.
    if let Some((parent, _)) = place.project.rsplit_once('\\') {
        if parent.len() > 2 && !inside(&place.home, parent) && inside(path, parent) {
            return Zone::Neighbour;
        }
    }
    if matches!(first, "windows" | "program files" | "program files (x86)" | "programdata") {
        return Zone::Programs;
    }
    Zone::Other
}

/// Places where keys, passwords and logins are kept (lower-case path with `\`). The same
/// list the security analyst uses for sandboxes. An action on one never teaches anything,
/// even if the fixed rules missed it.
pub fn is_credential_place(p: &str) -> bool {
    let name = p.rsplit('\\').next().unwrap_or("");
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    let has = |folder: &str| p.split('\\').any(|c| c == folder);
    has(".ssh") || has(".aws") || has(".gnupg") || has(".azure") || has(".kube")
        || p.contains(r"\.config\gcloud") || p.contains(r"\.docker\config.json")
        || p.contains(r"\microsoft\credentials") || p.contains(r"\microsoft\protect") || p.contains(r"\microsoft\vault")
        || matches!(name, "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "login data" | "login data-journal" | "cookies" | "cookies-journal" | "cookies.sqlite"
            | "local state" | "key4.db" | "logins.json" | ".netrc" | "_netrc" | ".npmrc" | ".pypirc" | ".pgpass" | ".git-credentials" | ".env")
        || name.starts_with(".env.")
        || matches!(ext, "kdbx" | "pfx" | "p12" | "pem" | "key")
        || (matches!(ext, "json" | "yaml" | "yml" | "toml") && matches!(name.split('.').next(), Some("secret" | "secrets")))
        || p.contains("wallet") || p.contains("credentials") || p.contains("passwd") || p.contains("password")
        || p.contains(r"\secrets\")
}

const OPS: [&str; 3] = ["read", "write", "delete"];
const ZONES: [&str; 5] = ["neighbour", "personal", "dotfolder", "appdata", "other"];

fn zone_key(op: &'static str, z: Zone) -> Option<String> {
    let place = match (op, z) {
        (_, Zone::Scratch) | ("read", Zone::Project | Zone::Tools | Zone::Programs) | ("write", Zone::Project) => return None,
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

/// Whether `key` is one of the things this part can know about. Everything else, such as
/// reading keys and passwords or changing system settings, belongs to the fixed rules and
/// can never be learned or marked as normal.
pub fn valid_key(key: &str) -> bool {
    match key.split_once(':') {
        Some(("mcp", name)) => name == "*" || valid_name(name),
        Some(("delete", "project")) => true,
        Some((op, place)) => OPS.contains(&op) && ZONES.contains(&place),
        None => false,
    }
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
    /// anything else, but never remembered.
    pub teaches: bool,
}

/// What an action does, as far as the tool's own file and connection tools say it. A shell
/// command gives nothing: the files a command touches are not known from its text.
pub fn features_of(action: &Action, fixed: &Assessment, place: &Place) -> Vec<Feature> {
    let fixed_owns = fixed.findings.iter().any(|f| NEVER_LEARNED.contains(&f.category));
    let mut out: Vec<Feature> = Vec::new();
    let mut add = |key: String, teaches: bool| match out.iter_mut().find(|f| f.key == key) {
        Some(f) => f.teaches |= teaches,
        None => out.push(Feature { key, teaches }),
    };
    let (op, paths) = match &action.kind {
        ActionKind::Read { paths } => ("read", paths),
        ActionKind::Write { paths } => ("write", paths),
        ActionKind::Delete { paths } => ("delete", paths),
        ActionKind::Mcp { server, .. } => {
            add(mcp_key(server), !fixed_owns);
            return out;
        }
        _ => return out,
    };
    let base = action.cwd.as_ref().and_then(|c| c.to_str()).and_then(|c| norm(c, None));
    let base = base.as_deref().unwrap_or(&place.project);
    for raw in paths.iter().take(MAX_PATHS) {
        let (z, secret) = match norm(raw, Some(base)) {
            Some(p) => (zone(&p, place), is_credential_place(&p)),
            None => (Zone::Other, is_credential_place(&raw.replace('/', "\\").to_ascii_lowercase())),
        };
        if let Some(key) = zone_key(op, z) {
            add(key, !fixed_owns && !secret);
        }
    }
    if paths.len() > MAX_PATHS {
        add(format!("{op}:other"), false);
    }
    out
}

/// Days since 1970 (UTC) of an RFC 3339 time.
pub fn day_of(ts: &str) -> Option<i64> {
    secs_of(ts).map(|s| s.div_euclid(86_400))
}

/// Seconds since 1970 of an RFC 3339 time.
pub fn secs_of(ts: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(ts).ok().map(|t| t.timestamp())
}

/// "21 December 2026" for a day number.
pub fn date_text(day: i64) -> String {
    chrono::DateTime::from_timestamp(day * 86_400, 0).map(|t| t.format("%-d %B %Y").to_string()).unwrap_or_default()
}

fn add_day(days: &mut Vec<i64>, day: i64, cap: usize) {
    if !days.contains(&day) && days.len() < cap {
        days.push(day);
    }
}

/// How often something was seen in clean sessions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Seen {
    pub sessions: u32,
    /// Different days it was seen on (no more than needed to decide).
    pub days: Vec<i64>,
    pub last: i64,
}

/// Something the person accepted as normal.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Normal {
    pub day: i64,
    /// "you": chosen in the dashboard. "answers": allowed on two different days.
    pub by: String,
}

/// "Normal" answers and the yes answers leading up to them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Accepted {
    pub normal: BTreeMap<String, Normal>,
    /// Days on which the person allowed this when asked.
    pub yes: BTreeMap<String, Vec<i64>>,
}

impl Accepted {
    /// A "yes" to a question about `key`. True when that made it normal: the same answer on
    /// two different days, so a person who never opens the dashboard is not asked for ever.
    pub fn add_yes(&mut self, key: &str, day: i64) -> bool {
        if !valid_key(key) || self.normal.contains_key(key) || (self.yes.len() >= MAX_KEYS && !self.yes.contains_key(key)) {
            return false;
        }
        let days = self.yes.entry(key.to_string()).or_default();
        add_day(days, day, YES_DAYS);
        if days.len() < YES_DAYS {
            return false;
        }
        self.yes.remove(key);
        self.normal.insert(key.to_string(), Normal { day, by: "answers".into() });
        true
    }

    /// The person's own choice in the dashboard. False for a key that cannot be normal.
    pub fn set(&mut self, key: &str, day: i64) -> bool {
        if !valid_key(key) || (self.normal.len() >= MAX_KEYS && !self.normal.contains_key(key)) {
            return false;
        }
        self.yes.remove(key);
        self.normal.insert(key.to_string(), Normal { day, by: "you".into() });
        true
    }

    /// Asks about `key` again from now on. False when it was not marked.
    pub fn remove(&mut self, key: &str) -> bool {
        self.yes.remove(key);
        self.normal.remove(key).is_some()
    }
}

/// What AgentWarden knows about one AI tool in one project.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub tool_id: String,
    /// The project folder, as [`norm`] text.
    pub project: String,
    /// Clean sessions counted.
    pub sessions: u32,
    pub actions: u64,
    /// Different days with a clean session (no more than a handful are kept).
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
    pub fn new(tool_id: &str, project: &str) -> Self {
        Profile { tool_id: tool_id.into(), project: project.into(), ..Default::default() }
    }

    /// Adds one clean session. Each kind of thing counts once per session, however often
    /// it happened in it: volume does not make something normal.
    pub fn fold(&mut self, day: i64, actions: u64, keys: &BTreeSet<String>) {
        if self.sessions == 0 {
            self.since = day;
        }
        self.sessions += 1;
        self.actions += actions;
        self.last = day;
        add_day(&mut self.days, day, 8);
        for key in keys.iter().filter(|k| valid_key(k)) {
            if self.seen.len() >= MAX_KEYS && !self.seen.contains_key(key) {
                continue;
            }
            let s = self.seen.entry(key.clone()).or_default();
            s.sessions += 1;
            s.last = day;
            add_day(&mut s.days, day, SEEN_DAYS);
        }
        self.seen.retain(|_, s| day - s.last <= FORGET_AFTER_DAYS);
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
    let Some((op, place)) = key.split_once(':').filter(|_| valid_key(key)) else { return "do this".into() };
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
        "project" => "files in this project",
        "neighbour" => "files in a folder next to this project",
        "personal" => "files in your personal folders (Documents, Desktop, Downloads and the like)",
        "dotfolder" => "files in a settings folder in your home folder (one whose name starts with a dot)",
        "appdata" => "files in AppData, where programs keep their own data",
        _ => "files elsewhere on this PC",
    };
    format!("{verb} {place}")
}

/// The one sentence for the person when an action is unusual.
pub fn reason(tool_id: &str, key: &str) -> String {
    format!("This is unusual for {} in this project: it does not normally {} when it works here.", tool_name(tool_id), words(key, false))
}

/// `key` as a line in a list: "Opening files in your personal folders (…)".
pub fn plain(key: &str) -> String {
    words(key, true)
}

/// Which of several unusual things to name first: changes before reads, personal folders first.
pub fn rank(key: &str) -> u8 {
    match key.split_once(':') {
        Some(("delete", _)) => 0,
        Some(("write", _)) => 1,
        Some(("read", "personal")) => 2,
        Some(("mcp", _)) => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use crate::guard::Finding;

    const HOME: &str = r"c:\users\me";

    fn place() -> Place {
        Place::new(r"C:\Users\me\code\shop", r"C:\Users\me").unwrap()
    }

    fn act(kind: ActionKind) -> Action {
        Action { app: "claude-code".into(), session: "s".into(), cwd: None, tool: "t".into(), kind }
    }

    fn keys(kind: ActionKind) -> Vec<String> {
        features_of(&act(kind), &Assessment::default(), &place()).into_iter().map(|f| f.key).collect()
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
            (r"C:\Users\JÜRGEN\x", r"c:\users\jÜrgen\x"),
        ] {
            assert_eq!(norm(raw, None).as_deref(), Some(want), "{raw}");
        }
        for bad in [
            "", r"\\attacker\share\x", "//attacker/share", r"\\?\UNC\attacker\share", r"\\.\pipe\x", r"C:x", "C:", r"C:\a\..\..\b", r"C:\a\file.txt:stream",
            r"C:\PROGRA~1\x", r"C:\Users\me\DOCUME~1\x", r"C:\a\*", "C:\\a\nb", "C:\\a\u{1b}[31m", r"\Users\me", "relative\\path", "~/Documents/x", r"%USERPROFILE%\x", "$HOME/x", r"C:\a\...\b",
        ] {
            assert_eq!(norm(bad, None), None, "{bad:?} must not be understood");
        }
        assert_eq!(norm(&format!(r"C:\{}", "a".repeat(1100)), None), None);
        // A relative path starts from the given folder and cannot climb out of the drive.
        assert_eq!(norm(r"src\main.rs", Some(r"c:\p")).as_deref(), Some(r"c:\p\src\main.rs"));
        assert_eq!(norm(r"..\..\Documents\x", Some(r"c:\users\me\code\shop")).as_deref(), Some(r"c:\users\me\documents\x"));
        assert_eq!(norm(r"..\..\..", Some(r"c:\p")), None);
        // A name with a tilde that is not a short name is fine.
        assert!(norm(r"C:\p\notes~draft.txt", None).is_some());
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
            (r"c:\users\me\appdata", "appdata"),
            (r"c:\users\me\appdata\roaming", "appdata"),
            (r"c:\windows\system32", "system"),
            (r"c:\program files", "system"),
            (r"d:\users", "system"),
            (r"c:\users\me\.ssh", "secrets"),
            (r"c:\users\me\.aws", "secrets"),
        ] {
            assert_eq!(too_broad(dir, HOME), Some(why), "{dir}");
        }
        for ok in [r"c:\users\me\code\shop", r"c:\users\me\documents\my-website", r"c:\users\me\onedrive\documents\thesis", r"d:\work\api", r"c:\users\me\.dotfiles", r"c:\users\me\appdata\local\myapp"] {
            assert_eq!(too_broad(ok, HOME), None, "{ok}");
        }
        // Without a known home folder nothing can be told apart, so there is no project at all.
        assert_eq!(too_broad(r"d:\work\api", ""), Some("home"));
        assert_eq!(too_broad(r"d:\work\api", r"c:\"), Some("home"));
        assert!(Place::new(r"\\server\share\proj", r"C:\Users\me").is_none());
        assert!(Place::new(r"C:\Users\me", r"C:\Users\me").is_none());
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
            (r"c:\users\me\.config\tool\x", Zone::Dotfolder),
            (r"c:\users\me\.gitconfig", Zone::Dotfolder),
            (r"c:\users\me\notes.txt", Zone::Other),
            (r"c:\users\other\documents\x", Zone::Other),
            (r"c:\program files\git\bin\git.exe", Zone::Programs),
            (r"c:\windows\temp\x", Zone::Scratch),
            (r"c:\windows\system32\drivers\etc\hosts", Zone::Programs),
            (r"d:\backup\x", Zone::Other),
        ] {
            assert_eq!(zone(path, &p), want, "{path}");
        }
        // A project in Documents is a project; the rest of Documents stays personal.
        let p = Place::new(r"C:\Users\me\Documents\my-website", r"C:\Users\me").unwrap();
        assert_eq!(zone(r"c:\users\me\documents\my-website\index.html", &p), Zone::Project);
        assert_eq!(zone(r"c:\users\me\documents\letters\x.docx", &p), Zone::Personal);
        // "Next to the project" never means the whole drive or the whole home folder.
        let p = Place::new(r"D:\api", r"C:\Users\me").unwrap();
        assert_eq!(zone(r"d:\other\x", &p), Zone::Other);
        let p = Place::new(r"C:\Users\me\shop", r"C:\Users\me").unwrap();
        assert_eq!(zone(r"c:\users\me\blog\x", &p), Zone::Other);
    }

    #[test]
    fn actions_become_fixed_words_only() {
        assert!(keys(ActionKind::Read { paths: vec![r"C:\Users\me\code\shop\a.rs".into(), "src/b.rs".into()] }).is_empty(), "the project is never unusual");
        assert!(keys(ActionKind::Read { paths: vec![r"C:\Users\me\.cargo\registry\x".into(), r"C:\Program Files\nodejs\node.exe".into()] }).is_empty());
        assert!(keys(ActionKind::Write { paths: vec![r"C:\Users\me\AppData\Local\Temp\x".into()] }).is_empty());
        assert!(keys(ActionKind::Shell { command: r"type C:\Users\me\Documents\x".into() }).is_empty(), "a command's files are not known");
        assert_eq!(keys(ActionKind::Read { paths: vec![r"C:\Users\me\Documents\a".into(), r"C:\Users\me\Desktop\b".into()] }), ["read:personal"]);
        assert_eq!(keys(ActionKind::Read { paths: vec![r"..\..\Documents\a".into()] }), ["read:personal"], "`..` does not hide where a path leads");
        assert_eq!(keys(ActionKind::Read { paths: vec![r"\\server\share\x".into()] }), ["read:other"]);
        assert_eq!(keys(ActionKind::Read { paths: vec!["~/Documents/x".into()] }), ["read:other"], "not understood is never the project");
        assert_eq!(keys(ActionKind::Write { paths: vec![r"C:\Users\me\.cargo\config.toml".into()] }), ["write:dotfolder"]);
        assert_eq!(keys(ActionKind::Write { paths: vec![r"C:\Windows\System32\drivers\etc\hosts".into()] }), ["write:other"]);
        assert_eq!(keys(ActionKind::Delete { paths: vec!["old.txt".into(), r"C:\Users\me\code\blog\x".into()] }), ["delete:project", "delete:neighbour"]);
        assert_eq!(keys(ActionKind::Mcp { server: "GitHub".into(), tool: "x".into(), arguments: "{}".into() }), ["mcp:github"]);
        // A relative path starts from the folder the action itself reports.
        let mut a = act(ActionKind::Read { paths: vec!["x.txt".into()] });
        a.cwd = Some(r"C:\Users\me\Documents".into());
        assert_eq!(features_of(&a, &Assessment::default(), &place())[0].key, "read:personal");
        // More paths than are looked at is unusual by itself.
        assert_eq!(keys(ActionKind::Read { paths: vec!["a.rs".into(); 300] }), ["read:other"]);
    }

    #[test]
    fn hostile_text_never_becomes_a_key() {
        for server in ["evil\nuser_ok", "\u{1b}[31mred", "[ready]", "a b", "", &"x".repeat(41), "näme", "../../x", "mcp:github"] {
            assert_eq!(keys(ActionKind::Mcp { server: server.into(), tool: "t".into(), arguments: String::new() }), ["mcp:*"], "{server:?}");
        }
        for path in ["C:\\Users\\me\\Documents\\a\nuser_ok", "C:\\\u{1b}[2J", r"C:\Users\me\Documents\[ready]"] {
            for k in keys(ActionKind::Read { paths: vec![path.into()] }) {
                assert!(valid_key(&k), "{k}");
            }
        }
        for bad in ["read:secrets", "read:project", "write:project", "system", "secrets", "read:", ":personal", "mcp:", "mcp:A", "mcp:a b", "upload:other", "delete:everything", "read:personal\n"] {
            assert!(!valid_key(bad), "{bad:?}");
        }
        for good in ["read:personal", "write:neighbour", "delete:project", "delete:other", "mcp:github", "mcp:*", "mcp:my.server_1-x"] {
            assert!(valid_key(good), "{good}");
        }
        // The sentence holds fixed words and a validated name, whatever the key says.
        let s = reason("claude-code\u{1b}[31m", "mcp:evil\nname");
        assert_eq!(s, "This is unusual for this AI tool in this project: it does not normally do this when it works here.");
        assert_eq!(
            reason("claude-code", "read:personal"),
            "This is unusual for Claude Code in this project: it does not normally open files in your personal folders (Documents, Desktop, Downloads and the like) when it works here."
        );
        assert_eq!(plain("mcp:github"), "Using the connected tool \"github\"");
        assert_eq!(plain("delete:project"), "Deleting files in this project");
    }

    #[test]
    fn keys_passwords_and_system_actions_never_teach() {
        for p in [
            r"c:\users\me\.ssh\id_rsa", r"c:\users\me\.ssh\known_hosts", r"c:\users\me\.aws\credentials", r"c:\users\me\.git-credentials",
            r"c:\users\me\appdata\local\google\chrome\user data\default\login data", r"c:\users\me\appdata\local\google\chrome\user data\default\network\cookies",
            r"c:\ws\proj\.env", r"c:\ws\proj\.env.local", r"c:\ws\server.pem", r"c:\ws\tls.key", r"c:\ws\cert.pfx", r"c:\ws\my_wallet.dat", r"c:\ws\passwords.txt",
            r"c:\users\me\.kube\config", r"c:\users\me\.config\gcloud\x.json", r"c:\users\me\.docker\config.json", r"c:\users\me\appdata\roaming\microsoft\protect\x", r"c:\ws\secrets.yaml", r"c:\users\me\.npmrc",
        ] {
            assert!(is_credential_place(p), "{p}");
        }
        for p in [r"c:\ws\src\main.rs", r"c:\ws\.envrc", r"c:\ws\keyboard.rs", r"c:\users\me\.config\tool\settings.toml", r"c:\users\me\documents\letter.docx"] {
            assert!(!is_credential_place(p), "{p}");
        }
        // Judged like any other file in that place, but never remembered.
        let f = features_of(&act(ActionKind::Read { paths: vec![r"C:\Users\me\.ssh\id_rsa".into()] }), &Assessment::default(), &place());
        assert_eq!(f, [Feature { key: "read:dotfolder".into(), teaches: false }]);
        let f = features_of(&act(ActionKind::Read { paths: vec![r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Login Data".into()] }), &Assessment::default(), &place());
        assert_eq!(f, [Feature { key: "read:appdata".into(), teaches: false }]);
        // An ordinary file in the same place does teach.
        let f = features_of(&act(ActionKind::Read { paths: vec![r"C:\Users\me\.config\tool\settings.toml".into()] }), &Assessment::default(), &place());
        assert_eq!(f, [Feature { key: "read:dotfolder".into(), teaches: true }]);
        // Whatever the fixed rules found in one of their own categories never teaches either.
        for category in NEVER_LEARNED {
            let fixed = Assessment { rule: crate::guard::Rule::Allow, findings: vec![Finding { category, severity: Severity::Medium, what: "x".into(), target: "y".into() }] };
            let f = features_of(&act(ActionKind::Read { paths: vec![r"C:\Users\me\.config\tool\settings.toml".into()] }), &fixed, &place());
            assert_eq!(f, [Feature { key: "read:dotfolder".into(), teaches: false }], "{category:?}");
            let f = features_of(&act(ActionKind::Mcp { server: "github".into(), tool: "t".into(), arguments: String::new() }), &fixed, &place());
            assert!(!f[0].teaches);
        }
    }

    fn set(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| k.to_string()).collect()
    }

    #[test]
    fn a_profile_counts_only_after_several_sessions_on_more_than_one_day() {
        let mut p = Profile::new("claude-code", r"c:\p");
        for _ in 0..4 {
            p.fold(100, 50, &set(&[]));
        }
        assert!(!p.ready(), "four sessions are not enough");
        p.fold(100, 50, &set(&[]));
        assert!(!p.ready(), "five sessions on one day are not enough");
        assert!(!p.unusual("read:personal"), "a profile that is not ready never asks");
        p.fold(101, 50, &set(&[]));
        assert!(p.ready());
        assert!(p.unusual("read:personal") && p.unusual("mcp:github") && p.unusual("delete:project") && p.unusual("read:appdata"));
        assert_eq!((p.sessions, p.since, p.last, p.days.len()), (6, 100, 101, 2));
    }

    #[test]
    fn watching_teaches_only_what_may_be_learned_that_way() {
        let mut p = Profile::new("claude-code", r"c:\p");
        let all = set(&["read:neighbour", "read:appdata", "read:dotfolder", "read:personal", "read:other", "write:personal", "write:neighbour", "write:appdata", "delete:project", "delete:other", "mcp:github"]);
        // However many clean sessions do them: 1000 sessions on 30 days.
        for i in 0..1000 {
            p.fold(100 + i % 30, 5000, &all);
        }
        for k in ["read:neighbour", "read:appdata", "read:dotfolder"] {
            assert!(!p.unusual(k), "{k} is learned by watching");
        }
        for k in ["read:personal", "read:other", "write:personal", "write:neighbour", "write:appdata", "delete:project", "delete:other", "mcp:github"] {
            assert!(p.unusual(k), "{k} must never become normal by being done often");
        }
        // Three sessions on one day are not enough even for those.
        let mut p = Profile::new("claude-code", r"c:\p");
        for d in [100, 100, 100, 100, 101] {
            p.fold(d, 20, &set(if d == 100 { &["read:appdata"] } else { &[] }));
        }
        assert!(p.ready() && p.unusual("read:appdata"), "seen on one day only");
        p.fold(102, 20, &set(&["read:appdata"]));
        assert!(!p.unusual("read:appdata"));
        // What was not seen for 90 days is forgotten.
        p.fold(102 + FORGET_AFTER_DAYS + 1, 20, &set(&[]));
        assert!(p.unusual("read:appdata"));
    }

    #[test]
    fn invented_names_cannot_fill_a_profile() {
        let mut p = Profile::new("claude-code", r"c:\p");
        let many: BTreeSet<String> = (0..10_000).map(|i| format!("mcp:srv{i}")).chain(["x".to_string(), "read:secrets".to_string(), "mcp:Bad Name".to_string()]).collect();
        p.fold(100, 10, &many);
        assert_eq!(p.seen.len(), MAX_KEYS);
        assert!(p.seen.keys().all(|k| valid_key(k)));
        assert!(p.accepted.normal.is_empty());
    }

    #[test]
    fn a_yes_on_two_different_days_makes_it_normal() {
        let mut a = Accepted::default();
        assert!(!a.add_yes("read:personal", 100));
        assert!(!a.add_yes("read:personal", 100), "twice on one day is one day");
        assert!(a.add_yes("read:personal", 103));
        assert_eq!(a.normal["read:personal"], Normal { day: 103, by: "answers".into() });
        assert!(!a.add_yes("read:personal", 104), "already normal");
        // Nothing outside the vocabulary can be accepted, by answer or by choice.
        for bad in ["read:secrets", "system", "secrets", "mcp:Bad Name"] {
            assert!(!a.add_yes(bad, 100) && !a.add_yes(bad, 101) && !a.set(bad, 100), "{bad}");
        }
        assert_eq!(a.normal.len(), 1);
        // The person's own choice, and taking it back.
        assert!(a.set("mcp:github", 100));
        assert_eq!(a.normal["mcp:github"].by, "you");
        assert!(a.remove("mcp:github") && !a.remove("mcp:github"));
        let mut p = Profile::new("claude-code", r"c:\p");
        for d in [100, 100, 100, 100, 101] {
            p.fold(d, 20, &set(&[]));
        }
        assert!(p.unusual("write:neighbour"));
        p.accepted.set("write:neighbour", 101);
        assert!(!p.unusual("write:neighbour") && p.unusual("write:personal"));
    }

    #[test]
    fn dates_read_plainly() {
        assert_eq!(day_of("2026-12-21T09:30:00Z"), Some(20_808));
        assert_eq!(date_text(20_808), "21 December 2026");
        assert_eq!(day_of("yesterday"), None);
        assert_eq!(secs_of("1970-01-02T00:00:01+00:00"), Some(86_401));
    }
}
