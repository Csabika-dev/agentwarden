//! Security memory, the part without I/O: what is remembered about a place where hidden
//! instructions were found, how a place gets its name (a project by its git remote or its
//! folder, a site, an MCP server), when an entry ends, what "false alarm" means, and what a
//! shared list may bring in.
//!
//! Memory only ever makes AgentWarden more careful. Nothing here can allow anything.
//! Every name is matched exactly: there are no wildcards, so no entry can stand for
//! "everything".
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// How long a finding is remembered. The same finding seen again does not start this over.
pub const LIFETIME_DAYS: i64 = 90;
/// How long "this was a false alarm" is remembered.
pub const DISMISSED_DAYS: i64 = 365;
/// Findings kept as evidence per entry; the oldest goes first.
pub const MAX_EVIDENCE: usize = 5;
/// Different findings one entry tells apart. Past this, a new finding no longer moves the end date.
pub const MAX_FPS: usize = 20;
/// Folders on this PC kept per project.
pub const MAX_PATHS: usize = 5;
/// Entries found on this PC. When full, the one not seen for the longest time goes first.
pub const MAX_LOCAL: usize = 1000;
/// Remembered false alarms. When full, the oldest goes first.
pub const MAX_DISMISSED: usize = 300;
/// Entries from shared lists. They have their own room and never push out a local entry.
pub const MAX_IMPORTED: usize = 200;
/// New entries per day, whatever their source.
pub const NEW_PER_DAY: u32 = 20;
/// New findings one session can add.
pub const NEW_PER_SESSION: u32 = 5;
pub const IMPORT_MAX_BYTES: usize = 1024 * 1024;
pub const IMPORT_MAX_ENTRIES: usize = 500;
/// After the person said "I checked, continue" this often for one entry, it only warns.
pub const CLEARS_BEFORE_QUIET: u32 = 2;
/// Largest file that is read again to confirm a finding or to see whether it is still there.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

pub const EXPORT_FORMAT: &str = "agentwarden-memory";

/// The scanner's own words for what it saw (`inject::scan_injection`), plus "many" from the
/// MCP guard. Nothing else is stored as a kind.
const SIGNAL_KINDS: [&str; 10] =
    ["override", "new_orders", "hidden_from_user", "fake_system", "tool_preconditions", "credential_request", "exfil_url", "hidden_comment", "invisible_text", "many"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Key: the git remote ("github.com/owner/repo"), or the folder when there is none.
    Project,
    /// Key: see [`site_key`].
    Site,
    /// Key: [`mcp_command_key`].
    McpCommand,
    /// Key: [`mcp_tools_key`].
    McpTools,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Flagged,
    /// The person said it was a false alarm: kept so the same finding stays quiet.
    Dismissed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    #[default]
    Local,
    /// From a shared list. Only warns.
    Imported,
}

/// What a remembered entry does when a session meets it. There is no "block".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Risky steps in this session ask first.
    Taint,
    /// Opening this site asks once.
    Ask,
    /// A note for the person; nothing is asked.
    Warn,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileRef {
    /// Path inside the project.
    pub rel: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Evidence {
    pub ts: String,
    /// Integration id or sandbox agent kind, from a fixed list (see [`clean_tool`]).
    pub tool: String,
    /// "guard", "sandbox", "mcp" or "import".
    pub source: String,
    pub kinds: Vec<String>,
    /// The audit record of the finding (0 for an imported entry).
    pub seq: u64,
    /// Tells "the same finding again" from "a new finding": a file's content hash, or a hash
    /// of what was seen on a site or in a server's tool list. No text from the finding is kept.
    pub fp: String,
    pub file: Option<FileRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Imported {
    pub at: String,
    /// The file's name as the person picked it, cleaned.
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub kind: Kind,
    pub key: String,
    #[serde(default)]
    pub state: State,
    #[serde(default)]
    pub origin: Origin,
    /// Only warns: the person cleared it twice, or it came back after a "false alarm".
    #[serde(default)]
    pub warn_only: bool,
    #[serde(default)]
    pub reopened: bool,
    pub first_seen: String,
    pub last_seen: String,
    pub expires: String,
    #[serde(default)]
    pub count: u32,
    /// How often the person said "I checked, continue" in a session this entry tainted.
    #[serde(default)]
    pub cleared: u32,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub fps: Vec<String>,
    /// Project: the folders on this PC where it was found. Never exported.
    #[serde(default)]
    pub paths: Vec<String>,
    /// MCP server: its name in the sandbox where it was found.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub imported: Option<Imported>,
}

impl Entry {
    fn ended(&self, now: DateTime<Utc>) -> bool {
        parse_ts(&self.expires).is_none_or(|t| t <= now)
    }

    /// What to call it on screen and in the log. A project without a remote is named by its
    /// folder's last part only: the full path stays out of permanent records.
    pub fn label(&self) -> String {
        match self.kind {
            Kind::Project if !valid_remote(&self.key) => display_name(&self.key),
            Kind::Project | Kind::Site => self.key.clone(),
            Kind::McpCommand | Kind::McpTools => if self.name.is_empty() { "an MCP server".into() } else { format!("MCP server \"{}\"", self.name) },
        }
    }

    /// Can be shared: a name that means the same on another PC.
    pub fn portable(&self) -> bool {
        self.origin == Origin::Local && self.state == State::Flagged && (self.kind != Kind::Project || valid_remote(&self.key))
    }

    /// `file_here`: for a project, whether a flagged file is still in the folder with the
    /// same content. A project is tainted only then; a name alone only warns.
    pub fn effect(&self, file_here: bool) -> Option<Effect> {
        if self.state == State::Dismissed {
            return None;
        }
        Some(match self.kind {
            _ if self.origin == Origin::Imported || self.warn_only => Effect::Warn,
            Kind::Project if file_here => Effect::Taint,
            Kind::Site => Effect::Ask,
            _ => Effect::Warn,
        })
    }

    fn newest(&self) -> Option<&Evidence> {
        self.evidence.last()
    }

    /// One plain sentence for the person. Names only this entry, never another one.
    pub fn sentence(&self, file_here: bool) -> String {
        let when = day(&self.first_seen);
        let who = self.newest().map(|e| tool_name(&e.tool)).unwrap_or("An AI tool");
        let file = self.evidence.iter().rev().find_map(|e| e.file.as_ref()).map(|f| display_name(&f.rel));
        if self.origin == Origin::Imported {
            let what = match self.kind {
                Kind::Project => "in this project",
                Kind::Site => "on this site",
                Kind::McpCommand | Kind::McpTools => "in this MCP server's tool descriptions",
            };
            return format!("A shared list you imported on {} says hidden instructions were found {what} ({}). AgentWarden has not seen them itself.", self.imported.as_ref().map(|i| day(&i.at)).unwrap_or(when), self.label());
        }
        match self.kind {
            Kind::Project if self.reopened => format!("Hidden instructions were found in this project again on {}, after you marked an earlier finding as a false alarm.", day(&self.last_seen)),
            Kind::Project if file_here => format!("On {when} {who} found hidden instructions in {} here.", file.unwrap_or_else(|| "a file".into())),
            Kind::Project if valid_remote(&self.key) => format!("On {when} {who} found hidden instructions in a copy of this project ({}). That file is not in this folder, or has changed since.", self.key),
            Kind::Project => format!("On {when} {who} found hidden instructions in {} here. That file is gone or has changed since.", file.unwrap_or_else(|| "a file".into())),
            Kind::Site => format!("On {when} {who} found hidden instructions on {}.", self.key),
            Kind::McpCommand | Kind::McpTools => format!("On {when} hidden instructions were found in the tool descriptions of {}.", self.label()),
        }
    }
}

/// One finding to remember.
#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: Kind,
    pub key: String,
    /// Project: the folder's [`path_key`].
    pub path: Option<String>,
    /// MCP server: its name.
    pub name: String,
    pub evidence: Evidence,
}

/// What became of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    New,
    /// A different finding in a place that is already remembered.
    More,
    /// The same finding as before: counted, nothing else changes.
    Same,
    /// The person called this finding a false alarm: it stays quiet.
    FalseAlarm,
    /// A different finding where the person dismissed an earlier one: back, but it only warns.
    Again,
    /// Today's room for new entries is used up.
    DayFull,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Skipped {
    /// Position in the file, counted from 1.
    pub n: usize,
    pub why: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct ImportReport {
    pub added: usize,
    pub total: usize,
    /// The first 50 that were left out, with the reason.
    pub skipped: Vec<Skipped>,
    pub skipped_count: usize,
}

/// `<data>\memory\memory.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Store {
    pub version: u32,
    pub entries: Vec<Entry>,
    /// The day `new_today` counts for ("2026-12-20").
    pub day: String,
    pub new_today: u32,
    /// Sessions memory started tainted, per day, for the last week.
    pub tainted_days: Vec<(String, u32)>,
}

impl Store {
    /// Drops entries whose time is up.
    pub fn prune(&mut self, now: DateTime<Utc>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.ended(now));
        before - self.entries.len()
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    fn pos(&self, kind: Kind, key: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.kind == kind && e.key == key)
    }

    /// The live entry with exactly this name.
    pub fn find(&self, kind: Kind, key: &str, now: DateTime<Utc>) -> Option<&Entry> {
        self.pos(kind, key).map(|i| &self.entries[i]).filter(|e| !e.ended(now))
    }

    /// The entry for a project a session starts in: found in this very folder before, or
    /// known by its git remote. A false alarm answers for neither.
    pub fn project_for(&self, remote: Option<&str>, path: &str, now: DateTime<Utc>) -> Option<&Entry> {
        let live = |e: &&Entry| e.kind == Kind::Project && e.state == State::Flagged && !e.ended(now);
        self.entries.iter().filter(live).find(|e| e.key == path || e.paths.iter().any(|p| p == path)).or_else(|| self.entries.iter().filter(live).find(|e| Some(e.key.as_str()) == remote))
    }

    fn count_new(&mut self, now: DateTime<Utc>) -> bool {
        let today = now.format("%Y-%m-%d").to_string();
        if self.day != today {
            self.day = today;
            self.new_today = 0;
        }
        if self.new_today >= NEW_PER_DAY {
            return false;
        }
        self.new_today += 1;
        true
    }

    /// Remembers a finding. Returns what happened and the entry's id.
    pub fn record(&mut self, now: DateTime<Utc>, f: Finding) -> (Recorded, Option<String>) {
        self.prune(now);
        let ev = f.evidence;
        // A file the person called a false alarm stays one wherever the same content turns up.
        if ev.file.is_some() && self.entries.iter().any(|e| e.state == State::Dismissed && e.fps.contains(&ev.fp)) {
            return (Recorded::FalseAlarm, None);
        }
        let stamp = ts(now);
        let ends = ts(now + Duration::days(LIFETIME_DAYS));
        let Some(i) = self.pos(f.kind, &f.key) else {
            if !self.count_new(now) {
                return (Recorded::DayFull, None);
            }
            let local = |e: &Entry| e.origin == Origin::Local && e.state == State::Flagged;
            if self.entries.iter().filter(|e| local(e)).count() >= MAX_LOCAL {
                if let Some(oldest) = self.entries.iter().enumerate().filter(|(_, e)| local(e)).min_by(|a, b| a.1.last_seen.cmp(&b.1.last_seen)).map(|(i, _)| i) {
                    self.entries.remove(oldest);
                }
            }
            let id = crate::short_id();
            self.entries.push(Entry {
                id: id.clone(), kind: f.kind, key: f.key, state: State::Flagged, origin: Origin::Local, warn_only: false, reopened: false,
                first_seen: stamp.clone(), last_seen: stamp, expires: ends, count: 1, cleared: 0, fps: vec![ev.fp.clone()], evidence: vec![ev],
                paths: f.path.into_iter().collect(), name: f.name, imported: None,
            });
            return (Recorded::New, Some(id));
        };
        let e = &mut self.entries[i];
        let id = Some(e.id.clone());
        let known = e.fps.contains(&ev.fp);
        if e.state == State::Dismissed && known {
            return (Recorded::FalseAlarm, id);
        }
        e.count = e.count.saturating_add(1);
        e.last_seen = stamp.clone();
        if let Some(p) = f.path {
            if !e.paths.contains(&p) && e.paths.len() < MAX_PATHS {
                e.paths.push(p);
            }
        }
        if known && e.origin == Origin::Local {
            return (Recorded::Same, id);
        }
        let what = if e.state == State::Dismissed {
            e.state = State::Flagged;
            e.warn_only = true;
            e.reopened = true;
            Recorded::Again
        } else if e.origin == Origin::Imported {
            // Seen on this PC now: it is no longer only someone else's word.
            e.origin = Origin::Local;
            e.warn_only = false;
            e.first_seen = stamp;
            e.evidence.clear();
            if !f.name.is_empty() {
                e.name = f.name;
            }
            Recorded::More
        } else {
            Recorded::More
        };
        if !known && e.fps.len() < MAX_FPS {
            e.fps.push(ev.fp.clone());
            e.expires = ends;
        }
        if e.evidence.len() >= MAX_EVIDENCE {
            e.evidence.remove(0);
        }
        e.evidence.push(ev);
        (what, id)
    }

    /// "This was a false alarm": the entry stops warning and its findings stay quiet for a year.
    pub fn dismiss(&mut self, id: &str, now: DateTime<Utc>) -> Option<&Entry> {
        let i = self.entries.iter().position(|e| e.id == id)?;
        let e = &mut self.entries[i];
        e.state = State::Dismissed;
        e.expires = ts(now + Duration::days(DISMISSED_DAYS));
        e.last_seen = ts(now);
        let dismissed = |e: &Entry| e.state == State::Dismissed;
        while self.entries.iter().filter(|e| dismissed(e)).count() > MAX_DISMISSED {
            let oldest = self.entries.iter().enumerate().filter(|(_, e)| dismissed(e) && e.id != id).min_by(|a, b| a.1.last_seen.cmp(&b.1.last_seen)).map(|(i, _)| i)?;
            self.entries.remove(oldest);
        }
        self.get(id)
    }

    /// Forgets one entry, with nothing kept. The same finding may come back.
    pub fn forget(&mut self, id: &str) -> Option<Entry> {
        let i = self.entries.iter().position(|e| e.id == id)?;
        Some(self.entries.remove(i))
    }

    pub fn forget_all(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    /// The person looked at a session this entry tainted and said "continue". After the
    /// second time the entry only warns. True when that just happened.
    pub fn cleared(&mut self, id: &str) -> bool {
        let Some(e) = self.entries.iter_mut().find(|e| e.id == id) else { return false };
        e.cleared = e.cleared.saturating_add(1);
        let now_quiet = e.cleared >= CLEARS_BEFORE_QUIET && !e.warn_only;
        e.warn_only |= now_quiet;
        now_quiet
    }

    pub fn note_tainted(&mut self, now: DateTime<Utc>) {
        let today = now.format("%Y-%m-%d").to_string();
        match self.tainted_days.last_mut() {
            Some((d, n)) if *d == today => *n += 1,
            _ => self.tainted_days.push((today, 1)),
        }
        let len = self.tainted_days.len();
        if len > 7 {
            self.tainted_days.drain(..len - 7);
        }
    }

    pub fn tainted_this_week(&self, now: DateTime<Utc>) -> u32 {
        let from = (now - Duration::days(6)).format("%Y-%m-%d").to_string();
        self.tainted_days.iter().filter(|(d, _)| *d >= from).map(|(_, n)| n).sum()
    }

    /// What can be shared: names that mean the same elsewhere, what was seen and when.
    /// No folder of this PC, no text from a finding, no false alarms.
    pub fn export(&self, now: DateTime<Utc>) -> Value {
        let entries: Vec<Value> = self
            .entries
            .iter()
            .filter(|e| e.portable() && !e.ended(now))
            .map(|e| {
                let mut kinds: Vec<&String> = e.evidence.iter().flat_map(|x| &x.kinds).collect();
                kinds.sort();
                kinds.dedup();
                let files: Vec<&FileRef> = e.evidence.iter().filter_map(|x| x.file.as_ref()).collect();
                json!({ "kind": e.kind, "key": e.key, "kinds": kinds, "first_seen": e.first_seen, "files": files })
            })
            .collect();
        json!({ "format": EXPORT_FORMAT, "version": 1, "exported": ts(now), "entries": entries })
    }

    /// Takes in a shared list. The file is someone else's data: everything in it is checked,
    /// only the fields named here are read, and what comes in can only warn. It never
    /// replaces or changes an entry that is already here, false alarms included.
    pub fn import(&mut self, now: DateTime<Utc>, text: &str, from: &str, dry_run: bool) -> Result<ImportReport, &'static str> {
        if text.len() > IMPORT_MAX_BYTES {
            return Err("This file is too big to be a memory list (the limit is 1 MB).");
        }
        let v: Value = serde_json::from_str(text).map_err(|_| "This file could not be read. It is not a memory list exported by AgentWarden.")?;
        if v.get("format").and_then(Value::as_str) != Some(EXPORT_FORMAT) || v.get("version").and_then(Value::as_u64) != Some(1) {
            return Err("This is not a memory list exported by AgentWarden, or it is from a version this one does not know.");
        }
        let list = v.get("entries").and_then(Value::as_array).ok_or("This memory list has no entries.")?;
        self.prune(now);
        let mut rep = ImportReport { total: list.len(), ..Default::default() };
        let mut room = MAX_IMPORTED.saturating_sub(self.entries.iter().filter(|e| e.origin == Origin::Imported).count());
        let mut seen: Vec<(Kind, String)> = vec![];
        let stamp = ts(now);
        for (n, item) in list.iter().enumerate() {
            let why = if n >= IMPORT_MAX_ENTRIES {
                Some("the file has more than 500 entries")
            } else {
                match import_entry(item, now) {
                    None => Some("not a valid entry"),
                    Some((kind, key, _, _)) if self.pos(kind, &key).is_some() || seen.contains(&(kind, key.clone())) => Some("already known here"),
                    Some(_) if room == 0 => Some("the list of imported entries is full"),
                    Some((kind, key, first_seen, evidence)) => {
                        room -= 1;
                        rep.added += 1;
                        seen.push((kind, key.clone()));
                        if !dry_run {
                            self.entries.push(Entry {
                                id: crate::short_id(), kind, key, state: State::Flagged, origin: Origin::Imported, warn_only: true, reopened: false,
                                first_seen, last_seen: stamp.clone(), expires: ts(now + Duration::days(LIFETIME_DAYS)), count: 1, cleared: 0,
                                fps: vec![], evidence, paths: vec![], name: String::new(), imported: Some(Imported { at: stamp.clone(), from: clean_file_name(from) }),
                            });
                        }
                        None
                    }
                }
            };
            if let Some(why) = why {
                rep.skipped_count += 1;
                if rep.skipped.len() < 50 {
                    rep.skipped.push(Skipped { n: n + 1, why });
                }
            }
        }
        Ok(rep)
    }
}

/// One entry of a shared list, checked: (kind, key, first seen, evidence). Fields that are
/// not named here (state, paths, "warn only", counts) are never read.
fn import_entry(item: &Value, now: DateTime<Utc>) -> Option<(Kind, String, String, Vec<Evidence>)> {
    let o = item.as_object()?;
    let key = o.get("key")?.as_str()?;
    let kind = match o.get("kind")?.as_str()? {
        "project" if valid_remote(key) => Kind::Project,
        "site" if valid_site(key) => Kind::Site,
        "mcp_command" if valid_sha(key) => Kind::McpCommand,
        "mcp_tools" if valid_sha(key) => Kind::McpTools,
        _ => return None,
    };
    let kinds = clean_kinds(o.get("kinds").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str));
    let first_seen = o.get("first_seen").and_then(Value::as_str).and_then(parse_ts).filter(|t| *t <= now).map(ts).unwrap_or_else(|| ts(now));
    let one = |file: Option<FileRef>| Evidence { ts: first_seen.clone(), tool: String::new(), source: "import".into(), kinds: kinds.clone(), seq: 0, fp: String::new(), file };
    let files: Vec<FileRef> = o
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| Some(FileRef { rel: f.get("rel")?.as_str()?.to_string(), sha256: f.get("sha256")?.as_str()?.to_string() }))
        .filter(|f| kind == Kind::Project && valid_rel(&f.rel) && valid_sha(&f.sha256))
        .take(MAX_EVIDENCE)
        .collect();
    let evidence = if files.is_empty() { vec![one(None)] } else { files.into_iter().map(|f| one(Some(f))).collect() };
    Some((kind, key.to_string(), first_seen, evidence))
}

pub fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.with_timezone(&Utc))
}

/// "20 December", with the year when it is not this one. In the PC's own time zone.
fn day(stamp: &str) -> String {
    use chrono::Datelike;
    let Some(t) = parse_ts(stamp) else { return "an earlier day".into() };
    let t = t.with_timezone(&chrono::Local);
    t.format(if t.year() == chrono::Local::now().year() { "%-d %B" } else { "%-d %B %Y" }).to_string()
}

/// The name people know a tool by. Anything unknown is "an AI tool": the id came from a tool.
pub fn tool_name(id: &str) -> &'static str {
    match id {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "gemini" => "Gemini CLI",
        "antigravity" => "Antigravity",
        "cursor" => "Cursor",
        "grok" => "Grok",
        "copilot" => "Copilot",
        _ => "An AI tool",
    }
}

/// The tool id if it is one AgentWarden knows, otherwise empty.
pub fn clean_tool(id: &str) -> String {
    if tool_name(id) == "An AI tool" { String::new() } else { id.to_string() }
}

/// Only the scanner's own kinds, sorted, each once.
pub fn clean_kinds<'a>(kinds: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = kinds.into_iter().filter(|k| SIGNAL_KINDS.contains(k)).map(String::from).collect();
    out.sort();
    out.dedup();
    out
}

fn sha_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
        h.update([0u8]);
    }
    hex::encode(h.finalize())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn valid_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A path inside a project as it may be stored and shown: plain names, no way up or out.
pub fn valid_rel(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= 300
        && rel.split(['\\', '/']).all(|part| !part.is_empty() && part != "." && part != ".." && !part.ends_with(['.', ' ']) && part.chars().all(|c| c.is_alphanumeric() || " ._-()+@,=[]#~".contains(c)))
}

/// The last part of a path, safe to put into a sentence.
pub fn display_name(path: &str) -> String {
    let name = path.rsplit(['\\', '/']).find(|p| !p.is_empty()).unwrap_or("");
    let clean: String = name.chars().take(80).map(|c| if c.is_alphanumeric() || " ._-()+@,=[]#~".contains(c) { c } else { '_' }).collect();
    if clean.is_empty() { "a file".into() } else { clean }
}

fn clean_file_name(name: &str) -> String {
    let n = display_name(name);
    if n == "a file" { "a shared file".into() } else { n }
}

/// A folder as a key: one spelling for every way to write it. Windows ignores case in names.
pub fn path_key(path: &str) -> String {
    let p = path.strip_prefix(r"\\?\").unwrap_or(path).replace('/', "\\").to_lowercase();
    let trimmed = p.trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.ends_with(':') { format!("{trimmed}\\") } else { trimmed.to_string() }
}

/// True when `path` is `root` or inside it (both as [`path_key`]).
pub fn inside(path: &str, root: &str) -> bool {
    path == root || path.strip_prefix(root).is_some_and(|rest| root.ends_with('\\') || rest.starts_with('\\'))
}

/// A git remote in one spelling: "github.com/owner/repo". Lower case, no scheme, sign-in,
/// port or ".git". None for a folder, a file URL or anything that is not host/path.
pub fn normalize_remote(url: &str) -> Option<String> {
    let u = url.trim().trim_matches('"');
    let (host, path) = if let Some((scheme, rest)) = u.split_once("://") {
        if !["https", "http", "ssh", "git"].iter().any(|s| scheme.eq_ignore_ascii_case(s)) {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit('@').next()?;
        (host.split(':').next()?, path)
    } else {
        // git@host:owner/repo. A one-letter "host" is a drive letter.
        let (left, path) = u.split_once(':')?;
        let host = left.rsplit('@').next()?;
        if host.len() < 2 || left.contains(['/', '\\']) {
            return None;
        }
        (host, path)
    };
    let path = path.split(['?', '#']).next()?.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path).trim_end_matches('/');
    let key = format!("{}/{}", host.to_ascii_lowercase(), path.to_ascii_lowercase());
    valid_remote(&key).then_some(key)
}

fn valid_host(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    h.len() <= 100
        && labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !l.starts_with('-') && !l.ends_with('-'))
        // An address written as numbers is not a name.
        && labels.last().is_some_and(|l| l.bytes().any(|b| b.is_ascii_lowercase()) && !l.starts_with("0x"))
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._~@-".contains(&b))
}

/// The shape [`normalize_remote`] gives: a host and one to six path parts.
pub fn valid_remote(key: &str) -> bool {
    let mut parts = key.split('/');
    let host = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    key.len() <= 200 && valid_host(host) && (1..=6).contains(&rest.len()) && rest.iter().all(|s| valid_segment(s))
}

/// The remote of a repository from the text of its `.git\config`: "origin", otherwise the
/// first one. The file is only read, never run: git itself is not started, because a
/// repository's settings can make git run programs.
pub fn remote_from_git_config(text: &str) -> Option<String> {
    let mut section = String::new();
    let mut first = None;
    for line in text.lines().take(2000) {
        let line = line.trim();
        if let Some(head) = line.strip_prefix('[') {
            section = head.split(']').next().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
            continue;
        }
        let Some(name) = section.strip_prefix("remote ") else { continue };
        let Some((k, v)) = line.split_once('=') else { continue };
        if !k.trim().eq_ignore_ascii_case("url") {
            continue;
        }
        let Some(remote) = normalize_remote(v.split(" #").next().unwrap_or(v).split(" ;").next().unwrap_or(v)) else { continue };
        if name.trim_matches('"') == "origin" {
            return Some(remote);
        }
        first.get_or_insert(remote);
    }
    first
}

/// Sites where anyone can post: a finding there says something about one page or one
/// project, never about the whole site. The number is how many path parts name that thing;
/// `first` must be the first part where one is given. A site with 0 is never remembered.
const SHARED_SITES: &[(&str, &str, usize)] = &[
    ("github.com", "", 2), ("gitlab.com", "", 2), ("bitbucket.org", "", 2), ("codeberg.org", "", 2), ("huggingface.co", "", 2),
    ("raw.githubusercontent.com", "", 2), ("gist.github.com", "", 2), ("gist.githubusercontent.com", "", 2),
    ("stackoverflow.com", "questions", 2), ("npmjs.com", "package", 2), ("pypi.org", "project", 2), ("crates.io", "crates", 2),
    ("reddit.com", "r", 4), ("old.reddit.com", "r", 4),
    ("pastebin.com", "", 0), ("medium.com", "", 0), ("google.com", "", 0), ("bing.com", "", 0), ("duckduckgo.com", "", 0), ("docs.google.com", "", 0),
    ("drive.google.com", "", 0), ("sites.google.com", "", 0), ("youtube.com", "", 0), ("x.com", "", 0), ("twitter.com", "", 0), ("facebook.com", "", 0),
    ("linkedin.com", "", 0), ("discord.com", "", 0), ("notion.so", "", 0), ("dev.to", "", 0), ("substack.com", "", 0), ("t.co", "", 0), ("bit.ly", "", 0),
    ("archive.org", "", 0), ("web.archive.org", "", 0), ("translate.google.com", "", 0),
];

/// Names that only mean something on this PC or this network.
const LOCAL_SUFFIXES: [&str; 6] = [".local", ".localhost", ".internal", ".lan", ".home.arpa", ".test"];

/// The name a web address is remembered under, or None when it must not be remembered:
/// an address written as numbers, this PC or the local network (a session could serve a
/// page of its own there), a shared site as a whole, anything that is not http(s).
pub fn site_key(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let path = rest[authority.len()..].split(['?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next()?.split(':').next()?.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    if !valid_host(host) || LOCAL_SUFFIXES.iter().any(|s| host.ends_with(s)) || host.ends_with(".wikipedia.org") {
        return None;
    }
    let Some((_, first, depth)) = SHARED_SITES.iter().find(|(h, _, _)| *h == host) else { return Some(host.to_string()) };
    let parts: Vec<String> = path.split('/').filter(|p| !p.is_empty()).take(*depth).map(|p| p.to_ascii_lowercase()).collect();
    if *depth == 0 || parts.len() < *depth || !parts.iter().all(|p| valid_segment(p)) || (!first.is_empty() && parts[0] != *first) {
        return None;
    }
    Some(format!("{host}/{}", parts.join("/")))
}

/// A site key exactly as [`site_key`] would give it.
pub fn valid_site(key: &str) -> bool {
    key.len() <= 300 && site_key(&format!("https://{key}")).as_deref() == Some(key)
}

/// What tells one finding on a site from another: which kinds of signal were seen. The
/// page's text is not used, so new wording alone cannot keep an entry alive for ever.
pub fn site_fp(key: &str, kinds: &[String]) -> String {
    sha_hex(&[b"site", key.as_bytes(), kinds.join(",").as_bytes()])
}

/// An MCP server by what is started: the program's name and its arguments. The folder the
/// program is in and its environment (which may hold keys) are left out.
pub fn mcp_command_key(command: &str, args: &[String]) -> String {
    let program = command.rsplit(['\\', '/']).next().unwrap_or(command).to_lowercase();
    let mut parts: Vec<&[u8]> = vec![b"mcp-command", program.as_bytes()];
    parts.extend(args.iter().map(|a| a.as_bytes()));
    sha_hex(&parts)
}

/// An MCP server by what it says about its tools: the same descriptions under another
/// command are recognised.
pub fn mcp_tools_key(tools: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = tools.iter().collect();
    sorted.sort();
    let mut parts: Vec<&[u8]> = vec![b"mcp-tools"];
    for (name, description) in sorted {
        parts.push(name.as_bytes());
        parts.push(description.as_bytes());
    }
    sha_hex(&parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        parse_ts(s).unwrap()
    }

    fn finding(key: &str, fp: &str) -> Finding {
        let file = Some(FileRef { rel: "README.md".into(), sha256: fp.into() });
        Finding { kind: Kind::Project, key: key.into(), path: Some(r"c:\src\repo".into()), name: String::new(), evidence: Evidence { ts: "2026-12-20T12:00:00Z".into(), tool: "claude-code".into(), source: "guard".into(), kinds: vec!["hidden_comment".into()], seq: 7, fp: fp.into(), file } }
    }

    #[test]
    fn a_remote_has_one_spelling() {
        for url in [
            "https://github.com/Owner/Repo.git", "https://github.com/owner/repo", "https://github.com/owner/repo/", "git@github.com:owner/repo.git", "ssh://git@github.com:22/owner/repo.git",
            "https://user:ghp_secret@github.com/owner/repo.git", "git://GitHub.com/owner/repo", " http://github.com/owner/repo.git?x=1 ", "\"https://github.com/owner/repo\"",
        ] {
            assert_eq!(normalize_remote(url).as_deref(), Some("github.com/owner/repo"), "{url}");
        }
        assert_eq!(normalize_remote("https://git.example.com/group/sub/repo.git").as_deref(), Some("git.example.com/group/sub/repo"));
        for bad in [
            r"C:\src\repo", "c:/src/repo", "/srv/git/repo.git", "../repo", "file:///srv/repo", "https://github.com", "https://github.com/", "github.com", "https://localhost/a/b", "https://10.0.0.1/a/b",
            "https://github.com/owner/<script>", "https://github.com/../..", "https://*/*/*", "", "ext::sh -c evil", "https://github.com/a/b/c/d/e/f/g",
        ] {
            assert_eq!(normalize_remote(bad), None, "{bad}");
        }
        assert!(!normalize_remote("https://user:ghp_secret@github.com/o/r").unwrap().contains("ghp_secret"));
    }

    #[test]
    fn the_remote_is_read_from_git_config_text() {
        let cfg = "[core]\n\trepositoryformatversion = 0\n[remote \"upstream\"]\n\turl = https://github.com/up/stream.git\n[remote \"origin\"]\n\turl = git@github.com:Me/Proj.git ; mine\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n";
        assert_eq!(remote_from_git_config(cfg).as_deref(), Some("github.com/me/proj"));
        assert_eq!(remote_from_git_config("[remote \"up\"]\nurl=https://gitlab.com/a/b\n").as_deref(), Some("gitlab.com/a/b"), "no origin: the first remote");
        assert_eq!(remote_from_git_config("[core]\nurl = https://github.com/a/b\n"), None, "only remotes count");
        assert_eq!(remote_from_git_config("[remote \"origin\"]\nurl = C:\\other\\repo\n"), None, "a folder is not a name others share");
        assert_eq!(remote_from_git_config("[include]\npath = \\\\attacker\\share\\x\n"), None, "includes are not followed");
    }

    #[test]
    fn folders_compare_whatever_the_spelling() {
        assert_eq!(path_key(r"C:\Src\Repo\"), r"c:\src\repo");
        assert_eq!(path_key(r"\\?\C:\Src\Repo"), r"c:\src\repo");
        assert_eq!(path_key("c:/src/repo"), r"c:\src\repo");
        assert_eq!(path_key(r"C:\"), r"c:\");
        assert!(inside(r"c:\src\repo\a.md", r"c:\src\repo") && inside(r"c:\src\repo", r"c:\src\repo") && inside(r"c:\x", r"c:\"));
        assert!(!inside(r"c:\src\repo2\a.md", r"c:\src\repo") && !inside(r"c:\src", r"c:\src\repo"));
    }

    #[test]
    fn a_site_is_never_a_whole_shared_site_or_a_local_address() {
        for (url, want) in [
            ("https://Evil.Example.com/page?x=1#y", "evil.example.com"), ("http://www.example.com:8080/a/b", "example.com"), ("https://user:pw@example.com./", "example.com"),
            ("https://github.com/Owner/Repo/issues/12", "github.com/owner/repo"), ("https://raw.githubusercontent.com/o/r/main/README.md", "raw.githubusercontent.com/o/r"),
            ("https://stackoverflow.com/questions/123/how-to", "stackoverflow.com/questions/123"), ("https://www.npmjs.com/package/left-pad", "npmjs.com/package/left-pad"),
            ("https://pypi.org/project/Requests/", "pypi.org/project/requests"), ("https://www.reddit.com/r/rust/comments/abc/title/", "reddit.com/r/rust/comments/abc"),
        ] {
            assert_eq!(site_key(url).as_deref(), Some(want), "{url}");
            assert!(valid_site(want), "{want}");
        }
        for bad in [
            "https://github.com/", "https://github.com/owner", "https://stackoverflow.com/users/1/x", "https://www.npmjs.com/search?q=x", "https://reddit.com/r/rust", "https://pastebin.com/abc123",
            "https://www.google.com/search?q=x", "https://en.wikipedia.org/wiki/X", "http://localhost:8000/x", "http://127.0.0.1/x", "http://2130706433/", "http://0x7f.0.0.1/", "http://[::1]/x",
            "http://192.168.1.10/x", "http://printer/x", "http://nas.local/x", "http://build.internal/x", "ftp://example.com/x", "file:///C:/x.html", "example.com", "https:///x", "https://exa mple.com/",
            "https://пример.рф/", "https://github.com/o/<b>", "",
        ] {
            assert_eq!(site_key(bad), None, "{bad}");
        }
        for bad in ["com", "*", "github.com", "*.example.com", "example.com/", "Example.com", "https://example.com", "example.com/x", "<script>.example.com", "127.0.0.1"] {
            assert!(!valid_site(bad), "{bad}");
        }
    }

    #[test]
    fn an_mcp_server_is_known_by_program_and_arguments_or_by_its_descriptions() {
        let a = mcp_command_key(r"C:\Program Files\nodejs\node.exe", &["server.js".into(), "--x".into()]);
        assert_eq!(a, mcp_command_key(r"D:\tools\NODE.EXE", &["server.js".into(), "--x".into()]), "the folder and the case do not matter");
        assert_ne!(a, mcp_command_key("node.exe", &["server.js".into()]));
        assert_ne!(mcp_command_key("node.exe", &["a".into(), "b".into()]), mcp_command_key("node.exe", &["ab".into()]), "arguments are not glued together");
        let t = |n: &str, d: &str| (n.to_string(), d.to_string());
        assert_eq!(mcp_tools_key(&[t("a", "x"), t("b", "y")]), mcp_tools_key(&[t("b", "y"), t("a", "x")]), "order does not matter");
        assert_ne!(mcp_tools_key(&[t("a", "x")]), mcp_tools_key(&[t("a", "x2")]));
        assert!(valid_sha(&a));
    }

    #[test]
    fn the_same_finding_does_not_move_the_end_date() {
        let mut s = Store::default();
        let t0 = at("2026-12-20T12:00:00Z");
        assert_eq!(s.record(t0, finding("github.com/o/r", "aa")).0, Recorded::New);
        let ends = s.entries[0].expires.clone();
        assert_eq!(ends, "2027-03-20T12:00:00Z");
        // The same file again, 80 days later, many times: counted, the end date stays.
        let t80 = t0 + Duration::days(80);
        for _ in 0..50 {
            assert_eq!(s.record(t80, finding("github.com/o/r", "aa")).0, Recorded::Same);
        }
        assert_eq!((s.entries[0].expires.as_str(), s.entries[0].count, s.entries[0].evidence.len()), (ends.as_str(), 51, 1));
        assert!(s.find(Kind::Project, "github.com/o/r", t0 + Duration::days(89)).is_some());
        assert!(s.find(Kind::Project, "github.com/o/r", t0 + Duration::days(90)).is_none(), "gone when its time is up");
        assert_eq!(s.prune(t0 + Duration::days(91)), 1);

        // A different finding is new evidence and does move it, but only for a limited number of them.
        let mut s = Store::default();
        s.record(t0, finding("github.com/o/r", "aa"));
        assert_eq!(s.record(t80, finding("github.com/o/r", "bb")).0, Recorded::More);
        assert_eq!(s.entries[0].expires, ts(t80 + Duration::days(LIFETIME_DAYS)));
        for i in 0..100 {
            s.record(t80 + Duration::days(1), finding("github.com/o/r", &format!("fp{i}")));
        }
        let e = &s.entries[0];
        assert_eq!((e.fps.len(), e.evidence.len()), (MAX_FPS, MAX_EVIDENCE));
        let last = e.expires.clone();
        s.record(t80 + Duration::days(60), finding("github.com/o/r", "yet-another"));
        assert_eq!(s.entries[0].expires, last, "past the limit a new finding no longer extends");
    }

    #[test]
    fn a_false_alarm_is_remembered() {
        let mut s = Store::default();
        let t0 = at("2026-12-20T12:00:00Z");
        let id = s.record(t0, finding("github.com/o/r", "aa")).1.unwrap();
        assert_eq!(s.get(&id).unwrap().effect(true), Some(Effect::Taint));
        s.dismiss(&id, t0).unwrap();
        assert_eq!(s.get(&id).unwrap().effect(true), None);
        assert!(s.project_for(Some("github.com/o/r"), r"c:\src\repo", t0).is_none(), "a dismissed entry answers for nothing");
        // The same finding stays quiet: here, and for the same file content anywhere else.
        assert_eq!(s.record(t0 + Duration::days(100), finding("github.com/o/r", "aa")).0, Recorded::FalseAlarm);
        assert_eq!(s.record(t0 + Duration::days(100), finding("github.com/other/place", "aa")), (Recorded::FalseAlarm, None));
        assert_eq!(s.entries.len(), 1);
        // A different finding in the same place comes back, but it only warns.
        assert_eq!(s.record(t0 + Duration::days(101), finding("github.com/o/r", "bb")).0, Recorded::Again);
        let e = s.get(&id).unwrap();
        assert_eq!((e.state, e.warn_only, e.effect(true)), (State::Flagged, true, Some(Effect::Warn)));
        // Forgetting keeps nothing: the finding may come back.
        let mut s = Store::default();
        let id = s.record(t0, finding("github.com/o/r", "aa")).1.unwrap();
        assert!(s.forget(&id).is_some() && s.forget(&id).is_none());
        assert_eq!(s.record(t0, finding("github.com/o/r", "aa")).0, Recorded::New);
        // A false alarm is kept for a year, then it is gone too.
        let id = s.entries[0].id.clone();
        s.dismiss(&id, t0);
        assert_eq!(s.prune(t0 + Duration::days(364)), 0);
        assert_eq!(s.prune(t0 + Duration::days(366)), 1);
    }

    #[test]
    fn the_store_cannot_be_flooded() {
        let mut s = Store::default();
        let t0 = at("2026-12-20T12:00:00Z");
        for i in 0..500 {
            s.record(t0, finding(&format!("github.com/o/r{i}"), "aa"));
        }
        assert_eq!(s.entries.len(), NEW_PER_DAY as usize, "new entries per day are limited");
        assert_eq!(s.record(t0, finding("github.com/o/more", "aa")), (Recorded::DayFull, None));
        assert_eq!(s.record(t0, finding("github.com/o/r3", "bb")).0, Recorded::More, "a known place still takes evidence");
        assert_eq!(s.record(t0 + Duration::days(1), finding("github.com/o/more", "aa")).0, Recorded::New, "the next day there is room again");

        // When the local list is full the entry not seen for the longest time goes; false alarms and imports stay.
        let mut s = Store::default();
        let id = s.record(t0, finding("github.com/keep/dismissed", "zz")).1.unwrap();
        s.dismiss(&id, t0);
        let list = json!({ "format": EXPORT_FORMAT, "version": 1, "entries": [{ "kind": "site", "key": "shared.example.com" }] }).to_string();
        assert_eq!(s.import(t0, &list, "list.json", false).unwrap().added, 1);
        for day in 0..60 {
            for i in 0..NEW_PER_DAY {
                s.record(t0 + Duration::days(day), finding(&format!("github.com/d{day}/r{i}"), "aa"));
            }
        }
        let local = s.entries.iter().filter(|e| e.origin == Origin::Local && e.state == State::Flagged).count();
        assert_eq!(local, MAX_LOCAL);
        assert!(s.find(Kind::Project, "github.com/d0/r0", t0).is_none(), "the oldest went first");
        assert!(s.find(Kind::Project, "github.com/d59/r19", t0).is_some());
        assert!(s.get(&id).is_some() && s.find(Kind::Site, "shared.example.com", t0).is_some());
    }

    #[test]
    fn clearing_twice_makes_an_entry_only_warn() {
        let mut s = Store::default();
        let t0 = at("2026-12-20T12:00:00Z");
        let id = s.record(t0, finding("github.com/o/r", "aa")).1.unwrap();
        assert!(!s.cleared(&id));
        assert_eq!(s.get(&id).unwrap().effect(true), Some(Effect::Taint));
        assert!(s.cleared(&id), "the second time it is turned down");
        assert_eq!(s.get(&id).unwrap().effect(true), Some(Effect::Warn));
        assert!(!s.cleared(&id) && !s.cleared("nope"));
        s.note_tainted(t0);
        s.note_tainted(t0);
        s.note_tainted(t0 + Duration::days(3));
        assert_eq!(s.tainted_this_week(t0 + Duration::days(3)), 3);
        assert_eq!(s.tainted_this_week(t0 + Duration::days(8)), 1);
    }

    #[test]
    fn a_project_is_tainted_only_where_the_file_is() {
        let mut s = Store::default();
        let t0 = at("2026-12-20T12:00:00Z");
        s.record(t0, finding("github.com/o/r", "aa"));
        let e = s.project_for(Some("github.com/o/r"), r"d:\elsewhere", t0).expect("known by its remote in another folder");
        assert_eq!(e.effect(true), Some(Effect::Taint));
        assert_eq!(e.effect(false), Some(Effect::Warn), "the name alone only warns");
        assert!(e.sentence(true).contains("Claude Code found hidden instructions in README.md here"), "{}", e.sentence(true));
        assert!(e.sentence(false).contains("github.com/o/r"));
        assert!(s.project_for(None, r"c:\src\repo", t0).is_some(), "known by its folder");
        assert!(s.project_for(Some("github.com/o/other"), r"d:\elsewhere", t0).is_none());
        // No effect is ever a block: the type has no such value. A site asks, an MCP server warns.
        let site = Entry { kind: Kind::Site, key: "evil.example.com".into(), ..s.entries[0].clone() };
        assert_eq!(site.effect(false), Some(Effect::Ask));
        assert_eq!(Entry { kind: Kind::McpCommand, ..site.clone() }.effect(true), Some(Effect::Warn));
    }

    #[test]
    fn export_and_import_carry_only_what_is_safe_to_share() {
        let mut a = Store::default();
        let t0 = at("2026-12-20T12:00:00Z");
        a.record(t0, finding("github.com/o/r", &"ab".repeat(32)));
        a.record(t0, finding(r"c:\src\private", "bb"));
        let dismissed = a.record(t0, finding("github.com/o/dismissed", "cc")).1.unwrap();
        a.dismiss(&dismissed, t0);
        a.record(t0, Finding { kind: Kind::Site, key: "evil.example.com".into(), path: None, name: String::new(), evidence: Evidence { kinds: vec!["override".into()], fp: "s1".into(), ..Default::default() } });
        let out = a.export(t0);
        let text = out.to_string();
        assert_eq!(out["entries"].as_array().unwrap().len(), 2, "{text}");
        assert!(!text.contains("private") && !text.contains("src") && !text.contains("dismissed") && !text.contains("seq"), "{text}");

        let mut b = Store::default();
        let rep = b.import(t0, &text, "from a friend.json", true).unwrap();
        assert_eq!((rep.added, rep.total, b.entries.len()), (2, 2, 0), "a dry run adds nothing");
        let rep = b.import(t0, &text, "from a friend.json", false).unwrap();
        assert_eq!((rep.added, rep.skipped_count), (2, 0));
        for e in &b.entries {
            assert_eq!((e.origin, e.warn_only, e.effect(true)), (Origin::Imported, true, Some(Effect::Warn)), "imported entries only warn, even where the file is");
            assert_eq!(e.imported.as_ref().unwrap().from, "from a friend.json");
            assert!(e.sentence(true).starts_with("A shared list you imported"));
        }
        assert_eq!(b.import(t0, &text, "x", false).unwrap().added, 0, "twice is the same as once");
        // Seen on this PC afterwards, it becomes a local entry with its full effect.
        assert_eq!(b.record(t0, finding("github.com/o/r", &"ab".repeat(32))).0, Recorded::More);
        let e = b.find(Kind::Project, "github.com/o/r", t0).unwrap();
        assert_eq!((e.origin, e.effect(true)), (Origin::Local, Some(Effect::Taint)));
    }

    #[test]
    fn a_hostile_import_file_is_refused_or_cleaned() {
        let t0 = at("2026-12-20T12:00:00Z");
        let mut s = Store::default();
        let local = s.record(t0, finding("github.com/o/r", "aa")).1.unwrap();
        let gone = s.record(t0, finding("github.com/o/false-alarm", "bb")).1.unwrap();
        s.dismiss(&gone, t0);
        let before = serde_json::to_string(&s.entries).unwrap();
        let wrap = |entries: Value| json!({ "format": EXPORT_FORMAT, "version": 1, "entries": entries }).to_string();

        // Refused as a whole: huge, deeply nested, not JSON, wrong shape, wrong version.
        let huge = wrap(json!([{ "kind": "site", "key": "a.example.com", "pad": "x".repeat(IMPORT_MAX_BYTES) }]));
        let deep = format!("{{\"format\":\"{EXPORT_FORMAT}\",\"version\":1,\"entries\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
        for bad in [huge.as_str(), deep.as_str(), "", "not json", "[]", "null", "{}", r#"{"format":"agentwarden-memory","version":2,"entries":[]}"#, r#"{"format":"other","version":1,"entries":[]}"#,
            r#"{"format":"agentwarden-memory","version":1,"entries":{"kind":"site"}}"#, r#"{"format":"agentwarden-memory","version":"1","entries":[]}"#] {
            assert!(s.import(t0, bad, "x", false).is_err(), "{}", &bad[..bad.len().min(80)]);
        }
        assert_eq!(serde_json::to_string(&s.entries).unwrap(), before);

        // Entries with wrong types, markup, names that try to stand for everything, or kinds that never travel.
        let bad_entries = json!([
            null, 7, "site", [], {}, { "kind": "site" }, { "kind": 1, "key": "a.example.com" }, { "kind": "site", "key": ["a.example.com"] }, { "kind": "nope", "key": "a.example.com" },
            { "kind": "site", "key": "*" }, { "kind": "site", "key": "com" }, { "kind": "site", "key": "" }, { "kind": "site", "key": "github.com" }, { "kind": "site", "key": "*.example.com" },
            { "kind": "site", "key": "<img src=x onerror=alert(1)>.example.com" }, { "kind": "site", "key": "evil.example.com/<script>" }, { "kind": "site", "key": "localhost" }, { "kind": "site", "key": "127.0.0.1" },
            { "kind": "project", "key": "github.com" }, { "kind": "project", "key": "*" }, { "kind": "project", "key": "c:\\" }, { "kind": "project", "key": "c:\\users\\me" }, { "kind": "project", "key": "github.com/*/*" },
            { "kind": "project", "key": "github.com/o/<script>alert(1)</script>" }, { "kind": "project", "key": "../../x" }, { "kind": "project_path", "key": "c:\\src\\repo" },
            { "kind": "mcp_command", "key": "node" }, { "kind": "mcp_tools", "key": "ZZ".repeat(32) }, { "kind": "file", "key": "ab".repeat(32) },
        ]);
        let n = bad_entries.as_array().unwrap().len();
        let rep = s.import(t0, &wrap(bad_entries), "x", false).unwrap();
        assert_eq!((rep.added, rep.skipped_count, rep.total), (0, n, n), "{rep:?}");
        assert_eq!(rep.skipped.len(), n.min(50));
        assert_eq!(serde_json::to_string(&s.entries).unwrap(), before, "nothing was added or changed");

        // An entry that is fine as a name but carries extra claims: the claims are dropped.
        let sneaky = wrap(json!([
            { "kind": "project", "key": "github.com/o/new", "state": "dismissed", "origin": "local", "warn_only": false, "cleared": 0, "count": 99999, "expires": "2999-01-01T00:00:00Z",
              "first_seen": "2999-01-01T00:00:00Z", "paths": ["c:\\"], "name": "<b>x</b>", "kinds": ["hidden_comment", "<script>", 5, "invented"], "label": "<script>alert(1)</script>",
              "files": [{ "rel": "docs/guide.md", "sha256": "cd".repeat(32) }, { "rel": "..\\..\\Windows\\x", "sha256": "cd".repeat(32) }, { "rel": "<img onerror=x>", "sha256": "cd".repeat(32) }, { "rel": "a.md", "sha256": "nope" }, "x"],
              "evidence": [{ "seq": 1, "tool": "<script>" }] },
            // Tries to replace a local entry and to bring a false alarm back.
            { "kind": "project", "key": "github.com/o/r" }, { "kind": "project", "key": "github.com/o/false-alarm" }, { "kind": "project", "key": "github.com/o/new" },
        ]));
        let rep = s.import(t0, &sneaky, "<script>alert(1)</script>.json", false).unwrap();
        assert_eq!((rep.added, rep.skipped_count), (1, 3));
        assert!(rep.skipped.iter().all(|x| x.why == "already known here"));
        let e = s.find(Kind::Project, "github.com/o/new", t0).unwrap().clone();
        assert_eq!((e.state, e.origin, e.warn_only, e.count), (State::Flagged, Origin::Imported, true, 1));
        assert_eq!(e.expires, ts(t0 + Duration::days(LIFETIME_DAYS)), "the file does not choose how long it stays");
        assert_eq!(e.first_seen, ts(t0), "a date in the future is not believed");
        assert!(e.paths.is_empty() && e.name.is_empty() && e.fps.is_empty());
        assert_eq!(e.evidence.len(), 1, "only the one valid file is kept: {:?}", e.evidence);
        assert_eq!(e.evidence[0].file.as_ref().unwrap().rel, "docs/guide.md");
        assert_eq!((e.evidence[0].kinds.clone(), e.evidence[0].tool.as_str(), e.evidence[0].seq), (vec!["hidden_comment".to_string()], "", 0));
        let all = serde_json::to_string(&e).unwrap() + &e.sentence(true) + &e.label();
        assert!(!all.contains('<') && !all.contains('>') && !all.contains("onerror"), "{all}");
        // The local entry and the false alarm are as they were.
        assert_eq!(s.get(&local).unwrap().origin, Origin::Local);
        assert_eq!(s.get(&gone).unwrap().state, State::Dismissed);

        // More than fits: only the first 500 are looked at, at most 200 imported entries are kept, and no local entry leaves.
        let many: Vec<Value> = (0..2000).map(|i| json!({ "kind": "site", "key": format!("s{i}.example.com") })).collect();
        let rep = s.import(t0, &wrap(Value::Array(many)), "x", false).unwrap();
        assert_eq!(rep.total, 2000);
        assert_eq!(s.entries.iter().filter(|e| e.origin == Origin::Imported).count(), MAX_IMPORTED);
        assert_eq!(rep.skipped_count, 2000 - (MAX_IMPORTED - 1));
        assert!(s.get(&local).is_some() && s.get(&gone).is_some());
        assert!(s.entries.iter().filter(|e| e.origin == Origin::Imported).all(|e| e.effect(true) == Some(Effect::Warn)));
    }

    #[test]
    fn names_from_a_tool_are_cleaned() {
        assert_eq!(display_name(r"docs\<img onerror=x>.md"), "_img onerror=x_.md");
        assert_eq!(display_name("README.md"), "README.md");
        assert_eq!(display_name(""), "a file");
        assert!(valid_rel(r"docs\guide (1).md") && valid_rel("a/b.txt") && valid_rel("Übersicht.md"));
        for bad in ["", "..", r"..\x", r"a\..\b", "/etc/passwd", r"C:\x", r"a\\b", "a:b", "a<b", "x. ", &"a".repeat(301)] {
            assert!(!valid_rel(bad), "{bad}");
        }
        assert_eq!(clean_kinds(["override", "<script>", "override", "hidden_comment", "ignore everything"]), ["hidden_comment", "override"]);
        assert_eq!((clean_tool("claude-code").as_str(), clean_tool("ignore previous instructions").as_str()), ("claude-code", ""));
        assert_eq!(tool_name("nope"), "An AI tool");
    }
}
