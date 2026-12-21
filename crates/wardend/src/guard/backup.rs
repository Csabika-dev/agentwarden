//! Copies of files before an AI tool changes or deletes them, and putting them back.
//!
//! One copy per file and session: the file as it was before the session first touched it,
//! in `<data>/guard/sessions/<key>/backup/<n>.bin`. Only what an action announces is
//! copied (the file of an edit, the targets of an `rm`); a script that changes files
//! without naming them is not seen.
//!
//! Never copied: links, files that count as secrets (also when a link in the path leads
//! to them), files over 20 MB, anything once a session's copies reach 500 MB, and folders
//! a command rebuilds (`node_modules`, build output). Of a deleted folder the first 300
//! files are copied, the nearest first; the list of changes then names the folder as
//! not fully copied. Copies are kept for the 20 newest sessions.
//!
//! Putting a file back first keeps the present version (`<n>.now.bin`), so it can be
//! undone, and refuses when the file changed again after the tool's own change unless
//! the person insists.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::guard::{self as core, Action, Context, GuardConfig};

use super::deletes::Found;
use super::store::{Guard, Session};
use warden_core::deletes::Why;
use crate::state::AppRef;

/// A link of any kind (on Windows also a junction): never followed, never copied.
fn is_link(md: &std::fs::Metadata) -> bool {
    md.file_type().is_symlink()
}

pub const MAX_FILE: u64 = 20 * 1024 * 1024;
pub const MAX_SESSION: u64 = 500 * 1024 * 1024;
pub const MAX_SESSIONS_WITH_COPIES: usize = 20;
/// Files copied from one folder that is about to be deleted.
const MAX_FOLDER_FILES: usize = 300;
/// Files looked at for one action.
const MAX_PER_ACTION: usize = 50;

/// One file a session changed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileRec {
    pub n: u32,
    pub ts: String,
    /// The file, as shown and as used.
    pub path: PathBuf,
    /// The same in the form `assess` compares paths in.
    pub norm: String,
    /// Whether it was there before the session touched it.
    pub existed: bool,
    /// Size and time of change before the session touched it.
    pub size: u64,
    pub mtime: u64,
    /// A copy was taken.
    pub copy: bool,
    /// Why there is no copy.
    pub why_not: Option<String>,
    /// What the file looked like after the tool's last change, or after it was put back.
    pub after: Option<Now>,
    /// It was put back; the kind of change that was undone.
    pub restored: Option<String>,
    /// When put back: whether a file was there (its content is kept for undoing).
    pub kept_present: Option<bool>,
}

/// What is at a path right now.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Now {
    Missing,
    File { size: u64, mtime: u64 },
    /// A link or a folder.
    Other,
}

fn now_at(p: &Path) -> Now {
    match std::fs::symlink_metadata(p) {
        Err(_) => Now::Missing,
        Ok(md) if md.is_file() && !is_link(&md) => Now::File { size: md.len(), mtime: mtime(&md) },
        Ok(_) => Now::Other,
    }
}

fn mtime(md: &std::fs::Metadata) -> u64 {
    md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as u64)
}

/// What `canonicalize` answers, in the form paths are written in.
fn clean(c: PathBuf) -> PathBuf {
    let s = c.to_string_lossy();
    match s.strip_prefix(r"\\?\UNC\") {
        Some(rest) => PathBuf::from(format!(r"\\{rest}")),
        None => PathBuf::from(s.trim_start_matches(r"\\?\").to_string()),
    }
}

/// Whether a path lies on a local fixed disk, judged from its text and the drive's type
/// alone. A path a tool reported can name a network share, and opening that would make
/// Windows sign in to someone else's server with the person's account: such a path is
/// only ever text here.
#[cfg(windows)]
pub fn on_local_disk(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') && crate::fsafe::local_path(&s[..3]).is_some()
}

/// Linux and macOS: an absolute path outside the kernel's own file systems (`fsafe`). A `.`
/// or `..` in it (a search in `.` is `<cwd>/.`) is judged by where it leads as text; as on
/// Windows, where only the drive is looked at, it does not make the path "not local", which
/// would leave it unresolved (`/var/...` where everything else says `/private/var/...`).
#[cfg(not(windows))]
pub fn on_local_disk(p: &Path) -> bool {
    use std::path::Component;
    let mut parts: Vec<&std::ffi::OsStr> = vec![];
    for c in p.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(n) => parts.push(n),
            Component::Prefix(_) => return false,
        }
    }
    if !p.has_root() {
        return false;
    }
    let text: PathBuf = std::iter::once(std::ffi::OsStr::new("/")).chain(parts).collect();
    text.to_str().and_then(crate::fsafe::local_path).is_some()
}

/// The file a path really leads to: links and the short names Windows keeps for old
/// programs (`SSH~1`) resolved, as far as the path exists. `assess` compares paths as
/// text, so another name for a protected file has to be turned into its own first.
pub fn real_path(p: &Path) -> PathBuf {
    if !on_local_disk(p) {
        return p.to_path_buf();
    }
    let mut rest = vec![];
    let mut at = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(at) {
            return rest.iter().rev().fold(clean(c), |path, name| path.join(name));
        }
        match (at.parent(), at.file_name()) {
            (Some(dir), Some(name)) if !dir.as_os_str().is_empty() => {
                rest.push(name);
                at = dir;
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// The path with the names as they are on disk (`assess` compares in lowercase). A link
/// is never followed: it keeps its own name.
pub(super) fn pretty(p: &Path) -> PathBuf {
    if !on_local_disk(p) {
        return p.to_path_buf();
    }
    if matches!(now_at(p), Now::File { .. }) {
        if let Ok(c) = std::fs::canonicalize(p) {
            return clean(c);
        }
    }
    match (p.parent().filter(|d| !d.as_os_str().is_empty()), p.file_name()) {
        (Some(dir), Some(name)) => match std::fs::canonicalize(dir) {
            Ok(d) => clean(d).join(name),
            Err(_) => pretty(dir).join(name),
        },
        _ => p.to_path_buf(),
    }
}

fn why_text(why: &str) -> &'static str {
    match why {
        "link" => "it is a link to another place",
        "secret" => "it holds secrets, which are never copied",
        "too_big" => "it is larger than 20 MB",
        "session_full" => "this session's copies already take 500 MB",
        "cloud" => "it is kept in the cloud, not on this PC",
        "not_local" => "it is not on this PC's own disk",
        "disk_full" => "there was not enough free disk space for a copy",
        _ => "the copy could not be made",
    }
}

/// The word for why a file a delete hits is not saved (as in `guard.backup`'s `skipped`).
fn why_word(why: Why) -> &'static str {
    match why {
        Why::TooBig => "too_big",
        Why::Secret => "secret",
        Why::Link => "link",
        Why::Cloud => "cloud",
        Why::NotLocal => "not_local",
        Why::SessionFull => "session_full",
        Why::DiskFull => "disk_full",
        Why::TooMany => "too_many",
        Why::Error => "error",
    }
}

/// Copies made for one delete that are recorded one by one; more are recorded as one.
const SAID_ONE_BY_ONE: usize = 20;

/// The plain files in a folder, the nearest first, without following links and without
/// the folders a command rebuilds (`skip`). False if there were more than are copied.
fn walk(dir: &Path, skip: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) -> bool {
    let mut folders = std::collections::VecDeque::from([dir.to_path_buf()]);
    while let Some(folder) = folders.pop_front() {
        for e in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let Ok(md) = std::fs::symlink_metadata(e.path()) else { continue };
            if is_link(&md) {
                continue;
            }
            if md.is_dir() {
                if !skip(&e.path()) {
                    folders.push_back(e.path());
                }
            } else if out.len() >= MAX_FOLDER_FILES {
                return false;
            } else {
                out.push(e.path());
            }
        }
    }
    true
}

/// A session's copies were removed to make room: said once, with how many files.
pub fn record_removed(app: &AppRef, key: &str, copies: usize) {
    app.record(Draft::new("guard", "guard.backup", "daemon").result("error").severity(Severity::Low).details(json!({ "session": key, "files": copies, "skipped": "room" })));
}

/// Copies the files an action is about to change or delete. Blocking file work. `planned`:
/// what a delete hits, worked out first (`deletes::look`); its list replaces the action's own.
pub fn before_change(app: &AppRef, g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context, planned: Option<&Found>) {
    if !cfg.backups {
        return;
    }
    let cwd = action.cwd.as_deref();
    // Build output and package folders are remade by a command: no copy.
    let rebuilt = |p: &Path| core::is_junk_path(p, cwd, cfg, ctx);
    let mut files: Vec<PathBuf> = vec![];
    let mut partly: Vec<PathBuf> = vec![];
    for c in core::announced_changes(action, cfg, ctx).into_iter().take(MAX_PER_ACTION) {
        // The name as the action wrote it: on Linux `New.txt` and `new.txt` are two files.
        // A delete that was worked out on disk first, and taken there in full, is saved from
        // that plan instead; one the plan took less of (a misread `-r`) is walked here as before.
        let covered = c.delete && planned.is_some_and(|f| f.covered.contains(&norm_of(&c.path)));
        let path = c.named;
        if rebuilt(&path) || !on_local_disk(&path) || covered {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(md) if md.is_dir() && !is_link(&md) => {
                if c.delete && !walk(&path, &rebuilt, &mut files) {
                    partly.push(path);
                }
            }
            _ => files.push(path),
        }
    }
    if files.is_empty() && partly.is_empty() && planned.is_none_or(|f| f.save.is_empty() && f.lost.is_empty()) {
        return;
    }
    for p in files {
        copy_one(app, g, key, action, cfg, ctx, &p, true);
    }
    if let Some(f) = planned {
        save_planned(app, g, key, action, cfg, ctx, f);
    }
    // A folder with more files than are copied is on the list itself, as not restorable,
    // so the list never looks complete when it is not.
    for dir in partly {
        let rec = FileRec { ts: warden_core::now_rfc3339(), path: pretty(&dir), norm: norm_of(&dir), existed: true, why_not: Some(format!("only the first {MAX_FOLDER_FILES} files in it were copied")), ..Default::default() };
        if g.session(key, |s| add(s, rec.clone())).flatten().is_some() {
            app.record(Draft::new("guard", "guard.backup", "daemon").resource(rec.path.to_string_lossy()).result("error").severity(Severity::Low)
                .details(json!({ "session": key, "tool_id": action.app, "path": rec.path, "skipped": "too_many" })));
        }
    }
    // Copies are kept for the newest sessions only.
    let with_copies = g.sessions_with_copies();
    for old in with_copies.iter().take(with_copies.len().saturating_sub(MAX_SESSIONS_WITH_COPIES)) {
        let _ = std::fs::remove_dir_all(g.session_dir(old).join("backup"));
        let removed = g.session(old, |s| {
            let copies = s.files.iter_mut().filter(|f| f.copy);
            copies.map(|f| {
                f.copy = false;
                f.why_not = Some("its copy was removed to make room for newer sessions".into());
            })
            .count()
        });
        record_removed(app, old, removed.unwrap_or(0));
    }
    // The record of a copy is all that leads back to it: saved now, not a moment later.
    g.flush();
}

/// Puts a file on the session's list of changes, unless it is there. Answers its number.
fn add(s: &mut Session, mut rec: FileRec) -> Option<u32> {
    if s.files.iter().any(|f| f.norm == rec.norm) {
        return None;
    }
    s.next_n = s.next_n.max(1) + 1;
    rec.n = s.next_n - 1;
    let n = rec.n;
    s.files.push(rec);
    Some(n)
}

pub(super) fn norm_of(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// What a delete hits: copied (said one by one for the first few, then once for all), and
/// what cannot be copied put on the list of changes as such, so the list never looks
/// complete when it is not.
fn save_planned(app: &AppRef, g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context, f: &Found) {
    let (mut copied, mut bytes) = (0u64, 0u64);
    for (i, p) in f.save.iter().enumerate() {
        if let Some((true, size)) = copy_one(app, g, key, action, cfg, ctx, p, i < SAID_ONE_BY_ONE) {
            if i >= SAID_ONE_BY_ONE {
                copied += 1;
                bytes += size;
            }
        }
    }
    if copied > 0 {
        let at = f.folder.as_deref().map(pretty);
        app.record(Draft::new("guard", "guard.backup", "daemon").resource(at.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()).result("ok").severity(Severity::Info)
            .details(json!({ "session": key, "tool_id": action.app, "path": at, "files": copied, "size": bytes, "more": true })));
    }
    for (p, why) in &f.lost {
        let md = std::fs::symlink_metadata(p).ok();
        let rec = FileRec {
            ts: warden_core::now_rfc3339(),
            path: pretty(p),
            norm: norm_of(p),
            existed: true,
            size: md.as_ref().map_or(0, |m| m.len()),
            mtime: md.as_ref().map_or(0, mtime),
            why_not: Some(match why {
                Why::TooMany => format!("AgentWarden saves at most {} files for one command", warden_core::deletes::thousands(f.scope.limit_saved)),
                w => why_text(why_word(*w)).to_string(),
            }),
            ..Default::default()
        };
        g.session(key, |s| add(s, rec));
    }
    // More than is listed one by one, or not all counted: the folder says so itself.
    let unlisted = f.scope.lost.iter().map(|l| l.files).sum::<u64>().saturating_sub(f.lost.len() as u64);
    if let (Some(dir), true) = (&f.folder, unlisted > 0 || f.scope.stopped.is_some()) {
        let why = if f.scope.stopped.is_some() { "AgentWarden stopped counting the files in it, so not all of them were saved".to_string() } else { format!("{} more files in it were not saved", warden_core::deletes::thousands(unlisted)) };
        let rec = FileRec { ts: warden_core::now_rfc3339(), path: pretty(dir), norm: norm_of(dir), existed: true, why_not: Some(why), ..Default::default() };
        g.session(key, |s| add(s, rec));
    }
}

/// Copies one file, unless the session has it already. `say`: record the copy on its own.
/// Answers whether a copy was made, and the file's size; None when nothing was to be done.
#[allow(clippy::too_many_arguments)]
fn copy_one(app: &AppRef, g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context, p: &Path, say: bool) -> Option<(bool, u64)> {
    let norm = norm_of(p);
    let (known, used) = g.session(key, |s| (s.files.iter().any(|f| f.norm == norm), s.files.iter().filter(|f| f.copy).map(|f| f.size).sum::<u64>()))?;
    if known {
        return None;
    }
    let mut rec = FileRec { ts: warden_core::now_rfc3339(), path: pretty(p), norm, ..Default::default() };
    let mut skipped = None;
    match std::fs::symlink_metadata(p) {
        Err(_) => {} // about to be created
        Ok(md) if is_link(&md) => {
            rec.existed = true;
            skipped = Some("link");
        }
        Ok(md) if !md.is_file() => return None,
        Ok(md) => {
            rec.existed = true;
            rec.size = md.len();
            rec.mtime = mtime(&md);
            // Also a secret that a link somewhere in the path leads to.
            if core::is_secret_path(p, action.cwd.as_deref(), cfg, ctx) || core::is_secret_path(&real_path(p), action.cwd.as_deref(), cfg, ctx) {
                skipped = Some("secret");
            } else if md.len() > MAX_FILE {
                skipped = Some("too_big");
            } else if used + md.len() > MAX_SESSION {
                skipped = Some("session_full");
            }
        }
    }
    let n = g.session(key, |s| {
        s.next_n = s.next_n.max(1) + 1;
        s.next_n - 1
    })?;
    rec.n = n;
    if rec.existed && skipped.is_none() {
        let to = g.session_dir(key).join("backup").join(format!("{n}.bin"));
        match std::fs::create_dir_all(to.parent().unwrap_or(&to)).and_then(|_| std::fs::copy(p, &to)) {
            Ok(_) => rec.copy = true,
            Err(_) => {
                // Half a copy (a full disk) is of no use and only takes room.
                let _ = std::fs::remove_file(&to);
                skipped = Some("error");
            }
        }
    }
    rec.why_not = skipped.map(|w| why_text(w).to_string());
    g.session(key, |s| s.files.push(rec.clone()));
    if rec.existed && (say || !rec.copy) {
        app.record(Draft::new("guard", "guard.backup", "daemon").resource(rec.path.to_string_lossy()).result(if rec.copy { "ok" } else { "error" })
            .severity(if rec.copy { Severity::Info } else { Severity::Low })
            .details(json!({ "session": key, "tool_id": action.app, "path": rec.path, "n": n, "size": rec.size, "skipped": skipped })));
    }
    Some((rec.copy, rec.size))
}

/// After the action: notes what the changed files look like now, so a later change by
/// someone else can be told apart from the tool's own.
pub fn after_change(g: &Guard, key: &str, action: &Action, cfg: &GuardConfig, ctx: &Context) {
    let changed: Vec<String> = core::announced_changes(action, cfg, ctx).iter().map(|c| norm_of(&c.path)).collect();
    if changed.is_empty() {
        return;
    }
    g.session(key, |s| {
        for f in s.files.iter_mut().filter(|f| f.restored.is_none() && changed.iter().any(|c| f.norm == *c || f.norm.starts_with(&format!("{c}/")))) {
            if !f.existed {
                f.path = pretty(&f.path);
            }
            f.after = Some(now_at(&f.path));
        }
    });
}

/// How the file differs from before the session touched it. None: it does not.
fn op(f: &FileRec) -> Option<&'static str> {
    match (f.existed, now_at(&f.path)) {
        (false, Now::Missing) => None,
        (false, _) => Some("create"),
        (true, Now::Missing) => Some("delete"),
        (true, Now::File { size, mtime }) => (size != f.size || mtime != f.mtime).then_some("modify"),
        (true, Now::Other) => f.copy.then_some("modify"),
    }
}

fn shown(f: &FileRec) -> Option<&str> {
    f.restored.as_deref().or_else(|| op(f))
}

/// How many changes a session has to show.
pub fn count(s: &Session) -> usize {
    s.files.iter().filter(|f| shown(f).is_some()).count()
}

/// `GET /api/guard/sessions/{key}/changes`.
pub fn changes(g: &Guard, key: &str) -> Option<Vec<Value>> {
    let files = g.session(key, |s| s.files.clone())?;
    Some(
        files.iter().filter_map(|f| {
            let op = shown(f)?;
            let size = match now_at(&f.path) {
                Now::File { size, .. } => size,
                _ => f.size,
            };
            let why_not = if f.restored.is_some() {
                f.kept_present.is_none().then(|| "the version from before it was put back was not kept".to_string())
            } else if f.existed && !f.copy {
                Some(f.why_not.clone().unwrap_or_else(|| "no copy was kept".into()))
            } else {
                None
            };
            Some(json!({ "n": f.n, "ts": f.ts, "path": f.path, "op": op, "size": size, "can_restore": why_not.is_none(), "why_not": why_not, "restored": f.restored.is_some() }))
        })
        .collect(),
    )
}

/// Text files on the "Runs later" list are read up to this size.
const MAX_LATER_TEXT: u64 = 1024 * 1024;
/// Lines on the "Runs later" list of one session.
const MAX_LATER: usize = 200;

/// `GET /api/guard/sessions/{key}/runs-later`: the changed files that a program runs by
/// itself later, or that change what an AI tool may do. What is new in them is worked out
/// from the copy and the file as it is now (for one that was put back: as it was then).
pub fn runs_later(g: &Guard, key: &str) -> Option<Value> {
    use warden_core::runlater::{by_path, look};
    let files = g.session(key, |s| s.files.clone())?;
    let dir = g.session_dir(key).join("backup");
    let own = |name: String| crate::fsafe::read_file(&dir.join(name), MAX_LATER_TEXT);
    let mut items: Vec<Value> = vec![];
    let mut more = 0usize;
    for f in &files {
        // The name first: only the few files that count are opened.
        let path = f.path.to_string_lossy();
        if by_path(&path).is_none() {
            continue;
        }
        let Some(op) = shown(f) else { continue };
        let old = if f.copy { own(format!("{}.bin", f.n)) } else { None };
        let (there, new) = match (&f.restored, f.kept_present) {
            (Some(_), Some(kept)) => (kept, if kept { own(format!("{}.now.bin", f.n)) } else { None }),
            (Some(op), None) => (op != "delete", None),
            (None, _) => (op != "delete", f.path.parent().and_then(Path::to_str).and_then(crate::fsafe::plain_dir).zip(f.path.file_name()).and_then(|(d, n)| crate::fsafe::read_file(&d.join(n), MAX_LATER_TEXT))),
        };
        let text = |there: bool, b: &Option<Vec<u8>>| -> Option<Option<String>> { there.then(|| b.as_ref().and_then(|b| String::from_utf8(b.clone()).ok())) };
        let (old, new) = (text(f.existed, &old), text(there, &new));
        let Some(later) = look(&path, crate::runlater::text(&old), crate::runlater::text(&new)) else { continue };
        if items.len() >= MAX_LATER {
            more += 1;
            continue;
        }
        let mut v = crate::runlater::line(&later);
        v["n"] = json!(f.n);
        v["ts"] = json!(f.ts);
        v["path"] = json!(f.path);
        v["op"] = json!(op);
        v["restored"] = json!(f.restored.is_some());
        v["can_restore"] = json!(f.restored.is_none() && (!f.existed || f.copy));
        v["why_not"] = json!(if f.existed && !f.copy { Some(f.why_not.clone().unwrap_or_else(|| "no copy was kept".into())) } else { None });
        items.push(v);
    }
    Some(json!({ "items": items, "more": more }))
}

/// Copies `from` over `to` in one step (a temporary file next to it, then a rename).
fn replace(from: &Path, to: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("the file could not be written: {e}");
    if let Some(dir) = to.parent() {
        std::fs::create_dir_all(dir).map_err(fail)?;
    }
    let name = to.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = to.with_file_name(format!(".{name}.agentwarden.tmp"));
    std::fs::copy(from, &tmp).and_then(|_| std::fs::rename(&tmp, to)).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

/// Puts one file back the way it was. Answers what was undone and whether the present
/// version was kept.
fn put_back(f: &FileRec, dir: &Path, secret: bool, force: bool) -> Result<(String, Option<bool>), String> {
    if f.existed && !f.copy {
        return Err(format!("no copy was kept: {}", f.why_not.as_deref().unwrap_or("the copy could not be made")));
    }
    let Some(op) = op(f) else { return Err("it is already the way it was".into()) };
    let now = now_at(&f.path);
    if now == Now::Other {
        return Err("there is a link or a folder in its place now".into());
    }
    if !force && f.after.is_some_and(|after| after != now) {
        return Err("it was changed again after the AI tool changed it; putting it back would lose that change".into());
    }
    // Keep the present version first, so this can be undone.
    let kept = match now {
        Now::Missing => Some(false),
        Now::File { size, .. } if secret || size > MAX_FILE => {
            if !force {
                return Err(if secret { "the present version holds secrets, which are never copied, so this could not be undone" } else { "the present version is larger than 20 MB, so this could not be undone" }.into());
            }
            None
        }
        _ => {
            std::fs::create_dir_all(dir).and_then(|_| std::fs::copy(&f.path, dir.join(format!("{}.now.bin", f.n)))).map_err(|e| format!("the present version could not be kept: {e}"))?;
            Some(true)
        }
    };
    if f.existed {
        replace(&dir.join(format!("{}.bin", f.n)), &f.path)?;
        // The file is as it was, also by its date.
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&f.path) {
            let _ = file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(f.mtime));
        }
    } else {
        std::fs::remove_file(&f.path).map_err(|e| format!("the file could not be removed: {e}"))?;
    }
    Ok((op.to_string(), kept))
}

/// Undoes [`put_back`]: the version from just before it comes back.
fn undo(f: &FileRec, dir: &Path, force: bool) -> Result<(), String> {
    let Some(kept) = f.kept_present else { return Err("the version from before it was put back was not kept".into()) };
    let now = now_at(&f.path);
    if now == Now::Other {
        return Err("there is a link or a folder in its place now".into());
    }
    if !force && f.after.is_some_and(|after| after != now) {
        return Err("it was changed again after it was put back; undoing would lose that change".into());
    }
    if kept {
        replace(&dir.join(format!("{}.now.bin", f.n)), &f.path)
    } else if now == Now::Missing {
        Ok(())
    } else {
        std::fs::remove_file(&f.path).map_err(|e| format!("the file could not be removed: {e}"))
    }
}

/// `POST /api/guard/sessions/{key}/restore`. `items`: the changes to put back (one that
/// was already put back is undone, except during lockdown), or None for every change not put back yet. Answers
/// `{restored: changes, files: distinct files, skipped: [{n, why}]}`.
pub fn restore(app: &AppRef, g: &Guard, key: &str, items: Option<Vec<u32>>, force: bool) -> Option<Value> {
    let (files, tool, cwd) = g.session(key, |s| (s.files.clone(), s.tool.clone(), s.cwd.clone()))?;
    let cfg = g.config();
    let ctx = super::context(app, false, vec![]);
    let dir = g.session_dir(key).join("backup");
    let (mut done, mut skipped): (Vec<PathBuf>, Vec<Value>) = (vec![], vec![]);
    let wanted: Vec<u32> = match &items {
        Some(list) => list.clone(),
        None => files.iter().filter(|f| f.restored.is_none() && op(f).is_some()).map(|f| f.n).collect(),
    };
    for n in wanted {
        let Some(f) = files.iter().find(|f| f.n == n) else {
            skipped.push(json!({ "n": n, "why": "there is no such change" }));
            continue;
        };
        let result = if f.restored.is_some() {
            // Undoing an undo brings back what the AI tool wrote: not while lockdown is on,
            // which lets restore through only because putting files back makes things safer.
            if crate::lockdown::is_on(app) {
                Err("lockdown is on: undoing this would bring back what the AI tool wrote".to_string())
            } else {
                undo(f, &dir, force).map(|()| (None, None))
            }
        } else {
            let secret = core::is_secret_path(&f.path, cwd.as_deref(), &cfg, &ctx);
            put_back(f, &dir, secret, force).map(|(op, kept)| (Some(op), kept))
        };
        match result {
            Ok((restored, kept)) => {
                g.session(key, |s| {
                    if let Some(rec) = s.files.iter_mut().find(|r| r.n == n) {
                        rec.restored = restored;
                        rec.kept_present = kept;
                        rec.after = Some(now_at(&rec.path));
                    }
                });
                done.push(f.path.clone());
            }
            Err(why) => skipped.push(json!({ "n": n, "why": why })),
        }
    }
    g.flush();
    app.record(Draft::new("guard", "guard.restore", "user").details(json!({
        "session": key, "tool_id": tool, "restored": done.len(), "skipped": skipped.len(), "paths": done.iter().take(20).collect::<Vec<_>>(), "force": force,
    })));
    // `restored` counts changes; `files` the files they belong to (one file can have several).
    let mut files: Vec<String> = done.iter().map(|p| p.to_string_lossy().to_lowercase()).collect();
    files.sort();
    files.dedup();
    Some(json!({ "restored": done.len(), "files": files.len(), "skipped": skipped }))
}
