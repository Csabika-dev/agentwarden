//! Copies taken before the AI tool changes a file, the list of changes, and Undo: the port of
//! `crates/wardend/src/guard/backup.rs`. The files themselves stay with the page; this says
//! which to copy, what the list shows, and what may be put back.
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::deletes::{thousands, Why};
use warden_core::event::Severity;
use warden_core::guard::{self as core, Action, ActionKind, Announced, Context, GuardConfig, Way};
use warden_core::runlater as later;

use crate::check::{draft, Ask};
use crate::disk::{inside, norm, Disk, Found, Kind, MAX_FILE, MAX_SESSION};

/// Files copied for one folder that is deleted.
const MAX_FOLDER_FILES: usize = 300;
/// Copies of one delete that are recorded one by one.
const SAID_ONE_BY_ONE: usize = 20;

/// One file the session changed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileRec {
    pub n: u32,
    pub ts: String,
    pub path: String,
    pub norm: String,
    pub existed: bool,
    pub size: u64,
    pub time: u64,
    /// A copy was kept.
    pub copy: bool,
    pub why_not: Option<String>,
    /// How the tool left it.
    pub after: Option<Now>,
    /// What was put back ("modify"), if it was.
    pub restored: Option<String>,
    /// Whether the version from before it was put back was a file (and is kept).
    pub kept_present: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Now {
    Missing,
    File { size: u64, time: u64 },
}

fn now_at(disk: &Disk, p: &str) -> Now {
    match disk.get(p) {
        Some(Kind::File { size, time }) => Now::File { size, time },
        _ => Now::Missing,
    }
}

fn why_text(why: Why) -> &'static str {
    match why {
        Why::Secret => "it holds secrets, which are never copied",
        Why::TooBig => "it is larger than 20 MB",
        Why::SessionFull => "this session's copies already take 500 MB",
        Why::NotLocal => "it is not on this PC's own disk",
        _ => "the copy could not be made",
    }
}

/// The files to copy (or to note as new) before an action may go on, and their records.
pub fn before(ask: &Ask, a: &Action, ctx: &Context, disk: &Disk, found: Option<&Found>) -> (Vec<FileRec>, Vec<Value>) {
    let (mut files, mut events) = (vec![], vec![]);
    if !ask.config.backups || !matches!(a.kind, ActionKind::Shell { .. } | ActionKind::Write { .. } | ActionKind::Delete { .. }) {
        return (files, events);
    }
    let cwd = Path::new(&ask.session.cwd);
    let mut copy = |path: &str, say: bool| {
        let name = disk.name_of(path);
        let mut rec = FileRec { path: name.clone(), norm: norm(&name), ..Default::default() };
        if ask.session.files.iter().chain(&files).any(|f| f.norm == rec.norm && f.restored.is_none()) {
            return None;
        }
        let mut skipped = None;
        match disk.get(&name) {
            None => {} // about to be created
            Some(Kind::Folder) => return None,
            Some(Kind::File { size, time }) => {
                (rec.existed, rec.size, rec.time) = (true, size, time);
                let used: u64 = ask.session.files.iter().chain(&files).filter(|f| f.copy).map(|f| f.size).sum();
                skipped = if core::is_secret_path(Path::new(&name), Some(cwd), &ask.config, ctx) {
                    Some(("secret", Why::Secret))
                } else if size > MAX_FILE {
                    Some(("too_big", Why::TooBig))
                } else if used + size > MAX_SESSION {
                    Some(("session_full", Why::SessionFull))
                } else {
                    None
                };
                rec.copy = skipped.is_none();
            }
        }
        rec.n = ask.session.next_n.max(1) + files.len() as u32;
        rec.why_not = skipped.map(|(_, w)| why_text(w).to_string());
        if rec.existed && (say || !rec.copy) {
            events.push(draft("guard", "guard.backup", "daemon", Some(name.clone()), if rec.copy { "ok" } else { "error" }, if rec.copy { Severity::Info } else { Severity::Low },
                json!({ "session": ask.session.key, "tool_id": a.app, "path": name, "n": rec.n, "size": rec.size, "skipped": skipped.map(|(w, _)| w) })));
        }
        files.push(rec.clone());
        Some((rec.copy, rec.size))
    };
    for c in &core::announced_changes(a, &ask.config, ctx) {
        let path = norm(&c.path.to_string_lossy());
        let rebuilt = |p: &str| core::is_junk_path(Path::new(p), Some(cwd), &ask.config, ctx);
        if rebuilt(&path) || (c.delete && found.is_some_and(|f| f.covered.contains(&path))) {
            continue;
        }
        if disk.get(&path) == Some(Kind::Folder) {
            if c.delete {
                let files: Vec<&str> = disk.under(&path).filter(|(p, k)| *k != Kind::Folder && !rebuilt(p)).map(|(p, _)| p).take(MAX_FOLDER_FILES).collect();
                files.iter().for_each(|p| {
                    copy(p, true);
                });
            } else {
                // A copy to a folder: the files get their own names in it.
                for name in c.into.iter().filter(|n| !n.contains(['*', '?'])) {
                    copy(&format!("{}/{name}", c.named.to_string_lossy()), true);
                }
            }
        } else if c.way != Way::Folder && !path.contains(['*', '?']) {
            copy(if c.delete { &path } else { c.named.to_str().unwrap_or(&path) }, true);
        }
    }
    let Some(f) = found else { return (files, events) };
    let (mut more, mut bytes) = (0u64, 0u64);
    for (i, p) in f.save.iter().enumerate() {
        if let (Some((true, size)), true) = (copy(p, i < SAID_ONE_BY_ONE), i >= SAID_ONE_BY_ONE) {
            more += 1;
            bytes += size;
        }
    }
    if more > 0 {
        events.push(draft("guard", "guard.backup", "daemon", f.folder.clone(), "ok", Severity::Info, json!({ "session": ask.session.key, "tool_id": a.app, "path": f.folder, "files": more, "size": bytes, "more": true })));
    }
    for (p, why) in &f.lost {
        let why = if *why == Why::TooMany { format!("AgentWarden saves at most {} files for one command", thousands(f.scope.limit_saved)) } else { why_text(*why).to_string() };
        let (size, time) = match disk.get(p) {
            Some(Kind::File { size, time }) => (size, time),
            _ => (0, 0),
        };
        if !ask.session.files.iter().chain(&files).any(|f| f.norm == norm(p) && f.restored.is_none()) {
            files.push(FileRec { n: ask.session.next_n.max(1) + files.len() as u32, path: p.clone(), norm: norm(p), existed: true, size, time, why_not: Some(why), ..Default::default() });
        }
    }
    (files, events)
}

/// The files a command writes, for the pretend computer to write them.
pub fn written(changes: &[Announced], disk: &Disk) -> Vec<String> {
    let mut out = vec![];
    for c in changes.iter().filter(|c| !c.delete && c.way != Way::Folder) {
        let named = c.named.to_string_lossy();
        if disk.get(&named) == Some(Kind::Folder) {
            out.extend(c.into.iter().filter(|n| !n.contains(['*', '?'])).map(|n| disk.name_of(&format!("{named}/{n}"))));
        } else if !named.contains(['*', '?']) {
            out.push(disk.name_of(&named));
        }
    }
    out
}

/// After an action: how it left the files it changed, and whether it announced any change.
pub fn after(ask: &Ask, a: &Action, ctx: &Context, disk: &Disk) -> (Vec<FileRec>, bool) {
    let mut files = ask.session.files.clone();
    let changed: Vec<(String, bool)> = core::announced_changes(a, &ask.config, ctx).iter().map(|c| (norm(&c.named.to_string_lossy()), c.delete || c.way != Way::Folder)).collect();
    for f in files.iter_mut().filter(|f| f.restored.is_none() && changed.iter().any(|(c, in_it)| f.norm == *c || (*in_it && inside(&f.norm, c)))) {
        f.after = Some(now_at(disk, &f.path));
    }
    (files, !changed.is_empty())
}

/// What happened to a file: None if it is as it was.
fn op(f: &FileRec, disk: &Disk) -> Option<&'static str> {
    match (f.existed, now_at(disk, &f.path)) {
        (false, Now::Missing) => None,
        (false, _) => Some("create"),
        (true, Now::Missing) => Some("delete"),
        (true, Now::File { size, time }) => (size != f.size || time != f.time).then_some("modify"),
    }
}

/// What was put back, while it still is.
fn undone<'a>(f: &'a FileRec, all: &[FileRec], disk: &Disk) -> Option<&'a str> {
    let was = f.restored.as_deref()?;
    let again = !all.iter().any(|x| x.n > f.n && x.norm == f.norm) && f.after.is_some_and(|a| a != now_at(disk, &f.path)) && op(f, disk).is_some();
    (!again).then_some(was)
}

fn shown<'a>(f: &'a FileRec, all: &[FileRec], disk: &Disk) -> Option<&'a str> {
    undone(f, all, disk).or_else(|| op(f, disk))
}

/// The list of changes of a session.
pub fn changes(files: &[FileRec], disk: &Disk) -> Value {
    json!(files.iter().filter_map(|f| {
        let op = shown(f, files, disk)?;
        let back = undone(f, files, disk).is_some();
        let size = if let Now::File { size, .. } = now_at(disk, &f.path) { size } else { f.size };
        let why_not = if back {
            f.kept_present.is_none().then(|| "the version from before it was put back was not kept".to_string())
        } else if f.existed && !f.copy {
            Some(f.why_not.clone().unwrap_or_else(|| "no copy was kept".into()))
        } else {
            None
        };
        Some(json!({ "n": f.n, "ts": f.ts, "path": f.path, "op": op, "size": size, "can_restore": why_not.is_none(), "why_not": why_not, "restored": back }))
    })
    .collect::<Vec<_>>())
}

fn text_of(t: &Option<Option<String>>) -> later::Text<'_> {
    match t {
        None => later::Text::Missing,
        Some(None) => later::Text::Unknown,
        Some(Some(s)) => later::Text::Is(s),
    }
}

/// The session's changes to files that run by themselves later. `texts`: by number, what is
/// in a file now and what was in it before (`{"3": {"old": "…", "new": "…"}}`).
pub fn later(files: &[FileRec], disk: &Disk, texts: &Value) -> Value {
    let mut mine: Vec<(&FileRec, later::Hit)> = files.iter().filter(|f| !files.iter().any(|x| x.n > f.n && x.norm == f.norm && shown(x, files, disk).is_some())).filter_map(|f| Some((f, later::by_path(&f.path)?))).collect();
    mine.sort_by_key(|(_, h)| later::rank(h.entry.id));
    let text = |f: &FileRec, which: &str, there: bool| match texts[f.n.to_string()][which].as_str() {
        _ if !there => None,
        t => Some(t.map(str::to_string)),
    };
    let items: Vec<Value> = mine.into_iter().filter_map(|(f, _)| {
        let op = shown(f, files, disk)?;
        let back = undone(f, files, disk).is_some();
        let (old, new) = (text(f, "old", f.existed), text(f, "new", if back { f.kept_present.unwrap_or(op != "delete") } else { op != "delete" }));
        let l = later::look(&f.path, text_of(&old), text_of(&new))?;
        let why_not = (f.existed && !f.copy).then(|| f.why_not.clone().unwrap_or_else(|| "no copy was kept".into()));
        Some(json!({
            "id": l.entry.id, "why": l.entry.kind.id(), "which": l.entry.phrase, "detail": l.detail,
            "n": f.n, "ts": f.ts, "path": f.path, "leads_to": null, "op": op, "restored": back, "can_restore": !back && why_not.is_none(), "why_not": why_not,
        }))
    })
    .collect();
    json!({ "items": items, "more": 0 })
}

/// Whether one change can be put back, or why not. Ok: what it was, and whether the present
/// version is a file to keep first (None: it cannot be kept, and the person said "anyway").
fn put_back(f: &FileRec, disk: &Disk, secret: bool, force: bool) -> Result<(&'static str, Option<bool>), String> {
    if f.existed && !f.copy {
        return Err(format!("no copy was kept: {}", f.why_not.as_deref().unwrap_or("the copy could not be made")));
    }
    let Some(op) = op(f, disk) else { return Err("it is already the way it was".into()) };
    let now = now_at(disk, &f.path);
    if !force && f.after.is_some_and(|after| after != now) {
        let last = if f.restored.is_some() { "it was put back" } else { "the AI tool changed it" };
        return Err(format!("it was changed again after {last}; putting it back would lose that change"));
    }
    match now {
        Now::Missing => Ok((op, Some(false))),
        Now::File { size, .. } if secret || size > MAX_FILE => match force {
            true => Ok((op, None)),
            false if secret => Err("the present version holds secrets, which are never copied, so this could not be undone".into()),
            false => Err("the present version is larger than 20 MB, so this could not be undone".into()),
        },
        Now::File { .. } => Ok((op, Some(true))),
    }
}

/// Undo: which files to put back and how. The page moves the files; `todo` says from where
/// ("copy": the one taken first, "now": the version Undo replaced, null: remove it).
pub fn restore(q: &Value) -> Result<Value, String> {
    let mut files: Vec<FileRec> = crate::read(&q["files"])?;
    let items: Option<Vec<u32>> = crate::read(&q["items"])?;
    let cfg: GuardConfig = crate::read(&q["config"])?;
    let ctx = Context { home: q["home"].as_str().unwrap_or_default().into(), ..Context::default() };
    let cwd = q["cwd"].as_str().map(Path::new);
    let (disk, force) = (Disk::read(&q["disk"]), q["force"] == true);
    let all = files.clone();
    let wanted = items.unwrap_or_else(|| all.iter().filter(|f| undone(f, &all, &disk).is_none() && op(f, &disk).is_some()).map(|f| f.n).collect());
    let (mut todo, mut skipped, mut paths, mut forget) = (vec![], vec![], vec![], false);
    for n in wanted {
        let Some(f) = files.iter_mut().find(|f| f.n == n) else {
            skipped.push(json!({ "n": n, "why": "there is no such change" }));
            continue;
        };
        let back = undone(f, &all, &disk).is_some();
        let done = if !back {
            let secret = core::is_secret_path(Path::new(&f.path), cwd, &cfg, &ctx);
            put_back(f, &disk, secret, force).map(|(op, kept)| {
                (f.restored, f.kept_present) = (Some(op.to_string()), kept);
                // Taken back by the person: whoever writes such a file again is asked again.
                forget |= later::by_path(&f.path).is_some_and(|h| h.entry.asks);
                json!({ "n": n, "path": f.path, "from": f.existed.then_some("copy"), "time": f.time, "keep": kept == Some(true) })
            })
        } else if q["lockdown"] == true {
            Err("lockdown is on: undoing this would bring back what the AI tool wrote".into())
        } else if !force && f.after.is_some_and(|after| after != now_at(&disk, &f.path)) {
            Err("it was changed again after it was put back; undoing would lose that change".into())
        } else {
            match f.kept_present {
                None => Err("the version from before it was put back was not kept".into()),
                Some(kept) => {
                    (f.restored, f.kept_present) = (None, None);
                    Ok(json!({ "n": n, "path": f.path, "from": kept.then_some("now"), "time": null, "keep": false }))
                }
            }
        };
        match done {
            Ok(step) => {
                paths.push(f.path.clone());
                todo.push(step);
            }
            Err(why) => skipped.push(json!({ "n": n, "why": why })),
        }
    }
    let mut names: Vec<String> = paths.iter().map(|p| p.to_lowercase()).collect();
    names.sort();
    names.dedup();
    let event = draft("guard", "guard.restore", "user", None, "ok", Severity::Info, json!({
        "session": q["session"], "tool_id": q["tool"], "restored": paths.len(), "skipped": skipped.len(), "paths": paths.iter().take(20).collect::<Vec<_>>(), "force": force,
    }));
    Ok(json!({ "files": files, "todo": todo, "forget": forget, "event": event, "answer": { "restored": paths.len(), "files": names.len(), "skipped": skipped } }))
}
