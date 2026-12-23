//! What the agent changed, and Undo: an automatic checkpoint before every run of
//! the workspace and every folder the agent may write, a per-file change list with
//! text diffs, restore one file or everything, and export as a patch.
//! OWNER: feature C (changes).
//!
//! - Checkpoints live in `<sandbox dir>\checkpoints` (never inside a folder the
//!   sandbox can reach). File contents are stored once per distinct content
//!   (`store.rs`); each checkpoint has a manifest of every file it saved (path,
//!   size, last-write time, SHA-256) and of everything it could NOT save.
//! - The change list compares a folder with a checkpoint. Anything the checkpoint
//!   did not cover is never reported as "created" and never touched by Undo.
//! - Restore and Undo write as the user, so every path is re-validated against
//!   the folder and no link is ever followed (`paths.rs`). Undo first saves a
//!   "before undo" checkpoint, so Undo itself can be undone.
//! - Restore and Undo are refused while the agent is running (pause or stop it).
mod diff;
mod paths;
mod store;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Context, Result};
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::platform::Access;

use crate::state::{AppRef, Sandbox, SandboxMeta};
use paths::Here;
use store::{Known, Manifest, Reason, RootIndex, RootManifest, RootSpec, Store, UKind};

/// How many checkpoints are kept: the last runs, and the last "before undo" saves.
pub const KEEP_RUN_CHECKPOINTS: usize = 5;
pub const KEEP_UNDO_CHECKPOINTS: usize = 3;
/// Files up to this size can be shown as a line-by-line comparison.
pub const TEXT_MAX: u64 = 1 << 20;
/// At most this many changes are listed (the counts stay exact).
pub const MAX_LISTED: usize = 5000;
/// Lines on the "Runs later" list.
const MAX_LATER: usize = 200;
/// Bytes read for them.
const MAX_LATER_READ: u64 = 64 * 1024 * 1024;
/// At most this many diff lines are sent to the dashboard for one file.
pub const MAX_DIFF_LINES: usize = 4000;
/// The patch download stops after this many bytes.
pub const MAX_PATCH_BYTES: usize = 64 << 20;

// ------------------------------------------------------------------ bookkeeping (sandbox.json)

/// Checkpoint bookkeeping stored with the sandbox (`ext.changes`). The details
/// of each checkpoint are in its manifest file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChangesMeta {
    /// Oldest first.
    #[serde(default)]
    pub checkpoints: Vec<CheckpointInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointInfo {
    pub id: String,
    pub created: String,
    /// "run": saved right before the agent started. "before_undo": saved right
    /// before you undid changes, so the undo can be undone.
    pub reason: String,
    pub roots: Vec<RootInfo>,
    pub files: u64,
    pub bytes: u64,
    /// New bytes written to the store (unchanged files are stored only once).
    pub stored_bytes: u64,
    /// Entries that could not be saved (see the manifest for each one).
    pub uncovered: u64,
    /// True when every file of every folder was saved.
    pub complete: bool,
    pub duration_ms: u64,
    /// True for the entry recorded when the checkpoint before a run could not be
    /// saved at all. It has no manifest: nothing can be compared or undone with
    /// it, and it is never silently replaced by an older checkpoint.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootInfo {
    pub key: String,
    pub label: String,
    pub path: PathBuf,
    pub files: u64,
    pub bytes: u64,
    pub uncovered: u64,
    pub uncovered_bytes: u64,
    #[serde(default)]
    pub error: Option<String>,
}

// ------------------------------------------------------------------ locking and caches

/// One lock per sandbox: checkpoint, restore and undo never overlap.
fn lock_for(id: &str) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(Default::default).lock().unwrap().entry(id.to_string()).or_default().clone()
}

/// Manifests never change once written; keep the last few parsed ones.
fn manifest_cached(store: &Store, sandbox_id: &str, ck: &str) -> Result<Arc<Manifest>> {
    static CACHE: OnceLock<Mutex<Vec<(String, String, Arc<Manifest>)>>> = OnceLock::new();
    let c = CACHE.get_or_init(Default::default);
    if let Some((_, _, m)) = c.lock().unwrap().iter().find(|(s, k, _)| s == sandbox_id && k == ck) {
        return Ok(m.clone());
    }
    let m = Arc::new(store.read_manifest(ck)?);
    let mut g = c.lock().unwrap();
    g.retain(|(s, k, _)| !(s == sandbox_id && k == ck));
    g.push((sandbox_id.to_string(), ck.to_string(), m.clone()));
    if g.len() > 8 {
        g.remove(0);
    }
    Ok(m)
}

/// Content hashes of files whose size and last-write time have not moved since
/// they were last hashed (quick checks only; a thorough check re-reads everything).
fn hash_cached(p: &Path, size: u64, mtime: u64) -> Result<String> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, (u64, u64, String)>>> = OnceLock::new();
    let c = CACHE.get_or_init(Default::default);
    if let Some((s, m, h)) = c.lock().unwrap().get(p) {
        if *s == size && *m == mtime {
            return Ok(h.clone());
        }
    }
    let h = store::sha256_file(p)?;
    let mut g = c.lock().unwrap();
    if g.len() > 50_000 {
        g.clear();
    }
    g.insert(p.to_path_buf(), (size, mtime, h.clone()));
    Ok(h)
}

fn agent_running(sb: &Sandbox) -> bool {
    sb.running_agent().map(|a| a.alive()).unwrap_or(false) && sb.status() != "paused"
}

// ------------------------------------------------------------------ checkpoints

/// The folders a checkpoint covers: the workspace (without its `tmp`) and every
/// folder the agent may write. A write grant inside another write grant is
/// covered by the outer one.
fn root_specs(m: &SandboxMeta) -> Vec<RootSpec> {
    let mut out = vec![RootSpec { key: "workspace".into(), label: "Workspace".into(), path: m.workspace.clone(), skip_top: vec![("tmp", Reason::Temporary)] }];
    let writes: Vec<&PathBuf> = m.grants.iter().filter(|g| g.access == Access::Write).map(|g| &g.path).collect();
    let low = |p: &Path| p.to_string_lossy().to_lowercase().trim_end_matches(['\\', '/']).to_string();
    let mut labels: HashSet<String> = HashSet::new();
    for (i, p) in writes.iter().enumerate() {
        let lp = low(p);
        let nested = writes.iter().enumerate().any(|(j, q)| j != i && {
            let lq = low(q);
            (lp.starts_with(&format!("{lq}\\")) || lp.starts_with(&format!("{lq}/"))) || (lp == lq && j < i)
        });
        if nested {
            continue;
        }
        let base = p.file_name().map(|n| n.to_string_lossy().to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| p.display().to_string());
        let mut label = base.clone();
        let mut n = 2;
        while !labels.insert(label.to_lowercase()) || label.eq_ignore_ascii_case("workspace") {
            label = format!("{base} ({n})");
            n += 1;
        }
        out.push(RootSpec { key: format!("folder-{}", out.len()), label, path: p.to_path_buf(), skip_top: vec![] });
    }
    out
}

fn specs_from_manifest(m: &Manifest) -> Vec<RootSpec> {
    m.roots
        .iter()
        .map(|r| RootSpec {
            key: r.key.clone(),
            label: r.label.clone(),
            path: r.path.clone(),
            skip_top: if r.key == "workspace" { vec![("tmp", Reason::Temporary)] } else { vec![] },
        })
        .collect()
}

fn new_checkpoint_id() -> String {
    format!("{}-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"), &warden_core::short_id()[..6])
}

/// Which checkpoints stay: the newest run and "before undo" ones, plus `pinned`
/// (a checkpoint being applied right now must never be pruned under it).
fn retained(list: &[CheckpointInfo], pinned: &[&str]) -> HashSet<String> {
    let mut runs = 0;
    let mut undos = 0;
    let mut keep_ids = HashSet::new();
    for c in list.iter().rev() {
        if pinned.contains(&c.id.as_str()) {
            keep_ids.insert(c.id.clone());
            continue;
        }
        let n = if c.reason == "before_undo" { &mut undos } else { &mut runs };
        let max = if c.reason == "before_undo" { KEEP_UNDO_CHECKPOINTS } else { KEEP_RUN_CHECKPOINTS };
        if *n < max {
            *n += 1;
            keep_ids.insert(c.id.clone());
        }
    }
    keep_ids
}

/// Saves a checkpoint of `specs`, records it in the sandbox and prunes old ones
/// (never one in `pinned`). `known` (per root key) lists what an earlier
/// checkpoint held: always looked at and saved before new files.
/// The caller holds the sandbox's lock.
fn create_checkpoint(sb: &Arc<Sandbox>, reason: &str, specs: &[RootSpec], priority: &HashMap<String, HashSet<String>>, known: &HashMap<String, Known>, pinned: &[&str]) -> Result<(CheckpointInfo, Manifest)> {
    let t0 = Instant::now();
    let store = Store::new(&sb.dir);
    std::fs::create_dir_all(&store.dir).with_context(|| format!("cannot create {}", store.dir.display()))?;
    let id = new_checkpoint_id();
    let empty = HashSet::new();
    let no_known = Known::default();
    let mut roots = vec![];
    let mut infos = vec![];
    for s in specs {
        let (rm, st) = store::checkpoint_root(&store, s, &store::Limits::default(), priority.get(&s.key).unwrap_or(&empty), known.get(&s.key).unwrap_or(&no_known));
        infos.push((RootInfo { key: s.key.clone(), label: s.label.clone(), path: s.path.clone(), files: st.files, bytes: st.bytes, uncovered: st.uncovered, uncovered_bytes: st.uncovered_bytes, error: rm.error.clone() }, st.stored_bytes));
        roots.push(rm);
    }
    let manifest = Manifest { version: 1, id: id.clone(), created: warden_core::now_rfc3339(), roots };
    store.write_manifest(&manifest).context("cannot save the checkpoint list")?;
    // "Complete" ignores what is never saved by design (links, the workspace's tmp).
    let complete = manifest.roots.iter().all(|r| r.error.is_none() && r.uncovered.iter().all(|u| matches!(u.r, Reason::Link | Reason::Temporary)));
    let info = CheckpointInfo {
        id: id.clone(),
        created: manifest.created.clone(),
        reason: reason.to_string(),
        files: infos.iter().map(|(r, _)| r.files).sum(),
        bytes: infos.iter().map(|(r, _)| r.bytes).sum(),
        stored_bytes: infos.iter().map(|(_, s)| s).sum(),
        uncovered: infos.iter().map(|(r, _)| r.uncovered).sum(),
        roots: infos.into_iter().map(|(r, _)| r).collect(),
        complete,
        duration_ms: t0.elapsed().as_millis() as u64,
        failed: false,
        error: None,
    };
    let keep: Vec<String> = {
        let mut m = sb.meta.write().unwrap();
        let list = &mut m.ext.changes.checkpoints;
        list.push(info.clone());
        let keep_ids = retained(list, pinned);
        list.retain(|c| keep_ids.contains(&c.id));
        // A failed entry has no folder or manifest in the store.
        list.iter().filter(|c| !c.failed).map(|c| c.id.clone()).collect()
    };
    sb.save();
    store.prune(&keep);
    Ok((info, manifest))
}

/// Checks a folder the daemon is about to write into as the user, and creates
/// it again if the agent deleted or moved it away (only inside its real parent
/// folder, never through a link). Returns true when it was created. Used by the
/// manual snapshot restore for the workspace.
pub fn recreate_folder(p: &Path) -> Result<bool> {
    paths::recreate_root(p)
}

fn low_path(p: &Path) -> String {
    p.to_string_lossy().to_lowercase().trim_end_matches(['\\', '/']).to_string()
}

/// What the latest saved run checkpoint held, per root key of `specs` (matched
/// by folder path): those files are looked at and saved first next time.
fn known_from_last_run(sb: &Sandbox, specs: &[RootSpec]) -> HashMap<String, Known> {
    let last = sb.meta.read().unwrap().ext.changes.checkpoints.iter().rev().find(|c| c.reason == "run" && !c.failed).map(|c| c.id.clone());
    let Some(id) = last else { return HashMap::new() };
    let Ok(m) = Store::new(&sb.dir).read_manifest(&id) else { return HashMap::new() };
    let mut out = HashMap::new();
    for s in specs {
        if let Some(rm) = m.roots.iter().find(|r| low_path(&r.path) == low_path(&s.path)) {
            out.insert(s.key.clone(), Known::of(rm));
        }
    }
    out
}

/// How many files the previous checkpoint saved that this one left out.
fn previously_covered_left_out(m: &Manifest, known: &HashMap<String, Known>) -> u64 {
    m.roots
        .iter()
        .map(|r| {
            let Some(k) = known.get(&r.key) else { return 0 };
            r.uncovered.iter().filter(|u| matches!(u.k, UKind::File | UKind::Tree) && !matches!(u.r, Reason::Link | Reason::Temporary) && k.contains(&paths::key(&u.p))).count() as u64
        })
        .sum()
}

/// Called by sandbox::start right before the agent is launched. Never stops the
/// start: if the checkpoint is partial or fails, that is recorded and shown.
pub fn before_start(app: &AppRef, sb: &Arc<Sandbox>) -> Result<()> {
    // Test-lab sandboxes are throwaway copies that never change the user's files: no checkpoint.
    if crate::testlab::is_lab(&sb.id) {
        return Ok(());
    }
    let lock = lock_for(&sb.id);
    let _g = lock.lock().unwrap();
    let specs = root_specs(&sb.meta.read().unwrap());
    let known = known_from_last_run(sb, &specs);
    match create_checkpoint(sb, "run", &specs, &HashMap::new(), &known, &[]) {
        Ok((info, manifest)) => {
            let action = if info.complete { "changes.checkpoint" } else { "changes.checkpoint_partial" };
            // Files that were covered last time and are not now (for example because
            // the folder suddenly holds far more files) deserve more attention.
            let dropped = previously_covered_left_out(&manifest, &known);
            let root_error = manifest.roots.iter().any(|r| r.error.is_some());
            let severity = if info.complete {
                Severity::Info
            } else if dropped > 0 || root_error {
                Severity::Medium
            } else {
                Severity::Low
            };
            let mut details = checkpoint_details(&info, &manifest);
            if dropped > 0 {
                details["previously_covered_left_out"] = json!(dropped);
            }
            app.record(Draft::new("changes", action, "daemon").sandbox(&sb.id).resource(sb.dir.join("checkpoints").join(&info.id).display().to_string())
                .severity(severity)
                .details(details));
        }
        Err(e) => {
            // Recorded as the latest run checkpoint, so the Changes tab and Undo say
            // there is none for this run instead of quietly using an older one.
            let msg = format!("{e:#}");
            {
                let mut m = sb.meta.write().unwrap();
                let list = &mut m.ext.changes.checkpoints;
                list.retain(|c| !c.failed);
                list.push(CheckpointInfo {
                    id: new_checkpoint_id(), created: warden_core::now_rfc3339(), reason: "run".into(), roots: vec![], files: 0, bytes: 0, stored_bytes: 0,
                    uncovered: 0, complete: false, duration_ms: 0, failed: true, error: Some(msg.clone()),
                });
            }
            sb.save();
            app.record(Draft::new("changes", "changes.checkpoint", "daemon").sandbox(&sb.id).result("error").severity(Severity::Medium)
                .details(json!({ "error": msg, "reason": "run", "note": "the agent was started anyway; its changes cannot be undone for this run" })));
        }
    }
    Ok(())
}

fn reason_text(r: Reason) -> &'static str {
    match r {
        Reason::TooManyFiles => "more files than a checkpoint saves per folder",
        Reason::TooBig => "over the size a checkpoint saves per folder",
        Reason::Link => "a link to another place (never followed)",
        Reason::Temporary => "temporary files (not saved)",
        Reason::Unreadable => "could not be read (in use or access denied)",
        Reason::NotScanned => "the folder has more entries than AgentWarden looks at",
        Reason::TooDeep => "nested too deeply",
        Reason::UnusualName if cfg!(windows) => "a name ordinary Windows programs cannot handle safely",
        Reason::UnusualName => "a name that AgentWarden cannot save",
        Reason::SaveFailed => "saving the copy failed (is the disk full?)",
    }
}

fn reason_key(r: Reason) -> String {
    serde_json::to_value(r).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// What was not covered in one root, summarised for people.
fn uncovered_summary(rm: &RootManifest, sample: usize) -> Value {
    let mut by: BTreeMap<String, (u64, u64, &'static str)> = BTreeMap::new();
    for u in &rm.uncovered {
        let e = by.entry(reason_key(u.r)).or_insert((0, 0, reason_text(u.r)));
        e.0 += 1;
        e.1 += u.s.unwrap_or(0);
    }
    // Show what matters first: files you might want back, then the rest.
    let mut items: Vec<&store::Uncovered> = rm.uncovered.iter().collect();
    items.sort_by_key(|u| (matches!(u.r, Reason::Temporary | Reason::Link), matches!(u.k, UKind::Tree | UKind::Partial)));
    json!({
        "count": rm.uncovered.len(),
        "bytes": rm.uncovered.iter().filter_map(|u| u.s).sum::<u64>(),
        "by_reason": by.into_iter().map(|(k, (n, b, t))| json!({ "reason": k, "text": t, "count": n, "bytes": b })).collect::<Vec<_>>(),
        "sample": items.iter().take(sample).map(|u| json!({
            "path": paths::display_name(&u.p), "kind": u.k, "reason": u.r, "reason_text": reason_text(u.r), "size": u.s,
        })).collect::<Vec<_>>(),
    })
}

fn checkpoint_details(info: &CheckpointInfo, m: &Manifest) -> Value {
    json!({
        "checkpoint": info.id, "reason": info.reason, "files": info.files, "bytes": info.bytes, "stored_bytes": info.stored_bytes,
        "complete": info.complete, "duration_ms": info.duration_ms, "uncovered": info.uncovered,
        "folders": m.roots.iter().map(|r| json!({
            "label": r.label, "path": r.path, "files": r.files.len(), "error": r.error,
            "not_covered": uncovered_summary(r, 10),
        })).collect::<Vec<_>>(),
    })
}

// ------------------------------------------------------------------ comparing

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub root: String,
    pub path: String,
    /// The path as it may be shown (hidden characters made visible).
    pub display: String,
    /// created | modified | deleted
    pub change: &'static str,
    /// file | link
    pub kind: &'static str,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
    /// Both sides are text under 1 MB: a line-by-line comparison is available.
    pub text: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

#[derive(Debug, Default)]
struct RootDiff {
    changes: Vec<Change>,
    created_dirs: Vec<String>,
    deleted_dirs: Vec<String>,
    /// Entries there now that the checkpoint did not cover: nothing can be said about them.
    not_covered_now: u64,
    /// Saved files in folders AgentWarden could not look at now.
    unknown: u64,
    error: Option<String>,
    /// The folder itself is gone (deleted or moved away by the agent) while the
    /// folder it was in is still there: everything in it counts as deleted, and
    /// Undo creates the folder again.
    root_gone: bool,
}

fn under_any(trees: &HashSet<String>, k: &str) -> bool {
    if trees.contains("") || trees.contains(k) {
        return true;
    }
    let mut cur = k;
    while let Some(i) = cur.rfind('/') {
        cur = &cur[..i];
        if trees.contains(cur) {
            return true;
        }
    }
    false
}

fn not_covered(ix: &RootIndex, rel: &str) -> bool {
    ix.trees.contains("") || ix.not_covered(rel)
}

/// Compares a folder now with its checkpoint. Quick mode trusts an unchanged
/// size and last-write time; thorough mode compares the content of every file.
fn diff_root(rm: &RootManifest, thorough: bool) -> RootDiff {
    let mut d = RootDiff::default();
    let ix = RootIndex::new(rm);
    let skip: Vec<(&str, Reason)> = if rm.key == "workspace" { vec![("tmp", Reason::Temporary)] } else { vec![] };
    let known = Known::of(rm).with_later();
    let w = if rm.error.is_none() && paths::root_is_gone(&rm.path) {
        d.root_gone = true;
        store::Walk::default()
    } else {
        match store::walk(&rm.path, &store::WalkOpts { skip_top: &skip, max_entries: store::MAX_SCAN_ENTRIES * 2, max_depth: paths::MAX_DEPTH, known: Some(&known) }) {
            Ok(w) => w,
            Err(e) => {
                d.error = Some(format!("{e:#}"));
                return d;
            }
        }
    };
    let now_trees: HashSet<String> = w.uncovered.iter().filter(|u| u.k == UKind::Tree).map(|u| paths::key(&u.p)).collect();
    let now_part = store::PartLists::from_walk(&w);
    d.not_covered_now += w.uncovered.iter().filter(|u| !matches!(u.k, UKind::Tree | UKind::Partial)).count() as u64;
    let mut seen: HashSet<String> = HashSet::new();
    for f in &w.files {
        let k = paths::key(&f.rel);
        seen.insert(k.clone());
        if not_covered(&ix, &f.rel) {
            d.not_covered_now += 1;
            continue;
        }
        let mk = |change, old: Option<u64>, note| Change { root: rm.key.clone(), path: f.rel.clone(), display: paths::display_name(&f.rel), change, kind: "file", old_size: old, new_size: Some(f.size), text: false, note };
        match ix.files.get(&k) {
            None => d.changes.push(mk("created", None, None)),
            Some(e) if e.s != f.size => d.changes.push(mk("modified", Some(e.s), None)),
            Some(e) if e.m == f.mtime && !thorough => {}
            Some(e) => {
                let p = rm.path.join(&f.rel);
                let h = if thorough { store::sha256_file(&p) } else { hash_cached(&p, f.size, f.mtime) };
                match h {
                    Ok(h) if h == e.h => {}
                    Ok(_) => d.changes.push(mk("modified", Some(e.s), None)),
                    Err(_) => d.changes.push(mk("modified", Some(e.s), Some("could not be read just now; it may be in use"))),
                }
            }
        }
    }
    for l in &w.links {
        let k = paths::key(l);
        seen.insert(k.clone());
        if not_covered(&ix, l) {
            d.not_covered_now += 1;
            continue;
        }
        let old = ix.files.get(&k).map(|e| e.s);
        d.changes.push(Change {
            root: rm.key.clone(), path: l.clone(), display: paths::display_name(l),
            change: if old.is_some() { "modified" } else { "created" }, kind: "link", old_size: old, new_size: None, text: false,
            note: Some(if old.is_some() { "the file was replaced by a link to another place" } else { "a link to another place" }),
        });
    }
    for e in &rm.files {
        let k = paths::key(&e.p);
        if seen.contains(&k) {
            continue;
        }
        if under_any(&now_trees, &k) || now_part.hides(&k) {
            d.unknown += 1;
            continue;
        }
        d.changes.push(Change { root: rm.key.clone(), path: e.p.clone(), display: paths::display_name(&e.p), change: "deleted", kind: "file", old_size: Some(e.s), new_size: None, text: false, note: None });
    }
    let now_dirs: HashSet<String> = w.dirs.iter().map(|x| paths::key(x)).collect();
    for x in &w.dirs {
        if !ix.dirs.contains(&paths::key(x)) && !not_covered(&ix, x) {
            d.created_dirs.push(x.clone());
        }
    }
    for x in &rm.dirs {
        let k = paths::key(x);
        if !now_dirs.contains(&k) && !under_any(&now_trees, &k) && !now_part.hides(&k) {
            d.deleted_dirs.push(x.clone());
        }
    }
    d.changes.sort_by(|a, b| a.path.to_lowercase().cmp(&b.path.to_lowercase()));
    d
}

/// Whether the start of a file looks like text: valid UTF-8 and no NUL byte.
fn looks_text(p: &Path) -> bool {
    let Ok(f) = std::fs::File::open(p) else { return false };
    let mut buf = Vec::with_capacity(8192);
    if f.take(8192).read_to_end(&mut buf).is_err() {
        return false;
    }
    if buf.contains(&0) {
        return false;
    }
    match std::str::from_utf8(&buf) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(), // only an incomplete character cut off at the end
    }
}

fn mark_text(store: &Store, rm: &RootManifest, ix: &RootIndex, c: &mut Change) {
    if c.kind != "file" || c.note.is_some() {
        return;
    }
    let old_ok = match ix.files.get(&paths::key(&c.path)) {
        Some(e) => e.s <= TEXT_MAX && looks_text(&store.blob(&e.h)),
        None => true,
    };
    let new_ok = match c.new_size {
        Some(s) => s <= TEXT_MAX && looks_text(&rm.path.join(&c.path)),
        None => true,
    };
    c.text = old_ok && new_ok;
}

/// Which checkpoint to use: the one asked for, or the latest run checkpoint.
fn pick_checkpoint(sb: &Sandbox, wanted: Option<&str>) -> Result<Option<CheckpointInfo>, ApiErr> {
    let m = sb.meta.read().unwrap();
    let list = &m.ext.changes.checkpoints;
    match wanted.filter(|s| !s.is_empty()) {
        Some(id) => {
            if id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(ApiErr::bad("invalid checkpoint id"));
            }
            list.iter().find(|c| c.id == id).cloned().map(Some).ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "this checkpoint no longer exists (only the most recent ones are kept)".into()))
        }
        None => Ok(list.iter().rev().find(|c| c.reason == "run").or(list.last()).cloned()),
    }
}

fn failed_text(ck: &CheckpointInfo) -> String {
    format!(
        "No checkpoint could be saved when the agent started at {}{}, so the changes of that run cannot be shown or undone. You can still choose an older checkpoint under \"Compared with\", but it also includes every change made before that run.",
        ck.created,
        ck.error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default()
    )
}

/// Refuses the entry of a run whose checkpoint could not be saved (409), rather
/// than falling back to an older checkpoint.
fn usable(ck: CheckpointInfo) -> Result<CheckpointInfo, ApiErr> {
    if ck.failed {
        return Err(ApiErr(StatusCode::CONFLICT, failed_text(&ck)));
    }
    Ok(ck)
}

/// [feature R] What changed since the checkpoint of the latest run, for the incident report
/// (same answer as `GET .../changes`). None: there is no checkpoint. Blocking.
pub fn since_latest_run(sb: &Arc<Sandbox>) -> Option<Result<Value>> {
    let ck = pick_checkpoint(sb, None).ok()??;
    if ck.failed {
        return Some(Err(anyhow::anyhow!(failed_text(&ck))));
    }
    Some(list_changes(sb, &ck, false))
}

/// The entry of a changed file that a program runs by itself later, or that changes what an
/// AI tool may do (`warden_core::runlater`): by its name alone. A link that takes the place
/// of a folder such files lie in counts too: they are not in this list then.
fn later_entry(c: &Change) -> Option<&'static warden_core::runlater::Entry> {
    use warden_core::runlater::{as_folder, by_path};
    by_path(&c.path).or_else(|| as_folder(&c.path).filter(|_| c.kind == "link")).map(|h| h.entry)
}

/// One line of the "Runs later" list, with what is new in the file. "Put back" is
/// `POST …/changes/restore` with its `root` and `path`. `read`: bytes read so far.
fn runs_later(store: &Store, rm: &RootManifest, ix: &RootIndex, c: &Change, entry: &'static warden_core::runlater::Entry, read: &mut u64) -> Option<Value> {
    use warden_core::runlater::{look, Later};
    let l = if c.kind == "link" && c.change != "deleted" {
        let detail = if c.change == "created" { "A link to another place: what is there counts" } else { "Replaced by a link to another place" };
        Later { entry, detail: detail.into() }
    } else {
        // What is in it matters for some files; for the others only whether it is another
        // file at all, which their sizes can already tell.
        let wanted = entry.reads || (c.old_size.is_some() && c.old_size == c.new_size);
        let mut open = |size: Option<u64>, f: &dyn Fn() -> Option<Vec<u8>>| -> Option<String> {
            if !wanted {
                return None;
            }
            *read += size.unwrap_or(0).min(TEXT_MAX);
            f().as_deref().and_then(as_text).map(str::to_string)
        };
        let old = ix.files.get(&paths::key(&c.path)).map(|e| open(Some(e.s), &|| read_capped(&store.blob(&e.h), TEXT_MAX).ok().flatten()));
        // Without following a link that was put there since.
        let new = (c.change != "deleted").then(|| open(c.new_size, &|| matches!(paths::inspect(&rm.path, &c.path), Ok(Here::File(_))).then(|| crate::fsafe::read_file(&rm.path.join(&c.path), TEXT_MAX)).flatten()));
        look(&c.path, crate::runlater::text(&old), crate::runlater::text(&new))?
    };
    let mut v = crate::runlater::line(&l);
    v["root"] = json!(c.root);
    v["path"] = json!(c.path);
    v["display"] = json!(c.display);
    v["change"] = json!(c.change);
    v["kind"] = json!(c.kind);
    Some(v)
}

/// The "Runs later" list: what runs by itself on everyday work first, so it is never what is
/// cut. Past [`MAX_LATER`] lines or [`MAX_LATER_READ`] bytes read, files are only counted, by
/// their names. Answers the lines, how many more there can be, and the bytes read.
fn all_that_runs_later(store: &Store, mut changed: Vec<(&RootManifest, Change, &'static warden_core::runlater::Entry)>) -> (Vec<Value>, usize, u64) {
    changed.sort_by_key(|(_, _, e)| warden_core::runlater::rank(e.id));
    let mut ixs: Vec<(&str, RootIndex)> = vec![];
    let (mut items, mut more, mut read) = (vec![], 0usize, 0u64);
    for (rm, c, entry) in changed {
        if items.len() >= MAX_LATER || (entry.reads && read >= MAX_LATER_READ) {
            more += 1;
            continue;
        }
        if !ixs.iter().any(|(k, _)| *k == rm.key) {
            ixs.push((&rm.key, RootIndex::new(rm)));
        }
        if let Some((_, ix)) = ixs.iter().find(|(k, _)| *k == rm.key) {
            items.extend(runs_later(store, rm, ix, &c, entry, &mut read));
        }
    }
    (items, more, read)
}

fn list_changes(sb: &Arc<Sandbox>, ck: &CheckpointInfo, thorough: bool) -> Result<Value> {
    let store = Store::new(&sb.dir);
    let manifest = manifest_cached(&store, &sb.id, &ck.id)?;
    let mut roots = vec![];
    let mut all: Vec<Change> = vec![];
    let (mut created, mut modified, mut deleted) = (0u64, 0u64, 0u64);
    let mut may_run: Vec<(&RootManifest, Change, &'static warden_core::runlater::Entry)> = vec![];
    for rm in &manifest.roots {
        let mut d = diff_root(rm, thorough);
        let ix = RootIndex::new(rm);
        // From all changes, before the list below is cut.
        may_run.extend(d.changes.iter().filter_map(|c| Some((rm, c.clone(), later_entry(c)?))));
        let room = MAX_LISTED.saturating_sub(all.len());
        for c in d.changes.iter_mut().take(room) {
            mark_text(&store, rm, &ix, c);
        }
        let count = |k: &str| d.changes.iter().filter(|c| c.change == k).count() as u64;
        let (cr, mo, de) = (count("created"), count("modified"), count("deleted"));
        created += cr;
        modified += mo;
        deleted += de;
        roots.push(json!({
            "key": rm.key, "label": rm.label, "path": rm.path, "error": d.error, "checkpoint_error": rm.error, "gone": d.root_gone,
            "created": cr, "modified": mo, "deleted": de,
            "folders_created": d.created_dirs.len(), "folders_deleted": d.deleted_dirs.len(),
            "not_covered_now": d.not_covered_now, "unknown": d.unknown,
            "not_covered": uncovered_summary(rm, 100),
        }));
        all.extend(d.changes.into_iter().take(room));
    }
    let total = created + modified + deleted;
    let (later, more_later, _) = all_that_runs_later(&store, may_run);
    Ok(json!({
        "checkpoint": ck,
        "thorough": thorough,
        "roots": roots,
        "changes": all,
        "runs_later": { "items": later, "more": more_later },
        "summary": { "created": created, "modified": modified, "deleted": deleted, "total": total },
        "truncated": total as usize > all.len(),
    }))
}

// ------------------------------------------------------------------ one file: diff

fn read_capped(p: &Path, cap: u64) -> Result<Option<Vec<u8>>> {
    let f = std::fs::File::open(p)?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf)?;
    Ok(if buf.len() as u64 > cap { None } else { Some(buf) })
}

fn as_text(b: &[u8]) -> Option<&str> {
    if b.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(b).ok()?;
    Some(s.strip_prefix('\u{feff}').unwrap_or(s))
}

fn file_diff(sb: &Arc<Sandbox>, ck: &CheckpointInfo, root: &str, rel: &str) -> Result<Value, ApiErr> {
    let store = Store::new(&sb.dir);
    let manifest = manifest_cached(&store, &sb.id, &ck.id)?;
    let rm = manifest.roots.iter().find(|r| r.key == root).ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "unknown folder for this checkpoint".into()))?;
    let rel = paths::parse_rel(rel)?;
    let ix = RootIndex::new(rm);
    let base = json!({ "root": root, "path": rel, "display": paths::display_name(&rel), "folder": rm.label });
    let mut out = base.as_object().cloned().unwrap_or_default();
    if not_covered(&ix, &rel) {
        out.insert("covered".into(), json!(false));
        out.insert("summary".into(), json!("This file was not covered by the checkpoint, so AgentWarden cannot show what changed."));
        return Ok(Value::Object(out));
    }
    out.insert("covered".into(), json!(true));
    let old = ix.files.get(&paths::key(&rel)).copied();
    let here = if rm.error.is_none() && paths::root_is_gone(&rm.path) {
        Here::Missing // the whole folder was deleted or moved away
    } else {
        paths::inspect(&rm.path, &rel).map_err(|e| ApiErr(StatusCode::CONFLICT, format!("{e:#}")))?
    };
    let new_size = match &here {
        Here::File(md) => Some(md.len()),
        _ => None,
    };
    let change = match (&old, &here) {
        (None, Here::Missing | Here::Dir) => return Err(ApiErr(StatusCode::NOT_FOUND, "this file was not changed (it is neither in the checkpoint nor there now)".into())),
        (None, _) => "created",
        (Some(_), Here::Missing | Here::Dir) => "deleted",
        (Some(_), _) => "modified",
    };
    out.insert("change".into(), json!(change));
    out.insert("old_size".into(), json!(old.map(|e| e.s)));
    out.insert("new_size".into(), json!(new_size));
    out.insert("old_sha256".into(), json!(old.map(|e| e.h.clone())));
    if matches!(here, Here::Link) {
        out.insert("text".into(), json!(false));
        out.insert("summary".into(), json!("The agent put a link to another place here. AgentWarden does not follow links. Restoring removes the link."));
        return Ok(Value::Object(out));
    }
    let old_bytes = match old {
        Some(e) => read_capped(&store.blob(&e.h), TEXT_MAX).with_context(|| "the checkpoint copy is missing")?,
        None => Some(vec![]),
    };
    let new_bytes = match &here {
        Here::File(_) => read_capped(&rm.path.join(&rel), TEXT_MAX).map_err(|e| ApiErr(StatusCode::CONFLICT, format!("cannot read the file now: {e}")))?,
        _ => Some(vec![]),
    };
    if let Here::File(_) = here {
        if let Ok(h) = store::sha256_file(&rm.path.join(&rel)) {
            out.insert("new_sha256".into(), json!(h));
            if old.map(|e| e.h == h).unwrap_or(false) {
                out.insert("text".into(), json!(true));
                out.insert("same".into(), json!(true));
                out.insert("hunks".into(), json!([]));
                out.insert("summary".into(), json!("The content is the same as before the run (only the date changed)."));
                return Ok(Value::Object(out));
            }
        }
    }
    let texts = match (&old_bytes, &new_bytes) {
        (Some(a), Some(b)) => as_text(a).zip(as_text(b)),
        _ => None,
    };
    let Some((a, b)) = texts else {
        out.insert("text".into(), json!(false));
        let why = if old_bytes.is_none() || new_bytes.is_none() { "it is larger than 1 MB" } else { "it is not a text file" };
        out.insert("summary".into(), json!(format!("No line-by-line comparison: {why}. The sizes and checksums show whether it changed.")));
        return Ok(Value::Object(out));
    };
    let (la, lb) = (diff::split_lines(a), diff::split_lines(b));
    let (ops, minimal) = diff::diff_lines(&la, &lb, diff::MAX_EDIT_DISTANCE);
    let hs = diff::hunks(&la, &lb, &ops, diff::CONTEXT);
    let mut budget = MAX_DIFF_LINES;
    let mut truncated = false;
    let mut hunks = vec![];
    for h in &hs {
        if budget == 0 {
            truncated = true;
            break;
        }
        let n = h.lines.len().min(budget);
        truncated |= n < h.lines.len();
        budget -= n;
        hunks.push(json!({
            "old_start": h.old_start, "old_len": h.old_len, "new_start": h.new_start, "new_len": h.new_len,
            "lines": h.lines.iter().take(n).map(|l| json!({ "t": l.tag.to_string(), "o": l.old_no, "n": l.new_no, "s": diff::strip_eol(&l.raw) })).collect::<Vec<_>>(),
        }));
    }
    let (adds, dels) = ops.iter().fold((0, 0), |(a, d), o| match o {
        diff::Op::Insert(_) => (a + 1, d),
        diff::Op::Delete(_) => (a, d + 1),
        _ => (a, d),
    });
    let crlf = |s: &str| s.contains("\r\n");
    out.insert("text".into(), json!(true));
    out.insert("hunks".into(), json!(hunks));
    out.insert("added_lines".into(), json!(adds));
    out.insert("removed_lines".into(), json!(dels));
    out.insert("minimal".into(), json!(minimal));
    out.insert("truncated".into(), json!(truncated));
    if !a.is_empty() && !b.is_empty() && crlf(a) != crlf(b) {
        out.insert("eol_note".into(), json!("The line endings changed (Windows and Unix style), so lines may look the same but differ."));
    }
    let summary = match change {
        "created" => format!("New file with {adds} line{}.", if adds == 1 { "" } else { "s" }),
        "deleted" => format!("Deleted file that had {dels} line{}.", if dels == 1 { "" } else { "s" }),
        _ => format!("{adds} line{} added, {dels} removed.", if adds == 1 { "" } else { "s" }),
    };
    out.insert("summary".into(), json!(summary));
    Ok(Value::Object(out))
}

// ------------------------------------------------------------------ restore one file

fn is_permission_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<std::io::Error>().map(|io| io.kind() == std::io::ErrorKind::PermissionDenied).unwrap_or(false))
}

/// Restores `rel` to its state in the checkpoint: writes the saved copy back, or
/// removes a file or link the agent created. Returns what was done.
fn restore_one(app: &AppRef, sb: &Arc<Sandbox>, ck: &CheckpointInfo, root: &str, rel: &str) -> Result<(&'static str, String), ApiErr> {
    let store = Store::new(&sb.dir);
    let manifest = manifest_cached(&store, &sb.id, &ck.id)?;
    let rm = manifest.roots.iter().find(|r| r.key == root).ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "unknown folder for this checkpoint".into()))?;
    let rel = paths::parse_rel(rel)?;
    let ix = RootIndex::new(rm);
    if not_covered(&ix, &rel) {
        return Err(ApiErr::bad("This file was not covered by the checkpoint, so it cannot be restored. AgentWarden leaves it as it is."));
    }
    let refuse = |e: anyhow::Error| -> ApiErr {
        app.record(Draft::new("changes", "changes.restore_file", "user").sandbox(&sb.id).resource(rm.path.join(&rel).display().to_string()).result("blocked").severity(Severity::Medium)
            .details(json!({ "folder": rm.label, "path": rel, "checkpoint": ck.id, "reason": format!("{e:#}") })));
        ApiErr(StatusCode::CONFLICT, format!("Refused for your safety: {e:#}"))
    };
    // The agent may have deleted or moved away the whole folder: bringing back a
    // saved file creates the folder again (only where it was, never through a link).
    let mut root_recreated = false;
    if rm.error.is_none() && ix.files.contains_key(&paths::key(&rel)) && paths::root_is_gone(&rm.path) {
        root_recreated = paths::recreate_root(&rm.path).map_err(refuse)?;
    }
    let here = paths::inspect(&rm.path, &rel).map_err(refuse)?;
    let identity = sb.meta.read().unwrap().identity.clone();
    let with_repair = |f: &dyn Fn() -> Result<()>| -> Result<()> {
        match f() {
            Err(e) if is_permission_error(&e) => {
                // The agent may have set permissions that lock you out; reset them and retry once.
                let _ = app.iso.repair(&identity, &rm.path);
                f()
            }
            r => r,
        }
    };
    let (action, msg) = match ix.files.get(&paths::key(&rel)).copied() {
        Some(e) => {
            if let Here::Dir = here {
                let p = rm.path.join(&rel);
                if std::fs::read_dir(&p).map(|mut r| r.next().is_some()).unwrap_or(true) {
                    return Err(ApiErr(StatusCode::CONFLICT, "A folder with files in it now has this name. Use \"Undo everything\" to put the file back.".into()));
                }
                std::fs::remove_dir(&p).map_err(|e| ApiErr(StatusCode::CONFLICT, format!("cannot remove the empty folder in the way: {e}")))?;
            }
            let parent = paths::ensure_parent(&rm.path, &e.p).map_err(refuse)?;
            let name = e.p.rsplit('/').next().unwrap_or(&e.p);
            let target = parent.join(name);
            let blob = store.blob(&e.h);
            with_repair(&|| paths::replace_with(&blob, &target, &e.h, e.m)).map_err(|e| ApiErr(StatusCode::CONFLICT, format!("{e:#}")))?;
            ("restored", format!("{} was put back the way it was before the run.", paths::display_name(&e.p)))
        }
        None => match here {
            Here::Missing => return Err(ApiErr(StatusCode::NOT_FOUND, "Nothing to undo: this file is not there and was not in the checkpoint.".into())),
            Here::Dir => return Err(ApiErr::bad("This is a folder. Restore the files in it, or use \"Undo everything\".")),
            Here::Link => {
                with_repair(&|| paths::remove_entry(&rm.path.join(&rel))).map_err(|e| ApiErr(StatusCode::CONFLICT, format!("{e:#}")))?;
                ("removed", format!("The link {} that the agent created was removed (what it pointed to was not touched).", paths::display_name(&rel)))
            }
            Here::File(_) => {
                let p = rm.path.join(&rel);
                let (dir, name) = (p.parent().unwrap_or(&rm.path), rel.rsplit('/').next().unwrap_or(&rel));
                if !paths::has_exact_entry(dir, name) {
                    return Err(ApiErr(StatusCode::CONFLICT, "The file's name changed in the meantime. Refresh the list and try again.".into()));
                }
                with_repair(&|| paths::remove_entry(&p)).map_err(|e| ApiErr(StatusCode::CONFLICT, format!("{e:#}")))?;
                ("removed", format!("{} was created by the agent and has been deleted.", paths::display_name(&rel)))
            }
        },
    };
    app.record(Draft::new("changes", "changes.restore_file", "user").sandbox(&sb.id).resource(rm.path.join(&rel).display().to_string())
        .details(json!({ "folder": rm.label, "folder_path": rm.path, "path": rel, "action": action, "checkpoint": ck.id, "checkpoint_created": ck.created, "folder_recreated": root_recreated })));
    let msg = if root_recreated { format!("{msg} The folder {} had been deleted or moved away, so it was created again.", rm.label) } else { msg };
    Ok((action, msg))
}

// ------------------------------------------------------------------ undo everything

#[derive(Debug, Default, Serialize)]
struct UndoReport {
    restored: u64,
    removed: u64,
    folders_removed: u64,
    folders_created: u64,
    kept: Vec<Value>,
    errors: Vec<Value>,
    before_undo_checkpoint: Option<String>,
    not_covered: u64,
    permissions_reset: u64,
    /// Folders that had been deleted or moved away as a whole, created again.
    folders_recreated: Vec<String>,
}

fn depth(p: &str) -> usize {
    p.matches('/').count()
}

/// Puts every covered file of every folder back the way it was at the checkpoint.
/// Before changing anything it saves a "before undo" checkpoint (changed files
/// first), and it only replaces or deletes a file whose current content that
/// checkpoint holds, so nothing is ever lost.
fn undo_all(app: &AppRef, sb: &Arc<Sandbox>, ck: &CheckpointInfo) -> Result<UndoReport> {
    let store = Store::new(&sb.dir);
    let manifest = manifest_cached(&store, &sb.id, &ck.id)?;
    let identity = sb.meta.read().unwrap().identity.clone();
    let mut rep = UndoReport::default();
    // 1. Files the agent made with permissions of its own (e.g. denying you) would
    //    block the undo: reset those permissions first.
    for rm in &manifest.roots {
        if paths::check_root(&rm.path).is_err() {
            continue;
        }
        match app.iso.repair(&identity, &rm.path) {
            Ok(r) => rep.permissions_reset += r.repaired_count as u64,
            Err(e) => rep.errors.push(json!({ "folder": rm.label, "error": format!("resetting permissions: {e:#}") })),
        }
    }
    // 2. What changed, comparing contents (an agent can fake file dates).
    let mut diffs: Vec<RootDiff> = manifest.roots.iter().map(|rm| diff_root(rm, true)).collect();
    // 3. Save the current state, changed files first.
    let mut priority: HashMap<String, HashSet<String>> = HashMap::new();
    for (rm, d) in manifest.roots.iter().zip(&diffs) {
        let set = priority.entry(rm.key.clone()).or_default();
        set.extend(d.changes.iter().filter(|c| c.change != "deleted" && c.kind == "file").map(|c| paths::key(&c.path)));
    }
    // What the target checkpoint holds is always looked at, however full the folder is now.
    let known: HashMap<String, Known> = manifest.roots.iter().map(|rm| (rm.key.clone(), Known::of(rm))).collect();
    // `ck` itself is pinned: it must not be pruned while it is being applied.
    let (binfo, bman) = create_checkpoint(sb, "before_undo", &specs_from_manifest(&manifest), &priority, &known, &[ck.id.as_str()])
        .context("could not save the current state first, so nothing was undone")?;
    rep.before_undo_checkpoint = Some(binfo.id.clone());
    // 3b. Only now (nothing is changed if the save above fails): a folder that
    //     was deleted or moved away as a whole is created again where it was
    //     (its parent must be a real folder, never a link), so the saved files
    //     can be put back into it.
    for (rm, d) in manifest.roots.iter().zip(diffs.iter_mut()) {
        if !d.root_gone {
            continue;
        }
        match paths::recreate_root(&rm.path) {
            Ok(created) => {
                if created {
                    rep.folders_created += 1;
                    rep.folders_recreated.push(rm.label.clone());
                }
                // Compared again: every saved file of the folder is now "deleted".
                *d = diff_root(rm, true);
            }
            Err(e) => rep.errors.push(json!({ "folder": rm.label, "error": format!("{e:#}") })),
        }
    }
    let saved: HashMap<String, HashMap<String, String>> = bman.roots.iter().map(|r| (r.key.clone(), r.files.iter().map(|f| (paths::key(&f.p), f.h.clone())).collect())).collect();
    let no_saved = HashMap::new();
    // 4. Apply, folder by folder.
    for (rm, d) in manifest.roots.iter().zip(diffs) {
        rep.not_covered += d.not_covered_now;
        if let Some(e) = &d.error {
            rep.errors.push(json!({ "folder": rm.label, "error": e }));
            continue;
        }
        if d.root_gone {
            continue; // it could not be created again (recorded in step 3b)
        }
        let ix = RootIndex::new(rm);
        let saved = saved.get(&rm.key).unwrap_or(&no_saved);
        let mut err = |path: &str, e: String| rep.errors.push(json!({ "folder": rm.label, "path": paths::display_name(path), "error": e }));
        let mut kept: Vec<Value> = vec![];
        let mut keep = |path: &str, why: &str| kept.push(json!({ "folder": rm.label, "path": paths::display_name(path), "why": why }));
        // A: remove what the agent created.
        for c in d.changes.iter().filter(|c| c.change == "created") {
            let p = rm.path.join(&c.path);
            match paths::inspect(&rm.path, &c.path) {
                Ok(Here::Link) => match paths::remove_entry(&p) {
                    Ok(()) => rep.removed += 1,
                    Err(e) => err(&c.path, format!("{e:#}")),
                },
                Ok(Here::File(_)) => {
                    if !saved.contains_key(&paths::key(&c.path)) {
                        keep(&c.path, "it could not be saved first, so it was not deleted");
                        continue;
                    }
                    let name = c.path.rsplit('/').next().unwrap_or(&c.path);
                    if !paths::has_exact_entry(p.parent().unwrap_or(&rm.path), name) {
                        keep(&c.path, "its name changed during the undo");
                        continue;
                    }
                    match paths::remove_entry(&p) {
                        Ok(()) => rep.removed += 1,
                        Err(e) => err(&c.path, format!("{e:#}")),
                    }
                }
                Ok(_) => {}
                Err(e) => err(&c.path, format!("{e:#}")),
            }
        }
        // B: remove folders the agent created, deepest first, only when empty.
        let mut dirs = d.created_dirs.clone();
        dirs.sort_by_key(|x| std::cmp::Reverse(depth(x)));
        for x in &dirs {
            if let Ok(Here::Dir) = paths::inspect(&rm.path, x) {
                match std::fs::remove_dir(rm.path.join(x)) {
                    Ok(()) => rep.folders_removed += 1,
                    Err(_) => keep(x, "the folder still holds files that were not covered or not removed"),
                }
            }
        }
        // C: put back modified and deleted files.
        for c in d.changes.iter().filter(|c| c.change != "created") {
            let Some(e) = ix.files.get(&paths::key(&c.path)).copied() else { continue };
            if c.change == "modified" && c.kind == "file" && !saved.contains_key(&paths::key(&c.path)) {
                keep(&c.path, "its current version could not be saved first, so it was not replaced");
                continue;
            }
            if let Ok(Here::Dir) = paths::inspect(&rm.path, &e.p) {
                err(&e.p, "a folder with files in it now has this name".into());
                continue;
            }
            let res = paths::ensure_parent(&rm.path, &e.p).and_then(|parent| {
                let name = e.p.rsplit('/').next().unwrap_or(&e.p);
                paths::replace_with(&store.blob(&e.h), &parent.join(name), &e.h, e.m)
            });
            match res {
                Ok(()) => rep.restored += 1,
                Err(x) => err(&e.p, format!("{x:#}")),
            }
        }
        // D: bring back folders that were deleted.
        for x in &d.deleted_dirs {
            match paths::ensure_parent(&rm.path, &format!("{x}/x")) {
                Ok(_) => rep.folders_created += 1,
                Err(e) => err(x, format!("{e:#}")),
            }
        }
        rep.kept.extend(kept);
    }
    rep.kept.truncate(200);
    rep.errors.truncate(200);
    Ok(rep)
}

/// `undo_all` plus its audit record. The caller holds the sandbox's lock.
fn undo_recorded(app: &AppRef, sb: &Arc<Sandbox>, ck: &CheckpointInfo) -> Result<UndoReport> {
    let t0 = Instant::now();
    let r = undo_all(app, sb, ck);
    let ok = r.as_ref().map(|r| r.errors.is_empty()).unwrap_or(false);
    let details = match &r {
        Ok(rep) => json!({ "checkpoint": ck.id, "checkpoint_created": ck.created, "checkpoint_reason": ck.reason, "restored": rep.restored, "removed": rep.removed,
            "folders_removed": rep.folders_removed, "folders_created": rep.folders_created, "kept": rep.kept, "errors": rep.errors,
            "not_covered": rep.not_covered, "permissions_reset": rep.permissions_reset, "before_undo_checkpoint": rep.before_undo_checkpoint, "folders_recreated": rep.folders_recreated,
            "duration_ms": t0.elapsed().as_millis() as u64 }),
        Err(e) => json!({ "checkpoint": ck.id, "checkpoint_created": ck.created, "checkpoint_reason": ck.reason, "error": format!("{e:#}") }),
    };
    app.record(Draft::new("changes", "changes.undo", "user").sandbox(&sb.id).result(if ok { "ok" } else { "error" })
        .severity(if ok { Severity::Info } else { Severity::Medium }).details(details));
    r
}

// ------------------------------------------------------------------ patch export

/// Quotes a path for a diff header the way git does when it has unusual characters.
fn patch_path(prefix: &str, label: &str, rel: &str) -> String {
    let s = format!("{prefix}{label}/{rel}");
    if s.chars().any(|c| c == '"' || c == '\\' || c.is_control() || c == ' ' || c == '\t') {
        let mut q = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => q.push_str("\\\""),
                '\\' => q.push_str("\\\\"),
                '\t' => q.push_str("\\t"),
                '\n' => q.push_str("\\n"),
                c if c.is_control() => q.push_str(&format!("\\{:03o}", c as u32 & 0xff)),
                c => q.push(c),
            }
        }
        q.push('"');
        q
    } else {
        s
    }
}

fn patch_label(rm: &RootManifest) -> String {
    let l: String = rm.label.chars().map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect();
    if l.is_empty() || !paths::plain_name(&l) {
        rm.key.clone()
    } else {
        l
    }
}

fn build_patch(sb: &Arc<Sandbox>, ck: &CheckpointInfo) -> Result<String> {
    let store = Store::new(&sb.dir);
    let manifest = manifest_cached(&store, &sb.id, &ck.id)?;
    let name = sb.meta.read().unwrap().name.clone();
    let mut out = String::new();
    out.push_str(&format!("# AgentWarden: changes in sandbox \"{}\" since the checkpoint of {} ({}).\n", paths::display_name(&name).replace('\n', " "), ck.created, if ck.reason == "run" { "before the agent started" } else { "before an undo" }));
    out.push_str("# Text files up to 1 MB are included line by line; other files are only listed as \"Binary files ... differ\".\n");
    let mut labels: HashSet<String> = HashSet::new();
    let mut skipped = 0u64;
    'roots: for rm in &manifest.roots {
        let mut label = patch_label(rm);
        while !labels.insert(label.to_lowercase()) {
            label = format!("{label}_");
        }
        out.push_str(&format!("# Folder {label}/ = {}\n", rm.path.display()));
        let d = diff_root(rm, false);
        if let Some(e) = d.error {
            out.push_str(&format!("# Could not compare this folder: {}\n", e.replace('\n', " ")));
            continue;
        }
        let ix = RootIndex::new(rm);
        skipped += d.not_covered_now;
        for c in &d.changes {
            if out.len() > MAX_PATCH_BYTES {
                out.push_str("# (stopped here: the patch is too large)\n");
                break 'roots;
            }
            let a = if c.change == "created" { "/dev/null".to_string() } else { patch_path("a/", &label, &c.path) };
            let b = if c.change == "deleted" { "/dev/null".to_string() } else { patch_path("b/", &label, &c.path) };
            let git_a = patch_path("a/", &label, &c.path);
            let git_b = patch_path("b/", &label, &c.path);
            let old = match ix.files.get(&paths::key(&c.path)) {
                Some(e) if e.s <= TEXT_MAX => read_capped(&store.blob(&e.h), TEXT_MAX).ok().flatten(),
                Some(_) => None,
                None => Some(vec![]),
            };
            let new = match (c.kind, c.change) {
                ("file", "deleted") => Some(vec![]),
                ("file", _) => paths::inspect(&rm.path, &c.path).ok().and_then(|h| match h {
                    Here::File(md) if md.len() <= TEXT_MAX => read_capped(&rm.path.join(&c.path), TEXT_MAX).ok().flatten(),
                    _ => None,
                }),
                _ => None,
            };
            let texts = old.as_deref().and_then(as_text).zip(new.as_deref().and_then(as_text));
            out.push_str(&format!("diff --git {git_a} {git_b}\n"));
            match c.change {
                "created" => out.push_str("new file mode 100644\n"),
                "deleted" => out.push_str("deleted file mode 100644\n"),
                _ => {}
            }
            match texts {
                Some((x, y)) => out.push_str(&diff::unified(x, y, &a, &b)),
                None => out.push_str(&format!("Binary files {a} and {b} differ\n")),
            }
        }
    }
    if skipped > 0 {
        out.push_str(&format!("# {skipped} item(s) were not covered by the checkpoint and are not in this patch.\n"));
    }
    Ok(out)
}

// ------------------------------------------------------------------ HTTP API

pub struct ApiErr(StatusCode, String);

impl ApiErr {
    fn bad(m: &str) -> Self {
        Self(StatusCode::BAD_REQUEST, m.into())
    }
}

impl From<anyhow::Error> for ApiErr {
    fn from(e: anyhow::Error) -> Self {
        ApiErr(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

type R<T> = Result<T, ApiErr>;

fn find(app: &AppRef, id: &str) -> R<Arc<Sandbox>> {
    app.sandbox(id).ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, format!("no sandbox with id {id}")))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

fn no_checkpoint() -> ApiErr {
    ApiErr(StatusCode::NOT_FOUND, "There is no checkpoint yet. AgentWarden saves one automatically every time the agent starts.".into())
}

fn running_refusal() -> ApiErr {
    ApiErr(StatusCode::CONFLICT, "The agent is running. Pause or stop it first, then undo its changes.".into())
}

#[derive(Deserialize, Default)]
struct ListQ {
    checkpoint: Option<String>,
    thorough: Option<String>,
}

async fn list(State(app): State<AppRef>, UrlPath(id): UrlPath<String>, Query(q): Query<ListQ>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let thorough = matches!(q.thorough.as_deref(), Some("1" | "true"));
    let running = agent_running(&sb);
    let ck = pick_checkpoint(&sb, q.checkpoint.as_deref())?;
    let checkpoints = sb.meta.read().unwrap().ext.changes.checkpoints.clone();
    let Some(ck) = ck else {
        return Ok(Json(json!({ "checkpoint": null, "checkpoints": checkpoints, "running": running, "changes": [], "roots": [],
            "summary": { "created": 0, "modified": 0, "deleted": 0, "total": 0 } })));
    };
    if ck.failed {
        // Never fall back to an older checkpoint silently: say there is none for this run.
        return Ok(Json(json!({ "checkpoint": ck, "checkpoint_failed": true, "message": failed_text(&ck), "checkpoints": checkpoints, "running": running,
            "changes": [], "roots": [], "summary": { "created": 0, "modified": 0, "deleted": 0, "total": 0 } })));
    }
    let mut v = blocking(move || list_changes(&sb, &ck, thorough).map_err(ApiErr::from)).await?;
    v["checkpoints"] = json!(checkpoints);
    v["running"] = json!(running);
    Ok(Json(v))
}

#[derive(Deserialize)]
struct FileQ {
    root: String,
    path: String,
    checkpoint: Option<String>,
}

async fn diff_one(State(app): State<AppRef>, UrlPath(id): UrlPath<String>, Query(q): Query<FileQ>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    let ck = usable(pick_checkpoint(&sb, q.checkpoint.as_deref())?.ok_or_else(no_checkpoint)?)?;
    Ok(Json(blocking(move || file_diff(&sb, &ck, &q.root, &q.path)).await?))
}

#[derive(Deserialize)]
struct RestoreReq {
    root: String,
    path: String,
    #[serde(default)]
    checkpoint: Option<String>,
}

async fn restore(State(app): State<AppRef>, UrlPath(id): UrlPath<String>, Json(r): Json<RestoreReq>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    if agent_running(&sb) {
        return Err(running_refusal());
    }
    let a2 = app.clone();
    let (action, message) = blocking(move || {
        let lock = lock_for(&sb.id);
        let _g = lock.lock().unwrap();
        // Checked again under the lock: the agent may have been started meanwhile.
        if agent_running(&sb) {
            return Err(running_refusal());
        }
        // Picked under the lock, so the checkpoint cannot be pruned in between.
        let ck = usable(pick_checkpoint(&sb, r.checkpoint.as_deref())?.ok_or_else(no_checkpoint)?)?;
        restore_one(&a2, &sb, &ck, &r.root, &r.path)
    })
    .await?;
    Ok(Json(json!({ "ok": true, "action": action, "message": message })))
}

#[derive(Deserialize, Default)]
struct UndoReq {
    #[serde(default)]
    checkpoint: Option<String>,
}

async fn undo(State(app): State<AppRef>, UrlPath(id): UrlPath<String>, body: Option<Json<UndoReq>>) -> R<Json<Value>> {
    let sb = find(&app, &id)?;
    if agent_running(&sb) {
        return Err(running_refusal());
    }
    let req = body.map(|b| b.0).unwrap_or_default();
    let a2 = app.clone();
    let rep = blocking(move || {
        let lock = lock_for(&sb.id);
        let _g = lock.lock().unwrap();
        if agent_running(&sb) {
            return Err(running_refusal());
        }
        // Picked under the lock, so the checkpoint cannot be pruned in between.
        let ck = usable(pick_checkpoint(&sb, req.checkpoint.as_deref())?.ok_or_else(no_checkpoint)?)?;
        undo_recorded(&a2, &sb, &ck).map_err(|e| ApiErr(StatusCode::CONFLICT, format!("{e:#}")))
    })
    .await?;
    Ok(Json(json!(rep)))
}

#[derive(Deserialize, Default)]
struct PatchQ {
    checkpoint: Option<String>,
}

async fn patch(State(app): State<AppRef>, UrlPath(id): UrlPath<String>, Query(q): Query<PatchQ>) -> R<Response> {
    let sb = find(&app, &id)?;
    let ck = usable(pick_checkpoint(&sb, q.checkpoint.as_deref())?.ok_or_else(no_checkpoint)?)?;
    let sid = sb.id.clone();
    let text = blocking(move || build_patch(&sb, &ck).map_err(ApiErr::from)).await?;
    let fname = format!("agentwarden-{sid}-changes-{}.patch", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    Ok((
        [
            (header::CONTENT_TYPE, "text/x-diff; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::HeaderName::from_static("x-content-type-options"), "nosniff".to_string()),
        ],
        text,
    )
        .into_response())
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/sandboxes/{id}/changes", get(list))
        .route("/api/sandboxes/{id}/changes/diff", get(diff_one))
        .route("/api/sandboxes/{id}/changes/restore", post(restore))
        .route("/api/sandboxes/{id}/changes/undo", post(undo))
        .route("/api/sandboxes/{id}/changes/patch", get(patch))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU16;
    use std::sync::RwLock;

    use tokio::sync::watch;
    use warden_core::audit::{AuditLog, Filter};
    use warden_core::platform::UnsupportedIsolator;

    use super::*;
    use crate::state::{ApiTokens, App};

    struct Env {
        app: AppRef,
        sb: Arc<Sandbox>,
        ws: PathBuf,
        grant: PathBuf,
        outside: PathBuf,
        base: PathBuf,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn env(tag: &str) -> Env {
        let base = std::env::temp_dir().join(format!("aw-chg-{tag}-{}-{}", std::process::id(), warden_core::short_id()));
        let data = base.join("data");
        let grant = base.join("Project");
        let reader = base.join("ReadOnly");
        let outside = base.join("outside");
        for d in [&data, &grant, &reader, &outside] {
            std::fs::create_dir_all(d).unwrap();
        }
        let audit = AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        let app: AppRef = Arc::new(App::new(data.clone(), ApiTokens::generate().unwrap(), audit, Arc::new(UnsupportedIsolator("test")), data.join("agent"), None).unwrap());
        let dir = data.join("sandboxes").join("sb1");
        let ws = dir.join("workspace");
        std::fs::create_dir_all(ws.join("tmp")).unwrap();
        let meta: SandboxMeta = serde_json::from_value(json!({
            "id": "sb1", "name": "Test", "created": warden_core::now_rfc3339(), "agent": { "kind": "command", "command": "cmd" },
            "identity": { "name": "sb1", "sid": "S-1-15-2-1" }, "workspace": ws,
            "grants": [ { "path": grant, "access": "write" }, { "path": reader, "access": "read" } ],
            "network": warden_core::policy::NetworkPolicy::default(), "gateway": warden_core::policy::GatewayPolicy::default(),
            "limits": warden_core::platform::Limits::default(), "gateway_token": "aw-sbx-test",
        }))
        .unwrap();
        let (tx, _) = watch::channel(true);
        let sb = Arc::new(Sandbox {
            id: format!("sb-{}", warden_core::short_id()),
            dir,
            meta: RwLock::new(meta),
            status: RwLock::new("stopped".into()),
            agent: Mutex::new(None),
            connected: tx,
            tasks: Mutex::new(vec![]),
            watcher: Mutex::new(None),
            proxy_port: AtomicU16::new(0),
            gateway_port: AtomicU16::new(0),
        });
        app.sandboxes.write().unwrap().insert(sb.id.clone(), sb.clone());
        Env { app, sb, ws, grant, outside, base }
    }

    #[test]
    fn a_long_later_list_starts_with_the_git_hook_and_reads_only_what_it_needs() {
        let e = env("laterlong");
        std::fs::create_dir_all(e.grant.join("conf")).unwrap();
        before_start(&e.app, &e.sb).unwrap();
        let ck = latest(&e.sb);
        for i in 0..230 {
            let dir = e.grant.join(".claude").join("skills").join(format!("s{i:03}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("SKILL.md"), "x".repeat(1000)).unwrap();
        }
        let hooks = e.grant.join(".git").join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::write(hooks.join("pre-commit"), "x").unwrap();
        // A folder of settings that is a link: the files are listed under their other name.
        #[cfg(windows)]
        let linked = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(e.grant.join(".vscode")).arg(e.grant.join("conf")).output().is_ok_and(|o| o.status.success());
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(e.grant.join("conf"), e.grant.join(".vscode")).is_ok();
        let l = list_changes(&e.sb, &ck, false).unwrap()["runs_later"].clone();
        let ids: Vec<&str> = l["items"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
        assert_eq!((ids.len(), ids[0], l["more"].as_u64()), (200, "git-hook", Some(31 + u64::from(linked))));
        if linked {
            assert_eq!((ids[1], l["items"][1]["detail"].as_str()), ("vscode-tasks", Some("A link to another place: what is there counts")));
        }
        let store = Store::new(&e.sb.dir);
        let manifest = manifest_cached(&store, &e.sb.id, &ck.id).unwrap();
        let changed = manifest.roots.iter().flat_map(|rm| diff_root(rm, false).changes.into_iter().filter_map(move |c| later_entry(&c).map(|x| (rm, c, x)))).collect();
        assert_eq!(all_that_runs_later(&store, changed).2, 0, "names and sizes say enough for these");
    }

    #[test]
    fn what_runs_later_is_listed_from_the_checkpoint_and_can_be_put_back() {
        let e = env("later");
        let pkg = e.grant.join("package.json");
        let before = r#"{ "name": "shop", "scripts": { "test": "vitest" } }"#;
        std::fs::create_dir_all(e.grant.join(".git").join("hooks")).unwrap();
        std::fs::write(&pkg, before).unwrap();
        std::fs::write(e.grant.join(".git").join("config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(e.grant.join("index.js"), "1").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        let ck = latest(&e.sb);
        let listed = || list_changes(&e.sb, &ck, false).unwrap()["runs_later"]["items"].as_array().unwrap().clone();
        assert_eq!(listed(), Vec::<Value>::new());
        // The agent's run: everyday changes, and four that run later.
        std::fs::write(e.grant.join("index.js"), "12").unwrap();
        std::fs::write(e.grant.join(".git").join("config"), "[core]\n\tbare = false\n[branch \"main\"]\n\tremote = origin\n").unwrap();
        assert_eq!(listed(), Vec::<Value>::new());
        std::fs::write(&pkg, r#"{ "name": "shop", "scripts": { "test": "vitest", "postinstall": "node x.js" } }"#).unwrap();
        std::fs::create_dir_all(e.grant.join(".github").join("workflows")).unwrap();
        std::fs::write(e.grant.join(".github").join("workflows").join("ci.yml"), "on: push").unwrap();
        std::fs::write(e.grant.join(".git").join("hooks").join("pre-commit"), "#!/bin/sh").unwrap();
        std::fs::write(e.ws.join(".npmrc"), "x=1").unwrap();
        let list = listed();
        let mut got: Vec<(&str, &str, &str)> = list.iter().map(|l| (l["id"].as_str().unwrap(), l["path"].as_str().unwrap(), l["detail"].as_str().unwrap())).collect();
        got.sort();
        assert_eq!(got, [
            ("git-hook", ".git/hooks/pre-commit", "New file"),
            ("npmrc", ".npmrc", "New file"),
            ("package-json", "package.json", "New \"postinstall\" script: node x.js"),
            ("workflow", ".github/workflows/ci.yml", "New workflow"),
        ]);
        // Put back each of them: the list is empty and the files are as they were.
        for l in &list {
            restore_one(&e.app, &e.sb, &ck, l["root"].as_str().unwrap(), l["path"].as_str().unwrap()).ok().unwrap();
        }
        assert_eq!(listed(), Vec::<Value>::new());
        assert_eq!(std::fs::read_to_string(&pkg).unwrap(), before);
        assert!(!e.grant.join(".git").join("hooks").join("pre-commit").exists() && !e.grant.join(".github").join("workflows").join("ci.yml").exists());
        assert_eq!(std::fs::read_to_string(e.grant.join("index.js")).unwrap(), "12", "the rest stays");
    }

    fn latest(sb: &Sandbox) -> CheckpointInfo {
        pick_checkpoint(sb, None).ok().flatten().unwrap()
    }

    fn changes_of(v: &Value) -> Vec<(String, String, String)> {
        let mut out: Vec<(String, String, String)> = v["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["root"].as_str().unwrap().to_string(), c["path"].as_str().unwrap().to_string(), c["change"].as_str().unwrap().to_string()))
            .collect();
        out.sort();
        out
    }

    fn actions(app: &AppRef) -> Vec<String> {
        app.audit.query(&Filter::default()).iter().map(|e| format!("{}:{}", e.action, e.result)).collect()
    }

    #[test]
    fn roots_cover_workspace_and_write_grants_only() {
        let e = env("roots");
        let specs = root_specs(&e.sb.meta.read().unwrap());
        let labels: Vec<&str> = specs.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, vec!["Workspace", "Project"]);
        assert_eq!(specs[1].key, "folder-1");
        // a write grant inside another one is covered by the outer folder
        let inner = e.grant.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        e.sb.meta.write().unwrap().grants.push(warden_core::policy::PathGrant { path: inner, access: Access::Write });
        assert_eq!(root_specs(&e.sb.meta.read().unwrap()).len(), 2);
    }

    #[test]
    fn checkpoint_list_diff_restore_and_undo() {
        let e = env("flow");
        let g = &e.grant;
        std::fs::write(e.ws.join("notes.txt"), "line 1\nline 2\nline 3\n").unwrap();
        std::fs::write(e.ws.join("tmp").join("scratch.txt"), "temp").unwrap();
        std::fs::write(g.join("a.txt"), "alpha\nbeta\ngamma\n").unwrap();
        std::fs::write(g.join("b.bin"), [0u8, 1, 2, 3, 255]).unwrap();
        std::fs::write(g.join("del.txt"), "to be deleted\n").unwrap();
        std::fs::write(g.join("same.txt"), "AAAA").unwrap();
        std::fs::create_dir_all(g.join("sub")).unwrap();
        std::fs::write(g.join("sub").join("c.txt"), "c\n").unwrap();
        std::fs::write(g.join("Readme.md"), "# readme\n").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        assert!(actions(&e.app).contains(&"changes.checkpoint:ok".to_string()), "{:?}", actions(&e.app));
        let ck = latest(&e.sb);
        assert!(ck.complete && ck.reason == "run");
        assert_eq!(ck.files, 7);
        // Nothing changed yet.
        let v = list_changes(&e.sb, &ck, false).unwrap();
        assert_eq!(v["summary"]["total"], 0, "{v}");

        // The "agent" at work.
        std::fs::write(e.ws.join("notes.txt"), "line 1\nline two\nline 3\n").unwrap();
        std::fs::write(e.ws.join("tmp").join("scratch.txt"), "changed temp").unwrap();
        std::fs::write(g.join("a.txt"), "alpha\nBETA\ngamma\ndelta\n").unwrap();
        std::fs::write(g.join("b.bin"), [9u8, 9, 9]).unwrap();
        std::fs::remove_file(g.join("del.txt")).unwrap();
        std::fs::remove_dir_all(g.join("sub")).unwrap();
        std::fs::write(g.join("new.txt"), "brand new\n").unwrap();
        std::fs::create_dir_all(g.join("newdir").join("deeper")).unwrap();
        std::fs::write(g.join("newdir").join("deeper").join("x.txt"), "x").unwrap();
        std::fs::rename(g.join("Readme.md"), g.join("README.md")).unwrap(); // letter case only: not a change
        // Same size, date put back: only a thorough check sees it.
        let old_m = std::fs::metadata(g.join("same.txt")).unwrap().modified().unwrap();
        std::fs::write(g.join("same.txt"), "BBBB").unwrap();
        std::fs::File::options().write(true).open(g.join("same.txt")).unwrap().set_modified(old_m).unwrap();

        let v = list_changes(&e.sb, &ck, false).unwrap();
        let w = |p: &str, c: &str| ("folder-1".to_string(), p.to_string(), c.to_string());
        let ws = |p: &str, c: &str| ("workspace".to_string(), p.to_string(), c.to_string());
        assert_eq!(
            changes_of(&v),
            vec![
                w("a.txt", "modified"),
                w("b.bin", "modified"),
                w("del.txt", "deleted"),
                w("new.txt", "created"),
                w("newdir/deeper/x.txt", "created"),
                w("sub/c.txt", "deleted"),
                ws("notes.txt", "modified"),
            ]
        );
        let thorough = list_changes(&e.sb, &ck, true).unwrap();
        assert!(changes_of(&thorough).contains(&w("same.txt", "modified")), "{thorough}");
        let find = |v: &Value, p: &str| v["changes"].as_array().unwrap().iter().find(|c| c["path"] == p).cloned().unwrap();
        assert_eq!(find(&v, "a.txt")["text"], true);
        assert_eq!(find(&v, "b.bin")["text"], false);
        let f1 = v["roots"].as_array().unwrap().iter().find(|r| r["key"] == "folder-1").unwrap().clone();
        assert_eq!((f1["folders_created"].as_u64(), f1["folders_deleted"].as_u64()), (Some(2), Some(1)), "{f1}");
        // the temporary folder is reported as not covered, never as a change
        let wsroot = v["roots"].as_array().unwrap().iter().find(|r| r["key"] == "workspace").unwrap().clone();
        assert!(wsroot["not_covered"]["by_reason"].as_array().unwrap().iter().any(|r| r["reason"] == "temporary"), "{wsroot}");

        // Diff of a text file and of a binary file.
        let d = file_diff(&e.sb, &ck, "folder-1", "a.txt").ok().unwrap();
        assert_eq!(d["text"], true);
        assert_eq!((d["added_lines"].as_u64(), d["removed_lines"].as_u64()), (Some(2), Some(1)));
        let lines: Vec<String> = d["hunks"][0]["lines"].as_array().unwrap().iter().map(|l| format!("{}{}", l["t"].as_str().unwrap(), l["s"].as_str().unwrap())).collect();
        assert_eq!(lines, vec![" alpha", "-beta", "+BETA", " gamma", "+delta"]);
        let d = file_diff(&e.sb, &ck, "folder-1", "b.bin").ok().unwrap();
        assert_eq!(d["text"], false);
        assert!(file_diff(&e.sb, &ck, "folder-1", "../outside/x").is_err());
        assert!(file_diff(&e.sb, &ck, "nope", "a.txt").is_err());

        // Patch export.
        let p = build_patch(&e.sb, &ck).unwrap();
        assert!(p.contains("diff --git a/Project/a.txt b/Project/a.txt\n"), "{p}");
        assert!(p.contains("-beta\n+BETA\n"), "{p}");
        assert!(p.contains("--- /dev/null\n+++ b/Project/new.txt\n"), "{p}");
        assert!(p.contains("Binary files a/Project/b.bin and b/Project/b.bin differ"), "{p}");
        assert!(p.contains("--- a/Workspace/notes.txt"), "{p}");

        // Restore one file, remove one created file, bring back a deleted one.
        assert_eq!(restore_one(&e.app, &e.sb, &ck, "folder-1", "a.txt").ok().unwrap().0, "restored");
        assert_eq!(std::fs::read_to_string(g.join("a.txt")).unwrap(), "alpha\nbeta\ngamma\n");
        assert_eq!(restore_one(&e.app, &e.sb, &ck, "folder-1", "new.txt").ok().unwrap().0, "removed");
        assert!(!g.join("new.txt").exists());
        assert_eq!(restore_one(&e.app, &e.sb, &ck, "folder-1", "sub\\c.txt").ok().unwrap().0, "restored");
        assert_eq!(std::fs::read_to_string(g.join("sub").join("c.txt")).unwrap(), "c\n");
        // Invalid, unknown or uncovered paths are refused.
        for bad in ["../x", "C:\\Windows\\win.ini", "a/../../x", "nul", "x:stream", "/abs"] {
            assert!(restore_one(&e.app, &e.sb, &ck, "folder-1", bad).is_err(), "{bad}");
        }
        assert!(restore_one(&e.app, &e.sb, &ck, "workspace", "tmp/scratch.txt").is_err());
        assert!(restore_one(&e.app, &e.sb, &ck, "folder-1", "never-there.txt").is_err());
        assert_eq!(actions(&e.app).iter().filter(|a| *a == "changes.restore_file:ok").count(), 3);

        // Undo everything.
        let rep = undo_recorded(&e.app, &e.sb, &ck).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert!(rep.kept.is_empty(), "{:?}", rep.kept);
        assert_eq!(std::fs::read_to_string(e.ws.join("notes.txt")).unwrap(), "line 1\nline 2\nline 3\n");
        assert_eq!(std::fs::read(g.join("b.bin")).unwrap(), vec![0u8, 1, 2, 3, 255]);
        assert_eq!(std::fs::read_to_string(g.join("del.txt")).unwrap(), "to be deleted\n");
        assert_eq!(std::fs::read_to_string(g.join("same.txt")).unwrap(), "AAAA");
        assert!(!g.join("newdir").exists(), "created folders are removed");
        // A change of letter case only is not undone; the file is still there by its new name.
        // (By that name: on Linux `readme.md` would be another file.)
        assert_eq!(std::fs::read_to_string(g.join("README.md")).unwrap(), "# readme\n");
        // the temporary folder was not touched
        assert_eq!(std::fs::read_to_string(e.ws.join("tmp").join("scratch.txt")).unwrap(), "changed temp");
        let v = list_changes(&e.sb, &ck, true).unwrap();
        assert_eq!(v["summary"]["total"], 0, "{v}");
        // Undo can be undone: the "before undo" checkpoint holds the versions it replaced.
        let before = rep.before_undo_checkpoint.clone().unwrap();
        let bck = pick_checkpoint(&e.sb, Some(&before)).ok().flatten().unwrap();
        assert_eq!(bck.reason, "before_undo");
        let rep2 = undo_all(&e.app, &e.sb, &bck).unwrap();
        assert!(rep2.errors.is_empty(), "{:?}", rep2.errors);
        assert_eq!(std::fs::read_to_string(g.join("a.txt")).unwrap(), "alpha\nbeta\ngamma\n", "a.txt had been restored by hand before the undo");
        assert_eq!(std::fs::read_to_string(g.join("newdir").join("deeper").join("x.txt")).unwrap(), "x");
        assert_eq!(std::fs::read_to_string(g.join("same.txt")).unwrap(), "BBBB");
        assert!(!g.join("del.txt").exists());
        assert!(actions(&e.app).contains(&"changes.undo:ok".to_string()));
        // pruning keeps the newest checkpoints only
        assert!(e.sb.meta.read().unwrap().ext.changes.checkpoints.len() <= KEEP_RUN_CHECKPOINTS + KEEP_UNDO_CHECKPOINTS);
        // the latest *run* checkpoint stays the default comparison
        assert_eq!(latest(&e.sb).id, ck.id);
    }

    #[cfg(windows)]
    #[test]
    fn links_made_by_the_agent_are_never_followed() {
        let e = env("links");
        std::fs::write(e.outside.join("secret.txt"), "user secret").unwrap();
        std::fs::create_dir_all(e.grant.join("docs")).unwrap();
        std::fs::write(e.grant.join("docs").join("plan.txt"), "plan").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        let ck = latest(&e.sb);
        // The agent swaps the docs folder for a junction to a folder outside every grant.
        std::fs::remove_dir_all(e.grant.join("docs")).unwrap();
        let st = std::process::Command::new("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(e.grant.join("docs")).arg(&e.outside).output().unwrap();
        assert!(st.status.success());
        let v = list_changes(&e.sb, &ck, false).unwrap();
        let c = changes_of(&v);
        assert!(c.contains(&("folder-1".into(), "docs".into(), "created".into())), "{v}");
        assert!(c.contains(&("folder-1".into(), "docs/plan.txt".into(), "deleted".into())), "{v}");
        assert!(!c.iter().any(|x| x.1.contains("secret")), "nothing behind the link is listed: {v}");
        // Restoring through the link is refused and recorded; nothing is written behind it.
        let err = restore_one(&e.app, &e.sb, &ck, "folder-1", "docs/plan.txt").err().unwrap();
        assert_eq!(err.0, StatusCode::CONFLICT, "{}", err.1);
        assert!(!e.outside.join("plan.txt").exists());
        assert!(actions(&e.app).contains(&"changes.restore_file:blocked".to_string()));
        assert!(file_diff(&e.sb, &ck, "folder-1", "docs/secret.txt").is_err());
        // Undo removes the link (not its target) and puts the folder back.
        let rep = undo_all(&e.app, &e.sb, &ck).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(std::fs::read_to_string(e.outside.join("secret.txt")).unwrap(), "user secret");
        assert!(!std::fs::symlink_metadata(e.grant.join("docs")).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(e.grant.join("docs").join("plan.txt")).unwrap(), "plan");
        assert_eq!(std::fs::read_dir(&e.outside).unwrap().count(), 1, "the outside folder is untouched");
    }

    #[test]
    fn files_the_checkpoint_did_not_cover_are_left_alone() {
        let e = env("uncovered");
        std::fs::write(e.grant.join("kept.txt"), "kept").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        let ck = latest(&e.sb);
        // As if big.dat had been over the limits and "cache" too large to scan.
        let store = Store::new(&e.sb.dir);
        let mut m = store.read_manifest(&ck.id).unwrap();
        let r = m.roots.iter_mut().find(|r| r.key == "folder-1").unwrap();
        r.uncovered.push(store::Uncovered { p: "big.dat".into(), k: UKind::File, r: Reason::TooBig, s: Some(5) });
        r.uncovered.push(store::Uncovered { p: "cache".into(), k: UKind::Tree, r: Reason::NotScanned, s: None });
        let rm = r.clone();
        std::fs::write(e.grant.join("BIG.dat"), "12345").unwrap();
        std::fs::create_dir_all(e.grant.join("cache").join("sub")).unwrap();
        std::fs::write(e.grant.join("cache").join("sub").join("x"), "x").unwrap();
        let d = diff_root(&rm, true);
        assert!(d.changes.is_empty(), "{:?}", d.changes);
        assert!(d.created_dirs.is_empty(), "{:?}", d.created_dirs);
        assert_eq!(d.not_covered_now, 2);
    }

    fn project_files(g: &Path) {
        std::fs::create_dir_all(g.join("src").join("deep")).unwrap();
        std::fs::write(g.join("README.md"), "# project\n").unwrap();
        std::fs::write(g.join("src").join("main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(g.join("src").join("deep").join("x.txt"), "x").unwrap();
    }

    fn assert_project(g: &Path) {
        assert_eq!(std::fs::read_to_string(g.join("README.md")).unwrap(), "# project\n");
        assert_eq!(std::fs::read_to_string(g.join("src").join("main.rs")).unwrap(), "fn main() {}\n");
        assert_eq!(std::fs::read_to_string(g.join("src").join("deep").join("x.txt")).unwrap(), "x");
    }

    #[test]
    fn undo_brings_back_a_granted_folder_the_agent_deleted() {
        let e = env("gone");
        project_files(&e.grant);
        before_start(&e.app, &e.sb).unwrap();
        let ck = latest(&e.sb);
        // The agent removes the whole granted folder, the folder itself included.
        std::fs::remove_dir_all(&e.grant).unwrap();
        let v = list_changes(&e.sb, &ck, false).unwrap();
        let root = v["roots"].as_array().unwrap().iter().find(|r| r["key"] == "folder-1").unwrap().clone();
        assert_eq!(root["gone"], true, "{root}");
        assert!(root["error"].is_null(), "{root}");
        assert_eq!(root["deleted"], 3, "every saved file shows as deleted: {root}");
        assert_eq!(v["summary"]["total"], 3, "so Undo is offered: {v}");
        // The diff of a deleted file works too.
        let d = file_diff(&e.sb, &ck, "folder-1", "README.md").ok().unwrap();
        assert_eq!(d["change"], "deleted");
        // Undo creates the folder again and puts every file back.
        let rep = undo_recorded(&e.app, &e.sb, &ck).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(rep.folders_recreated, vec!["Project".to_string()]);
        assert_project(&e.grant);
        assert_eq!(list_changes(&e.sb, &ck, true).unwrap()["summary"]["total"], 0);
        // Single-file restore also works when the folder is gone.
        std::fs::remove_dir_all(&e.grant).unwrap();
        let (action, msg) = restore_one(&e.app, &e.sb, &ck, "folder-1", "src/main.rs").ok().unwrap();
        assert_eq!(action, "restored");
        assert!(msg.contains("created again"), "{msg}");
        assert_eq!(std::fs::read_to_string(e.grant.join("src").join("main.rs")).unwrap(), "fn main() {}\n");
        // A file where the folder was is never replaced.
        std::fs::remove_dir_all(&e.grant).unwrap();
        std::fs::write(&e.grant, "not a folder").unwrap();
        let rep = undo_all(&e.app, &e.sb, &ck).unwrap();
        assert!(!rep.errors.is_empty());
        assert_eq!(std::fs::read_to_string(&e.grant).unwrap(), "not a folder");
        std::fs::remove_file(&e.grant).unwrap();
    }

    #[test]
    fn undo_brings_back_a_granted_folder_moved_into_the_workspace() {
        let e = env("moved");
        project_files(&e.grant);
        before_start(&e.app, &e.sb).unwrap();
        let ck = latest(&e.sb);
        // The agent moves the whole project into its own workspace.
        std::fs::rename(&e.grant, e.ws.join("loot")).unwrap();
        let rep = undo_recorded(&e.app, &e.sb, &ck).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_project(&e.grant);
        assert!(!e.ws.join("loot").exists(), "the moved copy was removed from the workspace (after it was saved)");
        // and that removal can be reversed too: the "before undo" checkpoint has it
        let bck = pick_checkpoint(&e.sb, rep.before_undo_checkpoint.as_deref()).ok().flatten().unwrap();
        let store = Store::new(&e.sb.dir);
        let bm = store.read_manifest(&bck.id).unwrap();
        let ws_root = bm.roots.iter().find(|r| r.key == "workspace").unwrap();
        assert!(ws_root.files.iter().any(|f| f.p == "loot/src/main.rs"), "{:?}", ws_root.files);
    }

    #[test]
    fn undoing_the_oldest_kept_before_undo_checkpoint_does_not_prune_it() {
        let e = env("pin");
        let f = e.grant.join("f.txt");
        std::fs::write(&f, "run").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        let ck = latest(&e.sb);
        // Three undos, each after a different edit: bu1 holds "v1", bu2 "v2", bu3 "v3".
        let mut bus = vec![];
        for v in ["v1", "v2", "v3"] {
            std::fs::write(&f, v).unwrap();
            let rep = undo_all(&e.app, &e.sb, &ck).unwrap();
            assert!(rep.errors.is_empty(), "{:?}", rep.errors);
            bus.push(rep.before_undo_checkpoint.unwrap());
        }
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "run");
        // Now get "v1" back: undo to bu1, the oldest kept "before undo" checkpoint.
        let bu1 = pick_checkpoint(&e.sb, Some(&bus[0])).ok().flatten().unwrap();
        let rep = undo_all(&e.app, &e.sb, &bu1).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "v1");
        // bu1 is still listed and readable; the next checkpoint may prune it.
        assert!(pick_checkpoint(&e.sb, Some(&bus[0])).is_ok());
        assert!(Store::new(&e.sb.dir).read_manifest(&bus[0]).is_ok());
    }

    #[test]
    fn a_failed_run_checkpoint_is_never_replaced_by_an_older_one() {
        let e = env("failed");
        std::fs::write(e.grant.join("a.txt"), "a").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        let good = latest(&e.sb);
        assert!(!good.failed);
        // The next start cannot save anything (here: a file blocks the store folder).
        let store = Store::new(&e.sb.dir);
        std::fs::rename(&store.dir, e.sb.dir.join("moved-away")).unwrap();
        std::fs::write(&store.dir, "blocks the folder").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        assert!(actions(&e.app).contains(&"changes.checkpoint:error".to_string()));
        let ck = latest(&e.sb);
        assert!(ck.failed && ck.id != good.id, "{ck:?}");
        assert!(ck.error.as_deref().unwrap_or("").contains("cannot create"), "{ck:?}");
        let err = usable(ck.clone()).err().unwrap();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert!(err.1.contains("cannot be shown or undone"), "{}", err.1);
        // The older checkpoint is still there when chosen explicitly.
        assert!(usable(pick_checkpoint(&e.sb, Some(&good.id)).ok().flatten().unwrap()).is_ok());
        // A later successful start replaces it as the latest; pruning still works.
        std::fs::remove_file(&store.dir).unwrap();
        std::fs::rename(e.sb.dir.join("moved-away"), &store.dir).unwrap();
        let stray = store.blob(&"0".repeat(64));
        std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
        std::fs::write(&stray, "no checkpoint refers to this").unwrap();
        before_start(&e.app, &e.sb).unwrap();
        let next = latest(&e.sb);
        assert!(!next.failed && next.id != good.id);
        let list = e.sb.meta.read().unwrap().ext.changes.checkpoints.clone();
        assert_eq!(list.iter().filter(|c| c.failed).count(), 1, "the failed run stays listed as history");
        assert!(store.read_manifest(&good.id).is_ok());
        assert!(!stray.exists(), "pruning was not stopped by the entry that has no manifest");
    }
}
