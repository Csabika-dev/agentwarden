//! Checkpoint storage: walking a folder without following links, saving file
//! contents in a content-addressed store (`checkpoints/blobs/<2 hex>/<sha256>`,
//! shared by all checkpoints of a sandbox so unchanged files are stored once),
//! the per-checkpoint manifest (`checkpoints/<id>/manifest.json`) and pruning.
//!
//! What a checkpoint could not save is recorded precisely in the manifest
//! ("uncovered"), because the rest of the feature must never treat such a file
//! as created by the agent (Undo would delete it) or claim it can restore it.
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use super::paths::{self, plain_name};

/// Per folder: at most this many files and bytes are saved in one checkpoint.
pub const MAX_FILES_PER_FOLDER: usize = 20_000;
pub const MAX_BYTES_PER_FOLDER: u64 = 1 << 30;
/// Per folder: at most this many entries are looked at (protects the daemon
/// from a folder with millions of files); the rest is marked as not scanned.
pub const MAX_SCAN_ENTRIES: usize = 100_000;
/// Folders that hold re-downloadable or generated content. They are saved last,
/// so when a folder is over the limits your own files are covered first.
pub const BULKY_DIRS: &[&str] = &["node_modules", ".git", ".venv", "venv", "__pycache__", ".next", ".cache", "target", "dist", "build"];

/// Files that run later (`warden_core::runlater`) are saved even in a folder over the limits
/// above: at most this many more, each of at most [`LATER_FILE`] bytes.
pub const MAX_LATER_FILES: usize = 1000;
pub const LATER_FILE: u64 = 1 << 20;
/// Folders that hold files that run later: looked into before the others, so a large project
/// does not use up the scan first.
const LATER_DIRS: &[&str] = &[
    ".git", ".git/hooks", ".husky", ".vscode", ".cargo", ".github", ".github/workflows", ".claude", ".claude/skills", ".agents", ".agents/skills", ".codex", ".codex/skills",
    ".cursor", ".cursor/skills", ".gemini", ".gemini/skills",
];
/// Files that run later whose names are known beforehand, and git's hooks: looked up by name
/// where a folder has too many entries to be listed in full.
const LATER_FILES: &[&str] = &[
    ".git/config", ".vscode/tasks.json", ".vscode/mcp.json", ".npmrc", ".cargo/config.toml", ".cargo/config", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
    ".cursor/mcp.json", ".cursor/hooks.json", ".codex/config.toml", ".codex/hooks.json", ".gemini/settings.json", "package.json", "build.rs",
];
const LATER_HOOKS: &[&str] = &[
    "pre-commit", "prepare-commit-msg", "commit-msg", "post-commit", "pre-push", "pre-merge-commit", "post-merge", "post-checkout", "pre-rebase", "post-rewrite", "applypatch-msg", "pre-applypatch",
    "post-applypatch", "pre-auto-gc", "post-index-change", "fsmonitor-watchman", "reference-transaction",
];

/// Entries listed in those folders beyond [`MAX_SCAN_ENTRIES`].
const MAX_LATER_ENTRIES: usize = 2000;

fn is_later_dir(rel: &str) -> bool {
    LATER_DIRS.iter().any(|d| d.eq_ignore_ascii_case(rel))
}

pub struct Hasher(sha2::Sha256);

impl Hasher {
    pub fn new() -> Self {
        Self(sha2::Sha256::new())
    }
    pub fn update(&mut self, b: &[u8]) {
        self.0.update(b);
    }
    pub fn finish_hex(self) -> String {
        self.0.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub fn sha256_file(p: &Path) -> Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finish_hex())
}

pub fn to_ns(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_nanos().min(u64::MAX as u128) as u64).unwrap_or(0)
}

pub fn from_ns(ns: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(ns)
}

pub fn valid_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ------------------------------------------------------------------ manifest

/// Why something is not in a checkpoint. Shown to the user in plain words.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Over the per-folder file count limit.
    TooManyFiles,
    /// Over the per-folder size limit.
    TooBig,
    /// A symbolic link or junction: never followed.
    Link,
    /// The workspace's temporary folder.
    Temporary,
    /// Could not be read (in use, or access denied).
    Unreadable,
    /// The folder has more entries than AgentWarden scans.
    NotScanned,
    /// Nested deeper than AgentWarden follows.
    TooDeep,
    /// A name ordinary Windows programs cannot handle safely.
    UnusualName,
    /// Saving the copy failed (for example the disk is full).
    SaveFailed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UKind {
    File,
    Link,
    /// A whole folder whose contents were not looked at.
    Tree,
    /// A folder that was only partly listed: the entries recorded in it are
    /// known, anything else in it was not looked at. (Older checkpoints recorded
    /// such a folder as a whole `Tree`; the root of an older one as `Tree ""`.)
    Partial,
}

/// The folders that were only partly listed, and every entry that was listed,
/// so "was this path looked at?" can be answered for a partly listed folder.
#[derive(Debug, Default)]
pub struct PartLists {
    /// Lower-case relative paths of partly listed folders ("" = the root).
    pub folders: HashSet<String>,
    /// Lower-case relative paths of every entry that was listed.
    pub listed: HashSet<String>,
}

impl PartLists {
    pub fn from_walk(w: &Walk) -> Self {
        let mut p = Self::default();
        for u in &w.uncovered {
            if u.k == UKind::Partial {
                p.folders.insert(paths::key(&u.p));
            } else {
                p.listed.insert(paths::key(&u.p));
            }
        }
        if p.folders.is_empty() {
            return p;
        }
        p.listed.extend(w.files.iter().map(|f| paths::key(&f.rel)));
        p.listed.extend(w.dirs.iter().chain(&w.links).map(|x| paths::key(x)));
        p
    }

    /// Whether the lower-case path `k` lies in a partly listed folder below an
    /// entry that was not listed (so nothing is known about it).
    pub fn hides(&self, k: &str) -> bool {
        if self.folders.is_empty() {
            return false;
        }
        let mut anc_end: Option<usize> = None; // None = the root
        loop {
            let anc = anc_end.map(|e| &k[..e]).unwrap_or("");
            let start = anc_end.map(|e| e + 1).unwrap_or(0);
            if start > k.len() {
                return false;
            }
            let child_end = k[start..].find('/').map(|i| start + i).unwrap_or(k.len());
            if self.folders.contains(anc) && !self.listed.contains(&k[..child_end]) {
                return true;
            }
            if child_end >= k.len() {
                return false;
            }
            anc_end = Some(child_end);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Uncovered {
    /// Relative path with `/` (for unusual names: a readable rendering, never used to open anything).
    pub p: String,
    pub k: UKind,
    pub r: Reason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative path with `/`.
    pub p: String,
    /// Size in bytes.
    pub s: u64,
    /// Last-write time, nanoseconds since 1970.
    pub m: u64,
    /// SHA-256 of the content (hex): the name of the saved copy.
    pub h: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootManifest {
    /// "workspace" or "folder-<n>".
    pub key: String,
    pub label: String,
    pub path: PathBuf,
    pub files: Vec<FileEntry>,
    pub dirs: Vec<String>,
    pub uncovered: Vec<Uncovered>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub id: String,
    pub created: String,
    pub roots: Vec<RootManifest>,
}

/// Fast lookups over one root of a manifest. All keys are lower-case, because
/// Windows folders are case-insensitive: a file renamed only in letter case is
/// the same file, and must never look "created".
pub struct RootIndex<'a> {
    pub files: HashMap<String, &'a FileEntry>,
    pub dirs: HashSet<String>,
    pub uncovered: HashSet<String>,
    pub trees: HashSet<String>,
    pub part: PartLists,
}

impl<'a> RootIndex<'a> {
    pub fn new(root: &'a RootManifest) -> Self {
        let mut ix = Self { files: HashMap::new(), dirs: HashSet::new(), uncovered: HashSet::new(), trees: HashSet::new(), part: PartLists::default() };
        for f in &root.files {
            ix.files.insert(paths::key(&f.p), f);
        }
        for d in &root.dirs {
            ix.dirs.insert(paths::key(d));
        }
        for u in &root.uncovered {
            match u.k {
                UKind::Tree => {
                    ix.trees.insert(paths::key(&u.p));
                }
                UKind::Partial => {
                    ix.part.folders.insert(paths::key(&u.p));
                }
                _ => {
                    ix.uncovered.insert(paths::key(&u.p));
                }
            }
        }
        if !ix.part.folders.is_empty() {
            let listed: HashSet<String> = ix.files.keys().chain(&ix.dirs).chain(&ix.uncovered).chain(&ix.trees).cloned().collect();
            ix.part.listed = listed;
        }
        ix
    }

    /// Whether `rel` was not looked at or not saved by the checkpoint, so nothing
    /// can be said about it (and it must never be deleted or overwritten).
    pub fn not_covered(&self, rel: &str) -> bool {
        let k = paths::key(rel);
        if self.uncovered.contains(&k) || self.trees.contains(&k) || self.part.hides(&k) {
            return true;
        }
        if self.trees.is_empty() {
            return false;
        }
        let mut cur = k.as_str();
        while let Some(i) = cur.rfind('/') {
            cur = &cur[..i];
            if self.trees.contains(cur) {
                return true;
            }
        }
        false
    }
}

/// What an earlier checkpoint held (files and folders): the next walk of the
/// folder always looks at these, by name, however many other entries there are.
#[derive(Debug, Default, Clone)]
pub struct Known {
    /// Lower-case relative paths.
    keys: HashSet<String>,
    /// Lower-case relative folder path ("" = the root) -> the names directly in
    /// it, spelled as the checkpoint recorded them.
    children: HashMap<String, Vec<String>>,
}

impl Known {
    /// Every file and folder `root` saved or listed.
    pub fn of(root: &RootManifest) -> Self {
        let mut k = Self::default();
        for p in root.files.iter().map(|f| f.p.as_str()).chain(root.dirs.iter().map(String::as_str)) {
            k.add(p);
        }
        k
    }

    fn add(&mut self, rel: &str) {
        if rel.is_empty() || !self.keys.insert(paths::key(rel)) {
            return;
        }
        let (parent, name) = match rel.rfind('/') {
            Some(i) => (&rel[..i], &rel[i + 1..]),
            None => ("", rel),
        };
        self.children.entry(paths::key(parent)).or_default().push(name.to_string());
    }

    /// Also looks up the files that run later, by their names (see [`WalkOpts::known`]).
    /// Not for [`Known::contains`] of what an earlier checkpoint held.
    pub fn with_later(mut self) -> Self {
        for d in LATER_DIRS {
            self.add(d);
        }
        for f in LATER_FILES {
            self.add(f);
        }
        for h in LATER_HOOKS {
            self.add(&format!(".git/hooks/{h}"));
            self.add(&format!(".husky/{h}"));
        }
        self
    }

    pub fn contains(&self, k: &str) -> bool {
        self.keys.contains(k)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn children_of(&self, k: &str) -> &[String] {
        self.children.get(k).map(Vec::as_slice).unwrap_or(&[])
    }
}

// ------------------------------------------------------------------ walking

#[derive(Debug, Clone)]
pub struct WalkFile {
    pub rel: String,
    pub size: u64,
    pub mtime: u64,
}

/// What is in a folder right now, without following links.
#[derive(Debug, Default)]
pub struct Walk {
    pub files: Vec<WalkFile>,
    pub dirs: Vec<String>,
    pub links: Vec<String>,
    /// Entries that were not looked at or cannot be named safely.
    pub uncovered: Vec<Uncovered>,
}

pub struct WalkOpts<'a> {
    /// Top-level names skipped (and recorded as `reason`), e.g. the workspace's `tmp`.
    pub skip_top: &'a [(&'a str, Reason)],
    pub max_entries: usize,
    pub max_depth: usize,
    /// What the previous checkpoint held. These entries are always looked at,
    /// even past `max_entries`, and never count against it: when a folder's
    /// listing is cut, each of them that was not listed yet is looked up by
    /// name. So a flood of new entries (for example 1,000,000 empty files made
    /// by the agent, whatever their names) cannot push the files that were
    /// covered before out of the next checkpoint. The cost is one lookup per
    /// known entry, not one per new entry.
    pub known: Option<&'a Known>,
}

type Queue = std::collections::VecDeque<(PathBuf, String, usize)>;

fn join_rel(rel: &str, name: &str) -> String {
    if rel.is_empty() {
        name.to_string()
    } else {
        format!("{rel}/{name}")
    }
}

/// Records one entry of `rel` (whose plain name is `name`, relative path `r`)
/// as a file, a folder (queued), a link or something left out. `by_name`: it
/// was looked up by name rather than listed, so it may not exist (then nothing
/// is recorded).
#[allow(clippy::too_many_arguments)]
fn admit(w: &mut Walk, queue: &mut Queue, o: &WalkOpts, path: PathBuf, name: &str, r: String, top: bool, depth: usize, by_name: bool) {
    if top {
        if let Some((_, why)) = o.skip_top.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            w.uncovered.push(Uncovered { p: r, k: UKind::Tree, r: *why, s: None });
            return;
        }
    }
    // symlink_metadata: never follows the entry if it is a link.
    let md = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if by_name && e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            w.uncovered.push(Uncovered { p: r, k: UKind::File, r: Reason::Unreadable, s: None });
            return;
        }
    };
    if paths::is_link(&md) {
        w.links.push(r);
    } else if md.is_dir() {
        if depth + 1 > o.max_depth {
            w.uncovered.push(Uncovered { p: r, k: UKind::Tree, r: Reason::TooDeep, s: None });
        } else {
            w.dirs.push(r.clone());
            if is_later_dir(&r) {
                queue.push_front((path, r, depth + 1));
            } else {
                queue.push_back((path, r, depth + 1));
            }
        }
    } else {
        w.files.push(WalkFile { rel: r, size: md.len(), mtime: md.modified().map(to_ns).unwrap_or(0) });
    }
}

/// Looks up, by name, every entry of the folder `rel` that the previous
/// checkpoint held and that was not listed yet (the folder's listing was cut,
/// or skipped because the budget is used up). Same checks as a listed entry.
#[allow(clippy::too_many_arguments)]
fn admit_known(w: &mut Walk, queue: &mut Queue, seen: &mut HashSet<String>, o: &WalkOpts, known: &Known, dir: &Path, rel: &str, depth: usize) {
    for name in known.children_of(&paths::key(rel)) {
        if !plain_name(name) {
            continue;
        }
        let r = join_rel(rel, name);
        if !seen.insert(paths::key(&r)) {
            continue; // already listed
        }
        admit(w, queue, o, dir.join(name), name, r, rel.is_empty(), depth, true);
    }
}

/// Breadth-first walk, bounded in entries and depth. Links are listed, never
/// followed. Two names that differ only in letter case (possible in
/// case-sensitive folders) keep the first one; the second is "unusual".
/// A folder that could only be partly listed is recorded as `Partial`.
pub fn walk(root: &Path, o: &WalkOpts) -> Result<Walk> {
    paths::check_root(root)?;
    let mut w = Walk::default();
    let mut seen: HashSet<String> = HashSet::new();
    let known = o.known.filter(|k| !k.is_empty());
    let is_known = |k: &str| known.is_some_and(|s| s.contains(k));
    // Entries admitted that were not known (known ones never count).
    let mut count = 0usize;
    let mut queue: Queue = Queue::new();
    queue.push_back((root.to_path_buf(), String::new(), 0));
    // Folders that hold files that run later may list some more once the budget is used up.
    let mut extra = MAX_LATER_ENTRIES;
    while let Some((dir, rel, depth)) = queue.pop_front() {
        let later = is_later_dir(&rel);
        if count >= o.max_entries && !(later && extra > 0) {
            match known {
                // The budget is used up: of a folder the previous checkpoint
                // held, only what it held is looked up (by name).
                Some(k) if !rel.is_empty() && k.contains(&paths::key(&rel)) => {
                    admit_known(&mut w, &mut queue, &mut seen, o, k, &dir, &rel, depth);
                    w.uncovered.push(Uncovered { p: rel, k: UKind::Partial, r: Reason::NotScanned, s: None });
                }
                _ => w.uncovered.push(Uncovered { p: rel, k: UKind::Tree, r: Reason::NotScanned, s: None }),
            }
            continue;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) if rel.is_empty() => return Err(e).with_context(|| format!("cannot list {}", dir.display())),
            Err(_) => {
                w.uncovered.push(Uncovered { p: rel, k: UKind::Tree, r: Reason::Unreadable, s: None });
                continue;
            }
        };
        let mut cut = false;
        for e in rd {
            let Ok(e) = e else {
                cut = true;
                continue;
            };
            let name_os = e.file_name();
            let plain = name_os.to_str().filter(|n| plain_name(n));
            let r = plain.map(|n| join_rel(&rel, n));
            // Entries the previous checkpoint held are always admitted; others
            // only while the budget lasts. Known entries not listed yet when
            // the budget runs out are looked up by name below.
            if !r.as_deref().is_some_and(|r| is_known(&paths::key(r))) {
                if count < o.max_entries {
                    count += 1;
                } else if later && extra > 0 {
                    extra -= 1;
                } else {
                    cut = true;
                    break;
                }
            }
            let Some(r) = r else {
                let shown = paths::display_name(&name_os.to_string_lossy());
                w.uncovered.push(Uncovered { p: join_rel(&rel, &shown), k: UKind::File, r: Reason::UnusualName, s: None });
                continue;
            };
            if !seen.insert(paths::key(&r)) {
                w.uncovered.push(Uncovered { p: paths::display_name(&r), k: UKind::File, r: Reason::UnusualName, s: None });
                continue;
            }
            admit(&mut w, &mut queue, o, e.path(), plain.unwrap_or_default(), r, rel.is_empty(), depth, false);
        }
        if cut {
            if let Some(k) = known {
                admit_known(&mut w, &mut queue, &mut seen, o, k, &dir, &rel, depth);
            }
            // This folder was only partly listed: what was listed is known, the
            // rest of it was not looked at. (Never the whole root: the files that
            // were listed and saved stay restorable.)
            w.uncovered.push(Uncovered { p: rel, k: UKind::Partial, r: Reason::NotScanned, s: None });
        }
    }
    Ok(w)
}

// ------------------------------------------------------------------ blob store

pub struct Store {
    /// `<sandbox dir>/checkpoints`
    pub dir: PathBuf,
}

impl Store {
    pub fn new(sandbox_dir: &Path) -> Self {
        Self { dir: sandbox_dir.join("checkpoints") }
    }
    pub fn blob(&self, sha: &str) -> PathBuf {
        self.dir.join("blobs").join(&sha[..2]).join(sha)
    }
    pub fn manifest_path(&self, id: &str) -> PathBuf {
        self.dir.join(id).join("manifest.json")
    }

    /// Saves a file's content. Hashes it first and copies only if that content
    /// is not stored yet. The copy is hashed again while it is written, so the
    /// returned hash always describes the stored bytes, even if the file changed
    /// in between. Errors: `Ok(Err(..))` = the source could not be read (skip
    /// this file); `Err(..)` = the store could not be written (stop).
    /// On success: (sha256, size, whether a new copy was written).
    pub fn put(&self, src: &Path) -> Result<std::result::Result<(String, u64, bool), String>> {
        let first = match sha256_file(src) {
            Ok(h) => h,
            Err(e) => return Ok(Err(e.to_string())),
        };
        let dst = self.blob(&first);
        if dst.is_file() {
            let size = std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
            return Ok(Ok((first, size, false)));
        }
        let parent = dst.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&parent).with_context(|| format!("cannot create {}", parent.display()))?;
        let tmp = parent.join(format!(".{}.tmp", warden_core::short_id()));
        let mut input = match std::fs::File::open(src) {
            Ok(f) => f,
            Err(e) => return Ok(Err(e.to_string())),
        };
        let mut out = std::fs::File::create(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
        let mut h = Hasher::new();
        let mut size = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = match input.read(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    drop(out);
                    let _ = std::fs::remove_file(&tmp);
                    return Ok(Err(e.to_string()));
                }
            };
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            if let Err(e) = out.write_all(&buf[..n]) {
                drop(out);
                let _ = std::fs::remove_file(&tmp);
                return Err(anyhow::Error::new(e).context("cannot save the checkpoint copy (is the disk full?)"));
            }
            size += n as u64;
        }
        drop(out);
        let sha = h.finish_hex();
        let dst = self.blob(&sha);
        let mut new = false;
        if dst.is_file() {
            let _ = std::fs::remove_file(&tmp);
        } else {
            new = true;
            std::fs::create_dir_all(dst.parent().unwrap())?;
            if let Err(e) = std::fs::rename(&tmp, &dst) {
                let _ = std::fs::remove_file(&tmp);
                if !dst.is_file() {
                    return Err(anyhow::Error::new(e).context("cannot save the checkpoint copy"));
                }
            }
        }
        Ok(Ok((sha, size, new)))
    }

    pub fn write_manifest(&self, m: &Manifest) -> Result<()> {
        let dir = self.dir.join(&m.id);
        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join("manifest.json.tmp");
        let f = std::fs::File::create(&tmp)?;
        let mut w = std::io::BufWriter::new(f);
        serde_json::to_writer(&mut w, m)?;
        w.flush()?;
        drop(w);
        std::fs::rename(&tmp, self.manifest_path(&m.id))?;
        Ok(())
    }

    pub fn read_manifest(&self, id: &str) -> Result<Manifest> {
        let f = std::fs::File::open(self.manifest_path(id)).with_context(|| format!("the checkpoint {id} is missing"))?;
        let m: Manifest = serde_json::from_reader(std::io::BufReader::new(f)).with_context(|| format!("the checkpoint {id} is damaged"))?;
        if m.id != id {
            bail!("the checkpoint {id} is damaged");
        }
        Ok(m)
    }

    /// Deletes the checkpoints not in `keep`, then every stored copy no remaining
    /// checkpoint refers to. Returns (checkpoints removed, bytes freed).
    pub fn prune(&self, keep: &[String]) -> (usize, u64) {
        let mut removed = 0;
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name == "blobs" || keep.contains(&name) {
                    continue;
                }
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) && std::fs::remove_dir_all(e.path()).is_ok() {
                    removed += 1;
                }
            }
        }
        let mut live: HashSet<String> = HashSet::new();
        for id in keep {
            match self.read_manifest(id) {
                Ok(m) => live.extend(m.roots.iter().flat_map(|r| r.files.iter().map(|f| f.h.clone()))),
                // Unreadable manifest: keep every copy rather than risk deleting needed ones.
                Err(_) => return (removed, 0),
            }
        }
        let mut freed = 0;
        if let Ok(rd) = std::fs::read_dir(self.dir.join("blobs")) {
            for sub in rd.flatten() {
                let Ok(files) = std::fs::read_dir(sub.path()) else { continue };
                for f in files.flatten() {
                    let n = f.file_name().to_string_lossy().to_string();
                    if !live.contains(&n) {
                        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                        if std::fs::remove_file(f.path()).is_ok() && valid_sha(&n) {
                            freed += len;
                        }
                    }
                }
                let _ = std::fs::remove_dir(sub.path()); // only if empty
            }
        }
        (removed, freed)
    }
}

// ------------------------------------------------------------------ checkpoint

pub struct RootSpec {
    pub key: String,
    pub label: String,
    pub path: PathBuf,
    pub skip_top: Vec<(&'static str, Reason)>,
}

pub struct Limits {
    pub max_files: usize,
    pub max_bytes: u64,
    pub max_scan: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_files: MAX_FILES_PER_FOLDER, max_bytes: MAX_BYTES_PER_FOLDER, max_scan: MAX_SCAN_ENTRIES }
    }
}

/// Totals of one root, also kept in sandbox.json.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootStats {
    pub files: u64,
    pub bytes: u64,
    pub stored_bytes: u64,
    pub uncovered: u64,
    pub uncovered_bytes: u64,
}

fn in_bulky(rel: &str) -> bool {
    rel.split('/').rev().skip(1).any(|c| BULKY_DIRS.iter().any(|b| b.eq_ignore_ascii_case(c)))
}

/// Whether a small file runs later, and if so whether Guard mode asks about such files.
fn runs_later(f: &WalkFile) -> Option<bool> {
    (f.size <= LATER_FILE).then(|| warden_core::runlater::by_path(&f.rel)).flatten().map(|h| h.entry.asks)
}

/// Saves one folder. `priority` (lower-case relative paths) are saved first:
/// used before an undo, so the files about to be replaced or removed are kept.
/// Next come files in `known` (what the previous checkpoint held): first those
/// outside bulky folders, then those inside them (such as `.git`). Only then
/// come new files: outside bulky folders, then inside them, each group from
/// small to large. So new files, however many and however small, cannot push
/// files that were covered before out of the checkpoint (only a file that grew
/// past the size limit can drop out). Of the new files, small ones that run later
/// (git hooks, `package.json`, …) come first, the ones Guard mode asks about before the
/// everyday ones; they and the covered ones of that kind are saved also past the limits,
/// up to [`MAX_LATER_FILES`], so putting them back does not depend on the project's size.
/// Never fails as a whole once the folder could be listed; what could not be
/// saved is recorded in `uncovered` (and `error` if saving stopped).
pub fn checkpoint_root(store: &Store, spec: &RootSpec, lim: &Limits, priority: &HashSet<String>, known: &Known) -> (RootManifest, RootStats) {
    let mut rm = RootManifest { key: spec.key.clone(), label: spec.label.clone(), path: spec.path.clone(), files: vec![], dirs: vec![], uncovered: vec![], error: None };
    let mut st = RootStats::default();
    let w = match walk(&spec.path, &WalkOpts { skip_top: &spec.skip_top, max_entries: lim.max_scan, max_depth: paths::MAX_DEPTH, known: Some(&known.clone().with_later()) }) {
        Ok(w) => w,
        Err(e) => {
            rm.error = Some(format!("{e:#}"));
            rm.uncovered.push(Uncovered { p: String::new(), k: UKind::Tree, r: Reason::Unreadable, s: None });
            st.uncovered = 1;
            return (rm, st);
        }
    };
    rm.dirs = w.dirs;
    rm.uncovered = w.uncovered;
    rm.uncovered.extend(w.links.into_iter().map(|p| Uncovered { p, k: UKind::Link, r: Reason::Link, s: None }));
    let mut files = w.files;
    files.sort_by_cached_key(|f| {
        let k = paths::key(&f.rel);
        let group = if priority.contains(&k) {
            0
        } else {
            match (known.contains(&k), in_bulky(&f.rel)) {
                (true, false) => 1,
                (true, true) => 2,
                (false, bulky) => match runs_later(f) {
                    Some(true) => 3,
                    Some(false) => 4,
                    None => 5 + u8::from(bulky),
                },
            }
        };
        (group, f.size, f.rel.clone())
    });
    let mut stop: Option<String> = None;
    let mut extra = 0usize;
    // What counts against the limits: not what is saved past them, or that would push out
    // files that were covered before.
    let (mut count, mut bytes) = (0usize, 0u64);
    for f in files {
        let full = count >= lim.max_files || bytes + f.size > lim.max_bytes;
        let anyway = full && stop.is_none() && extra < MAX_LATER_FILES && runs_later(&f).is_some();
        extra += usize::from(anyway);
        let reason = if stop.is_some() {
            Some(Reason::SaveFailed)
        } else if anyway {
            None
        } else if count >= lim.max_files {
            Some(Reason::TooManyFiles)
        } else if bytes + f.size > lim.max_bytes {
            Some(Reason::TooBig)
        } else {
            None
        };
        if let Some(r) = reason {
            rm.uncovered.push(Uncovered { p: f.rel, k: UKind::File, r, s: Some(f.size) });
            continue;
        }
        let src = spec.path.join(&f.rel);
        match store.put(&src) {
            Ok(Ok((sha, size, new))) => {
                if new {
                    st.stored_bytes += size;
                }
                st.bytes += size;
                if !anyway {
                    count += 1;
                    bytes += size;
                }
                rm.files.push(FileEntry { p: f.rel, s: size, m: f.mtime, h: sha });
            }
            Ok(Err(_)) => rm.uncovered.push(Uncovered { p: f.rel, k: UKind::File, r: Reason::Unreadable, s: Some(f.size) }),
            Err(e) => {
                stop = Some(format!("{e:#}"));
                rm.uncovered.push(Uncovered { p: f.rel, k: UKind::File, r: Reason::SaveFailed, s: Some(f.size) });
            }
        }
    }
    rm.error = stop;
    st.files = rm.files.len() as u64;
    st.uncovered = rm.uncovered.len() as u64;
    st.uncovered_bytes = rm.uncovered.iter().filter_map(|u| u.s).sum();
    (rm, st)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("aw-chg-store-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn spec(path: &Path) -> RootSpec {
        RootSpec { key: "workspace".into(), label: "Workspace".into(), path: path.to_path_buf(), skip_top: vec![("tmp", Reason::Temporary)] }
    }

    #[test]
    fn checkpoint_saves_files_once_and_records_what_is_left_out() {
        let base = tmp("cp");
        let root = base.join("root");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        std::fs::write(root.join("src/a.txt"), b"hello").unwrap();
        std::fs::write(root.join("src/b.txt"), b"hello").unwrap(); // same content: one copy
        std::fs::write(root.join("big.bin"), vec![7u8; 5000]).unwrap();
        std::fs::write(root.join("tmp/x"), b"t").unwrap();
        std::fs::write(root.join("node_modules/pkg/index.js"), b"module").unwrap();
        let store = Store::new(&base.join("sb"));
        let lim = Limits { max_files: 3, max_bytes: 1000, max_scan: 1000 };
        let (rm, st) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &Known::default());
        let saved: Vec<&str> = rm.files.iter().map(|f| f.p.as_str()).collect();
        // the bulky folder comes after your own files; big.bin is over the size limit
        assert_eq!(saved, vec!["src/a.txt", "src/b.txt", "node_modules/pkg/index.js"]);
        assert_eq!(st.files, 3);
        let why = |p: &str| rm.uncovered.iter().find(|u| u.p == p).map(|u| u.r);
        assert_eq!(why("big.bin"), Some(Reason::TooBig));
        assert_eq!(why("tmp"), Some(Reason::Temporary));
        assert_eq!(rm.files[0].h, rm.files[1].h);
        let blobs: usize = std::fs::read_dir(store.dir.join("blobs")).unwrap().flatten().map(|d| std::fs::read_dir(d.path()).unwrap().count()).sum();
        assert_eq!(blobs, 2);
        assert_eq!(std::fs::read(store.blob(&rm.files[0].h)).unwrap(), b"hello");
        // the index treats everything below tmp as not covered, case-insensitively
        let ix = RootIndex::new(&rm);
        assert!(ix.not_covered("TMP/new.txt") && ix.not_covered("Big.bin"));
        assert!(!ix.not_covered("src/new.txt"));
        assert!(ix.files.contains_key("src/a.txt") && ix.dirs.contains("node_modules/pkg"));
        // the file limit counts too
        let lim = Limits { max_files: 1, max_bytes: 1 << 20, max_scan: 1000 };
        let (rm, _) = checkpoint_root(&store, &spec(&root), &lim, &["src/b.txt".to_string()].into_iter().collect(), &Known::default());
        assert_eq!(rm.files.len(), 1);
        assert_eq!(rm.files[0].p, "src/b.txt", "priority files are saved first");
        assert!(rm.uncovered.iter().any(|u| u.p == "src/a.txt" && u.r == Reason::TooManyFiles));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_limit_marks_the_rest_as_not_scanned() {
        let base = tmp("scan");
        for d in ["a", "b", "c"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
            for i in 0..5 {
                std::fs::write(base.join(d).join(format!("{i}.txt")), b"x").unwrap();
            }
        }
        let w = walk(&base, &WalkOpts { skip_top: &[], max_entries: 6, max_depth: 10, known: None }).unwrap();
        // 3 folders + 3 files seen; the rest is recorded as not scanned
        assert_eq!(w.files.len() + w.dirs.len(), 6);
        assert!(w.uncovered.iter().any(|u| u.k == UKind::Tree && u.r == Reason::NotScanned));
        // The partly listed folder (the first one listed: the order is the file system's, on
        // Linux not by name): its listed files stay known, the rest is hidden.
        let partial = w.uncovered.iter().find(|u| u.k == UKind::Partial).map(|u| u.p.clone());
        let partial = partial.filter(|p| ["a", "b", "c"].contains(&p.as_str())).unwrap_or_else(|| panic!("{:?}", w.uncovered));
        let part = PartLists::from_walk(&w);
        let listed = w.files.iter().map(|f| paths::key(&f.rel)).next().unwrap();
        assert!(listed.starts_with(&format!("{partial}/")), "{listed}");
        assert!(!part.hides(&listed));
        for i in 0..5 {
            let f = format!("{partial}/{i}.txt");
            assert!(part.hides(&f) != w.files.iter().any(|x| x.rel == f), "{f}: listed or hidden, never both");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_flood_of_new_files_cannot_push_covered_files_out() {
        // The agent fills the folder with junk that sorts before the user's
        // files ("0000..." before "src"), far past the scan and file limits
        // (here 10 times the scan limit), at the top and inside known folders.
        let base = tmp("flood");
        let root = base.join("root");
        std::fs::create_dir_all(root.join("src").join("deep")).unwrap();
        std::fs::write(root.join("src").join("main.rs"), b"fn main() {}").unwrap();
        std::fs::write(root.join("src").join("deep").join("x.txt"), b"x").unwrap();
        std::fs::write(root.join("zz-notes.txt"), b"notes").unwrap();
        let store = Store::new(&base.join("sb"));
        let lim = Limits { max_files: 10, max_bytes: 1 << 20, max_scan: 20 };
        let (first, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &Known::default());
        assert_eq!(first.files.len(), 3);
        let known = Known::of(&first);
        for i in 0..200 {
            std::fs::write(root.join(format!("{i:04}.junk")), b"").unwrap();
        }
        for i in 0..30 {
            std::fs::write(root.join("src").join(format!("{i:04}.junk")), b"").unwrap();
            std::fs::create_dir_all(root.join(format!("{i:04}-dir"))).unwrap();
        }
        // Without the previous checkpoint the root listing is cut before "src".
        let (blind, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &Known::default());
        assert!(!blind.files.iter().any(|f| f.p == "src/main.rs"));
        let ix = RootIndex::new(&blind);
        assert!(ix.not_covered("src/main.rs"), "nothing is claimed about what was not listed");
        // ...but the root is only partly uncovered: the junk it listed and saved stays covered
        assert!(!ix.not_covered(&blind.files[0].p), "{:?}", blind.files);
        // With it, the files covered before are always looked at (by name, once
        // the listing is cut) and saved first, however much junk there is.
        let (next, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &known);
        let saved: Vec<&str> = next.files.iter().map(|f| f.p.as_str()).collect();
        for p in ["src/main.rs", "src/deep/x.txt", "zz-notes.txt"] {
            assert!(saved.contains(&p), "{p} missing from {saved:?}");
        }
        let ix = RootIndex::new(&next);
        assert!(!ix.not_covered("src/main.rs") && !ix.not_covered("zz-notes.txt") && !ix.not_covered("src/deep/x.txt"));
        assert!(ix.not_covered("0199.junk") && ix.not_covered("src/0029.junk"), "junk past the limits is not covered");
        // A known file that is gone is simply not there; nothing breaks.
        std::fs::remove_file(root.join("zz-notes.txt")).unwrap();
        let (again, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &known);
        assert!(!again.files.iter().any(|f| f.p == "zz-notes.txt"));
        assert!(again.files.iter().any(|f| f.p == "src/deep/x.txt"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn covered_files_in_bulky_folders_come_before_new_files() {
        let base = tmp("bulky");
        let root = base.join("root");
        std::fs::create_dir_all(root.join(".git").join("refs")).unwrap();
        std::fs::write(root.join(".git").join("HEAD"), b"ref: refs/heads/main").unwrap();
        std::fs::write(root.join(".git").join("refs").join("main"), b"abc").unwrap();
        std::fs::write(root.join("lib.rs"), b"pub fn f() {}").unwrap();
        let store = Store::new(&base.join("sb"));
        let lim = Limits { max_files: 5, max_bytes: 1 << 20, max_scan: 1000 };
        let (first, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &Known::default());
        assert_eq!(first.files.len(), 3);
        let known = Known::of(&first);
        // 20 new empty files outside the bulky folder, more than the file limit.
        for i in 0..20 {
            std::fs::write(root.join(format!("new{i:02}.txt")), b"").unwrap();
        }
        let (next, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &known);
        let saved: Vec<&str> = next.files.iter().map(|f| f.p.as_str()).collect();
        assert_eq!(&saved[..3], &["lib.rs", ".git/refs/main", ".git/HEAD"], "{saved:?}");
        assert_eq!(saved.len(), 5);
        assert!(next.uncovered.iter().any(|u| u.p == "new19.txt" && u.r == Reason::TooManyFiles));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_file_kept_past_the_limits_pushes_out_none_that_was_covered() {
        let base = tmp("later-room");
        let root = base.join("root");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        for (f, n) in [("b.txt", 550), ("package.json", 560), (".git/HEAD", 30)] {
            std::fs::write(root.join(f), vec![b'x'; n]).unwrap();
        }
        let known = Known { keys: ["b.txt", "package.json", ".git/head"].map(String::from).into(), children: HashMap::new() };
        let lim = Limits { max_files: 100, max_bytes: 1000, max_scan: 1000 };
        let (m, _) = checkpoint_root(&Store::new(&base.join("sb")), &spec(&root), &lim, &HashSet::new(), &known);
        let mut saved: Vec<&str> = m.files.iter().map(|f| f.p.as_str()).collect();
        saved.sort_unstable();
        assert_eq!(saved, [".git/HEAD", "b.txt", "package.json"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn files_that_run_later_are_kept_past_the_limits() {
        let base = tmp("later");
        let root = base.join("root");
        for d in [".git/hooks", ".git/objects/aa", ".github/workflows", ".husky"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [".git/config", ".git/hooks/pre-commit", ".git/objects/aa/1", ".github/workflows/ci.yml", ".husky/pre-push", "package.json", ".npmrc", "zz.txt"] {
            std::fs::write(root.join(f), f).unwrap();
        }
        std::fs::write(root.join("build.rs"), vec![b' '; LATER_FILE as usize + 1]).unwrap();
        // A flood of small everyday files, more than are scanned and more than are saved.
        for d in ["", "aa"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            for i in 0..60 {
                std::fs::write(root.join(d).join(format!("a{i:03}.txt")), b"").unwrap();
            }
        }
        let store = Store::new(&base.join("sb"));
        for max_scan in [1000, 40, 3] {
            let lim = Limits { max_files: 2, max_bytes: 1 << 30, max_scan };
            let (m, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &Known::default());
            let saved: HashSet<&str> = m.files.iter().map(|f| f.p.as_str()).collect();
            for f in [".git/config", ".git/hooks/pre-commit", ".husky/pre-push", "package.json", ".npmrc", ".github/workflows/ci.yml"] {
                assert!(saved.contains(f), "scan {max_scan}: {f} in {saved:?}");
            }
            assert!(!saved.contains("build.rs"), "too big to be kept past the limits");
            assert!(m.files.len() <= 8, "{saved:?}");
        }
        // They come after what an earlier checkpoint held, and push nothing of it out.
        let lim = Limits { max_files: 2, max_bytes: 1 << 30, max_scan: 1000 };
        let known = Known { keys: ["zz.txt".to_string(), "aa/a001.txt".to_string()].into(), children: HashMap::from([(String::new(), vec!["zz.txt".to_string()])]) };
        let (m, _) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new(), &known);
        let saved: Vec<&str> = m.files.iter().map(|f| f.p.as_str()).collect();
        assert_eq!(&saved[..2], ["aa/a001.txt", "zz.txt"], "{saved:?}");
        assert!(saved.contains(&".git/hooks/pre-commit"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn links_are_listed_not_followed() {
        let base = tmp("links");
        let outside = tmp("links-outside");
        std::fs::write(outside.join("secret.txt"), b"s").unwrap();
        let st = std::process::Command::new("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(base.join("j")).arg(&outside).output().unwrap();
        assert!(st.status.success());
        let store = Store::new(&tmp("links-sb"));
        let (rm, _) = checkpoint_root(&store, &spec(&base), &Limits::default(), &HashSet::new(), &Known::default());
        assert!(rm.files.is_empty());
        assert!(rm.uncovered.iter().any(|u| u.p == "j" && u.r == Reason::Link));
        let _ = std::fs::remove_dir(base.join("j"));
        for d in ["links", "links-outside", "links-sb"] {
            let _ = std::fs::remove_dir_all(tmp(d));
        }
    }

    #[test]
    fn prune_keeps_only_referenced_copies() {
        let base = tmp("prune");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("f.txt"), b"one").unwrap();
        let store = Store::new(&base.join("sb"));
        let mk = |id: &str| {
            let (rm, _) = checkpoint_root(&store, &spec(&root), &Limits::default(), &HashSet::new(), &Known::default());
            store.write_manifest(&Manifest { version: 1, id: id.into(), created: String::new(), roots: vec![rm] }).unwrap();
        };
        mk("c1");
        std::fs::write(root.join("f.txt"), b"two").unwrap();
        mk("c2");
        let (removed, freed) = store.prune(&["c2".to_string()]);
        assert_eq!((removed, freed), (1, 3));
        assert!(store.read_manifest("c1").is_err());
        let m = store.read_manifest("c2").unwrap();
        assert_eq!(std::fs::read(store.blob(&m.roots[0].files[0].h)).unwrap(), b"two");
        let _ = std::fs::remove_dir_all(&base);
    }
}
