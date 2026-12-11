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
}

impl<'a> RootIndex<'a> {
    pub fn new(root: &'a RootManifest) -> Self {
        let mut ix = Self { files: HashMap::new(), dirs: HashSet::new(), uncovered: HashSet::new(), trees: HashSet::new() };
        for f in &root.files {
            ix.files.insert(paths::key(&f.p), f);
        }
        for d in &root.dirs {
            ix.dirs.insert(paths::key(d));
        }
        for u in &root.uncovered {
            if u.k == UKind::Tree {
                ix.trees.insert(paths::key(&u.p));
            } else {
                ix.uncovered.insert(paths::key(&u.p));
            }
        }
        ix
    }

    /// Whether `rel` was not looked at or not saved by the checkpoint, so nothing
    /// can be said about it (and it must never be deleted or overwritten).
    pub fn not_covered(&self, rel: &str) -> bool {
        let k = paths::key(rel);
        if self.uncovered.contains(&k) || self.trees.contains(&k) {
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
}

/// Breadth-first walk, bounded in entries and depth. Links are listed, never
/// followed. Two names that differ only in letter case (possible in
/// case-sensitive folders) keep the first one; the second is "unusual".
pub fn walk(root: &Path, o: &WalkOpts) -> Result<Walk> {
    paths::check_root(root)?;
    let mut w = Walk::default();
    let mut seen: HashSet<String> = HashSet::new();
    let mut count = 0usize;
    let mut queue: std::collections::VecDeque<(PathBuf, String, usize)> = std::collections::VecDeque::new();
    queue.push_back((root.to_path_buf(), String::new(), 0));
    while let Some((dir, rel, depth)) = queue.pop_front() {
        if count >= o.max_entries {
            w.uncovered.push(Uncovered { p: rel, k: UKind::Tree, r: Reason::NotScanned, s: None });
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
            if count >= o.max_entries {
                cut = true;
                break;
            }
            count += 1;
            let name_os = e.file_name();
            let join = |n: &str| if rel.is_empty() { n.to_string() } else { format!("{rel}/{n}") };
            let name = match name_os.to_str() {
                Some(n) if plain_name(n) => n.to_string(),
                _ => {
                    let shown = paths::display_name(&name_os.to_string_lossy());
                    w.uncovered.push(Uncovered { p: join(&shown), k: UKind::File, r: Reason::UnusualName, s: None });
                    continue;
                }
            };
            let r = join(&name);
            if !seen.insert(paths::key(&r)) {
                w.uncovered.push(Uncovered { p: paths::display_name(&r), k: UKind::File, r: Reason::UnusualName, s: None });
                continue;
            }
            if rel.is_empty() {
                if let Some((_, why)) = o.skip_top.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                    w.uncovered.push(Uncovered { p: r, k: UKind::Tree, r: *why, s: None });
                    continue;
                }
            }
            // symlink_metadata: never follows the entry if it is a link.
            let md = match std::fs::symlink_metadata(e.path()) {
                Ok(m) => m,
                Err(_) => {
                    w.uncovered.push(Uncovered { p: r, k: UKind::File, r: Reason::Unreadable, s: None });
                    continue;
                }
            };
            if paths::is_link(&md) {
                w.links.push(r);
            } else if md.is_dir() {
                if depth + 1 > o.max_depth {
                    w.uncovered.push(Uncovered { p: r, k: UKind::Tree, r: Reason::TooDeep, s: None });
                } else {
                    w.dirs.push(r.clone());
                    queue.push_back((e.path(), r, depth + 1));
                }
            } else {
                w.files.push(WalkFile { rel: r, size: md.len(), mtime: md.modified().map(to_ns).unwrap_or(0) });
            }
        }
        if cut && !rel.is_empty() {
            // This folder was only partly listed: what is in it is not known for sure.
            w.uncovered.push(Uncovered { p: rel, k: UKind::Tree, r: Reason::NotScanned, s: None });
        } else if cut {
            w.uncovered.push(Uncovered { p: String::new(), k: UKind::Tree, r: Reason::NotScanned, s: None });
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

/// Saves one folder. `priority` (lower-case relative paths) are saved first:
/// used before an undo, so the files about to be replaced or removed are kept.
/// Never fails as a whole once the folder could be listed; what could not be
/// saved is recorded in `uncovered` (and `error` if saving stopped).
pub fn checkpoint_root(store: &Store, spec: &RootSpec, lim: &Limits, priority: &HashSet<String>) -> (RootManifest, RootStats) {
    let mut rm = RootManifest { key: spec.key.clone(), label: spec.label.clone(), path: spec.path.clone(), files: vec![], dirs: vec![], uncovered: vec![], error: None };
    let mut st = RootStats::default();
    let w = match walk(&spec.path, &WalkOpts { skip_top: &spec.skip_top, max_entries: lim.max_scan, max_depth: paths::MAX_DEPTH }) {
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
    files.sort_by(|a, b| {
        let g = |f: &WalkFile| if priority.contains(&paths::key(&f.rel)) { 0 } else if in_bulky(&f.rel) { 2 } else { 1 };
        g(a).cmp(&g(b)).then(a.size.cmp(&b.size)).then_with(|| a.rel.cmp(&b.rel))
    });
    let mut stop: Option<String> = None;
    for f in files {
        let reason = if stop.is_some() {
            Some(Reason::SaveFailed)
        } else if rm.files.len() >= lim.max_files {
            Some(Reason::TooManyFiles)
        } else if st.bytes + f.size > lim.max_bytes {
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
        let (rm, st) = checkpoint_root(&store, &spec(&root), &lim, &HashSet::new());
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
        let (rm, _) = checkpoint_root(&store, &spec(&root), &lim, &["src/b.txt".to_string()].into_iter().collect());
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
        let w = walk(&base, &WalkOpts { skip_top: &[], max_entries: 6, max_depth: 10 }).unwrap();
        // 3 folders + 3 files seen; the rest is recorded as not scanned
        assert_eq!(w.files.len() + w.dirs.len(), 6);
        assert!(w.uncovered.iter().any(|u| u.k == UKind::Tree && u.r == Reason::NotScanned));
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
        let (rm, _) = checkpoint_root(&store, &spec(&base), &Limits::default(), &HashSet::new());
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
            let (rm, _) = checkpoint_root(&store, &spec(&root), &Limits::default(), &HashSet::new());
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
