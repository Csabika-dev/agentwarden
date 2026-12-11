//! Path safety for the changes feature. Everything here deals with names chosen
//! by the agent (files it created) or sent by a client, and the daemon acts on
//! them as the user, so:
//! - relative paths are checked component by component (no `..`, no drive or
//!   stream syntax, no device names, nothing Windows would silently rewrite);
//! - no symlink, junction or other name-surrogate reparse point is ever followed:
//!   every existing component below the root is checked before use;
//! - replacing a file writes a temporary file next to it and renames it over the
//!   old one, so a hard link the agent made is broken instead of written through.
use std::fs::Metadata;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

/// Longest relative path accepted (bytes) and deepest nesting.
pub const MAX_REL_LEN: usize = 4096;
pub const MAX_DEPTH: usize = 128;

const RESERVED: &[&str] = &["con", "prn", "aux", "nul", "conin$", "conout$", "clock$"];

/// Whether `name` is a plain Windows file name that every Win32 API handles the
/// same way (so the name we check is the name that gets opened).
pub fn plain_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || name == "." || name == ".." {
        return false;
    }
    if name.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}' || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')) {
        return false;
    }
    // Win32 strips trailing dots and spaces, so "a." would open "a".
    if name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    // Device names are reserved with any extension ("nul.txt" is the NUL device on older Windows).
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_lowercase();
    if RESERVED.contains(&stem.as_str()) {
        return false;
    }
    let digit_dev = |p: &str| {
        stem.strip_prefix(p).is_some_and(|d| {
            let mut cs = d.chars();
            matches!((cs.next(), cs.next()), (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None))
        })
    };
    !(digit_dev("com") || digit_dev("lpt"))
}

/// Normalises a relative path from a client or a manifest to `a/b/c`, or refuses it.
pub fn parse_rel(s: &str) -> Result<String> {
    if s.is_empty() || s.len() > MAX_REL_LEN {
        bail!("invalid path");
    }
    let parts: Vec<&str> = s.split(['/', '\\']).collect();
    if parts.len() > MAX_DEPTH {
        bail!("invalid path: nested too deep");
    }
    for p in &parts {
        if !plain_name(p) {
            bail!("invalid path: {:?} is not an allowed file name here", display_name(p));
        }
    }
    Ok(parts.join("/"))
}

/// Case-insensitive key for a relative path (Windows folders are case-insensitive).
pub fn key(rel: &str) -> String {
    rel.to_lowercase()
}

/// A name as it may be shown to a person: control characters and the
/// invisible direction-changing characters (which can make "gpj.exe" look like
/// "exe.jpg") are replaced by a visible code.
pub fn display_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let u = c as u32;
        let hidden = u < 0x20 || u == 0x7f || (0x80..0xa0).contains(&u) || matches!(u, 0x061c | 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069 | 0xfeff);
        if hidden {
            out.push_str(&format!("[U+{u:04X}]"));
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a file type is a link of any kind (symlink, junction, other
/// name-surrogate reparse point on Windows).
pub fn is_link(md: &Metadata) -> bool {
    md.file_type().is_symlink()
}

/// What is at `root/rel` right now, found without following any link.
#[derive(Debug)]
pub enum Here {
    Missing,
    File(Metadata),
    Dir,
    Link,
}

/// Checks the root folder itself: it must exist, be a folder and not a link.
pub fn check_root(root: &Path) -> Result<()> {
    let md = std::fs::symlink_metadata(root).with_context(|| format!("the folder {} is not there any more", root.display()))?;
    if is_link(&md) {
        bail!("the folder {} has been replaced by a link; AgentWarden will not follow it", root.display());
    }
    if !md.is_dir() {
        bail!("{} is no longer a folder", root.display());
    }
    Ok(())
}

/// The folder `root` sits in, if that is a real folder (not a link, not a file).
fn real_parent(root: &Path) -> Result<&Path> {
    let parent = root.parent().filter(|p| !p.as_os_str().is_empty() && root.file_name().is_some()).ok_or_else(|| anyhow!("{} has no parent folder", root.display()))?;
    let md = std::fs::symlink_metadata(parent).with_context(|| format!("the folder {} is not there either", parent.display()))?;
    if is_link(&md) {
        bail!("{} is a link; AgentWarden will not create a folder through it", parent.display());
    }
    if !md.is_dir() {
        bail!("{} is not a folder", parent.display());
    }
    Ok(parent)
}

/// Whether the root folder itself is gone (the agent deleted it, or moved it
/// away) while the folder it was in is still there as a real folder.
pub fn root_is_gone(root: &Path) -> bool {
    matches!(std::fs::symlink_metadata(root), Err(e) if e.kind() == std::io::ErrorKind::NotFound) && real_parent(root).is_ok()
}

/// Creates the root folder again if it is gone (see `root_is_gone`): one
/// `create_dir` in its real parent folder, never through a link, then the
/// usual root check. Returns true when it was created. A root that exists is
/// only checked (a link or a file there is refused, never replaced).
pub fn recreate_root(root: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(root) {
        Ok(_) => check_root(root).map(|_| false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            real_parent(root).with_context(|| format!("the folder {} is not there any more and cannot be created again", root.display()))?;
            std::fs::create_dir(root).with_context(|| format!("cannot create the folder {} again", root.display()))?;
            check_root(root)?;
            Ok(true)
        }
        Err(e) => bail!("cannot check the folder {} ({e}); stop the agent and try again", root.display()),
    }
}

/// Walks `root/rel` one component at a time. Every existing ancestor must be a
/// real folder (not a link, not a file); the final component is reported as is.
pub fn inspect(root: &Path, rel: &str) -> Result<Here> {
    check_root(root)?;
    let parts: Vec<&str> = rel.split('/').collect();
    let mut p = root.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        p.push(part);
        let md = match std::fs::symlink_metadata(&p) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Here::Missing),
            Err(e) => return Err(anyhow!("cannot check {}: {e}", p.display())),
        };
        let last = i + 1 == parts.len();
        if is_link(&md) {
            if last {
                return Ok(Here::Link);
            }
            bail!("{} is a link; AgentWarden will not follow it", p.display());
        }
        if last {
            return Ok(if md.is_dir() { Here::Dir } else { Here::File(md) });
        }
        if !md.is_dir() {
            return Ok(Here::Missing); // a file where a folder should be: the path does not exist
        }
    }
    Ok(Here::Missing)
}

/// Makes sure every parent folder of `root/rel` exists as a real folder, creating
/// missing ones one by one (never through a link), and that the result is still
/// inside `root` once resolved. Returns the parent folder.
pub fn ensure_parent(root: &Path, rel: &str) -> Result<PathBuf> {
    check_root(root)?;
    let parts: Vec<&str> = rel.split('/').collect();
    let mut p = root.to_path_buf();
    for part in &parts[..parts.len() - 1] {
        p.push(part);
        match std::fs::symlink_metadata(&p) {
            Ok(md) if is_link(&md) => bail!("{} is a link; AgentWarden will not follow it", p.display()),
            Ok(md) if md.is_dir() => {}
            Ok(_) => bail!("{} is a file, but the restored file needs a folder with that name", p.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&p).with_context(|| format!("cannot create the folder {}", p.display()))?;
            }
            Err(e) => bail!("cannot check {}: {e}", p.display()),
        }
    }
    let real_root = std::fs::canonicalize(root)?;
    let real_parent = std::fs::canonicalize(&p)?;
    if !real_parent.starts_with(&real_root) {
        bail!("{} leads outside {}; refused", p.display(), root.display());
    }
    Ok(p)
}

/// Whether the folder `dir` holds an entry named exactly `name` (same letter case).
pub fn has_exact_entry(dir: &Path, name: &str) -> bool {
    std::fs::read_dir(dir).map(|rd| rd.flatten().any(|e| e.file_name().to_str() == Some(name))).unwrap_or(false)
}

/// Removes the read-only attribute, which would make replacing or deleting fail.
fn clear_readonly(p: &Path) {
    if let Ok(md) = std::fs::symlink_metadata(p) {
        let mut perm = md.permissions();
        if perm.readonly() && !is_link(&md) {
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            let _ = std::fs::set_permissions(p, perm);
        }
    }
}

/// Removes a file or a link (never what a link points to).
pub fn remove_entry(p: &Path) -> Result<()> {
    let md = std::fs::symlink_metadata(p)?;
    if is_link(&md) {
        // A directory link (junction) is removed with remove_dir, a file symlink with remove_file.
        return std::fs::remove_dir(p).or_else(|_| std::fs::remove_file(p)).with_context(|| format!("cannot remove the link {}", p.display()));
    }
    if md.is_dir() {
        bail!("{} is a folder", p.display());
    }
    clear_readonly(p);
    std::fs::remove_file(p).with_context(|| format!("cannot delete {}", p.display()))
}

fn tmp_name() -> String {
    format!(".agentwarden-restore-{}.tmp", warden_core::short_id())
}

/// Writes `src` (a checkpoint copy) to `target` atomically: copy to a temporary
/// file in the same folder, check its SHA-256, set the modification time, then
/// rename it over the target. A link at the target is removed first.
pub fn replace_with(src: &Path, target: &Path, sha256: &str, mtime_ns: u64) -> Result<()> {
    let dir = target.parent().ok_or_else(|| anyhow!("invalid target"))?;
    let tmp = dir.join(tmp_name());
    let res = (|| -> Result<()> {
        let mut input = std::fs::File::open(src).with_context(|| format!("cannot open the checkpoint copy {}", src.display()))?;
        let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).with_context(|| format!("cannot write in {}", dir.display()))?;
        let mut h = super::store::Hasher::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        if h.finish_hex() != sha256 {
            bail!("the checkpoint copy of this file is damaged (its checksum does not match); not restored");
        }
        out.set_modified(super::store::from_ns(mtime_ns))?;
        out.sync_all()?;
        drop(out);
        if let Ok(md) = std::fs::symlink_metadata(target) {
            if is_link(&md) {
                remove_entry(target)?;
            } else if md.is_dir() {
                bail!("a folder now has this name");
            } else {
                clear_readonly(target);
            }
        }
        std::fs::rename(&tmp, target).with_context(|| format!("cannot replace {}", target.display()))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["a.txt", "README", ".git", "a b", "x..y", "comma,ok", "über.md", "com10", "lpt", "console.log", "nul_x"] {
            assert!(plain_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a:b", "a\\b", "a/b", "x.", "x ", "con", "CON.txt", "nul", "Aux.c", "com1", "LPT9.log", "com\u{b9}", "a\u{1}b", "a*", "a?", "<x>", "a|b", "\"q\""] {
            assert!(!plain_name(bad), "{bad:?}");
        }
        assert!(!plain_name(&"x".repeat(256)));
    }

    #[test]
    fn relative_paths() {
        assert_eq!(parse_rel("src\\a.js").unwrap(), "src/a.js");
        assert_eq!(parse_rel("src/sub/a.js").unwrap(), "src/sub/a.js");
        for bad in ["", "/abs", "\\abs", "C:\\x", "c:x", "a/../b", "..", "./a", "a//b", "a/", "x/file.txt:stream", "a/nul", "\\\\?\\C:\\x", "\\\\server\\share"] {
            assert!(parse_rel(bad).is_err(), "{bad:?}");
        }
        assert!(parse_rel(&"a/".repeat(200)).is_err());
    }

    #[test]
    fn display_marks_hidden_characters() {
        assert_eq!(display_name("photo\u{202e}gpj.exe"), "photo[U+202E]gpj.exe");
        assert_eq!(display_name("plain.txt"), "plain.txt");
    }

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("aw-chg-paths-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let st = std::process::Command::new("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(link).arg(target).output().unwrap();
        assert!(st.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&st.stdout));
    }

    #[cfg(windows)]
    #[test]
    fn never_goes_through_a_junction() {
        let root = tmp("root");
        let outside = tmp("outside");
        std::fs::write(outside.join("secret.txt"), b"keep").unwrap();
        junction(&root.join("j"), &outside);
        // inspecting below a link is refused, the link itself is reported as a link
        assert!(inspect(&root, "j/secret.txt").is_err());
        assert!(matches!(inspect(&root, "j").unwrap(), Here::Link));
        assert!(ensure_parent(&root, "j/new.txt").is_err());
        // removing the link leaves the target alone
        remove_entry(&root.join("j")).unwrap();
        assert_eq!(std::fs::read(outside.join("secret.txt")).unwrap(), b"keep");
        // a root that is itself a link is refused
        junction(&root.join("j2"), &outside);
        assert!(check_root(&root.join("j2")).is_err());
        remove_entry(&root.join("j2")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn replace_breaks_hard_links_and_checks_the_copy() {
        let root = tmp("hl");
        let src = root.join("blob");
        std::fs::write(&src, b"original").unwrap();
        let sha = super::super::store::sha256_file(&src).unwrap();
        let other = root.join("other.txt");
        std::fs::write(&other, b"agent").unwrap();
        let target = root.join("target.txt");
        std::fs::hard_link(&other, &target).unwrap();
        replace_with(&src, &target, &sha, 1_600_000_000_000_000_000).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        assert_eq!(std::fs::read(&other).unwrap(), b"agent", "the other hard link must not be written through");
        let m = std::fs::metadata(&target).unwrap().modified().unwrap();
        assert_eq!(super::super::store::to_ns(m), 1_600_000_000_000_000_000);
        // a damaged copy is refused and nothing is left behind
        assert!(replace_with(&src, &target, &"0".repeat(64), 0).is_err());
        let left: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
        assert!(left.is_empty());
        // read-only targets are replaced too
        let mut p = std::fs::metadata(&target).unwrap().permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&target, p).unwrap();
        replace_with(&src, &target, &sha, 0).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_deleted_root_is_created_again_only_in_a_real_folder() {
        let base = tmp("gone");
        let root = base.join("Project");
        std::fs::create_dir_all(&root).unwrap();
        assert!(!root_is_gone(&root));
        assert!(!recreate_root(&root).unwrap(), "an existing folder is left as it is");
        std::fs::remove_dir(&root).unwrap();
        assert!(root_is_gone(&root));
        assert!(recreate_root(&root).unwrap());
        assert!(root.is_dir());
        // a file where the folder was is refused, never replaced
        std::fs::remove_dir(&root).unwrap();
        std::fs::write(&root, b"x").unwrap();
        assert!(!root_is_gone(&root));
        assert!(recreate_root(&root).is_err());
        std::fs::remove_file(&root).unwrap();
        // the parent is gone too (for example a drive that is not plugged in): nothing is created
        let deep = base.join("missing").join("Project");
        assert!(!root_is_gone(&deep));
        assert!(recreate_root(&deep).is_err());
        assert!(!base.join("missing").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn a_root_is_never_created_through_a_link() {
        let base = tmp("gone-link");
        let outside = tmp("gone-link-outside");
        junction(&base.join("parent"), &outside);
        let root = base.join("parent").join("Project");
        assert!(!root_is_gone(&root));
        assert!(recreate_root(&root).is_err());
        assert!(!outside.join("Project").exists());
        // a root that is now a link is refused
        let root2 = base.join("Project2");
        junction(&root2, &outside);
        assert!(recreate_root(&root2).is_err());
        remove_entry(&root2).unwrap();
        remove_entry(&base.join("parent")).unwrap();
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn ensure_parent_creates_folders() {
        let root = tmp("mk");
        let p = ensure_parent(&root, "a/b/c.txt").unwrap();
        assert!(p.ends_with("a/b") || p.ends_with("a\\b"));
        assert!(root.join("a").join("b").is_dir());
        std::fs::write(root.join("f"), b"x").unwrap();
        assert!(ensure_parent(&root, "f/x.txt").is_err());
        assert!(has_exact_entry(&root, "f") && !has_exact_entry(&root, "F"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
