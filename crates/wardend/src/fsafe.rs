//! Paths that an AI tool reported: its working folder, a file it read or wrote.
//!
//! The daemon acts as the user, so opening such a path blindly is dangerous. A network path
//! makes Windows sign in to someone else's server with the user's account. A link or junction
//! leads somewhere else. A cloud placeholder starts a download. Everything that opens a path
//! a tool named goes through here, and gets "not there" for all of those.
use std::path::{Path, PathBuf};

const MAX_LEN: usize = 1024;

/// `s` as a path on a local fixed disk, or None. Decided from the text and the drive's type
/// alone: nothing on the path is opened.
pub fn local_path(s: &str) -> Option<PathBuf> {
    let p = lexical(s)?;
    is_fixed_drive(p.as_bytes()[0]).then(|| PathBuf::from(p))
}

/// The text rules of [`local_path`]: `X:\…` only (no network, device or relative paths),
/// no `..`, no alternate streams, no device names, nothing Windows would silently rewrite.
/// Returns the path with backslashes and without doubled separators.
pub fn lexical(s: &str) -> Option<String> {
    if s.len() > MAX_LEN || s.chars().any(char::is_control) {
        return None;
    }
    let s = s.replace('/', "\\");
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    let mut out = format!("{}:", b[0].to_ascii_uppercase() as char);
    let mut any = false;
    for part in s[3..].split('\\').filter(|p| !p.is_empty()) {
        let odd = part == "." || part == ".." || part.ends_with(['.', ' ']) || part.contains([':', '<', '>', '"', '|', '?', '*']);
        if odd || is_device_name(part) {
            return None;
        }
        out.push('\\');
        out.push_str(part);
        any = true;
    }
    if !any {
        out.push('\\');
    }
    Some(out)
}

/// CON, NUL, COM1 and friends, with or without an extension: opening one reaches a device.
fn is_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit())
}

#[cfg(windows)]
fn is_fixed_drive(letter: u8) -> bool {
    const DRIVE_FIXED: u32 = 3;
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: `root` is a NUL-terminated UTF-16 string that outlives the call.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
}

#[cfg(not(windows))]
fn is_fixed_drive(_letter: u8) -> bool {
    false
}

#[cfg(windows)]
fn attributes(md: &std::fs::Metadata) -> u32 {
    std::os::windows::fs::MetadataExt::file_attributes(md)
}

#[cfg(not(windows))]
fn attributes(_md: &std::fs::Metadata) -> u32 {
    0
}

const REPARSE_POINT: u32 = 0x400;
/// Offline, recall on open, recall on data access: reading would fetch the file from a server.
const NOT_ON_THIS_DISK: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;

fn is_link(md: &std::fs::Metadata) -> bool {
    md.file_type().is_symlink() || attributes(md) & REPARSE_POINT != 0
}

/// `s` as a real folder on a local disk: [`local_path`], and neither the folder nor any
/// folder above it is a link or junction.
pub fn plain_dir(s: &str) -> Option<PathBuf> {
    let p = local_path(s)?;
    // From the drive downwards, so nothing behind a link is touched before the link is seen.
    let mut above: Vec<&Path> = p.ancestors().filter(|a| a.parent().is_some()).collect();
    above.reverse();
    for a in above {
        let md = std::fs::symlink_metadata(a).ok()?;
        if is_link(&md) || !md.is_dir() {
            return None;
        }
    }
    Some(p)
}

/// What is directly inside `dir` and really on this disk: `(path, is_folder)`, at most
/// `limit` entries, links and cloud placeholders left out. `dir` must come from
/// [`plain_dir`] or from an earlier call.
pub fn children(dir: &Path, limit: usize) -> Vec<(PathBuf, bool)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    rd.flatten()
        .filter_map(|e| {
            let md = e.metadata().ok()?;
            (!is_link(&md) && attributes(&md) & NOT_ON_THIS_DISK == 0).then(|| (e.path(), md.is_dir()))
        })
        .take(limit)
        .collect()
}

/// Reads a plain file of at most `max` bytes without following a link. None for anything
/// else: missing, a link, a cloud placeholder, a folder, too big. The folder the file is in
/// must come from [`plain_dir`] or [`children`].
pub fn read_file(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        // Open the link itself, not what it points to, so the check below sees it.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut opts, FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let f = opts.open(path).ok()?;
    let md = f.metadata().ok()?;
    if !md.is_file() || is_link(&md) || attributes(&md) & NOT_ON_THIS_DISK != 0 || md.len() > max {
        return None;
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    f.take(max + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max).then_some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_drive_paths_pass() {
        for (input, want) in [
            (r"C:\Users\me\proj", r"C:\Users\me\proj"),
            ("c:/Users/me/proj/", r"C:\Users\me\proj"),
            (r"D:\\a\\\b", r"D:\a\b"),
            (r"C:\", r"C:\"),
            (r"C:\a.b\c d\e", r"C:\a.b\c d\e"),
        ] {
            assert_eq!(lexical(input).as_deref(), Some(want), "{input}");
        }
        for bad in [
            r"\\attacker\share\x", "//attacker/share/x", r"\\?\C:\x", r"\\?\UNC\attacker\share", r"\\.\pipe\x", r"\\.\C:\x",
            r"C:x", "C:", r"\Users\me", "proj", "", r"C:\a\..\b", r"C:\a\.\b", r"C:\a\file.txt:stream", r"C:\a\NUL", r"C:\a\nul.txt",
            r"C:\a\COM1", r"C:\a\con", r"C:\a\b. ", r"C:\a\b.", "C:\\a\nb", "C:\\a\0b", r"C:\a\*", r"C:\a\?", "/c/Users/me", r"1:\a", r"C:\a\LPT9.log",
        ] {
            assert_eq!(lexical(bad), None, "{bad:?} must be refused");
        }
        assert_eq!(lexical(&format!(r"C:\{}", "a".repeat(MAX_LEN))), None);
        // A name that only looks like a device is fine.
        assert!(lexical(r"C:\a\console\COM10\null").is_some());
    }

    #[cfg(windows)]
    #[test]
    fn links_and_network_paths_are_never_opened() {
        let dir = std::env::temp_dir().join(format!("aw-fsafe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real").join("a.txt"), b"hello").unwrap();
        let real = plain_dir(dir.join("real").to_str().unwrap()).expect("a real local folder");
        assert_eq!(read_file(&real.join("a.txt"), 100).as_deref(), Some(&b"hello"[..]));
        assert_eq!(read_file(&real.join("a.txt"), 4), None, "too big");
        assert_eq!(read_file(&real.join("missing.txt"), 100), None);
        assert_eq!(read_file(&real, 100), None, "a folder is not a file");
        assert_eq!(children(&real, 10), vec![(real.join("a.txt"), false)]);
        // A junction needs no special rights to create.
        let link = dir.join("link");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(dir.join("real")).output().map(|o| o.status.success()).unwrap_or(false);
        if made {
            assert_eq!(plain_dir(link.to_str().unwrap()), None, "a junction is not a plain folder");
            assert_eq!(plain_dir(link.join("x").to_str().unwrap()), None, "nor is anything below one");
            assert!(children(&dir, 10).iter().all(|(p, _)| p != &link), "a junction is not listed");
        }
        assert_eq!(plain_dir(r"\\127.0.0.1\c$\Windows"), None);
        assert_eq!(local_path(r"\\attacker.example\share"), None);
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
