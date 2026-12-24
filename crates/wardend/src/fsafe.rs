//! Paths that an AI tool reported: its working folder, a file it read or wrote.
//!
//! The daemon acts as the user, so opening such a path blindly is dangerous. A network path
//! makes Windows sign in to someone else's server with the user's account. A link or junction
//! leads somewhere else. A cloud placeholder starts a download. Everything that opens a path
//! a tool named goes through here, and gets "not there" for all of those.
//!
//! Linux and macOS: a path is absolute (`/...`); `/dev`, `/proc` and `/sys` are never local
//! files; a link is never followed, except the operating system's own links at the top of the
//! disk (macOS: `/var`, `/tmp` and `/etc` lead into `/private`; Linux: `/bin`, `/lib` lead into
//! `/usr`), which only an administrator can change. A file is opened so that a link or a named
//! pipe cannot hold or redirect the daemon. [`refused_folder`] names the folders that are never
//! a project or a grant.
use std::path::{Path, PathBuf};

const MAX_LEN: usize = 1024;

/// `s` as a path on a local fixed disk, or None. Decided from the text and the drive's type
/// alone: nothing on the path is opened.
#[cfg(windows)]
pub fn local_path(s: &str) -> Option<PathBuf> {
    let p = lexical(s)?;
    is_fixed_drive(p.as_bytes()[0]).then(|| PathBuf::from(p))
}

/// Linux and macOS: [`lexical`], and not in the kernel's own file systems (devices, process
/// and kernel information), which hold no files a tool works on.
#[cfg(not(windows))]
pub fn local_path(s: &str) -> Option<PathBuf> {
    let p = lexical(s)?;
    (!unix_kernel_path(&p)).then(|| PathBuf::from(p))
}

#[cfg_attr(windows, allow(dead_code))]
fn unix_kernel_path(p: &str) -> bool {
    ["/dev", "/proc", "/sys"].iter().any(|k| unix_inside(p, k, false))
}

/// `p` is `root` or inside it (both from [`unix_lexical`]; `fold`: compare without case, as
/// macOS's disks do by default).
#[cfg_attr(windows, allow(dead_code))]
fn unix_inside(p: &str, root: &str, fold: bool) -> bool {
    let (p, root) = if fold { (p.to_ascii_lowercase(), root.to_ascii_lowercase()) } else { (p.to_string(), root.to_string()) };
    root == "/" || p == root || p.strip_prefix(&root).is_some_and(|r| r.starts_with('/'))
}

/// The text rules for Linux and macOS: an absolute path, no `.` or `..`, no control
/// characters, doubled separators removed. A backslash also separates folders (AgentWarden's
/// own code joins some paths with one; a tool on these systems never reports one), so it can
/// never hide a `..`.
#[cfg_attr(windows, allow(dead_code))]
pub fn unix_lexical(s: &str) -> Option<String> {
    if s.len() > MAX_LEN || s.chars().any(char::is_control) || !s.starts_with('/') {
        return None;
    }
    let mut out = String::new();
    for part in s.split(['/', '\\']).filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return None;
        }
        out.push('/');
        out.push_str(part);
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}

/// The text rules of [`local_path`]. Linux and macOS: [`unix_lexical`].
#[cfg(not(windows))]
pub fn lexical(s: &str) -> Option<String> {
    unix_lexical(s)
}

/// The text rules of [`local_path`]. Windows: [`windows_lexical`].
#[cfg(windows)]
pub fn lexical(s: &str) -> Option<String> {
    windows_lexical(s)
}

#[cfg_attr(not(windows), allow(dead_code))]
/// The text rules for Windows: `X:\…` only (no network, device or relative paths),
/// no `..`, no alternate streams, no device names, nothing Windows would silently rewrite.
/// Returns the path with backslashes and without doubled separators.
pub fn windows_lexical(s: &str) -> Option<String> {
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

/// Windows: no drive has this letter (nothing is opened to find out).
#[cfg(windows)]
pub fn no_such_drive(letter: u8) -> bool {
    const DRIVE_NO_ROOT_DIR: u32 = 1;
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: `root` is a NUL-terminated UTF-16 string that outlives the call.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) == DRIVE_NO_ROOT_DIR }
}

#[cfg(windows)]
fn attributes(md: &std::fs::Metadata) -> u32 {
    std::os::windows::fs::MetadataExt::file_attributes(md)
}

/// macOS: a file or folder that iCloud (or another cloud program) keeps only on its servers.
#[cfg(target_os = "macos")]
fn attributes(md: &std::fs::Metadata) -> u32 {
    const SF_DATALESS: u32 = 0x4000_0000;
    if std::os::macos::fs::MetadataExt::st_flags(md) & SF_DATALESS != 0 { NOT_ON_THIS_DISK } else { 0 }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn attributes(_md: &std::fs::Metadata) -> u32 {
    0
}

/// Offline, recall on open, recall on data access: reading would fetch the file from a server.
const NOT_ON_THIS_DISK: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;

/// A symbolic link, a junction or a mounted disk: the name of another place. (What OneDrive and
/// other cloud programs keep in step carries the same mark on Windows, a "reparse point", and is no
/// link: it is where its name says. On many PCs that is all of Documents and the desktop.)
fn is_link(md: &std::fs::Metadata) -> bool {
    md.file_type().is_symlink()
}

/// Linux and macOS: a link the operating system put at the top of the disk (`/var` on macOS,
/// `/bin` on Linux): directly under `/` and owned by root, so only an administrator could
/// have made it. Windows: never.
#[cfg(unix)]
fn system_link(path: &Path, md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    md.file_type().is_symlink() && md.uid() == 0 && path.parent() == Some(Path::new("/")) && std::fs::metadata(path).is_ok_and(|m| m.is_dir())
}

#[cfg(not(unix))]
fn system_link(_path: &Path, _md: &std::fs::Metadata) -> bool {
    false
}

/// `s` as a real folder on a local disk: [`local_path`], and neither the folder nor any
/// folder above it is a link or junction, or only on a cloud's server.
pub fn plain_dir(s: &str) -> Option<PathBuf> {
    let p = local_path(s)?;
    // From the drive downwards, so nothing behind a link is touched before the link is seen.
    let mut above: Vec<&Path> = p.ancestors().filter(|a| a.parent().is_some()).collect();
    above.reverse();
    for a in above {
        let md = std::fs::symlink_metadata(a).ok()?;
        if system_link(a, &md) {
            continue;
        }
        if is_link(&md) || !md.is_dir() || attributes(&md) & NOT_ON_THIS_DISK != 0 {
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

/// What one entry on disk is, seen without following it or opening it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A plain file: its size and time of change (nanoseconds since 1970).
    File { size: u64, mtime: u64 },
    Folder,
    /// A link or junction: never followed.
    Link,
    /// A cloud placeholder: what it holds is not on this disk.
    Elsewhere,
    /// Anything else (a device, a pipe).
    Other,
}

fn kind_of(md: &std::fs::Metadata) -> Kind {
    let mtime = || md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as u64);
    if attributes(md) & NOT_ON_THIS_DISK != 0 {
        Kind::Elsewhere
    } else if is_link(md) {
        Kind::Link
    } else if md.is_dir() {
        Kind::Folder
    } else if md.is_file() {
        // Also a synced cloud file that is on this disk: reading it reads what is here.
        Kind::File { size: md.len(), mtime: mtime() }
    } else {
        Kind::Other
    }
}

/// Everything directly inside `dir` with its [`Kind`], at most `limit` entries, and why others
/// could not be looked at; nothing is followed or opened. Err: the folder itself could not be
/// listed. `dir` must come from [`plain_dir`] or be a [`Kind::Folder`] found here.
pub fn list(dir: &Path, limit: usize) -> std::io::Result<(Vec<(PathBuf, Kind)>, Vec<std::io::Error>)> {
    let (mut found, mut failed) = (vec![], vec![]);
    for e in std::fs::read_dir(dir)?.take(limit) {
        match e.and_then(|e| Ok((e.path(), kind_of(&e.metadata()?)))) {
            Ok(x) => found.push(x),
            Err(e) => failed.push(e),
        }
    }
    Ok((found, failed))
}

/// The [`Kind`] of one path whose folder came from [`plain_dir`] or [`list`]. None: not there.
pub fn entry(path: &Path) -> Option<Kind> {
    look(path).ok().flatten()
}

/// [`entry`] for a caller that must say what it could not see. Err: whether it is there is not known.
pub fn look(path: &Path) -> std::io::Result<Option<Kind>> {
    match std::fs::symlink_metadata(path) {
        Ok(md) => Ok(Some(kind_of(&md))),
        Err(e) if not_there(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether an error says that nothing has this name (one that no file can have included).
pub fn not_there(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{InvalidFilename, InvalidInput, NotADirectory, NotFound};
    matches!(e.kind(), NotFound | NotADirectory | InvalidFilename | InvalidInput)
}

/// Whether an error is the plain rights of a file or folder, which hold for everything the same
/// person starts. (On a Mac the person can also have closed it to AgentWarden alone, which is
/// another error.)
pub fn closed_to_person(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied && !(cfg!(target_os = "macos") && e.raw_os_error() == Some(1))
}

/// When anything about a file last changed: what it holds, its name or its dates. A program can give
/// a file any date it likes, and an archive that is unpacked brings old ones with it; this one the
/// system keeps for itself. None: not there, or not known. The folder must come from [`plain_dir`].
pub fn touched(path: &Path) -> Option<std::time::SystemTime> {
    let md = std::fs::symlink_metadata(path).ok()?;
    let changed = changed(path, &md)?;
    Some(md.modified().ok()?.max(changed).max(md.created().unwrap_or(changed)))
}

#[cfg(unix)]
fn changed(_path: &Path, md: &std::fs::Metadata) -> Option<std::time::SystemTime> {
    use std::os::unix::fs::MetadataExt;
    std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(u64::try_from(md.ctime()).ok()?, u32::try_from(md.ctime_nsec()).ok()?))
}

#[cfg(windows)]
fn changed(path: &Path, md: &std::fs::Metadata) -> Option<std::time::SystemTime> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES};
    // Only its dates are asked for: no other program is kept from the file, and nothing is read.
    let f = std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(7).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).open(path).ok()?;
    // SAFETY: an all-zero FILE_BASIC_INFO is valid; it is written by the call.
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open while `f` lives, and the size given is that of `info`.
    let ok = unsafe { GetFileInformationByHandleEx(f.as_raw_handle(), FileBasicInfo, (&raw mut info).cast(), std::mem::size_of::<FILE_BASIC_INFO>() as u32) };
    if ok == 0 {
        return None;
    }
    // Hundreds of nanoseconds since 1601. A disk that keeps no such date (FAT) says 0.
    match u64::try_from(info.ChangeTime).ok()? {
        0 => md.modified().ok(),
        t => std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_nanos(t.checked_sub(116_444_736_000_000_000)?.checked_mul(100)?)),
    }
}

#[cfg(not(any(unix, windows)))]
fn changed(_path: &Path, md: &std::fs::Metadata) -> Option<std::time::SystemTime> {
    md.modified().ok()
}

/// The same path with its last part named as it is on disk: Windows also finds a file by the
/// short name it keeps for old programs (`RUNNER~1`), and in any letter case. A link keeps
/// its own name; nothing is opened (the folder's listing is asked). Unchanged when it is not
/// there. The folder must come from [`plain_dir`] or [`entries`].
#[cfg(windows)]
pub fn as_on_disk(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};
    // A `*` or `?` would be answered with another file's name.
    let plain = path.file_name().is_some_and(|n| !n.to_string_lossy().contains(['*', '?', '<', '>', '"']));
    let (Some(dir), true) = (path.parent(), plain) else { return path.to_path_buf() };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: an all-zero WIN32_FIND_DATAW is valid; it is written by the call.
    let mut found: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: `wide` is NUL-terminated and outlives the call; the out pointer is valid.
    let h = unsafe { FindFirstFileW(wide.as_ptr(), &mut found) };
    if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return path.to_path_buf();
    }
    // SAFETY: `h` is the search handle just opened.
    unsafe { FindClose(h) };
    let len = found.cFileName.iter().position(|c| *c == 0).unwrap_or(found.cFileName.len());
    if len == 0 { path.to_path_buf() } else { dir.join(std::ffi::OsString::from_wide(&found.cFileName[..len])) }
}

/// macOS also finds a file in any letter case (on most of its disks), and by either way to
/// write an accented letter.
#[cfg(target_os = "macos")]
pub fn as_on_disk(path: &Path) -> PathBuf {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    /// What the system writes: how much it is, where the name starts (counted from that
    /// field) and how long it is with its NUL, and the name.
    #[repr(C, align(4))]
    struct Answer {
        _size: u32,
        start: i32,
        len: u32,
        name: [u8; 1024],
    }
    let (Some(dir), Some(_), Ok(c)) = (path.parent(), path.file_name(), std::ffi::CString::new(path.as_os_str().as_bytes())) else { return path.to_path_buf() };
    let mut answer = Answer { _size: 0, start: 0, len: 0, name: [0; 1024] };
    // SAFETY: an all-zero attrlist is valid.
    let mut want: libc::attrlist = unsafe { std::mem::zeroed() };
    want.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    want.commonattr = libc::ATTR_CMN_NAME;
    // SAFETY: `c` is NUL-terminated and outlives the call; the call writes at most the given
    // size to `answer`, any bytes of which are valid.
    let asked = unsafe { libc::getattrlist(c.as_ptr(), (&raw mut want).cast(), (&raw mut answer).cast(), std::mem::size_of::<Answer>(), libc::FSOPT_NOFOLLOW) };
    let start = usize::try_from(answer.start).ok().and_then(|s| s.checked_sub(8));
    let name = start.zip((answer.len as usize).checked_sub(1)).and_then(|(s, len)| answer.name.get(s..s + len));
    match name.filter(|n| asked == 0 && !n.is_empty()) {
        Some(n) => dir.join(std::ffi::OsString::from_vec(n.to_vec())),
        None => path.to_path_buf(),
    }
}

/// Linux finds a file by its own name only.
#[cfg(not(any(windows, target_os = "macos")))]
pub fn as_on_disk(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Whether the disk a folder is on tells capital letters in names apart, so that `README` and
/// `readme` are two files. Linux: yes (a USB stick's own system does not, which is not looked
/// at). macOS: it is chosen for each disk, and most do not. Windows: no.
#[cfg(target_os = "macos")]
pub fn tells_case_apart(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};
    thread_local! {
        /// The last answer: one folder is asked about once for each file in it.
        static LAST: std::cell::RefCell<Option<(PathBuf, bool, Instant)>> = const { std::cell::RefCell::new(None) };
    }
    if let Some(known) = LAST.with(|l| l.borrow().as_ref().filter(|(d, _, at)| d == dir && at.elapsed() < Duration::from_secs(1)).map(|(_, apart, _)| *apart)) {
        return known;
    }
    let asked = |d: &Path| {
        let c = std::ffi::CString::new(d.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c` is NUL-terminated and outlives the call.
        match unsafe { libc::pathconf(c.as_ptr(), libc::_PC_CASE_SENSITIVE) } {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    };
    // A folder that is not there (yet) lies on the disk of the nearest one that is.
    let apart = dir.ancestors().find_map(asked).unwrap_or(false);
    LAST.with(|l| *l.borrow_mut() = Some((dir.to_path_buf(), apart, Instant::now())));
    apart
}

#[cfg(not(target_os = "macos"))]
pub fn tells_case_apart(_dir: &Path) -> bool {
    !cfg!(windows)
}

/// Names read from one folder when a name is looked for in any letter case.
const MAX_NAMES: usize = 50_000;

/// What a folder holds under `name` (in lower case), whatever its letter case, for a path
/// that is only known in lower case: at most one place, unless the disk tells case apart. The
/// folder must come from [`plain_dir`] or [`list`].
pub fn in_any_case(dir: &Path, name: &str) -> Vec<PathBuf> {
    let plain = dir.join(name);
    if !tells_case_apart(dir) {
        return entry(&plain).map(|_| as_on_disk(&plain)).into_iter().collect();
    }
    let names = std::fs::read_dir(dir).into_iter().flatten().flatten().take(MAX_NAMES);
    let mut found: Vec<PathBuf> = names.filter(|e| e.file_name().to_string_lossy().to_lowercase() == name).map(|e| e.path()).collect();
    if found.is_empty() && entry(&plain).is_some() {
        found.push(plain);
    }
    found.sort();
    found
}

/// Where one of the operating system's own links at the top of the disk leads (macOS:
/// `/var` → `/private/var`); None for every other link, which is never followed.
pub fn system_folder(link: &Path) -> Option<PathBuf> {
    let md = std::fs::symlink_metadata(link).ok()?;
    if system_link(link, &md) { std::fs::canonicalize(link).ok() } else { None }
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
    // Linux and macOS: a link is refused by the kernel, and a named pipe or device does not
    // hold the daemon on open (the checks below then refuse it as not a plain file).
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    let f = opts.open(path).ok()?;
    let md = f.metadata().ok()?;
    if !md.is_file() || is_link(&md) || attributes(&md) & NOT_ON_THIS_DISK != 0 || md.len() > max {
        return None;
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    f.take(max + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max).then_some(buf)
}

/// System folders of Linux and macOS: never a project or a grant, nor anything in them, nor a
/// folder that contains one.
#[cfg_attr(windows, allow(dead_code))]
const UNIX_SYSTEM_TREES: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/boot", "/dev", "/proc", "/sys", "/run", "/root", "/snap",
    "/var/db", "/var/lib", "/var/log", "/var/run", "/var/root", "/var/spool", "/var/mail", "/var/cache",
    "/System", "/Library", "/private/etc", "/private/var/db", "/private/var/log", "/private/var/run", "/private/var/root", "/private/var/spool",
];
/// Folders that hold far more than a project (other users, mounted disks, every program):
/// refused themselves; a folder inside them is fine (macOS's per-user temporary folder is in
/// `/private/var/folders`, Linux's in `/tmp`).
#[cfg_attr(windows, allow(dead_code))]
const UNIX_BROAD: &[&str] = &["/opt", "/var", "/private", "/private/var", "/private/tmp", "/tmp", "/var/tmp", "/home", "/var/home", "/Users", "/Volumes", "/mnt", "/media", "/srv", "/Applications", "/nix"];
/// In the home folder: where everything of one kind goes. No project either, though a person
/// may give one of them to a sandbox.
#[cfg_attr(windows, allow(dead_code))]
const UNIX_HOME_BROAD: &[&str] = &["Documents", "Desktop", "Downloads", "Pictures", "Music", "Movies", "Videos", "Public", "Library", ".config", ".local", ".local/share"];

/// Where disks are mounted, and how many names further down the disk itself is.
#[cfg_attr(windows, allow(dead_code))]
const UNIX_DISKS: &[(&str, usize)] = &[("/Volumes", 1), ("/mnt", 1), ("/media", 2), ("/run/media", 2)];

/// What a folder is that holds far more than one project.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Broad {
    /// All of a disk.
    Disk,
    System,
    /// Where everything of one kind or of everybody goes: Documents, `/home`.
    Many,
}

/// Linux and macOS: whether a folder (absolute, links resolved) holds far more than one
/// project. Whatever the letter case. The home folder itself is not looked at.
#[cfg_attr(windows, allow(dead_code))]
pub fn unix_broad(folder: &str, home: &str) -> Option<Broad> {
    let p = unix_lexical(folder)?;
    let same = |b: &str| p.eq_ignore_ascii_case(b);
    // How many names below the folder that disks are mounted in.
    let below = |dir: &str| if unix_inside(&p, dir, true) { p.split('/').count() - dir.split('/').count() } else { 0 };
    // Somebody who works as root has a home folder in one of these.
    let system = |t: &str| !unix_inside(home, t, true) && (unix_inside(&p, t, true) || unix_inside(t, &p, true));
    if p == "/" || UNIX_DISKS.iter().any(|(dir, names)| (1..=*names).contains(&below(dir))) {
        Some(Broad::Disk)
    } else if UNIX_BROAD.iter().any(|b| same(b)) || UNIX_HOME_BROAD.iter().any(|f| !home.is_empty() && same(&format!("{}/{f}", home.trim_end_matches('/')))) {
        Some(Broad::Many)
    } else {
        (below("/run/media") == 0 && UNIX_SYSTEM_TREES.iter().any(|t| system(t))).then_some(Broad::System)
    }
}
/// In the home folder: keys, sign-in and start-up files, and what starts programs at login.
#[cfg_attr(windows, allow(dead_code))]
const UNIX_HOME_TREES: &[&str] = &[
    ".ssh", ".gnupg", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
    ".config/fish", ".config/autostart", ".config/systemd", ".config/environment.d", "Library/LaunchAgents", "Library/Keychains",
];
/// Programs (and settings that start programs) that run outside the sandbox later: package
/// managers' folders, and the home folders that are usually on PATH. Code written there runs
/// unsandboxed the next time the person types a command.
#[cfg_attr(windows, allow(dead_code))]
const UNIX_PROGRAM_TREES: &[&str] = &["/opt/homebrew", "/opt/local", "/home/linuxbrew", "/usr/local"];
#[cfg_attr(windows, allow(dead_code))]
const UNIX_HOME_PROGRAMS: &[&str] = &[".local/bin", ".cargo/bin", "bin", "go/bin", ".config/git", ".oh-my-zsh"];
/// macOS: programs' settings, saved logins, mail and messages (the counterpart of Windows'
/// AppData, which setup refuses there).
#[cfg_attr(windows, allow(dead_code))]
const MAC_APP_DATA: &[&str] = &[
    "Library/Application Support", "Library/Preferences", "Library/Cookies", "Library/HTTPStorages", "Library/Mail", "Library/Messages", "Library/Safari",
    "Library/Containers", "Library/Group Containers", "Library/Accounts",
];

/// Why `p` (an absolute folder with links resolved) may never be a project folder or a grant
/// on Linux and macOS, if it may not. `home` is the person's home folder, `own` AgentWarden's
/// own folders (its data, where it is installed, its socket folders), `on_path` the folders
/// on PATH (refused themselves and every folder that contains one); `fold` compares without
/// case (macOS). A path whose name cannot be checked is refused.
#[cfg_attr(windows, allow(dead_code))]
pub fn unix_refusal(p: &str, home: Option<&str>, own: &[String], on_path: &[String], fold: bool) -> Option<&'static str> {
    let Some(p) = unix_lexical(p) else {
        return Some("a folder whose name AgentWarden cannot check");
    };
    let guarded = |root: &str| unix_inside(&p, root, fold) || unix_inside(root, &p, fold);
    if p == "/" {
        return Some("the whole disk");
    }
    let home = home.and_then(unix_lexical).filter(|h| h != "/");
    if home.as_deref().is_some_and(|h| unix_inside(h, &p, fold)) {
        return Some("your home folder or a folder above it");
    }
    if own.iter().filter_map(|o| unix_lexical(o)).any(|o| guarded(&o)) {
        return Some("AgentWarden's own folder (or a folder that contains it)");
    }
    if let Some(h) = &home {
        if UNIX_HOME_TREES.iter().any(|t| guarded(&format!("{h}/{t}"))) {
            return Some("a folder with your keys, sign-in settings or start-up files");
        }
    }
    let home_programs = home.as_deref().is_some_and(|h| UNIX_HOME_PROGRAMS.iter().any(|t| guarded(&format!("{h}/{t}"))));
    if home_programs || UNIX_PROGRAM_TREES.iter().any(|t| guarded(t)) || on_path.iter().filter_map(|d| unix_lexical(d)).any(|d| unix_inside(&d, &p, fold)) {
        return Some("a folder with programs that run outside the sandbox (a package manager's folder or a folder on PATH)");
    }
    if let Some(h) = &home {
        if MAC_APP_DATA.iter().any(|t| guarded(&format!("{h}/{t}"))) {
            return Some("a folder with your programs' settings and saved logins (Library)");
        }
    }
    if UNIX_SYSTEM_TREES.iter().any(|t| guarded(t)) {
        return Some("a system folder (or a folder that contains one)");
    }
    let same = |a: &str, b: &str| if fold { a.eq_ignore_ascii_case(b) } else { a == b };
    if UNIX_BROAD.iter().any(|b| same(&p, b)) {
        return Some("a folder that holds much more than one project");
    }
    None
}

/// Linux and macOS: [`unix_refusal`] for this person (home from `guard::home()`) and this
/// installation. `own` are AgentWarden's folders besides the one it runs from (and, on macOS,
/// its socket folders).
#[cfg(not(windows))]
pub fn refused_folder(p: &Path, own: &[PathBuf]) -> Option<&'static str> {
    let home = crate::guard::home();
    let home = std::fs::canonicalize(&home).unwrap_or(home);
    let real = |o: &Path| std::fs::canonicalize(o).unwrap_or_else(|_| o.to_path_buf()).display().to_string();
    let mut mine: Vec<String> = own.iter().map(|o| real(o)).collect();
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| std::fs::canonicalize(e).ok()).and_then(|e| e.parent().map(Path::to_path_buf)) {
        mine.push(dir.display().to_string());
    }
    #[cfg(target_os = "macos")]
    mine.extend(warden_platform::macos::sockets::base_folders().iter().map(|b| real(b)));
    let on_path: Vec<String> = std::env::var_os("PATH").map(|v| std::env::split_paths(&v).filter(|d| d.is_absolute()).map(|d| real(&d)).collect()).unwrap_or_default();
    let Some(p) = p.to_str() else {
        return Some("a folder whose name AgentWarden cannot check");
    };
    unix_refusal(p, home.to_str(), &mine, &on_path, cfg!(target_os = "macos"))
}

/// Folders as OneDrive keeps them, made by the part of Windows that OneDrive uses as well.
#[cfg(all(test, windows))]
pub(crate) mod cloud {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    use std::path::{Path, PathBuf};

    #[repr(C)]
    struct Registration {
        size: u32,
        name: *const u16,
        version: *const u16,
        identity: *const c_void,
        identity_len: u32,
        file_identity: *const c_void,
        file_identity_len: u32,
        provider: [u32; 4],
    }

    #[repr(C)]
    struct Policies {
        size: u32,
        hydration: [u16; 2],
        population: [u16; 2],
        in_sync: u32,
        hard_link: u32,
        management: u32,
    }

    /// A file to make whose content is only there.
    #[repr(C)]
    struct OnlyThere {
        name: *const u16,
        times: [i64; 4],
        attributes: u32,
        size: i64,
        identity: *const c_void,
        identity_len: u32,
        flags: u32,
        result: i32,
        usn: i64,
    }

    #[link(name = "cldapi", kind = "raw-dylib")]
    extern "system" {
        fn CfRegisterSyncRoot(root: *const u16, registration: *const Registration, policies: *const Policies, flags: u32) -> i32;
        fn CfUnregisterSyncRoot(root: *const u16) -> i32;
        fn CfConvertToPlaceholder(file: *mut c_void, identity: *const c_void, identity_len: u32, flags: u32, usn: *mut i64, overlapped: *mut c_void) -> i32;
        fn CfCreatePlaceholders(folder: *const u16, files: *mut OnlyThere, count: u32, flags: u32, done: *mut u32) -> i32;
    }

    #[link(name = "ntdll", kind = "raw-dylib")]
    extern "system" {
        fn RtlSetThreadPlaceholderCompatibilityMode(mode: i8) -> i8;
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    /// A folder and everything in it, kept in step with a cloud until this is dropped. Meanwhile
    /// this thread sees the marks Windows gives them. From many programs, and on Windows 11 from
    /// AgentWarden's, Windows hides them, but which ones is its own choice.
    pub(crate) struct Kept(PathBuf, i8);

    impl Kept {
        /// `only_there`: files whose content is gone from this disk afterwards. None: this Windows
        /// makes no such folders.
        pub(crate) fn new(root: &Path, only_there: &[&Path]) -> Option<Kept> {
            let (name, version, at) = (wide(OsStr::new("AgentWarden test")), wide(OsStr::new("1")), wide(root.as_os_str()));
            let registration = Registration {
                size: std::mem::size_of::<Registration>() as u32,
                name: name.as_ptr(),
                version: version.as_ptr(),
                identity: std::ptr::null(),
                identity_len: 0,
                file_identity: std::ptr::null(),
                file_identity_len: 0,
                provider: [0xA6E7_3A5D, 1, 2, 3],
            };
            // Files may be only there; the list of a folder is always here.
            let policies = Policies { size: std::mem::size_of::<Policies>() as u32, hydration: [2, 0], population: [3, 0], in_sync: 0, hard_link: 0, management: 0 };
            // SAFETY: the texts end with a zero and the structures are the documented ones; all outlive the call.
            let made = unsafe { CfRegisterSyncRoot(at.as_ptr(), &registration, &policies, 0) };
            if made < 0 {
                eprintln!("skipped: this Windows makes no cloud folder ({made:#x})");
                return None;
            }
            // SAFETY: takes and gives a number (2: show them).
            let kept = Kept(root.to_path_buf(), unsafe { RtlSetThreadPlaceholderCompatibilityMode(2) });
            let sizes: Vec<i64> = only_there.iter().map(|p| std::fs::metadata(p).unwrap().len() as i64).collect();
            only_there.iter().for_each(|p| std::fs::remove_file(p).unwrap());
            let mut folders = vec![root.to_path_buf()];
            while let Some(folder) = folders.pop() {
                for p in std::fs::read_dir(&folder).unwrap().map(|e| e.unwrap().path()) {
                    // (GENERIC_WRITE; a folder is opened, and a link not followed.)
                    let f = std::fs::OpenOptions::new().access_mode(0x4000_0000).share_mode(7).custom_flags(0x0200_0000 | 0x0020_0000).open(&p).unwrap();
                    // SAFETY: the handle is open for the call, and its other places may be null.
                    let done = unsafe { CfConvertToPlaceholder(f.as_raw_handle(), std::ptr::null(), 0, 1, std::ptr::null_mut(), std::ptr::null_mut()) };
                    assert!(done >= 0, "{}: {done:#x}", p.display());
                    if p.is_dir() {
                        folders.push(p);
                    }
                }
            }
            for (p, size) in only_there.iter().zip(sizes) {
                let (folder, name, mut done) = (wide(p.parent().unwrap().as_os_str()), wide(p.file_name().unwrap()), 0);
                let mut file = OnlyThere { name: name.as_ptr(), times: [133_000_000_000_000_000; 4], attributes: 0x80, size, identity: c"id".as_ptr().cast(), identity_len: 2, flags: 2, result: 0, usn: 0 };
                // SAFETY: as above; one file is told and one is given.
                let made = unsafe { CfCreatePlaceholders(folder.as_ptr(), &mut file, 1, 0, &mut done) };
                assert!(made >= 0 && done == 1, "{}: {made:#x}", p.display());
            }
            Some(kept)
        }
    }

    impl Drop for Kept {
        fn drop(&mut self) {
            // SAFETY: the text ends with a zero and outlives the call.
            unsafe {
                CfUnregisterSyncRoot(wide(self.0.as_os_str()).as_ptr());
                RtlSetThreadPlaceholderCompatibilityMode(self.1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Documents and the desktop are in OneDrive on many PCs.
    #[cfg(windows)]
    #[test]
    fn a_folder_kept_in_step_with_a_cloud_is_an_ordinary_folder() {
        let root = std::env::temp_dir().join(format!("aw-cloud-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("shop").join("src");
        std::fs::create_dir_all(&src).unwrap();
        let (here, there) = (src.join("here.txt"), src.join("there.txt"));
        std::fs::write(&here, "hello").unwrap();
        std::fs::write(&there, "x".repeat(20_000)).unwrap();
        if let Some(kept) = cloud::Kept::new(&root, &[&there]) {
            let marked = |p: &Path| attributes(&std::fs::symlink_metadata(p).unwrap()) & 0x400 != 0;
            assert!(marked(&src) && marked(&here), "as OneDrive does it");
            assert_eq!(plain_dir(src.to_str().unwrap()), Some(src.clone()));
            assert_eq!(entry(&src), Some(Kind::Folder));
            assert!(matches!(entry(&here), Some(Kind::File { size: 5, .. })));
            assert_eq!(read_file(&here, 100).as_deref(), Some(&b"hello"[..]));
            assert_eq!(children(&src, 10), [(here.clone(), false)]);
            // What is only there is not fetched.
            assert_eq!((entry(&there), read_file(&there, 100_000)), (Some(Kind::Elsewhere), None));
            drop(kept);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unix_paths_are_absolute_and_plain() {
        for (input, want) in [("/home/me/proj", "/home/me/proj"), ("/home//me/proj/", "/home/me/proj"), ("/", "/"), ("/a b/c.d", "/a b/c.d"), (r"/home/me\proj", "/home/me/proj")] {
            assert_eq!(unix_lexical(input).as_deref(), Some(want), "{input}");
        }
        for bad in ["proj", "", "./x", "/a/../b", "/a/./b", r"/a\..\b", "/a\nb", "/a\0b", r"C:\Users\me", "~/x"] {
            assert_eq!(unix_lexical(bad), None, "{bad:?} must be refused");
        }
        assert_eq!(unix_lexical(&format!("/{}", "a".repeat(MAX_LEN))), None);
        assert!(unix_kernel_path("/proc/self/environ") && unix_kernel_path("/dev/zero") && unix_kernel_path("/sys") && !unix_kernel_path("/devices/x") && !unix_kernel_path("/home/me/proc"));
    }

    #[test]
    fn unix_system_folders_are_never_a_project_or_a_grant() {
        let own = vec!["/home/me/.local/share/agentwarden".to_string(), "/opt/agentwarden/bin".to_string()];
        let r = |p: &str| unix_refusal(p, Some("/home/me"), &own, &[], false);
        for bad in [
            "/", "/usr", "/usr/local/bin", "/etc", "/etc/ssh", "/bin", "/sbin", "/lib", "/lib64", "/lib/x86_64-linux-gnu", "/opt", "/var", "/var/lib/docker", "/var/log",
            "/boot", "/proc", "/run/user/1000", "/root", "/home", "/home/me", "/home/me/.ssh", "/home/me/.ssh/keys", "/home/me/.gnupg", "/home/me/.bashrc", "/home/me/.zshrc",
            "/home/me/.profile", "/home/me/.config/autostart", "/home/me/.config/systemd/user", "/home/me/.local/share/agentwarden", "/home/me/.local/share/agentwarden/sandboxes",
            "/home/me/.local", "/opt/agentwarden", "/opt/agentwarden/bin", "/tmp", "/mnt", "/media", "/srv",
        ] {
            assert!(r(bad).is_some(), "{bad} must be refused");
        }
        for good in ["/home/me/code/shop", "/home/me/.config/myapp", "/tmp/aw-test-1", "/srv/www/site", "/opt/projects/x", "/home/me/Documents/notes", "/var/tmp/build", "/home/other/x"] {
            assert_eq!(r(good), None, "{good} is an ordinary folder");
        }
        assert_eq!(r("/home/me"), Some("your home folder or a folder above it"));
        assert_eq!(r("/home/me/.ssh"), Some("a folder with your keys, sign-in settings or start-up files"));
        assert_eq!(r("/usr/share"), Some("a system folder (or a folder that contains one)"));
        assert_eq!(r("/home/me/.local/share"), Some("AgentWarden's own folder (or a folder that contains it)"));
    }

    #[test]
    fn macos_system_folders_are_refused_whatever_the_case() {
        let r = |p: &str| unix_refusal(p, Some("/Users/me"), &["/Users/me/Library/Application Support/AgentWarden".to_string()], &[], true);
        for bad in [
            "/System", "/system/Library", "/Library", "/Library/LaunchDaemons", "/private/etc", "/private", "/private/var", "/private/var/db", "/Users", "/Users/me", "/USERS/ME",
            "/Users/me/.ssh", "/Users/me/.SSH", "/Users/me/Library/LaunchAgents", "/Users/me/Library/Keychains", "/Users/me/.zprofile", "/Applications", "/Volumes",
            "/Users/me/Library/Application Support/AgentWarden", "/Users/me/Library/Application Support", "/Users/me/Library",
        ] {
            assert!(r(bad).is_some(), "{bad} must be refused");
        }
        for good in ["/Users/me/code/app", "/private/var/folders/zz/abc/T/aw-test", "/private/tmp/aw-x", "/Volumes/Work/project", "/Users/me/Library/Mobile Documents/x"] {
            assert_eq!(r(good), None, "{good} is an ordinary folder");
        }
    }

    #[test]
    fn a_folder_with_far_more_than_a_project_is_no_project_on_linux_and_macos() {
        let linux = |p: &str| unix_broad(p, "/home/me");
        for (what, folders) in [
            (Broad::Disk, &["/", "/mnt/c", "/media/me", "/media/me/STICK", "/run/media/me/STICK"][..]),
            (Broad::System, &["/usr", "/usr/share/app", "/etc", "/var/lib/x", "/run", "/run/media"]),
            (Broad::Many, &["/opt", "/var", "/tmp", "/home", "/var/home", "/mnt", "/media", "/home/me/Documents", "/home/me/downloads", "/home/me/.config", "/home/me/.local/share"]),
        ] {
            for f in folders {
                assert_eq!(linux(f), Some(what), "{f} holds more than a project");
            }
        }
        for project in [
            "/home/me/code/shop", "/home/me/Documents/book", "/home/me/.config/nvim", "/opt/shop", "/srv/www/shop", "/tmp/try", "/mnt/c/code", "/media/me/STICK/shop", "/run/media/me/STICK/shop",
            "/home/you/shop", "/var/home/you/shop", "/var/www/shop",
        ] {
            assert_eq!(linux(project), None, "{project} can be a project");
        }
        let mac = |p: &str| unix_broad(p, "/Users/me");
        for broad in ["/System/Library", "/Library", "/Users", "/Volumes", "/Volumes/Work", "/private/var", "/private/tmp", "/Applications", "/Users/me/Library", "/Users/me/Movies", "/users/ME/desktop"] {
            assert!(mac(broad).is_some(), "{broad} holds more than a project");
        }
        for project in ["/Users/me/code/shop", "/Volumes/Work/shop", "/private/var/folders/zz/abc/T/try", "/private/tmp/try", "/Users/me/Library/Mobile Documents/shop"] {
            assert_eq!(mac(project), None, "{project} can be a project");
        }
        // In a container the person is root.
        assert_eq!((unix_broad("/root/shop", "/root"), unix_broad("/root/shop", "/home/me"), unix_broad("/root/Documents", "/root")), (None, Some(Broad::System), Some(Broad::Many)));
    }

    #[test]
    fn unix_names_that_cannot_be_checked_are_refused() {
        let r = |p: &str| unix_refusal(p, Some("/home/me"), &[], &[], false);
        for bad in ["/home/me/.ssh/a\tb", "/home/me/.ssh/a\u{7f}b", "relative/x", "/home/me/../me/.ssh/x", ""] {
            assert!(r(bad).is_some(), "{bad:?} must be refused, not let through");
        }
        let deep = format!("/home/me/.ssh/{}", "d/".repeat(MAX_LEN / 2));
        assert!(r(&deep).is_some(), "a path too long to check is refused");
    }

    #[test]
    fn package_manager_and_path_folders_are_never_a_grant() {
        let on_path = vec!["/home/me/tools/bin".to_string()];
        let r = |p: &str| unix_refusal(p, Some("/home/me"), &[], &on_path, false);
        for bad in [
            "/opt/homebrew", "/opt/homebrew/bin", "/opt/homebrew/Cellar/git", "/opt/local", "/opt/local/bin", "/home/linuxbrew", "/home/linuxbrew/.linuxbrew/bin", "/usr/local",
            "/home/me/.local/bin", "/home/me/.cargo/bin", "/home/me/.cargo", "/home/me/bin", "/home/me/go/bin", "/home/me/.config/git", "/home/me/.oh-my-zsh/custom",
            "/home/me/tools/bin", "/home/me/tools",
        ] {
            assert!(r(bad).is_some(), "{bad} must be refused");
        }
        for good in ["/home/me/tools/src", "/opt/projects/x", "/home/me/code/shop", "/home/me/go/src/example.com/app", "/home/me/binder"] {
            assert_eq!(r(good), None, "{good} is an ordinary folder");
        }
        let fold = |p: &str| unix_refusal(p, Some("/Users/me"), &[], &[], true);
        assert!(fold("/OPT/Homebrew/bin").is_some());
    }

    #[test]
    fn macos_app_data_in_library_is_never_shared() {
        let r = |p: &str| unix_refusal(p, Some("/Users/me"), &[], &[], true);
        for bad in [
            "/Users/me/Library/Application Support/Google/Chrome", "/Users/me/Library/Application Support", "/Users/me/Library/Cookies", "/Users/me/Library/Mail",
            "/Users/me/Library/Messages", "/Users/me/Library/Containers/com.apple.Notes", "/Users/me/Library/Group Containers", "/Users/me/Library/Safari",
            "/Users/me/Library/Preferences", "/users/me/library/mail/V10",
        ] {
            assert!(r(bad).is_some(), "{bad} must be refused");
        }
        assert_eq!(r("/Users/me/Library/Mobile Documents/com~apple~CloudDocs/proj"), None, "iCloud Drive holds the person's own documents");
    }

    #[test]
    fn macos_socket_folders_are_never_a_grant() {
        let own: Vec<String> = warden_platform::macos::sockets::base_candidates(Some(Path::new("/private/var/folders/zz/abc/T")), 501).iter().map(|p| p.display().to_string()).collect();
        let r = |p: &str| unix_refusal(p, Some("/Users/me"), &own, &[], true);
        for bad in ["/private/var/folders/zz/abc/T", "/private/var/folders/zz/abc/T/aw", "/private/var/folders/zz/abc/T/aw/sb1", "/private/var/folders/zz/abc", "/private/tmp/aw-501", "/private/tmp/aw-501/sb1"] {
            assert!(r(bad).is_some(), "{bad} must be refused");
        }
        for good in ["/private/var/folders/zz/abc/T/aw-test", "/private/tmp/aw-x", "/private/tmp/aw-5011"] {
            assert_eq!(r(good), None, "{good} is an ordinary folder");
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_folder_names_that_are_not_utf8_are_refused() {
        use std::os::unix::ffi::OsStrExt;
        let p = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/aw-\xff-x"));
        assert!(refused_folder(p, &[]).is_some());
    }

    #[test]
    fn only_plain_drive_paths_pass() {
        for (input, want) in [
            (r"C:\Users\me\proj", r"C:\Users\me\proj"),
            ("c:/Users/me/proj/", r"C:\Users\me\proj"),
            (r"D:\\a\\\b", r"D:\a\b"),
            (r"C:\", r"C:\"),
            (r"C:\a.b\c d\e", r"C:\a.b\c d\e"),
        ] {
            assert_eq!(windows_lexical(input).as_deref(), Some(want), "{input}");
        }
        for bad in [
            r"\\attacker\share\x", "//attacker/share/x", r"\\?\C:\x", r"\\?\UNC\attacker\share", r"\\.\pipe\x", r"\\.\C:\x",
            r"C:x", "C:", r"\Users\me", "proj", "", r"C:\a\..\b", r"C:\a\.\b", r"C:\a\file.txt:stream", r"C:\a\NUL", r"C:\a\nul.txt",
            r"C:\a\COM1", r"C:\a\con", r"C:\a\b. ", r"C:\a\b.", "C:\\a\nb", "C:\\a\0b", r"C:\a\*", r"C:\a\?", "/c/Users/me", r"1:\a", r"C:\a\LPT9.log",
        ] {
            assert_eq!(windows_lexical(bad), None, "{bad:?} must be refused");
        }
        assert_eq!(windows_lexical(&format!(r"C:\{}", "a".repeat(MAX_LEN))), None);
        // A name that only looks like a device is fine.
        assert!(windows_lexical(r"C:\a\console\COM10\null").is_some());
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

    #[cfg(windows)]
    #[test]
    fn a_name_is_read_from_the_disk() {
        let dir = std::env::temp_dir().join(format!("aw-fsafe-names-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("Long Folder Name")).unwrap();
        assert_eq!(as_on_disk(&dir.join("LONG folder NAME")), dir.join("Long Folder Name"));
        // Only on disks that keep short names.
        if dir.join("LONGFO~1").is_dir() {
            assert_eq!(as_on_disk(&dir.join("LONGFO~1")), dir.join("Long Folder Name"));
        }
        for same in ["not there", "Long*", "Long Folder Nam?"] {
            assert_eq!(as_on_disk(&dir.join(same)), dir.join(same), "{same}");
        }
        assert_eq!(as_on_disk(Path::new(r"C:\")), Path::new(r"C:\"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_may_not_be_looked_at_is_told_from_what_is_not_there() {
        let dir = std::env::temp_dir().join(format!("aw-fsafe-closed-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("inner")).unwrap();
        std::fs::write(dir.join("inner").join("f.txt"), b"x").unwrap();
        assert!(matches!(look(&dir.join("inner").join("f.txt")), Ok(Some(Kind::File { size: 1, .. }))));
        for nothing in [dir.join("nothing"), dir.join("no").join("folder"), dir.join("inner").join("f.txt").join("x"), dir.join("n".repeat(400))] {
            assert!(matches!(look(&nothing), Ok(None)), "{}", nothing.display());
        }
        if let Some(_closed) = crate::testdir::close_folder(&dir.join("inner")) {
            assert!(closed_to_person(&list(&dir.join("inner"), 10).unwrap_err()));
            // (Windows still finds a file there by its name.)
            #[cfg(unix)]
            assert!(closed_to_person(&look(&dir.join("inner").join("f.txt")).unwrap_err()) && entry(&dir.join("inner").join("f.txt")).is_none());
            assert_eq!(list(&dir, 10).unwrap().0, [(dir.join("inner"), Kind::Folder)]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One name each on Linux, one for all spellings on a Mac's usual disk.
    #[cfg(unix)]
    #[test]
    fn a_name_is_found_in_any_letter_case() {
        let dir = std::env::temp_dir().join(format!("aw-fsafe-case-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Sub")).unwrap();
        std::fs::write(dir.join("File.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("File.txt"), dir.join("Link")).unwrap();
        // The disk itself says whether it tells them apart, not the system's name.
        let apart = !dir.join("FILE.TXT").exists();
        assert_eq!(tells_case_apart(&dir), apart);
        assert_eq!(tells_case_apart(&dir.join("not").join("there")), apart, "the disk of the nearest folder there is");
        assert_eq!(in_any_case(&dir, "file.txt"), [dir.join("File.txt")]);
        assert_eq!(in_any_case(&dir, "sub"), [dir.join("Sub")]);
        assert_eq!(in_any_case(&dir, "link"), [dir.join("Link")], "a link keeps its own name");
        assert!(in_any_case(&dir, "nothing").is_empty() && in_any_case(&dir.join("nothing"), "x").is_empty());
        assert_eq!(as_on_disk(&dir.join("File.txt")), dir.join("File.txt"));
        if apart {
            std::fs::write(dir.join("file.txt"), b"y").unwrap();
            assert_eq!(in_any_case(&dir, "file.txt"), [dir.join("File.txt"), dir.join("file.txt")]);
            assert_eq!(as_on_disk(&dir.join("FILE.txt")), dir.join("FILE.txt"), "no such file");
        } else {
            assert_eq!(as_on_disk(&dir.join("FILE.txt")), dir.join("File.txt"));
            assert_eq!(as_on_disk(&dir.join("LINK")), dir.join("Link"));
            assert_eq!(as_on_disk(&dir.join("not there")), dir.join("not there"));
            // The same letter as one sign and as two.
            std::fs::write(dir.join("caf\u{e9}.txt"), b"x").unwrap();
            assert_eq!(as_on_disk(&dir.join("cafe\u{301}.txt")), dir.join("caf\u{e9}.txt"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Mac's disk can be made to tell capital letters apart. Tried on a small one in a file.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_disk_that_tells_letters_apart_is_seen() {
        let dir = std::env::temp_dir().join(format!("aw-fsafe-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let hdiutil = |args: &[&str]| std::process::Command::new("/usr/bin/hdiutil").args(args).output().unwrap();
        let (image, at) = (dir.join("disk.dmg"), dir.join("disk"));
        let (image, at) = (image.to_str().unwrap(), at.to_str().unwrap());
        let made = hdiutil(&["create", "-size", "20m", "-fs", "Case-sensitive APFS", "-volname", "aw-test", "-quiet", image]);
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let on = hdiutil(&["attach", image, "-mountpoint", at, "-nobrowse", "-quiet"]);
        assert!(on.status.success(), "{}", String::from_utf8_lossy(&on.stderr));
        let disk = Path::new(at);
        let seen = std::panic::catch_unwind(|| {
            std::fs::write(disk.join("README"), b"1").unwrap();
            std::fs::write(disk.join("readme"), b"2").unwrap();
            assert!(tells_case_apart(disk) && !tells_case_apart(&dir), "each disk says it for itself");
            assert_eq!(in_any_case(disk, "readme"), [disk.join("README"), disk.join("readme")]);
        });
        hdiutil(&["detach", at, "-force", "-quiet"]);
        let _ = std::fs::remove_dir_all(&dir);
        seen.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unix_links_pipes_and_kernel_files_are_never_opened() {
        let dir = std::env::temp_dir().join(format!("aw-fsafe-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real").join("a.txt"), b"hello").unwrap();
        // macOS's temporary folder is below /var, the system's own link to /private/var.
        let real = plain_dir(dir.join("real").to_str().unwrap()).expect("a real local folder");
        assert_eq!(read_file(&real.join("a.txt"), 100).as_deref(), Some(&b"hello"[..]));
        assert_eq!(read_file(&real.join("a.txt"), 4), None, "too big");
        assert_eq!(read_file(&real, 100), None, "a folder is not a file");
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        std::os::unix::fs::symlink(dir.join("real").join("a.txt"), dir.join("real").join("b.txt")).unwrap();
        assert_eq!(plain_dir(dir.join("link").to_str().unwrap()), None, "a link is not a plain folder");
        assert_eq!(plain_dir(dir.join("link").join("x").to_str().unwrap()), None, "nor is anything below one");
        assert_eq!(read_file(&real.join("b.txt"), 100), None, "a link to a file is not followed");
        assert_eq!(children(&real, 10), vec![(real.join("a.txt"), false)], "links are not listed");
        // A named pipe would hold a plain open() until someone writes to it.
        let fifo = real.join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status().map(|s| s.success()).unwrap_or(false);
        if made {
            let t = std::time::Instant::now();
            assert_eq!(read_file(&fifo, 100), None, "a named pipe is not a file");
            assert!(t.elapsed() < std::time::Duration::from_secs(5));
        }
        assert_eq!(local_path("/proc/self/environ"), None);
        assert_eq!(local_path("/dev/zero"), None);
        assert_eq!(local_path("relative/x"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
