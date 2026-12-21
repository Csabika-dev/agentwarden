//! Where a sandbox's two AgentWarden Unix sockets (proxy and AI gateway) live on macOS.
//!
//! macOS limits a socket path to 104 bytes (`sun_path`), and the per-user temporary folder
//! (`$TMPDIR`, `/var/folders/xx/.../T/`) is already about 50 of them. So the layout is
//! short: `<base>/aw/<sandbox>/proxy.sock`, where `<base>` is that per-user temporary
//! folder with its links resolved (Seatbelt compares real paths), or `/private/tmp/aw-<uid>`
//! when the first does not fit. Each folder is made 0700, must belong to this user and must
//! not be a link; the daemon makes the sockets 0600.
use std::path::{Path, PathBuf};

/// `sizeof(sockaddr_un.sun_path)` on macOS, including the terminating NUL.
pub const SUN_PATH_MAX: usize = 104;

/// The socket file names, longest first.
pub const NAMES: [&str; 2] = ["gateway", "proxy"];

/// A sandbox id as one safe folder name (never a path).
pub fn folder_name(sandbox_id: &str) -> String {
    let s: String = sandbox_id.chars().take(40).map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    if s.is_empty() { "_".into() } else { s }
}

/// `<base>/<sandbox>/<which>.sock`.
pub fn socket_in(base: &Path, sandbox_id: &str, which: &str) -> PathBuf {
    base.join(folder_name(sandbox_id)).join(format!("{which}.sock"))
}

/// The candidates for the socket base, in order of preference: `<real TMPDIR>/aw`, then
/// `/private/tmp/aw-<uid>`. Both are AgentWarden's own folders, never a grant.
pub fn base_candidates(tmp_real: Option<&Path>, uid: u32) -> Vec<PathBuf> {
    let mut v = vec![];
    if let Some(t) = tmp_real {
        v.push(t.join("aw"));
    }
    v.push(PathBuf::from(format!("/private/tmp/aw-{uid}")));
    v
}

/// Whether every socket of `sandbox_id` under `base` fits in `sun_path` (with its NUL).
pub fn fits(base: &Path, sandbox_id: &str) -> bool {
    NAMES.iter().all(|w| socket_in(base, sandbox_id, w).as_os_str().len() < SUN_PATH_MAX)
}

#[cfg(target_os = "macos")]
pub use imp::*;

#[cfg(target_os = "macos")]
mod imp {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use anyhow::{bail, Context, Result};

    use super::{fits, socket_in};

    /// Makes `dir` (one level) a private folder of this user, or says why it cannot be. The
    /// checks and the mode change go through one handle opened without following a link,
    /// so a folder swapped for a link in between is never changed or used.
    fn private_dir(dir: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let uid = super::super::sys::uid();
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new().mode(0o700).create(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(dir)
            .with_context(|| format!("{} is not a plain folder; remove it", dir.display()))?;
        let md = f.metadata()?;
        if !md.is_dir() {
            bail!("{} is not a plain folder; remove it", dir.display());
        }
        if md.uid() != uid {
            bail!("{} belongs to another user", dir.display());
        }
        f.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    /// The candidates for the socket base, in order of preference.
    pub fn base_folders() -> Vec<PathBuf> {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).ok();
        super::base_candidates(tmp.as_deref(), super::super::sys::uid())
    }

    /// The private folder that holds the socket folders of every sandbox, for this id.
    fn base_for(sandbox_id: &str) -> Result<PathBuf> {
        let mut why = vec![];
        for b in base_folders() {
            if !fits(&b, sandbox_id) {
                why.push(format!("{}: too long for a socket path", b.display()));
                continue;
            }
            match private_dir(&b) {
                Ok(()) => return Ok(b),
                Err(e) => why.push(format!("{e:#}")),
            }
        }
        bail!("no private folder for AgentWarden's sockets ({})", why.join("; "))
    }

    /// The folder with a sandbox's two sockets, created 0700 (the daemon's services call
    /// this before they bind).
    pub fn socket_dir(sandbox_id: &str) -> Result<PathBuf> {
        let base = base_for(sandbox_id)?;
        let dir = socket_in(&base, sandbox_id, "x").parent().map(Path::to_path_buf).unwrap_or(base);
        private_dir(&dir)?;
        Ok(dir)
    }

    /// `proxy` or `gateway`: the socket the sandbox's proxy or AI gateway listens on (the
    /// shared base folder is made private on the way; the sandbox's own folder is made by
    /// [`socket_dir`]). When no base can be used, the path names the last candidate and the
    /// daemon's bind there fails, so the start fails with the reason.
    pub fn socket_path(sandbox_id: &str, which: &str) -> PathBuf {
        let base = base_for(sandbox_id).unwrap_or_else(|_| base_folders().pop().unwrap_or_else(|| PathBuf::from("/private/tmp/aw")));
        socket_in(&base, sandbox_id, which)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_short_and_safe() {
        let base = Path::new("/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T/aw");
        assert_eq!(socket_in(base, "sb-0123456789", "proxy"), base.join("sb-0123456789").join("proxy.sock"));
        assert!(fits(base, "sb-0123456789"), "a normal macOS TMPDIR fits");
        assert_eq!(folder_name("../x/y"), "___x_y");
        assert_eq!(folder_name(""), "_");
        assert_eq!(folder_name(&"a".repeat(100)).len(), 40);
        let long = PathBuf::from(format!("/{}", "d".repeat(80)));
        assert!(!fits(&long, "sb-0123456789"));
        // 103 bytes plus the NUL is the most a path may have.
        let edge = PathBuf::from(format!("/{}", "e".repeat(103 - "/sb/gateway.sock".len() - 1)));
        assert_eq!(socket_in(&edge, "sb", "gateway").as_os_str().len(), 103);
        assert!(fits(&edge, "sb"));
        let over = PathBuf::from(format!("/{}", "e".repeat(103 - "/sb/gateway.sock".len())));
        assert!(!fits(&over, "sb"));
    }

    #[test]
    fn socket_bases_are_temp_then_private_tmp() {
        let t = Path::new("/private/var/folders/zz/abc/T");
        assert_eq!(base_candidates(Some(t), 501), vec![t.join("aw"), PathBuf::from("/private/tmp/aw-501")]);
        assert_eq!(base_candidates(None, 0), vec![PathBuf::from("/private/tmp/aw-0")]);
    }
}
