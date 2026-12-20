//! The sandbox's file system, decided before anything is mounted.
//!
//! The agent sees a new, read-only root that holds only:
//! - the system's program folders (/usr, /bin, /lib*, /etc, /opt, /nix), read-only, which
//!   is what every AppContainer may read of C:\Windows and Program Files on Windows;
//! - a minimal /dev (null, zero, full, random, urandom, tty, a private pts, shm);
//! - a new /proc showing only the sandbox's own processes; no /sys at all;
//! - private in-memory /tmp and /var/tmp (TMPDIR points at the workspace's own tmp folder);
//! - each granted folder or file at its own path, read-only or read/write;
//! - the folder with the daemon's Unix sockets (proxy and AI gateway), read-only.
//!
//! Your home folder, other users' files, /run (D-Bus, the Docker socket, X11 and Wayland
//! sockets), /var and /sys are simply not there. Grants are applied from the shortest path
//! to the longest, so a read-only grant inside a read/write grant is mounted on top of it.
use super::config::Mount;
use std::path::{Path, PathBuf};

/// What a path on the real system is, without following a link at the path itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Missing,
    Dir,
    File,
    Symlink(PathBuf),
    Other,
}

pub trait Fs {
    fn kind(&self, p: &Path) -> Kind;
}

/// System folders shown read-only. A folder that is a link on this system (merged /usr:
/// /bin -> usr/bin) is recreated as the same link.
pub const SYSTEM: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/nix"];
/// Device files shown in /dev. Device files work only for these binds (every other
/// mount in the sandbox is nodev).
pub const DEVICES: &[&str] = &["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"];

/// Builds the plan. `grants` are (path, write) as the daemon granted them; `sockets` is
/// the daemon's socket folder for this sandbox.
pub fn plan(fs: &dyn Fs, grants: &[(PathBuf, bool)], sockets: Option<&Path>) -> Result<Vec<Mount>, String> {
    let mut out = vec![];
    for s in SYSTEM {
        let p = PathBuf::from(s);
        match fs.kind(&p) {
            Kind::Dir => out.push(Mount::Bind { src: p.clone(), dst: p, write: false, dev: false, optional: true }),
            Kind::Symlink(target) => out.push(Mount::Symlink { target, dst: p }),
            _ => {}
        }
    }
    out.push(Mount::Tmpfs { dst: "/dev".into(), mode: 0o755, size_mb: 1 });
    for d in DEVICES {
        if fs.kind(Path::new(d)) != Kind::Missing {
            out.push(Mount::Bind { src: d.into(), dst: d.into(), write: true, dev: true, optional: true });
        }
    }
    for (name, target) in [("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2"), ("ptmx", "pts/ptmx")] {
        out.push(Mount::Symlink { target: target.into(), dst: Path::new("/dev").join(name) });
    }
    out.push(Mount::Dir { dst: "/dev/pts".into() });
    out.push(Mount::DevPts { dst: "/dev/pts".into() });
    out.push(Mount::Tmpfs { dst: "/dev/shm".into(), mode: 0o1777, size_mb: 64 });
    out.push(Mount::Proc { dst: "/proc".into() });
    // In memory and private: programs that write to /tmp directly keep working, and a grant
    // below /tmp (a test folder, say) gets its mount point on this tmpfs, never on the host.
    for dst in ["/tmp", "/var/tmp"] {
        out.push(Mount::Tmpfs { dst: dst.into(), mode: 0o1777, size_mb: 256 });
    }
    let mut grants: Vec<(PathBuf, bool)> = grants.to_vec();
    grants.sort_by_key(|(p, _)| (p.components().count(), p.clone()));
    grants.dedup_by(|a, b| a.0 == b.0); // the registry already keeps one access per path
    for (p, write) in grants {
        // has_root, not is_absolute: the same on Linux, and it lets the tests run on Windows too.
        if !p.has_root() {
            return Err(format!("{} is not an absolute path", p.display()));
        }
        if is_reserved(&p) {
            return Err(format!("{} is part of the sandbox's own system folders and cannot be granted", p.display()));
        }
        match fs.kind(&p) {
            Kind::Dir | Kind::File => out.push(Mount::Bind { src: p.clone(), dst: p, write, dev: false, optional: false }),
            Kind::Symlink(_) => return Err(format!("{} is a link (symbolic link); AgentWarden does not grant access through links", p.display())),
            Kind::Missing => return Err(format!("{} does not exist", p.display())),
            Kind::Other => return Err(format!("{} is not a folder or a file", p.display())),
        }
    }
    if let Some(s) = sockets {
        if fs.kind(s) == Kind::Dir {
            out.push(Mount::Bind { src: s.to_path_buf(), dst: s.to_path_buf(), write: false, dev: false, optional: false });
        }
    }
    Ok(out)
}

/// Paths the sandbox builds itself: a grant there would hide or replace them.
fn is_reserved(p: &Path) -> bool {
    p == Path::new("/") || p == Path::new("/tmp") || p == Path::new("/var/tmp") || ["/dev", "/proc", "/sys"].iter().any(|r| p.starts_with(r))
}

/// What Landlock allows below a path (see `landlock.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rights {
    /// Listing folders only (the root of the sandbox).
    ListOnly,
    /// Read, list and run.
    Read,
    /// Everything except creating device files.
    Write,
    /// Read and write existing files (device files in /dev), list.
    Devices,
}

/// The Landlock rules that match a plan: the same paths with the same rights, so Landlock
/// is a second, independent layer under the mount tree.
pub fn landlock_rules(mounts: &[Mount]) -> Vec<(PathBuf, Rights)> {
    let mut out = vec![(PathBuf::from("/"), Rights::ListOnly)];
    for m in mounts {
        match m {
            Mount::Bind { dst, write, dev, .. } => out.push((dst.clone(), if *dev { Rights::Devices } else if *write { Rights::Write } else { Rights::Read })),
            Mount::Proc { dst } => out.push((dst.clone(), Rights::Read)),
            Mount::Tmpfs { dst, .. } if dst == Path::new("/dev") => out.push((dst.clone(), Rights::Read)),
            Mount::Tmpfs { dst, .. } => out.push((dst.clone(), Rights::Write)),
            Mount::DevPts { dst } => out.push((dst.clone(), Rights::Devices)),
            Mount::Dir { .. } | Mount::Symlink { .. } => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct FakeFs(HashMap<PathBuf, Kind>);
    impl Fs for FakeFs {
        fn kind(&self, p: &Path) -> Kind {
            self.0.get(p).cloned().unwrap_or(Kind::Missing)
        }
    }

    fn fs() -> FakeFs {
        let mut m = HashMap::new();
        for d in ["/usr", "/etc", "/lib", "/home/me/ws", "/home/me/ws/tmp", "/home/me/code", "/home/me/code/lib/x", "/run/user/1000/agentwarden/s/sb1"] {
            m.insert(PathBuf::from(d), Kind::Dir);
        }
        m.insert("/bin".into(), Kind::Symlink("usr/bin".into()));
        m.insert("/dev/null".into(), Kind::Other);
        m.insert("/dev/tty".into(), Kind::Other);
        m.insert("/home/me/.local/bin/claude".into(), Kind::File);
        m.insert("/home/me/link".into(), Kind::Symlink("/home/me/.ssh".into()));
        FakeFs(m)
    }

    fn binds(p: &[Mount]) -> Vec<(String, bool)> {
        p.iter().filter_map(|m| if let Mount::Bind { dst, write, dev: false, .. } = m { Some((dst.display().to_string(), *write)) } else { None }).collect()
    }

    #[test]
    fn only_system_folders_and_grants_are_visible() {
        let grants = vec![
            (PathBuf::from("/home/me/code/lib/x"), false),
            (PathBuf::from("/home/me/code"), true),
            (PathBuf::from("/home/me/ws"), true),
            (PathBuf::from("/home/me/.local/bin/claude"), false),
        ];
        let p = plan(&fs(), &grants, Some(Path::new("/run/user/1000/agentwarden/s/sb1"))).unwrap();
        let b = binds(&p);
        let pos = |s: &str| b.iter().position(|(d, _)| d == s).unwrap_or_else(|| panic!("{s} missing in {b:?}"));
        assert!(b.contains(&("/usr".into(), false)) && b.contains(&("/etc".into(), false)), "system folders read-only");
        assert!(p.contains(&Mount::Symlink { target: "usr/bin".into(), dst: "/bin".into() }), "merged /usr links are recreated");
        assert!(!b.iter().any(|(d, _)| d == "/home/me" || d == "/home" || d == "/run" || d == "/sys" || d == "/var"), "{b:?}");
        assert!(pos("/home/me/code") < pos("/home/me/code/lib/x"), "the nested read-only grant goes on top");
        assert!(!b[pos("/home/me/code/lib/x")].1);
        assert!(b[pos("/home/me/code")].1);
        assert!(p.iter().any(|m| matches!(m, Mount::Tmpfs { dst, .. } if dst == Path::new("/tmp"))), "a private /tmp");
        assert!(!b[pos("/run/user/1000/agentwarden/s/sb1")].1, "the socket folder is read-only");
        assert!(p.contains(&Mount::Proc { dst: "/proc".into() }));
        let devs: Vec<&Mount> = p.iter().filter(|m| matches!(m, Mount::Bind { dev: true, .. })).collect();
        assert_eq!(devs.len(), 2, "only the device files that exist: {devs:?}");
    }

    #[test]
    fn links_missing_paths_and_system_paths_are_refused() {
        let f = fs();
        let e = plan(&f, &[(PathBuf::from("/home/me/link"), true)], None).unwrap_err();
        assert!(e.contains("is a link"), "{e}");
        assert!(plan(&f, &[(PathBuf::from("/home/me/gone"), false)], None).unwrap_err().contains("does not exist"));
        for p in ["/", "/proc/1", "/dev", "/tmp", "/sys/kernel"] {
            assert!(plan(&f, &[(PathBuf::from(p), false)], None).is_err(), "{p}");
        }
        assert!(plan(&f, &[(PathBuf::from("relative"), false)], None).is_err());
        // A grant below /tmp goes on top of the private /tmp, after it.
        let mut f = fs();
        f.0.insert("/tmp/aw-test".into(), Kind::Dir);
        let p = plan(&f, &[(PathBuf::from("/tmp/aw-test"), true)], None).unwrap();
        let tmp = p.iter().position(|m| matches!(m, Mount::Tmpfs { dst, .. } if dst == Path::new("/tmp"))).unwrap();
        let grant = p.iter().position(|m| matches!(m, Mount::Bind { dst, .. } if dst == Path::new("/tmp/aw-test"))).unwrap();
        assert!(tmp < grant);
    }

    #[test]
    fn landlock_rules_follow_the_plan() {
        let p = plan(&fs(), &[(PathBuf::from("/home/me/code"), true), (PathBuf::from("/home/me/code/lib/x"), false)], None).unwrap();
        let r = landlock_rules(&p);
        assert_eq!(r[0], (PathBuf::from("/"), Rights::ListOnly));
        assert!(r.contains(&(PathBuf::from("/home/me/code"), Rights::Write)));
        assert!(r.contains(&(PathBuf::from("/home/me/code/lib/x"), Rights::Read)));
        assert!(r.contains(&(PathBuf::from("/usr"), Rights::Read)));
        assert!(r.contains(&(PathBuf::from("/dev/null"), Rights::Devices)));
        assert!(!r.iter().any(|(p, _)| p == Path::new("/home/me")));
    }
}
