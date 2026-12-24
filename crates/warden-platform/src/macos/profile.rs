//! The Seatbelt (SBPL) profile one sandbox runs under. Pure code: it builds the profile
//! text and its parameters, so it is tested on every OS.
//!
//! Shape of the profile (the same approach as Apple's own service profiles and the
//! Seatbelt profiles of other AI command-line tools):
//! - `(deny default)`: everything not allowed below is refused by the kernel.
//! - System folders needed to run tools are readable (never writable).
//! - Granted folders are readable, or readable and writable.
//! - Only the *metadata* (not the contents, not the listing) of the folders on the way to
//!   an allowed path is readable, so `realpath` and `stat` of parents work.
//! - No network at all, except connecting to the AgentWarden channels named at launch
//!   (Unix sockets by exact path, and exact 127.0.0.1 ports).
//! - Fixed rules come last, so they win over any grant: no `chflags`, no set-uid bits, no
//!   `chown`, no writing to login items or shell start files, no `sudo`/`su`.
//!
//! Every path reaches the profile as a parameter (`sandbox-exec -DNAME=value`, read with
//! `(param "NAME")`), never pasted into the text, so no path can change the profile.
//! Ports are numbers and are written into the text directly.
use std::path::{Path, PathBuf};

/// System folders a sandbox may read (each is used only if it exists). Writing is never
/// allowed here.
pub const SYSTEM_READ: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library/Apple",
    "/Library/Frameworks",
    "/Library/Perl",
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app",
    // Xcode's settings for the whole Mac, which every user can read: the version of the licence that
    // was agreed to, and on GitHub's Mac nothing else. Where the full Xcode is installed, `cc` and
    // `make` refuse to work when they cannot read it.
    "/Library/Preferences/com.apple.dt.Xcode.plist",
    "/opt/homebrew",
    "/opt/local",
    "/private/etc",
    "/private/var/db/timezone",
    "/private/var/db/dyld",
    // /bin/sh reads this link to choose the shell it runs.
    "/private/var/select",
    // Since macOS 13 the system libraries (the dyld shared cache) are in a cryptex on the
    // Preboot volume. Its usual name is below /System (allowed above); Apple's own profiles
    // also allow this name of it.
    "/private/preboot/Cryptexes/OS",
];

/// Single files a sandbox may read (and, for the devices, write).
const DEVICES_RW: &[&str] = &["/dev/null", "/dev/zero", "/dev/tty", "/dev/ptmx"];
const DEVICES_R: &[&str] = &["/dev/random", "/dev/urandom", "/dev/stdin", "/dev/stdout", "/dev/stderr"];

/// The top-level links of macOS (`/tmp` -> `/private/tmp`, ...). Reading a link only
/// reveals where it points.
const TOP_LINKS: &[&str] = &["/tmp", "/var", "/etc"];

/// Below the real home folder, never writable even when a grant covers them: places
/// where a write turns into code that runs later outside the sandbox. Folders.
pub const PROTECTED_HOME_DIRS: &[&str] = &[
    "Library/LaunchAgents",
    "Library/LaunchDaemons",
    ".ssh",
    ".config/fish",
    ".config/git",
    ".oh-my-zsh",
];
/// Same, single files.
pub const PROTECTED_HOME_FILES: &[&str] = &[
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".gitconfig",
];

/// Programs a sandbox may never start (they ask for or use other rights).
pub const DENIED_PROGRAMS: &[&str] = &["/usr/bin/sudo", "/usr/bin/su", "/usr/bin/login", "/usr/bin/osascript", "/usr/bin/security"];

/// Mach services a sandbox may look up. Everything else is refused: no Keychain
/// (com.apple.SecurityServer), no DNS (mDNSResponder), no pasteboard, no launchd jobs,
/// no Apple Events, no preferences daemon.
pub const MACH_SERVICES: &[&str] = &[
    // User and group lookups (getpwuid): almost every tool needs it.
    "com.apple.system.opendirectoryd.libinfo",
    // libnotify, used inside libSystem (time zone changes and similar).
    "com.apple.system.notification_center",
    // Certificate checks for programs that use Apple's TLS (for example Go programs).
    "com.apple.trustd.agent",
];

#[derive(Debug, Clone, Default)]
pub struct ProfileSpec {
    /// Granted read-only folders or files (real paths, no links).
    pub read: Vec<PathBuf>,
    /// Granted read/write folders or files (real paths, no links).
    pub write: Vec<PathBuf>,
    /// Unix sockets the sandbox may connect to (the AgentWarden channels).
    pub sockets: Vec<PathBuf>,
    /// 127.0.0.1 / ::1 ports the sandbox may connect to (AgentWarden's own). There is no
    /// way to let a sandbox listen: a listening sandbox could be reached by any program on
    /// this Mac, past the proxy.
    pub connect_ports: Vec<u16>,
    /// The terminal the sandbox writes its output to (the pty's slave side).
    pub tty: Option<PathBuf>,
    /// A path only this launch's profile allows reading, used to tell which processes
    /// belong to it (see `marker_paths`).
    pub marker: Option<String>,
    /// The real home folder, for the fixed write-protected places below it.
    pub home: Option<PathBuf>,
    /// System folders to read (normally `SYSTEM_READ` filtered to those that exist).
    pub system: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Profile {
    pub text: String,
    /// `-D` parameters: (name, value).
    pub params: Vec<(String, String)>,
}

impl Profile {
    /// The `sandbox-exec` arguments before the program: `-p <text> -DNAME=value ...`.
    pub fn args(&self) -> Vec<String> {
        let mut v = vec!["-p".to_string(), self.text.clone()];
        v.extend(self.params.iter().map(|(k, val)| format!("-D{k}={val}")));
        v
    }
}

/// The two marker paths of a launch: the profile allows reading the first and not the
/// second. A process is this launch's when Seatbelt says it is sandboxed, may read the
/// first and may not read the second (a broad "read everything" profile allows both, a
/// strict foreign one allows neither). Nothing exists at these paths, and nothing can be
/// created there without administrator rights.
pub fn marker_paths(nonce: &str) -> (String, String) {
    (format!("/agentwarden-seatbelt/{nonce}"), format!("/agentwarden-seatbelt/{nonce}-not"))
}

struct Builder {
    params: Vec<(String, String)>,
}

impl Builder {
    fn param(&mut self, prefix: &str, value: &str) -> String {
        let name = format!("{prefix}_{}", self.params.len());
        self.params.push((name.clone(), value.to_string()));
        format!("(param \"{name}\")")
    }
}

fn path_str(p: &Path) -> anyhow::Result<&str> {
    let s = p.to_str().ok_or_else(|| anyhow::anyhow!("path is not valid UTF-8: {}", p.display()))?;
    if !s.starts_with('/') {
        anyhow::bail!("path is not absolute: {s}");
    }
    if s.contains('\0') {
        anyhow::bail!("path contains a NUL character");
    }
    Ok(s)
}

/// Every folder on the way to `p`, without `/` and without `p` itself.
pub fn ancestors(p: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = p.ancestors().skip(1).filter(|a| a.as_os_str().len() > 1).map(Path::to_path_buf).collect();
    v.reverse();
    v
}

/// Builds the profile. Paths must already be real (links resolved) and absolute; grants
/// and sockets that are not are refused, so a profile is never weaker than asked.
pub fn build(spec: &ProfileSpec) -> anyhow::Result<Profile> {
    let mut b = Builder { params: vec![] };
    let mut t = String::new();
    let mut line = |s: &str| {
        t.push_str(s);
        t.push('\n');
    };
    line("(version 1)");
    line("(deny default)");
    line("; processes: children inherit this profile and cannot leave it");
    line("(allow process-fork)");
    line("(allow process-exec)");
    line("(allow signal (target same-sandbox))");
    line("(allow process-info* (target same-sandbox))");
    line("(allow sysctl-read)");
    line("(allow ipc-posix-sem)");
    line("(allow pseudo-tty)");
    let mach: Vec<String> = MACH_SERVICES.iter().map(|m| format!("(global-name \"{m}\")")).collect();
    line(&format!("(allow mach-lookup {})", mach.join(" ")));

    line("; devices");
    let rw: Vec<String> = DEVICES_RW.iter().map(|d| format!("(literal \"{d}\")")).collect();
    line(&format!("(allow file-read* file-write-data file-ioctl {})", rw.join(" ")));
    let r: Vec<String> = DEVICES_R.iter().map(|d| format!("(literal \"{d}\")")).collect();
    line(&format!("(allow file-read* {})", r.join(" ")));
    line("(allow file-read* file-write-data (subpath \"/dev/fd\"))");
    line("; terminals the sandbox opens itself carry a kernel extension token");
    line("(allow file-read* file-write-data file-ioctl (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))");
    if let Some(tty) = &spec.tty {
        let p = b.param("TTY", path_str(tty)?);
        line(&format!("(allow file-read* file-write-data file-ioctl (literal {p}))"));
    }

    // Metadata of the folders on the way to everything allowed.
    let mut anc: Vec<PathBuf> = vec![];
    let all: Vec<&PathBuf> = spec.system.iter().chain(&spec.read).chain(&spec.write).chain(&spec.sockets).chain(spec.tty.iter()).collect();
    for p in &all {
        path_str(p)?;
        for a in ancestors(p) {
            if !anc.contains(&a) {
                anc.push(a);
            }
        }
    }
    line("; the folders on the way: metadata only (no contents, no listing). The one exception is");
    line("; the top folder itself: macOS 26 refuses to start any program that cannot list \"/\"");
    line("; (seen on GitHub's macos-latest: deny file-read-data /, then signal 6). Listing it shows");
    line("; only the names of the top folders, which every Mac has; their contents stay closed.");
    line("(allow file-read-metadata file-read-data (literal \"/\"))");
    let links: Vec<String> = TOP_LINKS.iter().map(|d| format!("(literal \"{d}\")")).collect();
    line(&format!("(allow file-read* {})", links.join(" ")));
    for a in &anc {
        let p = b.param("ANC", path_str(a)?);
        line(&format!("(allow file-read-metadata (literal {p}))"));
    }

    line("; system folders: read and run, never write");
    for s in &spec.system {
        let p = b.param("SYS", path_str(s)?);
        line(&format!("(allow file-read* file-map-executable (subpath {p}))"));
    }

    line("; granted folders");
    for g in &spec.read {
        let p = b.param("READ", path_str(g)?);
        line(&format!("(allow file-read* file-map-executable (subpath {p}))"));
    }
    for g in &spec.write {
        let p = b.param("WRITE", path_str(g)?);
        line(&format!("(allow file-read* file-write* file-map-executable (subpath {p}))"));
    }

    line("; network: nothing, except this sandbox's own AgentWarden channels");
    for s in &spec.sockets {
        let p = b.param("SOCK", path_str(s)?);
        line(&format!("(allow network-outbound (remote unix-socket (path-literal {p})))"));
        line(&format!("(allow file-read-metadata (literal {p}))"));
    }
    for port in &spec.connect_ports {
        if *port == 0 {
            anyhow::bail!("port 0 is not a port");
        }
        line(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))"));
    }

    if let Some(m) = &spec.marker {
        let (yes, _no) = marker_paths(m);
        let p = b.param("MARKER", &yes);
        line("; tells AgentWarden which processes belong to this launch");
        line(&format!("(allow file-read-data (literal {p}))"));
    }

    line("; fixed rules, last so that no grant can loosen them");
    line("(deny file-write-flags file-write-setugid file-write-owner)");
    if let Some(home) = &spec.home {
        // Joined with "/" by hand: these are macOS paths on every OS this code is tested on.
        let home = path_str(home)?.trim_end_matches('/');
        for d in PROTECTED_HOME_DIRS {
            let p = b.param("PROTECT", &format!("{home}/{d}"));
            line(&format!("(deny file-write* (subpath {p}))"));
        }
        for f in PROTECTED_HOME_FILES {
            let p = b.param("PROTECT", &format!("{home}/{f}"));
            line(&format!("(deny file-write* (literal {p}))"));
        }
    }
    let progs: Vec<String> = DENIED_PROGRAMS.iter().map(|d| format!("(literal \"{d}\")")).collect();
    line(&format!("(deny process-exec {})", progs.join(" ")));
    Ok(Profile { text: t, params: b.params })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ProfileSpec {
        ProfileSpec {
            read: vec!["/Users/me/code".into()],
            write: vec!["/Users/me/Library/Application Support/AgentWarden/sb1/ws".into()],
            sockets: vec!["/Users/me/Library/Application Support/AgentWarden/run/sb1-proxy.sock".into()],
            connect_ports: vec![50123],
            tty: Some("/dev/ttys007".into()),
            marker: Some("abc123".into()),
            home: Some("/Users/me".into()),
            system: vec!["/usr".into(), "/System".into()],
        }
    }

    fn param_of<'a>(p: &'a Profile, value: &str) -> &'a str {
        &p.params.iter().find(|(_, v)| v == value).unwrap_or_else(|| panic!("no param for {value}: {:?}", p.params)).0
    }

    #[test]
    fn starts_closed_and_ends_with_the_fixed_rules() {
        let p = build(&spec()).unwrap();
        let lines: Vec<&str> = p.text.lines().collect();
        assert_eq!(lines[0], "(version 1)");
        assert_eq!(lines[1], "(deny default)");
        // Nothing allows network in general, file access in general or every mach service.
        for bad in ["(allow network*", "(allow network-outbound)", "(allow file-read*)", "(allow file-write*)", "(allow default", "(allow mach-lookup)", "(allow user-preference", "(allow system-socket", "(allow appleevent", "(allow lsopen", "(allow job-creation", "network-bind", "network-inbound"] {
            assert!(!p.text.contains(bad), "{bad} in profile:\n{}", p.text);
        }
        // The fixed denies come after every allow, so they win.
        let last_allow = lines.iter().rposition(|l| l.starts_with("(allow")).unwrap();
        let first_fixed = lines.iter().position(|l| l.starts_with("(deny file-write-flags")).unwrap();
        assert!(first_fixed > last_allow);
        assert!(lines.last().unwrap().starts_with("(deny process-exec"));
    }

    #[test]
    fn paths_only_reach_the_profile_as_parameters() {
        let mut s = spec();
        // A hostile folder name cannot close the string and add a rule.
        let evil = "/Users/me/x\") (allow default) (\"";
        s.write.push(evil.into());
        let p = build(&s).unwrap();
        assert!(!p.text.contains("/Users/me"), "{}", p.text);
        assert!(!p.text.contains("(allow default)"));
        let name = param_of(&p, evil);
        assert!(p.text.contains(&format!("(allow file-read* file-write* file-map-executable (subpath (param \"{name}\")))")));
        // Names are unique.
        let mut names: Vec<&String> = p.params.iter().map(|(k, _)| k).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), p.params.len());
        // Arguments for sandbox-exec.
        let args = p.args();
        assert_eq!(args[0], "-p");
        assert!(args.contains(&format!("-D{name}={evil}")));
    }

    #[test]
    fn grants_read_and_write_as_asked() {
        let p = build(&spec()).unwrap();
        let r = param_of(&p, "/Users/me/code");
        assert!(p.text.contains(&format!("(allow file-read* file-map-executable (subpath (param \"{r}\")))")));
        assert!(!p.text.contains(&format!("file-write* file-map-executable (subpath (param \"{r}\"))")));
        let w = param_of(&p, "/Users/me/Library/Application Support/AgentWarden/sb1/ws");
        assert!(p.text.contains(&format!("(allow file-read* file-write* file-map-executable (subpath (param \"{w}\")))")));
        for sys in ["/usr", "/System"] {
            let n = param_of(&p, sys);
            assert!(p.text.contains(&format!("(allow file-read* file-map-executable (subpath (param \"{n}\")))")));
        }
    }

    #[test]
    fn parents_get_metadata_only() {
        let p = build(&spec()).unwrap();
        for a in ["/Users", "/Users/me", "/Users/me/Library", "/Users/me/Library/Application Support"] {
            let n = param_of(&p, a);
            assert!(p.text.contains(&format!("(allow file-read-metadata (literal (param \"{n}\")))")), "{a}");
            // ... and nothing more.
            assert_eq!(p.text.matches(&format!("(param \"{n}\")")).count(), 1, "{a}");
        }
        assert_eq!(ancestors(Path::new("/a/b/c")), vec![PathBuf::from("/a"), PathBuf::from("/a/b")]);
        assert!(ancestors(Path::new("/a")).is_empty());
    }

    #[test]
    fn network_only_to_the_named_channels() {
        let p = build(&spec()).unwrap();
        let sock = param_of(&p, "/Users/me/Library/Application Support/AgentWarden/run/sb1-proxy.sock");
        assert!(p.text.contains(&format!("(allow network-outbound (remote unix-socket (path-literal (param \"{sock}\"))))")));
        assert!(p.text.contains("(allow network-outbound (remote ip \"localhost:50123\"))"));
        let rules = |p: &Profile| p.text.lines().filter(|l| !l.starts_with(';') && l.contains("network")).map(str::to_string).collect::<Vec<_>>();
        assert_eq!(rules(&p).len(), 2, "{:?}", rules(&p));
        let mut s = spec();
        s.sockets.clear();
        s.connect_ports.clear();
        let p = build(&s).unwrap();
        assert!(rules(&p).is_empty(), "{:?}", rules(&p));
        s.connect_ports = vec![0];
        assert!(build(&s).is_err());
    }

    #[test]
    fn terminal_access_is_limited_to_its_own_pty() {
        let p = build(&spec()).unwrap();
        let tty = param_of(&p, "/dev/ttys007");
        assert!(p.text.contains(&format!("(allow file-read* file-write-data file-ioctl (literal (param \"{tty}\")))")));
        // Other terminals (the user's own Terminal windows) only with the kernel's token
        // for terminals the sandbox opened itself.
        for l in p.text.lines().filter(|l| l.contains("ttys")) {
            assert!(l.contains("(param") || l.contains("(extension \"com.apple.sandbox.pty\")"), "{l}");
        }
    }

    #[test]
    fn fixed_rules_protect_login_items_and_shell_files() {
        let p = build(&spec()).unwrap();
        for d in PROTECTED_HOME_DIRS {
            let n = param_of(&p, &format!("/Users/me/{d}"));
            assert!(p.text.contains(&format!("(deny file-write* (subpath (param \"{n}\")))")));
        }
        for f in PROTECTED_HOME_FILES {
            let n = param_of(&p, &format!("/Users/me/{f}"));
            assert!(p.text.contains(&format!("(deny file-write* (literal (param \"{n}\")))")));
        }
        assert!(p.text.contains("(literal \"/usr/bin/sudo\")"));
    }

    #[test]
    fn marker_is_allowed_and_its_twin_is_not() {
        let p = build(&spec()).unwrap();
        let (yes, no) = marker_paths("abc123");
        let n = param_of(&p, &yes);
        assert!(p.text.contains(&format!("(allow file-read-data (literal (param \"{n}\")))")));
        assert!(p.params.iter().all(|(_, v)| v != &no));
    }

    #[test]
    fn refuses_relative_paths() {
        let mut s = spec();
        s.read.push("relative/path".into());
        assert!(build(&s).is_err());
    }
}
