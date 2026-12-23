//! Start at login on macOS: a per-user launchd LaunchAgent (`~/Library/LaunchAgents`,
//! no administrator rights), and taking it away again.
//!
//! The file functions take the folder to write to, so tests use a temporary folder and
//! never the real `~/Library/LaunchAgents`. Loading into launchd (`launchctl bootstrap` /
//! `bootout` in the user's GUI domain) is separate and is never called by a test.
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// The label AgentWarden's login item uses.
pub const LABEL: &str = "dev.agentwarden.tray";

#[derive(Debug, Clone)]
pub struct Agent {
    pub label: String,
    /// The program and its arguments (absolute program path).
    pub program: Vec<String>,
    /// What the program finds in its environment besides what launchd gives every program.
    pub env: Vec<(String, String)>,
    /// Where launchd writes the program's output (optional).
    pub log: Option<PathBuf>,
    /// Restart the program when it crashes (not when it quits normally).
    pub keep_alive_on_crash: bool,
}

fn xml(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            // Not allowed in XML 1.0 at all.
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => o.push(c),
        }
    }
    o
}

fn valid_label(l: &str) -> bool {
    !l.is_empty() && l.len() <= 128 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_') && !l.starts_with('.')
}

/// The property list for `a`.
pub fn plist(a: &Agent) -> Result<String> {
    if !valid_label(&a.label) {
        bail!("invalid launchd label {:?}", a.label);
    }
    let Some(first) = a.program.first() else { bail!("no program given") };
    if !first.starts_with('/') {
        bail!("the program must be an absolute path: {first}");
    }
    let mut s = String::from(concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
        "<plist version=\"1.0\">\n<dict>\n",
    ));
    s.push_str(&format!("  <key>Label</key>\n  <string>{}</string>\n", xml(&a.label)));
    s.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for p in &a.program {
        s.push_str(&format!("    <string>{}</string>\n", xml(p)));
    }
    s.push_str("  </array>\n");
    if !a.env.is_empty() {
        s.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
        for (k, v) in &a.env {
            s.push_str(&format!("    <key>{}</key>\n    <string>{}</string>\n", xml(k), xml(v)));
        }
        s.push_str("  </dict>\n");
    }
    s.push_str("  <key>RunAtLoad</key>\n  <true/>\n");
    // Only in the person's graphical session, never at the login window or over SSH.
    s.push_str("  <key>LimitLoadToSessionType</key>\n  <string>Aqua</string>\n");
    s.push_str("  <key>ProcessType</key>\n  <string>Interactive</string>\n");
    if a.keep_alive_on_crash {
        s.push_str("  <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n");
        s.push_str("  <key>ThrottleInterval</key>\n  <integer>30</integer>\n");
    }
    if let Some(log) = &a.log {
        let l = xml(&log.to_string_lossy());
        s.push_str(&format!("  <key>StandardOutPath</key>\n  <string>{l}</string>\n  <key>StandardErrorPath</key>\n  <string>{l}</string>\n"));
    }
    s.push_str("</dict>\n</plist>\n");
    Ok(s)
}

/// `~/Library/LaunchAgents` for the given home folder.
pub fn default_dir(home: &Path) -> PathBuf {
    home.join("Library").join("LaunchAgents")
}

pub fn plist_path(dir: &Path, label: &str) -> PathBuf {
    dir.join(format!("{label}.plist"))
}

/// Writes (or replaces) the LaunchAgent file in `dir`, atomically, readable by the user
/// only for writing (0644 like every LaunchAgent). Running it twice gives the same file, which is
/// not touched the second time: macOS tells the person about a new login item.
pub fn install(dir: &Path, a: &Agent) -> Result<PathBuf> {
    let text = plist(a)?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = plist_path(dir, &a.label);
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if md.file_type().is_symlink() {
            bail!("{} is a link; refusing to write through it", path.display());
        }
    }
    if std::fs::read(&path).is_ok_and(|there| there == text.as_bytes()) {
        return Ok(path);
    }
    let tmp = dir.join(format!(".{}.plist.tmp-{}", a.label, std::process::id()));
    std::fs::write(&tmp, text.as_bytes()).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("replacing {}", path.display()));
    }
    Ok(path)
}

/// Whether the LaunchAgent file exists in `dir` and is ours (same label inside).
pub fn installed(dir: &Path, label: &str) -> bool {
    std::fs::read_to_string(plist_path(dir, label)).map(|s| s.contains(&format!("<string>{}</string>", xml(label)))).unwrap_or(false)
}

/// Removes the LaunchAgent file from `dir`. Missing is fine. A file with that name that
/// is not ours (different label inside) is left alone and reported.
pub fn uninstall(dir: &Path, label: &str) -> Result<bool> {
    let path = plist_path(dir, label);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        Ok(md) if md.file_type().is_symlink() => {
            std::fs::remove_file(&path)?;
            return Ok(true);
        }
        Ok(_) => {}
    }
    if !installed(dir, label) {
        bail!("{} was not written by AgentWarden; left unchanged", path.display());
    }
    std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    Ok(true)
}

/// Whether launchd has `label` loaded in the user's GUI session (`launchctl print`).
/// Never called by tests.
#[cfg(target_os = "macos")]
pub fn loaded(label: &str) -> bool {
    let uid = unsafe { libc::getuid() };
    valid_label(label)
        && std::process::Command::new("/bin/launchctl")
            .arg("print")
            .arg(format!("gui/{uid}/{label}"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// Loads the LaunchAgent into the user's GUI session now (`launchctl bootstrap gui/<uid>`).
/// The caller unloads an earlier copy first. launchctl's error texts differ between macOS
/// versions ("5: Input/output error", "17: File exists", "37: Operation already in
/// progress"), so a failure counts as loaded only when `launchctl print` finds the label;
/// a job that is still stopping is waited for briefly. Never called by tests.
#[cfg(target_os = "macos")]
pub fn load(path: &Path) -> Result<()> {
    let uid = unsafe { libc::getuid() };
    let label = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string();
    let mut last = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let out = std::process::Command::new("/bin/launchctl").arg("bootstrap").arg(format!("gui/{uid}")).arg(path).output().context("running launchctl")?;
        if out.status.success() {
            return Ok(());
        }
        last = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if loaded(&label) {
            return Ok(());
        }
    }
    bail!("launchctl bootstrap failed: {last}")
}

/// Stops and unloads the LaunchAgent (`launchctl bootout gui/<uid>/<label>`). `Ok(true)`:
/// it was loaded and is now stopped; `Ok(false)`: it was not loaded. Never called by tests.
#[cfg(target_os = "macos")]
pub fn unload(label: &str) -> Result<bool> {
    if !valid_label(label) {
        bail!("invalid launchd label {label:?}");
    }
    if !loaded(label) {
        return Ok(false);
    }
    let uid = unsafe { libc::getuid() };
    let out = std::process::Command::new("/bin/launchctl").arg("bootout").arg(format!("gui/{uid}/{label}")).output().context("running launchctl")?;
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && !(err.contains("No such process") || err.contains("Could not find")) && loaded(label) {
        bail!("launchctl bootout failed: {}", err.trim());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("aw-launchd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn agent() -> Agent {
        Agent { label: LABEL.into(), program: vec!["/Users/me/Applications/AgentWarden/warden-tray".into(), "--data".into(), "/Users/me/A & B <c>".into()], env: vec![("PATH".into(), "/Users/me/<my> tools:/usr/bin".into())], log: Some("/Users/me/Library/Logs/AgentWarden/tray.log".into()), keep_alive_on_crash: true }
    }

    #[test]
    fn plist_is_escaped_and_complete() {
        let p = plist(&agent()).unwrap();
        assert!(p.starts_with("<?xml"));
        assert!(p.contains("<string>dev.agentwarden.tray</string>"));
        assert!(p.contains("<string>/Users/me/A &amp; B &lt;c&gt;</string>"));
        assert!(p.contains("  <key>EnvironmentVariables</key>\n  <dict>\n    <key>PATH</key>\n    <string>/Users/me/&lt;my&gt; tools:/usr/bin</string>\n  </dict>\n"));
        assert!(p.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(p.contains("<key>SuccessfulExit</key>\n    <false/>"));
        assert!(p.contains("<string>Aqua</string>"));
        assert!(!p.contains("A & B"));
        let mut a = agent();
        a.label = "../evil".into();
        assert!(plist(&a).is_err());
        let mut a = agent();
        a.program = vec!["relative".into()];
        assert!(plist(&a).is_err());
        a.program.clear();
        assert!(plist(&a).is_err());
    }

    #[test]
    fn install_twice_then_uninstall() {
        let dir = tmp("install");
        let a = agent();
        let p1 = install(&dir, &a).unwrap();
        let first = std::fs::read(&p1).unwrap();
        let p2 = install(&dir, &a).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(std::fs::read(&p2).unwrap(), first);
        assert!(installed(&dir, LABEL));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary files left behind");
        assert!(uninstall(&dir, LABEL).unwrap());
        assert!(!p1.exists());
        assert!(!uninstall(&dir, LABEL).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstall_leaves_a_foreign_file_alone() {
        let dir = tmp("foreign");
        std::fs::create_dir_all(&dir).unwrap();
        let p = plist_path(&dir, LABEL);
        std::fs::write(&p, "<plist><dict><key>Label</key><string>com.someone.else</string></dict></plist>").unwrap();
        assert!(uninstall(&dir, LABEL).is_err());
        assert!(p.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_dir_is_the_users_launch_agents() {
        assert_eq!(default_dir(Path::new("/Users/me")), PathBuf::from("/Users/me/Library/LaunchAgents"));
    }
}
