//! Starting AgentWarden at login, per user, without administrator rights.
//!
//! macOS: a LaunchAgent in `~/Library/LaunchAgents` ([`mac`], through
//! `warden_platform::macos::launchd`), loaded into the person's login session with
//! `launchctl bootstrap`.
//!
//! Linux (and other systemd systems): Preferred: a systemd user service (`~/.config/systemd/user/agentwarden.service`,
//! enabled for `default.target`), which also restarts the daemon if it fails. Where no
//! systemd user manager runs, an XDG autostart entry (`~/.config/autostart/
//! agentwarden.desktop`) starts it when the desktop session starts. Never both, so the
//! daemon never starts twice. On Windows, Setup.ps1 handles autostart; this module is not
//! used there.
//!
//! Every function takes the folders it writes to, so tests use temporary ones (safety
//! rule: no test touches the real autostart).
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub const UNIT: &str = "agentwarden.service";
pub const DESKTOP: &str = "agentwarden.desktop";

/// Where the files go.
#[derive(Debug, Clone)]
pub struct Target {
    /// ~/.config/systemd/user
    pub systemd_dir: PathBuf,
    /// ~/.config/autostart
    pub xdg_dir: PathBuf,
}

impl Target {
    /// The real folders of this user ($XDG_CONFIG_HOME or ~/.config).
    pub fn for_user() -> Result<Self> {
        let config = match std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute()) {
            Some(c) => c,
            None => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(".config"),
        };
        Ok(Self { systemd_dir: config.join("systemd").join("user"), xdg_dir: config.join("autostart") })
    }
}

/// How to start the daemon: the program and its arguments.
#[derive(Debug, Clone)]
pub struct Launch {
    pub exe: PathBuf,
    pub args: Vec<String>,
}

/// One argument for a systemd unit's ExecStart (systemd.service(5), "Command lines"):
/// double quotes, backslash escapes, `%` and `$` doubled so they are not specifiers or
/// variables.
fn unit_quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                o.push('\\');
                o.push(c);
            }
            '%' => o.push_str("%%"),
            '$' => o.push_str("$$"),
            '\n' | '\r' => o.push(' '),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// One argument for a desktop entry's Exec key (Desktop Entry Specification, "The Exec
/// key"): double quotes; `"`, `` ` ``, `$` and `\` escaped; `%` doubled.
fn desktop_quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            // The string escapes apply first, so a backslash is written as four.
            '\\' => o.push_str("\\\\\\\\"),
            '"' | '`' | '$' => {
                o.push_str("\\\\");
                o.push(c);
            }
            '%' => o.push_str("%%"),
            '\n' | '\r' => o.push(' '),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn unit_text(l: &Launch) -> String {
    let exec: Vec<String> = std::iter::once(l.exe.display().to_string()).chain(l.args.iter().cloned()).map(|a| unit_quote(&a)).collect();
    format!(
        "# Written by AgentWarden (wardend --install-autostart). Remove with: wardend --uninstall-autostart\n\
         [Unit]\n\
         Description=AgentWarden: local safety layer for AI agents\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exec.join(" ")
    )
}

pub fn desktop_text(l: &Launch) -> String {
    let exec: Vec<String> = std::iter::once(l.exe.display().to_string()).chain(l.args.iter().cloned()).map(|a| desktop_quote(&a)).collect();
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=AgentWarden\n\
         Comment=Local safety layer for AI agents (written by wardend --install-autostart)\n\
         Exec={}\n\
         Terminal=false\n\
         NoDisplay=true\n\
         X-GNOME-Autostart-enabled=true\n",
        exec.join(" ")
    )
}

/// What `install` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Installed {
    /// The systemd user unit was written (and enabled when `systemctl` was given).
    Systemd(PathBuf),
    /// The XDG autostart entry was written.
    Xdg(PathBuf),
}

/// `systemctl --user ...`; returns whether it worked. Tests pass a stand-in.
pub type Systemctl<'a> = &'a dyn Fn(&[&str]) -> bool;

/// The real `systemctl --user`.
pub fn real_systemctl(args: &[&str]) -> bool {
    std::process::Command::new("systemctl").arg("--user").args(args).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success())
}

fn write_new(p: &Path, text: &str) -> Result<()> {
    if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("{} is a link; remove it first", p.display());
    }
    let dir = p.parent().unwrap();
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, p).with_context(|| format!("writing {}", p.display()))
}

/// Writes the systemd unit and enables it if the user's systemd manager answers;
/// otherwise writes the XDG autostart entry. Removes the other kind, so only one is there.
pub fn install(t: &Target, l: &Launch, systemctl: Systemctl) -> Result<Installed> {
    let unit = t.systemd_dir.join(UNIT);
    let desktop = t.xdg_dir.join(DESKTOP);
    if systemctl(&["is-system-running"]) || systemctl(&["show-environment"]) {
        write_new(&unit, &unit_text(l))?;
        if !systemctl(&["daemon-reload"]) || !systemctl(&["enable", UNIT]) {
            let _ = std::fs::remove_file(&unit);
            bail!("systemctl --user could not enable {UNIT}");
        }
        let _ = std::fs::remove_file(&desktop);
        return Ok(Installed::Systemd(unit));
    }
    write_new(&desktop, &desktop_text(l))?;
    Ok(Installed::Xdg(desktop))
}

/// Removes both kinds (and disables the unit). Returns what was removed.
pub fn uninstall(t: &Target, systemctl: Systemctl) -> Result<Vec<PathBuf>> {
    let mut removed = vec![];
    let unit = t.systemd_dir.join(UNIT);
    if unit.exists() {
        let _ = systemctl(&["disable", UNIT]);
        std::fs::remove_file(&unit).with_context(|| format!("removing {}", unit.display()))?;
        let _ = systemctl(&["daemon-reload"]);
        removed.push(unit);
    }
    let desktop = t.xdg_dir.join(DESKTOP);
    if desktop.exists() {
        std::fs::remove_file(&desktop).with_context(|| format!("removing {}", desktop.display()))?;
        removed.push(desktop);
    }
    Ok(removed)
}

/// macOS: a per-user LaunchAgent that starts the daemon when the person logs in and starts
/// it again if it crashes. The file functions take the folder, so tests use a temporary one;
/// loading into launchd is passed in, so no test calls `launchctl`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub mod mac {
    use super::Launch;
    use anyhow::{Context, Result};
    use std::path::{Path, PathBuf};
    use warden_platform::macos::launchd;

    /// The daemon's own label (the tray's is `launchd::LABEL`).
    pub const LABEL: &str = "dev.agentwarden.daemon";

    pub fn agent(l: &Launch, log: Option<PathBuf>) -> launchd::Agent {
        let program = std::iter::once(l.exe.display().to_string()).chain(l.args.iter().cloned()).collect();
        launchd::Agent { label: LABEL.into(), program, log, keep_alive_on_crash: true }
    }

    /// Writes the LaunchAgent into `dir` and loads it. A file that cannot be loaded is
    /// removed again, so "starts at login" is never claimed for a file launchd refused.
    pub fn install(dir: &Path, l: &Launch, log: Option<PathBuf>, load: &dyn Fn(&Path) -> Result<()>) -> Result<PathBuf> {
        let path = launchd::install(dir, &agent(l, log))?;
        if let Err(e) = load(&path) {
            let _ = launchd::uninstall(dir, LABEL);
            return Err(e).context("launchd did not accept the login item");
        }
        Ok(path)
    }

    /// Unloads and removes the LaunchAgent. A file with that name that AgentWarden did not
    /// write is left alone (an error). Returns the file it removed.
    pub fn uninstall(dir: &Path, unload: &dyn Fn(&str) -> Result<()>) -> Result<Option<PathBuf>> {
        let path = launchd::plist_path(dir, LABEL);
        if !launchd::installed(dir, LABEL) && std::fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        if launchd::installed(dir, LABEL) {
            unload(LABEL)?;
        }
        Ok(launchd::uninstall(dir, LABEL)?.then_some(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn macos_login_item_is_written_loaded_and_removed() {
        let dir = std::env::temp_dir().join(format!("aw-autostart-mac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let calls = RefCell::new(vec![]);
        let load = |p: &Path| {
            calls.borrow_mut().push(format!("load {}", p.display()));
            Ok(())
        };
        let unload = |l: &str| {
            calls.borrow_mut().push(format!("unload {l}"));
            Ok(())
        };
        let l = Launch { exe: PathBuf::from("/Applications/AgentWarden/wardend"), args: vec!["--data".into(), "/Users/me/Library/Application Support/AgentWarden".into(), "--port".into(), "7878".into()] };
        let p = mac::install(&dir, &l, Some(PathBuf::from("/Users/me/aw.log")), &load).unwrap();
        assert_eq!(p, dir.join("dev.agentwarden.daemon.plist"));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("<string>/Applications/AgentWarden/wardend</string>\n    <string>--data</string>\n    <string>/Users/me/Library/Application Support/AgentWarden</string>"), "{text}");
        assert!(text.contains("<key>RunAtLoad</key>"));
        assert_eq!(calls.borrow().as_slice(), [format!("load {}", p.display())]);
        assert_eq!(mac::uninstall(&dir, &unload).unwrap(), Some(p.clone()));
        assert!(!p.exists());
        assert_eq!(calls.borrow().last().map(String::as_str), Some("unload dev.agentwarden.daemon"));
        assert_eq!(mac::uninstall(&dir, &unload).unwrap(), None, "nothing left to remove");

        // launchd refusing the file: nothing is left behind.
        let refuse = |_: &Path| Err(anyhow::anyhow!("bootstrap failed"));
        assert!(mac::install(&dir, &l, None, &refuse).is_err());
        assert!(!p.exists());

        // A file of the same name that AgentWarden did not write stays.
        std::fs::write(&p, "<plist><dict><key>Label</key><string>com.someone.else</string></dict></plist>").unwrap();
        assert!(mac::uninstall(&dir, &unload).is_err());
        assert!(p.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tmp(name: &str) -> Target {
        let base = std::env::temp_dir().join(format!("aw-autostart-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        Target { systemd_dir: base.join("systemd/user"), xdg_dir: base.join("autostart") }
    }

    fn launch() -> Launch {
        Launch { exe: PathBuf::from("/opt/Agent Warden/wardend"), args: vec!["--data".into(), "/home/me/aw 100%$HOME".into()] }
    }

    #[test]
    fn quoting_follows_each_format() {
        assert_eq!(unit_quote("/opt/a b/x"), "\"/opt/a b/x\"");
        assert_eq!(unit_quote("100%$HOME\"\\"), "\"100%%$$HOME\\\"\\\\\"");
        assert_eq!(desktop_quote("a $b \"c\" %d"), "\"a \\\\$b \\\\\"c\\\\\" %%d\"");
        let u = unit_text(&launch());
        assert!(u.contains("ExecStart=\"/opt/Agent Warden/wardend\" \"--data\" \"/home/me/aw 100%%$$HOME\""), "{u}");
        assert!(u.contains("WantedBy=default.target"));
        assert!(desktop_text(&launch()).contains("Exec=\"/opt/Agent Warden/wardend\""));
    }

    #[test]
    fn systemd_when_it_answers_and_only_one_kind_at_a_time() {
        let t = tmp("sd");
        let calls = RefCell::new(vec![]);
        let ok = |a: &[&str]| {
            calls.borrow_mut().push(a.join(" "));
            true
        };
        // An earlier XDG entry goes when the unit is written.
        std::fs::create_dir_all(&t.xdg_dir).unwrap();
        std::fs::write(t.xdg_dir.join(DESKTOP), "old").unwrap();
        let r = install(&t, &launch(), &ok).unwrap();
        assert_eq!(r, Installed::Systemd(t.systemd_dir.join(UNIT)));
        assert!(!t.xdg_dir.join(DESKTOP).exists());
        assert!(calls.borrow().iter().any(|c| c == "enable agentwarden.service"));
        let removed = uninstall(&t, &ok).unwrap();
        assert_eq!(removed, vec![t.systemd_dir.join(UNIT)]);
        assert!(calls.borrow().iter().any(|c| c == "disable agentwarden.service"));
        let _ = std::fs::remove_dir_all(t.systemd_dir.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn xdg_autostart_without_a_systemd_user_manager() {
        let t = tmp("xdg");
        let no = |_: &[&str]| false;
        let r = install(&t, &launch(), &no).unwrap();
        assert_eq!(r, Installed::Xdg(t.xdg_dir.join(DESKTOP)));
        assert!(!t.systemd_dir.join(UNIT).exists());
        assert_eq!(uninstall(&t, &no).unwrap(), vec![t.xdg_dir.join(DESKTOP)]);
        assert!(uninstall(&t, &no).unwrap().is_empty(), "nothing left to remove");
        let _ = std::fs::remove_dir_all(t.xdg_dir.parent().unwrap());
    }
}
