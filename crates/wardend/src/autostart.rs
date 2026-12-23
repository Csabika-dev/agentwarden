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
use std::ffi::OsStr;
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

/// How to start the daemon: the program, its arguments, and what it finds in its environment.
#[derive(Debug, Clone)]
pub struct Launch {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// In the environment of a daemon that systemd or launchd started at login. (Not an option: an
/// older version, which an entry may start after a downgrade, would refuse it.)
pub const AT_LOGIN: &str = "WARDEN_AT_LOGIN";

impl Launch {
    /// This program, for a login. systemd and launchd find programs only in the system's own
    /// folders; Node.js and AI tools are often somewhere else (nvm, npm, Homebrew). So the entry
    /// names the folders of the terminal in which it is made.
    pub fn this_program(data: &Path, port: u16) -> Result<Self> {
        let exe = std::env::current_exe()?;
        let mut env = vec![(AT_LOGIN.to_string(), "1".to_string())];
        env.extend(std::env::var_os("PATH").and_then(|p| lasting_path(&p)).map(|p| ("PATH".to_string(), p)));
        Ok(Self { args: daemon_args(data, port, &exe), env, exe })
    }
}

/// The folders of a PATH that may stand in a file that is read at every login from now on.
fn lasting_path(path: &OsStr) -> Option<String> {
    // (Not one that starts at the folder in which setup happens to run.)
    let folders: Vec<PathBuf> = std::env::split_paths(path).filter(|d| d.is_absolute()).collect();
    // Also the folder behind a link: the one of the version manager fnm ends with its terminal.
    let real = folders.iter().filter_map(|d| std::fs::canonicalize(d).ok());
    let mut keep: Vec<&str> = vec![];
    let all: Vec<PathBuf> = folders.iter().cloned().chain(real).collect();
    for d in all.iter().filter(|d| !anyone_may_write(d)) {
        if let Some(s) = d.to_str().filter(|s| !s.contains(char::is_control) && !keep.contains(s)) {
            keep.push(s);
        }
    }
    (!keep.is_empty()).then(|| keep.join(":"))
}

/// Whether the folder, or one above it, is open to every user of the computer, as /tmp is. It is
/// gone after a restart, and then somebody else could make it, with programs in it.
fn anyone_may_write(folder: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let open = |p: &Path| p.ancestors().any(|a| std::fs::metadata(a).is_ok_and(|m| m.mode() & 0o002 != 0));
        open(folder) || std::fs::canonicalize(folder).is_ok_and(|real| open(&real))
    }
    #[cfg(not(unix))]
    {
        let _ = folder;
        false
    }
}

/// Ends a daemon that was started at login while one that was opened by hand still runs. Nothing is
/// wrong then, and one is enough: after an error, systemd and launchd would try again and again.
#[cfg(not(windows))]
pub fn leave_if_one_runs(data: &Path) {
    if std::env::var_os(AT_LOGIN).is_some() && crate::state::data_dir_in_use(data) {
        println!("Nothing to start at login: an AgentWarden runs already with the data folder {}.", data.display());
        std::process::exit(0);
    }
}

/// The daemon's arguments at login. The agent folder is named when it is next to the program:
/// at login the current folder is the home folder, and an `agent` folder there is not ours.
pub fn daemon_args(data: &Path, port: u16, exe: &Path) -> Vec<String> {
    let mut args = vec!["--data".into(), data.display().to_string(), "--port".into(), port.to_string()];
    let agent = exe.with_file_name("agent");
    if agent.is_dir() {
        args.extend(["--agent-dir".into(), agent.display().to_string()]);
    }
    args
}

/// One argument for a systemd unit's ExecStart (systemd.service(5), "Command lines"): as
/// [`unit_word`], and `$` doubled so that it is not a variable.
fn unit_quote(s: &str) -> String {
    unit_word(s).replace('$', "$$")
}

/// One word of a systemd unit: double quotes, backslash escapes, and `%` doubled so that it is
/// not a specifier.
fn unit_word(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                o.push('\\');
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
    // systemd.exec(5): here `$` stands for itself.
    let env: String = l.env.iter().map(|(k, v)| format!("Environment={}\n", unit_word(&format!("{k}={v}")))).collect();
    format!(
        "# Written by AgentWarden (wardend --install-autostart). Remove with: wardend --uninstall-autostart\n\
         [Unit]\n\
         Description=AgentWarden: local safety layer for AI agents\n\
         \n\
         [Service]\n\
         Type=simple\n\
         {env}\
         ExecStart={}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exec.join(" ")
    )
}

/// (Without `env`: the desktop session starts it, with the program folders of that session, and
/// does not start it again.)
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
        // It refuses the first three in a program's path, however they are written, and takes the
        // doubled `$` there for two. (On Windows, where only the tests come here, `\` stands
        // between folders.)
        if l.exe.to_string_lossy().contains(|c| matches!(c, '"' | '\'' | '\\' | '$') && !std::path::is_separator(c)) {
            bail!("systemd starts no program from a folder with a quotation mark, an apostrophe, a backslash or a $ in its path: {}. Install AgentWarden in another folder (setup.sh --install-dir)", l.exe.display());
        }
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

/// The text between the double quotes that open `s`, where a backslash keeps the next
/// character as it is; an unquoted word otherwise. `%%` and `$$` are one character each.
fn first_word(s: &str) -> String {
    let (quoted, s) = s.strip_prefix('"').map_or((false, s), |rest| (true, rest));
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted => break,
            c if !quoted && c.is_whitespace() => break,
            '\\' => out.extend(it.next()),
            '%' | '$' => {
                it.next_if_eq(&c);
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// The program an entry starts: a unit's ExecStart, a desktop entry's Exec, or the first of a
/// LaunchAgent's ProgramArguments.
fn program_of(entry: &str) -> Option<PathBuf> {
    let line = |key: &str| entry.lines().find_map(|l| l.trim_start().strip_prefix(key));
    let program = if let Some(l) = line("ExecStart=") {
        first_word(l)
    } else if let Some(l) = line("Exec=") {
        // A desktop entry escapes twice: its own string escapes come off first.
        first_word(&l.replace("\\\\", "\\"))
    } else {
        let args = entry.split_once("<key>ProgramArguments</key>")?.1;
        let first = args.split_once("<string>")?.1.split_once("</string>")?.0;
        first.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
    };
    (!program.is_empty()).then(|| program.into())
}

fn starts(entry: &Path) -> Option<PathBuf> {
    program_of(&std::fs::read_to_string(entry).ok()?)
}

fn same_program(a: &Path, b: &Path) -> bool {
    a == b || matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// The other copy of AgentWarden that `entry` starts. None: it starts `me`, or a program that
/// is gone, or cannot be read, and is then this copy's to remove.
pub fn other_copy(entry: &Path, me: &Path) -> Option<PathBuf> {
    starts(entry).filter(|p| !same_program(p, me) && p.is_file())
}

/// The first of `entries` that starts `me` at login.
pub fn entry_of(entries: &[PathBuf], me: &Path) -> Option<PathBuf> {
    entries.iter().find(|e| starts(e).is_some_and(|p| same_program(&p, me))).cloned()
}

impl Target {
    pub fn entries(&self) -> Vec<PathBuf> {
        vec![self.systemd_dir.join(UNIT), self.xdg_dir.join(DESKTOP)]
    }
}

/// What `uninstall` did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Removed {
    pub files: Vec<PathBuf>,
    /// The other copies of AgentWarden whose entry was left alone.
    pub others: Vec<PathBuf>,
}

/// Removes both kinds (and disables the unit), except an entry that starts another copy of
/// AgentWarden than `me`.
pub fn uninstall(t: &Target, me: &Path, systemctl: Systemctl) -> Result<Removed> {
    let mut done = Removed::default();
    for entry in t.entries().into_iter().filter(|e| e.exists()) {
        if let Some(other) = other_copy(&entry, me) {
            done.others.push(other);
            continue;
        }
        let unit = entry.ends_with(UNIT);
        if unit {
            let _ = systemctl(&["disable", UNIT]);
        }
        std::fs::remove_file(&entry).with_context(|| format!("removing {}", entry.display()))?;
        if unit {
            let _ = systemctl(&["daemon-reload"]);
        }
        done.files.push(entry);
    }
    Ok(done)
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
        launchd::Agent { label: LABEL.into(), program, env: l.env.clone(), log, keep_alive_on_crash: true }
    }

    /// What launchd is asked to do. Passed in, so tests use stand-ins and never the real
    /// launchd.
    pub struct Launchd<'a> {
        /// `launchctl bootstrap` of a LaunchAgent file (starts it now: RunAtLoad).
        pub load: &'a dyn Fn(&Path) -> Result<()>,
        /// `launchctl bootout` of a label. `Ok(true)`: a job was loaded and has been stopped;
        /// `Ok(false)`: none was loaded.
        pub unload: &'a dyn Fn(&str) -> Result<bool>,
        /// Whether a daemon is running already (it holds the data folder or answers on the
        /// port). `true` argument: an earlier copy of the login item was just stopped, so
        /// give it a moment to let go.
        pub busy: &'a dyn Fn(bool) -> bool,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Installed {
        /// Written and started now.
        Started(PathBuf),
        /// Written; another daemon is running now, so launchd starts it at the next login
        /// (starting a second copy now would fail and be restarted by launchd over and over).
        AtNextLogin(PathBuf),
    }

    /// Writes the LaunchAgent into `dir` and loads it. A daemon that runs is left alone, also
    /// one that launchd started: the file counts from the next login on. An earlier copy of the
    /// login item is unloaded first, so installing twice (for example with another --port)
    /// replaces it instead of failing on a label that is still loaded. A file launchd refuses is
    /// removed again, so "starts at login" is never claimed for a file launchd will not run.
    pub fn install(dir: &Path, l: &Launch, log: Option<PathBuf>, ld: &Launchd) -> Result<Installed> {
        let path = launchd::install(dir, &agent(l, log))?;
        if (ld.busy)(false) {
            return Ok(Installed::AtNextLogin(path));
        }
        let stopped = (ld.unload)(LABEL).context("could not stop the earlier login item (the new file is in place and is used from the next login)")?;
        if (ld.busy)(stopped) {
            return Ok(Installed::AtNextLogin(path));
        }
        if let Err(e) = (ld.load)(&path) {
            // Not loaded (it was unloaded just above), so nothing runs from this file.
            let _ = launchd::uninstall(dir, LABEL);
            return Err(e).context("launchd did not accept the login item");
        }
        Ok(Installed::Started(path))
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct Removed {
        /// The file removed, if there was one.
        pub file: Option<PathBuf>,
        /// Whether a loaded login item was stopped.
        pub stopped: bool,
        /// The other copy of AgentWarden the login item starts: nothing was done.
        pub other: Option<PathBuf>,
    }

    /// Unloads and removes the LaunchAgent. The label is unloaded even when the file is
    /// gone already, so a job still loaded in launchd can always be removed. A file with
    /// that name that AgentWarden did not write is left alone (an error), and so is the job.
    /// One that starts another copy of AgentWarden than `me` is left alone too.
    pub fn uninstall(dir: &Path, me: &Path, unload: &dyn Fn(&str) -> Result<bool>) -> Result<Removed> {
        let path = launchd::plist_path(dir, LABEL);
        let present = std::fs::symlink_metadata(&path).is_ok();
        let is_link = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
        if present && !is_link && !launchd::installed(dir, LABEL) {
            anyhow::bail!("{} was not written by AgentWarden; left unchanged", path.display());
        }
        if let Some(other) = super::other_copy(&path, me).filter(|_| !is_link) {
            return Ok(Removed { file: None, stopped: false, other: Some(other) });
        }
        let stopped = unload(LABEL)?;
        let file = launchd::uninstall(dir, LABEL)?.then_some(path);
        Ok(Removed { file, stopped, other: None })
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
        // A stand-in launchd: which labels are loaded.
        let loaded = RefCell::new(false);
        let load = |p: &Path| {
            calls.borrow_mut().push(format!("load {}", p.display()));
            anyhow::ensure!(!*loaded.borrow(), "Bootstrap failed: 5: Input/output error");
            *loaded.borrow_mut() = true;
            Ok(())
        };
        let unload = |l: &str| {
            calls.borrow_mut().push(format!("unload {l}"));
            Ok(std::mem::replace(&mut *loaded.borrow_mut(), false))
        };
        let idle = |_: bool| false;
        let ld = mac::Launchd { load: &load, unload: &unload, busy: &idle };
        let l = Launch { exe: PathBuf::from("/Applications/AgentWarden/wardend"), args: vec!["--data".into(), "/Users/me/Library/Application Support/AgentWarden".into(), "--port".into(), "7878".into()], env: vec![("PATH".into(), "/Users/me/.nvm/versions/node/v24.0.0/bin:/usr/bin".into())] };
        let r = mac::install(&dir, &l, Some(PathBuf::from("/Users/me/aw.log")), &ld).unwrap();
        let p = dir.join("dev.agentwarden.daemon.plist");
        assert_eq!(r, mac::Installed::Started(p.clone()));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("<string>/Applications/AgentWarden/wardend</string>\n    <string>--data</string>\n    <string>/Users/me/Library/Application Support/AgentWarden</string>"), "{text}");
        assert!(text.contains("<key>RunAtLoad</key>"));
        assert!(text.contains("<key>PATH</key>\n    <string>/Users/me/.nvm/versions/node/v24.0.0/bin:/usr/bin</string>"), "{text}");
        assert!(*loaded.borrow());

        // Installing again (another port): the loaded job is stopped and the new one started;
        // the file stays.
        let l2 = Launch { exe: l.exe.clone(), args: vec!["--data".into(), "/d".into(), "--port".into(), "7979".into()], env: vec![] };
        assert_eq!(mac::install(&dir, &l2, None, &ld).unwrap(), mac::Installed::Started(p.clone()));
        assert!(std::fs::read_to_string(&p).unwrap().contains("<string>7979</string>"));
        assert!(*loaded.borrow());
        assert_eq!(calls.borrow().iter().rev().take(2).cloned().collect::<Vec<_>>(), [format!("load {}", p.display()), "unload dev.agentwarden.daemon".to_string()]);

        let removed = mac::uninstall(&dir, &l.exe, &unload).unwrap();
        assert_eq!(removed, mac::Removed { file: Some(p.clone()), stopped: true, other: None });
        assert!(!p.exists() && !*loaded.borrow());
        assert_eq!(mac::uninstall(&dir, &l.exe, &unload).unwrap(), mac::Removed { file: None, stopped: false, other: None }, "nothing left to remove");

        // The file is gone but launchd still has the job: uninstall still stops it.
        *loaded.borrow_mut() = true;
        assert_eq!(mac::uninstall(&dir, &l.exe, &unload).unwrap(), mac::Removed { file: None, stopped: true, other: None });
        assert!(!*loaded.borrow());

        // launchd refusing the file: nothing is left behind.
        let refuse = |_: &Path| Err(anyhow::anyhow!("bootstrap failed"));
        let ld_refuse = mac::Launchd { load: &refuse, unload: &unload, busy: &idle };
        assert!(mac::install(&dir, &l, None, &ld_refuse).is_err());
        assert!(!p.exists());

        // A file of the same name that AgentWarden did not write stays, and so does the job.
        std::fs::write(&p, "<plist><dict><key>Label</key><string>com.someone.else</string></dict></plist>").unwrap();
        *loaded.borrow_mut() = true;
        assert!(mac::uninstall(&dir, &l.exe, &unload).is_err());
        assert!(p.exists() && *loaded.borrow());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_login_item_is_not_started_twice_while_a_daemon_runs() {
        let dir = std::env::temp_dir().join(format!("aw-autostart-mac-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let loads = RefCell::new(0);
        let load = |_: &Path| {
            *loads.borrow_mut() += 1;
            Ok(())
        };
        let unload = |_: &str| -> Result<bool> { panic!("the one that runs was stopped") };
        let asked = RefCell::new(vec![]);
        let busy = |stopped: bool| {
            asked.borrow_mut().push(stopped);
            true
        };
        let l = Launch { exe: PathBuf::from("/Applications/AgentWarden/wardend"), args: vec!["--port".into(), "7878".into()], env: vec![] };
        let r = mac::install(&dir, &l, None, &mac::Launchd { load: &load, unload: &unload, busy: &busy }).unwrap();
        let p = dir.join("dev.agentwarden.daemon.plist");
        assert_eq!(r, mac::Installed::AtNextLogin(p.clone()));
        assert!(p.exists(), "the login item is in place for the next login");
        assert_eq!(*loads.borrow(), 0, "no second daemon is started now");
        assert_eq!(asked.borrow().as_slice(), [false]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tmp(name: &str) -> Target {
        let base = std::env::temp_dir().join(format!("aw-autostart-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        Target { systemd_dir: base.join("systemd/user"), xdg_dir: base.join("autostart") }
    }

    fn launch() -> Launch {
        Launch { exe: PathBuf::from("/opt/Agent Warden/wardend"), args: vec!["--data".into(), "/home/me/aw 100%$HOME".into()], env: vec![(AT_LOGIN.into(), "1".into()), ("PATH".into(), "/home/me/100% $HOME/\"q\" \\b:/usr/bin".into())] }
    }

    #[cfg(unix)]
    #[test]
    fn the_path_of_the_terminal_without_what_does_not_last() {
        use std::os::unix::fs::PermissionsExt;
        // Not in the usual folder for temporary files: everybody may write there.
        let base = std::fs::canonicalize(std::env::current_exe().unwrap().parent().unwrap()).unwrap().join(format!("aw-path-{}", std::process::id()));
        let at = |n: &str| base.join(n).display().to_string();
        for d in ["nvm/bin", "fnm/node-v24/bin", "open/bin"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        crate::testdir::remove_after_test(&base);
        assert!(!anyone_may_write(&base), "this test needs a source folder that not everybody may write to");
        crate::testdir::link_folder(&base.join("this-terminal"), &base.join("fnm/node-v24"));
        crate::testdir::link_folder(&base.join("to-open"), &base.join("open/bin"));
        std::fs::set_permissions(base.join("open"), std::fs::Permissions::from_mode(0o1777)).unwrap();
        let terminal = [at("nvm/bin"), at("this-terminal/bin"), at("open/bin"), at("to-open"), at("not there yet"), String::new(), ".".into(), "node_modules/.bin".into(), at("nvm/bin"), at("a\nb")];
        let expected = [at("nvm/bin"), at("this-terminal/bin"), at("not there yet"), at("fnm/node-v24/bin")];
        assert_eq!(lasting_path(OsStr::new(&terminal.join(":"))).unwrap(), expected.join(":"));
        assert_eq!(lasting_path(OsStr::new(".:")), None);
        assert!(anyone_may_write(Path::new("/tmp/aw-not-there/bin")));
    }

    /// systemd refuses such a unit, or looks for the program in another folder.
    #[test]
    fn a_folder_that_systemd_starts_nothing_from_is_named_and_nothing_is_written() {
        for c in ['"', '\'', '\\', '$'].into_iter().filter(|c| !std::path::is_separator(*c)) {
            let t = tmp("odd");
            let mut l = launch();
            l.exe = PathBuf::from(format!("/home/me/a{c}b/wardend"));
            let said = install(&t, &l, &|_| true).unwrap_err().to_string();
            assert!(said.contains(&format!("/home/me/a{c}b/wardend")) && said.contains("--install-dir"), "{said}");
            assert!(!t.systemd_dir.exists());
            // A desktop session can.
            assert_eq!(install(&t, &l, &|_| false).unwrap(), Installed::Xdg(t.xdg_dir.join(DESKTOP)));
            let _ = std::fs::remove_dir_all(t.xdg_dir.parent().unwrap());
        }
    }

    #[test]
    fn the_agent_folder_is_named_only_when_it_is_next_to_the_program() {
        let t = tmp("args");
        let bin = t.xdg_dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("wardend");
        let without = daemon_args(Path::new("/d"), 7912, &exe);
        assert_eq!(without, ["--data", "/d", "--port", "7912"]);
        std::fs::create_dir(bin.join("agent")).unwrap();
        assert_eq!(daemon_args(Path::new("/d"), 7912, &exe)[4..], ["--agent-dir".to_string(), bin.join("agent").display().to_string()]);
        let _ = std::fs::remove_dir_all(t.xdg_dir.parent().unwrap());
    }

    #[test]
    fn quoting_follows_each_format() {
        assert_eq!(unit_quote("/opt/a b/x"), "\"/opt/a b/x\"");
        assert_eq!(unit_quote("100%$HOME\"\\"), "\"100%%$$HOME\\\"\\\\\"");
        assert_eq!(desktop_quote("a $b \"c\" %d"), "\"a \\\\$b \\\\\"c\\\\\" %%d\"");
        let u = unit_text(&launch());
        assert!(u.contains("ExecStart=\"/opt/Agent Warden/wardend\" \"--data\" \"/home/me/aw 100%%$$HOME\""), "{u}");
        assert!(u.contains("\nEnvironment=\"WARDEN_AT_LOGIN=1\"\nEnvironment=\"PATH=/home/me/100%% $HOME/\\\"q\\\" \\\\b:/usr/bin\"\nExecStart="), "{u}");
        assert!(u.contains("WantedBy=default.target"));
        assert!(desktop_text(&launch()).contains("Exec=\"/opt/Agent Warden/wardend\""));
    }

    #[test]
    fn an_entry_says_which_program_it_starts() {
        for exe in ["/opt/a b/wardend", "/home/me/100% $HOME `x` \"q\" \\ & <i> 'j'/wardend"] {
            let l = Launch { exe: PathBuf::from(exe), args: vec!["--data".into(), "/d".into()], env: launch().env };
            for text in [unit_text(&l), desktop_text(&l), warden_platform::macos::launchd::plist(&mac::agent(&l, None)).unwrap()] {
                assert_eq!(program_of(&text), Some(PathBuf::from(exe)), "{text}");
            }
        }
        assert_eq!(program_of("[Service]\nExecStart=/usr/bin/wardend --data /d\n"), Some(PathBuf::from("/usr/bin/wardend")), "written by hand");
        assert_eq!(program_of("[Desktop Entry]\nName=x\n"), None);
    }

    #[test]
    fn another_copys_start_at_login_is_left_alone() {
        let t = tmp("two");
        let base = t.xdg_dir.parent().unwrap().to_path_buf();
        let copy = |c: &str| {
            std::fs::create_dir_all(base.join(c)).unwrap();
            let exe = base.join(c).join("wardend");
            std::fs::write(&exe, "").unwrap();
            exe
        };
        let (a, b) = (copy("a"), copy("b"));
        let run = |_: &[&str]| true;
        let none = |_: &[&str]| false;
        let of = |exe: &Path| Launch { exe: exe.to_path_buf(), args: vec![], env: vec![] };
        for systemctl in [&run as Systemctl, &none] {
            install(&t, &of(&b), systemctl).unwrap();
            assert_eq!((entry_of(&t.entries(), &a), entry_of(&t.entries(), &b).is_some()), (None, true));
            assert_eq!(uninstall(&t, &a, systemctl).unwrap(), Removed { files: vec![], others: vec![b.clone()] });
            assert_eq!(uninstall(&t, &b, systemctl).unwrap().files.len(), 1);
        }
        // A copy that is gone starts nothing: its entry goes.
        install(&t, &of(&base.join("gone").join("wardend")), &none).unwrap();
        assert_eq!(uninstall(&t, &a, &none).unwrap().files.len(), 1);

        // macOS (launchd takes only absolute paths that start with /): the job of the other copy
        // is not stopped either.
        let dir = base.join("agents");
        let plist = mac::agent(&of(Path::new("/other")), None);
        let p = warden_platform::macos::launchd::install(&dir, &plist).unwrap();
        std::fs::write(&p, std::fs::read_to_string(&p).unwrap().replace("/other", &b.display().to_string())).unwrap();
        let unload = |_: &str| -> Result<bool> { panic!("the other copy's job was stopped") };
        assert_eq!(mac::uninstall(&dir, &a, &unload).unwrap(), mac::Removed { file: None, stopped: false, other: Some(b.clone()) });
        assert!(p.exists());
        assert!(mac::uninstall(&dir, &b, &|_| Ok(true)).unwrap().file.is_some() && !p.exists());
        let _ = std::fs::remove_dir_all(&base);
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
        let removed = uninstall(&t, &launch().exe, &ok).unwrap();
        assert_eq!(removed.files, [t.systemd_dir.join(UNIT)]);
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
        assert_eq!(uninstall(&t, &launch().exe, &no).unwrap().files, [t.xdg_dir.join(DESKTOP)]);
        assert_eq!(uninstall(&t, &launch().exe, &no).unwrap(), Removed::default(), "nothing left to remove");
        let _ = std::fs::remove_dir_all(t.xdg_dir.parent().unwrap());
    }
}
