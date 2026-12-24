//! wardend: the AgentWarden daemon. Orchestrates sandboxes, runs the network
//! proxy and AI API gateway, keeps the audit log and serves the dashboard.
mod agents;
mod api;
mod apikey;
// Windows: Setup.ps1 handles start at login; the module's tests still run there.
#[cfg(any(not(windows), test))]
// macOS uses only its LaunchAgent part, Linux only the systemd/XDG part.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
mod autostart;
mod approvals;
mod asks;
mod changes;
mod guard;
mod incident;
mod integrations;
mod localai;
mod mcp;
mod sbcall;
mod setup;
mod testlab;
mod trust;
mod update;
mod advise;
mod follow;
mod fsafe;
mod lockdown;
mod anomaly;
mod review;
mod vault;
mod netwatch;
mod chain;
mod memory;
mod notify;
mod decoy;
mod runlater;
mod downloads;
mod publish;
mod auditcheck;
mod detect;
mod gateway;
mod proxy;
mod sandbox;
mod services;
mod signin;
mod taskplan;
mod state;
#[cfg(test)]
mod testdir;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use warden_core::event::{Draft, Severity};

struct Args {
    data: PathBuf,
    port: u16,
    agent_dir: PathBuf,
    analyzer: bool,
    open: bool,
}

/// `--install-autostart` (with the --data and --port given before it), `--uninstall-autostart`
/// and `--autostart-entry` (prints the file that starts this copy at login, if any): on macOS a LaunchAgent; elsewhere a systemd user service, or an
/// XDG autostart entry.
#[cfg(not(windows))]
fn autostart_cli(arg: &str, a: &Args) -> i32 {
    let left = |others: &[PathBuf]| others.iter().map(|p| format!("Start at login was left as it is: it starts another copy of AgentWarden ({}).", p.display())).collect::<Vec<_>>();
    // Before an install: the copy that this one replaces at login.
    let replaced = |entries: &[PathBuf], me: &std::path::Path| entries.iter().find_map(|e| autostart::other_copy(e, me)).map(|p| format!("\nIt started another copy of AgentWarden before ({}), which now starts only by hand.", p.display())).unwrap_or_default();
    #[cfg(target_os = "macos")]
    let run = || -> anyhow::Result<String> {
        use warden_platform::macos::launchd;
        let home = guard::home();
        anyhow::ensure!(home.is_absolute(), "HOME is not set");
        let dir = launchd::default_dir(&home);
        let me = std::env::current_exe()?;
        let entries = [launchd::plist_path(&dir, autostart::mac::LABEL)];
        if arg == "--autostart-entry" {
            return Ok(autostart::entry_of(&entries, &me).map(|p| p.display().to_string()).unwrap_or_default());
        }
        if arg == "--uninstall-autostart" {
            let r = autostart::mac::uninstall(&dir, &me, &launchd::unload)?;
            if let Some(other) = r.other {
                return Ok(left(&[other]).concat());
            }
            return Ok(match (r.file, r.stopped) {
                (Some(p), _) => format!("Removed: {}", p.display()),
                (None, true) => "The login item was still loaded in launchd; it has been stopped and removed.".into(),
                (None, false) => "AgentWarden was not set to start at login.".into(),
            });
        }
        state::make_data_dir(&a.data)?;
        let data = std::fs::canonicalize(&a.data)?;
        let l = autostart::Launch { exe: std::env::current_exe()?, args: autostart::daemon_args(&data, a.port, &std::env::current_exe()?) };
        let port = a.port;
        let busy = |stopped: bool| {
            // A daemon that launchd was just asked to stop may take a moment to let go.
            let tries = if stopped { 20 } else { 1 };
            (0..tries).all(|i| {
                if i > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                state::data_dir_in_use(&data) || std::net::TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)), std::time::Duration::from_millis(300)).is_ok()
            })
        };
        let ld = autostart::mac::Launchd { load: &launchd::load, unload: &launchd::unload, busy: &busy };
        let before = replaced(&entries, &me);
        let done = match autostart::mac::install(&dir, &l, Some(data.join("wardend-login.log")), &ld)? {
            autostart::mac::Installed::Started(p) => format!("AgentWarden starts when you log in ({}); launchd has started it now too.", p.display()),
            autostart::mac::Installed::AtNextLogin(p) => format!(
                "AgentWarden starts when you log in ({}). A daemon is already running (data folder {} or port {port}), so launchd was not asked to start a second one now.",
                p.display(),
                data.display()
            ),
        };
        Ok(done + &before)
    };
    #[cfg(not(target_os = "macos"))]
    let run = || -> anyhow::Result<String> {
        let t = autostart::Target::for_user()?;
        let me = std::env::current_exe()?;
        if arg == "--autostart-entry" {
            return Ok(autostart::entry_of(&t.entries(), &me).map(|p| p.display().to_string()).unwrap_or_default());
        }
        if arg == "--uninstall-autostart" {
            let done = autostart::uninstall(&t, &me, &autostart::real_systemctl)?;
            let mut lines: Vec<String> = done.files.iter().map(|p| format!("Removed: {}", p.display())).collect();
            lines.extend(left(&done.others));
            return Ok(if lines.is_empty() { "AgentWarden was not set to start at login.".into() } else { lines.join("\n") });
        }
        state::make_data_dir(&a.data)?;
        let data = std::fs::canonicalize(&a.data)?;
        let l = autostart::Launch { exe: std::env::current_exe()?, args: autostart::daemon_args(&data, a.port, &std::env::current_exe()?) };
        let before = replaced(&t.entries(), &me);
        let done = match autostart::install(&t, &l, &autostart::real_systemctl)? {
            autostart::Installed::Systemd(p) => format!("AgentWarden starts at login as a systemd user service ({}). Start it now with: systemctl --user start {}", p.display(), autostart::UNIT),
            autostart::Installed::Xdg(p) => format!("AgentWarden starts when your desktop session starts ({}).", p.display()),
        };
        Ok(done + &before)
    };
    match run() {
        Ok(m) => {
            if !m.is_empty() {
                println!("{m}");
            }
            0
        }
        Err(e) => {
            eprintln!("{e:#}");
            1
        }
    }
}

/// What the command line asks for.
enum Asked {
    Run(Args),
    Say(String),
    #[cfg(not(windows))]
    Autostart(String, Args),
}

/// An option this program does not know, or one without its value, is refused: a mistyped
/// `--port` must not start a service on the usual port instead.
fn read_args(args: impl IntoIterator<Item = String>) -> Result<Asked, String> {
    let mut a = Args { data: PathBuf::from("warden-data"), port: 7878, agent_dir: PathBuf::from("agent"), analyzer: true, open: false };
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        // `--data --port 7900`: the folder was forgotten.
        let mut value = |what: &str| it.next().filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or(format!("{arg} needs {what} after it"));
        match arg.as_str() {
            "--data" => a.data = value("a folder")?.into(),
            "--port" => a.port = value("a number")?.parse().ok().filter(|p| *p > 0).ok_or("--port needs a number from 1 to 65535 after it")?,
            "--agent-dir" => a.agent_dir = value("a folder")?.into(),
            "--no-analyzer" => a.analyzer = false,
            "--open" => a.open = true,
            #[cfg(not(windows))]
            "--install-autostart" | "--uninstall-autostart" | "--autostart-entry" => return Ok(Asked::Autostart(arg, a)),
            "-V" | "--version" => return Ok(Asked::Say(format!("wardend {}", env!("CARGO_PKG_VERSION")))),
            "-h" | "--help" => {
                let mut usage = "wardend [--data DIR] [--port 7878] [--agent-dir DIR] [--no-analyzer] [--open]\nwardend --version".to_string();
                if cfg!(not(windows)) {
                    usage += "\nwardend [--data DIR] [--port 7878] --install-autostart | --uninstall-autostart   (start at login, this user only)\n\
                              wardend --autostart-entry   (prints the file that starts this copy at login, if there is one)";
                }
                return Ok(Asked::Say(usage));
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(Asked::Run(a))
}

fn parse_args() -> Args {
    let mut a = match read_args(std::env::args().skip(1)) {
        Ok(Asked::Run(a)) => a,
        Ok(Asked::Say(text)) => {
            println!("{text}");
            std::process::exit(0);
        }
        #[cfg(not(windows))]
        Ok(Asked::Autostart(what, a)) => std::process::exit(autostart_cli(&what, &a)),
        Err(e) => {
            eprintln!("wardend did not start: {e}. All options: wardend --help");
            std::process::exit(2);
        }
    };
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf())).unwrap_or_else(|| ".".into());
    if !a.agent_dir.exists() && exe_dir.join("agent").exists() {
        a.agent_dir = exe_dir.join("agent");
    }
    a
}

fn spawn_analyzer(data: &std::path::Path, port: u16) -> Option<std::process::Child> {
    let exe = std::env::current_exe().ok()?.with_file_name(if cfg!(windows) { "warden-analyzer.exe" } else { "warden-analyzer" });
    if !exe.exists() {
        eprintln!("analyzer binary not found next to wardend; security analysis disabled");
        return None;
    }
    // The analyzer's stdin is a pipe that only this process holds. If wardend exits for
    // any reason (even when it is killed), the OS closes the pipe and the analyzer stops,
    // so a leftover analyzer never attaches to a later daemon and duplicates its alerts.
    let watcher = std::process::Command::new(exe)
        .args(["--daemon", &format!("http://127.0.0.1:{port}"), "--data", &data.display().to_string(), "--exit-with-parent"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    #[cfg(target_os = "macos")]
    let watcher = apikey::tell_watcher(data, watcher);
    Some(watcher)
}

/// Who ends the service, which says how long it may take.
#[derive(Clone, Copy, PartialEq)]
enum Stop {
    /// Ctrl+C: somebody waits for it, a person at a console or the tray. An open dashboard page
    /// holds it up; a second Ctrl+C ends it at once.
    Asked,
    /// SIGTERM, what setup.sh, systemd and launchd send: nobody watches this process then, so it
    /// has to end by itself.
    #[cfg(unix)]
    Alone,
    /// Its console closes, the person signs out or the PC shuts down: Windows ends it soon. Also
    /// Ctrl+Break, for whoever does not want to wait.
    #[cfg(windows)]
    Soon,
}

/// Listens from the moment of the call, not only from the first time that somebody waits for the
/// answer: until then, everything that is listened for here ends the service on the spot. It would
/// do so again after the answer, so what must not be missing when the service ends comes `first`.
/// (A person presses Ctrl+C twice, or signs out right after "Quit".)
fn asked_to_stop<T>(first: impl FnOnce() -> T) -> impl std::future::Future<Output = (Stop, T)> {
    #[cfg(unix)]
    let heard = {
        use tokio::signal::unix::{signal, SignalKind};
        (signal(SignalKind::interrupt()), signal(SignalKind::terminate()))
    };
    #[cfg(windows)]
    let heard = {
        use tokio::signal::windows as w;
        (w::ctrl_c(), w::ctrl_break(), w::ctrl_close(), w::ctrl_logoff(), w::ctrl_shutdown())
    };
    async move {
        #[cfg(unix)]
        if let (Ok(mut asked), Ok(mut term)) = heard {
            let stop = tokio::select! {
                _ = asked.recv() => Stop::Asked,
                _ = term.recv() => Stop::Alone,
            };
            return (stop, first());
        }
        #[cfg(windows)]
        if let (Ok(mut asked), Ok(mut now), Ok(mut close), Ok(mut logoff), Ok(mut shutdown)) = heard {
            let stop = tokio::select! {
                _ = asked.recv() => Stop::Asked,
                _ = now.recv() => Stop::Soon,
                _ = close.recv() => Stop::Soon,
                _ = logoff.recv() => Stop::Soon,
                _ = shutdown.recv() => Stop::Soon,
            };
            return (stop, first());
        }
        let _ = tokio::signal::ctrl_c().await;
        (Stop::Asked, first())
    }
}

/// Windows tells a program without a window nothing about a sign-out when it uses user32, and this
/// one does. The tray is told, and stops this service in order. So that it comes first: programs
/// with a lower number are ended after the others, which have 0x280.
#[cfg(windows)]
fn end_after_the_tray() -> bool {
    use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
    unsafe { SetProcessShutdownParameters(0x27f, 0) != 0 }
}

/// Why the activity record cannot be opened, and what to do. One line, and the reason first: the
/// tray shows the beginning of the last line that this service printed.
fn cannot_open(record: &std::path::Path, e: &anyhow::Error) -> anyhow::Error {
    let there = std::fs::metadata(record);
    let (why, todo) = match &there {
        Ok(m) if m.is_dir() => ("a folder has its name", "Move that folder away"),
        Ok(m) if m.permissions().readonly() => ("the file is write-protected", "Remove the write protection"),
        // ERROR_SHARING_VIOLATION
        _ if cfg!(windows) && e.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error) == Some(32) => ("another program is using the file", "Close that program"),
        Ok(_) => ("your account may not write to the file", "Give it that right"),
        Err(_) => ("the file cannot be made", "Make sure that your account may write to its folder"),
    };
    anyhow::anyhow!("cannot open the activity record: {why}. {todo}, then start AgentWarden again: {} ({e})", record.display())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // [update] `wardend --finish-update <folder>` is not the daemon: it is the short-lived
    // helper that starts the new daemon after an update and goes back if it does not answer.
    if let Some(code) = update::helper_main() {
        std::process::exit(code);
    }
    #[cfg(target_os = "macos")]
    if let Some(code) = warden_secrets::helper_main() {
        std::process::exit(code);
    }
    let args = parse_args();
    #[cfg(windows)]
    end_after_the_tray();
    state::make_data_dir(&args.data)?;
    let data = std::fs::canonicalize(&args.data)?;
    // The dashboard, the record and the AI tools' settings name files in it, and they are text.
    anyhow::ensure!(data.to_str().is_some(), "the path of the data folder is not valid text: {}. Choose another folder with --data.", data.display());
    let data = PathBuf::from(data.to_string_lossy().trim_start_matches(r"\\?\"));
    let agent_dir = std::fs::canonicalize(&args.agent_dir).map(|p| PathBuf::from(p.to_string_lossy().trim_start_matches(r"\\?\"))).unwrap_or(args.agent_dir.clone());

    // Single-instance guard, before anything is written. A second wardend with the
    // same --data (e.g. the launcher double-clicked) must not overwrite the token
    // files of the daemon that is already running, nor start a second analyzer.
    // The lock is held for the life of the process (released by the OS on exit),
    // and the port is bound before the tokens are generated and written.
    let _instance_lock = state::lock_data_dir(&data)?;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], args.port));
    let listener = tokio::net::TcpListener::bind(addr).await
        .map_err(|e| anyhow::anyhow!("cannot listen on {addr}: {e} (is another AgentWarden daemon already running?)"))?;

    let iso = warden_platform::native();
    let record = data.join("audit").join("audit.jsonl");
    let audit = warden_core::audit::AuditLog::open_held(&record, iso.os()).map_err(|e| cannot_open(&record, &e))?;
    audit.set_notifier(Arc::new(state::OsLogNotifier { log: warden_core::auditcheck::log_id(&data) }));
    #[cfg(windows)]
    let node = std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join("node.exe")).find(|f| f.is_file()))
        .or_else(|| Some(PathBuf::from(r"C:\Program Files\nodejs\node.exe")).filter(|p| p.exists()));
    // The real file, not a version manager's link: the sandbox gets the folder it is in.
    #[cfg(not(windows))]
    let node = std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join("node")).find(|f| f.is_file()))
        .and_then(|p| std::fs::canonicalize(p).ok());
    // Per-run API credentials (docs/API.md, "Authentication"). Written only after
    // the data-dir lock and the port are ours, and before the analyzer is spawned
    // so it finds its token; overwritten on every start.
    let mut tokens = state::ApiTokens::generate()?;
    // [update] A restart that an update caused keeps the dashboard's sign-in, so that an
    // open dashboard page goes on working. Every other start makes a new one.
    if let Some(session) = update::session_to_keep(&data) {
        tokens.user = session;
    }
    tokens.write(&data)?;
    let app = Arc::new(state::App::new(data.clone(), tokens, audit, iso, agent_dir, node)?);

    // A long record was opened by its end. The rest is read in the background once the service
    // answers (`auditcheck`), so nothing is claimed about it here: null, not true.
    let (ok, records, problem) = if app.audit.rest_unread() {
        let problem = app.audit.trouble();
        (problem.is_some().then_some(false), None, problem)
    } else {
        let c = app.audit.check().report;
        (Some(c.ok), Some(c.records), c.reason)
    };
    let data2 = data.clone();
    tokio::task::spawn_blocking(move || state::remove_unfinished(&data2, std::env::current_exe().ok().as_deref().and_then(std::path::Path::parent)));
    let app2 = app.clone();
    let asked = asked_to_stop(move || last_entry(app2));
    app.record(Draft::new("control", "daemon.start", "daemon").severity(if ok == Some(false) { Severity::Critical } else { Severity::Info })
        .details(json!({ "version": env!("CARGO_PKG_VERSION"), "audit_chain_ok": ok, "audit_records": records, "audit_problem": problem, "data_dir": data })));
    // From here on a record that says "started" also says "stopped" when the service ends in order.
    // On a task of its own, because all that follows here can take a while.
    let (tell, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (stop, agents) = asked.await;
        end_in_order(stop, agents).await;
        let _ = tell.send(());
    });
    sandbox::load_all(&app);
    update::start(&app);
    guard::start(&app, args.port); // [Guard mode] the hook program's small file, saved sessions, the pause
    lockdown::start(&app);
    anomaly::start(&app);
    review::start(&app);
    vault::start(&app);
    netwatch::start(&app);
    chain::start(&app);
    memory::start(&app);
    decoy::start(&app);
    runlater::start(&app);
    downloads::start(&app);
    publish::start(&app);
    notify::start(&app); // Linux and macOS: the system's own notification when a question waits
    taskplan::start(&app); // automatic permissions: a plan per task, from the person's own request
    trust::start(&app); // [part S] trust scores follow the audit log from here on
    testlab::cleanup_leftovers(&app); // [feature D] remove lab sandboxes of interrupted security tests

    // Loopback-exemption cache: checked on a blocking thread every 30 s, never
    // inline in API handlers (each check starts CheckNetIsolation.exe).
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                let a = app.clone();
                let _ = tokio::task::spawn_blocking(move || a.refresh_loopback()).await;
                tokio::time::sleep(state::LOOPBACK_REFRESH).await;
            }
        });
    }

    // Housekeeping: detect sandboxes whose agent exited while paused etc., and a record whose
    // file somebody took away or emptied.
    {
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let a = app.clone();
                let _ = tokio::task::spawn_blocking(move || auditcheck::tend(&a)).await;
                let sbs: Vec<_> = app.sandboxes.read().unwrap().values().cloned().collect();
                for sb in sbs {
                    if let Some(a) = sb.running_agent() {
                        if !a.alive() && matches!(sb.status().as_str(), "running" | "paused") {
                            sandbox::ended_alone(&sb);
                        }
                    }
                }
            }
        });
    }

    let mut analyzer = if args.analyzer { spawn_analyzer(&data, args.port) } else { None };
    let url = format!("http://127.0.0.1:{}", args.port);
    println!("AgentWarden daemon listening on {url}  (data: {})", data.display());
    println!("{}", signin::startup_line(&app, &url));
    if args.open {
        // The dashboard link carries the per-run token; /auth swaps it for an
        // HttpOnly cookie. The token is hex, so it is safe on a cmd command line.
        #[cfg(windows)]
        let _ = std::process::Command::new("cmd").args(["/c", "start", "", &format!("{url}/auth?t={}", app.tokens.user)]).spawn();
        // Other users can read a program's arguments: a code that signs in once, not the token.
        #[cfg(not(windows))]
        let dash = signin::new_code(&app).map(|c| format!("{url}/auth?c={c}"))?;
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("xdg-open").arg(&dash).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open").arg(&dash).spawn();
    }
    // In the background, and last of all: the whole record, and its fingerprints in the system's log.
    auditcheck::start(&app, &args.data);
    api::serve(listener, app.clone(), async move { drop(stopped.await) }).await?;
    if let Some(c) = analyzer.as_mut() {
        let _ = c.kill();
    }
    Ok(())
}

/// The record says that the service stopped, and the system's log has its fingerprint. The agents
/// are asked to stop at once: on macOS nothing else ends them, and launchd gives this process only
/// a few seconds. The record does not wait for them: at a sign-out there is even less time. (What
/// their end adds to it gets fingerprints of its own.)
fn last_entry(app: Arc<state::App>) -> tokio::task::JoinHandle<usize> {
    let app2 = app.clone();
    let agents = tokio::task::spawn_blocking(move || sandbox::stop_all_agents(&app2, "AgentWarden stopped"));
    app.record(Draft::new("control", "daemon.stop", "daemon"));
    app.audit.anchor_now("shutdown");
    netwatch::save_now();
    agents
}

async fn end_in_order(stop: Stop, agents: tokio::task::JoinHandle<usize>) {
    #[cfg(windows)]
    if stop == Stop::Soon {
        let _ = tokio::time::timeout(Duration::from_secs(2), agents).await;
        crate::agents::unmap_all_drives();
        std::process::exit(0);
    }
    let _ = tokio::time::timeout(Duration::from_secs(8), agents).await;
    netwatch::save_now();
    crate::agents::unmap_all_drives();
    #[cfg(unix)]
    if stop == Stop::Alone {
        // An open dashboard page holds its connection for as long as it is open.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(5));
            std::process::exit(0);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(args: &[&str]) -> Result<Asked, String> {
        read_args(args.iter().map(|a| a.to_string()))
    }

    /// The start still takes a moment after the call. Not listening yet would end this test's process.
    #[cfg(unix)]
    #[tokio::test]
    async fn it_listens_for_its_end_before_anybody_waits_for_it() {
        let asked = asked_to_stop(|| "written");
        unsafe { libc::raise(libc::SIGTERM) };
        assert!(matches!(asked.await, (Stop::Alone, "written")));
    }

    #[test]
    fn options_as_the_scripts_and_the_tray_give_them() {
        let Ok(Asked::Run(a)) = read(&["--data", "C:\\my data", "--agent-dir", "agent", "--port", "7900", "--no-analyzer", "--open"]) else { panic!() };
        assert_eq!((a.data, a.port, a.agent_dir, a.analyzer, a.open), ("C:\\my data".into(), 7900, "agent".into(), false, true));
        let Ok(Asked::Run(a)) = read(&[]) else { panic!() };
        assert_eq!((a.port, a.analyzer, a.open), (7878, true, false));
    }

    /// Before, it was "Error: Access is denied. (os error 5)" and nothing else.
    #[test]
    fn a_record_that_cannot_be_opened_is_named_with_what_to_do() {
        let dir = std::env::temp_dir().join(format!("wardend-cannot-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("audit.jsonl");
        let said = || warden_core::audit::AuditLog::open(&record, "test").err().map(|e| cannot_open(&record, &e).to_string());
        let begins = |why: &str| {
            // The administrator may write to a protected file.
            let Some(s) = said() else { return assert!(cfg!(unix), "{why}") };
            assert!(s.starts_with(&format!("cannot open the activity record: {why}, then start AgentWarden again: {} (", record.display())) && !s.contains('\n'), "{s}");
        };
        std::fs::create_dir(&record).unwrap();
        begins("a folder has its name. Move that folder away");
        std::fs::remove_dir(&record).unwrap();
        assert_eq!(said(), None);
        let set = |readonly: bool| {
            let mut p = std::fs::metadata(&record).unwrap().permissions();
            p.set_readonly(readonly);
            std::fs::set_permissions(&record, p).unwrap();
        };
        set(true);
        begins("the file is write-protected. Remove the write protection");
        set(false);
        #[cfg(windows)]
        {
            let alone = std::os::windows::fs::OpenOptionsExt::share_mode(std::fs::OpenOptions::new().write(true), 0).open(&record).unwrap();
            begins("another program is using the file. Close that program");
            drop(alone);
        }
        assert_eq!(said(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_ends_the_service_after_the_tray() {
        use windows_sys::Win32::System::Threading::GetProcessShutdownParameters;
        let (mut level, mut flags) = (0, 0);
        assert!(end_after_the_tray() && unsafe { GetProcessShutdownParameters(&mut level, &mut flags) } != 0);
        assert!(level < 0x280, "{level:#x}: the tray has the ordinary 0x280");
    }

    /// Once `--version` was no option and only ignored: the service started, on the port of the
    /// AgentWarden that was in use.
    #[test]
    fn a_question_or_a_slip_starts_nothing() {
        for version in ["-V", "--version"] {
            assert!(matches!(read(&["--port", "7900", version]), Ok(Asked::Say(t)) if t == format!("wardend {}", env!("CARGO_PKG_VERSION"))));
        }
        assert!(matches!(read(&["--help"]), Ok(Asked::Say(t)) if t.contains("--agent-dir")));
        for (args, why) in [
            (&["--prot", "7900"][..], "unknown option --prot"),
            (&["7900"], "unknown option 7900"),
            (&["--port"], "--port needs a number after it"),
            (&["--port", "seven"], "--port needs a number from 1 to 65535 after it"),
            (&["--port", "0"], "--port needs a number from 1 to 65535 after it"),
            (&["--port", "78780"], "--port needs a number from 1 to 65535 after it"),
            (&["--data", "--port", "7900"], "--data needs a folder after it"),
            (&["--data", ""], "--data needs a folder after it"),
        ] {
            assert_eq!(read(args).err().as_deref(), Some(why), "{args:?}");
        }
    }
}
