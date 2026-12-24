//! The running tray: a hidden window on the main thread (icon, menu, notifications) and a
//! worker thread that talks to the daemon, so a slow answer never freezes the menu. The
//! worker asks every 3 seconds (every second while the daemon starts); there is no other timer.
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::Shell::{NIN_BALLOONUSERCLICK, NIN_SELECT};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::api::{Api, Error};
use crate::daemon::{self, Daemon};
use crate::look::{self, cmd, Conn, Note, Notifier, Restarts, View};
use crate::win::{self, Icons};
use crate::Config;

/// The worker has news (state, notifications, a link to open).
const MSG_REFRESH: u32 = WM_APP + 2;
/// Sent by a second start of the tray: open the dashboard.
pub const MSG_OPEN: u32 = WM_APP + 3;
/// Sent by `warden-tray --quit`.
pub const MSG_QUIT: u32 = WM_APP + 4;
/// The icon was chosen with the keyboard (not in windows-sys).
const NIN_KEYSELECT: u32 = WM_USER + 1;

enum Cmd {
    Open,
    Start,
    Pause(u32),
    Resume,
    StopSandboxes,
    Lockdown(bool),
    Quit,
    /// Windows is signing out or shutting down: stop the daemon in order, and do not start it again.
    Ending,
}

#[derive(Default)]
struct Shared {
    view: Option<View>,
    ours: bool,
    notes: Vec<Note>,
    open: Option<String>,
    done: bool,
    /// What there is to do at a sign-out is done.
    ended: bool,
}

struct Ui {
    cfg: Config,
    hwnd: AtomicIsize,
    tx: Mutex<Sender<Cmd>>,
    shared: Mutex<Shared>,
    icons: Icons,
    taskbar_created: u32,
    icon_added: Mutex<bool>,
    last_open: Mutex<Option<Instant>>,
}

static UI: OnceLock<Ui> = OnceLock::new();

fn ui() -> &'static Ui {
    UI.get().expect("tray set up")
}

impl Ui {
    fn hwnd(&self) -> HWND {
        self.hwnd.load(Ordering::SeqCst) as HWND
    }
    fn send(&self, c: Cmd) {
        let _ = self.tx.lock().unwrap().send(c);
    }
    fn wake(&self) {
        win::post(self.hwnd(), MSG_REFRESH, 0);
    }
}

pub fn log(data: &Path, msg: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data.join("tray.log")) {
        let _ = writeln!(f, "{} {msg}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
    }
}

fn normalise(data: &Path) -> PathBuf {
    let _ = std::fs::create_dir_all(data);
    std::fs::canonicalize(data).map(|p| PathBuf::from(p.to_string_lossy().trim_start_matches(r"\\?\"))).unwrap_or_else(|_| data.to_path_buf())
}

pub fn run(mut cfg: Config) -> i32 {
    cfg.data = normalise(&cfg.data);
    let name = crate::instance_name(&cfg.data);
    if cfg.quit {
        return quit_running(&name);
    }
    if !win::single_instance(&format!(r"Local\{name}")) {
        // Already running: ask it to open the dashboard (it may still be creating its window).
        for _ in 0..50 {
            if let Some(h) = win::find_window(&name) {
                if !cfg.background {
                    win::allow_foreground(win::window_pid(h));
                    win::post(h, MSG_OPEN, 0);
                }
                return 0;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        return 1;
    }
    let tray_log = cfg.data.join("tray.log");
    if std::fs::metadata(&tray_log).is_ok_and(|m| m.len() > 1 << 20) {
        let _ = std::fs::rename(&tray_log, cfg.data.join("tray.previous.log"));
    }
    log(&cfg.data, &format!("tray started (port {}, version {})", cfg.port, env!("CARGO_PKG_VERSION")));
    win::dpi_aware();

    let (tx, rx) = mpsc::channel();
    let state = Ui {
        cfg: cfg.clone(),
        hwnd: AtomicIsize::new(0),
        tx: Mutex::new(tx),
        shared: Mutex::new(Shared::default()),
        icons: Icons::new(),
        taskbar_created: win::taskbar_created_msg(),
        icon_added: Mutex::new(false),
        last_open: Mutex::new(None),
    };
    if UI.set(state).is_err() {
        return 1;
    }
    let hwnd = win::create_window(&name, Some(wnd_proc));
    if hwnd.is_null() {
        log(&cfg.data, "could not create the tray window");
        return 1;
    }
    ui().hwnd.store(hwnd as isize, Ordering::SeqCst);
    apply_view(&look::view(&Conn::Starting));

    let worker = std::thread::spawn(move || Worker::new(cfg, rx).run());
    win::run_loop();
    let _ = worker.join();
    log(&ui().cfg.data, "tray stopped");
    0
}

/// `--quit`: asks the tray of this data folder to quit and waits until it has.
fn quit_running(name: &str) -> i32 {
    let Some(h) = win::find_window(name) else { return 0 };
    let p = daemon::Proc::open(win::window_pid(h));
    if !win::post(h, MSG_QUIT, 0) {
        return 1;
    }
    match p {
        Some(p) if p.wait(30_000) => 0,
        Some(_) => 1,
        None => 0,
    }
}

fn apply_view(v: &View) {
    let ui = ui();
    let hwnd = ui.hwnd();
    let mut added = ui.icon_added.lock().unwrap();
    let icon = ui.icons.get(v.look);
    if !*added || !win::show_icon(hwnd, icon, &v.tip, false) {
        *added = win::show_icon(hwnd, icon, &v.tip, true);
    }
    // The hidden window's title mirrors the icon, so its state can be read back (tests, tools).
    win::set_title(hwnd, &format!("AgentWarden ({:?}): {}", v.look, v.tip));
}

fn refresh() {
    let ui = ui();
    let (view, notes, open, done) = {
        let mut s = ui.shared.lock().unwrap();
        (s.view.take(), std::mem::take(&mut s.notes), s.open.take(), s.done)
    };
    if let Some(v) = view {
        apply_view(&v);
        ui.shared.lock().unwrap().view.get_or_insert(v);
    }
    for n in notes {
        if ui.cfg.quiet {
            log(&ui.cfg.data, &format!("notification (not shown, quiet mode): {} | {}", n.title, n.text));
        } else {
            win::notify(ui.hwnd(), &n.title, &n.text, n.warning);
        }
    }
    if let Some(url) = open {
        if ui.cfg.quiet {
            log(&ui.cfg.data, "would open the dashboard (quiet mode)");
        } else {
            win::open_link(&url);
        }
    }
    if done {
        unsafe { DestroyWindow(ui.hwnd()) };
    }
}

fn confirm(text: &str) -> bool {
    let ui = ui();
    if ui.cfg.quiet {
        log(&ui.cfg.data, &format!("asked (quiet mode, answered yes): {}", text.replace('\n', " ")));
        return true;
    }
    win::ask_yes_no(ui.hwnd(), text)
}

fn current_view() -> View {
    ui().shared.lock().unwrap().view.clone().unwrap_or_else(|| look::view(&Conn::Starting))
}

fn starts_with_windows() -> bool {
    let ui = ui();
    let exe = ui.cfg.exe.to_string_lossy().to_lowercase();
    win::reg_get(&ui.cfg.run_key, crate::RUN_VALUE).is_some_and(|v| v.to_lowercase().contains(&exe))
}

fn command(id: u16) {
    let ui = ui();
    match id {
        cmd::OPEN => {
            // A double click also counts as two single clicks: open one page, not two.
            let mut last = ui.last_open.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < Duration::from_millis(1500)) {
                return;
            }
            *last = Some(Instant::now());
            ui.send(Cmd::Open);
        }
        cmd::START => ui.send(Cmd::Start),
        cmd::PAUSE_15 => ui.send(Cmd::Pause(15)),
        cmd::PAUSE_60 => ui.send(Cmd::Pause(60)),
        cmd::RESUME => ui.send(Cmd::Resume),
        cmd::STOP_SANDBOXES => {
            if confirm("Stop every running sandbox now?\n\nThe agents in them stop at once. Your other AI tools keep running. Files and the activity record are kept.") {
                ui.send(Cmd::StopSandboxes);
            }
        }
        // No question before starting: it destroys nothing, and in an emergency a second is too long.
        cmd::LOCKDOWN => ui.send(Cmd::Lockdown(true)),
        cmd::END_LOCKDOWN => {
            if confirm("End lockdown?\n\nYour AI tools can work again right away. Sandboxes stay paused until you resume or stop them in AgentWarden.") {
                ui.send(Cmd::Lockdown(false));
            }
        }
        cmd::STARTUP => {
            let on = !starts_with_windows();
            let value = on.then(|| ui.cfg.startup_command());
            match win::reg_set(&ui.cfg.run_key, crate::RUN_VALUE, value.as_deref()) {
                Ok(()) => log(&ui.cfg.data, if on { "start with Windows: on" } else { "start with Windows: off" }),
                Err(e) => {
                    ui.shared.lock().unwrap().notes.push(Note { title: "Could not change the startup setting".into(), text: e, warning: true });
                    refresh();
                }
            }
        }
        cmd::QUIT => {
            let text = if ui.shared.lock().unwrap().ours {
                "Quit AgentWarden?\n\nAgentWarden stops, so it no longer checks your AI tools and running sandboxes stop, until you start it again."
            } else {
                "Close the AgentWarden icon?\n\nAgentWarden itself keeps running: it was not started from here."
            };
            if confirm(text) {
                ui.send(Cmd::Quit);
            }
        }
        _ => {}
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let Some(ui) = UI.get() else { return DefWindowProcW(hwnd, msg, wparam, lparam) };
    match msg {
        win::TRAY_MSG => {
            match (lparam & 0xffff) as u32 {
                WM_CONTEXTMENU => {
                    let v = current_view();
                    let id = win::popup_menu(hwnd, &look::menu(&v, starts_with_windows()));
                    command(id);
                }
                NIN_SELECT | NIN_KEYSELECT => command(if current_view().up { cmd::OPEN } else { cmd::START }),
                NIN_BALLOONUSERCLICK => command(cmd::OPEN),
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            command((wparam & 0xffff) as u16);
            0
        }
        MSG_REFRESH => {
            refresh();
            0
        }
        MSG_OPEN => {
            command(cmd::OPEN);
            0
        }
        MSG_QUIT => {
            ui.send(Cmd::Quit);
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 {
                ui.send(Cmd::Ending);
                // When this returns, Windows may end this program and the daemon at once. The
                // worker answers a little later than the daemon when it was busy.
                let began = Instant::now();
                while !ui.shared.lock().unwrap().ended && began.elapsed() < daemon::SIGN_OUT_WAIT + Duration::from_millis(400) {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            0
        }
        WM_DESTROY => {
            win::remove_icon(hwnd);
            PostQuitMessage(0);
            0
        }
        m if m == ui.taskbar_created => {
            // Explorer restarted: the icon must be added again.
            *ui.icon_added.lock().unwrap() = false;
            apply_view(&current_view());
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

struct Worker {
    cfg: Config,
    rx: Receiver<Cmd>,
    api: Api,
    daemon: Daemon,
    restarts: Restarts,
    notifier: Notifier,
    conn: Conn,
    started_at: Option<Instant>,
    retry_at: Option<Instant>,
    gave_up: Option<String>,
    open_when_up: bool,
    ending: bool,
}

impl Worker {
    fn new(cfg: Config, rx: Receiver<Cmd>) -> Self {
        let exe = cfg.exe.with_file_name("wardend.exe");
        let mut daemon = Daemon::new(exe, cfg.data.clone(), cfg.port, cfg.agent_dir.clone());
        if daemon.adopt() {
            log(&cfg.data, "found the AgentWarden daemon started earlier; watching it");
        }
        Worker {
            api: Api { port: cfg.port, data: cfg.data.clone() },
            open_when_up: !cfg.background,
            cfg,
            rx,
            daemon,
            restarts: Restarts::default(),
            notifier: Notifier::default(),
            conn: Conn::Starting,
            started_at: None,
            retry_at: None,
            gave_up: None,
            ending: false,
        }
    }

    fn run(mut self) {
        loop {
            self.tick();
            let wait = if self.conn == Conn::Starting { Duration::from_secs(1) } else { Duration::from_secs(3) };
            match self.rx.recv_timeout(wait) {
                Ok(Cmd::Quit) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(c) => self.handle(c),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        self.publish(Conn::Stopping, vec![]);
        if self.daemon.ours() {
            log(&self.cfg.data, "stopping the AgentWarden daemon");
            let how = self.daemon.stop(false);
            log(&self.cfg.data, &format!("the daemon was asked to stop: {how}"));
        }
        ui().shared.lock().unwrap().done = true;
        ui().wake();
    }

    fn publish(&mut self, conn: Conn, notes: Vec<Note>) {
        let v = look::view(&conn);
        self.conn = conn;
        let mut s = ui().shared.lock().unwrap();
        s.view = Some(v);
        s.ours = self.daemon.ours();
        s.notes.extend(notes);
        drop(s);
        ui().wake();
    }

    fn say(&mut self, title: &str, text: String, warning: bool) {
        log(&self.cfg.data, &format!("{title}: {text}"));
        ui().shared.lock().unwrap().notes.push(Note { title: title.into(), text: look::clean(&text, 255), warning });
        ui().wake();
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if let Some(code) = self.daemon.exited() {
            if !self.ending {
                let last = daemon::last_log_line(&self.cfg.data).unwrap_or_default();
                log(&self.cfg.data, &format!("the daemon stopped by itself (exit code {code}); its last words: {last}"));
                match self.restarts.after_crash(now) {
                    Some(wait) => self.retry_at = Some(now + wait),
                    None => {
                        let why = "it stopped unexpectedly several times. Choose Start AgentWarden to try again.".to_string();
                        self.gave_up = Some(why.clone());
                        // What it said itself when it could not start, with what to do about it.
                        let text = match last.strip_prefix("Error: ") {
                            Some(said) => format!("AgentWarden is off: {said}"),
                            None => format!("AgentWarden is off: {why} Details are in {}.", self.cfg.data.join("wardend.log").display()),
                        };
                        self.say("AgentWarden stopped", text, true);
                    }
                }
            }
        }
        let conn = match self.api.get("/api/guard/state") {
            Ok(mut s) => {
                // Lockdown has its own route; an older daemon without it leaves the state unknown.
                if let (Some(st), Ok(l)) = (s.as_object_mut(), self.api.get("/api/lockdown")) {
                    if let Some(on) = l["on"].as_bool() {
                        st.insert("lockdown".into(), on.into());
                    }
                }
                Conn::Up(Some(s))
            }
            Err(Error::Http(..)) => Conn::Up(None),
            Err(Error::NotOurs) => Conn::Down(format!("off. Another program is using port {}, so AgentWarden cannot start.", self.cfg.port)),
            Err(Error::Down | Error::Broken(_)) => self.when_down(now),
        };
        let mut notes = vec![];
        if let Conn::Up(state) = &conn {
            self.started_at = None;
            if let Some(n) = state.as_ref().and_then(|s| self.notifier.observe(s, now)) {
                notes.push(n);
            }
            if std::mem::take(&mut self.open_when_up) {
                self.open_dashboard();
            }
        }
        self.publish(conn, notes);
    }

    fn when_down(&mut self, now: Instant) -> Conn {
        if self.daemon.running() {
            return match self.started_at {
                Some(t) if now.duration_since(t) > Duration::from_secs(60) => Conn::Down("running, but it does not answer. Quit AgentWarden and start it again.".into()),
                _ => Conn::Starting,
            };
        }
        if self.ending {
            return Conn::Stopping;
        }
        if let Some(why) = &self.gave_up {
            return Conn::Down(format!("off: {why}"));
        }
        if self.retry_at.is_some_and(|t| now < t) {
            return Conn::Down("stopped unexpectedly. Starting it again in a moment…".into());
        }
        if daemon::data_in_use(&self.cfg.data) {
            return Conn::Down("running, but it does not answer yet.".into());
        }
        if !daemon::port_free(self.cfg.port) {
            return Conn::Down(format!("off. Another program is using port {}, so AgentWarden cannot start.", self.cfg.port));
        }
        self.retry_at = None;
        match self.daemon.start() {
            Ok(()) => {
                log(&self.cfg.data, &format!("started the AgentWarden daemon (pid {})", self.daemon_pid()));
                self.started_at = Some(now);
                Conn::Starting
            }
            Err(e) => {
                let why = format!("it could not start: {e}");
                self.gave_up = Some(why.clone());
                self.say("AgentWarden could not start", why.clone(), true);
                Conn::Down(format!("off: {why}"))
            }
        }
    }

    fn daemon_pid(&self) -> String {
        std::fs::read_to_string(self.cfg.data.join("wardend.run.json")).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).map(|r| r["pid"].to_string()).unwrap_or_default()
    }

    fn open_dashboard(&mut self) {
        match self.api.dashboard_url() {
            Some(url) => {
                ui().shared.lock().unwrap().open = Some(url);
                ui().wake();
            }
            None => self.say("AgentWarden", "The dashboard cannot be opened yet. Try again in a moment.".into(), false),
        }
    }

    fn handle(&mut self, c: Cmd) {
        match c {
            Cmd::Open => {
                if matches!(self.conn, Conn::Up(_)) {
                    self.open_dashboard();
                } else {
                    self.open_when_up = true;
                    self.handle(Cmd::Start);
                }
            }
            Cmd::Start => {
                self.gave_up = None;
                self.retry_at = None;
                self.restarts.reset();
            }
            Cmd::Pause(minutes) => match self.api.post("/api/guard/pause", &json!({ "minutes": minutes })) {
                Ok(_) => log(&self.cfg.data, &format!("protection paused for {minutes} minutes")),
                Err(e) => self.say("Protection was not paused", format!("{e}."), true),
            },
            Cmd::Resume => match self.api.post("/api/guard/resume", &json!({})) {
                Ok(_) => log(&self.cfg.data, "protection turned back on"),
                Err(e) => self.say("Protection is still paused", format!("{e}."), true),
            },
            Cmd::StopSandboxes => self.stop_sandboxes(),
            Cmd::Lockdown(on) => {
                let route = if on { "/api/lockdown/start" } else { "/api/lockdown/end" };
                match self.api.post(route, &json!({ "by": "tray" })) {
                    // The loop's next look, right after this, shows the new state.
                    Ok(_) => log(&self.cfg.data, if on { "lockdown started" } else { "lockdown ended" }),
                    Err(e) => self.say(if on { "Lockdown did not start" } else { "Lockdown is still on" }, format!("{e}."), true),
                }
            }
            Cmd::Ending => {
                self.ending = true;
                log(&self.cfg.data, "Windows is signing out or shutting down");
                if self.daemon.ours() {
                    let how = self.daemon.stop(true);
                    log(&self.cfg.data, &format!("the daemon was asked to stop: {how}"));
                }
                ui().shared.lock().unwrap().ended = true;
            }
            Cmd::Quit => {}
        }
    }

    fn stop_sandboxes(&mut self) {
        let list = match self.api.get("/api/sandboxes") {
            Ok(Value::Array(l)) => l,
            Ok(_) => vec![],
            Err(e) => return self.say("Sandboxes were not stopped", format!("{e}."), true),
        };
        let running: Vec<&Value> = list.iter().filter(|s| matches!(s["status"].as_str(), Some("running" | "paused" | "starting"))).collect();
        let mut failed = vec![];
        for sb in &running {
            let id = sb["id"].as_str().unwrap_or_default();
            if let Err(e) = self.api.post(&format!("/api/sandboxes/{id}/terminate"), &json!({ "reason": "stopped from the tray icon" })) {
                failed.push(format!("{} ({e})", look::clean(sb["name"].as_str().unwrap_or(id), 40)));
            }
        }
        let stopped = running.len() - failed.len();
        if failed.is_empty() {
            let text = match stopped {
                0 => "No sandbox was running.".to_string(),
                1 => "1 sandbox was stopped.".to_string(),
                n => format!("{n} sandboxes were stopped."),
            };
            self.say("Sandboxes stopped", text, false);
        } else {
            self.say("Some sandboxes are still running", format!("Stopped {stopped}. Could not stop: {}.", failed.join(", ")), true);
        }
    }
}
