//! Guard mode: checks the AI tools a person already uses, where they use them.
//!
//! Each protected tool runs `warden-guard hook <tool> <event>` before and after its
//! actions (the tool's own "hooks"). That program posts the message to `POST /guard/hook`;
//! this module turns it into an [`warden_core::guard::Action`], decides, records, backs up
//! files about to change, scans what was read for prompt injection, and answers in the
//! tool's own format.
//!
//! Guard mode is not a sandbox: the tool runs as the user and asks AgentWarden voluntarily.
//!
//! - `dialect.rs`, `claude.rs`: one tool's hook format (the others live in `integrations`).
//! - `store.rs`: settings, pause, the light, sessions and their counters.
//! - `settings.rs`: the settings on disk, and what holds while that file cannot be read.
//! - `backup.rs`: copies of files before they change, and putting them back.
//! - `deletes.rs`: what a delete would hit, saved first, and a question when it cannot be.
//! - `hook.rs`: what happens on one hook call.
//! - `here.rs`: what the hook program must know as well: names, the home folder.
//! - `proof.rs`: how the hook program knows that it is talking to this daemon.
//! - `lab.rs`: the test lab's pretend messages: what makes them tests, and what that changes.
//! - `trial.rs`: whether the system starts the hook program at all, and if not, why.
//! - `api.rs`: the dashboard's routes.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};

use axum::Router;
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::guard::Context;

use crate::integrations::payload;
use crate::state::{ApiTokens, AppRef};

mod api;
mod backup;
mod claude;
mod deletes;
mod dialect;
mod here;
mod hook;
mod lab;
#[allow(dead_code)] // one part is for the hook program only
mod proof;
mod protected;
mod said;
mod settings;
mod store;
mod trial;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub use tests::use_home;

#[allow(unused_imports)] // the contract the dialects in `integrations` are written against
pub(crate) use backup::id_of;
pub(crate) use deletes::few_saved;
pub use dialect::{listing, search, Dialect, HookEvent, HookReply, Outcome};
/// Claude Code's time limits, for the settings writer in `integrations`.
pub use claude::{HOOK_TIMEOUT_SECS, OLD_TIMEOUT_SECS};
pub use here::{own_program, PROGRAM};
pub use proof::PATH as HELLO;
pub(crate) use store::clip;
pub use trial::NotUsable;
pub(crate) use trial::cannot_start;
use here::HOOK_FILE;

/// The home folder whose AI tools are protected. Tests point it at a temporary folder with
/// `WARDEN_HOME`; everything that reads or writes a tool's settings must go through here.
pub fn home() -> PathBuf {
    std::env::var_os("WARDEN_HOME").map(PathBuf::from).or_else(here::home_folder).unwrap_or_default()
}

/// Where programs keep a person's settings, and what belongs to this computer alone, below the
/// home folder. (Macs have one place for both.)
pub const SETTINGS: &str = if cfg!(windows) { r"AppData\Roaming" } else if cfg!(target_os = "macos") { "Library/Application Support" } else { ".config" };
pub const LOCAL_SETTINGS: &str = if cfg!(windows) { r"AppData\Local" } else if cfg!(target_os = "macos") { "Library/Application Support" } else { ".local/share" };

/// [`SETTINGS`] of the person [`home`] belongs to (on Windows `%APPDATA%`).
pub fn appdata() -> PathBuf {
    settings_folder(if cfg!(windows) { "APPDATA" } else { "XDG_CONFIG_HOME" }, SETTINGS)
}

/// [`LOCAL_SETTINGS`] of the person [`home`] belongs to (on Windows `%LOCALAPPDATA%`).
pub fn local_appdata() -> PathBuf {
    settings_folder(if cfg!(windows) { "LOCALAPPDATA" } else { "XDG_DATA_HOME" }, LOCAL_SETTINGS)
}

/// What the variable says, or the usual place below the home folder. Macs know no such
/// variable, and a test's home folder has only what is in it.
fn settings_folder(variable: &str, usual: &str) -> PathBuf {
    let set = std::env::var_os(variable).map(PathBuf::from).filter(|p| p.is_absolute());
    let counts = !cfg!(target_os = "macos") && std::env::var_os("WARDEN_HOME").is_none();
    set.filter(|_| counts).unwrap_or_else(|| home().join(usual))
}

/// The dialect for a tool id: Claude Code's is built in (the reference); the others come
/// from `crate::integrations`.
pub fn dialect(id: &str) -> Option<&'static dyn Dialect> {
    if id == claude::Claude.id() {
        return Some(&claude::Claude);
    }
    crate::integrations::dialect(id)
}

pub use lab::{mark_tests, TestSession};

/// The answer to one hook message, for the test lab's own tests (the daemon's real messages
/// all come in through the hook program).
#[cfg(test)]
pub async fn answer_for_test(app: &AppRef, tool: &str, event: &str, payload: serde_json::Value) -> serde_json::Value {
    hook::handle(app, json!({ "tool": tool, "event": event, "payload": payload })).await
}

/// Whether this is the key of a security test session that is running (see `lab`).
pub fn is_test_session(app: &AppRef, key: &str) -> bool {
    lab::guard_of(app, key).is_some()
}

/// Whether Guard mode is paused for this tool right now.
pub fn is_paused(app: &AppRef, tool: &str) -> bool {
    store::of(app).paused(app, Some(tool)).is_some()
}

/// Which AI tool a pause that is on now is for: "every AI tool", or the tool's name.
pub fn paused_for(app: &AppRef) -> Option<String> {
    store::of(app).paused(app, None).map(|p| p.tool.as_deref().map_or("every AI tool", warden_core::guard::tool_name).to_string())
}

/// The port this daemon listens on (0 until [`start`] ran, as in unit tests).
static PORT: AtomicU16 = AtomicU16::new(0);

pub fn own_port() -> u16 {
    PORT.load(Ordering::Relaxed)
}

/// The hook program every protected tool runs: `<this>` + `["hook", <tool id>, <event>]`.
/// It sits next to wardend and finds this daemon through a small file next to itself,
/// so the command line needs no folder or port (and no quoting beyond its own path).
/// Each call writes that file again, so it always names this daemon (see [`left_alone`]).
pub fn hook_program() -> Result<PathBuf, NotUsable> {
    let exe = expected_program()?;
    in_order(&exe)?;
    if let Some(data) = store::started_data().filter(|data| !left_alone(&exe, data)) {
        write_hook_file(&exe, &data, PORT.load(Ordering::Relaxed))
            .map_err(|e| NotUsable::not_ready(format!("cannot be set up, because {HOOK_FILE} next to it could not be written ({e:#})"), "Check that AgentWarden may write in its own folder"))?;
    }
    Ok(exe)
}

/// The same for a person who just clicked Protect: a program that this system refused to start
/// is tried again, since they may have allowed it in the meantime. Can take some seconds.
pub fn hook_program_now() -> Result<PathBuf, NotUsable> {
    if let Ok(exe) = expected_program() {
        trial::try_it(&exe, true);
    }
    hook_program()
}

fn expected_program() -> Result<PathBuf, NotUsable> {
    Ok(here::own_program().map_err(|e| NotUsable::not_ready(format!("cannot be looked for ({e})"), "Restart AgentWarden"))?.with_file_name(PROGRAM))
}

/// An error where no AI tool could start the hook program: most tools then go on without the
/// check, and everything would look fine.
fn in_order(exe: &Path) -> Result<(), NotUsable> {
    if !exe.is_file() {
        return Err(NotUsable::not_ready(if cfg!(windows) { "is missing next to wardend.exe" } else { "is missing next to wardend" }, "Install AgentWarden again"));
    }
    // It is written into settings files, which are text.
    if exe.to_str().is_none() {
        return Err(NotUsable::not_ready("is in a folder whose name is not text", "Install AgentWarden in another folder"));
    }
    cannot_start(exe).map_or(Ok(()), Err)
}

/// What the hook program needs to find this daemon, and to decide the same way when the
/// daemon is not running: the data folder (token and settings), the port, this process
/// (so it need not wait for a daemon that is gone) and the computer it is on, the person's home
/// folder (a project can give the tool's programs another one) and the files AgentWarden protects.
fn write_hook_file(exe: &Path, data: &Path, port: u16) -> anyhow::Result<()> {
    let ended = ENDED.lock().unwrap_or_else(|e| e.into_inner());
    if ended.iter().any(|d| d == data) {
        return Ok(());
    }
    // Names that are not text are compared as `to_string_lossy` writes them, there as here.
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let own: Vec<String> = own_paths(data).iter().map(|p| text(p)).collect();
    let body = json!({ "data": text(data), "port": port, "pid": std::process::id(), "sees": here::process_view(), "boot": here::boot(), "home": text(&home()), "own": own });
    crate::state::write_atomic(&exe.with_file_name(HOOK_FILE), serde_json::to_string_pretty(&body)?.as_bytes())
}

/// The data folders whose daemon answers nobody any more: in this process there is only one,
/// except in tests. Whoever writes the small file holds this, one at a time: several parts ask for
/// the hook program at once, and two writes of the same file would take each other's temporary
/// file away.
static ENDED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(vec![]);

/// This daemon lets its port go. Its process can stay for a while (an open dashboard page holds it
/// up), and to the hook program that looks like a daemon that is only busy: it would try again and
/// again, at each step of a tool. So the small file says that it is over, until the next daemon
/// writes it.
pub fn answers_no_more(data: &Path) {
    let mut ended = ENDED.lock().unwrap_or_else(|e| e.into_inner());
    ended.push(data.to_path_buf());
    if let Ok(exe) = expected_program() {
        say_it_ended(&exe, data);
    }
}

/// Only in a file that leads to this daemon: another one may run from the same folder.
fn say_it_ended(exe: &Path, data: &Path) {
    if let Some(mut v) = hook_file_of(exe).filter(|_| asks_here(exe, data)) {
        v["ended"] = json!(true);
        let _ = crate::state::write_atomic(&exe.with_file_name(HOOK_FILE), v.to_string().as_bytes());
    }
}

/// Whether the demo leaves the small file next to this hook program as it is, because it leads
/// to the AgentWarden a person uses from the same folder. Otherwise the demo would decide what
/// their own AI tools may do, also while theirs is not running.
pub fn left_alone(exe: &Path, data: &Path) -> bool {
    crate::state::is_demo(data) && data_of(exe).is_some_and(|theirs| theirs != data && theirs.is_dir())
}

/// Whether the hook program at this place asks this very daemon: it can be known by two names.
pub fn asks_here(exe: &Path, data: &Path) -> bool {
    let port = PORT.load(Ordering::Relaxed);
    hook_file_of(exe).is_some_and(|v| v["data"].as_str().map(Path::new) == Some(data) && v["port"] == port && v["pid"] == std::process::id())
}

/// Whether an AgentWarden answers the hook program at this place.
pub fn is_answered(exe: &Path) -> bool {
    hook_file_of(exe).is_some_and(|v| is_there(&v))
}

/// Whether the daemon that this small file names is there: its process is, and somebody holds its
/// data folder. (The process comes first: to try the lock could get in the way of a daemon that
/// starts in this moment.) Its port says nothing: when it has ended, any program can listen there.
fn is_there(file: &Value) -> bool {
    let process = file["pid"].as_u64().and_then(|pid| u32::try_from(pid).ok()).is_some_and(process_is_there);
    process && file["ended"] != true && file["data"].as_str().is_some_and(|data| crate::state::data_dir_in_use(Path::new(data)))
}

#[cfg(windows)]
fn process_is_there(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    // SAFETY: plain Win32 calls on a handle this function opens and closes itself.
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            // Access denied (5): it is there, and belongs to somebody else.
            return std::io::Error::last_os_error().raw_os_error() == Some(5);
        }
        let there = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
        CloseHandle(h);
        there
    }
}

#[cfg(unix)]
fn process_is_there(pid: u32) -> bool {
    let Some(pid) = libc::pid_t::try_from(pid).ok().filter(|p| *p > 0) else { return false };
    // SAFETY: signal 0 is sent to nobody, it only asks whether the process is there.
    unsafe { libc::kill(pid, 0) == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) }
}

/// The data folder of the daemon that the hook program at this place asks.
fn data_of(exe: &Path) -> Option<PathBuf> {
    hook_file_of(exe)?["data"].as_str().map(PathBuf::from)
}

fn hook_file_of(exe: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(exe.with_file_name(HOOK_FILE)).ok()?).ok()
}

/// Puts back what a hook needs to reach this daemon, where it is gone: the key the hook
/// program shows, and the small file that says where the daemon is. A program that cleans up,
/// or a person tidying a folder, can take either away while the daemon runs, and then nothing
/// is checked while everything looks fine. Answers which files were gone. Blocking file work.
fn put_back(app: &AppRef, exe: &Path, port: u16) -> anyhow::Result<Vec<&'static str>> {
    in_order(exe)?;
    // Only what is surely gone or different counts: a file that another program holds at this
    // moment is looked at again in two seconds.
    let gone = |p: &Path, right: &dyn Fn(&str) -> bool| match std::fs::read(p) {
        Ok(b) => !right(String::from_utf8_lossy(&b).trim()),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    };
    let keys = [(ApiTokens::guard_path(&app.data), &app.tokens.guard), (ApiTokens::api_path(&app.data), &app.tokens.user), (ApiTokens::analyzer_path(&app.data), &app.tokens.analyzer)];
    let lost: Vec<bool> = keys.iter().map(|(p, key)| gone(p, &|t| t == key.as_str())).collect();
    let mut back = vec![];
    if lost.contains(&true) {
        app.tokens.write(&app.data)?;
        if lost[0] {
            back.push("guard.token");
        }
    }
    if !left_alone(exe, &app.data) && gone(&exe.with_file_name(HOOK_FILE), &|t| leads_to_a_daemon(t, &app.data, port)) {
        write_hook_file(exe, &app.data, port)?;
        back.push(HOOK_FILE);
    }
    Ok(back)
}

/// Whether the hook program's small file names this daemon, or another one that runs from the
/// same folder with a data folder of its own (that one's hooks are its own business: two
/// daemons must not take the file from each other every two seconds).
fn leads_to_a_daemon(text: &str, data: &Path, port: u16) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return false };
    if v["data"].as_str().map(Path::new) == Some(data) {
        return v["port"] == port && v["pid"] == std::process::id();
    }
    is_there(&v)
}

/// Every two seconds: hooks can still reach this daemon (see [`put_back`]). What was gone is
/// recorded and shown on the light, and so is what cannot be put back, until it can.
fn keep_reachable(app: &AppRef, g: &store::Guard, exe: &Path, port: u16) {
    if app.port_let_go.load(Ordering::SeqCst) {
        return;
    }
    trial::try_it(exe, false);
    match put_back(app, exe, port) {
        Ok(back) => {
            NOT_USABLE.iter().for_each(|kind| g.mended(kind));
            if !back.is_empty() && !g.has_problem("put_back") {
                app.record(Draft::new("guard", "guard.config", "daemon").severity(Severity::Medium).details(json!({ "problem": "hook_file", "repaired": back })));
                g.warn("put_back");
            }
        }
        Err(e) => not_usable(app, g, &e),
    }
}

/// The problems on the light that are about the hook program.
const NOT_USABLE: [&str; 2] = ["hook_file", "no_start"];

/// Puts it on the light that the AI tools cannot use the hook program, and records it once.
fn not_usable(app: &AppRef, g: &store::Guard, e: &anyhow::Error) {
    let kind = e.downcast_ref::<NotUsable>().map_or("hook_file", |n| n.kind);
    NOT_USABLE.iter().filter(|k| **k != kind).for_each(|k| g.mended(k));
    if !g.has_problem(kind) {
        g.problem(app, kind, json!({ "error": store::clip(&format!("{e:#}"), 300) }));
    }
}

/// AgentWarden's own folders and the hook files it manages: never an AI tool's to change.
/// Each also by the name it has on disk, where that differs from how it was given.
fn own_paths(data: &Path) -> Vec<PathBuf> {
    // (Its keys also on their own: a search through the folder above them comes to them.)
    let mut own = vec![data.to_path_buf(), data.join("secrets")];
    if let Some(dir) = here::own_program().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        own.push(dir);
    }
    own.extend(crate::integrations::managed_paths());
    #[cfg(unix)]
    own.extend(login_entries(&home(), &appdata()));
    let real: Vec<PathBuf> = own.iter().map(|p| backup::real_path(p)).filter(|p| !own.contains(p)).collect();
    own.extend(real);
    own
}

/// What starts AgentWarden at login (`autostart`), while it is there: a tool that takes it away
/// has switched AgentWarden off from the next login on. (On Windows it is no file.)
#[cfg(unix)]
fn login_entries(home: &Path, settings: &Path) -> Vec<PathBuf> {
    use crate::autostart::{mac, Target, UNIT};
    let mut entries = if cfg!(target_os = "macos") {
        use warden_platform::macos::launchd;
        vec![launchd::plist_path(&launchd::default_dir(home), mac::LABEL)]
    } else {
        let t = Target { systemd_dir: settings.join("systemd/user"), xdg_dir: settings.join("autostart") };
        // `systemctl enable` is this link.
        let enabled = t.systemd_dir.join("default.target.wants").join(UNIT);
        t.entries().into_iter().chain([enabled]).collect()
    };
    entries.retain(|e| std::fs::symlink_metadata(e).is_ok());
    entries
}

/// The home folder whose AI tools this daemon protects: [`home`]. Each test daemon has one of
/// its own, without changing the environment.
pub fn home_of(app: &AppRef) -> PathBuf {
    #[cfg(test)]
    if let Some(h) = tests::home_of(&app.data) {
        return h;
    }
    let _ = app;
    home()
}

/// The facts about this PC that `assess` cannot look up itself.
pub(crate) fn context(app: &AppRef, tainted: bool, session_files: Vec<PathBuf>) -> Context {
    let home = home_of(app);
    let real = backup::real_path(&home);
    Context { home: real.clone(), own_paths: own_paths(&app.data), own_port: PORT.load(Ordering::Relaxed), own_pid: std::process::id(), tainted, session_files, other_names: vec![], root: None }.also_named(&home, real)
}

/// As [`context`], for a tool that works in `cwd` as it said so: a command may name its own
/// folder by that name, also when it leads there through a link or a short name.
pub(crate) fn context_in(app: &AppRef, tainted: bool, session_files: Vec<PathBuf>, cwd: Option<&Path>) -> Context {
    let ctx = context(app, tainted, session_files);
    match cwd {
        Some(c) => ctx.also_named(c, backup::real_path(c)),
        None => ctx,
    }
}

/// As [`context_in`], for an action of a session: with the folder of its whole project, when
/// the tool now works in a folder below it.
pub(crate) fn context_for(app: &AppRef, key: &str, tainted: bool, session_files: Vec<PathBuf>, cwd: Option<&Path>) -> Context {
    let mut ctx = context_in(app, tainted, session_files, cwd);
    let first = store::of_session(app, key).session(key, |s| s.cwd.clone()).flatten().map(|f| backup::real_path(&f));
    ctx.root = cwd.map(backup::real_path).and_then(|c| project_root(&ctx.home, first.as_deref(), &c).filter(|top| backup::norm_of(top) != backup::norm_of(&c)));
    ctx
}

/// The home folder, and the project a session works in when the tool is in `cwd`: as in
/// [`project_root`], or `cwd` itself where nothing above it says more. None: it works in the
/// home folder, in Documents or the like, and there is no project to speak of.
pub(crate) fn project_folder(app: &AppRef, key: &str, cwd: &Path) -> Option<(PathBuf, PathBuf)> {
    let home = context(app, false, vec![]).home;
    let first = store::of_session(app, key).session(key, |s| s.cwd.clone()).flatten().map(|f| backup::real_path(&f));
    let cwd = backup::real_path(cwd);
    let top = project_root(&home, first.as_deref(), &cwd).or_else(|| (!too_broad(&home, &cwd)).then_some(cwd))?;
    Some((home, top))
}

/// Whether a folder holds far more than a project: a drive, the home folder, Documents; on
/// Linux and macOS also a system folder and a mounted disk as a whole.
pub(crate) fn too_broad(home: &Path, d: &Path) -> bool {
    let (h, n) = (backup::norm_of(home), backup::norm_of(d));
    d.parent().is_none()
        || (!h.is_empty() && lies_in(&h, &n))
        || ["documents", "desktop", "downloads", "onedrive"].iter().any(|x| n == format!("{h}/{x}"))
        || (!cfg!(windows) && crate::fsafe::unix_broad(&d.to_string_lossy(), &home.to_string_lossy()).is_some())
}

/// Whether a path is a folder or lies in it (both as [`norm_of`]).
fn lies_in(p: &str, dir: &str) -> bool {
    p == dir || p.starts_with(&format!("{}/", dir.trim_end_matches('/')))
}

/// The project a tool works in, which can be more than the folder it reports: Claude Code
/// says `shop\web` after a `cd web`, and `shop\api` is still the same project. The folder the
/// session started in, when the tool is somewhere inside it; otherwise the nearest folder
/// (its own first) with a `.git`. Never one that holds far more than a project
/// ([`too_broad`]): what lies there is not "in the project".
fn project_root(home: &Path, first: Option<&Path>, cwd: &Path) -> Option<PathBuf> {
    match first.filter(|f| !too_broad(home, f) && lies_in(&backup::norm_of(cwd), &backup::norm_of(f))) {
        Some(f) => Some(f.to_path_buf()),
        // At most 8 folders up, as the publish guard looks for the repository.
        None => cwd.ancestors().take(9).take_while(|d| !too_broad(home, d)).find(|d| crate::fsafe::entry(&d.join(".git")).is_some()).map(Path::to_path_buf),
    }
}

/// The path with its folders named as they are on disk (links and short names resolved),
/// for parts that compare a folder a tool reported with one found on disk.
pub(crate) fn real_path(p: &Path) -> PathBuf {
    backup::real_path(p)
}

/// Called once when the daemon starts: remembers the port, writes the hook program's
/// small file, takes in what the hook program decided while the daemon was off, and
/// keeps sessions saved and the pause on time.
pub fn start(app: &AppRef, port: u16) {
    PORT.store(port, Ordering::Relaxed);
    store::set_started(&app.data);
    deletes::register();
    let g = store::of(app);
    g.seen_within(app.audit.head().0);
    let dropped = g.drop_unreadable();
    if dropped > 0 {
        app.record(Draft::new("guard", "guard.backup", "daemon").details(json!({ "skipped": "unreadable", "sessions": dropped })));
    }
    // Without that file no tool's hook finds this daemon: nothing would be checked while
    // everything looked fine. So it is recorded and shown on the light.
    if let Err(e) = hook_program() {
        eprintln!("Guard mode: the hook program is not ready: {e:#}");
        not_usable(app, &g, &e.into());
    }
    hook::take_in_offline_log(app);
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            g.tick(&app);
            // What a hook did without an answer (the daemon was busy) is taken in soon.
            hook::take_in_offline_log(&app);
            if let Ok(exe) = here::own_program() {
                let (app, g) = (app.clone(), g.clone());
                let _ = tokio::task::spawn_blocking(move || keep_reachable(&app, &g, &exe.with_file_name(PROGRAM), port)).await;
            }
        }
    });
}

/// Guard mode's settings as Guard core uses them, for the parts that follow them.
pub fn settings(app: &AppRef) -> warden_core::guard::GuardConfig {
    store::of(app).config()
}

/// Whether the Strict level stands in for settings of the person that could not be read, and
/// that nobody knows any more.
pub fn settings_lost(app: &AppRef) -> bool {
    store::of(app).settings_lost()
}

/// When a Guard session started, and the files on its list of changes: each by its path as
/// [`id_of`], with where it is and AgentWarden's copy of what it held before the session (None:
/// it was not there then, or nobody can say).
pub(crate) fn changed_since(app: &AppRef, key: &str) -> Option<(std::time::SystemTime, Changed)> {
    let g = store::of_session(app, key);
    let copies = g.session_dir(key).join("backup");
    let (started, files) = g.session(key, |s| {
        let mut files = Changed::new();
        for f in &s.files {
            // (A file has more than one line when it was put back in between: the first copy counts.)
            files.entry(f.norm.clone()).or_insert_with(|| (f.path.clone(), (f.copy && !f.late).then(|| copies.join(format!("{}.bin", f.n)))));
        }
        (s.started.clone(), files)
    })?;
    Some((chrono::DateTime::parse_from_rfc3339(&started).ok()?.into(), files))
}

/// See [`changed_since`].
pub(crate) type Changed = std::collections::HashMap<String, (PathBuf, Option<PathBuf>)>;

/// When a Guard session started (RFC 3339), for the parts that must tell what was there
/// before it from what it changed (the publish guard).
pub fn session_started_at(app: &AppRef, key: &str) -> Option<String> {
    store::of_session(app, key).session(key, |s| s.started.clone())
}

/// What the person already said yes to in this session, of one adviser's questions: for an
/// adviser whose question can name several things (files that run later). Nothing for a tool
/// that names no session, as no yes is kept there.
pub fn yes_keys(app: &AppRef, key: &str, source: &str) -> Vec<String> {
    store::of_session(app, key).session(key, |s| if s.id.is_empty() { vec![] } else { s.yes.iter().filter(|(src, _)| src == source).map(|(_, k)| k.clone()).collect() }).unwrap_or_default()
}

/// The session's changes to files that run later (see `runlater`), from its backups. Reads
/// files; None for an unknown session.
pub fn runs_later(app: &AppRef, key: &str) -> Option<serde_json::Value> {
    store::valid_key(key).then(|| backup::runs_later(&store::of(app), key)).flatten()
}

/// The project folders of Guard mode's sessions, the latest first, for a list to choose from.
/// Each was checked with `fsafe::plain_dir` when its session started.
pub fn projects(app: &AppRef) -> Vec<PathBuf> {
    store::of(app).projects()
}

/// What the light, today's numbers and the list of sessions are made from.
#[cfg(test)]
pub fn state_for_test(app: &AppRef) -> serde_json::Value {
    let g = store::of(app);
    let s = g.state(app);
    json!({ "light": s["light"], "today": s["today"], "last": s["last"], "pending": s["pending"], "sessions": g.sessions_json(app), "projects": g.projects() })
}

#[cfg(test)]
pub fn pause_for_test(app: &AppRef, tool: Option<&str>) {
    store::of(app).pause(app, 15, tool.map(str::to_string));
}

/// Guard core's own adviser (what a delete hits), as the daemon's start registers it.
#[cfg(test)]
pub fn register_for_test() {
    deletes::register();
}

#[cfg(test)]
pub fn set_config_for_test(app: &AppRef, cfg: warden_core::guard::GuardConfig) {
    store::of(app).set_config(app, cfg).unwrap();
}

/// A file without which less is asked about than the person chose could not be read: "marks" (the
/// projects marked as not trusted), "memory" (security memory) or "review" (second opinion). The
/// light says so. `held`: another program has it open, and it is still read again.
pub fn lost(app: &AppRef, what: &str, held: bool) {
    store::of(app).lost(what, held);
}

/// Such a file could be read after all, or the person chose anew what was in it.
pub fn regained(app: &AppRef, what: &str) {
    store::of(app).regained(what);
}

/// Something in AgentWarden failed (a panic) while an action was checked: that action may
/// have gone ahead without every check, so it is recorded and shown on the light.
pub fn failed(app: &AppRef, part: &'static str) {
    store::of(app).failed(app, part);
}

/// Another part saw this session do what only a misled agent does (part Y: it reached for a
/// decoy key). From now on it is asked about like a session that read hidden instructions,
/// with `note` on its questions, until the person clears it. False for an unknown session.
pub fn taint(app: &AppRef, key: &str, by: &str, note: &str) -> bool {
    store::of_session(app, key)
        .session(key, |s| {
            s.tainted = true;
            if !s.tainted_by.iter().any(|b| b == by) {
                s.tainted_by.push(by.to_string());
            }
            s.memory_note = note.to_string();
        })
        .is_some()
}

/// Lockdown started: a pause ends, every yes the person gave in a Guard session is taken
/// back, and the questions AgentWarden is asking for a tool are answered no. The answer: how
/// many questions there were.
pub fn lockdown_began(app: &AppRef, why: &str) -> usize {
    store::of(app).lockdown_began(app, why)
}

/// Lockdown is about to end. A question that was just on its way when it began came too late
/// for [`lockdown_began`], and a yes to it must not outlive the lockdown either.
pub fn lockdown_ends(app: &AppRef) {
    store::of(app).take_back_yeses(app);
}

/// What the local AI expects a task to need; see `localai`.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Expectation {
    /// One plain sentence: "Building a website normally needs: changing files in this project, npm."
    pub summary: String,
    /// Categories that are normal for this task.
    pub normal: Vec<warden_core::guard::Category>,
    /// Sites that are normal for this task.
    pub sites: Vec<String>,
    /// Programs that are normal for this task ("npm", "git").
    pub programs: Vec<String>,
    /// Whether changing files is normal at all.
    pub writes: bool,
}

pub fn routes() -> Router<AppRef> {
    api::routes()
}
