//! Temporary folders of the tests: removed when the test that made them has passed, kept for
//! a look when it failed.
//!
//! Every test runs in a thread of its own. The folders are remembered in that thread and
//! removed when it ends, which is after everything the test held (the daemon state, its
//! async runtime with the background tasks) is gone. Some parts of the daemon write from a
//! plain thread that can outlive the test, so the folders of passed tests are removed once
//! more when the test program ends.
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Once};

#[derive(Default)]
struct Mine {
    dirs: RefCell<Vec<PathBuf>>,
    failed: Cell<bool>,
}

impl Drop for Mine {
    fn drop(&mut self) {
        if self.failed.get() {
            return;
        }
        for dir in self.dirs.take() {
            let _ = std::fs::remove_dir_all(&dir);
            PASSED.lock().unwrap_or_else(|e| e.into_inner()).push(dir);
        }
    }
}

static PASSED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

extern "C" {
    /// The C library's: `f` runs when the program exits.
    fn atexit(f: extern "C" fn()) -> i32;
}

extern "C" fn at_exit() {
    for dir in PASSED.lock().unwrap_or_else(|e| e.into_inner()).drain(..).filter(|d| d.exists()) {
        for _ in 0..3 {
            if std::fs::remove_dir_all(&dir).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

thread_local! {
    static MINE: Mine = Mine::default();
}

/// Written in the message of a panic that a test makes on purpose: it is not a failed check.
/// (A broken adviser that one test registers is asked in other tests' threads too.)
pub const ON_PURPOSE: &str = "part of the test";

/// For a planned panic that comes from the daemon's own code: called after it was caught.
pub fn that_panic_was_planned() {
    MINE.with(|m| m.failed.set(false));
}

/// Removes `dir` when this test ends, unless a check in it failed.
pub fn remove_after_test(dir: &Path) {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        // SAFETY: a plain function that does not unwind.
        unsafe { atexit(at_exit) };
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !info.payload_as_str().is_some_and(|s| s.contains(ON_PURPOSE)) {
                let _ = MINE.try_with(|m| m.failed.set(true));
            }
            before(info);
        }));
    });
    MINE.with(|m| m.dirs.borrow_mut().push(dir.to_path_buf()));
}

/// A path as this system writes it.
pub fn native(rel: &str) -> String {
    rel.replace('/', std::path::MAIN_SEPARATOR_STR)
}

/// A link to a folder. (On Windows a junction, which needs no special rights to create.)
pub fn link_folder(link: &Path, target: &Path) {
    #[cfg(windows)]
    let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(link).arg(target).output().is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(target, link).is_ok();
    assert!(made, "could not create a link for the test");
}

/// A folder that cannot be listed, until this goes out of scope.
pub struct Closed(PathBuf);

/// Closes a folder to whoever runs the tests. None: they may look everywhere (root).
pub fn close_folder(dir: &Path) -> Option<Closed> {
    allow_listing(dir, false);
    let closed = Closed(dir.to_path_buf());
    if std::fs::read_dir(dir).is_ok() {
        eprintln!("skipped: no folder is closed to this user");
        return None;
    }
    Some(closed)
}

impl Drop for Closed {
    fn drop(&mut self) {
        allow_listing(&self.0, true);
    }
}

#[cfg(unix)]
fn allow_listing(dir: &Path, yes: bool) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(if yes { 0o700 } else { 0 })).unwrap();
}

#[cfg(windows)]
fn allow_listing(dir: &Path, yes: bool) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // (Everyone, by the number that is the same in every language.)
    let what: [&str; 2] = if yes { ["/remove:d", "*S-1-1-0"] } else { ["/deny", "*S-1-1-0:(RD)"] };
    let done = std::process::Command::new("icacls").arg(dir).args(what).creation_flags(CREATE_NO_WINDOW).output();
    assert!(done.is_ok_and(|o| o.status.success()), "the rights of a test's folder could not be changed");
}

/// Removes the link itself, not what it leads to.
pub fn remove_link(link: &Path) {
    if cfg!(windows) { std::fs::remove_dir(link).unwrap() } else { std::fs::remove_file(link).unwrap() }
}

#[test]
fn folders_go_when_a_test_passes_and_stay_when_it_fails() {
    let make = |name: &'static str, message: Option<&'static str>| {
        let t = std::thread::Builder::new().name(name.into()).spawn(move || {
            let dir = std::env::temp_dir().join(format!("wardend-testdir-{name}-{}", std::process::id()));
            std::fs::create_dir_all(dir.join("sub")).unwrap();
            std::fs::write(dir.join("sub").join("f"), "x").unwrap();
            remove_after_test(&dir);
            if let Some(message) = message {
                // What a failed check does, seen by the hook.
                let _ = std::panic::catch_unwind(|| panic!("{message}"));
            }
            dir
        });
        t.unwrap().join().unwrap()
    };
    assert!(!make("passes", None).exists());
    assert!(!make("planned", Some("planned (part of the test)")).exists());
    let kept = make("fails", Some("shown by a test that passes"));
    assert!(kept.join("sub").join("f").is_file());
    std::fs::remove_dir_all(&kept).unwrap();
}

/// An address at which nobody answers. Its port stays taken for as long as the first value lives:
/// one that is only looked up and given back can belong to another test's service a moment later.
pub fn nobody() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
    let taken = tokio::net::TcpSocket::new_v4().unwrap();
    taken.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let address = taken.local_addr().unwrap();
    (taken, address)
}
