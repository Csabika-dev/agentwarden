//! Whether the AI tools can start the hook program at all. On Windows a program that is there
//! starts. Linux and macOS want more: the permission to run, and a disk that allows programs;
//! and macOS stops a downloaded program until the person allows it. Most tools go on without the
//! check then and say nothing, so AgentWarden starts the program once itself (without arguments
//! it does nothing) and tells the person what happened.
use std::path::Path;

use super::PROGRAM;

/// Why the tools cannot use the hook program, and what helps.
#[derive(Clone, Debug, PartialEq)]
pub struct NotUsable {
    /// The problem on the light, see `store::problem_text`.
    pub kind: &'static str,
    /// What is wrong, to be said after the program's name: "is missing next to wardend".
    pub what: String,
    /// What the person can do, to be said before a full stop or ", then click Protect".
    pub fix: String,
}

impl NotUsable {
    /// It is not there, or not as it should be.
    pub fn not_ready(what: impl Into<String>, fix: impl Into<String>) -> NotUsable {
        NotUsable { kind: "hook_file", what: what.into(), fix: fix.into() }
    }

    /// It is there, and this system does not start it.
    #[cfg(unix)]
    fn no_start(what: impl Into<String>, fix: impl Into<String>) -> NotUsable {
        NotUsable { kind: "no_start", what: what.into(), fix: fix.into() }
    }
}

impl std::fmt::Display for NotUsable {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{PROGRAM} {}", self.what)
    }
}

impl std::error::Error for NotUsable {}

#[cfg(windows)]
pub use windows::*;
#[cfg(windows)]
mod windows {
    use super::*;

    pub fn cannot_start(_program: &Path) -> Option<NotUsable> {
        None
    }

    pub fn try_it(_program: &Path, _again: bool) {}
}

#[cfg(unix)]
pub use unix::*;
#[cfg(unix)]
mod unix {
    use super::*;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::ExitStatusExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// Why a program that is there does not start. None: it does, or nobody has tried it yet
    /// (see [`try_it`]). Looks at the disk and starts nothing.
    pub fn cannot_start(program: &Path) -> Option<NotUsable> {
        no_permission(program).or_else(|| {
            let last = LAST.lock().unwrap();
            last.as_ref().filter(|l| l.is_about(program)).and_then(|l| l.refused.clone())
        })
    }

    fn no_permission(program: &Path) -> Option<NotUsable> {
        let name = std::ffi::CString::new(program.as_os_str().as_bytes()).ok()?;
        if unsafe { libc::access(name.as_ptr(), libc::X_OK) } == 0 {
            return None;
        }
        let quoted = format!("'{}'", program.display().to_string().replace('\'', r"'\''"));
        let mode = std::fs::metadata(program).ok()?.permissions().mode();
        Some(if mode & 0o111 == 0 {
            NotUsable::no_start("has no permission to run", format!("Allow it in a terminal with chmod +x {quoted}"))
        } else {
            NotUsable::no_start("may not run from the disk or for the user it belongs to", "Install AgentWarden in your home folder")
        })
    }

    /// What the last try showed, and which file that was about: anything that could change the
    /// answer (another file, its permissions, macOS' mark on a download) shows in the times.
    struct Tried {
        program: PathBuf,
        stamp: Stamp,
        running: bool,
        refused: Option<NotUsable>,
    }
    type Stamp = (u64, u64, u64, i64, i64);
    static LAST: Mutex<Option<Tried>> = Mutex::new(None);

    /// There is one last try for the whole service: tests that try a program take turns.
    #[cfg(test)]
    pub static TAKE_TURNS: Mutex<()> = Mutex::new(());

    fn stamp(program: &Path) -> Option<Stamp> {
        std::fs::metadata(program).ok().map(|m| (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec()))
    }

    impl Tried {
        fn is_about(&self, program: &Path) -> bool {
            self.program == program && stamp(program) == Some(self.stamp)
        }
    }

    /// Starts the program once to see whether it starts, unless that was done since the file last
    /// changed. `again`: also where it was refused, because the person just asked for it (macOS
    /// opens a window each time it stops a program, so never without being asked). Waits a
    /// moment for the answer; one that takes longer is there at the next look.
    pub fn try_it(program: &Path, again: bool) {
        let Some(now) = stamp(program).filter(|_| no_permission(program).is_none()) else { return };
        {
            let mut last = LAST.lock().unwrap();
            if last.as_ref().is_some_and(|l| l.is_about(program) && (l.running || l.refused.is_none() || !again)) {
                return;
            }
            *last = Some(Tried { program: program.into(), stamp: now, running: true, refused: None });
        }
        let path = program.to_path_buf();
        // In a thread of its own: macOS can keep a program waiting until its window is closed.
        let trial = std::thread::spawn(move || {
            let refused = start_once(&path, Duration::from_secs(20)).err();
            let mut last = LAST.lock().unwrap();
            if let Some(l) = last.as_mut().filter(|l| l.program == path && l.stamp == now) {
                (l.running, l.refused) = (false, refused);
            }
        });
        let begun = Instant::now();
        while !trial.is_finished() && begun.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Starts it without arguments, where it only says what it is for.
    pub(super) fn start_once(program: &Path, limit: Duration) -> Result<(), NotUsable> {
        let again = || "Install AgentWarden again".to_string();
        let begun = Instant::now();
        let mut child = loop {
            match Command::new(program).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn() {
                Ok(child) => break child,
                Err(e) => match e.raw_os_error() {
                    // Still being written, by an update for example: that passes.
                    Some(libc::ETXTBSY) if begun.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
                    Some(code) if code == libc::ENOEXEC || code == WRONG_PROCESSOR => return Err(NotUsable::no_start("was made for another kind of computer", "Install the AgentWarden for this computer")),
                    _ => return Err(NotUsable::no_start(format!("does not start ({e})"), again())),
                },
            }
        };
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if begun.elapsed() < limit => std::thread::sleep(Duration::from_millis(2)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(NotUsable::no_start(format!("does not start (it did not end within {} seconds)", limit.as_secs()), again()));
                }
            }
        };
        if status.success() {
            return Ok(());
        }
        if cfg!(target_os = "macos") && status.signal() == Some(libc::SIGKILL) {
            return Err(NotUsable::no_start("was stopped by macOS, because it came from the internet", format!("Open System Settings, then Privacy & Security, and allow {PROGRAM} there")));
        }
        // What the system says about a part that is missing ("error while loading shared libraries: …").
        let mut said = vec![];
        let _ = child.stderr.take().map(|e| e.take(2000).read_to_end(&mut said));
        let said = super::super::store::clip(String::from_utf8_lossy(&said).lines().next().unwrap_or_default(), 200);
        let why = if said.is_empty() { status.to_string() } else { said };
        Err(NotUsable::no_start(format!("does not start ({why})"), again()))
    }

    /// macOS has a number of its own for a program of another processor (EBADARCH).
    const WRONG_PROCESSOR: i32 = if cfg!(target_os = "macos") { 86 } else { libc::ENOEXEC };

    #[cfg(test)]
    mod tests {
        use super::*;

        fn script(dir: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
            let file = dir.join(name);
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            file
        }

        #[test]
        fn a_program_that_does_not_start_is_named_with_the_reason() {
            let dir = crate::approvals::testutil::temp_dir("trial");
            let short = Duration::from_secs(1);
            assert_eq!(start_once(&script(&dir, "good", "#!/bin/sh\nexit 0\n", 0o755), Duration::from_secs(20)), Ok(()));
            let part = start_once(&script(&dir, "part", "#!/bin/sh\necho 'libfoo.so.3: cannot open shared object file' >&2\necho more >&2\nexit 127\n", 0o755), Duration::from_secs(20)).unwrap_err();
            assert_eq!((part.kind, part.to_string()), ("no_start", format!("{PROGRAM} does not start (libfoo.so.3: cannot open shared object file)")));
            let slow = start_once(&script(&dir, "slow", "#!/bin/sh\nexec sleep 60\n", 0o755), short).unwrap_err();
            assert_eq!(slow.what, "does not start (it did not end within 1 seconds)");
            // Another computer's program: the first bytes of one for Windows.
            let other = start_once(&script(&dir, "other", "MZ\u{0}\u{0}\u{0}", 0o755), Duration::from_secs(20)).unwrap_err();
            assert!(other.what == "was made for another kind of computer" || other.what.starts_with("does not start ("), "{other:?}");
            // As macOS stops a program it does not trust.
            let killed = start_once(&script(&dir, "killed", "#!/bin/sh\nkill -9 $$\n", 0o755), Duration::from_secs(20)).unwrap_err();
            assert_eq!(killed.fix.contains("Privacy & Security"), cfg!(target_os = "macos"), "{killed:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn a_refusal_counts_until_the_file_changes_or_the_person_asks_again() {
            let _turn = TAKE_TURNS.lock().unwrap_or_else(|e| e.into_inner());
            // A busy computer takes longer than the moment `try_it` waits.
            let try_it = |program: &Path, again: bool| {
                super::try_it(program, again);
                let begun = Instant::now();
                while LAST.lock().unwrap().as_ref().is_some_and(|l| l.running) && begun.elapsed() < Duration::from_secs(25) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            };
            let dir = crate::approvals::testutil::temp_dir("trial-again");
            let told = dir.join("started");
            let text = |code: u8| format!("#!/bin/sh\necho x >> '{}'\nexit {code}\n", told.display());
            let starts = || std::fs::read_to_string(&told).unwrap_or_default().lines().count();
            let file = script(&dir, "it's a program", &text(1), 0o644);
            // Without the permission it is never started, and the way to give it is said in a form a shell takes.
            try_it(&file, true);
            let why = cannot_start(&file).unwrap();
            assert_eq!((why.what.as_str(), starts()), ("has no permission to run", 0));
            let command = why.fix.strip_prefix("Allow it in a terminal with ").unwrap();
            assert!(Command::new("/bin/sh").args(["-c", command]).status().unwrap().success());
            assert!(cannot_start(&file).is_none(), "nobody has tried it yet");
            try_it(&file, false);
            assert!(cannot_start(&file).unwrap().what.starts_with("does not start ("));
            try_it(&file, false);
            assert_eq!(starts(), 1, "once is enough");
            try_it(&file, true);
            assert_eq!(starts(), 2, "the person asked");
            // The file is replaced by one that works.
            std::fs::remove_file(&file).unwrap();
            script(&dir, "it's a program", &text(0), 0o755);
            assert!(cannot_start(&file).is_none(), "what was seen was another file's");
            try_it(&file, false);
            try_it(&file, true);
            assert_eq!((cannot_start(&file), starts()), (None, 3));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
