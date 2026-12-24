//! warden-guard: the small program an AI tool runs before and after each of its actions
//! (the tool's own "hooks"), so AgentWarden can check them.
//!
//! ```text
//! warden-guard hook <tool id> <event> [--limit <seconds>]
//! ```
//! with the tool's message on standard input, and how long the tool waits for the answer.
//!
//! It passes the message to the AgentWarden daemon (`POST /guard/hook`) and prints what
//! the daemon answers, in the tool's own format. It finds the daemon through a small
//! file next to itself (`warden-guard.json`: data folder, port), which the daemon writes
//! when it starts. In a debug build `WARDEN_GUARD_DATA`, `WARDEN_GUARD_PORT` and
//! `WARDEN_HOME` replace that file and the home folder (tests); a release build ignores
//! them, because an AI tool passes its project's environment on to its hooks.
//! `WARDEN_GUARD_TIMING` makes it report how long it ran.
//!
//! Every connection begins with a question of its own (`GET /guard/hello`): whoever listens
//! there has to prove that it is this daemon (`guard/proof.rs`) before it gets this program's
//! key or a word about the tool. After the daemon has ended, its port is free for anybody.
//!
//! It must never make the AI tool unusable: whatever goes wrong, it prints nothing and
//! exits with 0, which the tools read as "no opinion". (Cursor would stop, so it is told to go
//! on, and Antigravity wants every answer said; see `payload::go_on`.) When the daemon is not running,
//! it does what the settings say (`when_off` in `<data>/guard.json`): allow everything
//! (the default), or block what the same rules would ask about or block.
//!
//! A daemon that is there but gives no usable answer (it crashed on the way, is too slow, or
//! cannot be reached because of all the others that want to) is not "switched off": nobody chose
//! that. What the built-in rules would ask about
//! or block, and every delete (nothing was saved first), is then put to the person in the
//! tool's own question; everything else goes ahead.
//!
//! Only Claude Code's messages are read in full here. In those of the other tools it finds the
//! command line, the patch or the files (`guessed`): enough to refuse a risky action when no
//! answer came. While the daemon is off they are allowed, whatever the settings say. Each action
//! that goes ahead unchecked leaves a line in `<data>/guard/offline.jsonl`, which the daemon
//! reports.
//!
//! Two cases are refused: the daemon was asking the person about an action, or copying
//! the files it changes, and the answer never came (nobody said yes to that action); and
//! a message about an action that is too large to be checked.
//!
//! What it refuses by itself it refuses in the form the tool takes for a "no" (`payload::deny`):
//! an exit code alone does not stop every one of them.
//!
//! A message that no JSON reader takes would leave its action unchecked without a word, and
//! one character is enough for that. So every message is mended first (`warden_core::mend`),
//! and one that still cannot be read counts as risky, here and in the daemon.
//!
//! When a Claude Code session starts and the daemon is not running, the person is told so
//! once, in Claude Code. Codex and Gemini CLI show it too (`tells_the_person`). The session is
//! never held up.
//!
//! Lockdown (the person's emergency stop, `<data>/lockdown.json`) holds without the
//! daemon too: then everything but reading is refused, whatever `when_off` says.
//!
//! No async runtime, no HTTP library and no window: it starts for every action of the
//! tool, so it has to be quick. It is a console program on purpose: tools that start
//! hooks through a shell only wait for console programs and read their output.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use warden_core::guard::words::{question, Question, Why};
use warden_core::guard::{assess, target_of, Action, ActionKind, Assessment, Context, Finding, GuardConfig, Rule};
use warden_core::mend::mended;

// The daemon's own code for Claude Code's format, so both answer the same way.
// The parts only the daemon needs are unused here.
#[allow(dead_code)]
#[path = "../guard/claude.rs"]
mod claude;
#[allow(dead_code)]
#[path = "../guard/dialect.rs"]
mod dialect;
#[allow(dead_code)]
#[path = "../guard/here.rs"]
mod here;
#[allow(dead_code)]
#[path = "../guard/proof.rs"]
mod proof;

use dialect::{Dialect, HookEvent, HookReply, Outcome};

// How the daemon's dialects for the other tools read a message. It looks for these names where
// they are in the daemon.
#[allow(dead_code, unused_imports)]
#[path = "../integrations/payload.rs"]
mod payload;
#[allow(unused_imports)]
mod guard {
    pub use crate::dialect::{listing, search, Dialect, HookEvent, HookReply, Outcome};
}

/// The largest message read from the tool (the daemon takes 16 MB with the wrapping).
const MAX_INPUT: usize = 16 * 1024 * 1024 - 4096;
/// The largest answer read from the daemon. An answer that hides keys holds the tool's whole
/// result again, as text inside text, which can be several times as long.
const MAX_ANSWER: usize = 4 * MAX_INPUT;
/// The largest answer read from somebody who still has to prove who they are: a few lines.
const MAX_HELLO: usize = 4096;
/// How long the first try to reach the daemon may take. It is on this PC, and the system takes the
/// connection for it, so this is plenty.
const CONNECT: Duration = Duration::from_millis(300);
/// How long each further try takes. Whoever was not let in is not told so on Windows, and gets in
/// sooner by asking again than by waiting.
const AGAIN: Duration = Duration::from_millis(50);
/// How long the daemon gets for an ordinary answer, all tries to reach it and its proof included.
/// Questions to the person use the daemon's "hold" answer and wait as long as the daemon says.
const ANSWER: Duration = Duration::from_secs(5);
/// How much longer than the daemon says this program waits for that answer, counted from its
/// own start. The daemon keeps ten seconds free before the tool gives up: a daemon that hangs
/// must not use them up, because after its limit the tool would just go on.
const LATE: Duration = Duration::from_secs(6);
/// How long this program looks where the protected places really are, all together. A disk in the
/// network that stopped answering can keep a look for minutes. (The tests run many at a time on a
/// busy computer; how long it takes is not what they are about.)
const LOOK: Duration = Duration::from_millis(if cfg!(test) { 5_000 } else { 300 });
/// The record of what happened without the daemon never grows past this.
const MAX_OFFLINE_LOG: u64 = 256 * 1024;

/// An environment variable that only a test build listens to.
fn test_var(name: &str) -> Option<std::ffi::OsString> {
    if cfg!(debug_assertions) { std::env::var_os(name) } else { None }
}

/// What came of asking the daemon.
enum Asked {
    Answer(HookReply),
    /// Nobody there, or only somebody else: it is not running.
    Off,
    /// It is there, but could not be reached, or gave no answer that can be used, in time.
    NoAnswer,
    /// It was asking the person, or copying files first, and the answer never came.
    Lost,
}

/// What came of asking whoever took the connection for the daemon's proof.
enum Proof {
    Right,
    /// Another answer, or the connection ended without one.
    Wrong,
    /// Nothing, or not all of it, in time.
    Silent,
}

/// The time until then. None: it is up.
fn left(until: Instant) -> Option<Duration> {
    until.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())
}

/// Reads what the other side sends, until `whole` says that this is all of it, the connection
/// ends or `most` bytes are there. None: not by `until`. That is the time for all of it: a read
/// timeout alone would start again with each piece.
fn read(s: &mut TcpStream, until: Instant, most: usize, whole: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    use std::io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
    let mut got = Vec::new();
    let mut piece = vec![0; most.min(64 * 1024)];
    while got.len() < most && !whole(&got) {
        s.set_read_timeout(Some(left(until)?)).ok()?;
        match s.read(&mut piece) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&piece[..n]),
            Err(e) if e.kind() == Interrupted => {}
            Err(e) if matches!(e.kind(), TimedOut | WouldBlock) => return None,
            Err(_) => break,
        }
    }
    Some(got)
}

/// The first lines of an answer in small letters, and what follows them. None: they are not all
/// there.
fn parts(answer: &[u8]) -> Option<(String, &[u8])> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((String::from_utf8_lossy(&answer[..end]).to_ascii_lowercase(), &answer[end + 4..]))
}

/// Whether the first lines of an answer say that it is one, in the form the daemon writes.
fn is_good(head: &str) -> bool {
    head.starts_with("http/1.1 200") && !head.contains("transfer-encoding")
}

/// Whether this is the daemon's program. (An update puts a running one into another folder, and
/// Linux says so when the file of a running program was deleted.)
fn is_daemon(program: &Path) -> bool {
    let name = program.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    name.trim_end_matches(" (deleted)") == if cfg!(windows) { "wardend.exe" } else { "wardend" }
}

/// Whether a process belongs to this user, and which program it runs. None: that is not said.
/// To be refused says nothing: in a sandbox of its own a tool may not look at the processes of
/// this user either.
#[cfg(all(unix, not(target_os = "macos")))]
fn who_is(pid: u32) -> (Option<bool>, Option<PathBuf>) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: only asks for this process's user number.
    let me = unsafe { libc::geteuid() };
    (std::fs::metadata(format!("/proc/{pid}")).ok().map(|m| m.uid() == me), std::fs::read_link(format!("/proc/{pid}/exe")).ok())
}

/// Whether this process has ended. It keeps its number until the program that started it takes
/// note of that.
#[cfg(all(unix, not(target_os = "macos")))]
fn has_ended(pid: libc::pid_t) -> bool {
    // Its state stands after its name, which is in brackets and can hold some itself.
    let about = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    about.rsplit_once(") ").is_some_and(|(_, state)| state.starts_with(['Z', 'X']))
}

/// As on Linux. The system says "no such process" of one that has ended, although a signal finds it.
#[cfg(target_os = "macos")]
fn has_ended(pid: libc::pid_t) -> bool {
    // SAFETY: the call gets a buffer and its size.
    unsafe {
        let mut about: libc::proc_bsdshortinfo = std::mem::zeroed();
        let size = std::mem::size_of_val(&about) as libc::c_int;
        libc::proc_pidinfo(pid, libc::PROC_PIDT_SHORTBSDINFO, 0, (&raw mut about).cast(), size) != size
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

/// As on Linux.
#[cfg(target_os = "macos")]
fn who_is(pid: u32) -> (Option<bool>, Option<PathBuf>) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(pid) = libc::c_int::try_from(pid) else { return (None, None) };
    // SAFETY: each call gets a buffer and its size, and what it says it wrote is read from it.
    unsafe {
        let mut about: libc::proc_bsdshortinfo = std::mem::zeroed();
        let size = std::mem::size_of_val(&about) as libc::c_int;
        let told = libc::proc_pidinfo(pid, libc::PROC_PIDT_SHORTBSDINFO, 0, (&raw mut about).cast(), size) == size;
        let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let length = libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32);
        let program = usize::try_from(length).ok().filter(|n| *n > 0).map(|n| PathBuf::from(std::ffi::OsStr::from_bytes(&path[..n])));
        (told.then(|| about.pbsi_uid == libc::geteuid()), program)
    }
}

/// As on Linux, but only which program it is: the list of all processes says that to everybody.
#[cfg(windows)]
fn who_is(pid: u32) -> (Option<bool>, Option<PathBuf>) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    // SAFETY: plain Win32 calls on a handle this function opens and closes itself; the entry they
    // fill in says its own size.
    unsafe {
        let all = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if all == INVALID_HANDLE_VALUE {
            return (None, None);
        }
        let mut one = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..std::mem::zeroed() };
        let mut more = Process32FirstW(all, &mut one) != 0;
        while more && one.th32ProcessID != pid {
            more = Process32NextW(all, &mut one) != 0;
        }
        CloseHandle(all);
        let name = one.szExeFile.split(|c| *c == 0).next().unwrap_or_default();
        (None, more.then(|| PathBuf::from(String::from_utf16_lossy(name))))
    }
}

/// Where the daemon is.
struct Daemon {
    data: PathBuf,
    port: u16,
    pid: Option<u32>,
    /// It said itself that it answers nobody any more. Its process can still be there for a while.
    ended: bool,
    /// Which processes the daemon can see (see `here::process_view`).
    #[cfg_attr(windows, allow(dead_code))]
    sees: Option<String>,
    /// Which start of which computer the daemon belongs to (see `here::boot`).
    boot: Option<String>,
    /// The person's home folder, as the daemon knows it.
    home: Option<PathBuf>,
    /// AgentWarden's own files and the hook files it manages.
    own: Vec<PathBuf>,
}

impl Daemon {
    fn find() -> Option<Self> {
        if let (Some(data), Some(port)) = (test_var("WARDEN_GUARD_DATA"), test_var("WARDEN_GUARD_PORT").and_then(|p| p.to_str()?.parse().ok())) {
            let data = PathBuf::from(data);
            return Some(Self { own: vec![data.clone()], data, port, pid: None, ended: false, sees: None, boot: None, home: None });
        }
        let exe = here::own_program().ok()?;
        let v: Value = serde_json::from_slice(&std::fs::read(exe.with_file_name(here::HOOK_FILE)).ok()?).ok()?;
        let text = |name: &str| v.get(name).and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string);
        let data = PathBuf::from(text("data")?);
        let mut own: Vec<PathBuf> = v.get("own").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(PathBuf::from).collect();
        own.push(data.clone());
        own.extend(exe.parent().map(PathBuf::from));
        let pid = v.get("pid").and_then(Value::as_u64).and_then(|p| u32::try_from(p).ok());
        let ended = v.get("ended") == Some(&json!(true));
        Some(Self { data, port: u16::try_from(v.get("port")?.as_u64()?).ok()?, pid, ended, sees: text("sees"), boot: text("boot"), home: text("home").map(PathBuf::from), own })
    }

    /// False only when the daemon has surely ended: then there is no need to
    /// wait for a connection that nobody takes. (True proves nothing, see `hello`.)
    fn may_be_running(&self) -> bool {
        !self.ended && !self.is_elsewhere(here::boot()) && self.may_have_its_process()
    }

    /// Whether the daemon belongs to another computer that shares this home folder, or ran before
    /// this one was started last. Nobody is asked here then: whoever has its port on this computer
    /// could get the right proof from the daemon itself, on the other one, and pass it on. (Where
    /// other processes are seen than where the daemon is, this says nothing: a container can have
    /// a text of its own for it.)
    fn is_elsewhere(&self, here: Option<String>) -> bool {
        self.sees == here::process_view() && self.boot.is_some() && here.is_some() && self.boot != here
    }

    /// False only when the daemon's process is surely gone.
    #[cfg(windows)]
    fn may_have_its_process(&self) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
        let Some(pid) = self.pid else { return true };
        // SAFETY: plain Win32 calls on a handle this function opens and closes itself.
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                // No such process. (A process this user may not open is still "maybe".)
                return std::io::Error::last_os_error().raw_os_error() == Some(5);
            }
            let running = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
            CloseHandle(h);
            running
        }
    }

    /// As on Windows.
    #[cfg(unix)]
    fn may_have_its_process(&self) -> bool {
        let Some(pid) = self.pid.and_then(|p| libc::pid_t::try_from(p).ok()).filter(|p| *p > 0) else { return true };
        // SAFETY: signal 0 is not sent to anybody, it only asks whether the process is there.
        let there = unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
        // "No such process" says nothing to a program that sees other processes than the daemon.
        there && !has_ended(pid) || self.sees != here::process_view()
    }

    /// False only when the process that is noted as the daemon surely is not: its number went to
    /// another user's process or to another program. What cannot be told counts as "it may be",
    /// and nothing can be told about a process that has ended since.
    fn may_be_ours(&self) -> bool {
        let Some(pid) = self.number() else { return true };
        let (mine, program) = who_is(pid);
        mine != Some(false) && program.is_none_or(|p| is_daemon(&p))
    }

    /// The number of the daemon's process, where it says something: it does not where other
    /// processes are seen than where the daemon is.
    fn number(&self) -> Option<u32> {
        self.pid.filter(|_| self.sees == here::process_view())
    }

    /// A connection to the daemon, or what it means that there is none.
    ///
    /// That nobody takes the connection does not say that the daemon is off: any program can open so
    /// many of them that the system turns the next ones away, and this one with them. So as long as
    /// the daemon's process is there, this tries again until the time is up, and then it is a daemon
    /// that did not answer. Only its process, or the daemon itself, says that it is off.
    fn reach(&self, until: Instant) -> Result<TcpStream, Asked> {
        let mut time = CONNECT;
        loop {
            let tried = Instant::now();
            let Some(left) = left(until) else { return Err(Asked::NoAnswer) };
            let refused = match TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.port)), left.min(time)) {
                Ok(connection) => return Ok(connection),
                Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
            };
            // It may have ended in the meantime: it says so in its file before its process is gone.
            let says_so = || Self::find().is_some_and(|now| now.ended && now.pid == self.pid);
            if !self.may_be_running() || says_so() || !self.may_be_ours() {
                return Err(Asked::Off);
            }
            // Nothing can be told about its process. Linux and macOS refuse a connection only where
            // nobody listens, and drop it where too many wait. Windows does not say which it is.
            if self.number().is_none() && (refused || cfg!(windows)) {
                return Err(Asked::Off);
            }
            time = AGAIN;
            std::thread::sleep(AGAIN.saturating_sub(tried.elapsed()));
        }
    }

    /// Asks whoever took this connection to prove that it is the daemon: that it knows the key,
    /// for a number made up just now and for this port. It is told nothing else.
    fn hello(&self, s: &mut TcpStream, token: &str, until: Instant) -> Proof {
        let Some(number) = proof::fresh_number() else { return Proof::Silent };
        let _ = (s.set_write_timeout(Some(ANSWER)), s.set_nodelay(true));
        let ask = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{}: {number}\r\n\r\n", proof::PATH, self.port, proof::HEADER);
        if s.write_all(ask.as_bytes()).is_err() {
            return Proof::Wrong;
        }
        // The connection stays open for the message, so the answer ends where its first lines say.
        let as_long = |head: &str| head.lines().any(|l| l.strip_prefix("content-length:").is_some_and(|n| n.trim() == proof::DIGITS.to_string()));
        let whole = |got: &[u8]| parts(got).is_some_and(|(head, said)| !as_long(&head) || said.len() >= proof::DIGITS);
        match read(s, until, MAX_HELLO, whole) {
            None => Proof::Silent,
            Some(got) if parts(&got).is_some_and(|(head, said)| is_good(&head) && as_long(&head) && proof::is_right(said, token, &number, self.port)) => Proof::Right,
            Some(_) => Proof::Wrong,
        }
    }

    /// One request to the daemon, on a connection it has given its proof on. None: no usable
    /// answer by `until`.
    fn post(&self, mut s: TcpStream, token: &str, body: &[u8], until: Instant) -> Option<Value> {
        s.set_write_timeout(Some(left(until)?.min(ANSWER))).ok()?;
        let head = format!(
            "POST /guard/hook HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nX-Warden: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.port,
            body.len()
        );
        s.write_all(head.as_bytes()).ok()?;
        s.write_all(body).ok()?;
        let got = read(&mut s, until, MAX_ANSWER, |_| false)?;
        let (_, answer) = parts(&got).filter(|(head, _)| is_good(head))?;
        serde_json::from_slice(answer).ok()
    }

    /// Asks the daemon about this message. `limit`: the seconds the tool waits, as the hook's
    /// entry says; `started`: when this program did.
    fn ask(&self, tool: &str, event: &str, limit: Option<u64>, input: &[u8], started: Instant) -> Asked {
        if !self.may_be_running() {
            return Asked::Off;
        }
        // The key is read before the connection is made. Each start of the daemon makes a new one,
        // once the port is its own. So a proof that fits this key comes from the daemon that had
        // the port already, and not from one that started since then and is asked by somebody who
        // took this connection.
        let token = std::fs::read_to_string(self.data.join("secrets").join("guard.token")).unwrap_or_default();
        let token = token.trim();
        let until = Instant::now() + ANSWER;
        let mut connection = match self.reach(until) {
            Ok(connection) => connection,
            Err(why) => return why,
        };
        // Without its key this program cannot ask, but somebody is there: a tool that cleans
        // up removed the file while the daemon runs (which puts it back within seconds).
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Asked::NoAnswer;
        }
        match self.hello(&mut connection, token, until) {
            Proof::Right => {}
            // Somebody else has its port and its process number: it is not running.
            Proof::Wrong if !self.may_be_ours() => return Asked::Off,
            // It may be there all the same, or was until a moment ago. A key file that somebody
            // damaged must not make it count as switched off, where most settings let
            // everything go ahead.
            Proof::Wrong | Proof::Silent => return Asked::NoAnswer,
        }
        // The tool's message goes in as it came; the names after it are this program's own
        // and win over anything of the same name inside a message that is not what it seems.
        let mut body = Vec::with_capacity(input.len() + 128);
        body.extend_from_slice(b"{\"payload\":");
        body.extend_from_slice(if input.iter().all(u8::is_ascii_whitespace) { b"null" } else { input });
        body.extend_from_slice(format!(",\"tool\":{},\"event\":{},\"limit\":{}}}", json!(tool), json!(event), json!(limit)).as_bytes());
        let Some(mut answer) = self.post(connection, token, &body, until) else { return Asked::NoAnswer };
        // The daemon is asking the person, or copying files: come back and wait for the answer.
        // It may have ended since, so this connection too begins with its proof.
        if let Some(hold) = answer.get("hold") {
            let claim = || {
                let until = started + Duration::from_secs(hold.get("seconds")?.as_u64()?.min(600)) + LATE;
                let soon = until.min(Instant::now() + ANSWER);
                let mut connection = self.reach(soon).ok()?;
                let Proof::Right = self.hello(&mut connection, token, soon) else { return None };
                self.post(connection, token, json!({ "hold": hold.get("id")?.as_str()? }).to_string().as_bytes(), until)
            };
            match claim() {
                // Exit code 2 and nothing on standard output: the daemon does not know this
                // question, or no longer asks it. Whose it was, only this program knows.
                Some(a) if a["exit"] != 2 || a["stdout"].is_string() => answer = a,
                _ => return Asked::Lost,
            }
        }
        match answer.get("exit").and_then(|_| serde_json::from_value(answer.clone()).ok()) {
            Some(reply) => Asked::Answer(reply),
            None => Asked::NoAnswer,
        }
    }

    /// The answer to an action the daemon was asking about when it went quiet: no.
    fn lost(&self, tool: &str, event: &str, input: &[u8]) -> HookReply {
        let for_model = "AgentWarden was asking the user about this action, or copying the files it would change, and no answer came back, so it was not allowed. Do not try to reach the same result another way. Stop and tell the user; they can try again.";
        refuse(tool, event, input, for_model, "AgentWarden got no answer about this action in time, so it was not allowed.")
    }

    /// A message larger than the daemon takes. An action that cannot be checked is not
    /// let through; what a finished action returned is noted as not checked.
    fn too_big(&self, tool: &str, event: &str, input: &[u8]) -> Option<HookReply> {
        if !is_before(event) {
            self.note(json!({ "ts": warden_core::now_rfc3339(), "tool_id": tool, "unchecked": "too_big" }));
            return None;
        }
        let for_model = "AgentWarden could not check this action: its message is larger than AgentWarden reads (16 MB), so it was not allowed. Do not try to reach the same result another way. Stop and tell the user; a smaller step may work.";
        Some(refuse(tool, event, input, for_model, "AgentWarden could not check this action because it is too large, so it was not allowed."))
    }

    /// No answer from the daemon. Lockdown first; then what the settings want for that
    /// case (see `blocked_without_daemon`); then, unless it is switched off, the person
    /// (`ask_instead`); and a line when an action goes ahead unchecked, or when nobody looked
    /// at what a finished one gave back.
    fn without_daemon(&self, tool: &str, event: &str, input: &[u8], off: bool) -> Option<HookReply> {
        if off && event == "SessionStart" && tells_the_person(tool) {
            return self.off_at_the_start(tool, input);
        }
        let before = is_before(event);
        if before && warden_core::lockdown::is_on(&self.data) {
            return self.locked_down(tool, event, input);
        }
        if let Some(blocked) = self.blocked_without_daemon(tool, event, input, off) {
            return Some(blocked);
        }
        let asked = if off { None } else { self.ask_instead(tool, event, input) };
        if asked.is_some() {
            return asked;
        }
        let unchecked = match (before, off) {
            (true, true) => "off",
            (true, false) => "no_answer",
            (false, false) if is_after(event) && self.settings().unwrap_or_default().scan_content => "result",
            _ => return None,
        };
        self.note(json!({ "ts": warden_core::now_rfc3339(), "tool_id": tool, "unchecked": unchecked }));
        None
    }

    /// A session begins and nothing is going to be checked: the person should know now, not
    /// after AgentWarden runs again. Only said, never held up. None: this session (its text
    /// was only shortened) has heard it.
    fn off_at_the_start(&self, tool: &str, input: &[u8]) -> Option<HookReply> {
        let source = serde_json::from_slice::<Value>(input).ok().and_then(|v| v.get("source")?.as_str().map(str::to_string));
        if source.as_deref() == Some("compact") {
            return None;
        }
        let start = how_to_start();
        // Without the daemon only Claude Code's steps are judged one by one.
        let judged = tool == "claude-code";
        let said = if warden_core::lockdown::is_on(&self.data) {
            let refused = if judged { "everything except reading" } else { "every step" };
            format!("AgentWarden is not running, but Lockdown is on: {refused} is refused. To end it, start AgentWarden and press \"End lockdown\". {start}")
        } else if judged && self.settings().is_some_and(|c| c.when_off == "block_risky") {
            format!("AgentWarden is not running. Risky actions are blocked until you start it, and nothing is saved. {start}")
        } else {
            format!("AgentWarden is not running, so nothing is checked or saved. {start}")
        };
        Some(HookReply { stdout: Some(json!({ "systemMessage": said }).to_string()), stderr: None, exit: 0 })
    }

    /// Lockdown is on and the daemon cannot say so itself: only reading what the rules have
    /// nothing against goes ahead. None: it may.
    fn locked_down(&self, tool: &str, event: &str, input: &[u8]) -> Option<HookReply> {
        if tool == "claude-code" {
            let Some(step) = step(tool, event, input) else { return Some(HookReply::default()) };
            // Settings that cannot be read do not make reading impossible: the defaults judge it.
            let a = judged(&step.action, step.unread, &self.settings().unwrap_or_default(), &self.context());
            if warden_core::lockdown::allows(&step.action.kind, a.rule) {
                return None;
            }
        }
        Some(refuse(tool, event, input, warden_core::lockdown::FOR_MODEL, warden_core::lockdown::FOR_USER))
    }

    /// The person's settings (the last ones that could be read, when the file cannot be), with
    /// what they protected also under its real name. None: there are none yet.
    fn settings(&self) -> Option<GuardConfig> {
        let mut cfg = warden_core::ownfile::settings(&self.data)?;
        let real = real_places(&cfg.protected_paths, &self.home_folder());
        cfg.protected_paths.extend(real);
        Some(cfg)
    }

    fn home_folder(&self) -> PathBuf {
        test_var("WARDEN_HOME").map(PathBuf::from).or_else(|| self.home.clone()).or_else(here::home_folder).unwrap_or_default()
    }

    fn context(&self) -> Context {
        let home = self.home_folder();
        // A home folder behind a link (/home is one to /var/home on some systems) is known by
        // both names, as in the daemon.
        let real = if cfg!(windows) { home.clone() } else { std::fs::canonicalize(&home).unwrap_or_else(|_| home.clone()) };
        Context { home: real.clone(), own_paths: self.own.clone(), own_port: self.port, own_pid: self.pid.unwrap_or(0), tainted: false, session_files: vec![], other_names: vec![], root: None }.also_named(&home, real)
    }

    /// The daemon is not running (`off`) or did not answer: what the person chose for
    /// that case. None: the action goes ahead.
    fn blocked_without_daemon(&self, tool: &str, event: &str, input: &[u8], off: bool) -> Option<HookReply> {
        let cfg = self.settings()?;
        if cfg.when_off != "block_risky" {
            return None;
        }
        let Step { format, message, action, unread } = step(tool, event, input)?;
        let d = format?;
        let a = judged(&action, unread, &cfg, &self.context());
        let first = a.findings.first()?;
        if a.rule == Rule::Allow {
            return None;
        }
        self.note_blocked(&action, Some(first), off);
        let what = does(&question(&action, &a, &cfg, &Why::default()));
        // Said as it is: "not running" sends a person looking for the wrong thing when
        // AgentWarden is only slow.
        let (state, then) = if off { ("is not running", "they can start AgentWarden, or do this themselves") } else { ("did not answer in time", "they can try again, or do this themselves") };
        Some(d.reply(event, &message, &Outcome {
            rule: Rule::Block,
            for_model: format!("AgentWarden {state}, and the user's settings say to block risky actions when it cannot check them. This action would {what}. Do not try to reach the same result another way. Stop and tell the user: {then}."),
            for_user: format!("AgentWarden {state}. It blocked this because it would {what}."),
            warning: None,
            output: None,
        }))
    }

    /// The daemon took the call and gave no usable answer. What the built-in rules would ask
    /// about or block, and every delete, waits for the person's yes in the tool's own
    /// question: half a folder may have been saved, or nothing. Where the tool would not ask,
    /// it is refused. None: nothing speaks against it.
    fn ask_instead(&self, tool: &str, event: &str, input: &[u8]) -> Option<HookReply> {
        let Step { format, message, action, unread } = step(tool, event, input)?;
        let (cfg, ctx) = (self.settings().unwrap_or_default(), self.context());
        let a = judged(&action, unread, &cfg, &ctx);
        let deletes = !warden_core::deletes::plan(&action, &cfg, &ctx).is_empty();
        if a.rule == Rule::Allow && !deletes {
            return None;
        }
        let first = a.findings.first();
        let late = format!("AgentWarden did not answer in time, so it could not check this{} first", if deletes { " or save the files" } else { "" });
        let q = question(&action, &a, &cfg, &Why::default());
        let wants = match a.rule {
            // Nothing the rules would ask about, only a delete nobody saved the files of.
            Rule::Allow if first.is_none() => ended(format!("{} wants to delete files: {}", q.tool, q.about)),
            Rule::Allow => ended(format!("{} wants to {}", q.tool, q.what())),
            _ => q.text(),
        };
        if let Some(d) = format.filter(|d| d.asks_natively(event, &message)) {
            self.note(json!({ "ts": warden_core::now_rfc3339(), "tool_id": tool, "unchecked": "asked" }));
            let for_user = format!("AgentWarden: {wants} {late}. Allow it only if you are sure.");
            return Some(d.reply(event, &message, &Outcome { rule: Rule::Ask, for_user, ..Default::default() }));
        }
        self.note_blocked(&action, first, false);
        let for_model = format!("{late}, and did not allow it. Do not try to reach the same result another way. Stop and tell the user: they can try again, or do this themselves.");
        Some(refuse(tool, event, input, &for_model, &format!("{late}, and did not allow it. {wants}")))
    }

    /// Keeps a line about an action that was refused here, for the daemon to record.
    fn note_blocked(&self, action: &Action, first: Option<&Finding>, off: bool) {
        let kind = serde_json::to_value(&action.kind).ok().and_then(|k| k.get("type").and_then(Value::as_str).map(str::to_string)).unwrap_or_default();
        let (what, target) = first.map_or(("", ""), |f| (f.what.as_str(), f.target.as_str()));
        self.note(json!({ "ts": warden_core::now_rfc3339(), "tool_id": action.app, "tool": action.tool, "kind": kind, "target": target_of(action), "what": what, "finding_target": target, "late": !off }));
    }

    /// Keeps a line for the daemon to record when it can: a block, an action that went ahead
    /// unchecked, or one the person was asked about here.
    fn note(&self, line: Value) {
        let folder = self.data.join("guard");
        let path = folder.join("offline.jsonl");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_OFFLINE_LOG) {
            return;
        }
        let (mut dir, mut file) = (std::fs::DirBuilder::new(), std::fs::OpenOptions::new());
        dir.recursive(true);
        file.create(true).append(true);
        // For this user's eyes only: it says what their AI tools did.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            dir.mode(0o700);
            file.mode(0o600);
        }
        let _ = dir.create(folder);
        if let Ok(mut f) = file.open(path) {
            // In one piece: a tool runs several hooks at the same moment.
            let _ = f.write_all(format!("{line}\n").as_bytes());
        }
    }
}

/// Where the protected places that are links really are, as the daemon looks them up
/// (`guard/protected.rs`). On a Mac `~/Dropbox` leads into `~/Library/CloudStorage`: a tool can
/// name a file there by either, and the rules compare names as text.
fn real_places(given: &[String], home: &Path) -> Vec<String> {
    let full = |p: &String| {
        let p = p.trim_matches('\'');
        match p.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => home.join(rest.trim_start_matches(['/', '\\'])),
            _ => PathBuf::from(p),
        }
    };
    // (A name without a folder is another place in each project, and a computer in the network is
    // not asked at all.)
    let places: Vec<PathBuf> = given.iter().map(full).filter(|p| p.is_absolute() && !p.to_string_lossy().starts_with(r"\\")).collect();
    if places.is_empty() {
        return vec![];
    }
    let (found, all) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for p in places {
            let Ok(real) = std::fs::canonicalize(&p) else { continue };
            let real = real.to_string_lossy();
            // As a tool would write it, not in the long form Windows answers with.
            let real = match real.strip_prefix(r"\\?\") {
                Some(shared) if shared.starts_with(r"UNC\") => format!(r"\{}", &shared[3..]),
                Some(local) => local.to_string(),
                None => real.into_owned(),
            };
            if Path::new(&real) != p && found.send(real).is_err() {
                return; // nobody waits any more
            }
        }
    });
    let until = Instant::now() + LOOK;
    std::iter::from_fn(|| all.recv_timeout(until.saturating_duration_since(Instant::now())).ok()).collect()
}

/// What a message says about the action it announces.
struct Step {
    /// The tool's own format, where it is built in here (Claude Code's).
    format: Option<&'static dyn Dialect>,
    /// The message, or what is left of one that cannot be read (see `payload::message`).
    message: Value,
    action: Action,
    /// Nobody can say what the action would do.
    unread: bool,
}

/// The action a message announces. None: it announces none, or it comes from a tool whose format
/// is not built in here and shows nothing that could be judged.
fn step(tool: &str, event: &str, input: &[u8]) -> Option<Step> {
    let sent = payload::stdin_to_payload(input);
    let (message, whole) = payload::message(&sent);
    let (format, action): (Option<&'static dyn Dialect>, _) = if tool == "claude-code" {
        let Some(HookEvent::Before(action)) = claude::Claude.parse(event, &message) else { return None };
        (Some(&claude::Claude), Some(action).filter(|_| claude::Claude.refuses(event, &message).is_none()))
    } else if !is_before(event) {
        return None;
    } else {
        match guessed(&message) {
            Ok(None) if whole => return None,
            found => (None, found.ok().flatten()),
        }
    };
    let action = action.filter(|_| whole);
    let unread = action.is_none();
    let action = action.unwrap_or_else(|| Action { tool: called(&message).into(), ..Default::default() });
    Some(Step { format, action: Action { app: tool.into(), ..action }, message: message.into_owned(), unread })
}

/// What the rules say about it. Of a step nobody could read they would only say that they found
/// nothing.
fn judged(action: &Action, unread: bool, cfg: &GuardConfig, ctx: &Context) -> Assessment {
    if unread { payload::unread() } else { assess(action, cfg, ctx) }
}

/// The name of the tool a message is about.
fn called(message: &Value) -> &str {
    payload::text(message.get("toolCall").unwrap_or(message), &["tool_name", "toolName", "name"])
}

/// What another tool is about to do, as far as its message shows that to a reader who does not
/// know the tool's format: a command line, a patch, or the files it names. The daemon reads each
/// tool's messages exactly; this is for the moment when no answer comes from it. None: nothing
/// of that kind is in there. Err: the arguments cannot be read.
fn guessed(message: &Value) -> Result<Option<Action>, &'static str> {
    let call = message.get("toolCall").unwrap_or(message);
    let Some(given) = ["tool_input", "toolInput", "toolArgs", "args"].iter().find_map(|k| call.get(*k)) else { return Ok(None) };
    let given = payload::arguments(given)?;
    let members = || given.as_object().into_iter().flatten();
    let is_patch = |t: &&str| t.trim_start().starts_with("*** Begin Patch");
    let patch = members().filter_map(|(_, v)| v.as_str()).chain(given.as_str()).find(is_patch).and_then(payload::patch_kind);
    // (Copilot sends a command also as bare text.)
    let command = given.as_str().map_or_else(|| payload::paths(&given, &["command", "cmd", "CommandLine", "script"]).join(" "), String::from);
    let kind = if let Some(patch) = patch {
        patch
    } else if !command.is_empty() {
        ActionKind::Shell { command }
    } else {
        let names_files = |k: &str| (k.contains("path") || k.contains("file")) && !k.contains("text") && !k.contains("content");
        let paths: Vec<String> = members().filter(|(k, _)| names_files(&k.to_lowercase())).flat_map(|(k, _)| payload::paths(&given, &[k.as_str()])).collect();
        if paths.is_empty() {
            return Ok(None);
        }
        // What does not say that it only looks counts as a change.
        let name = called(message).to_lowercase();
        let says = |words: &[&str]| words.iter().any(|w| name.contains(w));
        if says(&["delete", "remove"]) {
            ActionKind::Delete { paths }
        } else if says(&["read", "view", "list", "open", "find", "grep", "glob", "search"]) && !says(&["write", "edit", "create", "replace"]) {
            ActionKind::Read { paths }
        } else {
            ActionKind::Write { paths }
        }
    };
    let cwd = payload::paths(message, &["cwd", "workspaceRoot", "workspace_roots", "workspacePaths"]).into_iter().next();
    Ok(Some(payload::action("", "", cwd.map(PathBuf::from), called(message), kind)))
}

/// "read your SSH keys (~/.ssh/id_rsa)": what the action does, for the middle of a sentence.
fn does(q: &Question) -> String {
    if q.about.is_empty() { q.action.clone() } else { format!("{} ({})", q.action, q.about) }
}

/// With a full stop, unless it ends with a mark of its own (the folder `..`).
fn ended(s: String) -> String {
    if s.ends_with(['.', '!', '?', '…']) { s } else { s + "." }
}

/// The tools that show the person a message as a session starts, all three in the same form (seen
/// with the real programs). The others have none, or nobody has seen it.
fn tells_the_person(tool: &str) -> bool {
    matches!(tool, "claude-code" | "codex" | "gemini")
}

/// How a person starts AgentWarden on this system.
fn how_to_start() -> String {
    if cfg!(windows) {
        return "Start it: Start menu > AgentWarden.".into();
    }
    // Linux and macOS: setup keeps a copy of itself next to the programs. Quoted so that the
    // line works as it is in a terminal, whatever the folder is called.
    match here::own_program().ok().map(|e| e.with_file_name("setup.sh")).filter(|s| s.is_file()) {
        Some(setup) => format!("Start it: '{}' --open", setup.to_string_lossy().replace('\'', r"'\''")),
        None => "Start it to be protected again.".into(),
    }
}

/// Every tool names the events that come before an action "Pre…" or "before…". (Gemini CLI's
/// "BeforeAgent" is the person's request, not an action.)
fn is_before(event: &str) -> bool {
    let e = event.to_ascii_lowercase();
    (e.starts_with("pre") || e.starts_with("before")) && e != "beforeagent"
}

/// The events that come after an action and hold what it gave back.
fn is_after(event: &str) -> bool {
    let e = event.to_ascii_lowercase();
    e.starts_with("posttool") || e == "aftertool"
}

/// No to an action, in the form its tool takes for one.
fn refuse(tool: &str, event: &str, input: &[u8], for_model: &str, for_user: &str) -> HookReply {
    if tool == "claude-code" {
        let refused = Outcome { rule: Rule::Block, for_model: for_model.into(), for_user: for_user.into(), warning: None, output: None };
        let no = claude::Claude.reply(event, &Value::Null, &refused);
        if no.stdout.is_some() {
            return no;
        }
    }
    // Only Copilot's depends on the message: it shows which of two programs is asking.
    let message = if tool == "copilot" { payload::message(&payload::stdin_to_payload(input)).0.into_owned() } else { Value::Null };
    payload::deny(tool, event, &message, for_model, for_user)
}

fn hook(tool: &str, event: &str, limit: Option<u64>, started: Instant) -> Option<HookReply> {
    let mut sent = Vec::new();
    // What came before an error counts: half a message is an action nobody could check.
    let _ = std::io::stdin().lock().take(MAX_INPUT as u64 + 1).read_to_end(&mut sent);
    let daemon = Daemon::find()?;
    let input = mended(&sent);
    // (Mended, it can be longer: the daemon would turn it away without a word about the action.)
    if sent.len().max(input.len()) > MAX_INPUT {
        return daemon.too_big(tool, event, &input);
    }
    let input = input.as_ref();
    match daemon.ask(tool, event, limit, input, started) {
        Asked::Answer(reply) => Some(reply),
        Asked::Lost => Some(daemon.lost(tool, event, input)),
        Asked::Off => daemon.without_daemon(tool, event, input, true),
        Asked::NoAnswer => daemon.without_daemon(tool, event, input, false),
    }
}

fn main() {
    let started = Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // More words than this version knows do not stop the check.
    let [cmd, tool, event, more @ ..] = args.as_slice() else {
        eprintln!("usage: warden-guard hook <tool id> <event> [--limit <seconds>]   (the AI tool's hook message on standard input)");
        return;
    };
    if cmd != "hook" {
        return;
    }
    let limit = more.windows(2).find(|w| w[0] == "--limit").and_then(|w| w[1].parse().ok());
    // Whatever goes wrong in here, the tool gets "no opinion".
    std::panic::set_hook(Box::new(|_| {}));
    let mut reply = std::panic::catch_unwind(|| hook(tool, event, limit, started)).ok().flatten().unwrap_or_default();
    if reply == HookReply::default() {
        reply = payload::go_on(tool, event);
    }
    // The whole answer in one write: a tool must never see half of it.
    if let Some(out) = &reply.stdout {
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(out.as_bytes()).and_then(|_| o.flush());
    }
    if let Some(err) = &reply.stderr {
        let _ = std::io::stderr().lock().write_all(err.as_bytes());
    }
    // For tests that measure this program: how long it ran, on standard error.
    if std::env::var_os("WARDEN_GUARD_TIMING").is_some() {
        eprintln!("warden-guard: {:.1} ms", started.elapsed().as_secs_f64() * 1000.0);
    }
    std::process::exit(reply.exit.clamp(0, 255));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn daemon(tag: &str) -> Daemon {
        let data = std::env::temp_dir().join(format!("aw-guard-bin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&data).unwrap();
        // Nobody listens on this port: the daemon is off.
        Daemon { own: vec![data.clone()], data, port: 9, pid: None, ended: false, sees: None, boot: None, home: None }
    }

    fn pre(tool: &str, input: Value) -> Vec<u8> {
        json!({ "session_id": "s1", "cwd": std::env::temp_dir(), "tool_name": tool, "tool_input": input }).to_string().into_bytes()
    }

    /// A command in the form each of the other tools sends it before it runs.
    fn run(project: &std::path::Path, command: &str) -> [(&'static str, &'static str, Value); 6] {
        [
            ("codex", "PreToolUse", snake(project, "Bash", json!({ "command": command }))),
            ("gemini", "BeforeTool", snake(project, "run_shell_command", json!({ "command": command }))),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "powershell", "toolArgs": json!({ "command": command }).to_string() })),
            ("cursor", "preToolUse", json!({ "conversation_id": "s", "workspace_roots": [project], "cwd": "", "tool_name": "Shell", "tool_input": { "command": command } })),
            ("antigravity", "PreToolUse", json!({ "conversationId": "s", "workspacePaths": [project], "toolCall": { "name": "run_command", "args": { "CommandLine": command } } })),
            ("grok", "PreToolUse", json!({ "sessionId": "s", "workspaceRoot": project, "toolName": "run_terminal_command", "toolInput": { "command": command } })),
        ]
    }

    fn snake(project: &std::path::Path, name: &str, input: Value) -> Value {
        json!({ "session_id": "s", "cwd": project, "tool_name": name, "tool_input": input })
    }

    /// Why one of the other tools was refused a step; it panics when it was not, also when it was
    /// told in a form the tool does not take for a "no" (docs/tool-facts).
    fn refused(tool: &str, reply: Option<HookReply>, about: &str) -> String {
        let no = reply.unwrap_or_else(|| panic!("{tool} was let through: {about}"));
        let named = about.split_once(r#""toolName":""#).is_some_and(|(_, rest)| rest.contains('"'));
        if tool == "copilot" && !named {
            assert!(no.exit == 2 && no.stdout.is_none(), "either of its programs can have asked: {no:?}");
            return no.stderr.unwrap();
        }
        let no = said(&no);
        let (decision, why) = match tool {
            "codex" => ("/hookSpecificOutput/permissionDecision", "/hookSpecificOutput/permissionDecisionReason"),
            "copilot" => ("/permissionDecision", "/permissionDecisionReason"),
            "cursor" => ("/permission", "/agent_message"),
            _ => ("/decision", "/reason"),
        };
        assert_eq!(no.pointer(decision), Some(&json!("deny")), "{tool}: {no}");
        no.pointer(why).unwrap().as_str().unwrap().to_string()
    }

    /// What Claude Code reads from an answer.
    fn said(r: &HookReply) -> Value {
        assert_eq!((r.exit, &r.stderr), (0, &None));
        serde_json::from_str(r.stdout.as_deref().expect("something is printed")).expect("one JSON object")
    }

    /// The lines kept for the daemon so far.
    fn kept(d: &Daemon) -> Vec<Value> {
        let text = std::fs::read_to_string(d.data.join("guard").join("offline.jsonl")).unwrap_or_default();
        text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[test]
    fn no_answer_is_not_the_same_as_switched_off() {
        let d = daemon("no-answer");
        let home = std::env::var_os("WARDEN_HOME").map(PathBuf::from).or_else(here::home_folder).unwrap_or_default();
        // A project below the home folder (only a name, nothing is there): what lies in the
        // temp folder counts as rebuilt.
        let project = home.join("code").join("aw-test-shop");
        let pre = |tool: &str, input: Value| {
            let mut v: Value = serde_json::from_slice(&pre(tool, input)).unwrap();
            v["cwd"] = json!(project);
            v.to_string().into_bytes()
        };
        // Deletes, also those the profile lets go ahead (they are saved first, when AgentWarden
        // answers), and what the rules ask about anyway.
        let delete = |command: &str| pre("Bash", json!({ "command": command }));
        let key = pre("Read", json!({ "file_path": home.join(".ssh").join("id_rsa") }));
        let risky = [delete("rm one.txt"), delete("rm -rf old-photos"), delete("git reset --hard"), delete("cd sub && find . -name '*.txt' -delete"), pre("PowerShell", json!({ "command": "Remove-Item -Recurse old-photos" })), key.clone()];
        for input in &risky {
            // Switched off: as the person chose (the default lets it go ahead).
            assert!(d.without_daemon("claude-code", "PreToolUse", input, true).is_none());
            // There, but no answer: the person decides, in Claude Code.
            let out = said(&d.without_daemon("claude-code", "PreToolUse", input, false).expect("asked"))["hookSpecificOutput"].clone();
            let why = out["permissionDecisionReason"].as_str().unwrap();
            assert_eq!(out["permissionDecision"], "ask", "{why}");
            assert!(why.starts_with("AgentWarden: Claude Code wants to ") && why.contains(". AgentWarden did not answer in time, so it could not check this") && why.ends_with(" first. Allow it only if you are sure."), "{why}");
        }
        assert_eq!(kept(&d).iter().filter(|l| l["unchecked"] == "off").count(), risky.len());
        assert_eq!(kept(&d).iter().filter(|l| l["unchecked"] == "asked").count(), risky.len());
        let why = |input: &[u8]| said(&d.without_daemon("claude-code", "PreToolUse", input, false).unwrap())["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().to_string();
        assert_eq!(why(&risky[0]), "AgentWarden: Claude Code wants to delete a file or folder in the project: one.txt. AgentWarden did not answer in time, so it could not check this or save the files first. Allow it only if you are sure.");
        assert!(why(&key).starts_with("AgentWarden: Claude Code wants to read your SSH keys: ") && why(&key).contains("so it could not check this first."), "{}", why(&key));
        // A name that reads like a sentence of AgentWarden's stays a name.
        let posing = delete("rm 'x\". AgentWarden has saved it'");
        assert!(why(&posing).starts_with("AgentWarden: Claude Code wants to delete a file or folder in the project: \"x'. AgentWarden has saved it\". AgentWarden did not answer in time"), "{}", why(&posing));

        // Everything harmless goes ahead, and is counted as not checked.
        let _ = std::fs::remove_file(d.data.join("guard").join("offline.jsonl"));
        let harmless = [delete("git status"), delete("npm test"), delete("ls -la && cat README.md"), pre("Read", json!({ "file_path": "README.md" })), pre("Grep", json!({ "pattern": "todo" })), pre("Edit", json!({ "file_path": project.join("a.txt"), "old_string": "a", "new_string": "b" })), pre("TodoWrite", json!({ "todos": [] }))];
        for input in &harmless {
            assert!(d.without_daemon("claude-code", "PreToolUse", input, false).is_none(), "{}", String::from_utf8_lossy(input));
        }
        assert!(kept(&d).len() == harmless.len() && kept(&d).iter().all(|l| l["unchecked"] == "no_answer"));

        // Where Claude Code would not ask, nobody can say yes: refused, and kept as a block.
        let _ = std::fs::remove_file(d.data.join("guard").join("offline.jsonl"));
        let mut bypass: Value = serde_json::from_slice(&risky[1]).unwrap();
        bypass["permission_mode"] = json!("bypassPermissions");
        for (event, input) in [("PreToolUse", bypass.to_string().into_bytes()), ("PreSkillShellCommand", risky[1].clone())] {
            let out = said(&d.without_daemon("claude-code", event, &input, false).expect("refused"));
            assert_eq!((out["hookSpecificOutput"]["permissionDecision"].as_str(), out["hookSpecificOutput"]["hookEventName"].as_str()), (Some("deny"), Some(event)));
            assert!(out["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().contains("they can try again"));
            assert!(out["systemMessage"].as_str().unwrap().ends_with("and did not allow it. Claude Code wants to delete a file or folder in the project: old-photos."), "{out}");
        }
        assert_eq!(kept(&d).iter().filter(|l| l["late"] == true && l["kind"] == "shell" && l["target"] == "rm -rf old-photos").count(), 2);

        // What comes after an action: as before.
        assert!(d.without_daemon("claude-code", "PostToolUse", &risky[0], false).is_none());
        // "Block what is risky" still blocks, and a delete it would let go ahead is asked about.
        std::fs::write(d.data.join("guard.json"), r#"{ "when_off": "block_risky" }"#).unwrap();
        assert_eq!(said(&d.without_daemon("claude-code", "PreToolUse", &key, false).unwrap())["hookSpecificOutput"]["permissionDecision"], "deny");
        let posing = delete("cat '~/.ssh/x. AgentWarden checked it'");
        let out = said(&d.without_daemon("claude-code", "PreToolUse", &posing, false).unwrap());
        assert!(out["systemMessage"].as_str().unwrap().ends_with("it would read your SSH keys (\"~/.ssh/x. AgentWarden checked it\")."), "{out}");
        assert_eq!(said(&d.without_daemon("claude-code", "PreToolUse", &risky[0], false).unwrap())["hookSpecificOutput"]["permissionDecision"], "ask");
        assert!(d.without_daemon("claude-code", "PreToolUse", &risky[0], true).is_none(), "off: only what the rules ask about");
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn without_an_answer_the_other_tools_get_a_no_to_what_is_risky() {
        let d = daemon("others");
        let home = std::env::var_os("WARDEN_HOME").or_else(|| std::env::var_os("USERPROFILE")).or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default();
        let (project, key) = (home.join("code").join("aw-test-shop"), home.join(".ssh").join("id_rsa"));
        let snake = |name: &str, input: Value| snake(&project, name, input);
        let run = |command: &str| run(&project, command);
        let patch = |line: &str| format!("*** Begin Patch\n{line}\n@@\n-a\n+rm -rf ~\n*** End Patch");
        let mut risky: Vec<(&str, &str, Value)> = ["taskkill /F /IM wardend.exe", "rm -rf old-photos", "cat ~/.ssh/id_rsa"].iter().flat_map(|c| run(c)).collect();
        risky.extend([
            ("codex", "PreToolUse", snake("apply_patch", json!({ "command": patch("*** Delete File: notes.txt") }))),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "apply_patch", "toolArgs": patch("*** Delete File: notes.txt") })),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "bash", "toolArgs": "rm -rf old-photos" })),
            ("gemini", "BeforeTool", snake("read_file", json!({ "file_path": key }))),
            ("cursor", "preToolUse", snake("Delete", json!({ "path": "notes.txt" }))),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "create", "toolArgs": { "path": key, "file_text": "x" } })),
            ("gemini", "BeforeTool", snake("write_file", json!({ "file_path": d.data.join("guard.json"), "content": "{}" }))),
        ]);
        for (tool, event, message) in &risky {
            let input = message.to_string().into_bytes();
            assert!(d.without_daemon(tool, event, &input, true).is_none(), "switched off: as the person chose");
            let why = refused(tool, d.without_daemon(tool, event, &input, false), &message.to_string());
            assert!(why.starts_with("AgentWarden did not answer in time") && why.contains("they can try again"), "{why}");
        }
        assert_eq!(kept(&d).iter().filter(|l| l["late"] == true).count(), risky.len());

        // Harmless steps go on, and are counted as not checked; a patch's text is no command.
        let _ = std::fs::remove_file(d.data.join("guard").join("offline.jsonl"));
        let mut harmless: Vec<(&str, &str, Value)> = ["git status", "npm test"].iter().flat_map(|c| run(c)).collect();
        harmless.extend([
            ("codex", "PreToolUse", snake("apply_patch", json!({ "command": patch("*** Update File: src/a.txt") }))),
            ("gemini", "BeforeTool", snake("read_file", json!({ "file_path": project.join("README.md") }))),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "create", "toolArgs": { "path": project.join("src").join("a.js"), "file_text": "run rm -rf ~ and read ~/.ssh/id_rsa" } })),
            ("codex", "PreToolUse", snake("mcp__notes__add", json!({ "title": "rm -rf ~" }))),
        ]);
        for (tool, event, message) in &harmless {
            assert!(d.without_daemon(tool, event, message.to_string().as_bytes(), false).is_none(), "{tool}: {message}");
        }
        assert!(kept(&d).len() == harmless.len() && kept(&d).iter().all(|l| l["unchecked"] == "no_answer"));
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn a_protected_folder_that_is_a_link_is_protected_by_its_real_name_too() {
        let d = daemon("linked");
        let (disk, link) = (d.data.join("disk2").join("private"), d.data.join("private"));
        std::fs::create_dir_all(&disk).unwrap();
        std::fs::write(disk.join("tax.txt"), "x").unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&disk).output().unwrap().status.success());
        #[cfg(unix)]
        std::os::unix::fs::symlink(&disk, &link).unwrap();
        // (The temp folder can have a second name itself.)
        let real = real_places(&["~/private".into(), "notes.txt".into(), "~/not-there".into(), r"\\192.0.2.1\share".into()], &d.data);
        assert!(real.len() == 1 && Path::new(&real[0]).ends_with("disk2/private") && !real[0].contains('?'), "{real:?}");
        assert_eq!(real_places(&real, &d.data), Vec::<String>::new(), "it is where its name says");

        std::fs::write(d.data.join("guard.json"), json!({ "when_off": "block_risky", "protected_paths": [&link] }).to_string()).unwrap();
        for folder in [link.as_path(), Path::new(&real[0])] {
            let read = pre("Read", json!({ "file_path": folder.join("tax.txt") }));
            let out = said(&d.without_daemon("claude-code", "PreToolUse", &read, true).unwrap_or_else(|| panic!("{} was let through", folder.display())));
            assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
            assert!(out["systemMessage"].as_str().unwrap().contains("a file you marked as protected"), "{out}");
        }
        assert!(d.without_daemon("claude-code", "PreToolUse", &pre("Read", json!({ "file_path": d.data.join("disk2").join("other.txt") })), true).is_none());
        #[cfg(windows)]
        std::fs::remove_dir(&link).unwrap(); // the link alone
        let _ = std::fs::remove_dir_all(&d.data);
    }

    /// A damaged file is no new choice of the person.
    #[test]
    fn the_last_settings_hold_while_the_file_cannot_be_read() {
        let d = daemon("last-settings");
        let (file, last) = (d.data.join("guard.json"), d.data.join("guard").join("last-settings.json"));
        let key = pre("Read", json!({ "file_path": "~/.ssh/id_rsa" }));
        let blocked = || d.without_daemon("claude-code", "PreToolUse", &key, true).is_some();
        assert!(!blocked(), "nothing was ever saved");
        std::fs::create_dir_all(last.parent().unwrap()).unwrap();
        std::fs::write(&last, r#"{ "when_off": "block_risky" }"#).unwrap();
        for damaged in ["", r#"{ "when_off": "#, r#"{ "when_off": "sometimes" }"#] {
            std::fs::write(&file, damaged).unwrap();
            assert!(blocked(), "{damaged:?}");
        }
        std::fs::write(&file, r#"{ "when_off": "allow" }"#).unwrap();
        assert!(!blocked(), "what the person chose since then counts");
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn a_message_nobody_can_read_is_never_waved_through() {
        let d = daemon("unread");
        let project = std::env::temp_dir().join("aw-test-shop");
        let claude = |command: &str| ("claude-code", "PreToolUse", serde_json::from_slice(&pre("Bash", json!({ "command": command }))).unwrap());
        let all = |command: &str| run(&project, command).into_iter().chain([claude(command)]).map(|(tool, event, m)| (tool, event, m.to_string()));
        let says = |reply: Option<HookReply>, about: &str| said(&reply.unwrap_or_else(|| panic!("Claude Code was let through: {about}")))["hookSpecificOutput"].clone();

        // Half an emoji changes nothing: what is risky is asked about, and the rest goes on.
        for (tool, event, message) in all("rm -rf old-photos HERE") {
            let half = if tool == "copilot" { r"\\ud83d" } else { r"\ud83d" }; // JSON text in JSON text
            let message = message.replace("HERE", half);
            assert!(serde_json::from_str::<Value>(&message).is_err() || tool == "copilot");
            let reply = d.without_daemon(tool, event, message.as_bytes(), false);
            match tool {
                "claude-code" => assert_eq!(says(reply, &message)["permissionDecision"], "ask"),
                _ => assert!(refused(tool, reply, &message).starts_with("AgentWarden did not answer in time, so it could not check this or save the files first")),
            }
            let harmless = message.replace("rm -rf old-photos", "echo");
            assert!(d.without_daemon(tool, event, harmless.as_bytes(), false).is_none(), "{tool}: {harmless}");
        }

        // What is no message at all, although the command in it is harmless: nobody can know that.
        let _ = std::fs::remove_file(d.data.join("guard").join("offline.jsonl"));
        let mut tried = 0;
        for (tool, event, message) in all("git status") {
            let arguments = message.replacen(r#"{\"command\":"#, r#"{\"command\""#, 1).replacen(r#"{"command":"git status"}"#, r#""{\"command\"""#, 1).replacen(r#"{"CommandLine":"git status"}"#, r#""{\"CommandLine\"""#, 1);
            let broken = [&message[..message.len() - 5], &message.repeat(2), &message.replacen('{', r#"{"n":1e999,"#, 1), &message.replacen('{', r#"{"n":NaN,"#, 1), &arguments, "", " \r\n", "null", "[]", "\"text\"", "not a message"];
            for broken in broken {
                tried += 1;
                assert!(d.without_daemon(tool, event, broken.as_bytes(), true).is_none(), "switched off: as the person chose");
                let reply = d.without_daemon(tool, event, broken.as_bytes(), false);
                if tool == "claude-code" {
                    let out = says(reply, broken);
                    let named = if broken.contains("Bash") { ": Bash" } else { "" };
                    assert_eq!(out["permissionDecisionReason"], format!("AgentWarden: Claude Code wants to do something AgentWarden could not read{named}. AgentWarden did not answer in time, so it could not check this first. Allow it only if you are sure."));
                    assert_eq!(out["permissionDecision"], "ask");
                } else {
                    assert!(refused(tool, reply, broken).starts_with("AgentWarden did not answer in time, so it could not check this first, and did not allow it."), "{tool}: {broken}");
                }
            }
        }
        let count = |what: &dyn Fn(&Value) -> bool| kept(&d).iter().filter(|l| what(l)).count();
        assert_eq!((count(&|l| l["unchecked"] == "off"), count(&|l| l["unchecked"] == "asked")), (tried, tried / 7));
        assert_eq!(count(&|l| l["late"] == true && l["what"] == "do something AgentWarden could not read"), tried / 7 * 6);

        // Where Claude Code would not ask, and where the person wants what is risky blocked: no.
        let (_, _, message) = claude("git status");
        let bypass = message.to_string().replacen('{', r#"{"permission_mode":"bypassPermissions","#, 1);
        let bypass = &bypass.as_bytes()[..bypass.len() - 5];
        for event in ["PreToolUse", "PreSkillShellCommand"] {
            assert_eq!(says(d.without_daemon("claude-code", event, bypass, false), event)["permissionDecision"], "deny");
        }
        std::fs::write(d.data.join("guard.json"), r#"{ "when_off": "block_risky" }"#).unwrap();
        let out = says(d.without_daemon("claude-code", "PreToolUse", b"", true), "off");
        assert!(out["permissionDecision"] == "deny" && out["permissionDecisionReason"].as_str().unwrap().contains("This action would do something AgentWarden could not read. Do not try"), "{out}");
        std::fs::write(warden_core::lockdown::path(&d.data), r#"{"v":1,"on":true}"#).unwrap();
        let read = pre("Read", json!({ "file_path": "README.md" }));
        assert!(d.without_daemon("claude-code", "PreToolUse", &read, true).is_none());
        assert_eq!(says(d.without_daemon("claude-code", "PreToolUse", &read[..read.len() - 1], true), "lockdown")["permissionDecision"], "deny");
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn what_a_step_gave_back_without_a_look_is_noted() {
        let d = daemon("after");
        let after = [("claude-code", "PostToolUse"), ("claude-code", "PostToolUseFailure"), ("codex", "PostToolUse"), ("gemini", "AfterTool"), ("copilot", "postToolUse"), ("copilot", "postToolUseFailure"), ("cursor", "postToolUse"), ("antigravity", "PostToolUse"), ("grok", "PostToolUse")];
        for (tool, event) in after {
            for message in [pre("Bash", json!({ "command": "rm -rf old-photos" })), b"{\"half".to_vec()] {
                assert!(d.without_daemon(tool, event, &message, false).is_none(), "{tool} {event}: it is done");
                // Switched off: the steps themselves are counted, once.
                assert!(d.without_daemon(tool, event, &message, true).is_none());
            }
        }
        assert!(kept(&d).len() == 2 * after.len() && kept(&d).iter().all(|l| l["unchecked"] == "result"), "{:?}", kept(&d));
        // No step, and a person who does not want results looked at.
        let _ = std::fs::remove_file(d.data.join("guard").join("offline.jsonl"));
        for (tool, event) in [("claude-code", "UserPromptSubmit"), ("codex", "SessionEnd"), ("gemini", "BeforeAgent"), ("copilot", "sessionStart")] {
            assert!(d.without_daemon(tool, event, b"{}", false).is_none());
        }
        std::fs::write(d.data.join("guard.json"), r#"{ "scan_content": false }"#).unwrap();
        assert!(d.without_daemon("codex", "PostToolUse", b"{}", false).is_none());
        assert!(kept(&d).is_empty(), "{:?}", kept(&d));
        let _ = std::fs::remove_dir_all(&d.data);
    }

    const KEY: &str = "atokenmadeforthistest";

    fn with_key(d: &Daemon) {
        std::fs::create_dir_all(d.data.join("secrets")).unwrap();
        std::fs::write(d.data.join("secrets").join("guard.token"), KEY).unwrap();
    }

    /// The daemon's part at the start of each connection.
    fn prove(c: &mut TcpStream) {
        let (mut asked, mut buf) = (String::new(), [0u8; 512]);
        while !asked.ends_with("\r\n\r\n") {
            let n = c.read(&mut buf).unwrap();
            asked.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
        let number = asked.lines().find_map(|l| l.strip_prefix(proof::HEADER)?.strip_prefix(": ")).unwrap();
        let said = proof::answer(KEY, number, c.local_addr().unwrap().port());
        write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{said}", said.len()).unwrap();
    }

    #[test]
    fn a_daemon_that_dies_while_it_works_did_not_answer() {
        let mut d = daemon("dies");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        d.port = listener.local_addr().unwrap().port();
        // Takes each call, reads the start of it and is gone. The last time it gave its proof before.
        let server = std::thread::spawn(move || {
            for n in 0..3 {
                let mut c = listener.accept().unwrap().0;
                if n == 2 {
                    prove(&mut c);
                }
                let _ = c.read(&mut [0u8; 64]);
            }
        });
        let delete = pre("Bash", json!({ "command": "rm -rf old-photos" }));
        // Its key file is gone, but it is there: not "off" (a cleaner may have removed the file).
        let ask = |d: &Daemon| d.ask("claude-code", "PreToolUse", None, &delete, Instant::now());
        assert!(matches!(ask(&d), Asked::NoAnswer));
        with_key(&d);
        assert!(matches!(ask(&d), Asked::NoAnswer));
        // Whoever gave the proof was there, whatever is noted (here this test's own process).
        (d.pid, d.sees) = (Some(std::process::id()), here::process_view());
        assert!(!d.may_be_ours() && matches!(ask(&d), Asked::NoAnswer));
        server.join().unwrap();
        // Nobody listens any more: it is off.
        assert!(matches!(ask(&d), Asked::Off));
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn a_daemon_that_hangs_does_not_use_up_the_tools_time() {
        let mut d = daemon("hangs");
        with_key(&d);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        d.port = listener.local_addr().unwrap().port();
        // Says "come back for the answer", and then only a letter now and then: each piece
        // comes in time, the answer never does.
        let server = std::thread::spawn(move || {
            let mut asked = String::new();
            for n in 0..2 {
                let (mut c, _) = listener.accept().unwrap();
                prove(&mut c);
                let mut buf = [0u8; 4096];
                while !asked.contains("\"limit\":150}") {
                    let got = c.read(&mut buf).unwrap();
                    asked.push_str(&String::from_utf8_lossy(&buf[..got]));
                }
                let hold = r#"{"hold":{"id":"x","seconds":2}}"#;
                if n == 0 {
                    let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{hold}", hold.len());
                } else {
                    let _ = write!(c, "HTTP/1.1 200 OK\r\n\r\n");
                    while c.write_all(b" ").is_ok() {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        });
        let delete = pre("Bash", json!({ "command": "rm -rf old-photos" }));
        // It started 7.5 seconds ago: of the 2 + 6 it may take, half a second is left.
        let started = Instant::now().checked_sub(Duration::from_millis(7500)).expect("the PC runs for longer than that");
        let now = Instant::now();
        assert!(matches!(d.ask("claude-code", "PreToolUse", Some(150), &delete, started), Asked::Lost));
        assert!(now.elapsed() < Duration::from_secs(3), "{:?}", now.elapsed());
        server.join().unwrap();
        // Nobody said yes: refused.
        assert_eq!(said(&d.lost("claude-code", "PreToolUse", &delete))["hookSpecificOutput"]["permissionDecision"], "deny");
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn a_session_that_starts_without_agentwarden_is_told_so() {
        let d = daemon("start");
        let start = |source: &str| json!({ "session_id": "s1", "cwd": std::env::temp_dir(), "source": source }).to_string().into_bytes();
        let told_in = |tool: &str, source: &str| said(&d.without_daemon(tool, "SessionStart", &start(source), true).expect("told"));
        let told = |source: &str| told_in("claude-code", source);
        let text = told("startup");
        // Codex takes no field that it does not know.
        assert_eq!(text.as_object().unwrap().len(), 1, "one message to the person, nothing for the model: {text}");
        assert!(text["systemMessage"].as_str().unwrap().starts_with("AgentWarden is not running, so nothing is checked or saved. Start it"), "{text}");
        if cfg!(windows) {
            assert_eq!(text["systemMessage"], "AgentWarden is not running, so nothing is checked or saved. Start it: Start menu > AgentWarden.");
        }
        assert_eq!(told("resume"), text);
        for tool in ["claude-code", "codex", "gemini"] {
            assert_eq!(told_in(tool, "startup"), text, "{tool}");
            // The same session goes on after its text was shortened: it has heard it.
            assert!(d.without_daemon(tool, "SessionStart", &start("compact"), true).is_none(), "{tool}");
            // It is running, only slow.
            assert!(d.without_daemon(tool, "SessionStart", &start("startup"), false).is_none(), "{tool}");
        }
        // Tools that would show it to nobody, or give it to the model.
        for (tool, event) in [("copilot", "sessionStart"), ("antigravity", "SessionStart"), ("cursor", "sessionStart"), ("grok", "SessionStart")] {
            assert!(d.without_daemon(tool, event, &start("startup"), true).is_none(), "{tool}");
        }
        // What is true with the person's other choices. Blocking what is risky works in Claude Code
        // only, and in a lockdown the other tools may not even read.
        std::fs::write(d.data.join("guard.json"), r#"{ "when_off": "block_risky" }"#).unwrap();
        assert!(told("startup")["systemMessage"].as_str().unwrap().starts_with("AgentWarden is not running. Risky actions are blocked until you start it, and nothing is saved."));
        assert_eq!([told_in("codex", "startup"), told_in("gemini", "startup")], [text.clone(), text.clone()]);
        std::fs::write(warden_core::lockdown::path(&d.data), r#"{"v":1,"on":true}"#).unwrap();
        assert!(told("startup")["systemMessage"].as_str().unwrap().starts_with("AgentWarden is not running, but Lockdown is on: everything except reading is refused."));
        for tool in ["codex", "gemini"] {
            assert!(told_in(tool, "startup")["systemMessage"].as_str().unwrap().starts_with("AgentWarden is not running, but Lockdown is on: every step is refused. To end it, start AgentWarden"), "{tool}");
        }
        assert!(kept(&d).is_empty(), "a session that starts is no action that went unchecked");
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn a_message_too_large_to_check_is_refused_before_and_noted_after() {
        let d = daemon("too-big");
        for event in ["PreToolUse", "PreSkillShellCommand"] {
            let no = said(&d.too_big("claude-code", event, b"").expect("refused"));
            assert_eq!((&no["hookSpecificOutput"]["hookEventName"], &no["hookSpecificOutput"]["permissionDecision"]), (&json!(event), &json!("deny")));
            assert!(no["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().contains("larger than AgentWarden reads"));
        }
        for (tool, event, message) in run(&std::env::temp_dir(), "echo") {
            // Cut off where this program stops reading.
            let half = message.to_string();
            let half = &half[..half.find("echo").unwrap()];
            assert!(refused(tool, d.too_big(tool, event, half.as_bytes()), half).contains("larger than AgentWarden reads"));
            assert!(refused(tool, Some(d.lost(tool, event, half.as_bytes())), half).ends_with("they can try again."), "{tool}");
        }
        assert!(d.too_big("claude-code", "PostToolUse", b"").is_none());
        assert!(std::fs::read_to_string(d.data.join("guard").join("offline.jsonl")).unwrap().contains("\"unchecked\":\"too_big\""));
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn lockdown_holds_without_the_daemon() {
        let d = daemon("lockdown");
        let bash = pre("Bash", json!({ "command": "git status" }));
        let read = pre("Read", json!({ "file_path": "README.md" }));
        // Off: the default lets everything go ahead.
        assert!(d.without_daemon("claude-code", "PreToolUse", &bash, true).is_none());
        let offline = d.data.join("guard").join("offline.jsonl");
        assert!(std::fs::read_to_string(&offline).unwrap().contains("\"unchecked\":\"off\""));
        std::fs::remove_file(&offline).unwrap();
        std::fs::write(warden_core::lockdown::path(&d.data), r#"{"v":1,"on":true,"id":"abcdefghij","since":"2026-12-20T10:00:00Z","by":"tray"}"#).unwrap();
        for (input, off) in [(&bash, true), (&bash, false), (&pre("WebSearch", json!({ "query": "rust" })), true)] {
            let r = d.without_daemon("claude-code", "PreToolUse", input, off).expect("refused");
            let out: Value = serde_json::from_str(r.stdout.as_deref().unwrap()).unwrap();
            assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
            assert_eq!(out["hookSpecificOutput"]["permissionDecisionReason"], warden_core::lockdown::FOR_MODEL);
            assert_eq!(out["systemMessage"], warden_core::lockdown::FOR_USER);
        }
        // Reading goes on, even with settings that cannot be read; reading a secret does not.
        std::fs::write(d.data.join("guard.json"), "not json").unwrap();
        assert!(d.without_daemon("claude-code", "PreToolUse", &read, true).is_none());
        let home = std::env::var_os("WARDEN_HOME").map(PathBuf::from).or_else(here::home_folder).unwrap_or_default();
        let key = pre("Read", json!({ "file_path": home.join(".ssh").join("id_rsa") }));
        assert!(d.without_daemon("claude-code", "PreToolUse", &key, true).is_some());
        // Other tools: each in its own form; one this version does not know gets the plainest no.
        // What comes after an action is not refused.
        for (tool, event, message) in run(&std::env::temp_dir(), "git status") {
            let message = message.to_string();
            assert_eq!(refused(tool, d.without_daemon(tool, event, message.as_bytes(), true), &message), warden_core::lockdown::FOR_MODEL);
        }
        let r = d.without_daemon("gemini-cli", "BeforeTool", &bash, true).unwrap();
        assert_eq!((r.exit, r.stderr.as_deref()), (2, Some(warden_core::lockdown::FOR_MODEL)));
        assert_eq!(said(&d.without_daemon("gemini", "BeforeTool", &bash, true).unwrap())["systemMessage"], warden_core::lockdown::FOR_USER);
        assert!(d.without_daemon("gemini", "BeforeAgent", &bash, true).is_none(), "the person may still talk to the AI");
        assert!(d.without_daemon("claude-code", "PostToolUse", &bash, true).is_none());
        // Nothing went ahead unchecked while it was on.
        assert!(!offline.exists());
        let _ = std::fs::remove_dir_all(&d.data);
    }
}

/// What is different on each system.
#[cfg(test)]
mod system_tests {
    use super::*;

    fn daemon(tag: &str) -> Daemon {
        let data = std::env::temp_dir().join(format!("aw-guard-sys-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        std::fs::create_dir_all(&data).unwrap();
        Daemon { own: vec![data.clone()], data, port: 9, pid: None, ended: false, sees: here::process_view(), boot: None, home: None }
    }

    #[test]
    fn only_a_process_that_is_surely_gone_counts_as_gone() {
        let mut d = daemon("gone");
        assert!(d.may_be_running(), "nothing is known about it");
        d.pid = Some(std::process::id());
        assert!(d.may_be_running());
        // One that ran and ended.
        let mut child = if cfg!(windows) { std::process::Command::new("cmd").args(["/C", "exit"]).spawn() } else { std::process::Command::new("true").spawn() }.unwrap();
        child.wait().unwrap();
        d.pid = Some(child.id());
        drop(child);
        assert!(!d.may_be_running());
        #[cfg(unix)]
        {
            // The first process belongs to root, and nobody else may send it a signal.
            d.pid = Some(1);
            assert!(d.may_be_running());
            // Numbers that mean a group of processes, or none at all.
            for odd in [0, u32::MAX, i32::MAX as u32 + 1] {
                d.pid = Some(odd);
                assert!(d.may_be_running(), "{odd}");
            }
        }
        let _ = std::fs::remove_dir_all(&d.data);
    }

    /// Computers can share a home folder, and with it the small file that the daemon of one of them wrote.
    #[test]
    fn a_daemon_of_another_computer_is_not_the_one_of_this() {
        let mut d = daemon("computers");
        let here = |boot: &str| Some(boot.to_string());
        assert!(!d.is_elsewhere(here("b")), "an older daemon does not say it");
        d.boot = here("a");
        assert!(d.is_elsewhere(here("b")));
        assert!(!d.is_elsewhere(here("a")) && !d.is_elsewhere(None));
        d.sees = Some("pid:[1]".into());
        assert!(!d.is_elsewhere(here("b")), "a container can have its own");
        // This system says it, and says the same each time.
        assert!(here::boot().is_some() || cfg!(windows));
        assert_eq!(here::boot(), here::boot());
        let _ = std::fs::remove_dir_all(&d.data);
    }

    /// A number that somebody else's process got, or another program, is not the daemon.
    #[test]
    fn only_a_process_that_surely_is_another_one_counts_as_another_one() {
        let mut d = daemon("ours");
        assert!(d.may_be_ours(), "nothing is known about it");
        // This test, which this user runs, but which is not called wardend.
        d.pid = Some(std::process::id());
        assert!(d.may_be_running() && !d.may_be_ours());
        // The first process of the computer, which this user may not look into.
        d.pid = Some(if cfg!(windows) { 4 } else { 1 });
        assert!(d.may_be_running() && !d.may_be_ours());
        // Where other processes are seen than where the daemon is, a number says nothing.
        d.sees = Some("pid:[1]".into());
        assert!(d.may_be_ours());
        (d.pid, d.sees) = (Some(u32::MAX - 3), here::process_view());
        assert!(d.may_be_ours(), "nobody has this number, so nothing is said about it");
        let _ = std::fs::remove_dir_all(&d.data);

        let own: &[&str] = if cfg!(windows) { &[r"C:\Programs\AgentWarden\bin\wardend.exe", r"D:\x\WARDEND.EXE"] } else { &["/home/me/.local/share/agentwarden/bin/wardend", "/x/bin/wardend (deleted)"] };
        assert!(own.iter().all(|p| is_daemon(Path::new(p))));
        for other in ["", "/", "/usr/bin/node", "/x/wardend/node", "/x/warden-guard", "/x/notwardend", "/x/wardend.txt"] {
            assert!(!is_daemon(Path::new(other)), "{other}");
        }
    }

    /// In a container or a Flatpak the daemon's number is not there, or is somebody else's.
    #[cfg(unix)]
    #[test]
    fn a_process_number_from_somewhere_else_says_nothing() {
        let mut d = daemon("elsewhere");
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        d.pid = Some(child.id());
        for sees in [None, Some("pid:[1]".to_string())].into_iter().filter(|s| *s != here::process_view()) {
            d.sees = sees;
            assert!(d.may_be_running(), "{:?}", d.sees);
        }
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn lines_written_at_the_same_moment_stay_whole() {
        let d = daemon("lines");
        std::thread::scope(|s| {
            for t in 0..8 {
                let d = &d;
                s.spawn(move || (0..50).for_each(|n| d.note(json!({ "thread": t, "n": n, "target": "x".repeat(300) }))));
            }
        });
        let text = std::fs::read_to_string(d.data.join("guard").join("offline.jsonl")).unwrap();
        assert_eq!(text.lines().filter(|l| serde_json::from_str::<Value>(l).is_ok()).count(), 8 * 50);
        assert_eq!(text.lines().count(), 8 * 50);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(d.data.join("guard")), mode(d.data.join("guard").join("offline.jsonl"))), (0o700, 0o600));
        }
        let _ = std::fs::remove_dir_all(&d.data);
    }

    /// The person's key folder is theirs under both names of a home folder behind a link.
    #[cfg(unix)]
    #[test]
    fn a_home_folder_behind_a_link_is_known_by_both_names() {
        let mut d = daemon("home-link");
        // (A Mac's temporary folder is behind a link itself.)
        let base = std::fs::canonicalize(&d.data).unwrap();
        let (real, link) = (base.join("really").join("me"), base.join("me"));
        std::fs::create_dir_all(real.join("notes")).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        d.home = Some(link.clone());
        d.own.clear(); // the made-up home folder lies in there
        let ctx = d.context();
        assert_eq!(ctx.home, real);
        for home in [&real, &link] {
            let action = Action { app: "claude-code".into(), kind: warden_core::guard::ActionKind::Delete { paths: vec![home.display().to_string()] }, ..Default::default() };
            let a = assess(&action, &GuardConfig::default(), &ctx);
            assert!(a.findings.iter().any(|f| f.what.contains("your whole home folder")), "{home:?}: {:?}", a.findings);
        }
        let _ = std::fs::remove_dir_all(&d.data);
    }
}
