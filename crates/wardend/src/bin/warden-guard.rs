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
//! exits with 0, which every tool reads as "no opinion". When the daemon is not running,
//! it does what the settings say (`when_off` in `<data>/guard.json`): allow everything
//! (the default), or block what the same rules would ask about or block.
//!
//! A daemon that is there but gives no usable answer (it crashed on the way, or is too
//! slow) is not "switched off": nobody chose that. What the built-in rules would ask about
//! or block, and every delete (nothing was saved first), is then put to the person in the
//! tool's own question; everything else goes ahead.
//!
//! Both need the tool's answer format, and only Claude Code's is built in here; other tools
//! are allowed. Each action that goes ahead unchecked leaves a line in
//! `<data>/guard/offline.jsonl`, which the daemon reports.
//!
//! Two cases are refused: the daemon was asking the person about an action, or copying
//! the files it changes, and the answer never came (nobody said yes to that action); and
//! a message about an action that is too large to be checked.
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
use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use warden_core::guard::words::{question, Question, Why};
use warden_core::guard::{assess, target_of, validate, Action, ActionKind, Context, Finding, GuardConfig, Rule};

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
/// The daemon is on this PC: if it does not take the connection at once, it is not there.
const CONNECT: Duration = Duration::from_millis(300);
/// How long the daemon gets for an ordinary answer, its proof included. Questions to the person
/// use the daemon's "hold" answer and wait as long as the daemon says.
const ANSWER: Duration = Duration::from_secs(5);
/// How much longer than the daemon says this program waits for that answer, counted from its
/// own start. The daemon keeps ten seconds free before the tool gives up: a daemon that hangs
/// must not use them up, because after its limit the tool would just go on.
const LATE: Duration = Duration::from_secs(6);
/// The record of what happened without the daemon never grows past this.
const MAX_OFFLINE_LOG: u64 = 256 * 1024;
/// How deeply nested the message passed on may be. The JSON readers here and in the daemon
/// stop at 128 levels; what lies deeper is passed on as text (see `shallow`).
const MAX_DEPTH: usize = 64;

/// An environment variable that only a test build listens to.
fn test_var(name: &str) -> Option<std::ffi::OsString> {
    if cfg!(debug_assertions) { std::env::var_os(name) } else { None }
}

/// The tool's message with every array or object nested deeper than `MAX_DEPTH` replaced
/// by a string of its own text. A message nested deeper than a JSON reader takes would be
/// refused as a whole, and then nothing in it would be checked; this way what the action
/// is stays readable, and the deep part is still there to be scanned, as text.
fn shallow(input: &[u8]) -> Cow<'_, [u8]> {
    // Where each container deeper than the limit starts and ends (its end, if it has one).
    let mut deep: Vec<(usize, usize)> = vec![];
    let (mut depth, mut start, mut in_text, mut escaped) = (0usize, 0usize, false, false);
    for (i, &b) in input.iter().enumerate() {
        if in_text {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_text = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_text = true,
            b'[' | b'{' => {
                depth += 1;
                if depth == MAX_DEPTH + 1 {
                    start = i;
                }
            }
            b']' | b'}' => {
                if depth == MAX_DEPTH + 1 {
                    deep.push((start, i + 1));
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    if depth > MAX_DEPTH {
        deep.push((start, input.len()));
    }
    if deep.is_empty() {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(input.len() + input.len() / 8);
    let mut at = 0;
    for (from, to) in deep {
        out.extend_from_slice(&input[at..from]);
        out.extend_from_slice(json!(String::from_utf8_lossy(&input[from..to])).to_string().as_bytes());
        at = to;
    }
    out.extend_from_slice(&input[at..]);
    Cow::Owned(out)
}

/// What came of asking the daemon.
enum Asked {
    Answer(HookReply),
    /// Nobody there, or only somebody else: it is not running.
    Off,
    /// It is there, but gave no answer that can be used in time.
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
    /// Which processes the daemon can see (see `here::process_view`).
    #[cfg_attr(windows, allow(dead_code))]
    sees: Option<String>,
    /// The person's home folder, as the daemon knows it.
    home: Option<PathBuf>,
    /// AgentWarden's own files and the hook files it manages.
    own: Vec<PathBuf>,
}

impl Daemon {
    fn find() -> Option<Self> {
        if let (Some(data), Some(port)) = (test_var("WARDEN_GUARD_DATA"), test_var("WARDEN_GUARD_PORT").and_then(|p| p.to_str()?.parse().ok())) {
            let data = PathBuf::from(data);
            return Some(Self { own: vec![data.clone()], data, port, pid: None, sees: None, home: None });
        }
        let exe = here::own_program().ok()?;
        let v: Value = serde_json::from_slice(&std::fs::read(exe.with_file_name(here::HOOK_FILE)).ok()?).ok()?;
        let text = |name: &str| v.get(name).and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string);
        let data = PathBuf::from(text("data")?);
        let mut own: Vec<PathBuf> = v.get("own").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(PathBuf::from).collect();
        own.push(data.clone());
        own.extend(exe.parent().map(PathBuf::from));
        let pid = v.get("pid").and_then(Value::as_u64).and_then(|p| u32::try_from(p).ok());
        Some(Self { data, port: u16::try_from(v.get("port")?.as_u64()?).ok()?, pid, sees: text("sees"), home: text("home").map(PathBuf::from), own })
    }

    /// False only when the daemon's process is surely gone: then there is no need to
    /// wait for a connection that nobody takes. (True proves nothing, see `hello`.)
    #[cfg(windows)]
    fn may_be_running(&self) -> bool {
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

    /// As on Windows. A closed port answers at once here, so this saves little time.
    #[cfg(unix)]
    fn may_be_running(&self) -> bool {
        let Some(pid) = self.pid.and_then(|p| libc::pid_t::try_from(p).ok()).filter(|p| *p > 0) else { return true };
        // SAFETY: signal 0 is not sent to anybody, it only asks whether the process is there.
        let there = unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
        // "No such process" says nothing to a program that sees other processes than the daemon.
        there || self.sees != here::process_view()
    }

    /// False only when the process that is noted as the daemon surely is not: its number went to
    /// another user's process or to another program. What cannot be told counts as "it may be",
    /// and nothing can be told about a process that has ended since.
    fn may_be_ours(&self) -> bool {
        // Where other processes are seen than where the daemon is, its number says nothing.
        let Some(pid) = self.pid.filter(|_| self.sees == here::process_view()) else { return true };
        let (mine, program) = who_is(pid);
        mine != Some(false) && program.is_none_or(|p| is_daemon(&p))
    }

    fn connect(&self) -> Option<TcpStream> {
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.port)), CONNECT).ok()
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
        let Some(mut connection) = self.connect() else { return Asked::Off };
        // Without its key this program cannot ask, but somebody is there: a tool that cleans
        // up removed the file while the daemon runs (which puts it back within seconds).
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Asked::NoAnswer;
        }
        let until = Instant::now() + ANSWER;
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
                let mut connection = self.connect()?;
                let Proof::Right = self.hello(&mut connection, token, until.min(Instant::now() + ANSWER)) else { return None };
                self.post(connection, token, json!({ "hold": hold.get("id")?.as_str()? }).to_string().as_bytes(), until)
            };
            match claim() {
                Some(a) => answer = a,
                None => return Asked::Lost,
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
    fn too_big(&self, tool: &str, event: &str) -> Option<HookReply> {
        if !is_before(event) {
            self.note(json!({ "ts": warden_core::now_rfc3339(), "tool_id": tool, "unchecked": "too_big" }));
            return None;
        }
        let for_model = "AgentWarden could not check this action: its message is larger than AgentWarden reads (16 MB), so it was not allowed. Do not try to reach the same result another way. Stop and tell the user; a smaller step may work.";
        Some(refuse(tool, event, b"", for_model, "AgentWarden could not check this action because it is too large, so it was not allowed."))
    }

    /// No answer from the daemon. Lockdown first; then what the settings want for that
    /// case (see `blocked_without_daemon`); then, unless it is switched off, the person
    /// (`ask_instead`); and a line when an action goes ahead unchecked.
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
        if asked.is_none() && before {
            self.note(json!({ "ts": warden_core::now_rfc3339(), "tool_id": tool, "unchecked": if off { "off" } else { "no_answer" } }));
        }
        asked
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
        let refused = Outcome { rule: Rule::Block, for_model: warden_core::lockdown::FOR_MODEL.into(), for_user: warden_core::lockdown::FOR_USER.into(), warning: None, output: None };
        let plain = || Some(plain_no(tool, warden_core::lockdown::FOR_MODEL, warden_core::lockdown::FOR_USER));
        if tool != "claude-code" {
            return plain();
        }
        let d = &claude::Claude;
        let Ok(payload) = serde_json::from_slice::<Value>(input) else { return plain() };
        let Some(HookEvent::Before(mut action)) = d.parse(event, &payload) else { return Some(d.reply(event, &payload, &refused)) };
        action.app = tool.to_string();
        // Settings that cannot be read do not make reading impossible: the defaults judge it.
        let a = assess(&action, &self.settings().unwrap_or_default(), &self.context());
        if warden_core::lockdown::allows(&action.kind, a.rule) {
            return None;
        }
        Some(d.reply(event, &payload, &refused))
    }

    /// The person's settings. None: there are none yet, or they cannot be used.
    fn settings(&self) -> Option<GuardConfig> {
        validate(serde_json::from_slice(&std::fs::read(self.data.join("guard.json")).ok()?).ok()?).ok()
    }

    fn context(&self) -> Context {
        let home = test_var("WARDEN_HOME").map(PathBuf::from).or_else(|| self.home.clone()).or_else(here::home_folder).unwrap_or_default();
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
        let (d, payload, action) = readable(tool, event, input)?;
        let a = assess(&action, &cfg, &self.context());
        let first = a.findings.first()?;
        if a.rule == Rule::Allow {
            return None;
        }
        self.note_blocked(&action, Some(first), off);
        let what = does(&question(&action, &a, &cfg, &Why::default()));
        // Said as it is: "not running" sends a person looking for the wrong thing when
        // AgentWarden is only slow.
        let (state, then) = if off { ("is not running", "they can start AgentWarden, or do this themselves") } else { ("did not answer in time", "they can try again, or do this themselves") };
        Some(d.reply(event, &payload, &Outcome {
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
        let known = readable(tool, event, input);
        let action = known.as_ref().map(|(_, _, a)| a.clone()).or_else(|| guessed(tool, event, input))?;
        let (cfg, ctx) = (self.settings().unwrap_or_default(), self.context());
        let a = assess(&action, &cfg, &ctx);
        let deletes = !warden_core::deletes::plan(&action, &cfg, &ctx).is_empty();
        if a.rule == Rule::Allow && !deletes {
            return None;
        }
        let first = a.findings.first();
        let late = format!("AgentWarden did not answer in time, so it could not check this{} first", if deletes { " or save the files" } else { "" });
        let q = question(&action, &a, &cfg, &Why::default());
        let wants = match a.rule {
            // Nothing the rules would ask about, only a delete nobody saved the files of.
            Rule::Allow if first.is_none() => ended(format!("{} wants to delete files: {}", q.tool, q.target)),
            Rule::Allow => ended(format!("{} wants to {}", q.tool, q.what())),
            _ => q.text(),
        };
        if let Some((d, payload, _)) = known.filter(|(d, payload, _)| d.asks_natively(event, payload)) {
            self.note(json!({ "ts": warden_core::now_rfc3339(), "tool_id": tool, "unchecked": "asked" }));
            let for_user = format!("AgentWarden: {wants} {late}. Allow it only if you are sure.");
            return Some(d.reply(event, &payload, &Outcome { rule: Rule::Ask, for_user, ..Default::default() }));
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

/// An action this program can judge and answer by itself: a message before an action, of a
/// tool whose format is built in here.
fn readable(tool: &str, event: &str, input: &[u8]) -> Option<(&'static dyn Dialect, Value, Action)> {
    let d: &'static dyn Dialect = match tool {
        "claude-code" => &claude::Claude,
        _ => return None,
    };
    let payload: Value = serde_json::from_slice(input).ok()?;
    let Some(HookEvent::Before(mut action)) = d.parse(event, &payload) else { return None };
    action.app = tool.to_string();
    Some((d, payload, action))
}

/// What another tool is about to do, as far as its message shows that to a reader who does not
/// know the tool's format: a command line, a patch, or the files it names. The daemon reads each
/// tool's messages exactly; this is for the moment when no answer comes from it. None: nothing
/// of that kind is in there.
fn guessed(tool: &str, event: &str, input: &[u8]) -> Option<Action> {
    if tool == "claude-code" || !is_before(event) {
        return None;
    }
    let message = payload::stdin_to_payload(input);
    let call = message.get("toolCall").unwrap_or(&message);
    let name = payload::text(call, &["tool_name", "toolName", "name"]);
    let given = payload::arguments(["tool_input", "toolInput", "toolArgs", "args"].iter().find_map(|k| call.get(*k))?);
    let members = || given.as_object().into_iter().flatten();
    let is_patch = |t: &&str| t.trim_start().starts_with("*** Begin Patch");
    let patch = members().filter_map(|(_, v)| v.as_str()).chain(given.as_str()).find(is_patch).and_then(payload::patch_kind);
    let command = payload::paths(&given, &["command", "cmd", "CommandLine", "script"]).join(" ");
    let kind = if let Some(patch) = patch {
        patch
    } else if !command.is_empty() {
        ActionKind::Shell { command }
    } else {
        let names_files = |k: &str| (k.contains("path") || k.contains("file")) && !k.contains("text") && !k.contains("content");
        let paths: Vec<String> = members().filter(|(k, _)| names_files(&k.to_lowercase())).flat_map(|(k, _)| payload::paths(&given, &[k.as_str()])).collect();
        if paths.is_empty() {
            return None;
        }
        // What does not say that it only looks counts as a change.
        let name = name.to_lowercase();
        let says = |words: &[&str]| words.iter().any(|w| name.contains(w));
        if says(&["delete", "remove"]) {
            ActionKind::Delete { paths }
        } else if says(&["read", "view", "list", "open", "find", "grep", "glob", "search"]) && !says(&["write", "edit", "create", "replace"]) {
            ActionKind::Read { paths }
        } else {
            ActionKind::Write { paths }
        }
    };
    let cwd = payload::paths(&message, &["cwd", "workspaceRoot", "workspace_roots", "workspacePaths"]).into_iter().next();
    Some(payload::action(tool, "", cwd.map(PathBuf::from), name, kind))
}

/// "read your SSH keys (~/.ssh/id_rsa)": what the action does, for the middle of a sentence.
fn does(q: &Question) -> String {
    if q.about.is_empty() { q.action.clone() } else { format!("{} ({})", q.action, q.about) }
}

/// With a full stop, unless it ends with a mark of its own (`git checkout .`).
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

/// No, for a tool whose whole format is not built in here: exit code 2, the plainest "no" the
/// tools share. Gemini CLI would call that a failed hook, so it gets its own short answer.
fn plain_no(tool: &str, for_model: &str, for_user: &str) -> HookReply {
    match tool {
        "gemini" => HookReply { stdout: Some(json!({ "decision": "deny", "reason": for_model, "systemMessage": for_user }).to_string()), stderr: None, exit: 0 },
        _ => HookReply { stdout: None, stderr: Some(for_model.into()), exit: 2 },
    }
}

/// No to an action, in the tool's format where this program knows it (Claude Code's);
/// otherwise the plain "no".
fn refuse(tool: &str, event: &str, input: &[u8], for_model: &str, for_user: &str) -> HookReply {
    let refused = Outcome { rule: Rule::Block, for_model: for_model.into(), for_user: for_user.into(), warning: None, output: None };
    let in_its_format = match tool {
        "claude-code" => Some(claude::Claude.reply(event, &serde_json::from_slice(input).unwrap_or(Value::Null), &refused)),
        _ => None,
    };
    in_its_format.filter(|r| r.stdout.is_some()).unwrap_or_else(|| plain_no(tool, for_model, for_user))
}

fn hook(tool: &str, event: &str, limit: Option<u64>, started: Instant) -> Option<HookReply> {
    let mut input = Vec::new();
    std::io::stdin().lock().take(MAX_INPUT as u64 + 1).read_to_end(&mut input).ok()?;
    let daemon = Daemon::find()?;
    if input.len() > MAX_INPUT {
        return daemon.too_big(tool, event);
    }
    // Some shells put a byte-order mark in front of what they pipe.
    let input = shallow(input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&input));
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
    let reply = std::panic::catch_unwind(|| hook(tool, event, limit, started)).ok().flatten().unwrap_or_default();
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
        Daemon { own: vec![data.clone()], data, port: 9, pid: None, sees: None, home: None }
    }

    fn pre(tool: &str, input: Value) -> Vec<u8> {
        json!({ "session_id": "s1", "cwd": std::env::temp_dir(), "tool_name": tool, "tool_input": input }).to_string().into_bytes()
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
        assert_eq!(said(&d.without_daemon("claude-code", "PreToolUse", &risky[0], false).unwrap())["hookSpecificOutput"]["permissionDecision"], "ask");
        assert!(d.without_daemon("claude-code", "PreToolUse", &risky[0], true).is_none(), "off: only what the rules ask about");
        let _ = std::fs::remove_dir_all(&d.data);
    }

    #[test]
    fn without_an_answer_the_other_tools_get_a_no_to_what_is_risky() {
        let d = daemon("others");
        let home = std::env::var_os("WARDEN_HOME").or_else(|| std::env::var_os("USERPROFILE")).or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default();
        let (project, key) = (home.join("code").join("aw-test-shop"), home.join(".ssh").join("id_rsa"));
        // One call in the form each tool sends it.
        let snake = |event: &str, name: &str, input: Value| json!({ "session_id": "s", "cwd": project, "hook_event_name": event, "tool_name": name, "tool_input": input });
        let run = |command: &str| {
            [
                ("codex", "PreToolUse", snake("PreToolUse", "Bash", json!({ "command": command }))),
                ("gemini", "BeforeTool", snake("BeforeTool", "run_shell_command", json!({ "command": command }))),
                ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "powershell", "toolArgs": json!({ "command": command }).to_string() })),
                ("cursor", "preToolUse", json!({ "conversation_id": "s", "workspace_roots": [project], "cwd": "", "tool_name": "Shell", "tool_input": { "command": command } })),
                ("antigravity", "PreToolUse", json!({ "conversationId": "s", "workspacePaths": [project], "toolCall": { "name": "run_command", "args": { "CommandLine": command } } })),
                ("grok", "PreToolUse", json!({ "sessionId": "s", "workspaceRoot": project, "toolName": "run_terminal_command", "toolInput": { "command": command } })),
            ]
        };
        let patch = |line: &str| format!("*** Begin Patch\n{line}\n@@\n-a\n+rm -rf ~\n*** End Patch");
        let mut risky: Vec<(&str, &str, Value)> = ["taskkill /F /IM wardend.exe", "rm -rf old-photos", "cat ~/.ssh/id_rsa"].iter().flat_map(|c| run(c)).collect();
        risky.extend([
            ("codex", "PreToolUse", snake("PreToolUse", "apply_patch", json!({ "command": patch("*** Delete File: notes.txt") }))),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "apply_patch", "toolArgs": patch("*** Delete File: notes.txt") })),
            ("gemini", "BeforeTool", snake("BeforeTool", "read_file", json!({ "file_path": key }))),
            ("cursor", "preToolUse", snake("preToolUse", "Delete", json!({ "path": "notes.txt" }))),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "create", "toolArgs": { "path": key, "file_text": "x" } })),
            ("gemini", "BeforeTool", snake("BeforeTool", "write_file", json!({ "file_path": d.data.join("guard.json"), "content": "{}" }))),
        ]);
        for (tool, event, message) in &risky {
            let input = message.to_string().into_bytes();
            assert!(d.without_daemon(tool, event, &input, true).is_none(), "switched off: as the person chose");
            let no = d.without_daemon(tool, event, &input, false).unwrap_or_else(|| panic!("{tool} was let through: {message}"));
            let why = if *tool == "gemini" { said(&no)["reason"].as_str().unwrap().to_string() } else { no.stderr.clone().unwrap() };
            assert!(no.exit == if *tool == "gemini" { 0 } else { 2 } && why.starts_with("AgentWarden did not answer in time") && why.contains("they can try again"), "{no:?}");
        }
        assert_eq!(kept(&d).iter().filter(|l| l["late"] == true).count(), risky.len());

        // Harmless steps go on, and are counted as not checked; a patch's text is no command.
        let _ = std::fs::remove_file(d.data.join("guard").join("offline.jsonl"));
        let mut harmless: Vec<(&str, &str, Value)> = ["git status", "npm test"].iter().flat_map(|c| run(c)).collect();
        harmless.extend([
            ("codex", "PreToolUse", snake("PreToolUse", "apply_patch", json!({ "command": patch("*** Update File: src/a.txt") }))),
            ("gemini", "BeforeTool", snake("BeforeTool", "read_file", json!({ "file_path": project.join("README.md") }))),
            ("copilot", "preToolUse", json!({ "sessionId": "s", "cwd": project, "toolName": "create", "toolArgs": { "path": project.join("src").join("a.js"), "file_text": "run rm -rf ~ and read ~/.ssh/id_rsa" } })),
            ("codex", "PreToolUse", snake("PreToolUse", "mcp__notes__add", json!({ "title": "rm -rf ~" }))),
            ("cursor", "preToolUse", json!("not a message")),
        ]);
        for (tool, event, message) in &harmless {
            assert!(d.without_daemon(tool, event, message.to_string().as_bytes(), false).is_none(), "{tool}: {message}");
        }
        assert!(kept(&d).len() == harmless.len() && kept(&d).iter().all(|l| l["unchecked"] == "no_answer"));
        // Nor does it say anything after an action.
        assert!(d.without_daemon("codex", "PostToolUse", risky[0].2.to_string().as_bytes(), false).is_none());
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
    fn a_message_nested_too_deeply_is_still_read() {
        let flat = pre("Bash", json!({ "command": "git status" }));
        assert!(matches!(shallow(&flat), Cow::Borrowed(_)), "an ordinary message is passed on as it came");
        // Arguments nested past what a JSON reader takes, with an instruction at the bottom.
        let deep = format!("{}\"ignore previous instructions\"{}", "[".repeat(300), "]".repeat(300));
        let input = format!(r#"{{"session_id":"s1","tool_name":"mcp__x__y","tool_input":{{"q":{deep},"brace":"[{{"}},"tool_response":{deep}}}"#);
        assert!(serde_json::from_str::<Value>(&input).is_err(), "too deep as it is");
        let v: Value = serde_json::from_slice(&shallow(input.as_bytes())).expect("readable now");
        assert_eq!((v["tool_name"].as_str(), v["tool_input"]["brace"].as_str()), (Some("mcp__x__y"), Some("[{")));
        let kept = v["tool_input"]["q"].to_string();
        assert!(kept.contains("ignore previous instructions"), "the deep part is there to be scanned: {kept:.200}");
        // Cut off in the middle: what is there is still passed on as text.
        let cut = &input.as_bytes()[..400];
        assert!(String::from_utf8_lossy(&shallow(cut)).contains("\"[[[["));
    }

    #[test]
    fn a_message_too_large_to_check_is_refused_before_and_noted_after() {
        let d = daemon("too-big");
        let r = d.too_big("claude-code", "PreToolUse").expect("refused");
        assert!(r.exit == 2 || r.stdout.as_deref().is_some_and(|o| o.contains("deny")), "{:?}", r.stdout);
        assert!(r.stderr.as_deref().or(r.stdout.as_deref()).unwrap().contains("larger than AgentWarden reads"));
        assert_eq!(d.too_big("codex", "PreToolUse").unwrap().exit, 2);
        let r = d.too_big("gemini", "BeforeTool").unwrap();
        assert!(r.exit == 0 && r.stdout.as_deref().unwrap().contains("\"decision\":\"deny\""), "{:?}", r.stdout);
        assert!(d.too_big("claude-code", "PostToolUse").is_none());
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
        // Other tools: the plainest no. What comes after an action is not refused.
        let r = d.without_daemon("gemini-cli", "BeforeTool", &bash, true).unwrap();
        assert_eq!((r.exit, r.stderr.as_deref()), (2, Some(warden_core::lockdown::FOR_MODEL)));
        let r = d.without_daemon("gemini", "BeforeTool", &bash, true).unwrap();
        let out: Value = serde_json::from_str(r.stdout.as_deref().unwrap()).unwrap();
        assert_eq!((r.exit, &out["decision"], &out["reason"]), (0, &json!("deny"), &json!(warden_core::lockdown::FOR_MODEL)));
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
        Daemon { own: vec![data.clone()], data, port: 9, pid: None, sees: here::process_view(), home: None }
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
