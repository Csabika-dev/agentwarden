//! warden-guard: the small program an AI tool runs before and after each of its actions
//! (the tool's own "hooks"), so AgentWarden can check them.
//!
//! ```text
//! warden-guard hook <tool id> <event>      (the tool's message on standard input)
//! ```
//! It passes the message to the AgentWarden daemon (`POST /guard/hook`) and prints what
//! the daemon answers, in the tool's own format. It finds the daemon through a small
//! file next to itself (`warden-guard.json`: data folder, port), which the daemon writes
//! when it starts. `WARDEN_GUARD_DATA` and `WARDEN_GUARD_PORT` replace that file (tests),
//! and `WARDEN_GUARD_TIMING` makes it report how long it ran.
//!
//! It must never make the AI tool unusable: whatever goes wrong, it prints nothing and
//! exits with 0, which every tool reads as "no opinion". When the daemon is not running
//! it does what the settings say (`when_off` in `<data>/guard.json`): allow everything
//! (the default), or block what the same rules would ask about or block. That second
//! choice needs the tool's answer format, which only Claude Code's is built in here;
//! other tools are allowed while the daemon is off.
//!
//! No async runtime, no HTTP library and no window: it starts for every action of the
//! tool, so it has to be quick. It is a console program on purpose: tools that start
//! hooks through a shell only wait for console programs and read their output.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};
use warden_core::guard::{assess, validate, Context, GuardConfig, Rule};

// The daemon's own code for Claude Code's format, so both answer the same way.
// The parts only the daemon needs are unused here.
#[allow(dead_code)]
#[path = "../guard/claude.rs"]
mod claude;
#[allow(dead_code)]
#[path = "../guard/dialect.rs"]
mod dialect;

use dialect::{Dialect, HookEvent, HookReply, Outcome};

/// The largest message read from the tool (the daemon takes 16 MB with the wrapping).
const MAX_INPUT: usize = 16 * 1024 * 1024 - 4096;
/// The largest answer read from the daemon.
const MAX_ANSWER: u64 = 1024 * 1024;
/// The daemon is on this PC: if it does not take the connection at once, it is not there.
const CONNECT: Duration = Duration::from_millis(300);
/// How long the daemon gets for an ordinary answer. Questions to the person use the
/// daemon's "hold" answer and wait as long as the daemon says.
const ANSWER: Duration = Duration::from_secs(5);
/// The record of what was blocked while the daemon was off never grows past this.
const MAX_OFFLINE_LOG: u64 = 256 * 1024;

/// Where the daemon is.
struct Daemon {
    data: PathBuf,
    port: u16,
    pid: Option<u32>,
    /// AgentWarden's own files and the hook files it manages.
    own: Vec<PathBuf>,
}

impl Daemon {
    fn find() -> Option<Self> {
        if let (Some(data), Some(port)) = (std::env::var_os("WARDEN_GUARD_DATA"), std::env::var("WARDEN_GUARD_PORT").ok().and_then(|p| p.parse().ok())) {
            let data = PathBuf::from(data);
            return Some(Self { own: vec![data.clone()], data, port, pid: None });
        }
        let exe = std::env::current_exe().ok()?;
        let v: Value = serde_json::from_slice(&std::fs::read(exe.with_file_name("warden-guard.json")).ok()?).ok()?;
        let data = PathBuf::from(v.get("data")?.as_str()?);
        let mut own: Vec<PathBuf> = v.get("own").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(PathBuf::from).collect();
        own.push(data.clone());
        own.extend(exe.parent().map(PathBuf::from));
        Some(Self { data, port: u16::try_from(v.get("port")?.as_u64()?).ok()?, pid: v.get("pid").and_then(Value::as_u64).and_then(|p| u32::try_from(p).ok()), own })
    }

    /// False only when the daemon's process is surely gone: then there is no need to
    /// wait for a connection that nobody takes.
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

    #[cfg(not(windows))]
    fn may_be_running(&self) -> bool {
        true
    }

    /// One request to the daemon. None: no daemon, or no usable answer.
    fn post(&self, token: &str, body: &[u8], wait: Duration) -> Option<Value> {
        let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.port)), CONNECT).ok()?;
        s.set_read_timeout(Some(wait)).ok()?;
        s.set_write_timeout(Some(ANSWER)).ok()?;
        let _ = s.set_nodelay(true);
        let head = format!(
            "POST /guard/hook HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nX-Warden: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.port,
            body.len()
        );
        s.write_all(head.as_bytes()).ok()?;
        s.write_all(body).ok()?;
        let mut answer = Vec::new();
        s.take(MAX_ANSWER).read_to_end(&mut answer).ok()?;
        let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&answer[..end]).to_ascii_lowercase();
        if !head.starts_with("http/1.1 200") || head.contains("transfer-encoding") {
            return None;
        }
        serde_json::from_slice(&answer[end + 4..]).ok()
    }

    /// Asks the daemon about this message. None: decide without it.
    fn ask(&self, tool: &str, event: &str, input: &[u8]) -> Option<HookReply> {
        if !self.may_be_running() {
            return None;
        }
        let token = std::fs::read_to_string(self.data.join("secrets").join("guard.token")).ok()?;
        let token = token.trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        // The tool's message goes in as it came; the names after it are this program's own
        // and win over anything of the same name inside a message that is not what it seems.
        let mut body = Vec::with_capacity(input.len() + 128);
        body.extend_from_slice(b"{\"payload\":");
        body.extend_from_slice(if input.iter().all(u8::is_ascii_whitespace) { b"null" } else { input });
        body.extend_from_slice(format!(",\"tool\":{},\"event\":{}}}", json!(tool), json!(event)).as_bytes());
        let mut answer = self.post(token, &body, ANSWER)?;
        // The daemon is asking the person: come back and wait for the answer.
        if let Some(hold) = answer.get("hold") {
            let wait = Duration::from_secs(hold.get("seconds")?.as_u64()?.min(600) + 5);
            answer = self.post(token, json!({ "hold": hold.get("id")?.as_str()? }).to_string().as_bytes(), wait)?;
        }
        answer.get("exit")?;
        serde_json::from_value(answer).ok()
    }

    /// The daemon is not running: do what the person chose for that case.
    fn without_daemon(&self, tool: &str, event: &str, input: &[u8]) -> Option<HookReply> {
        let cfg: GuardConfig = serde_json::from_slice(&std::fs::read(self.data.join("guard.json")).ok()?).ok()?;
        let cfg = validate(cfg).ok()?;
        if cfg.when_off != "block_risky" {
            return None;
        }
        let d: &dyn Dialect = match tool {
            "claude-code" => &claude::Claude,
            _ => return None,
        };
        let payload: Value = serde_json::from_slice(input).ok()?;
        let Some(HookEvent::Before(mut action)) = d.parse(event, &payload) else { return None };
        action.app = tool.to_string();
        let home = std::env::var_os("WARDEN_HOME").or_else(|| std::env::var_os("USERPROFILE")).or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default();
        let ctx = Context { home, own_paths: self.own.clone(), own_port: self.port, tainted: false, session_files: vec![] };
        let a = assess(&action, &cfg, &ctx);
        let first = a.findings.first()?;
        if a.rule == Rule::Allow {
            return None;
        }
        self.note_blocked(tool, &action, &first.what, &first.target);
        let what = if first.target.is_empty() { first.what.clone() } else { format!("{} ({})", first.what, first.target) };
        Some(d.reply(event, &payload, &Outcome {
            rule: Rule::Block,
            for_model: format!("AgentWarden is not running, and the user's settings say to block risky actions until it is. This action would {what}. Do not try to reach the same result another way. Stop and tell the user: they can start AgentWarden, or do this themselves."),
            for_user: format!("AgentWarden is not running. It blocked this because it would {what}."),
            warning: None,
        }))
    }

    /// Keeps a line about a block for the daemon to record when it runs again.
    fn note_blocked(&self, tool: &str, action: &warden_core::guard::Action, what: &str, target: &str) {
        let path = self.data.join("guard").join("offline.jsonl");
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_OFFLINE_LOG) {
            return;
        }
        let kind = serde_json::to_value(&action.kind).ok().and_then(|k| k.get("type").and_then(Value::as_str).map(str::to_string)).unwrap_or_default();
        let line = json!({ "ts": warden_core::now_rfc3339(), "tool_id": tool, "tool": action.tool, "kind": kind, "target": warden_core::guard::target_of(action), "what": what, "finding_target": target });
        let _ = std::fs::create_dir_all(self.data.join("guard"));
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }
}

fn hook(tool: &str, event: &str) -> Option<HookReply> {
    let mut input = Vec::new();
    std::io::stdin().lock().take(MAX_INPUT as u64 + 1).read_to_end(&mut input).ok()?;
    if input.len() > MAX_INPUT {
        return None;
    }
    // Some shells put a byte-order mark in front of what they pipe.
    let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&input);
    let daemon = Daemon::find()?;
    daemon.ask(tool, event, input).or_else(|| daemon.without_daemon(tool, event, input))
}

fn main() {
    let started = std::time::Instant::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [cmd, tool, event] = args.as_slice() else {
        eprintln!("usage: warden-guard hook <tool id> <event>   (the AI tool's hook message on standard input)");
        return;
    };
    if cmd != "hook" {
        return;
    }
    // Whatever goes wrong in here, the tool gets "no opinion".
    std::panic::set_hook(Box::new(|_| {}));
    let reply = std::panic::catch_unwind(|| hook(tool, event)).ok().flatten().unwrap_or_default();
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
