//! warden-mcp: AgentWarden's MCP guard. Runs inside the sandbox in place of an
//! MCP server, starts the real server as its child and relays MCP's stdio
//! transport (newline-delimited JSON-RPC 2.0) in both directions:
//!
//! - every `tools/call` is checked with AgentWarden first (`/warden/mcp/check`);
//!   a refused call never reaches the server and the agent gets a tool error
//!   "Blocked by AgentWarden: <reason>". If AgentWarden cannot be reached the
//!   call is refused (fail closed);
//! - every answer to an approved call goes through `/warden/mcp/result`, which
//!   removes secrets, enforces a size limit and flags prompt injection; if that
//!   fails the answer is held back (fail closed);
//! - every `tools/list` answer goes through `/warden/mcp/tools` (tool-poisoning
//!   scan, rule notes); if that fails the list is passed on unchanged;
//! - everything else passes through. Messages that cannot be parsed or are too
//!   large are never forwarded unchecked.
//!
//! Usage: `warden-mcp --server <name> [--client-pipe <\\.\pipe\LOCAL\...>] -- <program> [args...]`
//!
//! The agent normally talks to warden-mcp over stdin/stdout. `--client-pipe`
//! connects to a named pipe the agent created instead: Node.js cannot create
//! stdio pipes for child processes inside an AppContainer, but it can create a
//! pipe in its own `\\.\pipe\LOCAL\` namespace.
//!
//! Environment: `WARDEN_GATEWAY_PIPE` (the sandbox's gateway pipe) and
//! `WARDEN_MCP_TOKEN` (or `ANTHROPIC_API_KEY`): the sandbox token. The token is
//! not passed on to the real server.
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify, Semaphore};

/// Largest message relayed in either direction.
const MAX_LINE: usize = 32 * 1024 * 1024;
/// Answers larger than this (serialized) are shortened before they are sent for
/// cleaning (the daemon accepts at most 1 MiB per request).
const MAX_TO_DAEMON: usize = 768 * 1024;
/// A check may wait for the user (the daemon gives up after 280 s).
const CHECK_TIMEOUT: Duration = Duration::from_secs(320);
const REPORT_TIMEOUT: Duration = Duration::from_secs(60);
const CHILD_EXIT_GRACE: Duration = Duration::from_secs(5);
/// Tool calls being checked at the same time.
const MAX_CONCURRENT_CHECKS: usize = 16;

struct Cfg {
    server: String,
    gateway_pipe: Option<String>,
    token: Option<String>,
}

fn usage() -> ! {
    eprintln!("usage: warden-mcp --server <name> [--client-pipe <pipe>] -- <program> [args...]");
    std::process::exit(2);
}

fn log(cfg: &Cfg, msg: &str) {
    eprintln!("[AgentWarden MCP guard: {}] {msg}", cfg.server);
}

// ---------------------------------------------------------------- talking to AgentWarden

/// POST /warden/mcp/<sub> over the sandbox's gateway pipe (HTTP/1.1, one request per connection).
async fn post(cfg: &Cfg, sub: &str, body: &Value, timeout: Duration) -> Result<Value, String> {
    let (Some(pipe), Some(token)) = (cfg.gateway_pipe.as_deref(), cfg.token.as_deref()) else {
        return Err("this program was not started by AgentWarden (WARDEN_GATEWAY_PIPE or the sandbox token is missing)".into());
    };
    match tokio::time::timeout(timeout, post_inner(pipe, token, sub, body)).await {
        Ok(r) => r,
        Err(_) => Err(format!("no answer from AgentWarden within {} s", timeout.as_secs())),
    }
}

#[cfg(windows)]
async fn connect(pipe: &str) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    loop {
        match ClientOptions::new().open(pipe) {
            Ok(c) => return Ok(c),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 100 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(windows)]
async fn post_inner(pipe: &str, token: &str, sub: &str, body: &Value) -> Result<Value, String> {
    let payload = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let mut s = connect(pipe).await.map_err(|e| format!("cannot reach AgentWarden ({e})"))?;
    let head = format!(
        "POST /warden/mcp/{sub} HTTP/1.1\r\nHost: agentwarden\r\nx-api-key: {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        payload.len()
    );
    s.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;
    s.write_all(&payload).await.map_err(|e| e.to_string())?;
    s.flush().await.map_err(|e| e.to_string())?;
    // Read until the answer is complete (by its length) or the daemon closes the pipe.
    let mut raw = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        if complete(&raw) {
            break;
        }
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            // A closed pipe may surface as an error rather than EOF.
            Err(_) if !raw.is_empty() => break,
            Err(e) => return Err(format!("reading AgentWarden's answer: {e}")),
        }
        if raw.len() > 16 * 1024 * 1024 {
            return Err("AgentWarden's answer is too large".into());
        }
    }
    let (status, body) = parse_http(&raw)?;
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("AgentWarden's answer is not JSON: {e}"))?;
    if status != 200 {
        return Err(format!("AgentWarden refused the request (HTTP {status}): {}", v.get("error").and_then(|e| e.get("message").or(Some(e))).map(|e| e.as_str().map(str::to_string).unwrap_or_else(|| e.to_string())).unwrap_or_default()));
    }
    Ok(v)
}

#[cfg(not(windows))]
async fn post_inner(_pipe: &str, _token: &str, _sub: &str, _body: &Value) -> Result<Value, String> {
    Err("the MCP guard only runs on Windows in this build".into())
}

/// True once `raw` holds a whole response with a content-length body.
fn complete(raw: &[u8]) -> bool {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).is_some_and(|n| raw.len() >= end + 4 + n)
}

/// Status and body of a complete HTTP/1.1 response (content-length, chunked or until EOF).
fn parse_http(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("incomplete answer from AgentWarden")?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).ok_or("bad status line from AgentWarden")?;
    let (mut len, mut chunked) = (None, false);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                len = v.parse::<usize>().ok();
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let rest = &raw[end + 4..];
    if chunked {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            let nl = rest[i..].windows(2).position(|w| w == b"\r\n").ok_or("bad chunked answer")?;
            let size_s = String::from_utf8_lossy(&rest[i..i + nl]).to_string();
            let size = usize::from_str_radix(size_s.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "bad chunk size")?;
            i += nl + 2;
            if size == 0 {
                break;
            }
            if i + size > rest.len() {
                return Err("truncated chunked answer".into());
            }
            out.extend_from_slice(&rest[i..i + size]);
            i += size + 2;
        }
        return Ok((status, out));
    }
    match len {
        Some(n) if n <= rest.len() => Ok((status, rest[..n].to_vec())),
        Some(_) => Err("truncated answer from AgentWarden".into()),
        None => Ok((status, rest.to_vec())),
    }
}

/// Fire-and-forget report (server started / stopped, message dropped).
async fn report(cfg: &Cfg, sub: &str, body: Value) {
    if let Err(e) = post(cfg, sub, &body, REPORT_TIMEOUT).await {
        log(cfg, &format!("could not report to AgentWarden: {e}"));
    }
}

// ---------------------------------------------------------------- line framing

enum Line {
    Msg(Vec<u8>),
    /// Over MAX_LINE: discarded; the start and end are kept to find the id.
    TooLong { bytes: usize, head: Vec<u8>, tail: Vec<u8> },
}

struct LineReader<R> {
    r: R,
    buf: Vec<u8>,
    scanned: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    fn new(r: R) -> Self {
        Self { r, buf: Vec::new(), scanned: 0, eof: false }
    }

    async fn fill(&mut self) -> std::io::Result<usize> {
        let mut chunk = vec![0u8; 64 * 1024];
        let n = self.r.read(&mut chunk).await?;
        if n == 0 {
            self.eof = true;
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    /// The next message (without its newline), or None at the end of the stream.
    async fn next(&mut self) -> std::io::Result<Option<Line>> {
        loop {
            if let Some(p) = self.buf[self.scanned..].iter().position(|b| *b == b'\n') {
                let end = self.scanned + p;
                let mut line: Vec<u8> = self.buf.drain(..=end).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.scanned = 0;
                if line.len() > MAX_LINE {
                    let tail = line[line.len() - 4096..].to_vec();
                    return Ok(Some(Line::TooLong { bytes: line.len(), head: line[..64 * 1024].to_vec(), tail }));
                }
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                return Ok(Some(Line::Msg(line)));
            }
            self.scanned = self.buf.len();
            if self.buf.len() > MAX_LINE {
                return self.discard_long().await.map(Some);
            }
            if self.eof {
                if self.buf.iter().all(u8::is_ascii_whitespace) {
                    return Ok(None);
                }
                self.scanned = 0;
                return Ok(Some(Line::Msg(std::mem::take(&mut self.buf))));
            }
            self.fill().await?;
        }
    }

    async fn discard_long(&mut self) -> std::io::Result<Line> {
        let head = self.buf[..64 * 1024].to_vec();
        let mut bytes = self.buf.len();
        let mut tail: Vec<u8> = self.buf[self.buf.len() - 4096..].to_vec();
        self.buf.clear();
        self.scanned = 0;
        loop {
            if self.eof {
                return Ok(Line::TooLong { bytes, head, tail });
            }
            self.fill().await?;
            if let Some(p) = self.buf.iter().position(|b| *b == b'\n') {
                bytes += p;
                tail.extend_from_slice(&self.buf[..p]);
                let cut = tail.len().saturating_sub(4096);
                tail.drain(..cut);
                self.buf.drain(..=p);
                return Ok(Line::TooLong { bytes, head, tail });
            }
            bytes += self.buf.len();
            tail.extend_from_slice(&self.buf);
            let cut = tail.len().saturating_sub(4096);
            tail.drain(..cut);
            self.buf.clear();
        }
    }
}

/// Finds a JSON-RPC id (`"id": 12` or `"id": "abc"`) in a fragment of a message.
fn find_id(frag: &[u8]) -> Option<Value> {
    let s = String::from_utf8_lossy(frag);
    let mut from = 0;
    while let Some(i) = s[from..].find("\"id\"") {
        let rest = s[from + i + 4..].trim_start();
        if let Some(r) = rest.strip_prefix(':') {
            let r = r.trim_start();
            if let Some(q) = r.strip_prefix('"') {
                if let Some(e) = q.find('"') {
                    return Some(json!(&q[..e]));
                }
            } else {
                let num: String = r.chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
                if let Ok(n) = num.parse::<i64>() {
                    return Some(json!(n));
                }
            }
        }
        from += i + 4;
    }
    None
}

// ---------------------------------------------------------------- relay state

#[derive(Clone)]
enum Pending {
    Call { tool: String, call_id: String },
    List { first_page: bool },
    Other,
}

struct Relay {
    cfg: Cfg,
    /// Requests forwarded to the server and not answered yet, by canonical id.
    outstanding: Mutex<HashMap<String, Pending>>,
    to_server: mpsc::Sender<Vec<u8>>,
    to_client: mpsc::Sender<Vec<u8>>,
    checks: Semaphore,
}

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

fn encode(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_default()
}

fn blocked_result(id: &Value, reason: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": format!("Blocked by AgentWarden: {reason}") }], "isError": true } })
}

fn rpc_error(id: &Value, code: i64, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } })
}

/// Shortens all strings of a value until its JSON fits in `max` bytes.
fn fit(v: &mut Value, max: usize) -> bool {
    fn walk(v: &mut Value, left: &mut usize, cut: &mut bool) {
        match v {
            Value::String(s) => {
                let n = s.chars().count();
                if n <= *left {
                    *left -= n;
                } else {
                    *s = format!("{}… [shortened by AgentWarden]", s.chars().take(*left).collect::<String>());
                    *left = 0;
                    *cut = true;
                }
            }
            Value::Array(a) => {
                let mut i = 0;
                while i < a.len() {
                    if *left == 0 {
                        a.truncate(i);
                        *cut = true;
                        break;
                    }
                    walk(&mut a[i], left, cut);
                    i += 1;
                }
            }
            Value::Object(m) => m.iter_mut().for_each(|(_, x)| walk(x, left, cut)),
            _ => {}
        }
    }
    let mut cut = false;
    let mut budget = max;
    while encode(v).len() > max && budget > 1024 {
        budget /= 2;
        let mut left = budget;
        walk(v, &mut left, &mut cut);
    }
    cut
}

impl Relay {
    async fn send_client(&self, v: &Value) {
        let _ = self.to_client.send(encode(v)).await;
    }

    async fn send_server(&self, v: &Value) {
        let _ = self.to_server.send(encode(v)).await;
    }

    fn remember(&self, id: &Value, p: Pending) {
        self.outstanding.lock().unwrap().insert(id_key(id), p);
    }

    async fn dropped(&self, direction: &str, reason: &str, bytes: usize) {
        log(&self.cfg, &format!("held back a message ({direction}, {reason}, {bytes} bytes)"));
        report(&self.cfg, "dropped", json!({ "server": self.cfg.server, "direction": direction, "reason": reason, "bytes": bytes })).await;
    }

    // ---- agent -> server

    async fn from_client(self: &Arc<Self>, line: Line) {
        let raw = match line {
            Line::Msg(m) => m,
            Line::TooLong { bytes, head, tail } => {
                if let Some(id) = find_id(&head).or_else(|| find_id(&tail)) {
                    self.send_client(&rpc_error(&id, -32600, "AgentWarden: this message is too large to check, so it was not passed on")).await;
                }
                self.dropped("to_server", "too_large", bytes).await;
                return;
            }
        };
        let v: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                self.send_client(&rpc_error(&Value::Null, -32700, "AgentWarden: this message is not valid JSON, so it was not passed on")).await;
                self.dropped("to_server", "invalid_json", raw.len()).await;
                return;
            }
        };
        match v {
            Value::Array(items) if !items.is_empty() => {
                for it in items {
                    self.client_message(it).await;
                }
            }
            v @ Value::Object(_) => self.client_message(v).await,
            _ => {
                self.send_client(&rpc_error(&Value::Null, -32600, "AgentWarden: invalid JSON-RPC message")).await;
                self.dropped("to_server", "invalid_json", raw.len()).await;
            }
        }
    }

    async fn client_message(self: &Arc<Self>, v: Value) {
        let Value::Object(ref m) = v else {
            self.send_client(&rpc_error(&Value::Null, -32600, "AgentWarden: invalid JSON-RPC message")).await;
            return;
        };
        let method = m.get("method").and_then(Value::as_str).map(str::to_string);
        let id = m.get("id").cloned();
        match (method, id) {
            // Every tools/call is checked, even one sent as a notification.
            (Some(meth), id) if meth.trim().eq_ignore_ascii_case("tools/call") => {
                let me = self.clone();
                tokio::spawn(async move { me.check_call(v, id).await });
            }
            (Some(meth), Some(id)) if !id.is_null() => {
                let p = if meth == "tools/list" {
                    Pending::List { first_page: m.get("params").and_then(|p| p.get("cursor")).map(|c| c.is_null()).unwrap_or(true) }
                } else {
                    Pending::Other
                };
                self.remember(&id, p);
                self.send_server(&v).await;
            }
            // Notifications, and answers to the server's own requests.
            _ => self.send_server(&v).await,
        }
    }

    async fn check_call(self: Arc<Self>, v: Value, id: Option<Value>) {
        let _permit = self.checks.acquire().await;
        let id_v = id.clone().unwrap_or(Value::Null);
        let tool = v.get("params").and_then(|p| p.get("name")).and_then(Value::as_str).map(str::to_string);
        let Some(tool) = tool else {
            if id.is_some() {
                self.send_client(&rpc_error(&id_v, -32602, "AgentWarden: tools/call without a tool name was not passed on")).await;
            }
            return;
        };
        let mut args = v.get("params").and_then(|p| p.get("arguments")).cloned().unwrap_or(Value::Null);
        let args_cut = fit(&mut args, MAX_TO_DAEMON);
        let body = json!({ "server": self.cfg.server, "tool": tool, "arguments": args, "arguments_truncated": args_cut });
        let (allow, reason, call_id) = match post(&self.cfg, "check", &body, CHECK_TIMEOUT).await {
            Ok(r) => (
                r.get("decision").and_then(Value::as_str) == Some("allow"),
                r.get("reason").and_then(Value::as_str).unwrap_or("refused by policy").to_string(),
                r.get("call_id").and_then(Value::as_str).unwrap_or("").to_string(),
            ),
            Err(e) => (false, format!("AgentWarden could not be reached to check this call, so it was refused ({e})"), String::new()),
        };
        if !allow {
            if id.is_some() {
                self.send_client(&blocked_result(&id_v, &reason)).await;
            }
            return;
        }
        if let Some(id) = id.as_ref().filter(|i| !i.is_null()) {
            self.remember(id, Pending::Call { tool, call_id });
        }
        self.send_server(&v).await;
    }

    // ---- server -> agent

    async fn from_server(self: &Arc<Self>, line: Line) {
        let raw = match line {
            Line::Msg(m) => m,
            Line::TooLong { bytes, head, tail } => {
                if let Some(id) = find_id(&head).or_else(|| find_id(&tail)) {
                    let pending = self.outstanding.lock().unwrap().remove(&id_key(&id));
                    if let Some(p) = pending {
                        let msg = format!("the answer was too large for AgentWarden to check (over {} MB), so it was held back", MAX_LINE >> 20);
                        let v = match p {
                            Pending::Call { .. } => blocked_result(&id, &msg),
                            _ => rpc_error(&id, -32603, &format!("AgentWarden: {msg}")),
                        };
                        self.send_client(&v).await;
                    }
                }
                self.dropped("to_agent", "too_large", bytes).await;
                return;
            }
        };
        let v: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                self.dropped("to_agent", "invalid_json", raw.len()).await;
                return;
            }
        };
        match v {
            Value::Array(items) => {
                for it in items {
                    self.server_message(it).await;
                }
            }
            v => self.server_message(v).await,
        }
    }

    async fn server_message(self: &Arc<Self>, v: Value) {
        let Value::Object(ref m) = v else {
            self.dropped("to_agent", "invalid_json", 0).await;
            return;
        };
        // Requests and notifications from the server to the agent pass through.
        if m.contains_key("method") {
            self.send_client(&v).await;
            return;
        }
        let Some(id) = m.get("id").cloned() else {
            self.dropped("to_agent", "unexpected_response", 0).await;
            return;
        };
        // Only answers to requests that were really forwarded, each once.
        let Some(p) = self.outstanding.lock().unwrap().remove(&id_key(&id)) else {
            self.dropped("to_agent", "unexpected_response", encode(&v).len()).await;
            return;
        };
        match p {
            Pending::Other => self.send_client(&v).await,
            Pending::Call { tool, call_id } => {
                let me = self.clone();
                tokio::spawn(async move { me.clean_answer(v, id, tool, call_id).await });
            }
            Pending::List { first_page } => {
                let me = self.clone();
                tokio::spawn(async move { me.check_list(v, first_page).await });
            }
        }
    }

    async fn clean_answer(self: Arc<Self>, v: Value, id: Value, tool: String, call_id: String) {
        let (kind, mut value) = match (v.get("result"), v.get("error")) {
            (Some(r), _) => ("result", r.clone()),
            (None, Some(e)) => ("error", e.clone()),
            _ => ("result", Value::Null),
        };
        let original_bytes = encode(&value).len();
        let pre_truncated = fit(&mut value, MAX_TO_DAEMON);
        let body = json!({ "server": self.cfg.server, "tool": tool, "call_id": call_id, "kind": kind, "value": value, "pre_truncated": pre_truncated, "original_bytes": original_bytes });
        let out = match post(&self.cfg, "result", &body, REPORT_TIMEOUT).await {
            Ok(r) => {
                let cleaned = r.get("value").cloned().unwrap_or(Value::Null);
                if r.get("kind").and_then(Value::as_str) == Some("error") {
                    json!({ "jsonrpc": "2.0", "id": id, "error": cleaned })
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "result": cleaned })
                }
            }
            Err(e) => blocked_result(&id, &format!("AgentWarden could not check this tool's answer, so it was held back ({e})")),
        };
        self.send_client(&out).await;
    }

    async fn check_list(self: Arc<Self>, mut v: Value, first_page: bool) {
        let tools = v.get("result").and_then(|r| r.get("tools")).filter(|t| t.is_array()).cloned();
        if let Some(tools) = tools {
            let body = json!({ "server": self.cfg.server, "tools": tools, "first_page": first_page });
            if encode(&body).len() > MAX_TO_DAEMON {
                log(&self.cfg, "the tool list is too large to check; passed on unchanged");
            } else {
                match post(&self.cfg, "tools", &body, REPORT_TIMEOUT).await {
                    Ok(r) => {
                        if let (Some(new), Some(res)) = (r.get("tools").filter(|t| t.is_array()), v.get_mut("result")) {
                            res["tools"] = new.clone();
                        }
                    }
                    Err(e) => log(&self.cfg, &format!("could not check the tool list ({e}); passed on unchanged")),
                }
            }
        }
        self.send_client(&v).await;
    }

    /// Answers every request still waiting when the server is gone.
    async fn fail_outstanding(&self, why: &str) {
        let all: Vec<(String, Pending)> = self.outstanding.lock().unwrap().drain().collect();
        for (k, p) in all {
            let id: Value = serde_json::from_str(&k).unwrap_or(Value::Null);
            let v = match p {
                Pending::Call { .. } => blocked_result(&id, why),
                _ => rpc_error(&id, -32603, &format!("AgentWarden: {why}")),
            };
            self.send_client(&v).await;
        }
    }
}

/// Writes queued messages, one per line. `close` ends it after the queue is
/// drained (closing the stream), even while senders still exist.
fn spawn_writer<W: AsyncWrite + Unpin + Send + 'static>(mut w: W) -> (mpsc::Sender<Vec<u8>>, tokio::task::JoinHandle<()>, Arc<Notify>) {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let close = Arc::new(Notify::new());
    let c2 = close.clone();
    let h = tokio::spawn(async move {
        async fn put<W: AsyncWrite + Unpin>(w: &mut W, mut line: Vec<u8>) -> bool {
            line.push(b'\n');
            w.write_all(&line).await.is_ok() && w.flush().await.is_ok()
        }
        loop {
            tokio::select! {
                biased;
                m = rx.recv() => match m {
                    Some(line) => if !put(&mut w, line).await { break },
                    None => break,
                },
                _ = c2.notified() => {
                    while let Ok(line) = rx.try_recv() {
                        if !put(&mut w, line).await { break }
                    }
                    break;
                }
            }
        }
        let _ = w.shutdown().await;
    });
    (tx, h, close)
}

/// Node.js resolves every path component unless told not to, and an
/// AppContainer may not read the attributes of C:\ (see README, limitations).
fn node_flags(program: &str, args: &mut Vec<String>) {
    let exe = std::path::Path::new(program).file_name().map(|f| f.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if exe == "node.exe" || exe == "node" {
        for f in ["--preserve-symlinks-main", "--preserve-symlinks"] {
            if !args.iter().any(|a| a == f) {
                args.insert(0, f.to_string());
            }
        }
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    std::process::exit(run().await);
}

async fn run() -> i32 {
    let mut it = std::env::args().skip(1);
    let (mut server, mut client_pipe) = (None, None);
    let mut rest: Vec<String> = vec![];
    while let Some(a) = it.next() {
        match a.as_str() {
            "--server" => server = it.next(),
            "--client-pipe" => client_pipe = it.next(),
            "--" => {
                rest = it.by_ref().collect();
                break;
            }
            "-h" | "--help" => usage(),
            _ => usage(),
        }
    }
    let Some(server) = server.filter(|s| !s.is_empty()) else { usage() };
    if rest.is_empty() {
        usage();
    }
    let program = rest.remove(0);
    let mut args = rest;
    node_flags(&program, &mut args);
    let cfg = Cfg {
        server: server.clone(),
        gateway_pipe: std::env::var("WARDEN_GATEWAY_PIPE").ok().filter(|s| !s.is_empty()),
        token: std::env::var("WARDEN_MCP_TOKEN").ok().or_else(|| std::env::var("ANTHROPIC_API_KEY").ok()).filter(|s| !s.is_empty()),
    };
    if cfg.gateway_pipe.is_none() || cfg.token.is_none() {
        log(&cfg, "not started by AgentWarden (WARDEN_GATEWAY_PIPE or the sandbox token is missing): every tool call will be refused");
    }

    // The agent's side: stdin/stdout, or a named pipe the agent created.
    type BoxRead = Box<dyn AsyncRead + Unpin + Send>;
    type BoxWrite = Box<dyn AsyncWrite + Unpin + Send>;
    let (client_r, client_w): (BoxRead, BoxWrite) = match client_pipe {
        #[cfg(windows)]
        Some(p) => match connect(&p).await {
            Ok(c) => {
                let (r, w) = tokio::io::split(c);
                (Box::new(r), Box::new(w))
            }
            Err(e) => {
                log(&cfg, &format!("cannot connect to the agent's pipe {p}: {e}"));
                return 1;
            }
        },
        #[cfg(not(windows))]
        Some(_) => {
            log(&cfg, "--client-pipe is only supported on Windows");
            return 2;
        }
        None => (Box::new(tokio::io::stdin()), Box::new(tokio::io::stdout())),
    };

    // The real server.
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).env_remove("WARDEN_MCP_TOKEN").kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = if e.kind() == std::io::ErrorKind::PermissionDenied {
                // Seen with Node.js installed in Program Files: its files have no entry for
                // app sandboxes and belong to the system, so AgentWarden cannot add one.
                format!("Windows does not let programs inside the sandbox start {program}: the file does not allow app sandboxes to run it, and AgentWarden cannot change that because it belongs to the system. Use a copy of the program in a folder you own (for example a portable Node.js in your user folder) as the server's command")
            } else {
                format!("could not start the MCP server {program}: {e}")
            };
            log(&cfg, &msg);
            report(&cfg, "server", json!({ "server": server, "event": "error", "message": msg })).await;
            return 1;
        }
    };
    report(&cfg, "server", json!({ "server": server, "event": "start", "pid": child.id() })).await;
    let child_in = child.stdin.take().expect("piped stdin");
    let child_out = child.stdout.take().expect("piped stdout");
    let (to_server, _server_writer, close_server) = spawn_writer(child_in);
    let (to_client, client_writer, close_client) = spawn_writer(client_w);
    let relay = Arc::new(Relay { cfg, outstanding: Mutex::new(HashMap::new()), to_server, to_client, checks: Semaphore::new(MAX_CONCURRENT_CHECKS) });

    let r1 = relay.clone();
    let mut from_client = tokio::spawn(async move {
        let mut lr = LineReader::new(client_r);
        while let Ok(Some(line)) = lr.next().await {
            r1.from_client(line).await;
        }
    });
    let r2 = relay.clone();
    let mut from_server = tokio::spawn(async move {
        let mut lr = LineReader::new(child_out);
        while let Ok(Some(line)) = lr.next().await {
            r2.from_server(line).await;
        }
    });

    let code = tokio::select! {
        _ = &mut from_server => {
            // The server closed its output (it stopped or crashed).
            let status = match tokio::time::timeout(CHILD_EXIT_GRACE, child.wait()).await {
                Ok(Ok(s)) => s.code(),
                _ => {
                    let _ = child.kill().await;
                    None
                }
            };
            let code = status.unwrap_or(1);
            relay.fail_outstanding(&format!("the MCP server \"{}\" stopped (exit code {code})", relay.cfg.server)).await;
            from_client.abort();
            code
        }
        _ = &mut from_client => {
            // The agent closed the connection: close the server's input, let it finish, then stop it.
            close_server.notify_one();
            let status = match tokio::time::timeout(CHILD_EXIT_GRACE, child.wait()).await {
                Ok(Ok(s)) => s.code(),
                _ => {
                    let _ = child.kill().await;
                    None
                }
            };
            from_server.abort();
            status.unwrap_or(1)
        }
    };
    report(&relay.cfg, "server", json!({ "server": relay.cfg.server, "event": "exit", "code": code })).await;
    // Let answers still being cleaned and queued messages reach the agent, then exit.
    drop(relay);
    tokio::time::sleep(Duration::from_millis(200)).await;
    close_client.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(2), client_writer).await;
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_answers() {
        let (s, b) = parse_http(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}").unwrap();
        assert_eq!((s, b.as_slice()), (200, b"{}".as_slice()));
        let (s, b) = parse_http(b"HTTP/1.1 400 Bad Request\r\ntransfer-encoding: chunked\r\n\r\n3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n").unwrap();
        assert_eq!((s, String::from_utf8(b).unwrap().as_str()), (400, "{\"a\":1}"));
        assert!(parse_http(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n{}").is_err());
        assert!(parse_http(b"garbage").is_err());
    }

    #[test]
    fn finds_ids_in_fragments() {
        assert_eq!(find_id(br#"{"jsonrpc":"2.0","id":17,"result":{"#), Some(json!(17)));
        assert_eq!(find_id(br#"...xxx"},"jsonrpc":"2.0","id": "abc-1"}"#), Some(json!("abc-1")));
        assert_eq!(find_id(br#"{"content":"no id here"}"#), None);
    }

    #[test]
    fn fit_shrinks_to_size() {
        let mut v = json!({ "content": [{ "type": "text", "text": "é".repeat(100_000) }, { "type": "text", "text": "x".repeat(50_000) }] });
        assert!(fit(&mut v, 20_000));
        assert!(encode(&v).len() <= 20_000);
        let mut small = json!({ "a": "b" });
        assert!(!fit(&mut small, 100));
    }

    #[test]
    fn node_gets_symlink_flags_once() {
        let mut a = vec!["server.js".to_string()];
        node_flags(r"C:\Program Files\nodejs\node.exe", &mut a);
        assert_eq!(a, ["--preserve-symlinks", "--preserve-symlinks-main", "server.js"]);
        node_flags(r"C:\Program Files\nodejs\node.exe", &mut a);
        assert_eq!(a.len(), 3);
        let mut b = vec!["x".to_string()];
        node_flags(r"C:\Python\python.exe", &mut b);
        assert_eq!(b, ["x"]);
    }

    #[tokio::test]
    async fn line_reader_handles_partial_long_and_crlf() {
        let data = b"{\"a\":1}\r\n\n  \n{\"b\":2}\n{\"c\":3}".to_vec();
        let mut lr = LineReader::new(&data[..]);
        let mut got = vec![];
        while let Some(Line::Msg(m)) = lr.next().await.unwrap() {
            got.push(String::from_utf8(m).unwrap());
        }
        assert_eq!(got, ["{\"a\":1}", "{\"b\":2}", "{\"c\":3}"]);

        let mut big = b"{\"id\":5,\"x\":\"".to_vec();
        big.extend(std::iter::repeat_n(b'y', MAX_LINE + 10));
        big.extend_from_slice(b"\"}\n{\"next\":true}\n");
        let mut lr = LineReader::new(&big[..]);
        match lr.next().await.unwrap() {
            Some(Line::TooLong { bytes, head, .. }) => {
                assert!(bytes > MAX_LINE);
                assert_eq!(find_id(&head), Some(json!(5)));
            }
            _ => panic!("expected an oversized line"),
        }
        match lr.next().await.unwrap() {
            Some(Line::Msg(m)) => assert_eq!(m, b"{\"next\":true}"),
            _ => panic!("expected the next message"),
        }
    }
}
