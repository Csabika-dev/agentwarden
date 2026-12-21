//! warden-mcp: the two small ends of AgentWarden's MCP guard. The checks
//! themselves (rules, approvals, cleaning answers, scanning tool lists) run in
//! wardend, outside every sandbox; see wardend's `mcp/host.rs`.
//!
//! ```text
//! warden-mcp connect --server <name> --pipe <\\.\pipe\...>
//! ```
//! Runs inside the AGENT's sandbox in place of an MCP server (it is what the
//! agent's MCP configuration starts). It only passes the agent's stdio to the
//! server's pipe in AgentWarden and back. It holds no secrets and knows nothing
//! about the real server. If AgentWarden cannot be reached, every request is
//! answered with an error (nothing is started, nothing is passed on).
//!
//! ```text
//! warden-mcp host --server <name> --pipe <\\.\pipe\...> --proxy-pipe <\\.\pipe\...>
//! ```
//! Started by AgentWarden inside the SERVER's own sandbox (its own AppContainer
//! identity and job). It reads the server's start parameters (program,
//! arguments, environment values) from the pipe, starts the real server with
//! them, sends its network traffic to the sandbox's proxy through a local port
//! that needs a per-run password, and relays the server's stdio over the pipe.
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Time the server gets to finish after its input was closed.
const CHILD_EXIT_GRACE: Duration = Duration::from_secs(5);
/// Largest start message.
const MAX_HELLO: usize = 1024 * 1024;
/// Largest request line read while AgentWarden cannot be reached.
const MAX_REFUSE_LINE: usize = 1024 * 1024;

fn usage() -> ! {
    eprintln!("usage: warden-mcp connect --server <name> --pipe <pipe>\n       warden-mcp host --server <name> --pipe <pipe> --proxy-pipe <pipe>");
    std::process::exit(2);
}

fn log(server: &str, msg: &str) {
    eprintln!("[AgentWarden MCP: {server}] {msg}");
}

#[cfg(windows)]
async fn open_pipe(pipe: &str) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    loop {
        match ClientOptions::new().open(pipe) {
            Ok(c) => return Ok(c),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 200 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

// ---------------------------------------------------------------- connect (agent side)

fn rpc_error(id: &Value, msg: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32603, "message": msg } })
}

/// The answer to one request while AgentWarden cannot be reached (None for
/// notifications and answers, which need none). Tool calls get a tool error,
/// so the AI sees why.
fn refusal(m: &Value, reason: &str) -> Option<Value> {
    let id = m.get("id").filter(|i| !i.is_null())?;
    let method = m.get("method").and_then(Value::as_str)?;
    Some(if method.eq_ignore_ascii_case("tools/call") {
        json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [{ "type": "text", "text": format!("Blocked by AgentWarden: {reason}") }], "isError": true } })
    } else {
        rpc_error(id, &format!("AgentWarden: {reason}"))
    })
}

/// Answers every request on `r` with an error until it closes.
async fn refuse_all<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W, reason: &str) {
    let mut buf: Vec<u8> = vec![];
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        while let Some(p) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=p).collect();
            let Ok(v) = serde_json::from_slice::<Value>(&line) else { continue };
            let items = match v {
                Value::Array(a) => a,
                v => vec![v],
            };
            for m in items {
                if let Some(out) = refusal(&m, reason) {
                    let mut l = serde_json::to_vec(&out).unwrap_or_default();
                    l.push(b'\n');
                    if w.write_all(&l).await.is_err() || w.flush().await.is_err() {
                        return;
                    }
                }
            }
        }
        if buf.len() > MAX_REFUSE_LINE {
            buf.clear();
        }
        match r.read(&mut chunk).await {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
}

/// Copies the agent's stdio to the pipe and back until either side closes.
async fn splice<PR, PW>(mut pr: PR, mut pw: PW) -> i32
where
    PR: AsyncRead + Unpin + Send + 'static,
    PW: AsyncWrite + Unpin + Send + 'static,
{
    let mut up = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let _ = tokio::io::copy(&mut stdin, &mut pw).await;
        let _ = pw.flush().await;
        pw
    });
    let mut down = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        let _ = tokio::io::copy(&mut pr, &mut stdout).await;
        let _ = stdout.flush().await;
    });
    tokio::select! {
        _ = &mut down => { up.abort(); 0 }
        pw = &mut up => {
            // The agent closed its side. A pipe cannot be half-closed: give answers
            // still on their way a moment, then end (which closes the pipe).
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut down).await;
            drop(pw);
            0
        }
    }
}

#[cfg(windows)]
async fn connect_main(server: &str, pipe: &str) -> i32 {
    match open_pipe(pipe).await {
        Ok(p) => {
            let (r, w) = tokio::io::split(p);
            splice(r, w).await
        }
        Err(e) => {
            let reason = format!("AgentWarden could not be reached for the MCP server \"{server}\" ({e}), so nothing was passed on. Is the sandbox still running?");
            log(server, &reason);
            refuse_all(tokio::io::stdin(), tokio::io::stdout(), &reason).await;
            1
        }
    }
}

#[cfg(not(windows))]
async fn connect_main(server: &str, _pipe: &str) -> i32 {
    let reason = "AgentWarden's MCP guard only works on Windows in this build";
    log(server, reason);
    refuse_all(tokio::io::stdin(), tokio::io::stdout(), reason).await;
    1
}

// ---------------------------------------------------------------- host (server side)

/// Node.js resolves every path component unless told not to, and an
/// AppContainer may not read the attributes of C:\ (see README, limitations).
fn node_flags(program: &str, args: &mut Vec<String>) {
    // The last part after either separator, so a Windows path reads the same everywhere.
    let exe = program.rsplit(['\\', '/']).next().unwrap_or_default().to_ascii_lowercase();
    if exe == "node.exe" || exe == "node" {
        for f in ["--preserve-symlinks-main", "--preserve-symlinks"] {
            if !args.iter().any(|a| a == f) {
                args.insert(0, f.to_string());
            }
        }
    }
}

/// The server's start parameters, sent by AgentWarden as the pipe's first line.
#[derive(Debug, PartialEq)]
struct Hello {
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    cwd: Option<String>,
}

fn parse_hello(line: &[u8]) -> Result<Hello, String> {
    let v: Value = serde_json::from_slice(line).map_err(|e| format!("start message is not valid JSON: {e}"))?;
    let program = v.get("program").and_then(Value::as_str).filter(|p| !p.is_empty()).ok_or("start message without a program")?.to_string();
    let args = v.get("args").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let env = v.get("env").and_then(Value::as_object).map(|m| m.iter().filter_map(|(k, x)| x.as_str().map(|s| (k.clone(), s.to_string()))).collect()).unwrap_or_default();
    let cwd = v.get("cwd").and_then(Value::as_str).map(str::to_string);
    Ok(Hello { program, args, env, cwd })
}

/// Reads the first line; returns it and whatever came after it.
async fn read_hello<R: AsyncRead + Unpin>(r: &mut R) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut buf = vec![];
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        if let Some(p) = buf.iter().position(|b| *b == b'\n') {
            let rest = buf.split_off(p + 1);
            buf.pop();
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HELLO {
            return Err("start message too large".into());
        }
        match tokio::time::timeout(Duration::from_secs(30), r.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return Err("no start message from AgentWarden".into()),
        }
    }
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    if getrandom::fill(&mut b).is_err() {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        b = format!("{t:032x}{}", std::process::id()).into_bytes();
        b.truncate(n);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether a request head carries `Proxy-Authorization: Basic base64(warden:<secret>)`.
fn head_has_credential(head: &[u8], secret: &str) -> bool {
    let want = base64(format!("warden:{secret}").as_bytes());
    String::from_utf8_lossy(head).split("\r\n").skip(1).any(|line| {
        let Some((k, v)) = line.split_once(':') else { return false };
        if !k.trim().eq_ignore_ascii_case("proxy-authorization") {
            return false;
        }
        match v.trim().split_once(' ') {
            Some((scheme, cred)) => scheme.eq_ignore_ascii_case("basic") && ct_eq(cred.trim().as_bytes(), want.as_bytes()),
            None => false,
        }
    })
}

/// Forwards one local proxy connection of the server to the sandbox's proxy
/// (over the server's own pipe). The first request must carry this run's password.
#[cfg(windows)]
async fn forward(mut tcp: tokio::net::TcpStream, pipe: String, secret: String) {
    let mut first = Vec::new();
    let mut buf = [0u8; 4096];
    let ok = loop {
        if first.windows(4).any(|w| w == b"\r\n\r\n") {
            break true;
        }
        if first.len() > 64 * 1024 {
            break false;
        }
        match tokio::time::timeout(Duration::from_secs(30), tcp.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => first.extend_from_slice(&buf[..n]),
            _ => return,
        }
    };
    if !ok || !head_has_credential(&first, &secret) {
        let _ = tcp.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"agentwarden\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        return;
    }
    let mut p = match open_pipe(&pipe).await {
        Ok(p) => p,
        Err(_) => {
            let _ = tcp.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: 34\r\n\r\nAgentWarden could not be reached.\n").await;
            return;
        }
    };
    if p.write_all(&first).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut p).await;
}

/// A local proxy port for the server: (port, password).
#[cfg(windows)]
fn start_proxy(pipe: &str) -> Result<(u16, String), String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.set_nonblocking(true).map(|_| l)).map_err(|e| format!("could not open a local port for the server's network traffic: {e}"))?;
    let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
    let l = tokio::net::TcpListener::from_std(l).map_err(|e| e.to_string())?;
    let secret = random_hex(16);
    let (pipe, s2) = (pipe.to_string(), secret.clone());
    tokio::spawn(async move {
        loop {
            match l.accept().await {
                Ok((s, _)) => {
                    let _ = s.set_nodelay(true);
                    tokio::spawn(forward(s, pipe.clone(), s2.clone()));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    });
    Ok((port, secret))
}

fn start_error(program: &str, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        // Seen with programs in Program Files: their files have no entry for app
        // sandboxes and belong to the system, so AgentWarden cannot add one.
        format!("Windows does not let the server's sandbox start {program}: the file does not allow app sandboxes to run it, and AgentWarden cannot change that because it belongs to the system. Use a copy of the program in a folder you own (for example a portable Node.js or Python in your user folder) as the server's command")
    } else {
        format!("could not start {program}: {e}")
    }
}

#[cfg(windows)]
async fn host_main(server: &str, pipe: &str, proxy_pipe: &str) -> i32 {
    let p = match open_pipe(pipe).await {
        Ok(p) => p,
        Err(e) => {
            log(server, &format!("cannot reach AgentWarden ({e})"));
            return 1;
        }
    };
    let (mut pr, mut pw) = tokio::io::split(p);
    async fn answer<W: AsyncWrite + Unpin>(w: &mut W, v: Value) {
        let mut l = serde_json::to_vec(&v).unwrap_or_default();
        l.push(b'\n');
        let _ = w.write_all(&l).await;
        let _ = w.flush().await;
    }
    let (line, rest) = match read_hello(&mut pr).await {
        Ok(x) => x,
        Err(e) => {
            log(server, &e);
            return 1;
        }
    };
    let hello = match parse_hello(&line) {
        Ok(h) => h,
        Err(e) => {
            answer(&mut pw, json!({ "error": e })).await;
            return 1;
        }
    };
    drop(line);
    let (port, secret) = match start_proxy(proxy_pipe) {
        Ok(x) => x,
        Err(e) => {
            answer(&mut pw, json!({ "error": e })).await;
            return 1;
        }
    };
    let mut args = hello.args.clone();
    node_flags(&hello.program, &mut args);
    let mut cmd = tokio::process::Command::new(&hello.program);
    cmd.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).kill_on_drop(true);
    if let Some(d) = &hello.cwd {
        cmd.current_dir(d);
    }
    for (k, v) in &hello.env {
        cmd.env(k, v);
    }
    // Set last: the sandbox's proxy is the server's only way out.
    let proxy = format!("http://warden:{secret}@127.0.0.1:{port}");
    cmd.env("HTTPS_PROXY", &proxy).env("HTTP_PROXY", &proxy).env("https_proxy", &proxy).env("http_proxy", &proxy).env("NO_PROXY", "127.0.0.1,localhost,::1").env("NODE_USE_ENV_PROXY", "1");
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = start_error(&hello.program, &e);
            log(server, &msg);
            answer(&mut pw, json!({ "error": msg, "denied": e.kind() == std::io::ErrorKind::PermissionDenied })).await;
            return 1;
        }
    };
    drop(hello);
    answer(&mut pw, json!({ "ok": true, "pid": child.id() })).await;
    let mut child_in = child.stdin.take().expect("piped stdin");
    let mut child_out = child.stdout.take().expect("piped stdout");
    let mut to_child = tokio::spawn(async move {
        if !rest.is_empty() && child_in.write_all(&rest).await.is_err() {
            return;
        }
        let _ = tokio::io::copy(&mut pr, &mut child_in).await;
        // Dropping child_in closes the server's input.
    });
    let mut from_child = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut child_out, &mut pw).await;
        let _ = pw.flush().await;
    });
    let output_done = tokio::select! {
        _ = &mut from_child => { to_child.abort(); true }
        _ = &mut to_child => false,
    };
    let code = match tokio::time::timeout(CHILD_EXIT_GRACE, child.wait()).await {
        Ok(Ok(s)) => s.code().unwrap_or(1),
        _ => {
            let _ = child.kill().await;
            1
        }
    };
    if !output_done {
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut from_child).await;
    }
    code
}

#[cfg(not(windows))]
async fn host_main(server: &str, _pipe: &str, _proxy_pipe: &str) -> i32 {
    log(server, "only supported on Windows");
    2
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    std::process::exit(run().await);
}

async fn run() -> i32 {
    let mut it = std::env::args().skip(1);
    let Some(mode) = it.next() else { usage() };
    let (mut server, mut pipe, mut proxy_pipe) = (None, None, None);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--server" => server = it.next(),
            "--pipe" => pipe = it.next(),
            "--proxy-pipe" => proxy_pipe = it.next(),
            _ => usage(),
        }
    }
    let server = server.filter(|s| !s.is_empty()).unwrap_or_else(|| "?".into());
    let Some(pipe) = pipe.filter(|p| p.starts_with(r"\\.\pipe\")) else { usage() };
    match mode.as_str() {
        "connect" => connect_main(&server, &pipe).await,
        "host" => {
            let Some(pp) = proxy_pipe.filter(|p| p.starts_with(r"\\.\pipe\")) else { usage() };
            host_main(&server, &pipe, &pp).await
        }
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn hello_is_parsed() {
        let h = parse_hello(br#"{"program":"C:\\n\\node.exe","args":["s.js"],"env":{"TOKEN":"x"},"cwd":"C:\\w"}"#).unwrap();
        assert_eq!(h, Hello { program: r"C:\n\node.exe".into(), args: vec!["s.js".into()], env: vec![("TOKEN".into(), "x".into())], cwd: Some(r"C:\w".into()) });
        assert!(parse_hello(b"{}").is_err());
        assert!(parse_hello(b"nope").is_err());
    }

    #[tokio::test]
    async fn hello_leaves_what_follows() {
        let data = b"{\"program\":\"x\"}\n{\"jsonrpc\":\"2.0\"".to_vec();
        let (line, rest) = read_hello(&mut &data[..]).await.unwrap();
        assert_eq!(line, b"{\"program\":\"x\"}");
        assert_eq!(rest, b"{\"jsonrpc\":\"2.0\"");
    }

    #[test]
    fn refusals_answer_requests_only() {
        let call = refusal(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "x" } }), "down").unwrap();
        assert_eq!(call["result"]["isError"], true);
        assert!(call["result"]["content"][0]["text"].as_str().unwrap().starts_with("Blocked by AgentWarden: down"));
        assert_eq!(refusal(&json!({ "jsonrpc": "2.0", "id": "a", "method": "initialize" }), "down").unwrap()["error"]["code"], -32603);
        assert!(refusal(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }), "down").is_none());
        assert!(refusal(&json!({ "jsonrpc": "2.0", "id": 1, "result": {} }), "down").is_none());
    }

    #[test]
    fn proxy_password_is_checked() {
        let s = "abc123";
        let good = format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n", base64(b"warden:abc123"));
        assert!(head_has_credential(good.as_bytes(), s));
        assert!(!head_has_credential(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n", s));
        let bad = format!("CONNECT x:443 HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n", base64(b"warden:other"));
        assert!(!head_has_credential(bad.as_bytes(), s));
    }
}
