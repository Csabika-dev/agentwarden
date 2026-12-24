//! The sandbox network proxy. It is the ONLY route out of an AppContainer
//! sandbox (via its ACL-protected named pipe; optionally a loopback TCP port).
//! Speaks the HTTP proxy protocol: `CONNECT host:port` (HTTPS, metadata only,
//! no TLS interception) and absolute-URI plain HTTP requests.
//!
//! The loopback TCP listener requires `Proxy-Authorization: Basic
//! base64(warden:<gateway_token>)` (the pipe needs none: its ACL already
//! identifies the sandbox). Loopback, unspecified, link-local, multicast and
//! the host's own addresses are refused whatever the policy says.
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use warden_core::event::{Draft, NetInfo, Severity};
use warden_core::policy::{is_local_ip, is_private_ip, is_suspicious_domain, Decision};

use crate::approvals::{sandbox_live, until_disconnected};
use crate::state::{AppRef, Sandbox};

const MAX_HEAD: usize = 64 * 1024;

struct Target {
    host: String,
    port: u16,
    connect: bool,
    method: String,
    path: String,
}

fn parse_head(head: &str) -> Result<(Target, Vec<String>), String> {
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or("empty request")?.to_string();
    let target = parts.next().ok_or("no request target")?.to_string();
    let headers: Vec<String> = lines.filter(|l| !l.is_empty()).map(String::from).collect();
    if method.eq_ignore_ascii_case("CONNECT") {
        let (h, p) = split_host_port(&target, 443)?;
        return Ok((Target { host: h, port: p, connect: true, method, path: String::new() }, headers));
    }
    if !method.bytes().all(|c| c.is_ascii_alphabetic()) {
        return Err("bad request method".into());
    }
    let rest = target.strip_prefix("http://").ok_or("only absolute http:// URLs or CONNECT are accepted by the proxy")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (h, p) = split_host_port(authority, 80)?;
    Ok((Target { host: h, port: p, connect: false, method, path }, headers))
}

fn split_host_port(s: &str, default: u16) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or("bad IPv6 literal")?;
        let host = rest[..end].to_string();
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("bad IPv6 literal".into());
        }
        let port = rest[end + 1..].strip_prefix(':').map(|p| p.parse().map_err(|_| "bad port")).transpose()?.unwrap_or(default);
        return Ok((host, port));
    }
    let (h, p) = match s.rsplit_once(':') {
        Some((h, p)) => (h.to_ascii_lowercase(), p.parse().map_err(|_| "bad port")?),
        None => (s.to_ascii_lowercase(), default),
    };
    // Only plain host names / IPv4 literals: rejects userinfo (`a.com@b.com`),
    // unbracketed IPv6, query/fragment in the authority and other tricks that
    // make the policy check and the real destination disagree.
    let h = h.trim_end_matches('.').to_string();
    if h.is_empty() || h.len() > 253 || !h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_') {
        return Err("bad host name".into());
    }
    Ok((h, p))
}

fn header_value<'a>(headers: &'a [String], name: &str) -> Option<&'a str> {
    headers.iter().find_map(|h| h.split_once(':').filter(|(n, _)| n.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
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

/// C2: `Proxy-Authorization: Basic base64(warden:<gateway_token>)`.
fn proxy_auth_ok(headers: &[String], token: &str) -> bool {
    let Some(v) = header_value(headers, "proxy-authorization") else { return false };
    let Some((scheme, cred)) = v.split_once(' ') else { return false };
    if !scheme.eq_ignore_ascii_case("basic") || token.is_empty() {
        return false;
    }
    ct_eq(cred.trim().as_bytes(), base64(format!("warden:{token}").as_bytes()).as_bytes())
}

/// Builds the request head sent upstream for a plain-HTTP proxy request.
/// The Host header always comes from the URL that the policy checked (a
/// client-supplied Host is dropped, so it cannot route the request to another
/// virtual host behind a shared front end). Returns the head and the request
/// body length (None = chunked, read until the upstream closes).
fn build_http_head(t: &Target, headers: &[String]) -> Result<(String, Option<u64>), String> {
    let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() };
    let host = if t.port == 80 { host } else { format!("{host}:{}", t.port) };
    let mut out = format!("{} {} HTTP/1.1\r\nHost: {host}\r\n", t.method, t.path);
    let (mut cl, mut te): (Option<u64>, Option<String>) = (None, None);
    for h in headers {
        if h.starts_with([' ', '\t']) {
            return Err("folded (multi-line) headers are not accepted".into());
        }
        if h.contains(['\r', '\n', '\0']) {
            return Err("bare CR, LF or NUL in a header line".into());
        }
        let (name, value) = h.split_once(':').ok_or("malformed header line")?;
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_graphic()) {
            return Err("malformed header name".into());
        }
        let lname = name.to_ascii_lowercase();
        match lname.as_str() {
            "host" | "connection" | "keep-alive" | "te" | "trailer" | "upgrade" => continue,
            "content-length" => {
                let n: u64 = value.trim().parse().map_err(|_| "bad Content-Length")?;
                if cl.is_some_and(|c| c != n) {
                    return Err("conflicting Content-Length headers".into());
                }
                cl = Some(n);
            }
            "transfer-encoding" => {
                if te.is_some() {
                    return Err("repeated Transfer-Encoding header".into());
                }
                te = Some(value.trim().to_ascii_lowercase());
            }
            _ if lname.starts_with("proxy-") => continue,
            _ => {}
        }
        out.push_str(h);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    let body = match (cl, te.as_deref()) {
        (Some(_), Some(_)) => return Err("both Content-Length and Transfer-Encoding".into()),
        (_, Some("chunked")) => None,
        (_, Some(_)) => return Err("unsupported Transfer-Encoding".into()),
        (Some(n), None) => Some(n),
        (None, None) => Some(0),
    };
    Ok((out, body))
}

/// Counts bytes successfully written through it; the counter lives outside
/// the copy future, so totals survive I/O errors and cancellation.
struct Counted<'a, S> {
    inner: S,
    n: &'a AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<'_, S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let r = Pin::new(&mut me.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            me.n.fetch_add(*n as u64, Ordering::Relaxed);
        }
        r
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn respond<S: AsyncWrite + Unpin>(s: &mut S, code: u16, reason: &str, body: &str) {
    respond_with(s, code, reason, "", body).await
}

async fn respond_with<S: AsyncWrite + Unpin>(s: &mut S, code: u16, reason: &str, extra: &str, body: &str) {
    let msg = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nX-AgentWarden: blocked\r\n{extra}\r\n{body}", body.len());
    let _ = s.write_all(msg.as_bytes()).await;
    let _ = s.shutdown().await;
}

/// Rate limit for the "bad proxy credential" event on the loopback TCP port:
/// any local process can hit that port, so it must not be able to flood the
/// audit log. At most one event per sandbox per window, with a count of the
/// refusals that were not recorded individually.
const AUTH_ALERT_EVERY: Duration = Duration::from_secs(10);

fn auth_alerts() -> &'static Mutex<HashMap<String, (Instant, u64)>> {
    static S: OnceLock<Mutex<HashMap<String, (Instant, u64)>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Returns Some(refusals not recorded since the last event) when an event is
/// due for this sandbox, None when this refusal should only be counted.
fn auth_alert_due(sandbox_id: &str) -> Option<u64> {
    let mut g = auth_alerts().lock().unwrap();
    match g.get_mut(sandbox_id) {
        Some((t, n)) if t.elapsed() < AUTH_ALERT_EVERY => {
            *n += 1;
            None
        }
        Some((t, n)) => {
            let missed = *n;
            *t = Instant::now();
            *n = 0;
            Some(missed)
        }
        None => {
            g.insert(sandbox_id.to_string(), (Instant::now(), 0));
            Some(0)
        }
    }
}

/// Records a refused connection. They cost a program nothing, so it can cause thousands in a
/// second: they are summed up like refused requests to the AI. Risky addresses are summed up
/// apart, so that no crowd of others hides one. So is what was refused only because the person cut
/// the agent off or did not answer: nobody holds that against it (see `network_probing` in the
/// analyzer), and one entry must not mix the two.
fn record_refused(app: &AppRef, sandbox: &str, entry: Draft) {
    const CUT_OFF: &[&str] = &["sandbox network", "lockdown is on", "no answer within", "nobody answered", "the agent", "the sandbox was deleted"];
    let reason = entry.details["reason"].as_str().unwrap_or_default();
    let kind = if CUT_OFF.iter().any(|r| reason.starts_with(r)) {
        "network.blocked, cut off"
    } else if entry.severity >= Severity::High {
        "network.blocked, risky"
    } else {
        "network.blocked"
    };
    crate::gateway::record_few(app, sandbox, kind, crate::gateway::ONE_BY_ONE, entry);
}

/// True if `ip` is one of this computer's own addresses: the route to it
/// picks that same address as the source. Uses an unconnected-then-connected
/// UDP socket, which sends nothing, so (unlike a TCP probe) the answer does
/// not depend on, or reveal, which ports are open.
async fn is_own_address(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    let bind: SocketAddr = if ip.is_ipv4() { (std::net::Ipv4Addr::UNSPECIFIED, 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    let Ok(s) = tokio::net::UdpSocket::bind(bind).await else { return false };
    if s.connect(SocketAddr::new(ip, 9)).await.is_err() {
        return false;
    }
    s.local_addr().map(|l| l.ip() == ip).unwrap_or(false)
}

enum RespBody {
    Len(u64),
    Chunked,
    UntilClose,
}

/// Reads one CRLF-terminated line (at most `limit` bytes) from `r`.
async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    (&mut *r).take(limit as u64).read_until(b'\n', &mut line).await?;
    if line.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upstream closed the connection"));
    }
    if !line.ends_with(b"\n") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "upstream response line too long or truncated"));
    }
    Ok(line)
}

/// Relays exactly one HTTP response from `up` to `client`, rewriting only the
/// connection-management headers. Returns whether the client connection can
/// carry another request afterwards (the response had explicit framing and
/// `keep_req` was set); otherwise it says `Connection: close` and the caller
/// closes the client connection once the response is done.
async fn relay_response<R, W>(up: R, client: &mut W, head_request: bool, keep_req: bool) -> io::Result<bool>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let mut r = BufReader::new(up);
    loop {
        let status_line = read_line(&mut r, 8192).await?;
        let sl = String::from_utf8_lossy(&status_line).trim_end().to_string();
        let mut parts = sl.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(bad("upstream did not answer with HTTP/1.x"));
        }
        let status: u16 = parts.next().and_then(|c| c.parse().ok()).ok_or_else(|| bad("bad upstream status line"))?;
        let mut headers: Vec<String> = vec![];
        let mut total = status_line.len();
        loop {
            let l = read_line(&mut r, MAX_HEAD).await?;
            total += l.len();
            if total > MAX_HEAD {
                return Err(bad("upstream response head too large"));
            }
            let l = String::from_utf8_lossy(&l).trim_end_matches(['\r', '\n']).to_string();
            if l.is_empty() {
                break;
            }
            headers.push(l);
        }
        let interim = (100..200).contains(&status) && status != 101;
        let (mut cl, mut te, mut cl_conflict): (Option<u64>, Option<String>, bool) = (None, None, false);
        for h in &headers {
            if let Some((n, v)) = h.split_once(':') {
                if n.trim().eq_ignore_ascii_case("content-length") {
                    match v.trim().parse::<u64>() {
                        Ok(x) if cl.is_none_or(|c| c == x) => cl = Some(x),
                        _ => cl_conflict = true,
                    }
                } else if n.trim().eq_ignore_ascii_case("transfer-encoding") {
                    te = Some(match te {
                        Some(prev) => format!("{prev}, {}", v.trim()),
                        None => v.trim().to_string(),
                    }
                    .to_ascii_lowercase());
                }
            }
        }
        let body = if interim || head_request || status == 204 || status == 304 {
            RespBody::Len(0)
        } else if let Some(te) = &te {
            if te.rsplit(',').next().map(str::trim) == Some("chunked") { RespBody::Chunked } else { RespBody::UntilClose }
        } else if cl_conflict {
            RespBody::UntilClose
        } else if let Some(n) = cl {
            RespBody::Len(n)
        } else {
            RespBody::UntilClose
        };
        // Ambiguous framing (TE and CL, bad CL, 101) is relayed as is and the
        // connection closed afterwards, so it can never desynchronise.
        let keep = keep_req && !interim && status != 101 && !(te.is_some() && cl.is_some()) && !cl_conflict && !matches!(body, RespBody::UntilClose);
        let mut out = format!("{sl}\r\n");
        for h in &headers {
            let name = h.split_once(':').map(|(n, _)| n.trim().to_ascii_lowercase()).unwrap_or_default();
            if !interim && matches!(name.as_str(), "connection" | "keep-alive" | "proxy-connection") {
                continue;
            }
            out.push_str(h);
            out.push_str("\r\n");
        }
        if !interim {
            out.push_str(if keep { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
        }
        out.push_str("\r\n");
        client.write_all(out.as_bytes()).await?;
        if interim {
            continue;
        }
        match body {
            RespBody::Len(n) => {
                let got = tokio::io::copy(&mut (&mut r).take(n), client).await?;
                if got != n {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upstream closed before the end of the response body"));
                }
            }
            RespBody::Chunked => loop {
                let line = read_line(&mut r, 4096).await?;
                client.write_all(&line).await?;
                let s = String::from_utf8_lossy(&line);
                let size = s.trim_end().split(';').next().unwrap_or("").trim();
                let size = u64::from_str_radix(size, 16).map_err(|_| bad("bad chunk size from upstream"))?;
                if size == 0 {
                    let mut total = 0;
                    loop {
                        let t = read_line(&mut r, MAX_HEAD).await?;
                        total += t.len();
                        if total > MAX_HEAD {
                            return Err(bad("upstream trailers too large"));
                        }
                        client.write_all(&t).await?;
                        if t == b"\r\n" || t == b"\n" {
                            break;
                        }
                    }
                    break;
                }
                let want = size.checked_add(2).ok_or_else(|| bad("bad chunk size from upstream"))?;
                let got = tokio::io::copy(&mut (&mut r).take(want), client).await?;
                if got != want {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "upstream closed inside a chunk"));
                }
            },
            RespBody::UntilClose => {
                tokio::io::copy(&mut r, client).await?;
            }
        }
        client.flush().await?;
        return Ok(keep);
    }
}

/// `need_auth`: the caller came in over the loopback TCP listener and must
/// present this sandbox's proxy credential (C2).
///
/// Plain-HTTP keep-alive is supported on the client side: every request on
/// the connection is parsed, authorised, policy-checked and logged on its own
/// and gets its own upstream connection (so a follow-up request can never
/// ride on an earlier request's approval or reach another host). A request
/// with a chunked body, or a response without explicit framing, ends the
/// client connection. CONNECT tunnels are opaque and end it too.
pub async fn handle<S>(app: AppRef, sb: Arc<Sandbox>, mut client: S, transport: &'static str, need_auth: bool)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // Subscribe first: any disconnect / revoke / destroy from here on wakes
    // the kill switch, including during approval, DNS and connect.
    let mut kill = sb.connected.subscribe();
    let mut authed = !need_auth;
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    loop {
        // --- read request head (30 s idle limit, also between keep-alive requests)
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if buf.len() > MAX_HEAD {
                respond(&mut client, 431, "Request Header Fields Too Large", "request head too large").await;
                return;
            }
            let mut chunk = [0u8; 4096];
            let n = match tokio::time::timeout(Duration::from_secs(30), client.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => n,
                _ => return,
            };
            buf.extend_from_slice(&chunk[..n]);
        };
        let leftover = buf.split_off(head_end);
        let head = String::from_utf8_lossy(&buf).to_string();
        match one_request(&app, &sb, &mut client, &mut kill, transport, &mut authed, &head, leftover).await {
            Some(rest) => buf = rest,
            None => return,
        }
    }
}

/// Handles one request on the client connection. Returns the bytes already
/// read past this request (the start of the next one) when the connection
/// can carry another request, None when it must close.
#[allow(clippy::too_many_arguments)]
async fn one_request<S>(app: &AppRef, sb: &Arc<Sandbox>, client: &mut S, kill: &mut watch::Receiver<bool>, transport: &'static str, authed: &mut bool, head: &str, leftover: Vec<u8>) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let sid = sb.id.clone();
    let parsed = parse_head(head);
    if !*authed {
        let token = sb.meta.read().unwrap().gateway_token.clone();
        let headers: &[String] = parsed.as_ref().map(|(_, h)| h.as_slice()).unwrap_or(&[]);
        if !proxy_auth_ok(headers, &token) {
            if let Some(missed) = auth_alert_due(&sid) {
                let res = parsed.as_ref().map(|(t, _)| format!("{}:{}", t.host, t.port)).unwrap_or_default();
                app.record(Draft::new("network", "network.blocked", "proxy").sandbox(&sid).resource(res).result("blocked").severity(Severity::Medium).details(json!({
                    "reason": "missing or invalid proxy credential on the loopback proxy port", "transport": transport,
                    "unrecorded_refusals_before": missed, "rate_limit_s": AUTH_ALERT_EVERY.as_secs(),
                })));
            }
            respond_with(client, 407, "Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"AgentWarden\"\r\n", "AgentWarden proxy: credentials required (use the HTTP_PROXY URL this sandbox was given)\n").await;
            return None;
        }
        // The credential authenticates the client connection; later requests
        // on it come from the same peer.
        *authed = true;
    }
    // [decoy] a decoy key in the request head or the start of its body, whatever its shape:
    // refused before it is parsed or recorded (its address could carry the key)
    if crate::decoy::sandbox_saw(app, sb, head.as_bytes(), crate::decoy::Seen::Proxy) || crate::decoy::sandbox_saw(app, sb, &leftover, crate::decoy::Seen::Proxy) {
        respond(client, 403, "Forbidden", "Blocked by AgentWarden\n").await;
        return None;
    }
    let (t, headers) = match parsed {
        Ok(v) => v,
        Err(e) => {
            record_refused(app, &sid, Draft::new("network", "network.blocked", "proxy").sandbox(&sid).result("blocked").severity(Severity::Low).details(json!({ "reason": e, "transport": transport })));
            respond(client, 400, "Bad Request", &format!("AgentWarden proxy: {e}")).await;
            return None;
        }
    };
    let protocol = if t.connect { "https-connect" } else { "http" };
    let net = |ip: Option<String>, out: Option<u64>, inb: Option<u64>| NetInfo { host: t.host.clone(), port: t.port, ip, protocol: protocol.into(), bytes_out: out, bytes_in: inb };
    let suspicious = is_suspicious_domain(&t.host);
    let ip_literal = t.host.parse::<IpAddr>().is_ok();
    let blocked = |reason: &str, ip: Option<String>, sev: Severity| {
        record_refused(
            app,
            &sid,
            Draft::new("network", "network.blocked", "proxy").sandbox(&sid).resource(format!("{}:{}", t.host, t.port)).network(net(ip, None, None)).result("blocked").severity(sev)
                .details(json!({ "reason": reason, "method": t.method, "path": t.path.chars().take(300).collect::<String>(), "suspicious_domain": suspicious, "transport": transport })),
        );
    };

    // Plain HTTP: validate and rebuild the request head before asking anyone.
    let http = if t.connect {
        None
    } else {
        match build_http_head(&t, &headers) {
            Ok(v) => Some(v),
            Err(e) => {
                blocked(&e, None, Severity::Low);
                respond(client, 400, "Bad Request", &format!("AgentWarden proxy: {e}\n")).await;
                return None;
            }
        }
    };

    // [lockdown] the emergency stop: refused before any lookup, question or connection
    if crate::lockdown::holds(sb) {
        blocked("lockdown is on: network access is cut for every sandbox", None, Severity::Low);
        respond(client, 403, "Forbidden", "Blocked by AgentWarden: lockdown is on\n").await;
        return None;
    }

    // --- policy decision
    let mut policy = sb.meta.read().unwrap().network.clone();
    let mut decision = policy.decide(&t.host);
    if decision == Decision::Ask {
        let requested = Draft::new("approval", "approval.requested", "proxy").sandbox(&sid).resource(format!("{}:{}", t.host, t.port)).network(net(None, None, None)).result("pending")
            .severity(if suspicious.is_some() { Severity::Medium } else { Severity::Low })
            .details(json!({ "kind": "network", "suspicious_domain": suspicious, "transport": transport }));
        decision = match crate::approvals::ask(app, &sid, &t.host, t.port, requested).await {
            Ok(()) => {
                // Re-read the policy: a disconnect, revoke or new block rule
                // made while the request waited wins over the approval.
                policy = sb.meta.read().unwrap().network.clone();
                if !sandbox_live(sb) {
                    Decision::Deny("sandbox networking was disconnected while the request waited for approval".into())
                } else {
                    match policy.decide(&t.host) {
                        Decision::Deny(r) => Decision::Deny(r),
                        _ => Decision::Allow("approved by user".into()),
                    }
                }
            }
            Err(r) => Decision::Deny(r),
        };
    }
    let reason = match &decision {
        Decision::Allow(r) => r.clone(),
        Decision::Deny(r) => {
            // Not counted in usage.blocked: that counter is for AI requests
            // refused by the gateway; network refusals are counted from events.
            blocked(r, None, if suspicious.is_some() { Severity::High } else { Severity::Medium });
            respond(client, 403, "Forbidden", &format!("Blocked by AgentWarden network policy: {r}\n")).await;
            return None;
        }
        Decision::Ask => unreachable!(),
    };

    // --- resolve (proxy-side DNS: the sandbox itself has no DNS) and check destination
    let started = Instant::now();
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((t.host.as_str(), t.port))).await {
        Ok(Ok(a)) => a.collect(),
        _ => vec![],
    };
    let ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
    let lookup = Draft::new("dns", "dns.resolve", "proxy").sandbox(&sid).resource(t.host.clone()).result(if addrs.is_empty() { "error" } else { "ok" }).details(json!({ "ips": ips }));
    // One that leads nowhere costs the program as little as a refused connection: summed up, too.
    let led_nowhere = |lookup| crate::gateway::record_few(app, &sid, "lookup", crate::gateway::ONE_BY_ONE, lookup);
    if addrs.is_empty() {
        led_nowhere(lookup);
        respond(client, 502, "Bad Gateway", &format!("AgentWarden proxy: could not resolve {}\n", t.host)).await;
        return None;
    }
    // Always refused (loopback = the daemon API and every local service;
    // unspecified; link-local incl. cloud metadata; multicast/broadcast).
    if let Some(a) = addrs.iter().find(|a| is_local_ip(&a.ip())) {
        led_nowhere(lookup);
        blocked("destination is a loopback, unspecified or link-local address (host services are always off-limits)", Some(a.ip().to_string()), Severity::High);
        respond(client, 403, "Forbidden", "Blocked by AgentWarden: loopback, unspecified and link-local destinations are never allowed\n").await;
        return None;
    }
    if policy.block_private {
        if let Some(a) = addrs.iter().find(|a| is_private_ip(&a.ip())) {
            led_nowhere(lookup);
            blocked("destination resolves to a private/reserved address (local network services are off-limits)", Some(a.ip().to_string()), Severity::High);
            respond(client, 403, "Forbidden", "Blocked by AgentWarden: private, loopback and link-local destinations are not allowed\n").await;
            return None;
        }
    }
    // This computer's own (global) addresses reach host services too. Checked
    // BEFORE connecting, so the answer is the same whether the port is open.
    for a in &addrs {
        if is_own_address(a.ip()).await {
            led_nowhere(lookup);
            blocked("destination is one of this computer's own addresses (host services are always off-limits)", Some(a.ip().to_string()), Severity::High);
            respond(client, 403, "Forbidden", "Blocked by AgentWarden: this computer's own addresses are never allowed\n").await;
            return None;
        }
    }
    app.record(lookup);
    let mut upstream = None;
    for a in &addrs {
        if let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(a)).await {
            // Backstop for a route change between the check and the connect:
            // the source address equals the destination only for own addresses.
            if s.local_addr().map(|l| l.ip() == a.ip()).unwrap_or(true) {
                drop(s);
                blocked("destination is one of this computer's own addresses (host services are always off-limits)", Some(a.ip().to_string()), Severity::High);
                respond(client, 403, "Forbidden", "Blocked by AgentWarden: this computer's own addresses are never allowed\n").await;
                return None;
            }
            upstream = Some((s, *a));
            break;
        }
    }
    let Some((mut up, addr)) = upstream else {
        app.record(Draft::new("network", "network.connect", "proxy").sandbox(&sid).resource(format!("{}:{}", t.host, t.port)).network(net(ips.first().cloned(), None, None)).result("error").details(json!({ "reason": "connect failed" })));
        respond(client, 502, "Bad Gateway", "AgentWarden proxy: upstream connection failed\n").await;
        return None;
    };
    let ip = addr.ip().to_string();

    // Last check before any byte moves: DNS and connect can take seconds.
    if !sandbox_live(sb) {
        drop(up);
        blocked("sandbox networking was disconnected before the connection opened", Some(ip), Severity::Medium);
        respond(client, 403, "Forbidden", "Blocked by AgentWarden: sandbox networking is disconnected\n").await;
        return None;
    }
    let sev = if suspicious.is_some() { Severity::High } else if ip_literal || ![80u16, 443].contains(&t.port) { Severity::Low } else { Severity::Info };
    app.record(
        Draft::new("network", if t.connect { "network.connect" } else { "network.http" }, "proxy").sandbox(&sid).resource(format!("{}:{}", t.host, t.port)).network(net(Some(ip.clone()), None, None)).severity(sev)
            .details(json!({ "policy": reason, "method": t.method, "path": t.path.chars().take(300).collect::<String>(), "suspicious_domain": suspicious, "ip_literal": ip_literal, "transport": transport })),
    );

    // --- start tunnel / forward
    let mut sent_extra = 0u64;
    let mut body_left = u64::MAX;
    let mut rest: Vec<u8> = vec![];
    let keep_req = matches!(&http, Some((_, Some(_))));
    if let Some((out, body)) = &http {
        // Forward only this request's body. Bytes after it are the start of
        // the next request, which goes through all the checks above again.
        let lo = match body {
            Some(n) => &leftover[..leftover.len().min(*n as usize)],
            None => &leftover[..],
        };
        if body.is_some() {
            rest = leftover[lo.len()..].to_vec();
        }
        if up.write_all(out.as_bytes()).await.is_err() || up.write_all(lo).await.is_err() {
            return None;
        }
        sent_extra = (out.len() + lo.len()) as u64;
        if let Some(n) = body {
            body_left = n.saturating_sub(lo.len() as u64);
        }
    } else {
        if client.write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: AgentWarden\r\n\r\n").await.is_err() {
            return None;
        }
        if !leftover.is_empty() && up.write_all(&leftover).await.is_ok() {
            sent_extra = leftover.len() as u64;
        }
    }
    let (out_n, in_n) = (AtomicU64::new(0), AtomicU64::new(0));
    let head_request = t.method.eq_ignore_ascii_case("HEAD");
    let relay = async {
        if http.is_none() {
            let mut c = Counted { inner: &mut *client, n: &in_n };
            let mut u = Counted { inner: &mut up, n: &out_n };
            tokio::io::copy_bidirectional(&mut c, &mut u).await.map(|_| false)
        } else {
            let (mut cr, cw) = tokio::io::split(&mut *client);
            let (ur, uw) = up.split();
            let mut cw = Counted { inner: cw, n: &in_n };
            let mut uw = Counted { inner: uw, n: &out_n };
            let upload = async {
                let r = tokio::io::copy(&mut (&mut cr).take(body_left), &mut uw).await;
                let _ = uw.flush().await;
                r
            };
            let download = relay_response(ur, &mut cw, head_request, keep_req);
            tokio::pin!(upload, download);
            let mut upload_complete = body_left == 0;
            let mut upload_running = body_left != 0;
            loop {
                tokio::select! {
                    r = &mut upload, if upload_running => {
                        upload_running = false;
                        upload_complete = matches!(r, Ok(n) if n == body_left);
                    }
                    r = &mut download => {
                        // Keep the client connection only if this request's
                        // body was fully read: otherwise we do not know where
                        // the next request starts.
                        break r.map(|keep| keep && upload_complete);
                    }
                }
            }
        }
    };
    enum End {
        Done(bool),
        Failed(io::Error),
        Cut,
    }
    let end = tokio::select! {
        r = relay => match r { Ok(keep) => End::Done(keep), Err(e) => End::Failed(e) },
        _ = until_disconnected(sb, kill) => End::Cut,
    };
    let out_b = out_n.load(Ordering::Relaxed) + sent_extra;
    let in_b = in_n.load(Ordering::Relaxed);
    let big = out_b > 1_000_000;
    let (result, cut, error) = match &end {
        End::Done(_) => ("ok", false, None),
        End::Failed(e) => ("error", false, Some(format!("{:?}: {e}", e.kind()))),
        End::Cut => ("blocked", true, None),
    };
    app.record(
        Draft::new("network", "network.close", "proxy").sandbox(&sid).resource(format!("{}:{}", t.host, t.port)).network(net(Some(ip), Some(out_b), Some(in_b)))
            .result(result)
            .severity(if big && suspicious.is_some() { Severity::High } else if big { Severity::Medium } else { Severity::Info })
            .details(json!({ "duration_ms": started.elapsed().as_millis() as u64, "cut_by_disconnect": cut, "large_upload": big, "error": error })),
    );
    match end {
        End::Done(true) => Some(rest),
        _ => {
            let _ = client.shutdown().await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn heads() {
        let (t, _) = parse_head("CONNECT api.github.com:443 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert!(t.connect && t.host == "api.github.com" && t.port == 443);
        let (t, h) = parse_head("GET http://example.com:8080/a?b HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep\r\n\r\n").unwrap();
        assert!(!t.connect && t.port == 8080 && t.path == "/a?b" && h.len() == 2);
        assert!(parse_head("GET /x HTTP/1.1\r\n\r\n").is_err());
        let (t, _) = parse_head("CONNECT [::1]:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(t.host, "::1");
        assert!(parse_head("GET http://pypi.org@evil.com/ HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head("CONNECT ::1:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head("CONNECT [evil.com]:443 HTTP/1.1\r\n\r\n").is_err());
        let (t, _) = parse_head("CONNECT GitHub.com.:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(t.host, "github.com");
    }

    fn http_target(path: &str, port: u16) -> Target {
        Target { host: "pypi.org".into(), port, connect: false, method: "POST".into(), path: path.into() }
    }

    #[test]
    fn host_header_comes_from_url() {
        let h = vec!["Host: attacker-svc.global.ssl.fastly.net".to_string(), "X-A: 1".into(), "Proxy-Authorization: Basic x".into(), "Content-Length: 5".into()];
        let (out, body) = build_http_head(&http_target("/up", 80), &h).unwrap();
        assert!(out.starts_with("POST /up HTTP/1.1\r\nHost: pypi.org\r\n"));
        assert!(!out.to_ascii_lowercase().contains("fastly"));
        assert!(!out.contains("Proxy-Authorization"));
        assert!(out.contains("X-A: 1\r\n") && out.ends_with("Connection: close\r\n\r\n"));
        assert_eq!(body, Some(5));
        let (out, body) = build_http_head(&http_target("/", 8080), &[]).unwrap();
        assert!(out.contains("Host: pypi.org:8080\r\n"));
        assert_eq!(body, Some(0));
    }

    #[test]
    fn smuggling_shapes_rejected() {
        let t = http_target("/", 80);
        assert!(build_http_head(&t, &["Content-Length: 5".into(), "Transfer-Encoding: chunked".into()]).is_err());
        assert!(build_http_head(&t, &["Content-Length: 5".into(), "Content-Length: 6".into()]).is_err());
        assert!(build_http_head(&t, &["Transfer-Encoding: gzip, chunked".into()]).is_err());
        assert!(build_http_head(&t, &["X: a".into(), " Host: evil".into()]).is_err());
        assert!(build_http_head(&t, &["Host : evil".into()]).is_err());
        assert!(build_http_head(&t, &["X: a\nHost: evil".into()]).is_err());
        assert_eq!(build_http_head(&t, &["Transfer-Encoding: chunked".into()]).unwrap().1, None);
    }

    #[test]
    fn proxy_credential() {
        assert_eq!(base64(b"warden:abc"), "d2FyZGVuOmFiYw==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"abc"), "YWJj");
        let tok = "aw-sbx-123";
        let good = format!("Proxy-Authorization: Basic {}", base64(format!("warden:{tok}").as_bytes()));
        assert!(proxy_auth_ok(&[good.clone()], tok));
        assert!(proxy_auth_ok(&[good.replace("Proxy-Authorization", "proxy-authorization").replace("Basic", "basic")], tok));
        assert!(!proxy_auth_ok(&[good], "aw-sbx-other"));
        assert!(!proxy_auth_ok(&[], tok));
        assert!(!proxy_auth_ok(&[format!("Proxy-Authorization: Basic {}", base64(b"warden:"))], ""));
        assert!(!proxy_auth_ok(&[format!("Proxy-Authorization: Bearer {tok}")], tok));
    }

    use crate::approvals::testutil;
    use warden_core::policy::{NetMode, NetworkPolicy};

    async fn exchange(app: &AppRef, sb: &Arc<Sandbox>, req: &str, need_auth: bool) -> String {
        let (mut c, s) = tokio::io::duplex(64 * 1024);
        let h = tokio::spawn(handle(app.clone(), sb.clone(), s, "tcp", need_auth));
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), c.read_to_string(&mut out)).await;
        let _ = h.await;
        out
    }

    fn auth(sb: &Sandbox) -> String {
        let tok = sb.meta.read().unwrap().gateway_token.clone();
        format!("Proxy-Authorization: Basic {}\r\n", base64(format!("warden:{tok}").as_bytes()))
    }

    #[tokio::test]
    async fn tcp_listener_requires_this_sandboxs_credential() {
        let app = testutil::app("proxy-auth");
        let pol = NetworkPolicy { mode: NetMode::Blocklist, block: vec!["blocked.example".into()], ..Default::default() };
        let sb = testutil::sandbox(&app, "p1", pol.clone());
        let other = testutil::sandbox(&app, "p2", pol);
        let r = exchange(&app, &sb, "CONNECT blocked.example:443 HTTP/1.1\r\n\r\n", true).await;
        assert!(r.starts_with("HTTP/1.1 407"), "{r}");
        assert!(r.contains("Proxy-Authenticate: Basic"));
        // Another sandbox's credential is refused too.
        let r = exchange(&app, &sb, &format!("CONNECT blocked.example:443 HTTP/1.1\r\n{}\r\n", auth(&other)), true).await;
        assert!(r.starts_with("HTTP/1.1 407"), "{r}");
        // Own credential: reaches the policy (which blocks this host; no DNS needed).
        let r = exchange(&app, &sb, &format!("CONNECT blocked.example:443 HTTP/1.1\r\n{}\r\n", auth(&sb)), true).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // The pipe transport needs no credential.
        let r = exchange(&app, &sb, "CONNECT blocked.example:443 HTTP/1.1\r\n\r\n", false).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // Network refusals do not count as gateway refusals.
        assert_eq!(sb.meta.read().unwrap().usage.blocked, 0);
    }

    #[tokio::test]
    async fn smuggled_plain_http_is_rejected_before_policy() {
        let app = testutil::app("proxy-smuggle");
        let sb = testutil::sandbox(&app, "p1", NetworkPolicy { mode: NetMode::Blocklist, ..Default::default() });
        let r = exchange(&app, &sb, "POST http://pypi.org/ HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", false).await;
        assert!(r.starts_with("HTTP/1.1 400"), "{r}");
    }

    #[tokio::test]
    async fn approval_answered_after_disconnect_never_connects() {
        let app = testutil::app("proxy-late");
        let sb = testutil::sandbox(&app, "p1", NetworkPolicy::default()); // Ask mode
        let (mut c, s) = tokio::io::duplex(64 * 1024);
        let h = tokio::spawn(handle(app.clone(), sb.clone(), s, "pipe", false));
        c.write_all(b"CONNECT exfil.example:443 HTTP/1.1\r\n\r\n").await.unwrap();
        testutil::wait_pending(&app, 1).await;
        let id = crate::approvals::list(&app)[0]["id"].as_str().unwrap().to_string();
        // Disconnect without a watch notification (stale value), then allow.
        testutil::set_connected(&sb, false, false);
        assert!(crate::approvals::decide(&app, &id, true, false));
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), c.read_to_string(&mut out)).await;
        let _ = h.await;
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    }

    async fn relay(resp: &str, head_request: bool, keep_req: bool) -> (io::Result<bool>, String) {
        let mut out = Vec::new();
        let r = relay_response(resp.as_bytes(), &mut out, head_request, keep_req).await;
        (r, String::from_utf8_lossy(&out).to_string())
    }

    #[tokio::test]
    async fn response_framing_and_keep_alive() {
        // Content-Length: exactly that body, keep-alive rewritten, trailing junk not relayed.
        let (r, out) = relay("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhiJUNK", false, true).await;
        assert!(r.unwrap());
        assert_eq!(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nhi");
        // Chunked with trailers.
        let body = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\n";
        let (r, out) = relay(&format!("{body}EXTRA"), false, true).await;
        assert!(r.unwrap());
        assert!(out.ends_with("3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\n") && !out.contains("EXTRA"));
        // No framing: relayed until close, connection closes.
        let (r, out) = relay("HTTP/1.0 200 OK\r\n\r\nall of it", false, true).await;
        assert!(!r.unwrap());
        assert!(out.contains("Connection: close\r\n") && out.ends_with("all of it"));
        // HEAD / 204 / 304 carry no body even with Content-Length.
        let (r, out) = relay("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n", true, true).await;
        assert!(r.unwrap() && out.ends_with("\r\n\r\n"));
        let (r, _) = relay("HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n", false, true).await;
        assert!(r.unwrap());
        // Interim 100 Continue is relayed, then the final response.
        let (r, out) = relay("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n", false, true).await;
        assert!(r.unwrap());
        assert!(out.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\n"));
        // Ambiguous framing never keeps the connection.
        let (r, _) = relay("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", false, true).await;
        assert!(!r.unwrap());
        let (r, _) = relay("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", false, true).await;
        assert!(!r.unwrap());
        // The request side asked to close (chunked request body).
        let (r, out) = relay("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false, false).await;
        assert!(!r.unwrap() && out.contains("Connection: close"));
        // Truncated body is an error.
        assert!(relay("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", false, true).await.0.is_err());
        assert!(relay("garbage\r\n\r\n", false, true).await.0.is_err());
    }

    #[test]
    fn bad_credential_events_are_rate_limited() {
        let id = format!("rl-{}", warden_core::short_id());
        assert_eq!(auth_alert_due(&id), Some(0));
        for _ in 0..100 {
            assert_eq!(auth_alert_due(&id), None);
        }
        auth_alerts().lock().unwrap().get_mut(&id).unwrap().0 -= AUTH_ALERT_EVERY;
        assert_eq!(auth_alert_due(&id), Some(100));
    }

    #[tokio::test]
    async fn own_address_check_sends_nothing_and_ignores_ports() {
        assert!(is_own_address("127.0.0.1".parse().unwrap()).await);
        assert!(is_own_address("::ffff:127.0.0.1".parse().unwrap()).await);
        assert!(!is_own_address("192.0.2.1".parse().unwrap()).await);
    }

    #[tokio::test]
    async fn bad_credentials_flood_records_one_event() {
        let app = testutil::app("proxy-flood");
        let sb = testutil::sandbox(&app, "pf", NetworkPolicy::default());
        for _ in 0..20 {
            let r = exchange(&app, &sb, "CONNECT x.example:443 HTTP/1.1\r\n\r\n", true).await;
            assert!(r.starts_with("HTTP/1.1 407"), "{r}");
        }
        let evs = app.audit.query(&warden_core::audit::Filter { sandbox: Some("pf".into()), category: Some("network".into()), limit: Some(100), ..Default::default() });
        assert_eq!(evs.iter().filter(|e| e.action == "network.blocked").count(), 1);
    }

    /// Refused connections cost a program nothing, so the record must not grow with them. What is
    /// risky stays visible in a crowd of others.
    #[tokio::test]
    async fn a_flood_of_refused_connections_is_summed_up() {
        async fn connect(app: &AppRef, sb: &Arc<Sandbox>, host: &str) {
            let r = exchange(app, sb, &format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n"), false).await;
            assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        }
        let app = testutil::app("proxy-refused");
        let rules = NetworkPolicy { mode: NetMode::Blocklist, block: vec!["blocked.example".into(), "pastebin.com".into()], ..Default::default() };
        // an id of its own: the tests run side by side, and they share what is summed up
        let sb = testutil::sandbox(&app, "refused1", rules);
        let recorded = || {
            let filter = warden_core::audit::Filter { sandbox: Some("refused1".into()), category: Some("network".into()), limit: Some(1_000), ..Default::default() };
            app.audit.query(&filter).into_iter().filter(|e| e.action == "network.blocked").collect::<Vec<_>>()
        };
        let times = |e: &warden_core::event::Event| e.details["repeated"].as_u64().unwrap_or(1);
        for i in 0..200 {
            connect(&app, &sb, "blocked.example").await;
            if i == 100 {
                connect(&app, &sb, "pastebin.com").await;
            }
        }
        // in tests the others are written after one second
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let all = recorded();
        assert_eq!(all.iter().map(times).sum::<u64>(), 201);
        assert!((21..60).contains(&all.len()), "{} entries", all.len());
        assert!(all.iter().any(|e| e.severity == Severity::High && e.resource.as_deref() == Some("pastebin.com:443")));
        assert!(all.iter().all(|e| e.details.get("other_addresses").is_none()));

        for i in 0..100 {
            connect(&app, &sb, &format!("h{i}.blocked.example")).await;
        }
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        let all = recorded();
        assert_eq!(all.iter().map(times).sum::<u64>(), 301);
        assert!(all.iter().any(|e| times(e) > 1 && e.details["other_addresses"] == true), "it says that there were others");
    }

    /// The same for this computer's own services, which are refused only after the address was looked up.
    #[tokio::test]
    async fn lookups_that_lead_nowhere_are_summed_up_too() {
        let app = testutil::app("proxy-lookups");
        let sb = testutil::sandbox(&app, "lookups1", NetworkPolicy { mode: NetMode::Blocklist, ..Default::default() });
        for port in 0..200 {
            let r = exchange(&app, &sb, &format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", 20_000 + port), false).await;
            assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        }
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        for action in ["dns.resolve", "network.blocked"] {
            let filter = warden_core::audit::Filter { sandbox: Some("lookups1".into()), limit: Some(1_000), ..Default::default() };
            let all: Vec<_> = app.audit.query(&filter).into_iter().filter(|e| e.action == action).collect();
            assert_eq!(all.iter().map(|e| e.details["repeated"].as_u64().unwrap_or(1)).sum::<u64>(), 200, "{action}");
            assert!((21..60).contains(&all.len()), "{} entries of {action}", all.len());
        }
    }

    #[tokio::test]
    async fn counted_survives_errors() {
        let n = AtomicU64::new(0);
        let mut w = Counted { inner: Vec::<u8>::new(), n: &n };
        w.write_all(b"hello").await.unwrap();
        w.write_all(b" world").await.unwrap();
        assert_eq!(n.load(Ordering::Relaxed), 11);
    }
}
