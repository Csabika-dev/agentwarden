//! A tiny client for the daemon's API on 127.0.0.1. It speaks HTTP/1.0 and reads the answer
//! to the end: the answers are small JSON documents, and this keeps the tray free of an
//! async runtime and of an HTTP library.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

const MAX_ANSWER: u64 = 4 << 20;

#[derive(Debug, PartialEq)]
pub enum Error {
    /// Nothing answers on the port.
    Down,
    /// Something answers but does not accept this data folder's token: another AgentWarden
    /// (with other data) or another program uses the port.
    NotOurs,
    /// The daemon answered with an error.
    Http(u16, String),
    /// The connection broke or the answer made no sense.
    Broken(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Down => write!(f, "AgentWarden is not running"),
            Error::NotOurs => write!(f, "another program answers on AgentWarden's port"),
            Error::Http(404, _) => write!(f, "this version of AgentWarden cannot do that"),
            Error::Http(code, msg) if msg.is_empty() => write!(f, "AgentWarden answered with error {code}"),
            Error::Http(_, msg) => write!(f, "{msg}"),
            Error::Broken(msg) => write!(f, "{msg}"),
        }
    }
}

#[derive(Clone)]
pub struct Api {
    pub port: u16,
    pub data: PathBuf,
}

impl Api {
    /// The dashboard token of the daemon that runs with this data folder. Read on every call:
    /// it changes each time the daemon starts.
    pub fn token(&self) -> Option<String> {
        let t = std::fs::read_to_string(self.data.join("secrets").join("api.token")).ok()?;
        let t = t.trim();
        (!t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit())).then(|| t.to_string())
    }

    pub fn dashboard_url(&self) -> Option<String> {
        Some(format!("http://127.0.0.1:{}/auth?t={}", self.port, self.token()?))
    }

    pub fn get(&self, path: &str) -> Result<Value, Error> {
        self.call("GET", path, None)
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value, Error> {
        self.call("POST", path, Some(body))
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, Error> {
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).map_err(|_| Error::Down)?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
        let token = self.token().ok_or(Error::NotOurs)?;
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let mut req = format!("{method} {path} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\n", self.port);
        if method != "GET" {
            req += &format!("X-Warden: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", body.len());
        }
        req += "\r\n";
        req += &body;
        s.write_all(req.as_bytes()).map_err(|e| Error::Broken(format!("could not send to AgentWarden: {e}")))?;
        let mut raw = Vec::new();
        s.take(MAX_ANSWER).read_to_end(&mut raw).map_err(|e| Error::Broken(format!("no answer from AgentWarden: {e}")))?;
        let (code, body) = parse_response(&raw).map_err(Error::Broken)?;
        let json: Option<Value> = serde_json::from_slice(body).ok();
        match code {
            200..=299 => json.ok_or_else(|| Error::Broken("AgentWarden's answer was not JSON".into())),
            401 => Err(Error::NotOurs),
            _ => {
                let msg = json.as_ref().and_then(|j| j.get("error")).and_then(Value::as_str).unwrap_or("").to_string();
                Err(Error::Http(code, msg))
            }
        }
    }
}

/// The status code and body of an HTTP/1.x answer that was read to the end.
pub fn parse_response(raw: &[u8]) -> Result<(u16, &[u8]), String> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("the answer from AgentWarden was cut short")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "the answer from AgentWarden was not readable")?;
    let mut status = head.lines().next().unwrap_or("").split(' ');
    let code = match (status.next(), status.next()) {
        (Some(v), Some(c)) if v.starts_with("HTTP/1.") => c.parse().map_err(|_| "the answer from AgentWarden had no status")?,
        _ => return Err("the program on AgentWarden's port does not speak HTTP".into()),
    };
    Ok((code, &raw[end + 4..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_status_and_body() {
        let (code, body) = parse_response(b"HTTP/1.0 200 OK\r\ncontent-type: application/json\r\n\r\n{\"a\":1}").unwrap();
        assert_eq!((code, body), (200, &b"{\"a\":1}"[..]));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 3").is_err());
        assert!(parse_response(b"SSH-2.0-OpenSSH\r\n\r\n").is_err());
    }

    fn temp_data(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aw-tray-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(d.join("secrets")).unwrap();
        std::fs::write(d.join("secrets").join("api.token"), "ab12\n").unwrap();
        d
    }

    /// Answers one request with `answer` and returns what was asked.
    fn serve_once(answer: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 8192];
            let mut got = Vec::new();
            // Read the head and the body the head announces.
            loop {
                let n = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map(|v| v.parse::<usize>().unwrap()).unwrap_or(0);
                    if got.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            s.write_all(answer.as_bytes()).unwrap();
            String::from_utf8(got).unwrap()
        });
        (port, t)
    }

    #[test]
    fn sends_the_token_and_the_mutation_header() {
        let data = temp_data("post");
        let (port, t) = serve_once("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}");
        let api = Api { port, data: data.clone() };
        assert_eq!(api.post("/api/guard/pause", &serde_json::json!({"minutes": 15})).unwrap()["ok"], true);
        let req = t.join().unwrap();
        assert!(req.starts_with("POST /api/guard/pause HTTP/1.0\r\n"), "{req}");
        assert!(req.contains(&format!("Host: 127.0.0.1:{port}\r\n")) && req.contains("Authorization: Bearer ab12\r\n") && req.contains("X-Warden: 1\r\n"), "{req}");
        assert!(req.ends_with("{\"minutes\":15}"), "{req}");
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn tells_apart_down_foreign_and_errors() {
        let data = temp_data("errors");
        // Port 1: nobody listens there. A port that was free a moment ago may already belong to
        // another of these tests.
        assert_eq!(Api { port: 1, data: data.clone() }.get("/api/guard/state"), Err(Error::Down));
        let (port, t) = serve_once("HTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":\"sign in\"}");
        assert_eq!(Api { port, data: data.clone() }.get("/api/guard/state"), Err(Error::NotOurs));
        t.join().unwrap();
        let (port, t) = serve_once("HTTP/1.1 400 Bad Request\r\n\r\n{\"error\":\"minutes must be 15, 60 or 480\"}");
        assert_eq!(Api { port, data: data.clone() }.post("/api/guard/pause", &serde_json::json!({})), Err(Error::Http(400, "minutes must be 15, 60 or 480".into())));
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(data);
    }
}
