//! Calls to the local AgentWarden daemon (loopback only).
use anyhow::{bail, Context, Result};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION};
use reqwest::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use warden_core::event::Event;

pub const DEFAULT_MODEL: &str = warden_core::pricing::DEFAULT_MODEL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    AlertOnly,
    SuspendOnHigh,
    TerminateOnCritical,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct AnalyzerConfig {
    #[serde(default = "d_mode")]
    pub mode: String,
    #[serde(default = "d_true")]
    pub ai_enabled: bool,
    #[serde(default = "d_model")]
    pub model: String,
    #[serde(default = "d_calls")]
    pub max_calls_per_hour: u32,
}

fn d_mode() -> String {
    "alert_only".into()
}
fn d_true() -> bool {
    true
}
fn d_model() -> String {
    DEFAULT_MODEL.into()
}
fn d_calls() -> u32 {
    60
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self { mode: d_mode(), ai_enabled: true, model: d_model(), max_calls_per_hour: d_calls() }
    }
}

impl AnalyzerConfig {
    /// Unknown modes fall back to alert_only (never act on a config we don't understand).
    pub fn mode(&self) -> Mode {
        match self.mode.as_str() {
            "suspend_on_high" => Mode::SuspendOnHigh,
            "terminate_on_critical" => Mode::TerminateOnCritical,
            _ => Mode::AlertOnly,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub sandbox_id: String,
    pub severity: String,
    pub title: String,
    pub explanation: String,
    pub rule: String,
    pub evidence_seq: Vec<u64>,
    pub recommended_action: String,
    pub ai: bool,
    pub action_taken: String,
    #[serde(flatten)]
    pub parts: Parts,
}

/// An alert in parts, for the page: what happened, why it matters, what to do now, and the match
/// itself. `explanation` says it in one text, for other programs. Empty parts are not sent.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Parts {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub happened: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub todo: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub technical: String,
}

#[derive(Clone)]
pub struct Daemon {
    base: String,
    http: reqwest::Client,
    /// No overall timeout: used for the long-lived SSE stream.
    stream_http: reqwest::Client,
    token_path: PathBuf,
    /// The analyzer's bearer token, read from <data>/secrets/analyzer.token.
    /// The daemon rewrites it on every start, so it is re-read after a 401.
    token: Arc<Mutex<Option<String>>>,
}

/// Sandbox ids go into URL paths; only allow plain id characters.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join("secrets").join("analyzer.token")
}

/// A token file's content, if it holds a usable token.
pub fn parse_token(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty() && t.len() <= 512 && t.chars().all(|c| c.is_ascii_alphanumeric() || "-_.~+/=".contains(c))).then(|| t.to_string())
}

fn bearer(token: &str) -> Result<HeaderValue> {
    let mut v = HeaderValue::from_str(&format!("Bearer {token}")).context("analyzer token is not a valid header value")?;
    v.set_sensitive(true);
    Ok(v)
}

impl Daemon {
    pub fn new(base: &str, data_dir: &Path) -> Result<Self> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()?;
        let stream_http = reqwest::Client::builder().no_proxy().connect_timeout(Duration::from_secs(5)).build()?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            http,
            stream_http,
            token_path: token_path(data_dir),
            token: Arc::new(Mutex::new(None)),
        })
    }

    /// The cached token, or a fresh read of the token file.
    fn token(&self, reload: bool) -> Result<String> {
        let mut g = self.token.lock().unwrap();
        if reload || g.is_none() {
            let read = std::fs::read_to_string(&self.token_path);
            match read.as_deref().ok().and_then(parse_token) {
                Some(t) => *g = Some(t),
                None => {
                    *g = None;
                    match read {
                        Err(e) => bail!("analyzer token {} is not readable yet ({e}); waiting for the daemon to create it", self.token_path.display()),
                        Ok(_) => bail!("analyzer token {} is empty or malformed; waiting for the daemon to rewrite it", self.token_path.display()),
                    }
                }
            }
        }
        Ok(g.clone().unwrap_or_default())
    }

    /// Send an authenticated request. A 401 makes it re-read the token file
    /// (the daemon writes a new one on every start) and try once more.
    async fn send(&self, client: &reqwest::Client, method: Method, path: &str, body: Option<&Value>, accept: Option<&str>) -> Result<Response> {
        let mut reload = false;
        loop {
            let tok = self.token(reload)?;
            let mut rb = client.request(method.clone(), format!("{}{path}", self.base)).header(AUTHORIZATION, bearer(&tok)?);
            if method != Method::GET {
                // The actor header is honoured by the daemon only with the analyzer token.
                rb = rb.header("X-Warden", "1").header("X-Warden-Actor", "analyzer");
            }
            if let Some(a) = accept {
                rb = rb.header(ACCEPT, a);
            }
            if let Some(b) = body {
                rb = rb.json(b);
            }
            let r = rb.send().await.with_context(|| format!("{method} {path}"))?;
            if r.status() == StatusCode::UNAUTHORIZED && !reload {
                reload = true;
                continue;
            }
            return Ok(r);
        }
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let r = self.send(&self.http, Method::GET, path, None, None).await?;
        let st = r.status();
        if !st.is_success() {
            bail!("GET {path}: HTTP {st}");
        }
        Ok(r.json().await?)
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let r = self.send(&self.http, Method::POST, path, Some(body), None).await?;
        let st = r.status();
        let text = r.text().await.unwrap_or_default();
        if !st.is_success() {
            bail!("POST {path}: HTTP {st}: {}", text.chars().take(200).collect::<String>());
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Open the live event stream (Server-Sent Events).
    pub async fn open_stream(&self) -> Result<Response> {
        let r = self.send(&self.stream_http, Method::GET, "/api/events/stream", None, Some("text/event-stream")).await?;
        if !r.status().is_success() {
            bail!("event stream: HTTP {}", r.status());
        }
        Ok(r)
    }

    /// Seq of the newest event in the audit log (0 if there is none).
    pub async fn head_seq(&self) -> Result<u64> {
        let v = self.get("/api/events?limit=1").await?;
        Ok(v.as_array().and_then(|a| a.first()).and_then(|e| e.get("seq")).and_then(|s| s.as_u64()).unwrap_or(0))
    }

    /// Up to `limit` events with seq > `since`, oldest first. Also returns the
    /// raw number of entries (some may not parse) and the highest seq seen.
    pub async fn events_since(&self, since: u64, limit: usize) -> Result<EventPage> {
        let v = self.get(&format!("/api/events?since_seq={since}&limit={limit}")).await?;
        Ok(EventPage::from_json(v))
    }

    pub async fn get_config(&self) -> Result<AnalyzerConfig> {
        Ok(serde_json::from_value(self.get("/api/analyzer/config").await?)?)
    }

    pub async fn get_sandbox(&self, id: &str) -> Result<Value> {
        if !valid_id(id) {
            bail!("invalid sandbox id");
        }
        self.get(&format!("/api/sandboxes/{id}")).await
    }

    pub async fn post_alert(&self, a: &Alert) -> Result<()> {
        self.post("/api/alerts", &serde_json::to_value(a)?).await.map(|_| ())
    }

    pub async fn control(&self, id: &str, verb: &str, reason: &str) -> Result<()> {
        if !valid_id(id) {
            bail!("invalid sandbox id");
        }
        self.post(&format!("/api/sandboxes/{id}/{verb}"), &json!({ "reason": reason })).await.map(|_| ())
    }

    pub async fn heartbeat(&self, ai_available: bool, calls_last_hour: u32, last_error: Option<String>) -> Result<()> {
        self.post(
            "/api/analyzer/heartbeat",
            &json!({
                "ai_available": ai_available,
                "calls_last_hour": calls_last_hour,
                "last_error": last_error,
                "version": env!("CARGO_PKG_VERSION"),
            }),
        )
        .await
        .map(|_| ())
    }
}

/// One page of GET /api/events?since_seq=..: parsed events in ascending seq
/// order, how many entries the daemon returned, and the highest seq among them
/// (including entries that did not parse, so they are not mistaken for a gap).
#[derive(Debug, Default)]
pub struct EventPage {
    pub events: Vec<Event>,
    pub raw_len: usize,
    pub max_seq: Option<u64>,
    pub unparseable: usize,
}

impl EventPage {
    pub fn from_json(v: Value) -> Self {
        let mut p = EventPage::default();
        let Value::Array(items) = v else { return p };
        p.raw_len = items.len();
        for it in items {
            let seq = it.get("seq").and_then(|s| s.as_u64());
            p.max_seq = p.max_seq.max(seq);
            match serde_json::from_value::<Event>(it) {
                Ok(e) => p.events.push(e),
                Err(_) => p.unparseable += 1,
            }
        }
        p.events.sort_by_key(|e| e.seq);
        p.events.dedup_by_key(|e| e.seq);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_modes() {
        let c: AnalyzerConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(c, AnalyzerConfig::default());
        assert_eq!(c.model, "claude-opus-5-6");
        assert_eq!(c.mode(), Mode::AlertOnly);
        let c: AnalyzerConfig = serde_json::from_str(r#"{"mode":"terminate_on_critical","ai_enabled":false,"model":"m","max_calls_per_hour":5}"#).unwrap();
        assert_eq!(c.mode(), Mode::TerminateOnCritical);
        assert!(!c.ai_enabled);
        let c: AnalyzerConfig = serde_json::from_str(r#"{"mode":"bogus"}"#).unwrap();
        assert_eq!(c.mode(), Mode::AlertOnly);
    }

    #[test]
    fn token_files() {
        assert_eq!(parse_token("  ab12cd\r\n").as_deref(), Some("ab12cd"));
        assert_eq!(parse_token(""), None);
        assert_eq!(parse_token("a b"), None);
        assert_eq!(parse_token("x\ny"), None);
        let dir = std::env::temp_dir().join(format!("warden-analyzer-tok-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        assert_eq!(token_path(&dir), dir.join("secrets").join("analyzer.token"));
        let d = Daemon::new("http://127.0.0.1:1/", &dir).unwrap();
        assert!(d.token(false).unwrap_err().to_string().contains("not readable yet"));
        std::fs::write(token_path(&dir), "deadbeef\n").unwrap();
        assert_eq!(d.token(false).unwrap(), "deadbeef");
        // Cached until a reload is asked for (after a 401).
        std::fs::write(token_path(&dir), "cafe01").unwrap();
        assert_eq!(d.token(false).unwrap(), "deadbeef");
        assert_eq!(d.token(true).unwrap(), "cafe01");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_pages() {
        let ev = |seq: u64| json!({"seq":seq,"id":"i","ts":"2026-12-11T10:00:00Z","sandbox_id":null,"agent_id":null,"os":"windows","category":"process","action":"process.start","resource":null,"process":null,"network":null,"permission":null,"result":"ok","severity":"info","source":"daemon","details":{},"prev_hash":"","hash":""});
        // Order-agnostic, de-duplicated, and an unparseable entry still counts.
        let p = EventPage::from_json(json!([ev(7), ev(5), {"seq": 6, "bogus": true}, ev(5)]));
        assert_eq!(p.events.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![5, 7]);
        assert_eq!(p.raw_len, 4);
        assert_eq!(p.max_seq, Some(7));
        assert_eq!(p.unparseable, 1);
        assert_eq!(EventPage::from_json(json!({"error": "x"})).raw_len, 0);
    }

    #[test]
    fn ids() {
        assert!(valid_id("a1b2c3d4e5"));
        assert!(!valid_id("../x"));
        assert!(!valid_id(""));
    }
}
