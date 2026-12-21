//! Shared daemon state.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, watch};
use warden_core::audit::AuditLog;
use warden_core::event::{Draft, Event, Severity};
use warden_core::platform::{Identity, Isolator, Limits, RunningAgent};
use warden_core::policy::{GatewayPolicy, NetworkPolicy, PathGrant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgentSpec {
    /// "reference" (built-in Claude agent), "command" (any program), or a kind
    /// added by agents.rs (e.g. "claude-code").
    pub kind: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub task: String,
    #[serde(default)]
    pub model: String,
    /// Project folder the agent works in (its current folder). Must be one of the
    /// sandbox's write grants; used by Claude Code. None: the workspace.
    #[serde(default)]
    pub project: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModelUsage {
    pub requests: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Usage {
    pub requests: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub cost_usd: f64,
    pub blocked: u64,
    pub by_model: BTreeMap<String, ModelUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapInfo {
    pub id: String,
    pub label: String,
    pub created: String,
    pub files: u64,
    pub bytes: u64,
}

/// Persistent sandbox definition (data/sandboxes/<id>/sandbox.json).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxMeta {
    pub id: String,
    pub name: String,
    pub created: String,
    pub agent: AgentSpec,
    pub identity: Identity,
    pub workspace: PathBuf,
    pub grants: Vec<PathGrant>,
    pub network: NetworkPolicy,
    pub gateway: GatewayPolicy,
    pub limits: Limits,
    pub gateway_token: String,
    #[serde(default)]
    pub snapshots: Vec<SnapInfo>,
    #[serde(default)]
    pub usage: Usage,
    /// Settings of the add-on features (agents, MCP, changes, setup). Each feature owns its part.
    #[serde(default)]
    pub ext: SandboxExt,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SandboxExt {
    #[serde(default)]
    pub tools: crate::agents::ToolPolicy,
    #[serde(default)]
    pub mcp: crate::mcp::McpPolicy,
    /// "Revoke all permissions" switched the MCP servers off; only the user turns
    /// them back on (PUT /mcp with `restore`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mcp_revoked: bool,
    #[serde(default)]
    pub changes: crate::changes::ChangesMeta,
    #[serde(default)]
    pub profile: crate::setup::ProfileMeta,
}

pub struct Sandbox {
    pub id: String,
    pub dir: PathBuf,
    pub meta: RwLock<SandboxMeta>,
    pub status: RwLock<String>,
    pub agent: Mutex<Option<Arc<dyn RunningAgent>>>,
    pub connected: watch::Sender<bool>,
    pub tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub watcher: Mutex<Option<Box<dyn std::any::Any + Send>>>,
    pub proxy_port: AtomicU16,
    pub gateway_port: AtomicU16,
}

impl Sandbox {
    /// The proxy's named pipe (Windows) or Unix socket (Linux, macOS).
    pub fn proxy_pipe(&self) -> String {
        self.channel("proxy")
    }
    /// The AI gateway's named pipe (Windows) or Unix socket (Linux, macOS).
    pub fn gateway_pipe(&self) -> String {
        self.channel("gateway")
    }
    fn channel(&self, which: &str) -> String {
        #[cfg(target_os = "linux")]
        return warden_platform::linux::socket_path(&self.id, which).display().to_string();
        #[cfg(target_os = "macos")]
        return warden_platform::macos::socket_path(&self.id, which).display().to_string();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        format!(r"\\.\pipe\agentwarden-{}-{which}", self.id)
    }
    pub fn save(&self) {
        let m = self.meta.read().unwrap().clone();
        if let Ok(s) = serde_json::to_string_pretty(&m) {
            let _ = std::fs::write(self.dir.join("sandbox.json"), s);
        }
    }
    pub fn status(&self) -> String {
        self.status.read().unwrap().clone()
    }
    pub fn set_status(&self, s: &str) {
        *self.status.write().unwrap() = s.to_string();
    }
    pub fn running_agent(&self) -> Option<Arc<dyn RunningAgent>> {
        self.agent.lock().unwrap().clone()
    }
}

pub struct Pending {
    pub id: String,
    pub sandbox_id: String,
    pub host: String,
    pub port: u16,
    pub created: String,
    pub created_at: Instant,
    pub tx: Option<oneshot::Sender<bool>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzerConfig {
    pub mode: String,
    pub ai_enabled: bool,
    pub model: String,
    pub max_calls_per_hour: u32,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self { mode: "suspend_on_high".into(), ai_enabled: true, model: "claude-opus-5-5".into(), max_calls_per_hour: 60 }
    }
}

#[derive(Default)]
pub struct AnalyzerHealth {
    pub last_seen: Option<Instant>,
    pub last_seen_ts: Option<String>,
    pub report: Value,
}

/// Per-run credentials for the HTTP API (docs/API.md, "Authentication").
/// Regenerated on every daemon start and written under `<data>/secrets`, which
/// no sandbox can be granted (validate_grant refuses the data folder).
pub struct ApiTokens {
    /// Dashboard / user token (cookie `warden_session` or bearer).
    pub user: String,
    /// Analyzer token: the only credential under which `X-Warden-Actor: analyzer` is honoured.
    pub analyzer: String,
    /// Token of the hook program (`warden-guard`): accepted only by `POST /guard/hook`.
    pub guard: String,
}

pub(crate) fn random_hex32() -> anyhow::Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("OS random number generator failed: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

impl ApiTokens {
    pub fn generate() -> anyhow::Result<Self> {
        Ok(Self { user: random_hex32()?, analyzer: random_hex32()?, guard: random_hex32()? })
    }

    pub fn api_path(data: &Path) -> PathBuf {
        data.join("secrets").join("api.token")
    }

    pub fn analyzer_path(data: &Path) -> PathBuf {
        data.join("secrets").join("analyzer.token")
    }

    pub fn guard_path(data: &Path) -> PathBuf {
        data.join("secrets").join("guard.token")
    }

    /// Writes (overwrites) the token files. Each file is replaced atomically, so
    /// a client polling for it never reads an empty or partial token.
    pub fn write(&self, data: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(data.join("secrets"))?;
        write_atomic(&Self::api_path(data), self.user.as_bytes())?;
        write_atomic(&Self::analyzer_path(data), self.analyzer.as_bytes())?;
        write_atomic(&Self::guard_path(data), self.guard.as_bytes())?;
        Ok(())
    }
}

/// Writes `bytes` to a temporary file next to `path`, then renames it over
/// `path`. The rename is retried briefly: on Windows it fails while another
/// process has the old file open without delete sharing (e.g. a script reading it).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    let mut tries = 0;
    loop {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(_) if tries < 40 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(anyhow::anyhow!("cannot replace {}: {e}", path.display()));
            }
        }
    }
}

/// Takes the per-data-folder instance lock (`<data>/secrets/wardend.lock`).
/// The returned file must be kept alive for the life of the daemon; the OS
/// releases the lock when the process exits, even after a crash.
pub fn lock_data_dir(data: &Path) -> anyhow::Result<std::fs::File> {
    std::fs::create_dir_all(data.join("secrets"))?;
    let p = data.join("secrets").join("wardend.lock");
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&p)?;
    match f.try_lock() {
        Ok(()) => {
            // For setup.sh, which stops this daemon also when it was started by hand under
            // another spelling of its path. Not in the lock file: Windows keeps others from
            // reading a locked file.
            let _ = write_atomic(&p.with_file_name("wardend.pid"), format!("{}\n", std::process::id()).as_bytes());
            Ok(f)
        }
        Err(std::fs::TryLockError::WouldBlock) => Err(anyhow::anyhow!(
            "another AgentWarden daemon is already running with data folder {}; open the dashboard link it printed instead",
            data.display()
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(anyhow::anyhow!("cannot lock {}: {e}", p.display())),
    }
}

/// Whether another process holds the data folder's lock (a daemon runs with this data
/// folder). Nothing is created: a folder without a lock file is not in use.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn data_dir_in_use(data: &Path) -> bool {
    let p = data.join("secrets").join("wardend.lock");
    let Ok(f) = std::fs::OpenOptions::new().write(true).open(&p) else { return false };
    matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

/// Cached loopback-exemption state. Checking it means starting
/// CheckNetIsolation.exe, so it is refreshed on a blocking thread in the
/// background (every 30 s, and a few times after a loopback request) instead of
/// on every `sandbox_json` call.
#[derive(Default)]
pub struct LoopbackCache {
    /// Lower-case SIDs of sandboxes that currently have the exemption.
    pub exempt: HashSet<String>,
}

pub const LOOPBACK_REFRESH: Duration = Duration::from_secs(30);

pub struct App {
    pub data: PathBuf,
    pub tokens: ApiTokens,
    pub loopback: RwLock<LoopbackCache>,
    loopback_busy: Mutex<()>,
    pub audit: Arc<AuditLog>,
    pub iso: Arc<dyn Isolator>,
    pub sandboxes: RwLock<HashMap<String, Arc<Sandbox>>>,
    /// The daemon is ending: no agent starts any more (`sandbox::stop_all_agents`).
    pub stopping: AtomicBool,
    pub approvals: Mutex<HashMap<String, Pending>>,
    pub agent_dir: PathBuf,
    pub node: Option<PathBuf>,
    pub analyzer_cfg: RwLock<AnalyzerConfig>,
    pub analyzer: Mutex<AnalyzerHealth>,
    pub http: reqwest::Client,
    pub upstream: String,
    gateway_log: Mutex<File>,
    proxy_log: Mutex<File>,
}

impl App {
    pub fn new(data: PathBuf, tokens: ApiTokens, audit: Arc<AuditLog>, iso: Arc<dyn Isolator>, agent_dir: PathBuf, node: Option<PathBuf>) -> anyhow::Result<Self> {
        let logs = data.join("logs");
        std::fs::create_dir_all(&logs)?;
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(logs.join(n));
        let cfg_path = data.join("analyzer.json");
        let cfg = std::fs::read_to_string(&cfg_path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        Ok(Self {
            tokens,
            loopback: RwLock::new(LoopbackCache::default()),
            loopback_busy: Mutex::new(()),
            audit,
            iso,
            sandboxes: RwLock::new(HashMap::new()),
            stopping: AtomicBool::new(false),
            approvals: Mutex::new(HashMap::new()),
            agent_dir,
            node,
            analyzer_cfg: RwLock::new(cfg),
            analyzer: Mutex::new(AnalyzerHealth::default()),
            http: reqwest::Client::builder().pool_idle_timeout(std::time::Duration::from_secs(60)).build()?,
            upstream: std::env::var("WARDEN_UPSTREAM").unwrap_or_else(|_| "https://api.anthropic.com".into()),
            gateway_log: Mutex::new(open("gateway.jsonl")?),
            proxy_log: Mutex::new(open("proxy.jsonl")?),
            data,
        })
    }

    /// Records an event in the central hash-chained audit log, mirrors it to the
    /// component's own log (proxy / gateway keep independent logs) and to the
    /// OS log when severe.
    pub fn record(&self, mut d: Draft) -> Event {
        // [attack lab] a record that names a security test session says that it was a test
        crate::guard::mark_tests(&self.data, &mut d);
        // [decoy] [vault] the audit log is permanent: no decoy key's value and no key AgentWarden
        // knows by its format goes into it, from any part
        let ev = self.audit.record(crate::vault::scrub(crate::decoy::scrub(d)));
        let line = || serde_json::to_string(&ev).unwrap_or_default();
        match ev.category.as_str() {
            "network" | "dns" | "approval" => {
                let _ = writeln!(self.proxy_log.lock().unwrap(), "{}", line());
            }
            "api" => {
                let _ = writeln!(self.gateway_log.lock().unwrap(), "{}", line());
            }
            _ => {}
        }
        // Unit tests never write into the log of the PC they run on.
        if ev.severity >= Severity::High && !cfg!(test) {
            let h = warden_core::humanize::describe(&ev);
            warden_platform::os_log(
                ev.severity,
                &format!("AgentWarden [{}] {}\n\nsandbox: {}  event #{}  id {}  action {}", format!("{:?}", ev.severity).to_uppercase(), h.summary, ev.sandbox_id.as_deref().unwrap_or("-"), ev.seq, ev.id, ev.action),
            );
        }
        ev
    }

    pub fn sandbox(&self, id: &str) -> Option<Arc<Sandbox>> {
        self.sandboxes.read().unwrap().get(id).cloned()
    }

    pub fn save_analyzer_cfg(&self) {
        let c = self.analyzer_cfg.read().unwrap().clone();
        let _ = std::fs::write(self.data.join("analyzer.json"), serde_json::to_string_pretty(&c).unwrap_or_default());
    }

    /// Re-checks the loopback exemption of every sandbox. Blocking (starts
    /// processes): call it from `spawn_blocking` or a plain thread only.
    pub fn refresh_loopback(&self) {
        let Ok(_busy) = self.loopback_busy.try_lock() else {
            return; // a refresh is already running
        };
        let ids: Vec<Identity> = self.sandboxes.read().unwrap().values().map(|s| s.meta.read().unwrap().identity.clone()).collect();
        let exempt = ids.iter().filter(|id| self.iso.loopback_enabled(id)).map(|id| id.sid.to_ascii_lowercase()).collect();
        *self.loopback.write().unwrap() = LoopbackCache { exempt };
    }

    /// Schedules background refreshes after the given delays (seconds), e.g.
    /// after a loopback request: the elevated CheckNetIsolation started by
    /// `request_loopback` finishes only once the user answers the UAC prompt.
    pub fn refresh_loopback_after(self: &Arc<Self>, delays: &[u64]) {
        let me = self.clone();
        let delays = delays.to_vec();
        tokio::spawn(async move {
            let mut waited = 0;
            for d in delays {
                tokio::time::sleep(Duration::from_secs(d.saturating_sub(waited))).await;
                waited = d.max(waited);
                let m = me.clone();
                let _ = tokio::task::spawn_blocking(move || m.refresh_loopback()).await;
            }
        });
    }

    pub fn sandbox_json(&self, sb: &Sandbox) -> Value {
        let m = sb.meta.read().unwrap().clone();
        let agent = sb.running_agent();
        let pp = sb.proxy_port.load(Ordering::Relaxed);
        let gp = sb.gateway_port.load(Ordering::Relaxed);
        json!({
            "id": m.id, "name": m.name, "created": m.created, "status": sb.status(),
            "agent": m.agent, "workspace": m.workspace, "identity": m.identity, "grants": m.grants,
            "network": m.network, "gateway": m.gateway, "limits": m.limits,
            "endpoints": {
                "proxy_pipe": sb.proxy_pipe(), "gateway_pipe": sb.gateway_pipe(),
                "proxy_tcp": if pp > 0 { format!("127.0.0.1:{pp}") } else { String::new() },
                "gateway_tcp": if gp > 0 { format!("127.0.0.1:{gp}") } else { String::new() },
            },
            "loopback_enabled": self.loopback.read().unwrap().exempt.contains(&m.identity.sid.to_ascii_lowercase()),
            "pid": agent.as_ref().map(|a| a.pid()),
            "stats": agent.as_ref().map(|a| a.stats()),
            "usage": m.usage, "snapshots": m.snapshots, "ext": m.ext,
            // [feature A] the drive letter showing the project while Claude Code runs
            "agent_drive": crate::agents::project_drive(&m.id).map(|(letter, project)| json!({ "letter": letter, "project": project })),
        })
    }
}

pub type AppRef = Arc<App>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_in_use_only_while_a_daemon_holds_the_lock() {
        let d = std::env::temp_dir().join(format!("aw-state-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(!data_dir_in_use(&d), "a folder that does not exist is not in use");
        assert!(!d.exists(), "checking creates nothing");
        let lock = lock_data_dir(&d).unwrap();
        assert!(data_dir_in_use(&d));
        drop(lock);
        assert!(!data_dir_in_use(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tokens_are_random_hex_and_written() {
        let t = ApiTokens::generate().unwrap();
        for k in [&t.user, &t.analyzer] {
            assert_eq!(k.len(), 64);
            assert!(k.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert_ne!(t.user, t.analyzer);
        assert_ne!(ApiTokens::generate().unwrap().user, t.user);
        let dir = std::env::temp_dir().join(format!("wardend-token-test-{}", std::process::id()));
        t.write(&dir).unwrap();
        assert_eq!(std::fs::read_to_string(ApiTokens::api_path(&dir)).unwrap(), t.user);
        assert_eq!(std::fs::read_to_string(ApiTokens::analyzer_path(&dir)).unwrap(), t.analyzer);
        // Overwritten on the next start.
        let t2 = ApiTokens::generate().unwrap();
        t2.write(&dir).unwrap();
        assert_eq!(std::fs::read_to_string(ApiTokens::analyzer_path(&dir)).unwrap(), t2.analyzer);
        // No temporary files are left behind.
        let left: Vec<_> = std::fs::read_dir(dir.join("secrets")).unwrap().filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".tmp")).collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_dir_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("wardend-lock-test-{}", std::process::id()));
        let first = lock_data_dir(&dir).unwrap();
        let second = lock_data_dir(&dir).unwrap_err().to_string();
        assert!(second.contains("already running"), "{second}");
        drop(first);
        let again = lock_data_dir(&dir).unwrap();
        drop(again);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Receives the audit log's own events and its head checkpoints, and copies them to the
/// system's log (Windows event log, systemd journal, macOS log). That is outside the data
/// folder, so a log that is cut short or rewritten while AgentWarden is stopped no longer
/// fits the anchors there: `crate::auditcheck` reads them back at every start.
pub struct OsLogNotifier {
    /// Which record the anchors belong to (`warden_core::auditcheck::log_id`).
    pub log: String,
}

impl warden_core::audit::AuditNotifier for OsLogNotifier {
    fn internal_event(&self, ev: &Event) {
        let h = warden_core::humanize::describe(ev);
        warden_platform::os_log(ev.severity.max(Severity::High), &format!("AgentWarden audit log: {}\n\nevent #{} ({})", h.summary, ev.seq, ev.action));
    }
    fn anchor(&self, seq: u64, head_hash: &str, reason: &str) {
        warden_platform::os_log(Severity::Info, &warden_core::auditcheck::anchor_text(reason, seq, head_hash, &self.log));
    }
}
