//! Shared daemon state.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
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
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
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
    /// The last run ended by itself: nobody stopped it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ended_alone: bool,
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
    /// Writes the sandbox's file, so that a crash or a power cut leaves the old or the new one,
    /// never half of one.
    pub fn save(&self) {
        // One at a time, from the copy to the file: the last to be written is the newest.
        static SAVING: Mutex<()> = Mutex::new(());
        let _one = SAVING.lock().unwrap_or_else(|e| e.into_inner());
        let m = self.meta.read().unwrap().clone();
        let file = self.dir.join("sandbox.json");
        if let Err(e) = serde_json::to_vec_pretty(&m).map_err(Into::into).and_then(|s| write_atomic(&file, &s)) {
            eprintln!("could not save sandbox {}: {e:#}", self.id);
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

/// A sandbox that this start found in its folder but could not open. It is missing from the
/// list of sandboxes; nothing of it was deleted.
#[derive(Debug, Clone, Serialize)]
pub struct DamagedSandbox {
    /// The folder's name.
    pub id: String,
    /// As far as its file still says it, otherwise empty.
    pub name: String,
    pub folder: String,
    /// What is wrong, for the person.
    pub reason: String,
    pub ts: String,
}

pub struct Pending {
    pub id: String,
    pub sandbox_id: String,
    pub host: String,
    pub port: u16,
    pub created: String,
    pub created_at: Instant,
    pub written: crate::asks::Written,
    /// The answer, or why the question was taken back before anybody answered it.
    pub tx: Option<oneshot::Sender<Result<bool, String>>>,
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
        Self { mode: "suspend_on_high".into(), ai_enabled: true, model: warden_core::pricing::DEFAULT_MODEL.into(), max_calls_per_hour: 60 }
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
        private_dir(&data.join("secrets"))?;
        write_atomic(&Self::api_path(data), self.user.as_bytes())?;
        write_atomic(&Self::analyzer_path(data), self.analyzer.as_bytes())?;
        write_atomic(&Self::guard_path(data), self.guard.as_bytes())?;
        Ok(())
    }
}

/// Makes a folder, and those above it that are missing, for this user alone: AgentWarden's
/// folders hold keys, copies of the person's files and what their AI tools did. On Windows
/// they lie in the person's own folders, which other users cannot open anyway.
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// The folders AgentWarden makes in its data folder (setup.sh deletes the same ones).
const DATA_FOLDERS: &[&str] = &[
    "audit", "logs", "sandboxes", "snapshots", "guard", "integrations", "chain", "memory", "netwatch", "publish", "review", "anomaly", "taskplan", "decoy", "runlater", "auditcheck", "testlab", "runtime",
    "helpers", "jobs", "update", "secrets",
];

/// The data folder, closed to the other users of this computer. A new or empty one is closed
/// itself. One that is in use may hold more than AgentWarden's files (`--data .`), so there
/// only the folders AgentWarden made in it are, also those an earlier version left open.
pub fn make_data_dir(data: &Path) -> std::io::Result<()> {
    private_dir(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let close = |dir: &Path| {
            // Not through a link: what it leads to is not AgentWarden's.
            if std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o077 != 0) {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        };
        if std::fs::read_dir(data)?.next().is_none() {
            close(data);
        }
        DATA_FOLDERS.iter().for_each(|name| close(&data.join(name)));
    }
    Ok(())
}

/// Writes `bytes` to a temporary file next to `path`, then renames it over
/// `path`. The rename is retried briefly: on Windows it fails while another
/// process has the old file open without delete sharing (e.g. a script reading it).
/// On Linux and macOS only this user can read the file.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    replace_file(path, bytes, 0o600)
}

/// As [`write_atomic`], for a file that is not AgentWarden's own (an AI tool's settings): who
/// may read an existing one stays as the person, or the tool, left it.
pub fn write_atomic_as_it_was(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).map_or(0o600, |m| m.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let mode = 0;
    replace_file(path, bytes, mode)
}

/// `mode`: who may do what with the new file, on Linux and macOS.
fn replace_file(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    replace_with(path, mode, |f| f.write_all(bytes))
}

fn replace_with(path: &Path, mode: u32, write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>) -> anyhow::Result<()> {
    // A name of its own for every write: two threads that shared one would put half a file in place.
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}-{}.tmp", std::process::id(), WRITES.fetch_add(1, Ordering::Relaxed)));
    let made = (|| {
        #[cfg(not(unix))]
        let mut f = {
            let _ = mode;
            std::fs::File::create(&tmp)?
        };
        // Closed to others from its first moment, not only once it is written.
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let _ = std::fs::remove_file(&tmp); // left behind by a crash, with the same process number
            let f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
            f
        };
        write(&mut f)?;
        f.sync_all()
    })();
    if let Err(e) = made {
        // A full disk still takes the name. Some files are tried again every two seconds, and
        // each time would leave one.
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    let mut tries = 0;
    loop {
        match std::fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            // Not when the folder is gone: a sandbox that is being deleted.
            Err(e) if tries < 40 && e.kind() != std::io::ErrorKind::NotFound => {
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

/// Whether a file has the name that [`replace_file`] gives to one it has not finished:
/// `.{name}.{process}-{number}.tmp`.
fn unfinished(name: &str) -> bool {
    let number = |s: &str| (1..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    let parts = || name.strip_prefix('.')?.strip_suffix(".tmp")?.rsplit_once('.')?.1.split_once('-');
    parts().is_some_and(|(process, n)| number(process) && number(n)) && !name.starts_with("..")
}

/// Removes files that an earlier run did not finish: it was ended right then, or the disk was
/// full. In the data folder and in the folders AgentWarden makes there, but not where it keeps
/// copies of other people's files, and in `programs` only those of the hook program's small file.
/// Another AgentWarden with its own data can be about to write that one, so none that is newer
/// than a few minutes. Answers how many there were.
pub fn remove_unfinished(data: &Path, programs: Option<&Path>) -> usize {
    let entries = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten();
    // (A link is neither a file nor a folder here: what it leads to may not be AgentWarden's.)
    let old = |e: &std::fs::DirEntry| e.metadata().is_ok_and(|m| m.is_file() && m.modified().ok().and_then(|t| t.elapsed().ok()).is_some_and(|t| t > Duration::from_secs(300)));
    let sweep = |dir: &Path, start: &str| {
        entries(dir).filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(start) && unfinished(n)) && old(e) && std::fs::remove_file(e.path()).is_ok()).count()
    };
    let mut n = sweep(data, ".") + programs.map_or(0, |p| sweep(p, ".warden-guard.json."));
    let own = DATA_FOLDERS.iter().filter(|name| !["snapshots", "testlab", "runtime", "helpers", "jobs"].contains(name));
    for dir in own.map(|name| data.join(name)).filter(|d| std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir())) {
        n += sweep(&dir, ".");
        n += entries(&dir).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| sweep(&e.path(), ".")).sum::<usize>();
    }
    n
}

/// Takes the per-data-folder instance lock (`<data>/secrets/wardend.lock`).
/// The returned file must be kept alive for the life of the daemon; the OS
/// releases the lock when the process exits, even after a crash.
pub fn lock_data_dir(data: &Path) -> anyhow::Result<std::fs::File> {
    private_dir(&data.join("secrets"))?;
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
/// folder). Nothing is created: a folder without a lock file is not in use. One that this user may
/// not look into can be, for all anybody here knows.
pub fn data_dir_in_use(data: &Path) -> bool {
    let p = data.join("secrets").join("wardend.lock");
    match std::fs::OpenOptions::new().write(true).open(&p) {
        Ok(f) => matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// Whether this is the data folder of the demo: Demo.ps1 leaves this file in the folder it makes.
/// The demo runs beside the AgentWarden a person uses, and must not take over anything of theirs.
pub fn is_demo(data: &Path) -> bool {
    data.join(".agentwarden-demo").is_file()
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
    pub damaged_sandboxes: RwLock<Vec<DamagedSandbox>>,
    /// The daemon is ending: no agent starts any more (`sandbox::stop_all_agents`).
    pub stopping: AtomicBool,
    /// The daemon no longer listens on its port, or will not in a moment, while connections made
    /// before may still be open. Anybody can listen there from now on.
    pub port_let_go: AtomicBool,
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
        let cfg = crate::follow::read(&data.join("analyzer.json")).map(Option::unwrap_or_default).unwrap_or_else(|told| {
            if let Some(d) = told {
                audit.record(d);
            }
            // Nobody can say whether the person had switched the AI part off: it waits for them.
            AnalyzerConfig { ai_enabled: false, ..Default::default() }
        });
        Ok(Self {
            tokens,
            loopback: RwLock::new(LoopbackCache::default()),
            loopback_busy: Mutex::new(()),
            audit,
            iso,
            sandboxes: RwLock::new(HashMap::new()),
            damaged_sandboxes: RwLock::default(),
            stopping: AtomicBool::new(false),
            port_let_go: AtomicBool::new(false),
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

    /// Sandboxes that could not be opened at this start and whose folder is still there.
    pub fn damaged(&self) -> Vec<DamagedSandbox> {
        self.damaged_sandboxes.read().unwrap().iter().filter(|d| Path::new(&d.folder).is_dir()).cloned().collect()
    }

    /// Saves the alert watcher's settings, and uses them from now on.
    pub fn set_analyzer_cfg(&self, c: AnalyzerConfig) -> anyhow::Result<()> {
        crate::follow::save(&self.data.join("analyzer.json"), &c)?;
        *self.analyzer_cfg.write().unwrap() = c;
        Ok(())
    }

    /// Whether this sandbox may use its proxy's and gateway's ports on 127.0.0.1. On Windows as the
    /// last check found it; on Linux and macOS every one may, and asking starts nothing.
    pub fn loopback_enabled(&self, id: &Identity) -> bool {
        if cfg!(windows) {
            self.loopback.read().unwrap().exempt.contains(&id.sid.to_ascii_lowercase())
        } else {
            self.iso.loopback_enabled(id)
        }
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
            "loopback_enabled": self.loopback_enabled(&m.identity),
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
        // Another user's folder does not say it. (The administrator may look into every folder.)
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let may = |mode| std::fs::set_permissions(d.join("secrets"), std::fs::Permissions::from_mode(mode)).unwrap();
            may(0o000);
            assert!(data_dir_in_use(&d));
            may(0o700);
        }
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

    /// Whoever reads the file meanwhile, or starts after a crash, finds one whole version of it.
    #[test]
    fn a_file_is_replaced_whole_whoever_writes_it() {
        let dir = std::env::temp_dir().join(format!("wardend-atomic-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("x.json");
        write_atomic(&file, &[b'a'; 60_000]).unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let writers: Vec<_> = (0..4u8).map(|n| {
                let file = &file;
                s.spawn(move || (0..40).for_each(|_| write_atomic(file, &vec![b'b' + n; 40_000 + 9_000 * n as usize]).unwrap()))
            }).collect();
            let reader = s.spawn(|| {
                let mut read = 0;
                while !done.load(Ordering::SeqCst) {
                    let Ok(got) = std::fs::read(&file) else { continue };
                    let n = got.first().map_or(0, |b| b - b'a') as usize;
                    assert_eq!(got.len(), if n == 0 { 60_000 } else { 40_000 + 9_000 * (n - 1) });
                    assert!(got.iter().all(|b| *b == got[0]));
                    read += 1;
                }
                read
            });
            writers.into_iter().for_each(|w| w.join().unwrap());
            done.store(true, Ordering::SeqCst);
            assert!(reader.join().unwrap() > 0);
        });
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "nothing else is left behind");
        // A folder that is gone is not waited for: its sandbox is being deleted.
        let t = Instant::now();
        assert!(write_atomic(&dir.join("gone").join("x.json"), b"x").is_err() && t.elapsed() < Duration::from_secs(1));
        // A full disk, in the middle: the old file stays, and nothing else.
        let old = std::fs::read(&file).unwrap();
        for _ in 0..3 {
            let e = replace_with(&file, 0o600, |f| f.write_all(b"half").and(Err(std::io::ErrorKind::StorageFull.into()))).unwrap_err();
            assert_eq!(e.downcast::<std::io::Error>().unwrap().kind(), std::io::ErrorKind::StorageFull);
        }
        assert!(std::fs::read_dir(&dir).unwrap().count() == 1 && std::fs::read(&file).unwrap() == old);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_start_removes_what_an_earlier_run_did_not_finish() {
        let base = std::env::temp_dir().join(format!("wardend-unfinished-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (data, programs) = (base.join("data"), base.join("programs"));
        let put = |p: PathBuf, minutes: u64| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(&p).unwrap();
            f.set_modified(std::time::SystemTime::now() - Duration::from_secs(minutes * 60)).unwrap();
            p
        };
        let tmp = ".sandbox.json.4711-23.tmp";
        let gone = [
            put(data.join(".update.json.1-0.tmp"), 6), put(data.join("guard").join(".state.json.35-7.tmp"), 600), put(data.join("guard").join("sessions").join(tmp), 6),
            put(data.join("sandboxes").join("sb1").join(tmp), 6), put(data.join("secrets").join(".wardend.pid.9-9.tmp"), 6), put(programs.join(".warden-guard.json.15220-4.tmp"), 6),
        ];
        let kept = [
            // Perhaps not finished yet.
            put(data.join("guard").join(".state.json.35-8.tmp"), 1), put(programs.join(".warden-guard.json.15220-5.tmp"), 1),
            // Other names, and other folders.
            put(data.join("guard").join("state.json"), 600), put(data.join("guard").join("state.json.35-7.tmp"), 600), put(data.join(".x.tmp"), 600), put(data.join(".x.1.tmp"), 600),
            put(data.join(".x.a-1.tmp"), 600), put(data.join(".x.1-.tmp"), 600), put(data.join(".x.1-2.tmp.bak"), 600), put(data.join("..1-2.tmp"), 600), put(programs.join(tmp), 600),
            put(data.join("my photos").join(tmp), 600), put(data.join("sandboxes").join("sb1").join("home").join(tmp), 600), put(data.join("snapshots").join("sn1").join(tmp), 600),
        ];
        std::fs::create_dir(data.join(".y.json.1-1.tmp")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(data.join("my photos"), data.join("memory")).unwrap();
            std::os::unix::fs::symlink(data.join("my photos"), data.join("sandboxes").join("sb2")).unwrap();
        }
        assert_eq!(remove_unfinished(&data, Some(&programs)), gone.len());
        assert!(gone.iter().all(|p| !p.exists()));
        for p in kept {
            assert!(p.exists(), "{}", p.display());
        }
        assert_eq!((remove_unfinished(&data, None), remove_unfinished(&base.join("not there"), None)), (0, 0));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Other accounts on the same computer get neither the keys nor the copies of files.
    #[cfg(unix)]
    #[test]
    fn other_users_cannot_open_what_agentwarden_keeps() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let set = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let base = std::env::temp_dir().join(format!("wardend-modes-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // A new data folder, and the folder above it that was not there either.
        let data = base.join("share").join("agentwarden");
        make_data_dir(&data).unwrap();
        assert_eq!((mode(&data), mode(data.parent().unwrap())), (0o700, 0o700));
        // One the person made for it.
        set(&data, 0o755);
        make_data_dir(&data).unwrap();
        assert_eq!(mode(&data), 0o700);
        // One that holds more: only what is AgentWarden's in it, and nothing behind a link.
        let theirs = data.join("my photos");
        for d in [&theirs, &data.join("guard"), &data.join("audit")] {
            std::fs::create_dir(d).unwrap();
            set(d, 0o755);
        }
        std::os::unix::fs::symlink(&theirs, data.join("snapshots")).unwrap();
        set(&data, 0o755);
        make_data_dir(&data).unwrap();
        assert_eq!([&data, &theirs, &data.join("guard"), &data.join("audit")].map(|p| mode(p)), [0o755, 0o755, 0o700, 0o700]);

        // The keys, also over files that an earlier version left open.
        ApiTokens::generate().unwrap().write(&data).unwrap();
        let keys = [ApiTokens::api_path(&data), ApiTokens::analyzer_path(&data), ApiTokens::guard_path(&data)];
        keys.iter().for_each(|k| set(k, 0o644));
        ApiTokens::generate().unwrap().write(&data).unwrap();
        assert_eq!((mode(&data.join("secrets")), keys.map(|k| mode(&k))), (0o700, [0o600; 3]));

        // An AI tool's settings keep the rights they have; a new file is for this user alone.
        let settings = base.join("settings.json");
        write_atomic_as_it_was(&settings, b"{}").unwrap();
        assert_eq!(mode(&settings), 0o600);
        for m in [0o644, 0o600, 0o664, 0o444] {
            set(&settings, m);
            write_atomic_as_it_was(&settings, b"{ }").unwrap();
            assert_eq!(mode(&settings), m, "{m:o}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Saved by several threads at once (every answer of the AI saves its costs): what is in
    /// the file at the end is the newest state, and at no moment half of one.
    #[test]
    fn a_sandbox_saves_its_newest_state_and_never_half_of_it() {
        let dir = std::env::temp_dir().join(format!("wardend-save-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let meta: SandboxMeta = serde_json::from_value(json!({
            "id": "sb1", "name": "Test".repeat(4000), "created": "", "agent": { "kind": "command" }, "identity": { "name": "sb1", "sid": "S-1-15-2-1" },
            "workspace": dir, "grants": [], "network": NetworkPolicy::default(), "gateway": GatewayPolicy::default(), "limits": Limits::default(), "gateway_token": "",
        })).unwrap();
        let sb = Sandbox {
            id: "sb1".into(), dir: dir.clone(), meta: RwLock::new(meta), status: RwLock::default(), agent: Mutex::new(None), connected: watch::channel(true).0,
            tasks: Mutex::default(), watcher: Mutex::new(None), proxy_port: AtomicU16::new(0), gateway_port: AtomicU16::new(0),
        };
        sb.save();
        let file = dir.join("sandbox.json");
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let savers: Vec<_> = (0..4).map(|_| s.spawn(|| for _ in 0..40 {
                sb.meta.write().unwrap().usage.requests += 1;
                sb.save();
            })).collect();
            let reader = s.spawn(|| {
                let mut last = 0;
                while !done.load(Ordering::SeqCst) {
                    let Ok(text) = std::fs::read(&file) else { continue };
                    let m: SandboxMeta = serde_json::from_slice(&text).expect("a whole file");
                    assert!(m.usage.requests >= last, "never an older state after a newer one");
                    last = m.usage.requests;
                }
            });
            savers.into_iter().for_each(|w| w.join().unwrap());
            done.store(true, Ordering::SeqCst);
            reader.join().unwrap();
        });
        let m: SandboxMeta = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!((m.usage.requests, std::fs::read_dir(&dir).unwrap().count()), (160, 1));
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
