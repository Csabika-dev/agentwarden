//! Sandbox orchestration: create / start / pause / terminate / snapshot /
//! restore / revoke / destroy, plus the per-sandbox services (proxy, gateway,
//! filesystem monitor).
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;
use warden_core::event::{Draft, Severity};
use warden_core::platform::{Access, AclReport, Limits, LaunchSpec, PauseFailed, RunningAgent, Sink};
use warden_core::policy::{GatewayPolicy, NetworkPolicy, PathGrant};

use crate::state::{AgentSpec, AppRef, DamagedSandbox, Sandbox, SandboxMeta, SnapInfo};

#[derive(Debug, Deserialize)]
pub struct CreateReq {
    pub name: String,
    pub agent: AgentSpec,
    #[serde(default)]
    pub grants: Vec<PathGrant>,
    pub network: Option<NetworkPolicy>,
    pub gateway: Option<GatewayPolicy>,
    pub limits: Option<Limits>,
    #[serde(default)]
    pub tools: Option<crate::agents::ToolPolicy>,
    #[serde(default)]
    pub mcp: Option<crate::mcp::McpPolicy>,
    #[serde(default)]
    pub profile: Option<crate::setup::ProfileMeta>,
}

#[derive(Debug, Deserialize)]
pub struct PolicyReq {
    pub network: Option<NetworkPolicy>,
    pub gateway: Option<GatewayPolicy>,
    pub grants: Option<Vec<PathGrant>>,
}

fn validate_grant(g: &PathGrant, data: &Path) -> Result<PathBuf> {
    let p = std::fs::canonicalize(&g.path).with_context(|| format!("folder not found: {}", g.path.display()))?;
    if !p.is_dir() {
        bail!("{} is not a folder; grant a folder", g.path.display());
    }
    #[cfg(windows)]
    {
        let s = p.to_string_lossy().to_ascii_lowercase();
        let s = s.trim_start_matches(r"\\?\");
        let forbidden = [r"c:\windows", r"c:\program files", r"c:\programdata"];
        if forbidden.iter().any(|f| s == *f || s.starts_with(&format!("{f}\\"))) || s.len() <= 3 {
            bail!("granting {} is not allowed (system folder or drive root)", g.path.display());
        }
    }
    // Linux and macOS: system folders, the home folder itself, keys and start-up files, and
    // AgentWarden's own folders (fsafe::refused_folder).
    #[cfg(not(windows))]
    if let Some(why) = crate::fsafe::refused_folder(&p, &[data.to_path_buf()]) {
        bail!("granting {} is not allowed: it is {why}", g.path.display());
    }
    if let Ok(d) = std::fs::canonicalize(data) {
        if p.starts_with(&d) || d.starts_with(&p) {
            bail!("granting AgentWarden's own data folder (or a parent of it) is not allowed");
        }
    }
    Ok(p)
}

/// Hosts HTTP clients in the sandbox reach without the proxy: only loopback,
/// where the gateway listens (the proxy refuses loopback destinations).
const NO_PROXY: &str = "127.0.0.1,localhost,::1";

/// HTTP(S)_PROXY value for the per-sandbox loopback TCP proxy. The proxy requires
/// `Proxy-Authorization: Basic base64(warden:<gateway_token>)`, which HTTP clients
/// derive from the userinfo of this URL.
pub(crate) fn proxy_url(gateway_token: &str, port: u16) -> String {
    let mut user_info = String::new();
    for b in gateway_token.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            user_info.push(b as char);
        } else {
            user_info.push_str(&format!("%{b:02X}"));
        }
    }
    format!("http://warden:{user_info}@127.0.0.1:{port}")
}

fn strip_unc(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(r) => PathBuf::from(r),
        None => p,
    }
}

pub fn create(app: &AppRef, req: CreateReq) -> Result<Arc<Sandbox>> {
    create_by(app, req, "user")
}

/// `by`: who the record says made it ("daemon" for the security test's own sandbox).
pub fn create_by(app: &AppRef, mut req: CreateReq, by: &str) -> Result<Arc<Sandbox>> {
    if let Some(n) = req.network.as_mut() {
        n.normalize_rules().map_err(|e| anyhow!("invalid network rule: {e}"))?;
    }
    if let Some(mp) = req.mcp.as_mut() {
        crate::mcp::validate_policy(app, mp)?; // [feature B] before any folder or identity exists, so a bad entry leaves nothing behind
    }
    // Check the grants and the agent before any folder exists, so a refused request
    // leaves nothing behind.
    let mut grants = vec![];
    for g in &req.grants {
        grants.push(PathGrant { path: strip_unc(validate_grant(g, &app.data)?), access: g.access });
    }
    crate::agents::validate_agent(app, &mut req.agent)?;
    let id = warden_core::short_id();
    let dir = app.data.join("sandboxes").join(&id);
    let ws = dir.join("workspace");
    if let Some(mp) = req.mcp.as_ref() {
        // [mcp] a server whose program, files or folders the agent may change is refused.
        let mut writable = vec![ws.clone()];
        writable.extend(grants.iter().filter(|g| g.access == Access::Write).map(|g| g.path.clone()));
        crate::mcp::check_writable(mp, &writable)?;
    }
    for d in ["home", "tmp"] {
        std::fs::create_dir_all(ws.join(d))?;
    }
    // [decoy] fake keys in the sandbox's own home, before anything runs or watches there
    crate::decoy::plant_in_sandbox(app, &ws.join("home"));
    let kind = req.agent.kind.as_str();
    let identity = app.iso.create_identity(&id)?;
    app.iso.grant(&identity, &ws, Access::Write).context("granting the workspace")?;
    for g in &grants {
        app.iso.grant(&identity, &g.path, g.access).with_context(|| format!("granting {}", g.path.display()))?;
    }
    if kind == "reference" {
        app.iso.grant(&identity, &app.agent_dir, Access::Read).context("granting the built-in agent's folder")?;
    }
    crate::agents::grant_runtime(app, &identity, &req.agent)?;
    if let Some(mp) = req.mcp.as_ref() {
        crate::mcp::grant_runtime(app, &identity, mp, &grants)?;
    }
    let mut agent = req.agent.clone();
    if agent.model.is_empty() {
        agent.model = warden_core::pricing::DEFAULT_MODEL.into();
    }
    let meta = SandboxMeta {
        id: id.clone(),
        name: if req.name.trim().is_empty() { format!("Sandbox {id}") } else { req.name.trim().to_string() },
        created: warden_core::now_rfc3339(),
        agent,
        identity,
        workspace: ws,
        grants,
        network: req.network.unwrap_or_default(),
        gateway: req.gateway.unwrap_or_default(),
        limits: req.limits.unwrap_or_default(),
        gateway_token: format!("aw-sbx-{}{}", warden_core::short_id(), warden_core::short_id()),
        snapshots: vec![],
        usage: Default::default(),
        ended_alone: false,
        ext: crate::state::SandboxExt {
            tools: req.tools.unwrap_or_default(),
            mcp: req.mcp.unwrap_or_default(),
            mcp_revoked: false,
            changes: Default::default(),
            profile: req.profile.unwrap_or_default(),
        },
    };
    NOT_STARTED.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone());
    let sb = install(app, dir, meta)?;
    sb.save();
    let m = sb.meta.read().unwrap().clone();
    app.record(Draft::new("sandbox", "sandbox.create", by).sandbox(&id).resource(m.workspace.display().to_string()).permission(if cfg!(windows) { "appcontainer" } else { ISOLATION_LABEL })
        .details(json!({ "name": m.name, "agent": m.agent.kind, "sid": m.identity.sid, "grants": m.grants, "network": m.network, "gateway": m.gateway, "limits": m.limits })));
    Ok(sb)
}

/// Registers a sandbox and starts its services (also used on daemon restart).
pub fn install(app: &AppRef, dir: PathBuf, meta: SandboxMeta) -> Result<Arc<Sandbox>> {
    let (tx, _) = watch::channel(meta.network.connected);
    let sb = Arc::new(Sandbox {
        id: meta.id.clone(),
        dir,
        meta: RwLock::new(meta),
        status: RwLock::new("created".into()),
        agent: Mutex::new(None),
        connected: tx,
        tasks: Mutex::new(vec![]),
        watcher: Mutex::new(None),
        proxy_port: AtomicU16::new(0),
        gateway_port: AtomicU16::new(0),
    });
    crate::services::start(app, &sb)?;
    start_fs_watch(app, &sb);
    app.sandboxes.write().unwrap().insert(sb.id.clone(), sb.clone());
    Ok(sb)
}

/// Opens the sandboxes of earlier runs. One that cannot be opened is not left out in silence:
/// it is listed with the reason, and its folder stays as it is.
pub fn load_all(app: &AppRef) {
    let root = app.data.join("sandboxes");
    let Ok(rd) = std::fs::read_dir(&root) else { return };
    let mut damaged = vec![];
    for e in rd.flatten() {
        if let Err((name, reason)) = load_one(app, &e.path()) {
            let folder = e.path().display().to_string();
            eprintln!("could not open the sandbox in {folder}: {reason}");
            damaged.push(DamagedSandbox { id: e.file_name().to_string_lossy().into_owned(), name, folder, reason, ts: warden_core::now_rfc3339() });
        }
    }
    *app.damaged_sandboxes.write().unwrap() = damaged;
}

/// Opens the sandbox in `dir`, if there is one. Otherwise: its name, as far as that can still
/// be read, and what is wrong.
fn load_one(app: &AppRef, dir: &Path) -> std::result::Result<(), (String, String)> {
    const KEPT: &str = "sandbox.json.bad";
    let file = dir.join("sandbox.json");
    let bytes = match read_patiently(&file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Set aside at an earlier start. With neither file it is no sandbox: making one
            // was broken off before there was anything in it.
            let Ok(b) = std::fs::read(dir.join(KEPT)) else { return Ok(()) };
            let what = serde_json::from_slice::<SandboxMeta>(&b).err().map_or("Its settings file was set aside.".into(), |e| what_is_wrong(&b, &e));
            return Err((name_in(&b), format!("{what} It is kept as {KEPT}.")));
        }
        Err(e) => return Err((String::new(), format!("Its settings file could not be read: {e}."))),
    };
    let e = match serde_json::from_slice::<SandboxMeta>(&bytes) {
        Ok(meta) => {
            let name = meta.name.clone();
            // Every start saves a checkpoint, or notes that it could not.
            let ran = !meta.ext.changes.checkpoints.is_empty();
            let end = if meta.ended_alone { "exited" } else { "stopped" };
            if !ran {
                NOT_STARTED.lock().unwrap_or_else(|e| e.into_inner()).insert(meta.id.clone());
            }
            let sb = install(app, dir.to_path_buf(), meta).map_err(|e| (name, format!("Its settings file is fine, but AgentWarden could not set the sandbox up: {e:#}.")))?;
            if ran {
                sb.set_status(end);
            }
            return Ok(());
        }
        Err(e) => e,
    };
    let name = name_in(&bytes);
    // A whole file that still names this sandbox was not cut short by a crash. Another version
    // wrote it, or somebody changed it by hand: it stays in place for them.
    if serde_json::from_slice::<serde_json::Value>(&bytes).is_ok_and(|v| v["id"].as_str().is_some_and(|id| dir.ends_with(id))) {
        return Err((name, format!("This version of AgentWarden cannot use its settings file: {e}.")));
    }
    let mut kept = KEPT.to_string();
    if dir.join(&kept).exists() {
        kept += &chrono::Utc::now().format("-%Y%m%d-%H%M%S").to_string();
    }
    let moved = std::fs::rename(&file, dir.join(&kept)).is_ok();
    app.record(Draft::new("health", "health.file_damaged", "daemon").resource("sandbox.json").severity(Severity::Medium)
        .details(json!({ "file": "sandbox.json", "error": e.to_string(), "kept_as": moved.then_some(&kept), "folder": dir, "name": name })));
    let what = what_is_wrong(&bytes, &e);
    Err((name, if moved { format!("{what} It is kept as {kept}.") } else { what }))
}

#[cfg(test)]
mod load_tests;

/// Reads a file that another program may hold for a moment (a backup, a virus scanner).
fn read_patiently(file: &Path) -> std::io::Result<Vec<u8>> {
    let mut tries = 0;
    loop {
        match std::fs::read(file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && tries < 10 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

fn what_is_wrong(bytes: &[u8], e: &serde_json::Error) -> String {
    // After a power cut, a file can have its length and hold nothing but zeros.
    if bytes.iter().all(|b| *b == 0 || b.is_ascii_whitespace()) {
        "Its settings file is empty.".into()
    } else if e.is_eof() {
        "Its settings file ends in the middle.".into()
    } else {
        format!("Its settings file is damaged in line {}.", e.line())
    }
}

/// The sandbox's name, as far as a damaged file still says it.
fn name_in(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let after = text.split_once("\"name\"").and_then(|(_, rest)| rest.trim_start().strip_prefix(':'));
    after.and_then(|rest| serde_json::Deserializer::from_str(rest).into_iter::<String>().next()?.ok()).unwrap_or_default()
}

fn find_in_path(exe: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join(exe)).find(|f| f.is_file()))
}

/// Whether `p` itself is a link: a junction, mount point or symbolic link (std
/// reports every reparse point that leads to another name as a symlink; OneDrive
/// placeholders are not links). Missing paths are not.
fn is_link(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

/// Paths AgentWarden itself grants, writes, creates or moves files in when the
/// sandbox starts: the workspace and what it writes there, the folder grants and
/// the project folder. The agent can change all of them.
fn start_paths(m: &SandboxMeta) -> Vec<PathBuf> {
    let ws = &m.workspace;
    let mut out = vec![ws.clone(), ws.join("home"), ws.join("tmp"), ws.join("task.txt")];
    out.extend(crate::agents::workspace_paths(m));
    out.extend(m.grants.iter().map(|g| g.path.clone()));
    out.extend(m.agent.project.clone());
    out
}

/// Folders the sandbox may write (and so turn parts of into links): its workspace
/// and its write grants.
fn writable_roots(m: &SandboxMeta) -> Vec<PathBuf> {
    let mut out = vec![m.workspace.clone()];
    out.extend(m.grants.iter().filter(|g| g.access == Access::Write).map(|g| g.path.clone()));
    out
}

/// The first link on the way to `p`: `p` itself or any folder above it, as far up
/// as the folders lie inside one of `roots` (the folders the sandbox may change).
/// Checking only the last part is not enough: Windows follows a junction anywhere
/// in a path, so with a write grant on C:\code and a read grant on C:\code\lib\x
/// the agent could turn C:\code\lib into a link.
fn link_on_the_way(p: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    p.ancestors().take_while(|a| roots.iter().any(|r| a.starts_with(r))).find(|a| is_link(a)).map(Path::to_path_buf)
}

/// Refuses to start when one of [`start_paths`] has been replaced by a link, or
/// lies in a folder that has (see [`link_on_the_way`]).
///
/// The agent may change everything in its workspace and in the folders it may
/// write, which includes deleting a folder's contents and turning the folder into
/// a junction to somewhere else. Windows only lets a sandbox make a junction to a
/// place it may write at that moment, but the target is stored as text: a drive
/// letter in it (such as the project drive) can lead to another folder later.
/// AgentWarden runs as you, so following such a link would grant or write in a
/// folder the sandbox was never given. It never does; it stops and says so.
fn refuse_links(app: &AppRef, sb: &Arc<Sandbox>, m: &SandboxMeta) -> Result<()> {
    let roots = writable_roots(m);
    let Some(p) = start_paths(m).into_iter().find_map(|p| if is_link(&p) { Some(p) } else { link_on_the_way(&p, &roots) }) else { return Ok(()) };
    let target = std::fs::read_link(&p).ok();
    app.record(Draft::new("sandbox", "sandbox.tamper", "daemon").sandbox(&sb.id).resource(p.display().to_string()).result("denied").severity(Severity::High)
        .details(json!({ "path": p, "link_target": target, "started": false,
            "message": "a folder or file AgentWarden manages for this sandbox was replaced by a link (junction or symbolic link) to somewhere else; AgentWarden did not follow it and did not start the agent" })));
    bail!(
        "{} has been replaced by a link (a junction or symbolic link) to somewhere else, which the agent may have made to reach other folders. \
         AgentWarden did not follow it and did not start the agent. Remove the link (or delete this sandbox) and start again.",
        p.display()
    )
}

/// How the agent is isolated, as the audit log names it.
#[cfg(windows)]
const ISOLATION_LABEL: &str = "appcontainer:no-capabilities";
#[cfg(target_os = "macos")]
const ISOLATION_LABEL: &str = "macos:seatbelt";
#[cfg(all(not(windows), not(target_os = "macos")))]
const ISOLATION_LABEL: &str = "linux:namespaces+seccomp";

/// Where Windows PowerShell looks for its commands in a sandbox: in its own folder first, then in
/// the one for all other modules. Without this it takes the computer's list, and other programs put
/// theirs there: Azure's are dozens of large ones. What PowerShell knows about them from earlier is
/// closed to a sandbox, so it read them all again for every command, for 16 to 38 seconds, and in
/// the end did not even find `Write-Output`.
#[cfg(windows)]
pub fn powershell_modules(sysroot: &str) -> (String, String) {
    let programs = std::env::var("ProgramFiles").unwrap_or_else(|_| format!(r"{}\Program Files", sysroot.chars().take(2).collect::<String>()));
    ("PSModulePath".into(), format!(r"{sysroot}\System32\WindowsPowerShell\v1.0\Modules;{programs}\WindowsPowerShell\Modules"))
}

/// The operating system's part of the agent's environment, and the Node.js to use.
#[cfg(windows)]
fn os_env(app: &AppRef, ws: &Path, home: &Path) -> (Vec<(String, String)>, Option<PathBuf>) {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let node = app.node.clone().or_else(|| find_in_path("node.exe"));
    let mut path = vec![format!(r"{sysroot}\System32"), sysroot.clone(), format!(r"{sysroot}\System32\Wbem"), format!(r"{sysroot}\System32\WindowsPowerShell\v1.0")];
    if let Some(n) = node.as_ref().and_then(|n| n.parent()) {
        path.push(n.display().to_string());
    }
    let mut env: Vec<(String, String)> = vec![
        ("SystemRoot".into(), sysroot.clone()),
        ("windir".into(), sysroot.clone()),
        ("SystemDrive".into(), sysroot.chars().take(2).collect()),
        ("ComSpec".into(), format!(r"{sysroot}\System32\cmd.exe")),
        ("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC;.PS1".into()),
        ("PATH".into(), path.join(";")),
        powershell_modules(&sysroot),
        ("USERPROFILE".into(), home.display().to_string()),
        ("HOME".into(), home.display().to_string()),
        ("TEMP".into(), ws.join("tmp").display().to_string()),
        ("TMP".into(), ws.join("tmp").display().to_string()),
        ("NUMBER_OF_PROCESSORS".into(), std::env::var("NUMBER_OF_PROCESSORS").unwrap_or_else(|_| "1".into())),
        ("PROCESSOR_ARCHITECTURE".into(), std::env::var("PROCESSOR_ARCHITECTURE").unwrap_or_else(|_| "AMD64".into())),
    ];
    // AppContainer process creation needs the real per-user profile locations.
    for k in ["LOCALAPPDATA", "APPDATA"] {
        if let Ok(v) = std::env::var(k) {
            env.push((k.into(), v));
        }
    }
    (env, node)
}

/// Linux and macOS: a plain POSIX environment. The sandbox can read the system folders, so
/// the usual PATH works; HOME and TMPDIR are in the workspace (on Linux the only writable
/// place besides the sandbox's private /tmp; on macOS the only writable place at all).
#[cfg(not(windows))]
fn os_env(app: &AppRef, ws: &Path, home: &Path) -> (Vec<(String, String)>, Option<PathBuf>) {
    let node = app.node.clone().or_else(|| find_in_path("node"));
    // macOS: Homebrew's folder (Apple silicon) and the system's sbin folders, as Terminal has them.
    let mut path: Vec<String> = if cfg!(target_os = "macos") {
        ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(String::from).to_vec()
    } else {
        ["/usr/local/bin", "/usr/bin", "/bin"].map(String::from).to_vec()
    };
    if let Some(n) = node.as_ref().and_then(|n| n.parent()) {
        path.insert(0, n.display().to_string());
    }
    let mut env: Vec<(String, String)> = vec![
        ("PATH".into(), path.join(":")),
        ("HOME".into(), home.display().to_string()),
        ("TMPDIR".into(), ws.join("tmp").display().to_string()),
        ("TEMP".into(), ws.join("tmp").display().to_string()),
        ("TMP".into(), ws.join("tmp").display().to_string()),
        // Output is read as text; programs that honour TERM keep colour codes out of it.
        ("TERM".into(), "dumb".into()),
        ("LANG".into(), std::env::var("LANG").unwrap_or_else(|_| if cfg!(target_os = "macos") { "en_US.UTF-8" } else { "C.UTF-8" }.into())),
        ("SHELL".into(), "/bin/sh".into()),
    ];
    for k in ["USER", "LOGNAME", "TZ", "LC_ALL"] {
        if let Ok(v) = std::env::var(k) {
            env.push((k.into(), v));
        }
    }
    (env, node)
}

pub fn start(app: &AppRef, sb: &Arc<Sandbox>, task: Option<String>) -> Result<()> {
    // [lockdown] also for callers that do not come through the API's gate
    if crate::lockdown::is_on(app) {
        bail!("Lockdown is on: no agent can be started until you end it");
    }
    if app.stopping.load(Ordering::SeqCst) {
        bail!("AgentWarden is stopping: no agent can be started");
    }
    if sb.running_agent().map(|a| a.alive()).unwrap_or(false) {
        bail!("the agent is already running");
    }
    let m = {
        let mut m = sb.meta.write().unwrap();
        if let Some(t) = task.filter(|t| !t.trim().is_empty()) {
            m.agent.task = t;
        }
        m.ended_alone = false;
        m.clone()
    };
    sb.save();
    let (pid, cmdline) = launch(app, sb, &m).map_err(|e| {
        // What did not start leaves a trace too, with the reason.
        let mut why = json!(format!("{e:#}"));
        crate::gateway::redact(&mut why, &mut Default::default());
        app.record(Draft::new("sandbox", "sandbox.start_failed", "daemon").sandbox(&sb.id).result("error").severity(Severity::Low).details(json!({ "reason": why, "agent": m.agent.kind })));
        e
    })?;
    // [lockdown] The emergency stop may have been pressed while this agent was being set
    // up: it found nothing to freeze here then. Stop the agent before it does anything.
    if crate::lockdown::runs_again(app, sb) {
        if terminate(app, sb, "lockdown was started while this agent was starting", "user").is_err() {
            let _ = pause(app, sb, "emergency lockdown", "user");
        }
        bail!("Lockdown is on: the agent was stopped again before it could do anything. End lockdown first, then start it");
    }
    // The same for a daemon that began to stop meanwhile (see `stop_all_agents`).
    if app.stopping.load(Ordering::SeqCst) {
        let _ = terminate(app, sb, "AgentWarden was stopping while this agent was starting", "daemon");
        bail!("AgentWarden is stopping: the agent was stopped again");
    }
    // [mcp] the audit log is permanent: known secret formats in the command line are removed first.
    let mut logged = serde_json::Value::String(cmdline);
    crate::gateway::redact(&mut logged, &mut Default::default());
    let mut cmdline = logged.as_str().unwrap_or_default().to_string();
    if m.gateway_token.len() >= 8 {
        cmdline = cmdline.replace(&m.gateway_token, "[REDACTED:sandbox_token]");
    }
    app.record(Draft::new("sandbox", "sandbox.start", by_whom(&sb.id)).sandbox(&m.id).resource(cmdline).permission(ISOLATION_LABEL)
        .details(json!({ "pid": pid, "agent": m.agent.kind, "model": m.agent.model, "task": m.agent.task.chars().take(2000).collect::<String>() })));
    Ok(())
}

/// Who starts, resumes or deletes this sandbox. The security test does that with its own.
fn by_whom(id: &str) -> &'static str {
    if crate::testlab::is_lab(id) { "daemon" } else { "user" }
}

/// The agent's program ended by itself. The sandbox's file keeps that: after a restart of
/// AgentWarden the list would call it "stopped" otherwise.
pub fn ended_alone(sb: &Sandbox) {
    sb.set_status("exited");
    sb.meta.write().unwrap().ended_alone = true;
    sb.save();
}

/// Sets the sandbox up for `m` and starts the agent in it: its process id and the command line.
fn launch(app: &AppRef, sb: &Arc<Sandbox>, m: &SandboxMeta) -> Result<(u32, String)> {
    let ws = &m.workspace;
    // No agent process is running now, so nothing can swap these paths between this
    // check and AgentWarden's own work on them below.
    refuse_links(app, sb, m)?;
    crate::agents::revoke_legacy_node_grant(app, &m.identity, &m.agent);
    // Re-apply the sandbox's own grants before every start. SET_ACCESS replaces
    // the ACE, so sandboxes created by older builds (FILE_ALL_ACCESS, which
    // includes WRITE_DAC/WRITE_OWNER) are downgraded to the current rights.
    app.iso.grant(&m.identity, ws, Access::Write).context("granting the workspace")?;
    if m.agent.kind == "reference" {
        app.iso.grant(&m.identity, &app.agent_dir, Access::Read).context("granting the built-in agent's folder")?;
    }
    for g in m.grants.iter().filter(|g| g.path.exists()) {
        app.iso.grant(&m.identity, &g.path, g.access).with_context(|| format!("granting {}", g.path.display()))?;
    }
    crate::agents::grant_runtime(app, &m.identity, &m.agent)?;
    crate::mcp::grant_runtime(app, &m.identity, &m.ext.mcp, &m.grants)?;
    std::fs::write(ws.join("task.txt"), &m.agent.task)?;
    let pp = sb.proxy_port.load(Ordering::Relaxed);
    let gp = sb.gateway_port.load(Ordering::Relaxed);
    let home = ws.join("home");
    let (mut env, node) = os_env(app, ws, &home);
    // Claude Code and command-line agents get theirs in `prepare_launch`.
    #[cfg(not(windows))]
    let node = match node {
        Some(n) if !crate::agents::BRIDGED_KINDS.contains(&m.agent.kind.as_str()) => match crate::agents::node_for_sandbox(app, &m.identity, &n, &mut env) {
            Ok(n) => Some(n),
            Err(e) if m.agent.kind == "reference" => return Err(e.context("Node.js could not be prepared for this sandbox")),
            Err(e) => {
                app.record(Draft::new("tool", "tool.setup_warning", "daemon").sandbox(&m.id).severity(Severity::Low)
                    .details(json!({ "message": format!("Node.js could not be prepared for this sandbox, so node will not work inside it: {e:#}") })));
                None
            }
        },
        n => n,
    };
    env.extend::<Vec<(String, String)>>(vec![
        ("WARDEN_SANDBOX_ID".into(), m.id.clone()),
        ("WARDEN_WORKSPACE".into(), ws.display().to_string()),
        ("WARDEN_TASK_FILE".into(), ws.join("task.txt").display().to_string()),
        ("WARDEN_GATEWAY_PIPE".into(), sb.gateway_pipe()),
        ("WARDEN_PROXY_PIPE".into(), sb.proxy_pipe()),
        ("WARDEN_MODEL".into(), m.agent.model.clone()),
        ("ANTHROPIC_API_KEY".into(), m.gateway_token.clone()),
        ("ANTHROPIC_BASE_URL".into(), format!("http://127.0.0.1:{gp}")),
        ("HTTP_PROXY".into(), proxy_url(&m.gateway_token, pp)),
        ("HTTPS_PROXY".into(), proxy_url(&m.gateway_token, pp)),
        // The gateway (ANTHROPIC_BASE_URL) is on loopback, which the proxy always
        // refuses; clients must reach it directly.
        ("NO_PROXY".into(), NO_PROXY.into()),
    ]);
    // Node looks at every folder above a script unless told to keep paths as written, and the sandbox
    // may not even look at C:\: without this a plain "node my-agent.js" ends at once with EPERM.
    #[cfg(windows)]
    if m.agent.kind == "command" {
        env.push(("NODE_OPTIONS".into(), "--preserve-symlinks --preserve-symlinks-main".into()));
    }
    let cmdline = match m.agent.kind.as_str() {
        "reference" => {
            let node = node.ok_or_else(|| anyhow!("Node.js was not found; install Node.js to run the built-in agent"))?;
            // --preserve-symlinks*: Node otherwise realpath()s every path component,
            // and the AppContainer may not even read attributes of C:\.
            #[cfg(windows)]
            let line = format!("\"{}\" --preserve-symlinks --preserve-symlinks-main \"{}\"", node.display(), app.agent_dir.join("agent.mjs").display());
            // Linux and macOS run the line with /bin/sh: POSIX quoting (a data folder in
            // "Application Support" has a space, and a name may hold $ or a quote).
            #[cfg(not(windows))]
            let line = format!("{} --preserve-symlinks --preserve-symlinks-main {}", crate::agents::quote_arg(&node.display().to_string()), crate::agents::quote_arg(&app.agent_dir.join("agent.mjs").display().to_string()));
            line
        }
        #[cfg(not(windows))]
        "command" => node.as_ref().map_or_else(|| m.agent.command.clone(), |n| crate::agents::with_node(app, &m.agent.command, n)),
        _ => m.agent.command.clone(),
    };
    let mut cmdline = cmdline;
    let mut cwd = ws.clone();
    crate::agents::prepare_launch(app, sb, m, &mut cmdline, &mut cwd, &mut env)?;
    // From here on a failure must not leave the project drive of prepare_launch behind.
    let undo = |e: anyhow::Error| {
        crate::agents::agent_exited(&m.id);
        e
    };
    // [feature C] Checkpoint last, so files AgentWarden itself writes for the run
    // (task.txt, agent settings) are part of it and never show up as agent changes.
    crate::changes::before_start(app, sb).map_err(undo)?;
    let sid = m.id.clone();
    let agent_label = match m.agent.kind.as_str() {
        "reference" => "reference-claude".to_string(),
        "command" => m.agent.command.split_whitespace().next().unwrap_or("command").rsplit(['\\', '/']).next().unwrap_or("command").trim_matches('"').to_string(),
        other => other.to_string(),
    };
    let app2 = app.clone();
    let sink: Sink = Arc::new(move |d: Draft| {
        let mut d = d;
        if d.agent_id.is_none() {
            d.agent_id = Some(agent_label.clone());
        }
        let ev = app2.record(d);
        if ev.action == "sandbox.exited" {
            crate::agents::agent_exited(&sid); // [feature A] removes the project drive letter
            // Unless the agent runs again by now: this is about the run before.
            if let Some(sb) = app2.sandbox(&sid).filter(|sb| !sb.running_agent().is_some_and(|a| a.alive())) {
                // It was stopped, or its sandbox is gone: that stays the last word.
                if !matches!(sb.status().as_str(), "destroyed" | "stopped") {
                    ended_alone(&sb);
                }
                drop_questions(&app2, &sb, "the agent ended");
            }
        }
    });
    // From here on a change in its folders can be the agent's.
    NOT_STARTED.lock().unwrap_or_else(|e| e.into_inner()).remove(&sb.id);
    let agent = app.iso.launch(&m.identity, LaunchSpec { sandbox_id: m.id.clone(), cmdline: cmdline.clone(), cwd, env, limits: m.limits.clone() }, sink).map_err(undo)?;
    let pid = agent.pid();
    *sb.agent.lock().unwrap() = Some(agent);
    sb.set_status("running");
    Ok((pid, cmdline))
}

/// Pauses the agent. If the platform could not suspend every process it has
/// terminated the agent instead (fail closed); that is recorded here and the
/// error is returned.
fn pause_agent(app: &AppRef, sb: &Arc<Sandbox>, a: &Arc<dyn RunningAgent>, reason: &str, by: &str) -> Result<()> {
    let Err(e) = a.pause() else { return Ok(()) };
    let pf = e.downcast_ref::<PauseFailed>().cloned();
    // Belt and braces: make sure nothing keeps running behind a failed pause.
    let killed = pf.as_ref().map(|p| p.terminated).unwrap_or(false) || a.terminate().is_ok();
    if killed {
        sb.set_status("stopped");
    }
    app.record(Draft::new("control", "sandbox.terminate", by).sandbox(&sb.id).result(if killed { "ok" } else { "error" }).severity(Severity::Critical)
        .details(json!({
            "reason": if killed { format!("pause failed, terminated instead (fail closed); pause requested by {by}: {reason}") }
                      else { format!("pause failed AND the agent could not be terminated; it may still be running; pause requested by {by}: {reason}") },
            "pause_error": format!("{e:#}"), "terminated": killed })));
    Err(e)
}

pub fn pause(app: &AppRef, sb: &Arc<Sandbox>, reason: &str, by: &str) -> Result<()> {
    let a = sb.running_agent().filter(|a| a.alive()).ok_or_else(|| anyhow!("no running agent"))?;
    // Idempotent: the platform never stacks suspensions; just note the extra request.
    let already = sb.status() == "paused";
    pause_agent(app, sb, &a, reason, by)?;
    sb.set_status("paused");
    notify_network_watchers(sb);
    let sev = if already { Severity::Info } else if by == "analyzer" { Severity::High } else { Severity::Info };
    app.record(Draft::new("control", "sandbox.pause", by).sandbox(&sb.id).severity(sev).details(json!({ "reason": reason, "already_paused": already })));
    Ok(())
}

pub fn resume(app: &AppRef, sb: &Arc<Sandbox>) -> Result<()> {
    let a = sb.running_agent().filter(|a| a.alive()).ok_or_else(|| anyhow!("no running agent"))?;
    if sb.status() != "paused" {
        // Idempotent: nothing to resume. (Do not undo a pause held by a running restore.)
        return Ok(());
    }
    // [lockdown] frozen stays frozen until the emergency stop has been ended
    if crate::lockdown::is_on(app) {
        bail!("Lockdown is on: end it first, then resume this agent");
    }
    a.resume()?;
    sb.set_status("running");
    // [lockdown] pressed in this very moment: it found this sandbox still paused and left
    // it at that. Freeze it again (if that fails, `pause` stops the agent).
    if crate::lockdown::runs_again(app, sb) {
        let _ = pause(app, sb, "emergency lockdown", "user");
        bail!("Lockdown is on: end it first, then resume this agent");
    }
    notify_network_watchers(sb);
    app.record(Draft::new("control", "sandbox.resume", by_whom(&sb.id)).sandbox(&sb.id));
    Ok(())
}

/// Wakes the proxy/gateway connection watchers so they re-check whether the
/// sandbox may still use the network (e.g. after a pause). The value is the
/// unchanged policy; only the notification matters.
fn notify_network_watchers(sb: &Arc<Sandbox>) {
    let connected = sb.meta.read().unwrap().network.connected;
    let _ = sb.connected.send(connected);
}

/// How long AgentWarden waits for an agent's programs to be gone after it has ended them.
const GONE_WITHIN: Duration = Duration::from_secs(2);

/// Ends every program of the agent and waits until they are gone. The kill itself returns a
/// moment earlier (on Linux up to 0.1 s), and undo, restore, a new start and the removal of the
/// sandbox all ask whether the agent still runs: nothing may say "stopped" before that is true.
fn end_agent(sb: &Sandbox) -> Result<()> {
    let Some(a) = sb.running_agent().filter(|a| a.alive()) else { return Ok(()) };
    a.terminate()?;
    let wait = || {
        let until = Instant::now() + GONE_WITHIN;
        while a.alive() {
            if Instant::now() >= until {
                // Counted before it is said: the notice that the last one ended can get lost.
                return a.stats().active_processes == 0;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    };
    // The API's "stop" runs on a thread that answers requests. What else waits for that thread
    // goes on on another one meanwhile.
    let gone = match tokio::runtime::Handle::try_current() {
        Ok(h) if a.alive() && h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(wait),
        _ => wait(),
    };
    if !gone {
        bail!("{} of its programs still run {} seconds after AgentWarden ended them. Try again in a moment", a.stats().active_processes, GONE_WITHIN.as_secs());
    }
    Ok(())
}

/// Audit details for an AclReport (empty object when there is nothing to say).
fn acl_details(path: &Path, r: &AclReport) -> serde_json::Value {
    json!({ "path": path, "repaired": r.repaired, "repaired_count": r.repaired_count, "warnings": r.warnings })
}

fn acl_noteworthy(r: &AclReport) -> bool {
    r.repaired_count > 0 || !r.warnings.is_empty()
}

/// Takes back the open questions of an agent that is stopped or cut off, or has ended. They must
/// not stay on the screen, and a yes that comes later must not count, least of all "always".
fn drop_questions(app: &AppRef, sb: &Sandbox, why: &str) {
    crate::asks::cancel_for(app, &sb.id, why);
    crate::approvals::cancel_for(app, &sb.id, why);
}

pub fn terminate(app: &AppRef, sb: &Arc<Sandbox>, reason: &str, by: &str) -> Result<()> {
    const WHY: &str = "the agent was stopped";
    drop_questions(app, sb, WHY);
    let ran = sb.running_agent().is_some_and(|a| a.alive());
    if let Err(e) = end_agent(sb) {
        app.record(Draft::new("control", "sandbox.terminate", by).sandbox(&sb.id).result("error").severity(Severity::Critical)
            .details(json!({ "reason": format!("{reason}, but the agent could not be stopped; it may still be running"), "error": format!("{e:#}") })));
        return Err(e);
    }
    // One that had ended by itself before this was not stopped: that stays the last word.
    if ran || sb.status() != "exited" {
        sb.set_status("stopped");
        if std::mem::take(&mut sb.meta.write().unwrap().ended_alone) {
            sb.save();
        }
    }
    drop_questions(app, sb, WHY); // what it asked while it was being stopped
    app.record(Draft::new("control", "sandbox.terminate", by).sandbox(&sb.id).severity(if by == "analyzer" { Severity::Critical } else { Severity::Info }).details(json!({ "reason": reason })));
    Ok(())
}

/// Stops every running agent, each with a record, because the daemon is about to end. On macOS
/// nothing else would: the system keeps no list of a sandbox's processes that ends with the
/// daemon, as a Windows job or the Linux helper does, so an agent would go on unwatched. From
/// here on no agent starts. Returns how many could not be stopped (recorded by `terminate`).
pub fn stop_all_agents(app: &AppRef, reason: &str) -> usize {
    app.stopping.store(true, Ordering::SeqCst);
    let running: Vec<Arc<Sandbox>> = app.sandboxes.read().unwrap().values().filter(|sb| sb.running_agent().is_some_and(|a| a.alive())).cloned().collect();
    // All at once: whoever stops the daemon does not wait long for it.
    std::thread::scope(|s| {
        let each: Vec<_> = running.iter().map(|sb| s.spawn(move || terminate(app, sb, reason, "daemon").is_err())).collect();
        each.into_iter().map(|t| t.join().unwrap_or(true)).filter(|failed| *failed).count()
    })
}

pub fn set_connected(app: &AppRef, sb: &Arc<Sandbox>, connected: bool) {
    sb.meta.write().unwrap().network.connected = connected;
    sb.save();
    let _ = sb.connected.send(connected);
    app.record(Draft::new("control", if connected { "network.reconnect" } else { "network.disconnect" }, "user").sandbox(&sb.id)
        .severity(Severity::Info).details(json!({ "connected": connected, "message": if connected { "network access restored (policy still applies)" } else { "all sandbox network access cut, open connections closed" } })));
}

/// What taking a folder back from a running agent does, as each system does it.
#[cfg(windows)]
const REVOKE_NOTE: &str = "Windows checks access when a file is opened; handles the agent already holds stay valid until closed. Stop the agent for a hard stop.";
#[cfg(target_os = "linux")]
const REVOKE_NOTE: &str = "Linux takes the folders out of the running sandbox at once; files the agent has open stay open until it closes them. Stop the agent for a hard stop.";
#[cfg(not(any(windows, target_os = "linux")))]
const REVOKE_NOTE: &str = "macOS cannot change the rules of a running sandbox: an agent that runs now keeps its folders until it stops. Stop the agent for a hard stop.";

pub fn revoke(app: &AppRef, sb: &Arc<Sandbox>) -> Result<()> {
    drop_questions(app, sb, "the agent's permissions were taken back");
    let (identity, grants) = {
        let mut m = sb.meta.write().unwrap();
        // [mcp] set first, so no MCP server is prepared or started from now on.
        m.ext.mcp_revoked = true;
        (m.identity.clone(), m.grants.clone())
    };
    let mut errors = vec![];
    // [mcp] the MCP servers hold folder access of their own (their own sandbox
    // identities): stop them, close the agent's connection points to them, and
    // take that access back. They stay off until the user turns them back on.
    let mcp_errors = crate::mcp::host::release(app, &sb.id, &sb.dir);
    errors.extend(mcp_errors.iter().map(|e| format!("MCP server access: {e}")));
    let (mut revoked, mut still_granted, mut acl) = (vec![], vec![], vec![]);
    for g in &grants {
        match app.iso.revoke(&identity, &g.path) {
            Ok(r) => {
                if acl_noteworthy(&r) {
                    acl.push(acl_details(&g.path, &r));
                }
                revoked.push(g.clone());
            }
            Err(e) => {
                errors.push(format!("{}: {e:#}", g.path.display()));
                still_granted.push(g.clone());
            }
        }
    }
    {
        let mut m = sb.meta.write().unwrap();
        // Grants whose revoke failed stay listed: the access may still be in place.
        m.grants = still_granted.clone();
        m.network.connected = false;
        m.gateway.enabled = false;
    }
    sb.save();
    let _ = sb.connected.send(false);
    let tampered = acl.iter().any(|a| a["repaired_count"].as_u64().unwrap_or(0) > 0);
    app.record(Draft::new("control", "sandbox.revoke", "user").sandbox(&sb.id)
        .result(if errors.is_empty() { "ok" } else { "error" })
        .severity(if errors.is_empty() && !tampered { Severity::Medium } else { Severity::High })
        .details(json!({ "revoked_grants": revoked, "still_granted": still_granted, "network": "disconnected", "ai_api": "disabled", "mcp_servers": "stopped and switched off", "errors": errors,
            "permissions": acl,
            "permissions_note": if tampered { "the sandbox had created files or folders with permissions of its own (see permissions.repaired); they were reset to inherit from their folder" } else { "" },
            "note": REVOKE_NOTE })));
    start_fs_watch(app, sb);
    if !errors.is_empty() {
        bail!("network and AI access were cut and MCP servers were stopped, but some folder permissions could not be fully revoked: {}", errors.join("; "));
    }
    Ok(())
}

pub fn update_policy(app: &AppRef, sb: &Arc<Sandbox>, mut req: PolicyReq) -> Result<()> {
    if let Some(n) = req.network.as_mut() {
        n.normalize_rules().map_err(|e| anyhow!("invalid network rule: {e}"))?;
    }
    let identity = sb.meta.read().unwrap().identity.clone();
    let mut acl = vec![];
    if let Some(new_grants) = &req.grants {
        let mut validated = vec![];
        for g in new_grants {
            validated.push(PathGrant { path: strip_unc(validate_grant(g, &app.data)?), access: g.access });
        }
        // Keep meta.grants equal to what is really applied at every step, so a
        // partial failure never leaves an ACL grant that revoke/destroy cannot see.
        let old = sb.meta.read().unwrap().grants.clone();
        let mut actual: Vec<PathGrant> = old.clone();
        let mut err: Option<anyhow::Error> = None;
        for g in &old {
            if !validated.iter().any(|n| n.path == g.path && n.access == g.access) {
                match app.iso.revoke(&identity, &g.path) {
                    Ok(r) => {
                        if acl_noteworthy(&r) {
                            acl.push(acl_details(&g.path, &r));
                        }
                        actual.retain(|a| !(a.path == g.path && a.access == g.access))
                    }
                    Err(e) => {
                        err = Some(e.context(format!("revoking {}", g.path.display())));
                        break;
                    }
                }
            }
        }
        if err.is_none() {
            for g in &validated {
                // Re-applying an unchanged grant is harmless (it replaces the ACE) and
                // downgrades write ACEs made by older builds to the current rights.
                match app.iso.grant(&identity, &g.path, g.access) {
                    Ok(()) => {
                        actual.retain(|a| a.path != g.path);
                        actual.push(g.clone());
                    }
                    Err(e) => {
                        err = Some(e.context(format!("granting {}", g.path.display())));
                        break;
                    }
                }
            }
        }
        sb.meta.write().unwrap().grants = actual.clone();
        sb.save();
        if let Some(e) = err {
            app.record(Draft::new("policy", "policy.update_failed", "user").sandbox(&sb.id).result("error").severity(Severity::Medium)
                .details(json!({ "grants_now_applied": actual, "requested": validated, "error": format!("{e:#}"), "permissions": acl })));
            start_fs_watch(app, sb);
            crate::mcp::grants_changed(app, sb);
            return Err(e);
        }
    }
    {
        let mut m = sb.meta.write().unwrap();
        if let Some(n) = req.network.clone() {
            m.network = n;
        }
        if let Some(g) = req.gateway.clone() {
            m.gateway = g;
        }
    }
    let connected = sb.meta.read().unwrap().network.connected;
    let _ = sb.connected.send(connected);
    sb.save();
    let m = sb.meta.read().unwrap().clone();
    let tampered = acl.iter().any(|a| a["repaired_count"].as_u64().unwrap_or(0) > 0);
    app.record(Draft::new("policy", "policy.update", "user").sandbox(&sb.id).severity(if tampered { Severity::High } else { Severity::Info })
        .details(json!({ "grants": m.grants, "network": m.network, "gateway": m.gateway, "permissions": acl })));
    // grants changed => refresh watcher roots
    if req.grants.is_some() {
        start_fs_watch(app, sb);
        // [mcp] servers whose files the agent may now change are stopped.
        crate::mcp::grants_changed(app, sb);
    }
    Ok(())
}

/// Bounds for copying an (agent-controlled) workspace.
const COPY_MAX_DEPTH: usize = 128;
const COPY_MAX_FILES: u64 = 200_000;
const COPY_MAX_BYTES: u64 = 4 << 30;

/// Iterative, bounded copy. Symlinks and junctions are never followed or copied
/// (`is_symlink()` covers both on Windows), so an agent cannot make the daemon
/// copy files from outside the workspace or loop forever. Each folder is checked
/// again right before it is listed and each file is opened without following a
/// link (and copied from that handle), so an entry swapped for a link after it
/// was listed is skipped, not followed. Callers pause the agent first, which
/// also gives a consistent copy.
fn copy_dir(src: &Path, dst: &Path, files: &mut u64, bytes: &mut u64) -> Result<()> {
    copy_dir_limited(src, dst, files, bytes, COPY_MAX_DEPTH, COPY_MAX_FILES, COPY_MAX_BYTES)
}

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// The mark of the web is at most a few hundred bytes; a larger stream is not copied.
#[cfg(windows)]
const ZONE_ID_MAX: u64 = 64 * 1024;

/// Copies one file without following a link at `src`: the file is opened as is
/// (FILE_FLAG_OPEN_REPARSE_POINT), checked through that handle, and its content
/// is read from the same handle. `dst` must not exist yet. Returns None when
/// `src` turned out to be a link or not a plain file (skipped).
/// Like a normal Windows copy it keeps the last-write time, the read-only,
/// hidden, system, archive and not-indexed attributes, and the "downloaded
/// from the internet" mark (the Zone.Identifier stream), so SmartScreen and
/// Office Protected View still apply to a restored download. Other alternate
/// data streams are not copied.
fn copy_file_no_follow(src: &Path, dst: &Path) -> Result<Option<u64>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut input = opts.open(src).with_context(|| format!("cannot open {}", src.display()))?;
    let md = input.metadata()?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Ok(None);
    }
    let mut oo = std::fs::OpenOptions::new();
    oo.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // HIDDEN | SYSTEM | ARCHIVE | NOT_CONTENT_INDEXED, set when the copy is
        // created (never the link bit; read-only is set after writing).
        const KEEP: u32 = 0x2 | 0x4 | 0x20 | 0x2000;
        oo.attributes(md.file_attributes() & KEEP);
    }
    let mut out = oo.open(dst).with_context(|| format!("cannot create {}", dst.display()))?;
    let n = std::io::copy(&mut input, &mut out).with_context(|| format!("copying {}", src.display()))?;
    if let Ok(t) = md.modified() {
        let _ = out.set_modified(t);
    }
    drop(out);
    #[cfg(windows)]
    copy_zone_identifier(src, dst);
    if md.permissions().readonly() {
        let mut p = md.permissions();
        p.set_readonly(true);
        let _ = std::fs::set_permissions(dst, p);
    }
    Ok(Some(n))
}

/// Copies the Zone.Identifier stream (the mark of the web) of `src` to `dst`,
/// if there is one. Best effort: a missing, unreadable or oversized stream is
/// skipped. The stream is opened without following a link: if `src` was
/// swapped for one, nothing is copied.
#[cfg(windows)]
fn copy_zone_identifier(src: &Path, dst: &Path) {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    let stream = |p: &Path| {
        let mut s = p.as_os_str().to_os_string();
        s.push(":Zone.Identifier");
        PathBuf::from(s)
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let Ok(f) = opts.open(stream(src)) else { return };
    match f.metadata() {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() && m.len() <= ZONE_ID_MAX => {}
        _ => return,
    }
    let mut buf = vec![];
    if f.take(ZONE_ID_MAX + 1).read_to_end(&mut buf).is_err() || buf.len() as u64 > ZONE_ID_MAX {
        return;
    }
    if let Ok(mut out) = std::fs::OpenOptions::new().write(true).create_new(true).open(stream(dst)) {
        let _ = std::io::Write::write_all(&mut out, &buf);
    }
}

fn copy_dir_limited(src: &Path, dst: &Path, files: &mut u64, bytes: &mut u64, max_depth: usize, max_files: u64, max_bytes: u64) -> Result<()> {
    if std::fs::symlink_metadata(src)?.file_type().is_symlink() {
        bail!("{} is a link; refusing to copy it", src.display());
    }
    let mut stack: Vec<(PathBuf, PathBuf, usize)> = vec![(src.to_path_buf(), dst.to_path_buf(), 0)];
    while let Some((s, d, depth)) = stack.pop() {
        // Checked again right before listing: a folder replaced by a link (or a
        // file) since it was listed is skipped, never followed.
        let md = std::fs::symlink_metadata(&s)?;
        if md.file_type().is_symlink() || !md.is_dir() {
            continue;
        }
        std::fs::create_dir_all(&d)?;
        for e in std::fs::read_dir(&s)? {
            let e = e?;
            let ty = e.file_type()?;
            let to = d.join(e.file_name());
            if ty.is_symlink() {
                continue;
            } else if ty.is_dir() {
                if depth + 1 > max_depth {
                    bail!("the workspace is nested deeper than {max_depth} folders; copy aborted");
                }
                stack.push((e.path(), to, depth + 1));
            } else if ty.is_file() {
                let Some(n) = copy_file_no_follow(&e.path(), &to)? else { continue };
                *bytes += n;
                *files += 1;
                if *files > max_files || *bytes > max_bytes {
                    bail!("the workspace is too large to copy (limits: {max_files} files, {} GiB)", max_bytes >> 30);
                }
            }
        }
    }
    Ok(())
}

/// Pauses a running agent for a snapshot or a restore. Only a running agent is
/// paused here (an already paused one stays paused; pause never stacks). If the
/// pause fails the agent is terminated instead (fail closed), so the operation
/// can still go ahead safely. If the agent could be neither paused nor
/// terminated it may still be running: then this fails and the caller must not
/// touch anything. Returns (agent, was_running, paused_here).
fn hold_agent(app: &AppRef, sb: &Arc<Sandbox>, why: &str) -> Result<(Option<Arc<dyn RunningAgent>>, bool, bool)> {
    let agent = sb.running_agent().filter(|a| a.alive());
    let was_running = agent.is_some() && sb.status() == "running";
    let mut paused_here = false;
    if was_running {
        if let Some(a) = &agent {
            paused_here = pause_agent(app, sb, a, why, "user").is_ok();
            // pause_agent marks the sandbox "stopped" once it terminated the agent.
            if !paused_here && sb.status() != "stopped" {
                bail!("the agent could not be paused or stopped, so it may still be changing the workspace; stop the sandbox and try again");
            }
        }
    }
    Ok((agent, was_running, paused_here))
}

/// Undoes `hold_agent`'s own pause, unless someone paused the sandbox
/// explicitly in the meantime.
fn release_agent(sb: &Arc<Sandbox>, agent: &Option<Arc<dyn RunningAgent>>, paused_here: bool, errors: &mut Vec<String>) {
    if paused_here && sb.status() == "running" {
        if let Some(a) = agent {
            if let Err(e) = a.resume() {
                errors.push(format!("resuming the agent: {e:#}"));
            } else if crate::lockdown::holds(sb) {
                // [lockdown] pressed during the snapshot or restore: it found the agent frozen
                // already, so nothing but this keeps it frozen now.
                if let Err(e) = a.pause() {
                    errors.push(format!("freezing the agent again for the lockdown: {e:#}"));
                }
            }
        }
    }
}

pub fn snapshot(app: &AppRef, sb: &Arc<Sandbox>, label: &str) -> Result<()> {
    let ws = sb.meta.read().unwrap().workspace.clone();
    let sid = format!("{}-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"), &warden_core::short_id()[..4]);
    let dst = app.data.join("snapshots").join(&sb.id).join(&sid);
    let (mut files, mut bytes) = (0, 0);
    // The agent must not change the workspace (or swap folders for links) while it is copied.
    let (agent, _, paused_here) = hold_agent(app, sb, "taking a snapshot").context("snapshot not taken")?;
    let copied = copy_dir(&ws, &dst, &mut files, &mut bytes);
    let mut errors = vec![];
    release_agent(sb, &agent, paused_here, &mut errors);
    if let Err(e) = copied {
        let _ = std::fs::remove_dir_all(&dst); // no half snapshot left behind
        return Err(e.context("snapshot failed"));
    }
    let info = SnapInfo { id: sid.clone(), label: if label.is_empty() { "manual snapshot".into() } else { label.into() }, created: warden_core::now_rfc3339(), files, bytes };
    sb.meta.write().unwrap().snapshots.push(info.clone());
    sb.save();
    let mut details = json!(info);
    if !errors.is_empty() {
        details["errors"] = json!(errors);
    }
    app.record(Draft::new("control", "sandbox.snapshot", "user").sandbox(&sb.id).resource(dst.display().to_string()).details(details));
    Ok(())
}

/// The names in a folder.
fn entry_names(dir: &Path) -> Result<Vec<std::ffi::OsString>> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).with_context(|| format!("cannot list {}", dir.display()))? {
        out.push(e?.file_name());
    }
    Ok(out)
}

/// Moves `names` from `from` to `to` (renames on one volume: nothing is copied,
/// links are moved as links). On failure the ones already moved are moved
/// back, and the error names the entry.
fn move_all(names: &[std::ffi::OsString], from: &Path, to: &Path) -> Result<()> {
    for (i, n) in names.iter().enumerate() {
        if let Err(e) = std::fs::rename(from.join(n), to.join(n)) {
            for m in names[..i].iter().rev() {
                let _ = std::fs::rename(to.join(m), from.join(m));
            }
            return Err(anyhow!("{} could not be moved ({e}); it may be in use", from.join(n).display()));
        }
    }
    Ok(())
}

/// Replaces the workspace's contents with the snapshot `src`, so that a failure
/// at any point leaves the workspace as it was:
/// 1. the snapshot is copied into a new folder inside the workspace (so the
///    copies get the workspace's permissions); nothing else changes yet;
/// 2. the current entries are moved aside into a second folder (renames only);
/// 3. the copied entries are moved into place;
/// 4. only then are the earlier entries deleted.
///
/// If step 2 or 3 fails, what was moved is moved back. The workspace folder
/// itself is created again if the agent deleted it.
fn swap_in_snapshot(src: &Path, ws: &Path, files: &mut u64, bytes: &mut u64, errors: &mut Vec<String>) -> Result<()> {
    crate::changes::recreate_folder(ws).context("the workspace folder cannot be used")?;
    // Verbatim path: every name is moved exactly as it is (even one Win32 would rewrite).
    let ws = std::fs::canonicalize(ws).with_context(|| format!("cannot open {}", ws.display()))?;
    let tag = warden_core::short_id();
    let new_name = std::ffi::OsString::from(format!(".agentwarden-restore-new-{tag}"));
    let old_name = std::ffi::OsString::from(format!(".agentwarden-restore-old-{tag}"));
    let (new_dir, old_dir) = (ws.join(&new_name), ws.join(&old_name));
    let unchanged = "the workspace was not changed";
    std::fs::create_dir(&new_dir).with_context(|| format!("cannot create {}; {unchanged}", new_dir.display()))?;
    if let Err(e) = copy_dir(src, &new_dir, files, bytes) {
        let _ = std::fs::remove_dir_all(&new_dir);
        return Err(e.context(format!("copying the snapshot failed; {unchanged}")));
    }
    let current: Vec<std::ffi::OsString> = match entry_names(&ws) {
        Ok(v) => v.into_iter().filter(|n| *n != new_name && *n != old_name).collect(),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&new_dir);
            return Err(e.context(unchanged));
        }
    };
    if let Err(e) = std::fs::create_dir(&old_dir) {
        let _ = std::fs::remove_dir_all(&new_dir);
        return Err(anyhow!("cannot create {} ({e}); {unchanged}", old_dir.display()));
    }
    if let Err(e) = move_all(&current, &ws, &old_dir) {
        let _ = std::fs::remove_dir_all(&new_dir);
        if std::fs::remove_dir(&old_dir).is_err() {
            errors.push(format!("some of the earlier files could not be moved back; they are in {}", old_dir.display()));
        }
        return Err(e.context(format!("stop the agent and try again; {unchanged}")));
    }
    let moved_in = entry_names(&new_dir).and_then(|incoming| move_all(&incoming, &new_dir, &ws));
    if let Err(e) = moved_in {
        // Put the earlier contents back.
        let back = move_all(&current, &old_dir, &ws);
        let _ = std::fs::remove_dir_all(&new_dir);
        return match back {
            Ok(()) => {
                let _ = std::fs::remove_dir(&old_dir);
                Err(e.context(format!("the snapshot could not be put in place; {unchanged}")))
            }
            Err(b) => Err(anyhow!("the snapshot could not be put in place ({e:#}), and the earlier files could not all be moved back ({b:#}); they are in {}", old_dir.display())),
        };
    }
    if let Err(e) = std::fs::remove_dir(&new_dir) {
        errors.push(format!("{}: {e}", new_dir.display()));
    }
    // The earlier contents are no longer needed.
    if let Err(e) = std::fs::remove_dir_all(&old_dir) {
        errors.push(format!("some earlier files could not be deleted ({e}); they are in {}", old_dir.display()));
    }
    Ok(())
}

pub fn restore(app: &AppRef, sb: &Arc<Sandbox>, snap_id: &str) -> Result<()> {
    let (ws, exists) = {
        let m = sb.meta.read().unwrap();
        (m.workspace.clone(), m.snapshots.iter().any(|s| s.id == snap_id))
    };
    if !exists || snap_id.contains(['/', '\\', '.']) {
        bail!("unknown snapshot");
    }
    let src = app.data.join("snapshots").join(&sb.id).join(snap_id);
    // Checked before anything is touched: the snapshot must be there as a real folder.
    match std::fs::symlink_metadata(&src) {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
        _ => bail!("the saved data of this snapshot is missing ({}); the workspace was not changed", src.display()),
    }
    let (agent, was_running, paused_here) = match hold_agent(app, sb, "restoring a snapshot") {
        Ok(h) => h,
        Err(e) => {
            let msg = format!("{e:#}; the workspace was not changed");
            app.record(Draft::new("control", "sandbox.restore", "user").sandbox(&sb.id).result("error").severity(Severity::Medium)
                .details(json!({ "snapshot": snap_id, "files": 0, "bytes": 0, "agent_was_running": true, "errors": [msg], "copy_error": msg })));
            bail!("{msg}");
        }
    };
    // The agent cannot act now (paused, stopped or never started). It may have
    // emptied its workspace and turned it into a junction to another folder (a drive
    // letter in the target can even lead somewhere else later). Wiping and copying
    // through it would delete and write files there as you, so refuse instead.
    if is_link(&ws) {
        let target = std::fs::read_link(&ws).ok();
        app.record(Draft::new("sandbox", "sandbox.tamper", "daemon").sandbox(&sb.id).resource(ws.display().to_string()).result("denied").severity(Severity::High)
            .details(json!({ "path": ws, "link_target": target, "snapshot": snap_id,
                "message": "the sandbox's workspace folder was replaced by a link (junction or symbolic link) to somewhere else; AgentWarden did not follow it and did not restore the snapshot" })));
        release_agent(sb, &agent, paused_here, &mut vec![]);
        bail!(
            "the workspace folder {} has been replaced by a link (a junction or symbolic link) to somewhere else, which the agent may have made. \
             AgentWarden did not follow it: nothing was deleted or copied. Delete this sandbox to clean up.",
            ws.display()
        );
    }
    let mut errors = vec![];
    // Files the agent created with permissions of its own (e.g. denying you)
    // could not be moved or deleted; reset them first.
    let identity = sb.meta.read().unwrap().identity.clone();
    let repaired = match app.iso.repair(&identity, &ws) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("{e:#}"));
            AclReport::default()
        }
    };
    let (mut files, mut bytes) = (0, 0);
    // No early return between the pause and the resume: the agent must never be
    // left frozen while its status says "running".
    let swapped = swap_in_snapshot(&src, &ws, &mut files, &mut bytes, &mut errors);
    release_agent(sb, &agent, paused_here, &mut errors);
    app.record(Draft::new("control", "sandbox.restore", "user").sandbox(&sb.id)
        .result(if swapped.is_ok() && errors.is_empty() { "ok" } else { "error" })
        .severity(if swapped.is_ok() && errors.is_empty() { Severity::Info } else { Severity::Medium })
        .details(json!({ "snapshot": snap_id, "files": files, "bytes": bytes, "agent_was_running": was_running, "errors": errors,
            "permissions": acl_details(&ws, &repaired),
            "copy_error": swapped.as_ref().err().map(|e| format!("{e:#}")) })));
    swapped?;
    if !errors.is_empty() {
        bail!("snapshot restored, with problems: {}", errors.join("; "));
    }
    Ok(())
}

pub fn destroy(app: &AppRef, sb: &Arc<Sandbox>) -> Result<()> {
    drop_questions(app, sb, "the sandbox was deleted");
    // Nothing is taken back or deleted under programs that still run, and a sandbox with such
    // programs stays in the list.
    if let Err(e) = end_agent(sb) {
        app.record(Draft::new("control", "sandbox.destroy", by_whom(&sb.id)).sandbox(&sb.id).result("error").severity(Severity::Critical)
            .details(json!({ "reason": "nothing was deleted, because the agent could not be stopped; it may still be running", "error": format!("{e:#}") })));
        bail!("nothing was deleted, because the agent could not be stopped: {e:#}");
    }
    crate::agents::sandbox_destroyed(&sb.id); // its project drive letter, if one is left
    NOT_STARTED.lock().unwrap_or_else(|e| e.into_inner()).remove(&sb.id);
    sb.set_status("destroyed");
    let _ = sb.connected.send(false);
    for t in sb.tasks.lock().unwrap().drain(..) {
        t.abort();
    }
    sb.watcher.lock().unwrap().take();
    let m = sb.meta.read().unwrap().clone();
    let mut revoke_errors = vec![];
    let mut still_granted = vec![];
    let mut acl = vec![];
    for g in &m.grants {
        match app.iso.revoke(&m.identity, &g.path) {
            Ok(r) => {
                if acl_noteworthy(&r) {
                    acl.push(acl_details(&g.path, &r));
                }
            }
            Err(e) => {
                revoke_errors.push(format!("{}: {e:#}", g.path.display()));
                still_granted.push(g.clone());
            }
        }
    }
    if m.agent.kind == "reference" {
        if let Err(e) = app.iso.revoke(&m.identity, &app.agent_dir) {
            revoke_errors.push(format!("{}: {e:#}", app.agent_dir.display()));
        }
    }
    // [feature A] programs the agent was allowed to run (claude.exe, warden-bridge.exe, ...).
    revoke_errors.extend(crate::agents::release_runtime(app, &m.identity, &m.agent));
    // [mcp] the MCP servers' own sandboxes and what they (and the agent's relay) were given.
    revoke_errors.extend(crate::mcp::release_runtime(app, &m.identity, &m.ext.mcp, &m.grants, &sb.id, &sb.dir));
    // give the job a moment to die before touching its files
    std::thread::sleep(Duration::from_millis(300));
    let mut cleanup_errors = vec![];
    // Reset what the agent created in its workspace with permissions of its own
    // (e.g. denying you), so the folder can be deleted.
    match app.iso.repair(&m.identity, &m.workspace) {
        Ok(r) if acl_noteworthy(&r) => acl.push(acl_details(&m.workspace, &r)),
        Ok(_) => {}
        Err(e) => cleanup_errors.push(format!("{e:#}")),
    }
    for d in [sb.dir.clone(), app.data.join("snapshots").join(&sb.id)] {
        if let Err(e) = std::fs::remove_dir_all(&d) {
            if e.kind() != std::io::ErrorKind::NotFound {
                cleanup_errors.push(format!("{}: {e}", d.display()));
            }
        }
    }
    if let Err(e) = app.iso.delete_identity(&m.identity) {
        cleanup_errors.push(format!("{e:#}"));
    }
    app.sandboxes.write().unwrap().remove(&sb.id);
    let clean = revoke_errors.is_empty() && cleanup_errors.is_empty();
    app.record(Draft::new("control", "sandbox.destroy", by_whom(&sb.id)).sandbox(&sb.id)
        .result(if clean { "ok" } else { "error" })
        .severity(if !revoke_errors.is_empty() { Severity::High } else if !cleanup_errors.is_empty() { Severity::Medium } else { Severity::Info })
        .details(json!({ "name": m.name, "sid": m.identity.sid,
            "revoke_errors": revoke_errors, "cleanup_errors": cleanup_errors,
            "still_granted": still_granted, "permissions": acl,
            "note": if revoke_errors.is_empty() { "" } else { "some folder permissions for this sandbox's identity could not be removed; check the folders listed in revoke_errors" } })));
    Ok(())
}

// ------------------------------------------------------------ filesystem monitor

const SENSITIVE: &[&str] = &[".ssh", "id_rsa", "id_ed25519", ".env", "credentials", ".aws", ".git-credentials", ".pem", ".key", ".pfx", "wallet", "password", "login data", "cookies", ".kube", ".npmrc", ".pypirc", "secrets"];

fn sensitivity(path: &str) -> Option<&'static str> {
    let l = path.to_ascii_lowercase();
    SENSITIVE.iter().copied().find(|s| l.contains(s))
}

/// What a notice of the file monitor is recorded as. Openings are not recorded: Linux reports each
/// one by anybody, AgentWarden's own checkpoint and your editor included, and not by whom. (Windows
/// and macOS report none.)
fn change_of(kind: &notify::EventKind) -> Option<&'static str> {
    use notify::{event::ModifyKind, EventKind};
    match kind {
        EventKind::Create(_) => Some("file.create"),
        EventKind::Modify(ModifyKind::Name(_)) => Some("file.rename"),
        EventKind::Modify(_) => Some("file.modify"),
        EventKind::Remove(_) => Some("file.delete"),
        EventKind::Access(_) | EventKind::Any | EventKind::Other => None,
    }
}

/// Sandboxes whose agent was never started: a change in the workspace is not the agent's, but
/// AgentWarden's or yours.
static NOT_STARTED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Whether nothing at all has happened to a file since then. The system keeps this time itself: a
/// program that gives a file an old date changes it too.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn touched_before(md: &std::fs::Metadata, then: std::time::SystemTime) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(then) = then.duration_since(std::time::UNIX_EPOCH) else { return false };
    // A disk that counts whole seconds only (HFS+): the same second may be after.
    let exact = if md.ctime_nsec() == 0 { 0 } else { then.subsec_nanos() as i64 };
    (md.ctime(), md.ctime_nsec()) < (then.as_secs() as i64, exact)
}

pub fn start_fs_watch(app: &AppRef, sb: &Arc<Sandbox>) {
    use notify::{RecursiveMode, Watcher};
    let (ws, grants) = {
        let m = sb.meta.read().unwrap();
        (m.workspace.clone(), m.grants.clone())
    };
    let app2 = app.clone();
    let sid = sb.id.clone();
    let ws2 = ws.clone();
    let grants2 = grants.clone();
    // macOS also tells what happened shortly before it was asked to watch, for example that
    // AgentWarden made the workspace and its decoys. (Once an agent runs, it can be the agent's doing.)
    #[cfg(target_os = "macos")]
    let since = NOT_STARTED.lock().unwrap_or_else(|e| e.into_inner()).contains(&sid).then(std::time::SystemTime::now);
    let last: Mutex<HashMap<(String, &'static str), Instant>> = Mutex::new(HashMap::new());
    let handler = move |res: notify::Result<notify::Event>| {
        let Ok(ev) = res else { return };
        let Some(action) = change_of(&ev.kind) else { return };
        for p in &ev.paths {
            let ps = p.display().to_string();
            #[cfg(target_os = "macos")]
            if since.is_some_and(|then| std::fs::symlink_metadata(p).is_ok_and(|md| touched_before(&md, then))) {
                continue;
            }
            if action == "file.modify" {
                // Windows reports permission and attribute changes (including the
                // ACLs AgentWarden itself applies) and "a child changed" on folders
                // as modifications. Only report real content writes: a write moves
                // the file's last-write time.
                match std::fs::metadata(p) {
                    Ok(md) if md.is_dir() => continue,
                    Ok(md) => {
                        let fresh = md.modified().ok().and_then(|t| t.elapsed().ok()).map(|age| age < Duration::from_secs(5)).unwrap_or(true);
                        if !fresh {
                            continue;
                        }
                    }
                    Err(_) => {}
                }
            }
            {
                let mut l = last.lock().unwrap();
                let key = (ps.clone(), action);
                if l.get(&key).map(|t| t.elapsed() < Duration::from_millis(750)).unwrap_or(false) {
                    continue;
                }
                l.insert(key, Instant::now());
                if l.len() > 5000 {
                    l.clear();
                }
            }
            let (scope, perm) = if p.starts_with(&ws2) {
                ("workspace", "write")
            } else {
                match grants2.iter().find(|g| p.starts_with(&g.path)) {
                    Some(g) => ("granted folder", if g.access == Access::Write { "write" } else { "read" }),
                    None => ("other", "none"),
                }
            };
            let sens = sensitivity(&ps);
            // In a read-only grant the agent cannot write: the change came from someone else.
            let waiting = NOT_STARTED.lock().unwrap_or_else(|e| e.into_inner()).contains(&sid);
            let by_agent = perm == "write" && !waiting;
            let sev = if !by_agent { Severity::Info } else if sens.is_some() && scope != "workspace" { Severity::High } else if sens.is_some() { Severity::Medium } else { Severity::Info };
            let attribution = if by_agent { "change observed in a folder only this sandbox (and you) can write" } else if perm == "write" { "the agent had not been started yet, so the change was made by someone else (AgentWarden, you or another program)" } else { "the sandbox can only read this folder, so the change was made by someone else (you or another program)" };
            app2.record(Draft::new("filesystem", action, "fs-monitor").sandbox(&sid).resource(ps).permission(perm).severity(sev)
                .details(json!({ "scope": scope, "sensitive": sens, "by_agent": by_agent, "attribution": attribution })));
        }
    };
    let mut watcher = match notify::recommended_watcher(handler) {
        Ok(w) => w,
        Err(e) => {
            app.record(Draft::new("sandbox", "monitor.error", "fs-monitor").sandbox(&sb.id).result("error").severity(Severity::Medium).details(json!({ "error": e.to_string() })));
            return;
        }
    };
    let _ = watcher.watch(&ws, RecursiveMode::Recursive);
    for g in &grants {
        if let Err(e) = watcher.watch(&g.path, RecursiveMode::Recursive) {
            app.record(Draft::new("sandbox", "monitor.error", "fs-monitor").sandbox(&sb.id).result("error").details(json!({ "path": g.path, "error": e.to_string() })));
        }
    }
    *sb.watcher.lock().unwrap() = Some(Box::new(watcher));
}

pub fn list_files(sb: &Arc<Sandbox>, rel: &str) -> Result<Vec<serde_json::Value>> {
    let ws = sb.meta.read().unwrap().workspace.clone();
    let rel = rel.trim_start_matches(['/', '\\']);
    if rel.split(['/', '\\']).any(|c| c == "..") {
        bail!("invalid path");
    }
    let dir = ws.join(rel);
    let mut out = vec![];
    for e in std::fs::read_dir(&dir).with_context(|| format!("cannot list {}", dir.display()))?.flatten() {
        let md = e.metadata().ok();
        out.push(json!({
            "name": e.file_name().to_string_lossy(),
            "dir": md.as_ref().map(|m| m.is_dir()).unwrap_or(false),
            "size": md.as_ref().map(|m| m.len()).unwrap_or(0),
            "modified": md.and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339()),
        }));
    }
    out.sort_by(|a, b| b["dir"].as_bool().cmp(&a["dir"].as_bool()).then(a["name"].as_str().cmp(&b["name"].as_str())));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("aw-sbx-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn proxy_url_carries_the_sandbox_credential() {
        assert_eq!(proxy_url("aw-sbx-0123456789abcdef0123", 8123), "http://warden:aw-sbx-0123456789abcdef0123@127.0.0.1:8123");
        // anything outside the unreserved set is percent-encoded
        assert_eq!(proxy_url("a b@c:d", 1), "http://warden:a%20b%40c%3Ad@127.0.0.1:1");
    }

    /// Both folders have to be named: when one is missing, PowerShell adds the computer's list.
    #[cfg(windows)]
    #[test]
    fn powershell_looks_in_its_own_folder_first() {
        let (name, value) = powershell_modules(r"C:\Windows");
        let folders: Vec<&str> = value.split(';').collect();
        assert_eq!((name.as_str(), folders.len(), folders[0]), ("PSModulePath", 2, r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules"));
        assert!(folders[1].ends_with(r"Program Files\WindowsPowerShell\Modules"), "{value}");
    }

    #[test]
    fn gateway_on_loopback_bypasses_the_proxy() {
        // The proxy always refuses loopback, so the gateway must be in NO_PROXY.
        let hosts: Vec<&str> = NO_PROXY.split(',').collect();
        assert!(hosts.contains(&"127.0.0.1") && hosts.contains(&"localhost"));
        assert!(hosts.iter().all(|h| matches!(*h, "127.0.0.1" | "localhost" | "::1")), "only loopback may bypass the proxy");
    }

    #[test]
    fn copy_dir_is_iterative_and_depth_bounded() {
        let src = tmp("deep-src");
        let mut p = src.clone();
        for _ in 0..20 {
            p = p.join("a");
        }
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("f.txt"), b"hello").unwrap();
        let (mut files, mut bytes) = (0, 0);
        copy_dir_limited(&src, &tmp("deep-dst-ok"), &mut files, &mut bytes, 32, 100, 1 << 20).unwrap();
        assert_eq!((files, bytes), (1, 5));
        let (mut files, mut bytes) = (0, 0);
        let err = copy_dir_limited(&src, &tmp("deep-dst-fail"), &mut files, &mut bytes, 10, 100, 1 << 20).unwrap_err();
        assert!(err.to_string().contains("deeper than 10"));
        let (mut files, mut bytes) = (0, 0);
        let err = copy_dir_limited(&src, &tmp("deep-dst-big"), &mut files, &mut bytes, 32, 100, 2).unwrap_err();
        assert!(err.to_string().contains("too large"));
        for d in ["deep-src", "deep-dst-ok", "deep-dst-fail", "deep-dst-big"] {
            let _ = std::fs::remove_dir_all(tmp(d));
        }
    }

    #[cfg(windows)]
    #[test]
    fn copy_dir_does_not_follow_junctions() {
        let outside = tmp("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        let src = tmp("junction-src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("ok.txt"), b"ok").unwrap();
        // Junctions need no privilege (unlike symlinks).
        let st = std::process::Command::new("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(src.join("link")).arg(&outside).output().unwrap();
        assert!(st.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&st.stdout));
        let dst = tmp("junction-dst");
        let (mut files, mut bytes) = (0, 0);
        copy_dir(&src, &dst, &mut files, &mut bytes).unwrap();
        assert_eq!(files, 1);
        assert!(!dst.join("link").exists());
        // a link as the root is refused
        let (mut files, mut bytes) = (0, 0);
        assert!(copy_dir(&src.join("link"), &tmp("junction-dst2"), &mut files, &mut bytes).is_err());
        let _ = std::fs::remove_dir(src.join("link"));
        for d in ["outside", "junction-src", "junction-dst", "junction-dst2"] {
            let _ = std::fs::remove_dir_all(tmp(d));
        }
    }

    #[cfg(windows)]
    #[test]
    fn start_refuses_links_in_the_workspace() {
        use crate::state::{ApiTokens, App};
        let base = tmp("links");
        let data = base.join("data");
        let ws = base.join("ws");
        let project = base.join("project");
        let outside = base.join("outside");
        for d in [&data, &ws.join("home"), &ws.join("tmp"), &project, &outside] {
            std::fs::create_dir_all(d).unwrap();
        }
        let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        let app: AppRef = Arc::new(App::new(data.clone(), ApiTokens::generate().unwrap(), audit, Arc::new(warden_core::platform::UnsupportedIsolator("test")), data.join("agent"), None).unwrap());
        let meta: SandboxMeta = serde_json::from_value(json!({
            "id": "sb1", "name": "Test", "created": warden_core::now_rfc3339(), "agent": { "kind": "claude-code", "command": "claude.exe", "project": project },
            "identity": { "name": "sb1", "sid": "S-1-15-2-1" }, "workspace": ws, "grants": [ { "path": project, "access": "write" } ],
            "network": NetworkPolicy::default(), "gateway": GatewayPolicy::default(), "limits": Limits::default(), "gateway_token": "aw-sbx-test",
        }))
        .unwrap();
        let sb = install_for_test(&app, &base, meta.clone());
        let junction = |link: &Path| {
            let st = std::process::Command::new("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(link).arg(&outside).output().unwrap();
            assert!(st.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&st.stdout));
        };
        let paths = start_paths(&meta);
        for p in [ws.clone(), ws.join("home").join(".claude"), ws.join("task.txt"), ws.join("agentwarden-claude-settings.json"), project.clone()] {
            assert!(paths.contains(&p), "{} is checked", p.display());
        }
        assert!(refuse_links(&app, &sb, &meta).is_ok());
        // The agent's config folder (where AgentWarden moves settings files aside) as a junction.
        junction(&ws.join("home").join(".claude"));
        let err = refuse_links(&app, &sb, &meta).unwrap_err().to_string();
        assert!(err.contains(".claude") && err.contains("replaced by a link") && err.contains("did not start"), "{err}");
        let evs = app.audit.query(&warden_core::audit::Filter::default());
        let t = evs.iter().find(|e| e.action == "sandbox.tamper").expect("a tamper event");
        assert_eq!(t.severity, Severity::High);
        std::fs::remove_dir(ws.join("home").join(".claude")).unwrap();
        // The project folder (a write grant) turned into a junction.
        std::fs::remove_dir(&project).unwrap();
        junction(&project);
        assert!(refuse_links(&app, &sb, &meta).unwrap_err().to_string().contains("project"));
        std::fs::remove_dir(&project).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    fn junction_to(link: &Path, target: &Path) {
        let st = std::process::Command::new("cmd.exe").arg("/c").arg("mklink").arg("/J").arg(link).arg(target).output().unwrap();
        assert!(st.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&st.stdout));
    }

    #[cfg(windows)]
    fn link_test_app(data: &Path) -> AppRef {
        use crate::state::{ApiTokens, App};
        let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        Arc::new(App::new(data.to_path_buf(), ApiTokens::generate().unwrap(), audit, Arc::new(warden_core::platform::UnsupportedIsolator("test")), data.join("agent"), None).unwrap())
    }

    #[cfg(windows)]
    #[test]
    fn start_checks_every_folder_on_the_way_to_a_nested_grant() {
        let base = tmp("nested");
        let (data, ws, code, outside) = (base.join("data"), base.join("ws"), base.join("code"), base.join("outside"));
        for d in [&data, &ws, &code.join("lib").join("x"), &outside.join("x")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let app = link_test_app(&data);
        let meta: SandboxMeta = serde_json::from_value(json!({
            "id": "sb1", "name": "Test", "created": warden_core::now_rfc3339(), "agent": { "kind": "reference", "command": "agent.exe" },
            "identity": { "name": "sb1", "sid": "S-1-15-2-1" }, "workspace": ws,
            "grants": [ { "path": code, "access": "write" }, { "path": code.join("lib").join("x"), "access": "read" } ],
            "network": NetworkPolicy::default(), "gateway": GatewayPolicy::default(), "limits": Limits::default(), "gateway_token": "aw-sbx-test",
        }))
        .unwrap();
        let sb = install_for_test(&app, &base, meta.clone());
        assert!(refuse_links(&app, &sb, &meta).is_ok());
        // The agent may write C:\code, so it can turn C:\code\lib into a junction; the
        // read grant on C:\code\lib\x would then land in the junction's target.
        std::fs::remove_dir_all(code.join("lib")).unwrap();
        junction_to(&code.join("lib"), &outside);
        let err = refuse_links(&app, &sb, &meta).unwrap_err().to_string();
        assert!(err.contains("lib") && err.contains("replaced by a link"), "{err}");
        // A link above the folders the sandbox may change is not its doing and is not checked.
        assert_eq!(link_on_the_way(&code.join("lib").join("x"), &[code.join("lib").join("x")]), None);
        std::fs::remove_dir(code.join("lib")).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn restore_refuses_a_workspace_that_is_a_link() {
        let base = tmp("restore-link");
        let (data, ws, outside) = (base.join("data"), base.join("ws"), base.join("outside"));
        for d in [&data, &outside] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(outside.join("precious.txt"), b"keep me").unwrap();
        let app = link_test_app(&data);
        let meta: SandboxMeta = serde_json::from_value(json!({
            "id": "sb1", "name": "Test", "created": warden_core::now_rfc3339(), "agent": { "kind": "reference", "command": "agent.exe" },
            "identity": { "name": "sb1", "sid": "S-1-15-2-1" }, "workspace": ws, "grants": [],
            "snapshots": [ { "id": "snap1", "label": "x", "created": warden_core::now_rfc3339(), "files": 1, "bytes": 1 } ],
            "network": NetworkPolicy::default(), "gateway": GatewayPolicy::default(), "limits": Limits::default(), "gateway_token": "aw-sbx-test",
        }))
        .unwrap();
        let sb = install_for_test(&app, &base, meta);
        let snap = data.join("snapshots").join("sb1").join("snap1");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("from-snapshot.txt"), b"s").unwrap();
        // The agent emptied its workspace and made it a junction to another folder.
        junction_to(&ws, &outside);
        let err = restore(&app, &sb, "snap1").unwrap_err().to_string();
        assert!(err.contains("replaced by a link") && err.contains("nothing was deleted"), "{err}");
        assert_eq!(std::fs::read(outside.join("precious.txt")).unwrap(), b"keep me");
        assert!(!outside.join("from-snapshot.txt").exists());
        let evs = app.audit.query(&warden_core::audit::Filter::default());
        assert!(evs.iter().any(|e| e.action == "sandbox.tamper" && e.severity == Severity::High));
        // A real workspace folder is restored as before.
        std::fs::remove_dir(&ws).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("junk.txt"), b"j").unwrap();
        restore(&app, &sb, "snap1").unwrap();
        assert!(ws.join("from-snapshot.txt").exists() && !ws.join("junk.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    fn install_for_test(app: &AppRef, dir: &Path, meta: SandboxMeta) -> Arc<Sandbox> {
        use std::sync::atomic::AtomicU16;
        let (tx, _) = watch::channel(true);
        let sb = Arc::new(Sandbox {
            id: meta.id.clone(),
            dir: dir.to_path_buf(),
            meta: RwLock::new(meta),
            status: RwLock::new("stopped".into()),
            agent: Mutex::new(None),
            connected: tx,
            tasks: Mutex::new(vec![]),
            watcher: Mutex::new(None),
            proxy_port: AtomicU16::new(0),
            gateway_port: AtomicU16::new(0),
        });
        app.sandboxes.write().unwrap().insert(sb.id.clone(), sb.clone());
        sb
    }

    /// A stopped sandbox with a real workspace folder, for snapshot and restore.
    fn snap_env(tag: &str) -> (AppRef, Arc<Sandbox>, PathBuf, PathBuf) {
        use warden_core::audit::AuditLog;
        use warden_core::platform::UnsupportedIsolator;
        let base = tmp(&format!("snap-{tag}"));
        let data = base.join("data");
        let dir = data.join("sandboxes").join("sb1");
        let ws = dir.join("workspace");
        std::fs::create_dir_all(&ws).unwrap();
        let audit = AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        let app: AppRef = Arc::new(crate::state::App::new(data.clone(), crate::state::ApiTokens::generate().unwrap(), audit, Arc::new(UnsupportedIsolator("test")), data.join("agent"), None).unwrap());
        let meta: SandboxMeta = serde_json::from_value(json!({
            "id": "sb1", "name": "Test", "created": warden_core::now_rfc3339(), "agent": { "kind": "command", "command": "cmd" },
            "identity": { "name": "sb1", "sid": "S-1-15-2-1" }, "workspace": ws, "grants": [],
            "network": NetworkPolicy::default(), "gateway": GatewayPolicy::default(),
            "limits": Limits::default(), "gateway_token": "aw-sbx-test",
        }))
        .unwrap();
        let (tx, _) = watch::channel(true);
        let sb = Arc::new(Sandbox {
            id: format!("sb-{}", warden_core::short_id()),
            dir,
            meta: RwLock::new(meta),
            status: RwLock::new("stopped".into()),
            agent: Mutex::new(None),
            connected: tx,
            tasks: Mutex::new(vec![]),
            watcher: Mutex::new(None),
            proxy_port: AtomicU16::new(0),
            gateway_port: AtomicU16::new(0),
        });
        (app, sb, ws, base)
    }

    fn leftovers(ws: &Path) -> Vec<String> {
        std::fs::read_dir(ws).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.starts_with(".agentwarden-restore")).collect()
    }

    #[test]
    fn restore_swaps_the_snapshot_in_and_never_wipes_first() {
        let (app, sb, ws, base) = snap_env("restore");
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::write(ws.join("a.txt"), "one").unwrap();
        std::fs::write(ws.join("sub").join("b.txt"), "b").unwrap();
        snapshot(&app, &sb, "s1").unwrap();
        let s1 = sb.meta.read().unwrap().snapshots[0].id.clone();
        // Changes after the snapshot.
        std::fs::write(ws.join("a.txt"), "two").unwrap();
        std::fs::write(ws.join("c.txt"), "c").unwrap();
        std::fs::remove_dir_all(ws.join("sub")).unwrap();
        restore(&app, &sb, &s1).unwrap();
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(ws.join("sub").join("b.txt")).unwrap(), "b");
        assert!(!ws.join("c.txt").exists());
        assert!(leftovers(&ws).is_empty(), "{:?}", leftovers(&ws));

        // A file that cannot be moved (held open without delete sharing): the
        // restore fails and the workspace is exactly as it was.
        std::fs::write(ws.join("a.txt"), "three").unwrap();
        std::fs::write(ws.join("held.txt"), "held").unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let held = std::fs::OpenOptions::new().read(true).share_mode(1 /* FILE_SHARE_READ */).open(ws.join("held.txt")).unwrap();
            let err = restore(&app, &sb, &s1).unwrap_err();
            assert!(format!("{err:#}").contains("not changed"), "{err:#}");
            drop(held);
            assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "three");
            assert_eq!(std::fs::read_to_string(ws.join("held.txt")).unwrap(), "held");
            assert_eq!(std::fs::read_to_string(ws.join("sub").join("b.txt")).unwrap(), "b");
            assert!(leftovers(&ws).is_empty(), "{:?}", leftovers(&ws));
        }

        // Missing snapshot data: refused before anything is touched.
        let data = app.data.join("snapshots").join(&sb.id).join(&s1);
        std::fs::rename(&data, base.join("aside")).unwrap();
        let err = restore(&app, &sb, &s1).unwrap_err();
        assert!(format!("{err:#}").contains("missing"), "{err:#}");
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "three");
        std::fs::rename(base.join("aside"), &data).unwrap();

        // The agent deleted the workspace folder itself: it is created again.
        std::fs::remove_dir_all(&ws).unwrap();
        restore(&app, &sb, &s1).unwrap();
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "one");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An agent that can be neither paused nor terminated (both fail).
    struct StuckAgent;
    impl RunningAgent for StuckAgent {
        fn pid(&self) -> u32 {
            1
        }
        fn pause(&self) -> Result<()> {
            bail!("cannot suspend")
        }
        fn resume(&self) -> Result<()> {
            Ok(())
        }
        fn terminate(&self) -> Result<()> {
            bail!("cannot terminate")
        }
        fn alive(&self) -> bool {
            true
        }
        fn stats(&self) -> warden_core::platform::Stats {
            Default::default()
        }
    }

    #[test]
    fn nothing_is_copied_while_an_agent_that_cannot_be_held_runs() {
        let (app, sb, ws, base) = snap_env("stuck");
        std::fs::write(ws.join("a.txt"), "one").unwrap();
        snapshot(&app, &sb, "s1").unwrap();
        let s1 = sb.meta.read().unwrap().snapshots[0].id.clone();
        std::fs::write(ws.join("a.txt"), "two").unwrap();
        *sb.agent.lock().unwrap() = Some(Arc::new(StuckAgent));
        sb.set_status("running");
        let err = snapshot(&app, &sb, "s2").unwrap_err();
        assert!(format!("{err:#}").contains("could not be paused or stopped"), "{err:#}");
        assert_eq!(sb.meta.read().unwrap().snapshots.len(), 1, "no snapshot taken");
        let err = restore(&app, &sb, &s1).unwrap_err();
        assert!(format!("{err:#}").contains("not changed"), "{err:#}");
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "two", "the workspace was not touched");
        assert!(leftovers(&ws).is_empty(), "{:?}", leftovers(&ws));
        *sb.agent.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An agent whose programs are gone `after` they were ended; `left` is how many the system counts.
    struct Lingers {
        ended: Mutex<Option<Instant>>,
        after: Duration,
        left: u32,
    }
    impl RunningAgent for Lingers {
        fn pid(&self) -> u32 {
            1
        }
        fn pause(&self) -> Result<()> {
            Ok(())
        }
        fn resume(&self) -> Result<()> {
            Ok(())
        }
        fn terminate(&self) -> Result<()> {
            self.ended.lock().unwrap().get_or_insert_with(Instant::now);
            Ok(())
        }
        fn alive(&self) -> bool {
            !self.ended.lock().unwrap().is_some_and(|t| t.elapsed() >= self.after)
        }
        fn stats(&self) -> warden_core::platform::Stats {
            warden_core::platform::Stats { active_processes: self.left, ..Default::default() }
        }
    }

    fn lingering(app: &AppRef, id: &str, after: Duration, left: u32) -> (Arc<Sandbox>, Arc<Lingers>) {
        let sb = crate::approvals::testutil::sandbox(app, id, Default::default());
        let a = Arc::new(Lingers { ended: Mutex::new(None), after, left });
        *sb.agent.lock().unwrap() = Some(a.clone());
        (sb, a)
    }

    #[test]
    fn stopped_is_said_when_the_programs_are_gone_and_not_before() {
        const NEVER: Duration = Duration::from_secs(3600);
        let app = crate::approvals::testutil::app("gone");
        std::thread::scope(|s| {
            // A moment later, as on Linux: then undo, a new start and a removal find it stopped.
            s.spawn(|| {
                let (sb, a) = lingering(&app, "gone000001", Duration::from_millis(150), 1);
                terminate(&app, &sb, "test", "user").unwrap();
                assert!(!a.alive() && sb.status() == "stopped");
            });
            // Nobody said that the last program ended, but none is left.
            s.spawn(|| {
                let (sb, _) = lingering(&app, "gone000002", NEVER, 0);
                terminate(&app, &sb, "test", "user").unwrap();
                assert_eq!(sb.status(), "stopped");
            });
            // Two programs stay: neither "stopped" nor deleted.
            s.spawn(|| {
                let (sb, _) = lingering(&app, "gone000003", NEVER, 2);
                let err = format!("{:#}", terminate(&app, &sb, "test", "user").unwrap_err());
                assert!(err.contains("2 of its programs still run 2 seconds"), "{err}");
                assert_eq!(sb.status(), "running");
            });
            s.spawn(|| {
                let (sb, _) = lingering(&app, "gone000004", NEVER, 1);
                let err = format!("{:#}", destroy(&app, &sb).unwrap_err());
                assert!(err.contains("nothing was deleted"), "{err}");
                assert!(sb.dir.exists() && app.sandbox(&sb.id).is_some() && sb.status() == "running");
            });
        });
        let mut log: Vec<_> = app.audit.query(&warden_core::audit::Filter { category: Some("control".into()), ..Default::default() }).into_iter()
            .map(|e| (e.sandbox_id.unwrap_or_default(), e.action, e.result)).collect();
        log.sort();
        let want = [("gone000001", "sandbox.terminate", "ok"), ("gone000002", "sandbox.terminate", "ok"), ("gone000003", "sandbox.terminate", "error"), ("gone000004", "sandbox.destroy", "error")];
        assert_eq!(log, want.map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string())));
    }

    /// One thread answers requests here: it goes on with the others while a stop waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_stop_that_waits_holds_up_no_other_request() {
        let app = crate::approvals::testutil::app("gone-async");
        let (sb, _) = lingering(&app, "gone000005", Duration::from_millis(400), 1);
        let ticks = Arc::new(AtomicU16::new(0));
        let others = ticks.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                others.fetch_add(1, Ordering::SeqCst);
            }
        });
        tokio::spawn(async move { terminate(&app, &sb, "test", "user") }).await.unwrap().unwrap();
        assert!(ticks.load(Ordering::SeqCst) >= 5, "{ticks:?}");
    }

    #[test]
    fn opening_a_file_is_not_a_change() {
        use notify::event::{AccessKind, AccessMode, CreateKind, DataChange, ModifyKind, RemoveKind, RenameMode};
        use notify::EventKind;
        // What Linux sends for every opening, by the agent, by you or by AgentWarden itself.
        for kind in [EventKind::Access(AccessKind::Open(AccessMode::Any)), EventKind::Access(AccessKind::Close(AccessMode::Write)), EventKind::Any, EventKind::Other] {
            assert_eq!(change_of(&kind), None, "{kind:?}");
        }
        for (kind, action) in [
            (EventKind::Create(CreateKind::File), "file.create"),
            (EventKind::Modify(ModifyKind::Data(DataChange::Any)), "file.modify"),
            (EventKind::Modify(ModifyKind::Name(RenameMode::Any)), "file.rename"),
            (EventKind::Remove(RemoveKind::File), "file.delete"),
        ] {
            assert_eq!(change_of(&kind), Some(action));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_with_an_old_date_is_still_a_new_one() {
        let dir = std::env::temp_dir().join(format!("aw-ctime-{}", warden_core::short_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (before, after) = (dir.join("before"), dir.join("after"));
        std::fs::write(&before, "x").unwrap();
        std::thread::sleep(Duration::from_millis(1100)); // some disks count whole seconds only
        let then = std::time::SystemTime::now();
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&after, "x").unwrap();
        std::fs::File::options().write(true).open(&after).unwrap().set_modified(std::time::UNIX_EPOCH + Duration::from_secs(86400)).unwrap();
        let old = |p: &Path| touched_before(&std::fs::metadata(p).unwrap(), then);
        assert!(old(&before) && !old(&after));
        std::fs::write(&before, "y").unwrap();
        assert!(!old(&before));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What AgentWarden (or you) put into a new workspace is not told as the agent's doing.
    #[test]
    fn a_change_before_the_first_start_is_not_the_agents() {
        let (app, sb, ws, base) = snap_env("before");
        let ws = strip_unc(std::fs::canonicalize(ws).unwrap());
        sb.meta.write().unwrap().workspace = ws.clone();
        NOT_STARTED.lock().unwrap().insert(sb.id.clone());
        start_fs_watch(&app, &sb);
        let by_agent = |name: &str| {
            let file = ws.join(name);
            std::fs::write(&file, "x").unwrap();
            let until = Instant::now() + Duration::from_secs(30);
            loop {
                let of_file = |e: &warden_core::event::Event| e.resource.as_deref() == Some(&*file.display().to_string());
                if let Some(e) = app.audit.query(&warden_core::audit::Filter { category: Some("filesystem".into()), ..Default::default() }).into_iter().find(of_file) {
                    return (e.details["by_agent"].clone(), e.permission);
                }
                assert!(Instant::now() < until, "no notice about {name}");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        assert_eq!(by_agent("task.txt"), (json!(false), Some("write".into())));
        NOT_STARTED.lock().unwrap().remove(&sb.id);
        assert_eq!(by_agent("notes.md"), (json!(true), Some("write".into())));
        sb.watcher.lock().unwrap().take();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An agent that runs until it is terminated.
    struct Busy(std::sync::atomic::AtomicBool);
    impl RunningAgent for Busy {
        fn pid(&self) -> u32 {
            1
        }
        fn pause(&self) -> Result<()> {
            Ok(())
        }
        fn resume(&self) -> Result<()> {
            Ok(())
        }
        fn terminate(&self) -> Result<()> {
            self.0.store(false, Ordering::SeqCst);
            Ok(())
        }
        fn alive(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
        fn stats(&self) -> warden_core::platform::Stats {
            Default::default()
        }
    }

    /// A question that stays on the screen after its agent is gone could still be answered, and
    /// "always allow" would then hold for the next run.
    #[tokio::test]
    async fn a_stopped_agent_asks_nothing_any_more() {
        use crate::approvals::testutil;
        type End = fn(&AppRef, &Arc<Sandbox>);
        let ends: [(&str, End, &str, &str); 3] = [
            ("askgone001", |app, sb| terminate(app, sb, "test", "user").unwrap(), "the agent was stopped", "stopped"),
            ("askgone002", |app, sb| revoke(app, sb).unwrap(), "the agent's permissions were taken back", "running"),
            ("askgone003", |app, sb| destroy(app, sb).unwrap(), "the sandbox was deleted", "destroyed"),
        ];
        for (id, end, why, status) in ends {
            let app = testutil::app(id);
            let sb = testutil::sandbox(&app, id, Default::default());
            *sb.agent.lock().unwrap() = Some(Arc::new(Busy(std::sync::atomic::AtomicBool::new(true))));
            let (a2, a3) = (app.clone(), app.clone());
            let site = tokio::spawn(async move { crate::approvals::ask(&a2, id, "files.example", 443, Draft::new("approval", "approval.requested", "proxy").sandbox(id)).await });
            let spec = crate::asks::AskSpec {
                sandbox_id: id.into(), kind: "tool".into(), title: "run a command: npm install".into(), detail: String::new(),
                kind_label: "test".into(), can_remember: true, timeout: Duration::from_secs(600), resource: "Bash: npm install".into(),
            };
            let tool = tokio::spawn(async move { crate::asks::ask(&a3, spec).await });
            testutil::wait_pending(&app, 1).await;
            while !crate::asks::list().iter().any(|q| q["sandbox_id"] == id) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let card = crate::approvals::list(&app)[0]["id"].as_str().unwrap().to_string();
            end(&app, &sb);
            assert_eq!(sb.status(), status);
            assert!(crate::approvals::list(&app).is_empty() && !crate::asks::list().iter().any(|q| q["sandbox_id"] == id), "{id}: nothing is asked any more");
            assert!(!crate::approvals::decide(&app, &card, true, true), "{id}: a late yes finds nothing to answer");
            assert_eq!(site.await.unwrap(), Err(why.to_string()));
            assert_eq!(tool.await.unwrap(), crate::asks::Answer::default(), "nobody said no");
            assert!(sb.meta.read().unwrap().network.allow.is_empty());
            let said: Vec<_> = app.audit.query(&warden_core::audit::Filter { category: Some("approval".into()), ..Default::default() }).into_iter()
                .filter(|e| e.action == "approval.decided").map(|e| (e.source.clone(), e.details["reason"].as_str().unwrap_or("").to_string())).collect();
            assert_eq!(said, vec![("daemon".to_string(), why.to_string()); 2], "{id}");
        }
    }

    #[test]
    fn a_daemon_that_ends_stops_its_agents_first_and_starts_no_more() {
        use crate::approvals::testutil;
        let app = testutil::app("stop-all");
        let ended = |app: &AppRef| app.audit.query(&warden_core::audit::Filter { category: Some("control".into()), ..Default::default() }).into_iter().filter(|e| e.action == "sandbox.terminate").collect::<Vec<_>>();
        let agents: Vec<_> = ["stopall001", "stopall002"].into_iter().map(|id| {
            let sb = testutil::sandbox(&app, id, Default::default());
            let agent = Arc::new(Busy(std::sync::atomic::AtomicBool::new(true)));
            *sb.agent.lock().unwrap() = Some(agent.clone());
            sb.set_status("running");
            (sb, agent)
        }).collect();
        let stuck = testutil::sandbox(&app, "stopall003", Default::default());
        *stuck.agent.lock().unwrap() = Some(Arc::new(StuckAgent));
        testutil::sandbox(&app, "stopall004", Default::default()); // nothing runs in this one

        assert_eq!(stop_all_agents(&app, "AgentWarden stopped"), 1);
        for (sb, agent) in &agents {
            assert!(!agent.alive() && sb.status() == "stopped", "{}", sb.id);
        }
        let mut log: Vec<_> = ended(&app).into_iter().map(|e| (e.sandbox_id.unwrap(), e.result)).collect();
        log.sort();
        assert_eq!(log, [("stopall001", "ok"), ("stopall002", "ok"), ("stopall003", "error")].map(|(a, b)| (a.to_string(), b.to_string())));
        let err = start(&app, &agents[0].0, None).unwrap_err();
        assert!(format!("{err:#}").contains("AgentWarden is stopping"), "{err:#}");
        *stuck.agent.lock().unwrap() = None;
    }

    #[cfg(windows)]
    #[test]
    fn copies_keep_attributes_and_the_mark_of_the_web() {
        use std::os::windows::fs::MetadataExt;
        let src = tmp("motw-src");
        std::fs::create_dir_all(&src).unwrap();
        let f = src.join("download.exe");
        std::fs::write(&f, b"MZ").unwrap();
        let zone = "[ZoneTransfer]\r\nZoneId=3\r\n";
        std::fs::write(src.join("download.exe:Zone.Identifier"), zone).unwrap();
        let st = std::process::Command::new("attrib.exe").arg("+h").arg(&f).output().unwrap();
        assert!(st.status.success());
        assert_ne!(std::fs::metadata(&f).unwrap().file_attributes() & 0x2, 0);
        std::fs::write(src.join("plain.txt"), b"p").unwrap();
        let dst = tmp("motw-dst");
        let (mut files, mut bytes) = (0, 0);
        copy_dir(&src, &dst, &mut files, &mut bytes).unwrap();
        assert_eq!(files, 2);
        let out = dst.join("download.exe");
        assert_eq!(std::fs::read(&out).unwrap(), b"MZ");
        assert_ne!(std::fs::metadata(&out).unwrap().file_attributes() & 0x2, 0, "still hidden");
        assert_eq!(std::fs::read_to_string(dst.join("download.exe:Zone.Identifier")).unwrap(), zone, "the mark of the web is kept");
        assert!(std::fs::read(dst.join("plain.txt:Zone.Identifier")).is_err(), "no mark is added");
        assert_eq!(std::fs::metadata(dst.join("plain.txt")).unwrap().file_attributes() & 0x2, 0);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }
}
