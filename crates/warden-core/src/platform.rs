//! The seam between the platform-neutral core and each OS backend.
//! Every OS implements `Isolator`; the daemon only talks to these traits.
//! Backends must report honestly what they can and cannot do via `capabilities()`.
use crate::event::Draft;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CapStatus {
    /// Implemented and active.
    Working,
    /// Implemented with a documented limitation.
    Partial,
    /// Implemented but needs a one-time elevated step by the user.
    NeedsAdmin,
    /// Not available in this build / on this OS.
    Unsupported,
}

#[derive(Debug, Clone, Serialize)]
pub struct Capability {
    pub area: String,
    pub name: String,
    pub status: CapStatus,
    pub detail: String,
}

impl Capability {
    pub fn new(area: &str, name: &str, status: CapStatus, detail: &str) -> Self {
        Self { area: area.into(), name: name.into(), status, detail: detail.into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    pub memory_mb: u64,
    pub cpu_percent: u32,
    pub max_processes: u32,
    /// Low-impact (gaming) mode: every process of the sandbox runs at below-normal
    /// priority, so games and other foreground programs always come first.
    #[serde(default)]
    pub low_priority: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self { memory_mb: 2048, cpu_percent: 50, max_processes: 64, low_priority: false }
    }
}

/// The OS-level principal a sandbox runs as (AppContainer SID on Windows,
/// a uid/namespace set on Linux, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub name: String,
    pub sid: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    Write,
}

pub struct LaunchSpec {
    pub sandbox_id: String,
    pub cmdline: String,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    pub limits: Limits,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub active_processes: u32,
    pub total_processes: u32,
    pub memory_bytes: u64,
    pub peak_memory_bytes: u64,
    pub cpu_time_ms: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
}

/// What a successful `revoke`/`repair` found besides removing access.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AclReport {
    /// Objects the sandbox had created with permissions of its own choosing
    /// (e.g. access for all AppContainers or Everyone, or a deny entry for the
    /// user) that were reset to inherit from their folder. Capped list.
    pub repaired: Vec<String>,
    pub repaired_count: usize,
    /// Access that remains but predates the sandbox (left unchanged). Capped list.
    pub warnings: Vec<String>,
}

/// Where backends send what they observe. Called from OS threads.
pub type Sink = Arc<dyn Fn(Draft) + Send + Sync>;

/// Error returned by `RunningAgent::pause` when not every process of the agent
/// could be suspended. Pause fails closed: the backend then terminates the
/// agent instead (`terminated`), so nothing keeps running behind a "paused" label.
#[derive(Debug, Clone)]
pub struct PauseFailed {
    pub detail: String,
    pub terminated: bool,
    pub terminate_error: Option<String>,
}

impl std::fmt::Display for PauseFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "could not suspend every process in the sandbox ({})", self.detail)?;
        match (&self.terminated, &self.terminate_error) {
            (true, _) => write!(f, "; the sandbox was terminated instead"),
            (false, Some(e)) => write!(f, "; terminating the sandbox also failed: {e}"),
            (false, None) => write!(f, "; the sandbox could not be terminated"),
        }
    }
}

impl std::error::Error for PauseFailed {}

pub trait RunningAgent: Send + Sync {
    fn pid(&self) -> u32;
    /// Suspends every process of the agent. Idempotent: pausing a paused agent
    /// is a no-op (suspensions never stack). If any process cannot be suspended
    /// the backend terminates the agent and returns a `PauseFailed` error.
    fn pause(&self) -> Result<()>;
    /// Undoes `pause`. Idempotent: resuming a running agent is a no-op.
    fn resume(&self) -> Result<()>;
    fn terminate(&self) -> Result<()>;
    fn alive(&self) -> bool;
    fn stats(&self) -> Stats;
}

pub trait Isolator: Send + Sync {
    fn os(&self) -> &'static str;
    fn capabilities(&self) -> Vec<Capability>;
    fn create_identity(&self, sandbox_id: &str) -> Result<Identity>;
    fn delete_identity(&self, id: &Identity) -> Result<()>;
    /// Grants `access` to `path` (recursively). Write never includes the right to
    /// change permissions or ownership. Replaces any earlier grant for this identity.
    fn grant(&self, id: &Identity, path: &Path, access: Access) -> Result<()>;
    /// Removes this identity's access to `path`, including access the sandbox
    /// arranged for itself below it (objects it created with their own
    /// permissions are reset). Returns an error if any of it may remain, so
    /// callers can keep showing the grant as still active.
    fn revoke(&self, id: &Identity, path: &Path) -> Result<AclReport>;
    /// Resets the permissions of objects below `path` that the sandbox created
    /// with permissions of its own choosing, without touching the sandbox's own
    /// grant (used on the workspace before it is wiped or deleted).
    fn repair(&self, _id: &Identity, _path: &Path) -> Result<AclReport> {
        Ok(AclReport::default())
    }
    fn launch(&self, id: &Identity, spec: LaunchSpec, sink: Sink) -> Result<Arc<dyn RunningAgent>>;
    /// Whether a sandbox is held to [`Limits::max_processes`] on this PC.
    fn limits_processes(&self) -> bool {
        true
    }
    /// Whether this sandbox identity may reach host loopback (needed for
    /// third-party agents that use HTTP(S)_PROXY over TCP).
    fn loopback_enabled(&self, _id: &Identity) -> bool {
        false
    }
    /// Starts the (possibly elevated) flow to allow loopback for this identity.
    fn request_loopback(&self, _id: &Identity) -> Result<()> {
        anyhow::bail!("not supported on this platform")
    }
}

/// A backend for an OS this build does not implement yet. It reports every
/// capability as unsupported and refuses to launch rather than pretending.
pub struct UnsupportedIsolator(pub &'static str);

impl Isolator for UnsupportedIsolator {
    fn os(&self) -> &'static str {
        self.0
    }
    fn capabilities(&self) -> Vec<Capability> {
        vec![Capability::new(
            "isolation",
            "Sandbox backend",
            CapStatus::Unsupported,
            "No isolation backend for this OS in this build yet (planned: Linux namespaces/cgroups + nftables, macOS Virtualization.framework).",
        )]
    }
    fn create_identity(&self, _: &str) -> Result<Identity> {
        anyhow::bail!("sandboxing is not implemented on {} in this build", self.0)
    }
    fn delete_identity(&self, _: &Identity) -> Result<()> {
        Ok(())
    }
    fn grant(&self, _: &Identity, _: &Path, _: Access) -> Result<()> {
        anyhow::bail!("unsupported")
    }
    fn revoke(&self, _: &Identity, _: &Path) -> Result<AclReport> {
        Ok(AclReport::default())
    }
    fn launch(&self, _: &Identity, _: LaunchSpec, _: Sink) -> Result<Arc<dyn RunningAgent>> {
        anyhow::bail!("unsupported")
    }
}
