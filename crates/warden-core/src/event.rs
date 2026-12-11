use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Self::Info,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcInfo {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetInfo {
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_out: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_in: Option<u64>,
}

/// One normalized audit record. Every component (OS monitors, proxy, gateway,
/// analyzer, user controls) produces these; the audit log chains them by hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub id: String,
    pub ts: String,
    pub sandbox_id: Option<String>,
    pub agent_id: Option<String>,
    pub os: String,
    /// filesystem | process | terminal | network | dns | api | sandbox | policy | approval | alert | control
    pub category: String,
    pub action: String,
    pub resource: Option<String>,
    pub process: Option<ProcInfo>,
    pub network: Option<NetInfo>,
    /// Permission level in effect, e.g. "appcontainer:no-network", "read", "write"
    pub permission: Option<String>,
    /// ok | denied | blocked | error | pending
    pub result: String,
    pub severity: Severity,
    /// Which component observed it: os-monitor, fs-monitor, proxy, gateway, analyzer, user, daemon
    pub source: String,
    #[serde(default)]
    pub details: Value,
    pub prev_hash: String,
    pub hash: String,
}

/// An event before the audit log assigns sequence, id, timestamp and hashes.
#[derive(Debug, Clone)]
pub struct Draft {
    pub sandbox_id: Option<String>,
    pub agent_id: Option<String>,
    pub category: String,
    pub action: String,
    pub resource: Option<String>,
    pub process: Option<ProcInfo>,
    pub network: Option<NetInfo>,
    pub permission: Option<String>,
    pub result: String,
    pub severity: Severity,
    pub source: String,
    pub details: Value,
}

impl Draft {
    pub fn new(category: &str, action: &str, source: &str) -> Self {
        Self {
            sandbox_id: None,
            agent_id: None,
            category: category.into(),
            action: action.into(),
            resource: None,
            process: None,
            network: None,
            permission: None,
            result: "ok".into(),
            severity: Severity::Info,
            source: source.into(),
            details: Value::Null,
        }
    }
    pub fn sandbox(mut self, id: &str) -> Self {
        self.sandbox_id = Some(id.into());
        self
    }
    pub fn agent(mut self, id: &str) -> Self {
        self.agent_id = Some(id.into());
        self
    }
    pub fn resource(mut self, r: impl Into<String>) -> Self {
        self.resource = Some(r.into());
        self
    }
    pub fn process(mut self, p: ProcInfo) -> Self {
        self.process = Some(p);
        self
    }
    pub fn network(mut self, n: NetInfo) -> Self {
        self.network = Some(n);
        self
    }
    pub fn permission(mut self, p: impl Into<String>) -> Self {
        self.permission = Some(p.into());
        self
    }
    pub fn result(mut self, r: &str) -> Self {
        self.result = r.into();
        self
    }
    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
    pub fn details(mut self, d: Value) -> Self {
        self.details = d;
        self
    }
}
