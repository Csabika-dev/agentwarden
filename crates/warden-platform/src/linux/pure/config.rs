//! What the daemon hands to the sandbox's init process (`warden-sandbox-init`) on its
//! standard input: an 8-byte little-endian length, then this structure as JSON. The
//! init process builds the sandbox from it and nothing else; it reads no environment
//! variable of its own except the one that says which job it has.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Environment variable that tells `warden-sandbox-init` which job it has.
#[allow(dead_code)] // unused when the tests of this file run on another system
pub const INIT_ENV: &str = "WARDEN_SANDBOX_INIT";
/// Upper bound for the settings, so a broken writer cannot make the init read forever.
#[allow(dead_code)]
pub const MAX_CONFIG: u64 = 16 << 20;

/// One step of building the sandbox's file system, in order. Every `dst` is an absolute
/// path as the agent will see it; the init process puts it below the new root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Mount {
    /// An empty folder (on the sandbox's own read-only root).
    Dir { dst: PathBuf },
    /// A fresh in-memory file system (for /dev and /dev/shm).
    Tmpfs { dst: PathBuf, mode: u32, size_mb: u32 },
    /// `src` of the real system shown at `dst`, read-only unless `write`. Never through a
    /// link at `src` itself; never with set-user-id programs; device files only if `dev`.
    /// `optional`: skipped when `src` does not exist (for system folders).
    Bind { src: PathBuf, dst: PathBuf, write: bool, dev: bool, optional: bool },
    /// A new /proc that shows only the sandbox's own processes.
    Proc { dst: PathBuf },
    /// A private /dev/pts (best effort: some kernels do not allow it in a user namespace).
    DevPts { dst: PathBuf },
    /// A symbolic link (merged /usr systems: /bin -> usr/bin).
    Symlink { target: PathBuf, dst: PathBuf },
}

/// A loopback port inside the sandbox whose connections the init process passes on to a
/// Unix socket of the daemon (the Linux counterpart of the Windows named pipes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub port: u16,
    pub socket: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitConfig {
    pub sandbox_id: String,
    /// The user's real ids. The agent runs as them (in a nested user namespace without
    /// capabilities), so files it creates belong to the user as usual.
    pub uid: u32,
    pub gid: u32,
    /// An empty folder the new root is built on (a tmpfs is mounted there first).
    pub root: PathBuf,
    pub mounts: Vec<Mount>,
    pub cwd: PathBuf,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub forwards: Vec<Forward>,
    /// Apply Landlock as a second layer under the mount tree (kernel ABI 2 or later).
    pub landlock: bool,
    pub seccomp: bool,
    pub low_priority: bool,
    pub hostname: String,
}

impl InitConfig {
    pub fn encode(&self) -> Vec<u8> {
        let body = serde_json::to_vec(self).expect("the sandbox settings are plain data");
        let mut out = (body.len() as u64).to_le_bytes().to_vec();
        out.extend(body);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(body).map_err(|e| format!("the sandbox settings could not be read: {e}"))
    }
}

/// One line on the init process's status channel (its standard output), as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum Status {
    /// The namespaces exist; `pid1` is the sandbox's init (PID 1 inside) as the host sees it.
    Forked { pid1: u32 },
    /// The agent's program is about to start with everything in place.
    Running { landlock_abi: u32, seccomp: bool },
    /// Building the sandbox failed; nothing of the agent ran.
    Error { message: String },
}

impl Status {
    pub fn line(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec(self).expect("plain data");
        v.push(b'\n');
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_with_a_length_prefix() {
        let c = InitConfig {
            sandbox_id: "sb1".into(),
            uid: 1000,
            gid: 1000,
            root: "/run/user/1000/agentwarden/r/root".into(),
            mounts: vec![Mount::Proc { dst: "/proc".into() }, Mount::Bind { src: "/usr".into(), dst: "/usr".into(), write: false, dev: false, optional: true }],
            cwd: "/home/me/ws".into(),
            argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
            env: vec![("HOME".into(), "/home/me/ws/home".into())],
            forwards: vec![Forward { port: 4100, socket: "/run/x/proxy.sock".into() }],
            landlock: true,
            seccomp: true,
            low_priority: false,
            hostname: "agentwarden".into(),
        };
        let enc = c.encode();
        let n = u64::from_le_bytes(enc[..8].try_into().unwrap()) as usize;
        assert_eq!(n, enc.len() - 8);
        assert_eq!(InitConfig::decode(&enc[8..]).unwrap(), c);
        assert!(InitConfig::decode(b"{").is_err());
    }

    #[test]
    fn status_lines_are_single_json_lines() {
        let l = Status::Error { message: "a\nb".into() }.line();
        assert_eq!(l.iter().filter(|b| **b == b'\n').count(), 1);
        let back: Status = serde_json::from_slice(&l[..l.len() - 1]).unwrap();
        assert_eq!(back, Status::Error { message: "a\nb".into() });
        assert_eq!(String::from_utf8(Status::Forked { pid1: 7 }.line()).unwrap(), "{\"stage\":\"forked\",\"pid1\":7}\n");
    }
}
