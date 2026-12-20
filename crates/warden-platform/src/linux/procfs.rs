//! Reading processes from /proc: who is in a sandbox, what they run, and the TCP table
//! with the owning process (for the network view). Only the user's own processes can be
//! examined in detail; others show up with their name only, like on Windows.
use super::pure::parse;
use std::path::Path;

pub fn stat(pid: u32) -> Option<parse::Stat> {
    parse::stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

pub fn exe(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.display().to_string())
}

pub fn cmdline(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    (!raw.is_empty()).then(|| parse::cmdline(&raw))
}

/// The inode of a namespace of `pid` ("pid", "net", "user", ...).
pub fn ns(pid: u32, kind: &str) -> Option<u64> {
    parse::ns_inode(&std::fs::read_link(format!("/proc/{pid}/ns/{kind}")).ok()?.to_string_lossy())
}

/// Every pid in /proc.
pub fn all_pids() -> Vec<u32> {
    let Ok(rd) = std::fs::read_dir("/proc") else { return vec![] };
    rd.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
}

/// Processes whose PID namespace is `pidns` (the sandbox's processes when there is no
/// cgroup to list them).
pub fn in_pid_ns(pidns: u64) -> Vec<u32> {
    all_pids().into_iter().filter(|p| ns(*p, "pid") == Some(pidns)).collect()
}

pub fn alive(pid: u32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 || super::sys::errno() == libc::EPERM }
}

/// Clock ticks per second (for /proc times).
pub fn ticks() -> u64 {
    // SAFETY: plain query.
    let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if t > 0 {
        t as u64
    } else {
        100
    }
}

pub fn page_size() -> u64 {
    // SAFETY: plain query.
    let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if p > 0 {
        p as u64
    } else {
        4096
    }
}

/// The snapshot the network view uses: every process with its parent and start time,
/// and every TCP connection with the process that holds its socket.
pub fn net_snapshot() -> anyhow::Result<warden_core::netwatch::Snapshot> {
    use std::collections::HashMap;
    use warden_core::netwatch::{Conn, Proc, Snapshot};
    let mut procs = vec![];
    let mut owner: HashMap<u64, u32> = HashMap::new();
    for pid in all_pids() {
        let Some(st) = stat(pid) else { continue };
        let exe_path = exe(pid);
        let image = exe_path.as_deref().and_then(|p| Path::new(p.trim_end_matches(" (deleted)")).file_name().map(|f| f.to_string_lossy().to_string())).unwrap_or(st.comm.clone());
        let path = image.starts_with("warden").then(|| exe_path.clone()).flatten();
        procs.push(Proc { pid, parent: st.ppid, image, created: Some(st.starttime), path });
        if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
            for e in rd.flatten() {
                if let Some(ino) = std::fs::read_link(e.path()).ok().and_then(|l| parse::socket_inode(&l.to_string_lossy())) {
                    owner.entry(ino).or_insert(pid);
                }
            }
        }
    }
    let mut conns = vec![];
    let mut problems = vec![];
    for (file, what) in [("/proc/net/tcp", "IPv4"), ("/proc/net/tcp6", "IPv6")] {
        match std::fs::read_to_string(file) {
            Ok(s) => {
                for r in parse::tcp_table(&s) {
                    // A socket of another user's program has no owner this user can see (0).
                    let pid = owner.get(&r.inode).copied().unwrap_or(0);
                    conns.push(Conn { pid, state: r.state, local_port: r.local_port, remote: r.remote, remote_port: r.remote_port });
                }
            }
            Err(e) => problems.push(format!("{what} connections: {e}")),
        }
    }
    if problems.len() == 2 {
        anyhow::bail!("{}", problems.join("; "));
    }
    Ok(Snapshot { procs, conns, problems })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_and_its_listener_are_in_the_snapshot() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let me = std::process::id();
        let snap = net_snapshot().unwrap();
        let mine = snap.procs.iter().find(|p| p.pid == me).expect("this process is listed");
        assert!(mine.created.is_some());
        assert!(snap.procs.iter().any(|p| p.pid == mine.parent), "the parent is listed too");
        assert!(snap.conns.iter().any(|c| c.pid == me && c.state == warden_core::netwatch::STATE_LISTEN && c.local_port == port), "the listener with its owner");
        assert!(snap.conns.iter().any(|c| c.pid == me && c.remote_port == port && c.state == 5), "the open connection");
        assert!(stat(me).unwrap().starttime > 0);
        assert!(cmdline(me).is_some() && exe(me).is_some());
        assert!(in_pid_ns(ns(me, "pid").unwrap()).contains(&me));
    }
}
