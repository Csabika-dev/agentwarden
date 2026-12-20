//! What Windows shows an ordinary user about connections: the TCP table with the process
//! that owns each connection (`GetExtendedTcpTable`) and the list of running programs with
//! their parents (Toolhelp). No administrator rights, no driver, nothing is changed.
//!
//! Checked against Microsoft's documentation on 2026-12-20:
//! - `GetExtendedTcpTable` lists "TCP endpoints available to the application" and names no
//!   privilege. That an ordinary user sees other programs' connections with their process
//!   ids is not written there; the test in `wardend::netwatch` proves it on this PC.
//! - Ports in `MIB_TCPROW_OWNER_PID` / `MIB_TCP6ROW_OWNER_PID` are in network byte order;
//!   IPv4 addresses are stored like `in_addr`.
//! - `PROCESSENTRY32W.th32ParentProcessID` is "the process that created this process";
//!   nothing says it is cleared when that process ends, so the caller checks start times.
//! - `GetProcessTimes` needs `PROCESS_QUERY_LIMITED_INFORMATION`, which `OpenProcess` only
//!   gives when the process's own access list allows it: programs of other users and
//!   protected system programs stay closed, and their start time is unknown.
//! - Byte counts per connection (`GetPerTcpConnectionEStats`) need administrator rights to
//!   switch on, and the UDP table has no remote address. Neither is used.
use warden_core::netwatch::Snapshot;

#[cfg(windows)]
pub fn snapshot() -> anyhow::Result<Snapshot> {
    imp::snapshot()
}

/// Linux: /proc/net/tcp and tcp6, with each socket's owner found through /proc/<pid>/fd.
#[cfg(target_os = "linux")]
pub fn snapshot() -> anyhow::Result<Snapshot> {
    crate::linux::procfs::net_snapshot()
}

/// macOS: libproc for the programs, `lsof` (part of macOS) for the connections.
#[cfg(target_os = "macos")]
pub fn snapshot() -> anyhow::Result<Snapshot> {
    crate::macos::netstat_snapshot()
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn snapshot() -> anyhow::Result<Snapshot> {
    anyhow::bail!("watching connections is only built for Windows, Linux and macOS")
}

#[cfg(windows)]
mod imp {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use anyhow::{bail, Result};
    use warden_core::netwatch::{Conn, Proc, Snapshot};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful Open/Create call and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn snapshot() -> Result<Snapshot> {
        let procs = processes()?;
        let mut conns = Vec::new();
        let mut problems = Vec::new();
        match table(AF_INET) {
            Ok(buf) => conns.extend(rows::<MIB_TCPROW_OWNER_PID>(&buf).map(|r| Conn {
                pid: r.dwOwningPid,
                state: r.dwState,
                local_port: port(r.dwLocalPort),
                remote: IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())),
                remote_port: port(r.dwRemotePort),
            })),
            Err(e) => problems.push(format!("IPv4 connections: {e}")),
        }
        match table(AF_INET6) {
            Ok(buf) => conns.extend(rows::<MIB_TCP6ROW_OWNER_PID>(&buf).map(|r| Conn {
                pid: r.dwOwningPid,
                state: r.dwState,
                local_port: port(r.dwLocalPort),
                remote: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                remote_port: port(r.dwRemotePort),
            })),
            Err(e) => problems.push(format!("IPv6 connections: {e}")),
        }
        if problems.len() == 2 {
            bail!("{}", problems.join("; "));
        }
        Ok(Snapshot { procs, conns, problems })
    }

    /// The port sits in the low 16 bits, in network byte order.
    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    /// The whole TCP table of one address family, as Windows wrote it.
    fn table(family: u32) -> Result<Vec<u32>> {
        let mut size = 64 * 1024u32;
        // The table can grow between asking for its size and reading it.
        for _ in 0..4 {
            // u32 units keep the buffer aligned for the rows, whose fields are all u32 or u8.
            let mut buf = vec![0u32; (size as usize).div_ceil(4)];
            // SAFETY: `buf` is writable for `size` bytes and `size` is a valid in/out pointer.
            let rc = unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0) };
            match rc {
                NO_ERROR => return Ok(buf),
                ERROR_INSUFFICIENT_BUFFER => size += 16 * 1024,
                other => bail!("error {other}"),
            }
        }
        bail!("the table kept growing")
    }

    /// The rows of a `MIB_TCPTABLE_OWNER_PID` / `MIB_TCP6TABLE_OWNER_PID`: a u32 count, then the rows.
    fn rows<T: Copy>(buf: &[u32]) -> impl Iterator<Item = T> + '_ {
        let room = (buf.len().saturating_sub(1) * 4) / std::mem::size_of::<T>();
        let count = (buf.first().copied().unwrap_or(0) as usize).min(room);
        // SAFETY: row `i` lies inside `buf` (count is capped by the room after the count
        // field), the buffer is 4-byte aligned like the row types, and they are plain data.
        (0..count).map(move |i| unsafe { buf.as_ptr().add(1).cast::<T>().add(i).read() })
    }

    fn processes() -> Result<Vec<Proc>> {
        // SAFETY: plain call; the handle is checked and closed by `Handle`.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            bail!("the list of running programs could not be read: {}", std::io::Error::last_os_error());
        }
        let snap = Handle(snap);
        let mut out = Vec::with_capacity(512);
        // SAFETY: PROCESSENTRY32W is plain data; dwSize is set as the API requires.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: `snap` is a live snapshot handle and `e` a correctly sized entry.
        let mut more = unsafe { Process32FirstW(snap.0, &mut e) } != 0;
        while more {
            let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
            let image = String::from_utf16_lossy(&e.szExeFile[..len]);
            let (created, path) = details(e.th32ProcessID, image.to_ascii_lowercase().starts_with("warden"));
            out.push(Proc { pid: e.th32ProcessID, parent: e.th32ParentProcessID, image, created, path });
            // SAFETY: as above.
            more = unsafe { Process32NextW(snap.0, &mut e) } != 0;
        }
        Ok(out)
    }

    /// When the process started and, if asked, where its program file is. Both None for a
    /// process this user may not open.
    fn details(pid: u32, want_path: bool) -> (Option<u64>, Option<String>) {
        // SAFETY: plain call; a null handle means "not allowed" or "gone".
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return (None, None);
        }
        let h = Handle(h);
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: `h` is a live process handle with the right the call needs; the four out pointers are valid.
        let ok = unsafe { GetProcessTimes(h.0, &mut created, &mut exit, &mut kernel, &mut user) } != 0;
        let created = ok.then_some((created.dwHighDateTime as u64) << 32 | created.dwLowDateTime as u64);
        let path = want_path.then(|| {
            let mut buf = [0u16; 1024];
            let mut n = buf.len() as u32;
            // SAFETY: `buf` is writable for `n` UTF-16 units and `n` is a valid in/out pointer.
            let ok = unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) } != 0;
            ok.then(|| String::from_utf16_lossy(&buf[..n as usize]))
        });
        (created, path.flatten())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_table_shows_this_process_and_its_own_listener() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let me = std::process::id();
            let snap = snapshot().unwrap();
            assert!(snap.problems.is_empty(), "{:?}", snap.problems);
            let mine = snap.procs.iter().find(|p| p.pid == me).expect("this process is in the list");
            assert!(mine.created.is_some(), "an ordinary user can read the start time of their own program");
            assert!(mine.image.to_ascii_lowercase().ends_with(".exe"), "{}", mine.image);
            assert!(snap.procs.iter().any(|p| p.pid == mine.parent), "the parent (cargo or the shell) is listed too");
            assert!(snap.conns.iter().any(|c| c.pid == me && c.state == warden_core::netwatch::STATE_LISTEN && c.local_port == port), "the listener, with the port in host order");
            let out = snap.conns.iter().find(|c| c.pid == me && c.remote_port == port && c.state != warden_core::netwatch::STATE_LISTEN).expect("the outgoing connection");
            assert_eq!(out.remote, IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_eq!(out.local_port, client.local_addr().unwrap().port());
        }
    }
}
