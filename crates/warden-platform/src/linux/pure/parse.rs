//! Parsers for what Linux reports in text files: /proc/<pid>/stat, /proc/<pid>/cmdline,
//! /proc/<pid>/cgroup, /proc/net/tcp{,6} and the cgroup v2 interface files.
//! Formats as documented in proc(5) and the kernel's Documentation/admin-guide/cgroup-v2.rst.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The fields of /proc/<pid>/stat the backend uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub comm: String,
    /// R running, S sleeping, D disk sleep, T stopped, t tracing stop, Z zombie, ...
    pub state: char,
    pub ppid: u32,
    /// Clock ticks spent in user and kernel mode.
    pub utime: u64,
    pub stime: u64,
    /// Clock ticks after boot at which the process started (never changes, so with the
    /// pid it names one process even when pids are reused).
    pub starttime: u64,
    /// Resident set size in pages.
    pub rss_pages: u64,
    /// Where its command line begins and ends in its memory: the same as its parent's until it
    /// starts a program of its own, then another place. (0, 0) when this user may not look.
    pub args: (u64, u64),
}

/// /proc/<pid>/stat. The command name is in parentheses and may itself contain spaces and
/// parentheses, so the fields after it are found from the last ')'.
pub fn stat(s: &str) -> Option<Stat> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let comm = s.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = s.get(close + 1..)?.split_whitespace().collect();
    // rest[0] is field 3 (state); field n is rest[n - 3].
    let f = |n: usize| rest.get(n - 3).copied();
    let place = |n: usize| f(n).and_then(|v| v.parse().ok()).unwrap_or(0);
    Some(Stat {
        comm,
        state: f(3)?.chars().next()?,
        ppid: f(4)?.parse().ok()?,
        utime: f(14)?.parse().ok()?,
        stime: f(15)?.parse().ok()?,
        starttime: f(22)?.parse().ok()?,
        rss_pages: f(24)?.parse().ok()?,
        args: (place(48), place(49)),
    })
}

/// /proc/<pid>/cmdline (NUL-separated arguments) as one readable line: arguments with
/// spaces or quotes are put in single quotes the way a POSIX shell would read them.
pub fn cmdline(raw: &[u8]) -> String {
    let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
    raw.split(|b| *b == 0).map(|a| shell_quote(&String::from_utf8_lossy(a))).collect::<Vec<_>>().join(" ")
}

/// POSIX shell quoting: plain words stay as they are, anything else goes in single quotes.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./=:,+@%".contains(&b)) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The cgroup v2 path of a process from /proc/<pid>/cgroup ("0::/user.slice/..." line).
pub fn cgroup_v2_path(s: &str) -> Option<String> {
    s.lines().find_map(|l| l.strip_prefix("0::")).map(|p| p.trim().to_string())
}

/// `key value` lines of a flat-keyed cgroup file (cgroup.events, memory.events, pids.events,
/// cpu.stat).
pub fn keyed(s: &str, key: &str) -> Option<u64> {
    s.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()? == key).then(|| it.next()?.parse().ok()).flatten()
    })
}

/// Sum of `rbytes=` and `wbytes=` over all devices in io.stat.
pub fn io_stat(s: &str) -> (u64, u64) {
    let (mut r, mut w) = (0u64, 0u64);
    for tok in s.split_whitespace() {
        if let Some(v) = tok.strip_prefix("rbytes=") {
            r += v.parse::<u64>().unwrap_or(0);
        } else if let Some(v) = tok.strip_prefix("wbytes=") {
            w += v.parse::<u64>().unwrap_or(0);
        }
    }
    (r, w)
}

/// The inode in a namespace link ("pid:[4026531836]").
pub fn ns_inode(link: &str) -> Option<u64> {
    link.split_once(":[")?.1.strip_suffix(']')?.parse().ok()
}

/// Where something is mounted below `dir`, by /proc/<pid>/mountinfo: each place once, the outer ones
/// first. A blank, a tab, a line end and a backslash stand there as `\040`, `\011`, `\012`, `\134`.
pub fn mounts_below(mountinfo: &[u8], dir: &[u8]) -> Vec<Vec<u8>> {
    let digit = |b: Option<&u8>| b.filter(|b| (b'0'..=b'7').contains(b)).map(|b| u32::from(b - b'0'));
    let plain = |field: &[u8]| {
        let (mut out, mut k) = (Vec::with_capacity(field.len()), 0);
        while k < field.len() {
            match (field[k], digit(field.get(k + 1)), digit(field.get(k + 2)), digit(field.get(k + 3))) {
                (b'\\', Some(a), Some(b), Some(c)) => {
                    out.push((a * 64 + b * 8 + c) as u8);
                    k += 4;
                }
                (c, ..) => {
                    out.push(c);
                    k += 1;
                }
            }
        }
        out
    };
    let below = |p: &Vec<u8>| p.strip_prefix(dir).is_some_and(|rest| rest.len() > 1 && (rest[0] == b'/' || dir == b"/"));
    let mut found: Vec<Vec<u8>> = mountinfo.split(|b| *b == b'\n').filter_map(|l| l.split(|b| *b == b' ').nth(4)).map(plain).filter(below).collect();
    found.sort();
    found.dedup();
    found
}

/// The socket inode in an fd link ("socket:[12345]").
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// One row of /proc/net/tcp or /proc/net/tcp6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRow {
    /// Already translated to the MIB_TCP_STATE numbers the rest of AgentWarden uses
    /// (2 listening, 3 SYN sent, 5 established, ...).
    pub state: u32,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub inode: u64,
}

/// Linux TCP states (include/net/tcp_states.h) to MIB_TCP_STATE.
pub fn mib_state(linux: u32) -> u32 {
    match linux {
        0x01 => 5,  // ESTABLISHED
        0x02 => 3,  // SYN_SENT
        0x03 => 4,  // SYN_RECV
        0x04 => 6,  // FIN_WAIT1
        0x05 => 7,  // FIN_WAIT2
        0x06 => 11, // TIME_WAIT
        0x07 => 1,  // CLOSE
        0x08 => 8,  // CLOSE_WAIT
        0x09 => 10, // LAST_ACK
        0x0A => 2,  // LISTEN
        0x0B => 9,  // CLOSING
        _ => 12,    // (NEW_SYN_RECV and anything newer): not an open connection
    }
}

/// An address as /proc/net/tcp prints it: the raw in-memory words in hex, each 32-bit word
/// in the machine's byte order (little-endian on x86_64 and aarch64).
fn addr(hex: &str) -> Option<(IpAddr, u16)> {
    let (a, p) = hex.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let word = |i: usize| -> Option<[u8; 4]> { Some(u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16).ok()?.to_le_bytes()) };
    let ip = match a.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some((ip, port))
}

pub fn tcp_table(s: &str) -> Vec<TcpRow> {
    s.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (_, local_port) = addr(f.get(1)?)?;
            let (remote, remote_port) = addr(f.get(2)?)?;
            let state = mib_state(u32::from_str_radix(f.get(3)?, 16).ok()?);
            let inode = f.get(9)?.parse().ok()?;
            Some(TcpRow { state, local_port, remote, remote_port, inode })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_a_strange_program_name() {
        let s = "4242 (we ird) (x)) S 1 4242 4242 0 -1 4194560 100 0 0 0 7 3 0 0 20 0 1 0 98765 1000000 250 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        let st = stat(s).unwrap();
        assert_eq!(st.comm, "we ird) (x)");
        assert_eq!((st.state, st.ppid, st.utime, st.stime, st.starttime, st.rss_pages, st.args), ('S', 1, 7, 3, 98765, 250, (0, 0)));
        assert_eq!(stat(&format!("{s} 11 12 13 140001 140032 140032 140099 0")).unwrap().args, (140001, 140032));
        assert!(stat("garbage").is_none());
    }

    #[test]
    fn cmdline_is_quoted_like_a_shell_would_read_it() {
        assert_eq!(cmdline(b"/bin/sh\0-c\0echo 'hi' there\0"), r"/bin/sh -c 'echo '\''hi'\'' there'");
        assert_eq!(cmdline(b""), "''");
        assert_eq!(shell_quote("a$b"), "'a$b'");
    }

    #[test]
    fn cgroup_and_keyed_files() {
        assert_eq!(cgroup_v2_path("0::/user.slice/user-1000.slice/user@1000.service/app.slice/agentwarden-x.scope\n").unwrap(), "/user.slice/user-1000.slice/user@1000.service/app.slice/agentwarden-x.scope");
        assert_eq!(cgroup_v2_path("12:pids:/x\n"), None);
        let ev = "populated 1\nfrozen 0\n";
        assert_eq!(keyed(ev, "frozen"), Some(0));
        assert_eq!(keyed(ev, "populated"), Some(1));
        assert_eq!(keyed("low 0\nhigh 0\nmax 3\noom 1\noom_kill 1\n", "oom_kill"), Some(1));
        assert_eq!(io_stat("8:0 rbytes=100 wbytes=20 rios=1 wios=1\n8:16 rbytes=5 wbytes=1\n"), (105, 21));
        assert_eq!(ns_inode("pid:[4026531836]"), Some(4026531836));
        assert_eq!(socket_inode("socket:[123]"), Some(123));
        assert_eq!(socket_inode("pipe:[123]"), None);
    }

    #[test]
    fn what_is_mounted_below_a_folder() {
        let info = b"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
            30 22 0:30 / /usr/lib/modules/6.18 ro shared:9 - overlay none rw\n\
            31 22 8:2 / /usr/src rw - ext4 /dev/sdb rw\n\
            32 31 8:3 / /usr/src/a\\040b\\134c rw - ext4 /dev/sdc rw\n\
            33 31 8:3 / /usr/src rw - ext4 /dev/sdc rw\n\
            34 22 8:4 / /usr2 rw - ext4 /dev/sdd rw\n";
        let below = |d: &str| mounts_below(info, d.as_bytes()).into_iter().map(|p| String::from_utf8(p).unwrap()).collect::<Vec<_>>();
        assert_eq!(below("/usr"), ["/usr/lib/modules/6.18", "/usr/src", "/usr/src/a b\\c"]);
        assert_eq!(below("/usr/src"), ["/usr/src/a b\\c"]);
        assert_eq!(below("/usr2"), Vec::<String>::new());
        assert_eq!(below("/").len(), 4);
        assert_eq!(mounts_below(b"\n1 2\n\xff \xff \xff \xff /usr/\xff\\04\n", b"/usr"), [b"/usr/\xff\\04".to_vec()]);
    }

    #[test]
    fn tcp_tables_for_both_families() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                  0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 31337 1 0000000000000000 100 0 0 10 0\n\
                  1: 0100007F:D431 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 31338 1 0000000000000000 20 4 30 10 -1\n";
        let rows = tcp_table(v4);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], TcpRow { state: 2, local_port: 8080, remote: "0.0.0.0".parse().unwrap(), remote_port: 0, inode: 31337 });
        assert_eq!((rows[1].state, rows[1].local_port, rows[1].remote, rows[1].remote_port), (5, 0xD431, "127.0.0.1".parse().unwrap(), 8080));
        let v6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                  0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555 1 0000000000000000 100 0 0 10 0\n\
                  1: 0000000000000000FFFF00000100007F:9C40 B80D0120000000000000000001000000:01BB 02 00000000:00000000 00:00000000 00000000  1000        0 556 1\n";
        let rows = tcp_table(v6);
        assert_eq!(rows[0].remote, "::".parse::<IpAddr>().unwrap());
        assert_eq!((rows[0].state, rows[0].local_port), (2, 22));
        assert_eq!(rows[1].remote, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!((rows[1].state, rows[1].remote_port), (3, 443));
    }
}
