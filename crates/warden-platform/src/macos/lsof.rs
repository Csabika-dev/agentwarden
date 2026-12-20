//! Reading `lsof -nP -iTCP -Ts -F pnT` (field output), which ships with macOS and needs
//! no administrator rights for the user's own programs. Pure, so it is tested everywhere.
//!
//! Field lines: `p<pid>` starts a process, `f<fd>` a file, `n<name>` the addresses
//! (`127.0.0.1:52000->140.82.112.3:443`, `*:8080`, `[::1]:9000`), `TST=<state>` the TCP
//! state. Other lines are ignored.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use warden_core::netwatch::Conn;

/// MIB_TCP_STATE numbers (the numbering `warden_core::netwatch` uses on every OS).
pub fn state_number(s: &str) -> u32 {
    match s {
        "CLOSED" => 1,
        "LISTEN" => 2,
        "SYN_SENT" => 3,
        "SYN_RCVD" | "SYN_RECEIVED" => 4,
        "ESTABLISHED" => 5,
        "FIN_WAIT_1" | "FIN_WAIT1" => 6,
        "FIN_WAIT_2" | "FIN_WAIT2" => 7,
        "CLOSE_WAIT" => 8,
        "CLOSING" => 9,
        "LAST_ACK" => 10,
        "TIME_WAIT" => 11,
        _ => 0,
    }
}

fn split_addr(s: &str) -> Option<(Option<IpAddr>, u16)> {
    let (host, port) = if let Some(r) = s.strip_prefix('[') {
        let (h, p) = r.split_once(']')?;
        (h, p.strip_prefix(':')?)
    } else {
        s.rsplit_once(':')?
    };
    let port = if port == "*" { 0 } else { port.parse().ok()? };
    let ip = match host {
        "*" => None,
        h => Some(h.parse::<IpAddr>().ok()?),
    };
    Some((ip, port))
}

#[derive(Default)]
struct Pending {
    name: Option<String>,
    state: Option<String>,
}

fn finish(pid: u32, p: &mut Pending, out: &mut Vec<Conn>) {
    let (Some(name), state) = (p.name.take(), p.state.take()) else {
        p.state = None;
        return;
    };
    let (local, remote) = match name.split_once("->") {
        Some((l, r)) => (l, Some(r)),
        None => (name.as_str(), None),
    };
    let Some((lip, lport)) = split_addr(local) else { return };
    let (rip, rport) = match remote.and_then(split_addr) {
        Some((ip, port)) => (ip, port),
        None => (None, 0),
    };
    let unspecified = if matches!(lip, Some(IpAddr::V6(_))) { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) };
    let state = state.as_deref().map(state_number).unwrap_or(if remote.is_some() { 5 } else { 2 });
    out.push(Conn { pid, state, local_port: lport, remote: rip.unwrap_or(unspecified), remote_port: rport });
}

pub fn parse(out: &str) -> Vec<Conn> {
    let mut conns = vec![];
    let mut pid: Option<u32> = None;
    let mut cur = Pending::default();
    for line in out.lines() {
        let Some(tag) = line.chars().next() else { continue };
        let val = &line[tag.len_utf8()..];
        match tag {
            'p' => {
                if let Some(p) = pid {
                    finish(p, &mut cur, &mut conns);
                }
                pid = val.parse().ok();
            }
            'f' => {
                if let Some(p) = pid {
                    finish(p, &mut cur, &mut conns);
                }
            }
            'n' => cur.name = Some(val.to_string()),
            'T' => {
                if let Some(st) = val.strip_prefix("ST=") {
                    cur.state = Some(st.to_string());
                }
            }
            _ => {}
        }
    }
    if let Some(p) = pid {
        finish(p, &mut cur, &mut conns);
    }
    conns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_field_output() {
        let out = "p123\nf5\nn127.0.0.1:52000->140.82.112.3:443\nTST=ESTABLISHED\nTQR=0\nf6\nn*:8080\nTST=LISTEN\np456\nf9\nn[::1]:9000\nTST=LISTEN\nf10\nn[fe80::1]:5000->[2001:db8::2]:443\nTST=SYN_SENT\n";
        let c = parse(out);
        assert_eq!(c.len(), 4);
        assert_eq!((c[0].pid, c[0].state, c[0].local_port, c[0].remote, c[0].remote_port), (123, 5, 52000, "140.82.112.3".parse().unwrap(), 443));
        assert_eq!((c[1].pid, c[1].state, c[1].local_port, c[1].remote_port), (123, 2, 8080, 0));
        assert_eq!((c[2].pid, c[2].state, c[2].local_port), (456, 2, 9000));
        assert_eq!((c[3].state, c[3].remote, c[3].remote_port), (3, "2001:db8::2".parse().unwrap(), 443));
    }

    #[test]
    fn ignores_garbage() {
        assert!(parse("").is_empty());
        assert!(parse("pxyz\nnnot an address\n\n").is_empty());
        assert_eq!(state_number("BOGUS"), 0);
    }
}
