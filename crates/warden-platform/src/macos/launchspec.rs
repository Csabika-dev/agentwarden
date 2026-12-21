//! Pure helpers for a macOS launch: which AgentWarden channels the launch names (and so
//! the profile allows), the process environment, and turning terminal output into lines.
use std::path::PathBuf;

/// Environment variables whose value, when it is an absolute path, names a Unix socket
/// the sandbox may connect to (the AgentWarden proxy and gateway channels). The daemon
/// sets them; nothing the agent controls reaches them.
pub const CHANNEL_VARS: &[&str] = &["WARDEN_PROXY_PIPE", "WARDEN_GATEWAY_PIPE", "WARDEN_PROXY_SOCKET", "WARDEN_GATEWAY_SOCKET"];
/// More channels: `WARDEN_CHANNEL_0`, `WARDEN_CHANNEL_1`, ... (for example MCP servers).
pub const CHANNEL_PREFIX: &str = "WARDEN_CHANNEL_";
/// Comma-separated 127.0.0.1 ports of the daemon's own per-sandbox proxy and AI gateway
/// (outside the sandbox; they require the sandbox's credential and token) that the sandbox
/// may connect to. Set by the daemon for agents started through warden-bridge. Connect
/// only: a profile never lets a sandbox listen or be connected to.
pub const AGENTWARDEN_PORTS_VAR: &str = "WARDEN_SANDBOX_PORTS";
/// Variables whose URL, when it points to 127.0.0.1 / localhost, names an AgentWarden
/// port the sandbox may connect to (the daemon's per-sandbox proxy and gateway ports,
/// which require the sandbox's own credential).
pub const PORT_URL_VARS: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ANTHROPIC_BASE_URL"];

pub const DEFAULT_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Channels {
    pub sockets: Vec<PathBuf>,
    pub connect_ports: Vec<u16>,
}

fn push<T: PartialEq>(v: &mut Vec<T>, x: T) {
    if !v.contains(&x) {
        v.push(x);
    }
}

/// The port of `http://127.0.0.1:PORT/...` (with or without credentials), or None when
/// the URL does not point to this computer's loopback address.
pub fn loopback_port(url: &str) -> Option<u16> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let (h, p) = r.split_once(']')?;
        (h, p.strip_prefix(':')?)
    } else {
        hostport.rsplit_once(':')?
    };
    if !matches!(host.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1") {
        return None;
    }
    port.parse::<u16>().ok().filter(|p| *p != 0)
}

/// The channels named in a launch's environment: sockets, and the daemon's own ports named
/// in [`AGENTWARDEN_PORTS_VAR`]. `tcp` also allows the daemon's own loopback ports named in
/// the proxy and gateway URLs. Never a port to listen on.
pub fn channels(env: &[(String, String)], tcp: bool) -> Channels {
    let mut c = Channels::default();
    for (k, v) in env {
        let is_channel = CHANNEL_VARS.contains(&k.as_str()) || k.strip_prefix(CHANNEL_PREFIX).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if is_channel && v.starts_with('/') && !v.contains('\0') {
            push(&mut c.sockets, PathBuf::from(v));
        }
        if k == AGENTWARDEN_PORTS_VAR {
            for p in v.split(',').filter_map(|p| p.trim().parse::<u16>().ok()).filter(|p| *p != 0) {
                push(&mut c.connect_ports, p);
            }
        }
        if tcp && PORT_URL_VARS.contains(&k.as_str()) {
            if let Some(p) = loopback_port(v) {
                push(&mut c.connect_ports, p);
            }
        }
    }
    c
}

/// The environment the sandboxed process gets: exactly the launch's, plus a Unix
/// `PATH` and `TMPDIR` when the launch did not name them.
pub fn environment(env: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = env.iter().filter(|(k, _)| !k.is_empty() && !k.contains('=') && !k.contains('\0')).cloned().collect();
    out.retain(|(_, v)| !v.contains('\0'));
    let get = |out: &Vec<(String, String)>, k: &str| out.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    match get(&out, "PATH") {
        // A Windows-style PATH (from a launch built for Windows) is useless here.
        Some(p) if p.contains(';') || p.contains('\\') => {
            out.retain(|(k, _)| k != "PATH");
            out.push(("PATH".into(), DEFAULT_PATH.into()));
        }
        Some(_) => {}
        None => out.push(("PATH".into(), DEFAULT_PATH.into())),
    }
    if get(&out, "TMPDIR").is_none() {
        if let Some(t) = get(&out, "TMP").or_else(|| get(&out, "TEMP")).filter(|t| t.starts_with('/')) {
            out.push(("TMPDIR".into(), t));
        }
    }
    out
}

/// Turns raw terminal bytes into readable text: drops ANSI escape sequences (colours,
/// cursor moves, window titles) and keeps what a carriage return would leave visible.
pub fn clean_line(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => match it.peek() {
                Some('[') => {
                    it.next();
                    // CSI: parameters and intermediates, then one final byte 0x40..0x7e.
                    for c in it.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') => {
                    it.next();
                    // OSC / DCS / APC / PM: up to BEL or ESC \.
                    while let Some(c) = it.next() {
                        if c == '\u{07}' {
                            break;
                        }
                        if c == '\u{1b}' && it.peek() == Some(&'\\') {
                            it.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    it.next();
                }
                None => {}
            },
            '\r' => {
                // "50%\r100%" shows "100%"; a trailing CR (CRLF) changes nothing.
                if it.peek().is_some_and(|n| *n != '\n') {
                    out.clear();
                }
            }
            '\n' => {}
            '\u{08}' => {
                out.pop();
            }
            c if c.is_control() && c != '\t' => {}
            c => out.push(c),
        }
    }
    out.trim_end().to_string()
}

/// Truncates `s` to at most `max` bytes on a character boundary. Returns whether it cut.
pub fn truncate_utf8(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    true
}

/// argv from a `KERN_PROCARGS2` buffer: `argc` (native int), the executable path, NUL
/// padding, then `argc` NUL-terminated arguments (then the environment, never read).
pub fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    if buf.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes(buf[..4].try_into().ok()?);
    if !(0..=65536).contains(&argc) {
        return None;
    }
    let mut rest = &buf[4..];
    // Executable path.
    let end = rest.iter().position(|b| *b == 0)?;
    rest = &rest[end..];
    // Padding.
    let start = rest.iter().position(|b| *b != 0)?;
    rest = &rest[start..];
    let mut args = Vec::with_capacity(argc as usize);
    for _ in 0..argc {
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        args.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        if end >= rest.len() {
            break;
        }
        rest = &rest[end + 1..];
    }
    Some(args)
}

/// One command line from argv, quoted like a POSIX shell would need it.
pub fn join_args(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if !a.is_empty() && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./=:,+@%".contains(&b)) {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn channels_come_only_from_the_named_variables() {
        let e = env(&[
            ("WARDEN_PROXY_PIPE", "/run/aw/sb1-proxy.sock"),
            ("WARDEN_GATEWAY_PIPE", r"\\.\pipe\agentwarden-sb1-gateway"),
            ("WARDEN_CHANNEL_0", "/run/aw/mcp.sock"),
            ("WARDEN_CHANNEL_X", "/run/aw/not-a-channel.sock"),
            ("WARDEN_WORKSPACE", "/Users/me/ws"),
            ("HOME", "/Users/me"),
            ("HTTP_PROXY", "http://sb:token@127.0.0.1:50111"),
            ("HTTPS_PROXY", "http://sb:token@127.0.0.1:50111"),
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:50112"),
            ("OTHER_URL", "http://127.0.0.1:7878"),
            ("WARDEN_SANDBOX_PORTS", "50200, 50201,0,x"),
        ]);
        let c = channels(&e, true);
        assert_eq!(c.sockets, vec![PathBuf::from("/run/aw/sb1-proxy.sock"), PathBuf::from("/run/aw/mcp.sock")]);
        assert_eq!(c.connect_ports, vec![50111, 50112, 50200, 50201]);
        let c = channels(&e, false);
        assert_eq!(c.connect_ports, vec![50200, 50201], "the ports the daemon named for a bridged agent, nothing from the URLs");
    }

    #[test]
    fn loopback_ports_only_for_this_computer() {
        assert_eq!(loopback_port("http://127.0.0.1:8080"), Some(8080));
        assert_eq!(loopback_port("http://u:p@localhost:8080/x"), Some(8080));
        assert_eq!(loopback_port("http://[::1]:9/"), Some(9));
        assert_eq!(loopback_port("http://127.0.0.1"), None);
        assert_eq!(loopback_port("http://127.0.0.1:0"), None);
        assert_eq!(loopback_port("http://example.com:8080"), None);
        assert_eq!(loopback_port("http://127.0.0.1.evil.com:8080"), None);
        assert_eq!(loopback_port("http://evil.com:1@127.0.0.1:80"), Some(80));
        assert_eq!(loopback_port("http://127.0.0.1:80@evil.com:90"), None);
    }

    #[test]
    fn environment_gets_a_unix_path() {
        let e = environment(&env(&[("PATH", r"C:\Windows\System32;C:\Windows"), ("TMP", "/ws/tmp"), ("BAD=KEY", "x")]));
        assert!(e.contains(&("PATH".into(), DEFAULT_PATH.into())));
        assert!(e.contains(&("TMPDIR".into(), "/ws/tmp".into())));
        assert!(!e.iter().any(|(k, _)| k == "BAD=KEY"));
        let e = environment(&env(&[("PATH", "/opt/homebrew/bin:/usr/bin")]));
        assert_eq!(e, env(&[("PATH", "/opt/homebrew/bin:/usr/bin")]));
    }

    #[test]
    fn terminal_output_becomes_plain_lines() {
        assert_eq!(clean_line(b"\x1b[1;32mok\x1b[0m done\r\n"), "ok done");
        assert_eq!(clean_line(b"50%\r100%"), "100%");
        assert_eq!(clean_line(b"\x1b]0;title\x07hello"), "hello");
        assert_eq!(clean_line(b"\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\"), "link");
        assert_eq!(clean_line(b"abc\x08d"), "abd");
        assert_eq!(clean_line(b"\xff\xfe ok"), "\u{fffd}\u{fffd} ok");
        assert_eq!(clean_line(b"tab\there"), "tab\there");
    }

    #[test]
    fn procargs2_is_parsed() {
        let mut b = 3i32.to_ne_bytes().to_vec();
        b.extend_from_slice(b"/bin/sh\0\0\0\0sh\0-c\0echo 'hi there'\0HOME=/x\0");
        assert_eq!(parse_procargs2(&b).unwrap(), vec!["sh", "-c", "echo 'hi there'"]);
        assert_eq!(join_args(&parse_procargs2(&b).unwrap()), r#"sh -c 'echo '\''hi there'\'''"#);
        assert!(parse_procargs2(&[1, 0]).is_none());
        let mut b = (-1i32).to_ne_bytes().to_vec();
        b.extend_from_slice(b"/x\0\0a\0");
        assert!(parse_procargs2(&b).is_none());
    }

    #[test]
    fn truncation_keeps_characters_whole() {
        let mut s = "aé".to_string();
        assert!(truncate_utf8(&mut s, 2));
        assert_eq!(s, "a");
    }
}
