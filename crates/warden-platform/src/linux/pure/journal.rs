//! journald's native protocol (systemd.journal-fields(7), "Native Journal Protocol"):
//! one datagram per entry to /run/systemd/journal/socket, made of `NAME=value\n` fields;
//! a value that contains a newline is sent as `NAME\n`, a 64-bit little-endian length,
//! the bytes, and `\n`. No C library is needed.

/// syslog priorities journald uses.
pub const PRIO_ERR: u8 = 3;
pub const PRIO_WARNING: u8 = 4;
pub const PRIO_INFO: u8 = 6;

/// Bounded so that one entry always fits in a datagram (journald accepts far more, but a
/// mirror of an audit event needs no more than this; the audit log keeps the full text).
pub const MAX_MESSAGE: usize = 8 * 1024;

fn field(out: &mut Vec<u8>, name: &str, value: &str) {
    if value.contains('\n') {
        out.extend_from_slice(name.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    } else {
        out.extend_from_slice(name.as_bytes());
        out.push(b'=');
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
}

/// The datagram for one entry.
pub fn entry(priority: u8, message: &str) -> Vec<u8> {
    let mut msg = message.to_string();
    if msg.len() > MAX_MESSAGE {
        let mut cut = MAX_MESSAGE;
        while !msg.is_char_boundary(cut) {
            cut -= 1;
        }
        msg.truncate(cut);
        msg.push_str(" ...[truncated]");
    }
    let mut out = Vec::with_capacity(msg.len() + 96);
    field(&mut out, "MESSAGE", &msg);
    field(&mut out, "PRIORITY", &priority.to_string());
    field(&mut out, "SYSLOG_IDENTIFIER", "agentwarden");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_and_multi_line_messages() {
        assert_eq!(entry(PRIO_INFO, "hello"), b"MESSAGE=hello\nPRIORITY=6\nSYSLOG_IDENTIFIER=agentwarden\n".to_vec());
        let e = entry(PRIO_WARNING, "a\nb");
        let mut want = b"MESSAGE\n".to_vec();
        want.extend_from_slice(&3u64.to_le_bytes());
        want.extend_from_slice(b"a\nb\nPRIORITY=4\nSYSLOG_IDENTIFIER=agentwarden\n");
        assert_eq!(e, want);
    }

    #[test]
    fn long_messages_are_cut_on_a_character_boundary() {
        let e = entry(PRIO_ERR, &"ä".repeat(MAX_MESSAGE));
        let s = String::from_utf8(e).unwrap();
        assert!(s.contains("[truncated]") && s.len() < MAX_MESSAGE + 200);
    }
}
