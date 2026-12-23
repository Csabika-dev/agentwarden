//! Emergency lockdown: the part the daemon and the hook program share.
//!
//! `<data>\lockdown.json` says whether lockdown is on. The daemon writes it when lockdown
//! starts and deletes it when lockdown ends. The hook program (`warden-guard`) reads it when
//! it cannot reach the daemon, so the emergency stop also holds while AgentWarden is down.
//!
//! One rule keeps a broken file from locking the person out: **only a file that can be read
//! and says `"on": true` means ON.** Missing, empty, cut short, damaged or unreadable all
//! mean OFF. The file is not a lock: any program running as the user can delete it, and
//! can also create it.
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::guard::{ActionKind, Rule};

/// What the hook tells the AI when it refuses an action because of lockdown.
pub const FOR_MODEL: &str = "AgentWarden lockdown is on: the person pressed the emergency stop, so this action was refused. \
Do not try another way to do it. Stop now and tell the person that lockdown is on and that they can end it in AgentWarden.";

/// The same for the person, where the tool shows hook messages.
pub const FOR_USER: &str = "Lockdown is on, so AgentWarden refused this. To end lockdown, open AgentWarden and press \"End lockdown\".";

/// A lockdown file is a few hundred bytes. Anything much bigger is not ours.
const MAX_BYTES: u64 = 16 * 1024;

/// The content of `<data>\lockdown.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LockFile {
    #[serde(default)]
    pub v: u32,
    /// Required: a file without it is damaged, not "on".
    pub on: bool,
    /// AgentWarden's id for this lockdown (`[a-z0-9]{10}`).
    #[serde(default)]
    pub id: String,
    /// When it started (RFC 3339).
    #[serde(default)]
    pub since: String,
    /// Where it was started: "dashboard" or "tray".
    #[serde(default)]
    pub by: String,
}

/// What the lockdown file says.
#[derive(Debug, Clone, PartialEq)]
pub enum Lock {
    /// No file, or a file that says off.
    Off,
    On(LockFile),
    /// There is a file but what is in it cannot be used. Counts as OFF; the daemon reports it.
    Damaged(String),
    /// There is a file but Windows did not let it be opened or read (with the error's
    /// number). Counts as OFF as well, but it may be readable a moment later: another
    /// program can hold a file for a short time.
    Unreadable(Option<i32>),
}

pub fn path(data: &Path) -> PathBuf {
    data.join("lockdown.json")
}

/// Reads the lockdown file in `data`. Never fails: see [`Lock`].
pub fn read(data: &Path) -> Lock {
    let mut f = match std::fs::File::open(path(data)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Lock::Off,
        Err(e) => return Lock::Unreadable(e.raw_os_error()),
    };
    let mut bytes = vec![];
    match f.by_ref().take(MAX_BYTES + 1).read_to_end(&mut bytes) {
        Ok(n) if n as u64 > MAX_BYTES => return Lock::Damaged("is far too big".into()),
        Ok(_) => {}
        Err(e) => return Lock::Unreadable(e.raw_os_error()),
    }
    let Some(text) = crate::ownfile::decode(bytes) else { return Lock::Damaged("is not text".into()) };
    match serde_json::from_str::<LockFile>(&text) {
        Ok(l) if l.on => Lock::On(l),
        Ok(_) => Lock::Off,
        Err(e) => Lock::Damaged(format!("is not a lockdown file: {e}")),
    }
}

/// Whether the lockdown file in `data` says ON. For the hook program when the daemon cannot
/// be reached; the daemon itself keeps the state in memory.
pub fn is_on(data: &Path) -> bool {
    matches!(read(data), Lock::On(_))
}

/// Whether an action may still run while lockdown is on: only what is known to change
/// nothing (reading files and searching in them), and only if the normal rules had nothing
/// to say about it. Everything else is refused, tool kinds AgentWarden does not know
/// included. `fixed` is the normal rules' answer for the action.
///
/// `Search` here means searching files on this PC. A search on the web sends its question
/// to another computer, so a tool's web search must arrive as `Web`, which is refused.
pub fn allows(kind: &ActionKind, fixed: Rule) -> bool {
    matches!(kind, ActionKind::Read { .. } | ActionKind::Search { .. }) && fixed == Rule::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aw-core-lockdown-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn only_reading_and_searching_pass_during_lockdown() {
        let read = ActionKind::Read { paths: vec!["src/main.rs".into()] };
        let search = ActionKind::Search { query: "todo".into() };
        assert!(allows(&read, Rule::Allow));
        assert!(allows(&search, Rule::Allow));
        // A read the normal rules would ask about or block (a secret) is refused: nobody is asked during lockdown.
        assert!(!allows(&read, Rule::Ask));
        assert!(!allows(&read, Rule::Block));
        let refused = [
            ActionKind::Shell { command: "git status".into() },
            ActionKind::Shell { command: "ls".into() },
            ActionKind::Write { paths: vec!["notes.txt".into()] },
            ActionKind::Delete { paths: vec!["notes.txt".into()] },
            ActionKind::Web { url: "https://example.com".into() },
            ActionKind::Mcp { server: "files".into(), tool: "read".into(), arguments: "{}".into() },
            // Tool kinds AgentWarden does not know (sub-agents, notebooks, plugins) could do anything.
            ActionKind::Other,
        ];
        for kind in &refused {
            for fixed in [Rule::Allow, Rule::Ask, Rule::Block] {
                assert!(!allows(kind, fixed), "{kind:?} must be refused during lockdown");
            }
        }
    }

    #[test]
    fn only_a_readable_file_that_says_on_means_on() {
        let d = dir("read");
        assert_eq!(read(&d), Lock::Off, "no file");
        assert!(!is_on(&d));

        let on = LockFile { v: 1, on: true, id: "abcdefghij".into(), since: "2026-12-20T14:03:00.000Z".into(), by: "dashboard".into() };
        std::fs::write(path(&d), serde_json::to_vec_pretty(&on).unwrap()).unwrap();
        assert_eq!(read(&d), Lock::On(on.clone()));
        assert!(is_on(&d));

        std::fs::write(path(&d), serde_json::to_vec(&LockFile { on: false, ..on.clone() }).unwrap()).unwrap();
        assert_eq!(read(&d), Lock::Off, "a file that says off");

        let whole = serde_json::to_string(&on).unwrap();
        // Saved again by another program, with a byte order mark or as UTF-16: it still says "on".
        let utf16 = [vec![0xff, 0xfe], whole.encode_utf16().flat_map(u16::to_le_bytes).collect()].concat();
        for same in [format!("\u{feff}{whole}").into_bytes(), utf16] {
            std::fs::write(path(&d), &same).unwrap();
            assert_eq!(read(&d), Lock::On(on.clone()), "{:?}", &same[..4]);
        }
        let big = format!("{{\"on\":true,\"id\":\"{}\"}}", "a".repeat(MAX_BYTES as usize));
        for bad in ["", "   ", "{", &whole[..whole.len() / 2], "not json", "null", "[]", "{}", r#"{"v":1}"#, r#"{"on":"yes"}"#, r#"{"on":1}"#, "\u{feff}\0\0\0\0", &big] {
            std::fs::write(path(&d), bad).unwrap();
            assert!(matches!(read(&d), Lock::Damaged(_)), "{:?} must count as damaged", &bad[..bad.len().min(40)]);
            assert!(!is_on(&d), "a damaged file means OFF: {:?}", &bad[..bad.len().min(40)]);
        }
        std::fs::write(path(&d), [0xff, 0xfe, 0x00, 0x7b]).unwrap();
        assert!(matches!(read(&d), Lock::Damaged(_)), "not text");

        // Something that cannot be opened as a file at all.
        std::fs::remove_file(path(&d)).unwrap();
        std::fs::create_dir(path(&d)).unwrap();
        assert!(!is_on(&d));
        assert!(matches!(read(&d), Lock::Unreadable(_)), "{:?}", read(&d));
        let _ = std::fs::remove_dir_all(&d);
    }
}
