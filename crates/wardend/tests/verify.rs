//! The program `warden-verify` itself, on a record written by the real log: untouched, then
//! with one character changed. (tests/ui-pages-check.mjs does the same with a real export.)
use std::path::Path;
use std::process::{Command, Stdio};
use warden_core::audit::AuditLog;
use warden_core::event::Draft;

#[test]
fn one_changed_character_is_named() {
    let dir = std::env::temp_dir().join(format!("aw-verify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("audit.jsonl");
    let log = AuditLog::open(&path, "test").unwrap();
    for i in 1..=30 {
        log.record(Draft::new("process", "process.start", "test").resource(format!("program-{i}.")).details(serde_json::json!({ "cost": i as f64 * 0.1 })));
    }
    let head = serde_json::json!({ "export": "agentwarden-forensic-log", "sandbox": null, "chain_verification": log.verify() });
    let export = format!("{head}\n{}", std::fs::read_to_string(&path).unwrap());
    let copy = dir.join("my copy.ndjson");
    let run = |args: &[&Path]| {
        let o = Command::new(env!("CARGO_BIN_EXE_warden-verify")).args(args).stdin(Stdio::null()).output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    };
    std::fs::write(&copy, &export).unwrap();
    let (code, out) = run(&[&copy]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.starts_with("INTACT: all 30 records fit together"), "{out}");

    let changed = export.replacen("program-21.", "program-22.", 1);
    assert_eq!(export.bytes().zip(changed.bytes()).filter(|(a, b)| a != b).count(), 1);
    std::fs::write(&copy, changed).unwrap();
    let (code, out) = run(&[&copy]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.starts_with("CHANGED: record #21 is not what AgentWarden wrote."), "{out}");

    // Without the export's first line it cannot tell whether something is missing at the end.
    let (code, out) = run(&[&path]);
    assert!(code == Some(3) && out.starts_with("INTACT: all 30 records fit together"), "{out}");

    let (code, out) = run(&[&dir.join("nothing here")]);
    assert_eq!(code, Some(2), "{out}");
    let (code, out) = run(&[]);
    assert!(code == Some(2) && out.starts_with("usage: warden-verify"), "{out}");
    drop(log);
    let _ = std::fs::remove_dir_all(&dir);
}
