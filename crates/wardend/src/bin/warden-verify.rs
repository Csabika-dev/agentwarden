//! warden-verify: checks an exported activity record on its own.
//!
//! warden-verify <exported file>
//!
//! It needs no running AgentWarden, no settings and no network, reads the one file it is given
//! and writes nothing. Change one character in a copy of the file, run it again, and it names
//! the record. Exit code: 0 nothing wrong found, 1 changed or not complete, 2 not a record, 3
//! nothing wrong found, but the file cannot tell whether records are missing (one sandbox's
//! records, or a file without an export's first line).
//! What it can and cannot show: `warden_core::auditcheck::check_file`.
use warden_core::auditcheck::{check_file, FileResult};

const USAGE: &str = "usage: warden-verify <exported file>\n\nChecks a record exported from AgentWarden (\"Export forensic log\"): whether every entry still\nmatches its own fingerprint and follows the one before it. Reads the file, changes nothing.\n\nExit code: 0 nothing wrong found, 1 changed or not complete, 2 not a record,\n3 nothing wrong found, but the file cannot tell whether records are missing.";

/// Dragging a file onto the program opens a window of its own, which would close before
/// anyone could read the answer. Started from a terminal, or by another program, it just ends.
#[cfg(windows)]
fn wait_if_own_window() {
    use std::io::IsTerminal;
    use windows_sys::Win32::System::Console::GetConsoleProcessList;
    let mut ids = [0u32; 2];
    // SAFETY: room for two ids, as said.
    let alone = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), 2) } == 1;
    if alone && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        println!("\nPress Enter to close this window.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

#[cfg(not(windows))]
fn wait_if_own_window() {}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let code = match (args.next(), args.next()) {
        (Some(f), None) if f != "--help" && f != "-h" => {
            let r = check_file(std::path::Path::new(&f));
            println!("{}", r.text);
            match r.result {
                FileResult::Fits => 0,
                FileResult::Broken => 1,
                FileResult::NotARecord => 2,
                FileResult::FitsInPart => 3,
            }
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    wait_if_own_window();
    std::process::exit(code);
}
