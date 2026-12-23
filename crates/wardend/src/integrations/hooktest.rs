//! Proof that the exact command each tool's settings hold really starts the check program,
//! under the shell that tool uses, from folders with awkward names. The shells of Windows are
//! here, those of Linux and macOS in `hooktest/unix.rs`.
//!
//! The real `warden-guard` belongs to Guard mode (tests/hook_program.rs starts that one). Here
//! a tiny stand-in is compiled and copied under that name: it reports its arguments and the
//! bytes it got on stdin, and leaves with the exit code it is told to. Every shell is started
//! hidden.
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use serde_json::{json, Value};

use super::tests::{scratch, Scratch};
use super::{claude, jsonedit, shell, Env, Tool};
#[cfg(windows)]
use super::{antigravity, codex, copilot, cursor, gemini, grok, payload};
#[cfg(windows)]
use crate::guard::{Dialect, HookEvent};
#[cfg(windows)]
use warden_core::guard::ActionKind;

#[cfg(unix)]
mod unix;

/// No window on the person's screen while the tests run.
fn hidden(c: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

const STANDIN: &str = r#"
use std::io::Read;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdin = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut stdin);
    let hex: String = stdin.iter().map(|b| format!("{b:02x}")).collect();
    let report = format!("args={};stdin={hex}", args.join(" "));
    if let Ok(file) = std::env::var("AW_STANDIN_REPORT") {
        let _ = std::fs::write(file, &report);
    }
    // For a run under a real tool, which starts the program several times: one line each.
    if let Ok(file) = std::env::var("AW_STANDIN_LOG") {
        use std::io::Write;
        if let Ok(mut log) = std::fs::OpenOptions::new().create(true).append(true).open(file) {
            let _ = writeln!(log, "{report}");
        }
    }
    // What a tool reads back: non-ASCII on purpose.
    println!("{{\"decision\":\"deny\",\"reason\":\"gr\u{fc}\u{df}e \u{2014} \u{65e5}\u{672c}\"}}");
    std::process::exit(std::env::var("AW_STANDIN_EXIT").ok().and_then(|c| c.parse().ok()).unwrap_or(0));
}
"#;
const STANDIN_SAYS: &str = "{\"decision\":\"deny\",\"reason\":\"grüße — 日本\"}";

/// The message a tool pipes in: non-ASCII on purpose.
const MESSAGE: &str = r#"{"tool_name":"Shell","tool_input":{"command":"echo grüße 日本"},"cwd":"C:\\proj"}"#;

/// Folder names that break careless quoting.
#[cfg(unix)]
use unix::FOLDERS;
#[cfg(windows)]
const FOLDERS: [&str; 11] = ["plain", "with space", "brackets [x] {y}", "round (x86)", "amp & co", "o'neil", "grüße ñ 日本", "semi;colon,eq=x", "dollar $HOME `tick` #x", "all [x] (y) & o'neil é", "curly o\u{2019}neil \u{2018}x"];

/// The stand-in, compiled once and kept beside the test program.
fn standin() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let hash = STANDIN.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
        let suffix = std::env::consts::EXE_SUFFIX;
        let exe = dir.join(format!("aw-hook-standin-{hash:016x}{suffix}"));
        if !exe.exists() {
            let rustc = Path::new(env!("CARGO")).with_file_name(format!("rustc{suffix}"));
            assert!(rustc.exists(), "the stand-in for {} needs rustc next to cargo, and {} is not there", shell::PROGRAM, rustc.display());
            let source = dir.join(format!("aw-hook-standin-{}.rs", std::process::id()));
            let fresh = dir.join(format!("aw-hook-standin-{}{suffix}", std::process::id()));
            std::fs::write(&source, STANDIN).unwrap();
            let out = hidden(Command::new(rustc).args(["--edition", "2021", "-C", "debuginfo=0", "-o"]).arg(&fresh).arg(&source)).output().unwrap();
            let _ = std::fs::remove_file(&source);
            assert!(out.status.success(), "the stand-in did not compile: {}", String::from_utf8_lossy(&out.stderr));
            // Another test program may have built it in the meantime; either copy will do.
            if std::fs::rename(&fresh, &exe).is_err() {
                let _ = std::fs::remove_file(&fresh);
            }
        }
        exe
    })
}

/// A copy of the stand-in, named like the hook program, in each awkward folder.
fn programs(s: &Scratch) -> Vec<PathBuf> {
    FOLDERS
        .iter()
        .map(|folder| {
            let program = s.dir.join(folder).join(shell::PROGRAM);
            std::fs::create_dir_all(program.parent().unwrap()).unwrap();
            // Linux does not start a file that somebody still has open for writing, and a child
            // of another test may have inherited that from this process. So another one copies.
            if cfg!(unix) {
                assert!(Command::new("cp").arg(standin()).arg(&program).status().unwrap().success());
            } else {
                std::fs::copy(standin(), &program).unwrap();
            }
            program
        })
        .collect()
}

/// AgentWarden's entries as the tool will find them in its file: (event, entry).
fn written(tool: &dyn Tool, env: &Env, program: &Path) -> anyhow::Result<Vec<(String, Value)>> {
    let layout = tool.layout();
    let doc = jsonedit::value(&layout.add(None, &tool.entries(env, program)?, &[])?)?;
    let mut out = vec![];
    for (event, items) in doc[layout.root].as_object().unwrap() {
        for item in items.as_array().unwrap() {
            let entries = item.get("hooks").and_then(Value::as_array).cloned().unwrap_or_else(|| vec![item.clone()]);
            out.extend(entries.into_iter().map(|entry| (event.clone(), entry)));
        }
    }
    assert!(!out.is_empty());
    Ok(out)
}

#[cfg(windows)]
fn before(tool: &dyn Tool, env: &Env, program: &Path) -> (String, Value) {
    written(tool, env, program).unwrap().into_iter().find(|(event, _)| event.to_lowercase().starts_with("pre") || event == "BeforeTool").unwrap()
}

struct Ran {
    /// Whether the stand-in was started at all.
    started: bool,
    args: String,
    stdin: Vec<u8>,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(s: &Scratch, shell: &mut Command, stdin: &[u8], exit: i32) -> Ran {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let report = s.dir.join(format!("report-{}.txt", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let shell = shell.env("AW_STANDIN_REPORT", &report).env("AW_STANDIN_EXIT", exit.to_string());
    let mut child = hidden(shell.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())).spawn().unwrap();
    // A shell that never starts the program may close the pipe early.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    let out = child.wait_with_output().unwrap();
    let text = std::fs::read_to_string(&report).ok();
    let (args, hex) = text.as_deref().and_then(|t| t.strip_prefix("args=")?.split_once(";stdin=")).unwrap_or_default();
    Ran {
        started: text.is_some(),
        args: args.to_string(),
        stdin: (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect(),
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    }
}

/// Windows PowerShell 5.1, the one every Windows PC has.
#[cfg(windows)]
fn powershell(args: &[&str], script: &str) -> Command {
    let exe = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
    let mut c = Command::new(exe);
    c.args(args).arg("-Command").arg(script);
    c
}

/// cmd.exe with the rest of its command line exactly as given.
#[cfg(windows)]
fn cmd(rest: &str) -> Command {
    use std::os::windows::process::CommandExt;
    let mut c = Command::new(std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into()));
    c.raw_arg(rest);
    c
}

/// The stand-in ran with the right arguments, got the message byte for byte, and its
/// answer and exit code came back.
fn assert_ran(ran: &Ran, id: &str, event: &str, exit: i32, what: &str) {
    assert!(ran.started, "{what}: the program was not started. code {:?}, stdout {:?}, stderr {:?}", ran.code, ran.stdout, ran.stderr);
    assert_eq!(ran.args, format!("hook {id} {event}"), "{what}");
    assert_eq!(String::from_utf8_lossy(&ran.stdin), MESSAGE, "{what}: stdin");
    assert_eq!(ran.stdout, STANDIN_SAYS, "{what}: stdout");
    assert_eq!(ran.code, Some(exit), "{what}: exit code, stderr {:?}", ran.stderr);
}

fn text(entry: &Value, key: &str) -> String {
    entry[key].as_str().unwrap().to_string()
}

#[test]
fn claude_code_starts_the_program_directly() {
    let s = scratch("hook-claude");
    for program in programs(&s) {
        for (event, entry) in written(&claude::ClaudeCode, &s.env, &program).unwrap() {
            // Exec form: no shell. The program and its arguments go to the system as they are.
            let args: Vec<&str> = entry["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
            let exit = if event == "PreToolUse" { 2 } else { 0 };
            let ran = run(&s, Command::new(text(&entry, "command")).args(&args), MESSAGE.as_bytes(), exit);
            // Before an action, the entry also tells the program how long Claude Code waits.
            let event = if event == "PreToolUse" { format!("{event} --limit 150") } else { event };
            assert_ran(&ran, "claude-code", &event, exit, &program.display().to_string());
        }
    }
}

/// What Codex adds to the command since 0.174.0 so the program's exit code survives.
#[cfg(windows)]
const CODEX_SUFFIX: &str = "\nif ($?) { exit 0 }\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nexit 1";

#[cfg(windows)]
#[test]
fn codex_starts_the_program_through_powershell() {
    let s = scratch("hook-codex");
    for program in programs(&s) {
        let what = program.display().to_string();
        let (event, entry) = before(&codex::Codex, &s.env, &program);
        let command = text(&entry, "command");
        for exit in [0, 2] {
            let ran = run(&s, &mut powershell(&["-NoProfile"], &format!("{command}{CODEX_SUFFIX}")), MESSAGE.as_bytes(), exit);
            assert_ran(&ran, "codex", &event, exit, &what);
        }
        // Without a session shell Codex falls back to cmd.exe. A plain path runs there too;
        // any other needs PowerShell, and cmd must fail in the open, not half-run.
        let ran = run(&s, &mut cmd(&format!("/C \"{command}\"")), MESSAGE.as_bytes(), 0);
        if shell::plain(&program) {
            assert_ran(&ran, "codex", &event, 0, &format!("{what} under cmd"));
        } else {
            assert!(!ran.started && ran.code != Some(0), "{what} under cmd: code {:?}", ran.code);
        }
    }
}

#[cfg(windows)]
#[test]
fn a_quoted_path_alone_starts_nothing_and_still_reports_success() {
    // The trap the fact sheets warn about, shown for real: this is why no command of
    // AgentWarden's is a quoted path without the call operator.
    let s = scratch("hook-trap");
    let program = &programs(&s)[1];
    let ran = run(&s, &mut powershell(&["-NoProfile"], &format!("\"{}\"{CODEX_SUFFIX}", program.display())), MESSAGE.as_bytes(), 0);
    assert!(!ran.started && ran.code == Some(0), "code {:?}", ran.code);
    assert_eq!(ran.stdout, program.display().to_string(), "PowerShell only printed the path");
}

#[cfg(windows)]
#[test]
fn copilot_starts_the_program_and_keeps_its_exit_code() {
    let mut s = scratch("hook-copilot");
    // The arguments VS Code uses; the Copilot terminal program's are not published.
    let vscode = ["-ExecutionPolicy", "Bypass", "-NoProfile", "-NoLogo"];
    for program in programs(&s) {
        let what = program.display().to_string();
        for (event, entry) in written(&copilot::Copilot, &s.env, &program).unwrap() {
            let exits: &[i32] = if event == "preToolUse" { &[0, 2] } else { &[0] };
            for &exit in exits {
                let ran = run(&s, &mut powershell(&vscode, &text(&entry, "powershell")), MESSAGE.as_bytes(), exit);
                assert_ran(&ran, "copilot", &event, exit, &what);
            }
        }
    }
    // The program is gone (AgentWarden removed without removing its hooks).
    let gone = s.dir.join("not here").join(shell::PROGRAM);
    let code_when_gone = |s: &Scratch, event: &str| {
        let entry = written(&copilot::Copilot, &s.env, &gone).unwrap().into_iter().find(|(e, _)| e == event).unwrap().1;
        let ran = run(s, &mut powershell(&vscode, &text(&entry, "powershell")), MESSAGE.as_bytes(), 0);
        assert!(!ran.started);
        ran.code
    };
    // Normally Copilot goes on (exit 0 with no answer means "no opinion")...
    assert_eq!(code_when_gone(&s, "preToolUse"), Some(0));
    assert_eq!(code_when_gone(&s, "postToolUse"), Some(1), "after an action a failure is only a warning");
    // ...and in the Strict profile the action is refused (exit 2).
    s.env.strict = true;
    assert_eq!(code_when_gone(&s, "preToolUse"), Some(2));
}

#[cfg(windows)]
#[test]
fn gemini_cli_starts_the_program_through_powershell() {
    let s = scratch("hook-gemini");
    for program in programs(&s) {
        let (event, entry) = before(&gemini::GeminiCli, &s.env, &program);
        // Gemini CLI appends this to every hook command.
        let script = format!("{}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}", text(&entry, "command"));
        for exit in [0, 2] {
            let ran = run(&s, &mut powershell(&["-NoProfile", "-NonInteractive"], &script), MESSAGE.as_bytes(), exit);
            assert_ran(&ran, "gemini", &event, exit, &program.display().to_string());
        }
    }
}

#[cfg(windows)]
#[test]
fn cursor_starts_the_program_inside_its_wrapper_and_the_message_is_still_read() {
    let s = scratch("hook-cursor");
    let message = s.dir.join("payload.json");
    std::fs::write(&message, MESSAGE).unwrap();
    for program in programs(&s) {
        let what = program.display().to_string();
        for (event, entry) in written(&cursor::Cursor, &s.env, &program).unwrap() {
            // The wrapper Cursor logs: the message comes from a file, through PowerShell's pipe.
            let script = format!("$OutputEncoding = [System.Text.Encoding]::UTF8; Get-Content -LiteralPath '{}' -Raw | & {{ $input | {} }}", message.display(), text(&entry, "command"));
            let ran = run(&s, &mut powershell(&["-NoProfile", "-NonInteractive"], &script), b"", 0);
            assert!(ran.started, "{what}: not started. code {:?}, stderr {:?}", ran.code, ran.stderr);
            assert_eq!((ran.args.as_str(), ran.code), (format!("hook cursor {event}").as_str(), Some(0)), "{what}");
            assert!(ran.stdout.starts_with("{\"decision\""), "{what}: {:?}", ran.stdout);

            // That pipe puts a byte order mark in front. The dialect must read it anyway.
            assert!(ran.stdin.starts_with(&[0xEF, 0xBB, 0xBF]), "{what}: expected the byte order mark Cursor's wrapper adds, got {:02x?}", &ran.stdin[..ran.stdin.len().min(4)]);
            if event == "preToolUse" {
                let read = cursor::CursorDialect.parse(&event, &payload::stdin_to_payload(&ran.stdin));
                let Some(HookEvent::Before(action)) = read else { panic!("{what}: the message was not read") };
                // Windows PowerShell 5.1 also garbles non-ASCII letters on the way; the rest is
                // intact. Nothing in the command can change that, so the list of limits says it.
                assert!(matches!(&action.kind, ActionKind::Shell { command } if command.starts_with("echo gr") && command != "echo grüße 日本"), "{what}: {:?}", action.kind);
                assert!(cursor::Cursor.limits().iter().any(|l| l.contains("garbled")));
                assert_eq!(action.cwd, Some(PathBuf::from("C:\\proj")), "{what}");
            }
        }
    }
}

#[cfg(windows)]
#[test]
fn antigravity_starts_the_program_through_the_command_prompt() {
    let s = scratch("hook-antigravity");
    let mut refused = vec![];
    for (folder, program) in FOLDERS.iter().zip(programs(&s)) {
        let entries = match written(&antigravity::Antigravity, &s.env, &program) {
            Ok(entries) => entries,
            Err(_) => {
                refused.push(*folder);
                continue;
            }
        };
        for (event, entry) in entries {
            let command = text(&entry, "command");
            // The command is handed to cmd.exe as written. Whether Antigravity uses /c or
            // /s /c is not documented, so both must work.
            for (how, rest) in [("cmd /c", format!("/c {command}")), ("cmd /d /s /c", format!("/d /s /c \"{command}\""))] {
                let exit = if event == "PreToolUse" { 2 } else { 0 };
                let ran = run(&s, &mut cmd(&rest), MESSAGE.as_bytes(), exit);
                assert_ran(&ran, "antigravity", &event, exit, &format!("{how} in {folder}"));
            }
        }
    }
    // cmd.exe cannot start a program from these; AgentWarden says so instead of writing a dead hook.
    assert_eq!(refused, ["round (x86)", "amp & co", "semi;colon,eq=x", "all [x] (y) & o'neil é"]);
}

#[cfg(windows)]
#[test]
fn grok_starts_the_program_through_powershell() {
    let s = scratch("hook-grok");
    for program in programs(&s) {
        for (event, entry) in written(&grok::Grok, &s.env, &program).unwrap() {
            let ran = run(&s, &mut powershell(&["-NoProfile", "-NonInteractive"], &text(&entry, "command")), MESSAGE.as_bytes(), 0);
            assert_ran(&ran, "grok", &event, 0, &program.display().to_string());
        }
    }
    // Why every answer to Grok is JSON on exit 0: this PowerShell does not pass on the
    // program's own exit code unless the command asks for it.
    let (_, entry) = before(&grok::Grok, &s.env, &programs(&s)[1]);
    let ran = run(&s, &mut powershell(&["-NoProfile", "-NonInteractive"], &text(&entry, "command")), MESSAGE.as_bytes(), 2);
    assert!(ran.started && ran.code == Some(1), "code {:?}", ran.code);
}

#[test]
fn the_stand_in_reports_what_it_was_given() {
    let s = scratch("hook-standin");
    let ran = run(&s, Command::new(standin()).args(["hook", "x", "y"]), &[0xEF, 0xBB, 0xBF, b'{', b'}'], 3);
    assert_eq!((ran.started, ran.args.as_str(), ran.stdin.as_slice(), ran.code, ran.stdout.as_str()), (true, "hook x y", &[0xEF, 0xBB, 0xBF, b'{', b'}'][..], Some(3), STANDIN_SAYS));
    assert_eq!(serde_json::from_str::<Value>(STANDIN_SAYS).unwrap(), json!({ "decision": "deny", "reason": "grüße — 日本" }));
}

/// What Cursor gets when the check program is gone: exit code 0 and no answer. Cursor's
/// documentation says a permission hook that answers nothing on exit 0 counts as a
/// refusal, so Cursor may stop at every step. A guard inside the command is not possible
/// (Cursor allows one command only), so the person is told how to get out of it.
#[cfg(windows)]
#[test]
fn cursor_gets_no_answer_when_the_check_program_is_gone() {
    let s = scratch("hook-cursor-gone");
    let message = s.dir.join("payload.json");
    std::fs::write(&message, MESSAGE).unwrap();
    for gone in [s.dir.join("plain").join(shell::PROGRAM), s.dir.join("not here").join(shell::PROGRAM)] {
        let (_, entry) = before(&cursor::Cursor, &s.env, &gone);
        let script = format!("$OutputEncoding = [System.Text.Encoding]::UTF8; Get-Content -LiteralPath '{}' -Raw | & {{ $input | {} }}", message.display(), text(&entry, "command"));
        let ran = run(&s, &mut powershell(&["-NoProfile", "-NonInteractive"], &script), b"", 0);
        assert_eq!((ran.started, ran.code, ran.stdout.as_str()), (false, Some(0), ""), "{}", gone.display());
    }
    let limit = cursor::Cursor.limits().iter().find(|l| l.contains("check program is missing")).expect("the limits say what happens then");
    assert!(limit.contains("refuse every step") && limit.contains("Remove protection") && limit.contains("hooks.json"), "{limit}");
}
