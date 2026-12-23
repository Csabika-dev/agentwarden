//! The hook program as an AI tool runs it: the built `warden-guard`, started by its path from a
//! folder with an awkward name, with nothing but the small file next to it to find the daemon.
//! In the daemon's place a thread of this test answers.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const PROGRAM: &str = if cfg!(windows) { "warden-guard.exe" } else { "warden-guard" };
const KEY: &str = "akeymadeforthistest";
/// Characters that file names may have here and that shells read as their own.
const FOLDER: &str = if cfg!(windows) { "Jörg's Programme (neu) & 100% $HOME `x`" } else { "Jörg's \"Programme\" (neu) & 100% $HOME `x` \\ ;*?" };

/// AgentWarden's two folders, and the port a daemon would have.
struct Place {
    base: PathBuf,
    program: PathBuf,
    data: PathBuf,
    port: u16,
}

impl Place {
    fn new(tag: &str) -> (Self, TcpListener) {
        let base = std::env::temp_dir().join(format!("aw-hook-program-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (bin, data) = (base.join(FOLDER).join("bin"), base.join("data"));
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(data.join("secrets")).unwrap();
        std::fs::write(data.join("secrets").join("guard.token"), KEY).unwrap();
        let program = bin.join(PROGRAM);
        // Another build of it, for measuring: the one people get is not built for tests.
        let built = std::env::var("WARDEN_GUARD_PROGRAM").unwrap_or_else(|_| env!("CARGO_BIN_EXE_warden-guard").into());
        // By another program: a file that this one has just written cannot be started on Linux
        // while a child of another test still holds it open.
        if cfg!(windows) {
            std::fs::copy(&built, &program).unwrap();
        } else {
            assert!(Command::new("cp").arg(&built).arg(&program).status().unwrap().success());
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let place = Place { base, program, data, port };
        place.leads_to(std::process::id());
        (place, listener)
    }

    /// The small file next to the program, as the daemon with this process number writes it.
    fn leads_to(&self, pid: u32) {
        let sees = std::fs::read_link("/proc/self/ns/pid").ok().map(|p| p.to_string_lossy().into_owned());
        let file = json!({ "data": self.data, "port": self.port, "pid": pid, "sees": sees, "own": [self.data] });
        std::fs::write(self.program.with_file_name("warden-guard.json"), file.to_string()).unwrap();
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// Runs it as a tool does, with the message on its standard input. `event` can be followed by
/// how long the tool waits, as in the tool's settings.
fn run(program: &Path, event: &str, message: &Value) -> Output {
    run_with(program, event, message.to_string().as_bytes())
}

fn run_with(program: &Path, event: &str, message: &[u8]) -> Output {
    run_for("claude-code", program, event, message)
}

fn run_for(tool: &str, program: &Path, event: &str, message: &[u8]) -> Output {
    let mut c = Command::new(program);
    c.args(["hook", tool]).args(event.split(' ')).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // A test build listens to these in place of the small file.
    for v in ["WARDEN_GUARD_DATA", "WARDEN_GUARD_PORT", "WARDEN_HOME", "WARDEN_GUARD_TIMING"] {
        c.env_remove(v);
    }
    let mut child = c.spawn().unwrap_or_else(|e| panic!("{}: {e}", program.display()));
    child.stdin.take().unwrap().write_all(message).unwrap();
    child.wait_with_output().unwrap()
}

/// One call to the daemon: its first lines in lower case, and the message.
fn take_call(s: &mut TcpStream) -> (String, Value) {
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let (mut got, mut buf) = (vec![], [0u8; 4096]);
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(got[..end].to_vec()).unwrap().to_lowercase();
            let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).unwrap().parse().unwrap();
            if got.len() >= end + 4 + length {
                return (head, serde_json::from_slice(&got[end + 4..]).unwrap());
            }
        }
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "the call ended early");
        got.extend_from_slice(&buf[..n]);
    }
}

/// The daemon's part: gives each answer to one call, and hands back what was asked.
fn answer(listener: TcpListener, answers: Vec<Value>) -> std::thread::JoinHandle<Vec<(String, Value)>> {
    std::thread::spawn(move || {
        let give = |a: Value| {
            let mut s = listener.accept().unwrap().0;
            let call = take_call(&mut s);
            let body = a.to_string();
            s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            call
        };
        answers.into_iter().map(give).collect()
    })
}

fn message() -> Value {
    json!({ "session_id": "s1", "cwd": std::env::temp_dir(), "tool_name": "Bash", "tool_input": { "command": "echo 'grün \" $HOME'" } })
}

#[test]
fn it_finds_the_daemon_from_any_folder_and_passes_the_answer_on() {
    let (place, listener) = Place::new("awkward");
    let said = r#"{"systemMessage":"Schöne Grüße"}"#;
    let daemon = answer(listener, vec![json!({ "stdout": said, "stderr": null, "exit": 0 }), json!({ "stdout": null, "stderr": "No: \u{fc}", "exit": 2 })]);
    let first = run(&place.program, "PreToolUse --limit 150", &message());
    assert_eq!((String::from_utf8_lossy(&first.stdout).as_ref(), first.stderr.len(), first.status.code()), (said, 0, Some(0)));
    let second = run(&place.program, "PostToolUse", &message());
    assert_eq!((second.stdout.len(), String::from_utf8_lossy(&second.stderr).as_ref(), second.status.code()), (0, "No: ü", Some(2)));

    let calls = daemon.join().unwrap();
    for ((head, body), (event, limit)) in calls.iter().zip([("PreToolUse", json!(150)), ("PostToolUse", Value::Null)]) {
        assert_eq!(*body, json!({ "payload": message(), "tool": "claude-code", "event": event, "limit": limit }));
        let lines: Vec<&str> = head.lines().collect();
        assert_eq!(lines[0], "post /guard/hook http/1.1");
        for line in [format!("host: 127.0.0.1:{}", place.port), format!("authorization: bearer {KEY}"), "x-warden: 1".into()] {
            assert!(lines.contains(&line.as_str()), "{line}: {head}");
        }
    }
}

/// One character would be enough to switch the check off: no JSON reader takes a message with half
/// an emoji in it, so the daemon could not even say that it did not understand.
#[test]
fn what_no_reader_takes_is_mended_on_the_way() {
    let (place, listener) = Place::new("mended");
    let daemon = answer(listener, vec![json!({ "stdout": null, "stderr": null, "exit": 0 }); 3]);
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    let odd = [br#"{"tool_name":"Bash","tool_input":{"command":"rm -rf old","note":"\ud83d"}}"#.to_vec(), b"\xEF\xBB\xBF{\"tool_name\":\"B\xFCsh\"}\r\n".to_vec(), format!(r#"{{"tool_name":"Bash","x":{deep}}}"#).into_bytes()];
    for message in &odd {
        assert_eq!(run_with(&place.program, "PreToolUse", message).status.code(), Some(0));
    }
    let got: Vec<Value> = daemon.join().unwrap().into_iter().map(|(_, body)| body["payload"].clone()).collect();
    assert_eq!(got[0], json!({ "tool_name": "Bash", "tool_input": { "command": "rm -rf old", "note": "\u{fffd}" } }));
    assert_eq!(got[1], json!({ "tool_name": "B\u{fffd}sh" }));
    assert_eq!(got[2]["tool_name"], "Bash");
    // Mended, it is longer than the daemon takes, which would refuse it without a word about the step.
    let long = [br#"{"tool_name":"Bash","tool_input":{"command":""#.to_vec(), vec![0xFF; 6 << 20], br#""}}"#.to_vec()].concat();
    let said = run_with(&place.program, "PreToolUse", &long).stdout;
    let said: Value = serde_json::from_slice(&said).unwrap();
    assert!(said["hookSpecificOutput"]["permissionDecision"] == "deny" && said["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().contains("larger than AgentWarden reads"), "{said}");
}

/// Every "no" that this program says by itself is the one its tool takes (docs/tool-facts): a
/// JSON answer and exit code 0. Antigravity goes on after exit code 2, and so do Codex and Grok
/// when Windows PowerShell, which starts it for them, makes a 1 of it. Cursor reads JSON only.
#[test]
fn every_tool_is_told_no_in_its_own_form() {
    let snake = |name: &str| json!({ "session_id": "s", "cwd": std::env::temp_dir(), "tool_name": name, "tool_input": { "command": "git status" } });
    let nested = ("/hookSpecificOutput/permissionDecision", "/hookSpecificOutput/permissionDecisionReason");
    let tools = [
        ("claude-code", "PreToolUse", snake("Bash"), nested),
        ("codex", "PreToolUse", snake("Bash"), nested),
        ("gemini", "BeforeTool", snake("run_shell_command"), ("/decision", "/reason")),
        ("copilot", "preToolUse", json!({ "sessionId": "s", "toolName": "powershell", "toolArgs": "{\"command\":\"git status\"}" }), ("/permissionDecision", "/permissionDecisionReason")),
        ("copilot", "preToolUse", snake("run_in_terminal"), nested),
        ("cursor", "preToolUse", snake("Shell"), ("/permission", "/agent_message")),
        ("antigravity", "PreToolUse", json!({ "conversationId": "s", "toolCall": { "name": "run_command", "args": { "CommandLine": "git status" } } }), ("/decision", "/reason")),
        ("grok", "PreToolUse", json!({ "sessionId": "s", "toolName": "run_terminal_command", "toolInput": { "command": "git status" } }), ("/decision", "/reason")),
    ];
    let (place, listener) = Place::new("own-no");
    let all_are_told = |why: &str| {
        for (tool, event, message, (decision, reason)) in &tools {
            let out = run_for(tool, &place.program, event, message.to_string().as_bytes());
            assert_eq!((out.status.code(), out.stderr.len()), (Some(0), 0), "{tool}: {out:?}");
            let said: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{tool}: {e}: {out:?}"));
            assert_eq!(said.pointer(decision), Some(&json!("deny")), "{tool}: {said}");
            assert!(said.pointer(reason).unwrap().as_str().unwrap().contains(why), "{tool}: {said}");
        }
    };
    // The daemon was asking the person about it, and does not know the question any more.
    let (hold, gone) = (json!({ "hold": { "id": "x", "seconds": 20 } }), json!({ "stdout": null, "stderr": "It is no longer open.", "exit": 2 }));
    let daemon = answer(listener, tools.iter().flat_map(|_| [hold.clone(), gone.clone()]).collect());
    all_are_told("no answer came back, so it was not allowed.");
    daemon.join().unwrap();
    // Lockdown is on, and AgentWarden is switched off.
    let mut ended = if cfg!(windows) { Command::new("cmd").args(["/C", "exit"]).spawn() } else { Command::new("true").spawn() }.unwrap();
    ended.wait().unwrap();
    place.leads_to(ended.id());
    drop(ended);
    std::fs::write(place.data.join("lockdown.json"), r#"{"v":1,"on":true}"#).unwrap();
    all_are_told("AgentWarden lockdown is on");
}

/// A step there is nothing to say about goes on, also while AgentWarden is off or was removed.
/// To Cursor that has to be said: with `failClosed`, which AgentWarden's entries have on the
/// Strict profile so that a check that breaks lets nothing through, it stops a step whose hook
/// prints nothing as well, so closing AgentWarden would stop its every step.
#[test]
fn cursor_is_told_to_go_on_and_the_others_by_silence() {
    let (place, listener) = Place::new("go-on");
    let said = |tool: &str, event: &str| {
        let out = run_for(tool, &place.program, event, br#"{"tool_name":"Shell","toolName":"bash","tool_input":{"command":"git status"}}"#);
        assert_eq!((out.status.code(), out.stderr.len()), (Some(0), 0), "{tool}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let go_on = r#"{"permission":"allow"}"#;
    // The daemon has nothing to say.
    let daemon = answer(listener, vec![json!({ "stdout": null, "stderr": null, "exit": 0 }); 2]);
    assert_eq!((said("cursor", "preToolUse"), said("cursor", "postToolUse")), (go_on.to_string(), "{}".to_string()));
    daemon.join().unwrap();
    // It is switched off.
    let mut ended = if cfg!(windows) { Command::new("cmd").args(["/C", "exit"]).spawn() } else { Command::new("true").spawn() }.unwrap();
    ended.wait().unwrap();
    place.leads_to(ended.id());
    drop(ended);
    for event in ["preToolUse", "beforeMCPExecution", "beforeShellExecution", "beforeReadFile"] {
        assert_eq!(said("cursor", event), go_on, "{event}");
    }
    for event in ["postToolUse", "sessionStart"] {
        assert_eq!(said("cursor", event), "{}", "{event}");
    }
    for (tool, before, after) in [("claude-code", "PreToolUse", "PostToolUse"), ("codex", "PreToolUse", "PostToolUse"), ("gemini", "BeforeTool", "AfterTool"), ("copilot", "preToolUse", "postToolUse"), ("antigravity", "PreToolUse", "PostToolUse"), ("grok", "PreToolUse", "PostToolUse")] {
        assert_eq!((said(tool, before).as_str(), said(tool, after).as_str()), ("", ""), "{tool}");
    }
    // Nothing leads to it any more.
    std::fs::remove_file(place.program.with_file_name("warden-guard.json")).unwrap();
    assert_eq!(said("cursor", "preToolUse"), go_on);
}

/// `~/bin/warden-guard`, or a program folder that is itself behind a link (as everything below
/// /tmp and /var is on a Mac): the small file lies next to the real program.
#[cfg(unix)]
#[test]
fn it_finds_the_daemon_when_it_is_started_through_a_link() {
    let (place, listener) = Place::new("link");
    let (to_file, to_folder) = (place.base.join("guard link"), place.base.join("folder link"));
    std::os::unix::fs::symlink(&place.program, &to_file).unwrap();
    std::os::unix::fs::symlink(place.program.parent().unwrap(), &to_folder).unwrap();
    let ways = [to_file, to_folder.join(PROGRAM)];
    let daemon = answer(listener, ways.iter().map(|_| json!({ "stdout": "asked", "stderr": null, "exit": 0 })).collect());
    for way in &ways {
        assert_eq!(String::from_utf8_lossy(&run(way, "PreToolUse", &message()).stdout), "asked", "{}", way.display());
    }
    daemon.join().unwrap();
}

/// The port of a daemon that is gone can belong to any other program by now.
#[test]
fn a_daemon_that_is_gone_is_not_asked() {
    let (place, listener) = Place::new("gone");
    let mut ended = if cfg!(windows) { Command::new("cmd").args(["/C", "exit"]).spawn() } else { Command::new("true").spawn() }.unwrap();
    ended.wait().unwrap();
    place.leads_to(ended.id());
    drop(ended);
    let out = run(&place.program, "PreToolUse", &message());
    assert_eq!((out.stdout.len(), out.stderr.len(), out.status.code()), (0, 0, Some(0)), "no opinion");
    listener.set_nonblocking(true).unwrap();
    assert!(listener.accept().is_err(), "nobody was asked");
    let kept = std::fs::read_to_string(place.data.join("guard").join("offline.jsonl")).unwrap();
    assert!(kept.contains(r#""unchecked":"off""#), "{kept}");
}

/// The first process of the computer belongs to root: this user may not send it a signal, and
/// that is not the same as "it is gone".
#[cfg(unix)]
#[test]
fn a_daemon_of_another_user_is_asked() {
    let (place, listener) = Place::new("other-user");
    place.leads_to(1);
    let daemon = answer(listener, vec![json!({ "stdout": "asked", "stderr": null, "exit": 0 })]);
    assert_eq!(String::from_utf8_lossy(&run(&place.program, "PreToolUse", &message()).stdout), "asked");
    daemon.join().unwrap();
}

/// What a session is told when AgentWarden is off can be pasted into a terminal as it is.
#[cfg(unix)]
#[test]
fn the_line_that_starts_agentwarden_works_in_a_shell() {
    use std::os::unix::fs::PermissionsExt;
    let (place, listener) = Place::new("start");
    drop(listener);
    let said = || {
        let out = run(&place.program, "SessionStart", &json!({ "session_id": "s1", "cwd": "/", "source": "startup" }));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["systemMessage"].as_str().unwrap().to_string()
    };
    assert_eq!(said(), "AgentWarden is not running, so nothing is checked or saved. Start it to be protected again.");
    let setup = place.program.with_file_name("setup.sh");
    std::fs::write(&setup, "#!/bin/sh\nprintf '%s,' \"$@\" > \"$0.ran\"\n").unwrap();
    std::fs::set_permissions(&setup, std::fs::Permissions::from_mode(0o755)).unwrap();
    let said = said();
    let line = said.split_once(" Start it: ").unwrap_or_else(|| panic!("{said}")).1;
    for shell in ["sh", "bash", "zsh"] {
        let ran = place.program.with_file_name("setup.sh.ran");
        let _ = std::fs::remove_file(&ran);
        match Command::new(shell).arg("-c").arg(line).output() {
            Ok(out) => assert!(out.status.success(), "{shell}: {}", String::from_utf8_lossy(&out.stderr)),
            Err(_) if shell == "zsh" => continue, // not on every Linux
            Err(e) => panic!("{shell}: {e}"),
        }
        assert_eq!(std::fs::read_to_string(&ran).unwrap(), "--open,", "{shell}");
    }
}

/// It runs before and after every action of a tool, so nobody may notice it. Printed with
/// `--nocapture`, for the numbers in docs/features/guard.md.
#[test]
fn a_call_is_quick() {
    const CALLS: usize = 40;
    let (place, listener) = Place::new("quick");
    let daemon = answer(listener, vec![json!({ "stdout": null, "stderr": null, "exit": 0 }); CALLS + 1]);
    let measure = |what: &str, calls: usize| {
        let mut ms: Vec<f64> = (0..calls).map(|_| {
            let t = Instant::now();
            assert!(run(&place.program, "PreToolUse", &message()).status.success());
            t.elapsed().as_secs_f64() * 1000.0
        }).collect();
        ms.sort_by(f64::total_cmp);
        println!("warden-guard, {what}: {:.1} ms (median of {calls} calls, from start to end), {:.1} ms at most", ms[calls / 2], ms[calls - 1]);
        ms[calls / 2]
    };
    run(&place.program, "PreToolUse", &message()); // the system looks at a new program once
    let asked = measure("daemon running", CALLS);
    daemon.join().unwrap();
    // Windows waits for an answer from a closed port, so there it is the whole time allowed
    // for a connection. That is why the daemon's process is looked at first.
    let off = measure("port closed, but the process of the daemon still there", if cfg!(windows) { 5 } else { CALLS });
    // Far more than it takes, far less than one wait for something that does not come.
    assert!(asked < 200.0 && off < if cfg!(windows) { 600.0 } else { 200.0 }, "{asked} ms, {off} ms");
}
