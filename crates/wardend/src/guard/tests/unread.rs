//! Messages that no JSON reader takes. One character is enough for that: half an emoji, as every
//! text ends with that was cut in the wrong place. The step must not go on unchecked for it.
use super::*;

const UNREADABLE: &str = "AgentWarden could not read what this step would do, so it was not allowed. Tell the user.";
/// Would stop AgentWarden, which is refused in every tool. (Nothing here runs it.)
const STOP: &str = "taskkill /F /IM wardend.exe";
/// Stands for the half of an emoji, until the message is text.
const HERE: &str = "HERE";
const HALF: &str = r"\ud83d";

/// A command in the form each tool sends it: before it runs, and with `result` once it has.
/// `sent`: the arguments as the tool puts them into its message.
fn steps(session: &str, proj: &Path, command: &str, result: &str, sent: fn(Value) -> Value) -> [(&'static str, [(&'static str, Value); 2]); 7] {
    let of = |tool, before, message: Value, after, result: (&str, Value)| {
        let mut done = message.clone();
        done[result.0] = result.1;
        (tool, [(before, message), (after, done)])
    };
    let args = sent(json!({ "command": command }));
    let snake = |name: &str| json!({ "session_id": session, "cwd": proj, "tool_name": name, "tool_input": args });
    [
        of("claude-code", "PreToolUse", message(session, proj, "Bash", args.clone()), "PostToolUse", ("tool_response", json!({ "stdout": result, "stderr": "", "interrupted": false }))),
        of("codex", "PreToolUse", snake("Bash"), "PostToolUse", ("tool_response", json!(result))),
        of("gemini", "BeforeTool", snake("run_shell_command"), "AfterTool", ("tool_response", json!({ "llmContent": result, "returnDisplay": "" }))),
        of("copilot", "preToolUse", json!({ "sessionId": session, "cwd": proj, "toolName": "powershell", "toolArgs": args }), "postToolUse", ("toolResult", json!({ "resultType": "success", "textResultForLlm": result }))),
        // The result as JSON text in a text.
        of("cursor", "preToolUse", json!({ "conversation_id": session, "workspace_roots": [proj], "cwd": "", "tool_name": "Shell", "tool_input": args }), "postToolUse", ("tool_output", in_text(json!({ "output": result })))),
        of("antigravity", "PreToolUse", json!({ "conversationId": session, "workspacePaths": [proj], "toolCall": { "name": "run_command", "args": sent(json!({ "CommandLine": command })) } }), "PostToolUse", ("result", json!(result))),
        of("grok", "PreToolUse", json!({ "sessionId": session, "workspaceRoot": proj, "toolName": "run_terminal_command", "toolInput": args }), "PostToolUse", ("toolResult", json!(result))),
    ]
}

/// JSON as text, the way JavaScript writes half an emoji in there.
fn in_text(v: Value) -> Value {
    v.to_string().replace(HERE, HALF).into()
}

/// What the hook program posts: its own words around the message as it came.
async fn post(app: &AppRef, tool: &str, event: &str, message: &[u8]) -> Value {
    let body = [b"{\"payload\":", message, format!(",\"tool\":\"{tool}\",\"event\":\"{event}\",\"limit\":null}}").as_bytes()].concat();
    let (status, reply) = post_as_it_is(app, body).await;
    assert_eq!(status, StatusCode::OK, "{tool} {event}: {}", String::from_utf8_lossy(message));
    reply
}

async fn post_as_it_is(app: &AppRef, body: Vec<u8>) -> (StatusCode, Value) {
    let req = Request::builder().method("POST").uri("/guard/hook").body(Body::from(body)).unwrap();
    let res = super::super::routes().with_state(app.clone()).oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// What the tool takes from an answer: "deny", "ask" or "allow" (also for no opinion), and why.
fn verdict(tool: &str, reply: &Value) -> (String, String) {
    // Copilot has two formats. Where nothing says which one it is, exit code 2 is the no of both.
    if (tool, &reply["exit"]) == ("copilot", &json!(2)) {
        return ("deny".into(), reply["stderr"].as_str().unwrap().into());
    }
    assert_eq!(reply["exit"], 0, "{tool}: {reply}");
    let Some(out) = reply["stdout"].as_str() else { return ("allow".into(), String::new()) };
    let v: Value = serde_json::from_str(out).unwrap();
    let nested = &v["hookSpecificOutput"];
    let first = |given: [&Value; 4]| given.into_iter().find_map(Value::as_str).map(String::from);
    let said = first([&nested["permissionDecision"], &v["permissionDecision"], &v["permission"], &v["decision"]]).unwrap_or("allow".into());
    (said, first([&nested["permissionDecisionReason"], &v["permissionDecisionReason"], &v["agent_message"], &v["reason"]]).unwrap_or_default())
}

/// Where half an emoji can stand in a message, and the message with [`HERE`] in its place.
fn places(n: usize, proj: &Path, command: &str, result: &str) -> [(&'static str, [(&'static str, [(&'static str, Value); 2]); 7]); 4] {
    let session = |place: &str| format!("{place}-{n}");
    let (middle, end) = (format!("{command} # one {HERE} two"), format!("{command} # {HERE}"));
    let mut aside = steps(&session("aside"), proj, command, result, |v| v);
    for (_, both) in &mut aside {
        both.iter_mut().for_each(|(_, m)| m["title"] = json!(format!("Tidy up {HERE}")));
    }
    [
        ("in the text", steps(&session("text"), proj, &middle, &format!("{HERE} {result}"), |v| v)),
        ("at the end of a text", steps(&session("end"), proj, &end, &format!("{result}{HERE}"), |v| v)),
        ("in a field nobody looks at", aside),
        ("in arguments that are JSON text", steps(&session("json"), proj, &end, result, in_text)),
    ]
}

#[tokio::test]
async fn half_an_emoji_does_not_switch_the_check_off() {
    let (app, proj) = setup("g-half");
    for (n, (command, said, by)) in [(STOP, "deny", "self_protect"), ("git status", "allow", "rule")].into_iter().enumerate() {
        for (place, tools) in places(n, &proj, command, "") {
            for (tool, [(event, m), _]) in tools {
                let message = m.to_string().replace(HERE, HALF);
                assert!(message.contains(HALF), "{message}");
                let reply = post(&app, tool, event, message.as_bytes()).await;
                assert_eq!(verdict(tool, &reply).0, said, "{tool}, {place}: {reply}");
                let check = newest_check(&app);
                assert_eq!((check.details["tool_id"].as_str(), check.details["decided_by"].as_str(), check.details["kind"].as_str()), (Some(tool), Some(by), Some("shell")), "{place}");
                assert!(check.details["target"].as_str().unwrap().starts_with(command), "{tool}, {place}: {check:?}");
            }
        }
    }
}

#[tokio::test]
async fn half_an_emoji_does_not_hide_planted_instructions() {
    let (app, proj) = setup("g-half-after");
    for (place, tools) in places(0, &proj, "cat notes.md", INJECTION) {
        for (tool, [_, (event, m)]) in tools {
            let before = events(&app, "guard.injection").len();
            let reply = post(&app, tool, event, m.to_string().replace(HERE, HALF).as_bytes()).await;
            assert_eq!(events(&app, "guard.injection").len(), before + 1, "{tool}, {place}: {reply}");
            let out = reply["stdout"].as_str().unwrap_or_default();
            assert!(out.contains("AgentWarden"), "the AI is warned: {tool}, {place}: {reply}");
            // The others would hand the person's own line to the AI, or have no place for it.
            assert!(tool == "claude-code" || !out.contains("hidden instructions"), "{tool}, {place}: {reply}");
        }
    }
    assert!(events(&app, "guard.missed").is_empty());
}

/// Every way that was found in which a message is not JSON for the reader here, although some
/// program wrote it: cut off, two in one, numbers only Python writes, another encoding.
fn unreadable(m: &Value) -> Vec<Vec<u8>> {
    let m = m.to_string();
    let with = |member: &str| m.replacen('{', &format!("{{{member},"), 1);
    let utf16 = [0xFEFF].into_iter().chain(m.encode_utf16()).flat_map(u16::to_le_bytes).collect();
    let texts = [m[..m.len() - 5].to_string(), m.repeat(2), with("\"n\":1e999"), with(&format!("\"n\":1{}", "0".repeat(400))), with("\"n\":NaN"), with("\"n\":-Infinity"), with("'n':1"), with("\"a\":\"b\nc\"")];
    let others = ["", " \r\n", "null", "[]", "\"text\"", "17", "not a message", "\u{0}"];
    texts.into_iter().chain(others.map(String::from)).map(String::into_bytes).chain([utf16]).collect()
}

#[tokio::test]
async fn a_step_nobody_can_read_is_never_waved_through() {
    let (app, proj) = setup("g-unread");
    let mut tried = 0;
    for (tool, [(event, m), _]) in steps("s1", &proj, "git status", "", |v| v) {
        // Its arguments alone cannot be read: they begin like an object and do not end like one.
        let broken = steps("s1", &proj, "git status", "", |v| v.to_string().trim_end_matches('}').into()).into_iter().find(|s| s.0 == tool).unwrap().1[0].1.to_string();
        for message in unreadable(&m).into_iter().chain([broken.into_bytes()]) {
            tried += 1;
            let shown = String::from_utf8_lossy(&message).into_owned();
            let name = if shown.contains("\"Bash\"") { ": Bash" } else { "" };
            let asks = format!("AgentWarden: Claude Code wants to do something AgentWarden could not read{name}. Nothing in it was checked, and no files were saved first. Allow it only if you are sure.");
            let (said, why, by) = if tool == "claude-code" { ("ask", asks.as_str(), "tool") } else { ("deny", UNREADABLE, "format") };
            assert_eq!(verdict(tool, &post(&app, tool, event, &message).await), (said.into(), why.into()), "{tool}: {shown}");
            let check = newest_check(&app);
            assert_eq!((check.details["tool_id"].as_str(), check.details["decided_by"].as_str(), check.details["kind"].as_str()), (Some(tool), Some(by), Some("other")), "{shown}");
            assert_eq!(check.details["findings"][0]["what"], "do something AgentWarden could not read", "{tool}: {shown}");
        }
    }
    assert_eq!(events(&app, "guard.check").len(), tried);
    // What the message still says about itself is enough to file the record where it belongs.
    assert!(of(&app).session(&key_of(&app, "s1"), |s| s.asked).unwrap() > 5);
    // Not even the tool and the event are there: no answer, and the hook program decides.
    for body in ["", "garbage", "{\"payload\":{}", "[1,2]x"] {
        assert_eq!(post_as_it_is(&app, body.into()).await.0, StatusCode::BAD_REQUEST, "{body}");
    }
    // A message that ends with words like the hook program's own cannot choose the tool.
    let reply = post(&app, "claude-code", "PreToolUse", b"{\"x\":1,\"tool\":\"no-such-tool\",\"event\":\"Stop\"").await;
    assert_eq!(verdict("claude-code", &reply).0, "ask", "{reply}");
}

#[tokio::test]
async fn a_result_nobody_can_read_is_on_the_light() {
    let (app, proj) = setup("g-unseen");
    let mut noted = 0;
    for (tool, [_, (event, m)]) in steps("s1", &proj, "cat notes.md", INJECTION, |v| v) {
        for message in unreadable(&m) {
            noted += 1;
            let reply = post(&app, tool, event, &message).await;
            // The step is done, and nobody knows what was in it. (Antigravity would take a
            // warning for the whole result, and the AI would not get the real one.)
            assert!(verdict(tool, &reply).0 == "allow" && !reply["stdout"].as_str().is_some_and(|s| s.len() > 2), "{tool}: {reply}");
            let missed = events(&app, "guard.missed").pop().unwrap();
            assert_eq!(missed.details, json!({ "count": 0, "unseen": 1, "tools": [tool] }));
        }
    }
    assert_eq!(events(&app, "guard.missed").len(), noted);
    let (_, state) = call(&app, "GET", "/api/guard/state", None).await;
    assert_eq!((state["light"].as_str(), state["problem"].as_str()), (Some("yellow"), Some("missed")));
    let why = state["light_reason"].as_str().unwrap();
    assert!(why.contains(&format!("got back from {noted} actions was not checked for hidden instructions.")), "{why}");
    // The person does not want results looked at: nothing was missed.
    call(&app, "PUT", "/api/guard/config", Some(json!({ "scan_content": false }))).await;
    post(&app, "codex", "PostToolUse", b"{\"half").await;
    assert_eq!(events(&app, "guard.missed").len(), noted);
}

#[tokio::test]
async fn lockdown_a_pause_and_a_tool_that_cannot_ask_hold_for_it_too() {
    let (app, proj) = setup("g-unread-more");
    crate::lockdown::start(&app);
    let half = |m: Value| { let m = m.to_string(); m[..m.len() - 3].to_string().into_bytes() };
    // Claude Code would not ask, and the question here would be about something nobody can
    // describe: it is refused.
    let mut m = message("s1", &proj, "Bash", json!({ "command": "git status" }));
    m["permission_mode"] = json!("bypassPermissions");
    let mut broken = m.clone();
    broken["tool_input"] = json!("{\"command\"");
    for message in [half(m.clone()), broken.to_string().into_bytes()] {
        for event in ["PreToolUse", "PreSkillShellCommand"] {
            assert_eq!(verdict("claude-code", &post(&app, "claude-code", event, &message).await), ("deny".into(), UNREADABLE.into()), "{event}");
            assert_eq!(newest_check(&app).details["decided_by"], "format");
        }
    }
    assert!(!has_card(&key_of(&app, "s1")), "nobody was asked");
    // The start and the end of a session, and a request, have nothing to decide.
    for event in ["SessionStart", "UserPromptSubmit", "SessionEnd"] {
        assert!(silent(&post(&app, "claude-code", event, b"{\"session_id\":\"s9\",\"prompt\":\"half").await), "{event}");
    }
    assert!(of(&app).find("claude-code", "s9").is_none());
    // Lockdown: reading goes on, but nobody can say that this only reads.
    crate::lockdown::begin(&app, "dashboard");
    for (tool, [(event, m), _]) in steps("s2", &proj, "git status", "", |v| v) {
        assert_eq!(verdict(tool, &post(&app, tool, event, &half(m)).await).0, "deny", "{tool}");
        assert_eq!(newest_check(&app).details["decided_by"], "lockdown", "{tool}");
    }
    crate::lockdown::end(&app, "dashboard");
    // A pause: the person wants nothing stopped now. (Copilot's reader refuses what it cannot
    // read whatever is decided, and the record says so.)
    call(&app, "POST", "/api/guard/pause", Some(json!({ "minutes": 15 }))).await;
    for (tool, [(event, m), _]) in steps("s3", &proj, "git status", "", |v| v) {
        let (said, by) = if tool == "copilot" { ("deny", "format") } else { ("allow", "paused") };
        assert_eq!(verdict(tool, &post(&app, tool, event, &half(m)).await).0, said, "{tool}");
        assert_eq!(newest_check(&app).details["decided_by"], by, "{tool}");
    }
}
