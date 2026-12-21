//! Credential protection in the daemon: hook messages in, answers and records out, and the
//! search in folders made for the test. The keys are made here from parts, and no test
//! prints one when it fails.
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;
use warden_core::audit::Filter;
use warden_core::event::Event;
use warden_core::policy::NetworkPolicy;

use super::*;
use crate::approvals::testutil;

const B62: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn rnd(n: usize, seed: u64) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            B62.as_bytes()[(x >> 33) as usize % 62] as char
        })
        .collect()
}

fn github(seed: u64) -> String {
    format!("gh{}_{}", "p", rnd(36, seed))
}

fn stripe(seed: u64) -> String {
    format!("sk_{}_{}", "live", rnd(24, seed))
}

fn pem(seed: u64) -> String {
    let body: Vec<String> = (0..10).map(|i| rnd(64, seed + i)).collect();
    format!("-----BEGIN {0}-----\n{1}\n-----END {0}-----", "RSA PRIVATE KEY", body.join("\n"))
}

/// A daemon with a home folder of its own and a project in it.
fn setup(tag: &str) -> (AppRef, PathBuf) {
    let app = testutil::app(tag);
    let home = testutil::temp_dir(&format!("{tag}-home"));
    crate::guard::use_home(&app, &home);
    let project = crate::guard::real_path(&home).join("code").join("shop");
    std::fs::create_dir_all(&project).unwrap();
    (app, project)
}

async fn call(app: &AppRef, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let req = Request::builder().method(method).uri(uri).header("content-type", "application/json").body(Body::from(body.map(|b| b.to_string()).unwrap_or_default())).unwrap();
    let res = crate::guard::routes().merge(super::routes()).with_state(app.clone()).oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 64 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

/// One hook message, answered the way the tool's hook program gets it.
async fn hook(app: &AppRef, tool: &str, event: &str, payload: Value) -> Value {
    let (st, v) = call(app, "POST", "/guard/hook", Some(json!({ "tool": tool, "event": event, "payload": payload }))).await;
    assert_eq!(st, StatusCode::OK);
    v["stdout"].as_str().map(|s| serde_json::from_str(s).unwrap()).unwrap_or(Value::Null)
}

fn did(session: &str, cwd: &Path, tool: &str, input: Value, response: Value) -> Value {
    json!({ "session_id": session, "cwd": cwd, "permission_mode": "default", "tool_name": tool, "tool_input": input, "tool_response": response, "tool_use_id": "toolu_1" })
}

fn read(session: &str, cwd: &Path, file: &str, text: &str) -> Value {
    let path = cwd.join(file);
    did(session, cwd, "Read", json!({ "file_path": path }), json!({ "type": "text", "file": { "filePath": path, "content": text, "numLines": 3, "startLine": 1, "totalLines": 3 } }))
}

fn events(app: &AppRef, action: &str) -> Vec<Event> {
    let mut v: Vec<Event> = app.audit.query(&Filter { category: Some("vault".into()), limit: Some(1000), ..Default::default() }).into_iter().filter(|e| e.action == action).collect();
    v.sort_by_key(|e| e.seq);
    v
}

/// No file below `dir` holds one of the keys, nor any 12 characters in a row of one. Says
/// which file, never what was found.
fn nowhere(dir: &Path, keys: &[String]) {
    let mut files = 0;
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            if e.metadata().unwrap().is_dir() {
                dirs.push(e.path());
                continue;
            }
            let Ok(b) = std::fs::read(e.path()) else { continue };
            files += 1;
            clean(&String::from_utf8_lossy(&b), keys, &e.path().display().to_string());
        }
    }
    assert!(files > 2, "the search looked at AgentWarden's files");
}

fn clean(text: &str, keys: &[String], place: &str) {
    for (i, k) in keys.iter().enumerate() {
        // Without the format's own beginning, which is no secret.
        let secret: Vec<char> = k.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(!secret.windows(12).skip(12).step_by(3).any(|w| text.contains(&w.iter().collect::<String>())), "part of key {i} is in {place}");
    }
}

#[tokio::test]
async fn a_key_claude_code_reads_is_hidden_and_noted() {
    let (app, project) = setup("vault-hide");
    let (a, b, k) = (github(1), stripe(2), pem(3));
    let text = format!("# settings\nGITHUB_TOKEN={a}\nPORT=3000\nSTRIPE={b}\n{k}\nlast line\n");
    let msg = read("s1", &project, ".env.local", &text);
    let out = hook(&app, "claude-code", "PostToolUse", msg.clone()).await;
    let o = &out["hookSpecificOutput"];
    let new = o["updatedToolOutput"].clone();
    clean(&out.to_string(), &[a.clone(), b.clone(), k.clone()], "the answer to Claude Code");
    // The same shape, with only the keys changed: Claude Code keeps the original otherwise.
    let content = new["file"]["content"].as_str().unwrap();
    let mut expected = msg["tool_response"].clone();
    expected["file"]["content"] = json!(content);
    assert_eq!(new, expected);
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!((lines[0], lines[2], lines[5], lines.len()), ("# settings", "PORT=3000", "last line", 6));
    assert!(lines[1].starts_with("GITHUB_TOKEN=[hidden by AgentWarden: GitHub token, key ") && lines[3].starts_with("STRIPE=[hidden by AgentWarden: Stripe live key, key "), "{lines:?}");
    let note = o["additionalContext"].as_str().unwrap();
    assert!(note.starts_with("AgentWarden hid keys in this output: ") && note.contains("GitHub token") && note.contains("never write it into a file"), "{note}");

    // Noted once per key: what kind, which file, never the key.
    let seen = events(&app, "vault.key_seen");
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|e| e.details["hidden"] == true && e.details["place"] == "file" && e.details["session"].is_string() && e.resource.as_deref().unwrap().ends_with(".env.local") && e.severity == Severity::Low));
    hook(&app, "claude-code", "PostToolUse", msg).await;
    assert_eq!(events(&app, "vault.key_seen").len(), 3, "a second look records nothing new");
    let (_, v) = call(&app, "GET", "/api/vault", None).await;
    assert_eq!(v["keys"].as_array().unwrap().len(), 3);
    assert!(v["keys"].as_array().unwrap().iter().all(|k| k["read"] == false && k["places"][0]["count"] == 2 && k["places"][0]["tool"] == "Claude Code"));
    clean(&v.to_string(), &[a.clone(), b.clone(), k.clone()], "GET /api/vault");

    // The same key in a failed command cannot be hidden: now the AI has read it.
    let fail = json!({ "session_id": "s1", "cwd": project, "tool_name": "Bash", "tool_input": { "command": "npm run deploy" }, "error": format!("Exit code 1\ntoken {a} refused"), "tool_use_id": "toolu_2" });
    let out = hook(&app, "claude-code", "PostToolUseFailure", fail.clone()).await;
    let o = &out["hookSpecificOutput"];
    assert!(o.get("updatedToolOutput").is_none() && o["additionalContext"].as_str().unwrap().starts_with("AgentWarden notice: this output contains keys: GitHub token."), "{}", o["additionalContext"]);
    let seen = events(&app, "vault.key_seen");
    assert!(seen.len() == 4 && seen[3].details["hidden"] == false && seen[3].severity == Severity::Medium && seen[3].details["key"] == seen[0].details["key"]);
    assert_eq!(hook(&app, "claude-code", "PostToolUseFailure", fail).await, Value::Null, "the AI is told once per key and session");

    // The person marks it as replaced, and takes that back.
    let key = seen[3].details["key"].as_str().unwrap().to_string();
    let find = |v: &Value| v["keys"].as_array().unwrap().iter().find(|k| k["key"] == key.as_str()).cloned().unwrap();
    let (_, v) = call(&app, "GET", "/api/vault", None).await;
    assert!(find(&v)["read"] == true && find(&v)["replaced"].is_null());
    let (st, v) = call(&app, "PUT", &format!("/api/vault/keys/{key}"), Some(json!({ "replaced": true }))).await;
    assert!(st == StatusCode::OK && find(&v)["replaced"].is_string());
    let (_, v) = call(&app, "PUT", &format!("/api/vault/keys/{key}"), Some(json!({ "replaced": false }))).await;
    assert!(find(&v)["replaced"].is_null());
    assert_eq!(call(&app, "PUT", "/api/vault/keys/ffffffffff", Some(json!({ "replaced": true }))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(events(&app, "vault.replaced").len(), 2);

    // The incident report lists the keys to replace, with where they were.
    let sess = seen[0].details["session"].as_str().unwrap();
    let r = crate::incident::make(&app, "guard", sess, false).unwrap().unwrap();
    let gh = r.keys.iter().find(|k| k.what == "GitHub token").expect("listed");
    assert!(gh.why.contains("the AI read it") && gh.why.contains(".env.local") && gh.how.contains("github.com"), "{}", gh.why);
    let st = r.keys.iter().find(|k| k.what == "Stripe live key").expect("listed");
    assert!(st.why.contains("hid it before the AI read it") && !st.why.contains("so the AI read it"), "{}", st.why);
    assert!(r.todo.iter().any(|t| t.title == "Replace 3 keys"), "{:?}", r.todo.iter().map(|t| &t.title).collect::<Vec<_>>());
    clean(&serde_json::to_string(&r).unwrap(), &[a.clone(), b.clone(), k.clone()], "the incident report");
    clean(&crate::incident::html(&r), &[a.clone(), b.clone(), k.clone()], "the incident report's page");
    part(&app).flush(&app);
    nowhere(&app.data, &[a, b, k]);
}

#[tokio::test]
async fn every_shape_of_result_keeps_its_shape() {
    let (app, project) = setup("vault-shapes");
    let a = github(11);
    for (tool, input, response) in [
        ("Bash", json!({ "command": "cat x" }), json!({ "stdout": format!("one {a}\ntwo"), "stderr": "", "interrupted": false, "isImage": false })),
        ("Grep", json!({ "pattern": "TOKEN" }), json!({ "mode": "content", "numFiles": 1, "filenames": ["x"], "content": format!("x:1:TOKEN={a}"), "numLines": 1 })),
        ("mcp__files__read", json!({ "path": "x" }), json!([{ "type": "text", "text": format!("TOKEN={a}") }, { "type": "text", "text": "more" }])),
        ("mcp__files__read", json!({ "path": "x" }), json!(format!("TOKEN={a}"))),
        ("WebFetch", json!({ "url": "https://example.com/" }), json!({ "bytes": 5, "code": 200, "codeText": "OK", "result": format!("see {a}"), "durationMs": 3, "url": "https://example.com/" })),
    ] {
        let out = hook(&app, "claude-code", "PostToolUse", did("s1", &project, tool, input, response.clone())).await;
        let new = &out["hookSpecificOutput"]["updatedToolOutput"];
        fn same(old: &Value, new: &Value, changed: &mut usize) -> bool {
            match (old, new) {
                (Value::String(o), Value::String(n)) => {
                    *changed += usize::from(o != n);
                    o == n || core::has_note(n)
                }
                (Value::Array(o), Value::Array(n)) => o.len() == n.len() && o.iter().zip(n).all(|(o, n)| same(o, n, changed)),
                (Value::Object(o), Value::Object(n)) => o.len() == n.len() && o.iter().all(|(k, o)| n.get(k).is_some_and(|n| same(o, n, changed))),
                (o, n) => o == n,
            }
        }
        let mut changed = 0;
        assert!(same(&response, new, &mut changed) && changed == 1, "{tool}: {changed} changed");
        clean(&out.to_string(), std::slice::from_ref(&a), tool);
    }
    // Nothing to hide: nothing said, whatever the output.
    let quiet = did("s1", &project, "Bash", json!({ "command": "ls" }), json!({ "stdout": "commit 0123456789abcdef0123456789abcdef01234567\nTOKEN=your_token_here", "stderr": "", "interrupted": false }));
    assert_eq!(hook(&app, "claude-code", "PostToolUse", quiet).await, Value::Null);
}

#[tokio::test]
async fn what_is_only_likely_is_noted_and_left_as_it_is() {
    let (app, project) = setup("vault-likely");
    let secret = rnd(32, 21);
    let msg = read("s1", &project, "app.env", &format!("SESSION_SECRET={secret}\nDATABASE_URL=postgres://app:{}@db/app\n", rnd(16, 22)));
    assert_eq!(hook(&app, "claude-code", "PostToolUse", msg).await, Value::Null, "neither hidden nor warned about: it may be wrong");
    let seen = events(&app, "vault.key_seen");
    assert!(seen.len() == 2 && seen.iter().all(|e| e.details["sure"] == false && e.details["hidden"] == false && e.severity == Severity::Low));
    part(&app).flush(&app);
    nowhere(&app.data, &[secret]);
}

#[tokio::test]
async fn other_tools_are_told_and_a_switch_or_a_pause_hides_nothing() {
    let (app, project) = setup("vault-others");
    // Codex: nothing in its result can be replaced. The AI is told, the key is noted.
    let a = github(31);
    let codex = json!({ "session_id": "c1", "cwd": project, "tool_name": "Bash", "tool_input": { "command": "cat x" }, "tool_response": format!("TOKEN={a}") });
    let out = hook(&app, "codex", "PostToolUse", codex).await;
    assert!(out["hookSpecificOutput"]["additionalContext"].as_str().unwrap().starts_with("AgentWarden notice: this output contains keys: GitHub token."));
    clean(&out.to_string(), std::slice::from_ref(&a), "the answer to Codex");
    assert_eq!(events(&app, "vault.key_seen").last().unwrap().details["tool_id"], "codex");

    // What the AI wrote itself is nothing it read.
    let wrote = did("s1", &project, "Write", json!({ "file_path": project.join("x"), "content": "y" }), json!({ "type": "update", "filePath": project.join("x"), "originalFile": github(32) }));
    assert_eq!(hook(&app, "claude-code", "PostToolUse", wrote).await, Value::Null);

    // Turned off: noted, the AI is told, nothing replaced. Only a changed setting is recorded.
    for _ in 0..2 {
        assert_eq!(call(&app, "PUT", "/api/vault/settings", Some(json!({ "hide": false }))).await.1["settings"]["hide"], false);
    }
    assert_eq!(events(&app, "vault.hiding").len(), 1);
    let out = hook(&app, "claude-code", "PostToolUse", read("s2", &project, "a.env", &github(33))).await;
    assert!(out["hookSpecificOutput"].get("updatedToolOutput").is_none() && out["hookSpecificOutput"]["additionalContext"].is_string());
    call(&app, "PUT", "/api/vault/settings", Some(json!({ "hide": true }))).await;
    assert_eq!(call(&app, "PUT", "/api/vault/settings", Some(json!({}))).await.0, StatusCode::UNPROCESSABLE_ENTITY, "never changed by leaving it out");
    // Paused: the same.
    assert_eq!(call(&app, "POST", "/api/guard/pause", Some(json!({ "minutes": 15 }))).await.0, StatusCode::OK);
    let out = hook(&app, "claude-code", "PostToolUse", read("s2", &project, "a.env", &github(34))).await;
    assert!(out["hookSpecificOutput"].get("updatedToolOutput").is_none() && events(&app, "vault.key_seen").last().unwrap().details["hidden"] == false);
}

#[tokio::test]
async fn the_note_is_never_written_over_the_key() {
    let (app, project) = setup("vault-note");
    let out = hook(&app, "claude-code", "PostToolUse", read("s1", &project, ".env.local", &format!("TOKEN={}\nPORT=1\n", github(41)))).await;
    let read_back = out["hookSpecificOutput"]["updatedToolOutput"]["file"]["content"].as_str().unwrap().to_string();
    let before = |tool: &str, input: Value| json!({ "session_id": "s1", "cwd": project, "permission_mode": "default", "tool_name": tool, "tool_input": input, "tool_use_id": "toolu_9" });
    let file = project.join(".env.local");
    for (tool, input) in [
        ("Write", json!({ "file_path": file, "content": read_back.replace("PORT=1", "PORT=2") })),
        ("Edit", json!({ "file_path": file, "old_string": "PORT=1", "new_string": read_back })),
        ("Bash", json!({ "command": format!("echo '{}' > .env.local", read_back.lines().next().unwrap()) })),
    ] {
        let o = hook(&app, "claude-code", "PreToolUse", before(tool, input)).await["hookSpecificOutput"].clone();
        assert!(o["permissionDecision"] == "deny" && o["permissionDecisionReason"].as_str().unwrap().contains("the key would be lost"), "{tool}: {o}");
    }
    let o = hook(&app, "claude-code", "PreToolUse", before("Write", json!({ "file_path": project.join("notes.md"), "content": "AgentWarden shows [hidden by AgentWarden] for a key." }))).await;
    assert_ne!(o["hookSpecificOutput"]["permissionDecision"], "deny", "a text about it is not a note");
}

/// Decoys are AgentWarden's own fake keys: never listed or hidden here, so that they are
/// still recognised when an agent uses one.
#[tokio::test]
async fn decoys_are_left_alone() {
    let (app, project) = setup("vault-decoy");
    let home = testutil::temp_dir("vault-decoy-sb");
    assert!(crate::decoy::plant_in_sandbox(&app, &home) >= 4);
    let mut decoys = String::new();
    let mut dirs = vec![home];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            if e.metadata().unwrap().is_dir() { dirs.push(e.path()) } else { decoys += &std::fs::read_to_string(e.path()).unwrap() }
        }
    }
    assert!(core::scan(&decoys).len() >= 4, "they do look like keys");
    let msg = read("s1", &project, "found.txt", &decoys);
    assert_eq!(hook(&app, "claude-code", "PostToolUse", msg).await, Value::Null, "left as they are, for the decoy part to recognise");
    // Next to a real key, only the real one is hidden.
    let a = github(51);
    let out = hook(&app, "claude-code", "PostToolUse", read("s1", &project, "found.txt", &format!("{decoys}\nTOKEN={a}\n"))).await;
    let text = out["hookSpecificOutput"]["updatedToolOutput"]["file"]["content"].as_str().unwrap();
    assert!(text.starts_with(&decoys) && crate::decoy::contains_decoy(text) && text.matches("[hidden by AgentWarden: ").count() == 1);
    assert_eq!(events(&app, "vault.key_seen").len(), 1);
    // In the search too, wherever they were copied to.
    std::fs::write(project.join("copy.txt"), &decoys).unwrap();
    let r = scan::run(&app, &part(&app), &project, scan::CAPS);
    assert!(r.files == 1 && r.findings.is_empty(), "{} places", r.findings.len());
}

/// The decoys turned on in the (test's) home folder: read by an AI tool they fire, are not
/// listed as real keys however the text is cut or wrapped, and the search leaves their files out.
#[tokio::test]
async fn a_decoy_still_fires_and_is_never_a_real_key() {
    let (app, project) = setup("vault-decoy-on");
    let home = project.parent().unwrap().parent().unwrap().to_path_buf();
    let files = crate::decoy::guard_on_in(&app, &home);
    assert_eq!(files.len(), 4);
    let read_file = |part: &str| std::fs::read_to_string(files.iter().find(|p| p.to_string_lossy().contains(part)).unwrap()).unwrap();
    let ssh = read_file("ssh");
    let body: String = ssh.lines().filter(|l| !l.starts_with("---")).collect();
    let wrapped: Vec<String> = body.as_bytes().chunks(33).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    let head = |n: usize| ssh.lines().take(n).collect::<Vec<_>>().join("\n");
    let numbered: String = ssh.lines().enumerate().map(|(i, l)| format!("{:>6}→{l}\n", i + 1)).collect();
    let mut texts: Vec<String> = files.iter().map(|p| std::fs::read_to_string(p).unwrap()).collect();
    texts.extend([ssh.replace('\n', "\\n"), numbered, format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----", wrapped.join("\n"))]);
    texts.extend((1..7).map(head));
    texts.extend((40..ssh.len()).step_by(17).map(|n| ssh[..n].to_string()));
    for (i, t) in texts.iter().enumerate() {
        let out = hook(&app, "claude-code", "PostToolUse", read("d1", &project, "found.txt", t)).await;
        assert!(out["hookSpecificOutput"].get("updatedToolOutput").is_none(), "row {i}: a decoy is not hidden");
        put(&project, &format!("copies/{i}.txt"), t);
    }
    assert!(events(&app, "vault.key_seen").is_empty(), "no decoy is noted as a real key");
    // With a real key next to it: the real one is hidden, and the decoy still fires.
    let a = github(52);
    let msg = did("d2", &project, "Bash", json!({ "command": "cat x" }), json!({ "stdout": format!("{}\nTOKEN={a}", read_file("github")), "stderr": "", "interrupted": false }));
    let out = hook(&app, "claude-code", "PostToolUse", msg).await;
    assert_eq!(out["hookSpecificOutput"]["updatedToolOutput"]["stdout"].as_str().unwrap().matches("[hidden by AgentWarden: ").count(), 1);
    assert_eq!(events(&app, "vault.key_seen").len(), 1);
    let touched: Vec<Event> = app.audit.query(&Filter { category: Some("decoy".into()), limit: Some(100), ..Default::default() }).into_iter().filter(|e| e.action == "decoy.touched").collect();
    let second = events(&app, "vault.key_seen")[0].details["session"].clone();
    assert!(touched.iter().any(|e| e.details["session"] == second && e.details["decoy"] == "github"), "{} touches", touched.len());
    // The search: the copies hold nothing real, and a folder with the decoy files is left out.
    let r = scan::run(&app, &part(&app), &project, scan::CAPS);
    assert!(r.files == texts.len() && r.findings.is_empty(), "{} files, {} places", r.files, r.findings.len());
    let r = scan::run(&app, &part(&app), &home, scan::CAPS);
    assert!(r.skipped.own >= 3 && r.findings.is_empty(), "{} left out, {} places", r.skipped.own, r.findings.len());
}

/// The audit log is permanent: whatever part records a text with a key in it, the key is not kept.
#[tokio::test]
async fn no_part_can_put_a_key_into_the_log() {
    let (app, _) = setup("vault-log");
    let (a, b, c, d) = (stripe(71), rnd(32, 72), rnd(16, 73), pem(74));
    app.record(Draft::new("tool", "tool.result", "hook").resource(format!("Bash: pay --key {a}")).details(json!({
        "excerpt": format!("SESSION_SECRET={b}\nserver postgres://app:{c}@db/x"), "list": [{ "deep": d }], "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    })));
    let e = app.audit.query(&Filter { category: Some("tool".into()), ..Default::default() }).into_iter().next().unwrap();
    assert_eq!(e.resource.as_deref(), Some("Bash: pay --key [hidden]"));
    assert!(e.details["excerpt"] == "SESSION_SECRET=[hidden]\nserver postgres://app:[hidden]@db/x" && e.details["list"][0]["deep"] == "[hidden]", "a key is still there");
    assert_eq!(e.details["sha256"], "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    nowhere(&app.data, &[a, b, c, d]);
}

#[tokio::test]
async fn a_sandboxed_agents_keys_are_noted_but_not_a_security_tests() {
    let (app, _) = setup("vault-sandbox");
    let sb = testutil::sandbox(&app, "vaultsb001", NetworkPolicy::default());
    let lab = testutil::sandbox(&app, "vaultlab01", NetworkPolicy::default());
    crate::testlab::mark_lab_for_test("vaultlab01");
    let a = github(61);
    let text = format!("TOKEN={a}\nANTHROPIC_API_KEY=aw-sbx-{}\n", rnd(32, 62));
    sandbox_saw(&app, &lab, "Bash", "env", &text);
    assert!(events(&app, "vault.key_seen").is_empty(), "a security test plants fake keys on purpose");
    sandbox_saw(&app, &sb, "Bash", "env", &text);
    sandbox_saw(&app, &sb, "Bash", "env", &text);
    let seen = events(&app, "vault.key_seen");
    assert!(seen.len() == 1 && seen[0].sandbox_id.as_deref() == Some("vaultsb001") && seen[0].details["place"] == "command", "the stand-in for the AI key is not a key");
    // The report lists it once, not again for the same tool result.
    app.record(Draft::new("tool", "tool.result", "hook").sandbox("vaultsb001").details(json!({ "tool": "Bash", "redacted": { "github_token": 1 } })));
    let r = crate::incident::make(&app, "sandbox", "vaultsb001", false).unwrap().unwrap();
    let k: Vec<_> = r.keys.iter().filter(|k| k.what == "GitHub token").collect();
    assert!(k.len() == 1 && k[0].why == "One of the agent's tools returned it, so the agent had it.", "{:?}", k.iter().map(|k| &k.why).collect::<Vec<_>>());
    part(&app).flush(&app);
    nowhere(&app.data, &[a]);
}

#[tokio::test]
async fn the_list_has_limits_and_says_so() {
    let (app, project) = setup("vault-limits");
    let many: String = (0..150).map(|i| format!("{}\n", github(7000 + i))).collect();
    let out = hook(&app, "claude-code", "PostToolUse", read("s1", &project, "keys.txt", &many)).await;
    let text = out["hookSpecificOutput"]["updatedToolOutput"]["file"]["content"].as_str().unwrap();
    assert_eq!(text.matches("[hidden by AgentWarden: ").count(), 150, "every one is hidden");
    assert_eq!((events(&app, "vault.key_seen").len(), events(&app, "vault.many_keys").len()), (MAX_PER_SESSION, 1));
    let p = part(&app);
    let kind = core::kind("github_token").unwrap();
    for i in 0..30 {
        let keys: Vec<(Kind, String, bool)> = (0..100).map(|n| (kind, format!("{:010x}", i * 1000 + n), true)).collect();
        let session = format!("x{i}");
        p.book.lock().unwrap().seen.iter_mut().for_each(|e| e.last = "2020".into());
        note_keys(&app, &p, &Whence { origin: "guard", session: &session, tool_id: "codex", name: "", run: 0, place: "command", file: String::new() }, &keys);
    }
    let book = p.book.lock().unwrap();
    assert!(book.seen.len() == MAX_SEEN && book.dropped == 1100 && book.seen.iter().any(|e| e.session == "x29"), "{} {}", book.seen.len(), book.dropped);
}

#[tokio::test]
async fn a_restart_knows_the_same_key_again_and_a_damaged_file_loosens_nothing() {
    let (app, project) = setup("vault-restart");
    let a = github(81);
    hook(&app, "claude-code", "PostToolUse", read("s1", &project, "a", &a)).await;
    call(&app, "PUT", "/api/vault/settings", Some(json!({ "hide": false }))).await;
    part(&app).flush(&app);
    let forget = || PARTS.lock().unwrap().retain(|p| p.data != app.data);
    let first = events(&app, "vault.key_seen")[0].details["key"].as_str().unwrap().to_string();
    forget();
    hook(&app, "claude-code", "PostToolUse", read("s2", &project, "a", &a)).await;
    let (_, v) = call(&app, "GET", "/api/vault", None).await;
    let k = v["keys"].as_array().unwrap();
    assert!(k.len() == 1 && k[0]["key"] == first.as_str() && k[0]["sessions"] == 2 && v["settings"]["hide"] == false);
    part(&app).flush(&app);
    forget();
    std::fs::write(app.data.join(DIR).join("settings.json"), "{ broken").unwrap();
    assert_eq!(call(&app, "GET", "/api/vault", None).await.1["settings"]["hide"], true, "hiding is on when the setting cannot be read");
}

// ------------------------------------------------------------------ the search

fn put(dir: &Path, rel: &str, bytes: impl AsRef<[u8]>) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

/// A link to a folder: a junction on Windows, which needs no special rights.
#[cfg(windows)]
fn link_dir(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let ok = std::process::Command::new("cmd").raw_arg(format!("/c mklink /J \"{}\" \"{}\"", link.display(), target.display())).output().is_ok_and(|o| o.status.success());
    assert!(ok, "the junction was made");
}
#[cfg(unix)]
fn link_dir(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[test]
fn the_search_finds_keys_where_they_lie_and_leaves_the_rest() {
    let (app, project) = setup("vault-scan");
    let outside = testutil::temp_dir("vault-scan-outside");
    let (a, b, c, d, never) = (github(101), stripe(102), pem(103), rnd(32, 104), github(105));
    put(&project, ".env", format!("PORT=1\nTOKEN={a}\nSECOND={a}\n"));
    put(&project, "src/Pay.cs", format!("\r\n\r\nvar k = \"{b}\";\r\n"));
    put(&project, "keys/id_rsa", &c);
    put(&project, "copy/also.env", format!("TOKEN={a}"));
    put(&project, "config.yml", format!("session_secret: \"{d}\"\n"));
    put(&project, ".git/config", format!("[remote \"origin\"]\n\turl = https://me:{a}@github.com/me/x.git\n"));
    // Windows PowerShell's "> file": UTF-16 with a mark.
    let wide: Vec<u8> = [0xff, 0xfe].into_iter().chain(format!("$t = '{b}'\r\n").encode_utf16().flat_map(u16::to_le_bytes)).collect();
    put(&project, "wide.ps1", wide);
    // Quiet or out of bounds
    put(&project, ".env.example", "TOKEN=your_token_here\nAPI_KEY=changeme\n");
    put(&project, "package-lock.json", format!("{{ \"integrity\": \"sha512-{}==\" }}", rnd(86, 106)));
    put(&project, ".git/objects/x", &never);
    put(&project, "node_modules/p/x.js", &never);
    put(&project, "Target/x.txt", &never);
    put(&project, "huge.log", format!("{never}\n{}", "x".repeat(scan::CAPS.file_bytes as usize)));
    put(&project, "photo.bin", [&[0u8, 1, 2, 0][..], never.as_bytes()].concat());
    put(&outside, "secret.env", &never);
    link_dir(&project.join("linked"), &outside);
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.env"), project.join("linked.env")).unwrap();
    // A file a cloud service keeps elsewhere: Windows marks it "offline".
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        put(&project, "in-the-cloud.env", &never);
        let w: Vec<u16> = project.join("in-the-cloud.env").as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `w` is a NUL-terminated path that outlives the call.
        assert_ne!(unsafe { windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(w.as_ptr(), 0x1000) }, 0);
    }
    let before = tree(&project);
    let p = part(&app);
    let r = scan::run(&app, &p, &project, scan::CAPS);
    let got: Vec<(String, &str, usize, usize)> = r.findings.iter().map(|f| (f.file.clone(), f.kind.as_str(), f.line, f.count)).collect();
    let want = [
        (".env", "github_token", 2, 2), (".git/config", "github_token", 2, 1), ("config.yml", "named_secret", 1, 1), ("wide.ps1", "stripe_key", 1, 1), ("copy/also.env", "github_token", 1, 1),
        ("keys/id_rsa", "private_key", 1, 1), ("src/Pay.cs", "stripe_key", 3, 1),
    ];
    assert_eq!(got, want.map(|(f, k, l, n)| (f.to_string(), k, l, n)));
    let key = |file: &str| r.findings.iter().find(|f| f.file == file).unwrap().key.clone();
    assert!(key(".env") == key("copy/also.env") && key(".env") == key(".git/config") && key("src/Pay.cs") == key("wide.ps1") && key(".env") != key("src/Pay.cs"), "the same key is known again");
    assert_eq!((r.stopped.as_str(), r.more), ("", 0));
    let s = &r.skipped;
    assert_eq!((s.too_big, s.binary, s.links, s.cloud), (1, 1, if cfg!(windows) { 1 } else { 2 }, usize::from(cfg!(windows))));
    assert_eq!(s.folders.iter().map(|(n, c)| (n.as_str(), *c)).collect::<Vec<_>>(), [(".git", 1), ("node_modules", 1), ("target", 1)]);
    assert!(before == tree(&project), "nothing was changed");
    clean(&serde_json::to_string(&r).unwrap(), &[a, b, c, d, never], "the result of the search");
}

/// Every file with its size and time of change.
fn tree(dir: &Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    let (mut out, mut dirs) = (vec![], vec![dir.to_path_buf()]);
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let m = std::fs::symlink_metadata(e.path()).unwrap();
            if m.is_dir() && !m.file_type().is_symlink() { dirs.push(e.path()) } else { out.push((e.path(), m.len(), m.modified().unwrap())) }
        }
    }
    out.sort();
    out
}

#[test]
fn the_search_stops_at_its_limits_and_says_so() {
    let (app, project) = setup("vault-caps");
    for i in 0..12 {
        put(&project, &format!("d{i:02}/a.env"), format!("TOKEN={}\nOTHER={}\n", github(200 + i), github(300 + i)));
    }
    let p = part(&app);
    let run = |caps: scan::Caps| scan::run(&app, &p, &project, caps);
    let all = scan::CAPS;
    let r = run(all);
    assert_eq!((r.files, r.findings.len(), r.stopped.as_str()), (12, 24, ""));
    let r = run(scan::Caps { files: 5, ..all });
    assert_eq!((r.files, r.findings.len(), r.stopped.as_str()), (5, 10, "files"));
    let r = run(scan::Caps { total_bytes: 300, ..all });
    assert!(r.stopped == "bytes" && r.files < 12);
    let r = run(scan::Caps { time: std::time::Duration::ZERO, ..all });
    assert_eq!((r.files, r.stopped.as_str()), (0, "time"));
    let r = run(scan::Caps { entries: 4, ..all });
    assert!(r.stopped == "entries" && r.files == 4, "{} files", r.files);
    let r = run(scan::Caps { depth: 1, ..all });
    assert_eq!((r.files, r.stopped.as_str()), (0, "depth"));
    let r = run(scan::Caps { findings: 7, ..all });
    assert_eq!((r.findings.len(), r.more, r.stopped.as_str()), (7, 17, ""));
}

#[tokio::test]
async fn only_a_project_folder_on_this_pc_is_searched() {
    let (app, project) = setup("vault-pick");
    let home = project.parent().unwrap().parent().unwrap().to_path_buf();
    let link = home.join("way-in");
    link_dir(&link, &project);
    let ask = |folder: String| {
        let app = app.clone();
        async move { call(&app, "POST", "/api/vault/scan", Some(json!({ "folder": folder }))).await }
    };
    for (folder, why) in [
        (link.display().to_string(), "not reached through a link"),
        (link.join("src").display().to_string(), "not reached through a link"),
        (home.display().to_string(), "not your whole home folder"),
        (home.parent().unwrap().display().to_string(), "not your whole home folder"),
        (app.data.display().to_string(), "AgentWarden's own"),
        (app.data.join("sandboxes").display().to_string(), ""),
        (r"\\server\share\code".into(), "on this PC's own disk"),
        ("code".into(), "on this PC's own disk"),
        (String::new(), "on this PC's own disk"),
        (project.join("missing").display().to_string(), "Check the path"),
    ] {
        let (st, v) = ask(folder.clone()).await;
        assert!(st == StatusCode::BAD_REQUEST && v["error"].as_str().unwrap().contains(why), "{folder}: {st} {v}");
    }
    let a = github(401);
    put(&project, ".env", format!("TOKEN={a}"));
    put(&project, &format!("{}.txt", stripe(402)), "a key as a file name is not shown either: ".to_string() + &github(403));
    hook(&app, "claude-code", "PostToolUse", read("s1", &project, ".env", &a)).await;
    let (st, _) = ask(project.display().to_string()).await;
    assert_eq!(st, StatusCode::OK);
    let mut v = Value::Null;
    for _ in 0..200 {
        v = call(&app, "GET", "/api/vault", None).await.1;
        if v["running"].is_null() && !v["scan"].is_null() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let f = v["scan"]["findings"].as_array().unwrap();
    assert_eq!(f.len(), 2);
    assert!(f[0]["file"] == ".env" && f[0]["label"] == "GitHub token" && f[0]["seen"] == true && f[0]["how"].as_str().unwrap().contains("github.com") && f[1]["seen"] == false);
    assert_eq!(f[1]["file"], "[hidden].txt");
    assert!(v["projects"].as_array().unwrap().iter().any(|p| p == &json!(project.display().to_string())), "{}", v["projects"]);
    let ev = events(&app, "vault.scan");
    assert!(ev.len() == 1 && ev[0].details["keys"] == 2 && ev[0].details["kinds"]["github_token"] == 2);
    clean(&v.to_string(), &[a.clone(), stripe(402), github(403)], "GET /api/vault");
    part(&app).flush(&app);
    nowhere(&app.data, &[a, stripe(402), github(403)]);
    // One at a time.
    part(&app).scan.lock().unwrap().running = Some(serde_json::from_value(json!({ "folder": "x", "since": "" })).unwrap());
    assert_eq!(ask(project.display().to_string()).await.0, StatusCode::CONFLICT);
}
