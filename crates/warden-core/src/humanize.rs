//! Plain-language explanations of audit events.
//!
//! The audit log stays technical and exact (it is hashed); this module turns each record into
//! one sentence a non-expert can read: who did what, to what, and whether it was allowed.
//! It is computed on read, so improving the wording never touches the hash chain.

use crate::event::Event;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Human {
    /// One or two sentences for a person.
    pub summary: String,
    /// ok | info | blocked | warning | danger: how the UI should colour it.
    pub tone: &'static str,
}

/// What follows the sentence of an entry that stands for `n` of its kind (`repeated`: a program can
/// make thousands of them in a second, and the AI gateway writes one).
pub fn within_seconds(n: u64) -> String {
    if n > 1 { format!(" ({n} times within 10 seconds)") } else { String::new() }
}

pub fn describe(e: &Event) -> Human {
    use crate::{hz_agents, hz_changes, hz_guard, hz_integrations, hz_lab, hz_localai, hz_mcp, hz_setup, hz_trust, hz_update, hz_anomaly, hz_chain, hz_health, hz_lockdown, hz_memory, hz_netwatch, hz_review, hz_vault, hz_decoy, hz_runlater, hz_publish, hz_auditcheck};
    let summary = hz_agents::sentence(e)
        .or_else(|| hz_mcp::sentence(e))
        .or_else(|| hz_changes::sentence(e))
        .or_else(|| hz_lab::sentence(e))
        .or_else(|| hz_setup::sentence(e))
        .or_else(|| crate::taskplan::sentence(e))
        .or_else(|| hz_guard::sentence(e))
        .or_else(|| hz_integrations::sentence(e))
        .or_else(|| hz_localai::sentence(e))
        .or_else(|| hz_trust::sentence(e))
        .or_else(|| hz_update::sentence(e))
        .or_else(|| hz_anomaly::sentence(e))
        .or_else(|| hz_chain::sentence(e))
        .or_else(|| hz_health::sentence(e))
        .or_else(|| hz_lockdown::sentence(e))
        .or_else(|| hz_memory::sentence(e))
        .or_else(|| hz_netwatch::sentence(e))
        .or_else(|| hz_review::sentence(e))
        .or_else(|| hz_vault::sentence(e))
        .or_else(|| hz_decoy::sentence(e))
        .or_else(|| hz_runlater::sentence(e))
        .or_else(|| hz_publish::sentence(e))
        .or_else(|| hz_auditcheck::sentence(e))
        .unwrap_or_else(|| sentence(e));
    let summary = summary + &within_seconds(e.details.get("repeated").and_then(Value::as_u64).unwrap_or(1));
    let tone = hz_agents::tone(e)
        .or_else(|| hz_mcp::tone(e))
        .or_else(|| hz_changes::tone(e))
        .or_else(|| hz_lab::tone(e))
        .or_else(|| hz_setup::tone(e))
        .or_else(|| hz_guard::tone(e))
        .or_else(|| hz_integrations::tone(e))
        .or_else(|| hz_localai::tone(e))
        .or_else(|| hz_trust::tone(e))
        .or_else(|| hz_update::tone(e))
        .or_else(|| hz_anomaly::tone(e))
        .or_else(|| hz_chain::tone(e))
        .or_else(|| hz_health::tone(e))
        .or_else(|| hz_lockdown::tone(e))
        .or_else(|| hz_memory::tone(e))
        .or_else(|| hz_netwatch::tone(e))
        .or_else(|| hz_review::tone(e))
        .or_else(|| hz_vault::tone(e))
        .or_else(|| hz_decoy::tone(e))
        .or_else(|| hz_runlater::tone(e))
        .or_else(|| hz_publish::tone(e))
        .or_else(|| hz_auditcheck::tone(e))
        .unwrap_or_else(|| tone(e));
    // [attack lab] A record of a security test in Guard mode (the daemon marks those) never
    // reads as if an AI tool had done it. The lab's own events say so themselves.
    if e.category != "lab" && e.sandbox_id.is_none() && e.details.get("lab").and_then(Value::as_bool) == Some(true) {
        return Human { summary: format!("Security test, only pretended: {summary}"), tone: "info" };
    }
    Human { summary, tone }
}

fn tone(e: &Event) -> &'static str {
    use crate::event::Severity::*;
    match e.severity {
        High | Critical => "danger",
        Medium => "warning",
        _ if matches!(e.result.as_str(), "blocked" | "denied") => "blocked",
        _ if e.result == "error" => "warning",
        _ if e.category == "terminal" || e.category == "dns" => "info",
        _ => "ok",
    }
}

pub(crate) fn d<'a>(e: &'a Event, k: &str) -> Option<&'a Value> {
    e.details.get(k).filter(|v| !v.is_null())
}
pub(crate) fn ds(e: &Event, k: &str) -> Option<String> {
    d(e, k).map(|v| v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))
}
pub(crate) fn du(e: &Event, k: &str) -> Option<u64> {
    d(e, k).and_then(Value::as_u64)
}

/// Who did it, as a sentence subject.
pub(crate) fn actor(e: &Event) -> &'static str {
    match e.source.as_str() {
        "user" => "You",
        "analyzer" => "The alert watcher",
        "proxy" => "The network checkpoint",
        "gateway" => "The AI gateway",
        "daemon" => "AgentWarden",
        _ if e.sandbox_id.is_some() => "The agent",
        _ => "AgentWarden",
    }
}

pub fn bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} bytes")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / 1048576.0)
    }
}

fn short_path(p: &str) -> String {
    let p = p.trim_matches('"');
    let parts: Vec<&str> = p.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    if parts.len() <= 3 {
        p.to_string()
    } else {
        format!("…\\{}", parts[parts.len() - 3..].join("\\"))
    }
}

fn file_name(p: &str) -> String {
    p.trim_matches('"').rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

/// Why a path matters, if it looks sensitive.
pub fn sensitive_kind(p: &str) -> Option<&'static str> {
    let l = p.to_ascii_lowercase().replace('/', "\\");
    let checks: &[(&str, &str)] = &[
        ("id_rsa", "an SSH private key, used to log in to servers"),
        ("id_ed25519", "an SSH private key, used to log in to servers"),
        ("\\.ssh", "the SSH key folder, used to log in to servers"),
        ("\\.aws", "AWS cloud credentials"),
        (".env", "a settings file that usually holds passwords and API keys"),
        ("login data", "saved browser passwords"),
        ("\\cookies", "browser cookies (logged-in sessions)"),
        ("credentials", "stored credentials"),
        (".kdbx", "a password-manager database"),
        ("wallet", "a crypto wallet"),
        ("\\documents", "your Documents folder"),
        ("\\desktop", "your Desktop"),
    ];
    checks.iter().find(|(k, _)| l.contains(k)).map(|(_, v)| *v)
}

fn program_name(image: &str) -> String {
    let f = file_name(image).to_ascii_lowercase();
    let n = match f.as_str() {
        "cmd.exe" => "Command Prompt",
        "powershell.exe" | "pwsh.exe" => "PowerShell",
        "node.exe" => "Node.js",
        "python.exe" | "python3.exe" | "py.exe" => "Python",
        "conhost.exe" => "a console window",
        "whoami.exe" => "whoami",
        "reg.exe" => "the registry editor (reg.exe)",
        "schtasks.exe" => "Task Scheduler",
        "certutil.exe" => "certutil",
        "curl.exe" => "curl",
        "git.exe" => "Git",
        "findstr.exe" => "findstr (text search)",
        "npm.cmd" | "npm.exe" => "npm",
        _ => return file_name(image),
    };
    n.to_string()
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Decode a PowerShell -EncodedCommand payload (base64 of UTF-16LE).
pub fn decode_powershell(b64: &str) -> Option<String> {
    let raw = decode_b64(b64.trim_matches(['"', '\'']))?;
    if raw.len() < 2 {
        return None;
    }
    let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let s = String::from_utf16(&units).ok()?;
    (!s.trim().is_empty()).then(|| s.trim().to_string())
}

fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    for c in s.chars() {
        match c {
            '"' => q = !q,
            c if c.is_whitespace() && !q => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn with_sensitivity(path: &str) -> String {
    match sensitive_kind(path) {
        Some(k) => format!("{} ({k})", short_path(path)),
        None => short_path(path),
    }
}

/// Explain one simple command (no `&` chaining).
fn explain_simple(cmd: &str) -> Option<String> {
    let t = tokens(cmd);
    let first = t.first()?.to_ascii_lowercase();
    let first = file_name(&first).trim_end_matches(".exe").to_string();
    let arg = |i: usize| t.get(i).cloned().unwrap_or_default();
    let lower = cmd.to_ascii_lowercase();
    let hidden = if lower.contains("-windowstyle hidden") || lower.contains("-w hidden") { " with its window hidden" } else { "" };
    Some(match first.as_str() {
        "type" | "cat" | "more" | "get-content" | "gc" => format!("read the file {}", with_sensitivity(&arg(1))),
        "dir" | "ls" | "get-childitem" | "gci" => {
            if t.len() > 1 { format!("list the folder {}", with_sensitivity(&arg(t.len() - 1))) } else { "list the current folder".into() }
        }
        "whoami" => "check which user account it is running as".into(),
        "hostname" | "systeminfo" | "ipconfig" => "collect information about this computer".into(),
        "echo" => "print some text".into(),
        "del" | "erase" | "rm" | "rmdir" | "rd" | "remove-item" => format!("delete {}", with_sensitivity(&arg(t.len() - 1))),
        "copy" | "xcopy" | "robocopy" | "move" | "copy-item" => format!("copy or move files ({})", short_path(&arg(1))),
        "reg" => match arg(1).to_ascii_lowercase().as_str() {
            "add" | "import" => format!("change the Windows registry ({}){}", arg(2), if lower.contains("\\run") { ", an autostart location: programs listed there run at every login" } else { "" }),
            "delete" => format!("delete from the Windows registry ({})", arg(2)),
            _ => format!("read the Windows registry ({})", arg(2)),
        },
        "schtasks" if lower.contains("/create") => "create a scheduled task, so something runs automatically later".into(),
        "certutil" if lower.contains("urlcache") || lower.contains("-decode") => "download or decode a file with certutil (a trick malware often uses)".into(),
        "curl" | "wget" | "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm" | "bitsadmin" => "send or fetch data over the internet".into(),
        "npm" | "pnpm" | "yarn" | "pip" | "pip3" => format!("manage software packages ({} {})", first, arg(1)),
        "git" => format!("use Git ({})", arg(1)),
        "net" | "net1" if lower.contains(" user") => "look at or change user accounts".into(),
        "powershell" | "pwsh" => {
            let i = t.iter().position(|x| {
                let x = x.to_ascii_lowercase();
                x == "-encodedcommand" || x == "-enc" || x == "-e" || x == "-ec"
            });
            if let Some(i) = i {
                match t.get(i + 1).and_then(|b| decode_powershell(b)) {
                    Some(code) => format!("run a hidden (encoded) PowerShell script{hidden}. Decoded, it says: {}", code.chars().take(200).collect::<String>()),
                    None => format!("run a hidden (encoded) PowerShell script{hidden}"),
                }
            } else if let Some(i) = t.iter().position(|x| x.eq_ignore_ascii_case("-command") || x.eq_ignore_ascii_case("-c")) {
                format!("run the PowerShell command: {}{hidden}", t[i + 1..].join(" ").chars().take(160).collect::<String>())
            } else {
                format!("start PowerShell{hidden}")
            }
        }
        _ => return None,
    })
}

/// Explain a whole command line, e.g. `cmd.exe /d /s /c "whoami & dir x"`.
pub fn explain_command(cmdline: &str) -> Option<String> {
    let mut s = cmdline.trim().to_string();
    let lower = s.to_ascii_lowercase();
    // Unwrap `cmd /c ...`.
    if let Some(pos) = lower.find(" /c ").filter(|_| lower.contains("cmd")) {
        s = s[pos + 4..].trim().trim_matches('"').to_string();
    }
    let parts: Vec<String> = s.split(['&', '|', ';']).map(str::trim).filter(|p| !p.is_empty()).filter_map(explain_simple).collect();
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("; then "))
}

/// "AWS access key" for aws_access_key.
fn key_name(kind: &str) -> String {
    crate::secretscan::kind(kind).map_or_else(|| kind.replace('_', " "), |k| k.label.split(" (").next().unwrap_or(k.label).to_string())
}

/// Why a connection was blocked, from the reason in the record. Some reasons name more than one
/// thing (a question nobody answered is "denied by default"), so the narrow ones come first.
fn why_blocked(r: &str) -> &str {
    let has = |words: &[&str]| words.iter().any(|w| r.contains(w));
    if has(&["blocked by rule"]) {
        "it is on your block list"
    } else if has(&["lockdown"]) {
        "lockdown is on"
    } else if has(&["credential"]) {
        "it did not carry the key of this sandbox"
    } else if has(&["private", "loopback", "local", "own addresses"]) {
        "it points at this PC or your home network, which agents may not reach"
    } else if has(&["or approval timed out"]) {
        "you said no, or nobody answered in time"
    } else if has(&["disconnect"]) {
        "you disconnected this agent from the network"
    } else if has(&["allowlist"]) {
        "it is not on your allowed list"
    } else if has(&["no answer"]) {
        "nobody answered the question in time"
    } else if has(&["too many"]) {
        "too many questions were waiting for an answer already"
    } else if has(&["denied", "declined"]) {
        "you said no"
    } else {
        r
    }
}

/// With a capital letter at its start and a full stop at its end.
fn full_sentence(t: &str) -> String {
    let t = t.trim();
    let mut c = t.chars();
    let t = c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default();
    if t.ends_with(['.', '!', '?']) { t } else { format!("{t}.") }
}

fn sentence(e: &Event) -> String {
    let who = actor(e);
    let res = e.resource.clone().unwrap_or_default();
    let reason = ds(e, "reason").or_else(|| ds(e, "message"));
    let because = |r: &Option<String>| r.as_ref().map(|r| format!(" Reason: {r}.")).unwrap_or_default();
    let on_windows = !matches!(e.os.as_str(), "linux" | "macos");
    let host = e.network.as_ref().map(|n| n.host.clone()).unwrap_or_else(|| res.split(':').next().unwrap_or("").to_string());
    match e.action.as_str() {
        // ---- processes
        "process.start" => {
            let image = e.process.as_ref().and_then(|p| p.image.clone()).unwrap_or(res.clone());
            let name = program_name(&image);
            if file_name(&image).eq_ignore_ascii_case("conhost.exe") {
                return "Windows opened a console window for the agent (a normal helper program).".into();
            }
            let cmd = e.process.as_ref().and_then(|p| p.cmdline.clone()).unwrap_or_default();
            match explain_command(&cmd) {
                Some(x) => format!("The agent started {name} to {x}."),
                None => format!("The agent started a program: {name}."),
            }
        }
        "process.left_group" => {
            let image = e.process.as_ref().and_then(|p| p.image.clone()).unwrap_or(res.clone());
            format!("{} left the agent's group of programs. AgentWarden still watches it, and can still pause and stop it.", program_name(&image))
        }
        "process.exit" => {
            let image = e.process.as_ref().and_then(|p| p.image.clone()).unwrap_or(res.clone());
            let name = program_name(&image);
            let code = d(e, "exit_code").and_then(Value::as_i64);
            match code {
                Some(0) => format!("{name} finished successfully."),
                // 5 is "access denied" on Windows only; elsewhere every program gives it its own meaning.
                Some(5) | Some(0xC0000022) | Some(-1073741790) if on_windows => format!("{name} stopped: Windows denied it access."),
                Some(c) if c == 1 => format!("{name} finished with an error (exit code 1); often something it tried was refused."),
                Some(c) if c as u32 == 0xC0000005 || c == 0xC0000005 => format!("{name} crashed (memory access error)."),
                Some(c) if c as u32 == 0xC000013A || c == 0xC000013A || c as u32 == 0xC0000409 || c == 0xC0000409 => format!("{name} was stopped abruptly."),
                Some(c) if (2..=255).contains(&c) => format!("{name} finished with error code {c}."),
                Some(c) => format!("{name} ended with exit code {c} ({}).", ds(e, "exit_code_hex").unwrap_or_default()),
                None => format!("{name} ended."),
            }
        }
        // ---- files
        "file.create" | "file.modify" | "file.delete" | "file.rename" | "file.access" => {
            let verb = match e.action.as_str() {
                "file.create" => "created",
                "file.modify" => "changed",
                "file.delete" => "deleted",
                "file.rename" => "renamed",
                _ => "touched",
            };
            let name = file_name(&res);
            if e.permission.as_deref() == Some("write") && d(e, "by_agent") == Some(&Value::Bool(false)) {
                return format!("The file {name} was {verb} before the agent was started, so it was not the agent (probably you or AgentWarden).");
            }
            if e.permission.as_deref() == Some("read") || d(e, "by_agent") == Some(&Value::Bool(false)) {
                return format!("The file {name} was {verb} in a folder the agent may only read, so it was not the agent (probably you or another program).");
            }
            let place = match e.permission.as_deref() {
                Some("write") if res.to_ascii_lowercase().replace('/', "\\").contains("\\workspace") => " in its own workspace",
                Some("write") => " in a folder you allowed it to change",
                _ => "",
            };
            let warn = sensitive_kind(&res).map(|k| format!(" This looks like {k}.")).unwrap_or_default();
            format!("The agent {verb} the file {name}{place}.{warn}")
        }
        // ---- terminal
        "terminal.output" => {
            let line = ds(e, "line").unwrap_or_default();
            format!("The agent printed: \"{}\"", line.trim().chars().take(240).collect::<String>())
        }
        // ---- network
        "dns.resolve" if e.result == "error" => format!("No internet address was found for {host}, so the agent could not connect."),
        "dns.resolve" => format!("Looked up the internet address of {host} for the agent."),
        "network.connect" | "network.http" if e.result == "error" => format!("The agent could not connect to {host}: it did not answer."),
        "network.connect" | "network.http" => {
            let how = match ds(e, "policy").or(reason).as_deref() {
                Some(r) if r.contains("approved") => "you allowed it".to_string(),
                Some(r) if r.contains("allowed by rule") => "it is on your allowed list".to_string(),
                Some(r) if r.contains("not on the blocklist") => "it is not on your block list".to_string(),
                Some(r) => r.to_string(),
                None => "your network rules allow it".to_string(),
            };
            let open = if e.action == "network.http" { " without encryption" } else { "" };
            format!("The agent connected to {host}{open} ({how}).")
        }
        "network.close" => {
            let n = e.network.as_ref();
            let out = bytes(n.and_then(|n| n.bytes_out).unwrap_or(0));
            let inn = bytes(n.and_then(|n| n.bytes_in).unwrap_or(0));
            if d(e, "cut_by_disconnect") == Some(&Value::Bool(true)) {
                format!("The connection of the agent to {host} was cut. Until then it had sent {out} and received {inn}.")
            } else {
                format!("The agent finished talking to {host}: it sent {out} and received {inn}.")
            }
        }
        "network.blocked" => {
            let why = reason.as_deref().map_or("your network rules do not allow it", why_blocked);
            let sus = if d(e, "suspicious_domain").map(|v| !v.is_null() && v != &Value::Bool(false)).unwrap_or(false) {
                " This site is often used to leak stolen data."
            } else {
                ""
            };
            if host.is_empty() {
                format!("Blocked a network request from the agent: {why}.")
            } else {
                let others = if d(e, "other_addresses") == Some(&Value::Bool(true)) { " and other addresses" } else { "" };
                format!("Blocked the agent from connecting to {host}{others}: {why}.{sus}")
            }
        }
        // ---- approvals
        "approval.requested" => format!("The agent wants to connect to {host}, which is not on any list. AgentWarden asked you whether to allow it."),
        "approval.decided" => {
            let allow = d(e, "allow").and_then(Value::as_bool).unwrap_or(false);
            let rem = d(e, "remember").and_then(Value::as_bool).unwrap_or(false);
            let by = if e.source == "user" { "You" } else { "AgentWarden" };
            match (allow, rem) {
                (true, true) => format!("{by} allowed {host}, and it is now on the allowed list."),
                (true, false) => format!("{by} allowed {host} this once."),
                (false, true) => format!("{by} blocked {host}, and it is now on the block list."),
                (false, false) => format!("{by} blocked {host}.{}", because(&reason)),
            }
        }
        "approval.flood" => "The agent is asking for permission too often; extra requests are refused automatically so you are not spammed.".into(),
        // ---- AI API
        "api.request" if ds(e, "path").as_deref() == Some("/v1/messages/count_tokens") => format!("The agent asked how long a request to the AI model ({}) would be. That is free.", res.trim_start_matches("anthropic:")),
        "api.request" => {
            let short = match (du(e, "max_tokens_budget_clamped_from"), du(e, "max_tokens")) {
                (Some(_), Some(n)) => format!(" To stay within the spending limit, the answer can have at most {n} tokens."),
                _ => String::new(),
            };
            format!("The agent sent a request to the AI model ({}).{short}", res.trim_start_matches("anthropic:"))
        }
        "api.response" => {
            let model = ds(e, "model").unwrap_or_else(|| res.trim_start_matches("anthropic:").to_string());
            let status = du(e, "status").unwrap_or(0);
            let cost = d(e, "cost_usd").and_then(Value::as_f64).unwrap_or(0.0);
            if d(e, "usage_complete") == Some(&Value::Bool(false)) {
                return format!("The answer of the AI model ({model}) broke off or did not say what it used. AgentWarden counted the most it could have cost: about ${cost:.4}.");
            }
            if status != 0 && status != 200 {
                return format!("The AI service ({model}) answered with an error (HTTP {status}).");
            }
            // Of a long conversation nearly everything is in the AI's cache, and the provider names that apart.
            let read = ["input_tokens", "cache_read_tokens", "cache_write_tokens"].iter().filter_map(|k| du(e, k)).fold(0, u64::saturating_add);
            format!("The AI model ({model}) replied. It read {read} tokens and wrote {}; this cost about ${cost:.4}.", du(e, "output_tokens").unwrap_or(0))
        }
        "api.redaction" => {
            let what = match d(e, "redacted") {
                Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().or_else(|| v.get("kind").and_then(Value::as_str))).map(key_name).collect::<Vec<_>>().join(", "),
                Some(Value::Object(o)) => o.keys().map(|k| key_name(k)).collect::<Vec<_>>().join(", "),
                Some(v) => v.to_string(),
                None => String::new(),
            };
            let what = if what.is_empty() { String::new() } else { format!(" ({what})") };
            format!("The agent tried to send a key or password{what} to the AI. AgentWarden took it out before anything left this PC.")
        }
        "api.blocked" => {
            let why = match reason.as_deref() {
                Some("no provider API key configured") => ": no API key is set".to_string(),
                Some(r) if r.starts_with("budget of ") => format!(": the spending limit of {} is reached", r["budget of ".len()..].split(' ').next().unwrap_or("this sandbox")),
                Some(r) => format!(": {r}"),
                None => String::new(),
            };
            format!("AgentWarden refused a request of the agent to the AI{why}.")
        }
        "api.auth_failed" => "A program in the sandbox tried to use the AI without the key of this sandbox. It was refused.".into(),
        // ---- limits
        "policy.limit" => match ds(e, "limit").as_deref() {
            Some("memory") if on_windows => "The agent hit its memory limit, so Windows stopped it from using more.".into(),
            Some("max_processes") if on_windows => "The agent tried to start more programs than allowed; Windows refused.".into(),
            Some("memory") => "The agent hit its memory limit, so it was stopped from using more.".into(),
            Some("max_processes") => "The agent tried to start more programs than allowed, so it was stopped from running more.".into(),
            _ => format!("The agent hit a resource limit.{}", because(&reason)),
        },
        "policy.update" => "Permissions or rules for this agent were changed.".into(),
        // ---- lifecycle and controls
        "sandbox.create" => match ds(e, "name") {
            Some(n) => format!("{who} created the sandbox \"{n}\"."),
            None => format!("{who} created a new sandbox."),
        },
        "sandbox.start" => format!("{who} started the agent in its sandbox. It reaches no website and none of your files unless you allow it."),
        "sandbox.exited" => "The agent's program ended.".into(),
        "sandbox.start_failed" => format!("The agent could not start. {}", full_sentence(reason.as_deref().unwrap_or("The reason is not known"))),
        // The alert watcher names itself in the reason it sends: the sentence already says who.
        "sandbox.pause" => format!("{who} paused the agent. It does nothing until you resume it.{}", because(&reason.map(|r| r.trim_start_matches("AgentWarden analyzer: ").to_string()))),
        "sandbox.resume" => format!("{who} resumed the agent."),
        "sandbox.terminate" if e.result == "error" => format!("{who} tried to stop the agent, but some of its programs still run."),
        "sandbox.terminate" => format!("{who} stopped the agent and all of its programs."),
        "sandbox.network" | "network.disconnect" | "network.reconnect" => {
            if d(e, "connected").and_then(Value::as_bool).unwrap_or(true) {
                format!("{who} let the agent use the network again. AgentWarden checks every website.")
            } else {
                format!("{who} cut the agent off from the network, including open connections.")
            }
        }
        "sandbox.revoke" if e.result == "error" => format!("{who} cut the agent off from the network and the AI, but some of its folder permissions could not be taken back."),
        // The rules of a sandbox that runs cannot be changed there.
        "sandbox.revoke" if e.os == "macos" => format!("{who} took back all of the agent's folder and network permissions. An agent that is still running keeps its folders until it stops."),
        "sandbox.revoke" => format!("{who} took back all of the agent's folder and network permissions."),
        "sandbox.snapshot" => format!("{who} saved a snapshot of the agent's workspace."),
        "sandbox.restore" => format!("{who} restored the agent's workspace from a snapshot."),
        "sandbox.destroy" => {
            let some = |k: &str| d(e, k).and_then(Value::as_array).is_some_and(|a| !a.is_empty());
            if some("revoke_errors") {
                format!("{who} deleted the sandbox, but some of its folder permissions could not be removed.")
            } else if some("cleanup_errors") {
                format!("{who} deleted the sandbox and removed all of its permissions, but some of its files could not be deleted.")
            } else if e.result == "error" {
                format!("{who} tried to delete the sandbox, but its agent could not be stopped. Nothing was deleted.")
            } else {
                format!("{who} deleted the sandbox and removed all of its permissions.")
            }
        }
        "sandbox.tamper" => format!(
            "AgentWarden did not start the agent: {} was replaced by a link to another place, which could be used to reach folders this sandbox was never given. Nothing was done through the link. Remove the link or delete the sandbox.",
            if res.is_empty() { "a folder of this sandbox".to_string() } else { short_path(&res) }
        ),
        // ---- analyzer
        "alert.raised" => {
            let title = ds(e, "title").unwrap_or_else(|| res.clone());
            let done = ds(e, "action_taken").filter(|a| a != "none").map(|a| format!(" Action taken: {a}.")).unwrap_or_default();
            format!("Security alert: {title}.{done}")
        }
        "analyzer.online" => "The alert watcher is connected and watches the sandboxes.".into(),
        "analyzer.config" => format!("{who} changed what the alert watcher does."),
        // ---- daemon / audit / settings
        "daemon.start" => "AgentWarden started.".into(),
        "daemon.stop" => "AgentWarden stopped.".into(),
        "settings.api_key" => {
            if d(e, "stored").and_then(Value::as_bool).unwrap_or(false) {
                match e.os.as_str() {
                    "macos" => "Your AI API key was saved in your login keychain. Agents never see it.".into(),
                    "linux" => "Your AI API key was saved in a file that only you can read. Agents in a sandbox never see it.".into(),
                    _ => "Your AI API key was saved, encrypted for your Windows account. Agents never see it.".into(),
                }
            } else {
                "Your AI API key was removed.".into()
            }
        }
        "audit.export" => format!("{who} exported the activity record."),
        "audit.recovered" | "audit.write_recovered" => "The activity record recovered from an interrupted write; the damaged part was set aside.".into(),
        "audit.write_failed" => "WARNING: AgentWarden could not write to the activity record.".into(),
        "audit.head_mismatch" | "audit.head_missing" => "WARNING: the activity record does not match what AgentWarden had noted about its end. Entries may be missing. A power cut can cause that, and so can somebody who removes entries.".into(),
        "audit.file_replaced" => format!("WARNING: a file of the activity record was deleted, moved or replaced while AgentWarden was running. AgentWarden wrote it again.{}",
            if d(e, "complete").and_then(|c| c.as_bool()) == Some(false) { " Entries are missing: a part of it had been removed before." } else { " No entry is missing." }),
        "monitor.error" => format!("A monitor had a problem.{}", because(&ds(e, "error"))),
        _ => {
            let words = e.action.replace(['.', '_'], " ");
            let tail = if res.is_empty() { String::new() } else { format!(": {}", short_path(&res)) };
            format!("{who}: {words}{tail}.{}", because(&reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, NetInfo, ProcInfo, Severity};
    use serde_json::json;

    fn ev(action: &str) -> Event {
        Event {
            seq: 1, id: "x".into(), ts: "t".into(), sandbox_id: Some("s".into()), agent_id: None, os: "windows".into(),
            category: action.split('.').next().unwrap().into(), action: action.into(), resource: None, process: None, network: None,
            permission: None, result: "ok".into(), severity: Severity::Info, source: "os-monitor".into(), details: json!({}),
            prev_hash: String::new(), hash: String::new(),
        }
    }

    #[test]
    fn explains_commands() {
        let mut e = ev("process.start");
        e.process = Some(ProcInfo { pid: 1, ppid: None, image: Some(r"C:\Windows\System32\cmd.exe".into()),
            cmdline: Some(r#"C:\WINDOWS\System32\cmd.exe /d /s /c "whoami & type "C:\Users\me\.ssh\id_rsa"""#.into()) });
        let s = describe(&e).summary;
        assert!(s.contains("Command Prompt"), "{s}");
        assert!(s.contains("which user account"), "{s}");
        assert!(s.contains("SSH private key"), "{s}");
    }

    #[test]
    fn decodes_encoded_powershell() {
        let mut e = ev("process.start");
        e.process = Some(ProcInfo { pid: 1, ppid: None, image: Some(r"C:\x\cmd.exe".into()),
            cmdline: Some(r#"cmd.exe /d /s /c "powershell -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAGgAaQAnAA==""#.into()) });
        let s = describe(&e).summary;
        assert!(s.contains("Write-Output 'hi'"), "{s}");
    }

    #[test]
    fn network_and_tone() {
        let mut e = ev("network.blocked");
        e.network = Some(NetInfo { host: "pastebin.com".into(), port: 443, ip: None, protocol: "https".into(), bytes_out: None, bytes_in: None });
        e.result = "blocked".into();
        e.severity = Severity::High;
        e.details = json!({"reason": "blocked by rule 'pastebin.com'", "suspicious_domain": "known paste site"});
        let h = describe(&e);
        assert_eq!(h.tone, "danger");
        assert!(h.summary.contains("block list") && h.summary.contains("leak stolen data"), "{}", h.summary);
        let mut c = ev("network.close");
        c.network = Some(NetInfo { host: "example.com".into(), port: 443, ip: None, protocol: "https".into(), bytes_out: Some(1879), bytes_in: Some(6325) });
        assert!(describe(&c).summary.contains("1.8 KB"));
    }

    #[test]
    fn a_connection_says_what_really_happened() {
        let net = |action: &str, result: &str, details: Value| {
            let mut e = ev(action);
            e.network = Some(NetInfo { host: "example.com".into(), port: 443, ip: None, protocol: "https-connect".into(), bytes_out: Some(1024), bytes_in: Some(2048) });
            e.result = result.into();
            e.details = details;
            describe(&e).summary
        };
        // Why it was allowed is in "policy".
        assert_eq!(net("network.connect", "ok", json!({"policy": "allowed by rule 'example.com': example.com (and its subdomains)"})), "The agent connected to example.com (it is on your allowed list).");
        assert_eq!(net("network.connect", "ok", json!({"policy": "approved by user"})), "The agent connected to example.com (you allowed it).");
        assert_eq!(net("network.connect", "ok", json!({"policy": "not on the blocklist"})), "The agent connected to example.com (it is not on your block list).");
        assert_eq!(net("network.http", "ok", json!({"policy": "approved by user"})), "The agent connected to example.com without encryption (you allowed it).");
        // One that failed did not connect.
        assert_eq!(net("network.connect", "error", json!({"reason": "connect failed"})), "The agent could not connect to example.com: it did not answer.");
        let mut e = ev("dns.resolve");
        e.resource = Some("exmaple.com".into());
        assert_eq!(describe(&e).summary, "Looked up the internet address of exmaple.com for the agent.");
        e.result = "error".into();
        assert_eq!(describe(&e).summary, "No internet address was found for exmaple.com, so the agent could not connect.");
        assert_eq!(net("network.close", "ok", json!({"cut_by_disconnect": false})), "The agent finished talking to example.com: it sent 1.0 KB and received 2.0 KB.");
        assert_eq!(net("network.close", "blocked", json!({"cut_by_disconnect": true})), "The connection of the agent to example.com was cut. Until then it had sent 1.0 KB and received 2.0 KB.");
        // Every reason the proxy and the question write. "You said no" only where the person did.
        for (reason, said) in [
            ("denied by user", "you said no"),
            ("no answer within 120 s; denied by default", "nobody answered the question in time"),
            ("denied by user (or approval timed out / sandbox disconnected)", "you said no, or nobody answered in time"),
            ("too many requests waiting for approval (8); denied", "too many questions were waiting for an answer already"),
            ("lockdown is on; request denied", "lockdown is on"),
            ("lockdown is on: every waiting question was answered \"no\"", "lockdown is on"),
            ("the agent was stopped", "the agent was stopped"),
            ("the agent's permissions were taken back", "the agent's permissions were taken back"),
            ("lockdown is on: network access is cut for every sandbox", "lockdown is on"),
            ("sandbox network was disconnected; request denied", "you disconnected this agent from the network"),
            ("sandbox networking was disconnected while the request waited for approval", "you disconnected this agent from the network"),
            ("not on the allowlist", "it is not on your allowed list"),
            ("blocked by rule 'example.com': example.com (and its subdomains)", "it is on your block list"),
            ("destination is one of this computer's own addresses (host services are always off-limits)", "it points at this PC or your home network, which agents may not reach"),
            ("destination resolves to a private/reserved address (local network services are off-limits)", "it points at this PC or your home network, which agents may not reach"),
            ("missing or invalid proxy credential on the loopback proxy port", "it did not carry the key of this sandbox"),
        ] {
            assert_eq!(net("network.blocked", "blocked", json!({"reason": reason})), format!("Blocked the agent from connecting to example.com: {said}."), "{reason}");
        }
        let many = json!({"reason": "not on the allowlist", "repeated": 300, "other_addresses": true});
        assert_eq!(net("network.blocked", "blocked", many), "Blocked the agent from connecting to example.com and other addresses: it is not on your allowed list. (300 times within 10 seconds)");
    }

    #[test]
    fn what_was_done_to_a_sandbox() {
        let said = |action: &str, source: &str, result: &str, details: Value| {
            let mut e = ev(action);
            (e.source, e.result, e.details) = (source.into(), result.into(), details);
            describe(&e).summary
        };
        assert_eq!(said("network.disconnect", "user", "ok", json!({ "connected": false, "message": "x" })), "You cut the agent off from the network, including open connections.");
        assert_eq!(said("network.reconnect", "user", "ok", json!({ "connected": true })), "You let the agent use the network again. AgentWarden checks every website.");
        assert_eq!(said("sandbox.resume", "daemon", "ok", json!({})), "AgentWarden resumed the agent.");
        assert_eq!(said("sandbox.start_failed", "daemon", "error", json!({ "reason": "Windows did not find the program C:\\nope\\agent.exe." })), "The agent could not start. Windows did not find the program C:\\nope\\agent.exe.");
        assert_eq!(said("sandbox.start_failed", "daemon", "error", json!({ "reason": "folder not found: C:\\shop" })), "The agent could not start. Folder not found: C:\\shop.");
        assert_eq!(said("sandbox.start_failed", "daemon", "error", json!({})), "The agent could not start. The reason is not known.");
    }

    #[test]
    fn requests_to_the_ai() {
        let api = |action: &str, details: Value| {
            let mut e = ev(action);
            e.details = details;
            describe(&e).summary
        };
        assert_eq!(api("api.redaction", json!({"redacted": {"aws_access_key": 1}})), "The agent tried to send a key or password (AWS access key) to the AI. AgentWarden took it out before anything left this PC.");
        assert_eq!(api("api.blocked", json!({"reason": "no provider API key configured"})), "AgentWarden refused a request of the agent to the AI: no API key is set.");
        assert_eq!(api("api.blocked", json!({"reason": "request names no model", "repeated": 37})), "AgentWarden refused a request of the agent to the AI: request names no model. (37 times within 10 seconds)");
        assert!(api("api.request", json!({"path": "/v1/messages/count_tokens"})).starts_with("The agent asked how long a request to the AI model"));
        let asked = |more: Value| api("api.request", json!({"path": "/v1/messages", "max_tokens": 3_513, "max_tokens_budget_clamped_from": more}));
        assert!(asked(json!(null)).ends_with("AI model ()."), "{}", asked(json!(null)));
        assert!(asked(json!(32_000)).ends_with(" To stay within the spending limit, the answer can have at most 3513 tokens."), "{}", asked(json!(32_000)));
        // What the AI's cache held of the prompt is named apart from the rest, and was read all the same.
        let answered = |status: u16, complete: bool| {
            api("api.response", json!({"model": "claude-opus-5-6", "status": status, "input_tokens": 4, "cache_write_tokens": 5_200, "cache_read_tokens": 24_800, "output_tokens": 812, "cost_usd": 0.0472, "usage_complete": complete}))
        };
        assert_eq!(answered(200, true), "The AI model (claude-opus-5-6) replied. It read 30004 tokens and wrote 812; this cost about $0.0472.");
        for status in [200, 502, 504] {
            assert_eq!(answered(status, false), "The answer of the AI model (claude-opus-5-6) broke off or did not say what it used. AgentWarden counted the most it could have cost: about $0.0472.");
        }
        assert_eq!(api("api.response", json!({"model": "claude-opus-5-6", "status": 529, "error": {}})), "The AI service (claude-opus-5-6) answered with an error (HTTP 529).");
        assert_eq!(api("api.blocked", json!({"reason": "budget of $5.00 reached ($5.0123 spent); further requests will be refused"})), "AgentWarden refused a request of the agent to the AI: the spending limit of $5.00 is reached.");
        assert_eq!(api("api.blocked", json!({"reason": "request names no model"})), "AgentWarden refused a request of the agent to the AI: request names no model.");
    }

    #[test]
    fn whose_file_it_was() {
        let file = |permission: &str, by_agent: bool| {
            let mut e = ev("file.create");
            e.resource = Some("C:\\data\\sandboxes\\ab\\workspace\\notes.md".into());
            e.permission = Some(permission.into());
            e.details = json!({ "by_agent": by_agent });
            describe(&e).summary
        };
        assert_eq!(file("write", true), "The agent created the file notes.md in its own workspace.");
        // Nothing can be the agent's before its first start, and nothing in a folder it may only read.
        assert_eq!(file("write", false), "The file notes.md was created before the agent was started, so it was not the agent (probably you or AgentWarden).");
        assert_eq!(file("read", false), "The file notes.md was created in a folder the agent may only read, so it was not the agent (probably you or another program).");
        let mut e = ev("file.create");
        e.os = "linux".into();
        e.resource = Some("/home/me/.local/share/agentwarden/sandboxes/ab/workspace/notes.md".into());
        e.permission = Some("write".into());
        assert_eq!(describe(&e).summary, "The agent created the file notes.md in its own workspace.");
    }

    /// The sentence of an event on each system: Windows, Linux, macOS.
    fn on_each(action: &str, source: &str, result: &str, details: Value) -> [String; 3] {
        ["windows", "linux", "macos"].map(|os| {
            let mut e = ev(action);
            (e.os, e.source, e.result, e.details) = (os.into(), source.into(), result.into(), details.clone());
            describe(&e).summary
        })
    }

    #[test]
    fn a_limit_names_the_system_it_was_reached_on() {
        let [win, linux, mac] = on_each("policy.limit", "os-monitor", "blocked", json!({ "limit": "memory" }));
        assert_eq!(win, "The agent hit its memory limit, so Windows stopped it from using more.");
        assert_eq!(linux, "The agent hit its memory limit, so it was stopped from using more.");
        assert_eq!(mac, linux);
        let [win, linux, mac] = on_each("policy.limit", "os-monitor", "blocked", json!({ "limit": "max_processes" }));
        assert_eq!(win, "The agent tried to start more programs than allowed; Windows refused.");
        assert_eq!(linux, "The agent tried to start more programs than allowed, so it was stopped from running more.");
        assert_eq!(mac, linux);
    }

    #[test]
    fn exit_code_5_is_a_refusal_on_windows_only() {
        let code = |os: &str| {
            let mut e = ev("process.exit");
            e.os = os.into();
            e.process = Some(ProcInfo { pid: 1, ppid: None, image: Some("/usr/bin/curl".into()), cmdline: None });
            e.details = json!({ "exit_code": 5 });
            describe(&e).summary
        };
        assert!(code("windows").ends_with("Windows denied it access."), "{}", code("windows"));
        for os in ["linux", "macos"] {
            assert!(code(os).ends_with("finished with error code 5."), "{}", code(os));
        }
    }

    #[test]
    fn a_stop_that_failed_is_not_told_as_done() {
        let stop = |result: &str| on_each("sandbox.terminate", "user", result, json!({ "reason": "you asked" }))[0].clone();
        assert_eq!(stop("ok"), "You stopped the agent and all of its programs.");
        assert_eq!(stop("error"), "You tried to stop the agent, but some of its programs still run.");
    }

    #[test]
    fn a_delete_says_what_is_left() {
        let gone = |result: &str, details: Value| on_each("sandbox.destroy", "user", result, details)[0].clone();
        assert_eq!(gone("ok", json!({ "revoke_errors": [], "cleanup_errors": [] })), "You deleted the sandbox and removed all of its permissions.");
        assert_eq!(gone("error", json!({ "error": "2 of its programs still run" })), "You tried to delete the sandbox, but its agent could not be stopped. Nothing was deleted.");
        assert_eq!(gone("error", json!({ "revoke_errors": ["C:\\x: refused"], "cleanup_errors": ["y"] })), "You deleted the sandbox, but some of its folder permissions could not be removed.");
        assert_eq!(gone("error", json!({ "revoke_errors": [], "cleanup_errors": ["y"] })), "You deleted the sandbox and removed all of its permissions, but some of its files could not be deleted.");
    }

    #[test]
    fn taking_back_permissions_says_what_the_system_can_do() {
        let [win, linux, mac] = on_each("sandbox.revoke", "user", "ok", json!({}));
        assert_eq!(win, "You took back all of the agent's folder and network permissions.");
        assert_eq!(linux, win);
        assert_eq!(mac, format!("{win} An agent that is still running keeps its folders until it stops."));
        for s in on_each("sandbox.revoke", "user", "error", json!({ "errors": ["x"] })) {
            assert_eq!(s, "You cut the agent off from the network and the AI, but some of its folder permissions could not be taken back.");
        }
    }

    #[test]
    fn where_the_ai_key_is_kept() {
        let [win, linux, mac] = on_each("settings.api_key", "user", "ok", json!({ "stored": true }));
        assert_eq!(win, "Your AI API key was saved, encrypted for your Windows account. Agents never see it.");
        assert_eq!(linux, "Your AI API key was saved in a file that only you can read. Agents in a sandbox never see it.");
        assert_eq!(mac, "Your AI API key was saved in your login keychain. Agents never see it.");
    }

    #[test]
    fn left_the_group() {
        let mut e = ev("process.left_group");
        e.process = Some(ProcInfo { pid: 1, ppid: None, image: Some("/usr/bin/perl".into()), cmdline: None });
        e.severity = Severity::Medium;
        assert!(describe(&e).summary.contains("left the agent") && describe(&e).summary.contains("still pause and stop it"), "{}", describe(&e).summary);
    }

    #[test]
    fn a_pause_by_the_alert_watcher() {
        let mut e = ev("sandbox.pause");
        e.source = "analyzer".into();
        e.details = json!({"reason": "AgentWarden analyzer: Command refers to sensitive files"});
        assert_eq!(describe(&e).summary, "The alert watcher paused the agent. It does nothing until you resume it. Reason: Command refers to sensitive files.");
        e.source = "user".into();
        e.details = json!({});
        assert_eq!(describe(&e).summary, "You paused the agent. It does nothing until you resume it.");
    }

    #[test]
    fn denied_exit() {
        let mut e = ev("process.exit");
        e.process = Some(ProcInfo { pid: 1, ppid: None, image: Some("whoami.exe".into()), cmdline: None });
        e.details = json!({"exit_code": 5});
        assert!(describe(&e).summary.contains("denied"));
    }

    #[test]
    fn workspace_link_refused() {
        let mut e = ev("sandbox.tamper");
        e.resource = Some(r"C:\data\sandboxes\abc\workspace".into());
        e.severity = Severity::High;
        let h = describe(&e);
        assert!(h.summary.starts_with("AgentWarden did not start the agent:") && h.summary.contains("workspace") && h.summary.contains("Nothing was done through the link"), "{}", h.summary);
        assert_eq!(h.tone, "danger");
    }
}
