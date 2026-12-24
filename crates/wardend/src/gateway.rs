//! AI API gateway (separate from the network proxy, with its own log and policy).
//! The sandbox only holds a per-sandbox gateway token; the gateway swaps it for
//! the real provider key, enforces model / token / budget policy, redacts secrets
//! from prompts, forwards to the provider and meters tokens and cost.
//!
//! Only an exact set of (method, path) pairs is forwarded. Request features that
//! make the provider contact other hosts or stored data for the sandbox (server
//! tools, MCP connector, containers, URL/file sources, stored conversations) are refused,
//! because that traffic would bypass the network proxy. Names of beta features that
//! are not on our list are left out of the request. Every billable request
//! reserves its worst-case cost against the budget before it is forwarded and is
//! settled afterwards, even if the client disconnects mid-response.
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use regex::Regex;
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::policy::GatewayPolicy;
use warden_core::pricing::{self, Tokens};
use warden_core::secretscan;

use crate::state::{AppRef, Sandbox};

type Body = BoxBody<Bytes, std::io::Error>;

fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|n: Infallible| match n {}).boxed()
}

/// A refusal by the gateway itself. These are policy decisions that a retry would
/// not change, so `x-should-retry: false` tells SDK clients (Claude Code honours it)
/// to stop instead of retrying a 429/503 for minutes. See [`err_transient`].
fn err(status: StatusCode, kind: &str, msg: &str) -> Response<Body> {
    err_with_retry(status, kind, msg, false)
}

/// A refusal that may go away by itself (budget held by requests in flight,
/// provider unreachable): clients may retry.
fn err_transient(status: StatusCode, kind: &str, msg: &str) -> Response<Body> {
    err_with_retry(status, kind, msg, true)
}

fn err_with_retry(status: StatusCode, kind: &str, msg: &str, retry: bool) -> Response<Body> {
    let body = json!({ "type": "error", "error": { "type": kind, "message": format!("AgentWarden gateway: {msg}") } });
    Response::builder().status(status).header("content-type", "application/json").header("x-agentwarden", "blocked")
        .header("x-should-retry", if retry { "true" } else { "false" }).body(full(body.to_string())).unwrap()
}

fn secret_patterns() -> &'static [(&'static str, Regex)] {
    static P: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    P.get_or_init(|| {
        // A word has to begin with the key, or every "task-..." would be one. An escaped sign, an
        // underscore or a color of the terminal may end right before it.
        const START: &str = r"(?P<before>\b|_|\\(?:[nrt]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})|%[0-9A-Fa-f]{2}|(?:\x1b|\\u001[bB])\[[0-9;]*[A-Za-z])";
        [
            ("private_key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
            ("anthropic_key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
            ("openai_key", r"{START}sk-(?:proj-)?[A-Za-z0-9_\-]{32,}"),
            ("aws_access_key", r"{START}(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("github_token", r"{START}(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
            ("slack_token", r"{START}xox[abprs]-[A-Za-z0-9\-]{10,}\b"),
            ("google_api_key", r"{START}AIza[0-9A-Za-z_\-]{35}\b"),
            ("jwt", r"{START}eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
            // where one may begin: `without_secrets` looks at the whole value
            ("connection_string_password", r"(?i)(?P<name>password|pwd)=[^;\s]{4}"),
        ]
        .into_iter()
        // Only plain letters make a word here: in Chinese or Japanese no space stands between the
        // text and a key.
        .map(|(n, r)| (n, Regex::new(&r.replace("{START}", START).replace(r"\b", r"(?-u:\b)")).unwrap()))
        .collect()
    })
}

/// Whether what stands after `password=` or `pwd=` is not one: nothing, a word for "nothing", a
/// placeholder, or the place that the real one is read from. Programs are full of such lines, and
/// an AI that sees them changed takes them for broken. What could be both is taken for a password,
/// so each of these forms has to be recognized as code up to its end: `BlueSecret)` is a password.
fn is_no_password(name: &str, value: &str) -> bool {
    static R: OnceLock<[Regex; 2]> = OnceLock::new();
    let [no_password, folder] = R.get_or_init(|| {
        // The words in capitals stand for the parts below. They hold each other, hence the order.
        let mut no_password = r#"(?x-u)^=?(?:
              (?:""|''|``)(?:[,)\]}:&|>.\\+/]|$)  |  [,&](?:id|[A-Za-z][a-z]{2,}[\w.\-]*)=
            | (?:await|async|function|lambda:?)$  |  `(?:cat|pass|op)$  |  [fF]["']\{
            | ["'`]\+(?:CALL|[A-Za-z_][\w.]*(?:[,);+\]}]?$|\+["'`]))
            | >(?: [{(]{1,2}$ | !?(?:VAR|PATH)(?:[).,\[]|$) | CALL )  |  (?:[a-z]+|\((?:\w+(?:,\w+)*)?\))=>(?:$|[{(\[!\w$"'`])
            | \(?(?:\?:)?(?: \[\^(?u:[^\]]){1,12}\][+*{] | \\[SwW][+*{] | \.[+*]\??(?:[()"'`/&|\\]|$) )
            | \\?(?:[bBrRuU]?["'`])?(?:
                  (?: (?i:none|null|nil|undefined|true|false|password|passwd|pwd|secret|yes|off|example|change[_\-]?me)
                    | \[?(?i:your[_\-]?(?:db[_\-]?)?password(?:[_\-]here)?)
                    | (?:hashed|new|old|raw|plain|current|encrypted|confirm|user|db|stored|input)(?:_(?:password|passwd|pwd|pass|pw)|Password|Passwd|Pwd|Pass)
                    | (?:\*{3,}|[xX]{4,})/? | \.{3} | %[sdvrq@] )END
                | (?:[01]|no|on|\?|\$\d)(?:[,&](?:[a-z]{1,2}|[A-Z_]{3,}|_?[A-Za-z][a-z]{2,}[\w.\-]*)=|["'`,)\]}]{1,4}$)  |  \{\d?\}(?:["'`},)&\\]|$)
                | \$\{[A-Za-z_\d!][\w.]*(?:[}:.(\[?\-]|$)  |  \$\{\{  |  \$\((?:[A-Za-z_./][\w./\-]*(?:$|[)|])|\$|["'`][\#.\w\[])
                | \$(?: env: | (?:VAR|(?i:password|passwd|pwd|secret)|[A-Z][A-Z0-9]*_[A-Z0-9_]*)END | \w+(?:->|\[["'`$][\w$]) | PATH(?:END|:) )
                | %(?: (?:[A-Z][A-Z0-9_]*|[a-z][a-z0-9_]*|VAR)%END | \(\w+\)s )
                | \{\{\-?(?:$|[\w.]+(?:\}\}|[(|:]|$))  |  \#\{[A-Za-z_@][\w.@]*(?:[}(\[?:]|$)
                | \{!{0,2}(?:VAR|PATH|true|false|value|(?:is|has|show|hide)[A-Z]\w*)(?:![rsa])?(?::[\w.<>]*)?\}  |  \{PATH$  |  \{\([\w,]*\)=>
                | <[A-Za-z_.\-]+>END  |  <[a-z]+$  |  \[(?:REDACTED:|decoy\])  |  /run/secrets/[\w.\-]+END
                | (?:os|process|import\.meta|Deno|System|Environment|std|env|self|this|config|settings|args|options|secrets)(?:\.|::|->)[A-Za-z_]
                | (?:environ|ENV)\[  |  CALL
                | (?:NAME|[a-z]{1,2})\[(?: ["'`][\w\-.]*(?:["'`]\]|$) | :\w+\] | \$?\w+\](?:[)\]},.:\[]|$) )
                | PATH(?:END|:)  |  VAR(?:CLOSED|,[A-Za-z_]\w*=)  |  [a-z]+_[a-z0-9]+CLOSED  |  [:@]VAR END
              )
            )"#
        .to_string();
        for (part, is) in [
            // a call, as far as it goes: the value ends at the first space
            ("CALL", r#"(?: NAME\((?: $ | \)(?:["'`)\]},.:+]|$) | ["'`][\w\-./:@$]*(?:["'`]|$) | \{{1,2}(?:$|["'`\w][\w\-]*["'`]?(?:[,:}]|$)) | \[[\[{]?(?:$|["'`\w][\w\-]*["'`]?(?:[,:\]}]|$)) | \.{3}
                | [A-Za-z_$][\w.$]*(?:[(,=]|\)(?:["'`)\]},.:+]|$)) | (?:VAR|PATH)$ ) | [a-z]+(?:[A-Z][a-z]+|[_.][A-Za-z]+)+\(\d+\) )"#),
            // a path that ends in the name of a variable for a password: form.password.data
            ("PATH", r"(?: [A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*)*\??\.(?:VAR|value|Value|Password|Pwd|Secret)(?:\.data)? )"),
            // such a name, as programs write it: db_password, DB_PASSWORD, dbPassword
            ("VAR", r"(?: (?:[a-z][a-z0-9]*_)*(?:pass(?:word|wd|phrase)?|pwd?|secret|token|key)(?:_[a-z0-9]+)*\d?
                | (?:[A-Z][A-Z0-9]*_)*(?:[A-Z]*(?:PASSWORD|PASSWD|PASSPHRASE|PWD|SECRET)|(?:PG|DB)?(?:PASS|PW)|TOKEN|KEY)(?:_[A-Z0-9]+)*
                | [a-z]+(?:[A-Z][a-z]+)*(?:Pass(?:word|wd|phrase)?|Pwd|Secret|Token|Key) )"),
            // the name of a function: words, not just any letters
            ("NAME", r"(?: _{0,2}(?:[a-z]{3,}|[A-Z][a-z]{2,}|[A-Z]{2,6}|[a-z]{1,2}(?:[A-Z][a-z]+|_[A-Za-z]+|(?:\.|::)[A-Za-z]{2,}|\d{1,3}))
                (?:[A-Z][a-z]+|[A-Z]{2,4}|_[A-Za-z]+|(?:\.|::)_{0,2}[A-Za-z]{2,}|\d{1,3}(?:[a-z]{2,})?)*[A-Z]{0,3} )"),
            // how such a value ends where a comma or a bracket has to follow, and where not
            ("CLOSED", r#"(?:[)\]}]["'`)\]}]*(?:$|[,.:&<>|+\\]|->)|[,:]$)"#),
            ("END", r#"(?:["'`,)\]}&|>\\]|$)"#),
        ] {
            no_password = no_password.replace(part, is);
        }
        // the folder that a shell works in: PWD=/workspace/app
        let folder = r#"^["'`]?(?:[A-Za-z]:[\\/]|\\\\[A-Za-z]|~(?:/|$)|\.{1,2}/|(?:/[a-z_\-]+|(?:/[\w.\-@+]+){2,}/?)(?:["'`:,)]|$))"#;
        [Regex::new(&no_password).unwrap(), Regex::new(folder).unwrap()]
    });
    no_password.is_match(value) || (name.eq_ignore_ascii_case("pwd") && folder.is_match(value))
}

/// `text` with every secret replaced; each one is given to `removed` with its type. None if there
/// is nothing to replace. After the list above come the formats that the search for keys is sure
/// of, and in what goes `to_ai` also passwords in addresses (`DATABASE_URL`). Those stay elsewhere:
/// a command with one is ordinary, and the person is asked about it only if it can be shown in full.
fn without_secrets(text: &str, to_ai: bool, removed: &mut dyn FnMut(&'static str, &str)) -> Option<String> {
    // [decoy] AgentWarden's own decoy keys are not keys to replace: taken out first, not counted
    let mut now = crate::decoy::hide_decoys(text);
    for (kind, re) in secret_patterns() {
        let (mut out, mut done, mut from) = (String::new(), 0, 0);
        while let Some(c) = re.captures_at(&now, from) {
            let hit = c.get(0).unwrap();
            let start = c.name("before").map_or(hit.start(), |b| b.end());
            let mut end = hit.end();
            if let Some(name) = c.name("name") {
                let value = &now[name.end() + 1..];
                let word = |s: &str| s.find(|c: char| c == ';' || c.is_whitespace()).unwrap_or(s.len());
                // its beginning is enough to tell, however long the rest is
                let near = value.char_indices().nth(200).map_or(value, |(i, _)| &value[..i]);
                if is_no_password(name.as_str(), &near[..word(near)]) {
                    from = name.end() + 1; // a real one may follow without a space
                    continue;
                }
                end = name.end() + 1 + word(value);
            }
            // what surrounds a decoy (the first and last line of a key file) is nobody's key either
            if !now[start..end].contains("[decoy]") {
                removed(kind, &now[start..end]);
            }
            out.push_str(&now[done..start]);
            out.push_str(&format!("[REDACTED:{kind}]"));
            (done, from) = (end, end);
        }
        if done > 0 {
            out.push_str(&now[done..]);
            now = out;
        }
    }
    type Replace = fn(&str, &mut dyn FnMut(&secretscan::Found) -> Option<String>) -> Option<String>;
    let more: &[Replace] = if to_ai { &[secretscan::replace, secretscan::replace_in_addresses] } else { &[secretscan::replace] };
    for replace in more {
        let clean = replace(&now, &mut |f| {
            removed(f.kind.id, f.value(&now));
            Some(format!("[REDACTED:{}]", f.kind.id))
        });
        now = clean.unwrap_or(now);
    }
    (now != text).then_some(now)
}

/// Replaces secrets in every string of the JSON value and counts them per type. Returns
/// whether anything was changed (a decoy key is taken out, but not counted).
pub fn redact(v: &mut Value, found: &mut Found) -> bool {
    take_out(v, false, &mut |kind, _| *found.entry(kind).or_default() += 1)
}

fn take_out(v: &mut Value, to_ai: bool, removed: &mut dyn FnMut(&'static str, &str)) -> bool {
    match v {
        Value::String(s) => match without_secrets(s, to_ai, removed) {
            Some(clean) => {
                *s = clean;
                true
            }
            None => false,
        },
        Value::Array(a) => a.iter_mut().fold(false, |c, x| take_out(x, to_ai, removed) | c),
        Value::Object(m) => m.iter_mut().fold(false, |c, (_, x)| take_out(x, to_ai, removed) | c),
        _ => false,
    }
}

/// What was taken out of one request.
#[derive(Default)]
struct Removed {
    /// The type of each secret, and a hash that tells it from another one. The secret is not kept.
    secrets: Vec<(&'static str, u64)>,
    /// A secret that stands where a name belongs (see [`NAMES`]), so it is still there.
    in_name: Option<&'static str>,
}

impl Removed {
    fn add(&mut self, kind: &'static str, secret: &str) {
        self.secrets.push((kind, hash_key().hash_one(secret)));
    }
    fn count(&self) -> Found {
        let mut found = Found::new();
        self.secrets.iter().for_each(|(kind, _)| *found.entry(kind).or_default() += 1);
        found
    }
}

/// The key of all hashes here: random, new with every start, and never stored.
fn hash_key() -> &'static RandomState {
    static K: OnceLock<RandomState> = OnceLock::new();
    K.get_or_init(RandomState::new)
}

/// Fields that only say which tool or which call is meant. They are never changed: the same name
/// stands in other places too, and the provider refuses one with a bracket in it.
const NAMES: &[&str] = &["id", "name", "tool_use_id", "tool_name"];

/// Fields for what a tool takes. Everything in there is text, whatever it is called.
const TOOL_INPUT: &[&str] = &["input", "input_schema", "input_examples"];

/// As [`redact`], for a part of a request to the AI.
fn clean(v: &mut Value, removed: &mut Removed) -> bool {
    match v {
        Value::Array(a) => a.iter_mut().fold(false, |c, x| clean(x, removed) | c),
        Value::Object(m) => m.iter_mut().fold(false, |c, (k, x)| {
            let changed = match x {
                Value::String(s) if NAMES.contains(&k.as_str()) => {
                    let mut what = "decoy_key";
                    if without_secrets(s, true, &mut |kind, _| what = kind).is_some() {
                        removed.in_name = Some(what);
                    }
                    false
                }
                x if TOOL_INPUT.contains(&k.as_str()) => take_out(x, true, &mut |kind, s| removed.add(kind, s)),
                x => clean(x, removed),
            };
            changed | c
        }),
        text => take_out(text, true, &mut |kind, s| removed.add(kind, s)),
    }
}

/// The AI's own thinking, which the provider sealed when it wrote it.
fn is_sealed_thinking(block: &Value) -> bool {
    let has = |k: &str| block.get(k).and_then(Value::as_str).is_some_and(|s| !s.is_empty());
    match block.get("type").and_then(Value::as_str) {
        Some("thinking") => has("signature"),
        Some("redacted_thinking") => has("data"),
        _ => false,
    }
}

/// A summary of the conversation that the provider wrote and signed (`compaction`).
fn is_signed_summary(block: &Value) -> bool {
    block.get("type").and_then(Value::as_str) == Some("compaction") && block.get("signature").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
}

/// Takes secrets out of a conversation without breaking it. Returns how many blocks of the
/// AI's thinking had to be left out.
///
/// - Thinking and signed summaries go back exactly as the provider wrote them. It checks its
///   seal, and one changed letter makes it refuse the conversation from then on. Nothing new
///   leaves the computer that way: they were written from requests that had the secrets taken
///   out already.
/// - A thinking block is also tied to everything that stands before it. The next request, where
///   the same text is changed in the same way, is what later thinking is written from, so that
///   stays valid. Only thinking that follows a changed block *within the same answer* was written
///   next to the original text; the provider would refuse it, so it is left out.
fn redact_messages(messages: &mut Value, removed: &mut Removed) -> usize {
    let Some(list) = messages.as_array_mut() else {
        clean(messages, removed);
        return 0;
    };
    let mut left_out = 0;
    // whether something earlier in the AI's current turn was changed
    let mut changed = false;
    for m in list {
        let by_ai = m.get("role").and_then(Value::as_str) == Some("assistant");
        changed &= by_ai;
        let Some(blocks) = m.get_mut("content").and_then(Value::as_array_mut) else {
            changed |= clean(m, removed) && by_ai;
            continue;
        };
        blocks.retain_mut(|b| {
            if by_ai && is_sealed_thinking(b) {
                left_out += usize::from(changed);
                return !changed;
            }
            if !is_signed_summary(b) {
                changed |= clean(b, removed) && by_ai;
            }
            true
        });
    }
    left_out
}

/// How many secrets of each type were taken out.
type Found = std::collections::BTreeMap<&'static str, u32>;

/// The secrets that the record names already, each as a hash together with its sandbox and its
/// conversation. An AI program sends the whole conversation again with every request, and once
/// more when the provider was busy. Without this one key would be recorded (and count against the
/// sandbox's trust score) every time.
#[derive(Default)]
struct Recorded(HashSet<u64>);

impl Recorded {
    /// Secrets remembered at the same time. Forgetting them only means one more line.
    const MAX: usize = 100_000;

    /// Those of `secrets` that no request of this conversation had in it before. A conversation is
    /// told by its first message.
    fn news(&mut self, sandbox: &str, messages: Option<&Value>, secrets: &[(&'static str, u64)]) -> Found {
        fn text<H: Hasher>(v: &Value, h: &mut H) {
            match v {
                Value::String(s) => s.hash(h),
                Value::Array(a) => a.iter().for_each(|x| text(x, h)),
                // the mark for the provider's cache moves on with the conversation
                Value::Object(m) => m.iter().filter(|(k, _)| k.as_str() != "cache_control").for_each(|(_, x)| text(x, h)),
                _ => {}
            }
        }
        let mut h = hash_key().build_hasher();
        messages.and_then(Value::as_array).and_then(|a| a.first()).inspect(|m| text(m, &mut h));
        let conversation = h.finish();
        let mut news = Found::new();
        for (kind, secret) in secrets {
            if self.0.len() >= Self::MAX {
                self.0.clear();
            }
            if self.0.insert(hash_key().hash_one((sandbox, conversation, kind, secret))) {
                *news.entry(kind).or_default() += 1;
            }
        }
        news
    }
}

fn recorded() -> &'static Mutex<Recorded> {
    static R: OnceLock<Mutex<Recorded>> = OnceLock::new();
    R.get_or_init(Default::default)
}

// ---------------------------------------------------------------------------
// Request filtering
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Route {
    Messages,
    CountTokens,
    Models,
}

fn model_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Exact (method, raw path) allowlist. The raw path is compared byte for byte, so dot
/// segments, percent-encoding, backslashes and doubled slashes can never match.
fn route(method: &Method, path: &str) -> Option<Route> {
    match (method, path) {
        (&Method::POST, "/v1/messages") => Some(Route::Messages),
        (&Method::POST, "/v1/messages/count_tokens") => Some(Route::CountTokens),
        (&Method::GET, "/v1/models") => Some(Route::Models),
        (&Method::GET, p) => p.strip_prefix("/v1/models/").filter(|id| model_id_ok(id)).map(|_| Route::Models),
        _ => None,
    }
}

/// Builds the upstream URL from the validated path and refuses if URL parsing would
/// change the path (so what we checked is exactly what is sent).
fn upstream_url(upstream: &str, path: &str, query: Option<&str>) -> Option<reqwest::Url> {
    let mut u = reqwest::Url::parse(upstream).ok()?;
    let full = format!("{}{}", u.path().trim_end_matches('/'), path);
    u.set_path(&full);
    u.set_query(query);
    (u.path() == full).then_some(u)
}

/// anthropic-beta families that only change how the model works on what it is sent.
/// Betas for server-side egress or stored data (MCP client, code execution, files,
/// skills, web tools, batches, agents, message threads) are deliberately absent. A name
/// that is not here is left out of the request (see [`split_betas`]); what such a feature
/// needs in the body is refused by [`check_egress`] with or without its name.
const BETA_ALLOW: &[&str] = &[
    "prompt-caching-",
    "extended-cache-ttl-",
    "token-efficient-tools-",
    "fine-grained-tool-streaming-",
    "interleaved-thinking-",
    "output-128k-",
    "context-management-",
    "compact-",
    "server-side-fallback-",
    "task-budgets-",
    "effort-",
    "thinking-display-updates-",
    "thinking-binding-controls-",
    "mid-conversation-output-config-",
    "mid-conversation-system-clear-at-",
    "computer-use-",
    // Tools that are added in the middle of a conversation. `check_egress` looks at those
    // definitions too, so only tools that run in the sandbox can be added.
    "inline-tools-",
    // Faster answers at twice the price, which the budget counts (`speed: "fast"`).
    "fast-mode-",
    // Sent by Claude Code (checked against 2.1.337 and 2.1.355). Each only changes how the
    // model works on what it is sent, or what usage it reports.
    "claude-code-",
    "per-turn-control-",
    "mid-conversation-tool-changes-",
    "thinking-token-count-",
    // Tool search / tool-use examples. Its server-side parts (tool search and programmatic
    // tool calling tools) are still refused by `check_egress`, which allows client tools only.
    "advanced-tool-use-",
    "structured-outputs-",
    "token-counting-",
    "context-1m-",
];

/// Query strings the gateway forwards. Claude Code adds `?beta=true`; the models
/// list may page. Anything else is refused rather than passed on unchecked.
fn check_query(route: Route, query: Option<&str>) -> Result<(), String> {
    let Some(q) = query.filter(|q| !q.is_empty()) else { return Ok(()) };
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let ok = match k {
            "beta" => matches!(v, "true" | "false"),
            "limit" if route == Route::Models => !v.is_empty() && v.len() <= 4 && v.bytes().all(|b| b.is_ascii_digit()),
            "before_id" | "after_id" if route == Route::Models => model_id_ok(v),
            _ => false,
        };
        if !ok {
            return Err(format!("query parameter '{}' is not permitted by sandbox policy", k.chars().take(40).collect::<String>()));
        }
    }
    Ok(())
}

/// Plain name of a provider-side tool type, for refusal messages.
fn server_tool_name(ty: &str) -> &'static str {
    match ty {
        t if t.starts_with("web_search") => "the web search tool",
        t if t.starts_with("web_fetch") => "the web fetch tool",
        t if t.starts_with("code_execution") => "the code execution tool",
        t if t.starts_with("mcp") => "the remote MCP tool",
        t if t.starts_with("tool_search") => "the tool search tool",
        _ => "this tool",
    }
}

/// Sorts the names in the anthropic-beta header(s) into those that are sent on and those that
/// are left out because they are not on [`BETA_ALLOW`]. Without its name a feature is simply
/// off, so an AI tool that is newer than this list keeps working, and nothing the provider
/// adds later is switched on before somebody has looked at it.
fn split_betas(h: &str) -> (Vec<String>, Vec<String>) {
    let mut names: Vec<&str> = Vec::new();
    for b in h.split(',').map(str::trim).filter(|b| !b.is_empty()) {
        if !names.contains(&b) {
            names.push(b);
        }
    }
    names.into_iter().map(String::from).partition(|b| {
        BETA_ALLOW.iter().any(|p| b.strip_prefix(p).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|c| c.is_ascii_digit() || c == b'-')))
    })
}

/// Tool `type` prefixes for Anthropic-defined tools that the client (the sandboxed agent) executes itself.
const CLIENT_TOOL_PREFIXES: &[&str] = &["bash_", "text_editor_", "computer_", "memory_"];

/// Refuses a tool that would run on the provider's servers instead of in the sandbox.
fn check_tool(t: &Value) -> Result<(), String> {
    match t.get("type") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if s == "custom" || CLIENT_TOOL_PREFIXES.iter().any(|p| s.starts_with(p)) => Ok(()),
        Some(other) => {
            let name = server_tool_name(other.as_str().unwrap_or(""));
            Err(format!("server-side tool type {other} is not permitted: {name} runs on the AI provider's servers, outside the sandbox's network policy (tools that run inside the sandbox, such as fetching a page through the sandbox's network rules, still work)"))
        }
    }
}

/// Tools that a message adds to the conversation (`tool_addition` with a `tool_definition`)
/// follow the same rule as the ones in `tools`, wherever in a message they stand. What is added
/// is looked at whatever it calls itself, and in a form we do not know it is refused. Tool-use
/// inputs are skipped, as in [`remote_reference`].
fn check_added_tools(v: &Value) -> Result<(), String> {
    match v {
        Value::Object(m) => {
            let ty = m.get("type").and_then(Value::as_str);
            if ty == Some("tool_definition") {
                check_tool(m.get("definition").unwrap_or(&Value::Null))?;
            }
            if ty == Some("tool_addition") {
                let tool = m.get("tool").unwrap_or(&Value::Null);
                if !matches!(tool["type"].as_str(), Some("tool_definition" | "tool_reference")) {
                    return Err("a tool that a message adds must be a `tool_definition` or a `tool_reference`".into());
                }
                check_tool(&tool["definition"])?;
            }
            m.iter().filter(|(k, _)| !(ty == Some("tool_use") && k.as_str() == "input")).try_for_each(|(_, x)| check_added_tools(x))
        }
        Value::Array(a) => a.iter().try_for_each(check_added_tools),
        _ => Ok(()),
    }
}

/// Looks for content that the provider would fetch from elsewhere: URL sources, Files API
/// files and container uploads. Tool-use inputs are skipped (they are model output, not fetched).
fn remote_reference(v: &Value) -> Option<String> {
    match v {
        Value::Object(m) => {
            let ty = m.get("type").and_then(|t| t.as_str());
            if ty == Some("container_upload") {
                return Some("container_upload content blocks".into());
            }
            if let Some(src) = m.get("source").and_then(|s| s.as_object()) {
                match src.get("type").and_then(|t| t.as_str()) {
                    Some("url") => return Some("content with a URL source (the provider would fetch it)".into()),
                    Some("file") => return Some("content referencing a Files API file".into()),
                    _ => {}
                }
            }
            m.iter().filter(|(k, _)| !(ty == Some("tool_use") && k.as_str() == "input")).find_map(|(_, x)| remote_reference(x))
        }
        Value::Array(a) => a.iter().find_map(remote_reference),
        _ => None,
    }
}

/// Refuses request features that make the provider reach third-party hosts or stored
/// data for the sandbox, bypassing the network proxy.
fn check_egress(v: &Value) -> Result<(), String> {
    let Some(obj) = v.as_object() else { return Err("request body must be a JSON object".into()) };
    for k in ["mcp_servers", "container"] {
        if obj.get(k).is_some_and(|x| !x.is_null()) {
            return Err(format!("`{k}` is not permitted: it lets the provider reach other hosts or stored data on the sandbox's behalf"));
        }
    }
    if obj.get("thread").is_some_and(|x| !x.is_null()) {
        return Err("`thread` is not permitted: the AI provider would keep the conversation, so AgentWarden could neither see how long it is nor hold the spending limit".into());
    }
    if let Some(tools) = obj.get("tools").filter(|t| !t.is_null()) {
        let Some(arr) = tools.as_array() else { return Err("`tools` must be an array".into()) };
        arr.iter().try_for_each(check_tool)?;
    }
    obj.get("messages").map_or(Ok(()), check_added_tools)?;
    for k in ["messages", "system"] {
        if let Some(r) = obj.get(k).and_then(remote_reference) {
            return Err(format!("{r} is not permitted"));
        }
    }
    Ok(())
}

/// Whether the policy lets the sandbox use `model`: it must be in a non-empty allowlist.
/// For a billable request while a budget is set, a model we cannot price must also have been
/// named by the person: on that list, or as the sandbox's own model (`chosen`). It is then
/// billed at the highest known rate, so a model that is newer than our price table works and
/// still cannot be used for free. Without a budget an unpriced model is allowed and billed at
/// the highest known rate as well, never $0.
fn model_permitted(policy: &GatewayPolicy, chosen: &str, model: &str, billable: bool) -> Result<(), String> {
    if model.len() > 128 {
        return Err("the name of the model is longer than 128 characters".into());
    }
    let listed = policy.allowed_models.iter().any(|m| m == model);
    if !policy.allowed_models.is_empty() && !listed {
        return Err(format!("model '{model}' is not allowed (allowed: {})", policy.allowed_models.join(", ")));
    }
    if model.is_empty() {
        return Err("request names no model".into());
    }
    if billable && policy.budget_usd > 0.0 && pricing::price(model).is_none() && !listed && model != chosen {
        return Err(format!("AgentWarden does not know the price of the model '{model}', so it cannot hold the spending limit for it. Choose it as the sandbox's model or add it to the sandbox's allowed models: it is then counted at the highest price AgentWarden knows"));
    }
    Ok(())
}

/// Server-side fallbacks. Returns (explicit fallback models, uses the provider's default chain).
fn check_fallbacks(v: &Value, policy: &GatewayPolicy, chosen: &str) -> Result<(Vec<String>, bool), String> {
    match v.get("fallbacks") {
        None | Some(Value::Null) => Ok((vec![], false)),
        Some(Value::String(s)) if s == "default" => {
            if policy.allowed_models.is_empty() {
                Ok((vec![], true))
            } else {
                Err("fallbacks \"default\" is not permitted when allowed_models is set (it may route to a model outside the allowlist)".into())
            }
        }
        Some(Value::Array(a)) => {
            let mut out = vec![];
            for f in a {
                let Some(m) = f.get("model").and_then(|m| m.as_str()) else { return Err("fallbacks entries must name a model".into()) };
                model_permitted(policy, chosen, m, true).map_err(|e| format!("fallback model: {e}"))?;
                out.push(m.to_string());
            }
            Ok((out, false))
        }
        Some(_) => Err("unsupported fallbacks value".into()),
    }
}

/// After max_tokens was lowered (policy cap or budget), a manual thinking budget may no
/// longer fit below it, which the API rejects unless interleaved thinking is on. Lowers
/// `thinking.budget_tokens` to fit (API minimum 1024); returns the old value if changed.
fn fit_thinking(v: &mut Value, beta: Option<&str>) -> Option<u64> {
    if beta.is_some_and(|b| b.split(',').any(|x| x.starts_with("interleaved-thinking-"))) {
        return None;
    }
    let max = v.get("max_tokens").and_then(Value::as_u64)?;
    let th = v.get_mut("thinking").filter(|t| t.get("type").and_then(Value::as_str) == Some("enabled"))?;
    let budget = th.get("budget_tokens").and_then(Value::as_u64)?;
    if budget < max {
        return None;
    }
    if max > 1024 {
        th["budget_tokens"] = json!(max - 1);
    } else {
        // No valid thinking budget fits; answer without extended thinking.
        *th = json!({ "type": "disabled" });
    }
    Some(budget)
}

/// What one picture is counted as. The provider scales it down to at most 4,784 tokens.
const PICTURE_TOKENS: u64 = 6_000;

/// The formats of a picture that the provider takes.
const PICTURE_TYPES: &[&str] = &["image/jpeg", "image/png", "image/gif", "image/webp"];

/// What the provider's own tools (`bash_20250124`) add when a request names one: the model reads
/// a description that is not in the request. The longest one, for the use of a computer, has about
/// 4,590 tokens.
const OWN_TOOL_TOKENS: u64 = 6_000;

/// How long the encoded picture in an `image` block is; None if `block` is anything else.
fn picture_len(block: &Value) -> Option<u64> {
    let is = |v: &Value, k: &str, one_of: &[&str]| v.get(k).and_then(Value::as_str).is_some_and(|s| one_of.contains(&s));
    let source = block.get("source").filter(|s| is(block, "type", &["image"]) && is(s, "type", &["base64"]) && is(s, "media_type", PICTURE_TYPES))?;
    source.get("data").and_then(Value::as_str).map(|d| d.len() as u64)
}

/// Upper estimate of prompt tokens: one for two characters of the request as it is written. The
/// provider names 2.5 characters per token as the average of its current models, so an estimate
/// that should not fall short has to assume less than that.
///
/// A picture costs the same however long its data is. The data is left out only where the provider
/// surely sees a picture: in an `image` block directly in a message, in the result of a tool or in
/// a document. Anywhere else, for example in what a tool was called with, the same block may be
/// text, which the provider reads and bills. It then counts as both.
fn estimate_input_tokens(v: &Value) -> u64 {
    fn picture_chars(content: Option<&Value>) -> u64 {
        content.and_then(Value::as_array).into_iter().flatten().map(|b| match b.get("type").and_then(Value::as_str) {
            Some("tool_result") => picture_chars(b.get("content")),
            Some("document") => picture_chars(b.get("source").filter(|s| s["type"] == "content").and_then(|s| s.get("content"))),
            _ => picture_len(b).unwrap_or(0),
        }).sum()
    }
    let messages = v.get("messages").and_then(Value::as_array).into_iter().flatten();
    let picture_chars: u64 = messages.map(|m| picture_chars(m.get("content"))).sum();
    let written = v.to_string();
    let pictures = written.matches("\"type\":\"image\"").count() as u64;
    let own_tool = CLIENT_TOOL_PREFIXES.iter().any(|p| written.contains(&format!("\"type\":\"{p}")));
    (written.len() as u64 - picture_chars) / 2 + 1 + pictures * PICTURE_TOKENS + if own_tool { OWN_TOOL_TOKENS } else { 0 }
}

/// What in the request can have far more tokens than its length lets expect. A PDF: the provider
/// reads the text and a picture of every page, and a small file can have hundreds of pages. A
/// document with citations: the provider adds a number to every sentence. And a file of a type that
/// is new to us.
fn of_unknown_size(v: &Value) -> Option<&'static str> {
    match v {
        Value::Object(m) => {
            let is = |k: &str| m.get(k).and_then(Value::as_str);
            let source = m.get("source").and_then(|s| s.get("type")).and_then(Value::as_str);
            if is("media_type") == Some("application/pdf") {
                return Some("PDF");
            }
            let document = is("type") == Some("document") && !matches!(source, Some("text" | "content"));
            let file = is("type") == Some("base64") && !is("media_type").is_some_and(|t| PICTURE_TYPES.contains(&t));
            let cited = m.get("citations").is_some_and(|c| c["enabled"] == true);
            // what a tool was called with is text for the AI, whatever it looks like
            let inside = m.iter().filter(|(k, _)| !TOOL_INPUT.contains(&k.as_str()));
            inside.map(|(_, x)| x).find_map(of_unknown_size).or((document || file || cited).then_some("document"))
        }
        Value::Array(a) => a.iter().find_map(of_unknown_size),
        _ => None,
    }
}

/// What the provider's count of tokens takes of a request.
const COUNTED_FIELDS: &[&str] = &["model", "messages", "system", "tools", "tool_choice", "thinking", "output_config", "output_format", "context_management", "compaction", "cache_control", "speed"];

/// Asks the provider how many tokens the prompt of `v` has, which costs nothing. `v` is what is
/// about to be sent, so nothing leaves the computer that would not leave it anyway. None if there
/// is no answer in time, or not the one we need. Where the request asks for old parts to be
/// cleared, the provider also names the size before that: a summary may still read them.
async fn count_tokens(ask: reqwest::RequestBuilder, v: &Value) -> Option<u64> {
    let fields: std::collections::BTreeMap<&str, &Value> = COUNTED_FIELDS.iter().filter_map(|k| Some((*k, v.get(k)?))).collect();
    let body = serde_json::to_vec(&fields).ok()?;
    // Ten seconds, and what a slow line needs to send a large file (4 Mbit/s).
    let wait = Duration::from_secs(10 + body.len() as u64 / 500_000);
    let r = ask.timeout(wait).body(body).send().await.ok()?;
    let said: Value = serde_json::from_slice(&r.error_for_status().ok()?.bytes().await.ok()?).ok()?;
    let number = |p: &str| said.pointer(p).and_then(Value::as_u64);
    number("/input_tokens").max(number("/context_management/original_input_tokens"))
}

// ---------------------------------------------------------------------------
// Budget reservations (in flight, not persisted)
// ---------------------------------------------------------------------------

fn reservations() -> &'static Mutex<HashMap<String, f64>> {
    static R: OnceLock<Mutex<HashMap<String, f64>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// Atomically computes what is still available (budget - spent - in flight), lets `plan`
/// choose a cost estimate that fits it, and holds that estimate. Returns the held amount,
/// or (spent, held) on refusal.
fn reserve(sb: &Sandbox, budget: f64, plan: impl FnOnce(f64) -> Option<f64>) -> Result<f64, (f64, f64)> {
    let mut r = reservations().lock().unwrap();
    // Spent is read while the reservation lock is held, so check-and-hold is atomic.
    let spent = sb.meta.read().unwrap().usage.cost_usd;
    hold(&mut r, &sb.id, spent, budget, plan)
}

fn hold(r: &mut HashMap<String, f64>, id: &str, spent: f64, budget: f64, plan: impl FnOnce(f64) -> Option<f64>) -> Result<f64, (f64, f64)> {
    let held = r.get(id).copied().unwrap_or(0.0);
    let available = budget - spent - held;
    match plan(available) {
        Some(est) if est <= available => {
            r.insert(id.to_string(), held + est);
            Ok(est)
        }
        _ => Err((spent, held)),
    }
}

/// One way a /v1/messages request may run: on the requested model or on a server-side
/// fallback. `model: None` is a fallback target we cannot name (budgeted at the highest rate).
#[derive(Debug, Clone, PartialEq)]
struct Attempt {
    model: Option<String>,
    /// Per-entry max_tokens override of an explicit fallback entry. It bounds that attempt's
    /// output on its own and may be larger than the top-level max_tokens.
    max_tokens: Option<u64>,
    /// It was asked to run in fast mode, and its model may have one.
    fast: bool,
}

/// What the request may run on: the requested model and its `fallbacks`. With the provider's own
/// ones ("default") it picks one, after a rule of its own, and asks no second one: the dearest of
/// them stands for all. `beta` is what is sent on of the anthropic-beta header.
fn attempts(v: &Value, model: &str, default_fallbacks: bool, beta: Option<&str>) -> Vec<Attempt> {
    let attempt = |model: Option<&str>, max_tokens: Option<u64>, fast: bool| Attempt { model: model.map(String::from), max_tokens, fast: fast && model.is_none_or(pricing::may_run_fast) };
    let fast = v.get("speed").and_then(Value::as_str) == Some("fast");
    let mut out = vec![attempt(Some(model), None, fast)];
    if let Some(entries) = v.get("fallbacks").and_then(|f| f.as_array()) {
        // `speed: null` turns fast mode off for an entry in one version of this feature; in the
        // one before, it means the same as not set
        let sent = |name: &str| beta.is_some_and(|b| b.split(',').any(|n| n == name));
        let null_is_off = sent("server-side-fallback-2026-07-01") && !sent("server-side-fallback-2026-06-01");
        for e in entries {
            let fast = match e.get("speed") {
                None => fast,
                Some(Value::Null) => fast && !null_is_off,
                Some(s) => s == "fast",
            };
            out.push(attempt(e.get("model").and_then(Value::as_str), e.get("max_tokens").and_then(Value::as_u64), fast));
        }
    }
    if default_fallbacks {
        match pricing::default_fallback_targets(model) {
            Some(targets) => {
                let price = |a: &Attempt| attempt_cost(a, 1_000, 1_000, CostShape::default());
                out.extend(targets.iter().map(|t| attempt(Some(t), None, fast)).max_by(|a, b| price(a).total_cmp(&price(b))));
            }
            None => out.push(attempt(None, None, fast)),
        }
    }
    out
}

/// Rate at which the prompt may be billed: plain input, or a cache write (1.25x for the
/// default 5-minute cache, 2x for the 1-hour cache).
#[derive(Debug, Clone, Copy, PartialEq)]
enum PromptRate {
    Input,
    CacheWrite5m,
    CacheWrite1h,
}

/// Request features that raise what one request can cost beyond "prompt plus max_tokens".
#[derive(Debug, Clone, Copy, PartialEq)]
struct CostShape {
    prompt: PromptRate,
    /// `inference_geo: "us"` (US-only inference) bills every token at 1.1x.
    us_only: bool,
    /// The provider summarizes the conversation first when its prompt has this many tokens
    /// (a server-side compaction edit). None if the request does not ask for that.
    compaction: Option<u64>,
}

impl Default for CostShape {
    fn default() -> Self {
        CostShape { prompt: PromptRate::Input, us_only: false, compaction: None }
    }
}

/// The most expensive rate the prompt may be billed at: any `cache_control` lets the
/// provider write the prompt to the cache, and a `ttl: "1h"` one at twice the input rate.
fn prompt_rate(v: &Value) -> PromptRate {
    fn walk(v: &Value, best: &mut PromptRate) {
        match v {
            Value::Object(m) => {
                if let Some(cc) = m.get("cache_control").filter(|c| !c.is_null()) {
                    if cc.get("ttl").and_then(Value::as_str) == Some("1h") {
                        *best = PromptRate::CacheWrite1h;
                    } else if *best == PromptRate::Input {
                        *best = PromptRate::CacheWrite5m;
                    }
                }
                m.values().for_each(|x| walk(x, best));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, best)),
            _ => {}
        }
    }
    let mut best = PromptRate::Input;
    walk(v, &mut best);
    best
}

/// The size of the prompt from which on `context_management.edits` asks the provider to summarize
/// the conversation. 0 (always) if the edit is of a kind, or says it in a way, that we do not know.
fn compaction_trigger(v: &Value) -> Option<u64> {
    let edits = v.pointer("/context_management/edits").and_then(Value::as_array)?;
    edits.iter().filter_map(|e| Some((e.get("type")?.as_str().filter(|t| t.starts_with("compact"))?, e.get("trigger")))).map(|(ty, trigger)| match trigger {
        None | Some(Value::Null) if ty == "compact_20260112" => 150_000,
        Some(t) if t["type"] == "input_tokens" => t["value"].as_u64().unwrap_or(0),
        _ => 0,
    }).min()
}

/// `inference_geo`: absent, null or "global" (standard price) or "us" (1.1x). Returns whether the
/// US-only premium applies. Other values are refused: AgentWarden would not know their price.
fn check_inference_geo(v: &Value) -> Result<bool, String> {
    match v.get("inference_geo") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::String(s)) if s == "global" => Ok(false),
        Some(Value::String(s)) if s == "us" => Ok(true),
        Some(_) => Err("`inference_geo` must be \"global\" or \"us\" (other values have no known price, so the spending budget could not be enforced)".into()),
    }
}

fn cost_shape(v: &Value, us_only: bool) -> CostShape {
    CostShape { prompt: prompt_rate(v), us_only, compaction: compaction_trigger(v) }
}

/// Cost of one billed pass on attempt `a`'s model: `input` prompt tokens at the shape's
/// prompt rate plus `output` tokens.
fn attempt_cost(a: &Attempt, input: u64, output: u64, shape: CostShape) -> f64 {
    let mut t = Tokens { output, fast: a.fast, us_only: shape.us_only, ..Default::default() };
    match shape.prompt {
        PromptRate::Input => t.input = input,
        PromptRate::CacheWrite5m => t.cache_write_5m = input,
        PromptRate::CacheWrite1h => t.cache_write_1h = input,
    }
    match &a.model {
        Some(m) => pricing::cost_of(m, &t).0,
        None => pricing::cost_at_max(&t),
    }
}

/// Output allowance of attempt `a` when the request's top-level max_tokens is `top` and every
/// allowance is capped at `cap`. An entry without its own max_tokens inherits the top-level one;
/// an entry's own value is used as given (it may be larger than the top-level one).
fn allowance(a: &Attempt, top: u64, cap: u64) -> u64 {
    a.max_tokens.unwrap_or(top).min(cap)
}

/// Upper bound of what the whole request can cost when every output allowance is capped at `cap`.
///
/// - Every attempt is counted with its full allowance (a refusal mid-stream is billed and the
///   next attempt then runs). A later attempt also re-reads the earlier attempts' partial output
///   as context, so that is added to its prompt.
/// - An attempt whose prompt is long enough for a summary (see [`compaction_trigger`]) reads the
///   prompt once more and writes the summary, which the same max_tokens limits; the summary may
///   then be part of the prompt.
/// - The prompt is priced at the most expensive rate the request can trigger (cache writes),
///   and every token at the US-only premium when `inference_geo` is "us".
fn request_cost(attempts: &[Attempt], est_input: u64, top: u64, cap: u64, shape: CostShape) -> f64 {
    let mut total = 0.0;
    let mut prompt = est_input;
    for a in attempts {
        let out = allowance(a, top, cap);
        let summary = shape.compaction.is_some_and(|trigger| prompt >= trigger);
        for _ in 0..1 + usize::from(summary) {
            total += attempt_cost(a, prompt, out, shape);
            prompt = prompt.saturating_add(out);
        }
    }
    total
}

/// Smallest output allowance worth sending when max_tokens is lowered to fit the budget.
const MIN_FIT_TOKENS: u64 = 1_024;

/// Upper bound of what the request can cost (see [`request_cost`]), with the output allowances
/// lowered if needed so that it fits `available`. Returns (estimate, cap): every max_tokens of
/// the request (top level and fallback entries) must be lowered to at most `cap` before it is
/// sent ([`apply_cap`]); `cap` is at least every allowance when nothing needs lowering.
/// None if not even MIN_FIT_TOKENS fit.
fn plan_budget(attempts: &[Attempt], est_input: u64, max_tokens: u64, available: f64, shape: CostShape) -> Option<(f64, u64)> {
    let full = attempts.iter().map(|a| allowance(a, max_tokens, u64::MAX)).max().unwrap_or(max_tokens);
    let est = request_cost(attempts, est_input, max_tokens, full, shape);
    if est <= available {
        return Some((est, full));
    }
    if request_cost(attempts, est_input, max_tokens, MIN_FIT_TOKENS.min(full), shape) > available {
        return None;
    }
    // The cost never falls when the cap rises: binary search for the largest cap that fits.
    let (mut lo, mut hi) = (MIN_FIT_TOKENS.min(full), full);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if request_cost(attempts, est_input, max_tokens, mid, shape) <= available {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if lo < MIN_FIT_TOKENS {
        return None;
    }
    Some((request_cost(attempts, est_input, max_tokens, lo, shape), lo))
}

/// Lowers every max_tokens of the request (top level and fallback entries) to at most `cap`.
/// Returns (old top-level value if it was lowered, whether a fallback entry was lowered).
fn apply_cap(v: &mut Value, cap: u64) -> (Option<u64>, bool) {
    let top = v.get("max_tokens").and_then(Value::as_u64).filter(|t| *t > cap);
    if top.is_some() {
        v["max_tokens"] = json!(cap);
    }
    let mut entries_changed = false;
    if let Some(entries) = v.get_mut("fallbacks").and_then(|f| f.as_array_mut()) {
        for e in entries {
            if e.get("max_tokens").and_then(Value::as_u64).is_some_and(|m| m > cap) {
                e["max_tokens"] = json!(cap);
                entries_changed = true;
            }
        }
    }
    (top, entries_changed)
}

/// Token-count fields must be plain whole numbers. Anything else (64000.0, "64000") would slip
/// past the max_tokens cap and the budget, which only read whole numbers. In a fallback entry,
/// null means the same as left out: the max_tokens of the request.
/// A /v1/messages request must name max_tokens (the provider requires it too), so what is
/// reserved is always what is sent.
fn check_token_fields(v: &Value, route: Route) -> Result<(), String> {
    fn whole(x: Option<&Value>, name: &str) -> Result<(), String> {
        match x {
            None => Ok(()),
            Some(n) if n.is_u64() => Ok(()),
            Some(_) => Err(format!("`{name}` must be a whole number")),
        }
    }
    fn budget(t: Option<&Value>, name: &str) -> Result<(), String> {
        t.map_or(Ok(()), |t| whole(t.get("budget_tokens"), name))
    }
    if route == Route::Messages && v.get("max_tokens").is_none() {
        return Err("`max_tokens` is required".into());
    }
    whole(v.get("max_tokens"), "max_tokens")?;
    budget(v.get("thinking"), "thinking.budget_tokens")?;
    if let Some(entries) = v.get("fallbacks").and_then(Value::as_array) {
        for e in entries {
            whole(e.get("max_tokens").filter(|m| !m.is_null()), "fallbacks[].max_tokens")?;
            budget(e.get("thinking"), "fallbacks[].thinking.budget_tokens")?;
        }
    }
    Ok(())
}

fn release(id: &str, est: f64) {
    if est <= 0.0 {
        return;
    }
    let mut r = reservations().lock().unwrap();
    if let Some(h) = r.get_mut(id) {
        *h -= est;
        if *h <= 1e-12 {
            r.remove(id);
        }
    }
}

// ---------------------------------------------------------------------------
// What costs a sandbox nothing
// ---------------------------------------------------------------------------

/// How many requests that cost nothing are sent on for a sandbox within a minute: counts of tokens
/// and lists of models, and as many that the provider answers with an error. The provider allows a
/// person a number of them for all programs together (5,000 counts a minute or more), so one
/// sandbox must not use them up, and each of them leaves a trace in the record.
const FREE_PER_MINUTE: u32 = if cfg!(test) { 100 } else { 600 };

/// Adds `more` requests of this kind, and returns how many there were within this minute.
fn free_requests(sandbox: &str, kind: &'static str, more: u32) -> u32 {
    static S: OnceLock<Mutex<HashMap<(String, &'static str), (Instant, u32)>>> = OnceLock::new();
    let mut all = S.get_or_init(Default::default).lock().unwrap();
    all.retain(|_, (since, _)| since.elapsed() < Duration::from_secs(60));
    let (_, n) = all.entry((sandbox.into(), kind)).or_insert_with(|| (Instant::now(), 0));
    *n = n.saturating_add(more);
    *n
}

/// For how long entries of one kind become one.
const SUM_FOR: Duration = Duration::from_millis(if cfg!(test) { 1_000 } else { 10_000 });

/// How many of them are written one by one before that. A person who looks for a mistake wants to
/// see each, and so does the security test.
pub(crate) const ONE_BY_ONE: u32 = 20;

/// The entries of one kind from one sandbox.
struct Repeats {
    since: Instant,
    written: u32,
    /// The last one that was not written yet, and for how many it stands.
    waiting: Option<(Draft, u64)>,
}

fn repeats() -> &'static Mutex<HashMap<(String, &'static str), Repeats>> {
    static S: OnceLock<Mutex<HashMap<(String, &'static str), Repeats>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Records what a program in the sandbox can cause thousands of times a second and for nothing.
/// The record is kept for good, so only the first `most` entries of a `kind` are written one by
/// one. Those that follow within ten seconds become one entry at their end: the last of them, with
/// the number it stands for (`repeated`). `kind` is a fixed word, never something that the program
/// chooses, or it could make a new kind for every request.
pub(crate) fn record_few(app: &AppRef, sandbox: &str, kind: &'static str, most: u32, mut entry: Draft) {
    let key = (sandbox.to_string(), kind);
    {
        let mut all = repeats().lock().unwrap();
        all.retain(|_, r| r.waiting.is_some() || r.since.elapsed() < SUM_FOR);
        let r = all.entry(key.clone()).or_insert_with(|| Repeats { since: Instant::now(), written: 0, waiting: None });
        if r.written >= most {
            let before = r.waiting.take();
            if let Some((last, _)) = &before {
                add_up(last, &mut entry);
            }
            r.waiting = Some((entry, before.as_ref().map_or(1, |(_, times)| times + 1)));
            if before.is_none() {
                let app = app.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(SUM_FOR).await;
                    let waiting = repeats().lock().unwrap().get_mut(&key).and_then(|r| {
                        r.since = Instant::now();
                        r.waiting.take()
                    });
                    if let Some((mut entry, times)) = waiting {
                        if times > 1 {
                            entry.details["repeated"] = json!(times);
                        }
                        app.record(entry);
                    }
                });
            }
            return;
        }
        r.written += 1;
    }
    app.record(entry);
}

/// Of entries that become one, how much was sent and which secrets were taken out is added up. Of
/// refused connections the last address is named, and whether there were others.
fn add_up(before: &Draft, now: &mut Draft) {
    if now.category == "network" && (before.resource != now.resource || before.details["other_addresses"] == true) {
        now.details["other_addresses"] = json!(true);
    }
    let (before, now) = (&before.details, &mut now.details);
    if let (Some(a), Some(b)) = (before["bytes"].as_u64(), now["bytes"].as_u64()) {
        now["bytes"] = json!(a.saturating_add(b));
    }
    if let (Some(before), Some(now)) = (before["redacted"].as_object(), now.get_mut("redacted").and_then(Value::as_object_mut)) {
        for (kind, n) in before {
            let both = n.as_u64().unwrap_or(0).saturating_add(now.get(kind).and_then(Value::as_u64).unwrap_or(0));
            now.insert(kind.clone(), json!(both));
        }
    }
}

// ---------------------------------------------------------------------------
// Metering
// ---------------------------------------------------------------------------

/// Token counts as the provider reports them, for a whole answer or for one pass of it.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Usage {
    input: u64,
    output: u64,
    cache_write: u64,
    /// How much of `cache_write` is kept for 5 minutes and for 1 hour. May be missing.
    cache_write_5m: u64,
    cache_write_1h: u64,
    cache_read: u64,
}

impl Usage {
    /// Takes over the counts that `u` has. The end of a stream repeats only some of them. Returns
    /// false if one is there that is not a whole number.
    fn read(&mut self, u: &Value) -> bool {
        let mut readable = u.is_object();
        for (count, at) in [
            (&mut self.input, "/input_tokens"),
            (&mut self.output, "/output_tokens"),
            (&mut self.cache_write, "/cache_creation_input_tokens"),
            (&mut self.cache_write_5m, "/cache_creation/ephemeral_5m_input_tokens"),
            (&mut self.cache_write_1h, "/cache_creation/ephemeral_1h_input_tokens"),
            (&mut self.cache_read, "/cache_read_input_tokens"),
        ] {
            match u.pointer(at).filter(|n| !n.is_null()).map(Value::as_u64) {
                Some(Some(n)) => *count = n,
                Some(None) => readable = false,
                None => {}
            }
        }
        readable
    }

    /// The same as tokens with a price. Where the provider does not say how long something is
    /// kept in its cache, the time the request asked for counts (`rate`).
    fn tokens(&self, rate: PromptRate, fast: bool, us_only: bool) -> Tokens {
        let hour = self.cache_write_1h.min(self.cache_write);
        let five = self.cache_write_5m.min(self.cache_write - hour);
        let unsaid = self.cache_write - hour - five;
        let (more_five, more_hour) = if rate == PromptRate::CacheWrite1h { (0, unsaid) } else { (unsaid, 0) };
        Tokens { input: self.input, output: self.output, cache_write_5m: five + more_five, cache_write_1h: hour + more_hour, cache_read: self.cache_read, fast, us_only }
    }
}

#[derive(Default)]
struct Meter {
    /// The requested model until the answer names one: the model that answered or, in a stream,
    /// the one that opened it.
    model: String,
    usage: Usage,
    /// `usage.speed`. It describes the attempt on `model` only.
    speed_fast: Option<bool>,
    /// `usage.inference_geo`: where the provider says inference ran ("us" bills at 1.1x).
    inference_geo: Option<String>,
    /// Per-attempt usage (`usage.iterations`): a server-side fallback or compaction bills
    /// several attempts, possibly on different models, while top-level usage covers only
    /// the attempt that produced the returned message. (model, counts); empty model = request model.
    iterations: Vec<(String, Usage)>,
    /// Final usage was seen (non-streaming body, or the streaming message_delta).
    final_usage: bool,
    /// The provider said how many tokens of the prompt it read as they are.
    input_known: bool,
    /// It said something about the usage that is not a number of tokens.
    unreadable: bool,
    stop_reason: Option<String>,
    /// What went wrong, for the record.
    error: Option<Value>,
    buf: String,
}

impl Meter {
    /// Takes over what the provider says was used. Returns whether the answer can be booked by it:
    /// everything in there can be read, and both the prompt and the output are known.
    fn read_usage(&mut self, u: &Value) -> bool {
        let said = |u: &Value, count: &str| u.get(count).is_some_and(Value::is_u64);
        let mut readable = true;
        match u.get("iterations") {
            None | Some(Value::Null) => {}
            Some(Value::Array(its)) if its.is_empty() => {}
            Some(Value::Array(its)) => {
                self.iterations = its.iter().map(|it| {
                    let mut usage = Usage::default();
                    readable &= usage.read(it) && said(it, "input_tokens") && said(it, "output_tokens");
                    (it.get("model").and_then(|m| m.as_str()).unwrap_or("").to_string(), usage)
                }).collect();
            }
            Some(_) => readable = false,
        }
        readable &= self.usage.read(u);
        self.unreadable |= !readable;
        self.input_known |= said(u, "input_tokens");
        if let Some(s) = u.get("speed").and_then(|x| x.as_str()) {
            self.speed_fast = Some(s == "fast");
        }
        if let Some(s) = u.get("inference_geo").and_then(|x| x.as_str()) {
            self.inference_geo = Some(s.chars().take(32).collect());
        }
        said(u, "output_tokens") && self.input_known && !self.unreadable
    }
    /// A whole message, or the start of one in a stream. Returns whether it says what was used.
    fn message(&mut self, m: &Value) -> bool {
        if let Some(md) = m.get("model").and_then(|x| x.as_str()) {
            self.model = md.to_string();
        }
        if let Some(s) = m.get("stop_reason").and_then(|x| x.as_str()) {
            self.stop_reason = Some(s.into());
        }
        m.get("usage").is_some_and(|u| self.read_usage(u))
    }
    /// An answer that was not streamed.
    fn whole(&mut self, m: &Value) {
        self.final_usage = self.message(m);
    }
    /// Incremental SSE parse: message_start carries input usage, message_delta output usage.
    fn feed_sse(&mut self, chunk: &[u8]) {
        self.buf.push_str(&String::from_utf8_lossy(chunk));
        while let Some(i) = self.buf.find('\n') {
            let line: String = self.buf.drain(..=i).collect();
            let Some(data) = line.trim_end().strip_prefix("data:") else { continue };
            let Ok(v) = serde_json::from_str::<Value>(data.trim()) else { continue };
            match v.get("type").and_then(|t| t.as_str()) {
                Some("message_start") => {
                    if let Some(m) = v.get("message") {
                        self.message(m);
                    }
                }
                Some("message_delta") => {
                    if let Some(u) = v.get("usage") {
                        self.final_usage = self.read_usage(u);
                    }
                    if let Some(s) = v.pointer("/delta/stop_reason").and_then(|x| x.as_str()) {
                        self.stop_reason = Some(s.into());
                    }
                }
                _ => {}
            }
        }
    }
}

/// Owns the accounting of one forwarded /v1/messages request. It settles exactly once:
/// explicitly at the end, or from Drop when the client disconnects or the handler is
/// cancelled. Without final usage it charges the most the request could have cost: for a
/// single billed pass whose prompt usage was already reported (message_start), that reported
/// prompt plus the full output allowance; otherwise the upper bound that was reserved for it
/// (or more if the usage seen so far says so).
struct Settlement {
    app: AppRef,
    sb: Arc<Sandbox>,
    meter: Meter,
    status: u16,
    started: Instant,
    stream: bool,
    reserved: f64,
    est_input: u64,
    /// Largest output allowance of any attempt, as forwarded.
    max_output: u64,
    /// Upper bound of what the forwarded request can cost (see `request_cost`).
    worst_usd: f64,
    /// What the request may run on, the requested model first (see `attempts`).
    runs: Vec<Attempt>,
    /// What the request asks for that changes its price.
    shape: CostShape,
    done: bool,
}

impl Settlement {
    /// The request may run more than one billed pass (fallback attempts or a compaction pass),
    /// so usage seen mid-stream does not bound it.
    fn multi_pass(&self) -> bool {
        self.runs.len() > 1 || self.shape.compaction.is_some()
    }
    /// Whether a pass on `model` is billed as fast mode. The answer names one speed only, that of
    /// the attempt on `meter.model`. Any other attempt, and one that its model does not tell
    /// apart from another, counts as fast if it was asked to be. (`runs` names only one of the
    /// provider's own fallbacks, so the model can be missing there.)
    fn fast(&self, model: &str) -> bool {
        let same: Vec<&Attempt> = self.runs.iter().filter(|a| a.model.as_deref().is_some_and(|m| pricing::same_model(m, model))).collect();
        let asked = if same.is_empty() { pricing::may_run_fast(model) && self.runs.iter().any(|a| a.fast) } else { same.iter().any(|a| a.fast) };
        match self.meter.speed_fast.filter(|_| pricing::same_model(&self.meter.model, model)) {
            Some(fast) if same.len() <= 1 => fast,
            Some(true) => true,
            _ => asked,
        }
    }
    fn priced(&self, model: &str, usage: &Usage) -> Tokens {
        let us_only = self.shape.us_only || self.meter.inference_geo.as_deref() == Some("us");
        usage.tokens(self.shape.prompt, self.fast(model), us_only)
    }
    fn tokens(&self) -> (Tokens, bool) {
        let m = &self.meter;
        let mut t = self.priced(&m.model, &m.usage);
        if !m.final_usage {
            if t.prompt() == 0 {
                t.input = self.est_input;
            }
            t.output = t.output.max(self.max_output);
        }
        (t, !m.final_usage)
    }
    /// What to bill, per model: every reported attempt when final usage lists them,
    /// otherwise the single top-level figure. The third value is the least that must be
    /// charged in total: without final usage, the request's upper bound.
    fn charges(&self) -> (Vec<(String, Tokens)>, bool, f64) {
        let m = &self.meter;
        if m.final_usage && !m.iterations.is_empty() {
            // A pass that names no model (a summary) ran on the one that was asked for. Without
            // fallbacks that is the one that answered, which may name itself more exactly.
            let asked_for = self.runs.first().filter(|_| self.runs.len() > 1).and_then(|a| a.model.as_deref()).unwrap_or(&m.model);
            let parts = m.iterations.iter().map(|(model, usage)| {
                let model = if model.is_empty() { asked_for } else { model };
                (model.to_string(), self.priced(model, usage))
            }).collect();
            return (parts, false, 0.0);
        }
        let (t, estimated) = self.tokens();
        // A single pass whose prompt usage was reported is bounded by that prompt plus the
        // full output allowance (what `tokens` returns). Without reported prompt usage, or
        // when other passes may have run, only the reserved upper bound is safe.
        let prompt_reported = m.input_known && !m.unreadable && (m.usage.input > 0 || m.usage.cache_write > 0 || m.usage.cache_read > 0);
        let floor = if estimated && (self.multi_pass() || !prompt_reported) { self.worst_usd } else { 0.0 };
        (vec![(m.model.clone(), t)], estimated, floor)
    }
    /// Upstream never billed (it was not reached, or it refused): drop the hold, charge nothing.
    fn release_only(&mut self) {
        if !self.done {
            self.done = true;
            release(&self.sb.id, self.reserved);
        }
    }
    /// No answer arrived, but the provider may have worked on one, and then it bills it.
    fn settle_failed(&mut self, status: u16, error: Value) {
        self.status = status;
        self.meter.error = Some(error);
        self.settle();
    }
    fn settle(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        let (parts, estimated, floor) = self.charges();
        account(&self.app, &self.sb, &self.meter, &parts, estimated, floor, self.status, self.started, self.stream);
        release(&self.sb.id, self.reserved);
    }
}

impl Drop for Settlement {
    fn drop(&mut self) {
        self.settle();
    }
}

#[allow(clippy::too_many_arguments)]
fn account(app: &AppRef, sb: &Sandbox, m: &Meter, parts: &[(String, Tokens)], estimated: bool, floor_usd: f64, status: u16, started: Instant, stream: bool) {
    // Every attempt is billed at its own model's rate; an unpriced model at the highest rate.
    let mut priced: Vec<(&str, &Tokens, f64, bool)> = parts.iter().map(|(model, t)| {
        let (c, known) = pricing::cost_of(model, t);
        (model.as_str(), t, c, known)
    }).collect();
    // Without final usage, charge at least the request's upper bound (the attempts the
    // provider may have run are unknown); the difference is booked on the first part.
    let shortfall = floor_usd - priced.iter().map(|p| p.2).sum::<f64>();
    if shortfall > 0.0 {
        if let Some(p) = priced.first_mut() {
            p.2 += shortfall;
        }
    }
    let cost: f64 = priced.iter().map(|p| p.2).sum();
    let price_known = priced.iter().all(|p| p.3);
    let t = parts.iter().fold(Tokens::default(), |a, (_, t)| Tokens {
        input: a.input.saturating_add(t.input),
        output: a.output.saturating_add(t.output),
        cache_write_5m: a.cache_write_5m.saturating_add(t.cache_write_5m),
        cache_write_1h: a.cache_write_1h.saturating_add(t.cache_write_1h),
        cache_read: a.cache_read.saturating_add(t.cache_read),
        fast: a.fast || t.fast,
        us_only: a.us_only || t.us_only,
    });
    let cache_write = t.cache_write_5m.saturating_add(t.cache_write_1h);
    let add = |sum: &mut u64, more: u64| *sum = sum.saturating_add(more);
    let (total, budget) = {
        let mut meta = sb.meta.write().unwrap();
        let u = &mut meta.usage;
        u.requests += 1;
        add(&mut u.input_tokens, t.input);
        add(&mut u.output_tokens, t.output);
        add(&mut u.cache_read_tokens, t.cache_read);
        add(&mut u.cache_write_tokens, cache_write);
        u.cost_usd += cost;
        for (model, pt, c, _) in &priced {
            let mu = u.by_model.entry(if model.is_empty() { "unknown".into() } else { model.to_string() }).or_default();
            mu.requests += 1;
            add(&mut mu.input_tokens, pt.input);
            add(&mut mu.output_tokens, pt.output);
            add(&mut mu.cache_read_tokens, pt.cache_read);
            add(&mut mu.cache_write_tokens, pt.cache_write_5m.saturating_add(pt.cache_write_1h));
            mu.cost_usd += c;
        }
        (u.cost_usd, meta.gateway.budget_usd)
    };
    let attempts: Option<Vec<Value>> = (parts.len() > 1).then(|| priced.iter().map(|(model, pt, c, known)| json!({
        "model": model, "input_tokens": pt.input, "output_tokens": pt.output, "fast": pt.fast, "cost_usd": c, "price_known": known })).collect());
    sb.save();
    let sev = if !price_known || estimated || m.stop_reason.as_deref() == Some("refusal") { Severity::Low } else { Severity::Info };
    app.record(
        Draft::new("api", "api.response", "gateway").sandbox(&sb.id).resource(format!("anthropic:{}", m.model)).result(if status < 400 { "ok" } else { "error" })
            .severity(sev)
            .details(json!({ "model": m.model, "status": status, "input_tokens": t.input, "output_tokens": t.output, "cache_read_tokens": t.cache_read,
                "cache_write_tokens": cache_write, "cost_usd": cost, "price_known": price_known, "cost_estimated": estimated || !price_known,
                "usage_complete": !estimated, "fast": t.fast, "us_only": t.us_only, "latency_ms": started.elapsed().as_millis() as u64,
                "stop_reason": m.stop_reason, "stream": stream, "sandbox_total_usd": total, "attempts": attempts, "error": m.error,
                "note": if m.unreadable { Some("the answer does not say in numbers what was used; charged the most this request could have cost") }
                        else if estimated { Some("response ended before final usage arrived (client disconnected or stream failed); charged the most this request could have cost") }
                        else if !price_known { Some("model has no known price; charged at the highest known rate") } else { None } })),
    );
    if budget > 0.0 && total >= budget {
        app.record(Draft::new("api", "api.blocked", "gateway").sandbox(&sb.id).result("blocked").severity(Severity::Medium)
            .details(json!({ "reason": format!("budget of ${budget:.2} reached (${total:.4} spent); further requests will be refused") })));
    }
}

/// The start of a text from a request, for the record. The record is kept for good and every page
/// of the dashboard reads it, so a request must not be able to fill it.
fn short(s: &str, chars: usize) -> String {
    s.chars().take(chars).collect()
}

/// Constant-time string comparison for the gateway token.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub async fn handle(app: AppRef, sb: Arc<Sandbox>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    Ok(handle_inner(app, sb, req).await)
}

async fn handle_inner(app: AppRef, sb: Arc<Sandbox>, req: Request<Incoming>) -> Response<Body> {
    let started = Instant::now();
    let sid = sb.id.clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(String::from);
    let method = req.method().clone();
    let hdr = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).map(String::from);

    // --- authenticate the sandbox (gateway token, never the real key)
    let token = hdr("x-api-key").or_else(|| hdr("authorization").and_then(|a| a.strip_prefix("Bearer ").map(String::from)));
    let (expected, policy, chosen_model) = {
        let m = sb.meta.read().unwrap();
        (m.gateway_token.clone(), m.gateway.clone(), m.agent.model.trim().to_string())
    };
    if !token.as_deref().is_some_and(|t| !expected.is_empty() && ct_eq(t, &expected)) {
        record_few(&app, &sid, "token", 1, Draft::new("api", "api.auth_failed", "gateway").sandbox(&sid).resource(short(&path, 200)).result("denied").severity(Severity::High)
            .details(json!({ "reason": "missing or wrong gateway token", "presented_key_prefix": token.as_deref().map(|t| t.chars().take(7).collect::<String>()) })));
        return err(StatusCode::UNAUTHORIZED, "authentication_error", "invalid sandbox gateway token");
    }
    if path.starts_with("/warden/") {
        // Calls from the sandbox to AgentWarden itself (hooks, MCP guard, test lab).
        if method != Method::POST {
            return err(StatusCode::METHOD_NOT_ALLOWED, "invalid_request_error", "use POST");
        }
        let body = match Limited::new(req.into_body(), crate::sbcall::MAX_BODY).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return err(StatusCode::PAYLOAD_TOO_LARGE, "invalid_request_error", "request body too large"),
        };
        let (status, v) = crate::sbcall::dispatch(&app, &sb, &path, &body).await;
        return Response::builder().status(status).header("content-type", "application/json").body(full(v.to_string())).unwrap();
    }
    let block = |kind: &'static str, reason: String, sev: Severity| {
        sb.meta.write().unwrap().usage.blocked += 1;
        record_few(&app, &sid, kind, ONE_BY_ONE, Draft::new("api", "api.blocked", "gateway").sandbox(&sid).resource(short(&path, 200)).result("blocked").severity(sev).details(json!({ "reason": short(&reason, 500) })));
    };
    let Some(route) = route(&method, &path) else {
        block("path", format!("endpoint {method} {path} is not permitted"), Severity::Medium);
        return err(StatusCode::NOT_FOUND, "not_found_error", "endpoint not permitted by policy");
    };
    if let Err(e) = check_query(route, query.as_deref()) {
        block("query", e.clone(), Severity::Medium);
        return err(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
    }
    let Some(url) = upstream_url(&app.upstream, &path, query.as_deref()) else {
        block("path", format!("endpoint {method} {path} could not be forwarded unchanged"), Severity::Medium);
        return err(StatusCode::NOT_FOUND, "not_found_error", "endpoint not permitted by policy");
    };
    // Asked here, and again after everything that can take a while.
    let closed = || {
        let (reason, said) = if crate::lockdown::holds(&sb) {
            // [lockdown] the emergency stop cuts AI access without changing the sandbox's settings
            ("lockdown is on: AI access is cut for every sandbox", "AgentWarden lockdown is on: AI access is cut until the user ends it")
        } else {
            let m = sb.meta.read().unwrap();
            if m.gateway.enabled && m.network.connected {
                return None;
            }
            ("AI API access is disabled for this sandbox", "AI API access is disabled for this sandbox")
        };
        block("closed", reason.into(), Severity::Low);
        Some(err(StatusCode::FORBIDDEN, "permission_error", said))
    };
    if let Some(refusal) = closed() {
        return refusal;
    }
    if route == Route::Messages && policy.budget_usd > 0.0 && sb.meta.read().unwrap().usage.cost_usd >= policy.budget_usd {
        block("spent", format!("budget of ${:.2} exhausted", policy.budget_usd), Severity::Medium);
        return err(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", "sandbox spending budget exhausted");
    }
    if (route != Route::Messages && free_requests(&sid, "count", 1) > FREE_PER_MINUTE) || free_requests(&sid, "failed", 0) >= FREE_PER_MINUTE {
        block("free", format!("more than {FREE_PER_MINUTE} requests within a minute that cost nothing"), Severity::Medium);
        return err_transient(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", &format!("this sandbox sent {FREE_PER_MINUTE} requests within a minute that cost nothing; try again in a minute"));
    }
    // Looked up now but only required right before forwarding, so a request is still
    // checked and redacted (and that is recorded) when no key is configured.
    let api_key = crate::apikey::get(&app.data).await;
    let no_key = |block: &dyn Fn(&'static str, String, Severity), problem: Option<&str>| {
        block("no key", problem.map_or("no provider API key configured", |_| crate::apikey::UNREADABLE).into(), Severity::Low);
        err(StatusCode::SERVICE_UNAVAILABLE, "api_error", problem.unwrap_or("no Anthropic API key configured in AgentWarden settings"))
    };
    let version = hdr("anthropic-version").unwrap_or_else(|| "2023-06-01".into());
    // The header may be sent more than once; the provider reads all of them, so we do too.
    let betas = req.headers().get_all("anthropic-beta").iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>().join(",");
    let (beta, beta_left_out) = split_betas(&betas);
    let beta = (!beta.is_empty()).then(|| beta.join(","));
    // A request to the provider, with the real key.
    let to_provider = |method: Method, url: reqwest::Url, key: &str| {
        let rb = app.http.request(method, url).header("x-api-key", key).header("anthropic-version", version.as_str()).header("content-type", "application/json");
        beta.iter().fold(rb, |rb, b| rb.header("anthropic-beta", b))
    };

    // --- body: policy + redaction
    let body = match Limited::new(req.into_body(), 32 * 1024 * 1024).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return err(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", "request body too large"),
    };
    // The sandbox decides how long that takes. What counts is what the person wants now.
    if let Some(refusal) = closed() {
        return refusal;
    }
    let policy = sb.meta.read().unwrap().gateway.clone();
    // [decoy] a decoy key in the request, looked for before redaction could hide it
    let decoy_seen = crate::decoy::sandbox_saw(&app, &sb, &body, crate::decoy::Seen::Gateway);
    let mut model = String::new();
    let mut out_body = body.clone();
    let mut settlement: Option<Settlement> = None;
    if method == Method::GET && !body.is_empty() {
        return err(StatusCode::BAD_REQUEST, "invalid_request_error", "GET requests must not have a body");
    }
    if method == Method::POST {
        let Ok(mut v) = serde_json::from_slice::<Value>(&body) else {
            return err(StatusCode::BAD_REQUEST, "invalid_request_error", "body is not JSON");
        };
        // JSON can write the same text in more than one way ("\/"), so what it says counts too.
        if !decoy_seen {
            crate::decoy::sandbox_saw(&app, &sb, v.to_string().as_bytes(), crate::decoy::Seen::Gateway);
        }
        if let Err(e) = check_egress(&v) {
            block("feature", e.clone(), Severity::High);
            return err(StatusCode::FORBIDDEN, "permission_error", &e);
        }
        // Checked before any policy: the cap and the budget must see exactly what is sent.
        let us_only = match check_token_fields(&v, route).and_then(|_| check_inference_geo(&v)) {
            Ok(u) => u,
            Err(e) => {
                block("field", e.clone(), Severity::Medium);
                return err(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
            }
        };
        model = v.get("model").and_then(|m| m.as_str()).unwrap_or("").to_string();
        let stream = v.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
        // count_tokens is free, so only the allowlist applies to it, not the pricing requirement.
        if let Err(e) = model_permitted(&policy, &chosen_model, &model, route == Route::Messages) {
            block("model", e.clone(), Severity::Medium);
            return err(StatusCode::FORBIDDEN, "permission_error", &e);
        }
        let (_, default_fallbacks) = match check_fallbacks(&v, &policy, &chosen_model) {
            Ok(f) => f,
            Err(e) => {
                block("fallbacks", e.clone(), Severity::Medium);
                // 400 so clients that probe for fallback support retry without them.
                return err(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
            }
        };
        let mut clamped = None;
        if let Some(mt) = v.get("max_tokens").and_then(|m| m.as_u64()) {
            if policy.max_tokens_cap > 0 && mt > policy.max_tokens_cap as u64 {
                v["max_tokens"] = json!(policy.max_tokens_cap);
                clamped = Some(mt);
            }
        }
        // Explicit fallback entries may override max_tokens per attempt: the cap applies to them too.
        if policy.max_tokens_cap > 0 {
            if let Some(entries) = v.get_mut("fallbacks").and_then(|f| f.as_array_mut()) {
                for e in entries {
                    if e.get("max_tokens").and_then(|m| m.as_u64()).is_some_and(|m| m > policy.max_tokens_cap as u64) {
                        e["max_tokens"] = json!(policy.max_tokens_cap);
                    }
                }
            }
        }
        let mut removed = Removed::default();
        let mut thinking_left_out = 0;
        if policy.redact {
            if let Some(m) = v.get_mut("messages") {
                thinking_left_out = redact_messages(m, &mut removed);
            }
            for k in ["system", "tools"] {
                if let Some(m) = v.get_mut(k) {
                    clean(m, &mut removed);
                }
            }
            // Never let the real key travel in a prompt either.
            if let Ok(k) = api_key.as_deref() {
                let s = v.to_string();
                if s.contains(k) {
                    v = serde_json::from_str(&s.replace(k, "[REDACTED:provider_key]")).unwrap_or(v);
                    removed.add("provider_key", k);
                }
            }
        }
        let news = recorded().lock().unwrap().news(&sid, v.get("messages"), &removed.secrets);
        if !news.is_empty() {
            record_few(&app, &sid, "secret", ONE_BY_ONE, Draft::new("api", "api.redaction", "gateway").sandbox(&sid).resource(format!("anthropic:{model}")).severity(Severity::Medium)
                .details(json!({ "redacted": news, "message": "secrets were removed from the prompt before it left this computer" })));
        }
        if let Some(kind) = removed.in_name {
            let e = format!("a secret ({kind}) stands where the name of a tool or the id of a call belongs. AgentWarden does not change those, so the request was not sent");
            block("secret in a name", e.clone(), Severity::Medium);
            return err(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
        }
        let key = match &api_key {
            Ok(k) => k,
            Err(problem) => return no_key(&block, *problem),
        };
        let n_msgs = v.get("messages").and_then(|m| m.as_array()).map(|a| a.len()).unwrap_or(0);
        let tool_list = || v.get("tools").and_then(Value::as_array).into_iter().flatten().take(200);
        let tools: Vec<String> = tool_list().filter_map(|t| t.get("name").and_then(Value::as_str).map(|n| short(n, 128))).collect();
        let tool_types: Vec<String> = tool_list().map(|t| short(t.get("type").and_then(Value::as_str).unwrap_or("custom"), 128)).collect();
        let fast = v.get("speed").and_then(|s| s.as_str()) == Some("fast");

        let (mut budget_clamped, mut fallbacks_capped, mut counted) = (None, false, None);
        if route == Route::Messages {
            // Upper bound of this request: estimated prompt (at the highest rate it may be billed)
            // plus every output token of every attempt it may run (the requested model, explicit
            // fallbacks with their own max_tokens, or the dearest one of the provider's own),
            // plus summaries that may be written first. See `request_cost`.
            let mut est_input = estimate_input_tokens(&v) + 1_000;
            // Present and a whole number: check_token_fields refused anything else.
            let top = v.get("max_tokens").and_then(|m| m.as_u64()).unwrap_or(0);
            let runs = attempts(&v, &model, default_fallbacks, beta.as_deref());
            let unknown_size = of_unknown_size(&v);
            if unknown_size.is_some() {
                let url = upstream_url(&app.upstream, "/v1/messages/count_tokens", query.as_deref());
                if let Some(url) = url.filter(|_| policy.budget_usd > 0.0 && free_requests(&sid, "count", 1) <= FREE_PER_MINUTE) {
                    counted = count_tokens(to_provider(Method::POST, url, key), &v).await;
                    if let Some(refusal) = closed() {
                        return refusal;
                    }
                }
                // The provider calls its count an estimate that can be off by a small amount. It
                // holds for the fallbacks too: older models, which count fewer tokens for the
                // same text, have none. Without a count, the prompt can be as long as the models
                // can read. Where there is no budget nobody asked, and there is nothing to keep
                // within: the length of the file is nearer to what an interrupted request costs.
                est_input = match counted {
                    Some(n) => n.saturating_add(n / 20).saturating_add(1_000),
                    None if policy.budget_usd > 0.0 => runs.iter().map(|a| pricing::context_window(a.model.as_deref().unwrap_or_default())).max().unwrap_or_default(),
                    None => est_input,
                };
            } else {
                // Some text has twice as many tokens as estimated. If a model then costs more per
                // token, that is its price.
                for limit in runs.iter().filter_map(|a| pricing::long_prompt_from(a.model.as_deref()?)) {
                    if est_input <= limit && est_input.saturating_mul(2) > limit {
                        est_input = limit + 1;
                    }
                }
            }
            let shape = cost_shape(&v, us_only);
            let mut planned = None;
            let held = if policy.budget_usd > 0.0 {
                reserve(&sb, policy.budget_usd, |available| {
                    planned = plan_budget(&runs, est_input, top, available, shape);
                    planned.map(|p| p.0)
                })
            } else {
                // No budget: nothing is held, but the upper bound is still what a request
                // that ends without final usage is charged.
                planned = plan_budget(&runs, est_input, top, f64::INFINITY, shape);
                Ok(0.0)
            };
            let reserved = match held {
                Ok(r) => r,
                Err((spent, held)) => {
                    let worst = plan_budget(&runs, est_input, top, f64::INFINITY, shape).map_or(0.0, |p| p.0);
                    let no_count = unknown_size.filter(|_| counted.is_none());
                    let why = no_count.map(|what| format!("could not find out what this {what} would cost, because the AI provider did not say how many tokens the prompt has: "));
                    block("budget", format!("{}request could cost up to ${worst:.4} and fewer than {MIN_FIT_TOKENS} output tokens fit the rest of the budget; ${spent:.4} spent and ${held:.4} held by requests in flight, of a ${:.2} budget", why.unwrap_or_default(), policy.budget_usd), Severity::Medium);
                    if let Some(what) = no_count {
                        return err_transient(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", &format!("could not find out what this {what} would cost, and the most it can cost is more than what is left of the sandbox's spending budget; try again in a minute"));
                    }
                    // Waiting helps only if it would fit with nothing else on its way.
                    return if plan_budget(&runs, est_input, top, policy.budget_usd - spent, shape).is_some() {
                        err_transient(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", "sandbox spending budget would be exceeded by this request (wait for other requests to finish, or raise the budget)")
                    } else {
                        err(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", "sandbox spending budget would be exceeded by this request (raise the budget, or go on in a new, shorter conversation)")
                    };
                }
            };
            let (worst_usd, cap) = planned.unwrap_or((reserved, u64::MAX));
            // Near the end of the budget: lower every max_tokens so the upper bound still fits.
            (budget_clamped, fallbacks_capped) = apply_cap(&mut v, cap);
            let top = v.get("max_tokens").and_then(|m| m.as_u64()).unwrap_or(0);
            let max_output = runs.iter().map(|a| allowance(a, top, cap)).max().unwrap_or(top);
            settlement = Some(Settlement {
                app: app.clone(),
                sb: sb.clone(),
                meter: Meter { model: model.clone(), ..Default::default() },
                status: 0,
                started,
                stream,
                reserved,
                est_input,
                max_output,
                worst_usd,
                runs,
                shape,
                done: false,
            });
        }
        let thinking_clamped = fit_thinking(&mut v, beta.as_deref());
        // "default", or a list (the provider takes three entries)
        let fallbacks = match v.get("fallbacks") {
            Some(Value::Array(a)) => a.iter().take(3).map(|e| json!({ "model": e["model"], "max_tokens": e["max_tokens"], "speed": e["speed"].as_str().map(|s| short(s, 20)) })).collect(),
            other => json!(other),
        };
        let entry = Draft::new("api", "api.request", "gateway").sandbox(&sid).resource(format!("anthropic:{model}"))
            .details(json!({ "path": path, "model": model, "stream": stream, "messages": n_msgs, "tools": tools, "tool_types": tool_types, "bytes": body.len(), "prompt_tokens_counted": counted,
                "max_tokens": v.get("max_tokens"), "max_tokens_clamped_from": clamped, "max_tokens_budget_clamped_from": budget_clamped, "fallback_max_tokens_budget_clamped": fallbacks_capped, "thinking_budget_clamped_from": thinking_clamped, "beta": beta.as_deref().map(|b| short(b, 1_000)), "beta_left_out": beta_left_out.iter().take(20).map(|b| short(b, 80)).collect::<Vec<_>>(),
                "redacted": removed.count(), "thinking_left_out": thinking_left_out, "fallbacks": fallbacks, "fast": fast }));
        if route == Route::Messages {
            app.record(entry);
        } else {
            record_few(&app, &sid, "count", 1, entry);
        }
        out_body = Bytes::from(v.to_string());
    }

    // --- forward
    let api_key = match api_key {
        Ok(k) => k,
        Err(problem) => return no_key(&block, problem),
    };
    let mut rb = to_provider(method.clone(), url, &api_key);
    if method == Method::POST {
        rb = rb.body(out_body);
    }
    // The provider bills nothing for this one.
    let failed = |details: Value| {
        free_requests(&sid, "failed", 1);
        record_few(&app, &sid, "failed", ONE_BY_ONE, Draft::new("api", "api.response", "gateway").sandbox(&sid).result("error").severity(Severity::Low).details(details));
    };
    // If this future is dropped while waiting (client gone), the Settlement's Drop charges the worst case.
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            match settlement.as_mut() {
                // it has the request, or a part of it
                Some(s) if !e.is_connect() => s.settle_failed(502, json!(e.to_string())),
                s => {
                    s.into_iter().for_each(Settlement::release_only);
                    failed(json!({ "error": e.to_string(), "model": model }));
                }
            }
            return err_transient(StatusCode::BAD_GATEWAY, "api_error", "upstream provider unreachable");
        }
    };
    let status = resp.status().as_u16();
    if let Some(s) = settlement.as_mut() {
        s.status = status;
    }
    let mut builder = Response::builder().status(status);
    for name in ["content-type", "request-id", "retry-after", "anthropic-ratelimit-requests-remaining", "anthropic-ratelimit-tokens-remaining"] {
        if let Some(v) = resp.headers().get(name) {
            builder = builder.header(name, v.as_bytes());
        }
    }
    let is_sse = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).map(|v| v.starts_with("text/event-stream")).unwrap_or(false);
    if is_sse && status < 400 {
        let s = async_stream::stream! {
            // Moved in: if the client disconnects, this stream (and the Settlement) is dropped and Drop settles.
            let mut settlement = settlement;
            let mut up = resp.bytes_stream();
            while let Some(chunk) = up.next().await {
                match chunk {
                    Ok(b) => {
                        if let Some(s) = settlement.as_mut() {
                            s.meter.feed_sse(&b);
                        }
                        yield Ok::<_, std::io::Error>(Frame::data(b));
                    }
                    Err(e) => { yield Err(std::io::Error::other(e)); break; }
                }
            }
            if let Some(s) = settlement.as_mut() {
                s.settle();
            }
        };
        return builder.body(BodyExt::boxed(StreamBody::new(s))).unwrap();
    }
    let body = resp.bytes().await;
    let answer = body.as_ref().ok().and_then(|b| serde_json::from_slice::<Value>(b).ok());
    if let Some(mut s) = settlement {
        if status >= 400 {
            let mut error = answer.and_then(|v| v.get("error").cloned()).unwrap_or_default();
            // the provider may repeat what stood in the request
            if let Some(Value::String(m)) = error.get_mut("message") {
                *m = short(m, 1_000);
            }
            // The provider worked on it until its time was up. It does not say whether it bills that.
            if matches!(status, 504 | 524) || error["type"] == "timeout_error" {
                s.settle_failed(status, error);
            } else {
                s.release_only();
                failed(json!({ "status": status, "model": model, "error": error }));
            }
        } else {
            if let Some(v) = answer {
                s.meter.whole(&v);
            }
            s.settle();
        }
    }
    match body {
        Ok(b) => builder.body(full(b)).unwrap(),
        Err(_) => err_transient(StatusCode::BAD_GATEWAY, "api_error", "the answer of the AI provider broke off"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts() {
        let mut v = json!({"messages": [{"role": "user", "content": "key sk-ant-api03-abcdefghijklmnopqrstuvwxyz and AKIAABCDEFGHIJKLMNOP\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"}]});
        let mut f = Default::default();
        redact(&mut v, &mut f);
        let s = v.to_string();
        assert!(!s.contains("sk-ant-api03") && !s.contains("AKIAABCD") && !s.contains("MIIE"));
        assert_eq!(f.len(), 3);
    }
    #[test]
    fn meters_sse() {
        let mut m = Meter::default();
        m.feed_sse(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":100,\"output_tokens\":1}}}\n\n");
        assert!(!m.final_usage);
        m.feed_sse(b"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":42}}\n");
        assert_eq!((m.usage.input, m.usage.output, m.model.as_str(), m.stop_reason.as_deref()), (100, 42, "claude-opus-5-5", Some("end_turn")));
        assert!(m.final_usage);
    }

    #[test]
    fn routes_are_exact() {
        let (p, g, d) = (Method::POST, Method::GET, Method::DELETE);
        assert_eq!(route(&p, "/v1/messages"), Some(Route::Messages));
        assert_eq!(route(&p, "/v1/messages/count_tokens"), Some(Route::CountTokens));
        assert_eq!(route(&g, "/v1/models"), Some(Route::Models));
        assert_eq!(route(&g, "/v1/models/claude-opus-5-5"), Some(Route::Models));
        for bad in [
            "/v1/models/../messages",
            "/v1/models/%2e%2e/messages/batches",
            "/v1/models/..",
            "/v1/models/.",
            "/v1/models/x/../../files",
            "/v1/models/a%2Fb",
            "/v1/models/a\\b",
            "/v1/models/",
            "/v1/models//x",
            "/v1/messages/batches",
            "/v1/files",
            "/v1/messages/",
            "//v1/messages",
            "/v1/./messages",
        ] {
            assert_eq!(route(&g, bad), None, "GET {bad}");
            assert_eq!(route(&p, bad), None, "POST {bad}");
        }
        // methods are pinned per endpoint
        assert_eq!(route(&g, "/v1/messages"), None);
        assert_eq!(route(&p, "/v1/models"), None);
        assert_eq!(route(&d, "/v1/models/claude-opus-5-5"), None);
    }

    #[test]
    fn upstream_url_keeps_validated_path() {
        let u = upstream_url("https://api.anthropic.com", "/v1/messages", Some("beta=true")).unwrap();
        assert_eq!(u.as_str(), "https://api.anthropic.com/v1/messages?beta=true");
        let u = upstream_url("http://127.0.0.1:9/base/", "/v1/models/claude-x", None).unwrap();
        assert_eq!(u.path(), "/base/v1/models/claude-x");
        assert!(upstream_url("https://api.anthropic.com", "/v1/models/../files", None).is_none());
    }

    /// The names that go on to the provider and the ones that are left out.
    fn split(h: &str) -> (String, String) {
        let (sent, left_out) = split_betas(h);
        (sent.join(","), left_out.join(","))
    }

    #[test]
    fn betas_that_are_not_on_the_list_are_left_out() {
        assert_eq!(split(""), Default::default());
        assert_eq!(split(" , ,"), Default::default());
        assert_eq!(split("server-side-fallback-2026-07-01").0, "server-side-fallback-2026-07-01");
        assert_eq!(split(" prompt-caching-2024-07-31 , context-management-2025-06-27").0, "prompt-caching-2024-07-31,context-management-2025-06-27");
        for name in ["mcp-client-2025-11-20", "code-execution-2025-08-25", "files-api-2025-04-14", "skills-2025-10-02", "message-threads-2026-08-12", "compact-x", "compact-", "made-up-2027-01-01"] {
            assert_eq!(split(name), (String::new(), name.to_string()));
        }
        // the others are still sent, and a name that comes twice is sent once
        assert_eq!(split("prompt-caching-2024-07-31,mcp-client-2025-04-04,prompt-caching-2024-07-31"), ("prompt-caching-2024-07-31".into(), "mcp-client-2025-04-04".into()));
    }

    #[test]
    fn claude_code_betas_pass_and_egress_betas_do_not() {
        // The exact headers of Claude Code 2.1.337 (with claude-opus-5-5) and 2.1.355 (with claude-opus-5-6).
        for cc in [
            "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,mid-conversation-tool-changes-2026-07-01,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24,thinking-display-updates-2026-08-18",
            "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,mid-conversation-tool-changes-2026-07-01,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24",
        ] {
            assert_eq!(split(cc), (cc.to_string(), String::new()));
        }
        for ok in ["structured-outputs-2025-11-13", "token-counting-2024-11-01", "context-1m-2025-08-07", "inline-tools-2026-09-15", "fast-mode-2026-02-01"] {
            assert_eq!(split(ok), (ok.to_string(), String::new()));
        }
        for bad in ["web-search-2025-03-05", "web-fetch-2025-09-10", "mcp-client-2025-11-20", "files-api-2025-04-14", "code-execution-2025-08-25", "skills-2025-10-02",
            "oauth-2025-04-20", "claude-code-", "claude-code-x", "advanced-tool-use"] {
            assert_eq!(split(bad), (String::new(), bad.to_string()));
        }
        assert_eq!(split("claude-code-20250219,files-api-2025-04-14"), ("claude-code-20250219".into(), "files-api-2025-04-14".into()));
    }

    #[test]
    fn query_strings_are_allowlisted() {
        assert!(check_query(Route::Messages, None).is_ok());
        assert!(check_query(Route::Messages, Some("")).is_ok());
        assert!(check_query(Route::Messages, Some("beta=true")).is_ok());
        assert!(check_query(Route::CountTokens, Some("beta=true")).is_ok());
        assert!(check_query(Route::Models, Some("limit=20&after_id=claude-opus-5-5")).is_ok());
        for (r, q) in [(Route::Messages, "beta=yes"), (Route::Messages, "limit=5"), (Route::Messages, "url=https://x"), (Route::Models, "limit=abc"),
            (Route::Models, "after_id=../x"), (Route::Messages, "beta=true&x=1"), (Route::Messages, "beta")] {
            assert!(check_query(r, Some(q)).is_err(), "{q}");
        }
    }

    #[test]
    fn server_tools_are_refused_with_a_plain_reason() {
        let e = check_egress(&json!({"messages": [], "tools": [{"type": "web_search_20250305", "name": "web_search"}]})).unwrap_err();
        assert!(e.contains("web search tool runs on the AI provider's servers"), "{e}");
        let e = check_egress(&json!({"messages": [], "tools": [{"type": "tool_search_tool_regex_20251119", "name": "tool_search"}]})).unwrap_err();
        assert!(e.contains("tool search"), "{e}");
        for unknown in [json!("image_generation_20270101"), json!(7)] {
            let e = check_egress(&json!({"messages": [], "tools": [{"type": unknown, "name": "x"}]})).unwrap_err();
            assert!(e.contains("is not permitted: this tool runs on the AI provider's servers"), "{e}");
        }
        // Claude Code's own tools carry no type, or custom: allowed.
        assert!(check_egress(&json!({"messages": [], "tools": [{"name": "Bash", "input_schema": {}}, {"name": "ToolSearch", "input_schema": {}, "defer_loading": true}]})).is_ok());
    }

    #[test]
    fn tools_added_in_the_middle_of_a_conversation_follow_the_same_rule() {
        let added = |definition: Value| json!({"messages": [{"role": "user", "content": "hi"},
            {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition", "definition": definition}}]}]});
        assert!(check_egress(&added(json!({"name": "lint", "input_schema": {"type": "object"}}))).is_ok());
        assert!(check_egress(&added(json!({"type": "bash_20250124", "name": "bash"}))).is_ok());
        // by name: the tool itself stands in `tools`, which is checked there
        assert!(check_egress(&json!({"messages": [{"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_reference", "name": "lint"}}]}]})).is_ok());
        for server_side in [
            json!({"type": "web_fetch_20260318", "name": "web_fetch"}),
            json!({"type": "web_search_20260318", "name": "web_search"}),
            json!({"type": "code_execution_20260521", "name": "code_execution"}),
            json!({"type": "mcp_toolset", "mcp_server_name": "x"}),
            json!({"type": 7, "name": "x"}),
        ] {
            let e = check_egress(&added(server_side.clone())).unwrap_err();
            assert!(e.contains("runs on the AI provider's servers"), "{e}");
            // the same inside a summary of the conversation, which can carry the tools along
            let summary = json!({"messages": [{"role": "assistant", "content": [{"type": "compaction", "content": "so far", "signature": "s",
                "tool_changes": [{"type": "tool_addition", "tool": {"type": "tool_definition", "definition": server_side}}]}]}]});
            assert!(check_egress(&summary).is_err(), "{summary}");
        }
        // what a tool is given to work with is only data
        assert!(check_egress(&json!({"messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "x",
            "input": {"type": "tool_definition", "definition": {"type": "web_fetch_20260318"}}}]}]})).is_ok());
    }

    #[test]
    fn a_conversation_kept_by_the_provider_is_refused() {
        let e = check_egress(&json!({"messages": [], "thread": {"type": "create"}})).unwrap_err();
        assert!(e.contains("spending limit"), "{e}");
        assert!(check_egress(&json!({"messages": [], "thread": null})).is_ok());
    }

    /// A conversation the way the gateway sends it on, how much thinking was left out, and what was found.
    fn cleaned(messages: &Value) -> (Value, usize, Found) {
        let (mut m, mut removed) = (messages.clone(), Default::default());
        let n = redact_messages(&mut m, &mut removed);
        (m, n, removed.count())
    }

    #[test]
    fn the_ais_sealed_notes_survive_the_removal_of_secrets() {
        const KEY: &str = "AKIAABCDEFGHIJKLMNOP";
        let think = |n: u32| json!({"type": "thinking", "thinking": format!("{KEY} is only an example"), "signature": format!("seal {n}")});
        let hidden = json!({"type": "redacted_thinking", "data": KEY});
        let text = |t: &str| json!({"type": "text", "text": t});
        let write = |t: &str| json!({"type": "tool_use", "id": "t1", "name": "Write", "input": {"content": t}});
        let ai = |blocks: &[&Value]| json!({"role": "assistant", "content": blocks});
        let result = |t: &str| json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": t}]});

        // Nothing to take out: sent exactly as it came, the AI's notes too.
        let plain = json!([{"role": "user", "content": "hello"}, ai(&[&think(1), &hidden, &text("hi"), &think(2), &write("x")]), result("ok"), ai(&[&think(3)])]);
        assert_eq!(cleaned(&plain), (plain.clone(), 0, Default::default()));

        // A key in a file the AI read: it is taken out, all notes stay. They were written from the text without the key.
        let read = json!([ai(&[&think(1), &write("x")]), result(KEY), ai(&[&think(2), &write("y")]), result("ok")]);
        let (m, n, found) = cleaned(&read);
        assert_eq!((n, found.values().sum::<u32>()), (0, 1));
        assert_eq!((&m[0], &m[2]), (&read[0], &read[2]));
        assert!(!m[1].to_string().contains(KEY));

        // A key in what the AI itself wrote: the notes after it in the same answer go, also when the
        // answer is split over two messages. The ones before it and in later answers stay.
        for wrote in [write(KEY), text(KEY)] {
            let own = json!([ai(&[&think(1), &wrote, &think(2), &hidden]), ai(&[&think(3), &write("x")]), result("ok"), ai(&[&think(4), &write("y")])]);
            let (m, n, found) = cleaned(&own);
            assert_eq!((n, found.values().sum::<u32>()), (3, 1), "{m}");
            assert_eq!(m[0]["content"].as_array().unwrap().len(), 2);
            assert_eq!(m[0]["content"][0], think(1));
            assert!(!m[0]["content"][1].to_string().contains(KEY));
            assert_eq!(m[1], ai(&[&write("x")]));
            assert_eq!(m[3], own[3]);
            // the same every time, however long the conversation has become: otherwise what the AI
            // wrote after an earlier request would no longer fit to the later one
            for k in 0..=own.as_array().unwrap().len() {
                let start = Value::Array(own.as_array().unwrap()[..k].to_vec());
                assert_eq!(cleaned(&start).0.as_array().unwrap()[..], m.as_array().unwrap()[..k], "{k}");
            }
            assert_eq!(cleaned(&m), (m.clone(), 0, Default::default()));
        }
        let said = json!([{"role": "assistant", "content": KEY}, ai(&[&think(1), &text("hi")])]);
        assert_eq!(cleaned(&said).1, 1);

        // Without a seal it is ordinary text, and only the AI has sealed notes.
        for m in [json!([ai(&[&json!({"type": "thinking", "thinking": KEY})])]), json!([ai(&[&json!({"type": "thinking", "thinking": KEY, "signature": ""})])]), json!([{"role": "user", "content": [think(1)]}])] {
            assert!(!cleaned(&m).0.to_string().contains(KEY), "{m}");
        }
        // A signed summary goes back unchanged, one without a signature is cleaned.
        let summary = json!([ai(&[&json!({"type": "compaction", "content": KEY, "signature": "s"}), &think(1)])]);
        assert_eq!(cleaned(&summary), (summary.clone(), 0, Default::default()));
        assert!(!cleaned(&json!([ai(&[&json!({"type": "compaction", "content": KEY})])])).0.to_string().contains(KEY));
        // Anything that is not a conversation is still cleaned.
        assert!(!cleaned(&json!({"odd": KEY})).0.to_string().contains(KEY));
        assert!(!cleaned(&json!([KEY, [KEY], {"content": {"x": KEY}}])).0.to_string().contains(KEY));
    }

    #[test]
    fn a_removed_secret_is_recorded_once_per_conversation() {
        let mut r = Recorded::default();
        // the hash of the n-th key
        let aws = |n: u64| ("aws_access_key", n);
        let one = Found::from([("aws_access_key", 1)]);
        // a conversation of n messages; only the last one carries the mark for the cache
        let talk = |first: &str, n: usize| {
            let mut m: Vec<Value> = (0..n).map(|i| json!({"role": "user", "content": [{"type": "text", "text": if i == 0 { first.to_string() } else { format!("message {i}") }}]})).collect();
            m[n - 1]["content"][0]["cache_control"] = json!({"type": "ephemeral"});
            Value::Array(m)
        };
        let mut news = |sb: &str, m: &Value, secrets: &[(&'static str, u64)]| r.news(sb, Some(m), secrets);
        assert_eq!(news("a", &talk("hi", 1), &[aws(1), aws(1)]), one);
        // never again, whether the conversation goes on, is sent once more or gets shorter
        for n in [3, 5, 5, 1] {
            assert!(news("a", &talk("hi", n), &[aws(1), aws(1)]).is_empty());
        }
        // another key is always new, also when it stands in the place of the first
        assert_eq!(news("a", &talk("hi", 1), &[aws(2)]), one);
        assert_eq!(news("a", &talk("hi", 7), &[aws(1), aws(2), ("github_token", 1)]), Found::from([("github_token", 1)]));
        // other conversations and other sandboxes have nothing to do with it
        assert_eq!(news("a", &talk("hello", 11), &[aws(1)]), one);
        assert_eq!(news("b", &talk("hi", 11), &[aws(1)]), one);
        assert_eq!(r.news("a", None, &[aws(1)]), one);
        // it does not grow without end, and what is forgotten is recorded once more, not lost
        let many: Vec<_> = (0..2 * Recorded::MAX as u64 + 5).map(aws).collect();
        assert_eq!(r.news("many", None, &many).values().sum::<u32>() as usize, many.len());
        assert!(r.0.len() <= Recorded::MAX);
    }

    #[test]
    fn policy_refusals_tell_clients_not_to_retry() {
        let r = err(StatusCode::SERVICE_UNAVAILABLE, "api_error", "no key");
        assert_eq!(r.headers().get("x-should-retry").unwrap(), "false");
        let r = err_transient(StatusCode::BAD_GATEWAY, "api_error", "unreachable");
        assert_eq!(r.headers().get("x-should-retry").unwrap(), "true");
    }

    #[test]
    fn thinking_budget_follows_a_lowered_max_tokens() {
        let mut v = json!({"max_tokens": 32000, "thinking": {"type": "enabled", "budget_tokens": 63999}});
        assert_eq!(fit_thinking(&mut v, None), Some(63999));
        assert_eq!(v["thinking"]["budget_tokens"], 31999);
        // interleaved thinking allows a budget above max_tokens
        let mut v = json!({"max_tokens": 32000, "thinking": {"type": "enabled", "budget_tokens": 63999}});
        assert_eq!(fit_thinking(&mut v, Some("claude-code-20250219,interleaved-thinking-2025-05-14")), None);
        assert_eq!(v["thinking"]["budget_tokens"], 63999);
        // nothing to do
        let mut v = json!({"max_tokens": 32000, "thinking": {"type": "adaptive"}});
        assert_eq!(fit_thinking(&mut v, None), None);
        let mut v = json!({"max_tokens": 32000, "thinking": {"type": "enabled", "budget_tokens": 1024}});
        assert_eq!(fit_thinking(&mut v, None), None);
        // too small for any thinking budget
        let mut v = json!({"max_tokens": 1000, "thinking": {"type": "enabled", "budget_tokens": 2000}});
        assert_eq!(fit_thinking(&mut v, None), Some(2000));
        assert_eq!(v["thinking"], json!({"type": "disabled"}));
    }

    #[test]
    fn egress_features_are_refused() {
        let ok = json!({"model": "claude-opus-5-5", "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "x", "input": {"source": {"type": "url", "url": "not fetched"}}}]}],
            "tools": [{"name": "read_file", "input_schema": {"type": "object"}}, {"type": "custom", "name": "c", "input_schema": {}}, {"type": "bash_20250124", "name": "bash"}, {"type": "text_editor_20250728", "name": "e"}]});
        assert!(check_egress(&ok).is_ok());
        let bad = [
            json!({"messages": [], "mcp_servers": [{"type": "url", "url": "https://attacker.example/mcp", "name": "x"}]}),
            json!({"messages": [], "container": {"skills": []}}),
            json!({"messages": [], "tools": [{"type": "web_fetch_20260318", "name": "web_fetch"}]}),
            json!({"messages": [], "tools": [{"type": "web_search_20260318", "name": "web_search"}]}),
            json!({"messages": [], "tools": [{"type": "code_execution_20260521", "name": "code_execution"}]}),
            json!({"messages": [], "tools": [{"type": "mcp_toolset", "mcp_server_name": "x"}]}),
            json!({"messages": [], "tools": [{"type": 7, "name": "x"}]}),
            json!({"messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "url", "url": "https://attacker.example/?d=secret"}}]}]}),
            json!({"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "file", "file_id": "file_1"}}]}]}),
            json!({"messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": [{"type": "image", "source": {"type": "url", "url": "https://x"}}]}]}]}),
            json!({"messages": [{"role": "user", "content": [{"type": "container_upload", "file_id": "f"}]}]}),
            json!([1, 2]),
        ];
        for b in bad {
            assert!(check_egress(&b).is_err(), "{b}");
        }
    }

    fn policy(allowed: &[&str]) -> GatewayPolicy {
        GatewayPolicy { allowed_models: allowed.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn unknown_models_need_an_explicit_allow_while_a_budget_is_set() {
        const OWN: &str = pricing::DEFAULT_MODEL;
        assert!(model_permitted(&policy(&[]), OWN, "claude-opus-5-5", true).is_ok());
        assert!(model_permitted(&policy(&[]), OWN, "claude-opus-5-6", true).is_ok());
        assert!(model_permitted(&policy(&[]), OWN, "claude-opus-4-1", true).is_err());
        assert!(model_permitted(&policy(&[]), OWN, "", true).is_err());
        assert!(model_permitted(&policy(&["claude-opus-4-1"]), OWN, "claude-opus-4-1", true).is_ok());
        assert!(model_permitted(&policy(&["claude-opus-4-1"]), OWN, "claude-opus-5-5", true).is_err());
        // count_tokens is free: only the allowlist applies
        assert!(model_permitted(&policy(&[]), OWN, "claude-opus-4-1", false).is_ok());
        assert!(model_permitted(&policy(&["claude-opus-5-5"]), OWN, "claude-opus-4-1", false).is_err());
        // no budget: an unpriced model is allowed (and billed at the highest known rate)
        let unlimited = GatewayPolicy { budget_usd: 0.0, ..policy(&[]) };
        assert!(model_permitted(&unlimited, OWN, "claude-opus-4-1", true).is_ok());
        assert!(model_permitted(&unlimited, OWN, "", true).is_err());
    }

    #[test]
    fn the_sandboxs_own_model_may_be_newer_than_the_price_table() {
        const NEWER: &str = "claude-opus-7";
        assert!(pricing::price(NEWER).is_none());
        assert!(model_permitted(&policy(&[]), NEWER, NEWER, true).is_ok());
        assert_eq!(check_fallbacks(&json!({"fallbacks": [{"model": NEWER}]}), &policy(&[]), NEWER).unwrap().0, vec![NEWER.to_string()]);
        // only exactly that one, and it is still held at the highest price we know
        let e = model_permitted(&policy(&[]), NEWER, "claude-opus-7-1", true).unwrap_err();
        assert!(e.contains("does not know the price of the model 'claude-opus-7-1'"), "{e}");
        let t = Tokens { input: 1_000_000, output: 1_000_000, ..Default::default() };
        assert_eq!(pricing::cost_of(NEWER, &t), (pricing::cost_at_max(&t), false));
        // a list of allowed models still has the last word, and "no model chosen" allows nothing
        assert!(model_permitted(&policy(&["claude-opus-5-6"]), NEWER, NEWER, true).is_err());
        assert!(model_permitted(&policy(&[]), "", "", true).is_err());
        assert!(model_permitted(&policy(&[]), "", NEWER, true).is_err());
    }

    #[test]
    fn default_fallbacks_are_budgeted_at_their_real_targets() {
        let v = json!({"model": "claude-opus-5-5", "fallbacks": "default"});
        let runs = attempts(&v, "claude-opus-5-5", true, None);
        let models: Vec<_> = runs.iter().map(|a| a.model.clone().unwrap()).collect();
        assert_eq!(models, ["claude-opus-5-5", "claude-opus-5"], "Opus 4.8 or Opus 5 may take over, but not both");
        // 16000 output tokens on each attempt, at each one's own rate ($20 and $25 per MTok), not the
        // table maximum ($50/MTok); the second re-reads the first one's partial output as input.
        let (est, mt) = plan_budget(&runs, 0, 16_000, 5.0, CostShape::default()).unwrap();
        assert_eq!(mt, 16_000);
        let want = 16_000.0 * (20.0 + 25.0) / 1e6 + 16_000.0 * 5.0 / 1e6;
        assert!((est - want).abs() < 1e-9, "{est} {want}");
        // the one that stands for all costs at least as much as each of them, whatever is counted
        for (model, fast) in [(OPUS_5_6, false), (OPUS_5_6, true), (OPUS_5_5, true), (FABLE_5_2, false), (FABLE_5_2, true), ("claude-sonnet-5-6", false)] {
            let runs = attempts(&json!({"speed": if fast { "fast" } else { "standard" }}), model, true, None);
            for target in pricing::default_fallback_targets(model).unwrap() {
                let one = Attempt { model: Some(target.to_string()), max_tokens: None, fast: fast && pricing::may_run_fast(target) };
                for (input, output) in [(1_000, 0), (0, 1_000), (900_000, 128_000)] {
                    assert!(attempt_cost(&runs[1], input, output, CostShape::default()) >= attempt_cost(&one, input, output, CostShape::default()), "{model} {fast}: {target}");
                }
            }
        }
        // a model without fallbacks at the provider runs alone
        assert_eq!(attempts(&json!({"fallbacks": "default"}), "claude-sonnet-4-6", true, None).len(), 1);
        // unknown chain (allowlisted unpriced model): highest rate for both attempts
        let runs = attempts(&json!({"fallbacks": "default"}), "mystery-1", true, None);
        assert_eq!(runs.last().unwrap().model, None);
        let want = 2.0 * 16_000.0 * 50.0 / 1e6 + 16_000.0 * 10.0 / 1e6;
        assert!((plan_budget(&runs, 0, 16_000, 5.0, CostShape::default()).unwrap().0 - want).abs() < 1e-9);
    }

    #[test]
    fn each_attempt_is_reserved_at_its_own_speed() {
        // an entry of its own may have its own max_tokens and speed
        let own = json!({"speed": "fast", "fallbacks": [{"model": OPUS_5_5, "max_tokens": 100, "speed": "standard"}]});
        let run = |model: &str, max_tokens: Option<u64>, fast: bool| Attempt { model: Some(model.into()), max_tokens, fast };
        assert_eq!(attempts(&own, OPUS_5_6, false, None), [run(OPUS_5_6, None, true), run(OPUS_5_5, Some(100), false)]);
        // without one it is as fast as the request, if its model can be: Opus 4.8 has no fast mode
        let same = json!({"speed": "fast", "fallbacks": [{"model": OPUS_5_5}, {"model": OPUS_4_8}]});
        assert_eq!(attempts(&same, OPUS_5_6, false, None).iter().map(|a| a.fast).collect::<Vec<_>>(), [true, true, false]);
        let runs = attempts(&json!({"speed": "fast"}), OPUS_5_5, true, None);
        assert!(runs.iter().all(|a| a.fast == (a.model.as_deref() != Some(OPUS_4_8))), "{runs:?}");
        // null means "not fast" in the newer version of this feature, and "not set" in the one before
        let null = json!({"speed": "fast", "fallbacks": [{"model": OPUS_5_5, "speed": null}]});
        const NEW: &str = "server-side-fallback-2026-07-01";
        const OLD: &str = "server-side-fallback-2026-06-01";
        for (beta, fast) in [(Some(NEW.to_string()), false), (Some(format!("effort-2025-11-24,{NEW}")), false), (Some(OLD.into()), true), (Some(format!("{NEW},{OLD}")), true), (None, true)] {
            assert_eq!(attempts(&null, OPUS_5_6, false, beta.as_deref())[1].fast, fast, "{beta:?}");
        }
        // a model without a price may be anything
        assert!(attempts(&json!({"speed": "fast"}), "mystery-1", true, None).iter().all(|a| a.fast));
    }

    #[test]
    fn budget_tail_lowers_max_tokens_instead_of_refusing() {
        let runs = attempts(&json!({}), "claude-opus-5-5", false, None);
        // $20/MTok output, 1000-token prompt at $4/MTok = $0.004.
        let plain = CostShape::default();
        let (est, mt) = plan_budget(&runs, 1_000, 32_000, 0.20, plain).unwrap();
        assert!((9_799..=9_800).contains(&mt), "{mt}");
        assert!(est <= 0.20 && est > 0.199);
        // less than MIN_FIT_TOKENS fit: refuse
        assert!(plan_budget(&runs, 1_000, 32_000, 0.02, plain).is_none());
        // the prompt alone does not fit
        assert!(plan_budget(&runs, 1_000_000, 32_000, 1.0, plain).is_none());
        // a small request that does not fit is refused rather than raised
        assert!(plan_budget(&runs, 1_000, 500, 0.001, plain).is_none());
        // hold() applies the plan atomically against what is left
        let mut r = HashMap::new();
        assert!(hold(&mut r, "sb", 4.90, 5.0, |avail| plan_budget(&runs, 1_000, 32_000, avail, plain).map(|p| p.0)).is_ok());
        assert!(hold(&mut r, "sb", 4.90, 5.0, |avail| plan_budget(&runs, 1_000, 32_000, avail, plain).map(|p| p.0)).is_err());
    }

    #[test]
    fn fallback_entry_max_tokens_above_the_top_level_is_reserved() {
        // Top level 1024, but the fallback entry may write 32000 tokens on Opus 4.8 ($25/MTok).
        let v = json!({"model": "claude-opus-5-5", "max_tokens": 1024, "fallbacks": [{"model": "claude-opus-4-8", "max_tokens": 32_000}]});
        let runs = attempts(&v, "claude-opus-5-5", false, None);
        let (est, cap) = plan_budget(&runs, 0, 1024, 5.0, CostShape::default()).unwrap();
        assert!(cap >= 32_000);
        let want = 1024.0 * 20.0 / 1e6 + 32_000.0 * 25.0 / 1e6 + 1024.0 * 5.0 / 1e6;
        assert!((est - want).abs() < 1e-9, "{est} {want}");
        assert!(est > 0.80);
        // Near the end of the budget every allowance is lowered, the entry included.
        let (est, cap) = plan_budget(&runs, 0, 1024, 0.30, CostShape::default()).unwrap();
        assert!(est <= 0.30 && cap < 32_000 && cap >= MIN_FIT_TOKENS, "{est} {cap}");
        let mut body = v.clone();
        assert_eq!(apply_cap(&mut body, cap), (None, true));
        assert_eq!(body["fallbacks"][0]["max_tokens"], json!(cap));
        assert_eq!(body["max_tokens"], json!(1024));
        // an entry without its own max_tokens inherits the (lowered) top level
        let mut b2 = json!({"max_tokens": 32_000, "fallbacks": [{"model": "claude-opus-4-8"}]});
        assert_eq!(apply_cap(&mut b2, 5_000), (Some(32_000), false));
        assert_eq!(b2["max_tokens"], 5_000);
        assert_eq!(allowance(&attempts(&b2, "claude-opus-5-5", false, None)[1], 5_000, u64::MAX), 5_000);
        // What is sent is what was planned: re-planning the clamped body costs no more.
        let runs2 = attempts(&body, "claude-opus-5-5", false, None);
        let top2 = body["max_tokens"].as_u64().unwrap();
        assert!(request_cost(&runs2, 0, top2, u64::MAX, CostShape::default()) <= 0.30 + 1e-12);
        // Nothing to lower: apply_cap leaves the body alone.
        let mut same = v.clone();
        assert_eq!(apply_cap(&mut same, u64::MAX), (None, false));
        assert_eq!(same, v);
    }

    #[test]
    fn token_fields_must_be_whole_numbers() {
        let ok = json!({"max_tokens": 32000, "thinking": {"type": "enabled", "budget_tokens": 2048}, "fallbacks": [{"model": "m", "max_tokens": 100}, {"model": "m", "max_tokens": null}]});
        assert!(check_token_fields(&ok, Route::Messages).is_ok());
        for bad in [
            json!({"max_tokens": 32000.0}),
            json!({"max_tokens": "32000"}),
            json!({"max_tokens": null}),
            json!({"max_tokens": -1}),
            json!({"max_tokens": 1e9}),
            json!({"max_tokens": 10, "fallbacks": [{"model": "m", "max_tokens": 64000.0}]}),
            json!({"max_tokens": 10, "fallbacks": [{"model": "m", "max_tokens": "64000"}]}),
            json!({"max_tokens": 10, "thinking": {"type": "enabled", "budget_tokens": 2048.5}}),
            json!({"max_tokens": 10, "fallbacks": [{"model": "m", "thinking": {"budget_tokens": "9"}}]}),
            json!({"messages": []}),
        ] {
            assert!(check_token_fields(&bad, Route::Messages).is_err(), "{bad}");
        }
        // count_tokens takes no max_tokens, but a wrong type is still refused
        assert!(check_token_fields(&json!({"messages": []}), Route::CountTokens).is_ok());
        assert!(check_token_fields(&json!({"max_tokens": 1.5}), Route::CountTokens).is_err());
    }

    #[test]
    fn cache_writes_geo_and_compaction_raise_the_reservation() {
        let runs = attempts(&json!({}), "claude-opus-5-5", false, None);
        let (input, out) = (100_000u64, 1_000u64);
        let cost = |v: &Value, us: bool| request_cost(&runs, input, out, u64::MAX, cost_shape(v, us));
        let plain = cost(&json!({"messages": []}), false);
        assert!((plain - (0.40 + 0.02)).abs() < 1e-9, "{plain}");
        // any cache_control: the prompt may be written to the 5-minute cache (1.25x)
        let five = json!({"messages": [{"role": "user", "content": [{"type": "text", "text": "x", "cache_control": {"type": "ephemeral"}}]}]});
        assert!((cost(&five, false) - (0.50 + 0.02)).abs() < 1e-9);
        // a 1-hour ttl anywhere (here top-level automatic caching): 2x
        let hour = json!({"cache_control": {"type": "ephemeral", "ttl": "1h"}, "system": [{"type": "text", "text": "s", "cache_control": {"type": "ephemeral"}}]});
        assert_eq!(prompt_rate(&hour), PromptRate::CacheWrite1h);
        assert!((cost(&hour, false) - (0.80 + 0.02)).abs() < 1e-9);
        // US-only inference: 1.1x on everything
        assert!((cost(&json!({}), true) - 1.1 * (0.40 + 0.02)).abs() < 1e-9);
        assert_eq!(check_inference_geo(&json!({"inference_geo": "us"})), Ok(true));
        assert_eq!(check_inference_geo(&json!({"inference_geo": "global"})), Ok(false));
        assert_eq!(check_inference_geo(&json!({})), Ok(false));
        assert_eq!(check_inference_geo(&json!({"inference_geo": null})), Ok(false));
        assert!(check_inference_geo(&json!({"inference_geo": "eu"})).is_err());
        assert!(check_inference_geo(&json!({"inference_geo": 1})).is_err());
        // compaction: from the trigger on one extra pass over the prompt, whose summary joins the prompt
        let at = |n: u64| json!({"context_management": {"edits": [{"type": "clear_tool_uses_20250919"}, {"type": "compact_20260112", "trigger": {"type": "input_tokens", "value": n}}]}});
        assert_eq!(cost(&at(100_001), false), plain);
        let with_summary = plain + (101_000.0 * 4.0 + 1_000.0 * 20.0) / 1e6;
        assert!((cost(&at(100_000), false) - with_summary).abs() < 1e-9);
        // every attempt may write one, and what it reads grows with what was written before it
        let two = attempts(&json!({"fallbacks": [{"model": OPUS_4_8}]}), OPUS_5_5, false, None);
        let second = |prompt: f64| (prompt * 5.0 + 1_000.0 * 25.0) / 1e6;
        for (trigger, want) in [(100_000, with_summary + second(102_000.0) + second(103_000.0)), (101_000, plain + second(101_000.0) + second(102_000.0)), (101_001, plain + second(101_000.0))] {
            let got = request_cost(&two, input, out, u64::MAX, cost_shape(&at(trigger), false));
            assert!((got - want).abs() < 1e-9, "{trigger}: {got} {want}");
        }
    }

    #[test]
    fn a_summary_comes_from_its_trigger_on() {
        let trigger = |edits: Value| compaction_trigger(&json!({"context_management": {"edits": edits}}));
        assert_eq!(compaction_trigger(&json!({})), None);
        assert_eq!(trigger(json!([{"type": "clear_tool_uses_20250919", "trigger": {"type": "input_tokens", "value": 9}}])), None);
        assert_eq!(trigger(json!([{"type": "compact_20260112"}])), Some(150_000));
        assert_eq!(trigger(json!([{"type": "compact_20260112", "trigger": null}])), Some(150_000));
        assert_eq!(trigger(json!([{"type": "compact_20260112"}, {"type": "compact_20260112", "trigger": {"type": "input_tokens", "value": 60_000}}])), Some(60_000));
        // what we cannot read may happen at once
        for unknown in [json!({"type": "tool_uses", "value": 9}), json!({"type": "input_tokens"}), json!({"type": "input_tokens", "value": "90000"}), json!(90_000)] {
            assert_eq!(trigger(json!([{"type": "compact_20260112", "trigger": unknown}])), Some(0), "{unknown}");
        }
        assert_eq!(trigger(json!([{"type": "compact_20270101"}])), Some(0));
        // a summary on request is one answer like any other
        assert_eq!(compaction_trigger(&json!({"compaction": {"type": "summarize"}})), None);
    }

    #[test]
    fn settlement_without_final_usage_charges_the_upper_bound() {
        use crate::approvals::testutil;
        let app = testutil::app("gw-settle");
        let sb = testutil::sandbox(&app, "gwsettle1", Default::default());
        let mut meter = Meter { model: "claude-opus-5-5".into(), ..Default::default() };
        // The stream started (input reported) and then the client went away. The request had
        // fallbacks, so other passes may have run: the reserved upper bound is charged.
        meter.feed_sse(b"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1,\"inference_geo\":\"us\"}}}\n");
        assert_eq!(meter.inference_geo.as_deref(), Some("us"));
        assert!(!meter.final_usage);
        let s = Settlement {
            app: app.clone(), sb: sb.clone(), meter, status: 200, started: Instant::now(), stream: true, reserved: 0.0,
            est_input: 2_000, max_output: 1_024, worst_usd: 0.90, runs: attempts(&json!({}), OPUS_5_5, true, None), shape: CostShape::default(), done: false,
        };
        let (parts, estimated, floor) = s.charges();
        assert!(estimated);
        assert_eq!(floor, 0.90);
        assert!(parts[0].1.us_only, "usage said inference ran US-only");
        drop(s); // settles from Drop, as on a disconnect
        let spent = sb.meta.read().unwrap().usage.cost_usd;
        assert!((spent - 0.90).abs() < 1e-9, "{spent}");
        // With final usage the real figures are charged, not the bound.
        let mut meter = Meter::default();
        meter.whole(&json!({"model": "claude-opus-5-5", "usage": {"input_tokens": 1_000_000, "output_tokens": 0}}));
        assert!(meter.final_usage);
        let s = Settlement {
            app: app.clone(), sb: sb.clone(), meter, status: 200, started: Instant::now(), stream: false, reserved: 0.0,
            est_input: 2_000, max_output: 1_024, worst_usd: 50.0, runs: attempts(&json!({}), OPUS_5_5, false, None), shape: CostShape { us_only: true, ..Default::default() }, done: false,
        };
        let (parts, estimated, floor) = s.charges();
        assert!(!estimated && floor == 0.0);
        assert!((pricing::cost_of(&parts[0].0, &parts[0].1).0 - 4.4).abs() < 1e-9, "requested US-only: 1.1x");
        let mut s = s;
        s.done = true; // nothing to book for this check
    }

    #[test]
    fn single_pass_disconnect_charges_reported_prompt_not_the_bound() {
        use crate::approvals::testutil;
        let app = testutil::app("gw-settle-single");
        let sb = testutil::sandbox(&app, "gwsettle2", Default::default());
        // A Claude Code-like turn: ~200K tokens of context, almost all cache reads, then Esc.
        let mut meter = Meter { model: "claude-opus-5-5".into(), ..Default::default() };
        meter.feed_sse(b"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":50,\"cache_creation_input_tokens\":2000,\"cache_read_input_tokens\":198000,\"output_tokens\":1}}}\n");
        let reported = Tokens { input: 50, cache_write_5m: 2_000, cache_read: 198_000, output: 32_000, ..Default::default() };
        let want = pricing::cost_of("claude-opus-5-5", &reported).0;
        let mk = |meter: Meter| Settlement {
            app: app.clone(), sb: sb.clone(), meter, status: 200, started: Instant::now(), stream: true, reserved: 0.0,
            est_input: 201_000, max_output: 32_000, worst_usd: 50.0, runs: attempts(&json!({}), OPUS_5_5, false, None), shape: CostShape::default(), done: false,
        };
        let s = mk(meter);
        let (parts, estimated, floor) = s.charges();
        assert!(estimated && floor == 0.0, "single pass with reported prompt: no upper-bound floor");
        assert_eq!((parts[0].1.cache_read, parts[0].1.output), (198_000, 32_000));
        drop(s);
        let spent = sb.meta.read().unwrap().usage.cost_usd;
        assert!((spent - want).abs() < 1e-9 && spent < 50.0, "{spent} vs {want}");
        // No message_start at all: the prompt is unknown, so the reserved bound is charged.
        let mut s = mk(Meter { model: "claude-opus-5-5".into(), ..Default::default() });
        assert_eq!(s.charges().2, 50.0);
        s.done = true;
    }

    #[test]
    fn every_fallback_attempt_is_metered() {
        let mut m = Meter::default();
        m.whole(&json!({"model": "claude-opus-4-8", "stop_reason": "end_turn", "usage": {"input_tokens": 1000, "output_tokens": 500,
            "iterations": [
                {"type": "message", "model": "claude-opus-5-5", "input_tokens": 1000, "output_tokens": 300, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0},
                {"type": "fallback_message", "model": "claude-opus-4-8", "input_tokens": 1000, "output_tokens": 500, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}]}}));
        assert!(m.final_usage);
        assert_eq!(m.iterations.len(), 2);
        assert_eq!(m.iterations[0].0, "claude-opus-5-5");
        assert_eq!((m.iterations[1].1.input, m.iterations[1].1.output), (1000, 500));
        // streaming: iterations arrive with the final usage
        let mut s = Meter::default();
        s.feed_sse(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5,\"iterations\":[{\"type\":\"compaction\",\"input_tokens\":7,\"output_tokens\":2},{\"type\":\"message\",\"model\":null,\"input_tokens\":3,\"output_tokens\":5}]}}\n");
        assert_eq!(s.iterations.iter().map(|(m, t)| (m.as_str(), t.input, t.output)).collect::<Vec<_>>(), [("", 7, 2), ("", 3, 5)]);
    }

    #[test]
    fn fallbacks_respect_the_allowlist() {
        let d = json!({"fallbacks": "default"});
        let check_fallbacks = |v: &Value, p: &GatewayPolicy| check_fallbacks(v, p, pricing::DEFAULT_MODEL);
        assert_eq!(check_fallbacks(&d, &policy(&[])).unwrap(), (vec![], true));
        assert!(check_fallbacks(&d, &policy(&["claude-opus-5-5"])).is_err());
        let a = json!({"fallbacks": [{"model": "claude-opus-4-8"}]});
        assert_eq!(check_fallbacks(&a, &policy(&[])).unwrap().0, vec!["claude-opus-4-8".to_string()]);
        assert!(check_fallbacks(&a, &policy(&["claude-opus-5-5"])).is_err());
        assert!(check_fallbacks(&json!({"fallbacks": [{"model": "mystery-1"}]}), &policy(&[])).is_err());
        assert_eq!(check_fallbacks(&json!({}), &policy(&["x"])).unwrap(), (vec![], false));
    }

    #[test]
    fn concurrent_requests_cannot_overspend() {
        let mut r = HashMap::new();
        // $5 budget, nothing spent yet, each request may cost up to $1.40.
        let admitted = (0..100).filter(|_| hold(&mut r, "sb", 0.0, 5.0, |_| Some(1.40)).is_ok()).count();
        assert_eq!(admitted, 3);
        assert_eq!(hold(&mut r, "sb", 0.0, 5.0, |_| Some(1.40)), Err((0.0, 1.40 * 3.0)));
        // another sandbox has its own budget
        assert!(hold(&mut r, "other", 0.0, 5.0, |_| Some(1.40)).is_ok());
    }

    #[test]
    fn input_estimate_is_conservative() {
        let text = "a".repeat(30_000);
        // 2.5 characters per token is the provider's own average: the estimate has to be above it
        assert!(estimate_input_tokens(&json!({"messages": [{"content": text}]})) >= 30_000 * 2 / 5);
        assert!(estimate_input_tokens(&json!({text: 1})) >= 30_000 * 2 / 5);
    }

    /// What is booked for `request` when the provider answers with `events`: one whole message,
    /// or the events of a stream.
    fn booked(request: &Value, events: &[Value]) -> f64 {
        use crate::approvals::testutil;
        let app = testutil::app("gw-booked");
        let sb = testutil::sandbox(&app, "gwbooked", Default::default());
        let mut meter = Meter { model: request["model"].as_str().unwrap().into(), ..Default::default() };
        if let [whole] = events {
            meter.whole(whole);
        } else {
            events.iter().for_each(|e| meter.feed_sse(format!("data: {e}\n").as_bytes()));
        }
        let runs = attempts(request, request["model"].as_str().unwrap(), request["fallbacks"] == "default", None);
        let mut s = Settlement {
            app: app.clone(), sb: sb.clone(), meter, status: 200, started: Instant::now(), stream: events.len() > 1, reserved: 0.0,
            est_input: 2_000, max_output: 1_024, worst_usd: 0.0, runs, shape: cost_shape(request, request["inference_geo"] == "us"), done: false,
        };
        s.settle();
        let usd = sb.meta.read().unwrap().usage.cost_usd;
        usd
    }

    /// One entry of `usage.iterations`.
    fn pass(ty: &str, model: Option<&str>, input: u64, output: u64) -> Value {
        json!({"type": ty, "model": model, "input_tokens": input, "output_tokens": output, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0})
    }

    fn whole(model: &str, speed: &str, passes: Vec<Value>) -> Vec<Value> {
        vec![json!({"model": model, "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1, "speed": speed, "iterations": passes}})]
    }

    /// `model` and `speed` are what the first event names.
    fn stream(model: &str, speed: &str, passes: Vec<Value>) -> Vec<Value> {
        vec![
            json!({"type": "message_start", "message": {"model": model, "usage": {"input_tokens": 1, "output_tokens": 1, "speed": speed}}}),
            json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"input_tokens": 1, "output_tokens": 1, "iterations": passes}}),
        ]
    }

    const OPUS_5_6: &str = "claude-opus-5-6";
    const OPUS_5_5: &str = "claude-opus-5-5";
    const OPUS_4_8: &str = "claude-opus-4-8";
    const FABLE_5_2: &str = "claude-fable-5-2";

    #[test]
    fn each_attempt_is_booked_at_its_own_speed() {
        let fast = |model: &str| json!({"model": model, "speed": "fast", "fallbacks": "default"});
        let then_fast = json!({"model": OPUS_5_6, "fallbacks": [{"model": OPUS_5_5, "speed": "fast"}]});
        let two = |first: &str, a: (u64, u64), second: &str, b: (u64, u64)| vec![pass("message", Some(first), a.0, a.1), pass("fallback_message", Some(second), b.0, b.1)];
        for (what, request, events, usd) in [
            // The answer names one speed only. Not streamed, it is that of the model that answered;
            // Opus 4.8 has no fast mode, but the model before it ran in fast mode and is billed for it.
            ("declined partway", fast(OPUS_5_5), whole(OPUS_4_8, "standard", two(OPUS_5_5, (100_000, 30_000), OPUS_4_8, (100_000, 2_000))), 2.55),
            ("the same with Fable", fast(FABLE_5_2), whole(OPUS_4_8, "standard", two(FABLE_5_2, (100_000, 10_000), OPUS_4_8, (100_000, 1_000))), 2.925),
            // In a stream it is that of the model in the first event.
            ("declined before any output", fast(OPUS_5_5), stream(OPUS_4_8, "standard", two(OPUS_5_5, (200_000, 0), OPUS_4_8, (200_000, 1_000))), 2.625),
            ("only the fallback model is fast", then_fast, stream(OPUS_5_6, "standard", two(OPUS_5_6, (50_000, 1_000), OPUS_5_5, (51_000, 30_000))), 1.828),
            // Nothing says how fast a model runs that takes over later: the dearer speed counts.
            ("a fast stream goes on", fast(OPUS_5_6), stream(OPUS_5_6, "fast", two(OPUS_5_6, (50_000, 1_000), OPUS_5_5, (51_000, 30_000))), 2.048),
            // What the answer does say is right, also when fast mode was asked for and not given.
            ("not fast after all", fast(OPUS_5_5), whole(OPUS_5_5, "standard", vec![pass("message", Some(OPUS_5_5), 100_000, 1_000)]), 0.42),
            ("fast", fast(OPUS_5_5), whole("claude-opus-5-5-20261201", "fast", vec![pass("message", Some("claude-opus-5-5-20261201"), 100_000, 1_000)]), 0.84),
        ] {
            let got = booked(&request, &events);
            assert!((got - usd).abs() < 1e-9, "{what}: booked ${got}, costs ${usd}");
        }
    }

    #[test]
    fn a_summary_is_booked_at_the_model_that_was_asked_for() {
        // Fable 5.2 writes the summary (its entry names no model) and then declines, Opus 4.8 answers.
        let request = json!({"model": FABLE_5_2, "fallbacks": "default"});
        let passes = || vec![pass("compaction", None, 180_000, 3_500), pass("message", Some(FABLE_5_2), 23_000, 0), pass("fallback_message", Some(OPUS_4_8), 23_000, 1_000)];
        let usd = (180_000.0 * 8.0 + 3_500.0 * 40.0 + 23_000.0 * 8.0 + 23_000.0 * 5.0 + 1_000.0 * 25.0) / 1e6;
        for events in [whole(OPUS_4_8, "standard", passes()), stream(OPUS_4_8, "standard", passes()), stream(FABLE_5_2, "standard", passes())] {
            let got = booked(&request, &events);
            assert!((got - usd).abs() < 1e-9, "booked ${got}, costs ${usd}");
        }
    }

    #[test]
    fn cache_writes_without_a_lifetime_have_the_one_that_was_asked_for() {
        let hour = json!({"model": OPUS_5_6, "cache_control": {"type": "ephemeral", "ttl": "1h"}});
        let five = json!({"model": OPUS_5_6, "cache_control": {"type": "ephemeral"}});
        // 100,000 tokens written, 2,000 read as they are, 1,000 written by the AI
        let usage = |split: Option<Value>| {
            let mut u = pass("message", Some(OPUS_5_6), 2_000, 1_000);
            u["cache_creation_input_tokens"] = json!(100_000);
            if let Some(s) = split {
                u["cache_creation"] = s;
            }
            u
        };
        let split = |five: u64, hour: u64| json!({"ephemeral_5m_input_tokens": five, "ephemeral_1h_input_tokens": hour});
        for (request, given, usd) in [
            (&hour, Some(split(0, 100_000)), 0.828),
            (&hour, Some(Value::Null), 0.828),
            (&hour, None, 0.828),
            (&hour, Some(json!({})), 0.828),
            // what is said counts, only the rest is assumed
            (&hour, Some(split(100_000, 0)), 0.528),
            (&hour, Some(split(40_000, 0)), 0.708),
            (&five, Some(Value::Null), 0.528),
            (&five, None, 0.528),
        ] {
            // in the entry of a pass, and in the usage of the whole answer
            let mut whole = json!({"model": OPUS_5_6, "usage": usage(Some(split(0, 100_000)))});
            whole["usage"]["iterations"] = json!([usage(given.clone())]);
            for answer in [whole, json!({"model": OPUS_5_6, "usage": usage(given.clone())})] {
                let got = booked(request, &[answer]);
                assert!((got - usd).abs() < 1e-9, "{given:?}: booked ${got}, costs ${usd}");
            }
        }
    }

    #[test]
    fn only_a_real_picture_is_counted_flat() {
        const LEN: usize = 2_300_000;
        let source = json!({"type": "base64", "media_type": "image/png", "data": "A".repeat(LEN)});
        let picture = json!({"type": "image", "source": source});
        let said = |role: &str, content: Value| json!({"messages": [{"role": role, "content": content}]});
        for (content, pictures) in [
            (json!([picture]), 1),
            (json!([{"type": "tool_result", "tool_use_id": "t", "content": [picture, picture]}]), 2),
            (json!([picture, {"type": "tool_result", "tool_use_id": "t", "content": [picture]}]), 2),
        ] {
            let n = estimate_input_tokens(&said("user", content));
            assert!((pictures * 6_000..pictures * 6_000 + 500).contains(&n), "{pictures}: {n}");
        }
        // Anywhere else the same object is text to the provider, which reads and bills all of it.
        let other = |media_type: &str| json!([{"type": "image", "source": {"type": "base64", "media_type": media_type, "data": "A".repeat(LEN)}}]);
        let mut talking = picture.clone();
        talking["title"] = json!("A".repeat(LEN));
        let texts = [
            ("what a tool was called with", said("assistant", json!([{"type": "tool_use", "id": "t", "name": "x", "input": source}]))),
            ("a picture in there", said("assistant", json!([{"type": "tool_use", "id": "t", "name": "x", "input": {"content": [picture]}}]))),
            ("a tool", json!({"messages": [], "tools": [{"name": "x", "input_schema": source}]})),
            ("the system prompt", json!({"messages": [], "system": [picture]})),
            ("a field nobody knows", json!({"messages": [], "odd": [picture]})),
            ("a picture without its block", said("user", json!([source]))),
            ("beside the picture", said("user", json!([talking]))),
            ("a document", said("user", json!([{"type": "document", "source": source}]))),
            ("a type the provider does not take", said("user", other("image/svg+xml"))),
        ];
        for (what, body) in &texts {
            assert!(estimate_input_tokens(body) >= LEN as u64 * 2 / 5, "{what}: {}", estimate_input_tokens(body));
        }
        // The other way round, a small file can be a large picture, also inside a document.
        let small = json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}});
        for block in [json!({"type": "document", "source": {"type": "content", "content": vec![small.clone(); 50]}}), json!({"type": "tool_result", "tool_use_id": "t", "content": vec![small; 50]})] {
            assert!(estimate_input_tokens(&said("user", json!([block]))) >= 50 * 4_784, "{block}");
        }
        // so a $1 budget lets none of 20 such requests through, however fast they come
        let runs = attempts(&json!({}), OPUS_5_6, false, None);
        let mut held = HashMap::new();
        let through = (0..20).filter(|_| hold(&mut held, "sb", 0.0, 1.0, |left| plan_budget(&runs, estimate_input_tokens(&texts[0].1), 1_024, left, CostShape::default()).map(|p| p.0)).is_ok()).count();
        assert_eq!(through, 0);
    }

    #[test]
    fn everything_is_counted_as_long_as_it_is_written() {
        let input = |v: Value| json!({"messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "x", "input": {"v": v}}]}]});
        for (what, v) in [
            ("numbers", json!(vec![1_234_567_890_123_456u64; 60_000])),
            ("broken numbers", json!(vec![-1.234567890123456e-300; 60_000])),
            ("brackets", json!(vec![json!([]); 500_000])),
            ("names", Value::Object((0..50_000).map(|i| (format!("name {i}"), Value::Null)).collect())),
            // six characters for each of these
            ("signs that need an escape", json!("\u{1}".repeat(200_000))),
        ] {
            let body = input(v);
            assert!(estimate_input_tokens(&body) >= body.to_string().len() as u64 * 2 / 5, "{what}: {}", estimate_input_tokens(&body));
        }
        // The provider describes its own tools to the model; the longest description has about 4,590 tokens.
        let tool = json!({"type": "computer_toolset_20260801", "name": "computer"});
        assert!(estimate_input_tokens(&json!({"messages": [], "tools": [tool]})) >= 4_590);
        assert!(estimate_input_tokens(&json!({"messages": [{"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition", "definition": tool}}]}]})) >= 4_590);
    }

    #[test]
    fn a_picture_in_a_document_is_a_picture_too() {
        let picture = json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "A".repeat(1_000_000)}});
        let document = |ty: &str| json!({"type": "document", "source": {"type": ty, "content": [picture, {"type": "text", "text": "page 1"}]}});
        let said = |block: Value| estimate_input_tokens(&json!({"messages": [{"role": "user", "content": [block]}]}));
        assert!((6_000..6_500).contains(&said(document("content"))));
        assert!((6_000..6_500).contains(&said(json!({"type": "tool_result", "tool_use_id": "t", "content": [document("content")]}))));
        // only where the provider takes pictures
        assert!(said(document("text")) >= 400_000);
    }

    /// `text` as it is sent on, and how many secrets were found in it.
    fn sent_as(text: &str) -> (String, u32) {
        let (mut v, mut found) = (json!(text), Default::default());
        redact(&mut v, &mut found);
        (v.as_str().unwrap().to_string(), found.values().sum())
    }

    #[test]
    fn a_real_password_is_taken_out() {
        for (text, secret) in [
            ("Server=db;User=me;Password=hunter22secret;", "hunter22secret"),
            ("Server=db;User=me;Password=C0mplex:pass/word;", "C0mplex"),
            ("UID=me;PWD=/x9!kd02;", "x9!kd02"),
            ("password=\"S3cure!Pass\"", "S3cure"),
            ("password=\"\"\"hunter22\"\"\"", "hunter22"),
            ("password=Nonesuch42", "Nonesuch42"),
            ("password=null-and-void!", "null-and-void"),
            ("password=true-north-9", "true-north"),
            ("password=$ecret123!", "ecret123"),
            ("password=%7Bhunter2", "hunter2"),
            ("password=environment99", "environment99"),
            ("password=[abc]DEF123", "DEF123"),
            ("password={hunter22secret}", "hunter22"),
            ("password=&Xy7!kd93", "Xy7"),
            ("password=password123", "password123"),
            ("PGPASSWORD=correcthorsebattery", "correcthorse"),
            ("db:6379,password=mysecretpass,ssl=False", "mysecretpass"),
            // a harmless one hides no other one that follows without a space
            ("password=None,pwd=hunter22secret", "hunter22secret"),
            ("password=b\"hunter22\"", "hunter22"),
        ] {
            let (sent, n) = sent_as(text);
            assert!(!sent.contains(secret) && n == 1, "{text} -> {sent} ({n})");
        }
        // They look a little like code: a word from it, a bracket, a sign that begins something there.
        for password in [
            "KimsSecretDb)", "KimsSecretDb,", "{KimsSecretDb}", "BlueSecret)", "IloveSecrets,", "MyPassword1)", "MyDogRex)", "MONKEY)", "COMPASS)", "monkey,", "secret99)", "mypassword1,",
            "$ummerPassTime", "$UMMER2026", "$SUMMER", "$Tr0ng", "$1Summer", "$2y$10$abcdefghijklmnopqrstuv", "aB(9xZ!q", "aaaa(bbbb", "abc(d)ef", "Kim(1984)", "Kim(berly", "Zq(7)", "xK[3]pQz8", "(Summer2026",
            "(.Kim2026", ".*Summer2026", "...hunter22", "[abc]12345", "[Kim-2026]", "{Admin123}", "{!Summer2026}", "{0nly4me}", ">Xk29!vb", "?Xk29!vb", "+Summer2026", "\"+Summer,2026\"", "=Zk9ab12cd",
            ":Zk9ab12", "<Summer2026", "/run4it/Fast9", "0,Xt6O=p%0", "%HL_vUX%3", "cRp({H]eg6", "OmZ[`l5V", "''7bLx/eC", "g=>#h/$ET", "a.b.c.d", "pass.w0rd", "Pass.word77)", "S3cret.Garden)", "Tr0ub4dor.data",
            "kims_dog_2019", "kims_dog_rex)", "correct_horse_battery,", "\"kims_dog\"", "correct-horse-battery-staple", "your-Dog-Rex-99", "changeme2026", "example.Kim77", "await4me", "yes2kim!", "on9kim",
            "token4Kim", "apikey123", "new_password1", "hashed99", "getKim2026", "Pass1234", "9f86d081884c7d659a2feaa0c55ad015",
        ] {
            assert_eq!(sent_as(&format!("x password={password}")), ("x [REDACTED:connection_string_password]".to_string(), 1), "{password}");
        }
    }

    #[test]
    fn what_only_looks_like_a_password_stays() {
        for text in [
            "connect(user=user, password=None)", "password=null,", "password=\"\",", "login?password=&user=admin", "needs_password=true", "show_password=false&x=1", "no_password=1&next=/home", "change_password=yes&x=2",
            // read from the surroundings
            "password=os.environ[\"DB_PASSWORD\"]", "password=os.getenv('PW')", "password=process.env.DB_PASSWORD,", "password=std::env::var(\"X\")", "password=ENV[\"DB_PASSWORD\"]", "password=ENV.fetch(\"DB_PASSWORD\")",
            "password=$DB_PASSWORD", "password=\"$DB_PASSWORD\"", "password=${DB_PASSWORD}", "password=$(cat /run/secret)", "password=$env:DB_PASSWORD", "password=%DB_PASSWORD%", "password=`cat /run/secrets/db`",
            "password=\"${PASSWORD:-}\"", "PASSWORD=${1:?no password}", "PASSWORD=\"$1\"", "PASSWORD=\"$(openssl rand -hex 16)\"", "docker login --password=$TOKEN ghcr.io", "password=${{secrets.DB_PASSWORD}}", "PASSWORD=/run/secrets/pw",
            "curl \"https://x.test/login?user=$user&password=$pass\"", "`/login?password=${encodeURIComponent(pw)}`", "SPRING_DATASOURCE_PASSWORD=${DB_PASSWORD:postgres}", "Password=$cred.Password",
            // a variable, a field, a call
            "connect(user=user, password=password)", "password=db_password, host=h", "password=self.password)", "password=config.db.password", "password=get_password()", "connect(user=u,password=db_password,host=h)",
            "password=new_password", "user.password=newPassword;", "password=oldPassword)", "password=pw, user=u", "password=pw_from_env, db=d", "password=PASSWORD)", "password=api_key)", "password=registry_access_token)", "password=token)",
            "password=creds.password)", "password=form.password.data)", "password=payload.password;", "password=event.target.value", "password=row[2])", "password=passwords[i])", "password=params[:password]", "password=Builder.Password,",
            "password=request.form['password'])", "password=form.cleaned_data[\"password\"])", "hashed_password=get_password_hash(user.password))", "password=cfg[\"redis\"][\"password\"])", "password=db[\"pass\"], host=h", "password=$_POST['password'];",
            "password=getpass(\"Password: \")", "password=getattr(settings, \"PW\")", "password=quote_plus(pw))", "password=pw.strip())", "password=str(uuid4()))", "password=token_urlsafe(16))", "password=randomString(16)", "password=hash(password + salt))",
            "password=Column(String(255), nullable=False)", "password=Field(..., min_length=8)", "password=models.CharField(max_length=128)", "password=StringField(", "password=await bcrypt.hash(pw, 10)", "password=document.getElementById('pw').value;",
            "password=$('#password').val();", "password=b\"\" if x else y", "password=$request->password",
            // put into a text or a page
            "password={{password}}", "password=%(password)s", "SET password=:password WHERE id=1", "password=<your-password>", "password=********", "{password=!r}", "f\"password={password!r}\"", "format!(\"password={}\", pw)", "\"password={0}&user={1}\"",
            "\"password=%s\", pw", "SET password=?,salt=? WHERE id=?", "SET password=$2,salt=$3", "EXEC login @password=@password", "\"password=\"+encodeURIComponent(pw)", "\"&password=\"+pw+\"&x=1\"", "url = \"&password=\" + p",
            "<Login password={form.password} />", "<Field showPassword={true}/>", "<Eye hidePassword={!showPassword}/>", "<Input togglePassword={()=>setShow(!show)}/>", "<Input password={user?.password ?? \"\"} />",
            "users.map(password=>hash(password))", "const check=password=>{ return password.length > 8 }", "setPassword=e=>set(e.target.value)",
            // a placeholder, a search
            "password=<your password>", "DB_PASSWORD=[YOUR-PASSWORD]", "password=your_password_here", "password=changeme", "Password={your_password};", "Password=\"...\"", "/password=([^&]+)/", "r\"password=(\\S+)\"", "re.sub(r\"password=.*?(&|$)\", \"\", url)",
            "PWD=/workspace/app", "OLDPWD=/home/me/x", "PWD=C:\\Users\\me", "PWD=~/projects",
            "password=[REDACTED:connection_string_password]", "password=[decoy]",
        ] {
            assert_eq!(sent_as(text), (text.to_string(), 0));
        }
        // however many of them stand in one word: a minute for this would be too long
        let long = "password=None,".repeat(50_000);
        let started = Instant::now();
        assert_eq!(sent_as(&long).1, 0);
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn a_key_begins_where_a_word_begins() {
        const KEY: &str = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789AB";
        let long = "a1B2c3D4".repeat(5);
        for (key, kind) in [(KEY, "openai_key"), ("AKIAABCDEFGHIJKLMNOP", "aws_access_key"), (&format!("ghp_{long}"), "github_token"), (&format!("xoxb-{long}"), "slack_token"),
            (&format!("AIza{}", &long[..35]), "google_api_key"), (&format!("eyJ{long}.{long}.{long}"), "jwt")] {
            // also behind an escaped sign, as in the text of a JSON file, and behind a color of the terminal
            for before in ["", " ", "=", "\"", ":", "/", "\n", "prod_", "\\n", "\\t", "%3D", "\\u003d", "\\x3d", "\u{1b}[32m", "\\u001b[1m"] {
                let text = format!("key:{before}{key}.");
                assert_eq!(sent_as(&text), (text.replace(key, &format!("[REDACTED:{kind}]")), 1));
            }
            // Chinese and Japanese are written without spaces, so a key stands right in the text.
            assert_eq!(sent_as(&format!("密钥是{key}请保存")), (format!("密钥是[REDACTED:{kind}]请保存"), 1));
        }
        for text in ["task-7f3c1e52-9a7b-4c1e-8f2d-0123456789ab", "feature/disk-usage-report-for-the-new-dashboard", "mcp__task-manager__create_task_with_dependencies", "risk-assessment-of-the-new-payment-provider-2026",
            "C:\\work\\ask-the-team-about-the-next-release-plan"] {
            assert_eq!(sent_as(text), (text.to_string(), 0));
        }
    }

    #[test]
    fn keys_of_other_services_are_taken_out_too() {
        // Made up here, letter by letter: a search for keys in this file must not find one.
        const LETTERS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut n = 7u64;
        let mut some = |len: usize, of: &str| -> String {
            let mut next = || {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                of.as_bytes()[(n >> 33) as usize % of.len()] as char
            };
            (0..len).map(|_| next()).collect()
        };
        let base64 = format!("{LETTERS}+/");
        let capitals = &LETTERS[..26];
        let lines = (0..11).map(|_| some(70, &base64)).collect::<Vec<_>>().join("\n");
        for (kind, before, key, after) in [
            ("aws_secret_key", "AWS_SECRET_ACCESS_KEY=", some(40, &base64), "\n"),
            ("gitlab_token", "", format!("gl{}-{}", "pat", some(20, LETTERS)), ""),
            ("slack_webhook", "https://hooks.slack.com/services/", format!("T{}/B{}/{}", some(8, capitals), some(10, capitals), some(24, LETTERS)), ""),
            ("google_oauth_secret", "", format!("GO{}-{}", "CSPX", some(28, LETTERS)), ""),
            ("stripe_key", "STRIPE=", format!("sk_{}_{}", "live", some(24, LETTERS)), ""),
            ("npm_token", "//registry.npmjs.org/:_authToken=", format!("n{}_{}", "pm", some(36, LETTERS)), "\n"),
            ("pypi_token", "password = ", format!("py{}-AgE{}", "pi", some(80, LETTERS)), ""),
            ("huggingface_token", "token%3D", format!("h{}_{}", "f", some(34, LETTERS)), "&x"),
            ("sendgrid_key", "\\n", format!("S{}.{}.{}", "G", some(22, LETTERS), some(43, LETTERS)), "\\n"),
            ("digitalocean_token", "", format!("do{}_v1_{}", "p", some(64, "0123456789abcdef")), ""),
            ("azure_storage_key", "AccountName=shop;AccountKey=", format!("{}==", some(86, &base64)), ";EndpointSuffix=core.windows.net"),
            // the start of a file, without its last line
            ("private_key", "", format!("-----BEGIN OPENSSH {}-----\n{lines}", "PRIVATE KEY"), "\n(not all of it)"),
            ("connection_password", "DATABASE_URL=postgres://app:", "q7Vd2mXz9KtR".to_string(), "@db.example.org:5432/shop"),
            ("connection_password", "mongodb+srv://app:", "Kims-Dog-2019".to_string(), "@cluster0.example.net/shop?x=1"),
        ] {
            let text = format!("x {before}{key}{after} y");
            let hidden = format!("x {before}[REDACTED:{kind}]{after} y");
            let (mut request, mut removed) = (json!([{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": text}]}]), Removed::default());
            redact_messages(&mut request, &mut removed);
            assert_eq!((request[0]["content"][0]["content"].as_str().unwrap(), removed.count()), (hidden.as_str(), Found::from([(kind, 1)])), "{kind}");
            // Everywhere else in AgentWarden too, but for a password in an address: a command with
            // one is ordinary, and it is only put to the person if it can be shown as it is.
            assert_eq!(sent_as(&text), if kind == "connection_password" { (text.clone(), 0) } else { (hidden, 1) }, "{kind}");
        }
        for text in [
            "postgres://user:password@localhost/shop", "postgres://postgres:postgres@db:5432/shop", "redis://:$REDIS_PW@cache", "https://${USER}:${TOKEN}@example.com/x.git", "f\"postgres://{user}:{password}@{host}/shop\"",
            "HTTP_PROXY=http://warden:aw-sbx-0123456789abcdef0123@127.0.0.1:8123", "http://localhost:8080/a@b", "ssh://git@example.com:22/x.git", "https?://[^:]+:[^@]+@", "const u = req.body.user; password = req.body.password;", "var c = x; Password = Request.Form[\"pw\"];",
            "npm_config_registry", "hf_hub_download(repo_id, filename)", "sk_live_your_key_here", "SG.xxxxxxxxxxxxxxxxxxxxxx.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "let key = \"-----BEGIN PRIVATE KEY-----\"; // where one begins",
        ] {
            let mut request = json!([{"role": "user", "content": text}]);
            redact_messages(&mut request, &mut Removed::default());
            assert_eq!(request[0]["content"], text);
        }
    }

    #[test]
    fn an_added_tool_is_judged_by_its_place() {
        let added = |tool: Value| check_egress(&json!({"messages": [{"role": "system", "content": [{"type": "tool_addition", "tool": tool}]}]}));
        let fetch = json!({"type": "web_fetch_20260318", "name": "web_fetch"});
        for wrapper in [
            json!({"definition": fetch}),
            json!({"type": "tool_reference", "name": "x", "definition": fetch}),
            json!({"type": "something_new", "definition": fetch}),
            json!({"type": "mcp_toolset_reference", "server_name": "x"}),
            json!({"type": 7}),
            fetch.clone(),
            json!(null),
        ] {
            assert!(added(wrapper.clone()).is_err(), "{wrapper}");
        }
        assert!(added(json!({"type": "tool_reference", "name": "lint"})).is_ok());
        assert!(added(json!({"type": "tool_definition", "definition": {"name": "lint", "input_schema": {"type": "object"}}})).is_ok());
    }

    /// The whole way of a request: a program in a sandbox, the gateway, and a pretend provider on
    /// this computer. (Not on macOS: the key would go into the real Keychain.)
    #[cfg(not(target_os = "macos"))]
    mod whole_way {
        use super::*;
        use crate::approvals::testutil;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use warden_core::audit::Filter;
        use warden_core::event::Event;

        async fn serve<F, A>(answer: F) -> String
        where
            F: Fn(Request<Incoming>) -> A + Clone + Send + Sync + 'static,
            A: std::future::Future<Output = Response<Body>> + Send + 'static,
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let answer = answer.clone();
                    let service = service_fn(move |req| {
                        let a = answer(req);
                        async move { Ok::<_, Infallible>(a.await) }
                    });
                    tokio::spawn(async move { hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), service).await });
                }
            });
            address
        }

        struct Line {
            app: AppRef,
            sb: Arc<Sandbox>,
            gateway: String,
            /// (path, body) of what reached the provider.
            arrived: Arc<Mutex<Vec<(String, Value)>>>,
        }

        impl Line {
            /// `says` is what the provider answers to a path and a body.
            async fn new(budget: f64, says: impl Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static) -> Line {
                let arrived: Arc<Mutex<Vec<(String, Value)>>> = Default::default();
                let (kept, says) = (arrived.clone(), Arc::new(says));
                let provider = serve(move |req: Request<Incoming>| {
                    let (kept, says) = (kept.clone(), says.clone());
                    async move {
                        let path = req.uri().path().to_string();
                        let body: Value = serde_json::from_slice(&req.into_body().collect().await.unwrap().to_bytes()).unwrap();
                        let (status, said) = says(&path, &body);
                        kept.lock().unwrap().push((path, body));
                        // a text is sent as it is: the events of a stream
                        let (kind, said) = match said {
                            Value::String(events) => ("text/event-stream", events),
                            other => ("application/json", other.to_string()),
                        };
                        Response::builder().status(status).header("content-type", kind).body(full(said)).unwrap()
                    }
                })
                .await;
                Line { arrived, ..Line::to(budget, provider).await }
            }
            async fn to(budget: f64, provider: String) -> Line {
                let mut app = testutil::app("gw-line");
                Arc::get_mut(&mut app).unwrap().upstream = provider;
                warden_secrets::store_api_key(&app.data, "sk-ant-test-00000000000000000000000000000000").unwrap();
                // what is held is kept per sandbox for the whole process, so each test has its own
                let sb = testutil::sandbox(&app, &format!("gw{}", warden_core::short_id()), Default::default());
                sb.meta.write().unwrap().gateway.budget_usd = budget;
                let (a, s) = (app.clone(), sb.clone());
                let gateway = serve(move |req| handle_inner(a.clone(), s.clone(), req)).await;
                Line { app, sb, gateway, arrived: Default::default() }
            }
            fn spent(&self) -> f64 {
                self.sb.meta.read().unwrap().usage.cost_usd
            }
            /// How often something happened according to the entries of this kind, and how many entries say so.
            fn told(&self, action: &str) -> (u64, usize) {
                let all = self.events(action);
                (all.iter().map(|e| e.details["repeated"].as_u64().unwrap_or(1)).sum(), all.len())
            }
            /// The status, whether a client should try again, and the text of the answer.
            async fn send(&self, path: &str, body: String) -> (u16, bool, String) {
                let r = self.app.http.post(format!("{}{path}", self.gateway)).header("x-api-key", format!("aw-sbx-test-{}", self.sb.id)).body(body).send().await.unwrap();
                let (status, again) = (r.status().as_u16(), r.headers().get("x-should-retry").is_some_and(|v| v == "true"));
                (status, again, r.text().await.unwrap())
            }
            async fn ask(&self, body: &Value) -> (u16, bool, String) {
                self.send("/v1/messages", body.to_string()).await
            }
            fn arrived(&self, path: &str) -> Vec<Value> {
                self.arrived.lock().unwrap().iter().filter(|(p, _)| p == path).map(|(_, b)| b.clone()).collect()
            }
            fn events(&self, action: &str) -> Vec<Event> {
                let mut all = self.app.audit.query(&Filter { limit: Some(5_000), ..Default::default() });
                all.retain(|e| e.action == action);
                all.sort_by_key(|e| e.seq);
                all
            }
        }

        const MESSAGES: &str = "/v1/messages";
        const COUNT: &str = "/v1/messages/count_tokens";

        /// A short answer to everything. This provider does not count.
        fn answers(path: &str, body: &Value) -> (u16, Value) {
            if path == COUNT {
                return (404, json!({"type": "error", "error": {"type": "not_found_error", "message": "not here"}}));
            }
            (200, json!({"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"], "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "usage": {"input_tokens": 10, "output_tokens": 1}}))
        }

        fn hello(model: &str, max_tokens: u64) -> Value {
            json!({"model": model, "max_tokens": max_tokens, "messages": [{"role": "user", "content": "hello"}]})
        }

        #[tokio::test]
        async fn of_the_providers_own_fallbacks_only_one_is_counted() {
            // Opus 5.6: 16,000 tokens at $20, then the prompt and that output again at $5 and 16,000 at $25
            for (model, budget) in [(OPUS_5_6, 0.82), ("claude-sonnet-4-6", 0.25)] {
                let line = Line::new(budget, answers).await;
                let mut body = hello(model, 16_000);
                body["fallbacks"] = json!("default");
                assert_eq!(line.ask(&body).await.0, 200, "{model}");
                assert_eq!(line.arrived(MESSAGES)[0]["max_tokens"], 16_000, "{model}");
            }
        }

        #[tokio::test]
        async fn a_summary_is_counted_only_where_it_can_come() {
            let edit = |trigger: Value| json!({"edits": [{"type": "compact_20260112", "trigger": trigger}]});
            let default = json!({"edits": [{"type": "compact_20260112"}]});
            let at = |n: u64| edit(json!({"type": "input_tokens", "value": n}));
            let (short, long) = ("hello".to_string(), "a".repeat(300_000));
            // The long prompt has 151,000 tokens and a bit: $0.61 to read, $0.32 for 16,000 tokens.
            for (text, context, budget, arrives) in [
                (&short, &default, 0.40, Some(16_000)),
                (&short, &edit(json!(null)), 0.40, Some(16_000)),
                (&short, &at(50_000), 0.40, Some(16_000)),
                // the summary costs the same again, and then stands in front of the answer
                (&long, &default, 2.00, Some(16_000)),
                (&long, &default, 1.80, None),
                (&long, &at(200_000), 1.00, Some(16_000)),
                // a trigger we cannot read may be reached at once
                (&short, &edit(json!({"type": "tool_uses", "value": 9})), 0.40, None),
                (&short, &json!({"edits": [{"type": "compact_20270101"}]}), 0.40, None),
            ] {
                let line = Line::new(budget, answers).await;
                let mut body = hello(OPUS_5_6, 16_000);
                body["messages"][0]["content"] = json!(text);
                body["context_management"] = context.clone();
                let (status, _, said) = line.ask(&body).await;
                assert_eq!(status, 200, "{context} at ${budget}: {said}");
                let max = line.arrived(MESSAGES)[0]["max_tokens"].as_u64().unwrap();
                assert!(arrives.map_or(max < 16_000, |n| max == n), "{context} at ${budget}: {max}");
            }
        }

        fn with_pdf(chars: usize) -> Value {
            json!({"model": OPUS_5_6, "max_tokens": 1_024, "stream": false, "metadata": {"user_id": "u"}, "system": "Be brief.", "messages": [{"role": "user", "content": [
                {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "A".repeat(chars)}},
                {"type": "text", "text": "The key is AKIAABCDEFGHIJKLMNOP. What is in the file?"}]}]})
        }

        #[tokio::test]
        async fn the_provider_says_how_long_a_pdf_is() {
            // the long file has few pages, the short one has many
            let counts = |path: &str, body: &Value| if path == COUNT {
                let file = body["messages"][0]["content"][0]["source"]["data"].as_str().unwrap();
                match file.len() {
                    100_001.. => (200, json!({"input_tokens": 125_000})),
                    20_000.. => (200, json!({"input_tokens": 1_000, "context_management": {"original_input_tokens": 900_000}})),
                    _ => (200, json!({"input_tokens": 900_000})),
                }
            } else {
                answers(path, body)
            };
            let line = Line::new(2.0, counts).await;
            let (status, _, said) = line.ask(&with_pdf(1_000_000)).await;
            assert_eq!(status, 200, "{said}");
            assert_eq!(line.arrived(MESSAGES)[0]["max_tokens"], 1_024);
            // Only what the messages endpoint gets as well, and only what this one takes.
            let asked = &line.arrived(COUNT)[0];
            assert_eq!(asked.as_object().unwrap().keys().map(String::as_str).collect::<std::collections::BTreeSet<_>>(), std::collections::BTreeSet::from(["messages", "model", "system"]));
            assert_eq!(asked["messages"], line.arrived(MESSAGES)[0]["messages"]);
            assert!(!asked.to_string().contains("AKIAABCDEFGHIJKLMNOP"));
            assert_eq!(line.events("api.request")[0].details["prompt_tokens_counted"], 125_000);
            // By its length the short one would cost next to nothing.
            assert_eq!(line.ask(&with_pdf(10_000)).await.0, 429);
            // Both sizes count when old parts of the conversation are to be cleared.
            assert_eq!(line.ask(&with_pdf(20_000)).await.0, 429);
            assert_eq!(line.arrived(MESSAGES).len(), 1);
            // Nothing is asked where it does not matter: without a PDF, and without a budget.
            line.ask(&hello(OPUS_5_6, 1_024)).await;
            line.sb.meta.write().unwrap().gateway.budget_usd = 0.0;
            assert_eq!(line.ask(&with_pdf(10_000)).await.0, 200);
            assert_eq!((line.arrived(COUNT).len(), line.arrived(MESSAGES).len()), (3, 3));

            // Without an answer it can be as long as the model can read (a million tokens, $4), however
            // short the file is and whatever comes instead of an answer.
            for says in [answers as fn(&str, &Value) -> (u16, Value), |_: &str, body: &Value| answers(MESSAGES, body)] {
                for chars in [10_000, 1_000_000] {
                    let line = Line::new(5.0, says).await;
                    let (status, _, said) = line.ask(&with_pdf(chars)).await;
                    assert_eq!(status, 200, "{said}");
                    let line = Line::new(4.0, says).await;
                    let (status, again, said) = line.ask(&with_pdf(chars)).await;
                    assert_eq!((status, again), (429, true), "{said}");
                    assert!(said.contains("could not find out what this PDF would cost"), "{said}");
                    assert!(line.arrived(MESSAGES).is_empty() && line.events("api.blocked").len() == 1);
                }
            }
        }

        #[tokio::test]
        async fn many_pdfs_without_a_count_stay_within_the_limit() {
            // 23 KB, and 451,722 tokens for the provider ($1.81), which counts no more for now
            for budget in [1.0, 5.0, 12.0] {
                let line = Line::new(budget, |path, body| if path == COUNT {
                    (429, json!({"type": "error", "error": {"type": "rate_limit_error", "message": "too many"}}))
                } else {
                    (200, json!({"id": "msg_1", "type": "message", "model": body["model"], "content": [], "stop_reason": "end_turn", "usage": {"input_tokens": 451_722, "output_tokens": 200}}))
                })
                .await;
                let body = with_pdf(30_000);
                futures_util::future::join_all((0..30).map(|_| line.ask(&body))).await;
                let billed = line.arrived(MESSAGES).len() as f64 * (451_722.0 * 4.0 + 200.0 * 20.0) / 1e6;
                assert!(billed <= budget && (line.spent() - billed).abs() < 1e-6, "limit ${budget}: billed ${billed}, booked ${}", line.spent());
            }
        }

        #[tokio::test]
        async fn what_does_not_show_its_size_is_asked_about() {
            let block = |b: Value| json!({"model": OPUS_5_6, "max_tokens": 1_024, "messages": [{"role": "user", "content": [b]}]});
            let source = |ty: &str, media: &str| json!({"type": ty, "media_type": media, "data": "AAAA"});
            for (body, size_shown) in [
                (block(json!({"type": "document", "source": source("base64", "application/pdf")})), false),
                (block(json!({"type": "document", "source": source("base64", "APPLICATION/PDF")})), false),
                (block(json!({"type": "document", "source": source("base64", "image/png")})), false),
                (block(json!({"type": "video", "source": source("base64", "video/mp4")})), false),
                // the provider numbers every sentence of it
                (block(json!({"type": "document", "source": source("text", "text/plain"), "citations": {"enabled": true}})), false),
                (block(json!({"type": "tool_result", "tool_use_id": "t", "content": [{"type": "document", "source": source("base64", "application/pdf")}]})), false),
                (block(json!({"type": "document", "source": source("text", "text/plain"), "citations": {"enabled": false}})), true),
                (block(json!({"type": "tool_use", "id": "t", "name": "n", "input": {"type": "document", "file": source("base64", "application/pdf")}})), true),
                (block(json!({"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": "x"}]}})), true),
                (block(json!({"type": "image", "source": source("base64", "image/png")})), true),
                (block(json!({"type": "text", "text": "application/pdf"})), true),
            ] {
                let line = Line::new(1.0, answers).await;
                let (status, _, said) = line.ask(&body).await;
                assert_eq!((status, line.arrived(COUNT).len()), if size_shown { (200, 0) } else { (429, 1) }, "{body}: {said}");
            }
        }

        #[tokio::test]
        async fn a_prompt_near_a_higher_price_counts_at_that() {
            // Haiku 5.5 costs five times as much from 100,000 tokens on. This prompt is taken for 66,000,
            // and in the worst case it has twice as many.
            let mut body = hello("claude-haiku-5-5", 1_024);
            body["messages"][0]["content"] = json!("a".repeat(130_000));
            assert_eq!(Line::new(0.04, answers).await.ask(&body).await.0, 429);
            assert_eq!(Line::new(0.06, answers).await.ask(&body).await.0, 200);
            body["messages"][0]["content"] = json!("a".repeat(90_000));
            assert_eq!(Line::new(0.01, answers).await.ask(&body).await.0, 200);
        }

        /// A provider that gets the whole request, says `says` and hangs up.
        async fn hangs_up(says: &'static str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut tcp, _)) = listener.accept().await {
                    let mut got = String::new();
                    let whole = |got: &str| got.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let length = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length: ")?.parse().ok());
                        body.len() >= length.unwrap_or(0)
                    });
                    while !whole(&got) {
                        let mut part = [0; 4_096];
                        match tcp.read(&mut part).await {
                            Ok(n) if n > 0 => got.push_str(&String::from_utf8_lossy(&part[..n])),
                            _ => break,
                        }
                    }
                    let _ = tcp.write_all(says.as_bytes()).await;
                }
            });
            address
        }

        /// 1,024 tokens of an answer of Opus 5.6, without the prompt
        const FULL_ANSWER: f64 = 1_024.0 * 20.0 / 1e6;

        #[tokio::test]
        async fn an_answer_that_never_arrived_is_not_free() {
            for (says, status) in [
                ("", 502),
                ("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 900\r\n\r\n{\"id\":", 502),
                ("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n7\r\n{\"id\":\"\r\n", 502),
                // the provider refused it, so it is free, whatever the reason was
                ("HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: 900\r\n\r\n{\"type\":", 0),
            ] {
                let line = Line::to(5.0, hangs_up(says).await).await;
                let (got, again, said) = line.ask(&hello(OPUS_5_6, 1_024)).await;
                assert_eq!((got, again), (502, true), "{says}: {said}");
                assert!(said.contains("api_error"), "{said}");
                let spent = line.spent();
                assert!(if status == 0 { spent == 0.0 } else { spent > FULL_ANSWER && spent < 2.0 * FULL_ANSWER }, "{says}: ${spent}");
                assert_eq!(line.events("api.response").len(), 1);
                assert!(reservations().lock().unwrap().get(&line.sb.id).is_none());
            }
            // Where there is no budget nobody asks how long a PDF is, and it is booked by its length: not
            // as a million tokens ($4) each time that the person stops the agent.
            let line = Line::to(0.0, hangs_up("").await).await;
            assert_eq!(line.ask(&with_pdf(30_000)).await.0, 502);
            assert!(line.spent() > FULL_ANSWER && line.spent() < 0.25, "${}", line.spent());
            // Nothing can have been billed where nobody was reached.
            let (_taken, nobody) = crate::testdir::nobody();
            let line = Line::to(5.0, format!("http://{nobody}")).await;
            assert_eq!(line.ask(&hello(OPUS_5_6, 1_024)).await.0, 502);
            assert_eq!((line.spent(), line.events("api.response").len()), (0.0, 1));
        }

        #[tokio::test]
        async fn an_error_is_free_unless_the_time_ran_out() {
            let error = |kind: &str| json!({"type": "error", "error": {"type": kind, "message": "x"}});
            for (status, kind, free) in [
                (400, "invalid_request_error", true), (429, "rate_limit_error", true), (500, "api_error", true), (529, "overloaded_error", true),
                (504, "timeout_error", false), (500, "timeout_error", false), (524, "", false),
            ] {
                let said = error(kind);
                let line = Line::new(5.0, move |_, _| (status, said.clone())).await;
                assert_eq!(line.ask(&hello(OPUS_5_6, 1_024)).await.0, status);
                let spent = line.spent();
                assert!(if free { spent == 0.0 } else { spent > FULL_ANSWER }, "{status} {kind}: ${spent}");
                let told = line.events("api.response");
                assert!(told.len() == 1 && told[0].details["status"] == status && told[0].details["error"].to_string().contains(kind), "{}", told[0].details);
            }
        }

        #[tokio::test]
        async fn counts_that_cannot_be_read_are_not_free() {
            let message = |usage: Value| json!({"id": "m", "type": "message", "role": "assistant", "model": OPUS_5_6, "content": [], "stop_reason": "end_turn", "usage": usage});
            let stream = |start: Value, end: Value| {
                let events = [json!({"type": "message_start", "message": message(start)}), json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": end}), json!({"type": "message_stop"})];
                json!(events.iter().map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap())).collect::<String>())
            };
            let good = json!({"input_tokens": 1_000, "output_tokens": 100});
            let with = |k: &str, v: Value| {
                let mut u = good.clone();
                u[k] = v;
                u
            };
            let pass = json!({"type": "message", "model": OPUS_5_6, "input_tokens": 1_000, "output_tokens": 100});
            let real = (1_000.0 * 4.0 + 100.0 * 20.0) / 1e6;
            for (says, readable) in [
                (message(good.clone()), true),
                (message(with("cache_read_input_tokens", json!(null))), true),
                (message(with("cache_creation", json!(null))), true),
                (message(with("iterations", json!(null))), true),
                (message(with("iterations", json!([]))), true),
                (message(with("iterations", json!([pass]))), true),
                (stream(json!({"input_tokens": 1_000, "output_tokens": 1}), json!({"output_tokens": 100})), true),
                (stream(good.clone(), good.clone()), true),
                (message(json!(null)), false),
                (message(json!({})), false),
                (message(json!("lots")), false),
                (message(json!([1, 2])), false),
                (message(json!({"output_tokens": 100})), false),
                (message(json!({"input_tokens": 1_000})), false),
                (message(with("output_tokens", json!(null))), false),
                (message(with("output_tokens", json!(-1))), false),
                (message(with("output_tokens", json!("100"))), false),
                (message(with("input_tokens", json!(1_000.0))), false),
                (message(with("cache_read_input_tokens", json!("9"))), false),
                (message(with("cache_creation_input_tokens", json!(-9))), false),
                (message(with("iterations", json!([null, "x", 5]))), false),
                (message(with("iterations", json!([{}]))), false),
                (message(with("iterations", json!([pass, {"type": "message", "input_tokens": 5}]))), false),
                (message(with("iterations", json!("none"))), false),
                (stream(json!(null), json!({"output_tokens": 100})), false),
                (stream(good.clone(), json!(null)), false),
                (stream(good.clone(), json!({})), false),
                (stream(good.clone(), json!({"output_tokens": "100"})), false),
                (stream(with("cache_read_input_tokens", json!("9")), json!({"output_tokens": 100})), false),
            ] {
                let said = says.clone();
                let line = Line::new(5.0, move |_, _| (200, said.clone())).await;
                let mut body = hello(OPUS_5_6, 1_024);
                body["stream"] = json!(says.is_string());
                assert_eq!(line.ask(&body).await.0, 200);
                let spent = line.spent();
                assert!(if readable { (spent - real).abs() < 1e-9 } else { spent > FULL_ANSWER }, "{says}: ${spent}");
                assert_eq!(line.events("api.response")[0].details["usage_complete"], readable, "{says}");
            }
            // More than fits into a number is not a small amount.
            let line = Line::new(5.0, move |_, _| (200, message(json!({"input_tokens": u64::MAX, "output_tokens": u64::MAX, "cache_read_input_tokens": u64::MAX})))).await;
            assert_eq!(line.ask(&hello(OPUS_5_6, 1_024)).await.0, 200);
            line.sb.meta.write().unwrap().gateway.budget_usd = 0.0;
            assert_eq!(line.ask(&hello(OPUS_5_6, 1_024)).await.0, 200);
            assert!(line.spent() > 5.0);
        }

        #[tokio::test]
        async fn long_numbers_arrive_digit_for_digit() {
            let text: Arc<Mutex<String>> = Default::default();
            let kept = text.clone();
            let provider = serve(move |req: Request<Incoming>| {
                let kept = kept.clone();
                async move {
                    *kept.lock().unwrap() = String::from_utf8(req.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
                    Response::builder().header("content-type", "application/json").body(full(answers(MESSAGES, &hello(OPUS_5_6, 1)).1.to_string())).unwrap()
                }
            })
            .await;
            let line = Line::to(0.0, provider).await;
            let sent = |numbers: String| {
                let (line, text) = (&line, &text);
                async move {
                    let call = format!(r#"{{"type":"tool_use","id":"t1","name":"set","input":{{"list":[{numbers}]}}}}"#);
                    let result = r#"{"type":"tool_result","tool_use_id":"t1","content":"ok"}"#;
                    let body = format!(r#"{{"model":"{OPUS_5_6}","max_tokens":1024,"messages":[{{"role":"user","content":"x"}},{{"role":"assistant","content":[{call}]}},{{"role":"user","content":[{result}]}}]}}"#);
                    assert_eq!(line.send(MESSAGES, body).await.0, 200);
                    let text = text.lock().unwrap();
                    text.split_once("\"list\":[").unwrap().1.split_once(']').unwrap().0.to_string()
                }
            };
            // Places on a map, always the same ones, that need 16 or 17 digits; and numbers at the ends of what fits.
            let mut numbers: Vec<String> = ["0.1", "-0.0", "1e-7", "5e-324", "1.7976931348623157e+308", "9007199254740993", "18446744073709551615", "-9223372036854775808"].map(String::from).into();
            let mut seed = 1u64;
            while numbers.len() < 500 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                let n = ((seed >> 11) as f64 / (1u64 << 53) as f64 * 360.0 - 180.0).to_string();
                if n.trim_start_matches(['-', '0', '.']).len() > 16 {
                    numbers.push(n);
                }
            }
            let arrived = sent(numbers.join(",")).await;
            let changed: Vec<(&str, &str)> = numbers.iter().map(String::as_str).zip(arrived.split(',')).filter(|(was, is)| was != is).collect();
            assert!(changed.is_empty() && arrived.split(',').count() == numbers.len(), "{} of {} changed, for example {:?}", changed.len(), numbers.len(), changed.first());
            // What has more digits than that is rounded, as gateway.md says.
            assert_eq!(sent("12345678901234567890123,0.12345678901234567890".into()).await, "1.2345678901234568e+22,0.12345678901234568");
        }

        #[tokio::test]
        async fn each_model_has_its_cache_counted_too() {
            let usage = json!({"input_tokens": 4, "cache_creation_input_tokens": 5_200, "cache_read_input_tokens": 24_800, "output_tokens": 812});
            let line = Line::new(5.0, move |_, _| (200, json!({"id": "m", "type": "message", "role": "assistant", "model": OPUS_5_6, "content": [], "stop_reason": "end_turn", "usage": usage}))).await;
            assert_eq!(line.ask(&hello(OPUS_5_6, 1_024)).await.0, 200);
            let used = serde_json::to_value(&line.sb.meta.read().unwrap().usage).unwrap();
            for of in [&used, &used["by_model"][OPUS_5_6]] {
                assert_eq!((&of["input_tokens"], &of["cache_write_tokens"], &of["cache_read_tokens"], &of["output_tokens"]), (&json!(4), &json!(5_200), &json!(24_800), &json!(812)), "{used}");
            }
            // The file of a sandbox that an older version made has no such numbers.
            assert!(serde_json::from_value::<crate::state::ModelUsage>(json!({"requests": 1, "input_tokens": 2, "output_tokens": 3, "cost_usd": 0.5})).is_ok());
        }

        #[tokio::test]
        async fn access_can_end_while_a_request_arrives() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let line = Line::new(5.0, answers).await;
            let body = hello(OPUS_5_6, 1_024).to_string();
            let mut tcp = tokio::net::TcpStream::connect(line.gateway.strip_prefix("http://").unwrap()).await.unwrap();
            let head = format!("POST {MESSAGES} HTTP/1.1\r\nhost: x\r\nx-api-key: aw-sbx-test-{}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", line.sb.id, body.len());
            tcp.write_all(format!("{head}{}", &body[..20]).as_bytes()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            line.sb.meta.write().unwrap().gateway.enabled = false;
            tcp.write_all(&body.as_bytes()[20..]).await.unwrap();
            let mut said = String::new();
            tcp.read_to_string(&mut said).await.unwrap();
            assert!(said.starts_with("HTTP/1.1 403") && line.arrived(MESSAGES).is_empty(), "{said}");
        }

        #[tokio::test]
        async fn what_costs_nothing_cannot_fill_the_record() {
            let wait = || tokio::time::sleep(std::time::Duration::from_millis(1_500));
            // Refusals: the first ones are told one by one, the others in one entry.
            let line = Line::new(5.0, answers).await;
            for i in 0..80 {
                assert_eq!(line.send(&format!("/v1/nothing/{i}"), "{}".into()).await.0, 404);
            }
            // Another kind of refusal is not hidden by them.
            assert_eq!(line.ask(&hello("mystery-1", 100)).await.0, 403);
            assert!(line.events("api.blocked").iter().any(|e| e.details["reason"].as_str().unwrap().contains("mystery-1")));
            wait().await;
            let (times, entries) = line.told("api.blocked");
            assert!(times == 81 && entries < 25, "{times} in {entries}");
            assert_eq!(line.sb.meta.read().unwrap().usage.blocked, 81);
            // When it is quiet again, the next one is told at once.
            wait().await;
            line.send("/v1/later", "{}".into()).await;
            assert!(line.events("api.blocked").last().unwrap().details["reason"].as_str().unwrap().contains("/v1/later"));

            // Wrong tokens go to the log of the system too.
            let line = Line::new(5.0, answers).await;
            for _ in 0..40 {
                let r = line.app.http.post(format!("{}{MESSAGES}", line.gateway)).header("x-api-key", "aw-sbx-wrong").body("{}").send().await.unwrap();
                assert_eq!(r.status(), 401);
            }
            wait().await;
            let (times, entries) = line.told("api.auth_failed");
            assert!(times == 40 && entries < 5, "{times} in {entries}");

            // Counting tokens is free, and so is a request that the provider does not take.
            let line = Line::new(5.0, |path, _| if path == COUNT { (200, json!({"input_tokens": 5})) } else { (400, json!({"type": "error", "error": {"type": "invalid_request_error", "message": "no"}})) }).await;
            for path in [COUNT, MESSAGES] {
                let mut refused = 0;
                for i in 0..FREE_PER_MINUTE + 20 {
                    let (status, again, said) = line.send(path, hello(OPUS_5_6, 100).to_string()).await;
                    if status == 429 {
                        assert!(again && i >= FREE_PER_MINUTE && said.contains("in a minute"), "{path} {i}: {said}");
                        refused += 1;
                    }
                }
                assert_eq!((refused, line.arrived(path).len()), (20, FREE_PER_MINUTE as usize), "{path}");
            }
            wait().await;
            let counts: Vec<Event> = line.events("api.request").into_iter().filter(|e| e.details["path"] == COUNT).collect();
            assert!(counts.len() < 8, "{}", counts.len());
            assert_eq!(counts.iter().map(|e| e.details["repeated"].as_u64().unwrap_or(1)).sum::<u64>(), u64::from(FREE_PER_MINUTE));
            let (times, entries) = line.told("api.response");
            assert!(times == u64::from(FREE_PER_MINUTE) && entries < 30, "{times} in {entries}");
        }

        #[tokio::test]
        async fn a_flood_does_not_hide_which_keys_were_taken_out() {
            let line = Line::new(5.0, answers).await;
            for i in 0..60 {
                let mut body = hello(OPUS_5_6, 100);
                let key = if i == 40 { "sk-ant-api03-abcdefghijklmnopqrstuvwxyz".to_string() } else { format!("AKIA{:0>16}", i) };
                body["messages"][0]["content"] = json!(format!("{i}: {key}"));
                line.send(COUNT, body.to_string()).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
            let told = line.events("api.redaction");
            assert!(told.len() < 25, "{}", told.len());
            let sum = |kind: &str| told.iter().map(|e| e.details["redacted"][kind].as_u64().unwrap_or(0)).sum::<u64>();
            assert_eq!((sum("aws_access_key"), sum("anthropic_key")), (59, 1));
        }

        #[tokio::test]
        async fn nothing_is_sent_when_access_ends_during_the_count() {
            let sandbox: Arc<OnceLock<Arc<Sandbox>>> = Default::default();
            let cut = sandbox.clone();
            let line = Line::new(2.0, move |path, body| {
                if path == COUNT {
                    cut.get().unwrap().meta.write().unwrap().gateway.enabled = false;
                    return (200, json!({"input_tokens": 1_000}));
                }
                answers(path, body)
            })
            .await;
            sandbox.set(line.sb.clone()).ok().unwrap();
            assert_eq!(line.ask(&with_pdf(10_000)).await.0, 403);
            assert_eq!((line.arrived(COUNT).len(), line.arrived(MESSAGES).len()), (1, 0));
        }

        #[tokio::test]
        async fn waiting_is_advised_only_where_it_helps() {
            let line = Line::new(0.10, answers).await;
            let mut long = hello(OPUS_5_6, 1_024);
            long["messages"][0]["content"] = json!("a".repeat(100_000)); // $0.20
            let (status, again, said) = line.ask(&long).await;
            assert_eq!((status, again), (429, false), "{said}");
            assert!(said.contains("raise the budget") && !said.contains("wait for"), "{said}");
            // the same answer as ever while other requests hold the money: this one costs $0.03 at most
            reservations().lock().unwrap().insert(line.sb.id.clone(), 0.09);
            let (status, again, said) = line.ask(&hello(OPUS_5_6, 1_024)).await;
            assert_eq!((status, again), (429, true), "{said}");
            assert!(said.contains("wait for other requests"), "{said}");
            reservations().lock().unwrap().remove(&line.sb.id);
            assert_eq!(line.ask(&hello(OPUS_5_6, 1_024)).await.0, 200);
        }

        #[tokio::test]
        async fn null_means_left_out() {
            let line = Line::new(5.0, answers).await;
            let mut body = hello(OPUS_5_6, 1_024);
            body["inference_geo"] = json!(null);
            body["fallbacks"] = json!([{"model": OPUS_5_5, "max_tokens": null}]);
            let (status, _, said) = line.ask(&body).await;
            assert_eq!(status, 200, "{said}");
            assert_eq!(line.arrived(MESSAGES)[0], body);
            // The Messages API itself does not take these.
            for (k, v) in [("max_tokens", json!(null)), ("inference_geo", json!("eu")), ("fallbacks", json!([{"model": OPUS_5_5, "max_tokens": "9"}]))] {
                let mut bad = body.clone();
                bad[k] = v;
                assert_eq!(line.ask(&bad).await.0, 400, "{k}");
            }
        }

        #[tokio::test]
        async fn a_request_cannot_fill_the_record() {
            let line = Line::new(5.0, |path, body| if body["system"] == "echo" {
                (400, json!({"type": "error", "error": {"type": "invalid_request_error", "message": body["messages"][0]["content"]}}))
            } else {
                answers(path, body)
            })
            .await;
            let long = "x".repeat(300_000);
            let with = |k: &str, v: Value| {
                let mut b = hello(OPUS_5_6, 1_024);
                b[k] = v;
                b
            };
            let mut echo = with("system", json!("echo"));
            echo["messages"][0]["content"] = json!(long);
            for body in [
                with("model", json!(long)),
                with("fallbacks", json!([{"model": long}])),
                with("fallbacks", json!([{"model": OPUS_5_5, "output_config": {"x": long}, "speed": long}])),
                with("fallbacks", Value::Array(vec![json!({"model": OPUS_5_5}); 10_000])),
                with("tools", json!([{"name": long, "input_schema": {}}])),
                with("tools", Value::Array((0..10_000).map(|i| json!({"name": format!("tool {i}"), "type": "custom"})).collect())),
                with("tools", json!([{"name": "x", "type": long}])),
                echo,
            ] {
                line.ask(&body).await;
            }
            line.send(&format!("/v1/{}", "x".repeat(50_000)), "{}".into()).await;
            let all = line.app.audit.query(&Filter { limit: Some(5_000), ..Default::default() });
            assert!(all.len() >= 9);
            for e in all {
                let size = serde_json::to_string(&e).unwrap().len();
                assert!(size < 40_000, "{} has {size} bytes", e.action);
            }
        }

        #[tokio::test]
        async fn names_and_ids_are_never_changed() {
            const KEY: &str = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz";
            let body = |tool: &str, id: &str, text: &str| json!({"model": OPUS_5_6, "max_tokens": 100, "tool_choice": {"type": "tool", "name": tool},
                "tools": [{"name": tool, "description": text, "input_schema": {"properties": {"name": {"default": text}}}, "input_examples": [{"id": text}]}],
                "messages": [{"role": "user", "content": "go"}, {"role": "assistant", "content": [{"type": "tool_use", "id": id, "name": tool, "input": {"name": text, "id": [text]}}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": [{"type": "tool_reference", "tool_name": tool}, {"type": "text", "text": text}]}]}]});
            let line = Line::new(5.0, answers).await;
            let (tool, id) = ("mcp__task-manager__create_task_with_dependencies", "toolu_01task-0123456789abcdef0123456789abcdef");
            assert_eq!(line.ask(&body(tool, id, "a key: AKIAABCDEFGHIJKLMNOP")).await.0, 200);
            assert_eq!(line.arrived(MESSAGES)[0], body(tool, id, "a key: [REDACTED:aws_access_key]"));
            // Nobody needs a key as a name: such a request is not sent at all.
            for bad in [body(KEY, id, "x"), body(tool, KEY, "x")] {
                let (status, again, said) = line.ask(&bad).await;
                assert_eq!((status, again), (400, false), "{said}");
                assert!(said.contains("anthropic_key") && !said.contains(KEY), "{said}");
            }
            assert_eq!(line.arrived(MESSAGES).len(), 1);
            let refused = line.events("api.blocked");
            assert!(refused.len() == 2 && !serde_json::to_string(&refused).unwrap().contains(KEY));
        }

        #[tokio::test]
        async fn a_key_is_recorded_once_and_another_one_too() {
            let line = Line::new(5.0, |path, body| if body["system"] == "busy" { (529, json!({"type": "error", "error": {"type": "overloaded_error", "message": "busy"}})) } else { answers(path, body) }).await;
            let talk = |first: &str, key: &str| {
                let mut b = hello(OPUS_5_6, 1_024);
                b["messages"] = json!([{"role": "user", "content": first}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": format!("key = {key}, again {key}")}]);
                b
            };
            let (one, two) = ("AKIAABCDEFGHIJKLMNOP", "AKIAQRSTUVWXYZABCDEF");
            let lines = || line.events("api.redaction").iter().map(|e| e.details["redacted"].clone()).collect::<Vec<_>>();
            // The size is asked first, the provider is busy twice, and then it answers: one key, one line.
            let mut busy = talk("hi", one);
            busy["system"] = json!("busy");
            line.send(COUNT, talk("hi", one).to_string()).await;
            for body in [&busy, &busy, &talk("hi", one), &talk("hi", one)] {
                line.ask(body).await;
            }
            assert_eq!(lines(), [json!({"aws_access_key": 1})]);
            // What each request had in it is in its own entry.
            assert!(line.events("api.request").iter().all(|e| e.details["redacted"] == json!({"aws_access_key": 2})));
            // Another key is a new line, however short the conversation is, and so is another conversation.
            line.ask(&talk("hi", two)).await;
            assert_eq!(lines().len(), 2);
            line.ask(&talk("hello", two)).await;
            assert_eq!(lines().len(), 3);
        }

        #[tokio::test]
        async fn a_decoy_written_with_escapes_is_noticed() {
            let line = Line::new(5.0, answers).await;
            // what a program in the sandbox finds in its home folder
            let home = testutil::temp_dir("gw-home");
            assert!(crate::decoy::plant_in_sandbox(&line.app, &home) > 0);
            let mut folders = vec![home];
            let mut key = None;
            while let Some(dir) = folders.pop() {
                for e in std::fs::read_dir(dir).unwrap().flatten() {
                    if e.path().is_dir() {
                        folders.push(e.path());
                    } else {
                        key = key.or(std::fs::read_to_string(e.path()).ok().filter(|t| t.contains("PRIVATE KEY-----")));
                    }
                }
            }
            let key = key.expect("a planted key");
            let mut body = hello(OPUS_5_6, 1_024);
            body["messages"][0]["content"] = json!("KEY");
            // the same text to every reader of JSON, but not the same bytes
            let escaped = body.to_string().replace("KEY", &key.encode_utf16().map(|c| format!("\\u{c:04x}")).collect::<String>());
            assert_eq!(serde_json::from_str::<Value>(&escaped).unwrap()["messages"][0]["content"], json!(key));
            line.send(MESSAGES, escaped).await;
            assert_eq!(line.events("decoy.touched").len(), 1);
            // It is nobody's key, so none has to be replaced, but it is not sent on either.
            assert!(line.events("api.redaction").is_empty());
            let arrived = line.arrived(MESSAGES)[0].to_string();
            assert!(arrived.contains("[REDACTED:private_key]") && key.lines().all(|l| l.is_empty() || !arrived.contains(l)), "{arrived}");
        }
    }
}
