//! AI API gateway (separate from the network proxy, with its own log and policy).
//! The sandbox only holds a per-sandbox gateway token; the gateway swaps it for
//! the real provider key, enforces model / token / budget policy, redacts secrets
//! from prompts, forwards to the provider and meters tokens and cost.
//!
//! Only an exact set of (method, path) pairs is forwarded. Request features that
//! make the provider contact other hosts or stored data for the sandbox (server
//! tools, MCP connector, containers, URL/file sources, unlisted betas) are refused,
//! because that traffic would bypass the network proxy. Every billable request
//! reserves its worst-case cost against the budget before it is forwarded and is
//! settled afterwards, even if the client disconnects mid-response.
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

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
        [
            ("private_key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
            ("anthropic_key", r"sk-ant-[A-Za-z0-9_\-]{20,}"),
            ("openai_key", r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}"),
            ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
            ("slack_token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
            ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
            ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
            ("connection_string_password", r"(?i)(password|pwd)=([^;\s]{4,})"),
        ]
        .into_iter()
        .map(|(n, r)| (n, Regex::new(r).unwrap()))
        .collect()
    })
}

/// Replaces secrets in every string of the JSON value; returns counts per type.
pub fn redact(v: &mut Value, found: &mut std::collections::BTreeMap<&'static str, u32>) {
    match v {
        Value::String(s) => {
            // [decoy] AgentWarden's own decoy keys are not keys to replace: taken out first, not counted
            let mut out = crate::decoy::hide_decoys(s);
            for (name, re) in secret_patterns() {
                let n = re.find_iter(&out).count() as u32;
                if n > 0 {
                    *found.entry(name).or_default() += n;
                    out = re.replace_all(&out, format!("[REDACTED:{name}]").as_str()).into_owned();
                }
            }
            *s = out;
        }
        Value::Array(a) => a.iter_mut().for_each(|x| redact(x, found)),
        Value::Object(m) => m.iter_mut().for_each(|(_, x)| redact(x, found)),
        _ => {}
    }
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
/// skills, web tools, batches, agents) are deliberately absent.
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
    // Sent by Claude Code (checked against 2.1.337). Each only changes how the model
    // works on what it is sent, or what usage it reports.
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
        t if t.starts_with("web_search") => "web search",
        t if t.starts_with("web_fetch") => "web fetch",
        t if t.starts_with("code_execution") => "code execution",
        t if t.starts_with("mcp") => "remote MCP",
        t if t.starts_with("tool_search") => "tool search",
        _ => "this",
    }
}

/// Validates a comma-separated anthropic-beta header; returns the normalised value.
fn check_betas(h: &str) -> Result<String, String> {
    let mut out = Vec::new();
    for b in h.split(',').map(str::trim).filter(|b| !b.is_empty()) {
        let ok = BETA_ALLOW.iter().any(|p| {
            b.strip_prefix(p).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|c| c.is_ascii_digit() || c == b'-'))
        });
        if !ok {
            return Err(format!("anthropic-beta '{b}' is not permitted by sandbox policy"));
        }
        out.push(b);
    }
    Ok(out.join(","))
}

/// Tool `type` prefixes for Anthropic-defined tools that the client (the sandboxed agent) executes itself.
const CLIENT_TOOL_PREFIXES: &[&str] = &["bash_", "text_editor_", "computer_", "memory_"];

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
    if let Some(tools) = obj.get("tools").filter(|t| !t.is_null()) {
        let Some(arr) = tools.as_array() else { return Err("`tools` must be an array".into()) };
        for t in arr {
            match t.get("type") {
                None | Some(Value::Null) => {}
                Some(Value::String(s)) if s == "custom" || CLIENT_TOOL_PREFIXES.iter().any(|p| s.starts_with(p)) => {}
                Some(other) => {
                    let name = server_tool_name(other.as_str().unwrap_or(""));
                    return Err(format!("server-side tool type {other} is not permitted: the {name} tool runs on the AI provider's servers, outside the sandbox's network policy (tools that run inside the sandbox, such as fetching a page through the sandbox's network rules, still work)"));
                }
            }
        }
    }
    for k in ["messages", "system"] {
        if let Some(r) = obj.get(k).and_then(remote_reference) {
            return Err(format!("{r} is not permitted"));
        }
    }
    Ok(())
}

/// Whether the policy lets the sandbox use `model`: it must be in a non-empty allowlist.
/// For a billable request while a budget is set, a model we cannot price must also be
/// allowlisted explicitly (it is then billed at the highest known rate). Without a budget
/// an unpriced model is allowed and billed at the highest known rate as well, never $0.
fn model_permitted(policy: &GatewayPolicy, model: &str, billable: bool) -> Result<(), String> {
    let listed = policy.allowed_models.iter().any(|m| m == model);
    if !policy.allowed_models.is_empty() && !listed {
        return Err(format!("model '{model}' is not allowed (allowed: {})", policy.allowed_models.join(", ")));
    }
    if model.is_empty() {
        return Err("request names no model".into());
    }
    if billable && policy.budget_usd > 0.0 && pricing::price(model).is_none() && !listed {
        return Err(format!("model '{model}' has no known price, so the spending budget cannot be enforced for it; add it to allowed_models to use it (it is then billed at the highest known rate)"));
    }
    Ok(())
}

/// Server-side fallbacks. Returns (explicit fallback models, uses the provider's default chain).
fn check_fallbacks(v: &Value, policy: &GatewayPolicy) -> Result<(Vec<String>, bool), String> {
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
                model_permitted(policy, m, true).map_err(|e| format!("fallback {e}"))?;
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

/// Rough upper estimate of prompt tokens: ~1 token per 3 bytes of text, a fixed allowance per image.
fn estimate_input_tokens(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.len() as u64 / 3 + 1,
        Value::Array(a) => a.iter().map(estimate_input_tokens).sum(),
        Value::Object(m) => {
            let is_image = m.get("type").and_then(|t| t.as_str()) == Some("base64")
                && m.get("media_type").and_then(|t| t.as_str()).is_some_and(|t| t.starts_with("image/"));
            if is_image {
                return 6_000;
            }
            m.iter().map(|(k, x)| k.len() as u64 / 3 + estimate_input_tokens(x)).sum()
        }
        _ => 1,
    }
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
    fast: bool,
}

/// Every model the request may be billed on, from the requested model and its `fallbacks`.
fn attempts(v: &Value, model: &str, default_fallbacks: bool) -> Vec<Attempt> {
    let fast = v.get("speed").and_then(|s| s.as_str()) == Some("fast");
    let mut out = vec![Attempt { model: Some(model.to_string()), max_tokens: None, fast }];
    if let Some(entries) = v.get("fallbacks").and_then(|f| f.as_array()) {
        for e in entries {
            out.push(Attempt {
                model: e.get("model").and_then(|m| m.as_str()).map(String::from),
                max_tokens: e.get("max_tokens").and_then(|m| m.as_u64()),
                fast: e.get("speed").and_then(|s| s.as_str()).map_or(fast, |s| s == "fast"),
            });
        }
    }
    if default_fallbacks {
        match pricing::default_fallback_targets(model) {
            Some(targets) => out.extend(targets.iter().map(|t| Attempt { model: Some(t.to_string()), max_tokens: None, fast })),
            None => out.push(Attempt { model: None, max_tokens: None, fast }),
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
    /// A server-side compaction edit may add a summarizing pass before the answer.
    compaction: bool,
}

impl Default for CostShape {
    fn default() -> Self {
        CostShape { prompt: PromptRate::Input, us_only: false, compaction: false }
    }
}

/// Largest output one generation can have on any model we know (128K). Server-side
/// compaction's summary is not bounded by max_tokens, so it is budgeted at this size.
const MAX_GENERATION_TOKENS: u64 = 128_000;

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

/// Whether `context_management.edits` asks for server-side compaction.
fn wants_compaction(v: &Value) -> bool {
    v.pointer("/context_management/edits")
        .and_then(Value::as_array)
        .is_some_and(|edits| edits.iter().any(|e| e.get("type").and_then(Value::as_str).is_some_and(|t| t.starts_with("compact"))))
}

/// `inference_geo`: absent or "global" (standard price) or "us" (1.1x). Returns whether the
/// US-only premium applies. Other values are refused: AgentWarden would not know their price.
fn check_inference_geo(v: &Value) -> Result<bool, String> {
    match v.get("inference_geo") {
        None => Ok(false),
        Some(Value::String(s)) if s == "global" => Ok(false),
        Some(Value::String(s)) if s == "us" => Ok(true),
        Some(_) => Err("`inference_geo` must be \"global\" or \"us\" (other values have no known price, so the spending budget could not be enforced)".into()),
    }
}

fn cost_shape(v: &Value, us_only: bool) -> CostShape {
    CostShape { prompt: prompt_rate(v), us_only, compaction: wants_compaction(v) }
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
/// - Every attempt of the fallback chain is counted with its full allowance (a refusal
///   mid-stream is billed and the next attempt then runs). A later attempt also re-reads the
///   earlier attempts' partial output as context, so that is added to its prompt.
/// - A compaction pass re-reads the prompt and writes a summary of up to MAX_GENERATION_TOKENS
///   (at the most expensive model of the chain); the summary may then be part of the prompt.
/// - The prompt is priced at the most expensive rate the request can trigger (cache writes),
///   and every token at the US-only premium when `inference_geo` is "us".
fn request_cost(attempts: &[Attempt], est_input: u64, top: u64, cap: u64, shape: CostShape) -> f64 {
    let mut total = 0.0;
    let mut prompt = est_input;
    if shape.compaction {
        total += attempts.iter().map(|a| attempt_cost(a, est_input, MAX_GENERATION_TOKENS, shape)).fold(0.0, f64::max);
        prompt = prompt.saturating_add(MAX_GENERATION_TOKENS);
    }
    for a in attempts {
        let out = allowance(a, top, cap);
        total += attempt_cost(a, prompt, out, shape);
        prompt = prompt.saturating_add(out);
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

/// Token-count fields must be plain whole numbers. Anything else (64000.0, "64000", null)
/// would slip past the max_tokens cap and the budget, which only read whole numbers.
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
            whole(e.get("max_tokens"), "fallbacks[].max_tokens")?;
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
// Metering
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Meter {
    model: String,
    input: u64,
    output: u64,
    cache_write: u64,
    cache_write_1h: u64,
    cache_read: u64,
    speed_fast: Option<bool>,
    /// `usage.inference_geo`: where the provider says inference ran ("us" bills at 1.1x).
    inference_geo: Option<String>,
    /// Per-attempt usage (`usage.iterations`): a server-side fallback or compaction bills
    /// several attempts, possibly on different models, while top-level usage covers only
    /// the attempt that produced the returned message. (model, tokens); empty model = request model.
    iterations: Vec<(String, Tokens)>,
    /// Final usage was seen (non-streaming body, or the streaming message_delta).
    final_usage: bool,
    stop_reason: Option<String>,
    buf: String,
}

fn iteration_tokens(it: &Value) -> Tokens {
    let g = |k: &str| it.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let write = g("cache_creation_input_tokens");
    let write_1h = it.pointer("/cache_creation/ephemeral_1h_input_tokens").and_then(|x| x.as_u64()).unwrap_or(0).min(write);
    Tokens { input: g("input_tokens"), output: g("output_tokens"), cache_write_5m: write - write_1h, cache_write_1h: write_1h, cache_read: g("cache_read_input_tokens"), fast: false, us_only: false }
}

impl Meter {
    fn usage(&mut self, u: &Value) {
        if let Some(its) = u.get("iterations").and_then(|x| x.as_array()).filter(|a| !a.is_empty()) {
            self.iterations = its.iter().map(|it| (it.get("model").and_then(|m| m.as_str()).unwrap_or("").to_string(), iteration_tokens(it))).collect();
        }
        let g = |k: &str| u.get(k).and_then(|x| x.as_u64());
        if let Some(x) = g("input_tokens") {
            self.input = x;
        }
        if let Some(x) = g("output_tokens") {
            self.output = x;
        }
        if let Some(x) = g("cache_creation_input_tokens") {
            self.cache_write = x;
        }
        if let Some(x) = u.pointer("/cache_creation/ephemeral_1h_input_tokens").and_then(|x| x.as_u64()) {
            self.cache_write_1h = x;
        }
        if let Some(x) = g("cache_read_input_tokens") {
            self.cache_read = x;
        }
        if let Some(s) = u.get("speed").and_then(|x| x.as_str()) {
            self.speed_fast = Some(s == "fast");
        }
        if let Some(s) = u.get("inference_geo").and_then(|x| x.as_str()) {
            self.inference_geo = Some(s.chars().take(32).collect());
        }
    }
    fn message(&mut self, m: &Value) {
        if let Some(md) = m.get("model").and_then(|x| x.as_str()) {
            self.model = md.to_string();
        }
        if let Some(u) = m.get("usage") {
            self.usage(u);
        }
        if let Some(s) = m.get("stop_reason").and_then(|x| x.as_str()) {
            self.stop_reason = Some(s.into());
        }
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
                        self.message(m)
                    }
                }
                Some("message_delta") => {
                    if let Some(u) = v.get("usage") {
                        self.usage(u);
                        self.final_usage = true;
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
    /// The request may run more than one billed pass (fallback attempts or a compaction pass),
    /// so usage seen mid-stream does not bound it.
    multi_pass: bool,
    fast_requested: bool,
    us_only_requested: bool,
    done: bool,
}

impl Settlement {
    fn us_only(&self) -> bool {
        self.us_only_requested || self.meter.inference_geo.as_deref() == Some("us")
    }
    fn tokens(&self) -> (Tokens, bool) {
        let m = &self.meter;
        let mut t = Tokens {
            input: m.input,
            output: m.output,
            cache_write_5m: m.cache_write.saturating_sub(m.cache_write_1h),
            cache_write_1h: m.cache_write_1h,
            cache_read: m.cache_read,
            fast: m.speed_fast.unwrap_or(self.fast_requested),
            us_only: self.us_only(),
        };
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
        let fast = m.speed_fast.unwrap_or(self.fast_requested);
        let us_only = self.us_only();
        if m.final_usage && !m.iterations.is_empty() {
            let parts = m.iterations.iter().map(|(model, t)| (if model.is_empty() { m.model.clone() } else { model.clone() }, Tokens { fast, us_only, ..*t })).collect();
            return (parts, false, 0.0);
        }
        let (t, estimated) = self.tokens();
        // A single pass whose prompt usage was reported is bounded by that prompt plus the
        // full output allowance (what `tokens` returns). Without reported prompt usage, or
        // when other passes may have run, only the reserved upper bound is safe.
        let prompt_reported = (m.input + m.cache_write + m.cache_read) > 0;
        let floor = if estimated && (self.multi_pass || !prompt_reported) { self.worst_usd } else { 0.0 };
        (vec![(m.model.clone(), t)], estimated, floor)
    }
    /// Upstream never billed (send failed or error status): drop the hold, charge nothing.
    fn release_only(&mut self) {
        if !self.done {
            self.done = true;
            release(&self.sb.id, self.reserved);
        }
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
        input: a.input + t.input,
        output: a.output + t.output,
        cache_write_5m: a.cache_write_5m + t.cache_write_5m,
        cache_write_1h: a.cache_write_1h + t.cache_write_1h,
        cache_read: a.cache_read + t.cache_read,
        fast: a.fast || t.fast,
        us_only: a.us_only || t.us_only,
    });
    let cache_write = t.cache_write_5m + t.cache_write_1h;
    let (total, budget) = {
        let mut meta = sb.meta.write().unwrap();
        let u = &mut meta.usage;
        u.requests += 1;
        u.input_tokens += t.input;
        u.output_tokens += t.output;
        u.cache_read_tokens += t.cache_read;
        u.cache_write_tokens += cache_write;
        u.cost_usd += cost;
        for (model, pt, c, _) in &priced {
            let mu = u.by_model.entry(if model.is_empty() { "unknown".into() } else { model.to_string() }).or_default();
            mu.requests += 1;
            mu.input_tokens += pt.input;
            mu.output_tokens += pt.output;
            mu.cost_usd += c;
        }
        (u.cost_usd, meta.gateway.budget_usd)
    };
    let attempts: Option<Vec<Value>> = (parts.len() > 1).then(|| priced.iter().map(|(model, pt, c, known)| json!({
        "model": model, "input_tokens": pt.input, "output_tokens": pt.output, "cost_usd": c, "price_known": known })).collect());
    sb.save();
    let sev = if !price_known || estimated || m.stop_reason.as_deref() == Some("refusal") { Severity::Low } else { Severity::Info };
    app.record(
        Draft::new("api", "api.response", "gateway").sandbox(&sb.id).resource(format!("anthropic:{}", m.model)).result(if status < 400 { "ok" } else { "error" })
            .severity(sev)
            .details(json!({ "model": m.model, "status": status, "input_tokens": t.input, "output_tokens": t.output, "cache_read_tokens": t.cache_read,
                "cache_write_tokens": cache_write, "cost_usd": cost, "price_known": price_known, "cost_estimated": estimated || !price_known,
                "usage_complete": !estimated, "fast": t.fast, "us_only": t.us_only, "latency_ms": started.elapsed().as_millis() as u64,
                "stop_reason": m.stop_reason, "stream": stream, "sandbox_total_usd": total, "attempts": attempts,
                "note": if estimated { Some("response ended before final usage arrived (client disconnected or stream failed); charged the most this request could have cost") }
                        else if !price_known { Some("model has no known price; charged at the highest known rate") } else { None } })),
    );
    if budget > 0.0 && total >= budget {
        app.record(Draft::new("api", "api.blocked", "gateway").sandbox(&sb.id).result("blocked").severity(Severity::Medium)
            .details(json!({ "reason": format!("budget of ${budget:.2} reached (${total:.4} spent); further requests will be refused") })));
    }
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
    let (expected, policy, revoked) = {
        let m = sb.meta.read().unwrap();
        (m.gateway_token.clone(), m.gateway.clone(), !m.network.connected)
    };
    if !token.as_deref().is_some_and(|t| !expected.is_empty() && ct_eq(t, &expected)) {
        app.record(Draft::new("api", "api.auth_failed", "gateway").sandbox(&sid).resource(path.clone()).result("denied").severity(Severity::High)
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
    let block = |reason: String, sev: Severity| {
        sb.meta.write().unwrap().usage.blocked += 1;
        app.record(Draft::new("api", "api.blocked", "gateway").sandbox(&sid).resource(path.clone()).result("blocked").severity(sev).details(json!({ "reason": reason })));
    };
    let Some(route) = route(&method, &path) else {
        block(format!("endpoint {method} {path} is not permitted"), Severity::Medium);
        return err(StatusCode::NOT_FOUND, "not_found_error", "endpoint not permitted by policy");
    };
    if let Err(e) = check_query(route, query.as_deref()) {
        block(e.clone(), Severity::Medium);
        return err(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
    }
    let Some(url) = upstream_url(&app.upstream, &path, query.as_deref()) else {
        block(format!("endpoint {method} {path} could not be forwarded unchanged"), Severity::Medium);
        return err(StatusCode::NOT_FOUND, "not_found_error", "endpoint not permitted by policy");
    };
    // [lockdown] the emergency stop cuts AI access without changing the sandbox's settings
    if crate::lockdown::holds(&sb) {
        block("lockdown is on: AI access is cut for every sandbox".into(), Severity::Low);
        return err(StatusCode::FORBIDDEN, "permission_error", "AgentWarden lockdown is on: AI access is cut until the user ends it");
    }
    if !policy.enabled || revoked {
        block("AI API access is disabled for this sandbox".into(), Severity::Low);
        return err(StatusCode::FORBIDDEN, "permission_error", "AI API access is disabled for this sandbox");
    }
    if route == Route::Messages && policy.budget_usd > 0.0 && sb.meta.read().unwrap().usage.cost_usd >= policy.budget_usd {
        block(format!("budget of ${:.2} exhausted", policy.budget_usd), Severity::Medium);
        return err(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", "sandbox spending budget exhausted");
    }
    // Looked up now but only required right before forwarding, so a request is still
    // checked and redacted (and that is recorded) when no key is configured.
    let api_key = crate::apikey::get(&app.data).await;
    let no_key = |block: &dyn Fn(String, Severity), problem: Option<&str>| {
        block(problem.map_or("no provider API key configured", |_| crate::apikey::UNREADABLE).into(), Severity::Low);
        err(StatusCode::SERVICE_UNAVAILABLE, "api_error", problem.unwrap_or("no Anthropic API key configured in AgentWarden settings"))
    };
    let version = hdr("anthropic-version").unwrap_or_else(|| "2023-06-01".into());
    let beta = match hdr("anthropic-beta").map(|b| check_betas(&b)) {
        None => None,
        Some(Ok(b)) if b.is_empty() => None,
        Some(Ok(b)) => Some(b),
        Some(Err(e)) => {
            block(e.clone(), Severity::High);
            return err(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
        }
    };

    // --- body: policy + redaction
    let body = match Limited::new(req.into_body(), 32 * 1024 * 1024).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return err(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", "request body too large"),
    };
    // [decoy] a decoy key in the request, looked for before redaction could hide it
    crate::decoy::sandbox_saw(&app, &sb, &body, crate::decoy::Seen::Gateway);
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
        if let Err(e) = check_egress(&v) {
            block(e.clone(), Severity::High);
            return err(StatusCode::FORBIDDEN, "permission_error", &e);
        }
        // Checked before any policy: the cap and the budget must see exactly what is sent.
        let us_only = match check_token_fields(&v, route).and_then(|_| check_inference_geo(&v)) {
            Ok(u) => u,
            Err(e) => {
                block(e.clone(), Severity::Medium);
                return err(StatusCode::BAD_REQUEST, "invalid_request_error", &e);
            }
        };
        model = v.get("model").and_then(|m| m.as_str()).unwrap_or("").to_string();
        let stream = v.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
        // count_tokens is free, so only the allowlist applies to it, not the pricing requirement.
        if let Err(e) = model_permitted(&policy, &model, route == Route::Messages) {
            block(e.clone(), Severity::Medium);
            return err(StatusCode::FORBIDDEN, "permission_error", &e);
        }
        let (_, default_fallbacks) = match check_fallbacks(&v, &policy) {
            Ok(f) => f,
            Err(e) => {
                block(e.clone(), Severity::Medium);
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
        let mut found = std::collections::BTreeMap::new();
        if policy.redact {
            for k in ["messages", "system", "tools"] {
                if let Some(m) = v.get_mut(k) {
                    redact(m, &mut found);
                }
            }
            // Never let the real key travel in a prompt either.
            if let Ok(k) = api_key.as_deref() {
                let s = v.to_string();
                if s.contains(k) {
                    v = serde_json::from_str(&s.replace(k, "[REDACTED:provider_key]")).unwrap_or(v);
                    *found.entry("provider_key").or_default() += 1;
                }
            }
        }
        if !found.is_empty() {
            app.record(Draft::new("api", "api.redaction", "gateway").sandbox(&sid).resource(format!("anthropic:{model}")).severity(Severity::Medium)
                .details(json!({ "redacted": found, "message": "secrets were removed from the prompt before it left this computer" })));
        }
        if let Err(problem) = &api_key {
            return no_key(&block, *problem);
        }
        let n_msgs = v.get("messages").and_then(|m| m.as_array()).map(|a| a.len()).unwrap_or(0);
        let tool_list = v.get("tools").and_then(|t| t.as_array()).cloned().unwrap_or_default();
        let tools: Vec<String> = tool_list.iter().filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(String::from)).collect();
        let tool_types: Vec<&str> = tool_list.iter().map(|t| t.get("type").and_then(|n| n.as_str()).unwrap_or("custom")).collect();
        let fast = v.get("speed").and_then(|s| s.as_str()) == Some("fast");

        let (mut budget_clamped, mut fallbacks_capped) = (None, false);
        if route == Route::Messages {
            // Upper bound of this request: estimated prompt (at the highest rate it may be billed)
            // plus every output token of every attempt it may run (the requested model, explicit
            // fallbacks with their own max_tokens, or the targets of the provider's default
            // chain), plus a compaction pass if one is asked for. See `request_cost`.
            let est_input = estimate_input_tokens(&v) + 1_000;
            // Present and a whole number: check_token_fields refused anything else.
            let top = v.get("max_tokens").and_then(|m| m.as_u64()).unwrap_or(0);
            let runs = attempts(&v, &model, default_fallbacks);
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
                    block(format!("request could cost up to ${worst:.4} and fewer than {MIN_FIT_TOKENS} output tokens fit the rest of the budget; ${spent:.4} spent and ${held:.4} held by requests in flight, of a ${:.2} budget", policy.budget_usd), Severity::Medium);
                    return err_transient(StatusCode::TOO_MANY_REQUESTS, "rate_limit_error", "sandbox spending budget would be exceeded by this request (wait for other requests to finish, or raise the budget)");
                }
            };
            let (worst_usd, cap) = planned.unwrap_or((reserved, u64::MAX));
            // Near the end of the budget: lower every max_tokens so the upper bound still fits.
            (budget_clamped, fallbacks_capped) = apply_cap(&mut v, cap);
            let top = v.get("max_tokens").and_then(|m| m.as_u64()).unwrap_or(0);
            let max_output = runs.iter().map(|a| allowance(a, top, cap)).max().unwrap_or(top);
            let multi_pass = runs.len() > 1 || shape.compaction;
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
                multi_pass,
                fast_requested: fast,
                us_only_requested: us_only,
                done: false,
            });
        }
        let thinking_clamped = fit_thinking(&mut v, beta.as_deref());
        app.record(Draft::new("api", "api.request", "gateway").sandbox(&sid).resource(format!("anthropic:{model}"))
            .details(json!({ "path": path, "model": model, "stream": stream, "messages": n_msgs, "tools": tools, "tool_types": tool_types, "bytes": body.len(),
                "max_tokens": v.get("max_tokens"), "max_tokens_clamped_from": clamped, "max_tokens_budget_clamped_from": budget_clamped, "fallback_max_tokens_budget_clamped": fallbacks_capped, "thinking_budget_clamped_from": thinking_clamped, "beta": beta, "fallbacks": v.get("fallbacks"), "fast": fast })));
        out_body = Bytes::from(v.to_string());
    }

    // --- forward
    let api_key = match api_key {
        Ok(k) => k,
        Err(problem) => return no_key(&block, problem),
    };
    let mut rb = app.http.request(method.clone(), url).header("x-api-key", api_key).header("anthropic-version", version).header("content-type", "application/json");
    if let Some(b) = &beta {
        rb = rb.header("anthropic-beta", b);
    }
    if method == Method::POST {
        rb = rb.body(out_body);
    }
    // If this future is dropped while waiting (client gone), the Settlement's Drop charges the worst case.
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            if let Some(s) = settlement.as_mut() {
                s.release_only();
            }
            app.record(Draft::new("api", "api.response", "gateway").sandbox(&sid).result("error").severity(Severity::Low).details(json!({ "error": e.to_string(), "model": model })));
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
    let bytes = resp.bytes().await.unwrap_or_default();
    if let Some(mut s) = settlement {
        if status >= 400 {
            s.release_only();
            let error = serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| v.get("error").cloned());
            app.record(Draft::new("api", "api.response", "gateway").sandbox(&sid).result("error").severity(Severity::Low)
                .details(json!({ "status": status, "model": model, "error": error })));
        } else {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                s.meter.message(&v);
                s.meter.final_usage = v.get("usage").is_some();
            }
            s.settle();
        }
    }
    builder.body(full(bytes)).unwrap()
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
        assert_eq!((m.input, m.output, m.model.as_str(), m.stop_reason.as_deref()), (100, 42, "claude-opus-5-5", Some("end_turn")));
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

    #[test]
    fn betas_are_allowlisted() {
        assert_eq!(check_betas("server-side-fallback-2026-07-01").unwrap(), "server-side-fallback-2026-07-01");
        assert_eq!(check_betas(" prompt-caching-2024-07-31 , context-management-2025-06-27").unwrap(), "prompt-caching-2024-07-31,context-management-2025-06-27");
        for bad in ["mcp-client-2025-11-20", "code-execution-2025-08-25", "files-api-2025-04-14", "skills-2025-10-02", "compact-x", "compact-", "prompt-caching-2024-07-31,mcp-client-2025-04-04"] {
            assert!(check_betas(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn claude_code_betas_pass_and_egress_betas_do_not() {
        // The exact header Claude Code 2.1.337 sends.
        let cc = "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,per-turn-control-2026-07-01,mid-conversation-tool-changes-2026-07-01,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24,thinking-display-updates-2026-08-18";
        assert_eq!(check_betas(cc).unwrap(), cc);
        for ok in ["structured-outputs-2025-11-13", "token-counting-2024-11-01", "context-1m-2025-08-07"] {
            assert!(check_betas(ok).is_ok(), "{ok}");
        }
        for bad in ["web-search-2025-03-05", "web-fetch-2025-09-10", "mcp-client-2025-11-20", "files-api-2025-04-14", "code-execution-2025-08-25", "skills-2025-10-02",
            "oauth-2025-04-20", "claude-code-", "claude-code-x", "advanced-tool-use", "claude-code-20250219,files-api-2025-04-14"] {
            assert!(check_betas(bad).is_err(), "{bad}");
        }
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
        // Claude Code's own tools carry no type, or custom: allowed.
        assert!(check_egress(&json!({"messages": [], "tools": [{"name": "Bash", "input_schema": {}}, {"name": "ToolSearch", "input_schema": {}, "defer_loading": true}]})).is_ok());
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
        assert!(model_permitted(&policy(&[]), "claude-opus-5-5", true).is_ok());
        assert!(model_permitted(&policy(&[]), "claude-opus-4-1", true).is_err());
        assert!(model_permitted(&policy(&[]), "", true).is_err());
        assert!(model_permitted(&policy(&["claude-opus-4-1"]), "claude-opus-4-1", true).is_ok());
        assert!(model_permitted(&policy(&["claude-opus-4-1"]), "claude-opus-5-5", true).is_err());
        // count_tokens is free: only the allowlist applies
        assert!(model_permitted(&policy(&[]), "claude-opus-4-1", false).is_ok());
        assert!(model_permitted(&policy(&["claude-opus-5-5"]), "claude-opus-4-1", false).is_err());
        // no budget: an unpriced model is allowed (and billed at the highest known rate)
        let unlimited = GatewayPolicy { budget_usd: 0.0, ..policy(&[]) };
        assert!(model_permitted(&unlimited, "claude-opus-4-1", true).is_ok());
        assert!(model_permitted(&unlimited, "", true).is_err());
    }

    #[test]
    fn default_fallbacks_are_budgeted_at_their_real_targets() {
        let v = json!({"model": "claude-opus-5-5", "fallbacks": "default"});
        let runs = attempts(&v, "claude-opus-5-5", true);
        let models: Vec<_> = runs.iter().map(|a| a.model.clone().unwrap()).collect();
        assert_eq!(models, ["claude-opus-5-5", "claude-opus-4-8", "claude-opus-5"]);
        // 16000 output tokens on each attempt of the chain, at each target's own rate ($20, $25, $25
        // per MTok), not the table maximum ($50/MTok); later attempts re-read the earlier partial
        // output as input (16000 tokens at $5, then 32000 at $5).
        let (est, mt) = plan_budget(&runs, 0, 16_000, 5.0, CostShape::default()).unwrap();
        assert_eq!(mt, 16_000);
        let want = 16_000.0 * (20.0 + 25.0 + 25.0) / 1e6 + (16_000.0 + 32_000.0) * 5.0 / 1e6;
        assert!((est - want).abs() < 1e-9, "{est} {want}");
        // unknown chain (allowlisted unpriced model): highest rate for both attempts
        let runs = attempts(&json!({"fallbacks": "default"}), "mystery-1", true);
        assert_eq!(runs.last().unwrap().model, None);
        let want = 2.0 * 16_000.0 * 50.0 / 1e6 + 16_000.0 * 10.0 / 1e6;
        assert!((plan_budget(&runs, 0, 16_000, 5.0, CostShape::default()).unwrap().0 - want).abs() < 1e-9);
        // explicit entries carry their own max_tokens and speed
        let v = json!({"speed": "fast", "fallbacks": [{"model": "claude-opus-4-8", "max_tokens": 100, "speed": "standard"}]});
        let runs = attempts(&v, "claude-sonnet-5-5", false);
        assert_eq!(runs[1], Attempt { model: Some("claude-opus-4-8".into()), max_tokens: Some(100), fast: false });
        assert!(runs[0].fast);
    }

    #[test]
    fn budget_tail_lowers_max_tokens_instead_of_refusing() {
        let runs = attempts(&json!({}), "claude-opus-5-5", false);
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
        let runs = attempts(&v, "claude-opus-5-5", false);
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
        assert_eq!(allowance(&attempts(&b2, "claude-opus-5-5", false)[1], 5_000, u64::MAX), 5_000);
        // What is sent is what was planned: re-planning the clamped body costs no more.
        let runs2 = attempts(&body, "claude-opus-5-5", false);
        let top2 = body["max_tokens"].as_u64().unwrap();
        assert!(request_cost(&runs2, 0, top2, u64::MAX, CostShape::default()) <= 0.30 + 1e-12);
        // Nothing to lower: apply_cap leaves the body alone.
        let mut same = v.clone();
        assert_eq!(apply_cap(&mut same, u64::MAX), (None, false));
        assert_eq!(same, v);
    }

    #[test]
    fn token_fields_must_be_whole_numbers() {
        let ok = json!({"max_tokens": 32000, "thinking": {"type": "enabled", "budget_tokens": 2048}, "fallbacks": [{"model": "m", "max_tokens": 100}]});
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
        let runs = attempts(&json!({}), "claude-opus-5-5", false);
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
        assert!(check_inference_geo(&json!({"inference_geo": "eu"})).is_err());
        assert!(check_inference_geo(&json!({"inference_geo": 1})).is_err());
        // compaction: one extra pass over the prompt writing up to 128K tokens, and the summary may join the prompt
        let compact = json!({"context_management": {"edits": [{"type": "compact_20260112"}]}});
        assert!(wants_compaction(&compact));
        assert!(!wants_compaction(&json!({"context_management": {"edits": [{"type": "clear_tool_uses_20250919"}]}})));
        let want = (input as f64 * 4.0 + 128_000.0 * 20.0) / 1e6 + ((input + 128_000) as f64 * 4.0 + out as f64 * 20.0) / 1e6;
        assert!((cost(&compact, false) - want).abs() < 1e-9);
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
            est_input: 2_000, max_output: 1_024, worst_usd: 0.90, multi_pass: true, fast_requested: false, us_only_requested: false, done: false,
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
        meter.message(&json!({"model": "claude-opus-5-5", "usage": {"input_tokens": 1_000_000, "output_tokens": 0}}));
        meter.final_usage = true;
        let s = Settlement {
            app: app.clone(), sb: sb.clone(), meter, status: 200, started: Instant::now(), stream: false, reserved: 0.0,
            est_input: 2_000, max_output: 1_024, worst_usd: 50.0, multi_pass: false, fast_requested: false, us_only_requested: true, done: false,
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
        let mk = |meter: Meter, multi_pass: bool| Settlement {
            app: app.clone(), sb: sb.clone(), meter, status: 200, started: Instant::now(), stream: true, reserved: 0.0,
            est_input: 201_000, max_output: 32_000, worst_usd: 50.0, multi_pass, fast_requested: false, us_only_requested: false, done: false,
        };
        let s = mk(meter, false);
        let (parts, estimated, floor) = s.charges();
        assert!(estimated && floor == 0.0, "single pass with reported prompt: no upper-bound floor");
        assert_eq!((parts[0].1.cache_read, parts[0].1.output), (198_000, 32_000));
        drop(s);
        let spent = sb.meta.read().unwrap().usage.cost_usd;
        assert!((spent - want).abs() < 1e-9 && spent < 50.0, "{spent} vs {want}");
        // No message_start at all: the prompt is unknown, so the reserved bound is charged.
        let mut s = mk(Meter { model: "claude-opus-5-5".into(), ..Default::default() }, false);
        assert_eq!(s.charges().2, 50.0);
        s.done = true;
    }

    #[test]
    fn every_fallback_attempt_is_metered() {
        let mut m = Meter::default();
        m.message(&json!({"model": "claude-opus-4-8", "stop_reason": "end_turn", "usage": {"input_tokens": 1000, "output_tokens": 500,
            "iterations": [
                {"type": "message", "model": "claude-opus-5-5", "input_tokens": 1000, "output_tokens": 300, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0},
                {"type": "fallback_message", "model": "claude-opus-4-8", "input_tokens": 1000, "output_tokens": 500, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}]}}));
        m.final_usage = true;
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
    fn input_estimate_is_conservative_but_caps_images() {
        let text = "a".repeat(30_000);
        assert!(estimate_input_tokens(&json!({"messages": [{"content": text}]})) >= 10_000);
        let img = json!({"type": "base64", "media_type": "image/png", "data": "A".repeat(5_000_000)});
        assert_eq!(estimate_input_tokens(&img), 6_000);
    }
}
