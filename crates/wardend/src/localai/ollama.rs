//! The few calls AgentWarden makes to Ollama's API on this PC.
//! API reference: https://docs.ollama.com/api (checked December 2026).
use std::time::Duration;

use serde_json::{json, Value};

/// Ollama's standard port. The address is fixed: no project, agent or setting can change it.
const PORT: u16 = 11434;
/// Only for AgentWarden's own tests: the port of a mock server, still on 127.0.0.1.
const TEST_PORT_VAR: &str = "WARDEN_TEST_OLLAMA_PORT";

const LIST_LIMIT: Duration = Duration::from_secs(3);
/// Largest answer read from the server.
const MAX_BODY: usize = 1 << 20;
/// Enough for the instructions and a shortened task; a small context needs less memory.
const CONTEXT_TOKENS: u32 = 4096;
/// The answer is a short list of facts.
const ANSWER_TOKENS: u32 = 400;
/// Frees the memory soon after the answer, so a game or other work gets it back.
const KEEP_ALIVE: &str = "30s";

pub struct Ollama {
    /// None: the standard port, or the tests' port, looked up at each call. The daemon keeps
    /// one client for its whole life, and a test's mock server starts after that client exists.
    port: Option<u16>,
    http: reqwest::Client,
}

/// The models in Ollama's list.
#[derive(Debug, Default, PartialEq)]
pub struct Models {
    /// Can be used: run on this PC and write text.
    pub local: Vec<String>,
    /// Run on somebody else's server through Ollama. Never used: the task would leave the PC.
    pub online: Vec<String>,
}

impl Ollama {
    pub fn new() -> Self {
        Self::with(None)
    }

    #[cfg(test)]
    pub fn at_port(port: u16) -> Self {
        Self::with(Some(port))
    }

    fn with(port: Option<u16>) -> Self {
        // No proxy and no redirects: the task must not be able to leave this PC.
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_default();
        Self { port, http }
    }

    fn base(&self) -> String {
        let port = self.port.or_else(|| std::env::var(TEST_PORT_VAR).ok().and_then(|p| p.parse().ok())).unwrap_or(PORT);
        format!("http://127.0.0.1:{port}")
    }

    /// The models the user already has.
    pub async fn models(&self) -> Result<Models, String> {
        let list = read_json(self.http.get(format!("{}/api/tags", self.base())).timeout(LIST_LIMIT)).await?;
        Ok(sort_models(&list))
    }

    /// Loads `model` if it is not loaded yet (a chat without messages), with the same settings
    /// as the questions, so that a question does not load it again. `keep_longer`: see
    /// `keep_alive` (part V).
    pub async fn load(&self, model: &str, keep_longer: bool) -> Result<(), String> {
        read_json(self.http.post(format!("{}/api/chat", self.base())).json(&load_body(model, keep_longer))).await.map(drop)
    }

    /// Asks `model` one question and returns its answer, which has the shape of `schema` if the
    /// model behaves: the caller still has to check every value.
    pub async fn ask(&self, model: &str, system: &str, question: &str, schema: &Value, keep_longer: bool) -> Result<Value, String> {
        let body = request_body(model, system, question, schema, keep_longer);
        let answer = read_json(self.http.post(format!("{}/api/chat", self.base())).json(&body)).await?;
        parse_answer(&answer)
    }
}

fn options() -> Value {
    json!({ "temperature": 0, "num_ctx": CONTEXT_TOKENS, "num_predict": ANSWER_TOKENS })
}

fn load_body(model: &str, keep_longer: bool) -> Value {
    json!({ "model": model, "messages": [], "keep_alive": keep_alive(keep_longer), "options": options() })
}

fn request_body(model: &str, system: &str, question: &str, schema: &Value, keep_longer: bool) -> Value {
    json!({
        "model": model,
        "messages": [{ "role": "system", "content": system }, { "role": "user", "content": question }],
        "format": schema,
        "stream": false,
        "think": false,
        "keep_alive": keep_alive(keep_longer),
        "options": options()
    })
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Ollama marks models that run on another server with `remote_host` / `remote_model`.
fn is_remote(v: &Value) -> bool {
    !text(v, "remote_host").is_empty() || !text(v, "remote_model").is_empty()
}

fn sort_models(list: &Value) -> Models {
    let mut out = Models::default();
    for m in list.get("models").and_then(Value::as_array).into_iter().flatten().take(200) {
        let name = text(m, "name");
        if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
            continue;
        }
        // Newer versions say what a model can do; models for search indexes cannot write text.
        let writes_text = m.get("capabilities").and_then(Value::as_array).is_none_or(|c| c.is_empty() || c.iter().any(|x| x == "completion"));
        let tag = name.rsplit(':').next().unwrap_or("");
        if is_remote(m) || tag == "cloud" || tag.ends_with("-cloud") {
            out.online.push(name.into());
        } else if writes_text {
            out.local.push(name.into());
        }
    }
    out
}

fn parse_answer(v: &Value) -> Result<Value, String> {
    if is_remote(v) {
        return Err("The model does not run on this PC, so its answer was not used.".into());
    }
    if text(v, "done_reason") == "length" {
        return Err("The model's answer was too long and was cut off.".into());
    }
    v.get("message")
        .map(|m| text(m, "content"))
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .filter(Value::is_object)
        .ok_or_else(|| "The model's answer could not be understood.".into())
}

async fn read_json(req: reqwest::RequestBuilder) -> Result<Value, String> {
    let unreadable = |_| "Ollama's answer could not be read.".to_string();
    let mut resp = req.send().await.map_err(|e| if e.is_connect() { "Ollama is not running on this PC.".to_string() } else { "Ollama did not answer.".to_string() })?;
    let status = resp.status();
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(unreadable)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err("Ollama's answer was too large.".into());
        }
        body.extend_from_slice(&chunk);
    }
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if !status.is_success() {
        // Ollama explains itself in {"error": "..."}, for example when there is too little memory.
        let why: String = text(&v, "error").chars().filter(|c| !c.is_control()).take(200).collect();
        return Err(if why.is_empty() { format!("Ollama answered with error {}.", status.as_u16()) } else { format!("Ollama reported a problem: {why}") });
    }
    if v.is_null() { Err("Ollama's answer could not be read.".into()) } else { Ok(v) }
}

// ---- Second opinion (part V, `crate::review`) -------------------------------------------

/// Loading the model takes longer than an AI tool's hook can wait, and one question to the
/// person is often followed by the next within minutes. So while the person has Second
/// opinion turned on, the model stays in memory this long instead of `KEEP_ALIVE`; the page
/// where they turn it on says so.
const KEEP_FOR_REVIEW: &str = "5m";

/// How long Ollama keeps the model after a request. Ollama goes by the last request, so
/// while Second opinion is on every request asks for the longer time (`keep_longer`), the
/// local AI's own included: one with the short time would unload the model early.
fn keep_alive(keep_longer: bool) -> &'static str {
    if keep_longer { KEEP_FOR_REVIEW } else { KEEP_ALIVE }
}

impl Ollama {
    /// Whether `model` is in memory right now with the settings of the questions, so that a
    /// question is answered without loading anything first (`GET /api/ps`).
    pub async fn loaded(&self, model: &str) -> Result<bool, String> {
        let list = read_json(self.http.get(format!("{}/api/ps", self.base())).timeout(LIST_LIMIT)).await?;
        Ok(is_loaded(&list, model))
    }

    /// `ask` for a second opinion, which tells two failures apart. The outer error: Ollama
    /// did not answer. The inner one: it did, with nothing that can be used.
    pub async fn ask_for_review(&self, model: &str, system: &str, question: &str, schema: &Value) -> Result<Result<Value, String>, String> {
        let body = request_body(model, system, question, schema, true);
        let answer = read_json(self.http.post(format!("{}/api/chat", self.base())).json(&body)).await?;
        Ok(parse_answer(&answer))
    }
}

fn is_loaded(list: &Value, model: &str) -> bool {
    list.get("models").and_then(Value::as_array).into_iter().flatten().any(|m| {
        // Another program may have loaded it with another context size: Ollama would then
        // load it again for our question. Older versions do not say the size.
        let same_size = m.get("context_length").and_then(Value::as_u64).is_none_or(|c| c == CONTEXT_TOKENS as u64);
        text(m, "name") == model && !is_remote(m) && same_size
    })
}

// ---- end of the second opinion's part ---------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_models_on_this_pc_are_offered() {
        let list = json!({ "models": [
            { "name": "gemma4:12b", "capabilities": ["completion", "vision"] },
            { "name": "llama3.2:latest" },
            { "name": "nomic-embed-text:latest", "capabilities": ["embedding"] },
            { "name": "big:latest", "remote_model": "big", "remote_host": "https://ollama.com:443" },
            { "name": "gpt-oss:120b-cloud" },
            { "name": "qwen3-coder:cloud" },
            { "name": "bad\nname" },
            { "size": 1 }
        ]});
        let m = sort_models(&list);
        assert_eq!(m.local, ["gemma4:12b", "llama3.2:latest"]);
        assert_eq!(m.online, ["big:latest", "gpt-oss:120b-cloud", "qwen3-coder:cloud"]);
        assert_eq!(sort_models(&json!({})), Models::default());
    }

    #[test]
    fn loading_uses_the_settings_of_the_questions() {
        let (load, ask) = (load_body("m", false), request_body("m", "s", "q", &json!({}), false));
        assert_eq!(load["messages"], json!([]));
        assert_eq!((&load["options"], &load["keep_alive"]), (&ask["options"], &ask["keep_alive"]));
    }

    #[test]
    fn answers() {
        let reply = |content: &str| json!({ "done": true, "done_reason": "stop", "message": { "role": "assistant", "content": content } });
        assert_eq!(parse_answer(&reply("{\"kind\": \"website\"}")).unwrap()["kind"], "website");
        for bad in ["", "sure!", "[1]", "{\"kind\": \"web"] {
            assert!(parse_answer(&reply(bad)).is_err(), "{bad}");
        }
        let mut cut = reply("{}");
        cut["done_reason"] = json!("length");
        assert!(parse_answer(&cut).unwrap_err().contains("cut off"));
        let mut remote = reply("{}");
        remote["remote_host"] = json!("https://ollama.com:443");
        assert!(parse_answer(&remote).unwrap_err().contains("does not run on this PC"));
        assert!(parse_answer(&json!({})).is_err());
    }

    // Second opinion (part V).
    #[test]
    fn a_model_counts_as_loaded_only_if_a_question_needs_no_load() {
        let ps = json!({ "models": [
            { "name": "gemma4:12b", "model": "gemma4:12b", "size_vram": 1, "context_length": 4096 },
            { "name": "old:latest" },
            { "name": "wide:latest", "context_length": 32768 },
            { "name": "big:cloud", "remote_host": "https://ollama.com:443", "context_length": 4096 }
        ]});
        assert!(is_loaded(&ps, "gemma4:12b") && is_loaded(&ps, "old:latest"));
        for no in ["wide:latest", "big:cloud", "gemma4", "other:7b", ""] {
            assert!(!is_loaded(&ps, no), "{no}");
        }
        assert!(!is_loaded(&json!({ "models": [] }), "gemma4:12b") && !is_loaded(&json!({}), "gemma4:12b"));
    }

    #[test]
    fn keeping_the_model_longer_changes_nothing_else() {
        let schema = json!({ "type": "object" });
        let (ask, kept) = (request_body("gemma4:12b", "s", "q", &schema, false), request_body("gemma4:12b", "s", "q", &schema, true));
        assert_eq!((&ask["keep_alive"], &kept["keep_alive"]), (&json!("30s"), &json!("5m")));
        // The same settings, or Ollama would load the model again for the other kind of question.
        assert_eq!((&kept["options"], &kept["messages"], &kept["format"], &kept["think"]), (&ask["options"], &ask["messages"], &ask["format"], &ask["think"]));
        let (load, kept) = (load_body("gemma4:12b", false), load_body("gemma4:12b", true));
        assert_eq!((&load["keep_alive"], &kept["keep_alive"], &kept["options"]), (&json!("30s"), &json!("5m"), &ask["options"]));
    }

}
