//! The contract between Guard mode and one AI tool's hook format. No I/O and nothing
//! of the daemon in here: the hook program (`warden-guard`) uses the same code when
//! the daemon is not running.
use std::path::PathBuf;

use serde_json::Value;
use warden_core::guard::{Action, Rule};

/// What a tool's hook message means, in one shape for every tool.
#[derive(Debug, Clone)]
pub enum HookEvent {
    /// The tool is about to do something and waits for the answer.
    Before(Action),
    /// The tool did something. `output` is what the AI is about to read (a file's text, a
    /// page, a command's output), as far as the tool reports it.
    After { action: Action, output: String, failed: bool },
    /// The person's own request to the tool.
    Prompt { session: String, cwd: Option<PathBuf>, text: String },
    SessionStart { session: String, cwd: Option<PathBuf> },
    SessionEnd { session: String },
}

/// What Guard mode decided, for a dialect to put into the tool's own answer.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    /// Allow: say nothing, so the tool's own permission questions still apply (never answer
    /// "allow" where that would skip them). Ask: only when [`Dialect::asks_natively`]; otherwise
    /// Guard mode has already asked the person itself and passes Allow or Block. Block: refuse.
    pub rule: Rule,
    /// For the AI: why it was refused and what to do instead (stop, tell the user).
    pub for_model: String,
    /// For the person, where the tool shows hook messages.
    pub for_user: String,
    /// After an action: a notice to put in front of what the AI reads (possible prompt injection).
    pub warning: Option<String>,
    /// [vault] After an action: what the AI should get instead of the tool's result (keys hidden),
    /// in the shape [`Dialect::replaceable`] gave. Only set for a dialect that gave one.
    pub output: Option<Value>,
}

/// What the hook program prints and how it exits.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct HookReply {
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub exit: i32,
}

/// One AI tool's hook format: reads its messages, writes its answers. No I/O.
pub trait Dialect: Send + Sync {
    /// Integration id, as in the hook command line: `warden-guard.exe hook <id> <event>`.
    fn id(&self) -> &'static str;
    /// None: an event Guard mode does not handle (answer with nothing, exit 0).
    fn parse(&self, event: &str, payload: &Value) -> Option<HookEvent>;
    /// A message of a helper (sub-agent) that has a session id of its own: that id, and the id
    /// of the session or helper that started it. None: not a helper's message, or the tool files
    /// its helpers under the person's session itself.
    fn helper(&self, _payload: &Value) -> Option<(String, String)> {
        None
    }
    /// Why this dialect refuses a call whatever the rules say: it cannot be checked as it is
    /// (several web addresses in one step, for example). None: an ordinary call.
    fn refuses(&self, _event: &str, _payload: &Value) -> Option<&'static str> {
        None
    }
    /// Whether the tool can put a question to the person itself when a hook says "ask".
    fn asks_natively(&self, event: &str, payload: &Value) -> bool;
    fn reply(&self, event: &str, payload: &Value, outcome: &Outcome) -> HookReply;
    /// [vault] The part of the message that holds the tool's result, when this tool lets a hook
    /// put another text in its place before the AI reads it. None: it does not.
    fn replaceable<'a>(&self, _event: &str, _payload: &'a Value) -> Option<&'a Value> {
        None
    }
    /// How long Guard mode may hold one of this tool's hooks while it asks the person in
    /// AgentWarden (seconds). The time limit written into the tool's settings must be longer.
    fn ask_seconds(&self) -> u64 {
        120
    }
}
