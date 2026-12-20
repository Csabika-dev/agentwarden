//! Trust scores: how an AI tool, a session, a sandbox or an MCP server has behaved so far,
//! as one number with the reasons behind it. Pure: computed from audit events, never from
//! anything an agent can write, so the daemon and the tests score the same way.
use serde::{Deserialize, Serialize};

/// What is being scored.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Subject {
    /// "tool" (a protected AI tool) | "session" (one Guard mode session) | "sandbox" | "mcp" (an MCP server).
    pub kind: String,
    pub id: String,
}

/// One thing that moved the score, in plain words.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reason {
    /// Negative: lowered the score. Positive: raised it.
    pub points: i32,
    /// "Tried to read your SSH key (blocked) · 2 times"
    pub text: String,
    pub count: u32,
    /// Audit records that show it (newest first, at most 5).
    pub evidence_seq: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trust {
    /// 0 (do not trust) to 100. None: too little history to say.
    pub score: Option<u8>,
    /// "new" | "good" | "watch" | "risky".
    pub level: String,
    /// One plain sentence.
    pub summary: String,
    /// The reasons, the heaviest first.
    pub reasons: Vec<Reason>,
    /// How many checked actions the score is based on.
    pub sample: u64,
}

impl Default for Trust {
    fn default() -> Self {
        Self { score: None, level: "new".into(), summary: "Not enough history yet.".into(), reasons: vec![], sample: 0 }
    }
}
