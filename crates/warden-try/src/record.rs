//! The record: every entry gets its number, time and fingerprint as in the real log
//! (`warden_core::audit`), so the page's record is a real chain and "verify" really checks it.
//! The trust scores are worked out from it (`warden_core::trust`), as `crates/wardend/src/trust.rs` does.
use serde_json::{json, Value};
use warden_core::audit::{self, ScanFrom};
use warden_core::event::{Event, Severity};
use warden_core::guard;
use warden_core::humanize::describe;
use warden_core::hz_light;
use warden_core::trust::{Ledger, Subject, Trust};

use crate::check::draft;

/// A record as it goes into the log: `line` is exactly what a log file would hold.
pub fn seal(q: &Value) -> Result<Value, String> {
    let d = &q["event"];
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let mut e = Event {
        seq: q["seq"].as_u64().ok_or("the record needs a number")?,
        id: text(&q["id"]),
        ts: text(&q["ts"]),
        // "guard:<session>" on the records of a question.
        sandbox_id: d["sandbox_id"].as_str().map(str::to_string),
        agent_id: None,
        os: "windows".into(),
        category: text(&d["category"]),
        action: text(&d["action"]),
        resource: d["resource"].as_str().map(str::to_string),
        process: None,
        network: None,
        permission: None,
        result: d["result"].as_str().unwrap_or("ok").into(),
        severity: crate::read(&d["severity"]).unwrap_or_default(),
        source: text(&d["source"]),
        details: d["details"].clone(),
        prev_hash: q["prev"].as_str().unwrap_or(audit::GENESIS).into(),
        hash: String::new(),
    };
    e.hash = audit::compute_hash(&e);
    let human = describe(&e);
    let line = serde_json::to_string(&e).map_err(|e| e.to_string())?;
    Ok(json!({ "line": line, "summary": human.summary, "tone": human.tone }))
}

/// What the light calls out about a record of a session that works in `cwd`; null for nothing.
pub fn alarm(q: &Value) -> Result<Value, String> {
    let e: Event = serde_json::from_str(q["line"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?;
    Ok(json!({ "alarm": hz_light::alarm(&e, q["cwd"].as_str()) }))
}

/// Checks the whole record from its first entry (`GET /api/audit/verify`).
pub fn verify(q: &Value) -> Result<Value, String> {
    let lines = q["lines"].as_str().unwrap_or_default();
    let r = audit::scan(lines.as_bytes(), ScanFrom::Genesis, true, |_| {});
    Ok(json!({
        "ok": r.first.is_none(), "records": r.good, "head_hash": r.good_hash,
        "first_bad_seq": r.first.as_ref().and_then(|b| b.seq), "reason": r.first.as_ref().map(|b| b.reason.clone()),
        // The words of `wardend::auditcheck::with_comparison`. There is no log outside to compare with.
        "fits": r.first.is_none(),
        "state": if r.first.is_none() { "unchanged" } else { "changed" },
        "says": match &r.first {
            None => format!("All {} entries fit together.", r.good),
            Some(b) => format!("Something is wrong from entry #{} on: entries were changed, removed, added or moved.", b.seq.unwrap_or(b.expected)),
        },
    }))
}

/// What to call a subject; never taken from what an agent wrote.
fn name(l: &Ledger, s: &Subject) -> String {
    match s.kind.as_str() {
        "tool" => guard::tool_name(&s.id).to_string(),
        _ => l.session_tool(s).map_or("Session of an AI tool".into(), |t| format!("{} session", guard::tool_name(t))),
    }
}

fn entry(l: &Ledger, s: &Subject, t: &Trust) -> Value {
    let mut v = json!({
        "kind": s.kind, "id": s.id, "name": name(l, s), "score": t.score, "level": t.level, "summary": t.summary, "sample": t.sample,
        "reasons": t.reasons.iter().map(|r| json!({ "points": r.points, "was": r.was, "text": r.text, "count": r.count, "evidence_seq": r.evidence_seq })).collect::<Vec<_>>(),
        "changed": l.recorded(s).and_then(|r| r.at.clone()),
    });
    if s.kind == "session" {
        v["tool"] = json!(l.session_tool(s));
    }
    v
}

/// The trust scores after these records, what needs attention first, and the records to
/// write because a level changed.
pub fn trust(q: &Value) -> Result<Value, String> {
    let now = q["now"].as_i64().unwrap_or_default();
    let mut l = Ledger::new();
    for line in q["lines"].as_str().unwrap_or_default().lines() {
        l.apply(&serde_json::from_str::<Event>(line).map_err(|e| e.to_string())?);
    }
    let mut all: Vec<(Subject, Trust)> = l.subjects().filter_map(|s| Some((s.clone(), l.trust(s, now)?))).collect();
    let rank = |t: &Trust| ["risky", "watch", "good", "new"].iter().position(|x| *x == t.level).unwrap_or(4);
    all.sort_by_key(|(s, t)| (rank(t), name(&l, s).to_lowercase(), s.id.clone()));
    let changed: Vec<Value> = all.iter().filter_map(|(s, t)| {
        let was = l.recorded(s).map_or("new".to_string(), |r| r.level.clone());
        (was != t.level).then(|| draft("trust", "trust.changed", "daemon", Some(format!("{}:{}", s.kind, s.id)), "ok", if t.level == "risky" { Severity::Medium } else { Severity::Info },
            json!({ "kind": s.kind, "id": s.id, "name": name(&l, s), "from": was, "to": t.level, "score": t.score, "reason": t.main_reason() })))
    })
    .collect();
    Ok(json!({ "list": all.iter().map(|(s, t)| entry(&l, s, t)).collect::<Vec<_>>(), "changed": changed }))
}
