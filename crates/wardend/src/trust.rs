//! Trust scores for AI tools, Guard mode sessions, sandboxes and MCP servers, worked out
//! from the audit log. A low score makes Guard mode ask more often; a high score never
//! makes it ask less than the user's profile says.
//!
//! The rule itself is `warden_core::trust` (pure). This module keeps it up to date: it
//! folds the audit log once at start, then every new record as it is written, and looks
//! at all scores again once a minute because incidents fade with time. When a level
//! changes it records `trust.changed`.
use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;
use warden_core::audit::Filter;
use warden_core::event::{Draft, Event, Severity};
use warden_core::trust::{Ledger, Subject, Trust};

use crate::state::AppRef;

/// Levels also change while nothing happens (incidents fade), so look again this often.
const RECHECK: Duration = Duration::from_secs(60);
/// Reasons shown in the list; `GET /api/trust/{kind}/{id}` has all of them.
const LIST_REASONS: usize = 3;

#[derive(Default)]
struct Scores {
    ledger: Ledger,
    /// The subjects whose level is "risky" right now, for [`is_risky`].
    risky: HashSet<Subject>,
}

/// One per process: [`is_risky`] is called from Guard mode without the app at hand.
fn scores() -> &'static RwLock<Scores> {
    static S: OnceLock<RwLock<Scores>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Whether the subject's score is "risky" right now. Guard mode then asks about risky
/// actions it would otherwise allow. Cheap (cached); never blocks on the audit log.
pub fn is_risky(kind: &str, id: &str) -> bool {
    scores().read().unwrap().risky.contains(&Subject::new(kind, id))
}

/// Starts keeping the scores up to date. Call once, after the sandboxes are loaded.
pub fn start(app: &AppRef) {
    // Subscribed before the log is read, so no record falls between the two.
    let mut live = app.audit.subscribe();
    let app = app.clone();
    tokio::spawn(async move {
        let path = app.audit.path().to_path_buf();
        let ledger = tokio::task::spawn_blocking(move || fold_file(&path)).await.unwrap_or_default();
        scores().write().unwrap().ledger = ledger;
        refresh(&app, scores(), None);
        let mut tick = tokio::time::interval(RECHECK);
        loop {
            tokio::select! {
                r = live.recv() => match r {
                    Ok(e) => on_event(&app, scores(), &e),
                    Err(RecvError::Lagged(_)) => catch_up(&app, scores()),
                    Err(RecvError::Closed) => return,
                },
                _ = tick.tick() => refresh(&app, scores(), None),
            }
        }
    });
}

/// The whole log on disk, folded once. Lines that cannot be read are skipped, as the
/// audit log itself does when it opens (`/api/audit/verify` reports them).
fn fold_file(path: &Path) -> Ledger {
    let mut ledger = Ledger::new();
    let Ok(file) = std::fs::File::open(path) else { return ledger };
    for line in BufReader::new(file).split(b'\n').map_while(Result::ok) {
        if let Ok(e) = serde_json::from_slice::<Event>(&line) {
            ledger.apply(&e);
        }
    }
    ledger
}

fn on_event(app: &AppRef, scores: &RwLock<Scores>, e: &Event) {
    let touched = {
        let mut s = scores.write().unwrap();
        if e.seq <= s.ledger.last_seq() {
            return; // already folded from the file
        }
        s.ledger.apply(e)
    };
    if !touched.is_empty() {
        refresh(app, scores, Some(&touched));
    }
}

/// The live stream dropped records (a burst): read them from the audit log's memory instead.
fn catch_up(app: &AppRef, scores: &RwLock<Scores>) {
    loop {
        let since = scores.read().unwrap().ledger.last_seq();
        let missed = app.audit.query(&Filter { since_seq: Some(since), limit: Some(5000), ..Default::default() });
        if missed.is_empty() {
            return;
        }
        for e in &missed {
            on_event(app, scores, e);
        }
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Sandboxes that are gone, the test lab's own sandboxes and MCP servers that are no
/// longer in their sandbox's settings have no score to show.
fn shown(app: &AppRef, s: &Subject) -> bool {
    let (sandbox, server) = match s.kind.as_str() {
        "sandbox" => (s.id.as_str(), None),
        "mcp" => s.id.split_once('.').map(|(sb, server)| (sb, Some(server))).unwrap_or(("", None)),
        _ => return true,
    };
    let Some(sb) = app.sandbox(sandbox).filter(|_| !crate::testlab::is_lab(sandbox)) else { return false };
    let listed = |server: &str| sb.meta.read().unwrap().ext.mcp.servers.iter().any(|m| m.name == server);
    server.is_none_or(listed)
}

/// Works out the level of the given subjects (None: all of them) and records
/// `trust.changed` for each one whose level is not the one last recorded.
fn refresh(app: &AppRef, scores: &RwLock<Scores>, only: Option<&[Subject]>) {
    let now = now_ms();
    let mut changes = vec![];
    {
        let mut s = scores.write().unwrap();
        let subjects: Vec<Subject> = match only {
            Some(list) => list.to_vec(),
            None => {
                s.risky.clear();
                s.ledger.subjects().cloned().collect()
            }
        };
        for subject in subjects {
            let Some(t) = s.ledger.trust(&subject, now) else {
                s.risky.remove(&subject);
                continue;
            };
            if t.level == "risky" {
                s.risky.insert(subject.clone());
            } else {
                s.risky.remove(&subject);
            }
            let was = s.ledger.recorded(&subject).map(|r| r.level.clone()).unwrap_or_else(|| "new".into());
            if was != t.level && shown(app, &subject) {
                changes.push((subject, was, t));
            }
        }
    }
    for (subject, was, t) in changes {
        // No sandbox id on purpose: the security analyst reads a sandbox's records, and an
        // alert about a falling score would lower the score again.
        let e = app.record(
            Draft::new("trust", "trust.changed", "daemon")
                .resource(format!("{}:{}", subject.kind, subject.id))
                .severity(if t.level == "risky" { Severity::Medium } else { Severity::Info })
                .details(json!({ "kind": subject.kind, "id": subject.id, "name": name(app, scores, &subject), "from": was, "to": t.level, "score": t.score, "reason": t.main_reason() })),
        );
        // Noted right away, so the next record about this subject does not report the change twice.
        scores.write().unwrap().ledger.note_recorded(&e);
    }
}

/// The names of the tools Guard mode can protect (the ids are fixed in the event brief).
fn tool_name(id: &str) -> String {
    match id {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "gemini" => "Gemini CLI",
        "antigravity" => "Antigravity",
        "cursor" => "Cursor",
        "grok" => "Grok",
        "copilot" => "GitHub Copilot",
        other => other,
    }
    .to_string()
}

fn sandbox_name(app: &AppRef, id: &str) -> String {
    app.sandbox(id).map(|sb| sb.meta.read().unwrap().name.clone()).unwrap_or_else(|| id.to_string())
}

/// What to call a subject. Never taken from what an agent wrote: a sandbox's name is the
/// one the user gave it, an MCP server's the one in the sandbox's settings.
fn name(app: &AppRef, scores: &RwLock<Scores>, s: &Subject) -> String {
    match s.kind.as_str() {
        "sandbox" => sandbox_name(app, &s.id),
        "tool" => tool_name(&s.id),
        "session" => match scores.read().unwrap().ledger.session_tool(s) {
            Some(tool) => format!("{} session", tool_name(tool)),
            None => "Guard mode session".to_string(),
        },
        _ => s.id.split_once('.').map(|(_, server)| server).unwrap_or(&s.id).to_string(),
    }
}

fn entry(app: &AppRef, scores: &RwLock<Scores>, s: &Subject, t: &Trust) -> Value {
    let mut v = json!({
        "kind": s.kind, "id": s.id, "name": name(app, scores, s), "score": t.score, "level": t.level, "summary": t.summary, "sample": t.sample,
        "reasons": t.reasons.iter().take(LIST_REASONS).map(|r| json!({ "points": r.points, "text": r.text, "count": r.count })).collect::<Vec<_>>(),
        "changed": scores.read().unwrap().ledger.recorded(s).map(|r| r.at.clone()),
    });
    match s.kind.as_str() {
        "session" => v["tool"] = json!(scores.read().unwrap().ledger.session_tool(s)),
        "mcp" => {
            let sandbox = s.id.split('.').next().unwrap_or("");
            v["sandbox"] = json!(sandbox);
            v["sandbox_name"] = json!(sandbox_name(app, sandbox));
        }
        _ => {}
    }
    v
}

/// Every score there is to show: what needs attention first, then by name.
fn list_json(app: &AppRef, scores: &RwLock<Scores>) -> Vec<Value> {
    let now = now_ms();
    let all: Vec<(Subject, Trust)> = {
        let s = scores.read().unwrap();
        s.ledger.subjects().filter_map(|sub| Some((sub.clone(), s.ledger.trust(sub, now)?))).collect()
    };
    let rank = |level: &str| ["risky", "watch", "good", "new"].iter().position(|l| *l == level).unwrap_or(4);
    let mut out: Vec<Value> = all.iter().filter(|(s, _)| shown(app, s)).map(|(s, t)| entry(app, scores, s, t)).collect();
    out.sort_by_key(|v| (rank(v["level"].as_str().unwrap_or("")), v["name"].as_str().unwrap_or("").to_lowercase(), v["id"].as_str().unwrap_or("").to_string()));
    out
}

/// One score with every reason and the records behind each (as far as the audit log
/// still has them in memory; older ones are listed by number only).
fn one_json(app: &AppRef, scores: &RwLock<Scores>, s: &Subject) -> Option<Value> {
    let t = scores.read().unwrap().ledger.trust(s, now_ms()).filter(|_| shown(app, s))?;
    let mut v = entry(app, scores, s, &t);
    v["reasons"] = t.reasons.iter().map(|r| {
        let evidence: Vec<Value> = r.evidence_seq.iter().map(|&seq| {
            match app.audit.query(&Filter { since_seq: Some(seq.saturating_sub(1)), limit: Some(1), ..Default::default() }).first().filter(|e| e.seq == seq) {
                Some(e) => {
                    let h = warden_core::humanize::describe(e);
                    json!({ "seq": seq, "ts": e.ts, "summary": h.summary, "tone": h.tone, "sandbox_id": e.sandbox_id })
                }
                None => json!({ "seq": seq }),
            }
        }).collect();
        json!({ "points": r.points, "text": r.text, "count": r.count, "evidence_seq": r.evidence_seq, "evidence": evidence })
    }).collect();
    Some(v)
}

async fn list(State(app): State<AppRef>) -> Json<Vec<Value>> {
    Json(list_json(&app, scores()))
}

async fn one(State(app): State<AppRef>, UrlPath((kind, id)): UrlPath<(String, String)>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    one_json(&app, scores(), &Subject::new(&kind, id))
        .map(Json)
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(json!({ "error": "There is no trust score for this yet. A score appears once AgentWarden has seen it do something." }))))
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/trust", get(list)).route("/api/trust/{kind}/{id}", get(one))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::testutil;

    fn record(app: &AppRef, category: &str, action: &str, sandbox: Option<&str>, result: &str, severity: Severity, source: &str, details: Value) -> Event {
        let mut d = Draft::new(category, action, source).result(result).severity(severity).details(details);
        if let Some(sb) = sandbox {
            d = d.sandbox(sb);
        }
        app.record(d)
    }

    /// Feeds every record the app has written into `scores`, like the live stream does.
    fn feed(app: &AppRef, scores: &RwLock<Scores>) {
        catch_up(app, scores);
    }

    fn changes(app: &AppRef) -> Vec<Event> {
        let mut v = app.audit.query(&Filter { category: Some("trust".into()), limit: Some(500), ..Default::default() });
        v.reverse();
        v
    }

    fn harmless(app: &AppRef, sb: &str, n: usize) {
        for _ in 0..n {
            record(app, "process", "process.start", Some(sb), "ok", Severity::Info, "os-monitor", json!({}));
        }
    }

    /// The guard records of the fixture, written through the real audit log.
    fn record_guard_fixture(app: &AppRef) {
        for line in include_str!("../../warden-core/tests/trust-guard-events.jsonl").lines().filter(|l| !l.trim().is_empty()) {
            let v: Value = serde_json::from_str(line).unwrap();
            for _ in 0..v.get("repeat").and_then(Value::as_u64).unwrap_or(1) {
                record(app, "guard", v["action"].as_str().unwrap(), None, v["result"].as_str().unwrap(), Severity::parse(v["severity"].as_str().unwrap()).unwrap(), "daemon", v["details"].clone());
            }
        }
    }

    #[test]
    fn a_sandbox_goes_from_new_to_good_to_risky_and_each_change_is_recorded_once() {
        let app = testutil::app("trust-levels");
        let scores = RwLock::new(Scores::default());
        testutil::sandbox(&app, "tsb1", Default::default());
        harmless(&app, "tsb1", 19);
        feed(&app, &scores);
        assert_eq!(list_json(&app, &scores)[0]["level"], "new");
        assert!(list_json(&app, &scores)[0]["score"].is_null() && list_json(&app, &scores)[0]["changed"].is_null());
        assert!(changes(&app).is_empty());

        harmless(&app, "tsb1", 1);
        feed(&app, &scores);
        let c = changes(&app);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].severity, &c[0].details["from"], &c[0].details["to"], &c[0].details["score"]), (Severity::Info, &json!("new"), &json!("good"), &json!(100)));
        assert!(c[0].sandbox_id.is_none(), "kept out of the sandbox's own records, so the analyst cannot react to it");
        feed(&app, &scores); // the trust.changed record itself comes back through the stream
        harmless(&app, "tsb1", 30);
        feed(&app, &scores);
        assert_eq!(changes(&app).len(), 1, "no second record while the level stays");

        let tamper = record(&app, "sandbox", "sandbox.tamper", Some("tsb1"), "denied", Severity::High, "daemon", json!({}));
        record(&app, "alert", "alert.raised", Some("tsb1"), "ok", Severity::Critical, "analyzer", json!({ "rule": "suspicious_command" }));
        feed(&app, &scores);
        let c = changes(&app);
        assert_eq!(c.iter().map(|e| e.details["to"].as_str().unwrap()).collect::<Vec<_>>(), vec!["good", "watch", "risky"]);
        let last = c.last().unwrap();
        assert_eq!(last.severity, Severity::Medium);
        assert_eq!(last.details["name"], "tsb1");
        assert_eq!(last.details["reason"], "tried to get out of its sandbox (stopped)");
        assert_eq!(warden_core::humanize::describe(last).summary,
            "The sandbox \"tsb1\" now counts as risky (trust score 38 of 100). Main reason: tried to get out of its sandbox (stopped). Look at what it did before you let it continue.");

        let listed = list_json(&app, &scores);
        assert_eq!((&listed[0]["kind"], &listed[0]["id"], &listed[0]["score"], &listed[0]["level"]), (&json!("sandbox"), &json!("tsb1"), &json!(38), &json!("risky")));
        assert_eq!(listed[0]["changed"], json!(last.ts));
        assert!(listed[0]["reasons"][0].get("evidence_seq").is_none(), "the list is short; the details are one call away");
        let detail = one_json(&app, &scores, &Subject::new("sandbox", "tsb1")).unwrap();
        let first = &detail["reasons"][0];
        assert_eq!((&first["points"], &first["count"], &first["evidence_seq"]), (&json!(-40), &json!(1), &json!([tamper.seq])));
        assert_eq!(first["evidence"][0]["seq"], json!(tamper.seq));
        assert_eq!(first["evidence"][0]["summary"], json!(warden_core::humanize::describe(&tamper).summary));
        assert!(one_json(&app, &scores, &Subject::new("sandbox", "nope")).is_none());
        assert!(one_json(&app, &scores, &Subject::new("tool", "tsb1")).is_none());
    }

    #[test]
    fn guard_fixture_scores_sessions_and_tools_and_feeds_is_risky() {
        let app = testutil::app("trust-guard");
        let scores = RwLock::new(Scores::default());
        record_guard_fixture(&app);
        feed(&app, &scores);
        let listed = list_json(&app, &scores);
        let got: Vec<(&str, &str, &str, Option<u64>, &str)> = listed.iter()
            .map(|v| (v["kind"].as_str().unwrap(), v["id"].as_str().unwrap(), v["name"].as_str().unwrap(), v["score"].as_u64(), v["level"].as_str().unwrap()))
            .collect();
        assert_eq!(got, vec![
            ("tool", "claude-code", "Claude Code", Some(5), "risky"),
            ("session", "k3v9x2m4qa", "Claude Code session", Some(1), "risky"),
            ("tool", "codex", "Codex", Some(100), "good"),
            ("session", "b7c1d5e8fz", "Codex session", Some(100), "good"),
            ("session", "p0q9r8s7t6", "Codex session", Some(96), "good"),
        ]);
        assert_eq!(listed[1]["tool"], "claude-code");
        assert_eq!(listed[1]["reasons"].as_array().unwrap().len(), LIST_REASONS);
        let risky = |kind: &str, id: &str| scores.read().unwrap().risky.contains(&Subject::new(kind, id));
        assert!(risky("tool", "claude-code") && risky("session", "k3v9x2m4qa"));
        assert!(!risky("tool", "codex") && !risky("session", "b7c1d5e8fz") && !risky("session", "p0q9r8s7t6") && !risky("tool", "unknown"));
        // Guard records have no sandbox, and their evidence is found all the same.
        let detail = one_json(&app, &scores, &Subject::new("session", "k3v9x2m4qa")).unwrap();
        assert_eq!(detail["reasons"].as_array().unwrap().len(), 4);
        assert!(detail["reasons"][0]["evidence"][0]["ts"].is_string());
        assert!(changes(&app).iter().any(|e| e.details["to"] == "risky" && e.details["kind"] == "tool"
            && warden_core::humanize::describe(e).summary.ends_with("AgentWarden will ask you before its risky actions.")));
    }

    #[test]
    fn the_log_on_disk_gives_the_same_scores_and_changes_are_not_recorded_again() {
        let app = testutil::app("trust-fold");
        let scores = RwLock::new(Scores::default());
        testutil::sandbox(&app, "tsb2", Default::default());
        harmless(&app, "tsb2", 25);
        record(&app, "api", "api.redaction", Some("tsb2"), "ok", Severity::Medium, "gateway", json!({}));
        record_guard_fixture(&app);
        feed(&app, &scores);
        feed(&app, &scores);
        let live = list_json(&app, &scores);
        let recorded = changes(&app).len();
        assert!(recorded >= 3, "{recorded}");

        // A restart: fold the file, then look at every score once.
        let again = RwLock::new(Scores { ledger: fold_file(app.audit.path()), ..Default::default() });
        refresh(&app, &again, None);
        assert_eq!(list_json(&app, &again), live);
        assert_eq!(changes(&app).len(), recorded, "levels already in the log are not reported a second time");
        assert!(again.read().unwrap().risky.contains(&Subject::new("tool", "claude-code")));
        // Records that were already folded from the file are skipped when the stream delivers them.
        let before = again.read().unwrap().ledger.last_seq();
        for e in app.audit.query(&Filter { since_seq: Some(0), limit: Some(5000), ..Default::default() }) {
            on_event(&app, &again, &e);
        }
        assert_eq!(again.read().unwrap().ledger.last_seq(), before);
        assert_eq!(list_json(&app, &again), live);
    }

    #[test]
    fn is_risky_answers_from_the_cached_levels() {
        let tool = Subject::new("tool", "unit-test-only-tool");
        assert!(!is_risky("tool", &tool.id), "unknown subjects are not risky");
        scores().write().unwrap().risky.insert(tool.clone());
        assert!(is_risky("tool", &tool.id));
        assert!(!is_risky("session", &tool.id) && !is_risky("tool", "another-tool"));
        scores().write().unwrap().risky.remove(&tool);
        assert!(!is_risky("tool", &tool.id));
    }

    #[test]
    fn destroyed_and_test_lab_sandboxes_have_no_score_to_show() {
        let app = testutil::app("trust-hidden");
        let scores = RwLock::new(Scores::default());
        let with_server = |id: &str| {
            let sb = testutil::sandbox(&app, id, Default::default());
            sb.meta.write().unwrap().ext.mcp = serde_json::from_value(json!({ "servers": [{ "name": "files" }] })).unwrap();
        };
        with_server("tsb3");
        with_server("tsblab3");
        crate::testlab::mark_lab_for_test("tsblab3");
        for sb in ["tsb3", "tsblab3", "tsbgone3"] {
            record(&app, "alert", "alert.raised", Some(sb), "ok", Severity::Critical, "analyzer", json!({ "rule": "ransomware_like" }));
            record(&app, "mcp", "mcp.injection", Some(sb), "ok", Severity::High, "mcp-guard", json!({ "server": "files" }));
        }
        feed(&app, &scores);
        let ids: Vec<String> = list_json(&app, &scores).iter().map(|v| format!("{}:{}", v["kind"].as_str().unwrap(), v["id"].as_str().unwrap())).collect();
        assert_eq!(ids, vec!["mcp:tsb3.files", "sandbox:tsb3"]);
        let listed = list_json(&app, &scores);
        assert_eq!((&listed[0]["name"], &listed[0]["sandbox"], &listed[0]["sandbox_name"]), (&json!("files"), &json!("tsb3"), &json!("tsb3")));
        assert!(changes(&app).iter().all(|e| e.details["id"].as_str().unwrap().starts_with("tsb3")), "nothing is recorded about the hidden ones");
        assert!(one_json(&app, &scores, &Subject::new("sandbox", "tsblab3")).is_none());
        // A server name that is not in the sandbox's settings gets no entry either.
        record(&app, "mcp", "mcp.call", Some("tsb3"), "ok", Severity::Info, "mcp-guard", json!({ "server": "made-up" }));
        feed(&app, &scores);
        assert!(one_json(&app, &scores, &Subject::new("mcp", "tsb3.made-up")).is_none());
        assert_eq!(list_json(&app, &scores).len(), 2);
        assert!(one_json(&app, &scores, &Subject::new("mcp", "tsbgone3.files")).is_none());
    }
}
