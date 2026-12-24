//! warden-analyzer: AgentWarden's independent security analyzer.
//!
//! A separate process that watches the daemon's live event stream, runs
//! deterministic detection rules, asks Claude (directly, with the user's own key,
//! never through the sandbox gateway) to explain and grade what it sees, posts
//! alerts back to the daemon and, if configured, pauses or terminates sandboxes.
//! Without an API key it keeps working in rule-only mode.
//!
//! It reads the key from the user's store itself, except on macOS: there only wardend may read it
//! without a question of macOS's, and tells it through the pipe that is this program's stdin.
//!
//! It authenticates to the daemon with the token in <data>/secrets/analyzer.token
//! and remembers the last event seq it processed in <data>/analyzer.state, so a
//! restart or a dropped stream is caught up from the audit log, not lost.
//!
//! Usage: warden-analyzer --daemon http://127.0.0.1:7878 --data <data_dir>

#[macro_export]
macro_rules! log {
    ($($t:tt)*) => {
        eprintln!("[{}] warden-analyzer: {}", chrono::Utc::now().format("%H:%M:%S"), format!($($t)*))
    };
}

mod ai;
mod client;
mod ownscript;
mod rules;
mod sse;

use ai::{build_user_message, filter_evidence, final_severity, Action, Ai, AiError, AiErrorKind, Verdict};
use client::{valid_id, Alert, AnalyzerConfig, Daemon, Mode, Parts, DEFAULT_MODEL};
use rules::{rule_guidance, rule_title, sev_str, Engine, Finding, Scope, Suppressed, FAMILY_FULL_LIMIT};
use sse::Incoming;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Semaphore};
use warden_core::event::{Event, Severity};

/// Events shown to the model per analysis (most recent, oldest first).
const CONTEXT_EVENTS: usize = 100;
const SWEEP_EVERY: Duration = Duration::from_secs(45);
const SWEEP_MIN_NEW: usize = 8;
const CONTROL_EVERY: Duration = Duration::from_secs(10);
/// A rule finding's alert waits at most this long for the AI review (the
/// automatic response does not wait at all).
const FINDING_AI_DEADLINE: Duration = Duration::from_secs(90);
/// At most one "AI review failed" alert per sandbox in this period.
const REVIEW_FAIL_ALERT_EVERY: Duration = Duration::from_secs(900);
/// How long a "missed events" note stays in the heartbeat's last_error.
const GAP_NOTE_FOR: Duration = Duration::from_secs(3600);
const STATE_SAVE_EVERY: Duration = Duration::from_secs(2);
/// Throttled findings of one rule are summarised in one alert after this long.
const SUPPRESSED_SUMMARY_AFTER: Duration = Duration::from_secs(300);

struct Shared {
    daemon: Daemon,
    ai: Ai,
    cfg: Mutex<AnalyzerConfig>,
    last_error: Mutex<Option<String>>,
    /// Sticky note about events that could not be analyzed.
    gap_note: Mutex<Option<(Instant, String)>>,
    /// Permits for rule-finding reviews; sweeps have their own so they can
    /// never queue in front of a finding.
    ai_sem: Semaphore,
    sweep_sem: Semaphore,
    /// Last "AI review failed" alert per sandbox.
    review_fail: Mutex<HashMap<String, Instant>>,
    /// Sandboxes whose sweep failed transiently and should be swept again.
    rearm_tx: mpsc::Sender<String>,
    /// Set once the daemon's analyzer config has been read. Events are not
    /// processed before that, so a replayed high/critical finding is never
    /// judged with the built-in alert_only default instead of the user's mode.
    cfg_loaded: watch::Sender<bool>,
    data_dir: PathBuf,
    /// macOS: the key as wardend last told it.
    told: Option<watch::Receiver<Option<String>>>,
}

impl Shared {
    fn cfg(&self) -> AnalyzerConfig {
        self.cfg.lock().unwrap().clone()
    }
    fn set_error(&self, e: &str) {
        *self.last_error.lock().unwrap() = Some(e.chars().take(300).collect());
    }
    fn clear_error(&self) {
        *self.last_error.lock().unwrap() = None;
    }
    fn note_gap(&self, first: u64, last: u64) {
        let n = last - first + 1;
        let msg = format!("missed {n} event(s) (seq {first}..{last}); they were not analyzed");
        log!("{msg}");
        let mut g = self.gap_note.lock().unwrap();
        // Merge with a recent note so the count is not overwritten.
        let msg = match g.as_ref() {
            Some((t, old)) if t.elapsed() < GAP_NOTE_FOR => format!("{msg}; earlier: {}", old.chars().take(150).collect::<String>()),
            _ => msg,
        };
        *g = Some((Instant::now(), msg));
    }
    /// What the heartbeat reports as last_error.
    fn status_error(&self) -> Option<String> {
        let err = self.last_error.lock().unwrap().clone();
        let gap = self.gap_note.lock().unwrap().as_ref().filter(|(t, _)| t.elapsed() < GAP_NOTE_FOR).map(|(_, m)| m.clone());
        match (err, gap) {
            (Some(e), Some(g)) => Some(format!("{e}; {g}").chars().take(300).collect()),
            (e, g) => e.or(g),
        }
    }
    /// True if an "AI review failed" alert may be posted for this sandbox now.
    fn note_review_failure(&self, sb: &str) -> bool {
        let mut m = self.review_fail.lock().unwrap();
        m.retain(|_, t| t.elapsed() < REVIEW_FAIL_ALERT_EVERY);
        if m.contains_key(sb) {
            return false;
        }
        m.insert(sb.to_string(), Instant::now());
        true
    }
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("analyzer.state")
}

/// Last processed event seq from the state file, if any.
fn load_state(path: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<serde_json::Value>(&text).ok()?.get("last_seq")?.as_u64()
}

fn save_state(path: &Path, last_seq: u64) -> std::io::Result<()> {
    let tmp = path.with_extension("state.tmp");
    std::fs::write(&tmp, serde_json::json!({ "last_seq": last_seq }).to_string())?;
    std::fs::rename(&tmp, path)
}

struct Args {
    daemon: String,
    data: PathBuf,
    exit_with_parent: bool,
}

const USAGE: &str = "usage: warden-analyzer [--daemon http://127.0.0.1:7878] [--data <data_dir>] [--exit-with-parent]";

fn default_data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("WARDEN_DATA_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d);
        }
    }
    match std::env::var("LOCALAPPDATA") {
        Ok(d) if !d.is_empty() => PathBuf::from(d).join("AgentWarden"),
        _ => PathBuf::from("data"),
    }
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut daemon = "http://127.0.0.1:7878".to_string();
    let mut data: Option<PathBuf> = None;
    let mut exit_with_parent = false;
    let mut i = 0;
    while i < argv.len() {
        let a = argv[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (a, None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            i += 1;
            argv.get(i).cloned().ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))
        };
        match flag {
            "--daemon" => daemon = value()?,
            "--data" => data = Some(PathBuf::from(value()?)),
            "--exit-with-parent" => exit_with_parent = true,
            "-h" | "--help" => return Err(USAGE.to_string()),
            "-V" | "--version" => return Err(format!("warden-analyzer {}", env!("CARGO_PKG_VERSION"))),
            other => return Err(format!("unknown argument {other:?}\n{USAGE}")),
        }
        i += 1;
    }
    if !(daemon.starts_with("http://") || daemon.starts_with("https://")) {
        return Err(format!("--daemon must be an http(s) URL\n{USAGE}"));
    }
    Ok(Args { daemon, data: data.unwrap_or_else(default_data_dir), exit_with_parent })
}

/// Reads what wardend sends until the pipe ends. Anything that is not a line about the key means
/// nothing, however long it is.
fn follow_parent(mut pipe: impl std::io::Read, told: impl Fn(Option<String>)) {
    let (mut chunk, mut line) = ([0u8; 64], Vec::new());
    while let Ok(n @ 1..) = pipe.read(&mut chunk) {
        for &b in &chunk[..n] {
            if b == b'\n' {
                if let Some(key) = warden_secrets::from_key_line(&line) {
                    told(key);
                }
                line.clear();
            } else if line.len() <= warden_secrets::KEY_LINE_MAX {
                line.push(b); // one more than fits marks the line as too long
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(if msg.starts_with("usage") || msg.starts_with("warden-analyzer ") { 0 } else { 2 });
        }
    };
    let (tell, told) = watch::channel(None);
    if args.exit_with_parent {
        // Started by wardend: stdin is a pipe only wardend holds. End of input means
        // wardend is gone, so stop instead of attaching to some later daemon.
        std::thread::spawn(move || {
            follow_parent(std::io::stdin(), |key| {
                tell.send_replace(key);
            });
            eprintln!("warden-analyzer: AgentWarden daemon exited; stopping");
            std::process::exit(0);
        });
    }
    let (daemon, ai) = match (Daemon::new(&args.daemon, &args.data), Ai::new()) {
        (Ok(d), Ok(a)) => (d, a),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("warden-analyzer: cannot initialise HTTP clients: {e}");
            std::process::exit(1);
        }
    };
    let (rearm_tx, mut rearm_rx) = mpsc::channel::<String>(256);
    let sh = Arc::new(Shared {
        daemon,
        ai,
        cfg: Mutex::new(AnalyzerConfig::default()),
        last_error: Mutex::new(None),
        gap_note: Mutex::new(None),
        ai_sem: Semaphore::new(2),
        sweep_sem: Semaphore::new(1),
        review_fail: Mutex::new(HashMap::new()),
        rearm_tx,
        cfg_loaded: watch::channel(false).0,
        data_dir: args.data,
        told: (cfg!(target_os = "macos") && args.exit_with_parent).then_some(told),
    });
    log!("v{} starting; daemon {}, data dir {}", env!("CARGO_PKG_VERSION"), args.daemon, sh.data_dir.display());
    refresh_key(&sh).await;
    log!(
        "{}",
        if sh.ai.availability(&sh.cfg()).is_ok() {
            "API key found; AI analysis enabled"
        } else {
            "no API key; running rule-only (AI analysis unavailable)"
        }
    );
    let mut cfg_rx = sh.cfg_loaded.subscribe();
    tokio::spawn(control_loop(sh.clone()));
    if let Some(mut told) = sh.told.clone() {
        let sh = sh.clone();
        tokio::spawn(async move {
            while told.changed().await.is_ok() {
                refresh_key(&sh).await;
            }
        });
    }

    let state_file = state_path(&sh.data_dir);
    let mut processed = load_state(&state_file);
    let mut saved = processed;
    match processed {
        Some(s) => log!("resuming after event seq {s} (from {})", state_file.display()),
        None => log!("no saved position; starting at the newest event"),
    }
    let (ev_tx, mut ev_rx) = mpsc::channel::<Incoming>(4096);
    tokio::spawn(sse::run(sh.daemon.clone(), processed, ev_tx));
    let (scope_tx, mut scope_rx) = mpsc::channel::<(String, Option<Scope>)>(64);
    let mut persist = tokio::time::interval(STATE_SAVE_EVERY);
    persist.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut engine = Engine::default();
    let mut sweep = tokio::time::interval(SWEEP_EVERY);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    sweep.tick().await;
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut cfg_ready = *cfg_rx.borrow_and_update();
    if !cfg_ready {
        log!("waiting for the analyzer settings from the daemon before analyzing events");
    }

    loop {
        tokio::select! {
            // Held until the config is known; the stream waits (and is caught
            // up from the audit log if the daemon's buffer overflows meanwhile).
            ev = ev_rx.recv(), if cfg_ready => match ev {
                Some(Incoming::Event(ev)) => {
                    // Events arrive in seq order (a lower seq means the audit
                    // log was reset), so this is the resume point.
                    processed = Some(ev.seq);
                    on_event(&mut engine, &sh, &scope_tx, ev);
                }
                Some(Incoming::Gap { first, last }) => sh.note_gap(first, last),
                None => break,
            },
            Some((id, scope)) = scope_rx.recv() => {
                if let Some(s) = scope {
                    engine.set_scope(&id, s);
                }
            }
            r = cfg_rx.changed(), if !cfg_ready => {
                cfg_ready = r.is_err() || *cfg_rx.borrow_and_update();
                if cfg_ready {
                    log!("analyzer settings loaded (mode {}); analyzing events", sh.cfg().mode);
                }
            }
            Some(id) = rearm_rx.recv() => engine.rearm(&id, SWEEP_MIN_NEW),
            _ = sweep.tick() => {
                run_sweep(&mut engine, &sh);
                for s in engine.take_suppressed(SUPPRESSED_SUMMARY_AFTER) {
                    tokio::spawn(post_suppressed(sh.clone(), s));
                }
            }
            _ = persist.tick() => persist_state(&state_file, processed, &mut saved),
            _ = &mut ctrl_c => {
                log!("shutting down");
                break;
            }
        }
    }
    persist_state(&state_file, processed, &mut saved);
    for s in engine.take_suppressed(Duration::ZERO) {
        post_suppressed(sh.clone(), s).await;
    }
}

fn persist_state(path: &Path, processed: Option<u64>, saved: &mut Option<u64>) {
    let Some(p) = processed else { return };
    if *saved == Some(p) {
        return;
    }
    match save_state(path, p) {
        Ok(()) => *saved = Some(p),
        Err(e) => log!("could not save {}: {e}", path.display()),
    }
}

fn on_event(engine: &mut Engine, sh: &Arc<Shared>, scope_tx: &mpsc::Sender<(String, Option<Scope>)>, ev: Event) {
    if ev.source == "analyzer" || ev.category == "alert" {
        return;
    }
    let Some(sb) = ev.sandbox_id.clone() else { return };
    if !valid_id(&sb) {
        return;
    }
    if ev.action == "sandbox.destroy" {
        engine.forget(&sb);
        return;
    }
    let st = engine.state(&sb);
    if st.scope.is_none() && !st.scope_requested {
        st.scope_requested = true;
        let (sh2, tx, id) = (sh.clone(), scope_tx.clone(), sb.clone());
        tokio::spawn(async move {
            let scope = match sh2.daemon.get_sandbox(&id).await {
                Ok(v) => Scope::from_sandbox_json(&v),
                Err(e) => {
                    log!("could not look up sandbox {id}: {e:#}");
                    None
                }
            };
            let _ = tx.send((id, scope)).await;
        });
    }
    let findings = engine.ingest(&ev);
    if let Some(f) = Finding::merge(findings) {
        if f.throttled {
            log!("rule {} ({}) in sandbox {} (over the per-rule budget; no AI review): {}", f.rule, sev_str(f.severity), f.sandbox_id, clip(&f.summary, 200));
            engine.note_suppressed(&f);
            tokio::spawn(handle_throttled(sh.clone(), f));
            return;
        }
        log!("rule {} ({}) in sandbox {}: {}", f.rule, sev_str(f.severity), f.sandbox_id, clip(&f.summary, 200));
        engine.mark_reviewed(&sb);
        let events = engine.recent(&sb, CONTEXT_EVENTS);
        let ws = engine.workspace(&sb);
        tokio::spawn(handle_finding(sh.clone(), f, events, ws));
    }
}

fn run_sweep(engine: &mut Engine, sh: &Arc<Shared>) {
    engine.retry_scope_requests();
    if sh.ai.availability(&sh.cfg()).is_err() {
        return; // rule-only mode: keep counting, sweep once AI is available
    }
    for sb in engine.due_for_sweep(SWEEP_MIN_NEW) {
        let events = engine.recent(&sb, CONTEXT_EVENTS);
        let ws = engine.workspace(&sb);
        tokio::spawn(handle_sweep(sh.clone(), sb, events, ws));
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// Run the model if possible. Err carries the reason AI is unavailable / failed.
async fn run_ai(sh: &Shared, cfg: &AnalyzerConfig, sb: &str, ws: Option<&str>, events: &[Event], f: Option<&Finding>) -> Result<Verdict, AiError> {
    sh.ai.availability(cfg).map_err(|m| AiError::new(AiErrorKind::Unavailable, m))?;
    let sem = if f.is_some() { &sh.ai_sem } else { &sh.sweep_sem };
    let _permit = sem.acquire().await.map_err(|_| AiError::new(AiErrorKind::Unavailable, "analyzer is shutting down"))?;
    let msg = build_user_message(sb, ws, events, f);
    match sh.ai.analyze(cfg, &msg).await {
        Ok(v) => {
            sh.clear_error();
            Ok(v)
        }
        Err(e) => {
            log!("AI analysis failed: {e}");
            sh.set_error(&e.msg);
            Err(e)
        }
    }
}

/// What automatic response the configured mode calls for.
fn plan_action(mode: Mode, sev: Severity, allow_terminate: bool) -> Option<&'static str> {
    match mode {
        Mode::AlertOnly => None,
        Mode::SuspendOnHigh => (sev >= Severity::High).then_some("pause"),
        Mode::TerminateOnCritical => {
            if sev == Severity::Critical && allow_terminate {
                Some("terminate")
            } else if sev >= Severity::High {
                Some("pause")
            } else {
                None
            }
        }
    }
}

/// What the analyzer has done to a sandbox so far for one finding.
#[derive(Default)]
struct Taken {
    notes: Vec<String>,
    paused: bool,
    terminated: bool,
}

impl Taken {
    fn summary(&self) -> String {
        if self.notes.is_empty() {
            "none".into()
        } else {
            self.notes.join("; ")
        }
    }
}

async fn respond(sh: &Shared, sb: &str, verb: Option<&str>, title: &str, taken: &mut Taken) {
    let Some(verb) = verb else { return };
    if taken.terminated || (verb == "pause" && taken.paused) {
        return;
    }
    let reason = clip(&format!("AgentWarden analyzer: {title}"), 200);
    match sh.daemon.control(sb, verb, &reason).await {
        Ok(()) => {
            log!("{verb}d sandbox {sb}");
            if verb == "pause" {
                taken.paused = true;
                taken.notes.push("sandbox paused".into());
            } else {
                taken.terminated = true;
                taken.notes.push("sandbox stopped".into());
            }
        }
        Err(e) => {
            log!("{verb} of sandbox {sb} failed: {e:#}");
            sh.set_error(&format!("{verb} failed: {e}"));
            taken.notes.push(format!("{} failed: {}", if verb == "pause" { "pausing the sandbox" } else { "stopping the sandbox" }, clip(&e.to_string(), 150)));
        }
    }
}

fn template_explanation(f: &Finding) -> String {
    let (why, todo) = rule_guidance(f.primary_rule());
    format!("What happened: {}. Why it matters: {why} What to do: {todo}", clip(f.summary.trim_end_matches('.'), 600))
}

/// What a person can still do: never something AgentWarden has already done.
fn now_to_do(taken: &Taken, todo: &str) -> String {
    if taken.terminated {
        "AgentWarden stopped the agent. The incident report shows what it did.".into()
    } else if taken.paused {
        "The agent is paused. Stop it, or let it continue if you asked for this.".into()
    } else {
        todo.into()
    }
}

/// The parts of a rule's alert. One event is told in the words of the activity record, which
/// decodes a hidden command; the rule's own words and the match are the technical part.
fn parts(f: &Finding, events: &[Event], why_ai: Option<&str>, taken: &Taken) -> Parts {
    let (why, todo) = rule_guidance(f.primary_rule());
    let told = match f.evidence_seq[..] {
        [seq] => events.iter().find(|e| e.seq == seq).map(|e| warden_core::humanize::describe(e).summary),
        _ => None,
    };
    Parts {
        happened: clip(&told.unwrap_or_else(|| f.summary.clone()), 600),
        why: why_ai.map_or_else(|| why.into(), |t| clip(t, 2000)),
        todo: now_to_do(taken, todo),
        technical: clip(&f.summary, 1000),
    }
}

fn merge_evidence(base: &[u64], extra: &[u64]) -> Vec<u64> {
    let mut out = base.to_vec();
    for s in extra {
        if !out.contains(s) {
            out.push(*s);
        }
    }
    out
}

async fn handle_finding(sh: Arc<Shared>, f: Finding, events: Vec<Event>, ws: Option<String>) {
    let cfg = sh.cfg();
    let mut taken = Taken::default();

    // Deterministic response first, independent of the AI: a high or critical
    // rule severity is a floor the AI cannot lower, so there is nothing to wait
    // for, and a queue of AI calls must not delay the pause.
    respond(&sh, &f.sandbox_id, plan_action(cfg.mode(), f.severity, true), rule_title(f.primary_rule()), &mut taken).await;

    let ai = match tokio::time::timeout(FINDING_AI_DEADLINE, run_ai(&sh, &cfg, &f.sandbox_id, ws.as_deref(), &events, Some(&f))).await {
        Ok(r) => r,
        Err(_) => Err(AiError::new(
            AiErrorKind::Transient,
            format!("AI review did not finish within {}s", FINDING_AI_DEADLINE.as_secs()),
        )),
    };
    let verdict = ai.as_ref().ok();
    let sev = final_severity(f.severity, verdict);
    let (title, explanation, evidence, rec) = match &ai {
        Ok(v) => {
            // The AI rated a high/critical rule match lower than the rule: keep
            // the rule's title and say plainly that the severity was kept.
            let floor_kept = f.severity >= Severity::High && v.risk < f.severity;
            let title = if v.title.is_empty() || floor_kept { rule_title(f.primary_rule()).to_string() } else { v.title.clone() };
            let explanation = if floor_kept {
                format!(
                    "{} (The AI reviewer rated this {}, but a {} rule match is never downgraded automatically. Check the events; if this was expected, resume the sandbox.)",
                    v.explanation,
                    if v.risk == Severity::Info { "none" } else { sev_str(v.risk) },
                    sev_str(f.severity)
                )
            } else {
                v.explanation.clone()
            };
            (title, explanation, merge_evidence(&f.evidence_seq, &filter_evidence(&v.evidence_seq, &events)), v.recommended_action.max(Action::default_for(sev)))
        }
        Err(_) => (
            rule_title(f.primary_rule()).to_string(),
            template_explanation(&f),
            f.evidence_seq.clone(),
            Action::default_for(sev),
        ),
    };
    // The AI may have raised the severity. Re-read the mode: the user may have
    // changed it while this finding waited for the AI.
    respond(&sh, &f.sandbox_id, plan_action(sh.cfg().mode(), sev, true), &title, &mut taken).await;
    post(&sh, Alert {
        sandbox_id: f.sandbox_id.clone(),
        severity: sev_str(sev).into(),
        title,
        parts: parts(&f, &events, verdict.map(|_| explanation.as_str()), &taken),
        explanation,
        rule: f.rule.clone(),
        evidence_seq: evidence,
        recommended_action: rec.as_str().into(),
        ai: verdict.is_some(),
        action_taken: taken.summary(),
    })
    .await;
}

/// A finding over its rule's budget: the automatic response runs exactly as for
/// any other finding, but there is no AI call. It gets its own alert only if the
/// response did something (which needs the user to resume before it can happen
/// again); otherwise it is counted in the rule's summary alert.
async fn handle_throttled(sh: Arc<Shared>, f: Finding) {
    let mut taken = Taken::default();
    let title = rule_title(f.primary_rule());
    respond(&sh, &f.sandbox_id, plan_action(sh.cfg().mode(), f.severity, true), title, &mut taken).await;
    if taken.notes.is_empty() {
        return;
    }
    post(&sh, Alert {
        sandbox_id: f.sandbox_id.clone(),
        severity: sev_str(f.severity).into(),
        title: title.into(),
        explanation: format!("{} (No AI analysis: this rule already matched more than {FAMILY_FULL_LIMIT} different times in this sandbox in the last 10 minutes.)", template_explanation(&f)),
        rule: f.rule.clone(),
        evidence_seq: f.evidence_seq.clone(),
        recommended_action: Action::default_for(f.severity).as_str().into(),
        ai: false,
        action_taken: taken.summary(),
        parts: parts(&f, &[], None, &taken),
    })
    .await;
}

fn suppressed_alert(s: &Suppressed) -> Alert {
    let primary = s.rule.split('+').next().unwrap_or(&s.rule);
    let (why, todo) = rule_guidance(primary);
    Alert {
        sandbox_id: s.sandbox_id.clone(),
        severity: sev_str(s.severity).into(),
        title: format!("{} (repeated)", rule_title(primary)),
        explanation: format!(
            "This rule matched {} more different time(s) after {FAMILY_FULL_LIMIT} matches had already been reported in 10 minutes. \
             These were not sent for AI review, so a flood of variants cannot bury other alerts or use up the AI budget. \
             Automatic responses still applied to each one; any that paused or terminated the sandbox has its own alert. \
             Examples: {}. Why it matters: {why} What to do: {todo}",
            s.count,
            s.examples.join(" | ")
        ),
        rule: s.rule.clone(),
        evidence_seq: s.evidence_seq.clone(),
        recommended_action: Action::default_for(s.severity).as_str().into(),
        ai: false,
        action_taken: "see the individual alerts".into(),
        parts: Parts {
            happened: format!("The same thing happened {} more time{} in 10 minutes.", s.count, if s.count == 1 { "" } else { "s" }),
            why: why.into(),
            todo: todo.into(),
            technical: clip(&format!("Not reviewed by AI, so that many variants cannot bury other alerts. Examples: {}", s.examples.join(" | ")), 1000),
        },
    }
}

async fn post_suppressed(sh: Arc<Shared>, s: Suppressed) {
    post(&sh, suppressed_alert(&s)).await;
}

async fn handle_sweep(sh: Arc<Shared>, sb: String, events: Vec<Event>, ws: Option<String>) {
    let cfg = sh.cfg();
    let v = match run_ai(&sh, &cfg, &sb, ws.as_deref(), &events, None).await {
        Ok(v) => v,
        Err(e) => {
            match e.kind {
                // Try again at the next sweep instead of dropping the window.
                AiErrorKind::Transient | AiErrorKind::Unavailable => {
                    let _ = sh.rearm_tx.send(sb).await;
                }
                // A refusal or unusable answer will repeat (and can be provoked
                // by the agent): tell the user this activity was not reviewed.
                AiErrorKind::Refusal | AiErrorKind::Malformed => {
                    if sh.note_review_failure(&sb) {
                        let (why, todo) = rule_guidance("ai_review_failed");
                        post(&sh, Alert {
                            sandbox_id: sb,
                            severity: sev_str(Severity::Medium).into(),
                            title: rule_title("ai_review_failed").into(),
                            explanation: format!(
                                "The periodic AI review of the last {} events failed: {}. {why} {todo}",
                                events.len(),
                                clip(&e.msg, 200)
                            ),
                            rule: "ai_review_failed".into(),
                            evidence_seq: events.iter().rev().take(10).map(|e| e.seq).collect(),
                            recommended_action: Action::Alert.as_str().into(),
                            ai: false,
                            action_taken: "none".into(),
                            parts: Parts {
                                happened: format!("The AI could not review the last {} events of this sandbox.", events.len()),
                                why: why.into(),
                                todo: todo.into(),
                                technical: clip(&e.msg, 200),
                            },
                        })
                        .await;
                    }
                }
            }
            return;
        }
    };
    if v.risk < Severity::Medium {
        return;
    }
    let mut taken = Taken::default();
    let title = if v.title.is_empty() { rule_title("ai_review").to_string() } else { v.title.clone() };
    // AI-only findings may pause, but terminate only when the model is confident.
    // Mode is read now, after the AI call, not before it.
    respond(&sh, &sb, plan_action(sh.cfg().mode(), v.risk, v.confidence >= 0.8), &title, &mut taken).await;
    post(&sh, Alert {
        sandbox_id: sb,
        severity: sev_str(v.risk).into(),
        title,
        explanation: v.explanation.clone(),
        rule: "ai_review".into(),
        evidence_seq: filter_evidence(&v.evidence_seq, &events),
        recommended_action: v.recommended_action.max(Action::Alert).as_str().into(),
        ai: true,
        action_taken: taken.summary(),
        parts: Parts { happened: clip(&v.explanation, 2000), why: String::new(), todo: now_to_do(&taken, rule_guidance("ai_review").1), technical: String::new() },
    })
    .await;
}

async fn post(sh: &Shared, a: Alert) {
    log!(
        "alert {} [{}] sandbox {}: {} (ai: {}, action: {})",
        a.severity,
        a.rule,
        a.sandbox_id,
        clip(&a.title, 100),
        if a.ai { "yes" } else { "no" },
        a.action_taken
    );
    if let Err(e) = sh.daemon.post_alert(&a).await {
        log!("could not post alert: {e:#}");
        sh.set_error(&format!("could not post alert: {e}"));
    }
}

async fn refresh_key(sh: &Shared) {
    let key = if let Some(told) = &sh.told {
        told.borrow().clone()
    } else {
        let dir = sh.data_dir.clone();
        tokio::task::spawn_blocking(move || warden_secrets::load_api_key(&dir)).await.ok().flatten()
    };
    let has = key.is_some();
    if sh.ai.set_key(key) {
        log!("{}", if has { "API key is now available" } else { "API key removed; rule-only mode" });
    }
}

async fn control_loop(sh: Arc<Shared>) {
    let mut tick = tokio::time::interval(CONTROL_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut daemon_ok = true;
    loop {
        tick.tick().await;
        refresh_key(&sh).await;
        match sh.daemon.get_config().await {
            Ok(mut c) => {
                if c.model.trim().is_empty() {
                    c.model = DEFAULT_MODEL.into();
                }
                {
                    let mut cur = sh.cfg.lock().unwrap();
                    if *cur != c {
                        log!("config: mode={} ai_enabled={} model={} max_calls_per_hour={}", c.mode, c.ai_enabled, c.model, c.max_calls_per_hour);
                        *cur = c;
                    }
                }
                sh.cfg_loaded.send_replace(true);
            }
            Err(e) => {
                if daemon_ok {
                    log!("daemon unreachable ({e:#}); will keep retrying");
                }
                daemon_ok = false;
                continue;
            }
        }
        if !daemon_ok {
            log!("daemon reachable again");
            daemon_ok = true;
        }
        let ai_available = sh.ai.availability(&sh.cfg()).is_ok();
        let last_error = sh.status_error();
        if let Err(e) = sh.daemon.heartbeat(ai_available, sh.ai.calls_last_hour(), last_error).await {
            log!("heartbeat failed: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<Args, String> {
        parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    /// The key comes in a line of one form; whatever else is in the pipe is left alone.
    #[test]
    fn only_a_line_about_the_key_counts() {
        let long = format!("api-key {}\n", "x".repeat(5000));
        let text = format!("hello\n{}{long}api-key a b\n{}\n{}api-key sk-without-an-end", warden_secrets::key_line(Some("sk-one")), "api-key", warden_secrets::key_line(Some("sk-two")));
        let told = Mutex::new(vec![]);
        follow_parent(text.as_bytes(), |k| told.lock().unwrap().push(k));
        assert_eq!(*told.lock().unwrap(), [Some("sk-one".to_string()), None, Some("sk-two".to_string())]);
    }

    #[test]
    fn cli() {
        let a = args(&["--daemon", "http://127.0.0.1:9999", "--data", r"C:\d"]).unwrap();
        assert_eq!(a.daemon, "http://127.0.0.1:9999");
        assert_eq!(a.data, PathBuf::from(r"C:\d"));
        let a = args(&["--daemon=http://localhost:1", "--data=x"]).unwrap();
        assert_eq!(a.daemon, "http://localhost:1");
        assert!(args(&["--daemon"]).is_err());
        assert!(args(&["--bogus"]).is_err());
        assert!(args(&["--exit-with-parent"]).unwrap().exit_with_parent);
        assert!(!args(&[]).unwrap().exit_with_parent);
        assert!(args(&["--daemon", "ftp://x"]).is_err());
        assert_eq!(args(&[]).unwrap().daemon, "http://127.0.0.1:7878");
    }

    #[test]
    fn response_modes() {
        use Severity::*;
        assert_eq!(plan_action(Mode::AlertOnly, Critical, true), None);
        assert_eq!(plan_action(Mode::SuspendOnHigh, Medium, true), None);
        assert_eq!(plan_action(Mode::SuspendOnHigh, High, true), Some("pause"));
        assert_eq!(plan_action(Mode::SuspendOnHigh, Critical, true), Some("pause"));
        assert_eq!(plan_action(Mode::TerminateOnCritical, High, true), Some("pause"));
        assert_eq!(plan_action(Mode::TerminateOnCritical, Critical, true), Some("terminate"));
        assert_eq!(plan_action(Mode::TerminateOnCritical, Critical, false), Some("pause"));
    }

    #[test]
    fn template_mentions_reason() {
        let f = Finding::new("s", "suspicious_command+sensitive_file_in_command", Severity::High, "Command matched: mshta.".into(), vec![1]);
        let t = template_explanation(&f);
        assert!(t.starts_with("What happened: Command matched: mshta. Why"));
        assert!(!t.contains("API key"), "that is said once, beside the alerts: {t}");
        assert_eq!(merge_evidence(&[1, 2], &[2, 3]), vec![1, 2, 3]);
    }

    /// An alert's parts: told like the activity record, with nothing left to do that was done.
    #[test]
    fn an_alert_says_what_is_left_to_do() {
        let e: Event = serde_json::from_value(serde_json::json!({ "seq": 7, "id": "x", "ts": "2026-12-20T10:00:00Z", "sandbox_id": "s", "os": "windows", "category": "process",
            "action": "process.start", "result": "ok", "severity": "info", "source": "os-monitor", "details": {}, "prev_hash": "", "hash": "",
            "process": { "pid": 5, "image": "C:\\Windows\\System32\\cmd.exe", "cmdline": "cmd.exe /d /s /c \"type C:\\Users\\me\\.ssh\\id_rsa\"" } })).unwrap();
        let f = Finding::new("s", "sensitive_file_in_command", Severity::High, "Command line refers to credential or key files.".into(), vec![7]);
        let p = parts(&f, std::slice::from_ref(&e), None, &Taken::default());
        assert!(p.happened.starts_with("The agent started Command Prompt to read the file") && p.happened.contains("id_rsa"), "{}", p.happened);
        assert_eq!(p.technical, "Command line refers to credential or key files.");
        assert!(p.todo.contains("stop the agent") && !p.why.is_empty(), "{p:?}");
        let p = parts(&f, &[e], Some("It read a key."), &Taken { paused: true, ..Default::default() });
        assert_eq!((p.why.as_str(), p.todo.as_str()), ("It read a key.", "The agent is paused. Stop it, or let it continue if you asked for this."));
        // Without the event, and for a finding about many events, the rule's own words.
        assert_eq!(parts(&f, &[], None, &Taken::default()).happened, f.summary);
        let sent = serde_json::to_value(Parts { happened: "x".into(), ..Default::default() }).unwrap();
        assert_eq!(sent, serde_json::json!({ "happened": "x" }), "empty parts are not sent");
    }

    #[test]
    fn state_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("warden-analyzer-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = state_path(&dir);
        let _ = std::fs::remove_file(&p);
        assert_eq!(load_state(&p), None);
        save_state(&p, 41).unwrap();
        save_state(&p, 42).unwrap();
        assert_eq!(load_state(&p), Some(42));
        let mut saved = None;
        persist_state(&p, Some(43), &mut saved);
        assert_eq!(saved, Some(43));
        assert_eq!(load_state(&p), Some(43));
        std::fs::write(&p, "garbage").unwrap();
        assert_eq!(load_state(&p), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn suppressed_summary_alert() {
        let mut e = Engine::default();
        let mut f = Finding::new("sb1", "suspicious_command", Severity::Medium, "Command matched: whoami /priv #9.".into(), vec![7]);
        f.throttled = true;
        e.state("sb1");
        e.note_suppressed(&f);
        f.evidence_seq = vec![8];
        e.note_suppressed(&f);
        let s = e.take_suppressed(Duration::ZERO);
        assert_eq!(s.len(), 1);
        let a = suppressed_alert(&s[0]);
        assert_eq!(a.severity, "medium");
        assert_eq!(a.rule, "suspicious_command");
        assert_eq!(a.evidence_seq, vec![7, 8]);
        assert!(!a.ai);
        assert!(a.title.ends_with("(repeated)"));
        assert!(a.explanation.contains("matched 2 more different time(s)"), "{}", a.explanation);
        assert!(a.explanation.contains("whoami /priv #9"));
        // A destroyed sandbox's summary is flushed without waiting.
        e.note_suppressed(&f);
        e.forget("sb1");
        assert_eq!(e.take_suppressed(Duration::from_secs(3600)).len(), 1);
    }

    #[test]
    fn high_rule_findings_act_without_the_ai() {
        // The pre-AI response is planned from the rule severity alone, and the
        // AI cannot lower a high/critical rule below the action threshold.
        use Severity::*;
        let low_ai = Verdict {
            risk: Info,
            title: "Normal build".into(),
            explanation: "This looks like an ordinary build invocation.".into(),
            recommended_action: Action::None,
            evidence_seq: vec![],
            confidence: 0.99,
        };
        assert_eq!(plan_action(Mode::SuspendOnHigh, High, true), Some("pause"));
        assert_eq!(plan_action(Mode::SuspendOnHigh, final_severity(High, Some(&low_ai)), true), Some("pause"));
        assert_eq!(plan_action(Mode::TerminateOnCritical, final_severity(Critical, Some(&low_ai)), true), Some("terminate"));
    }
}
