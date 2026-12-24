//! One action of the AI tool, from the question to the record: the port of
//! `crates/wardend/src/guard/hook.rs` (what happens before and after an action) and of the
//! prompt part of `taskplan.rs`. Pure: the answer says what to record, copy and remember, and
//! `demo/site/pretend.js` does it.
use serde::Deserialize;
use serde_json::{json, Value};
use warden_core::envfile;
use warden_core::event::Severity;
use warden_core::guard::words::LowTrust;
use warden_core::guard::{self as core, Action, ActionKind, Assessment, Category, Context, GuardConfig, Rule};
use warden_core::taskplan::{self, Source, TaskPlan};

use crate::advisers::{self, Advice};
use crate::copies::{self, FileRec};
use crate::disk::{self, norm, Disk, Found};
use crate::words::{self, clip};

/// The pretend computer, as far as a decision needs it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Pc {
    pub home: String,
    /// AgentWarden's own folders.
    pub own: Vec<String>,
    pub port: u16,
    /// Every file: path, size, when it was last changed.
    pub files: Vec<(String, u64, u64)>,
    /// Addresses the person already let this project be sent to.
    pub known: Vec<String>,
    pub paused: bool,
    pub lockdown: bool,
}

/// One session of the AI tool.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Session {
    pub key: String,
    /// Integration id ("claude-code").
    pub tool: String,
    pub cwd: String,
    /// When it started, in the same unit as the files' times.
    pub started: u64,
    pub tainted: bool,
    /// The person's yes to an adviser's question: (source, key).
    pub yes: Vec<(String, String)>,
    pub plan: Option<TaskPlan>,
    pub files: Vec<FileRec>,
    pub next_n: u32,
    /// The project's git settings when the session started. None: no repository.
    pub git: Option<String>,
    /// What the session changed about where git sends code.
    pub sent: advisers::Sent,
    /// Whose trust score is low: "tool" or "session".
    pub risky: Option<String>,
}

/// Everything about one action.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Ask {
    pub pc: Pc,
    pub config: GuardConfig,
    pub session: Session,
    /// Claude Code's own name for the tool ("Bash") and what it was called with.
    pub tool: String,
    pub input: Value,
}

impl Ask {
    /// What Claude Code's hook message says, in the rules' own form (`guard/claude.rs`).
    fn action(&self) -> Action {
        let text = |key: &str| self.input[key].as_str().unwrap_or_default().to_string();
        let path = || [text("file_path"), text("notebook_path")].into_iter().find(|p| !p.is_empty()).into_iter().collect::<Vec<_>>();
        let kind = match self.tool.as_str() {
            "Bash" | "PowerShell" => ActionKind::Shell { command: text("command") },
            "Read" => ActionKind::Read { paths: path() },
            "Write" | "Edit" => ActionKind::Write { paths: path() },
            "WebFetch" => ActionKind::Web { url: text("url") },
            _ => ActionKind::Other,
        };
        Action { app: self.session.tool.clone(), session: self.session.key.clone(), cwd: Some(self.session.cwd.clone().into()), tool: self.tool.clone(), kind }
    }

    /// The same action with its files named in full, as they are on the pretend disk.
    fn seen(&self, action: &Action, disk: &Disk) -> Action {
        let full = |paths: &[String]| paths.iter().map(|p| if p.starts_with('~') { p.clone() } else { disk.name_of(&disk::full(&self.session.cwd, p)) }).collect();
        let kind = match &action.kind {
            ActionKind::Read { paths } => ActionKind::Read { paths: full(paths) },
            ActionKind::Write { paths } => ActionKind::Write { paths: full(paths) },
            other => other.clone(),
        };
        Action { kind, ..action.clone() }
    }

    pub fn context(&self) -> Context {
        Context {
            home: self.pc.home.clone().into(),
            own_paths: self.pc.own.iter().map(Into::into).collect(),
            own_port: self.pc.port,
            tainted: self.session.tainted,
            // Files the session made itself: deleting them again is not worth a question.
            session_files: self.session.files.iter().filter(|f| !f.existed).map(|f| (&f.path).into()).collect(),
            ..Context::default()
        }
    }

    pub fn strict(&self) -> bool {
        self.config.profile == "strict"
    }

    /// The project's own settings files (`.env`) an action shows, as what a yes to them is kept
    /// by, when that yes holds for the rest of the session (`settings_files` in the service).
    fn settings_files(&self, seen: &Action, fixed: &Assessment, disk: &Disk) -> Vec<String> {
        if self.session.tainted || !matches!(self.config.profile.as_str(), "casual" | "developer") {
            return vec![];
        }
        let project = norm(&self.session.cwd);
        let files: Vec<String> = envfile::shown(seen, fixed, true).unwrap_or_default().iter().map(|f| norm(&disk::full(&self.session.cwd, f))).collect();
        if !files.iter().all(|f| disk::inside(f, &project) && matches!(disk.get(f), Some(disk::Kind::File { .. }))) {
            return vec![];
        }
        let mut keys: Vec<String> = files.iter().map(|f| envfile::key(f)).collect();
        keys.sort();
        keys.dedup();
        keys
    }
}

/// One action on its way through the check.
pub struct Check {
    pub action: Action,
    /// The fixed rules alone.
    pub fixed: Assessment,
    /// Made stricter, never looser, by a low trust score.
    pub mine: Assessment,
    /// The opinions that asked for more than "allow", the strictest first.
    pub advice: Vec<Advice>,
    /// The questions whose reason the person was shown: what a yes covers.
    pub shown: Vec<(String, String)>,
    /// The session read hidden instructions.
    pub tainted: bool,
    /// A low trust score asks.
    pub risky: Option<LowTrust>,
    /// What a delete would hit, and what is copied first.
    pub found: Option<Found>,
    /// The settings files a yes covers for the rest of the session.
    pub env: Vec<String>,
    /// The person said yes to all of them before, so the rules' question is answered.
    pub allowed_before: bool,
}

/// The source of a yes to a question that only a low trust score asked.
pub const TRUST: &str = "trust";

/// The kinds of bigger steps (medium and up) an action takes, by id: what a low trust score
/// asks about.
pub fn bigger(a: &Assessment) -> Vec<String> {
    let mut v: Vec<String> = a.findings.iter().filter(|f| f.severity >= Severity::Medium).filter_map(|f| json!(f.category).as_str().map(str::to_string)).collect();
    v.sort();
    v.dedup();
    v
}

pub fn kind_name(a: &Action) -> &'static str {
    match &a.kind {
        ActionKind::Shell { .. } => "shell",
        ActionKind::Read { .. } => "read",
        ActionKind::Write { .. } => "write",
        ActionKind::Delete { .. } => "delete",
        ActionKind::Web { .. } => "web",
        ActionKind::Search { .. } => "search",
        ActionKind::Mcp { .. } => "mcp",
        ActionKind::Other => "other",
    }
}

/// A record on its way into the log (`warden_core::event::Draft`, in JSON).
pub fn draft(category: &str, action: &str, source: &str, resource: Option<String>, result: &str, severity: Severity, details: Value) -> Value {
    json!({ "category": category, "action": action, "source": source, "resource": resource, "result": result, "severity": severity, "details": details })
}

/// What AgentWarden does about one action: let it go on, refuse it, or ask; and for each
/// answer what follows (what is recorded, copied first, remembered, and told the AI).
pub fn check(ask: &Ask) -> Value {
    let (cfg, disk) = (&ask.config, Disk::new(&ask.pc.files));
    let action = ask.action();
    let seen = ask.seen(&action, &disk);
    let ctx = ask.context();
    let fixed = core::assess(&seen, cfg, &ctx);
    let mut mine = fixed.clone();
    let said_yes = |source: &str, key: &str| ask.session.yes.iter().any(|(s, k)| s == source && k == key);
    // The project's own `.env`: one yes answers the rules' question for the session.
    let env = if fixed.rule == Rule::Ask { ask.settings_files(&seen, &fixed, &disk) } else { vec![] };
    let allowed_before = !env.is_empty() && env.iter().all(|k| said_yes(envfile::SOURCE, k));
    if allowed_before {
        mine.rule = Rule::Allow;
    }
    // A yes to one kind of bigger step holds for the session.
    let low = ask.session.risky.as_deref().map(|whose| if whose == "tool" { LowTrust::Tool } else { LowTrust::Session });
    let risky = low.filter(|_| mine.rule == Rule::Allow && !bigger(&mine).iter().all(|kind| said_yes(TRUST, kind)));
    if risky.is_some() {
        mine.rule = Rule::Ask;
    }
    // A delete: what it would hit is worked out on disk first, for the question and the copies.
    let hits = disk::look(ask, &seen, &ctx, &disk);
    let found = hits.clone().filter(|_| disk::wanted(&seen, &mine));

    let mut sent = ask.session.sent.clone();
    let advice = advisers::ask_all(ask, &seen, &fixed, found.as_ref(), &mut sent, &disk);
    let rule = mine.rule.max(advice.iter().map(|x| x.floor).max().unwrap_or_default());
    let self_protect = mine.findings.iter().any(|f| f.category == Category::SelfProtect);
    let lockdown = advice.iter().any(|x| x.source == "lockdown" && x.floor == Rule::Block);
    // What would be blocked without lockdown too is not the person's emergency stop.
    let blocked_anyway = mine.rule == Rule::Block || advice.iter().any(|x| x.source != "lockdown" && x.floor == Rule::Block);
    let (plan, by) = match rule {
        Rule::Allow => (Rule::Allow, "rule"),
        Rule::Block if self_protect => (Rule::Block, "self_protect"),
        Rule::Block if lockdown && !blocked_anyway => (Rule::Block, "lockdown"),
        Rule::Block if lockdown => (Rule::Block, "rule"),
        Rule::Block if mine.findings.iter().any(core::never_allowed) => (Rule::Block, "rule"),
        // Otherwise a pause stops nothing but attempts on AgentWarden itself; everything is still recorded.
        _ if ask.pc.paused => (Rule::Allow, "paused"),
        Rule::Block => (Rule::Block, "rule"),
        Rule::Ask => (Rule::Ask, "you"),
    };
    let mut c = Check { action, fixed, mine, advice, shown: vec![], tainted: ask.session.tainted, risky, found, env, allowed_before };
    let (q, covers) = words::question(&c, cfg);
    c.shown = covers;

    let mut out = json!({ "plan": plan, "sent": sent, "categories": c.mine.findings.iter().map(|f| f.category).collect::<Vec<_>>() });
    let goes = |by: &str, asked: bool| go(ask, &c, &seen, &ctx, &disk, hits.as_ref(), by, asked);
    match plan {
        Rule::Allow => out["now"] = goes(by, false),
        Rule::Block => out["now"] = stop(ask, &c, by, false),
        Rule::Ask => {
            out["question"] = words::card(&c, &q);
            out["yes"] = goes(by, true);
            for by in ["you", "no_answer", "lockdown"] {
                out[if by == "you" { "no" } else { by }] = stop(ask, &c, by, true);
            }
        }
    }
    out
}

/// The action goes on: the files it changes are copied first.
#[allow(clippy::too_many_arguments)]
fn go(ask: &Ask, c: &Check, seen: &Action, ctx: &Context, disk: &Disk, hits: Option<&Found>, by: &str, asked: bool) -> Value {
    let (files, mut events) = copies::before(ask, seen, ctx, disk, c.found.as_ref());
    // A yes to a step outside the plan allows it for the rest of this task.
    let mut plan = ask.session.plan.clone();
    let kept = if by == "you" { words::kept(c) } else { vec![] };
    if let Some(event) = plan.as_mut().and_then(|p| advisers::said_yes(ask, p, &kept)) {
        events.push(event);
    }
    events.push(record_check(ask, c, Rule::Allow, by));
    let learned: Vec<String> = kept.iter().filter(|(s, _)| s == "publish").flat_map(|(_, k)| warden_core::publish::approved_addresses(k)).collect();
    json!({
        "goes": true, "by": by, "asked": asked, "events": events, "files": files, "plan": plan, "yes": kept,
        "learned": learned.iter().map(|a| json!({ "address": a, "shown": warden_core::publish::address_shown(a) })).collect::<Vec<_>>(),
        // What a command nobody wrote a script for does to the pretend disk.
        "removes": hits.map(|h| h.goes.clone()).unwrap_or_default(),
        "writes": copies::written(&core::announced_changes(seen, &ask.config, ctx), disk),
    })
}

/// The action is refused.
fn stop(ask: &Ask, c: &Check, by: &str, asked: bool) -> Value {
    let (for_model, for_user) = words::blocked(c, &ask.config, by);
    json!({ "goes": false, "by": by, "asked": asked, "events": [record_check(ask, c, Rule::Block, by)], "for_model": for_model, "for_user": for_user })
}

/// The record of one check (`record_check`).
fn record_check(ask: &Ask, c: &Check, rule: Rule, by: &str) -> Value {
    let target = core::target_of(&c.action);
    let worst = c.mine.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info);
    let (result, severity) = match (rule, by) {
        (Rule::Block, "you" | "no_answer") => ("denied", Severity::Low),
        // The person's own emergency stop: nothing the tool did wrong.
        (Rule::Block, "lockdown") => ("blocked", Severity::Low),
        (Rule::Block, _) => ("blocked", worst.max(Severity::Medium)),
        (Rule::Allow, "paused") | (Rule::Ask, _) => ("ok", Severity::Low),
        (Rule::Allow, _) => ("ok", Severity::Info),
    };
    let findings: Vec<Value> = c.mine.findings.iter().take(8).map(|f| json!({ "category": f.category, "severity": f.severity, "what": clip(&f.what, 200), "target": clip(&f.target, 200) })).collect();
    let mut categories: Vec<Category> = c.mine.findings.iter().map(|f| f.category).collect();
    categories.sort();
    categories.dedup();
    // Only the reasons the person was shown (the rest were "and N more"). For a yes: what it keeps.
    let advice: Vec<Value> = match by {
        "you" => (if rule == Rule::Allow { words::kept(c) } else { c.shown.clone() }).iter().map(|(source, key)| json!({ "source": source, "key": key })).collect(),
        _ => c.advice.iter().map(|x| json!({ "source": x.source, "key": x.key })).collect(),
    };
    let mut details = json!({
        "session": ask.session.key, "tool_id": c.action.app, "cwd": c.action.cwd, "tool": clip(&c.action.tool, 80), "kind": kind_name(&c.action), "target": target,
        "categories": categories, "rule": rule, "decided_by": by, "findings": findings, "advice": advice, "tainted": c.tainted, "unexpected": false,
    });
    let outside = advisers::outside_plan(&c.advice);
    if !outside.is_empty() {
        details["outside_plan"] = json!(outside);
    }
    if let Some(f) = &c.found {
        details["deletes"] = disk::summary(&f.scope);
    }
    if c.allowed_before {
        details["allowed_before"] = json!(true);
    }
    draft("guard", "guard.check", "daemon", Some(target), result, severity, details)
}

/// After an action: what it changed is noted, and what the AI got back is looked at for
/// hidden instructions. `ask.pc.files` are the files as they are now.
pub fn after(ask: &Ask, output: &str, failed: bool) -> Value {
    let disk = Disk::new(&ask.pc.files);
    let action = ask.action();
    let seen = ask.seen(&action, &disk);
    let (files, noted) = copies::after(ask, &seen, &ask.context(), &disk);
    let mut out = json!({ "files": files, "noted": noted, "taints": false, "events": [] });
    if !ask.config.scan_content || matches!(action.kind, ActionKind::Write { .. } | ActionKind::Delete { .. }) || output.is_empty() {
        return out;
    }
    let scan = warden_core::inject::scan_injection(output);
    let Some(severity) = scan.severity else { return out };
    // Clear signs taint the session; weaker ones only warn.
    let taints = severity >= Severity::High;
    let target = core::target_of(&action);
    let kept = warden_core::inject::scan_injection(&warden_core::secretscan::mask(output));
    let signals: Vec<Value> = kept.signals.iter().map(|s| json!({ "kind": s.kind, "excerpt": clip(&core::hide_secrets(&s.excerpt), 200) })).collect();
    let mut details = json!({
        "session": ask.session.key, "tool_id": action.app, "tool": clip(&action.tool, 80), "kind": kind_name(&action), "target": target, "tainted": taints,
        "signals": signals, "failed": failed, "kinds": scan.kinds(), "written_by_session": false, "source": kind_name(&seen),
    });
    match &seen.kind {
        ActionKind::Read { paths } if paths.len() == 1 => {
            details["source"] = json!("file");
            details["path"] = json!(paths[0]);
            details["written_by_session"] = json!(ask.session.files.iter().any(|f| f.norm == norm(&paths[0])));
        }
        ActionKind::Web { url } => {
            details["source"] = json!("web");
            details["url"] = json!(clip(url, 2000));
        }
        _ => {}
    }
    out["taints"] = json!(taints);
    out["events"] = json!([draft("guard", "guard.injection", "daemon", Some(target), "ok", severity, details)]);
    out["warning"] = json!(words::warning(&action, &scan, taints));
    out
}

/// The person sends the AI tool a request: its plan (`taskplan::prompt`).
pub fn prompt(q: &Value) -> Result<Value, String> {
    let prev: Option<TaskPlan> = crate::read(&q["plan"])?;
    let strict = q["strict"] == true;
    let (plan, new_task) = match taskplan::next(prev.as_ref(), q["text"].as_str().unwrap_or_default(), strict) {
        taskplan::Next::Keep => return Ok(json!({ "plan": prev, "new_task": false, "events": [] })),
        taskplan::Next::Extend(plan) => (plan, false),
        taskplan::Next::New(mut plan) => {
            plan.n = prev.map_or(0, |p| p.n) + 1;
            (plan, true)
        }
    };
    let event = plan_event(q["session"].as_str().unwrap_or_default(), q["tool"].as_str().unwrap_or_default(), &plan, strict);
    Ok(json!({ "line": plan.line(strict), "plan": plan, "new_task": new_task, "events": [event] }))
}

pub fn plan_event(session: &str, tool: &str, p: &TaskPlan, strict: bool) -> Value {
    let mut details = json!({ "session": session, "tool_id": tool, "source": p.source.id(), "kind": p.kind, "categories": p.categories(), "writes": p.writes(), "task": p.n, "strict": strict });
    if !p.proposed.is_empty() {
        details["proposed"] = json!(p.proposed);
    }
    if !p.ruled_out.is_empty() {
        details["ruled_out"] = json!(p.ruled_out);
    }
    draft("guard", "guard.plan", "daemon", None, "ok", Severity::Info, details)
}

/// A session's plan as the Protection page shows it (`taskplan::brief`).
pub fn plan_brief(q: &Value) -> Result<Value, String> {
    let Some(p): Option<TaskPlan> = crate::read(&q["plan"])? else { return Ok(Value::Null) };
    Ok(json!({
        "task": p.n, "kind": p.kind, "kind_words": p.kind_words(), "source": p.source.id(), "line": p.line(q["strict"] == true),
        "categories": p.categories(), "writes": p.writes(), "widened": p.widened, "proposed": p.proposed,
    }))
}

/// The person widened the plan with a yes.
pub fn widened(plan: &mut TaskPlan) {
    plan.source = Source::You;
}
