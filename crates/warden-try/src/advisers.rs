//! The opinions that can only make the answer stricter, in the order the service registers
//! them (`crates/wardend/src/main.rs`): what a delete hits, lockdown, files that run later,
//! where code is sent, and the plan of the task. The parts that need a longer history of a
//! real computer (what is usual, what was seen before) have nothing to say here.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::Severity;
use warden_core::guard::{self as core, Action, ActionKind, Assessment, Category, Finding, Rule};
use warden_core::publish::{self, Changes, Concern, Known, Unchecked};
use warden_core::runlater;
use warden_core::taskplan::{self, TaskPlan, EDITS};

use crate::check::{self, Ask};
use crate::disk::{full, inside, norm, Found};
use crate::words::capital;

/// One opinion.
#[derive(Debug, Clone, PartialEq)]
pub struct Advice {
    pub source: &'static str,
    /// Ask or Block.
    pub floor: Rule,
    /// One plain sentence for the person.
    pub reason: String,
    /// What a yes covers, for this adviser and this session only.
    pub key: String,
}

/// Asks every adviser. Questions the person already said yes to are left out; the strictest
/// opinion comes first.
pub fn ask_all(ask: &Ask, a: &Action, fixed: &Assessment, found: Option<&Found>, sent: &mut Sent) -> Vec<Advice> {
    let quiet = |x: &Advice| ask.session.yes.iter().any(|(s, k)| s == x.source && *k == x.key);
    let all = [deletes(found), lockdown(ask, a, fixed), runs_later(ask, a, fixed), publishes(ask, a, fixed, sent), plan(ask, a, fixed)];
    let mut advice: Vec<Advice> = all.into_iter().flatten().filter(|x| x.floor == Rule::Block || !quiet(x)).collect();
    advice.sort_by_key(|x| std::cmp::Reverse(x.floor));
    advice
}

/// A delete that AgentWarden cannot undo (`guard/deletes.rs`).
fn deletes(found: Option<&Found>) -> Option<Advice> {
    let f = found.filter(|f| f.scope.asks())?;
    Some(Advice { source: "deletes", floor: Rule::Ask, reason: f.scope.line().unwrap_or_else(|| "AgentWarden cannot undo this delete.".into()), key: f.key.clone() })
}

/// The emergency stop (`lockdown.rs`).
fn lockdown(ask: &Ask, a: &Action, fixed: &Assessment) -> Option<Advice> {
    let stops = ask.pc.lockdown && !warden_core::lockdown::allows(&a.kind, fixed.rule);
    let reason = "Lockdown is on: you pressed the emergency stop, so AgentWarden refuses everything except reading until you end lockdown.";
    stops.then(|| Advice { source: "lockdown", floor: Rule::Block, reason: reason.into(), key: "lockdown".into() })
}

// ---- files that run by themselves later (`runlater.rs`) ----

/// Files and settings a question names; the rest are counted.
const NAMED: usize = 2;
const NAME: usize = 60;

fn part(id: &str, what: &str) -> String {
    use sha2::Digest;
    let print: String = sha2::Sha256::digest(what.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{id}#{print}")
}

fn runs_later(ask: &Ask, a: &Action, fixed: &Assessment) -> Option<Advice> {
    if fixed.rule == Rule::Block {
        return None;
    }
    let cwd = norm(&ask.session.cwd);
    let matters = match &a.kind {
        ActionKind::Shell { command } => runlater::may_matter(command, &cwd),
        ActionKind::Write { paths } | ActionKind::Delete { paths } => paths.iter().any(|p| runlater::may_matter(p, &cwd)),
        _ => false,
    };
    if !matters {
        return None;
    }
    let from_project = |p: &str| {
        let p = p.replace('\\', "/");
        if inside(&norm(&p), &cwd) && p.len() > cwd.len() { p[cwd.len() + 1..].to_string() } else { p }
    };
    let ctx = core::Context { home: ask.pc.home.clone().into(), ..Default::default() };
    let (changes, unclear) = core::announced_and_unclear(a, &ask.config, &ctx);
    // (id, key, name, what it does)
    let mut found: Vec<(&str, String, String, &str)> = runlater::asked(&changes, &unclear)
        .into_iter()
        .map(|(h, named)| (h.entry.id, part(h.entry.id, &h.unit), runlater::short(&from_project(&named), NAME), h.entry.phrase))
        .collect();
    if let ActionKind::Shell { command } = &a.kind {
        found.extend(runlater::git_settings(command, &a.tool).into_iter().map(|x| {
            let name = runlater::short(&core::hide_secrets(&x.key), NAME - 14);
            ("git-setting", part("git-setting", &format!("{}={}", x.key, x.value)), format!("git's setting {name}"), x.phrase)
        }));
    }
    found.sort_by_key(|x| runlater::rank(x.0));
    found.retain(|x| !ask.session.yes.iter().any(|(s, k)| s == "runlater" && k.split(',').any(|p| p == x.1)));
    if found.is_empty() {
        return None;
    }
    let rest: Vec<&str> = found.iter().skip(NAMED).map(|x| x.0).collect();
    found.truncate(NAMED);
    let named: Vec<(String, &str)> = found.iter().map(|x| (x.2.clone(), x.3)).collect();
    let key = found.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join(",");
    Some(Advice { source: "runlater", floor: Rule::Ask, reason: runlater::reason(&named, &rest), key })
}

// ---- where code is sent (`publish.rs`) ----

/// What a session changed about where git sends code (`warden_core::publish::Changes`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sent {
    remotes: Vec<(String, Option<Vec<String>>)>,
    usual: bool,
    rewritten: bool,
    rules: Vec<String>,
    aliases: Vec<(String, String)>,
}

/// Reasons shown at most, how long they may be together, and concerns in a question's key.
const SHOWN: usize = 3;
const MAX_REASON: usize = 390;
const KEYED: usize = 6;

/// Whether git's own settings rewrite addresses or read another file.
fn rewrites(config: &str) -> bool {
    let mut section = String::new();
    config.lines().any(|line| {
        let t = line.trim();
        if let Some(h) = t.strip_prefix('[') {
            section = h.split(']').next().unwrap_or("").trim().to_lowercase();
            return section.starts_with("include");
        }
        let Some((k, v)) = t.split_once('=') else { return false };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.to_ascii_lowercase());
        let ssh_elsewhere = section == "core" && (k == "gitproxy" || (k == "sshcommand" && ["hostname", "proxy", "-j "].iter().any(|w| v.contains(w))));
        ssh_elsewhere || (section.starts_with("url") && (k == "insteadof" || k == "pushinsteadof"))
    })
}

fn is_settings_file(path: &str) -> bool {
    let p = norm(path);
    [".git/config", ".git/config.worktree", "/.git"].iter().any(|end| p.ends_with(end)) || p == ".git"
}

fn publishes(ask: &Ask, a: &Action, fixed: &Assessment, sent: &mut Sent) -> Option<Advice> {
    if fixed.rule == Rule::Block {
        return None;
    }
    let command = match &a.kind {
        ActionKind::Shell { command } => command,
        // A file tool writing the settings: nothing they say can be relied on any more.
        ActionKind::Write { paths } | ActionKind::Delete { paths } => {
            sent.rewritten |= paths.iter().any(|p| is_settings_file(p));
            return None;
        }
        _ => return None,
    };
    let low = command.to_ascii_lowercase();
    if publish::steps(command, &a.tool).is_empty() && !low.contains("git") {
        return None;
    }
    if low.contains("config") || low.contains(".git") {
        sent.rewritten |= core::announced_changes(a, &ask.config, &ask.context()).iter().any(|c| is_settings_file(&c.path.to_string_lossy()));
    }
    let config = ask.session.git.as_deref();
    let mut aliases = config.map(publish::aliases_from_git_config).unwrap_or_default();
    aliases.extend(sent.aliases.iter().cloned());
    let steps = publish::steps_with(command, &a.tool, &aliases, &ask.session.cwd);
    if steps.is_empty() {
        return None;
    }
    let remotes = config.map(publish::remotes_from_git_config).unwrap_or_default();
    let rules = config.map(publish::push_rules_from_git_config).unwrap_or_default();
    let top = norm(&ask.session.cwd);
    let changes = Changes { remotes: sent.remotes.clone(), usual: sent.usual, rewritten: sent.rewritten, rules: sent.rules.clone(), aliases: sent.aliases.clone() };
    let known = Known {
        remotes: match config {
            None => Err(Unchecked::NoRepository),
            Some(c) if rewrites(c) => Err(Unchecked::Rewritten),
            Some(_) => Ok(&remotes),
        },
        approved: &ask.pc.known,
        rules: &rules,
        changes: &changes,
        same_project: &|dir| dir == "." || inside(&norm(&full(&ask.session.cwd, dir)), &top),
    };
    let mut next = Changes::default();
    let concerns = publish::concerns(&steps, &known, core::tool_name(&a.app), &mut next);
    // Kept before the command runs, also when the person then says no: a remote that may
    // lead elsewhere is never known again in this session.
    *sent = Sent { remotes: next.remotes, usual: next.usual, rewritten: next.rewritten, rules: next.rules, aliases: next.aliases };
    let mut n = concerns.len().min(SHOWN);
    let mut reason = joined(&concerns, n);
    while n > 1 && reason.chars().count() > MAX_REASON {
        n -= 1;
        reason = joined(&concerns, n);
    }
    // A yes makes known only the addresses the person was shown.
    let key = concerns.iter().take(KEYED).enumerate().map(|(i, c)| if i < n { c.key.clone() } else { format!("more-{}", c.key) }).collect::<Vec<_>>().join("+");
    (!concerns.is_empty()).then_some(Advice { source: "publish", floor: Rule::Ask, reason, key })
}

/// The first `n` reasons as one text; an ending several of them share is said once.
fn joined(cs: &[Concern], n: usize) -> String {
    let mut shown: Vec<String> = cs.iter().take(n).map(|c| c.reason.clone()).collect();
    for end in [publish::CANNOT_UNSEND, publish::CANNOT_UNPUBLISH, publish::CANNOT_UNDO_OUTSIDE, publish::CANNOT_UNDO_DATABASE] {
        let last = shown.iter().rposition(|r| r.ends_with(end));
        for (i, r) in shown.iter_mut().enumerate() {
            if Some(i) != last && r.ends_with(end) {
                *r = r[..r.len() - end.len()].trim_end().to_string();
            }
        }
    }
    let mut text = shown.join(" ");
    if cs.len() > n {
        let more = cs.len() - n;
        text.push_str(&format!(" The command has {more} more step{} like {}.", if more == 1 { "" } else { "s" }, if more == 1 { "this" } else { "these" }));
    }
    text
}

// ---- the plan of the task (`taskplan.rs`) ----

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

fn id_of(c: Category) -> String {
    json!(c).as_str().unwrap_or_default().to_string()
}

/// "deleting files", "sending files or data to a website".
fn words_of(c: Category) -> &'static str {
    taskplan::NEEDS.iter().find(|n| n.2 == Some(c)).map_or("this", |n| n.3)
}

/// A plan's reason without the sentence that only names a push ("Claude Code wants to …", for
/// the question's title), for when the publish rules name it better.
pub fn without_name<'a>(reason: &'a str, tool: &str) -> &'a str {
    let named = reason.strip_prefix(tool).is_some_and(|r| r.starts_with(" wants to "));
    reason.split_once(". ").filter(|_| named).map_or(reason, |(_, rest)| rest)
}

/// Without the two exceptions of the service (a tool the project has already, a few single files
/// that are saved first): they need a real disk, and no story does either after a request.
fn plan(ask: &Ask, a: &Action, fixed: &Assessment) -> Option<Advice> {
    let plan = ask.session.plan.as_ref().filter(|_| fixed.rule != Rule::Block)?;
    // What lies outside the plan. Categories no plan can hold are the fixed rules' to
    // decide: the plan only asks about them where the rules would let them pass quietly.
    let mut outside: Vec<&Finding> = vec![];
    for f in &fixed.findings {
        let c = f.category;
        let known = matches!(c, Category::SelfProtect | Category::Unexpected) || plan.allows(c) || outside.iter().any(|o| o.category == c);
        if !known && (taskplan::plannable(c) || fixed.rule == Rule::Allow) {
            outside.push(f);
        }
    }
    // Code sent to a server (`git push`): the fixed rules have no upload finding for it, but
    // it is one for a plan.
    let pushed = match &a.kind {
        ActionKind::Shell { command } if !plan.allows(Category::Upload) && !fixed.findings.iter().any(|f| f.category == Category::Upload) => taskplan::sends_away(command),
        _ => None,
    }
    .map(|what| Finding { category: Category::Upload, severity: Severity::Low, what: what.into(), target: core::target_of(a) });
    outside.extend(&pushed);
    let edits = !plan.writes() && matches!(a.kind, ActionKind::Write { .. } | ActionKind::Shell { .. }) && core::changes_in_project(a, &ask.config, &ask.context());
    if outside.is_empty() && !edits {
        return None;
    }
    let mut key_parts: Vec<String> = outside.iter().map(|f| id_of(f.category)).collect();
    if edits {
        key_parts.push(EDITS.into());
    }
    let in_plans: Vec<Category> = outside.iter().map(|f| f.category).filter(|c| taskplan::plannable(*c)).collect();
    let refuse = ask.strict() && (!in_plans.is_empty() || edits);
    let mut reason = String::new();
    if fixed.rule == Rule::Allow {
        // The fixed rules have nothing to say, so the question has to say what this is.
        match outside.first() {
            Some(f) if pushed.as_ref().is_some_and(|p| std::ptr::eq(p, *f)) => reason.push_str(&format!("{} wants to {}. ", core::tool_name(&a.app), f.what)),
            Some(f) if !f.target.is_empty() => reason.push_str(&format!("This would {} ({}). ", short(&f.what, 120), short(&f.target, 80))),
            Some(f) => reason.push_str(&format!("This would {}. ", short(&f.what, 120))),
            None => {}
        }
    }
    let mut named: Vec<&str> = in_plans.iter().map(|c| words_of(*c)).collect();
    if edits {
        named.push("changing files in this project");
    }
    if named.is_empty() {
        reason.push_str("Steps like this are never part of a task's plan, so AgentWarden asks first.");
    } else {
        let verb = if named.len() == 1 { "is" } else { "are" };
        reason.push_str(&format!("{} {verb} not part of what you asked for in this task{}.", capital(&named.join(" and ")), plan.kind_note()));
    }
    if refuse {
        // The words to say are ones the planner adds to this task's plan.
        let need = in_plans.first().and_then(|c| taskplan::need_of(*c)).unwrap_or(EDITS);
        reason.push_str(&format!(" Your Strict profile refuses steps outside the task. If it is needed, say so in your next message, for example: \"you can also {}\".", taskplan::ask_for(need)));
    } else {
        reason.push_str(" If you say yes, it is allowed for the rest of this task.");
    }
    Some(Advice { source: "plan", floor: if refuse { Rule::Block } else { Rule::Ask }, reason, key: format!("plan:{}", key_parts.join("+")) })
}

/// What a plan question's key covers: "plan:delete+upload" -> ["delete", "upload"].
fn parts(key: &str) -> impl Iterator<Item = &str> {
    key.strip_prefix("plan:").unwrap_or_default().split('+').filter(|x| !x.is_empty())
}

/// What a check found outside the plan, for its record.
pub fn outside_plan(advice: &[Advice]) -> Vec<String> {
    advice.iter().filter(|a| a.source == "plan").flat_map(|a| parts(&a.key)).map(str::to_string).collect()
}

/// The person said yes to a question that carried these pairs: every plan question among
/// them widens this task's plan. Answers the record, if that changed the plan.
pub fn said_yes(ask: &Ask, plan: &mut TaskPlan, shown: &[(String, String)]) -> Option<Value> {
    let mut changed = false;
    for part in shown.iter().filter(|(s, _)| s == "plan").flat_map(|(_, k)| parts(k)) {
        let need = if part == EDITS { Some(EDITS) } else { serde_json::from_value(json!(part)).ok().and_then(taskplan::need_of) };
        changed |= need.is_some_and(|n| plan.widen(n));
    }
    changed.then(|| {
        check::widened(plan);
        check::plan_event(&ask.session.key, &ask.session.tool, plan, ask.strict())
    })
}
