//! The opinions that can only make the answer stricter, in the order the service registers
//! them (`crates/wardend/src/main.rs`): what a delete hits, lockdown, files that run later,
//! downloaded files that are started, where code is sent, and the plan of the task. The parts that need a longer history of a
//! real computer (what is usual, what was seen before) have nothing to say here.
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::Severity;
use warden_core::guard::{self as core, Action, ActionKind, Assessment, Category, Finding, Rule};
use warden_core::packages::{known, Named, Registry};
use warden_core::publish::{self, Changes, Concern, Known, Unchecked};
use warden_core::runlater;
use warden_core::taskplan::asked::{self, Asked, Judged};
use warden_core::taskplan::installs::{self, Install};
use warden_core::taskplan::{self, TaskPlan, EDITS};

use crate::check::{self, Ask};
use crate::disk::{full, inside, norm, Disk, Found, Kind};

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
pub fn ask_all(ask: &Ask, a: &Action, fixed: &Assessment, found: Option<&Found>, sent: &mut Sent, disk: &Disk) -> Vec<Advice> {
    let quiet = |x: &Advice| ask.session.yes.iter().any(|(s, k)| s == x.source && *k == x.key);
    let all = [deletes(found), lockdown(ask, a, fixed), runs_later(ask, a, fixed), starts_download(ask, a, fixed, sent), publishes(ask, a, fixed, sent), plan(ask, a, fixed, disk)];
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
    format!("{id}#{}", print(what))
}

fn print(what: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(what.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect()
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
        .map(|(h, named)| (h.entry.id, part(h.entry.id, &h.unit), core::named(&runlater::short(&from_project(&named), NAME), usize::MAX), h.entry.phrase))
        .collect();
    if let ActionKind::Shell { command } = &a.kind {
        found.extend(runlater::git_settings(command, &a.tool).into_iter().map(|x| {
            let name = core::named(&runlater::short(&core::hide_secrets(&x.key), NAME - 14), usize::MAX);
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

// ---- files from the internet that a later command starts (`downloads.rs`) ----

fn starts_download(ask: &Ask, a: &Action, fixed: &Assessment, sent: &mut Sent) -> Option<Advice> {
    let ActionKind::Shell { command } = &a.kind else { return None };
    if fixed.rule == Rule::Block || (sent.downloaded.is_empty() && !core::may_save(command)) {
        return None;
    }
    let ctx = core::Context { home: ask.pc.home.clone().into(), ..Default::default() };
    let seen = core::downloads(a, &ask.config, &ctx);
    let mut number = sent.downloads;
    let (mut started, full) = core::remember(&mut sent.downloaded, &seen, |path| {
        number += 1;
        format!("{}#{number:012}", print(path))
    });
    sent.downloads = number;
    let floor = core::rule_of(&ask.config, Category::RunDownload, Severity::High);
    // The fixed rules have their own words for a file that this command itself downloads.
    if floor == Rule::Allow || fixed.findings.iter().any(|f| f.category == Category::RunDownload) {
        return None;
    }
    let tool = core::tool_name(&a.app);
    started.retain(|g| !ask.session.yes.iter().any(|(s, k)| s == "downloads" && k.split(',').any(|p| p == g.key)));
    if !started.is_empty() {
        return Some(Advice { source: "downloads", floor, reason: core::run_question(tool, &started), key: core::yes_to(&started) });
    }
    full.then(|| Advice { source: "downloads", floor: Rule::Ask, reason: core::too_many(tool), key: "full".into() })
}

// ---- where code is sent (`publish.rs`) ----

/// What a session changed about where git sends code (`warden_core::publish::Changes`), and the
/// files it downloaded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sent {
    remotes: Vec<(String, Option<Vec<String>>)>,
    usual: bool,
    rewritten: bool,
    rules: Vec<String>,
    aliases: Vec<(String, String)>,
    downloaded: Vec<core::Got>,
    /// How many it downloaded in all: each has a number of its own.
    downloads: u64,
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
    *sent = Sent { remotes: next.remotes, usual: next.usual, rewritten: next.rewritten, rules: next.rules, aliases: next.aliases, ..std::mem::take(sent) };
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
    for end in [publish::CANNOT_UNSEND, publish::CANNOT_UNPUBLISH, publish::CANNOT_TAKE_OFFLINE, publish::CANNOT_UNDO_OUTSIDE, publish::CANNOT_UNDO_DATABASE] {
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
        text.push_str(&format!(" AgentWarden has {more} more reason{} to ask about this command.", if more == 1 { "" } else { "s" }));
    }
    text
}

// ---- the plan of the task (`taskplan.rs`) ----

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

/// What of an action's installs is not usual work on the project (`taskplan/usual.rs`).
fn news<'a>(ask: &Ask, disk: &Disk, a: &Action, findings: &'a [Finding], writes: bool) -> Option<Asked<'a>> {
    let judged = findings.iter().filter(|f| f.category == Category::Install).map(|f| (f, judge(ask, disk, a, f, writes).unwrap_or(Judged::Other)));
    let said = ask.session.yes.iter().filter(|(s, _)| s == "plan").flat_map(|(_, k)| parts(k)).map(str::to_string).collect();
    asked::asked(judged, &said, |_| format!("cmd:{}", &warden_core::chain::fingerprint(&[&core::target_of(a), &ask.session.cwd])[..16]))
}

/// As far as the list of files tells: once the session changed a list, a lock file or a setting,
/// every install is a question. None: nothing is certain enough.
fn judge(ask: &Ask, disk: &Disk, a: &Action, f: &Finding, writes: bool) -> Option<Judged> {
    let ActionKind::Shell { command } = &a.kind else { return None };
    let at = installs::places(&a.tool, command, Path::new(&ask.session.cwd)).filter(|_| !ask.session.tainted && !ask.strict() && f.severity == Severity::Low)?;
    let project = norm(&ask.session.cwd);
    let mine = |p: &Path| inside(&norm(&p.to_string_lossy()), &project);
    let decides = |p: &str| installs::decides(p.rsplit('/').next().unwrap_or(p), false);
    let changed = disk.under(&project).any(|(p, k)| decides(p) && matches!(k, Kind::File { time, .. } if time >= ask.session.started))
        || core::announced_changes(a, &ask.config, &ask.context()).iter().any(|c| decides(&norm(&c.path.to_string_lossy())));
    let steps: Vec<_> = at.steps.iter().filter(|s| s.target == f.target).collect();
    if steps.is_empty() || !at.dirs.iter().chain(&at.runs).all(|d| mine(d)) {
        return None;
    }
    let (mut new, mut changes): (Vec<Named>, bool) = (vec![], false);
    for s in steps {
        let there = |name: &str| disk.get(&s.dir.join(name).to_string_lossy()).is_some();
        match &s.what {
            Install::Tool(t) if there(&format!("node_modules/.bin/{t}")) => changes |= !writes && !s.looks,
            Install::Package(t) if there(&format!("node_modules/.bin/{t}")) && known(Registry::Npm, t) => return Some(Judged::Own(t.clone())),
            Install::Tool(t) if writes && s.first && !changed => new.push(Named { registry: Registry::Npm, name: t.clone() }),
            Install::Package(t) if writes && s.first && !changed && !known(Registry::Npm, t) => new.push(Named { registry: Registry::Npm, name: t.clone() }),
            Install::Fetch(x) if writes && s.first && !changed && s.works_in().is_some_and(|d| mine(&d)) && (!x.names.is_empty() || x.locks.iter().any(|l| there(l))) => {
                new.extend(x.names.iter().map(|n| Named { registry: x.registry, name: n.clone() }));
            }
            _ => return None,
        }
    }
    let not_wanted = !new.is_empty() && ask.session.plan.as_ref().is_some_and(|p| p.rules_out(Category::Install));
    new.retain(|n| !known(n.registry, &n.name));
    Some(match new.is_empty() {
        false => Judged::Unknown(new),
        true if not_wanted => Judged::Other,
        true if changes => Judged::Changes,
        true => Judged::Usual,
    })
}

/// Without one exception of the service (a few single files that are saved first): no story does
/// that after a request.
fn plan(ask: &Ask, a: &Action, fixed: &Assessment, disk: &Disk) -> Option<Advice> {
    let plan = ask.session.plan.as_ref().filter(|_| fixed.rule != Rule::Block)?;
    // What lies outside the plan. Categories no plan can hold are the fixed rules' to
    // decide: the plan only asks about them where the rules would let them pass quietly.
    let mut outside: Vec<&Finding> = vec![];
    // Installs that are no usual work on the project: all of them are one question.
    let news = if plan.allows(Category::Install) { None } else { news(ask, disk, a, &fixed.findings, plan.writes()) };
    for f in &fixed.findings {
        let c = f.category;
        let known = matches!(c, Category::SelfProtect | Category::Unexpected) || plan.allows(c) || outside.iter().any(|o| o.category == c);
        let usual = c == Category::Install && !news.as_ref().is_some_and(|n| !n.only_edits() && std::ptr::eq(n.finding, f));
        if !known && !usual && (taskplan::plannable(c) || fixed.rule == Rule::Allow) {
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
    let edits = !plan.writes() && matches!(a.kind, ActionKind::Write { .. } | ActionKind::Shell { .. }) && (news.as_ref().is_some_and(|n| n.only_edits()) || core::changes_in_project(a, &ask.config, &ask.context()));
    if outside.is_empty() && !edits {
        return None;
    }
    let mut key_parts: Vec<String> = vec![];
    for f in &outside {
        match &news {
            Some(n) if f.category == Category::Install => key_parts.extend(n.parts.iter().cloned()),
            _ => key_parts.push(id_of(f.category)),
        }
    }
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
            Some(f) => reason.push_str(&core::words::this_would(&f.what, &f.target)),
            None => {}
        }
    }
    // A package AgentWarden does not know is a better reason than that nobody asked for one. (Where
    // the fixed rules ask about this install themselves, the question says so already.)
    let unknown = news.as_ref().filter(|n| refuse || core::rule_of_finding(&ask.config, n.finding) == Rule::Allow).map_or("", |n| n.unknown.as_str());
    let mut named: Vec<&str> = in_plans.iter().filter(|c| unknown.is_empty() || **c != Category::Install).map(|c| words_of(*c)).collect();
    if edits {
        named.push("changing files in this project");
    }
    reason.push_str(if refuse { unknown.split(" Check the name").next().unwrap_or_default() } else { unknown });
    if named.is_empty() && unknown.is_empty() {
        reason.push_str("Steps like this are never part of a task's plan, so AgentWarden asks first.");
    } else if !named.is_empty() {
        reason.push_str(if unknown.is_empty() { "" } else { " " });
        reason.push_str(&plan.not_asked_for(&named));
    }
    if refuse {
        // The words to say are ones the planner adds to this task's plan.
        let need = in_plans.first().and_then(|c| taskplan::need_of(*c)).unwrap_or(EDITS);
        reason.push_str(&format!(" Your Strict profile refuses steps outside the task. If it is needed, say so in your next message, for example: \"you can also {}\".", taskplan::ask_for(need)));
    } else if fixed.rule == Rule::Allow {
        // (What the fixed rules ask about they ask about every time.)
        let covers = match &news {
            Some(n) if key_parts == n.parts => n.covers,
            Some(_) => "all of it is allowed for the rest of this task",
            None => "it is allowed for the rest of this task",
        };
        reason.push_str(&format!(" If you say yes, {covers}."));
    }
    Some(Advice { source: "plan", floor: if refuse { Rule::Block } else { Rule::Ask }, reason, key: format!("plan:{}", key_parts.join("+")) })
}

/// What a plan question's key covers: "plan:delete+npm:left-pad" -> ["delete", "npm:left-pad"].
fn parts(key: &str) -> impl Iterator<Item = &str> {
    key.strip_prefix("plan:").unwrap_or_default().split('+').filter(|x| !x.is_empty())
}

/// What a check found outside the plan, for its record.
pub fn outside_plan(advice: &[Advice]) -> Vec<String> {
    asked::kinds(advice.iter().filter(|a| a.source == "plan").flat_map(|a| parts(&a.key)))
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
