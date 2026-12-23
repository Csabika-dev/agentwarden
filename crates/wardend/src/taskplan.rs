//! Automatic permissions per task (the daemon's side of `warden_core::taskplan`).
//!
//! When the person sends a request to a protected AI tool (its prompt-submit hook), the
//! fixed planner turns that request into a plan: the Guard categories the task needs. From
//! then on, until the next request with a task in it, an action whose category is outside
//! the plan is asked about (refused in the Strict profile), even where the profile would
//! allow it quietly. That opinion goes through `crate::advise` like every other part's
//! (source `plan`, key `plan:<category>`), so it joins the one question and the quiet keys.
//!
//! - Only the person's request makes a plan. Nothing an AI tool reads, writes or runs is
//!   ever passed here, so text planted in a file or page cannot change what a task may do.
//! - The local AI, when it is on, can only narrow the plan or propose needs; a proposed need
//!   is not in the plan until the person says yes to the one question about it
//!   ([`local_ai_answered`]). An opt-in cloud model would call the same function with its
//!   own `Source`: that is the extension point, and it is not built.
//! - Widening is the person's: a yes to an out-of-plan question puts that category in this
//!   task's plan ([`said_yes`]). A new request starts a new plan.
//! - Plans are kept in `<data>/taskplan/plans.json` (written with `crate::follow::save`, read
//!   with `crate::follow::load`): at most [`MAX_SESSIONS`] sessions, the one unused the
//!   longest is dropped first. No request text is kept, only a number to match the local
//!   AI's answer with its request.
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};
use warden_core::guard::{Action, ActionKind, Assessment, Category, Finding, Rule};
use warden_core::taskplan::installs::{self, Install};
use warden_core::taskplan::{self as core, Source, TaskPlan, EDITS};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::guard::{norm_of, real_path};
use crate::state::AppRef;

/// Sessions whose plan is kept.
pub const MAX_SESSIONS: usize = 200;
/// The adviser's name: the `source` of its opinions and of the person's yes to them.
pub const SOURCE: &str = "plan";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Entry {
    /// Guard core's session key.
    key: String,
    tool: String,
    plan: TaskPlan,
    /// A number made from the request, to match a later answer of the local AI with it.
    task: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    /// The one used the longest ago first.
    sessions: Vec<Entry>,
}

struct Plans {
    file: PathBuf,
    saved: Saved,
    /// [attack lab] The plans of running security tests: never saved, gone with the test.
    tests: Vec<Entry>,
}

impl Plans {
    fn get(&self, key: &str) -> Option<&Entry> {
        self.saved.sessions.iter().chain(&self.tests).rev().find(|e| e.key == key)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Entry> {
        self.saved.sessions.iter_mut().chain(&mut self.tests).rev().find(|e| e.key == key)
    }

    /// Puts a session's entry last (used most recently), forgetting the oldest beyond the cap.
    fn put(&mut self, e: Entry) {
        self.saved.sessions.retain(|x| x.key != e.key);
        self.saved.sessions.push(e);
        let over = self.saved.sessions.len().saturating_sub(MAX_SESSIONS);
        self.saved.sessions.drain(..over);
    }
}

fn all() -> &'static Mutex<HashMap<PathBuf, Arc<Mutex<Plans>>>> {
    static ALL: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<Plans>>>>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

/// The plans of this daemon, once [`start`] ran for it (unit tests of other parts that share
/// the process never see plans they did not ask for).
fn of(app: &AppRef) -> Option<Arc<Mutex<Plans>>> {
    all().lock().ok()?.get(&app.data).cloned()
}

/// Called once when the daemon starts: reads the saved plans and registers the adviser.
pub fn start(app: &AppRef) {
    let file = app.data.join("taskplan").join("plans.json");
    let saved: Saved = crate::follow::load(app, &file);
    all().lock().unwrap().insert(app.data.clone(), Arc::new(Mutex::new(Plans { file, saved, tests: vec![] })));
    crate::advise::register(Arc::new(PlanAdviser));
}

/// Saved off the hook's path: plans change once per request, not per action.
fn save_later(p: &Arc<Mutex<Plans>>) {
    let p = p.clone();
    let work = move || {
        let p = p.lock().unwrap();
        if let Err(e) = crate::follow::save(&p.file, &p.saved) {
            eprintln!("taskplan: could not save the plans: {e:#}");
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => drop(rt.spawn_blocking(work)),
        Err(_) => work(),
    }
}

fn number_of(task: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    task.trim().hash(&mut h);
    h.finish()
}

fn strict(app: &AppRef) -> bool {
    crate::guard::settings(app).map(|c| c.profile == "strict").unwrap_or(false)
}

fn ids(cats: &[Category]) -> Vec<Value> {
    cats.iter().map(|c| json!(c)).collect()
}

/// Records a plan. Fixed vocabulary only: never the request itself.
fn record(app: &AppRef, e: &Entry) {
    let p = &e.plan;
    let mut details = json!({
        "session": e.key, "tool_id": e.tool, "source": p.source.id(), "kind": p.kind, "categories": ids(&p.categories()),
        "writes": p.writes(), "task": p.n, "strict": strict(app),
    });
    if !p.proposed.is_empty() {
        details["proposed"] = json!(p.proposed);
    }
    app.record(Draft::new("guard", "guard.plan", "daemon").details(details));
}

/// What a message from the person did to its session's plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Prompted {
    /// The plan's line, to show the person once.
    pub line: String,
    /// A new task: the yeses given to the last task's plan questions no longer count.
    pub new_task: bool,
}

/// The person sent a message. A new task gets a new plan; a message that goes on with the
/// task ("also delete the old logs", or a reply that names no kind of work) adds what it
/// names to the plan it has. None: the plan stays as it is ("yes, go on", "use blue and
/// white"), or plans are not on in this daemon.
pub fn prompt(app: &AppRef, key: &str, tool: &str, text: &str) -> Option<Prompted> {
    let p = of(app)?;
    let strict = strict(app);
    let (entry, new_task) = {
        let mut st = p.lock().unwrap();
        let prev = st.get(key).cloned();
        let (plan, task, new_task) = match core::next(prev.as_ref().map(|e| &e.plan), text, strict) {
            core::Next::Keep => return None,
            // The local AI's answer for the task's first request still fits it.
            core::Next::Extend(plan) => (plan, prev.as_ref().map_or_else(|| number_of(text), |e| e.task), false),
            core::Next::New(mut plan) => {
                plan.n = prev.as_ref().map_or(0, |e| e.plan.n) + 1;
                (plan, number_of(text), true)
            }
        };
        let e = Entry { key: key.to_string(), tool: tool.to_string(), plan, task };
        if crate::guard::is_test_session(app, key) {
            st.tests.retain(|x| x.key != e.key);
            st.tests.push(e.clone());
        } else {
            st.put(e.clone());
        }
        (e, new_task)
    };
    record(app, &entry);
    save_later(&p);
    Some(Prompted { line: entry.plan.line(strict), new_task })
}

/// The local AI's answer for a request (`localai`): it may narrow the plan and propose needs,
/// nothing more. An answer for an older request, or for a session without a plan, is dropped.
pub fn local_ai_answered(app: &AppRef, key: &str, task: &str, kind: &str, needs: &[&str]) {
    narrowed_by(app, key, task, Source::LocalAi, kind, needs)
}

/// Another planner's answer (the local AI; an opt-in cloud model would come here too).
fn narrowed_by(app: &AppRef, key: &str, task: &str, source: Source, kind: &str, needs: &[&str]) {
    let Some(p) = of(app) else { return };
    let entry = {
        let mut st = p.lock().unwrap();
        let Some(e) = st.get_mut(key).filter(|e| e.task == number_of(task)) else { return };
        let narrowed = e.plan.narrowed(source, kind, needs);
        if narrowed == e.plan {
            return;
        }
        e.plan = narrowed;
        e.clone()
    };
    record(app, &entry);
    save_later(&p);
}

/// What a plan question's key covers: "plan:delete+upload" -> ["delete", "upload"].
fn parts(key: &str) -> Vec<&str> {
    key.strip_prefix("plan:").map(|k| k.split('+').filter(|x| !x.is_empty()).collect()).unwrap_or_default()
}

/// The need a part of a key stands for: a category's need, or edits in the project.
fn need_of_part(part: &str) -> Option<&'static str> {
    if part == EDITS {
        return Some(EDITS);
    }
    serde_json::from_value::<Category>(json!(part)).ok().and_then(core::need_of)
}

/// The person said yes to a question that carried these (source, key) pairs: every plan
/// question among them widens this task's plan. Secrets, system changes and the like are
/// never added (their yes holds for this task through Guard core's quiet keys only).
pub fn said_yes(app: &AppRef, key: &str, shown: &[(String, String)]) {
    let Some(p) = of(app) else { return };
    let entry = {
        let mut st = p.lock().unwrap();
        let Some(e) = st.get_mut(key) else { return };
        let mut changed = false;
        for (_, k) in shown.iter().filter(|(s, _)| s == SOURCE) {
            for need in parts(k).into_iter().filter_map(need_of_part) {
                changed |= e.plan.widen(need);
            }
        }
        if !changed {
            return;
        }
        e.plan.source = Source::You;
        e.clone()
    };
    record(app, &entry);
    save_later(&p);
}

/// Lockdown started: every yes the person gave to a step outside a plan is taken back, like
/// Guard core's other yeses. The plans themselves stay.
pub fn take_back(app: &AppRef) {
    let Some(p) = of(app) else { return };
    let changed = {
        let mut st = p.lock().unwrap();
        let mut changed = false;
        for e in st.saved.sessions.iter_mut().filter(|e| !e.plan.widened.is_empty()) {
            e.plan.widened.clear();
            changed = true;
        }
        changed
    };
    if changed {
        save_later(&p);
    }
}

/// What a check found outside the plan, for its record: `outside_plan` in `guard.check`.
pub fn outside_plan(advice: &[Advice]) -> Vec<String> {
    advice.iter().filter(|a| a.source == SOURCE).flat_map(|a| parts(&a.key).into_iter().map(str::to_string)).collect()
}

/// A session's plan, for the Protection page and the session view (null: none yet).
pub fn brief(app: &AppRef, key: &str) -> Value {
    let Some(p) = of(app) else { return Value::Null };
    let Some(e) = p.lock().unwrap().get(key).cloned() else { return Value::Null };
    let plan = &e.plan;
    json!({
        "task": plan.n, "kind": plan.kind, "kind_words": plan.kind_words(), "source": plan.source.id(), "line": plan.line(strict(app)),
        "categories": ids(&plan.categories()), "writes": plan.writes(), "widened": plan.widened, "proposed": plan.proposed,
    })
}

/// Sandbox mode: the access a task gets to a folder the person granted. A task that only
/// asks, explains or looks something up gets it read-only; any other task gets what the
/// person chose. Never more than the person chose.
#[allow(dead_code)] // to be called by `sandbox::start` for each grant (see docs/features/auto-permissions.md)
pub fn folder_access(task: &str, chosen: warden_core::platform::Access) -> warden_core::platform::Access {
    use warden_core::platform::Access;
    match core::plan_task(task) {
        Some(p) if chosen == Access::Write && !p.writes() => Access::Read,
        _ => chosen,
    }
}

// ---------------------------------------------------------------- the adviser

struct PlanAdviser;

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n).collect::<String>()) }
}

/// A reason of this adviser without the sentence that only names a push ("Claude Code wants
/// to …", for the question's title), for when the publish rules name it better.
pub fn without_name<'a>(reason: &'a str, tool: &str) -> &'a str {
    let named = reason.strip_prefix(tool).is_some_and(|r| r.starts_with(" wants to "));
    reason.split_once(". ").filter(|_| named).map_or(reason, |(_, rest)| rest)
}

/// "deleting files", "sending files or data to a website".
fn words_of(c: Category) -> &'static str {
    core::NEEDS.iter().find(|n| n.2 == Some(c)).map_or("this", |n| n.3)
}

/// A list of packages longer than this is not read.
const MAX_LIST: u64 = 256 * 1024;
/// Of an action with more findings than this, none is looked up on disk to be let pass: each
/// look reads the whole line again.
const MAX_LOOKED_UP: usize = 20;

/// Whether an action changes a file inside the session's folder, as the fixed rules see it
/// (where edits are a plan's matter; elsewhere the rules' "outside the project" decides): a
/// file tool's write, or a command's redirection, copy or in-place edit. The action is the
/// one the rules judged, its folder and files already resolved as they are on disk (links,
/// junctions, `subst` drives and short names), so the folder is compared in the same form.
fn edits_project(app: &AppRef, a: &Action, s: &SessionView) -> bool {
    if !matches!(a.kind, ActionKind::Write { .. } | ActionKind::Shell { .. }) {
        return false;
    }
    let cfg = crate::guard::settings(app).unwrap_or_default();
    let ctx = crate::guard::context_for(app, &s.key, false, vec![], s.cwd.as_deref());
    let mut a = a.clone();
    // Without a folder of its own the action is in the session's, checked as a plain folder.
    if a.cwd.is_none() {
        a.cwd = s.project.clone();
    }
    a.cwd.is_some() && warden_core::guard::changes_in_project(&a, &cfg, &ctx)
}

/// Folders inside a project that hold what others wrote, each with a list of its own.
const FOREIGN: &[&str] = &["node_modules", "bower_components", "vendor", "third_party", "site-packages"];

/// Whether an install brings in nothing that is not the project's own already: a build or
/// test tool from its `node_modules` run again (`npx vitest`), or the exact versions its own
/// list and lock file name (`npm install`), while both are as they were before this session.
/// Every work on a project needs those, so they are part of any plan. Not in Strict, not in a
/// session that read hidden instructions, and not in a folder of somebody else inside the
/// project (a package, another repository). Anything unclear is not the project's own.
/// A task that only asks something (`writes`: false) may run what only looks, a test or a check.
fn projects_own(app: &AppRef, s: &SessionView, a: &Action, f: &Finding, writes: bool) -> bool {
    let ActionKind::Shell { command } = &a.kind else { return false };
    if f.category != Category::Install || f.severity != Severity::Low || s.tainted || strict(app) {
        return false;
    }
    let install = installs::read(&f.target);
    if install == Install::Other || !(writes || install.only_looks(&f.target)) {
        return false;
    }
    let Some(cwd) = a.cwd.as_deref().or(s.project.as_deref()) else { return false };
    // Nothing on a network drive is looked at, as everywhere else.
    let Some(at) = crate::fsafe::plain_dir(&cwd.to_string_lossy()).and_then(|_| installs::places(&a.tool, command, cwd)) else { return false };
    // The home folder or a drive is no project.
    let Some((home, top)) = crate::guard::project_folder(app, &s.key, cwd) else { return false };
    let top = norm_of(&top);
    let inside = |d: &Path| norm_of(d) == top || norm_of(d).starts_with(&format!("{}/", top.trim_end_matches('/')));
    // Links are looked through first: a folder inside the project can lead out of it.
    let dirs: Vec<PathBuf> = at.dirs.iter().map(|d| real_path(d)).collect();
    if !dirs.iter().all(|d| inside(d)) {
        return false;
    }
    let there = |p: PathBuf| crate::fsafe::entry(&p).is_some();
    match install {
        Install::Tool(t) => dirs.iter().any(|d| {
            d.ancestors().take(12).take_while(|d| inside(d)).any(|d| {
                let m = d.join("node_modules");
                there(m.join(".bin").join(&t)) || there(m.join(".bin").join(format!("{t}.cmd"))) || there(m.join(&t).join("package.json"))
            })
        }),
        Install::Listed { .. } => {
            let Some((started, changed)) = crate::guard::changed_since(app, &s.key) else { return false };
            // By when it was made too: an archive that is unpacked brings old dates with it.
            let before = |m: &std::fs::Metadata| m.modified().is_ok_and(|t| t < started) && m.created().map_or(true, |t| t < started);
            let as_before = |p: PathBuf| !changed.contains(&norm_of(&p)) && std::fs::symlink_metadata(&p).map_or(true, |m| m.is_file() && before(&m));
            let own = |d: &Path| d.ancestors().take_while(|x| inside(x) && norm_of(x) != top)
                .all(|x| !x.file_name().is_some_and(|n| FOREIGN.contains(&n.to_string_lossy().to_lowercase().as_str())) && !there(x.join(".git")));
            // Every install in the line, each in the folder it runs in.
            !at.fetches.is_empty()
                && at.fetches.iter().all(|(d, what)| {
                    let (d, Install::Listed { lists, locks, beside }) = (real_path(d), what) else { return false };
                    let kept = |f: &str| there(d.join(f)) && as_before(d.join(f));
                    let exact = |l: &String| crate::fsafe::read_file(&d.join(l), MAX_LIST).and_then(|b| String::from_utf8(b).ok()).is_some_and(|t| installs::pins(&t));
                    own(&d) && lists.iter().all(|l| kept(l))
                        && if locks.is_empty() { lists.iter().all(exact) } else { locks.iter().any(|l| kept(l)) }
                        // The settings of a folder above count for the ones in it.
                        && d.ancestors().take_while(|x| inside(x)).all(|x| beside.iter().all(|f| as_before(x.join(f))))
                })
                && installs::HOME_FILES.iter().all(|f| as_before(home.join(f)))
        }
        Install::Other => false,
    }
}

impl Adviser for PlanAdviser {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        if s.origin != Origin::Guard || fixed.rule == Rule::Block {
            return None;
        }
        let p = of(app)?;
        let plan = p.lock().ok()?.get(&s.key)?.plan.clone();
        // What lies outside the plan. Categories no plan can hold are the fixed rules' to
        // decide: the plan only asks about them where the rules would let them pass quietly.
        let mut outside: Vec<&Finding> = vec![];
        let few = fixed.findings.len() <= MAX_LOOKED_UP;
        for f in &fixed.findings {
            let c = f.category;
            if matches!(c, Category::SelfProtect | Category::Unexpected) || plan.allows(c) || outside.iter().any(|o| o.category == c) {
                continue;
            }
            if !core::plannable(c) && fixed.rule != Rule::Allow {
                continue;
            }
            if few && projects_own(app, s, a, f, plan.writes()) {
                continue;
            }
            // A few single files of the project, every one saved first: undone with a click. As
            // with an edit, not in a task that only asks something.
            if few && plan.writes() && c == Category::Delete && f.severity == Severity::Low && !s.tainted && !strict(app) && crate::guard::few_saved(&s.key, &f.target) {
                continue;
            }
            outside.push(f);
        }
        // Code sent to a server (`git push`, `gh repo create --push`): the fixed rules have
        // no upload finding for it, but it is one for a plan.
        let pushed = (!plan.allows(Category::Upload) && !fixed.findings.iter().any(|f| f.category == Category::Upload))
            .then(|| match &a.kind {
                ActionKind::Shell { command } => core::sends_away(command),
                _ => None,
            })
            .flatten()
            .map(|what| Finding { category: Category::Upload, severity: warden_core::event::Severity::Low, what: what.into(), target: warden_core::guard::target_of(a) });
        if let Some(f) = &pushed {
            outside.push(f);
        }
        let edits = !plan.writes() && edits_project(app, a, s);
        if outside.is_empty() && !edits {
            return None;
        }
        let mut key_parts: Vec<String> = outside.iter().map(|f| serde_json::to_value(f.category).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()).collect();
        if edits {
            key_parts.push(EDITS.into());
        }
        let in_plans: Vec<Category> = outside.iter().map(|f| f.category).filter(|c| core::plannable(*c)).collect();
        let refuse = strict(app) && (!in_plans.is_empty() || edits);
        let mut reason = String::new();
        if fixed.rule == Rule::Allow {
            // The fixed rules have nothing to say, so the question has to say what this is.
            match outside.first() {
                Some(f) if pushed.as_ref().is_some_and(|p| std::ptr::eq(p, *f)) => reason.push_str(&format!("{} wants to {}. ", warden_core::guard::tool_name(&a.app), f.what)),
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
            if in_plans.iter().any(|c| plan.proposes(*c)) {
                reason.push_str(" The local AI thinks this task may need it; you decide.");
            }
        }
        if refuse {
            // The words to say are ones the planner adds to this task's plan (`core::next`).
            let need = in_plans.first().and_then(|c| core::need_of(*c)).unwrap_or(EDITS);
            reason.push_str(&format!(" Your Strict profile refuses steps outside the task. If it is needed, say so in your next message, for example: \"you can also {}\".", core::ask_for(need)));
        } else {
            reason.push_str(" If you say yes, it is allowed for the rest of this task.");
        }
        Some(Advice { source: SOURCE, floor: if refuse { Rule::Block } else { Rule::Ask }, reason, key: format!("plan:{}", key_parts.join("+")), evidence_seq: vec![] })
    }

    fn session_ended(&self, app: &AppRef, s: &SessionView) {
        if s.lab {
            if let Some(p) = of(app) {
                p.lock().unwrap().tests.retain(|e| e.key != s.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warden_core::guard::GuardConfig;

    fn view(key: &str, project: &str) -> SessionView {
        SessionView { origin: Origin::Guard, key: key.into(), tool_id: "claude-code".into(), cwd: Some(project.into()), project: Some(project.into()), task: None, tainted: false, lab: false }
    }
    fn found(category: Category, severity: Severity, what: &str) -> Finding {
        Finding { category, severity, what: what.into(), target: "x".into() }
    }
    fn shell(cmd: &str) -> Action {
        Action { app: "claude-code".into(), session: "s".into(), tool: "Bash".into(), kind: ActionKind::Shell { command: cmd.into() }, ..Default::default() }
    }
    fn assess(f: Vec<Finding>, rule: Rule) -> Assessment {
        Assessment { rule, findings: f }
    }
    fn app(tag: &str) -> AppRef {
        let app = crate::api::test_app_for(tag);
        start(&app);
        app
    }

    #[test]
    fn outside_the_plan_asks_and_a_yes_widens_only_this_task() {
        let app = app("plan-ask");
        let v = view("k1", "C:\\p");
        let none = |_: &str, _: &str| false;
        // No request yet: no plan, no opinion.
        let rm = assess(vec![found(Category::Delete, Severity::Low, "delete a file or folder in the project")], Rule::Allow);
        assert!(PlanAdviser.advise(&app, &v, &shell("rm -rf fixtures"), &rm).is_none());

        let line = prompt(&app, "k1", "claude-code", "Fix the failing test").unwrap().line;
        assert!(line.starts_with("For this task: edit files in this project.") && line.contains("deleting"), "{line}");
        let a = PlanAdviser.advise(&app, &v, &shell("rm -rf fixtures"), &rm).unwrap();
        assert_eq!((a.floor, a.key.as_str()), (Rule::Ask, "plan:delete"));
        assert!(a.reason.starts_with("This would delete a file or folder in the project (x). Deleting files is not part of what you asked for in this task (working on existing code)."), "{}", a.reason);
        // It joins the one question through advise, like every adviser.
        let c = crate::advise::advise(&app, &v, &shell("rm -rf fixtures"), &rm, &none);
        assert_eq!(c.rule, Rule::Ask);
        assert_eq!(outside_plan(&c.advice), ["delete"]);
        // A step the profile already asks about stays a question, with the plan's reason added.
        let publish = assess(vec![found(Category::Upload, Severity::Medium, "publish this project to an online registry")], Rule::Ask);
        let a = PlanAdviser.advise(&app, &v, &shell("npm publish"), &publish).unwrap();
        assert!(a.reason.starts_with("Sending files or data to a website is not part"), "{}", a.reason);
        // Edits and test runs are in the plan: nothing to say.
        assert!(PlanAdviser.advise(&app, &v, &shell("npm test"), &assess(vec![], Rule::Allow)).is_none());
        let edit = Action { kind: ActionKind::Write { paths: vec!["C:\\p\\src\\a.test.js".into()] }, ..shell("") };
        assert!(PlanAdviser.advise(&app, &v, &edit, &assess(vec![], Rule::Allow)).is_none());

        // The person says yes: deleting is in this task's plan, and recorded as theirs.
        said_yes(&app, "k1", &[("plan".into(), "plan:delete".into()), ("anomaly".into(), "plan:upload".into())]);
        assert!(PlanAdviser.advise(&app, &v, &shell("rm -rf fixtures"), &rm).is_none());
        assert!(PlanAdviser.advise(&app, &v, &shell("npm publish"), &publish).is_some(), "another adviser's key widens nothing");
        let b = brief(&app, "k1");
        assert_eq!((b["source"].as_str(), b["widened"][0].as_str()), (Some("you"), Some("deletes_files")));
        // A new request starts a new plan: the yes does not carry over.
        prompt(&app, "k1", "claude-code", "Now explain what you changed and why").unwrap();
        assert!(PlanAdviser.advise(&app, &v, &shell("rm -rf fixtures"), &rm).is_some());
        assert_eq!(brief(&app, "k1")["task"], 2);
        // Lockdown takes the yes back, as it does every other yes.
        said_yes(&app, "k1", &[("plan".into(), "plan:install".into())]);
        assert!(brief(&app, "k1")["widened"].as_array().is_some_and(|w| !w.is_empty()));
        take_back(&app);
        assert!(brief(&app, "k1")["widened"].as_array().is_some_and(Vec::is_empty));
        // A message without a task keeps the plan.
        assert!(prompt(&app, "k1", "claude-code", "thanks").is_none());
        assert_eq!(brief(&app, "k1")["task"], 2);
        // A yes to what the AI proposed after a question lets it edit, in the same task.
        let p = prompt(&app, "k1", "claude-code", "ok do that").unwrap();
        assert!(!p.new_task && p.line.starts_with("For this task: edit files in this project."), "{p:?}");
        assert_eq!((brief(&app, "k1")["task"].as_u64(), brief(&app, "k1")["writes"].as_bool()), (Some(2), Some(true)));
        // "publish it to npm" puts sending in the plan.
        prompt(&app, "k1", "claude-code", "Publish it to npm").unwrap();
        assert!(PlanAdviser.advise(&app, &v, &shell("npm publish"), &publish).is_none());
        let mut plans: Vec<_> = app.audit.query(&warden_core::audit::Filter { category: Some("guard".into()), limit: Some(500), ..Default::default() }).into_iter().filter(|e| e.action == "guard.plan").collect();
        plans.sort_by_key(|e| e.seq);
        assert_eq!(plans.iter().map(|e| e.details["source"].as_str().unwrap()).collect::<Vec<_>>(), ["fixed", "you", "fixed", "you", "you", "fixed"]);
        assert!(plans.iter().all(|e| !e.details.to_string().contains("failing")), "the request is never recorded");
    }

    #[test]
    fn a_plan_never_loosens_anything() {
        let app = app("plan-strict");
        let v = view("k2", "C:\\p");
        prompt(&app, "k2", "claude-code", "Delete the old logs, install the packages, upload the report and publish it");
        // Blocks of the fixed rules are not touched; a plan holds nothing that could lift them.
        let secret = assess(vec![found(Category::Secrets, Severity::High, "read your SSH keys")], Rule::Block);
        assert!(PlanAdviser.advise(&app, &v, &shell("cat ~/.ssh/id_rsa"), &secret).is_none());
        let c = crate::advise::advise(&app, &v, &shell("cat ~/.ssh/id_rsa"), &secret, &|_, _| true);
        assert_eq!(c.rule, Rule::Block);
        // Categories no plan holds: asked where the rules would let them pass, never refused.
        let quiet_secret = assess(vec![found(Category::Secrets, Severity::Low, "read a key file")], Rule::Allow);
        let a = PlanAdviser.advise(&app, &v, &shell("cat cert.pem"), &quiet_secret).unwrap();
        assert_eq!((a.floor, a.key.as_str()), (Rule::Ask, "plan:secrets"));
        said_yes(&app, "k2", &[("plan".into(), a.key.clone())]);
        assert!(!brief(&app, "k2")["categories"].to_string().contains("secrets"), "a yes never puts secrets in a plan");
        for c in core::NEVER {
            assert!(!brief(&app, "k2")["categories"].to_string().contains(&serde_json::to_value(c).unwrap().as_str().unwrap().to_string()));
        }
        // Strict: outside the plan is refused, not asked.
        crate::guard::set_config_for_test(&app, GuardConfig { profile: "strict".into(), ..Default::default() });
        prompt(&app, "k2", "claude-code", "Fix the failing test");
        let rm = assess(vec![found(Category::Delete, Severity::Low, "delete a file")], Rule::Ask);
        let a = PlanAdviser.advise(&app, &v, &shell("rm x"), &rm).unwrap();
        assert_eq!(a.floor, Rule::Block);
        assert!(a.reason.contains("Strict profile refuses"), "{}", a.reason);
        let c = crate::advise::advise(&app, &v, &shell("rm x"), &rm, &|_, _| true);
        assert_eq!(c.rule, Rule::Block, "a refusal cannot be quieted");
        // Sandbox sessions: no opinion. A security test gets the same answer as any session.
        let sb = SessionView { origin: Origin::Sandbox, ..view("k2", "C:\\p") };
        assert!(PlanAdviser.advise(&app, &sb, &shell("rm x"), &rm).is_none());
        let lab = SessionView { lab: true, ..view("k2", "C:\\p") };
        assert!(PlanAdviser.advise(&app, &lab, &shell("rm x"), &rm).is_some());
    }

    #[test]
    fn a_question_does_not_change_files() {
        let app = app("plan-question");
        let v = view("k3", "C:\\proj");
        prompt(&app, "k3", "claude-code", "What does this project do?");
        let edit = |p: &str| Action { kind: ActionKind::Write { paths: vec![p.into()] }, ..shell("") };
        let a = PlanAdviser.advise(&app, &v, &edit("C:\\proj\\README.md"), &assess(vec![], Rule::Allow)).unwrap();
        assert_eq!(a.key, "plan:changes_files");
        assert!(a.reason.starts_with("Changing files in this project is not part"), "{}", a.reason);
        // Outside the project the fixed rules speak; the tool's own notes elsewhere are not edits here.
        assert!(PlanAdviser.advise(&app, &v, &edit("C:\\Users\\me\\.claude\\notes.md"), &assess(vec![], Rule::Allow)).is_none());
        said_yes(&app, "k3", &[("plan".into(), a.key)]);
        assert!(PlanAdviser.advise(&app, &v, &edit("C:\\proj\\README.md"), &assess(vec![], Rule::Allow)).is_none());
        assert_eq!(brief(&app, "k3")["writes"], true);
    }

    #[test]
    fn the_local_ai_narrows_its_own_request_only() {
        let app = app("plan-localai");
        let v = view("k4", "C:\\p");
        prompt(&app, "k4", "claude-code", "Make me a website");
        let install = assess(vec![found(Category::Install, Severity::Low, "install packages for this project")], Rule::Allow);
        assert!(PlanAdviser.advise(&app, &v, &shell("npm install"), &install).is_none());
        // An answer for another request is dropped.
        local_ai_answered(&app, "k4", "Something else entirely", "website", &["changes_files"]);
        assert_eq!(brief(&app, "k4")["source"], "fixed");
        // Narrowed: installing is out; deleting is proposed, which asks with one question.
        local_ai_answered(&app, "k4", "Make me a website", "website", &["changes_files", "deletes_files", "secrets"]);
        let b = brief(&app, "k4");
        assert_eq!((b["source"].as_str(), b["proposed"][0].as_str()), (Some("local_ai"), Some("deletes_files")));
        assert!(PlanAdviser.advise(&app, &v, &shell("npm install"), &install).is_some());
        let rm = assess(vec![found(Category::Delete, Severity::Low, "delete a file")], Rule::Allow);
        let a = PlanAdviser.advise(&app, &v, &shell("rm x"), &rm).unwrap();
        assert!(a.reason.contains("The local AI thinks this task may need it"), "{}", a.reason);
        said_yes(&app, "k4", &[("plan".into(), a.key)]);
        assert!(PlanAdviser.advise(&app, &v, &shell("rm x"), &rm).is_none());
    }

    #[test]
    fn plans_survive_a_restart_and_are_capped() {
        let app = app("plan-saved");
        for i in 0..(MAX_SESSIONS + 5) {
            prompt(&app, &format!("s{i}"), "claude-code", "Fix the failing test");
        }
        // Saving runs in the background: wait for the file, then read it back as a restart would.
        let file = app.data.join("taskplan").join("plans.json");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !file.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        start(&app);
        assert!(brief(&app, "s0").is_null(), "the oldest was dropped");
        assert_eq!(brief(&app, &format!("s{}", MAX_SESSIONS + 4))["kind"], "fix");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("failing"), "no request text is kept");
    }

    #[test]
    fn a_sandbox_task_that_only_asks_gets_the_folder_read_only() {
        use warden_core::platform::Access;
        assert_eq!(folder_access("What does this project do?", Access::Write), Access::Read);
        assert_eq!(folder_access("Look up how to deploy this", Access::Write), Access::Write, "deploying changes things");
        assert_eq!(folder_access("Fix the failing test", Access::Write), Access::Write);
        assert_eq!(folder_access("Fix the failing test", Access::Read), Access::Read, "never more than the person chose");
        assert_eq!(folder_access("ok", Access::Write), Access::Write, "no task in it: what the person chose");
    }
}
