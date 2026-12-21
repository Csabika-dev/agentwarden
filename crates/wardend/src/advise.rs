//! Extra opinions on an action, from the parts that know more than the fixed rules: what is
//! normal for this tool in this project, what was seen here before, where a site leads,
//! whether the project's own agent settings are trusted, whether lockdown is on.
//!
//! One rule keeps this safe: **an opinion can only make the answer stricter.** The fixed
//! rules decide first. Every registered adviser is then asked, the strictest answer wins,
//! and the person gets ONE question that lists all the reasons, never one per adviser.
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use warden_core::guard::{Action, Assessment, Rule};
use warden_core::inject::Scan;

use crate::state::AppRef;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// An AI tool outside the sandbox, checked through its hooks.
    Guard,
    /// An agent inside a sandbox.
    Sandbox,
}

/// What an adviser may know about the session an action belongs to. Everything in it that
/// came from the tool (folder, task) is untrusted.
#[derive(Debug, Clone)]
pub struct SessionView {
    pub origin: Origin,
    /// AgentWarden's own id for the session (Guard mode) or the sandbox id.
    pub key: String,
    /// Integration id ("claude-code") or the sandbox's agent kind.
    pub tool_id: String,
    pub cwd: Option<PathBuf>,
    /// The project folder the session works in, already checked with `fsafe::plain_dir`.
    pub project: Option<PathBuf>,
    /// The person's request to the tool, if the tool passed it on. Secrets removed.
    pub task: Option<String>,
    /// The session read something that looked like a prompt injection.
    pub tainted: bool,
    /// A security test, not the person's own work.
    pub lab: bool,
}

/// One adviser's opinion.
#[derive(Debug, Clone, PartialEq)]
pub struct Advice {
    /// The adviser's name ("anomaly", "memory").
    pub source: &'static str,
    /// Ask or Block. Allow means "no opinion" and is dropped.
    pub floor: Rule,
    /// One plain sentence for the person: "Claude Code has never read files outside this project before."
    pub reason: String,
    /// What a "yes" from the person covers, for this adviser and this session only
    /// ("read:personal"). A yes never quiets another adviser, the fixed rules or a tainted session.
    pub key: String,
    /// Audit records that back the reason.
    pub evidence_seq: Vec<u64>,
}

pub trait Adviser: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    /// Before an action. Runs on the hook's path while the AI tool waits: memory only, no
    /// disk, no network, no model, well under a millisecond.
    fn advise(&self, _app: &AppRef, _s: &SessionView, _a: &Action, _fixed: &Assessment) -> Option<Advice> {
        None
    }

    /// The first message of a session. May start background work; must not wait for it.
    fn session_started(&self, _app: &AppRef, _s: &SessionView) {}

    /// After an action, with what the tool got back (as far as the tool reports it) and the
    /// prompt-injection scan of it. Must not block.
    fn observed(&self, _app: &AppRef, _s: &SessionView, _a: &Action, _output: &str, _scan: Option<&Scan>) {}

    fn session_ended(&self, _app: &AppRef, _s: &SessionView) {}
}

static ADVISERS: RwLock<Vec<Arc<dyn Adviser>>> = RwLock::new(Vec::new());

/// Adds an adviser (a second one with the same name replaces the first).
pub fn register(a: Arc<dyn Adviser>) {
    let mut g = ADVISERS.write().unwrap();
    g.retain(|x| x.name() != a.name());
    g.push(a);
}

fn all() -> Vec<Arc<dyn Adviser>> {
    ADVISERS.read().unwrap().clone()
}

/// The fixed rules' answer with every adviser's opinion applied.
#[derive(Debug, Clone, Default)]
pub struct Combined {
    /// Never looser than the fixed rules' answer.
    pub rule: Rule,
    /// The opinions that asked for something stricter than "allow", the strictest first.
    pub advice: Vec<Advice>,
}

/// Asks every adviser about one action. `quiet` says which `(source, key)` pairs the person
/// already said yes to in this session; those are skipped unless they would block.
pub fn advise(app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment, quiet: &dyn Fn(&str, &str) -> bool) -> Combined {
    let mut advice: Vec<Advice> = all()
        .iter()
        .filter_map(|adv| {
            // A broken adviser must not take the hook down with it, and must not loosen anything.
            caught(app, adv, || adv.advise(app, s, a, fixed)).flatten().map(|mut x| {
                x.source = adv.name();
                x
            })
        })
        .filter(|x| x.floor == Rule::Block || (x.floor == Rule::Ask && !quiet(x.source, &x.key)))
        .collect();
    advice.sort_by(|x, y| y.floor.cmp(&x.floor));
    let rule = advice.iter().map(|x| x.floor).max().unwrap_or(Rule::Allow).max(fixed.rule);
    Combined { rule, advice }
}

/// Runs one adviser. One that fails says nothing from then on, and that is not silent:
/// it is recorded and shown on Guard mode's light.
fn caught<T>(app: &AppRef, adv: &Arc<dyn Adviser>, f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|_| crate::guard::failed(app, adv.name())).ok()
}

pub fn session_started(app: &AppRef, s: &SessionView) {
    for adv in all() {
        caught(app, &adv, || adv.session_started(app, s));
    }
}

pub fn observed(app: &AppRef, s: &SessionView, a: &Action, output: &str, scan: Option<&Scan>) {
    for adv in all() {
        caught(app, &adv, || adv.observed(app, s, a, output, scan));
    }
}

pub fn session_ended(app: &AppRef, s: &SessionView) {
    for adv in all() {
        caught(app, &adv, || adv.session_ended(app, s));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(&'static str, Rule, &'static str);
    impl Adviser for Fixed {
        fn name(&self) -> &'static str {
            self.0
        }
        fn advise(&self, _: &AppRef, _: &SessionView, _: &Action, _: &Assessment) -> Option<Advice> {
            Some(Advice { source: "spoofed", floor: self.1, reason: format!("{} says so", self.0), key: self.2.into(), evidence_seq: vec![] })
        }
    }
    struct Panics;
    impl Adviser for Panics {
        fn name(&self) -> &'static str {
            "t-panics"
        }
        fn advise(&self, _: &AppRef, _: &SessionView, _: &Action, _: &Assessment) -> Option<Advice> {
            panic!("broken adviser (part of the test)")
        }
    }

    fn view() -> SessionView {
        SessionView { origin: Origin::Guard, key: "s1".into(), tool_id: "claude-code".into(), cwd: None, project: None, task: None, tainted: false, lab: false }
    }

    #[test]
    fn opinions_only_make_the_answer_stricter() {
        let app = crate::api::test_app_for("advise");
        register(Arc::new(Fixed("t-allow", Rule::Allow, "k")));
        register(Arc::new(Fixed("t-ask", Rule::Ask, "read:personal")));
        register(Arc::new(Panics));
        let mine = |c: &Combined| c.advice.iter().filter(|x| x.source.starts_with("t-")).cloned().collect::<Vec<_>>();
        let never = |_: &str, _: &str| false;

        // An allowed action becomes a question; "allow" opinions and a broken adviser change nothing.
        let c = advise(&app, &view(), &Action::default(), &Assessment::default(), &never);
        assert!(c.rule >= Rule::Ask);
        assert_eq!(mine(&c).len(), 1);
        assert_eq!(mine(&c)[0].source, "t-ask", "the source is the registered name, not what the adviser wrote");

        // A block from the fixed rules stays a block whatever the advisers say.
        let blocked = Assessment { rule: Rule::Block, findings: vec![] };
        assert_eq!(advise(&app, &view(), &Action::default(), &blocked, &never).rule, Rule::Block);

        // A yes from the person quiets that adviser's key, and only that.
        let yes = |src: &str, key: &str| src == "t-ask" && key == "read:personal";
        let c = advise(&app, &view(), &Action::default(), &Assessment::default(), &yes);
        assert!(mine(&c).is_empty());
        let other = |src: &str, key: &str| src == "t-other" && key == "read:personal";
        assert_eq!(mine(&advise(&app, &view(), &Action::default(), &Assessment::default(), &other)).len(), 1);

        // A blocking opinion cannot be quieted, and comes first.
        register(Arc::new(Fixed("t-block", Rule::Block, "k")));
        let all_quiet = |_: &str, _: &str| true;
        let c = advise(&app, &view(), &Action::default(), &Assessment::default(), &all_quiet);
        assert_eq!(c.rule, Rule::Block);
        assert_eq!(mine(&c)[0].source, "t-block");

        // Registering the same name again replaces the adviser.
        register(Arc::new(Fixed("t-block", Rule::Allow, "k")));
        assert!(mine(&advise(&app, &view(), &Action::default(), &Assessment::default(), &all_quiet)).is_empty());
        ADVISERS.write().unwrap().retain(|x| !x.name().starts_with("t-"));
    }
}
