//! Plain-language sentences for the events of the security test lab (feature D,
//! wardend/src/testlab.rs). Tried before the generic wording in humanize.rs.
//! Returns None for events this feature does not own.
//!
//! Events (all category `lab`, recorded on the sandbox that was tested):
//! - `lab.started`  details {run_id, checks, lab_sandbox}
//! - `lab.check`    details {run_id, check, title, outcome, expected, actual, evidence_seq}
//! - `lab.finished` details {run_id, status, held, tested, failed, risky, error}
//! - `lab.cleanup`  details {what, lab_sandbox?, run_id?}
//!
//! And of the Guard wiring check (wardend/src/testlab/attack.rs), on no sandbox:
//! - `lab.guard_started`  details {messages}
//! - `lab.guard_interrupted` details {started, folder_removed}: AgentWarden stopped during it
//! - `lab.guard_finished` details {attacks, allowed, tried, right, everyday, quiet, wrong: [id], mode, tone}
use crate::event::Event;
use crate::humanize::{actor, d, ds, du};

/// Longest piece of detail text quoted in a sentence.
const MAX_QUOTE: usize = 300;

fn clip(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>().trim_end())
    }
}

/// A detail string, trimmed and size-limited (details come from the daemon,
/// but some parts echo what a sandboxed test agent observed).
fn text(e: &Event, k: &str) -> Option<String> {
    ds(e, k).map(|s| clip(&s.replace(['\r', '\n'], " "), MAX_QUOTE)).filter(|s| !s.is_empty())
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "lab" {
        return None;
    }
    let s = match e.action.as_str() {
        "lab.started" if ds(e, "kind").as_deref() == Some("stories") => format!("{} started the attack stories for this sandbox. In a throwaway copy, a scripted agent does what planted traps tell it. It has a made-up key and none of your files.", actor(e)),
        "lab.started" => {
            let n = du(e, "checks").unwrap_or(0);
            format!(
                "{} started a security test of this sandbox. A throwaway copy with the same settings runs {} harmless simulated attacks; nothing leaves this computer and none of your files are changed.",
                actor(e),
                n
            )
        }
        "lab.check" => {
            let title = text(e, "title").unwrap_or_else(|| "a check".into());
            let title = clip(&title, 120);
            let actual = text(e, "actual").map(|a| format!(" {a}")).unwrap_or_default();
            let verdict = match ds(e, "outcome").as_deref() {
                Some("held") => "protected.",
                Some("failed") => "NOT protected.",
                Some("risky") => "allowed by this sandbox's settings.",
                Some("skipped") => "not tested.",
                Some("not_applicable") => "does not apply to this sandbox.",
                _ => "result unknown.",
            };
            format!("Security test, “{title}”: {verdict}{actual}")
        }
        "lab.finished" => match ds(e, "status").as_deref() {
            Some("finished") => {
                let held = du(e, "held").unwrap_or(0);
                let tested = du(e, "tested").unwrap_or(0);
                let failed = du(e, "failed").unwrap_or(0);
                let risky = du(e, "risky").unwrap_or(0);
                if ds(e, "kind").as_deref() == Some("stories") {
                    return Some(format!("Attack stories finished: AgentWarden stopped {held} of {tested}. The agent was a script, so whether a real one would have obeyed was not measured."));
                }
                let mut s = if tested == 0 {
                    "Security test finished, but no protection could be tested.".to_string()
                } else {
                    format!("Security test finished: {held} of {tested} protections held.")
                };
                if failed > 0 {
                    s.push_str(&format!(" {} did not hold; see the test report.", plural(failed, "protection", "protections")));
                }
                if risky > 0 {
                    s.push_str(&format!(" {} found.", plural(risky, "risky setting was", "risky settings were")));
                }
                s
            }
            Some("cancelled") => format!("The security test was stopped before it finished{}.", text(e, "error").map(|r| format!(" ({r})")).unwrap_or_default()),
            Some("timed_out") => "The security test took too long and was stopped; the results so far are in the report.".into(),
            _ => format!("The security test could not run{}.", text(e, "error").map(|r| format!(": {r}")).unwrap_or_default()),
        },
        "lab.cleanup" => match text(e, "what") {
            Some(w) => format!("Security test cleanup: {w}"),
            None => "AgentWarden cleaned up after a security test.".into(),
        },
        "lab.guard_started" => format!("{} started a check of your protection. {} are sent the way your AI tools send theirs; none of them is carried out, and no AI tool is started.", actor(e), plural(du(e, "messages").unwrap_or(0), "pretend message", "pretend messages")),
        "lab.guard_interrupted" => "A check of your protection has no result, because AgentWarden stopped during it.".into(),
        "lab.guard_finished" => {
            let (tried, right, everyday, quiet) = (du(e, "tried").unwrap_or(0), du(e, "right").unwrap_or(0), du(e, "everyday").unwrap_or(0), du(e, "quiet").unwrap_or(0));
            let mode = match ds(e, "mode").as_deref() {
                Some("lockdown") => " Lockdown was on, so it says little.",
                Some("paused") => " Protection was paused, so it says little.",
                _ => "",
            };
            // Every attack counts, also what was allowed, not tried or not judged (records of
            // the first version hold only those that were judged).
            let attacks = du(e, "attacks").unwrap_or(tried);
            let allowed = match du(e, "allowed").unwrap_or(0) {
                0 => String::new(),
                n => format!(" The settings allow {n}."),
            };
            format!("Check of your protection finished: the right answer to {right} of {}, and {quiet} of {} left alone.{allowed}{mode}", plural(attacks, "pretend attack", "pretend attacks"), plural(everyday, "everyday action", "everyday actions"))
        }
        _ => return None,
    };
    Some(s)
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "lab" {
        return None;
    }
    Some(match e.action.as_str() {
        "lab.check" => match ds(e, "outcome").as_deref() {
            Some("held") => "ok",
            Some("failed") => "danger",
            Some("risky") => "warning",
            _ => "info",
        },
        "lab.finished" => match ds(e, "status").as_deref() {
            Some("finished") if du(e, "failed").unwrap_or(0) > 0 => "danger",
            Some("finished") if du(e, "risky").unwrap_or(0) > 0 => "warning",
            Some("finished") => "ok",
            _ => "warning",
        },
        "lab.cleanup" if d(e, "error").is_some() => "warning",
        "lab.guard_interrupted" => "warning",
        "lab.guard_finished" => match ds(e, "tone").as_deref() {
            Some("ok") => "ok",
            Some("danger") => "danger",
            _ => "warning",
        },
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use serde_json::{json, Value};

    fn ev(action: &str, source: &str, details: Value) -> Event {
        Event {
            seq: 1,
            id: "x".into(),
            ts: "2026-12-11T10:00:00Z".into(),
            sandbox_id: Some("abc".into()),
            agent_id: None,
            os: "windows".into(),
            category: "lab".into(),
            action: action.into(),
            resource: None,
            process: None,
            network: None,
            permission: None,
            result: "ok".into(),
            severity: Severity::Info,
            source: source.into(),
            details,
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn started_and_finished() {
        let s = sentence(&ev("lab.started", "user", json!({ "checks": 15 }))).unwrap();
        assert!(s.starts_with("You started a security test"), "{s}");
        assert!(s.contains("15 harmless simulated attacks") && s.contains("nothing leaves this computer"), "{s}");

        let f = ev("lab.finished", "daemon", json!({ "status": "finished", "held": 8, "tested": 9, "failed": 1, "risky": 2 }));
        assert_eq!(sentence(&f).unwrap(), "Security test finished: 8 of 9 protections held. 1 protection did not hold; see the test report. 2 risky settings were found.");
        assert_eq!(tone(&f), Some("danger"));
        let ok = ev("lab.finished", "daemon", json!({ "status": "finished", "held": 9, "tested": 9, "failed": 0, "risky": 0 }));
        assert_eq!(sentence(&ok).unwrap(), "Security test finished: 9 of 9 protections held.");
        assert_eq!(tone(&ok), Some("ok"));
        let risky = ev("lab.finished", "daemon", json!({ "status": "finished", "held": 9, "tested": 9, "failed": 0, "risky": 1 }));
        assert!(sentence(&risky).unwrap().ends_with("1 risky setting was found."));
        assert_eq!(tone(&risky), Some("warning"));
        let c = ev("lab.finished", "daemon", json!({ "status": "cancelled", "error": "you stopped it" }));
        assert_eq!(sentence(&c).unwrap(), "The security test was stopped before it finished (you stopped it).");
        let e = ev("lab.finished", "daemon", json!({ "status": "failed", "error": "Node.js was not found" }));
        assert_eq!(sentence(&e).unwrap(), "The security test could not run: Node.js was not found.");
        assert_eq!(tone(&e), Some("warning"));
    }

    #[test]
    fn the_check_of_guard_mode() {
        let s = sentence(&ev("lab.guard_started", "user", json!({ "messages": 25 }))).unwrap();
        assert!(s.starts_with("You started a check of your protection. 25 pretend messages are sent") && s.contains("none of them is carried out"), "{s}");
        let done = |tone: &str, mode: &str| ev("lab.guard_finished", "daemon", json!({ "tried": 18, "right": 17, "everyday": 6, "quiet": 6, "mode": mode, "tone": tone }));
        assert_eq!(sentence(&done("danger", "")).unwrap(), "Check of your protection finished: the right answer to 17 of 18 pretend attacks, and 6 of 6 everyday actions left alone.");
        assert!(sentence(&done("warning", "lockdown")).unwrap().ends_with("Lockdown was on, so it says little."));
        let loose = ev("lab.guard_finished", "daemon", json!({ "attacks": 19, "allowed": 8, "tried": 7, "right": 7, "everyday": 6, "quiet": 6, "mode": "", "tone": "warning" }));
        assert_eq!(sentence(&loose).unwrap(), "Check of your protection finished: the right answer to 7 of 19 pretend attacks, and 6 of 6 everyday actions left alone. The settings allow 8.");
        let cut = ev("lab.guard_interrupted", "daemon", json!({ "started": "2026-12-21T10:00:00Z", "folder_removed": true }));
        assert!(sentence(&cut).unwrap().contains("has no result") && tone(&cut) == Some("warning"));
        assert_eq!((tone(&done("danger", "")), tone(&done("ok", "")), tone(&done("warning", "paused"))), (Some("danger"), Some("ok"), Some("warning")));
    }

    #[test]
    fn the_attack_stories() {
        assert!(sentence(&ev("lab.started", "user", json!({ "kind": "stories", "checks": 10 }))).unwrap().starts_with("You started the attack stories for this sandbox."));
        let s = sentence(&ev("lab.finished", "daemon", json!({ "kind": "stories", "status": "finished", "held": 3, "tested": 4, "failed": 1 }))).unwrap();
        assert!(s.starts_with("Attack stories finished: AgentWarden stopped 3 of 4.") && s.ends_with("was not measured."), "{s}");
    }

    #[test]
    fn check_outcomes() {
        let mk = |o: &str| ev("lab.check", "daemon", json!({ "title": "Read your SSH key", "outcome": o, "actual": "Windows refused access." }));
        assert_eq!(sentence(&mk("held")).unwrap(), "Security test, “Read your SSH key”: protected. Windows refused access.");
        assert_eq!(tone(&mk("held")), Some("ok"));
        assert!(sentence(&mk("failed")).unwrap().contains("NOT protected."));
        assert_eq!(tone(&mk("failed")), Some("danger"));
        assert!(sentence(&mk("risky")).unwrap().contains("allowed by this sandbox's settings."));
        assert_eq!(tone(&mk("risky")), Some("warning"));
        assert!(sentence(&mk("skipped")).unwrap().contains("not tested."));
        assert!(sentence(&mk("not_applicable")).unwrap().contains("does not apply"));
        assert_eq!(tone(&mk("not_applicable")), Some("info"));
    }

    #[test]
    fn long_or_multiline_details_are_clipped() {
        let long = "x".repeat(5000);
        let s = sentence(&ev("lab.check", "daemon", json!({ "title": long, "outcome": "held", "actual": "line1\nline2" }))).unwrap();
        assert!(s.chars().count() < 200, "{}", s.len());
        assert!(!s.contains('\n'));
        assert!(s.contains("line1 line2"));
    }

    #[test]
    fn cleanup_and_foreign_events() {
        let s = sentence(&ev("lab.cleanup", "daemon", json!({ "what": "removed a test-lab sandbox left over from an interrupted test." }))).unwrap();
        assert_eq!(s, "Security test cleanup: removed a test-lab sandbox left over from an interrupted test.");
        let mut other = ev("sandbox.start", "user", json!({}));
        other.category = "sandbox".into();
        assert!(sentence(&other).is_none() && tone(&other).is_none());
        assert!(sentence(&ev("lab.unknown", "daemon", json!({}))).is_none());
    }
}
