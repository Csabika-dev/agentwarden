//! What the tray shows: the icon and tooltip for the daemon's state, the menu, and the
//! notifications. Plain functions, so all of it is tested without a desktop.
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::icon::Look;

/// How the daemon is doing, as far as the tray knows.
#[derive(Debug, Clone, PartialEq)]
pub enum Conn {
    /// It answers; the guard state if it could be read.
    Up(Option<Value>),
    Starting,
    Stopping,
    /// Not running (or not answering); the sentence says why.
    Down(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct View {
    pub look: Look,
    /// Tooltip: at most 127 characters (the tray's limit).
    pub tip: String,
    pub up: bool,
    /// Protection is paused; the local time it ends, if known ("14:30").
    pub paused: Option<String>,
    /// Lockdown is on or off; None while it is not known (an older daemon, or not running).
    pub lockdown: Option<bool>,
}

/// Text from the daemon on one line, without control characters, at most `max` UTF-16 units.
pub fn clean(s: &str, max: usize) -> String {
    let one_line: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut out = String::new();
    for word in one_line.split_whitespace() {
        let next = if out.is_empty() { word.to_string() } else { format!("{out} {word}") };
        if next.encode_utf16().count() > max {
            if out.is_empty() {
                out = next.chars().take(max.saturating_sub(1)).collect();
            }
            out.push('…');
            while out.encode_utf16().count() > max {
                out.pop();
                out.pop();
                out.push('…');
            }
            return out;
        }
        out = next;
    }
    out
}

fn local_time(rfc3339: &str) -> Option<String> {
    let t = chrono::DateTime::parse_from_rfc3339(rfc3339).ok()?.with_timezone(&chrono::Local);
    let today = chrono::Local::now().date_naive();
    Some(if t.date_naive() == today { t.format("%H:%M").to_string() } else { t.format("%a %H:%M").to_string() })
}

pub fn view(conn: &Conn) -> View {
    let tip = |s: &str| clean(&format!("AgentWarden: {s}"), 127);
    match conn {
        Conn::Starting => View { look: Look::Off, tip: tip("starting…"), up: false, paused: None, lockdown: None },
        Conn::Stopping => View { look: Look::Off, tip: tip("stopping…"), up: false, paused: None, lockdown: None },
        Conn::Down(why) => View { look: Look::Off, tip: tip(why), up: false, paused: None, lockdown: None },
        Conn::Up(None) => View { look: Look::Yellow, tip: tip("running, but this version cannot show the protection status."), up: true, paused: None, lockdown: None },
        Conn::Up(Some(s)) => {
            let lockdown = s["lockdown"].as_bool();
            if lockdown == Some(true) {
                // Only what lockdown does in every version: whether Guard mode refuses too is
                // for the dashboard to say, which knows if this daemon's Guard core does.
                return View { look: Look::Lockdown, tip: tip("lockdown is on. Sandboxes are frozen and no agent can be started. End it from this menu."), up: true, paused: None, lockdown };
            }
            let look = match s["light"].as_str() {
                Some("green") => Look::Green,
                Some("red") => Look::Red,
                _ => Look::Yellow,
            };
            let reason = s["light_reason"].as_str().filter(|r| !r.trim().is_empty()).unwrap_or(match look {
                Look::Green => "protection is on.",
                Look::Red => "something was blocked. Open AgentWarden to see what.",
                _ => "something needs your attention.",
            });
            let paused = s["paused"].is_object().then(|| s["paused"]["until"].as_str().and_then(local_time).unwrap_or_default());
            View { look, tip: tip(reason), up: true, paused, lockdown }
        }
    }
}

/// Menu command ids (also accepted as WM_COMMAND, which the end-to-end test uses).
pub mod cmd {
    pub const OPEN: u16 = 1;
    pub const START: u16 = 2;
    pub const PAUSE_15: u16 = 3;
    pub const PAUSE_60: u16 = 4;
    pub const RESUME: u16 = 5;
    pub const STOP_SANDBOXES: u16 = 6;
    pub const STARTUP: u16 = 7;
    pub const QUIT: u16 = 8;
    pub const LOCKDOWN: u16 = 9;
    pub const END_LOCKDOWN: u16 = 10;
}

#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    Item { id: u16, label: String, enabled: bool, checked: bool, default: bool },
    Separator,
}

fn item(id: u16, label: &str, enabled: bool) -> Entry {
    Entry::Item { id, label: label.into(), enabled, checked: false, default: false }
}

pub fn menu(v: &View, starts_with_windows: bool) -> Vec<Entry> {
    let mut first = if v.up { item(cmd::OPEN, "Open AgentWarden", true) } else { item(cmd::START, "Start AgentWarden", true) };
    if let Entry::Item { default, .. } = &mut first {
        *default = true;
    }
    let resume = match &v.paused {
        Some(t) if !t.is_empty() => format!("Turn protection back on (paused until {t})"),
        _ => "Turn protection back on".into(),
    };
    // During lockdown AgentWarden refuses pausing and resuming; ending lockdown comes first.
    let can_pause = v.up && v.lockdown != Some(true);
    let mut entries = vec![
        first,
        Entry::Separator,
        item(cmd::PAUSE_15, "Pause protection for 15 minutes", can_pause && v.paused.is_none()),
        item(cmd::PAUSE_60, "Pause protection for 1 hour", can_pause && v.paused.is_none()),
        item(cmd::RESUME, &resume, can_pause && v.paused.is_some()),
        Entry::Separator,
        item(cmd::STOP_SANDBOXES, "Stop all sandboxes", v.up),
    ];
    match v.lockdown {
        Some(false) if v.up => entries.push(item(cmd::LOCKDOWN, "Lockdown: stop everything", true)),
        Some(true) if v.up => entries.push(item(cmd::END_LOCKDOWN, "End lockdown", true)),
        _ => {}
    }
    entries.extend([
        Entry::Separator,
        Entry::Item { id: cmd::STARTUP, label: "Start with Windows".into(), enabled: true, checked: starts_with_windows, default: false },
        item(cmd::QUIT, "Quit AgentWarden", true),
    ]);
    entries
}

#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub title: String,
    pub text: String,
    pub warning: bool,
}

/// At most one notification per this long; what happens in between is grouped into the next one.
pub const NOTE_GAP: Duration = Duration::from_secs(30);

/// Turns changes in the guard state into notifications: something was blocked, hidden
/// instructions were found, or a question waits for the person.
#[derive(Default)]
pub struct Notifier {
    seen: Option<[u64; 3]>, // blocked, injections, pending
    last_seq: u64,
    group: [u64; 3],
    summary: Option<String>,
    last_sent: Option<Instant>,
}

fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}

impl Notifier {
    pub fn observe(&mut self, s: &Value, now: Instant) -> Option<Note> {
        let n = |v: &Value| v.as_u64().unwrap_or(0);
        let cur = [n(&s["today"]["blocked"]), n(&s["today"]["injections"]), n(&s["pending"])];
        let last = &s["last"];
        let seq = n(&last["seq"]);
        match self.seen {
            // The first look: only a question that is already waiting is news.
            None => self.group[2] += cur[2],
            Some(seen) => {
                for i in 0..3 {
                    // Counters go down at midnight, after an answer, or when the daemon restarts.
                    self.group[i] += cur[i].saturating_sub(seen[i]);
                }
                if seq > self.last_seq && matches!(last["tone"].as_str(), Some("danger" | "warn")) {
                    self.summary = last["summary"].as_str().map(|t| clean(t, 160)).filter(|t| !t.is_empty());
                }
            }
        }
        self.seen = Some(cur);
        self.last_seq = self.last_seq.max(seq);
        self.flush(now)
    }

    fn flush(&mut self, now: Instant) -> Option<Note> {
        let [blocked, injections, asks] = self.group;
        if blocked + injections + asks == 0 || self.last_sent.is_some_and(|t| now.duration_since(t) < NOTE_GAP) {
            return None;
        }
        let mut lines = vec![];
        if blocked + injections > 0 {
            lines.extend(self.summary.take());
        }
        let mut counts = vec![];
        if blocked > 0 {
            counts.push(format!("{} blocked", plural(blocked, "action was", "actions were")));
        }
        if injections > 0 {
            counts.push(format!("hidden instructions were found {}", plural(injections, "time", "times")));
        }
        if asks > 0 {
            counts.push(format!("{} for your answer", plural(asks, "question is waiting", "questions are waiting")));
        }
        let mut c = counts.join(", ");
        if let Some(f) = c.get_mut(0..1) {
            f.make_ascii_uppercase();
        }
        lines.push(format!("{c}."));
        lines.push("Click to open AgentWarden.".into());
        let title = if blocked > 0 {
            "AgentWarden blocked something"
        } else if injections > 0 {
            "AgentWarden found hidden instructions"
        } else {
            "An AI tool needs your answer"
        };
        self.group = [0; 3];
        self.summary = None;
        self.last_sent = Some(now);
        Some(Note { title: title.into(), text: clean(&lines.join(" "), 255), warning: blocked + injections > 0 })
    }
}

/// When to start a daemon again that stopped by itself: at most 3 times in 10 minutes,
/// waiting longer each time. After that the person decides (menu: Start AgentWarden).
#[derive(Default)]
pub struct Restarts {
    crashes: Vec<Instant>,
}

impl Restarts {
    pub const WINDOW: Duration = Duration::from_secs(600);

    /// How long to wait before the next start, or None to give up.
    pub fn after_crash(&mut self, now: Instant) -> Option<Duration> {
        self.crashes.retain(|t| now.duration_since(*t) < Self::WINDOW);
        self.crashes.push(now);
        [2, 10, 30].get(self.crashes.len() - 1).map(|s| Duration::from_secs(*s))
    }

    /// The person started it by hand: count from zero again.
    pub fn reset(&mut self) {
        self.crashes.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn state(light: &str, blocked: u64, injections: u64, pending: u64, last: Value) -> Value {
        json!({ "light": light, "light_reason": "Claude Code is protected.", "paused": null, "profile": "casual", "protected": ["claude-code"],
                "pending": pending, "today": { "checked": 10, "asked": 0, "blocked": blocked, "injections": injections }, "last": last })
    }

    #[test]
    fn icon_and_tooltip_follow_the_light() {
        let v = view(&Conn::Up(Some(state("green", 0, 0, 0, Value::Null))));
        assert_eq!((v.look, v.tip.as_str(), v.up, v.paused.clone(), v.lockdown), (Look::Green, "AgentWarden: Claude Code is protected.", true, None, None));
        assert_eq!(view(&Conn::Up(Some(state("red", 1, 0, 0, Value::Null)))).look, Look::Red);
        assert_eq!(view(&Conn::Up(Some(state("yellow", 0, 0, 1, Value::Null)))).look, Look::Yellow);
        assert_eq!(view(&Conn::Up(Some(json!({ "light": "purple" })))).look, Look::Yellow, "an unknown light is not shown as green");
        assert_eq!(view(&Conn::Up(None)).look, Look::Yellow);
        let off = view(&Conn::Down("AgentWarden is off.".into()));
        assert_eq!((off.look, off.up), (Look::Off, false));
        assert_eq!(view(&Conn::Starting).look, Look::Off);
    }

    #[test]
    fn paused_state_shows_its_end_time() {
        let until = (chrono::Local::now() + chrono::Duration::minutes(15)).to_rfc3339();
        let mut s = state("yellow", 0, 0, 0, Value::Null);
        s["paused"] = json!({ "until": until, "tool": null });
        let v = view(&Conn::Up(Some(s)));
        let t = v.paused.clone().unwrap();
        assert!(t.len() >= 5 && t.contains(':'), "{t}");
        let m = menu(&v, false);
        let label = |id| m.iter().find_map(|e| match e { Entry::Item { id: i, label, enabled, .. } if *i == id => Some((label.clone(), *enabled)), _ => None }).unwrap();
        assert_eq!(label(cmd::RESUME), (format!("Turn protection back on (paused until {t})"), true));
        assert!(!label(cmd::PAUSE_15).1 && !label(cmd::PAUSE_60).1);
    }

    #[test]
    fn tooltip_is_one_short_line() {
        let long = format!("Blocked\nan\u{7}action {}", "very ".repeat(60));
        let v = view(&Conn::Up(Some(json!({ "light": "red", "light_reason": long }))));
        assert!(v.tip.encode_utf16().count() <= 127, "{}", v.tip);
        assert!(v.tip.starts_with("AgentWarden: Blocked an action very") && v.tip.ends_with('…'), "{}", v.tip);
        assert!(!v.tip.chars().any(char::is_control));
        assert_eq!(clean("x".repeat(300).as_str(), 10).encode_utf16().count(), 10);
        assert_eq!(clean("ünïcödé 😀 text", 127), "ünïcödé 😀 text");
    }

    #[test]
    fn menu_matches_the_state() {
        let up = view(&Conn::Up(Some(state("green", 0, 0, 0, Value::Null))));
        let ids: Vec<(u16, bool, bool)> = menu(&up, true).iter().filter_map(|e| match e { Entry::Item { id, enabled, checked, .. } => Some((*id, *enabled, *checked)), _ => None }).collect();
        assert_eq!(ids, vec![(cmd::OPEN, true, false), (cmd::PAUSE_15, true, false), (cmd::PAUSE_60, true, false), (cmd::RESUME, false, false), (cmd::STOP_SANDBOXES, true, false), (cmd::STARTUP, true, true), (cmd::QUIT, true, false)]);
        let down = menu(&view(&Conn::Down("off".into())), false);
        assert!(matches!(&down[0], Entry::Item { id: cmd::START, default: true, .. }));
        assert!(down.iter().all(|e| match e { Entry::Item { id, enabled, .. } => *enabled == matches!(*id, cmd::START | cmd::STARTUP | cmd::QUIT), _ => true }));
    }

    #[test]
    fn lockdown_has_its_own_icon_and_menu_entry() {
        let ids = |m: &[Entry]| m.iter().filter_map(|e| match e { Entry::Item { id, enabled, .. } => Some((*id, *enabled)), _ => None }).collect::<Vec<_>>();
        let mut s = state("green", 0, 0, 0, Value::Null);
        s["lockdown"] = json!(false);
        let off = view(&Conn::Up(Some(s.clone())));
        assert_eq!((off.look, off.lockdown), (Look::Green, Some(false)));
        let m = menu(&off, false);
        assert!(ids(&m).contains(&(cmd::LOCKDOWN, true)) && !ids(&m).iter().any(|(id, _)| *id == cmd::END_LOCKDOWN));
        assert!(m.iter().any(|e| matches!(e, Entry::Item { id: cmd::LOCKDOWN, label, .. } if label == "Lockdown: stop everything")));

        // Lockdown wins over every other light, a red one too, and pausing is not offered.
        s["lockdown"] = json!(true);
        s["light"] = json!("red");
        let on = view(&Conn::Up(Some(s)));
        assert_eq!((on.look, on.lockdown), (Look::Lockdown, Some(true)));
        assert!(on.tip.contains("lockdown is on") && on.tip.encode_utf16().count() <= 127, "{}", on.tip);
        assert!(!on.tip.contains("refused"), "the tray cannot tell whether Guard mode refuses during lockdown: {}", on.tip);
        let m = menu(&on, false);
        assert!(ids(&m).contains(&(cmd::END_LOCKDOWN, true)) && !ids(&m).iter().any(|(id, _)| *id == cmd::LOCKDOWN));
        assert!(m.iter().any(|e| matches!(e, Entry::Item { id: cmd::END_LOCKDOWN, label, .. } if label == "End lockdown")));
        assert!(ids(&m).iter().filter(|(id, _)| matches!(*id, cmd::PAUSE_15 | cmd::PAUSE_60 | cmd::RESUME)).all(|(_, enabled)| !enabled));

        // Not known (an older daemon, or AgentWarden is off): neither entry.
        for v in [view(&Conn::Up(Some(state("green", 0, 0, 0, Value::Null)))), view(&Conn::Down("off".into()))] {
            assert!(!ids(&menu(&v, false)).iter().any(|(id, _)| matches!(*id, cmd::LOCKDOWN | cmd::END_LOCKDOWN)));
        }
    }

    #[test]
    fn notifies_about_blocks_and_questions_and_groups_them() {
        let t0 = Instant::now();
        let mut n = Notifier::default();
        // The first look sets the baseline: earlier blocks are not news.
        assert_eq!(n.observe(&state("red", 4, 0, 0, json!({ "seq": 5, "tone": "danger", "summary": "old" })), t0), None);
        let last = json!({ "seq": 9, "tone": "danger", "summary": "Blocked Claude Code from uploading .env to pastebin.com." });
        let note = n.observe(&state("red", 5, 0, 0, last.clone()), t0 + Duration::from_secs(3)).unwrap();
        assert_eq!(note.title, "AgentWarden blocked something");
        assert_eq!(note.text, "Blocked Claude Code from uploading .env to pastebin.com. 1 action was blocked. Click to open AgentWarden.");
        assert!(note.warning);
        // Within 30 s: grouped, nothing shown yet.
        assert_eq!(n.observe(&state("red", 7, 1, 0, json!({ "seq": 12, "tone": "danger", "summary": "Blocked a delete." })), t0 + Duration::from_secs(6)), None);
        assert_eq!(n.observe(&state("red", 7, 1, 2, json!({ "seq": 12, "tone": "danger", "summary": "Blocked a delete." })), t0 + Duration::from_secs(9)), None);
        let note = n.observe(&state("red", 7, 1, 2, json!({ "seq": 12 })), t0 + Duration::from_secs(34)).unwrap();
        assert_eq!(note.text, "Blocked a delete. 2 actions were blocked, hidden instructions were found 1 time, 2 questions are waiting for your answer. Click to open AgentWarden.");
        // Nothing new: nothing shown.
        assert_eq!(n.observe(&state("red", 7, 1, 2, json!({ "seq": 12 })), t0 + Duration::from_secs(80)), None);
    }

    #[test]
    fn a_question_waiting_at_start_is_shown_and_counter_resets_are_not() {
        let t0 = Instant::now();
        let mut n = Notifier::default();
        let note = n.observe(&state("yellow", 0, 0, 1, Value::Null), t0).unwrap();
        assert_eq!((note.title.as_str(), note.warning), ("An AI tool needs your answer", false));
        assert_eq!(note.text, "1 question is waiting for your answer. Click to open AgentWarden.");
        // Midnight or a restart: the counters start again at 0. That is not a block.
        assert_eq!(n.observe(&state("green", 0, 0, 0, Value::Null), t0 + Duration::from_secs(60)), None);
        assert!(n.observe(&state("red", 1, 0, 0, Value::Null), t0 + Duration::from_secs(63)).is_some());
    }

    #[test]
    fn restarts_are_limited() {
        let t0 = Instant::now();
        let mut r = Restarts::default();
        assert_eq!(r.after_crash(t0), Some(Duration::from_secs(2)));
        assert_eq!(r.after_crash(t0 + Duration::from_secs(5)), Some(Duration::from_secs(10)));
        assert_eq!(r.after_crash(t0 + Duration::from_secs(20)), Some(Duration::from_secs(30)));
        assert_eq!(r.after_crash(t0 + Duration::from_secs(60)), None, "the fourth crash in 10 minutes: give up");
        // Long after: crashes from before no longer count.
        assert_eq!(r.after_crash(t0 + Duration::from_secs(2000)), Some(Duration::from_secs(2)));
        r.reset();
        assert_eq!(r.after_crash(t0 + Duration::from_secs(2001)), Some(Duration::from_secs(2)));
    }
}
