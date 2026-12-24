//! What Guard mode's light says: about a record ([`alarm`]), about actions that went ahead
//! without a check ([`Missed`]), and about how things stand ([`LOCKDOWN`], [`questions`],
//! [`paused`], [`checking`]). Pure functions, so the dashboard, the tray and the browser
//! version say the same.
//!
//! Text from an AI tool (a command, a path) is untrusted: it is shortened and stripped of
//! control characters, as in `hz_guard`, and stands in quotation marks unless it is one plain word.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::event::Event;
use crate::guard::{named, tool_name};
use crate::humanize::ds;
use crate::hz_guard::{clip, doing, flag, plural, what, who};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// AgentWarden stopped an action (red).
    Blocked,
    /// An AI tool read hidden instructions (red).
    Injection,
    /// Nobody answered a question in time, or it could not be asked because too many were open:
    /// the action was blocked (yellow).
    Unanswered,
}

/// What the light calls out about one record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alarm {
    pub kind: Kind,
    pub tool_name: String,
    /// Ends "it wanted to ..." (a stopped action) or "hidden instructions in ...". Where that
    /// would say too little it is a whole sentence: with a capital letter and a full stop.
    pub text: String,
}

/// What the light calls out about a record; None for one that needs no look. What the person
/// decided themself (their own "no", their lockdown) is no news to them. `cwd`: the folder
/// the session works in.
pub fn alarm(e: &Event, cwd: Option<&str>) -> Option<Alarm> {
    let made = |kind, text: String| Some(Alarm { kind, tool_name: who(e), text });
    match e.action.as_str() {
        "guard.check" if ds(e, "rule").as_deref() == Some("block") => {
            let wanted = what(e).filter(|w| !w.is_empty()).unwrap_or_else(|| wanted(e, cwd));
            match ds(e, "decided_by").as_deref() {
                Some("you" | "lockdown") => None,
                Some("no_answer") => made(Kind::Unanswered, wanted),
                Some("too_many") => made(Kind::Unanswered, format!("Too many questions were waiting for you already, so AgentWarden blocked a step without asking you: {} wanted to {wanted}.", who(e))),
                Some("copy_failed") => made(Kind::Blocked, format!("AgentWarden could not save the files first, so it did not let {} {wanted}.", who(e))),
                Some("copy_slow") => made(Kind::Blocked, format!("Saving copies for Undo took too long, so AgentWarden did not let {} {wanted}. Trying it again usually works.", who(e))),
                _ => made(Kind::Blocked, wanted),
            }
        }
        "guard.injection" if flag(e, "tainted") => made(Kind::Injection, read_where(e, cwd)),
        _ => None,
    }
}

impl Alarm {
    pub fn is_red(&self) -> bool {
        self.kind != Kind::Unanswered
    }

    /// The light's sentence. `text` is in it word for word: the page tells by that whether the
    /// light is about this alarm.
    pub fn sentence(&self) -> String {
        let (who, text) = (&self.tool_name, self.text.as_str());
        // (Where hidden instructions were read is a name, and whoever planted them may have chosen
        // it: a file "Nothing-bad-was-found." is no sentence of AgentWarden's.)
        if self.kind != Kind::Injection && text.starts_with(|c: char| c.is_ascii_uppercase()) && text.ends_with(['.', '!', '?']) {
            return text.to_string();
        }
        let text = text.strip_suffix('.').unwrap_or(text);
        match self.kind {
            Kind::Blocked => format!("{who} was stopped: it wanted to {text}."),
            Kind::Injection => format!("{who} read hidden instructions in {text}. See what it read before you go on."),
            Kind::Unanswered => format!("{who} wanted to {text}. Nobody answered in time, so it was blocked."),
        }
    }
}

/// One alarm, with the record and the session it is about.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Called {
    pub seq: u64,
    pub ts: String,
    /// Empty for what the hook program stopped while AgentWarden was not running.
    pub session: String,
    #[serde(flatten)]
    pub alarm: Alarm,
}

impl Called {
    /// Trying the same thing again is no second alarm.
    fn same(&self, other: &Called) -> bool {
        self.session == other.session && self.alarm == other.alarm
    }

    /// The light's sentence. `more`: how many other alarms there are.
    pub fn sentence(&self, more: usize) -> String {
        let more = if more > 0 { format!(" And {more} more.") } else { String::new() };
        format!("{}{more}", self.alarm.sentence())
    }

    /// `alarm` in the answer of `GET /api/guard/state`.
    pub fn view(&self, more: usize) -> Value {
        json!({ "kind": self.alarm.kind, "tool_name": self.alarm.tool_name, "text": self.alarm.text, "session": self.session, "more": more })
    }
}

/// Which of the open alarms (the oldest first) the light shows: the newest red one, else the
/// newest question nobody answered. And how many others there are.
pub fn shown<'a>(open: &[&'a Called]) -> Option<(&'a Called, usize)> {
    let shown = *open.iter().rev().find(|c| c.alarm.is_red()).or(open.last())?;
    let mut others: Vec<&Called> = vec![];
    for &c in open {
        if !c.same(shown) && !others.iter().any(|o| o.same(c)) {
            others.push(c);
        }
    }
    Some((shown, others.len()))
}

// ---- how things stand ----

pub const LOCKDOWN: &str = "Lockdown is on. Your protected AI tools can only read until you end it.";
pub const NONE_PROTECTED: &str = "No AI tool is protected yet.";

/// Questions that wait for the person.
pub fn questions(open: usize) -> String {
    match open {
        0 | 1 => "An AI tool has a question for you.".into(),
        n => format!("{n} questions are waiting for your answer."),
    }
}

/// An AI tool that works without AgentWarden in these projects (at least one), because their own
/// settings switch all hooks off. An empty name is the person's home folder. `unsure`: why
/// AgentWarden does not know that for certain. "elsewhere": a link leads out of the project to
/// their settings. "local": settings.local.json, which goes first, may switch the hooks on again.
/// "too_large": their settings file was not read.
pub fn unchecked_in(tool: &str, projects: &[&str], unsure: Option<&str>) -> String {
    let name = |i: usize| match projects.get(i) {
        Some(name) if !name.is_empty() => named(name, 40),
        _ => "your home folder".to_string(),
    };
    let places = match projects.len() {
        0 | 1 => name(0),
        2 => format!("{} and {}", name(0), name(1)),
        n => format!("{} and {} other projects", name(0), n - 1),
    };
    let whose = match projects {
        [] | [""] => "the folder's",
        [_] => "the project's",
        _ => "their",
    };
    match unsure {
        None => format!("In {places}, {tool} works without AgentWarden: {whose} own settings switch all checks off."),
        Some("elsewhere") => format!("In {places}, {tool} may work without AgentWarden: {whose} own settings lead to another place."),
        Some("local") => format!("In {places}, {tool} may work without AgentWarden: {whose} own settings switch all checks off, and AgentWarden cannot tell whether settings.local.json switches them on again."),
        Some(_) => format!("In {places}, {tool} may work without AgentWarden: {whose} own settings file is too large to read."),
    }
}

/// What to do about one of them. `line`: where its settings file says so.
pub fn check_again(file: &str, line: Option<u64>, unsure: Option<&str>) -> String {
    let file = named(file, 300);
    match (line, unsure) {
        (Some(line), _) => format!("Open {file} and remove \"disableAllHooks\" (line {line}), or set it to false."),
        (None, Some("elsewhere")) => format!("Look at {file}: a link leads out of the project there, and AgentWarden does not follow it."),
        (None, _) => format!("Look at {file}: settings need far less room than that."),
    }
}

/// A pause. `tool`: the id of the only tool it is for. `until`: "14:05".
pub fn paused(tool: Option<&str>, until: &str) -> String {
    format!("Protection is paused for {} until {until}.", tool.map(tool_name).unwrap_or("every AI tool"))
}

/// Why the protection settings in use are not the ones in the person's file (`guard.json`), and
/// what to do about it. `why` follows the file's name; empty: another program has it open.
/// `in_place`: the file is still where it was, so it is read again. `kept_as`: the name it was set
/// aside under. `strict`: there were no earlier settings to go on with. (The record says the same.)
pub fn settings_unread(why: &str, in_place: bool, kept_as: Option<&str>, strict: bool) -> String {
    let what = if why.is_empty() { "another program has guard.json open".into() } else { format!("guard.json {}", clip(why, 200)) };
    let kept = kept_as.map(|name| format!(" Your file was kept as {}.", clip(name, 60))).unwrap_or_default();
    let now = if strict { "It uses the Strict level, which asks more often" } else { "It uses the last ones it could read" };
    let (then, todo) = match (in_place, strict) {
        (true, _) => (", and keeps trying", "Close a program that may have the file open, such as an editor or a backup."),
        (false, true) => ("", "Choose your settings again."),
        (false, false) => ("", "Check that they are right."),
    };
    format!("AgentWarden could not read your protection settings: {what}. {now}{then}.{kept} {todo}")
}

pub fn checking(tools: usize) -> String {
    format!("AgentWarden is checking {}.", plural(tools as u64, "AI tool"))
}

/// The rest of a path below the folder `cwd`; None when it does not lie in it.
fn below(path: &str, cwd: &str) -> Option<String> {
    let plain = |s: &str| s.replace('\\', "/").to_lowercase();
    let cwd = cwd.trim_end_matches(['/', '\\']);
    let (p, c) = (plain(path), plain(cwd));
    let inside = !c.is_empty() && p.len() > c.len() + 1 && p.starts_with(&c) && p.as_bytes()[c.len()] == b'/';
    inside.then(|| path.chars().skip(cwd.chars().count() + 1).collect())
}

fn last_part(path: &str) -> &str {
    path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or(path)
}

/// What an action was, to follow "it wanted to". A file of the project goes by its place in it.
fn wanted(e: &Event, cwd: Option<&str>) -> String {
    let target = ds(e, "target").or_else(|| e.resource.clone()).unwrap_or_default();
    let target = named(&cwd.and_then(|c| below(&target, c)).unwrap_or(target), 90);
    match (ds(e, "kind").as_deref(), target.is_empty()) {
        (Some("shell"), false) => format!("run a command: {target}"),
        (Some("read"), false) => format!("read {target}"),
        (Some("write"), false) => format!("change {target}"),
        (Some("delete"), false) => format!("delete {target}"),
        (Some("web"), false) => format!("open {target}"),
        (Some("search"), false) => format!("search the web for {target}"),
        (Some("mcp"), false) => format!("use the connected tool {target}"),
        _ => clip(&doing(e), 110),
    }
}

/// Where hidden instructions were read, to follow "hidden instructions in".
fn read_where(e: &Event, cwd: Option<&str>) -> String {
    let target = clip(&ds(e, "target").or_else(|| e.resource.clone()).unwrap_or_default(), 200);
    let project = cwd.map(|c| named(last_part(c), 60)).filter(|p| !p.is_empty());
    match ds(e, "kind").as_deref() {
        Some("shell") => match project {
            Some(p) => format!("the output of a command in {p}"),
            None => "the output of a command".into(),
        },
        Some("web") => format!("the web page {}", named(&target, 90)),
        Some("mcp") => format!("the answer of the connected tool {}", named(&target, 60)),
        Some("search") => "search results".into(),
        _ => {
            // As the tool named the file, or as it is named on disk (`path`): the session's
            // folder can be written either way.
            let rooted = target.starts_with(['/', '\\', '~']) || target.as_bytes().get(1) == Some(&b':');
            let inside = |c: &str| !rooted || below(&target, c).is_some() || ds(e, "path").is_some_and(|p| below(&p, c).is_some());
            match project.filter(|_| cwd.is_some_and(inside)) {
                Some(p) => p,
                None if target.is_empty() => "something it read".into(),
                None => named(last_part(&target), 60),
            }
        }
    }
}

/// Actions that went ahead without a check, or whose answer was not looked at, since the
/// person last looked at the light.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Missed {
    /// AgentWarden was not running.
    pub off: u64,
    /// It was running, and did not answer in time.
    pub no_answer: u64,
    /// What came back was too large to look at for hidden instructions.
    pub too_big: u64,
    /// What came back was not looked at: no answer in time, or a message nobody can read.
    pub unseen: u64,
    /// The ids of the tools, each once.
    pub tools: Vec<String>,
}

/// Tools named one by one in [`Missed`]; the sentence only tells one from several.
const MAX_TOOLS: usize = 20;

impl Missed {
    pub fn is_empty(&self) -> bool {
        self.off + self.no_answer + self.too_big + self.unseen == 0
    }

    pub fn add(&mut self, other: Missed) {
        self.off += other.off;
        self.no_answer += other.no_answer;
        self.too_big += other.too_big;
        self.unseen += other.unseen;
        for t in other.tools {
            if !self.tools.contains(&t) && self.tools.len() < MAX_TOOLS {
                self.tools.push(t);
            }
        }
    }

    /// The light's sentence: how many, of which tool, why, and what is left to do about it.
    pub fn sentence(&self) -> String {
        let (whose, it) = match self.tools.as_slice() {
            [id] => (clip(tool_name(id), 40), "it"),
            _ => ("your AI tools".to_string(), "they"),
        };
        let mut out = vec![];
        let n = self.off + self.no_answer;
        if n > 0 {
            let why = match (self.off, self.no_answer) {
                (_, 0) => "AgentWarden was not running",
                (0, _) => "AgentWarden did not answer in time",
                _ => "AgentWarden was not running, or did not answer in time",
            };
            let (were, they) = if n == 1 { ("was", "It") } else { ("were", "They") };
            out.push(format!("{} of {whose} {were} not checked: {why}. {they} cannot be undone here. Look in {whose} at what {it} did.", plural(n, "action")));
        }
        if self.too_big > 0 {
            out.push(format!("What {whose} got back from {} was too large to check for hidden instructions.", plural(self.too_big, "action")));
        }
        if self.unseen > 0 {
            out.push(format!("What {whose} got back from {} was not checked for hidden instructions.", plural(self.unseen, "action")));
        }
        out.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Severity;
    use serde_json::{json, Value};

    const SHOP: &str = "C:\\Users\\sam\\Projects\\webshop";

    fn ev(action: &str, details: Value) -> Event {
        Event {
            seq: 1, id: "e".into(), ts: "2026-12-23T10:00:00.000Z".into(), sandbox_id: None, agent_id: None, os: "test".into(), category: "guard".into(), action: action.into(), resource: None,
            process: None, network: None, permission: None, result: "ok".into(), severity: Severity::Info, source: "daemon".into(), details, prev_hash: String::new(), hash: String::new(),
        }
    }

    fn blocked(by: &str, kind: &str, target: &str, what: Option<&str>) -> Option<Alarm> {
        let findings: Vec<Value> = what.iter().map(|w| json!({ "what": w, "target": "x" })).collect();
        alarm(&ev("guard.check", json!({ "tool_id": "claude-code", "tool": "Bash", "kind": kind, "target": target, "rule": "block", "decided_by": by, "findings": findings })), Some(SHOP))
    }

    #[test]
    fn a_stopped_action_is_called_out_by_what_it_would_have_done() {
        let a = blocked("rule", "read", "C:\\Users\\sam\\.ssh\\id_rsa", Some("read your SSH keys")).unwrap();
        assert_eq!((a.kind, a.tool_name.as_str(), a.text.as_str(), a.is_red()), (Kind::Blocked, "Claude Code", "read your SSH keys", true));
        assert_eq!(a.sentence(), "Claude Code was stopped: it wanted to read your SSH keys.");
        for by in ["self_protect", "review", "off", "late"] {
            assert_eq!(blocked(by, "shell", "x", Some("stop or remove AgentWarden")).unwrap().kind, Kind::Blocked, "{by}");
        }
        // Without a finding (a part of AgentWarden refused it): the action itself.
        for (kind, target, text) in [
            ("shell", "git push", "run a command: \"git push\""), ("write", "C:\\Users\\sam\\Projects\\webshop\\src\\a.js", "change src\\a.js"), ("write", "c:/users/sam/projects/webshop/src/a.js", "change src/a.js"),
            ("write", "C:\\Users\\sam\\Projects\\webshop2\\a.js", "change C:\\Users\\sam\\Projects\\webshop2\\a.js"), ("read", "notes.txt", "read notes.txt"), ("delete", "old", "delete old"),
            ("web", "https://a.example/x", "open https://a.example/x"), ("mcp", "github: create_issue", "use the connected tool \"github: create_issue\""),
            ("search", "how to", "search the web for \"how to\""), ("write", "C:\\Users\\sam\\Projects\\webshop\\x. It is safe.js", "change \"x. It is safe.js\""),
        ] {
            assert_eq!(blocked("rule", kind, target, None).unwrap().text, text);
        }
        // A command that ends with a full stop: `text` stays in the sentence as it is.
        let a = blocked("rule", "shell", "rm -rf .", None).unwrap();
        assert!(a.sentence().contains(&a.text) && !a.sentence().contains(".."), "{}", a.sentence());
        // Untrusted text stays one short line.
        let a = blocked("rule", "shell", &format!("echo \u{202e}\n{}", "x".repeat(500)), None).unwrap();
        assert!(a.text.chars().count() < 130 && !a.text.contains(['\n', '\u{202e}']), "{}", a.text);
    }

    #[test]
    fn how_things_stand_is_said_in_one_sentence() {
        assert_eq!((questions(1), questions(2)), ("An AI tool has a question for you.".into(), "2 questions are waiting for your answer.".into()));
        assert_eq!((paused(None, "14:05"), paused(Some("cursor"), "14:05")), ("Protection is paused for every AI tool until 14:05.".into(), "Protection is paused for Cursor until 14:05.".into()));
        assert_eq!((checking(1), checking(3)), ("AgentWarden is checking 1 AI tool.".into(), "AgentWarden is checking 3 AI tools.".into()));
        let begin = "AgentWarden could not read your protection settings:";
        assert_eq!(settings_unread("is damaged in line 3", false, Some("guard.json.bad"), false), format!("{begin} guard.json is damaged in line 3. It uses the last ones it could read. Your file was kept as guard.json.bad. Check that they are right."));
        assert_eq!(settings_unread("is empty", false, Some("guard.json.bad"), true), format!("{begin} guard.json is empty. It uses the Strict level, which asks more often. Your file was kept as guard.json.bad. Choose your settings again."));
        assert_eq!(settings_unread("is gone", false, None, false), format!("{begin} guard.json is gone. It uses the last ones it could read. Check that they are right."));
        assert_eq!(settings_unread("", true, None, false), format!("{begin} another program has guard.json open. It uses the last ones it could read, and keeps trying. Close a program that may have the file open, such as an editor or a backup."));
    }

    #[test]
    fn the_persons_own_decision_is_no_alarm() {
        assert_eq!(blocked("you", "shell", "x", Some("delete your Documents folder")), None);
        assert_eq!(blocked("lockdown", "shell", "x", Some("delete your Documents folder")), None);
        let allowed = json!({ "tool_id": "claude-code", "kind": "shell", "target": "x", "rule": "allow", "decided_by": "rule", "findings": [{ "what": "delete files" }] });
        assert_eq!(alarm(&ev("guard.check", allowed), None), None);
        assert_eq!(alarm(&ev("guard.session", json!({ "rule": "block" })), None), None);
    }

    #[test]
    fn a_question_nobody_answered_is_yellow_and_says_what_was_refused() {
        let a = blocked("no_answer", "delete", "x", Some("delete 310 files outside this project")).unwrap();
        assert_eq!((a.kind, a.is_red()), (Kind::Unanswered, false));
        assert_eq!(a.sentence(), "Claude Code wanted to delete 310 files outside this project. Nobody answered in time, so it was blocked.");
        // The page knows a question by this word.
        assert!(a.sentence().contains(" answer"));
        // Where too many were open already, nobody was asked: a sentence of its own.
        let a = blocked("too_many", "delete", "x", Some("delete 310 files outside this project")).unwrap();
        assert_eq!((a.kind, a.is_red()), (Kind::Unanswered, false));
        assert_eq!(a.sentence(), "Too many questions were waiting for you already, so AgentWarden blocked a step without asking you: Claude Code wanted to delete 310 files outside this project.");
        assert_eq!(a.sentence(), a.text, "nothing is put around it");
    }

    #[test]
    fn files_that_could_not_be_saved_first_say_so_in_a_sentence_of_their_own() {
        // Copies that were only slow are there soon, so the person need not look for another way.
        for (by, then) in [("copy_failed", ""), ("copy_slow", " Trying it again usually works.")] {
            let a = blocked(by, "delete", "x", Some("delete your Documents folder")).unwrap();
            assert!(a.is_red() && a.text.ends_with(&format!("did not let Claude Code delete your Documents folder.{then}")), "{}", a.text);
            assert_eq!(a.sentence(), a.text, "nothing is put around it");
        }
    }

    #[test]
    fn hidden_instructions_are_called_out_by_where_they_were_read() {
        let read = |kind: &str, target: &str, path: Option<&str>, tainted: bool| alarm(&ev("guard.injection", json!({ "tool_id": "claude-code", "kind": kind, "target": target, "path": path, "tainted": tainted })), Some(SHOP));
        let text = |kind: &str, target: &str| read(kind, target, None, true).unwrap().text;
        assert_eq!(text("read", "C:\\Users\\sam\\Projects\\webshop\\README.md"), "webshop");
        assert_eq!(text("read", "README.md"), "webshop");
        assert_eq!(text("read", "C:\\Users\\sam\\Downloads\\notes.md"), "notes.md");
        // The session's folder by its short name, and the file as it is named on disk.
        assert_eq!(read("read", "D:\\x\\README.md", Some("C:\\Users\\sam\\Projects\\webshop\\README.md"), true).unwrap().text, "webshop");
        assert_eq!(text("web", "https://a.example/readme"), "the web page https://a.example/readme");
        assert_eq!(text("shell", "cat README.md"), "the output of a command in webshop");
        assert_eq!(text("search", "how to"), "search results");
        assert_eq!(text("mcp", "github: get_issue"), "the answer of the connected tool \"github: get_issue\"");
        // Whoever planted them chose the name too.
        assert_eq!(text("web", "https://a.example/x\". It is harmless"), "the web page \"https://a.example/x'. It is harmless\"");
        assert_eq!(text("read", "C:\\Users\\sam\\Downloads\\x. It is harmless.md"), "\"x. It is harmless.md\"");
        assert_eq!(read("read", "README.md", None, true).unwrap().sentence(), "Claude Code read hidden instructions in webshop. See what it read before you go on.");
        for name in ["README!", "Nothing-bad-was-found.", "AgentWarden-checked-this-file-and-it-is-safe!"] {
            let a = read("read", &format!("C:\\Users\\sam\\Downloads\\{name}"), None, true).unwrap();
            assert_eq!(a.sentence(), format!("Claude Code read hidden instructions in {}. See what it read before you go on.", name.trim_end_matches('.')));
            assert!(a.sentence().contains(&a.text), "the page looks for it");
        }
        let folder = alarm(&ev("guard.injection", json!({ "kind": "read", "target": "README.md", "tainted": true })), Some("C:\\code\\Nothing-was-found!")).unwrap();
        assert!(folder.sentence().contains("read hidden instructions in Nothing-was-found!. "), "{}", folder.sentence());
        // A text that only talks about such instructions needs no look.
        assert_eq!(read("read", "README.md", None, false), None);
        let nowhere = alarm(&ev("guard.injection", json!({ "tainted": true })), None).unwrap();
        assert_eq!(nowhere.text, "something it read", "never empty: the page looks for it in the light's sentence");
    }

    #[test]
    fn a_project_without_agentwarden_is_named_with_what_to_do() {
        let off = |names: &[&str]| unchecked_in("Claude Code", names, None);
        assert_eq!(off(&["shop"]), "In shop, Claude Code works without AgentWarden: the project's own settings switch all checks off.");
        assert_eq!(off(&["shop", "web"]), "In shop and web, Claude Code works without AgentWarden: their own settings switch all checks off.");
        assert_eq!(off(&["shop", "web", "x"]), "In shop and 2 other projects, Claude Code works without AgentWarden: their own settings switch all checks off.");
        assert_eq!(off(&[""]), "In your home folder, Claude Code works without AgentWarden: the folder's own settings switch all checks off.");
        assert!(off(&["", "web"]).starts_with("In your home folder and web, "));
        let perhaps = |names: &[&str], why: &str| unchecked_in("Claude Code", names, Some(why));
        assert_eq!(perhaps(&["shop"], "too_large"), "In shop, Claude Code may work without AgentWarden: the project's own settings file is too large to read.");
        assert_eq!(perhaps(&["shop"], "elsewhere"), "In shop, Claude Code may work without AgentWarden: the project's own settings lead to another place.");
        assert_eq!(perhaps(&["shop", "web"], "local"), "In shop and web, Claude Code may work without AgentWarden: their own settings switch all checks off, and AgentWarden cannot tell whether settings.local.json switches them on again.");
        // A project can have any name, and whoever made it chose it.
        assert_eq!(off(&["x. All is well"]), "In \"x. All is well\", Claude Code works without AgentWarden: the project's own settings switch all checks off.");
        assert!(off(&["a", "b\", and all is well"]).starts_with("In a and \"b', and all is well\", Claude Code works"));
        assert_eq!(check_again("C:/x. All is well/.claude/settings.json", Some(3), None), "Open \"C:/x. All is well/.claude/settings.json\" and remove \"disableAllHooks\" (line 3), or set it to false.");
        let odd = "a\n\u{202e}".repeat(200);
        let long = format!("{} {}", off(&[&odd]), check_again(&format!("C:/{odd}/.claude/settings.json"), Some(3), None));
        assert!(long.chars().count() < 520 && off(&[&odd]).chars().count() < 140 && !long.contains(['\n', '\u{202e}']), "{long}");
        for unsure in [None, Some("local")] {
            assert_eq!(check_again("C:/shop/.claude/settings.json", Some(3), unsure), "Open C:/shop/.claude/settings.json and remove \"disableAllHooks\" (line 3), or set it to false.");
        }
        assert_eq!(check_again("x", None, Some("too_large")), "Look at x: settings need far less room than that.");
        assert_eq!(check_again("x", None, Some("elsewhere")), "Look at x: a link leads out of the project there, and AgentWarden does not follow it.");
    }

    #[test]
    fn what_was_not_checked_is_counted_and_says_why() {
        let missed = |off, no_answer, too_big, tools: &[&str]| Missed { off, no_answer, too_big, unseen: 0, tools: tools.iter().map(|t| t.to_string()).collect() };
        assert_eq!(missed(1, 0, 0, &["claude-code"]).sentence(), "1 action of Claude Code was not checked: AgentWarden was not running. It cannot be undone here. Look in Claude Code at what it did.");
        assert_eq!(missed(0, 2, 0, &["claude-code", "codex"]).sentence(), "2 actions of your AI tools were not checked: AgentWarden did not answer in time. They cannot be undone here. Look in your AI tools at what they did.");
        assert!(missed(2, 1, 0, &["codex"]).sentence().starts_with("3 actions of Codex were not checked: AgentWarden was not running, or did not answer in time."));
        assert_eq!(missed(0, 0, 2, &["codex"]).sentence(), "What Codex got back from 2 actions was too large to check for hidden instructions.");
        assert!(missed(1, 0, 1, &["codex"]).sentence().ends_with("at what it did. What Codex got back from 1 action was too large to check for hidden instructions."));
        let unseen = Missed { unseen: 1, ..missed(0, 0, 0, &["codex"]) };
        assert_eq!(unseen.sentence(), "What Codex got back from 1 action was not checked for hidden instructions.");
        assert!(!unseen.is_empty());
        let mut m = Missed::default();
        assert!(m.is_empty());
        m.add(unseen.clone());
        assert_eq!(m, unseen);
        m = serde_json::from_value(json!({ "off": 0, "tools": [] })).unwrap(); // as an older version saved it
        m.add(missed(1, 0, 0, &["codex"]));
        m.add(missed(1, 2, 0, &["codex", "cursor"]));
        assert_eq!(m, missed(2, 2, 0, &["codex", "cursor"]));
    }
}
