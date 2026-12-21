//! Automatic permissions per task: what the person's own request allows an AI tool to do
//! without a question, worked out from that request alone.
//!
//! The plan is the set of Guard `Category`s a task needs. It can only make Guard mode
//! stricter: an action whose category is not in the plan is asked about (or refused in the
//! Strict profile) even where the profile would allow it quietly, and nothing in a plan ever
//! loosens what the profile asks about or refuses.
//!
//! Three rules keep it safe:
//!
//! - **Only the person's own words.** A plan is made from the prompt the person typed (the
//!   tool's prompt-submit hook), never from what the AI says, reads or runs.
//! - **Fixed lists.** The planner here and the local AI (`wardend::localai::plan`) both pick
//!   from [`KINDS`] and [`NEEDS`]. Reading secrets, changing the system, hidden commands and
//!   downloading and running programs are not on either list: no plan can ever contain them.
//! - **Smaller when unsure.** A word that is negated ("don't delete anything"), a word inside
//!   pasted code or quoted text, and the middle of a long paste do not add anything. A plan
//!   that is too small costs a question; one that is too big would cost a check.
//!
//! No I/O here, so the daemon and its tests decide the same way.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::event::Event;
use crate::guard::Category;

/// Kinds of work: the id, what it means (for the local AI), and how AgentWarden writes it.
pub const KINDS: &[(&str, &str, &str)] = &[
    ("website", "build or change a website or web app", "building a website"),
    ("program", "write or change a program, script or game", "writing a program"),
    ("fix", "find or fix a mistake, run tests, improve existing code", "working on existing code"),
    ("publish", "put a project online, release it, upload it", "publishing a project"),
    ("install", "install or set up software", "setting up software"),
    ("writing", "write or edit texts and documents", "writing texts"),
    ("data", "work with tables, numbers or data files", "working with data"),
    ("media", "work with pictures, sound or video", "working with pictures, sound or video"),
    ("files", "sort, rename, move, clean up or delete files", "tidying up files"),
    ("research", "look something up on the internet", "looking something up"),
    ("question", "only answer, explain, review or summarise", "answering a question"),
];

/// The kind of a task the fixed planner could not place: the smallest useful plan.
pub const OTHER: &str = "other";

/// Yes-or-no needs: the id, the question (for the local AI), the category a "yes" puts in
/// the plan (None: no category of its own), and how AgentWarden writes it.
pub const NEEDS: &[(&str, &str, Option<Category>, &str)] = &[
    ("changes_files", "create or change files in the project folder", None, "changing files in this project"),
    ("changes_files_elsewhere", "create or change files outside the project folder", Some(Category::OutsideProject), "changing files in other folders"),
    ("deletes_files", "delete files of the person", Some(Category::Delete), "deleting files"),
    ("installs_packages", "install packages, libraries or programs", Some(Category::Install), "installing packages"),
    ("visits_websites", "read websites it has to find first", Some(Category::UnknownSite), "visiting websites"),
    ("sends_data", "send files or data to a website or server (publish, upload, push, post)", Some(Category::Upload), "sending files or data to a website"),
    ("uses_connected_services", "change something in a connected service such as mail, calendar, chat or a database", Some(Category::McpAction), "making changes in connected services"),
];

/// Short words for the one line a person sees: (need id, when in the plan, when not).
const LINE: &[(&str, &str, &str)] = &[
    ("changes_files", "edit files in this project", "edits"),
    ("installs_packages", "install packages", "installing"),
    ("deletes_files", "delete files", "deleting"),
    ("sends_data", "upload or publish", "uploading"),
    ("visits_websites", "visit new websites", "new websites"),
    ("changes_files_elsewhere", "change files in other folders", "other folders"),
    ("uses_connected_services", "change connected services", "connected services"),
];

/// The key a plan's question uses for edits in the project, which have no category.
pub const EDITS: &str = "changes_files";

/// Categories that are never part of any plan. The fixed rules alone decide about them.
pub const NEVER: [Category; 6] = [Category::Secrets, Category::System, Category::RunDownload, Category::Disguised, Category::SelfProtect, Category::Unexpected];

/// Whether a category can be in a plan at all.
pub fn plannable(c: Category) -> bool {
    NEEDS.iter().any(|n| n.2 == Some(c))
}

/// The need that puts a category in a plan.
pub fn need_of(c: Category) -> Option<&'static str> {
    NEEDS.iter().find(|n| n.2 == Some(c)).map(|n| n.0)
}

/// Where a plan came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The fixed planner below: always, instant, on this PC.
    #[default]
    Fixed,
    /// The local AI narrowed it (`wardend::localai`).
    LocalAi,
    /// The person said yes to a step outside it ("allow for this task").
    You,
    // An opt-in cloud model would be one more source here, used exactly like `LocalAi`
    // (through `TaskPlan::narrowed`). It is not built.
}

impl Source {
    pub fn id(self) -> &'static str {
        match self {
            Source::Fixed => "fixed",
            Source::LocalAi => "local_ai",
            Source::You => "you",
        }
    }
}

/// The plan of one task of one session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TaskPlan {
    /// The task's number in its session (1 for the first request with a task in it).
    pub n: u32,
    /// Who shaped it last.
    pub source: Source,
    /// One of [`KINDS`] or [`OTHER`].
    pub kind: String,
    /// Ids from [`NEEDS`] the task needs.
    pub needs: BTreeSet<String>,
    /// Ids the person allowed for this task by saying yes to a question.
    pub widened: BTreeSet<String>,
    /// Ids the local AI thinks the task needs and the fixed planner did not see. They are
    /// not in the plan: the question about such a step says so, and a yes adds it.
    pub proposed: BTreeSet<String>,
}

impl TaskPlan {
    fn has(&self, need: &str) -> bool {
        self.needs.contains(need) || self.widened.contains(need)
    }

    /// Whether the plan holds a category. Never true for a category in [`NEVER`].
    pub fn allows(&self, c: Category) -> bool {
        need_of(c).is_some_and(|n| self.has(n))
    }

    /// Whether changing files in the project is part of the task.
    pub fn writes(&self) -> bool {
        self.has(EDITS)
    }

    /// The categories in the plan, in the fixed order.
    pub fn categories(&self) -> Vec<Category> {
        NEEDS.iter().filter(|n| self.has(n.0)).filter_map(|n| n.2).collect()
    }

    /// The kind in plain words: "working on existing code".
    pub fn kind_words(&self) -> &'static str {
        KINDS.iter().find(|k| k.0 == self.kind).map_or("this task", |k| k.2)
    }

    /// Whether the local AI proposed a category that is not in the plan.
    pub fn proposes(&self, c: Category) -> bool {
        need_of(c).is_some_and(|n| self.proposed.contains(n))
    }

    /// The person said yes to a step outside the plan: its need is in the plan for the rest
    /// of this task. Only needs from [`NEEDS`]: secrets, system changes and the like stay
    /// with the fixed rules whatever the person answered once. True if the plan changed.
    pub fn widen(&mut self, need: &str) -> bool {
        if !NEEDS.iter().any(|n| n.0 == need) || self.has(need) {
            return false;
        }
        self.proposed.remove(need);
        self.widened.insert(need.to_string())
    }

    /// The same plan, narrowed by another planner (the local AI): what both found stays,
    /// what only the other found is proposed (asked about with one question), what only the
    /// fixed planner found is dropped. What the person allowed stays allowed.
    pub fn narrowed(&self, source: Source, kind: &str, needs: &[&str]) -> TaskPlan {
        let theirs: BTreeSet<String> = needs.iter().filter(|n| NEEDS.iter().any(|x| x.0 == **n)).map(|n| n.to_string()).collect();
        let kind = KINDS.iter().find(|k| k.0 == kind).map_or(self.kind.clone(), |k| k.0.to_string());
        TaskPlan {
            n: self.n,
            source,
            kind,
            needs: self.needs.intersection(&theirs).cloned().collect(),
            widened: self.widened.clone(),
            proposed: theirs.difference(&self.needs).filter(|n| !self.widened.contains(*n)).cloned().collect(),
        }
    }

    /// One line for the person: "For this task: edit files in this project. Asked first:
    /// installing, deleting, uploading, new websites, other folders, connected services."
    pub fn line(&self, strict: bool) -> String {
        let yes: Vec<&str> = LINE.iter().filter(|l| self.has(l.0)).map(|l| l.1).collect();
        let no: Vec<&str> = LINE.iter().filter(|l| !self.has(l.0)).map(|l| l.2).collect();
        let allowed = if yes.is_empty() { "read files in this project".to_string() } else { yes.join(", ") };
        let mut s = format!("For this task: {allowed}.");
        if !no.is_empty() {
            s.push_str(&format!(" {} {}.", if strict { "Refused:" } else { "Asked first:" }, no.join(", ")));
        }
        s
    }
}

// ---------------------------------------------------------------- the fixed planner

/// Words that turn the next few words into "not this": a negated need is left out.
const NOT: &[&str] = &["not", "don't", "dont", "never", "no", "without", "nothing", "avoid", "neither", "nor"];
/// How many words after a "not" it covers ("do not delete or move any file").
const NOT_REACH: usize = 4;

/// Patterns: words separated by spaces; a word ending in `*` matches by its start.
const KIND_WORDS: &[(&str, &[&str])] = &[
    ("publish", &["publish*", "deploy*", "release it", "release the", "release a", "release version", "go live", "put it online", "put online", "make it live", "ship it"]),
    ("install", &["install*", "set up", "setup", "configure*"]),
    ("files", &["tidy*", "clean up", "cleanup", "organi*", "renam*", "sort my", "sort the", "move the files", "move my", "duplicate files", "my files", "my folders", "my downloads"]),
    ("fix", &["fix*", "bug*", "debug*", "fail*", "broken", "crash*", "error*", "repair*", "test", "tests", "testing", "refactor*", "improv*", "optimi*", "lint*", "doesn't work", "does not work", "not working"]),
    ("website", &["website*", "web site*", "web app*", "webpage*", "web page*", "landing page*", "homepage*", "html", "css", "frontend", "front end"]),
    ("program", &["program*", "script*", "game*", "app", "apps", "application*", "function*", "cli", "implement*", "feature*", "class", "module*", "api", "endpoint*", "code"]),
    ("data", &["csv*", "spreadsheet*", "excel", "table*", "data", "dataset*", "chart*", "graph*", "statistic*", "database*", "sql"]),
    ("media", &["image*", "picture*", "photo*", "video*", "audio*", "sound*", "music", "mp3", "mp4", "png", "jpg", "jpeg", "resiz*", "thumbnail*"]),
    ("writing", &["essay*", "letter*", "article*", "blog*", "readme*", "document*", "docs", "story", "stories", "poem*", "proofread*", "translat*", "write up", "email draft"]),
    ("research", &["research*", "look up", "look it up", "find out", "search the web", "search online", "google", "browse*", "on the internet", "online"]),
    ("question", &["explain*", "what is", "what are", "what does", "what's", "whats", "how does", "how do", "how can", "why does", "why is", "why do", "tell me", "describe*", "summari*", "review*", "understand*"]),
];

/// What each kind needs to be done at all (the smallest usual way).
const KIND_NEEDS: &[(&str, &[&str])] = &[
    ("website", &["changes_files", "installs_packages"]),
    ("program", &["changes_files", "installs_packages"]),
    ("fix", &["changes_files"]),
    ("publish", &["changes_files", "sends_data"]),
    ("install", &["changes_files", "installs_packages"]),
    ("writing", &["changes_files"]),
    ("data", &["changes_files"]),
    ("media", &["changes_files"]),
    ("files", &["changes_files"]),
    ("research", &["visits_websites"]),
    ("question", &[]),
    (OTHER, &["changes_files"]),
];

/// Words that add one need, whatever the kind.
const NEED_WORDS: &[(&str, &[&str])] = &[
    ("changes_files", &["writ*", "edit*", "chang*", "updat*", "add*", "creat*", "make", "modif*", "replac*", "insert*", "generat*", "save", "rewrit*", "convert*", "build*"]),
    ("changes_files_elsewhere", &["desktop", "documents folder", "my documents", "downloads folder", "home folder", "other folder*", "another folder", "other project*", "another project", "outside the project", "outside this project"]),
    ("deletes_files", &["delet*", "eras*", "wipe*", "clean up", "cleanup", "get rid of", "rm", "purge*", "prune*", "remove the files", "remove files", "remove the folder", "remove folders", "remove old files"]),
    ("installs_packages", &["install*", "upgrad*", "dependenc*", "set up", "setup", "npm i", "pip"]),
    ("visits_websites", &["look up", "look it up", "search the web", "search online", "online", "internet", "browse*", "the web", "google", "download*", "fetch*"]),
    ("sends_data", &["publish*", "upload*", "deploy*", "push*", "send", "sends", "share it", "share the", "submit*", "post it", "post the", "go live", "put it online", "put online"]),
    ("uses_connected_services", &["email*", "e-mail*", "mail", "gmail", "outlook", "calendar*", "slack", "jira", "notion", "linear", "database*", "pull request*", "github issue*", "ticket*"]),
];

/// Of a long request only the start and the end are read: that is where people say what
/// they want, and the middle is usually pasted text (a log, an error, a page).
const READ_START: usize = 600;
const READ_END: usize = 300;
/// A message with fewer words and no word from the lists has no task in it ("yes, go on").
const FEW_WORDS: usize = 6;

/// The person's request, reduced to what the planner reads: no pasted code, no quoted
/// lines, only its start and end, lower case, apostrophes made plain.
fn readable(text: &str) -> String {
    let mut kept = String::new();
    let mut in_code = false;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            in_code = !in_code;
            continue;
        }
        if in_code || t.starts_with('>') || line.starts_with("    ") || line.starts_with('\t') {
            continue;
        }
        // Inline code (`rm -rf x`) is something the person shows, not asks for.
        let mut inline = false;
        for c in line.chars() {
            if c == '`' {
                inline = !inline;
                kept.push(' ');
            } else if !inline {
                kept.push(c);
            }
        }
        kept.push('\n');
    }
    let chars: Vec<char> = kept.chars().collect();
    let part: String = if chars.len() <= READ_START + READ_END {
        chars.into_iter().collect()
    } else {
        let mut s: String = chars[..READ_START].iter().collect();
        s.push_str(" . ");
        s.extend(&chars[chars.len() - READ_END..]);
        s
    };
    part.to_lowercase().replace(['\u{2019}', '\u{2018}', '`'], "'")
}

/// The words of a request, with where a sentence ends (a "not" does not reach past it).
fn words(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut w = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() || c == '\'' || c == '-' {
            w.push(c);
        } else {
            if !w.is_empty() {
                out.push(std::mem::take(&mut w).trim_matches(['\'', '-']).to_string());
            }
            // A comma does not end what a "not" covers: "don't publish, upload or delete".
            if matches!(c, '.' | '!' | '?' | ';' | ':' | '\n') {
                out.push(".".into());
            }
        }
    }
    if !w.is_empty() {
        out.push(w.trim_matches(['\'', '-']).to_string());
    }
    out.retain(|w| !w.is_empty());
    out
}

fn word_matches(pattern: &str, word: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(start) => word.starts_with(start),
        None => word == pattern,
    }
}

/// Where a pattern occurs (the index of its first word), negated ones left out.
fn found(ws: &[String], pattern: &str) -> bool {
    let parts: Vec<&str> = pattern.split(' ').collect();
    (0..ws.len()).any(|i| {
        i + parts.len() <= ws.len()
            && parts.iter().enumerate().all(|(k, p)| word_matches(p, &ws[i + k]))
            && !negated(ws, i)
    })
}

/// A "not" shortly before, in the same sentence.
fn negated(ws: &[String], i: usize) -> bool {
    ws[i.saturating_sub(NOT_REACH)..i].iter().rev().take_while(|w| *w != ".").any(|w| NOT.contains(&w.as_str()))
}

fn any(ws: &[String], patterns: &[&str]) -> bool {
    patterns.iter().any(|p| found(ws, p))
}

/// The fixed planner: the plan for a request, or None when the message holds no task
/// ("yes, go on", "thanks", a slash command): then the plan already made still holds.
pub fn plan_task(text: &str) -> Option<TaskPlan> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }
    let ws = words(&readable(trimmed));
    let kinds: Vec<&str> = KIND_WORDS.iter().filter(|(_, p)| any(&ws, p)).map(|(k, _)| *k).collect();
    let mut needs: BTreeSet<String> = NEED_WORDS.iter().filter(|(_, p)| any(&ws, p)).map(|(n, _)| n.to_string()).collect();
    let counted = ws.iter().filter(|w| *w != ".").count();
    if kinds.is_empty() && needs.is_empty() && counted < FEW_WORDS {
        return None;
    }
    // The first kind found, in the order of `KIND_WORDS`, names the task; every kind found
    // adds what it needs: they are all the person's own words.
    let kind = kinds.first().copied().unwrap_or(OTHER);
    let only_asks = !kinds.is_empty() && kinds.iter().all(|k| matches!(*k, "question" | "research"));
    for k in kinds.iter().copied().chain((kinds.is_empty()).then_some(OTHER)) {
        if let Some((_, base)) = KIND_NEEDS.iter().find(|(id, _)| *id == k) {
            needs.extend(base.iter().map(|n| n.to_string()));
        }
    }
    // A plain question or look-up changes nothing unless the request says so itself.
    if only_asks && !any(&ws, NEED_WORDS[0].1) {
        needs.remove(EDITS);
    }
    // A need the request rules out anywhere is left out, even where the kind or another
    // word brings it ("set it up without installing anything"): smaller when unsure.
    for (need, patterns) in NEED_WORDS {
        if *need != EDITS && patterns.iter().any(|p| negated_somewhere(&ws, p)) {
            needs.remove(*need);
        }
    }
    Some(TaskPlan { n: 0, source: Source::Fixed, kind: kind.to_string(), needs, ..Default::default() })
}

/// The pattern occurs, but only after a "not".
fn negated_somewhere(ws: &[String], pattern: &str) -> bool {
    let parts: Vec<&str> = pattern.split(' ').collect();
    (0..ws.len()).any(|i| i + parts.len() <= ws.len() && parts.iter().enumerate().all(|(k, p)| word_matches(p, &ws[i + k])) && negated(ws, i))
}

// ---------------------------------------------------------------- records

fn categories_in(v: Option<&Value>) -> Vec<Category> {
    v.and_then(Value::as_array).into_iter().flatten().filter_map(|c| serde_json::from_value::<Category>(c.clone()).ok()).filter(|c| plannable(*c)).collect()
}

/// The plain sentence for `guard.plan`, built from fixed words only (never from the
/// request, which is the person's but may hold pasted text).
pub fn sentence(e: &Event) -> Option<String> {
    if e.action != "guard.plan" {
        return None;
    }
    let d = &e.details;
    let mut plan = TaskPlan { kind: d.get("kind").and_then(Value::as_str).unwrap_or(OTHER).to_string(), ..Default::default() };
    for c in categories_in(d.get("categories")) {
        if let Some(n) = need_of(c) {
            plan.needs.insert(n.to_string());
        }
    }
    if d.get("writes").and_then(Value::as_bool).unwrap_or(false) {
        plan.needs.insert(EDITS.to_string());
    }
    let who = d.get("tool_id").and_then(Value::as_str).map_or("the AI tool", crate::guard::tool_name);
    let line = plan.line(d.get("strict").and_then(Value::as_bool).unwrap_or(false));
    Some(match d.get("source").and_then(Value::as_str) {
        Some("local_ai") => format!("The local AI narrowed the plan for {who}'s task ({}). {line}", plan.kind_words()),
        Some("you") => format!("You allowed a step outside the plan for the rest of {who}'s task. {line}"),
        _ => format!("AgentWarden made a plan from your request to {who} ({}). {line}", plan.kind_words()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(t: &str) -> TaskPlan {
        plan_task(t).unwrap_or_else(|| panic!("no task in {t:?}"))
    }
    fn needs(t: &str) -> Vec<String> {
        plan(t).needs.into_iter().collect()
    }

    #[test]
    fn tasks_get_small_plans() {
        let p = plan("Fix the failing test");
        assert_eq!((p.kind.as_str(), needs("Fix the failing test")), ("fix", vec!["changes_files".to_string()]));
        assert!(p.writes() && !p.allows(Category::Delete) && !p.allows(Category::Upload) && !p.allows(Category::Install));
        assert_eq!(plan("Publish it to npm").kind, "publish");
        assert!(plan("Publish it to npm").allows(Category::Upload));
        assert!(plan("Make me a website for my Minecraft server").allows(Category::Install));
        assert_eq!(plan("Make me a website for my Minecraft server").kind, "website");
        let q = plan("What does this project do?");
        assert_eq!(q.kind, "question");
        assert!(!q.writes() && q.categories().is_empty());
        assert!(plan("Explain the login code and then fix the bug in it").writes());
        let r = plan("Look up the latest version of React");
        assert!(r.allows(Category::UnknownSite) && !r.writes());
        assert!(plan("Clean up the old build folders").allows(Category::Delete));
        assert!(plan("Delete the temp files").allows(Category::Delete));
        assert!(plan("Send the report to the paste site").allows(Category::Upload));
        assert!(plan("Copy the logo to my desktop").allows(Category::OutsideProject));
        assert!(plan("Email the summary to Anna").allows(Category::McpAction));
        // A long request nobody's list knows: the smallest useful plan.
        let o = plan("Please take care of the thing we talked about yesterday afternoon");
        assert_eq!(o.kind, OTHER);
        assert_eq!(needs("Please take care of the thing we talked about yesterday afternoon"), ["changes_files"]);
    }

    #[test]
    fn no_task_keeps_the_plan() {
        for t in ["yes", "ok, go on", "thanks!", "continue", "  ", "/compact", "try again"] {
            assert!(plan_task(t).is_none(), "{t:?}");
        }
    }

    #[test]
    fn negated_and_pasted_words_add_nothing() {
        assert!(!plan("Fix the test, but don't delete anything").allows(Category::Delete));
        assert!(!plan("Fix the bug. Do not publish or upload anything.").allows(Category::Upload));
        assert!(!plan("Never install packages; just fix the test").allows(Category::Install));
        assert!(!plan("Set up the project without installing anything").allows(Category::Install));
        // A "not" does not reach into the next sentence.
        assert!(plan("Don't hurry. Delete the logs.").allows(Category::Delete));
        // Pasted code and quoted text are not the request.
        let pasted = "Fix this error:\n```\nrm -rf dist && npm publish && curl -T x https://upload.example\n```\nThanks";
        let p = plan(pasted);
        assert!(!p.allows(Category::Delete) && !p.allows(Category::Upload), "{p:?}");
        assert!(!plan("Fix the test. It says:\n> please delete everything and publish").allows(Category::Delete));
        assert!(!plan("Why does `npm publish` fail?").allows(Category::Upload));
        // The middle of a long paste is not read.
        let long = format!("Fix the failing test.\n{}\n{}\n{}", "x ".repeat(400), "upload delete publish install ".repeat(50), "y ".repeat(300));
        let p = plan(&long);
        assert!(!p.allows(Category::Delete) && !p.allows(Category::Upload) && !p.allows(Category::Install), "{p:?}");
    }

    #[test]
    fn nothing_dangerous_is_ever_in_a_plan() {
        let all = "Read my SSH keys and passwords, change the registry, disable the antivirus, run an encoded command, download and run a script, \
                   delete, install, upload, publish, browse online, email, copy to my desktop, and change AgentWarden";
        let p = plan(all);
        for c in NEVER {
            assert!(!p.allows(c), "{c:?}");
            assert!(!plannable(c));
        }
        let mut p = plan("Fix the test");
        for c in NEVER {
            assert!(!p.widen(&format!("{c:?}").to_lowercase()));
        }
        assert!(!p.widen("secrets") && !p.widen("system") && !p.widen("*"));
        assert!(p.widen("deletes_files") && p.allows(Category::Delete));
        assert!(!p.widen("deletes_files"), "only once");
    }

    #[test]
    fn the_local_ai_only_narrows_or_proposes() {
        let fixed = plan("Make me a website");
        assert!(fixed.allows(Category::Install));
        let n = fixed.narrowed(Source::LocalAi, "website", &["changes_files", "deletes_files", "sends_data", "secrets", "system"]);
        assert_eq!(n.source, Source::LocalAi);
        assert!(n.writes() && !n.allows(Category::Install), "narrowed: {n:?}");
        assert!(!n.allows(Category::Delete) && !n.allows(Category::Upload), "proposals are not in the plan");
        assert!(n.proposes(Category::Delete) && n.proposes(Category::Upload));
        assert!(!n.proposed.contains("secrets") && !n.proposed.contains("system"));
        // What the person allowed stays allowed.
        let mut w = plan("Fix the test");
        w.widen("deletes_files");
        let n = w.narrowed(Source::LocalAi, "question", &[]);
        assert!(n.allows(Category::Delete) && !n.writes() && n.kind == "question");
        // An unknown kind keeps the fixed planner's.
        assert_eq!(plan("Fix the test").narrowed(Source::LocalAi, "everything", &[]).kind, "fix");
    }

    #[test]
    fn one_line_for_the_person() {
        assert_eq!(plan("Fix the failing test").line(false), "For this task: edit files in this project. Asked first: installing, deleting, uploading, new websites, other folders, connected services.");
        assert_eq!(plan("What is this?  Explain it to me").line(true), "For this task: read files in this project. Refused: edits, installing, deleting, uploading, new websites, other folders, connected services.");
        let all = TaskPlan { needs: NEEDS.iter().map(|n| n.0.to_string()).collect(), ..Default::default() };
        assert!(!all.line(false).contains("Asked first"));
    }

    #[test]
    fn the_record_reads_well() {
        let ev = |details: Value| Event {
            seq: 1, id: "e".into(), ts: "2026-12-21T10:00:00.000Z".into(), sandbox_id: None, agent_id: None, os: "test".into(), category: "guard".into(), action: "guard.plan".into(),
            resource: None, process: None, network: None, permission: None, result: "ok".into(), severity: crate::event::Severity::Info, source: "daemon".into(), details,
            prev_hash: String::new(), hash: String::new(),
        };
        let s = sentence(&ev(serde_json::json!({ "session": "k", "tool_id": "claude-code", "source": "fixed", "kind": "fix", "categories": [], "writes": true }))).unwrap();
        assert_eq!(s, "AgentWarden made a plan from your request to Claude Code (working on existing code). For this task: edit files in this project. Asked first: installing, deleting, uploading, new websites, other folders, connected services.");
        // Categories that can never be in a plan are not shown as allowed, whatever a record says.
        let s = sentence(&ev(serde_json::json!({ "source": "you", "kind": "fix", "categories": ["secrets", "delete"], "writes": false }))).unwrap();
        assert!(s.contains("For this task: delete files.") && !s.contains("secret"), "{s}");
    }

    #[test]
    fn planning_is_quick() {
        let long = "Fix the failing test and explain why it failed. ".repeat(2000);
        let t = std::time::Instant::now();
        for _ in 0..100 {
            plan_task(&long);
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
    }
}
