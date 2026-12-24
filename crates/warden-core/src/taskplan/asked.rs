//! The question about installs that are no usual work on a project, and what a yes to it covers: the
//! packages it names, or this very command. Not every other install.
use std::collections::HashSet;

use super::EDITS;
use crate::event::Severity;
use crate::guard::{named, Finding};
use crate::packages::{self, Named};

/// What an install is to the plan of a task that does not speak of installs.
#[derive(Debug, Clone, PartialEq)]
pub enum Judged {
    /// Part of any work on the project: no question.
    Usual,
    /// Nothing comes in. A tool the project has changes its files, in a task that only asks something.
    Changes,
    /// Nothing comes in: the project has this program. What it does is not known here.
    Own(String),
    /// Usual but for these packages, which AgentWarden does not know.
    Unknown(Vec<Named>),
    /// Anything else.
    Other,
}

/// The question about the installs of one action.
#[derive(Debug, Clone, PartialEq)]
pub struct Asked<'a> {
    /// The first of them.
    pub finding: &'a Finding,
    /// The packages AgentWarden does not know, in a sentence (empty: it knows all it can name).
    pub unknown: String,
    /// What a yes covers, for the question's key: `npm:left-pad`, or `cmd:` and a number for this
    /// command. With a ":", so it is never taken for a kind of step.
    pub parts: Vec<String>,
    /// The same for the person: "this package is allowed for the rest of this task".
    pub covers: &'static str,
}

/// More names than this, or longer ones, do not fit in one sentence: a yes then covers the command.
const MAX_NAMED: usize = 6;
const MAX_NAMES: usize = 200;

/// Puts the installs of one action into one question. None: nothing is left to ask. `said`: the parts
/// the person said yes to in this task. `this_command`: the part for the command as it is now; true
/// when it may bring in what a list names, and that is to be a part of it.
pub fn asked<'a>(judged: impl IntoIterator<Item = (&'a Finding, Judged)>, said: &HashSet<String>, this_command: impl FnOnce(bool) -> String) -> Option<Asked<'a>> {
    let (mut first, mut names, mut others): (Option<&Finding>, Vec<Named>, Vec<&Finding>) = (None, vec![], vec![]);
    let (mut changes, mut own): (Vec<&Finding>, Vec<String>) = (vec![], vec![]);
    for (f, j) in judged {
        match j {
            Judged::Usual => continue,
            Judged::Changes => changes.push(f),
            Judged::Own(name) => {
                others.push(f);
                own.push(name);
            }
            Judged::Unknown(new) => names.extend(new.into_iter().filter(|n| !said.contains(&n.id()))),
            Judged::Other => others.push(f),
        }
        first.get_or_insert(f);
    }
    let finding = first?;
    if names.is_empty() && others.is_empty() && !changes.is_empty() {
        return (!said.contains(EDITS)).then(|| Asked { finding, unknown: String::new(), parts: vec![EDITS.into()], covers: "it is allowed for the rest of this task" });
    }
    others.extend(changes);
    let mut seen = HashSet::new();
    names.retain(|n| seen.insert(n.id()));
    if others.is_empty() && names.len() <= MAX_NAMED && names.iter().map(|n| n.name.len()).sum::<usize>() <= MAX_NAMES {
        if names.is_empty() {
            return None;
        }
        let alone = packages::named_in(&finding.target) == names;
        let covers = if names.len() == 1 { "this package is allowed for the rest of this task" } else { "these packages are allowed for the rest of this task" };
        return Some(Asked { finding, unknown: packages::unknown_words(&names, alone), parts: names.iter().map(Named::id).collect(), covers });
    }
    let list = others.iter().any(|f| f.severity == Severity::Low && f.what.starts_with(['i', 'u'])) || others.is_empty();
    let part = this_command(list);
    if said.contains(&part) {
        return None;
    }
    let covers = if list { "this command is allowed for the rest of this task, until the list of packages changes" } else { "this command is allowed for the rest of this task" };
    let unknown = match own.first() {
        Some(one) if own.len() == others.len() && own.iter().all(|n| n == one) => format!("This project has {}, so nothing is installed. AgentWarden does not know what it does here.", named(one, 60)),
        _ => packages::unknown_in(&others.first().unwrap_or(&finding).target),
    };
    Some(Asked { finding, unknown, parts: vec![part], covers })
}

impl Asked<'_> {
    /// Nothing is installed: it is the question about changing the project's files.
    pub fn only_edits(&self) -> bool {
        self.parts == [EDITS]
    }
}

/// The kinds of steps the parts of a question's key stand for, each once: "install" for a package.
pub fn kinds<'a>(parts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut all: Vec<String> = vec![];
    for part in parts {
        let kind = if part.contains(':') { "install" } else { part };
        if !all.iter().any(|x| x == kind) {
            all.push(kind.to_string());
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::Category;
    use crate::packages::Registry::*;

    fn install(target: &str, what: &str) -> Finding {
        Finding { category: Category::Install, severity: Severity::Low, what: what.into(), target: target.into() }
    }

    fn unknown(names: &[&str]) -> Judged {
        Judged::Unknown(names.iter().map(|n| Named { registry: Npm, name: n.to_string() }).collect())
    }

    #[test]
    fn a_yes_covers_what_the_question_named() {
        let (one, two) = (install("npm i ours", "install a new package (ours)"), install("npm i a b", "install new packages (a, b)"));
        let none = HashSet::new();
        let by_name = |j: Vec<(&'static str, Judged)>, said: &HashSet<String>| {
            let f: Vec<Finding> = j.iter().map(|(t, _)| install(t, "install new packages")).collect();
            asked(f.iter().zip(j.into_iter().map(|(_, j)| j)), said, |_| panic!("by name")).map(|a| (a.unknown, a.parts.join("+"), a.covers))
        };
        assert_eq!(by_name(vec![("npm i zod", Judged::Usual)], &none), None);
        let (words, parts, covers) = by_name(vec![("npm i ours", unknown(&["ours"]))], &none).unwrap();
        assert_eq!((words.as_str(), parts.as_str(), covers), ("AgentWarden does not know this package. Check the name before you say yes.", "npm:ours", "this package is allowed for the rest of this task"));
        // Named when there is more in the command, or when only a list names it.
        for c in ["npm i ours zod", "npm install"] {
            assert_eq!(by_name(vec![(c, unknown(&["ours"]))], &none).unwrap().0, "AgentWarden does not know \"ours\". Check the name before you say yes.");
        }
        let (words, parts, covers) = by_name(vec![("npm i zod", Judged::Usual), ("npm i a b", unknown(&["a", "b"])), ("npm i b c", unknown(&["b", "c"]))], &none).unwrap();
        assert_eq!((words.as_str(), parts.as_str(), covers), ("AgentWarden does not know \"a\", \"b\" and \"c\". Check the names before you say yes.", "npm:a+npm:b+npm:c", "these packages are allowed for the rest of this task"));
        // Said yes to before: only what is new.
        let said: HashSet<String> = ["npm:a".to_string(), "npm:b".to_string()].into();
        assert_eq!(by_name(vec![("npm i a b", unknown(&["a", "b"]))], &said), None);
        assert_eq!(by_name(vec![("npm i a b c", unknown(&["a", "b", "c"]))], &said).unwrap().1, "npm:c");
        // No plain list of names: this command, and the names AgentWarden does not know are said all the same.
        let a = asked([(&one, Judged::Other), (&two, unknown(&["a", "b"]))], &none, |list| format!("cmd:{list}")).unwrap();
        assert_eq!((a.unknown.as_str(), a.parts, a.covers), ("AgentWarden does not know this package. Check the name before you say yes.", vec!["cmd:true".to_string()], "this command is allowed for the rest of this task, until the list of packages changes"));
        let tool = install("npx prisma migrate reset", "run prisma with npx");
        let a = asked([(&tool, Judged::Other)], &none, |list| format!("cmd:{list}")).unwrap();
        assert_eq!((a.unknown.as_str(), a.parts, a.covers), ("", vec!["cmd:false".to_string()], "this command is allowed for the rest of this task"));
        assert_eq!(asked([(&tool, Judged::Other)], &["cmd:false".to_string()].into(), |list| format!("cmd:{list}")), None);
        // Nothing comes in: the project has the tool, and it changes files.
        let (write, light) = (install("npx prettier --write src", "run prettier with npx"), install("npx lighthouse http://localhost:3000", "run lighthouse with npx"));
        let a = asked([(&tool, Judged::Usual), (&write, Judged::Changes)], &none, |_| panic!("no install")).unwrap();
        assert_eq!((a.finding, a.unknown.as_str(), a.parts.join("+"), a.only_edits()), (&write, "", EDITS.to_string(), true));
        assert_eq!(asked([(&write, Judged::Changes)], &[EDITS.to_string()].into(), |_| panic!("said yes")), None);
        let a = asked([(&write, Judged::Changes), (&one, unknown(&["ours"]))], &none, |list| format!("cmd:{list}")).unwrap();
        assert_eq!((a.parts.join("+"), a.only_edits()), ("cmd:false".to_string(), false));
        // Or it is a program that can do anything.
        let a = asked([(&light, Judged::Own("lighthouse".into()))], &none, |list| format!("cmd:{list}")).unwrap();
        assert_eq!((a.unknown.as_str(), a.parts.join("+"), a.covers), ("This project has lighthouse, so nothing is installed. AgentWarden does not know what it does here.", "cmd:false".to_string(), "this command is allowed for the rest of this task"));
        // More names than a person can check in one sentence.
        let many: Vec<String> = (0..9).map(|i| format!("ours-{i}")).collect();
        let a = asked([(&one, unknown(&many.iter().map(String::as_str).collect::<Vec<_>>()))], &none, |list| format!("cmd:{list}")).unwrap();
        assert_eq!(a.parts, ["cmd:true"]);
    }

    #[test]
    fn the_record_names_the_kind_of_step() {
        assert_eq!(kinds(["delete", "npm:a", "cmd:12", "upload"]), ["delete", "install", "upload"]);
        assert!(crate::taskplan::plannable(Category::Install), "\"install\" is that category's id");
    }
}
