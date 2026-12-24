//! Deletes: what a command would delete, worked out from the action alone.
//!
//! [`plan`] reads an action with the same parser Guard mode's checks use, so chains,
//! `cmd /c`, `powershell -Command`, `bash -c`, `cd`, `xargs` and quoting are understood the
//! same way. It lists what the action names: paths, patterns and folders; git commands that
//! throw work away; and what cannot be worked out from the text (a variable, a folder that
//! is only known when the command runs). Nothing here touches the disk: the daemon looks the
//! targets up (through `fsafe`, with a time limit and an entry cap), saves what it can, and
//! fills in a [`Scope`], whose [`Scope::line`] is the sentence on the one question.
use serde::{Deserialize, Serialize};

pub mod dos;

use crate::guard::{clip, command_words, hide_secrets, named, quoted, Action, Context, GuardConfig, Sh, Words};

/// Said of names that do not lead back to the files they were taken from (`ls x | xargs rm`).
pub const FROM_A_LIST: &str = "which files the names in the list lead to";

/// Targets kept for one action. More than that are not looked up, and that is a question.
pub const MAX_TARGETS: usize = 1_000;

/// One thing an action deletes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Target {
    /// Absolute, lower case, forward slashes (the form Guard mode compares paths in). Any part
    /// may be a pattern (`*`, `?`, `[...]`).
    pub path: String,
    /// The same path in the letter case the command wrote it (what to open on Linux, where
    /// `New.txt` and `new.txt` are two files); empty when that cannot be said.
    pub named: String,
    /// A folder goes with everything in it.
    pub recursive: bool,
    /// The last part is a name looked for in every folder below the rest (`find -name`, `del /s`).
    pub deep: bool,
    /// A folder named loses the files directly in it (`del folder`).
    pub contents: bool,
    /// The command picks among the matches by more than their names (`find -mtime`,
    /// `Remove-Item -Exclude`, `robocopy /mir`): what is counted is the most it can delete.
    pub at_most: bool,
    /// Written with a slash at the end (`rm -rf link/`): a link there is gone through.
    pub through: bool,
    /// It goes on through the links it comes to, too (`find -L`).
    pub links: bool,
    /// Where the way to it is no folder, it is a name that is looked for in every folder below
    /// (`Get-ChildItem x.txt -Recurse`).
    pub below: bool,
    /// Windows' own file system reads the pattern (cmd, PowerShell's `-Filter`): see [`dos::takes`].
    pub dos: bool,
    /// Given to `ls`, which prints of a folder what is in it, without the folder: a file here goes;
    /// of a folder nobody can say which files the names lead to.
    pub opens: bool,
    /// A file whose name holds one of these signs does not go under its own name (`xargs rm` cuts
    /// it at a blank, and what comes of that can be another file's name).
    pub breaks: String,
    /// It goes besides what the command names: the shell takes a path without quotes apart at the
    /// blank in a folder's name. In `C:\\code\\my shop`, `rm -rf $PWD/old` takes `C:\\code\\my`.
    pub apart: bool,
    /// Of these: zsh, which takes no variable apart, leaves it where it is.
    pub but_zsh: bool,
    /// Of these: it is moved away, not deleted, into this folder (empty: not known).
    pub moved: Option<String>,
}

/// A git command that throws away work that was never committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Discard {
    /// `git reset --hard`: every change in the whole repository.
    Reset,
    /// `git clean -f`: files git does not track.
    Clean,
    /// `git checkout .`, `git checkout -- file`, `git restore file`: changes to those files.
    Checkout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitDiscard {
    pub kind: Discard,
    /// Where git runs (`-C`, a `cd` before it, or the tool's folder). None: not known.
    pub folder: Option<String>,
    /// The files and folders it is limited to; empty: all of `folder` (for `Reset`: the repository).
    pub paths: Vec<String>,
}

/// What an action deletes, as far as its text says.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    pub targets: Vec<Target>,
    /// What could not be worked out, as written (shortened, secrets hidden).
    pub unclear: Vec<String>,
    pub git: Vec<GitDiscard>,
    /// Some of it is named by what came through a pipe.
    pub piped: bool,
    /// It takes files that are worth a copy, though the delete is no finding (`rm *.bak`).
    pub quiet: bool,
    /// Which of the targets were named again: the command that does that can take more of them
    /// (`rm *.log; find . -name '*.log' -delete`).
    again: Vec<usize>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty() && self.unclear.is_empty() && self.git.is_empty()
    }

    /// A path a delete names, in normal form. One whose folder is not known is unclear.
    /// `named`: the same in the letter case it was written, when that is known.
    /// False: there are more of them than are looked up.
    pub(crate) fn target(&mut self, path: &str, named: Option<String>, recursive: bool, raw: &str) -> bool {
        if !crate::guard::paths::is_absolute(path) {
            self.unclear(raw);
            return true;
        }
        if self.targets.len() >= MAX_TARGETS {
            self.unclear("and more files than AgentWarden looks up for one command");
            return false;
        }
        let named = named.filter(|n| n.to_lowercase() == path).unwrap_or_default();
        let bare = raw.trim().trim_matches(['"', '\'']);
        let through = bare.ends_with(['/', '\\']) || bare.ends_with("/.") || bare.ends_with("\\.");
        let t = Target { path: path.to_string(), named, recursive, through, ..Default::default() };
        match self.targets.iter().position(|x| *x == t) {
            None => self.targets.push(t),
            Some(k) if self.again.len() < 20 * MAX_TARGETS => self.again.push(k),
            Some(_) => {
                self.unclear("and more files than AgentWarden looks up for one command");
                return false;
            }
        }
        true
    }

    pub(crate) fn unclear(&mut self, raw: &str) {
        let raw = clip(&hide_secrets(raw), 120);
        if self.unclear.len() < 8 && !self.unclear.contains(&raw) {
            self.unclear.push(raw);
        }
    }

    /// Whether `t` is among what the command names, with as much of it.
    pub(crate) fn takes(&self, t: &Target) -> bool {
        self.targets.iter().any(|x| x.path == t.path && x.recursive >= t.recursive && x.contents >= t.contents)
    }

    /// What the same command takes besides where its shell takes a path apart ([`Target::apart`]),
    /// and what of it goes in zsh.
    pub(crate) fn besides(&mut self, there: Vec<Target>, in_zsh: &[Target]) {
        for t in there {
            if self.targets.len() < MAX_TARGETS {
                let but_zsh = !in_zsh.iter().any(|z| z.path == t.path);
                self.targets.push(Target { apart: true, but_zsh, at_most: true, breaks: String::new(), ..t });
            }
        }
    }

    /// The targets added since `from` get `f` applied (a `find` makes its matches deep).
    pub(crate) fn mark_since(&mut self, from: (usize, usize), f: impl Fn(&mut Target)) {
        self.targets.iter_mut().skip(from.0).for_each(&f);
        let mut again = self.again.get(from.1..).unwrap_or_default().to_vec();
        again.sort_unstable();
        again.dedup();
        for k in again {
            let mut t = self.targets[k].clone();
            f(&mut t);
            if !self.targets.contains(&t) {
                self.targets.push(t);
            }
        }
    }

    /// Where the targets of the next command begin, for [`Self::mark_since`].
    pub(crate) fn here(&self) -> (usize, usize) {
        (self.targets.len(), self.again.len())
    }
}

/// What the action deletes, from its text alone.
pub fn plan(action: &Action, cfg: &GuardConfig, ctx: &Context) -> Plan {
    crate::guard::inspect(action, cfg, ctx).deletes
}

/// Whether a line's deletes come before everything else it runs (a `cd` aside). Otherwise
/// what runs first could put another file under a name that was looked up before the line ran
/// (`mv shop.db old.log && rm old.log`).
pub fn deletes_first(tool: &str, command: &str) -> bool {
    let cmds = command_words(command, Sh::guess(tool, command));
    let is = |c: &Words, list: &[&str]| {
        c.words.first().is_some_and(|w| list.contains(&w.rsplit(['/', '\\']).next().unwrap_or(w).to_lowercase().trim_end_matches(".exe")))
    };
    // `git restore a.js`: the changes go. Where git works must be plain (no `GIT_DIR=x`, no `-C x`).
    let restores = |c: &Words| is(c, &["git"]) && c.env.is_empty() && (c.words.get(1).is_some_and(|w| w == "restore") || (c.words.get(1).is_some_and(|w| w == "checkout") && c.words.get(2).is_some_and(|w| w == "--")));
    let deletes = |c: &Words| is(c, &["rm", "del", "erase", "unlink", "remove-item", "ri"]) || restores(c);
    cmds.iter().rposition(deletes).is_some_and(|last| cmds[..last].iter().all(|c| deletes(c) || is(c, &["cd", "chdir", "pushd", "set-location", "push-location", "sl"])))
}

/// Whether a part of a path is a pattern.
pub fn is_pattern(part: &str) -> bool {
    part.contains(['*', '?', '['])
}

/// Whether a name on disk matches one part of a target (compared in lower case). A pattern
/// also matches a name that is written exactly like it: a quoted `*` is a name in Bash.
pub fn part_matches(part: &str, name: &str) -> bool {
    let name = name.to_lowercase();
    let same = |part: &str, name: &str| name == part || (is_pattern(part) && crate::guard::paths::glob(part, name));
    // Without a language set, as in Claude Code's Git Bash, a shell compares bytes: `??.txt` takes
    // `ñ.txt` there, and `?.txt` does where it compares letters.
    let bytes = |s: &str| s.bytes().map(char::from).collect::<String>();
    // (zsh turns the names it reads into this form, the Bash of a Mac takes them as they are.)
    same(part, &name)
        || (cfg!(target_os = "macos") && !name.is_ascii() && same(&composed(part), &composed(&name)))
        || (is_pattern(part) && !name.is_ascii() && crate::guard::paths::glob(&bytes(part), &bytes(&name)))
}

/// [`part_matches`], for a pattern the command wrote as `written`. A class that leaves out letters
/// leaves out only the small or only the capital ones: `[!a-z]*` takes `README.md`. `None`: how it
/// was written is not known, so such a class takes any sign.
pub fn part_matches_as(part: &str, written: Option<&str>, name: &str) -> bool {
    use crate::guard::paths::{any_for_left_out, glob};
    let left_out = part.contains("[!") || part.contains("[^");
    part_matches(part, name)
        || (left_out && written.map_or_else(|| part_matches(&any_for_left_out(part), name), |w| glob(w, name)))
        // `rm '[id]'*`, `del [id]*`: the brackets can be part of the name.
        || (part.contains('[') && part_matches(&part.replace('[', "[[]"), name))
}

/// A name in the form names are compared in. A Mac takes an accented letter written as one
/// character for the same as a letter with its accent: a tool writes the first, the Finder
/// the second.
pub fn composed(name: &str) -> std::borrow::Cow<'_, str> {
    #[cfg(target_os = "macos")]
    if !name.is_ascii() {
        return icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(name);
    }
    name.into()
}

/// Folder names that a command rebuilds wherever they are (outside a project too), so a
/// copy of them is not worth the room.
/// Not `.gradle`: in the home folder it holds `gradle.properties`, with signing passwords.
const REBUILT_ANYWHERE: &[&str] = &["node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache", ".nyc_output"];

/// Whether a folder of this name is left out of the count and the copies: inside the project
/// every folder Guard mode counts as rebuilt by a command (`target`, `dist`, `build`, ...),
/// elsewhere only names nobody gives a folder of their own.
pub fn rebuilt_folder(name: &str, in_project: bool) -> bool {
    let n = name.to_lowercase();
    REBUILT_ANYWHERE.contains(&n.as_str()) || (in_project && crate::guard::paths::is_junk_dir_name(&n))
}

/// Why some of what a delete hits cannot be saved first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    TooBig,
    Secret,
    Link,
    Cloud,
    NotLocal,
    /// A folder that AgentWarden may not look into: what is in it is not known.
    Closed,
    SessionFull,
    DiskFull,
    /// The folder AgentWarden keeps its copies in cannot be written.
    NoFolder,
    TooMany,
    /// The copy failed for the file itself (another program holds it, no right to read it).
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lost {
    pub why: Why,
    pub files: u64,
    pub bytes: u64,
}

/// Why counting stopped before the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    /// The time limit for looking was reached.
    Time,
    /// The entry cap was reached.
    Entries,
}

/// What a delete would really hit on disk, and what of it AgentWarden saves first.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scope {
    /// Files that would go (rebuilt folders left out).
    pub files: u64,
    pub bytes: u64,
    /// "in Documents", "in this project".
    pub place: String,
    /// Files saved first (or saved earlier in the session).
    pub saved: u64,
    /// What cannot be saved, by reason.
    pub lost: Vec<Lost>,
    /// Counting stopped early: the numbers are "at least".
    pub stopped: Option<Stop>,
    /// The limits that applied, for the sentence.
    pub limit_entries: u64,
    pub limit_ms: u64,
    pub limit_saved: u64,
    /// What could not be worked out.
    pub unclear: Vec<String>,
    /// Rebuilt folders that were left out ("node_modules").
    pub rebuilt: Vec<String>,
    pub at_most: bool,
    /// A git command throws away work: what was counted are the files changed since the session started.
    pub git: bool,
    /// It only does that to files it names one by one (`git restore a.js`): each of them was
    /// counted, whenever it was changed.
    pub named: bool,
    /// The person turned copies off.
    pub copies_off: bool,
    /// Links among what it deletes (not counted as files: a link holds no data of its own).
    pub links: u64,
    /// Where what lies behind those links is ("in your home folder"), when the delete may go
    /// through them (`rm -rf link/`, `Remove-Item link -Recurse`).
    pub behind: Vec<String>,
    /// Places the command names that are not there now (nothing of them is lost).
    pub missing: u64,
    /// What goes besides, because the path has a blank and no quotes ([`Target::apart`]).
    pub apart: Vec<String>,
    /// The same for what is moved away.
    pub moved: Vec<String>,
}

impl Scope {
    /// Everything it hits is saved first: nothing lost, counting not stopped, nothing that
    /// could not be worked out, and no git work from before the session (saved only for a file
    /// that is named). Where no file was found there is nothing to put back, and no promise.
    pub fn can_undo(&self) -> bool {
        (self.files > 0 || !self.rebuilt.is_empty()) && self.lost.is_empty() && self.stopped.is_none() && !self.copies_off && self.unclear.is_empty() && (!self.git || self.named) && self.behind.is_empty()
    }

    /// The delete loses something AgentWarden cannot put back: worth a question in every
    /// profile. Not for a git command whose project is too big to look through (that would
    /// ask about every `git checkout .` there), nor when the person turned copies off. And it takes
    /// something that nobody meant: that is asked about in any case.
    pub fn asks(&self) -> bool {
        self.takes_more() || (!self.copies_off && (!self.lost.is_empty() || (self.stopped.is_some() && !self.git)))
    }

    /// It takes more than what the command names, because of a blank in a path.
    pub fn takes_more(&self) -> bool {
        !(self.apart.is_empty() && self.moved.is_empty())
    }

    /// Files that were to be saved first, and in the end could not be.
    pub fn not_saved(&mut self, files: u64) {
        self.saved = self.saved.saturating_sub(files);
        match self.lost.iter_mut().find(|l| l.why == Why::Error) {
            Some(l) => l.files += files,
            None => self.lost.push(Lost { why: Why::Error, files, bytes: 0 }),
        }
    }

    fn reasons(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .lost
            .iter()
            .map(|l| {
                let n = l.files;
                let some = |one: &str, many: &str| if n == 1 { format!("1 {one}") } else { format!("{} {many}", thousands(n)) };
                match l.why {
                    Why::TooBig => some("file is larger than 20 MB", "files are larger than 20 MB"),
                    Why::Secret => some("file holds secrets, which are never copied", "files hold secrets, which are never copied"),
                    Why::Link => some("is a link, which is not copied", "are links, which are not copied"),
                    Why::Cloud => some("is kept in the cloud, not on this PC", "are kept in the cloud, not on this PC"),
                    Why::NotLocal => some("is not on this PC's own disk", "are not on this PC's own disk"),
                    Why::Closed => some("folder could not be looked into", "folders could not be looked into"),
                    Why::SessionFull => "this session's copies would pass 500 MB".into(),
                    Why::DiskFull => "there is not enough free disk space for the copies".into(),
                    Why::NoFolder => "the folder it keeps copies in cannot be written".into(),
                    Why::TooMany => format!("it saves at most {} files for one command", thousands(self.limit_saved)),
                    Why::Error => some("file could not be copied", "files could not be copied"),
                }
            })
            .collect();
        match self.stopped {
            Some(Stop::Entries) => v.push(format!("it stopped counting after {} files and folders", thousands(self.limit_entries))),
            Some(Stop::Time) => v.push(format!("it stopped counting after {}", duration(self.limit_ms))),
            None => {}
        }
        if self.copies_off {
            v.push("copies are turned off in Guard mode's settings".into());
        }
        v
    }

    /// One plain sentence or two for the question; None when there is nothing to say.
    pub fn line(&self) -> Option<String> {
        let mut out = vec![];
        for (what, takes, away) in [(&self.apart, "deletes", ""), (&self.moved, "moves", " away")] {
            if !what.is_empty() {
                let mut names: Vec<String> = what.iter().take(3).map(|n| quoted(n, 120)).collect();
                names.extend(what.len().checked_sub(4).map(|n| format!("{} more", n + 1)));
                out.push(format!("This also {takes} {}{away}, because the path has a blank and no quotes around it.", list(&names)));
            }
        }
        let links = match self.links {
            0 => String::new(),
            1 => "1 link".into(),
            n => format!("{} links", thousands(n)),
        };
        // What is in a folder that could not be looked into comes on top of what was counted.
        let closed = self.lost.iter().any(|l| l.why == Why::Closed);
        let amount = match self.files {
            // Only links, which hold no data of their own.
            0 if !self.git && !links.is_empty() => links.clone(),
            // Only what could not be looked at (a network share, a folder where counting stopped at once).
            0 if !self.git => "files".to_string(),
            _ => {
                let lead = if self.stopped.is_some() || closed { "at least " } else if self.at_most { "up to " } else { "" };
                let and = if links.is_empty() || self.git { String::new() } else { format!(" and {links}") };
                format!("{lead}{}{and}", count_and_size(self.files, self.bytes))
            }
        };
        let place = if self.place.is_empty() { String::new() } else { format!(" {}", self.place) };
        let rebuilt: Vec<String> = self.rebuilt.iter().map(|n| named(n, 60)).collect();
        let left_out = match rebuilt.len() {
            0 => String::new(),
            1 => format!(" ({} is left out: a command can rebuild it)", rebuilt[0]),
            _ => format!(" ({} are left out: a command can rebuild them)", list(&rebuilt)),
        };
        let reasons = self.reasons();
        if self.git && !self.named {
            let none = self.files == 0 && self.stopped.is_none();
            let changed = match none {
                true if closed => "No file that AgentWarden could see changed since this session started".to_string(),
                true => "No file here changed since this session started".to_string(),
                false => format!("{amount} changed since this session started"),
            };
            let saved = if none && !closed {
                format!("{changed}; changes from before it that were never committed cannot be saved.")
            } else if reasons.is_empty() {
                format!("{changed}{place}{left_out}: AgentWarden saves them first, so Undo can put them back. Changes from before this session that were never committed cannot be saved.")
            } else {
                format!("{changed}{place}{left_out}, and AgentWarden cannot undo this: {}. Changes from before this session that were never committed cannot be saved either.", list(&reasons))
            };
            out.push(format!("It throws away work git has not committed. {saved}"));
        } else if self.files > 0 || !self.lost.is_empty() || self.stopped.is_some() {
            let deletes = if self.git { "throws away what git has not committed in" } else { "deletes" };
            if reasons.is_empty() && !self.unclear.is_empty() {
                // (Others can go as well: no promise that everything comes back.)
                out.push(format!("It {deletes} {amount}{place}{left_out}. AgentWarden saves these first."));
            } else if reasons.is_empty() {
                out.push(format!("It {deletes} {amount}{place}{left_out}. AgentWarden saves them first, so Undo can put them back."));
            } else {
                let saved = match self.saved {
                    0 => String::new(),
                    n if n == self.files && !closed => String::new(),
                    n => format!(" It saves the other {} first.", thousands(n)),
                };
                out.push(format!("It {deletes} {amount}{place}{left_out}, and AgentWarden cannot undo this: {}.{saved}", list(&reasons)));
            }
        } else if !rebuilt.is_empty() && self.unclear.is_empty() {
            out.push(format!("It deletes only folders a command can rebuild ({}).", list(&rebuilt)));
        }
        if !self.behind.is_empty() {
            let (it, places) = if self.links == 1 { ("it", self.behind[0].clone()) } else { ("them", list(&self.behind)) };
            out.push(format!("What lies behind {it} ({places}) may be deleted too; it is not counted or saved."));
        }
        if !self.unclear.is_empty() {
            let what = self.unclear.iter().map(|u| quoted(u, usize::MAX)).collect::<Vec<_>>();
            let also = if out.is_empty() { "this deletes" } else { "else it deletes" };
            out.push(format!("AgentWarden could not work out what {also}: {} is only known when the command runs, so nothing of it is counted or saved.", list(&what)));
        }
        (!out.is_empty()).then(|| out.join(" "))
    }

    /// What a "yes" to the question covers: these targets, this session.
    pub fn key(plan: &Plan) -> String {
        let more = |t: &Target| if t.links || t.below || t.opens { format!("{}{}{}", t.links as u8, t.below as u8, t.opens as u8) } else { String::new() };
        let mut parts: Vec<String> = plan.targets.iter().map(|t| format!("{}|{}{}{}{}", t.path, t.recursive as u8, t.deep as u8, t.contents as u8, more(t))).collect();
        parts.extend(plan.git.iter().map(|g| format!("git:{:?}:{}:{}", g.kind, g.folder.clone().unwrap_or_default(), g.paths.join(","))));
        parts.sort();
        format!("unsaved:{:016x}", fnv(&parts.join("\n")))
    }
}

/// A short, stable fingerprint (FNV-1a).
fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
}

/// "a, b and c".
fn list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// 1243 → "1,243".
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// "310 MB", "4.2 KB", "1 byte".
pub fn size(n: u64) -> String {
    const UNITS: [(&str, f64); 3] = [("GB", 1024.0 * 1024.0 * 1024.0), ("MB", 1024.0 * 1024.0), ("KB", 1024.0)];
    for (unit, f) in UNITS {
        let v = n as f64 / f;
        if v >= 1.0 {
            return if v >= 10.0 { format!("{} {unit}", thousands(v.round() as u64)) } else { format!("{:.1} {unit}", v).replace(".0 ", " ") };
        }
    }
    if n == 1 { "1 byte".into() } else { format!("{n} bytes") }
}

/// "1,243 files (310 MB)", "1 file (12 bytes)", "no files".
pub fn count_and_size(files: u64, bytes: u64) -> String {
    match files {
        0 => "no files".into(),
        1 => format!("1 file ({})", size(bytes)),
        n => format!("{} files ({})", thousands(n), size(bytes)),
    }
}

fn duration(ms: u64) -> String {
    match ms {
        1000 => "1 second".into(),
        ms if ms >= 1000 && ms % 1000 == 0 => format!("{} seconds", ms / 1000),
        ms => format!("{ms} ms"),
    }
}

/// Where a delete's files lie, for the question: `common` is the folder they all lie in
/// (normal form, see [`Target::path`]) and `shown` the same as it is written on disk.
pub fn place(common: &str, shown: &str, home: &str, project: Option<&str>) -> String {
    use crate::guard::paths::inside;
    if common.is_empty() {
        return "in several places".into();
    }
    if project.is_some_and(|p| inside(common, p)) {
        return "in this project".into();
    }
    let home = home.trim_end_matches('/');
    if !home.is_empty() && inside(common, home) {
        if common == home {
            return "in your home folder".into();
        }
        let rest = &common[home.len() + 1..];
        let top = rest.split('/').next().unwrap_or(rest);
        const OWN: &[(&str, &str)] = &[("documents", "Documents"), ("desktop", "Desktop"), ("downloads", "Downloads"), ("pictures", "Pictures"), ("music", "Music"), ("videos", "Videos"), ("onedrive", "OneDrive")];
        if let Some((_, name)) = OWN.iter().find(|(n, _)| *n == top) {
            return format!("in {name}");
        }
        if top == "appdata" {
            return "in the folder where programs keep their data (AppData)".into();
        }
        return "in your home folder".into();
    }
    format!("in {}", crate::publish::folder_named(shown))
}

#[cfg(test)]
mod tests;
