//! Deletes: count it, save it first, ask when it cannot be saved.
//!
//! Before a command in the delete category runs, Guard core works out on disk what it would
//! hit ([`look`]): the paths, patterns and folders it names (`warden_core::deletes::plan`),
//! looked up through `crate::fsafe` with a time limit and an entry cap, without the folders
//! a command rebuilds. For a git command that throws work away it takes the files changed
//! since the session started, without running git. The backup step then copies exactly those
//! files under its usual caps, before the command runs.
//!
//! The count, size and place go on the one question Guard core builds. When something cannot
//! be saved (too big, a link, in the cloud, the session's room used up, too many files, a folder
//! it may not look into, the counting stopped early), the adviser [`Deletes`] asks in every
//! profile and says
//! "AgentWarden cannot undo this". It only ever adds a question.
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use warden_core::deletes::{self as core, Discard, Lost, Plan, Scope, Stop, Target, Why};
use warden_core::guard::{self as rules, Action, ActionKind, Assessment, Category, Context, GuardConfig, Rule};

use super::backup::{self, id_of, norm_of, MAX_FILE, MAX_SESSION};
use crate::advise::{Advice, Adviser, SessionView};
use crate::fsafe::{self, Kind};
use crate::state::AppRef;

/// How long, how many entries and how many copies one command gets.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Looking on disk stops after this; the hook is waiting.
    pub time: Duration,
    /// Files and folders looked at, at most.
    pub entries: usize,
    /// Files copied for one command, at most.
    pub save: usize,
}

pub const LIMITS: Limits = Limits { time: Duration::from_millis(1000), entries: 20_000, save: 2_000 };

/// Fewer entries or copies for the test daemon with this data folder.
#[cfg(test)]
pub static TEST_LIMITS: std::sync::Mutex<Vec<(PathBuf, Limits)>> = std::sync::Mutex::new(Vec::new());

/// The limits for one daemon.
#[cfg(not(test))]
pub fn limits(_data: &Path) -> Limits {
    LIMITS
}

/// A test daemon gets more time: what a test sees must not depend on how busy the PC is.
#[cfg(test)]
pub fn limits(data: &Path) -> Limits {
    let own = TEST_LIMITS.lock().unwrap().iter().find(|(d, _)| d == data).map(|(_, l)| *l);
    Limits { time: Duration::from_secs(20), ..own.unwrap_or(LIMITS) }
}

/// Free disk space kept for the person when copies are made.
const KEEP_FREE: u64 = 256 * 1024 * 1024;
/// Up to this many files named one by one are a small step ([`Found::few`])...
const FEW: u64 = 5;
/// ...until a session has deleted this many files.
const MANY: usize = 20;
/// Files named on the list of changes as not saved, one by one; the rest are counted.
const MAX_LOST_LISTED: usize = 50;
/// A file whose time of change is this close before the session started counts as changed in it.
const SLACK: Duration = Duration::from_secs(2);

/// Patterns that take whatever is in a folder.
const EVERYTHING: [&str; 2] = ["*", "*.*"];

/// What a delete would hit, and what to copy first.
#[derive(Debug, Clone, Default)]
pub struct Found {
    pub scope: Scope,
    /// Files to copy before the command runs.
    pub save: Vec<PathBuf>,
    /// Files that cannot be saved, by reason (the first few).
    pub lost: Vec<(PathBuf, Why)>,
    /// The folder they all lie in, as written on disk.
    pub folder: Option<PathBuf>,
    /// What a yes covers.
    pub key: String,
    /// Places the look took in full (`id_of`): the backup step does not walk them again.
    pub covered: std::collections::HashSet<String>,
    /// All of it, by `norm_of`, when it is a few files named one by one and every one is
    /// saved first (or is the session's own): a step that is easily undone. Else empty.
    pub few: Vec<String>,
}

/// What the session tells about the files it already holds.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// When the session started.
    pub started: Option<SystemTime>,
    /// Files on the session's list of changes, by `id_of`: whether nothing of the
    /// person's is lost by deleting them again (a copy was kept, or the session made them).
    pub known: HashMap<String, bool>,
    /// Files the session has deleted already.
    pub gone: usize,
    /// Bytes the session's copies take.
    pub used: u64,
    /// Free bytes where the copies go (None: not known).
    pub free: Option<u64>,
    /// The folder the copies go to: tried before anything is said to be saved.
    pub copies: Option<PathBuf>,
}

/// Whether an action is worth looking at: a delete the fixed rules found and do not block.
pub fn wanted(action: &Action, fixed: &Assessment) -> bool {
    matches!(action.kind, ActionKind::Shell { .. } | ActionKind::Delete { .. }) && fixed.rule != Rule::Block && fixed.findings.iter().any(|f| f.category == Category::Delete)
}

/// Whether a line may delete files that are worth a copy without being a finding (`rm *.bak`): by
/// its text only, what it really does is read then ([`core::Plan::quiet`]).
pub fn may_be_quiet(action: &Action, fixed: &Assessment) -> bool {
    let names = |c: &str| { let c = c.to_ascii_lowercase(); [".bak", ".orig", ".obj", ".lock", ".map"].iter().any(|e| c.contains(e)) };
    fixed.rule != Rule::Block && matches!(&action.kind, ActionKind::Shell { command } if names(command))
}

/// Whether a shell may take a path of the line apart at a blank ([`core::Target::apart`]): by its
/// text and the folders only, what it really takes is looked up then.
pub fn may_be_apart(action: &Action, home: &Path) -> bool {
    let blank = |p: &Path| p.to_string_lossy().contains(char::is_whitespace);
    matches!(&action.kind, ActionKind::Shell { command } if command.contains(['$', '%', '`', '|'])) && (blank(home) || action.cwd.as_deref().is_some_and(blank))
}

/// Whether the tool runs the command in zsh, a Mac's own shell: Claude Code and Codex take the one
/// of the person's account.
fn in_zsh(action: &Action) -> bool {
    let own = std::env::var("SHELL").map_or(cfg!(target_os = "macos"), |s| s.ends_with("/zsh"));
    cfg!(unix) && own && matches!(action.app.as_str(), "claude-code" | "codex")
}

/// Works out what a delete hits and what can be saved first. Blocking file work, bounded by `limits`.
pub fn look(action: &Action, cfg: &GuardConfig, ctx: &Context, facts: &Facts, limits: Limits) -> Option<Found> {
    let mut plan = core::plan(action, cfg, ctx);
    let (besides, named): (Vec<Target>, Vec<Target>) = std::mem::take(&mut plan.targets).into_iter().partition(|t| t.apart);
    plan.targets = named;
    let project = action.cwd.as_deref().map(norm_of);
    let mut w = Walk { deadline: Some(Instant::now() + limits.time), limits: Some(limits), project: project.clone(), home: norm_of(&ctx.home), other_rights: other_rights(action), any_depth: any_depth(action), dot_folders: dot_folders(action), ..Default::default() };
    for t in &plan.targets {
        w.target(t);
    }
    let zsh = in_zsh(action);
    for t in besides.into_iter().filter(|t| !(zsh && t.but_zsh)) {
        if w.besides(&t) {
            plan.targets.push(t);
        }
    }
    if plan.is_empty() {
        return None;
    }
    for g in &plan.git {
        w.git(g, facts.started);
    }
    Some(w.finish(&plan, action, cfg, ctx, facts, project.as_deref()))
}

/// Programs that give a command more rights than the person has, or change those of a folder.
const RIGHTS: [&str; 12] = ["sudo", "doas", "su", "pkexec", "run0", "gsudo", "runas", "chmod", "chown", "setfacl", "icacls", "takeown"];

/// Whether an action may look where the person may not.
fn other_rights(action: &Action) -> bool {
    match &action.kind {
        ActionKind::Shell { command } => command.to_lowercase().split(|c: char| !c.is_ascii_alphanumeric()).any(|word| RIGHTS.contains(&word)),
        _ => false,
    }
}

/// In the middle of a path (`src/**/*.log`): the folder and every one below it, or like `*`.
const TWO_STARS: &str = "**";

/// Whether [`TWO_STARS`] stand for any depth. They do in zsh, a Mac's own shell, and in Bash once
/// `globstar` is on, which a person can have in their settings. In Git Bash on Windows only a
/// command that turns it on is known to have it.
fn any_depth(action: &Action) -> bool {
    // (Those programs read the pattern themselves.)
    cfg!(unix) || matches!(&action.kind, ActionKind::Shell { command } if ["globstar", "rimraf", "del-cli", "trash-cli"].iter().any(|w| command.contains(w)))
}

/// Said of files whose names a command takes apart ([`Target::breaks`]).
const CUT: &str = "names with blanks or other signs in them, which this command takes apart";

/// Whether a link leads to a folder. Windows says that of the link itself; elsewhere what is behind
/// it is asked, unless that is on another computer.
fn leads_to_a_folder(link: &Path) -> bool {
    #[cfg(windows)]
    {
        std::fs::symlink_metadata(link).is_ok_and(|md| std::os::windows::fs::MetadataExt::file_attributes(&md) & 0x10 != 0)
    }
    #[cfg(not(windows))]
    {
        let Ok(to) = std::fs::read_link(link) else { return true };
        let to = if to.is_absolute() { to } else { link.parent().map(|p| p.join(&to)).unwrap_or(to) };
        !backup::on_local_disk(&to) || std::fs::metadata(link).is_ok_and(|md| md.is_dir())
    }
}

/// Whether they go into folders that begin with a dot as well: only where the command says so
/// (`shopt -s dotglob`, zsh's `setopt GLOB_DOTS` or `**/*.log(D)`).
fn dot_folders(action: &Action) -> bool {
    let ActionKind::Shell { command } = &action.kind else { return false };
    let options = command.to_ascii_lowercase().replace('_', "");
    ["dotglob", "globdots"].iter().any(|o| options.contains(o)) || command.contains("(D") || command.contains("D)")
}

/// How the names of the target that is looked at get to the command.
#[derive(Default)]
struct Cuts {
    /// The signs at which they are taken apart ([`Target::breaks`]).
    signs: String,
    /// The folder the command names itself: that was looked at with its text.
    start: String,
    /// What is in a folder is named, too (`find x | xargs rm -r`).
    inside: bool,
}

#[derive(Default)]
struct Walk {
    deadline: Option<Instant>,
    limits: Option<Limits>,
    project: Option<String>,
    /// The home folder, `norm_of`.
    home: String,
    entries: usize,
    stopped: Option<Stop>,
    /// Files that would go, by `id_of`: (path, size).
    files: HashMap<String, (PathBuf, u64)>,
    /// What would go but cannot be copied, by `id_of`.
    lost: HashMap<String, (PathBuf, Why)>,
    /// The places it hits (for where they lie).
    hit: Vec<PathBuf>,
    rebuilt: BTreeSet<String>,
    git: bool,
    /// Places taken in full (see [`Found::covered`]).
    covered: std::collections::HashSet<String>,
    /// Links among what goes, by `id_of`.
    links: BTreeSet<String>,
    /// Where what lies behind a link the delete may go through is.
    behind: Vec<String>,
    /// Targets named that are not there.
    missing: u64,
    /// See [`Scope::apart`] and [`Scope::moved`].
    apart: Vec<String>,
    moved: Vec<String>,
    /// A folder was among what the command names (for git: anything but a file).
    folder: bool,
    /// What a git command names lies outside the project.
    outside: bool,
    /// See [`other_rights`].
    other_rights: bool,
    /// See [`any_depth`].
    any_depth: bool,
    /// See [`dot_folders`].
    dot_folders: bool,
    /// See [`Target::dos`].
    dos: bool,
    /// How deep the command goes is the shell's choice: it can be less than was counted.
    at_most: bool,
    cuts: Cuts,
    /// What was found out about the names: which files they lead to is not known.
    not_known: BTreeSet<&'static str>,
}

impl Walk {
    fn limits(&self) -> Limits {
        self.limits.unwrap_or(LIMITS)
    }

    /// Counts one entry looked at; false once the time limit or the entry cap is reached.
    fn step(&mut self) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        self.entries += 1;
        if self.entries > self.limits().entries {
            self.stopped = Some(Stop::Entries);
        } else if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.stopped = Some(Stop::Time);
        }
        self.stopped.is_none()
    }

    fn left(&self) -> usize {
        self.limits().entries.saturating_sub(self.entries) + 1
    }

    fn in_project(&self, p: &Path) -> bool {
        let n = norm_of(p);
        self.project.as_deref().is_some_and(|c| n == c || n.starts_with(&format!("{}/", c.trim_end_matches('/'))))
    }

    /// A folder a command rebuilds: noted and left out.
    fn rebuilt(&mut self, p: &Path) -> bool {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let inside = self.in_project(p);
        if core::rebuilt_folder(&name, inside) {
            self.rebuilt.insert(name.to_lowercase());
            return true;
        }
        false
    }

    fn lose(&mut self, p: &Path, why: Why) {
        self.lost.entry(id_of(p)).or_insert((p.to_path_buf(), why));
    }

    /// The command gets the name of `p` from a list.
    fn named(&mut self, p: &Path) {
        let Cuts { signs, start, .. } = &self.cuts;
        if signs.is_empty() {
            return;
        }
        let n = norm_of(p);
        if n.strip_prefix(start.as_str()).unwrap_or(&n).contains(|c| signs.contains(c)) {
            self.not_known.insert(CUT);
        }
    }

    fn file(&mut self, p: &Path, size: u64) {
        if self.cuts.inside {
            self.named(p);
        }
        self.files.entry(id_of(p)).or_insert((p.to_path_buf(), size));
    }

    /// What is in a folder. One that may not be looked into is not empty: it is lost. `search`:
    /// the command did not name it, but comes to it while it looks for what it deletes.
    fn look_into(&mut self, dir: &Path, search: bool) -> Vec<(PathBuf, Kind)> {
        let (found, failed) = fsafe::list(dir, self.left()).unwrap_or_else(|e| (vec![], vec![e]));
        failed.iter().for_each(|e| self.unseen(dir, e, search));
        found
    }

    /// Something in `dir` could not be looked at. A search passes over what is closed to the
    /// person, unless it has other rights: nothing in there goes, and to ask each time about a
    /// database's own folder in the project would teach people to say yes.
    fn unseen(&mut self, dir: &Path, e: &std::io::Error, search: bool) {
        let passed_over = search && !self.other_rights && fsafe::closed_to_person(e);
        if !fsafe::not_there(e) && !passed_over {
            self.lose(dir, Why::Closed);
        }
    }

    /// The folder and every one below it, without those whose names begin with a dot, which no
    /// star takes unless it is told to. What else a single `*` takes in the folder itself comes along.
    fn every_folder(&mut self, top: &Path, search: bool) -> Vec<(PathBuf, Kind)> {
        self.at_most = true;
        let mut found = vec![];
        let mut folders = VecDeque::from([top.to_path_buf()]);
        while let Some(folder) = folders.pop_front() {
            let (own, room) = (folder == top, self.left());
            let inside = self.look_into(&folder, search || !own);
            if inside.len() >= room {
                self.stopped = Some(Stop::Entries);
            }
            found.push((folder, Kind::Folder));
            for (p, k) in inside {
                match k {
                    _ if !self.dot_folders && p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')) => {}
                    // (The files are counted when the next part of the path is looked for.)
                    Kind::Folder if !self.step() => return found,
                    Kind::Folder if !self.rebuilt(&p) => folders.push_back(p),
                    Kind::Link | Kind::Elsewhere if own => found.push((p, k)),
                    _ => {}
                }
            }
        }
        found
    }

    /// Whether a part of the target fits the last name of `p`.
    fn takes(&mut self, part: &str, written: Option<&str>, p: &Path) -> bool {
        let Some(name) = p.file_name().map(|n| n.to_string_lossy()) else { return false };
        core::part_matches_as(part, written, &name) || (self.dos && core::is_pattern(part) && core::dos::takes(part, &name))
    }

    /// The entries of a folder that match one part of a target.
    fn matching(&mut self, dir: &Path, part: &str, named: Option<&str>, search: bool) -> Vec<(PathBuf, Kind)> {
        if !core::is_pattern(part) {
            // The name as the command wrote it comes first, and where the disk tells capital
            // letters apart it is the only one. If that is not known: all that are called so.
            // (Look-ups along the path are not what the entry cap is for.)
            let wrote = named.map(|n| dir.join(n)).filter(|p| fsafe::tells_case_apart(dir) || fsafe::entry(p).is_some());
            let mut there = match wrote {
                Some(p) => vec![fsafe::as_on_disk(&p)],
                None => fsafe::in_any_case(dir, part),
            };
            if there.is_empty() {
                // It is not there, or that cannot be seen: a name known only in lower case is
                // looked for in the folder's list.
                if let Err(e) = fsafe::list(dir, 1) {
                    if fsafe::tells_case_apart(dir) {
                        self.unseen(dir, &e, search);
                    }
                }
                there.push(dir.join(part));
            }
            let mut out = vec![];
            for p in there {
                match fsafe::look(&p) {
                    Ok(kind) => out.extend(kind.map(|k| (p, k))),
                    Err(e) => self.unseen(dir, &e, search),
                }
            }
            return out;
        }
        let mut out = vec![];
        for (p, k) in self.look_into(dir, search) {
            if !self.step() {
                break;
            }
            if self.takes(part, named, &p) {
                out.push((p, k));
            }
        }
        out
    }

    /// The places a target's path leads to (patterns resolved), with what they are. A link
    /// or a cloud folder on the way is not followed: what lies behind it cannot be saved.
    /// Only a link that is a way to the project or the home folder is followed ([`Self::known_way`]).
    /// Every place has the names it has on disk.
    fn resolve(&mut self, path: &str) -> Vec<(PathBuf, Kind)> {
        self.resolve_named(path, "")
    }

    /// As `resolve`, with the path also in the letter case the command wrote it ("" if unknown).
    fn resolve_named(&mut self, path: &str, named: &str) -> Vec<(PathBuf, Kind)> {
        let parts: Vec<&str> = path.split('/').collect();
        let named: Vec<&str> = named.split('/').collect();
        let named = |i: usize| (named.len() == parts.len()).then(|| named[i]);
        let root = match root_of(path) {
            Root::At(root) => root,
            // No such drive: nothing there to lose.
            Root::Missing => return vec![],
            // A network share or another disk: only ever text.
            Root::NotLocal => {
                self.lose(Path::new(path), Why::NotLocal);
                return vec![];
            }
        };
        let mut here = vec![(root, Kind::Folder)];
        // Whether the folders so far were found by a pattern, not by their names.
        let mut search = false;
        for (i, part) in parts.iter().enumerate().skip(1).filter(|(_, p)| !p.is_empty()) {
            let last = i == parts.len() - 1;
            let mut next = vec![];
            for (dir, kind) in std::mem::take(&mut here) {
                let dir = match kind {
                    Kind::Folder => dir,
                    Kind::Link => match self.known_way(&dir) {
                        Some(real) => real,
                        // The delete goes on behind the link.
                        None => {
                            self.link(&dir, true);
                            continue;
                        }
                    },
                    Kind::Elsewhere => {
                        self.lose(&dir.join(part), Why::Cloud);
                        continue;
                    }
                    _ => continue,
                };
                let any_depth = self.any_depth && !last && *part == TWO_STARS;
                next.extend(if any_depth { self.every_folder(&dir, search) } else { self.matching(&dir, part, named(i), search) });
            }
            search |= core::is_pattern(part);
            here = next;
            if !last {
                here.retain(|(p, k)| *k != Kind::Folder || !self.rebuilt_on_the_way(p));
            }
        }
        here
    }

    /// Where a link on the way leads, when it is the operating system's own (`/var` on macOS)
    /// or the folder behind it is, or holds, the project or the home folder: another way to
    /// where the person works (`D:\work` → their projects), whose files are saved as ever.
    fn known_way(&self, link: &Path) -> Option<PathBuf> {
        if let Some(real) = fsafe::system_folder(link) {
            return Some(real);
        }
        // Judged by its text first: a link to another computer is never followed.
        let to = PathBuf::from(std::fs::read_link(link).ok()?.to_string_lossy().trim_start_matches(r"\\?\"));
        let to = if to.is_absolute() { to } else { link.parent()?.join(to) };
        if !backup::on_local_disk(&to) {
            return None;
        }
        let real = backup::real_path(link);
        let holds = |known: &str| !known.is_empty() && within(Path::new(known), &real);
        (holds(self.project.as_deref().unwrap_or("")) || holds(&self.home)).then_some(real)
    }

    /// Whether a link leads to a place in `dir`.
    fn leads_into(&self, link: &Path, dir: &Path) -> bool {
        let Ok(to) = std::fs::read_link(link) else { return false };
        let to = PathBuf::from(to.to_string_lossy().trim_start_matches(r"\\?\"));
        let to = if to.is_absolute() { to } else { link.parent().map(|p| p.join(&to)).unwrap_or(to) };
        backup::on_local_disk(&to) && within(&backup::real_path(link), &backup::real_path(dir))
    }

    /// A rebuilt folder on the way to a target inside it (`rm -rf node_modules/x`).
    fn rebuilt_on_the_way(&mut self, p: &Path) -> bool {
        self.rebuilt(p)
    }

    fn target(&mut self, t: &Target) {
        let start: Vec<&str> = t.path.split('/').take_while(|p| !core::is_pattern(p)).collect();
        self.cuts = Cuts { signs: t.breaks.clone(), start: start.join("/"), inside: t.deep && EVERYTHING.contains(&t.path.rsplit('/').next().unwrap_or("")) };
        self.dos = t.dos;
        if t.opens {
            return self.opened(t);
        }
        // `x/*`: the folder's contents are looked at here, not left to the backup step, which
        // knows the folder by the name the command gave it, or by its own.
        let said = if t.named.is_empty() { &t.path } else { &t.named };
        let whole = said.rsplit_once('/').filter(|(_, name)| EVERYTHING.contains(name));
        if let Some((dir, _)) = whole {
            self.covered.insert(id_of(Path::new(dir)));
        }
        if t.deep {
            return self.deep(t);
        }
        let (lost, links) = (self.lost.len(), self.links.len());
        // `rm src/**` where that is any depth: the files in every folder, not the folders.
        let every = self.any_depth && !t.recursive && t.path.ends_with("/**");
        let below = |p: &str| if p.is_empty() || !every { p.to_string() } else { format!("{p}/*") };
        let mut found = self.resolve_named(&below(&t.path), &below(&t.named));
        // `gci a.txt | ri`: what is listed of a file is the file.
        if let Some((file, _)) = t.path.rsplit_once('/').filter(|(_, name)| found.is_empty() && t.through && core::is_pattern(name)) {
            found = self.resolve_named(file, t.named.rsplit_once('/').map_or("", |(f, _)| f));
            found.retain(|(_, k)| matches!(k, Kind::File { .. } | Kind::Elsewhere));
        }
        if found.is_empty() && self.lost.len() == lost && self.links.len() == links && self.stopped.is_none() {
            self.missing += 1;
        }
        for (p, kind) in found {
            if let (Some(_), Some(dir)) = (whole, p.parent()) {
                self.covered.insert(id_of(dir));
            }
            self.named(&p);
            self.hit.push(p.clone());
            self.take_target(&p, kind, t);
        }
    }

    /// What goes besides, because a path has a blank and no quotes ([`core::Target::apart`]). False:
    /// nothing of it is there, and then nothing is said of it.
    fn besides(&mut self, t: &Target) -> bool {
        let shown = |p: &Path| backup::pretty(p).to_string_lossy().into_owned();
        if let Some(to) = &t.moved {
            // (Of a folder of Git Bash's own, `/tmp`, nobody knows here where it is.)
            let not_known = to.is_empty() || (cfg!(windows) && to.starts_with('/'));
            let folder = not_known || self.resolve(to).iter().any(|(_, k)| matches!(k, Kind::Folder | Kind::Link));
            let there: Vec<PathBuf> = if folder { self.resolve_named(&t.path, &t.named).into_iter().map(|(p, _)| p).collect() } else { vec![] };
            self.moved.extend(there.iter().map(|p| shown(p)));
            self.hit.extend(there.iter().cloned());
            return !there.is_empty();
        }
        let before = (self.files.len(), self.lost.len(), self.links.len(), self.rebuilt.len());
        let (missing, hit, stopped) = (self.missing, self.hit.len(), self.stopped.is_some());
        self.target(t);
        self.missing = missing;
        if before == (self.files.len(), self.lost.len(), self.links.len(), self.rebuilt.len()) && stopped == self.stopped.is_some() {
            self.hit.truncate(hit);
            return false;
        }
        // (`find $PWD -name '*.tmp' -delete` takes no folder, only these in it.)
        let named = t.path.rsplit('/').next().filter(|n| t.deep && !EVERYTHING.contains(n));
        for p in self.hit[hit..].to_vec() {
            let name = shown(&named.map_or(p.clone(), |n| p.join(n)));
            if !self.apart.contains(&name) {
                self.apart.push(name);
            }
        }
        true
    }

    /// `ls x | xargs rm`: x goes if it is a file. Of a folder `ls` prints what is in it, without the
    /// folder, and the files go that have these names where the delete runs.
    fn opened(&mut self, t: &Target) {
        for (p, kind) in self.resolve_named(&t.path, &t.named) {
            if matches!(kind, Kind::Folder | Kind::Link) {
                self.not_known.insert(core::FROM_A_LIST);
            } else {
                self.named(&p);
                self.hit.push(p.clone());
                self.take_target(&p, kind, t);
            }
        }
    }

    fn take_target(&mut self, p: &Path, kind: Kind, t: &Target) {
        if kind == Kind::Link {
            // `rm -rf link/`, `Remove-Item link -Recurse`: what is behind it can go too.
            return self.link(p, t.recursive || t.through);
        }
        self.take(p, kind, t.recursive, t.contents);
    }

    /// A link that goes: never followed. `through`: the delete may go on behind it, so where
    /// it leads is said (read from the link itself, nothing behind it is opened).
    fn link(&mut self, p: &Path, through: bool) {
        let n = id_of(p);
        self.covered.insert(n.clone());
        self.lose(p, Why::Link);
        if self.links.insert(n) && through {
            let to = std::fs::read_link(p).ok().map(|t| {
                let t = PathBuf::from(t.to_string_lossy().trim_start_matches(r"\\?\").trim_start_matches(r"\??\"));
                if t.is_absolute() { t } else { p.parent().map(|d| d.join(&t)).unwrap_or(t) }
            });
            let place = match to.map(|t| backup::pretty(&t)) {
                Some(t) => core::place(&norm_of(&t), &t.to_string_lossy(), &self.home, self.project.as_deref()),
                None => "somewhere AgentWarden did not look".into(),
            };
            if !self.behind.contains(&place) {
                self.behind.push(place);
            }
        }
    }

    /// What deleting one place takes with it.
    fn take(&mut self, p: &Path, kind: Kind, recursive: bool, contents: bool) {
        self.folder |= matches!(kind, Kind::Folder);
        match kind {
            Kind::File { size, .. } => {
                self.covered.insert(id_of(p));
                self.file(p, size)
            }
            Kind::Folder if self.rebuilt(p) => {
                self.covered.insert(id_of(p));
            }
            Kind::Folder if recursive => {
                self.covered.insert(id_of(p));
                self.all(p)
            }
            Kind::Folder if contents => {
                self.covered.insert(id_of(p));
                for (q, k) in self.look_into(p, false) {
                    if !self.step() {
                        break;
                    }
                    if !matches!(k, Kind::Folder) {
                        self.take(&q, k, false, false);
                    }
                }
            }
            // `rm` of a folder without `-r` fails; `rmdir` takes only an empty one.
            Kind::Folder => {}
            Kind::Link => self.link(p, false),
            Kind::Elsewhere => self.lose(p, Why::Cloud),
            Kind::Other => {}
        }
    }

    /// Everything in a folder, the nearest first, without rebuilt folders.
    fn all(&mut self, dir: &Path) {
        let mut folders = VecDeque::from([dir.to_path_buf()]);
        while let Some(folder) = folders.pop_front() {
            for (p, k) in self.look_into(&folder, false) {
                if !self.step() {
                    return;
                }
                match k {
                    Kind::Folder if !self.rebuilt(&p) => folders.push_back(p),
                    Kind::Folder => {}
                    k => self.take(&p, k, false, false),
                }
            }
        }
    }

    /// `find . -name '*.tmp'`, `del /s *.log`: the name in every folder below.
    fn deep(&mut self, t: &Target) {
        let Some((root, name)) = t.path.rsplit_once('/') else { return };
        // `del /s folder` empties that folder and everything below it.
        if !core::is_pattern(name) {
            let named: Vec<_> = self.resolve_named(&t.path, &t.named).into_iter().filter(|(_, k)| *k == Kind::Folder).collect();
            if !named.is_empty() {
                for (p, k) in named {
                    self.hit.push(p.clone());
                    self.take(&p, k, true, false);
                }
                return;
            }
        }
        let root_named = t.named.rsplit_once('/').map_or("", |(r, _)| r);
        let written = t.named.rsplit_once('/').map(|(_, n)| n);
        let starts = self.resolve_named(root, root_named);
        if t.below && !starts.iter().any(|(_, k)| matches!(k, Kind::Folder | Kind::Link)) {
            // `gci x.txt -Recurse`: with no folder of this name it is looked for in all of them. (In
            // the project. Elsewhere that can be half a disk.)
            match root.rsplit_once('/') {
                Some((above, _)) if self.in_project(Path::new(above)) => return self.deep(&Target { path: root.to_string(), named: root_named.to_string(), below: false, ..t.clone() }),
                _ => drop(self.not_known.insert(core::FROM_A_LIST)),
            }
        }
        for (mut dir, kind) in starts {
            match kind {
                Kind::Folder => {}
                Kind::Link if t.through || t.links => match self.known_way(&dir) {
                    Some(real) => dir = real,
                    None => {
                        self.hit.push(dir.clone());
                        self.link(&dir, true);
                        continue;
                    }
                },
                // `find a.txt -delete`: it starts at what it deletes.
                kind => {
                    if self.takes(name, written, &dir) {
                        self.hit.push(dir.clone());
                        self.take(&dir, kind, false, false);
                    }
                    continue;
                }
            }
            if EVERYTHING.contains(&name) {
                self.covered.insert(id_of(&dir));
            }
            self.hit.push(dir.clone());
            let mut folders = VecDeque::from([dir.clone()]);
            while let Some(folder) = folders.pop_front() {
                // `find old -delete` is `rm -rf old`.
                for (p, k) in self.look_into(&folder, folder != dir && !EVERYTHING.contains(&name)) {
                    if !self.step() {
                        return;
                    }
                    let matches = self.takes(name, written, &p);
                    if matches {
                        self.named(&p);
                    }
                    match k {
                        Kind::Folder if self.rebuilt(&p) => {}
                        Kind::Folder if matches && t.recursive => self.all(&p),
                        Kind::Folder => folders.push_back(p),
                        // It goes on behind the link. (Not, if that is a folder it comes to anyway.)
                        Kind::Link if t.links && leads_to_a_folder(&p) && !self.leads_into(&p, &dir) => self.link(&p, true),
                        k if matches => self.take(&p, k, false, false),
                        _ => {}
                    }
                }
            }
        }
    }

    /// A git command that throws work away: the files changed since the session started,
    /// found by their time of change (git is not run, and its own records are not read).
    fn git(&mut self, g: &warden_core::deletes::GitDiscard, started: Option<SystemTime>) {
        self.git = true;
        (self.cuts, self.dos) = Default::default();
        let Some(folder) = g.folder.as_deref() else { return };
        let since = started.map(|s| s.checked_sub(SLACK).unwrap_or(s));
        let changed = |k: &Kind| matches!(k, Kind::File { mtime, .. } if since.is_none_or(|s| SystemTime::UNIX_EPOCH + Duration::from_nanos(*mtime) >= s));
        let mut places: Vec<(PathBuf, Kind, bool)> = vec![];
        if g.paths.is_empty() {
            let at = match g.kind {
                Discard::Reset => self.repository(folder),
                _ => self.resolve(folder).into_iter().find(|(_, k)| *k == Kind::Folder).map(|(p, _)| p),
            };
            places.extend(at.map(|p| (p, Kind::Folder, false)));
        } else {
            for p in &g.paths {
                // A file named on its own loses its changes whenever they were made.
                places.extend(self.resolve(p).into_iter().map(|(p, k)| (p, k, g.kind == Discard::Checkout)));
            }
        }
        for (p, kind, named) in places {
            self.hit.push(p.clone());
            self.folder |= !matches!(kind, Kind::File { .. });
            self.outside |= !self.in_project(&p);
            match kind {
                Kind::File { size, .. } if named || changed(&kind) => self.file(&p, size),
                Kind::Folder => {
                    let mut folders = VecDeque::from([p.clone()]);
                    while let Some(folder) = folders.pop_front() {
                        // git may not look into a closed folder either, and nothing in it goes.
                        let inside = match folder == p || self.other_rights {
                            true => self.look_into(&folder, false),
                            false => fsafe::list(&folder, self.left()).map(|(found, _)| found).unwrap_or_default(),
                        };
                        for (q, k) in inside {
                            if !self.step() {
                                return;
                            }
                            let name = q.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                            match k {
                                Kind::Folder if name == ".git" || self.rebuilt(&q) => {}
                                Kind::Folder => folders.push_back(q),
                                Kind::File { size, .. } if changed(&k) => self.file(&q, size),
                                Kind::Elsewhere => self.lose(&q, Why::Cloud),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The repository a folder belongs to: the nearest folder above with a `.git` in it.
    fn repository(&mut self, folder: &str) -> Option<PathBuf> {
        let start = self.resolve(folder).into_iter().find(|(_, k)| *k == Kind::Folder).map(|(p, _)| p)?;
        let mut at = Some(start.as_path());
        while let Some(dir) = at {
            if fsafe::entry(&dir.join(".git")).is_some() {
                return Some(dir.to_path_buf());
            }
            at = dir.parent();
        }
        Some(start)
    }

    fn finish(self, plan: &Plan, action: &Action, cfg: &GuardConfig, ctx: &Context, facts: &Facts, project: Option<&str>) -> Found {
        let limits = self.limits();
        let mut scope = Scope {
            stopped: self.stopped,
            limit_entries: limits.entries as u64,
            limit_ms: limits.time.as_millis() as u64,
            limit_saved: limits.save as u64,
            unclear: plan.unclear.clone(),
            rebuilt: self.rebuilt.iter().cloned().collect(),
            at_most: self.at_most || plan.targets.iter().any(|t| t.at_most),
            git: self.git,
            copies_off: !cfg.backups,
            ..Default::default()
        };
        // The nearest first, so a partial copy keeps what lies closest to the place named.
        let mut files: Vec<(PathBuf, u64)> = self.files.into_values().collect();
        files.sort_by(|a, b| (a.0.components().count(), &a.0).cmp(&(b.0.components().count(), &b.0)));
        let mut lost: Vec<(PathBuf, Why, u64)> = self.lost.into_values().map(|(p, w)| (p, w, 0)).collect();
        // Cloud files go too (what they hold is unknown); a share is not looked at; a closed
        // folder is no file; a link holds no data of its own and is counted as a link.
        scope.files += lost.iter().filter(|(_, w, _)| !matches!(w, Why::NotLocal | Why::Link | Why::Closed)).count() as u64;
        scope.links = self.links.len() as u64;
        scope.behind = self.behind.clone();
        scope.missing = self.missing;
        (scope.apart, scope.moved) = (self.apart.clone(), self.moved.clone());
        for what in &self.not_known {
            if !scope.unclear.iter().any(|u| u == what) {
                scope.unclear.push(what.to_string());
            }
        }
        // Names that come through a pipe, and no file for any of them: they are others.
        if plan.piped && files.is_empty() && lost.is_empty() && self.links.is_empty() && scope.unclear.is_empty() && scope.stopped.is_none() {
            scope.unclear.push("what comes through the pipe".into());
        }
        let names: Vec<String> = files.iter().map(|(p, _)| norm_of(p)).collect();
        let mut save: Vec<PathBuf> = vec![];
        let (mut planned, mut known) = (0u64, 0u64);
        let cwd = action.cwd.as_deref();
        for (p, size) in files {
            scope.files += 1;
            scope.bytes += size;
            let known_as = id_of(&p);
            if facts.known.get(&known_as) == Some(&true) {
                known += 1;
                continue;
            }
            // On the session's list without a copy: it is not copied a second time either.
            let not_copied = facts.known.contains_key(&known_as);
            let why = if !backup::on_local_disk(&p) {
                Some(Why::NotLocal)
            } else if save.len() >= limits.save {
                Some(Why::TooMany)
            } else if rules::is_secret_path(&p, cwd, cfg, ctx) || rules::is_secret_path(&backup::real_path(&p), cwd, cfg, ctx) {
                Some(Why::Secret)
            } else if size > MAX_FILE {
                Some(Why::TooBig)
            } else if facts.used + planned + size > MAX_SESSION {
                Some(Why::SessionFull)
            } else if not_copied {
                Some(Why::Error)
            } else {
                None
            };
            match why {
                Some(w) => lost.push((p, w, size)),
                None => {
                    planned += size;
                    save.push(p);
                }
            }
        }
        // There must be room on the disk for the copies, with some left over, and the folder
        // they go to must take them.
        let none_fits = if save.is_empty() || scope.copies_off {
            None
        } else if facts.free.is_some_and(|free| planned + KEEP_FREE > free) {
            Some(Why::DiskFull)
        } else {
            facts.copies.as_deref().is_some_and(|d| !backup::can_write(d)).then_some(Why::NoFolder)
        };
        if let Some(why) = none_fits {
            lost.extend(save.drain(..).map(|p| {
                let size = fsafe::entry(&p).and_then(|k| if let Kind::File { size, .. } = k { Some(size) } else { None }).unwrap_or(0);
                (p, why, size)
            }));
        }
        if scope.copies_off {
            save.clear();
            lost.clear();
        }
        scope.saved = known + save.len() as u64;
        let mut by: Vec<Lost> = vec![];
        for (_, why, size) in &lost {
            match by.iter_mut().find(|l| l.why == *why) {
                Some(l) => {
                    l.files += 1;
                    l.bytes += size;
                }
                None => by.push(Lost { why: *why, files: 1, bytes: *size }),
            }
        }
        by.sort_by_key(|l| l.why);
        scope.lost = by;
        // Where they lie.
        let mut places: Vec<&Path> = self.hit.iter().map(PathBuf::as_path).collect();
        places.extend(lost.iter().map(|(p, ..)| p.as_path()));
        let folder = common_folder(&places);
        let home = norm_of(&ctx.home);
        scope.place = match &folder {
            Some(f) => core::place(&norm_of(f), &backup::pretty(f).to_string_lossy(), &home, project),
            None if places.is_empty() => String::new(),
            None => "in several places".into(),
        };
        lost.sort_by(|a, b| a.0.cmp(&b.0));
        // `git restore a.js`: files it names are saved whenever they were changed.
        let single = !self.folder && plan.git.iter().all(|g| g.kind == Discard::Checkout && !g.paths.is_empty() && !g.paths.iter().any(|p| core::is_pattern(p)));
        scope.named = single && scope.git && scope.files > 0 && plan.targets.is_empty();
        let one_by_one = single && !self.outside && plan.targets.iter().all(|t| !t.deep && !t.contents && !t.at_most && !core::is_pattern(&t.path));
        let sure = scope.missing == 0 && scope.links == 0 && scope.unclear.is_empty() && scope.stopped.is_none() && scope.rebuilt.is_empty();
        let safe = !scope.copies_off && lost.is_empty() && scope.saved == scope.files && (1..=FEW).contains(&scope.files) && facts.gone + names.len() <= MANY;
        let first = match &action.kind {
            ActionKind::Shell { command } => core::deletes_first(&action.tool, command),
            _ => true,
        };
        let few = if one_by_one && sure && safe && first { names } else { vec![] };
        Found { key: Scope::key(plan), covered: self.covered, few, scope, save, lost: lost.into_iter().take(MAX_LOST_LISTED).map(|(p, w, _)| (p, w)).collect(), folder }
    }
}

enum Root {
    At(PathBuf),
    /// No such drive (Windows only: on Linux and macOS every path starts at `/`).
    #[cfg_attr(not(windows), allow(dead_code))]
    Missing,
    /// A network share, a drive that is not a fixed disk of this PC, a device.
    NotLocal,
}

/// The top of a path in normal form: `c:/x` → `C:\`, `/x` → `/`.
fn root_of(path: &str) -> Root {
    #[cfg(windows)]
    {
        let first = path.split('/').next().unwrap_or_default();
        let b = first.as_bytes();
        if !(b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic()) {
            return Root::NotLocal;
        }
        match fsafe::plain_dir(&format!("{}:\\", first[..1].to_ascii_uppercase())) {
            Some(r) => Root::At(r),
            None if fsafe::no_such_drive(b[0].to_ascii_uppercase()) => Root::Missing,
            None => Root::NotLocal,
        }
    }
    #[cfg(not(windows))]
    {
        if backup::on_local_disk(Path::new(path)) { Root::At(PathBuf::from("/")) } else { Root::NotLocal }
    }
}

/// The folder all of these lie in (one file: its folder). None: they share no folder below a drive.
fn common_folder(paths: &[&Path]) -> Option<PathBuf> {
    let first = paths.first()?;
    let mut common = if paths.len() == 1 && fsafe::entry(first) != Some(Kind::Folder) { first.parent()?.to_path_buf() } else { first.to_path_buf() };
    for p in &paths[1..] {
        while !within(p, &common) {
            common = common.parent()?.to_path_buf();
        }
    }
    common.parent().is_some().then_some(common)
}

fn within(p: &Path, dir: &Path) -> bool {
    let (p, d) = (norm_of(p), norm_of(dir));
    let d = d.trim_end_matches('/');
    p == d || p.starts_with(&format!("{d}/"))
}

/// Free space on the disk that holds `dir` (AgentWarden's own folder).
pub fn free_space(dir: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        let mut free = 0u64;
        // SAFETY: `wide` is NUL-terminated and outlives the call; the out pointer is valid.
        let ok = unsafe { windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
        (ok != 0).then_some(free)
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c` is NUL-terminated; `st` is written by the call.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0).then(|| st.f_bavail as u64 * st.f_frsize as u64)
    }
}

// ---- the adviser

thread_local! {
    /// What the delete being checked right now would hit: set by Guard core around its one
    /// call of `advise::advise` (which runs every adviser on this thread), so `advise` stays
    /// memory only.
    static NOW: std::cell::RefCell<Option<(String, Scope, String, Vec<String>)>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` (the advisers) with what this session's delete would hit.
pub fn with<T>(key: &str, found: Option<&Found>, f: impl FnOnce() -> T) -> T {
    NOW.with(|n| *n.borrow_mut() = found.map(|x| (key.to_string(), x.scope.clone(), x.key.clone(), x.few.clone())));
    let out = f();
    NOW.with(|n| *n.borrow_mut() = None);
    out
}

/// Whether the delete a finding names (`target`, as the command wrote it) is one of a few
/// single files that are all saved first. Only while the advisers run.
pub fn few_saved(key: &str, target: &str) -> bool {
    let among = |few: &[String]| {
        if let Some(command) = target.strip_prefix("git ") {
            // Every word is one of the files. An option, another version (`HEAD~3`), a folder are not.
            let files = command.strip_prefix("restore ").or(command.strip_prefix("checkout -- ")).unwrap_or(".");
            return files.trim_start_matches("-- ").split(' ').all(|w| {
                let file = format!("/{}", norm_of(Path::new(w)).trim_start_matches("./"));
                few.iter().any(|f| f.ends_with(&file) && file.len() > 1)
            });
        }
        let last = norm_of(Path::new(target)).rsplit('/').next().unwrap_or_default().to_string();
        !last.is_empty() && few.iter().any(|f| f.rsplit('/').next() == Some(&last))
    };
    !target.contains('…') && NOW.with(|n| n.borrow().as_ref().is_some_and(|(k, _, _, few)| k == key && among(few)))
}

/// The question about a delete AgentWarden cannot undo. `key`: what a yes covers.
fn question(scope: &Scope, key: &str) -> Option<Advice> {
    scope.asks().then(|| Advice { source: "deletes", floor: Rule::Ask, reason: scope.line().unwrap_or_else(|| "AgentWarden cannot undo this delete.".into()), key: key.to_string(), evidence_seq: vec![] })
}

impl Found {
    /// AgentWarden's own trouble, and the same for the next file: no room, or no folder that
    /// takes copies.
    pub fn no_place(&self) -> bool {
        self.scope.lost.iter().any(|l| matches!(l.why, Why::NoFolder | Why::DiskFull))
    }

    /// So many files that were to be saved first could not be: the question says that now.
    pub fn not_saved(&mut self, files: u64) -> Option<Advice> {
        self.scope.not_saved(files);
        question(&self.scope, &self.key)
    }
}

/// Asks before a delete AgentWarden cannot undo.
pub struct Deletes;

impl Adviser for Deletes {
    fn name(&self) -> &'static str {
        "deletes"
    }

    fn advise(&self, _app: &AppRef, s: &SessionView, _a: &Action, _fixed: &Assessment) -> Option<Advice> {
        NOW.with(|n| {
            let n = n.borrow();
            let (_, scope, yes, _) = n.as_ref().filter(|(k, ..)| *k == s.key)?;
            question(scope, yes)
        })
    }
}

pub fn register() {
    crate::advise::register(std::sync::Arc::new(Deletes));
}

/// What the session holds, for [`look`].
pub fn facts(g: &super::store::Guard, key: &str, data: &Path) -> Facts {
    let mut f = g
        .session(key, |s| Facts {
            started: chrono::DateTime::parse_from_rfc3339(&s.started).ok().map(SystemTime::from),
            known: s.files.iter().filter(|f| f.existed || f.made()).map(|f| (f.norm.clone(), f.copy || !f.existed)).collect(),
            gone: s.files.iter().filter(|f| f.restored.is_none() && f.after == Some(backup::Now::Missing)).count(),
            used: s.files.iter().filter(|f| f.copy).map(|f| f.size).sum(),
            ..Default::default()
        })
        .unwrap_or_default();
    f.free = free_space(data);
    f.copies = Some(g.copies_dir(key));
    f
}

/// The record of what a delete hits, for the audit log: counts and fixed words only.
pub fn summary(found: &Found) -> serde_json::Value {
    let s = &found.scope;
    serde_json::json!({
        "files": s.files, "bytes": s.bytes, "place": s.place, "saved": s.saved, "can_undo": s.can_undo(),
        "lost": s.lost, "stopped": s.stopped, "unclear": s.unclear.len(), "rebuilt": s.rebuilt, "git": s.git, "at_most": s.at_most,
        "links": s.links, "behind": s.behind.len(), "missing": s.missing, "apart": s.apart.len() + s.moved.len(),
    })
}

#[cfg(test)]
mod tests;
