//! Which installs are usual work on a project, so that the plan of a task does not ask about them.
//!
//! Every work on a project needs its own tools again (`npx vitest`), the versions its list and
//! lock file name (`npm install`), and now and then a package that every second project has
//! (`npm install zod`). What such a command would do is read word by word in
//! `warden_core::taskplan::installs`. Here the rest is looked up on disk: that it works in the
//! project, that nothing this session changed decides what comes in, and that the project's own
//! settings and lock files take nothing from another place than the registry. A `package.json` the
//! session did change is compared with what stood there before: a package that everybody knows is
//! fine there too.
//!
//! Not in Strict, and not in a session that read hidden instructions. Anything unclear is not usual.
//!
//! What is not usual is one question, and a yes covers what that question named
//! (`warden_core::taskplan::asked`).
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use warden_core::event::Severity;
use warden_core::guard::{named, tainted_asks, Action, ActionKind, Category, Finding};
use warden_core::packages::place::{self, Place};
use warden_core::packages::{known, looks_like, slips_named, Named, Registry};
use warden_core::taskplan::asked::{asked, Asked, Judged};
use warden_core::taskplan::installs::{self, Fetch, Install, Places, Step};
use warden_core::taskplan::TaskPlan;

use crate::advise::SessionView;
use crate::guard::{id_of, real_path, Changed};
use crate::state::AppRef;

/// A list of packages longer than this is not read, and no longer lock file is remembered.
const MAX_LIST: u64 = 256 * 1024;
const MAX_LOCK: u64 = 20 * 1024 * 1024;
/// Folders inside a project that hold what others wrote, each with a list of its own.
const FOREIGN: &[&str] = &["node_modules", "bower_components", "vendor", "third_party", "site-packages"];

/// More lists than this are not followed from one to the next.
const MAX_LISTS: usize = 40;

/// Files a command names that are looked at, to tell a yes to it from one to another list.
const MAX_NAMED: usize = 20;

/// More places than this do not fit in one question: a yes then covers the command.
const MAX_PLACES: usize = 6;
const MISLED: &str = "This session read hidden instructions earlier, so AgentWarden asks before anything new comes in.";

/// What of an action's installs is not usual work and was not said yes to. None: no question.
pub(super) fn news<'a>(app: &AppRef, s: &SessionView, a: &Action, findings: &'a [Finding], plan: &TaskPlan) -> Option<Asked<'a>> {
    let installs: Vec<&Finding> = findings.iter().filter(|f| f.category == Category::Install).collect();
    if installs.is_empty() {
        return None;
    }
    let look = if s.tainted { None } else { Look::new(app, s, a).map(|l| Look { ruled_out: plan.rules_out(Category::Install), ..l }) };
    let sure = look.as_ref().filter(|l| l.sure);
    let judged: Vec<(&Finding, Judged)> = installs.into_iter().map(|f| (f, sure.map_or(Judged::Other, |l| l.judge(f, plan.writes())))).collect();
    asked(judged, &said(app, s), |list| this_command(s, a, look.as_ref(), list))
}

/// The same in a task that calls for installs. Nobody is asked about a name there. What stays a
/// question: this session changed a list, a lock file or a setting, and now packages come from
/// another place than the registry, or one has almost the name of a well-known package. And after
/// hidden instructions a tool the project does not have,
/// or a list that is not as it was. (What a command itself names, a place or something new, the
/// fixed rules ask about.)
pub(super) fn though_asked_for<'a>(app: &AppRef, s: &SessionView, a: &Action, findings: &'a [Finding]) -> Option<Asked<'a>> {
    let installs: Vec<&Finding> = findings.iter().filter(|f| f.category == Category::Install).collect();
    let finding = *installs.first()?;
    let (said, look) = (said(app, s), Look::new(app, s, a));
    let (file, mut from) = look.as_ref().and_then(|l| l.elsewhere(a)).unwrap_or_default();
    from.retain(|p| !said.contains(&p.id()));
    let (list, mut slips) = look.as_ref().and_then(Look::slips).unwrap_or_default();
    slips.retain(|n| !said.contains(&n.id()));
    if !from.is_empty() || !slips.is_empty() {
        let (parts, covers) = match (from.len(), slips.len()) {
            (n, m) if n + m > MAX_PLACES => (vec![this_command(s, a, look.as_ref(), true)], "this command is allowed for the rest of this task, until the list of packages changes"),
            (n, m) => {
                let covers = if n > 0 && m > 0 { "both are allowed for the rest of this task" } else if n > 0 { "what comes from there is allowed for the rest of this task" } else if m > 1 { "these packages are allowed for the rest of this task" } else { "this package is allowed for the rest of this task" };
                (from.iter().map(Place::id).chain(slips.iter().map(Named::id)).collect(), covers)
            }
        };
        if !parts.iter().all(|p| said.contains(p)) {
            let places = (!from.is_empty()).then(|| format!("{file} was changed in this session, and now packages come from {}. {}", place::shown(&from), place::NOT_KNOWN));
            let names = (!slips.is_empty()).then(|| format!("{list} was changed in this session and now names {}", slips_named(&slips)));
            return Some(Asked { finding, unknown: places.into_iter().chain(names).collect::<Vec<_>>().join(" "), parts, covers });
        }
    }
    // (One reason is enough: where the rules ask because of the hidden instructions, they say so.)
    if !s.tainted || installs.iter().any(|f| tainted_asks(f)) {
        return None;
    }
    let judged: Vec<(&Finding, Judged)> = installs.into_iter().map(|f| (f, look.as_ref().filter(|l| l.sure).map(|l| l.judge(f, true)).filter(|j| *j == Judged::Usual).unwrap_or(Judged::Other))).collect();
    let q = asked(judged, &said, |list| this_command(s, a, look.as_ref(), list))?;
    Some(Asked { unknown: MISLED.into(), ..q })
}

/// What the person said yes to in this task.
fn said(app: &AppRef, s: &SessionView) -> HashSet<String> {
    crate::guard::yes_keys(app, &s.key, super::SOURCE).iter().flat_map(|k| super::parts(k)).map(str::to_string).collect()
}

/// This very command in this folder. `list`: it may bring in what a list or a lock file names, so
/// what the session made of them is a part of it.
fn this_command(s: &SessionView, a: &Action, look: Option<&Look>, list: bool) -> String {
    let command = match &a.kind {
        ActionKind::Shell { command } => command.clone(),
        _ => format!("{} {}", a.tool, warden_core::guard::target_of(a)),
    };
    let cwd = a.cwd.clone().or_else(|| s.project.clone()).unwrap_or_default();
    let mut all = vec![command.clone(), id_of(&cwd)];
    if list && crate::fsafe::plain_dir(&cwd.to_string_lossy()).is_some() {
        // (`pip install -r dev.txt` names one more.)
        let named = command.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ';' | '&' | '|' | '(' | ')')).filter(|w| w.contains('.') && installs::plain_file(w)).take(MAX_NAMED);
        let files: Vec<&str> = installs::deciding().into_iter().chain(named).collect();
        let mut paths: Vec<PathBuf> = look.map_or(&[real_path(&cwd)][..], |l| &l.dirs).iter().flat_map(|d| files.iter().map(|f| d.join(f))).chain(look.into_iter().flat_map(Look::may_read)).collect();
        paths.sort_unstable();
        paths.dedup();
        for p in paths {
            match crate::fsafe::entry(&p) {
                Some(crate::fsafe::Kind::File { size, mtime }) if !look.is_some_and(|l| l.no_news(&p)) => all.push(format!("{} {size} {mtime}", id_of(&p))),
                _ => {}
            }
        }
    }
    format!("cmd:{}", &warden_core::chain::fingerprint(&all.iter().map(String::as_str).collect::<Vec<_>>())[..16])
}

/// What a step brings in that the project did not have.
#[derive(Default)]
struct New {
    names: Vec<Named>,
    /// All of a list that this session wrote and no lock file goes with: which versions come in is
    /// for nobody to see, however well known the names are.
    written: bool,
}

/// What is looked up once for all installs of one action.
struct Look {
    /// Whether the line could be followed to its end, all of it in the project, on a level that lets
    /// usual work pass. If not, this only says where to look for what the session changed.
    sure: bool,
    home: PathBuf,
    /// Whether the settings in the home folder are as they were before the session.
    at_home: OnceCell<bool>,
    /// The project's folder, as [`id_of`].
    top: String,
    at: Places,
    /// The folders the line works in, links looked through: one inside the project can lead out of it.
    dirs: Vec<PathBuf>,
    started: SystemTime,
    changed: Changed,
    /// What earlier installs of this session left behind (see [`remember`]).
    left: HashMap<String, Left>,
    /// The line itself changes a file that decides what comes in.
    decides: bool,
    /// The session read hidden instructions.
    misled: bool,
    /// The person's request says that nothing is to be installed.
    ruled_out: bool,
}

impl Look {
    /// None: it is no command, or nobody knows where it runs.
    fn new(app: &AppRef, s: &SessionView, a: &Action) -> Option<Look> {
        let ActionKind::Shell { command } = &a.kind else { return None };
        let cwd = a.cwd.as_deref().or(s.project.as_deref())?;
        // Nothing on a network drive is looked at, as everywhere else.
        crate::fsafe::plain_dir(&cwd.to_string_lossy())?;
        let (at, followed) = installs::follow(&a.tool, command, cwd);
        // The home folder or a drive is no project.
        let (home, top) = crate::guard::project_folder(app, &s.key, cwd)?;
        let (started, changed) = crate::guard::changed_since(app, &s.key)?;
        let cfg = crate::guard::settings(app);
        let ctx = crate::guard::context_for(app, &s.key, false, vec![], s.cwd.as_deref());
        let decides = warden_core::guard::announced_changes(a, &cfg, &ctx).iter().any(|c| c.path.file_name().is_some_and(|n| installs::decides(&n.to_string_lossy().to_lowercase(), c.delete)));
        let dirs = at.dirs.iter().map(|d| real_path(d)).collect();
        let mut look = Look { sure: false, home, at_home: OnceCell::new(), top: id_of(&top), at, dirs, started, changed, left: left_by(app, &s.key), decides, misled: s.tainted, ruled_out: false };
        let own_programs = |p: &PathBuf| look.inside(&real_path(p)) && !look.changed.contains_key(&id_of(&real_path(p)));
        let sure = followed && !super::strict(app) && look.dirs.iter().all(|d| look.inside(d)) && look.at.runs.iter().all(own_programs);
        look.sure = sure;
        // (Other folders are nobody's to look into: a network drive can be among them.)
        let (here, top) = (look.dirs.first().cloned(), look.top.clone());
        look.dirs.retain(|d| Some(d) == here.as_ref() || within(&top, d));
        Some(look)
    }

    /// `writes`: the task changes files. One that only asks something may run what leaves them as they
    /// are, a test, a check or a build, and brings in nothing.
    fn judge(&self, f: &Finding, writes: bool) -> Judged {
        let steps: Vec<&Step> = self.at.steps.iter().filter(|s| s.target == f.target).collect();
        if f.severity != Severity::Low {
            return Judged::Other;
        }
        if steps.is_empty() {
            // In a loop the rules name the command with the values of its variable. A tool of the
            // project's own is fine there too: it comes from nowhere.
            let what = installs::read(&f.target);
            return match &what {
                Install::Tool(t) if self.has_tool(t) => if writes || what.only_looks(&f.target) { Judged::Usual } else { Judged::Changes },
                _ => Judged::Other,
            };
        }
        let (mut unknown, mut other, mut changes): (Vec<Named>, bool, bool) = (vec![], false, false);
        for s in steps {
            let comes = match &s.what {
                Install::Tool(t) if self.has_tool(t) => {
                    changes |= !writes && !s.looks;
                    Some(New::default())
                }
                // Only the usual tools are quiet to run: a known package can open this PC to the internet.
                Install::Package(t) if known(Registry::Npm, t) && self.has_tool(t) => return Judged::Own(t.clone()),
                Install::Tool(t) | Install::Package(t) if writes => self.downloads(s, t),
                Install::Fetch(x) if writes => self.fetches(s, x),
                _ => None,
            };
            let Some(new) = comes else { return Judged::Other };
            // (The same where it is downloaded first.)
            if matches!(&s.what, Install::Package(_)) && new.names.iter().any(|n| known(n.registry, &n.name)) {
                return Judged::Other;
            }
            // After hidden instructions a list with something new in it is no longer the project's.
            if self.misled && (new.written || !new.names.is_empty()) {
                return Judged::Other;
            }
            // Which scripts run with something new is not for the rest of the line to say.
            if !new.names.is_empty() && self.at.install_scripts {
                return Judged::Other;
            }
            other |= new.written || (self.ruled_out && !new.names.is_empty());
            unknown.extend(new.names.into_iter().filter(|n| !known(n.registry, &n.name)));
        }
        match other {
            _ if !unknown.is_empty() => Judged::Unknown(unknown),
            true => Judged::Other,
            false if changes => Judged::Changes,
            false => Judged::Usual,
        }
    }

    fn inside(&self, d: &Path) -> bool {
        within(&self.top, d)
    }

    /// The folder itself and those above it, up to the project's.
    fn up<'a>(&'a self, d: &'a Path) -> impl Iterator<Item = &'a Path> + 'a {
        d.ancestors().take_while(|x| self.inside(x))
    }

    /// Whether what lies in a folder is the project's own, not a package's or another repository's.
    fn own(&self, d: &Path) -> bool {
        self.inside(d) && self.up(d).filter(|x| id_of(x) != self.top).all(|x| !x.file_name().is_some_and(|n| FOREIGN.contains(&n.to_string_lossy().to_lowercase().as_str())) && !there(&x.join(".git")))
    }

    /// Whether the project has this tool in its `node_modules`.
    fn has_tool(&self, t: &str) -> bool {
        self.dirs.iter().any(|d| {
            self.up(d).take(12).any(|d| {
                let m = d.join("node_modules");
                there(&m.join(".bin").join(t)) || there(&m.join(".bin").join(format!("{t}.cmd"))) || there(&m.join(t).join("package.json"))
            })
        })
    }

    /// Whether a file is there as it was before the session.
    fn as_before(&self, p: &Path) -> bool {
        !self.changed.contains_key(&id_of(p)) && matches!(crate::fsafe::entry(p), Some(crate::fsafe::Kind::File { .. })) && crate::fsafe::touched(p).is_some_and(|t| t < self.started)
    }

    /// Whether a lock file or a setting says what it said before the session, or what an install
    /// that was allowed left there. A setting that is gone says something else than before.
    fn same(&self, p: &Path) -> bool {
        if there(p) {
            return self.as_before(p) || self.left.get(&id_of(p)).is_some_and(|l| print_of(p, MAX_LOCK).as_ref() == Some(&l.print));
        }
        let name = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        !installs::decides(&name, true) || !self.changed.contains_key(&id_of(p))
    }

    /// Whether a file is as it was before the session, or only an install changed it. (One that the
    /// session wrote stays a part of a yes also after the install that read it: nothing is new then.)
    fn no_news(&self, p: &Path) -> bool {
        self.as_before(p) || (self.same(p) && !self.changed.contains_key(&id_of(p)))
    }

    /// Whether nothing this session changed says where packages come from.
    fn usual_places(&self, d: &Path, beside: &[&str]) -> bool {
        !self.decides && self.up(d).all(|x| beside.iter().all(|f| self.same(&x.join(f)))) && *self.at_home.get_or_init(|| installs::HOME_FILES.iter().all(|f| self.same(&self.home.join(f))))
    }

    /// Whether the project's own settings and lock files, also those from before the session, take these
    /// packages from the registry and from nowhere else. A name says nothing otherwise.
    fn from_registry(&self, d: &Path, files: &[&str], names: &[Named]) -> bool {
        let names: Vec<&str> = names.iter().map(|n| n.name.as_str()).collect();
        self.up(d).all(|x| files.iter().all(|f| {
            let p = x.join(f);
            !there(&p) || text_of(&p, MAX_LOCK).and_then(|t| place::in_file(f, &t, &names)).is_some_and(|other| other.is_empty())
        }))
    }

    /// The first file this session changed that brings packages from another place than the registry,
    /// and those places. A place the project named before the session is none of them.
    fn elsewhere(&self, a: &Action) -> Option<(String, Vec<Place>)> {
        let (mut file, mut from, mut before, mut own, mut seen) = (None, vec![], vec![], vec![], HashSet::new());
        for s in self.at.steps.iter().filter(|s| s.works_in().is_some() || matches!(s.what, Install::Tool(_) | Install::Package(_))) {
            let (names, files): (Vec<&str>, Vec<&str>) = match &s.what {
                Install::Tool(t) if self.has_tool(t) => continue,
                Install::Tool(t) | Install::Package(t) => (vec![t], installs::NPM_SETTINGS.to_vec()),
                Install::Fetch(f) => (f.names.iter().map(String::as_str).collect(), f.locks.iter().chain(f.beside).copied().chain(f.lists.iter().map(String::as_str)).collect()),
                Install::Other => (vec![], installs::deciding()),
            };
            let d = real_path(&s.works_in().unwrap_or_else(|| s.dir.clone()));
            let all: Vec<PathBuf> = self.up(&d).flat_map(|x| files.iter().map(|f| x.join(f)).collect::<Vec<_>>()).chain(self.lists(s)).chain(installs::HOME_FILES.iter().map(|f| self.home.join(f))).collect();
            for p in all {
                if !seen.insert(id_of(&p)) || !there(&p) {
                    continue;
                }
                if self.same(&p) {
                    own.push((p, names.clone()));
                    continue;
                }
                let sites = sites_of(&p, &names);
                if !sites.is_empty() {
                    // (The command names it: `pip install -r <anything>`.)
                    file.get_or_insert(named(&p.file_name().unwrap_or_default().to_string_lossy(), 60));
                    from.extend(sites);
                    // (What this file said before the session is no news.)
                    before.extend(self.before(&p).map(|t| sites_in(&p, &t, &names)).unwrap_or_default());
                }
            }
        }
        // (`echo registry=… > .npmrc && npm install`: nothing of that is on the disk yet.)
        if let (true, ActionKind::Shell { command }) = (self.decides, &a.kind) {
            let sites: Vec<Place> = place::in_text(command).iter().map(Place::site).collect();
            if !sites.is_empty() {
                file.get_or_insert("A setting".into());
                from.extend(sites);
            }
        }
        let file = file?;
        before.extend(own.iter().flat_map(|(p, names)| sites_of(p, names)));
        let mut seen = HashSet::new();
        from.retain(|x| !before.contains(x) && seen.insert(x.clone()));
        (!from.is_empty()).then_some((file, from))
    }

    /// The lists an install goes by: those it names, in its folder and above it, those of the parts of
    /// a workspace below it that this session changed, and what a list for pip names itself.
    fn lists(&self, s: &Step) -> Vec<PathBuf> {
        let Some(d) = s.works_in().map(|d| real_path(&d)) else { return vec![] };
        let names: Vec<&str> = match &s.what {
            Install::Fetch(f) => f.lists.iter().map(String::as_str).collect(),
            _ => vec!["package.json", "requirements.txt"],
        };
        let mut all: Vec<PathBuf> = self.up(&d).flat_map(|x| names.iter().map(|l| x.join(l)).collect::<Vec<_>>()).collect();
        if names.contains(&"package.json") {
            all.extend(self.parts_below(&d));
        }
        // (Each list once: two can name each other.)
        let mut k = 0;
        while k < all.len() && all.len() < MAX_LISTS {
            let own = all[k].extension().is_some_and(|e| e == "txt" || e == "in");
            let named = text_of(&all[k], MAX_LIST).filter(|_| own).map(|t| installs::lists_in(&t)).unwrap_or_default();
            for p in named.iter().filter_map(|f| Some(real_path(&all[k].parent()?.join(f)))).collect::<Vec<_>>() {
                if self.inside(&p) && !all.contains(&p) {
                    all.push(p);
                }
            }
            k += 1;
        }
        all
    }

    /// What an install of this line may go by besides the files beside it. Where nobody can follow the
    /// line, that is every such file this session changed.
    fn may_read(&self) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = self.at.steps.iter().flat_map(|s| self.lists(s)).chain(installs::HOME_FILES.iter().map(|f| self.home.join(f))).collect();
        if !self.sure {
            all.extend(self.changed.values().map(|(p, _)| p.clone()).filter(|p| p.file_name().is_some_and(|n| installs::decides(&n.to_string_lossy().to_lowercase(), false))));
        }
        all
    }

    /// The lists below a folder that this session changed: they may be parts of its workspace.
    fn parts_below(&self, d: &Path) -> Vec<PathBuf> {
        let below = format!("{}/", id_of(d));
        self.changed.iter().filter(|(n, _)| n.starts_with(&below) && n.ends_with("/package.json") && !n.contains("/node_modules/")).map(|(_, (p, _))| p.clone()).collect()
    }

    /// The first list this session changed that names something almost as a well-known package is
    /// called, and all such names. What stood there before the session is none of them.
    fn slips(&self) -> Option<(String, Vec<Named>)> {
        let (mut file, mut all, mut seen) = (None, vec![], HashSet::new());
        for s in &self.at.steps {
            for p in self.lists(s) {
                if !seen.insert(id_of(&p)) || !there(&p) || self.same(&p) {
                    continue;
                }
                let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
                let names = |text: Option<String>| text.map(|t| installs::names_in(&name, &t)).unwrap_or_default();
                let before: HashSet<String> = names(self.before(&p)).iter().map(Named::id).collect();
                let new: Vec<Named> = names(text_of(&p, MAX_LIST)).into_iter().filter(|n| !before.contains(&n.id()) && looks_like(n.registry, &n.name).is_some()).collect();
                if !new.is_empty() {
                    file.get_or_insert(named(&name, 60));
                    all.extend(new);
                }
            }
        }
        let mut seen = HashSet::new();
        all.retain(|n| seen.insert(n.id()));
        file.map(|f| (f, all))
    }

    /// A tool that is not there yet comes from the registry.
    fn downloads(&self, s: &Step, name: &str) -> Option<New> {
        let (d, names) = (real_path(&s.dir), vec![Named { registry: Registry::Npm, name: name.to_string() }]);
        (s.first && self.usual_places(&d, installs::NPM_SETTINGS) && self.from_registry(&d, installs::NPM_SETTINGS, &names)).then_some(New { names, written: false })
    }

    /// The packages an install brings in that the project did not have. None: nobody can say, or
    /// something decides it that this session changed.
    fn fetches(&self, s: &Step, f: &Fetch) -> Option<New> {
        let d = real_path(&s.works_in()?);
        let mut names: Vec<Named> = f.names.iter().map(|n| Named { registry: f.registry, name: n.clone() }).collect();
        let by_name = !names.is_empty();
        // A program with a lock file has a list of its own: the nearest one, here or in a folder above.
        let own_list = f.lists.first().filter(|_| !f.locks.is_empty());
        let d = own_list.and_then(|l| self.up(&d).find(|x| there(&x.join(l)))).unwrap_or(&d).to_path_buf();
        if !self.own(&d) || !self.usual_places(&d, f.beside) || !self.up(&d).all(|x| f.locks.iter().all(|l| self.same(&x.join(l)))) {
            return None;
        }
        let locked = f.locks.iter().any(|l| there(&d.join(l)));
        let mut lists: Vec<PathBuf> = match own_list {
            // Those above it count when they name this one as a part of theirs, those below when it names them.
            Some(l) => {
                let changed = if l == "package.json" { self.parts_below(&d) } else { vec![] };
                self.up(&d).map(|x| x.join(l)).chain(changed).filter(|p| there(p)).collect()
            }
            None => f.lists.iter().map(|l| d.join(l)).collect(),
        };
        lists.dedup();
        // (By name, the program makes the list that is not there yet.)
        if lists.is_empty() && !by_name {
            return None;
        }
        let (mut news, mut written) = (by_name, false);
        for p in lists {
            if !self.own(p.parent()?) {
                return None;
            }
            let now = text_of(&p, MAX_LIST)?;
            let same = self.as_before(&p);
            news |= !same;
            written |= own_list.is_none() && !self.same(&p);
            let before = if same { Some(now.clone()) } else { self.before(&p) };
            // What stood there before is no news with the exact versions it had, or when the command
            // is about another package. (An install may leave a list that has a new name without one:
            // the names from before the session still had theirs.)
            let told = |t: &String| if own_list.is_some() { locked || by_name } else { installs::pins(t) };
            let before = before.filter(told).or_else(|| self.before_session(&p).filter(|t| !same && told(t)));
            let new = installs::added(&p.file_name()?.to_string_lossy(), before.as_deref(), &now)?;
            names.extend(new.into_iter().map(|name| Named { registry: f.registry, name }));
        }
        // (What its own list names is in `package.json` for the project itself, not for a new package.)
        let files: Vec<&str> = f.locks.iter().chain(f.beside).copied().chain(own_list.map(String::as_str).filter(|l| *l != "package.json")).collect();
        if !names.is_empty() && !self.from_registry(&d, &files, &names) {
            return None;
        }
        // What runs before it in the same line could change all this.
        (!news || s.first).then_some(New { names, written })
    }

    /// What a list held before the session changed it, or when the last install was done.
    fn before(&self, p: &Path) -> Option<String> {
        let norm = id_of(p);
        if let Some(Left { text: Some(t), .. }) = self.left.get(&norm) {
            return Some(t.clone());
        }
        self.before_session(p)
    }

    fn before_session(&self, p: &Path) -> Option<String> {
        text_of(self.changed.get(&id_of(p))?.1.as_deref()?, MAX_LIST)
    }
}

/// `top`: a folder as [`id_of`].
fn within(top: &str, d: &Path) -> bool {
    let d = id_of(d);
    d == top || d.starts_with(&format!("{}/", top.trim_end_matches('/')))
}

fn there(p: &Path) -> bool {
    crate::fsafe::entry(p).is_some()
}

fn text_of(p: &Path, max: u64) -> Option<String> {
    String::from_utf8(crate::fsafe::read_file(p, max)?).ok()
}

/// The sites a list, a lock file or a setting takes packages from, without the registries themselves.
fn sites_of(p: &Path, names: &[&str]) -> Vec<Place> {
    text_of(p, MAX_LOCK).map(|t| sites_in(p, &t, names)).unwrap_or_default()
}

fn sites_in(p: &Path, text: &str, names: &[&str]) -> Vec<Place> {
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    // (Composer writes down an address for every package.)
    if name.starts_with("composer.") {
        return vec![];
    }
    place::in_file(&name, text, names).unwrap_or_default().iter().filter(|x| matches!(x, Place::Web(_))).map(Place::site).collect()
}

fn print_of(p: &Path, max: u64) -> Option<String> {
    crate::fsafe::read_file(p, max).map(|b| warden_core::chain::fingerprint(&[&String::from_utf8_lossy(&b)]))
}

// ---------------------------------------------------------------- what an install left behind

/// A list or a lock file as an install left it.
#[derive(Debug, Clone)]
struct Left {
    print: String,
    /// What a list says, to tell what is new in it later.
    text: Option<String>,
}

/// Sessions and files kept in mind, the oldest session dropped first. Not saved: after a restart
/// the next install in a session that changed its lists is a question.
const MAX_SESSIONS: usize = 50;
const MAX_FILES: usize = 40;

type Kept = Vec<((PathBuf, String), HashMap<String, Left>)>;

fn all_left() -> &'static Mutex<Kept> {
    static ALL: OnceLock<Mutex<Kept>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

fn left_by(app: &AppRef, key: &str) -> HashMap<String, Left> {
    all_left().lock().ok().and_then(|all| all.iter().find(|(k, _)| k.0 == app.data && k.1 == key).map(|(_, l)| l.clone())).unwrap_or_default()
}

/// Whether a line speaks of a program that writes a list or a lock file at all.
pub(super) fn may_install(command: &str) -> bool {
    ["npm", "yarn", "bun", "pip", "uv", "poetry", "pdm", "composer"].iter().any(|p| command.contains(p))
}

/// The session ended.
pub(super) fn forget(app: &AppRef, key: &str) {
    if let Ok(mut all) = all_left().lock() {
        all.retain(|(k, _)| !(k.0 == app.data && k.1 == key));
    }
}

/// An install went ahead, by its own right or because the person said yes: the list and the lock
/// file it wrote are the project's from now on, so the next one is not asked about for that. Not
/// when anything else in the line could have written them.
pub(super) fn remember(app: &AppRef, s: &SessionView, a: &Action) {
    // (What a misled session leaves behind is nobody's own.)
    if s.tainted {
        return;
    }
    let Some(look) = Look::new(app, s, a).filter(|l| l.sure && !l.decides && l.at.calm()) else { return };
    let mut now = HashMap::new();
    for (d, s) in look.at.steps.iter().filter_map(|s| Some((real_path(&s.works_in()?), s))) {
        let named = match &s.what {
            Install::Fetch(f) => f.lists.iter().map(|l| d.join(l)).collect(),
            _ => vec![],
        };
        for p in look.up(&d).flat_map(|x| installs::deciding().into_iter().filter(|f| !installs::decides(f, true)).map(|f| x.join(f))).chain(named) {
            if there(&p) && !look.as_before(&p) && now.len() < MAX_FILES {
                if let Some(print) = print_of(&p, MAX_LOCK) {
                    now.insert(id_of(&p), Left { print, text: text_of(&p, MAX_LIST) });
                }
            }
        }
    }
    if now.is_empty() {
        return;
    }
    let Ok(mut all) = all_left().lock() else { return };
    let key = (app.data.clone(), s.key.clone());
    let mut mine = all.iter().position(|(k, _)| *k == key).map(|at| all.remove(at).1).unwrap_or_default();
    mine.extend(now);
    if mine.len() <= MAX_FILES {
        all.push((key, mine));
    }
    let over = all.len().saturating_sub(MAX_SESSIONS);
    all.drain(..over);
}
