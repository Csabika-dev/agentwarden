//! Which files a command gets from the internet, and which files it starts. The rules judge one
//! command by itself: `curl -o a.sh https://...` and, in the next command, `bash a.sh` are only seen
//! together by someone who remembers the first (wardend's `downloads`).
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::paths::{self, file_name, Places};
use super::shell::Look;
use super::{Action, Context, GuardConfig, System};

/// What a command does with files from the internet, as far as it says so itself. Paths are full,
/// and in the normal form the rules compare.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Downloads {
    pub saved: Vec<Saved>,
    pub started: Started,
    /// Files it copies, moves or names anew: from where (it can be a pattern), and to where.
    pub moved: Vec<(String, String)>,
}

impl Downloads {
    /// Where a file that lies at `path` can be found as well when the command is done.
    pub fn taken_to(&self, path: &str) -> Vec<String> {
        let mut out = vec![];
        for (from, to) in &self.moved {
            if let Some(below) = path.strip_prefix(from.as_str()).filter(|b| b.starts_with('/')) {
                out.extend([format!("{to}{below}"), format!("{to}/{}{below}", file_name(from))]);
            } else if from == path || matches(from, path) {
                // (A folder gets it under the name it has.)
                out.extend([to.clone(), format!("{to}/{}", file_name(path))]);
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    /// [`SOMEWHERE`] stands for a folder that is only known when the command runs.
    pub path: String,
    /// The site it comes from, where the command says it.
    pub from: Option<String>,
}

/// The files that a command starts, installs, or gives to a shell or to another language's program.
/// (In sets, so that a long command and a long list of files are not compared one by one.)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Started {
    paths: HashSet<String>,
    /// Paths in a folder that is only known when the command runs.
    loose: HashSet<String>,
    patterns: HashSet<String>,
    /// The last names of all of them.
    names: HashSet<String>,
    /// Those without a folder: a program of this name can be an installed one.
    programs: HashSet<String>,
}

/// Files remembered for one session. When there are more, the next download asks.
const KEPT: usize = 200;
/// Files one question names, and characters of a name.
const NAMED: usize = 2;
const NAME: usize = 60;

/// A file on the list of its session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Got {
    pub path: String,
    /// The site it came from, where the command said it.
    pub from: Option<String>,
    /// What a yes covers: this file as it was downloaded then, under every name it gets.
    pub key: String,
}

/// What a command does with the list of its session: the files on it that it starts, and whether it
/// downloads more than there is room for. Its own are on the list afterwards, each with a new key.
pub fn remember(files: &mut Vec<Got>, seen: &Downloads, mut new_key: impl FnMut(&str) -> String) -> (Vec<Got>, bool) {
    let mut started: Vec<Got> = files.iter().rev().filter(|g| seen.started.has(&g.path)).cloned().collect();
    let mut once = HashSet::new();
    started.retain(|g| once.insert(g.key.clone()));
    // Another name for a file that is on the list.
    let mut new: Vec<Got> = files.iter().flat_map(|g| seen.taken_to(&g.path).into_iter().map(|path| Got { path, ..g.clone() })).collect();
    new.extend(seen.saved.iter().map(|x| Got { path: x.path.clone(), from: x.from.clone(), key: new_key(&x.path) }));
    let mut full = false;
    for g in new {
        files.retain(|x| x.path != g.path);
        full |= files.len() >= KEPT;
        if !full {
            files.push(g);
        }
    }
    (started, full)
}

/// What a yes to these files is kept by.
pub fn yes_to(files: &[Got]) -> String {
    files.iter().map(|g| g.key.as_str()).collect::<Vec<_>>().join(",")
}

/// What the question says about these files.
pub fn run_question(tool: &str, files: &[Got]) -> String {
    let name = |g: &Got| super::named(&crate::runlater::short(file_name(&g.path), NAME), usize::MAX);
    let site = |g: &Got| g.from.as_deref().map(|s| crate::runlater::short(s, NAME));
    if let [one] = files {
        let from = site(one).map_or(String::new(), |s| format!("The file {} came from {s}. ", name(one)));
        let what = if from.is_empty() { name(one) } else { "it".to_string() };
        return format!("{tool} wants to run a file that it downloaded in this session. {from}AgentWarden has not checked what {what} does.");
    }
    let shown: Vec<String> = files.iter().take(NAMED).map(|g| name(g) + &site(g).map_or(String::new(), |s| format!(" (from {s})"))).collect();
    let more = files.len().saturating_sub(NAMED);
    let list = if more > 0 { format!("{} and {more} more", shown.join(", ")) } else { shown.join(" and ") };
    format!("{tool} wants to run files that it downloaded in this session: {list}. AgentWarden has not checked what they do.")
}

/// The question when there is no room for more.
pub fn too_many(tool: &str) -> String {
    format!("{tool} wants to download more files than AgentWarden can remember. It downloaded over {KEPT} files in this session, and AgentWarden could not warn you when one of the new ones is started.")
}

/// `cd $(mktemp -d) && curl -O https://...`
const SOMEWHERE: &str = "?/";

/// What Windows adds to the name of a program (`tool` starts `tool.exe`).
const ENDINGS: &[&str] = &[".exe", ".bat", ".cmd", ".com", ".ps1"];

/// Whether a path is a pattern that this file matches.
fn matches(pattern: &str, file: &str) -> bool {
    pattern.contains(['*', '?', '[']) && paths::glob(pattern, file)
}

/// The names that start the file `saved`.
fn names_of(saved: &str) -> impl Iterator<Item = &str> {
    std::iter::once(saved).chain(ENDINGS.iter().filter_map(|e| saved.strip_suffix(e)))
}

/// Whether what is started as `name` can be the file `saved`.
pub(super) fn same_program(name: &str, saved: &str) -> bool {
    name == saved || saved.strip_prefix(name).is_some_and(|end| ENDINGS.contains(&end))
}

impl Started {
    /// Whether the file at this path is one of them.
    pub fn has(&self, saved: &str) -> bool {
        let (dir, file) = saved.rsplit_once('/').unwrap_or(("", saved));
        let below = |set: &HashSet<String>| !set.is_empty() && saved.match_indices('/').any(|(k, _)| names_of(&saved[k + 1..]).any(|n| set.contains(n)));
        names_of(saved).any(|n| self.paths.contains(n))
            || self.patterns.iter().any(|p| paths::glob(p, saved))
            || (saved.starts_with(SOMEWHERE) && names_of(file).any(|n| self.names.contains(n)))
            || below(&self.loose)
            || (matches!(file_name(dir), "bin" | "sbin") && names_of(file).any(|n| self.programs.contains(n)))
    }

    fn add(&mut self, path: String) {
        self.names.insert(file_name(&path).to_string());
        let kind = if path.contains(['*', '?', '[']) { &mut self.patterns } else if paths::is_absolute(&path) { &mut self.paths } else { &mut self.loose };
        kind.insert(path);
    }
}

/// Whether a command can save a file from the internet at all, by a quick look at its text.
pub fn may_save(command: &str) -> bool {
    // (Signs that the shells take out of a name: `c^url`, `w"get"`.)
    let bare: String = command.chars().filter(|c| !matches!(c, '\'' | '"' | '^' | '`' | '\\')).collect::<String>().to_ascii_lowercase();
    ["curl", "wget", "aria2c", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "bitstransfer", "bitsadmin", "certutil", "downloadfile"].iter().any(|p| bare.contains(p))
}

/// What an action does with files from the internet.
pub fn downloads(action: &Action, cfg: &GuardConfig, ctx: &Context) -> Downloads {
    let found = super::look_at(action, cfg, ctx, super::Found { started: Some(Started::default()), ..Default::default() });
    let places = Places::new(action.cwd.as_deref(), cfg, ctx);
    let text = |p: &std::path::Path| one_name(&places, p.to_string_lossy().replace('\\', "/").to_lowercase());
    let moved = found.changes.iter().filter(|c| !c.delete).filter_map(|c| Some((text(c.from.as_deref()?), text(&c.path)))).collect();
    Downloads { saved: found.saved, started: found.started.unwrap_or_default(), moved }
}

/// Git Bash's `/tmp` is the folder that PowerShell calls `$env:TEMP`.
fn one_name(pl: &Places, p: String) -> String {
    match p.strip_prefix("/tmp/") {
        Some(rest) if pl.system == System::Windows && !pl.home.is_empty() => format!("{}/appdata/local/temp/{rest}", pl.home),
        _ => p,
    }
}

impl Look<'_> {
    /// A file that the command saves from the internet, from `url`.
    pub(super) fn saves(&mut self, file: &str, url: Option<&str>) {
        let site = |u: &str| {
            let rest = u.split_once("://").map_or(u, |(_, rest)| rest);
            let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
            (!host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))).then(|| host.to_ascii_lowercase())
        };
        let from = url.and_then(site);
        let full = |f: &str| f.starts_with(['~', '$', '%']) || paths::is_absolute(&f.replace('\\', "/"));
        for f in self.filled(file) {
            let Some(path) = self.norm(&f).map(|p| one_name(self.pl, p)) else { continue };
            let known = paths::is_absolute(&path) && (full(&f) || !self.somewhere);
            self.found.saved.push(Saved { path: if known { path } else { format!("{SOMEWHERE}{}", file_name(&path)) }, from: from.clone() });
        }
    }

    /// A file that the command starts. `here`: a name without a folder is one in this folder.
    pub(super) fn starts(&mut self, file: &str, here: bool) {
        if self.found.started.is_none() {
            return;
        }
        let program = (!file.contains(['/', '\\'])).then(|| file.to_lowercase());
        let files = if here || program.is_none() { self.filled(file) } else { vec![] };
        let all: Vec<String> = files.iter().filter_map(|f| self.norm(f)).map(|p| one_name(self.pl, p)).collect();
        if let Some(started) = &mut self.found.started {
            all.into_iter().for_each(|path| started.add(path));
            started.programs.extend(program);
        }
    }
}
