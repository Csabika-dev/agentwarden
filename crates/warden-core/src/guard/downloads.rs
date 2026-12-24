//! Which files a command gets from the internet, and which files it starts. The rules judge one
//! command by itself: `curl -o a.sh https://...` and, in the next command, `bash a.sh` are only seen
//! together by someone who remembers the first (wardend's `downloads`).
use std::collections::HashSet;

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
