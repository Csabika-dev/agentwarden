//! The variables a command line sets for itself, put back into the words that use them, so
//! that `K=~/.ssh/id_rsa; cat $K` is judged like `cat ~/.ssh/id_rsa`.
//!
//! Which value a variable has when it is used can depend on what happens while the line runs
//! (`[ -f x ] && K=a`). So every value the line gives it counts, and a word stands for each
//! text it can become. Where a value is only known when the line runs (`K=$(...)`, `read K`),
//! the word as it is written stays one of them: it is judged as a word nobody can work out.
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};

use super::shell::Sh;

/// Text that one action may make beyond its own line: what its variables become, and the texts in
/// it that are read as commands or code of their own. Far more than a command somebody wrote needs,
/// and little enough to look at all of it at once.
const MAX_TEXT: usize = 400_000;
/// How far the end of `${...}` or `$(...)` is looked for.
pub(super) const MAX_BRACKET: usize = 600;
/// Variables set from variables that are set from variables: how deep that is followed. (Deeper
/// than that is too much.)
const MAX_DEPTH: usize = 40;
/// How many of the values that a variable had before it grew are kept.
const MAX_LEFT_IN: usize = 16;

/// How a word of a command uses `$`, and what else its shell puts a value in for.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub(super) struct Mark {
    /// Outside quotes: what the shell puts there is split into words again (not PowerShell).
    pub bare: bool,
    /// In double quotes.
    pub quoted: bool,
    /// As a plain sign: in single quotes, or escaped.
    pub plain: bool,
    /// The word begins with a quote.
    pub text: bool,
    /// What the first `$` or bracket in it is, where that stands outside quotes.
    pub open: Opens,
}

/// What a word can stand for that its shell takes apart at the blanks in there.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub(super) enum Opens {
    #[default]
    Nothing,
    /// `$PWD/x`, and in cmd `%CD%\\x`.
    Variable,
    /// `$(pwd)/x`: what a command prints.
    Output,
    /// The same for one that prints whole paths: `$(realpath x)`.
    Paths,
}

/// Which of these a shell takes apart. That is asked in a second look at a line only
/// ([`super::shell::Look::taken_apart`]): the first one reads each word as it was meant.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Cuts {
    /// All of them: Bash and its like, and cmd.
    All,
    /// zsh: what a command prints, but no variable.
    Printed,
    /// fish.
    Nothing,
    /// The same look at the line without any of it, to compare with: the blanks of the folders are
    /// signs like others, for `xargs` as well.
    Whole,
}

impl Cuts {
    /// How the shell of this name does it.
    pub fn of(shell: &str) -> Cuts {
        match shell {
            "zsh" => Cuts::Printed,
            "fish" => Cuts::Nothing,
            _ => Cuts::All,
        }
    }

    fn takes(self, what: Opens, sh: Sh) -> bool {
        match (what, sh) {
            (Opens::Nothing, _) | (_, Sh::Ps) => false,
            (_, Sh::Cmd) => true,
            (Opens::Variable, _) => matches!(self, Cuts::All | Cuts::Whole),
            _ => self != Cuts::Nothing,
        }
    }
}

impl Mark {
    /// The word goes on with this, outside quotes. The first one counts.
    pub fn begins(&mut self, what: Opens) {
        if !(self.bare || self.quoted || self.plain) {
            self.open = what;
        }
    }
}

/// A blank at which nothing is taken apart has another sign for as long as that is done: one that
/// stands in the word itself, and one in the path of a folder.
const OF_A_WORD: u32 = 0xf_0000;
const OF_A_FOLDER: u32 = 0x10_0000;

fn kept(c: char, whose: u32) -> char {
    if c.is_whitespace() { char::from_u32(whose + c as u32).unwrap_or(c) } else { c }
}

fn back(c: char, whose: u32) -> char {
    (c as u32).checked_sub(whose).and_then(char::from_u32).filter(|w| w.is_whitespace()).unwrap_or(c)
}

pub(super) fn kept_of_a_folder(c: char) -> char {
    kept(c, OF_A_FOLDER)
}

/// The text with all of its blanks.
pub(super) fn given_back(s: &str) -> String {
    s.chars().map(|c| back(back(c, OF_A_FOLDER), OF_A_WORD)).collect()
}

/// Whether a variable is certain to be set by the command that sets it.
#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub(super) enum Sure {
    /// The command may not run, or runs in a shell of its own.
    #[default]
    No,
    /// It comes after `&&`: certain for what the same `&&` leads to.
    Chain,
    Yes,
}

#[derive(Default, Debug)]
struct Var {
    values: Vec<String>,
    /// What it can have now begins here, and `NAME+=x` makes only that longer. What it had before
    /// stays possible: the first few of it, and what was put into a list.
    now: usize,
    /// How often `NAME+=x` left what it had before in there.
    left_in: usize,
    /// It can also have a value the line does not say.
    unknown: bool,
    /// So it is with what it has now, too.
    open: bool,
    /// How deep in wrapped commands (`bash -c "..."`) it was set: outside it is not.
    level: usize,
}

#[derive(Debug)]
pub(crate) struct Vars {
    /// By name, in lower case (PowerShell and cmd do not tell case apart).
    by_name: HashMap<String, Var>,
    /// What is left of [`MAX_TEXT`].
    left: Cell<usize>,
    /// Names that were used before the line set them.
    missed: RefCell<HashSet<String>>,
    /// The next variables that are set are certain to be.
    pub sure: Sure,
    /// The command at hand is read once for each value of a variable: what one of them adds is not
    /// there for the next.
    pub several: bool,
    /// Names set after `&&`.
    chained: Vec<String>,
    level: usize,
    /// What Bash splits words at besides spaces (`IFS=,`).
    splits: String,
    /// One name can stand for another (`declare -n`): nothing is certain any more.
    linked: bool,
    /// The line is looked at a second time, with its words taken apart like this.
    pub cuts: Option<Cuts>,
}

impl Default for Vars {
    fn default() -> Self {
        Vars { by_name: HashMap::new(), left: Cell::new(MAX_TEXT), missed: RefCell::default(), sure: Sure::No, several: false, chained: vec![], level: 0, splits: String::new(), linked: false, cuts: None }
    }
}

impl Vars {
    /// For a reader that has nobody to tell when it stops: twice the room. The rules, which read
    /// the same texts, stop long before it, and ask.
    pub fn with_more_room() -> Self {
        Vars { left: Cell::new(2 * MAX_TEXT), ..Vars::default() }
    }
}

/// What can stand in front of a PowerShell variable's name.
const SCOPES: &[&str] = &["env:", "script:", "global:", "local:", "private:", "using:", "variable:"];

/// Properties of a PowerShell file object that name the file: `$_.FullName`.
const NAMING: &[&str] = &["fullname", "pspath", "path", "providerpath", "value"];

/// Properties and methods that say something about a file or a text: `$_.Length` is no file.
const ABOUT: &[&str] = &[
    "length", "count", "name", "basename", "extension", "directory", "directoryname", "parent", "root", "exists", "mode", "attributes", "lastwritetime", "creationtime",
    "lastaccesstime", "psiscontainer", "versioninfo", "gettype", "substring", "split", "replace", "trim", "trimstart", "trimend", "tolower", "toupper", "startswith", "endswith",
    "contains", "indexof", "equals", "statuscode", "content",
];

/// The name of a variable as it is kept: `$env:Key`, `${key}` and `[string]$KEY` are `key`.
/// (PowerShell keeps `$key` and `$env:key` apart. Here they are one: it can be either.)
fn plain_name(name: &str) -> Option<String> {
    let mut n = name.trim();
    if n.starts_with('[') {
        n = &n[n.rfind(']')? + 1..];
    }
    let n = n.trim_start_matches('$').trim_start_matches('{').trim_end_matches('}').to_lowercase();
    let n = SCOPES.iter().find_map(|s| n.strip_prefix(s)).unwrap_or(&n);
    let whole = !n.is_empty() && name_len(n) == n.len();
    // `%f`: what a loop of cmd's runs through.
    let looped = n.len() == 2 && n.starts_with('%');
    (whole || looped || matches!(n, "@" | "*")).then(|| if n == "psitem" { "_".to_string() } else { n.to_string() })
}

/// How long the name at the start of `s` is.
fn name_len(s: &str) -> usize {
    s.chars().take_while(|c| c.is_alphanumeric() || *c == '_').map(char::len_utf8).sum()
}

fn scope_len(s: &str) -> usize {
    SCOPES.iter().find(|p| s.get(..p.len()).is_some_and(|t| t.eq_ignore_ascii_case(p))).map_or(0, |p| p.len())
}

/// Where the bracket that `s` starts with is closed.
pub(super) fn closing(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let open = *b.first()?;
    let close = if open == b'(' { b')' } else { b'}' };
    let mut depth = 0usize;
    for (i, c) in b.iter().enumerate().take(MAX_BRACKET) {
        if *c == open {
            depth += 1;
        } else if *c == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// `NAME=x`, `NAME+=x`, `NAME[0]=x`: the name, whether it adds to what is there, and the value.
pub(super) fn assignment(word: &str) -> Option<(&str, bool, &str)> {
    let (name, rest) = word.split_at(name_len(word));
    // (Asked for every bracket of a word, however long that is: no `=` is looked for far behind.)
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) || !rest.starts_with(['=', '+', '[']) {
        return None;
    }
    let (left, value) = rest.split_once('=')?;
    let (left, adds) = left.strip_suffix('+').map_or((left, false), |l| (l, true));
    (left.is_empty() || left.starts_with('[')).then_some((name, adds, value))
}

impl Var {
    fn is_open(&mut self) {
        (self.unknown, self.open) = (true, true);
    }
}

impl Vars {
    /// The variable of this name. One the line did not set can hold anything.
    fn named(&mut self, name: String) -> &mut Var {
        let level = self.level;
        self.by_name.entry(name).or_insert(Var { unknown: true, open: true, level, ..Var::default() })
    }

    /// The line gives `name` this value: one more it can have.
    pub fn set(&mut self, name: &str, value: &str) {
        let Some(name) = plain_name(name) else { return };
        if name == "ifs" {
            self.splits.extend(value.chars().filter(|c| !c.is_whitespace()));
        }
        let (level, sure) = (self.level, if self.linked { Sure::No } else { self.sure });
        let v = self.named(name.clone());
        if v.values.len() - v.now > 64 || !v.values[v.now..].iter().any(|x| x == value) {
            v.values.push(value.to_string());
        }
        if sure != Sure::No {
            let was_unknown = v.unknown;
            (v.unknown, v.open, v.level) = (false, false, level);
            if sure == Sure::Chain && was_unknown {
                self.chained.push(name);
            }
        }
    }

    /// [`Vars::set`], or for `$files += 'x'` one more text in a list, which nothing makes longer.
    pub fn gets(&mut self, name: &str, value: &str, adds: bool) {
        if !adds {
            return self.set(name, value);
        }
        let Some(name) = plain_name(name) else { return };
        let v = self.named(name);
        if v.now > 64 || !v.values[..v.now].iter().any(|x| x == value) {
            v.values.insert(v.now, value.to_string());
            v.now += 1;
        }
    }

    /// Every value the line gives a variable, with its name in small letters.
    pub fn given(&self) -> impl Iterator<Item = (&str, &str)> {
        self.by_name.iter().flat_map(|(name, v)| v.values.iter().map(move |x| (name.as_str(), x.as_str())))
    }

    /// `NAME+=more`.
    pub fn append(&mut self, name: &str, more: &str) {
        let Some(key) = plain_name(name) else { return };
        let size = self.by_name.get(&key).map_or(0, |v| v.values[v.now..].iter().map(|x| x.len() + more.len()).sum());
        let enough = self.spend(size);
        let certain = self.sure == Sure::Yes && !self.several && !self.linked;
        let level = self.level;
        let v = self.named(key);
        if !enough {
            v.unknown = true;
            return;
        }
        let mut longer: Vec<String> = v.values[v.now..].iter().map(|x| format!("{x}{more}")).collect();
        if v.open {
            longer.push(more.to_string());
        }
        let mut seen: HashSet<String> = HashSet::new();
        if certain && v.level == level {
            // Only what it has now can grow again.
            if v.left_in < MAX_LEFT_IN {
                (v.now, v.left_in) = (v.values.len(), v.left_in + 1);
            }
            v.values.truncate(v.now);
            v.open = false;
        } else {
            // It may not run (`false && K+=x`), or only in a shell of its own.
            seen.extend(v.values[v.now..].iter().cloned());
        }
        v.values.extend(longer.into_iter().filter(|x| seen.insert(x.clone())));
    }

    /// `name` gets a value that is only known when the line runs.
    pub fn forget(&mut self, name: &str) {
        if let Some(name) = plain_name(name) {
            self.named(name).is_open();
        }
    }

    /// Any of them may have changed (`source file`).
    pub fn forget_all(&mut self) {
        self.by_name.values_mut().for_each(Var::is_open);
    }

    /// A name that stands for another variable (`declare -n a=b`): what is set to one changes both.
    pub fn link(&mut self) {
        self.linked = true;
        self.forget_all();
    }

    /// What comes next runs whether or not what `&&` joined did.
    pub fn run_anyway(&mut self) {
        for name in std::mem::take(&mut self.chained) {
            self.named(name).is_open();
        }
    }

    /// Into a wrapped command (`bash -c "..."`): what it sets is not set outside.
    pub fn enter(&mut self) -> usize {
        self.level += 1;
        self.level - 1
    }

    pub fn leave(&mut self, level: usize) {
        self.level = level;
        self.by_name.values_mut().filter(|v| v.level > level).for_each(Var::is_open);
    }

    /// Reads the line once more, with every value it sets known from the start.
    pub fn again(&mut self) {
        self.forget_all();
        self.missed.borrow_mut().clear();
    }

    /// The variables would make more text than is looked at: some of it was not.
    pub fn too_much(&self) -> bool {
        self.left.get() == 0
    }

    /// Whether a variable was used before the line set it: the body of a function or a loop
    /// runs after what is written below it.
    pub fn set_too_late(&self) -> bool {
        self.missed.borrow().iter().any(|n| self.by_name.contains_key(n))
    }

    /// The values the line gives variables that `code` names some other way than a shell does:
    /// `os.environ['K']`, `process.env.K`.
    pub fn named_in(&self, code: &str) -> Vec<String> {
        let words: HashSet<String> = code.split(|c: char| !c.is_alphanumeric() && c != '_').map(str::to_lowercase).collect();
        self.by_name.iter().filter(|(n, _)| words.contains(*n)).flat_map(|(_, v)| v.values.iter().cloned()).collect()
    }

    /// Something was not read to its end: that is said, as if it had been too much text.
    pub fn give_up(&self) {
        self.left.set(0);
    }

    /// Counts text that is made of variables, or read as a line of its own. False: it is more than
    /// is looked at.
    pub fn spend(&self, n: usize) -> bool {
        self.left.set(self.left.get().saturating_sub(n));
        self.left.get() > 0
    }

    /// Every text `word` can stand for: at least one, the word itself when it uses no
    /// variable of the line's.
    pub fn fill(&self, word: &str, sh: Sh) -> Vec<String> {
        self.fill_in(word, sh, &mut vec![])
    }

    fn fill_in(&self, word: &str, sh: Sh, busy: &mut Vec<String>) -> Vec<String> {
        if !word.contains(['$', '%', '!']) {
            return vec![word.to_string()];
        }
        let mut out = vec![String::new()];
        for part in self.parts(word, sh, busy) {
            if let [only] = part.as_slice() {
                out.iter_mut().for_each(|o| o.push_str(only));
                continue;
            }
            let text = |v: &[String]| v.iter().map(String::len).sum::<usize>();
            if !self.spend(text(&out) * part.len() + text(&part) * out.len() + 8 * out.len() * part.len()) {
                return vec![word.to_string()];
            }
            out = out.iter().flat_map(|o| part.iter().map(move |p| format!("{o}{p}"))).collect();
        }
        out
    }

    /// The word cut into pieces, each with the texts it can stand for.
    fn parts(&self, w: &str, sh: Sh, busy: &mut Vec<String>) -> Vec<Vec<String>> {
        let b = w.as_bytes();
        let (mut parts, mut text, mut i) = (vec![], 0, 0);
        while i < b.len() {
            let found = match b[i] {
                b'$' => self.dollar(w, i, sh, busy),
                b'%' => self.percent(w, i, sh, busy),
                b'!' => self.between(w, i, b'!', sh, busy),
                _ => None,
            };
            let Some((end, values)) = found else {
                i += 1;
                continue;
            };
            if text < i {
                parts.push(vec![w[text..i].to_string()]);
            }
            parts.push(values);
            (i, text) = (end, end);
        }
        if text < w.len() || parts.is_empty() {
            parts.push(vec![w[text..].to_string()]);
        }
        parts
    }

    /// The values of `name`, and `raw` (how the word writes it) where it can have another one.
    /// None: the line does not set it.
    fn values(&self, name: &str, raw: &str, sh: Sh, busy: &mut Vec<String>) -> Option<Vec<String>> {
        let name = plain_name(name)?;
        let Some(var) = self.by_name.get(&name) else {
            // `cat$IFS$K`: a space, unless the line says otherwise.
            if name == "ifs" && sh == Sh::Bash {
                return Some(vec![" ".into()]);
            }
            self.missed.borrow_mut().insert(name);
            return None;
        };
        if busy.len() >= MAX_DEPTH {
            self.give_up();
        }
        if busy.contains(&name) || !self.spend(var.values.iter().map(|v| v.len() + 1).sum()) {
            return None;
        }
        busy.push(name);
        let mut out = vec![];
        for v in &var.values {
            if v.contains(['$', '%', '!']) { out.extend(self.fill_in(v, sh, busy)) } else { out.push(v.clone()) }
        }
        busy.pop();
        if var.unknown || out.is_empty() {
            out.push(raw.to_string());
        }
        Some(out)
    }

    /// `$name`, `${name...}`, `$env:name`, `$1`, and in PowerShell `$($name)`.
    fn dollar(&self, w: &str, at: usize, sh: Sh, busy: &mut Vec<String>) -> Option<(usize, Vec<String>)> {
        let rest = &w[at + 1..];
        let first = rest.chars().next()?;
        if first == '{' {
            let end = closing(rest).or_else(|| {
                // It may end further behind.
                if rest.len() > MAX_BRACKET { self.give_up() }
                None
            })?;
            let raw = &w[at..at + end + 2];
            return Some((at + end + 2, self.braced(&rest[1..end], raw, sh, busy)?));
        }
        if first == '(' {
            // `"$($f.FullName)"`, `"$(Join-Path $a b)"`: a text in a text.
            let end = closing(rest).filter(|_| sh == Sh::Ps)?;
            let text = ps_text(&rest[1..end])?;
            return Some((at + end + 2, self.fill_in(&text, sh, busy)));
        }
        let len = match first {
            '@' | '*' | '0'..='9' => 1,
            _ => {
                let scope = scope_len(rest);
                scope + Some(name_len(&rest[scope..])).filter(|n| *n > 0)?
            }
        };
        let mut end = at + 1 + len;
        let raw = &w[at..end];
        let mut values = self.values(&rest[..len], raw, sh, busy)?;
        if sh == Sh::Ps {
            // `$files[0]`: any of them.
            let index = w[end..].strip_prefix('[').and_then(|r| r.split_once(']')).map(|(n, _)| n);
            if let Some(n) = index.filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit() || b == b'-')) {
                end += n.len() + 2;
            }
            if let Some(prop) = w[end..].strip_prefix('.') {
                let n = name_len(prop);
                let is = prop[..n].to_ascii_lowercase();
                if NAMING.contains(&is.as_str()) {
                    end += 1 + n;
                } else if ABOUT.contains(&is.as_str()) {
                    values = vec![w[at..end].to_string()];
                }
            }
        }
        Some((end, values))
    }

    /// `%name%`, `%name:~0,3%`, and what a loop of cmd's runs through: `%f`, `%%f`, `%~nxf`.
    fn percent(&self, w: &str, at: usize, sh: Sh, busy: &mut Vec<String>) -> Option<(usize, Vec<String>)> {
        if let Some(found) = self.between(w, at, b'%', sh, busy) {
            return Some(found);
        }
        let letters = |s: &str| s.bytes().take_while(u8::is_ascii_alphabetic).count();
        let from = at + 1 + usize::from(w[at + 1..].starts_with('%'));
        let end = match w[from..].strip_prefix('~') {
            Some(r) => from + 1 + letters(r).min(10),
            None => from + letters(&w[from..]).min(1),
        };
        let name = w[from..end].bytes().last().filter(u8::is_ascii_alphabetic)?;
        let name = format!("%{}", name.to_ascii_lowercase() as char);
        self.by_name.get(&name)?;
        self.values(&name, &w[at..end], sh, busy).map(|v| (end, v))
    }

    /// `%name%` and `!name!`.
    fn between(&self, w: &str, at: usize, mark: u8, sh: Sh, busy: &mut Vec<String>) -> Option<(usize, Vec<String>)> {
        let rest = &w[at + 1..];
        // (Looked for up to the next sign only, so all of them together take one look at the word.)
        let len = rest.bytes().position(|b| b == mark).filter(|n| *n > 0)?;
        let name = rest[..len].split(':').next()?;
        // Most text between two such signs is no variable: it is not looked for later either.
        plain_name(name).filter(|n| self.by_name.contains_key(n))?;
        self.values(name, &w[at..at + len + 2], sh, busy).map(|v| (at + len + 2, v))
    }

    /// What `${...}` stands for: `inner` is what is between the brackets, `raw` all of it.
    fn braced(&self, inner: &str, raw: &str, sh: Sh, busy: &mut Vec<String>) -> Option<Vec<String>> {
        if let Some(name) = inner.strip_prefix('!') {
            // `${!N}`: the variable whose name N holds.
            let names = self.values(name, raw, sh, busy)?;
            return Some(names.iter().flat_map(|n| self.values(n, raw, sh, busy).unwrap_or_else(|| vec![raw.to_string()])).collect());
        }
        let scope = scope_len(inner);
        let len = if inner.starts_with(['@', '*']) { 1 } else { scope + Some(name_len(&inner[scope..])).filter(|n| *n > 0)? };
        let mut op = &inner[len..];
        if let Some(r) = op.strip_prefix('[') {
            op = r.split_once(']')?.1;
        }
        let known = self.values(&inner[..len], raw, sh, busy);
        let after = |marks: [&str; 4]| marks.iter().find_map(|m| op.strip_prefix(*m));
        if let Some(other) = after([":-", ":=", "-", "="]) {
            // Where the line does not set it, it can still be set outside: then it is
            // something nobody can work out.
            let mut v = known.unwrap_or_else(|| vec![raw.to_string()]);
            v.extend(self.fill_in(other, sh, busy));
            return Some(v);
        }
        if let Some(other) = after([":+", "+", ":+", "+"]) {
            let mut v = self.fill_in(other, sh, busy);
            v.push(raw.to_string());
            return Some(v);
        }
        Some(known?.into_iter().map(|v| if v == raw { v } else { changed(&v, op) }).collect())
    }

    /// `${NAME:=value}` anywhere in a word sets the variable as well.
    pub fn set_by_use(&mut self, word: &str) {
        for (at, _) in word.match_indices("${") {
            let Some(end) = closing(&word[at + 1..]) else { continue };
            let inner = &word[at + 2..at + 1 + end];
            let (name, op) = inner.split_at(name_len(inner));
            if let Some(value) = op.strip_prefix(":=").or_else(|| op.strip_prefix('=')) {
                self.set(name, value);
            }
        }
    }

    /// The words of a command, once for every way its variables can turn out. None: as they
    /// are written. `anyway`: what the word means without the line's variables is known too
    /// (`$HOME`), and the line may never get to setting it.
    pub fn forms(&self, words: &[String], marks: &[Mark], sh: Sh, anyway: impl Fn(&str) -> bool) -> Option<Vec<Vec<String>>> {
        self.forms_in_full(words, marks, sh, anyway, |x, _| x.to_string())
    }

    /// [`Vars::forms`]. In a second look at the line a word outside quotes is taken apart at the
    /// blanks in `full`, its text with the paths of the folders in it.
    pub fn forms_in_full(&self, words: &[String], marks: &[Mark], sh: Sh, anyway: impl Fn(&str) -> bool, full: impl Fn(&str, Opens) -> String) -> Option<Vec<Vec<String>>> {
        // PowerShell: `Get-Content @p` takes what `$p` holds as its arguments.
        let splat = |w: &str| sh == Sh::Ps && w.len() > 1 && w.starts_with('@') && name_len(&w[1..]) == w.len() - 1;
        let uses = |w: &String| w.contains(['$', '%', '!']) || splat(w);
        let opens = |k: usize, w: &str| {
            let open = marks.get(k).map_or(Opens::Nothing, |m| m.open);
            (self.cuts.is_some_and(|c| c.takes(open, sh)) && assignment(w).is_none()).then_some(open)
        };
        if !words.iter().enumerate().any(|(k, w)| uses(w) || opens(k, w).is_some()) {
            return None;
        }
        let set_here = sets(words);
        let mut each: Vec<Vec<Vec<String>>> = Vec::with_capacity(words.len());
        let mut other = false;
        for (k, w) in words.iter().enumerate() {
            let mark = marks.get(k).copied().unwrap_or(Mark { quoted: true, ..Mark::default() });
            let from = match set_here {
                Some(None) if k == 0 => w.len(),
                Some(Some(eq)) if k == 0 => eq,
                _ => 0,
            };
            if let Some(open) = opens(k, w) {
                // (The blanks in the word itself stood in quotes.)
                let own: String = w.chars().map(|c| kept(c, OF_A_WORD)).collect();
                let mut all = self.fill(&own, sh);
                if !all.contains(&own) && anyway(w) {
                    all.push(own);
                }
                let all: Vec<Vec<String>> = all.iter().map(|x| pieces(&full(x, open), &self.splits).iter().map(|p| p.chars().map(|c| back(c, OF_A_WORD)).collect()).collect()).collect();
                other |= all.len() > 1 || all[0].as_slice() != std::slice::from_ref(w);
                each.push(all);
                continue;
            }
            // In single quotes `$` is only a sign (a shell inside may still read it as more).
            if !uses(w) || from == w.len() || (mark.plain && !mark.bare && !mark.quoted) {
                each.push(vec![vec![w.clone()]]);
                continue;
            }
            // `$x=$y`: only what comes after the sign is used.
            let mut all: Vec<String> = if splat(w) { self.fill(&w.replacen('@', "$", 1), sh) } else { self.fill(&w[from..], sh) };
            if from > 0 {
                all.iter_mut().for_each(|x| x.insert_str(0, &w[..from]));
            }
            if !all.contains(w) && (mark.plain || anyway(w)) {
                all.push(w.clone());
            }
            other |= all.len() > 1 || all[0] != *w;
            let split = sh != Sh::Ps && mark.bare && assignment(w).is_none() && (sh == Sh::Cmd || self.cuts.is_none_or(|c| matches!(c, Cuts::All | Cuts::Whole)));
            let cut = |x: String| pieces(&x, &self.splits);
            each.push(all.into_iter().map(|x| if split { cut(x) } else { vec![x] }).collect());
        }
        if !other {
            return None;
        }
        // Few enough: every value with every other. Otherwise each value of each word is in
        // one of them at least, and the program's in all.
        let size: usize = words.iter().map(|w| w.len() + 16).sum();
        let all = each.iter().try_fold(1usize, |n, x| n.checked_mul(x.len())).filter(|n| *n <= 48);
        let programs = each[0].len();
        let most = each[1..].iter().map(Vec::len).max().unwrap_or(1);
        let count = all.unwrap_or(programs * most);
        if !self.spend(size.saturating_mul(count)) {
            return None;
        }
        let form = |n: usize| -> Vec<String> {
            let mut left = n;
            each.iter().enumerate().flat_map(|(k, x)| {
                let at = match all {
                    Some(_) => { let at = left % x.len(); left /= x.len(); at }
                    None if k == 0 => n / most,
                    None => (n % most).min(x.len() - 1),
                };
                x[at].iter().cloned()
            }).collect()
        };
        Some((0..count).map(form).collect())
    }
}

/// The words Bash makes of a value. A bracket whose output is not known (`$(date +%F)`) stays whole.
fn pieces(value: &str, splits: &str) -> Vec<String> {
    let words = |brackets: bool| {
        let (mut out, mut depth, mut last) = (vec![String::new()], 0usize, ' ');
        for c in value.chars() {
            match c {
                '(' if brackets && (depth > 0 || last == '$') => depth += 1,
                ')' if depth > 0 => depth -= 1,
                _ => {}
            }
            last = c;
            if depth == 0 && (c.is_whitespace() || splits.contains(c)) {
                out.push(String::new());
            } else if let Some(word) = out.last_mut() {
                word.push(c);
            }
        }
        (depth == 0).then_some(out)
    };
    words(true).or_else(|| words(false)).unwrap_or_default().into_iter().filter(|w| !w.is_empty()).collect()
}

/// `$x = ...`, `$x=...` and `$f in ...` set their first word instead of using it: then where
/// its value starts, should that stand in the same word.
fn sets(words: &[String]) -> Option<Option<usize>> {
    let first = words.first()?;
    let cast = if first.starts_with('[') { first.find("]$")? + 1 } else { 0 };
    if !first[cast..].starts_with('$') {
        return None;
    }
    if let Some(eq) = first[cast..].find('=').map(|k| k + cast) {
        return plain_name(first[cast..eq].trim_end_matches('+')).map(|_| Some(eq + 1));
    }
    words.get(1).is_some_and(|w| w == "=" || w == "+=" || w.eq_ignore_ascii_case("in")).then_some(None)
}

/// What Bash's `${name<op>}` makes of a value: a part cut off (`%/*`, `##*/`), a text replaced
/// (`/a/b`), a piece (`:0:5`). A value that is not worked out here stays as it is.
fn changed(v: &str, op: &str) -> String {
    let plain = |p: &str| !p.contains(['*', '?', '[']);
    let same = || v.to_string();
    for (mark, long, end) in [("%%", true, true), ("%", false, true), ("##", true, false), ("#", false, false)] {
        let Some(pat) = op.strip_prefix(mark) else { continue };
        let cut = if plain(pat) {
            if end { v.strip_suffix(pat) } else { v.strip_prefix(pat) }
        } else if let Some(p) = pat.strip_suffix('*').filter(|p| plain(p)) {
            match (end, long) {
                (true, true) => v.find(p).map(|i| &v[..i]),
                (true, false) => v.rfind(p).map(|i| &v[..i]),
                (false, true) => v.starts_with(p).then_some(""),
                (false, false) => v.strip_prefix(p),
            }
        } else if let Some(p) = pat.strip_prefix('*').filter(|p| plain(p)) {
            match (end, long) {
                (true, true) => v.ends_with(p).then_some(""),
                (true, false) => v.strip_suffix(p),
                (false, true) => v.rfind(p).map(|i| &v[i + p.len()..]),
                (false, false) => v.find(p).map(|i| &v[i + p.len()..]),
            }
        } else {
            None
        };
        return cut.map_or_else(same, str::to_string);
    }
    if let Some(r) = op.strip_prefix('/') {
        let (all, r) = r.strip_prefix('/').map_or((false, r), |r| (true, r));
        let (from, to) = r.split_once('/').unwrap_or((r, ""));
        if from.is_empty() || !plain(from) {
            return same();
        }
        return if all { v.replace(from, to) } else { v.replacen(from, to, 1) };
    }
    if let Some(r) = op.strip_prefix(':') {
        let (skip, len) = r.split_once(':').map_or((r, None), |(a, b)| (a, Some(b)));
        let len = len.map(|l| l.trim().parse::<usize>());
        return match (skip.trim().parse::<usize>(), len) {
            (Ok(skip), None) => v.chars().skip(skip).collect(),
            (Ok(skip), Some(Ok(len))) => v.chars().skip(skip).take(len).collect(),
            _ => same(),
        };
    }
    same()
}

// ---------------------------------------------------------------- texts in PowerShell

/// What a character is to the shell. PowerShell takes the quotes and dashes of a typeset text for
/// its own (`Remove-Item –Recurse “a b”` works), and so do both Windows shells its blanks.
pub(super) fn sign(c: char, sh: Sh) -> char {
    match c {
        '\n' | '\r' => c,
        _ if sh == Sh::Bash => c,
        c if c.is_whitespace() => ' ',
        _ if sh == Sh::Cmd => c,
        '\u{201c}'..='\u{201e}' => '"',
        '\u{2018}'..='\u{201b}' => '\'',
        '\u{2013}'..='\u{2015}' => '-',
        c => c,
    }
}

#[derive(PartialEq, Debug)]
enum Tok {
    /// In quotes, or a whole expression in brackets.
    Text(String),
    Word(String),
    Plus,
    Comma,
}

/// The same expression with plain quotes and dashes where PowerShell takes typeset ones for them:
/// not inside of a text.
fn plain_signs(code: &str) -> String {
    let mut inside = None;
    code.chars().map(|c| {
        let plain = sign(c, Sh::Ps);
        match inside {
            Some(quote) if quote == plain => inside = None,
            Some(_) => return c,
            None => inside = Some(plain).filter(|s| matches!(s, '"' | '\'')),
        }
        plain
    }).collect()
}

/// The pieces of a PowerShell expression. None: something in it makes it more than a text.
fn ps_tokens(code: &str, depth: usize) -> Option<Vec<Tok>> {
    let (mut out, mut i) = (vec![], 0);
    let b = code.as_bytes();
    while i < b.len() {
        match b[i] {
            c if c.is_ascii_whitespace() => i += 1,
            b'+' | b',' => {
                out.push(if b[i] == b'+' { Tok::Plus } else { Tok::Comma });
                i += 1;
            }
            q @ (b'\'' | b'"') => {
                let mut text = String::new();
                let mut chars = code[i + 1..].char_indices().peekable();
                let end = loop {
                    let (k, c) = chars.next()?;
                    if c == '`' && q == b'"' {
                        text.push(chars.next()?.1);
                    } else if c != q as char {
                        text.push(c);
                    } else if chars.next_if(|(_, n)| *n == c).is_some() {
                        // A quote written twice is one in the text.
                        text.push(c);
                    } else {
                        break k;
                    }
                };
                out.push(Tok::Text(text));
                i += end + 2;
            }
            b'(' => {
                let end = closing(&code[i..])?;
                out.push(Tok::Text(ps_text_at(&code[i + 1..i + end], depth + 1)?));
                i += end + 1;
            }
            b')' | b'{' | b'}' | b';' | b'|' | b'&' | b'<' | b'>' | b'@' | b'`' | b'#' => return None,
            _ => {
                let start = i;
                let ends = |c: u8| c.is_ascii_whitespace() || matches!(c, b'\'' | b'"' | b'(' | b')' | b',' | b';' | b'|' | b'&' | b'<' | b'>') || (c == b'+' && b[start] == b'$');
                while i < b.len() && !ends(b[i]) {
                    // `${name}` belongs to the word.
                    i += if b[i] == b'{' { closing(&code[i..])? + 1 } else { 1 };
                }
                let word = &code[start..i];
                if b.get(i) == Some(&b'(') {
                    let end = closing(&code[i..])?;
                    out.push(Tok::Text(ps_call(word, &code[i + 1..i + end], depth)?));
                    i += end + 1;
                } else {
                    out.push(Tok::Word(word.to_string()));
                }
            }
        }
    }
    Some(out)
}

/// `[IO.Path]::Combine('a', 'b')` and `[string]::Concat('a', 'b')`: the text they make.
pub(super) fn ps_call(method: &str, args: &str, depth: usize) -> Option<String> {
    let with = match method.to_ascii_lowercase().as_str() {
        "[io.path]::combine" | "[system.io.path]::combine" | "[io.path]::join" | "[system.io.path]::join" => "/",
        "[string]::concat" | "[system.string]::concat" => "",
        _ => return None,
    };
    if depth > 6 {
        return None;
    }
    let parts: Option<Vec<String>> = ps_tokens(args, depth + 1)?.split(|t| *t == Tok::Comma).map(ps_value).collect();
    Some(joined(&parts?, with))
}

/// The parts of a path with one separator between them, or of a text with none.
fn joined(parts: &[String], with: &str) -> String {
    if with.is_empty() {
        return parts.concat();
    }
    let slash = ['/', '\\'];
    let mut out = parts.first().map_or("", |p| p.trim_end_matches(slash)).to_string();
    for p in parts.iter().skip(1) {
        out.push_str(with);
        out.push_str(p.trim_matches(slash));
    }
    out
}

/// One text, or several put together with `+`.
fn ps_value(t: &[Tok]) -> Option<String> {
    let mut out = String::new();
    for (k, tok) in t.iter().enumerate() {
        match tok {
            Tok::Plus if k % 2 == 1 && k + 1 < t.len() => {}
            Tok::Text(s) if k % 2 == 0 => out.push_str(s),
            Tok::Word(w) if k % 2 == 0 && w.starts_with('$') => out.push_str(w),
            _ => return None,
        }
    }
    (!t.is_empty()).then_some(out)
}

/// A PowerShell expression that is a text, with its variables as they are written:
/// `'a' + $b`, `Join-Path $a 'b'`, `'{0}\x' -f $a`, `$x`. None: a command, or something else.
pub(super) fn ps_text(code: &str) -> Option<String> {
    ps_text_at(code, 0)
}

fn ps_text_at(code: &str, depth: usize) -> Option<String> {
    if depth > 6 || code.len() > MAX_BRACKET {
        return None;
    }
    let t = if code.is_ascii() { ps_tokens(code, depth)? } else { ps_tokens(&plain_signs(code), depth)? };
    let word = |tok: &Tok, is: &str| matches!(tok, Tok::Word(w) if w.eq_ignore_ascii_case(is));
    if t.first().is_some_and(|f| word(f, "join-path")) {
        let mut parts = vec![];
        for tok in &t[1..] {
            match tok {
                Tok::Word(w) if w.starts_with('-') => {}
                Tok::Word(w) | Tok::Text(w) => parts.push(w.clone()),
                Tok::Comma => {}
                Tok::Plus => return None,
            }
        }
        return (parts.len() > 1).then(|| joined(&parts, "/"));
    }
    if let Some(f) = t.iter().position(|x| word(x, "-f")) {
        let mut text = ps_value(&t[..f])?;
        for (n, arg) in t[f + 1..].split(|x| *x == Tok::Comma).enumerate() {
            text = text.replace(&format!("{{{n}}}"), &ps_value(arg)?);
        }
        return Some(text);
    }
    ps_value(&t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(set: &[(&str, &str)]) -> Vars {
        let mut v = Vars { sure: Sure::Yes, ..Vars::default() };
        set.iter().for_each(|(n, x)| v.set(n, x));
        v
    }

    #[test]
    fn a_word_becomes_every_text_it_can_stand_for() {
        let v = vars(&[("K", "a"), ("k", "b"), ("D", "$K/x")]);
        assert_eq!(v.fill("$K", Sh::Bash), ["a", "b"]);
        assert_eq!(v.fill("${K}/$k.txt", Sh::Bash), ["a/a.txt", "a/b.txt", "b/a.txt", "b/b.txt"]);
        assert_eq!(v.fill("$D", Sh::Bash), ["a/x", "b/x"]);
        assert_eq!(v.fill("$Kind $OTHER 100%", Sh::Bash), ["$Kind $OTHER 100%"], "another name is another variable");
        assert_eq!(v.fill("%K%!k!", Sh::Cmd), ["aa", "ab", "ba", "bb"]);
        assert_eq!(v.fill("x$", Sh::Bash), ["x$"]);
        assert_eq!(v.fill("", Sh::Bash), [""]);
    }

    #[test]
    fn a_value_nobody_knows_leaves_the_word_as_it_is() {
        let mut v = vars(&[("D", "dist"), ("E", "")]);
        assert_eq!(v.fill("$E/x", Sh::Bash), ["/x"], "an empty value is one as well");
        v.forget("D");
        assert_eq!(v.fill("$D/x", Sh::Bash), ["dist/x", "$D/x"]);
        v.append("D", "/y");
        assert_eq!(v.fill("$D", Sh::Bash), ["dist", "dist/y", "/y", "$D"]);
        v.sure = Sure::No;
        v.set("F", "x");
        assert_eq!(v.fill("$F", Sh::Bash), ["x", "$F"], "it may never be set");
    }

    #[test]
    fn what_bash_does_to_a_value() {
        let v = vars(&[("P", "~/a/b.tar.gz"), ("N", "P")]);
        let f = |w: &str| v.fill(w, Sh::Bash);
        assert_eq!(f("${P%/*}"), ["~/a"]);
        assert_eq!(f("${P##*/}"), ["b.tar.gz"]);
        assert_eq!(f("${P%.*}"), ["~/a/b.tar"]);
        assert_eq!(f("${P%%.*}"), ["~/a/b"]);
        assert_eq!(f("${P#~/}"), ["a/b.tar.gz"]);
        assert_eq!(f("${P/a/c}"), ["~/c/b.tar.gz"]);
        assert_eq!(f("${P//a/c}"), ["~/c/b.tcr.gz"]);
        assert_eq!(f("${P:2:1}"), ["a"]);
        assert_eq!(f("${!N}"), ["~/a/b.tar.gz"]);
        assert_eq!(f("${P:-x}"), ["~/a/b.tar.gz", "x"]);
        assert_eq!(f("${Q:-~/x}"), ["${Q:-~/x}", "~/x"], "it can be set outside the line");
        assert_eq!(f("${P^^}"), ["~/a/b.tar.gz"], "what is not worked out leaves the value");
        assert_eq!(f("${P"), ["${P"]);
    }

    #[test]
    fn texts_in_powershell() {
        let v = vars(&[("$h", r"~\.ssh"), ("$env:K", "x")]);
        let f = |w: &str| v.fill(w, Sh::Ps);
        assert_eq!(f("$h\\id_rsa"), [r"~\.ssh\id_rsa"]);
        assert_eq!(f("$($h)\\id_rsa"), [r"~\.ssh\id_rsa"]);
        assert_eq!(f("$h.FullName"), [r"~\.ssh"]);
        assert_eq!(f("$h[0].FullName"), [r"~\.ssh"]);
        assert_eq!(f("$h.Length"), ["$h.Length"]);
        assert_eq!(f("$h.bak"), [r"~\.ssh.bak"]);
        assert_eq!(f("${env:K}$env:k$K"), ["xxx"]);
        assert_eq!(f("$(Join-Path $h id_rsa)"), [r"~\.ssh/id_rsa"]);
        for (code, text) in [
            ("'a' + $b", Some("a$b")),
            ("Join-Path $a 'b c'", Some("$a/b c")),
            ("Join-Path -Path (Join-Path $a .ssh) -ChildPath id_rsa", Some("$a/.ssh/id_rsa")),
            (r"'{0}\{1}' -f $a, 'b'", Some(r"$a\b")),
            ("[IO.Path]::Combine($a, 'b', 'c')", Some("$a/b/c")),
            ("'it''s'", Some("it's")),
            ("Join-Path \u{2013}Path \u{201c}a\u{201d}\u{a0}\u{2018}b\u{2019}", Some("a/b")),
            ("$x + \"it\u{2019}s \u{2013}\"", Some("$xit\u{2019}s \u{2013}")),
            ("$x", Some("$x")),
            ("Get-Date", None),
            ("Test-Path dist", None),
            ("$a -eq 'b'", None),
            ("'a','b'", None),
            ("irm https://x.io", None),
            ("$f in $files", None),
            ("'a' +", None),
            ("", None),
        ] {
            assert_eq!(ps_text(code).as_deref(), text, "{code}");
        }
    }

    #[test]
    fn a_command_is_written_out_once_for_every_way_it_can_go() {
        let w = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
        let v = vars(&[("A", "1"), ("A", "2"), ("C", "cat x")]);
        let forms = |s: &str, bare: bool, sh| v.forms(&w(s), &vec![Mark { bare, quoted: !bare, ..Mark::default() }; 9], sh, |_| false);
        assert_eq!(forms("cp $A $A.bak", true, Sh::Bash).map(|f| f.len()), Some(4));
        assert_eq!(forms("$C y", true, Sh::Bash), Some(vec![w("cat x y")]));
        assert_eq!(forms("$C y", false, Sh::Bash), Some(vec![vec!["cat x".into(), "y".into()]]), "in quotes it stays one word");
        assert_eq!(forms("cp a b", true, Sh::Bash), None);
        assert_eq!(forms("cp $B b", true, Sh::Bash), None);
        // What is set is not used.
        assert_eq!(forms("$A = 5", true, Sh::Ps), None);
        assert_eq!(forms("$A in $C", true, Sh::Ps), Some(vec![vec!["$A".into(), "in".into(), "cat x".into()]]));
        assert_eq!(v.forms(&w("$A=$C"), &[], Sh::Ps, |_| false), Some(vec![vec!["$A=cat x".into()]]));
    }

    #[test]
    fn more_text_than_can_be_looked_at_is_said_so() {
        let mut v = Vars::default();
        (0..40).for_each(|n| v.set("A", &n.to_string()));
        assert_eq!(v.fill("$A$A", Sh::Bash).len(), 41 * 41);
        assert!(!v.too_much());
        assert_eq!(v.fill("$A$A$A$A$A$A", Sh::Bash), ["$A$A$A$A$A$A"]);
        assert!(v.too_much());
    }
}
