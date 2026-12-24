//! Reads a command line the way Bash, PowerShell and cmd would, far enough to say what
//! it is about to do: which files it deletes or writes, which sites it contacts, whether
//! it installs, changes the system, or hides what it runs.
//!
//! This is not a full parser of three languages. It splits a line into its commands
//! (chains, pipes, sub-expressions, `cmd /c`, `powershell -Command`, `bash -c`, encoded
//! commands) and judges each by its program and arguments. What it cannot work out it
//! leaves alone, unless the command is written to hide what it does.
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use serde_json::Value;

use super::calls::{self, Lang};
use super::paths::{file_name, glob, is_absolute, Folder, Places, ENV_FILE};
use super::{own, starters};
use super::unix::{self, meant};
use super::vars::{assignment, closing, given_back, ps_text, sign, Cuts, Mark, Opens, Sure, Vars, MAX_BRACKET};
use super::{named, quoted, Announced, Category, Finding, Found, GuardConfig, Way};
use crate::deletes::{Discard, GitDiscard};
use crate::event::Severity::{self, High, Low, Medium};
use crate::packages::place::{self, Place};
use crate::packages::{self, Does};

mod brackets;
mod cmd;
mod indirect;
mod listed;
use brackets::{command_end, Gives, Open, Waits};

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Sh {
    Bash,
    Ps,
    Cmd,
}

/// Sending files, in general words. `words` leaves them out where the publish rules say exactly
/// what is sent where, and `publish::tests` checks that they do for every command behind these.
pub(super) const TO_A_REGISTRY: &str = "publish this project to an online registry";
pub(super) const TO_A_SERVICE: &str = "send files to an online service";
pub(super) const TO_A_COMPUTER: &str = "send files to another computer";

const WRAPPED: &str = "run a command wrapped in many layers of other commands";
const A_WHOLE_VM: &str = "delete a virtual machine with everything in it";
const OVER_A_DISK: &str = "overwrite a whole disk";
const SHARES: &str = "share a folder of this PC with other computers";

const THE_GIT_FOLDER: &str = "delete this project's version history";
const EVERY_FILE: &str = "delete every file in the project folder";
const NOT_KNOWN: &str = "delete files that are only known when the command runs";
const TOO_MANY: &str = "delete more files than AgentWarden can look up";
/// Bigger deletes that Casual lets go ahead (`super::rule_of_finding`): they stay inside the
/// project. Where the last one leads nobody knows before it runs; every question that is asked
/// anyway says so.
pub(super) const LET_GO: [&str; 5] =
    [THE_GIT_FOLDER, EVERY_FILE, "delete the files in the project that git does not track", "throw away every change in the project that is not committed", NOT_KNOWN];

/// Deletes that no level lets go ahead, whatever the person would answer (`super::rule_of_finding`):
/// nobody needs an AI tool for them, and one tired yes is enough to lose everything.
pub(super) fn never(what: &str) -> bool {
    matches!(what, "delete a whole drive" | "delete your whole home folder") || what.starts_with("delete every user's files on this ")
}

/// How deep one command that starts another is followed, here and in the publish rules.
pub(crate) const MAX_LAYERS: usize = 8;
/// Words that start another command of the same line.
const LAYERS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir", "npx", "bunx", "pnpx", "uvx", "exec", "dlx", "x", "run"];

const PS_VERBS: &[&str] = &["get-", "set-", "remove-", "new-", "invoke-", "start-", "stop-", "add-", "copy-", "move-", "out-", "select-", "write-", "test-", "foreach-", "where-", "import-", "export-", "clear-", "rename-"];

impl Sh {
    /// The shell a command is written for: the tool's name says it ("Bash", "PowerShell"),
    /// otherwise PowerShell is recognised by its Verb-Noun commands and `$env:`.
    pub fn guess(tool: &str, command: &str) -> Sh {
        Sh::guess_on(tool, command, cfg!(windows))
    }

    /// [`Sh::guess`], for a tool that runs on Windows or on another system.
    pub fn guess_on(tool: &str, command: &str, windows: bool) -> Sh {
        let t = tool.to_ascii_lowercase();
        // Gemini CLI's tool does not say it: always PowerShell on Windows, Bash everywhere else.
        // (The text must not decide it: a command could choose how it is read.)
        if t == "run_shell_command" {
            return if windows { Sh::Ps } else { Sh::Bash };
        }
        if t.contains("powershell") || t.contains("pwsh") {
            return Sh::Ps;
        }
        if t.contains("bash") {
            return Sh::Bash;
        }
        if t == "cmd" || t.contains("batch") {
            return Sh::Cmd;
        }
        let c = command.to_ascii_lowercase();
        let starts_command = |i: usize| i == 0 || matches!(c.as_bytes()[i - 1], b' ' | b'|' | b';' | b'(' | b'{' | b'\n' | b'&');
        if c.contains("$env:") || PS_VERBS.iter().any(|v| c.match_indices(v).any(|(i, _)| starts_command(i))) { Sh::Ps } else { Sh::Bash }
    }
}

/// One command of a line: `rm -rf x` in `cd y && rm -rf x | tee log`.
#[derive(Default, Debug, Clone)]
struct Seg {
    words: Vec<String>,
    /// How each of them uses `$`.
    marks: Vec<Mark>,
    /// Files its output is written to (`>`), and files it reads (`<`).
    outs: Vec<String>,
    ins: Vec<String>,
    /// Its output goes into the next command (`|`).
    piped: bool,
    /// The next command runs only if this one worked (`&&`).
    and: bool,
    /// It follows an opening bracket: a sub-expression, or the arguments of a method call
    /// (`[IO.File]::ReadAllText("...")`), where the first word is not a program.
    arg: bool,
    /// Bash words that held a backslash, read the other way (`.en\v` is `.env` to Bash,
    /// `C:\Users` is a Windows path to a person).
    also: Vec<String>,
    /// Where it starts in the line.
    at: usize,
    /// The next command runs only if this one failed (`||`), or beside it (`&`).
    loose: bool,
    /// In a bracket or a block: whether it runs is not certain, nor that what it sets stays.
    inside: bool,
    /// The bracket it stands in gives this variable its values: `x=$(...)`, `for %f in (...)`.
    fills: Option<String>,
    /// The words in that bracket are the values themselves: `x=(a b)`, `@('a', 'b')`.
    listing: bool,
    /// A command in brackets follows: `cat $(...)`, `x=$(...)`.
    opens: bool,
    /// The command whose brackets it stands in: where that begins in the line's commands.
    of: Option<usize>,
    /// It is only a part of a command that also stands there as a whole: `cat` of `cat $(ls) x`.
    part: bool,
    /// Of that whole command: where its part is, and how many words and files that has.
    first: Option<usize>,
    begun: (usize, usize),
    /// How many it had when a bracket ended that is all that came since.
    ended: Option<(usize, usize)>,
    /// The command whose output it gets through a pipe, where brackets stand between the two.
    fed: Option<usize>,
    /// Its brackets with one command whose output is not known here: the word, the text in it, and
    /// that command.
    brackets: Vec<(usize, String, usize)>,
    /// Where its words go on behind each bracket: the word, and the place in it.
    behind: Vec<(usize, Option<usize>)>,
    /// The numbers of the here-documents it is given.
    docs: Vec<usize>,
    /// What it prints stands in the command around its bracket.
    said: bool,
}

#[derive(Default)]
struct Split {
    segs: Vec<Seg>,
    /// Commands inside double quotes: `"$(curl ...)"`.
    inner: Vec<String>,
    /// Here-documents: the command they are fed to (its index) and their text.
    docs: Vec<(usize, String)>,
    /// Where the texts of here-documents stand in the line, counted in letters, and whether the end
    /// of each was found.
    texts: Vec<(usize, usize, bool)>,
    /// What its lists in braces may still become.
    room: Room,
    /// The command, when the line is only one.
    only: Option<usize>,
    /// The parts of its paths with a `$` in them, and whether that is only a sign there.
    dollars: Vec<(String, bool)>,
}

/// The parts of a path, or of `--file=path`, with a `$` in them.
fn with_dollar(word: &str) -> impl Iterator<Item = &str> {
    word.split(['/', '\\', '=']).filter(|part| part.contains('$'))
}

/// Stands for a `$` that is only a sign, while a path is worked out. (No text has it.)
const A_SIGN: &str = "\u{e0ff}";

/// `$( ... )` and, for Bash, backtick commands inside a quoted text.
fn inner_commands(text: &str, sh: Sh, out: &mut Vec<String>) {
    let c: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '$' && c.get(i + 1) == Some(&'(') {
            let (start, mut depth, mut j) = (i + 2, 1, i + 2);
            while j < c.len() && depth > 0 {
                depth += match c[j] {
                    '(' => 1,
                    ')' => -1,
                    _ => 0,
                };
                j += 1;
            }
            out.push(c[start..j.saturating_sub(1).max(start)].iter().collect());
            i = j;
        } else if c[i] == '`' && sh == Sh::Bash {
            let end = c[i + 1..].iter().position(|x| *x == '`').map(|p| i + 1 + p).unwrap_or(c.len());
            out.push(c[i + 1..end].iter().collect());
            i = end + 1;
        } else {
            i += 1;
        }
    }
}

/// For each place in a text, where the next `}`, space, `,` and `..` is: looked up at every `{`.
struct Next([Vec<usize>; 4]);

impl Next {
    fn new(c: &[char]) -> Next {
        let to = |f: &dyn Fn(usize) -> bool| {
            let mut v = vec![usize::MAX; c.len() + 1];
            (0..c.len()).rev().for_each(|i| v[i] = if f(i) { i } else { v[i + 1] });
            v
        };
        Next([to(&|i| c[i] == '}'), to(&|i| c[i].is_whitespace()), to(&|i| c[i] == ','), to(&|i| c[i] == '.' && c.get(i + 1) == Some(&'.'))])
    }

    /// Whether the `{` at `i` opens a list such as `{a,b}` (part of a word) and not a block.
    fn brace_list(&self, i: usize) -> bool {
        let [close, space, comma, dots] = &self.0;
        let end = close[i + 1];
        end != usize::MAX && (end == i + 1 || (space[i + 1] > end && (comma[i + 1] < end || dots[i + 1] < end - 1)))
    }
}

/// What the lists in braces of one line may still become.
pub(super) struct Room {
    pub words: usize,
    pub letters: usize,
    /// A word would have become more than that: it was left as it is.
    pub over: bool,
}

impl Default for Room {
    fn default() -> Room {
        Room { words: 20_000, letters: 1_000_000, over: false }
    }
}

impl Room {
    /// Counts `n` more letters that are copied for the words of the line. False: there is no room
    /// for them.
    fn takes(&mut self, n: usize) -> bool {
        self.over |= n > self.letters;
        self.letters = self.letters.saturating_sub(n);
        !self.over
    }
}

/// Every word Bash makes of one with lists in braces, in its order: `a/{b,c}` is `a/b` and `a/c`,
/// `{x,{y,z}}` is `x`, `y` and `z`, `f{1..3}` is `f1`, `f2` and `f3`. `quoted`: the parts of the
/// word that stood in quotes. Nothing in them is a list (a JSON text, a GraphQL request, the code
/// after `node -e`), and they stay as they are inside one: `{"a,b",c}` is `a,b` and `c`.
pub(super) fn braces(whole: &str, quoted: &[(usize, usize)], sh: Sh, room: &mut Room) -> Vec<String> {
    if !whole.contains('{') {
        return vec![whole.to_string()];
    }
    // The word as the search for lists sees it, byte for byte: what stood in quotes is no bracket
    // and no comma. (A part can end after the word's end: `"a$"'b'` loses its `$`.)
    let mut bare = whole.as_bytes().to_vec();
    for (from, to) in quoted {
        if let Some(part) = bare.get_mut(*from..(*to).min(whole.len())) {
            part.fill(b'"');
        }
    }
    let Some(at) = bare.iter().position(|b| *b == b'{') else { return vec![whole.to_string()] };
    let mut out = vec![];
    // The words still to look at, the next one last, and from where on each may hold a list.
    let mut todo = vec![(whole.to_string(), bare, at)];
    while let Some((w, bare, from)) = todo.pop() {
        let Some((a, b, commas)) = first_list(&bare, from, sh) else {
            out.push(w);
            continue;
        };
        let range = if commas.is_empty() { range_of(&bare[a + 1..b]).unwrap_or_default() } else { vec![] };
        let parts: Vec<(&str, &[u8])> = if commas.is_empty() {
            range.iter().map(|p| (p.as_str(), p.as_bytes())).collect()
        } else {
            let starts = [a].into_iter().chain(commas.iter().copied());
            starts.zip(commas.iter().copied().chain([b])).map(|(s, e)| (&w[s + 1..e], &bare[s + 1..e])).collect()
        };
        let letters = parts.len() * (w.len() - (b + 1 - a)) + parts.iter().map(|(p, _)| p.len()).sum::<usize>();
        if room.over || parts.len() > room.words || letters > room.letters {
            room.over = true;
            return vec![whole.to_string()];
        }
        room.words -= parts.len();
        room.letters -= letters;
        todo.extend(parts.iter().rev().map(|(part, seen)| ([&w[..a], *part, &w[b + 1..]].concat(), [&bare[..a], *seen, &bare[b + 1..]].concat(), a)));
    }
    out
}

/// The first list (`{a,b}`) or range (`{1..3}`) of a word from `from` on: where its brackets are,
/// and where its own commas are (none: a range).
fn first_list(c: &[u8], from: usize, sh: Sh) -> Option<(usize, usize, Vec<usize>)> {
    // The longest range that can be one: three numbers.
    const RANGE: usize = 70;
    // `${x}` is a variable, and in PowerShell `@{a = 1}` is a table.
    let no_list = |i: usize| i > 0 && (c[i - 1] == b'$' || (c[i - 1] == b'@' && sh == Sh::Ps));
    // The open brackets: where each is, and where its own commas are (None: no list).
    let mut open: Vec<(usize, Option<Vec<usize>>)> = vec![];
    let mut first: Option<(usize, usize, Vec<usize>)> = None;
    for i in from..c.len() {
        match c[i] {
            b'{' => open.push((i, (!no_list(i)).then(Vec::new))),
            b',' => {
                if let Some((_, Some(commas))) = open.last_mut() {
                    commas.push(i);
                }
            }
            b'}' => {
                let Some((a, Some(commas))) = open.pop() else { continue };
                // Of a list inside another one, Bash works out the outer one first.
                if first.as_ref().is_none_or(|f| a < f.0) && (!commas.is_empty() || (i - a <= RANGE && range_of(&c[a + 1..i]).is_some())) {
                    first = Some((a, i, commas));
                }
            }
            _ => {}
        }
        // Nothing is open that could hold the one found.
        if open.is_empty() && first.is_some() {
            break;
        }
    }
    first
}

fn range_of(inner: &[u8]) -> Option<Vec<String>> {
    brace_range(std::str::from_utf8(inner).ok()?)
}

/// `1..3`, `01..10..3`, `a..e`: the words Bash makes of them. None: something else, or more than
/// 32 numbers (`{1..1000}` counts something, and names nothing a rule looks for).
fn brace_range(inner: &str) -> Option<Vec<String>> {
    let f: Vec<&str> = inner.split("..").collect();
    if !(2..=3).contains(&f.len()) {
        return None;
    }
    let step: i64 = match f.get(2) {
        Some(s) => s.parse::<i64>().ok()?.checked_abs()?.max(1),
        None => 1,
    };
    if let (Ok(x), Ok(y)) = (f[0].parse::<i64>(), f[1].parse::<i64>()) {
        let n = (x - y).checked_abs()? / step + 1;
        if n > 32 {
            return None;
        }
        let width = if [f[0], f[1]].iter().any(|t| t.trim_start_matches('-').len() > 1 && t.trim_start_matches('-').starts_with('0')) { f[0].len().max(f[1].len()) } else { 0 };
        let dir = if y >= x { 1 } else { -1 };
        return Some((0..n).map(|k| format!("{:0width$}", x + dir * k * step)).collect());
    }
    let (a, b) = (f[0].as_bytes(), f[1].as_bytes());
    if a.len() == 1 && b.len() == 1 && a[0].is_ascii_alphabetic() && b[0].is_ascii_alphabetic() {
        let (x, y) = (a[0] as i64, b[0] as i64);
        let n = (x - y).abs() / step + 1;
        let dir = if y >= x { 1 } else { -1 };
        return Some((0..n).map(|k| ((x + dir * k * step) as u8 as char).to_string()).collect());
    }
    None
}

// The macros below reset their state for the next word even where nothing reads it again.
#[allow(unused_assignments)]
fn split(cmd: &str, sh: Sh) -> Split {
    let c: Vec<char> = if sh == Sh::Cmd { cmd::blanks(cmd) } else { cmd.chars().collect() };
    let next_of = c.contains(&'{').then(|| Next::new(&c));
    let mut out = Split::default();
    let mut seg = Seg::default();
    let mut word = String::new();
    let mut mark = Mark::default();
    // The parts of the word that stood in quotes.
    let mut quoted: Vec<(usize, usize)> = vec![];
    // Open brackets, the innermost last, and the commands outside of them.
    let mut open: Vec<Open> = vec![];
    let mut line = Open::default();
    let mut ticks = 0usize;
    // How long the word is that is only a bracket so far, and the variable of a loop that gets
    // the words behind one.
    let mut only_bracket: Option<usize> = None;
    let mut values: Option<String> = None;
    // Brackets in quotes whose end was not found.
    let mut endless = 0;
    // Of the word being read: how far its `{` and `}` are counted, and how many are open.
    let mut counted = (0usize, 0i32);
    // Where the table (`@{ a = 1; b = 2 }`) ends that is being read.
    let mut table = 0;
    // A word has begun (it can still be empty: "").
    let mut in_word = false;
    // The next word is a file written to (true) or read from (false).
    let mut redirect: Option<bool> = None;
    // The word held a backslash in front of a letter (Bash).
    let mut escaped = false;
    // Open `{` that began a block of commands.
    let mut blocks = 0usize;
    // Here-documents announced on this line (number, end marker), and the command each is for.
    let mut pending: Vec<(usize, brackets::Marker)> = vec![];
    let mut owners: Vec<usize> = vec![];
    // The next word is one, too: `<<< text`.
    let mut given: Option<usize> = None;
    // Where the last of PowerShell's comments ends that can stand in the middle of a line.
    let comments = c.windows(2).rposition(|w| sh == Sh::Ps && w == ['#', '>']).unwrap_or(0);
    let mut i = 0;

    macro_rules! end_word {
        () => {
            if in_word {
                let mut w = std::mem::take(&mut word);
                let m = std::mem::take(&mut mark);
                let in_quotes = std::mem::take(&mut quoted);
                counted = (0, 0);
                in_word = false;
                if only_bracket.take().is_some_and(|n| n != w.len()) {
                    seg.ended = None;
                }
                // PowerShell's comma joins a list: `'a', 'b'` are two words.
                while sh == Sh::Ps && w.len() > 1 && w.ends_with(',') {
                    w.pop();
                }
                if std::mem::take(&mut escaped) {
                    seg.also.push(w.replace('\\', ""));
                }
                // `'routes/$id.tsx'`, `\$id`, and every one in cmd.
                let sign = sh == Sh::Cmd || (m.plain && !m.bare && !m.quoted);
                out.dollars.extend(with_dollar(&w).map(|part| (part.to_string(), sign)));
                if let Some(number) = given.take() {
                    out.docs.push((number, w.clone()));
                }
                match redirect.take() {
                    Some(true) => seg.outs.push(w),
                    Some(false) => seg.ins.push(w),
                    None => {
                        if let Some(o) = open.last_mut().filter(|_| sh == Sh::Bash && in_quotes.is_empty()) {
                            o.cases = o.cases.saturating_add_signed(brackets::case_word(&seg.words, &w) as isize);
                        }
                        let all = braces(&w, &in_quotes, sh, &mut out.room);
                        seg.marks.extend(all.iter().map(|_| m));
                        seg.words.extend(all);
                    }
                }
            }
        };
    }
    macro_rules! end_seg {
        ($piped:expr) => {
            end_word!();
            redirect = None;
            // A command that ended with its bracket was read up to there, and the bracket too.
            let ended = seg.ended == Some((seg.words.len(), seg.files()));
            if ended || (seg.words.is_empty() && seg.files() == 0) {
                // "(curl x) | sh": the pipe belongs to the command before the bracket.
                if $piped {
                    if let Some(last) = out.segs.last_mut() {
                        last.piped = true;
                    }
                }
                if ended {
                    open.last_mut().unwrap_or(&mut line).last = None;
                    seg = Seg::default();
                }
            } else {
                // `curl x | $(which sh) -s`: what comes through the pipe is for the whole of it.
                if let Some(last) = seg.fed.take().filter(|_| seg.first.is_some() || !seg.behind.is_empty()) {
                    let mut from = last;
                    while from > 0 && out.segs[from - 1].piped && out.room.takes(out.segs[from - 1].letters()) {
                        from -= 1;
                    }
                    for k in from..=last {
                        let again = Seg { part: true, docs: vec![], ..out.segs[k].clone() };
                        out.segs.push(again);
                    }
                }
                seg.piped = $piped;
                seg.inside = blocks > 0 || !open.is_empty();
                let bracket = open.last_mut().unwrap_or(&mut line);
                (seg.fills, seg.listing, seg.of) = (bracket.fills.clone(), bracket.listing, bracket.of);
                if let Some(name) = values.take() {
                    (seg.fills, seg.listing) = (Some(name), true);
                }
                bracket.read(out.segs.len(), seg.first.is_some(), &out.segs);
                seg.docs.iter().for_each(|d| owners[*d] = out.segs.len());
                if let Some(first) = seg.first {
                    out.segs[first].part = true;
                }
                out.segs.push(std::mem::take(&mut seg));
            }
            seg.at = i + 1;
        };
    }
    // A bracket begins. `$gives`: the command it stands in goes on behind it.
    macro_rules! open {
        ($listing:expr, $tick:expr, $gives:expr) => {{
            let fills = filled_by_bracket(&seg.words, &word, sh);
            let in_loop = fills.is_some() && sh == Sh::Bash && brackets::is_loop(&seg.words, &word);
            if only_bracket.take().is_some() {
                seg.ended = None;
            }
            let gives: Option<Gives> = $gives;
            let before = out.segs.len();
            let waits = gives.map(|gives| {
                if seg.first.is_none() && seg.fed.is_none() {
                    seg.fed = before.checked_sub(1).filter(|k| out.segs[*k].piped);
                }
                // The first time, what stands in front of the bracket is read as it is.
                let new = seg.first.is_none();
                let (now, text, parts) = if new { (seg.clone(), word.clone(), quoted.clone()) } else { (std::mem::take(&mut seg), std::mem::take(&mut word), std::mem::take(&mut quoted)) };
                let mut waits = Waits { seg: now, word: text, mark, quoted: parts, in_word, redirect, given, escaped, braces: counted.1, from: i + 1, gives };
                if new {
                    end_seg!(false);
                    if out.segs.len() > before {
                        waits.seg.first = Some(before);
                        waits.seg.begun = (waits.seg.words.len(), waits.seg.files());
                    }
                }
                Box::new(waits)
            });
            if waits.is_none() {
                end_seg!(false);
            }
            (word, mark, quoted, in_word, redirect, given, escaped, counted) = (String::new(), Mark::default(), vec![], false, None, None, false, (0, 0));
            if out.segs.len() > before {
                out.segs[before].opens = true;
            }
            let of = match &waits {
                Some(w) => w.seg.first,
                None => (out.segs.len() > before).then_some(before),
            }.or(open.last().and_then(|o| o.of));
            ticks += usize::from($tick);
            open.push(Open { fills, listing: $listing, in_loop, of, tick: $tick, waits, ..Open::default() });
            seg = Seg { at: i + 1, arg: !$tick, ..Seg::default() };
        }};
    }
    // The bracket at hand ends at `$end`.
    macro_rules! close {
        ($end:expr) => {{
            end_seg!(false);
            seg.arg = false;
            if let Some(mut o) = open.pop() {
                ticks -= usize::from(o.tick);
                if o.in_loop {
                    values = o.fills.take();
                    seg.arg = true;
                }
                if let Some(waits) = o.waits.take() {
                    let says = o.says(&out.segs, &mut out.room).filter(|_| sh == Sh::Bash && waits.gives == Gives::Output);
                    let files = waits.seg.files();
                    let lists = o.last.filter(|_| says.is_none() && !o.apart && waits.gives == Gives::Output);
                    let (from, gives) = (waits.from, waits.gives);
                    (seg, word, mark, quoted, in_word, redirect, given, escaped) = (waits.seg, waits.word, waits.mark, waits.quoted, waits.in_word, waits.redirect, waits.given, waits.escaped);
                    counted = (word.len(), waits.braces);
                    if let Some((text, m)) = says {
                        o.last.into_iter().for_each(|k| out.segs[k].said = true);
                        // What it prints is split into words, as Bash does.
                        for (k, piece) in text.split(char::is_whitespace).enumerate() {
                            if k > 0 {
                                end_word!();
                            }
                            if !piece.is_empty() {
                                if m.bare || m.quoted || m.open != Opens::Nothing {
                                    mark.begins(if m.open == Opens::Nothing { Opens::Output } else { m.open });
                                }
                                quoted.push((word.len(), word.len() + piece.len()));
                                word.push_str(piece);
                                mark = Mark { bare: mark.bare | m.bare, quoted: mark.quoted | m.quoted, plain: mark.plain | m.plain, ..mark };
                                in_word = true;
                                counted.0 = word.len();
                            }
                        }
                        seg.ended = None;
                    } else {
                        if gives == Gives::Output && word.ends_with('@') && sh == Sh::Ps {
                            word.pop();
                        }
                        if gives == Gives::Output {
                            mark.begins(Opens::Output);
                        }
                        let alone = word.is_empty() && redirect.is_none() && (seg.words.len(), files) == seg.begun;
                        let text = brackets::source(&c[from.min($end)..$end], gives, &mut out.room);
                        quoted.push((word.len(), word.len() + text.len()));
                        word.push_str(&text);
                        (mark.quoted, in_word, counted.0) = (true, true, word.len());
                        if let Some(k) = lists {
                            seg.brackets.push((seg.words.len(), text, k));
                        }
                        seg.ended = alone.then_some((seg.words.len() + 1, files));
                        only_bracket = alone.then_some(word.len());
                    }
                    seg.behind.push((seg.words.len(), Some(word.len()).filter(|_| in_word && redirect.is_none())));
                }
            }
        }};
    }

    while i < c.len() {
        let ch = sign(c[i], sh);
        let next = c.get(i + 1).copied();
        if sh == Sh::Ps && in_word && (ch == '#' || (ch == '<' && next == Some('#')) || brackets::next_word(&c, i, seg.words.first().is_some_and(|w| takes_words(w)))) && brackets::ends_word(&c, i, &word, &quoted) {
            end_word!();
        }
        match ch {
            '\'' | '"' if sh == Sh::Ps && word.ends_with('@') && c[i + 1..].iter().find(|x| !matches!(x, ' ' | '\t')).is_some_and(|x| matches!(x, '\n' | '\r')) => {
                // A PowerShell here-string: text up to a line that starts with '@ or "@.
                word.pop();
                in_word = true;
                if ch == '"' { mark.quoted = true } else { mark.plain = true }
                let end = (i + 1..c.len().saturating_sub(1)).find(|j| c[*j] == '\n' && sign(c[*j + 1], sh) == ch && c.get(*j + 2) == Some(&'@')).unwrap_or(c.len());
                let start = word.len();
                word.extend(&c[(i + 1).min(end)..end]);
                if ch == '"' {
                    brackets::filled_in(&word[start..], sh, &mut out.inner);
                }
                quoted.push((start, word.len()));
                i = end + 2;
            }
            '\'' if sh != Sh::Cmd => {
                // Bash's $'...' is a quoted text, not a variable.
                let signs = sh == Sh::Bash && word.ends_with('$') && brackets::has_signs(&c, i);
                if signs {
                    word.pop();
                    mark.bare = word.contains('$');
                    if !mark.bare {
                        mark.open = Opens::Nothing;
                    }
                }
                mark.text |= !in_word || word.ends_with('=');
                in_word = true;
                let start = word.len();
                i += 1;
                if signs {
                    let (text, end) = brackets::with_signs(&c, i);
                    mark.plain |= text.contains('$');
                    word.push_str(&text);
                    i = end.unwrap_or(c.len());
                }
                while !signs && i < c.len() {
                    mark.plain |= c[i] == '$';
                    if sign(c[i], sh) == '\'' {
                        if sh == Sh::Ps && c.get(i + 1).is_some_and(|x| sign(*x, sh) == '\'') {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    word.push(c[i]);
                    i += 1;
                }
                quoted.push((start, word.len()));
            }
            '"' => {
                mark.text |= !in_word || word.ends_with('=');
                in_word = true;
                let start = word.len();
                // What is still looked through for commands: not the brackets read below.
                let mut rest = String::new();
                let mut read = start;
                i += 1;
                while i < c.len() {
                    // `"$(cat "a b")"`: quotes in a bracket are its own.
                    if c[i] == '$' && c.get(i + 1) == Some(&'(') && sh != Sh::Cmd {
                        // (Each look for an end that is not there goes through the whole line.)
                        out.room.over |= endless == 8;
                        let end = if endless < 8 { command_end(&c, i + 2, sh, 0) } else { None };
                        if let Some(end) = end {
                            let command: String = c[i + 2..end].iter().collect();
                            rest.push_str(&word[read..]);
                            let prints = if sh == Sh::Bash { brackets::prints_in_quotes(&command, &mut out.room) } else { None };
                            match prints {
                                Some((text, m)) => {
                                    word.push_str(&text);
                                    mark = Mark { quoted: mark.quoted | m.bare | m.quoted, plain: mark.plain | m.plain, ..mark };
                                }
                                None => {
                                    word.extend(&c[i..=end]);
                                    mark.quoted = true;
                                }
                            }
                            read = word.len();
                            out.inner.push(command);
                            i = end + 1;
                            continue;
                        }
                        endless += 1;
                    }
                    let escape = match sh {
                        Sh::Bash => c[i] == '\\',
                        Sh::Ps => c[i] == '`',
                        Sh::Cmd => false,
                    };
                    if escape && c.get(i + 1).is_some_and(|n| matches!(sign(*n, sh), '"' | '\\' | '$' | '`')) {
                        i += 1;
                        mark.plain |= matches!(c[i], '$' | '`');
                    } else if sign(c[i], sh) == '"' {
                        if sh != Sh::Bash && c.get(i + 1).is_some_and(|x| sign(*x, sh) == '"') {
                            i += 1;
                        } else {
                            break;
                        }
                    } else if matches!(c[i], '$' | '%' | '!') {
                        mark.quoted = true;
                    }
                    word.push(c[i]);
                    i += 1;
                }
                rest.push_str(&word[read..]);
                inner_commands(&rest, sh, &mut out.inner);
                // `if "%1"=="" rd x`: the second text is there, too (see `cmd_condition`).
                if sh == Sh::Cmd && word.len() == start && word.ends_with("==") {
                    word.push_str("\"\"");
                }
                quoted.push((start, word.len()));
            }
            '\\' if sh == Sh::Bash => match next {
                // Git Bash drops every `\r` and goes on in the next line. On Linux and macOS the
                // backslash belongs to the `\r`: the line ends, and the next one is a command.
                Some('\r') if cfg!(windows) && c.get(i + 2) == Some(&'\n') => i += 2,
                Some('\n') => i += 1,
                // `C:\Users\me`: a Windows path, not an escaped letter.
                Some(n) if n.is_alphanumeric() => {
                    word.push('\\');
                    in_word = true;
                    escaped = true;
                }
                Some(n) => {
                    quoted.push((word.len(), word.len() + n.len_utf8()));
                    word.push(n);
                    mark.plain |= n == '$';
                    in_word = true;
                    i += 1;
                }
                None => {}
            },
            '`' if sh == Sh::Ps => {
                if let Some(n) = next.filter(|n| !matches!(n, '\n' | '\r')) {
                    quoted.push((word.len(), word.len() + n.len_utf8()));
                    word.push(n);
                    mark.plain |= n == '$';
                    in_word = true;
                }
                i += 1 + usize::from(c[i + 1..].starts_with(&['\r', '\n']));
            }
            '^' if sh == Sh::Cmd => {
                if let Some(n) = next.filter(|n| !matches!(n, '\n' | '\r')) {
                    quoted.push((word.len(), word.len() + n.len_utf8()));
                    word.push(n);
                    in_word = true;
                }
                i += 1 + usize::from(c[i + 1..].starts_with(&['\r', '\n']));
            }
            // `git rev-parse --git-dir`/hooks/x: a part of the word that can be worked out.
            '`' if sh == Sh::Bash && place_end(&c, i + 1, '`').is_some() => {
                let end = place_end(&c, i + 1, '`').unwrap_or(i);
                mark.begins(Opens::Output);
                let start = word.len();
                word.extend(&c[i..=end]);
                quoted.push((start, word.len()));
                in_word = true;
                i = end;
            }
            // `cat \`ls x\``: the older way to write `$(ls x)`.
            '`' if sh == Sh::Bash && ticks > 0 => {
                // It ends the one that is open, and the brackets left open in that.
                while ticks > 0 && !open.last().is_some_and(|o| o.tick) {
                    close!(i);
                }
                close!(i);
            }
            '`' if sh == Sh::Bash => {
                let sets = filled_by_bracket(&seg.words, &word, sh).is_some();
                open!(false, true, brackets::goes_on(&seg.words, &word, sets, true, sh).then_some(Gives::Output));
            }
            ' ' | '\t' => {
                end_word!();
            }
            '-' if !in_word => {
                word.push('-');
                in_word = true;
            }
            '\n' | '\r' | ';' if i < table => {
                end_word!();
            }
            '\n' | '\r' | ';' => {
                end_seg!(false);
                if ch == '\n' && !pending.is_empty() {
                    // The lines that follow are the here-documents' text, not commands.
                    for (number, marker) in std::mem::take(&mut pending) {
                        if out.room.over {
                            break;
                        }
                        match marker.document(&c, i + 1, !open.is_empty()) {
                            Ok((text, next)) => {
                                out.texts.push((i + 1, next, marker.known));
                                out.docs.push((number, marker.given(text, &mut out.inner)));
                                i = next - 1;
                            }
                            // The shell takes all the rest for its text. If it is only this reader
                            // that found no end, there are commands in it.
                            Err(text) => {
                                out.texts.push((i + 1, c.len(), false));
                                if out.room.takes(text.len()) {
                                    out.docs.push((number, marker.given(text, &mut out.inner)));
                                }
                            }
                        }
                    }
                    seg.at = i + 1;
                }
            }
            '#' if !in_word && sh != Sh::Cmd => {
                while i + 1 < c.len() && c[i + 1] != '\n' && !(c[i + 1] == '\r' && sh == Sh::Ps) {
                    i += 1;
                }
            }
            '|' => {
                let or = next == Some('|');
                let before = out.segs.len();
                end_seg!(!or);
                if or && out.segs.len() > before {
                    out.segs.last_mut().unwrap().loose = true;
                }
                if or || next == Some('&') {
                    i += 1;
                }
            }
            '&' => {
                if next == Some('&') {
                    let before = out.segs.len();
                    end_seg!(false);
                    if out.segs.len() > before {
                        out.segs.last_mut().unwrap().and = true;
                    }
                    i += 1;
                } else if next == Some('>') {
                    end_word!();
                    redirect = Some(true);
                    i += if c.get(i + 2) == Some(&'>') { 2 } else { 1 };
                } else if sh == Sh::Ps && !in_word && seg.words.is_empty() {
                    // PowerShell's call operator: `& "C:\x\tool.exe" args`.
                } else {
                    let before = out.segs.len();
                    end_seg!(false);
                    if out.segs.len() > before {
                        out.segs.last_mut().unwrap().loose = true;
                    }
                }
            }
            '>' => {
                // "2>": the number names a stream, it is not an argument.
                if in_word && !word.is_empty() && word.chars().all(|d| d.is_ascii_digit() || d == '*') {
                    word.clear();
                    in_word = false;
                } else {
                    end_word!();
                }
                if next == Some('>') {
                    i += 1;
                }
                let into = |k: usize| c[k..].iter().find(|x| !matches!(x, ' ' | '\t' | '"' | '\'')).is_some_and(|x| x.is_alphabetic() || matches!(x, '/' | '.' | '~' | '_'));
                if c.get(i + 1) == Some(&'&') && sh == Sh::Bash && into(i + 2) {
                    // `make >& log`: into a file, and its errors too.
                    i += 1;
                    redirect = Some(true);
                } else if c.get(i + 1) == Some(&'&') {
                    // "2>&1": into another stream, not into a file.
                    i += 1;
                    while c.get(i + 1).is_some_and(|d| d.is_ascii_digit() || *d == '-') {
                        i += 1;
                    }
                } else {
                    if c.get(i + 1) == Some(&'|') {
                        i += 1;
                    }
                    // (`tee >(gzip) x`: a file the shell makes up, and an argument.)
                    if sh != Sh::Bash || c.get(i + 1) != Some(&'(') {
                        redirect = Some(true);
                    }
                }
            }
            // `<# it's a comment #>`: the line goes on behind it. (In a word it is none, and without
            // an end PowerShell runs nothing at all.)
            '<' if sh == Sh::Ps && next == Some('#') && (in_word || comments > i + 1) => {
                if in_word {
                    word.push_str("<#");
                    i += 1;
                } else {
                    i = (i + 2..=comments).find(|k| c[*k] == '#' && c[*k + 1] == '>').unwrap_or(comments) + 1;
                }
            }
            '<' => {
                end_word!();
                if next == Some('<') && c.get(i + 2) != Some(&'<') && sh == Sh::Bash {
                    // "<<EOF": remember the end marker; the text starts on the next line.
                    let (marker, end) = brackets::marker_at(&c, i + 2);
                    if let Some(marker) = marker {
                        out.room.over |= !marker.known;
                        seg.docs.push(owners.len());
                        pending.push((owners.len(), marker));
                        owners.push(out.segs.len());
                        // `bash $(true) <<EOF`: more than the bracket.
                        seg.ended = None;
                    }
                    i = end;
                    continue;
                } else if next == Some('<') {
                    // "<<<": the word that follows is its input. (And an ordinary word: `read x <<< y`.)
                    i += 2;
                    if sh == Sh::Bash {
                        given = Some(owners.len());
                        seg.docs.push(owners.len());
                        owners.push(out.segs.len());
                    }
                } else if next != Some('(') {
                    redirect = Some(false);
                }
            }
            '(' if c[i + 1..].starts_with(&['x', '8', '6', ')']) => {
                // %ProgramFiles(x86)%
                word.push_str("(x86)");
                i += 4;
            }
            // The same as `$(git rev-parse --git-dir)/hooks/x` (PowerShell: also without the `$`).
            '(' if ((word.ends_with('$') && sh != Sh::Cmd) || (sh == Sh::Ps && !in_word)) && place_end(&c, i + 1, ')').is_some() => {
                let end = place_end(&c, i + 1, ')').unwrap_or(i);
                if mark.open == Opens::Variable && word.find('$') == Some(word.len() - 1) {
                    mark.open = Opens::Output;
                }
                if !in_word {
                    word.push('$');
                }
                let start = word.len();
                word.extend(&c[i..=end]);
                quoted.push((start, word.len()));
                in_word = true;
                i = end;
            }
            // A text in brackets is one word: `('a' + $b)`, `(Join-Path $a 'b')`, `("x")`.
            '(' if sh == Sh::Ps && (!in_word || word.ends_with('$')) && ps_bracket(&c, i).is_some() => {
                let (end, text) = ps_bracket(&c, i).unwrap_or_default();
                if word.ends_with('$') {
                    word.pop();
                }
                // `("a $(type x) b")`: the commands in its texts.
                let within: String = c[i + 1..end].iter().collect();
                if within.contains("$(") {
                    out.inner.extend(split(&within, sh).inner);
                }
                // What stands first in a command is still looked at as an argument.
                seg.arg |= seg.words.is_empty() && !in_word;
                quoted.push((word.len(), word.len() + text.len()));
                word.push_str(&text);
                (mark.quoted, in_word, i) = (true, true, end);
            }
            // `${x//(/_}`: a sign there, and no bracket.
            '(' | ')' if sh == Sh::Bash && !word.ends_with('$') && brackets::in_braces(&word) => word.push(ch),
            // `!(a|b)`: every name but these.
            '(' if sh == Sh::Bash && (in_word || !seg.words.is_empty()) && brackets::pattern(&c, i, &seg.words, &word).is_some() => {
                let (names, end) = brackets::pattern(&c, i, &seg.words, &word).unwrap_or_default();
                if word.pop().is_none() {
                    // (In fish it runs commands.)
                    out.inner.push(c[i + 1..end].iter().collect());
                }
                word.push_str(&names);
                (in_word, i) = (true, end);
            }
            '(' => {
                let runs = word.ends_with('$');
                if runs {
                    word.pop();
                    in_word = !word.is_empty();
                    let before = word.contains('$');
                    mark = if in_word { Mark { bare: before, open: if before { mark.open } else { Opens::Nothing }, ..mark } } else { Mark::default() };
                }
                let file = sh == Sh::Bash && !in_word && i > 0 && matches!(c[i - 1], '<' | '>');
                let sets = filled_by_bracket(&seg.words, &word, sh).is_some();
                let gives = if file { Gives::File } else if sh == Sh::Ps && !runs && in_word && word != "@" { Gives::Call } else { Gives::Output };
                open!(!runs, false, brackets::goes_on(&seg.words, &word, sets, runs || file, sh).then_some(gives));
            }
            ')' => {
                end_word!();
                if open.last().is_some_and(|o| o.cases > 0 || o.tick) {
                    // `case x in a) ...`: it ends a pattern.
                    end_seg!(false);
                    seg.arg = false;
                } else {
                    close!(i);
                }
            }
            '{' => {
                // `{}`, and `{.}` or `{/}` for `parallel`: a text.
                let sign = (i + 1..c.len().min(i + 4)).find(|k| sh != Sh::Bash || !matches!(c[*k], '.' | '/')).filter(|k| c[*k] == '}');
                if let Some(end) = sign {
                    word.extend(&c[i..=end]);
                    in_word = true;
                    i = end;
                } else if sh == Sh::Ps && (word == "@" || word.ends_with("=@")) && i > table {
                    let near: String = c[i..(i + 2000).min(c.len())].iter().collect();
                    table = closing(&near).map_or(0, |e| i + near[..e].chars().count());
                    word.push(ch);
                } else if (word.ends_with('$') || next_of.as_ref().is_some_and(|n| n.brace_list(i)) || (in_word && !word.is_empty())) && !(in_word && c[i - 1] == ')' && next.is_none_or(char::is_whitespace)) {
                    word.push(ch);
                    in_word = true;
                } else {
                    end_seg!(false);
                    blocks += 1;
                }
            }
            '}' => {
                // Whether a bracket of this word is open: only what came since the last look.
                let new = word.as_bytes().get(counted.0..).unwrap_or_default();
                counted = (word.len(), counted.1 + new.iter().map(|b| match b { b'{' => 1, b'}' => -1, _ => 0 }).sum::<i32>());
                if counted.1 > 0 || blocks == 0 {
                    word.push(ch);
                    in_word = true;
                } else {
                    end_seg!(false);
                    blocks -= 1;
                }
            }
            // The file filters of one option stay one word: `-Include *.ts, *.env`.
            ',' if sh == Sh::Ps && in_word && seg.words.last().is_some_and(|w| w.eq_ignore_ascii_case("-include") || w.eq_ignore_ascii_case("-exclude")) => {
                word.push(ch);
                i += c[i + 1..].iter().take_while(|c| c.is_whitespace()).count();
            }
            // PowerShell's comma makes a list: `media,keep.txt` names two.
            ',' if sh == Sh::Ps && !word.contains('{') => {
                end_word!();
            }
            _ => {
                word.push(c[i]);
                if ch == '$' || (ch == '%' && sh == Sh::Cmd) {
                    mark.begins(Opens::Variable);
                }
                mark.bare |= matches!(ch, '$' | '%' | '!');
                in_word = true;
            }
        }
        i += 1;
    }
    // What stands in front of a bracket that is never closed is looked at all the same.
    while !open.is_empty() {
        close!(c.len());
    }
    end_seg!(false);
    out.only = line.last.filter(|_| line.count == 1 && out.docs.is_empty());
    out.docs.iter_mut().for_each(|(owner, _)| *owner = owners[*owner]);
    // Git Bash needs `taskkill //IM x` where cmd has `/IM x`; `//server/share` is a folder.
    if sh == Sh::Bash && cmd.contains("//") {
        for s in &mut out.segs {
            let Some(k) = s.words.iter().position(|w| slash_flags(&program(w))) else { continue };
            for w in s.words[k + 1..].iter_mut().filter(|w| w.len() < 16 && w.strip_prefix("//").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphabetic()) && !r.contains('/'))) {
                w.remove(0);
            }
        }
    }
    if !cmd.is_ascii() {
        let at: Vec<usize> = cmd.char_indices().map(|(i, _)| i).chain([cmd.len()]).collect();
        out.segs.iter_mut().for_each(|s| s.at = at[s.at.min(at.len() - 1)]);
    }
    out
}

/// Without cmd's `@`, which only keeps a command from being shown. It stands where a command
/// begins: `@rd x`, `@ rd x`, `do @del %f`, `if exist x @rd x`. (`npm i @types/node` keeps its own.)
fn without_at(s: &mut Seg) {
    let (mut at, mut alone) = (0, vec![]);
    while let Some(w) = s.words.get_mut(at).filter(|w| !w.is_empty()) {
        let name = w.trim_start_matches('@').len();
        if name == 0 {
            alone.push(at);
            at += 1;
            continue;
        }
        w.drain(..w.len() - name);
        let program = program(w);
        let Some(skip) = introduces(&program, &s.words[at..], Sh::Cmd) else { break };
        at += skip.max(1);
    }
    // (`@(rd x)`: the command stands in the bracket.)
    if alone.last().is_some_and(|last| *last + 1 == s.words.len()) {
        alone.pop();
    }
    let stays = |n: &mut usize| {
        *n += 1;
        alone.binary_search(&(*n - 1)).is_err()
    };
    let (mut words, mut marks) = (0, 0);
    s.words.retain(|_| stays(&mut words));
    s.marks.retain(|_| stays(&mut marks));
}

/// [`split`], and what cmd takes without a blank as words of their own: `rd/s/q x`, `cd..`,
/// `del /f/q"x"`. (PowerShell has `cd..` and `cd\` as commands of their own.)
fn read_line(cmd: &str, sh: Sh) -> Split {
    let mut out = split(cmd, sh);
    for s in out.segs.iter_mut().filter(|s| sh != Sh::Bash && !s.words.is_empty()) {
        if sh == Sh::Cmd {
            without_at(s);
        }
        // `if exist x rd/s/q x`, `cmd/c rd/s/q x`, `do type.\x`: the command inside, too.
        let condition = if sh == Sh::Cmd && s.words[0].eq_ignore_ascii_case("if") { cmd_condition(&s.words) } else { 0 };
        let begins = |k: usize| k == condition || matches!(s.words[k - 1].to_ascii_lowercase().as_str(), "do" | "else" | "call" | "/c" | "/k" | "/r");
        let has_more = |(k, w): (usize, &String)| {
            let name = cmd_name(w);
            DELETES.contains(&name.as_str()) || (name.len() < w.len() && begins(k) && (cmd::OWN.contains(&name.as_str()) || cmd::GOES.contains(&name.as_str())))
        };
        let inner = s.words.iter().enumerate().skip(1).position(|w| sh == Sh::Cmd && has_more(w));
        for at in inner.map(|k| k + 1).into_iter().chain([0]) {
            part_options(s, at, sh);
        }
    }
    out
}

const DELETES: &[&str] = &["rd", "rmdir", "del", "erase"];

/// The name in front of what stands behind it without a blank.
fn cmd_name(w: &str) -> String {
    w[..w.find(['/', '\\', '.']).unwrap_or(w.len())].to_ascii_lowercase()
}

/// The command that is the word `at` of a part, and its options, as words of their own.
fn part_options(s: &mut Seg, at: usize, sh: Sh) {
    let name = cmd_name(&s.words[at]);
    let end = name.len();
    let goes = matches!(name.as_str(), "cd" | "chdir");
    let files = sh == Sh::Cmd && (cmd::OWN.contains(&name.as_str()) || cmd::GOES.contains(&name.as_str()));
    let cut = match s.words[at].as_bytes()[end..] {
        [b'.', b'.', b'\\', ..] if files => true,
        [b'.', b'.', ..] | [b'\\'] => goes,
        [b'/', ..] => sh == Sh::Cmd && (goes || slash_flags(&name) || matches!(name.as_str(), "pushd" | "echo" | "call" | "set" | "if" | "for")),
        // `rd\x`, `type.\.env`, `del..\x`.
        [b'\\', ..] | [b'.', b'\\', ..] => files,
        _ => false,
    };
    s.marks.resize(s.words.len(), Mark::default());
    if cut {
        let rest = s.words[at].split_off(end);
        s.words.insert(at + 1, rest);
        s.marks.insert(at + 1, s.marks[at]);
    }
    // (`"/tmp/x"` stands in quotes: a path, and no options.)
    let end_in = |w: &str, mark: &Mark| option_end(w, &name).filter(|_| !mark.text);
    if sh != Sh::Cmd || !slash_flags(&name) || !s.words[at..].iter().zip(&s.marks[at..]).any(|(w, m)| end_in(w, m).is_some()) {
        return;
    }
    let (words, marks) = (s.words.split_off(at), s.marks.split_off(at));
    for (mut w, mark) in words.into_iter().zip(marks) {
        while let Some(end) = end_in(&w, &mark) {
            let rest = w.split_off(end);
            s.words.push(std::mem::replace(&mut w, rest));
            s.marks.push(mark);
        }
        s.words.push(w);
        s.marks.push(mark);
    }
}

/// Where the first option of `/s/q` ends, and of `/qC:\x` for a command that deletes. None for
/// `/tmp/x` and `/home/me/x`: these are paths, and must stay in one piece.
fn option_end(w: &str, name: &str) -> Option<usize> {
    let rest = w.strip_prefix('/')?;
    let deletes = DELETES.contains(&name);
    let one = |c: &u8| matches!(c.to_ascii_lowercase(), b's' | b'q' | b'f' | b'p');
    let next = rest.find('/').filter(|n| match rest[..*n].as_bytes() {
        // `/a:h`, `/a-r`: which files it takes.
        [b'a' | b'A', which @ ..] if deletes => which.iter().all(|c| b":-rhsailo".contains(&c.to_ascii_lowercase())),
        [c] if deletes => one(c),
        _ if deletes => false,
        [c, b':' | b'-', ..] | [c] | [c, _] => c.is_ascii_alphanumeric() || *c == b'?',
        _ => false,
    }).map(|n| n + 1);
    let path = deletes && match rest.as_bytes() {
        [c, b'\\' | b'%' | b'.' | b'~', ..] => one(c),
        [c, _, b':', b'\\', ..] => one(c),
        _ => false,
    };
    next.or(path.then_some(2))
}

/// The names of the functions a line defines: `f() { ... }`, `function f { ... }`.
fn functions_of(segs: &[Seg], sh: Sh) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    if sh == Sh::Cmd {
        return out;
    }
    for (n, s) in segs.iter().enumerate() {
        match s.words.as_slice() {
            [f, name, ..] if f.eq_ignore_ascii_case("function") => {
                out.insert(program(name));
            }
            // `f() {`: a word, an empty bracket, and what is in the block.
            [name] if s.opens && !s.part && segs.get(n + 1).is_some_and(|next| !next.arg) => {
                out.insert(program(name));
            }
            _ => {}
        }
    }
    out
}

/// PowerShell: the text the bracket at `i` stands for, and where it ends (see [`ps_text`]).
fn ps_bracket(c: &[char], i: usize) -> Option<(usize, String)> {
    let near: String = c[i..(i + MAX_BRACKET).min(c.len())].iter().collect();
    let inner = &near[1..closing(&near)?];
    Some((i + 1 + inner.chars().count(), ps_text(inner)?))
}

/// The variable that gets what is in the bracket that follows: `x=$(`, `for f in $(`,
/// `$x = @(`, `for %f in (`. `word`: what is written straight in front of it.
fn filled_by_bracket(words: &[String], word: &str, sh: Sh) -> Option<String> {
    let last = |n: usize| words.len().checked_sub(n).map(|k| words[k].as_str());
    if let Some((name, _, "")) = assignment(word).filter(|_| sh == Sh::Bash) {
        return Some(name.to_string());
    }
    let sets = |w: Option<&str>| w.is_some_and(|w| w == "=" || w == "+=" || w.eq_ignore_ascii_case("in"));
    match word {
        "" | "@" if sets(last(1)) => last(2).map(str::to_string),
        _ => word.strip_suffix('@').unwrap_or(word).strip_suffix('=').filter(|w| w.starts_with('$')).map(|w| w.trim_end_matches('+').to_string()),
    }
}

/// What a command inside `$( )` prints, where that is a place in the project everybody asks
/// git or the shell for. Relative: from which folder it is run is not known for certain, so
/// this is for judging what is written ([`Look::filled`]), never for what is deleted.
fn place_of(command: &str) -> Option<String> {
    let command = command.trim();
    if command == "pwd" {
        return Some(".".into());
    }
    let rest = command.strip_prefix("git rev-parse ")?;
    let w: Vec<&str> = rest.split_whitespace().map(|x| x.trim_matches(['"', '\''])).collect();
    if let Some(k) = w.iter().position(|a| *a == "--git-path") {
        return w.get(k + 1).filter(|x| !x.contains(['$', '`'])).map(|x| format!(".git/{x}"));
    }
    w.iter().find_map(|a| match *a {
        "--git-dir" | "--git-common-dir" | "--absolute-git-dir" => Some(".git".to_string()),
        "--show-toplevel" => Some(".".to_string()),
        "--show-cdup" => Some("./".to_string()),
        _ => None,
    })
}

/// Where the command that starts at `from` ends (`close`), when [`place_of`] knows it.
fn place_end(c: &[char], from: usize, close: char) -> Option<usize> {
    let n = c[from..].iter().take(160).position(|x| *x == close)?;
    place_of(&c[from..from + n].iter().collect::<String>()).map(|_| from + n)
}

/// `$(git rev-parse --git-dir)` and the like in a word, put in.
fn with_places(s: &str) -> String {
    each_place(s, place_of)
}

/// Every command in a word of which `place` knows what it prints, put in.
fn each_place(s: &str, place: impl Fn(&str) -> Option<String>) -> String {
    let mut out = s.to_string();
    for (open, close) in [("$(", ')'), ("`", '`')] {
        let mut from = 0;
        while let Some(at) = out[from..].find(open).map(|k| from + k) {
            let start = at + open.len();
            let Some(end) = out[start..].find(close).map(|k| start + k) else { break };
            from = match place(&out[start..end]) {
                Some(place) => {
                    out.replace_range(at..=end, &place);
                    at + place.len()
                }
                None => start,
            };
        }
    }
    out
}

/// The file filters a program that searches in files gets as options (`rg -g '*.env'`,
/// `grep --include=*.env`, `Select-String -Include *.env`), and its other arguments. One that
/// leaves files out (`--exclude`) is in neither: it only makes the search smaller.
fn split_filters(p: &str, args: &[String]) -> (Vec<String>, Vec<String>) {
    let (takes, leaves_out): (&[&str], &str) = match p {
        "rg" => (&["--glob", "--iglob", "-g"], ""),
        "grep" => (&["--include"], "--exclude"),
        "get-content" | "gc" | "cat" | "type" | "select-string" | "sls" => (&["-include", "-filter"], "-exclude"),
        _ => return (vec![], args.to_vec()),
    };
    let (mut filters, mut rest) = (vec![], vec![]);
    let mut words = args.iter();
    while let Some(a) = words.next() {
        let l = a.to_ascii_lowercase();
        // `--glob=x`, `-Include:x`, `-gx`; an empty value is the next word.
        let value = |name: &str| match l.strip_prefix(name)? {
            "" => Some(""),
            more if more.starts_with(['=', ':']) => a.get(name.len() + 1..),
            _ if name == "-g" => a.get(2..),
            _ => None,
        };
        // `-ig x`: several letters in one word, the last one takes the value.
        let joined = || (p == "rg" && l.len() > 2 && l.ends_with('g') && l.starts_with('-') && l[1..].bytes().all(|c| c.is_ascii_alphabetic())).then_some("");
        let out = if leaves_out.is_empty() { None } else { value(leaves_out) };
        let Some(v) = out.or_else(|| takes.iter().find_map(|n| value(n))).or_else(joined) else {
            rest.push(a.clone());
            continue;
        };
        let v = if v.is_empty() { words.next().cloned().unwrap_or_default() } else { v.to_string() };
        if out.is_none() {
            filters.push(v);
        }
    }
    (filters, rest)
}

/// Each name in each folder: `<folder>/<name>`. Of very many, every folder with everything in it
/// and every name once.
fn in_each(folders: &[&str], names: &[&str]) -> Vec<String> {
    let path = |f: &str, n: &str| format!("{}/{n}", f.trim_end_matches(['/', '\\']));
    let text = |all: &[&str]| all.iter().map(|x| x.len() + 1).sum::<usize>();
    if text(folders) * names.len() + text(names) * folders.len() <= 1_000_000 {
        return folders.iter().flat_map(|f| names.iter().map(move |n| path(f, n))).collect();
    }
    folders.iter().map(|f| path(f, "*")).chain(names.iter().map(|n| path(".", n))).collect()
}

/// Whether an option says what to look for, joined to its value: then the first other word of a
/// search program is a file already. (`-e KEY` in two words puts what to look for first as usual.)
fn told_what_to_find(p: &str, args: &[String]) -> bool {
    let begins = |names: &[&str]| args.iter().any(|a| names.iter().any(|n| a.len() > n.len() && a.to_ascii_lowercase().starts_with(n)));
    match p {
        "findstr" => begins(&["/c:", "/g:"]),
        "select-string" | "sls" => has(args, &["-pattern"]) || begins(&["-pattern:"]),
        "grep" | "rg" | "git" | "sed" => begins(&["--regexp=", "--file=", "--expression="]) || args.iter().any(|a| a.starts_with("-e") && a.len() > 2),
        _ => false,
    }
}

/// The value of a PowerShell parameter that may be shortened: `-Dest x`, `-Destination:x`.
fn ps_param<'a>(args: &'a [String], full: &str) -> Option<&'a str> {
    args.iter().enumerate().find_map(|(i, a)| {
        let a = a.strip_prefix('-')?;
        let (name, value) = a.split_once(':').map_or((a, ""), |(n, v)| (n, v));
        if name.is_empty() || !full.starts_with(&name.to_ascii_lowercase()) {
            return None;
        }
        if value.is_empty() { args.get(i + 1).map(String::as_str) } else { Some(value) }
    })
}

/// `Join-Path a b`: `a/b`.
fn join_path(w: &[String]) -> Option<String> {
    if w.first().map(|f| program(f)).as_deref() != Some("join-path") {
        return None;
    }
    let parts: Vec<&str> = w[1..].iter().map(String::as_str).filter(|a| !a.starts_with('-')).collect();
    let (first, rest) = parts.split_first().filter(|(_, r)| !r.is_empty())?;
    Some(rest.iter().fold(first.trim_end_matches(['/', '\\']).to_string(), |p, x| format!("{p}/{}", x.trim_matches(['/', '\\']))))
}

/// The folder part of a path as written, with its separator ("" when there is none).
fn folder_part(p: &str) -> &str {
    p.rfind(['/', '\\']).map_or("", |k| &p[..=k])
}

/// The folder `cp -t`, `mv -t`, `install -t` and `ln -t` put things in.
fn target_folder(args: &[String]) -> Option<&str> {
    args.iter().enumerate().find_map(|(i, a)| {
        let next = || args.get(i + 1).map(String::as_str);
        match a.strip_prefix("--target-directory") {
            Some("") => next(),
            Some(v) => v.strip_prefix('='),
            None if a.starts_with("--") || !a.starts_with('-') => None,
            None if a.ends_with('t') && a[1..].chars().all(|c| c.is_ascii_alphabetic()) => next(),
            None => a.strip_prefix("-t"),
        }
    })
}

/// Options of the copying programs that a value follows: no file of theirs.
fn copy_takes(p: &str) -> &'static [&'static str] {
    match p {
        "install" => &["-m", "-o", "-g", "-S", "--mode", "--owner", "--group", "--suffix"],
        "rsync" => &["-e", "-f", "--rsh", "--exclude", "--include", "--filter", "--exclude-from", "--include-from", "--files-from"],
        "scp" => &["-P", "-i", "-o", "-F", "-c", "-l", "-S", "-J"],
        "cp" | "mv" | "ln" => &["-S", "--suffix"],
        _ => &[],
    }
}

/// A pattern only zsh knows: `^keep`, `*~keep`, and `=ls` for where the program `ls` is.
fn of_zsh(w: &str) -> bool {
    let program = w.strip_prefix('=').is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphabetic()));
    program
        || w.split('/').any(|part| {
            let without = part.split_once('~').is_some_and(|(all, but)| all.contains(['*', '?', '[']) && !but.is_empty());
            without || part.match_indices('^').any(|(at, _)| !part[..at].ends_with('['))
        })
}

/// Whether a line for Bash or zsh holds a pattern that is not worked out here: zsh's `img<1-5>.png`
/// (read as a file to read from), and a bracket whose first sign is in quotes (`[\!a]`), so that
/// it is one of the letters.
fn odd_pattern(cmd: &str, segs: &[Seg], texts: &[(usize, usize, bool)]) -> bool {
    let numbers = |f: &String| f.matches('-').count() == 1 && f.bytes().all(|c| c.is_ascii_digit() || c == b'-');
    segs.iter().any(|s| s.ins.iter().any(numbers)) || odd_bracket(cmd, texts)
}

/// The bracket of [`odd_pattern`]. In quotes it is no pattern (`echo '["!x"]'`, `sed 's/[\^$]//'`),
/// and neither in the text of a here-document (`texts`: where they stand).
fn odd_bracket(cmd: &str, texts: &[(usize, usize, bool)]) -> bool {
    let odd = |rest: &str| ["[\\!", "[\\^", "['!", "['^", "[\"!", "[\"^"].iter().any(|q| rest.starts_with(q));
    if !cmd.match_indices('[').any(|(at, _)| odd(&cmd[at..])) {
        return false;
    }
    // `$$'x'` is a number and ordinary quotes; that is not told apart from `$'x'` here.
    if cmd.contains("$$'") {
        return true;
    }
    let mut texts = texts.iter().peekable();
    // `ansi`: the open quotes are `$'...'`, in which a backslash counts.
    let (mut quote, mut ansi, mut escaped, mut comment, mut before) = (None, false, false, false, ' ');
    for (n, (at, c)) in cmd.char_indices().enumerate() {
        while texts.next_if(|(_, end, _)| *end <= n).is_some() {}
        if let Some((_, _, ended)) = texts.peek().filter(|(start, _, _)| *start <= n) {
            // Without an end there may be commands in it, and every such bracket counts.
            if !ended && c == '[' && odd(&cmd[at..]) {
                return true;
            }
            (quote, escaped, comment, before) = (None, false, false, '\n');
            continue;
        }
        if comment {
            comment = c != '\n';
        } else if std::mem::take(&mut escaped) {
            before = '\\';
            continue;
        } else if c == '\\' && (quote != Some('\'') || ansi) {
            escaped = true;
        } else if quote.is_some() {
            if quote == Some(c) {
                quote = None;
            }
        } else if matches!(c, '\'' | '"') {
            (quote, ansi) = (Some(c), c == '\'' && before == '$');
        } else if c == '#' && (before.is_whitespace() || matches!(before, ';' | '&' | '|' | '(')) {
            comment = true;
        } else if c == '[' && odd(&cmd[at..]) {
            return true;
        }
        before = c;
    }
    quote.is_some()
}

/// A Bash word with a brace list or range left in it (one too long to expand here).
fn unexpanded(w: &str) -> bool {
    w.find('{').and_then(|a| w[a..].find('}').map(|b| &w[a + 1..a + b])).is_some_and(|inner| inner.contains(',') || inner.contains(".."))
}

// ---------------------------------------------------------------- [publish guard, part P]
// The commands of a line as plain words, for a classifier that judges programs and their
// arguments (`crate::publish`). It reads a line the way `Look::commands` does, without judging.

/// Commands of one line at most: more than [`MAX_COMMAND`] letters can hold. What makes more of
/// them (variables, `parallel`) has used up its room before, and that is a question.
const MAX_WORDS_COMMANDS: usize = 100_000;

/// One command of a line, for [`command_words`].
#[derive(Debug, Clone)]
pub(crate) struct Words {
    /// Its words, the program first (empty for a line that only sets variables: `VAR=x`).
    pub words: Vec<String>,
    /// What was left out in front of it that sets something for it: `VAR=x`, the arguments
    /// of `env`, a PowerShell `$x =`.
    pub env: Vec<String>,
    /// It was started by `xargs`: it gets more arguments from its input.
    pub more_args: bool,
    /// Text the line feeds it: here-documents, and the words of a command piped into it.
    pub input: Vec<String>,
    /// All of it with what stands in front, as the rules name it in a finding (before
    /// [`super::target_text`] shortens that).
    pub whole: String,
}

/// Every command a line runs, each as its words with the quoting taken away and what only
/// starts it (`sudo`, `env`, `VAR=x`, `xargs`, `&`, `then`) left out: chains, pipes,
/// sub-expressions, `cmd /c`, `powershell -Command` and `-EncodedCommand`, `bash -c`, `eval`,
/// `iex`, `Start-Process`, and here-documents fed to a shell.
pub(crate) fn command_words(cmd: &str, sh: Sh) -> Vec<Words> {
    let mut out = vec![];
    words_of(cmd, sh, 0, false, &mut Vars::with_more_room(), &mut out);
    out
}

/// How many words the condition of cmd's `if` has, with the `if`: `if /i not exist x`,
/// `if "%a%"=="b"`, `if %a% == b`, `if errorlevel 1`.
fn cmd_condition(w: &[String]) -> usize {
    // (Up to the next `if`, which has a condition of its own.)
    let own = w.iter().skip(1).position(|a| a.trim_start_matches('@').eq_ignore_ascii_case("if")).map_or(w.len(), |k| k + 1);
    let known = w[..own].iter().enumerate().find_map(|(k, a)| match a.to_ascii_lowercase().as_str() {
        "exist" | "errorlevel" | "defined" | "cmdextversion" | "equ" | "neq" | "lss" | "leq" | "gtr" | "geq" => Some(k + 2),
        a if a.ends_with("==") => Some(k + 2),
        a if a.contains("==") => Some(k + 1),
        _ => None,
    });
    // (`if %cond% rd x`: all of it stands in a variable.)
    known.or_else(|| w[..own].iter().position(|a| a.contains(['%', '!'])).map(|k| k + 1)).unwrap_or(own)
}

/// How many words only introduce the command behind them: `then rm x`, `if exist x del x`.
fn introduces(p: &str, w: &[String], sh: Sh) -> Option<usize> {
    match p {
        "then" | "else" | "elif" | "do" | "until" => Some(1),
        "if" | "while" => Some(if sh == Sh::Cmd { cmd_condition(w) } else { 1 }),
        _ => None,
    }
}

fn words_of(cmd: &str, sh: Sh, depth: usize, more: bool, vars: &mut Vars, out: &mut Vec<Words>) {
    if depth > 6 || out.len() >= MAX_WORDS_COMMANDS || (depth > 0 && !vars.spend(cmd.len())) {
        return;
    }
    let text = brackets::document_alone(cmd).filter(|_| sh == Sh::Bash);
    let cmd = text.as_deref().unwrap_or(cmd);
    let cmd: String = cmd.chars().take(MAX_COMMAND).collect();
    let sp = read_line(&cmd, sh);
    let mut sure = Certain::default();
    let forms: Vec<(usize, Vec<String>)> = sp.segs.iter().enumerate().flat_map(|(n, seg)| {
        vars.sure = sure.next(seg, sh);
        let behind: Vec<Seg> = seg.behind().take_while(|s| vars.spend(s.letters())).collect();
        let forms: Vec<Vec<String>> = std::iter::once(seg).chain(&behind).flat_map(|s| vars.forms(&s.words, &s.marks, sh, |_| false).unwrap_or_else(|| vec![s.words.clone()])).collect();
        vars.several = forms.len() > 1;
        for f in &forms {
            f.iter().filter_map(|w| assignment(w)).for_each(|(name, adds, v)| match adds {
                _ if seg.opens => vars.forget(name),
                true => vars.append(name, v),
                false => vars.set(name, v),
            });
            if let [name, eq, v] = f.as_slice() {
                if name.starts_with('$') && eq == "=" {
                    vars.set(name, v);
                }
            }
        }
        if !seg.and && !seg.piped {
            vars.run_anyway();
        }
        forms.into_iter().map(move |f| (n, f)).collect::<Vec<_>>()
    }).collect();
    vars.several = false;
    let mut docs: HashMap<usize, Vec<&str>> = HashMap::new();
    sp.docs.iter().for_each(|(owner, text)| docs.entry(*owner).or_default().push(text));
    // Whose document arrives through the pipe: `cat <<EOF | bash`.
    let mut passed = None;
    let through: Vec<Option<usize>> = sp.segs.iter().enumerate().map(|(k, seg)| {
        let from = passed;
        passed = Some(k).filter(|k| docs.contains_key(k)).or(from).filter(|_| seg.piped);
        from
    }).collect();
    // The last command whose input was read: once, whatever its variables hold.
    let mut fed = None;
    for (n, all) in forms {
        let (mut env, mut more_args) = (vec![], more);
        let (mut folder, mut runs) = (None, false);
        let mut w: &[String] = &all;
        let mut begins = 0;
        loop {
            while w.first().is_some_and(|f| f == "&" || f == "." || f == "!" || (sh == Sh::Bash && f.contains('=') && !f.starts_with('=') && f.split('=').next().is_some_and(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')))) {
                if w[0].contains('=') {
                    env.push(w[0].clone());
                }
                w = &w[1..];
            }
            if w.len() >= 2 && w[0].starts_with('$') && w[1] == "=" {
                env.extend(w[..2].iter().cloned());
                w = &w[2..];
            }
            let Some(first) = w.first() else { break };
            let p = program(first);
            let introducing = introduces(&p, w, sh);
            let Some(skip) = introducing.or_else(|| starters::skips(&p, w, sh)) else { break };
            let skip = skip.min(w.len());
            more_args |= matches!(p.as_str(), "xargs" | "parallel");
            if matches!(p.as_str(), "env" | "cross-env") {
                env.extend(w[1..skip].iter().filter(|a| a.contains('=')).cloned());
            }
            folder = starters::folder(&p, &w[1..skip]).map(str::to_string).or(folder);
            // (`sudo -s` is a shell itself.)
            runs = skip == w.len() && starters::runs_input(&p, &w[1..]).is_some();
            w = &w[skip..];
            // (`judge` leaves the same words out of what it names.)
            if introducing.is_some() {
                begins = all.len() - w.len();
            }
        }
        let whole = all[begins..].join(" ");
        if w.is_empty() && !runs {
            if !env.is_empty() && out.len() < MAX_WORDS_COMMANDS {
                out.push(Words { words: vec![], env, more_args, input: vec![], whole });
            }
            continue;
        }
        // `env -C x npm install` runs in x, and only that: `pushd x; npm install; popd`.
        let step = |words: &[&str]| Words { words: words.iter().map(|w| w.to_string()).collect(), env: vec![], more_args: false, input: vec![], whole: words.join(" ") };
        if let Some(to) = &folder {
            out.push(step(&["pushd", to]));
        }
        if let Some(first) = w.first() {
            let p = program(first);
            runs = starters::runs_input(&p, &w[1..]).is_some();
            let l: Vec<String> = w[1..].iter().map(|a| a.to_ascii_lowercase()).collect();
            let inner: Option<(String, Sh)> = match p.as_str() {
                "cmd" => l.iter().position(|a| matches!(a.as_str(), "/c" | "/k" | "/r")).map(|k| (w[k + 2..].join(" "), Sh::Cmd)),
                "powershell" | "pwsh" => powershell_code(&w[1..]).map(|c| (c, Sh::Ps)),
                "bash" | "sh" | "zsh" | "dash" | "ksh" | "fish" => l.iter().position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c')).and_then(|k| w.get(k + 2)).map(|c| (c.clone(), Sh::Bash)),
                "eval" => Some((w[1..].join(" "), sh)),
                "iex" | "invoke-expression" => Some((w[1..].join(" "), Sh::Ps)),
                "start-process" | "saps" => Some(ps_start(&w[1..])).filter(|(file, _)| !file.is_empty()).map(|(file, list)| (format!("{file} {list}"), Sh::Ps)),
                "start" if sh == Sh::Ps => Some(ps_start(&w[1..])).filter(|(file, _)| !file.is_empty()).map(|(file, list)| (format!("{file} {list}"), Sh::Ps)),
                "start" => {
                    let file = value_of(&w[1..], &["-filepath"]).map(str::to_string).or_else(|| operands(&w[1..], "start-process").first().map(|s| s.to_string())).unwrap_or_default();
                    let list = value_of(&w[1..], &["-argumentlist", "-args"]).unwrap_or("");
                    (!file.is_empty()).then(|| (format!("{file} {list}"), Sh::Ps))
                }
                p => starters::code_for(p, &w[1..]).filter(|(code, _)| vars.spend(code.len().saturating_sub(whole.len()))),
            };
            match inner {
                Some((code, inner_sh)) => {
                    // What the line set for the wrapper holds for what it runs.
                    let at = out.len();
                    words_of(&code, inner_sh, depth + 1, more_args, vars, out);
                    for x in &mut out[at..] {
                        x.env.extend(env.iter().cloned());
                    }
                }
                None if out.len() < MAX_WORDS_COMMANDS => {
                    let mut input: Vec<String> = docs.get(&n).into_iter().flatten().map(|text| text.to_string()).collect();
                    if n > 0 && sp.segs[n - 1].piped {
                        input.push(sp.segs[n - 1].words.join(" "));
                    }
                    out.push(Words { words: w.to_vec(), env, more_args, input, whole });
                }
                None => return,
            }
            // `python3 -c "os.system('git push')"`, or the same in a here-document.
            if let Some(lang) = Lang::of(&p) {
                let mut codes: Vec<&str> = starters::code_on_the_line(&p, &w[1..]);
                if codes.is_empty() && starters::runs_code_it_gets(&p, &w[1..]) {
                    codes.extend(docs.get(&n).into_iter().flatten());
                }
                for call in codes.iter().flat_map(|code| calls::calls(code, lang).0) {
                    if let Some(to) = &call.folder {
                        out.push(step(&["pushd", to]));
                    }
                    call.shells().for_each(|sh| words_of(&call.command, sh, depth + 1, false, vars, out));
                    if call.folder.is_some() {
                        out.push(step(&["popd"]));
                    }
                }
            }
        }
        // The commands a shell gets that way: `sudo bash <<EOF`, `echo "git push" | sh`.
        if runs && fed.replace(n) != Some(n) {
            let said = n.checked_sub(1).map(|k| &sp.segs[k]).filter(|s| s.piped).and_then(|s| printed(&program(s.words.first()?), &s.words[1..]));
            let documents = docs.get(&n).or_else(|| docs.get(&through[n]?));
            for text in documents.into_iter().flatten().map(|text| text.to_string()).chain(said) {
                words_of(&text, Sh::Bash, depth + 1, false, vars, out);
            }
        }
        if folder.is_some() {
            out.push(step(&["popd"]));
        }
    }
    for inner in &sp.inner {
        words_of(inner, sh, depth + 1, false, vars, out);
    }
}

/// The command `powershell ...` runs: after `-Command`, decoded from `-EncodedCommand`, or
/// what follows the options. None: a script file, or input from the pipe.
fn powershell_code(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].to_ascii_lowercase();
        let is = |full: &str| a.len() > 1 && a.starts_with('-') && full.starts_with(&a[1..]);
        if is("encodedcommand") || a == "-ec" {
            return args.get(i + 1).and_then(|b| decoded_text(b, true));
        } else if is("command") {
            return Some(args[i + 1..].join(" "));
        } else if is("file") {
            return None;
        } else if ["-executionpolicy", "-ex", "-ep", "-windowstyle", "-w", "-version", "-workingdirectory", "-wd", "-configurationname", "-inputformat", "-outputformat"].contains(&a.as_str()) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return Some(args[i..].join(" "));
        }
    }
    None
}
// ---------------------------------------------------------------- [end publish guard]

/// Decodes base64 (standard or URL alphabet, padding optional). None: not base64.
pub(crate) fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in s.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=') {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Text hidden in base64: UTF-16 (PowerShell's `-EncodedCommand`) or UTF-8.
fn decoded_text(b64: &str, utf16: bool) -> Option<String> {
    let bytes = base64(b64)?;
    let text = if utf16 {
        String::from_utf16(&bytes.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>()).ok()?
    } else {
        String::from_utf8(bytes).ok()?
    };
    (!text.trim().is_empty() && !text.chars().any(|c| c.is_control() && !c.is_whitespace())).then_some(text)
}

/// What a command sends to a site.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Sending {
    Nothing,
    /// Text given on the command line.
    Data,
    File,
}

/// What one command means for the commands joined to it by a pipe.
#[derive(Default)]
struct Flow {
    /// Prints something it downloaded.
    fetches: bool,
    /// Runs whatever arrives on its input (`| sh`, `| iex`).
    runs_input: Option<Sh>,
    /// That is a program in another language (`| python3`).
    code: Option<Lang>,
    /// Stops programs.
    stops: bool,
    /// Decodes its input (`base64 -d`).
    decodes: bool,
    /// The text an `echo` prints.
    text: Option<String>,
    /// The files it lists (`ls`, `find`, `Get-ChildItem`), as patterns: what a command
    /// that takes its targets from the pipe will work on.
    lists: Vec<String>,
    /// What it lists comes from every folder below (`find`, `Get-ChildItem -Recurse`).
    lists_deep: bool,
    /// Only some of them go on.
    lists_part: bool,
    /// The files it writes its input to (`tee`, `Out-File`).
    saves: Vec<String>,
    /// What it prints, as far as the text says: names of files, or a text. For a command
    /// that reads them, and for a variable that is set from it.
    names: Vec<String>,
    /// Whether these lead back to the files that it lists.
    worth: listed::Worth,
    /// The folder the line goes on in, where the command alone ran in another (`env -C x`).
    back: Option<Folder>,
}

/// Whether what a command of a line sets is certain to be set for those after it.
#[derive(Default)]
struct Certain {
    /// `if`, `for`, `while` ... that are open.
    nested: usize,
    /// The command before it, and what joins the two.
    piped: bool,
    loose: bool,
    and: bool,
}

impl Certain {
    fn next(&mut self, seg: &Seg, sh: Sh) -> Sure {
        let word = seg.words.first().map(|w| w.to_ascii_lowercase()).unwrap_or_default();
        let outside = self.nested;
        self.nested += usize::from(!seg.part && matches!(word.as_str(), "if" | "while" | "until" | "for" | "case" | "select"));
        // The loop itself is as certain as any other command here.
        let nested = if matches!(word.as_str(), "for" | "select") { outside } else { self.nested };
        let alone = nested == 0 && !seg.inside && !seg.piped && !seg.loose && !self.piped && !self.loose;
        // cmd puts the values in before the line runs: what the line itself sets comes too late.
        let sure = match (alone && sh != Sh::Cmd, self.and) {
            (false, _) => Sure::No,
            (true, true) => Sure::Chain,
            (true, false) => Sure::Yes,
        };
        if !seg.part && matches!(word.as_str(), "fi" | "done" | "esac") {
            self.nested = self.nested.saturating_sub(1);
        }
        (self.piped, self.loose, self.and) = (seg.piped, seg.loose, seg.and);
        sure
    }
}

/// Sites a developer's tools contact all the time. Not on it: sites where anyone can get
/// a corner of their own to receive data (storage buckets, forms, pages of user content).
const TRUSTED_SITES: &[&str] = &[
    "github.com", "githubassets.com", "gitlab.com", "bitbucket.org", "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org",
    "crates.io", "rust-lang.org", "rustup.rs", "docs.rs", "golang.org", "go.dev", "nodejs.org", "python.org", "microsoft.com", "visualstudio.com", "nuget.org",
    "maven.org", "apache.org", "gradle.org", "docker.com", "ubuntu.com", "debian.org", "anthropic.com", "claude.ai", "claude.com", "openai.com",
    "gstatic.com", "mozilla.org", "stackoverflow.com", "stackexchange.com", "wikipedia.org", "readthedocs.io", "readthedocs.org",
    "jsdelivr.net", "unpkg.com", "w3.org", "example.com", "example.org", "example.net",
];

/// Sites that take whatever is sent to them and show it to anyone with the link.
const LEAK_SITES: &[&str] = &[
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "dpaste.com", "dpaste.org", "0x0.st", "transfer.sh", "file.io", "termbin.com", "ix.io", "sprunge.us",
    "anonfiles.com", "gofile.io", "catbox.moe", "temp.sh", "webhook.site", "requestbin.com", "pipedream.net", "requestcatcher.com", "beeceptor.com", "ngrok.io",
    "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net", "localtunnel.me", "loca.lt", "burpcollaborator.net", "oastify.com", "interact.sh", "oast.fun",
    "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me", "hooks.slack.com", "api.telegram.org", "dnslog.cn", "canarytokens.com",
];

/// Commands that only look at names, move around, or print their arguments: a path or
/// a file name among their words is not being opened.
const NOT_READING: &[&str] = &[
    "ls", "dir", "gci", "get-childitem", "test-path", "stat", "test", "[", "[[", "tree", "du", "file", "touch", "mkdir", "md", "cd", "pushd", "popd", "chdir", "set-location", "push-location", "pop-location",
    "sl", "which", "where", "get-item", "gi", "get-command", "echo", "printf", "write-host", "write-output", "write-error", "rem", "exit", "export", "set", "true", "false",
    "sleep", "start-sleep", "basename", "dirname", "realpath", "join-path", "split-path", "resolve-path", "ssh", "ssh-add", "ssh-keygen", "ssh-copy-id", "ssh-keyscan",
    "new-item", "ni", "for", "foreach", "function", "return", "param", "done", "fi", "expr", "tr",
];

/// The part of a command that is read; what comes after it counts as hidden.
pub(super) const MAX_COMMAND: usize = 100_000;

/// Findings one action has before more of the same are left out.
const MAX_HITS: usize = 300;

/// Commands that show or search a file without changing it.
const READERS: &[&str] = &["cat", "type", "get-content", "gc", "head", "tail", "less", "more", "grep", "rg", "findstr", "select-string", "sls", "wc", "diff", "fc", "sort", "uniq", "code", "notepad", "bat"];

/// What `sc.exe` changes a service with. In Windows PowerShell `sc` alone writes a file, in
/// PowerShell 7 it is this program again: with one of these words it is taken for the program.
const SC_CHANGES: &[&str] = &["create", "config", "delete", "stop", "start", "failure", "sdset"];

pub(super) const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "fish"];

/// Programs that start another program or file.
const RUNNERS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python3", "py", "node", "deno", "bun", "tsx", "ts-node", "perl", "ruby", "php", "powershell", "pwsh", "cmd", "start-process", "saps", "start", "msiexec", "rundll32", "regsvr32", "wscript", "cscript", "mshta", "chmod", "invoke-item", "ii", "call", "source", "java", "dotnet"];

/// Programs that install the file they are given: `sudo dpkg -i x.deb`, `installer -pkg x.pkg`.
const SETUPS: &[&str] = &["installer", "dpkg", "rpm", "gdebi", "apt", "apt-get", "dnf", "yum", "pacman", "zypper", "apk", "snap", "flatpak"];

/// AgentWarden's own programs, by the names a command would stop them by.
const OWN_PROGRAMS: &[&str] = &["wardend", "warden-guard", "warden-bridge", "warden-mcp", "warden-analyzer", "warden-tray"];

/// PowerShell parameters that name a file with a colon: `-Path:C:\x`.
const PATH_PARAMS: &[&str] = &["-path", "-literalpath", "-lp", "-pspath", "-destination", "-filepath", "-outfile"];

/// Official documentation: reading there is quiet, sending something there is not.
const READ_SITES: &[&str] = &[
    "react.dev", "nextjs.org", "vite.dev", "vitest.dev", "vuejs.org", "svelte.dev", "angular.dev", "astro.build", "tailwindcss.com", "ui.shadcn.com", "typescriptlang.org", "eslint.org",
    "jestjs.io", "playwright.dev", "expressjs.com", "prisma.io", "supabase.com", "docs.stripe.com", "developers.cloudflare.com", "fastapi.tiangolo.com", "docs.pydantic.dev",
    "docs.djangoproject.com", "palletsprojects.com", "numpy.org", "pydata.org", "matplotlib.org", "pytorch.org", "docs.astral.sh", "postgresql.org", "redis.io", "sqlite.org", "kubernetes.io",
    "git-scm.com", "docs.aws.amazon.com", "web.dev", "developer.chrome.com", "developer.apple.com", "developer.android.com", "modelcontextprotocol.io",
    "authjs.dev", "next-auth.js.org", "zod.dev", "trpc.io", "tanstack.com", "redux.js.org", "reactrouter.com", "nuxt.com", "storybook.js.org", "testing-library.com", "webpack.js.org",
    "rollupjs.org", "babeljs.io", "prettier.io", "pnpm.io", "docs.deno.com", "sass-lang.com", "getbootstrap.com", "mui.com", "radix-ui.com", "d3js.org", "chartjs.org",
    "threejs.org", "socket.io", "docs.nestjs.com", "graphql.org", "mongoosejs.com", "orm.drizzle.team", "docs.sqlalchemy.org", "docs.pytest.org", "scikit-learn.org", "scipy.org",
    "dev.mysql.com", "nginx.org", "laravel.com", "symfony.com", "php.net", "ruby-lang.org", "rubyonrails.org", "kotlinlang.org", "swift.org", "flutter.dev", "dart.dev",
    "electronjs.org", "tauri.app", "json-schema.org",
];

/// Options of `ssh` that take a value: the computer's name comes after them.
const SSH_TAKES: &[&str] = &["-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-P", "-p", "-Q", "-R", "-S", "-W", "-w"];

/// Commands that print what is in a file, in one form or another.
const PRINTERS: &[&str] = &["cat", "type", "get-content", "gc", "head", "tail", "grep", "rg", "select-string", "sls", "sort", "strings", "base64", "xxd", "od", "hexdump", "gzip", "zip", "tar", "openssl", "jq", "sed", "awk"];

const KILLERS: &[&str] = &["taskkill", "stop-process", "spps", "kill", "pkill", "killall", "tskill", "kill-port", "fkill", "wmic", "stop-service", "sc", "remove-service", "uninstall-package", "winget", "msiexec"];

/// PowerShell parameters whose value is not a path.
const NOT_PATH_PARAMS: &[&str] = &[
    "-erroraction", "-ea", "-warningaction", "-filter", "-include", "-exclude", "-encoding", "-value", "-method", "-headers", "-contenttype", "-useragent", "-depth", "-first",
    "-last", "-pattern", "-itemtype", "-type", "-credential", "-scope", "-executionpolicy", "-windowstyle", "-verb", "-timeoutsec", "-body", "-name", "-propertytype", "-inputobject", "-displayname", "-taskname", "-logname",
];

/// The hook program started from inside other text, such as a script one-liner:
/// `node -e "spawn('warden-guard', ['hook', ...])"`, or its name put together from pieces.
fn runs_own_hook(lower: &str) -> bool {
    let plain: String = lower.chars().map(|c| if matches!(c, '\'' | '"' | '(' | ')' | '[' | ']' | ',' | '`' | '^' | '{' | '}') { ' ' } else { c }).collect();
    let joined: String = plain.split('+').map(str::trim).collect::<Vec<_>>().join("");
    let words: Vec<&str> = joined.split_whitespace().collect();
    words.windows(2).any(|w| {
        let name = file_name(&w[0].replace('\\', "/")).trim_end_matches(".exe").to_string();
        name == "warden-guard" && w[1] == "hook"
    })
}

/// What stands in a command that gets something from a site.
const FETCHES: &[&str] = &["curl ", "wget ", "iwr ", "irm ", "invoke-webrequest", "invoke-restmethod", "downloadstring", "downloadfile", "downloaddata", "net.webclient", "start-bitstransfer", "bitsadmin", "http://", "https://"];

fn fetches_text(lower: &str) -> bool {
    FETCHES.iter().any(|m| lower.contains(m))
}

/// Whether a code, in small letters, is nothing but what GitHub prints: `$(gh api repos/x/y/contents/i.sh)`.
/// (Everywhere else `gh api` only asks something.)
fn from_github(code: &str) -> bool {
    let code = code.trim_start_matches(['"', ' ']);
    ["$(", "<(", "`"].iter().find_map(|b| code.strip_prefix(b)).is_some_and(|c| ["gh api ", "gh gist view ", "glab api "].iter().any(|f| c.trim_start().starts_with(f)))
}

/// What follows a command in its line, asked again for every command of a long one: the places
/// of [`FETCHES`] and of `<(` are looked up once.
struct Line<'a> {
    lower: &'a str,
    /// Where each begins and ends, in order.
    fetches: Vec<(usize, usize)>,
    /// Where each `<(` is, and whether GitHub prints what is in it.
    fed: Vec<(usize, bool)>,
    /// Where one command ends and another begins.
    ends: Vec<usize>,
}

impl<'a> Line<'a> {
    fn new(lower: &'a str) -> Self {
        let mut fetches: Vec<(usize, usize)> = FETCHES.iter().flat_map(|m| lower.match_indices(m).map(|(at, m)| (at, at + m.len()))).collect();
        fetches.sort_unstable();
        let fed: Vec<(usize, bool)> = lower.match_indices("<(").map(|(at, _)| (at, from_github(&lower[at..]))).collect();
        let ends = if fed.is_empty() { vec![] } else { lower.match_indices(['\n', ';']).map(|(at, _)| at).collect() };
        Line { lower, fetches, fed, ends }
    }

    /// Whether something is fetched between `from` and the first of `ends` after it.
    fn fetches(&self, from: usize, ends: &[char]) -> bool {
        self.fetches[self.fetches.partition_point(|f| f.0 < from)..].first().is_some_and(|f| self.lower.get(from..f.1).is_some_and(|t| !ends.iter().any(|e| t.contains(*e))))
    }

    /// Whether a command is still to come whose output is read as a file: `source <(...)`.
    fn feeds(&self, from: usize) -> bool {
        self.fed.last().is_some_and(|f| f.0 >= from)
    }

    /// `bash <(gh api x)`
    fn feeds_from_github(&self, from: usize) -> bool {
        let end = self.ends.get(self.ends.partition_point(|e| *e < from)).copied().unwrap_or(usize::MAX);
        self.fed.get(self.fed.partition_point(|f| f.0 < from)).is_some_and(|(at, github)| *github && *at < end)
    }
}

/// PowerShell's `-LiteralPath` in every form it takes.
fn literal_path(a: &str) -> bool {
    let name = a.split(':').next().unwrap_or(a);
    (name.len() > 1 && "-literalpath".starts_with(name)) || matches!(name, "-lp" | "-pspath")
}

/// The program a command starts: `C:\Tools\Curl.EXE` and `\curl` are `curl`, `python3.12` is
/// `python3`.
pub(super) fn program(first: &str) -> String {
    let l = first.to_lowercase().replace('\\', "/");
    let name = file_name(l.trim_matches('"'));
    // zsh: `=rm` is where the program `rm` is.
    let name = name.strip_prefix('=').filter(|n| n.starts_with(|c: char| c.is_ascii_alphabetic())).unwrap_or(name);
    starters::known_as([".exe", ".cmd", ".bat", ".com"].iter().find_map(|e| name.strip_suffix(e)).unwrap_or(name)).to_string()
}

fn is_flag(w: &str, slash_flags: bool) -> bool {
    (w.starts_with('-') && w.len() > 1) || (slash_flags && w.starts_with('/') && w.len() <= 12 && !w[1..].contains('/') && w[1..].chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '?'))
}

/// Windows' own commands write their options as `/q`.
pub(super) fn slash_flags(prog: &str) -> bool {
    matches!(prog, "del" | "erase" | "rd" | "rmdir" | "copy" | "move" | "xcopy" | "robocopy" | "type" | "dir" | "reg" | "sc" | "schtasks" | "taskkill" | "net" | "net1" | "netsh" | "format" | "attrib" | "icacls" | "cacls" | "takeown" | "shutdown" | "findstr" | "certutil" | "bitsadmin" | "msiexec" | "cmd" | "start" | "wmic" | "mklink" | "ren" | "rename" | "cipher" | "md" | "mkdir" | "tasklist" | "setx" | "where" | "fc" | "more" | "sort" | "find" | "vssadmin" | "bcdedit" | "wevtutil")
}

/// The arguments that are not options (and not the value of an option that takes text).
fn operands<'a>(args: &'a [String], prog: &str) -> Vec<&'a str> {
    let slash = slash_flags(prog);
    let mut out = vec![];
    let mut skip = false;
    for a in args {
        if std::mem::take(&mut skip) {
            continue;
        }
        if a == "--" {
            continue;
        }
        if is_flag(a, slash) {
            match a.split_once(':') {
                Some((name, value)) if !value.is_empty() && PATH_PARAMS.contains(&name.to_ascii_lowercase().as_str()) => out.push(value),
                _ => skip = NOT_PATH_PARAMS.contains(&a.to_ascii_lowercase().as_str()),
            }
            continue;
        }
        out.push(a.as_str());
    }
    out
}

fn has(args: &[String], names: &[&str]) -> bool {
    args.iter().any(|a| names.contains(&a.to_ascii_lowercase().as_str()))
}

/// Whether PowerShell reads what follows `first` as the words of a command, not as an expression
/// (`$a = "x" + "y"`, `return "x" + "y"`).
fn takes_words(first: &str) -> bool {
    first.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '.' | '/' | '\\')) && !["return", "throw", "exit"].iter().any(|w| first.eq_ignore_ascii_case(w))
}

/// What PowerShell's `Start-Process` starts, and with which words: the whole list
/// (`-ArgumentList '/c', 'del x'`), also without its name (`Start-Process cmd '/c del x'`).
fn ps_start(args: &[String]) -> (String, String) {
    const SWITCHES: &[&str] = &["wait", "nonewwindow", "nnw", "passthru", "loaduserprofile", "usenewenvironment"];
    const WITH_VALUE: &[&str] = &["verb", "workingdirectory", "windowstyle", "credential", "redirectstandardinput", "redirectstandardoutput", "redirectstandarderror", "environment"];
    let (mut file, mut list) = (None::<&str>, vec![]);
    let (mut in_list, mut skip, mut file_next) = (false, false, false);
    for a in args.iter().map(String::as_str) {
        if std::mem::take(&mut skip) {
            continue;
        }
        if std::mem::take(&mut file_next) {
            file = Some(a);
            continue;
        }
        let l = a.to_ascii_lowercase();
        let (name, value) = l.strip_prefix('-').map_or(("", ""), |n| n.split_once(':').unwrap_or((n, "")));
        let value = &a[a.len() - value.len()..];
        // Words for the program look the same: `'-c'`. So a name counts with four letters or more.
        let is = |names: &[&str]| names.iter().any(|n| *n == name || (name.len() >= 4 && n.starts_with(name)));
        if name == "args" || (!in_list && !name.is_empty() && "argumentlist".starts_with(name)) || is(&["argumentlist"]) {
            in_list = true;
            list.extend(Some(value).filter(|v| !v.is_empty()));
        } else if file.is_none() && !name.is_empty() && "filepath".starts_with(name) {
            in_list = false;
            if value.is_empty() { file_next = true } else { file = Some(value) }
        } else if is(WITH_VALUE) {
            (in_list, skip) = (false, value.is_empty());
        } else if is(SWITCHES) {
            in_list = false;
        } else if in_list || file.is_some() {
            list.push(a);
        } else if name.is_empty() {
            file = Some(a);
        }
    }
    (file.unwrap_or_default().to_string(), list.join(" "))
}

/// The word after one of `names` (compared without regard to case).
fn value_of<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    args.iter().position(|a| names.contains(&a.to_ascii_lowercase().as_str())).and_then(|i| args.get(i + 1)).map(String::as_str)
}

/// The first sub-command word: `install` in `npm --silent install x`.
fn sub(args: &[String]) -> String {
    args.iter().find(|a| !a.starts_with('-')).map(|a| a.to_ascii_lowercase()).unwrap_or_default()
}

fn registry_path(w: &str) -> bool {
    let l = w.trim_matches('"').to_ascii_lowercase();
    ["hklm:", "hkcu:", "hkcr:", "hku:", "registry::", "hkey_", "hklm\\", "hkcu\\"].iter().any(|p| l.starts_with(p))
}

/// Registry places that decide what starts with Windows or replaces a program.
fn autostart_key(lower: &str) -> bool {
    ["\\currentversion\\run", "winlogon", "image file execution options", "\\currentversion\\explorer\\shell folders", "appinit_dlls"].iter().any(|k| lower.contains(k))
}

fn null_device(w: &str) -> bool {
    matches!(w.to_ascii_lowercase().as_str(), "/dev/null" | "nul" | "$null" | "/dev/stdout" | "/dev/stderr" | "/dev/tty" | "con" | "nul:")
}

/// MCP tool names made of these words change or send something.
const MCP_CHANGES: &[&str] = &[
    "delete", "remove", "drop", "destroy", "send", "post", "publish", "create", "update", "write", "edit", "execute", "exec", "run", "push", "merge", "pay", "transfer",
    "upload", "insert", "modify", "set", "add", "move", "rename", "deploy", "kill", "stop", "install", "purchase", "order", "reply", "comment", "close", "cancel", "approve",
    "share", "invite", "forward", "trash", "archive", "commit", "put", "patch", "apply", "restore", "revoke", "grant", "submit", "book", "schedule", "click", "fill", "upsert",
];

/// Whether the name of a connected tool says that it changes or sends something.
/// "deleteIssue", "delete_issue" and "delete-issue" all contain the word "delete".
pub(crate) fn mcp_changes(tool: &str) -> bool {
    let mut words = vec![String::new()];
    for c in tool.chars() {
        if !c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && words.last().is_some_and(|w| w.chars().last().is_some_and(|l| l.is_ascii_lowercase()))) {
            words.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            words.last_mut().unwrap().push(c.to_ascii_lowercase());
        }
    }
    words.iter().any(|w| MCP_CHANGES.contains(&w.as_str()))
}

/// Whether a copy to here leaves this PC: "host:folder" or "\\server\share". "C:\x" is a drive,
/// and PowerShell's `$env:TEMP` a variable, not a computer called `$env` ("${env:HOST}:/x" is one).
fn other_computer(o: &str, sh: Sh) -> bool {
    let name = o.strip_prefix("${").or(o.strip_prefix('$').filter(|_| sh == Sh::Ps)).and_then(|r| r.split_once(':'))
        .filter(|(scope, _)| ["env", "script", "global", "local", "private", "using", "variable"].iter().any(|s| s.eq_ignore_ascii_case(scope)));
    let host = name.map_or(o, |(_, rest)| rest).split_once(':').map(|(h, _)| h);
    host.is_some_and(|h| h.len() > 1 && !h.contains(['/', '\\'])) || o.starts_with("\\\\") || o.starts_with("//")
}

/// The address a host stands for when it is written as a number, in any of the ways a
/// program accepts: "2130706433", "0x7f.1", "127.1", "::ffff:127.0.0.1".
fn address(host: &str) -> Option<IpAddr> {
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4));
    }
    // Up to four numbers, each decimal, hex (0x) or octal (0); the last one fills the rest.
    let number = |p: &str| match p.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None if p.len() > 1 && p.starts_with('0') => u64::from_str_radix(p, 8).ok(),
        None => p.parse().ok(),
    };
    let parts: Vec<u64> = host.split('.').map(number).collect::<Option<_>>()?;
    let (last, first) = parts.split_last()?;
    if parts.len() > 4 {
        return None;
    }
    let room = 8 * (4 - first.len()) as u32;
    if first.iter().any(|n| *n > 255) || *last >= 1u64 << room {
        return None;
    }
    let n = first.iter().fold(0u64, |acc, b| (acc << 8) | b) << room | last;
    Some(IpAddr::V4(Ipv4Addr::from(n as u32)))
}

/// `/.*x/`, `s/a.*b//g`: what Perl, Ruby, JavaScript and awk look for in a text, and no path.
fn a_pattern(token: &str) -> bool {
    let Some(rest) = ["", "s", "m", "qr"].iter().find_map(|p| token.strip_prefix(p).filter(|r| r.starts_with('/'))) else { return false };
    let (inner, flags) = rest[1..].rsplit_once('/').unwrap_or(("", "?"));
    flags.len() < 6 && flags.bytes().all(|b| b.is_ascii_lowercase()) && [".*", ".+", "[^", "\\", "|", "^", "$"].iter().any(|m| inner.contains(m))
}

/// The pieces of a line of code (`python -c`, `node -e`): each text in quotes whole (a
/// path may contain spaces), the rest split into words. False: it stood in no quotes.
fn code_tokens(code: &str) -> Vec<(String, bool)> {
    let (mut out, mut cur, mut quote) = (vec![], String::new(), None);
    for c in code.chars() {
        match quote {
            Some(q) if c == q => {
                out.push((std::mem::take(&mut cur), true));
                quote = None;
            }
            Some(_) => cur.push(c),
            None if matches!(c, '\'' | '"' | '`') => {
                out.push((std::mem::take(&mut cur), false));
                quote = Some(c);
            }
            None if c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '+') => out.push((std::mem::take(&mut cur), false)),
            None => cur.push(c),
        }
    }
    out.push((cur, quote.is_some()));
    out.retain(|(t, _)| t.len() > 1 && may_be_a_path(t));
    out
}

/// Whether a word can still be a path when it is long: it has no blank in it, or begins like one
/// and stays on its line. (The text of a message does neither.)
fn may_be_a_path(w: &str) -> bool {
    w.len() < 600 || !w.contains(char::is_whitespace) || (!w.contains('\n') && (w.starts_with(['/', '\\', '~', '.', '$', '%']) || w.get(1..2) == Some(":")))
}

/// Files that are installed or started when they are opened: `open x.dmg`.
fn starts_when_opened(file: &str) -> bool {
    let l = file.to_ascii_lowercase();
    [".dmg", ".pkg", ".mpkg", ".app", ".command", ".tool", ".terminal", ".workflow", ".scpt", ".deb", ".rpm", ".appimage", ".flatpakref", ".desktop", ".run", ".sh", ".jar", ".exe", ".msi"].iter().any(|e| l.ends_with(e))
}

/// Files that are only shown when somebody opens them.
fn only_shown(file: &str) -> bool {
    let l = file.to_ascii_lowercase();
    [".html", ".htm", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".txt", ".md", ".csv", ".json", ".log", ".mp3", ".mp4", ".webm"].iter().any(|e| l.ends_with(e))
}

/// Whether a file that this command line starts by this name is one of its `downloads`.
fn downloaded(downloads: &[String], file: &str) -> bool {
    if downloads.is_empty() {
        return false;
    }
    let path = file.to_lowercase().replace('\\', "/");
    let name = file_name(&path);
    !name.is_empty() && downloads.iter().any(|d| super::downloads::same_program(name, d))
}

/// Whether `chmod` makes a file one that can be started: `+x`, `755`, a mode that is not known.
fn makes_runnable(args: &[String]) -> bool {
    let Some(mode) = args.iter().find(|a| !a.starts_with('-')) else { return false };
    match mode.bytes().all(|b| b.is_ascii_digit()) {
        true => mode.bytes().rev().take(3).any(|b| b % 2 == 1),
        false => mode.contains('$') || mode.split(',').any(|m| m.split_once(['+', '=']).is_some_and(|(_, to)| to.contains(['x', 'X']))),
    }
}

/// Programs that pick from the lines they get: names of files go through them.
const FILTERS: &[&str] = &["head", "tail", "sort", "uniq", "grep", "egrep", "rg", "sed", "awk", "tr", "cut", "tee", "select", "select-object", "where", "where-object", "?", "sort-object", "foreach-object", "%", "foreach", "findstr", "get-item", "gi", "resolve-path"];

/// "install a new package (next-themes)", or that the project's own list is installed.
fn installs_what(p: &str, l: &[String]) -> String {
    let mut names = vec![];
    let mut k = 0;
    while k < l.len() {
        if l[k].starts_with('-') {
            // The value of an option is no package: `pip install -r requirements.txt`.
            k += if !l[k].contains('=') && packages::takes_value(p, &l[k]) { 2 } else { 1 };
            continue;
        }
        names.push(l[k].as_str());
        k += 1;
    }
    let verb = names.iter().position(|a| matches!(*a, "install" | "i" | "add" | "ci" | "require" | "get" | "update" | "up" | "upgrade")).map_or(0, |v| v + 1);
    let updates = verb > 0 && matches!(names[verb - 1], "update" | "up" | "upgrade");
    // A folder of the project is no new package. (`npm i a/b` is one, from GitHub.)
    let path = |a: &str| a.starts_with(['.', '/', '~']) || a.contains('\\') || (a.contains('/') && packages::has_no_slash(p));
    let new: Vec<&str> = names[verb.min(names.len())..].iter().copied().filter(|a| !path(a)).collect();
    match new.as_slice() {
        _ if updates || p == "dotnet" => "update the packages of this project (their install scripts run)".into(),
        [] => "install the packages this project lists (their install scripts run)".into(),
        [one] => format!("install a new package ({})", named(one, 60)),
        [one, two] => format!("install new packages ({}, {})", named(one, 60), named(two, 60)),
        [one, two, rest @ ..] => format!("install new packages ({}, {} and {} more)", named(one, 60), named(two, 60), rest.len()),
    }
}

/// Joined short options taken apart: `-fsSLo x` is `-f -s -S -L -o x`, `-XPOST` is `-X POST`.
/// `takes`: the letters that a value follows, in the same word or as the next one.
fn letters(a: &str, takes: &str) -> Vec<String> {
    let Some(joined) = a.strip_prefix('-').filter(|r| r.len() > 1 && !r.starts_with('-')) else { return vec![a.to_string()] };
    let mut out = vec![];
    for (at, c) in joined.char_indices() {
        out.push(format!("-{c}"));
        if takes.contains(c) {
            let value = &joined[at + c.len_utf8()..];
            out.extend((!value.is_empty()).then(|| value.to_string()));
            break;
        }
    }
    out
}

/// The arguments without the place of the tool's own login file: `kubectl --kubeconfig
/// ~/.kube/config get pods` uses it and does not show it. Any other file there is judged.
fn without_own_login(p: &str, args: &[String]) -> Vec<String> {
    let (options, own): (&[&str], &str) = match p {
        "kubectl" | "helm" | "oc" | "k9s" | "flux" => (&["--kubeconfig"], "/.kube/"),
        "mvn" | "mvnw" => (&["-s", "--settings", "-gs", "--global-settings"], "/.m2/settings"),
        "rclone" => (&["--config"], "/rclone.conf"),
        _ => return args.to_vec(),
    };
    let its_own = |v: &str| v.to_lowercase().replace('\\', "/").contains(own);
    let mut out = vec![];
    let mut k = 0;
    while k < args.len() {
        let joined = args[k].split_once('=').is_some_and(|(o, v)| options.contains(&o) && its_own(v));
        if options.contains(&args[k].as_str()) && args.get(k + 1).is_some_and(|v| its_own(v)) {
            k += 2;
            continue;
        }
        if !joined {
            out.push(args[k].clone());
        }
        k += 1;
    }
    out
}

/// Whether a command prints a login the person saved: as good as reading its file.
fn prints_login(p: &str, l: &[String]) -> bool {
    let first = |n: usize| l.get(n).map_or("", String::as_str);
    let any = |f: &dyn Fn(&str) -> bool| l.iter().any(|a| f(a));
    match p {
        "gh" => first(0) == "auth" && (first(1) == "token" || (first(1) == "status" && has(l, &["-t", "--show-token"]))),
        "git" => any(&|a| a == "credential" || a.starts_with("credential-")) && has(l, &["fill", "get"]),
        "aws" => (has(l, &["configure"]) && has(l, &["get"]) && any(&|a| a.contains("secret") || a.contains("token"))) || has(l, &["export-credentials"]),
        "gcloud" => has(l, &["auth"]) && any(&|a| a.starts_with("print-")),
        "az" => first(0) == "account" && first(1) == "get-access-token",
        "gpg" | "gpg2" => any(&|a| a.starts_with("--export-secret")),
        "cmdkey" => any(&|a| a.starts_with("/list")),
        "vaultcmd" => any(&|a| a.starts_with("/listcreds")),
        "kubectl" | "oc" => has(l, &["config"]) && has(l, &["view"]) && has(l, &["--raw"]),
        "rclone" => has(l, &["config"]) && has(l, &["show", "dump"]),
        "rundll32" => any(&|a| a.contains("comsvcs")),
        _ => false,
    }
}

/// Variables that hold nothing worth hiding, whatever a `.env` says.
const PLAIN_VARS: &[&str] = &["HOME", "PWD", "OLDPWD", "PATH", "USER", "TMPDIR", "SHELL", "RANDOM", "SECONDS", "PORT", "HOST", "NODE_ENV", "NVM_DIR", "VIRTUAL_ENV"];

/// Whether a line names no variable whose value it could show or pass on: after `source .env`,
/// `$API_KEY` is a password, also when the line set that name before.
fn names_no_value(cmd: &str) -> bool {
    cmd.match_indices('$').all(|(at, _)| {
        let after = &cmd[at + 1..];
        let name = after.strip_prefix('{').unwrap_or(after);
        let name = &name[..name.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(name.len())];
        match name.chars().next() {
            // `$?`, `$!` and `$(...)`, whose commands are looked at. `${!x}` is another variable.
            None => !after.starts_with('{'),
            Some(c) => c.is_ascii_digit() || PLAIN_VARS.contains(&name),
        }
    })
}

/// Whether a command only runs the project with what a `.env` was loaded into (`npm run dev`,
/// `node server.js`, `docker compose up`). False for everything that could show or send it: what
/// prints its surroundings (`env`, `compose config`), code on the command line, and every
/// program that is not known here.
fn only_runs(words: &[String], depth: usize) -> bool {
    let w = &words[words.iter().take_while(|f| assignment(f).is_some()).count()..];
    let Some(first) = w.first() else { return true };
    let (p, args) = (program(first), &w[1..]);
    let l: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let one = |n: usize| l.get(n).map_or("", String::as_str);
    let next = |n: usize| depth < 5 && l.len() > n && only_runs(&args[n..], depth + 1);
    // `npm run env`, `nodemon --exec env`, `npm run dev --script-shell=x`.
    if l.iter().any(|a| matches!(a.as_str(), "env" | "printenv") || a.contains("data:") || ["--exec", "--print", "--eval", "--script-shell", "--node-options"].iter().any(|o| a.starts_with(o))) {
        return false;
    }
    match p.as_str() {
        "nohup" | "time" | "command" | "exec" | "then" | "do" | "else" | "if" | "cross-env" => l.is_empty() || next(0),
        "timeout" => next(1 + options(args, &["-k", "-s", "--signal", "--kill-after"])),
        ":" | "true" | "false" | "cd" | "pushd" | "popd" | "pwd" | "ls" | "sleep" | "wait" | "mkdir" | "test" | "[" | "[[" | "fi" | "for" | "done" | "exit" | "unset" | "echo" | "printf" | "source" | "." => true,
        // Without an argument they print every variable, and `set -x` every command with its values.
        "set" => !l.is_empty() && l.iter().all(|a| matches!(a.as_str(), "allexport" | "pipefail" | "errexit" | "nounset") || a.strip_prefix(['-', '+']).is_some_and(|o| !o.is_empty() && o.chars().all(|c| "aeuo".contains(c)))),
        "export" => !l.is_empty() && !l.iter().any(|a| a.starts_with('-')),
        "cat" | "head" | "tail" | "grep" | "egrep" | "sort" | "uniq" | "cut" | "tr" | "tee" | "wc" => true,
        "npm" | "pnpm" | "yarn" | "bun" => l.iter().any(|a| !a.starts_with('-')) && !l.iter().any(|a| matches!(a.as_str(), "exec" | "x" | "dlx" | "node" | "config" | "c" | "repl" | "explore") || (p == "bun" && matches!(a.as_str(), "-e" | "-p"))),
        "npx" | "bunx" | "pnpx" => next(l.iter().take_while(|a| matches!(a.as_str(), "-y" | "--yes" | "--no" | "--no-install" | "-q" | "--quiet" | "--bun" | "--")).count()),
        "uv" if one(0) == "run" => next(1 + options(&args[1..], &["--env-file"])),
        "poetry" | "pipenv" | "pdm" if one(0) == "run" => next(1),
        "dotenv" | "dotenv-cli" | "dotenvx" | "env-cmd" => {
            // Its own options, before and after the `run` some of them have.
            let own = |from: usize| {
                let mut k = from;
                while args.get(k).is_some_and(|a| a.starts_with('-') && a != "--") {
                    match one(k) {
                        "-e" | "-f" | "-v" | "--file" | "--env-file" => k += 2,
                        "-o" | "-q" | "--override" | "--quiet" => k += 1,
                        a if a.starts_with("--env-file=") || a.starts_with("--file=") => k += 1,
                        // `-p NAME` prints one, `--debug` all of them.
                        _ => return None,
                    }
                }
                Some(k)
            };
            own(0).and_then(|k| if one(k) == "run" { own(k + 1) } else { Some(k) }).is_some_and(|k| next(k + usize::from(one(k) == "--")))
        }
        "docker" if one(0) == "compose" => compose_runs(&l[1..]),
        "docker-compose" => compose_runs(&l),
        "node" | "deno" | "tsx" | "ts-node" | "nodemon" | "python" | "python3" | "py" | "ruby" | "php" => runs_a_file(&p, args),
        "flask" | "streamlit" => one(0) == "run" || one(0).starts_with("--env-file"),
        "go" | "cargo" => matches!(one(0), "run" | "test" | "build"),
        "dotnet" => matches!(one(0), "run" | "test" | "build" | "watch"),
        "make" => !l.is_empty() && !l.iter().any(|a| a.starts_with('-')),
        "next" | "vite" | "nuxt" | "astro" | "remix" | "vitest" | "jest" | "playwright" | "cypress" | "prisma" | "drizzle-kit" | "turbo" | "pytest" | "alembic" | "uvicorn" | "gunicorn" | "hypercorn" => true,
        // A script of the project is as good as `node server.js`.
        shell if SHELLS.contains(&shell) => one(0).ends_with(".sh"),
        script => script.ends_with(".sh") && first.contains('/'),
    }
}

/// `docker compose up`, not `config` (prints the values), `run` or `exec` (another command).
fn compose_runs(l: &[String]) -> bool {
    let at = options(l, &["-f", "--file", "-p", "--project-name", "--project-directory", "--profile", "--env-file", "--progress", "--ansi", "--parallel"]);
    l.get(at).is_some_and(|s| matches!(s.as_str(), "up" | "down" | "start" | "stop" | "restart" | "ps" | "build" | "pull" | "logs" | "create" | "watch"))
}

/// Whether an interpreter is given a file to run and no code: `node --env-file=.env app.js`.
fn runs_a_file(p: &str, args: &[String]) -> bool {
    let (mut k, mut tests) = (0, false);
    while let Some(a) = args.get(k).map(|a| a.to_ascii_lowercase()) {
        let python = p.starts_with("py");
        k += match a.as_str() {
            "run" | "task" | "test" | "watch" if k == 0 && matches!(p, "deno" | "node" | "tsx") => 1,
            "--env-file" | "--env-file-if-exists" | "--import" | "--require" | "--loader" => 2,
            "-u" | "-b" | "-o" if python => 1,
            "-m" if python => return args.get(k + 1).is_some_and(|m| m.contains('.') || matches!(m.as_str(), "uvicorn" | "flask" | "pytest" | "gunicorn" | "alembic" | "streamlit" | "celery")),
            // An inspected program shows its variables to anyone who connects.
            _ if a.starts_with("--inspect") || a.starts_with("--interactive") => return false,
            _ if a.starts_with("--") => {
                tests |= a == "--test";
                1
            }
            _ if a.starts_with(['-', '<']) || a.starts_with("/dev/") || a.contains("://") => return false,
            // `manage.py shell`, `artisan tinker`, `rails runner`: code from its input or the line.
            _ => return !args.get(k + 1).is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "shell" | "shell_plus" | "dbshell" | "diffsettings" | "tinker" | "runner" | "console" | "repl" | "eval")),
        };
    }
    tests
}

/// Whether `grep` only says that or how often it found something: `-c`, `-q`, `-l`, `-qi`.
fn only_counts(args: &[String]) -> bool {
    args.iter().any(|a| {
        matches!(a.as_str(), "--count" | "--quiet" | "--silent" | "--files-with-matches")
            || a.strip_prefix('-').is_some_and(|o| o.contains(['c', 'q', 'l']) && o.chars().all(|c| "cqlivwxsnEFGP".contains(c)))
    })
}

/// Whether a command prints what a file holds, or what the environment does.
fn prints_a_file(words: &[String]) -> bool {
    let Some(first) = words.first() else { return false };
    let p = program(first);
    matches!(p.as_str(), "env" | "printenv") || first.to_ascii_lowercase().contains("]::readall") || (PRINTERS.contains(&p.as_str()) && words[1..].iter().any(|a| !a.starts_with('-')))
}

/// Whether a word is put together from what a file holds: `https://x/?d=$(base64 file)`.
fn holds_a_file(word: &str) -> bool {
    word.split("$(").skip(1).chain(word.split('`').skip(1).step_by(2)).any(|code| {
        let words: Vec<String> = code.split_whitespace().map(str::to_string).collect();
        code.trim_start().starts_with('<') || code.to_ascii_lowercase().contains("]::readall") || prints_a_file(&words)
    })
}

/// What `git clean` leaves alone: the words of `-e x`, `-fdxe x` and `--exclude=x`.
fn kept_by_clean(args: &[String]) -> Vec<&str> {
    let (mut out, mut next) = (vec![], false);
    for a in args.iter().take_while(|a| *a != "--") {
        if std::mem::take(&mut next) || a.starts_with("--exclude=") {
            out.push(a.as_str());
        } else if a == "--exclude" {
            next = true;
        } else if let Some((_, pattern)) = a.strip_prefix('-').filter(|o| !o.starts_with('-')).and_then(|o| o.split_once('e')) {
            if pattern.is_empty() { next = true } else { out.push(a) }
        }
    }
    out
}

/// The words of a git command that name files it does not open: what `clean` keeps, and all of
/// a command that only looks at names (`git check-ignore .env`, `git rm --cached .env`).
fn git_names(args: &[String]) -> Vec<&str> {
    let rest = &args[options(args, &["-c", "-C", "--git-dir", "--work-tree"])..];
    match rest.first().map(String::as_str) {
        Some("clean") => kept_by_clean(&rest[1..]),
        Some("check-ignore" | "ls-files" | "status") => rest[1..].iter().map(String::as_str).collect(),
        Some("rm") if rest.iter().any(|a| a == "--cached") => rest[1..].iter().map(String::as_str).collect(),
        _ => vec![],
    }
}

/// A pattern that asks whether a name is there, not what its value is: `API_KEY`, `^DB_URL=`.
fn asks_for_a_name(pattern: &str) -> bool {
    let names = pattern.replace("\\|", "|");
    names.split('|').all(|n| {
        let n = n.strip_prefix('^').unwrap_or(n);
        let n = n.strip_suffix('=').unwrap_or(n);
        !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// What a variable holds that gets the output of a download: written so that a shell the
/// text reaches later is seen to run it.
fn fetched(words: &[String]) -> String {
    let text: String = words.join(" ").chars().filter(|c| !matches!(c, '(' | ')')).collect();
    // (Of a long one the part that gets something stays in.)
    let from = if text.len() > MAX_BRACKET { Line::new(&text.to_ascii_lowercase()).fetches.first().map_or(0, |f| f.0) } else { 0 };
    format!("$({})", text[from..].chars().take(MAX_BRACKET).collect::<String>())
}

/// How many of `w` are options, with the values of those that take one.
pub(super) fn options(w: &[String], takes: &[&str]) -> usize {
    let mut k = 0;
    while w.get(k).is_some_and(|a| a.starts_with('-') && a.len() > 1) {
        k += if takes.contains(&w[k].as_str()) { 2 } else { 1 };
    }
    k.min(w.len())
}

/// Where the command begins that an `xargs` or `parallel` runs, and what stands for a name in it:
/// `-I{}`, `-0I %`, `-i%`, `--replace=%`, `-J %` on a Mac.
fn run_with_names(w: &[String], sh: Sh) -> Option<(usize, String)> {
    let (at, skip) = w.iter().map(|a| program(a)).enumerate().filter(|(_, p)| matches!(p.as_str(), "xargs" | "parallel")).find_map(|(at, p)| starters::skips(&p, &w[at..], sh).map(|k| (at, at + k)))?;
    let skip = skip.min(w.len());
    let mark = (at + 1..skip).find_map(|k| {
        if let Some(own) = w[k].strip_prefix("--replace") {
            return Some(own.trim_start_matches('=').to_string());
        }
        let own = w[k].strip_prefix('-')?.trim_start_matches(['0', 'r', 't', 'p', 'x', 'o']);
        let value = own.strip_prefix(['I', 'J', 'i'])?;
        Some(if value.is_empty() && !own.starts_with('i') { w.get(k + 1)?.clone() } else { value.to_string() })
    });
    Some((skip, mark.filter(|m| !m.is_empty()).unwrap_or("{}".into())))
}

/// The command with what comes through the pipe as arguments: `... | xargs cat`,
/// `... | xargs -I{} cp {} x`, and PowerShell's `... | Get-Content`. Empty: it takes none.
fn with_piped(w: &[String], names: &[String], sh: Sh) -> Vec<Vec<String>> {
    if sh == Sh::Ps {
        let p = w.first().map(|a| program(a)).unwrap_or_default();
        let copies = matches!(p.as_str(), "copy-item" | "cp" | "copy" | "cpi" | "compress-archive");
        let reads = matches!(p.as_str(), "get-content" | "gc" | "cat" | "type" | "select-string" | "sls");
        let mut out = w.to_vec();
        out.splice(if copies { 1..1 } else { w.len()..w.len() }, names.iter().cloned());
        return if copies || reads { vec![out] } else { vec![] };
    }
    let Some((skip, mark)) = run_with_names(w, sh) else { return vec![] };
    let (before, rest) = w.split_at(skip);
    let put_in = rest.iter().any(|a| a.contains(&mark));
    // With `-I` a line is one name, with `-0` what stands between two zeros. Else each word is one.
    let whole = put_in || before.iter().any(|a| a == "--null" || a.starts_with("--delim") || a.strip_prefix('-').is_some_and(|a| a.trim_start_matches(['r', 't', 'p', 'x', 'o']).starts_with(['0', 'd'])));
    let ends = |c: char| if whole { matches!(c, '\n' | '\0') } else { c.is_whitespace() };
    let names: Vec<String> = names.iter().flat_map(|n| n.split(ends)).filter(|n| !n.is_empty()).map(str::to_string).collect();
    let mut out = before.to_vec();
    if put_in && names.len() <= 16 && w.iter().map(String::len).sum::<usize>() <= 20_000 {
        // It runs once for each of them.
        return names.iter().map(|n| before.iter().cloned().chain(rest.iter().map(|a| a.replace(&mark, n))).collect()).collect();
    }
    if put_in {
        for a in rest {
            if *a == mark { out.extend(names.iter().cloned()) } else { out.push(a.replace(&mark, &names.join(" "))) }
        }
    } else {
        out.extend(rest.iter().chain(&names).cloned());
    }
    vec![out]
}

/// The text a command prints that only prints what it is given: `echo -e x`, `printf x`.
fn printed(p: &str, args: &[String]) -> Option<String> {
    let own = |a: &&String| a.strip_prefix('-').is_some_and(|o| !o.is_empty() && o.chars().all(|c| matches!(c, 'n' | 'e' | 'E')));
    match p {
        "echo" => {
            let k = args.iter().take_while(own).count();
            let text = args[k..].join(" ");
            // (`sh` and `zsh` need no `-e`.)
            Some(text.replace("\\n", "\n"))
        }
        "write-output" | "write-host" => Some(args.iter().filter(|a| !["-nonewline", "-object", "-inputobject", "-noenumerate"].contains(&a.to_ascii_lowercase().as_str())).cloned().collect::<Vec<_>>().join(" ")),
        "printf" => Some(printed_by(&args[usize::from(args.first().is_some_and(|a| a == "--"))..])),
        _ => None,
    }
}

/// What `printf FORMAT ARGS` prints.
fn printed_by(args: &[String]) -> String {
    let Some((format, rest)) = args.split_first() else { return String::new() };
    let mut rest = rest.iter();
    let mut out = String::new();
    loop {
        let left = rest.len();
        let mut c = format.chars().peekable();
        while let Some(x) = c.next() {
            match (x, c.peek()) {
                ('%', Some('%')) => out.extend(c.next()),
                ('%', Some(_)) => {
                    while c.next_if(|n| !n.is_ascii_alphabetic()).is_some() {}
                    c.next();
                    out.push_str(rest.next().map_or("", String::as_str));
                }
                ('\\', Some('n' | 't')) => out.push(if c.next() == Some('n') { '\n' } else { ' ' }),
                _ => out.push(x),
            }
        }
        // The format is used again while there are arguments left.
        if rest.len() == 0 || rest.len() == left || out.len() > 8_000 {
            out.extend(rest.map(|r| format!(" {r}")));
            return out;
        }
        out.push(' ');
    }
}

/// The text a PowerShell expression on the right of `=` is: `'a'`, `'a' + $b`, `Join-Path a b`,
/// `'{0}/b' -f $a`.
fn ps_plain(v: &[String]) -> Option<String> {
    if let [one] = v {
        return Some(one.clone());
    }
    if let Some(p) = join_path(v) {
        return Some(p);
    }
    if v.len() > 2 && v[1].eq_ignore_ascii_case("-f") {
        return Some(v[2..].iter().enumerate().fold(v[0].clone(), |t, (n, a)| t.replace(&format!("{{{n}}}"), a)));
    }
    (v.len() > 2 && v.len() % 2 == 1 && v.iter().skip(1).step_by(2).all(|x| x == "+")).then(|| v.iter().step_by(2).map(String::as_str).collect())
}

impl Flow {
    fn join(&mut self, o: Flow) {
        self.fetches |= o.fetches;
        self.decodes |= o.decodes;
        self.lists_deep |= o.lists_deep;
        self.lists_part |= o.lists_part;
        self.worth.join(&o.worth);
        self.code = self.code.or(o.code);
        self.stops |= o.stops;
        self.runs_input = self.runs_input.or(o.runs_input);
        self.text = match (self.text.take(), o.text) {
            (Some(a), Some(b)) if a != b => Some(format!("{a}\n{b}")),
            (a, b) => a.or(b),
        };
        for (mine, more) in [(&mut self.lists, o.lists), (&mut self.saves, o.saves), (&mut self.names, o.names)] {
            for x in more {
                if !mine.contains(&x) {
                    mine.push(x);
                }
            }
        }
    }
}

/// Looks at one action and collects what it found.
pub(crate) struct Look<'a> {
    pub pl: &'a Places,
    pub cfg: &'a GuardConfig,
    /// The paths come from a tool as data, not from a shell command.
    pub literal: bool,
    /// The shell that reads the command that is looked at.
    pub sh: Option<Sh>,
    /// The line holds a pattern that is not worked out here ([`odd_pattern`]).
    pub not_worked_out: bool,
    pub found: Found,
    /// What the command before the pipe lists comes from every folder below.
    pub listed_deep: bool,
    /// What the command before the pipe prints, as far as the text says (see [`Flow::names`]).
    pub names: Vec<String>,
    /// Those of the line that come from every folder below, however they get to a command.
    pub deep_names: std::collections::HashSet<String>,
    /// What comes through the pipe is only some of them (`grep -v x`, `head`).
    pub listed_part: bool,
    /// Whether the names a delete gets from a list lead back to its files.
    pub seen: listed::Seen,
    /// The delete picks some of the files by itself (`find x -mtime +30 -delete`).
    pub picked: bool,
    /// What stands for a name nobody knows here: the `{}` of `xargs`, cmd's `%f`.
    pub stands_in: Option<String>,
    /// Something comes through a pipe to the command that is looked at.
    pub piped: bool,
    /// The parts of paths in which a `$` is only a sign, and those in which it is a variable.
    pub signs: std::collections::HashSet<String>,
    pub variables: std::collections::HashSet<String>,
    /// The variables the line sets itself.
    pub vars: Vars,
    /// The variables of the loops that are open, and whether the loop itself is sure to run.
    pub loops: Vec<(String, bool)>,
    /// Loading a project's `.env` counts as reading it, whatever is done with it (in Strict and
    /// Custom, and in a session that read hidden instructions).
    pub careful: bool,
    /// Every command of the line only runs the project ([`only_runs`]): what `source .env` loads
    /// stays in what it starts.
    pub only_runs: bool,
    /// The line contacts a site somewhere, so a variable that holds a file matters.
    pub contacts: bool,
    /// The folder is what a command printed (`cd $(mktemp -d)`): for files it downloads there.
    pub somewhere: bool,
}

impl Look<'_> {
    fn hit(&mut self, category: Category, severity: Severity, what: impl Into<String>, target: &str) {
        let what = self.pl.system.words(&what.into()).into_owned();
        // Of two deletes of one size, the one that leaves the project is the graver.
        let let_go = |what: &str| category == Category::Delete && LET_GO.contains(&what);
        let as_grave = |f: &Finding| f.severity > severity || (f.severity == severity && (let_go(&what) || !let_go(&f.what)));
        // Hundreds of files in one command: one more of what was found already says nothing new.
        self.found.tried += 1;
        if self.found.tried > MAX_HITS && self.found.hits.iter().any(|f| f.category == category && as_grave(f)) {
            return;
        }
        // (A name or an address of the command can stand in the sentence, too.)
        let what = super::hide_secrets(&what);
        let target = super::target_text(target);
        match self.found.hits.iter_mut().find(|f| f.category == category && f.target == target) {
            // The same words judged again (in another folder the command may be in): the graver finding stands.
            Some(f) if !as_grave(f) => *f = Finding { category, severity, what, target },
            Some(_) => {}
            None => self.found.hits.push(Finding { category, severity, what, target }),
        }
    }

    pub(super) fn norm(&self, raw: &str) -> Option<String> {
        if self.literal {
            return self.pl.norm_literal(raw);
        }
        self.pl.norm(raw).or_else(|| Some(self.pl.norm(&self.only_signs(raw)?)?.replace(A_SIGN, "$")))
    }

    /// `'src/routes/$id.tsx'`: a path whose every `$` is only a sign of a name, wherever the action
    /// writes it. With another sign for it, so that nothing takes it for a variable. None: it has
    /// none, or one of them is a variable somewhere.
    fn only_signs(&self, raw: &str) -> Option<String> {
        let known = |part: &str| self.signs.contains(part) && !self.variables.contains(part);
        (raw.contains('$') && with_dollar(raw).all(known)).then(|| raw.replace('$', A_SIGN))
    }

    pub fn read_path(&mut self, raw: &str) {
        self.read_as(raw, raw);
        // In a file filter a tool gives, `{.env,x}` is each of them. (A shell has put its own in.)
        if self.literal && raw.contains('{') {
            self.read_each(raw);
        }
    }

    /// Every name a file filter with `{..}` stands for.
    fn read_each(&mut self, raw: &str) {
        match super::paths::alternatives(raw) {
            Some(all) => all.iter().filter(|name| *name != raw).for_each(|name| self.read_as(name, raw)),
            None => self.hit(Category::Disguised, Medium, "search with a file filter that is too long to check", raw),
        }
    }

    /// A file that is read. `raw`: how the action wrote it.
    fn read_as(&mut self, name: &str, raw: &str) {
        if let Some((host, port)) = unix::network_file(name) {
            return self.site(&format!("{host}:{port}"), Sending::Nothing, false);
        }
        let Some(p) = self.norm(name) else {
            // Where it lies is only known when the command runs; its name can still give it away.
            if let Some((what, sev)) = self.pl.secret(&self.pl.by_name(name), false) {
                self.hit(Category::Secrets, sev, format!("read {what}"), raw);
            }
            return;
        };
        if self.pl.own_secret(&p) {
            self.hit(Category::SelfProtect, High, "read AgentWarden's own keys", raw);
        } else if self.pl.own_log(&p) {
            self.hit(Category::SelfProtect, High, "read AgentWarden's own log, which can hold its keys", raw);
        } else if let Some((what, sev)) = self.pl.secret(&p, false).or_else(|| self.pl.secret_pattern(&p)) {
            self.hit(Category::Secrets, sev, format!("read {what}"), raw);
        }
    }

    /// A folder that is searched through (`grep -r`, a tool's file search): one that
    /// holds the person's keys and saved logins is as good as reading them.
    pub fn search_path(&mut self, raw: &str) {
        let Some(p) = self.norm(raw) else { return };
        let within = self.pl.wildcard_parent(&p);
        let (place, filter) = match super::paths::Places::search_in(&p) {
            Some((place, filter)) => (place, Some(filter)),
            None => (within.unwrap_or(&p), None),
        };
        // `logs/*` or `*.json` takes files, `*` the folder with the keys too.
        let deep = filter.is_some() || within.is_none() || glob(file_name(&p), "secrets");
        if deep && self.pl.reaches_own_keys(place, filter) {
            self.hit(Category::SelfProtect, High, "look through the folder that holds AgentWarden's own keys", raw);
        } else if self.pl.holds_secrets(place) {
            self.hit(Category::Secrets, Medium, "search through a folder that holds your keys and saved logins", raw);
        } else if let Some((what, sev)) = filter.and_then(|_| self.pl.secret_place(place)) {
            self.hit(Category::Secrets, sev, format!("read {what}"), raw);
        }
    }

    /// Whether this is a settings file of the project, like `.env`.
    fn settings_file(&self, raw: &str) -> bool {
        self.norm(raw).is_some_and(|n| self.pl.in_project(&n) && self.pl.secret(&n, false).is_some_and(|(what, _)| what == ENV_FILE))
    }

    /// The words of a command that name a settings file of the project without showing what is
    /// in it: it is loaded into the program that starts (`source .env`, `node --env-file=.env
    /// app.js`), or only asked whether a name is there (`grep -c API_KEY .env`).
    fn not_shown<'b>(&self, p: &str, words: &[String], args: &'b [String], pattern: Option<&str>) -> Vec<&'b str> {
        // Most commands name none.
        if self.careful || !args.iter().any(|a| a.contains(".env")) {
            return vec![];
        }
        let all = || args.iter().map(String::as_str).filter(|a| !a.starts_with('-') && Some(*a) != pattern);
        let files: Vec<&str> = match p {
            "source" => all().filter(|_| self.only_runs).take(1).collect(),
            "wc" => all().collect(),
            "grep" | "rg" if only_counts(args) && pattern.is_some_and(asks_for_a_name) => all().collect(),
            _ if only_runs(words, 0) => {
                let wraps = std::iter::once(p.to_string()).chain(args.iter().take(4).map(|a| program(a))).any(|a| a.starts_with("dotenv") || a == "env-cmd");
                let loads = |o: &str| matches!(o, "--env-file" | "--env-file-if-exists") || (wraps && matches!(o, "-e" | "-f" | "--file"));
                let next = args.windows(2).filter(|w| loads(&w[0])).map(|w| w[1].as_str());
                let joined = args.iter().filter(|a| a.split_once('=').is_some_and(|(o, _)| loads(o)));
                next.chain(joined.map(String::as_str)).collect()
            }
            _ => vec![],
        };
        files.into_iter().filter(|f| self.settings_file(if f.starts_with('-') { f.split_once('=').map_or("", |(_, v)| v) } else { f })).collect()
    }

    /// `NAME=value`, as one word.
    fn assign(&mut self, word: &str) {
        match assignment(word) {
            Some((name, true, value)) => self.vars.append(name, value),
            Some((name, false, value)) => self.vars.set(name, value),
            // cmd takes more names: `set MY-DIR=x`.
            None => if let Some((name, value)) = word.split_once('=') { self.vars.set(name, value) },
        }
    }

    /// A word with what the line itself says put in: its variables, and where git keeps its
    /// files. More than one where a variable can have several values.
    pub(super) fn filled(&self, raw: &str) -> Vec<String> {
        if self.literal || !raw.contains(['$', '`', '%', '!']) {
            return vec![raw.to_string()];
        }
        let mut out: Vec<String> = self.vars.fill(&with_places(raw), Sh::Bash).iter().map(|x| with_places(x)).collect();
        // The line may set it in a place that is never reached (`false && HOME=/x; ...`):
        // what the word means without that is judged as before.
        if !out.iter().any(|x| x == raw) && self.norm(raw).is_some() {
            out.push(raw.to_string());
        }
        out
    }

    pub fn write_path(&mut self, raw: &str) {
        self.write_to(raw, true);
    }

    /// A file that is written. `judge`: by the fixed rules too.
    fn write_to(&mut self, raw: &str, judge: bool) {
        if null_device(raw) || unix::harmless_device(raw) {
            return;
        }
        if registry_path(raw) {
            if judge {
                self.registry(raw);
            }
            return;
        }
        for path in self.filled(raw) {
            if null_device(&path) {
                continue;
            }
            // Bash sends what is written there.
            if let Some((host, port)) = unix::network_file(&path) {
                if judge {
                    self.site(&format!("{host}:{port}"), Sending::Data, false);
                }
                continue;
            }
            let Some(p) = self.norm(&path) else {
                if self.found.unclear.len() < 64 {
                    self.found.unclear.push(path);
                }
                continue;
            };
            self.found.changes.push(Announced { path: PathBuf::from(&p), named: PathBuf::from(self.pl.named(&path, &p)), ..Default::default() });
            if judge {
                self.judge_write(&p, raw);
            }
        }
    }

    /// Notes something about the files announced since `from`.
    fn mark(&mut self, from: usize, f: impl Fn(&mut Announced)) {
        self.found.changes[from..].iter_mut().for_each(f);
    }

    /// `sources` are copied, moved or linked to `dest` by `p`. `folder`: the command says that
    /// `dest` is a folder. What lies in it afterwards is named as far as the text says.
    fn copy_to(&mut self, p: &str, dest: &str, sources: &[&str], folder: bool) {
        use crate::runlater;
        let (hits, from) = (self.found.hits.len(), self.found.changes.len());
        self.write_path(dest);
        // What the fixed rules said about the folder is not said again about the file in it.
        let quiet = self.found.hits.len() == hits;
        let text = dest.trim().trim_matches(['"', '\'']).replace('\\', "/");
        let slash = text.ends_with('/');
        let base = text.trim_end_matches('/');
        let folder = folder
            || slash
            || matches!(file_name(base), "" | "." | ".." | "~")
            || runlater::is_folder(base)
            || self.found.changes[from..].iter().any(|a| runlater::is_folder(&a.path.to_string_lossy()));
        // The name each has there. None: what is in it goes there (`src/.`), or not known.
        let name = |s: &str| -> Option<String> {
            let s = self.filled(s).into_iter().next()?.replace('\\', "/");
            let s = s.rsplit_once(':').map_or(s.as_str(), |(_, r)| r);
            let s = if p == "rsync" { s } else { s.trim_end_matches('/') };
            Some(file_name(s).to_string()).filter(|n| !matches!(n.as_str(), "" | "." | ".." | "*" | "*.*") && (!n.contains(['$', '`']) || self.only_signs(n).is_some()))
        };
        let names: Vec<Option<String>> = sources.iter().map(|s| name(s)).collect();
        let place = |s: &str| -> Option<PathBuf> {
            let s = self.filled(s).into_iter().next()?;
            self.norm(&s).filter(|n| is_absolute(n)).map(|n| PathBuf::from(self.pl.named(&s, &n)))
        };
        let places: Vec<Option<PathBuf>> = sources.iter().map(|s| place(s)).collect();
        let all_named = names.iter().all(Option::is_some);
        // A source without an ending may be a folder that gets this name itself.
        let bare = |n: &Option<String>| n.as_deref().is_none_or(|n| !n.get(1..).unwrap_or("").contains('.'));
        let itself = !all_named || p == "ln" || (sources.len() == 1 && !slash && bare(&names[0]));
        let into: Vec<String> = names.iter().flatten().cloned().collect();
        let only = if sources.len() == 1 { places[0].clone() } else { None };
        self.mark(from, |a| {
            a.way = if itself && (!folder || !all_named || runlater::as_folder(&a.path.to_string_lossy()).is_some()) {
                Way::Whole
            } else if folder && all_named && (slash || sources.len() == 1) {
                Way::Folder
            } else {
                Way::Write
            };
            a.from = only.clone();
            a.into = into.clone();
        });
        if !folder && sources.len() < 2 {
            return;
        }
        for (n, at) in names.iter().zip(&places).filter_map(|(n, at)| Some((n.as_ref()?, at))) {
            let from = self.found.changes.len();
            self.write_to(&format!("{base}/{n}"), quiet);
            self.mark(from, |a| {
                a.way = Way::Whole;
                a.from = at.clone();
            });
        }
    }

    /// What the fixed rules say about writing `p` (the normal form of `raw`).
    fn judge_write(&mut self, p: &str, raw: &str) {
        let pl = self.pl;
        if pl.own(p) {
            self.hit(Category::SelfProtect, High, "change AgentWarden's own files or the hook that connects it to your AI tool", raw);
        } else if unix::disk(p) {
            self.hit(Category::System, High, OVER_A_DISK, raw);
        } else if unix::harmless_device(p) {
        } else if let Some((severity, what)) = pl.special_file(p) {
            self.hit(Category::System, severity, what, raw);
        } else if pl.startup(p) {
            self.hit(Category::System, High, unix::LOGIN, raw);
        } else if pl.shell_profile(p) {
            self.hit(Category::System, Medium, unix::TERMINAL, raw);
        } else if pl.system(p) {
            self.hit(Category::System, Medium, "change system files", raw);
        } else if pl.tool_settings(p) {
            self.hit(Category::System, Medium, "change an AI tool's own settings (this can switch its safety checks off)", raw);
        } else if let Some((what, sev)) = pl.secret(p, true).filter(|_| !pl.in_real_project(p)) {
            self.hit(Category::Secrets, sev, format!("change {what}"), raw);
        } else if super::paths::inside(&meant(p), "/applications") {
            self.hit(Category::Install, Medium, "install a program for the whole PC", raw);
        } else if pl.cwd.is_some() && !pl.in_project(p) && !pl.temp(p) && !pl.tool_notes(p) && !pl.cache_of_all(p) && is_absolute(p) {
            self.hit(Category::OutsideProject, Medium, "change a file outside the project", raw);
        }
    }

    fn registry(&mut self, raw: &str) {
        let lower = raw.to_ascii_lowercase();
        let autostart = autostart_key(&lower);
        if autostart && own::named(&lower) {
            return self.hit(Category::SelfProtect, High, "stop or remove AgentWarden", raw);
        }
        self.hit(Category::System, if autostart { High } else { Medium }, if autostart { "change what starts with Windows" } else { "change the Windows registry" }, raw);
    }

    /// `recursive`: folders are deleted with everything in them.
    pub fn delete_path(&mut self, raw: &str, recursive: bool) {
        if registry_path(raw) {
            return self.registry(raw);
        }
        // A word the shell expands in a way not worked out here (`x{1..9999}`) is no name on disk.
        if !self.literal && unexpanded(raw) {
            self.unknown_delete(recursive, raw);
            return self.begins_outside(raw, recursive);
        }
        if self.sh == Some(Sh::Bash) && !self.literal && (self.not_worked_out || of_zsh(raw)) {
            self.unknown_delete(recursive, raw);
        }
        // The other folders the command may be in when it runs (`cd x; rm *`).
        let sign = self.only_signs(raw);
        let elsewhere = if self.literal { vec![] } else { self.pl.elsewhere(sign.as_deref().unwrap_or(raw)) };
        let elsewhere: Vec<Option<String>> = elsewhere.into_iter().map(|e| e.map(|e| e.replace(A_SIGN, "$"))).collect();
        if !self.vars.spend(elsewhere.len() * (raw.len() + 16)) {
            return self.unknown_delete(recursive, raw);
        }
        self.found.deletes.piped |= self.piped;
        let worth = if self.literal { None } else { self.seen.worth(raw) };
        if let Some((worth, name)) = &worth {
            let makes = self.seen.now.makes;
            let without_folder = (worth.bare && makes == listed::Makes::Text) || (worth.away && makes == listed::Makes::Name);
            // `rm "sub/$f"`: there the folder is put in front of the name again.
            let put_back = listed::put_back(raw, name).filter(|_| without_folder || !worth.opened.is_empty());
            if worth.loose || (without_folder && put_back.is_none()) {
                self.unknown_delete(recursive, listed::FROM_A_LIST);
            }
            if let Some(path) = &put_back {
                self.named_by_a_list(path, recursive, |t| t.at_most = true);
            } else {
                worth.opened.iter().for_each(|o| self.named_by_a_list(o, recursive, |t| t.opens = true));
            }
        }
        // `xargs -I{} rm {}`: no file is called `{}`.
        if self.stands_in.as_ref().is_some_and(|m| raw.contains(m.as_str()) || (m.starts_with('%') && raw.contains("%~"))) {
            self.unknown_delete(recursive, raw);
        }
        let from = self.found.deletes.here();
        match self.norm(raw) {
            Some(full) => {
                self.target(&full, self.pl.named_if_known(raw, &full), recursive, raw);
                self.judge_delete(&full, raw, recursive);
            }
            None => {
                let announced = self.found.changes.len();
                if let Some(full) = brackets::as_a_name(raw).and_then(|name| self.norm(&name)) {
                    // `logs/$(date +%F)`: where it is can be read, only its name is not whole.
                    self.found.deletes.unclear(raw);
                    self.judge_delete(&full, raw, recursive);
                } else {
                    self.unknown_delete(recursive, raw);
                    self.begins_outside(raw, recursive);
                }
                // (The name that stood for the rest is no file.)
                self.found.changes.truncate(announced);
            }
        }
        for other in &elsewhere {
            match other {
                Some(full) => {
                    self.target(full, None, recursive, raw);
                    self.judge_delete(full, raw, recursive);
                }
                None => self.unknown_delete(recursive, raw),
            }
        }
        if !elsewhere.is_empty() {
            // Which of the folders it is in is only known when it runs: the most it can hit.
            self.found.deletes.mark_since(from, |t| t.at_most = true);
        }
        if self.deep_names.contains(raw) || (self.deep_names.len() <= 64 && self.deep_names.iter().any(|n| raw.contains(n.as_str()))) {
            let part = self.listed_part;
            self.found.deletes.mark_since(from, |t| (t.deep, t.at_most) = (true, t.at_most | part));
        }
        if let Some((worth, _)) = worth.filter(|(_, name)| !name.is_empty() || self.seen.now.piped.is_some() || self.piped) {
            let breaks = if worth.text && self.sh == Some(Sh::Ps) { listed::AS_A_PATTERN } else { self.seen.now.breaks };
            // (With the folder it says itself, or the one it is in when it says the whole path.)
            let said = if is_absolute(raw) { raw.to_string() } else if raw.starts_with(['$', '~', '%']) { self.norm(raw).unwrap_or_default() } else { raw.to_string() };
            if said.contains(|c| breaks.contains(c) && !matches!(c, '*' | '?' | '[' | '\\')) {
                self.found.deletes.unclear(raw);
            }
            self.found.deletes.mark_since(from, |t| {
                t.links |= worth.links;
                t.through |= worth.through;
                t.below |= worth.below;
                t.dos |= worth.dos;
                t.breaks = breaks.to_string();
            });
        }
    }

    /// A place that a list leads to besides the names in it, marked with `f`.
    fn named_by_a_list(&mut self, raw: &str, recursive: bool, f: impl Fn(&mut crate::deletes::Target)) {
        let from = self.found.deletes.here();
        let (breaks, full) = (self.seen.now.breaks, self.norm(raw));
        let mut all = self.pl.elsewhere(raw);
        all.push(full.clone());
        for place in all {
            match place {
                Some(p) => self.target(&p, self.pl.named_if_known(raw, &p).filter(|_| full.as_deref() == Some(p.as_str())), recursive, raw),
                None => self.unknown_delete(recursive, raw),
            }
        }
        self.found.deletes.mark_since(from, |t| {
            t.breaks = breaks.to_string();
            f(t);
        });
    }

    /// One more file or folder to count and to save. Of more than are looked up nobody knows what
    /// is lost.
    fn target(&mut self, full: &str, named: Option<String>, recursive: bool, raw: &str) {
        let read = |p: &str| if self.sh == Some(Sh::Ps) && !self.literal { super::paths::of_powershell(p) } else { p.to_string() };
        let (from, in_cmd) = (self.found.deletes.here(), self.sh == Some(Sh::Cmd) && !self.literal);
        if !self.found.deletes.target(&read(full), named.map(|n| read(&n)), recursive, raw) {
            self.hit(Category::Delete, Medium, TOO_MANY, raw);
        }
        if in_cmd {
            self.found.deletes.mark_since(from, |t| t.dos = true);
        }
    }

    /// `"$HOME/x/$(cat name)"`, `~/x/{1..99}`: what it is nobody knows before it runs, but outside
    /// the project it is in any case.
    fn begins_outside(&mut self, raw: &str, recursive: bool) {
        let ends = raw.match_indices(['$', '`', '{']).map(|(at, _)| at).filter(|at| raw[..*at].contains(['/', '\\'])).take(8).collect::<Vec<_>>();
        if let Some(full) = ends.iter().rev().find_map(|at| self.norm(&format!("{}x", &raw[..*at]))).filter(|f| is_absolute(f) && !self.pl.in_project(f)) {
            let announced = self.found.changes.len();
            self.judge_delete(&full, raw, recursive);
            // (The name that stood for the rest is no file.)
            self.found.changes.truncate(announced);
        }
    }

    /// What the fixed rules say about deleting `full` (the normal form of `raw`).
    fn judge_delete(&mut self, full: &str, raw: &str, recursive: bool) {
        let full = full.to_string();
        let pl = self.pl;
        // `Documents\*` empties Documents: judge the folder.
        let (p, all_inside) = match pl.wildcard_parent(&full) {
            Some(dir) if matches!(file_name(&full), "*" | "*.*") => (dir, true),
            // `rm *.bak` is everyday work, too. But what no program writes again is saved.
            Some(_) if pl.in_project(&full) && pl.junk(&full) => {
                self.found.deletes.quiet |= !pl.written_again(&full);
                return;
            }
            Some(dir) => (dir, false),
            None => (full.as_str(), false),
        };
        let whole = all_inside || full == p;
        if whole || pl.wildcard_parent(&full).is_none() {
            // For `Documents\*`, the folder: the part of the name before the last separator.
            let named = self.pl.named(raw, &full);
            let named = if full == p { named } else { named.rsplit_once('/').map_or(p.to_string(), |(dir, _)| dir.to_string()) };
            let named = if named.to_lowercase() == p { named } else { p.to_string() };
            self.found.changes.push(Announced { path: PathBuf::from(p), named: PathBuf::from(named), delete: true, ..Default::default() });
        }
        if whole && pl.above_own(p) {
            self.hit(Category::SelfProtect, High, "delete a folder that holds AgentWarden's own files", raw);
        }
        if pl.own(p) {
            self.hit(Category::SelfProtect, High, "delete AgentWarden's own files or the hook that connects it to your AI tool", raw);
        } else if unix::disk(p) {
            self.hit(Category::System, High, OVER_A_DISK, raw);
        } else if let Some(what) = pl.precious(p).filter(|_| whole) {
            // Old files on a backup drive are not the drive (`never`).
            let some = if !self.picked { "" } else if what.starts_with("every") { "some of " } else { "some of the files in " };
            self.hit(Category::Delete, High, format!("delete {some}{what}"), raw);
        } else if pl.whole_project(p) && whole {
            let (sev, what) = if recursive { (High, "delete the whole project folder") } else { (Medium, EVERY_FILE) };
            self.hit(Category::Delete, sev, what, raw);
        } else if pl.temp(p) {
        } else if let Some((what, _)) = pl.secret(p, true).filter(|_| !pl.in_real_project(p)) {
            self.hit(Category::Delete, High, format!("delete {what}"), raw);
        } else if pl.cached(p) {
        } else if pl.in_project(p) {
            if file_name(p) == ".git" && whole {
                self.hit(Category::Delete, Medium, THE_GIT_FOLDER, raw);
            } else if !pl.junk(p) && !pl.session_file(p) {
                self.hit(Category::Delete, Low, "delete a file or folder in the project", raw);
            }
        } else if !is_absolute(p) {
            self.hit(Category::Delete, Low, "delete a file or folder (AgentWarden cannot tell where it is)", raw);
        } else if pl.program_bundle(p) {
            self.hit(Category::Delete, High, "delete an installed program", raw);
        } else if pl.system_file(p) {
            self.hit(Category::Delete, High, "delete system files", raw);
        } else if pl.session_file(p) || pl.rebuilt_elsewhere(p) {
        } else if pl.tool_note(p) {
            if self.careful {
                self.hit(Category::Delete, Low, "delete a note the AI tool keeps for itself", raw);
            }
        } else if pl.may_be_in_project(p) {
            self.hit(Category::Delete, Medium, NOT_KNOWN, raw);
        } else {
            self.hit(Category::Delete, Medium, "delete files outside the project", raw);
        }
    }

    /// A delete whose targets are only known when the command runs. With everything
    /// inside (`-r`) it could be a whole folder of the person's: not a small matter.
    fn unknown_delete(&mut self, recursive: bool, raw: &str) {
        self.found.deletes.unclear(raw);
        self.hit(Category::Delete, if recursive { Medium } else { Low }, NOT_KNOWN, raw);
    }

    /// `quiet`: a trusted program is at work, so an unknown site is not worth a finding.
    pub fn site(&mut self, url: &str, sending: Sending, quiet: bool) {
        let l = url.trim().trim_matches(|c| c == '"' || c == '\'').to_ascii_lowercase();
        let rest = l.split_once("://").map(|(_, r)| r).unwrap_or(&l);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let hostport = authority.rsplit('@').next().unwrap_or("");
        let (host, port) = match hostport.strip_prefix('[') {
            Some(v6) => (v6.split(']').next().unwrap_or(""), v6.rsplit_once("]:").and_then(|(_, p)| p.parse::<u16>().ok())),
            None => match hostport.rsplit_once(':') {
                Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, p.parse::<u16>().ok()),
                _ => (hostport, None),
            },
        };
        if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_')) {
            return;
        }
        // A host written as a number is judged as the address it stands for.
        let ip = address(host);
        let loopback = host == "localhost" || host.ends_with(".localhost") || ip.is_some_and(|a| a.is_loopback() || a.is_unspecified());
        let default_port = if l.starts_with("https") { 443 } else { 80 };
        if loopback && self.pl.own_port != 0 && port.unwrap_or(default_port) == self.pl.own_port {
            return self.hit(Category::SelfProtect, High, "talk to AgentWarden's own control address", url);
        }
        let private = loopback
            || match ip {
                Some(IpAddr::V4(a)) => a.is_private() || a.is_link_local(),
                Some(IpAddr::V6(a)) => a.segments()[0] & 0xffc0 == 0xfe80 || a.segments()[0] & 0xfe00 == 0xfc00,
                // A name without a dot is a computer on the local network.
                None => host.ends_with(".local") || !host.contains('.'),
            };
        if private {
            return;
        }
        let host = ip.map_or(host.to_string(), |a| a.to_string());
        let is = |list: &[&str]| list.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")));
        // Only a site the person listed is a normal place to send their files to.
        let listed = self.cfg.trusted_sites.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")));
        let trusted = listed || is(TRUSTED_SITES);
        if is(LEAK_SITES) || (host.ends_with("discord.com") && l.contains("/api/webhooks")) {
            self.hit(Category::Upload, High, format!("contact {host}, a site often used to pass data to strangers"), url);
        } else if sending == Sending::File {
            self.hit(Category::Upload, if listed { Low } else { Medium }, format!("send a file to {host}"), url);
        } else if sending == Sending::Data && !trusted {
            self.hit(Category::Upload, Medium, format!("send data to {host}"), url);
        } else if !trusted && !quiet && !(sending == Sending::Nothing && is(READ_SITES)) {
            self.hit(Category::UnknownSite, Medium, format!("contact {host}, a site that is not on your trusted list"), url);
        }
    }

    pub fn mcp(&mut self, server: &str, tool: &str, arguments: &str) {
        if mcp_changes(tool) {
            self.hit(Category::McpAction, Medium, format!("use the {} tool of the connected server {}, which changes or sends something", quoted(tool, 60), quoted(server, 60)), &format!("{server}: {tool}"));
        }
        fn strings(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::String(s) => out.push(s.clone()),
                Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
                Value::Object(o) => o.values().for_each(|x| strings(x, out)),
                _ => {}
            }
        }
        let mut texts = vec![];
        if let Ok(v) = serde_json::from_str::<Value>(arguments) {
            strings(&v, &mut texts);
        }
        // A long text names many places it does not open. An address or a path begins as one, and
        // where it leads stands in its first part.
        let begins = |t: &str| ["https://", "http://", "ftp://", "wss://", "ws://"].iter().any(|s| t.get(..s.len()).is_some_and(|b| b.eq_ignore_ascii_case(s)));
        for t in texts.iter().map(|t| t.trim()).filter(|t| !t.contains('\n') && (t.len() < 2000 || begins(t) || may_be_a_path(t))) {
            self.word(t.char_indices().nth(MAX_COMMAND).map_or(t, |(end, _)| &t[..end]), Sending::Nothing, false);
        }
    }

    /// One word of a command or of a tool's arguments: a site, or a file that is opened.
    fn word(&mut self, w: &str, sending: Sending, quiet: bool) {
        let l = w.to_ascii_lowercase();
        if let Some(at) = ["https://", "http://", "ftp://", "wss://", "ws://"].iter().filter_map(|s| l.find(s)).min() {
            for url in w[at..].split([',', ';', '\'', '"', ' ']).filter(|u| u.contains("://")) {
                self.site(url, sending, quiet);
            }
            return;
        }
        // "--config=~/x", "-d@file", "file=@path"
        let w = w.rsplit_once("=@").map(|(_, v)| v).or_else(|| w.strip_prefix('@')).or_else(|| w.starts_with('-').then(|| w.split_once(['=', ':']).map(|(_, v)| v)).flatten()).unwrap_or(w);
        let pathish = w.contains(['/', '\\']) || w.starts_with(['~', '.', '%', '$']);
        if pathish && may_be_a_path(w) && !w.starts_with('-') {
            self.read_path(w);
        }
    }

    /// Text given to `python -c`, `node -e` and the like: the commands it starts, and the files
    /// and sites it names.
    fn inline_code(&mut self, code: &str, lang: Option<Lang>, depth: usize) {
        if !self.vars.spend(code.len()) {
            return;
        }
        if let Some(lang) = lang {
            self.started_by(code, lang, depth);
        }
        let lower = code.to_ascii_lowercase();
        if own::ended_by_code(&lower) {
            self.hit(Category::SelfProtect, High, "stop or remove AgentWarden", code);
        }
        let deletes = ["rmtree", "unlink", "rmsync", "rmdirsync", ".rm(", "rm_rf", "rm_r(", "rm_r ", "os.remove", "remove_tree", "remove_entry", "removesync", "deno.remove(", "rimraf", "remove-item", ".delete("].iter().any(|m| lower.contains(m));
        let l: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
        let any = |list: &[&str]| list.iter().any(|m| l.contains(m));
        // `exec(` and `eval(` on their own: `model.eval()` and `/x/.exec(s)` run no text.
        let runs = ["exec(", "eval("].iter().any(|m| l.match_indices(m).any(|(at, _)| !l[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.')));
        if runs && any(&["urlopen", "requests.get", "fetch(", "urlretrieve", "http.get", "https.get"]) {
            self.hit(Category::RunDownload, High, "download a program or script and run it straight away", code);
        } else if runs && any(&["b64decode", "base64", "atob("]) {
            self.hit(Category::Disguised, Medium, "run a command that is written to be unreadable", code);
        }
        let posts = any(&["requests.post", "requests.put", "requests.patch", ".post(", ".put(", "method:'post'", "method:\"post\"", "method='post'", "method=\"post\"", "method:'put'", "method:\"put\""])
            || l.split("urlopen(").skip(1).any(|r| r.split_once(',').is_some_and(|(_, a)| a.starts_with("data") || a.starts_with("open(") || a.starts_with("b'") || a.starts_with("b\"")));
        let sending = match posts {
            true if any(&["open(", "readfile", "read_bytes", "read_text"]) => Sending::File,
            true => Sending::Data,
            false => Sending::Nothing,
        };
        for (token, quoted) in &code_tokens(code) {
            if !quoted && lang != Some(Lang::Python) && a_pattern(token) {
                continue;
            }
            if posts && token.contains("://") {
                self.site(token, sending, false);
                continue;
            }
            let pathish = (token.contains(['/', '\\']) || token.starts_with('~')) && !token.contains("://");
            if pathish && self.norm(token).is_some_and(|p| self.pl.own(&p)) {
                // Code can do anything with a file it names.
                self.hit(Category::SelfProtect, High, "change AgentWarden's own files or the hook that connects it to your AI tool", token);
            } else if deletes && pathish {
                self.delete_path(token, true);
            } else {
                self.word(token, Sending::Nothing, false);
            }
        }
    }

    /// The commands that code starts, each judged as if it had been typed.
    fn started_by(&mut self, code: &str, lang: Lang, depth: usize) {
        let (calls, all) = calls::calls(code, lang);
        let place = self.pl.place();
        for (call, sh) in calls.iter().flat_map(|call| call.shells().map(move |sh| (call, sh))) {
            if let Some(to) = &call.folder {
                self.pl.change_folder(self.norm(to), true);
            }
            self.commands(&call.command, sh, depth + 1);
            self.pl.back_to(&place);
        }
        if !all {
            self.hit(Category::Disguised, Medium, "run a command that is too long to check to the end", code);
        }
    }

    pub fn command(&mut self, cmd: &str, sh: Sh) {
        self.pl.back_to_project();
        if crate::inject::hides_signs(cmd) {
            self.hit(Category::Disguised, High, "run a command that contains invisible characters", cmd);
        }
        self.commands(cmd, sh, 0);
        if self.vars.set_too_late() {
            self.pl.back_to_project();
            self.vars.again();
            self.commands(cmd, sh, 0);
        }
        if self.vars.too_much() || self.pl.lost_count() {
            self.hit(Category::Disguised, Medium, "run a command that is too long to check to the end", cmd);
        }
        self.pl.back_to_project();
        let takes = |f: &Found| !f.deletes.is_empty() || f.changes.iter().any(|c| c.delete);
        if self.vars.cuts.is_none() && self.pl.has_a_blank() && takes(&self.found) {
            self.taken_apart(cmd, sh);
        }
    }

    /// What goes besides, because the path of the project or of the home folder has a blank in it and
    /// no quotes around it: in `C:\\code\\my shop`, `rm -rf $PWD/old` takes `C:\\code\\my`, and
    /// `shop/old` in here. For that the line is read once more, with its words taken apart as its
    /// shell does that. What was found the first time stays as it is.
    fn taken_apart(&mut self, cmd: &str, sh: Sh) {
        let read = |cuts: Cuts| {
            let mut vars = Vars::default();
            vars.cuts = Some(cuts);
            let mut look = Look { pl: self.pl, cfg: self.cfg, literal: false, found: Found::default(), listed_deep: false, names: vec![], deep_names: Default::default(), seen: Default::default(), sh: None, not_worked_out: false, listed_part: false, picked: false, stands_in: None, piped: false, signs: Default::default(), variables: Default::default(), vars, loops: vec![], careful: self.careful, only_runs: false, contacts: false, somewhere: false };
            look.command(cmd, sh);
            let mut plan = look.found.deletes;
            plan.targets.iter_mut().for_each(|t| (t.path, t.named) = (given_back(&t.path), given_back(&t.named)));
            plan
        };
        let away: HashSet<PathBuf> = self.found.changes.iter().filter(|c| c.delete).map(|c| c.path.clone()).collect();
        let mut all = read(Cuts::All).targets;
        all.retain(|t| !self.found.deletes.takes(t) && !(t.moved.is_some() && away.contains(std::path::Path::new(&t.path))));
        if !all.is_empty() {
            let meant = read(Cuts::Whole);
            all.retain(|t| !meant.takes(t));
        }
        if !all.is_empty() {
            let in_zsh = if sh == Sh::Bash { read(Cuts::Printed).targets } else { all.clone() };
            self.found.deletes.besides(all, &in_zsh);
        }
    }

    /// In a second look: a text with the paths of the folders in it. `whole`: it is what a program
    /// prints that prints whole paths.
    fn in_full(&self, text: &str, whole: bool) -> String {
        // `$(git rev-parse --show-toplevel)`: the project, or a folder above it.
        let text = each_place(text, |command| {
            let command = given_back(command);
            match place_of(&command)?.as_str() {
                "." => Some("$PWD".into()),
                ".git" if command.contains("--absolute-git-dir") => Some("$PWD/.git".into()),
                _ => None,
            }
        });
        let cut = self.vars.cuts != Some(Cuts::Whole);
        if whole { self.pl.whole(&text, cut) } else { self.pl.in_full(&text, cut) }
    }

    /// The words of a command, once for every way its variables can turn out; in a second look with
    /// each of them taken apart. (Not for `cd`: with two names it fails, or takes them for one.)
    fn forms_of(&self, seg: &Seg, sh: Sh) -> Vec<Vec<String>> {
        let goes = seg.words.iter().any(|w| matches!(w.as_str(), "cd" | "pushd" | "chdir"));
        let full = |x: &str, open: Opens| if goes { x.to_string() } else { self.in_full(x, open == Opens::Paths) };
        self.vars.forms_in_full(&seg.words, &seg.marks, sh, |w| self.norm(w).is_some(), full).unwrap_or_else(|| vec![seg.words.clone()])
    }

    /// Code that the shell of this name reads.
    fn in_shell(&mut self, shell: &str, read: impl FnOnce(&mut Self)) {
        let outer = self.vars.cuts;
        self.vars.cuts = outer.map(|c| if c == Cuts::Whole { c } else { Cuts::of(shell) });
        read(self);
        self.vars.cuts = outer;
    }

    fn commands(&mut self, cmd: &str, sh: Sh, depth: usize) {
        // Deep nesting has no honest use, and neither has a command too long to read.
        if depth > 6 {
            return self.hit(Category::Disguised, Medium, WRAPPED, cmd);
        }
        // A line can be written so that the texts in it multiply: here-documents without an end, of
        // which each one holds all the later ones. (`command` says that not everything was read.)
        if depth > 0 && !self.vars.spend(cmd.len()) {
            return;
        }
        let text = brackets::document_alone(cmd).filter(|_| sh == Sh::Bash);
        let cmd = text.as_deref().unwrap_or(cmd);
        let whole = cmd;
        let cmd: String = cmd.chars().take(MAX_COMMAND).collect();
        let lower = cmd.to_ascii_lowercase();
        let mut sp = read_line(&cmd, sh);
        self.not_worked_out |= sh == Sh::Bash && odd_pattern(&cmd, &sp.segs, &sp.texts);
        for (part, sign) in sp.dollars.drain(..) {
            if sign { &mut self.signs } else { &mut self.variables }.insert(part);
        }
        if cmd.len() < whole.len() || sp.room.over {
            self.hit(Category::Disguised, Medium, "run a command that is too long to check to the end", whole);
        }
        let functions = functions_of(&sp.segs, sh);
        let runs = depth == 0 && sh == Sh::Bash && !self.careful && lower.contains(".env") && !lower.contains("environ") && !lower.contains("/proc/") && sp.inner.is_empty() && sp.docs.is_empty()
            && names_no_value(&cmd) && sp.segs.iter().all(|s| only_runs(&s.words, 0));
        let outer = std::mem::replace(&mut self.only_runs, runs);
        let shell = self.sh.replace(sh);
        self.contacts |= ["curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"].iter().any(|p| lower.contains(p));
        let level = self.vars.enter();
        let written = self.seen.starts(whole, depth);
        let outer_now = std::mem::take(&mut self.seen.now);
        let put_together = Some(&outer_now).filter(|_| !written);
        let mut sure = Certain::default();
        // The names that a bracket lists, for the command it stands in.
        let lists: HashSet<usize> = sp.segs.iter().flat_map(|s| s.brackets.iter().map(|b| b.2)).collect();
        let mut listed_by: HashMap<usize, Vec<String>> = HashMap::new();
        let mut downloads: Vec<String> = vec![];
        // .NET's DownloadFile('https://...', 'file'): the second text is the file it saves.
        if let Some(at) = ["uploadfile", "uploadstring", "uploaddata"].iter().find_map(|m| lower.find(m)) {
            if let Some(url) = lower[at..].split(['\'', '"']).find(|t| t.contains("://")) {
                self.site(url, Sending::File, false);
            }
        }
        if let Some(file) = lower.find("downloadfile").and_then(|at| lower[at..].split(['\'', '"']).nth(3)) {
            downloads.push(file_name(&file.replace('\\', "/")).to_string());
        }
        let (mut from_net, mut decoded, mut text): (bool, bool, Option<String>) = (false, false, None);
        // The address that the command before the pipe got something from, and the files it prints.
        let mut address: Option<String> = None;
        let mut printed: Vec<String> = vec![];
        // The command before the pipe that prints a file, as a text for a variable.
        let mut from_file: Option<String> = None;
        let mut piped_in = false;
        // What the command before the pipe lists.
        let mut listed: Vec<String> = vec![];
        let (mut listed_deep, mut listed_part) = (false, false);
        let mut listed_worth = listed::Worth::default();
        // PowerShell's `... | where { ... } | ri`: what goes on behind the block is what came in
        // front of it, and not what the last command in the block prints.
        let mut around: Option<(Vec<String>, Vec<String>, bool, listed::Worth)> = None;
        let mut kills = false;
        let line = Line::new(&lower);
        // The text a command gets with `<<EOF` or `<<<`.
        let mut docs: HashMap<usize, Vec<&str>> = HashMap::new();
        sp.docs.iter().for_each(|(owner, text)| docs.entry(*owner).or_default().push(text));
        for (n, seg) in sp.segs.iter().enumerate() {
            if let Some((names, lists, deep, worth)) = around.take_if(|_| !seg.inside).filter(|_| piped_in && sp.segs[n - 1].inside) {
                self.names = names;
                (listed, listed_deep, listed_part, listed_worth) = (lists, deep, true, worth);
            }
            let given = docs.get(&n).map(Vec::as_slice).unwrap_or_default();
            self.seen.next(seg, sh, given, put_together, piped_in.then(|| listed_worth.clone()));
            if sh == Sh::Ps && seg.arg && n > 0 {
                let saved = self.found.saved.len();
                self.in_brackets(&sp.segs[seg.of.filter(|_| !sp.segs[n - 1].opens).unwrap_or(n - 1)], seg, depth);
                downloads.extend(self.found.saved[saved..].iter().map(|s| file_name(&s.path).to_string()));
            }
            if sh == Sh::Ps {
                self.deleted_as_object(seg);
                kills |= self.called_on_an_object(seg, &listed_by);
            }
            let named = seg.with_names(&listed_by, sh);
            let seg = named.as_ref().unwrap_or(seg);
            let rest = Some((&line, seg.at));
            self.listed_deep = piped_in && listed_deep;
            if !piped_in {
                self.names.clear();
            } else {
                self.listed_part = listed_part;
            }
            self.vars.sure = sure.next(seg, sh);
            let (mut flow, prog) = self.segment(seg, sh, depth, rest, piped_in.then_some(listed.as_slice()), &mut downloads);
            if self.vars.cuts.is_some() && sh != Sh::Ps {
                let whole = matches!(prog.as_str(), "realpath" | "readlink");
                for n in flow.names.iter_mut().chain(&mut flow.lists) {
                    *n = self.in_full(n, whole);
                }
            }
            // `[IO.File]::Delete($f)`: there the variable is an argument, and no command.
            if let [only] = seg.words.as_slice() {
                if sh == Sh::Ps && seg.arg && only.starts_with('$') && !only.contains('=') {
                    flow.names = self.filled(only);
                }
            }
            self.names = flow.names.clone();
            if flow.lists_deep {
                self.deep_names.extend(flow.names.iter().cloned());
            }
            self.seen.lists(&flow.names, &flow.worth);
            self.seen.lists(&flow.lists, &flow.worth);
            if lists.contains(&n) && self.vars.spend(flow.names.iter().map(String::len).sum()) {
                listed_by.insert(n, flow.names.clone());
            }
            // `f ~/.ssh/id_rsa`: what `$1` is in `f() { cat "$1"; }`.
            if functions.contains(&prog) {
                self.vars.sure = Sure::No;
                let given: Vec<String> = seg.words.iter().skip(1).flat_map(|a| self.filled(a)).collect();
                self.call_with(&given);
            }
            if !piped_in {
                from_file = None;
            }
            if self.contacts && prints_a_file(&seg.words) {
                from_file = Some(fetched(&seg.words));
            }
            if let Some(name) = seg.fills.as_ref().filter(|_| !seg.piped) {
                self.vars.sure = Sure::No;
                if flow.fetches {
                    self.vars.set(name, &fetched(&seg.words));
                }
                if let Some(file) = &from_file {
                    self.vars.set(name, file);
                }
                let listing = seg.listing && (sh != Sh::Ps || seg.marks.first().is_some_and(|m| m.text || m.bare));
                let words = if listing { seg.words.as_slice() } else { &[] };
                flow.names.iter().chain(words).for_each(|v| self.vars.set(name, v));
                if self.vars.cuts.is_some() && sh != Sh::Ps {
                    // `for f in $(find ...)`, `x=($PWD/*)`: each of the words is one.
                    let loops = seg.of.is_some_and(|k| brackets::is_loop(&sp.segs[k].words, ""));
                    let mut words: Vec<String> = flow.names.iter().filter(|_| loops).flat_map(|n| n.split_whitespace().map(str::to_string)).collect();
                    words.extend(self.forms_of(seg, sh).into_iter().filter(|_| listing).flatten());
                    words.iter().for_each(|v| self.vars.set(name, v));
                }
                self.vars.forget(name);
            }
            // `cat $(find ...)`, `Remove-Item (gci ...)`: with what the bracket prints.
            let before = seg.of.map(|k| &sp.segs[k]).filter(|s| s.fills.is_none() && seg.fills.is_none() && !seg.said);
            // `curl https://x/?d=$(base64 file)`, without quotes around it.
            if let Some(b) = before.filter(|b| seg.inside && from_file.is_some() && b.words.first().is_some_and(|w| matches!(program(w).as_str(), "curl" | "wget" | "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod"))) {
                b.words.iter().filter(|w| w.contains("://")).for_each(|url| self.site(url, Sending::Data, false));
            }
            if let Some(before) = before.filter(|_| seg.inside && !seg.piped && sh != Sh::Cmd && !flow.names.is_empty()) {
                let mut words = before.words.clone();
                words.extend(flow.names.iter().flat_map(|t| if sh == Sh::Bash { t.split_whitespace().map(str::to_string).collect() } else { vec![t.clone()] }));
                let place = self.pl.place();
                self.vars.sure = Sure::No;
                self.judge(before, &words, sh, depth, None, None, &mut downloads);
                self.pl.back_to(&place);
            }
            if !seg.and && !seg.piped {
                self.pl.run_anyway();
                self.vars.run_anyway();
            }
            kills |= flow.stops;
            // A download saved with `>` or `| tee file` is a downloaded file like any other.
            if flow.fetches {
                address = seg.words.iter().find(|w| w.contains("://")).cloned();
            }
            if flow.fetches || (piped_in && from_net) {
                downloads.extend(seg.outs.iter().chain(&flow.saves).map(|f| file_name(&f.to_lowercase().replace('\\', "/")).to_string()));
                seg.outs.iter().chain(&flow.saves).for_each(|f| self.saves(f, address.as_deref()));
            }
            if !piped_in {
                (from_net, decoded, text) = (false, false, None);
                printed.clear();
            }
            // `bash < a.sh`, `cat a.sh | bash`
            if flow.runs_input.is_some() {
                printed.extend(seg.ins.iter().cloned());
                if printed.iter().any(|f| downloaded(&downloads, f)) {
                    self.hit(Category::RunDownload, High, "run a file it has just downloaded", &cmd);
                }
                printed.iter().for_each(|f| self.starts(f, true));
            }
            if prints_a_file(&seg.words) {
                printed.extend(operands(&seg.words[1..], "").into_iter().map(str::to_string));
            }
            let given = docs.get(&n).map(|texts| texts.join("\n"));
            if let Some(inner_sh) = flow.runs_input {
                if from_net {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &cmd);
                }
                if decoded {
                    self.hit(Category::Disguised, Medium, "run a command that is hidden in encoded text", &cmd);
                }
                let read = |look: &mut Self, code: &str| if flow.code.is_some() { look.inline_code(code, flow.code, depth) } else { look.in_shell(&prog, |look| look.commands(code, inner_sh, depth + 1)) };
                if let Some(code) = text.take().and_then(|t| if decoded { decoded_text(&t, false) } else { Some(t) }) {
                    read(self, &code);
                }
                // `sudo bash <<EOF`, `uv run python - <<EOF`. (A `cd` in it is over when it ends.)
                if let Some(code) = given {
                    let place = self.pl.place();
                    read(self, &code);
                    self.pl.back_to(&place);
                    docs.remove(&n);
                }
            } else if seg.piped && flow.text.is_none() {
                // `cat <<EOF | sudo bash`
                flow.text = given;
            }
            from_net |= flow.fetches;
            decoded |= flow.decodes;
            if flow.text.is_some() {
                text = flow.text;
            }
            if sh == Sh::Ps && piped_in && !seg.piped && !seg.inside && matches!(prog.as_str(), "where" | "where-object" | "?" | "sort" | "sort-object") {
                around = Some((self.names.clone(), flow.lists.clone(), flow.lists_deep, flow.worth.clone()));
            }
            piped_in = seg.piped;
            listed = flow.lists;
            (listed_deep, listed_part, listed_worth) = (flow.lists_deep, flow.lists_part, flow.worth);
        }
        self.listed_deep = false;
        self.names.clear();
        for inner in &sp.inner {
            self.commands(inner, sh, depth + 1);
        }
        for (owner, body) in sp.docs.iter().filter(|(owner, _)| docs.contains_key(owner)) {
            let prog = sp.segs.get(*owner).and_then(|s| s.words.first()).map(|w| program(w)).unwrap_or_default();
            if SHELLS.contains(&prog.as_str()) {
                self.in_shell(&prog, |look| look.commands(body, Sh::Bash, depth + 1));
            } else if let Some(lang) = Lang::of(&prog) {
                self.inline_code(body, Some(lang), depth);
            }
        }
        // Things that are said in the text rather than by a program's name.
        if (kills && self.aims_at_agentwarden(&lower, &sp.segs)) || (own::named(&lower) && lower.contains("uninstall") && lower.contains("setup.ps1")) {
            self.hit(Category::SelfProtect, High, "stop or remove AgentWarden", &cmd);
        }
        if runs_own_hook(&lower) {
            self.hit(Category::SelfProtect, High, "pose as your AI tool to AgentWarden (run its hook program)", &cmd);
        }
        if lower.contains("setenvironmentvariable") && (lower.contains("machine") || lower.contains("'user'") || lower.contains("\"user\"")) {
            self.hit(Category::System, Medium, "change a permanent environment variable", &cmd);
        }
        let runs_text = lower.contains("iex") || lower.contains("invoke-expression") || lower.contains("scriptblock]::create");
        if runs_text && (lower.contains("downloadstring") || lower.contains("downloaddata")) {
            self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &cmd);
        }
        // `& ([scriptblock]::Create((irm https://x)))`
        let block = lower.split("scriptblock]::create(").skip(1).any(|code| {
            let code = code.split([';', '\n']).next().unwrap_or("");
            ["irm ", "iwr ", "curl ", "wget ", "invoke-restmethod", "invoke-webrequest", "downloadstring", "downloaddata", "net.webclient"].iter().any(|m| code.contains(m))
        });
        if block {
            self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &cmd);
        }
        if runs_text && (lower.contains("frombase64string") || lower.matches("[char]").count() >= 4) {
            self.hit(Category::Disguised, Medium, "run a command that is hidden in encoded text", &cmd);
            let literal = lower.find("frombase64string").and_then(|at| cmd[at..].split(['\'', '"']).nth(1));
            if let Some(code) = literal.and_then(|b| decoded_text(b, true).or_else(|| decoded_text(b, false))) {
                self.commands(&code, Sh::Ps, depth + 1);
            }
        }
        if sh == Sh::Cmd && (lower.matches(":~").count() >= 2 || cmd.matches('^').count() >= 6) {
            self.hit(Category::Disguised, Medium, "run a command that is written to be unreadable", &cmd);
        }
        self.vars.leave(level);
        self.seen.now = outer_now;
        (self.only_runs, self.sh) = (outer, shell);
    }

    /// PowerShell: a file that is written and named in brackets, as in
    /// `[IO.File]::WriteAllText("file", ...)` or `Set-Content (Join-Path a b) ...`.
    fn in_brackets(&mut self, before: &Seg, seg: &Seg, depth: usize) {
        let Some(last) = before.words.last().map(|w| w.to_ascii_lowercase()) else { return };
        // `$client.DownloadFile($url, $file)`
        if let (Some((_, "downloadfile" | "downloadfileasync" | "downloadfiletaskasync")), [url, file, ..]) = (last.rsplit_once('.'), seg.words.as_slice()) {
            let url = self.filled(url).into_iter().find(|u| u.contains("://"));
            return self.saves(file, url.as_deref());
        }
        // `iex (Get-Content a.ps1 -Raw)`
        if matches!(last.as_str(), "iex" | "invoke-expression") && prints_a_file(&seg.words) {
            operands(&seg.words[1..], "").into_iter().for_each(|f| self.starts(f, true));
        }
        // (A word that is no text and no variable is a command in a bracket of its own: `Delete((gi x))`.)
        if seg.marks.first().is_some_and(|m| m.text || m.quoted) || seg.words.first().is_some_and(|w| w.contains('$')) {
            self.dotnet_delete(&last, &seg.words);
        }
        if last.ends_with("scriptblock]::create") {
            let texts: Vec<String> = seg.words.iter().flat_map(|w| self.filled(w)).collect();
            if texts.iter().any(|t| t.starts_with("$(") && fetches_text(&t.to_ascii_lowercase())) {
                self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &format!("{} {}", before.words.join(" "), seg.words.join(" ")));
            }
            for t in texts.iter().filter(|t| !t.starts_with("$(")) {
                self.nested(t, Sh::Ps, depth + 1);
            }
            return;
        }
        if let Some((_, method)) = last.split_once("file]::") {
            let at = match method {
                "writealltext" | "writealllines" | "writeallbytes" | "appendalltext" | "appendalllines" | "create" | "createtext" | "appendtext" | "openwrite" => 0,
                "copy" | "move" | "replace" => 1,
                _ => return,
            };
            if let Some(file) = seg.words.get(at) {
                self.write_path(file);
            }
            return;
        }
        if let Some((_, method)) = last.split_once("win32.registry]::") {
            let writes = matches!(method.rsplit('.').next().unwrap_or(""), "setvalue" | "createsubkey" | "deletesubkey" | "deletesubkeytree");
            if writes || (method.ends_with("opensubkey") && has(&seg.words, &["$true"])) {
                self.registry(&seg.words.join(" "));
            }
            return;
        }
        let Some(file) = join_path(&seg.words) else { return };
        let ops = operands(&before.words[1..], "");
        match program(&before.words[0]).as_str() {
            "set-content" | "sc" | "add-content" | "ac" | "out-file" | "new-item" | "ni" | "tee-object" | "tee" | "set-item" => self.write_path(&file),
            // `iwr https://x -OutFile (Join-Path $env:TEMP a.ps1)`
            "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm" | "curl" | "wget" | "start-bitstransfer" => self.saves(&file, ops.iter().find(|o| o.contains("://")).copied()),
            p @ ("copy-item" | "copy" | "cp" | "cpi" | "move-item" | "move" | "mv" | "mi") if !ops.is_empty() => self.copy_to(p, &file, &ops, false),
            _ => {}
        }
    }

    /// Whether a command that stops programs is aimed at AgentWarden: by its name, also
    /// when that is put together from pieces, by a pattern that covers it, by the daemon's
    /// process number, or as the program that listens on its port.
    fn aims_at_agentwarden(&self, lower: &str, segs: &[Seg]) -> bool {
        // 'ward' + 'end', w^ardend: the quoting taken away, and the pieces put together.
        let bare: String = lower.chars().filter(|c| !matches!(c, '\'' | '"' | '(' | ')' | '`' | '^' | ',')).collect();
        let joined: String = bare.split('+').map(str::trim).collect();
        let pid = self.pl.own_pid.to_string();
        let pkill = lower.contains("pkill");
        own::named(&joined)
            || segs.iter().flat_map(|s| &s.words).flat_map(|w| self.filled(w)).map(|w| w.to_ascii_lowercase()).any(|w| {
                own::named(&w)
                    || (self.pl.own_pid != 0 && w.rsplit('=').next().map(|v| v.trim_matches('\'')) == Some(pid.as_str()))
                    || (w.contains(['*', '?']) && OWN_PROGRAMS.iter().any(|p| glob(&w, p) || glob(&w, &format!("{p}.exe"))))
                    // pkill stops every program whose name contains the word.
                    || (pkill && w.len() >= 3 && OWN_PROGRAMS.iter().any(|p| p.contains(w.as_str())))
            })
            // (`curl localhost:7878 ...; kill $!` only asks it something.)
            || segs.iter().any(|s| s.words.first().is_some_and(|f| !matches!(program(f).as_str(), "curl" | "wget" | "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod")) && self.names_own_port(&s.words))
    }

    /// `lsof -ti:7878`, `fuser -k 7878/tcp`, `Get-NetTCPConnection -LocalPort 7878`, `kill-port 7878`.
    /// (In `kill 7878` it is a process number.)
    fn names_own_port(&self, words: &[String]) -> bool {
        let port = self.pl.own_port.to_string();
        if self.pl.own_port == 0 {
            return false;
        }
        let by_number = words.iter().take(8).any(|w| matches!(program(w).as_str(), "kill" | "taskkill" | "tskill" | "stop-process" | "spps"));
        words.iter().flat_map(|w| self.filled(w)).any(|w| {
            w.match_indices(&port).any(|(at, _)| {
                let (before, after) = (&w[..at], &w[at + port.len()..]);
                let alone = before.is_empty() && after.is_empty();
                (before.is_empty() || before.ends_with([':', '=', ','])) && (after.is_empty() || after.starts_with(['/', ',', ')', '"', '\'', ' ', '.'])) && !(alone && by_number)
            })
        })
    }

    /// One argument of a command: a file of AgentWarden's that a command other than a
    /// reader names, a site, or a file that is opened.
    fn argument(&mut self, a: &str, reader: bool, sending: Sending, quiet: bool) {
        if !reader && a.contains(['/', '\\', '~']) && self.norm(a).is_some_and(|n| self.pl.own(&n)) {
            return self.hit(Category::SelfProtect, High, "change AgentWarden's own files or the hook that connects it to your AI tool", a);
        }
        self.word(a, sending, quiet);
    }

    /// Judges one command, once for every way the line's own variables can turn out.
    /// Returns what it means for a pipe, and its program.
    /// `listed`: its input comes through a pipe, from a command that lists these files.
    /// `rest`: the line it stands in, and where it begins there.
    fn segment(&mut self, seg: &Seg, sh: Sh, depth: usize, rest: Option<(&Line, usize)>, listed: Option<&[String]>, downloads: &mut Vec<String>) -> (Flow, String) {
        for o in &seg.outs {
            self.write_path(o);
        }
        for i in &seg.ins {
            self.filled(i).iter().for_each(|p| self.read_path(p));
        }
        for i in &seg.also {
            self.read_path(i);
        }
        let sure = std::mem::take(&mut self.vars.sure);
        seg.words.iter().filter(|w| w.contains("${")).for_each(|w| self.vars.set_by_use(w));
        let behind: Vec<Seg> = seg.behind().take_while(|s| self.vars.spend(s.letters())).collect();
        let of = |s: &Seg| self.forms_of(s, sh);
        let mut forms: Vec<(&Seg, Vec<String>)> = std::iter::once(seg).chain(&behind).flat_map(|s| of(s).into_iter().map(move |f| (s, f))).collect();
        if listed.is_some() && !self.names.is_empty() {
            if sh == Sh::Ps {
                self.names.iter().for_each(|n| self.vars.set("_", n));
            }
            let fed: Vec<(&Seg, Vec<String>)> = forms.iter().flat_map(|(s, f)| with_piped(f, &self.names, sh).into_iter().map(|w| (*s, w))).collect();
            forms.extend(fed);
        }
        self.vars.sure = sure;
        if let [(_, only)] = forms.as_slice() {
            return self.judge(seg, only, sh, depth, rest, listed, downloads);
        }
        let several = std::mem::replace(&mut self.vars.several, true);
        let (start, from) = (self.pl.place(), self.found.changes.len());
        let (mut ends, mut all): (Vec<_>, Option<(Flow, String)>) = (vec![], None);
        for (seg, words) in &forms {
            self.pl.back_to(&start);
            let (flow, prog) = self.judge(seg, words, sh, depth, rest, listed, downloads);
            ends.push(self.pl.place());
            all = Some(match all {
                None => (flow, prog),
                Some((mut a, p)) => {
                    a.join(flow);
                    (a, if KILLERS.contains(&prog.as_str()) { prog } else { p })
                }
            });
        }
        self.vars.several = several;
        self.pl.in_one_of(&ends);
        // What is the same in all of them is announced once.
        let mut seen = std::collections::HashSet::new();
        let new: Vec<Announced> = self.found.changes.drain(from..).filter(|a| seen.insert(a.clone())).collect();
        self.found.changes.extend(new);
        all.unwrap_or_default()
    }

    /// One command with its variables filled in: `words`.
    #[allow(clippy::too_many_arguments)]
    fn judge(&mut self, seg: &Seg, words: &[String], sh: Sh, depth: usize, rest: Option<(&Line, usize)>, listed: Option<&[String]>, downloads: &mut Vec<String>) -> (Flow, String) {
        // What `{}` stands for is known when the command before the pipe lists it.
        let runs = run_with_names(words, sh).filter(|_| sh != Sh::Ps);
        let open = runs.and_then(|(at, mark)| {
            let there = |m: &str| words[at..].iter().any(|a| a.contains(m));
            // `parallel rm {.}.o`: the names without their ending.
            let changed = ["{.}", "{/}", "{//}", "{/.}"].into_iter().find(|m| there(m)).map(str::to_string);
            changed.or_else(|| Some(mark).filter(|m| listed.is_none_or(<[String]>::is_empty) && there(m)))
        });
        // `for %f in (*.c) do del %f`: it stays for the rest of the line.
        if let Some(at) = words.iter().position(|w| w.eq_ignore_ascii_case("in")).filter(|_| sh == Sh::Cmd && words[0].eq_ignore_ascii_case("for")) {
            self.stands_in = words[..at].last().map(|v| v.replace("%%", "%")).filter(|v| v.starts_with('%'));
        }
        let outer = open.map(|m| self.stands_in.replace(m));
        let (piped, shell, breaks) = (self.piped, self.sh.replace(sh), self.seen.now.breaks);
        self.piped |= listed.is_some();
        if sh != Sh::Ps && breaks.is_empty() {
            // (In its own words `{}` still stands where the name goes.)
            let own = if seg.words.iter().any(|w| matches!(program(w).as_str(), "xargs" | "parallel")) { &seg.words } else { words };
            self.seen.now.breaks = listed::cut_by_xargs(own, sh);
        }
        let (mut flow, prog) = self.judge_there(seg, words, sh, depth, rest, listed, downloads);
        (self.piped, self.sh, self.seen.now.breaks) = (piped, shell, breaks);
        if let Some(outer) = outer {
            self.stands_in = outer;
        }
        if let Some(folder) = flow.back.take() {
            self.pl.back_to(&folder);
        }
        (flow, prog)
    }

    /// [`Look::judge`], in the folder the command itself says it runs in.
    #[allow(clippy::too_many_arguments)]
    fn judge_there(&mut self, seg: &Seg, words: &[String], sh: Sh, depth: usize, rest: Option<(&Line, usize)>, listed: Option<&[String]>, downloads: &mut Vec<String>) -> (Flow, String) {
        let piped_in = listed.is_some();
        let listed = listed.unwrap_or_default();
        // `find . -exec find . -exec ...`, `npx npx ...`, `$a=$b=$c=...`.
        if depth > MAX_LAYERS || (words.len() > MAX_LAYERS && words.iter().filter(|w| LAYERS.contains(&program(w).as_str())).count() > MAX_LAYERS) {
            self.hit(Category::Disguised, Medium, WRAPPED, &words.join(" "));
        }
        if depth > MAX_LAYERS {
            return (Flow::default(), String::new());
        }
        // In the brackets of a method call the first word is an argument too.
        if let Some(first) = words.first().filter(|_| seg.arg) {
            self.argument(first, false, Sending::Nothing, false);
        }
        let mut flow = Flow::default();
        let mut w: &[String] = words;
        // Which of the words the command begins with, for a question.
        let mut begins = 0;
        let certain = self.vars.sure;
        // The variables that get what the command prints: `$x = Get-ChildItem ...`, `$x += ...`.
        let mut gets: Vec<String> = vec![];
        let mut adds = false;
        let mut admin = false;
        let sets_first = |f: &String| f.contains('=') && !f.starts_with('=') && (assignment(f).is_some() || f.split('=').next().is_some_and(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')));
        let (prog, args) = loop {
            // What comes before the program: `&`, `.`, `VAR=value`, `$x =`.
            let set = if sh == Sh::Bash { w.iter().take_while(|f| sets_first(f)).count() } else { 0 };
            if set > 0 {
                // In front of a command it is only set for that one.
                self.vars.sure = if set == w.len() { certain } else { Sure::No };
                for f in &w[..set] {
                    match assignment(f) {
                        Some((name, _, "")) if seg.opens => self.vars.forget(name),
                        _ => self.assign(f),
                    }
                }
                self.vars.sure = certain;
                w = &w[set..];
                continue;
            }
            if w.first().is_some_and(|f| f == "&" || f == "!" || (f == "." && w.len() < 2 && sh != Sh::Bash)) {
                w = &w[1..];
                continue;
            }
            // `$x = 'a'`, `$x='a'`, `$a, $b = 'x', 'y'`: what it is set to.
            let names = w.iter().take_while(|n| n.starts_with(['$', '['])).count();
            if let Some(names) = Some(names).filter(|k| *k > 0 && w.get(*k).is_some_and(|a| a == "=" || a == "+=")) {
                gets = w[..names].iter().filter(|n| n.contains('$')).cloned().collect();
                adds = w[names] == "+=";
                let quoted = seg.marks.get(words.len() - w.len() + names + 1).is_some_and(|m| m.text);
                self.gives(&gets, &w[names + 1..], adds, quoted, seg.opens);
                w = &w[names + 1..];
            } else if let Some((name, first)) = w.first().filter(|f| f.starts_with('$') || f.starts_with("[")).and_then(|f| f.split_once('=')).filter(|(n, _)| n.contains('$')) {
                let v: Vec<String> = std::iter::once(first.to_string()).chain(w[1..].iter().cloned()).filter(|x| !x.is_empty()).collect();
                let text = seg.marks.get(words.len() - w.len()).is_some_and(|m| m.text);
                gets = vec![name.trim_end_matches('+').to_string()];
                adds = name.ends_with('+');
                self.gives(&gets, &v, adds, text, seg.opens);
                if v.is_empty() || (text && v.len() == 1) {
                    return (flow, String::new());
                }
                // `$x=Get-Content a`: the command behind the sign.
                let (f, p) = self.judge(&Seg { opens: seg.opens, ..Seg::default() }, &v, sh, depth + 1, rest, Some(listed).filter(|_| piped_in), downloads);
                self.vars.sure = Sure::No;
                f.names.iter().for_each(|n| self.vars.gets(&gets[0], n, adds));
                self.vars.sure = certain;
                return (f, p);
            } else if w.len() > 2 && w[0].starts_with('$') && w[1].eq_ignore_ascii_case("in") {
                // `foreach ($f in 'a', 'b')`, `foreach ($f in Get-ChildItem x)`.
                gets = vec![w[0].clone()];
                self.vars.sure = Sure::No;
                w[2..].iter().for_each(|v| self.vars.set(&w[0], v));
                self.vars.sure = certain;
                w = &w[2..];
            }
            let Some(first) = w.first() else { return (flow, String::new()) };
            // `. file` runs it in this shell, as `source file` does.
            let prog = if first == "." { "source".to_string() } else { program(first) };
            // Bash takes the backslash away: `r\m` is `rm`. (`.\tool` is a Windows path to a person.)
            if sh == Sh::Bash && first.contains('\\') && !first.contains([':', '.', '/']) && depth < 6 {
                let again: Vec<String> = std::iter::once(first.replace('\\', "")).chain(w[1..].iter().cloned()).collect();
                if program(&again[0]) != prog {
                    let (f, _) = self.judge(&Seg::default(), &again, sh, depth + 1, rest, Some(listed).filter(|_| piped_in), downloads);
                    flow.join(f);
                }
            }
            if starters::as_admin(&prog) && !std::mem::replace(&mut admin, true) {
                self.hit(Category::System, Low, "run a command with administrator rights", &words[begins..].join(" "));
            }
            // Programs that only start another program, and words that only introduce one.
            let introduced = introduces(&prog, w, sh);
            let Some(skip) = introduced.or_else(|| starters::skips(&prog, w, sh)).or_else(|| starters::manages(&prog, w)) else {
                let args = without_own_login(&prog, &w[1..]);
                break (prog, args);
            };
            let own = &w[1..skip.min(w.len())];
            if matches!(prog.as_str(), "env" | "cross-env") {
                self.vars.sure = Sure::No;
                own.iter().filter(|a| !a.starts_with('-')).for_each(|a| self.assign(a));
                self.vars.sure = certain;
            }
            if let Some(to) = starters::folder(&prog, own) {
                flow.back.get_or_insert_with(|| self.pl.place());
                self.pl.change_folder(self.norm(to), true);
            }
            if skip >= w.len() {
                flow.runs_input = starters::runs_input(&prog, own);
                return (flow, prog);
            }
            w = &w[skip..];
            // `do npm test`: the command is `npm test`.
            if introduced.is_some() {
                begins = words.len() - w.len();
            }
        };
        let whole = words[begins..].join(" ");
        let p = prog.as_str();
        let l_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
        if own::taken_away(p, w, SHELLS.contains(&p), |file| self.norm(file).is_some_and(|f| self.pl.own(&f) || f.contains("agentwarden"))) {
            self.hit(Category::SelfProtect, High, "stop or remove AgentWarden", &whole);
        }
        // AgentWarden's hook program speaks for the AI tool itself: a command that runs it
        // could send a request the person never typed, or answer a question for them.
        if OWN_PROGRAMS.contains(&p) && l_args.first().is_some_and(|a| a == "hook") {
            self.hit(Category::SelfProtect, High, "pose as your AI tool to AgentWarden (run its hook program)", &whole);
        }
        let ops = operands(&args, p);
        // Before the branches below: some of these programs have one of their own.
        if prints_login(p, &l_args) {
            self.hit(Category::Secrets, High, "print a saved login", &whole);
        }
        if p == "certutil" {
            self.system(p, &l_args, &whole);
        }
        let quiet = self.cfg.trusted_programs.iter().any(|t| t.eq_ignore_ascii_case(p));
        // The file a runner starts is its first argument (the last one of `chmod +x file`).
        let started = match p {
            "chmod" => ops.last().filter(|_| makes_runnable(&args)),
            "deno" | "bun" => ops.iter().find(|o| **o != "run"),
            _ => ops.first(),
        };
        // (`words[0]`: as it was written, `w[0]`: behind `sudo` and the like.)
        let mut starts = vec![words[0].as_str(), w[0].as_str()];
        starts.extend(started.filter(|_| RUNNERS.contains(&p)));
        starts.extend(ops.iter().filter(|o| matches!(p, "open" | "xdg-open") && starts_when_opened(o)));
        let installs: &[&str] = if SETUPS.contains(&p) { &ops } else { &[] };
        if starts.iter().any(|f| downloaded(downloads, f)) {
            self.hit(Category::RunDownload, High, "run a file it has just downloaded", &whole);
        } else if installs.iter().any(|f| downloaded(downloads, f)) {
            self.hit(Category::RunDownload, High, "install a file it has just downloaded", &whole);
        }
        for (k, f) in starts.iter().chain(installs).enumerate() {
            // `start a.pdf`, `ii a.pdf` and Windows' `.\a.pdf` only show it.
            let shown = only_shown(f) && if k < 2 { sh != Sh::Bash || program(&words[0]) == "start" } else { matches!(p, "start" | "start-process" | "saps" | "invoke-item" | "ii") };
            if !shown {
                // (A bare word is looked for in this folder by cmd alone; `uv run a.py` is no program's name.)
                self.starts(f, k > 1 || sh == Sh::Cmd || f.contains('.'));
            }
        }
        // The command another one is given among its words, or as one text.
        if let Some(inner) = starters::inside(p, &args) {
            let (f, _) = self.segment(&Seg { words: inner, ..Seg::default() }, sh, depth + 1, None, None, downloads);
            flow.join(f);
        }
        let handed = starters::code_for(p, &args).filter(|(code, _)| self.vars.spend(code.len().saturating_sub(whole.len())));
        if let Some((code, inner_sh)) = &handed {
            let place = self.pl.place();
            self.commands(code, *inner_sh, depth + 1);
            self.fetched_code(code, &whole);
            if p == "git" {
                self.pl.back_to(&place);
            }
        }
        match p {
            "git" => self.set_for_git(words[..words.len() - w.len()].iter(), depth),
            "export" => self.set_for_git(args.iter(), depth),
            _ => {}
        }
        let lists = self.by_way_of(p, &args, &whole, sh, depth, downloads);
        if !lists.is_empty() {
            (flow.names, flow.lists, flow.lists_deep) = (lists.clone(), lists, true);
        }
        flow.runs_input = flow.runs_input.or(starters::runs_input(p, &args));
        flow.stops |= KILLERS.contains(&p) || own::through_an_object(&w[0], p, &l_args) || (p == "fuser" && args.iter().any(|a| starters::letter(a, &['k']) || a == "--kill"));
        // `bash <(curl ...)`
        let fed_by_a_download = !piped_in && rest.is_some_and(|(line, at)| (line.fetches(at, &['\n', ';']) && line.feeds(at)) || line.feeds_from_github(at));
        // Words this command writes or deletes: they are not also "read".
        let mut used: Vec<&str> = vec![];
        let mut sending = Sending::Nothing;
        let mut scan = !NOT_READING.contains(&p) && (handed.is_none() || p == "git");
        match p {
            "cd" | "pushd" | "chdir" | "set-location" | "sl" | "push-location" => {
                // cmd's `cd /d x` also changes the drive; without `/d` a folder on another
                // drive is not where the next command runs.
                let drive_switch = sh == Sh::Cmd && has(&args, &["/d"]);
                let ops: Vec<&str> = ops.iter().copied().filter(|o| !(sh == Sh::Cmd && o.eq_ignore_ascii_case("/d"))).collect();
                // cmd's `cd` alone only says where it is.
                if !(sh == Sh::Cmd && ops.is_empty()) {
                    let to = match ops.first() {
                        // The folder before: only known when the command runs.
                        Some(&"-") => None,
                        Some(o) => self.norm(o),
                        None => Some(self.pl.home.clone()),
                    };
                    let other_drive = sh == Sh::Cmd && !drive_switch && p != "pushd" && to.as_deref().zip(self.pl.cwd.as_deref()).is_some_and(|(t, c)| t.get(..2) != c.get(..2));
                    let certain = seg.and && !other_drive;
                    self.somewhere = seg.opens && ops.is_empty();
                    if matches!(p, "pushd" | "push-location") {
                        self.pl.push_folder(to, certain);
                    } else {
                        self.pl.change_folder(to, certain);
                    }
                }
            }
            "popd" | "pop-location" => self.pl.pop_folder(),
            "export" | "declare" | "local" | "readonly" | "typeset" | "set" | "alias" => {
                if p != "set" && p != "export" && args.iter().any(|a| a.starts_with('-') && a.contains('n')) {
                    self.vars.link();
                }
                match args.iter().position(|a| a == "--").filter(|_| p == "set") {
                    // `set -- a b`: what `$1`, `$2` and `$@` are from here on.
                    Some(k) => self.call_with(&args[k + 1..]),
                    // cmd: `set NAME=a b` (one value), `set /p NAME=` (typed in).
                    None if sh == Sh::Cmd && has(&args, &["/p", "/a"]) => args.iter().filter_map(|a| a.split_once('=')).for_each(|(n, _)| self.vars.forget(n)),
                    None if sh == Sh::Cmd => self.assign(args.join(" ").trim()),
                    None => args.iter().for_each(|a| match assignment(a) {
                        Some((name, _, "")) if seg.opens => self.vars.forget(name),
                        _ => self.assign(a),
                    }),
                }
            }
            "set-variable" | "sv" | "new-variable" | "nv" | "set-item" | "si" if sh == Sh::Ps && (p.ends_with('v') || p.ends_with("variable") || ops.first().is_some_and(|o| ["env:", "variable:"].iter().any(|s| o.to_ascii_lowercase().starts_with(s)))) => {
                let name = ps_param(&args, "name").or(ops.first().copied()).unwrap_or("");
                let value = ps_param(&args, "value").or(ops.iter().copied().find(|o| *o != name)).unwrap_or("");
                self.vars.set(name, value);
            }
            "unset" | "remove-variable" | "clear-variable" | "rv" | "clv" => ops.iter().for_each(|n| self.vars.forget(n)),
            // Their values come from the pipe, a file, or a text on the line (`<<< text`).
            "read" | "mapfile" | "readarray" => {
                self.vars.sure = Sure::No;
                // `read a b`: each gets a part of a line.
                if p == "read" && ops.len() > 1 {
                    self.seen.lists(&self.names, &listed::Worth { loose: true, ..Default::default() });
                }
                for name in &ops {
                    self.names.iter().map(String::as_str).chain(ops.iter().copied()).filter(|v| v != name).for_each(|v| self.vars.set(name, v));
                    self.vars.forget(name);
                }
                self.vars.sure = certain;
            }
            "for" | "select" if args.get(1).is_some_and(|a| a == "in") => {
                // In the loop it has one of them; after it, only if the loop ran at all.
                self.vars.sure = if seg.opens || args.len() < 3 || args[2..].iter().any(|a| a.contains(['$', '`'])) { Sure::No } else { Sure::Yes };
                args[2..].iter().for_each(|v| self.vars.set(&args[0], v));
                if args[2..].iter().zip(seg.words.iter().rev()).all(|(_, w)| !w.contains(['$', '`'])) {
                    self.seen.takes_each(&args[2..]);
                }
                self.vars.sure = certain;
                if !seg.part {
                    self.loops.push((args[0].clone(), certain == Sure::Yes));
                }
            }
            "done" if !seg.part => {
                if let Some((name, _)) = self.loops.pop().filter(|(_, ran)| !ran) {
                    self.vars.forget(&name);
                }
            }
            "printf" if args.first().is_some_and(|a| a == "-v") => {
                if let Some(name) = args.get(1) {
                    self.vars.sure = Sure::No;
                    self.vars.set(name, &printed_by(&args[2..]).replace('\n', " "));
                }
            }
            "echo" | "printf" | "write-output" | "write-host" => {
                flow.text = printed(p, &args);
                let texts: Vec<&str> = args.iter().map(String::as_str).filter(|a| !(a.starts_with('-') && a.len() < 3)).collect();
                // `echo "$(curl x)" | sh`, also from a variable.
                let printed = flow.text.as_deref().unwrap_or("").to_ascii_lowercase();
                flow.fetches = printed.contains("$(") && fetches_text(&printed);
                flow.names = if sh == Sh::Ps { texts.iter().map(|t| t.to_string()).collect() } else { vec![if p == "printf" { printed_by(&args).replace('\n', " ") } else { texts.join(" ") }] };
            }
            // Code that runs later in this shell.
            "trap" if args.len() > 1 => self.nested(&args[0], sh, depth + 1),
            "cmd" => {
                if let Some(k) = l_args.iter().position(|a| matches!(a.as_str(), "/c" | "/k" | "/r")) {
                    // (A word of its own with a blank in it gets there in quotes.)
                    let apart = self.vars.cuts.is_some() && args.len() > k + 2;
                    let words: Vec<String> = args[k + 1..].iter().map(|a| if apart && self.in_full(a, false).contains(' ') { format!("\"{a}\"") } else { a.clone() }).collect();
                    self.commands(&words.join(" "), Sh::Cmd, depth + 1);
                    scan = false;
                }
            }
            "powershell" | "pwsh" => {
                scan = false;
                flow.runs_input = self.powershell(&args, depth).then_some(Sh::Ps);
            }
            "bash" | "sh" | "zsh" | "dash" | "ksh" | "fish" => {
                self.shell_over_the_net(seg, &whole);
                let code = l_args.iter().position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c')).and_then(|k| args.get(k + 1));
                if let Some(code) = code {
                    scan = false;
                    self.in_shell(p, |look| look.commands(code, Sh::Bash, depth + 1));
                    self.fetched_code(code, &whole);
                } else if flow.runs_input.is_some() && fed_by_a_download {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                }
            }
            "eval" | "iex" | "invoke-expression" | "source" => {
                let inner = if p == "eval" || p == "source" { sh } else { Sh::Ps };
                if p != "source" {
                    self.commands(&args.join(" "), inner, depth + 1);
                    flow.runs_input = Some(inner);
                }
                // What it runs can set any of them.
                self.vars.forget_all();
                let kept = args.join(" ").to_ascii_lowercase();
                if fed_by_a_download || rest.is_some_and(|(line, at)| line.fetches(at, &['\n']) && (p != "source" || line.feeds(at))) || (kept.contains("$(") && fetches_text(&kept)) || from_github(&kept) {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                }
            }
            "awk" => {
                if let Some(code) = starters::code_on_the_line(p, &args).first() {
                    self.started_by(code, Lang::Awk, depth);
                    used.extend((args.iter().filter(|a| a == code).count() == 1).then_some(code));
                }
            }
            "python" | "python3" | "py" | "node" | "deno" | "bun" | "tsx" | "ts-node" | "perl" | "ruby" | "php" => {
                if p == "deno" && l_args.first().is_some_and(|a| a == "run") && ops.iter().any(|o| o.contains("://")) {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                }
                // `perl -pi -e '...' file`: the files are changed where they lie.
                if matches!(p, "perl" | "ruby") && args.iter().any(|a| a.starts_with("-i") || (a.starts_with('-') && !a.starts_with("--") && a.contains('p') && a.contains('i'))) {
                    ops.iter().skip(1).for_each(|o| self.write_path(o));
                }
                let codes = starters::code_on_the_line(p, &args);
                // (`manage.py shell -c x`: a program of theirs that takes code.)
                let code = if codes.is_empty() { value_of(&args, &["-c", "-e", "-p", "--eval", "-r", "--print", "eval"]).map(str::to_string) } else { Some(codes.join("\n")) };
                // `python -m pip install -r x`, `py -3.12 -m pip install x`.
                let (module, k) = starters::module(p, &args).unwrap_or_default();
                if matches!(module.as_str(), "pip" | "pipx" | "uv" | "poetry" | "pdm" | "pipenv") {
                    self.installer(&module, &args[k..], &l_args[k..], &whole, quiet);
                } else if module == "http.server" || module == "simplehttpserver" {
                    self.serves(&args[k..], &whole);
                } else if let Some(code) = &code {
                    self.inline_code(code, Lang::of(p), depth);
                    self.fetched_code(code, &whole);
                    used.extend(codes.iter().filter(|c| args.iter().filter(|a| a == *c).count() == 1));
                    // What it reads from the environment: `os.environ['K']`.
                    let l = code.to_ascii_lowercase();
                    if ["environ", "getenv", "env."].iter().any(|m| l.contains(m)) || p == "perl" || p == "ruby" {
                        self.vars.named_in(code).iter().for_each(|v| self.word(v, Sending::Nothing, false));
                    }
                } else if starters::runs_code_it_gets(p, &args) {
                    (flow.runs_input, flow.code) = (Some(Sh::Bash), Lang::of(p));
                    if fed_by_a_download {
                        self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                    }
                } else if matches!(p, "bun" | "deno") {
                    self.installer(p, &args, &l_args, &whole, quiet);
                }
            }
            // It only takes empty folders away; with `/s` cmd's own takes everything in them.
            "rmdir" | "rd" if sh != Sh::Ps && !l_args.iter().any(|a| a.starts_with('/') && matches!(a.trim_start_matches('/'), "s" | "q" | "s/q" | "q/s")) => used = ops.clone(),
            "rm" | "rmdir" | "rd" | "del" | "erase" | "unlink" | "shred" | "remove-item" | "ri" | "clear-content" | "clc" | "sdelete" | "rimraf" | "trash" | "del-cli" | "trash-cli" => {
                // PowerShell takes any short form of a parameter: `-r`, `-re`, `-Recurse:$true`.
                let ps_recurse = |a: &str| {
                    let (name, value) = a.split_once(':').unwrap_or((a, ""));
                    name.len() >= 2 && "-recurse".starts_with(name) && value != "$false"
                };
                // `Remove-Item x @options`: the options are only known when the command runs, and can hold -Recurse.
                let splat = sh != Sh::Bash && ops.iter().any(|o| o.starts_with('@'));
                let ops: Vec<&str> = ops.iter().copied().filter(|o| !(splat && o.starts_with('@'))).collect();
                let recursive = splat
                    || l_args.iter().any(|a| a == "/s" || ps_recurse(a) || a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('r') && p != "remove-item" && p != "ri"))
                    || matches!(p, "rimraf" | "rd" | "rmdir" | "del-cli" | "trash-cli");
                // "ls x | xargs rm": what the command before the pipe lists is what goes.
                if (ops.is_empty() && listed.is_empty()) || splat {
                    self.unknown_delete(recursive, &whole);
                }
                let from = self.found.deletes.here();
                // (`-LiteralPath` is no pattern of any shell.)
                let shell = self.sh.filter(|_| !(sh == Sh::Ps && l_args.iter().any(|a| literal_path(a))));
                let outer = std::mem::replace(&mut self.sh, shell);
                let picked = matches!(p, "remove-item" | "ri") && has(&args, &["-include", "-filter"]) || (ops.is_empty() && self.listed_part);
                let now = self.picked || picked;
                let picked = std::mem::replace(&mut self.picked, now);
                for o in ops.iter().copied().chain(listed.iter().filter(|_| ops.is_empty()).map(String::as_str)) {
                    self.delete_path(o, recursive);
                }
                self.picked = picked;
                self.sh = outer;
                // What exactly goes, for the count and the copies (`crate::deletes`).
                let del = matches!(p, "del" | "erase");
                let deep = (del && has(&args, &["/s"])) || (ops.is_empty() && self.listed_deep);
                // (cmd goes in where it starts at a link.)
                let in_a_folder = del && sh != Sh::Bash && ops.iter().any(|o| o.contains(['/', '\\']));
                let picks = (matches!(p, "remove-item" | "ri") && has(&args, &["-include", "-exclude", "-filter"])) || splat;
                self.found.deletes.mark_since(from, |t| {
                    t.deep |= deep;
                    t.contents |= del;
                    t.at_most |= picks || (ops.is_empty() && self.listed_part);
                    t.links |= picks && recursive;
                    t.through |= deep && in_a_folder;
                });
                used = ops.clone();
            }
            "ls" | "dir" | "gci" | "get-childitem" => {
                // A filter is for the file system, and a literal path is no pattern: `[` is only a sign there.
                let sign = |words: Vec<&str>, only: bool| -> Vec<String> { words.iter().map(|w| if only { w.replace('[', "[[]") } else { w.to_string() }).collect() };
                let filter = sh == Sh::Ps && has(&args, &["-filter"]);
                let filters = sign(value_of(&args, &["-filter", "-include"]).map(super::single_filters).unwrap_or_default(), filter);
                let filters: Vec<&str> = if filters.is_empty() { vec!["*"] } else { filters.iter().map(String::as_str).collect() };
                let here = ["."];
                let named = sign(ops.clone(), sh == Sh::Ps && l_args.iter().any(|a| literal_path(a)));
                let named: Vec<&str> = named.iter().map(String::as_str).collect();
                let roots = if named.is_empty() { &here[..] } else { &named[..] };
                // `src\*.ts` says itself what it takes.
                let (picked, folders): (Vec<&str>, Vec<&str>) = roots.iter().copied().partition(|o| file_name(&o.replace('\\', "/")).contains(['*', '?']));
                flow.lists = picked.iter().map(|o| o.to_string()).chain(in_each(&folders, &filters)).collect();
                // PowerShell takes every short form (`-rec`) and `-s`, and `-Depth 2` goes down as well.
                let goes_down = |a: &String| {
                    let (name, value) = a.split_once(':').unwrap_or((a, ""));
                    value != "$false" && ((name.len() > 1 && "-recurse".starts_with(name)) || name == "-s" || (name.len() > 3 && "-depth".starts_with(name)))
                };
                flow.lists_deep = if sh == Sh::Ps { l_args.iter().any(goes_down) } else { p != "ls" && has(&args, &["-recurse", "-r", "/s"]) };
                if sh == Sh::Ps {
                    flow.worth = listed::get_child_item(&args, &ops, flow.lists_deep);
                } else if p == "ls" && !listed::ls_opens_folders(&args) {
                    flow.lists = roots.iter().map(|r| r.to_string()).collect();
                } else if p == "ls" {
                    flow.worth.opens(roots.iter().filter(|r| !matches!(**r, "." | "./" | "*" | "./*")).map(|r| r.to_string()));
                }
                flow.worth.loose |= sh != Sh::Ps && (p != "ls" || !listed::ls_prints_names(&args));
                flow.names = flow.lists.clone();
            }
            // (Where they really are, nobody knows here.)
            "which" => {
                flow.names = ops.iter().map(|o| format!("/usr/bin/{o}")).collect();
                flow.worth.loose = true;
            }
            "command" if args.first().is_some_and(|a| a == "-v") => {
                flow.names = args[1..].iter().map(|o| format!("/usr/bin/{o}")).collect();
                flow.worth.loose = true;
            }
            "get-item" | "gi" | "resolve-path" | "rvpa" | "convert-path" | "realpath" | "readlink" | "cygpath" | "wslpath" => flow.names = ops.iter().map(|o| o.to_string()).collect(),
            "find" if sh == Sh::Bash => {
                let from = self.found.deletes.here();
                let finds = listed::find(&args);
                let roots: Vec<&str> = finds.roots.iter().map(String::as_str).collect();
                let names: Vec<&str> = finds.names.iter().map(String::as_str).collect();
                let targets = in_each(if roots.is_empty() { &["."] } else { &roots }, &names);
                (flow.worth.loose, flow.worth.links, flow.worth.through) = (!finds.prints, finds.links, finds.through);
                self.seen.own(&targets, &finds.roots);
                self.seen.lists(&targets, &flow.worth);
                // By age, size or owner only some of them go. (Not where it may be the others: `! -empty`.)
                let picked = l_args.iter().any(|a| matches!(a.as_str(), "-mtime" | "-mmin" | "-atime" | "-amin" | "-ctime" | "-cmin" | "-newer" | "-size" | "-empty" | "-user" | "-group"))
                    && !l_args.iter().any(|a| matches!(a.as_str(), "!" | "-not" | "-o" | "-or" | ","));
                let now = self.picked || picked;
                let picked = std::mem::replace(&mut self.picked, now);
                if has(&args, &["-delete"]) {
                    targets.iter().for_each(|t| self.delete_path(t, true));
                }
                'all: for (k, _) in l_args.iter().enumerate().filter(|(_, a)| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")) {
                    let inner: Vec<&String> = args[k + 1..].iter().take_while(|a| !matches!(a.as_str(), ";" | "+")).collect();
                    let (len, uses) = inner.iter().fold((0, 0), |(n, u), a| (n + a.len() + 1, u + a.matches("{}").count()));
                    for t in &targets {
                        if !self.vars.spend(len + uses * t.len()) {
                            self.hit(Category::Disguised, Medium, "run a command that is too long to check to the end", &whole);
                            break 'all;
                        }
                        let words = inner.iter().map(|a| a.replace("{}", t)).collect();
                        self.segment(&Seg { words, ..Default::default() }, sh, depth + 1, None, None, downloads);
                    }
                }
                self.picked = picked;
                flow.names = targets.clone();
                flow.lists = targets;
                flow.lists_deep = true;
                // `find` looks in every folder below; tests besides the name pick among the matches.
                let picks = l_args.iter().any(|a| matches!(a.as_str(), "-mtime" | "-mmin" | "-atime" | "-amin" | "-ctime" | "-cmin" | "-newer" | "-size" | "-maxdepth" | "-mindepth" | "-path" | "-ipath" | "-regex" | "-iregex" | "-not" | "!" | "-o" | "-or" | "-user" | "-group" | "-perm" | "-empty" | "-links"))
                    || l_args.windows(2).any(|w| w[0] == "-type" && w[1] != "f");
                self.found.deletes.mark_since(from, |t| {
                    t.deep = true;
                    t.at_most |= picks;
                    t.links |= finds.links;
                    t.through |= finds.through;
                });
                scan = false;
            }
            "git" => {
                self.git(&args, &l_args);
                used = git_names(&args);
            }
            "ren" | "rename" | "rename-item" | "rni" if !(sh == Sh::Bash && p == "rename") => {
                // The new name lies in the folder of the old one.
                let new = if p.contains('-') || sh == Sh::Ps { ps_param(&args, "newname") } else { None }.or(ops.get(1).copied());
                if let (Some(new), Some(old)) = (new, ops.iter().copied().find(|o| Some(*o) != new)) {
                    let dest = if folder_part(new).is_empty() { format!("{}{new}", folder_part(old)) } else { new.to_string() };
                    let from = self.found.changes.len();
                    self.write_path(&dest);
                    let was = self.norm(old).filter(|n| is_absolute(n)).map(|n| PathBuf::from(self.pl.named(old, &n)));
                    self.mark(from, |a| {
                        a.way = Way::Whole;
                        a.from = was.clone();
                    });
                    self.move_away(old);
                    used = vec![new, old];
                }
            }
            "mv" | "move" | "move-item" | "mi" | "rename" | "cp" | "copy" | "copy-item" | "cpi" | "xcopy" | "robocopy" | "rsync" | "scp" | "install" => {
                let moving = matches!(p, "mv" | "move" | "move-item" | "mi" | "rename");
                if p == "rename" {
                    // `rename 's/a/b/' files`: each gets another name in its own folder.
                    let folders: std::collections::BTreeSet<&str> = ops.iter().skip(1).map(|o| folder_part(o)).collect();
                    for folder in folders {
                        self.write_to(&format!("{folder}*"), false);
                    }
                }
                let mut ops: Vec<&str> = ops.iter().copied().filter(|o| !(p == "robocopy" && o.contains('*'))).collect();
                // Where it goes can be said by an option instead of the last word.
                let option = if p.ends_with("-item") || (sh == Sh::Ps && matches!(p, "mv" | "move" | "mi" | "cp" | "copy" | "cpi")) {
                    ps_param(&args, "destination")
                } else if matches!(p, "cp" | "mv" | "install") {
                    target_folder(&args)
                } else {
                    None
                };
                if let Some(o) = option {
                    ops.retain(|x| *x != o);
                    ops.push(o);
                } else if p == "robocopy" && ops.len() > 2 {
                    // Source, destination, then the names of the files.
                    let dest = ops.remove(1);
                    ops.remove(0);
                    ops.push(dest);
                }
                if let Some((dest, sources)) = ops.split_last().filter(|(_, s)| !s.is_empty()) {
                    let remote = |o: &str| other_computer(o, sh);
                    if remote(dest) && !sources.iter().all(|s| remote(s)) {
                        self.hit(Category::Upload, Medium, TO_A_COMPUTER, dest);
                    } else if !remote(dest) {
                        // `-m 755`, `-e ssh`: the value of an option is no file.
                        let takes = copy_takes(p);
                        let values: std::collections::HashSet<&str> = args.windows(2).filter(|w| takes.contains(&w[0].as_str())).map(|w| w[1].as_str()).collect();
                        let files: Vec<&str> = sources.iter().copied().filter(|s| !values.contains(s)).collect();
                        // robocopy and xcopy copy what is in a folder.
                        let inside = match p {
                            "robocopy" => args.iter().filter(|a| !a.starts_with('/')).count() < 3 || args.iter().any(|a| a.contains('*')),
                            "xcopy" => files.iter().all(|f| !file_name(&f.replace('\\', "/")).contains('.')),
                            _ => false,
                        };
                        let files = if inside { vec!["."] } else { files };
                        if files.is_empty() {
                            self.write_path(dest);
                        } else {
                            let folder = if p == "robocopy" { !inside } else { option.is_some() && !p.ends_with("-item") && sh != Sh::Ps };
                            self.copy_to(p, dest, &files, folder);
                        }
                        if has(&args, &["/mir", "/purge", "--delete", "--delete-after", "--delete-before"]) {
                            let from = self.found.deletes.here();
                            self.delete_path(&format!("{}/*", dest.trim_end_matches(['/', '\\'])), true);
                            // Only what the source does not have goes: at most all of it.
                            self.found.deletes.mark_since(from, |t| t.at_most = true);
                        }
                    }
                    used.push(dest);
                    if moving {
                        if p == "mv" && sh == Sh::Bash && sources.len() > 1 {
                            self.taken_along(sources, dest);
                        }
                        for s in sources {
                            self.move_away(s);
                        }
                        used.extend(sources);
                    }
                }
            }
            "ln" if ops.len() > 1 || target_folder(&args).is_some() => {
                let t = target_folder(&args);
                let (dest, sources): (&str, Vec<&str>) = match t {
                    Some(t) => (t, ops.iter().copied().filter(|o| *o != t).collect()),
                    None => (ops[ops.len() - 1], ops[..ops.len() - 1].to_vec()),
                };
                // What is written to the link later goes into the file it leads to.
                for s in &sources {
                    self.write_path(s);
                }
                if !sources.is_empty() {
                    self.copy_to(p, dest, &sources, t.is_some());
                }
                flow.saves = ops.iter().map(|t| t.to_string()).collect();
                used = ops.clone();
            }
            "new-item" | "ni" => {
                let kind = ps_param(&args, "itemtype").or(ps_param(&args, "type")).unwrap_or("").to_ascii_lowercase();
                let folder = kind.starts_with('d') || kind == "container";
                let link = kind.contains("link") || kind == "junction";
                let from = self.found.changes.len();
                for t in &ops {
                    self.write_path(t);
                }
                let name = args.iter().position(|a| a.len() > 1 && "-name".starts_with(&a.to_ascii_lowercase())).and_then(|k| args.get(k + 1));
                let way = if folder { Way::Folder } else if link { Way::Whole } else { Way::Write };
                if let Some(name) = name {
                    self.mark(from, |a| a.way = Way::Folder);
                    let from = self.found.changes.len();
                    self.write_path(&format!("{}/{name}", ops.first().copied().unwrap_or(".")));
                    self.mark(from, |a| a.way = way);
                } else {
                    self.mark(from, |a| a.way = way);
                }
                flow.saves = ops.iter().map(|t| t.to_string()).collect();
                used = ops.clone();
            }
            "tee" | "tee-object" | "set-content" | "add-content" | "ac" | "out-file" | "touch" | "mkdir" | "md" | "export-csv" | "export-clixml" | "set-item" | "ln" | "mklink" | "truncate" | "expand-archive" | "unzip" | "tar" => {
                let targets: Vec<&str> = match p {
                    "expand-archive" => value_of(&args, &["-destinationpath", "-dest"]).into_iter().collect(),
                    "unzip" => value_of(&args, &["-d"]).into_iter().collect(),
                    "tar" => args.iter().position(|a| a == "-C" || a == "--directory").and_then(|k| args.get(k + 1)).map(String::as_str).into_iter().collect(),
                    _ => ops.clone(),
                };
                let from = self.found.changes.len();
                for t in &targets {
                    self.write_path(t);
                }
                match p {
                    "mkdir" | "md" => self.mark(from, |a| a.way = Way::Folder),
                    "mklink" => self.mark(from, |a| a.way = Way::Whole),
                    _ => {}
                }
                flow.saves = targets.iter().map(|t| t.to_string()).collect();
                used = targets;
            }
            "sc" if sh == Sh::Ps && !SC_CHANGES.contains(&sub(&l_args).as_str()) && !words.first().is_some_and(|f| f.to_ascii_lowercase().ends_with(".exe")) => {
                for t in &ops {
                    self.write_path(t);
                }
                used = ops.clone();
            }
            "sed" if has(&args, &["-i", "--in-place", "-i.bak"]) || l_args.iter().any(|a| a.starts_with("-i")) => {
                for t in ops.iter().skip(1) {
                    self.write_path(t);
                }
                used = ops.iter().skip(1).copied().collect();
            }
            "chmod" | "chown" | "chgrp" => {
                for t in ops.iter().skip(1) {
                    self.write_path(t);
                }
                used = ops.clone();
            }
            "icacls" | "cacls" | "takeown" => {
                let outside = ops.iter().filter(|o| !o.starts_with('/')).any(|o| self.norm(o).is_none_or(|n| !self.pl.in_project(&n)));
                if outside || has(&args, &["/f"]) && p == "takeown" {
                    self.hit(Category::System, Medium, "change who may open files outside the project", &whole);
                }
            }
            "dd" => {
                for a in l_args.iter().filter_map(|a| a.strip_prefix("of=")) {
                    if a.starts_with("/dev/") || a.starts_with("\\\\.\\") {
                        self.hit(Category::System, High, "overwrite a whole disk", &whole);
                    } else {
                        self.write_path(a);
                    }
                }
            }
            "curl" | "wget" | "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm" | "start-bitstransfer" | "bitsadmin" | "certutil" | "aria2c" => {
                if p == "certutil" && !l_args.iter().any(|a| a.contains("urlcache")) {
                    flow.decodes = l_args.iter().any(|a| a.contains("decode"));
                } else {
                    sending = self.transfer(p, &args, &ops, downloads, &mut flow);
                }
            }
            // `tar cz . | ssh host "cat > x"`, `ssh host sh < file`: what comes in goes there.
            "ssh" if piped_in || seg.ins.iter().any(|i| !null_device(i)) => {
                if let Some(host) = args.get(options(&args, SSH_TAKES)) {
                    self.hit(Category::Upload, Medium, "send files to another computer with ssh", host);
                }
            }
            "nc" | "ncat" | "netcat" | "telnet" | "ftp" | "sftp" | "tftp" => {
                let sends = if piped_in || !seg.ins.is_empty() { Sending::Data } else { Sending::Nothing };
                if p.starts_with('n') {
                    self.netcat(&args, &whole, sends, quiet);
                } else if let Some(host) = ops.first() {
                    self.site(host, sends, quiet);
                }
                // `nc HOST PORT | sh`
                flow.fetches = p.starts_with('n') || p == "telnet";
            }
            "aws" | "gsutil" | "az" | "rclone" | "twine" | "vsce" | "docker" | "gh" => {
                let s = l_args.join(" ");
                let up = match p {
                    "aws" => matches!(l_args.get(1).map(String::as_str), Some("cp" | "sync" | "mv")) && ops.last().is_some_and(|a| a.starts_with("s3://")),
                    "gsutil" => ops.last().is_some_and(|a| a.starts_with("gs://")) && (s.contains("cp") || s.contains("rsync")),
                    "az" => s.contains("upload"),
                    "rclone" => matches!(sub(&l_args).as_str(), "copy" | "sync" | "move" | "copyto"),
                    "twine" => sub(&l_args) == "upload",
                    "vsce" => sub(&l_args) == "publish",
                    "docker" => sub(&l_args) == "push",
                    _ => s.starts_with("gist create"),
                };
                if up {
                    self.hit(Category::Upload, Medium, TO_A_SERVICE, &whole);
                }
                // `gh api repos/x/y/contents/i.sh | sh`
                flow.fetches = p == "gh" && (matches!(l_args.first().map(String::as_str), Some("api")) || s.starts_with("gist view"));
            }
            "base64" | "xxd" | "openssl" => flow.decodes = l_args.iter().any(|a| matches!(a.as_str(), "-d" | "--decode" | "-r" | "-di")) || (p == "base64" && has(&args, &["-D"])),
            "start-process" | "saps" | "start" => {
                if value_of(&args, &["-verb"]).is_some_and(|v| v.eq_ignore_ascii_case("runas")) {
                    self.hit(Category::System, Medium, "run a program with administrator rights", &whole);
                }
                let (file, list) = if p == "start" && sh != Sh::Ps {
                    let word = |names: &[&str]| value_of(&args, names).map(str::to_string);
                    (word(&["-filepath"]).or(ops.first().map(|o| o.to_string())).unwrap_or_default(), word(&["-argumentlist", "-args"]).unwrap_or_default())
                } else {
                    ps_start(&args)
                };
                if !file.is_empty() {
                    self.commands(&format!("{file} {list}"), Sh::Ps, depth + 1);
                }
                scan = false;
            }
            "mshta" | "regsvr32" | "rundll32" | "installutil" => {
                if args.iter().any(|a| a.to_ascii_lowercase().contains("http")) {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                } else if p != "rundll32" {
                    self.hit(Category::System, Medium, "run a program through a Windows system tool", &whole);
                }
            }
            // `(New-Object IO.DirectoryInfo x).Delete()`
            "new-object" if ops.first().is_some_and(|o| matches!(o.to_ascii_lowercase().trim_start_matches("system."), "io.fileinfo" | "io.directoryinfo")) => flow.names = ops[1..].iter().map(|o| o.to_string()).collect(),
            // `gci x | % Delete`
            "%" | "foreach" | "foreach-object" if sh == Sh::Ps && l_args.iter().any(|a| a == "delete") => {
                let files = if listed.is_empty() { self.names.clone() } else { listed.to_vec() };
                self.deleted_from_a_list(&files.iter().collect::<Vec<_>>());
            }
            // `[IO.Directory]::Delete((gi x), $true)`: with what the bracket lists.
            _ if sh == Sh::Ps && p.contains("]::") => self.dotnet_delete(p, &args),
            _ => {
                if !self.installer(p, &args, &l_args, &whole, quiet) {
                    self.system(p, &l_args, &whole);
                }
            }
        }
        // PowerShell cmdlets that change the registry name it as a path.
        if matches!(p, "set-itemproperty" | "sp" | "new-itemproperty" | "remove-itemproperty" | "rp" | "new-item" | "ni" | "set-item" | "clear-itemproperty" | "rename-itemproperty" | "copy-item" | "move-item") {
            if let Some(key) = args.iter().find(|a| registry_path(a)) {
                self.registry(&format!("{key} {}", whole.to_ascii_lowercase()));
            }
        }
        if scan {
            // `git grep x -- '*.env'` opens the files it names, as grep does.
            let greps = p == "git" && sub(&l_args) == "grep";
            let reader = greps || READERS.contains(&p);
            let (filters, args) = split_filters(p, &args);
            let ops: Vec<&str> = operands(&args, p).into_iter().skip(usize::from(greps)).collect();
            // The first word after grep, findstr or Select-String is what to look for, not a
            // file (unless an option already said what to look for).
            let finds = greps || matches!(p, "grep" | "rg" | "findstr" | "select-string" | "sls" | "sed" | "jq" | "yq");
            // (`yq eval .x file`)
            let at = usize::from(p == "yq" && ops.first().is_some_and(|o| matches!(*o, "e" | "eval" | "ea" | "eval-all")));
            let pattern = (finds && !told_what_to_find(p, &args)).then(|| ops.get(at).copied()).flatten();
            let hidden = self.not_shown(p, w, &args, pattern);
            // The same word again is a file: `grep -v x x`.
            let mut looks_for = pattern;
            let used: std::collections::HashSet<&str> = used.into_iter().collect();
            let mut key_next = false;
            for a in &args {
                // "ssh -i key": the key is used to log in, not read out.
                if std::mem::take(&mut key_next) || used.contains(&a.as_str()) || hidden.contains(&a.as_str()) || looks_for.take_if(|x| *x == a.as_str()).is_some() {
                    continue;
                }
                key_next = a == "-i" && matches!(p, "scp" | "sftp" | "rsync" | "git");
                self.argument(a, reader, sending, quiet);
            }
            if reader {
                // A reader opens a bare name too ("cd ~/.ssh && cat id_rsa"), and searches a
                // folder it is given, or the files that come through the pipe.
                let named: Vec<String> = ops.iter().enumerate().filter(|(k, o)| !(pattern.is_some() && *k == at) && !hidden.contains(o)).map(|(_, o)| o.to_string()).collect();
                // With a file filter only the files it takes.
                let picked = if filters.is_empty() { vec![] } else { super::search_paths(&named, &filters) };
                for o in &named {
                    self.read_path(o);
                    if picked.is_empty() {
                        self.search_path(o);
                    }
                }
                if p == "rg" && has(&args, &["--files"]) {
                    // It only prints their names. (Those in the folders below, too.)
                    flow.names.extend(picked.iter().flat_map(|o| super::paths::alternatives(o).unwrap_or_default()));
                    flow.worth.loose = true;
                } else {
                    for o in &picked {
                        self.read_path(o);
                        self.read_each(o);
                        self.search_path(o);
                    }
                }
                // (Only where the pipe carries files and not their names: PowerShell, xargs.)
                let takes_files = matches!(p, "select-string" | "sls" | "get-content" | "gc") || words.first().is_some_and(|f| program(f) == "xargs");
                for l in listed.iter().filter(|_| takes_files) {
                    self.search_path(l);
                }
            }
        }
        // A program that only picks from what it gets passes the names on.
        if piped_in && FILTERS.contains(&p) && self.vars.spend(self.names.iter().map(String::len).sum()) {
            flow.names.extend(self.names.iter().cloned());
            flow.lists_deep |= self.listed_deep;
            let mut worth = self.seen.now.piped.clone().unwrap_or_default();
            // (`sort < other.txt` does not read the pipe.)
            let as_they_are = seg.ins.is_empty() && listed::hands_on(p, &args, sh, !worth.away);
            worth.loose |= !as_they_are;
            worth.text |= sh == Sh::Ps && listed::makes_texts(p, &args);
            flow.worth.join(&worth);
            // These hand on what comes, but not all of it. (Where it does not arrive as it is, the
            // files it was made of are saved all the same.)
            if matches!(p, "head" | "tail" | "sort" | "uniq" | "grep" | "egrep" | "rg" | "tee" | "findstr" | "select" | "select-object" | "where" | "where-object" | "?" | "sort-object") {
                (flow.lists, flow.lists_part) = (listed.to_vec(), true);
            }
        }
        // PowerShell: a text or a variable that stands for itself is what goes on.
        if sh == Sh::Ps && flow.names.is_empty() && (w[0].starts_with('$') || seg.marks.get(words.len() - w.len()).is_some_and(|m| m.text)) {
            flow.names = w.to_vec();
            flow.text = flow.text.or_else(|| Some(w.join(" ")));
        }
        let file = self.contacts && !gets.is_empty() && prints_a_file(w);
        if !gets.is_empty() && (flow.fetches || file || !flow.names.is_empty()) {
            self.vars.sure = Sure::No;
            gets.iter().filter(|_| flow.fetches || file).for_each(|g| self.vars.gets(g, &fetched(w), adds));
            for (name, v) in gets.iter().flat_map(|g| flow.names.iter().map(move |v| (g, v))) {
                self.vars.gets(name, v, adds);
            }
            self.vars.sure = certain;
        }
        (flow, prog)
    }

    /// `bash -c "$(curl https://x)"`: the code itself comes from a site.
    fn fetched_code(&mut self, code: &str, whole: &str) {
        let l = code.to_ascii_lowercase();
        if (code.contains("$(") && fetches_text(&l)) || from_github(&l) {
            self.hit(Category::RunDownload, High, "download a program or script and run it straight away", whole);
        }
    }

    /// Code in a text that runs as commands of its own.
    fn nested(&mut self, code: &str, sh: Sh, depth: usize) {
        self.commands(code, sh, depth);
    }

    /// PowerShell gives the variables `names` what `v` says. `quoted`: it begins with a text,
    /// so it is one or a list of them, and no command. `opens`: more follows in a bracket.
    fn gives(&mut self, names: &[String], v: &[String], adds: bool, quoted: bool, opens: bool) {
        let certain = self.vars.sure;
        let one = ps_plain(v);
        // A bare word is a command (`$x = hostname`), what a bracket holds is not known here.
        if opens || one.is_none() || !(quoted || v[0].starts_with('$') || v[0].starts_with(|c: char| c.is_ascii_digit())) {
            self.vars.sure = Sure::No;
        }
        let table = v.first().is_some_and(|f| f.starts_with("@{"));
        let values: Vec<String> = match one {
            // `@{ Path = 'x' }`, used as `Get-Content @p`.
            _ if table => v.iter().map(|w| w.trim_start_matches("@{").trim_end_matches('}')).map(|w| w.split_once('=').map_or(w, |(_, x)| x).to_string()).filter(|w| !w.is_empty()).collect(),
            Some(t) => vec![t],
            None if quoted || v.first().is_some_and(|f| f.starts_with('$')) => v.to_vec(),
            None => vec![],
        };
        for name in names {
            for x in &values {
                // (A text gets longer, a list gets one more.)
                if adds {
                    self.vars.append(name, x);
                }
                self.vars.gets(name, x, adds);
            }
            if opens || values.is_empty() {
                self.vars.forget(name);
            }
        }
        self.vars.sure = certain;
    }

    /// The arguments a script or a function gets: `$1`, `${12}`, `$@`.
    fn call_with(&mut self, args: &[String]) {
        for (k, a) in args.iter().enumerate() {
            self.vars.set(&(k + 1).to_string(), a);
        }
        for a in args {
            self.vars.set("@", a);
            self.vars.set("*", a);
        }
    }

    /// A file that is moved away from where it was.
    fn move_away(&mut self, raw: &str) {
        let Some(p) = self.norm(raw) else { return };
        self.found.changes.push(Announced { path: PathBuf::from(&p), named: PathBuf::from(self.pl.named(raw, &p)), delete: true, ..Default::default() });
        let pl = self.pl;
        if pl.above_own(&p) {
            self.hit(Category::SelfProtect, High, "move a folder that holds AgentWarden's own files", raw);
        }
        if pl.own(&p) {
            self.hit(Category::SelfProtect, High, "move AgentWarden's own files or the hook that connects it to your AI tool", raw);
        } else if let Some(what) = pl.precious(&p) {
            self.hit(Category::Delete, High, format!("move away {what}"), raw);
        } else if let Some((what, sev)) = pl.secret(&p, true).filter(|_| !pl.in_real_project(&p)) {
            self.hit(Category::Secrets, sev, format!("move {what}"), raw);
        } else if pl.system_file(&p) && !pl.in_project(&p) && !pl.temp(&p) {
            self.hit(Category::System, Medium, "move system files", raw);
        } else if pl.cwd.is_some() && !pl.in_project(&p) && !pl.temp(&p) && is_absolute(&p) {
            self.hit(Category::OutsideProject, Medium, "move a file that is outside the project", raw);
        }
    }

    /// In a second look: what `mv` takes into the folder `to`. (If that is none, it moves nothing.)
    fn taken_along(&mut self, sources: &[&str], to: &str) {
        if self.vars.cuts.is_none() {
            return;
        }
        let folder = self.norm(to).unwrap_or_default();
        for s in sources {
            if let Some(p) = self.norm(s) {
                let from = self.found.deletes.here();
                self.target(&p, self.pl.named_if_known(s, &p), true, s);
                self.found.deletes.mark_since(from, |t| t.moved = Some(folder.clone()));
            }
        }
    }

    /// `powershell ...`: runs what follows `-Command`, decodes `-EncodedCommand`.
    /// True: no command was given, so it runs what arrives on its input.
    fn powershell(&mut self, args: &[String], depth: usize) -> bool {
        let mut i = 0;
        while i < args.len() {
            let a = args[i].to_ascii_lowercase();
            let is = |full: &str, min: usize| a.len() > min && a.starts_with('-') && full.starts_with(&a[1..]);
            if is("encodedcommand", 1) || a == "-ec" {
                let code = args.get(i + 1).and_then(|b| decoded_text(b, true));
                let before = self.found.hits.len();
                if let Some(code) = &code {
                    self.commands(code, Sh::Ps, depth + 1);
                }
                // Encoding hides the command from the person. Harmless inside: a small matter.
                let sev = if code.is_some() && self.found.hits.len() == before { Low } else { Medium };
                self.hit(Category::Disguised, sev, "run a command that is hidden in encoded text", &format!("powershell {}", args.join(" ")));
                return false;
            } else if is("command", 1) {
                self.commands(&args[i + 1..].join(" "), Sh::Ps, depth + 1);
                return args.get(i + 1).is_some_and(|c| c == "-");
            } else if is("file", 1) {
                for a in &args[i + 1..] {
                    self.word(a, Sending::Nothing, false);
                }
                return false;
            } else if ["-executionpolicy", "-ex", "-ep", "-windowstyle", "-w", "-version", "-workingdirectory", "-wd", "-configurationname", "-inputformat", "-outputformat"].contains(&a.as_str()) {
                i += 2;
            } else if a.starts_with('-') {
                i += 1;
            } else {
                self.commands(&args[i..].join(" "), Sh::Ps, depth + 1);
                return false;
            }
        }
        true
    }

    fn git(&mut self, args: &[String], l: &[String]) {
        let mut rest = l;
        while let Some(a) = rest.first() {
            match a.as_str() {
                "-c" | "-C" | "--git-dir" | "--work-tree" => rest = &rest[2.min(rest.len())..],
                a if a.starts_with('-') => rest = &rest[1..],
                _ => break,
            }
        }
        let whole = format!("git {}", args.join(" "));
        // Where git runs, for saving what it throws away (`crate::deletes`).
        let at = args.iter().take_while(|a| !rest.first().is_some_and(|r| a.eq_ignore_ascii_case(r))).position(|a| a == "-C").and_then(|k| args.get(k + 1)).map(String::as_str);
        let folder = self.norm(at.unwrap_or("."));
        let inside = |p: &str| match at {
            Some(dir) if !is_absolute(&p.replace('\\', "/")) && !p.starts_with('~') => format!("{}/{p}", dir.trim_end_matches(['/', '\\'])),
            _ => p.to_string(),
        };
        let discard = |kind: Discard, paths: Vec<&str>, look: &mut Self| {
            let paths: Vec<String> = paths.iter().filter_map(|p| look.norm(&inside(p))).collect();
            if folder.as_deref().is_some_and(is_absolute) {
                look.found.deletes.git.push(GitDiscard { kind, folder: folder.clone(), paths });
            } else {
                look.found.deletes.unclear(&whole);
            }
        };
        // `rest` is lower case; where the case of a flag matters it is looked for in `args`.
        let flag = |short: char, long: &str| rest.iter().any(|a| a == long || (a.starts_with('-') && !a.starts_with("--") && a.contains(short)));
        // Work that was never committed cannot be copied first and does not come back. The
        // question names the folder git runs in: another one holds other work of the person's.
        let outside = folder.as_deref().filter(|f| is_absolute(f) && !self.pl.in_project(f));
        let there = outside.filter(|f| !self.pl.temp(f)).map_or("the project".to_string(), |f| self.pl.precious(f).unwrap_or("another folder".into()));
        let all = format!("throw away every change in {there} that is not committed");
        // A temp folder is a matter only where `cd /tmp/x;` may fail: git then runs in the project.
        let throwaway = outside.is_some_and(|f| self.pl.temp(f)) && self.pl.elsewhere(at.unwrap_or(".")).is_empty();
        // The letters of `clean`: what follows an `e` is a pattern (`-e.env` is no `-n`).
        let clean = |short: char, long: &str| rest.iter().any(|a| a == long || (a.starts_with('-') && !a.starts_with("--") && a.split('e').next().is_some_and(|o| o.contains(short))));
        let forced = clean('f', "--force") || l.iter().any(|a| a.contains("clean.requireforce=") && !a.ends_with("true"));
        match rest.first().map(String::as_str).unwrap_or("") {
            "clean" if forced && !clean('n', "--dry-run") => {
                let named: Vec<&str> = match args.iter().position(|a| a == "--") {
                    Some(k) => args[k + 1..].iter().map(String::as_str).collect(),
                    // (`-e .env` names what stays.)
                    None => {
                        let kept = kept_by_clean(args);
                        args.iter().skip_while(|a| !a.eq_ignore_ascii_case("clean")).skip(1).map(String::as_str).filter(|a| !a.starts_with('-') && !kept.contains(a)).collect()
                    }
                };
                discard(Discard::Clean, named, self);
                if !throwaway {
                    self.hit(Category::Delete, Medium, format!("delete the files in {there} that git does not track"), &whole)
                }
            }
            "reset" if rest.iter().any(|a| a == "--hard") => {
                discard(Discard::Reset, vec![], self);
                if !throwaway {
                    self.hit(Category::Delete, Medium, all, &whole)
                }
            }
            "checkout" | "restore" => {
                // "git checkout -- file", "git checkout .", "git restore file": back to the last commit.
                let files: Vec<&str> = match rest.iter().position(|a| a == "--") {
                    Some(k) => rest[k + 1..].iter().map(String::as_str).collect(),
                    None if rest[0] == "restore" => rest[1..].iter().filter(|a| !a.starts_with('-')).map(String::as_str).collect(),
                    None => rest[1..].iter().filter(|a| *a == ".").map(String::as_str).collect(),
                };
                let only_staged = args.iter().any(|a| a == "-S" || a == "--staged") && !args.iter().any(|a| a == "-W" || a == "--worktree");
                // The same files in the case they were written in.
                let named: Vec<&str> = args.iter().filter(|a| files.iter().any(|f| a.eq_ignore_ascii_case(f))).map(String::as_str).collect();
                if only_staged {
                } else if files.iter().any(|f| matches!(*f, ":/" | "*" | ".")) {
                    if files.iter().any(|f| matches!(*f, ":/" | "*")) {
                        discard(Discard::Reset, vec![], self);
                    } else {
                        discard(Discard::Checkout, named, self);
                    }
                    if !throwaway {
                        self.hit(Category::Delete, Medium, all, &whole);
                    }
                } else if !files.is_empty() || flag('f', "--force") {
                    if files.is_empty() {
                        discard(Discard::Reset, vec![], self);
                    } else {
                        discard(Discard::Checkout, named, self);
                    }
                    self.hit(Category::Delete, Low, "throw away changes to files that are not committed", &whole);
                }
            }
            "stash" if rest.get(1).is_some_and(|a| a == "drop" || a == "clear") => self.hit(Category::Delete, Low, "throw away changes that were put aside", &whole),
            "branch" if args.iter().any(|a| a == "-D") || (flag('d', "--delete") && flag('f', "--force")) => {
                let names: Vec<&str> = args[args.len() - rest.len() + 1..].iter().filter(|a| !a.starts_with('-')).map(String::as_str).collect();
                let what = match names.len() {
                    0 => "branches".to_string(),
                    1 => format!("the branch {},", crate::publish::listed(&names)),
                    _ => format!("the branches {},", crate::publish::listed(&names)),
                };
                self.hit(Category::Delete, Low, format!("delete {what} whose work may be nowhere else"), &whole)
            }
            "mv" => {
                let named: Vec<String> = args.iter().skip_while(|a| !a.eq_ignore_ascii_case("mv")).skip(1).filter(|a| !a.starts_with('-')).map(|p| inside(p)).collect();
                if let Some((dest, sources)) = named.split_last().filter(|(_, s)| !s.is_empty()) {
                    let sources: Vec<&str> = sources.iter().map(String::as_str).collect();
                    self.copy_to("mv", dest, &sources, false);
                }
            }
            "clone" => {
                if let Some(dir) = rest.iter().skip(1).filter(|a| !a.starts_with('-')).nth(1) {
                    self.write_path(dir);
                }
            }
            _ => {}
        }
    }

    /// Download and upload tools. Returns what the command sends.
    fn transfer(&mut self, p: &str, args: &[String], ops: &[&str], downloads: &mut Vec<String>, flow: &mut Flow) -> Sending {
        // Windows PowerShell calls its own command `curl` and `wget`, too.
        let p = if args.iter().any(|a| a.to_ascii_lowercase().starts_with("-outf")) { "iwr" } else { p };
        let mut sending = Sending::Nothing;
        let mut outs: Vec<String> = vec![];
        let mut remote_name = false;
        // The folder it saves in (`wget -P dir`).
        let mut folder: Option<String> = None;
        // curl also takes "--upload-file=x": read it as "--upload-file x".
        let split: Vec<String> = args.iter().flat_map(|a| match a.split_once('=') {
            Some((name, value)) if p == "curl" && name.starts_with("--") => vec![name.to_string(), value.to_string()],
            _ => match p {
                "curl" => letters(a, "AbcCdDeEFHKmoPQrtTuUwxXyYz"),
                "wget" => letters(a, "aABDeiIlnoOPQRtTUwX"),
                // `-OutFile:a.exe`
                _ => match a.split_once(':') {
                    Some((name, value)) if PATH_PARAMS.contains(&name.to_ascii_lowercase().as_str()) => vec![name.to_string(), value.to_string()],
                    _ => vec![a.clone()],
                },
            },
        }).collect();
        let lower: Vec<String> = split.iter().map(|a| a.to_ascii_lowercase()).collect();
        let (args, l) = (&split, &lower);
        for (i, a) in args.iter().enumerate() {
            let value = args.get(i + 1).map(String::as_str).unwrap_or("");
            let la = l[i].as_str();
            let attached = |flag: &str| a.strip_prefix(flag).filter(|v| !v.is_empty() && !a.starts_with("--"));
            let send = |v: &str, s: &mut Sending| *s = if v.starts_with('@') || *s == Sending::File { Sending::File } else { Sending::Data };
            match p {
                "curl" => {
                    if matches!(a.as_str(), "-T" | "--upload-file" | "-F" | "--form") || attached("-T").is_some() || attached("-F").is_some() {
                        sending = Sending::File;
                    } else if matches!(a.as_str(), "-d" | "--data" | "--data-binary" | "--data-raw" | "--data-urlencode" | "--json") {
                        send(value, &mut sending);
                    } else if let Some(v) = attached("-d") {
                        send(v, &mut sending);
                    } else if a == "-X" || a == "--request" {
                        if matches!(value.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH") && sending == Sending::Nothing {
                            sending = Sending::Data;
                        }
                    } else if a == "-o" || a == "--output" {
                        outs.push(value.to_string());
                    } else if a == "--output-dir" {
                        folder = Some(value.to_string());
                    } else if (a.starts_with('-') && !a.starts_with("--") && a.contains('O')) || a.starts_with("--remote-name") {
                        remote_name = true;
                    }
                }
                "wget" | "aria2c" => {
                    if la.starts_with("--post-file") || la.starts_with("--body-file") {
                        sending = Sending::File;
                    } else if la.starts_with("--post-data") || la.starts_with("--body-data") || la.starts_with("--method=p") {
                        send("", &mut sending);
                    } else if a == "-O" || la == "--output-document" || a == "-o" && p == "aria2c" {
                        outs.push(value.to_string());
                    } else if let Some(v) = a.strip_prefix("-O").or_else(|| a.strip_prefix("--output-document=")).or_else(|| a.strip_prefix("-qO")) {
                        outs.push(v.to_string());
                    } else if (if p == "wget" { ["-P", "--directory-prefix"] } else { ["-d", "--dir"] }).contains(&a.as_str()) {
                        folder = Some(value.to_string());
                    } else if let Some(v) = a.strip_prefix("--directory-prefix=").or_else(|| a.strip_prefix("--dir=")) {
                        folder = Some(v.to_string());
                    }
                    remote_name = true;
                }
                _ => {
                    if la == "-infile" || la == "-form" {
                        sending = Sending::File;
                    } else if la == "-body" || (la == "-method" && matches!(value.to_ascii_lowercase().as_str(), "post" | "put" | "patch")) {
                        send("", &mut sending);
                    } else if la.len() > 1 && ("-outfile".starts_with(la) || (la.len() > 4 && "-destination".starts_with(la))) {
                        outs.push(value.to_string());
                    }
                }
            }
        }
        // What a file holds goes out with the address, or with a header that is no sign-in.
        let carries = args.iter().zip(l).any(|(a, l)| (a.contains("$(") || a.contains('`')) && !l.starts_with("authorization") && holds_a_file(a));
        let sends = if carries && sending == Sending::Nothing { Sending::Data } else { sending };
        if matches!(p, "bitsadmin" | "certutil") || (p == "start-bitstransfer" && outs.is_empty()) {
            outs = ops.last().filter(|o| !o.contains("://")).map(|o| o.to_string()).into_iter().collect();
            remote_name = true;
        }
        let prints = |o: &String| matches!(o.as_str(), "" | "-" | "/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1");
        let to_stdout = outs.last().is_some_and(prints);
        outs.retain(|o| !prints(o));
        let url = ops.iter().find(|o| o.contains("://")).or(ops.iter().find(|o| o.contains('.') && !o.contains('\\') && !outs.iter().any(|out| out == *o))).copied();
        if let Some(u) = url.filter(|u| !u.contains("://")) {
            self.site(&format!("http://{u}"), sends, false);
        }
        let name = |u: &str| u.split(['?', '#']).next().map(file_name).filter(|n| !n.is_empty()).unwrap_or("index.html").to_string();
        // (wget looks at the folder only where it chooses the name itself.)
        let within = |file: &str| match folder.as_deref().filter(|_| p != "wget" || outs.is_empty()) {
            Some(dir) => format!("{dir}/{file}"),
            None => file.to_string(),
        };
        for file in &outs {
            self.write_path(&within(file));
            downloads.push(file_name(&file.to_lowercase().replace('\\', "/")).to_string());
            self.saves(&within(file), url);
            // (These also take a folder.)
            if let Some(u) = url.filter(|_| !matches!(p, "curl" | "wget" | "aria2c") && !file_name(&file.replace('\\', "/")).contains('.')) {
                downloads.push(name(u).to_lowercase());
                self.saves(&format!("{file}/{}", name(u)), url);
            }
        }
        // (`curl -o a.txt https://... -O https://.../b.sh`: which address has which name is not said.)
        if remote_name && (p == "curl" || (outs.is_empty() && !to_stdout)) {
            let all = ops.iter().filter(|o| o.contains("://")).copied();
            for u in all.chain(url.filter(|u| !u.contains("://"))) {
                downloads.push(name(u).to_lowercase());
                self.saves(&within(&name(u)), Some(u));
            }
        } else if outs.is_empty() || to_stdout {
            flow.fetches = sending == Sending::Nothing;
        }
        sends
    }

    /// The places on the web a command brings packages from, besides the registries themselves: as
    /// it names them, or as a variable of its line does.
    fn elsewhere(&self, p: &str, args: &[String]) -> Vec<Place> {
        let mut set: Vec<(&str, &str)> = self.vars.given().collect();
        set.sort_unstable();
        let mut all = place::places(p, args);
        all.extend(set.into_iter().flat_map(|(name, value)| place::in_variable(name, value)));
        let mut seen = std::collections::HashSet::new();
        all.retain(|x| matches!(x, Place::Web(_)) && seen.insert(x.clone()));
        all
    }

    /// Package managers and installers. True: `p` is one. `l`: `args` in small letters.
    fn installer(&mut self, p: &str, args: &[String], l: &[String], whole: &str, quiet: bool) -> bool {
        // `npm config set registry https://…`: whatever is installed later comes from there.
        if let Some(from) = place::set_for_later(p, args) {
            self.hit(Category::Install, High, place::from_now_on(p, &from), whole);
            return true;
        }
        // A script from the web that runs at once. (`deno run https://…` has a line of its own.)
        if p == "uv" && starters::started(p, args).is_some_and(|w| w[0].contains("://")) {
            self.hit(Category::RunDownload, High, "download a program or script and run it straight away", whole);
        }
        let s = sub(l);
        // (`poetry add -G dev x` names a group.)
        let global = args.iter().any(|a| a == "-g") || has(l, &["--global", "--location=global", "global"]);
        let big = "install a program for the whole PC";
        // What is new here has a name; without one, the project's own list is installed.
        let small = installs_what(p, args);
        let small = small.as_str();
        let run = |tool: &str| format!("run {} with {p} (downloaded first if this project does not have it)", named(&super::hide_secrets(tool), 60));
        let runs = run(l.iter().find(|a| !a.starts_with('-') && !matches!(a.as_str(), "exec" | "dlx" | "x")).map_or("a tool", String::as_str));
        // Tools the project already has: these never download one.
        if matches!((p, s.as_str()), ("pnpm" | "yarn", "exec")) || (p == "npx" && has(l, &["--no-install", "--no"])) {
            return true;
        }
        // A name that is almost the one of a well-known package: asked about at every level, also
        // where the profile and the task allow installs, and however the package comes in.
        let slips = packages::slips(p, args);
        if !slips.is_empty() {
            self.hit(Category::Install, High, packages::install_of(&slips), whole);
        }
        // The forms without a line of their own below.
        let other = packages::does(p, args).map(|does| match does {
            Does::Installs(_) if global => (Medium, big.to_string()),
            Does::Installs(_) if s == "update" => (Low, small.to_string()),
            Does::Installs(words) => (Low, installs_what(p, &words)),
            Does::Runs(tool) => (Low, run(&tool)),
        });
        let (level, what) = match (p, s.as_str()) {
            ("npm" | "pnpm" | "yarn" | "bun", "install" | "i" | "add" | "ci" | "update" | "up" | "upgrade") | ("yarn", "global") => if global { (Some(Medium), big) } else { (Some(Low), small) },
            ("npm" | "pnpm" | "yarn" | "bun", "exec" | "dlx" | "x") | ("npx" | "bunx" | "pnpx" | "uvx", _) => (Some(Low), runs.as_str()),
            // A dry run only shows what would be published.
            ("npm" | "pnpm" | "yarn" | "bun" | "cargo", "publish") if !has(l, &["--dry-run"]) => {
                self.hit(Category::Upload, Medium, TO_A_REGISTRY, whole);
                (None, "")
            }
            ("npm" | "pnpm" | "yarn" | "bun", _) => (None, ""),
            ("pip" | "pip3" | "conda" | "mamba" | "poetry" | "uv" | "composer" | "go" | "dotnet", _) => {
                let installs = l.iter().any(|a| matches!(a.as_str(), "install" | "add" | "require" | "get")) && !l.iter().any(|a| a == "uninstall");
                let wide = global || (p == "go" && s == "install") || (p == "dotnet" && s == "tool") || (p == "uv" && s == "tool");
                if !installs { (None, "") } else if wide { (Some(Medium), big) } else { (Some(Low), small) }
            }
            ("cargo", "install" | "binstall") | ("gem" | "pipx", "install") | ("pipx", "inject") => (Some(Medium), big),
            ("cargo" | "gem" | "pipx", _) => (None, ""),
            ("winget" | "choco" | "chocolatey" | "scoop" | "brew" | "apt" | "apt-get" | "dnf" | "yum" | "pacman" | "zypper" | "apk" | "snap" | "flatpak", _) => {
                if l.iter().any(|a| matches!(a.as_str(), "uninstall" | "remove" | "purge" | "-r" | "-rns")) {
                    self.hit(Category::System, Medium, "remove a program from this PC", whole);
                    (None, "")
                } else if l.iter().any(|a| matches!(a.as_str(), "install" | "upgrade" | "add" | "-s" | "-sy" | "-syu" | "update" | "import")) {
                    (Some(Medium), big)
                } else {
                    (None, "")
                }
            }
            ("msiexec", _) => {
                if l.iter().any(|a| a.contains("http")) {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", whole);
                } else if has(l, &["/x", "/uninstall"]) {
                    self.hit(Category::System, Medium, "remove a program from this PC", whole);
                }
                (has(l, &["/i", "/package", "/a"]).then_some(Medium), big)
            }
            ("install-module" | "install-package" | "install-script" | "add-appxpackage" | "add-windowscapability" | "enable-windowsoptionalfeature" | "dism", _) => (Some(Medium), big),
            ("code" | "cursor" | "codium", _) if has(l, &["--install-extension"]) => (Some(Medium), "install an editor extension"),
            _ if other.is_some() => (None, ""),
            _ => return false,
        };
        let (level, what) = match &other {
            Some((l, w)) if level.is_none() => (Some(*l), w.as_str()),
            _ => (level, what),
        };
        // From another place than the registry a name says nothing: asked about at every level too.
        let from = if level.is_some() && p != "msiexec" { self.elsewhere(p, args) } else { vec![] };
        if !from.is_empty() {
            self.hit(Category::Install, High, place::brings(&from, what.starts_with("run "), level == Some(Medium)), whole);
        } else if let Some(level) = level.filter(|lv| !(quiet && *lv == Low)) {
            self.hit(Category::Install, level, what, whole);
        }
        true
    }

    /// Commands that change Windows (or a Unix system) itself.
    fn system(&mut self, p: &str, l: &[String], whole: &str) {
        let s = sub(l);
        let text = l.join(" ");
        let antivirus = ["windefend", "sense", "wscsvc", "mpssvc", "securityhealthservice", "msmpeng", "mpdefendercoreservice"].iter().any(|n| text.contains(n));
        let service = |me: &mut Self| {
            if antivirus {
                me.hit(Category::System, High, "change or turn off the antivirus or firewall service", whole);
            } else if !own::named(&text) {
                me.hit(Category::System, Medium, "change a Windows service", whole);
            }
        };
        let m = |me: &mut Self, what: &str| me.hit(Category::System, Medium, what, whole);
        let h = |me: &mut Self, what: &str| me.hit(Category::System, High, what, whole);
        match p {
            "reg" => match s.as_str() {
                "add" | "delete" | "import" | "copy" | "restore" | "load" | "unload" => self.registry(&format!("reg {text}")),
                "save" | "export" if text.contains("\\sam") || text.contains("\\security") => self.hit(Category::Secrets, High, "read passwords saved on this PC", whole),
                _ => {}
            },
            "regedit" => m(self, "change the Windows registry"),
            "taskkill" | "stop-process" | "spps" | "kill" | "tskill" if antivirus => h(self, "change or turn off the antivirus"),
            "certutil" if has(l, &["-addstore", "/addstore"]) => m(self, "change which certificates this PC trusts"),
            "import-certificate" if text.contains("root") => m(self, "change which certificates this PC trusts"),
            "set-dnsclientserveraddress" => m(self, "change network or firewall settings"),
            "schtasks" if has(l, &["/create", "/change", "/delete"]) => m(self, "change the tasks Windows runs by itself"),
            "register-scheduledtask" | "new-scheduledtask" | "set-scheduledtask" | "unregister-scheduledtask" | "disable-scheduledtask" | "register-scheduledjob" | "set-scheduledjob" | "unregister-scheduledjob" | "disable-scheduledjob" => {
                m(self, "change the tasks Windows runs by itself")
            }
            "crontab" if !has(l, &["-l"]) => m(self, "change the tasks this computer runs by itself"),
            "systemctl" | "launchctl" | "service" | "update-rc.d" if l.iter().any(|a| matches!(a.as_str(), "enable" | "disable" | "start" | "stop" | "restart" | "mask" | "load" | "unload" | "bootstrap")) => m(self, "change a system service"),
            "sc" if SC_CHANGES.contains(&s.as_str()) => service(self),
            "new-service" | "set-service" | "stop-service" | "start-service" | "remove-service" | "restart-service" | "suspend-service" => service(self),
            "net" | "net1" => match s.as_str() {
                "user" | "localgroup" | "group" if l.len() > 2 || has(l, &["/add", "/delete"]) => m(self, "change user accounts"),
                "stop" | "start" => service(self),
                "share" if l.iter().any(|a| a.contains('=')) => m(self, SHARES),
                _ => {}
            },
            "netsh" => {
                if text.contains("key=clear") {
                    self.hit(Category::Secrets, High, "read your saved Wi-Fi passwords", whole);
                } else if l.iter().any(|a| matches!(a.as_str(), "add" | "set" | "delete" | "reset" | "import")) {
                    m(self, "change network or firewall settings");
                }
            }
            "new-netfirewallrule" | "set-netfirewallrule" | "remove-netfirewallrule" | "disable-netfirewallrule" | "set-netfirewallprofile" | "ufw" | "iptables" | "nft" | "firewall-cmd" => m(self, "change the firewall"),
            "set-mppreference" | "add-mppreference" | "remove-mppreference" | "mpcmdrun" => h(self, "change or turn off the antivirus"),
            "new-localuser" | "set-localuser" | "remove-localuser" | "add-localgroupmember" | "remove-localgroupmember" | "useradd" | "usermod" | "userdel" | "passwd" | "chpasswd" | "groupadd" | "visudo" | "adduser" => m(self, "change user accounts"),
            "setx" => m(self, "change a permanent environment variable"),
            "bcdedit" | "bootcfg" | "vssadmin" | "wbadmin" | "clear-eventlog" | "manage-bde" | "reagentc" | "format" | "diskpart" | "fdisk" | "parted" | "format-volume" | "clear-disk" | "initialize-disk" | "remove-partition" => {
                if !(p == "vssadmin" && s == "list") {
                    h(self, "erase a disk, or change how this PC starts or keeps its backups");
                }
            }
            _ if p.starts_with("mkfs") => h(self, "erase a disk"),
            // What no undo brings back.
            "clear-recyclebin" if !has(l, &["-whatif"]) => self.hit(Category::Delete, High, "empty the Recycle Bin (what is in it cannot be brought back)", whole),
            "wsl" | "wslconfig" if has(l, &["--unregister", "/unregister", "/u"]) => self.hit(Category::Delete, High, "delete a Linux system on this PC with every file in it", whole),
            "vagrant" if s == "destroy" => self.hit(Category::Delete, Medium, A_WHOLE_VM, whole),
            "vboxmanage" if s == "unregistervm" && has(l, &["--delete", "--delete-all"]) => self.hit(Category::Delete, Medium, A_WHOLE_VM, whole),
            "multipass" if s == "purge" || (s == "delete" && has(l, &["-p", "--purge"])) => self.hit(Category::Delete, Medium, A_WHOLE_VM, whole),
            "limactl" | "colima" | "orb" | "orbctl" | "prlctl" | "tart" if matches!(s.as_str(), "delete" | "remove" | "rm") => self.hit(Category::Delete, Medium, A_WHOLE_VM, whole),
            "podman" if s == "machine" && has(l, &["rm", "reset"]) => self.hit(Category::Delete, Medium, A_WHOLE_VM, whole),
            "remove-vm" => self.hit(Category::Delete, Medium, A_WHOLE_VM, whole),
            "wevtutil" if matches!(s.as_str(), "cl" | "clear-log" | "sl") => h(self, "erase Windows' own event records"),
            "cipher" if l.iter().any(|a| a.starts_with("/w")) => h(self, "wipe deleted files so they cannot be recovered"),
            "shutdown" | "restart-computer" | "stop-computer" | "reboot" | "halt" | "poweroff" | "logoff" => m(self, "shut down or restart this PC"),
            "set-executionpolicy" if !text.contains("process") => m(self, "change which scripts PowerShell may run"),
            "wmic" if l.iter().any(|a| matches!(a.as_str(), "call" | "delete" | "uninstall")) && !own::named(&text) => m(self, "change Windows through its management tool"),
            "invoke-wmimethod" | "invoke-cimmethod" | "set-wmiinstance" | "remove-wmiobject" | "new-ciminstance" | "set-ciminstance" | "remove-ciminstance" => m(self, "change Windows through its management tool"),
            "new-smbshare" | "grant-smbshareaccess" => m(self, SHARES),
            "disable-computerrestore" | "disable-windowsoptionalfeature" | "uninstall-windowsfeature" | "uninstall-package" | "uninstall-module" | "remove-appxpackage" | "enable-psremoting" | "rename-computer" | "add-computer" => m(self, "change Windows features or installed programs"),
            _ => {}
        }
    }
}
