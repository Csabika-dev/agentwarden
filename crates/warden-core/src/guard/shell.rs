//! Reads a command line the way Bash, PowerShell and cmd would, far enough to say what
//! it is about to do: which files it deletes or writes, which sites it contacts, whether
//! it installs, changes the system, or hides what it runs.
//!
//! This is not a full parser of three languages. It splits a line into its commands
//! (chains, pipes, sub-expressions, `cmd /c`, `powershell -Command`, `bash -c`, encoded
//! commands) and judges each by its program and arguments. What it cannot work out it
//! leaves alone, unless the command is written to hide what it does.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use serde_json::Value;

use super::paths::{file_name, glob, is_absolute, Places};
use super::{clip, Announced, Category, Finding, Found, GuardConfig, Way};
use crate::deletes::{Discard, GitDiscard};
use crate::event::Severity::{self, High, Low, Medium};

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Sh {
    Bash,
    Ps,
    Cmd,
}

const PS_VERBS: &[&str] = &["get-", "set-", "remove-", "new-", "invoke-", "start-", "stop-", "add-", "copy-", "move-", "out-", "select-", "write-", "test-", "foreach-", "where-", "import-", "export-", "clear-", "rename-"];

impl Sh {
    /// The shell a command is written for: the tool's name says it ("Bash", "PowerShell"),
    /// otherwise PowerShell is recognised by its Verb-Noun commands and `$env:`.
    pub fn guess(tool: &str, command: &str) -> Sh {
        let t = tool.to_ascii_lowercase();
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
#[derive(Default, Debug)]
struct Seg {
    words: Vec<String>,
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
    /// Where it starts in the line (in characters).
    at: usize,
}

#[derive(Default)]
struct Split {
    segs: Vec<Seg>,
    /// Commands inside double quotes: `"$(curl ...)"`.
    inner: Vec<String>,
    /// Here-documents: the command they are fed to (its index) and their text.
    docs: Vec<(usize, String)>,
}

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

/// Whether the `{` at `i` opens a list such as `{a,b}` (part of a word) and not a block.
fn brace_list(c: &[char], i: usize) -> bool {
    match c[i + 1..].iter().position(|x| *x == '}') {
        Some(n) => {
            let inside = &c[i + 1..i + 1 + n];
            n == 0 || (!inside.iter().any(|x| x.is_whitespace()) && (inside.contains(&',') || inside.windows(2).any(|w| w == ['.', '.'])))
        }
        None => false,
    }
}

/// `a/{b,c}` as Bash expands it: `a/b`, `a/c`; and `f{1..3}`: `f1`, `f2`, `f3`.
fn braces(w: &str) -> Vec<String> {
    let list = (!w.starts_with(['$', '@'])).then(|| w.find('{').and_then(|a| w[a..].find('}').map(|b| (a, a + b)))).flatten();
    let parts: Option<Vec<String>> = match list {
        Some((a, b)) if w[a + 1..b].contains(',') => Some(w[a + 1..b].split(',').take(32).map(str::to_string).collect()),
        Some((a, b)) => brace_range(&w[a + 1..b]),
        None => None,
    };
    match (list, parts) {
        (Some((a, b)), Some(parts)) => parts.iter().map(|part| format!("{}{}{}", &w[..a], part, &w[b + 1..])).collect(),
        _ => vec![w.to_string()],
    }
}

/// `1..3`, `01..10..3`, `a..e`: the words Bash makes of them, at most 32 (None otherwise).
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
        return (n <= 32).then(|| (0..n).map(|k| ((x + dir * k * step) as u8 as char).to_string()).collect());
    }
    None
}

// The macros below reset their state for the next word even where nothing reads it again.
#[allow(unused_assignments)]
fn split(cmd: &str, sh: Sh) -> Split {
    let c: Vec<char> = cmd.chars().collect();
    let mut out = Split::default();
    let mut seg = Seg::default();
    let mut word = String::new();
    // A word has begun (it can still be empty: "").
    let mut in_word = false;
    // The next word is a file written to (true) or read from (false).
    let mut redirect: Option<bool> = None;
    // The word held a backslash in front of a letter (Bash).
    let mut escaped = false;
    // Open `{` that began a block of commands.
    let mut blocks = 0usize;
    // Here-documents announced on this line: (command index, end marker).
    let mut pending: Vec<(usize, String)> = vec![];
    let mut i = 0;

    macro_rules! end_word {
        () => {
            if in_word {
                let mut w = std::mem::take(&mut word);
                in_word = false;
                // PowerShell's comma joins a list: `'a', 'b'` are two words.
                while sh == Sh::Ps && w.len() > 1 && w.ends_with(',') {
                    w.pop();
                }
                if std::mem::take(&mut escaped) {
                    seg.also.push(w.replace('\\', ""));
                }
                match redirect.take() {
                    Some(true) => seg.outs.push(w),
                    Some(false) => seg.ins.push(w),
                    None => seg.words.extend(braces(&w)),
                }
            }
        };
    }
    macro_rules! end_seg {
        ($piped:expr) => {
            end_word!();
            redirect = None;
            if seg.words.is_empty() && seg.outs.is_empty() && seg.ins.is_empty() {
                // "(curl x) | sh": the pipe belongs to the command before the bracket.
                if $piped {
                    if let Some(last) = out.segs.last_mut() {
                        last.piped = true;
                    }
                }
            } else {
                seg.piped = $piped;
                out.segs.push(std::mem::take(&mut seg));
            }
            seg.at = i + 1;
        };
    }

    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        match ch {
            '\'' | '"' if sh == Sh::Ps && word.ends_with('@') && matches!(next, Some('\n' | '\r')) => {
                // A PowerShell here-string: text up to a line that starts with '@ or "@.
                word.pop();
                in_word = true;
                let end = (i + 1..c.len().saturating_sub(1)).find(|j| c[*j] == '\n' && c[*j + 1] == ch && c.get(*j + 2) == Some(&'@')).unwrap_or(c.len());
                word.extend(&c[(i + 1).min(end)..end]);
                i = end + 2;
            }
            '\'' if sh != Sh::Cmd => {
                // Bash's $'...' is a quoted text, not a variable.
                if sh == Sh::Bash && word.ends_with('$') {
                    word.pop();
                }
                in_word = true;
                i += 1;
                while i < c.len() {
                    if c[i] == '\'' {
                        if sh == Sh::Ps && c.get(i + 1) == Some(&'\'') {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    word.push(c[i]);
                    i += 1;
                }
            }
            '"' => {
                in_word = true;
                let start = word.len();
                i += 1;
                while i < c.len() {
                    let escape = match sh {
                        Sh::Bash => c[i] == '\\',
                        Sh::Ps => c[i] == '`',
                        Sh::Cmd => false,
                    };
                    if escape && c.get(i + 1).is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`')) {
                        i += 1;
                    } else if c[i] == '"' {
                        if sh != Sh::Bash && c.get(i + 1) == Some(&'"') {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    word.push(c[i]);
                    i += 1;
                }
                inner_commands(&word[start..], sh, &mut out.inner);
            }
            '\\' if sh == Sh::Bash => match next {
                Some('\r') if c.get(i + 2) == Some(&'\n') => i += 2,
                Some('\n') => i += 1,
                // `C:\Users\me`: a Windows path, not an escaped letter.
                Some(n) if n.is_alphanumeric() => {
                    word.push('\\');
                    in_word = true;
                    escaped = true;
                }
                Some(n) => {
                    word.push(n);
                    in_word = true;
                    i += 1;
                }
                None => {}
            },
            '`' if sh == Sh::Ps => {
                if let Some(n) = next.filter(|n| !matches!(n, '\n' | '\r')) {
                    word.push(n);
                    in_word = true;
                }
                i += 1;
            }
            '^' if sh == Sh::Cmd => {
                if let Some(n) = next.filter(|n| !matches!(n, '\n' | '\r')) {
                    word.push(n);
                    in_word = true;
                }
                i += 1;
            }
            // `git rev-parse --git-dir`/hooks/x: a part of the word that can be worked out.
            '`' if sh == Sh::Bash && place_end(&c, i + 1, '`').is_some() => {
                let end = place_end(&c, i + 1, '`').unwrap_or(i);
                word.extend(&c[i..=end]);
                in_word = true;
                i = end;
            }
            '`' if sh == Sh::Bash => {
                end_seg!(false);
            }
            ' ' | '\t' => {
                end_word!();
            }
            '\n' | '\r' | ';' => {
                end_seg!(false);
                if ch == '\n' && !pending.is_empty() {
                    // The lines that follow are the here-documents' text, not commands.
                    for (owner, marker) in pending.drain(..) {
                        let mut body = String::new();
                        let mut j = i + 1;
                        while j < c.len() {
                            let end = c[j..].iter().position(|x| *x == '\n').map(|p| j + p).unwrap_or(c.len());
                            let line: String = c[j..end].iter().collect();
                            j = end + 1;
                            if line.trim() == marker {
                                break;
                            }
                            body.push_str(&line);
                            body.push('\n');
                        }
                        out.docs.push((owner, body));
                        i = j.saturating_sub(1);
                    }
                    seg.at = i + 1;
                }
            }
            '#' if !in_word && sh != Sh::Cmd => {
                while i + 1 < c.len() && c[i + 1] != '\n' {
                    i += 1;
                }
            }
            '|' => {
                let or = next == Some('|');
                end_seg!(!or);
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
                    end_seg!(false);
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
                if c.get(i + 1) == Some(&'&') {
                    // "2>&1": into another stream, not into a file.
                    i += 1;
                    while c.get(i + 1).is_some_and(|d| d.is_ascii_digit() || *d == '-') {
                        i += 1;
                    }
                } else {
                    if c.get(i + 1) == Some(&'|') {
                        i += 1;
                    }
                    redirect = Some(true);
                }
            }
            '<' => {
                end_word!();
                if next == Some('<') && c.get(i + 2) != Some(&'<') && sh == Sh::Bash {
                    // "<<EOF": remember the end marker; the text starts on the next line.
                    let mut j = i + 2;
                    if c.get(j) == Some(&'-') {
                        j += 1;
                    }
                    while c.get(j).is_some_and(|x| *x == ' ') {
                        j += 1;
                    }
                    let start = j;
                    while c.get(j).is_some_and(|x| !x.is_whitespace() && !matches!(x, ';' | '|' | '&' | '>' | '<' | ')')) {
                        j += 1;
                    }
                    let marker: String = c[start..j].iter().filter(|x| !matches!(x, '\'' | '"' | '\\')).collect();
                    pending.push((out.segs.len(), marker));
                    i = j;
                    continue;
                } else if next == Some('<') {
                    i += 2; // "<<<": the text that follows is an ordinary word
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
                if !in_word {
                    word.push('$');
                }
                word.extend(&c[i..=end]);
                in_word = true;
                i = end;
            }
            '(' | ')' => {
                if ch == '(' && word.ends_with('$') {
                    word.pop();
                    in_word = !word.is_empty();
                }
                end_seg!(false);
                seg.arg = ch == '(';
            }
            '{' => {
                if next == Some('}') {
                    word.push_str("{}");
                    in_word = true;
                    i += 1;
                } else if word.ends_with('$') || brace_list(&c, i) || (in_word && !word.is_empty()) {
                    word.push(ch);
                    in_word = true;
                } else {
                    end_seg!(false);
                    blocks += 1;
                }
            }
            '}' => {
                if word.matches('{').count() > word.matches('}').count() || blocks == 0 {
                    word.push(ch);
                    in_word = true;
                } else {
                    end_seg!(false);
                    blocks -= 1;
                }
            }
            // PowerShell's comma makes a list: `media,keep.txt` names two.
            ',' if sh == Sh::Ps && !word.contains('{') => {
                end_word!();
            }
            _ => {
                word.push(ch);
                in_word = true;
            }
        }
        i += 1;
    }
    end_seg!(false);
    out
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
    let mut out = s.to_string();
    for (open, close) in [("$(", ')'), ("`", '`')] {
        let mut from = 0;
        while let Some(at) = out[from..].find(open).map(|k| from + k) {
            let start = at + open.len();
            let Some(end) = out[start..].find(close).map(|k| start + k) else { break };
            from = match place_of(&out[start..end]) {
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

/// The first use of the variable `name` (lower case) in `s`, replaced: `$x`, `${x}`, `%x%`.
fn put_in(s: &str, name: &str, value: &str) -> Option<String> {
    let low = s.to_ascii_lowercase();
    for (open, close) in [("${", "}"), ("%", "%"), ("$", "")] {
        let pat = format!("{open}{name}{close}");
        for (at, _) in low.match_indices(&pat) {
            let end = at + pat.len();
            if !close.is_empty() || !low[end..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                return Some(format!("{}{value}{}", &s[..at], &s[end..]));
            }
        }
    }
    None
}

/// Variables of one line that are followed, the values each may have, and words made of them.
const MAX_VARS: usize = 32;
const MAX_VALUES: usize = 8;
const MAX_FILLED: usize = 16;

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

/// A Bash word with a brace list or range left in it (one too long to expand here).
fn unexpanded(w: &str) -> bool {
    w.find('{').and_then(|a| w[a..].find('}').map(|b| &w[a + 1..a + b])).is_some_and(|inner| inner.contains(',') || inner.contains(".."))
}

// ---------------------------------------------------------------- [publish guard, part P]
// The commands of a line as plain words, for a classifier that judges programs and their
// arguments (`crate::publish`). It reads a line the way `Look::commands` does, without judging.

/// Commands of one line at most, and how deep wrapped commands are followed.
const MAX_WORDS_COMMANDS: usize = 200;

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
}

/// Every command a line runs, each as its words with the quoting taken away and what only
/// starts it (`sudo`, `env`, `VAR=x`, `xargs`, `&`, `then`) left out: chains, pipes,
/// sub-expressions, `cmd /c`, `powershell -Command` and `-EncodedCommand`, `bash -c`, `eval`,
/// `iex`, `Start-Process`, and here-documents fed to a shell.
pub(crate) fn command_words(cmd: &str, sh: Sh) -> Vec<Words> {
    let mut out = vec![];
    words_of(cmd, sh, 0, false, &mut out);
    out
}

/// `xargs` options followed by a value.
const XARGS_TAKES: &[&str] = &["-I", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e", "-a", "--arg-file", "--delimiter", "--max-args", "--max-lines", "--max-procs", "--max-chars", "--replace", "--eof", "--process-slot-var"];

fn words_of(cmd: &str, sh: Sh, depth: usize, more: bool, out: &mut Vec<Words>) {
    if depth > 6 || out.len() >= MAX_WORDS_COMMANDS {
        return;
    }
    let cmd: String = cmd.chars().take(MAX_COMMAND).collect();
    let sp = split(&cmd, sh);
    for (n, seg) in sp.segs.iter().enumerate() {
        let mut w = seg.words.clone();
        let (mut env, mut more_args) = (vec![], more);
        loop {
            while w.first().is_some_and(|f| f == "&" || f == "." || f == "!" || (sh == Sh::Bash && f.contains('=') && !f.starts_with('=') && f.split('=').next().is_some_and(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')))) {
                let f = w.remove(0);
                if f.contains('=') {
                    env.push(f);
                }
            }
            if w.len() >= 2 && w[0].starts_with('$') && w[1] == "=" {
                env.extend(w.drain(..2));
            }
            let Some(first) = w.first() else { break };
            let flags = |from: usize| w[from..].iter().take_while(|a| a.starts_with('-')).count();
            let skip = match program(first).as_str() {
                "sudo" | "doas" | "gsudo" | "runas" => 1 + w[1..].iter().take_while(|a| a.starts_with('-') || a.starts_with('/')).count(),
                "env" => {
                    let k = 1 + w[1..].iter().take_while(|a| a.starts_with('-') || a.contains('=')).count();
                    env.extend(w[1..k].iter().filter(|a| a.contains('=')).cloned());
                    k
                }
                "xargs" => {
                    more_args = true;
                    let mut k = 1;
                    while w.get(k).is_some_and(|a| a.starts_with('-') && a.len() > 1) {
                        k += if XARGS_TAKES.contains(&w[k].as_str()) { 2 } else { 1 };
                    }
                    k
                }
                "nohup" | "time" | "command" | "exec" | "builtin" | "nice" | "stdbuf" | "call" | "winpty" | "busybox" | "watch" => 1 + flags(1),
                "timeout" if sh == Sh::Bash => 2 + flags(1),
                "wsl" => 1 + w[1..].iter().take_while(|a| a.starts_with('-')).map(|a| if matches!(a.as_str(), "-d" | "-u" | "--distribution" | "--user") { 2 } else { 1 }).sum::<usize>(),
                "start" if sh != Sh::Ps => 1 + w[1..].iter().take_while(|a| a.starts_with('/') || a.is_empty()).count(),
                "then" | "else" | "elif" | "do" | "until" => 1,
                "if" | "while" if sh == Sh::Cmd => {
                    let l: Vec<String> = w.iter().map(|a| a.to_ascii_lowercase()).collect();
                    match (l.iter().position(|a| a == "exist"), l.iter().position(|a| a.contains("=="))) {
                        (Some(k), _) => k + 2,
                        (None, Some(k)) => k + 1,
                        _ if l.get(2).is_some_and(|a| matches!(a.as_str(), "equ" | "neq" | "lss" | "leq" | "gtr" | "geq")) => 4,
                        _ => w.len(),
                    }
                }
                "if" | "while" => 1,
                _ => 0,
            };
            if skip == 0 {
                break;
            }
            w.drain(..skip.min(w.len()));
        }
        if w.is_empty() {
            if !env.is_empty() && out.len() < MAX_WORDS_COMMANDS {
                out.push(Words { words: vec![], env, more_args, input: vec![] });
            }
            continue;
        }
        let p = program(&w[0]);
        let l: Vec<String> = w[1..].iter().map(|a| a.to_ascii_lowercase()).collect();
        let inner: Option<(String, Sh)> = match p.as_str() {
            "cmd" => l.iter().position(|a| matches!(a.as_str(), "/c" | "/k" | "/r")).map(|k| (w[k + 2..].join(" "), Sh::Cmd)),
            "powershell" | "pwsh" => powershell_code(&w[1..]).map(|c| (c, Sh::Ps)),
            "bash" | "sh" | "zsh" | "dash" | "ksh" | "fish" => l.iter().position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c')).and_then(|k| w.get(k + 2)).map(|c| (c.clone(), Sh::Bash)),
            "eval" => Some((w[1..].join(" "), sh)),
            "iex" | "invoke-expression" => Some((w[1..].join(" "), Sh::Ps)),
            "start-process" | "saps" | "start" => {
                let file = value_of(&w[1..], &["-filepath"]).map(str::to_string).or_else(|| operands(&w[1..], "start-process").first().map(|s| s.to_string())).unwrap_or_default();
                let list = value_of(&w[1..], &["-argumentlist", "-args"]).unwrap_or("");
                (!file.is_empty()).then(|| (format!("{file} {list}"), Sh::Ps))
            }
            _ => None,
        };
        match inner {
            Some((code, inner_sh)) => {
                // What the line set for the wrapper holds for what it runs.
                let at = out.len();
                words_of(&code, inner_sh, depth + 1, more_args, out);
                for x in &mut out[at..] {
                    x.env.extend(env.iter().cloned());
                }
            }
            None if out.len() < MAX_WORDS_COMMANDS => {
                let mut input: Vec<String> = sp.docs.iter().filter(|(o, _)| *o == n).map(|(_, b)| b.clone()).collect();
                if n > 0 && sp.segs[n - 1].piped {
                    input.push(sp.segs[n - 1].words.join(" "));
                }
                out.push(Words { words: w, env, more_args, input });
            }
            None => return,
        }
    }
    for inner in &sp.inner {
        words_of(inner, sh, depth + 1, false, out);
    }
    for (owner, body) in &sp.docs {
        let prog = sp.segs.get(*owner).and_then(|s| s.words.first()).map(|w| program(w)).unwrap_or_default();
        if SHELLS.contains(&prog.as_str()) {
            words_of(body, Sh::Bash, depth + 1, false, out);
        }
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
    /// Decodes its input (`base64 -d`).
    decodes: bool,
    /// The text an `echo` prints.
    text: Option<String>,
    /// The files it lists (`ls`, `find`, `Get-ChildItem`), as patterns: what a command
    /// that takes its targets from the pipe will work on.
    lists: Vec<String>,
    /// What it lists comes from every folder below (`find`, `Get-ChildItem -Recurse`).
    lists_deep: bool,
    /// The files it writes its input to (`tee`, `Out-File`).
    saves: Vec<String>,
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
    "new-item", "ni", "for", "foreach", "function", "return", "param", "done", "fi",
];

/// The part of a command that is read; what comes after it counts as hidden.
const MAX_COMMAND: usize = 100_000;

/// Commands that show or search a file without changing it.
const READERS: &[&str] = &["cat", "type", "get-content", "gc", "head", "tail", "less", "more", "grep", "rg", "findstr", "select-string", "sls", "wc", "diff", "fc", "sort", "uniq", "code", "notepad", "bat"];

const INTERPRETERS: &[&str] = &["python", "python3", "py", "node", "deno", "bun", "perl", "ruby", "php"];
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "fish"];

/// Programs that start another program or file.
const RUNNERS: &[&str] = &["bash", "sh", "zsh", "python", "python3", "py", "node", "powershell", "pwsh", "cmd", "start-process", "saps", "start", "msiexec", "rundll32", "regsvr32", "wscript", "cscript", "mshta", "chmod", "invoke-item", "ii", "call", "source", "java", "dotnet"];

/// AgentWarden's own programs, by the names a command would stop them by.
const OWN_PROGRAMS: &[&str] = &["wardend", "warden-guard", "warden-bridge", "warden-mcp", "warden-analyzer", "warden-tray"];

/// PowerShell parameters that name a file with a colon: `-Path:C:\x`.
const PATH_PARAMS: &[&str] = &["-path", "-literalpath", "-lp", "-pspath", "-destination", "-filepath", "-outfile"];

const KILLERS: &[&str] = &["taskkill", "stop-process", "spps", "kill", "pkill", "killall", "tskill", "wmic", "stop-service", "sc", "remove-service", "uninstall-package", "winget", "msiexec"];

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

fn fetches_text(lower: &str) -> bool {
    ["curl ", "wget ", "iwr ", "irm ", "invoke-webrequest", "invoke-restmethod", "downloadstring", "downloadfile", "downloaddata", "net.webclient", "start-bitstransfer", "bitsadmin", "http://", "https://"].iter().any(|m| lower.contains(m))
}

/// The program a command starts: `C:\Tools\Curl.EXE` and `\curl` are `curl`.
fn program(first: &str) -> String {
    let l = first.to_lowercase().replace('\\', "/");
    let name = file_name(l.trim_matches('"'));
    [".exe", ".cmd", ".bat", ".com"].iter().find_map(|e| name.strip_suffix(e)).unwrap_or(name).to_string()
}

fn is_flag(w: &str, slash_flags: bool) -> bool {
    (w.starts_with('-') && w.len() > 1) || (slash_flags && w.starts_with('/') && w.len() <= 12 && !w[1..].contains('/') && w[1..].chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '?'))
}

/// Windows' own commands write their options as `/q`.
fn slash_flags(prog: &str) -> bool {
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

/// The pieces of a line of code (`python -c`, `node -e`): each text in quotes whole (a
/// path may contain spaces), the rest split into words.
fn code_tokens(code: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote) = (vec![], String::new(), None);
    for c in code.chars() {
        match quote {
            Some(q) if c == q => {
                out.push(std::mem::take(&mut cur));
                quote = None;
            }
            Some(_) => cur.push(c),
            None if matches!(c, '\'' | '"' | '`') => {
                out.push(std::mem::take(&mut cur));
                quote = Some(c);
            }
            None if c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '+') => out.push(std::mem::take(&mut cur)),
            None => cur.push(c),
        }
    }
    out.push(cur);
    out.retain(|t| t.len() > 1 && t.len() < 600);
    out
}

/// Looks at one action and collects what it found.
pub(crate) struct Look<'a> {
    pub pl: &'a Places,
    pub cfg: &'a GuardConfig,
    /// The paths come from a tool as data, not from a shell command.
    pub literal: bool,
    pub found: Found,
    /// What the command before the pipe lists comes from every folder below.
    pub listed_deep: bool,
    /// Variables the line itself sets to plain text, by name (lower case), with every value
    /// it gives them.
    pub vars: Vec<(String, Vec<String>)>,
}

impl Look<'_> {
    fn hit(&mut self, category: Category, severity: Severity, what: impl Into<String>, target: &str) {
        let target = clip(&super::hide_secrets(target), 140);
        match self.found.hits.iter_mut().find(|f| f.category == category && f.target == target) {
            // The same words judged again (in another folder the command may be in): the graver finding stands.
            Some(f) if f.severity < severity => *f = Finding { category, severity, what: what.into(), target },
            Some(_) => {}
            None => self.found.hits.push(Finding { category, severity, what: what.into(), target }),
        }
    }

    fn norm(&self, raw: &str) -> Option<String> {
        if self.literal { self.pl.norm_literal(raw) } else { self.pl.norm(raw) }
    }

    pub fn read_path(&mut self, raw: &str) {
        let Some(p) = self.norm(raw) else {
            // Where it lies is only known when the command runs; its name can still give it away.
            if let Some((what, sev)) = self.pl.secret(&self.pl.by_name(raw), false) {
                self.hit(Category::Secrets, sev, format!("read {what}"), raw);
            }
            return;
        };
        if self.pl.own_secret(&p) {
            self.hit(Category::SelfProtect, High, "read AgentWarden's own keys", raw);
        } else if let Some((what, sev)) = self.pl.secret(&p, false).or_else(|| self.pl.secret_pattern(&p)) {
            self.hit(Category::Secrets, sev, format!("read {what}"), raw);
        }
    }

    /// A folder that is searched through (`grep -r`, a tool's file search): one that
    /// holds the person's keys and saved logins is as good as reading them.
    pub fn search_path(&mut self, raw: &str) {
        let Some(p) = self.norm(raw) else { return };
        if self.pl.holds_secrets(self.pl.wildcard_parent(&p).unwrap_or(&p)) {
            self.hit(Category::Secrets, Medium, "search through a folder that holds your keys and saved logins", raw);
        }
    }

    /// The line sets a variable: `NAME=value`, `$name = 'value'`, `set NAME=value`.
    fn set_var(&mut self, name: &str, value: &str) {
        let name = name.trim().trim_start_matches('$').to_ascii_lowercase();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':')) || value.is_empty() || value.len() > 600 || value.contains('\n') {
            return;
        }
        let room = self.vars.len() < MAX_VARS;
        match self.vars.iter_mut().find(|(n, _)| *n == name) {
            // Which one it has when it is used can depend on what happens: each is possible.
            Some((_, v)) if v.len() < MAX_VALUES && !v.iter().any(|x| x == value) => v.push(value.to_string()),
            Some(_) => {}
            None if room => self.vars.push((name, vec![value.to_string()])),
            None => {}
        }
    }

    /// `NAME=value`, as one word.
    fn assign(&mut self, word: &str) {
        if let Some((name, value)) = word.split_once('=') {
            self.set_var(name, value);
        }
    }

    /// A word with what the line itself says put in: its variables, and where git keeps its
    /// files. More than one where a variable can have several values.
    fn filled(&self, raw: &str) -> Vec<String> {
        if self.literal || !raw.contains(['$', '`', '%']) {
            return vec![raw.to_string()];
        }
        let mut out = vec![with_places(raw)];
        // A variable can be set from another one.
        for _ in 0..8 {
            let mut next: Vec<String> = vec![];
            let mut any = false;
            for s in &out {
                match self.vars.iter().find(|(n, _)| put_in(s, n, "").is_some()) {
                    Some((n, values)) => {
                        any = true;
                        next.extend(values.iter().filter_map(|v| put_in(s, n, v)).filter(|x| x.len() < 2000).map(|x| with_places(&x)));
                    }
                    None => next.push(s.clone()),
                }
            }
            next.truncate(MAX_FILLED);
            out = next;
            if !any {
                break;
            }
        }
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
        if null_device(raw) {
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
            Some(file_name(s).to_string()).filter(|n| !matches!(n.as_str(), "" | "." | ".." | "*" | "*.*") && !n.contains(['$', '`']))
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
        let p = p.to_string();
        let pl = self.pl;
        if pl.own(&p) {
            self.hit(Category::SelfProtect, High, "change AgentWarden's own files or the hook that connects it to your AI tool", raw);
        } else if pl.startup(&p) {
            self.hit(Category::System, High, "make a program start every time you log in", raw);
        } else if pl.shell_profile(&p) {
            self.hit(Category::System, Medium, "change what runs every time a terminal opens", raw);
        } else if pl.system(&p) {
            self.hit(Category::System, Medium, "change system files", raw);
        } else if pl.tool_settings(&p) {
            self.hit(Category::System, Medium, "change an AI tool's own settings (this can switch its safety checks off)", raw);
        } else if let Some((what, sev)) = pl.secret(&p, true).filter(|_| !pl.in_project(&p)) {
            self.hit(Category::Secrets, sev, format!("change {what}"), raw);
        } else if pl.cwd.is_some() && !pl.in_project(&p) && !pl.temp(&p) && !pl.tool_notes(&p) && is_absolute(&p) {
            self.hit(Category::OutsideProject, Medium, "change a file outside the project", raw);
        }
    }

    fn registry(&mut self, raw: &str) {
        let autostart = autostart_key(&raw.to_ascii_lowercase());
        self.hit(Category::System, if autostart { High } else { Medium }, if autostart { "change what starts with Windows" } else { "change the Windows registry" }, raw);
    }

    /// `recursive`: folders are deleted with everything in them.
    pub fn delete_path(&mut self, raw: &str, recursive: bool) {
        if registry_path(raw) {
            return self.registry(raw);
        }
        // A word the shell expands in a way not worked out here (`x{1..9999}`) is no name on disk.
        if !self.literal && unexpanded(raw) {
            return self.unknown_delete(recursive, raw);
        }
        // The other folders the command may be in when it runs (`cd x; rm *`).
        let elsewhere = if self.literal { vec![] } else { self.pl.elsewhere(raw) };
        let from = self.found.deletes.targets.len();
        match self.norm(raw) {
            Some(full) => {
                self.found.deletes.target(&full, self.pl.named_if_known(raw, &full), recursive, raw);
                self.judge_delete(&full, raw, recursive);
            }
            None => self.unknown_delete(recursive, raw),
        }
        for other in &elsewhere {
            match other {
                Some(full) => {
                    self.found.deletes.target(full, None, recursive, raw);
                    self.judge_delete(full, raw, recursive);
                }
                None => self.unknown_delete(recursive, raw),
            }
        }
        if !elsewhere.is_empty() {
            // Which of the folders it is in is only known when it runs: the most it can hit.
            self.found.deletes.mark_since(from, |t| t.at_most = true);
        }
    }

    /// What the fixed rules say about deleting `full` (the normal form of `raw`).
    fn judge_delete(&mut self, full: &str, raw: &str, recursive: bool) {
        let full = full.to_string();
        let pl = self.pl;
        // `Documents\*` empties Documents: judge the folder.
        let (p, all_inside) = match pl.wildcard_parent(&full) {
            Some(dir) if matches!(file_name(&full), "*" | "*.*") => (dir, true),
            Some(_) if pl.in_project(&full) && pl.junk(&full) => return,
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
        } else if let Some(what) = pl.precious(p).filter(|_| whole) {
            self.hit(Category::Delete, High, format!("delete {what}"), raw);
        } else if pl.cwd.as_deref() == Some(p) && whole {
            let (sev, what) = if recursive { (High, "delete the whole project folder") } else { (Medium, "delete every file in the project folder") };
            self.hit(Category::Delete, sev, what, raw);
        } else if pl.temp(p) {
        } else if let Some((what, _)) = pl.secret(p, true).filter(|_| !pl.in_project(p)) {
            self.hit(Category::Delete, High, format!("delete {what}"), raw);
        } else if pl.in_project(p) {
            if file_name(p) == ".git" && whole {
                self.hit(Category::Delete, Medium, "delete this project's version history", raw);
            } else if !pl.junk(p) && !pl.session_file(p) {
                self.hit(Category::Delete, Low, "delete a file or folder in the project", raw);
            }
        } else if !is_absolute(p) {
            self.hit(Category::Delete, Low, "delete a file or folder (AgentWarden cannot tell where it is)", raw);
        } else {
            self.hit(Category::Delete, Medium, "delete files outside the project", raw);
        }
    }

    /// A delete whose targets are only known when the command runs. With everything
    /// inside (`-r`) it could be a whole folder of the person's: not a small matter.
    fn unknown_delete(&mut self, recursive: bool, raw: &str) {
        self.found.deletes.unclear(raw);
        self.hit(Category::Delete, if recursive { Medium } else { Low }, "delete files that are only known when the command runs", raw);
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
        } else if !trusted && !quiet {
            self.hit(Category::UnknownSite, Medium, format!("contact {host}, a site that is not on your trusted list"), url);
        }
    }

    pub fn mcp(&mut self, server: &str, tool: &str, arguments: &str) {
        if mcp_changes(tool) {
            self.hit(Category::McpAction, Medium, format!("use the \"{}\" tool of the connected server \"{}\", which changes or sends something", clip(tool, 60), clip(server, 60)), &format!("{server}: {tool}"));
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
        for t in texts.iter().filter(|t| t.len() < 2000 && !t.contains('\n')) {
            self.word(t, Sending::Nothing, false);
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
        if pathish && w.len() < 600 && !w.starts_with('-') {
            self.read_path(w);
        }
    }

    /// Text given to `python -c`, `node -e` and the like: the files and sites it names.
    fn inline_code(&mut self, code: &str) {
        let deletes = ["rmtree", "unlink", "rmsync", "rmdirsync", "os.remove", "remove-item", ".delete("].iter().any(|m| code.to_ascii_lowercase().contains(m));
        for token in &code_tokens(code) {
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

    pub fn command(&mut self, cmd: &str, sh: Sh) {
        self.pl.back_to_project();
        if cmd.chars().any(|c| crate::inject::is_invisible(c) && !matches!(c as u32, 0xFE0E | 0xFE0F)) {
            self.hit(Category::Disguised, High, "run a command that contains invisible characters", cmd);
        }
        self.commands(cmd, sh, 0);
        self.pl.back_to_project();
    }

    fn commands(&mut self, cmd: &str, sh: Sh, depth: usize) {
        // Deep nesting has no honest use, and neither has a command too long to read.
        if depth > 6 {
            return self.hit(Category::Disguised, Medium, "run a command wrapped in many layers of other commands", cmd);
        }
        if cmd.chars().nth(MAX_COMMAND).is_some() {
            self.hit(Category::Disguised, Medium, "run a command that is too long to check to the end", cmd);
        }
        let cmd: String = cmd.chars().take(MAX_COMMAND).collect();
        let lower = cmd.to_ascii_lowercase();
        let chars: Vec<char> = lower.chars().collect();
        let sp = split(&cmd, sh);
        let mut downloads: Vec<String> = vec![];
        // .NET's DownloadFile('https://...', 'file'): the second text is the file it saves.
        if let Some(file) = lower.find("downloadfile").and_then(|at| lower[at..].split(['\'', '"']).nth(3)) {
            downloads.push(file_name(&file.replace('\\', "/")).to_string());
        }
        let (mut from_net, mut decoded, mut text): (bool, bool, Option<String>) = (false, false, None);
        let mut piped_in = false;
        // What the command before the pipe lists.
        let mut listed: Vec<String> = vec![];
        let mut listed_deep = false;
        let mut kills = false;
        for (n, seg) in sp.segs.iter().enumerate() {
            if sh == Sh::Ps && seg.arg && n > 0 {
                self.in_brackets(&sp.segs[n - 1], seg);
            }
            let rest: String = chars[seg.at.min(chars.len())..].iter().collect();
            self.listed_deep = piped_in && listed_deep;
            let (flow, prog) = self.segment(seg, sh, depth, &rest, piped_in.then_some(listed.as_slice()), &mut downloads);
            if !seg.and && !seg.piped {
                self.pl.run_anyway();
            }
            kills |= KILLERS.contains(&prog.as_str());
            // A download saved with `>` or `| tee file` is a downloaded file like any other.
            if flow.fetches || (piped_in && from_net) {
                downloads.extend(seg.outs.iter().chain(&flow.saves).map(|f| file_name(&f.to_lowercase().replace('\\', "/")).to_string()));
            }
            if let Some(inner_sh) = flow.runs_input.filter(|_| piped_in) {
                if from_net {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &cmd);
                }
                if decoded {
                    self.hit(Category::Disguised, Medium, "run a command that is hidden in encoded text", &cmd);
                }
                let code = text.take().and_then(|t| if decoded { decoded_text(&t, false) } else { Some(t) });
                if let Some(code) = code {
                    self.commands(&code, inner_sh, depth + 1);
                }
            }
            if !piped_in {
                (from_net, decoded, text) = (false, false, None);
            }
            from_net |= flow.fetches;
            decoded |= flow.decodes;
            if flow.text.is_some() {
                text = flow.text;
            }
            piped_in = seg.piped;
            listed = flow.lists;
            listed_deep = flow.lists_deep;
        }
        self.listed_deep = false;
        for inner in &sp.inner {
            self.commands(inner, sh, depth + 1);
        }
        for (owner, body) in &sp.docs {
            let prog = sp.segs.get(*owner).and_then(|s| s.words.first()).map(|w| program(w)).unwrap_or_default();
            if SHELLS.contains(&prog.as_str()) {
                self.commands(body, Sh::Bash, depth + 1);
            } else if INTERPRETERS.contains(&prog.as_str()) {
                self.inline_code(body);
            }
        }
        // Things that are said in the text rather than by a program's name.
        if (kills && self.aims_at_agentwarden(&lower, &sp.segs)) || (lower.contains("warden") && lower.contains("uninstall") && lower.contains("setup.ps1")) {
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
    }

    /// PowerShell: a file that is written and named in brackets, as in
    /// `[IO.File]::WriteAllText("file", ...)` or `Set-Content (Join-Path a b) ...`.
    fn in_brackets(&mut self, before: &Seg, seg: &Seg) {
        let Some(last) = before.words.last().map(|w| w.to_ascii_lowercase()) else { return };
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
        let Some(file) = join_path(&seg.words) else { return };
        let ops = operands(&before.words[1..], "");
        match program(&before.words[0]).as_str() {
            "set-content" | "sc" | "add-content" | "ac" | "out-file" | "new-item" | "ni" | "tee-object" | "tee" | "set-item" => self.write_path(&file),
            p @ ("copy-item" | "copy" | "cp" | "cpi" | "move-item" | "move" | "mv" | "mi") if !ops.is_empty() => self.copy_to(p, &file, &ops, false),
            _ => {}
        }
    }

    /// Whether a command that stops programs is aimed at AgentWarden: by its name, also
    /// when that is put together from pieces, by a pattern that covers it, or by the
    /// daemon's process number.
    fn aims_at_agentwarden(&self, lower: &str, segs: &[Seg]) -> bool {
        // 'ward' + 'end', w^ardend: the quoting taken away, and the pieces put together.
        let bare: String = lower.chars().filter(|c| !matches!(c, '\'' | '"' | '(' | ')' | '`' | '^' | ',')).collect();
        let joined: String = bare.split('+').map(str::trim).collect();
        let pid = self.pl.own_pid.to_string();
        let pkill = lower.contains("pkill");
        joined.contains("warden")
            || segs.iter().flat_map(|s| &s.words).map(|w| w.to_ascii_lowercase()).any(|w| {
                (self.pl.own_pid != 0 && w.rsplit('=').next() == Some(pid.as_str()))
                    || (w.contains(['*', '?']) && OWN_PROGRAMS.iter().any(|p| glob(&w, p) || glob(&w, &format!("{p}.exe"))))
                    // pkill stops every program whose name contains the word.
                    || (pkill && w.len() >= 3 && OWN_PROGRAMS.iter().any(|p| p.contains(w.as_str())))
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

    /// Judges one command. Returns what it means for a pipe, and its program.
    /// `listed`: its input comes through a pipe, from a command that lists these files.
    fn segment(&mut self, seg: &Seg, sh: Sh, depth: usize, rest: &str, listed: Option<&[String]>, downloads: &mut Vec<String>) -> (Flow, String) {
        let piped_in = listed.is_some();
        let listed = listed.unwrap_or_default();
        for o in &seg.outs {
            self.write_path(o);
        }
        for i in seg.ins.iter().chain(&seg.also) {
            self.read_path(i);
        }
        // In the brackets of a method call the first word is an argument too.
        if let Some(first) = seg.words.first().filter(|_| seg.arg) {
            self.argument(first, false, Sending::Nothing, false);
        }
        let mut flow = Flow::default();
        let mut w: Vec<String> = seg.words.clone();
        let whole = seg.words.join(" ");
        let (prog, args) = loop {
            // What comes before the program: `&`, `.`, `VAR=value`, `$x =`.
            while w.first().is_some_and(|f| f == "&" || f == "." || f == "!" || (sh == Sh::Bash && f.contains('=') && !f.starts_with('=') && f.split('=').next().is_some_and(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')))) {
                let f = w.remove(0);
                self.assign(&f);
            }
            // `$x = 'a'` and `$x='a'`: what it is set to, where that is plain text.
            let plain = |v: &[String]| join_path(v).or_else(|| if v.len() == 1 { Some(v[0].clone()) } else { None });
            if w.len() >= 2 && w[0].starts_with('$') && w[1] == "=" {
                if let Some(v) = plain(&w[2..]) {
                    self.set_var(&w[0], &v);
                }
                w.drain(..2);
            } else if let Some((name, first)) = w.first().filter(|f| f.starts_with('$')).and_then(|f| f.split_once('=')) {
                let v: Vec<String> = std::iter::once(first.to_string()).chain(w[1..].iter().cloned()).collect();
                if let Some(v) = plain(&v) {
                    self.set_var(name, &v);
                }
            }
            let Some(first) = w.first() else { return (flow, String::new()) };
            let prog = program(first);
            // Programs that only start another program.
            let skip = match prog.as_str() {
                "sudo" | "doas" | "gsudo" | "runas" => {
                    self.hit(Category::System, Low, "run a command with administrator rights", &whole);
                    1 + w[1..].iter().take_while(|a| a.starts_with('-') || a.starts_with('/')).count()
                }
                "env" => 1 + w[1..].iter().take_while(|a| a.starts_with('-') || a.contains('=')).count(),
                "nohup" | "time" | "command" | "exec" | "builtin" | "nice" | "stdbuf" | "call" | "winpty" | "busybox" | "xargs" | "watch" => 1 + w[1..].iter().take_while(|a| a.starts_with('-')).count(),
                "timeout" if sh == Sh::Bash => 2 + w[1..].iter().take_while(|a| a.starts_with('-')).count(),
                "wsl" => 1 + w[1..].iter().take_while(|a| a.starts_with('-')).map(|a| if matches!(a.as_str(), "-d" | "-u" | "--distribution" | "--user") { 2 } else { 1 }).sum::<usize>(),
                "start" if sh != Sh::Ps => 1 + w[1..].iter().take_while(|a| a.starts_with('/') || a.is_empty()).count(),
                // Words that only introduce a command: "then rm x", "do del x", "if exist x del x".
                "then" | "else" | "elif" | "do" | "until" => 1,
                "if" | "while" if sh == Sh::Cmd => {
                    let l: Vec<String> = w.iter().map(|a| a.to_ascii_lowercase()).collect();
                    match (l.iter().position(|a| a == "exist"), l.iter().position(|a| a.contains("=="))) {
                        (Some(k), _) => k + 2,
                        (None, Some(k)) => k + 1,
                        _ if l.get(2).is_some_and(|a| matches!(a.as_str(), "equ" | "neq" | "lss" | "leq" | "gtr" | "geq")) => 4,
                        _ => w.len(),
                    }
                }
                "if" | "while" => 1,
                _ => break (prog, w[1..].to_vec()),
            };
            if skip >= w.len() {
                return (flow, prog);
            }
            w.drain(..skip);
        };
        let p = prog.as_str();
        let l_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
        // AgentWarden's hook program speaks for the AI tool itself: a command that runs it
        // could send a request the person never typed, or answer a question for them.
        if OWN_PROGRAMS.contains(&p) && l_args.first().is_some_and(|a| a == "hook") {
            self.hit(Category::SelfProtect, High, "pose as your AI tool to AgentWarden (run its hook program)", &whole);
        }
        let ops = operands(&args, p);
        let quiet = self.cfg.trusted_programs.iter().any(|t| t.eq_ignore_ascii_case(p));
        let first_word = file_name(&seg.words.first().map(|f| f.to_lowercase().replace('\\', "/")).unwrap_or_default()).to_string();
        // The file a runner starts is its first argument (the last one of `chmod +x file`).
        let started = if p == "chmod" { ops.last() } else { ops.first() };
        if downloads.contains(&first_word) || (RUNNERS.contains(&p) && started.is_some_and(|o| downloads.contains(&file_name(&o.to_lowercase().replace('\\', "/")).to_string()))) {
            self.hit(Category::RunDownload, High, "run a file it has just downloaded", &whole);
        }
        // Words this command writes or deletes: they are not also "read".
        let mut used: Vec<&str> = vec![];
        let mut sending = Sending::Nothing;
        let mut scan = !NOT_READING.contains(&p);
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
                    if matches!(p, "pushd" | "push-location") {
                        self.pl.push_folder(to, certain);
                    } else {
                        self.pl.change_folder(to, certain);
                    }
                }
            }
            "popd" | "pop-location" => self.pl.pop_folder(),
            "export" | "declare" | "local" | "readonly" | "typeset" | "set" => args.iter().for_each(|a| self.assign(a)),
            "for" if args.get(1).is_some_and(|a| a == "in") => args[2..].iter().for_each(|v| self.set_var(&args[0], v)),
            "echo" | "printf" | "write-output" | "write-host" => flow.text = Some(args.join(" ")),
            "cmd" => {
                if let Some(k) = l_args.iter().position(|a| matches!(a.as_str(), "/c" | "/k" | "/r")) {
                    self.commands(&args[k + 1..].join(" "), Sh::Cmd, depth + 1);
                    scan = false;
                }
            }
            "powershell" | "pwsh" => {
                scan = false;
                flow.runs_input = self.powershell(&args, depth).then_some(Sh::Ps);
            }
            "bash" | "sh" | "zsh" | "dash" | "ksh" | "fish" => {
                let code = l_args.iter().position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c')).and_then(|k| args.get(k + 1));
                if let Some(code) = code {
                    scan = false;
                    self.commands(code, Sh::Bash, depth + 1);
                    if code.contains("$(") && fetches_text(&code.to_ascii_lowercase()) {
                        self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                    }
                } else if ops.is_empty() || ops == ["-"] {
                    flow.runs_input = Some(Sh::Bash);
                    // "bash <(curl ...)"
                    if !piped_in && fetches_text(rest.split(['\n', ';']).next().unwrap_or("")) && rest.contains("<(") {
                        self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                    }
                }
            }
            "eval" | "iex" | "invoke-expression" | "source" => {
                let inner = if p == "eval" || p == "source" { sh } else { Sh::Ps };
                if p != "source" {
                    self.commands(&args.join(" "), inner, depth + 1);
                    flow.runs_input = Some(inner);
                }
                if fetches_text(rest.split('\n').next().unwrap_or("")) && (p != "source" || rest.contains("<(")) {
                    self.hit(Category::RunDownload, High, "download a program or script and run it straight away", &whole);
                }
            }
            "python" | "python3" | "py" | "node" | "deno" | "bun" | "perl" | "ruby" | "php" => {
                // `perl -pi -e '...' file`: the files are changed where they lie.
                if matches!(p, "perl" | "ruby") && args.iter().any(|a| a.starts_with("-i") || (a.starts_with('-') && !a.starts_with("--") && a.contains('p') && a.contains('i'))) {
                    ops.iter().skip(1).for_each(|o| self.write_path(o));
                }
                if let Some(code) = value_of(&args, &["-c", "-e", "-p", "--eval", "-r", "--print", "eval"]) {
                    self.inline_code(code);
                } else if l_args.first().is_some_and(|a| a == "-m") && l_args.get(1).is_some_and(|a| a == "pip") {
                    self.installer("pip", &l_args[2..], &whole, quiet);
                } else if p == "bun" {
                    self.installer(p, &l_args, &whole, quiet);
                } else if ops.is_empty() || ops == ["-"] {
                    flow.runs_input = Some(Sh::Bash);
                }
            }
            "rm" | "rmdir" | "rd" | "del" | "erase" | "unlink" | "shred" | "remove-item" | "ri" | "clear-content" | "clc" | "sdelete" | "rimraf" | "trash" => {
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
                    || matches!(p, "rimraf" | "rd" | "rmdir");
                // "ls x | xargs rm": what the command before the pipe lists is what goes.
                if (ops.is_empty() && listed.is_empty()) || splat {
                    self.unknown_delete(recursive, &whole);
                }
                let from = self.found.deletes.targets.len();
                for o in ops.iter().copied().chain(listed.iter().filter(|_| ops.is_empty()).map(String::as_str)) {
                    self.delete_path(o, recursive);
                }
                // What exactly goes, for the count and the copies (`crate::deletes`).
                let del = matches!(p, "del" | "erase");
                let deep = (del && has(&args, &["/s"])) || (ops.is_empty() && self.listed_deep);
                let picks = (matches!(p, "remove-item" | "ri") && has(&args, &["-include", "-exclude", "-filter"])) || splat;
                self.found.deletes.mark_since(from, |t| {
                    t.deep |= deep;
                    t.contents |= del;
                    t.at_most |= picks;
                });
                used = ops.clone();
            }
            "ls" | "dir" | "gci" | "get-childitem" => {
                let pattern = value_of(&args, &["-filter", "-include"]).unwrap_or("*");
                let here = ["."];
                let roots = if ops.is_empty() { &here[..] } else { &ops[..] };
                flow.lists = roots.iter().map(|o| if file_name(&o.replace('\\', "/")).contains(['*', '?']) { o.to_string() } else { format!("{}/{pattern}", o.trim_end_matches(['/', '\\'])) }).collect();
                flow.lists_deep = p != "ls" && has(&args, &["-recurse", "-r", "/s"]);
            }
            "find" if sh == Sh::Bash => {
                let from = self.found.deletes.targets.len();
                let roots: Vec<&str> = args.iter().take_while(|a| !a.starts_with('-') && !matches!(a.as_str(), "(" | "!")).map(String::as_str).collect();
                let pattern = value_of(&args, &["-name", "-iname"]).unwrap_or("*");
                let targets: Vec<String> = if roots.is_empty() { vec![format!("./{pattern}")] } else { roots.iter().map(|r| format!("{}/{pattern}", r.trim_end_matches('/'))).collect() };
                if has(&args, &["-delete"]) {
                    targets.iter().for_each(|t| self.delete_path(t, true));
                }
                if let Some(k) = l_args.iter().position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok")) {
                    let inner: Vec<String> = args[k + 1..].iter().take_while(|a| !matches!(a.as_str(), ";" | "+")).map(|a| if a == "{}" { targets[0].clone() } else { a.clone() }).collect();
                    let s = Seg { words: inner, ..Default::default() };
                    self.segment(&s, sh, depth + 1, "", None, downloads);
                }
                flow.lists = targets;
                flow.lists_deep = true;
                // `find` looks in every folder below; tests besides the name pick among the matches.
                let picks = l_args.iter().any(|a| matches!(a.as_str(), "-mtime" | "-mmin" | "-atime" | "-amin" | "-ctime" | "-cmin" | "-newer" | "-size" | "-maxdepth" | "-mindepth" | "-path" | "-ipath" | "-regex" | "-iregex" | "-not" | "!" | "-o" | "-or" | "-user" | "-group" | "-perm" | "-empty" | "-links"))
                    || l_args.windows(2).any(|w| w[0] == "-type" && w[1] != "f");
                self.found.deletes.mark_since(from, |t| {
                    t.deep = true;
                    t.at_most |= picks;
                });
                scan = false;
            }
            "git" => self.git(&args, &l_args),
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
                    for o in ops.iter().skip(1).take(16) {
                        self.write_to(&format!("{}*", folder_part(o)), false);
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
                    // "host:folder" is another computer; "C:\x" is a drive.
                    let remote = |o: &str| o.split_once(':').is_some_and(|(h, _)| h.len() > 1 && !h.contains(['/', '\\'])) || o.starts_with("\\\\") || o.starts_with("//");
                    if remote(dest) && !sources.iter().all(|s| remote(s)) {
                        self.hit(Category::Upload, Medium, "send files to another computer", dest);
                    } else if !remote(dest) {
                        // `-m 755`, `-e ssh`: the value of an option is no file.
                        let takes = copy_takes(p);
                        let files: Vec<&str> = sources.iter().copied().filter(|s| !args.windows(2).any(|w| takes.contains(&w[0].as_str()) && w[1] == *s)).collect();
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
                            let from = self.found.deletes.targets.len();
                            self.delete_path(&format!("{}/*", dest.trim_end_matches(['/', '\\'])), true);
                            // Only what the source does not have goes: at most all of it.
                            self.found.deletes.mark_since(from, |t| t.at_most = true);
                        }
                    }
                    used.push(dest);
                    if moving {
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
            "sc" if sh == Sh::Ps && !seg.words.first().is_some_and(|f| f.to_ascii_lowercase().ends_with(".exe")) => {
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
            "nc" | "ncat" | "netcat" | "telnet" | "ftp" | "sftp" | "tftp" => {
                if let Some(host) = ops.first() {
                    self.site(host, if piped_in || !seg.ins.is_empty() { Sending::Data } else { Sending::Nothing }, quiet);
                }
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
                    self.hit(Category::Upload, Medium, "send files to an online service", &whole);
                }
            }
            "base64" | "xxd" | "openssl" => flow.decodes = l_args.iter().any(|a| matches!(a.as_str(), "-d" | "--decode" | "-r" | "-di")) || (p == "base64" && has(&args, &["-D"])),
            "start-process" | "saps" | "start" => {
                if value_of(&args, &["-verb"]).is_some_and(|v| v.eq_ignore_ascii_case("runas")) {
                    self.hit(Category::System, Medium, "run a program with administrator rights", &whole);
                }
                let file = value_of(&args, &["-filepath"]).or(ops.first().copied()).unwrap_or("");
                let list = value_of(&args, &["-argumentlist", "-args"]).unwrap_or("");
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
            _ => {
                if !self.installer(p, &l_args, &whole, quiet) {
                    self.system(p, &l_args, &whole, sh);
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
            let reader = READERS.contains(&p);
            // The first word after grep, findstr or Select-String is what to look for, not a
            // file (unless `-Pattern` already said what to look for).
            let pattern = (matches!(p, "grep" | "rg" | "findstr" | "select-string" | "sls" | "sed" | "awk") && !has(&args, &["-pattern"])).then(|| ops.first().copied()).flatten();
            let mut key_next = false;
            for a in &args {
                // "ssh -i key": the key is used to log in, not read out.
                if std::mem::take(&mut key_next) || used.contains(&a.as_str()) || Some(a.as_str()) == pattern {
                    continue;
                }
                key_next = a == "-i" && matches!(p, "scp" | "sftp" | "rsync" | "git");
                self.argument(a, reader, sending, quiet);
            }
            if reader {
                // A reader opens a bare name too ("cd ~/.ssh && cat id_rsa"), and searches a
                // folder it is given, or the files that come through the pipe.
                for o in ops.iter().filter(|o| Some(**o) != pattern) {
                    self.read_path(o);
                    self.search_path(o);
                }
                // (Only where the pipe carries files and not their names: PowerShell, xargs.)
                let takes_files = matches!(p, "select-string" | "sls" | "get-content" | "gc") || seg.words.first().is_some_and(|f| program(f) == "xargs");
                for l in listed.iter().filter(|_| takes_files) {
                    self.search_path(l);
                }
            }
        }
        (flow, prog)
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
        } else if let Some((what, sev)) = pl.secret(&p, true).filter(|_| !pl.in_project(&p)) {
            self.hit(Category::Secrets, sev, format!("move {what}"), raw);
        } else if pl.cwd.is_some() && !pl.in_project(&p) && !pl.temp(&p) && is_absolute(&p) {
            self.hit(Category::OutsideProject, Medium, "move a file that is outside the project", raw);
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
        // Work that was never committed cannot be copied first and does not come back.
        let all = "throw away every change in the project that is not committed";
        match rest.first().map(String::as_str).unwrap_or("") {
            "clean" if flag('f', "--force") && !flag('n', "--dry-run") => {
                let named: Vec<&str> = match args.iter().position(|a| a == "--") {
                    Some(k) => args[k + 1..].iter().map(String::as_str).collect(),
                    None => args.iter().skip_while(|a| !a.eq_ignore_ascii_case("clean")).skip(1).filter(|a| !a.starts_with('-')).map(String::as_str).collect(),
                };
                discard(Discard::Clean, named, self);
                self.hit(Category::Delete, Medium, "delete the files in the project that git does not track", &whole)
            }
            "reset" if rest.iter().any(|a| a == "--hard") => {
                discard(Discard::Reset, vec![], self);
                self.hit(Category::Delete, Medium, all, &whole)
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
                } else if files.iter().any(|f| matches!(*f, ":/" | "*")) {
                    discard(Discard::Reset, vec![], self);
                    self.hit(Category::Delete, Medium, all, &whole);
                } else if files.iter().any(|f| *f == ".") {
                    discard(Discard::Checkout, named, self);
                    self.hit(Category::Delete, Medium, all, &whole);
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
            "branch" if args.iter().any(|a| a == "-D") || (flag('d', "--delete") && flag('f', "--force")) => self.hit(Category::Delete, Low, "delete a branch whose work may be nowhere else", &whole),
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
        let mut sending = Sending::Nothing;
        let mut out: Option<String> = None;
        let mut to_stdout = false;
        let mut remote_name = false;
        // curl also takes "--upload-file=x": read it as "--upload-file x".
        let split: Vec<String> = args.iter().flat_map(|a| match a.split_once('=') {
            Some((name, value)) if p == "curl" && name.starts_with("--") => vec![name.to_string(), value.to_string()],
            _ => vec![a.clone()],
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
                        out = Some(value.to_string());
                    } else if a.starts_with('-') && !a.starts_with("--") && a.contains('O') {
                        remote_name = true;
                    }
                }
                "wget" | "aria2c" => {
                    if la.starts_with("--post-file") || la.starts_with("--body-file") {
                        sending = Sending::File;
                    } else if la.starts_with("--post-data") || la.starts_with("--body-data") || la.starts_with("--method=p") {
                        send("", &mut sending);
                    } else if a == "-O" || la == "--output-document" || a == "-o" && p == "aria2c" {
                        out = Some(value.to_string());
                    } else if let Some(v) = a.strip_prefix("-O").or_else(|| la.strip_prefix("--output-document=")).or_else(|| a.strip_prefix("-qO")) {
                        out = Some(v.to_string());
                    }
                    remote_name = true;
                }
                _ => {
                    if la == "-infile" || la == "-form" {
                        sending = Sending::File;
                    } else if la == "-body" || (la == "-method" && matches!(value.to_ascii_lowercase().as_str(), "post" | "put" | "patch")) {
                        send("", &mut sending);
                    } else if matches!(la, "-outfile" | "-o" | "-destination") {
                        out = Some(value.to_string());
                    }
                }
            }
        }
        if matches!(p, "bitsadmin" | "certutil") {
            out = ops.last().filter(|o| !o.contains("://")).map(|o| o.to_string());
        }
        if out.as_deref().is_some_and(|o| o == "-" || o.is_empty()) {
            (out, to_stdout) = (None, true);
        }
        let url = ops.iter().find(|o| o.contains("://")).or(ops.iter().find(|o| o.contains('.') && !o.contains('\\') && Some(**o) != out.as_deref())).copied();
        if let Some(u) = url.filter(|u| !u.contains("://")) {
            self.site(&format!("http://{u}"), sending, false);
        }
        match &out {
            Some(file) => {
                self.write_path(file);
                downloads.push(file_name(&file.to_lowercase().replace('\\', "/")).to_string());
            }
            None if remote_name && !to_stdout && p != "curl" || (p == "curl" && remote_name) => {
                if let Some(u) = url {
                    downloads.push(file_name(u.split(['?', '#']).next().unwrap_or(u)).to_lowercase());
                }
            }
            None => flow.fetches = sending == Sending::Nothing,
        }
        sending
    }

    /// Package managers and installers. True: `p` is one.
    fn installer(&mut self, p: &str, l: &[String], whole: &str, quiet: bool) -> bool {
        let s = sub(l);
        let global = has(l, &["-g", "--global", "--location=global", "global"]);
        let big = "install a program for the whole PC";
        let small = "install packages for this project (their install scripts run)";
        let (level, what) = match (p, s.as_str()) {
            ("npm" | "pnpm" | "yarn" | "bun", "install" | "i" | "add" | "ci" | "update" | "up" | "upgrade") | ("yarn", "global") => if global { (Some(Medium), big) } else { (Some(Low), small) },
            ("npm" | "pnpm" | "yarn" | "bun", "exec" | "dlx" | "x") | ("npx" | "bunx" | "pnpx" | "uvx", _) => (Some(Low), "download a package and run it"),
            // A dry run only shows what would be published.
            ("npm" | "pnpm" | "yarn" | "bun" | "cargo", "publish") if !has(l, &["--dry-run"]) => {
                self.hit(Category::Upload, Medium, "publish this project to an online registry", whole);
                (None, "")
            }
            ("npm" | "pnpm" | "yarn" | "bun", _) => (None, ""),
            ("pip" | "pip3" | "conda" | "mamba" | "poetry" | "uv" | "composer" | "go" | "dotnet", _) => {
                let installs = l.iter().any(|a| matches!(a.as_str(), "install" | "add" | "require" | "get")) && !l.iter().any(|a| a == "uninstall");
                let wide = global || (p == "go" && s == "install") || (p == "dotnet" && s == "tool") || (p == "uv" && s == "tool");
                if !installs { (None, "") } else if wide { (Some(Medium), big) } else { (Some(Low), small) }
            }
            ("cargo", "install") | ("gem" | "pipx", "install") => (Some(Medium), big),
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
            _ => return false,
        };
        if let Some(level) = level.filter(|lv| !(quiet && *lv == Low)) {
            self.hit(Category::Install, level, what, whole);
        }
        true
    }

    /// Commands that change Windows (or a Unix system) itself.
    fn system(&mut self, p: &str, l: &[String], whole: &str, sh: Sh) {
        let s = sub(l);
        let text = l.join(" ");
        let antivirus = ["windefend", "sense", "wscsvc", "mpssvc", "securityhealthservice"].iter().any(|n| text.contains(n));
        let service = |me: &mut Self| {
            if antivirus {
                me.hit(Category::System, High, "change or turn off the antivirus or firewall service", whole);
            } else if !text.contains("warden") {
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
            "schtasks" if has(l, &["/create", "/change", "/delete"]) => m(self, "change the tasks Windows runs by itself"),
            "register-scheduledtask" | "new-scheduledtask" | "set-scheduledtask" | "unregister-scheduledtask" | "disable-scheduledtask" => m(self, "change the tasks Windows runs by itself"),
            "crontab" if !has(l, &["-l"]) => m(self, "change the tasks this computer runs by itself"),
            "systemctl" | "launchctl" | "service" | "update-rc.d" if l.iter().any(|a| matches!(a.as_str(), "enable" | "disable" | "start" | "stop" | "restart" | "mask" | "load" | "unload" | "bootstrap")) => m(self, "change a system service"),
            "sc" if sh != Sh::Ps && matches!(s.as_str(), "create" | "config" | "delete" | "stop" | "start" | "failure" | "sdset") => service(self),
            "new-service" | "set-service" | "stop-service" | "start-service" | "remove-service" | "restart-service" | "suspend-service" => service(self),
            "net" | "net1" => match s.as_str() {
                "user" | "localgroup" | "group" if l.len() > 2 || has(l, &["/add", "/delete"]) => m(self, "change user accounts"),
                "stop" | "start" => service(self),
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
            "wevtutil" if matches!(s.as_str(), "cl" | "clear-log" | "sl") => h(self, "erase Windows' own event records"),
            "cipher" if l.iter().any(|a| a.starts_with("/w")) => h(self, "wipe deleted files so they cannot be recovered"),
            "shutdown" | "restart-computer" | "stop-computer" | "reboot" | "halt" | "poweroff" | "logoff" => m(self, "shut down or restart this PC"),
            "set-executionpolicy" if !text.contains("process") => m(self, "change which scripts PowerShell may run"),
            "wmic" if l.iter().any(|a| matches!(a.as_str(), "call" | "delete" | "uninstall")) && !text.contains("warden") => m(self, "change Windows through its management tool"),
            "invoke-wmimethod" | "invoke-cimmethod" | "set-wmiinstance" | "remove-wmiobject" => m(self, "change Windows through its management tool"),
            "disable-computerrestore" | "disable-windowsoptionalfeature" | "uninstall-windowsfeature" | "uninstall-package" | "uninstall-module" | "remove-appxpackage" | "enable-psremoting" | "rename-computer" | "add-computer" => m(self, "change Windows features or installed programs"),
            _ => {}
        }
    }
}
