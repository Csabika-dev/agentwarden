//! Commands in brackets: `$(...)`, backticks, `<(...)`, PowerShell's `(...)`. The command such a
//! bracket stands in goes on behind it: `cat $(ls *.md) notes.txt`. Its words are kept here until
//! the bracket ends, and what the bracket prints is put in where its own words say it.
use std::collections::HashMap;

use super::super::vars::{assignment, Mark};
use super::{printed, program, Seg, Sh};

/// How much of a bracket's text stays in the word it stands in, and the longest output worked out.
const MAX_TEXT: usize = 300;
/// How far the end of a command in quotes is looked for, and how many quotes in quotes.
const MAX_QUOTED: usize = 20_000;
const MAX_QUOTES: usize = 12;

/// A bracket that is open, and the commands read in it.
#[derive(Default)]
pub(super) struct Open {
    /// The variable that gets what is in it, and whether the words in it are the values themselves.
    pub fills: Option<String>,
    pub listing: bool,
    /// `for f in $(...) x`: the words behind it are values, too.
    pub in_loop: bool,
    /// The command it stands in: where that begins among the commands of the line.
    pub of: Option<usize>,
    /// A backtick opened it.
    pub tick: bool,
    /// `case` whose `esac` is still to come: there a `)` ends a pattern, and no bracket.
    pub cases: usize,
    /// The commands read in it, not those in brackets of their own: how many, the last one (none:
    /// it ended with a bracket itself), and whether each gives what it prints to the next.
    pub count: usize,
    pub last: Option<usize>,
    pub apart: bool,
    /// The command that goes on behind it.
    pub waits: Option<Box<Waits>>,
}

/// A command that waits for a bracket to end, with the word it is in the middle of.
pub(super) struct Waits {
    pub seg: Seg,
    pub word: String,
    pub mark: Mark,
    pub quoted: Vec<(usize, usize)>,
    pub in_word: bool,
    pub redirect: Option<bool>,
    pub escaped: bool,
    pub braces: i32,
    /// Where the text in the bracket begins, and what the shell puts in its place.
    pub from: usize,
    pub gives: Gives,
}

/// What stands in the word where the bracket was.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Gives {
    /// What the command in it prints.
    Output,
    /// `<(...)`: the name of a file the shell makes up.
    File,
    /// `$x.Replace('a', 'b')`: a part of the word as it is written.
    Call,
}

impl Open {
    /// What the bracket prints, where the words of the one command in it say it.
    pub fn says(&self, segs: &[Seg]) -> Option<(String, Mark)> {
        prints(&segs[self.last.filter(|_| self.count == 1)?])
    }

    /// One more command was read in it. `goes_on`: the rest of the one counted last.
    pub fn read(&mut self, at: usize, goes_on: bool, segs: &[Seg]) {
        if !goes_on {
            self.apart |= self.count > 0 && !self.last.is_some_and(|k| segs[k].piped);
            self.count += 1;
        }
        self.last = Some(at);
    }
}

/// The text a bracket leaves in its word when what it prints is not known.
pub(super) fn source(inner: &[char], gives: Gives) -> String {
    match gives {
        Gives::File => "/dev/fd/63".to_string(),
        _ => {
            let text: String = inner.iter().take(MAX_TEXT).collect();
            format!("{}({text})", if gives == Gives::Output { "$" } else { "" })
        }
    }
}

/// What a command prints that only prints what it is given: `echo id_rsa`, `which rm`.
fn prints(seg: &Seg) -> Option<(String, Mark)> {
    if !seg.ins.is_empty() || !seg.outs.iter().all(|o| o == "/dev/null") {
        return None;
    }
    let (first, args) = seg.words.split_first()?;
    let place = |name: Option<&String>| name.map(|n| if n.contains('/') { n.clone() } else { format!("/usr/bin/{n}") });
    let option = |letters: &[&str]| args.first().is_some_and(|a| letters.contains(&a.as_str()));
    let text = match program(first).as_str() {
        "printf" if option(&["-v"]) => return None,
        p @ ("echo" | "printf") => printed(p, args)?,
        "which" => place(args.iter().find(|a| !a.starts_with('-')))?,
        "command" if option(&["-v"]) => place(args.get(1))?,
        "type" if option(&["-p", "-P"]) => place(args.get(1))?,
        "true" | ":" => String::new(),
        "realpath" | "readlink" => args.iter().find(|a| !a.starts_with('-'))?.clone(),
        // (`dirname "$0"`: what is in front of the last name must stand there.)
        "dirname" => args.first()?.rsplit_once('/').filter(|(dir, name)| !dir.is_empty() && !name.is_empty() && !name.contains(['$', '`']))?.0.to_string(),
        _ => return None,
    };
    let text = text.trim_end_matches('\n');
    let mark = seg.marks.iter().skip(1).fold(Mark::default(), |a, m| Mark { bare: a.bare | m.bare, quoted: a.quoted | m.quoted, plain: a.plain | m.plain, text: false });
    (text.len() <= MAX_TEXT).then(|| (text.to_string(), mark))
}

/// The same for a command that stands in double quotes: `"$(echo id_rsa)"`.
pub(super) fn prints_in_quotes(command: &str) -> Option<(String, Mark)> {
    if command.len() > MAX_TEXT {
        return None;
    }
    let line = super::split(command, Sh::Bash);
    prints(&line.segs[line.only?])
}

/// Words that a command follows: `if ! cat x`, `do cat x`.
fn begins(words: &[String]) -> bool {
    words.iter().all(|w| matches!(w.as_str(), "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "{" | "time"))
}

/// Whether the words behind a bracket belong to the command in front of it: `cat $(ls) x`. Not
/// where it only sets a variable (`x=$(ls); cat y`), nor for a block of commands, nor for what
/// PowerShell writes brackets for: `if (...)`, `function f(...)`, a call that begins a command.
/// `word`: what stands straight in front of it. `runs`: it is one whose output is used.
pub(super) fn goes_on(words: &[String], word: &str, sets: bool, runs: bool, sh: Sh) -> bool {
    match sh {
        Sh::Cmd => false,
        Sh::Bash => {
            let sets = assignment(word).is_some_and(|(_, _, v)| v.is_empty()) && {
                let first = words.iter().find(|w| assignment(w).is_none() && !begins(std::slice::from_ref(w)));
                first.is_none_or(|w| matches!(w.as_str(), "export" | "declare" | "local" | "readonly" | "typeset"))
            };
            runs && !sets && !is_loop(words, word)
        }
        Sh::Ps => {
            let before = if word.is_empty() { words.last().map_or("", String::as_str) } else { word };
            let one_of = |w: &str, names: &[&str]| names.iter().any(|n| w.eq_ignore_ascii_case(n));
            !words.is_empty()
                && !sets
                && !one_of(before, &["if", "elseif", "else", "while", "until", "for", "foreach", "switch", "catch", "param", "in"])
                && !one_of(&words[0], &["function", "filter", "class", "param"])
        }
    }
}

/// `for f in $(...)`: the bracket holds the values of the variable.
pub(super) fn is_loop(words: &[String], word: &str) -> bool {
    word.is_empty() && matches!(words, [.., f, _, i] if matches!(f.as_str(), "for" | "select") && i == "in")
}

/// A word that begins or ends a `case` in Bash: how many more are open behind it.
pub(super) fn case_word(words: &[String], word: &str) -> i32 {
    match word {
        "case" if begins(words) => 1,
        "esac" if begins(words) || words.last().is_some_and(|w| w == "in") => -1,
        _ => 0,
    }
}

/// `!(a|b)`, `@(a|b)`: a pattern of names in Bash, and no commands. The names it takes, as a list
/// or `*`, and where it ends. `i`: its bracket.
pub(super) fn pattern(c: &[char], i: usize, words: &[String], word: &str) -> Option<(String, usize)> {
    let kind = word.chars().last().filter(|k| matches!(k, '?' | '*' | '+' | '@' | '!'))?;
    if word == "!" && begins(words) {
        return None;
    }
    let end = i + c[i..].iter().take(400).position(|x| *x == ')')?;
    let names: String = c[i + 1..end].iter().collect();
    if names.contains(['$', '`', '<', '>', '(', ';', '&', '\n', '\'', '"', '{', ',']) {
        return None;
    }
    let list = if names.contains('|') { format!("{{{}}}", names.replace('|', ",")) } else { names };
    Some((if kind == '!' { "*".to_string() } else { list }, end))
}

/// Whether a word is in the middle of `${...}`. (A longer one is not looked at.)
pub(super) fn in_braces(word: &str) -> bool {
    let near = &word.as_bytes()[word.len().saturating_sub(64)..];
    near.iter().rposition(|b| matches!(b, b'{' | b'}')).is_some_and(|k| near[k] == b'{' && k > 0 && near[k - 1] == b'$')
}

/// `logs/$(date +%F).log` with a letter where the bracket is, when what that prints can only be a
/// part of a name: a day, a user, a commit.
pub(super) fn as_a_name(raw: &str) -> Option<String> {
    let (mut out, mut rest) = (String::new(), raw);
    while let Some(at) = rest.find("$(") {
        let end = at + rest[at..].find(')')?;
        let words: Vec<&str> = rest[at + 2..end].split_whitespace().map(|w| w.trim_matches(['"', '\''])).collect();
        let name = match words.as_slice() {
            ["date", format] => format.strip_prefix('+').is_some_and(is_day),
            ["id", "-u" | "-g" | "-un"] | ["whoami" | "hostname" | "nproc"] | ["uname", "-m" | "-s" | "-r"] => true,
            ["git", "rev-parse", "HEAD"] | ["git", "rev-parse", "--short", "HEAD"] => true,
            _ => false,
        };
        if !name {
            return None;
        }
        out.push_str(&rest[..at]);
        out.push('x');
        rest = &rest[end + 1..];
    }
    (!out.is_empty()).then(|| out + rest)
}

/// `%Y-%m-%d`: a format of `date` that prints numbers and names of days, and no words of its own.
fn is_day(format: &str) -> bool {
    let mut c = format.chars();
    while let Some(x) = c.next() {
        let known = match x {
            '%' => c.find(|n| !matches!(n, '-' | '_' | '0'..='9')).is_some_and(|n| n.is_ascii_alphabetic()),
            _ => x.is_ascii_digit() || matches!(x, '-' | '_' | ':' | 'T' | 'Z'),
        };
        if !known {
            return false;
        }
    }
    true
}

impl Seg {
    pub(super) fn files(&self) -> usize {
        self.outs.len() + self.ins.len()
    }

    pub(super) fn letters(&self) -> usize {
        self.words.iter().map(|w| w.len() + 16).sum()
    }

    /// What follows each of its brackets, as a command of its own: `$(true) rm -rf x` deletes x,
    /// and `env $(cat .env) npm test` starts npm.
    pub(super) fn behind(&self) -> impl Iterator<Item = Seg> + '_ {
        self.behind.iter().filter_map(|(k, at)| {
            let tail = at.and_then(|at| self.words.get(*k)?.get(at..)).filter(|t| !t.is_empty());
            let rest = self.words.get(k + usize::from(at.is_some())..).unwrap_or_default();
            let words: Vec<String> = tail.map(str::to_string).into_iter().chain(rest.iter().cloned()).collect();
            let marks = self.marks[self.marks.len().saturating_sub(words.len())..].to_vec();
            (!words.is_empty()).then(|| Seg { words, marks, part: true, inside: self.inside, at: self.at, ..Seg::default() })
        })
    }

    /// The same command with the files in it that its brackets list: `prints`, by the command that
    /// lists them. None: nothing is known of them.
    pub(super) fn with_names(&self, prints: &HashMap<usize, Vec<String>>, sh: Sh) -> Option<Seg> {
        let names = |n: &usize| prints.get(n).filter(|names| !names.is_empty());
        if !self.brackets.iter().any(|(_, _, n)| names(n).is_some()) {
            return None;
        }
        let (mut words, mut marks) = (vec![], vec![]);
        let mut brackets = self.brackets.iter().peekable();
        for (k, w) in self.words.iter().enumerate() {
            let mut all = vec![w.clone()];
            while let Some((_, text, n)) = brackets.next_if(|b| b.0 <= k) {
                let Some(names) = names(n) else { continue };
                let word = all.pop().unwrap_or_default();
                match word.split_once(text.as_str()) {
                    Some((front, tail)) if sh == Sh::Bash => all.extend(format!("{front}{}{tail}", names.join(" ")).split_whitespace().map(str::to_string)),
                    // `(Get-Item x).FullName`
                    Some(("", tail)) if tail.is_empty() || (tail.starts_with('.') && tail[1..].bytes().all(|b| b.is_ascii_alphabetic())) => all.extend(names.iter().cloned()),
                    _ => all.push(word),
                }
            }
            marks.resize(marks.len() + all.len(), self.marks.get(k).copied().unwrap_or_default());
            words.extend(all);
        }
        Some(Seg { words, marks, outs: self.outs.clone(), ins: self.ins.clone(), behind: vec![], brackets: vec![], ..self.clone() })
    }
}

/// Where the bracket closes that a `$(` in quotes opened just before `from`. Quotes in it are its
/// own: `"$(dirname "$0")"`. None: not within reach.
pub(super) fn command_end(c: &[char], from: usize, sh: Sh, deep: usize) -> Option<usize> {
    let to = c.len().min(from + MAX_QUOTED);
    let (mut depth, mut i) = (1, from);
    while i < to {
        match c[i] {
            '\\' if sh == Sh::Bash => i += 1,
            '`' if sh == Sh::Ps => i += 1,
            '\'' => i += 1 + c[i + 1..to].iter().position(|x| *x == '\'')?,
            '"' => i = quote_end(c, i + 1, sh, deep + 1)?,
            '#' if i == from || c[i - 1].is_whitespace() => i += c[i..to].iter().position(|x| *x == '\n')?,
            '<' if sh == Sh::Bash && c.get(i + 1) == Some(&'<') && c.get(i + 2) != Some(&'<') => {
                // The text of a here-document can hold any quote. (What follows on its first line
                // is short: `| sh`, `)`.)
                let (marker, end) = marker_at(c, i + 2);
                let mut line = end + c[end.min(to)..to].iter().position(|x| *x == '\n')?;
                loop {
                    let next = line + 1 + c[(line + 1).min(to)..to].iter().position(|x| *x == '\n')?;
                    let text: String = c[line + 1..next].iter().collect();
                    line = next;
                    if text.trim() == marker {
                        break;
                    }
                }
                i = line;
            }
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Where a text in double quotes ends that begins at `from`.
fn quote_end(c: &[char], from: usize, sh: Sh, deep: usize) -> Option<usize> {
    if deep > MAX_QUOTES {
        return None;
    }
    let to = c.len().min(from + MAX_QUOTED);
    let mut i = from;
    while i < to {
        match c[i] {
            '\\' if sh == Sh::Bash => i += 1,
            '`' if sh == Sh::Ps => i += 1,
            '$' if c.get(i + 1) == Some(&'(') => i = command_end(c, i + 2, sh, deep + 1)?,
            '"' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// The end marker of a here-document, from after its `<<`, and where it ends.
fn marker_at(c: &[char], from: usize) -> (String, usize) {
    let mut j = from;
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
    (c[start..j].iter().filter(|x| !matches!(x, '\'' | '"' | '\\')).collect(), j)
}

#[cfg(test)]
mod tests {
    use super::super::super::vars::Sure;
    use super::super::{read_line, Certain, Sh};

    /// Its beginning and the whole of it are both read, and are one loop or condition all the same.
    #[test]
    fn what_follows_a_loop_with_brackets_is_certain_again() {
        let before = [
            "true",
            "if [ $(id -u) -ne 0 ]; then echo a; fi",
            "for f in $(ls) b; do echo $f; done",
            "for f in a$(ls); do echo $f; done",
            "while [ $(cat n) != 1 ]; do sleep 1; done",
            "while read f; do echo $f; done < <(ls)",
            "case $(uname) in Linux) echo a;; esac",
            "echo $(case a in a) echo b;; esac) c",
        ];
        for before in before {
            let line = read_line(&format!("{before}; X=1"), Sh::Bash);
            let mut sure = Certain::default();
            let last = line.segs.iter().map(|s| sure.next(s, Sh::Bash)).last();
            assert_eq!(last, Some(Sure::Yes), "{before}: {:?}", line.segs);
        }
    }
}
