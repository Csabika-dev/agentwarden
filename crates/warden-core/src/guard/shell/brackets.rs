//! Commands in brackets: `$(...)`, backticks, `<(...)`, PowerShell's `(...)`. The command such a
//! bracket stands in goes on behind it: `cat $(ls *.md) notes.txt`. Its words are kept here until
//! the bracket ends, and what the bracket prints is put in where its own words say it.
use std::collections::HashMap;

use super::super::vars::{assignment, sign, Mark, Opens};
use super::{printed, program, read_line, Room, Seg, Sh};

/// How much of a bracket's text stays in the word it stands in when there is no room for all of it.
const MAX_TEXT: usize = 300;
/// How many quotes in quotes are followed. (What is deeper is read as if they were not nested.)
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
    pub given: Option<usize>,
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
    pub fn says(&self, segs: &[Seg], room: &mut Room) -> Option<(String, Mark)> {
        prints(&segs[self.last.filter(|_| self.count == 1)?], room)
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
pub(super) fn source(inner: &[char], gives: Gives, room: &mut Room) -> String {
    match gives {
        Gives::File => "/dev/fd/63".to_string(),
        _ => {
            let text: String = inner.iter().take(if room.takes(inner.len()) { inner.len() } else { MAX_TEXT }).collect();
            format!("{}({text})", if gives == Gives::Output { "$" } else { "" })
        }
    }
}

/// What a command prints that only prints what it is given: `echo id_rsa`, `which rm`.
fn prints(seg: &Seg, room: &mut Room) -> Option<(String, Mark)> {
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
    let mark = seg.marks.iter().skip(1).fold(Mark::default(), |a, m| Mark { bare: a.bare | m.bare, quoted: a.quoted | m.quoted, plain: a.plain | m.plain, ..Mark::default() });
    let open = if matches!(program(first).as_str(), "realpath" | "readlink") { Opens::Paths } else { Opens::Nothing };
    let mark = Mark { open, ..mark };
    room.takes(text.len()).then(|| (text.to_string(), mark))
}

/// The same for a command that stands in double quotes: `"$(echo id_rsa)"`.
pub(super) fn prints_in_quotes(command: &str, room: &mut Room) -> Option<(String, Mark)> {
    if !room.takes(command.len()) {
        return None;
    }
    let line = super::split(command, Sh::Bash);
    room.over |= line.room.over;
    prints(&line.segs[line.only?], room)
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

/// `!(a|b)`, `*(a|b)`, `x(a|b)`: a pattern of names, and no commands. What stands for it and the
/// sign in front of it, as a list or `*`, and where it ends. `i`: its bracket.
///
/// Bash (with `extglob`) and zsh, a Mac's own shell, read it in different ways: `.*(v|x)` is `.v`
/// or `.xv` for the one and `.env` for the other, and `*(N)` can be the star alone. The list holds
/// all of it: a file too many does no harm, one that is missing does.
pub(super) fn pattern(c: &[char], i: usize, words: &[String], word: &str) -> Option<(String, usize)> {
    let kind = word.chars().last();
    let sign = matches!(kind, Some('?' | '*' | '+' | '@' | '!'));
    // `x=(a b)`, `if (a|b)`, `case x in (a|b)`, `for f (a|b) rm $f`: values, commands, or a
    // command stands right behind it.
    let back = |n: usize| words.len().checked_sub(n).map_or("", |at| words[at].as_str());
    let (last, before) = if word.is_empty() { (back(1), back(2)) } else { (word, back(1)) };
    if matches!(kind, Some('$' | '=')) || matches!(last, "in" | "coproc") || matches!(before, "for" | "foreach" | "select" | "repeat") || (begins(&[last.to_string()]) && begins(words)) {
        return None;
    }
    // (The first sign that no name has ends it, so all of them together take one look at the line.)
    let none = |x: &char| matches!(x, '$' | '`' | '<' | '>' | '(' | ';' | '&' | '\n' | '\'' | '"' | '{') || (!sign && x.is_whitespace());
    let end = i + 1 + c[i + 1..].iter().position(|x| *x == ')' || none(x)).filter(|k| c[i + 1 + k] == ')')?;
    // (A list has no word for a comma.)
    let names: String = c[i + 1..end].iter().map(|x| if *x == ',' { '?' } else { *x }).collect();
    let several = names.contains('|');
    // `f()`: a function.
    if names.is_empty() || (word.is_empty() && !several) {
        return None;
    }
    let all = names.replace('|', ",");
    // `*(.)`, `*(/)`: in zsh only the files, only the folders.
    let kinds = !several && (names == "." || names.contains('/'));
    let list = match kind {
        Some('!') => "*".to_string(),
        // (What begins with a `?` or a `+` is among what the star takes.)
        Some('*' | '?' | '+') if kinds => "*".to_string(),
        Some('*' | '?' | '+') => format!("{{*,{all}}}"),
        // In zsh the `@` is a letter: `node_modules/@(types|babel)`.
        Some('@') => format!("{{{all},@{}}}", names.replace('|', ",@")),
        Some(letter) if kinds => letter.to_string(),
        Some(letter) if several => format!("{letter}{{{all}}}"),
        // `x(N)`: just `x`, as long as it is there.
        Some(letter) => format!("{letter}{{,{all}}}"),
        None => format!("{{{all}}}"),
    };
    Some((list, end))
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
/// own: `"$(dirname "$0")"`. None: nowhere, or not within reach.
pub(super) fn command_end(c: &[char], from: usize, sh: Sh, deep: usize) -> Option<usize> {
    let to = c.len();
    // The brackets and `${` that are open, and how many were when each `case` began: at that place
    // a `)` ends a pattern.
    let (mut open, mut cases, mut i) = (vec!['('], vec![], from);
    while i < to {
        let in_braces = open.last() == Some(&'{');
        match sign(c[i], sh) {
            '\\' if sh == Sh::Bash => i += 1,
            '`' if sh == Sh::Ps => i += 1,
            '\'' if sh == Sh::Bash && has_signs(c, i) => i = with_signs(c, i + 1).1?,
            '\'' => i += 1 + c[i + 1..to].iter().position(|x| sign(*x, sh) == '\'')?,
            '"' => i = quote_end(c, i + 1, sh, deep + 1)?,
            // (`<<<` is followed by a word like any other.)
            '<' if sh == Sh::Bash && c[i..].starts_with(&['<', '<', '<']) => i += 2,
            '<' if sh == Sh::Ps && c.get(i + 1) == Some(&'#') => i += 3 + c[i + 2..to].windows(2).position(|w| w == ['#', '>'])?,
            '#' if !in_braces && (i == from || c[i - 1].is_whitespace() || is_between(c[i - 1], sh)) => i += c[i..to].iter().position(|x| *x == '\n' || (*x == '\r' && sh == Sh::Ps))?,
            '<' if sh == Sh::Bash && c.get(i + 1) == Some(&'<') => {
                // The text of a here-document can hold any quote. (What follows on its first line
                // is short: `| sh`, `)`.)
                let (marker, end) = marker_at(c, i + 2);
                i = match marker {
                    Some(marker) => {
                        let line = end + c[end..].iter().position(|x| *x == '\n')?;
                        Some(marker).filter(|m| m.known)?.document(c, line + 1, true).ok()?.1 - 1
                    }
                    None => end - 1,
                };
            }
            // `${x//(/_}`: a sign there, and no bracket.
            '$' if sh == Sh::Bash && c.get(i + 1) == Some(&'{') => {
                open.push('{');
                i += 1;
            }
            '}' if in_braces => drop(open.pop()),
            '(' if !in_braces || c[i - 1] == '$' => open.push('('),
            ')' if !in_braces && cases.last() != Some(&open.len()) => {
                open.pop();
                if open.is_empty() {
                    return Some(i);
                }
            }
            'c' if sh == Sh::Bash && starts_at(c, from, i, "case") => cases.push(open.len()),
            'e' if sh == Sh::Bash && starts_at(c, from, i, "esac") => drop(cases.pop()),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether the word `word` stands at `i`, where a command begins, in a text that begins at `from`.
fn starts_at(c: &[char], from: usize, i: usize, word: &str) -> bool {
    let after = i + word.len();
    if !c[i..].iter().take(word.len()).copied().eq(word.chars()) || c.get(after).is_some_and(|x| !x.is_whitespace() && !matches!(x, ';' | ')' | '|' | '&')) {
        return false;
    }
    let blanks = c[from..i].iter().rev().take_while(|x| matches!(x, ' ' | '\t')).count();
    let before = &c[from..i - blanks];
    match before.last() {
        None | Some('\n' | '\r' | ';' | '|' | '&' | '(' | ')' | '{' | '!' | '`') => true,
        Some(_) if blanks == 0 => false,
        Some(_) => {
            let start = before.iter().rposition(|x| !x.is_ascii_alphabetic()).map_or(0, |k| k + 1);
            begins(&[before[start..].iter().take(6).collect()])
        }
    }
}

/// A sign that no word goes on behind, so that a `#` there begins a comment.
fn is_between(c: char, sh: Sh) -> bool {
    matches!(c, ';' | '|' | '&' | '(' | ')') || (sh == Sh::Ps && matches!(c, '{' | '}' | ',' | '=' | '"' | '\''))
}

/// Whether PowerShell ends the word in front of `i` there: it does where the quote or the bracket
/// closes that the word began with. `"a"# it's` is a text and a comment, `a"b"#` is one word.
pub(super) fn ends_word(c: &[char], i: usize, word: &str, quoted: &[(usize, usize)]) -> bool {
    let closed = i > 0 && matches!(sign(c[i - 1], Sh::Ps), '"' | '\'' | ')') && (i < 2 || c[i - 2] != '`');
    let mut to = 0;
    closed && quoted.iter().all(|q| q.0 <= std::mem::replace(&mut to, q.1)) && to == word.len()
}

/// Whether the letter at `i`, right behind a text in quotes that a word of PowerShell began with,
/// begins the next word: `"a"b` and `"a"\b` are two. So `"rd /s /q \"%CD%\old\""` is cut in two
/// behind `\"`, and cmd is told to delete `\`. (`"a".Length` and `"a"[0]` go on, and `"a"./b` is
/// no PowerShell. `"a"+$b` goes on in an expression; `argument`: it is one of a command.)
pub(super) fn next_word(c: &[char], i: usize, argument: bool) -> bool {
    let closed = i > 0 && matches!(sign(c[i - 1], Sh::Ps), '"' | '\'');
    closed && match sign(c[i], Sh::Ps) {
        '.' => c.get(i + 1) == Some(&'.'),
        // Only behind `\"`: there the quote was meant to belong to the text.
        '+' | '=' => argument && i > 1 && c[i - 2] == '\\',
        x => !(x.is_whitespace() || matches!(x, '[' | ']' | ',' | ';' | '|' | '&' | ')' | '}' | '<' | '>' | '#')),
    }
}

/// Whether the quote at `i` begins one of Bash's `$'...'`: the `$` in front of it is neither a
/// letter (`\$'a'`) nor the end of `$$`.
pub(super) fn has_signs(c: &[char], i: usize) -> bool {
    let run = |x: char, to: usize| c[..to].iter().rev().take_while(|y| **y == x).count();
    let dollars = run('$', i);
    (dollars + run('\\', i - dollars) % 2) % 2 == 1 && dollars > 0
}

/// The text of a `$'...'` that begins at `from`, and where it ends (None: nowhere). A backslash
/// keeps a quote in it, and stands for letters: `\n`, `\x2e`, `\056`, `\u002e`.
pub(super) fn with_signs(c: &[char], from: usize) -> (String, Option<usize>) {
    let (mut text, mut i, mut over): (Vec<u8>, usize, Option<usize>) = (vec![], from, None);
    while let Some(x) = c.get(i).filter(|x| **x != '\'') {
        i += 1;
        let mut letter = |x: char| text.extend(x.encode_utf8(&mut [0; 4]).bytes());
        let Some(sign) = c.get(i).filter(|_| *x == '\\') else {
            letter(*x);
            continue;
        };
        i += 1;
        let number = |from: usize, base: u32, most: usize| c[from..].iter().take(most).map_while(|d| d.to_digit(base)).fold((0u32, 0), |(n, k), d| (n * base + d, k + 1));
        // The bytes of a letter can be written one by one.
        let byte = match sign {
            'n' => 10,
            't' => 9,
            'r' => 13,
            'a' => 7,
            'b' => 8,
            'e' | 'E' => 27,
            'f' => 12,
            'v' => 11,
            'c' => {
                i += 1;
                c.get(i - 1).map_or(0, |x| *x as u32 & 31)
            }
            '0'..='7' => {
                let (n, k) = number(i - 1, 8, 3);
                i += k - 1;
                n & 255
            }
            'x' | 'u' | 'U' => {
                let (n, k) = number(i, 16, match sign { 'x' => 2, 'u' => 4, _ => 8 });
                i += k;
                if k > 0 && *sign == 'x' {
                    n
                } else {
                    if k == 0 {
                        letter('\\');
                    }
                    letter(if k == 0 { *sign } else { char::from_u32(n).unwrap_or('\u{fffd}') });
                    continue;
                }
            }
            x => {
                if !matches!(x, '\\' | '\'' | '"' | '?') {
                    letter('\\');
                }
                letter(*x);
                continue;
            }
        };
        // Bash leaves out what follows a zero.
        if byte == 0 {
            over = over.or(Some(text.len()));
        }
        text.push(byte as u8);
    }
    text.truncate(over.unwrap_or(text.len()));
    (String::from_utf8_lossy(&text).into_owned(), Some(i).filter(|i| *i < c.len()))
}

/// Where a text in double quotes ends that begins at `from`.
fn quote_end(c: &[char], from: usize, sh: Sh, deep: usize) -> Option<usize> {
    if deep > MAX_QUOTES {
        return None;
    }
    let mut i = from;
    while i < c.len() {
        match sign(c[i], sh) {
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

/// What a shell does with a text of several lines before anybody gets it: `$(a)` and `` `a` `` in it
/// are run (their commands go to `out`), and a sign that kept one from that is gone.
pub(super) fn filled_in(text: &str, sh: Sh, out: &mut Vec<String>) -> String {
    let c: Vec<char> = text.chars().collect();
    let escape = if sh == Sh::Ps { '`' } else { '\\' };
    let (mut given, mut i) = (String::with_capacity(text.len()), 0);
    while i < c.len() {
        let from = i;
        match c[i] {
            x if x == escape => {
                i += usize::from(matches!(c.get(i + 1), Some('$' | '`' | '\\')));
                given.push(c[i]);
                i += 1;
                continue;
            }
            '$' if c.get(i + 1) == Some(&'(') => {
                i = command_end(&c, i + 2, sh, 0).unwrap_or(c.len());
                out.push(c[from + 2..i].iter().collect());
            }
            '`' => {
                i += 1;
                while c.get(i).is_some_and(|x| *x != '`') {
                    i += if c[i] == '\\' { 2 } else { 1 };
                }
                i = i.min(c.len());
                out.push(c[from + 1..i].iter().collect());
            }
            _ => {}
        }
        i += 1;
        given.extend(&c[from..i.min(c.len())]);
    }
    given
}

/// The text that `$(cat <<'EOF' ...)` stands for where nothing else is given:
/// `bash -c "$(cat <<'EOF' ...)"`.
pub(super) fn document_alone(code: &str) -> Option<String> {
    let inner = code.trim().strip_prefix("$(")?.trim_start().strip_suffix(')').filter(|c| c.starts_with("cat"))?;
    let mut line = read_line(inner, Sh::Bash);
    let only = matches!(line.segs.as_slice(), [seg] if seg.words == ["cat"] && seg.docs.len() == 1);
    line.docs.pop().filter(|_| only && line.docs.is_empty() && !line.room.over).map(|(_, text)| text)
}

/// The line a here-document ends with: `EOF` for `<<EOF`, `<<'EOF'`, `<<-\EOF`.
#[derive(Default)]
pub(super) struct Marker {
    text: String,
    /// `<<-`: tabs in front of a line do not count.
    tabs: bool,
    /// A part of it stood in quotes. Without them a backslash joins two lines of the text.
    quoted: bool,
    /// It is written in a way whose end is not worked out here: `<<$(a b)`.
    pub known: bool,
}

/// The end marker of a here-document, from after its `<<`, and where it ends. None: it is none
/// (`$((1 << (n + 1)))`).
pub(super) fn marker_at(c: &[char], from: usize) -> (Option<Marker>, usize) {
    let mut j = from;
    let mut m = Marker { tabs: c.get(j) == Some(&'-'), known: true, ..Marker::default() };
    j += usize::from(m.tabs);
    while c.get(j).is_some_and(|x| matches!(x, ' ' | '\t')) {
        j += 1;
    }
    let (mut ticks, mut sign) = (0, false);
    while let Some(x) = c.get(j) {
        match x {
            '\'' | '"' => {
                m.quoted = true;
                // `$'EOF'`: the sign belongs to the quotes, and a backslash in them is more than one.
                if sign {
                    m.text.pop();
                }
                j += 1;
                while let Some(y) = c.get(j).filter(|y| *y != x) {
                    m.known &= match y {
                        '\\' => *x == '\'' && !sign,
                        '$' | '`' => *x == '\'',
                        _ => true,
                    };
                    m.text.push(*y);
                    j += 1;
                }
                sign = false;
            }
            '\\' => {
                m.quoted = true;
                j += 1;
                m.text.extend(c.get(j));
                sign = false;
            }
            x if x.is_whitespace() || matches!(x, ';' | '|' | '&' | '>' | '<' | ')' | '(') => break,
            x => {
                ticks += usize::from(*x == '`');
                m.text.push(*x);
                sign = *x == '$';
            }
        }
        j += 1;
    }
    // A command or a variable in it may go on behind a blank.
    m.known &= !(sign && c.get(j) == Some(&'(')) && ticks % 2 == 0 && !m.text.rsplit_once("${").is_some_and(|(_, rest)| !rest.contains('}'));
    (Some(m).filter(|m| m.quoted || !m.text.is_empty()), j.min(c.len()))
}

impl Marker {
    /// The text of the here-document whose first line begins at `from`, and where the line starts
    /// that follows its end marker. Err: the marker does not come, and all the rest is its text.
    /// `bracket`: it stands in one, which may close right behind the marker: `EOF)`.
    pub fn document(&self, c: &[char], from: usize, bracket: bool) -> Result<(String, usize), String> {
        let (mut text, mut line, mut j) = (String::new(), String::new(), from);
        while j < c.len() {
            let end = j + c[j..].iter().position(|x| *x == '\n').unwrap_or(c.len() - j);
            let start = j;
            line.extend(&c[start..end]);
            j = end + 1;
            // Bash puts the next line behind a backslash before it compares the two.
            if !self.quoted && c[start..end].iter().rev().take_while(|x| **x == '\\').count() % 2 == 1 && end < c.len() {
                line.pop();
                continue;
            }
            let bare = if self.tabs { line.trim_start_matches('\t') } else { &line };
            match bare.strip_prefix(self.text.as_str()) {
                Some("" | "\r") => return Ok((text, j.min(c.len()))),
                Some(rest) if bracket && rest.starts_with(')') => return Ok((text, end - rest.chars().count())),
                _ => {}
            }
            text += &line;
            text.push('\n');
            line.clear();
        }
        Err(text)
    }

    /// The text as the command gets it, and in `out` the commands that the shell runs for it
    /// ([`filled_in`]). With quotes around the marker it is left alone.
    pub fn given(&self, text: String, out: &mut Vec<String>) -> String {
        if self.quoted { text } else { filled_in(&text, Sh::Bash, out) }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::vars::Sure;
    use super::super::{read_line, Certain, Sh};

    #[test]
    fn bash_texts_with_signs_are_read_as_bash_reads_them() {
        let text = |t: &str| super::with_signs(&t.chars().collect::<Vec<_>>(), 0);
        for (written, is) in [
            (r"it\'s", "it's"),
            (r"a\\", r"a\"),
            (r"\x2eenv \056env \u002eenv \U0000002eenv", ".env .env .env .env"),
            (r"\xc3\xa9 é", "é é"),
            (r"a\tb\nc\e[0m\cA", "a\tb\nc\u{1b}[0m\u{1}"),
            // What it does not know stays, and a zero ends the text.
            (r"\d+\x \u", r"\d+\x \u"),
            (r"cat\0 x\x00y", "cat"),
        ] {
            assert_eq!(text(&format!("{written}' z")), (is.to_string(), Some(written.chars().count())), "{written}");
        }
        assert_eq!(text(r"a\'"), ("a'".to_string(), None));
        let begins = |line: &str| super::has_signs(&line.chars().collect::<Vec<_>>(), line.find('\'').unwrap());
        assert!(begins("$'a'") && begins("x=$'a'") && begins("$$$'a'") && begins(r"\$$'a'") && begins(r"\\$'a'"));
        assert!(!begins("'a'") && !begins(r"\$'a'") && !begins("$$'a'") && !begins("a'b'"));
    }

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
