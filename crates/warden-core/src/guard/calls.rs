//! Commands that code in another language starts: `os.system("rm -rf x")`,
//! `execSync('rm -rf x')`, `spawn('rm', ['-rf', 'x'])`, Perl's `system "rm x"`.
//!
//! This is no parser of six languages. It finds the calls that start a program by their names
//! and reads what stands in their brackets, as far as it is text. What the code puts together
//! while it runs is not known here, and nothing is guessed about it: such a call is left out.
//! (The home folder has a name in every language, and that one is known.)
use super::shell::{program, slash_flags, Sh};

/// A language whose code can start a command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lang {
    Python,
    Node,
    Perl,
    Ruby,
    Php,
    Awk,
}

impl Lang {
    /// The language of an interpreter, by its name as `shell::program` gives it.
    pub(crate) fn of(program: &str) -> Option<Lang> {
        Some(match program {
            "python" | "python3" | "py" => Lang::Python,
            "node" | "deno" | "bun" | "tsx" | "ts-node" => Lang::Node,
            "perl" => Lang::Perl,
            "ruby" => Lang::Ruby,
            "php" => Lang::Php,
            "awk" => Lang::Awk,
            _ => return None,
        })
    }
}

/// One command that code starts.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Call {
    /// As somebody would type it. (Of a list of words, those that need it stand in quotes.)
    pub command: String,
    /// The folder the call says it runs in: `cwd="x"`.
    pub folder: Option<String>,
    /// Where the call begins in the code, in bytes.
    pub at: usize,
}

impl Call {
    /// The shell the text is written for. (On Windows these functions ask cmd.)
    pub(crate) fn shell(&self) -> Sh {
        let first = self.command.split_whitespace().next().unwrap_or("");
        // `rd/s/q x` needs no blank there.
        let joined = first.split_once('/').map(|(n, _)| n.to_ascii_lowercase()).filter(|n| slash_flags(n));
        let name = joined.clone().unwrap_or_else(|| program(first));
        // Programs of other systems too, where `/x` is a folder.
        let elsewhere = matches!(name.as_str(), "find" | "sort" | "mkdir" | "rmdir" | "more" | "shutdown" | "net" | "where" | "start");
        let option = |w: &str| w.len() < 6 && w.starts_with('/') && w[1..].split('/').all(|o| o.len() == 1);
        if joined.is_some() || (slash_flags(&name) && (!elsewhere || self.command.split_whitespace().any(option))) {
            return Sh::Cmd;
        }
        Sh::guess("", &self.command)
    }

    /// Every shell that may get the text. The same functions ask `sh` on Linux and macOS, and what is
    /// a blank to cmd (`dir a; rm b`) ends a command there.
    pub(crate) fn shells(&self) -> impl Iterator<Item = Sh> {
        let first = self.shell();
        [first].into_iter().chain((first == Sh::Cmd && self.command.contains(';')).then_some(Sh::Bash))
    }
}

/// Calls of one text at most.
const MAX_CALLS: usize = 1_000;
/// How deep brackets in brackets are followed.
const MAX_DEEP: usize = 24;

/// How a function takes the command it starts.
#[derive(Clone, Copy, PartialEq)]
enum Takes {
    /// One text for the shell: `os.system("rm x")`.
    Line,
    /// Such a text, a list, or the program and a list: `spawn("rm", ["x"])`.
    Program,
    /// Each word is an argument of its own: Perl's `system "rm", "x"`.
    Words,
}

/// Whether the function `name` (in lower case) starts a command.
fn takes(lang: Lang, name: &str) -> Option<Takes> {
    use Takes::{Line, Program, Words};
    Some(match (lang, name) {
        (Lang::Python, "system" | "getoutput" | "getstatusoutput" | "create_subprocess_shell") => Line,
        (Lang::Python, "popen" | "check_call" | "check_output" | "spawn" | "run" | "call") => Program,
        (Lang::Python, "create_subprocess_exec" | "execl" | "execlp" | "execle" | "execlpe" | "execv" | "execvp" | "execve" | "execvpe") => Words,
        (Lang::Python, "spawnl" | "spawnlp" | "spawnle" | "spawnlpe" | "spawnv" | "spawnvp" | "spawnve" | "spawnvpe") => Words,
        (Lang::Node, "exec" | "execsync" | "execpromise" | "execacommand" | "execacommandsync") => Line,
        (Lang::Node, "spawn" | "spawnsync" | "execfile" | "execfilesync" | "execa" | "execasync" | "run" | "command") => Program,
        (Lang::Perl, "system" | "exec") => Words,
        (Lang::Ruby, "system" | "exec" | "spawn" | "sh" | "popen2" | "popen2e" | "popen3" | "capture2" | "capture2e" | "capture3") => Words,
        (Lang::Ruby, "popen") | (Lang::Php, "pcntl_exec") => Program,
        (Lang::Php, "system" | "exec" | "shell_exec" | "passthru" | "popen" | "proc_open") => Line,
        (Lang::Awk, "system") => Line,
        _ => return None,
    })
}

/// The commands that `code` starts, in their order, as far as they are text. False: it has more
/// of them than are read here.
pub(crate) fn calls(code: &str, lang: Lang) -> (Vec<Call>, bool) {
    let c = code.as_bytes();
    let mut r = Reader { c, lang, left: 40 * c.len() + 1000, deep: 0, open: false };
    // `app.run(...)` starts nothing.
    let subprocess = lang == Lang::Python && code.contains("subprocess");
    let mut out: Vec<Call> = vec![];
    let (mut i, mut fresh) = (0, true);
    while i < c.len() {
        if r.left == 0 || out.len() >= MAX_CALLS {
            return (out, false);
        }
        if c[i].is_ascii_whitespace() {
            fresh |= c[i] == b'\n';
            i += 1;
            continue;
        }
        // A line that is a comment. (Behind code one is hard to tell from a text.)
        if std::mem::take(&mut fresh) {
            let end = r.comment(i);
            if end > i {
                i = end;
                continue;
            }
        }
        let at = i;
        let in_name = i > 0 && is_name(c[i - 1]);
        // Text that runs by itself: Perl's, Ruby's and PHP's `rm x`, qx(rm x), %x(rm x), and
        // $`rm x` of zx and Bun. In awk: "rm x" | getline, and print | "rm x".
        let text = match (lang, c[i], c.get(i + 1).copied().unwrap_or(0)) {
            (Lang::Perl | Lang::Ruby | Lang::Php, b'`', _) => Some(i),
            (Lang::Node, b'$', b'`') => Some(i + 1),
            (Lang::Perl, b'q', b'x') if !in_name => Some(i),
            (Lang::Ruby, b'%', b'x') => Some(i),
            (Lang::Awk, b'"', _) => Some(i),
            (Lang::Awk, b'|', next) if next != b'|' => Some(r.blank(i + 1 + usize::from(next == b'&'))).filter(|k| c.get(*k) == Some(&b'"')),
            _ => None,
        };
        if let Some((text, end)) = text.and_then(|k| r.text(k)) {
            let runs = lang != Lang::Awk || c[at] == b'|' || {
                let k = r.blank(end);
                c.get(k) == Some(&b'|') && c[k + 1..].iter().find(|b| !matches!(b, b' ' | b'&')) == Some(&b'g')
            };
            let closed = text.is_some() || end < c.len();
            if let Some(command) = text.filter(|t| runs && !t.trim().is_empty()) {
                out.push(Call { command, folder: None, at });
            }
            i = if closed { end } else { at + 1 };
            continue;
        }
        if !is_name(c[i]) || in_name {
            i += 1;
            continue;
        }
        while i < c.len() && is_name(c[i]) {
            i += 1;
        }
        if i - at > 24 {
            continue;
        }
        let name = code[at..i].to_ascii_lowercase();
        let Some(takes) = takes(lang, &name) else { continue };
        if matches!(name.as_str(), "run" | "call" | "command") && !subprocess && !code[..at].ends_with("Deno.") {
            continue;
        }
        let k = i + c[i..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
        let args = match c.get(k) {
            Some(b'(') => r.arguments(k + 1),
            // Perl and Ruby need no brackets: `system "rm x"`. Nor does execa`rm x`.
            Some(b) if matches!((lang, b), (Lang::Perl | Lang::Ruby, b'"' | b'\'' | b'q' | b'%') | (Lang::Node, b'`')) => {
                r.open = true;
                let args = r.arguments(k);
                r.open = false;
                args
            }
            _ => continue,
        };
        if let Some((command, end)) = command_of(lang, &name, takes, &args.given) {
            out.push(Call { command, folder: args.folder, at });
            // (What else is handed over can hold the next call.)
            i = end.max(i);
        }
    }
    (out, true)
}

fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The command in a call's arguments, and where it ends. None: it is not all text.
fn command_of(lang: Lang, name: &str, takes: Takes, given: &[(Value, usize)]) -> Option<(String, usize)> {
    // `os.spawnvp(os.P_WAIT, "rm", ["rm", "-rf", "x"])`: how it starts comes first, and the
    // program is named twice.
    let twice = lang == Lang::Python && takes == Takes::Words && name != "create_subprocess_exec";
    let given = given.get(usize::from(twice && name.starts_with("spawn"))..)?;
    let used = match (takes, given) {
        (Takes::Line, _) => 1,
        (Takes::Words, _) => given.len(),
        (Takes::Program, [_, (Value::List(_), _), ..]) => 2,
        // `spawn("rm", args)`
        (Takes::Program, [(Value::Text(t), _), (Value::Unknown, _), ..]) if !t.trim().contains(' ') => return None,
        (Takes::Program, _) => 1,
    };
    let given = given.get(..used).filter(|g| !g.is_empty())?;
    let end = given.last()?.1;
    if let [(Value::Text(line), _)] = given {
        return Some((line.clone(), end)).filter(|(l, _)| !l.trim().is_empty());
    }
    let mut words: Vec<&str> = vec![];
    for (v, _) in given {
        match v {
            Value::Text(t) => words.push(t),
            Value::List(l) => words.extend(l.iter().map(String::as_str)),
            Value::Unknown => return None,
        }
    }
    if twice && words.len() > 1 {
        words.remove(1);
    }
    (!words.is_empty()).then(|| (words.into_iter().map(quoted).collect::<Vec<_>>().join(" "), end))
}

/// A word written so that a shell takes it for one.
fn quoted(w: &str) -> String {
    let plain = |t: &str| t.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-./~:=@%+,".contains(&b));
    // (`$HOME` was meant for the shell the code itself was typed in.)
    if !w.is_empty() && plain(w.strip_prefix("$HOME").unwrap_or(w)) { w.to_string() } else { format!("'{}'", w.replace('\'', "'\\''")) }
}

/// What an argument is.
enum Value {
    Text(String),
    List(Vec<String>),
    /// Only known when the code runs.
    Unknown,
}

impl Value {
    fn text(&self) -> Option<&str> {
        if let Value::Text(t) = self { Some(t) } else { None }
    }

    fn home() -> Value {
        Value::Text("~".into())
    }

    /// The words of a text that is taken apart.
    fn words(text: &str) -> Value {
        Value::List(text.split_whitespace().map(str::to_string).collect())
    }

    /// Two that are joined: `"rm " + "x"`, `["rm"] + ["x"]`.
    fn and(self, between: &str, other: Value) -> Value {
        match (self, other) {
            (Value::Text(a), Value::Text(b)) => Value::Text(a + between + &b),
            (Value::List(a), Value::List(b)) => Value::List(a.into_iter().chain(b).collect()),
            _ => Value::Unknown,
        }
    }
}

/// The arguments of a call.
#[derive(Default)]
struct Args {
    /// Each with the place where it ends. (Not those with a name: `shell=True`.)
    given: Vec<(Value, usize)>,
    folder: Option<String>,
    /// Where the bracket stands that closes them.
    end: usize,
}

struct Reader<'a> {
    c: &'a [u8],
    lang: Lang,
    /// How many bytes may still be read: what is never closed is read again and again.
    left: usize,
    deep: usize,
    /// The call has no brackets around its arguments: it ends with the line.
    open: bool,
}

impl Reader<'_> {
    fn at(&self, i: usize) -> u8 {
        self.c.get(i).copied().unwrap_or(0)
    }

    fn read(&mut self, bytes: usize) {
        self.left = self.left.saturating_sub(bytes + 1);
    }

    /// Behind the name that begins at `i`, or `i` itself.
    fn name_end(&self, i: usize) -> usize {
        i + self.c.get(i..).map_or(0, |c| c.iter().take_while(|b| is_name(**b)).count())
    }

    /// Behind the comment that begins at `i`, or `i` itself.
    fn comment(&mut self, i: usize) -> usize {
        let c = self.c;
        let line = || c[i..].iter().position(|b| *b == b'\n').map_or(c.len(), |n| i + n);
        let slashes = matches!(self.lang, Lang::Node | Lang::Php);
        let end = match c[i..] {
            [b'#', ..] if self.lang != Lang::Node => line(),
            [b'/', b'/', ..] if slashes => line(),
            [b'/', b'*', ..] if slashes => c[i + 2..].windows(2).position(|w| w == b"*/").map_or(c.len(), |n| i + n + 4),
            _ => i,
        };
        self.read(end - i);
        end
    }

    /// Behind blanks and comments.
    fn blank(&mut self, from: usize) -> usize {
        let mut i = from;
        while i < self.c.len() {
            let line = self.open && self.at(i) == b'\n';
            if (self.at(i).is_ascii_whitespace() && !line) || (self.at(i) == b'\\' && self.at(i + 1) == b'\n') {
                i += 1;
                continue;
            }
            let end = if self.open { i } else { self.comment(i) };
            if end == i {
                break;
            }
            i = end;
        }
        self.read(i - from);
        i
    }

    /// Behind an argument nothing is known about.
    fn skip(&mut self, from: usize) -> usize {
        let (mut i, mut depth) = (from, 0usize);
        while i < self.c.len() {
            match self.at(i) {
                q @ (b'"' | b'\'' | b'`') => {
                    let one_line = q != b'`' && matches!(self.lang, Lang::Python | Lang::Node | Lang::Awk);
                    i += 1;
                    while i < self.c.len() && self.at(i) != q && !(one_line && self.at(i) == b'\n') {
                        i += if self.at(i) == b'\\' { 2 } else { 1 };
                    }
                }
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' | b',' | b';' if depth == 0 => break,
                b'\n' if depth == 0 && self.open => break,
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
            i += 1;
        }
        let i = i.min(self.c.len());
        self.read(i - from);
        i
    }

    /// The arguments in the bracket that opens at `i`, and the place behind the one that closes it.
    fn bracket(&mut self, i: usize) -> (Args, usize) {
        let open = std::mem::take(&mut self.open);
        self.deep += 1;
        let mut args = Args::default();
        if self.deep <= MAX_DEEP {
            args = self.arguments(i + 1);
        } else {
            // What stands so deep is not read, and that is said.
            self.left = 0;
            args.given.push((Value::Unknown, i));
            args.end = self.skip(i + 1);
            while matches!(self.at(args.end), b',' | b';') {
                args.end = self.skip(args.end + 1);
            }
        }
        self.deep -= 1;
        self.open = open;
        let end = args.end + usize::from(matches!(self.at(args.end), b')' | b']' | b'}'));
        (args, end)
    }

    /// The arguments from `from` to the bracket that closes them, or the entries of a table:
    /// `{ cwd: "x" }`.
    fn arguments(&mut self, from: usize) -> Args {
        let mut out = Args::default();
        let mut i = self.blank(from);
        loop {
            if self.at(i) == b'{' {
                let (inner, end) = self.bracket(i);
                out.folder = inner.folder.or(out.folder);
                // Deno's and Bun's: `{ args: ["x"] }`, `{ cmd: ["rm", "x"] }`.
                out.given.extend(inner.given.into_iter().filter(|(v, _)| matches!(v, Value::List(_))));
                i = self.skip(end);
            } else if let Some((name, k)) = self.named(i) {
                let (v, end) = self.value(k);
                match name.as_str() {
                    "cwd" | "chdir" => out.folder = v.text().map(str::to_string),
                    "args" | "cmd" | "command" => out.given.push((v, end)),
                    _ => {}
                }
                i = end;
            } else {
                let (v, end) = self.value(i);
                if end > i {
                    out.given.push((v, end));
                }
                i = end;
            }
            i = self.blank(i);
            if self.at(i) != b',' {
                out.end = i;
                return out;
            }
            i += 1;
            while self.at(i).is_ascii_whitespace() {
                i += 1;
            }
            i = self.blank(i);
        }
    }

    /// `cwd="x"`, `cwd: "x"`, `"cwd" => "x"`: the name, and where its value begins.
    fn named(&mut self, i: usize) -> Option<(String, usize)> {
        let quote = matches!(self.at(i), b'"' | b'\'');
        let start = i + usize::from(quote || self.at(i) == b':');
        let end = self.name_end(start);
        if end == start || end - start > 24 || (quote && self.at(end) != self.at(i)) {
            return None;
        }
        let k = self.blank(end + usize::from(quote));
        let sign = match (self.at(k), self.at(k + 1)) {
            (b'=', b'>') => 2,
            (b'=', b'=') | (b':', b':') => return None,
            (b':', _) => 1,
            (b'=', _) if !quote => 1,
            _ => return None,
        };
        Some((String::from_utf8_lossy(&self.c[start..end]).to_ascii_lowercase(), self.blank(k + sign)))
    }

    /// A whole argument, and where it ends.
    fn value(&mut self, from: usize) -> (Value, usize) {
        let (mut v, mut i) = self.term(from);
        let k = loop {
            let k = self.blank(i);
            let (between, sign) = match (self.at(k), self.lang) {
                (b'+', Lang::Python | Lang::Node | Lang::Ruby) | (b'.', Lang::Perl | Lang::Php) => ("", 1),
                // `Path.home() / "x"`
                (b'/', Lang::Python) => ("/", 1),
                // Texts side by side are one.
                (b'"' | b'\'', Lang::Python | Lang::Ruby | Lang::Awk) if v.text().is_some() => ("", 0),
                _ => break k,
            };
            let (other, end) = self.term(k + sign);
            (v, i) = (v.and(between, other), end.max(k + 1));
        };
        let ends = match self.at(k) {
            0 | b',' | b')' | b']' | b'}' | b';' => true,
            // `system "rm x" or die`
            b => self.open && (b.is_ascii_alphabetic() || matches!(b, b'\n' | b'|' | b'&' | b'#')),
        };
        // `"rm %s" % x`, `a if b else c`
        if ends { (v, i) } else { (Value::Unknown, self.skip(k)) }
    }

    /// One part of it: a text, a list, or a name with what belongs to it.
    fn term(&mut self, from: usize) -> (Value, usize) {
        let mut i = self.blank(from);
        // `*["rm", "x"]`, `...["rm", "x"]`: the words themselves.
        while matches!((self.at(i), self.lang), (b'*', Lang::Python | Lang::Ruby) | (b'.', Lang::Node)) {
            i += 1;
        }
        let (mut v, mut i) = match self.at(i) {
            b if is_name(b) || matches!(b, b'"' | b'\'' | b'`' | b'%' | b'$' | b'@') => match self.text(i) {
                Some((Some(words), end)) if matches!((b, self.at(i + 1)), (b'q', b'w') | (b'%', b'w' | b'W')) => (Value::words(&words), end),
                Some((text, end)) => (text.map_or(Value::Unknown, Value::Text), end),
                None if b == b'%' => return (Value::Unknown, i),
                None => self.name(i),
            },
            open @ (b'[' | b'(') => {
                let (args, end) = self.bracket(i);
                (list(args, open == b'['), end)
            }
            _ => return (Value::Unknown, i),
        };
        // `"rm x".split()`, `" ".join(["rm", "x"])`, `["rm", "x"].join(" ")`
        while self.at(i) == b'.' && !matches!(self.lang, Lang::Perl | Lang::Php | Lang::Awk) {
            let end = self.name_end(i + 1);
            let method = &self.c[(i + 1).min(end)..end];
            let (args, after) = if self.at(end) == b'(' { self.bracket(end) } else { (Args::default(), end) };
            let first = args.given.into_iter().next().map(|(v, _)| v);
            v = match (method, v, first) {
                (b"split", Value::Text(t), _) => Value::words(&t),
                (b"strip" | b"trim" | b"encode" | b"decode" | b"chomp" | b"to_s" | b"toString" | b"as_posix" | b"expanduser" | b"resolve" | b"absolute", v, _) => v,
                (b"join", Value::Text(between), Some(Value::List(l))) | (b"join", Value::List(l), Some(Value::Text(between))) => Value::Text(l.join(&between)),
                (b"concat", v, Some(other)) => v.and("", other),
                (b"joinpath", v, Some(other)) => v.and("/", other),
                _ => Value::Unknown,
            };
            i = after.max(i + 1);
        }
        (v, i)
    }

    /// `os.path.expanduser("~/x")`, `process.env.HOME`, `$ENV{HOME}`: what is the same on every
    /// computer, and the home folder.
    fn name(&mut self, from: usize) -> (Value, usize) {
        let mut full = String::new();
        let mut i = from;
        let mut v = Value::Unknown;
        loop {
            // (Only its last parts say what it is.)
            if full.len() > 400 {
                full = full.split_off(full.char_indices().rev().nth(100).map_or(0, |(at, _)| at));
            }
            let dots = !matches!(self.lang, Lang::Perl | Lang::Php) && !matches!(v, Value::Text(_) | Value::List(_));
            match (self.at(i), self.at(i + 1)) {
                (b, _) if is_name(b) || matches!(b, b'$' | b'@') => {
                    full.push(b.to_ascii_lowercase() as char);
                    i += 1;
                }
                // `File::join`, `$x->y`
                (b':', b':') | (b'-', b'>') => {
                    full.push('.');
                    i += 2;
                }
                (b'.', next) if dots && is_name(next) => {
                    full.push('.');
                    i += 1;
                }
                (b'(', _) => {
                    let (args, end) = self.bracket(i);
                    v = known(&full, args.given.into_iter().map(|(v, _)| v));
                    full.push_str("()");
                    i = end;
                }
                (b'[' | b'{', _) if ["environ", "env", "$_server"].iter().any(|n| full.ends_with(n)) => {
                    let key: Vec<u8> = self.c[i + 1..].iter().take(24).copied().take_while(|b| !matches!(b, b']' | b'}')).collect();
                    i += key.len() + 2;
                    v = if is_home(String::from_utf8_lossy(&key).trim_matches(['"', '\''])) { Value::home() } else { Value::Unknown };
                }
                _ => break,
            }
        }
        if full.ends_with(".env.home") || full.ends_with(".env.userprofile") || full == "dir.home" {
            v = Value::home();
        }
        let i = i.min(self.c.len());
        self.read(i - from);
        (v, i)
    }

    /// The text in quotes that begins at `i`, and where it ends. None in it: a part of it is
    /// only known when the code runs.
    fn text(&mut self, i: usize) -> Option<(Option<String>, usize)> {
        use Lang::{Awk, Node, Perl, Php, Python, Ruby};
        let (c, lang) = (self.c, self.lang);
        // Python's letters in front, Perl's `qq{x}`, Ruby's `%q(x)`.
        let end = self.name_end(i).min(i + 3);
        let start = match (lang, self.at(i)) {
            (_, b'"' | b'\'') | (Node | Perl | Ruby | Php, b'`') => i,
            (Python, _) if end > i && matches!(self.at(end), b'"' | b'\'') && c[i..end].iter().all(|b| b"rbufRBUF".contains(b)) => end,
            (Perl, b'q') if matches!(&c[i..end], b"q" | b"qq" | b"qx" | b"qw") && matches!(self.at(end), b'(' | b'[' | b'{' | b'<' | b'/' | b'|' | b'!' | b'~' | b'#' | b'"' | b'\'') => end,
            (Ruby, b'%') => {
                let end = i + 1 + usize::from(b"qQxwW".contains(&self.at(i + 1)));
                if !matches!(self.at(end), b'(' | b'[' | b'{' | b'<' | b'|' | b'!') {
                    return None;
                }
                end
            }
            _ => return None,
        };
        let marks = &c[i..start];
        let from = c[start];
        let to = match from { b'(' => b')', b'[' => b']', b'{' => b'}', b'<' => b'>', b => b };
        let three = lang == Python && c[start..].starts_with(&[from; 3]);
        // Nothing in it but itself, and what is filled in.
        let raw = match lang {
            Python => marks.iter().any(|b| matches!(b, b'r' | b'R')),
            Perl => from == b'\'' || marks == b"q" || marks == b"qw",
            Ruby => from == b'\'' || marks == b"%q" || marks == b"%w",
            Php => from == b'\'',
            Node | Awk => false,
        };
        let filled = match lang {
            Python => marks.iter().any(|b| matches!(b, b'f' | b'F')),
            Node => from == b'`',
            Perl | Ruby | Php => !raw,
            Awk => false,
        };
        // An ordinary text of these ends with its line.
        let one_line = !three && from != b'`' && matches!(lang, Python | Node | Awk);
        // `plain`: how much of it stood behind a backslash and begins nothing.
        let (mut out, mut known, mut depth, mut plain) = (Vec::<u8>::new(), true, 0, 0);
        let mut k = start + if three { 3 } else { 1 };
        let end = loop {
            if k >= c.len() {
                known = false;
                break c.len();
            }
            let (b, next) = (c[k], self.at(k + 1));
            let in_braces = filled && b == b'{' && match lang {
                Python => true,
                Node => out.len() > plain && out.last() == Some(&b'$'),
                Ruby => out.len() > plain && out.last() == Some(&b'#'),
                _ => next == b'$',
            };
            match b {
                // Python keeps the backslash there, the others take it away.
                b'\\' if raw && (next == to || (next == b'\\' && lang != Python)) => {
                    out.extend((lang == Python).then_some(b));
                    out.push(next);
                    k += 1;
                }
                b'\\' if !raw && (next == to || next == from) => {
                    out.push(next);
                    k += 1;
                }
                b'\\' if !raw => {
                    let (ch, len) = escaped(&c[k + 1..]);
                    // (`C:\Users`, written with one.)
                    out.extend(ch.unwrap_or('\\').to_string().as_bytes());
                    plain = out.len();
                    k += len;
                }
                _ if b == to && depth == 0 && (!three || c[k..].starts_with(&[to; 3])) => break k + if three { 3 } else { 1 },
                b'\n' if one_line => {
                    known = false;
                    break k;
                }
                b'{' | b'}' if filled && lang == Python && next == b => {
                    out.push(b);
                    k += 1;
                }
                b'{' if in_braces => {
                    if matches!(lang, Node | Ruby) {
                        out.pop();
                    }
                    let (args, _) = self.bracket(k);
                    match args.given.as_slice() {
                        [(Value::Text(t), _)] => out.extend(t.as_bytes()),
                        _ => known = false,
                    }
                    k = args.end;
                }
                // (`$HOME` was meant for the shell the code itself was typed in.)
                b'$' if filled && matches!(lang, Perl | Php) && (is_name(next) || next == b'{') && &c[k + 1..self.name_end(k + 1)] != b"HOME" => {
                    let (v, end) = self.name(k);
                    match v {
                        Value::Text(t) => out.extend(t.as_bytes()),
                        _ => known = false,
                    }
                    k = end.max(k + 1) - 1;
                }
                _ => {
                    if from != to {
                        depth += i32::from(b == from) - i32::from(b == to);
                    }
                    out.push(b);
                }
            }
            k += 1;
        };
        self.read(end - i);
        Some((known.then(|| String::from_utf8_lossy(&out).into_owned()), end))
    }
}

/// `["rm", "x"]`, `("rm", "x")`, or a value in brackets.
fn list(args: Args, square: bool) -> Value {
    let mut given: Vec<Value> = args.given.into_iter().map(|(v, _)| v).collect();
    if !square && given.len() == 1 {
        return given.remove(0);
    }
    let mut words = vec![];
    for v in given {
        match v {
            Value::Text(t) => words.push(t),
            Value::List(l) => words.extend(l),
            Value::Unknown => return Value::Unknown,
        }
    }
    Value::List(words)
}

/// The character that a backslash and what follows it (`c`) stand for, and how many bytes that
/// is. None: the backslash is one itself.
fn escaped(c: &[u8]) -> (Option<char>, usize) {
    let number = |from: usize, most: usize, base: u32| {
        let digits = c[from.min(c.len())..].iter().take(most).map_while(|b| (*b as char).to_digit(base));
        let (n, len) = digits.fold((0u32, 0), |(n, len), d| (n * base + d, len + 1));
        (char::from_u32(n).filter(|_| len > 0), from + len)
    };
    match c {
        [b'n' | b'r', ..] => (Some('\n'), 1),
        // The line goes on in the next one.
        [b't' | b'\n', ..] => (Some(' '), 1),
        [b'x' | b'u', b'{', ..] => {
            let (ch, end) = number(2, 6, 16);
            (ch, end + 1)
        }
        [b'x', ..] => Some(number(1, 2, 16)).filter(|(ch, _)| ch.is_some()).unwrap_or((None, 0)),
        [b'u', ..] => Some(number(1, 4, 16)).filter(|(_, end)| *end == 5).unwrap_or((None, 0)),
        [b'0'..=b'7', ..] => number(0, 3, 8),
        [b, ..] if b.is_ascii_punctuation() => (Some(*b as char), 1),
        _ => (None, 0),
    }
}

fn is_home(name: &str) -> bool {
    matches!(name.to_ascii_uppercase().as_str(), "HOME" | "USERPROFILE")
}

/// What a function gives back, where that does not depend on the computer. `full`: its name with
/// what it belongs to, in lower case.
fn known(full: &str, mut given: impl Iterator<Item = Value>) -> Value {
    let last = full.rsplit('.').next().unwrap_or("");
    if last == "homedir" || full.ends_with("path.home") || full == "dir.home" {
        return Value::home();
    }
    let Some(first) = given.next() else { return Value::Unknown };
    match last {
        "expanduser" | "expand_path" | "abspath" | "realpath" | "normpath" | "str" | "string" | "path" | "purepath" | "list" | "quote" => first,
        "join" | "resolve" if full == last || full.contains("path.") || full.contains("file.") => given.fold(first, |a, b| a.and("/", b)),
        "split" if full == "shlex.split" => first.text().map_or(Value::Unknown, Value::words),
        "getenv" | "get" | "fetch" if last == "getenv" || full.contains("env") => if first.text().is_some_and(is_home) { Value::home() } else { Value::Unknown },
        _ => Value::Unknown,
    }
}
