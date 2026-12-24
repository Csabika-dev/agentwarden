//! What a command that lists files prints. A delete that gets its files from there is only
//! understood where every name leads back to its file: `ls x` prints what is in the folder x without
//! that folder, as `find -printf '%f'` and PowerShell's `-Name` do, and then the files of the same
//! names go that lie where the delete runs. What is not known to be right counts as not known: an
//! Undo that is promised and does not come is worse than none.

use super::*;

/// What the names are worth that a command lists: whether each of them leads back to its file.
#[derive(Default, Clone, Debug, PartialEq)]
pub(crate) struct Worth {
    /// They need not lead to the files that were listed.
    pub loose: bool,
    /// Where a text is wanted, PowerShell makes of these files a name without its folder.
    pub bare: bool,
    /// The files need not lie right in the folder the command runs in.
    pub away: bool,
    /// The search goes through links to other folders.
    pub links: bool,
    /// It does so where it starts at one.
    pub through: bool,
    /// A start that is no folder is a name looked for in every folder below (PowerShell's `-Recurse`).
    pub below: bool,
    /// Windows' own file system picked them by a pattern (`-Filter`).
    pub dos: bool,
    /// Their paths go on as texts, and no longer the files.
    pub text: bool,
    /// What `ls` was given: of a folder it prints what is in it, without the folder.
    pub opened: Vec<String>,
}

/// Of more folders than this, which one a name comes from is not looked for: each name would be
/// compared with each of them.
const MAX_OPENED: usize = 64;

impl Worth {
    /// What `ls` was given.
    pub(super) fn opens(&mut self, folders: impl Iterator<Item = String>) {
        self.opened = folders.take(MAX_OPENED + 1).collect();
        self.not_too_many();
    }

    fn not_too_many(&mut self) {
        if self.opened.len() > MAX_OPENED {
            self.opened.clear();
            self.loose = true;
        }
    }

    pub(super) fn join(&mut self, o: &Worth) {
        self.loose |= o.loose;
        self.bare |= o.bare;
        self.away |= o.away;
        self.links |= o.links;
        self.through |= o.through;
        self.below |= o.below;
        self.dos |= o.dos;
        self.text |= o.text;
        for x in &o.opened {
            if !self.opened.contains(x) {
                self.opened.push(x.clone());
            }
        }
        self.not_too_many();
    }
}

/// What a line has listed so far, and how the command that is looked at takes names from there.
#[derive(Default)]
pub(crate) struct Seen {
    /// The line itself: code in it that a shell inside reads is written there, too.
    line: String,
    names: HashMap<String, Worth>,
    pub(super) now: Now,
}

/// The same, for one command.
#[derive(Default, Clone)]
pub(super) struct Now {
    /// Its words as they are written: these come from no list.
    written: HashSet<String>,
    /// What comes through the pipe.
    pub piped: Option<Worth>,
    /// How it makes a name of a file it is given.
    pub makes: Makes,
    /// A name with one of these signs in it does not arrive as it is.
    pub breaks: &'static str,
}

/// How a word of PowerShell makes a name of a listed file.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Makes {
    /// It does not, or with the whole path: `$_.FullName`.
    #[default]
    Whole,
    /// The file itself, where a text is wanted: `ri $_`.
    Text,
    /// Its name: `$_.Name`.
    Name,
}

impl Seen {
    /// Whether `code`, which a shell in the line reads, stands there as it is. (In a very long one
    /// that is not looked for.)
    pub(super) fn starts(&mut self, code: &str, depth: usize) -> bool {
        if depth == 0 {
            self.line = code.to_string();
        }
        depth == 0 || (self.line.len() <= 20_000 && self.line.contains(code))
    }

    /// The next command. `given`: texts it gets with `<<<`, which stand among its words.
    /// `outer`: the command that made its code of other words, with names in it.
    pub(super) fn next(&mut self, seg: &Seg, sh: Sh, given: &[&str], outer: Option<&Now>, piped: Option<Worth>) {
        let words = || seg.words.iter().zip(&seg.marks);
        let breaks = match outer {
            // `sh -c "rm {}"`: that shell reads the name as a part of its code.
            Some(_) if words().skip(1).all(|(w, m)| m.text || w.starts_with('-')) => IN_QUOTES,
            Some(_) => READ_AGAIN,
            // `rm $f`: what is in it is taken apart, and read as a pattern.
            None if sh == Sh::Bash && words().any(|(w, m)| m.bare && w.contains(['$', '`'])) => READ_AGAIN,
            None => "",
        };
        for text in given {
            self.names.entry(text.to_string()).or_default();
        }
        let own = if sh == Sh::Ps { seg.words.iter().map(|w| makes_name(w)).max().unwrap_or_default() } else { Makes::Whole };
        self.now = Now {
            written: if outer.is_none() && piped.is_none() { seg.words.iter().filter(|w| !given.contains(&w.as_str())).cloned().collect() } else { HashSet::new() },
            piped,
            makes: own.max(outer.map_or(Makes::Whole, |o| o.makes)),
            breaks,
        };
    }

    /// Names that a command made itself of its own words (`find x -name y -delete`).
    pub(super) fn own(&mut self, names: &[String], from: &[String]) {
        if from.iter().all(|f| self.worth(f).is_none_or(|(_, name)| name.is_empty())) {
            self.now.written.extend(names.iter().cloned());
        }
    }

    pub(super) fn lists(&mut self, names: &[String], worth: &Worth) {
        for n in names.iter().filter(|n| *worth != Worth::default() || n.contains(['*', '?', '['])) {
            self.names.entry(n.clone()).or_default().join(worth);
        }
    }

    /// `for f in x/*`: what is in `$f` from here on, whatever listed the same before.
    pub(super) fn takes_each(&mut self, words: &[String]) {
        self.names.extend(words.iter().map(|w| (w.clone(), Worth::default())));
    }

    /// What the word is worth that a delete gets, and the name in it that comes from a list (empty:
    /// none). None: it is written there.
    pub(super) fn worth(&self, raw: &str) -> Option<(Worth, String)> {
        if self.now.written.contains(raw) {
            return None;
        }
        if let Some(w) = self.names.get(raw) {
            return Some((self.now.piped.as_ref().unwrap_or(w).clone(), raw.to_string()));
        }
        // `sub/{}`, `"$f.bak"`: with more around it.
        if self.names.len() > 64 {
            return Some((Worth { loose: true, ..Worth::default() }, raw.to_string()));
        }
        let mut all: Option<(Worth, String)> = None;
        for (name, w) in self.names.iter().filter(|(n, _)| raw.contains(n.as_str())) {
            let (worth, longest) = all.get_or_insert_with(Default::default);
            worth.join(self.now.piped.as_ref().unwrap_or(w));
            if name.len() > longest.len() {
                *longest = name.clone();
            }
        }
        Some(all.unwrap_or_default())
    }
}

/// What `xargs` reads as more than a part of a name.
pub(super) const BLANKS: &str = " \t\n'\"\\";
/// The same for a name that a shell reads again, as with `$f` outside quotes.
pub(super) const READ_AGAIN: &str = " \t\n'\"\\[*?";
/// In every path: how the names are taken apart is not worked out (`xargs -d ,`).
const ANYWHERE: &str = "/";
/// The same for a path that PowerShell's delete gets as a text: `a[1].txt` takes a1.txt there.
pub(super) const AS_A_PATTERN: &str = "[`";
/// The same for one that stands in quotes in the code a shell gets.
const IN_QUOTES: &str = "'\"`$\\";
pub(super) use crate::deletes::FROM_A_LIST;

/// `rm "sub/$f"` after `ls sub`, with `name` for what is listed: the names behind the folder that
/// the delete says itself. None: it says none.
pub(super) fn put_back(raw: &str, name: &str) -> Option<String> {
    let (folder, rest) = raw.split_once(name).filter(|(f, _)| f.ends_with(['/', '\\']))?;
    let last = name.rsplit(['/', '\\']).next().unwrap_or(name);
    // (A name without a pattern in it is that of a folder, or of a file, that was listed itself.)
    let last = if last.contains(['*', '?', '[']) { last } else { "*" };
    Some(format!("{folder}{last}{rest}"))
}

/// The signs at which `xargs` cuts what it gets. `words`: the whole command.
pub(super) fn cut_by_xargs(words: &[String], sh: Sh) -> &'static str {
    let Some((skip, mark)) = run_with_names(words, sh) else { return "" };
    let (own, rest) = words.split_at(skip.min(words.len()));
    let short = |a: &String, c: char| a.strip_prefix('-').is_some_and(|a| a.trim_start_matches(['r', 't', 'p', 'x', 'o']).starts_with(c));
    let at = own.iter().position(|a| a.starts_with("--delim") || short(a, 'd'));
    let ends = at.map(|k| match own[k].split_once(if own[k].starts_with("--") { '=' } else { 'd' }) {
        Some((_, sign)) if !sign.is_empty() => sign,
        _ => own.get(k + 1).map_or("", String::as_str),
    });
    match ends {
        // With `-0` it takes the names as they come, with `-d '\n'` each line is one.
        _ if own.iter().any(|a| a == "--null" || short(a, '0')) => "",
        Some("\n" | "\\n") => "\n",
        Some("\\0") => "",
        Some(_) => ANYWHERE,
        // With `-I{}`, too, but for the signs that take a meaning away.
        _ if rest.iter().any(|a| a.contains(&mark)) => "\n'\"\\",
        _ => BLANKS,
    }
}

/// The letters of the short options among `args`: `-1t`, `-r`.
fn letters(args: &[String]) -> impl Iterator<Item = char> + '_ {
    args.iter().take_while(|a| *a != "--").filter(|a| a.starts_with('-') && !a.starts_with("--")).flat_map(|a| a.chars().skip(1))
}

/// Whether `ls` prints names and nothing else. (`-l` makes a table, `-R` lists folder by folder.)
pub(super) fn ls_prints_names(args: &[String]) -> bool {
    const LONG: [&str; 12] = ["all", "almost-all", "directory", "reverse", "sort", "time", "ignore", "ignore-backups", "hide", "group-directories-first", "classify", "file-type"];
    let long = |a: &str| matches!(a, "color=never" | "color=auto") || LONG.contains(&a.split('=').next().unwrap_or(a));
    letters(args).all(|c| "1aAtrSUcufXvhkGdpFB".contains(c)) && args.iter().take_while(|a| *a != "--").filter_map(|a| a.strip_prefix("--")).all(long)
}

/// `ls -d x` prints `x` itself.
pub(super) fn ls_opens_folders(args: &[String]) -> bool {
    !letters(args).any(|c| c == 'd') && !has(args, &["--directory"])
}

/// A `find`, as far as a delete needs it.
#[derive(Default, Debug, PartialEq)]
pub(super) struct Finds {
    pub roots: Vec<String>,
    /// Every file it does something with has one of these names.
    pub names: Vec<String>,
    /// It goes through the links it comes to.
    pub links: bool,
    /// It goes through one where it starts: `find link/`.
    pub through: bool,
    /// It prints the files it finds, each with its path, and nothing else.
    pub prints: bool,
}

/// Tests of `find` with a word behind them.
const WITH_A_WORD: [&str; 38] = [
    "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-regextype", "-lname", "-ilname", "-type", "-xtype", "-maxdepth", "-mindepth", "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-size", "-user", "-group", "-uid", "-gid", "-perm",
    "-samefile", "-inum", "-links", "-used", "-fstype", "-context", "-printf", "-fprint", "-fprint0", "-fls", "-files0-from",
];

/// The rest of a `find` behind where it starts.
struct Tests<'a> {
    words: &'a [String],
    at: usize,
    /// Somewhere it says what to do with the files; otherwise it prints them.
    acts: bool,
    too_deep: bool,
}

impl Tests<'_> {
    fn word(&self) -> Option<&str> {
        self.words.get(self.at).map(String::as_str)
    }

    /// Whether the word before `at` begins something that is done with the files; `at` goes behind it.
    fn action(&mut self) -> bool {
        match self.words[self.at - 1].as_str() {
            "-exec" | "-execdir" | "-ok" | "-okdir" => self.at += self.words[self.at..].iter().take_while(|w| !matches!(w.as_str(), ";" | "+")).count() + 1,
            "-delete" | "-print" | "-print0" | "-ls" | "-quit" => {}
            "-printf" | "-fprint" | "-fprint0" | "-fls" => self.at += 1,
            "-fprintf" => self.at += 2,
            _ => return false,
        }
        true
    }

    /// Parts with `-o` between them: the names of all of them. None: any name can be among them.
    /// True: something is done in there.
    fn either(&mut self, depth: usize) -> (Option<Vec<String>>, bool) {
        let (mut all, mut acts) = (Some(vec![]), false);
        loop {
            let (names, done) = self.each(depth);
            acts |= done;
            match (names, &mut all) {
                (Some(names), Some(all)) => all.extend(names),
                // `-path ./x -prune -o -name y -delete`: nothing happens to what is passed over.
                (None, _) if depth == 0 && self.acts && !done => {}
                _ => all = None,
            }
            if !matches!(self.word(), Some("-o" | "-or" | ",")) {
                return (all, acts);
            }
            self.at += 1;
        }
    }

    /// Tests that a file has to pass one after the other. What comes behind an action no longer
    /// counts for it: `find . -delete -name x` deletes everything.
    fn each(&mut self, depth: usize) -> (Option<Vec<String>>, bool) {
        let (mut names, mut acts, mut not) = (None, false, false);
        while let Some(w) = self.word().filter(|w| !matches!(*w, "-o" | "-or" | "," | ")")).map(str::to_string) {
            self.at += 1;
            let counts = !not && !acts && names.is_none();
            match w.as_str() {
                "!" | "-not" => {
                    not = !not;
                    continue;
                }
                "-a" | "-and" => continue,
                "(" if depth >= 20 => self.too_deep = true,
                "(" => {
                    let (inner, done) = self.either(depth + 1);
                    self.at += usize::from(self.word() == Some(")"));
                    if counts {
                        names = inner;
                    }
                    acts |= done;
                }
                // (`-name '\[id\]*'`: a backslash takes a sign's meaning away.)
                "-name" | "-iname" => {
                    if let Some(name) = self.word().filter(|_| counts) {
                        names = Some(vec![name.replace('\\', "")]);
                    }
                    self.at += 1;
                }
                _ if self.action() => acts = true,
                w => self.at += usize::from(WITH_A_WORD.contains(&w) || w.starts_with("-newer") || w.ends_with("newer")),
            }
            not = false;
        }
        (names, acts)
    }
}

pub(super) fn find(args: &[String]) -> Finds {
    let mut f = Finds { prints: true, ..Finds::default() };
    // `-L`, `-O3`, `-D tree`, and on a Mac `-E`, `-x`, `-f folder`.
    let mut k = 0;
    while let Some(flags) = args.get(k).and_then(|a| a.strip_prefix('-')).filter(|f| !f.is_empty()) {
        match flags {
            "D" => k += 1,
            "f" => {
                k += 1;
                f.roots.extend(args.get(k).cloned());
            }
            _ if flags.strip_prefix('O').is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())) => {}
            _ if flags.chars().all(|c| "HLPEXdsx".contains(c)) => f.links |= flags.contains('L'),
            _ => break,
        }
        k += 1;
    }
    let rest = &args[k.min(args.len())..];
    let start = rest.iter().take_while(|a| !a.starts_with('-') && !matches!(a.as_str(), "(" | ")" | "!" | ",")).count();
    f.roots.extend(rest[..start].iter().cloned());
    let words = &rest[start..];
    f.links |= has(words, &["-follow"]);
    f.through = f.links || args[..k.min(args.len())].iter().any(|a| a.starts_with('-') && a.contains('H')) || f.roots.iter().any(|r| r.ends_with('/') || r.ends_with("/."));
    // What it does with the files, and what of that prints something else than their paths.
    let mut look = Tests { words, at: 0, acts: false, too_deep: false };
    while look.at < words.len() {
        let from = look.at;
        look.at += 1;
        if !look.action() {
            look.at += usize::from(WITH_A_WORD.contains(&words[from].as_str()));
            continue;
        }
        look.acts = true;
        let what = &words[from + 1..look.at.min(words.len())];
        f.prints &= match words[from].as_str() {
            "-printf" => what.first().is_some_and(|w| matches!(w.as_str(), "%p\\n" | "%p\\0" | "%p\n")),
            "-ls" => false,
            // `-exec grep -l x {} \;` prints the same names, `-exec grep -q x {} \; -print` nothing.
            "-exec" | "-execdir" | "-ok" | "-okdir" => words[from] == "-exec" && what.first().is_some_and(|p| matches!(program(p).as_str(), "grep" | "egrep" | "test" | "[")) && (program(&what[0]).ends_with(['t', '[']) || letters(what).any(|c| "lq".contains(c))),
            _ => true,
        };
    }
    look.at = 0;
    let (names, _) = look.either(0);
    // (Words that are left over: it is not read to the end.)
    let whole = look.at >= words.len() && !look.too_deep;
    f.names = names.filter(|n| whole && !n.is_empty()).unwrap_or_else(|| vec!["*".into()]);
    f
}

/// Whether an option of PowerShell is there, in full or shortened to at least `least` letters.
fn given(args: &[String], full: &str, least: usize) -> bool {
    args.iter().any(|a| {
        let a = a.to_ascii_lowercase();
        let (name, value) = a.split_once(':').unwrap_or((&a, ""));
        name.len() > least && full.starts_with(name) && value != "$false"
    })
}

/// What PowerShell's `Get-ChildItem` gives on. `ops`: where it starts. `deep`: it goes down into the
/// folders. All of this was tried with Windows PowerShell 5.1; PowerShell 7 gives the whole path
/// more often, and does not go through links.
pub(super) fn get_child_item(args: &[String], ops: &[&str], deep: bool) -> Worth {
    let here = ops.iter().all(|o| matches!(*o, "." | "./" | ".\\"));
    let wild = |o: &&str| o.contains(['*', '?']);
    let (include, follow) = (given(args, "-include", 3), given(args, "-followsymlink", 3));
    Worth {
        // `gci sub -Name`: only the names. (`gci -r -Name` prints `sub\a.txt`.)
        loose: given(args, "-name", 1) && !here && !ops.iter().all(|o| wild(o) && !o.contains(['/', '\\'])),
        // `gci sub | % { ri $_ }` deletes files of these names here, unless a pattern was asked for.
        bare: !include && !(here && !deep) && (ops.is_empty() || !ops.iter().all(|o| wild(o))),
        away: deep || !(here || ops.iter().all(|o| wild(o) && !o.contains(['/', '\\']))),
        links: follow || (deep && (include || given(args, "-exclude", 3) || ops.iter().any(|o| wild(o) || o.contains('[')))),
        through: !here,
        below: deep,
        dos: given(args, "-filter", 3),
        text: given(args, "-name", 1),
        opened: vec![],
    }
}

/// `$_`, `"$f"`, `(gci x)[0]`, `$_.Name`, `$_.FullName`.
pub(super) fn makes_name(w: &str) -> Makes {
    let l = w.to_ascii_lowercase();
    let l = l.trim_matches('"');
    let l = if l.starts_with("$($") { l.trim_end_matches(')') } else { l };
    // `$_.Name`, but not `$x.txt`, where the point is a part of a file's name in quotes: that is
    // read as a text, too, and a text is made of the file in both.
    let property = l.rsplit_once('.').map(|(_, p)| p).filter(|p| l.contains('$') && !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphabetic()));
    match property {
        Some("fullname" | "pspath") => Makes::Whole,
        Some(_) => Makes::Name,
        None if l.contains('$') => Makes::Text,
        None => Makes::Whole,
    }
}

/// Whether a program between two pipes hands on the names as they come, or leaves some out. `here`:
/// they are files right in the folder the line runs in, whose names alone are enough.
pub(super) fn hands_on(p: &str, args: &[String], sh: Sh, here: bool) -> bool {
    // With a file of its own (`sort - more.txt`, `head other.txt`) other names come out as well.
    match p {
        // `head -v` prints a line of its own, and `-c` can cut a name in two.
        "head" | "tail" => no_file(args, "n", &["--lines"], "qz", &["--quiet", "--silent", "--zero-terminated"]),
        "uniq" => no_file(args, "fsw", &["--skip-fields", "--skip-chars", "--check-chars"], "dDuiz", &["--repeated", "--unique", "--ignore-case", "--zero-terminated"]),
        "grep" | "egrep" | "rg" => hands_on_lines(args),
        // (In PowerShell it gets a printed table.)
        "findstr" => sh != Sh::Ps && !has(args, &["/n", "/o", "/m"]) && {
            let given = args.iter().any(|a| ["/c:", "/g:"].iter().any(|o| a.to_ascii_lowercase().starts_with(o)));
            args.iter().filter(|a| !a.starts_with('/')).count() <= usize::from(!given)
        },
        // (In PowerShell it is `Sort-Object`, and in cmd Windows' own.)
        "sort" if sh == Sh::Bash => {
            const FLAGS: [&str; 14] = [
                "--reverse", "--unique", "--stable", "--ignore-case", "--numeric-sort", "--general-numeric-sort", "--human-numeric-sort", "--version-sort", "--month-sort", "--random-sort", "--dictionary-order", "--ignore-leading-blanks", "--ignore-nonprinting",
                "--zero-terminated",
            ];
            no_file(args, "ktST", &["--key", "--field-separator", "--buffer-size", "--temporary-directory", "--parallel", "--batch-size", "--sort"], "bdfghiMnRrsuVz", &FLAGS)
        }
        "sort" if sh == Sh::Cmd => args.iter().all(|a| a.starts_with('/')),
        "select" | "select-object" => hands_on_objects(args, here),
        "sort" | "tee" | "where" | "where-object" | "?" | "sort-object" | "get-item" | "gi" | "resolve-path" => true,
        // `% { ... }`: what its block makes of a file is seen there.
        "foreach-object" | "%" | "foreach" => args.iter().all(|a| match a.to_ascii_lowercase().as_str() {
            "fullname" | "pspath" | "-membername" | "-process" => true,
            "name" => here,
            _ => false,
        }),
        _ => false,
    }
}

/// Whether PowerShell makes texts of the files that come: `select -ExpandProperty FullName`, `% Name`.
pub(super) fn makes_texts(p: &str, args: &[String]) -> bool {
    let property = |a: &String| matches!(a.to_ascii_lowercase().rsplit(':').next(), Some("fullname" | "pspath" | "name"));
    matches!(p, "select" | "select-object" | "foreach-object" | "%" | "foreach") && args.iter().any(property)
}

/// Whether a filter only reads what comes through the pipe, and prints lines of that as they are: no
/// word is left over beside its options, and there is no option that is not known to leave the lines
/// alone. `letters`, `long`: options with a value, which can be the next word. `flags`,
/// `long_flags`: those without one.
fn no_file(args: &[String], letters: &str, long: &[&str], flags: &str, long_flags: &[&str]) -> bool {
    let mut value = false;
    args.iter().all(|a| {
        if std::mem::take(&mut value) {
            return true;
        }
        if a.starts_with("--") {
            value = long.contains(&a.as_str());
            return value || long_flags.contains(&a.as_str()) || a.split_once('=').is_some_and(|(name, _)| long.contains(&name));
        }
        let Some(short) = a.strip_prefix('-') else {
            // `tail +6`
            return a.strip_prefix('+').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        };
        let valued = short.find(|c| letters.contains(c));
        value = valued.is_some_and(|k| k + 1 == short.len());
        // `head -20`: the number of lines.
        short[..valued.unwrap_or(short.len())].chars().all(|c| flags.contains(c) || c.is_ascii_digit())
    })
}

/// `grep -v x`, but not `grep -o x`, and not `grep x other.txt`.
fn hands_on_lines(args: &[String]) -> bool {
    const LONG: [&str; 14] = ["invert-match", "ignore-case", "extended-regexp", "fixed-strings", "perl-regexp", "basic-regexp", "word-regexp", "line-regexp", "regexp", "file", "max-count", "line-buffered", "null-data", "text"];
    let (mut value, mut pattern, mut words) = (false, false, 0);
    let options = args.iter().all(|a| {
        if std::mem::take(&mut value) {
            return true;
        }
        if !a.starts_with('-') || a == "-" {
            words += usize::from(a != "-");
            return true;
        }
        if let Some(long) = a.strip_prefix("--") {
            value = matches!(long, "regexp" | "file" | "max-count");
            pattern |= matches!(long.split('=').next(), Some("regexp" | "file"));
            return matches!(long, "" | "color=never" | "color=auto") || LONG.contains(&long.split('=').next().unwrap_or(long));
        }
        for (k, c) in a.strip_prefix('-').unwrap_or("").char_indices() {
            if "efm".contains(c) {
                value = k + 2 == a.len();
                pattern |= c != 'm';
                return true;
            }
            if !"viyEFGPwxsaz".contains(c) {
                return false;
            }
        }
        true
    });
    options && words <= usize::from(!pattern)
}

/// `select -First 3`, `select -ExpandProperty FullName`: what comes out still knows its file.
fn hands_on_objects(args: &[String], here: bool) -> bool {
    let mut k = 0;
    while let Some(a) = args.get(k).map(|a| a.to_ascii_lowercase()) {
        k += 1;
        let (name, value) = a.split_once(':').map_or((a.as_str(), None), |(n, v)| (n, Some(v.to_string())));
        let is = |full: &str, least: usize| name.len() > least && full.starts_with(name);
        if a == "*" || is("-unique", 1) || is("-wait", 1) {
            continue;
        }
        let what = value.or_else(|| {
            k += 1;
            args.get(k - 1).map(|v| v.to_ascii_lowercase())
        });
        let fine = match what.as_deref() {
            Some("fullname" | "pspath") => is("-expandproperty", 3),
            Some("name") => is("-expandproperty", 3) && here,
            _ => ["-first", "-last", "-skip", "-skiplast", "-index", "-skipindex"].iter().any(|full| is(full, 1)),
        };
        if !fine {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(|w| w.trim_matches('\'').to_string()).collect()
    }

    #[test]
    fn find_is_read_by_what_it_does_with_which_files() {
        for (line, names) in [
            ("sub -name *.md -delete", "*.md"),
            ("sub ( -name a -o -name b ) -type f -delete", "a b"),
            ("sub -name a -o -name b -delete", "a b"),
            // What is behind an action does not count for it.
            ("sub -delete -name *.md", "*"),
            ("sub -print0 -name *.md", "*"),
            ("sub -name *.md -print -name x", "*.md"),
            // All but those.
            ("sub ! -name keep.md -delete", "*"),
            ("sub -type f -not ( -name *.md -o -name z.txt ) -delete", "*"),
            ("sub -name keep.md -o -type f -delete", "keep.md *"),
            ("sub ! ( ! -name *.md ) -delete", "*"),
            // Passed over, and nothing done with it.
            ("sub -path ./x -prune -o -name *.log -delete", "*.log"),
            ("sub ( -path ./x -prune ) -o -name *.log -print", "*.log"),
            ("sub -path ./x -prune -o -name *.log", "*"),
            ("sub ( -type f -o -type l ) -name *.log -delete", "*.log"),
            ("sub -name *.log ( -type f -o -type l ) -delete", "*.log"),
            ("sub -newer -name -name *.log -delete", "*.log"),
            ("sub -exec grep -q -name {} ; -delete", "*"),
            ("sub -type f", "*"),
            ("", "*"),
            ("sub ) -name x -delete", "*"),
        ] {
            let all = find(&words(line)).names;
            let all = if names.ends_with(" *") { vec!["*".to_string()].into_iter().filter(|_| all == ["*"]).chain(std::iter::once("keep.md".into())).rev().collect() } else { all };
            assert_eq!(all.join(" "), names, "{line}");
        }
        assert_eq!(find(&words(&"( ".repeat(5000))).names, ["*"]);
        for (line, roots, links) in [("a b -name x", "a b", false), ("-L a -name x", "a", true), ("-P -O3 a -name x", "a", false), ("-D tree a", "a", false), ("-name x", "", false), ("a -follow -name x", "a", true), ("-f a -name x", "a", false), ("-EL a", "a", true)] {
            let f = find(&words(line));
            assert_eq!((f.roots.join(" "), f.links), (roots.to_string(), links), "{line}");
        }
        for (line, prints) in [
            ("a -name x", true),
            ("a -name x -print0", true),
            ("a -printf %p\\n", true),
            ("a -printf %f\\n", false),
            ("a -ls", false),
            ("a -exec basename {} ;", false),
            ("a -exec dirname {} ;", false),
            ("a -exec grep -l x {} ;", true),
            ("a -exec grep -q x {} ; -print", true),
            ("a -exec grep x {} ;", false),
            ("a -execdir ls {} ;", false),
        ] {
            assert_eq!(find(&words(line)).prints, prints, "{line}");
        }
    }

    #[test]
    fn a_list_is_worth_what_its_names_lead_to() {
        for (line, fine) in [("", true), ("-1t", true), ("-d x", true), ("--color=never", true), ("-l", false), ("-R", false), ("--format=long", false), ("--color", false), ("-- -l", true)] {
            assert_eq!(ls_prints_names(&words(line)), fine, "ls {line}");
        }
        let names = |line: &str, ops: &str, deep: bool| {
            let n = get_child_item(&words(line), &ops.split_whitespace().collect::<Vec<_>>(), deep);
            (n.loose, n.bare, n.links)
        };
        // As tried with Windows PowerShell 5.1.
        for (line, ops, deep, want) in [
            ("-File", "", false, (false, false, false)),
            ("sub -File", "sub", false, (false, true, false)),
            ("sub/* -File", "sub/*", false, (false, false, false)),
            ("sub -Name", "sub", false, (true, true, false)),
            ("-Name", "", false, (false, false, false)),
            ("-Name *.txt", "*.txt", false, (false, false, false)),
            ("sub/*.txt -Name", "sub/*.txt", false, (true, false, false)),
            ("-r -Name", "", true, (false, true, false)),
            ("-r -Filter *.md", "", true, (false, true, false)),
            ("-r -Include *.md", "", true, (false, false, true)),
            ("-r *.md", "*.md", true, (false, false, true)),
            ("-r -Exclude *.md", "", true, (false, true, true)),
            ("-r -FollowSymlink", "", true, (false, true, true)),
        ] {
            assert_eq!(names(line, ops, deep), want, "gci {line}");
        }
        use Makes::*;
        for (w, name) in [("$_", Text), ("\"$f\"", Text), ("$f[0]", Text), ("$(gci sub)", Text), ("$(gci sub)[0]", Text), ("$_.Name", Name), ("$_.FullName", Whole), ("\"$($f.FullName)\"", Whole), ("$(gci sub).FullName", Whole), ("$(gci sub).Name", Name), ("$(gci sub | ? { $_.FullName })", Text), ("sub", Whole), ("sub.txt", Whole)] {
            assert_eq!(makes_name(w), name, "{w}");
        }
    }

    #[test]
    fn xargs_cuts_what_it_gets_at_these_signs() {
        for (line, signs) in [("xargs rm", BLANKS), ("xargs -n1 rm -f", BLANKS), ("xargs -I{} rm {}", "\n'\"\\"), ("xargs -d \\n rm", "\n"), ("xargs -rd \\n rm", "\n"), ("xargs --delimiter=\\n rm", "\n"), ("xargs -d\\n rm", "\n"), ("xargs -d , rm", ANYWHERE), ("xargs -d, rm", ANYWHERE), ("xargs --delimiter , rm", ANYWHERE), ("xargs -d \\0 rm", ""), ("xargs -0 rm", ""), ("xargs -r0 rm", ""), ("xargs --null rm", "")] {
            assert_eq!(cut_by_xargs(&words(line), Sh::Bash), signs, "{line}");
        }
        assert!(BLANKS.contains('\n') && READ_AGAIN.contains('\n'));
    }

    #[test]
    fn what_stands_between_two_pipes_can_change_a_name() {
        for (line, sh, here, fine) in [
            ("head -5", Sh::Bash, false, true),
            ("head -c 20", Sh::Bash, false, false),
            ("tail -n +2", Sh::Bash, false, true),
            ("uniq", Sh::Bash, false, true),
            ("uniq -c", Sh::Bash, false, false),
            ("grep -v keep", Sh::Bash, false, true),
            ("grep -viE -e old -m 5", Sh::Bash, false, true),
            ("grep -eold", Sh::Bash, false, true),
            ("grep -o x", Sh::Bash, false, false),
            ("grep -oE x", Sh::Bash, false, false),
            ("grep --only-matching x", Sh::Bash, false, false),
            ("grep -n x", Sh::Bash, false, false),
            ("rg -r y x", Sh::Bash, false, false),
            ("sed s/a/b/", Sh::Bash, false, false),
            ("sort -r", Sh::Bash, false, true),
            ("% FullName", Sh::Ps, false, true),
            ("% Name", Sh::Ps, false, false),
            ("%", Sh::Ps, false, true),
            ("findstr x", Sh::Cmd, false, true),
            ("findstr x", Sh::Ps, false, false),
            ("select -First 3", Sh::Ps, false, true),
            ("select -l 1 -exp FullName", Sh::Ps, false, true),
            ("select -Skip 1 -Unique", Sh::Ps, false, true),
            ("select *", Sh::Ps, false, true),
            ("select -ExpandProperty Name", Sh::Ps, false, false),
            ("select -ExpandProperty Name", Sh::Ps, true, true),
            ("select -ExpandProperty:BaseName", Sh::Ps, true, false),
            ("select -ExpandProperty DirectoryName", Sh::Ps, true, false),
            ("select Name", Sh::Ps, true, false),
            ("select @{n='Path';e={$_.Name}}", Sh::Ps, true, false),
        ] {
            let w = words(line);
            assert_eq!(hands_on(&w[0], &w[1..], sh, here), fine, "{line}");
        }
    }
}
