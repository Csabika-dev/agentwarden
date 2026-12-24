//! The patterns of Windows' own file system, as cmd and PowerShell's `-Filter` use them: `*.htm`
//! takes `index.html` too, `notes.*` takes `notes`, `??.txt` takes `a.txt`, and a pattern can fit the
//! short name (`MYNOTE~1.TXT`) that Windows gives a file besides its own. (PowerShell's own patterns
//! and those of Bash do none of this.) The tests are what cmd and PowerShell 5.1 really took.

enum Sign {
    One(char),
    /// `*`
    Any,
    /// `*` in front of a point: as far as the last point of the name.
    ToTheLastPoint,
    /// `?`: at a point and at the end of the name it takes nothing.
    OneOrNone,
    /// A point in front of a wildcard: at the end of the name it is not needed.
    Point,
}

fn expression(pattern: &str) -> Vec<Sign> {
    // (`[[]`: a bracket that is only a sign.)
    let c: Vec<char> = if pattern == "*.*" { vec!['*'] } else { pattern.replace("[[]", "[").chars().collect() };
    let sign = |(k, x): (usize, &char)| match (x, c.get(k + 1)) {
        ('?', _) => Sign::OneOrNone,
        ('*', Some('.')) => Sign::ToTheLastPoint,
        ('*', _) => Sign::Any,
        ('.', Some('*' | '?')) => Sign::Point,
        (x, _) => Sign::One(*x),
    };
    let mut all: Vec<Sign> = c.iter().enumerate().map(sign).collect();
    if pattern.ends_with("*.") {
        all.pop();
    }
    all
}

fn fits(e: &[Sign], name: &[char]) -> bool {
    let last_point = name.iter().rposition(|x| *x == '.');
    // `at[k]`: what stands before the k-th sign fits the name so far.
    let mut at = vec![false; e.len() + 1];
    at[0] = true;
    for i in 0..=name.len() {
        let x = name.get(i);
        // What takes nothing here.
        for k in 0..e.len() {
            at[k + 1] |= at[k]
                && match e[k] {
                    Sign::Any | Sign::ToTheLastPoint => true,
                    Sign::OneOrNone => x.is_none_or(|x| *x == '.'),
                    Sign::Point => x.is_none(),
                    Sign::One(_) => false,
                };
        }
        let Some(x) = x else { break };
        let mut next = vec![false; e.len() + 1];
        for k in (0..e.len()).filter(|k| at[*k]) {
            match e[k] {
                Sign::Any => next[k] = true,
                Sign::ToTheLastPoint => next[k] |= last_point != Some(i),
                Sign::OneOrNone => next[k + 1] |= *x != '.',
                Sign::Point => next[k + 1] |= *x == '.',
                Sign::One(c) => next[k + 1] |= *x == c,
            }
        }
        at = next;
    }
    at[e.len()]
}

/// The short names Windows can have given a file: `my notes.txt` → `mynote~1.txt`. (Which number it
/// got only the disk knows, and some disks have no short names.)
fn short_names(name: &str) -> Vec<Vec<char>> {
    let bare = name.trim_start_matches(['.', ' ']);
    let (base, ending) = bare.rsplit_once('.').unwrap_or((bare, ""));
    let odd = |c: char| matches!(c, '+' | ',' | ';' | '=' | '[' | ']') || !c.is_ascii();
    let is_short = |s: &str, most: usize| s.chars().count() <= most && !s.contains(|c| odd(c) || matches!(c, ' ' | '.'));
    if bare.len() == name.len() && is_short(base, 8) && is_short(ending, 3) {
        return vec![];
    }
    let short = |s: &str, most: usize| -> String { s.chars().filter(|c| !matches!(c, ' ' | '.')).map(|c| if odd(c) && c.is_ascii() { '_' } else { c }).take(most).collect() };
    let (base, ending) = (short(base, 6), short(ending, 3));
    let point = if ending.is_empty() { "" } else { "." };
    (1..=9).map(|n| format!("{base}~{n}{point}{ending}").chars().collect()).collect()
}

/// Whether the pattern takes a file of this name.
pub fn takes(pattern: &str, name: &str) -> bool {
    let name = name.to_lowercase();
    let e = expression(pattern);
    fits(&e, &name.chars().collect::<Vec<_>>()) || short_names(&name).iter().any(|s| fits(&e, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `del /q` took with cmd on Windows 11, in a folder with these files.
    #[test]
    fn a_pattern_takes_what_cmd_took() {
        let plain = "index.html|page.htm|a.txt|a.txt1|ab.txt|abc.txt|my|notes|notes.md|notes.txt|notes.md.bak|x.logs|x.log|.gitignore|.txt|a.b.txt";
        let odd = "my notes.txt|my long notes.txt|my.notes.txt|mynotes.txt|application.log|application.login|x1.log|[id].tsx|größe.txt|größenordnung.txt|a+b.txt|x.c|x.cpp|x.class|ab|a b|.env|.env.local|data.json|data.js|data.jsx";
        for (all, pattern, want) in [
            (plain, "*.htm", "index.html|page.htm"),
            (plain, "*.txt", "a.txt|a.txt1|ab.txt|abc.txt|notes.txt|.txt|a.b.txt"),
            (plain, "??.txt", "a.txt|ab.txt|.txt"),
            (plain, "*.*", plain),
            (plain, "*.", "my|notes|.gitignore|.txt"),
            (plain, "notes.*", "notes|notes.md|notes.txt|notes.md.bak"),
            (plain, "*.log", "x.logs|x.log"),
            (plain, "n*.*", "notes|notes.md|notes.txt|notes.md.bak"),
            (plain, "?????", "my|notes|.txt"),
            (plain, "a?.*", "a.txt|a.txt1|ab.txt|a.b.txt"),
            (plain, "*t", "a.txt|a.txt1|ab.txt|abc.txt|notes.txt|.txt|a.b.txt"),
            (plain, ".*", ".gitignore|.txt"),
            (odd, "*.js", "data.js"),
            (odd, "*.c", "x.c"),
            (odd, "myn*.txt", "my notes.txt|my.notes.txt|mynotes.txt"),
            (odd, "my*.txt", "my notes.txt|my long notes.txt|my.notes.txt|mynotes.txt"),
            (odd, "????????.txt", "my notes.txt|my long notes.txt|my.notes.txt|mynotes.txt|größe.txt|größenordnung.txt|a+b.txt"),
            (odd, "applic*.log", "application.log|application.login"),
            (odd, "x1.*", "x1.log"),
            (odd, "[[]id].*", "[id].tsx"),
            (odd, "a?b.txt", "a+b.txt"),
            (odd, "??", "ab"),
            (odd, "a*.", "ab|a b"),
            (odd, "env*", ".env|.env.local"),
            (odd, "*.env", ".env"),
            (odd, "data.js*", "data.json|data.js|data.jsx"),
            (odd, "a_b*", "a+b.txt"),
            (odd, "*.loc", ".env.local"),
            (odd, "my??????.txt", "my notes.txt|my long notes.txt|my.notes.txt|mynotes.txt"),
            (odd, "?.*", "x.c|x.cpp|x.class|.env|.env.local"),
            (odd, "*b", "ab|a b"),
            (odd, "*.cla", "x.class"),
            (odd, "??.???", "x1.log|x.c|x.cpp|ab|.env"),
        ] {
            let took: Vec<&str> = all.split('|').filter(|n| takes(pattern, n)).collect();
            assert_eq!(took.join("|"), want, "{pattern}");
        }
        // Which number a short name got is not known here: every file that can have it.
        for (pattern, want) in [("*~1.txt", "my notes.txt|my long notes.txt|größe.txt|größenordnung.txt|a+b.txt"), ("m*1.*", "my notes.txt|my long notes.txt"), ("*2.txt", "my.notes.txt")] {
            assert!(want.split('|').all(|n| takes(pattern, n)), "{pattern}");
            assert!(!takes(pattern, "mynotes.txt") && !takes(pattern, "x1.log"), "{pattern}");
        }
        // No pattern is slow.
        assert!(!takes(&"*a".repeat(120), &"ab".repeat(100)));
    }
}
