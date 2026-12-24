//! Where cmd takes a line apart. To cmd a comma, a semicolon and `=` are blanks as well:
//! `type;.env` reads the file, and `del a,b` deletes two.

/// cmd's own commands that take files or folders by name.
pub(super) const OWN: &[&str] = &["type", "copy", "move", "ren", "rename", "del", "erase", "rd", "rmdir", "md", "mkdir", "mklink", "dir"];
/// Those that go to a folder. What follows is one path, whatever stands in it.
pub(super) const GOES: &[&str] = &["cd", "chdir", "pushd"];

/// Whose words are being read.
#[derive(Clone, Copy, PartialEq, Debug)]
enum At {
    /// The next word names a command.
    Name,
    /// The condition of an `if`: 0 at its first word, 1 one word more, 2 the sign that compares.
    If(u8),
    /// `for %i in`, the list in its brackets, and what is between that and its `do`.
    For,
    List,
    Do,
    /// The words of one of cmd's own commands.
    Own,
    /// The path for `cd` has not begun yet.
    Path,
    /// Another program gets its line as it stands: `--mode=a,b`.
    Other,
}

fn separates(c: char) -> bool {
    matches!(c, ',' | ';' | '=')
}

/// What comes behind the word `w`. `prefix`: a command follows a word like `call`, with options
/// in between.
fn behind(at: At, w: &str, in_quotes: bool, prefix: &mut bool) -> At {
    let w = w.trim_start_matches('@').to_ascii_lowercase();
    match at {
        At::Name => match w.rsplit(['\\', '/']).next().unwrap_or_default() {
            "" if w.is_empty() && !in_quotes => At::Name,
            "call" | "do" | "else" | "start" | "cmd" | "cmd.exe" => {
                *prefix = true;
                At::Name
            }
            _ if *prefix && (w.starts_with('/') || in_quotes) => At::Name,
            _ if in_quotes => At::Other,
            "if" => At::If(0),
            "for" => At::For,
            n if GOES.contains(&n) => At::Path,
            n if OWN.contains(&n) => At::Own,
            // `%x%,.env`: it may be one of them.
            n if n.len() > 2 && n.starts_with(['%', '!']) && n.ends_with(['%', '!']) => At::Own,
            _ => At::Other,
        },
        At::If(_) if w.is_empty() && !in_quotes => at,
        At::If(0) => match w.as_str() {
            "/i" | "not" => at,
            "exist" | "defined" | "errorlevel" | "cmdextversion" => At::If(1),
            _ if w.ends_with("==") => At::If(1),
            _ if w.contains("==") => At::Name,
            _ => At::If(2),
        },
        At::If(2) if w.len() < 3 || !w.starts_with("==") => At::If(1),
        At::If(_) => At::Name,
        At::For | At::Do if w == "do" => At::Name,
        _ => at,
    }
}

/// Whether the name `w` ends where `rest` begins, without a blank: `del/q`, `type.\x`, `rd\x`.
fn glued(w: &str, rest: &[char]) -> bool {
    // (Their names are short. A long word is not looked at again at each of its dots.)
    if w.len() > 12 {
        return false;
    }
    let w = w.trim_start_matches('@').to_ascii_lowercase();
    let files = OWN.contains(&w.as_str()) || GOES.contains(&w.as_str());
    match rest {
        ['/', ..] => files || matches!(w.as_str(), "if" | "for" | "cmd" | "start" | "call"),
        ['\\', ..] | ['.', '\\', ..] | ['.', '.', '\\', ..] => files,
        _ => false,
    }
}

/// How long `%x:~0,3%` or `%x:a=b%` is at the start of `rest`. cmd puts in what it stands for before
/// it looks for words, so nothing in it is a blank.
fn part_of_a_variable(rest: &[char]) -> Option<usize> {
    let sign = *rest.first().filter(|s| matches!(s, '%' | '!'))?;
    let end = rest.iter().take(200).skip(1).position(|x| *x == sign || x.is_whitespace() || matches!(x, '"' | '&' | '|' | '<' | '>' | '^'))? + 1;
    let colon = rest[1..end].iter().position(|x| *x == ':')? + 1;
    let (name, how) = (&rest[1..colon], &rest[colon + 1..end]);
    let parts: Vec<&[char]> = how.split(|x| separates(*x)).collect();
    let whole = match how {
        ['~', numbers @ ..] => parts.len() < 3 && numbers.iter().all(|x| x.is_ascii_digit() || matches!(x, '-' | ',')),
        // (Of `%x:a=.env;b%` cmd reads `.env` when there is no `x`.)
        _ => how.contains(&'=') && parts[1..parts.len() - 1].iter().all(|p| p.is_empty()),
    };
    (rest[end] == sign && !name.is_empty() && !name.iter().any(|x| separates(*x)) && whole).then_some(end + 1)
}

/// The letters of a line for cmd, with a blank wherever cmd sees one: `type;.env`, `del a,b`,
/// `type^ x`, `more <,x`. As many letters as before.
pub(super) fn blanks(cmd: &str) -> Vec<char> {
    let mut c: Vec<char> = cmd.chars().collect();
    let (mut at, mut word, mut prefix) = (At::Name, String::new(), false);
    // The word stands in quotes, and a quote is open.
    let (mut in_quotes, mut quote) = (false, false);
    // The name of a file behind `<` or `>` comes (false) or has begun (true).
    let mut file: Option<bool> = None;
    let mut blocks = 0usize;
    macro_rules! end_word {
        () => {
            at = behind(at, &word, in_quotes, &mut prefix);
            word.clear();
            in_quotes = false;
        };
    }
    let mut i = 0;
    while i < c.len() {
        let (ch, next) = (c[i], c.get(i + 1).copied());
        // (Over the end of the line, as `split` reads it.)
        if quote {
            quote = ch != '"';
            if file.is_none() {
                word.push(ch);
            }
            i += 1;
            continue;
        }
        if let Some(n) = part_of_a_variable(&c[i..]) {
            match file {
                Some(_) => file = Some(true),
                None => word.extend(&c[i..i + n]),
            }
            if at == At::Path {
                at = At::Other;
            }
            i += n;
            continue;
        }
        // The name of another program: the rest of its line stays as it is.
        let ends = matches!(ch, '(' | ',' | ';' | '=') || (ch == '^' && next.is_some_and(separates));
        if ends && at == At::Name && file.is_none() && behind(at, &word, in_quotes, &mut prefix.clone()) == At::Other {
            at = At::Other;
        }
        match ch {
            '^' if next.is_some_and(|n| n.is_whitespace() && !matches!(n, '\n' | '\r')) && !matches!(at, At::For | At::List) => {
                c[i] = ' ';
                continue;
            }
            '^' if next.is_some_and(separates) && (file.is_some() || matches!(at, At::Name | At::If(_) | At::Own | At::Path)) => {
                c[i] = ' ';
                continue;
            }
            '^' => {
                match file {
                    Some(_) => file = Some(true),
                    None => word.extend(next.filter(|n| !matches!(n, '\n' | '\r'))),
                }
                if at == At::Path {
                    at = At::Other;
                }
                i += 1 + usize::from(c[i + 1..].starts_with(&['\r', '\n']));
            }
            // The list of a loop may have several lines.
            '\n' | '\r' if at == At::List => {}
            '&' | '|' | '\n' | '\r' => {
                (at, prefix, file, in_quotes, quote) = (At::Name, false, None, false, false);
                word.clear();
            }
            '<' | '>' => {
                // `2>nul type x`: the number belongs to the sign.
                if file.is_none() && !word.bytes().all(|b| b.is_ascii_digit()) {
                    end_word!();
                }
                word.clear();
                while c.get(i + 1) == Some(&ch) {
                    i += 1;
                }
                if c.get(i + 1) == Some(&'&') {
                    i += 1 + c[i + 2..].iter().take_while(|x| x.is_ascii_digit()).count();
                    file = None;
                } else {
                    file = Some(false);
                }
            }
            _ if ch.is_whitespace() => match file {
                Some(begun) => file = (!begun).then_some(false),
                None => {
                    end_word!();
                }
            },
            _ if separates(ch) && file.is_some() => {
                c[i] = ' ';
                continue;
            }
            // `"%x%"=="y"` is one word of a condition.
            '=' if matches!(at, At::If(_)) && (next == Some('=') || word.ends_with('=')) => word.push(ch),
            _ if separates(ch) && at != At::Other => {
                c[i] = ' ';
                continue;
            }
            _ if file.is_some() => {
                file = Some(true);
                quote = ch == '"';
            }
            '(' if matches!(at, At::Name | At::If(_) | At::For | At::Do) => {
                end_word!();
                if at == At::For {
                    at = At::List;
                } else {
                    (at, prefix) = (At::Name, false);
                    blocks += 1;
                }
            }
            ')' if at == At::List => at = At::Do,
            ')' if blocks > 0 => {
                blocks -= 1;
                (at, prefix, in_quotes) = (At::Name, false, false);
                word.clear();
            }
            '/' | '\\' | '.' if at == At::Name && glued(&word, &c[i..]) => {
                end_word!();
                continue;
            }
            // `@ type x`: the sign alone.
            '@' if at == At::Name && word.is_empty() && next.is_some_and(|n| n.is_whitespace() || separates(n)) => c[i] = ' ',
            _ => {
                if at == At::Path {
                    at = At::Other;
                }
                (quote, in_quotes) = (ch == '"', in_quotes || ch == '"');
                word.push(ch);
            }
        }
        i += 1;
    }
    c
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_what_cmd_takes_apart_becomes_a_blank() {
        for (line, is) in [
            ("type;.env", "type .env"),
            ("type a,b;c=d", "type a b c d"),
            ("type^ a^,b", "type  a  b"),
            ("type \"a,b\",c", "type \"a,b\" c"),
            (",;type,x&@,type;y", "  type x&  type y"),
            ("t^ype,a^b", "t^ype a^b"),
            ("cd;a,b", "cd a,b"),
            ("cd /d,x", "cd /d,x"),
            ("del/q;a", "del/q a"),
            ("type.\\a;b", "type.\\a b"),
            ("type.exe a;b", "type.exe a;b"),
            ("npm x --a=b,c;d", "npm x --a=b,c;d"),
            ("npm x^ --a^,b", "npm x  --a^,b"),
            ("%x%,a;b", "%x% a b"),
            ("%dir%\\a.exe b;c", "%dir%\\a.exe b;c"),
            ("more <,a", "more < a"),
            ("npm x>;a=b,c", "npm x> a b,c"),
            ("npm x 2>&1,b", "npm x 2>&1,b"),
            (">a,type,b", ">a type b"),
            ("2>nul,type;b", "2>nul type b"),
            ("if \"%x%\"==\"a,b\" npm a=b", "if \"%x%\"==\"a,b\" npm a=b"),
            ("if;a==b,type;c", "if a==b type c"),
            ("if a equ,b,type;c", "if a equ b type c"),
            ("if /i,not,exist;a;npm b=c", "if /i not exist a npm b=c"),
            ("for,%i,in,(a;b),do,npm %i=c", "for %i in (a b) do npm %i=c"),
            ("for /f tokens^=1^,2 %i in (a) do type;%i", "for /f tokens^=1^,2 %i in (a) do type %i"),
            ("for %i in (a) do (type;%i) else,del,b", "for %i in (a) do (type %i) else del b"),
            ("for %i in (a) b (npm c;d", "for %i in (a) b (npm c;d"),
            ("python -c print(1,2)", "python -c print(1,2)"),
            ("foo^,a;b", "foo^,a;b"),
            ("foo(a,b) c,d", "foo(a,b) c,d"),
            ("else(type;a)", "else(type a)"),
            (">\"a;b\" type;c", ">\"a;b\" type c"),
            ("2>&1 type;c", "2>&1 type c"),
            ("cmd /c;type;a", "cmd /c type a"),
            ("cmd /c npm a=b", "cmd /c npm a=b"),
            ("start \"a,b\" /b,type,c", "start \"a,b\" /b type c"),
            ("set a=b;c", "set a=b;c"),
            ("echo a;b\ntype;c", "echo a;b\ntype c"),
            ("type \"a;b\ntype;c", "type \"a;b\ntype;c"),
            ("type %x:~0,3%;%x:~-3,-1%", "type %x:~0,3% %x:~-3,-1%"),
            ("type %x:a=b%,%x:,=;%", "type %x:a=b% %x:,=;%"),
            ("type !x:a=b!;c>%x:a=b%;d", "type !x:a=b! c>%x:a=b% d"),
            ("%x:~0,3%,a;b", "%x:~0,3% a b"),
            ("type %x:a=b;c%", "type %x:a b c%"),
            ("type 100%,%a%;b", "type 100% %a% b"),
            ("type %a;b", "type %a b"),
            ("cd %x:a=b%;c", "cd %x:a=b%;c"),
            ("for %i in (a;b\nmd c,d) do set K=%i& type;%K%", "for %i in (a b\nmd c d) do set K=%i& type %K%"),
            ("caf\u{e9},a", "caf\u{e9},a"),
            ("type,caf\u{e9};a", "type caf\u{e9} a"),
            ("type ^\r\na;b", "type ^\r\na b"),
            ("type,", "type "),
            ("^", "^"),
            ("", ""),
        ] {
            let got: String = super::blanks(line).into_iter().collect();
            assert_eq!(got, is, "{line}");
            assert_eq!(got.chars().count(), line.chars().count(), "{line}");
        }
    }
}
