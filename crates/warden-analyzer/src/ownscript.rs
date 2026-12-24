//! Claude Code's own encoded PowerShell script: is a decoded script that one, and nothing else?
//!
//! On Windows, Claude Code has PowerShell take a command apart before it runs it. It hands the
//! script for that over encoded, so an ordinary run starts one with every command. Anywhere else
//! an encoded script is a way to hide one, and an alert (rules.rs).
//!
//! What tells them apart is the whole script. Its beginning does not: anything can follow it. The
//! program that started it does not either: a program can name another one as its parent. So
//! the script has to take a command from its input, have PowerShell's parser take it apart and
//! print the result, and every word in it has to be on the lists below. With these words a script
//! can read, compare and print. It cannot start a program, open a file or a connection, or run a
//! text as code. A new version of Claude Code may change its script within these words. A script
//! with any other word, or in any other form than the few read here, is not known.
use std::collections::HashSet;

/// How the script begins. It has PowerShell look for commands and modules only in its own folder,
/// so the few commands below are Windows' own, whatever the agent has put elsewhere.
const START: &str = "trap{exit 1};$env:PSModulePath=$PSHOME+'/Modules';$env:PATH=$PSHOME;$ErrorActionPreference='SilentlyContinue';";

/// The functions that the script defines itself.
const FUNCTIONS: &[&str] = &["write-result", "get-rawcommandelements", "get-rawredirections", "get-securitypatterns", "process-blockstatements"];
/// What may stand after a `|`. (The only other command is `Get-Alias`, which lists names.)
const AFTER_PIPE: &[&str] = &["convertto-json", "foreach-object", "where-object"];
/// Operators, and the parameters of the functions and commands above.
const DASHES: &[&str] = &[
    "is", "isnot", "and", "or", "not", "eq", "ne", "gt", "ge", "lt", "le", "like", "notlike", "match", "notmatch", "contains", "notcontains", "in", "notin", "replace", "split",
    "join", "cmdast", "redirections", "block", "depth", "compress",
];
const METHODS: &[&str] = &[
    "readtoend", "readline", "getbytes", "getstring", "dispose", "gettype", "add", "tostring", "find", "findall", "trim", "split", "getassemblies", "writeline", "flush",
];
/// The parts of a parsed command. Only their names are compared.
const LANGUAGE: &str = "system.management.automation.language.";
/// Other types that a value may be turned into or compared with.
const TYPES: &[&str] = &["ref", "void", "bool", "string", "int", "system.diagnostics.stackframeextensions, system.diagnostics.stacktrace"];
/// Types that are used themselves, each with what is used of it (what is called has a bracket).
const STATICS: &[(&str, &[&str])] = &[
    ("console", &["in", "out", "setin("]),
    ("system.convert", &["tobase64string(", "frombase64string("]),
    ("system.text.encoding", &["utf8"]),
    ("system.management.automation.language.parser", &["parseinput("]),
    ("system.collections.arraylist", &["new("]),
    ("io.stringreader", &["new("]),
    ("appdomain", &["currentdomain"]),
];
/// The variables whose block the script runs. (Others can hold a file before the script sets them:
/// `$PROFILE` is one.)
const BLOCKS: &[&str] = &["parsescript", "leaveloadguard"];
/// Variables with PowerShell itself behind them, or that change what a command does.
const NOT_VARIABLES: &[&str] = &["executioncontext", "host", "pscmdlet", "myinvocation", "psdefaultparametervalues", "pshome", "ofs"];

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    /// One line break or more.
    Line,
    Text,
    Number,
    /// `$name` or `$script:name`
    Var(String),
    /// `[Name]`
    Type(String),
    /// `.name` right after a value
    Member(String),
    /// `::name` right after a type
    Static(String),
    /// `-name`
    Dash(String),
    Word(String),
    /// `@{`
    Table,
    Sign(u8),
}
use Tok::*;

impl Tok {
    /// Something that has a value, so that a `.name` or `[0]` can follow.
    fn is_value(&self) -> bool {
        matches!(self, Text | Var(_) | Type(_) | Member(_) | Static(_) | Sign(b')' | b']'))
    }
    /// Whether `next` may stand right behind this piece, with no space. PowerShell reads two
    /// pieces that touch as one name in many places: `$a$b`, `1$a` and `-and'x'` can be programs.
    fn may_touch(&self, next: &Tok) -> bool {
        match self {
            Number => matches!(next, Sign(b')' | b']' | b'}' | b',' | b';' | b'|')),
            Text | Var(_) | Member(_) | Static(_) | Sign(b')' | b']') => match next {
                Member(_) | Sign(b')' | b']' | b'}' | b'[' | b',' | b';' | b'|' | b'=' | b'+' | b'-') => true,
                Sign(b'(') => matches!(self, Member(_) | Static(_)),
                Sign(b'{') | Var(_) => *self == Sign(b')'),
                _ => false,
            },
            Dash(_) => matches!(next, Sign(b'(' | b')')),
            _ => true,
        }
    }
}

/// The script in pieces; None as soon as something is not one of the forms above. That includes
/// comments, `"text"` (which can run code), backquotes, redirections and every character beyond
/// ASCII, also inside a text: a typographic quotation mark ends a text that began with a plain one.
fn pieces(s: &str) -> Option<Vec<Tok>> {
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(b'\n');
    let letter = |c: u8| c.is_ascii_alphabetic() || c == b'_';
    // The name that begins at `i`, in small letters: PowerShell does not tell them apart.
    let name = |i: usize, also: &[u8]| {
        let end = (i..b.len()).find(|&k| !(letter(b[k]) || b[k].is_ascii_digit() || also.contains(&b[k]))).unwrap_or(b.len());
        (s[i..end].to_ascii_lowercase(), end)
    };
    let mut out: Vec<Tok> = Vec::new();
    let (mut i, mut touching) = (0, false);
    while i < b.len() {
        let after_value = touching && out.last().is_some_and(Tok::is_value);
        let c = b[i];
        let (tok, end) = match c {
            b' ' | b'\t' => {
                touching = false;
                i += 1;
                continue;
            }
            b'\r' | b'\n' => {
                touching = false;
                i += 1;
                if out.last() != Some(&Line) {
                    out.push(Line);
                }
                continue;
            }
            b'\'' => {
                let mut k = i + 1;
                loop {
                    k += b[k..].iter().position(|&x| x == b'\'')? + 1;
                    if at(k) != b'\'' {
                        break;
                    }
                    k += 1; // '' stands for one '
                }
                (Text, k)
            }
            b'"' if b[i..].starts_with(b"\" \"") => (Text, i + 3),
            b'$' if letter(at(i + 1)) => {
                let (n, end) = name(i + 1, b"");
                match at(end) {
                    b':' if n == "script" && letter(at(end + 1)) => {
                        let (n, end) = name(end + 1, b"");
                        (Var(n), end)
                    }
                    b':' => return None, // $env:, $function:, ...
                    _ => (Var(n), end),
                }
            }
            b'[' if letter(at(i + 1)) => {
                let (n, end) = name(i + 1, b"., ");
                if at(end) != b']' || after_value {
                    return None;
                }
                (Type(n), end + 1)
            }
            b'[' if after_value => (Sign(c), i + 1),
            b'.' if letter(at(i + 1)) && after_value => {
                let (n, end) = name(i + 1, b"");
                (Member(n), end)
            }
            b'.' if at(i + 1) == b' ' && !after_value => (Sign(c), i + 1),
            b':' if at(i + 1) == b':' && letter(at(i + 2)) && touching && matches!(out.last(), Some(Type(_))) => {
                let (n, end) = name(i + 2, b"");
                (Static(n), end)
            }
            b'-' if letter(at(i + 1)) => {
                let (n, end) = name(i + 1, b"-");
                (Dash(n), end)
            }
            b'0'..=b'9' | b'-' if c != b'-' || (at(i + 1).is_ascii_digit() && !after_value) => {
                let end = (i + 1..b.len()).find(|&k| !b[k].is_ascii_digit()).unwrap_or(b.len());
                // (`7z` and `10.exe` are programs, not numbers.)
                if letter(at(end)) || at(end) == b'.' {
                    return None;
                }
                (Number, end)
            }
            _ if letter(c) && !after_value => {
                let (n, end) = name(i, b"-");
                // With anything else right behind it, it would be another name.
                if !matches!(at(end), b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'{' | b'}' | b';' | b'|' | b'=') {
                    return None;
                }
                (Word(n), end)
            }
            b'@' if at(i + 1) == b'{' => (Table, i + 2),
            b'@' if at(i + 1) == b'(' => (Sign(b'('), i + 2),
            b'(' | b')' | b'{' | b'}' | b']' | b'=' | b'+' | b'-' | b',' | b';' | b'|' | b'&' => (Sign(c), i + 1),
            _ => return None,
        };
        if touching && out.last().is_some_and(|t| !t.may_touch(&tok)) {
            return None;
        }
        out.push(tok);
        i = end;
        touching = true;
    }
    Some(out)
}

/// Whether a decoded script is Claude Code's command reader, and nothing else.
pub fn only_reads_commands(script: &str) -> bool {
    script.strip_prefix(START).and_then(pieces).is_some_and(|t| known(&t).is_some())
}

fn known(t: &[Tok]) -> Option<()> {
    let sign = |i: usize, c: u8| t.get(i) == Some(&Sign(c));
    let word = |i: usize, w: &str| matches!(t.get(i), Some(Word(x)) if x == w);
    let ends = |i: usize| matches!(t.get(i), None | Some(Line | Sign(b';')));
    let need = |yes: bool| yes.then_some(());
    let past_line = |i: usize| if t.get(i) == Some(&Line) { i + 1 } else { i };

    // The other bracket of each one, and which is the innermost open one at every place.
    let (mut open, mut other, mut inside) = (Vec::new(), vec![0; t.len()], Vec::with_capacity(t.len()));
    for (i, tok) in t.iter().enumerate() {
        inside.push(open.last().copied());
        match tok {
            Table | Sign(b'(' | b'{' | b'[') => open.push(i),
            Sign(c @ (b')' | b'}' | b']')) => {
                let from: usize = open.pop()?;
                need(matches!((&t[from], c), (Sign(b'('), b')') | (Sign(b'['), b']') | (Sign(b'{') | Table, b'}')))?;
                (other[from], other[i]) = (i, from);
            }
            _ => {}
        }
    }
    need(open.is_empty())?;

    // `& $name` and `. $name` run what is in the variable.
    let called: HashSet<&String> = (1..t.len()).filter(|&i| sign(i - 1, b'&') || sign(i - 1, b'.')).filter_map(|i| if let Var(v) = &t[i] { Some(v) } else { None }).collect();

    let (mut defined, mut reads, mut parses, mut prints) = (HashSet::new(), false, false, false);
    for (i, tok) in t.iter().enumerate() {
        // `param(...)` is no value: a statement begins after it.
        let before = i.checked_sub(1).filter(|&k| !(sign(k, b')') && other[k] > 0 && word(other[k] - 1, "param"))).map(|k| &t[k]);
        // Whether an operator has something to go on with. At the beginning of a statement
        // PowerShell takes most of them for the name of a program.
        let goes_on = before.is_some_and(|b| b.is_value() || *b == Number);
        // Whether a statement begins here, or at least a command. Anywhere else PowerShell takes a
        // keyword for the name of a program, or for an argument.
        let starts = matches!(before, None | Some(Line | Sign(b';' | b'{' | b'}')));
        let begins = starts || matches!(before, Some(Sign(b'(' | b'=')));
        // Directly in the braces of a `switch` a text is not read as elsewhere: `$x=@{a=1}` there is
        // a text and a block. So there are only plain texts there, each with its block.
        let in_switch = inside[i].is_some_and(|k| sign(k, b'{') && k > 0 && sign(k - 1, b')') && other[k - 1] > 0 && word(other[k - 1] - 1, "switch"));
        if in_switch {
            need(match tok {
                Text => sign(i + 1, b'{'),
                Word(w) => w == "default" && sign(i + 1, b'{'),
                Sign(b'{') => matches!(before, Some(Text | Word(_))),
                _ => matches!(tok, Line | Sign(b'}' | b';')),
            })?;
        }
        match tok {
            Line | Text | Number | Table => {}
            Var(v) => {
                need(!NOT_VARIABLES.contains(&v.as_str()) && !v.ends_with("preference"))?;
                if called.contains(v) {
                    // Only ever a block of this script: what else is done with it could make it a
                    // text, and a text would be the name of a program.
                    let run = matches!(before, Some(Sign(b'&' | b'.'))) && BLOCKS.contains(&v.as_str()) && (ends(i + 1) || sign(i + 1, b')') || sign(i + 1, b'}'));
                    let set = sign(i + 1, b'=') && sign(i + 2, b'{') && ends(other[i + 2] + 1);
                    let asked = i >= 2 && word(i - 2, "if") && sign(i - 1, b'(') && sign(i + 1, b')');
                    need(run || set || asked)?;
                }
            }
            Type(n) => match t.get(i + 1) {
                Some(Static(m)) => {
                    let (_, used) = STATICS.iter().find(|(ty, _)| ty == n)?;
                    need(used.iter().any(|u| if sign(i + 2, b'(') { u.strip_suffix('(') == Some(m) } else { u == m }))?;
                    reads |= n == "console" && m == "in";
                    parses |= m == "parseinput";
                }
                _ => need(TYPES.contains(&n.as_str()) || n.strip_prefix(LANGUAGE).is_some_and(|x| x.bytes().all(|c| c.is_ascii_alphanumeric())))?,
            },
            Static(_) => {} // checked with its type
            Member(_) | Sign(b'[') if !goes_on => return None,
            Member(m) if sign(i + 1, b'(') => {
                need(METHODS.contains(&m.as_str()))?;
                match m.as_str() {
                    // With a name in the brackets it would give any type there is.
                    "gettype" => need(sign(i + 2, b')'))?,
                    // They run the block that they are given: one that stands here.
                    "find" | "findall" => {
                        let block = past_line(i + 2);
                        need(sign(block, b'{') && sign(other[block] + 1, b','))?;
                    }
                    _ => {}
                }
            }
            Member(_) => need(!sign(i + 1, b'{'))?, // `.name{ }` is a call, too
            Dash(d) => {
                let of_command = matches!(before, Some(Word(w)) if w == "convertto-json" || FUNCTIONS.contains(&w.as_str()));
                need(DASHES.contains(&d.as_str()) && (goes_on || of_command || matches!(d.as_str(), "not" | "join")))?;
                need(!d.starts_with("is") || matches!(t.get(i + 1), Some(Type(_))))?;
            }
            Word(_) if sign(i + 1, b'=') => {
                // The name of an entry in a table; anywhere else it would be a command.
                need(inside[i].is_some_and(|k| t[k] == Table))?;
                need(match before? {
                    Table | Sign(b';') => true,
                    Line => i >= 2 && (t[i - 2].is_value() || matches!(t[i - 2], Number | Table | Sign(b'}'))),
                    _ => false,
                })?;
            }
            Word(w) => match w.as_str() {
                "function" => {
                    let Some(Word(f)) = t.get(i + 1) else { return None };
                    need(starts && FUNCTIONS.contains(&f.as_str()) && defined.insert(f) && (sign(i + 2, b'(') || sign(i + 2, b'{')))?;
                }
                "foreach" | "switch" | "if" | "while" => need((starts || before == Some(&Sign(b'='))) && sign(i + 1, b'('))?,
                // Only as the first thing in a block; further on it would be a command, too.
                "param" => need(t[..i].iter().rev().find(|x| **x != Line) == Some(&Sign(b'{')) && sign(i + 1, b'('))?,
                "try" | "trap" => need(starts && sign(i + 1, b'{'))?,
                "else" | "finally" | "catch" => need(before == Some(&Sign(b'}')) && sign(i + 1, b'{'))?,
                "elseif" => need(before == Some(&Sign(b'}')) && sign(i + 1, b'('))?,
                "in" => need(inside[i].is_some_and(|k| sign(k, b'(') && k > 0 && word(k - 1, "foreach")))?,
                "default" => need(in_switch)?,
                "return" | "exit" => need(starts)?,
                "break" | "continue" => need(starts && (ends(i + 1) || sign(i + 1, b'}')))?,
                // With a name in place of the block they would call what has that name.
                "foreach-object" | "where-object" => {
                    need(before == Some(&Sign(b'|')) && sign(i + 1, b'{'))?;
                    let after = other[i + 1] + 1;
                    need(ends(after) || matches!(t[after], Sign(b')' | b'}' | b'|')))?;
                }
                "convertto-json" => {
                    need(before == Some(&Sign(b'|')))?;
                    prints = true;
                }
                "get-alias" => need(begins && sign(i + 1, b'|'))?,
                w => need(FUNCTIONS.contains(&w) && (begins || matches!(before, Some(Word(b)) if b == "function" || b == "return")))?,
            },
            Sign(b'|') => {
                need(goes_on || matches!(before, Some(Word(_) | Sign(b'}'))))?;
                need(matches!(t.get(i + 1), Some(Word(w)) if AFTER_PIPE.contains(&w.as_str())))?;
            }
            Sign(b'=') if matches!(before, Some(Word(_))) => {} // the name of an entry, checked there
            Sign(b'=') => {
                // What is set stands at the beginning of its statement. Among the arguments of a
                // command `$x=@{a=1}` would be a text and a block, in a table `$x` the name of an entry.
                let mut k = i.checked_sub(1)?;
                while matches!(t[k], Member(_) | Sign(b']')) {
                    k = if t[k] == Sign(b']') { other[k] } else { k }.checked_sub(1)?;
                }
                need(matches!(t[k], Var(_)) && inside[k].is_none_or(|b| t[b] != Table) && (k == 0 || matches!(t[k - 1], Line | Sign(b';' | b'{' | b'}' | b'(' | b'='))))?;
            }
            Sign(b',') => need(goes_on || before == Some(&Sign(b'}')))?,
            Sign(b'+' | b'-') => need(goes_on)?,
            Sign(b'&') => need(begins && matches!(t.get(i + 1), Some(Var(_))))?,
            Sign(b'.') => need(matches!(t.get(i + 1), Some(Var(_))) && matches!(before, None | Some(Line | Sign(b';' | b'{'))))?,
            Sign(b'[') => need(matches!(t.get(i + 1), Some(Text | Number)) && sign(i + 2, b']'))?,
            Sign(_) => {}
        }
    }
    need(reads && parses && prints)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A command reader made for these tests, put together the way Claude Code's is.
    const BODY: &str = r#"
$Command = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))
function Write-Result($text) {
[Console]::Out.WriteLine($text)
}
function Get-RawCommandElements {
param($CmdAst)
$list = [System.Collections.ArrayList]::new()
foreach ($e in $CmdAst.CommandElements) {
$entry = @{ type = $e.GetType().Name; text = $e.Extent.Text }
if ($e -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
$entry.value = $e.Value -replace '\s+',' '
}
[void]$list.Add($entry)
}
return $list
}
if (-not $Command) {
Write-Result '{"valid":false}'
exit 0
}
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($Command, [ref]$tokens, [ref]$errors)
$found = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
$output = @{
valid = ($errors.Count -eq 0)
commands = @($found | ForEach-Object { @{ elements = @(Get-RawCommandElements -CmdAst $_) } })
}
Write-Result ($output | ConvertTo-Json -Depth 10 -Compress)
"#;
    const MIDDLE: &str = "\n$tokens = $null\n";

    /// The three ways to hand it over: as it is, tried on a sample first, and kept for more commands.
    pub fn plain() -> String {
        format!("{START}{BODY}")
    }
    fn tried(body: &str, then: &str) -> String {
        format!("{START}$parseScript={{{body}}};$realInput=[Console]::In;[Console]::SetIn([IO.StringReader]::new('QQA='));$null=&$parseScript;{then}")
    }
    pub fn warm() -> String {
        tried(BODY, "[Console]::SetIn($realInput);. $parseScript")
    }
    fn kept() -> String {
        tried(BODY, "while($null -ne ($line=$realInput.ReadLine())){[Console]::SetIn([IO.StringReader]::new($line));$answer=-join(&$parseScript);[Console]::Out.WriteLine($answer);[Console]::Out.Flush()}")
    }

    #[test]
    fn a_script_that_only_reads_commands_is_known() {
        for (n, s) in [plain(), warm(), kept()].iter().enumerate() {
            assert!(only_reads_commands(s), "form {n}");
            // Another version may use the same words in another way.
            assert!(only_reads_commands(&s.replace("$entry.value = $e.Value", "if ($e.Value.Length -gt 9) { continue }\n$entry.size = $e.Value.Length")), "form {n}");
        }
        for s in ["", START, BODY, &format!("{START}exit 0"), &format!("{START}[Console]::Out.WriteLine('hello')")] {
            assert!(!only_reads_commands(s), "{s:?}");
        }
        // PowerShell looks for commands in its own folder only because the beginning says so.
        for (from, to) in [("$env:PATH=$PSHOME;", ""), ("$env:PATH=$PSHOME;", "$env:PATH='Z:/';"), ("/Modules", "/Modules;Z:/"), ("trap{exit 1};", "trap{evil};")] {
            assert!(!only_reads_commands(&plain().replacen(from, to, 1)), "{to:?}");
        }
    }

    /// The real script with something added is another script, wherever it is added.
    #[test]
    fn whatever_is_added_to_it_is_seen() {
        let added = [
            // Programs, by name, by a text, and by what a variable holds.
            "evil", "evil.exe -x", ".\\evil", "Z:\\evil.exe", "7z", "10.exe", "evil-evil", "evil=1", "=evil", "-replace 'x','evil'", "+ evil", "& evil", "&evil", "& 'evil'", ". 'evil'", "& $x", ". $x", "&$x",
            "& $profile", "& ($x)", "&{evil}", "& $x.y", "& $parseScript.Ast", "$x;evil", "$x|evil", "$x | evil", "if ($x) { evil }", "{ evil }", "$y = { evil }", "$y = $(evil)", "$y = @(evil)", "1$x", "$x$y",
            "-and'evil'", "Start-Process evil", "Invoke-Item evil", "Set-Alias Get-Alias evil", "Import-Module evil", "New-Object evil", "Get-Content evil", "Set-Content evil evil", "sc evil evil", "cmd /c evil",
            // Text as code.
            "iex $Command", "$Command | iex", "Invoke-Expression $Command", "[scriptblock]::Create($Command)", "$ExecutionContext.InvokeCommand", "$ast.GetScriptBlock()", "$Command | ForEach-Object 'GetScriptBlock'",
            "$ast | ForEach-Object GetScriptBlock", "$ast | ForEach-Object -MemberName GetScriptBlock", "$ast | foreach GetScriptBlock", "$ast | % GetScriptBlock", "$ast.ForEach('GetScriptBlock')", "$ast.ForEach{evil}",
            // Methods and types beyond the lists, also by way of a value.
            "$x.Invoke()", "$x.Invoke{}", "$x.'Kill'()", "$x.\"Kill\"()", "$x.$y()", "$x.Kill()", "$x::Start('evil')", "[System.Diagnostics.Process]::Start('evil')", "[IO.File]::Delete('evil')",
            "[System.IO.File]", "[Console]::SetOut($x)", "[Console]::OpenStandardOutput()", "[Console]::In::x", "[AppDomain]::CurrentDomain.Load('evil')", "[System.Convert]::ToInt32('1')", "$e.GetType('evil')",
            "$ast.FindAll($x, $true)", "$ast.Find($x)", "[System.Management.Automation.Language.Parser]::ParseFile('evil', [ref]$x, [ref]$x)", "[System.Management.Automation.PowerShell]::Create()", "$x -as [type]", "$x -f 'a'",
            // What a text, a comment or a file name can hide.
            "$y = \"$(evil)\"", "$y = \"a\"", "$y = @\"\n$(evil)\n\"@", "$y = @'\nevil\n'@", "`evil", "ev`il", "$x`\nevil", "# evil", "<# #> evil", "$x > evil", "$x >> 'evil'", "$x 2>&1", "$x < evil",
            "\u{2018}evil\u{2019}", "\u{201c}$(evil)\u{201d}", "$x\u{a0}evil", "\u{85}evil", "'\u{2019};evil;\u{2018}'",
            // What the commands around it would do then.
            "$env:PATH = 'Z:\\'", "$env:X", "${env:PATH} = 'Z:\\'", "$function:x", "$global:x = 1", "$ErrorActionPreference = 'Stop'", "$PSDefaultParameterValues = @{}", "$host.EnterNestedPrompt()", "$OFS = 'evil'", "Write-Result @x",
            "function evil {}", "function Write-Result { }", "function script:Write-Result { }", "filter evil {}", "class evil {}", "using module evil", "switch -File evil {}", "foreach evil", "$x | foreach evil", "$x &", "$x && $y", "$x || $y",
            // Words that PowerShell knows in some places only, and what it reads in another way there.
            "Write-Result $x=@{evil=1}", "$y=@{$parseScript={evil}}", "$y=@{$x=1}", "switch ($x) { $y=@{evil=1} }", "switch ($x) { evil {} }", "switch ($x) { 'a' evil }", "default", "default evil", "in", "in evil", "$y = exit", "$y = return", "(exit)", "catch {}", "else {}",
            "if ($x) {} else evil", "$x | ForEach-Object {1} evil", "$x | ForEach-Object {1} $y", "$x | Where-Object {1} -like evil", "return if ($x) {}", "return exit", "Write-Result if ($x) {}", "Write-Result & $parseScript", "param evil", "$y = 1\nparam($n)", "$y = 1; param($n) evil",
            "break evil", "trap { evil }", "try { evil } catch {}", "@evil", "@(evil)", "@{ x = evil }", "$x[evil]", "$x[$y]", "(evil)", "--% evil",
        ];
        for script in [plain(), warm(), kept()] {
            let (start, body) = script.split_at(START.len());
            let forms = |x: &str| {
                [
                    format!("{start}{x};{}", body.trim_start()),
                    format!("{start}{x}\n{body}"),
                    script.replacen(MIDDLE, &format!("{MIDDLE}{x}\n"), 1),
                    script.replacen(MIDDLE, &format!("{MIDDLE}if ($x) {{ {x} }}\n"), 1),
                    script.replacen("return $list", &format!("{x}\nreturn $list"), 1),
                    format!("{script};{x}"),
                    format!("{script}\n{x}"),
                ]
            };
            // Something harmless in the same places is fine, so it is not the place that is refused.
            for s in forms("$y = 1") {
                assert!(only_reads_commands(&s), "{s}");
            }
            for x in added {
                for (n, s) in forms(x).iter().enumerate() {
                    assert!(!only_reads_commands(s), "{x:?} at place {n}");
                }
            }
        }
    }

    /// The block that it runs is one of its own, and stays that.
    #[test]
    fn what_it_runs_is_its_own_block() {
        let swapped = [
            "$parseScript='evil'", "$parseScript = $Command", "$script:parseScript = 'evil'", "$ParseScript='evil'", "$parseScript={} -replace '$','evil'", "$parseScript={}.Ast", "$parseScript={},'evil'",
            "$parseScript=({})", "$y=$parseScript='evil'", "$parseScript+='evil'", "$parseScript.x='evil'", "$parseScript,$y='evil','x'", "$y,$parseScript='x','evil'", "foreach($parseScript in 'evil'){}",
            "[ref]$parseScript", "[string]$parseScript='evil'", "$null=[System.Management.Automation.Language.Parser]::ParseInput($Command,[ref]$parseScript,[ref]$y)", "function Get-SecurityPatterns($parseScript){. $parseScript};Get-SecurityPatterns 'evil'",
            "$leaveLoadGuard='evil';& $leaveLoadGuard", "& $leaveLoadGuard;$leaveLoadGuard=$Command",
        ];
        for script in [warm(), kept()] {
            for x in swapped {
                let s = script.replacen("$realInput=[Console]::In;", &format!("$realInput=[Console]::In;{x};"), 1);
                assert!(s != script && !only_reads_commands(&s), "{x}");
            }
            // A block of its own in that place is read like the rest of the script.
            let own = |x: &str| script.replacen("$realInput=[Console]::In;", &format!("$realInput=[Console]::In;$leaveLoadGuard={{{x}}};if($leaveLoadGuard){{& $leaveLoadGuard}};"), 1);
            assert!(only_reads_commands(&own("$y=1")) && !only_reads_commands(&own("evil")));
        }
    }

    #[test]
    fn a_piece_that_is_not_closed_is_not_known() {
        for (from, to) in [("return $list\n}", "return $list\n"), ("exit 0\n}", "exit 0\n}}"), ("'{\"valid\":false}'", "'{\"valid\":false}"), ("$errors.Count -eq 0)", "$errors.Count -eq 0]"), ("[Console]::In.", "[Console::In.")] {
            for script in [plain(), warm(), kept()] {
                let s = script.replacen(from, to, 1);
                assert!(s != script && !only_reads_commands(&s), "{to:?}");
            }
        }
        // Any beginning of the script is another script.
        let script = plain();
        for n in (START.len()..script.len() - 1).step_by(7) {
            assert!(!only_reads_commands(&script[..n]), "{}", &script[..n]);
        }
    }
}
