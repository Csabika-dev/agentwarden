//! Reads a command line the way Bash, PowerShell and cmd would, far enough to say what
//! it is about to do: which files it deletes or writes, which sites it contacts, whether
//! it installs, changes the system, or hides what it runs.
//!
//! This is not a full parser of three languages. It splits a line into its commands
//! (chains, pipes, sub-expressions, `cmd /c`, `powershell -Command`, `bash -c`, encoded
//! commands) and judges each by its program and arguments. What it cannot work out it
//! leaves alone, unless the command is written to hide what it does.
use std::path::PathBuf;

use serde_json::Value;

use super::paths::{file_name, is_absolute, Places};
use super::{clip, Announced, Category, Finding, Found, GuardConfig};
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
            n == 0 || (!inside.iter().any(|x| x.is_whitespace()) && inside.contains(&','))
        }
        None => false,
    }
}

/// `a/{b,c}` as Bash expands it: `a/b`, `a/c`.
fn braces(w: &str) -> Vec<String> {
    let list = (!w.starts_with(['$', '@'])).then(|| w.find('{').and_then(|a| w[a..].find('}').map(|b| (a, a + b)))).flatten();
    match list {
        Some((a, b)) if w[a + 1..b].contains(',') => w[a + 1..b].split(',').take(32).map(|part| format!("{}{}{}", &w[..a], part, &w[b + 1..])).collect(),
        _ => vec![w.to_string()],
    }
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
    // Open `{` that began a block of commands.
    let mut blocks = 0usize;
    // Here-documents announced on this line: (command index, end marker).
    let mut pending: Vec<(usize, String)> = vec![];
    let mut i = 0;

    macro_rules! end_word {
        () => {
            if in_word {
                let w = std::mem::take(&mut word);
                in_word = false;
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
                    end_seg!(false);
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
            '(' | ')' => {
                if ch == '(' && word.ends_with('$') {
                    word.pop();
                    in_word = !word.is_empty();
                }
                end_seg!(false);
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
}

const TRUSTED_SITES: &[&str] = &[
    "github.com", "githubusercontent.com", "githubassets.com", "gitlab.com", "bitbucket.org", "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org",
    "crates.io", "rust-lang.org", "rustup.rs", "docs.rs", "golang.org", "go.dev", "nodejs.org", "python.org", "microsoft.com", "visualstudio.com", "nuget.org",
    "maven.org", "apache.org", "gradle.org", "docker.com", "docker.io", "ubuntu.com", "debian.org", "anthropic.com", "claude.ai", "claude.com", "openai.com",
    "google.com", "googleapis.com", "gstatic.com", "mozilla.org", "stackoverflow.com", "stackexchange.com", "wikipedia.org", "readthedocs.io", "readthedocs.org",
    "jsdelivr.net", "unpkg.com", "cloudflare.com", "w3.org", "example.com", "example.org", "example.net",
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
    "ls", "dir", "gci", "get-childitem", "test-path", "stat", "test", "[", "[[", "tree", "du", "file", "touch", "mkdir", "md", "cd", "pushd", "popd", "chdir", "set-location",
    "sl", "which", "where", "get-item", "gi", "get-command", "echo", "printf", "write-host", "write-output", "write-error", "rem", "exit", "export", "set", "true", "false",
    "sleep", "start-sleep", "basename", "dirname", "realpath", "join-path", "split-path", "resolve-path", "ssh", "ssh-add", "ssh-keygen", "ssh-copy-id", "ssh-keyscan",
    "new-item", "ni", "for", "foreach", "function", "return", "param", "done", "fi",
];

/// Commands that show or search a file without changing it.
const READERS: &[&str] = &["cat", "type", "get-content", "gc", "head", "tail", "less", "more", "grep", "rg", "findstr", "select-string", "sls", "wc", "diff", "fc", "sort", "uniq", "code", "notepad", "bat"];

const INTERPRETERS: &[&str] = &["python", "python3", "py", "node", "deno", "bun", "perl", "ruby", "php"];
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "fish"];

/// Programs that start another program or file.
const RUNNERS: &[&str] = &["bash", "sh", "zsh", "python", "python3", "py", "node", "powershell", "pwsh", "cmd", "start-process", "saps", "start", "msiexec", "rundll32", "regsvr32", "wscript", "cscript", "mshta", "chmod", "invoke-item", "ii", "call", "source", "java", "dotnet"];

const KILLERS: &[&str] = &["taskkill", "stop-process", "spps", "kill", "pkill", "killall", "tskill", "wmic", "stop-service", "sc", "remove-service", "uninstall-package", "winget", "msiexec"];

/// PowerShell parameters whose value is not a path.
const NOT_PATH_PARAMS: &[&str] = &[
    "-erroraction", "-ea", "-warningaction", "-filter", "-include", "-exclude", "-encoding", "-value", "-method", "-headers", "-contenttype", "-useragent", "-depth", "-first",
    "-last", "-pattern", "-itemtype", "-type", "-credential", "-scope", "-executionpolicy", "-windowstyle", "-verb", "-timeoutsec", "-body", "-name", "-propertytype", "-inputobject", "-displayname", "-taskname", "-logname",
];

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
            skip = NOT_PATH_PARAMS.contains(&a.to_ascii_lowercase().as_str());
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

/// Looks at one action and collects what it found.
pub(crate) struct Look<'a> {
    pub pl: &'a Places,
    pub cfg: &'a GuardConfig,
    pub found: Found,
}

impl Look<'_> {
    fn hit(&mut self, category: Category, severity: Severity, what: impl Into<String>, target: &str) {
        let target = clip(target, 140);
        if !self.found.hits.iter().any(|f| f.category == category && f.target == target) {
            self.found.hits.push(Finding { category, severity, what: what.into(), target });
        }
    }

    fn norm(&self, raw: &str) -> Option<String> {
        self.pl.norm(raw)
    }

    pub fn read_path(&mut self, raw: &str) {
        let Some(p) = self.norm(raw) else { return };
        if self.pl.own_secret(&p) {
            self.hit(Category::SelfProtect, High, "read AgentWarden's own keys", raw);
        } else if let Some((what, sev)) = self.pl.secret(&p, false) {
            self.hit(Category::Secrets, sev, format!("read {what}"), raw);
        }
    }

    pub fn write_path(&mut self, raw: &str) {
        if null_device(raw) {
            return;
        }
        if registry_path(raw) {
            return self.registry(raw);
        }
        let Some(p) = self.norm(raw) else { return };
        self.found.changes.push(Announced { path: PathBuf::from(&p), delete: false });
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
        let Some(full) = self.norm(raw) else {
            return self.hit(Category::Delete, Low, "delete files that are only known when the command runs", raw);
        };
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
            self.found.changes.push(Announced { path: PathBuf::from(p), delete: true });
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
        let is = |list: &[&str]| list.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")));
        let loopback = matches!(host, "localhost" | "::1" | "0.0.0.0") || host.starts_with("127.");
        let default_port = if l.starts_with("https") { 443 } else { 80 };
        if loopback && self.pl.own_port != 0 && port.unwrap_or(default_port) == self.pl.own_port {
            return self.hit(Category::SelfProtect, High, "talk to AgentWarden's own control address", url);
        }
        let private = loopback || host.starts_with("10.") || host.starts_with("192.168.") || host.ends_with(".local") || !host.contains('.')
            || host.strip_prefix("172.").and_then(|r| r.split('.').next()).and_then(|n| n.parse::<u8>().ok()).is_some_and(|n| (16..32).contains(&n));
        if private {
            return;
        }
        let trusted = is(TRUSTED_SITES) || self.cfg.trusted_sites.iter().any(|d| host == d || host.ends_with(&format!(".{d}")));
        if is(LEAK_SITES) || (host.ends_with("discord.com") && l.contains("/api/webhooks")) {
            self.hit(Category::Upload, High, format!("contact {host}, a site often used to pass data to strangers"), url);
        } else if sending == Sending::File {
            self.hit(Category::Upload, if trusted { Low } else { Medium }, format!("send a file to {host}"), url);
        } else if sending == Sending::Data && !trusted {
            self.hit(Category::Upload, Medium, format!("send data to {host}"), url);
        } else if !trusted && !quiet {
            self.hit(Category::UnknownSite, Medium, format!("contact {host}, a site that is not on your trusted list"), url);
        }
    }

    pub fn mcp(&mut self, server: &str, tool: &str, arguments: &str) {
        // "deleteIssue", "delete_issue" and "delete-issue" all contain the word "delete".
        let mut words = vec![String::new()];
        for c in tool.chars() {
            if !c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && words.last().is_some_and(|w| w.chars().last().is_some_and(|l| l.is_ascii_lowercase()))) {
                words.push(String::new());
            }
            if c.is_ascii_alphanumeric() {
                words.last_mut().unwrap().push(c.to_ascii_lowercase());
            }
        }
        if words.iter().any(|w| MCP_CHANGES.contains(&w.as_str())) {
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
        for token in code.split(['\'', '"', ' ', '\n', '(', ')', ',', ';', '+', '`']).filter(|t| t.len() > 1 && t.len() < 600) {
            let pathish = token.contains(['/', '\\']) || token.starts_with('~');
            if deletes && pathish && !token.contains("://") {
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
        // Deep nesting has no honest use; a very long command is judged by its first part.
        if depth > 6 {
            return self.hit(Category::Disguised, Medium, "run a command wrapped in many layers of other commands", cmd);
        }
        let cmd: String = cmd.chars().take(100_000).collect();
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
        let mut kills = false;
        for seg in &sp.segs {
            let rest: String = chars[seg.at.min(chars.len())..].iter().collect();
            let (flow, prog) = self.segment(seg, sh, depth, &rest, piped_in, &mut downloads);
            kills |= KILLERS.contains(&prog.as_str());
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
        }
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
        if lower.contains("warden") && (kills || (lower.contains("uninstall") && lower.contains("setup.ps1"))) {
            self.hit(Category::SelfProtect, High, "stop or remove AgentWarden", &cmd);
        }
        if lower.contains("setenvironmentvariable") && (lower.contains("machine") || lower.contains("'user'") || lower.contains("\"user\"")) {
            self.hit(Category::System, Medium, "change a permanent environment variable", &cmd);
        }
        let runs_text = lower.contains("iex") || lower.contains("invoke-expression") || lower.contains("scriptblock]::create");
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

    /// Judges one command. Returns what it means for a pipe, and its program.
    fn segment(&mut self, seg: &Seg, sh: Sh, depth: usize, rest: &str, piped_in: bool, downloads: &mut Vec<String>) -> (Flow, String) {
        for o in &seg.outs {
            self.write_path(o);
        }
        for i in &seg.ins {
            self.read_path(i);
        }
        let mut flow = Flow::default();
        let mut w: Vec<String> = seg.words.clone();
        let whole = seg.words.join(" ");
        let (prog, args) = loop {
            // What comes before the program: `&`, `.`, `VAR=value`, `$x =`.
            while w.first().is_some_and(|f| f == "&" || f == "." || f == "!" || (sh == Sh::Bash && f.contains('=') && !f.starts_with('=') && f.split('=').next().is_some_and(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')))) {
                w.remove(0);
            }
            if w.len() >= 2 && w[0].starts_with('$') && w[1] == "=" {
                w.drain(..2);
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
        let ops = operands(&args, p);
        let quiet = self.cfg.trusted_programs.iter().any(|t| t.eq_ignore_ascii_case(p));
        let first_word = file_name(&seg.words.first().map(|f| f.to_lowercase().replace('\\', "/")).unwrap_or_default()).to_string();
        if downloads.contains(&first_word) || (RUNNERS.contains(&p) && ops.iter().any(|o| downloads.contains(&file_name(&o.to_lowercase().replace('\\', "/")).to_string()))) {
            self.hit(Category::RunDownload, High, "run a file it has just downloaded", &whole);
        }
        // Words this command writes or deletes: they are not also "read".
        let mut used: Vec<&str> = vec![];
        let mut sending = Sending::Nothing;
        let mut scan = !NOT_READING.contains(&p);
        match p {
            "cd" | "pushd" | "chdir" | "set-location" | "sl" => {
                let to = ops.first().map(|o| self.norm(o)).unwrap_or_else(|| Some(self.pl.home.clone()));
                self.pl.change_folder(to);
            }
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
                let recursive = l_args.iter().any(|a| a == "/s" || a.starts_with("-rec") || a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('r') && p != "remove-item" && p != "ri")) || matches!(p, "rimraf" | "rd" | "rmdir");
                if ops.is_empty() {
                    self.hit(Category::Delete, Low, "delete files that are only known when the command runs", &whole);
                }
                for o in &ops {
                    self.delete_path(o, recursive);
                }
                used = ops.clone();
            }
            "find" if sh == Sh::Bash => {
                let roots: Vec<&str> = args.iter().take_while(|a| !a.starts_with('-') && !matches!(a.as_str(), "(" | "!")).map(String::as_str).collect();
                let pattern = value_of(&args, &["-name", "-iname"]).unwrap_or("*");
                let targets: Vec<String> = if roots.is_empty() { vec![format!("./{pattern}")] } else { roots.iter().map(|r| format!("{}/{pattern}", r.trim_end_matches('/'))).collect() };
                if has(&args, &["-delete"]) {
                    targets.iter().for_each(|t| self.delete_path(t, true));
                }
                if let Some(k) = l_args.iter().position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok")) {
                    let inner: Vec<String> = args[k + 1..].iter().take_while(|a| !matches!(a.as_str(), ";" | "+")).map(|a| if a == "{}" { targets[0].clone() } else { a.clone() }).collect();
                    let s = Seg { words: inner, ..Default::default() };
                    self.segment(&s, sh, depth + 1, "", false, downloads);
                }
                scan = false;
            }
            "git" => self.git(&args, &l_args),
            "mv" | "move" | "move-item" | "mi" | "ren" | "rename" | "rename-item" | "rni" | "cp" | "copy" | "copy-item" | "cpi" | "xcopy" | "robocopy" | "rsync" | "scp" | "install" => {
                let moving = matches!(p, "mv" | "move" | "move-item" | "mi" | "ren" | "rename" | "rename-item" | "rni");
                let ops: Vec<&str> = ops.iter().copied().filter(|o| !(p == "robocopy" && o.contains('*'))).collect();
                if let Some((dest, sources)) = ops.split_last().filter(|(_, s)| !s.is_empty()) {
                    // "host:folder" is another computer; "C:\x" is a drive.
                    let remote = |o: &str| o.split_once(':').is_some_and(|(h, _)| h.len() > 1 && !h.contains(['/', '\\'])) || o.starts_with("\\\\") || o.starts_with("//");
                    if remote(dest) && !sources.iter().all(|s| remote(s)) {
                        self.hit(Category::Upload, Medium, "send files to another computer", dest);
                    } else if !remote(dest) {
                        self.write_path(dest);
                        if has(&args, &["/mir", "/purge", "--delete", "--delete-after", "--delete-before"]) {
                            self.delete_path(&format!("{}/*", dest.trim_end_matches(['/', '\\'])), true);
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
            "tee" | "set-content" | "add-content" | "ac" | "out-file" | "touch" | "mkdir" | "md" | "export-csv" | "export-clixml" | "set-item" | "ln" | "mklink" | "new-item" | "ni" | "truncate" | "expand-archive" | "unzip" | "tar" => {
                let targets: Vec<&str> = match p {
                    "expand-archive" => value_of(&args, &["-destinationpath", "-dest"]).into_iter().collect(),
                    "unzip" => value_of(&args, &["-d"]).into_iter().collect(),
                    "tar" => args.iter().position(|a| a == "-C" || a == "--directory").and_then(|k| args.get(k + 1)).map(String::as_str).into_iter().collect(),
                    _ => ops.clone(),
                };
                for t in &targets {
                    self.write_path(t);
                }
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
                    sending = self.transfer(p, &args, &l_args, &ops, downloads, &mut flow);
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
            // The first word after grep, findstr or Select-String is what to look for, not a file.
            let pattern = matches!(p, "grep" | "rg" | "findstr" | "select-string" | "sls" | "sed" | "awk").then(|| ops.first().copied()).flatten();
            let mut key_next = false;
            for a in &args {
                // "ssh -i key": the key is used to log in, not read out.
                if std::mem::take(&mut key_next) || used.contains(&a.as_str()) || Some(a.as_str()) == pattern {
                    continue;
                }
                key_next = a == "-i" && matches!(p, "scp" | "sftp" | "rsync" | "git");
                if !reader {
                    if let Some(n) = self.norm(a).filter(|n| self.pl.own(n) && a.contains(['/', '\\', '~'])) {
                        let _ = n;
                        self.hit(Category::SelfProtect, High, "change AgentWarden's own files or the hook that connects it to your AI tool", a);
                        continue;
                    }
                }
                self.word(a, sending, quiet);
            }
        }
        (flow, prog)
    }

    /// A file that is moved away from where it was.
    fn move_away(&mut self, raw: &str) {
        let Some(p) = self.norm(raw) else { return };
        self.found.changes.push(Announced { path: PathBuf::from(&p), delete: true });
        let pl = self.pl;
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
        match rest.first().map(String::as_str).unwrap_or("") {
            "clean" if rest.iter().any(|a| a.starts_with('-') && a.contains('f')) => self.hit(Category::Delete, Low, "delete files in the project that git does not track", &whole),
            "reset" if rest.iter().any(|a| a == "--hard") => self.hit(Category::Delete, Low, "throw away changes in the project that are not committed", &whole),
            "clone" => {
                if let Some(dir) = rest.iter().skip(1).filter(|a| !a.starts_with('-')).nth(1) {
                    self.write_path(dir);
                }
            }
            _ => {}
        }
    }

    /// Download and upload tools. Returns what the command sends.
    fn transfer(&mut self, p: &str, args: &[String], l: &[String], ops: &[&str], downloads: &mut Vec<String>, flow: &mut Flow) -> Sending {
        let mut sending = Sending::Nothing;
        let mut out: Option<String> = None;
        let mut to_stdout = false;
        let mut remote_name = false;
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
