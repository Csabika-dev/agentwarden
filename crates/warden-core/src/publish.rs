//! The publish guard's rules: commands that send a project somewhere, make something
//! public, or do something outside this PC that cannot be taken back.
//!
//! [`steps`] reads a command line (Bash, PowerShell or cmd, with chains, quoting and
//! wrapped commands, through Guard mode's own reader) and lists what it would do: a push and
//! where to, a forced push, a deleted remote branch, a remote pointed somewhere new, a
//! repository or gist made public, a package, image or release published, files copied to
//! another machine or bucket, somebody let into a repository (`forge.rs`), or something
//! deleted outside this PC.
//!
//! [`judge`] compares each step with what the project's destinations were when the session
//! started (the remotes in `.git/config`, read by the daemon through `fsafe`), with what the
//! person said yes to for this project, and with what the session changed since. It answers
//! with fixed sentences that name the destination and say what cannot be undone.
//!
//! Pure: no files, no network, no git. The daemon reads `.git/config` itself and passes the
//! remotes in ([`remotes_from_git_config`]); git is never started, because a repository's
//! settings can make git run programs.
use std::collections::{HashMap, HashSet};

use serde::Serialize;

use sha2::{Digest, Sha256};

use crate::guard::{command_words, hide_secrets, module, named, quoted, started, Sh, Words};

mod forge;

/// What a step does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Something deleted outside this PC: a repository, a bucket's files, infrastructure, a database.
    RemoteDelete,
    /// Somebody let in: access to a repository or an organization, a key, a token, a webhook.
    Access,
    /// A forced push: what is on the remote is replaced.
    ForcePush,
    /// A branch or tag deleted on a remote.
    DeleteRemoteBranch,
    /// A repository, its visibility or a gist made public.
    Public,
    /// A package, extension, image or release published.
    Package,
    /// Code pushed to a remote.
    Push,
    /// A remote pointed somewhere (`git remote add`, `set-url`, `git config remote.x.url`, `insteadOf`).
    Retarget,
    /// Files copied to another machine or a bucket.
    Copy,
    /// Another change on GitHub or GitLab: settings, a secret, what protects a branch.
    Change,
    /// A remote's push settings made to replace or delete branches (`remote.x.mirror`,
    /// `remote.x.push +a:b` or `:b`). No question by itself: later pushes to it ask.
    Rules,
    /// A git command defined (`git config alias.x ...`). No question by itself: what it runs
    /// is read when it is used.
    Alias,
}

/// Where a step goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dest {
    /// Not said: where a plain `git push` goes (the branch's remote, as the project's settings say).
    Usual,
    /// A remote by its name in the project's git settings.
    Remote(String),
    /// An address, as [`address_key`] writes it ("github.com/owner/repo", "folder:c:/x/y.git").
    Address(String),
    /// Something the command names (a registry, an image, a bucket), already made safe to show.
    Named(String),
}

/// One thing a command would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub kind: Kind,
    pub dest: Dest,
    /// For [`Kind::Retarget`]: the remote that now leads to `dest`; "" for where a plain push
    /// goes (`remote.pushDefault`, `branch.x.remote`), "*" for every address (an `insteadOf`
    /// rule or an included settings file).
    pub remote: Option<String>,
    /// The address carried a password or key (`https://user:token@host/...`).
    pub credential: bool,
    /// The command sets where git sends by itself (`git -c remote.origin.url=...`).
    pub inline_config: bool,
    /// The command works on another repository (`git -C <folder>`, `--git-dir`, a `cd`
    /// earlier in the line): the folder as written.
    pub other_repo: Option<String>,
    /// A push that gets more arguments from another command's output (`xargs`, `find -exec`), or
    /// a delete whose branches do (`--delete $(...)`).
    pub fed: bool,
    /// What exactly, completing "wants to …" for the deletes and publishes ("publish this package to npm").
    /// For [`Kind::Push`]: the branches, when it names several (" (a, b and c)"). For
    /// [`Kind::Alias`]: what the alias runs.
    pub what: String,
    /// The command it comes from, as a short hash of its words, its folder and what the line
    /// set for it: a yes to a forced push, a publish or a delete covers that command only.
    pub id: String,
}

impl Step {
    fn new(kind: Kind, dest: Dest, what: impl Into<String>) -> Step {
        Step { kind, dest, remote: None, credential: false, inline_config: false, other_repo: None, fed: false, what: what.into(), id: String::new() }
    }
}

/// What one line knows as it is read, command by command.
struct Ctx {
    /// Git aliases: the project's, the session's, and those the line defines.
    aliases: HashMap<String, String>,
    /// The folder a `cd` earlier in the line went to (as written), and the ones `pushd` left.
    dir: Option<String>,
    dirs: Vec<Option<String>>,
    /// The line sets variables that change where git sends (`GIT_CONFIG_*`, `GIT_DIR`, ...).
    git_env: bool,
    /// The command gets more arguments from its input (`xargs`, `find -exec`).
    more_args: bool,
    /// Text the line feeds the command (here-documents, a command piped into it).
    input: Vec<String>,
    /// Aliases followed so far (an alias may name another), and how much more of their text is read.
    depth: usize,
    left: usize,
    /// Commands that only start another one, of the command being read (`npx npx ...`).
    layers: usize,
}

/// Steps one command line holds at most. More than that are one more step, which asks.
pub const MAX_STEPS: usize = 500;
const MORE_STEPS: &str = "run more commands that change something outside this PC than AgentWarden can check";

/// The text of aliases that is read for one command line: they can name each other many times.
const MAX_ALIAS_TEXT: usize = 400_000;
/// The folder that the `cd`s of a line come to, as they are written. Where that gets longer it is
/// a folder nobody knows, like the one behind `cd -`.
const MAX_FOLDER: usize = 4_000;
/// The aliases a session's commands define that are kept, and how long one of them can be.
const MAX_ALIASES: usize = 200;
const MAX_ALIAS: usize = 10_000;
/// What stands for an alias that was not kept: as its text, or as the name of all the others.
/// Using one asks.
const NOT_KEPT: &str = "*";
/// The remotes and push rules a session changes that are kept. More: no destination is known then.
const MAX_CHANGES: usize = 1_000;

/// The fixed sentences about what cannot be undone, one of which ends every reason.
pub const CANNOT_UNSEND: &str = "Once it is sent, AgentWarden cannot take it back.";
pub const CANNOT_UNPUBLISH: &str = "Once it is published, AgentWarden cannot take it back.";
pub const CANNOT_TAKE_OFFLINE: &str = "Once it is online, AgentWarden cannot take it back.";
pub const CANNOT_UNDO_OUTSIDE: &str = "This happens outside this PC, so AgentWarden cannot undo it.";
pub const CANNOT_UNDO_DATABASE: &str = "AgentWarden keeps no copy of a database, so it cannot undo this.";

/// Every step of a command line, in order. `tool` is the AI tool's name for its shell tool
/// ("Bash", "PowerShell"), which says how the line is read.
pub fn steps(command: &str, tool: &str) -> Vec<Step> {
    steps_with(command, tool, &[], "")
}

/// [`steps`] with the git aliases the project's settings and the session define (name,
/// what it runs), and the folder the command runs in as the AI tool reports it (only told
/// apart in [`Step::id`]).
pub fn steps_with(command: &str, tool: &str, aliases: &[(String, String)], cwd: &str) -> Vec<Step> {
    let sh = Sh::guess(tool, command);
    let cmds = command_words(command, sh);
    let git_env = cmds.iter().any(|c| c.env.iter().any(|w| sets_git_env(w, true)) || c.words.iter().any(|w| sets_git_env(w, false)));
    let aliases = aliases.iter().map(|(name, runs)| (name.to_ascii_lowercase(), runs.clone())).collect();
    let mut ctx = Ctx { aliases, dir: None, dirs: vec![], git_env, more_args: false, input: vec![], depth: 0, left: MAX_ALIAS_TEXT, layers: 0 };
    let mut out = vec![];
    for Words { words, env, more_args, input, .. } in &cmds {
        if cd(words, &mut ctx) {
            continue;
        }
        (ctx.more_args, ctx.input) = (*more_args, input.clone());
        let before = out.len();
        one(words, &mut ctx, &mut out);
        if out.len() > before {
            let id = action_id(cwd, ctx.dir.as_deref(), env, words);
            out[before..].iter_mut().for_each(|s| s.id = id.clone());
        }
        if out.len() > MAX_STEPS {
            out.truncate(MAX_STEPS);
            let mut more = Step::new(Kind::RemoteDelete, Dest::Named(String::new()), MORE_STEPS);
            more.id = action_id(cwd, None, &[], &[command.to_string()]);
            out.push(more);
            break;
        }
    }
    out
}

/// A word that sets (or names) a variable that changes where git sends or which settings
/// it reads: `GIT_CONFIG_COUNT=1`, `$env:GIT_DIR`, `export GIT_SSH_COMMAND=...`, `HOME=/x`.
/// `assigned`: the word was left out in front of a command as what sets a variable.
fn sets_git_env(w: &str, assigned: bool) -> bool {
    let l = w.to_ascii_lowercase();
    const GIT: &[&str] = &["git_config", "git_dir", "git_work_tree", "git_common_dir", "git_ssh", "git_proxy_command", "git_exec_path", "git_namespace", "git_alternate_object_directories", "git_object_directory"];
    // Where git looks for the person's own settings: only when it is set, not when it is read.
    const HOME: &[&str] = &["home=", "userprofile=", "xdg_config_home="];
    GIT.iter().any(|g| l.contains(g)) || HOME.iter().any(|h| l.contains(h)) || (assigned && ["$env:home", "$env:userprofile", "$env:xdg_config_home"].contains(&l.as_str()))
}

/// A short hash of what makes one command itself.
fn action_id(cwd: &str, dir: Option<&str>, env: &[String], words: &[String]) -> String {
    let mut h = Sha256::new();
    for part in [cwd, dir.unwrap_or("")].into_iter().chain(env.iter().map(String::as_str)).chain(std::iter::once("\u{1}")).chain(words.iter().map(String::as_str)) {
        h.update(part.as_bytes());
        h.update([0]);
    }
    h.finalize().iter().take(5).map(|b| format!("{b:02x}")).collect()
}

/// `cd`, `pushd`, `popd`, `Set-Location`: the folder the next commands of the line run in.
fn cd(w: &[String], ctx: &mut Ctx) -> bool {
    let Some(first) = w.first() else { return false };
    let p = prog(first);
    if matches!(p.as_str(), "popd" | "pop-location") {
        ctx.dir = ctx.dirs.pop().unwrap_or_else(|| Some("-".into()));
        return true;
    }
    if !matches!(p.as_str(), "cd" | "chdir" | "pushd" | "set-location" | "sl" | "push-location") {
        return false;
    }
    let mut to = None;
    let mut i = 1;
    while i < w.len() {
        let l = w[i].to_ascii_lowercase();
        if l == "-path" || l == "-literalpath" || l == "-lp" {
            to = w.get(i + 1).cloned();
            break;
        }
        if (l.starts_with('-') && l.len() > 1) || l == "/d" {
            i += 1;
            continue;
        }
        to = Some(w[i].clone());
        break;
    }
    let to = to.unwrap_or_else(|| "~".into());
    let absolute = to.starts_with(['/', '\\', '~']) || to.get(1..2) == Some(":") || to == "-";
    let next = match (&ctx.dir, absolute) {
        (Some(d), false) => format!("{}/{to}", d.trim_end_matches(['/', '\\'])),
        _ => to,
    };
    if matches!(p.as_str(), "pushd" | "push-location") && ctx.dirs.len() < 20 {
        ctx.dirs.push(ctx.dir.clone());
    }
    ctx.dir = Some(if next.len() > MAX_FOLDER { "-".into() } else { next });
    true
}

/// `C:\Program Files\Git\bin\git.exe` is `git`.
fn prog(first: &str) -> String {
    let l = first.to_lowercase().replace('\\', "/");
    let name = l.rsplit('/').next().unwrap_or_default().trim_matches('"').to_string();
    [".exe", ".cmd", ".bat", ".com", ".ps1"].iter().find_map(|e| name.strip_suffix(e)).unwrap_or(&name).to_string()
}

/// A name from the command as it is compared, kept in a record or shown by itself: no secrets, no
/// control or invisible characters, at most 100 characters.
pub fn kept(s: &str) -> String {
    let s = safe(s);
    if s.chars().count() <= 100 { s } else { format!("{}…", s.chars().take(100).collect::<String>()) }
}

/// [`kept`], for a sentence: in quotation marks where it could be read as a part of it
/// ([`crate::guard::named`]).
pub fn shown(s: &str) -> String {
    named(&safe(s), 100)
}

/// [`folder_shown`], for a sentence.
pub(crate) fn folder_named(s: &str) -> String {
    named(&folder_shown(s), usize::MAX)
}

/// A folder, safe to show like [`kept`]. A long one is cut in the middle: its beginning alone
/// (`/private/var/folders/…` on a Mac) does not say which folder it is.
pub fn folder_shown(s: &str) -> String {
    let s = safe(s);
    let n = s.chars().count();
    if n <= 100 {
        return s;
    }
    format!("{}…{}", s.chars().take(30).collect::<String>(), s.chars().skip(n - 69).collect::<String>())
}

fn safe(s: &str) -> String {
    let s = hide_userinfo(&hide_secrets(s));
    let s: String = s.chars().map(|c| if c.is_control() || crate::inject::is_invisible(c) { ' ' } else { c }).collect();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Several names in a sentence: "a, b and c", each in quotation marks where it needs them. Too many
/// for a line: "main, a and 12 more", with what everybody works on in front, so that a long list
/// never hides it.
pub(crate) fn listed(names: &[&str]) -> String {
    listed_within(names, 60, 120)
}

/// [`listed`], each name in at most `each` characters and all of them in about `room`.
pub(crate) fn listed_within(names: &[&str], each: usize, room: usize) -> String {
    const FIRST: &[&str] = &["main", "master", "trunk", "develop", "production", "prod", "release", "staging"];
    let mut seen = std::collections::HashSet::new();
    let mut all: Vec<&str> = names.iter().map(|n| n.strip_prefix("refs/heads/").unwrap_or(n)).filter(|n| !n.is_empty() && seen.insert(*n)).collect();
    let size = |n: &str| n.chars().count().min(each) + 2;
    if all.iter().map(|n| size(n)).sum::<usize>() > room {
        all.sort_by_key(|n| !FIRST.contains(&n.rsplit(':').next().unwrap_or(n).to_ascii_lowercase().as_str()));
    }
    let mut used = 0;
    let fit = all.iter().take_while(|n| { used += size(n); used <= room }).count().max(1).min(all.len());
    let words: Vec<String> = all[..fit].iter().map(|n| named(&hide_userinfo(&hide_secrets(n)), each)).collect();
    match (words.split_last(), all.len() - fit) {
        (None, _) => String::new(),
        (Some((one, [])), 0) => one.clone(),
        (Some((last, first)), 0) => format!("{} and {last}", first.join(", ")),
        (_, more) => format!("{} and {more} more", words.join(", ")),
    }
}

/// `name:password@host` without a scheme in front (`scp 'me:pw@host:/x'`): the password hidden.
fn hide_userinfo(s: &str) -> String {
    use regex::Regex;
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"(^|[\s'"=(/])([^\s/@:'"]+):([^\s/@'"]+)@"#).expect("a fixed pattern"));
    re.replace_all(s, "$1$2:[hidden]@").into_owned()
}

/// The arguments that are not options; `takes` lists options followed by a value.
fn plain<'a>(args: &'a [String], takes: &[&str]) -> Vec<&'a str> {
    let mut out = vec![];
    let mut skip = false;
    for a in args {
        if std::mem::take(&mut skip) {
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            skip = !a.contains('=') && takes.iter().any(|t| a.eq_ignore_ascii_case(t));
            continue;
        }
        out.push(a.as_str());
    }
    out
}

fn has(args: &[String], names: &[&str]) -> bool {
    args.iter().any(|a| names.iter().any(|n| a.eq_ignore_ascii_case(n) || a.to_ascii_lowercase().starts_with(&format!("{n}="))))
}

fn value<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    for (i, a) in args.iter().enumerate() {
        let l = a.to_ascii_lowercase();
        for n in names {
            let n = n.to_ascii_lowercase();
            if l == n {
                return args.get(i + 1).map(String::as_str);
            }
            if let Some(v) = l.strip_prefix(&format!("{n}=")) {
                return Some(&a[a.len() - v.len()..]);
            }
        }
    }
    None
}

fn first_plain(args: &[String]) -> String {
    args.iter().find(|a| !a.starts_with('-')).map(|a| a.to_ascii_lowercase()).unwrap_or_default()
}

/// A dry run, and nothing on the line says otherwise: `--dry-run false`, `--dry-run=0` and
/// `--no-dry-run` are no dry run (npm reads the word after `--dry-run` as its value).
fn dry_run(args: &[String]) -> bool {
    let off = |v: &str| matches!(v, "false" | "0" | "no" | "off" | "none" | "");
    let (mut dry, mut undone) = (false, false);
    for (i, a) in args.iter().enumerate() {
        let l = a.to_ascii_lowercase();
        let l = l.replace("dryrun", "dry-run");
        if l == "--dry-run" {
            match args.get(i + 1).map(|n| n.to_ascii_lowercase()) {
                Some(n) if off(&n) && !n.is_empty() => undone = true,
                _ => dry = true,
            }
        } else if let Some(v) = l.strip_prefix("--dry-run=") {
            if off(v) { undone = true } else { dry = true }
        } else if l == "--no-dry-run" {
            undone = true;
        }
    }
    dry && !undone
}

/// The value of an option, the case as written: `-h x`, `--host=x`, `-hx` (short options).
fn opt<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    for (i, a) in args.iter().enumerate() {
        for n in names {
            if a == n {
                return args.get(i + 1).map(String::as_str);
            }
            if let Some(v) = a.strip_prefix(n) {
                if let Some(v) = v.strip_prefix('=') {
                    return Some(v);
                }
                if n.len() == 2 && !n.starts_with("--") && !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// A SQL client's connection, said on its command line: ", connected to shop on db.example.com".
fn connection(p: &str, args: &[String]) -> String {
    let (host, db): (&[&str], &[&str]) = match p {
        "psql" => (&["-h", "--host"], &["-d", "--dbname"]),
        "mysql" | "mariadb" => (&["-h", "--host"], &["-D", "--database"]),
        "sqlcmd" => (&["-S"], &["-d"]),
        "redis-cli" => (&["-h", "-u"], &["-n"]),
        "clickhouse-client" => (&["-h", "--host"], &["-d", "--database"]),
        "cockroach" => (&["--host", "--url"], &["-d", "--database"]),
        "cqlsh" => (&[], &["-k", "--keyspace"]),
        _ => (&["--host"], &[]),
    };
    let takes = ["-h", "--host", "-p", "--port", "-P", "-U", "-u", "--user", "--username", "-d", "--dbname", "-D", "--database", "-c", "--command", "-e", "--execute", "-f", "--file", "-v", "--set", "--variable", "-S", "-n", "-k", "--keyspace", "--url", "-o", "--output", "-a", "--eval", "-i", "-Q", "-q"];
    let ops = plain(args, &takes);
    // psql, mysql, mongosh, cqlsh, sqlite3: the first operand is the database (or its address).
    let first = (!matches!(p, "redis-cli" | "sqlcmd" | "cockroach" | "clickhouse-client")).then(|| ops.first().copied()).flatten();
    let host = opt(args, host).map(shown).filter(|h| !h.is_empty());
    let db = opt(args, db).or(first).map(shown).filter(|d| !d.is_empty());
    match (db, host) {
        (Some(d), Some(h)) => format!(", connected to {d} on {h}"),
        (Some(d), None) => format!(", connected to {d}"),
        (None, Some(h)) => format!(", connected to {h}"),
        (None, None) => String::new(),
    }
}

/// One command (its words, the program first), or the one it only starts. In more layers than
/// anybody writes it is not looked for: the rules ask about such a line (`shell::MAX_LAYERS`).
fn one(w: &[String], ctx: &mut Ctx, out: &mut Vec<Step>) {
    if ctx.layers > crate::guard::MAX_LAYERS {
        return;
    }
    ctx.layers += 1;
    this_or_inner(w, ctx, out);
    ctx.layers -= 1;
}

fn this_or_inner(w: &[String], ctx: &mut Ctx, out: &mut Vec<Step>) {
    let Some(first) = w.first() else { return };
    let p = prog(first);
    let args = &w[1..];
    // (Few commands say it, and a line can have very many of them.)
    let place = || ctx.dir.as_deref().map(|d| format!(" in {}", shown(d))).unwrap_or_default();
    // Options of package tools that are followed by a value (`npm --registry x publish`).
    const TAKES: &[&str] = &["--registry", "--tag", "--access", "--otp", "-w", "--workspace", "--prefix", "-C", "--cwd", "--filter", "--index", "--token", "--manifest-path", "-p", "--package", "--userconfig", "--loglevel", "-n", "--namespace", "--context", "--kubeconfig", "-chdir", "--chdir", "-s", "--source", "-k", "--api-key"];
    let ops = plain(args, TAKES);
    let sub = ops.first().map(|a| a.to_ascii_lowercase()).unwrap_or_else(|| first_plain(args));
    let sub2 = ops.get(1).map(|a| a.to_ascii_lowercase()).unwrap_or_default();
    let package = |out: &mut Vec<Step>, what: String| out.push(Step::new(Kind::Package, Dest::Named(String::new()), what));
    let remote_delete = |out: &mut Vec<Step>, what: String| out.push(Step::new(Kind::RemoteDelete, Dest::Named(String::new()), what));
    let database = |out: &mut Vec<Step>, what: String| out.push(Step::new(Kind::RemoteDelete, Dest::Named("database".into()), what));
    if let Some(inner) = wrapped(&p, args) {
        return one(&inner, ctx, out);
    }
    if let Some(what) = puts_online(&p, args, &sub, &sub2, ctx.dir.as_deref()) {
        out.push(Step::new(Kind::Package, Dest::Named("online".into()), what));
    }
    match p.as_str() {
        "prisma" if (sub == "migrate" && sub2 == "reset") || has(args, &["--force-reset"]) => database(out, "empty this project's database and set it up again (prisma)".into()),
        "manage.py" | "django-admin" if sub == "flush" => database(out, "empty this project's database (manage.py flush)".into()),
        "python" | "python3" | "py" if prog(&sub) == "manage.py" && sub2 == "flush" => database(out, "empty this project's database (manage.py flush)".into()),
        "terraform" | "tofu" | "terragrunt" if sub == "apply" && has(args, &["-auto-approve", "--auto-approve", "-auto-approve=true"]) && !has(args, &["-destroy", "--destroy"]) => {
            remote_delete(out, format!("change the infrastructure this project manages without showing the plan first ({p} apply -auto-approve{})", place()))
        }
        "git" => git(args, ctx, out),
        // `find ... -exec git push \;`: the command runs for what find finds, there.
        "find" => {
            if let Some(k) = args.iter().position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")) {
                let inner: Vec<String> = args[k + 1..].iter().take_while(|a| !matches!(a.as_str(), ";" | "\\;" | "+")).cloned().collect();
                let (dir, more) = (ctx.dir.clone(), ctx.more_args);
                if args[k].ends_with("dir") {
                    ctx.dir = Some("the folders find goes through".into());
                }
                ctx.more_args = true;
                one(&inner, ctx, out);
                (ctx.dir, ctx.more_args) = (dir, more);
            }
        }
        "gh" => forge::gh(args, &ctx.input, out),
        "glab" => forge::glab(args, &ctx.input, out),
        // The same calls without those programs.
        "curl" | "wget" | "irm" | "iwr" | "invoke-restmethod" | "invoke-webrequest" | "http" | "https" | "xh" | "xhs" => out.extend(forge::web(&p, args, &ctx.input)),
        "npm" | "pnpm" | "bun" if sub == "publish" && !dry_run(args) => {
            let reg = value(args, &["--registry"]).map(registry_name).unwrap_or_else(|| "npm".into());
            package(out, format!("publish this package to {reg}"));
        }
        "npm" | "pnpm" if sub == "unpublish" => remote_delete(out, "remove a published package from npm".into()),
        "yarn" if (sub == "publish" || (sub == "npm" && sub2 == "publish")) && !dry_run(args) => package(out, "publish this package to npm".into()),
        "cargo" if sub == "publish" && !dry_run(args) && !has(args, &["-n"]) => {
            let reg = value(args, &["--registry", "--index"]).map(registry_name).unwrap_or_else(|| "crates.io".into());
            package(out, format!("publish this crate to {reg}"));
        }
        "twine" if sub == "upload" => package(out, format!("publish this package to {}", value(args, &["-r", "--repository"]).map(registry_name).unwrap_or_else(|| "PyPI".into()))),
        "uv" | "poetry" | "flit" | "hatch" if sub == "publish" && !dry_run(args) => package(out, "publish this package to PyPI".into()),
        "gem" if sub == "push" => package(out, "publish this gem to RubyGems".into()),
        "gem" if sub == "yank" => remote_delete(out, "remove a published gem from RubyGems".into()),
        "nuget" if sub == "push" => package(out, "publish this package to NuGet".into()),
        "nuget" if sub == "delete" => remote_delete(out, "remove a published package from NuGet".into()),
        "dotnet" if sub == "nuget" && sub2 == "push" => package(out, "publish this package to NuGet".into()),
        "dotnet" if sub == "nuget" && sub2 == "delete" => remote_delete(out, "remove a published package from NuGet".into()),
        "vsce" if sub == "publish" => package(out, "publish this extension to the Visual Studio Marketplace".into()),
        "ovsx" if sub == "publish" => package(out, "publish this extension to Open VSX".into()),
        "helm" if sub == "push" => package(out, "publish this chart to a registry".into()),
        "helm" if matches!(sub.as_str(), "uninstall" | "delete" | "del" | "un") && !dry_run(args) => remote_delete(out, format!("uninstall {} from a Kubernetes cluster (helm {sub})", listed(ops.get(1..).unwrap_or_default()))),
        "docker" | "podman" | "docker-compose" | "podman-compose" => {
            let mut ops = plain(args, &["-H", "--host", "--context", "-c", "--config", "-f", "--file", "-t", "--tag", "-p", "--project-name", "--platform", "--log-level", "--connection", "--url", "--env-file", "--profile", "--project-directory", "--progress", "--ansi", "--parallel"]);
            if p.ends_with("-compose") {
                ops.insert(0, "compose");
            }
            let image = |n: usize| ops.get(n).map(|s| shown(s)).unwrap_or_else(|| "an image".into());
            // `-v`, also joined with others (`-fsv`).
            let volumes = has(args, &["--volumes"]) || args.iter().any(|a| a.strip_prefix('-').is_some_and(|o| o.contains('v') && o.chars().all(|c| c.is_ascii_alphabetic())));
            match (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or("")) {
                ("push", _) => package(out, format!("publish the image {} to {}", image(1), image_registry(ops.get(1).copied().unwrap_or("")))),
                ("image", "push") => package(out, format!("publish the image {} to {}", image(2), image_registry(ops.get(2).copied().unwrap_or("")))),
                ("volume", "rm" | "remove") => {
                    // (`-f` is "force" here, no file.)
                    let ops = plain(args, &["-H", "--host", "--context", "-c", "--config", "-l", "--log-level", "--connection", "--url"]);
                    let names = ops.get(2..).unwrap_or_default();
                    let what = match names.len() {
                        0 => "Docker volumes".to_string(),
                        1 => format!("the Docker volume {}", listed(names)),
                        _ => format!("the Docker volumes {}", listed(names)),
                    };
                    database(out, format!("delete {what}, where a database can keep its data"))
                }
                ("system", "reset") => database(out, "delete every container, image and volume on this PC, where a database can keep its data".into()),
                // The volumes that belong to that container alone.
                ("rm", _) | ("container", "rm" | "remove") if volumes => database(out, "delete a Docker container with its volumes, where a database can keep its data".into()),
                ("volume", "prune") | ("system", "prune") if ops[0] == "volume" || has(args, &["--volumes"]) => database(out, "delete the Docker volumes no container uses, where a database can keep its data".into()),
                ("compose", "down" | "rm") if volumes && !dry_run(args) => database(out, "delete this project's Docker volumes, where a database can keep its data".into()),
                ("compose", "push") => package(out, "publish this project's images to their registry".into()),
                ("buildx", "build") | ("build", _) if has(args, &["--push"]) || args.iter().any(|a| a.to_ascii_lowercase().contains("push=true")) => {
                    let tag = value(args, &["-t", "--tag"]).unwrap_or("");
                    package(out, format!("publish the image {} to {}", if tag.is_empty() { "it builds".into() } else { shown(tag) }, image_registry(tag)));
                }
                _ => {}
            }
        }
        "scp" | "pscp" => copy(args, &["-P", "-i", "-o", "-F", "-c", "-l", "-S", "-J", "-pw"], false, out),
        "rsync" => copy(args, &["-e", "--rsh", "-f", "--filter", "--exclude", "--include", "-T", "--temp-dir", "--port", "--password-file", "--log-file", "-M", "--remote-option"], has(args, &["--delete", "--delete-after", "--delete-before", "--delete-during", "--delete-excluded", "--del", "--mirror"]), out),
        "aws" => aws(args, out),
        "gsutil" => {
            let ops = plain(args, &["-o", "-h", "-p", "-u"]);
            match ops.first().copied().unwrap_or("") {
                c @ ("cp" | "mv" | "rsync") if ops.len() >= 3 => {
                    let (srcs, dst) = (&ops[1..ops.len() - 1], ops[ops.len() - 1]);
                    if dst.starts_with("gs://") {
                        out.push(Step::new(Kind::Copy, Dest::Named(bucket(dst)), "copy files to a storage bucket"));
                        if c == "rsync" && args.iter().any(|a| a == "-d") {
                            remote_delete(out, format!("delete files in {} that are not in what it copies (gsutil rsync -d)", bucket(dst)));
                        }
                    }
                    if let Some(src) = srcs.iter().find(|s| s.starts_with("gs://")).filter(|_| c == "mv") {
                        remote_delete(out, format!("move files out of {}, which deletes them there (gsutil mv)", bucket(src)));
                    }
                }
                "rm" | "rb" => remote_delete(out, format!("delete {} (gsutil {})", buckets(&ops[1..]), ops[0])),
                _ => {}
            }
        }
        "gcloud" => {
            let ops = plain(args, &["--project", "--account", "--configuration", "--format", "--verbosity"]);
            match (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or("")) {
                ("storage", c @ ("cp" | "mv" | "rsync")) if ops.len() >= 4 => {
                    let (srcs, dst) = (&ops[2..ops.len() - 1], ops[ops.len() - 1]);
                    if dst.starts_with("gs://") {
                        out.push(Step::new(Kind::Copy, Dest::Named(bucket(dst)), "copy files to a storage bucket"));
                        if c == "rsync" && has(args, &["--delete-unmatched-destination-objects"]) {
                            remote_delete(out, format!("delete files in {} that are not in what it copies (gcloud storage rsync)", bucket(dst)));
                        }
                    }
                    if let Some(src) = srcs.iter().find(|s| s.starts_with("gs://")).filter(|_| c == "mv") {
                        remote_delete(out, format!("move files out of {}, which deletes them there (gcloud storage mv)", bucket(src)));
                    }
                }
                ("storage", "rm") => remote_delete(out, format!("delete {} (gcloud storage rm)", buckets(&ops[2..]))),
                (_, _) if ops.contains(&"delete") && !ops.contains(&"help") => remote_delete(out, format!("delete something in Google Cloud ({})", shown(&format!("gcloud {}", ops[..ops.len().min(4)].join(" "))))),
                _ => {}
            }
        }
        "az" => {
            let s = args.iter().map(|a| a.to_ascii_lowercase()).collect::<Vec<_>>().join(" ");
            if s.starts_with("storage blob upload") || s.starts_with("storage blob sync") || s.starts_with("storage file upload") {
                out.push(Step::new(Kind::Copy, Dest::Named(value(args, &["--container-name", "-c", "--destination", "-d"]).map(shown).unwrap_or_else(|| "an Azure storage account".into())), "copy files to Azure storage"));
            } else if (s.contains(" delete") || s.starts_with("delete")) && !s.contains("--help") {
                remote_delete(out, format!("delete something in Azure ({})", shown(&format!("az {}", plain(args, &[])[..plain(args, &[]).len().min(4)].join(" ")))));
            }
        }
        "rclone" => {
            let ops = plain(args, &["--config", "--exclude", "--include", "--filter", "--log-file", "--transfers", "--checkers", "-c"]);
            // `name:path`, or a remote made on the spot (`:sftp,host=x:/path`); not a drive (`C:`).
            let remote = |o: &str| (o.starts_with(':') && o.len() > 1) || o.split_once(':').is_some_and(|(h, _)| h.len() > 1 && !h.contains(['/', '\\']));
            match ops.first().copied().unwrap_or("") {
                c @ ("copy" | "sync" | "move" | "copyto" | "moveto" | "bisync") if ops.len() >= 3 => {
                    let (src, dst) = (ops[1], ops[ops.len() - 1]);
                    if remote(dst) {
                        out.push(Step::new(Kind::Copy, Dest::Named(shown(dst)), "copy files to another computer or storage"));
                        if c == "sync" || c == "bisync" {
                            remote_delete(out, format!("delete files in {} that are not in what it copies (rclone {c})", shown(dst)));
                        }
                    }
                    if remote(src) && (c.starts_with("move") || c == "bisync") {
                        remote_delete(out, format!("{} files in {}, which can delete them there (rclone {c})", if c == "bisync" { "change" } else { "move" }, shown(src)));
                    }
                }
                "delete" | "purge" | "deletefile" | "rmdir" | "rmdirs" | "cleanup" if ops.get(1).is_some_and(|o| remote(o)) => remote_delete(out, format!("delete files in {} (rclone {})", shown(ops[1]), ops[0])),
                _ => {}
            }
        }
        "terraform" | "tofu" | "terragrunt" if sub == "destroy" || (sub == "apply" && has(args, &["-destroy", "--destroy"])) => {
            if !has(args, &["-help", "--help"]) {
                let at = match value(args, &["-chdir", "--chdir"]) {
                    Some(d) => format!(" in {}", shown(d)),
                    None => place(),
                };
                remote_delete(out, format!("destroy the infrastructure this project manages ({p} {sub}{at})"))
            }
        }
        "pulumi" if sub == "destroy" || sub == "down" => {
            let stack = opt(args, &["-s", "--stack"]).map(|s| format!(", stack {}", shown(s))).unwrap_or_default();
            let at = opt(args, &["-C", "--cwd"]).map(|d| format!(" in {}", shown(d))).unwrap_or_else(place);
            remote_delete(out, format!("destroy the infrastructure this project manages (pulumi destroy{stack}{at})"))
        }
        "kubectl" | "oc" if sub == "delete" && !dry_run(args) => {
            let what = plain(args, &["-n", "--namespace", "-l", "--selector", "-f", "--filename", "--context", "--cluster", "-o", "--output", "--grace-period", "--timeout"]);
            let what = if has(args, &["-f", "--filename"]) {
                format!("delete what {} describes", value(args, &["-f", "--filename"]).map(shown).unwrap_or_default())
            } else {
                match what[1..].split_first() {
                    // `delete pod a b`, and `delete pod/a service/b`.
                    Some((kind, names)) if !names.is_empty() && !kind.contains('/') => format!("delete {} {}", shown(kind), listed(names)),
                    _ => format!("delete {}", listed(&what[1..])),
                }
            };
            remote_delete(out, format!("{} in a Kubernetes cluster ({p} delete)", what.trim_end()))
        }
        "dropdb" => remote_delete(out, format!("delete the database {}", plain(args, &["-h", "--host", "-p", "--port", "-U", "--username"]).last().map(|d| shown(d)).unwrap_or_default()).trim_end().to_string()),
        "psql" | "mysql" | "mariadb" | "sqlcmd" | "mongosh" | "mongo" | "redis-cli" | "sqlite3" | "cqlsh" | "clickhouse-client" | "cockroach" => {
            // What it is told on the line: its arguments, a here-document, a command piped in.
            let text: Vec<String> = args.iter().map(|a| if a.starts_with('-') { a.split_once('=').map(|(_, v)| v.to_string()).unwrap_or_default() } else { a.clone() }).chain(ctx.input.iter().cloned()).collect();
            if let Some(what) = drops_data(&text) {
                out.push(Step::new(Kind::RemoteDelete, Dest::Named("database".into()), format!("{what} ({p}{})", connection(&p, args))));
            }
        }
        _ => {}
    }
}

/// SQL without its comments (`/* .. */`, `-- ..` to the end of the line).
fn without_comments(sql: &str) -> String {
    let mut out = String::new();
    let mut rest = sql;
    while !rest.is_empty() {
        let block = rest.find("/*");
        let line = rest.find("--").filter(|&k| k == 0 || rest[..k].ends_with(|c: char| c.is_whitespace() || c == ';' || c == '(' || c == ')'));
        match (block, line) {
            (Some(b), l) if l.is_none_or(|l| b < l) => {
                out.push_str(&rest[..b]);
                out.push(' ');
                rest = rest[b + 2..].split_once("*/").map(|(_, r)| r).unwrap_or("");
            }
            (_, Some(l)) => {
                out.push_str(&rest[..l]);
                out.push(' ');
                rest = rest[l..].split_once('\n').map(|(_, r)| r).unwrap_or("");
            }
            _ => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

/// The command a tool runs for another one: `npx vercel --prod`, `pnpm dlx wrangler deploy`,
/// `docker compose exec db psql ...`, `kubectl exec pod -- psql ...`, `uv run twine upload x`.
fn wrapped(p: &str, args: &[String]) -> Option<Vec<String>> {
    let after = |from: usize, takes: &[&str]| {
        let mut k = from;
        while args.get(k).is_some_and(|a| a.starts_with('-') && a != "--") {
            k += if takes.contains(&args[k].as_str()) { 2 } else { 1 };
        }
        k + usize::from(args.get(k).is_some_and(|a| a == "--"))
    };
    let at = |names: &[&str]| args.iter().position(|a| names.contains(&a.as_str()));
    const PACKAGE: &[&str] = &["-p", "--package"];
    // `docker run app exec x`: that `exec` is a word for the program in it.
    const OTHERS: &[&str] = &["run", "build", "buildx", "push", "pull", "create", "start", "stop", "restart", "cp", "logs", "up", "down", "rm", "attach"];
    let start = match p {
        "npx" | "bunx" | "pnpx" => after(0, PACKAGE),
        "npm" | "pnpm" | "yarn" | "bun" => after(at(&["dlx", "exec", "x"]).filter(|k| args[..*k].iter().all(|a| a.starts_with('-')))? + 1, PACKAGE),
        // The container's name stands before the command.
        "docker" | "podman" | "docker-compose" => after(at(&["exec"]).filter(|k| !args[..*k].iter().any(|a| OTHERS.contains(&a.as_str())))? + 1, &["-e", "--env", "-u", "--user", "-w", "--workdir", "--env-file", "--index"]) + 1,
        "kubectl" | "oc" if at(&["exec"]).is_some() => args.iter().position(|a| a == "--")? + 1,
        // `python -m twine upload x`
        "python" | "python3" | "py" => return module(p, args).map(|(name, k)| std::iter::once(name).chain(args[k..].iter().cloned()).collect()),
        _ => return started(p, args),
    };
    let mut inner = args.get(start..).filter(|r| !r.is_empty())?.to_vec();
    // `vercel@latest`, `firebase-tools@13`: the package is called something else than its program.
    let name = inner[0].char_indices().skip(1).find(|(_, c)| *c == '@').map_or(inner[0].as_str(), |(k, _)| &inner[0][..k]);
    inner[0] = match name {
        "netlify-cli" => "netlify".into(),
        "firebase-tools" => "firebase".into(),
        n => n.to_string(),
    };
    Some(inner)
}

/// What a command puts online for everyone to see, completing "wants to …". `dir`: the folder
/// a `cd` earlier in the line went to.
fn puts_online(p: &str, args: &[String], sub: &str, sub2: &str, dir: Option<&str>) -> Option<String> {
    if dry_run(args) || has(args, &["--help", "-h"]) {
        return None;
    }
    // A folder goes online as it is, so the question says which: the whole project is more
    // than a website.
    let folder = |name: &str, hidden: bool| {
        let name = name.trim_end_matches(['/', '\\']);
        let here = matches!(name, "" | "." | "$PWD" | "${PWD}" | "$(pwd)");
        match (if here { dir } else { Some(name) }, hidden) {
            (None, false) => "the whole project folder".to_string(),
            (None, true) => "the whole project folder, hidden files such as .env included,".into(),
            (Some(f), false) => format!("the folder {}", folder_named(f)),
            (Some(f), true) => format!("the folder {}, hidden files included,", folder_named(f)),
        }
    };
    let service = match p {
        "gh-pages" => {
            let (options, _) = forge::read(args, "sbemgrpouvd", &["dist", "src", "branch", "dest", "message", "tag", "git", "repo", "depth", "remote", "user", "remove", "cname", "before-add"]);
            let of = |short: &str, long: &str| options.iter().find(|(n, _)| *n == short || *n == long).map(|(_, v)| *v);
            if of("n", "no-push").is_some() {
                return None;
            }
            let to = of("r", "repo").map(|r| format!(" ({})", address_key(r).map_or_else(|| shown(r), |(a, _)| address_shown(&a)))).unwrap_or_default();
            return Some(format!("publish {} as a website on GitHub Pages{to}", folder(of("d", "dist")?, of("t", "dotfiles").is_some())));
        }
        "surge" if !matches!(sub, "login" | "logout" | "whoami" | "list" | "token" | "teardown" | "certs" | "plans" | "plan" | "card" | "invite" | "revoke" | "rollback" | "files" | "analytics" | "traffic" | "usage") && !has(args, &["--version", "-v"]) => {
            let (options, words) = forge::read(args, "pde", &["project", "domain", "endpoint"]);
            let named = options.iter().find(|(n, _)| matches!(*n, "p" | "project")).map(|(_, v)| *v).or(words.first().copied()).unwrap_or(".");
            return Some(format!("publish {} as a website with Surge", folder(named, false)));
        }
        "mkdocs" if sub == "gh-deploy" => return Some("publish this project's documentation as a website on GitHub Pages".into()),
        "docusaurus" if sub == "deploy" => return Some("publish this project's website on GitHub Pages".into()),
        // Without --prod they make a preview only people with its address find.
        "vercel" | "vc" if has(args, &["--prod", "--production"]) => Some("Vercel"),
        "netlify" | "ntl" if sub == "deploy" && has(args, &["--prod", "-p", "--prod-if-unlocked"]) => Some("Netlify"),
        "firebase" if sub == "deploy" => Some("Firebase"),
        "wrangler" if matches!(sub, "deploy" | "publish") || (sub == "pages" && matches!(sub2, "deploy" | "publish")) => Some("Cloudflare"),
        "fly" | "flyctl" if sub == "deploy" => Some("Fly.io"),
        _ => None,
    };
    service.map(|s| format!("put this project online with {s}"))
}

/// SQL and the like that throws data away, said on the command line.
fn drops_data(parts: &[String]) -> Option<&'static str> {
    let text = parts.iter().map(|p| without_comments(p)).collect::<Vec<_>>().join(" ");
    let l = text.to_ascii_lowercase();
    let squeezed = l.split_whitespace().collect::<Vec<_>>().join(" ");
    if squeezed.contains("drop database") || squeezed.contains("drop schema") || squeezed.contains("dropdatabase(") {
        Some("delete a whole database")
    } else if squeezed.contains("drop table") || squeezed.contains("drop collection") || squeezed.contains(".drop(") {
        Some("delete tables of a database")
    } else if squeezed.contains("truncate ") {
        Some("empty tables of a database")
    } else if squeezed.split(';').any(|q| q.contains("delete from ") && !q.contains(" where ")) {
        Some("delete every row of a table")
    } else if l.split_whitespace().any(|w| w.trim_matches(['"', '\'', ';']) == "flushall" || w.trim_matches(['"', '\'', ';']) == "flushdb") {
        Some("empty a Redis database")
    } else {
        None
    }
}

/// "npm" for registry.npmjs.org, else the host of the address.
fn registry_name(url: &str) -> String {
    let host = url.split("://").last().unwrap_or(url).split(['/', ':']).next().unwrap_or("").to_ascii_lowercase();
    match host.as_str() {
        "registry.npmjs.org" | "registry.yarnpkg.com" => "npm".into(),
        "" => shown(url),
        h => shown(h),
    }
}

/// The registry an image name goes to: the first part when it names a host, else Docker Hub.
fn image_registry(image: &str) -> String {
    match image.split_once('/') {
        Some((first, _)) if first.contains(['.', ':']) || first == "localhost" => shown(first),
        _ => "Docker Hub".into(),
    }
}

/// "s3://bucket/a/b" -> "s3://bucket".
fn bucket_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    format!("{scheme}://{}", rest.split('/').next().unwrap_or(""))
}

fn bucket(url: &str) -> String {
    shown(&bucket_of(url))
}

/// The buckets a delete names.
fn buckets(urls: &[&str]) -> String {
    let all: Vec<String> = urls.iter().take(200).map(|u| bucket_of(u)).collect();
    match listed(&all.iter().map(String::as_str).collect::<Vec<_>>()) {
        none if none.is_empty() => "files in a storage bucket".into(),
        names => names,
    }
}

/// `host:path`, `user@host:path`, `scp://`, `rsync://` or `host::module`: another computer
/// (`C:\x` is a drive, `.\a:b` a file).
fn is_remote_path(o: &str) -> bool {
    let l = o.to_ascii_lowercase();
    if l.starts_with("scp://") || l.starts_with("sftp://") || l.starts_with("rsync://") || l.contains("::") {
        return true;
    }
    match o.split_once(':') {
        Some((h, _)) => h.len() > 1 && !h.contains(['/', '\\']) && !h.starts_with('.'),
        None => false,
    }
}

/// `scp` and `rsync`: files sent to another computer (the last operand), not fetched from one.
fn copy(args: &[String], takes: &[&str], deletes: bool, out: &mut Vec<Step>) {
    let ops = plain(args, takes);
    let Some((dest, sources)) = ops.split_last() else { return };
    if sources.is_empty() || !is_remote_path(dest) || sources.iter().all(|s| is_remote_path(s)) {
        return;
    }
    let (key, credential) = address_key(dest).map_or_else(|| (shown(dest), false), |(k, c)| (address_shown(&k), c));
    let mut s = Step::new(Kind::Copy, Dest::Named(key.clone()), "copy files to another computer");
    s.credential = credential;
    out.push(s);
    if deletes {
        out.push(Step::new(Kind::RemoteDelete, Dest::Named(key.clone()), format!("delete files on {key} that are not on this PC (--delete)")));
    }
}

fn aws(args: &[String], out: &mut Vec<Step>) {
    let ops = plain(args, &["--profile", "--region", "--endpoint-url", "--output", "--query", "--exclude", "--include", "--storage-class", "--acl", "--sse", "--expires", "--cli-read-timeout", "--cli-connect-timeout", "--ca-bundle", "--color"]);
    let (svc, cmd) = (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or(""));
    let s3 = |o: &&str| o.to_ascii_lowercase().starts_with("s3://");
    match (svc, cmd) {
        ("s3", "cp" | "sync" | "mv") if ops.len() >= 4 && !dry_run(args) => {
            let (src, dst) = (ops[2], ops[ops.len() - 1]);
            if s3(&dst) {
                let b = bucket(dst);
                out.push(Step::new(Kind::Copy, Dest::Named(b.clone()), "copy files to a storage bucket"));
                if cmd == "sync" && has(args, &["--delete"]) {
                    out.push(Step::new(Kind::RemoteDelete, Dest::Named(b.clone()), format!("delete files in {b} that are not in what it copies (aws s3 sync --delete)")));
                }
            }
            if cmd == "mv" && s3(&src) {
                let b = bucket(src);
                out.push(Step::new(Kind::RemoteDelete, Dest::Named(b.clone()), format!("move files out of {b}, which deletes them there (aws s3 mv)")));
            }
        }
        ("s3", "rm" | "rb") if !dry_run(args) => {
            let target = ops.get(2).map(|b| shown(b)).unwrap_or_else(|| "files in a storage bucket".into());
            let all = has(args, &["--recursive", "--force"]);
            out.push(Step::new(Kind::RemoteDelete, Dest::Named(bucket(ops.get(2).copied().unwrap_or(""))), format!("delete {}{target} (aws s3 {cmd})", if all { "everything in " } else { "" })));
        }
        (svc, c) if c.starts_with("delete-") || c.starts_with("terminate-") || c == "rb" => {
            if !has(args, &["--dry-run", "help"]) {
                out.push(Step::new(Kind::RemoteDelete, Dest::Named(String::new()), format!("delete something in AWS ({})", shown(&format!("aws {svc} {c}")))));
            }
        }
        _ => {}
    }
}

/// Settings that decide where git sends code, or what a push replaces or deletes.
fn redirects(key: &str) -> bool {
    let l = key.to_ascii_lowercase();
    let var = l.rsplit('.').next().unwrap_or("");
    (l.starts_with("remote.") && matches!(var, "url" | "pushurl" | "pushdefault" | "receivepack" | "mirror" | "push" | "vcs"))
        || (l.starts_with("url.") && matches!(var, "insteadof" | "pushinsteadof"))
        || (l.starts_with("branch.") && matches!(var, "remote" | "pushremote"))
        || matches!(l.as_str(), "include.path" | "core.sshcommand" | "core.gitproxy")
        || (l.starts_with("includeif.") && var == "path")
}

/// Git's own commands: an alias with one of these names is never used.
const GIT_COMMANDS: &[&str] = &["push", "remote", "config", "add", "commit", "status", "log", "diff", "pull", "fetch", "clone", "checkout", "switch", "branch", "merge", "rebase", "reset", "stash", "tag", "show", "init", "restore", "rm", "mv", "grep", "submodule", "worktree", "cherry-pick", "revert", "bisect", "blame", "clean", "gc", "describe", "archive", "apply", "am", "help", "version"];

/// Where an argument of `git push` or `git remote add` leads: an address or a remote's name.
fn dest_of(raw: &str) -> (Dest, bool) {
    let looks_like_address = raw.contains("://") || raw.contains(['/', '\\']) || raw.starts_with(['.', '~']) || raw.split_once(':').is_some_and(|(h, _)| h.len() > 1 && !h.contains(['/', '\\']));
    if looks_like_address {
        match address_key(raw) {
            Some((k, cred)) => (Dest::Address(k), cred),
            None => (Dest::Named(shown(raw)), false),
        }
    } else {
        (Dest::Remote(kept(raw)), false)
    }
}

fn git(args: &[String], ctx: &mut Ctx, out: &mut Vec<Step>) {
    let mut i = 0;
    let (mut inline, mut other) = (ctx.git_env, None);
    let mut aliases: Vec<(String, String)> = vec![];
    while i < args.len() {
        let a = &args[i];
        let l = a.to_ascii_lowercase();
        if a == "-c" {
            if let Some((k, v)) = args.get(i + 1).map(|kv| kv.split_once('=').unwrap_or((kv, "true"))) {
                inline |= redirects(k);
                if let Some(name) = k.to_ascii_lowercase().strip_prefix("alias.") {
                    aliases.push((name.to_string(), v.to_string()));
                }
            }
            i += 2;
        } else if a == "-C" || l == "--git-dir" || l == "--work-tree" {
            if a == "-C" || l == "--git-dir" {
                other = args.get(i + 1).cloned();
            }
            i += 2;
        } else if let Some(v) = l.strip_prefix("--git-dir=") {
            other = Some(a[a.len() - v.len()..].to_string());
            i += 1;
        } else if l.starts_with("--exec-path=") {
            // Git's own programs from another folder: `git push` could be anything.
            inline = true;
            i += 1;
        } else if l == "--namespace" || l == "--super-prefix" {
            i += 2;
        } else if l.starts_with("--config-env") {
            let kv = if l.contains('=') { l.trim_start_matches("--config-env=").to_string() } else { args.get(i + 1).map(|x| x.to_ascii_lowercase()).unwrap_or_default() };
            let k = kv.split('=').next().unwrap_or("");
            // The value comes from a variable: an alias is then not known.
            inline |= redirects(k) || k.starts_with("alias.");
            i += if l.contains('=') { 1 } else { 2 };
        } else if l.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    // A `cd` earlier in the line: a folder named with -C is from there.
    if let Some(d) = &ctx.dir {
        other = Some(match other {
            None => d.clone(),
            Some(o) if o.starts_with(['/', '\\', '~']) || o.get(1..2) == Some(":") => o,
            Some(o) => format!("{}/{o}", d.trim_end_matches(['/', '\\'])),
        });
    }
    let Some(sub) = args.get(i).map(|s| s.to_ascii_lowercase()) else { return };
    let rest = &args[i + 1..];
    let before = out.len();
    // An alias, from the command, the line or the settings: what it runs is read instead.
    let own = aliases.iter().rev().find(|(n, _)| *n == sub).map(|(_, v)| v);
    let alias = own.or_else(|| ctx.aliases.get(&sub)).or_else(|| ctx.aliases.get(NOT_KEPT)).filter(|_| !GIT_COMMANDS.contains(&sub.as_str())).cloned();
    let size = |v: &str| v.len() + rest.iter().map(|r| r.len() + 1).sum::<usize>() + 40;
    match (sub.as_str(), alias) {
        (_, Some(v)) if ctx.depth < 5 && v != NOT_KEPT && size(&v) <= ctx.left => {
            ctx.left -= size(&v);
            ctx.depth += 1;
            // (Those of `-c` hold for this command only.)
            let before: Vec<Option<String>> = aliases.iter().map(|(n, v)| ctx.aliases.insert(n.clone(), v.clone())).collect();
            if let Some(code) = v.trim().strip_prefix('!') {
                // A shell command, with the alias's arguments after it.
                let line = format!("{code} {}", rest.join(" "));
                for c in command_words(&line, Sh::Bash) {
                    one(&c.words, ctx, out);
                }
            } else {
                let mut words: Vec<String> = command_words(&format!("git {v}"), Sh::Bash).into_iter().next().map(|c| c.words).unwrap_or_default();
                words.extend(rest.iter().cloned());
                // The options before the alias still hold for it.
                let mut full: Vec<String> = args[..i].to_vec();
                full.extend(words.into_iter().skip(1));
                git(&full, ctx, out);
            }
            for ((name, own), old) in aliases.iter().zip(before).rev() {
                if ctx.aliases.get(name) == Some(own) {
                    match old {
                        Some(v) => ctx.aliases.insert(name.clone(), v),
                        None => ctx.aliases.remove(name),
                    };
                }
            }
            ctx.depth -= 1;
        }
        (_, Some(_)) => out.push(Step::new(Kind::RemoteDelete, Dest::Named(NOT_KEPT.into()), "run a git alias that AgentWarden cannot read to its end")),
        ("push", None) => push(rest, out),
        ("remote" | "config", None) if ctx.more_args => {
            // Settings from another command's output: where git sends can no longer be told.
            let mut s = Step::new(Kind::Retarget, Dest::Named(String::new()), "change git's settings with values from another command's output");
            s.remote = Some("*".into());
            out.push(s);
        }
        ("remote", None) => remote(rest, out),
        ("config", None) => config(rest, ctx, out),
        _ => {}
    }
    for s in &mut out[before..] {
        s.inline_config |= inline;
        if s.other_repo.is_none() {
            // Not shortened: it is compared with the project's folder, and a yes to it is for it alone.
            s.other_repo = other.as_deref().map(safe);
        }
        s.fed |= ctx.more_args && s.kind == Kind::Push;
    }
}

/// `git push`'s long options, and whether a value follows them.
const PUSH_OPTIONS: &[(&str, bool)] = &[
    ("all", false), ("branches", false), ("mirror", false), ("delete", false), ("tags", false), ("dry-run", false), ("porcelain", false),
    ("force", false), ("force-with-lease", false), ("force-if-includes", false), ("repo", true), ("set-upstream", false), ("thin", false),
    ("receive-pack", true), ("exec", true), ("follow-tags", false), ("signed", false), ("atomic", false), ("push-option", true),
    ("ipv4", false), ("ipv6", false), ("verbose", false), ("quiet", false), ("progress", false), ("verify", false),
    ("recurse-submodules", true), ("prune", false),
];

/// A long option as git reads it: its full name or a unique abbreviation (`--mirr`), and
/// whether it was said with `--no-`. Several matches: every one of them (git refuses the
/// line, but a question about each is safer than none).
fn push_option(name: &str) -> (Vec<&'static str>, bool) {
    let find = |n: &str| -> Vec<&'static str> {
        if let Some((full, _)) = PUSH_OPTIONS.iter().find(|(o, _)| *o == n) {
            return vec![*full];
        }
        PUSH_OPTIONS.iter().filter(|(o, _)| o.starts_with(n) && !n.is_empty()).map(|(o, _)| *o).collect()
    };
    let direct = find(name);
    if !direct.is_empty() {
        return (direct, false);
    }
    match name.strip_prefix("no-") {
        Some(n) => (find(n), true),
        None => (vec![], false),
    }
}

fn push(args: &[String], out: &mut Vec<Step>) {
    let (mut force, mut delete, mut mirror, mut prune, mut dry) = (false, false, false, false, false);
    let mut repo: Option<String> = None;
    let mut pos: Vec<String> = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let l = a.to_ascii_lowercase();
        if l == "--" {
            pos.extend(args[i + 1..].iter().cloned());
            break;
        }
        if let Some(long) = l.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((n, _)) => (n, Some(&a[a.find('=').map_or(0, |k| k + 1)..])),
                None => (long, None),
            };
            let (names, no) = push_option(name);
            for n in &names {
                match *n {
                    "force" | "force-with-lease" => force = !no || names.len() > 1,
                    "mirror" => mirror = !no || names.len() > 1,
                    "delete" => delete = !no || names.len() > 1,
                    "prune" => prune = !no || names.len() > 1,
                    "dry-run" => dry = !no && names.len() == 1,
                    _ => {}
                }
            }
            let takes = names.len() == 1 && PUSH_OPTIONS.iter().any(|(o, t)| *o == names[0] && *t) && !no;
            if names == ["repo"] && !no {
                repo = value.map(str::to_string).or_else(|| args.get(i + 1).cloned());
            }
            if takes && value.is_none() {
                i += 1;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            // Short options, perhaps together (`-uf`); `-o` takes the rest or the next word.
            let mut next = false;
            for (k, ch) in a[1..].char_indices() {
                match ch {
                    'f' => force = true,
                    'd' => delete = true,
                    'n' => dry = true,
                    'o' => {
                        next = k + 2 == a.len();
                        break;
                    }
                    _ => {}
                }
            }
            i += if next { 2 } else { 1 };
            continue;
        }
        pos.push(a.clone());
        i += 1;
    }
    if dry {
        return;
    }
    let mut it = pos.into_iter();
    let (dest, credential) = match repo.or_else(|| it.next()) {
        None => (Dest::Usual, false),
        Some(r) => dest_of(&r),
    };
    let refs: Vec<String> = it.collect();
    // `+a:b` forces this one, `:b` and `+:b` delete it.
    let (mut deleted, mut sent): (Vec<&str>, Vec<(&str, bool)>) = (vec![], vec![]);
    for r in &refs {
        let name = r.trim_start_matches('+');
        match name.strip_prefix(':').filter(|n| !n.is_empty()) {
            Some(gone) => deleted.push(gone),
            None if delete => deleted.push(name),
            None => sent.push((name, force || mirror || r.starts_with('+'))),
        }
    }
    let branches = match sent.as_slice() {
        [] | [_] => String::new(),
        all => format!(" ({})", listed(&all.iter().map(|(n, _)| *n).collect::<Vec<_>>())),
    };
    let mut p = Step::new(Kind::Push, dest.clone(), branches);
    p.credential = credential;
    out.push(p);
    let forced: Vec<&str> = sent.iter().filter(|(_, f)| *f).map(|(n, _)| *n).collect();
    if force || mirror || !forced.is_empty() {
        let what = if forced.is_empty() { String::new() } else { format!(" of {}", listed(&forced)) };
        out.push(Step::new(Kind::ForcePush, dest.clone(), what));
    }
    if delete || !deleted.is_empty() || mirror || prune {
        let what = match deleted.as_slice() {
            [] if delete => "delete branches or tags".to_string(),
            [] => "delete branches or tags that are not on this PC".to_string(),
            names => format!("delete {}", listed(names)),
        };
        let mut s = Step::new(Kind::DeleteRemoteBranch, dest, what);
        // `--delete $(git branch -r ...)`
        s.fed = delete && deleted.is_empty();
        out.push(s);
    }
}

fn remote(args: &[String], out: &mut Vec<Step>) {
    let Some(sub) = args.iter().find(|a| !a.starts_with('-')).map(|s| s.to_ascii_lowercase()) else { return };
    let at = args.iter().position(|a| a.eq_ignore_ascii_case(&sub)).unwrap_or(0);
    let rest = &args[at + 1..];
    let ops = plain(rest, &["-t", "-m", "--track", "--master"]);
    let retarget = |out: &mut Vec<Step>, name: &str, url: &str| {
        let (dest, credential) = match address_key(url) {
            Some((k, c)) => (Dest::Address(k), c),
            None => (Dest::Named(shown(url)), false),
        };
        let mut s = Step::new(Kind::Retarget, dest, "point a remote somewhere");
        s.remote = Some(kept(name));
        s.credential = credential;
        out.push(s);
    };
    match sub.as_str() {
        "add" if ops.len() >= 2 => {
            retarget(out, ops[0], ops[1]);
            // `--mirror` (or `--mirror=push`): every push to it replaces and deletes what is there.
            if value(rest, &["--mirror"]).map_or(has(rest, &["--mirror"]), |m| m.eq_ignore_ascii_case("push")) {
                let mut s = Step::new(Kind::Rules, Dest::Remote(kept(ops[0])), "");
                s.remote = Some(kept(ops[0]));
                out.push(s);
            }
        }
        "set-url" if !has(rest, &["--delete"]) && ops.len() >= 2 => retarget(out, ops[0], ops[1]),
        "rename" if ops.len() >= 2 => {
            let mut s = Step::new(Kind::Retarget, Dest::Remote(kept(ops[0])), "rename a remote");
            s.remote = Some(kept(ops[1]));
            out.push(s);
        }
        _ => {}
    }
}

fn config(args: &[String], ctx: &mut Ctx, out: &mut Vec<Step>) {
    let takes = ["-f", "--file", "--blob", "--type", "--default", "--comment", "--value", "-t"];
    let mut ops = plain(args, &takes);
    let reading = ["--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list", "--unset", "--unset-all", "--remove-section", "--show-origin", "--show-scope", "--name-only", "-e", "--edit", "--rename-section"];
    if args.iter().any(|a| reading.iter().any(|r| a.eq_ignore_ascii_case(r))) {
        return;
    }
    match ops.first().map(|s| s.to_ascii_lowercase()) {
        Some(s) if matches!(s.as_str(), "get" | "list" | "unset" | "remove-section" | "rename-section" | "edit") => return,
        Some(s) if s == "set" => {
            ops.remove(0);
        }
        _ => {}
    }
    let (Some(key), Some(val)) = (ops.first().copied(), ops.get(1).copied()) else { return };
    let l = key.to_ascii_lowercase();
    if let Some(name) = l.strip_prefix("alias.").filter(|n| !n.is_empty()) {
        // Used later in the line or the session: what it runs is read then.
        ctx.aliases.insert(name.to_string(), val.to_string());
        let mut s = Step::new(Kind::Alias, Dest::Named(String::new()), val);
        s.remote = Some(name.to_string());
        out.push(s);
        return;
    }
    if !redirects(key) {
        return;
    }
    let first = key.find('.').unwrap_or(0);
    let last = key.rfind('.').unwrap_or(key.len());
    let middle = if last > first { &key[first + 1..last] } else { "" };
    let var = l[last.min(l.len())..].trim_start_matches('.');
    if l.starts_with("remote.") && matches!(var, "mirror" | "push") {
        let v = val.trim().to_ascii_lowercase();
        let harmful = if var == "mirror" { matches!(v.as_str(), "true" | "yes" | "on" | "1") } else { v.starts_with(['+', ':']) || v.contains("*") };
        if harmful {
            let mut s = Step::new(Kind::Rules, Dest::Remote(kept(middle)), "");
            s.remote = Some(kept(middle));
            out.push(s);
        }
        return;
    }
    let s = if l.starts_with("remote.") && matches!(var, "url" | "pushurl") {
        let (dest, credential) = match address_key(val) {
            Some((k, c)) => (Dest::Address(k), c),
            None => (Dest::Named(shown(val)), false),
        };
        let mut s = Step::new(Kind::Retarget, dest, "point a remote somewhere");
        s.remote = Some(kept(middle));
        s.credential = credential;
        s
    } else if l.starts_with("url.") {
        let dest = address_key(middle).map(|(k, _)| Dest::Address(k)).unwrap_or_else(|| Dest::Named(shown(middle)));
        let mut s = Step::new(Kind::Retarget, dest, format!("make git send code for {} to {} instead", shown(val), shown(middle)));
        s.remote = Some("*".into());
        s
    } else if l.starts_with("include") {
        let mut s = Step::new(Kind::Retarget, Dest::Named(shown(val)), "read more git settings from another file");
        s.remote = Some("*".into());
        s
    } else if l.starts_with("core.") || (l.starts_with("remote.") && var == "vcs") {
        let mut s = Step::new(Kind::Retarget, Dest::Named(String::new()), format!("change the program git uses to reach a server ({})", shown(key)));
        s.remote = Some("*".into());
        s
    } else if l.starts_with("remote.") && var == "receivepack" {
        let mut s = Step::new(Kind::Retarget, Dest::Remote(kept(middle)), "change the program git runs on a remote");
        s.remote = Some(kept(middle));
        s
    } else {
        // remote.pushDefault, branch.x.remote, branch.x.pushRemote: where a plain push goes.
        let mut s = Step::new(Kind::Retarget, Dest::Remote(kept(val)), "change where a plain push goes");
        s.remote = Some(String::new());
        s
    };
    out.push(s);
}

/// An address in one spelling, and whether it carried a password or key: "github.com/owner/repo"
/// for `https://github.com/Owner/Repo.git`, `git@github.com:owner/repo` and
/// `ssh://git@github.com:22/owner/repo`; "folder:c:/src/site.git" for a folder or `file://`
/// address. Lower case (most hosts treat names that way). None for something that is not an
/// address. Never contains a password.
pub fn address_key(raw: &str) -> Option<(String, bool)> {
    let u = raw.trim().trim_matches(['"', '\'']);
    if u.is_empty() || u.len() > 1000 || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let token_like = |user: &str| {
        let user = user.split(':').next().unwrap_or("");
        user.len() >= 20 || ["ghp_", "gho_", "ghs_", "github_pat_", "glpat-", "x-access-token", "oauth2", "x-token-auth"].iter().any(|p| user.to_ascii_lowercase().starts_with(p))
    };
    let folder = |p: &str| {
        let mut p = p.replace('\\', "/").to_lowercase();
        while p.contains("//") {
            p = p.replace("//", "/");
        }
        let p = p.trim_end_matches('/');
        let p = p.strip_suffix(".git").unwrap_or(p).trim_end_matches('/');
        Some((format!("folder:{p}"), false))
    };
    let (host, path, cred) = if let Some((scheme, rest)) = u.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if scheme == "file" {
            let p = rest.strip_prefix('/').filter(|p| p.get(1..2) == Some(":")).unwrap_or(rest);
            return folder(p);
        }
        if !matches!(scheme.as_str(), "https" | "http" | "ssh" | "git" | "git+ssh" | "ssh+git" | "ftp" | "ftps" | "sftp" | "rsync" | "scp" | "s3" | "gs") {
            return None;
        }
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (user, host) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let cred = user.is_some_and(|u| u.split_once(':').is_some_and(|(_, pw)| !pw.is_empty()) || token_like(u));
        let host = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.split(':').next().unwrap_or("") };
        (host.to_string(), path.to_string(), cred)
    } else if let Some((left, path)) = u.split_once(':').filter(|(l, _)| l.len() > 1 && !l.contains(['/', '\\']) && !l.starts_with('.')) {
        // user@host:path, host:path (scp style), host::module (rsync).
        let (user, host) = match left.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, left),
        };
        let mut cred = user.is_some_and(token_like);
        let mut path = path.trim_start_matches(':').to_string();
        // `me:password@host:/x`: scp goes to the host "me", but what follows looks like a
        // password, and is never kept.
        let head = path.split('/').next().unwrap_or("");
        if let Some(at) = head.rfind('@') {
            path = format!("hidden{}", &path[at..]);
            cred = true;
        }
        (host.to_string(), path, cred)
    } else if u.contains(['/', '\\']) || u.starts_with(['.', '~']) || u.get(1..2) == Some(":") {
        return folder(u);
    } else {
        return None;
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return None;
    }
    let path = path.split(['?', '#']).next().unwrap_or("").trim_matches('/').to_lowercase();
    let path = path.strip_suffix(".git").unwrap_or(&path).trim_end_matches('/');
    let key = if path.is_empty() { host } else { format!("{host}/{path}") };
    (key.len() <= 300).then_some((key, cred))
}

/// How an address is named on a question: "github.com/owner/repo" or "the folder c:/src/site".
pub fn address_shown(key: &str) -> String {
    match key.strip_prefix("folder:") {
        Some(p) => format!("the folder {}", folder_named(p)),
        None => shown(key),
    }
}

/// A destination at the start of a sentence: "github.com/owner/repo", "The folder c:/src/site".
/// ("That" would point at whatever reason stands before it in the question.) A long one is not
/// repeated: what cannot be undone, at the end, has to fit in.
fn begins(place: &str) -> String {
    if place.chars().count() > 60 {
        return if place.starts_with("the folder ") { "The folder it goes to" } else { "The address it goes to" }.into();
    }
    match ["the ", "a ", "its "].iter().any(|w| place.starts_with(w)) {
        true => place[..1].to_uppercase() + &place[1..],
        false => place.into(),
    }
}

/// The text of a settings file of git with each entry on one line: a backslash at the end of one
/// goes on with the next.
fn joined(text: &str) -> String {
    text.replace("\r\n", "\n").replace("\\\n", "")
}

/// A project's remotes as its `.git/config` names them: (name, the address keys of its `url`
/// and `pushurl` lines). The text is only read: includes are not followed and git is not run.
pub fn remotes_from_git_config(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = vec![];
    let mut places: HashMap<String, usize> = HashMap::new();
    let mut section: Option<String> = None;
    for line in joined(text).lines() {
        let line = line.trim();
        if let Some(head) = line.strip_prefix('[') {
            let head = head.split(']').next().unwrap_or("").trim();
            // [remote "origin"], or the old spelling [remote.origin].
            section = if let Some(rest) = head.strip_prefix("remote").filter(|r| r.starts_with([' ', '\t', '.'])) {
                Some(rest.trim_start_matches('.').trim().trim_matches('"').to_string())
            } else {
                None
            };
            if head.eq_ignore_ascii_case("remote") {
                section = None;
            }
            continue;
        }
        let Some(name) = &section else { continue };
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim().to_ascii_lowercase();
        if k != "url" && k != "pushurl" {
            continue;
        }
        let v = v.trim();
        let v = if let Some(q) = v.strip_prefix('"') { q.split('"').next().unwrap_or("") } else { v.split([' ', '\t']).next().unwrap_or("").split([';', '#']).next().unwrap_or("") };
        let Some((key, _)) = address_key(v) else { continue };
        // (One that is left out here is not known, so a push there asks.)
        match places.get(name) {
            Some(i) => {
                let urls = &mut out[*i].1;
                if !urls.contains(&key) && urls.len() < 20 {
                    urls.push(key);
                }
            }
            None if out.len() < MAX_CHANGES => {
                places.insert(name.clone(), out.len());
                out.push((name.clone(), vec![key]));
            }
            None => {}
        }
    }
    out
}

/// The remotes whose push replaces or deletes what is there, as `.git/config` says: `mirror =
/// true`, or a `push` rule that forces (`+a:b`) or deletes (`:b`).
pub fn push_rules_from_git_config(text: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    let mut section: Option<String> = None;
    for line in joined(text).lines() {
        let line = line.trim();
        if let Some(head) = line.strip_prefix('[') {
            let head = head.split(']').next().unwrap_or("").trim();
            section = head.strip_prefix("remote").filter(|r| r.starts_with([' ', '\t', '.'])).map(|r| r.trim_start_matches('.').trim().trim_matches('"').to_string());
            continue;
        }
        let (Some(name), Some((k, v))) = (&section, line.split_once('=')) else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().trim_matches('"').to_ascii_lowercase());
        let harmful = (k == "mirror" && matches!(v.as_str(), "true" | "yes" | "on" | "1")) || (k == "push" && (v.starts_with(['+', ':']) || v.contains('*')));
        if harmful && seen.insert(name.clone()) {
            out.push(name.clone());
        }
    }
    out
}

/// The git aliases `.git/config` defines: (name in lower case, what it runs).
pub fn aliases_from_git_config(text: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut in_alias = false;
    for line in joined(text).lines() {
        let line = line.trim();
        if let Some(head) = line.strip_prefix('[') {
            in_alias = head.split(']').next().unwrap_or("").trim().eq_ignore_ascii_case("alias");
            continue;
        }
        if !in_alias {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        let v = v.strip_prefix('"').and_then(|q| q.strip_suffix('"')).unwrap_or(v);
        out.push((k.trim().to_ascii_lowercase(), v.to_string()));
    }
    out
}

/// Why the project's destinations at session start are not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unchecked {
    /// Still being read (the session has only just started).
    Pending,
    /// The settings file could not be read (missing, a link, too big, on a network drive).
    Unreadable,
    /// The settings file was changed after the session started.
    Changed,
    /// The session's folder is not in a git project AgentWarden could read.
    NoRepository,
    /// The settings rewrite addresses or read another file (`insteadOf`, `include`, an
    /// `sshCommand` that picks the host): where a remote leads cannot be told from them.
    Rewritten,
    /// The session is no longer in memory (many others came after it), and with it what the
    /// settings were and what it changed.
    Forgotten,
}

impl Unchecked {
    fn words(self) -> &'static str {
        match self {
            Unchecked::Pending => "AgentWarden had not finished reading this project's git settings yet",
            Unchecked::Unreadable => "AgentWarden could not read this project's git settings",
            Unchecked::Changed => "This project's git settings were changed after the session started",
            Unchecked::NoRepository => "AgentWarden found no git project here whose settings it could read",
            Unchecked::Rewritten => "This project's git settings rewrite addresses or read another settings file (insteadOf, include or sshCommand)",
            Unchecked::Forgotten => "AgentWarden no longer knows which git settings this session started with",
        }
    }
}

/// What a session changed about where git sends code, as far as its commands said so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// A remote and where it leads now (address keys); None: not known.
    pub remotes: Vec<(String, Option<Vec<String>>)>,
    /// Where a plain `git push` goes was changed.
    pub usual: bool,
    /// Every address may lead elsewhere now: an `insteadOf` rule, an included file, or the
    /// settings file itself was written.
    pub rewritten: bool,
    /// Remotes whose push now replaces or deletes what is there (mirror or push rules).
    pub rules: Vec<String>,
    /// Git aliases the session defined (name, what it runs).
    pub aliases: Vec<(String, String)>,
}

/// What [`judge`] compares a step with.
pub struct Known<'a> {
    /// The remotes when the session started, from a settings file the session did not change.
    pub remotes: Result<&'a [(String, Vec<String>)], Unchecked>,
    /// Addresses the person said yes to for this project.
    pub approved: &'a [String],
    /// Remotes whose push replaces or deletes what is there, in those settings
    /// ([`push_rules_from_git_config`]).
    pub rules: &'a [String],
    /// What the session changed since.
    pub changes: &'a Changes,
    /// Whether a folder named with `git -C` is the project itself.
    pub same_project: &'a dyn Fn(&str) -> bool,
}

impl Known<'_> {
    /// A destination named for a question: its address when there is exactly one.
    fn place(&self, d: &Dest) -> String {
        match self.resolve(d) {
            Ok(a) if a.len() == 1 => address_shown(&a[0]),
            _ => dest_words(d),
        }
    }

    fn known(&self, addr: &str) -> bool {
        let as_key = key_part(addr);
        self.approved.iter().any(|a| a == addr || *a == as_key) ||self.remotes.is_ok_and(|r| r.iter().any(|(_, urls)| urls.iter().any(|u| u == addr)))
    }

    /// Where a destination leads: its addresses (empty: one of the remotes the project had,
    /// whichever), or why that is not known.
    fn resolve(&self, d: &Dest) -> Result<Vec<String>, Why> {
        let c = self.changes;
        match d {
            // A rewrite rule (or a settings file changed meanwhile) can send any address elsewhere.
            Dest::Address(a) if c.rewritten => Err(Why::Changed(address_shown(a))),
            Dest::Address(a) if matches!(self.remotes, Err(Unchecked::Changed | Unchecked::Rewritten)) => Err(Why::Unchecked(self.remotes.err().unwrap_or(Unchecked::Changed), address_shown(a))),
            Dest::Address(a) => Ok(vec![a.clone()]),
            Dest::Named(n) => Err(Why::New(n.clone())),
            _ if c.rewritten => Err(Why::Changed(dest_words(d))),
            Dest::Remote(n) => {
                if let Some((_, to)) = c.remotes.iter().rev().find(|(r, _)| r == n) {
                    return to.clone().ok_or_else(|| Why::Changed(dest_words(d)));
                }
                match self.remotes {
                    Ok(list) => list.iter().find(|(r, _)| r == n).map(|(_, urls)| urls.clone()).ok_or_else(|| Why::NewRemote(n.clone())),
                    Err(u) => Err(Why::Unchecked(u, dest_words(d))),
                }
            }
            Dest::Usual => match self.remotes {
                Err(u) => Err(Why::Unchecked(u, dest_words(d))),
                Ok(_) if c.usual => Err(Why::Changed(dest_words(d))),
                Ok(list) => {
                    // A plain push goes to one of the remotes the project had (which one is the
                    // branch's matter), or, in a project that had none, to one the session added.
                    let touched: Vec<&Option<Vec<String>>> = c.remotes.iter().filter(|(n, _)| list.is_empty() || list.iter().any(|(r, _)| r == n)).map(|(_, to)| to).collect();
                    let mut addrs = vec![];
                    for to in touched {
                        addrs.extend(to.clone().ok_or_else(|| Why::Changed(dest_words(d)))?);
                    }
                    Ok(addrs)
                }
            },
        }
    }

}

impl Changes {
    /// Records what a step changes for the next commands of the session. `led`: where the
    /// destination it names led before it.
    fn learn(&mut self, s: &Step, led: Option<Vec<String>>) {
        match (s.kind, s.remote.as_deref()) {
            // What the steps that are not listed change is not known.
            (Kind::RemoteDelete, _) if s.what == MORE_STEPS => {
                self.rewritten = true;
                self.alias(NOT_KEPT, NOT_KEPT);
            }
            (Kind::Rules, Some(name)) => {
                if !self.rules.iter().any(|r| r == name) {
                    self.rules.push(name.to_string());
                }
            }
            (Kind::Alias, Some(name)) => self.alias(name, &s.what),
            (Kind::Retarget, Some("*")) => self.rewritten = true,
            (Kind::Retarget, Some("")) => self.usual = true,
            (Kind::Retarget, Some(name)) => {
                let to = match &s.dest {
                    // `git remote rename old new`: the new name leads where the old one did.
                    Dest::Remote(old) => {
                        self.remotes.push((old.clone(), None));
                        led
                    }
                    Dest::Address(a) => {
                        let before = self.remotes.iter().rev().find(|(r, _)| r == name).and_then(|(_, t)| t.clone());
                        let mut v = before.unwrap_or_default();
                        if !v.contains(a) {
                            v.push(a.clone());
                        }
                        Some(v)
                    }
                    _ => None,
                };
                self.remotes.push((name.to_string(), to));
            }
            _ => {}
        }
        if self.rules.len() > MAX_CHANGES || self.remotes.len() > MAX_CHANGES {
            self.rules.truncate(MAX_CHANGES);
            self.remotes.truncate(MAX_CHANGES);
            self.rewritten = true;
        }
    }

    fn alias(&mut self, name: &str, runs: &str) {
        let runs = if runs.len() > MAX_ALIAS { NOT_KEPT } else { runs };
        match self.aliases.iter().position(|(n, _)| n == name) {
            Some(k) => self.aliases[k].1 = runs.to_string(),
            None if self.aliases.len() < MAX_ALIASES || name == NOT_KEPT => self.aliases.push((name.to_string(), runs.to_string())),
            None => self.alias(NOT_KEPT, NOT_KEPT),
        }
    }
}

/// Why a push's destination is not one of the project's.
enum Why {
    New(String),
    NewRemote(String),
    Changed(String),
    Unchecked(Unchecked, String),
}

fn dest_words(d: &Dest) -> String {
    match d {
        Dest::Usual => "its usual remote".into(),
        Dest::Remote(n) => format!("the remote {}", quoted(n, usize::MAX)),
        Dest::Address(a) => address_shown(a),
        Dest::Named(n) => n.clone(),
    }
}

/// One reason to ask: the key a yes covers (for this session; a `dest:` key also makes that
/// address known for the project), and the sentence for the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Concern {
    pub kind: Kind,
    pub key: String,
    /// The first sentence says what the tool wants to do ("Claude Code wants to …") and nothing
    /// else: it can be the title of the question (`guard::words`).
    pub reason: String,
}

/// The longest text in a key.
const MAX_KEY_PART: usize = 120;

/// Text for a key: the characters of an address key, nothing else. A longer one ends with a
/// fingerprint of all of it: a yes to one address is no yes to every other that begins like it.
fn key_part(s: &str) -> String {
    let s = s.to_lowercase();
    let mut k: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':' | '@') { c } else { '_' }).collect();
    if k.len() > MAX_KEY_PART {
        k.truncate(MAX_KEY_PART - 17);
        k = format!("{k}-{}", &crate::memory::sha256_hex(s.as_bytes())[..16]);
    }
    if k.is_empty() { "-".into() } else { k }
}

/// What a step needs a question for, if anything. `tool` is the AI tool's name ("Claude Code").
pub fn judge(s: &Step, k: &Known, tool: &str) -> Option<Concern> {
    let c = |key: String, reason: String| Some(Concern { kind: s.kind, key, reason });
    let on = |d: &Dest| match d {
        Dest::Named(n) if n.is_empty() => String::new(),
        d => dest_words(d),
    };
    let elsewhere = s.other_repo.as_deref().filter(|r| !(k.same_project)(r));
    // Where a forced push or a deleted branch goes: in another folder, that folder's remote.
    let place = |d: &Dest| match (elsewhere, d) {
        (Some(r), Dest::Usual) => format!("the usual remote of another folder ({})", shown(r)),
        (Some(r), Dest::Remote(_)) => format!("{} of another folder ({})", dest_words(d), shown(r)),
        _ => k.place(d),
    };
    // A yes to these covers this one command (and the same command again), nothing else.
    let id = |key: String| format!("{key}#{}", s.id);
    match s.kind {
        Kind::Push => {
            // All it sends, when it names several branches: a yes to a list that says only the first
            // would be a yes to something else.
            let code = format!("send this project's code{}", s.what);
            if s.inline_config {
                return c("inline".into(), format!("{tool} wants to {code} with git. The command carries git settings or variables of its own, so this project's usual destinations do not apply. {CANNOT_UNSEND}"));
            }
            if let Some(r) = elsewhere {
                return c(format!("other:{}", key_part(r)), format!("{tool} wants to send the code of another folder ({}){} to {}. AgentWarden did not read that folder's destinations. {CANNOT_UNSEND}", shown(r), s.what, on(&s.dest)));
            }
            if s.fed {
                return c(id("fed:".into()), format!("{tool} wants to push with git. Where to, or which branches, comes from another command's output (xargs or find), so AgentWarden cannot tell where it goes or what it deletes. {CANNOT_UNSEND}"));
            }
            let cred = if s.credential { " The address carries a password or key, so it would be sent with someone's sign-in." } else { "" };
            match k.resolve(&s.dest) {
                Ok(addrs) => match addrs.iter().find(|a| !k.known(a)) {
                    Some(a) => {
                        let to = address_shown(a);
                        c(format!("dest:{}", key_part(a)), format!("{tool} wants to {code} to {to}. {} was not one of this project's destinations when the session started.{cred} {CANNOT_UNSEND}", begins(&to)))
                    }
                    None if s.credential => c(format!("credential:{}", key_part(&addrs.join("+"))), format!("{tool} wants to {code} to {}.{cred} {CANNOT_UNSEND}", on(&s.dest))),
                    None => None,
                },
                Err(Why::New(n)) => c(format!("new:{}", key_part(&n)), format!("{tool} wants to {code} to {n}. {} is not one of this project's destinations. {CANNOT_UNSEND}", begins(&n))),
                Err(Why::NewRemote(n)) => c(format!("remote:{}", key_part(&n)), format!("{tool} wants to {code} to {}. This project did not have that remote when the session started.{cred} {CANNOT_UNSEND}", dest_words(&s.dest))),
                Err(Why::Changed(d)) => c(format!("changed:{}", key_part(&d)), format!("{tool} wants to {code} to {d}. This session changed where git sends code, so AgentWarden cannot tell where it goes.{cred} {CANNOT_UNSEND}")),
                Err(Why::Unchecked(u, d)) => c(format!("unchecked:{}", key_part(&d)), format!("{tool} wants to {code} to {d}. {}, so AgentWarden cannot tell whether it went there before.{cred} {CANNOT_UNSEND}", u.words())),
            }
        }
        Kind::Retarget => {
            if elsewhere.is_some() || s.inline_config {
                return None;
            }
            match (s.remote.as_deref(), &s.dest) {
                (Some("*"), _) => c(format!("rewrite:{}", key_part(&on(&s.dest))), format!("{tool} wants to {}. Every later push, yours too, could then send code somewhere else than it says.", s.what)),
                (Some(""), d) => match k.resolve(d) {
                    Ok(addrs) if addrs.iter().all(|a| k.known(a)) => None,
                    _ => c(format!("usual:{}", key_part(&on(d))), format!("{tool} wants to make a plain push of this project go to {}. {} was not one of this project's destinations when the session started.", on(d), begins(&on(d)))),
                },
                (Some(name), Dest::Address(a)) if !k.known(a) => {
                    let cred = if s.credential { " The address carries a password or key." } else { "" };
                    let to = address_shown(a);
                    c(format!("dest:{}", key_part(a)), format!("{tool} wants to make this project's remote {} lead to {to}. {} was not one of this project's destinations when the session started, and every later push to it, yours too, would send the code there.{cred}", quoted(name, usize::MAX), begins(&to)))
                }
                (Some(name), Dest::Named(n)) => c(format!("remote:{}", key_part(name)), format!("{tool} wants to make this project's remote {} lead to {n}. AgentWarden cannot read that as an address.", quoted(name, usize::MAX))),
                _ => None,
            }
        }
        Kind::ForcePush => {
            let at = place(&s.dest);
            c(id(format!("force:{}", key_part(&at))), format!("{tool} wants to force a push{} to {at}. What is there now is replaced, and work that exists only there is lost. {CANNOT_UNDO_OUTSIDE}", s.what))
        }
        Kind::DeleteRemoteBranch => {
            let at = place(&s.dest);
            let which = if s.fed { " Which ones is only known when the command runs." } else { "" };
            c(id(format!("delete-branch:{}", key_part(&at))), format!("{tool} wants to {} on {at}.{which} {CANNOT_UNDO_OUTSIDE}", s.what))
        }
        Kind::Public => c(id(format!("public:{}", key_part(&on(&s.dest)))), format!("{tool} wants to {}. Anyone can then see and copy it. {CANNOT_UNPUBLISH}", s.what)),
        Kind::Package if s.dest == Dest::Named("online".into()) => c(id(format!("online:{}", key_part(&s.what))), format!("{tool} wants to {}. {CANNOT_TAKE_OFFLINE}", s.what)),
        Kind::Package => c(id(format!("package:{}", key_part(&s.what))), format!("{tool} wants to {}. {CANNOT_UNPUBLISH}", s.what)),
        Kind::Copy => {
            // A gist says where it is itself, in brackets.
            let at = if s.what.ends_with(')') { String::new() } else { format!(" ({})", on(&s.dest)) };
            c(id(format!("copy:{}", key_part(&on(&s.dest)))), format!("{tool} wants to {}{at}. {CANNOT_UNSEND}", s.what))
        }
        Kind::RemoteDelete if s.dest == Dest::Named("database".into()) => c(id(format!("database:{}", key_part(&s.what))), format!("{tool} wants to {}. {CANNOT_UNDO_DATABASE}", s.what)),
        Kind::RemoteDelete => c(id(format!("remote-delete:{}", key_part(&s.what))), format!("{tool} wants to {}. {CANNOT_UNDO_OUTSIDE}", s.what)),
        Kind::Access => c(id(format!("access:{}", key_part(&s.what))), format!("{tool} wants to {}. {CANNOT_UNDO_OUTSIDE}", s.what)),
        Kind::Change => c(id(format!("change:{}", key_part(&s.what))), format!("{tool} wants to {}. {CANNOT_UNDO_OUTSIDE}", s.what)),
        Kind::Rules | Kind::Alias => None,
    }
}

/// A push to a remote whose settings make every push replace or delete what is there.
fn rules_concern(s: &Step, k: &Known, tool: &str) -> Option<Concern> {
    let c = k.changes;
    if s.kind != Kind::Push || s.inline_config || s.fed || s.other_repo.as_deref().is_some_and(|r| !(k.same_project)(r)) {
        return None;
    }
    let hit = match &s.dest {
        Dest::Remote(n) => k.rules.contains(n) || c.rules.contains(n),
        // A plain push goes to the branch's remote: any of them could be the one.
        Dest::Usual => !k.rules.is_empty() || !c.rules.is_empty(),
        _ => false,
    };
    if !hit {
        return None;
    }
    let at = dest_words(&s.dest);
    Some(Concern {
        kind: Kind::DeleteRemoteBranch,
        key: format!("rules:{}#{}", key_part(&at), s.id),
        reason: format!("{tool} wants to push to {at}. This project's git settings make a push there replace or delete branches (a mirror or push rule). {CANNOT_UNDO_OUTSIDE}"),
    })
}

/// Every concern of one command line, the most serious first and each key once, with the
/// session's changes applied as the line goes (`git remote add x url && git push x` is one
/// question about `url`). `changes` is updated for the session's next commands.
pub fn concerns(steps: &[Step], k: &Known, tool: &str, changes: &mut Changes) -> Vec<Concern> {
    let mut out: Vec<Concern> = vec![];
    let mut now = k.changes.clone();
    for s in steps {
        let here = Known { remotes: k.remotes, approved: k.approved, rules: k.rules, changes: &now, same_project: k.same_project };
        for c in judge(s, &here, tool).into_iter().chain(rules_concern(s, &here, tool)) {
            if !out.iter().any(|o| o.key == c.key) {
                out.push(c);
            }
        }
        if s.other_repo.as_deref().is_none_or(|r| (k.same_project)(r)) {
            let led = here.resolve(&s.dest).ok().filter(|v| s.kind == Kind::Retarget && !v.is_empty());
            now.learn(s, led);
        }
    }
    *changes = now;
    out.sort_by_key(|c| c.kind);
    out
}

/// The `dest:` addresses a yes to a question with this key covers (keys are joined with `+`).
pub fn approved_addresses(key: &str) -> Vec<String> {
    key.split('+').filter_map(|k| k.strip_prefix("dest:")).filter(|a| !a.is_empty() && a.len() <= MAX_KEY_PART && a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':' | '@'))).map(str::to_string).collect()
}

#[cfg(test)]
mod tests;
