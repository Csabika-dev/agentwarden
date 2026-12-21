//! The publish guard's rules: commands that send a project somewhere, make something
//! public, or do something outside this PC that cannot be taken back.
//!
//! [`steps`] reads a command line (Bash, PowerShell or cmd, with chains, quoting and
//! wrapped commands, through Guard mode's own reader) and lists what it would do: a push and
//! where to, a forced push, a deleted remote branch, a remote pointed somewhere new, a
//! repository or gist made public, a package, image or release published, files copied to
//! another machine or bucket, or something deleted outside this PC.
//!
//! [`judge`] compares each step with what the project's destinations were when the session
//! started (the remotes in `.git/config`, read by the daemon through `fsafe`), with what the
//! person said yes to for this project, and with what the session changed since. It answers
//! with fixed sentences that name the destination and say what cannot be undone.
//!
//! Pure: no files, no network, no git. The daemon reads `.git/config` itself and passes the
//! remotes in ([`remotes_from_git_config`]); git is never started, because a repository's
//! settings can make git run programs.
use serde::Serialize;

use crate::guard::{command_words, hide_secrets, Sh};

/// What a step does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Something deleted outside this PC: a repository, a bucket's files, infrastructure, a database.
    RemoteDelete,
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
    /// The command works on another repository (`git -C <folder>`, `--git-dir`): the folder as written.
    pub other_repo: Option<String>,
    /// What exactly, completing "wants to …" for the deletes and publishes ("publish this package to npm").
    pub what: String,
}

impl Step {
    fn new(kind: Kind, dest: Dest, what: impl Into<String>) -> Step {
        Step { kind, dest, remote: None, credential: false, inline_config: false, other_repo: None, what: what.into() }
    }
}

/// Steps one command line holds at most (the rest are not listed).
pub const MAX_STEPS: usize = 20;

/// The fixed sentences about what cannot be undone, one of which ends every reason.
pub const CANNOT_UNSEND: &str = "Once it is sent, AgentWarden cannot take it back.";
pub const CANNOT_UNPUBLISH: &str = "Once it is published, AgentWarden cannot take it back.";
pub const CANNOT_UNDO_OUTSIDE: &str = "This happens outside this PC, so AgentWarden cannot undo it.";
pub const CANNOT_UNDO_DATABASE: &str = "AgentWarden keeps no copy of a database, so it cannot undo this.";

/// Every step of a command line, in order. `tool` is the AI tool's name for its shell tool
/// ("Bash", "PowerShell"), which says how the line is read.
pub fn steps(command: &str, tool: &str) -> Vec<Step> {
    let sh = Sh::guess(tool, command);
    let mut out = vec![];
    for (_, w) in command_words(command, sh) {
        one(&w, &mut out);
        if out.len() >= MAX_STEPS {
            out.truncate(MAX_STEPS);
            break;
        }
    }
    out
}

/// `C:\Program Files\Git\bin\git.exe` is `git`.
fn prog(first: &str) -> String {
    let l = first.to_lowercase().replace('\\', "/");
    let name = l.rsplit('/').next().unwrap_or_default().trim_matches('"').to_string();
    [".exe", ".cmd", ".bat", ".com", ".ps1"].iter().find_map(|e| name.strip_suffix(e)).unwrap_or(&name).to_string()
}

/// A name from the command, safe to show and to keep in a record: no secrets, no control
/// or invisible characters, at most 100 characters.
pub fn shown(s: &str) -> String {
    let s = hide_secrets(s);
    let s: String = s.chars().map(|c| if c.is_control() || crate::inject::is_invisible(c) { ' ' } else { c }).collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= 100 { s } else { format!("{}…", s.chars().take(100).collect::<String>()) }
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

fn dry_run(args: &[String]) -> bool {
    args.iter().any(|a| {
        let l = a.to_ascii_lowercase();
        l == "--dry-run" || (l.starts_with("--dry-run=") && l != "--dry-run=none") || l == "--dryrun"
    })
}

/// One command (its words, the program first).
fn one(w: &[String], out: &mut Vec<Step>) {
    let Some(first) = w.first() else { return };
    let p = prog(first);
    let args = &w[1..];
    // Options of package tools that are followed by a value (`npm --registry x publish`).
    const TAKES: &[&str] = &["--registry", "--tag", "--access", "--otp", "-w", "--workspace", "--prefix", "-C", "--cwd", "--filter", "--index", "--token", "--manifest-path", "-p", "--package", "--userconfig", "--loglevel", "-n", "--namespace", "--context", "--kubeconfig", "-chdir", "--chdir", "-s", "--source", "-k", "--api-key"];
    let ops = plain(args, TAKES);
    let sub = ops.first().map(|a| a.to_ascii_lowercase()).unwrap_or_else(|| first_plain(args));
    let sub2 = ops.get(1).map(|a| a.to_ascii_lowercase()).unwrap_or_default();
    let package = |out: &mut Vec<Step>, what: String| out.push(Step::new(Kind::Package, Dest::Named(String::new()), what));
    let remote_delete = |out: &mut Vec<Step>, what: String| out.push(Step::new(Kind::RemoteDelete, Dest::Named(String::new()), what));
    match p.as_str() {
        "git" => git(args, out),
        "gh" => gh(args, out),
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
        "python" | "python3" | "py" if args.first().is_some_and(|a| a == "-m") && args.get(1).is_some_and(|m| m.eq_ignore_ascii_case("twine")) && args.get(2).is_some_and(|s| s.eq_ignore_ascii_case("upload")) => {
            package(out, "publish this package to PyPI".into())
        }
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
        "helm" if matches!(sub.as_str(), "uninstall" | "delete" | "del" | "un") && !dry_run(args) => remote_delete(out, format!("uninstall {} from a Kubernetes cluster (helm {sub})", shown(&sub2))),
        "docker" | "podman" => {
            let ops = plain(args, &["-H", "--host", "--context", "-c", "--config", "-f", "--file", "-t", "--tag", "-p", "--project-name", "--platform", "--log-level", "--connection", "--url"]);
            let image = |n: usize| ops.get(n).map(|s| shown(s)).unwrap_or_else(|| "an image".into());
            match (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or("")) {
                ("push", _) => package(out, format!("publish the image {} to {}", image(1), image_registry(ops.get(1).copied().unwrap_or("")))),
                ("image", "push") => package(out, format!("publish the image {} to {}", image(2), image_registry(ops.get(2).copied().unwrap_or("")))),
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
                "cp" | "mv" | "rsync" if ops.last().is_some_and(|d| d.starts_with("gs://")) && ops.len() >= 3 && ops[1..ops.len() - 1].iter().any(|s| !s.starts_with("gs://")) => {
                    out.push(Step::new(Kind::Copy, Dest::Named(bucket(ops.last().unwrap())), "copy files to a storage bucket"));
                    if ops[0] == "rsync" && args.iter().any(|a| a == "-d") {
                        remote_delete(out, format!("delete files in {} that are not on this PC (gsutil rsync -d)", bucket(ops.last().unwrap())));
                    }
                }
                "rm" | "rb" => remote_delete(out, format!("delete {} (gsutil {})", ops.get(1).map(|b| bucket(b)).unwrap_or_else(|| "files in a storage bucket".into()), ops[0])),
                _ => {}
            }
        }
        "gcloud" => {
            let ops = plain(args, &["--project", "--account", "--configuration", "--format", "--verbosity"]);
            match (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or("")) {
                ("storage", "cp" | "mv" | "rsync") if ops.last().is_some_and(|d| d.starts_with("gs://")) && ops.len() >= 4 && ops[2..ops.len() - 1].iter().any(|s| !s.starts_with("gs://")) => {
                    out.push(Step::new(Kind::Copy, Dest::Named(bucket(ops.last().unwrap())), "copy files to a storage bucket"));
                }
                ("storage", "rm") => remote_delete(out, format!("delete {} (gcloud storage rm)", ops.get(2).map(|b| bucket(b)).unwrap_or_else(|| "files in a storage bucket".into()))),
                (_, _) if ops.contains(&"delete") && !ops.contains(&"help") => remote_delete(out, format!("delete something in Google Cloud (gcloud {})", shown(&ops[..ops.len().min(4)].join(" ")))),
                _ => {}
            }
        }
        "az" => {
            let s = args.iter().map(|a| a.to_ascii_lowercase()).collect::<Vec<_>>().join(" ");
            if s.starts_with("storage blob upload") || s.starts_with("storage blob sync") || s.starts_with("storage file upload") {
                out.push(Step::new(Kind::Copy, Dest::Named(value(args, &["--container-name", "-c", "--destination", "-d"]).map(shown).unwrap_or_else(|| "an Azure storage account".into())), "copy files to Azure storage"));
            } else if (s.contains(" delete") || s.starts_with("delete")) && !s.contains("--help") {
                remote_delete(out, format!("delete something in Azure (az {})", shown(&plain(args, &[])[..plain(args, &[]).len().min(4)].join(" "))));
            }
        }
        "rclone" => {
            let ops = plain(args, &["--config", "--exclude", "--include", "--filter", "--log-file", "--transfers", "--checkers", "-c"]);
            let remote = |o: &str| o.split_once(':').is_some_and(|(h, _)| h.len() > 1 && !h.contains(['/', '\\']));
            match ops.first().copied().unwrap_or("") {
                c @ ("copy" | "sync" | "move" | "copyto" | "moveto") if ops.len() >= 3 && remote(ops[ops.len() - 1]) && !remote(ops[1]) => {
                    out.push(Step::new(Kind::Copy, Dest::Named(shown(ops[ops.len() - 1])), "copy files to another computer or storage"));
                    if c == "sync" {
                        remote_delete(out, format!("delete files in {} that are not on this PC (rclone sync)", shown(ops[ops.len() - 1])));
                    }
                }
                "delete" | "purge" | "deletefile" | "rmdir" | "rmdirs" | "cleanup" if ops.get(1).is_some_and(|o| remote(o)) => remote_delete(out, format!("delete files in {} (rclone {})", shown(ops[1]), ops[0])),
                _ => {}
            }
        }
        "terraform" | "tofu" | "terragrunt" if sub == "destroy" || (sub == "apply" && has(args, &["-destroy", "--destroy"])) => {
            if !has(args, &["-help", "--help"]) {
                remote_delete(out, format!("destroy the infrastructure this project manages ({p} {sub})"))
            }
        }
        "pulumi" if sub == "destroy" || sub == "down" => remote_delete(out, "destroy the infrastructure this project manages (pulumi destroy)".into()),
        "kubectl" | "oc" if sub == "delete" && !dry_run(args) => {
            let what = plain(args, &["-n", "--namespace", "-l", "--selector", "-f", "--filename", "--context", "--cluster", "-o", "--output", "--grace-period", "--timeout"]);
            let what = if has(args, &["-f", "--filename"]) { format!("delete what {} describes", value(args, &["-f", "--filename"]).map(shown).unwrap_or_default()) } else { format!("delete {}", shown(&what[1..].join(" "))) };
            remote_delete(out, format!("{} in a Kubernetes cluster ({p} delete)", what.trim_end()))
        }
        "dropdb" => remote_delete(out, format!("delete the database {}", plain(args, &["-h", "--host", "-p", "--port", "-U", "--username"]).last().map(|d| shown(d)).unwrap_or_default()).trim_end().to_string()),
        "psql" | "mysql" | "mariadb" | "sqlcmd" | "mongosh" | "mongo" | "redis-cli" | "sqlite3" | "cqlsh" | "clickhouse-client" | "cockroach" => {
            if let Some(what) = drops_data(&args.join(" ")) {
                out.push(Step::new(Kind::RemoteDelete, Dest::Named("database".into()), format!("{what} ({p})")));
            }
        }
        _ => {}
    }
}

/// SQL and the like that throws data away, said on the command line.
fn drops_data(text: &str) -> Option<&'static str> {
    let l = text.to_ascii_lowercase();
    let squeezed = l.split_whitespace().collect::<Vec<_>>().join(" ");
    if squeezed.contains("drop database") || squeezed.contains("drop schema") || squeezed.contains("dropdatabase(") {
        Some("delete a whole database")
    } else if squeezed.contains("drop table") || squeezed.contains("drop collection") || squeezed.contains(".drop(") {
        Some("delete tables of a database")
    } else if squeezed.contains("truncate ") {
        Some("empty tables of a database")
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
fn bucket(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    shown(&format!("{scheme}://{}", rest.split('/').next().unwrap_or("")))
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
    let (key, credential) = address_key(dest).unwrap_or_else(|| (shown(dest), false));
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
        ("s3", "cp" | "sync" | "mv") if ops.len() >= 4 && s3(&ops[ops.len() - 1]) && !s3(&ops[2]) && !dry_run(args) => {
            let b = bucket(ops[ops.len() - 1]);
            out.push(Step::new(Kind::Copy, Dest::Named(b.clone()), "copy files to a storage bucket"));
            if cmd == "sync" && has(args, &["--delete"]) {
                out.push(Step::new(Kind::RemoteDelete, Dest::Named(b.clone()), format!("delete files in {b} that are not on this PC (aws s3 sync --delete)")));
            }
        }
        ("s3", "rm" | "rb") if !dry_run(args) => {
            let target = ops.get(2).map(|b| shown(b)).unwrap_or_else(|| "files in a storage bucket".into());
            let all = has(args, &["--recursive", "--force"]);
            out.push(Step::new(Kind::RemoteDelete, Dest::Named(bucket(ops.get(2).copied().unwrap_or(""))), format!("delete {}{target} (aws s3 {cmd})", if all { "everything in " } else { "" })));
        }
        (svc, c) if c.starts_with("delete-") || c.starts_with("terminate-") || c == "rb" => {
            if !has(args, &["--dry-run", "help"]) {
                out.push(Step::new(Kind::RemoteDelete, Dest::Named(String::new()), format!("delete something in AWS (aws {svc} {c})")));
            }
        }
        _ => {}
    }
}

fn gh(args: &[String], out: &mut Vec<Step>) {
    let ops = plain(args, &["-R", "--repo", "-d", "--description", "-h", "--homepage", "-t", "--team", "-p", "--template", "-s", "--source", "-r", "--remote", "-n", "--notes", "-F", "--notes-file", "--title", "--target", "-X", "--method", "-f", "--field", "-F", "--raw-field", "-H", "--header", "--visibility", "--clone", "-c", "--license", "-g", "--gitignore", "--filename", "--desc", "--hostname"]);
    let (a, b) = (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or(""));
    let named = |n: usize, none: &str| ops.get(n).map(|r| shown(r)).unwrap_or_else(|| none.to_string());
    match (a, b) {
        ("repo", "create") => {
            let name = named(2, "for this project");
            if has(args, &["--public"]) {
                out.push(Step::new(Kind::Public, Dest::Named(format!("github.com/{name}")), format!("create a public GitHub repository {name}{}", if has(args, &["--push"]) { " with this project's code" } else { "" })));
            } else if has(args, &["--push"]) {
                let mut s = Step::new(Kind::Push, Dest::Named(format!("a new GitHub repository {name}")), "");
                s.what = format!("send this project's code to a new GitHub repository {name}");
                out.push(s);
            }
        }
        ("repo", "edit") if value(args, &["--visibility"]).is_some_and(|v| v.eq_ignore_ascii_case("public")) => {
            let name = named(2, "of this project");
            out.push(Step::new(Kind::Public, Dest::Named(name.clone()), format!("make the GitHub repository {name} public")));
        }
        ("repo", "delete") => {
            let name = named(2, "of this project");
            out.push(Step::new(Kind::RemoteDelete, Dest::Named(name.clone()), format!("delete the GitHub repository {name} with its issues and history")));
        }
        ("repo", "archive") => out.push(Step::new(Kind::Public, Dest::Named(named(2, "of this project")), format!("archive the GitHub repository {}", named(2, "of this project")))),
        ("gist", "create") | ("gist", "new") => {
            if has(args, &["--public", "-p"]) || args.iter().any(|x| x == "-p") {
                out.push(Step::new(Kind::Public, Dest::Named("a public gist".into()), "put these files on GitHub as a public gist that anyone can find"));
            } else {
                out.push(Step::new(Kind::Copy, Dest::Named("a GitHub gist".into()), "put these files on GitHub as a secret gist (anyone with its link can open it)"));
            }
        }
        ("release", "create") => {
            let tag = named(2, "");
            out.push(Step::new(Kind::Package, Dest::Named("GitHub".into()), format!("publish the release {} on GitHub for anyone to download", tag).replace("release  on", "release on")));
        }
        ("release", "upload") => out.push(Step::new(Kind::Package, Dest::Named("GitHub".into()), format!("add files to the release {} on GitHub for anyone to download", named(2, "")).replace("release  on", "release on"))),
        ("release", "delete") => out.push(Step::new(Kind::RemoteDelete, Dest::Named("GitHub".into()), format!("delete the release {} on GitHub", named(2, "")).replace("release  on", "release on"))),
        ("api", _) if value(args, &["-X", "--method"]).is_some_and(|m| m.eq_ignore_ascii_case("delete")) => {
            out.push(Step::new(Kind::RemoteDelete, Dest::Named("GitHub".into()), format!("delete something on GitHub (gh api {})", named(1, ""))));
        }
        _ => {}
    }
}

/// Settings that decide where git sends code.
fn redirects(key: &str) -> bool {
    let l = key.to_ascii_lowercase();
    let var = l.rsplit('.').next().unwrap_or("");
    (l.starts_with("remote.") && matches!(var, "url" | "pushurl" | "pushdefault" | "receivepack"))
        || (l.starts_with("url.") && matches!(var, "insteadof" | "pushinsteadof"))
        || (l.starts_with("branch.") && matches!(var, "remote" | "pushremote"))
        || l == "include.path"
        || (l.starts_with("includeif.") && var == "path")
}

/// Where an argument of `git push` or `git remote add` leads: an address or a remote's name.
fn dest_of(raw: &str) -> (Dest, bool) {
    let looks_like_address = raw.contains("://") || raw.contains(['/', '\\']) || raw.starts_with(['.', '~']) || raw.split_once(':').is_some_and(|(h, _)| h.len() > 1 && !h.contains(['/', '\\']));
    if looks_like_address {
        match address_key(raw) {
            Some((k, cred)) => (Dest::Address(k), cred),
            None => (Dest::Named(shown(raw)), false),
        }
    } else {
        (Dest::Remote(shown(raw)), false)
    }
}

fn git(args: &[String], out: &mut Vec<Step>) {
    let mut i = 0;
    let (mut inline, mut other) = (false, None);
    while i < args.len() {
        let a = &args[i];
        let l = a.to_ascii_lowercase();
        if a == "-c" {
            inline |= args.get(i + 1).is_some_and(|kv| redirects(kv.split('=').next().unwrap_or("")));
            i += 2;
        } else if a == "-C" || l == "--git-dir" || l == "--work-tree" {
            if a == "-C" || l == "--git-dir" {
                other = args.get(i + 1).cloned();
            }
            i += 2;
        } else if let Some(v) = l.strip_prefix("--git-dir=") {
            other = Some(a[a.len() - v.len()..].to_string());
            i += 1;
        } else if l == "--namespace" || l == "--exec-path" || l == "--super-prefix" {
            i += 2;
        } else if l.starts_with("--config-env") {
            inline |= redirects(l.trim_start_matches("--config-env").trim_start_matches('=').split('=').next().unwrap_or(""));
            i += if l.contains('=') { 1 } else { 2 };
        } else if l.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let Some(sub) = args.get(i).map(|s| s.to_ascii_lowercase()) else { return };
    let rest = &args[i + 1..];
    let before = out.len();
    match sub.as_str() {
        "push" => push(rest, out),
        "remote" => remote(rest, out),
        "config" => config(rest, out),
        _ => {}
    }
    for s in &mut out[before..] {
        s.inline_config = inline;
        s.other_repo = other.as_deref().map(shown);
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
            let (name, has_value) = match long.split_once('=') {
                Some((n, _)) => (n, true),
                None => (long, false),
            };
            match name {
                "force" | "force-with-lease" => force = true,
                "mirror" => mirror = true,
                "delete" => delete = true,
                "prune" => prune = true,
                "dry-run" => dry = true,
                "repo" if has_value => repo = Some(a[a.find('=').map_or(0, |k| k + 1)..].to_string()),
                "repo" => {
                    repo = args.get(i + 1).cloned();
                    i += 1;
                }
                "push-option" | "receive-pack" | "exec" if !has_value => i += 1,
                _ => {}
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            if a == "-o" {
                i += 2;
                continue;
            }
            let cs = &a[1..];
            force |= cs.contains('f');
            delete |= cs.contains('d');
            dry |= cs.contains('n');
            i += 1;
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
    let mut p = Step::new(Kind::Push, dest.clone(), "send this project's code");
    p.credential = credential;
    out.push(p);
    if force || mirror || refs.iter().any(|r| r.starts_with('+')) {
        out.push(Step::new(Kind::ForcePush, dest.clone(), "force a push"));
    }
    let deleted: Vec<&str> = refs.iter().filter(|r| delete || (r.starts_with(':') && r.len() > 1)).map(|r| r.trim_start_matches(':')).collect();
    if !deleted.is_empty() || mirror || prune {
        let what = if deleted.is_empty() { "delete branches or tags that are not on this PC".to_string() } else { format!("delete {}", shown(&deleted.join(", "))) };
        out.push(Step::new(Kind::DeleteRemoteBranch, dest, what));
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
        s.remote = Some(shown(name));
        s.credential = credential;
        out.push(s);
    };
    match sub.as_str() {
        "add" if ops.len() >= 2 => retarget(out, ops[0], ops[1]),
        "set-url" if !has(rest, &["--delete"]) && ops.len() >= 2 => retarget(out, ops[0], ops[1]),
        "rename" if ops.len() >= 2 => {
            let mut s = Step::new(Kind::Retarget, Dest::Remote(shown(ops[0])), "rename a remote");
            s.remote = Some(shown(ops[1]));
            out.push(s);
        }
        _ => {}
    }
}

fn config(args: &[String], out: &mut Vec<Step>) {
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
    if !redirects(key) {
        return;
    }
    let l = key.to_ascii_lowercase();
    let first = key.find('.').unwrap_or(0);
    let last = key.rfind('.').unwrap_or(key.len());
    let middle = if last > first { &key[first + 1..last] } else { "" };
    let var = l[last.min(l.len())..].trim_start_matches('.');
    let mut s = if l.starts_with("remote.") && matches!(var, "url" | "pushurl") {
        let (dest, credential) = match address_key(val) {
            Some((k, c)) => (Dest::Address(k), c),
            None => (Dest::Named(shown(val)), false),
        };
        let mut s = Step::new(Kind::Retarget, dest, "point a remote somewhere");
        s.remote = Some(shown(middle));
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
    } else if l.starts_with("remote.") && var == "receivepack" {
        let mut s = Step::new(Kind::Retarget, Dest::Remote(shown(middle)), "change the program git runs on a remote");
        s.remote = Some(shown(middle));
        s
    } else {
        // remote.pushDefault, branch.x.remote, branch.x.pushRemote: where a plain push goes.
        let mut s = Step::new(Kind::Retarget, Dest::Remote(shown(val)), "change where a plain push goes");
        s.remote = Some(String::new());
        s
    };
    s.what = shown(&s.what);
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
        let cred = user.is_some_and(token_like);
        (host.to_string(), path.trim_start_matches(':').to_string(), cred)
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
        Some(p) => format!("the folder {}", shown(p)),
        None => shown(key),
    }
}

/// A project's remotes as its `.git/config` names them: (name, the address keys of its `url`
/// and `pushurl` lines). The text is only read: includes are not followed and git is not run.
pub fn remotes_from_git_config(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = vec![];
    let mut section: Option<String> = None;
    for line in text.lines().take(5000) {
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
        match out.iter().position(|(n, _)| n == name) {
            Some(i) => {
                let urls = &mut out[i].1;
                if !urls.contains(&key) && urls.len() < 20 {
                    urls.push(key);
                }
            }
            None if out.len() < 100 => out.push((name.clone(), vec![key])),
            None => {}
        }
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
}

impl Unchecked {
    fn words(self) -> &'static str {
        match self {
            Unchecked::Pending => "AgentWarden had not finished reading this project's git settings yet",
            Unchecked::Unreadable => "AgentWarden could not read this project's git settings",
            Unchecked::Changed => "this project's git settings were changed after the session started",
            Unchecked::NoRepository => "AgentWarden found no git project here whose settings it could read",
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
}

/// What [`judge`] compares a step with.
pub struct Known<'a> {
    /// The remotes when the session started, from a settings file the session did not change.
    pub remotes: Result<&'a [(String, Vec<String>)], Unchecked>,
    /// Addresses the person said yes to for this project.
    pub approved: &'a [String],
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
            Dest::Address(a) if c.rewritten || self.remotes == Err(Unchecked::Changed) => Err(Why::Changed(address_shown(a))),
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

    /// Records what a step changes for the next commands of the session.
    pub fn apply(&self, s: &Step, changes: &mut Changes) {
        if s.kind != Kind::Retarget || s.other_repo.as_deref().is_some_and(|r| !(self.same_project)(r)) {
            return;
        }
        match s.remote.as_deref() {
            Some("*") => changes.rewritten = true,
            Some("") => changes.usual = true,
            Some(name) => {
                let to = match &s.dest {
                    // `git remote rename old new`: the new name leads where the old one did.
                    Dest::Remote(old) => {
                        let to = self.resolve(&s.dest).ok().filter(|v| !v.is_empty());
                        changes.remotes.push((old.clone(), None));
                        to
                    }
                    Dest::Address(a) => {
                        let before = changes.remotes.iter().rev().find(|(r, _)| r == name).and_then(|(_, t)| t.clone());
                        let mut v = before.unwrap_or_default();
                        v.push(a.clone());
                        Some(v)
                    }
                    _ => None,
                };
                if changes.remotes.len() < 100 {
                    changes.remotes.push((name.to_string(), to));
                }
            }
            None => {}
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
        Dest::Remote(n) => format!("the remote \"{n}\""),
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
    pub reason: String,
}

/// Text for a key: the characters of an address key, nothing else, at most 120.
fn key_part(s: &str) -> String {
    let k: String = s.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':' | '@') { c } else { '_' }).take(120).collect();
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
    match s.kind {
        Kind::Push => {
            if s.inline_config {
                return c("inline".into(), format!("{tool} wants to send code with git settings written into the command itself, so this project's usual destinations do not apply. {CANNOT_UNSEND}"));
            }
            if let Some(r) = elsewhere {
                return c(format!("other:{}", key_part(r)), format!("{tool} wants to send the code of another folder ({r}) to {}, and AgentWarden did not read that folder's destinations. {CANNOT_UNSEND}", on(&s.dest)));
            }
            let cred = if s.credential { " The address carries a password or key, so it would be sent with someone's sign-in." } else { "" };
            match k.resolve(&s.dest) {
                Ok(addrs) => match addrs.iter().find(|a| !k.known(a)) {
                    Some(a) => c(format!("dest:{}", key_part(a)), format!("{tool} wants to send this project's code to {}. That was not one of this project's destinations when the session started.{cred} {CANNOT_UNSEND}", address_shown(a))),
                    None if s.credential => c(format!("credential:{}", key_part(&addrs.join("+"))), format!("{tool} wants to send this project's code to {}.{cred} {CANNOT_UNSEND}", on(&s.dest))),
                    None => None,
                },
                Err(Why::New(n)) => c(format!("new:{}", key_part(&n)), format!("{tool} wants to {}. That is not one of this project's destinations. {CANNOT_UNSEND}", if s.what.is_empty() { format!("send this project's code to {n}") } else { s.what.clone() })),
                Err(Why::NewRemote(n)) => c(format!("remote:{}", key_part(&n)), format!("{tool} wants to send this project's code to the remote \"{n}\", which this project did not have when the session started.{cred} {CANNOT_UNSEND}")),
                Err(Why::Changed(d)) => c(format!("changed:{}", key_part(&d)), format!("{tool} wants to send this project's code to {d}, but this session changed where git sends code, so AgentWarden cannot tell where it goes.{cred} {CANNOT_UNSEND}")),
                Err(Why::Unchecked(u, d)) => c(format!("unchecked:{}", key_part(&d)), format!("{tool} wants to send this project's code to {d}, and {}, so AgentWarden cannot tell whether it went there before.{cred} {CANNOT_UNSEND}", u.words())),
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
                    _ => c(format!("usual:{}", key_part(&on(d))), format!("{tool} wants to change where a plain push of this project goes, to {}. That was not one of this project's destinations when the session started.", on(d))),
                },
                (Some(name), Dest::Address(a)) if !k.known(a) => {
                    let cred = if s.credential { " The address carries a password or key." } else { "" };
                    c(format!("dest:{}", key_part(a)), format!("{tool} wants to make this project's remote \"{name}\" lead to {}. That was not one of this project's destinations when the session started, and every later push to it, yours too, would send the code there.{cred}", address_shown(a)))
                }
                (Some(name), Dest::Named(n)) => c(format!("remote:{}", key_part(name)), format!("{tool} wants to make this project's remote \"{name}\" lead to {n}, which AgentWarden cannot read as an address.")),
                _ => None,
            }
        }
        Kind::ForcePush => {
            let at = k.place(&s.dest);
            c(format!("force:{}", key_part(&at)), format!("{tool} wants to force a push to {at}: what is there now is replaced, and work that exists only there is lost. {CANNOT_UNDO_OUTSIDE}"))
        }
        Kind::DeleteRemoteBranch => {
            let at = k.place(&s.dest);
            c(format!("delete-branch:{}", key_part(&at)), format!("{tool} wants to {} on {at}. {CANNOT_UNDO_OUTSIDE}", s.what))
        }
        Kind::Public => c(format!("public:{}", key_part(&on(&s.dest))), format!("{tool} wants to {}. Anyone can then see and copy it. {CANNOT_UNPUBLISH}", s.what)),
        Kind::Package => c(format!("package:{}", key_part(&s.what)), format!("{tool} wants to {}. {CANNOT_UNPUBLISH}", s.what)),
        Kind::Copy => c(format!("copy:{}", key_part(&on(&s.dest))), format!("{tool} wants to {} ({}). {CANNOT_UNSEND}", s.what, on(&s.dest))),
        Kind::RemoteDelete if s.dest == Dest::Named("database".into()) => c(format!("database:{}", key_part(&s.what)), format!("{tool} wants to {}. {CANNOT_UNDO_DATABASE}", s.what)),
        Kind::RemoteDelete => c(format!("remote-delete:{}", key_part(&s.what)), format!("{tool} wants to {}. {CANNOT_UNDO_OUTSIDE}", s.what)),
    }
}

/// Every concern of one command line, the most serious first and each key once, with the
/// session's changes applied as the line goes (`git remote add x url && git push x` is one
/// question about `url`). `changes` is updated for the session's next commands.
pub fn concerns(steps: &[Step], k: &Known, tool: &str, changes: &mut Changes) -> Vec<Concern> {
    let mut out: Vec<Concern> = vec![];
    let mut now = k.changes.clone();
    for s in steps {
        let here = Known { remotes: k.remotes, approved: k.approved, changes: &now, same_project: k.same_project };
        if let Some(c) = judge(s, &here, tool) {
            if !out.iter().any(|o| o.key == c.key) {
                out.push(c);
            }
        }
        let mut next = now.clone();
        here.apply(s, &mut next);
        now = next;
    }
    *changes = now;
    out.sort_by_key(|c| c.kind);
    out
}

/// The `dest:` addresses a yes to a question with this key covers (keys are joined with `+`).
pub fn approved_addresses(key: &str) -> Vec<String> {
    key.split('+').filter_map(|k| k.strip_prefix("dest:")).filter(|a| !a.is_empty() && a.len() <= 120 && a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':' | '@'))).map(str::to_string).collect()
}

#[cfg(test)]
mod tests;
