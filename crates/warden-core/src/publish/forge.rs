//! What GitHub's and GitLab's own programs, and calls to their APIs, change there.
//!
//! What people and AI tools do there all day is no question, whichever way it is done: a
//! comment, a review, an issue, a pull request, a label, a failed job run again. Who gets in,
//! keys, secrets, protections, what becomes public and what is deleted is one, and so is every
//! other change an API call makes, said as far as its path tells it. Reading never is.

use super::{address_key, has, listed, opt, plain, shown, value, Dest, Kind, Step};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Site {
    GitHub,
    GitLab,
}

impl Site {
    fn name(self) -> &'static str {
        match self {
            Site::GitHub => "GitHub",
            Site::GitLab => "GitLab",
        }
    }

    fn host(self) -> &'static str {
        match self {
            Site::GitHub => "github.com",
            Site::GitLab => "gitlab.com",
        }
    }
}

/// A repository as a command names it.
struct Repo {
    /// "the GitHub repository acme/shop".
    words: String,
    /// Where it lies, when the name says so.
    at: Option<Dest>,
}

impl Repo {
    fn new(site: Site, host: &str, name: &str) -> Repo {
        let name = name.trim_matches('/');
        // `{owner}/{repo}` and `:fullpath`: the one of the folder the program runs in.
        let here = name.is_empty() || matches!(name.to_ascii_lowercase().as_str(), "{owner}/{repo}" | ":owner/:repo" | ":id" | ":fullpath" | ":repo" | ":namespace/:repo");
        let words = match (site, here) {
            (Site::GitHub, true) => "the GitHub repository of this project".to_string(),
            (Site::GitHub, false) => format!("the GitHub repository {}", shown(name)),
            (Site::GitLab, true) => "this project on GitLab".to_string(),
            (Site::GitLab, false) => format!("the GitLab project {}", shown(name)),
        };
        let known = name.contains('/') && !name.contains(['$', '{', '`', ':', '*']);
        let at = if here { Some(Dest::Usual) } else { known.then(|| address_key(&format!("https://{host}/{name}"))).flatten().map(|(a, _)| Dest::Address(a)) };
        Repo { words, at }
    }

    /// The step of a push or a deleted branch there.
    fn branch(&self, kind: Kind, what: String) -> Option<Step> {
        Some(Step::new(kind, self.at.clone().unwrap_or_else(|| Dest::Named(self.words.clone())), what))
    }

    /// Commits or files that arrive there without a `git push`: the same question as for one.
    fn push(&self) -> Option<Step> {
        match &self.at {
            Some(at) => Some(Step::new(Kind::Push, at.clone(), "")),
            None => step(Kind::Change, format!("put files into {}", self.words)),
        }
    }
}

fn step(kind: Kind, what: impl Into<String>) -> Option<Step> {
    Some(Step::new(kind, Dest::Named(String::new()), what))
}

/// "admin access", "write access": GitHub's names for what somebody may do, in plain words.
fn access(role: Option<&str>) -> &'static str {
    match role.unwrap_or_default().to_ascii_lowercase().as_str() {
        "admin" | "owner" | "50" => "admin access",
        "maintain" | "maintainer" | "40" => "maintainer access",
        "push" | "write" | "developer" | "30" => "write access",
        "pull" | "read" | "triage" | "reporter" | "guest" | "20" | "15" | "10" => "read access",
        _ => "access",
    }
}

fn an_ssh_key(site: Site) -> String {
    format!("add an SSH key to your {} account (whoever holds it can then push as you)", site.name())
}

fn a_deploy_key(words: &str, writes: bool) -> String {
    format!("add a deploy key to {words} (whoever holds it can then {} its code)", if writes { "read and change" } else { "read" })
}

fn protection(words: &str, delete: bool, branch: Option<String>) -> Option<Step> {
    let of = branch.map(|b| format!(" the branch {b} of")).unwrap_or_else(|| " the branches of".into());
    step(Kind::Change, if delete { format!("take away what protects{of} {words}") } else { format!("change what protects{of} {words}") })
}

/// One call to an API.
struct Call<'a> {
    site: Site,
    host: String,
    /// Upper case.
    method: String,
    /// The address after the site, part by part.
    parts: Vec<String>,
    /// What it sends: fields (`name=value`) and whole bodies.
    sends: Vec<&'a str>,
    /// Something it sends is not on the line (a file, another command's output).
    unread: bool,
    /// How the question names it when the address says nothing more ("gh api repos/acme/shop/topics").
    shown: String,
}

impl Call<'_> {
    fn step(&self) -> Option<Step> {
        if matches!(self.method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            return None;
        }
        let low: Vec<String> = self.parts.iter().map(|p| p.to_ascii_lowercase()).collect();
        let l: Vec<&str> = low.iter().map(String::as_str).collect();
        match (self.site, l.as_slice()) {
            (_, ["graphql"]) => self.graphql(),
            // They only answer: text made into a page, a search, a check of a CI file.
            (_, ["markdown" | "search" | "rate_limit", ..]) => None,
            (Site::GitHub, l) => self.github(l),
            (Site::GitLab, l) => self.gitlab(l),
        }
    }

    fn part(&self, i: usize) -> String {
        self.parts.get(i).map(|p| shown(&unescaped(p))).unwrap_or_default()
    }

    fn deletes(&self) -> bool {
        self.method == "DELETE"
    }

    /// A change the address says nothing more about.
    fn other(&self) -> Option<Step> {
        let (site, call) = (self.site.name(), &self.shown);
        if self.deletes() { step(Kind::RemoteDelete, format!("delete something on {site} ({call})")) } else { step(Kind::Change, format!("change something on {site} ({call})")) }
    }

    /// The value sent under a name: `-f name=value`, `{"name": "value"}`, `@{name="value"}`.
    fn said(&self, name: &str) -> Option<&str> {
        let field = self.sends.iter().find_map(|s| s.strip_prefix(name).and_then(|r| r.strip_prefix(":=").or_else(|| r.strip_prefix('='))));
        field.map(|v| v.trim().trim_matches(['"', '\''])).or_else(|| self.sends.iter().filter(|s| s.trim_start().starts_with(['{', '[', '@'])).find_map(|s| in_body(s, name)))
    }

    /// The names of all it sends; None when they are not all on the line.
    fn names(&self) -> Option<Vec<String>> {
        if self.unread {
            return None;
        }
        let mut out = vec![];
        for s in &self.sends {
            match serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(s) {
                Ok(m) => out.extend(m.keys().cloned()),
                Err(_) => out.push(s.split_once('=').filter(|(n, _)| !n.contains(['{', '"', ' ']))?.0.to_string()),
            }
        }
        Some(out)
    }

    fn github(&self, l: &[&str]) -> Option<Step> {
        let delete = self.deletes();
        let org = |i: usize| format!("the GitHub organization {}", self.part(i));
        match l {
            ["repos", _, _, rest @ ..] => {
                let name = [self.parts[1].as_str(), self.parts[2].as_str()].join("/");
                self.in_github_repository(&Repo::new(self.site, &self.host, &name), rest)
            }
            ["user", "keys"] if !delete => step(Kind::Access, an_ssh_key(self.site)),
            ["user", "ssh_signing_keys" | "gpg_keys"] if !delete => step(Kind::Access, "add a key to your GitHub account (what is signed with it then counts as yours)"),
            ["user", "emails"] if !delete => step(Kind::Access, "add an e-mail address to your GitHub account"),
            ["user", "repos"] | ["orgs", _, "repos"] if !delete => self.new_repository(),
            ["orgs", _, "memberships" | "members", who] if !delete && !who.is_empty() => {
                step(Kind::Access, format!("make {} {} of {}", self.part(3), if self.said("role") == Some("admin") { "an owner" } else { "a member" }, org(1)))
            }
            ["orgs", _, "invitations"] if !delete => step(Kind::Access, format!("invite {} to {}", self.said("email").map_or("somebody".into(), shown), org(1))),
            ["orgs", _, "teams", _, "memberships" | "members", _] if !delete => step(Kind::Access, format!("add {} to the team {} of {}", self.part(5), self.part(3), org(1))),
            ["teams", _, "memberships" | "members", _] if !delete => step(Kind::Access, format!("add {} to a team on GitHub", self.part(3))),
            ["orgs", _, "teams", _, "repos", _, _] if !delete => {
                step(Kind::Access, format!("give the team {} {} to the GitHub repository {}/{}", self.part(3), access(self.said("permission")), self.part(5), self.part(6)))
            }
            ["teams", _, "repos", _, _] if !delete => step(Kind::Access, format!("give a team {} to the GitHub repository {}/{}", access(self.said("permission")), self.part(3), self.part(4))),
            ["orgs", _, "hooks", ..] if !delete => self.webhook(&org(1)),
            ["orgs", _, "actions", "runners", "registration-token" | "generate-jitconfig"] => step(Kind::Access, format!("get a token that lets a computer run the jobs of {}", org(1))),
            ["orgs", _, _, "secrets", _] if !delete => step(Kind::Change, format!("set the secret {} of {}", self.part(4), org(1))),
            ["orgs", _, "rulesets", ..] => protection(&org(1), delete, None),
            ["app", "installations", _, "access_tokens"] | ["applications", _, "token", ..] if !delete => step(Kind::Access, "make a new access token on GitHub"),
            ["gists"] if !delete => {
                if self.said("public") == Some("true") {
                    step(Kind::Public, "put these files on GitHub as a public gist that anyone can find")
                } else {
                    step(Kind::Copy, "put these files on GitHub as a secret gist (anyone with its link can open it)")
                }
            }
            // Marked as read.
            ["notifications", ..] if !delete => None,
            ["gists", _, "comments", ..] if !delete => None,
            _ => self.other(),
        }
    }

    fn in_github_repository(&self, repo: &Repo, rest: &[&str]) -> Option<Step> {
        let words = &repo.words;
        let delete = self.deletes();
        // What follows the first `n` parts of `rest`, as written: a branch may hold slashes.
        let after = |n: usize| shown(&unescaped(&self.parts.get(3 + n..).unwrap_or_default().join("/")));
        match rest {
            [] if delete => step(Kind::RemoteDelete, format!("delete {words} with its issues and history")),
            [] => self.settings(words),
            ["collaborators", _] if delete => step(Kind::RemoteDelete, format!("take away the access of {} to {words}", after(1))),
            ["collaborators", _] => step(Kind::Access, format!("give {} {} to {words}", after(1), access(self.said("permission")))),
            ["invitations", _] if !delete => step(Kind::Access, format!("change what an invited person may do in {words}")),
            // (GitHub lets a new key write unless it is told not to.)
            ["keys"] if !delete => step(Kind::Access, a_deploy_key(words, self.said("read_only") != Some("true"))),
            ["transfer"] => step(Kind::Access, format!("hand {words} over to {}", self.said("new_owner").map_or("somebody else".into(), shown))),
            ["hooks", ..] if !delete => self.webhook(words),
            ["actions", "runners", "registration-token" | "generate-jitconfig"] => step(Kind::Access, format!("get a token that lets a computer run the jobs of {words}")),
            [_, "secrets", _] | ["environments", _, "secrets", _] if !delete => step(Kind::Change, format!("set the secret {} of {words}", after(rest.len() - 1))),
            ["branches", _, "protection", ..] => protection(words, delete, Some(self.part(4))),
            ["rulesets", ..] => protection(words, delete, None),
            ["vulnerability-alerts" | "automated-security-fixes" | "private-vulnerability-reporting"] => delete.then(|| step(Kind::Change, format!("turn off GitHub's security warnings for {words}"))).flatten(),
            ["git", "refs", kind @ ("heads" | "tags"), _, ..] if delete => repo.branch(Kind::DeleteRemoteBranch, format!("delete the {} {}", if *kind == "tags" { "tag" } else { "branch" }, after(3))),
            ["git", "refs", _, _, ..] if self.said("force") == Some("true") => repo.branch(Kind::ForcePush, format!(" of {}", after(3))),
            ["git", "refs", _, _, ..] if self.unread => step(Kind::Change, format!("move {} in {words} to another commit", after(3))),
            ["contents", ..] if delete => step(Kind::RemoteDelete, format!("delete the file {} in {words}", after(1))),
            ["contents", ..] if self.method == "PUT" => repo.push(),
            ["git", ..] | ["merges"] if !delete => repo.push(),
            ["releases"] => step(Kind::Package, format!("publish the release{} on GitHub for anyone to download", self.said("tag_name").map(|t| format!(" {}", shown(t))).unwrap_or_default())),
            ["releases", _, "assets"] if !delete => step(Kind::Package, "add files to a release on GitHub for anyone to download"),
            ["releases", _] if delete => step(Kind::RemoteDelete, format!("delete a release of {words}")),
            ["dispatches"] => step(Kind::Change, format!("start a workflow of {words}")),
            ["actions", "workflows", _, "dispatches"] => step(Kind::Change, format!("start the workflow {} of {words}", self.part(5))),
            ["pages"] if !delete => step(Kind::Public, format!("put a website from {words} online")),
            ["generate"] => self.new_repository(),
            _ if delete => self.other(),
            // What `gh` does without a question, and what there is nothing to write to (a
            // search or a list somebody forgot `-X GET` for).
            ["issues" | "pulls" | "labels" | "milestones" | "comments" | "forks" | "merge-upstream" | "compare" | "events" | "contents" | "tags" | "contributors" | "collaborators", ..]
            | ["commits"] | ["commits", _] | ["commits", _, "comments" | "pulls", ..]
            | ["branches"] | ["branches", _]
            | ["releases", "generate-notes"]
            | ["actions", "runs"] | ["actions", "workflows", _, "runs"]
            | ["actions", "runs" | "jobs", _, "rerun" | "rerun-failed-jobs" | "cancel" | "jobs" | "artifacts"] => None,
            _ => self.other(),
        }
    }

    fn gitlab(&self, l: &[&str]) -> Option<Step> {
        let delete = self.deletes();
        match l {
            ["projects", _, rest @ ..] => {
                let repo = Repo::new(self.site, &self.host, &unescaped(&self.parts[1]));
                self.in_gitlab_project(&repo, rest)
            }
            ["projects"] if self.said("visibility") == Some("public") => step(Kind::Public, "create a public project on GitLab"),
            // Private, unless it is told otherwise.
            ["projects"] if !delete && !self.unread => None,
            ["groups", _, rest @ ..] if !rest.is_empty() => self.in_gitlab_group_or_project(&format!("the GitLab group {}", self.part(1)), rest),
            ["user" | "users", .., "keys"] if !delete => step(Kind::Access, an_ssh_key(self.site)),
            ["user" | "users", .., "gpg_keys"] if !delete => step(Kind::Access, "add a key to your GitLab account (what is signed with it then counts as yours)"),
            ["user" | "users", .., "personal_access_tokens" | "impersonation_tokens"] | ["personal_access_tokens", ..] if !delete => step(Kind::Access, "make a new access token on GitLab"),
            ["ci", "lint"] => None,
            _ => self.other(),
        }
    }

    fn in_gitlab_project(&self, repo: &Repo, rest: &[&str]) -> Option<Step> {
        let words = &repo.words;
        let delete = self.deletes();
        let after = |n: usize| shown(&unescaped(&self.parts.get(2 + n..).unwrap_or_default().join("/")));
        match rest {
            [] if delete => step(Kind::RemoteDelete, format!("delete {words} with its issues and history")),
            [] => self.settings(words),
            ["repository", kind @ ("branches" | "tags"), _, ..] if delete => repo.branch(Kind::DeleteRemoteBranch, format!("delete the {} {}", if *kind == "tags" { "tag" } else { "branch" }, after(2))),
            ["repository", "commits", _, "comments", ..] if !delete => None,
            ["repository", "files" | "commits" | "branches" | "tags", ..] if !delete => repo.push(),
            ["releases", ..] if !delete => step(Kind::Package, "publish a release on GitLab for anyone to download"),
            ["transfer"] => step(Kind::Access, format!("hand {words} over to {}", self.said("namespace").map_or("somebody else".into(), shown))),
            ["protected_branches" | "protected_tags" | "approval_rules" | "approvals" | "push_rule", ..] => protection(words, delete, None),
            ["pipeline"] | ["trigger", "pipeline"] | ["jobs", _, "play"] if !delete => step(Kind::Change, format!("start a CI job of {words}")),
            // What `glab` does without a question.
            ["issues" | "merge_requests" | "labels" | "milestones" | "notes" | "fork", ..] | ["ci", "lint"] | ["pipelines" | "jobs", _, "retry" | "cancel"] if !delete => None,
            _ => self.in_gitlab_group_or_project(words, rest),
        }
    }

    fn in_gitlab_group_or_project(&self, words: &str, rest: &[&str]) -> Option<Step> {
        if self.deletes() {
            return self.other();
        }
        match rest {
            ["members", ..] => {
                let who = self.said("username").map(shown).or_else(|| self.said("user_id").map(|n| format!("the user {}", shown(n)))).unwrap_or_else(|| "somebody".into());
                step(Kind::Access, format!("give {who} {} to {words}", access(self.said("access_level"))))
            }
            ["invitations", ..] => step(Kind::Access, format!("invite {} to {words}", self.said("email").map_or("somebody".into(), shown))),
            ["share"] => step(Kind::Access, format!("give another group {} to {words}", access(self.said("group_access")))),
            ["deploy_keys", ..] => step(Kind::Access, a_deploy_key(words, self.said("can_push") == Some("true"))),
            ["access_tokens" | "deploy_tokens" | "triggers", ..] => step(Kind::Access, format!("make a new access token for {words}")),
            ["hooks", ..] => self.webhook(words),
            ["variables", ..] => step(Kind::Change, format!("set a secret or variable of {words}")),
            _ => self.other(),
        }
    }

    fn webhook(&self, words: &str) -> Option<Step> {
        let to = self.said("config[url]").or_else(|| self.said("url")).map_or("another address".into(), shown);
        step(Kind::Access, format!("send what happens in {words} to {to} from now on (a webhook)"))
    }

    fn new_repository(&self) -> Option<Step> {
        let site = self.site.name();
        let name = self.said("name").map(|n| format!(" {}", shown(n))).unwrap_or_default();
        if self.said("private") == Some("true") || matches!(self.said("visibility"), Some("private" | "internal")) {
            return None;
        }
        if self.unread { self.other() } else { step(Kind::Public, format!("create a public {site} repository{name}")) }
    }

    fn settings(&self, words: &str) -> Option<Step> {
        if self.said("visibility") == Some("public") || self.said("private") == Some("false") {
            return step(Kind::Public, format!("make {words} public"));
        }
        if self.said("archived") == Some("true") {
            return step(Kind::Change, format!("archive {words}"));
        }
        if self.sends.iter().any(|s| s.contains("secret_scanning") && s.contains("disabled")) {
            return step(Kind::Change, format!("turn off the check for leaked secrets in {words}"));
        }
        // What it says about itself, as `gh repo edit --description` does.
        const TEXTS: &[&str] = &["description", "homepage", "topics", "has_issues", "has_projects", "has_wiki", "has_discussions", "avatar"];
        if self.names().is_some_and(|n| !n.is_empty() && n.iter().all(|n| TEXTS.contains(&n.as_str()))) {
            return None;
        }
        step(Kind::Change, format!("change the settings of {words}"))
    }

    /// GraphQL sends everything the same way: whether it changes something is in the text.
    fn graphql(&self) -> Option<Step> {
        let site = self.site.name();
        let text = self.sends.iter().find_map(|s| s.strip_prefix("query=")).filter(|q| q.contains('{')).map(str::to_string).or_else(|| {
            let mut bodies = self.sends.iter().filter_map(|s| serde_json::from_str::<serde_json::Value>(s).ok());
            bodies.find_map(|b| b.get("query").and_then(|q| q.as_str()).map(str::to_string))
        });
        // The whole request is in a file or a variable: it may read, and it may change anything.
        let Some(text) = text else { return step(Kind::Change, format!("send {site} a request that can change something there ({})", self.shown)) };
        if !mutates(&text) {
            return None;
        }
        static CALLS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let calls = CALLS.get_or_init(|| regex::Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*input\s*:").expect("a fixed pattern"));
        let names: Vec<&str> = calls.captures_iter(&text).filter_map(|c| c.get(1)).map(|m| m.as_str()).collect();
        let more: Vec<&str> = names.iter().filter(|n| !everyday(n)).copied().collect();
        if more.is_empty() && !names.is_empty() {
            return None;
        }
        let which = if more.is_empty() { self.shown.clone() } else { listed(&more) };
        let deletes = more.iter().any(|n| n.to_ascii_lowercase().starts_with("delete"));
        if deletes { step(Kind::RemoteDelete, format!("delete something on {site} ({which})")) } else { step(Kind::Change, format!("change something on {site} ({which})")) }
    }
}

/// GraphQL's names for what is done all day in issues and pull requests.
fn everyday(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const TALK: &[&str] = &["issue", "pullrequest", "mergerequest", "review", "comment", "note", "reaction", "label", "assign", "discussion", "projectv2item", "workitem", "todo"];
    TALK.iter().any(|w| n.contains(w)) && !["delete", "destroy", "transfer"].iter().any(|w| n.contains(w)) && !["setting", "enterprise", "organization", "team"].iter().any(|w| n.contains(w))
}

/// The text has an operation that changes something: `mutation` outside its brackets and
/// texts, so not a search for the word.
fn mutates(text: &str) -> bool {
    let (mut depth, mut quoted, mut comment, mut word) = (0usize, false, false, String::new());
    let mut chars = text.chars().chain([' ']);
    while let Some(c) = chars.next() {
        if comment {
            comment = c != '\n';
            continue;
        }
        if quoted && c == '\\' {
            chars.next();
            continue;
        }
        if c.is_ascii_alphanumeric() || c == '_' {
            if depth == 0 && !quoted && word.len() < 20 {
                word.push(c);
            }
            continue;
        }
        if std::mem::take(&mut word) == "mutation" {
            return true;
        }
        match c {
            '"' => quoted = !quoted,
            _ if quoted => {}
            '#' => comment = true,
            '{' | '(' => depth += 1,
            '}' | ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// The value after `name` in a body written as JSON or as a PowerShell table.
fn in_body<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(at) = body[from..].find(name) {
        let (start, end) = (from + at, from + at + name.len());
        from = end;
        if body[..start].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let Some(v) = body[end..].trim_start_matches(['"', '\'']).trim_start().strip_prefix([':', '=']) else { continue };
        let v = v.trim_start().trim_start_matches(['"', '\'']);
        return Some(v[..v.find(['"', '\'', ',', ';', '}', '\n']).unwrap_or(v.len())].trim());
    }
    None
}

/// `acme%2Fshop` is `acme/shop`.
fn unescaped(s: &str) -> String {
    s.replace("%2F", "/").replace("%2f", "/")
}

/// The parts of an address after the site. `$(...)` is one of them, and `repos/$REPO/issues`
/// names owner and repository with one variable.
fn parts(address: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let (mut depth, mut before) = (0usize, ' ');
    for c in address.chars() {
        match c {
            '(' if depth > 0 || before == '$' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            '/' if depth == 0 => out.push(String::new()),
            '?' | '#' if depth == 0 => break,
            _ => {}
        }
        if c != '/' || depth > 0 {
            if let Some(last) = out.last_mut() {
                last.push(c);
            }
        }
        before = c;
    }
    out.retain(|p| !p.is_empty());
    const IN_A_REPOSITORY: &[&str] = &["issues", "pulls", "comments", "commits", "contents", "collaborators", "keys", "hooks", "git", "releases", "actions", "branches", "rulesets", "labels", "milestones", "transfer", "dispatches", "pages", "invitations", "merges", "environments"];
    if out.first().is_some_and(|p| p.eq_ignore_ascii_case("repos")) && out.get(1).is_some_and(|p| p.contains('$')) && out.get(2).is_none_or(|p| IN_A_REPOSITORY.contains(&p.as_str())) {
        out.insert(2, String::new());
    }
    out
}

/// The options of a command, each with its value (`-X PUT`, `-XPUT`, `-iX PUT`, `--method=PUT`),
/// and the words that belong to none. `short`: the letters a value follows, `long`: the words.
pub(super) fn read<'a>(args: &'a [String], short: &str, long: &[&str]) -> (Vec<(&'a str, &'a str)>, Vec<&'a str>) {
    let (mut options, mut words) = (vec![], vec![]);
    let mut i = 0;
    let next = |i: usize| args.get(i).map_or("", String::as_str);
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if let Some(o) = a.strip_prefix("--") {
            match o.split_once('=') {
                Some(named) => options.push(named),
                None if long.contains(&o) => {
                    options.push((o, next(i)));
                    i += 1;
                }
                None => options.push((o, "")),
            }
        } else if a.len() > 1 && a.starts_with('-') {
            for (at, c) in a.char_indices().skip(1) {
                let end = at + c.len_utf8();
                if !short.contains(c) {
                    options.push((&a[at..end], ""));
                    continue;
                }
                let rest = &a[end..];
                if rest.is_empty() {
                    options.push((&a[at..end], next(i)));
                    i += 1;
                } else {
                    options.push((&a[at..end], rest.strip_prefix('=').unwrap_or(rest)));
                }
                break;
            }
        } else {
            words.push(a);
        }
    }
    (options, words)
}

/// `gh api <address>` and `glab api <address>`. `fed`: what the line hands to the command.
fn api(site: Site, prog: &str, args: &[String], fed: &[String]) -> Option<Step> {
    let (options, words) = read(args, "XfFHqpt", &["method", "raw-field", "field", "form", "header", "input", "hostname", "jq", "preview", "template", "cache", "output"]);
    let (mut method, mut host, mut sends, mut unread) = (None, None, vec![], false);
    for (name, v) in options {
        match name {
            "X" | "method" => method = Some(v.to_ascii_uppercase()),
            "hostname" => host = Some(v.to_string()),
            "f" | "raw-field" | "F" | "field" | "form" => sends.push(v),
            "input" if v == "-" && !fed.is_empty() => sends.extend(fed.iter().map(String::as_str)),
            "input" => unread = true,
            _ => {}
        }
    }
    let address = words.get(1).copied().unwrap_or_default();
    let method = method.unwrap_or_else(|| if sends.is_empty() && !unread { "GET" } else { "POST" }.to_string());
    let path = after_site(address).map_or(address, |(_, _, path)| path);
    Call { site, host: host.unwrap_or_else(|| site.host().into()), method, parts: parts(path), sends, unread, shown: format!("{prog} api {}", shown(address)) }.step()
}

/// The API an address belongs to: the site, its host and what follows (`repos/acme/shop`).
fn after_site(address: &str) -> Option<(Site, String, &str)> {
    let rest = match address.split_once("://") {
        Some((scheme, rest)) => Some(rest).filter(|_| scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))?,
        None => address,
    };
    let (host, path) = rest.split_once('/')?;
    let host = host.rsplit('@').next().unwrap_or(host).to_ascii_lowercase();
    if matches!(host.as_str(), "api.github.com" | "uploads.github.com") {
        return Some((Site::GitHub, "github.com".into(), path));
    }
    // An own server of a company.
    if !host.contains("git") {
        return None;
    }
    if path == "api/graphql" {
        return Some((if host.contains("gitlab") { Site::GitLab } else { Site::GitHub }, host, "graphql"));
    }
    path.strip_prefix("api/v4/").map(|p| (Site::GitLab, p)).or_else(|| path.strip_prefix("api/v3/").map(|p| (Site::GitHub, p))).map(|(site, p)| (site, host, p))
}

/// `curl`, `Invoke-RestMethod` and the like: the same calls without the site's own program.
pub(super) fn web(p: &str, args: &[String], fed: &[String]) -> Option<Step> {
    let (address, (site, host, path)) = args.iter().find_map(|a| {
        let a = a.strip_prefix("--url=").unwrap_or(a);
        after_site(a).map(|s| (a, s))
    })?;
    let (mut method, mut sends, mut unread, mut reads) = (None, vec![], false, false);
    let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let power = p.starts_with("i") || lower.iter().any(|a| a.len() > 4 && "-method".starts_with(a.as_str()));
    let mut body = |v: &str, sends: &mut Vec<String>| {
        match v.strip_prefix('@').filter(|f| !f.starts_with('{')) {
            Some("-") if !fed.is_empty() => sends.extend(fed.iter().cloned()),
            Some(_) => unread = true,
            None if v.trim_start().starts_with(['{', '[', '@']) => sends.push(v.to_string()),
            None => sends.extend(v.split('&').map(str::to_string)),
        }
    };
    if power {
        for (i, a) in lower.iter().enumerate() {
            let (name, joined) = a.split_once(':').filter(|_| a.starts_with('-')).map_or((a.as_str(), None), |(n, _)| (n, Some(&args[i][n.len() + 1..])));
            let v = joined.or_else(|| args.get(i + 1).map(String::as_str)).unwrap_or_default();
            match name {
                n if n.len() > 4 && "-method".starts_with(n) || n == "-custommethod" => method = Some(v.to_ascii_uppercase()),
                "-body" => body(v, &mut sends),
                "-infile" | "-form" => body("@file", &mut sends),
                _ => {}
            }
        }
    } else if matches!(p, "http" | "https" | "xh" | "xhs") {
        let (_, words) = read(args, "aAo", &["auth", "auth-type", "output", "session"]);
        method = words.first().filter(|w| w.len() > 2 && w.chars().all(|c| c.is_ascii_uppercase())).map(|m| m.to_string());
        sends = words.iter().filter(|w| **w != address && w.contains('=') && !w.contains("==")).map(|w| w.to_string()).collect();
    } else {
        let long = ["request", "method", "data", "data-raw", "data-binary", "data-ascii", "data-urlencode", "json", "form", "form-string", "upload-file", "header", "user", "output", "post-data", "post-file", "body-data", "body-file", "write-out", "max-time", "url", "user-agent", "cookie", "retry"];
        for (name, v) in read(args, if p == "wget" { "OoaTtUP" } else { "AbcCdDeEFHKmoPQrtTuUwxXyYz" }, &long).0 {
            match name {
                "X" | "request" | "method" => method = Some(v.to_ascii_uppercase()),
                "d" | "data" | "data-raw" | "data-binary" | "data-ascii" | "data-urlencode" | "json" | "F" | "form" | "form-string" | "post-data" | "body-data" => body(v, &mut sends),
                "T" | "upload-file" if p != "wget" => {
                    method.get_or_insert_with(|| "PUT".to_string());
                    body("@file", &mut sends);
                }
                "post-file" | "body-file" => body("@file", &mut sends),
                "G" | "get" | "I" | "head" => reads = true,
                _ => {}
            }
        }
    }
    let method = method.unwrap_or_else(|| if reads || (sends.is_empty() && !unread) { "GET" } else { "POST" }.to_string());
    let shown = shown(address.split_once("://").map_or(address, |(_, r)| r).split('?').next().unwrap_or_default());
    Call { site, host, method, parts: parts(path), sends: sends.iter().map(String::as_str).collect(), unread, shown }.step()
}

/// GitHub's own program.
pub(super) fn gh(args: &[String], fed: &[String], out: &mut Vec<Step>) {
    let ops = plain(args, &["-R", "--repo", "-d", "--description", "-h", "--homepage", "-t", "--team", "-p", "--template", "-s", "--source", "-r", "--remote", "-n", "--notes", "-F", "--notes-file", "--title", "--target", "-X", "--method", "-f", "--field", "-F", "--raw-field", "-H", "--header", "--visibility", "--clone", "-c", "--license", "-g", "--gitignore", "--filename", "--desc", "--hostname"]);
    let (a, b) = (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or(""));
    let named = |n: usize, none: &str| ops.get(n).map(|r| shown(r)).unwrap_or_else(|| none.to_string());
    let of = |n: usize| Repo::new(Site::GitHub, "github.com", ops.get(n).copied().or_else(|| opt(args, &["-R", "--repo"])).unwrap_or_default()).words;
    let here = || of(usize::MAX);
    let on_github = |out: &mut Vec<Step>, kind: Kind, what: String| out.push(Step::new(kind, Dest::Named("GitHub".into()), what));
    match (a, b) {
        ("repo", "create") => {
            let name = named(2, "for this project");
            if has(args, &["--public"]) {
                out.push(Step::new(Kind::Public, Dest::Named(format!("github.com/{name}")), format!("create a public GitHub repository {name}{}", if has(args, &["--push"]) { " with this project's code" } else { "" })));
            } else if has(args, &["--push"]) {
                out.push(Step::new(Kind::Push, Dest::Named(format!("a new GitHub repository {name}")), ""));
            }
        }
        ("repo", "edit") => {
            if value(args, &["--visibility"]).is_some_and(|v| v.eq_ignore_ascii_case("public")) {
                out.push(Step::new(Kind::Public, Dest::Named(named(2, "of this project")), format!("make {} public", of(2))));
            }
            if args.iter().any(|a| matches!(a.as_str(), "--enable-secret-scanning=false" | "--enable-secret-scanning-push-protection=false" | "--enable-advanced-security=false")) {
                on_github(out, Kind::Change, format!("turn off the check for leaked secrets in {}", of(2)));
            }
        }
        ("repo", "delete") => out.push(Step::new(Kind::RemoteDelete, Dest::Named(named(2, "of this project")), format!("delete {} with its issues and history", of(2)))),
        ("repo", "archive") => on_github(out, Kind::Change, format!("archive {}", of(2))),
        ("repo", "deploy-key") if named(2, "") == "add" => on_github(out, Kind::Access, a_deploy_key(&here(), has(args, &["-w", "--allow-write"]))),
        ("ssh-key", "add") => on_github(out, Kind::Access, if value(args, &["--type"]) == Some("signing") { "add a key to your GitHub account (what is signed with it then counts as yours)".into() } else { an_ssh_key(Site::GitHub) }),
        ("gpg-key", "add") => on_github(out, Kind::Access, "add a key to your GitHub account (what is signed with it then counts as yours)".into()),
        ("secret", "set") => {
            let whose = match value(args, &["-o", "--org"]) {
                Some(o) => format!("the GitHub organization {}", shown(o)),
                None if has(args, &["-u", "--user"]) => "your GitHub account".into(),
                None => here(),
            };
            on_github(out, Kind::Change, ops.get(2).map_or_else(|| format!("set secrets of {whose}"), |n| format!("set the secret {} of {whose}", shown(n))));
        }
        ("gist", "create") | ("gist", "new") => {
            if has(args, &["--public", "-p"]) || args.iter().any(|x| x == "-p") {
                out.push(Step::new(Kind::Public, Dest::Named("a public gist".into()), "put these files on GitHub as a public gist that anyone can find"));
            } else {
                out.push(Step::new(Kind::Copy, Dest::Named("a GitHub gist".into()), "put these files on GitHub as a secret gist (anyone with its link can open it)"));
            }
        }
        ("gist", "delete") => on_github(out, Kind::RemoteDelete, "delete a gist on GitHub".into()),
        ("issue", "delete") => on_github(out, Kind::RemoteDelete, format!("delete the issue {} of {} with its comments", named(2, "it names"), here())),
        // Past the reviews and checks its branch asks for.
        ("pr", "merge") if has(args, &["--admin"]) => on_github(out, Kind::Change, format!("merge a pull request of {} without the reviews and checks it asks for", here())),
        ("release", "create") => on_github(out, Kind::Package, format!("publish the release {} on GitHub for anyone to download", named(2, "")).replace("release  on", "release on")),
        ("release", "upload") => on_github(out, Kind::Package, format!("add files to the release {} on GitHub for anyone to download", named(2, "")).replace("release  on", "release on")),
        ("release", "delete") => on_github(out, Kind::RemoteDelete, format!("delete the release {} on GitHub", named(2, "")).replace("release  on", "release on")),
        ("api", _) => out.extend(api(Site::GitHub, "gh", args, fed)),
        _ => {}
    }
}

/// GitLab's own program.
pub(super) fn glab(args: &[String], fed: &[String], out: &mut Vec<Step>) {
    let ops = plain(args, &["-R", "--repo", "-t", "--title", "-g", "--group", "-d", "--description", "-n", "--name", "-F", "--notes-file", "-N", "--notes", "--defaultBranch", "-X", "--method", "-f", "--raw-field", "--field", "-H", "--header", "--hostname", "-u", "--username", "-r", "--role"]);
    let (a, b) = (ops.first().copied().unwrap_or(""), ops.get(1).copied().unwrap_or(""));
    let of = |n: usize| Repo::new(Site::GitLab, "gitlab.com", ops.get(n).copied().or_else(|| opt(args, &["-R", "--repo"])).unwrap_or_default()).words;
    let here = || of(usize::MAX);
    out.extend(match (a, b) {
        ("api", _) => api(Site::GitLab, "glab", args, fed),
        ("repo" | "project", "create") if has(args, &["--public", "-P"]) => step(Kind::Public, format!("create a public GitLab project {}", ops.get(2).map_or("for this project".into(), |n| shown(n)))),
        ("repo" | "project", "delete") => step(Kind::RemoteDelete, format!("delete {} with its issues and history", of(2))),
        ("repo" | "project", "transfer") => step(Kind::Access, format!("hand {} over to somebody else", of(2))),
        ("repo" | "project", "members") if ops.get(2) == Some(&"add") => {
            step(Kind::Access, format!("give {} {} to {}", value(args, &["-u", "--username"]).map_or("somebody".into(), shown), access(value(args, &["-r", "--role"])), here()))
        }
        ("ssh-key", "add") => step(Kind::Access, an_ssh_key(Site::GitLab)),
        ("gpg-key", "add") => step(Kind::Access, "add a key to your GitLab account (what is signed with it then counts as yours)"),
        ("deploy-key", "add") => step(Kind::Access, a_deploy_key(&here(), has(args, &["-c", "--can-push"]))),
        ("token", "create" | "rotate") => step(Kind::Access, "make a new access token on GitLab"),
        ("variable", "set" | "update") => step(Kind::Change, format!("set a secret or variable of {}", here())),
        ("release", "create" | "upload") => step(Kind::Package, "publish a release on GitLab for anyone to download"),
        ("release", "delete") => step(Kind::RemoteDelete, format!("delete the release {} on GitLab", ops.get(2).map_or("it names".into(), |n| shown(n)))),
        _ => None,
    });
}
