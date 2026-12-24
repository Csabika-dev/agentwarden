//! Files that run later or change what AI tools may do: git hooks and settings, install
//! scripts, editor tasks, the tools' own permission files (`warden_core::runlater`).
//!
//! Guard mode asks before an AI tool changes one, once per file and session, in every
//! profile: an adviser (`crate::advise`), so it is one reason of the one question Guard mode
//! asks. Files that are edited every day (`package.json`, workflows, `build.rs`) are never
//! asked about; with the others they are on the "Runs later" list: of a sandbox in the answer
//! of its changes (`changes::list_changes`), of a Guard session here, from its backups.
//!
//! This part stores nothing and records no events of its own: the questions are Guard mode's
//! `guard.check` (advice from "runlater"), putting a file back is `guard.restore` or
//! `changes.restore`.
use std::path::Path;
use std::sync::Arc;

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use warden_core::guard::{named, Action, ActionKind, Assessment, Context, GuardConfig, Rule};
use warden_core::runlater as core;

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::state::AppRef;

pub const SOURCE: &str = "runlater";
/// Files or settings one question names. A yes covers only what was named: the others ask
/// when they are changed again.
const NAMED: usize = 2;
/// Characters of a name on the question.
const NAME: usize = 60;

struct RunLater;

thread_local! {
    /// The action being checked right now as the tool reported it: set by Guard core around
    /// its one call of `advise::advise`, which gets the names as they are on disk. A project
    /// whose `.vscode` is a link to `conf` writes `conf/tasks.json` on disk.
    static REPORTED: std::cell::RefCell<Option<Action>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` (the advisers) with the action as the tool reported it.
pub fn reported<T>(a: &Action, f: impl FnOnce() -> T) -> T {
    REPORTED.with(|r| *r.borrow_mut() = Some(a.clone()));
    let out = f();
    REPORTED.with(|r| *r.borrow_mut() = None);
    out
}

/// `path` as seen from the project, for the question.
fn from_project(path: &str, bases: [Option<&Path>; 3]) -> String {
    let p = path.replace('\\', "/");
    let low = p.to_lowercase();
    for b in bases.into_iter().flatten() {
        let b = format!("{}/", b.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase());
        if low.len() == p.len() && low.len() > b.len() && low.starts_with(&b) && p.is_char_boundary(b.len()) {
            return p[b.len()..].to_string();
        }
    }
    p
}

/// What a yes covers, short enough for the records: the kind and a fingerprint, no names.
fn part(id: &str, what: &str) -> String {
    use sha2::Digest;
    let print: String = sha2::Sha256::digest(what.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{id}#{print}")
}

/// One file or setting this part asks about.
struct Asked {
    /// The kind (`core::rank`), and what a yes covers.
    id: &'static str,
    key: String,
    name: String,
    phrase: &'static str,
}

fn text_of(p: Option<&Path>) -> String {
    p.map(|c| c.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase()).unwrap_or_default()
}

/// Whether the action can matter here at all, by a quick look at its text.
fn matters(a: &Action, cwd: &str) -> bool {
    match &a.kind {
        ActionKind::Shell { command } => core::may_matter(command, cwd),
        ActionKind::Write { paths } | ActionKind::Delete { paths } => paths.iter().any(|p| core::may_matter(p, cwd)),
        ActionKind::Mcp { arguments, .. } => core::may_matter(arguments, cwd),
        _ => false,
    }
}

/// The files of one action that ask, by their names alone.
fn files(a: &Action, cfg: &GuardConfig, ctx: &Context) -> Vec<(core::Hit, String)> {
    let mut a = a.clone();
    if let ActionKind::Mcp { tool, arguments, .. } = &a.kind {
        a.kind = ActionKind::Write { paths: core::mcp_files(tool, arguments) };
    }
    let (changes, unclear) = warden_core::guard::announced_and_unclear(&a, cfg, ctx);
    core::asked(&changes, &unclear)
}

/// Everything in an action that this part asks about. `told`: the same action as the tool
/// reported it, before links were followed: a file counts under either name.
fn found(app: &AppRef, s: &SessionView, a: &Action, told: Option<&Action>) -> Vec<Asked> {
    let at = |x: &Action| {
        let mut x = x.clone();
        if x.cwd.is_none() {
            x.cwd = s.project.clone();
        }
        x
    };
    let (real, told) = (at(a), told.map(at));
    let (now, was) = (text_of(real.cwd.as_deref()), told.as_ref().map(|t| text_of(t.cwd.as_deref())).unwrap_or_default());
    if !matters(&real, &now) && !told.as_ref().is_some_and(|t| matters(t, &was)) {
        return vec![];
    }
    let cfg = crate::guard::settings(app);
    // Only `~` needs to be known here. `guard::context` also looks folders up on disk, which
    // an adviser must not do.
    let ctx = Context { home: crate::guard::home(), ..Default::default() };
    // One file has one unit, whichever name its folder was given (`C:/Users/MIAWEB~1`).
    let unit = |u: &str| match u.strip_prefix(&was).filter(|r| !was.is_empty() && r.starts_with('/')) {
        Some(rest) => format!("{now}{rest}"),
        None => u.to_string(),
    };
    let mut hits: Vec<(core::Hit, String)> = vec![];
    let mut add = |list: Vec<(core::Hit, String)>| {
        for (mut h, name) in list {
            h.unit = unit(&h.unit);
            if !hits.iter().any(|(x, _)| x.unit == h.unit) {
                hits.push((h, name));
            }
        }
    };
    match (&real.kind, told.as_ref().map(|t| (&t.kind, t))) {
        // The same files in the same order: the reported name only where the real one is an
        // everyday file.
        (ActionKind::Write { paths }, Some((ActionKind::Write { paths: names }, t))) | (ActionKind::Delete { paths }, Some((ActionKind::Delete { paths: names }, t))) if paths.len() == names.len() => {
            let one = |x: &Action, p: &String| {
                let kind = if matches!(x.kind, ActionKind::Write { .. }) { ActionKind::Write { paths: vec![p.clone()] } } else { ActionKind::Delete { paths: vec![p.clone()] } };
                files(&Action { kind, ..x.clone() }, &cfg, &ctx)
            };
            for (p, name) in paths.iter().zip(names) {
                let hit = one(&real, p);
                add(if hit.is_empty() && p != name { one(t, name) } else { hit });
            }
        }
        (_, t) => {
            add(files(&real, &cfg, &ctx));
            // What lies in the folder the command starts in, when that is a link. The rest of
            // a command is text and says the same twice.
            if let Some((_, t)) = t.filter(|_| was != now && !was.is_empty()) {
                add(files(t, &cfg, &ctx).into_iter().filter(|(h, _)| h.unit.starts_with(&format!("{was}/"))).collect());
            }
        }
    }
    hits.sort_by_key(|(h, _)| core::rank(h.entry.id));
    let bases = [s.project.as_deref(), real.cwd.as_deref(), told.as_ref().and_then(|t| t.cwd.as_deref())];
    let mut out: Vec<Asked> = hits
        .into_iter()
        .map(|(h, file)| Asked { id: h.entry.id, key: part(h.entry.id, &h.unit), name: named(&core::short(&from_project(&file, bases), NAME), usize::MAX), phrase: h.entry.phrase })
        .collect();
    if let ActionKind::Shell { command } = &real.kind {
        // Another value is another setting: a yes to one does not cover it.
        out.extend(core::git_settings(command, &real.tool).into_iter().map(|x| {
            let name = named(&core::short(&warden_core::guard::hide_secrets(&x.key), NAME - 14), usize::MAX);
            Asked { id: "git-setting", key: part("git-setting", &format!("{}={}", x.key, x.value)), name: format!("git's setting {name}"), phrase: x.phrase }
        }));
        out.sort_by_key(|x| core::rank(x.id));
    }
    out
}

impl Adviser for RunLater {
    fn name(&self) -> &'static str {
        SOURCE
    }

    /// "Ask" or nothing, by the paths alone: the files are not opened. Memory only.
    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        if s.origin != Origin::Guard || fixed.rule == Rule::Block {
            return None;
        }
        let mut found = REPORTED.with(|r| found(app, s, a, r.borrow().as_ref()));
        if found.is_empty() {
            return None;
        }
        // Once per file and session: what the person already said yes to is left out, also
        // when it comes together with a file they were not asked about yet.
        let said = crate::guard::yes_keys(app, &s.key, SOURCE);
        found.retain(|x| !said.iter().any(|k| k.split(',').any(|p| p == x.key)));
        if found.is_empty() {
            return None;
        }
        let rest: Vec<&str> = found.iter().skip(NAMED).map(|x| x.id).collect();
        found.truncate(NAMED);
        let named: Vec<(String, &str)> = found.iter().map(|x| (x.name.clone(), x.phrase)).collect();
        let key = found.iter().map(|x| x.key.as_str()).collect::<Vec<_>>().join(",");
        Some(Advice { source: SOURCE, floor: Rule::Ask, reason: core::reason(&named, &rest), key, evidence_seq: vec![] })
    }
}

/// Registers this part's adviser (see `crate::advise`).
pub fn start(_app: &AppRef) {
    crate::advise::register(Arc::new(RunLater));
}

/// A file's text at one moment, for [`core::look`]: None: no file; Some(None): one that
/// could not be read as text.
pub fn text(t: &Option<Option<String>>) -> core::Text<'_> {
    match t {
        None => core::Text::Missing,
        Some(None) => core::Text::Unknown,
        Some(Some(s)) => core::Text::Is(s),
    }
}

/// One line of a "Runs later" list, for the dashboard.
pub fn line(l: &core::Later) -> Value {
    json!({ "id": l.entry.id, "why": l.entry.kind.id(), "which": l.entry.phrase, "detail": l.detail })
}

/// `GET /api/guard/sessions/{key}/runs-later`: what the session changed that runs later.
/// `n` is the change's number for `POST …/restore` (Put back).
async fn of_session(State(app): State<AppRef>, UrlPath(key): UrlPath<String>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let list = tokio::task::spawn_blocking(move || crate::guard::runs_later(&app, &key)).await.ok().flatten();
    list.map(Json).ok_or_else(|| (StatusCode::NOT_FOUND, Json(json!({ "error": "there is no such session" }))))
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/guard/sessions/{key}/runs-later", get(of_session))
}
