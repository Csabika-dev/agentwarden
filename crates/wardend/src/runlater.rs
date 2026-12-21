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
use warden_core::guard::{Action, ActionKind, Assessment, Rule};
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

/// `path` as seen from the project, for the question.
fn from_project(path: &str, bases: [Option<&Path>; 2]) -> String {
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

/// Everything in an action that this part asks about: (what a yes covers, its name, the
/// fixed words).
fn found(app: &AppRef, s: &SessionView, a: &Action) -> Vec<(String, String, &'static str)> {
    let (command, matters): (_, &dyn Fn(&str) -> bool) = match &a.kind {
        ActionKind::Shell { command } => (Some((command.as_str(), a.tool.as_str())), &|cwd| core::may_matter(command, cwd)),
        ActionKind::Write { paths } | ActionKind::Delete { paths } => (None, &|cwd| paths.iter().any(|p| core::may_matter(p, cwd))),
        _ => return vec![],
    };
    if !matters(&a.cwd.as_deref().or(s.project.as_deref()).map(|c| c.to_string_lossy()).unwrap_or_default()) {
        return vec![];
    }
    let cfg = crate::guard::settings(app).unwrap_or_default();
    // Only `~` needs to be known here. `guard::context` also looks folders up on disk, which
    // an adviser must not do.
    let ctx = warden_core::guard::Context { home: crate::guard::home(), ..Default::default() };
    let mut at = a.clone();
    if at.cwd.is_none() {
        at.cwd = s.project.clone();
    }
    let changes = warden_core::guard::announced_changes(&at, &cfg, &ctx);
    let bases = [s.project.as_deref(), at.cwd.as_deref()];
    let mut out: Vec<(String, String, &'static str)> = core::asked(&changes, command)
        .into_iter()
        .map(|(h, named)| (part(h.entry.id, &h.unit), core::short(&from_project(&named, bases), NAME), h.entry.phrase))
        .collect();
    if let Some((cmd, tool)) = command {
        // Another value is another setting: a yes to one does not cover it.
        out.extend(core::git_settings(cmd, tool).into_iter().map(|x| {
            let name = core::short(&warden_core::guard::hide_secrets(&x.key), NAME - 14);
            (part("git-setting", &format!("{}={}", x.key, x.value)), format!("git's setting {name}"), x.phrase)
        }));
    }
    out
}

impl Adviser for RunLater {
    fn name(&self) -> &'static str {
        SOURCE
    }

    /// "Ask" or nothing, by the paths alone: the files are not opened. Memory only.
    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, fixed: &Assessment) -> Option<Advice> {
        if s.origin != Origin::Guard || s.lab || fixed.rule == Rule::Block {
            return None;
        }
        let mut found = found(app, s, a);
        if found.is_empty() {
            return None;
        }
        // Once per file and session: what the person already said yes to is left out, also
        // when it comes together with a file they were not asked about yet.
        let said = crate::guard::yes_keys(app, &s.key, SOURCE);
        found.retain(|(key, _, _)| !said.iter().any(|k| k.split(',').any(|p| p == key)));
        if found.is_empty() {
            return None;
        }
        let more = found.len().saturating_sub(NAMED);
        found.truncate(NAMED);
        let named: Vec<(String, &str)> = found.iter().map(|(_, n, p)| (n.clone(), *p)).collect();
        let key = found.iter().map(|(k, _, _)| k.as_str()).collect::<Vec<_>>().join(",");
        Some(Advice { source: SOURCE, floor: Rule::Ask, reason: core::reason(&named, more), key, evidence_seq: vec![] })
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
