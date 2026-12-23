//! Network view: which agent contacted what.
//!
//! Three sources feed one list (`<data>\netwatch\connections.json`):
//! - a sandbox's connections, from the proxy's audit records. These are **enforced**: the
//!   proxy is the sandbox's only way out;
//! - connections of AI tools that run as the person, read from Windows' connection table
//!   every few seconds. These are **seen, not filtered**: nothing here stops a program, and
//!   a connection that opens and closes between two looks is missed;
//! - sites such a tool says it is about to contact (a web call, a URL in a command), which
//!   is also where the adviser asks before a cloud metadata or link-local address.
//!
//! Only flagged connections go to the audit log (`netwatch.flagged`), each at most once a day.
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use warden_core::audit::Filter;
use warden_core::event::{Draft, Event, Severity};
use warden_core::guard::{Action, ActionKind, Assessment};
use warden_core::netwatch::{self as core, AgentKind, Book, Concern, Flag, Flagged, Mention, Place, Seen, Settings, Sight, Snapshot, Target, What};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::state::AppRef;

/// How often the connection table is read.
const LOOK_EVERY: Duration = Duration::from_secs(3);
/// And how often when reading it turned out to be slow on this PC.
const LOOK_EVERY_LOW: Duration = Duration::from_secs(15);
const SLOW_LOOK: Duration = Duration::from_millis(250);
/// The list is written to disk at most this often.
const SAVE_EVERY: Duration = Duration::from_secs(30);
/// Flagged connections of one kind written to the audit log per hour, at most. Each kind
/// has its own count, so a flood of link-local connections cannot use up the room for a
/// metadata one. What is over the limit stays due and is written when there is room again.
const MAX_EVENTS_PER_HOUR: u32 = 20;
/// Sites remembered from one action, at most.
const MAX_ANNOUNCED: usize = 8;
/// The proxy's records read per step when catching up.
const PAGE: usize = 2000;

#[derive(Default)]
struct Status {
    /// The last look at the connection table worked.
    watching: bool,
    low: bool,
    looks: u64,
    last_look: Option<String>,
    last_look_at: Option<Instant>,
    look_ms: u64,
    max_look_ms: u64,
    slow_in_a_row: u32,
    fast_in_a_row: u32,
    rows: usize,
    attributed: usize,
    not_attributed: usize,
    own: usize,
    errors: u64,
    last_error: Option<String>,
    /// Why the last look failed, if it did.
    look_error: Option<String>,
    /// Parts of the table that could not be read at the last look.
    problems: Vec<String>,
    /// Why Guard mode's settings could not be read, while that is so.
    settings_error: Option<String>,
    /// Why the list could not be saved, until it is saved again.
    save_error: Option<String>,
    events_written: u64,
    /// Flagged connections that are open now and wait for room in the hourly limit.
    events_waiting: usize,
    /// How often this check wanted the person's yes before an action, by reason.
    questions: HashMap<&'static str, u64>,
    saved: Option<String>,
}

/// What the hourly limit says about one more audit record.
#[derive(Debug, PartialEq)]
enum Limit {
    Under,
    /// Reached just now: said once in the audit log, so the person can see that more happened.
    Reached,
    Over,
}

struct Inner {
    book: Book,
    dirty: bool,
    last_save: Option<Instant>,
    settings: Settings,
    live: core::Live,
    status: Status,
    /// Start of the current hour and the audit records written in it, by kind of flag.
    hour: (Instant, HashMap<Flag, u32>),
}

impl Inner {
    fn limit(&mut self, flag: Flag) -> Limit {
        if self.hour.0.elapsed() >= Duration::from_secs(3600) {
            self.hour = (Instant::now(), HashMap::new());
        }
        let written = self.hour.1.entry(flag).or_insert(0);
        if *written < MAX_EVENTS_PER_HOUR {
            *written += 1;
            Limit::Under
        } else if *written == MAX_EVENTS_PER_HOUR {
            // One past the limit marks "said so".
            *written += 1;
            Limit::Reached
        } else {
            Limit::Over
        }
    }
}

pub struct Watch {
    file: PathBuf,
    /// This daemon's process id and the folder its programs are in (lower case).
    me: u32,
    own_dir: String,
    inner: Mutex<Inner>,
}

static WATCH: RwLock<Option<Arc<Watch>>> = RwLock::new(None);

fn current() -> Option<Arc<Watch>> {
    WATCH.read().unwrap().clone()
}

/// The strict profile and the trusted sites, as Guard core uses them. Settings it could not
/// use are an error, and the caller keeps what it had: a damaged file must not quietly
/// switch the strict profile off.
fn guard_settings(app: &AppRef) -> Result<(bool, Vec<String>), String> {
    let cfg = crate::guard::settings(app)?;
    Ok((cfg.profile == "strict", cfg.trusted_sites))
}

/// The integration id of a known tool, or "unknown": whatever else a hook message claims
/// to be does not get a list of its own.
fn tool_id(id: &str) -> &'static str {
    core::tool_by_id(id).map_or("unknown", |t| t.id)
}

impl Watch {
    fn load(app: &AppRef) -> Watch {
        let file = app.data.join("netwatch").join("connections.json");
        let mut book: Book = crate::follow::load(app, &file);
        book.prune(&warden_core::now_rfc3339());
        let own_dir = crate::guard::own_program().ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().to_ascii_lowercase())).unwrap_or_default();
        let settings = guard_settings(app);
        let status = Status { settings_error: settings.clone().err(), ..Default::default() };
        let (strict, trusted) = settings.unwrap_or_default();
        let inner = Inner { book, dirty: false, last_save: None, settings: Settings { strict, trusted, own_ports: vec![] }, live: core::Live::new(), status, hour: (Instant::now(), HashMap::new()) };
        Watch { file, me: std::process::id(), own_dir, inner: Mutex::new(inner) }
    }

    fn save_now(&self) {
        let book = {
            let mut g = self.inner.lock().unwrap();
            if !g.dirty {
                return;
            }
            g.book.prune(&warden_core::now_rfc3339());
            g.dirty = false;
            g.last_save = Some(Instant::now());
            g.book.clone()
        };
        if let Err(e) = crate::follow::save(&self.file, &book) {
            self.inner.lock().unwrap().dirty = true;
            eprintln!("netwatch: the list could not be saved at shutdown: {e:#}");
        }
    }

    /// One look at the computer. Runs on a blocking thread: it reads the connection table,
    /// the process list and two small files.
    fn look(&self, app: &AppRef) {
        let started = Instant::now();
        let settings = guard_settings(app);
        let snap = warden_platform::netstat::snapshot();
        self.take_in(app, snap, settings, started);
    }

    /// The second half of a look: what was read goes into the list, and flagged connections
    /// into the audit log.
    fn take_in(&self, app: &AppRef, snap: anyhow::Result<Snapshot>, settings: Result<(bool, Vec<String>), String>, started: Instant) {
        let now = warden_core::now_rfc3339();
        // Without the running programs no connection can be given to an AI tool. A list that
        // came back empty is a look that failed, not a calm page.
        let snap = snap.and_then(|s| if s.procs.is_empty() { Err(anyhow::anyhow!("the list of running programs came back empty")) } else { Ok(s) });
        let (due, full, to_save) = {
            let mut guard = self.inner.lock().unwrap();
            let g = &mut *guard;
            g.status.settings_error = settings.clone().err();
            if let Ok((strict, trusted)) = settings {
                g.settings.strict = strict;
                g.settings.trusted = trusted;
            }
            g.status.looks += 1;
            g.status.last_look = Some(now.clone());
            g.status.last_look_at = Some(Instant::now());
            let (mut due, mut full): (Vec<Flagged>, Vec<Flag>) = (vec![], vec![]);
            match snap {
                Ok(snap) => {
                    let tick = core::fold(&snap, self.me, &self.own_dir, &mut g.live, &mut g.book, &now);
                    g.dirty |= tick.added > 0;
                    g.settings.own_ports = tick.own_ports;
                    g.status.watching = true;
                    g.status.look_error = None;
                    g.status.rows = tick.rows;
                    g.status.attributed = tick.attributed;
                    g.status.not_attributed = tick.not_attributed;
                    g.status.own = tick.own;
                    g.status.problems = snap.problems;
                    g.status.events_waiting = 0;
                    for f in tick.flagged {
                        match g.limit(f.flag) {
                            Limit::Under => {
                                // Marked only now that the record will be written, so one held back stays due.
                                g.book.mark_reported(&f, &now);
                                g.status.events_written += 1;
                                g.dirty = true;
                                due.push(f);
                            }
                            limit => {
                                g.status.events_waiting += 1;
                                if limit == Limit::Reached {
                                    full.push(f.flag);
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    g.status.watching = false;
                    g.status.errors += 1;
                    g.status.look_error = Some(format!("{e:#}"));
                    g.status.last_error = g.status.look_error.clone();
                }
            }
            let took = started.elapsed();
            g.status.look_ms = took.as_millis() as u64;
            g.status.max_look_ms = g.status.max_look_ms.max(g.status.look_ms);
            // A PC with thousands of connections, or one that is very busy: look less often
            // instead of getting in the way, and go back once looking is quick again.
            if took > SLOW_LOOK {
                g.status.slow_in_a_row += 1;
                g.status.fast_in_a_row = 0;
                g.status.low |= g.status.slow_in_a_row >= 3;
            } else {
                g.status.slow_in_a_row = 0;
                g.status.fast_in_a_row += 1;
                g.status.low &= g.status.fast_in_a_row < 20;
            }
            let to_save = (g.dirty && g.last_save.is_none_or(|t| t.elapsed() >= SAVE_EVERY)).then(|| {
                g.book.prune(&now);
                g.dirty = false;
                g.last_save = Some(Instant::now());
                g.book.clone()
            });
            (due, full, to_save)
        };
        // Disk and the audit log only after the lock is released: the adviser takes it while an AI tool waits.
        if let Some(book) = to_save {
            let saved = crate::follow::save(&self.file, &book);
            let mut g = self.inner.lock().unwrap();
            match saved {
                Ok(()) => {
                    g.status.saved = Some(now);
                    g.status.save_error = None;
                }
                Err(e) => {
                    g.dirty = true;
                    g.status.errors += 1;
                    g.status.save_error = Some(format!("{e:#}"));
                    g.status.last_error = Some(format!("the list could not be saved: {e:#}"));
                }
            }
        }
        for f in due {
            let severity = if matches!(f.flag, Flag::Metadata | Flag::OwnPort) { Severity::Medium } else { Severity::Low };
            app.record(Draft::new("netwatch", "netwatch.flagged", "daemon").resource(format!("{}:{}", f.ip, f.port)).severity(severity).details(json!({
                "tool_id": f.tool.id, "tool": f.tool.name, "program": f.program, "pid": f.pid, "ip": f.ip.to_string(), "port": f.port, "flag": f.flag.id(), "answered": f.answered,
            })));
        }
        for flag in full {
            app.record(Draft::new("netwatch", "netwatch.limit", "daemon").resource(flag.id()).severity(Severity::Low).details(json!({ "flag": flag.id(), "per_hour": MAX_EVENTS_PER_HOUR })));
        }
    }

    fn pause(&self) -> Duration {
        if self.inner.lock().unwrap().status.low { LOOK_EVERY_LOW } else { LOOK_EVERY }
    }

    /// The proxy's records of a sandbox's connections: what it carried and what it refused.
    fn sandbox_event(&self, ev: &Event) {
        if ev.category != "network" {
            return;
        }
        let Some(sandbox) = ev.sandbox_id.as_deref().filter(|id| !crate::testlab::is_lab(id)) else { return };
        let what = match (ev.action.as_str(), ev.result.as_str()) {
            ("network.connect" | "network.http", "ok") => What::Connected,
            ("network.blocked", _) => What::Refused(ev.details.get("reason").and_then(Value::as_str).unwrap_or("refused by the sandbox's network rules").to_string()),
            _ => return,
        };
        let (host, port) = match &ev.network {
            Some(n) => (n.host.clone(), Some(n.port)),
            None => match ev.resource.as_deref().unwrap_or("").rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().ok()),
                None => return,
            },
        };
        let mut g = self.inner.lock().unwrap();
        // Already in the list that was read from disk (see `catch_up`).
        if ev.seq <= g.book.seq {
            return;
        }
        // A name with unusual characters is counted without the name, so that nothing the
        // proxy carried or refused is missing from the sandbox's numbers.
        g.book.note(AgentKind::Sandbox, sandbox, Sight { seen: Seen::Proxy, host: core::clean_host(&host), ip: None, port, program: None, flag: None, what }, &ev.ts);
        g.book.seq = ev.seq;
        g.dirty = true;
    }

    /// Reads the proxy's records that are newer than the list on disk. The list is saved up
    /// to 30 seconds after a record arrives, while `follow::spawn` keeps a position of its
    /// own that can be ahead of it after a crash or a power cut. So the list's own position
    /// decides what is read again: nothing is lost and nothing is counted twice.
    fn catch_up(&self, app: &AppRef) {
        {
            let mut g = self.inner.lock().unwrap();
            // A list that is ahead of the log was written for another log.
            if g.book.seq > app.audit.head().0 {
                g.book.seq = 0;
            }
        }
        loop {
            let from = self.inner.lock().unwrap().book.seq;
            let page = app.audit.query(&Filter { category: Some("network".into()), since_seq: Some(from), limit: Some(PAGE), ..Default::default() });
            let Some(last) = page.last().map(|ev| ev.seq) else { break };
            page.iter().for_each(|ev| self.sandbox_event(ev));
            let mut g = self.inner.lock().unwrap();
            g.book.seq = g.book.seq.max(last);
            if page.len() < PAGE {
                break;
            }
        }
    }

    /// Before an action of a tool outside the sandbox: remembers the sites it names and says
    /// whether the person should be asked first. Memory only.
    /// [`Self::before`] with Guard core's settings as they are now: a profile the person just
    /// chose applies to the next action, not only after the next look.
    fn before_now(&self, app: &AppRef, tool: &str, targets: &[Target], mention: Mention, keep: bool) -> Option<Concern> {
        if let Ok((strict, trusted)) = guard_settings(app) {
            let mut g = self.inner.lock().unwrap();
            g.settings.strict = strict;
            g.settings.trusted = trusted;
        }
        self.before(tool, targets, mention, keep)
    }

    /// `keep`: put the addresses on the list of what the tools contact (not for a security test).
    fn before(&self, tool: &str, targets: &[Target], mention: Mention, keep: bool) -> Option<Concern> {
        let now = warden_core::now_rfc3339();
        let tool = tool_id(tool);
        // Judged without the lock: a very long command can name thousands of addresses, and
        // the watcher must not wait for that.
        let settings = self.inner.lock().unwrap().settings.clone();
        let concern = core::concern(targets, &settings, mention);
        if !keep {
            return concern;
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(c) = &concern {
            let sight = Sight { seen: Seen::Announced, host: core::clean_host(&c.host), ip: c.ip.map(|ip| ip.to_string()), port: None, program: None, flag: Some(c.flag), what: What::Asked };
            g.book.note(AgentKind::Tool, tool, sight, &now);
            *g.status.questions.entry(c.flag.id()).or_default() += 1;
        }
        for t in targets.iter().take(MAX_ANNOUNCED) {
            let asked_about = concern.as_ref().is_some_and(|c| c.host == core::shown(&t.host, 80));
            if asked_about || core::judge_host(&t.host).place == Place::Loopback {
                continue;
            }
            if let Some(host) = core::clean_host(&t.host) {
                g.book.note(AgentKind::Tool, tool, Sight { seen: Seen::Announced, host: Some(host), ip: None, port: t.port, program: None, flag: None, what: What::Announced }, &now);
            }
        }
        g.dirty = true;
        concern
    }

    fn agents(&self, app: &AppRef) -> Value {
        let g = self.inner.lock().unwrap();
        let mut agents: Vec<&core::AgentLog> = g.book.agents.iter().collect();
        agents.sort_by(|a, b| b.last.cmp(&a.last));
        let list: Vec<Value> = agents
            .into_iter()
            .map(|a| {
                let sandbox = (a.kind == AgentKind::Sandbox).then(|| app.sandbox(&a.id));
                let name = match &sandbox {
                    Some(Some(sb)) => sb.meta.read().unwrap().name.clone(),
                    Some(None) => "A sandbox that was removed".to_string(),
                    None => core::tool_by_id(&a.id).map(|t| t.name.to_string()).unwrap_or_else(|| "An AI tool AgentWarden does not know".to_string()),
                };
                let mut hosts: Vec<&core::HostLog> = a.hosts.iter().collect();
                hosts.sort_by(|x, y| y.last.cmp(&x.last));
                let connected = |h: &&&core::HostLog| h.seen != Seen::Announced;
                json!({
                    "kind": a.kind, "id": a.id, "name": name, "last": a.last, "dropped": a.dropped,
                    "level": if a.kind == AgentKind::Sandbox { "enforced" } else { "observed" },
                    "gone": matches!(sandbox, Some(None)),
                    "totals": {
                        "connections": hosts.iter().filter(connected).map(|h| h.count).sum::<u64>(),
                        "refused": hosts.iter().map(|h| h.refused).sum::<u64>(),
                        "asked": hosts.iter().map(|h| h.asked).sum::<u64>(),
                        "flagged": hosts.iter().filter(|h| h.flag.is_some()).count(),
                    },
                    "hosts": hosts,
                })
            })
            .collect();
        let s = &g.status;
        let every = if s.low { LOOK_EVERY_LOW } else { LOOK_EVERY };
        // A look that hangs inside Windows never comes back to say so. The age of the last
        // one that did tells: several looks overdue is "not watching", whatever it said.
        let overdue = s.last_look_at.map(|t| t.elapsed()).filter(|age| *age > every * 4 + Duration::from_secs(10));
        let why_not = match overdue {
            Some(age) => Some(format!("the last look at this computer's connections was {} seconds ago and the next one has not finished", age.as_secs())),
            None => s.look_error.clone().filter(|_| !s.watching),
        };
        // What the person should know while the page still shows a list: plain sentences.
        let mut problems: Vec<String> = s.problems.iter().map(|p| format!("Part of this computer's list of connections could not be read ({p}). Some connections are not seen.")).collect();
        if let Some(e) = &s.settings_error {
            problems.push(format!("The protection settings could not be read ({e}). AgentWarden keeps using the last settings it could read."));
        }
        if let Some(e) = &s.save_error {
            problems.push(format!("This list could not be saved ({e}). What is new in it would be lost if AgentWarden stopped now."));
        }
        if s.events_waiting > 0 {
            problems.push(format!("{} flagged connections are listed below but not yet in the activity record, which takes at most {MAX_EVENTS_PER_HOUR} of one kind per hour.", s.events_waiting));
        }
        json!({
            "watching": s.watching && overdue.is_none(), "last_look": s.last_look, "why_not": why_not, "every_s": every.as_secs(), "problems": problems,
            "not_attributed": s.not_attributed, "dropped_agents": g.book.dropped_agents, "agents": list,
        })
    }

    fn status(&self) -> Value {
        let g = self.inner.lock().unwrap();
        let s = &g.status;
        json!({
            "started": true, "watching": s.watching, "mode": if s.low { "low" } else { "normal" }, "every_s": (if s.low { LOOK_EVERY_LOW } else { LOOK_EVERY }).as_secs(),
            "looks": s.looks, "last_look": s.last_look, "last_look_age_s": s.last_look_at.map(|t| t.elapsed().as_secs()), "look_ms": s.look_ms, "max_look_ms": s.max_look_ms,
            "rows": s.rows, "attributed": s.attributed, "not_attributed": s.not_attributed, "own": s.own, "own_ports": g.settings.own_ports.len(),
            "errors": s.errors, "last_error": s.last_error, "problems": s.problems,
            "asks_about_private_addresses": g.settings.strict, "guard_settings_error": s.settings_error,
            "questions": s.questions,
            "audit": { "written": s.events_written, "waiting": s.events_waiting, "per_hour_and_kind": MAX_EVENTS_PER_HOUR },
            "list": {
                "agents": g.book.agents.len(), "entries": g.book.agents.iter().map(|a| a.hosts.len()).sum::<usize>(), "saved": s.saved, "save_error": s.save_error,
                "dropped_agents": g.book.dropped_agents, "max_agents": core::MAX_AGENTS, "max_entries_per_agent": core::MAX_HOSTS, "keep_days": core::KEEP_DAYS,
            },
        })
    }
}

/// Asks before a tool outside the sandbox contacts the cloud metadata address, a link-local
/// address, an address written to mislead, AgentWarden's own port, or (strict profile only)
/// a home or company network address.
struct NetAdviser(Arc<Watch>);

impl Adviser for NetAdviser {
    fn name(&self) -> &'static str {
        "netwatch"
    }

    fn advise(&self, app: &AppRef, s: &SessionView, a: &Action, _fixed: &Assessment) -> Option<Advice> {
        // A sandbox has no way out but the proxy, which refuses these addresses itself.
        if s.origin != Origin::Guard {
            return None;
        }
        let (targets, mention) = match &a.kind {
            // A tool's web search arrives as Web with its question as the "address": words
            // are not a computer to contact.
            ActionKind::Web { url } if !url.contains("://") && (url.contains(char::is_whitespace) || !url.contains(['.', ':'])) => return None,
            ActionKind::Web { url } => (core::targets_in_url(url), Mention::Contact),
            ActionKind::Shell { command } => (core::targets_in_text(command), Mention::Named),
            ActionKind::Mcp { arguments, .. } => (core::targets_in_text(arguments), Mention::Named),
            _ => return None,
        };
        if targets.is_empty() {
            return None;
        }
        let c = self.0.before_now(app, &s.tool_id, &targets, mention, !s.lab)?;
        Some(Advice { source: "netwatch", floor: c.floor, reason: c.reason, key: c.key, evidence_seq: vec![] })
    }
}

/// Starts this part's background work and registers its adviser (see `crate::advise`).
/// On a clean shutdown: what was learned since the last save is kept, not lost with the
/// daemon (saves happen at most every `SAVE_EVERY` while it runs).
pub fn save_now() {
    if let Some(w) = current() {
        w.save_now();
    }
}

pub fn start(app: &AppRef) {
    let watch = Arc::new(Watch::load(app));
    *WATCH.write().unwrap() = Some(watch.clone());
    crate::advise::register(Arc::new(NetAdviser(watch.clone())));
    watch.catch_up(app);
    let w = watch.clone();
    crate::follow::spawn(app, "netwatch", move |_, ev| w.sandbox_event(ev));
    let app = app.clone();
    tokio::spawn(async move {
        loop {
            let (w, a) = (watch.clone(), app.clone());
            let _ = tokio::task::spawn_blocking(move || w.look(&a)).await;
            tokio::time::sleep(watch.pause()).await;
        }
    });
}

/// For another part's tests: the adviser alone, without looking at this PC's connections.
#[cfg(test)]
pub fn register_for_test(app: &AppRef) {
    crate::advise::register(Arc::new(NetAdviser(Arc::new(Watch::load(app)))));
}

async fn agents(State(app): State<AppRef>) -> Json<Value> {
    Json(match current() {
        Some(w) => w.agents(&app),
        None => json!({ "watching": false, "last_look": null, "why_not": "the network view has not started", "every_s": LOOK_EVERY.as_secs(), "problems": [], "not_attributed": 0, "dropped_agents": 0, "agents": [] }),
    })
}

async fn status() -> Json<Value> {
    Json(current().map(|w| w.status()).unwrap_or_else(|| json!({ "started": false, "watching": false })))
}

/// Read-only: nothing here changes a setting or stops a program.
pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/network/agents", get(agents)).route("/api/network/status", get(status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use warden_core::guard::Rule;

    fn view(origin: Origin) -> SessionView {
        SessionView { origin, key: "s1".into(), tool_id: "claude-code".into(), cwd: None, project: None, task: None, tainted: false, lab: false }
    }

    fn web(url: &str) -> Action {
        Action { app: "claude-code".into(), session: "x".into(), cwd: None, tool: "WebFetch".into(), kind: ActionKind::Web { url: url.into() } }
    }

    fn shell(command: &str) -> Action {
        Action { app: "claude-code".into(), session: "x".into(), cwd: None, tool: "Bash".into(), kind: ActionKind::Shell { command: command.into() } }
    }

    fn agent<'a>(v: &'a Value, kind: &str, id: &str) -> &'a Value {
        v["agents"].as_array().unwrap().iter().find(|a| a["kind"] == kind && a["id"] == id).unwrap_or_else(|| panic!("no {kind} {id} in {v}"))
    }

    #[test]
    fn the_adviser_only_ever_makes_an_answer_stricter() {
        let app = crate::api::test_app_for("netwatch-advise");
        let watch = Arc::new(Watch::load(&app));
        crate::advise::register(Arc::new(NetAdviser(watch.clone())));
        let never = |_: &str, _: &str| false;
        let mine = |c: &crate::advise::Combined| c.advice.iter().filter(|x| x.source == "netwatch").cloned().collect::<Vec<_>>();
        let fixed = |rule| Assessment { rule, findings: vec![] };

        // An allowed web call to the metadata address becomes one question, with a plain reason.
        let c = crate::advise::advise(&app, &view(Origin::Guard), &web("http://0xA9FEA9FE/latest/meta-data/"), &fixed(Rule::Allow), &never);
        assert!(c.rule >= Rule::Ask);
        let a = mine(&c);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].floor, a[0].key.as_str()), (Rule::Ask, "net:169.254.169.254"));
        assert!(a[0].reason.contains("cloud metadata address"), "{}", a[0].reason);

        // The same in a command and in what is passed to a connected tool.
        for action in [shell("curl -s 169.254.169.254/latest/meta-data/"), Action { kind: ActionKind::Mcp { server: "fetch".into(), tool: "get".into(), arguments: r#"{"url":"http://[fe80::1]/"}"#.into() }, ..web("") }] {
            assert_eq!(mine(&crate::advise::advise(&app, &view(Origin::Guard), &action, &fixed(Rule::Allow), &never)).len(), 1, "{action:?}");
        }

        // Whatever the fixed rules said stays at least as strict, with or without an opinion.
        for rule in [Rule::Allow, Rule::Ask, Rule::Block] {
            for action in [web("http://169.254.169.254/"), web("https://github.com/"), shell("git push origin main"), shell("curl http://localhost:3000/"), Action::default()] {
                let c = crate::advise::advise(&app, &view(Origin::Guard), &action, &fixed(rule), &never);
                assert!(c.rule >= rule, "{action:?} under {rule:?} gave {:?}", c.rule);
                assert!(c.advice.iter().all(|x| x.floor >= Rule::Ask), "an opinion is never 'allow'");
            }
        }
        // Everyday work gets no opinion at all.
        let adviser = NetAdviser(watch.clone());
        for action in [web("https://github.com/rust-lang/rust"), shell("npm install react@18.2.0"), shell("curl http://localhost:3000/"), web("http://192.168.1.1/"), Action::default()] {
            assert_eq!(adviser.advise(&app, &view(Origin::Guard), &action, &fixed(Rule::Allow)), None, "{action:?}");
        }
        // A command only names an address (it may be a word in a message), a web call goes there.
        let named = mine(&crate::advise::advise(&app, &view(Origin::Guard), &shell("curl -s 169.254.169.254/latest/"), &fixed(Rule::Allow), &never));
        assert!(named[0].reason.starts_with("This names the cloud metadata address"), "{}", named[0].reason);
        assert!(a[0].reason.starts_with("This would contact the cloud metadata address"), "{}", a[0].reason);
        // Everyday commands with a port in a variable get no opinion either.
        for cmd in ["curl http://localhost:$PORT/health", "npm install git+ssh://git@github.com:org/repo.git", "cargo test db::add", "truncate -s 2852039166 big.bin"] {
            assert_eq!(adviser.advise(&app, &view(Origin::Guard), &shell(cmd), &fixed(Rule::Allow)), None, "{cmd}");
        }
        // A yes from the person covers that address for the session; another address asks again.
        let yes = |src: &str, key: &str| src == "netwatch" && key == "net:169.254.169.254";
        assert!(mine(&crate::advise::advise(&app, &view(Origin::Guard), &web("http://169.254.169.254/"), &fixed(Rule::Allow), &yes)).is_empty());
        assert_eq!(mine(&crate::advise::advise(&app, &view(Origin::Guard), &web("http://169.254.170.2/"), &fixed(Rule::Allow), &yes)).len(), 1);
        // In a sandbox the proxy enforces this; the adviser stays out of it.
        assert_eq!(adviser.advise(&app, &view(Origin::Sandbox), &web("http://169.254.169.254/"), &fixed(Rule::Allow)), None);

        // What the tool announced is in the list: the question, and the ordinary site by name.
        let v = watch.agents(&app);
        let claude = agent(&v, "tool", "claude-code");
        assert_eq!(claude["level"], "observed");
        let hosts = claude["hosts"].as_array().unwrap();
        let meta: Vec<&Value> = hosts.iter().filter(|h| h["ip"] == "169.254.169.254").collect();
        assert!(meta.iter().all(|h| h["seen"] == "announced" && h["flag"] == "metadata"), "{meta:?}");
        assert!(meta.iter().map(|h| h["asked"].as_u64().unwrap()).sum::<u64>() >= 2);
        assert!(hosts.iter().any(|h| h["host"] == "github.com" && h["seen"] == "announced" && h["flag"].is_null()));
        assert!(!hosts.iter().any(|h| h["host"] == "localhost"), "this computer is not listed");
        assert!(watch.status()["questions"]["metadata"].as_u64().unwrap() >= 3, "how often each reason came up is counted, so a noisy one shows");

        // A yes to one of AgentWarden's own ports is not a yes to another.
        watch.inner.lock().unwrap().settings.own_ports = vec![7878, 50123];
        let own = |cmd: &str, quiet: &dyn Fn(&str, &str) -> bool| mine(&crate::advise::advise(&app, &view(Origin::Guard), &shell(cmd), &fixed(Rule::Allow), quiet));
        let first = own("curl http://127.0.0.1:7878/api/status", &never);
        assert_eq!((first[0].key.as_str(), first[0].reason.as_str()), ("net:own:7878", "This names AgentWarden's own port 7878 on this computer."));
        let yes_7878 = |src: &str, key: &str| src == "netwatch" && key == "net:own:7878";
        assert!(own("curl http://localhost:7878/api/guard/pause", &yes_7878).is_empty());
        assert_eq!(own("curl http://127.0.0.1:50123/v1/messages", &yes_7878).len(), 1);
        let _ = std::fs::remove_dir_all(&app.data);
    }

    #[test]
    fn private_addresses_ask_only_when_the_person_chose_strict() {
        let app = crate::api::test_app_for("netwatch-strict");
        let watch = Watch::load(&app);
        let before = |targets: &[Target]| watch.before("claude-code", targets, Mention::Contact, true);
        let router = vec![Target { host: "192.168.1.1".into(), port: Some(80) }];
        let nas = vec![Target { host: "192.168.1.20".into(), port: Some(445) }];
        assert_eq!(before(&router), None, "casual: quiet");
        // Guard core's settings, not a second read of guard.json.
        let set = |cfg: &str| crate::guard::set_config_for_test(&app, serde_json::from_str(cfg).unwrap());
        set(r#"{"profile":"strict","trusted_sites":["192.168.1.20"]}"#);
        watch.look(&app);
        let c = before(&router).expect("strict: ask");
        assert_eq!((c.flag, c.floor), (Flag::LocalDevice, Rule::Ask));
        assert_eq!(before(&nas), None, "a trusted address is quiet");
        // What is on disk later does not change it: Guard core reads the file once.
        std::fs::write(app.data.join("guard.json"), "{ not json").unwrap();
        watch.look(&app);
        assert!(before(&router).is_some(), "still strict");
        assert!(watch.status()["guard_settings_error"].is_null());

        set(r#"{"profile":"developer"}"#);
        watch.look(&app);
        assert_eq!(before(&router), None, "developer: quiet again");
        // A profile just chosen applies to the next action, without waiting for a look.
        set(r#"{"profile":"strict"}"#);
        assert!(watch.before_now(&app, "claude-code", &router, Mention::Contact, true).is_some(), "strict at once");
        set(r#"{"profile":"developer"}"#);
        assert_eq!(watch.before_now(&app, "claude-code", &router, Mention::Contact, true), None);

        // Settings Guard core could not use are said, and the defaults apply until they are saved.
        let damaged = crate::api::test_app_for("netwatch-damaged");
        std::fs::write(damaged.data.join("guard.json"), "{ not json").unwrap();
        let w = Watch::load(&damaged);
        assert!(w.status()["guard_settings_error"].is_string());
        let problems = w.agents(&damaged)["problems"].to_string();
        assert!(problems.contains("The protection settings could not be read"), "{problems}");
        crate::guard::set_config_for_test(&damaged, serde_json::from_str(r#"{"profile":"strict"}"#).unwrap());
        w.look(&damaged);
        assert!(w.status()["guard_settings_error"].is_null() && !w.agents(&damaged)["problems"].to_string().contains("settings"));
        assert!(w.before("claude-code", &router, Mention::Contact, true).is_some(), "the saved settings are used");
        let _ = std::fs::remove_dir_all(&damaged.data);
        // No settings file at all is not an error: Guard mode was never set up.
        let fresh = crate::api::test_app_for("netwatch-fresh");
        assert!(Watch::load(&fresh).status()["guard_settings_error"].is_null());
        let _ = std::fs::remove_dir_all(&fresh.data);
        assert!(before(&[Target { host: "169.254.169.254".into(), port: None }]).is_some(), "the metadata address asks in every profile");

        // Only a known tool gets a list. Whatever else a hook message claims to be shares one.
        for id in ["<script>alert(1)</script>", "evil-tool-1", "evil-tool-2", ""] {
            watch.before(id, &[Target { host: "example.com".into(), port: None }], Mention::Contact, true);
        }
        let v = watch.agents(&app);
        let ids: Vec<&str> = v["agents"].as_array().unwrap().iter().map(|a| a["id"].as_str().unwrap()).collect();
        assert_eq!(ids.iter().filter(|id| **id != "claude-code").collect::<Vec<_>>(), [&"unknown"], "{ids:?}");
        let _ = std::fs::remove_dir_all(&app.data);
    }

    #[test]
    fn a_sandboxs_connections_and_refusals_are_listed_as_enforced() {
        let app = crate::api::test_app_for("netwatch-sandbox");
        let watch = Watch::load(&app);
        let net = |host: &str, port| warden_core::event::NetInfo { host: host.into(), port, ip: Some("140.82.112.3".into()), protocol: "tcp".into(), bytes_out: None, bytes_in: None };
        let events = [
            Draft::new("network", "network.connect", "proxy").sandbox("sbnet00001").resource("github.com:443").network(net("github.com", 443)),
            Draft::new("network", "network.connect", "proxy").sandbox("sbnet00001").resource("github.com:443").network(net("github.com", 443)),
            Draft::new("network", "network.close", "proxy").sandbox("sbnet00001").resource("github.com:443").network(net("github.com", 443)),
            Draft::new("network", "network.blocked", "proxy").sandbox("sbnet00001").resource("pastebin.com:443").network(net("pastebin.com", 443)).result("blocked").details(json!({ "reason": "not on the allowlist" })),
            Draft::new("network", "network.blocked", "proxy").sandbox("sbnet00001").resource("<img src=x>:443").result("blocked").details(json!({ "reason": "x" })),
            Draft::new("network", "network.connect", "proxy").sandbox("sbnet00001").resource("down.example:443").network(net("down.example", 443)).result("error"),
            Draft::new("dns", "dns.resolve", "proxy").sandbox("sbnet00001").resource("github.com"),
            Draft::new("network", "network.connect", "proxy").resource("nosandbox.example:443").network(net("nosandbox.example", 443)),
        ];
        let recorded: Vec<Event> = events.into_iter().map(|d| app.record(d)).collect();
        recorded.iter().for_each(|ev| watch.sandbox_event(ev));
        let check = |watch: &Watch, why: &str| {
            let v = watch.agents(&app);
            let sb = agent(&v, "sandbox", "sbnet00001");
            assert_eq!((sb["level"].as_str(), sb["gone"].as_bool()), (Some("enforced"), Some(true)), "{why}");
            assert_eq!(sb["totals"], json!({ "connections": 2, "refused": 2, "asked": 0, "flagged": 0 }), "{why}");
            let hosts = sb["hosts"].as_array().unwrap();
            assert_eq!(hosts.len(), 3, "{why}: {hosts:?}");
            let refused = hosts.iter().find(|h| h["host"] == "pastebin.com").unwrap();
            assert_eq!((refused["refused"].as_u64(), refused["reason"].as_str(), refused["seen"].as_str()), (Some(1), Some("not on the allowlist"), Some("proxy")), "{why}");
            // A name that is not fit to keep is counted without the name, not left out.
            let unnamed = hosts.iter().find(|h| h["host"].is_null()).unwrap();
            assert_eq!((unnamed["refused"].as_u64(), unnamed["port"].as_u64()), (Some(1), Some(443)), "{why}");
            assert_eq!(v["agents"].as_array().unwrap().len(), 1, "{why}: records without a sandbox are not the proxy's");
        };
        check(&watch, "live");
        // The same records again (the job that delivers them was restarted) are not counted twice.
        recorded.iter().for_each(|ev| watch.sandbox_event(ev));
        check(&watch, "delivered twice");

        // AgentWarden stops before the list was saved (a crash, a power cut). The job that
        // delivers the records has its own saved position and would not deliver them again:
        // the list's own position decides, so they are read again from the audit log.
        assert!(!watch.file.exists());
        let after_crash = Watch::load(&app);
        assert!(after_crash.agents(&app)["agents"].as_array().unwrap().is_empty());
        after_crash.catch_up(&app);
        check(&after_crash, "read again after a crash");
        // Saved this time. After the next start nothing is read twice, and what is new is read.
        after_crash.look(&app);
        assert!(after_crash.file.is_file());
        let newer = app.record(Draft::new("network", "network.blocked", "proxy").sandbox("sbnet00002").resource("example.org:443").network(net("example.org", 443)).result("blocked").details(json!({ "reason": "not on the allowlist" })));
        let restarted = Watch::load(&app);
        restarted.catch_up(&app);
        recorded.iter().chain([&newer]).for_each(|ev| restarted.sandbox_event(ev));
        let v = restarted.agents(&app);
        assert_eq!(agent(&v, "sandbox", "sbnet00001")["totals"]["refused"], 2);
        assert_eq!(agent(&v, "sandbox", "sbnet00002")["totals"]["refused"], 1);
        // (That look was a real one, so AI tools running on this PC may be in the list too.)
        let watch = restarted;
        let sandboxes = |watch: &Watch| watch.agents(&app)["agents"].as_array().unwrap().iter().filter(|a| a["kind"] == "sandbox").count();
        assert_eq!(sandboxes(&watch), 2);
        // A security test's sandbox is not the person's agent.
        crate::testlab::mark_lab_for_test("sbnetlab01");
        watch.sandbox_event(&app.record(Draft::new("network", "network.connect", "proxy").sandbox("sbnetlab01").resource("example.com:443").network(net("example.com", 443))));
        assert_eq!(sandboxes(&watch), 2);
        let _ = std::fs::remove_dir_all(&app.data);
    }

    /// A snapshot in which a program named like an AI tool has the given connections open.
    fn snapshot_of(image: &str, remotes: &[(&str, u16)]) -> Snapshot {
        let procs = vec![core::Proc { pid: 4242, parent: 4, image: image.into(), created: Some(100), path: None }];
        let conns = remotes.iter().enumerate().map(|(i, (ip, port))| core::Conn { pid: 4242, state: 5, local_port: 40000 + i as u16, remote: ip.parse().unwrap(), remote_port: *port }).collect();
        Snapshot { procs, conns, problems: vec![] }
    }

    /// This part's audit records, oldest first.
    fn records(app: &AppRef) -> Vec<Event> {
        let mut evs = app.audit.query(&Filter { category: Some("netwatch".into()), ..Default::default() });
        evs.reverse();
        evs
    }

    #[test]
    fn a_flood_of_lesser_flags_cannot_keep_a_metadata_connection_out_of_the_audit_log() {
        let app = crate::api::test_app_for("netwatch-cap");
        let watch = Watch::load(&app);
        let take_in = |snap: Snapshot| watch.take_in(&app, Ok(snap), Ok((false, vec![])), Instant::now());
        let count = |flag: &str| records(&app).iter().filter(|e| e.action == "netwatch.flagged" && e.details["flag"] == flag).count();

        // 25 link-local addresses at once, as a hijacked agent could open them to use up the limit.
        let many: Vec<String> = (1..=25).map(|i| format!("169.254.77.{i}")).collect();
        let flood: Vec<(&str, u16)> = many.iter().map(|ip| (ip.as_str(), 9)).collect();
        take_in(snapshot_of("gemini.exe", &flood));
        assert_eq!(count("link_local") as u32, MAX_EVENTS_PER_HOUR);
        let limits: Vec<Event> = records(&app).into_iter().filter(|e| e.action == "netwatch.limit").collect();
        assert_eq!(limits.len(), 1, "said once that more happened than was written down");
        assert_eq!(limits[0].details["flag"], "link_local");
        assert!(warden_core::humanize::describe(&limits[0]).summary.contains("Connections page"));
        let st = watch.status();
        assert_eq!((st["audit"]["written"].as_u64(), st["audit"]["waiting"].as_u64()), (Some(20), Some(5)), "{st}");
        assert!(watch.agents(&app)["problems"].to_string().contains("5 flagged connections"));

        // Then the one that matters. It has its own room and is written.
        let with_metadata: Vec<(&str, u16)> = flood.iter().copied().chain([("169.254.170.2", 80)]).collect();
        take_in(snapshot_of("gemini.exe", &with_metadata));
        assert_eq!((count("metadata"), count("link_local") as u32), (1, MAX_EVENTS_PER_HOUR));
        let meta = records(&app).into_iter().find(|e| e.details["flag"] == "metadata").unwrap();
        assert_eq!((meta.severity, meta.details["ip"].as_str(), meta.details["tool_id"].as_str()), (Severity::Medium, Some("169.254.170.2"), Some("gemini")));
        // And it is written once, however often it is seen.
        take_in(snapshot_of("gemini.exe", &with_metadata));
        assert_eq!(count("metadata"), 1);
        assert_eq!(records(&app).iter().filter(|e| e.action == "netwatch.limit").count(), 1);

        // What was held back is not marked as reported: it is written once the hour is over.
        let held = |watch: &Watch| watch.agents(&app)["agents"][0]["hosts"].as_array().unwrap().iter().filter(|h| h["flag"] == "link_local" && h["reported"].is_null()).count();
        assert_eq!(held(&watch), 5);
        watch.inner.lock().unwrap().hour.1.clear();
        take_in(snapshot_of("gemini.exe", &with_metadata));
        assert_eq!((count("link_local"), held(&watch), count("metadata")), (25, 0, 1));
        assert_eq!(watch.status()["audit"]["waiting"], 0);

        // The limit itself: 20 of a kind, the 21st is said once, a new hour starts again.
        let mut g = watch.inner.lock().unwrap();
        g.hour = (Instant::now(), HashMap::new());
        let got: Vec<Limit> = (0..23).map(|_| g.limit(Flag::OwnPort)).collect();
        assert!(got[..20].iter().all(|l| *l == Limit::Under) && got[20] == Limit::Reached && got[21..].iter().all(|l| *l == Limit::Over), "{got:?}");
        assert_eq!(g.limit(Flag::Metadata), Limit::Under, "each kind has its own count");
        if let Some(an_hour_ago) = Instant::now().checked_sub(Duration::from_secs(3601)) {
            g.hour.0 = an_hour_ago;
            assert_eq!(g.limit(Flag::OwnPort), Limit::Under);
        }
        drop(g);
        let _ = std::fs::remove_dir_all(&app.data);
    }

    #[test]
    fn the_page_is_told_when_the_watcher_is_blind_or_stuck() {
        let app = crate::api::test_app_for("netwatch-blind");
        let mut watch = Watch::load(&app);
        let ok = || Ok((false, vec![]));
        // Nothing could be read: not watching, with the reason.
        watch.take_in(&app, Err(anyhow::anyhow!("the list of running programs could not be read")), ok(), Instant::now());
        let v = watch.agents(&app);
        assert_eq!((v["watching"].as_bool(), v["why_not"].as_str()), (Some(false), Some("the list of running programs could not be read")));
        watch.take_in(&app, Ok(Snapshot { procs: vec![], ..snapshot_of("codex.exe", &[("169.254.169.254", 80)]) }), ok(), Instant::now());
        let v = watch.agents(&app);
        assert_eq!((v["watching"].as_bool(), v["why_not"].as_str(), v["agents"].as_array().map(Vec::len)), (Some(false), Some("the list of running programs came back empty"), Some(0)));
        // Half could be read (say the IPv6 table failed): still watching, and the page says what is missing.
        let mut half = snapshot_of("codex.exe", &[("140.82.112.3", 443)]);
        half.problems = vec!["IPv6 connections: error 5".into()];
        watch.take_in(&app, Ok(half), ok(), Instant::now());
        let v = watch.agents(&app);
        assert_eq!((v["watching"].as_bool(), v["why_not"].is_null(), v["every_s"].as_u64()), (Some(true), true, Some(3)));
        assert!(v["problems"][0].as_str().unwrap().contains("IPv6 connections: error 5"), "{v}");
        watch.take_in(&app, Ok(snapshot_of("codex.exe", &[("140.82.112.3", 443)])), ok(), Instant::now());
        assert_eq!(watch.agents(&app)["problems"], json!([]));

        // The list cannot be saved (here: its folder is a file). The page says so until it works again.
        let good = std::mem::replace(&mut watch.file, app.data.join("audit").join("audit.jsonl").join("connections.json"));
        watch.inner.lock().unwrap().last_save = None;
        watch.take_in(&app, Ok(snapshot_of("codex.exe", &[("140.82.112.4", 443)])), ok(), Instant::now());
        assert!(watch.agents(&app)["problems"].to_string().contains("could not be saved"), "{}", watch.agents(&app)["problems"]);
        assert!(watch.status()["list"]["save_error"].is_string());
        watch.file = good;
        watch.inner.lock().unwrap().last_save = None;
        watch.take_in(&app, Ok(snapshot_of("codex.exe", &[("140.82.112.4", 443)])), ok(), Instant::now());
        assert_eq!(watch.agents(&app)["problems"], json!([]));
        assert!(watch.file.is_file());
        // What came after the last save is written at a clean shutdown, not only every SAVE_EVERY.
        watch.take_in(&app, Ok(snapshot_of("codex.exe", &[("140.82.112.5", 443)])), ok(), Instant::now());
        assert!(!std::fs::read_to_string(&watch.file).unwrap().contains("140.82.112.5"), "not saved yet");
        watch.save_now();
        assert!(std::fs::read_to_string(&watch.file).unwrap().contains("140.82.112.5"));

        // A look that never comes back cannot say so itself. The age of the last one tells.
        if let Some(long_ago) = Instant::now().checked_sub(Duration::from_secs(120)) {
            watch.inner.lock().unwrap().status.last_look_at = Some(long_ago);
            let v = watch.agents(&app);
            assert_eq!(v["watching"], false);
            assert!(v["why_not"].as_str().unwrap().contains("seconds ago"), "{v}");
        }
        let _ = std::fs::remove_dir_all(&app.data);
    }

    #[tokio::test]
    async fn the_routes_only_read_and_need_the_sign_in() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;
        let app = crate::api::test_app_for("netwatch-routes");
        let r = crate::api::router(app.clone());
        let send = |method: &'static str, uri: &'static str, auth: Option<String>| {
            let r = r.clone();
            async move {
                let mut b = Request::builder().method(method).uri(uri).header("host", "127.0.0.1:7902").header("x-warden", "1");
                if let Some(a) = auth {
                    b = b.header("authorization", a);
                }
                let res = r.oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
                let status = res.status();
                let body = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
                (status, serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null))
            }
        };
        let user = || Some(format!("Bearer {}", app.tokens.user));
        for uri in ["/api/network/agents", "/api/network/status"] {
            assert_eq!(send("GET", uri, None).await.0, StatusCode::UNAUTHORIZED, "{uri}");
            assert_eq!(send("GET", uri, Some(format!("Bearer {}", app.tokens.guard))).await.0, StatusCode::FORBIDDEN, "the hook program's token: {uri}");
            assert_eq!(send("GET", uri, user()).await.0, StatusCode::OK, "{uri}");
            // There is nothing to change here, for anyone.
            for method in ["POST", "PUT", "DELETE"] {
                assert_eq!(send(method, uri, user()).await.0, StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
            }
        }
        let (_, v) = send("GET", "/api/network/agents", user()).await;
        assert!(v["agents"].is_array() && v["watching"].is_boolean(), "{v}");
        let _ = std::fs::remove_dir_all(&app.data);
    }

    #[test]
    fn the_list_survives_a_restart_and_a_damaged_file() {
        let app = crate::api::test_app_for("netwatch-file");
        let watch = Watch::load(&app);
        watch.before("codex", &[Target { host: "example.com".into(), port: Some(443) }], Mention::Contact, true);
        watch.look(&app);
        assert!(watch.file.is_file(), "written after a look");
        assert!(watch.status()["list"]["saved"].is_string());
        let again = Watch::load(&app);
        assert!(agent(&again.agents(&app), "tool", "codex")["hosts"].as_array().unwrap().iter().any(|h| h["host"] == "example.com"));
        std::fs::write(&watch.file, b"{ \"agents\": [ {").unwrap();
        let fresh = Watch::load(&app);
        assert!(fresh.agents(&app)["agents"].as_array().unwrap().is_empty(), "a damaged list starts afresh");
        let evs = app.audit.query(&Filter { category: Some("health".into()), ..Default::default() });
        assert!(evs.iter().any(|e| e.action == "health.file_damaged"), "and the person is told");
        let _ = std::fs::remove_dir_all(&app.data);
    }

    /// Not a test of its own: the second half of the test below. Started as a copy of this
    /// test program under another file name, it opens one connection and waits to be stopped.
    #[test]
    fn helper_child() {
        let Ok(port) = std::env::var("AW_NETWATCH_HELPER_PORT") else { return };
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>().unwrap())).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(300)));
        // Ends when the test closes the connection or stops this process.
        let _ = std::io::Read::read(&mut s, &mut [0u8; 1]);
    }

    /// Waits for `ready` to return something, looking again every 200 ms. Generous, because
    /// this PC may be compiling ten other things at the same time.
    #[cfg(windows)]
    fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(v) = ready() {
                return v;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_real_connection_appears_with_the_program_that_made_it() {
        use std::collections::HashMap;
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        struct Helper(std::process::Child);
        impl Drop for Helper {
            fn drop(&mut self) {
                // Only ever the process this test started, through its own handle.
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let app = crate::api::test_app_for("netwatch-real");
        let scratch = app.data.join("helpers");
        std::fs::create_dir_all(&scratch).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let me = std::process::id();

        // The helper is this test program under two names: a known AI tool's, and another.
        let start = |name: &str| {
            let exe = scratch.join(name);
            let this = std::env::current_exe().unwrap();
            if std::fs::hard_link(&this, &exe).is_err() {
                std::fs::copy(&this, &exe).unwrap();
            }
            let child = std::process::Command::new(&exe)
                .args(["--exact", "netwatch::tests::helper_child", "--test-threads=1"])
                .env("AW_NETWATCH_HELPER_PORT", port.to_string())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .unwrap();
            Helper(child)
        };
        let named_like_a_tool = start("claude.exe");
        let named_otherwise = start("aw-helper.exe");
        let (tool_pid, other_pid) = (named_like_a_tool.0.id(), named_otherwise.0.id());

        // 1. Windows shows an ordinary user both connections with the right process ids.
        let snap = wait_for("both helpers' connections in the TCP table", || {
            let snap = warden_platform::netstat::snapshot().ok()?;
            let has = |pid| snap.conns.iter().any(|c| c.pid == pid && c.remote_port == port && c.remote.is_loopback() && c.state != core::STATE_LISTEN);
            (has(tool_pid) && has(other_pid)).then_some(snap)
        });
        assert!(snap.conns.iter().any(|c| c.pid == me && c.state == core::STATE_LISTEN && c.local_port == port), "and this test's listener");
        let procs: HashMap<u32, &core::Proc> = snap.procs.iter().map(|p| (p.pid, p)).collect();
        assert_eq!(procs[&tool_pid].image.to_ascii_lowercase(), "claude.exe");
        assert_eq!(procs[&other_pid].image.to_ascii_lowercase(), "aw-helper.exe");
        assert_eq!((procs[&tool_pid].parent, procs[&other_pid].parent), (me, me), "both were started by this test");
        assert!(procs[&tool_pid].created.is_some() && procs[&other_pid].created.is_some() && procs[&me].created.is_some());

        // 2. The program with an AI tool's file name is that tool.
        let owner = core::owner(&procs, tool_pid).expect("attributed");
        assert_eq!((owner.tool.id, owner.tool_pid), ("claude-code", tool_pid));

        // 3. The same program under another name is not, unless this test is itself run by
        // an AI tool (it is when Claude Code runs the build): then the walk up the process
        // tree finds that real tool, the same one for the helper as for this test.
        let above_me = core::owner(&procs, me);
        assert_eq!(core::owner(&procs, other_pid), above_me, "the other name adds nothing");
        if let Some(real) = &above_me {
            eprintln!("this test runs under {} (pid {}); the helper named otherwise is correctly attributed to it", real.tool.name, real.tool_pid);
        }
        // With this test's own ancestors left out, as for a program nobody's AI tool started:
        let mut ancestors = std::collections::HashSet::new();
        let mut at = me;
        while let Some(p) = procs.get(&at).filter(|p| ancestors.insert(p.parent)) {
            at = p.parent;
        }
        let plain: HashMap<u32, &core::Proc> = snap.procs.iter().filter(|p| !ancestors.contains(&p.pid)).map(|p| (p.pid, p)).collect();
        assert_eq!(core::owner(&plain, other_pid), None, "not attributed");
        assert_eq!(core::owner(&plain, tool_pid).map(|o| o.tool_pid), Some(tool_pid), "still attributed by its own name");

        // 4. The watcher itself: one look lists the connection under the tool, flags it (the
        // listener belongs to this process, which here stands for the daemon, so it is "own
        // port"), and writes exactly one audit record for it.
        let watch = Watch::load(&app);
        watch.look(&app);
        let st = watch.status();
        assert_eq!(st["watching"], true, "{st}");
        assert!(st["rows"].as_u64().unwrap() >= 2 && st["own_ports"].as_u64().unwrap() >= 1, "{st}");
        let v = watch.agents(&app);
        let hosts = agent(&v, "tool", "claude-code")["hosts"].as_array().unwrap();
        let row = hosts.iter().find(|h| h["port"] == port && h["program"] == "claude.exe").unwrap_or_else(|| panic!("the helper's connection is listed: {hosts:?}"));
        assert_eq!((row["seen"].as_str(), row["ip"].as_str(), row["flag"].as_str(), row["count"].as_u64()), (Some("watched"), Some("127.0.0.1"), Some("own_port"), Some(1)));
        let flagged = |app: &AppRef| records(app).into_iter().filter(|e| e.details["port"] == port && e.details["pid"] == tool_pid).collect::<Vec<_>>();
        let evs = flagged(&app);
        assert_eq!(evs.len(), 1, "{evs:?}");
        assert_eq!((evs[0].action.as_str(), evs[0].details["flag"].as_str(), evs[0].details["program"].as_str(), evs[0].details["tool_id"].as_str()), ("netwatch.flagged", Some("own_port"), Some("claude.exe"), Some("claude-code")));
        assert!(warden_core::humanize::describe(&evs[0]).summary.contains("AgentWarden's own port"), "{}", warden_core::humanize::describe(&evs[0]).summary);
        // The same open connection is not counted or recorded a second time.
        watch.look(&app);
        assert_eq!(flagged(&app).len(), 1);
        let v = watch.agents(&app);
        assert_eq!(agent(&v, "tool", "claude-code")["hosts"].as_array().unwrap().iter().find(|h| h["port"] == port && h["program"] == "claude.exe").unwrap()["count"], 1);
        // The adviser now knows the port and asks before a tool would contact it.
        let c = watch.before("claude-code", &core::targets_in_text(&format!("curl 127.1:{port}/api/status")), Mention::Named, true).expect("asks");
        assert_eq!((c.flag, c.key), (Flag::OwnPort, format!("net:own:{port}")));

        // 5. Stop the helpers (by the handles of the processes this test started) and see them go.
        drop(named_like_a_tool);
        drop(named_otherwise);
        wait_for("the helpers' connections to close", || {
            let snap = warden_platform::netstat::snapshot().ok()?;
            (!snap.conns.iter().any(|c| (c.pid == tool_pid || c.pid == other_pid) && c.remote_port == port && (3..=8).contains(&c.state))).then_some(())
        });
        drop(listener);
        let _ = std::fs::remove_dir_all(&app.data);
    }
}
