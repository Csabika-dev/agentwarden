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
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use warden_core::event::{Draft, Event, Severity};
use warden_core::guard::{Action, ActionKind, Assessment, GuardConfig};
use warden_core::netwatch::{self as core, AgentKind, Book, Concern, Flag, Flagged, Place, Seen, Settings, Sight, Target, What};

use crate::advise::{Advice, Adviser, Origin, SessionView};
use crate::state::AppRef;

/// How often the connection table is read.
const LOOK_EVERY: Duration = Duration::from_secs(3);
/// And how often when reading it turned out to be slow on this PC.
const LOOK_EVERY_LOW: Duration = Duration::from_secs(15);
const SLOW_LOOK: Duration = Duration::from_millis(250);
/// The list is written to disk at most this often.
const SAVE_EVERY: Duration = Duration::from_secs(30);
/// Flagged connections written to the audit log per hour, at most. The rest are counted.
const MAX_EVENTS_PER_HOUR: u32 = 20;
/// Sites remembered from one action, at most.
const MAX_ANNOUNCED: usize = 8;

#[derive(Default)]
struct Status {
    /// The last look at the connection table worked.
    watching: bool,
    low: bool,
    looks: u64,
    last_look: Option<String>,
    look_ms: u64,
    max_look_ms: u64,
    slow_in_a_row: u32,
    fast_in_a_row: u32,
    rows: usize,
    attributed: usize,
    not_attributed: usize,
    errors: u64,
    last_error: Option<String>,
    /// Parts of the table that could not be read at the last look.
    problems: Vec<String>,
    events_written: u64,
    events_held_back: u64,
    saved: Option<String>,
}

struct Inner {
    book: Book,
    dirty: bool,
    last_save: Option<Instant>,
    settings: Settings,
    live: HashSet<core::LiveKey>,
    status: Status,
    /// Start of the current hour and the audit records written in it.
    hour: (Instant, u32),
}

impl Inner {
    fn may_record(&mut self) -> bool {
        if self.hour.0.elapsed() >= Duration::from_secs(3600) {
            self.hour = (Instant::now(), 0);
        }
        if self.hour.1 >= MAX_EVENTS_PER_HOUR {
            self.status.events_held_back += 1;
            return false;
        }
        self.hour.1 += 1;
        self.status.events_written += 1;
        true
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

/// The strict profile and the trusted sites, from Guard mode's settings file. Missing or
/// unreadable: the defaults, which only ever means fewer questions about private addresses,
/// never about metadata or link-local ones.
fn guard_settings(data: &Path) -> (bool, Vec<String>) {
    let cfg: GuardConfig = std::fs::read_to_string(data.join("guard.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    (cfg.profile == "strict", cfg.trusted_sites)
}

/// An integration id fit to keep: a known tool's, or at least one that looks like an id.
fn tool_id(id: &str) -> &str {
    if core::tool_by_id(id).is_some() || (!id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')) {
        id
    } else {
        "unknown"
    }
}

impl Watch {
    fn load(app: &AppRef) -> Watch {
        let file = app.data.join("netwatch").join("connections.json");
        let mut book: Book = crate::follow::load(app, &file);
        book.prune(&warden_core::now_rfc3339());
        let own_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().to_ascii_lowercase())).unwrap_or_default();
        let (strict, trusted) = guard_settings(&app.data);
        let inner = Inner { book, dirty: false, last_save: None, settings: Settings { strict, trusted, own_ports: vec![] }, live: HashSet::new(), status: Status::default(), hour: (Instant::now(), 0) };
        Watch { file, me: std::process::id(), own_dir, inner: Mutex::new(inner) }
    }

    /// One look at the computer. Runs on a blocking thread: it reads the connection table,
    /// the process list and two small files.
    fn look(&self, app: &AppRef) {
        let started = Instant::now();
        let (strict, trusted) = guard_settings(&app.data);
        let snap = warden_platform::netstat::snapshot();
        let now = warden_core::now_rfc3339();
        let (due, to_save) = {
            let mut guard = self.inner.lock().unwrap();
            let g = &mut *guard;
            g.settings.strict = strict;
            g.settings.trusted = trusted;
            g.status.looks += 1;
            g.status.last_look = Some(now.clone());
            let mut due: Vec<Flagged> = vec![];
            match snap {
                Ok(snap) => {
                    let tick = core::fold(&snap, self.me, &self.own_dir, &mut g.live, &mut g.book, &now);
                    g.dirty |= tick.added > 0;
                    g.settings.own_ports = tick.own_ports;
                    g.status.watching = true;
                    g.status.rows = tick.rows;
                    g.status.attributed = tick.attributed;
                    g.status.not_attributed = tick.not_attributed;
                    g.status.problems = snap.problems;
                    for f in tick.flagged {
                        if g.may_record() {
                            due.push(f);
                        }
                    }
                }
                Err(e) => {
                    g.status.watching = false;
                    g.status.errors += 1;
                    g.status.last_error = Some(format!("{e:#}"));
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
            (due, to_save)
        };
        // Disk and the audit log only after the lock is released: the adviser takes it while an AI tool waits.
        if let Some(book) = to_save {
            let saved = crate::follow::save(&self.file, &book);
            let mut g = self.inner.lock().unwrap();
            match saved {
                Ok(()) => g.status.saved = Some(now),
                Err(e) => {
                    g.dirty = true;
                    g.status.errors += 1;
                    g.status.last_error = Some(format!("the list could not be saved: {e:#}"));
                }
            }
        }
        for f in due {
            let severity = if matches!(f.flag, Flag::Metadata | Flag::OwnPort) { Severity::Medium } else { Severity::Low };
            app.record(Draft::new("netwatch", "netwatch.flagged", "daemon").resource(format!("{}:{}", f.ip, f.port)).severity(severity).details(json!({
                "tool_id": f.tool.id, "tool": f.tool.name, "program": f.program, "pid": f.pid, "ip": f.ip.to_string(), "port": f.port, "flag": f.flag.id(),
            })));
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
        let Some(host) = core::clean_host(&host) else { return };
        let mut g = self.inner.lock().unwrap();
        g.book.note(AgentKind::Sandbox, sandbox, Sight { seen: Seen::Proxy, host: Some(host), ip: None, port, program: None, flag: None, what }, &ev.ts);
        g.dirty = true;
    }

    /// Before an action of a tool outside the sandbox: remembers the sites it names and says
    /// whether the person should be asked first. Memory only.
    fn before(&self, tool: &str, targets: &[Target]) -> Option<Concern> {
        let now = warden_core::now_rfc3339();
        let tool = tool_id(tool);
        let mut g = self.inner.lock().unwrap();
        let concern = core::concern(targets, &g.settings);
        if let Some(c) = &concern {
            let sight = Sight { seen: Seen::Announced, host: core::clean_host(&c.host), ip: c.ip.map(|ip| ip.to_string()), port: None, program: None, flag: Some(c.flag), what: What::Asked };
            g.book.note(AgentKind::Tool, tool, sight, &now);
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
                    None => core::tool_by_id(&a.id).map(|t| t.name.to_string()).unwrap_or_else(|| a.id.clone()),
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
        json!({
            "watching": g.status.watching, "last_look": g.status.last_look, "why_not": if g.status.watching { None } else { g.status.last_error.clone() },
            "not_attributed": g.status.not_attributed, "agents": list,
        })
    }

    fn status(&self) -> Value {
        let g = self.inner.lock().unwrap();
        let s = &g.status;
        json!({
            "started": true, "watching": s.watching, "mode": if s.low { "low" } else { "normal" }, "every_s": (if s.low { LOOK_EVERY_LOW } else { LOOK_EVERY }).as_secs(),
            "looks": s.looks, "last_look": s.last_look, "look_ms": s.look_ms, "max_look_ms": s.max_look_ms,
            "rows": s.rows, "attributed": s.attributed, "not_attributed": s.not_attributed, "own_ports": g.settings.own_ports.len(),
            "errors": s.errors, "last_error": s.last_error, "problems": s.problems,
            "asks_about_private_addresses": g.settings.strict,
            "audit": { "written": s.events_written, "held_back": s.events_held_back, "per_hour": MAX_EVENTS_PER_HOUR },
            "list": {
                "agents": g.book.agents.len(), "entries": g.book.agents.iter().map(|a| a.hosts.len()).sum::<usize>(), "saved": s.saved,
                "max_agents": core::MAX_AGENTS, "max_entries_per_agent": core::MAX_HOSTS, "keep_days": core::KEEP_DAYS,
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

    fn advise(&self, _app: &AppRef, s: &SessionView, a: &Action, _fixed: &Assessment) -> Option<Advice> {
        // A sandbox has no way out but the proxy, which refuses these addresses itself.
        if s.origin != Origin::Guard {
            return None;
        }
        let targets = match &a.kind {
            ActionKind::Web { url } => core::targets_in_url(url),
            ActionKind::Shell { command } => core::targets_in_text(command),
            ActionKind::Mcp { arguments, .. } => core::targets_in_text(arguments),
            _ => return None,
        };
        if targets.is_empty() {
            return None;
        }
        let c = self.0.before(&s.tool_id, &targets)?;
        Some(Advice { source: "netwatch", floor: c.floor, reason: c.reason, key: c.key, evidence_seq: vec![] })
    }
}

/// Starts this part's background work and registers its adviser (see `crate::advise`).
pub fn start(app: &AppRef) {
    let watch = Arc::new(Watch::load(app));
    *WATCH.write().unwrap() = Some(watch.clone());
    crate::advise::register(Arc::new(NetAdviser(watch.clone())));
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

async fn agents(State(app): State<AppRef>) -> Json<Value> {
    Json(match current() {
        Some(w) => w.agents(&app),
        None => json!({ "watching": false, "last_look": null, "why_not": "The network view has not started.", "not_attributed": 0, "agents": [] }),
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
        let _ = std::fs::remove_dir_all(&app.data);
    }

    #[test]
    fn private_addresses_ask_only_when_the_person_chose_strict() {
        let app = crate::api::test_app_for("netwatch-strict");
        let watch = Watch::load(&app);
        let router = vec![Target { host: "192.168.1.1".into(), port: Some(80) }];
        let nas = vec![Target { host: "192.168.1.20".into(), port: Some(445) }];
        assert_eq!(watch.before("claude-code", &router), None, "casual: quiet");
        std::fs::write(app.data.join("guard.json"), r#"{"profile":"strict","trusted_sites":["192.168.1.20"]}"#).unwrap();
        watch.look(&app);
        let c = watch.before("claude-code", &router).expect("strict: ask");
        assert_eq!((c.flag, c.floor), (Flag::LocalDevice, Rule::Ask));
        assert_eq!(watch.before("claude-code", &nas), None, "a trusted address is quiet");
        std::fs::write(app.data.join("guard.json"), r#"{"profile":"developer"}"#).unwrap();
        watch.look(&app);
        assert_eq!(watch.before("claude-code", &router), None, "developer: quiet again");
        // A damaged settings file means the defaults, never an error.
        std::fs::write(app.data.join("guard.json"), "{ not json").unwrap();
        watch.look(&app);
        assert_eq!(watch.before("claude-code", &router), None);
        assert!(watch.before("claude-code", &[Target { host: "169.254.169.254".into(), port: None }]).is_some(), "the metadata address asks in every profile");
        // An id that is not one is not kept as written.
        watch.before("<script>alert(1)</script>", &[Target { host: "example.com".into(), port: None }]);
        assert!(watch.agents(&app)["agents"].as_array().unwrap().iter().any(|a| a["id"] == "unknown"));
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
        for d in events {
            watch.sandbox_event(&app.record(d));
        }
        let v = watch.agents(&app);
        let sb = agent(&v, "sandbox", "sbnet00001");
        assert_eq!((sb["level"].as_str(), sb["gone"].as_bool()), (Some("enforced"), Some(true)));
        assert_eq!(sb["totals"], json!({ "connections": 2, "refused": 1, "asked": 0, "flagged": 0 }));
        let hosts = sb["hosts"].as_array().unwrap();
        assert_eq!(hosts.len(), 2, "{hosts:?}");
        let refused = hosts.iter().find(|h| h["host"] == "pastebin.com").unwrap();
        assert_eq!((refused["refused"].as_u64(), refused["reason"].as_str(), refused["seen"].as_str()), (Some(1), Some("not on the allowlist"), Some("proxy")));
        assert_eq!(v["agents"].as_array().unwrap().len(), 1, "records without a sandbox are not the proxy's");
        // A security test's sandbox is not the person's agent.
        crate::testlab::mark_lab_for_test("sbnetlab01");
        watch.sandbox_event(&app.record(Draft::new("network", "network.connect", "proxy").sandbox("sbnetlab01").resource("example.com:443").network(net("example.com", 443))));
        assert_eq!(watch.agents(&app)["agents"].as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&app.data);
    }

    #[test]
    fn the_audit_log_gets_a_bounded_number_of_records() {
        let app = crate::api::test_app_for("netwatch-cap");
        let watch = Watch::load(&app);
        let mut g = watch.inner.lock().unwrap();
        let written = (0..100).filter(|_| g.may_record()).count();
        assert_eq!(written as u32, MAX_EVENTS_PER_HOUR);
        assert_eq!((g.status.events_written, g.status.events_held_back), (MAX_EVENTS_PER_HOUR as u64, 100 - MAX_EVENTS_PER_HOUR as u64));
        // A new hour starts a new count.
        g.hour.0 = Instant::now().checked_sub(Duration::from_secs(3601)).unwrap_or_else(Instant::now);
        if g.hour.0.elapsed() >= Duration::from_secs(3600) {
            assert!(g.may_record());
        }
        drop(g);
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
        watch.before("codex", &[Target { host: "example.com".into(), port: Some(443) }]);
        watch.look(&app);
        assert!(watch.file.is_file(), "written after a look");
        assert!(watch.status()["list"]["saved"].is_string());
        let again = Watch::load(&app);
        assert!(agent(&again.agents(&app), "tool", "codex")["hosts"].as_array().unwrap().iter().any(|h| h["host"] == "example.com"));
        std::fs::write(&watch.file, b"{ \"agents\": [ {").unwrap();
        let fresh = Watch::load(&app);
        assert!(fresh.agents(&app)["agents"].as_array().unwrap().is_empty(), "a damaged list starts afresh");
        let evs = app.audit.query(&warden_core::audit::Filter { category: Some("health".into()), ..Default::default() });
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
        let mut ancestors = HashSet::new();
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
        let flagged = |app: &AppRef| app.audit.query(&warden_core::audit::Filter { category: Some("netwatch".into()), ..Default::default() }).into_iter().filter(|e| e.details["port"] == port && e.details["pid"] == tool_pid).collect::<Vec<_>>();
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
        assert_eq!(watch.before("claude-code", &core::targets_in_text(&format!("curl http://127.0.0.1:{port}/api/status"))).map(|c| c.flag), Some(Flag::OwnPort));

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
