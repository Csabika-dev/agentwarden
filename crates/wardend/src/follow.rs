//! Shared plumbing for the parts that learn from the audit log or keep a small file of
//! their own:
//! - [`spawn`]: a background job that sees every audit record once, in order, across
//!   restarts, without each part writing its own catch-up code;
//! - [`load`] / [`save`]: a part's JSON file, where one that cannot be used is reported and
//!   kept instead of crashing the daemon or silently starting from nothing;
//! - `GET /api/health/jobs`: which jobs run, how far behind they are, and their last error.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::routing::get;
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;
use warden_core::audit::Filter;
use warden_core::event::{Draft, Event, Severity};
use warden_core::ownfile::{self, Found};

use crate::state::AppRef;

const PAGE: usize = 2000;
/// Save the position after this many records, or when the log goes quiet.
const SAVE_EVERY: u64 = 500;

struct Job {
    name: &'static str,
    last_seq: AtomicU64,
    /// Records this job never saw because they had already left the daemon's memory.
    missed: AtomicU64,
    last_error: Mutex<Option<String>>,
}

static JOBS: Mutex<Vec<Arc<Job>>> = Mutex::new(Vec::new());

fn seq_file(app: &AppRef, name: &str) -> PathBuf {
    app.data.join("jobs").join(format!("{name}.seq"))
}

/// Starts a job that calls `handle` for every audit record after the last one it handled,
/// in order. `handle` runs on the daemon's event loop: keep it short (fold into memory) and
/// do slow work elsewhere. If it panics, the error is kept for the status list and the job
/// carries on with the next record.
///
/// Records older than the daemon's in-memory window (the newest 50,000) cannot be replayed:
/// a job that was away for longer skips them, and that is recorded as `health.job_gap`.
/// So a job's own file, not the log, must be the durable copy of what it learned.
pub fn spawn<F>(app: &AppRef, name: &'static str, mut handle: F)
where
    F: FnMut(&AppRef, &Event) + Send + 'static,
{
    let path = seq_file(app, name);
    let start = ownfile::text_patiently(&path, ownfile::WAIT).good().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let job = Arc::new(Job { name, last_seq: AtomicU64::new(start), missed: AtomicU64::new(0), last_error: Mutex::new(None) });
    {
        let mut jobs = JOBS.lock().unwrap();
        jobs.retain(|j| j.name != name);
        jobs.push(job.clone());
    }
    let app = app.clone();
    tokio::spawn(async move {
        // Subscribe before catching up, so nothing falls between the two.
        let mut rx = app.audit.subscribe();
        let mut saved = start;
        let mut one = |ev: &Event| {
            if ev.seq <= job.last_seq.load(Ordering::Relaxed) {
                return;
            }
            if let Err(p) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(&app, ev))) {
                let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into());
                *job.last_error.lock().unwrap() = Some(format!("record {}: {msg}", ev.seq));
            }
            job.last_seq.store(ev.seq, Ordering::Relaxed);
        };
        let catch_up = |one: &mut dyn FnMut(&Event)| loop {
            let from = job.last_seq.load(Ordering::Relaxed);
            let page = app.audit.query(&Filter { since_seq: Some(from), limit: Some(PAGE), ..Default::default() });
            let Some(first) = page.first() else { break };
            if first.seq > from + 1 && from > 0 {
                let n = first.seq - from - 1;
                job.missed.fetch_add(n, Ordering::Relaxed);
                app.record(Draft::new("health", "health.job_gap", "daemon").resource(name).severity(Severity::Low).details(json!({ "job": name, "from": from + 1, "to": first.seq - 1, "records": n })));
            }
            let full = page.len() == PAGE;
            page.iter().for_each(&mut *one);
            if !full {
                break;
            }
        };
        catch_up(&mut one);
        loop {
            let got = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
            let quiet = got.is_err();
            match got {
                Ok(Ok(ev)) => one(&ev),
                Ok(Err(RecvError::Lagged(_))) => catch_up(&mut one),
                Ok(Err(RecvError::Closed)) => break,
                Err(_) => {}
            }
            let at = job.last_seq.load(Ordering::Relaxed);
            if at != saved && (quiet || at - saved >= SAVE_EVERY) {
                let _ = std::fs::create_dir_all(path.parent().unwrap_or(Path::new(".")));
                match crate::state::write_atomic(&path, at.to_string().as_bytes()) {
                    Ok(()) => saved = at,
                    Err(e) => *job.last_error.lock().unwrap() = Some(format!("cannot save position: {e}")),
                }
            }
        }
    });
}

/// Files that could not be read and are still in their place. They may hold everything the
/// person decided, so the next save moves them aside and never writes over them.
static UNREAD: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// A file that decides what AgentWarden asks about, and that another program had open when it was
/// needed. It is most likely whole, so it is read again until that works.
#[derive(Clone)]
struct Waiting {
    data: PathBuf,
    path: PathBuf,
    /// True: there is nothing left to wait for.
    again: Arc<dyn Fn(&AppRef) -> bool + Send + Sync>,
}

static WAITING: Mutex<Vec<Waiting>> = Mutex::new(Vec::new());

/// Reads a part's JSON file. Missing: the default. Damaged: the file is renamed to
/// `<name>.bad-<time>`. Open in another program that lets nobody read it: tried again for a
/// moment, then left where it is. In both cases `health.file_damaged` is recorded so the person
/// can be told, and the default is returned. Never fails and never panics.
pub fn load<T: DeserializeOwned + Default>(app: &AppRef, path: &Path) -> T {
    match read(path) {
        Ok(value) => value.unwrap_or_default(),
        Err(told) => {
            if let Some(d) = told {
                app.record(d);
            }
            T::default()
        }
    }
}

/// [`load`], for a file without which AgentWarden asks about less than the person chose. So the
/// light says that it could not be read (`what`: see `guard::lost`). One that another program has
/// open is read again (see [`read_again`]), and `later` gets what is in it. False from `later`: it
/// is too early for that.
pub fn load_or_say<T: DeserializeOwned + Default + 'static>(app: &AppRef, path: &Path, what: &'static str, later: fn(&AppRef, T) -> bool) -> T {
    let told = match read(path) {
        Ok(value) => return value.unwrap_or_default(),
        Err(told) => told,
    };
    let held = told.as_ref().map_or_else(|| unread(path), |d| d.details["held"] == true);
    if let Some(mut d) = told {
        d.details["again"] = json!(held);
        app.record(d);
    }
    crate::guard::lost(app, what, held);
    if held {
        let file = path.to_path_buf();
        let again = move |app: &AppRef| match read::<T>(&file) {
            Ok(Some(value)) => {
                if !later(app, value) {
                    UNREAD.lock().unwrap().push(file.clone());
                    return false;
                }
                let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                app.record(Draft::new("health", "health.file_read", "daemon").resource(name.clone()).details(json!({ "file": name })));
                crate::guard::regained(app, what);
                true
            }
            Err(_) if unread(&file) => false,
            // Damaged after all, or the program that had it open deleted it.
            gone => {
                if let Err(Some(d)) = gone {
                    app.record(d);
                }
                crate::guard::lost(app, what, false);
                true
            }
        };
        let mut all = WAITING.lock().unwrap();
        all.retain(|w| w.path != path);
        all.push(Waiting { data: app.data.clone(), path: path.to_path_buf(), again: Arc::new(again) });
    }
    T::default()
}

/// Tries the files again that [`load_or_say`] found held by another program: every two seconds,
/// and before one of them is saved.
pub fn read_again(app: &AppRef) {
    // One at a time: whoever wants to save next has to know how this ended.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mine: Vec<Waiting> = WAITING.lock().unwrap().iter().filter(|w| w.data == app.data).cloned().collect();
    for w in mine {
        if (w.again)(app) {
            WAITING.lock().unwrap().retain(|o| o.path != w.path);
        }
    }
}

/// Whether [`read_again`] still waits for this file. What is in it comes first: nothing is saved
/// there before.
pub fn waits(path: &Path) -> bool {
    WAITING.lock().unwrap().iter().any(|w| w.path == path)
}

/// Whether a file that could not be read is still in its place.
pub fn unread(path: &Path) -> bool {
    UNREAD.lock().unwrap().iter().any(|p| p == path)
}

/// [`load`], for who must know that a file could not be used. Ok(None): there is no such file.
/// Err: it is there and cannot be used, with what to record about that (None: said already).
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, Option<Draft>> {
    let known = unread(path);
    let found = ownfile::text_patiently(path, if known { Duration::ZERO } else { ownfile::WAIT });
    if known {
        UNREAD.lock().unwrap().retain(|p| p != path);
    }
    let (held, error) = match found {
        Found::Nothing => return Ok(None),
        Found::Good(text) => match serde_json::from_str(&text) {
            Ok(value) => return Ok(Some(value)),
            Err(e) => (false, e.to_string()),
        },
        Found::Bad(why) => (false, why),
        Found::Held => (true, "another program has it open".to_string()),
    };
    let kept_as = if held { None } else { set_aside(path) };
    if kept_as.is_none() {
        UNREAD.lock().unwrap().push(path.to_path_buf());
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // (Held before and damaged now is something new.)
    Err((!known || kept_as.is_some()).then(|| Draft::new("health", "health.file_damaged", "daemon").resource(name.clone()).severity(Severity::Medium).details(json!({ "file": name, "error": error, "held": held, "kept_as": kept_as }))))
}

/// Moves a file that cannot be used out of the way: `<name>.bad-<time>`. None: that failed.
pub fn set_aside(path: &Path) -> Option<String> {
    let name = format!("{}.bad-{}", path.file_name()?.to_string_lossy(), chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    std::fs::rename(path, path.with_file_name(&name)).ok().map(|()| name)
}

/// Writes a part's JSON file so that a crash or power cut leaves the old or the new file,
/// never half of one.
pub fn save<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    save_beside(path, value)
}

/// As [`save`], for a folder that may be gone by now (a sandbox that is being deleted): it is
/// not made again.
pub fn save_beside<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    if unread(path) {
        anyhow::ensure!(set_aside(path).is_some() || !path.exists(), "the file from before could not be read and cannot be moved aside, and AgentWarden does not overwrite it");
        UNREAD.lock().unwrap().retain(|p| p != path);
    }
    crate::state::write_atomic(path, &serde_json::to_vec_pretty(value)?)
}

async fn jobs(axum::extract::State(app): axum::extract::State<AppRef>) -> Json<Value> {
    let head = app.audit.head().0;
    let list: Vec<Value> = JOBS
        .lock()
        .unwrap()
        .iter()
        .map(|j| {
            let at = j.last_seq.load(Ordering::Relaxed);
            json!({ "name": j.name, "last_seq": at, "behind": head.saturating_sub(at), "missed": j.missed.load(Ordering::Relaxed), "last_error": *j.last_error.lock().unwrap() })
        })
        .collect();
    Json(json!({ "head": head, "jobs": list }))
}

pub fn routes() -> Router<AppRef> {
    Router::new().route("/api/health/jobs", get(jobs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default, serde::Serialize, serde::Deserialize, PartialEq, Debug)]
    struct Cfg {
        n: u32,
    }

    #[tokio::test]
    async fn a_job_sees_every_record_once_across_restarts() {
        let app = crate::api::test_app_for("follow-job");
        for i in 0..3 {
            app.record(Draft::new("control", "t.before", "daemon").resource(i.to_string()));
        }
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let s = seen.clone();
        spawn(&app, "t-follow", move |_, ev| {
            if ev.action.starts_with("t.") {
                if ev.resource.as_deref() == Some("boom") {
                    panic!("handler broke (part of the test)");
                }
                s.lock().unwrap().push(format!("{}:{}", ev.action, ev.resource.clone().unwrap_or_default()));
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        app.record(Draft::new("control", "t.live", "daemon").resource("boom"));
        app.record(Draft::new("control", "t.live", "daemon").resource("a"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*seen.lock().unwrap(), ["t.before:0", "t.before:1", "t.before:2", "t.live:a"], "caught up, then live; a panic skips one record only");
        let Json(v) = jobs(axum::extract::State(app.clone())).await;
        let me = v["jobs"].as_array().unwrap().iter().find(|j| j["name"] == "t-follow").unwrap().clone();
        assert_eq!(me["behind"], 0);
        assert!(me["last_error"].as_str().unwrap().contains("handler broke"));

        // The position is saved once the log is quiet, and a restarted job starts after it.
        let at = app.audit.head().0;
        std::fs::create_dir_all(seq_file(&app, "t-follow2").parent().unwrap()).unwrap();
        std::fs::write(seq_file(&app, "t-follow2"), at.to_string()).unwrap();
        let again: Arc<Mutex<Vec<String>>> = Arc::default();
        let s = again.clone();
        spawn(&app, "t-follow2", move |_, ev| {
            if ev.action.starts_with("t.") {
                s.lock().unwrap().push(ev.resource.clone().unwrap_or_default());
            }
        });
        app.record(Draft::new("control", "t.live", "daemon").resource("b"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*again.lock().unwrap(), ["b"], "nothing before the saved position is replayed");
        JOBS.lock().unwrap().retain(|j| !j.name.starts_with("t-"));
    }

    #[tokio::test]
    async fn a_damaged_file_is_set_aside_and_reported() {
        let app = crate::api::test_app_for("follow-file");
        let path = app.data.join("part").join("cfg.json");
        assert_eq!(load::<Cfg>(&app, &path), Cfg::default(), "missing file: the default, no event");
        save(&path, &Cfg { n: 7 }).unwrap();
        assert_eq!(load::<Cfg>(&app, &path), Cfg { n: 7 });
        std::fs::write(&path, b"{ \"n\": 7").unwrap();
        assert_eq!(load::<Cfg>(&app, &path), Cfg::default());
        assert!(!path.exists(), "the damaged file is moved away");
        let kept: Vec<_> = std::fs::read_dir(path.parent().unwrap()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert!(kept.iter().any(|n| n.starts_with("cfg.json.bad-")), "{kept:?}");
        let evs = app.audit.query(&Filter { category: Some("health".into()), ..Default::default() });
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].action, "health.file_damaged");
        // A file that exists but cannot be read as text must not look like a missing one:
        // the next save would overwrite it.
        let other = app.data.join("part").join("other.json");
        std::fs::write(&other, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(load::<Cfg>(&app, &other), Cfg::default());
        assert!(!other.exists(), "the unreadable file is moved away");
        assert_eq!(app.audit.query(&Filter { category: Some("health".into()), ..Default::default() }).len(), 2);
    }

    /// Somebody switched the AI part of the watcher off. A file that cannot be read must not
    /// switch it on again: it sends what the agents do to the model, and that costs money.
    #[test]
    fn a_damaged_file_does_not_switch_the_watchers_ai_on() {
        let start = |data: &Path| {
            let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("events.jsonl"), "test").unwrap();
            let app = crate::state::App::new(data.to_path_buf(), crate::state::ApiTokens::generate().unwrap(), audit, Arc::new(warden_core::platform::UnsupportedIsolator("test")), data.join("agent"), None).unwrap();
            let told = app.audit.query(&Filter { category: Some("health".into()), ..Default::default() }).len();
            let cfg = app.analyzer_cfg.read().unwrap().clone();
            (app, cfg, told)
        };
        let data = crate::approvals::testutil::temp_dir("follow-watcher");
        let (app, cfg, told) = start(&data);
        assert_eq!((cfg.ai_enabled, told), (true, 0), "nothing chosen yet");
        app.set_analyzer_cfg(crate::state::AnalyzerConfig { ai_enabled: false, mode: "terminate_on_critical".into(), ..cfg }).unwrap();
        drop(app);
        let (app, cfg, told) = start(&data);
        assert_eq!((cfg.ai_enabled, cfg.mode.as_str(), told), (false, "terminate_on_critical", 0));
        drop(app);
        std::fs::write(data.join("analyzer.json"), b"{ \"mode\": \"terminate_on_critical\", \"ai_enab").unwrap();
        let (_app, cfg, told) = start(&data);
        assert_eq!((cfg.ai_enabled, told), (false, 1));
        assert!(std::fs::read_dir(&data).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("analyzer.json.bad-")), "the file is kept");
    }

    /// A backup or a virus scanner has the file open. It is whole, so nobody moves it or writes
    /// over it.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_file_another_program_has_open_is_never_overwritten() {
        use std::os::windows::fs::OpenOptionsExt;
        let app = crate::api::test_app_for("follow-held");
        let path = app.data.join("part").join("cfg.json");
        save(&path, &Cfg { n: 7 }).unwrap();
        let hold = || std::fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        let told = || app.audit.query(&Filter { category: Some("health".into()), ..Default::default() });
        // Held for a moment only: that costs a wait and nothing else.
        let open = hold();
        let soon = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(open);
        });
        assert_eq!(load::<Cfg>(&app, &path), Cfg { n: 7 });
        soon.join().unwrap();
        assert_eq!(told().len(), 0);

        let open = hold();
        assert_eq!(load::<Cfg>(&app, &path), Cfg::default());
        assert_eq!(load::<Cfg>(&app, &path), Cfg::default());
        let t = told();
        assert_eq!((t.len(), t[0].details["held"].as_bool(), t[0].details["kept_as"].is_null()), (1, Some(true), true), "said once: {:?}", t[0].details);
        assert!(save(&path, &Cfg { n: 1 }).unwrap_err().to_string().contains("does not overwrite it"));
        drop(open);
        // Nothing was saved in between: what is in it counts again.
        assert_eq!(load::<Cfg>(&app, &path), Cfg { n: 7 });
        let open = hold();
        assert_eq!(load::<Cfg>(&app, &path), Cfg::default());
        drop(open);
        save(&path, &Cfg { n: 1 }).unwrap();
        assert_eq!(load::<Cfg>(&app, &path), Cfg { n: 1 });
        let kept: Vec<PathBuf> = std::fs::read_dir(path.parent().unwrap()).unwrap().flatten().map(|e| e.path()).filter(|p| *p != path).collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        assert!(std::fs::read_to_string(&kept[0]).unwrap().contains('7'), "the file from before is kept");
    }
}
