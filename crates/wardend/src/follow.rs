//! Shared plumbing for the parts that learn from the audit log or keep a small file of
//! their own:
//! - [`spawn`]: a background job that sees every audit record once, in order, across
//!   restarts, without each part writing its own catch-up code;
//! - [`load`] / [`save`]: a part's JSON file, where a damaged file is set aside and
//!   reported instead of crashing the daemon or silently starting from nothing;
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
    let start = std::fs::read_to_string(&path).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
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
        let mut catch_up = |one: &mut dyn FnMut(&Event)| loop {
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

/// Reads a part's JSON file. Missing: the default. Damaged or unreadable (locked, not
/// text): the file is renamed to `<name>.bad-<time>` so the next save cannot overwrite it,
/// `health.file_damaged` is recorded so the person can be told, and the default is
/// returned. Never fails and never panics.
pub fn load<T: DeserializeOwned + Default>(app: &AppRef, path: &Path) -> T {
    let parsed = match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return T::default(),
        Err(e) => Err(e.to_string()),
    };
    match parsed {
        Ok(v) => v,
        Err(e) => {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let aside = path.with_file_name(format!("{name}.bad-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S")));
            let kept = std::fs::rename(path, &aside).is_ok();
            app.record(Draft::new("health", "health.file_damaged", "daemon").resource(name.clone()).severity(Severity::Medium).details(json!({ "file": name, "error": e, "kept_as": kept.then(|| aside.file_name().map(|n| n.to_string_lossy().into_owned())) })));
            T::default()
        }
    }
}

/// Writes a part's JSON file so that a crash or power cut leaves the old or the new file,
/// never half of one.
pub fn save<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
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
}
