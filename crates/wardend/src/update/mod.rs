//! Automatic updates: checks AgentWarden's own releases, verifies the publisher's signature
//! and installs when nothing is running. An update that is not signed with a key built
//! into this program is never installed.
//!
//! - `manifest`: the signed list of a release's files and the rules for accepting it.
//! - `source`: fetching from GitHub (and nothing else).
//! - `install`: switching the program files, restarting, and going back if the new
//!   version does not start.
//!
//! This file is the daemon's side: when to check, what the dashboard sees, and what to do
//! at start when a switch was interrupted. See docs/features/updates.md.
mod install;
mod manifest;
mod source;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use warden_core::event::{Draft, Severity};

use crate::api::{Caller, Cred};
use crate::state::{write_atomic, AppRef};
use install::{Journal, Layout, Phase, Restart};
use manifest::{Refusal, Release, Verdict, Version};
use source::{Problem, Source};

/// Public keys of AgentWarden's publisher (Ed25519, hex), newest first. A release is
/// installed only if its manifest is signed by one of them; an old key stays in the list
/// until every copy has moved on to a release signed with the new one.
/// Empty: this build cannot update itself and says so. `Release.ps1 -NewKey` prints the
/// line to add here.
const PUBLISHER_KEYS: &[&str] = &[];

// Test-only, for a daemon whose data folder contains the file `update-test-mode`
// (docs/features/updates.md, "Testing"). Ignored everywhere else.
const TEST_SWITCH: &str = "update-test-mode";
const ENV_TEST_SOURCE: &str = "WARDEN_UPDATE_TEST_SOURCE";
const ENV_TEST_KEY: &str = "WARDEN_UPDATE_TEST_KEY";
const ENV_TEST_PAUSE: &str = "WARDEN_UPDATE_TEST_PAUSE";

const CHECK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// When the update server could not be reached: sooner than tomorrow, but not at once.
const CHECK_AGAIN_AFTER: Duration = Duration::from_secs(60 * 60);
/// After a download that broke off, how long until the next try (unless the user asks).
const DOWNLOAD_AGAIN_AFTER: Duration = Duration::from_secs(15 * 60);
/// How often the background task looks whether something is due or the PC became idle.
const TICK: Duration = Duration::from_secs(15);

fn current() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Version(0, 0, 0))
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// A random number of seconds in `from..to`, so that not every copy asks at the same moment.
fn spread(from: u64, to: u64) -> Duration {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    Duration::from_secs(from + u64::from_le_bytes(b) % (to - from))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum Mode {
    /// Install by itself when nothing is running.
    #[default]
    Auto,
    /// Say that there is a new version; install when the user clicks.
    Notify,
    Off,
}

/// `<data>\update.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Config {
    mode: Mode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    UpToDate,
    Available,
    Downloading,
    Ready,
    Installing,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Refused {
    /// The version the release claimed, when its signature could be checked.
    version: Option<String>,
    code: String,
    reason: String,
    at: String,
}

/// What is remembered across restarts (`<data>\update-state.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    checked: Option<String>,
    latest: Option<String>,
    /// The version `update.available` was last recorded for (once per version).
    announced: Option<String>,
    refused: Option<Refused>,
    /// A version that did not start and was taken out again. Not installed again by itself.
    skip: Option<String>,
    /// Why the last update failed, in a sentence.
    failure: Option<String>,
}

struct Inner {
    mode: Mode,
    step: Step,
    saved: Saved,
    /// A problem that passes by itself (no network): shown, tried again later.
    error: Option<String>,
    /// The newest release, once its signature was checked.
    release: Option<Release>,
    /// The user asked for the install (notify mode, or trying a failed version again).
    requested: bool,
    next_check: Instant,
    /// Not before this moment does a broken-off download start again by itself.
    next_download: Instant,
}

/// Why this copy does not update itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unsupported {
    FromSource,
    NoKey,
}

struct Updater {
    data: PathBuf,
    layout: Layout,
    unsupported: Option<Unsupported>,
    keys: Vec<ed25519_dalek::VerifyingKey>,
    source: Source,
    /// A test daemon (see TEST_SWITCH).
    test: bool,
    inner: Mutex<Inner>,
    /// One check, download or install at a time.
    work: tokio::sync::Mutex<()>,
}

fn updater() -> Option<&'static Arc<Updater>> {
    UPDATER.get()
}
static UPDATER: OnceLock<Arc<Updater>> = OnceLock::new();

/// Whether `dir` is the folder `Setup.ps1` installs to. Only that copy updates itself: a
/// copy in a source folder belongs to git.
fn is_install_folder(dir: &Path) -> bool {
    let norm = |p: &Path| std::fs::canonicalize(p).ok().map(|c| c.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase());
    let installed = crate::guard::local_appdata().join("Programs").join("AgentWarden");
    matches!((norm(dir), norm(&installed)), (Some(a), Some(b)) if a == b)
}

fn is_test_daemon(data: &Path) -> bool {
    data.join(TEST_SWITCH).is_file()
}

/// Stops at a named step when a test asked for it: writes a marker file (with this
/// process's id) and waits until the test removes it, so the test can stop a process in
/// the middle of that step. Never in a normal daemon.
fn pause_at(l: &Layout, test: bool) -> impl Fn(&str) + '_ {
    move |step: &str| {
        if !test || std::env::var(ENV_TEST_PAUSE).ok().as_deref() != Some(step) {
            return;
        }
        let marker = l.dir().join(format!("paused-{step}"));
        let _ = std::fs::write(&marker, std::process::id().to_string());
        let until = Instant::now() + Duration::from_secs(600);
        while marker.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The arguments this daemon was started with, for starting the next one the same way.
/// `--open` is dropped: an update must not open a browser window.
fn restart_info(data: &Path) -> Restart {
    let args: Vec<String> = std::env::args().skip(1).filter(|a| a != "--open").collect();
    let port = args.iter().position(|a| a == "--port").and_then(|i| args.get(i + 1)).and_then(|p| p.parse().ok()).unwrap_or(7878);
    Restart { args, cwd: std::env::current_dir().unwrap_or_default(), data: data.to_path_buf(), port, pid: std::process::id() }
}

/// Why an update has to wait, as the end of "Waiting for …". None: nothing is going on.
fn busy_reason(app: &AppRef) -> Option<&'static str> {
    let sandboxes: Vec<(String, String)> = app.sandboxes.read().unwrap().values().map(|s| (s.id.clone(), s.status())).collect();
    for (id, status) in sandboxes {
        if matches!(status.as_str(), "running" | "paused") {
            return Some(if crate::testlab::is_lab(&id) {
                "a security test to finish"
            } else if status == "paused" {
                "a paused sandbox to be resumed or stopped"
            } else {
                "a running sandbox to finish"
            });
        }
    }
    if !crate::approvals::list(app).is_empty() || !crate::asks::list().is_empty() {
        return Some("your answer to a question from an agent");
    }
    None
}

impl Updater {
    fn new(data: &Path, install_dir: PathBuf, installed: bool) -> Self {
        let test = is_test_daemon(data);
        let test_env = |name: &str| std::env::var(name).ok().filter(|v| test && !v.trim().is_empty());
        let keys = match test_env(ENV_TEST_KEY) {
            Some(k) => manifest::parse_keys(&[k]),
            None => manifest::parse_keys(PUBLISHER_KEYS),
        };
        let test_source = test_env(ENV_TEST_SOURCE).and_then(|s| match Source::test(&s) {
            Ok(src) => Some(src),
            Err(e) => {
                eprintln!("ignoring {ENV_TEST_SOURCE}: {e}");
                None
            }
        });
        let source = test_source.unwrap_or_else(|| Source::github().expect("the built-in update address is valid"));
        let unsupported = if !installed {
            Some(Unsupported::FromSource)
        } else if keys.is_empty() {
            Some(Unsupported::NoKey)
        } else {
            None
        };
        let read = |name: &str| std::fs::read_to_string(data.join(name)).ok();
        let cfg: Config = read("update.json").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let saved: Saved = read("update-state.json").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let step = if saved.skip.is_some() { Step::Failed } else { Step::UpToDate };
        Self {
            data: data.to_path_buf(),
            layout: Layout { install: install_dir },
            unsupported,
            keys,
            source,
            test,
            inner: Mutex::new(Inner { mode: cfg.mode, step, saved, error: None, release: None, requested: false, next_check: Instant::now() + spread(20, 120), next_download: Instant::now() }),
            work: tokio::sync::Mutex::new(()),
        }
    }

    fn save(&self, i: &Inner) {
        let _ = write_atomic(&self.data.join("update-state.json"), serde_json::to_string_pretty(&i.saved).unwrap_or_default().as_bytes());
    }

    /// `GET /api/update`.
    fn status(&self, app: &AppRef) -> Value {
        let i = self.inner.lock().unwrap();
        let cur = current();
        let latest = i.saved.latest.as_deref().and_then(Version::parse).filter(|v| *v > cur);
        let waiting = if i.step == Step::Ready { busy_reason(app) } else { None };
        let (state, message) = match (self.unsupported, i.mode, i.step) {
            (Some(Unsupported::FromSource), ..) => ("unsupported", "Updates: this copy was built from source; update it with git.".to_string()),
            (Some(Unsupported::NoKey), ..) => ("unsupported", "This build cannot update itself: it has no publisher key to check updates with.".to_string()),
            (None, Mode::Off, _) => ("off", "Automatic updates are off. AgentWarden does not look for new versions.".to_string()),
            (None, _, Step::Installing) => ("installing", "Installing the new version. AgentWarden restarts in a moment.".to_string()),
            (None, _, Step::Downloading) => ("downloading", format!("Downloading version {}.", latest.map(|v| v.to_string()).unwrap_or_default())),
            (None, mode, Step::Ready) => (
                "ready",
                match (waiting, mode == Mode::Auto || i.requested) {
                    (Some(w), true) => format!("Version {} is downloaded and checked. It installs when nothing is running. Waiting for {w}.", latest.map(|v| v.to_string()).unwrap_or_default()),
                    (None, true) => format!("Version {} is downloaded and checked. It installs in a moment.", latest.map(|v| v.to_string()).unwrap_or_default()),
                    (_, false) => format!("Version {} is downloaded and checked. Install it when it suits you.", latest.map(|v| v.to_string()).unwrap_or_default()),
                },
            ),
            (None, _, Step::Failed) => ("failed", i.saved.failure.clone().unwrap_or_else(|| "The last update did not work.".into())),
            (None, mode, Step::Available) => (
                "available",
                format!("Version {} is available.{}", latest.map(|v| v.to_string()).unwrap_or_default(), if mode == Mode::Auto { " AgentWarden downloads it by itself." } else { "" }),
            ),
            (None, _, Step::UpToDate) => ("up_to_date", if i.saved.checked.is_some() { "AgentWarden is up to date.".to_string() } else { "AgentWarden has not looked for updates yet.".to_string() }),
        };
        json!({
            "mode": i.mode, "current": cur.to_string(), "latest": latest.map(|v| v.to_string()), "state": state,
            "checked": i.saved.checked, "notes_url": latest.map(|v| self.source.notes_url(&v)),
            "error": i.error, "waiting_for": waiting,
            // Beyond the contract: the one sentence the card shows, and what was refused.
            "message": message, "refused": i.saved.refused, "test_source": self.source.is_test(),
        })
    }

    /// A release failed verification. That is a security event, recorded once per release
    /// and reason (the same bad release is offered again at every check).
    fn refuse(&self, app: &AppRef, version: Option<Version>, r: Refusal) {
        let refused = Refused { version: version.map(|v| v.to_string()), code: r.code.to_string(), reason: r.reason, at: now() };
        let mut i = self.inner.lock().unwrap();
        let same = i.saved.refused.as_ref().is_some_and(|old| (&old.version, &old.code, &old.reason) == (&refused.version, &refused.code, &refused.reason));
        i.step = Step::UpToDate;
        i.release = None;
        i.requested = false;
        i.error = None;
        // A refused release is not "the latest version": this copy stays on the newest one it accepts.
        i.saved.latest = None;
        if !same {
            app.record(
                Draft::new("update", "update.refused", "daemon")
                    .result("blocked")
                    .severity(Severity::High)
                    .details(json!({ "version": refused.version, "code": refused.code, "reason": refused.reason, "current": current().to_string() })),
            );
            i.saved.refused = Some(refused);
        }
        self.save(&i);
        if let Some(v) = version {
            let _ = std::fs::remove_dir_all(self.layout.staging(&v.to_string()));
        }
    }

    /// Asks the source for the newest release and decides what it means. Downloads nothing
    /// but the manifest and its signature.
    async fn check(&self, app: &AppRef) {
        let Ok(_working) = self.work.try_lock() else { return };
        let fetched = self.source.latest().await;
        let cur = current();
        let checked = |result: &str, latest: Option<Version>, error: Option<&str>| {
            let mut i = self.inner.lock().unwrap();
            i.saved.checked = Some(now());
            i.next_check = Instant::now() + if error.is_some() { CHECK_AGAIN_AFTER + spread(0, 600) } else { CHECK_EVERY + spread(0, 3600) };
            i.error = error.map(|e| format!("AgentWarden could not look for updates: {e}. It tries again later."));
            self.save(&i);
            drop(i);
            app.record(
                Draft::new("update", "update.checked", "daemon")
                    .result(if error.is_some() { "error" } else { "ok" })
                    .details(json!({ "result": result, "current": cur.to_string(), "latest": latest.map(|v| v.to_string()), "error": error, "test_source": self.source.is_test().then_some(true) })),
            );
        };
        let latest = match fetched {
            Err(Problem::Network(e)) => return checked("error", None, Some(&e)),
            Err(Problem::Refused(r)) => {
                checked("refused", None, None);
                return self.refuse(app, None, r);
            }
            Ok(None) => {
                checked("up_to_date", None, None);
                return self.set_up_to_date(None);
            }
            Ok(Some(l)) => l,
        };
        let verified = manifest::verify(&latest.manifest, latest.signature.as_deref(), &self.keys).and_then(|rel| match &latest.tag {
            // A release must carry its own manifest, not another version's.
            Some(tag) if *tag != format!("v{}", rel.version) => {
                Err(Refusal::new("mixed_version", format!("release {} contains the file list of version {}", manifest::shown(tag), rel.version)))
            }
            _ => Ok(rel),
        });
        let release = match verified {
            Ok(rel) => rel,
            Err(r) => {
                checked("refused", None, None);
                return self.refuse(app, None, r);
            }
        };
        let version = release.version;
        match manifest::decide(release, cur) {
            Err(r) => {
                checked("refused", Some(version), None);
                self.refuse(app, Some(version), r);
            }
            Ok(Verdict::UpToDate) => {
                checked("up_to_date", Some(version), None);
                self.set_up_to_date(Some(version));
            }
            Ok(Verdict::TooOld(rel)) => {
                checked("too_old", Some(version), None);
                let mut i = self.inner.lock().unwrap();
                i.step = Step::Failed;
                i.release = None;
                i.saved.latest = Some(version.to_string());
                i.saved.failure = Some(format!("Version {version} cannot be installed over version {cur}: it needs at least version {}. Run AgentWarden's setup again to get the newest version.", rel.min_version));
                self.save(&i);
            }
            Ok(Verdict::Install(rel)) => {
                checked("available", Some(version), None);
                let mut i = self.inner.lock().unwrap();
                let known = i.saved.announced.as_deref() == Some(version.to_string().as_str());
                i.saved.announced = Some(version.to_string());
                let skipped = i.saved.skip.as_deref() == Some(version.to_string().as_str());
                i.saved.latest = Some(version.to_string());
                if !skipped {
                    // A newer version than the one that failed: that failure is history.
                    i.saved.skip = None;
                    i.saved.failure = None;
                }
                // What is already downloaded and checked stays ready.
                let same_ready = i.step == Step::Ready && i.release.as_ref() == Some(&rel);
                if !same_ready {
                    i.step = if skipped && !i.requested { Step::Failed } else { Step::Available };
                }
                i.release = Some(rel);
                self.save(&i);
                drop(i);
                if !known {
                    app.record(Draft::new("update", "update.available", "daemon").details(json!({ "version": version.to_string(), "current": cur.to_string(), "notes_url": self.source.notes_url(&version) })));
                }
            }
        }
    }

    fn set_up_to_date(&self, latest: Option<Version>) {
        let mut i = self.inner.lock().unwrap();
        i.step = Step::UpToDate;
        i.release = None;
        i.requested = false;
        i.saved.latest = latest.map(|v| v.to_string());
        i.saved.skip = None;
        i.saved.failure = None;
        self.save(&i);
    }

    /// Whether to go on by itself from where things stand: automatic mode, or the user asked.
    fn wanted(i: &Inner) -> bool {
        match i.mode {
            Mode::Auto => i.step != Step::Failed || i.requested,
            Mode::Notify => i.requested,
            Mode::Off => false,
        }
    }

    /// Downloads and verifies what is available, and installs what is ready, as far as the
    /// mode allows and only when nothing is running. `asked`: the user just clicked, so a
    /// download that broke off a moment ago is tried again now.
    async fn advance(&self, app: &AppRef, asked: bool) {
        let Ok(_working) = self.work.try_lock() else { return };
        let (step, release) = {
            let i = self.inner.lock().unwrap();
            if !Self::wanted(&i) || (i.step == Step::Available && !asked && Instant::now() < i.next_download) {
                return;
            }
            (i.step, i.release.clone())
        };
        let Some(release) = release else { return };
        if step == Step::Available && !self.stage(app, &release).await {
            return;
        }
        if matches!(step, Step::Available | Step::Ready) {
            self.install(app, &release);
        }
    }

    /// Downloads the release into staging and checks every file. True: ready to install.
    async fn stage(&self, app: &AppRef, release: &Release) -> bool {
        let version = release.version.to_string();
        self.inner.lock().unwrap().step = Step::Downloading;
        let dir = self.layout.staging(&version);
        // Downloads of other versions are of no use any more.
        if let Ok(others) = std::fs::read_dir(self.layout.dir().join("staging")) {
            for d in others.flatten().filter(|d| d.file_name().to_string_lossy() != version) {
                let _ = std::fs::remove_dir_all(d.path());
            }
        }
        let pause = pause_at(&self.layout, self.test);
        for (n, f) in release.files.iter().enumerate() {
            let dest = f.path.split('/').fold(dir.clone(), |p, part| p.join(part));
            // A file that is already there with the right checksum (an earlier, interrupted
            // download) is not fetched again.
            let (d2, want) = (dest.clone(), f.sha256.clone());
            let have = tokio::task::spawn_blocking(move || install::sha256_file(&d2).is_ok_and(|s| s == want)).await.unwrap_or(false);
            if !have {
                match self.source.download(&release.version, f, &dest).await {
                    Ok(()) => {}
                    Err(Problem::Network(e)) => {
                        let mut i = self.inner.lock().unwrap();
                        i.step = Step::Available;
                        i.next_download = Instant::now() + DOWNLOAD_AGAIN_AFTER;
                        i.error = Some(format!("The download of version {version} was interrupted: {e}. AgentWarden tries again later."));
                        return false;
                    }
                    Err(Problem::Refused(r)) => {
                        self.refuse(app, Some(release.version), r);
                        return false;
                    }
                }
            }
            pause(&format!("downloaded-{}", n + 1));
        }
        {
            let mut i = self.inner.lock().unwrap();
            i.step = Step::Ready;
            i.error = None;
        }
        app.record(Draft::new("update", "update.verified", "daemon").details(json!({ "version": version, "files": release.files.len(), "bytes": release.total_bytes() })));
        pause("verified");
        true
    }

    /// Switches to the new version and hands over to the helper. Returns only if it did not
    /// happen: something is running (try again later), or the switch failed and was undone.
    fn install(&self, app: &AppRef, release: &Release) {
        if busy_reason(app).is_some() {
            return;
        }
        self.inner.lock().unwrap().step = Step::Installing;
        let (from, to) = (current().to_string(), release.version.to_string());
        let pause = pause_at(&self.layout, self.test);
        let switched = install::begin(&self.layout, &from, &to, &release.files, restart_info(&self.data)).and_then(|mut j| {
            let done = install::switch_forward(&self.layout, &j, &pause).and_then(|()| {
                j.phase = Phase::Switched;
                install::write_journal(&self.layout, &j)?;
                pause("switched");
                install::spawn_helper(&self.layout, &j)
            });
            // Whatever went wrong, the old files go back before anything else happens.
            if done.is_err() {
                j.phase = Phase::Switching;
                install::write_journal(&self.layout, &j)?;
                install::restore(&self.layout, &j, &pause)?;
                install::remove_journal(&self.layout);
            }
            done
        });
        match switched {
            Ok(_helper) => self.stop_for_restart(app),
            Err(e) => {
                install::log(&self.layout, &format!("the switch to version {to} failed and was undone: {e:#}"));
                let _ = std::fs::remove_dir_all(self.layout.staging(&to));
                let mut i = self.inner.lock().unwrap();
                i.step = Step::Failed;
                i.requested = false;
                i.saved.skip = Some(to.clone());
                i.saved.failure = Some(format!("Version {to} could not be installed ({e}). Nothing was changed: version {from} keeps running."));
                self.save(&i);
            }
        }
    }

    /// Ends this daemon the way a normal stop does; the helper starts the next one.
    fn stop_for_restart(&self, app: &AppRef) -> ! {
        app.record(Draft::new("control", "daemon.stop", "daemon").details(json!({ "reason": "update" })));
        crate::agents::unmap_all_drives();
        app.audit.anchor_now("shutdown");
        std::process::exit(0);
    }

    /// The update is complete: the new version is running.
    fn installed(&self, app: &AppRef, j: &Journal, confirmed_by: &str) {
        {
            let mut i = self.inner.lock().unwrap();
            i.step = Step::UpToDate;
            i.saved.skip = None;
            i.saved.failure = None;
            i.saved.refused = None;
            self.save(&i);
        }
        // The journal goes last: if this is cut off, the next start does it again.
        app.record(Draft::new("update", "update.installed", "daemon").details(json!({ "from": j.from, "to": j.to, "confirmed_by": confirmed_by })));
        install::remove_journal(&self.layout);
        install::tidy(&self.layout, Some(&j.from));
    }

    /// The new version did not start and the old files are back.
    fn rolled_back(&self, app: &AppRef, j: &Journal) {
        let reason = j.error.clone().unwrap_or_else(|| "it did not start properly".into());
        {
            let mut i = self.inner.lock().unwrap();
            i.step = Step::Failed;
            i.saved.skip = Some(j.to.clone());
            i.saved.failure = Some(format!("Version {} did not start properly ({reason}), so AgentWarden went back to version {}. It will not install that version again by itself.", j.to, j.from));
            self.save(&i);
        }
        app.record(
            Draft::new("update", "update.rolled_back", "daemon")
                .result("error")
                .severity(Severity::Medium)
                .details(json!({ "from": j.from, "to": j.to, "reason": reason })),
        );
        install::remove_journal(&self.layout);
        install::tidy(&self.layout, None);
    }

    /// At start: finishes or undoes a switch that was interrupted (power cut, crash, kill).
    fn recover(self: &Arc<Self>, app: &AppRef) {
        let Some(mut j) = install::read_journal(&self.layout) else { return };
        let me = current().to_string();
        let pause = pause_at(&self.layout, self.test);
        let helper_alive = j.helper_pid.is_some_and(install::process_alive);
        install::log(&self.layout, &format!("version {me} started and found an update from {} to {} in phase {:?}", j.from, j.to, j.phase));
        match j.phase {
            // Cut off after the daemon itself was replaced: this is the new version, so finish.
            Phase::Switching if me == j.to => match install::switch_forward(&self.layout, &j, &pause) {
                Ok(()) => self.installed(app, &j, "itself, after the update was interrupted"),
                Err(e) => self.back_out(app, j, format!("the update was interrupted and could not be finished ({e})")),
            },
            // Cut off before that: this is still the old version, so undo. The next check starts over.
            Phase::Switching => match install::restore(&self.layout, &j, &pause) {
                Ok(()) => {
                    install::remove_journal(&self.layout);
                    install::tidy(&self.layout, None);
                }
                Err(e) => install::log(&self.layout, &format!("could not undo the interrupted update: {e:#}")),
            },
            // The helper is (or was) watching this daemon come up: wait for its verdict.
            Phase::Switched | Phase::Starting if me == j.to => {
                let (this, app) = (self.clone(), app.clone());
                tokio::spawn(async move { this.await_verdict(&app, j, Duration::from_secs(1), install::HELPER_GONE_AFTER).await });
            }
            Phase::Done if me == j.to => self.installed(app, &j, "the update helper"),
            // The old version is (being put) back.
            Phase::RollingBack | Phase::RolledBack if me == j.from => {
                let (this, app) = (self.clone(), app.clone());
                tokio::spawn(async move { this.after_rollback(&app, j, Duration::from_secs(1)).await });
            }
            // The helper is taking this version out right now and starts the old one when it
            // is done: get out of its way (it needs the port and the data folder).
            Phase::RollingBack if helper_alive => {
                install::log(&self.layout, "the update helper is going back to the previous version; this daemon stops");
                std::process::exit(0);
            }
            Phase::RollingBack => {
                let why = j.error.take().unwrap_or_else(|| "it did not start properly".into());
                self.back_out(app, j, why)
            }
            // The program the release put here is neither the old version nor the one the
            // release said it is. The helper that started it notices and takes it out...
            Phase::Starting if me != j.from && helper_alive => {}
            // ...and if nobody is watching, it takes itself out.
            _ if me != j.from => {
                let why = format!("the program that started is version {me}, not {}", j.to);
                self.back_out(app, j, why)
            }
            // A journal that does not fit what is installed (files changed by hand).
            _ => {
                install::log(&self.layout, "the update journal does not fit this version; ignoring it");
                install::remove_journal(&self.layout);
            }
        }
    }

    /// The old version runs again after an update that did not work. If the helper is still
    /// putting files back, it finishes first; if it was stopped half-way, this daemon finishes.
    async fn after_rollback(&self, app: &AppRef, mut j: Journal, tick: Duration) {
        for _ in 0..120 {
            if j.phase == Phase::RolledBack || !j.helper_pid.is_some_and(install::process_alive) {
                break;
            }
            tokio::time::sleep(tick).await;
            match install::read_journal(&self.layout) {
                Some(now) => j = now,
                None => return,
            }
        }
        if j.phase != Phase::RolledBack {
            if let Err(e) = install::restore(&self.layout, &j, &pause_at(&self.layout, self.test)) {
                return install::log(&self.layout, &format!("could not finish going back: {e:#}"));
            }
        }
        self.rolled_back(app, &j);
    }

    /// This (new) daemon cannot stay: asks the helper to put the old version back, and exits.
    fn back_out(&self, app: &AppRef, mut j: Journal, why: String) {
        j.phase = Phase::RollingBack;
        j.error = Some(why);
        j.daemon = restart_info(&self.data);
        match install::write_journal(&self.layout, &j).map_err(anyhow::Error::from).and_then(|()| install::spawn_helper(&self.layout, &j)) {
            Ok(_) => self.stop_for_restart(app),
            Err(e) => install::log(&self.layout, &format!("cannot go back to version {}: {e:#}", j.from)),
        }
    }

    /// The new daemon's side of the health check: the helper decides. If the helper is gone
    /// (it was stopped), this daemon has been running fine for a while and says so itself.
    async fn await_verdict(&self, app: &AppRef, j: Journal, tick: Duration, gone_after: Duration) {
        let started = Instant::now();
        let mut helper_gone = Duration::ZERO;
        loop {
            tokio::time::sleep(tick).await;
            let Some(now) = install::read_journal(&self.layout) else { return };
            match now.phase {
                Phase::Done => return self.installed(app, &now, "the update helper"),
                Phase::Switched | Phase::Starting => {}
                // The helper is taking this version out again.
                _ => return,
            }
            if now.helper_pid.is_some_and(install::process_alive) {
                helper_gone = Duration::ZERO;
            } else {
                helper_gone += tick;
            }
            if helper_gone >= gone_after || started.elapsed() > install::HEALTH_TIMEOUT + Duration::from_secs(30) {
                let mut done = j.clone();
                done.phase = Phase::Done;
                if install::write_journal(&self.layout, &done).is_ok() {
                    self.installed(app, &done, "itself, because the update helper was stopped");
                }
                return;
            }
        }
    }

    /// The background task: a check shortly after start and then once a day, and an install
    /// as soon as nothing is running.
    async fn run(self: Arc<Self>, app: AppRef) {
        loop {
            tokio::time::sleep(TICK).await;
            let (mode, due) = {
                let i = self.inner.lock().unwrap();
                (i.mode, Instant::now() >= i.next_check)
            };
            if mode == Mode::Off {
                continue;
            }
            if due {
                self.check(&app).await;
            }
            self.advance(&app, false).await;
        }
    }
}

/// `wardend --finish-update <install folder>`: the short-lived helper that restarts the
/// daemon after an update (see `install`). Returns its exit code; None for a normal start.
pub fn helper_main() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some(install::HELPER_ARG) {
        return None;
    }
    let l = Layout { install: PathBuf::from(args.get(1)?) };
    let test = install::read_journal(&l).is_some_and(|j| is_test_daemon(&j.daemon.data));
    let code = install::helper_main(&args, &pause_at(&l, test));
    code
}

/// Starts the background checker (does nothing when updates are off or not supported here),
/// after finishing or undoing an update that was interrupted.
pub fn start(app: &AppRef) {
    let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) else { return };
    let installed = is_install_folder(&dir);
    let u = UPDATER.get_or_init(|| Arc::new(Updater::new(&app.data, dir, installed)));
    if !installed {
        return;
    }
    u.recover(app);
    if u.unsupported.is_none() {
        tokio::spawn(u.clone().run(app.clone()));
    }
}

struct ApiErr(StatusCode, String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

type R = Result<Json<Value>, ApiErr>;

/// The updater, for a request that changes something: only the dashboard user, and only
/// where updates work at all.
fn for_user(c: &Caller, needs_support: bool) -> Result<&'static Arc<Updater>, ApiErr> {
    if c.cred != Cred::User {
        return Err(ApiErr(StatusCode::FORBIDDEN, "only the dashboard user can change updates".into()));
    }
    let u = updater().ok_or_else(|| ApiErr(StatusCode::SERVICE_UNAVAILABLE, "AgentWarden is still starting".into()))?;
    match u.unsupported {
        Some(Unsupported::FromSource) if needs_support => Err(ApiErr(StatusCode::CONFLICT, "This copy was built from source; update it with git.".into())),
        Some(Unsupported::NoKey) if needs_support => Err(ApiErr(StatusCode::CONFLICT, "This build cannot update itself: it has no publisher key.".into())),
        _ => Ok(u),
    }
}

async fn get_status(State(app): State<AppRef>) -> Json<Value> {
    Json(match updater() {
        Some(u) => u.status(&app),
        None => json!({ "mode": "auto", "current": current().to_string(), "latest": null, "state": "unsupported", "checked": null, "notes_url": null, "error": null, "waiting_for": null,
                        "message": "AgentWarden is still starting.", "refused": null, "test_source": false }),
    })
}

#[derive(Deserialize)]
struct ConfigReq {
    mode: String,
}

async fn put_config(State(app): State<AppRef>, Extension(c): Extension<Caller>, Json(req): Json<ConfigReq>) -> R {
    let u = for_user(&c, false)?;
    let mode: Mode = serde_json::from_value(json!(req.mode)).map_err(|_| ApiErr(StatusCode::BAD_REQUEST, "mode must be \"auto\", \"notify\" or \"off\"".into()))?;
    write_atomic(&u.data.join("update.json"), serde_json::to_string_pretty(&Config { mode }).unwrap_or_default().as_bytes()).map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, format!("the setting could not be saved: {e}")))?;
    let changed = {
        let mut i = u.inner.lock().unwrap();
        let changed = i.mode != mode;
        i.mode = mode;
        // Turned (back) on: look soon instead of waiting for tomorrow.
        if changed && mode != Mode::Off {
            i.next_check = Instant::now();
        }
        changed
    };
    if changed {
        app.record(Draft::new("update", "update.config", "user").details(json!({ "mode": mode })));
    }
    Ok(Json(u.status(&app)))
}

async fn post_check(State(app): State<AppRef>, Extension(c): Extension<Caller>) -> R {
    let u = for_user(&c, true)?;
    if u.inner.lock().unwrap().mode == Mode::Off {
        return Err(ApiErr(StatusCode::CONFLICT, "Updates are off. Turn them on to look for a new version.".into()));
    }
    u.check(&app).await;
    // Downloading can take a while: the answer does not wait for it.
    let (u2, app2) = (u.clone(), app.clone());
    tokio::spawn(async move { u2.advance(&app2, true).await });
    Ok(Json(u.status(&app)))
}

async fn post_install(State(app): State<AppRef>, Extension(c): Extension<Caller>) -> R {
    let u = for_user(&c, true)?;
    {
        let mut i = u.inner.lock().unwrap();
        if i.mode == Mode::Off {
            return Err(ApiErr(StatusCode::CONFLICT, "Updates are off. Turn them on to install a new version.".into()));
        }
        i.requested = true;
        if i.step == Step::Failed && i.release.is_some() {
            i.step = Step::Available;
        }
    }
    if u.inner.lock().unwrap().release.is_none() {
        u.check(&app).await;
    }
    if u.inner.lock().unwrap().release.is_none() {
        u.inner.lock().unwrap().requested = false;
        return Err(ApiErr(StatusCode::CONFLICT, "There is no new version to install.".into()));
    }
    let (u2, app2) = (u.clone(), app.clone());
    tokio::spawn(async move {
        // The install ends this process: let the answer to this request leave first.
        tokio::time::sleep(Duration::from_millis(300)).await;
        u2.advance(&app2, true).await
    });
    Ok(Json(u.status(&app)))
}

pub fn routes() -> Router<AppRef> {
    Router::new()
        .route("/api/update", get(get_status))
        .route("/api/update/config", put(put_config))
        .route("/api/update/check", post(post_check))
        .route("/api/update/install", post(post_install))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aw-upd-mod-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn app(data: &Path) -> AppRef {
        let iso: Arc<dyn warden_core::platform::Isolator> = Arc::new(warden_core::platform::UnsupportedIsolator("test"));
        let audit = warden_core::audit::AuditLog::open(&data.join("audit").join("audit.jsonl"), "test").unwrap();
        let tokens = crate::state::ApiTokens { user: "u".repeat(64), analyzer: "a".repeat(64), guard: "g".repeat(64) };
        Arc::new(crate::state::App::new(data.to_path_buf(), tokens, audit, iso, data.to_path_buf(), None).unwrap())
    }

    fn actions(app: &AppRef) -> Vec<String> {
        app.audit.query(&warden_core::audit::Filter { category: Some("update".into()), since_seq: Some(0), ..Default::default() }).into_iter().map(|e| e.action).collect()
    }

    #[test]
    fn a_copy_built_from_source_says_so_and_never_asks_the_network() {
        let data = temp("source");
        let u = Updater::new(&data, data.join("bin"), false);
        assert_eq!(u.unsupported, Some(Unsupported::FromSource));
        let st = u.status(&app(&data));
        assert_eq!(st["state"], "unsupported");
        assert_eq!(st["message"], "Updates: this copy was built from source; update it with git.");
        assert_eq!(st["current"], env!("CARGO_PKG_VERSION"));
        assert_eq!(st["mode"], "auto");
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn without_a_publisher_key_an_installed_copy_is_unsupported() {
        // This build ships no publisher key (the owner adds one with Release.ps1 -NewKey).
        // When that changes this test changes with it.
        assert!(PUBLISHER_KEYS.is_empty());
        let data = temp("nokey");
        let u = Updater::new(&data, data.join("install"), true);
        assert_eq!(u.unsupported, Some(Unsupported::NoKey));
        let st = u.status(&app(&data));
        assert_eq!(st["state"], "unsupported");
        assert!(st["message"].as_str().unwrap().contains("no publisher key"));
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn test_key_and_source_are_ignored_unless_the_data_folder_says_test() {
        let key = manifest::hex(manifest::tests::test_key(5).verifying_key().as_bytes());
        // Only this test sets these two variables.
        std::env::set_var(ENV_TEST_KEY, &key);
        std::env::set_var(ENV_TEST_SOURCE, "http://127.0.0.1:1");
        let data = temp("switch");
        let normal = Updater::new(&data, data.join("install"), true);
        assert!(normal.keys.is_empty() && !normal.source.is_test() && !normal.test);
        assert_eq!(normal.unsupported, Some(Unsupported::NoKey));

        std::fs::write(data.join(TEST_SWITCH), "").unwrap();
        let test = Updater::new(&data, data.join("install"), true);
        assert_eq!(test.keys.len(), 1);
        assert!(test.source.is_test() && test.test);
        assert_eq!(test.unsupported, None);
        assert_eq!(test.status(&app(&data))["test_source"], true);
        std::env::remove_var(ENV_TEST_KEY);
        std::env::remove_var(ENV_TEST_SOURCE);
        let _ = std::fs::remove_dir_all(&data);
    }

    fn supported(data: &Path) -> Updater {
        let mut u = Updater::new(data, data.join("install"), true);
        u.unsupported = None;
        u.keys = vec![manifest::tests::test_key(1).verifying_key()];
        u
    }

    fn release(version: &str) -> Release {
        let m = manifest::tests::manifest_json(version, &[("wardend.exe", 10)]);
        manifest::verify(&m, Some(&manifest::sign(&m, &manifest::tests::test_key(1))), &[manifest::tests::test_key(1).verifying_key()]).unwrap()
    }

    #[test]
    fn states_and_sentences() {
        let data = temp("states");
        let a = app(&data);
        let u = supported(&data);
        let st = |u: &Updater| u.status(&a);
        assert_eq!(st(&u)["state"], "up_to_date");
        assert_eq!(st(&u)["message"], "AgentWarden has not looked for updates yet.");
        assert_eq!(st(&u)["latest"], Value::Null);

        {
            let mut i = u.inner.lock().unwrap();
            i.saved.latest = Some("9.0.0".into());
            i.saved.checked = Some(now());
            i.release = Some(release("9.0.0"));
            i.step = Step::Available;
        }
        assert_eq!(st(&u)["state"], "available");
        assert_eq!(st(&u)["latest"], "9.0.0");
        assert_eq!(st(&u)["notes_url"], "https://github.com/Csabika-dev/agentwarden/releases/tag/v9.0.0");
        assert_eq!(st(&u)["message"], "Version 9.0.0 is available. AgentWarden downloads it by itself.");

        u.inner.lock().unwrap().step = Step::Ready;
        assert_eq!(st(&u)["state"], "ready");
        assert_eq!(st(&u)["waiting_for"], Value::Null);

        u.inner.lock().unwrap().mode = Mode::Notify;
        assert_eq!(st(&u)["message"], "Version 9.0.0 is downloaded and checked. Install it when it suits you.");
        assert!(!Updater::wanted(&u.inner.lock().unwrap()), "notify mode waits for the click");
        u.inner.lock().unwrap().requested = true;
        assert!(Updater::wanted(&u.inner.lock().unwrap()));

        u.inner.lock().unwrap().mode = Mode::Off;
        assert_eq!(st(&u)["state"], "off");
        assert!(!Updater::wanted(&u.inner.lock().unwrap()), "off means off, even after a click");

        // A version that is not newer than this one is never shown as "latest".
        u.inner.lock().unwrap().saved.latest = Some("0.0.1".into());
        assert_eq!(st(&u)["latest"], Value::Null);
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn a_refusal_is_a_high_severity_event_recorded_once() {
        let data = temp("refuse");
        let a = app(&data);
        let u = supported(&data);
        let r = || Refusal::new("bad_signature", "the release is not signed by AgentWarden's publisher");
        u.refuse(&a, None, r());
        u.refuse(&a, None, r());
        assert_eq!(actions(&a), ["update.refused"], "the same bad release is recorded once");
        let ev = &a.audit.query(&warden_core::audit::Filter { category: Some("update".into()), ..Default::default() })[0];
        assert_eq!(ev.severity, Severity::High);
        assert_eq!(ev.result, "blocked");
        assert_eq!(ev.details["code"], "bad_signature");
        let st = u.status(&a);
        assert_eq!(st["state"], "up_to_date");
        assert_eq!(st["refused"]["reason"], "the release is not signed by AgentWarden's publisher");
        // A different problem is a new event, and the refusal survives a restart.
        u.refuse(&a, Some(Version(0, 0, 1)), Refusal::new("older_version", "it is older"));
        assert_eq!(actions(&a).len(), 2);
        assert_eq!(supported(&data).status(&a)["refused"]["code"], "older_version");
        let _ = std::fs::remove_dir_all(&data);
    }

    fn journal(l: &Layout, phase: Phase, from: &str, to: &str) -> Journal {
        let j = Journal {
            from: from.into(),
            to: to.into(),
            phase,
            files: vec![],
            daemon: Restart { args: vec![], cwd: l.install.clone(), data: l.install.clone(), port: 1, pid: 0 },
            helper_pid: None,
            error: Some("it did not answer within 60 seconds".into()),
        };
        install::write_journal(l, &j).unwrap();
        j
    }

    #[tokio::test]
    async fn at_start_a_finished_update_is_recorded_and_a_rollback_is_remembered() {
        let me = env!("CARGO_PKG_VERSION");
        // The helper confirmed the new version (this one).
        let data = temp("rec-done");
        let a = app(&data);
        let u = Arc::new(supported(&data));
        journal(&u.layout, Phase::Done, "0.0.1", me);
        u.recover(&a);
        assert_eq!(actions(&a), ["update.installed"]);
        assert!(install::read_journal(&u.layout).is_none());
        assert_eq!(u.status(&a)["state"], "up_to_date");
        let _ = std::fs::remove_dir_all(&data);

        // The helper put this (old) version back.
        let data = temp("rec-back");
        let a = app(&data);
        let u = Arc::new(supported(&data));
        journal(&u.layout, Phase::RolledBack, me, "9.0.0");
        u.recover(&a);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(actions(&a), ["update.rolled_back"]);
        assert!(install::read_journal(&u.layout).is_none());
        let st = u.status(&a);
        assert_eq!(st["state"], "failed");
        assert!(st["message"].as_str().unwrap().contains("went back to version"), "{st}");
        // Remembered across a restart, and not tried again by itself.
        let again = supported(&data);
        assert_eq!(again.status(&a)["state"], "failed");
        assert!(!Updater::wanted(&again.inner.lock().unwrap()));
        let _ = std::fs::remove_dir_all(&data);

        // An interrupted switch found by the old version is undone quietly.
        let data = temp("rec-undo");
        let a = app(&data);
        let u = Arc::new(supported(&data));
        journal(&u.layout, Phase::Switching, me, "9.0.0");
        u.recover(&a);
        assert!(actions(&a).is_empty());
        assert!(install::read_journal(&u.layout).is_none());
        let _ = std::fs::remove_dir_all(&data);
    }

    #[tokio::test]
    async fn a_new_daemon_confirms_itself_when_the_helper_is_gone() {
        let data = temp("rec-self");
        let a = app(&data);
        let u = Arc::new(supported(&data));
        // No helper recorded: nobody is watching.
        let j = journal(&u.layout, Phase::Switched, "0.0.1", env!("CARGO_PKG_VERSION"));
        u.await_verdict(&a, j, Duration::from_millis(5), Duration::from_millis(20)).await;
        assert_eq!(actions(&a), ["update.installed"]);
        assert!(install::read_journal(&u.layout).is_none());
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn restart_drops_the_browser_flag() {
        let r = restart_info(Path::new("d"));
        assert!(!r.args.iter().any(|a| a == "--open"));
        assert_eq!(r.pid, std::process::id());
    }
}
