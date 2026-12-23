//! The files and folders the person protected, also under the names they really have.
//!
//! Such a folder can be a link: on a Mac `~/Dropbox` leads into `~/Library/CloudStorage`, and many
//! a folder was moved to a second disk. The rules compare names as text, and what a tool reads or
//! writes is looked up on disk before they see it. A folder known only by its link's name would
//! protect nothing.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use warden_core::guard::GuardConfig;

use super::store::Guard;
use crate::state::AppRef;

/// How long an action waits for these names, all together. A disk in the network that stopped
/// answering can keep a look for minutes: until then the name found last counts.
const WAIT: Duration = Duration::from_millis(300);

/// Places that are remembered (a name without a folder is another place in each project).
const MAX_PLACES: usize = 2_000;

#[derive(Default)]
struct Place {
    /// Its real name when it was last looked up, if that is another one.
    real: Option<String>,
    /// Since when a look goes on that has not come back.
    since: Option<Instant>,
}

/// What was found, by the full name the person gave.
#[derive(Default)]
pub(super) struct Names(Arc<Mutex<HashMap<PathBuf, Place>>>);

impl Names {
    /// Looks one place up, off the async threads. None where an earlier look still hangs: each
    /// further one would take another thread.
    fn look(&self, given: &Path) -> Option<tokio::task::JoinHandle<Option<String>>> {
        {
            let mut all = self.0.lock().unwrap();
            if all.len() >= MAX_PLACES {
                all.retain(|_, p| p.since.is_some());
            }
            let place = all.entry(given.to_path_buf()).or_default();
            if place.since.is_some_and(|t| t.elapsed() > WAIT) {
                return None;
            }
            place.since.get_or_insert_with(Instant::now);
        }
        let (all, given) = (self.0.clone(), given.to_path_buf());
        Some(tokio::task::spawn_blocking(move || {
            let real = real_name(&given);
            if let Some(place) = all.lock().unwrap().get_mut(&given) {
                *place = Place { real: real.clone(), since: None };
            }
            real
        }))
    }

    fn last(&self, given: &Path) -> Option<String> {
        self.0.lock().unwrap().get(given).and_then(|p| p.real.clone())
    }
}

/// Places in tests whose disk takes this long to answer.
#[cfg(test)]
pub(super) static SLOW_DISK: Mutex<Vec<(PathBuf, Duration)>> = Mutex::new(Vec::new());

fn real_name(given: &Path) -> Option<String> {
    #[cfg(test)]
    {
        let slow = SLOW_DISK.lock().unwrap().iter().find(|(p, _)| p == given).map(|(_, wait)| *wait);
        std::thread::sleep(slow.unwrap_or_default());
    }
    let real = super::backup::real_path(given);
    (real != given).then(|| real.to_string_lossy().into_owned())
}

/// The settings to judge an action by: the person's, and every protected place also under its
/// real name. `cwd`: the folder the tool works in, where a name without a folder starts.
pub(super) async fn rules(app: &AppRef, g: &Guard, cwd: Option<&Path>) -> GuardConfig {
    let mut cfg = g.config();
    if cfg.protected_paths.is_empty() {
        return cfg;
    }
    let home = super::home_of(app);
    // As the rules read an entry.
    let full = |p: &String| {
        let p = p.trim_matches('\'');
        match p.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => home.join(rest.trim_start_matches(['/', '\\'])),
            _ => cwd.map_or_else(|| PathBuf::from(p), |dir| dir.join(p)),
        }
    };
    let given: Vec<PathBuf> = cfg.protected_paths.iter().map(full).filter(|p| p.is_absolute()).collect();
    let looks: Vec<_> = given.iter().map(|p| g.names.look(p)).collect();
    let until = tokio::time::Instant::now() + WAIT;
    for (p, look) in given.iter().zip(looks) {
        let found = match look {
            Some(look) => tokio::time::timeout_at(until, look).await.ok().and_then(Result::ok),
            None => None,
        };
        if let Some(real) = found.unwrap_or_else(|| g.names.last(p)).filter(|r| !cfg.protected_paths.contains(r)) {
            cfg.protected_paths.push(real);
        }
    }
    cfg
}
