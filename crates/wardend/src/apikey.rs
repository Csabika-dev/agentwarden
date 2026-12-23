//! The saved Anthropic API key, for the parts of the service that need it.
//!
//! On macOS the key is in the login Keychain. After an update, macOS asks the person in a window
//! before it gives the key to the new program. So nothing here waits for that on a worker of the
//! service, and the alert watcher, another program that macOS would ask for as well, does not read
//! the key itself: it is told through the pipe that only it and wardend hold. On Windows and Linux
//! reading the key asks nobody, and the watcher reads it from the same store.
use std::path::Path;
use std::time::Duration;
use warden_secrets::Key;

/// How long a request waits while macOS asks the person.
const WAIT: Duration = Duration::from_secs(60);

/// Said in the record and on the setup page when macOS refused, or still asks the person.
pub const UNREADABLE: &str = "macOS has not let AgentWarden read the saved API key";

/// The key; or why there is none to use, in a sentence for the person (`None`: none is saved).
pub async fn get(data: &Path) -> Result<String, Option<&'static str>> {
    let until = tokio::time::Instant::now() + WAIT;
    loop {
        match warden_secrets::api_key_now(data) {
            Key::Here(k) => return Ok(k),
            Key::Waiting if tokio::time::Instant::now() < until => tokio::time::sleep(Duration::from_millis(100)).await,
            _ => return Err(warden_secrets::key_problem(data)),
        }
    }
}

/// The key was saved, replaced or removed: the alert watcher learns it now, not at its next start.
pub fn changed() {
    #[cfg(target_os = "macos")]
    if let Some(tick) = TICK.get() {
        let _ = tick.lock().unwrap().send(());
    }
}

#[cfg(target_os = "macos")]
static TICK: std::sync::OnceLock<std::sync::Mutex<std::sync::mpsc::Sender<()>>> = std::sync::OnceLock::new();

/// Tells the alert watcher the key, now and whenever it changes. The pipe stays open for as long as
/// wardend runs: its end is how the watcher learns that wardend is gone.
#[cfg(target_os = "macos")]
pub fn tell_watcher(data: &Path, mut watcher: std::process::Child) -> std::process::Child {
    let (tick, ticks) = std::sync::mpsc::channel();
    let _ = tick.send(());
    if let (Some(pipe), Ok(())) = (watcher.stdin.take(), TICK.set(std::sync::Mutex::new(tick)).map_err(|_| ())) {
        let data = data.to_path_buf();
        std::thread::spawn(move || tell(ticks, || warden_secrets::load_api_key(&data), pipe));
    }
    watcher
}

/// One line for every tick. The key is looked up at that moment, so an older one never comes last.
#[cfg(any(target_os = "macos", test))]
fn tell(ticks: std::sync::mpsc::Receiver<()>, key: impl Fn() -> Option<String>, mut pipe: impl std::io::Write) {
    for () in ticks {
        if pipe.write_all(warden_secrets::key_line(key().as_deref()).as_bytes()).and_then(|_| pipe.flush()).is_err() {
            return; // the watcher is gone
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Mutex};

    #[test]
    fn the_watcher_is_told_every_change() {
        let (tick, ticks) = mpsc::channel();
        for _ in 0..3 {
            tick.send(()).unwrap();
        }
        drop(tick);
        let keys = Mutex::new(vec![None, Some("sk-second".to_string()), Some("sk-first".to_string())]);
        let mut pipe = Vec::new();
        tell(ticks, || keys.lock().unwrap().pop().unwrap(), &mut pipe);
        let told: Vec<_> = pipe.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| warden_secrets::from_key_line(l).expect("the watcher understands it")).collect();
        assert_eq!(told, [Some("sk-first".to_string()), Some("sk-second".to_string()), None]);
    }

    #[test]
    fn a_watcher_that_is_gone_ends_the_telling() {
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (tick, ticks) = mpsc::channel();
        tick.send(()).unwrap();
        tell(ticks, || None, Closed); // returns although `tick` is still there
        assert!(tick.send(()).is_err(), "nobody listens any more, and that is no error for the service");
    }

    #[tokio::test]
    async fn without_a_saved_key_there_is_nothing_to_explain() {
        if std::env::var_os("ANTHROPIC_API_KEY").is_some() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("aw-apikey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        crate::testdir::remove_after_test(&dir);
        assert_eq!(get(&dir).await, Err(None));
        assert!(!warden_secrets::has_api_key(&dir));
    }
}
