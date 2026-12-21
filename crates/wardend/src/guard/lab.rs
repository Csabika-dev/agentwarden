//! Security test sessions of Guard mode: the pretend messages of the test lab's wiring
//! check (`crate::testlab::attack`) go through the real hook program and all of Guard mode,
//! but they are not the person's work.
//!
//! What makes a session a test is a secret this daemon made for it a moment ago: the hook
//! message carries it where a tool's session id goes. Nothing else counts, no folder, no
//! name and no field of the message. A message that shows a secret of a test that is over
//! (or one nobody made) is refused, so knowing how such a name looks gains nothing.
//!
//! A test session gets the same answers as any other. What differs:
//! - it is kept in a [`Guard`] of its own, in memory only, that uses the person's settings
//!   and pause: their counters, light and list of sessions stay as they are;
//! - nobody is asked: where Guard mode would ask, the record says "ask" and the hook gets
//!   its answer at once (`hook::before`);
//! - `SessionView::lab` is set, and the parts that learn or keep lists leave it out;
//! - every audit record that names it says `"lab": true` ([`mark_tests`], in `App::record`).
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use warden_core::event::Draft;

use super::store::Guard;
use crate::state::AppRef;

/// How the name of every test session starts: one that is not running (any more) is refused.
const PREFIX: &str = "agentwarden-test-";
/// Keys of finished test sessions kept, for records that are written a moment later.
const MAX_OVER: usize = 2000;

struct Running {
    data: PathBuf,
    tool: String,
    secret: String,
    key: String,
    guard: Arc<Guard>,
}

#[derive(Default)]
struct Book {
    running: Vec<Running>,
    /// (data folder, session key) of tests that are over, the oldest first.
    over: VecDeque<(PathBuf, String)>,
}

static BOOK: Mutex<Book> = Mutex::new(Book { running: Vec::new(), over: VecDeque::new() });

fn book() -> std::sync::MutexGuard<'static, Book> {
    BOOK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whose session a hook message belongs to.
pub enum Whose {
    /// The person's own work (as far as anyone can tell).
    Person,
    Test(Arc<Guard>),
    /// It has the name of a test, but no such test is running for this tool.
    Nobody,
}

pub fn whose(app: &AppRef, tool: &str, session: &str) -> Whose {
    let session = session.trim();
    if !session.get(..PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(PREFIX)) {
        return Whose::Person;
    }
    match book().running.iter().find(|r| r.data == app.data && r.tool == tool && r.secret == session) {
        Some(r) => Whose::Test(r.guard.clone()),
        None => Whose::Nobody,
    }
}

/// The memory a running test session is kept in, by AgentWarden's key for it.
pub fn guard_of(app: &AppRef, key: &str) -> Option<Arc<Guard>> {
    book().running.iter().find(|r| r.key == key && r.data == app.data).map(|r| r.guard.clone())
}

/// Every audit record that names a test session says so. Called for each record, so that no
/// part can forget it.
pub fn mark_tests(data: &std::path::Path, d: &mut Draft) {
    let is_test = match d.details.get("session").and_then(Value::as_str) {
        Some(key) => {
            let b = book();
            b.running.iter().any(|r| r.key == key && r.data == data) || b.over.iter().any(|(folder, k)| k == key && folder == data)
        }
        None => false,
    };
    if is_test {
        d.details["lab"] = json!(true);
    }
}

/// One test session. It ends when this is dropped.
pub struct TestSession {
    app: AppRef,
    secret: String,
    key: String,
    guard: Arc<Guard>,
}

impl TestSession {
    /// Starts a test session for messages in this tool's format.
    pub fn start(app: &AppRef, tool: &str) -> anyhow::Result<Self> {
        let secret = format!("{PREFIX}{}", crate::state::random_hex32()?);
        let key = warden_core::short_id();
        let guard = Arc::new(Guard::for_test_session(super::store::of(app), &key));
        book().running.push(Running { data: app.data.clone(), tool: tool.into(), secret: secret.clone(), key: key.clone(), guard: guard.clone() });
        Ok(Self { app: app.clone(), secret, key, guard })
    }

    /// What the messages name as their session. Only ever put in a hook message.
    pub fn secret(&self) -> &str {
        &self.secret
    }

    /// AgentWarden's key for it: what the audit records name.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Whether a message of this session reached this daemon.
    pub fn reached(&self) -> bool {
        self.guard.session(&self.key, |_| ()).is_some()
    }
}

impl Drop for TestSession {
    fn drop(&mut self) {
        // The advisers forget what they keep per session (in memory).
        if self.reached() {
            crate::advise::session_ended(&self.app, &super::hook::view_of(&self.guard, &self.key));
        }
        let mut b = book();
        b.running.retain(|r| r.secret != self.secret);
        b.over.push_back((self.app.data.clone(), self.key.clone()));
        while b.over.len() > MAX_OVER {
            b.over.pop_front();
        }
    }
}
