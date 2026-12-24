//! AgentWarden's rules for the page "Try AgentWarden in your browser" (`demo/site`): the same
//! code the service runs (`warden_core`), compiled to WebAssembly, with one small door:
//! a question in JSON goes in, an answer in JSON comes out.
//!
//! No files, no network, no clock, nothing kept between two questions. Everything a decision
//! needs (the pretend computer's files, the session, the settings) is in the question.
//!
//! What the service adds between the rules and the person (which opinions count, the words of
//! the question, what is copied before a delete, Undo) lives in `crates/wardend`, which only
//! builds for a real computer. Those parts are ported here, sentence by sentence, and
//! `tests/site-shape.mjs` runs the same steps through the real program and compares.
use serde_json::{json, Value};
use warden_core::guard::{self, GuardConfig};

mod advisers;
mod check;
mod copies;
mod disk;
mod record;
#[cfg(test)]
mod tests;
mod words;

/// Answers one question. A question that makes no sense gets `{"error": "…"}`.
pub fn answer(q: &Value) -> Value {
    let done = match q["op"].as_str().unwrap_or_default() {
        "about" => about(q),
        "validate" => validate(q),
        "check" => read(q).map(|ask| check::check(&ask)),
        "after" => read(q).map(|ask| check::after(&ask, q["output"].as_str().unwrap_or_default(), q["failed"] == true)),
        "prompt" => check::prompt(q),
        "plan" => check::plan_brief(q),
        "changes" => read(&q["files"]).map(|files: Vec<copies::FileRec>| copies::changes(&files, &disk::Disk::read(&q["disk"]))),
        "later" => read(&q["files"]).map(|files: Vec<copies::FileRec>| copies::later(&files, &disk::Disk::read(&q["disk"]), &q["texts"])),
        "restore" => copies::restore(q),
        "seal" => record::seal(q),
        "verify" => record::verify(q),
        "trust" => record::trust(q),
        "alarm" => record::alarm(q),
        "light" => words::light(q),
        other => Err(format!("\"{other}\" is not a question this engine knows")),
    };
    done.unwrap_or_else(|why| json!({ "error": why }))
}

fn read<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| e.to_string())
}

/// The profiles and the kinds of action with their real texts, for the settings.
fn about(q: &Value) -> Result<Value, String> {
    let cfg: GuardConfig = read(&q["config"]).unwrap_or_default();
    Ok(json!({ "version": env!("CARGO_PKG_VERSION"), "config": cfg, "profiles": guard::profiles(&cfg), "categories": guard::categories_on(guard::System::Windows) }))
}

/// Settings from the dashboard, checked and tidied as the service does it.
fn validate(q: &Value) -> Result<Value, String> {
    let cfg = read(&q["config"]).map_err(|e| format!("These settings cannot be used: {e}."))?;
    guard::validate(cfg).map(|c| json!({ "config": c }))
}

// ---- the door for WebAssembly ----

/// Room for a question of `len` bytes.
#[no_mangle]
pub extern "C" fn aw_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr` and `len` as given out by [`aw_alloc`] or [`aw_call`], once.
#[no_mangle]
pub unsafe extern "C" fn aw_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)))
}

/// The answer to the question in `ptr..ptr+len`: where it lies (upper 32 bits) and its length.
///
/// # Safety
/// `ptr..ptr+len` holds the question, written after `aw_alloc(len)`.
#[no_mangle]
pub unsafe extern "C" fn aw_call(ptr: *const u8, len: usize) -> u64 {
    let out = match serde_json::from_slice::<Value>(std::slice::from_raw_parts(ptr, len)) {
        Ok(q) => answer(&q),
        Err(e) => json!({ "error": e.to_string() }),
    };
    let mut out = serde_json::to_vec(&out).unwrap_or_default().into_boxed_slice();
    let (at, len) = (out.as_mut_ptr(), out.len());
    std::mem::forget(out);
    ((at as usize as u64) << 32) | len as u64
}
