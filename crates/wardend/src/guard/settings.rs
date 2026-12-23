//! The person's protection settings on disk (`<data>/guard.json`), and what holds while that
//! file cannot be used.
//!
//! Only when there never was one do the standard settings apply without a word. Otherwise:
//!
//! - **The last settings that could be read stay in use** ([`LAST_SETTINGS`], a copy that is kept
//!   for this). They are the person's own: the same level, the same protected folders, the same
//!   trusted sites. Nothing surprises them less, and damaging or deleting the file loosens
//!   nothing. Without a copy (the first start of a version that keeps one) nobody can say what
//!   they chose, and the Strict level stands in: it asks too often, never too seldom, and the
//!   light says why. The standard level would be the quiet way to lose a stricter one.
//! - **A damaged file is set aside** as `guard.json.bad`, and the last settings take its place:
//!   the hook program and other parts read that file themselves.
//! - **A file another program has open is left alone.** It is most likely whole. It is read again
//!   until that works, and nothing is saved over it before.
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use warden_core::guard::GuardConfig;
use warden_core::hz_light;
use warden_core::ownfile::{self, Found, LAST_SETTINGS, SETTINGS};

use crate::state::{private_dir, write_atomic};

/// Why the settings in use are not the ones in the person's file. Kept with the other notes
/// until the person has seen it: after the next start nothing else would tell.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Unread {
    /// What is wrong with the file, to follow its name. Empty: another program has it open.
    pub why: String,
    /// The file is still in its place, so it is read again, and nothing is saved over it.
    pub in_place: bool,
    /// The name it was set aside under.
    pub kept_as: Option<String>,
    /// There were no earlier settings to go on with: the Strict level stands in for them.
    pub strict: bool,
}

impl Unread {
    /// The light's word for it (see `store::problem_text`).
    pub fn problem(&self) -> &'static str {
        if self.in_place { "settings_held" } else { "settings" }
    }

    pub fn sentence(&self) -> String {
        hz_light::settings_unread(&self.why, self.in_place, self.kept_as.as_deref(), self.strict)
    }
}

/// The settings to use and, when they are not the ones in the person's file, why. Mends what can
/// be mended on the way. `before`: what the last look said, unless that is settled.
pub fn read(data: &Path, wait: Duration, before: Option<&Unread>) -> (GuardConfig, Option<Unread>) {
    let file = data.join(SETTINGS);
    let last = ownfile::last_settings(data);
    let found = ownfile::text_patiently(&file, wait);
    let (why, in_place, kept_as) = match &found {
        Found::Good(text) => match ownfile::settings_in(text) {
            Ok(cfg) => {
                // Saved with a byte order mark or as UTF-16: other parts read plain UTF-8 only.
                if std::fs::read(&file).is_ok_and(|raw| raw != text.as_bytes()) {
                    let _ = write_atomic(&file, text.as_bytes());
                }
                // Settings that were put back at an earlier start are still news to the person.
                // What differs from them is what they saved since.
                let put_back = before.filter(|b| !b.in_place && !b.strict && last.as_ref() == Some(&cfg)).cloned();
                keep(data, &cfg);
                return (cfg, put_back);
            }
            Err(why) => set_aside(&file, why),
        },
        Found::Bad(why) => set_aside(&file, why.clone()),
        Found::Held => (String::new(), true, None),
        Found::Nothing => match before {
            None if last.is_none() => return (GuardConfig::default(), None),
            // Set aside at an earlier start, and none were saved since.
            Some(b) if !b.why.is_empty() => (b.why.clone(), false, b.kept_as.clone()),
            _ => ("is gone".into(), false, None),
        },
    };
    if let Some(text) = last.as_ref().filter(|_| !in_place).and_then(|cfg| serde_json::to_vec_pretty(cfg).ok()) {
        let _ = write_atomic(&file, &text);
    }
    let strict = last.is_none();
    (last.unwrap_or_else(|| GuardConfig { profile: "strict".into(), ..Default::default() }), Some(Unread { why, in_place, kept_as, strict }))
}

/// Moves a file that cannot be used out of the way, for the person to look into. One that was
/// kept earlier stays, too.
fn set_aside(file: &Path, why: String) -> (String, bool, Option<String>) {
    let bad = format!("{SETTINGS}.bad");
    let name = if file.with_file_name(&bad).exists() { format!("{bad}-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S")) } else { bad };
    let kept_as = std::fs::rename(file, file.with_file_name(&name)).ok().map(|()| name);
    (why, kept_as.is_none(), kept_as)
}

/// Remembers settings that could be read, or were just saved, as the last ones.
pub fn keep(data: &Path, cfg: &GuardConfig) {
    let file = data.join(LAST_SETTINGS);
    if ownfile::last_settings(data).as_ref() == Some(cfg) {
        return;
    }
    let _ = file.parent().map(private_dir);
    if let Err(e) = serde_json::to_vec_pretty(cfg).map_err(anyhow::Error::from).and_then(|text| write_atomic(&file, &text)) {
        eprintln!("Guard mode: the copy of the settings could not be saved: {e:#}");
    }
}
