//! Reading the small files AgentWarden keeps for the person, above all their protection
//! settings (`<data>/guard.json`). The daemon and the hook program share it.
//!
//! One rule: **only "there is no such file" means that nothing was saved yet.** A file that is
//! there and cannot be used must not look like a missing one. Whoever takes it for one goes on
//! with the standard settings as if the person had chosen them, and the next save writes over
//! the file.
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;

use crate::guard::{validate, GuardConfig};

/// How long somebody who needs a file waits while another program has it open.
pub const WAIT: Duration = Duration::from_millis(1500);
/// The person's protection settings, in the data folder.
pub const SETTINGS: &str = "guard.json";
/// A copy of the last ones that could be read, for when that file cannot be.
pub const LAST_SETTINGS: &str = "guard/last-settings.json";

/// What there is in a file.
#[derive(Debug, Clone, PartialEq)]
pub enum Found<T> {
    /// There is no such file.
    Nothing,
    Good(T),
    /// What is in it cannot be used. The reason follows the file's name: "ends in the middle".
    Bad(String),
    /// Another program has it open and lets nobody else read it: a backup, a virus scanner, an
    /// editor that is saving. It is most likely whole, and free again in a moment, so nobody
    /// may move it or write over it.
    Held,
}

impl<T> Found<T> {
    fn and_then<U>(self, f: impl FnOnce(T) -> Result<U, String>) -> Found<U> {
        match self {
            Found::Good(v) => f(v).map_or_else(Found::Bad, Found::Good),
            Found::Bad(why) => Found::Bad(why),
            Found::Held => Found::Held,
            Found::Nothing => Found::Nothing,
        }
    }

    pub fn good(self) -> Option<T> {
        if let Found::Good(v) = self { Some(v) } else { None }
    }
}

/// Whether a file could not be opened because another program keeps it to itself (Windows'
/// errors 32 and 33). Linux and macOS let everybody read it all the same.
pub fn is_held(e: &std::io::Error) -> bool {
    cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33))
}

/// The text a file's bytes stand for. AgentWarden writes UTF-8. The person's editor or PowerShell
/// may have saved the file since with a byte order mark in front, or as UTF-16 with one: that says
/// the same. None: it is something else, such as text in the code page of another country.
pub fn decode(bytes: Vec<u8>) -> Option<String> {
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes.chunks(2).map(|c| Some(unit([c[0], *c.get(1)?]))).collect::<Option<_>>()?;
        String::from_utf16(&units).ok()
    };
    match bytes.as_slice() {
        [0xEF, 0xBB, 0xBF, rest @ ..] => std::str::from_utf8(rest).ok().map(str::to_string),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => String::from_utf8(bytes).ok(),
    }
}

/// A file's text, as [`decode`] reads it.
pub fn text(path: &Path) -> Found<String> {
    match std::fs::read(path) {
        Ok(bytes) => decode(bytes).map_or_else(|| Found::Bad("is not saved as UTF-8 text".into()), Found::Good),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Found::Nothing,
        Err(e) if is_held(&e) => Found::Held,
        Err(e) => Found::Bad(format!("could not be opened ({e})")),
    }
}

/// [`text`], tried again for up to `wait` while another program holds the file.
pub fn text_patiently(path: &Path, wait: Duration) -> Found<String> {
    let give_up = Instant::now() + wait;
    loop {
        match text(path) {
            Found::Held if Instant::now() < give_up => std::thread::sleep(Duration::from_millis(100)),
            found => return found,
        }
    }
}

/// What a text says as JSON. Err: why it cannot be used, to follow the file's name.
pub fn parse<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|e| {
        if text.trim().is_empty() {
            "is empty".into()
        } else if e.is_eof() {
            "ends in the middle".into()
        } else if e.is_data() {
            format!("says something in line {} that AgentWarden does not know", e.line())
        } else {
            format!("is damaged in line {}", e.line())
        }
    })
}

/// A file's JSON, with [`text_patiently`].
pub fn json<T: DeserializeOwned>(path: &Path, wait: Duration) -> Found<T> {
    text_patiently(path, wait).and_then(|text| parse(&text))
}

/// The protection settings a text holds, checked as when they are saved.
pub fn settings_in(text: &str) -> Result<GuardConfig, String> {
    // (A list would pass for settings that are all left out.)
    parse::<serde_json::Map<String, serde_json::Value>>(text)?;
    validate(parse(text)?).map_err(|e| format!("says something AgentWarden cannot use ({})", e.trim_end_matches('.')))
}

/// The last settings that could be read, if any ever were.
pub fn last_settings(data: &Path) -> Option<GuardConfig> {
    text(&data.join(LAST_SETTINGS)).and_then(|text| settings_in(&text)).good()
}

/// The person's settings, for a part that reads them itself: those in the file or, when it cannot
/// be used or is gone, the last ones that could be read. None: they have saved none.
pub fn settings(data: &Path) -> Option<GuardConfig> {
    text(&data.join(SETTINGS)).and_then(|text| settings_in(&text)).good().or_else(|| last_settings(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("aw-core-ownfile-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("guard")).unwrap();
        d
    }

    #[test]
    fn a_text_is_read_however_an_editor_saved_it() {
        let d = dir("text");
        let file = d.join("a.json");
        assert_eq!(text(&file), Found::Nothing);
        assert_eq!(text(&file.join("below a file that is not there")), Found::Nothing);
        let said = "{ \"protected_paths\": [\"C:\\\\Büro\", \"/home/🙂\"] }\r\n";
        let units = |f: fn(u16) -> [u8; 2]| said.encode_utf16().flat_map(f).collect::<Vec<u8>>();
        for bytes in [
            said.as_bytes().to_vec(),
            [&[0xEF, 0xBB, 0xBF], said.as_bytes()].concat(),
            [&[0xFF, 0xFE][..], &units(u16::to_le_bytes)].concat(),
            [&[0xFE, 0xFF][..], &units(u16::to_be_bytes)].concat(),
        ] {
            std::fs::write(&file, &bytes).unwrap();
            assert_eq!(text(&file), Found::Good(said.to_string()), "{:?}", &bytes[..4]);
        }
        // Another code page ("ü" is one byte there), half a character, and half a pair.
        for bytes in [b"{ \"a\": \"B\xFCro\" }".to_vec(), vec![0xFF, 0xFE, 0x7B], vec![0xFF, 0xFE, 0x3D, 0xD8], vec![0xEF, 0xBB, 0xBF, 0xC3]] {
            std::fs::write(&file, &bytes).unwrap();
            assert_eq!(text(&file), Found::Bad("is not saved as UTF-8 text".into()), "{bytes:?}");
        }
        assert!(matches!(text(&d), Found::Bad(why) if why.starts_with("could not be opened (")), "a folder of that name");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_reason_says_what_is_wrong_with_the_settings() {
        for (text, why) in [
            ("", "is empty"),
            (" \r\n", "is empty"),
            ("{ \"profile\": \"strict\", \"when_off\": ", "ends in the middle"),
            ("{\n  \"profile\": \"strict\",\n}", "is damaged in line 3"),
            ("{\n  \"profile\": 5 }", "says something in line 2 that AgentWarden does not know"),
            ("[]", "says something in line 1 that AgentWarden does not know"),
            ("{ \"profile\": \"relaxed\" }", "says something AgentWarden cannot use (\"relaxed\" is not a profile. Choose casual, developer, strict or custom)"),
        ] {
            assert_eq!(settings_in(text).unwrap_err(), why, "{text}");
        }
        assert_eq!(settings_in("{ \"profile\": \"strict\" }").unwrap().profile, "strict");
    }

    #[test]
    fn settings_that_cannot_be_used_are_not_taken_for_none() {
        let d = dir("last");
        let (file, last) = (d.join(SETTINGS), d.join(LAST_SETTINGS));
        let profile = || settings(&d).map(|c| c.profile);
        assert_eq!(profile(), None, "nothing was saved");
        std::fs::write(&last, r#"{ "profile": "strict" }"#).unwrap();
        assert_eq!(profile().as_deref(), Some("strict"), "the file is gone");
        std::fs::write(&file, r#"{ "profile": "developer" }"#).unwrap();
        assert_eq!(profile().as_deref(), Some("developer"));
        std::fs::write(&file, r#"{ "profile": "#).unwrap();
        assert_eq!(profile().as_deref(), Some("strict"), "the last ones that could be read");
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::write(&file, r#"{ "profile": "developer" }"#).unwrap();
            let open = std::fs::OpenOptions::new().read(true).share_mode(0).open(&file).unwrap();
            assert_eq!((text(&file), profile().as_deref()), (Found::Held, Some("strict")));
            // Somebody who waits gets what is in it.
            let waits = std::thread::spawn(move || text_patiently(&file, Duration::from_secs(60)));
            std::thread::sleep(Duration::from_millis(250));
            drop(open);
            assert!(matches!(waits.join().unwrap(), Found::Good(text) if text.contains("developer")));
        }
        std::fs::remove_file(&last).unwrap();
        std::fs::write(d.join(SETTINGS), "x").unwrap();
        assert_eq!(profile(), None, "nobody can say any more");
        let _ = std::fs::remove_dir_all(&d);
    }
}
