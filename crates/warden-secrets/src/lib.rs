//! Credential storage for the AI API key. On Windows the key is encrypted with
//! DPAPI (CurrentUser scope): only this Windows user account can decrypt it. On macOS
//! it is a generic password in the user's login Keychain (service "AgentWarden"),
//! written through Security.framework (the security-framework crate), so the key never
//! appears on a command line; the data folder only holds the item's account name. macOS gives
//! it without a question only to the very program that saved it. AgentWarden is another program
//! after every update, and its alert watcher always is: so wardend alone reads the key, once,
//! and hands it to the watcher (`key_line`).
//!
//! On Linux the key is stored as plain text in a file only this user can read
//! (0600, in a 0700 folder). That is weaker than DPAPI or the Keychain: any program running
//! as this user can read it. A Secret Service (D-Bus) keyring is not used in this build.
//!
//! On every system the sandboxed agent never receives the key (it gets a per-sandbox
//! gateway token), and sandboxes cannot reach the stored key.
use anyhow::Result;
use std::path::{Path, PathBuf};

fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("secrets").join("anthropic.key")
}

/// Order: env ANTHROPIC_API_KEY, then the encrypted store. On macOS this can take for as long as
/// the person needs to answer a window: see `api_key_now`.
pub fn load_api_key(data_dir: &Path) -> Option<String> {
    if let Ok(k) = std::env::var("ANTHROPIC_API_KEY") {
        if !k.trim().is_empty() {
            return Some(k.trim().to_string());
        }
    }
    load_stored(data_dir)
}

/// What looking for the key came to. (No `Debug`: the key must not get into a log by accident.)
pub enum Key {
    Here(String),
    /// None is saved, or it cannot be read: `key_problem` says which.
    Missing,
    /// macOS asks the person in a window whether this program may have it.
    Waiting,
}

/// As `load_api_key`, but it never waits for the person.
pub fn api_key_now(data_dir: &Path) -> Key {
    #[cfg(target_os = "macos")]
    if !env_key_set() {
        return keychain::now(data_dir);
    }
    load_api_key(data_dir).map_or(Key::Missing, Key::Here)
}

/// Whether there is a key to use. It never waits, and on macOS it does not read the key for that.
pub fn has_api_key(data_dir: &Path) -> bool {
    #[cfg(target_os = "macos")]
    return env_key_set() || keychain::usable(data_dir);
    #[cfg(not(target_os = "macos"))]
    load_api_key(data_dir).is_some()
}

/// Why the saved key cannot be used right now, in a sentence for the person. macOS only.
pub fn key_problem(data_dir: &Path) -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    if !env_key_set() {
        return keychain::problem(data_dir);
    }
    let _ = data_dir;
    None
}

#[cfg(target_os = "macos")]
fn env_key_set() -> bool {
    std::env::var("ANTHROPIC_API_KEY").is_ok_and(|k| !k.trim().is_empty())
}

/// How wardend tells its alert watcher the key on macOS: one line in the pipe that only the two of
/// them hold. "api-key" alone means that there is none.
pub fn key_line(key: Option<&str>) -> String {
    match key {
        Some(k) => format!("api-key {k}\n"),
        None => "api-key\n".into(),
    }
}

/// The longest line that `from_key_line` takes, without its end.
pub const KEY_LINE_MAX: usize = 1024;

/// The key in such a line. `None`: it is not one, and means nothing.
pub fn from_key_line(line: &[u8]) -> Option<Option<String>> {
    let line = std::str::from_utf8(line).ok().filter(|l| l.len() <= KEY_LINE_MAX)?;
    if line == "api-key" {
        return Some(None);
    }
    let key = line.strip_prefix("api-key ").filter(|k| !k.is_empty() && !k.contains(|c: char| c.is_whitespace() || c.is_control()))?;
    Some(Some(key.to_string()))
}

/// `wardend --save-key ACCOUNT`: not the service, but a second process of the same program, which
/// puts the key on its standard input into the Keychain (`keychain::store`). `None`: start normally.
#[cfg(target_os = "macos")]
pub fn helper_main() -> Option<i32> {
    keychain::helper_main()
}

#[cfg(target_os = "macos")]
fn load_stored(data_dir: &Path) -> Option<String> {
    keychain::load(data_dir)
}

#[cfg(not(target_os = "macos"))]
fn load_stored(data_dir: &Path) -> Option<String> {
    let p = key_path(data_dir);
    #[cfg(unix)]
    {
        // A file another program made readable for others is made private again.
        use std::os::unix::fs::PermissionsExt;
        if std::fs::symlink_metadata(&p).ok()?.file_type().is_symlink() {
            return None; // never read the key through a link
        }
        let mode = std::fs::metadata(&p).ok()?.permissions().mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).ok()?;
        }
    }
    let blob = std::fs::read(&p).ok()?;
    let plain = unprotect(&blob).ok()?;
    String::from_utf8(plain).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
pub fn store_api_key(data_dir: &Path, key: &str) -> Result<()> {
    keychain::store(data_dir, key)
}

#[cfg(not(target_os = "macos"))]
pub fn store_api_key(data_dir: &Path, key: &str) -> Result<()> {
    let p = key_path(data_dir);
    std::fs::create_dir_all(p.parent().unwrap())?;
    write_private(&p, &protect(key.trim().as_bytes())?)?;
    Ok(())
}

/// How the stored key is protected, in words for the dashboard.
pub fn protection() -> &'static str {
    if cfg!(windows) {
        "encrypted with Windows DPAPI for your user account"
    } else if cfg!(target_os = "macos") {
        "in your macOS login Keychain"
    } else {
        "plain text in a file only your user can read (0600); not encrypted"
    }
}

#[cfg(windows)]
fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(p, data)?;
    Ok(())
}

/// Unix: the folder 0700 and the file 0600 before any byte is written, then renamed
/// into place, so the key is never readable by others, not even for a moment.
#[cfg(all(unix, not(target_os = "macos")))]
fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = p.parent().unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let tmp = dir.join(format!(".anthropic.key.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, p)?;
    Ok(())
}

pub fn delete_api_key(data_dir: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    keychain::delete(data_dir)?;
    let p = key_path(data_dir);
    if p.exists() {
        std::fs::remove_file(p)?;
    }
    Ok(())
}

pub fn stored_key_exists(data_dir: &Path) -> bool {
    #[cfg(target_os = "macos")]
    if keychain::marker(data_dir).exists() {
        return true;
    }
    key_path(data_dir).exists()
}

#[cfg(windows)]
fn protect(data: &[u8]) -> Result<Vec<u8>> {
    dpapi(data, true)
}
#[cfg(windows)]
fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
    dpapi(data, false)
}

#[cfg(windows)]
fn dpapi(data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe {
        if encrypt {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
    };
    if ok == 0 {
        anyhow::bail!("DPAPI {} failed: {}", if encrypt { "encrypt" } else { "decrypt" }, std::io::Error::last_os_error());
    }
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe { LocalFree(out.pbData as _) };
    Ok(v)
}

// Linux: no encryption (see the top of this file); the file's permissions are the
// protection.
#[cfg(not(any(windows, target_os = "macos")))]
fn protect(data: &[u8]) -> Result<Vec<u8>> {
    Ok(data.to_vec())
}
#[cfg(not(any(windows, target_os = "macos")))]
fn unprotect(data: &[u8]) -> Result<Vec<u8>> {
    Ok(data.to_vec())
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn roundtrip() {
        let enc = super::protect(b"sk-test").unwrap();
        assert_ne!(enc, b"sk-test");
        assert_eq!(super::unprotect(&enc).unwrap(), b"sk-test");
    }
}

#[cfg(all(test, unix, not(target_os = "macos")))]
mod unix_tests {
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_key_file_is_private_and_made_private_again() {
        // The variable would win over the file.
        if std::env::var_os("ANTHROPIC_API_KEY").is_some() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("aw-secrets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        super::store_api_key(&dir, " sk-test-1 ").unwrap();
        let p = super::key_path(&dir);
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(super::load_api_key(&dir).as_deref(), Some("sk-test-1"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(super::load_api_key(&dir).as_deref(), Some("sk-test-1"));
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        super::delete_api_key(&dir).unwrap();
        assert!(!super::stored_key_exists(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// One reading of the key for everybody who needs it. macOS may ask the person first, for as long
/// as they take, and would ask again at every reading. So it is read once, on a thread of its own;
/// a "no" counts until there is a new key or the program starts again.
#[cfg(any(target_os = "macos", test))]
mod once {
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    /// What the store said.
    pub enum Read {
        Key(String),
        Refused,
        /// The person deleted it in macOS's own program for passwords.
        Gone,
    }

    #[derive(Clone)]
    pub enum Known {
        Unread,
        Asking(Instant),
        Key(String),
        Refused,
        Gone,
    }

    #[derive(Default)]
    pub struct Once {
        /// The number changes with every saved or removed key: an answer to an older question is
        /// then of no use any more.
        state: Mutex<(u64, Known)>,
        changed: Condvar,
    }

    impl Default for Known {
        fn default() -> Self {
            Known::Unread
        }
    }

    /// A normal reading takes milliseconds. After this long, macOS is asking the person.
    pub const ASKS_AFTER: Duration = Duration::from_secs(2);

    impl Once {
        /// What is known; the first call starts the reading.
        pub fn now(self: &Arc<Self>, read: impl FnOnce() -> Read + Send + 'static) -> Known {
            let mut s = self.state.lock().unwrap();
            if matches!(s.1, Known::Unread) {
                s.1 = Known::Asking(Instant::now());
                let (me, question) = (self.clone(), s.0);
                std::thread::spawn(move || {
                    let known = match read() {
                        Read::Key(k) => Known::Key(k),
                        Read::Refused => Known::Refused,
                        Read::Gone => Known::Gone,
                    };
                    let mut s = me.state.lock().unwrap();
                    if s.0 == question {
                        s.1 = known;
                    }
                    me.changed.notify_all();
                });
            }
            s.1.clone()
        }

        /// The key, however long the person takes.
        pub fn wait(self: &Arc<Self>, read: impl FnOnce() -> Read + Send + 'static) -> Option<String> {
            self.now(read);
            let mut s = self.state.lock().unwrap();
            while matches!(s.1, Known::Asking(_)) {
                s = self.changed.wait(s).unwrap();
            }
            match &s.1 {
                Known::Key(k) => Some(k.clone()),
                _ => None,
            }
        }

        /// A new key, or none. Whoever still waits for the old one goes on with it at once.
        pub fn set(&self, key: Option<&str>) {
            let mut s = self.state.lock().unwrap();
            *s = (s.0 + 1, key.map_or(Known::Unread, |k| Known::Key(k.to_string())));
            self.changed.notify_all();
        }

        pub fn known(&self) -> Known {
            self.state.lock().unwrap().1.clone()
        }

        pub fn problem(&self) -> Option<&'static str> {
            match self.known() {
                Known::Refused => Some("macOS did not let AgentWarden read the saved API key. Save the key again. Or restart AgentWarden, and choose \"Always Allow\" when macOS asks."),
                Known::Asking(since) if since.elapsed() >= ASKS_AFTER => Some("macOS asks you in a window whether wardend, AgentWarden's service, may read the saved API key. Choose \"Always Allow\" there."),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod once_tests {
    use super::once::{Known, Once, Read, ASKS_AFTER};
    use super::{from_key_line, key_line, KEY_LINE_MAX};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    /// Like the Keychain with its window open: the reading ends when the test answers.
    fn window(reads: &Arc<AtomicUsize>) -> (mpsc::Sender<Read>, impl FnOnce() -> Read + Send + 'static) {
        let (answer, asked) = mpsc::channel();
        let reads = reads.clone();
        (answer, move || {
            reads.fetch_add(1, Ordering::SeqCst);
            asked.recv().unwrap_or(Read::Gone)
        })
    }

    #[test]
    fn the_key_is_read_once_for_everybody() {
        let (once, reads) = (Arc::new(Once::default()), Arc::new(AtomicUsize::new(0)));
        let (answer, read) = window(&reads);
        assert!(matches!(once.now(read), Known::Asking(_)), "whoever may not wait goes on");
        let waiting: Vec<_> = (0..4).map(|_| { let once = once.clone(); std::thread::spawn(move || once.wait(|| panic!("a second reading"))) }).collect();
        answer.send(Read::Key("sk-1".into())).unwrap();
        for w in waiting {
            assert_eq!(w.join().unwrap().as_deref(), Some("sk-1"));
        }
        assert!(matches!(once.now(|| panic!("a second reading")), Known::Key(k) if k == "sk-1"));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert!(once.problem().is_none());
    }

    #[test]
    fn a_refusal_counts_until_there_is_a_new_key() {
        let once = Arc::new(Once::default());
        assert_eq!(once.wait(|| Read::Refused), None);
        assert_eq!(once.wait(|| panic!("macOS would ask again")), None);
        assert!(once.problem().unwrap().starts_with("macOS did not let AgentWarden read the saved API key. Save the key again."));
        once.set(Some("sk-2"));
        assert_eq!(once.wait(|| panic!("it is known")).as_deref(), Some("sk-2"));
        assert!(once.problem().is_none());
    }

    #[test]
    fn a_new_key_does_not_wait_for_the_window_about_the_old_one() {
        let (once, reads) = (Arc::new(Once::default()), Arc::new(AtomicUsize::new(0)));
        let (answer, read) = window(&reads);
        once.now(read);
        let waiting = { let once = once.clone(); std::thread::spawn(move || once.wait(|| panic!("a second reading"))) };
        once.set(Some("sk-new"));
        assert_eq!(waiting.join().unwrap().as_deref(), Some("sk-new"));
        // The person answers the old window at last: too late to count.
        answer.send(Read::Key("sk-old".into())).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(matches!(once.known(), Known::Key(k) if k == "sk-new"));
        // Removed: nobody gets the copy in memory any more.
        once.set(None);
        assert_eq!(once.wait(|| Read::Gone), None);
        assert!(once.problem().is_none(), "no key is no problem");
    }

    #[test]
    fn an_open_window_is_said_after_a_moment() {
        let (once, reads) = (Arc::new(Once::default()), Arc::new(AtomicUsize::new(0)));
        let (_answer, read) = window(&reads);
        once.now(read);
        assert!(once.problem().is_none(), "a normal reading is no news");
        let until = Instant::now() + ASKS_AFTER + Duration::from_secs(5);
        while once.problem().is_none() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(once.problem().unwrap().contains("Always Allow"));
    }

    #[test]
    fn the_line_to_the_watcher_has_one_form() {
        for key in [Some("sk-ant-api03-abc_DEF-123"), None] {
            let line = key_line(key);
            assert_eq!(from_key_line(line.strip_suffix('\n').unwrap().as_bytes()), Some(key.map(String::from)));
        }
        for other in [&b""[..], b"api-key ", b"api-key two words", b"api-key x\r", b"API-KEY sk-1", b"api-keysk-1", b"key sk-1", b"\xff\xfe", format!("api-key {}", "x".repeat(KEY_LINE_MAX)).as_bytes()] {
            assert_eq!(from_key_line(other), None, "{other:?}");
        }
    }
}

/// macOS: the user's login Keychain. The data folder keeps only a small marker file with
/// the item's account name (never the key), so several data folders (tests, a second
/// copy) never share or overwrite each other's key.
#[cfg(target_os = "macos")]
mod keychain {
    use super::once::{Known, Once, Read};
    use super::Key;
    use anyhow::{Context, Result};
    use security_framework::passwords::{get_generic_password, set_generic_password};
    use std::io::{Read as _, Write as _};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    pub const SERVICE: &str = "AgentWarden";
    const NOT_FOUND: i32 = -25300; // errSecItemNotFound
    /// The same from `/usr/bin/security`: the last byte of it.
    const NOT_FOUND_EXIT: i32 = 44;
    const SAVE: &str = "--save-key";

    pub fn marker(data_dir: &Path) -> PathBuf {
        data_dir.join("secrets").join("anthropic.keychain")
    }

    fn account(data_dir: &Path) -> Option<String> {
        std::fs::read_to_string(marker(data_dir)).ok().and_then(|a| valid(a.trim()))
    }

    fn valid(a: &str) -> Option<String> {
        (a.starts_with("anthropic-") && a.len() <= 64 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then(|| a.to_string())
    }

    fn new_account() -> Result<String> {
        let mut b = [0u8; 12];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
        Ok(format!("anthropic-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
    }

    /// What this process knows about the key of each data folder.
    fn once(data_dir: &Path) -> Arc<Once> {
        static KNOWN: Mutex<Vec<(PathBuf, Arc<Once>)>> = Mutex::new(Vec::new());
        let mut all = KNOWN.lock().unwrap();
        if let Some((_, o)) = all.iter().find(|(d, _)| d == data_dir) {
            return o.clone();
        }
        let o = Arc::new(Once::default());
        all.push((data_dir.to_path_buf(), o.clone()));
        o
    }

    /// Readings that have not come back; macOS may have its window open. Until then every other
    /// call of this process into the Keychain waits as well.
    static READING: AtomicUsize = AtomicUsize::new(0);

    struct Reading;

    impl Reading {
        fn begin() -> Self {
            READING.fetch_add(1, Ordering::SeqCst);
            Reading
        }
    }

    impl Drop for Reading {
        fn drop(&mut self) {
            READING.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn read(account: String) -> impl FnOnce() -> Read + Send + 'static {
        let reading = Reading::begin();
        move || {
            let said = get_generic_password(SERVICE, &account);
            drop(reading);
            match said {
                Ok(v) => String::from_utf8(v).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).map_or(Read::Gone, Read::Key),
                Err(e) if e.code() == NOT_FOUND => Read::Gone,
                Err(_) => Read::Refused,
            }
        }
    }

    fn add(account: &str, key: &str) -> Result<()> {
        set_generic_password(SERVICE, account, key.as_bytes()).map_err(|e| anyhow::anyhow!("{}", e.message().unwrap_or_else(|| format!("{e:?}"))))
    }

    pub fn helper_main() -> Option<i32> {
        let mut args = std::env::args_os().skip(1);
        if args.next()? != SAVE {
            return None;
        }
        let mut key = String::new();
        let given = std::io::stdin().take(4096).read_to_string(&mut key).is_ok() && !key.trim().is_empty();
        match args.next().and_then(|a| valid(a.to_str()?)).filter(|_| given) {
            Some(a) => match add(&a, key.trim()) {
                Ok(()) => Some(0),
                Err(e) => {
                    eprintln!("{e:#}");
                    Some(1)
                }
            },
            None => Some(2),
        }
    }

    /// With macOS's own tool. The library deletes only what this very program saved, so not a key
    /// from before an update ("Invalid attempt to change the owner of this item"), and it would
    /// wait for an open window. The command line holds the item's name and nothing secret.
    fn remove(account: &str) -> Result<()> {
        match run(Command::new("/usr/bin/security").args(["delete-generic-password", "-s", SERVICE, "-a", account]), "")? {
            (Some(0 | NOT_FOUND_EXIT), _) => Ok(()),
            (_, said) => anyhow::bail!("{said}"),
        }
    }

    /// Runs a program to its end, for ten seconds at most: its exit code and what it complained of.
    fn run(program: &mut Command, input: &str) -> Result<(Option<i32>, String)> {
        let mut child = program.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
        // Closed right after that, which is the end of the input. (An error: it has ended already.)
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let until = Instant::now() + Duration::from_secs(10);
        let ended = loop {
            if let Some(ended) = child.try_wait()? {
                break ended;
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("macOS still asks about the saved key in a window. Answer it there, then try again.");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut said = String::new();
        let _ = child.stderr.take().unwrap().take(500).read_to_string(&mut said);
        Ok((ended.code(), said.trim().to_string()))
    }

    pub fn load(data_dir: &Path) -> Option<String> {
        once(data_dir).wait(read(account(data_dir)?))
    }

    pub fn now(data_dir: &Path) -> Key {
        let Some(a) = account(data_dir) else { return Key::Missing };
        match once(data_dir).now(read(a)) {
            Known::Key(k) => Key::Here(k),
            Known::Unread | Known::Asking(_) => Key::Waiting,
            Known::Refused | Known::Gone => Key::Missing,
        }
    }

    pub fn usable(data_dir: &Path) -> bool {
        account(data_dir).is_some() && !matches!(once(data_dir).known(), Known::Refused | Known::Gone)
    }

    pub fn problem(data_dir: &Path) -> Option<&'static str> {
        account(data_dir).and_then(|_| once(data_dir).problem())
    }

    /// A new item every time: macOS lets only the program that made an item read it without a
    /// question, and the old one may be from before an update.
    pub fn store(data_dir: &Path, key: &str) -> Result<()> {
        let (old, a, key) = (account(data_dir), new_account()?, key.trim());
        let added = if READING.load(Ordering::SeqCst) == 0 {
            add(&a, key)
        } else {
            // Another process of the same program does not wait for this one's window.
            run(Command::new(std::env::current_exe()?).args([SAVE, a.as_str()]), key).and_then(|(code, said)| if code == Some(0) { Ok(()) } else { Err(anyhow::anyhow!("{said}")) })
        };
        added.map_err(|e| anyhow::anyhow!("storing the key in the Keychain failed: {e:#}"))?;
        let m = marker(data_dir);
        let noted = std::fs::create_dir_all(m.parent().unwrap()).and_then(|_| std::fs::write(&m, &a)).with_context(|| format!("writing {}", m.display()));
        if noted.is_err() {
            let _ = remove(&a);
            return noted;
        }
        once(data_dir).set(Some(key));
        if let Some(Err(e)) = old.map(|old| remove(&old)) {
            eprintln!("the older API key is still in the Keychain (service \"{SERVICE}\"): {e:#}");
        }
        Ok(())
    }

    pub fn delete(data_dir: &Path) -> Result<()> {
        let Some(a) = account(data_dir) else {
            let _ = std::fs::remove_file(marker(data_dir));
            once(data_dir).set(None);
            return Ok(());
        };
        remove(&a).map_err(|e| anyhow::anyhow!("removing the key from the Keychain failed: {e:#}"))?;
        std::fs::remove_file(marker(data_dir))?;
        once(data_dir).set(None);
        Ok(())
    }
}

/// Writes to the real login Keychain, so it runs only when CI (or a developer) asks for
/// it with WARDEN_TEST_KEYCHAIN=1. It uses its own temporary data folder and account,
/// and removes the item again.
#[cfg(all(test, target_os = "macos"))]
mod keychain_tests {
    #[test]
    fn roundtrip_in_the_login_keychain() {
        if std::env::var("WARDEN_TEST_KEYCHAIN").as_deref() != Ok("1") {
            eprintln!("skipped: set WARDEN_TEST_KEYCHAIN=1 to test the Keychain");
            return;
        }
        std::env::remove_var("ANTHROPIC_API_KEY");
        let dir = std::env::temp_dir().join(format!("aw-keychain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!super::stored_key_exists(&dir));
        super::store_api_key(&dir, " sk-test-keychain-123 ").unwrap();
        assert!(super::stored_key_exists(&dir));
        let marker = std::fs::read_to_string(super::keychain::marker(&dir)).unwrap();
        assert!(!marker.contains("sk-test"), "the key must not be in the data folder");
        assert_eq!(super::load_api_key(&dir).as_deref(), Some("sk-test-keychain-123"));
        super::store_api_key(&dir, "sk-test-keychain-456").unwrap();
        assert_eq!(super::load_api_key(&dir).as_deref(), Some("sk-test-keychain-456"));
        super::delete_api_key(&dir).unwrap();
        assert!(!super::stored_key_exists(&dir));
        assert_eq!(super::load_api_key(&dir), None);
        super::delete_api_key(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
