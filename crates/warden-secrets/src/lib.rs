//! Credential storage for the AI API key. On Windows the key is encrypted with
//! DPAPI (CurrentUser scope): only this Windows user account can decrypt it. On macOS
//! it is a generic password in the user's login Keychain (service "AgentWarden"),
//! written through Security.framework (the security-framework crate), so the key never
//! appears on a command line; the data folder only holds the item's account name.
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

/// Order: env ANTHROPIC_API_KEY, then the encrypted store.
pub fn load_api_key(data_dir: &Path) -> Option<String> {
    if let Ok(k) = std::env::var("ANTHROPIC_API_KEY") {
        if !k.trim().is_empty() {
            return Some(k.trim().to_string());
        }
    }
    load_stored(data_dir)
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

/// macOS: the user's login Keychain. The data folder keeps only a small marker file with
/// the item's account name (never the key), so several data folders (tests, a second
/// copy) never share or overwrite each other's key.
#[cfg(target_os = "macos")]
mod keychain {
    use anyhow::{Context, Result};
    use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};
    use std::path::{Path, PathBuf};

    pub const SERVICE: &str = "AgentWarden";
    const NOT_FOUND: i32 = -25300; // errSecItemNotFound

    pub fn marker(data_dir: &Path) -> PathBuf {
        data_dir.join("secrets").join("anthropic.keychain")
    }

    fn account(data_dir: &Path) -> Option<String> {
        let a = std::fs::read_to_string(marker(data_dir)).ok()?;
        let a = a.trim();
        (a.starts_with("anthropic-") && a.len() <= 64 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then(|| a.to_string())
    }

    fn new_account() -> Result<String> {
        use std::io::Read;
        let mut b = [0u8; 12];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
        Ok(format!("anthropic-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
    }

    pub fn load(data_dir: &Path) -> Option<String> {
        let a = account(data_dir)?;
        let v = get_generic_password(SERVICE, &a).ok()?;
        String::from_utf8(v).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    }

    pub fn store(data_dir: &Path, key: &str) -> Result<()> {
        let a = match account(data_dir) {
            Some(a) => a,
            None => new_account()?,
        };
        set_generic_password(SERVICE, &a, key.trim().as_bytes()).map_err(|e| anyhow::anyhow!("storing the key in the Keychain failed: {}", e.message().unwrap_or_else(|| format!("{e:?}"))))?;
        let m = marker(data_dir);
        std::fs::create_dir_all(m.parent().unwrap())?;
        std::fs::write(&m, &a).with_context(|| format!("writing {}", m.display()))?;
        Ok(())
    }

    pub fn delete(data_dir: &Path) -> Result<()> {
        let Some(a) = account(data_dir) else {
            let _ = std::fs::remove_file(marker(data_dir));
            return Ok(());
        };
        match delete_generic_password(SERVICE, &a) {
            Ok(()) => {}
            Err(e) if e.code() == NOT_FOUND => {}
            Err(e) => anyhow::bail!("removing the key from the Keychain failed: {}", e.message().unwrap_or_else(|| format!("{e:?}"))),
        }
        std::fs::remove_file(marker(data_dir))?;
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
