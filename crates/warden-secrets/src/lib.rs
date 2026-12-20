//! Credential storage for the AI API key. On Windows the key is encrypted with
//! DPAPI (CurrentUser scope): only this Windows user account can decrypt it, and
//! the sandboxed agent never receives it (it gets a per-sandbox gateway token).
//!
//! On Linux and macOS the key is stored as plain text in a file only this user can read
//! (0600, in a 0700 folder). That is weaker than DPAPI: any program running as this
//! user can read it. Sandboxed agents cannot (the file is not in their file tree), and
//! they never receive the key. A Secret Service (D-Bus) keyring is not used in this build.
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
#[cfg(unix)]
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
    let p = key_path(data_dir);
    if p.exists() {
        std::fs::remove_file(p)?;
    }
    Ok(())
}

pub fn stored_key_exists(data_dir: &Path) -> bool {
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

// Linux and macOS: no encryption (see the top of this file); the file's permissions
// are the protection.
#[cfg(not(windows))]
fn protect(data: &[u8]) -> Result<Vec<u8>> {
    Ok(data.to_vec())
}
#[cfg(not(windows))]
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

#[cfg(all(test, unix))]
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
