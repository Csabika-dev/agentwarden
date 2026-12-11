//! Credential storage for the AI API key. On Windows the key is encrypted with
//! DPAPI (CurrentUser scope): only this Windows user account can decrypt it, and
//! the sandboxed agent never receives it (it gets a per-sandbox gateway token).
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
    let blob = std::fs::read(key_path(data_dir)).ok()?;
    let plain = unprotect(&blob).ok()?;
    String::from_utf8(plain).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn store_api_key(data_dir: &Path, key: &str) -> Result<()> {
    let p = key_path(data_dir);
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(p, protect(key.trim().as_bytes())?)?;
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

// Non-Windows builds: no OS keystore integration yet, so refuse to write plaintext.
#[cfg(not(windows))]
fn protect(_: &[u8]) -> Result<Vec<u8>> {
    anyhow::bail!("encrypted key storage is not implemented on this OS yet; set ANTHROPIC_API_KEY instead")
}
#[cfg(not(windows))]
fn unprotect(_: &[u8]) -> Result<Vec<u8>> {
    anyhow::bail!("unsupported")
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
