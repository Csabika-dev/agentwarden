//! warden-release: the publisher's tool for AgentWarden releases. Used by `Release.ps1`;
//! not part of an installed copy.
//!
//! ```text
//! warden-release new-key    --key-file FILE
//! warden-release public-key --key-file FILE
//! warden-release manifest   --dir FOLDER --version 1.2.3 [--min-version 1.0.0]
//! warden-release sign       --key-file FILE --manifest FILE
//! warden-release verify     --manifest FILE --signature FILE --public-key HEX [--dir FOLDER]
//! ```
//!
//! The private key exists only in the key file, encrypted with Windows DPAPI for the
//! Windows account that created it, and in this program's memory while it signs. It is
//! never printed, logged or passed on a command line.
//!
//! `manifest` lists the program files found in FOLDER (laid out like an installed copy)
//! with their sizes and SHA-256 checksums; `sign` writes the signature next to it. Both
//! files are uploaded with the release. The daemon's updater (`update/`) installs a
//! release only if that signature fits a public key built into it.
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

// The daemon's own rules, so the tool can never write a manifest the updater would refuse.
// (The daemon uses the parts this tool does not.)
#[allow(dead_code)]
#[path = "../update/manifest.rs"]
mod manifest;

use manifest::{FileEntry, Manifest, Version, MANIFEST_NAME, PRODUCT, PROGRAM_FILES, SIGNATURE_NAME};

const USAGE: &str = "usage:\n  warden-release new-key    --key-file FILE\n  warden-release public-key --key-file FILE\n  warden-release manifest   --dir FOLDER --version 1.2.3 [--min-version 1.0.0]\n  warden-release sign       --key-file FILE --manifest FILE\n  warden-release verify     --manifest FILE --signature FILE --public-key HEX [--dir FOLDER]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("warden-release: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// The value of `--name`.
fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn need<'a>(args: &'a [String], name: &str) -> anyhow::Result<&'a str> {
    opt(args, name).ok_or_else(|| anyhow::anyhow!("{name} is missing\n{USAGE}"))
}

fn run(args: &[String]) -> anyhow::Result<()> {
    match args.first().map(String::as_str) {
        Some("new-key") => new_key(Path::new(need(args, "--key-file")?)),
        Some("public-key") => {
            println!("{}", public_hex(&load_key(Path::new(need(args, "--key-file")?))?));
            Ok(())
        }
        Some("manifest") => write_manifest(Path::new(need(args, "--dir")?), need(args, "--version")?, opt(args, "--min-version")),
        Some("sign") => sign(Path::new(need(args, "--key-file")?), Path::new(need(args, "--manifest")?)),
        Some("verify") => verify(Path::new(need(args, "--manifest")?), Path::new(need(args, "--signature")?), need(args, "--public-key")?, opt(args, "--dir").map(Path::new)),
        _ => anyhow::bail!("{USAGE}"),
    }
}

fn public_hex(key: &SigningKey) -> String {
    manifest::hex(key.verifying_key().as_bytes())
}

fn new_key(file: &Path) -> anyhow::Result<()> {
    // Losing a publisher key means no copy in the field accepts another update: never overwrite one.
    anyhow::ensure!(!file.exists(), "{} already exists; a publisher key is never overwritten", file.display());
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("the system's random number generator failed: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    let blob = dpapi(&seed, true);
    seed.fill(0);
    if let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(file, blob?)?;
    println!("Private key saved (encrypted for this Windows account): {}", file.display());
    println!("That file only opens on this Windows account, on this PC. A copy of it is no backup:");
    println!("it stops opening when the account is reset or Windows is installed again.");
    println!("As a backup, make a second key on another PC or account (the same command there) and");
    println!("put its public key into PUBLISHER_KEYS as well. Then either key can sign a release.");
    println!();
    println!("Public key: {}", public_hex(&key));
    println!("Put it into PUBLISHER_KEYS in crates/wardend/src/update/mod.rs:");
    println!("    \"{}\",", public_hex(&key));
    Ok(())
}

fn load_key(file: &Path) -> anyhow::Result<SigningKey> {
    let blob = std::fs::read(file).map_err(|e| anyhow::anyhow!("cannot read the key file {}: {e}", file.display()))?;
    let mut seed = dpapi(&blob, false).map_err(|e| anyhow::anyhow!("cannot open the key file (it only opens on the Windows account that created it): {e}"))?;
    let bytes: Result<[u8; 32], _> = seed.as_slice().try_into();
    seed.fill(0);
    Ok(SigningKey::from_bytes(&bytes.map_err(|_| anyhow::anyhow!("{} is not a publisher key file", file.display()))?))
}

fn sha256_file(path: &Path) -> anyhow::Result<(u64, String)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        h.update(&buf[..n]);
    }
    Ok((size, manifest::hex(&h.finalize())))
}

fn in_dir(dir: &Path, path: &str) -> PathBuf {
    path.split('/').fold(dir.to_path_buf(), |p, part| p.join(part))
}

fn write_manifest(dir: &Path, version: &str, min_version: Option<&str>) -> anyhow::Result<()> {
    let v = Version::parse(version).ok_or_else(|| anyhow::anyhow!("--version must look like 1.2.3"))?;
    let min = match min_version {
        Some(m) => Version::parse(m).ok_or_else(|| anyhow::anyhow!("--min-version must look like 1.2.3"))?,
        None => Version(0, 0, 0),
    };
    anyhow::ensure!(min <= v, "--min-version cannot be newer than --version");
    let mut files = Vec::new();
    for path in PROGRAM_FILES {
        let file = in_dir(dir, path);
        if file.is_file() {
            let (size, sha256) = sha256_file(&file)?;
            files.push(FileEntry { path: path.to_string(), size, sha256 });
        }
    }
    anyhow::ensure!(files.iter().any(|f| f.path == manifest::DAEMON_FILE), "{} is missing in {}", manifest::DAEMON_FILE, dir.display());
    let m = Manifest { format: 1, product: PRODUCT.into(), version: v.to_string(), min_version: min.to_string(), files };
    let out = dir.join(MANIFEST_NAME);
    std::fs::write(&out, serde_json::to_vec_pretty(&m)?)?;
    println!("Wrote {} ({} files, version {v})", out.display(), m.files.len());
    for f in &m.files {
        println!("  {:<22} {:>12} bytes  {}", f.path, f.size, f.sha256);
    }
    Ok(())
}

fn sign(key_file: &Path, manifest_file: &Path) -> anyhow::Result<()> {
    let key = load_key(key_file)?;
    let bytes = std::fs::read(manifest_file)?;
    let signature = manifest::sign(&bytes, &key);
    // Sign nothing the updater would refuse anyway, and prove the signature before it is published.
    manifest::verify(&bytes, Some(&signature), &[key.verifying_key()]).map_err(|r| anyhow::anyhow!("this manifest would be refused: {}", r.reason))?;
    let out = manifest_file.with_file_name(SIGNATURE_NAME);
    std::fs::write(&out, format!("{signature}\n"))?;
    println!("Wrote {}", out.display());
    println!("Signed with the key whose public part is {}", public_hex(&key));
    Ok(())
}

fn verify(manifest_file: &Path, signature_file: &Path, public_key: &str, dir: Option<&Path>) -> anyhow::Result<()> {
    let keys = manifest::parse_keys(&[public_key]);
    anyhow::ensure!(keys.len() == 1, "--public-key must be 64 hex characters");
    let bytes = std::fs::read(manifest_file)?;
    let signature = std::fs::read_to_string(signature_file)?;
    let release = manifest::verify(&bytes, Some(&signature), &keys).map_err(|r| anyhow::anyhow!("refused: {}", r.reason))?;
    if let Some(dir) = dir {
        for f in &release.files {
            let (size, sha256) = sha256_file(&in_dir(dir, &f.path)).map_err(|e| anyhow::anyhow!("{}: {e}", f.path))?;
            anyhow::ensure!(size == f.size && sha256 == f.sha256, "{} is not the file the manifest lists", f.path);
        }
    }
    println!("OK: version {}, {} files{}", release.version, release.files.len(), if dir.is_some() { ", all present and unchanged" } else { "" });
    Ok(())
}

#[cfg(windows)]
fn dpapi(data: &[u8], encrypt: bool) -> anyhow::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe {
        if encrypt {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
    };
    anyhow::ensure!(ok != 0, "Windows data protection failed: {}", std::io::Error::last_os_error());
    let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe {
        // The decrypted key must not stay behind in memory Windows allocated.
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        LocalFree(out.pbData as _);
    }
    Ok(v)
}

#[cfg(not(windows))]
fn dpapi(_: &[u8], _: bool) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("the publisher key is protected with Windows DPAPI; run this on Windows")
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aw-release-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_key_is_stored_encrypted_and_never_overwritten() {
        let dir = temp("key");
        let file = dir.join("publisher.key");
        new_key(&file).unwrap();
        let blob = std::fs::read(&file).unwrap();
        let key = load_key(&file).unwrap();
        // The file is not the key itself.
        assert!(blob.len() > 32);
        assert!(!blob.windows(32).any(|w| w == key.to_bytes()));
        assert_eq!(public_hex(&key).len(), 64);
        assert!(new_key(&file).unwrap_err().to_string().contains("never overwritten"));
        assert_eq!(std::fs::read(&file).unwrap(), blob);
        std::fs::write(dir.join("junk.key"), b"not a key").unwrap();
        assert!(load_key(&dir.join("junk.key")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_sign_verify_round_trip() {
        let dir = temp("round");
        std::fs::create_dir_all(dir.join("agent")).unwrap();
        std::fs::write(dir.join("wardend.exe"), b"daemon").unwrap();
        std::fs::write(dir.join("warden-guard.exe"), b"guard").unwrap();
        std::fs::write(dir.join("agent").join("agent.mjs"), b"agent").unwrap();
        std::fs::write(dir.join("notes.txt"), b"not a program file").unwrap();
        let key_file = dir.join("k.key");
        new_key(&key_file).unwrap();
        let public = public_hex(&load_key(&key_file).unwrap());

        write_manifest(&dir, "0.2.0", Some("0.1.0")).unwrap();
        let m: Manifest = serde_json::from_slice(&std::fs::read(dir.join(MANIFEST_NAME)).unwrap()).unwrap();
        assert_eq!(m.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["wardend.exe", "warden-guard.exe", "agent/agent.mjs"]);
        assert_eq!(m.files[0].size, 6);
        assert_eq!(m.files[0].sha256, manifest::hex(&Sha256::digest(b"daemon")));

        sign(&key_file, &dir.join(MANIFEST_NAME)).unwrap();
        verify(&dir.join(MANIFEST_NAME), &dir.join(SIGNATURE_NAME), &public, Some(&dir)).unwrap();

        // A file changed after signing, another key, a changed manifest: all refused.
        std::fs::write(dir.join("warden-guard.exe"), b"guarb").unwrap();
        assert!(verify(&dir.join(MANIFEST_NAME), &dir.join(SIGNATURE_NAME), &public, Some(&dir)).is_err());
        assert!(verify(&dir.join(MANIFEST_NAME), &dir.join(SIGNATURE_NAME), &"00".repeat(32), None).is_err());
        let mut changed = std::fs::read(dir.join(MANIFEST_NAME)).unwrap();
        changed.push(b' ');
        std::fs::write(dir.join("changed.json"), changed).unwrap();
        assert!(verify(&dir.join("changed.json"), &dir.join(SIGNATURE_NAME), &public, None).is_err());

        assert!(write_manifest(&dir, "1.2", None).is_err());
        assert!(write_manifest(&dir, "1.0.0", Some("2.0.0")).is_err());
        std::fs::remove_file(dir.join("wardend.exe")).unwrap();
        assert!(write_manifest(&dir, "0.2.0", None).unwrap_err().to_string().contains("wardend.exe is missing"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
