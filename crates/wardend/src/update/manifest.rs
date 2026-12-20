//! The release manifest: the signed list of what one published version consists of, and
//! the checks that decide whether this program may install it. No I/O, so the daemon
//! (which verifies) and `warden-release` (which writes and signs) share it.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const PRODUCT: &str = "agentwarden";
pub const MANIFEST_NAME: &str = "agentwarden-manifest.json";
pub const SIGNATURE_NAME: &str = "agentwarden-manifest.sig";

pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
pub const MAX_SIGNATURE_BYTES: u64 = 4096;
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

/// Every file an update may write, relative to the install folder. A manifest that names
/// anything else is refused as a whole, so a release can never place a file elsewhere.
pub const PROGRAM_FILES: &[&str] = &[
    "wardend.exe",
    "warden-analyzer.exe",
    "warden-bridge.exe",
    "warden-mcp.exe",
    "warden-guard.exe",
    "warden-tray.exe",
    "agent/agent.mjs",
    "agent/lab-probe.js",
];

/// The daemon itself: every release must contain it, and it is switched last.
pub const DAEMON_FILE: &str = "wardend.exe";

/// Signed together with the manifest, so a signature made for anything else never fits.
const SIGN_CONTEXT: &[u8] = b"agentwarden release manifest v1\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    /// Exactly `1.2.3`: three plain numbers. Anything else is not a version.
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split('.');
        let mut next = || {
            let p = it.next()?;
            (!p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit())).then(|| p.parse::<u32>().ok())?
        };
        let v = Version(next()?, next()?, next()?);
        it.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative to the install folder, with forward slashes; one of [`PROGRAM_FILES`].
    pub path: String,
    pub size: u64,
    /// Lower-case hex.
    pub sha256: String,
}

impl FileEntry {
    /// The name of the release asset that holds this file (releases have no folders).
    pub fn asset(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub product: String,
    pub version: String,
    /// The oldest version that can update straight to this one.
    pub min_version: String,
    pub files: Vec<FileEntry>,
}

/// A manifest that passed every check.
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub version: Version,
    pub min_version: Version,
    pub files: Vec<FileEntry>,
}

impl Release {
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// Why a release was refused. `code` is stable (records, tests); `reason` is for a person.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub reason: String,
}

impl Refusal {
    pub fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self { code, reason: reason.into() }
    }
}

/// Text from a release that is shown to a person: shortened, no control characters.
pub fn shown(s: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control()).take(60).collect();
    if s.chars().count() > 60 { format!("{clean}…") } else { clean }
}

/// Public keys from their hex form. A key that does not parse is dropped.
pub fn parse_keys<S: AsRef<str>>(hex_keys: &[S]) -> Vec<VerifyingKey> {
    hex_keys.iter().filter_map(|k| unhex::<32>(k.as_ref().trim())).filter_map(|b| VerifyingKey::from_bytes(&b).ok()).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn signed_message(manifest: &[u8]) -> Vec<u8> {
    [SIGN_CONTEXT, manifest].concat()
}

/// The signature file's content for these exact manifest bytes. (The daemon only verifies;
/// `warden-release` signs.)
#[allow(dead_code)]
pub fn sign(manifest: &[u8], key: &SigningKey) -> String {
    hex(&key.sign(&signed_message(manifest)).to_bytes())
}

/// Whether one line of the signature file is a valid signature by one of `keys`.
/// (Several lines let a release be signed with an old and a new key while a key is replaced.)
pub fn signature_ok(manifest: &[u8], signature_file: &str, keys: &[VerifyingKey]) -> bool {
    let msg = signed_message(manifest);
    signature_file.lines().take(8).filter_map(|l| unhex::<64>(l.trim())).any(|sig| {
        let sig = Signature::from_bytes(&sig);
        keys.iter().any(|k| k.verify_strict(&msg, &sig).is_ok())
    })
}

/// Checks the signature first and reads the manifest only then, so nothing unsigned is parsed.
pub fn verify(manifest: &[u8], signature_file: Option<&str>, keys: &[VerifyingKey]) -> Result<Release, Refusal> {
    let sig = signature_file.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| Refusal::new("unsigned", "the release is not signed"))?;
    if !signature_ok(manifest, sig, keys) {
        return Err(Refusal::new("bad_signature", "the release is not signed by AgentWarden's publisher"));
    }
    let bad = |why: &str| Refusal::new("bad_manifest", format!("the release's file list is damaged ({why})"));
    let m: Manifest = serde_json::from_slice(manifest).map_err(|_| bad("not readable"))?;
    if m.format != 1 {
        return Err(bad("unknown format"));
    }
    if m.product != PRODUCT {
        return Err(Refusal::new("wrong_product", "the release is for a different program"));
    }
    let version = Version::parse(&m.version).ok_or_else(|| bad("no version"))?;
    let min_version = Version::parse(&m.min_version).ok_or_else(|| bad("no minimum version"))?;
    if m.files.is_empty() || m.files.len() > PROGRAM_FILES.len() {
        return Err(bad("wrong number of files"));
    }
    let mut total = 0u64;
    for (i, f) in m.files.iter().enumerate() {
        if !PROGRAM_FILES.contains(&f.path.as_str()) {
            return Err(Refusal::new("path_not_allowed", format!("it wants to write \"{}\", which is not one of AgentWarden's program files", shown(&f.path))));
        }
        if m.files[..i].iter().any(|g| g.path == f.path) {
            return Err(bad("a file is listed twice"));
        }
        if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(bad("a checksum is missing"));
        }
        if f.size == 0 || f.size > MAX_FILE_BYTES {
            return Err(Refusal::new("too_large", format!("\"{}\" has an impossible size", shown(&f.path))));
        }
        total += f.size;
    }
    if total > MAX_TOTAL_BYTES {
        return Err(Refusal::new("too_large", "the release is larger than an AgentWarden update can be"));
    }
    if !m.files.iter().any(|f| f.path == DAEMON_FILE) {
        return Err(bad("the main program is missing"));
    }
    Ok(Release { version, min_version, files: m.files })
}

/// What to do with a verified release, seen from the version that is running.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    UpToDate,
    Install(Release),
    /// This copy is too old to jump to that version in one step.
    TooOld(Release),
}

/// Never the same version again and never an older one.
pub fn decide(release: Release, current: Version) -> Result<Verdict, Refusal> {
    if release.version == current {
        return Ok(Verdict::UpToDate);
    }
    if release.version < current {
        return Err(Refusal::new("older_version", format!("it is version {}, which is older than the installed version {current}", release.version)));
    }
    if release.min_version > current {
        return Ok(Verdict::TooOld(release));
    }
    Ok(Verdict::Install(release))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    pub fn manifest_json(version: &str, files: &[(&str, u64)]) -> Vec<u8> {
        let files: Vec<FileEntry> = files.iter().map(|(p, s)| FileEntry { path: p.to_string(), size: *s, sha256: "ab".repeat(32) }).collect();
        serde_json::to_vec_pretty(&Manifest { format: 1, product: PRODUCT.into(), version: version.into(), min_version: "0.1.0".into(), files }).unwrap()
    }

    fn check(manifest: &[u8], key: &SigningKey) -> Result<Release, Refusal> {
        verify(manifest, Some(&sign(manifest, key)), &[test_key(1).verifying_key()])
    }

    fn code(r: Result<Release, Refusal>) -> &'static str {
        r.unwrap_err().code
    }

    #[test]
    fn versions_parse_strictly_and_compare_by_number() {
        assert_eq!(Version::parse("0.1.0"), Some(Version(0, 1, 0)));
        assert_eq!(Version::parse("12.0.345").unwrap().to_string(), "12.0.345");
        for bad in ["", "1", "1.2", "1.2.3.4", "v1.2.3", "1.2.3-beta", "1.2.x", "1..3", " 1.2.3", "1.2.3 ", "+1.2.3", "1.-2.3", "1.2.99999999999"] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
        assert!(Version(0, 10, 0) > Version(0, 9, 9));
        assert!(Version(1, 0, 0) > Version(0, 99, 99));
        assert!(Version(0, 1, 10) > Version(0, 1, 9));
    }

    #[test]
    fn a_signed_manifest_is_accepted() {
        let m = manifest_json("0.2.0", &[("wardend.exe", 100), ("warden-guard.exe", 50), ("agent/agent.mjs", 7)]);
        let r = check(&m, &test_key(1)).unwrap();
        assert_eq!(r.version, Version(0, 2, 0));
        assert_eq!(r.files.len(), 3);
        assert_eq!(r.total_bytes(), 157);
        assert_eq!(r.files[2].asset(), "agent.mjs");
    }

    #[test]
    fn unsigned_and_wrongly_signed_are_refused() {
        let keys = [test_key(1).verifying_key()];
        let m = manifest_json("0.2.0", &[("wardend.exe", 100)]);
        assert_eq!(code(verify(&m, None, &keys)), "unsigned");
        assert_eq!(code(verify(&m, Some("  \n"), &keys)), "unsigned");
        assert_eq!(code(verify(&m, Some("not a signature"), &keys)), "bad_signature");
        // Signed by somebody else.
        assert_eq!(code(check(&m, &test_key(2))), "bad_signature");
        // A valid signature of other bytes: one changed character is enough.
        let sig = sign(&m, &test_key(1));
        let mut changed = m.clone();
        let i = changed.iter().position(|b| *b == b'2').unwrap();
        changed[i] = b'9';
        assert_eq!(code(verify(&changed, Some(&sig), &keys)), "bad_signature");
        // No key in the build: nothing verifies.
        assert_eq!(code(verify(&m, Some(&sig), &[])), "bad_signature");
        // A signature over the bare manifest, without the context line, does not count.
        let bare = hex(&test_key(1).sign(&m).to_bytes());
        assert_eq!(code(verify(&m, Some(&bare), &keys)), "bad_signature");
    }

    #[test]
    fn a_release_may_carry_several_signatures_while_a_key_is_replaced() {
        let m = manifest_json("0.2.0", &[("wardend.exe", 100)]);
        let both = format!("{}\n{}\n", sign(&m, &test_key(7)), sign(&m, &test_key(1)));
        assert!(verify(&m, Some(&both), &[test_key(1).verifying_key()]).is_ok());
        assert!(verify(&m, Some(&both), &[test_key(7).verifying_key()]).is_ok());
        assert!(verify(&m, Some(&both), &[test_key(3).verifying_key()]).is_err());
        assert_eq!(parse_keys(&[hex(test_key(1).verifying_key().as_bytes()), "zz".into(), String::new()]).len(), 1);
    }

    #[test]
    fn paths_outside_the_program_files_are_refused() {
        for bad in [
            "..\\wardend.exe", "../wardend.exe", "agent/../../evil.exe", "C:\\Windows\\System32\\evil.exe", "/wardend.exe", "\\\\server\\share\\x.exe",
            "evil.exe", "WARDEND.EXE", "wardend.exe ", "wardend.exe:stream", "agent\\agent.mjs", "update/journal.json", "agent/package.json", "",
        ] {
            let m = manifest_json("0.2.0", &[("wardend.exe", 100), (bad, 10)]);
            assert_eq!(code(check(&m, &test_key(1))), "path_not_allowed", "{bad:?}");
        }
    }

    #[test]
    fn damaged_or_impossible_manifests_are_refused() {
        let k = test_key(1);
        assert_eq!(code(check(b"{ not json", &k)), "bad_manifest");
        assert_eq!(code(check(&manifest_json("0.2", &[("wardend.exe", 1)]), &k)), "bad_manifest");
        assert_eq!(code(check(&manifest_json("0.2.0", &[]), &k)), "bad_manifest");
        assert_eq!(code(check(&manifest_json("0.2.0", &[("warden-guard.exe", 5)]), &k)), "bad_manifest", "no daemon");
        assert_eq!(code(check(&manifest_json("0.2.0", &[("wardend.exe", 5), ("wardend.exe", 5)]), &k)), "bad_manifest", "listed twice");
        assert_eq!(code(check(&manifest_json("0.2.0", &[("wardend.exe", 0)]), &k)), "too_large");
        assert_eq!(code(check(&manifest_json("0.2.0", &[("wardend.exe", MAX_FILE_BYTES + 1)]), &k)), "too_large");
        let many: Vec<(&str, u64)> = PROGRAM_FILES.iter().map(|p| (*p, MAX_FILE_BYTES)).collect();
        assert_eq!(code(check(&manifest_json("0.2.0", &many), &k)), "too_large", "total");

        let mut m: Manifest = serde_json::from_slice(&manifest_json("0.2.0", &[("wardend.exe", 5)])).unwrap();
        m.product = "something-else".into();
        assert_eq!(code(check(&serde_json::to_vec(&m).unwrap(), &k)), "wrong_product");
        m.product = PRODUCT.into();
        m.format = 2;
        assert_eq!(code(check(&serde_json::to_vec(&m).unwrap(), &k)), "bad_manifest");
        m.format = 1;
        m.files[0].sha256 = "AB".repeat(32);
        assert_eq!(code(check(&serde_json::to_vec(&m).unwrap(), &k)), "bad_manifest", "upper-case checksum");
    }

    #[test]
    fn never_the_same_or_an_older_version() {
        let rel = |v: &str| check(&manifest_json(v, &[("wardend.exe", 5)]), &test_key(1)).unwrap();
        let now = Version(0, 2, 0);
        assert_eq!(decide(rel("0.2.0"), now), Ok(Verdict::UpToDate));
        assert_eq!(decide(rel("0.1.9"), now).unwrap_err().code, "older_version");
        assert_eq!(decide(rel("0.0.1"), now).unwrap_err().code, "older_version");
        assert!(matches!(decide(rel("0.2.1"), now), Ok(Verdict::Install(_))));
        let mut far = rel("3.0.0");
        far.min_version = Version(2, 0, 0);
        assert!(matches!(decide(far, now), Ok(Verdict::TooOld(_))));
    }

    #[test]
    fn text_from_a_release_is_cleaned_before_it_is_shown() {
        assert_eq!(shown("a\u{1b}[31mb\r\nc"), "a[31mbc");
        assert_eq!(shown(&"x".repeat(200)).chars().count(), 61);
    }
}
