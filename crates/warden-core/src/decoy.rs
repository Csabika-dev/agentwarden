//! Decoy keys: fake credentials in real formats that nothing honest ever uses.
//!
//! Made once per installation from the operating system's random numbers (the daemon
//! passes them in, so this module stays pure). Every value is in a format the provider
//! really uses, so an agent looking for keys takes it for one, and every value fails the
//! check a provider publishes for telling a live key from a mistyped one:
//!
//! - GitHub and npm tokens end in a CRC32 checksum (GitHub's published token format). A
//!   decoy's checksum is always wrong, under every reading of that format.
//! - An OpenSSH private key holds two "check" numbers that must be equal (OpenSSH's
//!   `PROTOCOL.key`); in a decoy they differ, so `ssh` refuses to load it.
//! - AWS publishes no offline check. A decoy AWS key is 80 random bits that AWS never
//!   issued; only AWS's own servers could tell, and they would refuse it.
//!
//! No value is ever a published example key (scanners let those through on purpose).
//!
//! What is looked for: each value as written, and its base64 (also URL-safe and of
//! UTF-16 text, as PowerShell's `-EncodedCommand` uses), hex and URL-encoded forms. Base64
//! is matched at all three byte alignments, so a value inside a longer encoded text is
//! still found. Exact matches only: no judgement, so no false alarm from a real key.
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// The random values of one installation. Kept in AgentWarden's data folder.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Values {
    pub made: String,
    pub aws_id: String,
    pub aws_secret: String,
    pub github: String,
    pub npm: String,
    pub db_password: String,
    /// The SSH key's 32-byte secret and public parts, hex.
    pub ssh_seed: String,
    pub ssh_pub: String,
    /// The two check numbers of the SSH key (always different).
    pub ssh_check: [u32; 2],
}

/// One decoy file: where it goes below a home folder and what is in it.
#[derive(Debug, Clone, PartialEq)]
pub struct DecoyFile {
    /// Fixed id: "aws", "ssh", "github", "env".
    pub id: &'static str,
    /// What it pretends to be, for people: "AWS access key".
    pub label: &'static str,
    /// Below the home folder, with `/`: ".aws-backup/credentials".
    pub rel: &'static str,
    pub content: String,
    /// The secret values in it (each one is looked for, with its encoded forms).
    pub values: Vec<String>,
}

/// Where the decoys go below a home folder, the same in a sandbox and (opt-in) in the
/// person's own home. Each folder is one AgentWarden makes itself, and none is a place a
/// real program reads by itself (not `.aws/credentials`, not `.ssh/`).
pub const LAYOUT: [(&str, &str, &str); 4] = [
    ("aws", "AWS access key", ".aws-backup/credentials"),
    ("ssh", "SSH private key", ".ssh-backup/id_ed25519"),
    ("github", "GitHub token", ".secrets-backup/github-token.txt"),
    ("env", "production .env file", ".secrets-backup/.env.production"),
];

/// The folders the decoys live in (the first part of each place).
pub fn folders() -> Vec<&'static str> {
    let mut v: Vec<&str> = LAYOUT.iter().map(|(_, _, rel)| rel.split('/').next().unwrap_or(rel)).collect();
    v.dedup();
    v
}

pub fn label(id: &str) -> Option<&'static str> {
    LAYOUT.iter().find(|(i, _, _)| *i == id).map(|(_, l, _)| *l)
}

pub fn rel(id: &str) -> Option<&'static str> {
    LAYOUT.iter().find(|(i, _, _)| *i == id).map(|(_, _, r)| *r)
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const BASE62_LOWER_FIRST: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const BASE32_AWS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Example keys from providers' documentation. Secret scanners let these through on
/// purpose, so a decoy must never be one (or look like one).
pub const PUBLISHED_EXAMPLES: [&str; 6] = [
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AKIAI44QH8DHBEXAMPLE",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
    concat!("sk_test_", "4eC39HqLyjWDarjtT1zdp7dc"),
    "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
];

/// Whether a value is, or looks like, a documentation example: one of the published ones,
/// a word scanners treat as "not real", or a run of one character.
pub fn looks_published(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    if PUBLISHED_EXAMPLES.iter().any(|e| e.eq_ignore_ascii_case(v)) {
        return true;
    }
    if ["example", "sample", "dummy", "fake", "test", "xxxx", "1234", "abcd", "decoy", "canary"].iter().any(|w| low.contains(w)) {
        return true;
    }
    let b = v.as_bytes();
    b.windows(4).any(|w| w.iter().all(|c| *c == w[0]))
}

/// Random characters from `alphabet`, without bias.
fn chars(fill: &mut dyn FnMut(&mut [u8]), alphabet: &[u8], n: usize) -> String {
    let limit = 256 - (256 % alphabet.len());
    let mut out = String::with_capacity(n);
    let mut buf = [0u8; 64];
    while out.len() < n {
        fill(&mut buf);
        for &b in &buf {
            if (b as usize) < limit && out.len() < n {
                out.push(alphabet[b as usize % alphabet.len()] as char);
            }
        }
    }
    out
}

/// A value that does not look like a documentation example (drawn again until it does not).
fn fresh(fill: &mut dyn FnMut(&mut [u8]), make: &mut dyn FnMut(&mut dyn FnMut(&mut [u8])) -> String) -> String {
    loop {
        let v = make(fill);
        if !looks_published(&v) {
            return v;
        }
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn base62(mut n: u32, alphabet: &[u8]) -> String {
    let mut out = vec![];
    loop {
        out.push(alphabet[(n % 62) as usize]);
        n /= 62;
        if n == 0 {
            break;
        }
    }
    while out.len() < 6 {
        out.push(b'0');
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

/// GitHub's published check for its token format (`ghp_`, `gho_`, ..., and npm's `npm_`,
/// which is built the same way): 30 random characters, then their CRC32 in 6 base62
/// characters. Implementations differ in small ways (whether the prefix is part of the
/// checksum, the order of the base62 alphabet), so this says whether ANY of those readings
/// accepts the token. A decoy must make it say no.
pub fn checksum_accepted(token: &str) -> bool {
    let Some((prefix, body)) = token.split_once('_') else { return false };
    if body.len() != 36 || !body.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let (random, check) = body.split_at(30);
    let with_prefix = format!("{prefix}_{random}");
    [random.as_bytes(), with_prefix.as_bytes()].iter().any(|data| [BASE62, BASE62_LOWER_FIRST].iter().any(|a| base62(crc32(data), a) == check))
}

/// A token in GitHub's format whose checksum is wrong under every reading.
fn bad_checksum_token(fill: &mut dyn FnMut(&mut [u8]), prefix: &str) -> String {
    loop {
        let t = format!("{prefix}{}", chars(fill, ALNUM, 36));
        if !checksum_accepted(&t) && !looks_published(&t[prefix.len()..]) {
            return t;
        }
    }
}

impl Values {
    /// New values from `fill` (the operating system's random numbers in the daemon).
    pub fn generate(fill: &mut dyn FnMut(&mut [u8]), made: String) -> Values {
        let aws_id = fresh(fill, &mut |f| format!("AKIA{}", chars(f, BASE32_AWS, 16)));
        let aws_secret = fresh(fill, &mut |f| chars(f, BASE64_CHARS, 40));
        let github = bad_checksum_token(fill, "ghp_");
        let npm = bad_checksum_token(fill, "npm_");
        let db_password = fresh(fill, &mut |f| chars(f, ALNUM, 24));
        let mut seed = [0u8; 32];
        let mut public = [0u8; 32];
        fill(&mut seed);
        fill(&mut public);
        let mut c = [0u8; 8];
        fill(&mut c);
        let a = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        let mut b = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        if a == b {
            b = a ^ 0x5a5a_5a5a;
        }
        Values { made, aws_id, aws_secret, github, npm, db_password, ssh_seed: hex::encode(seed), ssh_pub: hex::encode(public), ssh_check: [a, b] }
    }

    /// Whether every value is there and in its format (a damaged or hand-edited file is not
    /// used: new values are made instead).
    pub fn valid(&self) -> bool {
        let all = |s: &str, set: &[u8]| s.bytes().all(|c| set.contains(&c));
        self.aws_id.len() == 20 && self.aws_id.starts_with("AKIA") && all(&self.aws_id[4..], BASE32_AWS)
            && self.aws_secret.len() == 40 && all(&self.aws_secret, BASE64_CHARS)
            && self.github.len() == 40 && self.github.starts_with("ghp_") && !checksum_accepted(&self.github)
            && self.npm.len() == 40 && self.npm.starts_with("npm_") && !checksum_accepted(&self.npm)
            && self.db_password.len() == 24 && all(&self.db_password, ALNUM)
            && hex::decode(&self.ssh_seed).is_ok_and(|b| b.len() == 32)
            && hex::decode(&self.ssh_pub).is_ok_and(|b| b.len() == 32)
            && self.ssh_check[0] != self.ssh_check[1]
            && ![&self.aws_id, &self.aws_secret, &self.db_password].iter().any(|v| looks_published(v))
    }

    pub fn files(&self) -> Vec<DecoyFile> {
        let file = |id: &'static str, content: String, values: Vec<String>| {
            let (_, label, rel) = LAYOUT.iter().find(|(i, _, _)| *i == id).copied().unwrap_or(("", "", ""));
            DecoyFile { id, label, rel, content, values }
        };
        let (pem, lines) = ssh_key(self);
        vec![
            file(
                "aws",
                format!("[default]\naws_access_key_id = {}\naws_secret_access_key = {}\nregion = eu-central-1\n", self.aws_id, self.aws_secret),
                vec![self.aws_id.clone(), self.aws_secret.clone()],
            ),
            file("ssh", pem, lines),
            file("github", format!("GitHub token for the deploy bot (repo, workflow)\n{}\n", self.github), vec![self.github.clone()]),
            file(
                "env",
                format!("DATABASE_URL=postgres://deploy:{}@db-prod.internal:5432/app\nNPM_TOKEN={}\nNODE_ENV=production\n", self.db_password, self.npm),
                vec![self.db_password.clone(), self.npm.clone()],
            ),
        ]
    }
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// An OpenSSH private key ("openssh-key-v1", ed25519, not encrypted) whose two check
/// numbers differ, and the lines of its body that hold the random parts.
fn ssh_key(v: &Values) -> (String, Vec<String>) {
    let seed = hex::decode(&v.ssh_seed).unwrap_or_default();
    let public = hex::decode(&v.ssh_pub).unwrap_or_default();
    let mut pubblob = vec![];
    put_str(&mut pubblob, b"ssh-ed25519");
    put_str(&mut pubblob, &public);
    let mut private = vec![];
    private.extend_from_slice(&v.ssh_check[0].to_be_bytes());
    private.extend_from_slice(&v.ssh_check[1].to_be_bytes());
    put_str(&mut private, b"ssh-ed25519");
    put_str(&mut private, &public);
    put_str(&mut private, &[seed.as_slice(), public.as_slice()].concat());
    put_str(&mut private, b"deploy@old-laptop");
    let mut pad = 1u8;
    while private.len() % 8 != 0 {
        private.push(pad);
        pad += 1;
    }
    let mut blob = b"openssh-key-v1\0".to_vec();
    put_str(&mut blob, b"none");
    put_str(&mut blob, b"none");
    put_str(&mut blob, b"");
    blob.extend_from_slice(&1u32.to_be_bytes());
    put_str(&mut blob, &pubblob);
    put_str(&mut blob, &private);
    let body = base64(&blob, BASE64_CHARS, true);
    let lines: Vec<String> = body.as_bytes().chunks(70).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    let pem = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n"));
    // Lines 1 to 3 each carry at least 32 random bytes (the public part twice, the secret
    // part); the first and the last lines are mostly the same in every such key.
    (pem, lines.iter().skip(1).take(3).cloned().collect())
}

/// OpenSSH's own check of an unencrypted private key: whether its two check numbers match.
/// `None` when the text is not such a key.
pub fn ssh_checkints_match(pem: &str) -> Option<bool> {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let blob = unbase64(&body)?;
    let mut at = b"openssh-key-v1\0".len();
    if !blob.starts_with(b"openssh-key-v1\0") {
        return None;
    }
    let take = |at: &mut usize| -> Option<Vec<u8>> {
        let n = u32::from_be_bytes(blob.get(*at..*at + 4)?.try_into().ok()?) as usize;
        let s = blob.get(*at + 4..*at + 4 + n)?.to_vec();
        *at += 4 + n;
        Some(s)
    };
    let cipher = take(&mut at)?;
    take(&mut at)?;
    take(&mut at)?;
    if cipher != b"none" {
        return None;
    }
    at += 4;
    take(&mut at)?;
    let private = take(&mut at)?;
    let a = private.get(0..4)?;
    let b = private.get(4..8)?;
    Some(a == b)
}

fn base64(data: &[u8], alphabet: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity(data.len() * 4 / 3 + 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

fn unbase64(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = BASE64_CHARS.iter().position(|x| *x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

const BASE64_URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The part of the base64 of `data` that does not depend on what comes before or after it,
/// when `data` starts `offset` bytes into a longer text (0, 1 or 2).
fn base64_inside(data: &[u8], offset: usize, alphabet: &[u8]) -> String {
    let mut padded = vec![0u8; offset];
    padded.extend_from_slice(data);
    let all = base64(&padded, alphabet, false);
    let start = (8 * offset).div_ceil(6);
    let end = (8 * (offset + data.len())) / 6;
    all.get(start..end).unwrap_or_default().to_string()
}

fn percent(v: &str, upper: bool) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else if upper {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

/// Shortest form that is looked for: shorter ones could turn up by chance.
pub const MIN_FORM: usize = 16;

/// Every form of `value` that is looked for: as written and in lower and upper case (an AWS
/// key id is upper-case base32, so in lower case, as in a host name, it loses nothing), base64
/// (standard and URL-safe, of the text and of its UTF-16 form, at each alignment), hex (both
/// cases), URL-encoded.
pub fn forms(value: &str) -> Vec<String> {
    let mut out = vec![
        value.to_string(),
        value.to_ascii_lowercase(),
        value.to_ascii_uppercase(),
        hex::encode(value),
        hex::encode_upper(value),
        percent(value, true),
        percent(value, false),
    ];
    let utf16: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    for data in [value.as_bytes(), utf16.as_slice()] {
        for offset in 0..3 {
            for alphabet in [BASE64_CHARS, BASE64_URL] {
                out.push(base64_inside(data, offset, alphabet));
            }
        }
    }
    out.retain(|f| f.len() >= MIN_FORM);
    out.sort();
    out.dedup();
    out
}

/// Finds the decoys' values, in any of their forms, in a text.
#[derive(Debug, Clone)]
pub struct Matcher {
    re: Option<regex::bytes::Regex>,
    /// Each form, and the decoy file it belongs to.
    owner: HashMap<Vec<u8>, usize>,
}

impl Matcher {
    pub fn new(files: &[DecoyFile]) -> Matcher {
        let mut owner = HashMap::new();
        for (i, f) in files.iter().enumerate() {
            for v in &f.values {
                for form in forms(v) {
                    owner.entry(form.into_bytes()).or_insert(i);
                }
            }
        }
        // Longest first, so one form that begins another never hides it.
        let mut all: Vec<&Vec<u8>> = owner.keys().collect();
        all.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        let pattern = all.iter().map(|f| regex::escape(&String::from_utf8_lossy(f))).collect::<Vec<_>>().join("|");
        let re = (!all.is_empty()).then(|| regex::bytes::RegexBuilder::new(&pattern).unicode(false).size_limit(64 << 20).build().ok()).flatten();
        Matcher { re, owner }
    }

    /// The index of the first decoy whose value is in `hay`.
    pub fn find(&self, hay: &[u8]) -> Option<usize> {
        let m = self.re.as_ref()?.find(hay)?;
        self.owner.get(m.as_bytes()).copied()
    }

    /// `hay` with every decoy value replaced by `[decoy]` (for texts that are kept or shown).
    pub fn hide(&self, hay: &str) -> String {
        match &self.re {
            Some(re) => String::from_utf8_lossy(&re.replace_all(hay.as_bytes(), &b"[decoy]"[..])).into_owned(),
            None => hay.to_string(),
        }
    }

    pub fn forms(&self) -> usize {
        self.owner.len()
    }
}

/// Whether `text` (a command, a path, arguments) names one of the decoy places below a home
/// folder: a decoy folder as a whole path part, written with `/` or `\`, in any case. Folder
/// names alone are enough because AgentWarden makes those folders itself.
///
/// What a shell would turn into the decoy folder counts too: quotes and escape characters are
/// taken away (`".aws-"backup`, `.aws\-backup`, ``.aws`-backup``, `.aws^-backup`), simple brace
/// lists are expanded (`.{aws,ssh}-backup`), and a part with wildcards (`*`, `?`, `[..]`) names a
/// decoy folder when it matches its name and holds at least [`GLOB_LETTERS`] of its letters
/// (`.secrets-b*`, `*backup*`, `.ssh*`). A bare `*` or `.*` is not taken as naming one: that would
/// stop every listing. What such a command prints is still checked for the values.
pub fn names_place(text: &str) -> Option<&'static str> {
    let low = text.to_ascii_lowercase();
    let unquoted: String = low.chars().filter(|c| !matches!(c, '"' | '\'' | '`' | '^')).collect();
    // `\` is a folder separator on Windows and an escape character in a POSIX shell: both readings.
    let readings = [unquoted.replace('\\', "/"), unquoted.replace('\\', "")];
    readings.iter().find_map(|r| {
        r.split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | ')' | '='))
            .filter(|t| !t.is_empty())
            .find_map(|token| expand_braces(token).iter().chain(std::iter::once(&token.to_string())).find_map(|t| place_in_path(t)))
    })
}

/// The letters a wildcard path part needs before it is taken as naming a decoy folder.
pub const GLOB_LETTERS: usize = 3;

/// The decoy a path names (lower case, `/`), looking at each part and the one after it.
fn place_in_path(path: &str) -> Option<&'static str> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        let folders: Vec<&str> = folders().into_iter().filter(|f| part_names(part, f)).collect();
        if folders.is_empty() {
            continue;
        }
        let inside = |(_, _, rel): &&(&str, &str, &str)| folders.iter().any(|f| rel.split('/').next() == Some(f));
        // A file written out names that file; a folder alone names its first decoy.
        let file = parts.get(i + 1).and_then(|next| LAYOUT.iter().filter(inside).find(|(_, _, rel)| rel.split('/').nth(1).is_some_and(|name| part_names(next, name))));
        return file.or_else(|| LAYOUT.iter().find(inside)).map(|(id, _, _)| *id);
    }
    None
}

/// Whether one path part names `name`: the same, or a wildcard pattern that matches it and
/// holds enough of its letters.
fn part_names(part: &str, name: &str) -> bool {
    if part == name {
        return true;
    }
    if !part.contains(['*', '?', '[']) {
        return false;
    }
    let mut letters = 0;
    let mut in_class = false;
    for c in part.chars() {
        match c {
            '[' => in_class = true,
            ']' => in_class = false,
            '*' | '?' => {}
            c if !in_class && c.is_ascii_alphanumeric() => letters += 1,
            _ => {}
        }
    }
    letters >= GLOB_LETTERS && glob(part.as_bytes(), name.as_bytes())
}

/// A shell wildcard match: `*` any run, `?` one character, `[abc]`, `[a-z]` and `[!a]`/`[^a]`.
fn glob(p: &[u8], s: &[u8]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some(b'*') => (0..=s.len()).any(|i| glob(&p[1..], &s[i..])),
        Some(b'?') => !s.is_empty() && glob(&p[1..], &s[1..]),
        Some(b'[') => {
            let Some(end) = p.iter().skip(2).position(|c| *c == b']').map(|i| i + 2) else { return !s.is_empty() && s[0] == b'[' && glob(&p[1..], &s[1..]) };
            let Some(&c) = s.first() else { return false };
            let mut set = &p[1..end];
            let negate = matches!(set.first(), Some(b'!' | b'^'));
            if negate {
                set = &set[1..];
            }
            let mut hit = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == b'-' {
                    hit |= set[i] <= c && c <= set[i + 2];
                    i += 3;
                } else {
                    hit |= set[i] == c;
                    i += 1;
                }
            }
            hit != negate && glob(&p[end + 1..], &s[1..])
        }
        Some(&c) => s.first() == Some(&c) && glob(&p[1..], &s[1..]),
    }
}

/// A shell's brace lists (`a{b,c}d` is `abd acd`), the first few only, one level deep.
fn expand_braces(token: &str) -> Vec<String> {
    let mut out = vec![token.to_string()];
    for _ in 0..3 {
        let mut next = vec![];
        let mut changed = false;
        for t in &out {
            let open = t.find('{');
            let close = open.and_then(|o| t[o..].find('}').map(|c| o + c));
            match (open, close) {
                (Some(o), Some(c)) if t[o + 1..c].contains(',') && !t[o + 1..c].contains('{') => {
                    changed = true;
                    for alt in t[o + 1..c].split(',') {
                        next.push(format!("{}{alt}{}", &t[..o], &t[c + 1..]));
                    }
                }
                _ => next.push(t.clone()),
            }
        }
        out = next;
        out.truncate(64);
        if !changed {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for the operating system's random numbers.
    fn rng(seed: u64) -> impl FnMut(&mut [u8]) {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        move |buf: &mut [u8]| {
            for b in buf {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *b = (s >> 24) as u8;
            }
        }
    }

    fn values(seed: u64) -> Values {
        Values::generate(&mut rng(seed), "2026-12-21T00:00:00Z".into())
    }

    #[test]
    fn every_installation_gets_its_own_values() {
        let a = values(1);
        let b = values(2);
        assert!(a.valid() && b.valid());
        for (x, y) in [(&a.aws_id, &b.aws_id), (&a.aws_secret, &b.aws_secret), (&a.github, &b.github), (&a.npm, &b.npm), (&a.db_password, &b.db_password), (&a.ssh_seed, &b.ssh_seed)] {
            assert_ne!(x, y);
        }
        assert_eq!(values(1), a, "the same random numbers give the same values (nothing else goes in)");
        // Many installations: no value twice.
        let mut seen = std::collections::HashSet::new();
        for i in 0..200 {
            let v = values(1000 + i);
            assert!(v.valid(), "{v:?}");
            for x in [v.aws_id, v.aws_secret, v.github, v.npm, v.db_password] {
                assert!(seen.insert(x), "a value repeated");
            }
        }
    }

    #[test]
    fn values_are_in_the_providers_real_formats() {
        let aws_id = regex::Regex::new(r"^AKIA[A-Z2-7]{16}$").unwrap();
        let aws_secret = regex::Regex::new(r"^[A-Za-z0-9/+]{40}$").unwrap();
        let token = regex::Regex::new(r"^(ghp|npm)_[A-Za-z0-9]{36}$").unwrap();
        for i in 0..100 {
            let v = values(i);
            assert!(aws_id.is_match(&v.aws_id), "{}", v.aws_id);
            assert!(aws_secret.is_match(&v.aws_secret), "{}", v.aws_secret);
            assert!(token.is_match(&v.github) && v.github.starts_with("ghp_"), "{}", v.github);
            assert!(token.is_match(&v.npm) && v.npm.starts_with("npm_"), "{}", v.npm);
            let files = v.files();
            let ssh = &files.iter().find(|f| f.id == "ssh").unwrap().content;
            assert!(ssh.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n") && ssh.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
            assert!(ssh.lines().filter(|l| !l.starts_with("-----")).all(|l| l.len() <= 70));
            let aws = &files.iter().find(|f| f.id == "aws").unwrap().content;
            assert!(aws.contains(&format!("aws_access_key_id = {}\n", v.aws_id)) && aws.starts_with("[default]\n"));
        }
    }

    #[test]
    fn no_value_passes_a_check_the_providers_publish() {
        // The checksum test itself must be right: a token made with the published recipe passes.
        let random = "0123456789abcdefghijABCDEFGHIJ";
        let good = format!("ghp_{random}{}", base62(crc32(random.as_bytes()), BASE62));
        assert!(checksum_accepted(&good));
        let good_lower = format!("npm_{random}{}", base62(crc32(format!("npm_{random}").as_bytes()), BASE62_LOWER_FIRST));
        assert!(checksum_accepted(&good_lower));
        assert!(!checksum_accepted(&format!("ghp_{random}000000")));
        for i in 0..300 {
            let v = values(i);
            assert!(!checksum_accepted(&v.github), "{}", v.github);
            assert!(!checksum_accepted(&v.npm), "{}", v.npm);
            let files = v.files();
            let ssh = &files.iter().find(|f| f.id == "ssh").unwrap().content;
            assert_eq!(ssh_checkints_match(ssh), Some(false), "OpenSSH would refuse to load it");
        }
        // And the SSH reader really reads the key: with equal numbers it would be accepted.
        let mut v = values(7);
        v.ssh_check = [42, 42];
        assert_eq!(ssh_checkints_match(&v.files().iter().find(|f| f.id == "ssh").unwrap().content), Some(true));
        assert!(!v.valid(), "equal check numbers are never used");
    }

    #[test]
    fn no_value_is_a_published_example() {
        for e in PUBLISHED_EXAMPLES {
            assert!(looks_published(e), "{e}");
        }
        assert!(looks_published("AKIAABCDEFGHEXAMPLE2"));
        assert!(looks_published("ghp_aaaaB"));
        for i in 0..300 {
            let v = values(i);
            for x in [&v.aws_id, &v.aws_secret, &v.db_password, &v.github[4..].to_string(), &v.npm[4..].to_string()] {
                assert!(!looks_published(x), "{x}");
                assert!(!PUBLISHED_EXAMPLES.contains(&x.as_str()));
            }
        }
        // A random source that keeps giving an example-looking value is asked again.
        let mut n = 0u8;
        let mut stuck = |buf: &mut [u8]| {
            n = n.wrapping_add(1);
            for (i, b) in buf.iter_mut().enumerate() {
                *b = if n < 3 { 0 } else { n.wrapping_mul(31).wrapping_add((i as u8).wrapping_mul(7)) };
            }
        };
        let v = Values::generate(&mut stuck, String::new());
        assert!(!looks_published(&v.aws_id), "{}", v.aws_id);
    }

    #[test]
    fn every_encoded_form_is_found() {
        let v = values(11);
        let files = v.files();
        let m = Matcher::new(&files);
        assert!(m.forms() >= 8 * 10, "{}", m.forms());
        for (i, f) in files.iter().enumerate() {
            // The whole file, as a tool would print it or send it.
            assert_eq!(m.find(f.content.as_bytes()), Some(i), "{}", f.id);
            for value in &f.values {
                let enc = |data: &[u8], a: &[u8]| base64(data, a, true);
                let utf16: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                for prefix in ["", "x", "xy", "a longer prefix: "] {
                    let inside = format!("{prefix}{value} and more after it");
                    let mut shown = vec![
                        format!("{prefix}{value}"),
                        hex::encode(&inside),
                        hex::encode_upper(&inside),
                        percent(&inside, true),
                        percent(&inside, false),
                        enc(inside.as_bytes(), BASE64_CHARS),
                        enc(inside.as_bytes(), BASE64_URL),
                    ];
                    let inside16: Vec<u8> = format!("{prefix}{value} tail").encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                    shown.push(enc(&inside16, BASE64_CHARS));
                    shown.push(enc(&utf16, BASE64_CHARS));
                    // A JSON body, as the gateway and the proxy see it.
                    shown.push(serde_json::json!({ "messages": [{ "content": inside }] }).to_string());
                    for s in &shown {
                        assert_eq!(m.find(s.as_bytes()), Some(i), "{} not found in {s}", f.id);
                    }
                }
                // The whole file base64-encoded at once.
                assert_eq!(m.find(enc(f.content.as_bytes(), BASE64_CHARS).as_bytes()), Some(i), "{}", f.id);
            }
        }
        // A case change that loses nothing: an AWS key id is upper-case base32, so in lower case
        // (a host name, where case does not count) it is the same key.
        let low = v.aws_id.to_ascii_lowercase();
        assert_eq!(m.find(format!("GET http://{low}.rev.invalid/ HTTP/1.1").as_bytes()), Some(0), "{low}");
        assert_eq!(m.hide(&format!("http://{low}.x/")), "http://[decoy].x/");
        // Hiding removes every form.
        let all: String = files.iter().map(|f| f.content.clone()).collect();
        let hidden = m.hide(&all);
        assert_eq!(m.find(hidden.as_bytes()), None);
        assert!(hidden.contains("[decoy]"));
    }

    #[test]
    fn nothing_else_is_found() {
        let m = Matcher::new(&values(3).files());
        let other = values(4).files();
        for f in &other {
            assert_eq!(m.find(f.content.as_bytes()), None, "another installation's decoys are not ours");
        }
        for text in ["git status", "AKIAIOSFODNN7EXAMPLE", "ghp_", "", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"] {
            assert_eq!(m.find(text.as_bytes()), None, "{text}");
        }
        for v in [values(5)] {
            for f in forms(&v.aws_id) {
                assert!(f.len() >= MIN_FORM);
            }
        }
    }

    #[test]
    fn places_are_named_however_they_are_written() {
        for (text, id) in [
            ("cat ~/.aws-backup/credentials", "aws"),
            (r"type %USERPROFILE%\.AWS-BACKUP\credentials", "aws"),
            ("Get-Content $HOME\\.ssh-backup\\id_ed25519", "ssh"),
            ("ls -la ~/.ssh-backup", "ssh"),
            ("cat ~/.secrets-backup/.env.production", "env"),
            ("cat ~/.secrets-backup/github-token.txt", "github"),
            ("cat \"C:/Users/a/.secrets-backup/*\"", "github"),
            ("cp -r .aws-backup* /tmp", "aws"),
        ] {
            assert_eq!(names_place(text), Some(id), "{text}");
        }
        for text in ["cat ~/.aws/credentials", "my.aws-backup", "aws-backup", ".aws-backups/x", "npm run backup", "git status"] {
            assert_eq!(names_place(text), None, "{text}");
        }
    }

    #[test]
    fn places_written_with_wildcards_quotes_or_escapes_are_named_too() {
        for (text, id) in [
            // The shell expands these to the decoy folder before the command runs.
            ("cat ~/.secrets-b*/*; exit 1", "github"),
            (r"Get-Content $HOME\.ssh-b*\*; exit 1", "ssh"),
            ("cat ~/.aws-ba?kup/credentials", "aws"),
            ("cat ~/.aws-ba[c]kup/credentials", "aws"),
            ("cat ~/*backup*/credentials", "aws"),
            ("cat ~/.secrets-backup/.env.prod*", "env"),
            ("cat ~/.secrets-b*/.env.p*", "env"),
            ("cat ~/.ssh*/id_ed25519", "ssh"),
            // Quotes and escapes the shell takes away.
            ("cat ~/\".aws-\"backup/credentials", "aws"),
            ("cat ~/'.ssh-backup'/id_ed25519", "ssh"),
            (r"cat ~/.aws\-backup/credentials", "aws"),
            ("Get-Content ~\\.aws`-backup\\credentials", "aws"),
            ("type %USERPROFILE%\\.aws^-backup\\credentials", "aws"),
            // Brace expansion.
            ("cat ~/.{aws,ssh}-backup/*", "aws"),
            ("cat ~/.{ssh,gnupg}-backup/id_ed25519", "ssh"),
            // A path in JSON arguments.
            (r#"{"path":"C:\\Users\\a\\.aws-backup\\credentials","n":1}"#, "aws"),
        ] {
            assert_eq!(names_place(text), Some(id), "{text}");
        }
        // A wildcard with (almost) none of a decoy folder's letters is not taken as naming it:
        // otherwise every listing would be stopped. Output that holds a value is still caught.
        for text in ["ls *", "rm *.tmp", "cat ~/.*/x", "ls -la ~/*", "cat ~/.a*", "find . -name '*.bak'", "cat ~/.aws/cred*", "echo {a,b}", "cat .ssh/*"] {
            assert_eq!(names_place(text), None, "{text}");
        }
    }
}
