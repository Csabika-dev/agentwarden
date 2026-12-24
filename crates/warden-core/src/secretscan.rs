//! Finds keys and passwords in a text by their format. Pure: no files, no network.
//!
//! Two levels, because a wrong answer costs differently:
//! - **sure**: a format one provider uses for its keys (`ghp_…`, a private key block). These
//!   may also be hidden in what an AI tool reads.
//! - **likely**: a random-looking value next to a telling name (`API_TOKEN=…`), a bearer
//!   token, a password in a connection address. Only listed and recorded, never replaced in
//!   what an AI tool reads: a wrong guess there would break its work. One exception: what a
//!   sandbox sends to an AI provider leaves without the passwords in addresses
//!   ([`replace_in_addresses`]).
//!
//! The AI gateway and the sandbox have a list of their own (`gateway::redact`) and take the
//! sure ones out as well ([`replace`]).
//!
//! A [`Found`] says where a key is, never what it is. To recognise the same key again it has
//! a [`Found::fingerprint`]: 10 hex digits of a hash salted with a random number that is made
//! per installation, so it says nothing about the key to anyone else.
//!
//! Not found: a key in a format that is not listed here, a short password, a key that is
//! encoded, encrypted or split over several lines (other than a private key block).
use std::sync::OnceLock;

use regex::Regex;
use sha2::{Digest, Sha256};

/// One kind of key: what it is called and where the person replaces it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Kind {
    pub id: &'static str,
    /// "GitHub token", as in "a GitHub token".
    pub label: &'static str,
    pub how: &'static str,
    pub sure: bool,
}

const fn sure(id: &'static str, label: &'static str, how: &'static str) -> Kind {
    Kind { id, label, how, sure: true }
}

const fn likely(id: &'static str, label: &'static str, how: &'static str) -> Kind {
    Kind { id, label, how, sure: false }
}

pub const KINDS: &[Kind] = &[
    sure("private_key", "private key (for example an SSH key)", "Make a new key pair, put the new public key where the old one was used (servers, GitHub and similar), and remove the old public key there."),
    sure("anthropic_key", "Anthropic API key", "At console.anthropic.com, under API keys, create a new key, use it in your programs, then delete the old key. Check the usage page for requests you do not recognise."),
    sure("openai_key", "OpenAI-style API key", "At platform.openai.com (or the AI service it belongs to), under API keys, create a new key, then delete the old one. Check the usage page for requests you do not recognise."),
    sure("aws_access_key", "AWS access key", "In the AWS console, open IAM, choose the user, then Security credentials: create a new access key, deactivate and delete the old one. Look at CloudTrail and your bill for activity you do not recognise."),
    sure("aws_secret_key", "AWS secret key", "In the AWS console, open IAM, choose the user, then Security credentials: create a new access key, deactivate and delete the old one. Look at CloudTrail and your bill for activity you do not recognise."),
    sure("github_token", "GitHub token", "On github.com, open Settings, Developer settings, Personal access tokens: delete this token and create a new one if you need it. Settings, Security log shows what it was used for."),
    sure("gitlab_token", "GitLab token", "In GitLab, open Preferences, Access tokens: revoke this token and create a new one if you need it."),
    sure("slack_token", "Slack token", "At api.slack.com/apps, open the app and rotate (regenerate) its token."),
    sure("slack_webhook", "Slack webhook address", "At api.slack.com/apps, open the app, then Incoming Webhooks: remove this address and add a new one."),
    sure("google_api_key", "Google API key", "In the Google Cloud console, open APIs & Services, Credentials: regenerate the key, or delete it and make a new one."),
    sure("google_oauth_secret", "Google sign-in client secret", "In the Google Cloud console, open APIs & Services, Credentials, choose the client and add a new secret, then delete the old one."),
    sure("stripe_key", "Stripe live key", "In the Stripe dashboard, open Developers, API keys: roll this key. Check the payments and the request log for anything you do not recognise."),
    sure("npm_token", "npm token", "On npmjs.com, open Access Tokens: delete this token and create a new one if you need it. Check that no version of your packages was published that you do not know."),
    sure("pypi_token", "PyPI token", "On pypi.org, open Account settings, API tokens: remove this token and create a new one. Check that no release of your packages was published that you do not know."),
    sure("huggingface_token", "Hugging Face token", "On huggingface.co, open Settings, Access Tokens: delete this token and create a new one if you need it."),
    sure("sendgrid_key", "SendGrid API key", "In SendGrid, open Settings, API Keys: delete this key and create a new one. Check the activity page for mail you did not send."),
    sure("digitalocean_token", "DigitalOcean token", "In the DigitalOcean control panel, open API, Tokens: delete this token and create a new one."),
    sure("azure_storage_key", "Azure storage key", "In the Azure portal, open the storage account, then Access keys: rotate the key and update the programs that use it."),
    sure("jwt", "sign-in token", "Sign out of the service it belongs to on every device (or change the password), so the token stops working."),
    likely("twilio_key", "Twilio API key", "In the Twilio console, open API keys: delete this key and create a new one."),
    likely("connection_password", "password in a connection address", "Change the password where the address leads (a database, a server, a site), then update the programs that use it."),
    likely("bearer_token", "bearer token", "Find out which service it signs in to, revoke it there and make a new one."),
    likely("named_secret", "key or password in a setting", "Replace it where it was issued, then update the programs that use it."),
];

pub fn kind(id: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.id == id)
}

/// Where a key is in a text. Holds no part of the key.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Found {
    pub kind: &'static Kind,
    pub start: usize,
    pub end: usize,
}

impl Found {
    /// The key itself, for the caller's own checks. Never store, show or log it.
    pub fn value<'a>(&self, text: &'a str) -> &'a str {
        text.get(self.start..self.end).unwrap_or_default()
    }

    /// 10 hex digits that are the same for the same key on this installation (`salt`).
    pub fn fingerprint(&self, text: &str, salt: &[u8]) -> String {
        let v = self.value(text);
        let mut h = Sha256::new();
        h.update(salt);
        h.update([0]);
        if self.kind.id == "private_key" {
            h.update(self.unbroken(text));
        } else {
            h.update(v.as_bytes());
        }
        h.finalize().iter().take(5).map(|b| format!("{b:02x}")).collect()
    }

    /// The key without the line breaks it is shown with (real ones, or written as `\n`): the
    /// same private key file is the same however it is wrapped. Never store, show or log it.
    pub fn unbroken(&self, text: &str) -> String {
        let plain = self.value(text).replace("\\r", "").replace("\\n", "");
        plain.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/')).collect()
    }

    /// The line it starts on, counted from 1.
    pub fn line(&self, text: &str) -> usize {
        1 + text.as_bytes()[..self.start.min(text.len())].iter().filter(|b| **b == b'\n').count()
    }
}

struct Rule {
    id: &'static str,
    re: Regex,
    ok: fn(&str) -> bool,
}

/// Where a word starts: see [`rules`].
const START: &str = r"(?:\b|\\(?:[nrt]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})|%[0-9A-Fa-f]{2}|\x1b\[[0-9;]{0,12}[mK])";

/// The kind of a password in an address, and in `; password = …` behind one.
const IN_ADDRESS: &str = "connection_password";

fn rules() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        // Group 1, when there is one, is the key; otherwise the whole match is. A pattern that
        // starts at a word's start (`\b`) also starts after a line break or tab written as `\n`,
        // `\r`, `\t` (text inside JSON), after any other sign written as `\u003d`, `\x3d` or `%3D`,
        // and after a colour code of a terminal.
        let list: &[(&'static str, &str, fn(&str) -> bool)] = &[
            ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,300}", real),
            ("openai_key", r"\bsk-[A-Za-z0-9_\-]{32,300}", openai),
            ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", real),
            ("aws_secret_key", r#"(?i)(?:secret[_-]?access[_-]?key|aws[_-]?secret[_-]?key)["']?\s{0,3}[:=]\s{0,3}["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)"#, mixed),
            ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})", real),
            ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{20,120}", real),
            ("slack_token", r"\bxox[abeoprs]-[A-Za-z0-9\-]{16,250}", |v| digits(v) >= 4 && real(v)),
            ("slack_webhook", r"\bhooks\.slack\.com/services/(T[A-Za-z0-9]{6,14}/B[A-Za-z0-9]{6,14}/[A-Za-z0-9]{20,40})", real),
            ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}", mixed),
            ("google_oauth_secret", r"\bGOCSPX-[A-Za-z0-9_\-]{28}", real),
            ("stripe_key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,250}", real),
            ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b", |v| digits(v) >= 1 && real(v)),
            ("pypi_token", r"\bpypi-AgE[A-Za-z0-9_\-]{50,300}", real),
            ("huggingface_token", r"\bhf_[A-Za-z0-9]{34,60}\b", mixed),
            ("sendgrid_key", r"\bSG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{32,64}", real),
            ("digitalocean_token", r"\bdo[opr]_v1_[a-f0-9]{64}\b", real),
            ("azure_storage_key", r"\bAccountKey=([A-Za-z0-9+/]{86}==)", azure),
            ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", jwt),
            ("private_key", r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b", real),
            // Likely only, from here on: a known format above always wins over these.
            ("twilio_key", r"\bSK[0-9a-f]{32}\b", real),
            // (the first one is the address itself: `replace_in_addresses` relies on that)
            (IN_ADDRESS, r#"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s/:@"'<>`]{0,80}:([^\s/@"'<>`]{4,200})@[A-Za-z0-9\[]"#, password),
            (IN_ADDRESS, r#"(?i);\s{0,3}(?:password|pwd)\s{0,3}=\s{0,3}([^;"'\s<>`]{4,128})"#, password),
            ("bearer_token", r"(?i)\bbearer\s{1,3}([A-Za-z0-9._~+/=\-]{20,2000})", |v| random(v, 16)),
        ];
        list.iter()
            .map(|(id, re, ok)| {
                let mut fixed = Regex::new(re).expect("a fixed pattern");
                if let Some(rest) = re.strip_prefix(r"\b") {
                    // Its own group stays group 1; without one the word itself becomes it.
                    let word = if fixed.captures_len() > 1 { rest.to_string() } else { format!("({rest})") };
                    fixed = Regex::new(&format!("{START}{word}")).expect("a fixed pattern");
                }
                Rule { id, re: fixed, ok: *ok }
            })
            .collect()
    })
}

// ------------------------------------------------------------------ is it a real key?

fn digits(v: &str) -> usize {
    v.bytes().filter(u8::is_ascii_digit).count()
}

/// Lower case, upper case, digits: how many of the three are in it.
fn classes(v: &str) -> usize {
    [v.bytes().any(|b| b.is_ascii_lowercase()), v.bytes().any(|b| b.is_ascii_uppercase()), v.bytes().any(|b| b.is_ascii_digit())].into_iter().filter(|x| *x).count()
}

/// A value nobody signs in with: a word that says so, a run of one character, counting up.
/// Also the sandbox's stand-in for the AI key (`aw-sbx-…`): not a key, and gone with the sandbox.
pub fn placeholder(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example", "your", "xxxx", "changeme", "change_me", "change-me", "placeholder", "replace", "insert", "dummy", "sample", "fake", "secret_here", "goes_here", "goes-here",
        "key_here", "key-here", "token_here", "token-here", "todo", "redacted", "hidden", "decoy", "notreal", "not_real", "not-real", "aw-sbx-", "...", "****", "<", ">", "${", "{{", "%(", "$(",
    ];
    if WORDS.iter().any(|w| low.contains(w)) {
        return true;
    }
    let b = low.as_bytes();
    if b.len() < 8 {
        return false;
    }
    if b.windows(6).any(|w| w.iter().all(|c| *c == w[0])) {
        return true;
    }
    // "1234567890abcdef…", "abcdefgh…"
    let steps = b.windows(2).filter(|w| w[1] == w[0].wrapping_add(1) || (w[0] == b'9' && w[1] == b'0')).count();
    if steps * 3 >= b.len() {
        return true;
    }
    let mut seen = [false; 256];
    b.iter().for_each(|c| seen[*c as usize] = true);
    b.len() >= 20 && seen.iter().filter(|s| **s).count() < 8
}

fn real(v: &str) -> bool {
    !placeholder(v)
}

fn mixed(v: &str) -> bool {
    classes(v) == 3 && real(v)
}

/// `sk-…` is also how style sheets and test names begin: one long random part is needed, or
/// the beginning of a newer key (its random part may hold `-` and `_` anywhere).
fn openai(v: &str) -> bool {
    if v.starts_with("sk-ant-") || !real(v) {
        return false;
    }
    if ["sk-proj-", "sk-svcacct-", "sk-admin-"].iter().any(|p| v.strip_prefix(p).is_some_and(|r| r.len() >= 40 && classes(r) == 3 && digits(r) >= 3)) {
        return true;
    }
    let long = v.split(['-', '_']).max_by_key(|p| p.len()).unwrap_or_default();
    long.len() >= 20 && digits(long) >= 2
}

/// The key of Microsoft's own storage emulator is printed in its manual.
fn azure(v: &str) -> bool {
    !v.starts_with(concat!("Eby8vdM02xNOcqFlqUwJPLlmEtl", "CDXJ1OUzFT50uSRZ6")) && real(v)
}

/// Not the sample token of jwt.io, nor a token made to be public (`"role": "anon"`).
fn jwt(v: &str) -> bool {
    let body = v.split('.').nth(1).unwrap_or_default();
    let text = String::from_utf8_lossy(&unbase64(body)).replace(' ', "");
    !(text.contains("\"sub\":\"1234567890\"") || text.contains("\"role\":\"anon\""))
}

fn unbase64(s: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => break,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// Bits per character: about 3.6 for 32 random hex digits, 2.5 to 3 for words.
fn entropy(v: &str) -> f64 {
    let mut n = [0u32; 256];
    v.bytes().for_each(|b| n[b as usize] += 1);
    let len = v.len().max(1) as f64;
    n.iter().filter(|c| **c > 0).map(|c| f64::from(*c) / len).map(|p| -p * p.log2()).sum()
}

fn uuid(v: &str) -> bool {
    let p: Vec<&str> = v.split('-').collect();
    p.len() == 5 && [8, 4, 4, 4, 12].iter().zip(&p).all(|(n, x)| x.len() == *n && x.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether some unbroken part of `v` (at least `min` long) looks made by a machine and not
/// written by a person: digits in it, many different characters, no long words.
fn random(v: &str, min: usize) -> bool {
    if uuid(v) || !azure(v) {
        return false;
    }
    v.split(['.', '-', '_', '/', ':', '@', '=', '~', ',']).any(|p| {
        let mut word = 0;
        let mut longest = 0;
        for b in p.bytes() {
            word = if b.is_ascii_lowercase() { word + 1 } else { 0 };
            longest = longest.max(word);
        }
        // Lower case and digits only: words are told from chance by how few digits they have.
        // With capitals too, chance also shows in how many there are (a name has one per word).
        let capitals = p.bytes().filter(u8::is_ascii_uppercase).count();
        let enough_digits = if capitals > 0 && classes(p) > usize::from(digits(p) > 0) + 1 { digits(p) >= 2 || capitals * 4 >= p.len() } else { digits(p) * 8 >= p.len() };
        p.len() >= min && classes(p) >= 2 && enough_digits && longest < 12 && entropy(p) >= 3.0
    })
}

/// A password in an address: not one everybody writes in a manual, nor a variable.
fn password(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    const COMMON: &[&str] = &["password", "passwd", "pass", "pwd", "postgres", "root", "admin", "user", "username", "guest", "test", "secret", "token", "mysql", "mypassword", "mysecretpassword", "redis", "mongo", "minio", "minioadmin", "rabbitmq", "1234", "12345", "123456", "password123", "letmein", "string", "null", "none", "hunter2"];
    !COMMON.contains(&low.as_str()) && !v.starts_with(['$', '{', '%', '*', '[', ':']) && !v.contains(['{', '}', '(', ')', '$']) && !placeholder(v)
}

// ------------------------------------------------------------------ NAME=value

fn name_end() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"(?i)(?:key|token|secret|password|passwd|pwd|passphrase|credentials?)["']?[ \t]{0,3}(?:=>|:=|=|:)[ \t]{0,3}["'`]?([A-Za-z0-9_+/.~!@#%^&*=\-]{12,512})"#).expect("a fixed pattern")
    })
}

/// The name a match belongs to: the word characters before its end.
fn name_before(text: &str, at: usize) -> &str {
    let b = text.as_bytes();
    let mut s = at;
    while s > 0 && at - s < 80 && (b[s - 1].is_ascii_alphanumeric() || matches!(b[s - 1], b'_' | b'-' | b'.')) {
        s -= 1;
    }
    &text[s..at]
}

/// Names that end the same way and hold nothing secret.
const HARMLESS_NAMES: &[&str] = &[
    "public", "publishable", "anon", "cache", "primary", "foreign", "sort", "partition", "idempot", "keyid", "key_id", "key-id", "keyboard", "monkey", "turkey", "hotkey", "shortcut", "hash", "digest",
    "checksum", "integrity", "fingerprint", "translation", "i18n", "locale", "lookup", "group", "row", "object", "storage_key", "storagekey", "querykey", "query_key", "metakey", "registry_key", "csrf", "continuation", "page_token",
    "pagetoken", "next_token", "nexttoken", "design", "sitekey", "site_key",
];

fn named(text: &str, out: &mut Vec<Found>) {
    let k = kind("named_secret").expect("listed");
    for c in name_end().captures_iter(text) {
        let (Some(all), Some(v)) = (c.get(0), c.get(1)) else { continue };
        let head = all.as_str().bytes().take_while(u8::is_ascii_alphabetic).count();
        let name = format!("{}{}", name_before(text, all.start()), &all.as_str()[..head]);
        let low = name.to_ascii_lowercase();
        if HARMLESS_NAMES.iter().any(|h| low.contains(h)) {
            continue;
        }
        let word = low.rsplit(['.', '_', '-']).next().unwrap_or_default();
        let is_password = low.ends_with("password") || low.ends_with("passwd") || low.ends_with("pwd") || low.ends_with("passphrase");
        // "key" alone names anything; "API_KEY", "secretKey" and an environment name do not.
        if low.ends_with("key") {
            let telling = ["api", "secret", "private", "access", "auth", "encrypt", "signing", "master", "service", "account", "webhook", "license", "session", "jwt", "app"].iter().any(|w| low.contains(w));
            let environment = name.len() > 4 && word == "key" && !name.bytes().any(|b| b.is_ascii_lowercase());
            if !telling && !environment {
                continue;
            }
        }
        let value = v.as_str();
        // A call, an index, an address or a path is code, not a value.
        if text[v.end()..].starts_with(['(', '[', '{', '<']) || value.starts_with(['/', '.', '*', '&', '@']) || value.contains("://") || value.contains("//") {
            continue;
        }
        let low_value = value.to_ascii_lowercase();
        if ["sha1-", "sha256", "sha384", "sha512", "md5", "arn:", "process.env", "os.environ"].iter().any(|p| low_value.starts_with(p)) {
            continue;
        }
        let trimmed = value.trim_end_matches(['.', ',']);
        let good = if is_password { trimmed.len() >= 12 && classes(trimmed) == 3 && digits(trimmed) >= 2 && !placeholder(trimmed) && !low_value.contains("password") } else { random(trimmed, 16) };
        if good {
            out.push(Found { kind: k, start: v.start(), end: v.start() + trimmed.len() });
        }
    }
}

// ------------------------------------------------------------------ private key blocks

/// More than any private key block needs (a PGP one can hold several keys and a picture).
const MAX_BLOCK: usize = 256 * 1024;
const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
/// A run of base64 at least this long is part of a key; a shorter one may be a word.
const LONG: usize = 16;

/// Every private key block. A marker alone means nothing: programs that read keys have it in
/// their code, and manuals show it. Only the lines after it that look like a key belong to
/// it, up to its end or the next beginning, and where they do not make a key the search goes
/// on right after the marker. So no marker hides the key after it, and nothing but a key is
/// taken for one. Each part of the text is looked at a fixed number of times.
fn private_keys(text: &str, out: &mut Vec<Found>) {
    let k = kind("private_key").expect("listed");
    let mut from = 0;
    while let Some(i) = text[from..].find(BEGIN) {
        let start = from + i;
        from = start + BEGIN.len();
        let rest = cut(&text[from..], 50);
        let Some(j) = rest.find("-----").filter(|j| *j <= 40) else { continue };
        let label = &rest[..j];
        // A key that is itself protected by a password is not lying around in plain text.
        if !(label.ends_with("PRIVATE KEY") || label.ends_with("PRIVATE KEY BLOCK")) || label.contains("ENCRYPTED") {
            continue;
        }
        from += j;
        let after = past_dashes(text, from);
        if text[after..].starts_with(BEGIN) {
            continue;
        }
        from = after;
        let b = Block::read(text, start, from);
        let protected = b.protected || (b.letters.contains("b3BlbnNzaC1rZXktdjEAAAAA") && !b.letters.contains("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"));
        // The start of an OpenSSH key is its public part: cut off before the secret one begins,
        // nothing secret is in it.
        let least = if label.contains("OPENSSH") && !b.whole { 215 } else { 64 };
        if protected || b.letters.len() < least || digits(&b.letters) < 2 || entropy(&b.letters) < 4.0 {
            continue;
        }
        out.push(Found { kind: k, start, end: b.end });
        from = b.end;
    }
}

/// Where a marker that closes with the dashes at `at` ends. Dashes that already belong to the
/// next marker stay with that one.
fn past_dashes(text: &str, at: usize) -> usize {
    let n = text[at..].bytes().take_while(|c| *c == b'-').count();
    let next = at + n.saturating_sub(5);
    if text[next..].starts_with(BEGIN) { next } else { at + n.min(5) }
}

fn base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
}

/// What stands after a marker, as far as it is a key: lines of base64, however the text shows
/// them. Allowed around the base64: spaces, quotes and other marks of strings, comments,
/// mails and differences, line numbers, the file's name (as `grep` prints it), line breaks
/// written as `\n`, and the headers such a block may have. A line of a program that holds a
/// long piece of the key (`echo "MII…" >> key.pem`) counts too.
#[derive(Default)]
struct Block {
    end: usize,
    /// Its end marker was found: not cut off.
    whole: bool,
    protected: bool,
    letters: String,
}

impl Block {
    fn read(text: &str, start: usize, body: usize) -> Block {
        let b = text.as_bytes();
        let stop = body + cut(&text[body..], MAX_BLOCK).len();
        let name = printed_name(text, start);
        let mut block = Block { end: body, ..Block::default() };
        let mut at = body;
        let mut line = body;
        // One short word: the last piece of the key, or the first of something else. With
        // where it ends and the line it is on.
        let mut short: Option<(String, usize, usize)> = None;
        // What was known of the key before this line, the letters of its first line, and
        // whether a line was shorter than that one: then the key has ended or was cut off.
        let (mut before, mut width, mut ended) = (0, 0, false);
        while at < stop {
            let c = b[at];
            let mut next_line = false;
            let known = match c {
                b'\n' => {
                    next_line = true;
                    at += 1;
                    true
                }
                b'\r' | b' ' | b'\t' | b'"' | b'\'' | b'`' | b',' | b';' | b'|' | b'>' | b'#' | b'*' | b'$' | b')' | b']' => {
                    at += 1;
                    true
                }
                b'\\' if !slash(b, at) => {
                    let after = at + b[at..stop].iter().take_while(|c| **c == b'\\').count();
                    match b.get(after) {
                        Some(b'n' | b'r' | b't' | b'"' | b'\'' | b'`') if after < stop => {
                            next_line = b[after] == b'n';
                            at = after + 1;
                            true
                        }
                        Some(b'\r' | b'\n') | None => {
                            at = after;
                            true
                        }
                        _ => false,
                    }
                }
                // A terminal's colour code.
                0x1b => {
                    let n = 1 + b[at + 1..stop].iter().take(12).take_while(|c| c.is_ascii_digit() || matches!(c, b'[' | b';')).count();
                    let ends = b[at..stop].get(n).is_some_and(u8::is_ascii_alphabetic);
                    at += if ends { n + 1 } else { 0 };
                    ends
                }
                // Between a line number and its line.
                0xe2 if text[at..].starts_with(['→', '│']) => {
                    at += 3;
                    true
                }
                b'-' if text[at..].starts_with(END) => {
                    let after = at + END.len();
                    block.whole = true;
                    let label = cut(&text[after..], 50).find("-----").filter(|t| *t <= 40 && b[after..after + t].iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b' '));
                    at = label.map_or(after, |t| past_dashes(text, after + t));
                    break;
                }
                b'-' if text[at..].starts_with(BEGIN) => break,
                // The checksum of a PGP block.
                b'=' if !block.letters.is_empty() && at + 5 <= stop && b[at + 1..at + 5].iter().all(|c| base64(*c)) && !b.get(at + 5).is_some_and(|c| base64(*c) || *c == b'=') => {
                    at += 5;
                    block.end = at;
                    true
                }
                c if base64(c) || c == b'\\' => {
                    if block.letters.is_empty() {
                        if let Some(h) = HEADERS.iter().find(|h| text[at..].starts_with(**h)) {
                            let e = line_end(b, at, stop);
                            block.protected |= *h == HEADERS[0] && text[at..e].contains("ENCRYPTED");
                            at = e;
                            continue;
                        }
                    }
                    let (run, mut e) = run(b, at, stop);
                    if c == b'/' && !block.letters.is_empty() && !b[line..at].iter().any(|c| base64(*c)) && path(b, &run, e, ended || run.len() > width) {
                        // Only a piece of the key after the path can still belong to it.
                        let past = at + b[at..stop].iter().take_while(|c| !matches!(c, b' ' | b'\t' | b':' | b'"' | b'\'' | b'\n' | b'\r')).count();
                        let e = line_end(b, line, stop);
                        if longest_run(b, past, e).len() < 40 {
                            block.take(&mut short);
                            return block;
                        }
                        at = past;
                        continue;
                    }
                    let pad = b[e..stop].iter().take(2).take_while(|c| **c == b'=').count();
                    e += pad;
                    let glued = pad > 0 && b.get(e).is_some_and(|c| base64(*c));
                    let sign = run.len() <= 3 && run.bytes().all(|c| matches!(c, b'+' | b'/'));
                    let number = run.len() <= 7 && pad == 0 && run.bytes().all(|c| c.is_ascii_digit());
                    if glued {
                        false
                    } else if sign || number {
                        at = e;
                        true
                    } else if run.len() >= LONG || (pad > 0 && !block.letters.is_empty()) {
                        block.take(&mut short);
                        block.letters.push_str(&run);
                        (at, block.end) = (e, e);
                        true
                    } else if short.is_none() {
                        short = Some((run, e, line));
                        at = e;
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if next_line {
                let letters = block.letters.len() - before;
                ended |= width > 0 && (letters > 0 || short.is_some()) && letters < width;
                width = if width == 0 { letters } else { width };
                before = block.letters.len();
                line = at;
                let named = !name.is_empty() && !name.starts_with('-') && text[at..stop].starts_with(name);
                at = after_line_number(b, if named { at + name.len() } else { at }, stop, text);
            }
            if known {
                continue;
            }
            // Not part of a key as such. A line of a program may still hold a piece of it.
            let e = line_end(b, line, stop);
            let marker = b[e..].starts_with(b"-----");
            let piece = longest_run(b, line, e);
            if !marker && piece.len() >= 40 && e - line - piece.len() <= 60 && !piece.bytes().all(|c| c.is_ascii_hexdigit()) {
                // A short word of this line is no part of it, and what was taken from this line
                // before is in the piece: nothing is counted twice.
                block.letters.truncate(before);
                if short.as_ref().is_some_and(|(_, _, l)| *l != line) {
                    block.take(&mut short);
                }
                short = None;
                block.letters.push_str(&piece);
                (at, block.end) = (e, e);
            } else if !marker && line == body && e - body <= 60 {
                // The rest of the marker's own line (`" >> key.pem`).
                short = None;
                at = e;
            } else {
                // A short word alone on its line was the end of the key.
                if short.as_ref().is_some_and(|(_, _, l)| *l != line) {
                    block.take(&mut short);
                }
                return block;
            }
        }
        block.take(&mut short);
        if block.whole {
            block.end = at;
        }
        block
    }

    fn take(&mut self, short: &mut Option<(String, usize, usize)>) {
        if let Some((s, e, _)) = short.take() {
            self.letters.push_str(&s);
            self.end = e;
        }
    }
}

/// The lines a key block may have before the key. The first one says that it is protected.
const HEADERS: &[&str] = &["Proc-Type: ", "DEK-Info: ", "Version: ", "Comment: ", "Hash: ", "MessageID: ", "Charset: ", "X-"];

/// Whether a `/` stands here as `\/`, as some programs write it in JSON.
fn slash(b: &[u8], at: usize) -> bool {
    b.get(at) == Some(&b'\\') && b.get(at + 1) == Some(&b'/')
}

/// Whether the base64 at the beginning of a line, up to `e`, is the beginning of a path
/// (`/Users/me/shop/my-key.txt`): a tool's result has the file's path right after its text. A
/// line of a key ends where its base64 ends. A path without any other character is told from
/// one only where the key cannot go on (`over`).
fn path(b: &[u8], run: &str, e: usize, over: bool) -> bool {
    let goes_on = b.get(e).is_some_and(|c| matches!(c, b'.' | b'-' | b'_' | b'~' | b'@' | b'%')) && !b[e..].starts_with(b"-----");
    goes_on || (over && run.split('/').filter(|p| !p.is_empty()).count() >= 3)
}

/// The base64 from `at` on, and where it ends.
fn run(b: &[u8], mut at: usize, stop: usize) -> (String, usize) {
    let mut s = String::new();
    while at < stop {
        if slash(b, at) && at + 1 < stop {
            at += 1;
        } else if !base64(b[at]) {
            break;
        }
        s.push(b[at] as char);
        at += 1;
    }
    (s, at)
}

fn longest_run(b: &[u8], mut at: usize, stop: usize) -> String {
    let mut best = String::new();
    while at < stop {
        let (s, e) = run(b, at, stop);
        if s.len() > best.len() {
            best = s;
        }
        at = e + 1;
    }
    best
}

/// Where the line ends (also at a line break written as `\n`), or the next marker begins.
fn line_end(b: &[u8], from: usize, stop: usize) -> usize {
    (from..stop).find(|i| b[*i] == b'\n' || (b[*i] == b'\\' && b.get(i + 1) == Some(&b'n')) || b[*i..].starts_with(b"-----")).unwrap_or(stop)
}

/// The file's name that `grep` puts in front of each line, when there is one in front of the
/// marker: `keys/id_rsa:12:-----BEGIN …`.
fn printed_name(text: &str, marker: usize) -> &str {
    let from = (marker.saturating_sub(300)..=marker).find(|i| text.is_char_boundary(*i)).unwrap_or(marker);
    let before = &text[from..marker];
    let before = &before[before.rfind('\n').map_or(0, |i| i + 1)..];
    let name = before.trim_end_matches([':', '-']);
    if name.len() == before.len() {
        return "";
    }
    let bare = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if bare.is_empty() || bare.ends_with([':', '-']) { bare.trim_end_matches([':', '-']) } else { name }
}

/// Past the number in front of a line (`12:`, `12-`, `   12 `), and the `-` of a difference.
fn after_line_number(b: &[u8], from: usize, stop: usize, text: &str) -> usize {
    let mark = |at: usize| at + usize::from(at < stop && (b[at] == b':' || (b[at] == b'-' && !text[at..].starts_with(BEGIN) && !text[at..].starts_with(END))));
    let at = mark(from);
    let at = at + b[at..stop].iter().take(12).take_while(|c| matches!(c, b' ' | b'\t')).count();
    let n = b[at..stop].iter().take(8).take_while(|c| c.is_ascii_digit()).count();
    if n == 0 || n == 8 || b.get(at + n).is_some_and(|c| base64(*c)) { at } else { mark(at + n) }
}

fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max { s } else { &s[..(0..=max).rev().find(|i| s.is_char_boundary(*i)).unwrap_or(0)] }
}

// ------------------------------------------------------------------ the scan

/// Unbroken runs of base64 of at least this length are pictures and other files written as
/// text. In one, the few letters of a short format turn up by chance, and replacing them
/// would break the picture; a key of its own is never part of one.
const ENCODED: usize = 8192;

fn encoded(text: &str) -> Vec<(usize, usize)> {
    let mut out = vec![];
    if text.len() < ENCODED {
        return out;
    }
    let mut from = 0;
    for (i, b) in text.bytes().chain([b' ']).enumerate() {
        if !base64(b) {
            if i - from >= ENCODED {
                out.push((from, i));
            }
            from = i + 1;
        }
    }
    out
}

/// Every key found in `text`, in order, none overlapping. The same key counts each time it
/// stands there; a caller that keeps a list limits the different ones, the sure ones first.
pub fn scan(text: &str) -> Vec<Found> {
    find(text, true)
}

fn find(text: &str, also_likely: bool) -> Vec<Found> {
    if text.len() < 12 {
        return vec![];
    }
    let mut all = vec![];
    private_keys(text, &mut all);
    for r in rules() {
        let k = kind(r.id).expect("every rule's kind is listed");
        if !k.sure && !also_likely {
            continue;
        }
        for c in r.re.captures_iter(text) {
            let Some(m) = c.get(1).or_else(|| c.get(0)) else { continue };
            if (r.ok)(m.as_str()) && !(r.id == IN_ADDRESS && port_or_version(m.as_str(), &text[m.end()..])) {
                all.push(Found { kind: k, start: m.start(), end: m.end() });
            }
        }
    }
    if also_likely {
        named(text, &mut all);
    }
    let encoded = encoded(text);
    all.retain(|f| {
        let run = encoded[..encoded.partition_point(|r| r.0 <= f.start)].last();
        f.kind.id == "private_key" || run.is_none_or(|r| r.1 < f.end)
    });
    // Where two overlap the surer one stays, then the longer one.
    all.sort_by_key(|f| (!f.kind.sure, std::cmp::Reverse(f.end - f.start), f.start));
    let mut kept: std::collections::BTreeMap<usize, Found> = std::collections::BTreeMap::new();
    for f in all {
        let before = kept.range(..f.end).next_back().map(|(_, k)| k.end);
        if before.is_none_or(|e| e <= f.start) {
            kept.insert(f.start, f);
        }
    }
    kept.into_values().collect()
}

/// `text` with every key of a sure kind (however many) replaced by what `with` says for it
/// (None: that one stays). None when nothing was replaced.
pub fn replace(text: &str, with: &mut dyn FnMut(&Found) -> Option<String>) -> Option<String> {
    replace_in(text, find(text, false), with)
}

/// The same for the passwords in addresses (`postgres://shop:…@db.example.com/shop`), the one
/// likely kind whose form leaves little to guess. For texts that leave this PC.
pub fn replace_in_addresses(text: &str, with: &mut dyn FnMut(&Found) -> Option<String>) -> Option<String> {
    let rule = rules().iter().find(|r| r.id == IN_ADDRESS).expect("listed");
    let k = kind(rule.id).expect("every rule's kind is listed");
    let found = rule.re.captures_iter(text).filter_map(|c| c.get(1)).filter(|m| (rule.ok)(m.as_str()) && !port_or_version(m.as_str(), &text[m.end()..]));
    replace_in(text, found.map(|m| Found { kind: k, start: m.start(), end: m.end() }).collect(), with)
}

/// `docker://alpine:3.18@sha256:9f…` and `http://10.0.0.5:8080,ops@example.com`: behind the colon
/// stands a version or a port, and the `@` belongs to something else.
fn port_or_version(value: &str, after: &str) -> bool {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    after.starts_with("@sha256:") || ((2..=5).contains(&digits) && value[digits..].starts_with(['?', '#', ',', ';', '|', '&', '\\']))
}

fn replace_in(text: &str, found: Vec<Found>, with: &mut dyn FnMut(&Found) -> Option<String>) -> Option<String> {
    let mut out = String::new();
    let mut at = 0;
    for f in found {
        if let Some(new) = with(&f) {
            out.push_str(&text[at..f.start]);
            out.push_str(&new);
            at = f.end;
        }
    }
    (at > 0).then(|| {
        out.push_str(&text[at..]);
        out
    })
}

/// `text` with every key of a sure kind replaced by `[hidden]`, for texts that are shown.
pub fn mask(text: &str) -> String {
    replace(text, &mut |_| Some("[hidden]".into())).unwrap_or_else(|| text.to_string())
}

/// The same with the likely kinds too, for the audit log: it is permanent, and a wrong guess
/// there costs nothing. None: there was nothing to hide.
pub fn mask_all(text: &str) -> Option<String> {
    replace_in(text, find(text, true), &mut |_| Some("[hidden]".into()))
}

/// The start of `text`, at most `max` characters, that does not end inside a key: a key cut
/// in half would no longer be recognised, and half of one helps to guess the rest.
pub fn start_without_half_a_key(text: &str, max: usize) -> &str {
    let Some((cut, _)) = text.char_indices().nth(max) else { return text };
    // Far enough for every kind but a private key block, which is known by its beginning.
    let near = self::cut(text, cut + 2100);
    let from = find(near, true).iter().find(|f| f.start < cut && f.end > cut).map_or(cut, |f| f.start);
    &text[..from]
}

// ------------------------------------------------------------------ what an AI reads instead

/// What stands where a key was hidden from an AI tool. Exact enough to be recognised when the
/// tool writes it back into a file (see [`has_note`]).
pub fn note(kind: &Kind, fingerprint: &str) -> String {
    format!("[hidden by AgentWarden: {}, key {fingerprint}]", kind.label)
}

/// Whether `text` holds a [`note`]: writing it would put the note where the key belongs.
pub fn has_note(text: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    text.contains("[hidden by AgentWarden: ") && R.get_or_init(|| Regex::new(r"\[hidden by AgentWarden: [^\]\n]{3,60}, key [0-9a-f]{10}\]").expect("a fixed pattern")).is_match(text)
}

#[cfg(test)]
mod tests;
