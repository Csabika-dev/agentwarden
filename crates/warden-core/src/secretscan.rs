//! Finds keys and passwords in a text by their format. Pure: no files, no network.
//!
//! Two levels, because a wrong answer costs differently:
//! - **sure**: a format one provider uses for its keys (`ghp_…`, a private key block). These
//!   may also be hidden in what an AI tool reads.
//! - **likely**: a random-looking value next to a telling name (`API_TOKEN=…`), a bearer
//!   token, a password in a connection address. Only listed and recorded, never replaced in
//!   any text: a wrong guess there would break the AI tool's work.
//!
//! The AI gateway and the sandbox have their own list (`gateway::redact`); nothing here
//! changes what that one matches.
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

/// Keys reported for one text (replacing has no such limit).
pub const MAX_FOUND: usize = 200;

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
const START: &str = r"(?:\b|\\[nrt]|\x1b\[[0-9;]{0,12}[mK])";

fn rules() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        // Group 1, when there is one, is the key; otherwise the whole match is. A pattern that
        // starts at a word's start (`\b`) also starts after a line break or tab written as `\n`,
        // `\r`, `\t` (text inside JSON) and after a colour code of a terminal.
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
            ("connection_password", r#"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s/:@"'<>`]{0,80}:([^\s/@"'<>`]{4,200})@[A-Za-z0-9\[]"#, password),
            ("connection_password", r#"(?i);\s{0,3}(?:password|pwd)\s{0,3}=\s{0,3}([^;"'\s<>`]{4,128})"#, password),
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

const MAX_BLOCK: usize = 32 * 1024;

fn private_keys(text: &str, out: &mut Vec<Found>) {
    const BEGIN: &str = "-----BEGIN ";
    let k = kind("private_key").expect("listed");
    let mut from = 0;
    while let Some(i) = text[from..].find(BEGIN) {
        let start = from + i;
        from = start + BEGIN.len();
        let rest = &text[from..];
        let Some(j) = rest.find("-----").filter(|j| *j <= 40) else { continue };
        let label = &rest[..j];
        // A key that is itself protected by a password is not lying around in plain text.
        if !(label.ends_with("PRIVATE KEY") || label.ends_with("PRIVATE KEY BLOCK")) || label.contains("ENCRYPTED") {
            continue;
        }
        let body_at = from + j + 5;
        let window = cut(&text[body_at..], MAX_BLOCK);
        let (body, end) = match window.find("-----END ") {
            Some(e) => {
                let after = &window[e + 9..];
                let tail = after.find("-----").filter(|t| *t <= 40).map_or(0, |t| t + 5);
                (&window[..e], body_at + e + 9 + tail)
            }
            // Cut off (a shortened output): as far as its lines look like the key.
            None => {
                let n = unfinished(window);
                (&window[..n], body_at + n)
            }
        };
        from = end.max(from);
        let protected = body.contains("ENCRYPTED") || (body.contains("b3BlbnNzaC1rZXktdjEAAAAA") && !body.contains("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"));
        let letters: String = body.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/')).collect();
        // The start of an OpenSSH key is its public part: cut off before the secret one begins,
        // nothing secret is in it.
        let least = if label.contains("OPENSSH") && !window.contains("-----END ") { 215 } else { 64 };
        if protected || letters.len() < least || body.contains("...") || digits(&letters) < 2 || entropy(&letters) < 4.0 {
            continue;
        }
        out.push(Found { kind: k, start, end });
    }
}

fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max { s } else { &s[..(0..=max).rev().find(|i| s.is_char_boundary(*i)).unwrap_or(0)] }
}

/// How far a key block without an end goes: whole lines of base64 (also with line numbers in
/// front, or with the line breaks written as `\n`).
fn unfinished(s: &str) -> usize {
    let mut at = 0;
    while at < s.len() {
        let rest = &s[at..];
        let (line, step) = match (rest.find('\n'), rest.find("\\n")) {
            (Some(a), Some(b)) if b < a => (&rest[..b], b + 2),
            (Some(a), _) => (&rest[..a], a + 1),
            (None, Some(b)) => (&rest[..b], b + 2),
            (None, None) => (rest, rest.len()),
        };
        let t = line.trim().trim_start_matches(|c: char| c.is_ascii_digit()).trim_start_matches(['→', '|', ':', '\t', ' ']);
        let key = t.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')).count();
        let header = t.split_once(": ").is_some_and(|(n, _)| n.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-'));
        if key < t.chars().count() && !header {
            // The end of the text in quotes: the key part of this line still counts.
            return if key >= 16 { at + line.find(&t[..key]).unwrap_or(0) + key } else { at };
        }
        at += step;
    }
    s.len()
}

// ------------------------------------------------------------------ the scan

/// A picture or another file written as text: one unbroken run of base64.
fn encoded_file(s: &str) -> bool {
    s.len() > 8192 && s.bytes().take(8192).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n')) && !s.contains("-----BEGIN ")
}

/// Every key found in `text`, in order, none overlapping (at most [`MAX_FOUND`]).
pub fn scan(text: &str) -> Vec<Found> {
    let mut v = find(text, true);
    v.truncate(MAX_FOUND);
    v
}

fn find(text: &str, also_likely: bool) -> Vec<Found> {
    if text.len() < 12 || encoded_file(text) {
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
            if (r.ok)(m.as_str()) {
                all.push(Found { kind: k, start: m.start(), end: m.end() });
            }
        }
    }
    if also_likely {
        named(text, &mut all);
    }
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
