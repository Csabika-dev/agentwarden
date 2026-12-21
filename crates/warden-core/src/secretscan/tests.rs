//! Table tests for the detector. No whole key in a provider's format stands in this file:
//! every value is made here from parts, and no test prints one when it fails.
use super::*;

const B62: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX: &str = "0123456789abcdef";
const URL64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `n` characters that look random and are the same on every run.
fn rnd(from: &str, n: usize, seed: u64) -> String {
    let a = from.as_bytes();
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            a[(x >> 33) as usize % a.len()] as char
        })
        .collect()
}

fn pem(label: &str, seed: u64) -> String {
    let body: Vec<String> = (0..12).map(|i| rnd(B64, 64, seed + i)).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----", body.join("\n"))
}

fn b64(s: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in s.as_bytes().chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(A[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// A token as sign-in services make them, with this text inside.
fn token(claims: &str, seed: u64) -> String {
    format!("{}.{}.{}", b64(r#"{"alg":"HS256","typ":"JWT"}"#), b64(claims), rnd(B62, 43, seed))
}

/// (kind, a text with one key in it, the key).
fn real_keys(seed: u64) -> Vec<(&'static str, String, String)> {
    let mut v: Vec<(&'static str, String, String)> = vec![];
    let mut add = |kind, before: &str, key: String, after: &str| v.push((kind, format!("{before}{key}{after}"), key));
    let s = |i: u64| seed * 100 + i;
    for (i, label) in ["RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"].into_iter().enumerate() {
        add("private_key", "here:\n", pem(label, s(i as u64 * 20)), "\nend");
    }
    // As a cloud service account file has it: line breaks written as \n.
    add("private_key", "{\"type\":\"service_account\",\"private_key\":\"", pem("PRIVATE KEY", s(7)).replace('\n', "\\n"), "\\n\"}");
    add("private_key", "age: ", format!("AGE-SECRET-KEY-{}{}", 1, rnd(UPPER, 58, s(8))), "\n");
    add("anthropic_key", "ANTHROPIC_API_KEY=", format!("sk-{}-api03-{}", "ant", rnd(B62, 93, s(9))), "\n");
    add("anthropic_key", "{\"x-api-key\": \"", format!("sk-{}-api03-{}", "ant", rnd(B62, 40, s(10))), "\"}");
    add("openai_key", "key ", format!("sk-{}", rnd(B62, 48, s(11))), " end");
    add("openai_key", "OPENAI_API_KEY='", format!("sk-{}-{}", "proj", rnd(B62, 74, s(12))), "'");
    add("openai_key", "", format!("sk-or-v1-{}", rnd(HEX, 64, s(13))), "");
    // The newer ones hold `-` and `_` anywhere.
    add("openai_key", "OPENAI_API_KEY=", format!("sk-{}-{}_x", "proj", rnd(URL64, 154, s(56))), "\n");
    add("openai_key", "k=", format!("sk-{}-{}7", "svcacct", rnd(URL64, 60, s(57))), "\n");
    // Text inside JSON has its line breaks and tabs written out; a terminal adds colours.
    add("github_token", "\"stdout\":\"first line\\n", format!("gh{}_{}", "p", rnd(B62, 36, s(58))), "\\nlast\"");
    add("npm_token", "\"a\\t", format!("np{}_{}", "m", rnd(B62, 36, s(59))), "\"");
    add("slack_webhook", "\\nhooks.slack.com/services/", format!("T{}/B{}/{}", rnd(UPPER, 8, s(60)), rnd(UPPER, 10, s(61)), rnd(B62, 24, s(62))), "");
    add("stripe_key", "\u{1b}[01;31m\u{1b}[K", format!("sk_{}_{}", "live", rnd(B62, 24, s(63))), "\u{1b}[m");
    add("aws_access_key", "aws_access_key_id = ", format!("AK{}{}", "IA", rnd(UPPER, 16, s(14))), "\n");
    add("aws_access_key", "id: ", format!("AS{}{}", "IA", rnd(UPPER, 16, s(15))), ",");
    add("aws_secret_key", "aws_secret_access_key = ", rnd(B64, 40, s(16)), "\n");
    add("aws_secret_key", "\"SecretAccessKey\": \"", rnd(B64, 40, s(17)), "\"");
    for (i, p) in ["p", "o", "u", "s", "r"].into_iter().enumerate() {
        add("github_token", "token ", format!("gh{p}_{}", rnd(B62, 36, s(18 + i as u64))), ".");
    }
    add("github_token", "git clone https://", format!("github_{}_{}_{}", "pat", rnd(B62, 22, s(24)), rnd(B62, 59, s(25))), "@github.com/a/b");
    add("gitlab_token", "GITLAB=", format!("gl{}-{}", "pat", rnd(B62, 20, s(26))), "\n");
    add("slack_token", "'", format!("xo{}-{}-{}-{}", "xb", rnd("123456789", 12, s(27)), rnd("123456789", 13, s(28)), rnd(B62, 24, s(29))), "'");
    add("slack_webhook", "curl https://hooks.slack.com/services/", format!("T{}/B{}/{}", rnd(UPPER, 8, s(30)), rnd(UPPER, 10, s(31)), rnd(B62, 24, s(32))), "\n");
    add("google_api_key", "apiKey: \"", format!("AI{}{}", "za", rnd(B62, 35, s(33))), "\",");
    add("google_oauth_secret", "\"client_secret\":\"", format!("GOC{}-{}", "SPX", rnd(B62, 28, s(34))), "\"");
    add("stripe_key", "stripe.api_key = '", format!("sk_{}_{}", "live", rnd(B62, 24, s(35))), "'");
    add("stripe_key", "", format!("rk_{}_{}", "live", rnd(B62, 99, s(36))), "");
    add("npm_token", "//registry.npmjs.org/:_authToken=", format!("np{}_{}", "m", rnd(B62, 36, s(37))), "\n");
    add("pypi_token", "password = ", format!("py{}-AgEIcHlwaS5vcmc{}", "pi", rnd(B62, 120, s(38))), "\n");
    add("huggingface_token", "HF_TOKEN=", format!("h{}_{}", "f", rnd(B62, 34, s(39))), "\n");
    add("sendgrid_key", "Bearer ", format!("S{}.{}.{}", "G", rnd(B62, 22, s(40)), rnd(B62, 43, s(41))), "\n");
    add("digitalocean_token", "DO=", format!("do{}_v1_{}", "p", rnd(HEX, 64, s(42))), "\n");
    add("azure_storage_key", "DefaultEndpointsProtocol=https;AccountName=shop;AccountKey=", format!("{}==", rnd(B64, 86, s(43))), ";EndpointSuffix=core.windows.net");
    add("jwt", "Authorization: Bearer ", token(r#"{"sub":"83920","role":"service_role"}"#, s(44)), "\n");
    add("twilio_key", "sid ", format!("S{}{}", "K", rnd(HEX, 32, s(45))), "\n");
    add("connection_password", "DATABASE_URL=postgres://shop:", format!("{}!7", rnd(B62, 14, s(46))), "@db.internal:5432/app\n");
    add("connection_password", "https://me:", rnd(B62, 20, s(47)), "@git.internal/x.git\n");
    add("connection_password", "Server=db;Database=shop;User Id=app;Password=", rnd(B62, 16, s(48)), ";Encrypt=True");
    add("bearer_token", "curl -H 'Authorization: Bearer ", rnd(B62, 40, s(49)), "' https://api.internal");
    add("named_secret", "STRIPE_WEBHOOK_SECRET=", rnd(B62, 32, s(50)), "\n");
    add("named_secret", "  api_key: \"", rnd(HEX, 32, s(51)), "\"\n");
    add("named_secret", "{\"clientSecret\":\"", rnd(B62, 30, s(52)), "\"}");
    add("named_secret", "$env:MY_APP_TOKEN = '", rnd(B62, 40, s(53)), "'");
    add("named_secret", "SESSION_KEY=", rnd(B62, 32, s(54)), "\n");
    add("named_secret", "DB_PASSWORD=", format!("k9{}#Zq4", rnd(B62, 12, s(55))), "\n");
    v
}

#[test]
fn every_kind_is_found_where_it_stands() {
    let mut seen = std::collections::BTreeSet::new();
    for seed in 1..=20 {
        for (i, (kind, text, key)) in real_keys(seed).into_iter().enumerate() {
            let found = scan(&text);
            // Never the text itself in the message: it holds the key.
            assert_eq!(found.len(), 1, "row {i} ({kind}), seed {seed}: {:?}", found.iter().map(|f| f.kind.id).collect::<Vec<_>>());
            assert_eq!(found[0].kind.id, kind, "row {i}, seed {seed}");
            assert!(found[0].value(&text) == key, "row {i} ({kind}), seed {seed}: the key's place is wrong by {} / {}", found[0].start as i64 - text.find(&key).unwrap() as i64, found[0].end - found[0].start);
            seen.insert(kind);
        }
    }
    let all: std::collections::BTreeSet<_> = KINDS.iter().map(|k| k.id).collect();
    assert_eq!(seen, all, "every kind has a row in the table");
}

/// Everyday text that looks like a key and is none.
fn quiet() -> Vec<String> {
    let hex = |n, s| rnd(HEX, n, s);
    let sha512 = format!("{}==", rnd(B64, 86, 900));
    let mut v = vec![
        // Hashes, ids, lock files
        format!("commit {}", hex(40, 901)),
        format!("{}  app.tar.gz", hex(64, 902)),
        format!("ETag: \"{}\"", hex(32, 903)),
        "id: 3f2504e0-4f89-41d3-9a0c-0305e82c3301".into(),
        "CLIENT_SECRET=3f2504e0-4f89-41d3-9a0c-0305e82c3301".into(),
        "API_TOKEN: 3f2504e0-4f89-41d3-9a0c-0305e82c3301".into(),
        format!("      \"integrity\": \"sha512-{sha512}\","),
        format!("  integrity sha512-{sha512}"),
        format!("checksum = \"{}\"", hex(64, 904)),
        format!("serde = {{ version = \"1\", checksum = \"{}\" }}", hex(64, 905)),
        format!("golang.org/x/net v0.1.0 h1:{}=", rnd(B64, 43, 906)),
        format!("\"cacheKey\": \"{}\"", hex(32, 907)),
        format!("CACHE_KEY={}", rnd(B62, 32, 908)),
        format!("primary_key: {}", rnd(B62, 24, 909)),
        format!("Idempotency-Key: {}", rnd(B62, 32, 910)),
        format!("nextPageToken: \"{}\"", rnd(B62, 40, 911)),
        format!("image: app@sha256:{}", hex(64, 912)),
        // Public keys and certificates
        format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{} me@pc", rnd(B64, 43, 913)),
        format!("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ{} me@pc", rnd(B64, 340, 914)),
        pem("PUBLIC KEY", 915),
        pem("CERTIFICATE", 930),
        pem("PGP PUBLIC KEY BLOCK", 945),
        pem("ENCRYPTED PRIVATE KEY", 960),
        format!("pk_{}_{}", "live", rnd(B62, 24, 916)),
        format!("PUBLIC_KEY={}", rnd(B62, 44, 917)),
        format!("NEXT_PUBLIC_API_KEY={}", rnd(B62, 32, 918)),
        format!("RECAPTCHA_SITE_KEY={}", rnd(B62, 40, 919)),
        // Placeholders and manuals
        "OPENAI_API_KEY=your_key_here".into(),
        "API_KEY=your-api-key-goes-here-1234".into(),
        "API_KEY=<your key>".into(),
        "API_KEY=changeme-changeme-1A".into(),
        "SECRET_KEY=${SECRET_KEY}".into(),
        "SECRET_KEY={{ vault.secret_key }}".into(),
        "token: ${{ secrets.GITHUB_TOKEN }}".into(),
        "PASSWORD=example-Password-12345".into(),
        format!("gh{}_{}", "p", "x".repeat(36)),
        format!("gh{}_{}", "p", "1234567890abcdefghijklmnopqrstuvwxyz"),
        format!("AK{}{}", "IA", "IOSFODNN7EXAMPLE"),
        format!("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/{}", "bPxRfiCYEXAMPLEKEY"),
        format!("sk-{}-your-key-goes-here-please", "ant"),
        format!("sk_{}_{}", "live", "xxxxxxxxxxxxxxxxxxxxxxxx"),
        format!("sk_{}_{}", "test", rnd(B62, 24, 920)),
        "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----".into(),
        "A key file starts with -----BEGIN OPENSSH PRIVATE KEY----- and ends with -----END OPENSSH PRIVATE KEY-----.".into(),
        "postgres://user:password@localhost:5432/app".into(),
        "postgres://postgres:postgres@db/app".into(),
        "mysql://root:${DB_PASS}@db/app".into(),
        "Server=db;Password=password;".into(),
        "Authorization: Bearer <token>".into(),
        "Authorization: Bearer YOUR_ACCESS_TOKEN_GOES_HERE".into(),
        "the bearer authenticationtokenprovider is used".into(),
        format!("{}.{}.{}", b64(r#"{"alg":"HS256","typ":"JWT"}"#), b64(r#"{"sub":"1234567890","name":"John Doe","iat":1516239022}"#), rnd(B62, 43, 921)),
        token(r#"{"iss":"supabase","role":"anon"}"#, 922),
        concat!("AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtl", "CDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;").into(),
        // Code
        "const token = getAccessTokenFromHeader2(request);".into(),
        "let password = process.env.DATABASE_PASSWORD1;".into(),
        "secret: config.services.payment.secretKey2,".into(),
        "secret_key = os.environ['SECRET_KEY']".into(),
        "password: String, api_key: Option<String>,".into(),
        "key: 'ArrowDown', token: TokenKind::Identifier,".into(),
        "monkey = \"Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8\"".into(),
        "accessTokenSecretRef: aws-secrets-manager-reader".into(),
        "API_KEY_FILE=/run/secrets/api_key_production_2".into(),
        "apiKeyUrl=https://example.com/keys/2024/11/a1b2c3".into(),
        "sk-proj-settings-page-with-a-long-name-in-the-style-sheet-2".into(),
        "C:\\new\\sk-loading-spinner-container-large-variant-of-the-page".into(),
        ".sk-loading-spinner-container-large-variant { color: red }".into(),
        "<div class=\"sk-circle-fade-dot-animation-delay-12\">".into(),
        "https://example.com:8443/a@b".into(),
        "git@github.com:owner/repo.git".into(),
        "password must have 12 characters, one digit and one capital letter".into(),
        "Schluessel=1234567890123456".into(),
        format!("data:image/png;base64,{}", rnd(B64, 4000, 923)),
        rnd(B64, 20000, 924),
        // Minified code
        "!function(e,t){var n=t.token||\"\",r=t.apiKey?t.apiKey:null;e.key=\"Enter\"===n.key?1:0}(window,{});".into(),
        (0..400).map(|i| format!("{}:function(e){{return {}(e,{i})}},", rnd("abcdefghijklmnopqrstuvwxyz", 2, 3000 + i), rnd(B62, 3, 4000 + i))).collect(),
    ];
    // The same with Windows line breaks and at the very end of a text.
    v.push(format!("integrity sha512-{sha512}\r\nresolved \"https://registry.npmjs.org/a/-/a-1.0.0.tgz#{}\"\r\n", hex(40, 925)));
    v
}

#[test]
fn everyday_look_alikes_stay_quiet() {
    let rows = quiet();
    assert!(rows.len() >= real_keys(1).len(), "as many quiet rows as keys: {} and {}", rows.len(), real_keys(1).len());
    let wrong: Vec<String> = rows
        .iter()
        .enumerate()
        .flat_map(|(i, t)| scan(t).into_iter().map(move |f| format!("row {i}: {} at {}..{} ({:?}…)", f.kind.id, f.start, f.end, t.chars().take(30).collect::<String>())))
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn only_sure_kinds_are_replaced() {
    for (kind, text, key) in real_keys(3) {
        let k = super::kind(kind).unwrap();
        let mut n = 0;
        let out = replace(&text, &mut |f| {
            n += 1;
            Some(note(f.kind, &f.fingerprint(&text, b"salt")))
        });
        if k.sure {
            let out = out.unwrap_or_else(|| panic!("{kind} was not replaced"));
            assert!(n == 1 && !out.contains(&key) && has_note(&out), "{kind}");
            assert!(!mask(&text).contains(&key) && mask(&text).contains("[hidden]"), "{kind}");
            assert!(replace(&text, &mut |_| None).is_none(), "one that is kept changes nothing");
        } else {
            assert!(out.is_none(), "{kind} is only likely: the text stays as it is");
        }
    }
    assert!(replace("nothing to see", &mut |_| Some(String::new())).is_none());
}

#[test]
fn the_rest_of_the_text_stays_as_it_was() {
    let (a, b) = (format!("gh{}_{}", "p", rnd(B62, 36, 71)), format!("sk_{}_{}", "live", rnd(B62, 24, 72)));
    let text = format!("é one {a} zwei→ {b}\nend ✓");
    let out = replace(&text, &mut |f| Some(format!("<{}>", f.kind.id))).unwrap();
    assert_eq!(out, "é one <github_token> zwei→ <stripe_key>\nend ✓");
    assert_eq!(scan(&text).iter().map(|f| f.line(&text)).collect::<Vec<_>>(), [1, 1]);
    assert_eq!(scan(&format!("\n\n{a}")).iter().map(|f| f.line(&format!("\n\n{a}"))).collect::<Vec<_>>(), [3]);
}

#[test]
fn a_key_block_that_is_cut_off_is_still_a_key() {
    let whole = pem("OPENSSH PRIVATE KEY", 80);
    let cut: String = whole.lines().take(6).collect::<Vec<_>>().join("\n");
    let lines: Vec<&str> = cut.lines().skip(1).collect();
    let numbered: String = cut.lines().enumerate().map(|(i, l)| format!("{:>6}→{l}\n", i + 1)).collect();
    for text in [cut.clone(), format!("{cut}\n\n[output shortened here]\n"), format!("\"{}\"", cut.replace('\n', "\\n")), numbered] {
        let out = replace(&text, &mut |_| Some("[x]".into())).expect("found");
        assert!(lines.iter().all(|l| !out.contains(l)), "a line of the key was left");
        assert!(out.len() < 60, "and what follows is kept: {}", out.len());
    }
    // One that never ends does not take the rest of the text with it.
    let text = format!("{cut}\nThe next paragraph is about something else.");
    assert!(replace(&text, &mut |_| Some("[x]".into())).unwrap().ends_with("The next paragraph is about something else."));
}

/// An OpenSSH key begins with its public part: that alone is no key.
#[test]
fn the_public_start_of_a_key_is_not_a_key() {
    let whole = pem("OPENSSH PRIVATE KEY", 85);
    let lines = |n: usize| whole.lines().take(n).collect::<Vec<_>>().join("\n");
    assert!(scan(&lines(2)).is_empty() && scan(&lines(3)).is_empty());
    assert_eq!(scan(&lines(5)).len(), 1);
    assert_eq!(scan(&pem("EC PRIVATE KEY", 86).lines().take(2).collect::<Vec<_>>().join("\n")).len(), 1, "the first line of these holds the secret part");
}

#[test]
fn what_is_kept_holds_no_key_nor_half_of_one() {
    for seed in [5, 6] {
        for (i, (kind, text, key)) in real_keys(seed).into_iter().enumerate() {
            let long = format!("before {text} after");
            let kept = mask_all(&long).unwrap_or_else(|| panic!("row {i} ({kind}) was not hidden"));
            assert!(!kept.contains(&key) && kept.contains("[hidden]"), "row {i} ({kind})");
            // Cut at every place inside the key: what is left holds none of it.
            let at = long.find(&key).unwrap();
            for cut in (at + 1..at + key.len()).step_by(7) {
                let start = start_without_half_a_key(&long, long[..cut].chars().count());
                assert!(start.len() <= at, "row {i} ({kind}), cut at {} of {}", cut - at, key.len());
            }
            assert!(start_without_half_a_key(&long, long.chars().count()).len() == long.len());
        }
    }
    assert!(mask_all("nothing to see here").is_none());
    assert_eq!(start_without_half_a_key("é one two", 5), "é one");
}

#[test]
fn a_fingerprint_knows_the_same_key_and_nothing_else() {
    let key = format!("gh{}_{}", "p", rnd(B62, 36, 90));
    let (one, two) = (format!("a {key}"), format!("TOKEN={key}\n"));
    let fp = |t: &str, salt: &[u8]| scan(t)[0].fingerprint(t, salt);
    assert_eq!(fp(&one, b"salt"), fp(&two, b"salt"));
    assert_ne!(fp(&one, b"salt"), fp(&one, b"another"), "another installation gets another one");
    let f = fp(&one, b"salt");
    assert!(f.len() == 10 && f.bytes().all(|b| b.is_ascii_hexdigit()));
    // The same private key in its file and inside JSON.
    let p = pem("PRIVATE KEY", 91);
    let json = format!("\"{}\\n\"", p.replace('\n', "\\n"));
    assert_eq!(fp(&p, b"s"), fp(&json, b"s"));
    assert_eq!(fp(&p, b"s"), fp(&p.replace('\n', "\r\n"), b"s"));
}

#[test]
fn the_note_is_recognised_exactly() {
    let k = kind("github_token").unwrap();
    assert!(has_note(&format!("TOKEN={}\n", note(k, "0123456789"))));
    assert!(KINDS.iter().all(|k| has_note(&note(k, "abcdef0123"))));
    for other in ["[hidden]", "[hidden by AgentWarden: GitHub token, key …]", "hidden by AgentWarden", "[hidden by AgentWarden: x, key 12]"] {
        assert!(!has_note(other), "{other}");
    }
    assert!(scan(&format!("GITHUB_TOKEN={}", note(k, "0123456789"))).is_empty(), "a note is not a key");
}

#[test]
fn hostile_text_is_only_text() {
    let key = format!("gh{}_{}", "p", rnd(B62, 36, 99));
    // Split over two lines, or with an invisible character in it: not found, and no harm done.
    assert!(scan(&format!("{}\n{}", &key[..20], &key[20..])).is_empty());
    assert!(scan(&format!("{}\u{200b}{}", &key[..20], &key[20..])).is_empty());
    for t in ["", "sk-", "-----BEGIN ", "-----BEGIN PRIVATE KEY-----", "-----BEGIN PRIVATE KEY----------END ", "token=", "é=é", "://:@", "\u{1F511}key: \u{1F511}\u{1F511}\u{1F511}\u{1F511}"] {
        assert!(scan(t).is_empty(), "{t:?}");
    }
    // Many keys: a fixed number is reported.
    let many: String = (0..500).map(|i| format!("gh{}_{}\n", "p", rnd(B62, 36, 5000 + i))).collect();
    assert_eq!(scan(&many).len(), MAX_FOUND);
    assert!(!mask(&many).contains(concat!("gh", "p_")), "but every one is replaced");
}

/// A tool's biggest output is looked through while the tool waits.
#[test]
fn a_big_text_is_quick() {
    let line = "let value = compute(token_index, key) + password_len; // key: value, secret = none; https://example.com:80/x\n";
    let big: String = line.repeat(2_000_000 / line.len());
    scan("warm up: the patterns are built once");
    let t = std::time::Instant::now();
    assert!(scan(&big).is_empty());
    let ms = t.elapsed().as_millis();
    assert!(ms < if cfg!(debug_assertions) { 20_000 } else { 1_000 }, "{ms} ms");
    eprintln!("2 MB in {ms} ms");
}
