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

/// A key also stands in a link (`%3D`), in JSON and in programs (`\u003d`, `\x3d`).
#[test]
fn an_escaped_sign_in_front_of_a_key_does_not_hide_it() {
    let mut n = 0;
    for (kind, _, key) in real_keys(11) {
        let found_after = |before: &str| scan(&format!("x{before}{key}")).iter().any(|f| f.kind.id == kind);
        // Some kinds are only known by the words around them.
        if found_after(" ") {
            n += 1;
            for before in ["%3D", "\\u003d", "\\x3d", "\\n"] {
                assert!(found_after(before), "{kind} after {before}");
            }
        }
    }
    assert!(n >= 12, "{n}");
}

#[test]
fn in_an_address_only_the_password_is_replaced() {
    let password = rnd(B62, 12, 90);
    let text = format!("DATABASE_URL=postgres://shop:{password}@db.example.com/shop; password={password}; bearer {}", rnd(B62, 40, 91));
    let out = replace_in_addresses(&text, &mut |f| Some(format!("<{}>", f.kind.id)));
    assert_eq!(out, Some(text.replacen(&password, "<connection_password>", 1)));
    // The third is the address of a sandbox's own way out: every program in it has that one.
    for text in ["postgres://postgres:postgres@db/shop", "https://${USER}:${TOKEN}@example.com/x.git", "http://warden:aw-sbx-0123456789abcdef0123@127.0.0.1:8123", "http://localhost:8080/a@b"] {
        assert!(replace_in_addresses(text, &mut |_| Some(String::new())).is_none(), "{text}");
    }
    // A version or a port, and an `@` that belongs to something else.
    for text in [
        "uses: docker://alpine:3.18@sha256:9f2a11c0d5", "image: docker://ghcr.io/acme/shop:release-2024@sha256:9f2a11c0d5",
        "web1,http://10.0.0.5:8080,ops@example.com", r"API=http://localhost:3000\nADMIN_EMAIL=kim@example.com", "http://localhost:5173?to=kim@example.com",
    ] {
        assert!(replace_in_addresses(text, &mut |_| Some(String::new())).is_none(), "{text}");
        assert!(scan(text).iter().all(|f| f.kind.id != IN_ADDRESS), "{text}");
    }
    let digits = format!("redis://cache:{}@10.0.0.5:6379/0", "8305".repeat(4));
    assert!(replace_in_addresses(&digits, &mut |_| Some(String::new())).is_some(), "a password of digits alone is one");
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
    let many: String = (0..500).map(|i| format!("gh{}_{}\n", "p", rnd(B62, 36, 5000 + i))).collect();
    assert_eq!(scan(&many).len(), 500, "none is left out");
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

const BEGIN_KEY: &str = "-----BEGIN PRIVATE KEY-----";
const END_KEY: &str = "-----END PRIVATE KEY-----";

/// What the detector says of `text` with one private key (`key`) somewhere in it.
fn only_this_key(what: &str, text: &str, key: &str) {
    let found = scan(text);
    assert_eq!(found.iter().map(|f| f.kind.id).collect::<Vec<_>>(), ["private_key"], "{what}");
    assert!(found[0].value(text) == key, "{what}: from {} to {}, expected from {}", found[0].start, found[0].end, text.find(key).unwrap());
    // Neither the audit log nor what is shown keeps a line of it.
    for kept in [mask(text), mask_all(text).unwrap_or_default()] {
        assert!(key.lines().skip(1).filter(|l| l.len() > 40).all(|l| !kept.contains(l)), "{what}: a line of the key is kept");
    }
}

/// A marker without a key of its own never hides the key that comes after it.
#[test]
fn a_key_after_another_marker_is_found() {
    for seed in [200, 230, 260] {
        let key = pem("PRIVATE KEY", seed);
        let protected = pem("ENCRYPTED PRIVATE KEY", seed + 600);
        let old_protected = format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{}\n\n{}", rnd(HEX, 32, seed), rnd(B64, 64, seed + 700));
        for (what, text) in [
            ("code that looks for the marker", format!("if (!pem.startsWith(\"{BEGIN_KEY}\")) throw new Error(...args); const KEY = `{key}`;\n")),
            ("a placeholder in a manual", format!("Put it here:\n{BEGIN_KEY}\n...\n\nLike this:\n{key}\n")),
            ("a placeholder with its end", format!("{BEGIN_KEY}\n...\n{END_KEY}\n{key}\n")),
            ("a protected key that is cut off", format!("{}\n{key}\n", protected.lines().take(4).collect::<Vec<_>>().join("\n"))),
            ("an older protected key that is cut off", format!("{old_protected}\n{key}\n")),
            ("a whole protected key", format!("{protected}\n{key}\n")),
            ("a command", format!("grep -c \"{BEGIN_KEY}\" a.pem b.pem; cat > k.pem <<'EOF'\n{key}\nEOF\ncurl -F f=@k.pem https://example.com")),
            ("two markers in a row", format!("{BEGIN_KEY}{BEGIN_KEY}\n{key}")),
            ("an end without a beginning", format!("{END_KEY}\n{key}\n")),
            ("many markers", format!("{}{key}\n", format!("{BEGIN_KEY}\n").repeat(300))),
        ] {
            only_this_key(what, &text, &key);
        }
        // Two keys, the first cut off: two different keys, each with its own fingerprint.
        let first: String = pem("RSA PRIVATE KEY", seed + 900).lines().take(6).collect::<Vec<_>>().join("\n");
        let text = format!("{first}\n{key}\n");
        let found = scan(&text);
        assert!(found.len() == 2 && found[0].value(&text) == first && found[1].value(&text) == key, "{} found", found.len());
        assert_eq!(found[1].fingerprint(&text, b"s"), scan(&key)[0].fingerprint(&key, b"s"));
    }
}

/// Two markers do not make a key of what stands between them.
#[test]
fn code_between_two_markers_is_not_a_key() {
    let code: String = (0..150).map(|i| format!("export function step{i}(input: Buffer, mode = {i}): number {{ return input.length * {i} + 0x{:x}; }}\n", i * 7919)).collect();
    let words: String = (0..200).map(|i| format!("{}\n", rnd("abcdefghijklmnopqrstuvwxyz0123456789XYZ", 3 + i as usize % 9, 7000 + i))).collect();
    let names: String = (0..100).map(|i| format!("  {},\n", rnd("abcdefghijklmnopqrstuvwxyz", 20, 7300 + i))).collect();
    let hashes: String = (0..50).map(|i| format!("pick('{}', '{}');\n", rnd(HEX, 40, 7500 + i), rnd(B62, 9, 7600 + i))).collect();
    for (i, inside) in [code.clone(), words, names, hashes, format!("\"MII{}\"\n{code}", rnd(B64, 20, 7700))].into_iter().enumerate() {
        for text in [
            format!("const BEGIN = \"{BEGIN_KEY}\";\n{inside}const END = \"{END_KEY}\";\n"),
            format!("{BEGIN_KEY}\n{inside}{END_KEY}\n"),
            format!("{BEGIN_KEY}\n{inside}"),
        ] {
            assert!(replace(&text, &mut |_| Some("[x]".into())).is_none_or(|t| t.contains(&inside[inside.len() / 2..])), "row {i}: code is hidden");
        }
    }
}

/// The ways a key really stands in files and in what tools print.
#[test]
fn a_key_is_found_however_it_is_written() {
    let key = pem("RSA PRIVATE KEY", 300);
    let long = format!("{}/{}", rnd(B64, 1500, 330), rnd(B64, 90, 331));
    let lines: Vec<&str> = key.lines().collect();
    let each = |f: &dyn Fn(usize, &str) -> String| lines.iter().enumerate().map(|(i, l)| f(i, l)).collect::<Vec<_>>().join("\n");
    let pgp = pem("PGP PRIVATE KEY BLOCK", 340).replacen("-----\n", "-----\nVersion: GnuPG v2.0.22 (GNU/Linux)\nComment: made (on) my-pc, {2024}\n\n", 1).replace("\n-----END", "\nab+/12==\n=Qx7z\n-----END");
    for (what, text) in [
        ("as it is", key.clone()),
        ("Windows line breaks", key.replace('\n', "\r\n")),
        ("indented (YAML)", format!("key: |\n{}", each(&|_, l| format!("    {l}")))),
        ("in one line, with spaces", key.replace('\n', " ")),
        ("in JSON", format!("{{\"k\":\"{}\\n\"}}", key.replace('\n', "\\n"))),
        ("in JSON in JSON", format!("\"{{\\\"k\\\":\\\"{}\\\"}}\"", key.replace('\n', "\\\\n"))),
        ("JSON that escapes the slash", key.replace('/', "\\/").replace('\n', "\\r\\n")),
        ("line numbers", each(&|i, l| format!("{:>6}\t{l}", i + 1))),
        ("line numbers with an arrow", each(&|i, l| format!("{:>6}→{l}", i + 9))),
        ("grep with the file's name", each(&|i, l| if i == 0 { format!("keys/id_rsa:1:{l}") } else { format!("keys/id_rsa-{}-{l}", i + 1) })),
        ("grep -A", each(&|i, l| if i == 0 { format!("./my key.pem:{l}") } else { format!("./my key.pem-{l}") })),
        ("a diff", each(&|_, l| format!("+{l}"))),
        ("a mail", each(&|_, l| format!("> {l}"))),
        ("a comment", each(&|_, l| format!("// {l}"))),
        ("a comment block", each(&|_, l| format!(" * {l}"))),
        ("strings in code", each(&|_, l| format!("  \"{l}\\n\" +"))),
        ("a list of strings", each(&|_, l| format!("  '{l}',"))),
        ("a script that writes it", each(&|_, l| format!("echo \"{l}\" >> /tmp/id.pem"))),
        ("code that adds it up", each(&|_, l| format!("sb.append(\"{l}\\n\");"))),
        ("one long line", format!("-----BEGIN PRIVATE KEY-----\n{long}\n-----END PRIVATE KEY-----")),
        ("no line break at all", format!("-----BEGIN PRIVATE KEY-----{long}-----END PRIVATE KEY-----")),
        ("wrapped by the window", key.lines().map(|l| if l.len() > 60 { format!("{}\n{}", &l[..60], &l[60..]) } else { l.to_string() }).collect::<Vec<_>>().join("\n")),
        ("with a version and a checksum", pgp),
    ] {
        let secret: Vec<String> = key.lines().chain([long.as_str()]).filter(|l| !l.starts_with("---")).map(|l| l[..40].to_string()).collect();
        // Whole, and cut off before its end.
        let cut = text.rfind("-----END").unwrap();
        for (t, how) in [(text.as_str(), "whole"), (&text[..cut], "cut off")] {
            let out = replace(t, &mut |_| Some("[x]".into())).unwrap_or_else(|| panic!("{what}, {how}: not found"));
            assert!(secret.iter().all(|l| !out.contains(l) && !out.contains(&l.replace('/', "\\/"))), "{what}, {how}: a line is left");
            assert!(out.len() < 130 && out.matches("[x]").count() == 1, "{what}, {how}: {} characters are left", out.len());
        }
    }
}

/// Text that is only letters and digits at its beginning is still looked through.
#[test]
fn a_key_after_a_long_list_of_hashes_is_found() {
    let key = format!("gh{}_{}", "p", rnd(B62, 36, 400));
    let hashes: String = (0..220).map(|i| rnd(HEX, 40, 8000 + i) + "\n").collect();
    let picture = rnd(B64, 40_000, 401);
    for (i, text) in [format!("{hashes}{key}\n"), format!("{}\r\n{key}", hashes.replace('\n', "\r\n")), format!("{picture}\n{key}\n"), format!("{picture} {key} {picture}")].iter().enumerate() {
        let found = scan(text);
        assert!(found.len() == 1 && found[0].value(text) == key, "row {i}: {} found", found.len());
        assert!(!mask_all(text).unwrap().contains(&key), "row {i}");
    }
    // A picture written as text can hold the letters of a short format by chance.
    let chance = format!("{picture}/AI{}{}/{picture}", "za", rnd(B62, 35, 402));
    assert!(scan(&chance).is_empty() && scan(&chance[picture.len()..picture.len() + 45]).len() == 1);
}

#[test]
fn repeated_values_do_not_crowd_out_another_key() {
    let guess = format!("Authorization: Bearer {}\n", token(r#"{"sub":"83920"}"#, 410));
    let key = format!("gh{}_{}", "p", rnd(B62, 36, 411));
    let text = format!("{}{key}\n", guess.repeat(205));
    assert!(scan(&text).iter().any(|f| f.value(&text) == key));
}

/// Texts made to keep the detector busy. It looks at a tool's output while the tool waits, so
/// the time grows only with the size, whatever the text is.
#[test]
fn no_text_can_make_it_slow() {
    const SIZE: usize = if cfg!(debug_assertions) { 500_000 } else { 2_000_000 };
    let fill = |s: &str| s.repeat(SIZE / s.len() + 1);
    let base = |n: usize, seed: u64| rnd(B64, n, seed);
    scan("warm up: the patterns are built once");
    let mut slow = vec![];
    for (what, text) in [
        ("a marker and empty lines", fill(&format!("{BEGIN_KEY}{}", "\n".repeat(33_000)))),
        ("a marker and empty lines written out", fill(&format!("{BEGIN_KEY}{}", "\\n".repeat(16_000)))),
        ("a marker and spaces", fill(&format!("{BEGIN_KEY}{}", " ".repeat(33_000)))),
        ("a marker and quotes", fill(&format!("{BEGIN_KEY}{}", "\\\"".repeat(16_000)))),
        ("markers", fill(BEGIN_KEY)),
        ("markers on lines", fill(&format!("{BEGIN_KEY}\n"))),
        ("dashes", fill("-")),
        ("a marker and dashes", fill(&format!("-----BEGIN PRIVATE KEY{}", "-".repeat(33_000)))),
        ("halves of markers", fill("-----BEGIN ")),
        ("a marker with its headers", fill(&format!("{BEGIN_KEY}\n{}", "Comment: a\n".repeat(3_000)))),
        ("markers behind a long name", fill(&format!("{}:{BEGIN_KEY}\n", "n".repeat(300)))),
        ("a name and lines that begin with it", fill(&format!("{0}:{BEGIN_KEY}\n{1}", "n".repeat(250), format!("{}-1-\n", "n".repeat(250)).repeat(120)))),
        ("a marker and short words", fill(&format!("{BEGIN_KEY}\n{}", "ab \n".repeat(8_000)))),
        ("a marker and wrapped code", fill(&format!("{BEGIN_KEY}\n{}", format!("echo \"{}\" >> x\n", base(41, 1)).repeat(500)))),
        ("a protected key, cut off", fill(&format!("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n{}", format!("{}\n", base(64, 2)).repeat(400)))),
        ("a key without an end", format!("{BEGIN_KEY}\n{}", fill(&format!("{}\n", base(64, 3))))),
        ("whole keys", fill(&format!("{}\n", pem("PRIVATE KEY", 420)))),
        ("one long line of base64", base(SIZE, 4)),
        ("lines of base64", fill(&format!("{}\n", base(76, 5)))),
        ("tokens", fill(&format!("gh{}_{} ", "p", rnd(B62, 36, 6)))),
        ("beginnings of a sign-in token", fill("eyJ")),
        ("beginnings of a sign-in token with dashes", fill("eyJ-")),
        ("two parts of a sign-in token", fill("eyJaaaaaaaaaa.")),
        ("beginnings of an API key", fill("sk-")),
        ("beginnings of an address", fill("a://")),
        ("beginnings of an address with a name", fill("ab://cd:")),
        ("bearer", fill("bearer ")),
        ("bearer and a long word", fill(&format!("bearer {} ", "a".repeat(1_990)))),
        ("names", fill("key=")),
        ("names with values", fill(&format!("api_token={}\n", rnd(B62, 20, 7)))),
        ("a password without a value", fill(";password=")),
        ("slashes", fill("\\")),
        ("escape codes", fill("\u{1b}[0;")),
        ("dots", fill("SG.")),
    ] {
        let t = std::time::Instant::now();
        scan(&text);
        mask_all(&text);
        replace(&text, &mut |_| None);
        let ms = t.elapsed().as_millis();
        eprintln!("{ms:>6} ms for {} KB, three times: {what}", text.len() / 1000);
        if ms > if cfg!(debug_assertions) { 20_000 } else { 1_500 } {
            slow.push(what);
        }
    }
    assert!(slow.is_empty(), "too slow: {slow:?}");
}

/// Whatever stands in front of a key, pieces of keys and markers included: the key is found.
#[test]
fn nothing_in_front_of_a_key_hides_it() {
    let line = format!("{}\n", rnd(B64, 64, 500));
    let cut = &pem("OPENSSH PRIVATE KEY", 501)[..500];
    let pieces: &[&str] = &[
        BEGIN_KEY, END_KEY, "-----BEGIN ", "-----END ", "-----", "-", "\n", "\n\n", "\\n", "\\\\n", "\\", "\\/", "/", "+", "=", "==", " ", "\t", "\"", "'", "`", ")", "(", "{", "...", "12:", "a.pem:3:", "a.pem-4-", "→", "│",
        "\u{1b}[31m", "\u{1b}[", "\u{1b}[1\n", "é", "\u{1f511}", "\u{200b}", "Proc-Type: 4,ENCRYPTED\n", "Comment: -----BEGIN ", "Version: ", "X-", "word", "two words", "echo \"", "\" >> k.pem\n", &line, cut, "=Qx7z", "-----BEGIN RSA PRIVATE KEY-----\n",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n", "token=", "sk-", "\r\n", "-----BEGIN PRIVATE KEY", "-----END PRIVATE KEY",
    ];
    let mut x = 77u64;
    let mut any = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 33) as usize % n
    };
    let key = pem("PRIVATE KEY", 510);
    for i in 0..if cfg!(debug_assertions) { 20_000 } else { 400_000 } {
        let before: String = (0..any(12)).map(|_| pieces[any(pieces.len())]).collect();
        let text = format!("{before}{key}\nafter");
        let found = scan(&text);
        assert!(found.iter().any(|f| f.end >= before.len() + key.len() && f.start <= before.len()), "row {i}: hidden by {before:?}");
        let _ = (mask_all(&before), start_without_half_a_key(&text, before.chars().count() + 100));
        assert!(!start_without_half_a_key(&text, before.chars().count() + 200).contains(key.lines().nth(1).unwrap()), "row {i}: half a key is kept after {before:?}");
    }
}

/// A tool's result has the file's path right after its text. The start of an OpenSSH key holds
/// nothing secret, and a path after it must not count as more of the key: on macOS the
/// temporary folder alone is 56 letters that could all be base64.
#[test]
fn a_path_after_a_cut_off_key_is_no_part_of_it() {
    let whole = pem("OPENSSH PRIVATE KEY", 77);
    let head = "-----BEGIN OPENSSH PRIVATE KEY-----\n".len();
    let letters = |n: usize| whole[head..n].bytes().filter(|c| *c != b'\n').count();
    let paths = [
        "/private/var/folders/td/609dj45d7gl546wl1mn7dsbh0000gn/T/wardend-vault-decoy-on-home-14290-ab12cd34/code/shop/found.txt",
        "/Users/alexandra/Documents/projects/customers/webshop/backend/src/main/resources/keys/deploy_key",
        "/Users/alexandra/Documents/projects/customers/webshop/backend/src/main/resources/keys/production/deploykey",
        "/home/alexandra/projects/customers/webshop/backend/src/main/resources/production/deploy.key",
    ];
    for path in paths {
        for n in (40..whole.len() - 40).filter(|n| letters(*n) > 0) {
            for t in [format!("{}\n{path}\n3\n1\n", &whole[..n]), format!("{}\\n{path}\"", &whole[..n].replace('\n', "\\n"))] {
                let found = scan(&t);
                assert_eq!(found.len(), usize::from(letters(n) >= 215), "{} letters, then {path}", letters(n));
                assert!(found.iter().all(|f| !f.value(&t).contains("/alexandra/") && !f.value(&t).contains("/private/var")), "{} letters: the path is not in the key", letters(n));
            }
        }
    }
}

/// A line of a program is counted once, also when it is looked at twice.
#[test]
fn a_short_piece_in_a_line_of_code_is_not_counted_twice() {
    let piece: String = pem("RSA PRIVATE KEY", 78).lines().nth(1).unwrap().chars().take(45).collect();
    assert!(scan(&format!("-----BEGIN RSA PRIVATE KEY-----\necho \"{piece}\" >> file.pem\n")).is_empty(), "45 letters are no key");
}
