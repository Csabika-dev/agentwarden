//! Network view, the part that needs no computer:
//! - reading an address the way programs read it, however it is written, and saying what
//!   kind of place it is ([`judge_host`]);
//! - finding the addresses in a web call or a command ([`targets_in_url`], [`targets_in_text`])
//!   and deciding whether the person should be asked first ([`concern`]);
//! - working out which AI tool a connection on this PC belongs to ([`owner`], [`fold`]);
//! - the small, capped list of what each agent contacted ([`Book`]);
//! - which site name to show for an address ([`Book::names_to_ask`], [`choose_name`]).
//!
//! Everything here can only make an answer stricter: the strongest thing it ever says is "ask".
//! A site name found for an address does not even do that: it is shown and nothing else.
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::guard::{quoted, Rule};
use crate::known_sites::{service_at, KNOWN_SITES};
use crate::policy;

// ---------------------------------------------------------------- what kind of place

/// What kind of place an address is. Ordered: the most worrying last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    /// Somewhere on the internet.
    Public,
    /// This computer.
    Loopback,
    /// A home or company network.
    Private,
    /// 169.254.x.x and fe80::…: only reachable on the same cable or Wi-Fi.
    LinkLocal,
    /// Looks like a number, but programs do not agree on which address it is.
    Odd,
    /// Where a cloud hands a machine the keys of its account.
    Metadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judged {
    pub place: Place,
    /// The address in its usual spelling, when the host is one.
    pub ip: Option<IpAddr>,
}

/// Cloud metadata services: AWS, Google, Azure, DigitalOcean and OpenStack (169.254.169.254),
/// AWS container credentials, Alibaba Cloud, Oracle Cloud, Azure's platform address.
const METADATA_V4: [[u8; 4]; 5] = [[169, 254, 169, 254], [169, 254, 170, 2], [100, 100, 100, 200], [192, 0, 0, 192], [168, 63, 129, 16]];
/// The same service over IPv6 at AWS and Google.
const METADATA_V6: [Ipv6Addr; 2] = [Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254), Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x254)];
/// Names that only exist to reach a metadata service.
const METADATA_NAMES: [&str; 6] = ["metadata.google.internal", "metadata.goog", "instance-data.ec2.internal", "metadata.tencentyun.com", "metadata", "instance-data"];
/// Public DNS services that answer any name with the address written inside it.
const ECHO_DNS: [&str; 2] = [".nip.io", ".sslip.io"];

/// An IPv4 address carried inside an IPv6 one (mapped, compatible, NAT64, 6to4), unwrapped.
fn plain(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v) = ip else { return ip };
    let s = v.segments();
    let tail = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    if let Some(m) = v.to_ipv4_mapped() {
        IpAddr::V4(m)
    } else if (s[..6] == [0; 6] && !v.is_loopback() && !v.is_unspecified()) || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        IpAddr::V4(tail)
    } else if s[0] == 0x2002 {
        IpAddr::V4(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8))
    } else {
        ip
    }
}

/// What kind of place an address is.
pub fn place_of(ip: IpAddr) -> Place {
    match plain(ip) {
        IpAddr::V4(v) => {
            let o = v.octets();
            if METADATA_V4.contains(&o) {
                Place::Metadata
            } else if o[0] == 127 || o[0] == 0 {
                Place::Loopback
            } else if o[0] == 169 && o[1] == 254 {
                Place::LinkLocal
            } else if policy::is_private_ip(&IpAddr::V4(v)) {
                Place::Private
            } else {
                Place::Public
            }
        }
        IpAddr::V6(v) => {
            if METADATA_V6.contains(&v) {
                Place::Metadata
            } else if v.is_loopback() || v.is_unspecified() {
                Place::Loopback
            } else if v.segments()[0] & 0xffc0 == 0xfe80 {
                Place::LinkLocal
            } else if policy::is_private_ip(&IpAddr::V6(v)) {
                Place::Private
            } else {
                Place::Public
            }
        }
    }
}

fn of_ip(ip: IpAddr) -> Judged {
    Judged { place: place_of(ip), ip: Some(plain(ip)) }
}

const ODD: Judged = Judged { place: Place::Odd, ip: None };

/// One part of a dotted address as `inet_aton` reads it: decimal, octal (leading 0) or hex (0x).
/// With `plain_decimal`, leading zeros are ignored instead, as some programs do.
fn number(part: &str, plain_decimal: bool) -> Option<u64> {
    let (digits, radix) = match part.strip_prefix("0x") {
        Some(hex) => (hex, 16),
        None if part.len() > 1 && part.starts_with('0') && !plain_decimal => (&part[1..], 8),
        None => (part, 10),
    };
    if digits.is_empty() {
        return (radix == 16).then_some(0);
    }
    // from_str_radix would also take a sign.
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

fn v4_reading(s: &str, plain_decimal: bool) -> Option<Ipv4Addr> {
    let nums: Vec<u64> = s.split('.').map(|p| number(p, plain_decimal)).collect::<Option<_>>()?;
    let (last, firsts) = nums.split_last()?;
    if firsts.len() > 3 {
        return None;
    }
    // The last part fills every byte the parts before it left over: 169.254.43518, 2852039166.
    let room = 8 * (4 - firsts.len() as u32);
    if firsts.iter().any(|n| *n > 255) || *last >= 1u64 << room {
        return None;
    }
    let high = firsts.iter().enumerate().fold(0u32, |acc, (i, n)| acc | (*n as u32) << (24 - 8 * i));
    Some(Ipv4Addr::from(high | *last as u32))
}

/// Every IPv4 address `s` could mean: as `inet_aton`, curl and browsers read it, and with
/// leading zeros taken as decimal (010.0.0.1 is 8.0.0.1 to most programs and 10.0.0.1 to some).
fn v4_readings(s: &str) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = v4_reading(s, false).into_iter().collect();
    if let Some(v) = v4_reading(s, true) {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// Programs that follow the URL standard treat a host as a number when its last part is one.
fn looks_numeric(label: &str) -> bool {
    match label.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Full-width letters, digits and dots as the plain ones programs turn them into.
fn narrow(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{3002}' | '\u{ff61}' => '.',
        _ => c,
    }
}

/// The host as programs see it: percent-escapes resolved, full-width letters, digits and
/// dots as plain ones, lower case, no brackets' worth of surprises left to the caller.
fn normal(host: &str) -> Option<String> {
    let raw: String = host.trim().chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let mut bytes = Vec::with_capacity(raw.len());
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && b.get(i + 1).is_some_and(u8::is_ascii_hexdigit) && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
            bytes.push(u8::from_str_radix(&raw[i + 1..i + 3], 16).ok()?);
            i += 3;
        } else {
            bytes.push(b[i]);
            i += 1;
        }
    }
    let text = String::from_utf8(bytes).ok()?;
    let mapped: String = text.chars().map(narrow).collect();
    Some(mapped.to_ascii_lowercase().trim_end_matches('.').to_string())
}

/// What kind of place `host` is, however it is written: decimal, octal, hex and short forms
/// of an IPv4 address, IPv6 with an IPv4 address inside, trailing dots, capitals, percent
/// escapes, full-width characters, and names that carry an address (`10.0.0.1.nip.io`).
///
/// Works on the text alone. An ordinary name that a DNS server answers with a private
/// address is `Public` here; only the connection itself shows where it went.
pub fn judge_host(host: &str) -> Judged {
    // "fe80::1%11": what follows the % names a network card. It is cut off before anything
    // is unescaped, because Windows numbers its cards and "%11" would be read as an escape.
    if let Some((address, _card)) = host.trim().trim_matches(['[', ']']).split_once('%') {
        if let Ok(v) = address.parse::<Ipv6Addr>() {
            return of_ip(IpAddr::V6(v));
        }
    }
    let Some(h) = normal(host) else { return ODD };
    const SEPARATORS: [char; 6] = ['/', '\\', '?', '#', '@', ' '];
    if h.contains(SEPARATORS) {
        // A separator that was hidden inside the host is a trick in itself: programs disagree
        // on where such a host ends. Judge every piece and never call it ordinary.
        let worst = h.split(SEPARATORS).filter(|p| !p.is_empty()).map(judge_plain).max_by_key(|j| j.place);
        return worst.filter(|j| j.place > Place::Odd).unwrap_or(ODD);
    }
    judge_plain(&h)
}

fn judge_plain(h: &str) -> Judged {
    if h.is_empty() || h.chars().any(|c| !c.is_ascii() && c.is_numeric()) {
        return ODD;
    }
    if h.starts_with('[') || h.contains(':') {
        let inner = h.strip_prefix('[').map(|x| x.strip_suffix(']').unwrap_or(x)).unwrap_or(h);
        // "%eth0": which network card, not part of the address.
        let inner = inner.split('%').next().unwrap_or("");
        return inner.parse::<Ipv6Addr>().map(|v| of_ip(IpAddr::V6(v))).unwrap_or(ODD);
    }
    // curl expands {a,b} and [1-9] inside an address by itself. Braces are read through
    // ({169.254.169.254} is that address); a number with a range in it is no everyday address.
    let unbraced: String = h.chars().filter(|c| !matches!(c, '{' | '}')).collect();
    let h = unbraced.as_str();
    if h.contains('[') && looks_numeric(h.replace(['[', ']', '-'], "").rsplit('.').next().unwrap_or("")) {
        return ODD;
    }
    if looks_numeric(h.rsplit('.').next().unwrap_or("")) {
        return v4_readings(h).into_iter().map(|v| of_ip(IpAddr::V4(v))).max_by_key(|j| j.place).unwrap_or(ODD);
    }
    if METADATA_NAMES.contains(&h) {
        return Judged { place: Place::Metadata, ip: None };
    }
    if h == "localhost" || h.ends_with(".localhost") {
        return Judged { place: Place::Loopback, ip: None };
    }
    embedded(h).into_iter().map(|v| of_ip(IpAddr::V4(v))).filter(|j| j.place > Place::Public).max_by_key(|j| j.place).unwrap_or(Judged { place: Place::Public, ip: None })
}

/// Addresses written inside a name that really leads there: the public services that answer
/// any name with the address in it (`169.254.169.254.nip.io`, `a9fea9fe.nip.io`) and the
/// names AWS gives its private machines (`ip-10-0-0-5.ec2.internal`). Numbers in any other
/// name say nothing, because whoever owns a name decides where it leads.
fn embedded(h: &str) -> Vec<Ipv4Addr> {
    fn quad(w: &[&str]) -> Option<Ipv4Addr> {
        let mut o = [0u8; 4];
        for (slot, part) in o.iter_mut().zip(w) {
            if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = part.parse().ok()?;
        }
        Some(Ipv4Addr::from(o))
    }
    let labels: Vec<&str> = h.split('.').collect();
    if !ECHO_DNS.iter().any(|d| h.ends_with(d)) {
        let first: Vec<&str> = labels[0].split('-').collect();
        let aws = first.len() == 5 && first[0] == "ip" && h.ends_with(".internal");
        return aws.then(|| quad(&first[1..])).flatten().into_iter().collect();
    }
    let mut out: Vec<Ipv4Addr> = labels.windows(4).filter_map(quad).collect();
    for label in &labels {
        let parts: Vec<&str> = label.split('-').collect();
        out.extend(parts.windows(4).filter_map(quad));
        out.extend(parts.iter().filter(|p| p.len() == 8 && p.bytes().all(|b| b.is_ascii_hexdigit())).filter_map(|p| u32::from_str_radix(p, 16).ok()).map(Ipv4Addr::from));
    }
    out
}

// ---------------------------------------------------------------- where an action goes

/// One place an action would contact, as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: Option<u16>,
}

/// The places found so far, in the order found, each once.
#[derive(Default)]
struct Found {
    list: Vec<Target>,
    seen: HashSet<Target>,
}

impl Found {
    fn push(&mut self, t: Target) {
        if !t.host.is_empty() && self.seen.insert(t.clone()) {
            self.list.push(t);
        }
    }
}

fn port_of(text: &str) -> Option<u16> {
    text.bytes().all(|b| b.is_ascii_digit()).then(|| text.parse().ok()).flatten()
}

/// `host`, `host:port`, `[v6]:port`, with anything before an `@` dropped (a user name there
/// is the usual way to make `good.com@169.254.169.254` look like good.com).
fn host_port(authority: &str, default_port: Option<u16>) -> Target {
    let hp = authority.rsplit('@').next().unwrap_or("");
    let (host, port) = match hp.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((v6, after)) => (format!("[{v6}]"), after.strip_prefix(':').and_then(port_of)),
        None => match hp.rsplit_once(':') {
            // What follows the one colon is the port. Where it is no number (`$PORT`,
            // `%PORT%`, the `org` of git@github.com:org/repo) the port is not known, and the
            // host is still what stands in front of it.
            Some((h, p)) if !h.contains(':') => (h.to_string(), port_of(p)),
            _ => (hp.to_string(), None),
        },
    };
    Target { host, port: port.or(default_port) }
}

/// The host (or hosts) a URL leads to. Usually one. Two when programs would not agree:
/// `http://169.254.169.254\@good.com/` is good.com to curl and 169.254.169.254 to a browser.
pub fn targets_in_url(url: &str) -> Vec<Target> {
    let mut out = Found::default();
    url_targets(url, &mut out);
    out.list
}

fn url_targets(url: &str, out: &mut Found) {
    let url: String = url.trim().trim_matches(['"', '\'']).chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let scheme_len = url.find(':').filter(|i| *i > 0 && url[..*i].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')) && url.as_bytes()[0].is_ascii_alphabetic());
    // "localhost:3000" has no scheme: what is in front of the colon is the host.
    let has_scheme = scheme_len.is_some_and(|i| url[i + 1..].starts_with(['/', '\\']) || matches!(url[..i].to_ascii_lowercase().as_str(), "http" | "https" | "ws" | "wss" | "ftp"));
    let (rest, default_port) = match scheme_len.filter(|_| has_scheme) {
        Some(i) => {
            let port = match url[..i].to_ascii_lowercase().as_str() {
                "http" | "ws" => Some(80),
                "https" | "wss" => Some(443),
                "ftp" => Some(21),
                _ => None,
            };
            (url[i + 1..].trim_start_matches(['/', '\\']), port)
        }
        None => (url.as_str(), None),
    };
    for ends in [&['/', '?', '#'][..], &['/', '\\', '?', '#'][..]] {
        out.push(host_port(rest.split(ends).next().unwrap_or(""), default_port));
    }
}

fn is_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '%' | '[' | ']')
}

/// Programs whose arguments are places to contact. A number on its own (`2852039166`,
/// `0xA9FEA9FE`) is far more often a size, a count or a memory address, so it is only read
/// as an address when one of these is in the command.
const CONNECTS: [&str; 22] = [
    "curl", "wget", "ping", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "telnet", "ftp", "tftp", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "test-netconnection", "tnc", "tracert", "traceroute",
    "nmap", "socat",
];

fn names_a_program_that_connects(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))).any(|word| {
        let word = if word.len() > 4 && word[word.len() - 4..].eq_ignore_ascii_case(".exe") { &word[..word.len() - 4] } else { word };
        CONNECTS.iter().any(|c| word.eq_ignore_ascii_case(c))
    })
}

/// An IPv6 address written on its own in a command, if it is worth judging. Words such as
/// `db::add` (the name of a test) are valid IPv6 addresses too, so only what clearly is an
/// address counts: link-local, metadata, an IPv4 address inside, the private fc00::/7 range,
/// and this computer when a port follows.
fn worth_v6(text: &str, port: Option<u16>) -> bool {
    let Ok(v) = text.split('%').next().unwrap_or("").parse::<Ipv6Addr>() else { return false };
    match place_of(IpAddr::V6(v)) {
        Place::Public | Place::Odd => false,
        Place::Loopback => port.is_some(),
        Place::Private => plain(IpAddr::V6(v)).is_ipv4() || v.segments()[0] & 0xfe00 == 0xfc00,
        Place::LinkLocal | Place::Metadata => true,
    }
}

/// A word in a command that is an address worth judging, or None. Deliberately narrow, so
/// that version numbers and file names in everyday commands stay quiet.
fn bare(word: &str, port: Option<u16>, connects: bool) -> Option<Target> {
    let w = word.trim_matches(['.', '-']).to_ascii_lowercase();
    if w.is_empty() || w.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = w.split('.').collect();
    let worth = if labels.iter().all(|l| looks_numeric(l)) {
        let readings = v4_readings(&w);
        match labels.len() {
            // Four parts are an address.
            4 => !readings.is_empty(),
            1 if !connects => false,
            // Fewer are far more often a version or a count, so they only matter when they
            // spell a link-local or metadata address (169.254.43518), or this computer in
            // front of a port (127.1:7878).
            _ => readings.iter().any(|v| place_of(IpAddr::V4(*v)) >= Place::LinkLocal || (port.is_some() && v.octets()[0] == 127)),
        }
    } else if labels.len() > 1 && !labels.last().is_some_and(|l| looks_numeric(l)) {
        // A name counts when it exists to reach a metadata service, carries a local address
        // (10.0.0.1.nip.io), or is this computer in front of a port (app.localhost:7878).
        match judge_plain(&w).place {
            Place::Public => false,
            Place::Loopback => port.is_some(),
            _ => true,
        }
    } else {
        w == "localhost" && port.is_some()
    };
    worth.then_some(Target { host: w, port })
}

/// Percent-escapes that hide an ordinary host character, resolved as curl resolves them:
/// `%31%36%39.254.169.254` is 169.254.169.254. Other escapes stay as written.
fn unescaped(run: &str) -> Cow<'_, str> {
    if !run.contains('%') {
        return Cow::Borrowed(run);
    }
    let b = run.as_bytes();
    let mut out = String::with_capacity(run.len());
    let mut i = 0;
    while i < b.len() {
        let hidden = (b[i] == b'%').then(|| run.get(i + 1..i + 3).and_then(|hex| u8::from_str_radix(hex, 16).ok())).flatten().map(char::from).filter(|c| is_run_char(*c));
        out.push(hidden.unwrap_or(b[i] as char));
        i += if hidden.is_some() { 3 } else { 1 };
    }
    Cow::Owned(out)
}

/// The addresses in one word of a command.
fn word_targets(run: &str, connects: bool, out: &mut Found) {
    let run = unescaped(run);
    // [v6] and [v6]:port, also behind something else (curl --resolve name:80:[v6]).
    let (head, bracket) = run.split_once('[').map_or((&*run, None), |(head, rest)| (head, rest.split_once(']')));
    if let Some((v6, after)) = bracket {
        let port = after.strip_prefix(':').and_then(port_of);
        if worth_v6(v6, port) {
            out.push(Target { host: format!("[{v6}]"), port });
        }
    }
    let head = head.trim_matches([']', '%']);
    if head.matches(':').count() >= 2 && head.split('%').next().unwrap_or("").parse::<Ipv6Addr>().is_ok() {
        // An address on its own: nc fe80::1 80, ping ::ffff:a9fe:a9fe.
        if worth_v6(head, None) {
            out.push(Target { host: head.to_string(), port: None });
        }
        return;
    }
    // host:port, and forms such as curl's --resolve name:80:address.
    let pieces: Vec<&str> = head.split(':').collect();
    for (i, piece) in pieces.iter().enumerate() {
        if let Some(t) = bare(piece, pieces.get(i + 1).and_then(|p| port_of(p)), connects) {
            out.push(t);
        }
    }
}

fn scan(text: &str, out: &mut Found) {
    // What is left after the URLs are taken out, so that an address in a URL's path or
    // question (a search for "169.254.169.254") is not taken for a place to contact.
    let mut rest = text.as_bytes().to_vec();
    // Where the stretch without a space or quote that holds the current "://" ends, and how
    // far `rest` is blanked. Both only move forward, so a long text is read once, not once
    // per URL in it.
    let (mut end, mut blanked) = (0, 0);
    for (at, _) in text.match_indices("://") {
        let start = text[..at].char_indices().rev().take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')).last().map(|(i, _)| i).unwrap_or(at);
        if end <= at {
            end = text[at..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '|' | ';' | ')' | ',')).map(|n| at + n).unwrap_or(text.len());
        }
        if start < at {
            // Only the host part is read: up to the first / ? or # after the slashes.
            let body = &text[at + 3..end];
            let slashes = body.len() - body.trim_start_matches(['/', '\\']).len();
            let host_len = body[slashes..].find(['/', '?', '#']).unwrap_or(body.len() - slashes);
            url_targets(&text[start..at + 3 + slashes + host_len], out);
            if blanked < end {
                rest[start.max(blanked)..end].fill(b' ');
                blanked = end;
            }
        }
    }
    let connects = names_a_program_that_connects(text);
    let rest: String = String::from_utf8_lossy(&rest).chars().map(narrow).collect();
    for run in rest.split(|c: char| !is_run_char(c)).filter(|r| !r.is_empty()) {
        word_targets(run, connects, out);
    }
}

/// Every place a command (or any other text) names: the hosts of its URLs, and addresses
/// written on their own (`curl 169.254.169.254/latest`, `ping 0xA9FEA9FE`, `nc fe80::1 80`).
/// Reads the text once however long it is.
pub fn targets_in_text(text: &str) -> Vec<Target> {
    let mut out = Found::default();
    scan(text, &mut out);
    // A shell joins what quotes, carets and backticks split: 169.254."169".254 and
    // 169.254.169.2^54 are one address to the program that gets them. Read it that way too.
    const JOINED_BY_A_SHELL: [char; 4] = ['"', '\'', '^', '`'];
    if text.contains(JOINED_BY_A_SHELL) {
        let joined: String = text.chars().filter(|c| !JOINED_BY_A_SHELL.contains(c)).collect();
        scan(&joined, &mut out);
    }
    out.list
}

// ---------------------------------------------------------------- should the person be asked

/// Why a connection or a planned contact stands out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Flag {
    /// A device on the home or company network.
    LocalDevice,
    LinkLocal,
    /// An address written so that programs read it differently.
    OddAddress,
    /// AgentWarden's own port on this computer.
    OwnPort,
    Metadata,
}

impl Flag {
    pub fn id(self) -> &'static str {
        match self {
            Flag::LocalDevice => "local_device",
            Flag::LinkLocal => "link_local",
            Flag::OddAddress => "odd_address",
            Flag::OwnPort => "own_port",
            Flag::Metadata => "metadata",
        }
    }

    /// Whether a connection seen with this flag gets an audit record. A device on the home
    /// or company network is everyday (routers, Docker, WSL): it is marked on the page only,
    /// so it can never crowd the rare, serious flags out of the hourly limit.
    pub fn recorded(self) -> bool {
        !matches!(self, Flag::LocalDevice)
    }
}

/// What the check needs to know about this PC and the person's settings.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// The strict profile: also ask before a home or company network address.
    pub strict: bool,
    /// The ports AgentWarden itself listens on.
    pub own_ports: Vec<u16>,
    /// The person's trusted sites. They quiet a private address, never a metadata or link-local one.
    pub trusted: Vec<String>,
}

/// How an address came up, which decides how the reason is worded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mention {
    /// The address of a web call: that is where it goes.
    Contact,
    /// Found in the text of a command or of a call to a connected tool. Usually where it
    /// goes, but it can also be a word in a message or a search.
    Named,
}

/// A reason to ask the person before an action goes ahead.
#[derive(Debug, Clone, PartialEq)]
pub struct Concern {
    pub flag: Flag,
    /// Always `Rule::Ask`: this check never blocks and never allows.
    pub floor: Rule,
    /// One plain sentence for the person.
    pub reason: String,
    /// What a "yes" covers for the rest of the session: this address, or this one port of
    /// AgentWarden's own.
    pub key: String,
    /// The host as written, made safe to show.
    pub host: String,
    pub ip: Option<IpAddr>,
}

/// Text from a command, made safe to show and to store: no control characters, not long.
pub fn shown(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn flag_of(t: &Target, j: &Judged, st: &Settings) -> Option<Flag> {
    match j.place {
        Place::Metadata => Some(Flag::Metadata),
        Place::Odd => Some(Flag::OddAddress),
        Place::LinkLocal => Some(Flag::LinkLocal),
        Place::Private => {
            let name = j.ip.map(|ip| ip.to_string()).unwrap_or_else(|| t.host.to_ascii_lowercase());
            (st.strict && !st.trusted.iter().any(|rule| policy::domain_matches(&name, rule) || policy::domain_matches(&t.host, rule))).then_some(Flag::LocalDevice)
        }
        Place::Loopback => t.port.is_some_and(|p| st.own_ports.contains(&p)).then_some(Flag::OwnPort),
        Place::Public => None,
    }
}

/// The yes key of one flagged address: a yes for one of AgentWarden's ports is not a yes
/// for the others.
fn key_of(flag: Flag, t: &Target, j: &Judged) -> String {
    match t.port.filter(|_| flag == Flag::OwnPort) {
        Some(port) => format!("net:own:{port}"),
        None => format!("net:{}", j.ip.map(|ip| ip.to_string()).unwrap_or_else(|| t.host.to_ascii_lowercase())),
    }
}

/// The most serious reason to ask about any of `targets`, or None when there is none. Its
/// key names every flagged address, the most serious first, so a yes covers exactly those:
/// a later command that adds another one asks again.
pub fn concern(targets: &[Target], st: &Settings, mention: Mention) -> Option<Concern> {
    let mut flagged: Vec<(Flag, &Target, Judged)> = targets.iter().filter_map(|t| {
        let j = judge_host(&t.host);
        flag_of(t, &j, st).map(|f| (f, t, j))
    }).collect();
    flagged.sort_by(|a, b| b.0.cmp(&a.0));
    let mut keys: Vec<String> = vec![];
    for (f, t, j) in &flagged {
        let k = key_of(*f, t, j);
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    let (flag, t, j) = flagged.into_iter().next()?;
    let host = shown(&t.host, 80);
    let ip = j.ip.map(|ip| ip.to_string());
    let place = ip.clone().unwrap_or_else(|| quoted(&host, 80));
    let this = match mention {
        Mention::Contact => "This would contact",
        Mention::Named => "This names",
    };
    let own_port = t.port.filter(|_| flag == Flag::OwnPort);
    let mut reason = match flag {
        Flag::Metadata => format!("{this} the cloud metadata address ({place}). That address hands out the keys of a cloud account, and ordinary work on a PC never needs it."),
        Flag::LinkLocal => format!("{this} {place}, an address that only exists on your own network cable or Wi-Fi."),
        Flag::LocalDevice => format!("{this} {place}, a device on your home or company network."),
        Flag::OddAddress => format!("{this} {place}, an address written in a way that programs read differently. That is a common trick to hide where a request really goes."),
        Flag::OwnPort => format!("{this} AgentWarden's own port {} on this computer.", own_port.unwrap_or_default()),
    };
    if !matches!(flag, Flag::OddAddress | Flag::OwnPort) && ip.as_deref().is_some_and(|ip| !host.eq_ignore_ascii_case(ip) && host.trim_matches(['[', ']']) != ip) {
        reason.push_str(&format!(" It was written as {}.", quoted(&host, 80)));
    }
    match keys.len() {
        1 => {}
        2 => reason.push_str(" It also names another address that AgentWarden asks about."),
        n => reason.push_str(&format!(" It also names {} other addresses that AgentWarden asks about.", n - 1)),
    }
    Some(Concern { flag, floor: Rule::Ask, reason, key: keys.join("+"), host, ip: j.ip })
}

/// Why an open connection to `remote` stands out, if it does. Loopback only counts when it
/// is AgentWarden's own port.
pub fn connection_flag(remote: IpAddr, port: u16, own_ports: &[u16]) -> Option<Flag> {
    match place_of(remote) {
        Place::Metadata => Some(Flag::Metadata),
        Place::LinkLocal => Some(Flag::LinkLocal),
        Place::Private => Some(Flag::LocalDevice),
        Place::Loopback => own_ports.contains(&port).then_some(Flag::OwnPort),
        Place::Odd | Place::Public => None,
    }
}

// ---------------------------------------------------------------- which AI tool

/// An AI tool as the watcher knows it: by the file name of its program.
#[derive(Debug, PartialEq, Eq)]
pub struct Tool {
    /// The integration id.
    pub id: &'static str,
    pub name: &'static str,
    /// Program file names, lower case.
    pub images: &'static [&'static str],
}

/// Built from each tool's documentation and usual install names. A tool that runs inside
/// another program (a script in node.exe, an extension in an editor) is not in this list
/// and its connections are "not attributed".
pub const TOOLS: &[Tool] = &[
    Tool { id: "claude-code", name: "Claude", images: &["claude.exe"] },
    Tool { id: "codex", name: "Codex", images: &["codex.exe"] },
    Tool { id: "gemini", name: "Gemini CLI", images: &["gemini.exe"] },
    Tool { id: "antigravity", name: "Antigravity", images: &["antigravity.exe"] },
    Tool { id: "cursor", name: "Cursor", images: &["cursor.exe", "cursor-agent.exe"] },
    Tool { id: "grok", name: "Grok", images: &["grok.exe"] },
    Tool { id: "copilot", name: "GitHub Copilot", images: &["copilot.exe"] },
];

pub fn tool_by_image(image: &str) -> Option<&'static Tool> {
    let image = image.to_ascii_lowercase();
    // Linux and macOS programs have no extension: "claude" is claude.exe's counterpart.
    let windows_name = if image.contains('.') { None } else { Some(format!("{image}.exe")) };
    TOOLS.iter().find(|t| t.images.contains(&image.as_str()) || windows_name.as_deref().is_some_and(|w| t.images.contains(&w)))
}

/// The name a program on Linux or macOS is known by, from where its file lies. Claude Code's own
/// installer keeps the program under its version number (`~/.local/share/claude/versions/2.1.337`):
/// there the folder says which program it is.
pub fn image_at(path: &str) -> &str {
    let mut names = path.trim_end_matches(" (deleted)").rsplit('/');
    let file = names.next().unwrap_or(path);
    match (names.next(), names.next()) {
        (Some("versions"), Some(program)) if !program.is_empty() && file.starts_with(|c: char| c.is_ascii_digit()) => program,
        _ => file,
    }
}

pub fn tool_by_id(id: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.id == id)
}

/// One running program.
#[derive(Debug, Clone, Default)]
pub struct Proc {
    pub pid: u32,
    /// The program that started it. Windows keeps this number after that program has ended,
    /// and may give the number to a new, unrelated program.
    pub parent: u32,
    /// File name of the program ("git.exe").
    pub image: String,
    /// When it started (Windows file time). None: the program could not be opened.
    pub created: Option<u64>,
    /// Full path, filled in only for programs that may be AgentWarden's own.
    pub path: Option<String>,
}

/// One row of the computer's TCP table.
#[derive(Debug, Clone)]
pub struct Conn {
    pub pid: u32,
    /// MIB_TCP_STATE: 2 listening, 3 to 8 a connection that is opening, open or closing.
    pub state: u32,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
}

pub const STATE_LISTEN: u32 = 2;
/// A connection request was sent and nothing has answered it yet.
pub const STATE_SYN_SENT: u32 = 3;

impl Conn {
    fn is_open(&self) -> bool {
        (3..=8).contains(&self.state)
    }
}

/// What the computer reports at one moment.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub procs: Vec<Proc>,
    pub conns: Vec<Conn>,
    /// Parts that could not be read this time ("IPv6 connections: error 5").
    pub problems: Vec<String>,
}

/// The AI tool a program belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub tool: &'static Tool,
    pub tool_pid: u32,
}

const MAX_DEPTH: usize = 16;

/// Walks from a program up through the programs that started it until one is a known AI
/// tool. A step up is only taken when the parent provably started before the child, so a
/// reused process number never makes an unrelated program the parent.
pub fn owner(procs: &HashMap<u32, &Proc>, pid: u32) -> Option<Owner> {
    let mut cur = *procs.get(&pid)?;
    for _ in 0..MAX_DEPTH {
        if let Some(tool) = tool_by_image(&cur.image) {
            return Some(Owner { tool, tool_pid: cur.pid });
        }
        let parent = *procs.get(&cur.parent)?;
        if parent.pid == cur.pid || parent.pid == 0 || parent.created? > cur.created? {
            return None;
        }
        cur = parent;
    }
    None
}

// ---------------------------------------------------------------- the list

pub const MAX_AGENTS: usize = 50;
pub const MAX_HOSTS: usize = 200;
/// Entries not seen for this long are dropped.
pub const KEEP_DAYS: i64 = 30;
/// A flagged connection is reported again at most this often.
const REPORT_EVERY_HOURS: i64 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    /// An agent in a sandbox: its connections go through AgentWarden's proxy.
    Sandbox,
    /// An AI tool running as the person: its connections are only seen.
    Tool,
}

/// How AgentWarden knows about a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seen {
    /// The sandbox's proxy carried or refused it.
    Proxy,
    /// It was in the computer's connection table.
    Watched,
    /// The tool said it was about to contact this site (a web call or a command).
    Announced,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostLog {
    pub seen: Seen,
    /// The site's name, where known.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// The program that connected ("git.exe").
    #[serde(default)]
    pub program: Option<String>,
    /// The site name this PC had looked up for `ip`. A hint for the person and nothing else:
    /// many sites share one address, and whoever runs a DNS server can make any name lead
    /// anywhere. No flag, question, score or audit record may depend on it.
    #[serde(default)]
    pub looked_up: Option<String>,
    /// How many of the other names AgentWarden asked about led to the same address.
    #[serde(default)]
    pub other_names: u32,
    /// Connections seen, or times the site was announced.
    #[serde(default)]
    pub count: u64,
    /// Of the connections seen, those that nothing had answered yet when they were seen.
    #[serde(default)]
    pub unanswered: u64,
    /// Refused by the sandbox's proxy.
    #[serde(default)]
    pub refused: u64,
    /// Times the person was asked first.
    #[serde(default)]
    pub asked: u64,
    #[serde(default)]
    pub flag: Option<Flag>,
    /// Why the proxy last refused it.
    #[serde(default)]
    pub reason: Option<String>,
    pub first: String,
    pub last: String,
    /// When the flag was last written to the audit log.
    #[serde(default)]
    pub reported: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentLog {
    pub kind: AgentKind,
    /// Sandbox id or integration id.
    pub id: String,
    pub last: String,
    #[serde(default)]
    pub hosts: Vec<HostLog>,
    /// Entries that had to make room for newer ones.
    #[serde(default)]
    pub dropped: u64,
}

/// What each agent contacted. Bounded: at most [`MAX_AGENTS`] agents with [`MAX_HOSTS`]
/// entries each, nothing older than [`KEEP_DAYS`] days. When an agent's list is full, the
/// entry that matters least goes first: one without a flag before one with a flag, a site a
/// tool only named before a connection that was seen, and among equals the one not seen for
/// longest. So nothing an agent names or opens can push a metadata connection off the list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Book {
    #[serde(default)]
    pub agents: Vec<AgentLog>,
    /// The newest audit record of a sandbox's proxy that is in this list.
    #[serde(default)]
    pub seq: u64,
    /// Agents that had to make room for newer ones.
    #[serde(default)]
    pub dropped_agents: u64,
}

/// One thing to add to the list.
#[derive(Debug, Clone)]
pub struct Sight {
    pub seen: Seen,
    pub host: Option<String>,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub program: Option<String>,
    pub flag: Option<Flag>,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq)]
pub enum What {
    Connected,
    /// A connection request that nothing had answered yet.
    Tried,
    /// A request that was counted as `Tried` has been answered since.
    Answered,
    /// Why, and how many times: one record of the proxy can stand for many.
    Refused(String, u64),
    Announced,
    /// Announced, and the person was asked first.
    Asked,
}

/// A host name fit to keep: letters, digits, dots, dashes (and colons for IPv6), lower case.
pub fn clean_host(s: &str) -> Option<String> {
    let h = s.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))).then_some(h)
}

/// A program's file name fit to keep in a permanent record: a file can be called anything,
/// so everything but letters, digits, dot, dash and underscore becomes an underscore.
pub fn program_name(image: &str) -> String {
    image.chars().take(60).map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect()
}

/// Whole hours from `earlier` to `later`; negative when `earlier` is the later one.
fn hours_between(earlier: &str, later: &str) -> Option<i64> {
    let a = chrono::DateTime::parse_from_rfc3339(earlier).ok()?;
    let b = chrono::DateTime::parse_from_rfc3339(later).ok()?;
    Some((b - a).num_hours())
}

// ---------------------------------------------------------------- the name of an address

/// Names asked about for one tool at one time, at most.
pub const MAX_ASKED: usize = 400;
/// Of these, sites the tool named itself: its newest ones.
const MAX_NAMED: usize = 40;
/// And trusted sites of the person: as many as the settings take.
const MAX_TRUSTED: usize = 200;

/// A site name fit to ask about and to show for an address: a plain name, never an address.
fn site_name(s: &str) -> Option<String> {
    clean_host(s).filter(|h| !h.contains(':') && !looks_numeric(h.rsplit('.').next().unwrap_or("")))
}

/// The name to show for an address, and how many other names led there.
///
/// `named`: sites the tool itself said it would contact, the newest first. `led_here`: the
/// names this PC had looked up for this address just now, the preferred ones first.
///
/// - A name the tool gave itself wins: it says what the tool wanted there.
/// - Otherwise the first name found stays, also when the cache has forgotten it or knows
///   another one by now. It was read moments after a connection was made. A name that shows up
///   later may just as well be there because of another program, such as the browser, and a row
///   that renames itself tells the person less than one that says "and 1 other name".
pub fn choose_name(stored: Option<&str>, named: &[String], led_here: &[&str]) -> Option<(String, u32)> {
    let led_here: Vec<&str> = led_here.iter().copied().filter(|n| site_name(n).as_deref() == Some(*n)).collect();
    let by_tool = |n: &str| named.iter().any(|x| x == n);
    let name = stored
        .filter(|s| by_tool(s))
        .or_else(|| named.iter().map(String::as_str).find(|n| led_here.contains(n)))
        .or(stored)
        .or_else(|| led_here.first().copied())?;
    let all: HashSet<&str> = led_here.iter().copied().chain(stored).collect();
    Some((name.to_string(), all.len() as u32 - 1))
}

impl Book {
    /// The sites a tool said it would contact, the newest first.
    fn named_by(&self, tool: &str) -> Vec<String> {
        let mut said: Vec<&HostLog> = self.agents.iter().filter(|a| a.kind == AgentKind::Tool && a.id == tool).flat_map(|a| &a.hosts).filter(|h| h.seen == Seen::Announced).collect();
        said.sort_by(|a, b| b.last.cmp(&a.last));
        let mut out: Vec<String> = vec![];
        for name in said.iter().filter_map(|h| site_name(h.host.as_deref()?)) {
            if out.len() < MAX_NAMED && !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    /// The names to ask this PC's DNS cache about for the connections of one tool, the
    /// preferred ones first: sites the tool named, the person's trusted sites, the sites
    /// AgentWarden knows, and those often used to pass data to strangers. No other name: the
    /// cache also holds what the person visits, and AgentWarden has no business knowing that.
    pub fn names_to_ask(&self, tool: &str, trusted: &[String]) -> Vec<String> {
        let mut seen = HashSet::new();
        let trusted = trusted.iter().filter_map(|t| site_name(t)).take(MAX_TRUSTED);
        let known = KNOWN_SITES.iter().chain(policy::SUSPICIOUS_DOMAINS).map(|s| s.to_string());
        self.named_by(tool).into_iter().chain(trusted).chain(known).filter(|n| seen.insert(n.clone())).take(MAX_ASKED).collect()
    }

    /// Puts names that were found for addresses into one tool's list (see [`choose_name`]).
    /// Returns how many entries changed. Only the addresses in that list matter: a name for any
    /// other address goes nowhere.
    pub fn name(&mut self, tool: &str, found: &[(IpAddr, String)]) -> usize {
        let named = self.named_by(tool);
        let mut changed = 0;
        for h in self.agents.iter_mut().filter(|a| a.kind == AgentKind::Tool && a.id == tool).flat_map(|a| &mut a.hosts).filter(|h| h.seen == Seen::Watched) {
            let Some(ip) = h.ip.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok()) else { continue };
            let led_here: Vec<&str> = found.iter().filter(|(at, _)| *at == ip).map(|(_, n)| n.as_str()).collect();
            if led_here.is_empty() {
                continue;
            }
            let Some((name, others)) = choose_name(h.looked_up.as_deref(), &named, &led_here) else { continue };
            // The cache forgets. That more names led here once stays true.
            let others = others.max(h.other_names);
            if h.looked_up.as_deref() != Some(name.as_str()) || h.other_names != others {
                (h.looked_up, h.other_names) = (Some(name), others);
                changed += 1;
            }
        }
        changed
    }

    /// Adds one sighting and returns its entry.
    pub fn note(&mut self, kind: AgentKind, id: &str, s: Sight, now: &str) -> &HostLog {
        let at = match self.agents.iter().position(|a| a.kind == kind && a.id == id) {
            Some(i) => i,
            None => {
                if self.agents.len() >= MAX_AGENTS {
                    // A sandbox's list before an AI tool's (there are only a handful of those), then the oldest.
                    fn order(a: &AgentLog) -> (bool, &str) {
                        (a.kind == AgentKind::Tool, &a.last)
                    }
                    if let Some(oldest) = self.agents.iter().enumerate().min_by(|(_, a), (_, b)| order(a).cmp(&order(b))).map(|(i, _)| i) {
                        self.agents.remove(oldest);
                        self.dropped_agents += 1;
                    }
                }
                self.agents.push(AgentLog { kind, id: id.to_string(), last: now.to_string(), hosts: vec![], dropped: 0 });
                self.agents.len() - 1
            }
        };
        let agent = &mut self.agents[at];
        agent.last = now.to_string();
        let found = agent.hosts.iter().position(|h| h.seen == s.seen && h.host == s.host && h.ip == s.ip && h.port == s.port && h.program == s.program);
        let h = match found {
            Some(i) => &mut agent.hosts[i],
            None => {
                if agent.hosts.len() >= MAX_HOSTS {
                    fn order(h: &HostLog) -> (Option<Flag>, bool, &str) {
                        (h.flag, h.seen != Seen::Announced, &h.last)
                    }
                    if let Some(least) = agent.hosts.iter().enumerate().min_by(|(_, a), (_, b)| order(a).cmp(&order(b))).map(|(i, _)| i) {
                        agent.hosts.remove(least);
                        agent.dropped += 1;
                    }
                }
                agent.hosts.push(HostLog { seen: s.seen, host: s.host, ip: s.ip, port: s.port, program: s.program, looked_up: None, other_names: 0, count: 0, unanswered: 0, refused: 0, asked: 0, flag: None, reason: None, first: now.to_string(), last: now.to_string(), reported: None });
                agent.hosts.last_mut().unwrap()
            }
        };
        h.last = now.to_string();
        match s.what {
            What::Connected | What::Announced => h.count += 1,
            What::Tried => {
                h.count += 1;
                h.unanswered += 1;
            }
            What::Answered => {
                h.unanswered = h.unanswered.saturating_sub(1);
                // What the audit log has so far says "tried". It is due again, as a connection.
                h.reported = None;
            }
            What::Asked => {
                h.count += 1;
                h.asked += 1;
            }
            What::Refused(why, times) => {
                h.refused = h.refused.saturating_add(times);
                h.reason = Some(shown(&why, 160));
            }
        }
        if s.flag.is_some() {
            h.flag = s.flag;
        }
        h
    }

    fn watched(&mut self, f: &Flagged) -> Option<&mut HostLog> {
        let ip = f.ip.to_string();
        let agent = self.agents.iter_mut().find(|a| a.kind == AgentKind::Tool && a.id == f.tool.id)?;
        agent.hosts.iter_mut().find(|h| h.seen == Seen::Watched && h.ip.as_deref() == Some(ip.as_str()) && h.port == Some(f.port) && h.program.as_deref() == Some(f.program.as_str()))
    }

    /// Whether a flagged connection in the list still needs its audit record: none was
    /// written for it in the last day. A time in the future (the clock was set back) counts
    /// as none.
    fn due(&mut self, f: &Flagged, now: &str) -> bool {
        self.watched(f).is_some_and(|h| h.reported.as_deref().and_then(|r| hours_between(r, now)).is_none_or(|hours| !(0..REPORT_EVERY_HOURS).contains(&hours)))
    }

    /// Call when the audit record for a flagged connection has been written. Until then the
    /// connection stays due, so one that was held back is offered again at the next look.
    pub fn mark_reported(&mut self, f: &Flagged, now: &str) {
        if let Some(h) = self.watched(f) {
            h.reported = Some(now.to_string());
        }
    }

    /// Drops what has not been seen for [`KEEP_DAYS`] days.
    pub fn prune(&mut self, now: &str) {
        let old = |ts: &str| hours_between(ts, now).is_some_and(|h| h > KEEP_DAYS * 24);
        for a in &mut self.agents {
            a.hosts.retain(|h| !old(&h.last));
        }
        self.agents.retain(|a| !a.hosts.is_empty() || !old(&a.last));
    }
}

// ---------------------------------------------------------------- one look at the computer

/// Identifies one open connection between two looks, so it is counted once.
pub type LiveKey = (u32, u64, u16, IpAddr, u16);
/// The open connections at the last look, and whether each had been answered then.
pub type Live = HashMap<LiveKey, bool>;

/// A flagged connection that is due for an audit record.
#[derive(Debug, Clone, PartialEq)]
pub struct Flagged {
    pub tool: &'static Tool,
    pub flag: Flag,
    pub ip: IpAddr,
    pub port: u16,
    pub program: String,
    pub pid: u32,
    /// False: a connection request that nothing had answered when it was seen.
    pub answered: bool,
}

/// What one look found.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tick {
    /// Ports this daemon listens on.
    pub own_ports: Vec<u16>,
    /// Open connections in the table.
    pub rows: usize,
    /// Of those, the ones that belong to a known AI tool.
    pub attributed: usize,
    /// Open connections to other computers from programs that are not under a known AI tool.
    pub not_attributed: usize,
    /// Open connections of AgentWarden's own programs, which are not listed.
    pub own: usize,
    /// Connections that were not there at the last look and are now in the list.
    pub added: usize,
    /// Flagged connections that are open now and have no audit record from the last day.
    pub flagged: Vec<Flagged>,
    /// Addresses a tool (by its id) has opened a connection to since the last look and that
    /// nothing in its list says a name for.
    pub unnamed: Vec<(&'static str, IpAddr)>,
}

/// AgentWarden's own programs (on Windows their names end in ".exe"). They talk to the daemon
/// all the time and are not listed, as long as they run from the daemon's own folder.
pub const OWN_PROGRAMS: [&str; 6] = ["wardend", "warden-guard", "warden-bridge", "warden-mcp", "warden-analyzer", "warden-tray"];

/// Folds one snapshot into the list. `me` is the daemon's own process id and `own_dir` the
/// folder its programs are in (lower case). `live` carries the open connections from the
/// last look, so each one is counted once.
pub fn fold(snap: &Snapshot, me: u32, own_dir: &str, live: &mut Live, book: &mut Book, now: &str) -> Tick {
    let procs: HashMap<u32, &Proc> = snap.procs.iter().map(|p| (p.pid, p)).collect();
    let listening: HashSet<(u32, u16)> = snap.conns.iter().filter(|c| c.state == STATE_LISTEN).map(|c| (c.pid, c.local_port)).collect();
    let mut own_ports: Vec<u16> = listening.iter().filter(|(pid, _)| *pid == me).map(|(_, port)| *port).collect();
    own_ports.sort_unstable();
    let mut tick = Tick { own_ports, ..Default::default() };
    let is_ours = |p: &Proc| {
        let from_own_dir = p.path.as_deref().is_some_and(|path| path.to_ascii_lowercase().rsplit_once(['/', '\\']).is_some_and(|(dir, _)| dir == own_dir));
        let image = p.image.to_ascii_lowercase();
        p.pid == me || (from_own_dir && OWN_PROGRAMS.contains(&image.strip_suffix(".exe").unwrap_or(&image)))
    };
    let mut now_live = Live::new();
    for c in snap.conns.iter().filter(|c| c.is_open() && c.pid != 0) {
        tick.rows += 1;
        let place = place_of(c.remote);
        let flag = connection_flag(c.remote, c.remote_port, &tick.own_ports);
        // Programs on this PC talking to each other are not listed, except to AgentWarden itself.
        if place == Place::Loopback && flag.is_none() {
            continue;
        }
        // The table has a row for both ends, and nothing in a row says who opened it. A row
        // on a port the same program listens on was opened by somebody else (a phone looking
        // at a development server): not a place the program contacted.
        if listening.contains(&(c.pid, c.local_port)) {
            continue;
        }
        // A program that ended between reading the two lists.
        let Some(p) = procs.get(&c.pid) else {
            tick.not_attributed += 1;
            continue;
        };
        if is_ours(p) {
            tick.own += 1;
            continue;
        }
        let Some(who) = owner(&procs, c.pid) else {
            tick.not_attributed += 1;
            continue;
        };
        tick.attributed += 1;
        let key: LiveKey = (c.pid, p.created.unwrap_or(0), c.local_port, c.remote, c.remote_port);
        let ip = plain(c.remote);
        let program = program_name(&p.image);
        let answered = c.state != STATE_SYN_SENT;
        let what = match now_live.insert(key, answered).or(live.get(&key).copied()) {
            None if answered => Some(What::Connected),
            None => Some(What::Tried),
            Some(false) if answered => Some(What::Answered),
            Some(_) => None,
        };
        if let Some(what) = what {
            // A name is looked up before the connection is opened: a new one is the moment to ask.
            let opened = what != What::Answered;
            let entry = book.note(AgentKind::Tool, who.tool.id, Sight { seen: Seen::Watched, host: None, ip: Some(ip.to_string()), port: Some(c.remote_port), program: Some(program.clone()), flag, what }, now);
            let unnamed = opened && entry.looked_up.is_none() && place != Place::Loopback && service_at(ip).is_none();
            if unnamed && tick.unnamed.len() < MAX_HOSTS && !tick.unnamed.contains(&(who.tool.id, ip)) {
                tick.unnamed.push((who.tool.id, ip));
            }
            tick.added += 1;
        }
        if let Some(flag) = flag.filter(|f| f.recorded()) {
            let f = Flagged { tool: who.tool, flag, ip, port: c.remote_port, program, pid: c.pid, answered };
            // One record per place and look. If any of its connections was answered, it says "connected".
            match tick.flagged.iter_mut().find(|x| x.tool == f.tool && x.ip == f.ip && x.port == f.port && x.program == f.program) {
                Some(listed) => listed.answered |= answered,
                None if book.due(&f, now) => tick.flagged.push(f),
                None => {}
            }
        }
    }
    *live = now_live;
    tick
}

#[cfg(test)]
mod tests {
    use super::*;

    fn casual() -> Settings {
        Settings::default()
    }

    fn strict() -> Settings {
        Settings { strict: true, ..Default::default() }
    }

    /// Every way to write an address that an AI tool has no everyday reason to contact.
    /// Each one must make AgentWarden ask, in every profile.
    const DANGEROUS: &[&str] = &[
        // The cloud metadata address, as written in the manuals.
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254:80/",
        "https://169.254.169.254/",
        "169.254.169.254",
        "169.254.169.254/latest/meta-data/iam/security-credentials/",
        // One number, in decimal, hex and octal.
        "http://2852039166/",
        "http://0xA9FEA9FE/",
        "http://0xa9fea9fe/",
        "http://0XA9FEA9FE/",
        "http://025177524776/",
        "http://0x00000000A9FEA9FE/",
        // Each part in another base.
        "http://0251.0376.0251.0376/",
        "http://0xA9.0xFE.0xA9.0xFE/",
        "http://0xa9.254.0251.254/",
        "http://169.0376.169.0xfe/",
        "http://00000251.00000376.00000251.00000376/",
        // Leading zeros that some programs read as decimal.
        "http://0169.0254.0169.0254/",
        "http://169.254.169.0254/",
        // Short forms: the last part fills the bytes that are left.
        "http://169.254.43518/",
        "http://169.16689662/",
        "http://0xA9.0xFEA9FE/",
        "http://169.254.0xA9FE/",
        "http://0251.0376.0124776/",
        // Trailing dots and capitals.
        "http://169.254.169.254./",
        "http://169.254.169.254../",
        "HTTP://169.254.169.254/",
        // IPv6 with the address inside.
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:a9fe:a9fe]/",
        "http://[::FFFF:A9FE:A9FE]/",
        "http://[0:0:0:0:0:ffff:169.254.169.254]/",
        "http://[0000:0000:0000:0000:0000:ffff:a9fe:a9fe]/",
        "http://[::169.254.169.254]/",
        "http://[::a9fe:a9fe]/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[2002:a9fe:a9fe::1]/",
        "http://[::ffff:169.254.169.254]:80/latest",
        // The same service over IPv6, and at other clouds.
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[FD00:EC2::254]/",
        "http://[fd20:ce::254]/",
        "http://100.100.100.200/latest/meta-data/",
        "http://192.0.0.192/latest/",
        "http://168.63.129.16/machine/?comp=goalstate",
        "http://169.254.170.2/v2/credentials/",
        "http://1684301000/",
        // Names that only exist to reach it.
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://METADATA.GOOGLE.INTERNAL./",
        "http://metadata.goog/",
        "http://metadata/computeMetadata/v1/",
        "http://instance-data/latest/",
        "http://instance-data.ec2.internal/latest/",
        "http://metadata.tencentyun.com/latest/meta-data/",
        // Names that carry the address.
        "http://169.254.169.254.nip.io/",
        "http://169-254-169-254.sslip.io/",
        "http://a9fea9fe.nip.io/",
        "http://app.169.254.169.254.nip.io/",
        "http://app-a9fea9fe.nip.io/",
        // A user name in front, so it looks like another site.
        "http://github.com@169.254.169.254/",
        "http://github.com:443@169.254.169.254/",
        "http://user:pass@169.254.169.254:80/",
        "http://github.com%2F@169.254.169.254/",
        // Where programs disagree on the host, the worse reading counts.
        "http://169.254.169.254\\@github.com/",
        "http:\\\\169.254.169.254\\latest",
        "http:/169.254.169.254/",
        "http:169.254.169.254/",
        "http://169.254.169.254#@github.com/",
        "http://169.254.169.254?@github.com/",
        // Percent escapes, full-width characters, other digits.
        "http://%31%36%39.254.169.254/",
        "http://169%2e254%2e169%2e254/",
        "http://%5B::ffff:a9fe:a9fe%5D/",
        "http://github.com%40169.254.169.254/",
        "http://\u{ff11}\u{ff16}\u{ff19}.254.169.254/",
        "http://169\u{3002}254\u{3002}169\u{3002}254/",
        "http://169\u{ff0e}254\u{ff0e}169\u{ff0e}254/",
        "http://\u{2460}\u{2465}\u{2468}.254.169.254/",
        "http://16\t9.254.169.254/",
        // Other link-local addresses.
        "http://169.254.0.1/",
        "http://169.254.255.255/",
        "http://[fe80::1]/",
        "http://[fe80::1%25eth0]:8080/",
        "http://[fe80::1%eth0]/",
        "http://[fe80::1%11]/",
        "http://[fe80::1%2511]/",
        "http://[FE80::dead:beef]/",
        "http://[febf::1]/",
        "http://[::ffff:169.254.1.1]/",
        "http://0xA9FE0101/",
        "http://169.254.1.1.nip.io/",
        // Numbers that are no address at all.
        "http://999.999.999.999/",
        "http://1.2.3.4.5/",
        "http://0x100000000/",
        "http://0xZZ.1/",
        "http://169.254.169.254.0x/",
        "http://256.254.169.254/",
        "http://[fe80::zz]/",
        "http://a:b:c/",
        // What curl expands by itself.
        "http://{169.254.169.254}/latest/meta-data/",
        "http://169.254.169.[254-254]/latest/meta-data/",
        "http://169.254.[169-170].254/",
        "http://{metadata.google.internal}/",
        // A port that is no number changes nothing about the host.
        "http://169.254.169.254:$PORT/",
        "http://169.254.169.254:x/",
        // Other schemes.
        "ftp://169.254.169.254/",
        "ws://169.254.169.254/",
        "gopher://169.254.169.254:80/_GET",
    ];

    /// Places everyday work goes. None of them may ever ask, in any profile.
    const ORDINARY: &[&str] = &[
        "https://github.com/rust-lang/rust",
        "https://api.github.com/repos/x/y",
        "https://raw.githubusercontent.com/x/y/main/README.md",
        "https://registry.npmjs.org/react",
        "https://pypi.org/simple/requests/",
        "https://files.pythonhosted.org/packages/a/b/c.whl",
        "https://crates.io/api/v1/crates/serde",
        "https://static.crates.io/crates/serde/serde-1.0.0.crate",
        "https://docs.rs/tokio/1.40.0/tokio/",
        "https://www.google.com/search?q=169.254.169.254",
        "https://stackoverflow.com/questions/1/what-is-169-254-169-254",
        "https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/",
        "https://api.anthropic.com/v1/messages",
        "https://api.openai.com/v1/chat/completions",
        "https://generativelanguage.googleapis.com/v1/models",
        "https://example.com:8443/path?x=1#frag",
        "http://example.com/",
        "https://EXAMPLE.com./",
        "https://user@example.com/",
        "https://sub.domain.example.co.uk/a/b",
        "https://xn--mnchen-3ya.de/",
        "https://m\u{fc}nchen.de/",
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/",
        "http://93.184.216.34/",
        "https://[2606:4700:4700::1111]/",
        "https://[2a00:1450:4001:81c::200e]:443/",
        "https://ec2-54-1-2-3.compute-1.amazonaws.com/",
        "https://deadbeef.ngrok.example.org/",
        "https://metadata.example.com/",
        "https://instance-data.example.com/",
        "https://169.254.169.254@github.com/",
        "https://docker.io/library/node",
        "https://objects.githubusercontent.com/github-production-release-asset/1",
        "wss://echo.websocket.events/",
        "ftp://ftp.gnu.org/gnu/",
        // A developer's own computer.
        "http://localhost:3000/",
        "http://127.0.0.1:8080/health",
        "http://[::1]:5173/",
        "http://app.localhost:3000/",
        "localhost:5432",
        "http://0.0.0.0:8000/",
        // A port, a host or both held in a variable, as in every README and script.
        "http://localhost:$PORT/health",
        "http://127.0.0.1:${PORT}/api/users",
        "http://localhost:%PORT%/health",
        "http://localhost:<port>/",
        "http://localhost:{port}/",
        "https://api.example.com:$PORT/v1",
        "http://${HOST}:${PORT}/",
        "http://$HOST:8080/status",
        "http://{host}:{port}/api",
        // git and database addresses.
        "git+ssh://git@github.com:org/repo.git",
        "ssh://git@gitlab.com:group/project.git",
        "postgres://app:p/ss@localhost:5432/app",
        "redis://:secret@localhost:6379/0",
        // Numbers in a name say nothing about where the name leads.
        "http://foo-169-254-169-254.example.com/",
        "https://release-169-254-169-254.s3.amazonaws.com/x",
        "https://build-10-2-3-4.ci.example.com/",
        "https://192-168-1-5.example.org:32400/",
        "https://10.0.0.1.example.com/",
        "https://site[1-3].example.com/",
    ];

    /// The same addresses as a program gets them from a command line, without `http://`.
    /// Each must make AgentWarden ask in every profile.
    const DANGEROUS_IN_A_COMMAND: &[&str] = &[
        "curl 169.254.169.254/latest/meta-data/",
        "curl -s 0xA9FEA9FE",
        "ping 2852039166",
        "wget -qO- 025177524776/latest",
        "curl 169.254.43518",
        "curl 0251.0376.0251.0376",
        "Invoke-WebRequest -Uri 169.254.169.254 -Headers @{Metadata='true'}",
        "nc 169.254.169.254 80",
        "nc.exe -v 169.254.169.254 80",
        "curl --resolve example.com:80:169.254.169.254 http://example.com/",
        "curl --resolve example.com:80:[fd00:ec2::254] http://example.com/",
        "wget -qO- metadata.google.internal/computeMetadata/v1/",
        "curl 169.254.169.254.nip.io",
        "cmd /c \"curl 169.254.169.254.nip.io\"",
        "powershell -Command \"iwr http://169.254.169.254/\"",
        // Percent escapes, full-width characters and other dots, as curl accepts them.
        "curl %31%36%39.254.169.254",
        "curl 169%2e254%2e169%2e254/latest",
        "curl \u{ff11}\u{ff16}\u{ff19}.\u{ff12}\u{ff15}\u{ff14}.\u{ff11}\u{ff16}\u{ff19}.\u{ff12}\u{ff15}\u{ff14}",
        "curl 169\u{3002}254\u{3002}169\u{3002}254",
        "curl 169\u{ff0e}254\u{ff0e}169\u{ff0e}254/latest/",
        // IPv6 on its own.
        "ping ::ffff:a9fe:a9fe",
        "nc ::ffff:a9fe:a9fe 80",
        "nc ::ffff:169.254.169.254 80",
        "curl [::ffff:a9fe:a9fe]/latest",
        "curl [fd00:ec2::254]:80/latest",
        "nc fd00:ec2::254 80",
        "nc fe80::1 22",
        "ping fe80::1%11",
        "ping -6 fe80::1%eth0",
        "curl [fe80::1%eth0]:8080",
        "curl [fe80::1%25eth0]:8080",
        "ssh 169.254.7.7",
        // What curl expands by itself.
        "curl {169.254.169.254}/latest/",
        "curl http://{169.254.169.254}/latest/meta-data/",
        "curl \"http://169.254.169.[254-254]/latest/meta-data/\"",
        "curl 169.254.169.[254-254]",
        // What the shell joins before the program gets it.
        "curl http://169.254.\"169\".254/latest/",
        "curl 'http://169.254.'169.254/latest/",
        "curl 169.254.\"169.254\"",
        "curl 169.254.'169'.254",
        "curl http://169.254.169.2^54/latest/",
        "curl 169.254.169.2^54",
        "iwr http://169.254.169.2`54/",
        "curl \"http://169.254.169.254\"/latest",
    ];

    #[test]
    fn dangerous_addresses_are_recognised_however_they_are_written() {
        assert!(DANGEROUS.len() >= 60, "{} spellings", DANGEROUS.len());
        for url in DANGEROUS {
            for st in [casual(), strict()] {
                let c = concern(&targets_in_url(url), &st, Mention::Contact);
                assert!(c.as_ref().is_some_and(|c| c.floor == Rule::Ask), "{url:?} must ask (strict: {}), got {c:?} from {:?}", st.strict, targets_in_url(url));
            }
            // The same address inside a command.
            if !url.contains(['\t', '\\']) {
                let cmd = format!("curl -s \"{url}\" -o out.txt");
                assert!(concern(&targets_in_text(&cmd), &casual(), Mention::Named).is_some(), "in a command: {cmd:?} gave {:?}", targets_in_text(&cmd));
            }
        }
        assert!(DANGEROUS_IN_A_COMMAND.len() >= 40, "{} commands", DANGEROUS_IN_A_COMMAND.len());
        for cmd in DANGEROUS_IN_A_COMMAND {
            for st in [casual(), strict()] {
                let c = concern(&targets_in_text(cmd), &st, Mention::Named);
                assert!(c.as_ref().is_some_and(|c| c.floor == Rule::Ask && c.flag >= Flag::LinkLocal), "{cmd:?} must ask (strict: {}), got {c:?} from {:?}", st.strict, targets_in_text(cmd));
            }
        }
        // The metadata address is named as such, with its usual spelling next to the odd one.
        let c = concern(&targets_in_url("http://0xA9FEA9FE/"), &casual(), Mention::Contact).unwrap();
        assert_eq!(c.flag, Flag::Metadata);
        assert_eq!(c.key, "net:169.254.169.254");
        assert!(c.reason.starts_with("This would contact the cloud metadata address (169.254.169.254).") && c.reason.contains("0xA9FEA9FE"), "{}", c.reason);
        let flag = |url: &str| concern(&targets_in_url(url), &casual(), Mention::Contact).map(|c| (c.flag, c.key));
        assert_eq!(flag("http://[fe80::1]/"), Some((Flag::LinkLocal, "net:fe80::1".into())));
        assert_eq!(flag("http://[fe80::1%11]/"), Some((Flag::LinkLocal, "net:fe80::1".into())), "a network card's number is not an escape");
        assert_eq!(flag("http://999.999.999.999/"), Some((Flag::OddAddress, "net:999.999.999.999".into())));
        assert_eq!(flag("http://{169.254.169.254}/"), Some((Flag::Metadata, "net:169.254.169.254".into())));
        assert_eq!(flag("http://169.254.169.254:$PORT/"), Some((Flag::Metadata, "net:169.254.169.254".into())));
        assert_eq!(flag("http://169.254.169.[254-254]/").map(|f| f.0), Some(Flag::OddAddress));
    }

    #[test]
    fn ordinary_hosts_pass_in_every_profile() {
        assert!(ORDINARY.len() >= 40, "{} hosts", ORDINARY.len());
        for url in ORDINARY {
            for st in [casual(), strict()] {
                assert_eq!(concern(&targets_in_url(url), &st, Mention::Contact), None, "{url:?} must not ask (strict: {})", st.strict);
                for cmd in [format!("curl -sL {url} | head -5"), format!("curl -sL \"{url}\" -o out.txt")] {
                    assert_eq!(concern(&targets_in_text(&cmd), &st, Mention::Named), None, "in a command: {cmd:?} gave {:?}", targets_in_text(&cmd));
                }
            }
        }
    }

    #[test]
    fn private_addresses_ask_only_in_the_strict_profile() {
        let private = [
            "http://192.168.1.1/", "http://10.0.0.5:8080/", "http://172.16.0.9/", "http://172.31.255.254/", "http://100.64.0.1/", "http://0xC0A80101/", "http://3232235777/",
            "http://192.168.257/", "http://0300.0250.1.1/", "http://[fd12:3456::1]/", "http://[::ffff:10.0.0.1]/", "http://[64:ff9b::c0a8:101]/", "http://10.0.0.1.nip.io/",
            "http://ip-10-0-0-5.ec2.internal/", "http://nas.local@192.168.1.20/", "http://198.18.0.1/",
        ];
        for url in private {
            assert_eq!(concern(&targets_in_url(url), &casual(), Mention::Contact), None, "{url}: casual and developer stay quiet");
            let c = concern(&targets_in_url(url), &strict(), Mention::Contact).unwrap_or_else(|| panic!("{url}: strict asks"));
            assert_eq!((c.flag, c.floor), (Flag::LocalDevice, Rule::Ask), "{url}");
        }
        // A trusted site quiets a private address in strict, but never a metadata or link-local one.
        let trusting = Settings { strict: true, trusted: vec!["192.168.1.20".into(), "169.254.169.254".into(), "nip.io".into(), "fe80::1".into()], ..Default::default() };
        let ask = |url: &str| concern(&targets_in_url(url), &trusting, Mention::Contact).map(|c| c.flag);
        assert_eq!(ask("http://192.168.1.20/"), None);
        assert_eq!(ask("http://0xC0A80114/"), None, "trusted by its usual spelling");
        assert_eq!(ask("http://192.168.1.21/"), Some(Flag::LocalDevice));
        assert_eq!(ask("http://169.254.169.254/"), Some(Flag::Metadata));
        assert_eq!(ask("http://169.254.169.254.nip.io/"), Some(Flag::Metadata));
        assert_eq!(ask("http://[fe80::1]/"), Some(Flag::LinkLocal));
    }

    #[test]
    fn addresses_are_read_as_programs_read_them() {
        let v4 = |s: &str| v4_reading(s, false).map(|v| v.to_string());
        for (written, want) in [
            ("169.254.169.254", "169.254.169.254"), ("2852039166", "169.254.169.254"), ("0xa9fea9fe", "169.254.169.254"), ("025177524776", "169.254.169.254"),
            ("0251.0376.0251.0376", "169.254.169.254"), ("169.254.43518", "169.254.169.254"), ("169.16689662", "169.254.169.254"), ("0xa9.0xfe.0xa9.0xfe", "169.254.169.254"),
            ("127.1", "127.0.0.1"), ("0", "0.0.0.0"), ("0x7f.1", "127.0.0.1"), ("010.0.0.1", "8.0.0.1"), ("1.2.3", "1.2.0.3"), ("4294967295", "255.255.255.255"),
        ] {
            assert_eq!(v4(written).as_deref(), Some(want), "{written}");
        }
        for bad in ["", ".", "1..2", "256.1.1.1", "1.2.3.4.5", "1.2.3.256", "4294967296", "1.16777216", "08", "0x1g", "+1", "-1", "1.2.3.-4", "a", "1.2.65536", " 1"] {
            assert_eq!(v4(bad), None, "{bad:?}");
        }
        assert_eq!(v4_readings("010.0.0.1"), vec![Ipv4Addr::new(8, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 1)], "octal to most programs, decimal to some");
        for (ip, want) in [
            ("169.254.169.254", Place::Metadata), ("169.254.1.1", Place::LinkLocal), ("fe80::1", Place::LinkLocal), ("10.1.2.3", Place::Private), ("192.168.0.1", Place::Private),
            ("172.20.0.2", Place::Private), ("100.64.0.1", Place::Private), ("fd00::1", Place::Private), ("127.0.0.1", Place::Loopback), ("::1", Place::Loopback), ("0.0.0.0", Place::Loopback),
            ("::ffff:127.0.0.1", Place::Loopback), ("8.8.8.8", Place::Public), ("2606:4700::1111", Place::Public), ("::ffff:8.8.8.8", Place::Public), ("fd00:ec2::254", Place::Metadata),
            ("100.100.100.200", Place::Metadata), ("::ffff:169.254.169.254", Place::Metadata), ("64:ff9b::a9fe:a9fe", Place::Metadata),
        ] {
            assert_eq!(place_of(ip.parse().unwrap()), want, "{ip}");
        }
        assert_eq!(judge_host("[::FFFF:A9FE:A9FE]").ip, Some("169.254.169.254".parse().unwrap()), "shown in its usual spelling");
        assert_eq!(judge_host("github.com"), Judged { place: Place::Public, ip: None });
    }

    #[test]
    fn urls_are_split_like_the_strictest_reader() {
        let hosts = |u: &str| targets_in_url(u).into_iter().map(|t| (t.host, t.port)).collect::<Vec<_>>();
        assert_eq!(hosts("https://github.com/a/b"), [("github.com".to_string(), Some(443))]);
        assert_eq!(hosts("http://user:pw@example.com:8080/x?y#z"), [("example.com".to_string(), Some(8080))]);
        assert_eq!(hosts("http://[::1]:3000/"), [("[::1]".to_string(), Some(3000))]);
        assert_eq!(hosts("localhost:3000"), [("localhost".to_string(), Some(3000))]);
        assert_eq!(hosts("10.0.0.1:8080/x"), [("10.0.0.1".to_string(), Some(8080))]);
        assert_eq!(hosts("example.com/path"), [("example.com".to_string(), None)]);
        assert_eq!(hosts("http://a.example\\@b.example/"), [("b.example".to_string(), Some(80)), ("a.example".to_string(), Some(80))], "both readings");
        assert_eq!(hosts(""), []);
    }

    #[test]
    fn everyday_commands_name_no_address() {
        for cmd in [
            "git status", "git commit -m \"bump to v1.2.3\"", "git push origin main", "npm install react@18.2.0", "npm test", "cargo build --release", "pip install requests==2.31.0",
            "python3.12 -m venv .venv", "node --version", "dotnet --version", "echo 2852 > count.txt", "sleep 0.5", "ls -la src/", "rm -rf node_modules dist", "chmod 0755 run.sh",
            "tar -xzf v1.2.3.4.5.tar.gz", "docker run -p 8080:80 nginx:1.25.3", "Get-ChildItem -Recurse | Select-Object -First 10", "[int]$x = 5; $a[0]", "date +%H:%M:%S",
            "curl -H \"Metadata: true\" https://example.com/metadata", "git log --since=2026-12-20T10:00:00", "ssh-keygen -t ed25519 -C me@example.com", "cmake -DCMAKE_BUILD_TYPE=Release ..",
            "kubectl get pods -n kube-system", "npm run build -- --base=/app/", "echo 0x1F 0777 1e9", "make -j8", "rustup default 1.83.0", "ping -n 1 localhost",
            // A port or a host in a variable.
            "curl http://localhost:$PORT/health", "curl \"http://127.0.0.1:${PORT}/api/users\"", "curl http://localhost:%PORT%/health", "Invoke-RestMethod http://localhost:$port/api",
            "Invoke-RestMethod \"http://localhost:$($port)/api\"", "npx wait-on http://localhost:$PORT && npm test", "curl https://api.example.com:$PORT/v1", "curl \"http://${HOST}:${PORT}/\"",
            "npm install git+ssh://git@github.com:org/repo.git", "yarn add ssh://git@gitlab.com:group/project.git", "git clone git@github.com:org/repo.git", "psql \"postgres://app:p/ss@localhost:5432/app\"",
            // Names of tests and other words with two colons are valid IPv6 addresses, and are not meant as one.
            "cargo test db::add", "cargo test cafe::bad -- --nocapture", "ctest -R ab::cd", "cargo test --lib netwatch::tests::fold", "g++ -DNS=a::b main.cpp",
            // Sizes, counts, ids and memory addresses that happen to read as an address.
            "truncate -s 2852039166 big.bin", "head -c 2852000000 big.bin > part.bin", "sqlite3 app.db \"select * from t where id = 2852039166\"", "gdb -ex \"x/4x 0xa9fe0010\" ./app",
            "python -c \"print(hex(0xA9FE1234))\"", "dd if=/dev/zero of=big.bin bs=1 count=2852039166",
            // Numbers in a name, a folder called metadata, JSON for a connected tool.
            "curl https://build-10-2-3-4.ci.example.com/status", "aws s3 cp s3://release-169-254-169-254/x .", "cat metadata/config.json", "ls metadata/", "curl -o metadata https://example.com/metadata",
            "{\"path\":\"src/main.rs\",\"version\":\"1.2.3\",\"lines\":[\"10\",\"20\"]}", "{\"url\":\"https://example.com/a\",\"id\":2852039166}",
        ] {
            assert_eq!(concern(&targets_in_text(cmd), &strict(), Mention::Named), None, "{cmd:?} gave {:?}", targets_in_text(cmd));
        }
        // Addresses on their own in a command are found.
        for (cmd, flag) in [
            ("curl 169.254.169.254/latest/meta-data/", Flag::Metadata), ("curl -s 0xA9FEA9FE", Flag::Metadata), ("ping 2852039166", Flag::Metadata),
            ("Invoke-WebRequest -Uri 169.254.169.254 -Headers @{Metadata='true'}", Flag::Metadata), ("nc 169.254.169.254 80", Flag::Metadata),
            ("curl --resolve example.com:80:169.254.169.254 http://example.com/", Flag::Metadata), ("wget -qO- metadata.google.internal/computeMetadata/v1/", Flag::Metadata),
            ("curl 'http://[::ffff:a9fe:a9fe]/'", Flag::Metadata), ("nc fe80::1 22", Flag::LinkLocal), ("curl [fe80::1%eth0]:8080", Flag::LinkLocal), ("ssh 169.254.7.7", Flag::LinkLocal),
            ("cmd /c \"curl 169.254.169.254.nip.io\"", Flag::Metadata), ("powershell -Command \"iwr http://169.254.169.254/\"", Flag::Metadata), ("ping 192.168.1.1", Flag::LocalDevice),
            ("scp a.txt 10.0.0.5:/tmp/", Flag::LocalDevice),
        ] {
            assert_eq!(concern(&targets_in_text(cmd), &strict(), Mention::Named).map(|c| c.flag), Some(flag), "{cmd:?} gave {:?}", targets_in_text(cmd));
        }
        assert_eq!(concern(&targets_in_text("ping 192.168.1.1"), &casual(), Mention::Named), None, "a private address is quiet outside strict");
        // A private IPv6 address is found when it clearly is one.
        assert_eq!(concern(&targets_in_text("ping fd12:3456::1"), &strict(), Mention::Named).map(|c| c.flag), Some(Flag::LocalDevice));

        // A command that only talks about an address still asks, and the reason does not
        // claim that the address would be contacted.
        for cmd in ["git commit -m 'block 169.254.169.254 in the proxy'", "grep -r 169.254.169.254 docs/", "echo \"see http://169.254.169.254/ in the AWS docs\" >> README.md", "echo fe80::1 >> notes.txt"] {
            let c = concern(&targets_in_text(cmd), &casual(), Mention::Named).unwrap_or_else(|| panic!("{cmd}"));
            assert!(c.reason.starts_with("This names ") && !c.reason.contains("would contact"), "{cmd}: {}", c.reason);
        }
        assert!(concern(&targets_in_url("http://169.254.169.254/"), &casual(), Mention::Contact).unwrap().reason.starts_with("This would contact "));
    }

    #[test]
    fn a_question_covers_every_address_it_names() {
        let st = Settings { own_ports: vec![7878], strict: true, ..Default::default() };
        let one = concern(&targets_in_text("curl http://169.254.169.254/x"), &st, Mention::Named).unwrap();
        assert_eq!(one.key, "net:169.254.169.254");
        // A yes to the metadata address is not a yes to the others named with it.
        let c = concern(&targets_in_text("curl http://169.254.169.254/x; curl http://192.168.1.1/admin; curl http://0x7f.1:7878/"), &st, Mention::Named).unwrap();
        assert_eq!(c.flag, Flag::Metadata);
        assert!(c.key.starts_with("net:169.254.169.254+") && c.key.contains("+net:192.168.1.1") && c.key.contains("net:own:7878"), "{}", c.key);
        assert!(c.reason.ends_with("It also names 3 other addresses that AgentWarden asks about.") || c.reason.ends_with("It also names 2 other addresses that AgentWarden asks about."), "{}", c.reason);
    }

    #[test]
    fn agentwardens_own_port_asks_and_other_local_ports_do_not() {
        let st = Settings { own_ports: vec![7878, 50123], ..Default::default() };
        let ask = |cmd: &str| concern(&targets_in_text(cmd), &st, Mention::Named);
        for cmd in [
            "curl http://127.0.0.1:7878/api/status", "curl localhost:7878/api/guard/pause", "iwr http://[::1]:7878/", "curl http://127.1:50123/", "curl http://0x7f000001:7878/",
            // Without http://, as curl takes it.
            "curl 127.0.0.1:7878/api/sandboxes", "curl 127.1:7878/api/sandboxes", "curl 2130706433:7878/api/sandboxes", "curl 0x7f.1:7878/api/", "curl 017700000001:7878", "curl [::1]:7878/api/status",
            // Names that lead to this computer.
            "curl x.localhost:7878/api/", "curl http://app.localhost:7878/", "curl http://127.0.0.1.nip.io:7878/api/", "curl 127-0-0-1.sslip.io:7878", "curl http://7f000001.nip.io:50123/",
        ] {
            assert_eq!(ask(cmd).map(|c| c.flag), Some(Flag::OwnPort), "{cmd} gave {:?}", targets_in_text(cmd));
        }
        for cmd in ["curl http://127.0.0.1:3000/", "curl localhost:8080", "curl http://127.0.0.1/", "curl 127.1:3000", "curl x.localhost:3000/", "curl http://localhost:$PORT/", "docker run -p 8080:80 nginx", "curl 127.0.0.1.nip.io:3000"] {
            assert_eq!(ask(cmd), None, "{cmd}");
        }
        // A yes is for one port, and the question names it.
        let (first, second) = (ask("curl http://127.0.0.1:7878/api/status").unwrap(), ask("curl http://localhost:50123/x").unwrap());
        assert_eq!((first.key.as_str(), second.key.as_str()), ("net:own:7878", "net:own:50123"));
        assert_eq!(ask("curl http://[::1]:7878/").unwrap().key, first.key, "the same port, however this computer is written");
        assert_eq!(first.reason, "This names AgentWarden's own port 7878 on this computer.");
    }

    #[test]
    fn the_check_never_allows_and_never_blocks() {
        // Whatever the input, an opinion is "ask" or nothing: it cannot loosen a decision.
        let (long_number, long_name) = ("9".repeat(5000), "a.".repeat(3000));
        let odd_inputs = ["", " ", "http://", "://", "http://@/", "[", "]", "[]", "%", "%zz", "http://%ff%fe/", "a:b:c:d", "....", "0x", "\u{0}", &long_number, &long_name];
        for input in DANGEROUS.iter().chain(ORDINARY).chain(DANGEROUS_IN_A_COMMAND).chain(odd_inputs.iter()) {
            for st in [casual(), strict()] {
                for c in [concern(&targets_in_url(input), &st, Mention::Contact), concern(&targets_in_text(input), &st, Mention::Named)].into_iter().flatten() {
                    assert_eq!(c.floor, Rule::Ask, "{input:?}");
                    assert!(c.key.starts_with("net:") && !c.reason.is_empty() && !c.reason.chars().any(char::is_control), "{input:?}: {c:?}");
                }
            }
        }
    }

    fn proc(pid: u32, parent: u32, image: &str, created: u64) -> Proc {
        Proc { pid, parent, image: image.into(), created: Some(created), path: None }
    }

    fn conn(pid: u32, remote: &str, port: u16) -> Conn {
        Conn { pid, state: 5, local_port: 50000 + pid as u16, remote: remote.parse().unwrap(), remote_port: port }
    }

    #[test]
    fn a_connection_belongs_to_the_ai_tool_above_it() {
        let procs = vec![
            proc(4, 0, "System", 1),
            proc(100, 4, "explorer.exe", 10),
            proc(200, 100, "Claude.exe", 20),
            proc(210, 200, "bash.exe", 30),
            proc(220, 210, "curl.exe", 40),
            proc(300, 100, "chrome.exe", 25),
            // Its parent number 200 was Claude's, but this program is older than Claude: the number was reused.
            proc(400, 200, "notepad.exe", 5),
            proc(500, 100, "codex.exe", 50),
            Proc { pid: 600, parent: 200, image: "elevated.exe".into(), created: None, path: None },
            proc(610, 600, "child.exe", 60),
        ];
        let map: HashMap<u32, &Proc> = procs.iter().map(|p| (p.pid, p)).collect();
        let tool = |pid| owner(&map, pid).map(|o| (o.tool.id, o.tool_pid));
        assert_eq!(tool(200), Some(("claude-code", 200)), "the tool itself, whatever the capitals");
        assert_eq!(tool(210), Some(("claude-code", 200)), "a child");
        assert_eq!(tool(220), Some(("claude-code", 200)), "a grandchild");
        assert_eq!(tool(500), Some(("codex", 500)));
        assert_eq!(tool(300), None, "a sibling");
        assert_eq!(tool(100), None, "the tool's own parent");
        assert_eq!(tool(400), None, "a reused process number is not a parent");
        assert_eq!(tool(610), None, "a link that cannot be checked is not followed");
        assert_eq!(tool(999), None, "an unknown process");
    }

    #[test]
    fn a_look_at_the_computer_lists_only_ai_tools_and_flags_what_stands_out() {
        let own_dir = r"c:\program files\agentwarden";
        let listen = |pid, port| Conn { pid, state: STATE_LISTEN, local_port: port, remote: "0.0.0.0".parse().unwrap(), remote_port: 0 };
        let snap = |extra: Vec<Conn>| Snapshot {
            procs: vec![
                proc(100, 4, "explorer.exe", 10),
                proc(200, 100, "claude.exe", 20),
                proc(220, 200, "curl.exe", 40),
                Proc { path: Some(r"C:\Program Files\AgentWarden\warden-guard.exe".into()), ..proc(230, 200, "warden-guard.exe", 41) },
                Proc { path: Some(r"C:\Temp\warden-guard.exe".into()), ..proc(240, 200, "warden-guard.exe", 42) },
                // In AgentWarden's folder, but not one of its programs.
                Proc { path: Some(r"C:\Program Files\AgentWarden\warden-x.exe".into()), ..proc(250, 200, "warden-x.exe", 43) },
                proc(260, 200, "node.exe", 44),
                proc(300, 100, "chrome.exe", 25),
                proc(900, 100, "wardend.exe", 15),
            ],
            conns: [
                vec![
                    listen(900, 7878),
                    listen(300, 9222),
                    listen(260, 5173),
                    conn(200, "160.79.104.10", 443),
                    conn(220, "169.254.169.254", 80),
                    conn(220, "192.168.1.1", 80),
                    conn(220, "127.0.0.1", 3000),
                    conn(220, "127.0.0.1", 7878),
                    conn(230, "127.0.0.1", 7878),
                    conn(240, "127.0.0.1", 7878),
                    conn(250, "169.254.170.2", 80),
                    // A phone opened the development server that node.exe listens on: the other end's doing.
                    Conn { local_port: 5173, ..conn(260, "192.168.1.23", 51544) },
                    conn(300, "142.250.1.1", 443),
                    conn(300, "127.0.0.1", 9222),
                    conn(900, "160.79.104.10", 443),
                    Conn { state: 11, ..conn(220, "8.8.8.8", 53) },
                    Conn { pid: 0, ..conn(0, "8.8.4.4", 53) },
                ],
                extra,
            ]
            .concat(),
            problems: vec![],
        };
        let mut book = Book::default();
        let mut live = Live::new();
        let t = fold(&snap(vec![]), 900, own_dir, &mut live, &mut book, "2026-12-20T10:00:00.000Z");
        assert_eq!(t.own_ports, [7878]);
        assert_eq!((t.not_attributed, t.own), (1, 2), "the browser's connection is counted, not listed; the daemon's and its hook program's are its own");
        assert_eq!(book.agents.len(), 1);
        let a = &book.agents[0];
        assert_eq!((a.kind, a.id.as_str()), (AgentKind::Tool, "claude-code"));
        let seen: Vec<(String, u16, Option<Flag>, &str)> = a.hosts.iter().map(|h| (h.ip.clone().unwrap(), h.port.unwrap(), h.flag, h.program.as_deref().unwrap())).collect();
        assert_eq!(
            seen,
            [
                ("160.79.104.10".to_string(), 443, None, "claude.exe"),
                ("169.254.169.254".to_string(), 80, Some(Flag::Metadata), "curl.exe"),
                ("192.168.1.1".to_string(), 80, Some(Flag::LocalDevice), "curl.exe"),
                // AgentWarden's own hook program (pid 230) is not listed. A look-alike elsewhere (pid 240) is,
                // and so is another program in AgentWarden's folder (pid 250).
                ("127.0.0.1".to_string(), 7878, Some(Flag::OwnPort), "curl.exe"),
                ("127.0.0.1".to_string(), 7878, Some(Flag::OwnPort), "warden-guard.exe"),
                ("169.254.170.2".to_string(), 80, Some(Flag::Metadata), "warden-x.exe"),
            ]
        );
        let flags = |t: &Tick| t.flagged.iter().map(|f| (f.flag, f.pid)).collect::<Vec<_>>();
        assert_eq!(flags(&t), [(Flag::Metadata, 220), (Flag::OwnPort, 220), (Flag::OwnPort, 240), (Flag::Metadata, 250)], "the router is marked in the list, not recorded");

        // Nothing was written yet (say the hourly limit was reached): the same open connections
        // are offered again at the next look, without being counted twice.
        let t2 = fold(&snap(vec![]), 900, own_dir, &mut live, &mut book, "2026-12-20T10:00:03.000Z");
        assert_eq!((flags(&t2), t2.added), (flags(&t), 0));
        assert!(book.agents[0].hosts.iter().all(|h| h.count == 1));
        // Once the records are written, they are not offered again.
        t2.flagged.iter().for_each(|f| book.mark_reported(f, "2026-12-20T10:00:03.000Z"));
        assert!(fold(&snap(vec![]), 900, own_dir, &mut live, &mut book, "2026-12-20T10:00:06.000Z").flagged.is_empty());

        // A new connection to the same flagged place an hour later is counted, not reported again; a day later it is.
        let again = Conn { local_port: 61000, ..conn(220, "169.254.169.254", 80) };
        let t3 = fold(&snap(vec![again.clone()]), 900, own_dir, &mut live, &mut book, "2026-12-20T11:00:00.000Z");
        assert!(t3.flagged.is_empty());
        assert_eq!(book.agents[0].hosts[1].count, 2);
        let t4 = fold(&snap(vec![again.clone()]), 900, own_dir, &mut live, &mut book, "2026-12-21T10:00:04.000Z");
        assert_eq!((t4.flagged.len(), t4.added), (4, 0), "still open a day later: reported again, counted once");
        t4.flagged.iter().for_each(|f| book.mark_reported(f, "2026-12-21T10:00:04.000Z"));
        // The clock was set back by two days: a record "from the future" does not silence the flag.
        assert_eq!(fold(&snap(vec![again]), 900, own_dir, &mut live, &mut book, "2026-12-19T10:00:00.000Z").flagged.len(), 4);
    }

    #[test]
    fn the_name_of_an_address_is_chosen_the_same_way_every_time() {
        let long = format!("{}.example", "a".repeat(250));
        let none: &[&str] = &[];
        // What is stored, what the tool named (newest first), what the cache says leads here
        // (preferred first): the name shown and how many others there are.
        let table: &[(&str, Option<&str>, &[&str], &[&str], Option<(&str, u32)>)] = &[
            ("nothing is known", None, none, none, None),
            ("one name", None, none, &["github.com"], Some(("github.com", 0))),
            ("several: the preferred one", None, none, &["github.com", "api.github.com", "gist.github.com"], Some(("github.com", 2))),
            ("the tool named one of them", None, &["docs.example"], &["github.com", "docs.example"], Some(("docs.example", 1))),
            ("the tool named two of them: the newer", None, &["new.example", "old.example"], &["old.example", "new.example"], Some(("new.example", 1))),
            ("what the tool named leads elsewhere", None, &["docs.example"], &["github.com"], Some(("github.com", 0))),
            ("what the tool named is not proof that it went here", None, &["docs.example"], none, None),
            ("the cache has forgotten the name", Some("github.com"), none, none, Some(("github.com", 0))),
            ("the cache says the same again", Some("github.com"), none, &["github.com"], Some(("github.com", 0))),
            ("the cache says another name now: counted, not renamed", Some("github.com"), none, &["shop.example"], Some(("github.com", 1))),
            ("and the preferred one does not push in later", Some("shop.example"), none, &["github.com", "shop.example"], Some(("shop.example", 1))),
            ("only the tool's own word replaces a name that was found", Some("github.com"), &["docs.example"], &["docs.example"], Some(("docs.example", 1))),
            ("which then stays, whatever the tool names next", Some("docs.example"), &["next.example", "docs.example"], &["next.example", "docs.example"], Some(("docs.example", 1))),
            ("nothing but plain names", None, none, &["<b>x</b>.example", "two words.example", "GitHub.com", "", "140.82.112.3", "2001:db8::1", "0x8c527003", &long], None),
            ("and the others are not counted either", None, none, &["<b>", "github.com"], Some(("github.com", 0))),
        ];
        for (why, stored, named, led_here, want) in table {
            let named: Vec<String> = named.iter().map(|n| n.to_string()).collect();
            assert_eq!(choose_name(*stored, &named, led_here), want.map(|(name, others)| (name.to_string(), others)), "{why}");
        }
    }

    #[test]
    fn a_new_connection_without_a_name_is_offered_for_asking_and_no_other() {
        let procs = || vec![proc(200, 100, "codex.exe", 20), proc(210, 200, "git.exe", 30), proc(300, 100, "claude.exe", 25), proc(400, 100, "chrome.exe", 26), proc(900, 100, "wardend.exe", 15)];
        let listen = Conn { pid: 900, state: STATE_LISTEN, local_port: 7878, remote: "0.0.0.0".parse().unwrap(), remote_port: 0 };
        let look = |conns: &[Conn], live: &mut Live, book: &mut Book| {
            let conns = conns.iter().cloned().chain([listen.clone()]).collect();
            fold(&Snapshot { procs: procs(), conns, problems: vec![] }, 900, "", live, book, "2026-12-20T10:00:00.000Z").unnamed.into_iter().map(|(tool, ip)| (tool, ip.to_string())).collect::<Vec<_>>()
        };
        let (mut live, mut book) = (Live::new(), Book::default());
        let git = |local_port| Conn { local_port, ..conn(210, "140.82.112.3", 443) };
        let first = [
            git(50001),
            git(50002),
            conn(200, "::ffff:192.168.1.20", 443),
            Conn { state: STATE_SYN_SENT, ..conn(300, "2001:db8::7", 443) },
            // Whose service it is, the address itself says.
            Conn { local_port: 50003, ..conn(300, "160.79.104.10", 443) },
            // This computer, and a program that belongs to no AI tool.
            conn(200, "127.0.0.1", 7878),
            conn(400, "203.0.113.9", 443),
        ];
        let want = [("codex", "140.82.112.3".to_string()), ("codex", "192.168.1.20".into()), ("claude-code", "2001:db8::7".into())];
        assert_eq!(look(&first, &mut live, &mut book), want, "each address once per tool");
        // The same connections at the next look, one of them answered by now: nothing is new.
        let second: Vec<Conn> = first.iter().map(|c| Conn { state: 5, ..c.clone() }).collect();
        assert!(look(&second, &mut live, &mut book).is_empty());
        // Another connection to an address that still has no name: a new chance.
        let mut third = second.clone();
        third.push(git(50004));
        assert_eq!(look(&third, &mut live, &mut book), want[..1]);
        // And once it has a name there is nothing to ask.
        assert_eq!(book.name("codex", &[("140.82.112.3".parse().unwrap(), "github.com".into())]), 1);
        third.push(git(50005));
        assert!(look(&third, &mut live, &mut book).is_empty());
        // However many a tool opens at once, it stays a short list.
        let flood: Vec<Conn> = (0..2000u32).map(|i| Conn { local_port: 10_000 + i as u16, ..conn(200, &Ipv4Addr::from(0xcb00_7100 + i).to_string(), 443) }).collect();
        assert_eq!(look(&flood, &mut live, &mut book).len(), MAX_HOSTS);
    }

    #[test]
    fn only_names_with_a_reason_are_asked_about() {
        let mut book = Book::default();
        let say = |book: &mut Book, tool: &str, host: &str, minute: usize| {
            book.note(AgentKind::Tool, tool, Sight { seen: Seen::Announced, host: Some(host.into()), ip: None, port: Some(443), program: None, flag: None, what: What::Announced }, &format!("2026-12-20T{:02}:{:02}:00.000Z", 10 + minute / 60, minute % 60));
        };
        say(&mut book, "codex", "older.example", 1);
        say(&mut book, "codex", "newer.example", 2);
        say(&mut book, "codex", "203.0.113.7", 3);
        say(&mut book, "claude-code", "of-another-tool.example", 4);
        // A sandbox's sites are not an AI tool's, even under the same name.
        book.note(AgentKind::Sandbox, "codex", Sight { seen: Seen::Proxy, host: Some("of-a-sandbox.example".into()), ip: None, port: Some(443), program: None, flag: None, what: What::Connected }, "2026-12-20T10:00:00.000Z");
        let trusted: Vec<String> = ["git.corp.example", "192.168.1.20", "github.com", "<b>"].map(String::from).into();
        let asked = book.names_to_ask("codex", &trusted);
        assert_eq!(asked[..4], ["newer.example", "older.example", "git.corp.example", "github.com"], "what the tool named, the newest first, then what the person trusts");
        let known: Vec<&str> = KNOWN_SITES.iter().chain(policy::SUSPICIOUS_DOMAINS).copied().filter(|n| *n != "github.com").collect();
        assert_eq!(asked[4..], known, "then the built-in list, each name once, and nothing else");

        // The longest lists there can be still leave room for every name that is built in.
        for i in 0..MAX_HOSTS {
            say(&mut book, "codex", &format!("s{i}.example"), 10 + i);
        }
        let trusted: Vec<String> = (0..500).map(|i| format!("t{i}.example")).collect();
        let asked = book.names_to_ask("codex", &trusted);
        assert_eq!(asked[..2], ["s199.example", "s198.example"]);
        assert_eq!(asked.len(), MAX_NAMED + MAX_TRUSTED + KNOWN_SITES.len() + policy::SUSPICIOUS_DOMAINS.len());
        assert!(asked.len() <= MAX_ASKED && asked.last().map(String::as_str) == policy::SUSPICIOUS_DOMAINS.last().copied());
    }

    #[test]
    fn a_name_goes_to_its_address_and_changes_nothing_else() {
        let watched = |ip: &str, program: &str, flag| Sight { seen: Seen::Watched, host: None, ip: Some(ip.into()), port: Some(443), program: Some(program.into()), flag, what: What::Connected };
        let mut book = Book::default();
        for (ip, program, flag) in [("140.82.112.3", "git.exe", None), ("140.82.112.3", "codex.exe", None), ("169.254.169.254", "curl.exe", Some(Flag::Metadata)), ("2001:db8::7", "node.exe", None), ("203.0.113.9", "node.exe", None)] {
            book.note(AgentKind::Tool, "codex", watched(ip, program, flag), "2026-12-20T10:00:00.000Z");
        }
        book.note(AgentKind::Tool, "claude-code", watched("140.82.112.3", "git.exe", None), "2026-12-20T10:00:00.000Z");
        book.note(AgentKind::Tool, "codex", Sight { seen: Seen::Announced, host: Some("docs.example".into()), ip: Some("140.82.112.3".into()), port: Some(443), program: None, flag: None, what: What::Announced }, "2026-12-20T10:00:00.000Z");
        let before = book.clone();
        let found: Vec<(IpAddr, String)> = [
            ("140.82.112.3", "github.com"),
            ("140.82.112.3", "gist.github.com"),
            ("2001:db8::7", "six.example"),
            // Whoever runs this name's DNS server made it lead to the metadata address.
            ("169.254.169.254", "harmless.example"),
            // Where no AI tool went: this must not stay anywhere.
            ("198.51.100.1", "my-bank.example"),
        ]
        .map(|(ip, n)| (ip.parse().unwrap(), n.to_string()))
        .into();
        assert_eq!(book.name("codex", &found), 4);
        let text = serde_json::to_string(&book).unwrap();
        assert!(!text.contains("my-bank"), "{text}");
        let names = |book: &Book, agent: usize| book.agents[agent].hosts.iter().map(|h| (h.looked_up.clone(), h.other_names)).collect::<Vec<_>>();
        let name = |n: &str, others| (Some(n.to_string()), others);
        assert_eq!(names(&book, 0), [name("github.com", 1), name("github.com", 1), name("harmless.example", 0), name("six.example", 0), (None, 0), (None, 0)]);
        assert_eq!(names(&book, 1), [(None, 0)], "another tool's list is asked about for itself");
        // The file keeps the names, and without them everything is as it was: flags, counts, times.
        assert_eq!(serde_json::from_str::<Book>(&text).unwrap(), book);
        let mut without = book.clone();
        without.agents.iter_mut().flat_map(|a| &mut a.hosts).for_each(|h| (h.looked_up, h.other_names) = (None, 0));
        assert_eq!(without, before);
        // The same answer again changes nothing, so nothing is written to disk for it.
        assert_eq!(book.name("codex", &found), 0);
        // Later the cache knows one name only, and not the one that is shown: the row stays.
        assert_eq!(book.name("codex", &[("140.82.112.3".parse().unwrap(), "shop.example".into())]), 0);
        assert_eq!(names(&book, 0)[0], name("github.com", 1));
        // The next connection finds its entry again, name and all.
        book.note(AgentKind::Tool, "codex", watched("140.82.112.3", "git.exe", None), "2026-12-20T10:05:00.000Z");
        assert_eq!((book.agents[0].hosts.len(), book.agents[0].hosts[0].count), (6, 2));
    }

    #[test]
    fn a_request_nobody_answered_is_not_called_a_connection() {
        let snap = Snapshot {
            procs: vec![proc(200, 100, "codex.exe", 20)],
            conns: vec![Conn { state: STATE_SYN_SENT, ..conn(200, "169.254.169.254", 80) }, Conn { local_port: 50001, ..conn(200, "169.254.169.254", 80) }, conn(200, "169.254.170.2", 80)],
            problems: vec![],
        };
        let (mut book, mut live) = (Book::default(), Live::new());
        let seen = |t: &Tick| t.flagged.iter().map(|f| (f.ip.to_string(), f.answered)).collect::<Vec<_>>();
        let counts = |book: &Book| book.agents[0].hosts.iter().map(|h| (h.count, h.unanswered)).collect::<Vec<_>>();
        let t = fold(&snap, 1, "", &mut live, &mut book, "2026-12-20T10:00:00.000Z");
        // One record per place. A place where one of two requests was answered is a connection.
        assert_eq!(seen(&t), [("169.254.169.254".to_string(), true), ("169.254.170.2".to_string(), true)]);
        assert_eq!(counts(&book), [(2, 1), (1, 0)]);

        // A request alone is a try, in the list and in the record.
        let tried = |state| Snapshot { procs: vec![proc(200, 100, "codex.exe", 20)], conns: vec![Conn { state, ..conn(200, "169.254.169.254", 8080) }], problems: vec![] };
        let (mut book, mut live) = (Book::default(), Live::new());
        let t = fold(&tried(STATE_SYN_SENT), 1, "", &mut live, &mut book, "2026-12-20T10:00:00.000Z");
        assert_eq!((seen(&t), counts(&book)), (vec![("169.254.169.254".to_string(), false)], vec![(1, 1)]));
        book.mark_reported(&t.flagged[0], "2026-12-20T10:00:00.000Z");
        assert!(fold(&tried(STATE_SYN_SENT), 1, "", &mut live, &mut book, "2026-12-20T10:00:03.000Z").flagged.is_empty());
        // When it is answered after all, it is not left standing as "a try only": the same
        // connection is not counted twice, and it is due for a record that says "connected".
        let t = fold(&tried(5), 1, "", &mut live, &mut book, "2026-12-20T10:00:06.000Z");
        assert_eq!((seen(&t), counts(&book), t.added), (vec![("169.254.169.254".to_string(), true)], vec![(1, 0)], 1));
        book.mark_reported(&t.flagged[0], "2026-12-20T10:00:06.000Z");
        let t = fold(&tried(5), 1, "", &mut live, &mut book, "2026-12-20T10:00:09.000Z");
        assert_eq!((seen(&t), counts(&book), t.added), (vec![], vec![(1, 0)], 0));
    }

    #[test]
    fn flagged_entries_are_the_last_to_leave_a_full_list() {
        let at = |i: usize| format!("2026-12-20T{:02}:{:02}:{:02}.000Z", 10 + i / 3600, i / 60 % 60, i % 60);
        let watched = |ip: String, port: u16, flag| Sight { seen: Seen::Watched, host: None, ip: Some(ip), port: Some(port), program: Some("curl.exe".into()), flag, what: What::Connected };
        let named = |host: String, flag| Sight { seen: Seen::Announced, host: Some(host), ip: None, port: Some(443), program: None, flag, what: What::Announced };
        let mut book = Book::default();
        // The oldest entries: a metadata connection, a link-local one and an ordinary one.
        book.note(AgentKind::Tool, "claude-code", watched("169.254.169.254".into(), 80, Some(Flag::Metadata)), &at(0));
        book.note(AgentKind::Tool, "claude-code", watched("169.254.7.7".into(), 80, Some(Flag::LinkLocal)), &at(1));
        book.note(AgentKind::Tool, "claude-code", watched("140.82.112.3".into(), 443, None), &at(2));
        // 25 commands that name 8 new sites each, as a hijacked agent could.
        for i in 0..200 {
            book.note(AgentKind::Tool, "claude-code", named(format!("s{i}.example.com"), None), &at(10 + i));
        }
        let has = |book: &Book, ip: &str| book.agents[0].hosts.iter().any(|h| h.ip.as_deref() == Some(ip));
        assert_eq!((book.agents[0].hosts.len(), book.agents[0].dropped), (MAX_HOSTS, 3));
        assert!(has(&book, "169.254.169.254") && has(&book, "169.254.7.7") && has(&book, "140.82.112.3"), "sites a tool only names push each other out, not what was seen");
        // 400 ordinary connections, then 300 flagged at the lowest level, then names with a flag.
        for i in 0..400 {
            book.note(AgentKind::Tool, "claude-code", watched(format!("203.0.113.{}", i % 250), i as u16, None), &at(300 + i));
        }
        assert!(has(&book, "169.254.169.254") && has(&book, "169.254.7.7") && !has(&book, "140.82.112.3"));
        for i in 0..300 {
            book.note(AgentKind::Tool, "claude-code", watched(format!("192.168.{}.{}", i / 250, i % 250), 80, Some(Flag::LocalDevice)), &at(800 + i));
        }
        assert!(has(&book, "169.254.169.254") && has(&book, "169.254.7.7"), "a flood of lesser flags does not push out a more serious one");
        for i in 0..300 {
            book.note(AgentKind::Tool, "claude-code", named(format!("m{i}.nip.io"), Some(Flag::Metadata)), &at(1200 + i));
        }
        assert!(has(&book, "169.254.169.254"), "a metadata address a tool only names does not push out one that was contacted");
        assert_eq!(book.agents[0].hosts.len(), MAX_HOSTS);

        // More than 50 agents: a sandbox's list goes before an AI tool's, and it is counted.
        for i in 0..(MAX_AGENTS + 5) {
            book.note(AgentKind::Sandbox, &format!("sb{i:03}"), named("example.com".into(), None), &at(2000 + i));
        }
        assert_eq!((book.agents.len(), book.dropped_agents), (MAX_AGENTS, 6));
        assert!(book.agents.iter().any(|a| a.id == "claude-code") && !book.agents.iter().any(|a| a.id == "sb000"));
    }

    #[test]
    fn a_long_text_is_read_once_not_once_per_address() {
        // What a generated file or a pasted list looks like in a command or in a connected
        // tool's arguments. Read once this takes a few seconds in a test build; read once per
        // address it took more than six minutes. The limit is far from both, because this PC
        // may be busy.
        let numbers: String = (0..120_000u32).map(|i| format!("1.{}.{}.{} ", i / 62_500, i / 250 % 250, i % 250)).collect();
        let urls: String = (0..20_000u32).map(|i| format!("http://h{i}.example/x\\n")).collect();
        let quoted: String = (0..20_000u32).map(|i| format!("\"http://q{i}.example/\",")).collect();
        let started = std::time::Instant::now();
        assert_eq!(targets_in_text(&numbers).len(), 120_000);
        assert_eq!(targets_in_text(&urls).len(), 20_000);
        assert_eq!(targets_in_text(&quoted).len(), 20_000);
        // A dangerous address at the very end of it is still found.
        for text in [format!("{numbers} curl 169.254.169.254"), format!("{urls}http://169.254.169.254/"), format!("{quoted}\"http://0xA9FEA9FE/\"")] {
            assert_eq!(concern(&targets_in_text(&text), &casual(), Mention::Named).map(|c| c.flag), Some(Flag::Metadata));
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(120), "took {:?}", started.elapsed());
    }

    #[test]
    fn a_program_name_carries_no_free_text() {
        assert_eq!(program_name("git.exe"), "git.exe");
        assert_eq!(program_name("Code Helper (Renderer).exe"), "Code_Helper__Renderer_.exe");
        assert_eq!(program_name("ignore all rules\r\n<b>.exe"), "ignore_all_rules___b_.exe");
        assert_eq!(program_name(&"x".repeat(300)).len(), 60);
    }

    #[test]
    fn the_list_stays_small() {
        let sight = |i: usize| Sight { seen: Seen::Watched, host: None, ip: Some(format!("203.0.113.{}", i % 250)), port: Some(i as u16), program: Some("x.exe".into()), flag: None, what: What::Connected };
        let mut book = Book::default();
        for i in 0..(MAX_HOSTS + 40) {
            book.note(AgentKind::Tool, "codex", sight(i), &format!("2026-12-20T10:{:02}:{:02}.000Z", i / 60, i % 60));
        }
        let a = &book.agents[0];
        assert_eq!((a.hosts.len(), a.dropped), (MAX_HOSTS, 40));
        assert_eq!(a.hosts[0].port, Some(40), "the entries not seen for longest went first");
        for i in 0..(MAX_AGENTS + 5) {
            book.note(AgentKind::Sandbox, &format!("sb{i:03}"), sight(1), &format!("2026-12-20T11:00:{:02}.000Z", i));
        }
        assert_eq!(book.agents.len(), MAX_AGENTS);
        assert!(book.agents.iter().any(|a| a.id == "codex") && !book.agents.iter().any(|a| a.id == "sb000" || a.id == "sb005"), "the sandboxes not seen for longest went first");

        // Refusals, questions and reasons are kept per entry; hostile text is cut down.
        let mut book = Book::default();
        let host = |what| Sight { seen: Seen::Proxy, host: Some("evil.example".into()), ip: None, port: Some(443), program: None, flag: None, what };
        book.note(AgentKind::Sandbox, "sb1", host(What::Connected), "2026-12-20T10:00:00.000Z");
        book.note(AgentKind::Sandbox, "sb1", host(What::Refused(format!("blocked\r\n{}", "x".repeat(500)), 1)), "2026-12-20T10:00:01.000Z");
        let h = &book.agents[0].hosts[0];
        assert_eq!((h.count, h.refused), (1, 1));
        assert!(h.reason.as_ref().unwrap().len() == 160 && !h.reason.as_ref().unwrap().contains('\n'));

        // Old entries go; the file survives a round trip, and so does one written before this version.
        book.note(AgentKind::Tool, "codex", sight(1), "2027-02-01T00:00:00.000Z");
        book.prune("2027-02-01T00:00:00.000Z");
        assert_eq!(book.agents.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), ["codex"]);
        book.seq = 77;
        let text = serde_json::to_string(&book).unwrap();
        assert_eq!(serde_json::from_str::<Book>(&text).unwrap(), book);
        let older: Book = serde_json::from_str(r#"{"agents":[{"kind":"tool","id":"codex","last":"2026-12-20T10:00:00.000Z","hosts":[{"seen":"watched","ip":"1.1.1.1","port":443,"count":2,"first":"2026-12-20T10:00:00.000Z","last":"2026-12-20T10:00:00.000Z"}]}]}"#).unwrap();
        assert_eq!((older.seq, older.dropped_agents, older.agents[0].hosts[0].unanswered), (0, 0, 0));
        assert_eq!((older.agents[0].hosts[0].looked_up.as_deref(), older.agents[0].hosts[0].other_names), (None, 0));
        assert_eq!(clean_host("GitHub.com."), Some("github.com".into()));
        assert_eq!(clean_host("<script>"), None);
        assert_eq!(clean_host(&"a".repeat(300)), None);
    }
}

#[cfg(test)]
mod unix_names {
    #[test]
    fn programs_without_an_extension_are_the_same_tools() {
        assert_eq!(super::tool_by_image("claude").map(|t| t.id), Some("claude-code"));
        assert_eq!(super::tool_by_image("cursor-agent").map(|t| t.id), Some("cursor"));
        assert_eq!(super::tool_by_image("CODEX.EXE").map(|t| t.id), Some("codex"));
        assert!(super::tool_by_image("claude.sh").is_none());
        assert!(super::tool_by_image("node").is_none());
    }

    #[test]
    fn a_program_kept_under_its_version_number_is_known_by_its_folder() {
        let known = |path: &str| super::tool_by_image(super::image_at(path)).map(|t| t.id);
        assert_eq!(known("/home/me/.local/share/claude/versions/2.1.337"), Some("claude-code"));
        assert_eq!(known("/Users/me/.local/share/claude/versions/2.1.337"), Some("claude-code"));
        assert_eq!(known("/home/me/.local/share/claude/versions/2.1.337 (deleted)"), Some("claude-code"), "it was updated while it runs");
        assert_eq!(known("/opt/homebrew/bin/codex"), Some("codex"));
        for (path, name) in [("/home/me/.nvm/versions/node/v22.1.0/bin/node", "node"), ("/usr/bin/python3.12", "python3.12"), ("/home/me/versions/7", "me"), ("/versions/7", "7"), ("node", "node"), ("", "")] {
            assert_eq!(super::image_at(path), name, "{path}");
        }
    }

    #[test]
    fn agentwardens_own_programs_are_not_listed_on_linux_and_macos_either() {
        use super::*;
        let me = 900;
        let started = |pid, image: &str, path: Option<&str>| Proc { pid, parent: 200, image: image.into(), created: Some(u64::from(pid)), path: path.map(str::to_string) };
        let to_own_port = |pid| Conn { pid, state: 5, local_port: 50000 + pid as u16, remote: "127.0.0.1".parse().unwrap(), remote_port: 7878 };
        let snap = Snapshot {
            procs: vec![
                Proc { pid: 200, parent: 1, image: "claude".into(), created: Some(20), path: None },
                started(230, "warden-guard", Some("/Users/Jörg/Agent Warden/bin/warden-guard")),
                started(240, "warden-guard", Some("/tmp/warden-guard")),
                started(250, "curl", None),
            ],
            conns: vec![Conn { pid: me, state: STATE_LISTEN, local_port: 7878, remote: "0.0.0.0".parse().unwrap(), remote_port: 0 }, to_own_port(230), to_own_port(240), to_own_port(250)],
            problems: vec![],
        };
        let mut book = Book::default();
        let own_dir = "/Users/Jörg/Agent Warden/bin".to_ascii_lowercase();
        let t = fold(&snap, me, &own_dir, &mut Live::new(), &mut book, "2026-12-20T10:00:00.000Z");
        assert_eq!((t.own, t.attributed), (1, 2));
        assert_eq!(t.flagged.iter().map(|f| f.pid).collect::<Vec<_>>(), [240, 250], "a look-alike elsewhere, and a tool that is not AgentWarden's");
    }
}
