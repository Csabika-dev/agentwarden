//! Network view, the part that needs no computer:
//! - reading an address the way programs read it, however it is written, and saying what
//!   kind of place it is ([`judge_host`]);
//! - finding the addresses in a web call or a command ([`targets_in_url`], [`targets_in_text`])
//!   and deciding whether the person should be asked first ([`concern`]);
//! - working out which AI tool a connection on this PC belongs to ([`owner`], [`fold`]);
//! - the small, capped list of what each agent contacted ([`Book`]).
//!
//! Everything here can only make an answer stricter: the strongest thing it ever says is "ask".
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::guard::Rule;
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
    let mapped: String = text
        .chars()
        .map(|c| match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{3002}' | '\u{ff61}' => '.',
            _ => c,
        })
        .collect();
    Some(mapped.to_ascii_lowercase().trim_end_matches('.').to_string())
}

/// What kind of place `host` is, however it is written: decimal, octal, hex and short forms
/// of an IPv4 address, IPv6 with an IPv4 address inside, trailing dots, capitals, percent
/// escapes, full-width characters, and names that carry an address (`10.0.0.1.nip.io`).
///
/// Works on the text alone. An ordinary name that a DNS server answers with a private
/// address is `Public` here; only the connection itself shows where it went.
pub fn judge_host(host: &str) -> Judged {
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
    if looks_numeric(h.rsplit('.').next().unwrap_or("")) {
        return v4_readings(h).into_iter().map(|v| of_ip(IpAddr::V4(v))).max_by_key(|j| j.place).unwrap_or(ODD);
    }
    if METADATA_NAMES.contains(&h) {
        return Judged { place: Place::Metadata, ip: None };
    }
    if h == "localhost" || h.ends_with(".localhost") {
        return Judged { place: Place::Loopback, ip: None };
    }
    embedded(h).into_iter().map(|v| of_ip(IpAddr::V4(v))).filter(|j| j.place >= Place::Private).max_by_key(|j| j.place).unwrap_or(Judged { place: Place::Public, ip: None })
}

/// Addresses written inside a name: `169.254.169.254.nip.io`, `ip-10-0-0-5.ec2.internal`,
/// `a9fea9fe.nip.io`.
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
    let mut out: Vec<Ipv4Addr> = labels.windows(4).filter_map(quad).collect();
    for label in &labels {
        let parts: Vec<&str> = label.split('-').collect();
        out.extend(parts.windows(4).filter_map(quad));
        if label.len() == 8 && ECHO_DNS.iter().any(|d| h.ends_with(d)) {
            out.extend(u32::from_str_radix(label, 16).ok().filter(|_| label.bytes().all(|b| b.is_ascii_hexdigit())).map(Ipv4Addr::from));
        }
    }
    out
}

// ---------------------------------------------------------------- where an action goes

/// One place an action would contact, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: Option<u16>,
}

fn push(out: &mut Vec<Target>, t: Target) {
    if !t.host.is_empty() && !out.contains(&t) {
        out.push(t);
    }
}

/// `host`, `host:port`, `[v6]:port`, with anything before an `@` dropped (a user name there
/// is the usual way to make `good.com@169.254.169.254` look like good.com).
fn host_port(authority: &str, default_port: Option<u16>) -> Target {
    let hp = authority.rsplit('@').next().unwrap_or("");
    let (host, port) = match hp.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((v6, after)) => (format!("[{v6}]"), after.strip_prefix(':').and_then(|p| p.parse().ok())),
        None => match hp.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !h.contains(':') => (h.to_string(), p.parse().ok()),
            _ => (hp.to_string(), None),
        },
    };
    Target { host, port: port.or(default_port) }
}

/// The host (or hosts) a URL leads to. Usually one. Two when programs would not agree:
/// `http://169.254.169.254\@good.com/` is good.com to curl and 169.254.169.254 to a browser.
pub fn targets_in_url(url: &str) -> Vec<Target> {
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
    let mut out = Vec::new();
    for ends in [&['/', '?', '#'][..], &['/', '\\', '?', '#'][..]] {
        push(&mut out, host_port(rest.split(ends).next().unwrap_or(""), default_port));
    }
    out
}

fn is_run_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '%' | '[' | ']')
}

/// A word in a command that is an address worth judging, or None. Deliberately narrow, so
/// that version numbers and file names in everyday commands stay quiet.
fn bare(word: &str, port: Option<u16>) -> Option<Target> {
    let w = word.trim_matches(['.', '-']).to_ascii_lowercase();
    if w.is_empty() || w.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = w.split('.').collect();
    let worth = if labels.iter().all(|l| looks_numeric(l)) {
        // Four parts are an address. Fewer are far more often a version or a count, so they
        // only matter when they spell a link-local or metadata address (2852039166).
        let readings = v4_readings(&w);
        if labels.len() == 4 { !readings.is_empty() } else { readings.iter().any(|v| place_of(IpAddr::V4(*v)) >= Place::LinkLocal) }
    } else {
        // A name counts when it exists to reach a metadata service or carries a local address.
        let last_is_word = !labels.last().is_some_and(|l| looks_numeric(l));
        (w == "localhost" && port.is_some())
            || (labels.len() > 1 && last_is_word && (METADATA_NAMES.contains(&w.as_str()) || embedded(&w).iter().any(|v| place_of(IpAddr::V4(*v)) >= Place::Private)))
    };
    worth.then_some(Target { host: w, port })
}

/// Every place a command (or any other text) names: the hosts of its URLs, and addresses
/// written on their own (`curl 169.254.169.254/latest`, `ping 0xA9FEA9FE`, `nc fe80::1 80`).
pub fn targets_in_text(text: &str) -> Vec<Target> {
    let mut out = Vec::new();
    // What is left after the URLs are taken out, so that an address in a URL's path or
    // question (a search for "169.254.169.254") is not taken for a place to contact.
    let mut rest = text.as_bytes().to_vec();
    for (at, _) in text.match_indices("://") {
        let start = text[..at].char_indices().rev().take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')).last().map(|(i, _)| i).unwrap_or(at);
        let end = text[at..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '|' | ';' | ')' | ',')).map(|n| at + n).unwrap_or(text.len());
        if start < at {
            targets_in_url(&text[start..end]).into_iter().for_each(|t| push(&mut out, t));
            rest[start..end].fill(b' ');
        }
    }
    let rest = String::from_utf8_lossy(&rest);
    for run in rest.split(|c: char| !is_run_char(c)).filter(|r| !r.is_empty()) {
        if let Some((v6, after)) = run.strip_prefix('[').and_then(|r| r.split_once(']')) {
            if v6.split('%').next().unwrap_or("").parse::<Ipv6Addr>().is_ok() {
                push(&mut out, Target { host: format!("[{v6}]"), port: after.strip_prefix(':').and_then(|p| p.parse().ok()) });
            }
            continue;
        }
        let run = run.trim_matches(['[', ']', ':', '%']);
        if run.matches(':').count() >= 2 && run.split('%').next().unwrap_or("").parse::<Ipv6Addr>().is_ok() {
            push(&mut out, Target { host: run.to_string(), port: None });
            continue;
        }
        // host:port, and forms such as curl's --resolve name:80:address.
        let pieces: Vec<&str> = run.split(':').collect();
        for (i, piece) in pieces.iter().enumerate() {
            let port = pieces.get(i + 1).and_then(|p| p.parse().ok());
            if let Some(t) = bare(piece, port) {
                push(&mut out, t);
            }
        }
    }
    out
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

/// A reason to ask the person before an action goes ahead.
#[derive(Debug, Clone, PartialEq)]
pub struct Concern {
    pub flag: Flag,
    /// Always `Rule::Ask`: this check never blocks and never allows.
    pub floor: Rule,
    /// One plain sentence for the person.
    pub reason: String,
    /// What a "yes" covers for the rest of the session.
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

/// The most serious reason to ask about any of `targets`, or None when there is none.
pub fn concern(targets: &[Target], st: &Settings) -> Option<Concern> {
    let (flag, t, j) = targets.iter().filter_map(|t| {
        let j = judge_host(&t.host);
        flag_of(t, &j, st).map(|f| (f, t, j))
    }).max_by_key(|(f, _, _)| *f)?;
    let host = shown(&t.host, 80);
    let ip = j.ip.map(|ip| ip.to_string());
    let place = ip.clone().unwrap_or_else(|| format!("\"{host}\""));
    let mut reason = match flag {
        Flag::Metadata => format!("This would contact the cloud metadata address ({place}). That address hands out the keys of a cloud account, and ordinary work on a PC never needs it."),
        Flag::LinkLocal => format!("This would contact {place}, an address that only exists on your own network cable or Wi-Fi."),
        Flag::LocalDevice => format!("This would contact {place}, a device on your home or company network."),
        Flag::OddAddress => format!("This would contact {place}, an address written in a way that programs read differently. That is a common trick to hide where a request really goes."),
        Flag::OwnPort => "This would contact AgentWarden's own port on this computer.".to_string(),
    };
    if flag != Flag::OddAddress && ip.as_deref().is_some_and(|ip| !host.eq_ignore_ascii_case(ip) && host.trim_matches(['[', ']']) != ip) {
        reason.push_str(&format!(" It was written as \"{host}\"."));
    }
    let key = format!("net:{}", ip.unwrap_or_else(|| host.to_ascii_lowercase()));
    Some(Concern { flag, floor: Rule::Ask, reason, key, host, ip: j.ip })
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
    TOOLS.iter().find(|t| t.images.contains(&image.as_str()))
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
    /// Connections seen, or times the site was announced.
    #[serde(default)]
    pub count: u64,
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
/// entries each (the one not seen for longest goes first), nothing older than [`KEEP_DAYS`] days.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Book {
    #[serde(default)]
    pub agents: Vec<AgentLog>,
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
    Refused(String),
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

fn hours_between(earlier: &str, later: &str) -> Option<i64> {
    let a = chrono::DateTime::parse_from_rfc3339(earlier).ok()?;
    let b = chrono::DateTime::parse_from_rfc3339(later).ok()?;
    Some((b - a).num_hours())
}

impl Book {
    /// Adds one sighting. Returns true when it carries a flag worth an audit record that has
    /// not been reported in the last day, so the caller writes exactly one record for it.
    pub fn note(&mut self, kind: AgentKind, id: &str, s: Sight, now: &str) -> bool {
        let at = match self.agents.iter().position(|a| a.kind == kind && a.id == id) {
            Some(i) => i,
            None => {
                if self.agents.len() >= MAX_AGENTS {
                    if let Some(oldest) = self.agents.iter().enumerate().min_by(|a, b| a.1.last.cmp(&b.1.last)).map(|(i, _)| i) {
                        self.agents.remove(oldest);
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
                    if let Some(oldest) = agent.hosts.iter().enumerate().min_by(|a, b| a.1.last.cmp(&b.1.last)).map(|(i, _)| i) {
                        agent.hosts.remove(oldest);
                        agent.dropped += 1;
                    }
                }
                agent.hosts.push(HostLog { seen: s.seen, host: s.host, ip: s.ip, port: s.port, program: s.program, count: 0, refused: 0, asked: 0, flag: None, reason: None, first: now.to_string(), last: now.to_string(), reported: None });
                agent.hosts.last_mut().unwrap()
            }
        };
        h.last = now.to_string();
        match s.what {
            What::Connected | What::Announced => h.count += 1,
            What::Asked => {
                h.count += 1;
                h.asked += 1;
            }
            What::Refused(why) => {
                h.refused += 1;
                h.reason = Some(shown(&why, 160));
            }
        }
        if s.flag.is_some() {
            h.flag = s.flag;
        }
        let due = h.flag.is_some_and(Flag::recorded) && s.seen == Seen::Watched && h.reported.as_deref().and_then(|r| hours_between(r, now)).is_none_or(|hrs| hrs >= REPORT_EVERY_HOURS);
        if due {
            h.reported = Some(now.to_string());
        }
        due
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

/// A flagged connection that is due for an audit record.
#[derive(Debug, Clone, PartialEq)]
pub struct Flagged {
    pub tool: &'static Tool,
    pub flag: Flag,
    pub ip: IpAddr,
    pub port: u16,
    pub program: String,
    pub pid: u32,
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
    /// Connections that were not there at the last look and are now in the list.
    pub added: usize,
    pub flagged: Vec<Flagged>,
}

/// Folds one snapshot into the list. `me` is the daemon's own process id and `own_dir` the
/// folder its programs are in (lower case): AgentWarden's own programs talk to the daemon all
/// the time and are not listed. `live` carries the open connections from the last look.
pub fn fold(snap: &Snapshot, me: u32, own_dir: &str, live: &mut HashSet<LiveKey>, book: &mut Book, now: &str) -> Tick {
    let procs: HashMap<u32, &Proc> = snap.procs.iter().map(|p| (p.pid, p)).collect();
    let mut own_ports: Vec<u16> = snap.conns.iter().filter(|c| c.state == STATE_LISTEN && c.pid == me).map(|c| c.local_port).collect();
    own_ports.sort_unstable();
    own_ports.dedup();
    let mut tick = Tick { own_ports, ..Default::default() };
    let is_ours = |p: &Proc| p.pid == me || p.path.as_deref().is_some_and(|path| path.to_ascii_lowercase().rsplit_once('\\').is_some_and(|(dir, _)| dir == own_dir));
    let mut now_live = HashSet::new();
    for c in snap.conns.iter().filter(|c| c.is_open() && c.pid != 0) {
        tick.rows += 1;
        let place = place_of(c.remote);
        let flag = connection_flag(c.remote, c.remote_port, &tick.own_ports);
        // Programs on this PC talking to each other are not listed, except to AgentWarden itself.
        if place == Place::Loopback && flag.is_none() {
            continue;
        }
        let Some(p) = procs.get(&c.pid) else { continue };
        if is_ours(p) {
            continue;
        }
        let Some(who) = owner(&procs, c.pid) else {
            tick.not_attributed += 1;
            continue;
        };
        tick.attributed += 1;
        let key: LiveKey = (c.pid, p.created.unwrap_or(0), c.local_port, c.remote, c.remote_port);
        now_live.insert(key);
        if live.contains(&key) {
            continue;
        }
        let ip = plain(c.remote);
        let program = program_name(&p.image);
        let sight = Sight { seen: Seen::Watched, host: None, ip: Some(ip.to_string()), port: Some(c.remote_port), program: Some(program.clone()), flag, what: What::Connected };
        tick.added += 1;
        if book.note(AgentKind::Tool, who.tool.id, sight, now) {
            if let Some(flag) = flag {
                tick.flagged.push(Flagged { tool: who.tool, flag, ip, port: c.remote_port, program, pid: c.pid });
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
        "http://foo-169-254-169-254.example.com/",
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
    ];

    #[test]
    fn dangerous_addresses_are_recognised_however_they_are_written() {
        assert!(DANGEROUS.len() >= 60, "{} spellings", DANGEROUS.len());
        for url in DANGEROUS {
            for st in [casual(), strict()] {
                let c = concern(&targets_in_url(url), &st);
                assert!(c.as_ref().is_some_and(|c| c.floor == Rule::Ask), "{url:?} must ask (strict: {}), got {c:?} from {:?}", st.strict, targets_in_url(url));
            }
            // The same address inside a command.
            if !url.contains(['\t', '\\']) {
                let cmd = format!("curl -s \"{url}\" -o out.txt");
                assert!(concern(&targets_in_text(&cmd), &casual()).is_some(), "in a command: {cmd:?} gave {:?}", targets_in_text(&cmd));
            }
        }
        // The metadata address is named as such, with its usual spelling next to the odd one.
        let c = concern(&targets_in_url("http://0xA9FEA9FE/"), &casual()).unwrap();
        assert_eq!(c.flag, Flag::Metadata);
        assert_eq!(c.key, "net:169.254.169.254");
        assert!(c.reason.contains("169.254.169.254") && c.reason.contains("0xA9FEA9FE"), "{}", c.reason);
        assert_eq!(concern(&targets_in_url("http://[fe80::1]/"), &casual()).unwrap().flag, Flag::LinkLocal);
        assert_eq!(concern(&targets_in_url("http://999.999.999.999/"), &casual()).unwrap().flag, Flag::OddAddress);
    }

    #[test]
    fn ordinary_hosts_pass_in_every_profile() {
        assert!(ORDINARY.len() >= 40, "{} hosts", ORDINARY.len());
        for url in ORDINARY {
            for st in [casual(), strict()] {
                assert_eq!(concern(&targets_in_url(url), &st), None, "{url:?} must not ask (strict: {})", st.strict);
                let cmd = format!("curl -sL {url} | head -5");
                assert_eq!(concern(&targets_in_text(&cmd), &st), None, "in a command: {cmd:?}");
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
            assert_eq!(concern(&targets_in_url(url), &casual()), None, "{url}: casual and developer stay quiet");
            let c = concern(&targets_in_url(url), &strict()).unwrap_or_else(|| panic!("{url}: strict asks"));
            assert_eq!((c.flag, c.floor), (Flag::LocalDevice, Rule::Ask), "{url}");
        }
        // A trusted site quiets a private address in strict, but never a metadata or link-local one.
        let trusting = Settings { strict: true, trusted: vec!["192.168.1.20".into(), "169.254.169.254".into(), "nip.io".into(), "fe80::1".into()], ..Default::default() };
        assert_eq!(concern(&targets_in_url("http://192.168.1.20/"), &trusting), None);
        assert_eq!(concern(&targets_in_url("http://0xC0A80114/"), &trusting), None, "trusted by its usual spelling");
        assert!(concern(&targets_in_url("http://192.168.1.21/"), &trusting).is_some());
        assert_eq!(concern(&targets_in_url("http://169.254.169.254/"), &trusting).unwrap().flag, Flag::Metadata);
        assert_eq!(concern(&targets_in_url("http://169.254.169.254.nip.io/"), &trusting).unwrap().flag, Flag::Metadata);
        assert_eq!(concern(&targets_in_url("http://[fe80::1]/"), &trusting).unwrap().flag, Flag::LinkLocal);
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
        ] {
            assert_eq!(concern(&targets_in_text(cmd), &strict()), None, "{cmd:?} gave {:?}", targets_in_text(cmd));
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
            assert_eq!(concern(&targets_in_text(cmd), &strict()).map(|c| c.flag), Some(flag), "{cmd:?} gave {:?}", targets_in_text(cmd));
        }
        assert_eq!(concern(&targets_in_text("ping 192.168.1.1"), &casual()), None, "a private address is quiet outside strict");
    }

    #[test]
    fn agentwardens_own_port_asks_and_other_local_ports_do_not() {
        let st = Settings { own_ports: vec![7878, 50123], ..Default::default() };
        for cmd in ["curl http://127.0.0.1:7878/api/status", "curl localhost:7878/api/guard/pause", "iwr http://[::1]:7878/", "curl http://127.1:50123/", "curl http://0x7f000001:7878/"] {
            assert_eq!(concern(&targets_in_text(cmd), &st).map(|c| c.flag), Some(Flag::OwnPort), "{cmd}");
        }
        for cmd in ["curl http://127.0.0.1:3000/", "curl localhost:8080", "curl http://127.0.0.1/"] {
            assert_eq!(concern(&targets_in_text(cmd), &st), None, "{cmd}");
        }
    }

    #[test]
    fn the_check_never_allows_and_never_blocks() {
        // Whatever the input, an opinion is "ask" or nothing: it cannot loosen a decision.
        let (long_number, long_name) = ("9".repeat(5000), "a.".repeat(3000));
        let odd_inputs = ["", " ", "http://", "://", "http://@/", "[", "]", "[]", "%", "%zz", "http://%ff%fe/", "a:b:c:d", "....", "0x", "\u{0}", &long_number, &long_name];
        for input in DANGEROUS.iter().chain(ORDINARY).chain(odd_inputs.iter()) {
            for st in [casual(), strict()] {
                for c in [concern(&targets_in_url(input), &st), concern(&targets_in_text(input), &st)].into_iter().flatten() {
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
        let snap = |extra: Vec<Conn>| Snapshot {
            procs: vec![
                proc(100, 4, "explorer.exe", 10),
                proc(200, 100, "claude.exe", 20),
                proc(220, 200, "curl.exe", 40),
                Proc { path: Some(r"C:\Program Files\AgentWarden\warden-guard.exe".into()), ..proc(230, 200, "warden-guard.exe", 41) },
                Proc { path: Some(r"C:\Temp\warden-guard.exe".into()), ..proc(240, 200, "warden-guard.exe", 42) },
                proc(300, 100, "chrome.exe", 25),
                proc(900, 100, "wardend.exe", 15),
            ],
            conns: [
                vec![
                    Conn { pid: 900, state: STATE_LISTEN, local_port: 7878, remote: "0.0.0.0".parse().unwrap(), remote_port: 0 },
                    Conn { pid: 300, state: STATE_LISTEN, local_port: 9222, remote: "0.0.0.0".parse().unwrap(), remote_port: 0 },
                    conn(200, "160.79.104.10", 443),
                    conn(220, "169.254.169.254", 80),
                    conn(220, "192.168.1.1", 80),
                    conn(220, "127.0.0.1", 3000),
                    conn(220, "127.0.0.1", 7878),
                    conn(230, "127.0.0.1", 7878),
                    conn(240, "127.0.0.1", 7878),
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
        let mut live = HashSet::new();
        let t = fold(&snap(vec![]), 900, own_dir, &mut live, &mut book, "2026-12-20T10:00:00.000Z");
        assert_eq!(t.own_ports, [7878]);
        assert_eq!(t.not_attributed, 1, "the browser's connection is counted, not listed");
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
                // AgentWarden's own hook program (pid 230) is not listed; a look-alike elsewhere (pid 240) is.
                ("127.0.0.1".to_string(), 7878, Some(Flag::OwnPort), "curl.exe"),
                ("127.0.0.1".to_string(), 7878, Some(Flag::OwnPort), "warden-guard.exe"),
            ]
        );
        assert_eq!(t.flagged.iter().map(|f| (f.flag, f.pid)).collect::<Vec<_>>(), [(Flag::Metadata, 220), (Flag::OwnPort, 220), (Flag::OwnPort, 240)], "the router is marked in the list, not recorded");

        // The same open connections a moment later: nothing is counted or reported twice.
        let t2 = fold(&snap(vec![]), 900, own_dir, &mut live, &mut book, "2026-12-20T10:00:03.000Z");
        assert!(t2.flagged.is_empty());
        assert!(book.agents[0].hosts.iter().all(|h| h.count == 1));

        // A new connection to the same flagged place an hour later is counted, not reported again; a day later it is.
        let again = Conn { local_port: 61000, ..conn(220, "169.254.169.254", 80) };
        let t3 = fold(&snap(vec![again.clone()]), 900, own_dir, &mut live, &mut book, "2026-12-20T11:00:00.000Z");
        assert!(t3.flagged.is_empty());
        assert_eq!(book.agents[0].hosts[1].count, 2);
        live.clear();
        let t4 = fold(&snap(vec![]), 900, own_dir, &mut live, &mut book, "2026-12-21T10:00:01.000Z");
        assert_eq!(t4.flagged.len(), 3);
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
        assert!(!book.agents.iter().any(|a| a.id == "codex" || a.id == "sb000"), "the agents not seen for longest went first");

        // Refusals, questions and reasons are kept per entry; hostile text is cut down.
        let mut book = Book::default();
        let host = |what| Sight { seen: Seen::Proxy, host: Some("evil.example".into()), ip: None, port: Some(443), program: None, flag: None, what };
        book.note(AgentKind::Sandbox, "sb1", host(What::Connected), "2026-12-20T10:00:00.000Z");
        book.note(AgentKind::Sandbox, "sb1", host(What::Refused(format!("blocked\r\n{}", "x".repeat(500)))), "2026-12-20T10:00:01.000Z");
        let h = &book.agents[0].hosts[0];
        assert_eq!((h.count, h.refused), (1, 1));
        assert!(h.reason.as_ref().unwrap().len() == 160 && !h.reason.as_ref().unwrap().contains('\n'));

        // Old entries go; the file survives a round trip.
        book.note(AgentKind::Tool, "codex", sight(1), "2027-02-01T00:00:00.000Z");
        book.prune("2027-02-01T00:00:00.000Z");
        assert_eq!(book.agents.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), ["codex"]);
        let text = serde_json::to_string(&book).unwrap();
        assert_eq!(serde_json::from_str::<Book>(&text).unwrap(), book);
        assert_eq!(clean_host("GitHub.com."), Some("github.com".into()));
        assert_eq!(clean_host("<script>"), None);
        assert_eq!(clean_host(&"a".repeat(300)), None);
    }
}
