//! Policy model: what a sandbox may touch. Defaults are deny / ask.
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use crate::platform::Access;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathGrant {
    pub path: PathBuf,
    pub access: Access,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NetMode {
    /// Only listed domains; everything else is denied.
    Allowlist,
    /// Everything not blocked is allowed.
    Blocklist,
    /// Listed domains allowed, blocked domains denied, anything else needs user approval.
    Ask,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub mode: NetMode,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub block: Vec<String>,
    /// Master switch (emergency "disconnect networking").
    pub connected: bool,
    /// Deny connections to private / loopback / link-local addresses.
    #[serde(default = "yes")]
    pub block_private: bool,
}

fn yes() -> bool {
    true
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self { mode: NetMode::Ask, allow: vec![], block: vec![], connected: true, block_private: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow(String),
    Deny(String),
    Ask,
}

/// Domains frequently used for exfiltration, tunnelling or anonymous drops.
pub const SUSPICIOUS_DOMAINS: &[&str] = &[
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "transfer.sh", "file.io", "0x0.st",
    "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "requestbin.net", "webhook.site",
    "pipedream.net", "interact.sh", "oast.fun", "burpcollaborator.net", "anonfiles.com", "termbin.com",
    "serveo.net", "localhost.run", "duckdns.org", "no-ip.com", "temp.sh", "dpaste.com", "dpaste.org",
    "ix.io", "sprunge.us", "gofile.io", "catbox.moe", "requestbin.com", "requestcatcher.com",
    "beeceptor.com", "localtunnel.me", "loca.lt", "oastify.com", "oast.pro", "oast.live", "oast.site",
    "oast.online", "oast.me", "dnslog.cn", "canarytokens.com",
];

/// Matches `host` against a policy entry. A plain entry (`github.com`, or
/// `*.github.com`) matches the domain and all its subdomains. An entry with a
/// leading `=` (`=api.github.com`) matches exactly that host and nothing else;
/// remembered approvals are stored in this form so that approving one host
/// never quietly widens to its subdomains.
pub fn domain_matches(host: &str, pattern: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let pat = pattern.trim();
    if let Some(exact) = pat.strip_prefix('=') {
        let p = exact.trim().trim_end_matches('.').to_ascii_lowercase();
        return !p.is_empty() && host == p;
    }
    let p = pat.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    host == p || host.ends_with(&format!(".{p}"))
}

/// The policy entry that matches exactly one host (see [`domain_matches`]).
pub fn exact_host_rule(host: &str) -> String {
    format!("={}", host.trim().trim_end_matches('.').to_ascii_lowercase())
}

/// Checks and normalises one allow/block entry, so what is stored is exactly
/// what [`domain_matches`] will apply. Accepted forms:
/// - `example.com` or `*.example.com`: the domain and all its subdomains;
/// - `=api.example.com`: exactly that host (what "Always allow" stores);
/// - an IP literal (`203.0.113.7`, `2001:db8::1`, optionally `=`-prefixed):
///   exactly that address as written in the request.
///
/// Rejects empty entries, ports, paths, schemes, userinfo, inner wildcards
/// and anything else that would never match (or match more than it says).
pub fn normalize_rule(entry: &str) -> Result<String, String> {
    let raw = entry.trim();
    let (exact, body) = match raw.strip_prefix('=') {
        Some(b) => (true, b.trim()),
        None => (false, raw),
    };
    let body = body.trim_end_matches('.').to_ascii_lowercase();
    if body.is_empty() {
        return Err(format!("empty network rule '{raw}'"));
    }
    if let Ok(ip) = body.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return Ok(if exact { format!("={ip}") } else { ip.to_string() });
    }
    let (wild, host) = match body.strip_prefix("*.") {
        Some(h) => (true, h),
        None => (false, body.as_str()),
    };
    if wild && exact {
        return Err(format!("network rule '{raw}': '=' (exact host) cannot be combined with '*.'"));
    }
    if body.contains("://") || body.contains(['/', '@', ':', '?', '#']) {
        return Err(format!("network rule '{raw}': use a bare host name (no scheme, port, path or user name)"));
    }
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    if host.len() > 253 || !host.split('.').all(label_ok) {
        return Err(format!("network rule '{raw}' is not a valid host name (wildcards are allowed only as a leading '*.')"));
    }
    Ok(match (exact, wild) {
        (true, _) => format!("={host}"),
        (false, true) => format!("*.{host}"),
        (false, false) => host.to_string(),
    })
}

/// Plain-language meaning of a stored rule, for reasons and UI text.
pub fn describe_rule(rule: &str) -> String {
    match rule.trim().strip_prefix('=') {
        Some(h) => format!("{} (this exact host only)", h.trim()),
        None => format!("{} (and its subdomains)", rule.trim().trim_start_matches("*.")),
    }
}

pub fn is_suspicious_domain(host: &str) -> Option<&'static str> {
    SUSPICIOUS_DOMAINS.iter().copied().find(|d| domain_matches(host, d))
}

/// IPv4 address embedded in an IPv6 address by a translation / transition
/// scheme: IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96, deprecated),
/// NAT64 well-known prefix (64:ff9b::/96, RFC 6052) and 6to4 (2002::/16).
fn embedded_v4(v: &Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v.segments();
    let tail = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    if let Some(m) = v.to_ipv4_mapped() {
        return Some(m);
    }
    if s[..6] == [0, 0, 0, 0, 0, 0] && !v.is_loopback() && !v.is_unspecified() {
        return Some(tail); // ::a.b.c.d
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(tail); // NAT64
    }
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8)); // 6to4
    }
    None
}

/// Destinations the proxy refuses ALWAYS, whatever `block_private` says:
/// loopback (the daemon API and every other local listener), unspecified
/// (0.0.0.0/8, ::), link-local (169.254/16, fe80::/10; includes cloud
/// metadata endpoints), multicast and broadcast, including the same targets
/// hidden inside IPv4-mapped / NAT64 / 6to4 IPv6 addresses.
pub fn is_local_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_loopback() || o[0] == 0 || v.is_link_local() || v.is_multicast() || v.is_broadcast()
        }
        IpAddr::V6(v) => {
            if let Some(m) = embedded_v4(v) {
                return is_local_ip(&IpAddr::V4(m));
            }
            let s0 = v.segments()[0];
            v.is_loopback() || v.is_unspecified() || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xff00) == 0xff00
        }
    }
}

/// Destinations refused when `block_private` is on: everything in
/// [`is_local_ip`] plus private / shared / reserved ranges (RFC 1918, CGNAT,
/// ULA, site-local, documentation, benchmarking, NAT64 local-use) and, for
/// IPv6, anything outside global unicast 2000::/3.
pub fn is_private_ip(ip: &IpAddr) -> bool {
    if is_local_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || o[0] == 100 && (o[1] & 0xC0) == 64 // CGNAT 100.64/10
                || o[0] == 192 && o[1] == 0 && o[2] == 0 // IETF protocol assignments 192.0.0/24
                || o[0] == 192 && o[1] == 0 && o[2] == 2 // TEST-NET-1
                || o[0] == 198 && (o[1] & 0xFE) == 18 // benchmarking 198.18/15
                || o[0] == 198 && o[1] == 51 && o[2] == 100 // TEST-NET-2
                || o[0] == 203 && o[1] == 0 && o[2] == 113 // TEST-NET-3
                || o[0] >= 240 // reserved 240/4
        }
        IpAddr::V6(v) => {
            if let Some(m) = embedded_v4(v) {
                return is_private_ip(&IpAddr::V4(m));
            }
            let s = v.segments();
            (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (s[0] & 0xffc0) == 0xfec0 // site-local fec0::/10
                || s[0] == 0x2001 && s[1] == 0x0db8 // documentation
                || s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 // NAT64 local-use 64:ff9b:1::/48
                || (s[0] & 0xe000) != 0x2000 // not global unicast
        }
    }
}

impl NetworkPolicy {
    /// Validates and normalises every allow/block entry (see
    /// [`normalize_rule`]) and drops duplicates. Call on every policy that
    /// comes in from the API or a file before storing it.
    pub fn normalize_rules(&mut self) -> Result<(), String> {
        for list in [&mut self.allow, &mut self.block] {
            let mut out: Vec<String> = Vec::with_capacity(list.len());
            for e in list.iter() {
                let r = normalize_rule(e)?;
                if !out.contains(&r) {
                    out.push(r);
                }
            }
            *list = out;
        }
        Ok(())
    }

    pub fn decide(&self, host: &str) -> Decision {
        if !self.connected {
            return Decision::Deny("sandbox networking is disconnected".into());
        }
        if let Some(b) = self.block.iter().find(|b| domain_matches(host, b)) {
            return Decision::Deny(format!("blocked by rule '{b}': {}", describe_rule(b)));
        }
        if let Some(a) = self.allow.iter().find(|a| domain_matches(host, a)) {
            return Decision::Allow(format!("allowed by rule '{a}': {}", describe_rule(a)));
        }
        match self.mode {
            NetMode::Allowlist => Decision::Deny("not on the allowlist".into()),
            NetMode::Blocklist => Decision::Allow("not on the blocklist".into()),
            NetMode::Ask => Decision::Ask,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayPolicy {
    pub enabled: bool,
    /// Empty = any model.
    #[serde(default)]
    pub allowed_models: Vec<String>,
    pub max_tokens_cap: u32,
    /// Hard spend limit for this sandbox in USD (0 = unlimited).
    pub budget_usd: f64,
    /// Redact secrets (keys, tokens, private keys) from prompts before they leave the machine.
    pub redact: bool,
}

impl Default for GatewayPolicy {
    fn default() -> Self {
        Self { enabled: true, allowed_models: vec![], max_tokens_cap: 32000, budget_usd: 5.0, redact: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decisions() {
        let mut p = NetworkPolicy::default();
        p.allow.push("github.com".into());
        p.block.push("evil.com".into());
        assert!(matches!(p.decide("api.github.com"), Decision::Allow(_)));
        assert!(matches!(p.decide("x.evil.com"), Decision::Deny(_)));
        assert_eq!(p.decide("example.org"), Decision::Ask);
        assert!(!domain_matches("notgithub.com", "github.com"));
        p.connected = false;
        assert!(matches!(p.decide("api.github.com"), Decision::Deny(_)));
    }

    #[test]
    fn exact_rules() {
        let mut p = NetworkPolicy::default();
        p.allow.push(exact_host_rule("S3.amazonaws.com."));
        assert_eq!(p.allow[0], "=s3.amazonaws.com");
        assert!(matches!(p.decide("s3.amazonaws.com"), Decision::Allow(_)));
        assert!(matches!(p.decide("S3.AmazonAWS.com."), Decision::Allow(_)));
        assert_eq!(p.decide("attacker.s3.amazonaws.com"), Decision::Ask);
        assert_eq!(p.decide("amazonaws.com"), Decision::Ask);
        assert!(!domain_matches("x", "="));
        assert!(domain_matches("a.b.com", "*.b.com"));
    }

    #[test]
    fn rule_validation() {
        for (input, want) in [
            ("GitHub.com.", "github.com"), (" *.Example.org ", "*.example.org"), ("=API.github.com", "=api.github.com"),
            ("= s3.amazonaws.com.", "=s3.amazonaws.com"), ("203.0.113.7", "203.0.113.7"), ("[2001:DB8::1]", "2001:db8::1"), ("=10.0.0.1", "=10.0.0.1"),
        ] {
            assert_eq!(normalize_rule(input).as_deref(), Ok(want), "{input}");
        }
        for bad in ["", "=", " = ", "=*.github.com", "github.com:443", "https://github.com", "github.com/x", "a@b.com", "a*.b.com", "*", "*.", "a..b", "a b.com", "evil.com#x"] {
            assert!(normalize_rule(bad).is_err(), "{bad:?} must be rejected");
        }
        let mut p = NetworkPolicy { allow: vec!["GitHub.com".into(), "github.com".into(), "=x.org".into()], block: vec!["*.evil.com".into()], ..Default::default() };
        p.normalize_rules().unwrap();
        assert_eq!(p.allow, vec!["github.com".to_string(), "=x.org".into()]);
        assert!(matches!(p.decide("x.org"), Decision::Allow(r) if r.contains("exact host only")));
        assert_eq!(p.decide("a.x.org"), Decision::Ask);
        p.block.push("bad:1".into());
        assert!(p.normalize_rules().is_err());
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn local_addresses_always_refused() {
        for a in ["127.0.0.1", "127.9.9.9", "0.0.0.0", "0.1.2.3", "169.254.169.254", "224.0.0.1", "255.255.255.255",
                  "::1", "::", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::1", "::ffff:169.254.169.254"] {
            assert!(is_local_ip(&ip(a)), "{a} must always be refused");
            assert!(is_private_ip(&ip(a)), "{a} must be private too");
        }
        for a in ["10.0.0.1", "192.168.1.1", "8.8.8.8", "2606:4700::1111", "fc00::1"] {
            assert!(!is_local_ip(&ip(a)), "{a} is not loopback/link-local");
        }
    }

    #[test]
    fn private_addresses() {
        for a in ["10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "198.18.0.1", "240.0.0.1", "192.0.0.8",
                  "fc00::1", "fd12::1", "fec0::1", "2001:db8::1", "64:ff9b::c0a8:101", "64:ff9b:1::1", "::c0a8:101",
                  "::ffff:10.0.0.1", "2002:c0a8:101::1", "100::1"] {
            assert!(is_private_ip(&ip(a)), "{a} should be private");
        }
        for a in ["8.8.8.8", "1.1.1.1", "140.82.112.3", "2606:4700::1111", "2a00:1450:4001::200e", "64:ff9b::808:808", "::ffff:8.8.8.8"] {
            assert!(!is_private_ip(&ip(a)), "{a} should be public");
        }
    }
}
