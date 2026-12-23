//! The sites AgentWarden knows by name: where the AI tools themselves connect to, and where a
//! developer's tools fetch things from.
//!
//! The Connections page needs them. The computer's list of open connections holds only
//! addresses, and Windows remembers which name it looked up for an address, but it is asked
//! about one whole name at a time (`warden_platform::dnscache`). So AgentWarden asks about the
//! names it has a reason to know, and never learns which sites the person visits.
//!
//! **Being on this list means nothing for safety.** No rule reads it: nothing is allowed,
//! trusted or left unasked because of it. The rules have lists of their own.
//!
//! Taken from what the makers publish, on 2026-12-23. Names a browser needs only for the
//! sign-in page are left out.
//! - Claude: code.claude.com/docs/en/network-config and /desktop
//! - Codex: its source (model-provider-info, login, otel)
//! - Gemini CLI: its source (code_assist/server.ts, clearcut-logger.ts);
//!   Antigravity: antigravity.google/docs/business/networking
//! - Cursor and Grok: docs.grok.com/build/agents-window/enterprise/network-configuration
//! - Copilot and GitHub: docs.github.com/en/copilot/reference/copilot-allowlist-reference
//! - Docker Hub: docs.docker.com/desktop/setup/allow-list;
//!   Hugging Face: huggingface.co/docs/hub/en/models-downloading
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whole names, because the cache cannot be asked about "everything under". When several of
/// them lead to the same address, the one further up is shown.
pub const KNOWN_SITES: &[&str] = &[
    // Claude: Claude Code and the desktop app. The last two are its usage and error reports.
    "api.anthropic.com", "claude.ai", "platform.claude.com", "claude.com", "code.claude.com", "downloads.claude.ai", "mcp-proxy.anthropic.com",
    "bridge.claudeusercontent.com", "assets-proxy.anthropic.com", "s-cdn.anthropic.com", "a.claude.ai", "assets.claude.ai",
    "http-intake.logs.us5.datadoghq.com", "browser-intake-us5-datadoghq.com",
    // Codex.
    "chatgpt.com", "api.openai.com", "auth.openai.com", "ab.chatgpt.com",
    // Gemini CLI and Antigravity.
    "generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aiplatform.googleapis.com", "antigravity.google",
    "oauth2.googleapis.com", "play.googleapis.com", "storage.googleapis.com",
    // Cursor.
    "api2.cursor.sh", "api3.cursor.sh", "api4.cursor.sh", "api5.cursor.sh", "agent.api5.cursor.sh", "agentn.api5.cursor.sh", "agent.us.api5.cursor.sh",
    "agentn.us.api5.cursor.sh", "agent.global.api5.cursor.sh", "agentn.global.api5.cursor.sh", "repo42.cursor.sh", "us-asia.gcpp.cursor.sh", "us-eu.gcpp.cursor.sh",
    "us-only.gcpp.cursor.sh", "prod.authentication.cursor.sh", "cursor.com", "downloads.cursor.com", "marketplace.cursorapi.com",
    // Grok.
    "cli-chat-proxy.grok.com", "api.x.ai", "auth.x.ai", "code.grok.com", "assets.grok.com", "grok.com", "x.ai",
    // GitHub Copilot.
    "api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com", "api.enterprise.githubcopilot.com",
    "copilot-proxy.githubusercontent.com", "origin-tracker.githubusercontent.com", "copilot-telemetry.githubusercontent.com", "collector.github.com", "default.exp-tas.com",
    // Other model services.
    "openrouter.ai", "api.mistral.ai", "api.deepseek.com", "api.groq.com", "ollama.com", "registry.ollama.ai",
    // Code: GitHub, GitLab and Bitbucket, with where their downloads come from.
    "github.com", "api.github.com", "raw.githubusercontent.com", "codeload.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
    "uploads.github.com", "lfs.github.com", "github-cloud.githubusercontent.com", "gist.github.com", "gist.githubusercontent.com", "ghcr.io",
    "pkg-containers.githubusercontent.com", "gitlab.com", "registry.gitlab.com", "bitbucket.org", "api.bitbucket.org",
    // Packages: npm (with its mirror for yarn), PyPI and crates.io.
    "registry.npmjs.org", "registry.yarnpkg.com", "www.npmjs.com", "nodejs.org", "pypi.org", "files.pythonhosted.org", "index.crates.io", "static.crates.io", "crates.io", "static.rust-lang.org",
    // Docker Hub.
    "registry-1.docker.io", "auth.docker.io", "production.cloudfront.docker.com", "production.cloudflare.docker.com", "hub.docker.com",
    // Hugging Face.
    "huggingface.co", "cas-server.xethub.hf.co", "cas-server.xethub-eu.hf.co", "transfer.xethub.hf.co", "transfer.xethub-eu.hf.co", "us.aws.cdn.hf.co", "us.gcp.cdn.hf.co",
    "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co",
];

const CLAUDE: &str = "Anthropic (Claude's own service)";
/// Addresses a maker publishes as its own and fixed: the network, and how many bits of it count.
///
/// Claude Code and the Claude app look their names up past Windows, so nothing is remembered
/// for the connections they make most. The address itself says whose it is, and no DNS server
/// can fake that. No other maker of the known AI tools has such a page: their services are
/// behind the shared addresses of Cloudflare, Google or Amazon.
///
/// From https://platform.claude.com/docs/en/api/ip-addresses, "Inbound IP addresses" (what a
/// computer connects to), read on 2026-12-23. The page's larger ranges are for the other
/// direction and do not belong here.
const PUBLISHED_V4: [(Ipv4Addr, u32, &str); 2] = [(Ipv4Addr::new(160, 79, 104, 0), 23, CLAUDE), (Ipv4Addr::new(153, 61, 224, 0), 22, CLAUDE)];
const PUBLISHED_V6: [(Ipv6Addr, u32, &str); 1] = [(Ipv6Addr::new(0x2607, 0x6bc0, 0, 0, 0, 0, 0, 0), 48, CLAUDE)];

/// Whose service an address is, where its maker publishes the address. Informs only, like the names.
pub fn service_at(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v) => PUBLISHED_V4.iter().find(|(net, bits, _)| (v.to_bits() ^ net.to_bits()) >> (32 - bits) == 0).map(|(_, _, name)| *name),
        IpAddr::V6(v) => PUBLISHED_V6.iter().find(|(net, bits, _)| (v.to_bits() ^ net.to_bits()) >> (128 - bits) == 0).map(|(_, _, name)| *name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netwatch::clean_host;
    use crate::policy;

    #[test]
    fn every_known_site_is_a_plain_whole_name_listed_once() {
        let mut seen = std::collections::HashSet::new();
        for site in KNOWN_SITES.iter().chain(policy::SUSPICIOUS_DOMAINS) {
            assert_eq!(clean_host(site).as_deref(), Some(*site), "written as the cache is asked and as the page shows it");
            assert_eq!(policy::normalize_rule(site).as_deref(), Ok(*site), "a whole name: no pattern, port, path or address");
            assert!(site.contains('.') && site.parse::<std::net::IpAddr>().is_err(), "{site}");
            assert!(seen.insert(site), "{site} is listed twice");
        }
        // The sites the rules warn about have one list, in `policy`.
        for site in KNOWN_SITES {
            assert_eq!(policy::is_suspicious_domain(site), None, "{site}");
        }
    }

    #[test]
    fn a_published_address_is_known_up_to_the_last_one_and_no_further() {
        let at = |ip: &str| service_at(ip.parse().unwrap());
        for (first, last, before, after) in [
            ("160.79.104.0", "160.79.105.255", "160.79.103.255", "160.79.106.0"),
            ("153.61.224.0", "153.61.227.255", "153.61.223.255", "153.61.228.0"),
            ("2607:6bc0::", "2607:6bc0:0:ffff:ffff:ffff:ffff:ffff", "2607:6bbf:ffff:ffff:ffff:ffff:ffff:ffff", "2607:6bc0:1::"),
        ] {
            assert_eq!((at(first), at(last)), (Some("Anthropic (Claude's own service)"), Some("Anthropic (Claude's own service)")), "{first} to {last}");
            assert_eq!((at(before), at(after)), (None, None), "just outside {first} to {last}");
        }
        for other in ["140.82.112.3", "127.0.0.1", "169.254.169.254", "::1", "::", "0.0.0.0", "255.255.255.255"] {
            assert_eq!(at(other), None, "{other}");
        }
    }
}
