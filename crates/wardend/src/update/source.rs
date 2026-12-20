//! Where updates come from: this project's GitHub releases, and nothing else.
//!
//! Every request is a plain GET that says nothing about the user or the PC: the same
//! User-Agent for every copy, no version, no ids, no cookies. Redirects are followed by
//! hand and only to GitHub's own download hosts. Nothing fetched here is trusted: the
//! caller checks the signature and the checksums.
use std::path::Path;
use std::time::Duration;

use reqwest::{StatusCode, Url};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use super::manifest::{hex, shown, FileEntry, Refusal, Version, MANIFEST_NAME, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES, SIGNATURE_NAME};

/// The only repository AgentWarden updates from.
pub const REPOSITORY: &str = "Csabika-dev/agentwarden";
/// GitHub's page host and the hosts it sends release downloads to.
const GITHUB_HOSTS: &[&str] = &["github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"];
/// The same for every copy and every version, on purpose.
const USER_AGENT: &str = "AgentWarden-Updater";

const MAX_REDIRECTS: usize = 5;
const SMALL_REQUEST: Duration = Duration::from_secs(30);
const FILE_REQUEST: Duration = Duration::from_secs(30 * 60);
/// A download that sends nothing for this long is given up.
const STALLED: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum Problem {
    /// The network or the server: try again later. Not a security matter.
    Network(String),
    /// What came back is not acceptable.
    Refused(Refusal),
}

/// The newest release's manifest, as fetched (nothing checked yet).
pub struct Latest {
    /// The release it came from ("v0.2.0"), when the server said so.
    pub tag: Option<String>,
    pub manifest: Vec<u8>,
    pub signature: Option<String>,
}

pub struct Source {
    /// Without a slash at the end.
    base: String,
    base_url: Url,
    test: bool,
    http: reqwest::Client,
}

impl Source {
    pub fn github() -> anyhow::Result<Self> {
        Self::new(Url::parse(&format!("https://github.com/{REPOSITORY}"))?, false)
    }

    /// A stand-in release server for tests. Only ever on this PC.
    pub fn test(base: &str) -> anyhow::Result<Self> {
        let url = Url::parse(base.trim_end_matches('/'))?;
        anyhow::ensure!(url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost")) && url.port().is_some(), "a test update source must be http://127.0.0.1:<port>");
        Self::new(url, true)
    }

    fn new(base: Url, test: bool) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .https_only(!test)
            .connect_timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self { base: base.as_str().trim_end_matches('/').to_string(), base_url: base, test, http })
    }

    pub fn is_test(&self) -> bool {
        self.test
    }

    /// The page that describes a version.
    pub fn notes_url(&self, version: &Version) -> String {
        format!("{}/releases/tag/v{version}", self.base)
    }

    /// Whether a request may go to `url`, first hop or redirect.
    fn allowed(&self, url: &Url) -> bool {
        if !url.username().is_empty() || url.password().is_some() {
            return false;
        }
        if self.test {
            return url.scheme() == "http" && url.host_str() == self.base_url.host_str() && url.port() == self.base_url.port();
        }
        url.scheme() == "https" && url.port_or_known_default() == Some(443) && url.host_str().is_some_and(|h| GITHUB_HOSTS.contains(&h))
    }

    /// GET, following redirects by hand. Returns the answer and every address asked on the way.
    async fn get(&self, url: Url, limit: Duration) -> Result<(reqwest::Response, Vec<Url>), Problem> {
        let mut url = url;
        let mut asked = Vec::new();
        loop {
            if !self.allowed(&url) {
                return Err(Problem::Refused(Refusal::new("redirect_refused", format!("the download was sent to \"{}\", which is not GitHub", shown(url.host_str().unwrap_or("an unknown place"))))));
            }
            if asked.len() > MAX_REDIRECTS {
                return Err(Problem::Network("the update server redirected too many times".into()));
            }
            asked.push(url.clone());
            let res = self.http.get(url.clone()).timeout(limit).send().await.map_err(|e| Problem::Network(plain_error(&e)))?;
            if !res.status().is_redirection() {
                return Ok((res, asked));
            }
            let next = res.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).and_then(|loc| url.join(loc).ok());
            url = next.ok_or_else(|| Problem::Network("the update server sent a redirect without an address".into()))?;
        }
    }

    fn url(&self, rest: &str) -> Result<Url, Problem> {
        Url::parse(&format!("{}/{rest}", self.base)).map_err(|e| Problem::Network(e.to_string()))
    }

    /// The manifest and signature of the newest release. None: nothing is published.
    pub async fn latest(&self) -> Result<Option<Latest>, Problem> {
        let (res, asked) = self.get(self.url(&format!("releases/latest/download/{MANIFEST_NAME}"))?, SMALL_REQUEST).await?;
        let tag = asked.iter().find_map(|u| tag_of(&self.base_url, u));
        match (res.status(), &tag) {
            (StatusCode::OK, _) => {}
            (StatusCode::NOT_FOUND, None) => return Ok(None),
            // The server named a newest release, and that release has no file list. That is
            // not "up to date": this copy cannot tell, and cannot install it by itself.
            (StatusCode::NOT_FOUND, Some(t)) => return Err(Problem::Network(format!("the newest release ({}) has no signed file list, so it cannot be installed automatically", shown(t)))),
            (s, _) => return Err(Problem::Network(format!("the update server answered {}", s.as_u16()))),
        }
        let manifest = body(res, MAX_MANIFEST_BYTES, "the release's file list").await?;
        // The signature of the same release, even if a newer one is published this instant.
        let sig_path = match &tag {
            Some(t) => format!("releases/download/{t}/{SIGNATURE_NAME}"),
            None => format!("releases/latest/download/{SIGNATURE_NAME}"),
        };
        let (res, _) = self.get(self.url(&sig_path)?, SMALL_REQUEST).await?;
        let signature = match res.status() {
            StatusCode::OK => Some(String::from_utf8_lossy(&body(res, MAX_SIGNATURE_BYTES, "the release's signature").await?).into_owned()),
            StatusCode::NOT_FOUND => None,
            s => return Err(Problem::Network(format!("the update server answered {}", s.as_u16()))),
        };
        Ok(Some(Latest { tag, manifest, signature }))
    }

    /// Downloads one file of release `version` to `dest` and checks its size and checksum
    /// against the signed manifest entry. `dest` exists afterwards only if both are right.
    pub async fn download(&self, version: &Version, file: &FileEntry, dest: &Path) -> Result<(), Problem> {
        let name = file.asset();
        let refused = |code: &'static str, why: &str| Problem::Refused(Refusal::new(code, format!("\"{name}\" {why}")));
        let (mut res, _) = self.get(self.url(&format!("releases/download/v{version}/{name}"))?, FILE_REQUEST).await?;
        match res.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(refused("missing_file", "is missing from the release")),
            s => return Err(Problem::Network(format!("the update server answered {}", s.as_u16()))),
        }
        if let Some(len) = res.content_length() {
            if len != file.size {
                return Err(refused("size_mismatch", if len > file.size { "is larger than the publisher's signed list says" } else { "is smaller than the publisher's signed list says" }));
            }
        }
        let io = |e: std::io::Error| Problem::Network(format!("cannot save the download: {e}"));
        if let Some(dir) = dest.parent() {
            tokio::fs::create_dir_all(dir).await.map_err(io)?;
        }
        let part = dest.with_extension("part");
        let mut out = tokio::fs::File::create(&part).await.map_err(io)?;
        let mut sum = Sha256::new();
        let mut got = 0u64;
        loop {
            let chunk = tokio::time::timeout(STALLED, res.chunk()).await.map_err(|_| Problem::Network("the download stalled".into()))?.map_err(|e| Problem::Network(plain_error(&e)))?;
            let Some(chunk) = chunk else { break };
            got += chunk.len() as u64;
            // Stop at once: never store more than the signed size.
            if got > file.size {
                drop(out);
                let _ = tokio::fs::remove_file(&part).await;
                return Err(refused("size_mismatch", "is larger than the publisher's signed list says"));
            }
            sum.update(&chunk);
            out.write_all(&chunk).await.map_err(io)?;
        }
        out.sync_all().await.map_err(io)?;
        drop(out);
        let problem = if got != file.size {
            Some(refused("size_mismatch", "is smaller than the publisher's signed list says"))
        } else if hex(&sum.finalize()) != file.sha256 {
            Some(refused("hash_mismatch", "is not the file the publisher signed"))
        } else {
            None
        };
        if let Some(p) = problem {
            let _ = tokio::fs::remove_file(&part).await;
            return Err(p);
        }
        tokio::fs::rename(&part, dest).await.map_err(io)
    }
}

/// The release tag in a download address: `<base>/releases/download/<tag>/<file>`.
fn tag_of(base: &Url, url: &Url) -> Option<String> {
    if url.host_str() != base.host_str() {
        return None;
    }
    let rest = url.path().strip_prefix(base.path().trim_end_matches('/'))?.strip_prefix("/releases/download/")?;
    let (tag, file) = rest.split_once('/')?;
    (!tag.is_empty() && file == MANIFEST_NAME).then(|| tag.to_string())
}

/// Reads a small answer, refusing one that is larger than it can honestly be.
async fn body(mut res: reqwest::Response, max: u64, what: &str) -> Result<Vec<u8>, Problem> {
    let too_large = || Problem::Refused(Refusal::new("too_large", format!("{what} is larger than it can be")));
    if res.content_length().is_some_and(|len| len > max) {
        return Err(too_large());
    }
    let mut out = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| Problem::Network(plain_error(&e)))? {
        if (out.len() + chunk.len()) as u64 > max {
            return Err(too_large());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// A network error in words a person can use (reqwest's own text names internal types).
fn plain_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "the update server took too long to answer".into()
    } else if e.is_connect() {
        "the update server could not be reached".into()
    } else if e.is_body() || e.is_decode() {
        "the connection was cut during the download".into()
    } else {
        "the request to the update server failed".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &Source, url: &str) -> bool {
        s.allowed(&Url::parse(url).unwrap())
    }

    #[test]
    fn requests_only_go_to_github_over_https() {
        let s = Source::github().unwrap();
        assert!(ok(&s, "https://github.com/Csabika-dev/agentwarden/releases/latest/download/agentwarden-manifest.json"));
        assert!(ok(&s, "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sig=x"));
        assert!(ok(&s, "https://objects.githubusercontent.com/x"));
        for bad in [
            "http://github.com/x",
            "https://github.com:8443/x",
            "https://github.com.evil.example/x",
            "https://evil.example/github.com/x",
            "https://github.com@evil.example/x",
            "https://user:pw@github.com/x",
            "https://raw.githubusercontent.com/x",
            "https://api.github.com/x",
            "https://127.0.0.1/x",
            "ftp://github.com/x",
            "file:///C:/Windows/System32/cmd.exe",
        ] {
            assert!(!ok(&s, bad), "{bad}");
        }
    }

    #[test]
    fn a_test_source_is_on_this_pc_and_stays_there() {
        assert!(Source::test("https://github.com/x/y").is_err());
        assert!(Source::test("http://192.168.1.5:8000").is_err());
        assert!(Source::test("http://example.com:8000").is_err());
        assert!(Source::test("http://127.0.0.1").is_err(), "a port is required");
        let s = Source::test("http://127.0.0.1:7899/").unwrap();
        assert!(s.is_test());
        assert!(ok(&s, "http://127.0.0.1:7899/releases/download/v0.2.0/wardend.exe"));
        assert!(!ok(&s, "http://127.0.0.1:7900/x"));
        assert!(!ok(&s, "http://localhost:7899/x"));
        assert!(!ok(&s, "https://github.com/x"));
        assert_eq!(s.notes_url(&Version(0, 2, 0)), "http://127.0.0.1:7899/releases/tag/v0.2.0");
    }

    #[test]
    fn the_release_tag_is_read_from_the_download_address() {
        let s = Source::github().unwrap();
        let tag = |u: &str| tag_of(&s.base_url, &Url::parse(u).unwrap());
        assert_eq!(tag("https://github.com/Csabika-dev/agentwarden/releases/download/v0.2.0/agentwarden-manifest.json").as_deref(), Some("v0.2.0"));
        assert_eq!(tag("https://github.com/Csabika-dev/agentwarden/releases/latest/download/agentwarden-manifest.json"), None);
        assert_eq!(tag("https://github.com/someone/else/releases/download/v9.9.9/agentwarden-manifest.json"), None);
        assert_eq!(tag("https://release-assets.githubusercontent.com/Csabika-dev/agentwarden/releases/download/v0.2.0/agentwarden-manifest.json"), None);
        assert_eq!(tag("https://github.com/Csabika-dev/agentwarden/releases/download/v0.2.0/other.json"), None);
        assert_eq!(s.notes_url(&Version(1, 2, 3)), "https://github.com/Csabika-dev/agentwarden/releases/tag/v1.2.3");
    }
}
