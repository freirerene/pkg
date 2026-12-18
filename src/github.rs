//! Talking to the GitHub and OSV APIs: releases, their files, and security advisories.

use std::{
    env,
    fs::File,
    io::{Read, Write},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest, Sha256};
use ureq::{Agent, Body, http::Response};

use crate::vulns::{Advisory, OsvRecord};

#[derive(Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Asset {
    pub name: String,
    pub size: u64,
    /// API URL; the only one that works for private repositories.
    pub url: String,
    pub browser_download_url: String,
    /// `sha256:<hex>`. Missing on files uploaded before GitHub introduced it in 2025.
    pub digest: Option<String>,
}

pub struct Client {
    agent: Agent,
    api: String,
    osv_api: String,
    token: Option<String>,
}

impl Client {
    pub fn from_env() -> Self {
        let var = |name| env::var(name).ok().filter(|v: &String| !v.is_empty());
        let config = Agent::config_builder()
            .user_agent(concat!("pkg/", env!("CARGO_PKG_VERSION")))
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_per_read(Some(Duration::from_secs(60)))
            .build();
        Client {
            agent: config.new_agent(),
            api: var("PKG_GITHUB_API").unwrap_or_else(|| "https://api.github.com".into()),
            osv_api: var("PKG_OSV_API").unwrap_or_else(|| "https://api.osv.dev".into()),
            token: var("GITHUB_TOKEN").or_else(|| var("GH_TOKEN")),
        }
    }

    /// Fetches the release with the given tag, or the latest stable one.
    pub fn release(&self, owner: &str, repo: &str, tag: Option<&str>) -> Result<Release> {
        let base = format!("{}/repos/{owner}/{repo}/releases", self.api);
        let url = match tag {
            Some(tag) => format!("{base}/tags/{}", percent_encode(tag)),
            None => format!("{base}/latest"),
        };
        if let Some(mut response) = self.api_get(&url)? {
            return read_json(&mut response);
        }

        // Not found. Ask for the full list to be able to say why.
        let Some(mut response) = self.api_get(&format!("{base}?per_page=1"))? else {
            bail!("repository not found (if it is private, set GITHUB_TOKEN)");
        };
        let releases: Vec<Release> = read_json(&mut response)?;
        match (tag, releases.first()) {
            (_, None) => bail!("it has no releases, and building from source is not supported yet"),
            (Some(tag), _) => bail!("there is no release tagged '{tag}'"),
            (None, Some(r)) => {
                bail!("it only has pre-releases; to install the newest, ask for {owner}/{repo}@{}", r.tag_name)
            }
        }
    }

    /// Fetches all security advisories a repository has published.
    pub fn advisories(&self, owner: &str, repo: &str) -> Result<Vec<Advisory>> {
        let mut advisories = Vec::new();
        let mut next =
            Some(format!("{}/repos/{owner}/{repo}/security-advisories?state=published&per_page=100", self.api));
        while let Some(url) = next {
            let Some(mut response) = self.api_get(&url)? else { bail!("not available for this repository") };
            advisories.extend(read_json::<Vec<Advisory>>(&mut response)?);
            let link = response.headers().get("link").and_then(|l| l.to_str().ok());
            // Requests carry the token, so stay on the API host.
            next = link.and_then(next_page).filter(|url| url.starts_with(&self.api)).map(str::to_string);
        }
        Ok(advisories)
    }

    /// Asks OSV for vulnerabilities in a tag of a GitHub repository.
    pub fn osv(&self, owner: &str, repo: &str, tag: &str) -> Result<Vec<OsvRecord>> {
        #[derive(Deserialize)]
        struct Page {
            #[serde(default)]
            vulns: Vec<OsvRecord>,
            next_page_token: Option<String>,
        }
        let mut records = Vec::new();
        // OSV compares repository URLs case-sensitively. It mostly has them in lowercase.
        let name = format!("https://github.com/{owner}/{repo}");
        let mut names = vec![name.to_lowercase(), name];
        names.dedup();
        for name in names {
            let mut page_token = Some(String::new());
            while let Some(token) = page_token {
                let query =
                    json!({ "version": tag, "package": { "ecosystem": "GIT", "name": name }, "page_token": token });
                let mut response = self
                    .agent
                    .post(format!("{}/v1/query", self.osv_api))
                    .send_json(query)
                    .context("cannot reach the database")?;
                if response.status() != 200 {
                    bail!("the database answered with HTTP {}", response.status().as_u16());
                }
                let page: Page = read_json(&mut response)?;
                records.extend(page.vulns);
                page_token = page.next_page_token.filter(|t| !t.is_empty());
            }
        }
        Ok(records)
    }

    /// GETs an API URL, mapping 404 to `None` and other failures to readable errors.
    fn api_get(&self, url: &str) -> Result<Option<Response<Body>>> {
        let mut request = self.agent.get(url).header("Accept", "application/vnd.github+json");
        if let Some(token) = &self.token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        let response = request.call().with_context(|| format!("cannot reach {url}"))?;
        let exhausted = response.headers().get("x-ratelimit-remaining").is_some_and(|v| v == "0");
        match response.status().as_u16() {
            200 => Ok(Some(response)),
            404 => Ok(None),
            401 => bail!("GitHub rejected the token in GITHUB_TOKEN/GH_TOKEN"),
            403 | 429 if exhausted => {
                bail!("GitHub API rate limit exceeded; set GITHUB_TOKEN to raise it, or try again later")
            }
            status => bail!("GitHub answered with HTTP {status} for {url}"),
        }
    }

    fn open_asset(&self, asset: &Asset) -> Result<Response<Body>> {
        let request = match &self.token {
            // ureq drops the Authorization header when this redirects to the storage host.
            Some(token) => self
                .agent
                .get(&asset.url)
                .header("Accept", "application/octet-stream")
                .header("Authorization", format!("Bearer {token}")),
            None => self.agent.get(&asset.browser_download_url),
        };
        let response = request.call().with_context(|| format!("cannot download {}", asset.name))?;
        if response.status() != 200 {
            bail!("cannot download {}: HTTP {}", asset.name, response.status().as_u16());
        }
        Ok(response)
    }

    /// Downloads an asset to `dest` and returns its SHA-256 as lowercase hex.
    pub fn download(&self, asset: &Asset, dest: &Path) -> Result<String> {
        let response = self.open_asset(asset)?;
        let mut reader = response.into_body().into_reader();
        let mut file = File::create(dest).with_context(|| format!("cannot create {}", dest.display()))?;

        // Draws nothing when stderr is not a terminal.
        let style = ProgressStyle::with_template("  {bar:30} {bytes}/{total_bytes} {bytes_per_sec}")?;
        let progress = ProgressBar::new(asset.size).with_style(style);
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let n = reader.read(&mut buffer).with_context(|| format!("download of {} failed", asset.name))?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
            file.write_all(&buffer[..n])?;
            progress.inc(n as u64);
        }
        progress.finish_and_clear();
        Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }

    /// The SHA-256 the release publishes for `asset`: GitHub's own digest if there is one,
    /// otherwise from a checksum file among the assets.
    pub fn published_sha256(&self, release: &Release, asset: &Asset) -> Result<Option<String>> {
        if let Some(hex) = asset.digest.as_deref().and_then(|d| d.strip_prefix("sha256:")) {
            return Ok(Some(hex.to_lowercase()));
        }
        let sidecars = [format!("{}.sha256", asset.name), format!("{}.sha256sum", asset.name)];
        let is_list = |name: &str| {
            let name = name.to_lowercase();
            (name.contains("checksums") || name.contains("sha256sum"))
                && !name.ends_with(".sig")
                && !name.ends_with(".asc")
                && !name.ends_with(".pem")
        };
        let lists = release.assets.iter().filter(|a| sidecars.contains(&a.name) || is_list(&a.name));
        for list in lists {
            let text = self
                .open_asset(list)?
                .into_body()
                .read_to_string()
                .with_context(|| format!("cannot read {}", list.name))?;
            if let Some(hex) = find_checksum(&text, &asset.name, sidecars.contains(&list.name)) {
                return Ok(Some(hex));
            }
        }
        Ok(None)
    }
}

fn read_json<T: DeserializeOwned>(response: &mut Response<Body>) -> Result<T> {
    // OSV records can be huge.
    const LIMIT: u64 = 128 * 1024 * 1024;
    response.body_mut().with_config().limit(LIMIT).read_json().context("unexpected response")
}

/// Finds the URL of the next page in a `Link` header: `<https://...>; rel="next", <...>; ...`.
fn next_page(link: &str) -> Option<&str> {
    link.split(',').find(|l| l.contains("rel=\"next\""))?.split_once('<')?.1.split_once('>').map(|(url, _)| url)
}

/// Finds the hash for `name` in `sha256sum` output. A sidecar file covers a single asset, so
/// there a hash without a file name counts too.
fn find_checksum(text: &str, name: &str, sidecar: bool) -> Option<String> {
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let hash = words.next().filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))?;
        let matches = match words.next() {
            Some(file) => file.trim_start_matches('*').rsplit('/').next() == Some(name),
            None => sidecar,
        };
        matches.then(|| hash.to_lowercase())
    })
}

pub fn verify(asset: &Asset, expected: &str, actual: &str) -> Result<()> {
    if expected != actual {
        return Err(anyhow!(
            "checksum mismatch for {}: the release says {expected}, the download is {actual}",
            asset.name
        ));
    }
    Ok(())
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_files() {
        let (a, b) = ("a".repeat(64), "B".repeat(64));
        let text = format!("{a}  tool-arm64.tar.gz\n{b} *./dist/tool-amd64.tar.gz\n");
        assert_eq!(find_checksum(&text, "tool-amd64.tar.gz", false), Some("b".repeat(64)));
        assert_eq!(find_checksum(&text, "tool", false), None);
        assert_eq!(find_checksum(&a, "tool", true), Some(a.clone()));
        assert_eq!(find_checksum(&a, "tool", false), None);
        assert_eq!(find_checksum("not a hash", "tool", true), None);
    }

    #[test]
    fn pagination_links() {
        let link = r#"<https://x/?before=a>; rel="prev", <https://x/?after=b>; rel="next""#;
        assert_eq!(next_page(link), Some("https://x/?after=b"));
        assert_eq!(next_page(r#"<https://x/?before=a>; rel="prev""#), None);
    }

    #[test]
    fn tags_are_encoded() {
        assert_eq!(percent_encode("cli/v1.0+x"), "cli%2Fv1.0%2Bx");
    }
}
