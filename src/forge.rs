//! Talking to GitHub, GitLab, Codeberg and OSV: releases, their files, and vulnerabilities.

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
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::{Agent, Body, http::Response};

use crate::{
    spec::Host,
    version::Version,
    vulns::{Advisory, OsvRecord},
};

#[derive(Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Default, Deserialize)]
pub struct Asset {
    pub name: String,
    /// Zero if unknown.
    pub size: u64,
    /// GitHub's API URL; the only one that works for private repositories there.
    #[serde(default)]
    pub url: String,
    pub browser_download_url: String,
    /// `sha256:<hex>`. Missing on files uploaded before GitHub introduced it in 2025.
    pub digest: Option<String>,
}

pub struct Client {
    agent: Agent,
    github: Site,
    gitlab: Site,
    codeberg: Site,
    osv_api: String,
}

struct Site {
    api: String,
    token: Option<String>,
}

/// GitLab has its own idea of a release.
#[derive(Debug, Deserialize)]
struct GitLabRelease {
    tag_name: String,
    #[serde(default)]
    upcoming_release: bool,
    assets: GitLabAssets,
}

#[derive(Debug, Deserialize)]
struct GitLabAssets {
    links: Vec<GitLabLink>,
}

#[derive(Debug, Deserialize)]
struct GitLabLink {
    name: String,
    url: String,
    direct_asset_url: Option<String>,
}

impl From<GitLabRelease> for Release {
    fn from(release: GitLabRelease) -> Self {
        let asset = |link: GitLabLink| {
            // The name can be a description like "binary: Linux amd64", so prefer the file name.
            let file = link.direct_asset_url.as_deref().and_then(|u| u.rsplit('/').next()).filter(|f| !f.is_empty());
            Asset { name: file.unwrap_or(&link.name).to_string(), browser_download_url: link.url, ..Asset::default() }
        };
        Release { tag_name: release.tag_name, assets: release.assets.links.into_iter().map(asset).collect() }
    }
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
            github: Site {
                api: var("PKG_GITHUB_API").unwrap_or_else(|| "https://api.github.com".into()),
                token: var("GITHUB_TOKEN").or_else(|| var("GH_TOKEN")),
            },
            gitlab: Site {
                api: var("PKG_GITLAB_API").unwrap_or_else(|| "https://gitlab.com/api/v4".into()),
                token: var("GITLAB_TOKEN"),
            },
            codeberg: Site {
                api: var("PKG_CODEBERG_API").unwrap_or_else(|| "https://codeberg.org/api/v1".into()),
                token: var("CODEBERG_TOKEN"),
            },
            osv_api: var("PKG_OSV_API").unwrap_or_else(|| "https://api.osv.dev".into()),
        }
    }

    fn site(&self, host: Host) -> &Site {
        match host {
            Host::GitHub => &self.github,
            Host::GitLab => &self.gitlab,
            Host::Codeberg => &self.codeberg,
        }
    }

    /// Fetches the release with the given tag, or the latest stable one.
    pub fn release(&self, host: Host, path: &str, tag: Option<&str>) -> Result<Release> {
        let api = &self.site(host).api;
        if host == Host::GitLab {
            let base = format!("{api}/projects/{}/releases", percent_encode(path));
            if let Some(tag) = tag
                && let Some(mut response) = self.api_get(host, &format!("{base}/{}", percent_encode(tag)))?
            {
                return Ok(read_json::<GitLabRelease>(&mut response)?.into());
            }
            let Some(mut response) = self.api_get(host, &format!("{base}?per_page=50"))? else {
                bail!(no_repository(host));
            };
            let releases: Vec<GitLabRelease> = read_json(&mut response)?;
            return match tag {
                Some(tag) if !releases.is_empty() => bail!("there is no release tagged '{tag}'"),
                _ => Ok(latest_on_gitlab(releases)?.into()),
            };
        }

        // Codeberg runs Forgejo, whose API is modelled on GitHub's.
        let base = format!("{api}/repos/{path}/releases");
        let url = match tag {
            Some(tag) => format!("{base}/tags/{}", percent_encode(tag)),
            None => format!("{base}/latest"),
        };
        if let Some(mut response) = self.api_get(host, &url)? {
            return read_json(&mut response);
        }
        // Not found. Ask for the full list to be able to say why.
        let Some(mut response) = self.api_get(host, &format!("{base}?per_page=1&limit=1"))? else {
            bail!(no_repository(host));
        };
        let releases: Vec<Release> = read_json(&mut response)?;
        match (tag, releases.first()) {
            (_, None) => bail!(NO_RELEASES),
            (Some(tag), _) => bail!("there is no release tagged '{tag}'"),
            (None, Some(release)) => bail!(only_pre_releases(&release.tag_name)),
        }
    }

    /// Fetches all security advisories a repository has published.
    pub fn github_advisories(&self, path: &str) -> Result<Vec<Advisory>> {
        let api = &self.github.api;
        let mut advisories = Vec::new();
        let mut next = Some(format!("{api}/repos/{path}/security-advisories?state=published&per_page=100"));
        while let Some(url) = next {
            let Some(mut response) = self.api_get(Host::GitHub, &url)? else {
                bail!("not available for this repository")
            };
            advisories.extend(read_json::<Vec<Advisory>>(&mut response)?);
            let link = response.headers().get("link").and_then(|l| l.to_str().ok());
            // Requests carry the token, so stay on the API host.
            next = link.and_then(next_page).filter(|url| url.starts_with(api)).map(str::to_string);
        }
        Ok(advisories)
    }

    /// Asks OSV for vulnerabilities in a tag of a public repository.
    pub fn osv_by_tag(&self, project_url: &str, tag: &str) -> Result<Vec<OsvRecord>> {
        // OSV compares repository URLs case-sensitively. It mostly has them in lowercase.
        let mut names = vec![project_url.to_lowercase(), project_url.to_string()];
        names.dedup();
        let mut records = Vec::new();
        for name in names {
            records.extend(self.osv(json!({ "version": tag, "package": { "ecosystem": "GIT", "name": name } }))?);
        }
        Ok(records)
    }

    /// Asks OSV for vulnerabilities in a commit. This reveals nothing about a private project.
    pub fn osv_by_commit(&self, commit: &str) -> Result<Vec<OsvRecord>> {
        self.osv(json!({ "commit": commit }))
    }

    /// Asks OSV many questions at once. It only answers with the ids of what it found.
    pub fn osv_batch(&self, queries: &[Value]) -> Result<Vec<Vec<String>>> {
        #[derive(Deserialize)]
        struct Batch {
            results: Vec<Answer>,
        }
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default)]
            vulns: Vec<Found>,
            next_page_token: Option<String>,
        }
        #[derive(Deserialize)]
        struct Found {
            id: String,
        }
        const MAX: usize = 1000;
        let mut found = vec![Vec::new(); queries.len()];
        let mut pending: Vec<(usize, Value)> = queries.iter().cloned().enumerate().collect();
        while !pending.is_empty() {
            let rest = pending.split_off(pending.len().min(MAX));
            let questions: Vec<&Value> = pending.iter().map(|(_, query)| query).collect();
            let batch: Batch = self.ask_osv("querybatch", &json!({ "queries": questions }))?;
            if batch.results.len() != pending.len() {
                bail!("the database did not answer all questions");
            }
            let asked = std::mem::replace(&mut pending, rest);
            for ((i, mut query), answer) in asked.into_iter().zip(batch.results) {
                found[i].extend(answer.vulns.into_iter().map(|v| v.id));
                if let Some(token) = answer.next_page_token.filter(|t| !t.is_empty()) {
                    query["page_token"] = token.into();
                    pending.push((i, query));
                }
            }
        }
        Ok(found)
    }

    /// Fetches everything OSV has on one vulnerability.
    pub fn osv_record(&self, id: &str) -> Result<OsvRecord> {
        let url = format!("{}/v1/vulns/{}", self.osv_api, percent_encode(id));
        read_osv(self.agent.get(url).call())
    }

    fn ask_osv<T: DeserializeOwned>(&self, endpoint: &str, question: &Value) -> Result<T> {
        read_osv(self.agent.post(format!("{}/v1/{endpoint}", self.osv_api)).send_json(question))
    }

    fn osv(&self, mut query: Value) -> Result<Vec<OsvRecord>> {
        #[derive(Deserialize)]
        struct Page {
            #[serde(default)]
            vulns: Vec<OsvRecord>,
            next_page_token: Option<String>,
        }
        let mut records = Vec::new();
        loop {
            let page: Page = self.ask_osv("query", &query)?;
            records.extend(page.vulns);
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(token) => query["page_token"] = token.into(),
                None => return Ok(records),
            }
        }
    }

    /// GETs an API URL, mapping 404 to `None` and other failures to readable errors.
    fn api_get(&self, host: Host, url: &str) -> Result<Option<Response<Body>>> {
        let accept = if host == Host::GitHub { "application/vnd.github+json" } else { "application/json" };
        let mut request = self.agent.get(url).header("Accept", accept);
        if let Some(token) = &self.site(host).token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        let response = request.call().with_context(|| format!("cannot reach {url}"))?;
        let exhausted = response.headers().get("x-ratelimit-remaining").is_some_and(|v| v == "0");
        let (domain, variable) = (host.domain(), token_variable(host));
        match response.status().as_u16() {
            200 => Ok(Some(response)),
            404 => Ok(None),
            401 => bail!("{domain} rejected the token in {variable}"),
            403 | 429 if exhausted => {
                bail!("{domain}'s rate limit is exceeded; set {variable} to raise it, or try again later")
            }
            status => bail!("{domain} answered with HTTP {status} for {url}"),
        }
    }

    fn open_asset(&self, host: Host, asset: &Asset) -> Result<Response<Body>> {
        let site = self.site(host);
        let public = &asset.browser_download_url;
        let request = match &site.token {
            // ureq drops the Authorization header when this redirects to the storage host.
            Some(token) if host == Host::GitHub => self
                .agent
                .get(&asset.url)
                .header("Accept", "application/octet-stream")
                .header("Authorization", format!("Bearer {token}")),
            // Releases on GitLab can link to anywhere, so watch who gets to see the token.
            Some(token) if public.starts_with(&format!("https://{}/", host.domain())) => {
                self.agent.get(public).header("Authorization", format!("Bearer {token}"))
            }
            _ => self.agent.get(public),
        };
        let response = request.call().with_context(|| format!("cannot download {}", asset.name))?;
        if response.status() != 200 {
            bail!("cannot download {}: HTTP {}", asset.name, response.status().as_u16());
        }
        Ok(response)
    }

    /// Downloads an asset to `dest` and returns its SHA-256 as lowercase hex.
    pub fn download(&self, host: Host, asset: &Asset, dest: &Path) -> Result<String> {
        let response = self.open_asset(host, asset)?;
        let size = response.body().content_length().unwrap_or(asset.size);
        let mut reader = response.into_body().into_reader();
        let mut file = File::create(dest).with_context(|| format!("cannot create {}", dest.display()))?;

        // Draws nothing when stderr is not a terminal.
        let style = ProgressStyle::with_template("  {bar:30} {bytes}/{total_bytes} {bytes_per_sec}")?;
        let progress = ProgressBar::new(size).with_style(style);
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

    /// The SHA-256 the release publishes for `asset`: the site's own digest if there is one,
    /// otherwise from a checksum file among the assets.
    pub fn published_sha256(&self, host: Host, release: &Release, asset: &Asset) -> Result<Option<String>> {
        if let Some(hex) = asset.digest.as_deref().and_then(|d| d.strip_prefix("sha256:")) {
            return Ok(Some(hex.to_lowercase()));
        }
        let sidecars = [format!("{}.sha256", asset.name), format!("{}.sha256sum", asset.name)];
        let is_list = |name: &str| {
            let name = name.to_lowercase();
            (name.contains("checksums") || name.contains("sha256sum") || name == "release.sha256")
                && !name.ends_with(".sig")
                && !name.ends_with(".asc")
                && !name.ends_with(".pem")
        };
        let lists = release.assets.iter().filter(|a| sidecars.contains(&a.name) || is_list(&a.name));
        for list in lists {
            let text = self
                .open_asset(host, list)?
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

const NO_RELEASES: &str = "it has no releases; use --build to compile it from source";

fn no_repository(host: Host) -> String {
    format!("repository not found (if it is private, set {})", token_variable(host))
}

fn only_pre_releases(tag: &str) -> String {
    format!("it only has pre-releases; to install the newest, add @{tag}")
}

fn token_variable(host: Host) -> &'static str {
    match host {
        Host::GitHub => "GITHUB_TOKEN",
        Host::GitLab => "GITLAB_TOKEN",
        Host::Codeberg => "CODEBERG_TOKEN",
    }
}

/// GitLab only sorts by date, and the newest may be a fix for an old series or a pre-release.
fn latest_on_gitlab(mut releases: Vec<GitLabRelease>) -> Result<GitLabRelease> {
    releases.retain(|r| !r.upcoming_release);
    let newest = releases.first().context(NO_RELEASES)?.tag_name.clone();
    let versions: Vec<_> = releases.iter().map(|r| Version::from_tag(&r.tag_name)).collect();
    let stable = versions.iter().enumerate().filter_map(|(i, v)| Some((v.as_ref()?, i)));
    let best = stable.filter(|(v, _)| !v.is_pre_release()).max_by(|a, b| a.0.cmp(b.0).then(b.1.cmp(&a.1)));
    match best {
        Some((_, i)) => Ok(releases.swap_remove(i)),
        None if versions.iter().any(Option::is_none) => Ok(releases.swap_remove(0)),
        None => bail!(only_pre_releases(&newest)),
    }
}

fn read_json<T: DeserializeOwned>(response: &mut Response<Body>) -> Result<T> {
    // OSV records can be huge.
    const LIMIT: u64 = 128 * 1024 * 1024;
    response.body_mut().with_config().limit(LIMIT).read_json().context("unexpected response")
}

fn read_osv<T: DeserializeOwned>(response: Result<Response<Body>, ureq::Error>) -> Result<T> {
    let mut response = response.context("cannot reach the database")?;
    if response.status() != 200 {
        bail!("the database answered with HTTP {}", response.status().as_u16());
    }
    read_json(&mut response)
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
    fn latest_release_on_gitlab() {
        let latest = |tags: &[&str]| {
            let release = |tag: &&str| GitLabRelease {
                tag_name: tag.trim_start_matches('+').into(),
                upcoming_release: tag.starts_with('+'),
                assets: GitLabAssets { links: Vec::new() },
            };
            latest_on_gitlab(tags.iter().map(release).collect()).map(|r| r.tag_name).map_err(|e| e.to_string())
        };
        // As gitlab-runner had them in December 2026.
        assert_eq!(latest(&["v19.5.6", "v19.6.3", "v19.7.0"]).unwrap(), "v19.7.0");
        assert_eq!(latest(&["+v3.0", "v2.0-rc1", "v1.9"]).unwrap(), "v1.9");
        assert_eq!(latest(&["tiger", "snowball"]).unwrap(), "tiger");
        assert!(latest(&["v2.0-rc1"]).unwrap_err().contains("@v2.0-rc1"));
        assert!(latest(&[]).unwrap_err().contains("--build"));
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
