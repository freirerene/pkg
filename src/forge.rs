//! Talking to GitHub, GitLab, Codeberg and OSV: releases, their files, and vulnerabilities.

use std::{
    cmp::Reverse,
    env,
    fs::File,
    io::{Read, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use ureq::{Agent, Body, http::Response};

use crate::{
    spec::Host,
    version::Version,
    vulns::{Advisory, OsvRecord},
};

#[derive(Debug, Default, Deserialize)]
pub struct Release {
    pub tag_name: String,
    pub assets: Vec<Asset>,
    /// According to the site, not the project.
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
}

impl Release {
    /// For how many days it has been out, if known.
    pub fn days_old(&self) -> Option<u64> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        Some(now.saturating_sub(unix_time(self.published_at.as_deref()?)?) / DAY)
    }
}

/// What a search finds.
#[derive(Debug, Deserialize)]
pub struct Project {
    #[serde(alias = "path_with_namespace")]
    pub full_name: String,
    pub description: Option<String>,
    #[serde(alias = "stargazers_count", alias = "stars_count", alias = "star_count", default)]
    pub stars: u64,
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

/// Variables with what gives access to the user's accounts.
pub const TOKENS: [&str; 4] = ["GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "CODEBERG_TOKEN"];

pub struct Client {
    agent: Agent,
    github: Site,
    gitlab: Site,
    codeberg: Site,
    osv_api: String,
    /// GitHub's website, if it can stand in for the API.
    github_web: Option<String>,
    progress: MultiProgress,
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
    released_at: Option<String>,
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
        Release {
            tag_name: release.tag_name,
            assets: release.assets.links.into_iter().map(asset).collect(),
            published_at: release.released_at,
            prerelease: release.upcoming_release,
            draft: false,
        }
    }
}

impl Client {
    pub fn from_env() -> Self {
        let var = |name| env::var(name).ok().filter(|v: &String| !v.is_empty());
        let github_web = match var("PKG_GITHUB_API") {
            Some(_) => var("PKG_GITHUB_WEB"),
            None => Some("https://github.com".into()),
        };
        // Links in releases and redirects can lead anywhere, but not to where others could change
        // what comes back.
        let apis = ["PKG_GITHUB_API", "PKG_GITLAB_API", "PKG_CODEBERG_API", "PKG_OSV_API"];
        let https_only = !apis.iter().filter_map(|name| var(name)).any(|url| url.starts_with("http:"));
        let config = Agent::config_builder()
            .https_only(https_only)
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
            github_web,
            progress: MultiProgress::new(),
        }
    }

    fn site(&self, host: Host) -> &Site {
        match host {
            Host::GitHub => &self.github,
            Host::GitLab => &self.gitlab,
            Host::Codeberg => &self.codeberg,
        }
    }

    /// The tag of the latest release, if there is a way to learn it without using up the few
    /// requests that the API allows without a token.
    pub fn latest_tag(&self, host: Host, path: &str) -> Option<String> {
        let web = self.github_web.as_ref().filter(|_| host == Host::GitHub && self.github.token.is_none())?;
        let request = self.agent.head(format!("{web}/{path}/releases/latest"));
        let response = request.config().max_redirects(0).build().call().ok()?;
        let target = response.headers().get("location")?.to_str().ok()?;
        let tag = percent_decode(target.split_once("/releases/tag/")?.1)?;
        (!tag.is_empty() && !tag.contains(char::is_control)).then_some(tag)
    }

    /// Whether nobody needs permission to see projects there, as far as we can tell.
    pub fn is_public(&self, host: Host) -> bool {
        self.site(host).token.is_none()
    }

    /// Fetches the release with the given tag, or the latest stable one.
    pub fn release(&self, host: Host, path: &str, tag: Option<&str>) -> Result<Release> {
        checked(self.any_release(host, path, tag)?)
    }

    /// Fetches the latest stable release, or that of the product whose tags start with `prefix`.
    pub fn latest(&self, host: Host, path: &str, prefix: Option<&str>) -> Result<Release> {
        let Some(prefix) = prefix else { return self.release(host, path, None) };
        const PAGES: usize = 5;
        let api = &self.site(host).api;
        let mut releases: Vec<Release> = Vec::new();
        for page in 1..=PAGES {
            let found: Vec<Release> = if host == Host::GitLab {
                let url = format!("{api}/projects/{}/releases?per_page=100&page={page}", percent_encode(path));
                let mut response = self.api_get(host, &url)?.with_context(|| no_repository(host))?;
                read_json::<Vec<GitLabRelease>>(&mut response)?.into_iter().map(Release::from).collect()
            } else {
                let url = format!("{api}/repos/{path}/releases?per_page=100&limit=50&page={page}");
                read_json(&mut self.api_get(host, &url)?.with_context(|| no_repository(host))?)?
            };
            let is_last = found.is_empty();
            releases.extend(found);
            if is_last || newest_with_prefix(&releases, prefix).is_some() {
                break;
            }
        }
        let newest = newest_with_prefix(&releases, prefix);
        let newest =
            newest.with_context(|| format!("it has no stable release with a tag that starts with '{prefix}'"))?;
        checked(releases.swap_remove(newest))
    }

    /// Finds projects by name or description, most popular first.
    pub fn search(&self, host: Host, words: &str, limit: usize) -> Result<Vec<Project>> {
        #[derive(Deserialize)]
        struct Found {
            #[serde(alias = "data")]
            items: Vec<Project>,
        }
        let (api, words) = (&self.site(host).api, percent_encode(words));
        let url = match host {
            Host::GitHub => format!("{api}/search/repositories?q={words}&per_page={limit}"),
            Host::GitLab => format!("{api}/projects?search={words}&order_by=star_count&per_page={limit}"),
            Host::Codeberg => format!("{api}/repos/search?q={words}&sort=stars&order=desc&limit={limit}"),
        };
        let mut response = self.api_get(host, &url)?.context("it has no search")?;
        let found: Vec<Project> =
            if host == Host::GitLab { read_json(&mut response)? } else { read_json::<Found>(&mut response)?.items };
        Ok(found.into_iter().take(limit).collect())
    }

    fn any_release(&self, host: Host, path: &str, tag: Option<&str>) -> Result<Release> {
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
        let progress = self.progress.add(ProgressBar::new(size).with_style(style));
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        // The server decides when to stop, but the disk is not infinite.
        const MAX: u64 = 4 << 30;
        let limit = if asset.size > 0 { asset.size } else { MAX };
        let mut total = 0;
        loop {
            let n = reader.read(&mut buffer).with_context(|| format!("download of {} failed", asset.name))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > limit {
                bail!("{} is larger than it should be", asset.name);
            }
            hasher.update(&buffer[..n]);
            file.write_all(&buffer[..n])?;
            progress.inc(n as u64);
        }
        progress.finish_and_clear();
        Ok(hex(&hasher.finalize()))
    }

    /// Makes sure that the owner of a key has signed an asset.
    pub fn check_signature(&self, host: Host, release: &Release, asset: &Asset, key: &str, file: &Path) -> Result<()> {
        let name = format!("{}.minisig", asset.name);
        let signature = release.assets.iter().find(|a| a.name == name);
        let signature = signature.with_context(|| format!("the release has no signature for {}", asset.name))?;
        let text = self.open_asset(host, signature)?.into_body().read_to_string()?;
        let signature = Signature::decode(&text).map_err(|e| anyhow!("cannot read {name}: {e}"))?;
        let key = PublicKey::from_base64(key).map_err(|e| anyhow!("cannot read the public key: {e}"))?;
        let is_valid = key.verify(&std::fs::read(file)?, &signature, true).is_ok();
        if !is_valid {
            bail!("the signature of {} is not from the owner of the key", asset.name);
        }
        Ok(())
    }

    /// The checksum the release publishes for `asset`: the site's own digest if there is one,
    /// otherwise from a checksum file among the assets. Either SHA-256 or SHA-512.
    pub fn published_checksum(&self, host: Host, release: &Release, asset: &Asset) -> Result<Option<String>> {
        if let Some(hex) = asset.digest.as_deref().and_then(|d| d.strip_prefix("sha256:")) {
            return Ok(Some(hex.to_lowercase()));
        }
        let sidecars = ["sha256", "sha256sum", "sha256.txt", "sha512", "sha512sum", "sha512.txt"];
        let sidecars = sidecars.map(|extension| format!("{}.{extension}", asset.name));
        let is_list = |name: &str| {
            // Those of other files are of no use.
            let is_for_other = release.assets.iter().any(|a| a.name != name && name.starts_with(&a.name));
            let name = name.to_lowercase();
            const SIGNATURES: [&str; 8] = ["sig", "asc", "pem", "minisig", "sigstore", "json", "jsonl", "crt"];
            let is_signature = name.rsplit_once('.').is_some_and(|(_, e)| SIGNATURES.contains(&e));
            ["checksum", "shasum", "sha256", "sha512"].iter().any(|n| name.contains(n))
                && !is_signature
                && !is_for_other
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

/// Makes sure that what gets printed is harmless. Nobody needs such names for anything good.
fn checked(mut release: Release) -> Result<Release> {
    if release.tag_name.contains(char::is_control) {
        bail!("the name of the release contains control characters");
    }
    release.assets.retain(|a| !a.name.contains(char::is_control));
    Ok(release)
}

/// The position of the stable release with the highest version. They come newest first.
fn newest_with_prefix(releases: &[Release], prefix: &str) -> Option<usize> {
    let candidates = releases.iter().enumerate().filter(|(_, r)| !r.prerelease && !r.draft);
    let candidates: Vec<_> = candidates.filter_map(|(i, r)| Some((i, r.tag_name.strip_prefix(prefix)?))).collect();
    let versions = candidates.iter().filter_map(|(i, rest)| Some((Version::from_tag(rest)?, Reverse(*i))));
    let best = versions.filter(|(v, _)| !v.is_pre_release()).max();
    let is_unnumbered = candidates.iter().all(|(_, rest)| Version::from_tag(rest).is_none());
    best.map(|(_, Reverse(i))| i).or_else(|| candidates.first().filter(|_| is_unnumbered).map(|(i, _)| *i))
}

/// Reads a public key of minisign, or the file that has it.
pub fn parse_key(text: &str) -> Result<String> {
    let file = std::fs::read_to_string(text).ok();
    let key = file.as_deref().and_then(|t| t.lines().map(str::trim).rfind(|l| !l.is_empty())).unwrap_or(text);
    PublicKey::from_base64(key)
        .map_err(|_| anyhow!("'{text}' is neither a public key of minisign nor a file with one"))?;
    Ok(key.to_string())
}

const DAY: u64 = 24 * 60 * 60;

/// Reads a time like `2026-12-20T07:23:35Z`. Time zones would only matter by some hours.
fn unix_time(text: &str) -> Option<u64> {
    let mut numbers = text.split(|c: char| !c.is_ascii_digit()).map(|n| n.parse::<u64>().ok());
    let mut next = || numbers.next()?;
    let (year, month, day, hour, minute, second) = (next()?, next()?, next()?, next()?, next()?, next()?);
    if !(1970..10_000).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Years start in March here, so that the day that is sometimes missing is the last one.
    let (year, month) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day - 1;
    const UNTIL_1970: u64 = 719_468;
    Some((days - UNTIL_1970) * DAY + hour * 3600 + minute * 60 + second)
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

/// Finds the hash for `name` in the output of `sha256sum`, `sha512sum` or their BSD variants. A
/// sidecar file covers a single asset, so there a hash without a file name counts too.
fn find_checksum(text: &str, name: &str, sidecar: bool) -> Option<String> {
    let is_hash = |h: &&str| matches!(h.len(), 64 | 128) && h.bytes().all(|b| b.is_ascii_hexdigit());
    let is_it = |file: &str| file.trim_start_matches('*').rsplit('/').next() == Some(name);
    text.lines().find_map(|line| {
        // "SHA256 (name) = hash"
        if let Some((start, hash)) = line.rsplit_once(") = ") {
            let (kind, file) = start.split_once(" (")?;
            let length = match kind.trim() {
                "SHA256" | "SHA2-256" => 64,
                "SHA512" | "SHA2-512" => 128,
                _ => return None,
            };
            let hash = Some(hash.trim()).filter(is_hash).filter(|h| h.len() == length)?;
            return is_it(file).then(|| hash.to_lowercase());
        }
        let mut words = line.split_whitespace();
        let hash = words.next().filter(is_hash)?;
        words.next().map_or(sidecar, is_it).then(|| hash.to_lowercase())
    })
}

/// Compares a downloaded file, of which the SHA-256 is known, with what was published.
pub fn verify(asset: &Asset, expected: &str, sha256: &str, file: &Path) -> Result<()> {
    let sha512;
    let actual = if expected.len() == 128 {
        let mut hasher = Sha512::new();
        read_in_parts(&mut File::open(file)?, |bytes| hasher.update(bytes))?;
        sha512 = hex(&hasher.finalize());
        &sha512
    } else {
        sha256
    };
    if expected != actual {
        return Err(anyhow!(
            "checksum mismatch for {}: the release says {expected}, the download is {actual}",
            asset.name
        ));
    }
    Ok(())
}

/// Reads something without having all of it in memory.
pub fn read_in_parts(from: &mut impl Read, mut each: impl FnMut(&[u8])) -> std::io::Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match from.read(&mut buffer)? {
            0 => return Ok(()),
            n => each(&buffer[..n]),
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn percent_decode(s: &str) -> Option<String> {
    let mut parts = s.split('%');
    let mut bytes = parts.next()?.as_bytes().to_vec();
    for part in parts {
        bytes.push(u8::from_str_radix(part.get(..2)?, 16).ok()?);
        bytes.extend_from_slice(&part.as_bytes()[2..]);
    }
    String::from_utf8(bytes).ok()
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
        let long = "c".repeat(128);
        assert_eq!(find_checksum(&format!("{long}  tool"), "tool", false), Some(long.clone()));
        let bsd = format!("BLAKE2b (tool) = {long}\nSHA256 (other) = {b}\nSHA256 (dist/tool) = {a}\n");
        assert_eq!(find_checksum(&bsd, "tool", false), Some(a));
    }

    #[test]
    fn latest_release_on_gitlab() {
        let latest = |tags: &[&str]| {
            let release = |tag: &&str| GitLabRelease {
                tag_name: tag.trim_start_matches('+').into(),
                upcoming_release: tag.starts_with('+'),
                released_at: None,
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
    fn products_by_prefix() {
        let newest = |tags: &[&str], prefix| {
            let release = |tag: &&str| Release {
                tag_name: tag.trim_start_matches('+').into(),
                prerelease: tag.starts_with('+'),
                ..Release::default()
            };
            let releases: Vec<_> = tags.iter().map(release).collect();
            newest_with_prefix(&releases, prefix).map(|i| releases[i].tag_name.clone())
        };
        let tags = ["lib/v9.0", "+cli/v3.0", "cli/v1.9.1", "cli/v2.0-rc1", "cli/v1.10.0", "cli/v1.9.0"];
        assert_eq!(newest(&tags, "cli/").as_deref(), Some("cli/v1.10.0"));
        assert_eq!(newest(&tags, "gui/"), None);
        assert_eq!(newest(&["x-v2-rc1"], "x-"), None);
        assert_eq!(newest(&["x-tiger", "x-lion"], "x-").as_deref(), Some("x-tiger"));
    }

    #[test]
    fn times() {
        assert_eq!(unix_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_time("2000-02-29T12:30:05.123+00:00"), Some(951_827_405));
        assert_eq!(unix_time("2026-12-20T00:00:00Z"), Some(1_797_724_800));
        for bad in ["", "yesterday", "2026-13-01T00:00:00Z", "0000-01-01T00:00:00Z"] {
            assert_eq!(unix_time(bad), None);
        }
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
        assert_eq!(percent_decode("cli%2Fv1.0%2Bx").as_deref(), Some("cli/v1.0+x"));
        assert!(percent_decode("a%2").is_none() && percent_decode("a%\u{e9}b").is_none());
    }
}
