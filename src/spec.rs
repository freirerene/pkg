//! Parsing of what the user types to name a package: `owner/repo[@tag]`, a URL or a directory.

use std::{
    fmt,
    path::{Path, PathBuf, absolute},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// A site that hosts repositories and has releases with files attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Host {
    GitHub,
    GitLab,
    Codeberg,
}

impl Host {
    pub fn domain(self) -> &'static str {
        match self {
            Host::GitHub => "github.com",
            Host::GitLab => "gitlab.com",
            Host::Codeberg => "codeberg.org",
        }
    }

    fn from_domain(domain: &str) -> Option<Self> {
        let domain = domain.to_lowercase();
        let domain = domain.strip_prefix("www.").unwrap_or(&domain);
        [Host::GitHub, Host::GitLab, Host::Codeberg].into_iter().find(|h| h.domain() == domain)
    }
}

/// Where a package comes from, which is also its identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Origin {
    /// A project on a known site. `path` is `owner/repo`, or longer for GitLab's subgroups.
    Forge { host: Host, path: String },
    /// Any other repository: an absolute path, or something that git can clone.
    Git { url: String },
}

impl Origin {
    /// Reads back what `Display` wrote.
    fn from_canonical(text: &str) -> Self {
        let is_forge = !text.starts_with('/') && !text.contains(':');
        if !is_forge {
            return Origin::Git { url: text.into() };
        }
        match text.split_once('/').and_then(|(domain, path)| Some((Host::from_domain(domain)?, path))) {
            Some((host, path)) => Origin::Forge { host, path: path.into() },
            None => Origin::Forge { host: Host::GitHub, path: text.into() },
        }
    }

    /// The bare name of the repository.
    pub fn name(&self) -> &str {
        let (Origin::Forge { path: text, .. } | Origin::Git { url: text }) = self;
        let name = text.trim_end_matches('/').rsplit(['/', ':']).next().unwrap_or_default();
        name.strip_suffix(".git").unwrap_or(name)
    }

    /// The project's public address, if it has one.
    pub fn web_url(&self) -> Option<String> {
        match self {
            Origin::Forge { host, path } => Some(format!("https://{}/{path}", host.domain())),
            Origin::Git { .. } => None,
        }
    }

    /// Another repository of the same owner, or in the same place, and how to clone it.
    pub fn sibling(&self, clone_url: &str, name: &str) -> (Self, String) {
        let replace = |text: &str, name: &str| {
            let text = text.trim_end_matches('/');
            let start = text.rfind(['/', ':']).map_or(0, |i| i + 1);
            format!("{}{name}", &text[..start])
        };
        let name_in = |url: &str| if url.ends_with(".git") { format!("{name}.git") } else { name.to_string() };
        let url = replace(clone_url, &name_in(clone_url));
        let origin = match self {
            Origin::Forge { host, path } => Origin::Forge { host: *host, path: replace(path, name) },
            Origin::Git { .. } => Origin::Git { url: url.clone() },
        };
        (origin, url)
    }

    /// The path of a local repository.
    pub fn local_path(&self) -> Option<&Path> {
        match self {
            Origin::Git { url } if url.starts_with('/') => Some(Path::new(url)),
            _ => None,
        }
    }

    pub fn is_same(&self, other: &Self) -> bool {
        self.store_path() == other.store_path()
    }

    /// The directory for this package below the store's `packages/`, always two levels deep.
    pub fn store_path(&self) -> PathBuf {
        if let Origin::Forge { host: Host::GitHub, path } = self {
            return path.to_lowercase().into(); // Names on GitHub are case-insensitive.
        }
        // GitHub's owners have no dots, so these cannot collide with them.
        let (group, id) = match self {
            Origin::Forge { host, path } => (host.domain(), path.to_lowercase()),
            Origin::Git { url } => ("repos.git", url.clone()),
        };
        let hash: String = Sha256::digest(id.as_bytes())[..4].iter().map(|b| format!("{b:02x}")).collect();
        // Build systems get to see this path, and many choke on special characters.
        let safe = |c: char| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '-' };
        let name: String = self.name().to_lowercase().chars().take(100).map(safe).collect();
        Path::new(group).join(format!("{name}-{hash}"))
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Forge { host: Host::GitHub, path } => write!(f, "{path}"),
            Origin::Forge { host, path } => write!(f, "{}/{path}", host.domain()),
            Origin::Git { url } => write!(f, "{url}"),
        }
    }
}

impl Serialize for Origin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Origin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Origin::from_canonical(&String::deserialize(deserializer)?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub origin: Origin,
    /// The tag, branch or commit after the `@`.
    pub reference: Option<String>,
    /// What to clone when building from source.
    pub clone_url: String,
}

impl Spec {
    /// Accepts, all with an optional `@reference`:
    ///
    /// - `owner/repo` on GitHub, `gitlab.com/group/repo`, `codeberg.org/owner/repo`
    /// - `https://host/path`, including release pages on those sites
    /// - `ssh://user@host/path` and `user@host:path`
    /// - directories, if they start with `/`, `./` or `../`, or are `.` or `..`
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let spec = Self::parse_any(input).with_context(|| format!("invalid package '{input}'"))?;
        if let Some(reference) = &spec.reference
            && (reference.is_empty()
                || reference.starts_with('-')
                || reference.contains(|c: char| c.is_whitespace() || c.is_control()))
        {
            bail!("invalid package '{input}': bad tag, branch or commit after '@'");
        }
        Ok(spec)
    }

    fn parse_any(s: &str) -> Result<Self> {
        if s.contains(char::is_control) {
            bail!("it contains control characters");
        }
        if s.starts_with(['/', '.']) {
            return Self::local(s);
        }
        if let Some(path) = s.strip_prefix("file://") {
            return Self::local(path);
        }
        if let Some((scheme, rest)) = s.split_once("://") {
            let Some((authority, path)) = rest.split_once('/') else { bail!("the URL has no path") };
            return Self::url(scheme, authority, path);
        }
        // user@host:path, where the host may be an alias from ~/.ssh/config.
        if let Some((host, path)) = s.split_once(':')
            && !host.contains('/')
        {
            return Self::ssh(host, path, ':', "");
        }

        match s.split_once('/') {
            Some((domain, path)) if domain.contains('.') => match Host::from_domain(domain) {
                Some(host) => Self::forge(host, path, None),
                None => bail!("unknown site '{domain}'; use the full https:// or ssh:// URL of the repository"),
            },
            Some(_) => Self::forge(Host::GitHub, s, None),
            None => bail!("expected owner/repo, a URL, or a directory such as ./{s}"),
        }
    }

    fn url(scheme: &str, authority: &str, path: &str) -> Result<Self> {
        match scheme {
            "ssh" => return Self::ssh(authority, path, '/', "ssh://"),
            "https" | "http" => {}
            _ => bail!("'{scheme}' URLs are not supported; use https or ssh"),
        }
        if authority.contains('@') {
            // Where others have a user name, sites accept a token. It would end up in the receipt,
            // which everyone can read.
            bail!("it contains a user name, token or password; set up a git credential helper instead");
        }
        if let Some(host) = Host::from_domain(authority) {
            return Self::forge(host, path, None);
        }
        let is_here = ["localhost", "127.0.0.1", "[::1]"]
            .iter()
            .any(|h| authority.strip_prefix(h).is_some_and(|rest| rest.is_empty() || rest.starts_with(':')));
        if scheme == "http" && !is_here {
            bail!("anyone on the way could change what comes through http; use https or ssh");
        }
        let (path, reference) = split_reference(path);
        Self::git(format!("{scheme}://{authority}/{path}"), reference)
    }

    fn ssh(authority: &str, path: &str, separator: char, scheme: &str) -> Result<Self> {
        // Git and ssh would take a leading '-' for an option, and git would take "ext::command" for
        // something to run.
        if authority.is_empty() || authority.starts_with('-') || path.is_empty() || path.starts_with(':') {
            bail!("bad host or path");
        }
        let (path, reference) = split_reference(path);
        let url = format!("{scheme}{authority}{separator}{path}");
        let domain = authority.rsplit('@').next().unwrap_or(authority);
        match Host::from_domain(domain) {
            // Keep the URL, since the user seems to have keys set up for it.
            Some(host) => Ok(Spec { reference, ..Self::forge(host, path, Some(url))? }),
            None => Self::git(url, reference),
        }
    }

    fn git(url: String, reference: Option<String>) -> Result<Self> {
        let url = url.trim_end_matches('/').to_string();
        let origin = Origin::Git { url: url.clone() };
        if matches!(origin.name(), "" | "." | "..") {
            bail!("the URL does not name a repository");
        }
        Ok(Spec { origin, reference, clone_url: url })
    }

    fn forge(host: Host, path: &str, clone_url: Option<String>) -> Result<Self> {
        // Tags may contain both '@' and '/', names neither.
        let (path, mut reference) = match path.split_once('@') {
            Some((path, reference)) => (path, Some(reference.to_string())),
            None => (path, None),
        };
        let mut path = path.trim_matches('/');
        // Addresses of release pages. GitLab puts "/-/" before everything but the project.
        for marker in ["/releases/tag/", "/-/releases/"] {
            if reference.is_none()
                && let Some((project, tag)) = path.split_once(marker)
            {
                (path, reference) = (project, Some(tag.to_string()));
            }
        }
        let path = path.strip_suffix(".git").unwrap_or(path);

        let parts: Vec<&str> = path.split('/').collect();
        let valid_length = if host == Host::GitLab { parts.len() >= 2 } else { parts.len() == 2 };
        if !valid_length {
            bail!("expected {}", if host == Host::GitLab { "group/repo" } else { "owner/repo" });
        }
        // These become directory names and parts of URLs, so be strict.
        let valid = |part: &&str| {
            !matches!(*part, "" | "." | "..")
                && part.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        if !parts.iter().all(valid) {
            bail!("bad owner or repository name");
        }
        let clone_url = clone_url.unwrap_or_else(|| format!("https://{}/{path}.git", host.domain()));
        Ok(Spec { origin: Origin::Forge { host, path: path.into() }, reference, clone_url })
    }

    fn local(text: &str) -> Result<Self> {
        let (path, reference) = if Path::new(text).exists() { (text, None) } else { split_reference(text) };
        // It may be gone already when removing a package.
        let mut path = Path::new(path).canonicalize().or_else(|_| absolute(path))?;
        if path.file_name().is_some_and(|n| n == ".git") {
            path.pop();
        }
        Self::git(path.to_str().context("the path is not valid UTF-8")?.into(), reference)
    }
}

impl fmt::Display for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.origin.fmt(f)
    }
}

/// Splits `path@reference`. Directories may have names like `@home`, so an '@' that starts a
/// path component does not count.
fn split_reference(path: &str) -> (&str, Option<String>) {
    let at = path.rmatch_indices('@').map(|(i, _)| i).find(|&i| i > 0 && !path[..i].ends_with('/'));
    match at {
        Some(i) => (&path[..i], Some(path[i + 1..].into())),
        None => (path, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parses and returns the canonical name, reference and clone URL.
    fn ok(input: &str) -> (String, Option<String>, String) {
        let s = Spec::parse(input).unwrap_or_else(|e| panic!("{input}: {e:#}"));
        assert_eq!(Origin::from_canonical(&s.to_string()), s.origin, "{input} must survive the receipt");
        (s.to_string(), s.reference, s.clone_url)
    }

    #[test]
    fn siblings() {
        for (input, origin, url) in [
            ("o/app", "o/lib", "https://github.com/o/lib"),
            ("git@github.com:o/app.git", "o/lib", "git@github.com:o/lib.git"),
            ("me@nas:app.git", "me@nas:lib.git", "me@nas:lib.git"),
            ("/src/app", "/src/lib", "/src/lib"),
        ] {
            let spec = Spec::parse(input).unwrap();
            let (sibling, sibling_url) = spec.origin.sibling(&spec.clone_url, "lib");
            assert_eq!(
                (sibling.to_string().as_str(), sibling_url.trim_end_matches(".git")),
                (origin, url.trim_end_matches(".git"))
            );
        }
    }

    #[test]
    fn forges() {
        for (input, name, clone_url) in [
            ("sharkdp/fd", "sharkdp/fd", "https://github.com/sharkdp/fd.git"),
            ("github.com/sharkdp/fd", "sharkdp/fd", "https://github.com/sharkdp/fd.git"),
            ("https://www.github.com/sharkdp/fd/", "sharkdp/fd", "https://github.com/sharkdp/fd.git"),
            ("git@github.com:sharkdp/fd.git", "sharkdp/fd", "git@github.com:sharkdp/fd.git"),
            ("ssh://git@github.com/sharkdp/fd.git", "sharkdp/fd", "ssh://git@github.com/sharkdp/fd.git"),
            ("gitlab.com/a/b/c", "gitlab.com/a/b/c", "https://gitlab.com/a/b/c.git"),
            ("https://codeberg.org/a/b.git", "codeberg.org/a/b", "https://codeberg.org/a/b.git"),
        ] {
            assert_eq!(ok(input), (name.into(), None, clone_url.into()), "{input}");
        }
    }

    #[test]
    fn git_urls() {
        for (input, url) in [
            ("nas:repos/tool", "nas:repos/tool"),
            ("me@192.168.1.5:/srv/git/tool.git", "me@192.168.1.5:/srv/git/tool.git"),
            ("ssh://me@nas:2222/srv/tool.git/", "ssh://me@nas:2222/srv/tool.git"),
            ("https://git.example.com/a/tool.git", "https://git.example.com/a/tool.git"),
            ("nas:/volume/@home/tool", "nas:/volume/@home/tool"),
            ("http://localhost:3000/a/tool", "http://localhost:3000/a/tool"),
        ] {
            assert_eq!(ok(input), (url.into(), None, url.into()), "{input}");
            assert_eq!(Spec::parse(input).unwrap().origin.name(), "tool");
        }
    }

    #[test]
    fn references() {
        for (input, name, reference) in [
            ("o/r@cli/v1.0", "o/r", "cli/v1.0"),
            ("o/r@@o/r@1.0", "o/r", "@o/r@1.0"),
            ("git@github.com:o/r.git@v1.0", "o/r", "v1.0"),
            ("https://github.com/o/r/releases/tag/cli/v1", "o/r", "cli/v1"),
            ("https://gitlab.com/g/s/r/-/releases/v1", "gitlab.com/g/s/r", "v1"),
            ("me@nas:/srv/@home/r.git@feature/x", "me@nas:/srv/@home/r.git", "feature/x"),
            ("ssh://me@nas/r@main", "ssh://me@nas/r", "main"),
            ("/nonexistent/r@v1", "/nonexistent/r", "v1"),
        ] {
            let (got_name, got_reference, _) = ok(input);
            assert_eq!((got_name.as_str(), got_reference.as_deref()), (name, Some(reference)), "{input}");
        }
    }

    #[test]
    fn directories() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let odd = root.join("with@sign");
        std::fs::create_dir_all(odd.join(".git")).unwrap();
        let odd = odd.to_str().unwrap();
        assert_eq!(ok(odd), (odd.into(), None, odd.into()));
        assert_eq!(ok(&format!("{odd}/.git")).0, odd);
        assert_eq!(ok(&format!("file://{odd}@v1")), (odd.into(), Some("v1".into()), odd.into()));
        assert_eq!(ok(".").0, std::env::current_dir().unwrap().canonicalize().unwrap().to_str().unwrap());
    }

    #[test]
    fn rejected() {
        for input in [
            "",
            "fd",
            "a/b/c",
            "x/..",
            "o/r@",
            "o/r@--upload-pack=x",
            "o /r",
            "github.com/o/r/../../x",
            "gitlab.com/o",
            "git.example.com/a/b",
            "https://me:secret@git.example.com/r",
            "https://token@github.com/o/r",
            "http://git.example.com/a/r",
            "http://localhost.example.com/r",
            "ext::sh -c x",
            "ftp://host/r",
            "-oProxyCommand=x:r",
            "ssh://-oProxyCommand=x/r",
            "nas:",
        ] {
            assert!(Spec::parse(input).is_err(), "{input} should be rejected");
        }
    }

    #[test]
    fn store_paths() {
        let path = |input: &str| Spec::parse(input).unwrap().origin.store_path().to_str().unwrap().to_string();
        assert_eq!(path("ShArk/FD"), "shark/fd");
        assert!(path("gitlab.com/a/b/c").starts_with("gitlab.com/c-"));
        assert!(path("nas:my tool").starts_with("repos.git/my-tool-"));
        assert_ne!(path("nas:a/tool"), path("nas:b/tool"));
        for input in ["nas:a/tool", "/a/b c", "gitlab.com/a/b/c"] {
            assert_eq!(Path::new(&path(input)).components().count(), 2);
        }
    }
}
