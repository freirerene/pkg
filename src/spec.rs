//! Parsing of what the user types to name a package: `owner/repo[@tag]` or a URL.

use std::fmt;

use anyhow::{Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub owner: String,
    pub repo: String,
    pub tag: Option<String>,
}

impl Spec {
    /// Accepts `owner/repo`, `github.com/owner/repo`, `https://github.com/owner/repo(.git)`,
    /// `git@github.com:owner/repo.git` and release page URLs. All but the latter take `@tag`.
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        let (rest, has_host) = if let Some(r) = strip_any(s, &["https://", "http://"]) {
            (r.to_string(), true)
        } else if let Some(r) = s.strip_prefix("ssh://") {
            (r.strip_prefix("git@").unwrap_or(r).to_string(), true)
        } else if let Some(r) = s.strip_prefix("git@") {
            (r.replacen(':', "/", 1), true)
        } else {
            (s.to_string(), false)
        };

        // Tags may contain slashes, so split them off before looking at the path.
        let (path, mut tag) = match rest.split_once('@') {
            Some((p, t)) => (p.to_string(), Some(t.to_string())),
            None => (rest, None),
        };
        let mut parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();

        if has_host || (parts.len() > 2 && parts[0].contains('.')) {
            let host = parts.remove(0);
            if !matches!(host, "github.com" | "www.github.com") {
                bail!("unsupported host '{host}': only GitHub repositories are supported for now");
            }
        }
        if tag.is_none() && parts.len() > 4 && parts[2..4] == ["releases", "tag"] {
            tag = Some(parts[4..].join("/"));
            parts.truncate(2);
        }
        let [owner, repo] = parts[..] else {
            bail!("invalid package '{input}': expected owner/repo[@tag] or a GitHub URL");
        };
        let repo = repo.strip_suffix(".git").unwrap_or(repo);
        // These become directory names, so be strict about what gets through.
        if !valid_component(owner) || !valid_component(repo) {
            bail!("invalid package '{input}': bad owner or repository name");
        }
        if tag.as_deref() == Some("") {
            bail!("invalid package '{input}': empty tag after '@'");
        }
        Ok(Spec { owner: owner.into(), repo: repo.into(), tag })
    }
}

impl fmt::Display for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.repo)
    }
}

fn strip_any<'a>(s: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    prefixes.iter().find_map(|p| s.strip_prefix(p))
}

fn valid_component(s: &str) -> bool {
    !matches!(s, "" | "." | "..") && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(input: &str) -> (String, Option<String>) {
        let s = Spec::parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        (s.to_string(), s.tag)
    }

    #[test]
    fn accepted_forms() {
        for input in [
            "sharkdp/fd",
            "github.com/sharkdp/fd",
            "https://github.com/sharkdp/fd",
            "https://github.com/sharkdp/fd/",
            "https://github.com/sharkdp/fd.git",
            "git@github.com:sharkdp/fd.git",
            "ssh://git@github.com/sharkdp/fd.git",
        ] {
            assert_eq!(ok(input), ("sharkdp/fd".into(), None), "{input}");
        }
    }

    #[test]
    fn tags() {
        let tagged = |t: &str| ("o/r".to_string(), Some(t.to_string()));
        assert_eq!(ok("o/r@v1.0"), tagged("v1.0"));
        assert_eq!(ok("o/r@cli/v1.0"), tagged("cli/v1.0"));
        assert_eq!(ok("git@github.com:o/r.git@v1.0"), tagged("v1.0"));
        assert_eq!(ok("https://github.com/o/r/releases/tag/cli/v1"), tagged("cli/v1"));
    }

    #[test]
    fn rejected_forms() {
        for input in ["", "fd", "a/b/c", "../x", "x/..", "o/r@", "o/r/../../x", "https://gitlab.com/o/r", "o /r"] {
            assert!(Spec::parse(input).is_err(), "{input} should be rejected");
        }
    }
}
