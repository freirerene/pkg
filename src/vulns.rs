//! Looking up known vulnerabilities of a release.
//!
//! Two sources are combined, because neither is complete: the advisories that projects publish
//! in their own GitHub repository, and OSV (osv.dev), which tracks CVEs by repository and tag.

use std::{cmp::Reverse, collections::BTreeSet};

use serde::Deserialize;

use crate::{
    github::Client,
    version::{Version, in_range},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn parse(text: &str) -> Self {
        match text.to_lowercase().as_str() {
            "low" => Severity::Low,
            "medium" | "moderate" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Unknown,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Severity::Unknown => "unrated",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Vulnerability {
    /// All names it goes by: CVE, GHSA, ...
    ids: BTreeSet<String>,
    severity: Severity,
    summary: String,
    fixed_in: Option<String>,
    url: String,
}

impl Vulnerability {
    fn id(&self) -> &str {
        let cve = self.ids.iter().find(|id| id.starts_with("CVE-"));
        cve.or(self.ids.first()).map_or("(no id)", |id| id)
    }

    fn is_same(&self, other: &Self) -> bool {
        !self.ids.is_disjoint(&other.ids)
    }
}

/// What is known about one version.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Most severe first.
    pub found: Vec<Vulnerability>,
    /// Advisories that may or may not apply, because their version range makes no sense to us.
    unclear: Vec<Vulnerability>,
    /// Sources that could not be consulted, and why. If there are any, an empty `found` does
    /// not mean much.
    failures: Vec<String>,
    advisories_url: String,
}

impl Report {
    fn add(&mut self, new: Vulnerability) {
        let Some(known) = self.found.iter_mut().find(|v| v.is_same(&new)) else {
            self.found.push(new);
            return;
        };
        known.ids.extend(new.ids);
        known.severity = known.severity.max(new.severity);
        known.fixed_in = known.fixed_in.take().or(new.fixed_in);
        if known.summary.is_empty() {
            known.summary = new.summary;
        }
    }

    /// The vulnerabilities in this report that are not in the other one.
    pub fn not_in<'a>(&'a self, other: &Report) -> Vec<&'a Vulnerability> {
        self.found.iter().filter(|v| !other.found.iter().any(|o| o.is_same(v))).collect()
    }

    /// Prints what the user should know about the package called `name`.
    pub fn print(&self, name: &str) {
        for failure in &self.failures {
            eprintln!("warning: {name}: vulnerability check incomplete: {failure}");
        }
        if !self.unclear.is_empty() {
            let advisories = count(self.unclear.len(), "advisory applies", "advisories apply");
            println!("{name}: cannot tell whether {advisories}, see {}", self.advisories_url);
        }
        if self.found.is_empty() {
            if self.failures.is_empty() && self.unclear.is_empty() {
                println!("{name}: no known vulnerabilities");
            }
            return;
        }
        println!("{name}: {}", count(self.found.len(), "known vulnerability", "known vulnerabilities"));
        print_list(self.found.iter());
    }
}

pub fn print_list<'a>(vulnerabilities: impl ExactSizeIterator<Item = &'a Vulnerability>) {
    const SHOWN: usize = 10;
    let more = vulnerabilities.len().saturating_sub(SHOWN);
    for v in vulnerabilities.take(SHOWN) {
        let fixed = v.fixed_in.as_ref().map_or_else(|| "no fix known".into(), |f| format!("fixed in {f}"));
        println!("  {:<8}  {}  {} ({fixed})", v.severity.label(), v.id(), v.summary);
        println!("            {}", v.url);
    }
    if more > 0 {
        println!("  ... and {more} more, none more severe than these");
    }
}

pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Makes text from the internet safe and short enough to print on one line.
fn clean(text: &str) -> String {
    const MAX: usize = 100;
    let text: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(MAX) {
        Some((end, _)) => format!("{}...", text[..end].trim_end()),
        None => text,
    }
}

/// Everything needed to check any version of one repository.
pub struct Checker<'a> {
    client: &'a Client,
    owner: &'a str,
    repo: &'a str,
    advisories: Result<Vec<Advisory>, String>,
}

impl<'a> Checker<'a> {
    pub fn new(client: &'a Client, owner: &'a str, repo: &'a str) -> Self {
        let advisories = client.advisories(owner, repo).map_err(|e| format!("GitHub advisories: {e:#}"));
        Checker { client, owner, repo, advisories }
    }

    pub fn check(&self, tag: &str) -> Report {
        let mut report = Report {
            advisories_url: format!("https://github.com/{}/{}/security/advisories", self.owner, self.repo),
            ..Report::default()
        };
        let version = Version::from_tag(tag);
        match &self.advisories {
            Ok(advisories) => {
                for advisory in advisories.iter().filter(|a| a.withdrawn_at.is_none()) {
                    match advisory.affects(version.as_ref()) {
                        Verdict::Yes(fixed_in) => report.add(advisory.to_vulnerability(fixed_in)),
                        Verdict::No => {}
                        Verdict::Unclear => report.unclear.push(advisory.to_vulnerability(None)),
                    }
                }
            }
            Err(error) => report.failures.push(error.clone()),
        }
        match self.client.osv(self.owner, self.repo, tag) {
            Ok(records) => {
                for record in records.iter().filter(|r| r.withdrawn.is_none()) {
                    if let Some(fixed_in) = record.affects(self.owner, self.repo, tag, version.as_ref()) {
                        report.add(record.to_vulnerability(fixed_in));
                    }
                }
            }
            Err(error) => report.failures.push(format!("OSV: {error:#}")),
        }
        // The other source may have settled it.
        let found = &report.found;
        report.unclear.retain(|u| !found.iter().any(|f| f.is_same(u)));
        report.found.sort_by_key(|v| (Reverse(v.severity), Reverse(v.id().to_string())));
        report
    }
}

/// A security advisory published in a GitHub repository.
#[derive(Debug, Deserialize)]
pub struct Advisory {
    ghsa_id: String,
    cve_id: Option<String>,
    html_url: String,
    summary: Option<String>,
    severity: Option<String>,
    withdrawn_at: Option<String>,
    #[serde(default)]
    vulnerabilities: Vec<AffectedPackage>,
}

#[derive(Debug, Deserialize)]
struct AffectedPackage {
    vulnerable_version_range: Option<String>,
    patched_versions: Option<String>,
}

#[derive(Debug, PartialEq)]
enum Verdict {
    /// With the version that has the fix, if known.
    Yes(Option<String>),
    No,
    Unclear,
}

impl Advisory {
    fn affects(&self, version: Option<&Version>) -> Verdict {
        let mut unclear = self.vulnerabilities.is_empty();
        for package in &self.vulnerabilities {
            match package.affects(version) {
                Verdict::No => {}
                Verdict::Unclear => unclear = true,
                yes => return yes,
            }
        }
        if unclear { Verdict::Unclear } else { Verdict::No }
    }

    fn to_vulnerability(&self, fixed_in: Option<String>) -> Vulnerability {
        Vulnerability {
            ids: [Some(&self.ghsa_id), self.cve_id.as_ref()].into_iter().flatten().map(|id| clean(id)).collect(),
            severity: Severity::parse(self.severity.as_deref().unwrap_or_default()),
            summary: clean(self.summary.as_deref().unwrap_or_default()),
            fixed_in: fixed_in.map(|f| clean(&f)),
            url: clean(&self.html_url),
        }
    }
}

impl AffectedPackage {
    fn affects(&self, version: Option<&Version>) -> Verdict {
        let Some(version) = version else { return Verdict::Unclear };
        let patched = self.patched_versions.as_deref().map(str::trim).filter(|p| !p.is_empty());
        match in_range(self.vulnerable_version_range.as_deref().unwrap_or_default(), version) {
            Some(true) => Verdict::Yes(patched.map(str::to_string)),
            Some(false) => Verdict::No,
            // The range may be gibberish, but this version has every fix.
            None => {
                let fixes: Option<Vec<_>> = patched.and_then(|p| p.split(',').map(Version::parse).collect());
                match fixes {
                    Some(fixes) if fixes.iter().all(|fix| version >= fix) => Verdict::No,
                    _ => Verdict::Unclear,
                }
            }
        }
    }
}

/// A record from osv.dev, see <https://ossf.github.io/osv-schema/>.
#[derive(Debug, Deserialize)]
pub struct OsvRecord {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    summary: Option<String>,
    details: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    score: String,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    repo: Option<String>,
    #[serde(default)]
    database_specific: OsvRangeDetails,
}

/// The version numbers that OSV derived its commit ranges from.
#[derive(Debug, Default, Deserialize)]
struct OsvRangeDetails {
    #[serde(default)]
    extracted_events: Vec<OsvExtracted>,
}

#[derive(Debug, Deserialize)]
struct OsvExtracted {
    #[serde(default)]
    range: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize)]
struct OsvEvent {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

impl OsvRecord {
    /// Returns `Some` if this version is affected, with the version that has the fix if known.
    ///
    /// OSV's search matches tags loosely and returns bugs that were fixed long before the
    /// version asked for, so its answers need checking.
    fn affects(&self, owner: &str, repo: &str, tag: &str, version: Option<&Version>) -> Option<Option<String>> {
        let ours = format!("https://github.com/{owner}/{repo}");
        for affected in &self.affected {
            let extracted: Vec<&OsvExtracted> = affected
                .ranges
                .iter()
                .filter(|r| r.repo.as_deref().is_some_and(|r| r.trim_end_matches(".git").eq_ignore_ascii_case(&ours)))
                .flat_map(|r| &r.database_specific.extracted_events)
                .collect();
            let is_ours = affected
                .ranges
                .iter()
                .any(|r| r.repo.as_deref().is_some_and(|r| r.trim_end_matches(".git").eq_ignore_ascii_case(&ours)));
            if !is_ours {
                continue;
            }
            let in_range = version.and_then(|v| extracted.iter().find(|e| e.contains(v)));
            if in_range.is_some() || affected.versions.iter().any(|v| v == tag) {
                let fix = |e: &&OsvExtracted| e.fixed().map(|(text, _)| text.to_string());
                let newer = |e: &&&OsvExtracted| e.fixed().is_some_and(|(_, fix)| version.is_some_and(|v| fix > *v));
                return Some(in_range.and_then(fix).or_else(|| extracted.iter().find(newer).and_then(fix)));
            }
        }
        None
    }

    fn to_vulnerability(&self, fixed_in: Option<String>) -> Vulnerability {
        let summary = self.summary.as_deref().or(self.details.as_deref()).unwrap_or_default();
        Vulnerability {
            ids: std::iter::once(&self.id).chain(&self.aliases).map(|id| clean(id)).collect(),
            severity: self.severity.iter().map(|s| cvss3_severity(&s.score)).max().unwrap_or(Severity::Unknown),
            summary: clean(summary),
            fixed_in: fixed_in.map(|f| clean(&f)),
            url: format!("https://osv.dev/vulnerability/{}", clean(&self.id)),
        }
    }
}

impl OsvExtracted {
    /// The fix, unless it is given as a commit.
    fn fixed(&self) -> Option<(&str, Version)> {
        self.range.iter().find_map(|e| e.fixed.as_deref()).and_then(|f| Some((f, Version::parse(f)?)))
    }

    fn contains(&self, version: &Version) -> bool {
        // Written as "1.7" or "= 1.7".
        let parse = |text: &String| Version::parse(text.trim_start_matches(['=', ' ']));
        // Without a start this is not a version range but a reference to a commit.
        let Some(introduced) = self.range.iter().find_map(|e| e.introduced.as_ref()).and_then(parse) else {
            return false;
        };
        let last = self.range.iter().find_map(|e| e.last_affected.as_ref()).and_then(parse);
        let before_end = match (self.fixed(), last) {
            (Some((_, fixed)), _) => *version < fixed,
            (None, Some(last)) => *version <= last,
            (None, None) => return false,
        };
        *version >= introduced && before_end
    }
}

/// Rates a CVSS 3.x vector by its base score. Other versions, notably 4.0 with its large lookup
/// tables, come out as unknown; GitHub's advisories usually have a rating for those.
fn cvss3_severity(vector: &str) -> Severity {
    match cvss3_score(vector) {
        Some(s) if s >= 9.0 => Severity::Critical,
        Some(s) if s >= 7.0 => Severity::High,
        Some(s) if s >= 4.0 => Severity::Medium,
        Some(s) if s > 0.0 => Severity::Low,
        _ => Severity::Unknown,
    }
}

/// See section 7.1 of <https://www.first.org/cvss/v3-1/specification-document>.
fn cvss3_score(vector: &str) -> Option<f64> {
    let metrics = vector.strip_prefix("CVSS:3.0/").or_else(|| vector.strip_prefix("CVSS:3.1/"))?;
    let metric = |name: &str| metrics.split('/').find_map(|m| m.strip_prefix(name)?.strip_prefix(':'));
    let changed = metric("S")? == "C";
    let vector = match metric("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let complexity = if metric("AC")? == "L" { 0.77 } else { 0.44 };
    let privileges = match (metric("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let interaction = if metric("UI")? == "N" { 0.85 } else { 0.62 };
    let loss = |name| match metric(name)? {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    };
    let base: f64 = 1.0 - (1.0 - loss("C")?) * (1.0 - loss("I")?) * (1.0 - loss("A")?);
    let impact = if changed { 7.52 * (base - 0.029) - 3.25 * (base - 0.02).powi(15) } else { 6.42 * base };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * vector * complexity * privileges * interaction;
    let score = (if changed { 1.08 } else { 1.0 } * (impact + exploitability)).min(10.0);
    // "Round up" to one decimal, the way the specification defines it.
    let scaled = (score * 100_000.0).round() as u64;
    Some(scaled.div_ceil(10_000) as f64 / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, from_value, json};

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn cvss() {
        // Scores from the NVD.
        for (vector, score) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ] {
            assert_eq!(cvss3_score(vector), Some(score), "{vector}");
        }
        assert_eq!(cvss3_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), None);
        assert_eq!(cvss3_score("CVSS:3.1/garbage"), None);
    }

    #[test]
    fn advisory_ranges() {
        let check = |range: &str, patched: &str, version: &str| {
            let package = AffectedPackage {
                vulnerable_version_range: Some(range.into()),
                patched_versions: Some(patched.into()),
            };
            package.affects(Some(&v(version)))
        };
        assert_eq!(check("< 0.13.1", "0.13.1", "0.13.0"), Verdict::Yes(Some("0.13.1".into())));
        assert_eq!(check("< 0.13.1", "", "0.13.0"), Verdict::Yes(None));
        assert_eq!(check("< 0.13.1", "0.13.1", "0.13.1"), Verdict::No);
        assert_eq!(check("some old ones", "1.0, 1.2.3", "1.3"), Verdict::No);
        assert_eq!(check("some old ones", "1.0, 1.2.3", "1.1"), Verdict::Unclear);
        assert_eq!(check("", "", "1.1"), Verdict::Unclear);
    }

    fn osv(repo: &str, versions: &[&str], events: Value) -> OsvRecord {
        from_value(json!({
            "id": "CVE-1",
            "affected": [{
                "ranges": [{ "type": "GIT", "repo": repo, "database_specific": { "extracted_events": events } }],
                "versions": versions,
            }],
        }))
        .unwrap()
    }

    #[test]
    fn osv_answers_are_checked() {
        let check = |record: &OsvRecord, tag: &str| record.affects("O", "r", tag, Version::from_tag(tag).as_ref());
        let repo = "https://github.com/o/r";
        // As for CVE-2023-3515, which OSV returns when asked about gitea 1.21.0.
        let fixed = json!([
            { "range": [{ "introduced": "0" }, { "fixed": "1.19.4" }], "source": "CPE_RANGE" },
            { "range": [{ "fixed": "9aaaf980f0ba15611f30568bd67bce3ec12954e2" }], "source": "REFERENCES_COMMIT" },
        ]);
        let record = osv(repo, &["v1.0.0"], fixed.clone());
        assert_eq!(check(&record, "v1.21.0"), None);
        assert_eq!(check(&record, "v1.19.3"), Some(Some("1.19.4".into())));
        assert_eq!(check(&osv("https://github.com/other/r", &["v1.0.0"], fixed), "v1.0.0"), None);

        let record =
            osv(repo, &["jq-1.7"], json!([{ "range": [{ "introduced": "= 1.7" }, { "last_affected": "= 1.7" }] }]));
        assert_eq!(check(&record, "jq-1.7"), Some(None));
        assert_eq!(check(&record, "jq-1.7.1"), None);
        // Tags without a version can still be listed by name.
        let record = osv(repo, &["nightly"], json!([]));
        assert_eq!((check(&record, "nightly"), check(&record, "stable")), (Some(None), None));
    }

    #[test]
    fn reports_merge_by_alias_and_compare() {
        let vulnerability = |ids: &[&str], severity, fixed_in: Option<&str>| Vulnerability {
            ids: ids.iter().map(|s| s.to_string()).collect(),
            severity,
            summary: String::new(),
            fixed_in: fixed_in.map(Into::into),
            url: String::new(),
        };
        let mut new = Report::default();
        new.add(vulnerability(&["GHSA-a", "CVE-1"], Severity::High, None));
        new.add(vulnerability(&["CVE-1", "GO-1"], Severity::Unknown, Some("2.0")));
        new.add(vulnerability(&["GHSA-b"], Severity::Low, None));
        assert_eq!(new.found.len(), 2);
        assert_eq!((new.found[0].id(), new.found[0].severity), ("CVE-1", Severity::High));
        assert_eq!(new.found[0].fixed_in.as_deref(), Some("2.0"));

        let mut old = Report::default();
        old.add(vulnerability(&["GO-1"], Severity::Unknown, None));
        let introduced: Vec<_> = new.not_in(&old).iter().map(|v| v.id()).collect();
        assert_eq!(introduced, ["GHSA-b"]);
    }

    #[test]
    fn untrusted_text_is_cleaned() {
        assert_eq!(clean("evil\x1b[2J\n  text\r"), "evil [2J text");
        assert!(clean(&"ä".repeat(500)).ends_with("ä..."));
    }
}
