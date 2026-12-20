//! Looking up known vulnerabilities of a release.
//!
//! Two sources are combined, because neither is complete: the advisories that projects publish
//! in their own GitHub repository, and OSV (osv.dev), which tracks CVEs by repository and tag.
//! OSV also knows about the libraries that a program is built from.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    env::consts,
    thread,
};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    forge::Client,
    lockfile::Dependency,
    spec::{Host, Origin},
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
    /// The dependency that has it, if it is not the program itself.
    dependency: Option<String>,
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
    /// Whether this is a project that the sources could know by name.
    is_public: bool,
    /// How many dependencies were looked up.
    dependencies: usize,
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

    /// The vulnerabilities in this report that are in none of the others.
    pub fn not_in<'a>(&'a self, others: &[&Report]) -> Vec<&'a Vulnerability> {
        let is_known = |v: &Vulnerability| others.iter().any(|o| o.found.iter().any(|f| f.is_same(v)));
        self.found.iter().filter(|v| !is_known(v)).collect()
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
                let scope = if self.is_public { "" } else { " (looked up by commit only)" };
                let dependencies = match self.dependencies {
                    0 => String::new(),
                    n => format!(", nor in {}", count(n, "dependency", "dependencies")),
                };
                println!("{name}: no known vulnerabilities{scope}{dependencies}");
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
        let place = v.dependency.as_ref().map_or_else(String::new, |d| format!("in {d}, "));
        println!("  {:<8}  {}  {} ({place}{fixed})", v.severity.label(), v.id(), v.summary);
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
pub fn clean(text: &str) -> String {
    const MAX: usize = 100;
    let text: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(MAX) {
        Some((end, _)) => format!("{}...", text[..end].trim_end()),
        None => text,
    }
}

/// The state of a project to check.
#[derive(Debug, Clone, Copy)]
pub enum Revision<'a> {
    Release {
        tag: &'a str,
        /// What the programs say that they were built from.
        dependencies: &'a [Dependency],
    },
    Commit {
        commit: &'a str,
        /// The closest tag at or before it.
        tag: Option<&'a str>,
        /// What it gets built from, as far as known.
        dependencies: &'a [Dependency],
    },
}

/// Everything needed to check any version of one repository.
pub struct Checker<'a> {
    client: &'a Client,
    project_url: Option<String>,
    advisories: Result<Vec<Advisory>, String>,
}

impl<'a> Checker<'a> {
    pub fn new(client: &'a Client, origin: &Origin) -> Self {
        let advisories = match origin {
            Origin::Forge { host: Host::GitHub, path } => {
                client.github_advisories(path).map_err(|e| format!("GitHub advisories: {e:#}"))
            }
            _ => Ok(Vec::new()), // Other sites have nothing of the kind.
        };
        Checker { client, project_url: origin.web_url(), advisories }
    }

    pub fn check(&self, revision: Revision) -> Report {
        let mut report = Report { is_public: self.project_url.is_some(), ..Report::default() };
        if let Some(url) = &self.project_url {
            report.advisories_url = format!("{url}/security/advisories");
        }
        let tag = match revision {
            Revision::Release { tag, .. } => Some(tag),
            Revision::Commit { tag, .. } => tag,
        };
        let version = tag.and_then(Version::from_tag);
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
        match self.ask_osv(revision, version.as_ref()) {
            Ok(found) => found.into_iter().for_each(|v| report.add(v)),
            Err(error) => report.failures.push(format!("OSV: {error:#}")),
        }
        let (Revision::Release { dependencies, .. } | Revision::Commit { dependencies, .. }) = revision;
        self.with_dependencies(report, dependencies)
    }

    /// Adds what is known about the dependencies to a report.
    pub fn with_dependencies(&self, mut report: Report, dependencies: &[Dependency]) -> Report {
        if !dependencies.is_empty() {
            match self.check_dependencies(dependencies, &mut report.failures) {
                Ok(found) => {
                    found.into_iter().for_each(|v| report.add(v));
                    report.dependencies = dependencies.len();
                }
                Err(error) => report.failures.push(format!("OSV, for dependencies: {error:#}")),
            }
        }
        // The other source may have settled it.
        let found = &report.found;
        report.unclear.retain(|u| !found.iter().any(|f| f.is_same(u)));
        report.found.sort_by_key(|v| (Reverse(v.severity), Reverse(v.id().to_string())));
        report
    }

    fn ask_osv(&self, revision: Revision, version: Option<&Version>) -> anyhow::Result<Vec<Vulnerability>> {
        let mut found = Vec::new();
        match (revision, &self.project_url) {
            (Revision::Release { tag, .. }, Some(url)) => {
                for record in self.client.osv_by_tag(url, tag)?.iter().filter(|r| r.withdrawn.is_none()) {
                    if let Some(fixed_in) = record.affects(url, tag, version) {
                        found.push(record.to_vulnerability(fixed_in));
                    }
                }
            }
            (Revision::Release { .. }, None) => {}
            // Unlike tags, commits are matched exactly.
            (Revision::Commit { commit, .. }, _) => {
                for record in self.client.osv_by_commit(commit)?.iter().filter(|r| r.withdrawn.is_none()) {
                    found.push(record.to_vulnerability(record.first_fix_after(version)));
                }
            }
        }
        Ok(found)
    }

    /// Missing details of one vulnerability are no reason to keep quiet about the others.
    fn check_dependencies(
        &self,
        dependencies: &[Dependency],
        failures: &mut Vec<String>,
    ) -> anyhow::Result<Vec<Vulnerability>> {
        let query = |d: &Dependency| match &d.commit {
            Some(commit) => json!({ "commit": commit }),
            None => json!({ "package": { "ecosystem": d.ecosystem.name(), "name": d.name }, "version": d.version }),
        };
        let ids = self.client.osv_batch(&dependencies.iter().map(query).collect::<Vec<_>>())?;

        // Usually there are few, but in a project that nobody has touched for years it adds up.
        const WORKERS: usize = 8;
        let unique: Vec<&String> = ids.iter().flatten().collect::<BTreeSet<_>>().into_iter().collect();
        let mut records = BTreeMap::new();
        for batch in unique.chunks(WORKERS) {
            let fetched: Vec<_> = thread::scope(|scope| {
                let threads: Vec<_> = batch.iter().map(|id| scope.spawn(|| self.client.osv_record(id))).collect();
                threads.into_iter().map(|t| t.join().expect("lookup panicked")).collect()
            });
            for (id, record) in batch.iter().zip(fetched) {
                match record {
                    Ok(record) => drop(records.insert(*id, record)),
                    Err(error) => failures.push(format!("OSV, for {}: {error:#}", clean(id))),
                }
            }
        }

        let found = dependencies.iter().zip(&ids);
        let found =
            found.map(|(d, ids)| in_dependency(d, &ids.iter().filter_map(|id| records.get(id)).collect::<Vec<_>>()));
        Ok(found.flatten().collect())
    }
}

/// Turns what OSV returned for a dependency into what matters on this machine.
fn in_dependency(dependency: &Dependency, records: &[&OsvRecord]) -> Vec<Vulnerability> {
    let records: Vec<_> = records.iter().filter(|r| r.withdrawn.is_none()).collect();
    // Several databases have the same bug, but only RustSec says which systems it is about.
    let elsewhere: Vec<&str> =
        records.iter().filter(|r| r.is_for_other_systems(dependency)).flat_map(|r| r.names()).collect();
    let relevant = records.iter().filter(|r| !r.is_informational(dependency));
    let relevant = relevant.filter(|r| !r.names().any(|n| elsewhere.contains(&n)));
    relevant
        .map(|record| Vulnerability {
            dependency: Some(clean(&format!("{} {}", dependency.name, dependency.version))),
            ..record.to_vulnerability(record.dependency_fix(dependency))
        })
        .collect()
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
            dependency: None,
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
    /// Anything goes here, depending on where the record is from.
    #[serde(default)]
    database_specific: Value,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    score: String,
}

#[derive(Debug, Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ecosystem_specific: Value,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    ecosystem: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct OsvRange {
    repo: Option<String>,
    #[serde(default)]
    events: Vec<OsvEvent>,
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
    fn affects(&self, project_url: &str, tag: &str, version: Option<&Version>) -> Option<Option<String>> {
        let is_ours = |r: &&OsvRange| {
            r.repo.as_deref().is_some_and(|r| r.trim_end_matches(".git").eq_ignore_ascii_case(project_url))
        };
        for affected in &self.affected {
            let ranges: Vec<&OsvRange> = affected.ranges.iter().filter(is_ours).collect();
            if ranges.is_empty() {
                continue;
            }
            let mut extracted = ranges.iter().flat_map(|r| &r.database_specific.extracted_events);
            let in_range = version.and_then(|v| extracted.find(|e| e.contains(v)));
            if in_range.is_some() || affected.versions.iter().any(|v| v == tag) {
                let fix = in_range.and_then(|e| e.fixed()).map(|(text, _)| text.to_string());
                return Some(fix.or_else(|| self.first_fix_after(version)));
            }
        }
        None
    }

    /// The lowest version with a fix that is newer than the given one.
    fn first_fix_after(&self, version: Option<&Version>) -> Option<String> {
        let ranges = self.affected.iter().flat_map(|a| &a.ranges);
        let fixes = ranges.flat_map(|r| &r.database_specific.extracted_events).filter_map(OsvExtracted::fixed);
        let newer = fixes.filter(|(_, fix)| version.is_some_and(|v| fix > v));
        newer.min_by(|a, b| a.1.cmp(&b.1)).map(|(text, _)| text.to_string())
    }

    fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(&self.id).chain(&self.aliases).map(String::as_str)
    }

    fn about<'a>(&'a self, dependency: &'a Dependency) -> impl Iterator<Item = &'a OsvAffected> {
        let is_it = |p: &OsvPackage| p.ecosystem == dependency.ecosystem.name() && p.name == dependency.name;
        self.affected.iter().filter(move |a| a.package.as_ref().is_some_and(is_it))
    }

    /// RustSec also has notices, for example that a crate is no longer maintained.
    fn is_informational(&self, dependency: &Dependency) -> bool {
        self.about(dependency).any(|a| a.database_specific["informational"].is_string())
    }

    fn is_for_other_systems(&self, dependency: &Dependency) -> bool {
        let excludes = |list: &Value, ours: &str| {
            list.as_array().is_some_and(|l| !l.is_empty() && !l.iter().any(|v| v.as_str() == Some(ours)))
        };
        let mut about = self.about(dependency).map(|a| &a.ecosystem_specific["affects"]).peekable();
        about.peek().is_some() && about.all(|a| excludes(&a["os"], consts::OS) || excludes(&a["arch"], consts::ARCH))
    }

    /// The lowest version of a dependency with the fix that is newer than the one in use.
    fn dependency_fix(&self, dependency: &Dependency) -> Option<String> {
        let current = Version::parse(&dependency.version)?;
        let events = self.about(dependency).flat_map(|a| &a.ranges).flat_map(|r| &r.events);
        let fixes = events.filter_map(|e| e.fixed.as_deref()).filter_map(|f| Some((f, Version::parse(f)?)));
        fixes.filter(|(_, fix)| *fix > current).min_by(|a, b| a.1.cmp(&b.1)).map(|(text, _)| text.to_string())
    }

    fn to_vulnerability(&self, fixed_in: Option<String>) -> Vulnerability {
        let rating = Severity::parse(self.database_specific["severity"].as_str().unwrap_or_default());
        let summary = self.summary.as_deref().or(self.details.as_deref()).unwrap_or_default();
        Vulnerability {
            ids: self.names().map(clean).collect(),
            severity: self.severity.iter().map(|s| cvss3_severity(&s.score)).max().unwrap_or(rating).max(rating),
            summary: clean(summary),
            fixed_in: fixed_in.map(|f| clean(&f)),
            url: format!("https://osv.dev/vulnerability/{}", clean(&self.id)),
            dependency: None,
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
    use serde_json::from_value;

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
        let check = |record: &OsvRecord, tag: &str| {
            record.affects("https://github.com/O/r", tag, Version::from_tag(tag).as_ref())
        };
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
    fn only_relevant_dependency_records_count() {
        let record = |id: &str, alias: &str, os: Value, informational: Value| -> OsvRecord {
            from_value(json!({
                "id": id, "aliases": [alias], "summary": "It breaks", "database_specific": { "severity": "HIGH" },
                "affected": [{
                    "package": { "ecosystem": "crates.io", "name": "mio" },
                    "ranges": [{ "type": "SEMVER", "events": [
                        { "introduced": "0" }, { "fixed": "0.7.9" }, { "introduced": "0.8.0" }, { "fixed": "0.8.11" },
                    ] }],
                    "ecosystem_specific": { "affects": { "arch": [], "os": os } },
                    "database_specific": { "informational": informational },
                }],
            }))
            .unwrap()
        };
        let mio =
            Dependency { name: "mio".into(), version: "0.8.10".into(), commit: None, ecosystem: Default::default() };
        let check = |records: &[&OsvRecord]| in_dependency(&mio, records);
        let github = record("GHSA-1", "CVE-1", json!([]), Value::Null);

        let found = check(&[&github, &record("RUSTSEC-1", "CVE-1", json!(["linux", "macos"]), Value::Null)]);
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].severity, found[0].fixed_in.as_deref()), (Severity::High, Some("0.8.11")));
        assert_eq!(found[0].dependency.as_deref(), Some("mio 0.8.10"));
        // As for RUSTSEC-2024-0019, of which GitHub's version does not say that it is about Windows.
        assert_eq!(check(&[&github, &record("RUSTSEC-1", "CVE-1", json!(["windows"]), Value::Null)]).len(), 0);
        assert_eq!(check(&[&github, &record("RUSTSEC-2", "CVE-2", json!(["windows"]), Value::Null)]).len(), 1);
        assert_eq!(check(&[&record("RUSTSEC-3", "", json!([]), json!("unmaintained"))]).len(), 0);
    }

    #[test]
    fn reports_merge_by_alias_and_compare() {
        let vulnerability = |ids: &[&str], severity, fixed_in: Option<&str>| Vulnerability {
            ids: ids.iter().map(|s| s.to_string()).collect(),
            severity,
            summary: String::new(),
            fixed_in: fixed_in.map(Into::into),
            url: String::new(),
            dependency: None,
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
        let introduced: Vec<_> = new.not_in(&[&old]).iter().map(|v| v.id()).collect();
        assert_eq!(introduced, ["GHSA-b"]);
    }

    #[test]
    fn untrusted_text_is_cleaned() {
        assert_eq!(clean("evil\x1b[2J\n  text\r"), "evil [2J text");
        assert!(clean(&"ä".repeat(500)).ends_with("ä..."));
    }
}
