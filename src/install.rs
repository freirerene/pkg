//! The commands: installing, updating, removing and listing packages.

use std::{
    env, fs,
    io::{IsTerminal, Write, stderr, stdin},
    thread,
};

use anyhow::{Context, Result, bail};

use crate::{
    asset, elf, extract,
    github::{self, Asset, Client, Release},
    platform::Platform,
    spec::Spec,
    store::{Receipt, Scope, Source, Store},
    version::{self, Version},
    vulns::{self, Checker, Report},
};

pub struct InstallOptions {
    pub force: bool,
    pub allow_vulnerable: bool,
    pub asset: Option<String>,
    pub bin: Vec<String>,
}

pub fn install(packages: &[String], scope: Scope, options: &InstallOptions) -> Result<()> {
    if packages.len() > 1 && (options.asset.is_some() || !options.bin.is_empty()) {
        bail!("--asset and --bin only work when installing a single package");
    }
    let specs = packages.iter().map(|p| Spec::parse(p)).collect::<Result<Vec<_>>>()?;
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let client = Client::from_env();
    for spec in &specs {
        install_one(spec, options, &store, &client).with_context(|| format!("cannot install {spec}"))?;
    }

    let on_path = env::var_os("PATH").is_some_and(|path| env::split_paths(&path).any(|p| p == store.bin_dir));
    if scope == Scope::User && !on_path {
        eprintln!("warning: {} is not in your PATH", store.bin_dir.display());
    }
    Ok(())
}

fn install_one(spec: &Spec, options: &InstallOptions, store: &Store, client: &Client) -> Result<()> {
    let release = client.release(&spec.owner, &spec.repo, spec.tag.as_deref())?;
    let name = format!("{spec} {}", release.tag_name);
    let report = Checker::new(client, &spec.owner, &spec.repo).check(&release.tag_name);
    report.print(&name);

    let pinned = spec.tag.is_some();
    let customized = options.asset.is_some() || !options.bin.is_empty();
    let previous = store.receipt(spec)?;
    if let Some(mut receipt) = previous.filter(|r| r.version == release.tag_name)
        && !options.force
        && !customized
    {
        println!("{name} is already installed");
        if receipt.pinned != pinned {
            receipt.pinned = pinned;
            store.update_receipt(&receipt)?;
            println!("{spec} will {} be updated", if pinned { "no longer" } else { "now" });
        }
        return Ok(());
    }

    if !report.found.is_empty() && !options.allow_vulnerable && !confirm("Install it anyway?") {
        bail!("{} has known vulnerabilities; use --allow-vulnerable to install it anyway", release.tag_name);
    }
    let request = Request {
        owner: &spec.owner,
        repo: &spec.repo,
        pinned,
        asset: options.asset.clone(),
        bin: &options.bin,
        force: options.force,
    };
    deploy(&request, &release, store, client)
}

/// Asks a yes/no question. Without a terminal to ask on, the answer is no.
fn confirm(question: &str) -> bool {
    if !stdin().is_terminal() || !stderr().is_terminal() {
        return false;
    }
    eprint!("{question} [y/N] ");
    let _ = stderr().flush();
    let mut answer = String::new();
    stdin().read_line(&mut answer).is_ok() && matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

struct Request<'a> {
    owner: &'a str,
    repo: &'a str,
    pinned: bool,
    asset: Option<String>,
    bin: &'a [String],
    force: bool,
}

/// Downloads, verifies, unpacks and links a release.
fn deploy(request: &Request, release: &Release, store: &Store, client: &Client) -> Result<()> {
    let name = format!("{}/{}", request.owner, request.repo);
    let host = Platform::host();
    let candidates = asset::select(release, request.repo, request.asset.as_deref(), &host)?;
    let mut obstacles = String::new();
    for (i, asset) in candidates.iter().enumerate() {
        println!("{name} {}: downloading {}", release.tag_name, asset.name);
        let staging = store.staging()?;
        let download = staging.path().join("download");
        let sha256 = fetch(asset, release, client, &download)?;

        let staged = staging.path().join("package");
        let files = staged.join("files");
        fs::create_dir_all(&files)?;
        extract::unpack(&download, &asset.name, &files).with_context(|| asset.name.clone())?;
        let binaries =
            extract::find_binaries(&files, request.repo, request.bin, &host).with_context(|| asset.name.clone())?;

        // Releases are built on some other distribution, so see whether this one will do.
        let mut problems = Vec::new();
        for binary in &binaries {
            problems.extend(elf::obstacle(&files.join(&binary.path))?);
        }
        if let Some(problem) = problems.first()
            && problems.len() == binaries.len()
        {
            if request.asset.is_none() {
                let next = if i + 1 < candidates.len() { "; trying another build" } else { "" };
                println!("{name} {}: {} will not run here: {problem}{next}", release.tag_name, asset.name);
                obstacles += &format!("\n  {}: {problem}", asset.name);
                continue;
            }
            eprintln!("warning: {} will not run here: {problem}", asset.name);
        }

        let receipt = Receipt {
            owner: request.owner.into(),
            repo: request.repo.into(),
            version: release.tag_name.clone(),
            pinned: request.pinned,
            asset_filter: request.asset.clone(),
            bin_filter: request.bin.to_vec(),
            source: Source::Release { asset: asset.name.clone(), url: asset.browser_download_url.clone(), sha256 },
            binaries,
        };
        store.commit(&staged, &receipt, request.force)?;
        println!("{name} {}: installed {} in {}", release.tag_name, commands(&receipt), store.bin_dir.display());
        return Ok(());
    }
    bail!("no build in {} runs on this system (use --asset to install one regardless):{obstacles}", release.tag_name);
}

/// Downloads an asset, verifies it and returns its SHA-256.
fn fetch(asset: &Asset, release: &Release, client: &Client, dest: &std::path::Path) -> Result<String> {
    let sha256 = client.download(asset, dest)?;
    match client.published_sha256(release, asset)? {
        Some(expected) => github::verify(asset, &expected, &sha256)?,
        None => eprintln!("warning: the release has no checksum for {}; cannot verify it", asset.name),
    }
    Ok(sha256)
}

/// What checking an installed package brought up.
struct Findings {
    latest: Release,
    /// About the installed version.
    current: Report,
    /// About the latest one, if it is an update.
    update: Option<Report>,
}

fn examine(receipt: &Receipt, client: &Client) -> Result<Findings> {
    let latest = client.release(&receipt.owner, &receipt.repo, None);
    let checker = Checker::new(client, &receipt.owner, &receipt.repo);
    let current = checker.check(&receipt.version);
    let latest = match latest {
        Ok(latest) => latest,
        // Pinned versions are often pre-releases of projects without any stable release.
        Err(_) if receipt.pinned => Release { tag_name: receipt.version.clone(), assets: Vec::new() },
        Err(error) => return Err(error),
    };
    let update = is_update(&receipt.version, &latest.tag_name).then(|| checker.check(&latest.tag_name));
    Ok(Findings { latest, current, update })
}

/// Projects may mark a maintenance release of an old series as the latest, so compare versions
/// instead of just looking for a different one.
fn is_update(installed: &str, latest: &str) -> bool {
    match (Version::from_tag(installed), Version::from_tag(latest)) {
        (Some(old), Some(new)) if old != new => new > old,
        _ => installed != latest,
    }
}

pub fn update(packages: &[String], scope: Scope, allow_vulnerable: bool) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let receipts = if packages.is_empty() {
        store.list()?
    } else {
        packages.iter().map(|p| find_installed(&store, p)).collect::<Result<_>>()?
    };
    let client = Client::from_env();

    // The checks are many small requests, so do them in parallel. Keep the order for printing.
    const WORKERS: usize = 8;
    let mut failed = 0;
    let mut vulnerable = 0;
    let mut updated = 0;
    for batch in receipts.chunks(WORKERS) {
        let findings: Vec<Result<Findings>> = thread::scope(|scope| {
            let threads: Vec<_> = batch.iter().map(|r| scope.spawn(|| examine(r, &client))).collect();
            threads.into_iter().map(|t| t.join().expect("check panicked")).collect()
        });
        for (receipt, findings) in batch.iter().zip(findings) {
            let result = findings.and_then(|f| update_one(receipt, &f, allow_vulnerable, &store, &client));
            match result {
                Ok(outcome) => {
                    updated += usize::from(outcome.updated);
                    vulnerable += usize::from(outcome.vulnerable);
                }
                Err(error) => {
                    eprintln!("error: cannot update {}/{}: {error:#}", receipt.owner, receipt.repo);
                    failed += 1;
                }
            }
        }
    }

    println!("{} checked, {updated} updated", vulns::count(receipts.len(), "package", "packages"));
    if vulnerable > 0 {
        println!("{} with known vulnerabilities, see above", vulns::count(vulnerable, "package", "packages"));
    }
    if scope == Scope::User && packages.is_empty() {
        let system = Store::open(Scope::System)?.list()?.len();
        if system > 0 {
            println!("not included: {} (use --system)", vulns::count(system, "system package", "system packages"));
        }
    }
    if failed > 0 {
        bail!("{} could not be updated", vulns::count(failed, "package", "packages"));
    }
    Ok(())
}

struct Outcome {
    updated: bool,
    /// Whether the version that is installed now has known vulnerabilities.
    vulnerable: bool,
}

fn update_one(
    receipt: &Receipt,
    findings: &Findings,
    allow_vulnerable: bool,
    store: &Store,
    client: &Client,
) -> Result<Outcome> {
    let name = format!("{}/{}", receipt.owner, receipt.repo);
    let current_name = format!("{name} {}", receipt.version);
    let latest = &findings.latest.tag_name;
    let stay = || Outcome { updated: false, vulnerable: !findings.current.found.is_empty() };

    let Some(report) = &findings.update else {
        findings.current.print(&current_name);
        println!("{current_name} is {}", if receipt.pinned { "pinned" } else { "up to date" });
        return Ok(stay());
    };
    if receipt.pinned {
        findings.current.print(&current_name);
        println!("{current_name} is pinned; run `pkg install {name}` to switch to {latest}");
        return Ok(stay());
    }

    println!("{name}: {} -> {latest}", receipt.version);
    let fixed = findings.current.not_in(report).len();
    if fixed > 0 {
        println!("{name}: fixes {}", vulns::count(fixed, "known vulnerability", "known vulnerabilities"));
    }
    report.print(&format!("{name} {latest}"));
    // Vulnerabilities that are there either way are no reason to stay on the old version.
    let introduced = report.not_in(&findings.current);
    if !introduced.is_empty() && !allow_vulnerable {
        println!("{name}: not in {}, the installed version:", receipt.version);
        vulns::print_list(introduced.into_iter());
        if !confirm("Update anyway?") {
            bail!("{latest} would introduce known vulnerabilities; use --allow-vulnerable to update anyway");
        }
    }

    let request = Request {
        owner: &receipt.owner,
        repo: &receipt.repo,
        pinned: false,
        asset: receipt.asset_filter.as_deref().map(|f| follow_version(f, &receipt.version, latest)),
        bin: &receipt.bin_filter,
        force: false,
    };
    deploy(&request, &findings.latest, store, client)?;
    Ok(Outcome { updated: true, vulnerable: !report.found.is_empty() })
}

/// Adapts an `--asset` that contains the version, like `fd-v10.2.0-x86_64-unknown-linux-musl`.
fn follow_version(filter: &str, old_tag: &str, new_tag: &str) -> String {
    match (version::number(old_tag), version::number(new_tag)) {
        (Some(old), Some(new)) => filter.replace(old, new),
        _ => filter.to_string(),
    }
}

/// Finds an installed package by `owner/repo` or just `repo`.
fn find_installed(store: &Store, package: &str) -> Result<Receipt> {
    let mut matches = store.list()?;
    if package.contains('/') {
        let spec = Spec::parse(package)?;
        matches.retain(|r| r.owner.eq_ignore_ascii_case(&spec.owner) && r.repo.eq_ignore_ascii_case(&spec.repo));
    } else {
        matches.retain(|r| r.repo.eq_ignore_ascii_case(package));
    }
    if matches.len() > 1 {
        let names: Vec<_> = matches.iter().map(|r| format!("{}/{}", r.owner, r.repo)).collect();
        bail!("'{package}' could be any of {}; use the full name", names.join(", "));
    }
    let place = if store.scope == Scope::System { "system-wide" } else { "for your user" };
    matches.pop().with_context(|| format!("{package} is not installed {place}"))
}

pub fn remove(packages: &[String], scope: Scope) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    for package in packages {
        let receipt = find_installed(&store, package)?;
        store.remove(&receipt)?;
        println!("{}/{} {}: removed {}", receipt.owner, receipt.repo, receipt.version, commands(&receipt));
    }
    Ok(())
}

pub fn list(scopes: &[Scope]) -> Result<()> {
    for &scope in scopes {
        let place = if scope == Scope::System { "system" } else { "user" };
        for receipt in Store::open(scope)?.list()? {
            let pinned = if receipt.pinned { ", pinned" } else { "" };
            println!("{}/{} {} [{place}{pinned}] {}", receipt.owner, receipt.repo, receipt.version, commands(&receipt));
        }
    }
    Ok(())
}

fn commands(receipt: &Receipt) -> String {
    receipt.binaries.iter().map(|b| b.name.as_str()).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_never_go_backwards() {
        assert!(is_update("v1.9.0", "v1.10.0"));
        assert!(is_update("v2.0-rc1", "v2.0"));
        assert!(is_update("2026-12-07", "2026-12-14"));
        assert!(!is_update("v4.0.0", "v3.18.1"));
        assert!(!is_update("v1.0", "v1.0"));
        assert!(is_update("snowball", "tiger"));
    }

    #[test]
    fn asset_filters_follow_the_version() {
        assert_eq!(
            follow_version("fd-v10.2.0-x86_64-unknown-linux-musl", "v10.2.0", "v10.5.2"),
            "fd-v10.5.2-x86_64-unknown-linux-musl"
        );
        assert_eq!(follow_version("linux-musl", "v10.2.0", "v10.5.2"), "linux-musl");
    }
}
