//! The commands: installing, updating, removing and listing packages.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashSet},
    env,
    path::{Path, PathBuf},
    thread,
};

use anyhow::{Context, Result, bail};

use crate::{
    ask, asset,
    desktop::{self, Shared},
    distro::Manager,
    elf, extract,
    forge::{self, Asset, Client, Release},
    git::{self, Want},
    links,
    platform::Platform,
    recipe::{self, Choices},
    source::{Builder, Target, warn_about_shadows},
    spec::{Host, Origin, Spec},
    store::{Receipt, Scope, Source, Store},
    supply::{self, Supplier},
    user::Invoker,
    version::{self, Version},
    vulns::{self, Checker, Report, Revision},
};

pub struct InstallOptions {
    pub build: bool,
    pub force: bool,
    pub allow_vulnerable: bool,
    pub asset: Option<String>,
    pub bin: Vec<String>,
    pub recipe: Option<PathBuf>,
    pub build_options: Vec<String>,
    /// Programs that it needs to run, besides those that the project lists.
    pub runtime: Vec<String>,
    /// Whether to get what is missing without asking.
    pub auto: bool,
}

pub fn install(packages: &[String], scope: Scope, options: &InstallOptions) -> Result<()> {
    let is_specific = options.asset.is_some()
        || !options.bin.is_empty()
        || options.recipe.is_some()
        || !options.build_options.is_empty()
        || !options.runtime.is_empty();
    if packages.len() > 1 && is_specific {
        bail!("--asset, --bin, --option, --recipe and --runtime only work when installing a single package");
    }
    recipe::check_programs(&options.runtime)?;
    let choices = Choices::new(options.recipe.as_deref(), &options.build_options)?;
    let specs = packages.iter().map(|p| Spec::parse(p)).collect::<Result<Vec<_>>>()?;
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let client = Client::from_env();
    let supplier = Supplier::new(&store, options.auto);
    let mut builder = None;
    for spec in &specs {
        let result = match &spec.origin {
            Origin::Forge { host, path } if !options.build => {
                install_release(spec, *host, path, options, &store, &client, &supplier)
            }
            _ => match &mut builder {
                Some(builder) => install_source(spec, options, &choices, &store, &supplier, builder),
                None => Builder::new(&store, &client, &supplier, options.allow_vulnerable)
                    .and_then(|new| install_source(spec, options, &choices, &store, &supplier, builder.insert(new))),
            },
        };
        result.with_context(|| format!("cannot install {spec}"))?;
    }
    if let Some(mut builder) = builder
        && builder.rebuild_outdated(&HashSet::new())? > 0
    {
        bail!("it is installed, but not everything that uses it could be rebuilt");
    }

    let on_path = env::var_os("PATH").is_some_and(|path| env::split_paths(&path).any(|p| p == store.bin_dir));
    if scope == Scope::User && !on_path {
        eprintln!("warning: {} is not in your PATH", store.bin_dir.display());
    }
    Ok(())
}

fn install_release(
    spec: &Spec,
    host: Host,
    path: &str,
    options: &InstallOptions,
    store: &Store,
    client: &Client,
    supplier: &Supplier,
) -> Result<()> {
    let release = client.release(host, path, spec.reference.as_deref())?;
    let tag = release.tag_name.as_str();
    let report = Checker::new(client, &spec.origin).check(Revision::Release { tag });
    report.print(&format!("{spec} {tag}"));

    let request = Request {
        origin: &spec.origin,
        pinned: spec.reference.is_some(),
        asset: options.asset.clone(),
        bin: &options.bin,
        runtime: &options.runtime,
        force: options.force,
    };
    let is_installed = |r: &Receipt| matches!(r.source, Source::Release { .. }) && r.version == tag;
    if options.asset.is_none() && keep_installed(&request, store, supplier, is_installed)? {
        return Ok(());
    }
    ask::about_installing(&report, tag, options.allow_vulnerable)?;
    deploy_release(&request, host, &release, store, client, supplier)
}

fn install_source(
    spec: &Spec,
    options: &InstallOptions,
    choices: &Choices,
    store: &Store,
    supplier: &Supplier,
    builder: &mut Builder,
) -> Result<()> {
    if options.asset.is_some() {
        bail!("--asset is for releases, but this gets built from source");
    }
    if let Some(dir) = spec.origin.local_path() {
        if !dir.exists() {
            bail!("no such directory");
        }
        if git::has_uncommitted_changes(&builder.user, dir) {
            eprintln!("warning: {spec}: uncommitted changes are not included");
        }
    }
    let want = spec.reference.as_deref().map_or(Want::Default, Want::Named);
    let job = builder.prepare(&spec.origin, &spec.clone_url, want, choices)?;
    let version = job.checkout.version.clone();
    job.report.print(&format!("{spec} {version}"));

    let pinned = job.checkout.fixed;
    let request = Request {
        origin: &spec.origin,
        pinned,
        asset: None,
        bin: &options.bin,
        runtime: &options.runtime,
        force: options.force,
    };
    let is_installed = |r: &Receipt| {
        let Source::Build { commit, reference, latest_tag, choices: c, .. } = &r.source else { return false };
        let follows_same = pinned || (*reference == spec.reference && !latest_tag);
        *commit == job.checkout.commit && follows_same && c == choices
    };
    if keep_installed(&request, store, supplier, is_installed)? {
        return Ok(());
    }
    // Ask before running any of the project's code.
    let allow = options.allow_vulnerable;
    ask::about_installing(&job.report, &version, allow)?;
    let target = Target {
        reference: spec.reference.clone(),
        latest_tag: false,
        pinned,
        automatic: false,
        bin: &options.bin,
        runtime: &options.runtime,
        force: options.force,
    };
    builder.deploy(job, &target, |early, report| {
        report.print(&format!("{spec} {version}"));
        if report.not_in(&[early]).is_empty() { Ok(()) } else { ask::about_installing(report, &version, allow) }
    })?;
    Ok(())
}

/// Checks whether there is nothing to do because the right version is installed already. Even
/// then the user may have changed their mind about pinning it or what it needs to run, or not
/// have asked for it before.
fn keep_installed(
    request: &Request,
    store: &Store,
    supplier: &Supplier,
    is_right: impl Fn(&Receipt) -> bool,
) -> Result<bool> {
    let installed = store.receipt(request.origin)?.filter(is_right);
    let Some(mut receipt) = installed.filter(|_| !request.force && request.bin.is_empty()) else {
        return Ok(false);
    };
    println!("{} {} is already installed", receipt.origin, receipt.version);
    if receipt.automatic {
        store.adopt(&mut receipt, false)?;
        println!("{} will now stay even if nothing needs it", receipt.origin);
    }
    if receipt.pinned != request.pinned {
        receipt.pinned = request.pinned;
        store.update_receipt(&receipt)?;
        println!("{} will {} be updated", receipt.origin, if receipt.pinned { "no longer" } else { "now" });
    }
    if !request.runtime.is_empty() && receipt.extra_runtime != request.runtime {
        receipt.extra_runtime = request.runtime.to_vec();
        store.update_receipt(&receipt)?;
    }
    supplier.provide_programs(receipt.programs(), &receipt.origin)?;
    Ok(true)
}

/// Tells the user what got installed.
pub fn announce(receipt: &Receipt, previous: Option<&Receipt>, store: &Store) {
    let Receipt { origin: name, version, .. } = receipt;
    if receipt.commands().is_empty() {
        println!("{name} {version}: installed, for other packages to build with");
    } else {
        println!("{name} {version}: installed {} in {}", commands(receipt), store.bin_dir.display());
    }
    let is_new = |name: &str| previous.is_none_or(|p| p.commands().iter().all(|b| b.name != name));
    let new: Vec<_> = receipt.commands().iter().map(|b| b.name.as_str()).filter(|n| is_new(n)).collect();
    warn_about_shadows(store, &new);

    let left_out = store.left_out(receipt);
    for path in &left_out {
        eprintln!("warning: {name}: kept {}, which is from something else; use --force to replace it", path.display());
    }
    let titles = |shared: Vec<&Shared>| {
        let is_new = |s: &&Shared| previous.is_none_or(|p| p.automatic || !p.shared.iter().any(|o| o.name == s.name));
        let titles: BTreeSet<_> = shared.into_iter().filter(is_new).map(Shared::title).collect();
        titles.into_iter().collect::<Vec<_>>().join(", ")
    };
    let files = store.files_dir(name, &receipt.build);
    let is_added = |s: &&Shared| {
        let required = desktop::required_program(&files.join(&s.path));
        !left_out.iter().any(|path| path.ends_with(&s.name))
            && required.is_none_or(|program| supply::is_there(store, &program, None))
    };
    let menu = titles(store.shared(receipt).filter(is_added).filter(|s| s.is_menu_entry()).collect());
    if !menu.is_empty() {
        println!("{name}: added {menu} to the application menu");
    }
    if receipt.automatic {
        return;
    }
    let sessions = titles(receipt.shared.iter().filter(is_added).filter(|s| s.is_session()).collect());
    if !sessions.is_empty() && store.scope == Scope::System {
        println!("{name}: added {sessions} to the login screen");
        if let Some(advice) = desktop::login_screen_advice() {
            eprintln!("warning: {advice}");
        }
    } else if !sessions.is_empty() {
        println!("{name}: to have {sessions} on the login screen, install it with --system");
    }
}

struct Request<'a> {
    origin: &'a Origin,
    pinned: bool,
    asset: Option<String>,
    bin: &'a [String],
    runtime: &'a [String],
    force: bool,
}

/// Downloads, verifies, unpacks and links a release.
fn deploy_release(
    request: &Request,
    site: Host,
    release: &Release,
    store: &Store,
    client: &Client,
    supplier: &Supplier,
) -> Result<()> {
    let name = request.origin;
    if let Some(dependent) = store.dependents(name)?.first() {
        bail!("{} was built with it and needs it from source; use --build", dependent.origin);
    }
    supplier.provide_programs(request.runtime.iter(), name)?;
    let host = Platform::host();
    let candidates = asset::select(release, name.name(), request.asset.as_deref(), &host)?;
    let mut obstacles = String::new();
    for (i, asset) in candidates.iter().enumerate() {
        println!("{name} {}: downloading {}", release.tag_name, asset.name);
        let staging = store.staging()?;
        let download = staging.path().join("download");
        let sha256 = fetch(site, asset, release, client, &download)?;

        let unpacked = store.staging()?;
        let files = unpacked.path();
        extract::unpack(&download, &asset.name, files).with_context(|| asset.name.clone())?;
        let binaries =
            extract::find_binaries(files, name.name(), request.bin, &host).with_context(|| asset.name.clone())?;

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

        let build = store.new_build_id(name, &release.tag_name);
        let prefix = store.files_dir(name, &build);
        let place = desktop::Place { prefix: &prefix, bin_dir: &store.bin_dir, binaries: &binaries };
        let shared = desktop::prepare(files, &place)?;
        let receipt = Receipt {
            origin: request.origin.clone(),
            version: release.tag_name.clone(),
            pinned: request.pinned,
            automatic: false,
            asset_filter: request.asset.clone(),
            bin_filter: request.bin.to_vec(),
            source: Source::Release { asset: asset.name.clone(), url: asset.browser_download_url.clone(), sha256 },
            build,
            uses: Vec::new(),
            binaries,
            shared,
            runtime: Vec::new(),
            extra_runtime: request.runtime.to_vec(),
        };
        let previous = store.receipt(name)?;
        store.place(unpacked, name, &receipt.build)?;
        store.commit(&receipt, request.force)?;
        store.note_distro_use(name)?;
        announce(&receipt, previous.as_ref(), store);
        return Ok(());
    }
    bail!("no build in {} runs on this system (use --asset to install one regardless):{obstacles}", release.tag_name);
}

/// Downloads an asset, verifies it and returns its SHA-256.
fn fetch(host: Host, asset: &Asset, release: &Release, client: &Client, dest: &Path) -> Result<String> {
    let sha256 = client.download(host, asset, dest)?;
    match client.published_sha256(host, release, asset)? {
        Some(expected) => forge::verify(asset, &expected, &sha256)?,
        None => eprintln!("warning: the release has no checksum for {}; cannot verify it", asset.name),
    }
    Ok(sha256)
}

impl Receipt {
    /// What updates of a build go by.
    fn follows(&self) -> Want<'_> {
        match &self.source {
            Source::Build { latest_tag: true, .. } => Want::LatestTag,
            Source::Build { reference: Some(branch), .. } => Want::Named(branch),
            _ => Want::Default,
        }
    }

    fn revision(&self) -> Revision<'_> {
        match &self.source {
            Source::Release { .. } => Revision::Release { tag: &self.version },
            Source::Build { commit, tag, dependencies, .. } => {
                Revision::Commit { commit, tag: tag.as_deref(), dependencies }
            }
        }
    }
}

/// What checking an installed package brought up.
struct Findings {
    /// About the installed version.
    current: Report,
    latest: Latest,
}

enum Latest {
    /// There is nothing newer.
    Installed,
    /// A newer release, and what is known about it.
    Release { host: Host, release: Release, report: Report },
    /// The branch has moved. The rest is only known after fetching it.
    Commit,
}

fn examine(receipt: &Receipt, client: &Client) -> Result<Findings> {
    let checker = Checker::new(client, &receipt.origin);
    let current = checker.check(receipt.revision());
    let latest = match (&receipt.source, &receipt.origin) {
        (Source::Release { .. }, Origin::Forge { host, path }) => {
            let release = match client.release(*host, path, None) {
                Ok(release) if is_update(&receipt.version, &release.tag_name) => release,
                Ok(_) => return Ok(Findings { current, latest: Latest::Installed }),
                // Pinned versions are often pre-releases of projects without any stable release.
                Err(_) if receipt.pinned => return Ok(Findings { current, latest: Latest::Installed }),
                Err(error) => return Err(error),
            };
            let report = checker.check(Revision::Release { tag: &release.tag_name });
            Latest::Release { host: *host, release, report }
        }
        (Source::Build { url, commit, .. }, _) if !receipt.pinned => {
            if git::latest_commit(&Invoker::detect()?, url, receipt.follows())? == *commit {
                Latest::Installed
            } else {
                Latest::Commit
            }
        }
        _ => Latest::Installed,
    };
    Ok(Findings { current, latest })
}

/// Projects may mark a maintenance release of an old series as the latest, so compare versions
/// instead of just looking for a different one.
fn is_update(installed: &str, latest: &str) -> bool {
    match (Version::from_tag(installed), Version::from_tag(latest)) {
        (Some(old), Some(new)) if old != new => new > old,
        _ => installed != latest,
    }
}

pub fn update(packages: &[String], scope: Scope, allow_vulnerable: bool, auto: bool) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let receipts = if packages.is_empty() {
        store.list()?
    } else {
        let named = packages.iter().map(|p| find_installed(&store, p)).collect::<Result<Vec<_>>>()?;
        // Along with what only they need.
        let is_part = |r: &Receipt| {
            named.iter().any(|n| {
                n.origin.is_same(&r.origin) || r.automatic && n.uses.iter().any(|u| u.origin.is_same(&r.origin))
            })
        };
        store.list()?.into_iter().filter(is_part).collect()
    };
    let client = Client::from_env();
    let supplier = Supplier::new(&store, auto);

    let mut failed = HashSet::new();
    let mut vulnerable = 0;
    let mut updated = 0;
    let mut finish = |receipt: &Receipt, result: Result<Outcome>| match result {
        Ok(outcome) => {
            updated += usize::from(outcome.updated);
            vulnerable += usize::from(outcome.vulnerable);
        }
        Err(error) => {
            eprintln!("error: cannot update {}: {error:#}", receipt.origin);
            failed.insert(receipt.origin.clone());
        }
    };

    // Checking releases takes many small requests, so do that in parallel. Not so for git, as
    // ssh may have to ask for a passphrase.
    const WORKERS: usize = 8;
    let (releases, mut builds): (Vec<_>, Vec<_>) =
        receipts.iter().partition(|r| matches!(r.source, Source::Release { .. }));
    for batch in releases.chunks(WORKERS) {
        let findings: Vec<Result<Findings>> = thread::scope(|scope| {
            let threads: Vec<_> = batch.iter().map(|r| scope.spawn(|| examine(r, &client))).collect();
            threads.into_iter().map(|t| t.join().expect("check panicked")).collect()
        });
        for (receipt, findings) in batch.iter().zip(findings) {
            let outcome =
                findings.and_then(|f| update_release(receipt, f, allow_vulnerable, &store, &client, &supplier));
            finish(receipt, outcome);
        }
    }

    let mut not_rebuilt = 0;
    if !builds.is_empty() {
        let mut builder = Builder::new(&store, &client, &supplier, allow_vulnerable)?;
        // What a package uses comes before it, as that uses less.
        builds.sort_by_key(|r| r.uses.len());
        for receipt in builds {
            // An earlier one may have taken care of it, or no longer need it.
            let Some(receipt) = store.receipt(&receipt.origin)? else { continue };
            let outcome = if builder.has_built(&receipt.origin) {
                Ok(Outcome { updated: true, vulnerable: false })
            } else {
                examine(&receipt, &client)
                    .and_then(|f| update_build(&receipt, f, allow_vulnerable, &mut builder, &client, &supplier))
            };
            finish(&receipt, outcome);
        }
        not_rebuilt = builder.rebuild_outdated(&failed)?;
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
    let failed = failed.len() + not_rebuilt;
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

fn update_release(
    receipt: &Receipt,
    Findings { current, latest }: Findings,
    allow_vulnerable: bool,
    store: &Store,
    client: &Client,
    supplier: &Supplier,
) -> Result<Outcome> {
    let name = &receipt.origin;
    let installed = format!("{name} {}", receipt.version);
    let stay = || Outcome { updated: false, vulnerable: !current.found.is_empty() };
    match latest {
        Latest::Release { host, release, report } if !receipt.pinned => {
            let tag = &release.tag_name;
            println!("{name}: {} -> {tag}", receipt.version);
            announce_fixes(name, &current, &report);
            report.print(&format!("{name} {tag}"));
            ask::about_updating(receipt, tag, &report, &[&current], allow_vulnerable)?;
            let asset = receipt.asset_filter.as_deref().map(|f| follow_version(f, &receipt.version, tag));
            let request = Request {
                origin: name,
                pinned: false,
                asset,
                bin: &receipt.bin_filter,
                runtime: &receipt.extra_runtime,
                force: false,
            };
            deploy_release(&request, host, &release, store, client, supplier)?;
            Ok(Outcome { updated: true, vulnerable: !report.found.is_empty() })
        }
        Latest::Release { release, .. } => {
            current.print(&installed);
            println!("{installed} is pinned; run `pkg install {name}` to switch to {}", release.tag_name);
            supplier.provide_programs(receipt.programs(), name)?;
            Ok(stay())
        }
        _ => {
            current.print(&installed);
            println!("{installed} is {}", if receipt.pinned { "pinned" } else { "up to date" });
            if let Some(problem) = library_problem(receipt, store)? {
                eprintln!("warning: {installed} no longer works: {problem}");
            }
            supplier.provide_programs(receipt.programs(), name)?;
            Ok(stay())
        }
    }
}

fn update_build(
    receipt: &Receipt,
    Findings { current, latest }: Findings,
    allow_vulnerable: bool,
    builder: &mut Builder,
    client: &Client,
    supplier: &Supplier,
) -> Result<Outcome> {
    let name = &receipt.origin;
    let Source::Build { url, reference, latest_tag, choices, .. } = &receipt.source else {
        bail!("it was not built from source");
    };
    if !matches!(latest, Latest::Commit) {
        let installed = format!("{name} {}", receipt.version);
        // Something it uses may have been updated just now.
        Checker::new(client, name).check(receipt.revision()).print(&installed);
        let reason = builder.reason_to_rebuild(receipt)?;
        match &reason {
            Some(reason) => {
                println!("{installed}: rebuilding, because {reason}");
                builder.rebuild(receipt)?;
            }
            None => {
                println!("{installed} is {}", if receipt.pinned { "pinned" } else { "up to date" });
                supplier.provide_programs(receipt.programs(), name)?;
            }
        }
        return Ok(Outcome { updated: reason.is_some(), vulnerable: !current.found.is_empty() });
    }

    let job = builder.prepare(name, url, receipt.follows(), choices)?;
    let latest = job.checkout.version.clone();
    println!("{name}: {} -> {latest}", receipt.version);
    if job.dependencies.is_some() {
        announce_fixes(name, &current, &job.report);
    }
    job.report.print(&format!("{name} {latest}"));
    ask::about_updating(receipt, &latest, &job.report, &[&current], allow_vulnerable)?;
    let target = Target {
        reference: reference.clone(),
        latest_tag: *latest_tag,
        pinned: false,
        automatic: receipt.automatic,
        bin: &receipt.bin_filter,
        runtime: &receipt.extra_runtime,
        force: false,
    };
    let report = builder.deploy(job, &target, |early, report| {
        announce_fixes(name, &current, report);
        report.print(&format!("{name} {latest}"));
        ask::about_updating(receipt, &latest, report, &[&current, early], allow_vulnerable)
    })?;
    Ok(Outcome { updated: true, vulnerable: !report.found.is_empty() })
}

/// Why an installed package cannot work, for example after an upgrade of the distribution.
fn library_problem(receipt: &Receipt, store: &Store) -> Result<Option<String>> {
    let files = store.files_dir(&receipt.origin, &receipt.build);
    if !files.is_dir() {
        return Ok(Some(format!("{} is missing", files.display())));
    }
    if matches!(receipt.source, Source::Build { .. }) {
        return Ok(links::inspect(&files, store.root())?.problem());
    }
    // Releases may come with extras that have never worked here, so only the commands count.
    let problems = receipt.binaries.iter().map(|b| elf::obstacle(&files.join(&b.path)));
    Ok(problems.collect::<Result<Vec<_>>>()?.into_iter().flatten().next())
}

fn announce_fixes(name: &Origin, current: &Report, report: &Report) {
    let fixed = current.not_in(&[report]).len();
    if fixed > 0 {
        println!("{name}: fixes {}", vulns::count(fixed, "known vulnerability", "known vulnerabilities"));
    }
}

/// Adapts an `--asset` that contains the version, like `fd-v10.2.0-x86_64-unknown-linux-musl`.
fn follow_version(filter: &str, old_tag: &str, new_tag: &str) -> String {
    match (version::number(old_tag), version::number(new_tag)) {
        (Some(old), Some(new)) => filter.replace(old, new),
        _ => filter.to_string(),
    }
}

/// Finds an installed package by its name, or by what was given to install it.
fn find_installed(store: &Store, package: &str) -> Result<Receipt> {
    let mut matches = store.list()?;
    if package.contains(['/', ':']) || matches!(package, "." | "..") {
        let origin = Spec::parse(package)?.origin;
        matches.retain(|r| r.origin.is_same(&origin));
    } else {
        matches.retain(|r| r.origin.name().eq_ignore_ascii_case(package));
    }
    if matches.len() > 1 {
        let names: Vec<_> = matches.iter().map(|r| r.origin.to_string()).collect();
        bail!("'{package}' could be any of {}; use the full name", names.join(", "));
    }
    let place = if store.scope == Scope::System { "system-wide" } else { "for your user" };
    matches.pop().with_context(|| format!("{package} is not installed {place}"))
}

pub fn remove(packages: &[String], scope: Scope) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let mut receipts = packages.iter().map(|p| find_installed(&store, p)).collect::<Result<Vec<_>>>()?;
    for receipt in &receipts {
        let dependents = store.dependents(&receipt.origin)?;
        let staying = dependents.iter().filter(|d| !receipts.iter().any(|r| r.origin.is_same(&d.origin)));
        let names: Vec<_> = staying.map(|d| d.origin.to_string()).collect();
        if !names.is_empty() {
            bail!("{} is needed by {}", receipt.origin, names.join(", "));
        }
    }
    let is_leaving = |r: &Receipt| receipts.iter().any(|other| other.origin.is_same(&r.origin));
    for staying in store.list()?.iter().filter(|r| !is_leaving(r)) {
        for program in staying.programs() {
            let provider = receipts.iter().find(|r| r.commands().iter().any(|b| b.name == *program));
            if let Some(provider) = provider
                && !supply::is_there(&store, program, Some(&store.bin_dir.join(program)))
            {
                bail!("{} is needed by {}, which runs {program}", provider.origin, staying.origin);
            }
        }
    }
    receipts.sort_by_key(|r| Reverse(r.uses.len()));
    receipts.dedup_by(|a, b| a.origin.is_same(&b.origin));
    for receipt in &receipts {
        store.remove(receipt)?;
        println!("{} {}: removed{}", receipt.origin, receipt.version, prefixed(" ", &commands(receipt)));
        remove_unneeded(&store, receipt.uses.iter().map(|u| &u.origin))?;
    }
    mention_unneeded_distro_packages(&store)
}

/// Removes those packages that were only there for something that is gone.
pub fn remove_unneeded<'a>(store: &Store, origins: impl Iterator<Item = &'a Origin>) -> Result<()> {
    let mut receipts = origins.filter_map(|o| store.receipt(o).transpose()).collect::<Result<Vec<_>>>()?;
    receipts.sort_by_key(|r| Reverse(r.uses.len()));
    for receipt in receipts.iter().filter(|r| r.automatic) {
        if store.dependents(&receipt.origin)?.is_empty() {
            store.remove(receipt)?;
            println!("{} {}: removed, because nothing needs it any more", receipt.origin, receipt.version);
        }
    }
    Ok(())
}

/// Whether the user still wants those is not for us to say, so just mention them.
fn mention_unneeded_distro_packages(store: &Store) -> Result<()> {
    let Some(distro) = Manager::detect() else { return Ok(()) };
    let mut packages = store.unneeded_distro_packages()?;
    packages.retain(|p| distro.is_installed(p));
    if !packages.is_empty() {
        println!("installed for pkg, which no longer needs them; to remove them, run:");
        println!("  {}", distro.remove_command(&packages));
    }
    Ok(())
}

/// Looks for anything that is not as it should be.
pub fn check(scopes: &[Scope]) -> Result<()> {
    let mut checked = 0;
    let mut broken = 0;
    for &scope in scopes {
        let store = Store::open(scope)?;
        for receipt in store.list()? {
            let mut problems = store.link_problems(&receipt);
            problems.extend(library_problem(&receipt, &store)?);
            let missing = supply::missing_programs(&store, receipt.programs());
            problems.extend(missing.iter().map(|p| format!("it needs the program {p} to run, which is not installed")));
            for item in &receipt.uses {
                if !store.files_dir(&item.origin, &item.build).is_dir() {
                    problems.push(format!("the build of {} that it uses is missing", item.origin));
                }
            }
            checked += 1;
            broken += usize::from(!problems.is_empty());
            for problem in problems {
                println!("{}: {problem}", receipt.origin);
            }
            if let Some(outdated) = store.outdated_use(&receipt)? {
                println!("{}: works, but uses an older build of {outdated}", receipt.origin);
            }
            if receipt.automatic && store.dependents(&receipt.origin)?.is_empty() {
                println!("{}: not needed by anything; to remove it, run: pkg remove {0}", receipt.origin);
            }
        }
        mention_unneeded_distro_packages(&store)?;
    }
    println!("{} checked", vulns::count(checked, "package", "packages"));
    if broken > 0 {
        bail!(
            "{} with problems; `pkg update` rebuilds what was built from source and gets missing programs, and \
             `pkg install --force` reinstalls anything else",
            vulns::count(broken, "package", "packages")
        );
    }
    Ok(())
}

pub fn list(scopes: &[Scope]) -> Result<()> {
    for &scope in scopes {
        let place = if scope == Scope::System { "system" } else { "user" };
        for receipt in Store::open(scope)?.list()? {
            let pinned = if receipt.pinned { ", pinned" } else { "" };
            let automatic = if receipt.automatic { ", automatic" } else { "" };
            let commands = prefixed(" ", &commands(&receipt));
            println!("{} {} [{place}{pinned}{automatic}]{commands}", receipt.origin, receipt.version);
        }
    }
    Ok(())
}

fn prefixed(prefix: &str, text: &str) -> String {
    if text.is_empty() { String::new() } else { format!("{prefix}{text}") }
}

fn commands(receipt: &Receipt) -> String {
    receipt.commands().iter().map(|b| b.name.as_str()).collect::<Vec<_>>().join(", ")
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
