//! The commands: installing, updating, removing and listing packages.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashSet},
    env,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

use anyhow::{Context as _, Result, bail};
use tempfile::TempDir;

use crate::{
    ask, asset,
    desktop::{self, Shared},
    distro::Manager,
    elf::Loader,
    embedded, extract,
    forge::{self, Asset, Client, Release},
    git::{self, Want},
    links,
    lockfile::Dependency,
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

/// What goes for everything that a command does.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub allow_vulnerable: bool,
    /// Whether to get what is missing without asking.
    pub auto: bool,
    /// How many days a release has to be out before it gets installed.
    pub min_age: u64,
    /// Whether to keep builds away from the user's files.
    pub sandbox: bool,
}

#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub build: bool,
    pub force: bool,
    pub asset: Option<String>,
    /// The version in the name of the asset, if that is from another one.
    pub asset_version: Option<String>,
    pub tag_prefix: Option<String>,
    pub key: Option<String>,
    pub bin: Vec<String>,
    pub choices: Choices,
    /// Programs that it needs to run, besides those that the project lists.
    pub runtime: Vec<String>,
}

impl InstallOptions {
    fn is_specific(&self) -> bool {
        let for_releases = self.asset.is_some() || self.tag_prefix.is_some() || self.key.is_some();
        for_releases || !self.bin.is_empty() || self.choices != Choices::default() || !self.runtime.is_empty()
    }
}

/// What most steps need.
struct Context<'a> {
    store: &'a Store,
    client: &'a Client,
    supplier: &'a Supplier<'a>,
    policy: Policy,
}

pub fn install(packages: &[String], scope: Scope, options: &InstallOptions, policy: Policy) -> Result<()> {
    if packages.len() > 1 && options.is_specific() {
        bail!(
            "--asset, --bin, --key, --option, --recipe, --runtime and --tags only work when installing a single package"
        );
    }
    recipe::check_programs(&options.runtime)?;
    let wishes = packages.iter().map(|p| Ok((Spec::parse(p)?, options.clone()))).collect::<Result<Vec<_>>>()?;
    install_all(&wishes, scope, policy)
}

pub fn install_all(wishes: &[(Spec, InstallOptions)], scope: Scope, policy: Policy) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let client = Client::from_env();
    let supplier = Supplier::new(&store, policy.auto);
    let context = Context { store: &store, client: &client, supplier: &supplier, policy };
    let mut builder = None;
    let mut errors = Vec::new();
    for (spec, options) in wishes {
        store.drop_damaged(&spec.origin)?;
        let result = match &spec.origin {
            Origin::Forge { host, path } if !options.build => install_release(spec, *host, path, options, &context),
            _ => match &mut builder {
                Some(builder) => install_source(spec, options, &context, builder),
                None => Builder::new(&store, &client, &supplier, policy)
                    .and_then(|new| install_source(spec, options, &context, builder.insert(new))),
            },
        };
        if let Err(error) = result.with_context(|| format!("cannot install {spec}")) {
            if wishes.len() > 1 {
                eprintln!("error: {}", describe(&error));
            }
            errors.push(error);
        }
    }
    let not_rebuilt = builder.map_or(Ok(0), |mut b| b.rebuild_outdated(&HashSet::new()))?;
    match errors.len() {
        0 => {}
        1 if wishes.len() == 1 => return Err(errors.remove(0)),
        n => bail!("{n} of {} packages could not be installed", wishes.len()),
    }
    if not_rebuilt > 0 {
        bail!("it is installed, but not everything that uses it could be rebuilt");
    }

    let on_path = env::var_os("PATH").is_some_and(|path| env::split_paths(&path).any(|p| p == store.bin_dir));
    if scope == Scope::User && !on_path {
        eprintln!("warning: {} is not in your PATH", store.bin_dir.display());
    }
    Ok(())
}

/// An error in a form that is safe to print. Parts of it may come from the internet.
pub fn describe(error: &anyhow::Error) -> String {
    format!("{error:#}").chars().map(|c| if c.is_control() && c != '\n' { ' ' } else { c }).collect()
}

/// A release that could be installed, and what is known about it.
struct Candidate<'a> {
    host: Host,
    release: Release,
    checker: Checker<'a>,
    report: Report,
}

impl<'a> Candidate<'a> {
    fn new(host: Host, release: Release, checker: Checker<'a>) -> Self {
        let report = checker.check(Revision::Release { tag: &release.tag_name, dependencies: &[] });
        Candidate { host, release, checker, report }
    }

    /// For how many more days to wait until enough others have had a look at it.
    fn days_to_wait(&self, policy: Policy) -> Option<u64> {
        let age = self.release.days_old().filter(|_| policy.min_age > 0)?;
        policy.min_age.checked_sub(age).filter(|&days| days > 0)
    }
}

fn install_release(spec: &Spec, host: Host, path: &str, options: &InstallOptions, context: &Context) -> Result<()> {
    let &Context { store, client, supplier, policy } = context;
    // These stay until the package is removed. Dropping them should not happen by accident.
    let installed = store.receipt(&spec.origin)?;
    let before = installed.as_ref().filter(|r| matches!(r.source, Source::Release { .. }));
    let key = options.key.clone().or_else(|| before?.key.clone());
    let tag_prefix = options.tag_prefix.clone().or_else(|| before?.tag_prefix.clone());

    let release = match &spec.reference {
        Some(tag) => client.release(host, path, Some(tag))?,
        None => client.latest(host, path, tag_prefix.as_deref())?,
    };
    let candidate = Candidate::new(host, release, Checker::new(client, &spec.origin));
    let tag = candidate.release.tag_name.as_str();
    let label = format!("{spec} {tag}");
    candidate.report.print(&label);

    let is_new_key = key.as_ref() != before.and_then(|r| r.key.as_ref());
    let is_new_prefix = tag_prefix.as_ref() != before.and_then(|r| r.tag_prefix.as_ref());
    let asset = options.asset.as_deref().map(|a| match &options.asset_version {
        Some(version) => follow_version(a, version, tag),
        None => a.to_string(),
    });
    let request = Request {
        origin: &spec.origin,
        pinned: spec.reference.is_some(),
        asset,
        tag_prefix,
        key,
        bin: &options.bin,
        runtime: &options.runtime,
        force: options.force,
    };
    // What a project calls its latest release can be older than what is there, such as a pre-release.
    let is_right = |installed: &str| {
        if spec.reference.is_some() || is_new_prefix { installed == tag } else { !is_update(installed, tag) }
    };
    let is_installed = |r: &Receipt| matches!(r.source, Source::Release { .. }) && is_right(&r.version);
    if options.asset.is_none() && !is_new_key && keep_installed(&request, store, supplier, is_installed)? {
        return Ok(());
    }
    if let Some(days) = candidate.days_to_wait(policy).filter(|_| spec.reference.is_none()) {
        let days = vulns::count(days as usize, "more day", "more days");
        bail!("{tag} is too new, wait {days}; to install it now, use --min-age 0, or add @tag for an older one");
    }
    let allow = policy.allow_vulnerable;
    ask::about_installing(&candidate.report, tag, allow)?;
    let approve = |report: &Report| {
        report.print(&label);
        if report.not_in(&[&candidate.report]).is_empty() {
            return Ok(());
        }
        ask::about_installing(report, tag, allow)
    };
    deploy_release(&request, &candidate, None, context, &approve).map(drop)
}

fn install_source(spec: &Spec, options: &InstallOptions, context: &Context, builder: &mut Builder) -> Result<()> {
    let &Context { store, supplier, policy, .. } = context;
    let choices = &options.choices;
    if options.asset.is_some() || options.tag_prefix.is_some() || options.key.is_some() {
        bail!("--asset, --key and --tags are for releases, but this gets built from source");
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
        tag_prefix: None,
        key: None,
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
    let allow = policy.allow_vulnerable;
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
    tag_prefix: Option<String>,
    key: Option<String>,
    bin: &'a [String],
    runtime: &'a [String],
    force: bool,
}

/// A verified download.
struct Fetched {
    dir: TempDir,
    asset: String,
    sha256: String,
}

/// Downloads, verifies, unpacks and links a release. Returns what is known about it.
///
/// If the programs turn out to say what they were built from, `approve` gets to see the complete
/// report, and can still prevent the installation.
fn deploy_release(
    request: &Request,
    candidate: &Candidate,
    mut fetched: Option<Fetched>,
    context: &Context,
    approve: &dyn Fn(&Report) -> Result<()>,
) -> Result<Report> {
    let &Context { store, client, supplier, .. } = context;
    let Candidate { host: site, release, checker, report } = candidate;
    let name = request.origin;
    if let Some(dependent) = store.dependents(name)?.first() {
        bail!("{} was built with it and needs it from source; use --build", dependent.origin);
    }
    supplier.provide_programs(request.runtime.iter(), name)?;
    let host = Platform::host();
    let candidates = asset::select(release, name.name(), request.asset.as_deref(), &host)?;
    let mut obstacles = String::new();
    for (i, asset) in candidates.iter().enumerate() {
        let Fetched { dir, sha256, .. } = match fetched.take().filter(|f| f.asset == asset.name) {
            Some(fetched) => fetched,
            None => {
                println!("{name} {}: downloading {}", release.tag_name, asset.name);
                let dir = store.staging()?;
                let sha256 = fetch(*site, asset, release, client, request.key.as_deref(), dir.path())?;
                Fetched { dir, asset: asset.name.clone(), sha256 }
            }
        };
        let download = dir.path().join(DOWNLOAD);

        let unpacked = store.staging()?;
        let files = unpacked.path();
        extract::unpack(&download, &asset.name, files).with_context(|| asset.name.clone())?;
        let binaries =
            extract::find_binaries(files, name.name(), request.bin, &host).with_context(|| asset.name.clone())?;

        // Releases are built on some other distribution, so see whether this one will do.
        let loader = Loader::new();
        let problems: Vec<_> = binaries.iter().filter_map(|b| loader.obstacle(&files.join(&b.path))).collect();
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

        let dependencies = embedded::dependencies(files, &binaries, client.is_public(*site)).known;
        let mut report = report.clone();
        if !dependencies.is_empty() {
            report = checker.with_dependencies(report, &dependencies);
            approve(&report)?;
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
            tag_prefix: request.tag_prefix.clone(),
            key: request.key.clone(),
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
        // It may have been built from source before.
        remove_unneeded(store, previous.iter().flat_map(|p| &p.uses).map(|u| &u.origin))?;
        return Ok(report);
    }
    bail!("no build in {} runs on this system (use --asset to install one regardless):{obstacles}", release.tag_name);
}

const DOWNLOAD: &str = "download";

/// Downloads an asset into a directory, verifies it and returns its SHA-256.
fn fetch(
    host: Host,
    asset: &Asset,
    release: &Release,
    client: &Client,
    key: Option<&str>,
    dir: &Path,
) -> Result<String> {
    let file = dir.join(DOWNLOAD);
    let sha256 = client.download(host, asset, &file)?;
    match client.published_checksum(host, release, asset)? {
        Some(expected) => forge::verify(asset, &expected, &sha256, &file)?,
        // A signature says more than a checksum could.
        None if key.is_some() => {}
        None => eprintln!("warning: the release has no checksum for {}; cannot verify it", asset.name),
    }
    if let Some(key) = key {
        client.check_signature(host, release, asset, key, &file)?;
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

    /// `embedded` is what the programs say about their dependencies.
    pub fn revision<'r>(&'r self, embedded: &'r [Dependency]) -> Revision<'r> {
        match &self.source {
            Source::Release { .. } => Revision::Release { tag: &self.version, dependencies: embedded },
            Source::Build { commit, tag, dependencies, .. } => {
                Revision::Commit { commit, tag: tag.as_deref(), dependencies }
            }
        }
    }
}

/// What there is that is newer than an installed package.
pub enum Newer {
    Nothing,
    Release {
        host: Host,
        release: Release,
    },
    /// The branch has moved. The rest is only known after fetching it.
    Commit,
}

pub fn find_newer(receipt: &Receipt, client: &Client) -> Result<Newer> {
    match (&receipt.source, &receipt.origin) {
        (Source::Release { .. }, Origin::Forge { host, path }) => {
            let prefix = receipt.tag_prefix.as_deref();
            if prefix.is_none()
                && let Some(latest) = client.latest_tag(*host, path)
                && !is_update(&receipt.version, &latest)
            {
                return Ok(Newer::Nothing);
            }
            match client.latest(*host, path, prefix) {
                Ok(release) if is_update(&receipt.version, &release.tag_name) => {
                    Ok(Newer::Release { host: *host, release })
                }
                Ok(_) => Ok(Newer::Nothing),
                // Pinned versions are often pre-releases of projects without any stable release.
                Err(_) if receipt.pinned => Ok(Newer::Nothing),
                Err(error) => Err(error),
            }
        }
        (Source::Build { url, commit, .. }, _) if !receipt.pinned => {
            let latest = git::latest_commit(&Invoker::detect()?, url, receipt.follows())?;
            Ok(if latest == *commit { Newer::Nothing } else { Newer::Commit })
        }
        _ => Ok(Newer::Nothing),
    }
}

/// What checking an installed package brought up.
struct Findings<'a> {
    /// About the installed version.
    current: Report,
    latest: Latest<'a>,
}

#[allow(clippy::large_enum_variant)]
enum Latest<'a> {
    Installed,
    Release(Candidate<'a>),
    Commit,
}

/// Checks a package whose files are in a directory.
fn examine<'a>(receipt: &Receipt, files: &Path, client: &'a Client) -> Result<Findings<'a>> {
    let checker = Checker::new(client, &receipt.origin);
    let embedded = match (&receipt.source, &receipt.origin) {
        (Source::Release { .. }, Origin::Forge { host, .. }) => {
            embedded::dependencies(files, &receipt.binaries, client.is_public(*host)).known
        }
        _ => Vec::new(),
    };
    let current = checker.check(receipt.revision(&embedded));
    let latest = match find_newer(receipt, client)? {
        Newer::Nothing => Latest::Installed,
        Newer::Release { host, release } => Latest::Release(Candidate::new(host, release, checker)),
        Newer::Commit => Latest::Commit,
    };
    Ok(Findings { current, latest })
}

/// Does something for each item, several at once. Returns the results in order.
pub fn in_parallel<T: Sync, R: Send>(items: &[T], workers: usize, work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let results: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    thread::scope(|scope| {
        for _ in 0..workers.min(items.len()) {
            scope.spawn(|| {
                while let Some((item, result)) = {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    items.get(i).zip(results.get(i))
                } {
                    *result.lock().expect("nobody else uses it") = Some(work(item));
                }
            });
        }
    });
    results.into_iter().map(|r| r.into_inner().expect("no worker panicked").expect("all items had a turn")).collect()
}

/// Projects may mark a maintenance release of an old series as the latest, so compare versions
/// instead of just looking for a different one.
fn is_update(installed: &str, latest: &str) -> bool {
    match (Version::from_tag(installed), Version::from_tag(latest)) {
        (Some(old), Some(new)) if old != new => new > old,
        _ => installed != latest,
    }
}

/// How many requests for information to make at once.
pub const CHECKS: usize = 8;

pub fn update(packages: &[String], scope: Scope, policy: Policy, dry_run: bool) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = if dry_run { None } else { Some(store.lock()?) };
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
    let supplier = Supplier::new(&store, policy.auto);
    let context = Context { store: &store, client: &client, supplier: &supplier, policy };

    let mut failed = HashSet::new();
    let mut vulnerable = 0;
    let mut updated = 0;
    let mut finish = |receipt: &Receipt, result: Result<Outcome>| match result {
        Ok(outcome) => {
            updated += usize::from(outcome.updated);
            vulnerable += usize::from(outcome.vulnerable);
        }
        Err(error) => {
            eprintln!("error: cannot update {}: {}", receipt.origin, describe(&error));
            failed.insert(receipt.origin.clone());
        }
    };

    // Checking releases takes many small requests, so do that in parallel. Not so for git, as
    // ssh may have to ask for a passphrase.
    let (releases, mut builds): (Vec<_>, Vec<_>) =
        receipts.iter().partition(|r| matches!(r.source, Source::Release { .. }));
    let files = |r: &Receipt| store.files_dir(&r.origin, &r.build);
    let releases: Vec<_> = releases.into_iter().map(|r| (r, files(r))).collect();
    let findings = in_parallel(&releases, CHECKS, |(receipt, files)| examine(receipt, files, &client));
    let releases = releases.iter().map(|(r, _)| *r).zip(findings);
    if dry_run {
        let builds = builds.into_iter().map(|r| (r, examine(r, &files(r), &client)));
        return preview(releases.chain(builds), &context);
    }

    // First all questions, then all downloads, and then nothing else can hold up the rest.
    let mut upgrades = Vec::new();
    for (receipt, findings) in releases {
        match findings.and_then(|f| plan_release(receipt, f, &context)) {
            Ok(Step::Upgrade(upgrade)) => upgrades.push(*upgrade),
            Ok(Step::Stay(outcome)) => finish(receipt, Ok(outcome)),
            Err(error) => finish(receipt, Err(error)),
        }
    }
    let fetched = fetch_all(&upgrades, &context);
    for (upgrade, fetched) in upgrades.iter().zip(fetched) {
        finish(upgrade.receipt, fetched.and_then(|f| upgrade.perform(f, &context)));
    }

    let mut not_rebuilt = 0;
    if !builds.is_empty() {
        let mut builder = Builder::new(&store, &client, &supplier, policy)?;
        // What a package uses comes before it, as that uses less.
        builds.sort_by_key(|r| r.uses.len());
        for receipt in builds {
            // An earlier one may have taken care of it, or no longer need it.
            let Some(receipt) = store.receipt(&receipt.origin)? else { continue };
            let outcome = if builder.has_built(&receipt.origin) {
                Ok(Outcome { updated: true, vulnerable: false })
            } else {
                examine(&receipt, &files(&receipt), &client)
                    .and_then(|f| update_build(&receipt, f, policy.allow_vulnerable, &mut builder, &supplier))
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

/// Says what an update would do.
fn preview<'r>(findings: impl Iterator<Item = (&'r Receipt, Result<Findings<'r>>)>, context: &Context) -> Result<()> {
    let (mut updates, mut failed) = (0, 0);
    for (receipt, findings) in findings {
        let name = &receipt.origin;
        match findings {
            Err(error) => {
                eprintln!("error: cannot check {name}: {}", describe(&error));
                failed += 1;
            }
            Ok(Findings { current, latest }) => {
                current.print(&format!("{name} {}", receipt.version));
                match latest {
                    Latest::Release(candidate) if !receipt.pinned => {
                        let tag = &candidate.release.tag_name;
                        if candidate.days_to_wait(context.policy).is_none() {
                            updates += 1;
                            println!("{name}: {} -> {tag}", receipt.version);
                        } else {
                            println!("{name}: {tag} is out, but too new");
                        }
                        candidate.report.print(&format!("{name} {tag}"));
                    }
                    Latest::Commit => {
                        updates += 1;
                        println!("{name}: {} -> newer commits", receipt.version);
                    }
                    _ => {
                        if let Some(outdated) = context.store.outdated_use(receipt)? {
                            updates += 1;
                            println!("{name}: to be rebuilt, because it uses an older {outdated}");
                        }
                    }
                }
            }
        }
    }
    println!("{} to update; nothing has been changed", vulns::count(updates, "package", "packages"));
    if failed > 0 {
        bail!("{} could not be checked", vulns::count(failed, "package", "packages"));
    }
    Ok(())
}

enum Step<'a> {
    Stay(Outcome),
    Upgrade(Box<Upgrade<'a>>),
}

/// A release that will replace the installed one.
struct Upgrade<'a> {
    receipt: &'a Receipt,
    current: Report,
    candidate: Candidate<'a>,
    asset: Option<String>,
}

fn plan_release<'a>(
    receipt: &'a Receipt,
    Findings { current, latest }: Findings<'a>,
    context: &Context,
) -> Result<Step<'a>> {
    let &Context { store, supplier, policy, .. } = context;
    let name = &receipt.origin;
    let installed = format!("{name} {}", receipt.version);
    match latest {
        Latest::Release(candidate) if !receipt.pinned => {
            let tag = &candidate.release.tag_name;
            let is_fix = !current.not_in(&[&candidate.report]).is_empty();
            if let Some(days) = candidate.days_to_wait(policy).filter(|_| !is_fix) {
                current.print(&installed);
                let days = vulns::count(days as usize, "more day", "more days");
                println!("{installed} stays for {days}, because {tag} is too new");
                return Ok(Step::Stay(Outcome { updated: false, vulnerable: !current.found.is_empty() }));
            }
            println!("{name}: {} -> {tag}", receipt.version);
            announce_fixes(name, &current, &candidate.report);
            candidate.report.print(&format!("{name} {tag}"));
            ask::about_updating(receipt, tag, &candidate.report, &[&current], policy.allow_vulnerable)?;
            let asset = receipt.asset_filter.as_deref().map(|f| follow_version(f, &receipt.version, tag));
            return Ok(Step::Upgrade(Box::new(Upgrade { receipt, current, candidate, asset })));
        }
        Latest::Release(candidate) => {
            current.print(&installed);
            println!("{installed} is pinned; run `pkg install {name}` to switch to {}", candidate.release.tag_name);
        }
        _ => {
            current.print(&installed);
            println!("{installed} is {}", if receipt.pinned { "pinned" } else { "up to date" });
            if let Some(problem) = library_problem(receipt, store)? {
                eprintln!("warning: {installed} no longer works: {problem}");
            }
        }
    }
    supplier.provide_programs(receipt.programs(), name)?;
    Ok(Step::Stay(Outcome { updated: false, vulnerable: !current.found.is_empty() }))
}

/// Downloads what most likely gets installed, several files at once.
fn fetch_all(upgrades: &[Upgrade], context: &Context) -> Vec<Result<Fetched>> {
    const DOWNLOADS: usize = 4;
    let host = Platform::host();
    let start = |upgrade: &Upgrade| -> Result<Fetched> {
        let (name, release) = (&upgrade.receipt.origin, &upgrade.candidate.release);
        let asset = asset::select(release, name.name(), upgrade.asset.as_deref(), &host)?[0].name.clone();
        println!("{name} {}: downloading {asset}", release.tag_name);
        Ok(Fetched { dir: context.store.staging()?, asset, sha256: String::new() })
    };
    let started: Vec<_> = upgrades.iter().map(|u| (u, start(u))).collect();
    let client = context.client;
    let sums = in_parallel(&started, DOWNLOADS, |(upgrade, fetched)| {
        let Candidate { host, release, .. } = &upgrade.candidate;
        let Ok(Fetched { dir, asset, .. }) = fetched else { return Ok(String::new()) };
        let asset = release.assets.iter().find(|a| a.name == *asset).context("it has disappeared")?;
        fetch(*host, asset, release, client, upgrade.receipt.key.as_deref(), dir.path())
    });
    started.into_iter().zip(sums).map(|((_, fetched), sum)| Ok(Fetched { sha256: sum?, ..fetched? })).collect()
}

impl Upgrade<'_> {
    fn perform(&self, fetched: Fetched, context: &Context) -> Result<Outcome> {
        let Upgrade { receipt, current, candidate, asset } = self;
        let (name, tag) = (&receipt.origin, &candidate.release.tag_name);
        let request = Request {
            origin: name,
            pinned: false,
            asset: asset.clone(),
            tag_prefix: receipt.tag_prefix.clone(),
            key: receipt.key.clone(),
            bin: &receipt.bin_filter,
            runtime: &receipt.extra_runtime,
            force: false,
        };
        let approve = |report: &Report| {
            announce_fixes(name, current, report);
            report.print(&format!("{name} {tag}"));
            let allow = context.policy.allow_vulnerable;
            ask::about_updating(receipt, tag, report, &[current, &candidate.report], allow)
        };
        let report = deploy_release(&request, candidate, Some(fetched), context, &approve)?;
        Ok(Outcome { updated: true, vulnerable: !report.found.is_empty() })
    }
}

fn update_build(
    receipt: &Receipt,
    Findings { current, latest }: Findings,
    allow_vulnerable: bool,
    builder: &mut Builder,
    supplier: &Supplier,
) -> Result<Outcome> {
    let name = &receipt.origin;
    let Source::Build { url, reference, latest_tag, choices, .. } = &receipt.source else {
        bail!("it was not built from source");
    };
    if !matches!(latest, Latest::Commit) {
        let installed = format!("{name} {}", receipt.version);
        current.print(&installed);
        // Something it uses may have been updated just now.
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
    let loader = Loader::new();
    Ok(receipt.binaries.iter().find_map(|b| loader.obstacle(&files.join(&b.path))))
}

fn announce_fixes(name: &Origin, current: &Report, report: &Report) {
    let fixed = current.not_in(&[report]).len();
    if fixed > 0 {
        println!("{name}: fixes {}", vulns::count(fixed, "known vulnerability", "known vulnerabilities"));
    }
}

/// Adapts an `--asset` that contains the version, like `fd-v10.2.0-x86_64-unknown-linux-musl`.
pub fn follow_version(filter: &str, old_tag: &str, new_tag: &str) -> String {
    match (version::number(old_tag), version::number(new_tag)) {
        (Some(old), Some(new)) => filter.replace(old, new),
        _ => filter.to_string(),
    }
}

/// Finds an installed package by its name, or by what was given to install it.
pub fn find_installed(store: &Store, package: &str) -> Result<Receipt> {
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
    for receipt in &receipts {
        // It may be named twice, or be gone along with the only one that needed it.
        if store.receipt(&receipt.origin)?.is_none() {
            continue;
        }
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
            for file in store.changed_files(&receipt)?.iter().take(5) {
                let path = store.files_dir(&receipt.origin, &receipt.build).join(file);
                // It is enough to hear once that something is missing.
                if path.symlink_metadata().is_ok() {
                    problems.push(format!("{file} has been changed since it was installed"));
                } else if !problems.iter().any(|p| p.contains(file.as_str()))
                    && !problems.iter().any(|p| p.ends_with("is missing"))
                {
                    problems.push(format!("{file} is missing"));
                }
            }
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
            "{} with problems; `pkg update` rebuilds what was built from source and lacks something, and gets missing \
             programs; `pkg install --force` reinstalls anything else",
            vulns::count(broken, "package", "packages")
        );
    }
    Ok(())
}

pub fn prefixed(prefix: &str, text: &str) -> String {
    if text.is_empty() { String::new() } else { format!("{prefix}{text}") }
}

pub fn commands(receipt: &Receipt) -> String {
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
