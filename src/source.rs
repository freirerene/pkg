//! Building packages from source, along with whatever they need for that.
//!
//! What is missing only turns out when building fails. It then comes from the distribution if
//! that has it, or else from another project of the same owner, which gets built first. Such a
//! project becomes a package of its own, marked as automatic. Once there are libraries of an
//! owner in the store, other projects of that owner come first, so that their copies and those
//! of the distribution do not get mixed.
//!
//! Every build gets a directory of its own and stays linked to the exact builds it was made
//! with. This is why an update of a library never breaks what uses it: that keeps the old one
//! until it has been rebuilt with the new one.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Context, Result, bail};

use crate::{
    ask,
    build::{self, Build, Failure, Paths},
    desktop, distro, embedded, extract,
    forge::Client,
    git::{self, Checkout, Want},
    install::{self, Policy},
    links::{self, Links},
    lockfile::{self, Dependencies, Dependency},
    needs::{self, Kind, Need},
    platform::Platform,
    recipe::{Choices, Recipe},
    sandbox::Sandbox,
    spec::{Origin, Spec},
    store::{Receipt, Scope, Source, Store, Use},
    supply::Supplier,
    user::{Invoker, WorkDir},
    version::Version,
    vulns::{self, Checker, Report, Revision},
};

pub struct Builder<'a> {
    pub user: Invoker,
    store: &'a Store,
    client: &'a Client,
    policy: Policy,
    supplier: &'a Supplier<'a>,
    sandbox: Option<Sandbox>,
    work: WorkDir,
    jobs: usize,
    /// What is being built, each because the one before needs it.
    stack: Vec<Origin>,
    /// What has been built in this run.
    built: HashSet<Origin>,
    /// Places from which projects have been used as dependencies. Projects of one owner are made
    /// for each other, so mixing them with the distribution's builds of some is asking for trouble.
    families: BTreeSet<String>,
    /// Whether there is a repository at a URL.
    known_urls: HashMap<String, bool>,
}

/// Source code that is about to be built and installed.
pub struct Job<'a> {
    origin: Origin,
    url: String,
    choices: Choices,
    checker: Checker<'a>,
    dir: PathBuf,
    pub checkout: Checkout,
    recipe: Recipe,
    /// `None` if that only gets decided when building.
    pub dependencies: Option<Vec<Dependency>>,
    /// What is known before building.
    pub report: Report,
}

/// How to install what gets built.
pub struct Target<'a> {
    pub reference: Option<String>,
    pub latest_tag: bool,
    pub pinned: bool,
    pub automatic: bool,
    pub bin: &'a [String],
    /// Programs that it needs to run, besides those that the project lists.
    pub runtime: &'a [String],
    pub force: bool,
}

/// How far the search for what one package needs has got.
#[derive(Default)]
struct Search {
    packages: Vec<Origin>,
    /// Those of `packages` that only come from `shadowed_siblings`.
    seeds: Vec<Origin>,
    steps: HashMap<(Kind, String), u8>,
}

#[derive(Clone, Copy, PartialEq)]
enum Freshness {
    Any,
    /// The latest release.
    Latest,
    /// Whatever the default branch has.
    Unreleased,
}

impl<'a> Builder<'a> {
    pub fn new(store: &'a Store, client: &'a Client, supplier: &'a Supplier<'a>, policy: Policy) -> Result<Self> {
        // Those that we use ourselves.
        let missing = ["git", "tar"].into_iter().filter(|p| distro::find_program(p).is_none()).map(Need::program);
        supplier.install(&supplier.look_up(&missing.collect::<Vec<_>>())?, None)?;
        let user = Invoker::detect()?;
        if user.is_root() {
            eprintln!("warning: there is no other user to build as, so the project's code will run as root");
        }
        let work = user.work_dir(store.scope)?;
        let sandbox = if policy.sandbox { Sandbox::new(&user, store.root(), work.path()) } else { None };
        if policy.sandbox && sandbox.is_none() {
            eprintln!("warning: this kernel cannot keep builds away from your files");
        }
        Ok(Builder {
            user,
            store,
            client,
            policy,
            supplier,
            sandbox,
            work,
            jobs: 0,
            stack: Vec::new(),
            built: HashSet::new(),
            families: families(store)?,
            known_urls: HashMap::new(),
        })
    }

    pub fn has_built(&self, origin: &Origin) -> bool {
        self.built.contains(origin)
    }

    /// Fetches the source code and looks it over, without running any of it.
    pub fn prepare(&mut self, origin: &Origin, url: &str, want: Want, choices: &Choices) -> Result<Job<'a>> {
        self.jobs += 1;
        let dir = self.work.path().join(self.jobs.to_string());
        self.user.make_dir(&dir)?;
        let source = dir.join("source");
        let checkout = git::checkout(&self.user, url, want, &source)?;
        let recipe = choices.resolve(&source)?;
        let dependencies = read_dependencies(origin, &source, &recipe)?;
        let checker = Checker::new(self.client, origin);
        let report = checker.check(checkout.revision(dependencies.as_deref().unwrap_or_default()));
        let (origin, url, choices) = (origin.clone(), url.to_string(), choices.clone());
        Ok(Job { origin, url, choices, checker, dir, checkout, recipe, dependencies, report })
    }

    /// Builds as the user, and installs the result. Returns what is known about it.
    ///
    /// If the dependencies only turn out when building, `approve` gets to see the report from
    /// before and the complete one, and can still prevent the installation.
    pub fn deploy(
        &mut self,
        job: Job,
        target: &Target,
        approve: impl FnOnce(&Report, &Report) -> Result<()>,
    ) -> Result<Report> {
        self.stack.push(job.origin.clone());
        let result = self.deploy_job(job, target, approve);
        self.stack.pop();
        result
    }

    fn deploy_job(
        &mut self,
        job: Job,
        target: &Target,
        approve: impl FnOnce(&Report, &Report) -> Result<()>,
    ) -> Result<Report> {
        let Job { origin: name, url, choices, checker, dir: work, checkout, recipe, dependencies, mut report } = job;
        let source = work.join("source");
        let dir = recipe.build_dir(&source)?;
        let output = work.join("output");
        let version = checkout.version.clone();
        let bin = if target.bin.is_empty() { &recipe.bin } else { target.bin };
        let build_id = self.store.new_build_id(&name, &version);
        let prefix = self.store.files_dir(&name, &build_id);

        // Before spending time on the rest.
        self.supplier.provide_programs(recipe.runtime.iter().chain(target.runtime), &name)?;
        let mut search = Search::default();
        self.satisfy_recipe(&recipe, &name, &mut search)?;
        for origin in self.shadowed_siblings(&name, &url)? {
            if !search.packages.contains(&origin) {
                search.packages.push(origin.clone());
                search.seeds.push(origin);
            }
        }
        println!("{name} {version}: building");
        if dependencies.is_none() && dir.join("Cargo.toml").exists() {
            println!("{name} has no Cargo.lock, so its dependencies get checked after building");
        }

        let mut before: Option<Vec<Use>> = None;
        let mut rebuilt = HashSet::new();
        let (mut uses, binaries, shared, links) = loop {
            let uses = self.closure(&search.packages)?;
            // What has been compiled so far may be for another version of a library.
            if before.is_some_and(|b| b != uses) {
                git::clean(&self.user, self.sandbox.as_ref(), &source)?;
            }
            before = Some(uses.clone());
            let prefixes = uses.iter().map(|u| self.store.files_dir(&u.origin, &u.build)).collect();
            let build = Build {
                user: &self.user,
                sandbox: self.sandbox.as_ref(),
                source: &dir,
                output: &output,
                prefix: &prefix,
                name: name.name(),
                bin,
                recipe: &recipe,
                locked: dependencies.is_some(),
                paths: Paths { prefixes, aliases: Some(self.store.aliases_dir()) },
            };
            self.user.remove_dir(&output)?;
            // Some makefiles install right away, and to where it will be in the end.
            if self.store.scope == Scope::User {
                self.store.reserve(&name, &build_id)?;
            }
            let built = build.run();
            self.store.discard(&name, &build_id);
            let built = match built {
                Ok(built) => built,
                Err(error) => {
                    let log = error.downcast_ref::<Failure>().map_or("", |f| &f.log);
                    let needs = needs::parse(log);
                    if self.sandbox.is_some() && log.contains("Permission denied") {
                        eprintln!("note: builds cannot get at your files; if this one has to, use --no-sandbox");
                    }
                    if !needs.is_empty() && self.satisfy(&needs, &name, &url, &mut search).context(error.to_string())? {
                        println!("{name} {version}: building again");
                        continue;
                    }
                    let list: Vec<_> = needs.iter().map(Need::to_string).collect();
                    return Err(if list.is_empty() {
                        error
                    } else {
                        error.context(format!("cannot find {}", list.join(", ")))
                    });
                }
            };

            // Nothing refers to this directory yet, so it is safe to have it in place for checking.
            let files = self.store.staging()?;
            build::copy_files(&self.user, &built, files.path())?;
            extract::normalize_permissions(files.path())?;
            let is_library = built != dir && extract::is_library_package(files.path());
            let binaries = if is_library && bin.is_empty() {
                Vec::new()
            } else {
                extract::find_binaries(files.path(), name.name(), bin, &Platform::host())?
            };
            let place = desktop::Place { prefix: &prefix, bin_dir: &self.store.bin_dir, binaries: &binaries };
            let shared = desktop::prepare(files.path(), &place)?;
            self.store.place(files, &name, &build_id)?;

            let links = links::inspect(&prefix, self.store.root())?;
            let Some(problem) = links.problem() else { break (uses, binaries, shared, links) };
            self.store.discard(&name, &build_id);
            let through: Vec<_> = links.clashes.iter().flat_map(|c| &c.through).collect();
            let mut is_solved = false;
            for library in through {
                let need = Need::new(Kind::PkgConfig, library.trim_start_matches("lib"));
                is_solved |= self.use_project(&need, &name, &url, &mut search, Freshness::Any)?;
            }
            // Ours, but made with what the system has. Built again, they use ours instead.
            let brought_by: BTreeSet<_> = links.clashes.iter().flat_map(|c| &c.brought_by).collect();
            for path in brought_by {
                let Some(used) = uses.iter().find(|u| path.starts_with(self.store.files_dir(&u.origin, &u.build)))
                else {
                    continue;
                };
                if !rebuilt.insert(used.origin.clone()) {
                    continue;
                }
                let receipt =
                    self.store.receipt(&used.origin)?.with_context(|| format!("{} has disappeared", used.origin))?;
                println!("{}: rebuilding, because it uses an older copy of a library from the system", used.origin);
                self.rebuild(&receipt).with_context(|| format!("cannot rebuild {}", used.origin))?;
                is_solved = true;
            }
            if !is_solved {
                bail!("it was built, but will not work: {problem}");
            }
            println!("{name}: {problem}; building again with a matching one");
        };
        // Those that it was only given in case it needed them, and does not.
        let is_loaded = |origin: &Origin| {
            let used = uses.iter().find(|u| u.origin == *origin);
            used.is_some_and(|u| links.loaded.iter().any(|p| p.starts_with(self.store.files_dir(&u.origin, &u.build))))
        };
        let unneeded: Vec<&Origin> = search.seeds.iter().filter(|s| !is_loaded(s)).collect();
        if !unneeded.is_empty() {
            let packages: Vec<Origin> = search.packages.iter().filter(|p| !unneeded.contains(p)).cloned().collect();
            uses = self.closure(&packages)?;
        }

        let dependencies = match dependencies {
            Some(dependencies) => dependencies,
            None => {
                let mut dependencies = read_dependencies(&name, &source, &recipe)?.unwrap_or_default();
                if dependencies.is_empty() {
                    dependencies = known(&name, embedded::dependencies(&prefix, &binaries, false));
                }
                if !dependencies.is_empty() {
                    let complete = checker.check(checkout.revision(&dependencies));
                    if let Err(error) = approve(&report, &complete) {
                        self.store.discard(&name, &build_id);
                        return Err(error);
                    }
                    report = complete;
                }
                dependencies
            }
        };

        let passed_over = copies(self.store, &url, &name, &links)?.into_iter().map(|(_, origin)| origin).collect();
        let previous = self.store.receipt(&name)?;
        let receipt = Receipt {
            origin: name.clone(),
            version: version.clone(),
            pinned: target.pinned,
            automatic: target.automatic,
            asset_filter: None,
            tag_prefix: None,
            key: None,
            bin_filter: target.bin.to_vec(),
            source: Source::Build {
                url,
                commit: checkout.commit,
                reference: target.reference.clone(),
                latest_tag: target.latest_tag,
                tag: checkout.tag,
                choices,
                dependencies,
                passed_over,
            },
            build: build_id,
            uses,
            binaries,
            shared,
            runtime: recipe.runtime.clone(),
            extra_runtime: target.runtime.to_vec(),
        };
        self.store.commit(&receipt, target.force)?;
        self.store.note_distro_use(&name)?;
        self.built.insert(name.clone());
        self.user.remove_dir(&work)?;
        install::announce(&receipt, previous.as_ref(), self.store);
        if let Some(previous) = previous {
            let dropped = previous.uses.iter().filter(|u| !receipt.uses.iter().any(|n| n.origin.is_same(&u.origin)));
            install::remove_unneeded(self.store, dropped.map(|u| &u.origin))?;
        }
        Ok(report)
    }

    /// Why an installed build needs to be made again even though its source code is the same.
    pub fn reason_to_rebuild(&self, receipt: &Receipt) -> Result<Option<String>> {
        if !matches!(receipt.source, Source::Build { .. }) {
            return Ok(None);
        }
        if let Some(outdated) = self.store.outdated_use(receipt)? {
            return Ok(Some(format!("it was built with an older {outdated}")));
        }
        let files = self.store.files_dir(&receipt.origin, &receipt.build);
        if !files.is_dir() {
            return Ok(Some("its files are missing".into()));
        }
        let links = links::inspect(&files, self.store.root())?;
        if let Some(problem) = links.problem() {
            return Ok(Some(problem));
        }
        Ok(system_copy(self.store, receipt, &links)?.map(|copy| format!("it {copy}")))
    }

    /// Makes an installed build again, for example because a library has changed.
    pub fn rebuild(&mut self, receipt: &Receipt) -> Result<()> {
        let Source::Build { url, commit, reference, latest_tag, choices, .. } = &receipt.source else {
            bail!("{} was not built from source", receipt.origin);
        };
        let mut job = self.prepare(&receipt.origin, url, Want::Named(commit), choices)?;
        job.checkout.version.clone_from(&receipt.version);
        let target = Target {
            reference: reference.clone(),
            latest_tag: *latest_tag,
            pinned: receipt.pinned,
            automatic: receipt.automatic,
            bin: &receipt.bin_filter,
            runtime: &receipt.extra_runtime,
            force: false,
        };
        // It is the same code that the user has agreed to.
        self.deploy(job, &target, |_, _| Ok(())).map(drop)
    }

    /// Rebuilds everything that uses a package of which there is now a newer build.
    /// Returns what failed, which keeps using the older one.
    pub fn rebuild_outdated(&mut self, skip: &HashSet<Origin>) -> Result<usize> {
        let mut failed = skip.clone();
        loop {
            let mut receipts = self.store.list()?;
            // Whoever uses a package also uses everything that this does, so this puts them in order.
            receipts.sort_by_key(|r| r.uses.len());
            let mut next = None;
            for receipt in receipts.into_iter().filter(|r| !failed.contains(&r.origin)) {
                if let Some(outdated) = self.store.outdated_use(&receipt)? {
                    next = Some((receipt, outdated));
                    break;
                }
            }
            let Some((receipt, outdated)) = next else { return Ok(failed.len() - skip.len()) };
            println!("{}: rebuilding, because it uses {outdated}", receipt.origin);
            if let Err(error) = self.rebuild(&receipt) {
                eprintln!(
                    "error: cannot rebuild {}, so it keeps using the older {outdated}: {error:#}",
                    receipt.origin
                );
                failed.insert(receipt.origin);
            }
        }
    }

    /// Everything that gets used with the given packages. There must not be two builds of the same.
    fn closure(&mut self, packages: &[Origin]) -> Result<Vec<Use>> {
        for origin in packages {
            self.freshen(origin)?;
        }
        let mut uses: BTreeMap<PathBuf, Use> = BTreeMap::new();
        for origin in packages {
            let receipt = self.store.receipt(origin)?.with_context(|| format!("{origin} has disappeared"))?;
            let own = Use { origin: receipt.origin, build: receipt.build };
            for item in receipt.uses.into_iter().chain([own]) {
                let known = uses.entry(item.origin.store_path()).or_insert_with(|| item.clone());
                if known.build != item.build {
                    bail!("{origin} uses another build of {} than the rest", item.origin);
                }
            }
        }
        Ok(uses.into_values().collect())
    }

    fn freshen(&mut self, origin: &Origin) -> Result<()> {
        let receipt = self.store.receipt(origin)?.with_context(|| format!("{origin} has disappeared"))?;
        for item in &receipt.uses {
            self.freshen(&item.origin)?;
        }
        if let Some(outdated) = self.store.outdated_use(&receipt)? {
            println!("{origin}: rebuilding, because it uses {outdated}");
            self.rebuild(&receipt).with_context(|| format!("cannot rebuild {origin}"))?;
        }
        Ok(())
    }

    /// Gets what the recipe says is needed, as far as it is not there.
    fn satisfy_recipe(&mut self, recipe: &Recipe, name: &Origin, search: &mut Search) -> Result<()> {
        let mut needs = Vec::new();
        for text in &recipe.dependencies {
            if let Some(need) = Need::parse(text) {
                needs.push(need);
                continue;
            }
            let spec = Spec::parse(text).context("bad dependency in the recipe")?;
            if self.stack.contains(&spec.origin) {
                bail!("{} and {name} need each other", spec.origin);
            }
            self.use_declared(&spec, name)?;
            search.packages.push(spec.origin);
        }
        needs.retain(|n| !self.is_satisfied(n));
        self.supplier.install(&self.supplier.look_up(&needs)?, Some(name))
    }

    fn use_declared(&mut self, spec: &Spec, name: &Origin) -> Result<()> {
        let installed = self.store.receipt(&spec.origin)?;
        if let Some(receipt) = &installed
            && let Source::Build { reference, .. } = &receipt.source
        {
            if spec.reference.is_none() || *reference == spec.reference {
                return Ok(());
            }
            let others = self.store.dependents(&spec.origin)?;
            if let Some(other) = others.iter().find(|r| !r.origin.is_same(name)) {
                let wanted = spec.reference.as_deref().unwrap_or_default();
                bail!("it needs {spec}@{wanted}, but {} uses {}", other.origin, receipt.version);
            }
        }
        if !self.supplier.consent.ask(&format!("{name} needs {spec}. Build that first?")) {
            bail!("it needs {spec}; use --deps auto to build that first");
        }
        let want = spec.reference.as_deref().map_or(Want::LatestTag, Want::Named);
        self.build_dependency(&spec.origin, &spec.clone_url, want, installed.as_ref())
    }

    fn is_satisfied(&self, need: &Need) -> bool {
        match need.kind {
            Kind::Program => distro::find_program(&need.name).is_some(),
            Kind::PkgConfig => {
                let version = need.minimum.as_ref().map_or_else(String::new, |v| format!(" >= {v}"));
                let mut command = self.user.command("pkg-config");
                let status = command.arg("--exists").arg(format!("{}{version}", need.name)).status();
                status.is_ok_and(|s| s.success())
            }
            // Only the distribution can tell.
            _ => false,
        }
    }

    /// Distributions give Lua's pkg-config file different names, such as `lua5.5`, `lua-5.5`,
    /// `lua55` or just `lua`. If a project asks for one that this system does not have, this makes
    /// it another name for one that it has, if that is the same version. Returns whether it did
    /// that just now.
    fn alias(&self, need: &Need, name: &Origin) -> Result<bool> {
        let Some((major, minor)) = lua_version(&need.name).filter(|_| need.kind == Kind::PkgConfig) else {
            return Ok(false);
        };
        let version = format!("{major}.{minor}");
        let others = [format!("lua{version}"), format!("lua-{version}"), format!("lua{major}{minor}"), "lua".into()];
        for other in others.iter().filter(|o| **o != need.name) {
            let output = self.user.command("pkg-config").args(["--modversion", other]).output();
            let Some(found) = output.ok().filter(|o| o.status.success()) else { continue };
            let found = String::from_utf8_lossy(&found.stdout).trim().to_string();
            if found != version && !found.starts_with(&format!("{version}.")) {
                continue;
            }
            // Only for as long as it is that version.
            let text = format!(
                "Name: {0}\nDescription: Another name for {other}, made by pkg\nVersion: {found}\n\
                 Requires: {other} >= {version}, {other} < {major}.{1}\n",
                need.name,
                minor + 1
            );
            let dir = self.store.aliases_dir();
            let path = dir.join(format!("{}.pc", need.name));
            if fs::read_to_string(&path).is_ok_and(|t| t == text) {
                return Ok(false);
            }
            fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
            fs::write(&path, text).with_context(|| format!("cannot write {}", path.display()))?;
            println!("{name} needs {}, which this system calls {other}", need.name);
            return Ok(true);
        }
        Ok(false)
    }

    /// Tries to get what a failed build was missing. Returns whether that changed anything.
    fn satisfy(&mut self, needs: &[Need], name: &Origin, url: &str, search: &mut Search) -> Result<bool> {
        let list: Vec<_> = needs.iter().map(Need::to_string).collect();
        println!("{name} is missing {}", list.join(", "));
        let mut progress = false;
        let mut for_distro = Vec::new();
        for need in needs {
            if self.alias(need, name)? {
                progress = true;
                continue;
            }
            let key = (need.kind, need.name.clone());
            // If it comes up again, then what was tried before did not do.
            let mut step = search.steps.get(&key).copied().unwrap_or(0);
            progress |= loop {
                step += 1;
                let is_found = match step {
                    1 if self.families.contains(parent(url)) => {
                        let is_used = self.use_project(need, name, url, search, Freshness::Any)?;
                        if is_used {
                            step = 3;
                        }
                        is_used
                    }
                    1 => false,
                    2 => {
                        let found = self.supplier.look_up(std::slice::from_ref(need))?;
                        for_distro.extend_from_slice(&found);
                        !found.is_empty()
                    }
                    3 => self.use_project(need, name, url, search, Freshness::Any)?,
                    4 => self.use_project(need, name, url, search, Freshness::Latest)?,
                    5 => self.use_project(need, name, url, search, Freshness::Unreleased)?,
                    _ => break false,
                };
                if is_found {
                    break true;
                }
            };
            search.steps.insert(key, step);
        }
        self.supplier.install(&for_distro, Some(name))?;
        Ok(progress)
    }

    /// Uses another project of the same owner that has the name of what is missing. Returns
    /// whether that changed anything.
    fn use_project(
        &mut self,
        need: &Need,
        name: &Origin,
        url: &str,
        search: &mut Search,
        freshness: Freshness,
    ) -> Result<bool> {
        let Some((origin, clone_url)) = self.find_project(need, name, url)? else { return Ok(false) };
        // Now it is needed for sure.
        search.seeds.retain(|s| *s != origin);
        let installed = self.store.receipt(&origin)?;
        let build = installed.as_ref().and_then(|r| match &r.source {
            Source::Build { commit, latest_tag, .. } => Some((r, commit, *latest_tag)),
            Source::Release { .. } => None,
        });
        let is_used = search.packages.contains(&origin);
        // If the one there is new enough, a newer one would not help: something else is missing.
        if freshness != Freshness::Any && installed.as_ref().is_some_and(|r| is_new_enough(r, need)) {
            return Ok(false);
        }
        let want = match (freshness, build) {
            (Freshness::Any, _) if is_used => return Ok(false),
            (Freshness::Any, Some(_)) => None,
            (_, Some((receipt, ..))) if receipt.pinned => {
                bail!("it needs {need}, but {origin} is pinned at {}", receipt.version);
            }
            (Freshness::Latest, Some((_, commit, latest_tag))) => {
                let want = if latest_tag { Want::LatestTag } else { Want::Default };
                if self.built.contains(&origin) || git::latest_commit(&self.user, &clone_url, want)? == *commit {
                    return Ok(false);
                }
                Some(want)
            }
            (Freshness::Unreleased, Some((_, _, false))) => return Ok(false),
            (Freshness::Unreleased, _) => Some(Want::Default),
            (_, None) => Some(Want::LatestTag),
        };
        if let Some(want) = want {
            if !self.supplier.consent.ask(&format!("{name} needs {need}. Build {origin} first?")) {
                bail!("it needs {need}; use --deps auto to build {origin} first");
            }
            println!("{name} needs {need}, so {origin} gets built first");
            self.families.insert(parent(url).to_string());
            self.build_dependency(&origin, &clone_url, want, installed.as_ref())?;
        } else {
            println!("{name} needs {need}, so it uses {origin}, which pkg has built before");
        }
        self.families.insert(parent(url).to_string());
        if !is_used {
            search.packages.push(origin);
        }
        Ok(true)
    }

    fn build_dependency(&mut self, origin: &Origin, url: &str, want: Want, installed: Option<&Receipt>) -> Result<()> {
        let choices = match installed.map(|r| &r.source) {
            Some(Source::Build { choices, .. }) => choices.clone(),
            _ => Choices::default(),
        };
        let build = |builder: &mut Self| {
            let job = builder.prepare(origin, url, want, &choices)?;
            let label = format!("{origin} {}", job.checkout.version);
            job.report.print(&label);
            let allow = builder.policy.allow_vulnerable;
            ask::about_installing(&job.report, &job.checkout.version, allow)?;
            let target = Target {
                reference: if let Want::Named(name) = want { Some(name.to_string()) } else { None },
                latest_tag: want == Want::LatestTag,
                pinned: job.checkout.fixed,
                automatic: installed.is_none_or(|r| r.automatic),
                bin: installed.map_or(&[], |r| &r.bin_filter),
                runtime: installed.map_or(&[], |r| &r.extra_runtime),
                force: false,
            };
            let version = job.checkout.version.clone();
            builder.deploy(job, &target, |early, report| {
                report.print(&label);
                if report.not_in(&[early]).is_empty() { Ok(()) } else { ask::about_installing(report, &version, allow) }
            })
        };
        build(self).map(drop).with_context(|| format!("cannot build {origin}"))
    }

    /// Our builds of other projects of the same owner, if the system has another copy of a library
    /// that one of them has. Builds get these from the start, as they could otherwise take what
    /// the system has and the rest ours, and then load both.
    fn shadowed_siblings(&self, name: &Origin, url: &str) -> Result<Vec<Origin>> {
        let mut found = Vec::new();
        for receipt in self.store.list()? {
            let Source::Build { url: other, .. } = &receipt.source else { continue };
            let origin = &receipt.origin;
            // Not those that are on their way, or that need this one.
            if parent(other) != parent(url)
                || origin.is_same(name)
                || self.stack.iter().any(|o| o.is_same(origin))
                || receipt.uses.iter().any(|u| u.origin.is_same(name))
            {
                continue;
            }
            let modules = modules(&self.store.files_dir(origin, &receipt.build));
            let elsewhere = |module: &String| {
                let status = self.user.command("pkg-config").args(["--exists", module]).status();
                status.is_ok_and(|s| s.success())
            };
            if modules.iter().any(elsewhere) {
                found.push(origin.clone());
            }
        }
        Ok(found)
    }

    /// Looks for a repository next to that of `name`.
    fn find_project(&mut self, need: &Need, name: &Origin, url: &str) -> Result<Option<(Origin, String)>> {
        let mut names = vec![need.name.clone()];
        match need.kind {
            Kind::Program => return Ok(None),
            // "name.h" or "name/something.h".
            Kind::Header => names = vec![need.name.split(['/', '.']).next().unwrap_or_default().to_string()],
            Kind::Library => names.push(format!("lib{}", need.name)),
            // As in "pixman-1".
            Kind::PkgConfig | Kind::CMake => names.extend(need.name.rsplit_once('-').map(|(n, _)| n.to_string())),
        }
        for candidate in names {
            let (origin, clone_url) = name.sibling(url, &candidate);
            if self.stack.iter().any(|o| o.is_same(&origin)) {
                continue;
            }
            if self.store.receipt(&origin)?.is_some() || self.is_repository(&clone_url) {
                return Ok(Some((origin, clone_url)));
            }
        }
        Ok(None)
    }

    fn is_repository(&mut self, url: &str) -> bool {
        if let Some(known) = self.known_urls.get(url) {
            return *known;
        }
        let mut command = self.user.command("git");
        // Sites ask for a password if there is no such repository.
        command.args(["ls-remote", "--exit-code", "--", url, "HEAD"]).env("GIT_TERMINAL_PROMPT", "0");
        let status = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        let exists = status.is_ok_and(|s| s.success());
        self.known_urls.insert(url.to_string(), exists);
        exists
    }
}

/// `(5, 5)` for `lua5.5`, `lua-5.5` and `lua55`.
fn lua_version(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("lua")?;
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    let (major, minor) = match rest.split_once('.') {
        Some(parts) => parts,
        None if rest.len() == 2 => rest.split_at(1),
        None => return None,
    };
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Whether the build that is installed has at least the version that is needed.
fn is_new_enough(receipt: &Receipt, need: &Need) -> bool {
    let Source::Build { tag: Some(tag), .. } = &receipt.source else { return false };
    let wanted = need.minimum.as_deref().and_then(Version::parse);
    Version::from_tag(tag).zip(wanted).is_some_and(|(have, wanted)| have >= wanted)
}

/// The part of a URL that projects of the same owner share.
fn parent(url: &str) -> &str {
    let url = url.trim_end_matches('/');
    url.rfind(['/', ':']).map_or("", |i| &url[..=i])
}

/// The owners, as the start of their URLs, of whom the store has libraries: anything that other
/// packages use, or that has pkg-config files.
fn families(store: &Store) -> Result<BTreeSet<String>> {
    let receipts = store.list()?;
    let is_used = |origin: &Origin| receipts.iter().any(|r| r.uses.iter().any(|u| u.origin.is_same(origin)));
    let library = |r: &Receipt| match &r.source {
        Source::Build { url, .. } => (is_used(&r.origin) || !modules(&store.files_dir(&r.origin, &r.build)).is_empty())
            .then(|| parent(url).to_string()),
        Source::Release { .. } => None,
    };
    Ok(receipts.iter().filter_map(library).collect())
}

/// The pkg-config modules among the files of a build.
fn modules(files: &Path) -> Vec<String> {
    let dirs = ["lib/pkgconfig", "lib64/pkgconfig", "share/pkgconfig"].map(|d| files.join(d));
    let entries = dirs.iter().filter_map(|d| fs::read_dir(d).ok()).flatten().flatten();
    entries
        .filter_map(|e| {
            let path = e.path();
            let module = path.file_stem()?.to_str()?;
            (path.extension()? == "pc" && !module.starts_with('-')).then(|| module.to_string())
        })
        .collect()
}

/// Says which library of the system a build asks for, if pkg has built that library for another
/// package of the same owner, and the build has not had the chance to use that. Built again, it
/// gets that one instead, and the two copies cannot end up in the same program.
pub fn system_copy(store: &Store, receipt: &Receipt, links: &Links) -> Result<Option<String>> {
    let Source::Build { url, passed_over, .. } = &receipt.source else { return Ok(None) };
    let copies = copies(store, url, &receipt.origin, links)?;
    let Some((library, origin)) = copies.into_iter().find(|(_, origin)| !passed_over.contains(origin)) else {
        return Ok(None);
    };
    Ok(Some(format!("uses {library} from the system instead of pkg's build of {origin}")))
}

/// The libraries of the system that the files of `name` ask for, of which there is a build of
/// another project of the same owner, with that build.
fn copies(store: &Store, url: &str, name: &Origin, links: &Links) -> Result<Vec<(String, Origin)>> {
    let mut found = Vec::new();
    if links.outside.is_empty() {
        return Ok(found);
    }
    let file_name = |path: &PathBuf| path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let outside: Vec<String> = links.outside.iter().map(file_name).collect();
    for other in store.list()? {
        let Source::Build { url: other_url, .. } = &other.source else { continue };
        if parent(other_url) != parent(url)
            || other.origin.is_same(name)
            || other.uses.iter().any(|u| u.origin.is_same(name))
        {
            continue;
        }
        let files = store.files_dir(&other.origin, &other.build);
        let entries = ["lib", "lib64"].iter().filter_map(|d| fs::read_dir(files.join(d)).ok()).flatten().flatten();
        let names: Vec<String> = entries.map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        let ours: BTreeSet<&str> = names.iter().filter(|n| n.contains(".so")).map(|n| links::stem(n)).collect();
        found.extend(
            outside.iter().filter(|n| ours.contains(links::stem(n))).map(|n| (n.clone(), other.origin.clone())),
        );
    }
    Ok(found)
}

fn read_dependencies(name: &Origin, source: &Path, recipe: &Recipe) -> Result<Option<Vec<Dependency>>> {
    Ok(lockfile::dependencies(source, &recipe.build_dir(source)?)?.map(|found| known(name, found)))
}

/// Leaves out the dependencies that nobody else should hear of.
fn known(name: &Origin, found: Dependencies) -> Vec<Dependency> {
    if found.private > 0 {
        let private = vulns::count(found.private, "dependency", "dependencies");
        eprintln!("warning: {name}: not checking {private} from private places for vulnerabilities");
    }
    found.known
}

impl Checkout {
    fn revision<'a>(&'a self, dependencies: &'a [Dependency]) -> Revision<'a> {
        Revision::Commit { commit: &self.commit, tag: self.tag.as_deref(), dependencies }
    }
}

/// Warns about files that a command will not be found behind, or that it hides.
pub fn warn_about_shadows(store: &Store, commands: &[&str]) {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    let mut seen = HashSet::new();
    dirs.retain(|d| seen.insert(d.clone()));
    let Some(own) = dirs.iter().position(|d| *d == store.bin_dir) else { return };
    for command in commands {
        // On some systems, several of these directories are the same.
        let is_other =
            |dir: &Path| dir.join(command).canonicalize().ok() != store.bin_dir.join(command).canonicalize().ok();
        let mut others = dirs.iter().enumerate().filter(|(_, d)| is_other(d));
        if let Some((i, dir)) = others.find(|(_, d)| fs::metadata(d.join(command)).is_ok_and(|m| m.is_file())) {
            let other = dir.join(command);
            if i < own {
                eprintln!("warning: '{command}' still runs {}, which comes first in your PATH", other.display());
            } else {
                eprintln!("warning: '{command}' now runs this one instead of {}", other.display());
            }
        }
    }
}
