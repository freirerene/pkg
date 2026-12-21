//! Where packages live on disk.
//!
//! ```text
//! <root>/packages/<owner>/<repo>/receipt.json   what is installed, and from where
//! <root>/packages/<owner>/<repo>/<build>/       its files
//! <root>/packages/<owner>/<repo>/<build>.json   what those were, to notice changes
//! <root>/packages/<owner>/<repo>/previous.json  the receipt of the version before
//! <root>/staging/                               work in progress, same filesystem as packages/
//! <root>/distro.json                            packages of the distribution that we installed
//! <bin>/<command>                               symlink into <build>/
//! <data>/applications/<name>.desktop and such    likewise, see `desktop`
//! ```
//!
//! There can be several builds of a package: the one in the receipt, that of the version before to
//! go back to, and older ones for as long as other packages use them. A build never changes once it is in place. The receipt decides
//! what is installed, so replacing that is what makes a change happen; everything else can be
//! brought in line with it later, which `tidy` does.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, Permissions, TryLockError},
    io::{self, ErrorKind, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tempfile::TempDir;

use crate::{
    desktop::{self, Shared},
    extract::Binary,
    lockfile::Dependency,
    manifest::{self, Manifest},
    recipe::Choices,
    spec::Origin,
    user,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    User,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub origin: Origin,
    /// The release tag, or a description of the commit.
    pub version: String,
    /// Whether the user asked for this very version, so that updates leave it alone.
    #[serde(default)]
    pub pinned: bool,
    /// Whether this is only here because other packages need it.
    #[serde(default)]
    pub automatic: bool,
    /// The user's `--asset` and `--bin`, to make the same choice when updating.
    #[serde(default)]
    pub asset_filter: Option<String>,
    /// What tags of releases have to start with, if a project has several products.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_prefix: Option<String>,
    /// The public key that releases have to be signed with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default)]
    pub bin_filter: Vec<String>,
    pub source: Source,
    /// The directory with the files.
    #[serde(default = "first_layout")]
    pub build: String,
    /// The builds of other packages that this one was made with, including what those use.
    #[serde(default)]
    pub uses: Vec<Use>,
    pub binaries: Vec<Binary>,
    /// What it has for the desktop.
    #[serde(default)]
    pub shared: Vec<Shared>,
    /// Programs that it calls when it runs, according to the project.
    #[serde(default)]
    pub runtime: Vec<String>,
    /// And those according to the user.
    #[serde(default)]
    pub extra_runtime: Vec<String>,
}

fn first_layout() -> String {
    "files".into()
}

/// A reference to a build of another package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Use {
    pub origin: Origin,
    pub build: String,
}

impl Receipt {
    /// What gets linked into the directory for commands. Automatic packages keep theirs to
    /// themselves, because nobody asked for them.
    pub fn commands(&self) -> &[Binary] {
        if self.automatic { &[] } else { &self.binaries }
    }

    /// All programs that it calls when it runs.
    pub fn programs(&self) -> impl Iterator<Item = &String> {
        self.runtime.iter().chain(&self.extra_runtime)
    }

    /// Whether both are from the same source code, or the same release.
    fn is_same_version(&self, other: &Self) -> bool {
        match (&self.source, &other.source) {
            (Source::Build { commit, .. }, Source::Build { commit: other, .. }) => commit == other,
            (Source::Release { .. }, Source::Release { .. }) => self.version == other.version,
            _ => false,
        }
    }

    fn uses(&self, origin: &Origin) -> bool {
        self.uses.iter().any(|u| u.origin.is_same(origin))
    }
}

/// How the files came to be.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Source {
    Release {
        asset: String,
        url: String,
        sha256: String,
    },
    Build {
        /// What was cloned.
        url: String,
        commit: String,
        /// The tag, branch or commit that was asked for. Branches are followed.
        reference: Option<String>,
        /// Whether to follow releases rather than a branch.
        #[serde(default)]
        latest_tag: bool,
        /// The closest tag at or before the commit.
        tag: Option<String>,
        #[serde(default)]
        choices: Choices,
        /// What it was built from, as far as known, to look for vulnerabilities again.
        #[serde(default)]
        dependencies: Vec<Dependency>,
        /// Our builds of libraries that were there, of which it took the system's copies anyway.
        /// Building it again would not change that.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        passed_over: Vec<Origin>,
    },
}

pub struct Store {
    pub scope: Scope,
    root: PathBuf,
    pub bin_dir: PathBuf,
    /// Where desktops look for what packages share, among other places.
    data_dir: PathBuf,
    /// Receipts that the user has been told about.
    damaged: RefCell<BTreeSet<PathBuf>>,
}

/// A symlink to a file of a package.
struct Link {
    path: PathBuf,
    target: PathBuf,
    is_command: bool,
}

/// Exclusive access to a store, released on drop.
pub struct Lock(#[allow(dead_code)] File);

impl Store {
    pub fn open(scope: Scope) -> Result<Self> {
        let (data_dir, bin_dir) = match scope {
            Scope::System => (PathBuf::from("/usr/local/share"), "/usr/local/bin".into()),
            Scope::User => {
                let home =
                    env::home_dir().filter(|h| h.is_absolute()).context("cannot determine your home directory")?;
                // The XDG spec says to ignore relative paths.
                let data = env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
                (data.unwrap_or_else(|| home.join(".local/share")), home.join(".local/bin"))
            }
        };
        let root = match scope {
            Scope::System => "/usr/local/lib/pkg".into(),
            Scope::User => data_dir.join("pkg"),
        };
        Ok(Store { scope, root, bin_dir, data_dir, damaged: RefCell::default() })
    }

    /// Creates the directories and takes the lock. Fails early, with advice, if not permitted.
    pub fn lock(&self) -> Result<Lock> {
        if self.scope == Scope::User && user::caller().is_some() {
            // It depends on the settings of sudo whose home this is.
            let home = env::home_dir().and_then(|h| fs::metadata(h).ok());
            if home.is_some_and(|h| h.uid() != 0) {
                bail!("as root, this would mess up your home directory; run it without sudo, or with --system");
            }
            eprintln!("warning: this is only about root's own packages; for those of all users, add --system");
        }
        let attempt = || -> io::Result<File> {
            for dir in [&self.root, &self.root.join("packages"), &self.root.join("staging"), &self.bin_dir] {
                self.ensure_dir(dir)?;
            }
            tempfile::tempfile_in(&self.bin_dir)?;
            let file = File::options().create(true).write(true).truncate(false).open(self.root.join("lock"))?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    eprintln!("waiting for another pkg to finish");
                    file.lock()?;
                }
                Err(TryLockError::Error(error)) => return Err(error),
            }
            // Nobody else is at work, so anything in here is from an interrupted run.
            for entry in fs::read_dir(self.root.join("staging"))? {
                fs::remove_dir_all(entry?.path())?;
            }
            Ok(file)
        };
        let finish = |file| {
            self.tidy();
            Lock(file)
        };
        attempt().map(finish).map_err(|e| match (e.kind(), self.scope) {
            (ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem, Scope::System) => {
                let exe = env::current_exe().map_or_else(|_| "pkg".into(), |p| p.display().to_string());
                let args: Vec<String> = env::args().skip(1).collect();
                anyhow!("changing system packages needs root, for example:\n  sudo {exe} {}", args.join(" "))
            }
            _ => anyhow!(e).context(format!("cannot write to {} or {}", self.root.display(), self.bin_dir.display())),
        })
    }

    /// Creates a directory and its parents; in the system store regardless of root's umask.
    fn ensure_dir(&self, dir: &Path) -> io::Result<()> {
        if !dir.is_dir() {
            if let Some(parent) = dir.parent() {
                self.ensure_dir(parent)?;
            }
            fs::create_dir_all(dir)?;
            if self.scope == Scope::System {
                fs::set_permissions(dir, Permissions::from_mode(0o755))?;
            }
        }
        Ok(())
    }

    /// A scratch directory from which files can be renamed into the store.
    pub fn staging(&self) -> Result<TempDir> {
        tempfile::tempdir_in(self.root.join("staging")).context("cannot create staging directory")
    }

    fn package_dir(&self, origin: &Origin) -> PathBuf {
        self.root.join("packages").join(origin.store_path())
    }

    /// Where the files of a build are once it is installed.
    pub fn files_dir(&self, origin: &Origin, build: &str) -> PathBuf {
        self.package_dir(origin).join(build)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where pkg-config files are that give what the system has the names that projects use.
    pub fn aliases_dir(&self) -> PathBuf {
        self.root.join("pkgconfig")
    }

    /// A name for a new build.
    pub fn new_build_id(&self, origin: &Origin, version: &str) -> String {
        let safe = |c: char| if c.is_ascii_alphanumeric() || c == '.' { c } else { '-' };
        let version: String = version.trim_start_matches(['.', '-']).chars().take(40).map(safe).collect();
        let package = self.package_dir(origin);
        let mut ids = (1..).map(|n| format!("{version}-{n}"));
        ids.find(|id| package.join(id).symlink_metadata().is_err()).expect("there are enough numbers")
    }

    /// Creates the directory of a build, for as long as that runs. What ends up in there is from a
    /// build that does not know when to stop, so do not rely on it.
    pub fn reserve(&self, origin: &Origin, build: &str) -> Result<()> {
        let dir = self.files_dir(origin, build);
        self.ensure_dir(&dir).with_context(|| format!("cannot create {}", dir.display()))
    }

    /// Moves the files of a build to where they belong. This does not make it the installed one.
    pub fn place(&self, files: TempDir, origin: &Origin, build: &str) -> Result<()> {
        let target = self.files_dir(origin, build);
        fs::set_permissions(files.path(), Permissions::from_mode(0o755))?;
        self.ensure_dir(target.parent().expect("it is in the package's directory"))?;
        let manifest = manifest::create(files.path())?;
        fs::rename(files.path(), &target).with_context(|| format!("cannot create {}", target.display()))?;
        // There is nothing left for it to delete.
        let _ = files.keep();
        self.write(manifest_of(&target), &manifest)
    }

    /// Gets rid of a build that was put in place but did not become the installed one.
    pub fn discard(&self, origin: &Origin, build: &str) {
        let _ = fs::remove_dir_all(self.files_dir(origin, build));
        let _ = fs::remove_file(manifest_of(&self.files_dir(origin, build)));
        let _ = fs::remove_dir(self.package_dir(origin));
        let _ = fs::remove_dir(self.package_dir(origin).parent().expect("package dir has a parent"));
    }

    pub fn receipt(&self, origin: &Origin) -> Result<Option<Receipt>> {
        read_receipt(&self.package_dir(origin))
    }

    /// The version that was installed before, if it is still there.
    pub fn previous(&self, origin: &Origin) -> Result<Option<Receipt>> {
        let path = self.package_dir(origin).join(PREVIOUS);
        Ok(read_json(&path)?.filter(|r: &Receipt| self.files_dir(origin, &r.build).is_dir()))
    }

    /// Deletes all versions that are only there to go back to. Returns how many there were.
    pub fn forget_previous(&self) -> Result<usize> {
        let mut count = 0;
        for receipt in self.list()? {
            count += usize::from(self.previous(&receipt.origin)?.is_some());
            let _ = fs::remove_file(self.package_dir(&receipt.origin).join(PREVIOUS));
        }
        self.tidy();
        Ok(count)
    }

    /// Files of a package that something has changed since they were installed.
    pub fn changed_files(&self, receipt: &Receipt) -> Result<Vec<String>> {
        let files = self.files_dir(&receipt.origin, &receipt.build);
        let manifest: Option<Manifest> = read_json(&manifest_of(&files))?;
        Ok(manifest.map(|m| manifest::changes(&files, &m)).unwrap_or_default())
    }

    /// Writes the receipt of a package, whose files have to be in place.
    pub fn update_receipt(&self, receipt: &Receipt) -> Result<()> {
        self.write(self.package_dir(&receipt.origin).join(RECEIPT), receipt)
    }

    /// Makes an automatic package one that the user asked for.
    pub fn adopt(&self, receipt: &mut Receipt, force: bool) -> Result<()> {
        receipt.automatic = false;
        if !force {
            self.check_commands(receipt)?;
        }
        self.update_receipt(receipt)?;
        self.link_all(receipt, |link| link.is_command || force)?;
        self.refresh_menu(&[receipt]);
        Ok(())
    }

    /// All packages, apart from those whose receipts cannot be read.
    pub fn list(&self) -> Result<Vec<Receipt>> {
        let mut receipts = Vec::new();
        for owner in subdirs(&self.root.join("packages"))? {
            for package in subdirs(&owner)? {
                match read_receipt(&package) {
                    Ok(receipt) => receipts.extend(receipt),
                    Err(error) => {
                        if self.damaged.borrow_mut().insert(package) {
                            eprintln!("warning: {error:#}; to repair it, install the package again");
                        }
                    }
                }
            }
        }
        receipts.sort_by_key(|r| r.origin.to_string().to_lowercase());
        Ok(receipts)
    }

    /// All packages, or an error if that is not certain.
    fn complete_list(&self) -> Result<Vec<Receipt>> {
        let receipts = self.list()?;
        match self.damaged.borrow().iter().find_map(|package| read_receipt(package).err()) {
            Some(error) => Err(error.context("there is no telling what a package needs; install it again")),
            None => Ok(receipts),
        }
    }

    /// Makes way for installing a package again whose receipt cannot be read.
    pub fn drop_damaged(&self, origin: &Origin) -> Result<()> {
        let path = self.package_dir(origin).join(RECEIPT);
        // If it cannot even be read, that may be a passing problem.
        if let Err(error) = self.receipt(origin)
            && fs::read(&path).is_ok()
        {
            fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
            eprintln!("warning: {error:#}; installing {origin} anew");
        }
        Ok(())
    }

    /// Makes a build that is in place the installed one and links its commands. On failure, the
    /// previous version stays, and the new build gets deleted.
    ///
    /// Files that belong to something else are only replaced with `force`. Without it, that is an
    /// error for a command, while anything for the desktop gets left out.
    pub fn commit(&self, receipt: &Receipt, force: bool) -> Result<()> {
        let package = self.package_dir(&receipt.origin);
        let previous = self.receipt(&receipt.origin);
        let result = (|| {
            if !force {
                self.check_commands(receipt)?;
            }
            self.update_receipt(receipt)?;
            self.link_all(receipt, |link| link.is_command || force)
        })();
        let previous = previous?;
        if let Err(error) = result {
            // Best effort: the original error is the one worth reporting.
            let _ = match &previous {
                Some(previous) => self
                    .update_receipt(previous)
                    .and_then(|()| self.link_all(previous, |link| link.is_command))
                    .and_then(|()| self.unlink(&package, &self.links(previous))),
                None => self.unlink(&package, &[]).and_then(|()| Ok(fs::remove_file(package.join(RECEIPT))?)),
            };
            self.discard(&receipt.origin, &receipt.build);
            return Err(error);
        }
        // What the new version no longer has.
        self.unlink(&package, &self.links(receipt))?;
        // Something to go back to, but not if it was just made again.
        if let Some(previous) = previous.as_ref().filter(|p| !receipt.automatic && !p.is_same_version(receipt)) {
            self.write(package.join(PREVIOUS), previous)?;
        }
        self.refresh_menu(&[Some(receipt), previous.as_ref()].into_iter().flatten().collect::<Vec<_>>());
        self.tidy();
        Ok(())
    }

    /// Uninstalls a package.
    pub fn remove(&self, receipt: &Receipt) -> Result<()> {
        let package = self.package_dir(&receipt.origin);
        self.unlink(&package, &[])?;
        self.refresh_menu(&[receipt]);
        // In this order, an interruption leaves something that `tidy` recognizes.
        fs::remove_file(package.join(RECEIPT)).with_context(|| format!("cannot remove {}", package.display()))?;
        fs::remove_dir_all(&package).with_context(|| format!("cannot remove {}", package.display()))?;
        // Only succeeds if this was the owner's last package.
        let _ = fs::remove_dir(package.parent().expect("package dir has a parent"));
        Ok(())
    }

    /// The packages that were built with the given one.
    pub fn dependents(&self, origin: &Origin) -> Result<Vec<Receipt>> {
        Ok(self.complete_list()?.into_iter().filter(|r| r.uses(origin)).collect())
    }

    /// The first package of which there is another build by now than the one this was made with.
    pub fn outdated_use(&self, receipt: &Receipt) -> Result<Option<Origin>> {
        for item in &receipt.uses {
            if self.receipt(&item.origin)?.is_some_and(|r| r.build != item.build) {
                return Ok(Some(item.origin.clone()));
            }
        }
        Ok(None)
    }

    /// Brings everything in line with the receipts: finishes what was interrupted, and deletes
    /// builds that nothing uses any more.
    fn tidy(&self) {
        // If one of them cannot be read, there is no telling what it uses.
        let Ok(receipts) = self.complete_list() else { return };
        let mut needed: BTreeSet<PathBuf> = BTreeSet::new();
        let mut links = Vec::new();
        for receipt in &receipts {
            links.extend(self.links(receipt));
            let previous = self.previous(&receipt.origin).ok().flatten();
            for receipt in [Some(receipt), previous.as_ref()].into_iter().flatten() {
                needed.insert(self.files_dir(&receipt.origin, &receipt.build));
                needed.extend(receipt.uses.iter().map(|u| self.files_dir(&u.origin, &u.build)));
            }
            let _ = self.relink(receipt);
        }
        for owner in subdirs(&self.root.join("packages")).unwrap_or_default() {
            for package in subdirs(&owner).unwrap_or_default() {
                for build in subdirs(&package).unwrap_or_default() {
                    if !needed.contains(&build) {
                        let _ = fs::remove_dir_all(&build);
                        let _ = fs::remove_file(manifest_of(&build));
                    }
                }
                // These only succeed if there is nothing left.
                let _ = fs::remove_dir(&package);
            }
            let _ = fs::remove_dir(&owner);
        }
        for link in self.links_into(&self.root.join("packages")).unwrap_or_default() {
            if !link.exists() && links.iter().all(|l| l.path != link) {
                let _ = fs::remove_file(&link);
            }
        }
    }

    /// Repairs the links of a package, except for those that others have taken over.
    fn relink(&self, receipt: &Receipt) -> Result<()> {
        if self.link_problems(receipt).is_empty() {
            return Ok(());
        }
        self.link_all(receipt, |_| false)
    }

    /// What gets linked to a package. Nobody asked for automatic ones, so those have nothing.
    fn links(&self, receipt: &Receipt) -> Vec<Link> {
        let files = self.files_dir(&receipt.origin, &receipt.build);
        let command =
            |b: &Binary| Link { path: self.bin_dir.join(&b.name), target: files.join(&b.path), is_command: true };
        let shared =
            |s: &Shared| Link { path: self.data_dir.join(&s.name), target: files.join(&s.path), is_command: false };
        receipt.commands().iter().map(command).chain(self.shared(receipt).map(shared)).collect()
    }

    /// What a package adds to the desktop.
    pub fn shared<'r>(&self, receipt: &'r Receipt) -> impl Iterator<Item = &'r Shared> {
        // Login screens offer their sessions to all users, so they have to ignore what is in the
        // home of one.
        let is_seen = |s: &&Shared| self.scope == Scope::System || !s.is_session();
        receipt.shared.iter().filter(|_| !receipt.automatic).filter(move |s| is_seen(s))
    }

    /// What is wrong with the links to a package.
    pub fn link_problems(&self, receipt: &Receipt) -> Vec<String> {
        let problem = |Link { path, target, is_command }: Link| match fs::read_link(&path) {
            Ok(actual) if actual == target && target.exists() => None,
            Ok(actual) if actual == target => Some(format!("{} is missing", target.display())),
            _ if path.symlink_metadata().is_err() => Some(format!("{} is missing", path.display())),
            // It may well be the user who has changed an entry of the menu.
            _ => is_command.then(|| format!("{} belongs to something else", path.display())),
        };
        self.links(receipt).into_iter().filter_map(problem).collect()
    }

    /// Files that something else has in place of what a package shares.
    pub fn left_out(&self, receipt: &Receipt) -> Vec<PathBuf> {
        let is_other = |l: &Link| !l.is_command && fs::read_link(&l.path).ok().as_ref() != Some(&l.target);
        self.links(receipt)
            .into_iter()
            .filter(is_other)
            .map(|l| l.path)
            .filter(|p| p.symlink_metadata().is_ok())
            .collect()
    }

    /// Packages that we had the distribution install, each with the packages of ours that may
    /// need it for building.
    pub fn distro_packages(&self) -> Result<BTreeMap<String, BTreeSet<String>>> {
        match fs::read(self.root.join(DISTRO)) {
            Ok(bytes) => serde_json::from_slice(&bytes).with_context(|| format!("{DISTRO} is damaged")),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e).with_context(|| format!("cannot read {DISTRO}")),
        }
    }

    pub fn record_distro_packages(&self, packages: &[String], origin: Option<&Origin>) -> Result<()> {
        let mut known = self.distro_packages()?;
        for package in packages {
            // Git and the like are for ourselves, so nothing of ours needs them.
            let users = known.entry(package.clone()).or_default();
            users.insert(origin.map_or_else(|| OURSELVES.to_string(), Origin::to_string));
        }
        self.write(DISTRO, &known)
    }

    /// Notes that a package was built while all of these were there. It may have used any of
    /// them, since only what is missing gets noticed.
    pub fn note_distro_use(&self, origin: &Origin) -> Result<()> {
        let mut known = self.distro_packages()?;
        if known.is_empty() {
            return Ok(());
        }
        for users in known.values_mut() {
            users.insert(origin.to_string());
        }
        self.write(DISTRO, &known)
    }

    /// The libraries of the system that packages load, as they were when all of them last worked.
    pub fn system_state(&self) -> Result<Option<BTreeMap<PathBuf, String>>> {
        match fs::read(self.root.join(SYSTEM)) {
            // Then it is time to look again.
            Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("cannot read {SYSTEM}")),
        }
    }

    pub fn record_system_state(&self, state: &BTreeMap<PathBuf, String>) -> Result<()> {
        self.write(SYSTEM, state)
    }

    /// Packages of the distribution that we installed for something that is gone.
    pub fn unneeded_distro_packages(&self) -> Result<Vec<String>> {
        let installed: BTreeSet<String> = self.complete_list()?.iter().map(|r| r.origin.to_string()).collect();
        let is_needed = |users: &BTreeSet<String>| users.iter().any(|u| u == OURSELVES || installed.contains(u));
        Ok(self.distro_packages()?.into_iter().filter(|(_, users)| !is_needed(users)).map(|(name, _)| name).collect())
    }

    fn check_commands(&self, receipt: &Receipt) -> Result<()> {
        let package = self.package_dir(&receipt.origin);
        self.links(receipt).iter().filter(|l| l.is_command).try_for_each(|l| self.check_free(&l.path, &package))
    }

    /// Fails if there is something that does not belong to the package.
    fn check_free(&self, link: &Path, package: &Path) -> Result<()> {
        if link.symlink_metadata().is_err() || links_into(link, package) {
            return Ok(());
        }
        let packages = self.root.join("packages");
        let target = fs::read_link(link).ok();
        let inside = target.as_deref().and_then(|t| t.strip_prefix(&packages).ok());
        let package = inside.map(|i| packages.join(i.components().take(2).collect::<PathBuf>()));
        let owner = match package.map(|p| read_receipt(&p)) {
            Some(Ok(Some(receipt))) => format!("belongs to {}", receipt.origin),
            _ => "was not installed by pkg".into(),
        };
        bail!("{} already exists and {owner}; use --force to replace it", link.display());
    }

    /// Links what belongs to a package, also in place of something else if `may_replace`.
    fn link_all(&self, receipt: &Receipt, may_replace: impl Fn(&Link) -> bool) -> Result<()> {
        let package = self.package_dir(&receipt.origin);
        let links = self.links(receipt).into_iter();
        links.filter(|l| may_replace(l) || self.check_free(&l.path, &package).is_ok()).try_for_each(|l| self.link(&l))
    }

    fn link(&self, Link { path, target, .. }: &Link) -> Result<()> {
        let dir = path.parent().expect("links are in a directory");
        // Rename over the old link so the command never goes missing.
        let temp = dir.join(format!(".pkg-{}", path.file_name().unwrap_or_default().to_string_lossy()));
        let _ = fs::remove_file(&temp);
        self.ensure_dir(dir)
            .and_then(|()| symlink(target, &temp))
            .and_then(|()| fs::rename(&temp, path))
            .inspect_err(|_| drop(fs::remove_file(&temp)))
            .with_context(|| format!("cannot create {}", path.display()))
    }

    /// Removes the links into a package except for those to keep. Leaves alone any that were
    /// since replaced by something else.
    fn unlink(&self, package: &Path, keep: &[Link]) -> Result<()> {
        for link in self.links_into(package)? {
            if keep.iter().all(|k| k.path != link) {
                fs::remove_file(&link).with_context(|| format!("cannot remove {}", link.display()))?;
            }
        }
        Ok(())
    }

    /// Finds the links to anything in a directory.
    fn links_into(&self, dir: &Path) -> Result<Vec<PathBuf>> {
        let mut links = Vec::new();
        for entry in fs::read_dir(&self.bin_dir)? {
            links.push(entry?.path());
        }
        for (shared, _) in desktop::DIRS {
            let shared = self.data_dir.join(shared);
            desktop::walk(&shared, &mut |path| links.push(path.to_path_buf()))
                .with_context(|| format!("cannot read {}", shared.display()))?;
        }
        links.retain(|link| links_into(link, dir));
        Ok(links)
    }

    /// Desktops look up in a cache which program opens what. They do without if this fails.
    fn refresh_menu(&self, changed: &[&Receipt]) {
        if changed.iter().any(|r| self.shared(r).any(Shared::is_menu_entry)) {
            let mut command = Command::new("update-desktop-database");
            let _ = command.arg("-q").arg(self.data_dir.join(desktop::MENU)).stderr(Stdio::null()).status();
        }
    }

    /// Replaces a file of the store in one go.
    fn write(&self, path: impl AsRef<Path>, content: &impl Serialize) -> Result<()> {
        let path = self.root.join(path);
        let staging = self.staging()?;
        let temp = staging.path().join("file");
        let mut file = File::create(&temp)?;
        file.write_all(serde_json::to_string_pretty(content)?.as_bytes())?;
        fs::set_permissions(&temp, Permissions::from_mode(0o644))?;
        // Otherwise it could be empty after a power failure.
        file.sync_all()?;
        fs::rename(&temp, &path).with_context(|| format!("cannot write {}", path.display()))
    }
}

const RECEIPT: &str = "receipt.json";
const PREVIOUS: &str = "previous.json";
const DISTRO: &str = "distro.json";
const SYSTEM: &str = "system.json";
/// Stands for this program where otherwise there are names of packages.
const OURSELVES: &str = "pkg";

fn links_into(link: &Path, package: &Path) -> bool {
    fs::read_link(link).is_ok_and(|target| target.starts_with(package))
}

/// Where the manifest of a build is. Their names end in a number, so it cannot be another file.
fn manifest_of(files: &Path) -> PathBuf {
    let mut name = files.file_name().unwrap_or_default().to_os_string();
    name.push(".json");
    files.with_file_name(name)
}

fn read_receipt(package: &Path) -> Result<Option<Receipt>> {
    read_json(&package.join(RECEIPT))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => {
            Ok(Some(serde_json::from_slice(&bytes).with_context(|| format!("{} is damaged", path.display()))?))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn subdirs(dir: &Path) -> Result<Vec<PathBuf>> {
    match fs::read_dir(dir) {
        Ok(entries) => {
            let paths = entries.map(|e| Ok(e?.path())).collect::<io::Result<Vec<_>>>()?;
            Ok(paths.into_iter().filter(|p| p.is_dir()).collect())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", dir.display())),
    }
}
