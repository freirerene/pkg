//! Where packages live on disk.
//!
//! ```text
//! <root>/packages/<owner>/<repo>/receipt.json   what was installed, and from where
//! <root>/packages/<owner>/<repo>/files/         the unpacked release
//! <root>/staging/                               work in progress, same filesystem as packages/
//! <bin>/<command>                               symlink into files/
//! ```

use std::{
    env,
    fs::{self, File, Permissions},
    io::{self, ErrorKind},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::{extract::Binary, spec::Spec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    User,
    System,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub owner: String,
    pub repo: String,
    /// The release tag.
    pub version: String,
    /// Whether the user asked for this very version, so that updates leave it alone.
    #[serde(default)]
    pub pinned: bool,
    /// The user's `--asset` and `--bin`, to make the same choice when updating.
    #[serde(default)]
    pub asset_filter: Option<String>,
    #[serde(default)]
    pub bin_filter: Vec<String>,
    pub source: Source,
    pub binaries: Vec<Binary>,
}

/// How the files came to be. Packages built from a checkout will get their own variant.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Source {
    Release { asset: String, url: String, sha256: String },
}

pub struct Store {
    pub scope: Scope,
    root: PathBuf,
    pub bin_dir: PathBuf,
}

/// Exclusive access to a store, released on drop.
pub struct Lock(#[allow(dead_code)] File);

impl Store {
    pub fn open(scope: Scope) -> Result<Self> {
        let (root, bin_dir) = match scope {
            Scope::System => ("/usr/local/lib/pkg".into(), "/usr/local/bin".into()),
            Scope::User => {
                let home =
                    env::home_dir().filter(|h| h.is_absolute()).context("cannot determine your home directory")?;
                // The XDG spec says to ignore relative paths.
                let data = env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
                (data.unwrap_or_else(|| home.join(".local/share")).join("pkg"), home.join(".local/bin"))
            }
        };
        Ok(Store { scope, root, bin_dir })
    }

    /// Creates the directories and takes the lock. Fails early, with advice, if not permitted.
    pub fn lock(&self) -> Result<Lock> {
        let attempt = || -> io::Result<File> {
            for dir in [&self.root, &self.root.join("packages"), &self.root.join("staging"), &self.bin_dir] {
                self.ensure_dir(dir)?;
            }
            tempfile::tempfile_in(&self.bin_dir)?;
            let file = File::options().create(true).write(true).truncate(false).open(self.root.join("lock"))?;
            file.lock()?;
            // Nobody else is at work, so anything in here is from an interrupted run.
            for entry in fs::read_dir(self.root.join("staging"))? {
                fs::remove_dir_all(entry?.path())?;
            }
            Ok(file)
        };
        attempt().map(Lock).map_err(|e| match (e.kind(), self.scope) {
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

    /// GitHub names are case-insensitive, so paths are lowercase.
    fn package_dir(&self, owner: &str, repo: &str) -> PathBuf {
        self.root.join("packages").join(owner.to_lowercase()).join(repo.to_lowercase())
    }

    pub fn receipt(&self, spec: &Spec) -> Result<Option<Receipt>> {
        read_receipt(&self.package_dir(&spec.owner, &spec.repo))
    }

    /// Changes the receipt of an installed package.
    pub fn update_receipt(&self, receipt: &Receipt) -> Result<()> {
        let path = self.package_dir(&receipt.owner, &receipt.repo).join("receipt.json");
        let staging = self.staging()?;
        let temp = staging.path().join("receipt.json");
        write_receipt(&temp, receipt)?;
        fs::rename(&temp, &path).with_context(|| format!("cannot write {}", path.display()))
    }

    pub fn list(&self) -> Result<Vec<Receipt>> {
        let mut receipts = Vec::new();
        for owner in subdirs(&self.root.join("packages"))? {
            for package in subdirs(&owner)? {
                receipts.extend(read_receipt(&package)?);
            }
        }
        receipts.sort_by_key(|r| (r.owner.to_lowercase(), r.repo.to_lowercase()));
        Ok(receipts)
    }

    /// Puts `staged/files` in place as the package described by `receipt` and links its commands,
    /// replacing a previous version. On failure the previous version is restored.
    ///
    /// Commands that belong to something else are only replaced with `force`.
    pub fn commit(&self, staged: &Path, receipt: &Receipt, force: bool) -> Result<()> {
        let package = self.package_dir(&receipt.owner, &receipt.repo);
        if !force {
            for binary in &receipt.binaries {
                self.check_free(&binary.name, &package)?;
            }
        }
        write_receipt(&staged.join("receipt.json"), receipt)?;
        fs::set_permissions(staged, Permissions::from_mode(0o755))?;

        let previous = read_receipt(&package)?;
        let backup_dir = self.staging()?;
        let backup = backup_dir.path().join("previous");
        self.ensure_dir(package.parent().expect("package dir has a parent"))?;
        let had_previous = match fs::rename(&package, &backup) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(e).context("cannot move the previous version away"),
        };

        let result = fs::rename(staged, &package)
            .context("cannot move the package into place")
            .and_then(|()| self.link_all(&package, &receipt.binaries));
        if let Err(error) = result {
            // Best effort: the original error is the one worth reporting.
            let _ = self.unlink_all(&package, &receipt.binaries);
            let _ = fs::remove_dir_all(&package);
            if had_previous && fs::rename(&backup, &package).is_ok() {
                let _ = self.link_all(&package, previous.as_ref().map_or(&[], |p| &p.binaries));
            }
            return Err(error);
        }

        // Commands the new version no longer has.
        let mut stale = previous.map_or_else(Vec::new, |p| p.binaries);
        stale.retain(|old| receipt.binaries.iter().all(|new| new.name != old.name));
        self.unlink_all(&package, &stale)
    }

    /// Uninstalls a package.
    pub fn remove(&self, receipt: &Receipt) -> Result<()> {
        let package = self.package_dir(&receipt.owner, &receipt.repo);
        self.unlink_all(&package, &receipt.binaries)?;
        fs::remove_dir_all(&package).with_context(|| format!("cannot remove {}", package.display()))?;
        // Only succeeds if this was the owner's last package.
        let _ = fs::remove_dir(package.parent().expect("package dir has a parent"));
        Ok(())
    }

    fn check_free(&self, command: &str, package: &Path) -> Result<()> {
        let link = self.bin_dir.join(command);
        if link.symlink_metadata().is_err() || links_into(&link, package) {
            return Ok(());
        }
        let owner = match fs::read_link(&link) {
            Ok(target) => match target.strip_prefix(self.root.join("packages")) {
                Ok(inside) => {
                    let name: PathBuf = inside.components().take(2).collect();
                    format!("belongs to {}", name.display())
                }
                Err(_) => "was not installed by pkg".into(),
            },
            Err(_) => "was not installed by pkg".into(),
        };
        bail!("{} already exists and {owner}; use --force to replace it", link.display());
    }

    fn link_all(&self, package: &Path, binaries: &[Binary]) -> Result<()> {
        for binary in binaries {
            let link = self.bin_dir.join(&binary.name);
            // Rename over the old link so the command never goes missing.
            let temp = self.bin_dir.join(format!(".pkg-{}", binary.name));
            let _ = fs::remove_file(&temp);
            symlink(package.join("files").join(&binary.path), &temp)
                .and_then(|()| fs::rename(&temp, &link))
                .inspect_err(|_| drop(fs::remove_file(&temp)))
                .with_context(|| format!("cannot create {}", link.display()))?;
        }
        Ok(())
    }

    /// Removes links, leaving alone any that were since replaced by something else.
    fn unlink_all(&self, package: &Path, binaries: &[Binary]) -> Result<()> {
        for binary in binaries {
            let link = self.bin_dir.join(&binary.name);
            if links_into(&link, package) {
                fs::remove_file(&link).with_context(|| format!("cannot remove {}", link.display()))?;
            }
        }
        Ok(())
    }
}

fn links_into(link: &Path, package: &Path) -> bool {
    fs::read_link(link).is_ok_and(|target| target.starts_with(package))
}

fn write_receipt(path: &Path, receipt: &Receipt) -> Result<()> {
    fs::write(path, serde_json::to_string_pretty(receipt)?)?;
    Ok(fs::set_permissions(path, Permissions::from_mode(0o644))?)
}

fn read_receipt(package: &Path) -> Result<Option<Receipt>> {
    let path = package.join("receipt.json");
    match fs::read(&path) {
        Ok(bytes) => {
            let receipt = serde_json::from_slice(&bytes).with_context(|| format!("{} is damaged", path.display()))?;
            Ok(Some(receipt))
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
