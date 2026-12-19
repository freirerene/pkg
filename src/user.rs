//! Running git and build tools as the user who called `pkg`, even under sudo.
//!
//! Building executes whatever the repository contains, which must not happen as root just
//! because the result gets installed for all users. Besides, the user has the SSH keys.

use std::{
    env, fs, io,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail};

use crate::store::Scope;

pub struct Invoker {
    home: PathBuf,
    /// Set if we are root on behalf of someone else.
    identity: Option<Identity>,
}

struct Identity {
    name: String,
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

impl Invoker {
    pub fn detect() -> Result<Self> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let is_root = unsafe { libc::geteuid() } == 0;
        let caller = ["SUDO_USER", "DOAS_USER"].iter().find_map(|v| env::var(v).ok()).filter(|u| u != "root");
        match caller {
            Some(name) if is_root => {
                // Failing beats quietly building as root.
                Self::lookup(&name).with_context(|| format!("cannot switch to user {name} for building"))
            }
            _ => {
                let home =
                    env::home_dir().filter(|h| h.is_absolute()).context("cannot determine your home directory")?;
                Ok(Invoker { home, identity: None })
            }
        }
    }

    fn lookup(name: &str) -> Result<Self> {
        let output = Command::new("getent").args(["passwd", "--", name]).output();
        let entry = match output {
            Ok(output) if output.status.success() => String::from_utf8(output.stdout)?,
            _ => fs::read_to_string("/etc/passwd")?,
        };
        let fields: Vec<&str> = entry
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>())
            .find(|fields| fields.len() >= 7 && fields[0] == name)
            .context("no such user")?;
        let (uid, gid) = (fields[2].parse()?, fields[3].parse()?);
        if uid == 0 {
            bail!("it is another name for root");
        }
        let output = Command::new("id").args(["-G", "--", name]).output().context("cannot run id")?;
        let groups = String::from_utf8(output.stdout)?
            .split_whitespace()
            .map(|g| g.parse().context("unexpected output from id"))
            .collect::<Result<_>>()?;
        Ok(Invoker { home: fields[5].into(), identity: Some(Identity { name: name.into(), uid, gid, groups }) })
    }

    /// Prepares to run a program as the user.
    pub fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        // Git sets these for hooks, where they would redirect our own calls.
        for variable in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX"] {
            command.env_remove(variable);
        }
        let Some(Identity { name, uid, gid, groups }) = &self.identity else { return command };

        // sudo resets PATH, but compilers are often installed in the home directory.
        let mut path: Vec<PathBuf> = [".cargo/bin", ".local/bin", "go/bin"].map(|d| self.home.join(d)).into();
        path.push("/usr/local/go/bin".into());
        path.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
        command.env("PATH", env::join_paths(path).unwrap_or_default());
        command.env("HOME", &self.home).env("USER", name).env("LOGNAME", name);
        for (variable, _) in env::vars_os() {
            let text = variable.to_string_lossy();
            if text.starts_with("SUDO_") || text.starts_with("XDG_") || text == "DOAS_USER" {
                command.env_remove(&variable);
            }
        }

        let (uid, gid, groups) = (*uid, *gid, groups.clone());
        // SAFETY: the closure runs between fork and exec, and only makes async-signal-safe
        // system calls on memory that was allocated before.
        unsafe {
            command.pre_exec(move || {
                // In this order, because the last step gives up the right to do the others.
                if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }

    /// An empty directory of the user's for cloning and building. Not in /tmp, which is often
    /// too small or mounted noexec.
    ///
    /// Only call this while holding the lock on the store for `scope`.
    pub fn work_dir(&self, scope: Scope) -> Result<WorkDir> {
        let xdg = env::var_os("XDG_CACHE_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
        let cache = xdg.filter(|_| self.identity.is_none()).unwrap_or_else(|| self.home.join(".cache"));
        let dir = cache.join("pkg").join(if scope == Scope::System { "build-system" } else { "build-user" });
        // There may be one left from an interrupted run.
        remove(&dir)?;
        self.make_dir(&dir)?;
        Ok(WorkDir(dir))
    }

    /// Creates a directory, and those above it, that belongs to the user.
    pub fn make_dir(&self, dir: &Path) -> Result<()> {
        let status = self.command("mkdir").arg("-p").arg("--").arg(dir).status().context("cannot run mkdir")?;
        if !status.success() {
            bail!("cannot create {}", dir.display());
        }
        Ok(())
    }

    /// Deletes a directory below the work directory, with no more rights than the user has.
    pub fn remove_dir(&self, dir: &Path) -> Result<()> {
        if dir.symlink_metadata().is_ok() {
            let status = self.command("rm").arg("-rf").arg("--").arg(dir).status().context("cannot run rm")?;
            if !status.success() {
                bail!("cannot delete {}", dir.display());
            }
        }
        Ok(())
    }
}

/// Deleted on drop.
pub struct WorkDir(PathBuf);

impl WorkDir {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if let Err(error) = remove(&self.0) {
            eprintln!("warning: {error:#}");
        }
    }
}

fn remove(dir: &Path) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e).context(format!("cannot delete {}", dir.display())),
        _ => Ok(()),
    }
}
