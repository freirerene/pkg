//! Keeping builds away from the user's files.
//!
//! Building runs whatever the project contains. With Landlock, the kernel limits which files such
//! a command and everything it starts can open: it can read the system and compilers, and write to
//! the work directory and where Cargo and Go keep downloads, but not get at keys, documents or
//! shell profiles. It still has the network, which many builds need.

use std::{
    env, fs,
    io::{self, Error},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{fs::OpenOptionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

use crate::{distro, user::Invoker};

// See <https://docs.kernel.org/userspace-api/landlock.html>.
const EXECUTE: u64 = 1;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const TRUNCATE: u64 = 1 << 14;
/// Everything that the third version knows, which is the first to cover truncating.
const ALL: u64 = (1 << 15) - 1;
const READ: u64 = EXECUTE | READ_FILE | READ_DIR;
/// What applies to a single file.
const FOR_FILES: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE;

#[repr(C)]
struct RulesetAttributes {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathAttributes {
    allowed_access: u64,
    parent_fd: RawFd,
}

pub struct Sandbox {
    readable: Vec<PathBuf>,
    writable: Vec<PathBuf>,
    /// Those of Cargo, next to which it keeps passwords.
    caches: Vec<PathBuf>,
    temp: PathBuf,
    cache: PathBuf,
}

impl Sandbox {
    /// Returns `None` if the kernel does not support it.
    pub fn new(user: &Invoker, store: &Path, work: &Path) -> Option<Self> {
        // SAFETY: with this flag and no attributes, this only returns a version.
        let version = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, 1) };
        let home = user.home().canonicalize().ok()?;
        let (temp, cache) = (work.join("tmp"), work.join("cache"));
        if version < 3 || user.make_dir(&temp).and_then(|()| user.make_dir(&cache)).is_err() {
            return None;
        }

        let mut readable = vec![store.to_path_buf()];
        around(&home, Path::new("/"), &mut readable);
        const TOOLS: [&str; 24] = [
            ".rustup",
            ".cargo/bin",
            ".cargo/env",
            ".cargo/config",
            ".cargo/config.toml",
            "go",
            ".gitconfig",
            ".config/git",
            ".config/go",
            ".config/ccache",
            ".local/bin",
            ".local/lib",
            ".local/share/pipx",
            ".local/share/uv",
            ".local/share/mise",
            ".nvm",
            ".pyenv",
            ".asdf",
            ".sdkman",
            ".ghcup",
            ".opam",
            ".nix-profile",
            ".linuxbrew",
            ".deno",
        ];
        readable.extend(TOOLS.map(|t| home.join(t)));
        for variable in [
            "PATH",
            "CPATH",
            "C_INCLUDE_PATH",
            "LIBRARY_PATH",
            "LD_LIBRARY_PATH",
            "PKG_CONFIG_PATH",
            "CMAKE_PREFIX_PATH",
        ] {
            for dir in env::split_paths(&env::var_os(variable).unwrap_or_default()).filter(|d| d.is_absolute()) {
                readable.extend(toolchain(&home, &dir).map(Path::to_path_buf));
                if dir != home && !home.starts_with(&dir) {
                    readable.push(dir);
                }
            }
        }

        // Adding to what is in /tmp is fine, but not if that is where the home directory is.
        let shared = ["/dev", "/tmp", "/var/tmp"].map(PathBuf::from);
        let mut writable: Vec<_> =
            shared.into_iter().filter(|d| !home.starts_with(d) && !store.starts_with(d)).collect();
        writable.push(work.to_path_buf());
        // Not toolchains or all caches, as those have programs that the user may run later.
        writable.push(home.join("go/pkg"));
        let caches = ["GOCACHE", "GOMODCACHE", "CCACHE_DIR", "CARGO_TARGET_DIR"];
        writable.extend(caches.iter().filter_map(env::var_os).map(PathBuf::from).filter(|d| !home.starts_with(d)));
        readable.extend(git_config(user));
        let caches = prepare_caches(user, &home);
        Some(Sandbox { readable, writable, caches, temp, cache })
    }

    /// Makes a command run with these limits, or not at all. It can also write to `prefix`.
    pub fn confine(&self, command: &mut Command, prefix: Option<&Path>) {
        command.env("TMPDIR", &self.temp).env("XDG_CACHE_HOME", &self.cache);
        // These would give up because of files that exist, but that they cannot read.
        command.env("GOAUTH", "off").env("NPM_CONFIG_USERCONFIG", "/dev/null");
        let rules = self.rules(prefix);
        // SAFETY: the closure runs between fork and exec, and only makes a system call.
        unsafe {
            command.pre_exec(move || {
                let Ok(rules) = &rules else { return Err(Error::from_raw_os_error(libc::EPERM)) };
                // This takes that new privileges are ruled out, which `build_command` does.
                if libc::syscall(libc::SYS_landlock_restrict_self, rules.as_raw_fd(), 0) != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    fn rules(&self, prefix: Option<&Path>) -> io::Result<OwnedFd> {
        let attributes = RulesetAttributes { handled_access_fs: ALL };
        // SAFETY: the pointer and size are those of a structure that outlives the call.
        let rules = unsafe {
            libc::syscall(libc::SYS_landlock_create_ruleset, &raw const attributes, size_of_val(&attributes), 0)
        };
        if rules < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: it is a new file descriptor that nothing else knows of.
        let rules = unsafe { OwnedFd::from_raw_fd(rules as RawFd) };
        for path in &self.readable {
            allow(&rules, path, READ)?;
        }
        let writable = self.writable.iter().chain(&self.caches).map(PathBuf::as_path);
        for path in writable.chain(prefix) {
            allow(&rules, path, ALL)?;
        }
        Ok(rules)
    }
}

/// The files that git reads its settings from. It gives up if it cannot read one of them.
fn git_config(user: &Invoker) -> Vec<PathBuf> {
    let mut command = user.command("git");
    let output = command.args(["config", "--global", "--includes", "--show-origin", "--list"]).output();
    let text = output.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let mut files: Vec<_> =
        text.lines().filter_map(|l| Some(l.strip_prefix("file:")?.split_once('\t')?.0.into())).collect();
    files.dedup();
    files
}

/// Creates the caches of Cargo and Go, as they cannot do that with access to just these. Returns
/// those of Cargo.
fn prepare_caches(user: &Invoker, home: &Path) -> Vec<PathBuf> {
    if distro::find_program("go").is_some() {
        let _ = user.make_dir(&home.join("go/pkg"));
    }
    let cargo = env::var_os("CARGO_HOME").map_or_else(|| home.join(".cargo"), PathBuf::from);
    if !home.join(".cargo/bin/cargo").exists() && distro::find_program("cargo").is_none() {
        return Vec::new();
    }
    let dirs = ["registry", "git"].map(|d| cargo.join(d));
    let files = [".package-cache", ".package-cache-mutate", ".global-cache"].map(|f| cargo.join(f));
    if !dirs.iter().chain(&files).all(|p| p.exists()) {
        let _ = dirs.iter().try_for_each(|d| user.make_dir(d));
        let _ = user.command("touch").arg("--").args(&files).status();
    }
    dirs.into_iter().chain(files).collect()
}

/// Allows access to a file, or a directory and everything in it. It may not exist.
fn allow(rules: &OwnedFd, path: &Path, access: u64) -> io::Result<()> {
    let Ok(file) = fs::File::options().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(path) else {
        return Ok(());
    };
    let allowed = if file.metadata()?.is_dir() { access } else { access & FOR_FILES };
    let attributes = PathAttributes { allowed_access: allowed, parent_fd: file.as_raw_fd() };
    const PATH_BENEATH: i32 = 1;
    // SAFETY: the pointer is to a structure of the expected kind that outlives the call.
    let result = unsafe {
        libc::syscall(libc::SYS_landlock_add_rule, rules.as_raw_fd(), PATH_BENEATH, &raw const attributes, 0)
    };
    if result == 0 { Ok(()) } else { Err(Error::last_os_error()) }
}

/// Collects everything below `dir` except for what leads to `home`. Access to a directory always
/// includes what is in it, so there is no way to leave something out.
fn around(home: &Path, dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(path) = entry.path().canonicalize() else { continue };
        if !home.starts_with(&path) {
            found.push(path);
        } else if path != home && path == entry.path() {
            // Links to it can be left out, as this comes across the real one, too.
            around(home, &path, found);
        }
    }
}

/// Programs in `~/tools/x/bin` need the rest of `~/tools/x`.
fn toolchain<'a>(home: &Path, dir: &'a Path) -> Option<&'a Path> {
    let parent = dir.parent().filter(|_| dir.ends_with("bin"))?;
    let inside = parent.strip_prefix(home).ok()?;
    let is_shared = [".local", ".cargo", ".config", ""].iter().any(|d| inside == Path::new(d));
    (!is_shared).then_some(parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_around_the_home_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for path in ["home/me/secret", "home/shared", "usr/bin"] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        std::os::unix::fs::symlink(root.join("home"), root.join("link")).unwrap();
        let mut found = Vec::new();
        around(&root.join("home/me"), &root, &mut found);
        found.sort();
        assert_eq!(found, [root.join("home/shared"), root.join("usr")]);
    }

    #[test]
    fn toolchains_in_the_home_directory() {
        let find = |dir| toolchain(Path::new("/home/me"), Path::new(dir)).map(|d| d.to_str().unwrap().to_string());
        assert_eq!(find("/home/me/tools/zig/bin").as_deref(), Some("/home/me/tools/zig"));
        for dir in ["/home/me/bin", "/home/me/.local/bin", "/home/me/.cargo/bin", "/usr/bin", "/home/me/tools/zig"] {
            assert_eq!(find(dir), None, "{dir}");
        }
    }
}
