//! Finding and installing packages of the Linux distribution.

use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail};

use crate::needs::{Kind, Need};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Dnf,
    Apt,
    Pacman,
    Zypper,
    Apk,
}

impl Manager {
    /// Finds out what this system uses. `PKG_DISTRO` overrides it; `none` is an option.
    pub fn detect() -> Option<Self> {
        if let Ok(name) = env::var("PKG_DISTRO") {
            return Self::from_id(&name);
        }
        // Image-based systems have a package manager, but it cannot install anything.
        if Path::new("/run/ostree-booted").exists() {
            return None;
        }
        let text = fs::read_to_string("/etc/os-release").unwrap_or_default();
        let value = |key: &str| {
            let line = text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
            line.unwrap_or_default().trim_matches(['"', '\'']).to_string()
        };
        format!("{} {}", value("ID"), value("ID_LIKE")).split_whitespace().find_map(Self::from_id)
    }

    fn from_id(id: &str) -> Option<Self> {
        match id {
            "fedora" | "rhel" | "dnf" => Some(Manager::Dnf),
            "debian" | "ubuntu" | "apt" => Some(Manager::Apt),
            "arch" | "pacman" => Some(Manager::Pacman),
            "suse" | "opensuse" | "opensuse-tumbleweed" | "zypper" => Some(Manager::Zypper),
            "alpine" | "apk" => Some(Manager::Apk),
            _ => None,
        }
    }

    /// Commands that have to run as root before anything can be looked up.
    pub fn preparations(self) -> Vec<Vec<&'static str>> {
        let has_any = |dir: &str, end: &str| {
            let mut entries = fs::read_dir(dir).into_iter().flatten().flatten();
            entries.any(|e| e.file_name().to_string_lossy().ends_with(end))
        };
        match self {
            Manager::Apt => {
                let mut commands = Vec::new();
                if !has_any("/var/lib/apt/lists", "Packages") && !has_any("/var/lib/apt/lists", "Packages.lz4") {
                    commands.push(vec!["apt-get", "update"]);
                }
                // Only this knows which files are in packages that are not installed.
                if find_program("apt-file").is_none() {
                    commands.push(vec![
                        "apt-get",
                        "install",
                        "-y",
                        "--no-remove",
                        "--no-install-recommends",
                        "apt-file",
                    ]);
                    commands.push(vec!["apt-file", "update"]);
                } else if !has_any("/var/lib/apt/lists", ".lz4") && !has_any("/var/lib/apt/lists", ".gz") {
                    commands.push(vec!["apt-file", "update"]);
                }
                commands
            }
            Manager::Pacman => {
                let mut commands = Vec::new();
                // Getting the list without upgrading could install things that are too new for
                // the rest, which Arch does not support.
                if !has_any("/var/lib/pacman/sync", ".db") {
                    commands.push(vec!["pacman", "-Syu", "--noconfirm"]);
                }
                if !has_any("/var/lib/pacman/sync", ".files") {
                    commands.push(vec!["pacman", "-Fy"]);
                }
                commands
            }
            Manager::Apk if !has_any("/var/cache/apk", ".tar.gz") && !has_any("/etc/apk/cache", ".tar.gz") => {
                vec![vec!["apk", "update"]]
            }
            _ => Vec::new(),
        }
    }

    /// Finds the package that has what is needed, if there is one that is recent enough. Only
    /// dnf and zypper can tell the latter without installing it.
    pub fn find(self, need: &Need) -> Option<String> {
        if need.kind == Kind::Program
            && let Some(package) = self.known_program(&need.name)
        {
            return Some(package.into());
        }
        let candidates = std::iter::once(need.clone()).chain(alternatives(need));
        let mut queries = candidates.flat_map(|n| self.queries(&n));
        let found = queries.find_map(|query| best(self.query(&query), &need.name));
        found.or_else(|| need.others.iter().find_map(|other| self.find(other)))
    }

    /// Compilers come under many names, and not always as a file of the package.
    fn known_program(self, name: &str) -> Option<&'static str> {
        use Manager::*;
        Some(match (name, self) {
            ("cc" | "gcc", Alpine) => "build-base",
            ("cc" | "gcc", _) => "gcc",
            ("c++" | "g++", Dnf | Zypper) => "gcc-c++",
            ("c++" | "g++", Apt) => "g++",
            ("c++" | "g++", Pacman) => "gcc",
            ("c++" | "g++", Alpine) => "build-base",
            ("make" | "cmake" | "git" | "tar" | "meson", _) => {
                ["make", "cmake", "git", "tar", "meson"].into_iter().find(|n| *n == name)?
            }
            ("ninja", Dnf | Apt) => "ninja-build",
            ("ninja", _) => "ninja",
            ("pkg-config", Dnf | Zypper) => "pkgconf-pkg-config",
            ("pkg-config", _) => "pkgconf",
            ("cargo" | "rustc", Pacman) => "rust",
            ("cargo" | "rustc", _) => "cargo",
            ("go", Dnf) => "golang",
            ("go", Apt) => "golang-go",
            ("go", _) => "go",
            ("python3", Pacman) => "python",
            ("python3", _) => "python3",
            ("autoreconf", _) => "autoconf",
            ("aclocal" | "automake", _) => "automake",
            ("libtoolize", _) => "libtool",
            _ => return None,
        })
    }

    fn queries(self, need: &Need) -> Vec<String> {
        let name = &need.name;
        let version = need.minimum.as_ref().map_or_else(String::new, |v| format!(" >= {v}"));
        let pattern = regex_escape(name);
        match (self, need.kind) {
            (Manager::Dnf | Manager::Zypper, Kind::PkgConfig) => vec![format!("pkgconfig({name}){version}")],
            (Manager::Dnf | Manager::Zypper, Kind::CMake) => {
                let mut queries =
                    vec![format!("cmake({name}){version}"), format!("cmake({}){version}", name.to_lowercase())];
                queries.dedup();
                queries
            }
            (Manager::Dnf, Kind::Header) => vec![format!("/usr/include/{name}"), format!("/usr/include/*/{name}")],
            (Manager::Dnf, Kind::Library) => ["lib64", "lib"].map(|d| format!("/usr/{d}/lib{name}.so")).into(),
            (Manager::Dnf | Manager::Zypper, Kind::Program) => vec![format!("/usr/bin/{name}")],
            // It does not know the files of every package, but each package provides its own name.
            (Manager::Zypper, Kind::Header | Kind::Library) => {
                let stem = name.rsplit('/').next().unwrap_or(name).split('.').next().unwrap_or(name).to_lowercase();
                let file = match need.kind {
                    Kind::Header => format!("/usr/include/{name}"),
                    _ => format!("/usr/lib64/lib{name}.so"),
                };
                vec![file, format!("{stem}-devel"), format!("lib{stem}-devel"), format!("{stem}lib-devel")]
            }

            (Manager::Apt, Kind::PkgConfig) => vec![format!(r"^/usr/(lib|share)/.*pkgconfig/{pattern}\.pc$")],
            (Manager::Apt, Kind::CMake) => {
                vec![format!(r"^/usr/.*/(?i:{pattern})(-config|Config)\.cmake$")]
            }
            (Manager::Apt, Kind::Header) => {
                vec![format!("^/usr/include/{pattern}$"), format!("^/usr/include/.*/{pattern}$")]
            }
            (Manager::Apt, Kind::Library) => vec![format!(r"^/usr/lib/.*/lib{pattern}\.(so|a)$")],
            (Manager::Apt, Kind::Program) => vec![format!("^/usr/s?bin/{pattern}$")],

            (Manager::Pacman, Kind::PkgConfig) => vec![format!(r"^usr/(lib|share)/pkgconfig/{pattern}\.pc$")],
            (Manager::Pacman, Kind::CMake) => {
                vec![format!(r"^usr/(lib|share)/.*/(?i:{pattern})(-config|Config)\.cmake$")]
            }
            (Manager::Pacman, Kind::Header) => {
                vec![format!("^usr/include/{pattern}$"), format!("^usr/include/.*/{pattern}$")]
            }
            (Manager::Pacman, Kind::Library) => vec![format!(r"^usr/lib/lib{pattern}\.(so|a)$")],
            (Manager::Pacman, Kind::Program) => vec![format!("^usr/bin/{pattern}$")],

            (Manager::Apk, Kind::PkgConfig) => vec![format!("pc:{name}")],
            (Manager::Apk, Kind::Program) => vec![format!("cmd:{name}")],
            // Alpine has no list of files to search offline, so this takes some guessing.
            (Manager::Apk, Kind::Library | Kind::CMake | Kind::Header) => {
                let file = name.rsplit('/').next().unwrap_or(name);
                let stem = file.split('.').next().unwrap_or(file).to_lowercase();
                [format!("pc:{stem}"), format!("pc:lib{stem}")]
                    .into_iter()
                    .chain(["", "lib"].map(|p| format!("{p}{stem}-dev")))
                    .chain([format!("{stem}lib-dev")])
                    .collect()
            }
        }
    }

    fn query(self, query: &str) -> Vec<String> {
        let mut command = match self {
            Manager::Dnf => {
                let mut command = Command::new("dnf");
                command.args(["-q", "repoquery", "--qf", "@%{name}@\n", "--whatprovides", query]);
                command
            }
            Manager::Zypper => {
                let mut command = Command::new("zypper");
                command.args(["-q", "-n", "search", "--provides", "--match-exact", query]);
                command
            }
            Manager::Apt => {
                let mut command = Command::new("apt-file");
                command.args(["search", "-l", "-x", query]);
                command
            }
            Manager::Pacman => {
                let mut command = Command::new("pacman");
                command.args(["-Fqx", query]);
                command
            }
            Manager::Apk => {
                let mut command = Command::new("apk");
                command.args(["search", "-q", "-x", query]);
                command
            }
        };
        // Whatever else it wants to ask, like about trusting a key, is not for us to answer.
        let output = command.env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null()).output();
        let output = output.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        self.names(&output)
    }

    fn names(self, output: &str) -> Vec<String> {
        let name = |line: &str| match self {
            // Prompts end up on the same line as the first result, hence the markers.
            Manager::Dnf => line.rsplit('@').nth(1).map(str::to_string),
            // "i+ | zlib-devel | Include files | package", or with versions
            // "   | zlib-devel | package | 1.3.1-3.4 | x86_64 | repo"
            Manager::Zypper => {
                let fields: Vec<_> = line.split('|').map(str::trim).collect();
                (fields.len() >= 4 && fields[2..].contains(&"package")).then(|| fields[1].to_string())
            }
            Manager::Pacman => line.rsplit('/').next().map(str::to_string),
            _ => Some(line.to_string()),
        };
        let is_valid = |n: &String| {
            n.starts_with(|c: char| c.is_ascii_alphanumeric())
                && n.chars().all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
        };
        output.lines().map(str::trim).filter_map(name).filter(is_valid).collect()
    }

    pub fn is_installed(self, package: &str) -> bool {
        let (program, args): (_, &[&str]) = match self {
            Manager::Dnf | Manager::Zypper => ("rpm", &["-q", "--whatprovides"]),
            Manager::Apt => ("dpkg-query", &["-W", "-f=${db:Status-Abbrev}"]),
            Manager::Pacman => ("pacman", &["-Q"]),
            Manager::Apk => ("apk", &["info", "-e"]),
        };
        let output = Command::new(program).args(args).arg(package).stderr(Stdio::null()).output();
        output.is_ok_and(|o| o.status.success() && (self != Manager::Apt || o.stdout.starts_with(b"ii")))
    }

    /// The command that installs packages. None of them may remove or replace anything else:
    /// if there is a conflict, the package manager refuses, and that is for the user to solve.
    pub fn install_command(self, packages: &[String]) -> Vec<String> {
        let words: &[&str] = match self {
            Manager::Dnf => &["dnf", "install", "-y", "--setopt=install_weak_deps=False"],
            Manager::Apt => &["apt-get", "install", "-y", "--no-remove", "--no-install-recommends"],
            // Without -y, because refreshing the list without upgrading breaks Arch.
            Manager::Pacman => &["pacman", "-S", "--needed", "--noconfirm"],
            Manager::Zypper => &["zypper", "-n", "install", "--no-recommends"],
            Manager::Apk => &["apk", "add"],
        };
        words.iter().map(|w| w.to_string()).chain(packages.iter().cloned()).collect()
    }

    /// The command for the user to remove packages with.
    pub fn remove_command(self, packages: &[String]) -> String {
        let words = match self {
            Manager::Dnf => "dnf remove",
            Manager::Apt => "apt-get autoremove",
            Manager::Pacman => "pacman -Rs",
            Manager::Zypper => "zypper remove --clean-deps",
            Manager::Apk => "apk del",
        };
        format!("sudo {words} {}", packages.join(" "))
    }
}

use Manager::Apk as Alpine;

fn regex_escape(text: &str) -> String {
    text.chars()
        .flat_map(|c| if "._+-".contains(c) && c != '_' && c != '-' { vec!['\\', c] } else { vec![c] })
        .collect()
}

/// Picks one of several packages with the same file: leftovers for other systems are out, and
/// the others tend to have longer names.
fn best(mut packages: Vec<String>, name: &str) -> Option<String> {
    packages.retain(|p| !p.starts_with("mingw") && !p.contains("-cross"));
    let stem = name.rsplit('/').next().unwrap_or(name).split('.').next().unwrap_or(name).to_lowercase();
    packages.into_iter().min_by_key(|p| (!p.to_lowercase().contains(&stem), p.len(), p.clone()))
}

/// What CMake and others call something is not always what its package says.
fn alternatives(need: &Need) -> Vec<Need> {
    if !matches!(need.kind, Kind::CMake | Kind::PkgConfig) {
        return Vec::new();
    }
    let pkg_config = |name: &str| Need { minimum: need.minimum.clone(), ..Need::new(Kind::PkgConfig, name) };
    let lower = need.name.to_lowercase();
    let name = match (need.kind, lower.as_str()) {
        (_, "boost") => return vec![Need::new(Kind::Header, "boost/version.hpp")],
        (_, "gif") => {
            return vec![Need::new(Kind::Header, "gif_lib.h"), Need::new(Kind::Library, "gif")];
        }
        (_, "bzip2") => {
            return vec![Need::new(Kind::Header, "bzlib.h"), Need::new(Kind::Library, "bz2")];
        }
        (_, "python" | "python3" | "git" | "perl" | "doxygen" | "bison" | "flex" | "gettext") => {
            return vec![Need::program(if lower == "python" { "python3" } else { &lower })];
        }
        (Kind::PkgConfig, _) => return Vec::new(),
        (_, "opengl") => return ["opengl", "gl", "glesv2"].map(|n| Need::new(Kind::PkgConfig, n)).into(),
        (_, "png") => "libpng",
        (_, "jpeg") => "libjpeg",
        (_, "tiff") => "libtiff-4",
        (_, "curl") => "libcurl",
        (_, "curses") => "ncurses",
        (_, "freetype") => "freetype2",
        (_, "icu") => "icu-uc",
        (_, "libxml2") => "libxml-2.0",
        (_, "alsa") => "alsa",
        (_, "wayland") => "wayland-client",
        _ => return vec![pkg_config(&lower), pkg_config(&format!("lib{lower}"))],
    };
    vec![pkg_config(name)]
}

pub fn find_program(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH").unwrap_or_default();
    env::split_paths(&path).map(|dir| dir.join(name)).find(|p| is_program(p))
}

pub fn is_program(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Words the command the way it has to run from here, with sudo unless this is root.
pub fn as_root(command: &[impl AsRef<str>]) -> Result<Vec<String>> {
    let words = command.iter().map(|w| w.as_ref().to_string());
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(words.collect());
    }
    let wrapper = ["sudo", "doas", "run0"].into_iter().find(|w| find_program(w).is_some());
    let command: Vec<String> = words.collect();
    let wrapper = wrapper.with_context(|| format!("there is no sudo; as root, run: {}", command.join(" ")))?;
    Ok(std::iter::once(wrapper.to_string()).chain(command).collect())
}

pub fn run(command: &[String]) -> Result<()> {
    println!("$ {}", command.join(" "));
    let status = Command::new(&command[0]).args(&command[1..]).env("DEBIAN_FRONTEND", "noninteractive").status();
    if !status.with_context(|| format!("cannot run {}", command[0]))?.success() {
        bail!("'{}' failed", command.join(" "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_package_managers_print() {
        let dnf = "Importing OpenPGP key 0x957F5868:\nIs this ok [y/N]: @sdl2-compat-devel@\n@SDL2-devel@\n UserID : \"X <info@example.com>\"\n";
        assert_eq!(Manager::Dnf.names(dnf), ["sdl2-compat-devel", "SDL2-devel"]);
        let zypper = "\nS  | Name       | Summary | Type\n---+------------+---------+--------\ni+ | zlib-devel | Include | package\n   | zlib-devel | Include | srcpackage\n";
        assert_eq!(Manager::Zypper.names(zypper), ["zlib-devel"]);
        let zypper =
            "S  | Name | Type | Version | Arch | Repository\n   | zlib-devel | package | 1.3.1-3.4 | x86_64 | Oss\n";
        assert_eq!(Manager::Zypper.names(zypper), ["zlib-devel"]);
        assert_eq!(Manager::Pacman.names("extra/sdl2-compat\n"), ["sdl2-compat"]);
        assert_eq!(Manager::Apt.names("zlib1g-dev\n"), ["zlib1g-dev"]);
    }

    #[test]
    fn picks_the_obvious_package() {
        let best = |packages: &[&str], name| best(packages.iter().map(|p| p.to_string()).collect(), name);
        let pixman = ["mingw32-pixman", "wlroots-devel", "pixman-devel", "wlroots0.19-devel"];
        assert_eq!(best(&pixman, "pixman.h").unwrap(), "pixman-devel");
        assert_eq!(best(&["libglvnd-devel"], "GL/gl.h").unwrap(), "libglvnd-devel");
        assert_eq!(best(&["mingw64-zlib"], "zlib"), None);
    }
}
