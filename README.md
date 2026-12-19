# pkg

Installs programs straight from git repositories, on any Linux distribution: pre-compiled
releases from GitHub, GitLab and Codeberg, or source code from any repository you can clone.

```sh
pkg install sharkdp/fd                        # latest release on GitHub, into ~/.local
pkg install sharkdp/fd@v10.2.0                # a specific release, which stays at that version
pkg install gitlab.com/gitlab-org/cli         # GitLab and Codeberg; full URLs work too
pkg install --build sharkdp/hexyl             # compile it instead
pkg install --option=--features=x owner/repo  # compile it with other options
pkg install ./my-project                      # a local repository
pkg install me@nas:repos/tool.git             # a repository on another machine, through SSH
sudo pkg install --system sharkdp/fd          # for all users, into /usr/local
pkg update                                    # update everything, and check for vulnerabilities
pkg update fd                                 # or just some packages
pkg list
pkg check                                     # is everything complete and working?
pkg remove fd
```

|               | user (default)       | `--system`           |
|---------------|----------------------|----------------------|
| commands      | `~/.local/bin`       | `/usr/local/bin`     |
| package files | `~/.local/share/pkg` | `/usr/local/lib/pkg` |

`XDG_DATA_HOME` is respected for the user's package files.

## Building from source

Plain git repositories have no releases, so `pkg` clones and builds them. It supports Cargo, Go,
CMake, Meson, Autotools and Make, and installs scripts as they are.

- It takes what is committed on the default branch; for a local repository, that is the branch
  you are on. `@tag` and `@commit` pin the package to that version, `@branch` follows a branch.
- SSH works the way it does for git: with your keys, agent and `~/.ssh/config`, including host
  aliases. `ssh://user@host:port/path` is for other ports.
- Directories have to start with `/`, `./` or `../`, because `a/b` means GitHub.
- An SSH URL of GitHub, GitLab or Codeberg installs a release. With `--build`, it gets cloned
  through SSH, so that your key gives access to private projects.
- Building runs the project's own code. With sudo, cloning and building still happen as you, and
  only the result is installed as root. If your key is in an agent, use
  `sudo --preserve-env=SSH_AUTH_SOCK`.

### What is missing for building

`pkg` finds out from the errors of a build which compilers, programs and libraries are missing,
gets them, and tries again:

1. From your distribution, if that has it. This works with dnf, apt, pacman, zypper and apk.
2. From another project of the same owner with that name. `hyprwm/Hyprland` needs a newer
   `hyprutils` than most distributions have, so that gets built from `hyprwm/hyprutils`. These come
   in their latest release, and as packages of their own that are marked as automatic.

By default, `pkg` asks before it does either; without a terminal, it stops and says what to run.
With `--deps auto`, or `PKG_DEPS=auto` in the environment, it goes ahead.

Packages of the distribution are installed with sudo, and never at the cost of others: if there is
a conflict, nothing happens and you get to decide. If you remove what they were installed for,
`pkg` tells you which are left over, but does not remove them.

### Programs needed to run

No error tells `pkg` which other programs something calls once it runs. Projects can list them in
their `pkg.toml`, and you can name them yourself, for releases as well:

```sh
pkg install --system --build --runtime Xwayland hyprwm/Hyprland
```

They come from your distribution, in the same way as what is missing for building. `pkg check`
reports it if one disappears, and `pkg update` gets it back.

### Build options

`--option ARG` (or `-o`) passes an argument to `cargo build`, `go build`, `cmake`, `meson setup`,
`./configure` or `make`. Use one for each argument:

```sh
pkg install -o --no-default-features -o --features=cli sharkdp/hexyl
pkg install -o -DBUILD_TESTING=OFF ninja-build/ninja
```

Projects can bring a `pkg.toml` that says how to build them. All of it is optional:

```toml
[build]
system = "cmake"              # cargo, go, cmake, meson, autotools, make, or files to not build
directory = "app"             # if it is not at the top of the repository
options = ["-DWITH_X=ON"]     # as with --option, which adds to these
env = { CXXFLAGS = "-O3" }
bin = ["tool"]                # executables to install, as with --bin
dependencies = [              # what to get before building, without waiting for an error
    "owner/library@v1.2",     # a repository, as given to install
    "pkgconfig(wayland-client) >= 1.22",
    "program(flex)",          # also cmake(Name), header(name.h) and library(name)
]
runtime = ["Xwayland"]        # programs that it calls when it runs
```

Instead of `system` and `options`, there can be shell commands for anything else. They have to
install to `$DESTDIR$PREFIX`; `$PREFIX` is where the files end up later.

```toml
[build]
commands = [
    "zig build -Doptimize=ReleaseSafe",
    "install -D zig-out/bin/tool $DESTDIR$PREFIX/bin/tool",
]
```

`--recipe FILE` uses a file of yours instead of the project's `pkg.toml`. Updates use the same
options and recipe again. To change them, install the package again; without any, it goes back to
the defaults.

## Known vulnerabilities

Before installing or updating, `pkg` looks for known vulnerabilities (CVEs and GitHub advisories)
in that version. It asks the project's own security advisories on GitHub, and [OSV](https://osv.dev).
Of repositories that are not on GitHub, GitLab or Codeberg, it only sends the commit hash, so
private projects stay private. That finds something if the commit is from a public project.

For source builds with a `Cargo.lock`, it also looks up the dependencies. This sends the names and
versions of those from crates.io and the commits of those from git, but not the names of private
ones. It leaves out crates that only tests need, bugs that only exist on other systems, and
notices such as that a crate is unmaintained. Without a `Cargo.lock`, the versions get decided
while building, so the check happens after that and before installing.

- `install` lists what it finds and asks whether to go on.
- `update` checks the installed version again, even if there is no update, because most
  vulnerabilities are found after a release. It installs an update that has known vulnerabilities
  only if the installed version has the same ones; otherwise it asks.
- Without a terminal to ask on, the answer is no. `--allow-vulnerable` skips the question.
- If a source cannot be reached, `pkg` warns that the check is incomplete and continues.

"No known vulnerabilities" only covers what has been reported. For releases, and for anything not
written in Rust, it does not cover the libraries in the program.

## Updates

`pkg update` covers your own packages; use `sudo pkg update --system` for the system's. One that
was installed with `@tag` or `@commit` is pinned: it is checked but not updated, until you install
it again without it. Packages built from source are rebuilt when their branch has moved. `--asset`,
`--bin`, `--option` and `--recipe` are remembered. If a package fails to update, the others still
do, and the exit status is non-zero.

## Menus and login screens

Programs that come with entries for the application menu, icons or sessions for the login screen
get those linked into `~/.local/share`, or `/usr/local/share` with `--system`. The entries are
changed to run the installed command. If there is a file of the same name that is not from `pkg`,
it stays, unless you use `--force`.

Login screens offer sessions to all users and do not look into anyone's home, so a desktop such as
Hyprland only shows up there with `--system`. GDM and SDDM find it by themselves. LightDM has to be
told where to look, and `pkg` says how.

## Staying consistent

- Each build has a directory of its own, and is linked to the exact builds of the libraries it was
  made with. An update puts a new one next to it, so it never breaks what uses the old one.
- When a library changes, everything that uses it is rebuilt, in the right order. If that fails,
  the program stays with the older library and keeps working, and the next update tries again.
- A build is only put to use once all its libraries are found, and if it does not load two versions
  of the same one, as happens when a library of the distribution uses an older one.
- A package that others need cannot be removed. Automatic ones are removed with the last package
  that needs them.
- Two packages cannot have the same command, unless you use `--force`. If a command hides one of
  the distribution, or the other way around, `pkg` says so.
- Upgrading the distribution can take away a library that a program uses. `pkg check` finds
  that, and `pkg update` rebuilds the program.
- If `pkg` gets interrupted, the next run cleans up.

## How it picks what to install

`pkg` reads architecture and libc from the file names of a release and takes the best match for
your machine. It supports `.tar.{gz,xz,zst,bz2}`, `.zip`, AppImages and bare executables, and
links the executables it finds in there. If one turns out not to run on your distribution, for
example because it needs a newer glibc, `pkg` tries the static (musl) build if there is one.

If it cannot decide, it says so and lists the options:

- `--asset NAME` picks the release file, by name or part of it
- `--bin NAME` picks the executable (repeatable)

## Verification

Downloads are checked against the SHA-256 that the site reports, or else a checksum file in the
release. A mismatch aborts the installation; if there is no checksum, `pkg` warns and continues.
This catches corrupted downloads, but not a compromised repository: only install what you trust.

## Environment

- `GITHUB_TOKEN` or `GH_TOKEN`: raises GitHub's rate limit and gives access to private
  repositories. Without one you get 60 requests per hour, and each package takes at least two to
  install or update. With sudo, use `sudo --preserve-env=GITHUB_TOKEN`.
- `GITLAB_TOKEN`, `CODEBERG_TOKEN`: the same for GitLab and Codeberg.
- `PKG_DEPS`: `auto` or `ask`, the default for `--deps`.
- `PKG_DISTRO`: the package manager to use (`dnf`, `apt`, `pacman`, `zypper`, `apk`), or `none`.
- `PKG_GITHUB_API`, `PKG_GITLAB_API`, `PKG_CODEBERG_API`, `PKG_OSV_API`: alternative API URLs.

## Building pkg itself

`cargo build --release` gives a `pkg` for distributions with the same or a newer glibc. For one
that runs on all of them, build it statically, for example in an Alpine container:

```sh
podman run --rm -v "$PWD:/src:Z" -w /src alpine sh -c '
  apk add cargo build-base cmake linux-headers
  RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --target "$(rustc -vV | sed -n "s/host: //p")"'
```
