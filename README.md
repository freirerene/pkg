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
pkg update --dry-run                          # only say what would happen
pkg rollback fd                               # go back to the version from before
pkg search find files                         # on GitHub, GitLab and Codeberg
pkg info fd                                   # where it is from, its files, what needs it
pkg list
pkg check                                     # is everything complete and working?
pkg remove fd
```

There are also `pkg outdated`, `pkg which COMMAND`, `pkg pin` and `unpin`, `pkg export` and
`import`, `pkg clean`, and `pkg completions SHELL`. `list`, `outdated`, `info` and `search` have
`--json` for scripts.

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
- URLs with a user name, token or password are refused, because they would be saved where everyone
  can read them. So is `http://`, except for `localhost`.

### What a build can do

On Linux 6.2 or newer, builds run in a sandbox (Landlock). They can read the system, your compilers
and git settings, and what other packages have installed. They can write to their own directory,
`/tmp`, and where Cargo and Go keep downloads. They cannot open the rest of your files, such as SSH
keys, documents or shell profiles.

Builds also never get your `GITHUB_TOKEN` and the like, and cannot become root through sudo.

The sandbox does not limit the network or processes that are already running, so it is no reason to
build what you do not trust. If a build needs more, such as your SSH key for private dependencies
or a Rust toolchain that rustup has yet to install, use `--no-sandbox` or set `PKG_NO_SANDBOX=1`.

### What is missing for building

`pkg` finds out from the errors of a build which compilers, programs and libraries are missing,
gets them, and tries again:

1. From your distribution, if that has it. This works with dnf, apt, pacman, zypper and apk.
2. From another project of the same owner with that name. `hyprwm/Hyprland` needs a newer
   `hyprutils` than most distributions have, so that gets built from `hyprwm/hyprutils`. These come
   in their latest release, and as packages of their own that are marked as automatic.

Once `pkg` has built libraries of an owner, such as those of `hyprwm`, that owner's projects come
first, and any that it has built already are used as they are. Building `hyprwm/hyprpicker` after
Hyprland uses the same `hyprutils` as Hyprland, instead of installing the distribution's. Mixing the
two is what makes a program load two versions of the same library, and the distribution's own
updates would then break it as well. A program that was built with the distribution's copy before
`pkg` had its own gets built again with that one by `pkg update`; `pkg check` says which.

Distributions name Lua's pkg-config file differently, for example `lua5.5` on Debian and `lua` on
Fedora. If a project asks for a name that your system does not use, `pkg` gives that name to the
Lua you have, as long as it is the same version, for its own builds only.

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

Programs written in Go contain a list of their modules, and so do those in Rust that were built
with `cargo auditable`. `pkg` checks these too, for releases as well, between downloading and
installing. It does not know whether a program uses the part of a module that has the bug. Go's
standard library is not checked. For source builds, and whenever a token for the site is set,
modules that may be private are left out.

- `install` lists what it finds and asks whether to go on.
- `update` checks the installed version again, even if there is no update, because most
  vulnerabilities are found after a release. It installs an update that has known vulnerabilities
  only if the installed version has the same ones; otherwise it asks.
- Without a terminal to ask on, the answer is no. `--allow-vulnerable` skips the question.
- If a source cannot be reached, `pkg` warns that the check is incomplete and continues.

"No known vulnerabilities" only covers what has been reported. For anything not written in Rust or
Go, and for most releases in Rust, it does not cover the libraries in the program.

## Updates

`pkg update` covers your own packages; use `sudo pkg update --system` for the system's. One that
was installed with `@tag` or `@commit` is pinned: it is checked but not updated, until you install
it again without it. Packages built from source are rebuilt when their branch has moved. `--asset`,
`--bin`, `--option` and `--recipe` are remembered. If a package fails to update, the others still
do, and the exit status is non-zero.

- `pkg pin` keeps a package at its version, and `pkg unpin` lets updates change it again.
- `pkg rollback` goes back to the version before the last update and pins it. One earlier version
  of each package is kept for that; `pkg clean` deletes them. Going back does not work if a library
  that the earlier version used has been removed since.
- `--min-age DAYS`, or `PKG_MIN_AGE`, skips releases until they have been out for that long, so that
  others can notice a compromised one first. It makes an exception for a release that fixes known
  vulnerabilities of the installed one. It does not apply to source builds.

## Moving to another machine

`pkg export > packages.json` writes down what you have installed and with which options. `pkg import
packages.json` installs it elsewhere. Pinned packages get the same version, others the latest.

## Manual pages and completions

Manual pages and completions for bash, zsh and fish get linked into `~/.local/share`, or
`/usr/local/share` with `--system`. In releases, `pkg` finds them by their name, such as `fd.1`,
`fd.bash`, `_fd` or `fd.fish`. Only zsh does not look into your home directory by itself; for that,
put this into `~/.zshrc`, before `compinit`:

```sh
fpath+=(~/.local/share/zsh/site-functions)
```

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
- Upgrading the distribution can take away a library that a program uses, as it does when a
  newer version of the library has another file name. `pkg` keeps track of the libraries of the
  system that its packages load. When any of those has changed, it looks at those packages after
  whatever command you run next, and warns about each one that no longer works, until `pkg update`
  has rebuilt it. For the packages of all users, that happens when you run it as root, such as
  with `sudo pkg update --system`.
- `pkg check` also finds files that have been changed since they were installed.
- If `pkg` gets interrupted, the next run cleans up.

## How it picks what to install

`pkg` reads architecture and libc from the file names of a release and takes the best match for
your machine. It supports `.tar.{gz,xz,zst,bz2}`, `.zip`, AppImages and bare executables, and
links the executables it finds in there. It takes a `.deb` only if there is nothing else, as these
often expect to be in `/usr`. If one turns out not to run on your distribution, for
example because it needs a newer glibc, `pkg` tries the static (musl) build if there is one.

If it cannot decide, it says so and lists the options:

- `--asset NAME` picks the release file, by name or part of it
- `--bin NAME` picks the executable (repeatable)

If a project releases several products, `--tags cli/` only considers releases whose tags start with
`cli/`, also for updates.

## Verification

Downloads are checked against the SHA-256 that the site reports, or else a checksum file in the
release (SHA-256 or SHA-512). A mismatch aborts the installation; if there is no checksum, `pkg`
warns and continues. This catches corrupted downloads, but not a compromised repository: only
install what you trust.

Some projects sign their releases with [minisign](https://jedisct1.github.io/minisign/). With
`--key KEY`, the public key or a file with it, `pkg` only installs files that have a valid
`.minisig` next to them. It remembers the key, so this goes for all updates as well, until you
remove the package.

## Environment

- `GITHUB_TOKEN` or `GH_TOKEN`: raises GitHub's rate limit and gives access to private
  repositories. Without one you get 60 requests per hour. Installing a package takes at least two,
  and checking one for updates takes one. With sudo, use `sudo --preserve-env=GITHUB_TOKEN`.
- `GITLAB_TOKEN`, `CODEBERG_TOKEN`: the same for GitLab and Codeberg.
- `PKG_DEPS`: `auto` or `ask`, the default for `--deps`.
- `PKG_MIN_AGE`, `PKG_NO_SANDBOX`: the defaults for `--min-age` and `--no-sandbox`.
- `PKG_DISTRO`: the package manager to use (`dnf`, `apt`, `pacman`, `zypper`, `apk`), or `none`.
- `PKG_GITHUB_API`, `PKG_GITLAB_API`, `PKG_CODEBERG_API`, `PKG_OSV_API`: alternative API URLs.
  If one of them starts with `http://`, downloads may use that, too. `PKG_GITHUB_WEB` is the website
  that goes with the first.

## Building pkg itself

`cargo build --release` gives a `pkg` for distributions with the same or a newer glibc. For one
that runs on all of them, build it statically, for example in an Alpine container:

```sh
podman run --rm -v "$PWD:/src:Z" -w /src alpine sh -c '
  apk add cargo build-base cmake linux-headers
  RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --target "$(rustc -vV | sed -n "s/host: //p")"'
```
