# pkg

Installs programs straight from git repositories, on any Linux distribution. For now that means
the pre-compiled files attached to GitHub releases; building from source is planned.

```sh
pkg install sharkdp/fd                   # latest release, into ~/.local
pkg install sharkdp/fd@v10.2.0           # a specific release, which stays at that version
pkg install https://github.com/cli/cli   # URLs work too
sudo pkg install --system sharkdp/fd     # for all users, into /usr/local
pkg update                               # update everything and check it for vulnerabilities
pkg update fd                            # or just some packages
pkg list
pkg remove fd
```

|               | user (default)       | `--system`           |
|---------------|----------------------|----------------------|
| commands      | `~/.local/bin`       | `/usr/local/bin`     |
| package files | `~/.local/share/pkg` | `/usr/local/lib/pkg` |

`XDG_DATA_HOME` is respected for the user's package files.

## Known vulnerabilities

Before installing or updating, `pkg` looks for known vulnerabilities (CVEs and GitHub advisories)
in that version. It asks the project's own security advisories on GitHub, and [OSV](https://osv.dev).

- `install` lists what it finds and asks whether to go on.
- `update` checks the installed version again, even if there is no update, because most
  vulnerabilities are found after a release. It installs an update that has known vulnerabilities
  only if the installed version has the same ones; otherwise it asks.
- Without a terminal to ask on, the answer is no. `--allow-vulnerable` skips the question.
- If a source cannot be reached, `pkg` warns that the check is incomplete and continues.

"No known vulnerabilities" covers the program itself, not the libraries compiled into it, and
only what has been reported for its repository.

## Updates

`pkg update` covers your own packages; use `sudo pkg update --system` for the system's. One that
was installed with `@tag` is pinned: it is checked but not updated, until you install it again
without a tag. `--asset` and `--bin` are remembered. If a package fails to update, the others
still do, and the exit status is non-zero.

## How it picks what to install

`pkg` reads architecture and libc from the file names of a release and takes the best match for
your machine. It supports `.tar.{gz,xz,zst,bz2}`, `.zip`, AppImages and bare executables, and
links the executables it finds in there. If one turns out not to run on your distribution, for
example because it needs a newer glibc, `pkg` tries the static (musl) build if there is one.

If it cannot decide, it says so and lists the options:

- `--asset NAME` picks the release file, by name or part of it
- `--bin NAME` picks the executable (repeatable)

## Verification

Downloads are checked against the SHA-256 that GitHub reports, or else a checksum file in the
release. A mismatch aborts the installation; if there is no checksum, `pkg` warns and continues.
This catches corrupted downloads, but not a compromised repository: only install what you trust.

## Environment

- `GITHUB_TOKEN` or `GH_TOKEN`: raises GitHub's rate limit and gives access to private
  repositories. Without one you get 60 requests per hour, and each package takes at least two to
  install or update. With sudo, use `sudo --preserve-env=GITHUB_TOKEN`.
- `PKG_GITHUB_API`, `PKG_OSV_API`: alternative API URLs.

## Building

`cargo build --release` gives a `pkg` for distributions with the same or a newer glibc. For one
that runs on all of them, build it statically, for example in an Alpine container:

```sh
podman run --rm -v "$PWD:/src:Z" -w /src alpine sh -c '
  apk add cargo build-base cmake linux-headers
  RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --target "$(rustc -vV | sed -n "s/host: //p")"'
```
