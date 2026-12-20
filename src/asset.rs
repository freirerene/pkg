//! Choosing which of a release's files to install on this machine.

use std::collections::HashSet;

use anyhow::{Result, bail};

use crate::{
    forge::{Asset, Release},
    platform::{Arch, Libc, Os, Platform, classify, is_version_token, tokenize},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Compression {
    Gzip,
    Xz,
    Zstd,
    Bzip2,
    None,
}

/// Variants are ordered by preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Format {
    Tar(Compression),
    Zip,
    /// One executable, possibly compressed.
    Binary(Compression),
    AppImage,
    /// A package of Debian, of which only the files are of interest.
    Deb,
}

impl Format {
    /// Returns the format and the name without its extension, or `None` for files we cannot
    /// install (checksums, signatures, distro packages, ...).
    pub fn detect(name: &str) -> Option<(Format, &str)> {
        use Compression::*;
        const SUFFIXES: &[(&str, Format)] = &[
            (".tar.gz", Format::Tar(Gzip)),
            (".tgz", Format::Tar(Gzip)),
            (".tar.xz", Format::Tar(Xz)),
            (".txz", Format::Tar(Xz)),
            (".tar.zst", Format::Tar(Zstd)),
            (".tzst", Format::Tar(Zstd)),
            (".tar.bz2", Format::Tar(Bzip2)),
            (".tbz2", Format::Tar(Bzip2)),
            (".tbz", Format::Tar(Bzip2)),
            (".tar", Format::Tar(None)),
            (".zip", Format::Zip),
            (".appimage", Format::AppImage),
            (".deb", Format::Deb),
            (".gz", Format::Binary(Gzip)),
            (".xz", Format::Binary(Xz)),
            (".zst", Format::Binary(Zstd)),
            (".bz2", Format::Binary(Bzip2)),
        ];
        let lower = name.to_ascii_lowercase();
        for &(suffix, format) in SUFFIXES {
            if lower.ends_with(suffix) {
                let stem = &name[..name.len() - suffix.len()];
                // "tool.deb.gz" is no more installable than "tool.deb".
                let ok = !matches!(format, Format::Binary(_)) || !has_foreign_extension(stem);
                return ok.then_some((format, stem));
            }
        }
        (!has_foreign_extension(name)).then_some((Format::Binary(None), name))
    }
}

/// True for `x.sha256` or `x.deb`, but not for `x-1.2.3`, `x.linux-amd64` or `x.amd64`.
fn has_foreign_extension(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else { return false };
    let ext = ext.to_ascii_lowercase();
    ext == "7z"
        || (ext.starts_with(|c: char| c.is_ascii_alphabetic())
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
            && classify(&ext).is_empty()
            && !is_version_token(&ext))
}

/// How well an asset fits. Fields are compared in order; lower is better.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    /// These expect to be in certain places and need packages that may go by another name here, so
    /// anything else is better.
    is_deb: bool,
    arch: u8,
    os: u8,
    /// Tokens that are neither platform, version nor project name: "debug", "server", ...
    extras: usize,
    libc: u8,
    format: Format,
}

fn rank(asset: &Asset, repo: &str, tag: &str, host: &Platform) -> Option<Rank> {
    let (format, stem) = Format::detect(&asset.name)?;
    let known: HashSet<String> = tokenize(repo).into_iter().chain(tokenize(tag)).collect();

    let (mut os, mut arch, mut libc) = (None, None, None);
    let mut glued_arch = false;
    let mut extras = 0;
    let mut after_arch = false;
    for token in tokenize(stem) {
        let hint = classify(&token);
        // "x86_64-v3" is a microarchitecture level, not a version.
        let is_level = after_arch && matches!(token.as_str(), "v2" | "v3" | "v4");
        after_arch = hint.arch == Some(Arch::X86_64);
        if hint.is_empty() {
            let noise = matches!(token.as_str(), "unknown" | "pc" | "release" | "bin");
            if is_level || !(noise || is_version_token(&token) || known.contains(&token)) {
                extras += 1;
            }
            continue;
        }
        if hint.os.is_some() && os != Some(Os::Other) {
            // "linux-android" targets are Android, so a foreign OS token always wins.
            os = hint.os;
        }
        if let Some(a) = hint.arch {
            glued_arch = hint.os.is_some();
            arch = Some(a);
        }
        libc = hint.libc.or(libc);
    }

    let os_rank = match os {
        Some(Os::Linux) => 0,
        None => 1,
        Some(_) => return None,
    };
    let arch_rank = match arch {
        Some(a) if a == host.arch => glued_arch as u8,
        None => 2,
        Some(_) => return None,
    };
    if os.is_none() && arch.is_none() {
        return None; // Most likely a source archive.
    }
    let libc_rank = match (host.libc, libc) {
        (Libc::Musl, Some(Libc::Gnu)) => return None,
        (h, Some(l)) if h == l => 0,
        (_, None) => 1,
        _ => 2, // musl builds are normally static and run on glibc hosts.
    };
    Some(Rank { is_deb: format == Format::Deb, arch: arch_rank, os: os_rank, extras, libc: libc_rank, format })
}

/// Picks the asset to install. `filter` is the user's `--asset`: an exact name or a substring.
///
/// The best match comes first. Any others are builds of the same thing for another libc or in
/// another format, to fall back on if the first turns out not to run here.
pub fn select<'a>(release: &'a Release, repo: &str, filter: Option<&str>, host: &Platform) -> Result<Vec<&'a Asset>> {
    let mut candidates = installable(release);
    if candidates.is_empty() {
        bail!("release {} has no pre-compiled files that pkg can install", release.tag_name);
    }
    if let Some(filter) = filter {
        if let Some(exact) = candidates.iter().find(|a| a.name == filter) {
            return Ok(vec![exact]);
        }
        candidates.retain(|a| a.name.contains(filter));
        match candidates[..] {
            [] => bail!(
                "no installable asset in {} matches '{filter}'; available:{}",
                release.tag_name,
                names(installable(release))
            ),
            [only] => return Ok(vec![only]),
            _ => {}
        }
    }

    let mut ranked: Vec<(Rank, &Asset)> =
        candidates.iter().filter_map(|a| Some((rank(a, repo, &release.tag_name, host)?, *a))).collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0));
    let Some((best, _)) = ranked.first() else {
        bail!(
            "release {} has nothing that looks like a build for {} Linux; \
             if one of these is right, pick it with --asset:{}",
            release.tag_name,
            std::env::consts::ARCH,
            names(candidates)
        );
    };
    let ties: Vec<&Asset> = ranked.iter().take_while(|(r, _)| r == best).map(|(_, a)| *a).collect();
    if ties.len() > 1 {
        bail!(
            "several files in {} fit this machine equally well; pick one with --asset:{}",
            release.tag_name,
            names(ties)
        );
    }
    let same_build = |r: &Rank| (r.is_deb, r.arch, r.os, r.extras) == (best.is_deb, best.arch, best.os, best.extras);
    Ok(ranked.iter().filter(|(r, _)| same_build(r)).map(|(_, a)| *a).collect())
}

fn installable(release: &Release) -> Vec<&Asset> {
    release.assets.iter().filter(|a| Format::detect(&a.name).is_some()).collect()
}

fn names<'a>(assets: impl IntoIterator<Item = &'a Asset>) -> String {
    assets.into_iter().map(|a| format!("\n  {}", a.name)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const X64: Platform = Platform { arch: Arch::X86_64, libc: Libc::Gnu };
    const ARM64: Platform = Platform { arch: Arch::Aarch64, libc: Libc::Gnu };
    const ALPINE: Platform = Platform { arch: Arch::X86_64, libc: Libc::Musl };

    fn release(tag: &str, names: &[&str]) -> Release {
        let assets = names.iter().map(|n| Asset { name: n.to_string(), ..Asset::default() }).collect();
        let mut release = Release::default();
        (release.tag_name, release.assets) = (tag.into(), assets);
        release
    }

    /// Runs `select` and returns the chosen name, or the error text.
    fn pick(repo: &str, tag: &str, names: &[&str], filter: Option<&str>, host: Platform) -> String {
        match select(&release(tag, names), repo, filter, &host) {
            Ok(found) => found[0].name.clone(),
            Err(e) => format!("error: {e}"),
        }
    }

    // Names below are taken from real releases.
    const FD: &[&str] = &[
        "fd-musl_10.5.2_amd64.deb",
        "fd-v10.5.2-aarch64-apple-darwin.tar.gz",
        "fd-v10.5.2-aarch64-pc-windows-msvc.zip",
        "fd-v10.5.2-aarch64-unknown-linux-gnu.tar.gz",
        "fd-v10.5.2-aarch64-unknown-linux-musl.tar.gz",
        "fd-v10.5.2-arm-unknown-linux-gnueabihf.tar.gz",
        "fd-v10.5.2-i686-unknown-linux-gnu.tar.gz",
        "fd-v10.5.2-x86_64-apple-darwin.tar.gz",
        "fd-v10.5.2-x86_64-pc-windows-gnu.zip",
        "fd-v10.5.2-x86_64-unknown-linux-gnu.tar.gz",
        "fd-v10.5.2-x86_64-unknown-linux-musl.tar.gz",
        "fd_10.5.2_amd64.deb",
    ];
    const JQ: &[&str] = &[
        "jq-1.8.2.tar.gz",
        "jq-1.8.2.zip",
        "jq-linux-amd64",
        "jq-linux-arm64",
        "jq-linux-i386",
        "jq-linux-mips64r6el",
        "jq-linux64",
        "jq-macos-arm64",
        "jq-osx-amd64",
        "jq-win64.exe",
        "jq-windows-amd64.exe",
        "sha256sum.txt",
    ];
    const NVIM: &[&str] = &[
        "nvim-linux-arm64.appimage",
        "nvim-linux-x86_64.appimage",
        "nvim-linux-x86_64.appimage.zsync",
        "nvim-linux-x86_64.tar.gz",
        "nvim-macos-arm64.tar.gz",
        "nvim-wasm-emscripten.zip",
        "nvim-win64.zip",
    ];
    const BUN: &[&str] = &[
        "bun-linux-x64-baseline.zip",
        "bun-linux-x64-musl-baseline.zip",
        "bun-linux-x64-musl.zip",
        "bun-linux-x64-profile.zip",
        "bun-linux-x64.zip",
    ];

    #[test]
    fn real_world_releases() {
        let cases: &[(&str, &str, &[&str], Platform, &str)] = &[
            ("fd", "v10.5.2", FD, X64, "fd-v10.5.2-x86_64-unknown-linux-gnu.tar.gz"),
            ("fd", "v10.5.2", FD, ALPINE, "fd-v10.5.2-x86_64-unknown-linux-musl.tar.gz"),
            ("fd", "v10.5.2", FD, ARM64, "fd-v10.5.2-aarch64-unknown-linux-gnu.tar.gz"),
            ("jq", "jq-1.8.2", JQ, X64, "jq-linux-amd64"),
            ("jq", "jq-1.8.2", JQ, ARM64, "jq-linux-arm64"),
            ("neovim", "v0.13.0", NVIM, X64, "nvim-linux-x86_64.tar.gz"),
            ("neovim", "v0.13.0", NVIM, ARM64, "nvim-linux-arm64.appimage"),
            ("bun", "bun-v1.3.0", BUN, X64, "bun-linux-x64.zip"),
            ("bun", "bun-v1.3.0", BUN, ALPINE, "bun-linux-x64-musl.zip"),
        ];
        for (repo, tag, names, host, want) in cases {
            assert_eq!(pick(repo, tag, names, None, *host), *want, "{repo} on {host:?}");
        }
    }

    #[test]
    fn fallbacks_are_the_same_build_for_another_libc_or_format() {
        let names = |repo, tag, assets: &[&str]| -> Vec<String> {
            let release = release(tag, assets);
            select(&release, repo, None, &X64).unwrap().iter().map(|a| a.name.clone()).collect()
        };
        assert_eq!(
            names("fd", "v10.5.2", FD),
            ["fd-v10.5.2-x86_64-unknown-linux-gnu.tar.gz", "fd-v10.5.2-x86_64-unknown-linux-musl.tar.gz"]
        );
        assert_eq!(names("bun", "bun-v1.3.0", BUN), ["bun-linux-x64.zip", "bun-linux-x64-musl.zip"]);
        assert_eq!(names("neovim", "v0.13.0", NVIM), ["nvim-linux-x86_64.tar.gz", "nvim-linux-x86_64.appimage"]);
    }

    #[test]
    fn baseline_preferred_over_microarchitecture_level() {
        let names = ["t-x86_64-v3-linux.tar.gz", "t-x86_64-linux.tar.gz"];
        assert_eq!(pick("t", "v3", &names, None, X64), "t-x86_64-linux.tar.gz");
    }

    #[test]
    fn android_is_not_linux() {
        let got = pick("t", "v1", &["t-aarch64-linux-android.tar.gz"], None, ARM64);
        assert!(got.contains("nothing that looks like"), "{got}");
    }

    #[test]
    fn sources_and_checksums_are_never_picked() {
        let names = ["t-1.0.tar.gz", "t-linux-amd64.tar.gz.sha256", "t_linux_amd64.rpm", "t-linux-amd64.sig"];
        let got = pick("t", "v1.0", &names, None, X64);
        assert!(got.contains("nothing that looks like"), "{got}");
    }

    #[test]
    fn packages_of_debian_are_the_last_resort() {
        let names = ["t-1.0.tar.gz", "t_1.0_amd64.deb", "t_1.0_arm64.deb", "t-static-linux-amd64.tar.gz"];
        assert_eq!(pick("t", "v1.0", &names, None, X64), "t-static-linux-amd64.tar.gz");
        assert_eq!(pick("t", "v1.0", &names[..3], None, X64), "t_1.0_amd64.deb");
    }

    #[test]
    fn ambiguity_is_reported_and_resolved_by_filter() {
        let names = ["client-linux-amd64.tar.gz", "server-linux-amd64.tar.gz", "server-linux-arm64.tar.gz"];
        let got = pick("t", "v1", &names, None, X64);
        assert!(got.contains("equally well") && !got.contains("arm64"), "{got}");
        // The platform still narrows down a filter that matches several files.
        assert_eq!(pick("t", "v1", &names, Some("server"), X64), "server-linux-amd64.tar.gz");
        // A filter that matches one file is taken at its word.
        assert_eq!(pick("t", "v1", &names, Some("arm64"), X64), "server-linux-arm64.tar.gz");
        assert!(pick("t", "v1", &names, Some("nope"), X64).contains("matches 'nope'"));
    }
}
