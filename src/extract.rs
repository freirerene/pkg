//! Unpacking a downloaded asset and finding the executables in it.

use std::{
    collections::HashSet,
    fs::{self, File, Permissions},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::{
    asset::{Compression, Format},
    platform::{Platform, strip_platform_suffix},
};

/// An executable a package provides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binary {
    /// The command name it is linked as.
    pub name: String,
    /// Where it is, relative to the package's files.
    pub path: PathBuf,
}

/// Unpacks `archive` (published as `asset_name`) into the empty directory `dest`.
///
/// The `tar` and `zip` crates both refuse entries that would end up outside of `dest`.
pub fn unpack(archive: &Path, asset_name: &str, dest: &Path) -> Result<()> {
    let Some((format, stem)) = Format::detect(asset_name) else {
        bail!("{asset_name} is not a supported archive or executable");
    };
    let file = BufReader::new(File::open(archive)?);
    match format {
        Format::Tar(compression) => {
            let content = Limited(decompress(file, compression)?, MAX_UNPACKED);
            tar::Archive::new(content).unpack(dest).context("cannot unpack archive")?;
        }
        Format::Zip => {
            let mut archive = zip::ZipArchive::new(file).context("cannot unpack archive")?;
            // The sizes it claims to have may be wrong, so there is no way around reading it.
            let mut left = MAX_UNPACKED;
            for i in 0..archive.len() {
                let entry = archive.by_index(i).context("cannot unpack archive")?;
                left -= io::copy(&mut Limited(entry, left), &mut io::sink()).context("cannot unpack archive")?;
            }
            archive.extract(dest).context("cannot unpack archive")?;
        }
        Format::Deb => {
            let (content, compression) = deb_content(file).context("cannot unpack package")?;
            let content = Limited(decompress(content, compression)?, MAX_UNPACKED);
            tar::Archive::new(content).unpack(dest).context("cannot unpack package")?;
        }
        Format::Binary(_) | Format::AppImage => {
            let compression = if let Format::Binary(c) = format { c } else { Compression::None };
            let name = Path::new(stem).file_name().context("asset has no usable file name")?;
            let target = dest.join(name);
            let mut content = Limited(decompress(file, compression)?, MAX_UNPACKED);
            io::copy(&mut content, &mut File::create(&target)?).context("cannot unpack file")?;
            fs::set_permissions(&target, Permissions::from_mode(0o755))?;
        }
    }
    normalize_permissions(dest)
}

/// Finds the files in a package of Debian. That is an archive in the format of `ar`, with one
/// archive for them and another for what the package manager has to know.
fn deb_content(mut file: impl BufRead) -> Result<(impl BufRead, Compression)> {
    let mut magic = [0; 8];
    file.read_exact(&mut magic)?;
    if magic != *b"!<arch>\n" {
        bail!("it is not a package of Debian");
    }
    loop {
        let mut header = [0; 60];
        file.read_exact(&mut header).context("it has no files")?;
        let text = |range: std::ops::Range<usize>| String::from_utf8_lossy(&header[range]).trim().to_string();
        let (name, size) = (text(0..16), text(48..58).parse::<u64>().context("it is damaged")?);
        if let Some(extension) = name.trim_end_matches('/').strip_prefix("data.tar") {
            let compression = match extension {
                "" => Compression::None,
                ".gz" => Compression::Gzip,
                ".xz" => Compression::Xz,
                ".zst" => Compression::Zstd,
                ".bz2" => Compression::Bzip2,
                _ => bail!("{extension} is not supported"),
            };
            return Ok((file.take(size), compression));
        }
        // They start at even positions.
        io::copy(&mut file.by_ref().take(size + size % 2), &mut io::sink())?;
    }
}

/// Small files can unpack to any size, and would fill the disk.
const MAX_UNPACKED: u64 = 8 << 30;

/// Fails if there is more to read than expected.
struct Limited<R>(R, u64);

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buffer)?;
        self.1 = self.1.checked_sub(n as u64).ok_or_else(|| io::Error::other("it is suspiciously large"))?;
        Ok(n)
    }
}

fn decompress(file: impl BufRead + 'static, compression: Compression) -> Result<Box<dyn Read>> {
    Ok(match compression {
        Compression::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(file)),
        Compression::Xz => Box::new(liblzma::bufread::XzDecoder::new_multi_decoder(file)),
        Compression::Zstd => Box::new(zstd::Decoder::with_buffer(file)?),
        Compression::Bzip2 => Box::new(bzip2::bufread::MultiBzDecoder::new(file)),
        Compression::None => Box::new(file),
    })
}

/// Sets modes to 755 or 644. Archives carry whatever the packager's machine had: private
/// modes would break system installs, and zips often lack the executable bit altogether.
pub fn normalize_permissions(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        fs::set_permissions(path, Permissions::from_mode(0o755))?;
        for entry in fs::read_dir(path)? {
            normalize_permissions(&entry?.path())?;
        }
    } else if meta.is_file() {
        // Needs to be readable for `kind_of`.
        let executable = meta.permissions().mode() & 0o111 != 0;
        fs::set_permissions(path, Permissions::from_mode(0o644))?;
        if executable || (matches!(kind_of(path)?, Kind::Native { .. }) && !is_library(path)) {
            fs::set_permissions(path, Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Native { elf_machine: u16 },
    Script,
    Other,
}

fn kind_of(path: &Path) -> Result<Kind> {
    let mut head = Vec::new();
    File::open(path)?.take(20).read_to_end(&mut head)?;
    Ok(match head[..] {
        [0x7f, b'E', b'L', b'F', _, endian, ..] if head.len() == 20 => {
            let machine = [head[18], head[19]];
            let machine = if endian == 2 { u16::from_be_bytes(machine) } else { u16::from_le_bytes(machine) };
            Kind::Native { elf_machine: machine }
        }
        [b'#', b'!', ..] => Kind::Script,
        _ => Kind::Other,
    })
}

/// `libfoo.so`, `libfoo.so.1.2`.
fn is_library(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    name.ends_with(".so") || name.contains(".so.")
}

struct Executable {
    path: PathBuf,
    kind: Kind,
}

impl Executable {
    fn file_name(&self) -> String {
        self.path.file_name().unwrap_or_default().to_string_lossy().into_owned()
    }
}

/// Decides which executables below `files` to expose as commands.
///
/// `wanted` is the user's `--bin` and overrides the guessing.
pub fn find_binaries(files: &Path, repo: &str, wanted: &[String], host: &Platform) -> Result<Vec<Binary>> {
    let files = files.canonicalize()?;
    let mut found = Vec::new();
    collect_executables(&files, &files, &mut found)?;
    found.sort_by(|a, b| a.path.cmp(&b.path));

    let total = found.len();
    found.retain(|e| match e.kind {
        Kind::Native { elf_machine } => host.runs_elf_machine(elf_machine),
        _ => true,
    });
    if found.is_empty() {
        if total > 0 {
            bail!("the executables in this file are built for a different architecture");
        }
        bail!("no executables found in this file");
    }

    let chosen: Vec<&Executable> = if wanted.is_empty() {
        guess(&found, &top_dir(&files)?, repo)?
    } else {
        wanted
            .iter()
            .map(|w| {
                found
                    .iter()
                    .find(|e| {
                        e.path == Path::new(w) || e.file_name() == *w || strip_platform_suffix(&e.file_name()) == w
                    })
                    .with_context(|| format!("no executable named '{w}'; available:{}", paths(&found)))
            })
            .collect::<Result<_>>()?
    };

    let mut taken = HashSet::new();
    chosen
        .into_iter()
        .map(|e| {
            let full = e.file_name();
            let mut name = strip_platform_suffix(&full).to_string();
            if !taken.insert(name.clone()) {
                name = full;
                if !taken.insert(name.clone()) {
                    bail!("this file has several executables named '{name}'; pick with --bin:{}", paths(&found));
                }
            }
            Ok(Binary { name, path: e.path.clone() })
        })
        .collect()
}

/// Whether the result of an installation has no commands, but something for others to build with.
pub fn is_library_package(files: &Path) -> bool {
    !files.join("bin").exists() && ["include", "lib", "lib64", "share"].iter().any(|d| files.join(d).is_dir())
}

/// Archives usually hold a single `name-version-platform/` directory. Returns the path of the
/// innermost one, relative to `files`.
pub fn top_dir(files: &Path) -> Result<PathBuf> {
    let mut dir = PathBuf::new();
    loop {
        let entries = fs::read_dir(files.join(&dir))?.collect::<io::Result<Vec<_>>>()?;
        match &entries[..] {
            [only] if only.file_type()?.is_dir() && only.file_name() != "bin" => dir.push(only.file_name()),
            _ => return Ok(dir),
        }
    }
}

fn guess<'a>(found: &'a [Executable], top: &Path, repo: &str) -> Result<Vec<&'a Executable>> {
    // A bin/ directory is the packager telling us exactly what the commands are.
    for dir in ["bin", "usr/bin", "usr/local/bin"] {
        let dir = top.join(dir);
        let in_dir: Vec<_> = found.iter().filter(|e| e.path.parent() == Some(&dir)).collect();
        if !in_dir.is_empty() {
            return Ok(in_dir);
        }
    }
    let at_top: Vec<_> = found.iter().filter(|e| e.path.parent() == Some(top)).collect();
    let native: Vec<_> = at_top.iter().copied().filter(|e| matches!(e.kind, Kind::Native { .. })).collect();
    if !native.is_empty() {
        return Ok(native);
    }
    // Scripts next to the files may just as well be install.sh, so only take an obvious one.
    let is_repo = |e: &&Executable| strip_platform_suffix(&e.file_name()).eq_ignore_ascii_case(repo);
    if let Some(e) = at_top.iter().copied().find(is_repo).or_else(|| found.iter().find(is_repo)) {
        return Ok(vec![e]);
    }
    if let [only] = found {
        return Ok(vec![only]);
    }
    bail!("cannot tell which executables to install; pick with --bin:{}", paths(found));
}

fn paths(found: &[Executable]) -> String {
    found.iter().map(|e| format!("\n  {}", e.path.display())).collect()
}

fn collect_executables(root: &Path, dir: &Path, found: &mut Vec<Executable>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_executables(root, &path, found)?;
            continue;
        }
        // Follow symlinks, but only to files that are part of the package.
        let Ok(real) = path.canonicalize() else { continue };
        // Names like that are only good for confusing terminals.
        if entry.file_name().to_string_lossy().contains(char::is_control) {
            continue;
        }
        if !real.starts_with(root) || !real.is_file() || is_library(&path) {
            continue;
        }
        let executable = real.metadata()?.permissions().mode() & 0o111 != 0;
        let kind = kind_of(&real)?;
        if executable && kind != Kind::Other {
            found.push(Executable { path: path.strip_prefix(root)?.to_path_buf(), kind });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{Arch, Libc};

    const HOST: Platform = Platform { arch: Arch::X86_64, libc: Libc::Gnu };

    fn elf(machine: u8) -> Vec<u8> {
        let mut bytes = b"\x7fELF\x02\x01".to_vec();
        bytes.resize(64, 0);
        bytes[18] = machine;
        bytes
    }

    /// Lays out files as (path, mode, content) and returns what would be linked as what.
    fn find(files: &[(&str, u32, &[u8])], repo: &str, wanted: &[&str]) -> Result<Vec<(String, String)>> {
        let dir = tempfile::tempdir()?;
        for (path, mode, content) in files {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(&path, content)?;
            fs::set_permissions(&path, Permissions::from_mode(*mode))?;
        }
        normalize_permissions(dir.path())?;
        let wanted: Vec<String> = wanted.iter().map(|s| s.to_string()).collect();
        let found = find_binaries(dir.path(), repo, &wanted, &HOST)?;
        Ok(found.into_iter().map(|b| (b.name, b.path.display().to_string())).collect())
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn binary_at_top_next_to_other_files() {
        let x = elf(62);
        let files: &[(&str, u32, &[u8])] = &[
            ("rg-1.0/rg", 0o755, &x),
            ("rg-1.0/README.md", 0o755, b"text"),
            ("rg-1.0/install.sh", 0o755, b"#!/bin/sh"),
            ("rg-1.0/lib/helper", 0o755, &x),
            ("rg-1.0/libx.so.1", 0o755, &x),
        ];
        assert_eq!(find(files, "ripgrep", &[]).unwrap(), pairs(&[("rg", "rg-1.0/rg")]));
        assert_eq!(find(files, "ripgrep", &["helper"]).unwrap(), pairs(&[("helper", "rg-1.0/lib/helper")]));
        assert!(find(files, "ripgrep", &["nope"]).unwrap_err().to_string().contains("no executable named"));
    }

    #[test]
    fn bin_directory_wins() {
        let x = elf(62);
        let files: &[(&str, u32, &[u8])] =
            &[("t/bin/a", 0o755, &x), ("t/bin/b", 0o755, b"#!/bin/sh"), ("t/setup", 0o755, &x)];
        assert_eq!(find(files, "t", &[]).unwrap(), pairs(&[("a", "t/bin/a"), ("b", "t/bin/b")]));
        let only_bin: &[(&str, u32, &[u8])] = &[("bin/a", 0o755, &x)];
        assert_eq!(find(only_bin, "t", &[]).unwrap(), pairs(&[("a", "bin/a")]));
    }

    #[test]
    fn missing_executable_bit_is_restored_for_native_code() {
        assert_eq!(
            find(&[("tool-linux-x64", 0o600, &elf(62))], "t", &[]).unwrap(),
            pairs(&[("tool", "tool-linux-x64")])
        );
    }

    #[test]
    fn foreign_architecture_is_refused() {
        let error = find(&[("tool", 0o755, &elf(183))], "t", &[]).unwrap_err().to_string();
        assert!(error.contains("different architecture"), "{error}");
    }

    #[test]
    fn unclear_scripts_are_not_guessed() {
        let scripts: &[(&str, u32, &[u8])] = &[("install.sh", 0o755, b"#!/bin/sh"), ("x.sh", 0o755, b"#!/bin/sh")];
        assert!(find(scripts, "t", &[]).unwrap_err().to_string().contains("--bin"));
        assert!(find(&[("README", 0o644, b"hi")], "t", &[]).unwrap_err().to_string().contains("no executables"));
    }

    #[test]
    fn packages_of_debian() {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), Default::default()));
        let mut header = tar::Header::new_gnu();
        header.set_size(64);
        header.set_mode(0o755);
        tar.append_data(&mut header, "./usr/bin/tool", &elf(62)[..]).unwrap();
        let data = tar.into_inner().unwrap().finish().unwrap();
        let mut deb = b"!<arch>\n".to_vec();
        for (name, content) in [("debian-binary", &b"2.0"[..]), ("control.tar.gz", b"12345"), ("data.tar.gz", &data)] {
            deb.extend(format!("{name:<16}{:<32}{:<10}`\n", "0", content.len()).bytes());
            deb.extend(content);
            deb.extend(&b"\n"[..content.len() % 2]);
        }
        let dir = tempfile::tempdir().unwrap();
        let (file, files) = (dir.path().join("x"), dir.path().join("files"));
        fs::create_dir(&files).unwrap();
        fs::write(&file, &deb).unwrap();
        unpack(&file, "tool_1.0_amd64.deb", &files).unwrap();
        let found = find_binaries(&files, "tool", &[], &HOST).unwrap();
        assert_eq!((found[0].name.as_str(), found[0].path.to_str().unwrap()), ("tool", "usr/bin/tool"));
        fs::write(&file, &deb[..100]).unwrap();
        assert!(unpack(&file, "tool_1.0_amd64.deb", &files).is_err());
    }

    #[test]
    fn size_is_limited() {
        let read = |limit| io::copy(&mut Limited(&[0; 100][..], limit), &mut io::sink());
        assert_eq!(read(100).unwrap(), 100);
        assert!(read(99).is_err());
    }

    #[test]
    fn symlinks_leaving_the_package_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/bin/sh", dir.path().join("tool")).unwrap();
        assert!(find_binaries(dir.path(), "tool", &[], &HOST).is_err());
    }
}
