//! Finding out whether an executable can start on this distribution.

use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::Result;

use crate::version::Version;

/// Returns why `file` would not start here, e.g. because it needs a newer glibc, or `None` if
/// there is no known obstacle. Static executables and scripts have none.
pub fn obstacle(file: &Path) -> Result<Option<String>> {
    let Some(loader) = interpreter(file)? else { return Ok(None) };
    if !loader.exists() {
        return Ok(Some(format!("it needs {}, which this system does not have", loader.display())));
    }
    // The path comes out of the file, so make sure that it really is the system's loader.
    let is_loader = loader.file_name().is_some_and(|n| n.to_string_lossy().starts_with("ld-"));
    if !is_loader || !["/lib", "/lib64", "/usr"].iter().any(|dir| loader.starts_with(dir)) {
        return Ok(None);
    }
    // Resolves all libraries, like ldd, without running any of the program's code.
    let Ok(output) = Command::new(&loader).arg("--list").arg(file).env("LC_ALL", "C").output() else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&[output.stderr, output.stdout].concat()).into_owned();
    Ok(missing_dependency(&text, output.status.success()))
}

/// Interprets the output of `ld.so --list` from glibc or musl.
fn missing_dependency(text: &str, success: bool) -> Option<String> {
    // glibc: "./fd: /lib64/libc.so.6: version `GLIBC_2.39' not found (required by ./fd)", for
    // every version that is missing. Only the newest one is of interest.
    let versions = text.lines().filter_map(|l| Some(l.split_once("version `")?.1.split_once("' not found")?.0));
    if let Some(version) = versions.max_by_key(|v| Version::from_tag(v)) {
        return Some(format!("it needs {version}, and this system's version is older"));
    }
    for line in text.lines().map(str::trim) {
        // glibc: "libssl.so.1.1 => not found"
        if let Some(library) = line.strip_suffix(" => not found") {
            return Some(format!("it needs the library {library}, which is not installed"));
        }
        // musl: "Error loading shared library libssl.so.1.1: No such file or directory (needed by ./fd)"
        if let Some((_, rest)) = line.split_once("Error loading shared library ") {
            let library = rest.split(':').next().unwrap_or(rest);
            return Some(format!("it needs the library {library}, which is not installed"));
        }
    }
    (!success).then(|| format!("the system's loader rejects it: {}", text.lines().next().unwrap_or("no reason given")))
}

/// Reads the dynamic loader an ELF file asks for (`PT_INTERP`). `None` if it is static, or not
/// a little-endian ELF file at all.
fn interpreter(file: &Path) -> Result<Option<PathBuf>> {
    let mut file = File::open(file)?;
    let mut header = Vec::new();
    file.by_ref().take(64).read_to_end(&mut header)?;
    let is_64 = match header[..] {
        [0x7f, b'E', b'L', b'F', 2, 1, ..] if header.len() == 64 => true,
        [0x7f, b'E', b'L', b'F', 1, 1, ..] if header.len() >= 52 => false,
        _ => return Ok(None),
    };
    let (table, entry_size, count) = if is_64 {
        (uint(&header, 32, 8), uint(&header, 54, 2), uint(&header, 56, 2))
    } else {
        (uint(&header, 28, 4), uint(&header, 42, 2), uint(&header, 44, 2))
    };
    if entry_size < if is_64 { 56 } else { 32 } {
        return Ok(None);
    }
    let mut entries = Vec::new();
    file.seek(SeekFrom::Start(table))?;
    file.by_ref().take(entry_size * count).read_to_end(&mut entries)?;

    const PT_INTERP: u64 = 3;
    const PATH_MAX: u64 = 4096;
    let mut entries = entries.chunks_exact(entry_size as usize);
    let Some(entry) = entries.find(|e| uint(e, 0, 4) == PT_INTERP) else { return Ok(None) };
    let (offset, size) =
        if is_64 { (uint(entry, 8, 8), uint(entry, 32, 8)) } else { (uint(entry, 4, 4), uint(entry, 16, 4)) };
    let mut path = Vec::new();
    file.seek(SeekFrom::Start(offset))?;
    file.by_ref().take(size.min(PATH_MAX)).read_to_end(&mut path)?;
    path.truncate(path.iter().position(|&b| b == 0).unwrap_or(path.len()));
    Ok(Some(OsString::from_vec(path).into()))
}

fn uint(bytes: &[u8], at: usize, len: usize) -> u64 {
    bytes[at..at + len].iter().rev().fold(0, |n, &b| n << 8 | u64::from(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_output() {
        let glibc = "./fd: /lib64/libc.so.6: version `GLIBC_2.4' not found (required by ./fd)\n\
                     ./fd: /lib64/libc.so.6: version `GLIBC_2.39' not found (required by ./fd)\n\
                     ./fd: /lib64/libc.so.6: version `GLIBC_2.32' not found (required by ./fd)\n";
        assert!(missing_dependency(glibc, false).unwrap().contains("GLIBC_2.39"));
        let library = "\tlinux-vdso.so.1 (0x00007)\n\tlibssl.so.1.1 => not found\n";
        assert!(missing_dependency(library, true).unwrap().contains("library libssl.so.1.1,"));
        let musl = "Error loading shared library libz.so.1: No such file or directory (needed by ./fd)\n";
        assert!(missing_dependency(musl, false).unwrap().contains("library libz.so.1,"));
        assert_eq!(missing_dependency("\tlibc.so.6 => /lib64/libc.so.6 (0x00007)\n", true), None);
        assert!(missing_dependency("", false).is_some());
    }

    #[test]
    fn own_executable_has_no_obstacle() {
        assert_eq!(obstacle(&std::env::current_exe().unwrap()).unwrap(), None);
    }

    #[test]
    fn garbage_is_tolerated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x");
        let mut bytes = b"\x7fELF\x02\x01".to_vec();
        for len in [6, 64, 200] {
            bytes.resize(len, 0xff);
            std::fs::write(&path, &bytes).unwrap();
            let _ = obstacle(&path);
        }
    }
}
