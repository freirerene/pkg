//! The machine we install for, and the many ways release files spell it.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    X86,
    Aarch64,
    Arm,
    Riscv64,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Libc {
    Gnu,
    Musl,
}

#[derive(Debug, Clone, Copy)]
pub struct Platform {
    pub arch: Arch,
    pub libc: Libc,
}

impl Platform {
    pub fn host() -> Self {
        let arch = match std::env::consts::ARCH {
            "x86_64" => Arch::X86_64,
            "x86" => Arch::X86,
            "aarch64" => Arch::Aarch64,
            "arm" => Arch::Arm,
            "riscv64" => Arch::Riscv64,
            _ => Arch::Other,
        };
        Platform { arch, libc: host_libc() }
    }

    /// Whether an ELF file with this `e_machine` can run here.
    pub fn runs_elf_machine(&self, machine: u16) -> bool {
        const EM_386: u16 = 3;
        const EM_ARM: u16 = 40;
        const EM_X86_64: u16 = 62;
        const EM_AARCH64: u16 = 183;
        const EM_RISCV: u16 = 243;
        match self.arch {
            Arch::X86_64 => matches!(machine, EM_X86_64 | EM_386),
            Arch::X86 => machine == EM_386,
            Arch::Aarch64 => machine == EM_AARCH64,
            Arch::Arm => machine == EM_ARM,
            Arch::Riscv64 => machine == EM_RISCV,
            Arch::Other => true,
        }
    }
}

/// Looks for glibc's dynamic loader: the libc `pkg` itself was built against says nothing about
/// the host when `pkg` is a static binary. Without it only musl builds have a chance to run,
/// which is true even for distributions that have neither in the usual place, like NixOS.
fn host_libc() -> Libc {
    let has_glibc = ["/lib", "/lib64"].iter().any(|dir| {
        Path::new(dir)
            .read_dir()
            .is_ok_and(|entries| entries.flatten().any(|e| e.file_name().to_string_lossy().starts_with("ld-linux")))
    });
    if has_glibc { Libc::Gnu } else { Libc::Musl }
}

/// What one token of a file name says about the platform.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hint {
    pub os: Option<Os>,
    pub arch: Option<Arch>,
    pub libc: Option<Libc>,
}

impl Hint {
    pub fn is_empty(&self) -> bool {
        *self == Hint::default()
    }
}

/// Splits a file name into lowercase alphanumeric tokens, keeping `x86_64` whole (as `amd64`).
pub fn tokenize(name: &str) -> Vec<String> {
    let name = name.to_lowercase().replace("x86_64", "amd64").replace("x86-64", "amd64");
    name.split(|c: char| !c.is_ascii_alphanumeric()).filter(|t| !t.is_empty()).map(str::to_string).collect()
}

/// Classifies a lowercase token as produced by [`tokenize`].
pub fn classify(token: &str) -> Hint {
    if let Some(arch) = parse_arch(token) {
        return Hint { arch: Some(arch), ..Hint::default() };
    }
    if token.starts_with("musllinux") {
        return Hint { os: Some(Os::Linux), libc: Some(Libc::Musl), ..Hint::default() };
    }
    if token.starts_with("manylinux") {
        return Hint { os: Some(Os::Linux), libc: Some(Libc::Gnu), ..Hint::default() };
    }
    if token.starts_with("musl") {
        return Hint { libc: Some(Libc::Musl), ..Hint::default() };
    }
    if matches!(token, "gnu" | "glibc" | "gnueabi" | "gnueabihf") {
        return Hint { libc: Some(Libc::Gnu), ..Hint::default() };
    }
    const SYSTEMS: &[(&str, Os)] = &[
        ("linux", Os::Linux),
        ("macos", Os::Other),
        ("darwin", Os::Other),
        ("osx", Os::Other),
        ("mac", Os::Other),
        ("apple", Os::Other),
        ("windows", Os::Other),
        ("win", Os::Other),
        ("msvc", Os::Other),
        ("mingw", Os::Other),
        ("freebsd", Os::Other),
        ("netbsd", Os::Other),
        ("openbsd", Os::Other),
        ("dragonfly", Os::Other),
        ("illumos", Os::Other),
        ("solaris", Os::Other),
        ("sunos", Os::Other),
        ("android", Os::Other),
        ("ios", Os::Other),
        ("wasi", Os::Other),
    ];
    for &(name, os) in SYSTEMS {
        let Some(rest) = token.strip_prefix(name) else { continue };
        // Either the plain name, one glued to an architecture ("linux64", "darwinarm64"),
        // or one glued to an OS version ("macos11").
        let arch = match rest {
            "" => None,
            "64" => Some(Arch::X86_64),
            "32" => Some(Arch::X86),
            _ => parse_arch(rest),
        };
        if rest.is_empty() || arch.is_some() || rest.bytes().all(|b| b.is_ascii_digit()) {
            return Hint { os: Some(os), arch, libc: None };
        }
    }
    Hint::default()
}

fn parse_arch(token: &str) -> Option<Arch> {
    Some(match token {
        "amd64" | "x64" | "64bit" => Arch::X86_64,
        "x86" | "i386" | "i486" | "i586" | "i686" | "386" | "x32" | "32bit" | "ia32" => Arch::X86,
        "aarch64" | "arm64" | "arm64v8" | "armv8" => Arch::Aarch64,
        "arm" | "armhf" | "armv6" | "armv6hf" | "armv6l" | "armv7" | "armv7l" | "armv7hf" => Arch::Arm,
        "riscv64" | "riscv64gc" => Arch::Riscv64,
        "arm32" | "armv5" | "armel" | "arm64e" | "loong64" | "loongarch64" | "s390x" | "ppc64" | "ppc64le"
        | "ppc64el" | "powerpc" | "powerpc64" | "powerpc64le" | "ppc" | "sparc64" | "riscv32" | "wasm" | "wasm32"
        | "wasm64" => Arch::Other,
        t if t.starts_with("mips") => Arch::Other,
        _ => return None,
    })
}

/// Cuts platform noise off an executable's file name: `jq-linux-amd64` -> `jq`.
/// Names without platform tokens (`clang-18`, `python3.12`) are returned unchanged.
pub fn strip_platform_suffix(name: &str) -> &str {
    let is_sep = |c: char| !c.is_ascii_alphanumeric();
    let (mut start, mut first_version) = (0, None);
    for token in name.split(is_sep) {
        let lower = token.to_lowercase();
        if start > 0 && !classify(&lower).is_empty() {
            return name[..first_version.unwrap_or(start)].trim_end_matches(is_sep);
        }
        // The version usually sits between the name and the platform; drop it along with it.
        if start > 0 && first_version.is_none() && is_version_token(&lower) {
            first_version = Some(start);
        }
        start += token.len() + 1;
    }
    name
}

pub fn is_version_token(token: &str) -> bool {
    let digits = token.strip_prefix('v').unwrap_or(token);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_tokens() {
        let h = |t| classify(t);
        assert_eq!(h("linux").os, Some(Os::Linux));
        assert_eq!((h("linux64").os, h("linux64").arch), (Some(Os::Linux), Some(Arch::X86_64)));
        assert_eq!(h("win64").os, Some(Os::Other));
        assert_eq!(h("macos11").os, Some(Os::Other));
        assert_eq!(h("gnueabihf").libc, Some(Libc::Gnu));
        for word in ["window", "winner", "machine", "ripgrep", "iostat", "linuxbrew", "v10"] {
            assert!(h(word).is_empty(), "{word} is not a platform token");
        }
    }

    #[test]
    fn strip_names() {
        for (input, want) in [
            ("jq-linux-amd64", "jq"),
            ("jq-linux64", "jq"),
            ("nvim-linux-x86_64.appimage", "nvim"),
            ("yt-dlp_linux", "yt-dlp"),
            ("rust-analyzer-x86_64-unknown-linux-gnu", "rust-analyzer"),
            ("tool-v1.2.3-linux-arm64", "tool"),
            ("python3.12", "python3.12"),
            ("clang-18", "clang-18"),
            ("rg", "rg"),
            ("linux-tool", "linux-tool"),
        ] {
            assert_eq!(strip_platform_suffix(input), want, "{input}");
        }
    }
}
