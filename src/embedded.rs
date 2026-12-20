//! Reading from an executable what it was built from.
//!
//! Go always puts a list of modules into programs. For Rust, `cargo auditable` does, which some
//! projects and distributions use.

use std::{io::Read, path::Path};

use serde::Deserialize;

use crate::{
    elf::Image,
    extract::Binary,
    lockfile::{Dependencies, Dependency, Ecosystem},
};

/// Collects the dependencies of some executables below `files`.
///
/// `is_public` says whether everybody can see what the project is made of. If not, modules that
/// could be private are only counted.
pub fn dependencies(files: &Path, binaries: &[Binary], is_public: bool) -> Dependencies {
    let mut all = Dependencies::default();
    for binary in binaries {
        let Some(image) = Image::open(&files.join(&binary.path)) else { continue };
        let go = image.section(".go.buildinfo").and_then(|s| Some(from_go(&go_modules(&s)?, is_public)));
        let Some(found) = go.or_else(|| from_cargo(&image.section(".dep-v0")?)) else { continue };
        all.known.extend(found.known);
        all.private = all.private.max(found.private);
    }
    all.known.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    all.known.dedup();
    all
}

/// Finds the list of modules, see `debug/buildinfo` in Go's standard library.
fn go_modules(section: &[u8]) -> Option<String> {
    const MAGIC: &[u8] = b"\xff Go buildinf:";
    const HEADER: usize = 32;
    const IS_INLINE: u8 = 2;
    // Before Go 1.18, there were pointers instead.
    if !section.starts_with(MAGIC) || section.get(15)? & IS_INLINE == 0 {
        return None;
    }
    let mut rest = section.get(HEADER..)?;
    let mut next = || {
        let mut length = 0;
        for shift in (0..35).step_by(7) {
            let (&byte, tail) = rest.split_first()?;
            rest = tail;
            length |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let text = rest.get(..length)?;
        rest = &rest[length..];
        Some(text)
    };
    let _version = next()?;
    // There are 16 bytes before and after it, for finding it in memory.
    let modules = next()?;
    Some(String::from_utf8_lossy(modules.get(16..modules.len().checked_sub(16)?)?).into_owned())
}

fn from_go(text: &str, is_public: bool) -> Dependencies {
    // Whoever has private modules tends to have them in places of their own.
    const PUBLIC: [&str; 12] = [
        "github.com",
        "gitlab.com",
        "codeberg.org",
        "golang.org",
        "google.golang.org",
        "cloud.google.com",
        "gopkg.in",
        "go.uber.org",
        "go.opentelemetry.io",
        "k8s.io",
        "sigs.k8s.io",
        "modernc.org",
    ];
    let owner = |path: &str| path.split('/').take(2).collect::<Vec<_>>().join("/");
    let mut own = None;
    let mut modules = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        match (fields.next(), fields.next(), fields.next()) {
            (Some("mod"), Some(path), _) => own = Some(owner(path)),
            (Some("dep"), Some(path), Some(version)) => modules.push((path, version)),
            // This is what was used instead of the one before.
            (Some("=>"), Some(path), Some(version)) => {
                modules.pop();
                modules.push((path, version));
            }
            _ => {}
        }
    }
    let mut result = Dependencies::default();
    for (path, version) in modules {
        // Replacements can be directories, and those have none.
        let Some(version) = version.strip_prefix('v') else { continue };
        let host = path.split('/').next().unwrap_or_default();
        if is_public || PUBLIC.contains(&host) && own.as_ref() != Some(&owner(path)) {
            let (name, version) = (path.to_string(), version.to_string());
            result.known.push(Dependency { name, version, commit: None, ecosystem: Ecosystem::Go });
        } else {
            result.private += 1;
        }
    }
    result
}

/// Reads the list of `cargo auditable`, see <https://github.com/rust-secure-code/cargo-auditable>.
fn from_cargo(section: &[u8]) -> Option<Dependencies> {
    #[derive(Deserialize)]
    struct List {
        packages: Vec<Package>,
    }
    #[derive(Deserialize)]
    struct Package {
        name: String,
        version: String,
        source: String,
        #[serde(default)]
        kind: Option<String>,
    }
    const MAX: u64 = 8 << 20;
    let list: List = serde_json::from_reader(flate2::read::ZlibDecoder::new(section).take(MAX)).ok()?;
    let used = list.packages.into_iter().filter(|p| p.source == "crates.io" && p.kind.as_deref() != Some("build"));
    let known = used.map(|Package { name, version, .. }| Dependency {
        name,
        version,
        commit: None,
        ecosystem: Ecosystem::CratesIo,
    });
    Some(Dependencies { known: known.collect(), private: 0 })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn names(found: &Dependencies) -> Vec<String> {
        found.known.iter().map(|d| format!("{} {}", d.name, d.version)).collect()
    }

    #[test]
    fn modules_in_go_programs() {
        let list = "path\tgithub.com/me/app/cmd\nmod\tgithub.com/me/app\t(devel)\t\n\
                    dep\tgithub.com/me/lib\tv1.0.0\th1:x=\ndep\tgolang.org/x/net\tv0.17.0\th1:x=\n\
                    dep\texample.com/a\tv1.0.0\n=>\tgithub.com/fork/a\tv1.0.1\th1:x=\n\
                    dep\tgit.corp.example/b\tv2.0.0\th1:x=\ndep\tgithub.com/x/local\tv1.0.0\n=>\t./local\t\n";
        let list = format!("{0}{list}{0}", "x".repeat(16));
        let mut section = b"\xff Go buildinf:\x08\x02".to_vec();
        section.resize(32, 0);
        section.extend(b"\x08go1.26.1");
        section.extend([(list.len() & 0x7f) as u8 | 0x80, (list.len() >> 7) as u8]);
        section.extend(list.bytes());

        let text = go_modules(&section).unwrap();
        let all = from_go(&text, true);
        let expected = [
            "github.com/me/lib 1.0.0",
            "golang.org/x/net 0.17.0",
            "github.com/fork/a 1.0.1",
            "git.corp.example/b 2.0.0",
        ];
        assert_eq!((names(&all), all.private), (expected.map(String::from).to_vec(), 0));
        let some = from_go(&text, false);
        assert_eq!((names(&some), some.private), (expected[1..3].iter().map(|s| s.to_string()).collect(), 2));
        for length in 0..section.len() {
            assert!(go_modules(&section[..length]).is_none());
        }
    }

    #[test]
    fn crates_in_rust_programs() {
        let list = r#"{"packages":[{"name":"a","version":"1.0.0","source":"crates.io"},
            {"name":"b","version":"1.0.0","source":"crates.io","kind":"build"},
            {"name":"me","version":"0.1.0","source":"local","root":true}]}"#;
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
        encoder.write_all(list.as_bytes()).unwrap();
        assert_eq!(names(&from_cargo(&encoder.finish().unwrap()).unwrap()), ["a 1.0.0"]);
        assert!(from_cargo(b"nonsense").is_none());
    }
}
