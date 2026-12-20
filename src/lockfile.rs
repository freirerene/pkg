//! Reading the dependencies of a program from its `Cargo.lock`.

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::Path,
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use toml::{Table, Value};

use crate::recipe::inside;

/// Where a dependency has its name from, as OSV calls it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ecosystem {
    #[default]
    #[serde(rename = "crates.io")]
    CratesIo,
    Go,
}

impl Ecosystem {
    pub fn name(self) -> &'static str {
        match self {
            Ecosystem::CratesIo => "crates.io",
            Ecosystem::Go => "Go",
        }
    }
}

/// Something that ends up in the program and that vulnerability databases could know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    pub name: String,
    pub version: String,
    /// Set if it comes from a git repository instead of crates.io.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default)]
    pub ecosystem: Ecosystem,
}

#[derive(Debug, Default)]
pub struct Dependencies {
    pub known: Vec<Dependency>,
    /// How many are from private registries. Their names are nobody's business.
    pub private: usize,
}

#[derive(Deserialize)]
struct Lockfile {
    #[serde(default)]
    package: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    source: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

/// Reads the `Cargo.lock` that applies to `dir`, a directory in the repository at `root`.
/// Returns `None` if there is none.
pub fn dependencies(root: &Path, dir: &Path) -> Result<Option<Dependencies>> {
    let root = root.canonicalize()?;
    let dir = dir.canonicalize()?;
    // In a workspace it is further up.
    let candidates = dir.ancestors().take_while(|d| d.starts_with(&root));
    let Some(path) = candidates.into_iter().find_map(|d| inside(&root, &d.join("Cargo.lock"))) else {
        return Ok(None);
    };
    let lockfile = toml::from_str(&fs::read_to_string(path)?).context("cannot read Cargo.lock")?;
    let mut only_dev = HashMap::new();
    collect_only_dev(&root, &workspace_renames(&root), &mut only_dev)?;
    Ok(Some(select(&lockfile, &only_dev)))
}

/// Picks what the program is built from. The lock file also has what only its tests need, which
/// takes the manifests to tell apart.
fn select(lockfile: &Lockfile, only_dev: &HashMap<String, BTreeSet<String>>) -> Dependencies {
    let packages = &lockfile.package;
    let mut pending: Vec<usize> = (0..packages.len()).filter(|&i| packages[i].source.is_none()).collect();
    let mut needed: BTreeSet<usize> = pending.iter().copied().collect();
    while let Some(i) = pending.pop() {
        let package = &packages[i];
        let skipped = only_dev.get(&package.name).filter(|_| package.source.is_none());
        for dependency in &package.dependencies {
            // "name", "name version" or "name version (source)", as much as it takes to be clear.
            let mut words = dependency.split(' ');
            let name = words.next().unwrap_or_default();
            let version = words.next();
            let source = words.next().map(|s| s.trim_matches(['(', ')']));
            if skipped.is_some_and(|s| s.contains(name)) {
                continue;
            }
            for (j, candidate) in packages.iter().enumerate() {
                let is_it = candidate.name == name
                    && version.is_none_or(|v| v == candidate.version)
                    && source.is_none_or(|s| candidate.source.as_deref().is_some_and(|c| c.starts_with(s)));
                if is_it && needed.insert(j) {
                    pending.push(j);
                }
            }
        }
    }

    let mut result = Dependencies::default();
    for package in needed.into_iter().map(|i| &packages[i]) {
        let Some(source) = &package.source else { continue };
        let commit = source.strip_prefix("git+").and_then(|s| s.rsplit_once('#')).map(|(_, c)| c.to_string());
        let is_public = ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]
            .contains(&source.as_str());
        if is_public || commit.is_some() {
            let (name, version) = (package.name.clone(), package.version.clone());
            result.known.push(Dependency { name, version, commit, ecosystem: Ecosystem::CratesIo });
        } else {
            result.private += 1;
        }
    }
    result
}

/// Finds out for all packages in the repository which dependencies are only for development.
fn collect_only_dev(
    dir: &Path,
    renames: &HashMap<String, String>,
    found: &mut HashMap<String, BTreeSet<String>>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() && entry.file_name() != ".git" && entry.file_name() != "target" {
            collect_only_dev(&entry.path(), renames, found)?;
        } else if kind.is_file() && entry.file_name() == "Cargo.toml" {
            // Broken ones are for tests. At worst, this misses that something is not needed.
            let Some(manifest) = fs::read_to_string(entry.path()).ok().and_then(|t| t.parse::<Table>().ok()) else {
                continue;
            };
            let name = manifest.get("package").and_then(|p| p.get("name")).and_then(Value::as_str);
            if let Some(name) = name {
                let names = only_dev(&manifest, renames);
                // There can be several of the same name, also for tests.
                found.entry(name.into()).and_modify(|known| known.retain(|n| names.contains(n))).or_insert(names);
            }
        }
    }
    Ok(())
}

fn only_dev(manifest: &Table, renames: &HashMap<String, String>) -> BTreeSet<String> {
    let platforms = manifest.get("target").and_then(Value::as_table).into_iter().flat_map(Table::values);
    let tables: Vec<&Table> = std::iter::once(manifest).chain(platforms.filter_map(Value::as_table)).collect();
    let names = |sections: &[&str]| -> BTreeSet<String> {
        let sections = tables.iter().flat_map(|t| sections.iter().filter_map(|s| t.get(*s)?.as_table()));
        sections.flatten().map(|(key, value)| real_name(key, value, renames)).collect()
    };
    let needed = names(&["dependencies", "build-dependencies", "build_dependencies"]);
    &names(&["dev-dependencies", "dev_dependencies"]) - &needed
}

/// The name of the package that a manifest may call something else.
fn real_name(key: &str, value: &Value, renames: &HashMap<String, String>) -> String {
    let inherited = value.get("workspace").and_then(Value::as_bool) == Some(true);
    let name =
        if inherited { renames.get(key).map(String::as_str) } else { value.get("package").and_then(Value::as_str) };
    name.unwrap_or(key).to_string()
}

fn workspace_renames(root: &Path) -> HashMap<String, String> {
    let manifest = inside(root, Path::new("Cargo.toml")).and_then(|p| fs::read_to_string(p).ok());
    let manifest = manifest.and_then(|t| t.parse::<Table>().ok()).unwrap_or_default();
    let shared = manifest.get("workspace").and_then(|w| w.get("dependencies")).and_then(Value::as_table);
    let renamed = shared.into_iter().flatten();
    renamed.filter_map(|(key, value)| Some((key.clone(), value.get("package")?.as_str()?.to_string()))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    fn package(name: &str, version: &str, source: &str, dependencies: &str) -> String {
        let source = if source.is_empty() { String::new() } else { format!("source = '{source}'\n") };
        format!("[[package]]\nname = '{name}'\nversion = '{version}'\n{source}dependencies = [{dependencies}]\n")
    }

    #[test]
    fn finds_what_the_program_is_built_from() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        assert!(dependencies(dir.path(), dir.path()).unwrap().is_none());

        write(
            "Cargo.toml",
            "[workspace]\nmembers = ['app']\n[workspace.dependencies]\nt = { package = 'tester', version = '1' }",
        );
        write(
            "app/Cargo.toml",
            "[package]\nname = 'app'\n[dependencies]\nboth = '1'\n[target.'cfg(unix)'.dependencies]\nunixy = '1'\n\
             [dev-dependencies]\nboth = '1'\nunixy = '1'\nt.workspace = true\nmock = { package = 'mocker', version = '1' }",
        );
        write("tests/broken/Cargo.toml", "not a manifest");
        let lock = [
            package("app", "0.1.0", "", "'both 2.0.0', 'unixy', 'tester', 'mocker', 'forked', 'secret'"),
            package("both", "1.0.0", CRATES_IO, ""),
            package("both", "2.0.0", CRATES_IO, "'deep'"),
            package("deep", "1.0.0", CRATES_IO, ""),
            package("unixy", "1.0.0", CRATES_IO, ""),
            package("tester", "1.0.0", CRATES_IO, "'both 1.0.0', 'deep'"),
            package("mocker", "1.0.0", CRATES_IO, ""),
            package("forked", "1.0.0", "git+https://example.com/forked?branch=x#abcdef", ""),
            package("secret", "1.0.0", "registry+https://example.com/index", ""),
        ];
        write("Cargo.lock", &lock.concat());

        let found = dependencies(dir.path(), &dir.path().join("app")).unwrap().unwrap();
        let names: Vec<_> = found.known.iter().map(|d| format!("{} {}", d.name, d.version)).collect();
        assert_eq!(names, ["both 2.0.0", "deep 1.0.0", "unixy 1.0.0", "forked 1.0.0"]);
        assert_eq!(found.known[3].commit.as_deref(), Some("abcdef"));
        assert_eq!(found.private, 1);
    }
}
