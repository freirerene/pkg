//! Checking that installed files find the libraries they need, and the right ones.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::Result;

use crate::elf::Loader;

#[derive(Debug, Default, PartialEq)]
pub struct Links {
    /// Libraries that are nowhere to be found.
    pub missing: BTreeSet<String>,
    /// Libraries of which a program loads two versions, which makes it crash sooner or later.
    pub clashes: BTreeSet<Clash>,
    /// Every library that gets loaded.
    pub loaded: BTreeSet<PathBuf>,
    /// Libraries from outside of the store that the files ask for themselves.
    pub outside: BTreeSet<PathBuf>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Clash {
    pub versions: [PathBuf; 2],
    /// Libraries from outside of the store that bring in one of them.
    pub through: Vec<String>,
    /// Libraries in the store that bring in the version from outside of it, if the other one is
    /// ours. They were built with what the system has.
    pub brought_by: Vec<PathBuf>,
}

/// Looks at all files below `dir`. `store` is where our own packages are.
pub fn inspect(dir: &Path, store: &Path) -> Result<Links> {
    let mut files = Vec::new();
    collect(dir, &mut files)?;
    let names: BTreeSet<String> = files.iter().map(|f| file_name(f)).collect();
    let mut links = Links::default();
    let loader = Loader::new();
    for file in &files {
        let libraries = loader.libraries(file);
        links.loaded.extend(libraries.iter().filter_map(|(_, path)| path.clone()));
        links.outside.extend(loader.needed(file).into_iter().filter(|p| !p.starts_with(store)));
        for (name, path) in &libraries {
            // Plugins rely on the program that loads them to have loaded the rest of the package.
            if path.is_none() && !names.contains(name) {
                links.missing.insert(name.clone());
            }
        }
        let mut by_stem: BTreeMap<&str, &(String, Option<PathBuf>)> = BTreeMap::new();
        for library in &libraries {
            let Some(other) = by_stem.insert(stem(&library.0), library) else { continue };
            if other.0 == library.0 {
                continue;
            }
            let (Some(a), Some(b)) = (&other.1, &library.1) else { continue };
            let outside = libraries.iter().filter_map(|(n, p)| Some((n, p.as_ref()?)));
            let outside = outside.filter(|(n, p)| !p.starts_with(store) && **n != other.0 && **n != library.0);
            let brings = |path: &Path| loader.libraries(path).iter().any(|(n, _)| *n == other.0 || *n == library.0);
            let through = outside.filter(|(_, p)| brings(p)).map(|(n, _)| stem(n).to_string()).collect();
            let brought_by = match [a, b].map(|p| p.starts_with(store)) {
                [true, false] => brought_by(&libraries, &library.0, store, &loader),
                [false, true] => brought_by(&libraries, &other.0, store, &loader),
                _ => Vec::new(),
            };
            links.clashes.insert(Clash { versions: [a.clone(), b.clone()], through, brought_by });
        }
    }
    Ok(links)
}

/// The libraries in the store among those loaded that load the library `copy` from outside of the
/// store when they are on their own. Others may only get that because something else loaded it.
fn brought_by(libraries: &[(String, Option<PathBuf>)], copy: &str, store: &Path, loader: &Loader) -> Vec<PathBuf> {
    let ours = libraries.iter().filter_map(|(_, p)| p.as_deref()).filter(|p| p.starts_with(store));
    let loads_copy = |path: &Path| {
        let found = loader.libraries(path);
        found.iter().any(|(n, p)| n == copy && p.as_ref().is_some_and(|p| !p.starts_with(store)))
    };
    ours.filter(|p| loads_copy(p)).map(Path::to_path_buf).collect()
}

impl Links {
    /// Describes the first problem, if there is any.
    pub fn problem(&self) -> Option<String> {
        if let Some(name) = self.missing.first() {
            return Some(format!("it needs the library {name}, which is not installed"));
        }
        self.clashes.first().map(|clash| {
            let [a, b] = &clash.versions;
            let through = match &clash.through[..] {
                [] => String::new(),
                names => format!(", the latter through {}", names.join(", ")),
            };
            format!("it would load two versions of the same library, {} and {}{through}", a.display(), b.display())
        })
    }
}

/// `libfoo` for `libfoo.so.1.2`.
pub fn stem(name: &str) -> &str {
    name.split(".so").next().unwrap_or(name)
}

fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(&entry.path(), files)?;
        } else if kind.is_file() {
            files.push(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems() {
        let mut links = Links::default();
        assert_eq!(links.problem(), None);
        let versions = ["/store/libx.so.2".into(), "/usr/lib64/libx.so.1".into()];
        links.clashes.insert(Clash { versions, through: vec!["liby".into()], brought_by: Vec::new() });
        assert!(links.problem().unwrap().contains("/usr/lib64/libx.so.1, the latter through liby"));
        links.missing.insert("libz.so.1".into());
        assert!(links.problem().unwrap().contains("the library libz.so.1"));
        assert_eq!((stem("libfoo.so.1.2"), stem("libfoo-2.0.so.0")), ("libfoo", "libfoo-2.0"));
    }

    #[test]
    fn healthy_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::copy(std::env::current_exe().unwrap(), dir.path().join("x")).unwrap();
        fs::write(dir.path().join("y"), "text").unwrap();
        let links = inspect(dir.path(), Path::new("/store")).unwrap();
        assert!(links.missing.is_empty() && links.clashes.is_empty() && links.problem().is_none());
        assert!(links.loaded.iter().any(|p| p.to_string_lossy().contains("libc.so")), "{:?}", links.loaded);
    }
}
