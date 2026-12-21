//! Noticing when the system changes under installed packages, as when the distribution updates
//! or removes a library that they use. It rebuilds its own packages for that, but not ours.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use anyhow::Result;

use crate::{
    elf::Loader,
    links,
    store::{Receipt, Scope, Source, Store},
};

/// The list of libraries that glibc keeps, which changes whenever those of the system do.
const CACHE: &str = "/etc/ld.so.cache";

/// What keeps an installed package from working as far as libraries go, if anything, and the
/// libraries from outside of the store that it loads.
pub fn examine(receipt: &Receipt, store: &Store) -> Result<(Option<String>, BTreeSet<PathBuf>)> {
    let files = store.files_dir(&receipt.origin, &receipt.build);
    if !files.is_dir() {
        return Ok((Some(format!("{} is missing", files.display())), BTreeSet::new()));
    }
    let outside = |path: &PathBuf| !path.starts_with(store.root());
    if matches!(receipt.source, Source::Build { .. }) {
        let links = links::inspect(&files, store.root())?;
        return Ok((links.problem(), links.loaded.iter().filter(|p| outside(p)).cloned().collect()));
    }
    // Releases may come with extras that have never worked here, so only the commands count.
    let loader = Loader::new();
    let commands: Vec<PathBuf> = receipt.binaries.iter().map(|b| files.join(&b.path)).collect();
    let problem = commands.iter().find_map(|c| loader.obstacle(c));
    let loaded = commands.iter().flat_map(|c| loader.libraries(c)).filter_map(|(_, path)| path);
    Ok((problem, loaded.filter(outside).collect()))
}

/// Warns about packages that no longer work, for example because the distribution has replaced
/// a library that they use with a version of another name. Looks into that only if anything that
/// they use has changed since they last all worked, or if the command has `changed` the store.
pub fn notice(scope: Scope, changed: bool, quiet: bool) -> Result<()> {
    let store = Store::open(scope)?;
    if !store.root().join("packages").is_dir() {
        return Ok(());
    }
    let saved = store.system_state()?;
    if !changed && saved.as_ref().is_some_and(|saved| *saved == state(saved.keys().cloned())) {
        return Ok(());
    }
    let mut broken = Vec::new();
    let mut used = BTreeSet::from([PathBuf::from(CACHE)]);
    for receipt in store.list()? {
        let (problem, loaded) = examine(&receipt, &store)?;
        used.extend(loaded);
        broken.extend(problem.map(|p| (receipt, p)));
    }
    // Until it is solved, it keeps coming up.
    if broken.is_empty() {
        return store.record_system_state(&state(used));
    }
    if !quiet {
        eprintln!("warning: these packages no longer work, probably because the system has changed:");
        for (receipt, problem) in &broken {
            eprintln!("  {}: {problem}", receipt.origin);
        }
        let system = if scope == Scope::System { " --system" } else { "" };
        if broken.iter().all(|(r, _)| matches!(r.source, Source::Build { .. })) {
            eprintln!("to build them again, run: pkg update{system}");
        } else {
            eprintln!("to see what to do, run: pkg check{system}");
        }
    }
    Ok(())
}

/// The files as they are now: when they were last changed, which file it is, and its size.
fn state(paths: impl IntoIterator<Item = PathBuf>) -> BTreeMap<PathBuf, String> {
    // Anything else cannot be written down.
    let paths = paths.into_iter().filter(|p| p.to_str().is_some());
    paths.map(|path| (path.clone(), fingerprint(&path))).collect()
}

fn fingerprint(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(m) => format!("{}.{:09} {} {}", m.mtime(), m.mtime_nsec(), m.ino(), m.len()),
        Err(_) => "gone".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("libx.so.1");
        fs::write(&file, "one").unwrap();
        let before = state([file.clone()]);
        assert_eq!(before, state(before.keys().cloned()));
        // As a package manager does it: a new file in its place.
        let new = dir.path().join("new");
        fs::write(&new, "two").unwrap();
        fs::rename(&new, &file).unwrap();
        assert_ne!(before, state(before.keys().cloned()));
        fs::remove_file(&file).unwrap();
        assert_eq!(state(before.keys().cloned())[&file], "gone");
    }
}
