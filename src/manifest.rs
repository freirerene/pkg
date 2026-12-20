//! Remembering what the files of a build were, to notice when something changes them.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::Path,
};

use anyhow::Result;
use sha2::{Digest, Sha256};

use crate::{
    desktop,
    forge::{hex, read_in_parts},
};

/// SHA-256 by path, or where it leads for a symlink.
pub type Manifest = BTreeMap<String, String>;

pub fn create(dir: &Path) -> Result<Manifest> {
    let mut paths = Vec::new();
    desktop::walk(dir, &mut |path| paths.push(path.to_path_buf()))?;
    let entry = |path: &Path| {
        let name = path.strip_prefix(dir)?.to_string_lossy().into_owned();
        Ok((name, describe(path)?))
    };
    paths.iter().map(|p| entry(p)).collect()
}

fn describe(path: &Path) -> Result<String> {
    if let Ok(target) = fs::read_link(path) {
        return Ok(format!("-> {}", target.display()));
    }
    let mut hasher = Sha256::new();
    read_in_parts(&mut File::open(path)?, |bytes| hasher.update(bytes))?;
    Ok(hex(&hasher.finalize()))
}

/// Files that are no longer what they were. New ones are fine, as some programs keep caches next
/// to themselves.
pub fn changes(dir: &Path, manifest: &Manifest) -> Vec<String> {
    let is_same = |name: &str, expected: &str| describe(&dir.join(name)).is_ok_and(|actual| actual == expected);
    manifest.iter().filter(|(name, expected)| !is_same(name, expected)).map(|(name, _)| name.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_changes() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        for name in ["a", "sub/b", "c"] {
            write(name, name);
        }
        std::os::unix::fs::symlink("a", dir.path().join("link")).unwrap();
        let manifest = create(dir.path()).unwrap();
        write("new", "");
        assert!(manifest.len() == 4 && changes(dir.path(), &manifest).is_empty());
        write("sub/b", "other");
        fs::remove_file(dir.path().join("c")).unwrap();
        fs::remove_file(dir.path().join("link")).unwrap();
        write("link", "a");
        assert_eq!(changes(dir.path(), &manifest), ["c", "link", "sub/b"]);
    }
}
