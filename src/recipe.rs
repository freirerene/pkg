//! How to build a project, where the defaults will not do: its `pkg.toml`, and the user's wishes.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::needs::Need;

const FILE_NAME: &str = "pkg.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum System {
    Cargo,
    Go,
    CMake,
    Meson,
    Autotools,
    Make,
    /// Nothing to build, the files get installed as they are.
    Files,
}

/// The `[build]` section of a `pkg.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Recipe {
    /// Detected if not given.
    pub system: Option<System>,
    /// Where to build, if not at the top of the repository.
    pub directory: Option<PathBuf>,
    /// Arguments for the step that configures the build.
    pub options: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Shell commands to run instead of a known build system. They have to install to
    /// `$DESTDIR$PREFIX`.
    pub commands: Vec<String>,
    /// What has to be there: repositories, as given to install, and `pkgconfig(name) >= 1.2`,
    /// `cmake(name)`, `header(name.h)`, `library(name)` or `program(name)`.
    pub dependencies: Vec<String>,
    /// Programs that it calls when it runs, by name.
    pub runtime: Vec<String>,
    /// The executables to install, unless the user asks for others.
    pub bin: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeFile {
    #[serde(default)]
    build: Recipe,
}

/// What the user wants to be different. Remembered for updates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choices {
    /// Replaces the project's own recipe.
    #[serde(default)]
    recipe: Option<Recipe>,
    /// In addition to those in the recipe.
    #[serde(default)]
    options: Vec<String>,
}

impl Choices {
    pub fn new(recipe: Option<&Path>, options: &[String]) -> Result<Self> {
        let read = |path: &Path| {
            let text = fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
            parse(&text).with_context(|| format!("{} is not a valid recipe", path.display()))
        };
        Ok(Choices { recipe: recipe.map(read).transpose()?, options: options.to_vec() })
    }

    /// Settles how to build the project in `source`.
    pub fn resolve(&self, source: &Path) -> Result<Recipe> {
        let mut recipe = match (&self.recipe, inside(source, Path::new(FILE_NAME))) {
            (Some(recipe), _) => recipe.clone(),
            (None, Some(path)) => parse(&fs::read_to_string(path)?)
                .with_context(|| format!("the project's {FILE_NAME} is not valid; use --recipe to replace it"))?,
            (None, None) => Recipe::default(),
        };
        recipe.options.extend(self.options.iter().cloned());
        if !recipe.commands.is_empty() && recipe.system.is_some() {
            bail!("the recipe has both a system and commands");
        }
        if !recipe.options.is_empty() && (!recipe.commands.is_empty() || recipe.system == Some(System::Files)) {
            bail!("there is no build system to pass options to");
        }
        check_programs(&recipe.runtime)?;
        recipe.build_dir(source)?;
        Ok(recipe)
    }
}

/// Makes sure that these can be names of programs.
pub fn check_programs(names: &[String]) -> Result<()> {
    match names.iter().find(|n| !Need::program(n).is_plausible()) {
        Some(name) => bail!("'{name}' is not the name of a program, such as Xwayland"),
        None => Ok(()),
    }
}

impl Recipe {
    pub fn build_dir(&self, source: &Path) -> Result<PathBuf> {
        let dir = self.directory.as_deref().unwrap_or(Path::new("."));
        inside(source, dir)
            .filter(|d| d.is_dir())
            .with_context(|| format!("the repository has no directory '{}'", dir.display()))
    }
}

fn parse(text: &str) -> Result<Recipe> {
    Ok(toml::from_str::<RecipeFile>(text)?.build)
}

/// Finds a file in a directory, unless it is a symlink to somewhere else.
pub fn inside(dir: &Path, path: &Path) -> Option<PathBuf> {
    let dir = dir.canonicalize().ok()?;
    dir.join(path).canonicalize().ok().filter(|p| p.starts_with(&dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(own: &str, user: Option<&str>, options: &[&str]) -> Result<Recipe> {
        let dir = tempfile::tempdir()?;
        fs::create_dir_all(dir.path().join("sub"))?;
        std::os::unix::fs::symlink("/etc", dir.path().join("outside"))?;
        fs::write(dir.path().join(FILE_NAME), own)?;
        let options = options.iter().map(|o| o.to_string()).collect();
        Choices { recipe: user.map(parse).transpose()?, options }.resolve(dir.path())
    }

    #[test]
    fn users_have_the_last_word() {
        let own = "[build]\nsystem = 'cmake'\noptions = ['-DA=1']\nenv = { CC = 'clang' }\n";
        let recipe = resolve(own, None, &["-DA=2"]).unwrap();
        assert_eq!((recipe.system, recipe.env["CC"].as_str()), (Some(System::CMake), "clang"));
        assert_eq!(recipe.options, ["-DA=1", "-DA=2"]);
        assert_eq!(resolve(own, Some("[build]\ndirectory = 'sub'\n"), &[]).unwrap().options, [""; 0]);
        // Even if the file is something else entirely.
        assert_eq!(resolve("[other]\n", Some(""), &[]).unwrap(), Recipe::default());
    }

    #[test]
    fn mistakes_are_reported() {
        for (text, expected) in [
            ("[build]\noption = ['x']", "unknown field `option`"),
            ("[build]\nsystem = 'bazel'", "unknown variant `bazel`"),
            ("[build]\nsystem = 'make'\ncommands = ['x']", "both a system and commands"),
            ("[build]\noptions = ['x']\ncommands = ['x']", "no build system to pass options to"),
            ("[build]\nruntime = ['a/b']", "'a/b' is not the name of a program"),
            ("[build]\ndirectory = 'nope'", "no directory 'nope'"),
            ("[build]\ndirectory = '..'", "no directory '..'"),
            ("[build]\ndirectory = '/etc'", "no directory '/etc'"),
            ("[build]\ndirectory = 'outside'", "no directory 'outside'"),
        ] {
            let error = format!("{:#}", resolve(text, None, &[]).unwrap_err());
            assert!(error.contains(expected), "{text}: {error}");
        }
    }
}
