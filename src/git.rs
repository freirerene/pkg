//! Getting source code out of git repositories, local or remote.

use std::{
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail};

use crate::{sandbox::Sandbox, user::Invoker, version::Version};

/// What was checked out.
#[derive(Debug)]
pub struct Checkout {
    pub commit: String,
    /// Describes the commit for humans: `v1.2`, `v1.2-3-gabcdef1` or `abcdef1`.
    pub version: String,
    /// The closest tag at or before the commit.
    pub tag: Option<String>,
    /// Whether the reference was a tag or commit, as opposed to something that moves.
    pub fixed: bool,
}

/// Which commit to get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want<'a> {
    /// The newest on the default branch.
    Default,
    /// The tag with the highest version, or the default branch if there is none.
    LatestTag,
    /// A tag, branch or commit.
    Named(&'a str),
}

struct Git<'a> {
    user: &'a Invoker,
    dir: &'a Path,
    /// Whether code of the project has run there. Then the repository's own settings can be
    /// anything, also to run something else.
    is_used: bool,
    sandbox: Option<&'a Sandbox>,
}

impl Git<'_> {
    fn command(&self, args: &[&str]) -> Command {
        let mut command = if self.is_used { self.user.build_command("git") } else { self.user.command("git") };
        if let Some(sandbox) = self.sandbox {
            sandbox.confine(&mut command, None);
        }
        command.arg("-C").arg(self.dir).args(args);
        command
    }

    /// Runs git and returns its output, or `None` if it fails.
    fn query(&self, args: &[&str]) -> Result<Option<String>> {
        let output = self.command(args).output().context("cannot run git")?;
        Ok(output.status.success().then(|| String::from_utf8_lossy(&output.stdout).trim().to_string()))
    }

    /// Runs git with its messages visible to the user.
    fn run(&self, args: &[&str]) -> Result<()> {
        let status = self.command(args).status().context("cannot run git")?;
        if !status.success() {
            bail!("git {} failed", args[0]);
        }
        Ok(())
    }
}

/// Clones `url` into `dir` and checks out what is wanted.
pub fn checkout(user: &Invoker, url: &str, want: Want, dir: &Path) -> Result<Checkout> {
    let mut clone = user.command("git");
    clone.args(["clone", "--no-checkout"]);
    // Leaves out the content of old versions. Over SSH, fetching the rest later could mean asking
    // for a passphrase again.
    if url.starts_with("https://") {
        clone.arg("--filter=blob:none");
    }
    let status = clone.args(["--", url]).arg(dir).status();
    if !status.context("cannot run git; is it installed?")?.success() {
        bail!("cannot clone {url}");
    }
    let git = Git { user, dir, is_used: false, sandbox: None };
    let resolve = |name: &str| git.query(&["rev-parse", "--verify", "--quiet", &format!("{name}^{{commit}}")]);

    let latest = match want {
        Want::LatestTag => git.query(&["tag", "--list"])?.and_then(|tags| latest_tag(tags.lines()).map(String::from)),
        _ => None,
    };
    let (commit, fixed) = match want {
        Want::LatestTag if latest.is_some() => {
            let name = latest.unwrap_or_default();
            (resolve(&format!("refs/tags/{name}"))?.with_context(|| format!("cannot find the tag {name}"))?, false)
        }
        Want::Default | Want::LatestTag => (resolve("HEAD")?.context("the repository is empty")?, false),
        Want::Named(name) => {
            if let Some(commit) = resolve(&format!("refs/tags/{name}"))? {
                (commit, true)
            } else if let Some(commit) = resolve(&format!("refs/remotes/origin/{name}"))? {
                (commit, false)
            } else if name.len() >= 4 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                (resolve(name)?.with_context(|| format!("there is no tag, branch or commit '{name}'"))?, true)
            } else {
                bail!("there is no tag or branch '{name}'");
            }
        }
    };
    git.run(&["-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", &commit])
        .context("cannot check out the files")?;
    if dir.join(".gitmodules").exists() {
        git.run(&["submodule", "update", "--init", "--recursive"])?;
    }
    Ok(Checkout {
        version: git.query(&["describe", "--tags", "--always"])?.unwrap_or_else(|| commit.clone()),
        tag: git.query(&["describe", "--tags", "--abbrev=0"])?,
        commit,
        fixed,
    })
}

/// Deletes everything that building has left in a checkout.
pub fn clean(user: &Invoker, sandbox: Option<&Sandbox>, dir: &Path) -> Result<()> {
    let git = Git { user, dir, is_used: true, sandbox };
    git.run(&["checkout", "--quiet", "--force", "HEAD"])?;
    git.run(&["clean", "--quiet", "-ffdx"])?;
    if dir.join(".gitmodules").exists() {
        git.run(&["submodule", "--quiet", "foreach", "--recursive", "git checkout --quiet --force HEAD"])?;
        git.run(&["submodule", "--quiet", "foreach", "--recursive", "git clean --quiet -ffdx"])?;
    }
    Ok(())
}

/// The tag with the highest version that is not a pre-release.
fn latest_tag<'a>(tags: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let versions = tags.filter_map(|t| Some((Version::from_tag(t)?, t)));
    versions.filter(|(v, _)| !v.is_pre_release()).max_by(|a, b| a.0.cmp(&b.0)).map(|(_, tag)| tag)
}

/// Asks a repository for the commit that `checkout` would give now.
pub fn latest_commit(user: &Invoker, url: &str, want: Want) -> Result<String> {
    if want == Want::LatestTag {
        let text = list_remote(user, url, "refs/tags/*")?;
        let tags: Vec<(&str, &str)> = text.lines().filter_map(|l| l.split_once("\trefs/tags/")).collect();
        if let Some(latest) = latest_tag(tags.iter().map(|(_, t)| *t).filter(|t| !t.ends_with("^{}"))) {
            // Annotated tags are objects of their own, and the commit follows with this suffix.
            let commit = tags.iter().find(|(_, t)| t.strip_suffix("^{}") == Some(latest));
            let commit = commit.or_else(|| tags.iter().find(|(_, t)| *t == latest));
            return Ok(commit.expect("it is in the list").0.to_string());
        }
    }
    let reference = if let Want::Named(branch) = want { format!("refs/heads/{branch}") } else { "HEAD".into() };
    let text = list_remote(user, url, &reference)?;
    let commit = text.split_whitespace().next();
    commit.map(str::to_string).with_context(|| format!("{reference} no longer exists in {url}"))
}

fn list_remote(user: &Invoker, url: &str, reference: &str) -> Result<String> {
    let output = user
        .command("git")
        .args(["ls-remote", "--", url, reference])
        .stderr(Stdio::inherit())
        .stdin(Stdio::inherit())
        .output()
        .context("cannot run git; is it installed?")?;
    if !output.status.success() {
        bail!("cannot read {url}");
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether a local repository has changes that cloning it would miss.
pub fn has_uncommitted_changes(user: &Invoker, dir: &Path) -> bool {
    // Fails for bare repositories, which have no files to change. The user has not agreed to run
    // anything yet, and this is a setting with a program that git would run.
    let git = Git { user, dir, is_used: true, sandbox: None };
    let status = git.query(&["-c", "core.fsmonitor=false", "status", "--porcelain"]);
    status.is_ok_and(|s| s.is_some_and(|s| !s.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highest_tag() {
        let latest = |tags: &[&'static str]| latest_tag(tags.iter().copied());
        assert_eq!(latest(&["v0.9.0", "v0.10.0", "v0.2.1", "v1.0-rc1", "nightly"]), Some("v0.10.0"));
        assert_eq!(latest(&["nightly"]), None);
    }
}
