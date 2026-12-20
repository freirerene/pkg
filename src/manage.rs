//! Commands that change which version is installed or followed, and moving to another machine.

use std::{
    fs,
    io::{self, Read},
    path::PathBuf,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::{
    ask, embedded,
    forge::Client,
    git::{self, Want},
    install::{self, InstallOptions, Policy, find_installed},
    recipe::Choices,
    spec::{Origin, Spec},
    store::{Scope, Source, Store},
    user::Invoker,
    vulns::{self, Checker},
};

/// Keeps updates from changing a package, or lets them do so again.
pub fn pin(packages: &[String], scope: Scope, pinned: bool) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    for package in packages {
        let mut receipt = find_installed(&store, package)?;
        let name = receipt.origin.clone();
        if let Source::Build { url, reference, .. } = &mut receipt.source
            && let Some(text) = reference.as_ref().filter(|_| !pinned && receipt.pinned)
            && git::latest_commit(&Invoker::detect()?, url, Want::Named(text)).is_err()
        {
            // Only branches can be followed.
            println!("{name}: {text} is not a branch, so it will follow the default one");
            *reference = None;
        }
        receipt.pinned = pinned;
        store.update_receipt(&receipt)?;
        println!("{name} {} will {} be updated", receipt.version, if pinned { "no longer" } else { "now" });
    }
    Ok(())
}

/// Puts back the version that was there before the last update.
pub fn rollback(packages: &[String], scope: Scope, policy: Policy) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let client = Client::from_env();
    for package in packages {
        let current = find_installed(&store, package)?;
        let name = &current.origin;
        let previous = store.previous(name)?.with_context(|| format!("there is no earlier version of {name} left"))?;
        for item in &previous.uses {
            if !store.files_dir(&item.origin, &item.build).is_dir() {
                bail!("cannot go back to {name} {}: the {} that it used is gone", previous.version, item.origin);
            }
        }
        let files = store.files_dir(name, &previous.build);
        let dependencies = embedded::dependencies(&files, &previous.binaries, false).known;
        let report = Checker::new(&client, name).check(previous.revision(&dependencies));
        report.print(&format!("{name} {}", previous.version));
        ask::about_installing(&report, &previous.version, policy.allow_vulnerable)?;

        // Otherwise the next update would undo it.
        let previous = crate::store::Receipt { pinned: true, automatic: false, ..previous };
        store.commit(&previous, false)?;
        println!("{name}: {} -> {}", current.version, previous.version);
        println!("{name} will stay at that version; to change that, run: pkg unpin {name}");
        if !store.dependents(name)?.is_empty() {
            println!("to rebuild what uses it, run: pkg update");
        }
    }
    Ok(())
}

/// Frees the space that only `rollback` needs.
pub fn clean(scope: Scope) -> Result<()> {
    let store = Store::open(scope)?;
    let _lock = store.lock()?;
    let count = store.forget_previous()?;
    println!("{} deleted", vulns::count(count, "earlier version", "earlier versions"));
    Ok(())
}

/// What it takes to install a package in the same way somewhere else.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    package: String,
    /// The tag, branch or commit. Without one, this is about the latest version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
    /// What to clone, if it is to be built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asset: Option<String>,
    /// The version that the name of the asset is from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asset_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bin: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    runtime: Vec<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    choices: Choices,
}

fn is_default(choices: &Choices) -> bool {
    *choices == Choices::default()
}

pub fn export(scope: Scope) -> Result<()> {
    let receipts = Store::open(scope)?.list()?;
    let entries = receipts.into_iter().filter(|r| !r.automatic).map(|r| {
        let (build, reference, choices) = match r.source {
            Source::Release { .. } => (None, r.pinned.then(|| r.version.clone()), Choices::default()),
            Source::Build { url, commit, reference, choices, .. } => {
                (Some(url), if r.pinned { Some(commit) } else { reference }, choices)
            }
        };
        Entry {
            package: r.origin.to_string(),
            reference,
            build,
            asset_version: r.asset_filter.as_ref().map(|_| r.version),
            asset: r.asset_filter,
            tags: r.tag_prefix,
            key: r.key,
            bin: r.bin_filter,
            runtime: r.extra_runtime,
            choices,
        }
    });
    println!("{}", serde_json::to_string_pretty(&entries.collect::<Vec<_>>())?);
    Ok(())
}

pub fn import(file: &PathBuf, scope: Scope, policy: Policy) -> Result<()> {
    let text = if file.as_os_str() == "-" {
        let mut text = String::new();
        io::stdin().read_to_string(&mut text)?;
        text
    } else {
        fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?
    };
    let entries: Vec<Entry> = serde_json::from_str(&text).context("that is not from `pkg export`")?;
    let wishes = entries.into_iter().map(wish).collect::<Result<Vec<_>>>()?;
    install::install_all(&wishes, scope, policy)
}

fn wish(entry: Entry) -> Result<(Spec, InstallOptions)> {
    // The same rules as for what the user types.
    let mut spec = match &entry.reference {
        Some(reference) => Spec::parse(&format!("{}@{reference}", entry.package))?,
        None => Spec::parse(&entry.package)?,
    };
    if let Some(url) = &entry.build {
        spec.clone_url = Spec::parse(url)?.clone_url;
    }
    crate::recipe::check_programs(&entry.runtime)?;
    let is_release = matches!(spec.origin, Origin::Forge { .. }) && entry.build.is_none();
    let options = InstallOptions {
        build: !is_release,
        force: false,
        asset: entry.asset,
        asset_version: entry.asset_version,
        tag_prefix: entry.tags,
        key: entry.key.as_deref().map(crate::forge::parse_key).transpose()?,
        bin: entry.bin,
        choices: entry.choices,
        runtime: entry.runtime,
    };
    Ok((spec, options))
}
