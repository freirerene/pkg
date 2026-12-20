//! Commands that only tell something.

use std::{collections::BTreeSet, path::Path};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::{
    asset,
    forge::{Client, Project},
    install::{CHECKS, Newer, commands, describe, find_installed, find_newer, in_parallel, prefixed},
    platform::Platform,
    spec::{Host, Origin, Spec},
    store::{Receipt, Scope, Source, Store},
    vulns::{clean, count},
};

fn place(scope: Scope) -> &'static str {
    if scope == Scope::System { "system" } else { "user" }
}

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn to_json(receipt: &Receipt, scope: Scope) -> Value {
    let commands: Vec<_> = receipt.commands().iter().map(|b| &b.name).collect();
    json!({
        "name": receipt.origin, "version": receipt.version, "scope": place(scope), "pinned": receipt.pinned,
        "automatic": receipt.automatic, "commands": commands, "source": receipt.source,
    })
}

pub fn list(scopes: &[Scope], as_json: bool) -> Result<()> {
    let mut all = Vec::new();
    for &scope in scopes {
        for receipt in Store::open(scope)?.list()? {
            if as_json {
                all.push(to_json(&receipt, scope));
                continue;
            }
            let pinned = if receipt.pinned { ", pinned" } else { "" };
            let automatic = if receipt.automatic { ", automatic" } else { "" };
            let commands = prefixed(" ", &commands(&receipt));
            println!("{} {} [{}{pinned}{automatic}]{commands}", receipt.origin, receipt.version, place(scope));
        }
    }
    if as_json { print_json(&all.into()) } else { Ok(()) }
}

/// Lists packages of which there is a newer version.
pub fn outdated(scopes: &[Scope], as_json: bool) -> Result<()> {
    let client = Client::from_env();
    let mut receipts = Vec::new();
    for &scope in scopes {
        receipts.extend(Store::open(scope)?.list()?.into_iter().filter(|r| !r.pinned).map(|r| (r, scope)));
    }
    // As for updates, git takes turns.
    let (releases, builds): (Vec<_>, Vec<_>) =
        receipts.into_iter().partition(|(r, _)| matches!(r.source, Source::Release { .. }));
    let newer = in_parallel(&releases, CHECKS, |(receipt, _)| find_newer(receipt, &client));
    let newer = newer.into_iter().chain(builds.iter().map(|(receipt, _)| find_newer(receipt, &client)));
    let mut all = Vec::new();
    let mut failed = 0;
    for ((receipt, scope), newer) in releases.iter().chain(&builds).zip(newer) {
        let latest = match newer {
            Ok(Newer::Nothing) => continue,
            Ok(Newer::Release { release, .. }) => Some(release.tag_name),
            Ok(Newer::Commit) => None,
            Err(error) => {
                eprintln!("error: cannot check {}: {}", receipt.origin, describe(&error));
                failed += 1;
                continue;
            }
        };
        if as_json {
            let mut entry = to_json(receipt, *scope);
            entry["latest"] = latest.into();
            all.push(entry);
        } else {
            let latest = latest.as_deref().unwrap_or("newer commits");
            println!("{} {} -> {latest} [{}]", receipt.origin, receipt.version, place(*scope));
        }
    }
    if as_json {
        print_json(&all.into())?;
    }
    if failed > 0 {
        bail!("{} could not be checked", count(failed, "package", "packages"));
    }
    Ok(())
}

/// Finds out which package a command is from.
pub fn which(command: &str) -> Result<()> {
    let name = Path::new(command).file_name().and_then(|n| n.to_str()).context("that is not a command")?;
    let mut is_found = false;
    for scope in [Scope::User, Scope::System] {
        let store = Store::open(scope)?;
        for receipt in store.list()? {
            if let Some(binary) = receipt.commands().iter().find(|b| b.name == name) {
                let file = store.files_dir(&receipt.origin, &receipt.build).join(&binary.path);
                println!("{} {} [{}] {}", receipt.origin, receipt.version, place(scope), file.display());
                is_found = true;
            }
        }
    }
    if !is_found {
        bail!("no package has a command called '{name}'");
    }
    Ok(())
}

/// Tells all about a package, whether it is installed or not.
pub fn info(package: &str, as_json: bool) -> Result<()> {
    let mut is_installed = false;
    let mut all = Vec::new();
    for scope in [Scope::User, Scope::System] {
        let store = Store::open(scope)?;
        let Ok(receipt) = find_installed(&store, package) else { continue };
        is_installed = true;
        if as_json {
            all.push(installed_json(&store, &receipt)?);
        } else {
            about_installed(&store, &receipt)?;
        }
    }
    if is_installed {
        return if as_json { print_json(&all.into()) } else { Ok(()) };
    }
    let spec = Spec::parse(package)?;
    let Origin::Forge { host, path } = &spec.origin else { bail!("{spec} is not installed") };
    let release = Client::from_env().release(*host, path, spec.reference.as_deref())?;
    let fitting = asset::select(&release, spec.origin.name(), None, &Platform::host());
    let fitting: Vec<_> = fitting.iter().flatten().map(|a| a.name.as_str()).collect();
    let files: Vec<_> = release.assets.iter().map(|a| a.name.as_str()).collect();
    if as_json {
        return print_json(&json!([{
            "name": spec.origin, "version": release.tag_name, "scope": null, "days_old": release.days_old(),
            "files": files, "fitting": fitting,
        }]));
    }
    println!("{spec} (not installed)");
    let age = release.days_old().map(|d| format!(", {} old", count(d as usize, "day", "days"))).unwrap_or_default();
    line("release", format!("{}{age}", release.tag_name));
    match fitting.first() {
        Some(best) => line("would use", *best),
        None => line("would use", "nothing, unless you choose with --asset"),
    }
    line("files", files.join("\n              "));
    Ok(())
}

fn line(label: &str, text: impl AsRef<str>) {
    if !text.as_ref().is_empty() {
        println!("  {:<11} {}", format!("{label}:"), text.as_ref());
    }
}

fn installed_json(store: &Store, receipt: &Receipt) -> Result<Value> {
    let mut value = to_json(receipt, store.scope);
    value["files"] = json!(store.files_dir(&receipt.origin, &receipt.build));
    value["shared"] = store.shared(receipt).map(|s| json!(s.name)).collect();
    value["uses"] = receipt.uses.iter().map(|u| json!(u.origin)).collect();
    value["needed_by"] = store.dependents(&receipt.origin)?.iter().map(|r| json!(r.origin)).collect();
    value["previous"] = store.previous(&receipt.origin)?.map(|p| p.version).into();
    Ok(value)
}

fn about_installed(store: &Store, receipt: &Receipt) -> Result<()> {
    let names = |origins: &mut dyn Iterator<Item = &Origin>| {
        origins.map(Origin::to_string).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ")
    };
    println!("{} {}", receipt.origin, receipt.version);
    let pinned = if receipt.pinned { ", pinned" } else { "" };
    let automatic = if receipt.automatic { ", only because others need it" } else { "" };
    let scope = if store.scope == Scope::System { "for all users" } else { "for your user" };
    line("installed", format!("{scope}{pinned}{automatic}"));
    match &receipt.source {
        Source::Release { url, sha256, .. } => {
            line("from", url);
            line("sha256", sha256);
        }
        Source::Build { url, commit, reference, .. } => {
            line("built from", url);
            line("commit", commit);
            line("follows", reference.as_deref().filter(|_| !receipt.pinned).unwrap_or_default());
        }
    }
    line("signed by", receipt.key.as_deref().unwrap_or_default());
    line("tags", receipt.tag_prefix.as_ref().map(|p| format!("{p}*")).unwrap_or_default());
    line("files", store.files_dir(&receipt.origin, &receipt.build).display().to_string());
    line("commands", commands(receipt));
    let shared: Vec<_> = store.shared(receipt).map(|s| s.name.display().to_string()).collect();
    line("shares", shared.join("\n              "));
    line("runs", receipt.programs().cloned().collect::<Vec<_>>().join(", "));
    line("uses", names(&mut receipt.uses.iter().map(|u| &u.origin)));
    line("needed by", names(&mut store.dependents(&receipt.origin)?.iter().map(|r| &r.origin)));
    if let Some(previous) = store.previous(&receipt.origin)? {
        line("before", format!("{}; to go back, run: pkg rollback {}", previous.version, receipt.origin));
    }
    Ok(())
}

pub fn search(words: &[String], limit: usize, as_json: bool) -> Result<()> {
    let client = Client::from_env();
    let hosts = [Host::GitHub, Host::GitLab, Host::Codeberg];
    let words = words.join(" ");
    let results = in_parallel(&hosts, hosts.len(), |host| client.search(*host, &words, limit));
    let mut installed = BTreeSet::new();
    for scope in [Scope::User, Scope::System] {
        installed.extend(Store::open(scope)?.list()?.iter().map(|r| r.origin.store_path()));
    }
    let mut found = Vec::new();
    let mut failed = 0;
    for (host, result) in hosts.into_iter().zip(results) {
        match result {
            // They get shown as something to pass to install, so they have to be that.
            Ok(projects) => found.extend(projects.into_iter().filter_map(|p| {
                let name = if host == Host::GitHub {
                    p.full_name.clone()
                } else {
                    format!("{}/{}", host.domain(), p.full_name)
                };
                Some((Spec::parse(&name).ok()?.origin, p))
            })),
            Err(error) => {
                eprintln!("warning: cannot search {}: {}", host.domain(), describe(&error));
                failed += 1;
            }
        }
    }
    if failed == hosts.len() {
        bail!("none of the sites could be searched");
    }
    found.sort_by_key(|(_, p)| std::cmp::Reverse(p.stars));
    found.truncate(limit);
    if as_json {
        let entry = |(origin, p): &(Origin, _)| {
            let Project { description, stars, .. } = p;
            json!({ "name": origin, "description": description, "stars": stars,
                    "installed": installed.contains(&origin.store_path()) })
        };
        return print_json(&found.iter().map(entry).collect());
    }
    for (origin, project) in &found {
        let mark = if installed.contains(&origin.store_path()) { " [installed]" } else { "" };
        println!("{origin}{mark} ({} stars)", project.stars);
        let description = clean(project.description.as_deref().unwrap_or_default());
        println!("{}", prefixed("    ", &description));
    }
    if found.is_empty() {
        println!("nothing found");
    }
    Ok(())
}
