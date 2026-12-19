//! Getting what is missing from the distribution, if the user agrees.

use std::{cell::Cell, collections::BTreeSet, path::Path};

use anyhow::{Result, bail};

use crate::{
    ask::Consent,
    distro::{self, Manager},
    needs::Need,
    spec::Origin,
    store::{Scope, Store},
};

pub struct Supplier<'a> {
    store: &'a Store,
    pub consent: Consent,
    manager: Option<Manager>,
    /// Whether the package manager has what it takes to look things up.
    is_ready: Cell<bool>,
}

impl<'a> Supplier<'a> {
    pub fn new(store: &'a Store, auto: bool) -> Self {
        Supplier { store, consent: Consent::new(auto), manager: Manager::detect(), is_ready: Cell::new(false) }
    }

    /// Finds packages of the distribution that are not installed yet.
    pub fn look_up(&self, needs: &[Need]) -> Result<Vec<(Need, String)>> {
        let Some(manager) = self.manager.filter(|_| !needs.is_empty()) else { return Ok(Vec::new()) };
        if !self.is_ready.get() {
            let commands = manager.preparations();
            if !commands.is_empty() {
                let commands = commands.iter().map(|c| distro::as_root(c)).collect::<Result<Vec<_>>>()?;
                let text: Vec<_> = commands.iter().map(|c| c.join(" ")).collect();
                let text = text.join(" && ");
                if !self.consent.ask(&format!("Run '{text}' to find out which packages have what is missing?")) {
                    bail!("to find out which packages have what is missing, run '{text}' or use --deps auto");
                }
                commands.iter().try_for_each(|c| distro::run(c))?;
            }
            self.is_ready.set(true);
        }
        let found = needs.iter().filter_map(|n| Some((n.clone(), manager.find(n)?)));
        Ok(found.filter(|(_, package)| !manager.is_installed(package)).collect())
    }

    /// Installs what was found, for `origin` or else for ourselves.
    pub fn install(&self, found: &[(Need, String)], origin: Option<&Origin>) -> Result<()> {
        let Some(manager) = self.manager.filter(|_| !found.is_empty()) else { return Ok(()) };
        let packages: Vec<String> = found.iter().map(|(_, p)| p.clone()).collect::<BTreeSet<_>>().into_iter().collect();
        let command = distro::as_root(&manager.install_command(&packages))?;
        let (text, list) = (command.join(" "), packages.join(", "));
        let name = origin.map_or_else(|| "pkg".to_string(), Origin::to_string);
        if !self.consent.ask(&format!("{name} needs {list}. Run '{text}'?")) {
            bail!("it needs {list}; run '{text}' or use --deps auto");
        }
        distro::run(&command)?;
        self.store.record_distro_packages(&packages, origin)
    }

    /// Sees to it that the programs are there which a package calls when it runs.
    pub fn provide_programs<'p>(&self, programs: impl Iterator<Item = &'p String>, origin: &Origin) -> Result<()> {
        let missing = missing_programs(self.store, programs);
        if missing.is_empty() {
            return Ok(());
        }
        println!("{origin} needs {} to run", missing.join(", "));
        let needs: Vec<_> = missing.iter().map(|p| Need::program(p)).collect();
        self.install(&self.look_up(&needs)?, Some(origin))?;
        for program in missing_programs(self.store, missing.iter()) {
            eprintln!("warning: {origin}: cannot find a package with {program}; it will not fully work without that");
        }
        Ok(())
    }
}

/// Those programs that a package would not find.
pub fn missing_programs<'p>(store: &Store, programs: impl Iterator<Item = &'p String>) -> Vec<String> {
    programs.filter(|p| !is_there(store, p, None)).cloned().collect()
}

/// Whether there is a program for the packages in a store to run, other than `except`.
pub fn is_there(store: &Store, program: &str, except: Option<&Path>) -> bool {
    let mut dirs = vec![store.bin_dir.clone()];
    dirs.extend(["/usr/local/bin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/sbin", "/sbin"].map(Into::into));
    // What only this user has is not there for everyone.
    if store.scope == Scope::User {
        dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
    }
    dirs.iter().map(|d| d.join(program)).any(|p| Some(p.as_path()) != except && distro::is_program(&p))
}
