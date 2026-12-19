//! Asking the user for permission.

use std::{
    cell::Cell,
    io::{IsTerminal, Write, stderr, stdin},
};

use anyhow::{Result, bail};

use crate::{
    store::Receipt,
    vulns::{self, Report},
};

fn ask(question: &str) -> String {
    // Without a terminal to ask on, the answer is no.
    if !stdin().is_terminal() || !stderr().is_terminal() {
        return String::new();
    }
    eprint!("{question} ");
    let _ = stderr().flush();
    let mut answer = String::new();
    let _ = stdin().read_line(&mut answer);
    answer.trim().to_lowercase()
}

pub fn confirm(question: &str) -> bool {
    matches!(ask(&format!("{question} [y/N]")).as_str(), "y" | "yes")
}

/// Whether to get what is missing.
pub struct Consent {
    is_given: Cell<bool>,
}

impl Consent {
    pub fn new(is_given: bool) -> Self {
        Consent { is_given: Cell::new(is_given) }
    }

    pub fn ask(&self, question: &str) -> bool {
        if !self.is_given.get() {
            match ask(&format!("{question} [y/N/all]")).as_str() {
                "y" | "yes" => return true,
                "a" | "all" => self.is_given.set(true),
                _ => {}
            }
        }
        self.is_given.get()
    }
}

pub fn about_installing(report: &Report, version: &str, allow_vulnerable: bool) -> Result<()> {
    if !report.found.is_empty() && !allow_vulnerable && !confirm("Install it anyway?") {
        bail!("{version} has known vulnerabilities; use --allow-vulnerable to install it anyway");
    }
    Ok(())
}

/// Fails if an update would make things worse, unless the user agrees. Vulnerabilities in the
/// `accepted` reports, like that of the installed version, are no reason to stay on that.
pub fn about_updating(
    receipt: &Receipt,
    latest: &str,
    report: &Report,
    accepted: &[&Report],
    allow_vulnerable: bool,
) -> Result<()> {
    let introduced = report.not_in(accepted);
    if !introduced.is_empty() && !allow_vulnerable {
        println!("{}: not in {}, the installed version:", receipt.origin, receipt.version);
        vulns::print_list(introduced.into_iter());
        if !confirm("Update anyway?") {
            bail!("{latest} would introduce known vulnerabilities; use --allow-vulnerable to update anyway");
        }
    }
    Ok(())
}
