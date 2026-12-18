#[cfg(not(target_os = "linux"))]
compile_error!("pkg only supports Linux");

mod asset;
mod elf;
mod extract;
mod github;
mod install;
mod platform;
mod spec;
mod store;
mod version;
mod vulns;

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use crate::{install::InstallOptions, store::Scope};

/// Install packages straight from git repositories.
#[derive(Parser)]
#[command(version, arg_required_else_help = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Install packages from their pre-compiled releases
    #[command(visible_alias = "i")]
    Install(InstallArgs),
    /// Update packages and check them for known vulnerabilities
    #[command(visible_aliases = ["up", "upgrade"])]
    Update {
        /// owner/repo, or just the repository name; everything if omitted
        #[arg(value_name = "PACKAGE")]
        packages: Vec<String>,
        /// Update the system packages instead of those in your home directory (needs root)
        #[arg(short, long)]
        system: bool,
        /// Update even if that introduces known vulnerabilities
        #[arg(long)]
        allow_vulnerable: bool,
    },
    /// Uninstall packages
    #[command(visible_alias = "rm")]
    Remove {
        /// owner/repo, or just the repository name
        #[arg(required = true, value_name = "PACKAGE")]
        packages: Vec<String>,
        /// Remove from the system instead of your home directory (needs root)
        #[arg(short, long)]
        system: bool,
    },
    /// List installed packages
    #[command(visible_alias = "ls")]
    List {
        /// Only show system packages
        #[arg(short, long)]
        system: bool,
    },
}

#[derive(Args)]
struct InstallArgs {
    /// owner/repo[@tag] or a GitHub URL; a tag pins the package to that release
    #[arg(required = true, value_name = "PACKAGE")]
    packages: Vec<String>,
    /// Install for all users into /usr/local instead of ~/.local (needs root)
    #[arg(short, long)]
    system: bool,
    /// Reinstall if up to date, and replace existing commands of the same name
    #[arg(short, long)]
    force: bool,
    /// Install even if there are known vulnerabilities
    #[arg(long)]
    allow_vulnerable: bool,
    /// Release file to use, by name or part of it, instead of detecting it
    #[arg(short, long, value_name = "NAME")]
    asset: Option<String>,
    /// Executable to install instead of detecting them (repeatable)
    #[arg(short, long, value_name = "NAME")]
    bin: Vec<String>,
}

fn main() -> ExitCode {
    let scope = |system| if system { Scope::System } else { Scope::User };
    let result = match Cli::parse().command {
        Command::Install(InstallArgs { packages, system, force, allow_vulnerable, asset, bin }) => {
            install::install(&packages, scope(system), &InstallOptions { force, allow_vulnerable, asset, bin })
        }
        Command::Update { packages, system, allow_vulnerable } => {
            install::update(&packages, scope(system), allow_vulnerable)
        }
        Command::Remove { packages, system } => install::remove(&packages, scope(system)),
        Command::List { system: true } => install::list(&[Scope::System]),
        Command::List { system: false } => install::list(&[Scope::User, Scope::System]),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}
