#[cfg(not(target_os = "linux"))]
compile_error!("pkg only supports Linux");

mod ask;
mod asset;
mod build;
mod desktop;
mod distro;
mod elf;
mod extract;
mod forge;
mod git;
mod install;
mod links;
mod lockfile;
mod needs;
mod platform;
mod recipe;
mod source;
mod spec;
mod store;
mod supply;
mod user;
mod version;
mod vulns;

use std::{path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand, ValueEnum};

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
    /// Install packages from pre-compiled releases or source code
    #[command(visible_alias = "i")]
    Install(InstallArgs),
    /// Update packages and check them for known vulnerabilities
    #[command(visible_aliases = ["up", "upgrade"])]
    Update {
        /// A package as given to install, or just its name; everything if omitted
        #[arg(value_name = "PACKAGE")]
        packages: Vec<String>,
        /// Update the system packages instead of those in your home directory (needs root)
        #[arg(short, long)]
        system: bool,
        /// Update even if that introduces known vulnerabilities
        #[arg(long)]
        allow_vulnerable: bool,
        #[command(flatten)]
        missing: Missing,
    },
    /// Check that everything installed is complete and finds the libraries it needs
    Check {
        /// Only check system packages
        #[arg(short, long)]
        system: bool,
    },
    /// Uninstall packages
    #[command(visible_alias = "rm")]
    Remove {
        /// A package as given to install, or just its name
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
struct Missing {
    /// What to do about compilers, libraries and programs that are missing: ask whether to install
    /// them, or just do it
    #[arg(long, value_name = "HOW", env = "PKG_DEPS", default_value = "ask")]
    deps: Deps,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Deps {
    Ask,
    Auto,
}

#[derive(Args)]
struct InstallArgs {
    /// owner/repo on GitHub, gitlab.com/group/repo, codeberg.org/owner/repo, or any git repository:
    /// a directory such as ./repo, user@host:path, or a URL. Add @tag or @commit to stay at that
    /// version, or @branch to follow a branch
    #[arg(required = true, value_name = "PACKAGE")]
    packages: Vec<String>,
    /// Install for all users into /usr/local instead of ~/.local (needs root)
    #[arg(short, long)]
    system: bool,
    /// Compile from source even if the project is on a site with releases
    #[arg(long, conflicts_with = "asset")]
    build: bool,
    /// Argument for the build system, such as --features=x or -DWITH_X=ON; implies --build
    /// (repeatable)
    #[arg(short, long, value_name = "ARG", allow_hyphen_values = true, conflicts_with = "asset")]
    option: Vec<String>,
    /// File that says how to build it, instead of the project's own pkg.toml; implies --build
    #[arg(long, value_name = "FILE", conflicts_with = "asset")]
    recipe: Option<PathBuf>,
    /// Program that it calls when it runs, such as Xwayland, to be installed as well (repeatable)
    #[arg(short, long, value_name = "PROGRAM")]
    runtime: Vec<String>,
    #[command(flatten)]
    missing: Missing,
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
        Command::Install(args) => {
            let InstallArgs {
                packages,
                system,
                build,
                option,
                recipe,
                runtime,
                missing,
                force,
                allow_vulnerable,
                asset,
                bin,
            } = args;
            let build = build || recipe.is_some() || !option.is_empty();
            let auto = missing.deps == Deps::Auto;
            let options = InstallOptions {
                build,
                force,
                allow_vulnerable,
                asset,
                bin,
                recipe,
                build_options: option,
                runtime,
                auto,
            };
            install::install(&packages, scope(system), &options)
        }
        Command::Update { packages, system, allow_vulnerable, missing } => {
            install::update(&packages, scope(system), allow_vulnerable, missing.deps == Deps::Auto)
        }
        Command::Check { system: true } => install::check(&[Scope::System]),
        Command::Check { system: false } => install::check(&[Scope::User, Scope::System]),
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
