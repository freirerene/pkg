#[cfg(not(target_os = "linux"))]
compile_error!("pkg only supports Linux");

mod ask;
mod asset;
mod build;
mod desktop;
mod distro;
mod elf;
mod embedded;
mod extract;
mod forge;
mod git;
mod install;
mod links;
mod lockfile;
mod manage;
mod manifest;
mod needs;
mod platform;
mod recipe;
mod sandbox;
mod show;
mod source;
mod spec;
mod store;
mod supply;
mod user;
mod version;
mod vulns;
mod watch;

use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum, builder::FalseyValueParser};

use crate::{
    install::{InstallOptions, Policy},
    recipe::Choices,
    store::Scope,
};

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
        /// Only say what would happen
        #[arg(short = 'n', long)]
        dry_run: bool,
        #[command(flatten)]
        limits: Limits,
    },
    /// List packages of which there is a newer version
    Outdated {
        /// Only check system packages
        #[arg(short, long)]
        system: bool,
        /// Print it in a form for other programs
        #[arg(long)]
        json: bool,
    },
    /// Go back to the version from before the last update, and stay there
    Rollback {
        /// A package as given to install, or just its name
        #[arg(required = true, value_name = "PACKAGE")]
        packages: Vec<String>,
        /// Change system packages instead of those in your home directory (needs root)
        #[arg(short, long)]
        system: bool,
        /// Go back even if that version has known vulnerabilities
        #[arg(long)]
        allow_vulnerable: bool,
    },
    /// Keep packages at their version when updating
    Pin(Named),
    /// Let updates change packages again
    Unpin(Named),
    /// Search GitHub, GitLab and Codeberg
    Search {
        #[arg(required = true, value_name = "WORD")]
        words: Vec<String>,
        /// How many to show
        #[arg(short, long, default_value_t = 10, value_parser = clap::value_parser!(u8).range(1..=50))]
        limit: u8,
        /// Print it in a form for other programs
        #[arg(long)]
        json: bool,
    },
    /// Show details of a package, installed or not
    Info {
        /// A package as given to install, or just its name if it is installed
        package: String,
        /// Print it in a form for other programs
        #[arg(long)]
        json: bool,
    },
    /// Show which package a command is from
    Which { command: String },
    /// Print a list of your packages for `import`
    Export {
        /// Of the system packages instead
        #[arg(short, long)]
        system: bool,
    },
    /// Install everything on a list from `export`
    Import {
        /// The file, or - for standard input
        file: PathBuf,
        /// Install for all users (needs root)
        #[arg(short, long)]
        system: bool,
        #[command(flatten)]
        limits: Limits,
    },
    /// Delete the earlier versions that are kept for `rollback`
    Clean {
        /// Of system packages (needs root)
        #[arg(short, long)]
        system: bool,
    },
    /// Print a completion script for a shell
    Completions { shell: clap_complete::Shell },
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
        /// Print it in a form for other programs
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct Named {
    /// A package as given to install, or just its name
    #[arg(required = true, value_name = "PACKAGE")]
    packages: Vec<String>,
    /// Change system packages instead of those in your home directory (needs root)
    #[arg(short, long)]
    system: bool,
}

/// What installing and updating may do.
#[derive(Args)]
struct Limits {
    /// What to do about compilers, libraries and programs that are missing: ask whether to install
    /// them, or just do it
    #[arg(long, value_name = "HOW", env = "PKG_DEPS", default_value = "ask")]
    deps: Deps,
    /// Go ahead even if that means new known vulnerabilities
    #[arg(long)]
    allow_vulnerable: bool,
    /// Leave out releases until they have been out for so many days, unless they fix known
    /// vulnerabilities
    #[arg(long, value_name = "DAYS", env = "PKG_MIN_AGE", default_value_t = 0)]
    min_age: u32,
    /// Let builds read and change all of your files, not just compilers and caches
    #[arg(long, env = "PKG_NO_SANDBOX", value_parser = FalseyValueParser::new())]
    no_sandbox: bool,
}

impl Limits {
    fn policy(&self) -> Policy {
        Policy {
            allow_vulnerable: self.allow_vulnerable,
            auto: self.deps == Deps::Auto,
            min_age: self.min_age.into(),
            sandbox: !self.no_sandbox,
        }
    }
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
    limits: Limits,
    /// Reinstall if up to date, and replace existing commands of the same name
    #[arg(short, long)]
    force: bool,
    /// Release file to use, by name or part of it, instead of detecting it
    #[arg(short, long, value_name = "NAME")]
    asset: Option<String>,
    /// Only consider releases whose tags start with this, such as cli/, if the project has several
    /// products
    #[arg(short, long, value_name = "PREFIX")]
    tags: Option<String>,
    /// Public key of minisign, or a file with it, that this and all later releases have to be
    /// signed with
    #[arg(long, value_name = "KEY")]
    key: Option<String>,
    /// Executable to install instead of detecting them (repeatable)
    #[arg(short, long, value_name = "NAME")]
    bin: Vec<String>,
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {}", install::describe(&error));
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match &command {
        Command::Install(_)
        | Command::Update { .. }
        | Command::Rollback { .. }
        | Command::Pin(_)
        | Command::Unpin(_)
        | Command::Import { .. }
        | Command::Clean { .. }
        | Command::Remove { .. } => {}
        // The output of the others may go to something that stops reading, like `head`. Those
        // above have to finish what they are doing.
        // SAFETY: there are no other threads yet, and this is the default for any program.
        _ => unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        },
    }
    let (watched, changes, quiet) = watched(&command);
    let result = execute(command);
    for scope in watched {
        // Only ever an extra.
        let _ = watch::notice(scope, changes, quiet);
    }
    result
}

/// The stores that a command is about, to warn about packages there that the system has broken.
/// Also whether the command changes them, and whether it is up to the command to say so.
fn watched(command: &Command) -> (Vec<Scope>, bool, bool) {
    let scope = |system| if system { Scope::System } else { Scope::User };
    let both = || vec![Scope::User, Scope::System];
    let (scopes, changes) = match command {
        Command::Install(InstallArgs { system, .. })
        | Command::Rollback { system, .. }
        | Command::Import { system, .. }
        | Command::Clean { system }
        | Command::Remove { system, .. } => (vec![scope(*system)], true),
        Command::Update { system, dry_run, .. } => (vec![scope(*system)], !dry_run),
        Command::Pin(Named { system, .. }) | Command::Unpin(Named { system, .. }) | Command::Export { system } => {
            (vec![scope(*system)], false)
        }
        Command::Outdated { system: true, .. } | Command::List { system: true, .. } => (vec![Scope::System], false),
        Command::Outdated { .. }
        | Command::List { .. }
        | Command::Search { .. }
        | Command::Info { .. }
        | Command::Which { .. } => (both(), false),
        // It says all there is to say.
        Command::Check { .. } | Command::Completions { .. } => (Vec::new(), false),
    };
    // Only where it can keep track: root's own packages are not those of the user who called sudo.
    // SAFETY: geteuid has no preconditions and cannot fail.
    let is_root = unsafe { libc::geteuid() } == 0;
    let scopes = scopes.into_iter().filter(|s| if *s == Scope::System { is_root } else { user::caller().is_none() });
    (scopes.collect(), changes, matches!(command, Command::Update { .. }))
}

fn execute(command: Command) -> Result<()> {
    let scope = |system| if system { Scope::System } else { Scope::User };
    let scopes = |system| if system { &[Scope::System][..] } else { &[Scope::User, Scope::System] };
    match command {
        Command::Install(args) => {
            let options = InstallOptions {
                build: args.build || args.recipe.is_some() || !args.option.is_empty(),
                force: args.force,
                asset: args.asset,
                asset_version: None,
                tag_prefix: args.tags,
                key: args.key.as_deref().map(forge::parse_key).transpose()?,
                bin: args.bin,
                choices: Choices::new(args.recipe.as_deref(), &args.option)?,
                runtime: args.runtime,
            };
            install::install(&args.packages, scope(args.system), &options, args.limits.policy())
        }
        Command::Update { packages, system, dry_run, limits } => {
            install::update(&packages, scope(system), limits.policy(), dry_run)
        }
        Command::Outdated { system, json } => show::outdated(scopes(system), json),
        Command::Rollback { packages, system, allow_vulnerable } => {
            let policy = Policy { allow_vulnerable, auto: false, min_age: 0, sandbox: true };
            manage::rollback(&packages, scope(system), policy)
        }
        Command::Pin(Named { packages, system }) => manage::pin(&packages, scope(system), true),
        Command::Unpin(Named { packages, system }) => manage::pin(&packages, scope(system), false),
        Command::Search { words, limit, json } => show::search(&words, limit.into(), json),
        Command::Info { package, json } => show::info(&package, json),
        Command::Which { command } => show::which(&command),
        Command::Export { system } => manage::export(scope(system)),
        Command::Import { file, system, limits } => manage::import(&file, scope(system), limits.policy()),
        Command::Clean { system } => manage::clean(scope(system)),
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "pkg", &mut std::io::stdout());
            Ok(())
        }
        Command::Check { system } => install::check(scopes(system)),
        Command::Remove { packages, system } => install::remove(&packages, scope(system)),
        Command::List { system, json } => show::list(scopes(system), json),
    }
}
