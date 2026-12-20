//! Compiling a source tree with whatever build system it uses.

use std::{
    env,
    ffi::{OsStr, OsString},
    fmt, fs,
    io::{self, ErrorKind, Read, Write},
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
};

use anyhow::{Context, Result, bail};

use crate::{
    extract,
    platform::Platform,
    recipe::{Recipe, System},
    sandbox::Sandbox,
    user::Invoker,
};

pub struct Build<'a> {
    pub user: &'a Invoker,
    pub sandbox: Option<&'a Sandbox>,
    /// The directory to build. Gets modified.
    pub source: &'a Path,
    /// Where to put the results. Does not exist yet.
    pub output: &'a Path,
    /// Where the results will be in the end, which many programs have compiled into them.
    pub prefix: &'a Path,
    pub name: &'a str,
    pub bin: &'a [String],
    pub recipe: &'a Recipe,
    /// Whether the project comes with a `Cargo.lock`.
    pub locked: bool,
    pub paths: Paths,
}

const SUPPORTED: &str = "Cargo, Go, CMake, Meson, Autotools and Make";

impl Build<'_> {
    /// Builds and returns the directory with the files to install.
    pub fn run(&self) -> Result<PathBuf> {
        if !self.recipe.commands.is_empty() {
            return self.commands();
        }
        match self.recipe.system.unwrap_or_else(|| self.detect()) {
            System::Cargo => self.cargo(),
            System::Go => self.go(),
            System::CMake => self.cmake(),
            System::Meson => self.meson(),
            System::Autotools => self.autotools(),
            System::Make => self.make(),
            System::Files => {
                if !self.recipe.options.is_empty() {
                    bail!("found no supported build system ({SUPPORTED}) to pass options to");
                }
                // Scripts need no compiling, but may need the files around them.
                extract::find_binaries(self.source, self.name, self.bin, &Platform::host()).with_context(|| {
                    format!("found no supported build system ({SUPPORTED}), and cannot install the files as they are")
                })?;
                Ok(self.source.to_path_buf())
            }
        }
    }

    fn detect(&self) -> System {
        let has = |name: &str| self.source.join(name).exists();
        if has("Cargo.toml") {
            System::Cargo
        } else if has("go.mod") {
            System::Go
        } else if has("CMakeLists.txt") {
            System::CMake
        } else if has("meson.build") {
            System::Meson
        } else if has("configure") || has("configure.ac") {
            System::Autotools
        } else if ["GNUmakefile", "Makefile", "makefile"].into_iter().any(has) {
            System::Make
        } else {
            System::Files
        }
    }

    fn commands(&self) -> Result<PathBuf> {
        for text in &self.recipe.commands {
            println!("$ {text}");
            let mut shell = self.tool("sh", ["-e", "-c", text]);
            shell.env("PREFIX", self.prefix).env("DESTDIR", self.output);
            run(shell).context("a command of the recipe failed")?;
        }
        self.installed().context("the recipe has to install to $DESTDIR$PREFIX")
    }

    fn cargo(&self) -> Result<PathBuf> {
        let mut command = self.tool("cargo", ["build"]);
        // Cargo does not take the same flag twice, nor --release with a profile.
        let given = |flag: &str| self.recipe.options.iter().any(|o| o.starts_with(flag));
        if !given("--bins") {
            command.arg("--bins");
        }
        if !given("--release") && !given("--profile") {
            command.arg("--release");
        }
        if self.locked && !given("--locked") {
            command.arg("--locked");
        }
        command.args(&self.recipe.options);
        // The only reliable way to learn where the executables are.
        command.arg("--message-format=json-render-diagnostics").stdout(Stdio::piped()).stderr(Stdio::piped());
        announce(&command);
        let mut child = command.spawn().map_err(|e| explain(&command, e))?;
        let errors = child.stderr.take().expect("stderr is piped").into();
        let messages = child.stdout.take().expect("stdout is piped").into();
        let (mut log, mut text) = (Log::default(), Vec::new());
        let status = follow(
            &mut child,
            [
                (messages, &mut |bytes| text.extend_from_slice(bytes)),
                (errors, &mut |bytes| log.tee(bytes, io::stderr())),
            ],
        )?;
        if !status.success() {
            return Err(Failure { message: "cargo build failed".into(), log: log.text() }.into());
        }
        let messages = text.split(|&b| b == b'\n').filter_map(|l| serde_json::from_slice::<serde_json::Value>(l).ok());
        let executables: Vec<_> = messages.filter_map(|m| m["executable"].as_str().map(PathBuf::from)).collect();
        self.collect(&executables)
    }

    fn go(&self) -> Result<PathBuf> {
        // By convention, programs are at the top or in cmd/; anywhere else they tend to be
        // helpers for development.
        let output = self.tool("go", ["list", "-f", "{{.Name}}", "."]).stderr(Stdio::null()).output();
        let output = output.map_err(|e| explain(&self.tool("go", ["list"]), e))?;
        let packages = if output.status.success() && output.stdout.trim_ascii() == b"main" {
            "."
        } else if self.source.join("cmd").is_dir() {
            "./cmd/..."
        } else {
            "./..."
        };
        let bin = self.output.join("bin");
        self.user.make_dir(&bin)?;
        let mut command = self.tool("go", ["build", "-trimpath", "-o"]);
        command.arg(&bin).args(&self.recipe.options).arg(packages);
        run(command)?;
        Ok(self.output.to_path_buf())
    }

    fn cmake(&self) -> Result<PathBuf> {
        let dir = self.source.join("pkg-build");
        let mut configure = self.tool("cmake", ["-S", ".", "-B", "pkg-build", "-DCMAKE_BUILD_TYPE=Release"]);
        // CMake replaces what linker flags say about where libraries are, and takes the directories
        // that the compiler gets from LIBRARY_PATH for its own, which it never adds to where
        // programs look. So it gets our directories separately, and only builds use them that way.
        for variable in ["LDFLAGS", "LIBRARY_PATH"] {
            match self.recipe.env.get(variable).map(OsString::from).or_else(|| env::var_os(variable)) {
                Some(value) => configure.env(variable, value),
                None => configure.env_remove(variable),
            };
        }
        let libraries = self.paths.libraries();
        let libraries = libraries.iter().map(|d| format!(";{}", d.display())).collect::<String>();
        configure.arg("-DCMAKE_INSTALL_LIBDIR=lib").arg(format!("-DCMAKE_INSTALL_RPATH=$ORIGIN/../lib{libraries}"));
        // Some projects replace that for some of their programs, as `hyprwm/hyprtoolkit-lua` does.
        // This adds where everything that they link to is, also for those.
        configure.arg("-DCMAKE_INSTALL_RPATH_USE_LINK_PATH=ON");
        configure.arg(option("-DCMAKE_INSTALL_PREFIX=", self.prefix)).args(&self.recipe.options);
        let configured = match run(configure) {
            Ok(log) => log,
            Err(error) => {
                // It remembers what it did not find.
                self.user.remove_dir(&dir)?;
                return Err(error);
            }
        };
        let built = run(self.tool("cmake", ["--build", "pkg-build", "--parallel", &jobs()]))
            .and_then(|_| self.staged(self.tool("cmake", ["--install", "pkg-build"])));
        // Newer versions go on if pkg-config finds a module, but not what that needs. That may be
        // why building fails, so it counts as part of what went wrong, and it has to look again.
        let complaints: Vec<&str> = configured
            .lines()
            .filter(|l| l.contains("', required by '") && l.trim_end().ends_with("not found"))
            .collect();
        match built {
            Err(error) if !complaints.is_empty() => {
                self.user.remove_dir(&dir)?;
                Err(match error.downcast::<Failure>() {
                    Ok(failure) => {
                        Failure { log: format!("{}\n{}", complaints.join("\n"), failure.log), ..failure }.into()
                    }
                    Err(error) => error,
                })
            }
            built => built,
        }
    }

    fn meson(&self) -> Result<PathBuf> {
        self.user.remove_dir(&self.source.join("pkg-build"))?;
        let mut setup = self.tool("meson", ["setup", "pkg-build", "--buildtype=release", "--libdir=lib"]);
        // Unlike the others, it does not let programs find libraries that they bring along.
        let mut flags = variable_of(&setup, "LDFLAGS").unwrap_or_default();
        flags.push(option(" -Wl,-rpath,", &self.prefix.join("lib")));
        setup.env("LDFLAGS", flags).arg(option("--prefix=", self.prefix)).args(&self.recipe.options);
        run(setup)?;
        run(self.tool("meson", ["compile", "-C", "pkg-build", "-j", &jobs()]))?;
        self.staged(self.tool("meson", ["install", "-C", "pkg-build", "--no-rebuild"]))
    }

    fn autotools(&self) -> Result<PathBuf> {
        if !self.source.join("configure").exists() {
            run(self.tool("autoreconf", ["--force", "--install"]))?;
        }
        let mut configure = self.tool("./configure", [""; 0]);
        configure.arg(option("--prefix=", self.prefix)).args(&self.recipe.options);
        run(configure)?;
        run(self.tool("make", ["-j", &jobs()]))?;
        self.staged(self.tool("make", ["install"]))
    }

    fn make(&self) -> Result<PathBuf> {
        let make = |args: &[&str], prefix: &Path| {
            let mut command = self.tool("make", args);
            command.args(&self.recipe.options);
            command.arg(option("PREFIX=", prefix)).arg(option("prefix=", prefix));
            command
        };
        run(make(&["-j", &jobs()], self.prefix))?;
        let can_install = make(&["-n", "install"], self.output).stdout(Stdio::null()).stderr(Stdio::null()).status();
        if can_install.is_ok_and(|s| s.success()) {
            // Handwritten makefiles often ignore DESTDIR, but hardly ever the prefix.
            self.user.make_dir(self.output)?;
            let mut install = make(&["install"], self.output);
            install.env_remove("DESTDIR");
            run(install)?;
            return Ok(self.output.to_path_buf());
        }
        let found = extract::find_binaries(self.source, self.name, self.bin, &Platform::host())
            .context("the makefile has no install target")?;
        self.collect(&found.into_iter().map(|b| self.source.join(b.path)).collect::<Vec<_>>())
    }

    /// Runs an install command that supports `DESTDIR`.
    fn staged(&self, mut command: Command) -> Result<PathBuf> {
        command.env("DESTDIR", self.output);
        run(command)?;
        self.installed()
    }

    /// The files that were installed with `DESTDIR`.
    fn installed(&self) -> Result<PathBuf> {
        let dir = self.output.join(self.prefix.strip_prefix("/").unwrap_or(self.prefix));
        if !dir.is_dir() {
            bail!("the build system did not install anything");
        }
        Ok(dir)
    }

    /// Puts just the given executables into the output.
    fn collect(&self, executables: &[PathBuf]) -> Result<PathBuf> {
        if executables.is_empty() {
            bail!("the project does not build any executables");
        }
        let bin = self.output.join("bin");
        self.user.make_dir(&bin)?;
        let mut copy = self.tool("cp", ["--"]);
        copy.args(executables).arg(&bin);
        run(copy)?;
        Ok(self.output.to_path_buf())
    }

    fn tool<S: AsRef<OsStr>>(&self, program: &str, args: impl IntoIterator<Item = S>) -> Command {
        let mut command = self.user.build_command(program);
        if let Some(sandbox) = self.sandbox {
            sandbox.confine(&mut command, Some(self.prefix));
        }
        // We have to understand the errors.
        command.current_dir(self.source).args(args).env("LC_ALL", "C.UTF-8").envs(&self.recipe.env);
        self.paths.apply(&mut command);
        command
    }
}

/// Where the packages are that this one needs.
#[derive(Default)]
pub struct Paths {
    pub prefixes: Vec<PathBuf>,
    /// Where pkg-config finds other names for what the system has.
    pub aliases: Option<PathBuf>,
}

impl Paths {
    fn dirs(&self, names: &[&str]) -> Vec<PathBuf> {
        let dirs = self.prefixes.iter().flat_map(|p| names.iter().map(move |n| p.join(n)));
        dirs.filter(|d| d.is_dir()).collect()
    }

    fn libraries(&self) -> Vec<PathBuf> {
        self.dirs(&["lib", "lib64"])
    }

    /// Makes compilers and build systems look there.
    fn apply(&self, command: &mut Command) {
        let libraries = self.libraries();
        let mut pkg_config = self.dirs(&["lib/pkgconfig", "lib64/pkgconfig", "share/pkgconfig"]);
        pkg_config.extend(self.aliases.iter().filter(|d| d.is_dir()).cloned());
        let search = [
            ("PATH", self.dirs(&["bin"])),
            ("PKG_CONFIG_PATH", pkg_config),
            ("CMAKE_PREFIX_PATH", self.prefixes.clone()),
            ("CPATH", self.dirs(&["include"])),
            ("LIBRARY_PATH", libraries.clone()),
        ];
        for (variable, dirs) in search.into_iter().filter(|(_, dirs)| !dirs.is_empty()) {
            let before = variable_of(command, variable).unwrap_or_default();
            let all = dirs.into_iter().chain(env::split_paths(&before).filter(|p| !p.as_os_str().is_empty()));
            command.env(variable, env::join_paths(all).unwrap_or(before));
        }
        // The result has to find them too, and without any help from the environment.
        let flags: Vec<String> = libraries.iter().map(|d| format!("-Wl,-rpath,{}", d.display())).collect();
        for (variable, flags) in [
            ("LDFLAGS", flags.join(" ")),
            ("CGO_LDFLAGS", flags.join(" ")),
            ("RUSTFLAGS", flags.iter().map(|f| format!("-Clink-arg={f}")).collect::<Vec<_>>().join(" ")),
        ] {
            if flags.is_empty() {
                continue;
            }
            // Before any others, because the first directory that has a library wins.
            let mut value = OsString::from(flags);
            if let Some(before) = variable_of(command, variable) {
                value.push(" ");
                value.push(before);
            }
            command.env(variable, value);
        }
    }
}

/// What a command will see in its environment.
fn variable_of(command: &Command, name: &str) -> Option<OsString> {
    match command.get_envs().find(|(key, _)| *key == name) {
        Some((_, value)) => value.map(OsStr::to_os_string),
        None => env::var_os(name),
    }
}

/// How many things to compile at once. C++ compilers easily take more than a gigabyte each, and
/// running out of memory is much worse than taking a little longer.
fn jobs() -> String {
    const PER_JOB: u64 = 1_200_000;
    let cores = thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let info = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let available = info.lines().find_map(|l| l.strip_prefix("MemAvailable:")?.split_whitespace().next()?.parse().ok());
    available.map_or(cores, |kilobytes: u64| cores.min(kilobytes / PER_JOB).max(1)).to_string()
}

fn option(name: &str, path: &Path) -> OsString {
    let mut option = OsString::from(name);
    option.push(path);
    option
}

/// A command that did not work, with what it had to say.
#[derive(Debug)]
pub struct Failure {
    message: String,
    pub log: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for Failure {}

fn announce(command: &Command) {
    let words = std::iter::once(command.get_program()).chain(command.get_args());
    let words: Vec<_> = words.map(|w| w.to_string_lossy()).collect();
    // The housekeeping is not interesting.
    if words[0] != "cp" {
        println!("$ {}", words.join(" "));
    }
}

/// Runs a command, showing its output while keeping it.
/// Returns what it had to say.
fn run(mut command: Command) -> Result<String> {
    announce(&command);
    let program = command.get_program().to_string_lossy().into_owned();
    let (reader, writer) = io::pipe()?;
    command.stdout(writer.try_clone()?).stderr(writer);
    let mut child = command.spawn().map_err(|e| explain(&command, e))?;
    // It holds on to its end of the pipe, which would keep us waiting for more.
    drop(command);
    let mut log = Log::default();
    if !follow(&mut child, [(reader.into(), &mut |bytes| log.tee(bytes, io::stdout()))])?.success() {
        return Err(Failure { message: format!("{program} failed"), log: log.text() }.into());
    }
    Ok(log.text())
}

/// The end of what a command has written.
#[derive(Default)]
struct Log(Vec<u8>);

impl Log {
    fn tee(&mut self, bytes: &[u8], mut output: impl Write) {
        const KEPT: usize = 1 << 20;
        let _ = output.write_all(bytes).and_then(|()| output.flush());
        self.0.extend_from_slice(bytes);
        if self.0.len() > 2 * KEPT {
            self.0.drain(..self.0.len() - KEPT);
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0).into_owned()
    }
}

type Sink<'a> = &'a mut dyn FnMut(&[u8]);

/// Passes on what a command writes until it is done. That is not when its output ends, because it
/// can leave something running in the background that keeps the other end of the pipe.
fn follow<const N: usize>(child: &mut Child, pipes: [(OwnedFd, Sink); N]) -> Result<ExitStatus> {
    // More than fits into a pipe, so anything after that is not from the command itself.
    const MAX_LEFT: usize = 1 << 20;
    let mut pipes = pipes.map(|(pipe, sink)| (Some(fs::File::from(pipe)), sink));
    let mut status = None;
    let mut left = 0;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        if pipes.iter().all(|(pipe, _)| pipe.is_none()) {
            return Ok(child.wait()?);
        }
        status = if status.is_some() { status } else { child.try_wait()? };
        // Negative ones get ignored.
        let descriptor = |pipe: &Option<fs::File>| pipe.as_ref().map_or(-1, |p| p.as_raw_fd());
        let poll = |pipe| libc::pollfd { fd: descriptor(pipe), events: libc::POLLIN, revents: 0 };
        let mut polled = pipes.each_ref().map(|(pipe, _)| poll(pipe));
        // SAFETY: the pointer and length are those of an array that outlives the call.
        let ready = unsafe { libc::poll(polled.as_mut_ptr(), N as _, if status.is_some() { 0 } else { 100 }) };
        if ready < 0 && io::Error::last_os_error().kind() != ErrorKind::Interrupted {
            return Err(io::Error::last_os_error()).context("cannot wait for output");
        }
        if let Some(status) = status.filter(|_| ready == 0 || left > MAX_LEFT) {
            return Ok(status);
        }
        for ((pipe, sink), polled) in pipes.iter_mut().zip(polled) {
            if ready > 0
                && polled.revents != 0
                && let Some(file) = pipe
            {
                match file.read(&mut buffer) {
                    Ok(0) | Err(_) => *pipe = None,
                    Ok(n) => {
                        sink(&buffer[..n]);
                        left += if status.is_some() { n } else { 0 };
                    }
                }
            }
        }
    }
}

fn explain(command: &Command, error: io::Error) -> anyhow::Error {
    let program = command.get_program().to_string_lossy().into_owned();
    if error.kind() == ErrorKind::NotFound {
        let message = format!("building this needs {program}, which is not installed");
        return Failure { message, log: format!("{program}: command not found") }.into();
    }
    anyhow::Error::new(error).context(format!("cannot run {program}"))
}

/// Copies what was built, except for git's own files at the top.
///
/// Reading happens as the user. Otherwise, a build could leave a symlink to something that only
/// root can read, and have it installed for everybody to see.
pub fn copy_files(user: &Invoker, from: &Path, to: &Path) -> Result<()> {
    let mut command = user.command("tar");
    command.args(["--exclude=./.git", "-cf", "-", "-C"]).arg(from).arg(".").stdout(Stdio::piped());
    let mut child = command.spawn().map_err(|e| explain(&command, e))?;
    let mut output = child.stdout.take().expect("stdout is piped");
    let unpacked = tar::Archive::new(&mut output).unpack(to);
    // There is padding at the end, and tar would fail if nobody read it.
    let drained = io::copy(&mut output, &mut io::sink());
    drop(output);
    if !child.wait()?.success() {
        bail!("cannot read {}", from.display());
    }
    unpacked.and(drained.map(drop)).with_context(|| format!("cannot copy {}", from.display()))
}
