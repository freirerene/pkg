//! Understanding from its output what a failed build is missing.

use std::fmt;

use crate::version::Version;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    PkgConfig,
    CMake,
    Header,
    Library,
    Program,
}

/// Something that has to be there for building.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    pub kind: Kind,
    pub name: String,
    pub minimum: Option<String>,
    /// What would do just as well, best first.
    pub others: Vec<Need>,
}

impl Need {
    pub fn new(kind: Kind, name: &str) -> Self {
        Need { kind, name: name.into(), minimum: None, others: Vec::new() }
    }

    pub fn program(name: &str) -> Self {
        Self::new(Kind::Program, name)
    }

    /// Reads `name`, `name>=1.2` or `name >= 1.2`.
    fn with_version(kind: Kind, text: &str) -> Self {
        let end = text.find(['<', '>', '=', '!', ' ']).unwrap_or(text.len());
        let minimum = text[end..].trim().strip_prefix(">=").or_else(|| text[end..].trim().strip_prefix('='));
        let minimum = minimum.map(|v| v.trim().to_string()).filter(|v| Version::parse(v).is_some());
        Need { minimum, ..Need::new(kind, &text[..end]) }
    }

    /// Reads what a recipe asks for: `pkgconfig(name) >= 1.2`, `program(name)` and so on.
    /// Returns `None` if it is nothing of the kind.
    pub fn parse(text: &str) -> Option<Self> {
        let (kind, rest) = text.split_once('(')?;
        let (name, version) = rest.split_once(')')?;
        let kind = match kind {
            "pkgconfig" => Kind::PkgConfig,
            "cmake" => Kind::CMake,
            "header" => Kind::Header,
            "library" => Kind::Library,
            "program" => Kind::Program,
            _ => return None,
        };
        let minimum = Self::with_version(kind, version).minimum;
        Some(Need { minimum, ..Need::new(kind, name) }).filter(Need::is_plausible)
    }

    /// The name goes into queries and URLs, and comes from whatever a build printed.
    pub fn is_plausible(&self) -> bool {
        let allowed = |c: char| c.is_ascii_alphanumeric() || "._+-/".contains(c);
        self.name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && self.name.chars().all(allowed)
            && !self.name.contains("..")
            && (self.kind == Kind::Header || !self.name.contains('/'))
    }
}

impl fmt::Display for Need {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            Kind::Header => write!(f, "the header {}", self.name),
            Kind::Library => write!(f, "the library {}", self.name),
            _ => write!(f, "{}", self.name),
        }?;
        self.minimum.as_ref().map_or(Ok(()), |m| write!(f, " >= {m}"))?;
        self.others.iter().try_for_each(|other| write!(f, " or {other}"))
    }
}

/// The text between two others, if both are there.
fn between<'a>(text: &'a str, before: &str, after: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(before)?;
    rest.split_once(after).map(|(found, _)| found)
}

/// `("x", "y")` for "Package 'x', required by 'y', not found".
fn required_by(line: &str) -> Option<(&str, &str)> {
    let (name, rest) = between(line, "Package '", " not found")?.split_once("', required by '")?;
    Some((name, rest.trim_end_matches(',').trim_end_matches('\'')))
}

/// Finds out what is missing from the output of a build that failed. Projects also look for
/// things that they can do without, so this only goes by what is part of an error.
pub fn parse(log: &str) -> Vec<Need> {
    let log = strip_escapes(log);
    let mut needs = Vec::new();
    let mut optional = Vec::new();
    let mut errors = cmake_errors(&log);
    // Some failures only say that something was not found, and the details are further up.
    let mut use_optional = log.contains("configure: error") || log.contains("ERROR: Dependency");
    for error in errors.drain(..) {
        use_optional |= error.contains("A required package was not found");
        needs.extend(in_cmake_error(&error));
    }
    // The module that CMake is checking on its own, while pkg-config says what is wrong with it.
    let mut checking: Option<String> = None;
    // Modules that are there, with what they need and is not.
    let mut deeper: Vec<(String, Need)> = Vec::new();
    for line in log.lines().map(str::trim) {
        if let Some(spec) = between(line, "Checking for module '", "'") {
            checking = Some(Need::with_version(Kind::PkgConfig, spec).name);
        } else if line.starts_with("-- ") && !line.starts_with("--  ") {
            checking = None;
        }
        needs.extend(in_line(line));
        optional.extend(in_pkg_config_line(line));
        // What a dependency needs is never optional.
        if let Some((name, by)) = required_by(line) {
            needs.push(Need::new(Kind::PkgConfig, name));
            if by != "virtual:world" {
                deeper.push((by.to_string(), Need::new(Kind::PkgConfig, name)));
            }
        }
        let requirement = between(line, "Package dependency requirement '", "' could not be satisfied")
            .or_else(|| between(line, "Requested '", "' but version"));
        if let (Some(module), Some(requirement)) = (&checking, requirement) {
            let need = Need::with_version(Kind::PkgConfig, requirement);
            if need.name != *module {
                deeper.push((module.clone(), need));
            }
        }
    }
    if use_optional {
        needs.extend(optional);
    }
    // A module that is there, but needs another that is not: only that one is missing.
    let needs = needs.into_iter().flat_map(|need| {
        let instead = deeper.iter().filter(|(module, _)| need.kind == Kind::PkgConfig && *module == need.name);
        let instead: Vec<Need> = instead.map(|(_, n)| n.clone()).collect();
        if instead.is_empty() { vec![need] } else { instead }
    });

    let mut unique: Vec<Need> = Vec::new();
    for need in needs.into_iter().filter(Need::is_plausible) {
        match unique.iter_mut().find(|n| n.kind == need.kind && n.name == need.name) {
            Some(known) => known.minimum = known.minimum.take().or(need.minimum),
            None => unique.push(need),
        }
    }
    unique
}

fn strip_escapes(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next_if_eq(&'[').is_some() {
                chars.by_ref().find(|c| c.is_ascii_alphabetic());
            }
        } else {
            result.push(c);
        }
    }
    result
}

/// CMake's error messages, each on a single line. It wraps them, and indents all but the start.
fn cmake_errors(log: &str) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    let mut inside = false;
    for line in log.lines() {
        if line.starts_with("CMake Error") {
            inside = true;
            errors.push(line.into());
        } else if inside && (line.is_empty() || line.starts_with("  ")) {
            let error = errors.last_mut().expect("there is one when inside");
            error.push(' ');
            error.push_str(line.trim());
        } else {
            inside = false;
        }
    }
    errors
}

fn in_cmake_error(error: &str) -> Vec<Need> {
    let mut needs = Vec::new();
    if let Some((_, list)) = error.split_once("required packages were not found:") {
        // " - one>=1.2 - two >= 3"
        needs.extend(list.split(" - ").skip(1).map(|item| Need::with_version(Kind::PkgConfig, item.trim())));
    }
    if let Some(list) = between(error, "None of the required '", "' found") {
        // "lua55;lua>=5.5;lua<5.6": any of them will do. Upper limits cannot be looked up.
        let mut all = list.split(';').filter(|item| !item.contains('<'));
        if let Some(first) = all.next() {
            let parse = |item: &str| Need::with_version(Kind::PkgConfig, item.trim());
            let others = all.map(parse).filter(Need::is_plausible).collect();
            needs.push(Need { others, ..parse(first) });
        }
    }
    if let Some((_, rest)) = error.split_once("Could NOT find ") {
        let name = rest.split([' ', ':', ',']).next().unwrap_or_default();
        needs.push(match name {
            "PkgConfig" => Need::program("pkg-config"),
            _ => Need {
                minimum: between(rest, "at least version \"", "\"").map(Into::into),
                ..Need::new(Kind::CMake, name)
            },
        });
        if let Some(version) = between(rest, "required is at least \"", "\"") {
            needs.last_mut().expect("just pushed").minimum = Some(version.into());
        }
    }
    if let Some((_, rest)) = error.split_once("package configuration file provided by \"") {
        let name = rest.split('"').next().unwrap_or_default();
        let minimum = between(rest, "(requested version ", ")").map(Into::into);
        needs.push(Need { minimum, ..Need::new(Kind::CMake, name) });
    }
    if let Some((_, rest)) = error.split_once("configuration file for package \"") {
        let name = rest.split('"').next().unwrap_or_default();
        let minimum = between(rest, "requested version \"", "\"").map(Into::into);
        needs.push(Need { minimum, ..Need::new(Kind::CMake, name) });
    }
    if let Some((_, rest)) = error.split_once("using the following names: ") {
        let name = rest.split([',', ' ']).next().unwrap_or_default();
        needs.push(Need::new(Kind::Library, name.trim_start_matches("lib")));
        needs.push(Need::program(name));
    }
    if error.contains("CMAKE_CXX_COMPILER") {
        needs.push(Need::program("c++"));
    } else if error.contains("CMAKE_C_COMPILER") {
        needs.push(Need::program("cc"));
    }
    if let Some(generator) = between(error, "build program corresponding to \"", "\"") {
        needs.push(Need::program(if generator.contains("Ninja") { "ninja" } else { "make" }));
    }
    for what in [" interpreter not found", " executable not found", " program not found"] {
        if let Some((before, _)) = error.split_once(what) {
            needs.push(Need::program(&before.rsplit(' ').next().unwrap_or_default().to_lowercase()));
        }
    }
    needs
}

fn in_pkg_config_line(line: &str) -> Option<Need> {
    let found = between(line, "No package '", "' found")
        .or_else(|| between(line, "Package '", "' not found"))
        .or_else(|| between(line, "Package ", " was not found in the pkg-config search path"))
        .or_else(|| between(line, "Requested '", "' but version"))
        .or_else(|| between(line, "Package dependency requirement '", "' could not be satisfied"))?;
    Some(Need::with_version(Kind::PkgConfig, found))
}

fn in_line(line: &str) -> Vec<Need> {
    let mut needs = Vec::new();
    let mut push = |kind, name: &str| needs.push(Need::new(kind, name.trim_matches(['\'', '"', '`'])));

    // Compilers and linkers.
    if let Some((_, rest)) = line.split_once("fatal error: ") {
        let name = rest.strip_suffix(": No such file or directory").or_else(|| rest.strip_suffix(" file not found"));
        if let Some(name) = name {
            push(Kind::Header, name);
        }
    }
    for text in ["cannot find -l", "unable to find library -l", "library not found for -l"] {
        if let Some((_, rest)) = line.split_once(text) {
            push(Kind::Library, rest.split([':', ' ']).next().unwrap_or_default());
        }
    }

    // Missing programs, as told by shells, make, env, Go and Rust.
    let program = line
        .strip_suffix(": command not found")
        .or_else(|| {
            line.strip_suffix(": not found").filter(|_| line.starts_with("sh: ") || line.starts_with("/bin/sh: "))
        })
        .or_else(|| {
            let rest = line.strip_suffix(": No such file or directory")?;
            (line.starts_with("make") || line.contains("env: ")).then_some(rest)
        })
        .map(|rest| rest.rsplit(": ").next().unwrap_or(rest))
        .or_else(|| between(line, "exec: \"", "\": executable file not found"))
        .or_else(|| between(line, "linker `", "` not found"))
        .or_else(|| between(line, "is `", "` not installed?"))
        .or_else(|| between(line, "failed to find tool \"", "\""));
    if let Some(program) = program {
        push(Kind::Program, program);
    }

    // Autotools.
    if line.contains("no acceptable C compiler found") {
        push(Kind::Program, "cc");
    }
    if line.contains("The pkg-config script could not be found")
        || line.contains("pkg-config command could not be found")
    {
        push(Kind::Program, "pkg-config");
    }

    // Meson.
    if let Some((_, error)) = line.split_once("ERROR: ") {
        if error.contains("pkg-config") && error.contains("not found") && !error.starts_with("Dependency") {
            push(Kind::Program, "pkg-config");
        }
        if let Some(name) = between(error, "Dependency \"", "\" not found") {
            push(Kind::PkgConfig, name);
        }
        if let Some(name) = between(error, "Program '", "' not found") {
            push(Kind::Program, name.split(' ').next().unwrap_or_default());
        }
        if let Some(name) = between(error, "library '", "' not found") {
            push(Kind::Library, name);
        }
        if error.starts_with("Unknown compiler") {
            push(Kind::Program, if error.contains("c++") { "c++" } else { "cc" });
        }
        if error.contains("Could not detect Ninja") {
            push(Kind::Program, "ninja");
        }
        // "Dependency lookup for x with method 'pkgconfig' failed: Invalid version, need 'x' ['>= 2'] found '1'."
        if let Some((_, rest)) = error.split_once("Invalid version, need '")
            && let Some((name, rest)) = rest.split_once('\'')
        {
            let version = between(rest, "['", "'").unwrap_or_default();
            needs.push(Need::with_version(Kind::PkgConfig, &format!("{name}{version}")));
        }
    }

    // Rust's -sys crates.
    if let Some(name) = between(line, "system library `", "` required by crate") {
        needs.push(Need::new(Kind::PkgConfig, name));
    }
    if line.contains("Could not find directory of OpenSSL installation") {
        needs.push(Need::new(Kind::PkgConfig, "openssl"));
    }
    needs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(log: &str) -> Vec<String> {
        parse(log).iter().map(|n| format!("{:?} {n}", n.kind)).collect()
    }

    #[test]
    fn what_is_there_but_needs_more() {
        // As CMake's pkg-config module and pkgconf say it.
        let error = "CMake Error at /usr/share/cmake/Modules/FindPkgConfig.cmake:1093 (message):\n\
                     \x20 The following required packages were not found:\n\n\
                     \x20  - hyprtoolkit-lua>=0.1.0\n\n\
                     Call Stack (most recent call first):\n  CMakeLists.txt:172 (pkg_check_modules)\n\n";
        let log = format!(
            "-- Checking for module 'hyprtoolkit-lua>=0.1.0'\n\
             --   Package 'lua5.5', required by 'hyprtoolkit-lua', not found\n{error}"
        );
        assert_eq!(found(&log), ["PkgConfig lua5.5"]);
        let log = format!(
            "-- Checking for module 'hyprtoolkit-lua>=0.1.0'\n\
             --   Package dependency requirement 'hyprtoolkit >= 0.6' could not be satisfied.\n\
             Package 'hyprtoolkit' has version '0.5.0', required version is '>= 0.6'\n{error}"
        );
        assert_eq!(found(&log), ["PkgConfig hyprtoolkit >= 0.6"]);
        // With the old pkg-config, and when it is about the module itself.
        let log = format!(
            "-- Checking for module 'hyprtoolkit-lua>=0.1.0'\n\
             --   Requested 'hyprtoolkit-lua >= 0.1.0' but version of hyprtoolkit-lua is 0.0.9\n{error}"
        );
        assert_eq!(found(&log), ["PkgConfig hyprtoolkit-lua >= 0.1.0"]);
        // Which of several it was about is not known.
        let log = format!(
            "-- Checking for modules 'hyprtoolkit-lua>=0.1.0;other'\n\
             --   Package dependency requirement 'hyprtoolkit >= 0.6' could not be satisfied.\n{error}"
        );
        assert_eq!(found(&log), ["PkgConfig hyprtoolkit-lua >= 0.1.0"]);
    }

    #[test]
    fn cmake() {
        // Optional packages are mentioned the same way, just not as an error.
        let log = "-- Could NOT find Doxygen (missing: DOXYGEN_EXECUTABLE)\n\
                   --   No package 'udis86' found\n\
                   CMake Error at /usr/share/cmake/Modules/FindPkgConfig.cmake:1093 (message):\n\
                   \x20 The following required packages were not found:\n\n\
                   \x20  - aquamarine>=0.15.0\n   - hyprlang >= 0.6\n   - uuid\n\n\
                   Call Stack (most recent call first):\n  CMakeLists.txt:167 (pkg_check_modules)\n\n\
                   -- Configuring incomplete, errors occurred!\n";
        assert_eq!(found(log), ["PkgConfig aquamarine >= 0.15.0", "PkgConfig hyprlang >= 0.6", "PkgConfig uuid"]);

        let log = "CMake Error at CMakeLists.txt:24 (find_package):\n\
                   \x20 Could not find a package configuration file provided by\n\
                   \x20 \"hyprwayland-scanner\" (requested version 0.4.0) with any of the following\n\
                   \x20 names:\n\n    hyprwayland-scannerConfig.cmake\n";
        assert_eq!(found(log), ["CMake hyprwayland-scanner >= 0.4.0"]);

        let log = "CMake Error at /usr/share/cmake/Modules/FindPackageHandleStandardArgs.cmake:290 (message):\n\
                   \x20 Could NOT find OpenGL (missing: OPENGL_opengl_LIBRARY OPENGL_gles3_LIBRARY\n\
                   \x20 OPENGL_INCLUDE_DIR GLES3)\n";
        assert_eq!(found(log), ["CMake OpenGL"]);
        assert_eq!(
            found("CMake Error at x:1 (message):\n  Could NOT find PkgConfig (missing: X)"),
            ["Program pkg-config"]
        );
        let log = "CMake Error at x:1 (message):\n  Could NOT find ZLIB: Found unsuitable version \"1.0\", but required\n  is at least \"1.2\" (found x)";
        assert_eq!(found(log), ["CMake ZLIB >= 1.2"]);
        assert_eq!(
            found("CMake Error at CMakeLists.txt:2 (project):\n  No CMAKE_CXX_COMPILER could be found.\n"),
            ["Program c++"]
        );
        let log = "CMake Error: CMake was unable to find a build program corresponding to \"Unix Makefiles\".  CMAKE_MAKE_PROGRAM is not set.";
        assert_eq!(found(log), ["Program make"]);
        let log = "CMake Error at x:1 (message):\n  Python3 interpreter not found, which is required for the build\n";
        assert_eq!(found(log), ["Program python3"]);
        let log = "CMake Error at /usr/share/cmake/Modules/FindPkgConfig.cmake:1203 (message):\n\
                   \x20 None of the required 'lua55;lua-5.5;lua>=5.5;lua<5.6' found\n";
        assert_eq!(found(log), ["PkgConfig lua55 or lua-5.5 or lua >= 5.5"]);
        // Found, but not what it needs in turn.
        assert_eq!(found("--   Package 'libffi', required by 'wayland-client', not found"), ["PkgConfig libffi"]);
    }

    #[test]
    fn meson_and_autotools() {
        assert_eq!(
            found("meson.build:9:0: ERROR: Dependency \"x-1.0\" not found, tried pkgconfig"),
            ["PkgConfig x-1.0"]
        );
        let log = "meson.build:9:0: ERROR: Dependency lookup for x with method 'pkgconfig' failed: Invalid version, need 'x' ['>= 2.1'] found '1.0'.";
        assert_eq!(found(log), ["PkgConfig x >= 2.1"]);
        assert_eq!(found("meson.build:1:0: ERROR: Unknown compiler(s): [['cc'], ['gcc']]"), ["Program cc"]);
        assert_eq!(
            found("meson.build:1:0: ERROR: Program 'glib-mkenums mkenums' not found or not executable"),
            ["Program glib-mkenums"]
        );
        let log = "configure: error: Package requirements (foo >= 1.2) were not met:\n\nNo package 'foo' found\n";
        assert_eq!(found(log), ["PkgConfig foo"]);
        assert_eq!(found("configure: error: no acceptable C compiler found in $PATH"), ["Program cc"]);
    }

    #[test]
    fn compiling() {
        for (log, expected) in [
            ("a.c:1:10: fatal error: GL/gl.h: No such file or directory", "Header the header GL/gl.h"),
            ("\x1b[1ma.c:1:10: \x1b[31mfatal error: \x1b[0m'zlib.h' file not found", "Header the header zlib.h"),
            ("/usr/bin/ld: cannot find -lgif: No such file or directory", "Library the library gif"),
            ("bash: line 1: flex: command not found", "Program flex"),
            ("/bin/sh: 1: flex: not found", "Program flex"),
            ("make[1]: flex: No such file or directory", "Program flex"),
            ("/usr/bin/env: 'python3': No such file or directory", "Program python3"),
            ("error: linker `cc` not found", "Program cc"),
            ("cgo: C compiler \"gcc\" not found: exec: \"gcc\": executable file not found in $PATH", "Program gcc"),
            ("  The system library `openssl` required by crate `openssl-sys` was not found.", "PkgConfig openssl"),
        ] {
            assert_eq!(found(log), [expected], "{log}");
        }
        assert_eq!(found("a.c:1:10: fatal error: ../../evil; rm: No such file or directory"), [""; 0]);
        assert_eq!(found("error: expected ';'"), [""; 0]);
    }

    #[test]
    fn declared() {
        let parse = |text| Need::parse(text).map(|n| format!("{:?} {n}", n.kind));
        assert_eq!(parse("pkgconfig(x-1.0) >= 1.2"), Some("PkgConfig x-1.0 >= 1.2".into()));
        assert_eq!(parse("program(flex)"), Some("Program flex".into()));
        assert_eq!((parse("owner/repo"), parse("program(a b)"), parse("thing(x)")), (None, None, None));
    }
}
