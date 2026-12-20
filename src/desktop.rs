//! What a package adds to the desktop and to shells: entries for the application menu with their
//! icons, sessions for the login screen, manual pages and completions.
//!
//! These are files below `share`, which others only look for in a few places. So like commands,
//! they get linked from there.

use std::{
    fs::{self, Permissions},
    io,
    ops::Range,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::extract::{self, Binary};

pub const MENU: &str = "applications";
const SESSIONS: [&str; 2] = ["wayland-sessions", "xsessions"];

const MANUALS: &str = "man";
const BASH: &str = "bash-completion/completions";
const ZSH: &str = "zsh/site-functions";
const FISH: &str = "fish/vendor_completions.d";

/// Directories below `share` that get linked, and the kinds of files in them. No kinds means that
/// anything goes.
pub const DIRS: [(&str, &[&str]); 9] = [
    (MENU, &["desktop"]),
    ("icons/hicolor", &["png", "svg", "xpm"]),
    (SESSIONS[0], &["desktop"]),
    (SESSIONS[1], &["desktop"]),
    // Which programs a desktop uses to show file dialogs and the like.
    ("xdg-desktop-portal", &["conf"]),
    (MANUALS, &[]),
    (BASH, &[]),
    (ZSH, &[]),
    (FISH, &["fish"]),
];

/// A file that others look for below `share`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shared {
    /// Where it has to be, relative to the `share` directory of the system or the user.
    pub name: PathBuf,
    /// Where it is, relative to the package's files.
    pub path: PathBuf,
}

impl Shared {
    pub fn is_menu_entry(&self) -> bool {
        self.name.starts_with(MENU)
    }

    pub fn is_session(&self) -> bool {
        SESSIONS.iter().any(|dir| self.name.starts_with(dir))
    }

    /// How to call it in a message.
    pub fn title(&self) -> String {
        self.name.file_stem().unwrap_or_default().to_string_lossy().into_owned()
    }
}

/// The program without which an entry stays hidden, if it names one.
pub fn required_program(entry: &Path) -> Option<String> {
    let text = fs::read_to_string(entry).ok()?;
    let main = text.lines().skip_while(|l| l.trim() != "[Desktop Entry]").skip(1).take_while(|l| !l.starts_with('['));
    let mut values = main.filter_map(|l| l.split_once('=').filter(|(key, _)| key.trim() == "TryExec"));
    values.next().map(|(_, value)| value.trim().to_string())
}

/// What to do for sessions to show up. GDM, SDDM and others look in `/usr/local/share`, but
/// LightDM has to be told.
pub fn login_screen_advice() -> Option<String> {
    let service = fs::read_link("/etc/systemd/system/display-manager.service").ok()?;
    lightdm_advice(&service, &fs::read_to_string(LIGHTDM).unwrap_or_default())
}

fn lightdm_advice(service: &Path, config: &str) -> Option<String> {
    let is_set = |line: &str| line.trim().starts_with("sessions-directory") && line.contains("/usr/local/share/");
    if service.file_name()? != "lightdm.service" || config.lines().any(is_set) {
        return None;
    }
    Some(format!(
        "LightDM does not look in /usr/local/share; in {LIGHTDM}, below [LightDM], set\n  \
         sessions-directory=/usr/share/lightdm/sessions:/usr/share/xsessions:/usr/share/wayland-sessions\
         :/usr/local/share/xsessions:/usr/local/share/wayland-sessions"
    ))
}

const LIGHTDM: &str = "/etc/lightdm/lightdm.conf";

/// Where a package will be once it is installed.
pub struct Place<'a> {
    pub prefix: &'a Path,
    pub bin_dir: &'a Path,
    pub binaries: &'a [Binary],
}

/// Finds what a package has for others to find, and makes its entries run the installed commands.
/// `files` are not in their final place yet.
pub fn prepare(files: &Path, place: &Place) -> Result<Vec<Shared>> {
    let files = files.canonicalize()?;
    let mut shared = Vec::new();
    // Symlinks are fine, but not to something that is not part of the package.
    let is_own = |path: &Path| path.canonicalize().is_ok_and(|real| real.starts_with(&files) && real.is_file());
    let Some(share) = share_dir(&files)? else { return loose(&files, place, shared, is_own) };
    for (dir, extensions) in DIRS {
        let mut found = Vec::new();
        walk(&files.join(&share).join(dir), &mut |path| found.push(path.to_path_buf()))?;
        found.sort();
        for path in found {
            let is_wanted =
                extensions.is_empty() || path.extension().is_some_and(|e| extensions.iter().any(|x| e == *x));
            let is_clean = path.to_str().is_some_and(|p| !p.contains(char::is_control));
            if !is_wanted || !is_own(&path) || !is_clean {
                continue;
            }
            if extensions == ["desktop"] {
                let Some(text) = fs::read_to_string(&path).ok().and_then(|t| adapt(&t, place)) else { continue };
                // It may be a link to one that is also in another directory.
                fs::remove_file(&path)?;
                fs::write(&path, text)?;
                fs::set_permissions(&path, Permissions::from_mode(0o644))?;
            }
            let path = path.strip_prefix(&files)?.to_path_buf();
            shared.push(Shared { name: path.strip_prefix(&share)?.to_path_buf(), path });
        }
    }
    loose(&files, place, shared, is_own)
}

/// Adds manual pages and completions that are anywhere else, which is common in releases.
fn loose(files: &Path, place: &Place, mut shared: Vec<Shared>, is_own: impl Fn(&Path) -> bool) -> Result<Vec<Shared>> {
    let mut found = Vec::new();
    walk(files, &mut |path| found.push(path.to_path_buf()))?;
    found.sort();
    for path in found.iter().filter(|p| is_own(p)) {
        let file = path.file_name().unwrap_or_default().to_string_lossy();
        let name = place.binaries.iter().find_map(|b| role(&file, &b.name));
        if let Some(name) = name
            && shared.iter().all(|s| s.name != name)
        {
            shared.push(Shared { name, path: path.strip_prefix(files)?.to_path_buf() });
        }
    }
    Ok(shared)
}

/// Where a file has to be, judging by its name, if it is about the given command.
fn role(file: &str, command: &str) -> Option<PathBuf> {
    if let Some(rest) = file.strip_prefix(command) {
        return match rest {
            ".1" | ".1.gz" => Some(Path::new(MANUALS).join("man1").join(file)),
            ".bash" | ".bash-completion" | "-completion.bash" => Some(Path::new(BASH).join(command)),
            ".fish" => Some(Path::new(FISH).join(file)),
            _ => None,
        };
    }
    (file.strip_prefix('_') == Some(command)).then(|| Path::new(ZSH).join(file))
}

/// The package's `share` directory, relative to `files`.
fn share_dir(files: &Path) -> Result<Option<PathBuf>> {
    let tops = [PathBuf::new(), extract::top_dir(files)?];
    let candidates = tops.iter().flat_map(|top| ["share", "usr/share", "usr/local/share"].map(|d| top.join(d)));
    // A link could lead anywhere.
    let is_own = |dir: &PathBuf| files.join(dir).canonicalize().is_ok_and(|d| d == files.join(dir) && d.is_dir());
    Ok(candidates.into_iter().find(is_own))
}

/// Calls `visit` for all files and symlinks below a directory, which does not have to exist.
pub fn walk(dir: &Path, visit: &mut impl FnMut(&Path)) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            walk(&entry.path(), visit)?;
        } else {
            visit(&entry.path());
        }
    }
    Ok(())
}

enum Program {
    /// A command of the package, by the path that stays the same when it gets updated.
    Command(String),
    /// One that the user did not want to have.
    Unwanted,
    Other,
}

fn identify(word: &str, place: &Place) -> Program {
    let path = Path::new(word);
    let inside = path.strip_prefix(place.prefix).ok();
    let by_path = place.binaries.iter().find(|b| inside == Some(&b.path));
    let by_name = || {
        let name = path.file_name();
        place.binaries.iter().find(|b| name == Some(b.name.as_ref()) || name == b.path.file_name())
    };
    match by_path.or_else(by_name).map(|b| place.bin_dir.join(&b.name)) {
        Some(command) => command.to_str().map_or(Program::Other, |c| Program::Command(c.into())),
        None if inside.and_then(Path::parent).is_some_and(|dir| dir.ends_with("bin")) => Program::Unwanted,
        None => Program::Other,
    }
}

/// Makes a desktop entry run the package's commands where they are. Returns `None` if there is
/// nothing it could run.
fn adapt(text: &str, place: &Place) -> Option<String> {
    let mut result = String::with_capacity(text.len());
    let mut group = "";
    let mut has_program = false;
    for line in text.lines() {
        if line.starts_with('[') {
            group = line.trim();
        }
        let (key, value) = line.split_once('=').map_or(("", ""), |(k, v)| (k.trim(), v.trim()));
        let is_main = group == "[Desktop Entry]";
        match key {
            "Exec" => {
                let range = program_in(value);
                let value = match identify(value[range.clone()].trim_matches('"'), place) {
                    Program::Command(path) => {
                        format!("{}{}{}", &value[..range.start], quoted(&path), &value[range.end..])
                    }
                    Program::Unwanted => return None,
                    Program::Other => value.to_string(),
                };
                has_program |= is_main && !value.is_empty();
                result += &format!("Exec={value}\n");
            }
            "TryExec" => {
                let value = match identify(value, place) {
                    Program::Command(path) => path.replace('\\', r"\\"),
                    Program::Unwanted => return None,
                    Program::Other => value.to_string(),
                };
                result += &format!("TryExec={value}\n");
            }
            // This takes a service that does not get installed. `Exec` does without.
            "DBusActivatable" => {}
            _ => {
                result += line;
                result.push('\n');
            }
        }
    }
    has_program.then_some(result)
}

/// Where the program is in a command line, which may start like `env NAME=value program`.
fn program_in(command: &str) -> Range<usize> {
    let mut start = 0;
    loop {
        start += command[start..].len() - command[start..].trim_start().len();
        let rest = &command[start..];
        let length = match rest.strip_prefix('"') {
            Some(inner) => inner.find('"').map_or(rest.len(), |end| end + 2),
            None => rest.find(char::is_whitespace).unwrap_or(rest.len()),
        };
        let word = &rest[..length];
        if word.is_empty() || (word != "env" && !word.contains('=')) {
            return start..start + length;
        }
        start += length;
    }
}

/// Writes a path the way it has to be in `Exec`.
fn quoted(path: &str) -> String {
    let path = path.replace('%', "%%");
    if path.chars().all(|c| c.is_alphanumeric() || "/._+-@:,%".contains(c)) {
        return path;
    }
    // Backslashes count twice: for the file, and for the command line in it.
    let escape = |c: char| match c {
        '\\' => r"\\\\".to_string(),
        '"' | '`' | '$' => format!(r"\\{c}"),
        _ => c.to_string(),
    };
    format!("\"{}\"", path.chars().map(escape).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "/store/app/v1-1";

    fn adapted(text: &str, bin_dir: &str) -> Option<String> {
        let binary = |name: &str, path: &str| Binary { name: name.into(), path: path.into() };
        let binaries = [binary("app", "bin/app"), binary("tool", "x/tool-linux-x64")];
        adapt(text, &Place { prefix: Path::new(PREFIX), bin_dir: Path::new(bin_dir), binaries: &binaries })
    }

    fn exec(command: &str) -> Option<String> {
        let text = adapted(&format!("[Desktop Entry]\nExec = {command}\n"), "/b")?;
        Some(text.lines().nth(1).unwrap().strip_prefix("Exec=").unwrap().to_string())
    }

    #[test]
    fn entries_run_the_installed_command() {
        for (command, expected) in [
            ("app %U", "/b/app %U"),
            ("/usr/bin/app --new \"a b\"", "/b/app --new \"a b\""),
            ("/store/app/v1-1/bin/app", "/b/app"),
            ("\"/store/app/v1-1/bin/app\" -x", "/b/app -x"),
            ("env A=1 B=\"2\" app x", "env A=1 B=\"2\" /b/app x"),
            ("tool-linux-x64", "/b/tool"),
            // Not ours.
            ("uwsm start -- app.desktop", "uwsm start -- app.desktop"),
            ("/store/app/v1-1/libexec/helper", "/store/app/v1-1/libexec/helper"),
        ] {
            assert_eq!(exec(command).as_deref(), Some(expected), "{command}");
        }
        assert_eq!(exec("/store/app/v1-1/bin/extra"), None);
        assert_eq!(exec(""), None);
        assert_eq!(adapted("[Desktop Entry]\nName=x\nDBusActivatable=true\n", "/b"), None);
    }

    #[test]
    fn the_rest_of_an_entry_stays() {
        let text = "# x\n[Desktop Entry]\nName=App = 1\nTryExec=app\nDBusActivatable=true\nExec=app\n\n\
                    [Desktop Action new]\nExec=app --new\nName[de]=Neu\n";
        let expected = "# x\n[Desktop Entry]\nName=App = 1\nTryExec=/a b/app\nExec=\"/a b/app\"\n\n\
                        [Desktop Action new]\nExec=\"/a b/app\" --new\nName[de]=Neu\n";
        assert_eq!(adapted(text, "/a b").unwrap(), expected);
        assert_eq!(quoted("/a$b/100%"), r#""/a\\$b/100%%""#);
    }

    #[test]
    fn lightdm_needs_to_be_told() {
        let lightdm = Path::new("/usr/lib/systemd/system/lightdm.service");
        assert!(lightdm_advice(lightdm, "[LightDM]\n#sessions-directory=/usr/local/share/x\n").is_some());
        assert!(lightdm_advice(lightdm, "sessions-directory=/a:/usr/local/share/wayland-sessions\n").is_none());
        assert!(lightdm_advice(Path::new("gdm.service"), "").is_none());
    }

    #[test]
    fn manuals_and_completions() {
        let dir = tempfile::tempdir().unwrap();
        for path in [
            "app-1.0/app",
            "app-1.0/doc/app.1",
            "app-1.0/doc/other.1",
            "app-1.0/complete/_app",
            "app-1.0/complete/app.bash",
            "app-1.0/complete/app.fish",
            "app-1.0/share/man/man5/app.conf.5.gz",
            "app-1.0/share/bash-completion/completions/app",
        ] {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        }
        let binaries = [Binary { name: "app".into(), path: "app-1.0/app".into() }];
        let place = Place { prefix: Path::new(PREFIX), bin_dir: Path::new("/b"), binaries: &binaries };
        let mut found = prepare(dir.path(), &place).unwrap();
        found.sort_by(|a, b| a.name.cmp(&b.name));
        let names: Vec<_> = found.iter().map(|s| (s.name.to_str().unwrap(), s.path.to_str().unwrap())).collect();
        assert_eq!(
            names,
            [
                ("bash-completion/completions/app", "app-1.0/share/bash-completion/completions/app"),
                ("fish/vendor_completions.d/app.fish", "app-1.0/complete/app.fish"),
                ("man/man1/app.1", "app-1.0/doc/app.1"),
                ("man/man5/app.conf.5.gz", "app-1.0/share/man/man5/app.conf.5.gz"),
                ("zsh/site-functions/_app", "app-1.0/complete/_app"),
            ]
        );
    }

    #[test]
    fn finds_what_belongs_to_the_package() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        let entry = "[Desktop Entry]\nExec=app\n";
        write("app-1.0/bin/app", "");
        write("app-1.0/share/applications/kde/app.desktop", entry);
        write("app-1.0/share/applications/mimeinfo.cache", "");
        write("app-1.0/share/applications/broken.desktop", "[Desktop Entry]\n");
        write("app-1.0/share/wayland-sessions/app.desktop", entry);
        write("app-1.0/share/icons/hicolor/48x48/apps/app.png", "");
        write("app-1.0/share/icons/hicolor/index.theme", "");
        write("app-1.0/share/doc/app.desktop", entry);
        let outside = tempfile::NamedTempFile::with_suffix(".desktop").unwrap();
        fs::write(outside.path(), entry).unwrap();
        let link = dir.path().join("app-1.0/share/applications/outside.desktop");
        std::os::unix::fs::symlink(outside.path(), link).unwrap();

        let binaries = [Binary { name: "app".into(), path: "app-1.0/bin/app".into() }];
        let place = Place { prefix: Path::new(PREFIX), bin_dir: Path::new("/b"), binaries: &binaries };
        let found = prepare(dir.path(), &place).unwrap();
        let names: Vec<_> = found.iter().map(|s| s.name.to_str().unwrap()).collect();
        assert_eq!(
            names,
            ["applications/kde/app.desktop", "icons/hicolor/48x48/apps/app.png", "wayland-sessions/app.desktop"]
        );
        let text = fs::read_to_string(dir.path().join(&found[2].path)).unwrap();
        assert_eq!(text, "[Desktop Entry]\nExec=/b/app\n");
        assert_eq!(fs::read_to_string(outside.path()).unwrap(), entry);
        assert!(found[2].is_session() && found[0].is_menu_entry());
    }
}
