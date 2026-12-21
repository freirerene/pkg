//! Finding out which libraries a file needs, and whether it can start on this distribution.
//!
//! This reads the files and follows the steps of the system's loader, instead of asking that with
//! `--list`. The files come from strangers and say themselves which loader to run, so running it
//! would mean running whatever they like, with our rights.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs::{self, File},
    os::unix::{ffi::OsStringExt, fs::FileExt},
    path::{Path, PathBuf},
    rc::Rc,
};

use crate::version::Version;

/// What an ELF file says about itself, as far as it matters for loading it.
#[derive(Debug)]
pub struct Elf {
    is_64: bool,
    machine: u16,
    /// The dynamic loader it asks for. Libraries have none, and neither do static executables.
    interpreter: Option<PathBuf>,
    soname: Option<String>,
    needed: Vec<String>,
    /// Where to look for libraries, also for those that these need in turn.
    rpath: Vec<String>,
    /// Where to look for its own libraries. Replaces the above.
    runpath: Option<Vec<String>>,
    /// Versions of symbols by the library that has to have them.
    wanted_versions: Vec<(String, String)>,
    versions: HashSet<String>,
}

impl Elf {
    /// Returns `None` for anything but a little-endian ELF file that makes sense.
    pub fn read(path: &Path) -> Option<Self> {
        let image = Image::open(path)?;
        let machine = image.machine;
        let interpreter = image.segments.iter().find(|s| s.kind == PT_INTERP).and_then(|s| {
            const PATH_MAX: u64 = 4096;
            let mut path = image.bytes(s.offset, s.size.min(PATH_MAX))?;
            path.truncate(path.iter().position(|&b| b == 0).unwrap_or(path.len()));
            Some(PathBuf::from(OsString::from_vec(path)))
        });
        let mut elf = Elf {
            is_64: image.is_64,
            machine,
            interpreter,
            soname: None,
            needed: Vec::new(),
            rpath: Vec::new(),
            runpath: None,
            wanted_versions: Vec::new(),
            versions: HashSet::new(),
        };
        if let Some(dynamic) = image.segments.iter().find(|s| s.kind == PT_DYNAMIC) {
            elf.read_dynamic(&image, dynamic)?;
        }
        Some(elf)
    }

    fn read_dynamic(&mut self, image: &Image, segment: &Segment) -> Option<()> {
        let word = if image.is_64 { 8 } else { 4 };
        let table = image.bytes(segment.offset, segment.size)?;
        let entries: Vec<(u64, u64)> = table
            .chunks_exact(2 * word)
            .map(|e| (uint(e, 0, word), uint(e, word, word)))
            .take_while(|(tag, _)| *tag != 0)
            .collect();
        let value = |tag: u64| entries.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
        // A static executable can have such a table, too, but without any names.
        let Some(names) = value(DT_STRTAB).and_then(|a| image.at(a, value(DT_STRSZ)?)) else { return Some(()) };
        let name = |at: u64| {
            let rest = names.get(usize::try_from(at).ok()?..)?;
            let end = rest.iter().position(|&b| b == 0)?;
            Some(String::from_utf8_lossy(&rest[..end]).into_owned())
        };
        let dirs = |tag: u64| Some(name(value(tag)?)?.split(':').map(str::to_string).collect::<Vec<_>>());

        self.soname = value(DT_SONAME).and_then(name);
        self.needed = entries.iter().filter(|(t, _)| *t == DT_NEEDED).filter_map(|(_, v)| name(*v)).collect();
        self.runpath = dirs(DT_RUNPATH);
        self.rpath = dirs(DT_RPATH).filter(|_| self.runpath.is_none()).unwrap_or_default();

        // Both tables are linked lists of linked lists.
        let mut at = value(DT_VERNEED);
        for _ in 0..value(DT_VERNEEDNUM).unwrap_or(0).min(MAX_ENTRIES) {
            let Some(entry) = at.and_then(|a| image.at(a, 16)) else { break };
            let library = name(uint(&entry, 4, 4)).unwrap_or_default();
            let mut version_at = at? + uint(&entry, 8, 4);
            for _ in 0..uint(&entry, 2, 2) {
                let Some(version) = image.at(version_at, 16) else { break };
                const VER_FLG_WEAK: u64 = 2;
                if uint(&version, 4, 2) & VER_FLG_WEAK == 0 {
                    self.wanted_versions.extend(name(uint(&version, 8, 4)).map(|v| (library.clone(), v)));
                }
                version_at += uint(&version, 12, 4);
            }
            at = at.map(|a| a + uint(&entry, 12, 4));
        }
        let mut at = value(DT_VERDEF);
        for _ in 0..value(DT_VERDEFNUM).unwrap_or(0).min(MAX_ENTRIES) {
            let Some(entry) = at.and_then(|a| image.at(a, 20)) else { break };
            let version = image.at(at? + uint(&entry, 12, 4), 8);
            self.versions.extend(version.and_then(|v| name(uint(&v, 0, 4))));
            at = at.map(|a| a + uint(&entry, 16, 4));
        }
        Some(())
    }
}

const PT_LOAD: u64 = 1;
const PT_DYNAMIC: u64 = 2;
const PT_INTERP: u64 = 3;

const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_VERDEF: u64 = 0x6fff_fffc;
const DT_VERDEFNUM: u64 = 0x6fff_fffd;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;

/// Far more than any real file has. Counts come out of the file, so they could be anything.
const MAX_ENTRIES: u64 = 10_000;

/// Access to the parts of an ELF file.
pub struct Image {
    file: File,
    is_64: bool,
    machine: u16,
    segments: Vec<Segment>,
    /// Where the table of sections is, the size of its entries and their number, and which one has
    /// the names.
    sections: [u64; 4],
}

struct Segment {
    kind: u64,
    offset: u64,
    address: u64,
    size: u64,
}

impl Image {
    pub fn open(path: &Path) -> Option<Self> {
        let file = File::open(path).ok()?;
        let mut header = [0; 64];
        let length = file.read_at(&mut header, 0).ok()?;
        let is_64 = match header {
            [0x7f, b'E', b'L', b'F', 2, 1, ..] if length == 64 => true,
            [0x7f, b'E', b'L', b'F', 1, 1, ..] if length >= 52 => false,
            _ => return None,
        };
        let field = |at: usize, len: usize| uint(&header, at, len);
        let (table, entry_size, count) =
            if is_64 { (field(32, 8), field(54, 2), field(56, 2)) } else { (field(28, 4), field(42, 2), field(44, 2)) };
        let sections = if is_64 {
            [field(40, 8), field(58, 2), field(60, 2), field(62, 2)]
        } else {
            [field(32, 4), field(46, 2), field(48, 2), field(50, 2)]
        };
        let mut image = Image { file, is_64, machine: field(18, 2) as u16, segments: Vec::new(), sections };
        if count > 0 && entry_size >= if is_64 { 56 } else { 32 } {
            let segment = |e: &[u8]| {
                let [offset, address, size] = if is_64 { [8, 16, 32] } else { [4, 8, 16] };
                let word = if is_64 { 8 } else { 4 };
                let field = |at| uint(e, at, word);
                Segment { kind: uint(e, 0, 4), offset: field(offset), address: field(address), size: field(size) }
            };
            let table = image.bytes(table, entry_size * count)?;
            image.segments = table.chunks_exact(entry_size as usize).map(segment).collect();
        }
        Some(image)
    }

    fn bytes(&self, offset: u64, length: u64) -> Option<Vec<u8>> {
        const MAX: u64 = 64 << 20;
        // The size of the buffer should not be up to a broken header.
        let end = self.file.metadata().ok()?.len();
        if length > MAX || offset.checked_add(length)? > end {
            return None;
        }
        let mut bytes = vec![0; length as usize];
        self.file.read_exact_at(&mut bytes, offset).ok()?;
        Some(bytes)
    }

    /// Reads from where something will be in memory.
    fn at(&self, address: u64, length: u64) -> Option<Vec<u8>> {
        let is_in = |s: &&Segment| s.kind == PT_LOAD && address >= s.address && address - s.address < s.size;
        let segment = self.segments.iter().find(is_in)?;
        self.bytes((address - segment.address).checked_add(segment.offset)?, length)
    }

    /// The content of a section, which stripped executables keep if it is of use when running.
    pub fn section(&self, name: &str) -> Option<Vec<u8>> {
        let [table, entry_size, count, names] = self.sections;
        if entry_size < if self.is_64 { 64 } else { 40 } {
            return None;
        }
        let table = self.bytes(table, entry_size * count)?;
        let entries: Vec<&[u8]> = table.chunks_exact(entry_size as usize).collect();
        let content = |entry: &[u8]| {
            let (offset, size) = if self.is_64 {
                (uint(entry, 24, 8), uint(entry, 32, 8))
            } else {
                (uint(entry, 16, 4), uint(entry, 20, 4))
            };
            self.bytes(offset, size)
        };
        let names = content(entries.get(names as usize)?)?;
        let is_it = |entry: &&&[u8]| {
            let start = names.get(uint(entry, 0, 4) as usize..);
            start.is_some_and(|n| n.strip_prefix(name.as_bytes()).is_some_and(|rest| rest.first() == Some(&0)))
        };
        content(entries.iter().find(is_it)?)
    }
}

fn uint(bytes: &[u8], at: usize, len: usize) -> u64 {
    bytes[at..at + len].iter().rev().fold(0, |n, &b| n << 8 | u64::from(b))
}

/// Finds libraries the way the system's loader does, but only looks at them.
pub struct Loader {
    known: RefCell<HashMap<PathBuf, Option<Rc<Elf>>>>,
    /// What glibc has in its cache, by name.
    cache: HashMap<String, Vec<PathBuf>>,
    /// What this system is, judging by its shell.
    native: Option<Rc<Elf>>,
}

/// Something that gets loaded into a program.
struct Object {
    path: PathBuf,
    elf: Rc<Elf>,
    /// Which of the others needs it.
    parent: Option<usize>,
}

impl Loader {
    pub fn new() -> Self {
        let cache = fs::read("/etc/ld.so.cache").map(|bytes| cached_libraries(&bytes)).unwrap_or_default();
        let native = Elf::read(Path::new("/bin/sh")).or_else(|| Elf::read(Path::new("/proc/self/exe"))).map(Rc::new);
        Loader { known: RefCell::default(), cache, native }
    }

    fn read(&self, path: &Path) -> Option<Rc<Elf>> {
        if let Some(known) = self.known.borrow().get(path) {
            return known.clone();
        }
        let elf = Elf::read(path).map(Rc::new);
        self.known.borrow_mut().insert(path.to_path_buf(), elf.clone());
        elf
    }

    /// Returns why `file` would not start here, e.g. because it needs a newer glibc, or `None` if
    /// there is no known obstacle. Static executables and scripts have none.
    pub fn obstacle(&self, file: &Path) -> Option<String> {
        let elf = self.read(file)?;
        let interpreter = elf.interpreter.clone()?;
        if !interpreter.exists() {
            return Some(format!("it needs {}, which this system does not have", interpreter.display()));
        }
        let (objects, missing) = self.load(file, elf);
        // Of all the versions that are missing, only the newest is of interest.
        if let Some(version) = missing_versions(&objects).into_iter().max_by_key(|v| Version::from_tag(v)) {
            return Some(format!("it needs {version}, and this system's version is older"));
        }
        missing.first().map(|library| format!("it needs the library {library}, which is not installed"))
    }

    /// The libraries a file loads, directly or through others, and where they are. Works for
    /// executables and libraries; returns nothing for anything else.
    pub fn libraries(&self, file: &Path) -> Vec<(String, Option<PathBuf>)> {
        let Some(elf) = self.read(file) else { return Vec::new() };
        // Libraries do not say which loader they are for. Those for another architecture may have
        // all that they need on another machine.
        let is_native = self.native.as_ref().is_none_or(|n| (n.is_64, n.machine) == (elf.is_64, elf.machine));
        if elf.interpreter.is_none() && !is_native {
            return Vec::new();
        }
        let (objects, missing) = self.load(file, elf);
        let name = |o: &Object| o.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let found = objects.iter().skip(1).map(|o| (o.elf.soname.clone().unwrap_or_else(|| name(o)), Some(&o.path)));
        let found = found.map(|(name, path)| (name, path.cloned()));
        found.chain(missing.into_iter().map(|name| (name, None))).collect()
    }

    /// The libraries that a file asks for itself and that are found, as opposed to those that it
    /// gets because they need them in turn.
    pub fn needed(&self, file: &Path) -> Vec<PathBuf> {
        let Some(elf) = self.read(file) else { return Vec::new() };
        let is_native = self.native.as_ref().is_none_or(|n| (n.is_64, n.machine) == (elf.is_64, elf.machine));
        if elf.interpreter.is_none() && !is_native {
            return Vec::new();
        }
        let (objects, _) = self.load(file, elf);
        objects.into_iter().filter(|o| o.parent == Some(0)).map(|o| o.path).collect()
    }

    /// Loads a file with everything that it needs. Also returns the names of what is missing.
    fn load(&self, file: &Path, elf: Rc<Elf>) -> (Vec<Object>, Vec<String>) {
        let path = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
        let interpreter = elf.interpreter.clone().or_else(|| self.native.as_ref()?.interpreter.clone());
        let is_musl = interpreter.as_ref().is_some_and(|i| file_name(i).starts_with("ld-musl"));
        let system = system_dirs(interpreter.as_deref(), is_musl);

        let mut names: HashSet<String> = elf.soname.iter().cloned().collect();
        let mut objects = vec![Object { path, elf, parent: None }];
        let mut missing = Vec::new();
        let mut next = 0;
        while next < objects.len() {
            for name in objects[next].elf.needed.clone() {
                if !names.insert(name.clone()) || (is_musl && is_part_of_musl(&name)) {
                    continue;
                }
                match self.find(&name, next, &objects, &system, is_musl) {
                    Some((path, elf)) => {
                        // The same library can go by several names.
                        if objects.iter().all(|o| o.path != path) {
                            names.extend(elf.soname.clone());
                            objects.push(Object { path, elf, parent: Some(next) });
                        }
                    }
                    None => missing.push(name),
                }
            }
            next += 1;
        }
        (objects, missing)
    }

    /// Finds a library that one of the objects needs. The order is the one in ld.so(8).
    fn find(
        &self,
        name: &str,
        needed_by: usize,
        objects: &[Object],
        system: &[PathBuf],
        is_musl: bool,
    ) -> Option<(PathBuf, Rc<Elf>)> {
        let origin = &objects[needed_by];
        let fitting = |path: PathBuf| {
            let elf = self.read(&path)?;
            ((elf.is_64, elf.machine) == (origin.elf.is_64, origin.elf.machine)).then_some((path, elf))
        };
        if name.contains('/') {
            return expand(name, &origin.path).into_iter().map(PathBuf::from).find_map(fitting);
        }
        let mut dirs: Vec<PathBuf> = Vec::new();
        let mut add = |list: &[String], object: &Object| {
            dirs.extend(list.iter().flat_map(|d| expand(d, &object.path)).filter(|d| !d.is_empty()).map(PathBuf::from));
        };
        let mut chain = Some(needed_by);
        while let Some(object) = chain.map(|i| &objects[i]) {
            // With musl, both kinds of paths apply to everything further down.
            let runpath = object.elf.runpath.as_deref().filter(|_| is_musl).unwrap_or_default();
            if origin.elf.runpath.is_none() || is_musl {
                add(&object.elf.rpath, object);
                add(runpath, object);
            }
            chain = object.parent;
        }
        if !is_musl {
            add(origin.elf.runpath.as_deref().unwrap_or_default(), origin);
        }
        let cached = self.cache.get(name).filter(|_| !is_musl).into_iter().flatten().cloned();
        let in_dirs = |dirs: &[PathBuf]| dirs.iter().map(|d| d.join(name)).collect::<Vec<_>>();
        in_dirs(&dirs).into_iter().chain(cached).chain(in_dirs(system)).find_map(fitting)
    }
}

fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

/// Versions of symbols that a library is there for, but too old to have.
fn missing_versions(objects: &[Object]) -> Vec<&String> {
    let wanted = objects.iter().flat_map(|o| &o.elf.wanted_versions);
    let is_missing = |library: &str, version: &String| {
        let provider =
            objects.iter().find(|o| o.elf.soname.as_deref() == Some(library) || file_name(&o.path) == library);
        // Without any versions, the loader only warns. musl's libc is like that.
        provider.is_some_and(|p| !p.elf.versions.is_empty() && !p.elf.versions.contains(version))
    };
    wanted.filter(|(library, version)| is_missing(library, version)).map(|(_, version)| version).collect()
}

/// musl has these in its libc, which is also the loader.
fn is_part_of_musl(name: &str) -> bool {
    const PARTS: [&str; 7] = ["c", "pthread", "rt", "m", "dl", "util", "xnet"];
    let stem = name.strip_prefix("lib").and_then(|n| n.split_once('.')).filter(|(_, rest)| rest.starts_with("so"));
    stem.is_some_and(|(stem, _)| PARTS.contains(&stem))
}

/// Directories that the loader knows without being told.
fn system_dirs(interpreter: Option<&Path>, is_musl: bool) -> Vec<PathBuf> {
    let Some(interpreter) = interpreter else { return Vec::new() };
    if is_musl {
        let file = format!("/etc/{}.path", file_name(interpreter).trim_end_matches(".so.1"));
        let text = fs::read_to_string(file).unwrap_or_else(|_| "/lib:/usr/local/lib:/usr/lib".into());
        return text.split([':', '\n']).filter(|d| !d.is_empty()).map(PathBuf::from).collect();
    }
    // Distributions that keep glibc elsewhere have its other libraries next to it.
    let own = interpreter.canonicalize().ok().and_then(|i| Some(i.parent()?.to_path_buf()));
    ["/lib64", "/usr/lib64", "/lib", "/usr/lib"].map(PathBuf::from).into_iter().chain(own).collect()
}

/// Fills in what paths in ELF files can have as a placeholder.
fn expand(path: &str, object: &Path) -> Vec<String> {
    let origin = object.parent().unwrap_or(Path::new("/")).to_string_lossy();
    let path = path.replace("${ORIGIN}", &origin).replace("$ORIGIN", &origin);
    if !path.contains("$LIB") && !path.contains("${LIB}") {
        return vec![path];
    }
    let multiarch = format!("lib/{}-linux-gnu", std::env::consts::ARCH);
    ["lib64", "lib", &multiarch].map(|lib| path.replace("${LIB}", lib).replace("$LIB", lib)).into()
}

/// Reads `/etc/ld.so.cache`, see `struct cache_file_new` in glibc.
fn cached_libraries(bytes: &[u8]) -> HashMap<String, Vec<PathBuf>> {
    const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
    const HEADER: usize = 48;
    const ENTRY: usize = 24;
    let mut found: HashMap<String, Vec<PathBuf>> = HashMap::new();
    // There can be one in an older format before it.
    let Some(start) = bytes.windows(MAGIC.len()).position(|w| w == MAGIC) else { return found };
    let cache = &bytes[start..];
    let text = |at: u64| {
        let rest = cache.get(at as usize..)?;
        Some(String::from_utf8_lossy(&rest[..rest.iter().position(|&b| b == 0)?]).into_owned())
    };
    let Some(header) = cache.get(..HEADER) else { return found };
    let count = uint(header, 20, 4) as usize;
    for entry in cache[HEADER..].as_chunks::<ENTRY>().0.iter().take(count) {
        // Those for certain processors also exist in a version for all.
        let is_special = uint(entry, 16, 8) != 0;
        if let (Some(name), Some(path)) = (text(uint(entry, 4, 4)), text(uint(entry, 8, 4)))
            && !is_special
        {
            found.entry(name).or_default().push(path.into());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn own_executable() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    /// A copy of a small executable with some text in it replaced.
    fn patched(dir: &Path, from: &[u8], to: &[u8]) -> PathBuf {
        assert_eq!(from.len(), to.len());
        let mut bytes = fs::read("/bin/sh").unwrap();
        let found: Vec<usize> =
            bytes.windows(from.len()).enumerate().filter(|(_, w)| *w == from).map(|(i, _)| i).collect();
        assert!(!found.is_empty());
        for at in found {
            bytes[at..at + to.len()].copy_from_slice(to);
        }
        let path = dir.join("patched");
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn finds_the_same_libraries_as_the_loader() {
        let loader = Loader::new();
        assert_eq!(loader.obstacle(&own_executable()), None);
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let loaded: HashSet<PathBuf> = maps.lines().filter_map(|l| Some(l[l.find('/')?..].into())).collect();
        let found = loader.libraries(&own_executable());
        for (name, path) in &found {
            let path = path.as_ref().unwrap_or_else(|| panic!("{name} is missing")).canonicalize().unwrap();
            assert!(loaded.contains(&path), "{} is not in {maps}", path.display());
        }
        let is_library = |p: &&PathBuf| p.to_string_lossy().contains(".so") && !p.starts_with("/etc");
        // The loader itself may or may not be among what a file says it needs.
        let expected = loaded.iter().filter(is_library).filter(|p| !file_name(p).starts_with("ld-")).count();
        assert_eq!(found.iter().filter(|(n, _)| !n.starts_with("ld-")).count(), expected, "{found:?}\n{maps}");
        assert!(loader.libraries(Path::new("/etc/passwd")).is_empty());
    }

    #[test]
    #[cfg(target_env = "gnu")]
    fn names_what_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let file = patched(dir.path(), b"libc.so.6\0", b"libq.so.6\0");
        assert!(Loader::new().obstacle(&file).unwrap().contains("the library libq.so.6,"));
        assert!(Loader::new().libraries(&file).contains(&("libq.so.6".into(), None)));
        let file = patched(dir.path(), b"GLIBC_2.", b"GLIBC_9.");
        let problem = Loader::new().obstacle(&file).unwrap();
        assert!(problem.contains("it needs GLIBC_9.") && problem.contains("version is older"), "{problem}");
    }

    /// Files name their loader themselves, so that must not be taken as something to run.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn nothing_that_a_file_names_gets_run() {
        let dir = tempfile::tempdir().unwrap();
        let (program, trace) = (dir.path().join("ld-linux.so.2"), dir.path().join("trace"));
        fs::write(&program, format!("#!/bin/sh\necho \"$@\" > {}\n", trace.display())).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();

        let mut bytes = fs::read(own_executable()).unwrap();
        let table = uint(&bytes, 32, 8) as usize;
        let entry = (0..).map(|i| table + i * 56).find(|&at| uint(&bytes, at, 4) == PT_INTERP).unwrap();
        let end = bytes.len() as u64;
        bytes[entry + 8..entry + 16].copy_from_slice(&end.to_le_bytes());
        bytes.extend(program.to_str().unwrap().bytes().chain([0]));
        bytes[entry + 32..entry + 40].copy_from_slice(&(program.as_os_str().len() as u64 + 1).to_le_bytes());
        let file = dir.path().join("file");
        fs::write(&file, bytes).unwrap();

        assert_eq!(Elf::read(&file).unwrap().interpreter, Some(program));
        let loader = Loader::new();
        loader.obstacle(&file);
        assert!(!loader.libraries(&file).is_empty());
        assert!(!trace.exists(), "it ran the program: {}", fs::read_to_string(&trace).unwrap_or_default());
    }

    #[test]
    fn garbage_is_tolerated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x");
        let mut bytes = b"\x7fELF\x02\x01".to_vec();
        for len in [6, 64, 200] {
            bytes.resize(len, 0xff);
            fs::write(&path, &bytes).unwrap();
            assert_eq!(Loader::new().obstacle(&path), None);
            assert!(Loader::new().libraries(&path).is_empty());
        }
        // Headers that are fine, followed by nothing of what they promise.
        let whole = fs::read(own_executable()).unwrap();
        for len in (64..4096).step_by(97) {
            fs::write(&path, &whole[..len]).unwrap();
            let _ = (Loader::new().obstacle(&path), Image::open(&path).and_then(|i| i.section(".text")));
        }
    }

    #[test]
    fn parts_of_files() {
        let image = Image::open(&own_executable()).unwrap();
        assert!(image.section(".dynstr").is_some_and(|s| !s.is_empty()));
        assert_eq!(image.section(".dyn"), None);
        assert!(is_part_of_musl("libc.so") && is_part_of_musl("libpthread.so.0") && !is_part_of_musl("libcurl.so.4"));
        assert_eq!(expand("$ORIGIN/../lib", Path::new("/a/bin/x")), ["/a/bin/../lib"]);
        assert!(expand("/a/${LIB}", Path::new("/x")).contains(&"/a/lib64".to_string()));
    }
}
