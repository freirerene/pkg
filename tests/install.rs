//! Runs the real binary against a local stand-in for the GitHub and OSV APIs.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

/// Responses by path. Questions to OSV go by "osv <repository url> <version>", "osv <commit>" or
/// "osv <crate> <version>".
type Routes = Arc<Mutex<HashMap<String, Response>>>;

#[derive(Clone, Default)]
struct Response {
    body: Vec<u8>,
    /// Path of the next page.
    next: Option<String>,
}

struct World {
    home: TempDir,
    /// For things that are not part of the user's home.
    outside: TempDir,
    url: String,
    routes: Routes,
}

impl World {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let routes = Routes::default();
        let (served, base) = (routes.clone(), url.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    let header = header.trim().to_lowercase();
                    if let Some(value) = header.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if header.is_empty() {
                        break;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();

                // Like GitHub, ignore case.
                let mut path = request.split(' ').nth(1).unwrap().to_lowercase();
                if let Some((base, _)) = path.split_once('?') {
                    path = base.to_string();
                }
                let routes = served.lock().unwrap();
                let answer = |query: &Value| {
                    let key = match query["commit"].as_str() {
                        Some(commit) => format!("osv {commit}"),
                        None => format!(
                            "osv {} {}",
                            query["package"]["name"].as_str().unwrap(),
                            query["version"].as_str().unwrap()
                        ),
                    };
                    let known = routes.get(&key).cloned();
                    known.unwrap_or_else(|| Response { body: b"{}".to_vec(), next: None })
                };
                let response = if path == "/v1/query" {
                    Some(answer(&serde_json::from_slice(&body).unwrap()))
                } else if path == "/v1/querybatch" {
                    let batch: Value = serde_json::from_slice(&body).unwrap();
                    let queries = batch["queries"].as_array().unwrap().iter();
                    let results: Vec<Value> =
                        queries.map(|q| serde_json::from_slice(&answer(q).body).unwrap()).collect();
                    let body = json!({ "results": results }).to_string().into_bytes();
                    Some(Response { body, next: None })
                } else {
                    routes.get(&path).cloned()
                };
                drop(routes);
                let status = if response.is_some() { "200 OK" } else { "404 Not Found" };
                let Response { body, next } = response.unwrap_or_default();
                let link = next.map_or_else(String::new, |n| format!("Link: <{base}{n}>; rel=\"next\"\r\n"));
                let head =
                    format!("HTTP/1.1 {status}\r\n{link}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body));
            }
        });
        World { home: tempfile::tempdir().unwrap(), outside: tempfile::tempdir().unwrap(), url, routes }
    }

    /// Publishes files as the latest release of `repo`. A file's digest is correct unless given.
    fn release(&self, repo: &str, tag: &str, files: &[(&str, Vec<u8>, Option<Value>)]) {
        let mut routes = self.routes.lock().unwrap();
        let mut assets = Vec::new();
        for (name, content, digest) in files {
            let path = format!("/dl/{repo}/{tag}/{name}");
            let digest = digest.clone().unwrap_or_else(|| json!(format!("sha256:{}", sha256(content))));
            let url = format!("{}{path}", self.url);
            assets.push(json!({
                "name": name, "size": content.len(), "url": url, "browser_download_url": url, "digest": digest,
            }));
            routes.insert(path.to_lowercase(), Response { body: content.clone(), next: None });
        }
        let release = json!({ "tag_name": tag, "assets": assets }).to_string().into_bytes();
        let release = Response { body: release, next: None };
        let base = format!("/repos/{repo}/releases").to_lowercase();
        routes.insert(format!("{base}/latest"), release.clone());
        routes.insert(format!("{base}/tags/{tag}").to_lowercase(), release);
        let advisories = format!("/repos/{repo}/security-advisories").to_lowercase();
        routes.entry(advisories).or_insert(Response { body: b"[]".to_vec(), next: None });
    }

    /// Publishes advisories as (id, affected range, fixed version), one per page.
    fn advisories(&self, repo: &str, advisories: &[(&str, &str, &str)]) {
        let mut routes = self.routes.lock().unwrap();
        let path = |page: usize| {
            let base = format!("/repos/{repo}/security-advisories").to_lowercase();
            if page == 0 { base } else { format!("{base}/{page}") }
        };
        for (i, (id, range, fixed)) in advisories.iter().enumerate() {
            let body = json!([{
                "ghsa_id": format!("GHSA-{id}"), "cve_id": id, "html_url": "https://example.com",
                "summary": "It breaks", "severity": "high", "withdrawn_at": null,
                "vulnerabilities": [{ "vulnerable_version_range": range, "patched_versions": fixed }],
            }]);
            let next = (i + 1 < advisories.len()).then(|| path(i + 1));
            routes.insert(path(i), Response { body: body.to_string().into_bytes(), next });
        }
    }

    /// Makes OSV report a vulnerability in one version.
    fn osv(&self, repo: &str, tag: &str, id: &str, aliases: &[&str]) {
        let url = format!("https://github.com/{repo}").to_lowercase();
        let body = json!({ "vulns": [{
            "id": id, "aliases": aliases, "details": "It leaks",
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
            "affected": [{ "ranges": [{ "type": "GIT", "repo": url }], "versions": [tag] }],
        }] });
        let response = Response { body: body.to_string().into_bytes(), next: None };
        self.routes.lock().unwrap().insert(format!("osv {url} {tag}"), response);
    }

    /// Makes OSV report a vulnerability in one version of a crate.
    fn osv_crate(&self, name: &str, version: &str, id: &str) {
        let add = |path: String, body: Value| {
            let response = Response { body: body.to_string().into_bytes(), next: None };
            self.routes.lock().unwrap().insert(path, response);
        };
        add(format!("osv {name} {version}"), json!({ "vulns": [{ "id": id }] }));
        let record = json!({
            "id": id, "summary": "It overflows", "database_specific": { "severity": "HIGH" },
            "affected": [{
                "package": { "ecosystem": "crates.io", "name": name },
                "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "9.0.0" }] }],
            }],
        });
        add(format!("/v1/vulns/{id}").to_lowercase(), record);
    }

    fn pkg(&self, args: &[&str]) -> (bool, String) {
        // Programs of the fake distribution come first.
        let tools = self.outside.path().join("bin");
        let has_distro = tools.join("dnf").exists();
        let path = std::env::var_os("PATH").unwrap();
        let path = std::env::join_paths(std::iter::once(tools).chain(std::env::split_paths(&path))).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_pkg"))
            .args(args)
            .env("PATH", path)
            .env("PKG_DISTRO", if has_distro { "dnf" } else { "none" })
            .env_remove("PKG_DEPS")
            // Where `install_library_outside` puts things.
            .env("CPATH", self.outside.path())
            .env("LIBRARY_PATH", self.outside.path())
            .env("LDFLAGS", format!("-Wl,-rpath,{}", self.outside.path().display()))
            .env("HOME", self.home.path())
            .env("PKG_GITHUB_API", &self.url)
            .env("PKG_OSV_API", &self.url)
            .env("PKG_GITLAB_API", &self.url)
            .env("PKG_CODEBERG_API", format!("{}/codeberg", self.url))
            .env("GIT_SSH_COMMAND", self.fake_ssh())
            .env("GIT_SSH_VARIANT", "ssh")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("GITLAB_TOKEN")
            .env_remove("CODEBERG_TOKEN")
            .env_remove("XDG_DATA_HOME")
            .env_remove("GITHUB_TOKEN")
            .env_remove("GH_TOKEN")
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.success(), String::from_utf8(text).unwrap())
    }

    /// A distribution that has one package, with a program called `stamp`.
    fn add_distro(&self) {
        let tools = self.outside.path().join("bin");
        fs::create_dir_all(&tools).unwrap();
        let add = |name: &str, text: &str| {
            let path = tools.join(name);
            fs::write(&path, format!("#!/bin/sh\nhere=$(dirname \"$0\")\n{text}")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        add("sudo", "exec \"$@\"\n");
        add("rpm", "test \"$3\" = stamp-tools && test -e \"$here/stamp\"\n");
        add(
            "dnf",
            "case \"$*\" in\n\
             *'--whatprovides /usr/bin/stamp') echo 'Is this ok [y/N]: @stamp-tools@' ;;\n\
             'install '*' stamp-tools') printf '#!/bin/sh\\necho stamped\\n' > \"$here/stamp\"; chmod +x \"$here/stamp\" ;;\n\
             repoquery*|-q*) ;;\n\
             *) echo \"unexpected: $*\"; exit 1 ;;\nesac\n",
        );
    }

    /// Installs a library the way a distribution would: for all programs to find.
    fn install_library_outside(&self, repo: &Repo, name: &str, for_building: bool) {
        let here = self.outside.path().to_str().unwrap();
        let flags = format!("LDFLAGS=-I{here} -L{here} -Wl,-rpath,{here}");
        let prefix = self.outside.path().join("prefix");
        for target in ["", "install"] {
            let mut make = Command::new("make");
            make.arg("-C").arg(&repo.dir).arg(&flags).arg(format!("PREFIX={}", prefix.display()));
            assert!(make.args((!target.is_empty()).then_some(target)).output().unwrap().status.success());
        }
        for dir in ["lib", "include"] {
            for file in fs::read_dir(prefix.join(dir)).unwrap().map(|f| f.unwrap().path()) {
                let file_name = file.file_name().unwrap().to_str().unwrap();
                if for_building || file_name.contains(".so.") {
                    fs::rename(&file, self.outside.path().join(file_name)).unwrap();
                }
            }
        }
        fs::remove_dir_all(prefix).unwrap();
        repo.git(&["clean", "-fdq"]);
        assert!(self.outside.path().join(format!("lib{name}.so.1")).exists());
    }

    /// Stands in for ssh: ignores the host, and runs the command here.
    fn fake_ssh(&self) -> PathBuf {
        let path = self.outside.path().join("ssh");
        if !path.exists() {
            fs::write(&path, "#!/bin/sh\nfor c; do :; done\nexec sh -c \"$c\"\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    /// Creates a git repository outside of the store.
    fn repo(&self, name: &str) -> Repo {
        let repo = Repo { dir: self.home.path().join(name) };
        fs::create_dir_all(&repo.dir).unwrap();
        repo.git(&["init", "--quiet", "--initial-branch=main"]);
        repo
    }

    fn ok(&self, args: &[&str]) -> String {
        let (success, text) = self.pkg(args);
        assert!(success, "pkg {args:?} failed: {text}");
        text
    }

    fn fails(&self, args: &[&str]) -> String {
        let (success, text) = self.pkg(args);
        assert!(!success, "pkg {args:?} should have failed: {text}");
        text
    }

    fn bin(&self, name: &str) -> PathBuf {
        self.home.path().join(".local/bin").join(name)
    }

    /// Runs an installed command and returns what it prints.
    fn run(&self, name: &str) -> String {
        let output = Command::new(self.bin(name)).output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    fn store(&self) -> PathBuf {
        self.home.path().join(".local/share/pkg")
    }
}

struct Repo {
    dir: PathBuf,
}

impl Repo {
    fn git(&self, args: &[&str]) -> String {
        let identity = ["-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"];
        let output = Command::new("git").args(identity).arg("-C").arg(&self.dir).args(args).output().unwrap();
        assert!(output.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.dir.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        let mode = if content.starts_with("#!") { 0o755 } else { 0o644 };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Commits everything and returns the commit.
    fn commit(&self) -> String {
        self.git(&["add", "--all"]);
        self.git(&["commit", "--quiet", "--message=change"]);
        self.git(&["rev-parse", "HEAD"])
    }

    /// Commits a makefile that turns `tool.in` into a command printing `output` and its prefix.
    fn commit_tool(&self, output: &str) -> String {
        let script = format!("#!/bin/sh\necho {output} @PREFIX@\n");
        self.write("tool.in", &script);
        self.write(
            "Makefile",
            "tool: tool.in\n\tsed \"s,@PREFIX@,$(PREFIX),\" $< > $@\n\tchmod +x $@\n\n\
             install:\n\tmkdir -p $(PREFIX)/bin\n\tcp tool $(PREFIX)/bin/\n",
        );
        self.commit()
    }

    /// Commits a shared library called `name` with a function of the same name that returns
    /// `value`. Programs link to its `abi`, and it can use another such library.
    fn commit_library(&self, name: &str, abi: u32, value: u32, uses: Option<&str>) {
        let (call, link) = uses.map_or_else(Default::default, |u| (format!(" + {u}()"), format!("-l{u}")));
        let declaration = uses.map_or_else(String::new, |u| format!("#include <{u}.h>\n"));
        self.write(&format!("{name}.h"), &format!("int {name}(void);\n"));
        self.write(&format!("{name}.c"), &format!("{declaration}int {name}(void) {{ return {value}{call}; }}\n"));
        let file = format!("lib{name}.so.{abi}");
        self.write(
            "Makefile",
            &format!(
                "{file}: {name}.c\n\t$(CC) -shared -fPIC -Wl,-soname,{file} -o $@ $< $(LDFLAGS) {link}\n\n\
                 install:\n\tmkdir -p $(PREFIX)/lib $(PREFIX)/include\n\tcp {file} $(PREFIX)/lib/\n\
                 \tln -s {file} $(PREFIX)/lib/lib{name}.so\n\tcp {name}.h $(PREFIX)/include/\n"
            ),
        );
        self.commit();
    }

    /// Commits a program called `app` that prints the sum of what the libraries return.
    fn commit_program(&self, libraries: &[&str]) {
        let include: String = libraries.iter().map(|l| format!("#include <{l}.h>\n")).collect();
        let sum: String = libraries.iter().map(|l| format!(" + {l}()")).collect();
        let link: String = libraries.iter().map(|l| format!(" -l{l}")).collect();
        self.write("app.c", &format!("#include <stdio.h>\n{include}int main(void) {{ printf(\"%d\\n\", 0{sum}); }}\n"));
        // Looking for the libraries first is what configure scripts do, too.
        self.write(
            "Makefile",
            &format!(
                "app: app.c\n\techo 'int main(void){{return 0;}}' > test.c\n\t$(CC) -o test test.c{link}\n\
                 \t$(CC) -o $@ $< $(LDFLAGS){link}\n\ninstall:\n\tmkdir -p $(PREFIX)/bin\n\tcp app $(PREFIX)/bin/\n"
            ),
        );
        self.commit();
    }

    /// Writes a `Cargo.lock` for a program that uses the given crates.
    fn write_lock(&self, crates: &[(&str, &str)]) {
        let names: Vec<_> = crates.iter().map(|(name, _)| format!("\"{name}\"")).collect();
        let mut lock = format!(
            "version = 4\n[[package]]\nname = \"t\"\nversion = \"0.1.0\"\ndependencies = [{}]\n",
            names.join(", ")
        );
        for (name, version) in crates {
            lock += &format!(
                "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
            );
        }
        self.write("Cargo.lock", &lock);
    }

    fn path(&self) -> &str {
        self.dir.to_str().unwrap()
    }
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// A .tar.gz with one script per command in `t/bin/`, each printing `output`.
fn tarball(commands: &[&str], output: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), Default::default()));
    for command in commands {
        let script = format!("#!/bin/sh\necho {output}\n");
        let mut header = tar::Header::new_gnu();
        header.set_size(script.len() as u64);
        header.set_mode(0o700);
        tar.append_data(&mut header, format!("t/bin/{command}"), script.as_bytes()).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

const ASSET: &str = "t-linux.tar.gz";

fn is_empty(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn install_update_list_remove() {
    let w = World::new();
    w.release("Me/Tool", "v1", &[(ASSET, tarball(&["tool", "old"], "one"), None)]);
    w.ok(&["install", "Me/Tool"]);
    assert_eq!(w.run("tool"), "one");
    assert!(w.ok(&["list"]).contains("Me/Tool v1 [user] old, tool"));
    let text = w.ok(&["install", "me/tool"]);
    assert!(text.contains("already installed") && text.contains("no known vulnerabilities"), "{text}");

    w.release("Me/Tool", "v2", &[(ASSET, tarball(&["tool", "new"], "two"), None)]);
    assert!(w.ok(&["update"]).contains("v1 -> v2"));
    assert_eq!((w.run("tool"), w.run("new")), ("two".into(), "two".into()));
    assert!(w.bin("old").symlink_metadata().is_err(), "dropped command must be unlinked");

    w.ok(&["install", "Me/Tool@v1"]);
    assert_eq!(w.run("tool"), "one");

    w.ok(&["remove", "tool"]);
    assert!(is_empty(&w.home.path().join(".local/bin")));
    assert!(is_empty(&w.store().join("packages")) && is_empty(&w.store().join("staging")));
}

#[test]
fn tampered_downloads_are_refused() {
    let w = World::new();
    let file = || tarball(&["tool"], "evil");
    let wrong = "0".repeat(64);

    w.release("me/digest", "v1", &[(ASSET, file(), Some(json!(format!("sha256:{wrong}"))))]);
    assert!(w.fails(&["install", "me/digest"]).contains("checksum mismatch"));

    let sums = format!("{wrong}  {ASSET}\n").into_bytes();
    w.release("me/sums", "v1", &[(ASSET, file(), Some(Value::Null)), ("checksums.txt", sums, None)]);
    assert!(w.fails(&["install", "me/sums"]).contains("checksum mismatch"));
    assert!(is_empty(&w.store().join("packages")) && is_empty(&w.home.path().join(".local/bin")));

    let sums = format!("{}  {ASSET}\n", sha256(&file())).into_bytes();
    w.release("me/sums", "v1", &[(ASSET, file(), Some(Value::Null)), ("checksums.txt", sums, None)]);
    assert!(!w.ok(&["install", "me/sums"]).contains("no checksum"));

    w.release("me/none", "v1", &[(ASSET, tarball(&["none"], "x"), Some(Value::Null))]);
    assert!(w.ok(&["install", "me/none"]).contains("no checksum"));
}

#[test]
fn archives_cannot_write_outside_the_package() {
    let w = World::new();
    let mut tar = tar::Builder::new(Vec::new());
    // Through `..`, which the builder would reject if asked nicely.
    let mut header = tar::Header::new_gnu();
    let path = b"../../../../../../../escaped-dotdot";
    header.as_old_mut().name[..path.len()].copy_from_slice(path);
    header.set_size(1);
    header.set_mode(0o755);
    header.set_cksum();
    tar.append(&header, &b"x"[..]).unwrap();
    // Through a symlink to the outside.
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    tar.append_link(&mut header, "out", w.home.path()).unwrap();
    let mut header = tar::Header::new_gnu();
    header.set_size(1);
    header.set_mode(0o755);
    tar.append_data(&mut header, "out/escaped-symlink", &b"x"[..]).unwrap();

    w.release("me/evil", "v1", &[("t-linux.tar", tar.into_inner().unwrap(), None)]);
    w.fails(&["install", "me/evil"]);
    let names: Vec<_> = fs::read_dir(w.home.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, [".local"]);
    assert!(is_empty(&w.store().join("packages")));
}

#[test]
fn commands_of_others_are_protected() {
    let w = World::new();
    w.release("a/one", "v1", &[(ASSET, tarball(&["tool"], "one"), None)]);
    w.release("b/two", "v1", &[(ASSET, tarball(&["tool"], "two"), None)]);
    w.ok(&["install", "a/one"]);
    assert!(w.fails(&["install", "b/two"]).contains("belongs to a/one"));
    assert_eq!(w.run("tool"), "one");

    w.ok(&["install", "--force", "b/two"]);
    assert_eq!(w.run("tool"), "two");
    w.ok(&["remove", "a/one"]);
    assert_eq!(w.run("tool"), "two", "removing the former owner must not take the command away");
}

#[test]
fn failed_update_restores_the_previous_version() {
    let w = World::new();
    w.release("me/tool", "v1", &[(ASSET, tarball(&["tool"], "one"), None)]);
    w.ok(&["install", "me/tool"]);
    // A directory cannot be replaced by a symlink, so linking fails after "tool" was relinked.
    fs::create_dir(w.bin("zzz")).unwrap();
    w.release("me/tool", "v2", &[(ASSET, tarball(&["tool", "zzz"], "two"), None)]);
    assert!(w.fails(&["install", "--force", "me/tool"]).contains("cannot create"));
    assert_eq!(w.run("tool"), "one");
    assert!(w.ok(&["list"]).contains("me/tool v1"));
}

#[test]
fn vulnerable_releases_need_consent() {
    let w = World::new();
    w.release("Me/Tool", "v1.5", &[(ASSET, tarball(&["tool"], "one"), None)]);
    // The relevant one is on the second page.
    w.advisories("Me/Tool", &[("CVE-1", "< 1.2", "1.2"), ("CVE-2", ">= 1.2, < 1.6", "1.6")]);
    w.osv("Me/Tool", "v1.5", "CVE-3", &["GO-3"]);

    let text = w.fails(&["install", "Me/Tool"]);
    assert!(text.contains("2 known vulnerabilities") && text.contains("--allow-vulnerable"), "{text}");
    assert!(text.contains("high      CVE-2  It breaks (fixed in 1.6)"), "{text}");
    assert!(text.contains("critical  CVE-3  It leaks (no fix known)"), "{text}");
    assert!(!text.contains("CVE-1 "), "{text}");
    assert!(w.ok(&["list"]).is_empty());

    w.ok(&["install", "--allow-vulnerable", "Me/Tool"]);
    assert_eq!(w.run("tool"), "one");
}

#[test]
fn sources_are_merged_and_failures_reported() {
    let w = World::new();
    w.release("me/both", "v1", &[(ASSET, tarball(&["both"], "x"), None)]);
    w.advisories("me/both", &[("CVE-1", "<= 1", "")]);
    w.osv("me/both", "v1", "GO-1", &["CVE-1"]);
    assert!(w.fails(&["install", "me/both"]).contains("1 known vulnerability"));

    // A range that makes no sense is mentioned, unless OSV knows better.
    w.advisories("me/both", &[("CVE-1", "old ones", "")]);
    assert!(!w.fails(&["install", "me/both"]).contains("cannot tell"));
    w.advisories("me/both", &[("CVE-1", "= 1", ""), ("CVE-2", "old ones", "")]);
    assert!(w.fails(&["install", "me/both"]).contains("cannot tell whether 1 advisory applies"));

    w.release("me/unknown", "v1", &[(ASSET, tarball(&["unknown"], "x"), None)]);
    w.routes.lock().unwrap().remove("/repos/me/unknown/security-advisories");
    let text = w.ok(&["install", "me/unknown"]);
    assert!(text.contains("check incomplete") && !text.contains("no known vulnerabilities"), "{text}");
}

#[test]
fn update_everything() {
    let w = World::new();
    for name in ["good", "held", "fixed", "pinned", "stale", "broken"] {
        w.release(&format!("me/{name}"), "v1.0", &[(ASSET, tarball(&[name], "old"), None)]);
        let package = if name == "pinned" { "me/pinned@v1.0".to_string() } else { format!("me/{name}") };
        w.ok(&["install", &package]);
    }
    for name in ["good", "held", "fixed", "pinned"] {
        w.release(&format!("me/{name}"), "v2.0", &[(ASSET, tarball(&[name], "new"), None)]);
    }
    // Published after installation: one that only the update has, one it fixes but for another
    // that stays, one without any update.
    w.advisories("me/held", &[("CVE-1", "= 2.0", "")]);
    w.advisories("me/fixed", &[("CVE-2", "< 2.0", "2.0"), ("CVE-3", "<= 2.0", "")]);
    w.advisories("me/stale", &[("CVE-4", "<= 1.0", "")]);
    w.routes.lock().unwrap().retain(|path, _| !path.starts_with("/repos/me/broken/"));

    let text = w.fails(&["update"]);
    let got: Vec<_> = ["good", "held", "fixed", "pinned", "stale", "broken"].iter().map(|name| w.run(name)).collect();
    assert_eq!(got, ["new", "old", "new", "old", "old", "old"], "{text}");
    for expected in [
        "v2.0 would introduce known vulnerabilities",
        "me/fixed: fixes 1 known vulnerability",
        "me/pinned v1.0 is pinned",
        "me/stale v1.0: 1 known vulnerability",
        "cannot update me/broken: repository not found",
        "6 packages checked, 2 updated",
        "2 packages with known vulnerabilities",
        "2 packages could not be updated",
    ] {
        assert!(text.contains(expected), "missing '{expected}' in: {text}");
    }

    assert!(w.ok(&["update", "--allow-vulnerable", "held"]).contains("1 package checked, 1 updated"));
    assert_eq!(w.run("held"), "new");
    w.ok(&["install", "me/pinned"]);
    assert_eq!(w.run("pinned"), "new");
    assert!(!w.ok(&["list"]).contains("pinned]"));
}

#[test]
fn pin_changes_without_reinstalling() {
    let w = World::new();
    w.release("me/tool", "v1", &[(ASSET, tarball(&["tool"], "one"), None)]);
    w.ok(&["install", "me/tool"]);
    assert!(w.ok(&["install", "me/tool@v1"]).contains("no longer be updated"));
    assert!(w.ok(&["list"]).contains("[user, pinned]"));
    assert!(w.ok(&["install", "me/tool"]).contains("now be updated"));
    assert!(w.ok(&["list"]).contains("[user]"));
}

#[test]
fn update_keeps_choices_and_never_downgrades() {
    let w = World::new();
    let files = |version: &str| {
        [("a", "plain"), ("b", "special")].map(|(kind, output)| {
            (format!("t-{version}-{kind}-linux.tar.gz"), tarball(&["tool", "extra"], output), None)
        })
    };
    let publish = |version: &str| {
        let files = files(version);
        let files: Vec<_> = files.iter().map(|(n, c, d)| (n.as_str(), c.clone(), d.clone())).collect();
        w.release("me/tool", &format!("v{version}"), &files);
    };
    publish("1.0");
    w.ok(&["install", "me/tool", "--asset", "t-1.0-b-linux.tar.gz", "--bin", "tool"]);
    publish("1.1");
    w.ok(&["update"]);
    assert!(w.ok(&["list"]).contains("me/tool v1.1 [user] tool\n"));
    assert_eq!(w.run("tool"), "special");
    publish("0.9");
    assert!(w.ok(&["update"]).contains("v1.1 is up to date"));
}

/// A dynamic executable for this machine that asks for a loader which does not exist.
fn foreign_executable() -> Vec<u8> {
    let loader = b"/lib/ld-from-elsewhere.so\0";
    let mut elf = fs::read("/proc/self/exe").unwrap()[..20].to_vec();
    elf.resize(120, 0);
    elf[32] = 64; // Program headers follow the file header,
    elf[54] = 56; // are this long,
    elf[56] = 1; // and there is one:
    elf[64] = 3; // PT_INTERP,
    elf[72] = 120; // at this offset,
    elf[96] = loader.len() as u8;
    elf.extend(loader);
    elf
}

#[test]
#[cfg(target_pointer_width = "64")]
fn falls_back_to_a_build_that_runs_here() {
    let w = World::new();
    let arch = std::env::consts::ARCH;
    let (gnu, musl) = (format!("tool-{arch}-linux-gnu"), format!("tool-{arch}-linux-musl"));
    let script = b"#!/bin/sh\necho static\n".to_vec();
    w.release("me/tool", "v1", &[(&gnu, foreign_executable(), None), (&musl, script, None)]);
    w.ok(&["install", "me/tool"]);
    assert_eq!(w.run("tool"), "static");

    let plain = format!("only-{arch}-linux");
    w.release("me/only", "v1", &[(&plain, foreign_executable(), None)]);
    let text = w.fails(&["install", "me/only"]);
    assert!(text.contains("no build in v1 runs on this system") && text.contains("ld-from-elsewhere"), "{text}");
    assert!(w.ok(&["install", "me/only", "--asset", "only"]).contains("will not run here"));
}

#[test]
fn local_repository() {
    let w = World::new();
    let repo = w.repo("src/mytool");
    repo.commit_tool("one");
    repo.git(&["tag", "v1.0"]);
    let text = w.ok(&["install", repo.path()]);
    assert!(text.contains("no known vulnerabilities (looked up by commit only)"), "{text}");
    // The build must know where its files end up, not where they are staged.
    let output = w.run("tool");
    let prefix = output.strip_prefix("one ").unwrap();
    assert!(Path::new(prefix).starts_with(w.store().join("packages")) && Path::new(prefix).is_dir(), "{prefix}");
    assert!(w.ok(&["list"]).contains("src/mytool v1.0 [user] tool"));
    assert!(w.ok(&["install", repo.path()]).contains("already installed"));
    assert!(w.ok(&["update"]).contains("v1.0 is up to date"));

    repo.commit_tool("two");
    repo.write("tool.in", "#!/bin/sh\necho unfinished\n");
    assert!(w.ok(&["update"]).contains("v1.0 -> v1.0-1-g"));
    assert!(w.run("tool").starts_with("two "));
    assert!(w.ok(&["install", repo.path()]).contains("uncommitted changes are not included"));

    // A broken version must not replace a working one.
    repo.write("Makefile", "all:\n\tfalse\n");
    repo.commit();
    assert!(w.fails(&["update"]).contains("make failed"));
    assert!(w.run("tool").starts_with("two "));

    assert!(!w.home.path().join(".cache/pkg/build-user").exists(), "leftovers from building");
    fs::remove_dir_all(&repo.dir).unwrap();
    assert!(w.fails(&["update"]).contains("cannot read"));
    w.ok(&["remove", repo.path()]);
    assert!(is_empty(&w.store().join("packages")));
}

#[test]
fn references_in_repositories() {
    let w = World::new();
    let repo = w.repo("tool");
    let first = repo.commit_tool("first");
    repo.git(&["tag", "v1"]);
    repo.git(&["checkout", "--quiet", "-b", "feature/x"]);
    repo.commit_tool("feature");
    repo.git(&["checkout", "--quiet", "main"]);
    repo.commit_tool("main");
    let at = |reference: &str| format!("{}@{reference}", repo.path());

    // Tags and commits stay, branches move.
    for (reference, output, pinned) in
        [("v1", "first", true), (&first[..8], "first", true), ("feature/x", "feature", false)]
    {
        w.ok(&["install", "--force", &at(reference)]);
        assert!(w.run("tool").starts_with(output), "{reference}");
        assert_eq!(w.ok(&["list"]).contains("pinned"), pinned, "{reference}");
    }
    repo.git(&["checkout", "--quiet", "feature/x"]);
    repo.commit_tool("newer");
    repo.git(&["checkout", "--quiet", "main"]);
    w.ok(&["update", "tool"]);
    assert!(w.run("tool").starts_with("newer"));
    w.ok(&["install", repo.path()]);
    assert!(w.run("tool").starts_with("main"));

    assert!(w.fails(&["install", &at("nope")]).contains("no tag or branch 'nope'"));
    assert!(w.fails(&["install", &at("deadbeef")]).contains("no tag, branch or commit 'deadbeef'"));
    assert!(w.fails(&["install", "./does-not-exist"]).contains("no such directory"));
    assert!(w.fails(&["install", w.repo("empty").path()]).contains("the repository is empty"));
}

#[test]
fn repository_over_ssh() {
    let w = World::new();
    let repo = w.repo("server/tool");
    repo.commit_tool("one");
    for url in [format!("me@nas:{}", repo.path()), format!("ssh://me@nas:2222{}", repo.path())] {
        w.ok(&["install", &url]);
        assert!(w.run("tool").starts_with("one "));
        assert!(w.ok(&["list"]).contains(&url));
        assert!(w.ok(&["update", &url]).contains("up to date"));
        repo.commit_tool("two");
        assert!(w.ok(&["update"]).contains("1 updated"));
        assert!(w.run("tool").starts_with("two "));
        w.ok(&["remove", "tool"]);
        repo.commit_tool("one");
    }
    assert!(w.fails(&["install", "me@nas:/nowhere/tool"]).contains("cannot clone me@nas:/nowhere/tool"));
}

#[test]
fn commits_are_checked_before_building() {
    let w = World::new();
    let repo = w.repo("tool");
    repo.write("Makefile", "all:\n\ttouch $(HOME)/built\n");
    let commit = repo.commit();
    let record = json!({ "vulns": [{ "id": "CVE-9", "summary": "It explodes" }] });
    let response = Response { body: record.to_string().into_bytes(), next: None };
    w.routes.lock().unwrap().insert(format!("osv {commit}"), response);
    let text = w.fails(&["install", repo.path()]);
    assert!(text.contains("CVE-9") && text.contains("--allow-vulnerable"), "{text}");
    assert!(!w.home.path().join("built").exists(), "code ran without consent");
}

#[test]
fn projects_without_a_build_system() {
    let w = World::new();
    let repo = w.repo("scripts");
    repo.write("bin/hello", "#!/bin/sh\n. \"$(dirname \"$(readlink -f \"$0\")\")/../lib/words\"\necho $WORD\n");
    repo.write("lib/words", "WORD=hi\n");
    repo.commit();
    w.ok(&["install", repo.path()]);
    assert_eq!(w.run("hello"), "hi");

    // No install target, so what got built is all there is to go by.
    let repo = w.repo("bare-make");
    repo.write("Makefile", "bare-make:\n\tprintf '#!/bin/sh\\necho made\\n' > $@\n\tchmod +x $@\n");
    repo.commit();
    w.ok(&["install", repo.path()]);
    assert_eq!(w.run("bare-make"), "made");

    let repo = w.repo("docs");
    repo.write("README", "Nothing to see here\n");
    repo.commit();
    let text = w.fails(&["install", repo.path()]);
    assert!(text.contains("no supported build system (Cargo, Go"), "{text}");
}

#[test]
fn cargo_workspace() {
    let w = World::new();
    let repo = w.repo("workspace");
    repo.write("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"3\"\n");
    for name in ["a", "b"] {
        repo.write(&format!("{name}/Cargo.toml"), &format!("[package]\nname = \"tool-{name}\"\nedition = \"2024\"\n"));
        repo.write(&format!("{name}/src/main.rs"), &format!("fn main() {{ println!(\"{name}\") }}"));
    }
    repo.commit();
    w.ok(&["install", repo.path(), "--bin", "tool-b"]);
    assert_eq!(w.run("tool-b"), "b");
    assert!(w.bin("tool-a").symlink_metadata().is_err());
}

#[test]
fn gitlab_and_codeberg() {
    let w = World::new();
    let add = |path: &str, body: Value| {
        let response = Response { body: body.to_string().into_bytes(), next: None };
        w.routes.lock().unwrap().insert(path.to_string(), response);
    };
    w.routes.lock().unwrap().insert("/file".into(), Response { body: tarball(&["lab"], "x"), next: None });
    let release = |tag: &str| {
        json!({ "tag_name": tag, "upcoming_release": false, "assets": { "links": [{
            "name": "binary: Linux", "url": format!("{}/file", w.url),
            "direct_asset_url": format!("https://gitlab.com/g/s/lab/-/releases/{tag}/downloads/lab-linux.tar.gz"),
        }] } })
    };
    add("/projects/g%2fs%2flab/releases", json!([release("v1.5.6"), release("v1.7.0")]));
    let text = w.ok(&["install", "https://gitlab.com/g/s/lab"]);
    assert!(text.contains("v1.7.0: downloading lab-linux.tar.gz") && text.contains("no known vuln"), "{text}");
    assert!(w.ok(&["list"]).contains("gitlab.com/g/s/lab v1.7.0"));
    assert!(w.ok(&["update"]).contains("up to date"));
    assert!(w.fails(&["install", "gitlab.com/g/none"]).contains("set GITLAB_TOKEN"));

    let url = format!("{}/file", w.url);
    let asset = json!({ "name": "lab-linux.tar.gz", "size": 1, "browser_download_url": url });
    add("/codeberg/repos/o/lab/releases/latest", json!({ "tag_name": "v3", "assets": [asset] }));
    let text = w.fails(&["install", "codeberg.org/o/lab"]);
    assert!(text.contains("already exists and belongs to gitlab.com/g/s/lab"), "{text}");
    w.ok(&["remove", "lab"]);
    w.ok(&["install", "codeberg.org/o/lab"]);
    assert_eq!(w.run("lab"), "x");
}

#[test]
fn recipes() {
    let w = World::new();
    let repo = w.repo("custom");
    repo.write("Makefile", "all:\n\tfalse\n");
    repo.write("sub/greeting", "hello");
    repo.write(
        "pkg.toml",
        r#"
[build]
directory = "sub"
env = { WHO = "world" }
commands = [
    "mkdir -p $DESTDIR$PREFIX/bin",
    """
    for name in greet helper; do
        printf '#!/bin/sh\\necho %s %s\\n' "$(cat greeting)" "$WHO" > $DESTDIR$PREFIX/bin/$name
        chmod +x $DESTDIR$PREFIX/bin/$name
    done
    """,
]
bin = ["greet"]
"#,
    );
    repo.commit();
    w.ok(&["install", repo.path()]);
    assert_eq!(w.run("greet"), "hello world");
    assert!(w.bin("helper").symlink_metadata().is_err(), "not listed in the recipe");

    // The user's recipe replaces that of the project, and stays.
    let recipe = w.outside.path().join("mine.toml");
    fs::write(&recipe, "[build]\ncommands = ['install -D -m 755 /bin/true \"$DESTDIR$PREFIX/bin/mine\"']\n").unwrap();
    w.ok(&["install", repo.path(), "--recipe", recipe.to_str().unwrap()]);
    fs::remove_file(&recipe).unwrap();
    repo.write("sub/greeting", "bye");
    repo.commit();
    w.ok(&["update"]);
    assert!(w.ok(&["list"]).contains("] mine\n"));
    w.ok(&["install", repo.path()]);
    assert_eq!(w.run("greet"), "bye world");

    repo.write("pkg.toml", "[build]\ncommands = ['true']\n");
    repo.commit();
    assert!(w.fails(&["update"]).contains("has to install to $DESTDIR$PREFIX"));
    assert_eq!(w.run("greet"), "bye world");
}

#[test]
fn build_options() {
    let w = World::new();
    let repo = w.repo("tool");
    repo.write(
        "Makefile",
        "install:\n\tmkdir -p $(PREFIX)/bin\n\tprintf '#!/bin/sh\\necho %s\\n' \"$(WITH)\" > $(PREFIX)/bin/tool\n\
         \tchmod +x $(PREFIX)/bin/tool\n",
    );
    repo.commit();
    let path = repo.path();
    w.ok(&["install", path, "--option", "WITH=a b"]);
    assert_eq!(w.run("tool"), "a b");
    assert!(w.ok(&["install", path, "--option=WITH=a b"]).contains("already installed"));
    repo.write("new", "");
    repo.commit();
    assert!(w.ok(&["update"]).contains("1 updated"));
    assert_eq!(w.run("tool"), "a b");
    w.ok(&["install", path]);
    assert_eq!(w.run("tool"), "", "installing without options must drop them");

    assert!(w.fails(&["install", path, "./other", "-o", "x"]).contains("only work when installing a single package"));
    let scripts = w.repo("scripts");
    scripts.write("run", "#!/bin/sh\n");
    scripts.commit();
    assert!(w.fails(&["install", scripts.path(), "-o", "-DX=1"]).contains("to pass options to"));
}

#[test]
fn cargo_options() {
    let w = World::new();
    let repo = w.repo("t");
    repo.write("Cargo.toml", "[package]\nname = \"t\"\nedition = \"2024\"\n[features]\nextra = []\n");
    repo.write("src/main.rs", "fn main() { println!(\"{} {}\", cfg!(feature = \"extra\"), cfg!(debug_assertions)) }");
    repo.commit();
    let text = w.ok(&["install", repo.path(), "--option", "--features=extra", "--option", "--release"]);
    assert_eq!(w.run("t"), "true false");
    assert!(text.contains("dependencies get checked after building"), "{text}");
    w.ok(&["install", repo.path(), "--option", "--profile=dev"]);
    assert_eq!(w.run("t"), "false true");
}

/// The build system is a makefile, because real crates would have to be downloaded.
#[test]
fn vulnerable_dependencies() {
    let w = World::new();
    let repo = w.repo("tool");
    repo.write_lock(&[("good", "1.0.0"), ("bad", "1.0.0")]);
    repo.commit_tool("one");
    w.osv_crate("bad", "1.0.0", "RUSTSEC-1");
    let text = w.fails(&["install", repo.path()]);
    assert!(text.contains("high      RUSTSEC-1  It overflows (in bad 1.0.0, fixed in 9.0.0)"), "{text}");
    assert!(!text.contains("building"), "{text}");
    w.ok(&["install", repo.path(), "--allow-vulnerable"]);
    assert!(w.ok(&["update"]).contains("1 package with known vulnerabilities"));

    repo.write_lock(&[("good", "1.0.0"), ("bad", "9.0.0")]);
    repo.commit_tool("two");
    let text = w.ok(&["update"]);
    assert!(text.contains("fixes 1 known vulnerability") && text.contains("nor in 2 dependencies"), "{text}");

    // Found after installing, without any change to the program.
    w.osv_crate("good", "1.0.0", "RUSTSEC-2");
    assert!(w.ok(&["update"]).contains("in good 1.0.0"));

    // An update with the same problem is fine, but not one with another.
    repo.commit_tool("three");
    assert!(w.ok(&["update"]).contains("1 updated"));
    w.osv_crate("worse", "1.0.0", "RUSTSEC-3");
    repo.write_lock(&[("good", "1.0.0"), ("worse", "1.0.0")]);
    repo.commit_tool("four");
    let text = w.fails(&["update"]);
    assert!(text.contains("would introduce known vulnerabilities"), "{text}");
    assert!(w.run("tool").starts_with("three "));

    w.routes.lock().unwrap().remove("/v1/vulns/rustsec-2");
    let text = w.fails(&["update"]);
    assert!(text.contains("check incomplete: OSV, for RUSTSEC-2") && text.contains("in worse 1.0.0"), "{text}");
}

#[test]
fn dependencies_decided_while_building() {
    let w = World::new();
    let repo = w.repo("tool");
    // Stands in for cargo, which writes the lock file if there is none.
    repo.write_lock(&[("bad", "1.0.0")]);
    fs::rename(repo.dir.join("Cargo.lock"), repo.dir.join("lock")).unwrap();
    repo.commit_tool("one");
    let makefile = fs::read_to_string(repo.dir.join("Makefile")).unwrap();
    repo.write("Makefile", &makefile.replace("\tchmod +x $@\n", "\tchmod +x $@\n\tcp lock Cargo.lock\n"));
    repo.commit();
    w.osv_crate("bad", "1.0.0", "RUSTSEC-1");
    let text = w.fails(&["install", repo.path()]);
    assert!(
        text.contains("building") && text.contains("in bad 1.0.0") && text.contains("--allow-vulnerable"),
        "{text}"
    );
    assert!(w.ok(&["list"]).is_empty());

    w.ok(&["install", repo.path(), "--allow-vulnerable"]);
    repo.commit_tool("two");
    repo.write("Makefile", &makefile.replace("\tchmod +x $@\n", "\tchmod +x $@\n\tcp lock Cargo.lock\n"));
    repo.commit();
    let text = w.ok(&["update"]);
    assert!(!text.contains("fixes") && text.contains("1 package with known vulnerabilities"), "{text}");
}

/// `app` uses `one` and `two`, and `one` uses `two` as well.
fn libraries(w: &World) -> [Repo; 3] {
    let [app, one, two] = ["src/app", "src/one", "src/two"].map(|name| w.repo(name));
    two.commit_library("two", 1, 2, None);
    one.commit_library("one", 1, 10, Some("two"));
    app.commit_program(&["one", "two"]);
    [app, one, two]
}

fn builds(w: &World) -> usize {
    let packages = fs::read_dir(w.store().join("packages/repos.git")).unwrap();
    let builds = packages.flat_map(|p| fs::read_dir(p.unwrap().path()).unwrap());
    builds.filter(|b| b.as_ref().unwrap().path().is_dir()).count()
}

#[test]
fn libraries_are_built_first_and_removed_last() {
    let w = World::new();
    let [app, one, two] = libraries(&w);
    let text = w.fails(&["install", app.path()]);
    assert!(text.contains("use --deps auto to build"), "{text}");
    assert!(is_empty(&w.store().join("packages")));

    w.ok(&["install", app.path(), "--deps", "auto"]);
    assert_eq!(w.run("app"), "14");
    let text = w.ok(&["list"]);
    assert_eq!((text.matches("[user, automatic]\n").count(), text.matches("[user] app\n").count()), (2, 1), "{text}");
    assert!(w.ok(&["check"]).contains("3 packages checked"));

    let text = w.fails(&["remove", "two"]);
    assert!(text.contains("two is needed by") && text.contains("src/app") && text.contains("src/one"), "{text}");
    // One that the user wants does not go away with the program.
    w.ok(&["install", one.path()]);
    let text = w.ok(&["remove", "app"]);
    assert!(!text.contains("nothing needs it"), "{text}");
    let text = w.ok(&["remove", one.path()]);
    assert!(text.contains(two.path()) && text.contains("nothing needs it any more"), "{text}");
    assert!(is_empty(&w.store().join("packages")));
}

#[test]
fn updated_libraries_never_break_programs() {
    let w = World::new();
    let [app, one, two] = libraries(&w);
    w.ok(&["install", app.path(), "--deps=auto"]);

    // Another ABI, so a program that is linked to the old one would not start.
    two.commit_library("two", 2, 3, None);
    let text = w.ok(&["update"]);
    assert_eq!(w.run("app"), "16", "{text}");
    assert!(w.ok(&["check"]).contains("3 packages checked"));
    assert_eq!(builds(&w), 3, "old builds must not pile up");

    // Now the program cannot be built with the new library, so it has to stay with the old one,
    // and so does everything else that it uses.
    two.commit_library("three", 3, 4, None);
    two.git(&["mv", "three.h", "renamed.h"]);
    two.commit_library("three", 3, 4, None);
    let text = w.fails(&["update"]);
    assert!(text.contains("could not be updated"), "{text}");
    assert_eq!(w.run("app"), "16", "{text}");
    let text = w.ok(&["check"]);
    assert!(text.contains("works, but uses an older build"), "{text}");

    two.commit_library("two", 4, 5, None);
    w.ok(&["update"]);
    assert_eq!(w.run("app"), "20");
    assert_eq!(builds(&w), 3);

    // Updating just a library takes its users along.
    one.commit_library("one", 2, 100, Some("two"));
    w.ok(&["update", "one"]);
    assert_eq!(w.run("app"), "110");
    // A dependency that is no longer used goes away.
    app.commit_program(&["two"]);
    let text = w.ok(&["update"]);
    assert!(text.contains("one") && text.contains("nothing needs it any more"), "{text}");
    assert_eq!((w.run("app"), builds(&w)), ("5".into(), 2));
}

#[test]
fn two_versions_of_a_library_never_meet() {
    let w = World::new();
    let [app, one, two] = libraries(&w);
    // As with Fedora's hyprlang and hyprutils: one library is there for building, and loads an
    // old version of another.
    w.install_library_outside(&two, "two", true);
    w.install_library_outside(&one, "one", true);
    fs::remove_file(w.outside.path().join("libtwo.so")).unwrap();
    fs::remove_file(w.outside.path().join("two.h")).unwrap();
    two.commit_library("two", 2, 5, None);

    let text = w.ok(&["install", app.path(), "--deps=auto"]);
    assert!(text.contains("it would load two versions of the same library"), "{text}");
    assert!(text.contains("through libone") && text.contains("building again with a matching one"), "{text}");
    assert_eq!(w.run("app"), "20");
    w.ok(&["check"]);

    // If there is nothing to replace it with, then this must not get installed.
    w.ok(&["remove", "app"]);
    fs::remove_dir_all(&one.dir).unwrap();
    let text = w.fails(&["install", app.path(), "--deps=auto"]);
    assert!(text.contains("it was built, but will not work") && text.contains("libtwo.so.1"), "{text}");
    assert!(w.bin("app").symlink_metadata().is_err());
}

#[test]
fn damage_is_found_and_repaired() {
    let w = World::new();
    let [app, ..] = libraries(&w);
    w.ok(&["install", app.path(), "--deps=auto"]);
    let package = |name: &str| {
        let mut packages = fs::read_dir(w.store().join("packages/repos.git")).unwrap().map(|p| p.unwrap().path());
        packages.find(|p| p.file_name().unwrap().to_str().unwrap().starts_with(name)).unwrap()
    };
    let build = fs::read_dir(package("two-")).unwrap().map(|e| e.unwrap().path()).find(|p| p.is_dir()).unwrap();
    fs::remove_dir_all(&build).unwrap();
    let text = w.fails(&["check"]);
    assert!(
        text.contains("libtwo.so.1, which is not installed") && text.contains("3 packages with problems"),
        "{text}"
    );
    w.ok(&["update"]);
    w.ok(&["check"]);
    assert_eq!(w.run("app"), "14");

    // What an interrupted run leaves behind.
    fs::remove_file(w.bin("app")).unwrap();
    fs::create_dir(package("app-").join("unfinished-1")).unwrap();
    assert!(w.fails(&["check"]).contains("bin/app is missing"));
    w.ok(&["update"]);
    assert_eq!((w.run("app"), builds(&w)), ("14".into(), 3));
}

#[test]
fn cyclic_and_conflicting_dependencies() {
    let w = World::new();
    let [app, other, lib] = ["app", "other", "lib"].map(|n| w.repo(n));
    lib.commit_library("lib", 1, 1, None);
    lib.git(&["tag", "v1"]);
    lib.commit_library("lib", 2, 2, None);
    lib.git(&["tag", "v2"]);
    for (repo, tag) in [(&app, "v1"), (&other, "v2")] {
        repo.write("pkg.toml", &format!("[build]\ndependencies = ['{}@{tag}']\n", lib.path()));
        repo.commit_program(&["lib"]);
    }
    w.ok(&["install", app.path(), "--deps=auto"]);
    assert_eq!(w.run("app"), "1");
    let text = w.fails(&["install", other.path(), "--deps=auto"]);
    assert!(text.contains("lib@v2, but") && text.contains("app uses v1"), "{text}");
    w.ok(&["remove", "app"]);
    w.ok(&["install", other.path(), "--deps=auto"]);
    assert_eq!(w.run("app"), "2");

    let [a, b] = ["a", "b"].map(|n| w.repo(n));
    for (repo, needs) in [(&a, &b), (&b, &a)] {
        repo.write("pkg.toml", &format!("[build]\ndependencies = ['{}']\n", needs.path()));
        repo.commit_tool("x");
    }
    assert!(w.fails(&["install", a.path(), "--deps=auto"]).contains("need each other"));
}

#[test]
fn packages_of_the_distribution() {
    let w = World::new();
    w.add_distro();
    let repo = w.repo("tool");
    repo.write("Makefile", "install:\n\tstamp > out\n\tmkdir -p $(PREFIX)/bin\n\tprintf '#!/bin/sh\\necho %s\\n' \"$$(cat out)\" > $(PREFIX)/bin/tool\n\tchmod +x $(PREFIX)/bin/tool\n");
    repo.commit();
    let text = w.fails(&["install", repo.path()]);
    assert!(text.contains("run 'sudo dnf install") && text.contains("stamp-tools' or use --deps auto"), "{text}");
    w.ok(&["install", repo.path(), "--deps=auto"]);
    assert_eq!(w.run("tool"), "stamped");
    let text = w.ok(&["remove", "tool"]);
    assert!(text.contains("sudo dnf remove stamp-tools"), "{text}");

    let repo = w.repo("impossible");
    repo.write("Makefile", "all:\n\tno-such-tool\n");
    repo.commit();
    let text = w.fails(&["install", repo.path(), "--deps=auto"]);
    assert!(text.contains("cannot find no-such-tool: make failed"), "{text}");
}

/// A program that comes with an entry for the menu, an icon and a session.
fn desktop(w: &World) -> Repo {
    let repo = w.repo("shell");
    repo.write("shell", "#!/bin/sh\necho running\n");
    repo.write("shell.desktop", "[Desktop Entry]\nName=Shell\nExec=@PREFIX@/bin/shell --new\nDBusActivatable=true\n");
    repo.write("session.desktop", "[Desktop Entry]\nName=Shell\nExec=shell\n");
    repo.write(
        "managed.desktop",
        "[Desktop Entry]\nName=Managed\nTryExec=no-such-manager\nExec=no-such-manager shell\n",
    );
    repo.write("shell.svg", "<svg/>");
    repo.write(
        "Makefile",
        "S = $(PREFIX)/share\ninstall:\n\
         \tmkdir -p $(PREFIX)/bin $(S)/applications $(S)/wayland-sessions $(S)/icons/hicolor/scalable/apps\n\
         \tcp shell $(PREFIX)/bin/\n\
         \tsed s,@PREFIX@,$(PREFIX), shell.desktop > $(S)/applications/shell.desktop\n\
         \tcp session.desktop $(S)/wayland-sessions/shell.desktop\n\
         \tcp managed.desktop $(S)/wayland-sessions/\n\
         \tcp shell.svg $(S)/icons/hicolor/scalable/apps/\n",
    );
    repo.commit();
    repo
}

#[test]
fn programs_get_into_the_menu() {
    let w = World::new();
    let repo = desktop(&w);
    let share = w.home.path().join(".local/share");
    let (entry, icon) = (share.join("applications/shell.desktop"), share.join("icons/hicolor/scalable/apps/shell.svg"));

    let text = w.ok(&["install", repo.path()]);
    assert!(text.contains("added shell to the application menu"), "{text}");
    // No login screen looks into the home of a user.
    assert!(text.contains("to have shell on the login screen, install it with --system"), "{text}");
    assert!(!share.join("wayland-sessions").exists());
    let command = w.bin("shell");
    let expected = format!("[Desktop Entry]\nName=Shell\nExec={} --new\n", command.display());
    assert_eq!(fs::read_to_string(&entry).unwrap(), expected);
    assert!(icon.exists());
    w.ok(&["check"]);

    // What is gone comes back, and what an update no longer has goes away.
    fs::remove_file(&entry).unwrap();
    assert!(w.fails(&["check"]).contains("applications/shell.desktop is missing"));
    w.ok(&["update"]);
    assert!(entry.exists());
    let makefile = fs::read_to_string(repo.dir.join("Makefile")).unwrap();
    repo.write("Makefile", makefile.rsplit_once("\tcp shell.svg").unwrap().0);
    repo.commit();
    let text = w.ok(&["update"]);
    assert!(!text.contains("application menu") && !text.contains("login screen"), "{text}");
    assert!(entry.exists() && icon.symlink_metadata().is_err());

    w.ok(&["remove", "shell"]);
    assert!(entry.symlink_metadata().is_err());
}

#[test]
fn menu_entries_of_others_are_protected() {
    let w = World::new();
    let repo = desktop(&w);
    let entry = w.home.path().join(".local/share/applications/shell.desktop");
    fs::create_dir_all(entry.parent().unwrap()).unwrap();
    fs::write(&entry, "mine").unwrap();

    let text = w.ok(&["install", repo.path()]);
    assert!(text.contains("warning") && text.contains("from something else; use --force"), "{text}");
    assert!(!text.contains("application menu"), "{text}");
    w.ok(&["check"]);
    assert_eq!(fs::read_to_string(&entry).unwrap(), "mine");
    w.ok(&["install", repo.path(), "--force"]);
    assert!(fs::read_to_string(&entry).unwrap().contains("Exec="));

    // A package only removes what is its own.
    fs::remove_file(&entry).unwrap();
    fs::write(&entry, "mine").unwrap();
    w.ok(&["remove", "shell"]);
    assert_eq!(fs::read_to_string(&entry).unwrap(), "mine");
}

#[test]
fn releases_get_into_the_menu() {
    let w = World::new();
    let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), Default::default()));
    let entry = "[Desktop Entry]\nExec=/usr/bin/tool %U\n";
    for (path, text) in [("t/bin/tool", "#!/bin/sh\n"), ("t/share/applications/tool.desktop", entry)] {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o755);
        tar.append_data(&mut header, path, text.as_bytes()).unwrap();
    }
    w.release("o/tool", "v1", &[(ASSET, tar.into_inner().unwrap().finish().unwrap(), None)]);
    w.ok(&["install", "o/tool"]);
    let text = fs::read_to_string(w.home.path().join(".local/share/applications/tool.desktop")).unwrap();
    assert_eq!(text, format!("[Desktop Entry]\nExec={} %U\n", w.bin("tool").display()));
}

#[test]
fn programs_needed_to_run() {
    let w = World::new();
    w.add_distro();
    let stamp = w.outside.path().join("bin/stamp");
    let repo = w.repo("tool");
    repo.commit_tool("one");
    repo.write("pkg.toml", "[build]\nruntime = ['stamp']\n");
    repo.commit();

    // Before building anything.
    let text = w.fails(&["install", repo.path()]);
    assert!(text.contains("tool needs stamp to run") && text.contains("use --deps auto"), "{text}");
    assert!(!text.contains("building"), "{text}");
    w.ok(&["install", repo.path(), "--deps=auto"]);
    assert!(stamp.exists());
    w.ok(&["check"]);

    // Someone removes it.
    fs::remove_file(&stamp).unwrap();
    assert!(w.fails(&["check"]).contains("it needs the program stamp to run"));
    assert!(w.fails(&["update"]).contains("use --deps auto"));
    let text = w.ok(&["update", "--deps=auto"]);
    assert!(stamp.exists() && !text.contains("building"), "{text}");
    assert!(w.ok(&["remove", "tool"]).contains("dnf remove stamp-tools"));
}

#[test]
fn the_user_knows_what_a_program_runs() {
    let w = World::new();
    w.add_distro();
    w.release("o/front", "v1", &[(ASSET, tarball(&["front"], "1"), None)]);
    w.release("o/helper", "v1", &[(ASSET, tarball(&["helper-program"], "1"), None)]);
    assert!(w.fails(&["install", "o/front", "--runtime=a/b"]).contains("not the name of a program"));

    // Nothing has it, but that is no reason to do without the rest.
    let text = w.ok(&["install", "o/front", "--runtime=helper-program", "--deps=auto"]);
    assert!(text.contains("cannot find a package with helper-program"), "{text}");
    assert!(w.fails(&["check"]).contains("it needs the program helper-program"));

    // Packages of ours count as well, and have to stay then.
    w.ok(&["install", "o/helper"]);
    w.ok(&["check"]);
    let text = w.fails(&["remove", "helper"]);
    assert!(text.contains("o/helper is needed by o/front, which runs helper-program"), "{text}");
    // Updates remember it.
    w.release("o/front", "v2", &[(ASSET, tarball(&["front"], "2"), None)]);
    w.ok(&["update"]);
    assert!(w.fails(&["remove", "helper"]).contains("is needed by o/front"));

    // It can change without installing the package again.
    let text = w.ok(&["install", "o/front", "--runtime=stamp", "--deps=auto"]);
    assert!(text.contains("already installed") && w.outside.path().join("bin/stamp").exists(), "{text}");
    w.ok(&["remove", "helper"]);
    w.ok(&["check"]);
}
