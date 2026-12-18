//! Runs the real binary against a local stand-in for the GitHub and OSV APIs.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

/// Responses by path. Questions to OSV go by "osv <repository url> <version>".
type Routes = Arc<Mutex<HashMap<String, Response>>>;

#[derive(Clone, Default)]
struct Response {
    body: Vec<u8>,
    /// Path of the next page.
    next: Option<String>,
}

struct World {
    home: TempDir,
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
                if let Some((base, _)) = path.split_once("?state=") {
                    path = base.to_string();
                }
                let routes = served.lock().unwrap();
                let response = if path == "/v1/query" {
                    let query: Value = serde_json::from_slice(&body).unwrap();
                    let key = format!(
                        "osv {} {}",
                        query["package"]["name"].as_str().unwrap(),
                        query["version"].as_str().unwrap()
                    );
                    let known = routes.get(&key).cloned();
                    Some(known.unwrap_or_else(|| Response { body: b"{}".to_vec(), next: None }))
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
        World { home: tempfile::tempdir().unwrap(), url, routes }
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

    fn pkg(&self, args: &[&str]) -> (bool, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_pkg"))
            .args(args)
            .env("HOME", self.home.path())
            .env("PKG_GITHUB_API", &self.url)
            .env("PKG_OSV_API", &self.url)
            .env_remove("XDG_DATA_HOME")
            .env_remove("GITHUB_TOKEN")
            .env_remove("GH_TOKEN")
            .env("NO_PROXY", "127.0.0.1")
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.success(), String::from_utf8(text).unwrap())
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
