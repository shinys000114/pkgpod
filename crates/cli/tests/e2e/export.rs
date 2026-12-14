// SPDX-License-Identifier: AGPL-3.0-only

//! A version exported as one tar (`pkgpod export`), served elsewhere by
//! a plain web server.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkgpod_deb::testutil::{build_deb, have};
use serde_json::Value;

use crate::common::*;
use crate::formats::{get_as, main_key, outcome, repo};

/// The sha256 of `b`, in hex.
fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// `tar` unpacked into a new directory `dir`, by the system's tar.
#[track_caller]
fn unpack(tar: &Path, dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let (ok, out) = outcome(
        Command::new("tar")
            .arg("-xf")
            .arg(tar)
            .arg("-C")
            .arg(dir)
            .output()
            .unwrap(),
    );
    assert!(ok, "tar -xf: {out}");
}

/// The unpacked export in `dir` is what its toc.json says, file for
/// file (path, size, sha256), and nothing else: its toc.
#[track_caller]
fn toc_holds(dir: &Path) -> Value {
    let toc: Value = serde_json::from_slice(&std::fs::read(dir.join("toc.json")).unwrap()).unwrap();
    let mut listed: Vec<PathBuf> = Vec::new();
    for f in toc["files"].as_array().unwrap() {
        let path = f["path"].as_str().unwrap();
        let b = std::fs::read(dir.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(f["size"], b.len(), "{path}");
        assert_eq!(f["sha256"], sha256_hex(&b), "{path}");
        listed.push(dir.join(path));
    }
    listed.push(dir.join("toc.json"));
    listed.sort();
    let unpacked: Vec<PathBuf> = tree_files(dir).into_iter().map(|(p, _, _)| p).collect();
    assert_eq!(unpacked, listed, "{toc}");
    toc
}

/// A plain web server of the files under `dir`, each at its path: its
/// address.
fn static_server(dir: &Path) -> String {
    let files = tree_files(dir)
        .into_iter()
        .map(|(p, _, _)| {
            let rel = p.strip_prefix(dir).unwrap().to_string_lossy().to_string();
            (format!("/{rel}"), std::fs::read(&p).unwrap())
        })
        .collect();
    format!("http://127.0.0.1:{}/", stub_upstream_on(files))
}

/// A labelled version of a signed deb repository, exported, unpacked
/// and served by a plain web server: apt reads it with the key.asc it
/// holds, its Release without Valid-Until (the stored one has it), and
/// installs the package of that version, not the current one's.
#[test]
fn deb_export_served_elsewhere_works_with_apt() {
    if !have("dpkg-deb") || !have("gpg") || !have("apt-get") || !have("tar") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "acme -s valid_days=7");
    s.cli(&[
        "op",
        "acme",
        "dist-set",
        "name=noble",
        "components=main",
        "-y",
    ])
    .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    for v in ["1.0.0", "2.0.0"] {
        let deb = build_deb(&debs, "hello-export", v, "all", "xz", "");
        s.cli(&["upload", "acme", deb.to_str().unwrap()]).unwrap();
        if v == "1.0.0" {
            s.cli(&["label", "set", "acme", "stable"]).unwrap();
        }
    }
    let stable = s.json(&["label", "list", "acme"])[0]["version"]
        .as_i64()
        .unwrap();
    let tar = s.dir.path().join("acme-stable.tar");
    let out = s
        .cli(&["export", "acme@stable", "-o", tar.to_str().unwrap()])
        .unwrap();
    assert!(out.contains(&format!("version {stable} exported")), "{out}");
    assert!(!PathBuf::from(format!("{}.part", tar.display())).exists());

    let dir = s.dir.path().join("www");
    unpack(&tar, &dir);
    let toc = toc_holds(&dir);
    assert_eq!(
        (&toc["repo"], &toc["version"], &toc["labels"]),
        (
            &Value::from("acme"),
            &Value::from(stable),
            &serde_json::json!(["stable"])
        ),
    );
    // The stored Release expires (as the current address serves it);
    // the exported one, signed anew, does not.
    let tok = s.mktoken("apt --repos acme");
    let (st, stored) = get_as(&s, "/acme/dists/noble/Release", &tok);
    assert_eq!(st, 200, "{stored}");
    assert!(stored.contains("Valid-Until"), "{stored}");
    let release = std::fs::read_to_string(dir.join("dists/noble/Release")).unwrap();
    assert!(!release.contains("Valid-Until"), "{release}");
    let inrelease = std::fs::read_to_string(dir.join("dists/noble/InRelease")).unwrap();
    assert!(!inrelease.contains("Valid-Until"), "{inrelease}");
    let key = std::fs::read_to_string(dir.join("key.asc")).unwrap();
    assert!(key.contains("BEGIN PGP PUBLIC KEY BLOCK"), "{key}");

    let base = static_server(&dir);
    let a = s.dir.path().join("apt");
    for d in ["etc", "state/lists/partial", "cache/archives/partial"] {
        std::fs::create_dir_all(a.join(d)).unwrap();
    }
    std::fs::write(a.join("status"), "").unwrap();
    let line = format!(
        "deb [signed-by={}] {base} noble main\n",
        dir.join("key.asc").display()
    );
    std::fs::write(a.join("etc/sources.list"), line).unwrap();
    for args in [
        &["update"][..],
        &["install", "--download-only", "-y", "hello-export"],
    ] {
        let (ok, out) = outcome(apt(&a, args));
        assert!(ok, "apt-get {args:?}: {out}");
    }
    let got = a.join("cache/archives/hello-export_1.0.0_all.deb");
    assert!(got.is_file(), "{:?}", tree_files(&a.join("cache")));
}

/// Who may export what: a private repository's version is refused to a
/// caller who has not logged in (401) and given to a reader, by label,
/// by number, the current one by default, to a file or to standard
/// output; a label not there is not found; a repository that keeps no
/// versions has none to export (409).
#[test]
fn export_needs_read_and_a_version() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    s.mkrepo("f --format files");
    s.upload_text("f", "docs/readme.txt", "hello\n");
    s.cli(&["label", "set", "f", "one"]).unwrap();
    s.upload_text("f", "docs/news.txt", "acme 1.0.0\n");
    let one = s.json(&["label", "list", "f"])[0]["version"]
        .as_i64()
        .unwrap();
    let at = |q: &str| format!("{}/api/v1/repos/f/export{q}", s.api);
    let c = reqwest::blocking::Client::new();
    let r = c.get(at("?version=one")).send().unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let tok = s.mktoken("reader --repos f");
    let r = c.get(at("?version=one")).bearer_auth(&tok).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let h = |k: &str| r.headers()[k].to_str().unwrap().to_string();
    assert_eq!(h("content-type"), "application/x-tar");
    assert_eq!(h("x-pkgpod-version"), one.to_string());
    let tar = s.dir.path().join("one.tar");
    std::fs::write(&tar, r.bytes().unwrap()).unwrap();
    let dir = s.dir.path().join("one");
    unpack(&tar, &dir);
    let toc = toc_holds(&dir);
    assert_eq!(toc["version"], one, "{toc}");
    let readme = std::fs::read_to_string(dir.join("docs/readme.txt")).unwrap();
    assert_eq!(readme, "hello\n");
    assert!(!dir.join("docs/news.txt").exists());

    // The CLI: by number, and the current version to standard output.
    let file = s.dir.path().join("n.tar");
    let spec = format!("f@{one}");
    s.cli(&["export", &spec, "-o", file.to_str().unwrap()])
        .unwrap();
    assert_eq!(std::fs::read(&file).unwrap().len() % 512, 0);
    let o = s.cmd().args(["export", "f", "-o", "-"]).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let now = s.dir.path().join("now.tar");
    std::fs::write(&now, &o.stdout).unwrap();
    let dir = s.dir.path().join("now");
    unpack(&now, &dir);
    toc_holds(&dir);
    let news = std::fs::read_to_string(dir.join("docs/news.txt")).unwrap();
    assert_eq!(news, "acme 1.0.0\n");

    // Not there; nothing to export.
    let gone = s.dir.path().join("gone.tar");
    let e = s
        .cli(&["export", "f@two", "-o", gone.to_str().unwrap()])
        .unwrap_err();
    assert!(e.contains("exit status: 4") && e.contains("two"), "{e}");
    assert!(!gone.exists() && !PathBuf::from(format!("{}.part", gone.display())).exists());
    s.mkrepo("g --format files -k group -s members=f");
    s.mkrepo("p --format go -k proxy -s upstream=http://127.0.0.1:9/");
    s.mkrepo("m -k mirror -s source=http://127.0.0.1:9/ -s dists=x");
    for (repo, why) in [("g", "group"), ("p", "proxy"), ("m", "keeps no versions")] {
        let e = s.cli(&["export", repo, "-o", "-"]).unwrap_err();
        assert!(
            e.contains("exit status: 3") && e.contains(why),
            "{repo}: {e}"
        );
    }
}

/// Two exports run at once, one for each client: while a caller who has
/// not logged in holds one (its tar not read), another such caller is
/// answered 503 with Retry-After, a user takes the other place, and a
/// third client is refused; once the first leaves, its place is free.
#[test]
fn export_runs_two_at_once_one_for_each_client() {
    let s = Server::start();
    s.mkrepo("big --format files -s visibility=public");
    // More than the answer's pipe, the connection and the client hold:
    // each tar waits for its reader, its place held.
    s.upload_text("big", "data/big.txt", &"hello acme 1.0.0 ".repeat(3 << 20));
    s.add_user("alice", &[]);
    s.add_user("bob", &[]);
    let (alice, bob) = (
        token_of(&s, "alice", "alice-password"),
        token_of(&s, "bob", "bob-password"),
    );
    let url = format!("{}/api/v1/repos/big/export", s.api);
    let c = reqwest::blocking::Client::new();
    let ask = |tok: Option<&str>| {
        let r = c.get(&url);
        let r = match tok {
            Some(t) => r.bearer_auth(t),
            None => r,
        };
        r.send().unwrap()
    };
    let first = ask(None);
    assert_eq!(first.status().as_u16(), 200);
    let busy = ask(None);
    assert_eq!(busy.status().as_u16(), 503, "one for each client");
    assert!(busy.headers().contains_key("retry-after"));
    let body = busy.text().unwrap();
    assert!(body.contains("half for one client"), "{body}");
    let theirs = ask(Some(&alice));
    assert_eq!(theirs.status().as_u16(), 200, "the other place");
    assert_eq!(ask(Some(&bob)).status().as_u16(), 503, "two at once");
    drop(first);
    let t = std::time::Instant::now();
    loop {
        let r = ask(None);
        if r.status().as_u16() == 200 {
            break;
        }
        assert_eq!(r.status().as_u16(), 503);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "the place of a client that left is not given back"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    drop(theirs);
}

/// A mirror whose `versions` was turned off keeps the versions it made,
/// which are no longer its versions to serve: its export is refused as
/// a mirror's that keeps none (409), and it has no signed state.
#[test]
fn export_of_a_mirror_whose_versions_went_off_is_refused() {
    let s = Server::start();
    s.mkrepo("src --format files -s visibility=public");
    s.upload_text("src", "iso/a.iso", "acme 1.0.0\n");
    let src = s.url("/src/");
    s.add_repo(&format!(
        "m files mirror source={src} visibility=public versions=true"
    ));
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("; version 1"), "{out}");
    let o = s.cmd().args(["export", "m", "-o", "-"]).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    s.pkgpod("repo set m versions=false");
    let e = s.cli(&["export", "m", "-o", "-"]).unwrap_err();
    assert!(
        e.contains("exit status: 3") && e.contains("keeps no versions"),
        "{e}"
    );
    let (st, text) = get(&s.url("/.well-known/pkgpod/state/m"), None);
    assert_eq!(st, 404, "{text}");
}
