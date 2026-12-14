// SPDX-License-Identifier: AGPL-3.0-only

//! Conan remotes, with conan 2.

use std::process::{Command, Stdio};

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;

/// A PUT of `body` at `path` with bearer token `tok`: (status, body).
fn put(s: &Server, tok: &str, path: &str, body: &[u8]) -> (u16, String) {
    let r = reqwest::blocking::Client::new()
        .put(s.url(path))
        .bearer_auth(tok)
        .body(body.to_vec())
        .send()
        .unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// The server's own failures are told in words that name nothing of
/// the server: a revision's manifest and a revision's removal the
/// database does not record answer 500 "internal error".
#[test]
fn conan_error_bodies_name_no_path() {
    let s = Server::start();
    s.mkrepo("cpp --format conan");
    let tok = s.mktoken("ci --repos cpp --write");
    let at = |rev: &str| format!("/cpp/v2/conans/hello/1.0/_/_/revisions/{rev}");
    let recipe = |rev: &str| {
        let files = format!("{}/files", at(rev));
        assert_eq!(
            put(&s, &tok, &format!("{files}/conanfile.py"), b"# hi\n").0,
            201
        );
        put(&s, &tok, &format!("{files}/conanmanifest.txt"), b"1\n")
    };
    assert_eq!(recipe("aaaa").0, 201);
    no_versions(&s);
    let failed = (500, "internal error".to_string());
    assert_eq!(recipe("bbbb"), failed);
    let r = reqwest::blocking::Client::new().delete(s.url(&at("aaaa")));
    let r = r.bearer_auth(&tok).send().unwrap();
    assert_eq!((r.status().as_u16(), r.text().unwrap()), failed);
}

/// A revision uploaded again as it is (its files, then its manifest)
/// changes nothing and writes no audit row; the first upload writes its
/// one.
#[test]
fn errors_a_revision_uploaded_again_writes_no_audit_row() {
    let s = Server::start();
    s.mkrepo("cpp --format conan");
    let tok = s.mktoken("ci --repos cpp --write");
    let files = "/cpp/v2/conans/hello/1.0/_/_/revisions/aaaa/files";
    for _ in 0..2 {
        let (st, out) = put(&s, &tok, &format!("{files}/conanfile.py"), b"# hi\n");
        assert_eq!(st, 201, "{out}");
        let (st, out) = put(&s, &tok, &format!("{files}/conanmanifest.txt"), b"1\n");
        assert_eq!(st, 201, "{out}");
    }
    let rows = audited_rows(&s, "cpp", "upload");
    assert_eq!(rows.len(), 1, "{rows:?}");
}

/// Conan files put before their revision's manifest wait in their
/// repository only while it lives: one made again under its name does
/// not take what was put to the deleted one, whether its manifest comes
/// alone (refused, as when the files were lost) or after files of its
/// own (those alone are the revision's), and the old ones do not keep
/// its own from being taken.
#[test]
fn conan_files_staged_in_a_deleted_repository_are_not_a_new_ones() {
    let s = Server::start();
    let file =
        |name: &str, f: &str| format!("/cpp/v2/conans/{name}/1.0/_/_/revisions/0123abcd/files/{f}");
    s.mkrepo("cpp --format conan -s visibility=public");
    let tok = s.mktoken("ci --repos cpp --write");
    for name in ["hello", "acme", "world"] {
        let old = b"from conan import ConanFile\n# put before the delete\n";
        assert_eq!(
            put(&s, &tok, &file(name, "conanfile.py"), old).0,
            201,
            "{name}"
        );
    }
    let old_export = file("world", "conan_export.tgz");
    assert_eq!(put(&s, &tok, &old_export, b"old").0, 201);
    s.cli(&["repo", "delete", "cpp", "-y"]).unwrap();
    s.mkrepo("cpp --format conan -s visibility=public");
    let tok2 = s.mktoken("ci2 --repos cpp --write");
    // A manifest alone: refused, as if nothing had been put.
    let manifest = |name: &str| put(&s, &tok2, &file(name, "conanmanifest.txt"), b"1\n").0;
    assert_eq!(manifest("hello"), 409, "hello's manifest alone");
    // After a file of the new one's: that alone is put, no conanfile.py.
    assert_eq!(
        put(&s, &tok2, &file("acme", "conan_export.tgz"), b"acme").0,
        201
    );
    assert_eq!(manifest("acme"), 409, "acme's manifest after its export");
    for name in ["hello", "acme"] {
        let (st, body) = get(&s.url(&file(name, "conanfile.py")), None);
        assert_eq!(st, 404, "{name}: {body}");
    }
    // Put whole to the new one where the old files wait: its revision,
    // of its files alone.
    let new = "from conan import ConanFile\n# world 1.0.0\n";
    assert_eq!(
        put(&s, &tok2, &file("world", "conanfile.py"), new.as_bytes()).0,
        201
    );
    assert_eq!(manifest("world"), 201, "world put whole");
    assert_eq!(
        get(&s.url(&file("world", "conanfile.py")), None),
        (200, new.into())
    );
    assert_eq!(get(&s.url(&old_export), None).0, 404, "the old export");
}

/// A recipe file named `packages` is refused, so a revision's packages
/// stay; a recipe whose version is `packages` is a recipe; a package
/// needs its recipe revision; search of a revision not there is 404,
/// and reads a conaninfo.txt that is not UTF-8; of two revisions put
/// within a second, the latest is the one put last.
#[test]
fn conan_bug_packages_recipes_and_latest() {
    let s = Server::start();
    s.mkrepo("cpp --format conan");
    let tok = s.mktoken("ci --repos cpp --write");
    let put = |at: &str, body: &[u8]| put(&s, &tok, &format!("/cpp/v2/conans/{at}"), body);
    let get = |at: &str| {
        let r = reqwest::blocking::Client::new()
            .get(s.url(&format!("/cpp/v2/conans/{at}")))
            .bearer_auth(&tok)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    // A recipe revision, whole: its files, then its manifest.
    let recipe = |rref: &str| {
        let r = format!("{rref}/files");
        assert_eq!(put(&format!("{r}/conanfile.py"), b"# hello\n").0, 201);
        let (st, out) = put(&format!("{r}/conanmanifest.txt"), b"1\n");
        assert_eq!(st, 201, "{rref}: {out}");
    };
    let rrev = "hello/1.0/_/_/revisions/aaaa";
    recipe(rrev);
    let pkg = format!("{rrev}/packages/1111/revisions/bbbb/files");
    let mut info = vec![0xff];
    info.extend_from_slice(b"\n[settings]\nos=Linux\n");
    assert_eq!(put(&format!("{pkg}/conaninfo.txt"), &info).0, 201);
    assert_eq!(put(&format!("{pkg}/conanmanifest.txt"), b"1\n").0, 201);
    // Not over the packages, and they stay.
    let (st, out) = put(&format!("{rrev}/files/packages"), b"x");
    assert_eq!(st, 404, "{out}");
    assert_eq!(get(&format!("{pkg}/conaninfo.txt")).0, 200);
    let (st, found) = get(&format!("{rrev}/search"));
    assert_eq!(st, 200);
    let found: Value = serde_json::from_str(&found).unwrap();
    assert_eq!(found["1111"]["settings"]["os"], "Linux", "{found}");
    // A recipe of version `packages`.
    recipe("hello/packages/_/_/revisions/cccc");
    // A package of a recipe revision not there.
    let (st, out) = put(
        "hello/1.0/_/_/revisions/dddd/packages/1111/revisions/bbbb/files/conaninfo.txt",
        b"[settings]\n",
    );
    assert_eq!(st, 404, "{out}");
    assert!(out.contains("Recipe not found"), "{out}");
    assert_eq!(get("hello/1.0/_/_/revisions/dddd/search").0, 404);
    // Put last, latest, though its id sorts first.
    recipe("hello/2.0/_/_/revisions/eeee");
    recipe("hello/2.0/_/_/revisions/0000");
    let (st, latest) = get("hello/2.0/_/_/latest");
    assert_eq!(st, 200);
    let latest: Value = serde_json::from_str(&latest).unwrap();
    assert_eq!(latest["revision"], "0000", "{latest}");
}

/// The shell that sets a conan home up in /work/`home`: a profile
/// without a compiler (the packages are header-only), the remote pk at
/// `remote` and, with a token, its login.
fn conan_setup(home: &str, remote: &str, tok: Option<&str>) -> String {
    let login = tok.map_or(String::new(), |t| {
        format!("conan remote login pk token -p {t} >/dev/null; ")
    });
    format!(
        "set -e; export CONAN_HOME=/work/{home}; mkdir -p $CONAN_HOME/profiles; \
         printf '[settings]\\nos=Linux\\narch=x86_64\\n' > $CONAN_HOME/profiles/default; \
         conan remote remove conancenter >/dev/null 2>&1 || true; \
         conan remote remove pk >/dev/null 2>&1 || true; \
         conan remote add pk {remote} >/dev/null; {login}"
    )
}

/// A header-only recipe `name/version` (its conanfile.py, and
/// `header` as hello.h when given) written to `dir`.
fn conan_recipe(dir: &std::path::Path, name: &str, version: &str, header: Option<&str>) {
    std::fs::create_dir_all(dir).unwrap();
    let recipe = match header {
        Some(h) => {
            std::fs::write(dir.join("hello.h"), h).unwrap();
            include_str!("data/conan/conanfile-hello.py").to_string()
        }
        None => format!(
            "from conan import ConanFile\nclass H(ConanFile):\n    name = \"{name}\"\n    \
             version = \"{version}\"\n    package_type = \"header-library\"\n"
        ),
    };
    std::fs::write(dir.join("conanfile.py"), recipe).unwrap();
}

/// A Conan remote at a host's root, where the OCI registry's path /v2/
/// is Conan's API: conan uploads a recipe there and removes it (a
/// DELETE under /v2/), and the remote has it no more.
#[test]
fn tree_gate_conan_remove_at_a_host_root() {
    if !conan_images().contains(&CONAN_NEW) {
        return;
    }
    let s = Server::start();
    s.mkrepo("cpp --format conan -s urls=http://localhost/");
    let tok = s.mktoken("ci --repos cpp --write");
    let work = s.dir.path().join("conanroot");
    let url = format!("http://localhost:{}/", s.serve_port);
    conan_recipe(&work.join("src"), "hello", "1.0", None);
    let script = format!(
        "{}cd /work/src && conan create . >/dev/null && \
         conan upload 'hello/1.0' -r pk -c >/dev/null && \
         conan list 'hello/1.0#*' -r pk && conan remove 'hello/1.0' -r pk -c",
        conan_setup("home", &url, Some(&tok)),
    );
    let (ok, out) = docker_sh_in(CONAN_NEW, Some(&work), &script);
    assert!(ok && out.contains("hello/1.0"), "{out}");
    let r = reqwest::blocking::Client::new()
        .get(s.url("/v2/conans/hello/1.0/_/_/revisions"))
        .header("host", "localhost")
        .bearer_auth(&tok)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404, "{}", r.text().unwrap());
}

const CONAN_NEW: &str = "pkgpod-e2e/conan:2.34.0";

const CONAN_OLD: &str = "pkgpod-e2e/conan:2.0.17";

/// The Conan images (python with conan from PyPI), built when missing.
/// CI builds them beforehand, in its "Helper images" step: the two
/// Dockerfiles must stay alike.
fn conan_images() -> Vec<&'static str> {
    if !have("docker") || images_here(&["python:3.12-slim"]).is_empty() {
        return Vec::new();
    }
    for (image, ver) in [(CONAN_NEW, "2.34.0"), (CONAN_OLD, "2.0.17")] {
        if !image_here(image) {
            let mut c = Command::new("docker")
                .args(["build", "-q", "-t", image, "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            use std::io::Write;
            let file =
                format!("FROM python:3.12-slim\nRUN pip install --no-cache-dir conan=={ver}\n");
            c.stdin.take().unwrap().write_all(file.as_bytes()).unwrap();
            assert!(c.wait().unwrap().success(), "building {image}");
        }
    }
    images_here(&[CONAN_NEW, CONAN_OLD])
}

#[test]
fn conan_remote_with_conan_2() {
    if conan_images().len() < 2 {
        return;
    }
    let mut s = Server::start();
    s.mkrepo("cpp --format conan");
    let tok = s.mktoken("ci --repos cpp --write");
    let work = s.dir.path().join("conan");
    let url = s.url("/cpp/");
    let sh = |image: &str, home: &str, remote: &str, script: &str| {
        let setup = conan_setup(home, remote, Some(&tok));
        docker_sh_in(image, Some(&work), &format!("{setup}{script}"))
    };
    let create = |ver_text: &str| {
        let header = format!("#define HELLO \"{ver_text}\"\n");
        conan_recipe(&work.join("src"), "hello", "1.0", Some(&header));
        let script =
            "cd /work/src && conan create . >/dev/null && conan upload 'hello/1.0' -r pk -c";
        sh(CONAN_NEW, "new", &url, script)
    };
    let (ok, out) = create("one");
    assert!(ok, "{out}");
    s.cli(&["label", "set", "cpp", "first"]).unwrap();
    // A new recipe revision (other sources).
    let (ok, out) = create("two");
    assert!(ok, "{out}");
    // Installed by the older conan, from a clean cache: the latest
    // revision's header.
    let install = |remote_url: &str| {
        let script = "rm -rf /work/old/p; \
             conan install --requires hello/1.0 -r pk >/dev/null && \
             cat $(conan cache path hello/1.0:da39a3ee5e6b4b0d3255bfef95601890afd80709)/include/hello.h; \
             conan remove 'hello/*' -c >/dev/null";
        sh(CONAN_OLD, "old", remote_url, script)
    };
    let (ok, out) = install(&url);
    assert!(ok && out.contains("#define HELLO \"two\""), "{out}");
    // A label's remote: the revision it had.
    let (ok, out) = install(&format!("{url}@first/"));
    assert!(ok && out.contains("#define HELLO \"one\""), "{out}");
    // A manifest alone (its files lost) brings in no revision.
    let lone = "/cpp/v2/conans/lone/1.0/_/_/revisions/0123abcd/files/conanmanifest.txt";
    assert_eq!(put(&s, &tok, lone, b"x").0, 409);
    // The older conan uploads too (its own order of files).
    conan_recipe(&work.join("src2"), "other", "2.0", None);
    let script = "cd /work/src2 && conan create . >/dev/null && conan upload 'other/2.0' -r pk -c && \
         conan remove 'other/*' -c >/dev/null && \
         conan install --requires other/2.0 -r pk >/dev/null && echo installed-other";
    let (ok, out) = sh(CONAN_OLD, "old", &url, script);
    assert!(ok && out.contains("installed-other"), "{out}");
    // Listed, with both revisions.
    let (ok, out) = sh(CONAN_NEW, "new", &url, "conan list 'hello/1.0#*' -r pk");
    assert!(ok && out.matches(" UTC)").count() == 2, "{out}");
    // Without a token: refused.
    let anon = format!(
        "{}conan install --requires hello/1.0 -r pk",
        conan_setup("anon", &url, None)
    );
    let (ok, out) = docker_sh_in(CONAN_OLD, Some(&work), &anon);
    assert!(!ok, "{out}");
    // The latest revision removed with conan: the first again; after a
    // restart, the same.
    let script = "rrev=$(conan list 'hello/1.0#latest' -r pk --format=json | python3 -c 'import sys,json; d=json.load(sys.stdin)[\"pk\"][\"hello/1.0\"][\"revisions\"]; print(list(d)[0])'); \
         conan remove \"hello/1.0#$rrev\" -r pk -c";
    let (ok, out) = sh(CONAN_NEW, "new", &url, script);
    assert!(ok, "{out}");
    s.restart();
    let (ok, out) = install(&url);
    assert!(ok && out.contains("#define HELLO \"one\""), "{out}");
}
