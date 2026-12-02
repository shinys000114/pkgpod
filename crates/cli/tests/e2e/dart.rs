// SPDX-License-Identifier: AGPL-3.0-only

//! Pub (Dart) repositories, with dart.

use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;

/// pub: an archive cut past its pubspec.yaml is refused, not published
/// and served cut; the same archive again changes nothing and writes no
/// audit row.
#[test]
fn pub_bug_cut_archive_refused_same_archive_not_audited() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "dart", "-f", "pub"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "dart", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("pubcut");
    let archive = |ver: &str| {
        let d = work.join(ver);
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(
            d.join("pubspec.yaml"),
            format!("name: hello_pk\nversion: {ver}\n"),
        )
        .unwrap();
        let text: String = (0..4000).map(|i| format!("// line {i}\n")).collect();
        std::fs::write(d.join("lib/hello_pk.dart"), text).unwrap();
        let out = work.join(format!("{ver}.tar.gz"));
        let ok = Command::new("tar")
            .arg("czf")
            .arg(&out)
            .args(["pubspec.yaml", "lib"])
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::read(out).unwrap()
    };
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    // The finalizing URL's query, which says how the upload went.
    let publish = |data: &[u8]| {
        let (ct, body) = form_of("file", data);
        let r = c
            .post(s.url("/dart/api/packages/versions/upload"))
            .bearer_auth(&tok)
            .header("content-type", ct)
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 204);
        let at = r.headers()["location"].to_str().unwrap().to_string();
        at.split_once('?').unwrap().1.to_string()
    };
    let one = archive("1.0.0");
    assert!(publish(&one).starts_with("message=Successfully"));
    assert!(publish(&one).contains("already%20there"));
    let rows = audited_rows(&s, "dart", "publish");
    assert_eq!(rows.len(), 1, "{rows:?}");
    // Cut in its gzip stream past the pubspec, and cut at its trailer.
    let two = archive("1.1.0");
    for cut in [&two[..two.len() / 2], &two[..two.len() - 4]] {
        let q = publish(cut);
        assert!(q.starts_with("error="), "{q}");
    }
    let doc: Value = c
        .get(s.url("/dart/api/packages/hello_pk"))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(doc["versions"].as_array().unwrap().len(), 1, "{doc}");
}

/// pub: a tree that cannot be read answers 500, not a package not there.
#[test]
fn pub_bug_unreadable_tree_is_a_500() {
    if !have("tar") {
        return;
    }
    let mut s = Server::start();
    s.cli(&["repo", "create", "dart", "-f", "pub"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "dart", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let d = s.dir.path().join("pubbroken");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("pubspec.yaml"), "name: hello_pk\nversion: 1.0.0\n").unwrap();
    let ok = Command::new("tar")
        .args(["czf", "a.tar.gz", "pubspec.yaml"])
        .current_dir(&d)
        .status()
        .unwrap();
    assert!(ok.success());
    let (ct, body) = form_of("file", &std::fs::read(d.join("a.tar.gz")).unwrap());
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c
        .post(s.url("/dart/api/packages/versions/upload"))
        .bearer_auth(&tok)
        .header("content-type", ct)
        .body(body)
        .send()
        .unwrap();
    let at = r.headers()["location"].to_str().unwrap().to_string();
    assert!(at.contains("message=Successfully"), "{at}");
    let get = |s: &Server| {
        c.get(s.url("/dart/api/packages/hello_pk"))
            .bearer_auth(&tok)
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(get(&s), 200);
    // Its tree objects gone, and none kept in memory.
    sql(&s, "DELETE FROM objects");
    s.restart();
    assert_eq!(get(&s), 500);
}

/// pub's package document (its versions) is made for each request: an
/// ETag of what is sent, a 304 to an If-None-Match that names it, asked
/// for again each time.
#[test]
fn pub_index_etag_revalidates() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "dart",
        "-f",
        "pub",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "dart", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let d = s.dir.path().join("pubetag");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("pubspec.yaml"), "name: hello_pk\nversion: 1.0.0\n").unwrap();
    let ok = Command::new("tar")
        .args(["czf", "a.tar.gz", "pubspec.yaml"])
        .current_dir(&d)
        .status()
        .unwrap();
    assert!(ok.success());
    let (ct, body) = form_of("file", &std::fs::read(d.join("a.tar.gz")).unwrap());
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c
        .post(s.url("/dart/api/packages/versions/upload"))
        .bearer_auth(&tok)
        .header("content-type", ct)
        .body(body)
        .send()
        .unwrap();
    let at = r.headers()["location"].to_str().unwrap().to_string();
    assert!(at.contains("message=Successfully"), "{at}");
    let wrong = index_etag_wrongs(
        &c,
        &s.url("/dart/api/packages/hello_pk"),
        "application/vnd.pub.v2+json",
    );
    assert!(wrong.is_empty(), "{wrong:#?}");
}

const DART_IMAGE: &str = "dart:stable";

#[test]
fn pub_packages_with_dart() {
    if images_here(&[DART_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "dartpkgs", "-f", "pub"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "dartpkgs", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let url = s.url("/dartpkgs/");
    let work = s.dir.path().join("dartwork");
    let package = |ver: &str, greeting: &str| {
        let d = work.join(format!("hello_pk-{ver}"));
        std::fs::create_dir_all(d.join("lib")).unwrap();
        std::fs::write(
            d.join("pubspec.yaml"),
            format!(
                "name: hello_pk\nversion: {ver}\n\
                 description: A small test package for pkgpod, to see that dart pub publishes and gets it.\n\
                 publish_to: {url}\nenvironment:\n  sdk: ^3.0.0\n"
            ),
        )
        .unwrap();
        std::fs::write(d.join("LICENSE"), "MIT License\n\nCopyright 2026 T\n").unwrap();
        std::fs::write(d.join("README.md"), "# hello_pk\n").unwrap();
        std::fs::write(
            d.join("CHANGELOG.md"),
            format!("## {ver}\n\n- {greeting}\n"),
        )
        .unwrap();
        std::fs::write(
            d.join("lib/hello_pk.dart"),
            format!("String hello() => 'hello_pk {ver} {greeting}';\n"),
        )
        .unwrap();
    };
    package("1.0.0", "first");
    package("1.1.0", "second");
    // dart pub takes a token for one repository URL: a label's is another.
    let login = |url: &str| {
        format!(
            "set -e; cd /work; export PUB_TOKEN={tok}; dart --disable-analytics >/dev/null 2>&1 || true; \
             dart pub token add {url} --env-var PUB_TOKEN >/dev/null\n"
        )
    };
    let publish = |ver: &str| {
        docker_sh_in(
            DART_IMAGE,
            Some(&work),
            &format!(
                "{}cd hello_pk-{ver} && dart pub publish --force",
                login(&url)
            ),
        )
    };
    let (ok, out) = publish("1.0.0");
    assert!(
        ok && out.contains("Successfully uploaded hello_pk version 1.0.0"),
        "{out}"
    );
    s.cli(&["label", "dartpkgs", "first"]).unwrap();
    let (ok, out) = publish("1.1.0");
    assert!(ok, "{out}");
    // A version is published once.
    std::fs::write(work.join("hello_pk-1.1.0/README.md"), "# changed\n").unwrap();
    let (ok, out) = publish("1.1.0");
    assert!(!ok && out.contains("already exists"), "{out}");

    // An app that depends on it: the newest, a label's, without a
    // retracted version.
    let app = |name: &str, hosted: &str| {
        let d = work.join(name);
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(
            d.join("pubspec.yaml"),
            format!(
                "name: {name}\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\n\
                 dependencies:\n  hello_pk:\n    hosted: {hosted}\n    version: ^1.0.0\n"
            ),
        )
        .unwrap();
        std::fs::write(
            d.join(format!("bin/{name}.dart")),
            "import 'package:hello_pk/hello_pk.dart';\nvoid main() => print(hello());\n",
        )
        .unwrap();
        docker_sh_in(
            DART_IMAGE,
            Some(&work),
            &format!(
                "{}cd {name} && rm -rf .dart_tool pubspec.lock && dart pub get >/dev/null && dart run",
                login(hosted)
            ),
        )
    };
    let (ok, out) = app("app_new", &url);
    assert!(ok && out.contains("hello_pk 1.1.0 second"), "{out}");
    let (ok, out) = app("app_label", &format!("{url}@first/"));
    assert!(ok && out.contains("hello_pk 1.0.0 first"), "{out}");
    s.cli(&[
        "op",
        "dartpkgs",
        "retract",
        "package=hello_pk",
        "version=1.1.0",
        "-y",
    ])
    .unwrap();
    let (ok, out) = app("app_retracted", &url);
    assert!(ok && out.contains("hello_pk 1.0.0 first"), "{out}");

    // Without a token: asked for one.
    let r = reqwest::blocking::get(s.url("/dartpkgs/api/packages/hello_pk")).unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Bearer")
    );
}
