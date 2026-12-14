// SPDX-License-Identifier: AGPL-3.0-only

//! Pub (Dart) repositories, with dart.

use std::path::Path;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;
use crate::formats::{repo_token, succeeded, tar_gz, write_files};

const DART_IMAGE: &str = "dart:stable";

/// A package archive of hello_pk `version` in `dir`: its pubspec.yaml,
/// and lib/hello_pk.dart of `lines` lines when there are any.
pub(crate) fn pub_archive(dir: &Path, version: &str, lines: usize) -> Vec<u8> {
    let pubspec = format!("name: hello_pk\nversion: {version}\n");
    write_files(dir, &[("pubspec.yaml", &pubspec)]);
    if lines == 0 {
        return tar_gz(dir, &["pubspec.yaml"]);
    }
    let text: String = (0..lines).map(|i| format!("// line {i}\n")).collect();
    write_files(dir, &[("lib/hello_pk.dart", &text)]);
    tar_gz(dir, &["pubspec.yaml", "lib"])
}

/// Publishes `archive` to pub repository `repo` with the token as a
/// bearer's, as dart pub does: the query of the URL it is sent on to
/// finish, which says how it went.
pub(crate) fn pub_publish(s: &Server, repo: &str, tok: &str, archive: &[u8]) -> String {
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let (ct, body) = form_of("file", archive);
    let url = s.url(&format!("/{repo}/api/packages/versions/upload"));
    let r = c.post(url).bearer_auth(tok).header("content-type", ct);
    let r = r.body(body).send().unwrap();
    assert_eq!(r.status().as_u16(), 204);
    let at = r.headers()["location"].to_str().unwrap();
    at.split_once('?').unwrap().1.to_string()
}

/// The server's own failure is told in words that name nothing of the
/// server, and as the upload's answer, not at the finalizing URL (which
/// says what the client did wrong): an upload the database does not
/// record answers 500 "internal error".
#[test]
fn pub_error_bodies_name_no_path() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "dart --format pub");
    let archive = pub_archive(&s.dir.path().join("pubfail"), "1.0.0", 0);
    no_versions(&s);
    let (ct, body) = form_of("file", &archive);
    let r = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .post(s.url("/dart/api/packages/versions/upload"))
        .bearer_auth(&tok)
        .header("content-type", ct)
        .body(body)
        .send()
        .unwrap();
    let said = (r.status().as_u16(), r.json::<Value>().unwrap());
    let error = serde_json::json!({"error": {"code": "500", "message": "internal error"}});
    assert_eq!(said, (500, error));
}

/// pub: an archive cut past its pubspec.yaml is refused, not published
/// and served cut; the same archive again changes nothing and writes no
/// audit row.
#[test]
fn pub_bug_cut_archive_refused_same_archive_not_audited() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "dart --format pub");
    let work = s.dir.path().join("pubcut");
    let one = pub_archive(&work.join("1.0.0"), "1.0.0", 4000);
    assert!(pub_publish(&s, "dart", &tok, &one).starts_with("message=Successfully"));
    assert!(pub_publish(&s, "dart", &tok, &one).contains("already%20there"));
    let rows = audited_rows(&s, "dart", "publish");
    assert_eq!(rows.len(), 1, "{rows:?}");
    // Cut in its gzip stream past the pubspec, and cut at its trailer.
    let two = pub_archive(&work.join("1.1.0"), "1.1.0", 4000);
    for cut in [&two[..two.len() / 2], &two[..two.len() - 4]] {
        let q = pub_publish(&s, "dart", &tok, cut);
        assert!(q.starts_with("error="), "{q}");
    }
    let r = reqwest::blocking::Client::new().get(s.url("/dart/api/packages/hello_pk"));
    let doc: Value = r.bearer_auth(&tok).send().unwrap().json().unwrap();
    assert_eq!(doc["versions"].as_array().unwrap().len(), 1, "{doc}");
}

#[test]
fn pub_packages_with_dart() {
    if images_here(&[DART_IMAGE]).is_empty() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "dartpkgs --format pub");
    let url = s.url("/dartpkgs/");
    let work = s.dir.path().join("dartwork");
    let package = |ver: &str, greeting: &str| {
        let pubspec = format!(
            "name: hello_pk\nversion: {ver}\n\
             description: A small test package for pkgpod, to see that dart pub publishes and gets it.\n\
             publish_to: {url}\nenvironment:\n  sdk: ^3.0.0\n"
        );
        let changes = format!("## {ver}\n\n- {greeting}\n");
        let lib = format!("String hello() => 'hello_pk {ver} {greeting}';\n");
        let files = [
            ("pubspec.yaml", pubspec.as_str()),
            ("LICENSE", "MIT License\n\nCopyright 2026 T\n"),
            ("README.md", "# hello_pk\n"),
            ("CHANGELOG.md", &changes),
            ("lib/hello_pk.dart", &lib),
        ];
        write_files(&work.join(format!("hello_pk-{ver}")), &files);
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
        let script = format!(
            "{}cd hello_pk-{ver} && dart pub publish --force",
            login(&url)
        );
        docker_sh_in(DART_IMAGE, Some(&work), &script)
    };
    let (ok, out) = publish("1.0.0");
    let done = out.contains("Successfully uploaded hello_pk version 1.0.0");
    assert!(ok && done, "{out}");
    s.cli(&["label", "set", "dartpkgs", "first"]).unwrap();
    succeeded(publish("1.1.0"));
    // A version is published once.
    std::fs::write(work.join("hello_pk-1.1.0/README.md"), "# changed\n").unwrap();
    let (ok, out) = publish("1.1.0");
    assert!(!ok && out.contains("already exists"), "{out}");

    // An app that depends on it: the newest, a label's, without a
    // retracted version.
    let app = |name: &str, hosted: &str| {
        let pubspec = format!(
            "name: {name}\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\n\
             dependencies:\n  hello_pk:\n    hosted: {hosted}\n    version: ^1.0.0\n"
        );
        let main = "import 'package:hello_pk/hello_pk.dart';\nvoid main() => print(hello());\n";
        let bin = format!("bin/{name}.dart");
        write_files(
            &work.join(name),
            &[("pubspec.yaml", &pubspec), (&bin, main)],
        );
        let script = format!(
            "{}cd {name} && rm -rf .dart_tool pubspec.lock && dart pub get >/dev/null && dart run",
            login(hosted)
        );
        docker_sh_in(DART_IMAGE, Some(&work), &script)
    };
    let (ok, out) = app("app_new", &url);
    assert!(ok && out.contains("hello_pk 1.1.0 second"), "{out}");
    let (ok, out) = app("app_label", &format!("{url}@first/"));
    assert!(ok && out.contains("hello_pk 1.0.0 first"), "{out}");
    let retract = [
        "op",
        "dartpkgs",
        "retract",
        "package=hello_pk",
        "version=1.1.0",
        "-y",
    ];
    s.cli(&retract).unwrap();
    let (ok, out) = app("app_retracted", &url);
    assert!(ok && out.contains("hello_pk 1.0.0 first"), "{out}");

    // Without a token: asked for one.
    let r = reqwest::blocking::get(s.url("/dartpkgs/api/packages/hello_pk")).unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let challenge = r.headers()["www-authenticate"].to_str().unwrap();
    assert!(challenge.starts_with("Bearer"), "{challenge}");
}
