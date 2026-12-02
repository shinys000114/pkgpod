// SPDX-License-Identifier: AGPL-3.0-only

//! Composer repositories, with composer.

use std::path::Path;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;
use crate::formats::{get_as, put_as, repo_token, write_files, zip_of};

const COMPOSER_IMAGE: &str = "composer:2";

/// A package zipped as an archive of a tag is: `files` in one directory
/// of `dir`, composer.json among them.
pub(crate) fn hello_zip(dir: &Path, files: &[(&str, &str)]) -> Vec<u8> {
    write_files(&dir.join("hello"), files);
    zip_of(dir, &["hello"])
}

/// acme/hello's composer.json, and nothing else.
pub(crate) const HELLO: (&str, &str) = ("composer.json", r#"{"name": "acme/hello"}"#);

#[test]
fn composer_packages_with_composer() {
    if images_here(&[COMPOSER_IMAGE]).is_empty() || !have("zip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "php -f composer");
    let base = s.url("/php/");
    let host = format!("127.0.0.1:{}", s.serve_port);
    let work = s.dir.path().join("phpwork");
    let make = |version: &str| {
        let greeter = format!(
            "<?php\nnamespace Acme\\Hello;\nclass Greeter {{ public static function hi() {{ return 'acme/hello {version}'; }} }}\n"
        );
        let json = r#"{"name": "acme/hello", "description": "test", "license": "MIT",
                "autoload": {"psr-4": {"Acme\\Hello\\": "src/"}}}"#;
        let files = [("composer.json", json), ("src/Greeter.php", &greeter)];
        hello_zip(&work.join(version), &files)
    };
    let upload = |v: &str, zip| put_as(&s, &format!("/php/upload?version={v}"), &tok, zip);
    let (st, out) = upload("1.0.0", make("1.0.0"));
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "php", "first"]).unwrap();
    let (st, out) = upload("1.1.0", make("1.1.0"));
    assert_eq!(st, 201, "{out}");
    let (st, _) = upload("1.0.0", make("1.0.0-other"));
    assert_eq!(st, 409, "a version is uploaded once");
    // A project that requires it, installed by composer.
    let project = |at: &str, constraint: &str| {
        let script = format!(
            "set -e; export COMPOSER_HOME=/tmp/ch; mkdir -p /tmp/app && cd /tmp/app; \
             composer config -g secure-http false; composer config -g http-basic.{host} token {tok}; \
             printf '{{\"repositories\": [{{\"type\": \"composer\", \"url\": \"{base}{at}\"}}], \"require\": {{\"acme/hello\": \"{constraint}\"}}}}' > composer.json; \
             composer install -q --no-interaction; php -r 'require \"vendor/autoload.php\"; echo Acme\\Hello\\Greeter::hi(), PHP_EOL;'"
        );
        docker_sh(COMPOSER_IMAGE, &script)
    };
    let (ok, out) = project("", "^1.0");
    assert!(ok && out.contains("acme/hello 1.1.0"), "{out}");
    let (ok, out) = project("@first/", "^1.0");
    assert!(ok && out.contains("acme/hello 1.0.0"), "{out}");
    let (ok, _) = project("@first/", "1.1.0");
    assert!(!ok, "the label has no 1.1.0");
}

/// A version is one however spelt: v1.0.0 is 1.0.0 to composer, and a
/// stability's spellings are one (b is beta, and beta.1 is beta1). The
/// same zip again is already there, another is refused.
#[test]
fn composer_one_version_however_spelt() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "php -f composer");
    let work = s.dir.path().join("phpspelt");
    let make = |text: &str| hello_zip(&work.join(text), &[HELLO, ("x.php", text)]);
    let upload = |v: &str, zip| put_as(&s, &format!("/php/upload?version={v}"), &tok, zip);
    let list = || {
        let (_, p2) = get_as(&s, "/php/p2/acme/hello.json", &tok);
        let p2: Value = serde_json::from_str(&p2).unwrap();
        (p2["packages"]["acme/hello"].as_array().unwrap().clone(), p2)
    };
    let one = make("one");
    let (st, out) = upload("1.0.0", one.clone());
    assert_eq!(st, 201, "{out}");
    let (st, out) = upload("v1.0.0", one);
    assert!(st == 201 && out.contains("already there"), "{out}");
    let (st, out) = upload("v1.0.0", make("two"));
    assert_eq!(st, 409, "{out}");
    let (versions, p2) = list();
    assert_eq!(versions.len(), 1, "{p2}");
    assert_eq!(versions[0]["version"], "1.0.0", "{p2}");
    let packages = s.json(&["repo", "packages", "php"]);
    assert_eq!(packages.as_array().unwrap().len(), 1, "{packages}");
    let three = make("three");
    let (st, out) = upload("1.0.0-beta1", three.clone());
    assert_eq!(st, 201, "{out}");
    let (st, out) = upload("1.0.0-b1", three);
    assert!(st == 201 && out.contains("already there"), "{out}");
    let (st, out) = upload("1.0.0-beta.1", make("four"));
    assert_eq!(st, 409, "{out}");
    let (versions, p2) = list();
    let beta: Vec<_> = versions
        .iter()
        .filter(|x| x["version_normalized"] == "1.0.0.0-beta1")
        .collect();
    assert!(versions.len() == 2 && beta.len() == 1, "{p2}");
    assert_eq!(beta[0]["version"], "1.0.0-beta1", "{p2}");
}
