// SPDX-License-Identifier: AGPL-3.0-only

//! Composer repositories, with composer.

use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::Value;

use crate::common::*;

const COMPOSER_IMAGE: &str = "composer:2";

#[test]
fn composer_packages_with_composer() {
    if images_here(&[COMPOSER_IMAGE]).is_empty() || !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "php", "-f", "composer"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "php", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let base = s.url("/php/");
    let host = format!("127.0.0.1:{}", s.serve_port);
    // Packages zipped as an archive of a tag is: one directory, composer.json in it.
    let work = s.dir.path().join("phpwork");
    std::fs::create_dir_all(&work).unwrap();
    let make = |version: &str| {
        let d = work.join(format!("hello-{version}"));
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::write(
            d.join("composer.json"),
            r#"{"name": "acme/hello", "description": "test", "license": "MIT",
                "autoload": {"psr-4": {"Acme\\Hello\\": "src/"}}}"#,
        )
        .unwrap();
        std::fs::write(
            d.join("src/Greeter.php"),
            format!("<?php\nnamespace Acme\\Hello;\nclass Greeter {{ public static function hi() {{ return 'acme/hello {version}'; }} }}\n"),
        )
        .unwrap();
        let zip = work.join(format!("hello-{version}.zip"));
        let o = Command::new("zip")
            .arg("-qr")
            .arg(&zip)
            .arg(format!("hello-{version}"))
            .current_dir(&work)
            .output()
            .unwrap();
        assert!(o.status.success());
        std::fs::read(zip).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let upload = |data: Vec<u8>, v: &str| {
        let r = c
            .put(s.url(&format!("/php/upload?version={v}")))
            .basic_auth("token", Some(&tok))
            .body(data)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, out) = upload(make("1.0.0"), "1.0.0");
    assert_eq!(st, 201, "{out}");
    s.cli(&["label", "php", "first"]).unwrap();
    let (st, out) = upload(make("1.1.0"), "1.1.0");
    assert_eq!(st, 201, "{out}");
    let (st, _) = upload(make("1.0.0-other"), "1.0.0");
    assert_eq!(st, 409, "a version is uploaded once");
    // A project that requires it, installed by composer.
    let project = |at: &str, constraint: &str| {
        format!(
            "set -e; export COMPOSER_HOME=/tmp/ch; mkdir -p /tmp/app && cd /tmp/app; \
             composer config -g secure-http false; composer config -g http-basic.{host} token {tok}; \
             printf '{{\"repositories\": [{{\"type\": \"composer\", \"url\": \"{base}{at}\"}}], \"require\": {{\"acme/hello\": \"{constraint}\"}}}}' > composer.json; \
             composer install -q --no-interaction; php -r 'require \"vendor/autoload.php\"; echo Acme\\Hello\\Greeter::hi(), PHP_EOL;'"
        )
    };
    let (ok, out) = docker_sh(COMPOSER_IMAGE, &project("", "^1.0"));
    assert!(ok && out.contains("acme/hello 1.1.0"), "{out}");
    let (ok, out) = docker_sh(COMPOSER_IMAGE, &project("@first/", "^1.0"));
    assert!(ok && out.contains("acme/hello 1.0.0"), "{out}");
    let (ok, _) = docker_sh(COMPOSER_IMAGE, &project("@first/", "1.1.0"));
    assert!(!ok, "the label has no 1.1.0");
}

/// composer: a tree that cannot be read answers 500, not an empty
/// repository (packages.json with no packages) or a package not there.
#[test]
fn composer_bug_unreadable_tree_is_a_500() {
    if !have("zip") {
        return;
    }
    let mut s = Server::start();
    s.cli(&["repo", "create", "php", "-f", "composer"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "php", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let d = s.dir.path().join("phpbroken/hello");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("composer.json"), r#"{"name": "acme/hello"}"#).unwrap();
    let zip = s.dir.path().join("phpbroken/hello.zip");
    let ok = Command::new("zip")
        .arg("-qr")
        .arg(&zip)
        .arg("hello")
        .current_dir(s.dir.path().join("phpbroken"))
        .status()
        .unwrap();
    assert!(ok.success());
    let c = reqwest::blocking::Client::new();
    let r = c
        .put(s.url("/php/upload?version=1.0.0"))
        .basic_auth("token", Some(&tok))
        .body(std::fs::read(&zip).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    // Its tree objects gone, and none kept in memory.
    sql(&s, "DELETE FROM objects");
    s.restart();
    for path in ["/php/packages.json", "/php/p2/acme/hello.json"] {
        let r = c
            .get(s.url(path))
            .basic_auth("token", Some(&tok))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 500, "{path}");
    }
}

#[test]
fn composer_one_version_however_spelt() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "php", "-f", "composer"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "php", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("phpspelt");
    let make = |text: &str| {
        let d = work.join(text).join("hello");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("composer.json"), r#"{"name": "acme/hello"}"#).unwrap();
        std::fs::write(d.join("x.php"), text).unwrap();
        let zip = work.join(format!("{text}.zip"));
        let ok = Command::new("zip")
            .arg("-qr")
            .arg(&zip)
            .arg("hello")
            .current_dir(work.join(text))
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::read(zip).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let upload = |data: Vec<u8>, v: &str| {
        let r = c
            .put(s.url(&format!("/php/upload?version={v}")))
            .basic_auth("token", Some(&tok))
            .body(data)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let one = make("one");
    let (st, out) = upload(one.clone(), "1.0.0");
    assert_eq!(st, 201, "{out}");
    // v1.0.0 is 1.0.0 to composer: the same zip is already there, another
    // is refused.
    let (st, out) = upload(one, "v1.0.0");
    assert!(st == 201 && out.contains("already there"), "{out}");
    let (st, out) = upload(make("two"), "v1.0.0");
    assert_eq!(st, 409, "{out}");
    let p2: Value = c
        .get(s.url("/php/p2/acme/hello.json"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let list = p2["packages"]["acme/hello"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{p2}");
    assert_eq!(list[0]["version"], "1.0.0", "{p2}");
    assert_eq!(
        s.json(&["repo", "packages", "php"])
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // So are a stability's spellings: b is beta, and beta.1 is beta1.
    let three = make("three");
    let (st, out) = upload(three.clone(), "1.0.0-beta1");
    assert_eq!(st, 201, "{out}");
    let (st, out) = upload(three, "1.0.0-b1");
    assert!(st == 201 && out.contains("already there"), "{out}");
    let (st, out) = upload(make("four"), "1.0.0-beta.1");
    assert_eq!(st, 409, "{out}");
    let p2: Value = c
        .get(s.url("/php/p2/acme/hello.json"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let list = p2["packages"]["acme/hello"].as_array().unwrap();
    let beta: Vec<_> = list
        .iter()
        .filter(|x| x["version_normalized"] == "1.0.0.0-beta1")
        .collect();
    assert!(list.len() == 2 && beta.len() == 1, "{p2}");
    assert_eq!(beta[0]["version"], "1.0.0-beta1", "{p2}");
}

/// composer's packages.json and a package's p2 documents are made for
/// each request: an ETag of what is sent, a 304 to an If-None-Match that
/// names it, asked for again each time.
#[test]
fn composer_index_etag_revalidates() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "php",
        "-f",
        "composer",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "php", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("phpetag");
    let d = work.join("hello");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("composer.json"), r#"{"name": "acme/hello"}"#).unwrap();
    let ok = Command::new("zip")
        .args(["-qr", "hello.zip", "hello"])
        .current_dir(&work)
        .status()
        .unwrap();
    assert!(ok.success());
    let c = reqwest::blocking::Client::new();
    let r = c
        .put(s.url("/php/upload?version=1.0.0"))
        .basic_auth("token", Some(&tok))
        .body(std::fs::read(work.join("hello.zip")).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let mut wrong = Vec::new();
    for path in ["/php/packages.json", "/php/p2/acme/hello.json"] {
        wrong.extend(index_etag_wrongs(&c, &s.url(path), "application/json"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
