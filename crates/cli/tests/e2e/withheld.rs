// SPDX-License-Identifier: AGPL-3.0-only

//! What a repository withholds, wherever it is still served: a
//! quarantined version's files in every version kept (labels, version
//! numbers, the console, share links) and the files served beside them;
//! a proxy's redacted files fetched again, and its SNAPSHOT files.

use pkgpod_deb::testutil::{build_deb, have};
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{main_key, repo, write_files, zip_of};

/// An anonymous GET of `path` at the serving listener.
fn anon(s: &Server, path: &str) -> Reply {
    send_as(Method::GET, &s.url(path), Who::Anon, "")
}

/// A files proxy never streams a redacted file again: evicted from its
/// cache, the file fetched anew is taken whole and checked before it is
/// answered (410). A file not redacted is served as before.
#[test]
fn redacted_file_of_a_proxy_stays_refused_once_evicted() {
    let (port, asked) = stub_upstream_log(vec![
        ("/a.txt".into(), b"hello upstream\n".to_vec()),
        ("/b.txt".into(), b"acme upstream\n".to_vec()),
    ]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create fp -f files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    assert_eq!(anon(&s, "/fp/a.txt").status, 200);
    cli_ok(&s, "redact fp a.txt --reason leaked");
    cli_ok(&s, "cache fp evict a.txt");
    assert!(!s.cli(&["cache", "fp"]).unwrap().contains("a.txt"));
    let before = asked.lock().unwrap().len();
    let r = anon(&s, "/fp/a.txt");
    assert_eq!(r.status, 410, "{}", r.body);
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some("redacted: leaked"));
    assert_eq!(r.body.trim(), "redacted: leaked");
    // It was asked of the upstream again, and refused once here.
    assert!(
        asked.lock().unwrap()[before..]
            .iter()
            .any(|p| p == "/a.txt")
    );
    let r = anon(&s, "/fp/b.txt");
    assert_eq!((r.status, r.body.as_str()), (200, "acme upstream\n"));
    cli_ok(&s, "unredact fp a.txt");
    let r = anon(&s, "/fp/a.txt");
    assert_eq!((r.status, r.body.as_str()), (200, "hello upstream\n"));
}

/// A Maven SNAPSHOT quarantined on a proxy: its files are refused (403,
/// saying why), its upstream not asked for them, as a release's are.
#[test]
fn maven_snapshot_quarantined_on_a_proxy() {
    let dir = "/org/acme/hello/1.1.0-SNAPSHOT";
    let jar = format!("{dir}/hello-1.1.0-20261124.055710-2.jar");
    let (port, asked) = stub_upstream_log(vec![
        (jar.clone(), b"hello snapshot".to_vec()),
        (format!("{jar}.sha1"), b"0".repeat(40)),
    ]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create mp -f maven -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    cli_ok(
        &s,
        "state mp org.acme:hello@1.1.0-SNAPSHOT quarantined --reason bad",
    );
    for p in [jar.clone(), format!("{jar}.sha1")] {
        let r = anon(&s, &format!("/mp{p}"));
        assert_eq!(r.status, 403, "{p}: {}", r.body);
        assert_eq!(
            r.h("x-pkgpod-why").as_deref(),
            Some("org.acme:hello 1.1.0-SNAPSHOT is quarantined: bad"),
            "{p}"
        );
    }
    assert!(
        !asked.lock().unwrap().iter().any(|p| p.contains("SNAPSHOT")),
        "{:?}",
        asked.lock().unwrap()
    );
    cli_ok(&s, "state mp org.acme:hello@1.1.0-SNAPSHOT available");
    let r = anon(&s, &format!("/mp{jar}"));
    assert_eq!((r.status, r.body.as_str()), (200, "hello snapshot"));
}

/// Browse says a link to a withheld file as it says the file: its state
/// in place of Download and Share…, a look for its admins alone; the
/// console's download by the link is refused as the file's is. A link
/// to a file served keeps its Download and Share….
#[test]
fn console_browse_link_rows_say_withheld_files() {
    let s = Server::start();
    s.mkrepo("b -f files -s visibility=public");
    upload_text(&s, "b", "conf/a.txt", "hello key\n");
    upload_text(&s, "b", "conf/b.txt", "acme\n");
    for (path, to) in [
        ("conf/key.txt", "conf/a.txt"),
        ("conf/ok.txt", "conf/b.txt"),
    ] {
        let (path, to) = (format!("path={path}"), format!("to={to}"));
        s.cli(&["op", "b", "link", &path, &to, "-y"]).unwrap();
    }
    cli_ok(&s, "redact b conf/a.txt --reason leaked");
    s.add_user("w", &[("b", "write")]);
    let lead = Console::admin(&s, "lead");
    let writer = Console::login(&s, "w", "w-password");
    // A link's row, by the file it leads to.
    let row = |tree: &str, to: &str| -> String {
        let at = tree
            .find(&format!("title=\"a link to {to}\""))
            .unwrap_or_else(|| panic!("{to}: {tree}"));
        let end = tree[at..].find("</tr>").unwrap();
        tree[at..at + end].to_string()
    };
    let look = format!(
        "/api/v1/repos/b/redactions/{}/file",
        pkgpod_deb::hash::hash_bytes(b"hello key\n").sha256
    );
    let tree = lead.text("/r/b/tree?path=conf");
    let key = row(&tree, "conf/a.txt");
    for want in [
        "<span class=\"state bad\">Redacted</span>",
        "Answers 410: redacted: leaked",
        &format!("href=\"{look}\""),
    ] {
        assert!(key.contains(want), "{want}: {key}");
    }
    assert!(
        !key.contains("Download</a>") && !key.contains("Share…"),
        "{key}"
    );
    let ok = row(&tree, "conf/b.txt");
    assert!(ok.contains("Download</a>") && ok.contains("Share…"), "{ok}");
    assert!(!ok.contains("state bad"), "{ok}");
    let key = row(&writer.text("/r/b/tree?path=conf"), "conf/a.txt");
    assert!(key.contains("Redacted") && !key.contains(&look), "{key}");
    assert!(
        !key.contains("Download</a>") && !key.contains("Share…"),
        "{key}"
    );
    // The download by the link: refused, as the file's own is.
    for p in ["conf/key.txt", "conf/a.txt"] {
        let r = lead.get(&format!("/r/b/file?path={p}")).send().unwrap();
        assert_eq!(r.status().as_u16(), 410, "{p}");
    }
    let r = lead.get("/r/b/file?path=conf/ok.txt").send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "acme\n");
}

/// The Filename of package `name` `version` in Packages text `p`.
fn pool_file(p: &str, name: &str, version: &str) -> String {
    let stanza = p
        .split("\n\n")
        .find(|s| {
            s.contains(&format!("Package: {name}\n"))
                && s.contains(&format!("Version: {version}\n"))
        })
        .unwrap_or_else(|| panic!("{name} {version}: {p}"));
    let line = stanza
        .lines()
        .find(|l| l.starts_with("Filename: "))
        .unwrap();
    line["Filename: ".len()..].to_string()
}

/// A quarantined version is refused wherever a version kept still
/// serves it, not only where the current one lists it: deb hello 1.0,
/// gone from the current version by cleanup and kept by label prod, is
/// refused (403, saying why) at @prod/ and @<n>/, by the console's
/// download, by a share link to it and by an export of that version;
/// available again, it is served there again.
#[test]
fn quarantined_version_refused_in_every_kept_version() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "ppa -s visibility=public");
    let dist = [
        "op",
        "ppa",
        "dist-set",
        "name=noble",
        "components=main",
        "-y",
    ];
    s.cli(&dist).unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    for v in ["1.0", "2.0"] {
        let d = build_deb(&debs, "hello", v, "all", "xz", "");
        s.cli(&["upload", "ppa", d.to_str().unwrap()]).unwrap();
    }
    cli_ok(&s, "label ppa prod");
    let prod = s.json(&["versions", "ppa"])[0]["seq"].as_i64().unwrap();
    s.cli(&["repo", "set", "ppa", "cleanup_keep_last=1"])
        .unwrap();
    s.json(&["cleanup", "ppa", "-y"]);
    let packages = |at: &str| {
        anon(
            &s,
            &format!("/ppa/{at}dists/noble/main/binary-all/Packages"),
        )
        .body
    };
    assert!(!packages("").contains("Version: 1.0\n"), "{}", packages(""));
    let file = pool_file(&packages("@prod/"), "hello", "1.0");
    let addresses = [format!("/ppa/@prod/{file}"), format!("/ppa/@{prod}/{file}")];
    for p in &addresses {
        assert_eq!(anon(&s, p).status, 200, "{p}");
    }
    let url = s
        .cli(&["share", "create", "ppa", &format!("@{prod}/{file}")])
        .unwrap()
        .trim()
        .to_string();

    cli_ok(&s, "state ppa hello@1.0 quarantined --reason bad");
    let why = "hello 1.0 is quarantined: bad";
    for p in &addresses {
        let r = anon(&s, p);
        assert_eq!(r.status, 403, "{p}: {}", r.body);
        assert_eq!(r.h("x-pkgpod-why").as_deref(), Some(why), "{p}");
    }
    let two = pool_file(&packages(""), "hello", "2.0");
    assert_eq!(anon(&s, &format!("/ppa/{two}")).status, 200);
    let lead = Console::admin(&s, "lead");
    let download = format!("/r/ppa/file?path={file}&served=1&version=prod");
    let r = lead.get(&download).send().unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let r = send_as(Method::GET, &url, Who::Anon, "");
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some(why));
    let tar = s.dir.path().join("prod.tar");
    let e = s
        .cli(&["export", "ppa@prod", "-o", tar.to_str().unwrap()])
        .unwrap_err();
    assert!(e.contains(&format!("which is not served ({why})")), "{e}");

    cli_ok(&s, "state ppa hello@1.0 available");
    for p in &addresses {
        assert_eq!(anon(&s, p).status, 200, "{p}");
    }
    assert_eq!(lead.get(&download).send().unwrap().status().as_u16(), 200);
}

/// The files served beside a quarantined version's file are refused
/// with it (403), in a hosted repository: a wheel's core metadata
/// (`.metadata`, PEP 658).
#[test]
fn quarantined_wheel_takes_its_metadata() {
    if !have("python3") {
        return;
    }
    let s = Server::start();
    repo(&s, "ph -f pypi -s visibility=public");
    let dir = s.dir.path().join("dists");
    std::fs::create_dir_all(&dir).unwrap();
    let w = make_dist(&dir, "hello", "1.0", "wheel", "", 0);
    s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
    let name = w.file_name().unwrap().to_str().unwrap();
    let whl = format!("/ph/files/hello/{name}");
    let meta = format!("{whl}.metadata");
    assert_eq!(anon(&s, &meta).status, 200);
    cli_ok(&s, "state ph hello@1.0 quarantined --reason bad");
    for p in [&whl, &meta] {
        let r = anon(&s, p);
        assert_eq!(r.status, 403, "{p}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap_or_default();
        assert_eq!(why, "hello 1.0 is quarantined: bad", "{p}");
    }
    cli_ok(&s, "state ph hello@1.0 available");
    assert_eq!(anon(&s, &meta).status, 200);
}

/// A quarantined NuGet version's nuspec, served beside its package by
/// the flat container, is refused with it (403).
#[test]
fn quarantined_nuget_version_takes_its_nuspec() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    repo(&s, "ng -f nuget -s visibility=public");
    let dir = s.dir.path().join("pk");
    let nuspec = "<?xml version=\"1.0\"?><package><metadata><id>Hello.Pk</id>\
                  <version>1.0.0</version><authors>t</authors><description>hello</description>\
                  </metadata></package>";
    write_files(
        &dir,
        &[("Hello.Pk.nuspec", nuspec), ("readme.txt", "hello")],
    );
    let pkg = s.dir.path().join("hello.pk.1.0.0.nupkg");
    std::fs::write(&pkg, zip_of(&dir, &["."])).unwrap();
    s.cli(&["upload", "ng", pkg.to_str().unwrap()]).unwrap();
    let at = "/ng/v3-flatcontainer/hello.pk/1.0.0/hello.pk.1.0.0";
    for p in [format!("{at}.nupkg"), format!("{at}.nuspec")] {
        assert_eq!(anon(&s, &p).status, 200, "{p}");
    }
    cli_ok(&s, "state ng Hello.Pk@1.0.0 quarantined --reason bad");
    for p in [format!("{at}.nupkg"), format!("{at}.nuspec")] {
        let r = anon(&s, &p);
        assert_eq!(r.status, 403, "{p}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap_or_default();
        assert_eq!(why, "Hello.Pk 1.0.0 is quarantined: bad", "{p}");
    }
}

/// A quarantined source package's tarballs are refused with its .dsc
/// (403); an orig tarball that a revision not quarantined shares is
/// served still, and refused once that one is quarantined too.
#[test]
fn quarantined_source_package_takes_its_tarballs() {
    if !have("gpg") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "src -s visibility=public");
    let dist = [
        "op",
        "src",
        "dist-set",
        "name=noble",
        "components=main",
        "-y",
    ];
    s.cli(&dist).unwrap();
    let root = s.dir.path().join("work");
    let orig: &[u8] = b"upstream source, version 1.0\n";
    for rev in ["1", "2"] {
        let debian = format!("hello_1.0-{rev}.debian.tar.xz");
        let packaging = format!("packaging, revision {rev}\n");
        let parts = [
            ("hello_1.0.orig.tar.gz", orig),
            (debian.as_str(), packaging.as_bytes()),
        ];
        let dsc = write_source(&root.join(rev), &format!("1.0-{rev}"), &parts);
        s.cli(&["upload", "src", dsc.to_str().unwrap()]).unwrap();
    }
    let pool = |f: &str| anon(&s, &format!("/src/pool/main/h/hello/{f}"));
    let files = [
        "hello_1.0-1.dsc",
        "hello_1.0-1.debian.tar.xz",
        "hello_1.0.orig.tar.gz",
    ];
    for f in files {
        assert_eq!(pool(f).status, 200, "{f}");
    }
    cli_ok(&s, "state src hello@1.0-1 quarantined --reason bad");
    for (f, want) in [(files[0], 403), (files[1], 403), (files[2], 200)] {
        let r = pool(f);
        assert_eq!(r.status, want, "{f}: {}", r.body);
    }
    let r = pool(files[1]);
    let why = r.h("x-pkgpod-why").unwrap_or_default();
    assert_eq!(why, "hello 1.0-1 is quarantined: bad");
    assert_eq!(pool("hello_1.0-2.debian.tar.xz").status, 200);
    cli_ok(&s, "state src hello@1.0-2 quarantined --reason bad");
    assert_eq!(pool(files[2]).status, 403);
}

/// A quarantined Maven version's jar is refused with its pom (403): the
/// catalog lists the pom alone, the jar is a file of its version.
#[test]
fn quarantined_maven_version_takes_its_jar() {
    let s = Server::start();
    cli_ok(&s, "repo create mh -f maven -s visibility=public");
    let pw = admin_password(&s);
    let dir = "org/acme/hello/1.0.0";
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
               <artifactId>hello</artifactId><version>1.0.0</version></project>";
    for (file, body) in [("hello-1.0.0.pom", pom), ("hello-1.0.0.jar", "hello jar")] {
        let url = s.url(&format!("/mh/{dir}/{file}"));
        let r = send_as(Method::PUT, &url, Who::Pw("admin", &pw), body);
        assert_eq!(r.status, 201, "{file}");
    }
    let jar = format!("/mh/{dir}/hello-1.0.0.jar");
    assert_eq!(anon(&s, &jar).status, 200);
    cli_ok(&s, "state mh org.acme:hello@1.0.0 quarantined --reason bad");
    for f in ["hello-1.0.0.pom", "hello-1.0.0.jar"] {
        let r = anon(&s, &format!("/mh/{dir}/{f}"));
        assert_eq!(r.status, 403, "{f}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap_or_default();
        assert_eq!(why, "org.acme:hello 1.0.0 is quarantined: bad", "{f}");
    }
}

/// npm's publish of `name` `version` to `repo` with token `w`.
fn npm_publish(s: &Server, w: &str, repo: &str, name: &str, version: &str) {
    let tgz = format!("{name} {version}").into_bytes();
    let doc = json!({
        "name": name,
        "versions": {version: {"name": name, "version": version}},
        "dist-tags": {"latest": version},
        "_attachments": {format!("{name}-{version}.tgz"): {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/{repo}/{name}")))
        .bearer_auth(w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{name}: {}", r.text().unwrap());
}

/// npm's labelled address serves a version a label keeps, gone from the
/// current one by cleanup: quarantined, it is refused there (403, why
/// in npm's JSON error).
#[test]
fn quarantined_npm_version_refused_at_its_label() {
    let s = Server::start();
    cli_ok(&s, "repo create js -f npm -s visibility=public");
    let w = cli_token(&s, "w --repos js --write");
    npm_publish(&s, &w, "js", "hello", "1.0.0");
    cli_ok(&s, "label js prod");
    npm_publish(&s, &w, "js", "hello", "2.0.0");
    s.cli(&["repo", "set", "js", "cleanup_keep_last=1"])
        .unwrap();
    s.json(&["cleanup", "js", "-y"]);
    let tgz = "/js/-/label/prod/hello/-/hello-1.0.0.tgz";
    assert_eq!(anon(&s, "/js/hello/-/hello-1.0.0.tgz").status, 404);
    assert_eq!(anon(&s, tgz).status, 200);
    cli_ok(&s, "state js hello@1.0.0 quarantined --reason bad");
    let r = anon(&s, tgz);
    assert_eq!(r.status, 403, "{}", r.body);
    let said: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(said, json!({"error": "hello 1.0.0 is quarantined: bad"}));
    assert_eq!(anon(&s, "/js/hello/-/hello-2.0.0.tgz").status, 200);
}
