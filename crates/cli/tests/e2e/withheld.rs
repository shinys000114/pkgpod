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
            "repo create fp --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    assert_eq!(anon(&s, "/fp/a.txt").status, 200);
    cli_ok(&s, "redaction create fp a.txt --reason leaked");
    cli_ok(&s, "cache evict fp a.txt -y");
    assert!(!s.cli(&["cache", "list", "fp"]).unwrap().contains("a.txt"));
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
    cli_ok(&s, "redaction delete fp a.txt -y");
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
            "repo create mp --format maven -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    cli_ok(
        &s,
        "state set mp org.acme:hello@1.1.0-SNAPSHOT quarantined --reason bad",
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
    cli_ok(&s, "state set mp org.acme:hello@1.1.0-SNAPSHOT available");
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
    s.mkrepo("b --format files -s visibility=public");
    upload_text(&s, "b", "conf/a.txt", "hello key\n");
    upload_text(&s, "b", "conf/b.txt", "acme\n");
    for (path, to) in [
        ("conf/key.txt", "conf/a.txt"),
        ("conf/ok.txt", "conf/b.txt"),
    ] {
        let (path, to) = (format!("path={path}"), format!("to={to}"));
        s.cli(&["op", "b", "link", &path, &to, "-y"]).unwrap();
    }
    cli_ok(&s, "redaction create b conf/a.txt --reason leaked");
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
    cli_ok(&s, "label set ppa prod");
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

    cli_ok(&s, "state set ppa hello@1.0 quarantined --reason bad");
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

    cli_ok(&s, "state set ppa hello@1.0 available");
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
    repo(&s, "ph --format pypi -s visibility=public");
    let dir = s.dir.path().join("dists");
    std::fs::create_dir_all(&dir).unwrap();
    let w = make_dist(&dir, "hello", "1.0", "wheel", "", 0);
    s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
    let name = w.file_name().unwrap().to_str().unwrap();
    let whl = format!("/ph/files/hello/{name}");
    let meta = format!("{whl}.metadata");
    assert_eq!(anon(&s, &meta).status, 200);
    cli_ok(&s, "state set ph hello@1.0 quarantined --reason bad");
    for p in [&whl, &meta] {
        let r = anon(&s, p);
        assert_eq!(r.status, 403, "{p}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap_or_default();
        assert_eq!(why, "hello 1.0 is quarantined: bad", "{p}");
    }
    cli_ok(&s, "state set ph hello@1.0 available");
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
    repo(&s, "ng --format nuget -s visibility=public");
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
    cli_ok(&s, "state set ng Hello.Pk@1.0.0 quarantined --reason bad");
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
    cli_ok(&s, "state set src hello@1.0-1 quarantined --reason bad");
    for (f, want) in [(files[0], 403), (files[1], 403), (files[2], 200)] {
        let r = pool(f);
        assert_eq!(r.status, want, "{f}: {}", r.body);
    }
    let r = pool(files[1]);
    let why = r.h("x-pkgpod-why").unwrap_or_default();
    assert_eq!(why, "hello 1.0-1 is quarantined: bad");
    assert_eq!(pool("hello_1.0-2.debian.tar.xz").status, 200);
    cli_ok(&s, "state set src hello@1.0-2 quarantined --reason bad");
    assert_eq!(pool(files[2]).status, 403);
}

/// A quarantined Maven version's jar is refused with its pom (403): the
/// catalog lists the pom alone, the jar is a file of its version.
#[test]
fn quarantined_maven_version_takes_its_jar() {
    let s = Server::start();
    cli_ok(&s, "repo create mh --format maven -s visibility=public");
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
    cli_ok(
        &s,
        "state set mh org.acme:hello@1.0.0 quarantined --reason bad",
    );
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
    cli_ok(&s, "repo create js --format npm -s visibility=public");
    let w = cli_token(&s, "w --repos js --write");
    npm_publish(&s, &w, "js", "hello", "1.0.0");
    cli_ok(&s, "label set js prod");
    npm_publish(&s, &w, "js", "hello", "2.0.0");
    s.cli(&["repo", "set", "js", "cleanup_keep_last=1"])
        .unwrap();
    s.json(&["cleanup", "js", "-y"]);
    let tgz = "/js/-/label/prod/hello/-/hello-1.0.0.tgz";
    assert_eq!(anon(&s, "/js/hello/-/hello-1.0.0.tgz").status, 404);
    assert_eq!(anon(&s, tgz).status, 200);
    cli_ok(&s, "state set js hello@1.0.0 quarantined --reason bad");
    let r = anon(&s, tgz);
    assert_eq!(r.status, 403, "{}", r.body);
    let said: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(said, json!({"error": "hello 1.0.0 is quarantined: bad"}));
    assert_eq!(anon(&s, "/js/hello/-/hello-2.0.0.tgz").status, 200);
}

/// A label is a snapshot: a Maven repository's labelled view, made as
/// its version was published, lists a version quarantined after the
/// label was set (its metadata as it was then, where the current one
/// leaves it out), but that version's jar is refused there (403) as at
/// the current address.
#[test]
fn quarantined_maven_version_listed_but_refused_at_an_older_label() {
    let s = Server::start();
    cli_ok(&s, "repo create mh --format maven -s visibility=public");
    let pw = admin_password(&s);
    for v in ["1.0.0", "2.0.0"] {
        let pom = hello_pom(v);
        let jar = format!("jar {v}");
        for (file, body) in [("pom", &pom), ("jar", &jar)] {
            let url = s.url(&format!("/mh/org/acme/hello/{v}/hello-{v}.{file}"));
            let r = send_as(Method::PUT, &url, Who::Pw("admin", &pw), body);
            assert_eq!(r.status, 201, "{v} {file}: {}", r.body);
        }
    }
    cli_ok(&s, "label set mh rel");
    cli_ok(
        &s,
        "state set mh org.acme:hello@1.0.0 quarantined --reason bad",
    );
    let meta = "org/acme/hello/maven-metadata.xml";
    let listed = |at: &str| {
        let r = anon(&s, at);
        assert_eq!(r.status, 200, "{at}: {}", r.body);
        r.body.contains("<version>1.0.0</version>")
    };
    assert!(listed(&format!("/mh/@rel/{meta}")));
    assert!(!listed(&format!("/mh/{meta}")));
    let jar = "org/acme/hello/1.0.0/hello-1.0.0.jar";
    for at in [format!("/mh/@rel/{jar}"), format!("/mh/{jar}")] {
        let r = anon(&s, &at);
        assert_eq!(r.status, 403, "{at}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap_or_default();
        assert_eq!(why, "org.acme:hello 1.0.0 is quarantined: bad", "{at}");
    }
    let two = "/mh/@rel/org/acme/hello/2.0.0/hello-2.0.0.jar";
    assert_eq!(anon(&s, two).status, 200);
}

// Lane w (P9f): the files made beside a withheld file go with it; a
// files proxy's HEAD; NuGet's search; what is withheld, read again.

/// A Maven pom with coordinates org.acme:hello `version`.
fn hello_pom(version: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
         <artifactId>hello</artifactId><version>{version}</version></project>"
    )
}

/// A Maven file's checksums (made here) and its signature (uploaded
/// beside it) go with the file: refused with a quarantined version's
/// files (403, the signature's checksums too), and with a redacted file
/// (410, the signature's checksums too), each saying why; served again
/// with it.
#[test]
fn maven_checksums_and_signature_go_with_their_file() {
    let s = Server::start();
    cli_ok(&s, "repo create mh --format maven -s visibility=public");
    let pw = admin_password(&s);
    let dir = "org/acme/hello/1.0.0";
    let pom = hello_pom("1.0.0");
    for (file, body) in [
        ("hello-1.0.0.pom", pom.as_str()),
        ("hello-1.0.0.jar", "hello jar"),
        ("hello-1.0.0.jar.asc", "hello signature"),
    ] {
        let url = s.url(&format!("/mh/{dir}/{file}"));
        let r = send_as(Method::PUT, &url, Who::Pw("admin", &pw), body);
        assert_eq!(r.status, 201, "{file}: {}", r.body);
    }
    let at = |f: &str| format!("/mh/{dir}/{f}");
    let sums = ["md5", "sha1", "sha256", "sha512"];
    let of = |file: &str| -> Vec<String> { sums.iter().map(|x| format!("{file}.{x}")).collect() };
    // The jar, its checksums and its signature; the signature's
    // checksums; the pom's.
    let mut jar = vec!["hello-1.0.0.jar".to_string(), "hello-1.0.0.jar.asc".into()];
    jar.extend(of("hello-1.0.0.jar"));
    let (asc, pom) = (of("hello-1.0.0.jar.asc"), of("hello-1.0.0.pom"));
    for f in jar.iter().chain(&asc).chain(&pom) {
        assert_eq!(anon(&s, &at(f)).status, 200, "{f}");
    }
    cli_ok(
        &s,
        "state set mh org.acme:hello@1.0.0 quarantined --reason bad",
    );
    for f in jar.iter().chain(&asc).chain(&pom) {
        let r = anon(&s, &at(f));
        assert_eq!(r.status, 403, "{f}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap_or_default();
        assert_eq!(why, "org.acme:hello 1.0.0 is quarantined: bad", "{f}");
    }
    cli_ok(&s, "state set mh org.acme:hello@1.0.0 available");
    cli_ok(
        &s,
        &format!("redaction create mh {dir}/hello-1.0.0.jar --reason leaked"),
    );
    for f in jar.iter().chain(&asc) {
        let r = anon(&s, &at(f));
        assert_eq!(r.status, 410, "{f}: {}", r.body);
        let why = r.h("x-pkgpod-why");
        assert_eq!(why.as_deref(), Some("redacted: leaked"), "{f}");
    }
    for f in &pom {
        assert_eq!(anon(&s, &at(f)).status, 200, "{f}");
    }
    cli_ok(&s, &format!("redaction delete mh {dir}/hello-1.0.0.jar -y"));
    for f in jar.iter().chain(&asc) {
        assert_eq!(anon(&s, &at(f)).status, 200, "{f}");
    }
}

/// A file redacted on its own stays redacted when a file it is served
/// beside is served again: a Maven jar's signature redacted first (its
/// checksums with it), then the jar; or redacted with the jar, then on
/// its own. Unredacting the jar serves it and its checksums again, not
/// the signature or the signature's checksums, until the signature is
/// unredacted itself.
#[test]
fn unredact_keeps_a_file_redacted_on_its_own() {
    let s = Server::start();
    cli_ok(&s, "repo create mh --format maven -s visibility=public");
    let pw = admin_password(&s);
    let dir = "org/acme/hello/1.0.0";
    let pom = hello_pom("1.0.0");
    for (file, body) in [
        ("hello-1.0.0.pom", pom.as_str()),
        ("hello-1.0.0.jar", "hello jar"),
        ("hello-1.0.0.jar.asc", "hello signature"),
    ] {
        let url = s.url(&format!("/mh/{dir}/{file}"));
        let r = send_as(Method::PUT, &url, Who::Pw("admin", &pw), body);
        assert_eq!(r.status, 201, "{file}: {}", r.body);
    }
    let with_sums = |file: &str| -> Vec<String> {
        let mut v = vec![file.to_string()];
        v.extend(["md5", "sha1", "sha256", "sha512"].map(|x| format!("{file}.{x}")));
        v
    };
    let (jar, asc) = (
        with_sums("hello-1.0.0.jar"),
        with_sums("hello-1.0.0.jar.asc"),
    );
    // Each file's answer, and why where it is refused.
    let answers = |files: &[String]| -> Vec<(u16, Option<String>)> {
        files
            .iter()
            .map(|f| {
                let r = anon(&s, &format!("/mh/{dir}/{f}"));
                (r.status, r.h("x-pkgpod-why"))
            })
            .collect()
    };
    let served = vec![(200, None); 5];
    let gone = |why: &str| vec![(410, Some(format!("redacted: {why}"))); 5];
    let redact = |file: &str, why: &str| {
        cli_ok(
            &s,
            &format!("redaction create mh {dir}/{file} --reason {why}"),
        );
    };
    // The signature on its own, then the jar.
    redact("hello-1.0.0.jar.asc", "forged");
    redact("hello-1.0.0.jar", "leaked");
    assert_eq!(
        (answers(&jar), answers(&asc)),
        (gone("leaked"), gone("forged"))
    );
    cli_ok(&s, &format!("redaction delete mh {dir}/hello-1.0.0.jar -y"));
    assert_eq!(
        (answers(&jar), answers(&asc)),
        (served.clone(), gone("forged"))
    );
    cli_ok(
        &s,
        &format!("redaction delete mh {dir}/hello-1.0.0.jar.asc -y"),
    );
    assert_eq!(answers(&asc), served);
    // With the jar, then on its own: its own from then, its checksums
    // kept with it.
    redact("hello-1.0.0.jar", "leaked");
    assert_eq!(answers(&asc), gone("leaked"));
    redact("hello-1.0.0.jar.asc", "forged");
    cli_ok(&s, &format!("redaction delete mh {dir}/hello-1.0.0.jar -y"));
    assert_eq!(answers(&jar), served);
    let mut kept = gone("leaked");
    kept[0] = (410, Some("redacted: forged".into()));
    assert_eq!(answers(&asc), kept);
    cli_ok(
        &s,
        &format!("redaction delete mh {dir}/hello-1.0.0.jar.asc -y"),
    );
    assert_eq!(answers(&asc), served);
}

/// A quarantined Terraform provider version's sums and their signature,
/// made here beside its packages, are refused with them (403), and
/// served again once it is available.
#[test]
fn quarantined_terraform_provider_takes_its_sums() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    repo(&s, "tf --format terraform -s visibility=public");
    let dir = s.dir.path().join("provider");
    write_files(&dir, &[("terraform-provider-hello", "#!/bin/sh\n")]);
    let zip = zip_of(&dir, &["terraform-provider-hello"]);
    let pw = admin_password(&s);
    let file = "terraform-provider-hello_1.0.0_linux_amd64.zip";
    let up = s.url(&format!("/tf/upload/{file}?namespace=team"));
    let r = send_as(Method::PUT, &up, Who::Pw("admin", &pw), zip);
    assert_eq!(r.status, 201, "{}", r.body);
    let at = |f: &str| format!("/tf/providers/team/hello/1.0.0/{f}");
    let files = [file, "SHA256SUMS", "SHA256SUMS.sig"];
    for f in files {
        assert_eq!(anon(&s, &at(f)).status, 200, "{f}");
    }
    cli_ok(&s, "state set tf team/hello@1.0.0 quarantined --reason bad");
    for f in files {
        let r = anon(&s, &at(f));
        assert_eq!(r.status, 403, "{f}: {}", r.body);
        let why = r.h("x-pkgpod-why").unwrap_or_default();
        assert_eq!(why, "team/hello 1.0.0 is quarantined: bad", "{f}");
    }
    cli_ok(&s, "state set tf team/hello@1.0.0 available");
    for f in files {
        assert_eq!(anon(&s, &at(f)).status, 200, "{f}");
    }
}

/// A files proxy's HEAD of a file it does not keep, where the proxy
/// redacts a file, answers what its GET would: a redacted file evicted
/// is refused (410, saying why), never 200; one not redacted is 200,
/// with its length.
#[test]
fn files_proxy_head_of_a_redacted_file_not_kept() {
    let (port, _) = stub_upstream_log(vec![
        ("/a.txt".into(), b"hello upstream\n".to_vec()),
        ("/b.txt".into(), b"acme upstream\n".to_vec()),
    ]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create fp --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
        ),
    );
    assert_eq!(anon(&s, "/fp/a.txt").status, 200);
    cli_ok(&s, "redaction create fp a.txt --reason leaked");
    cli_ok(&s, "cache evict fp a.txt -y");
    let head = |p: &str| send_as(Method::HEAD, &s.url(p), Who::Anon, "");
    let r = head("/fp/a.txt");
    assert_eq!(r.status, 410, "{:?}", r.headers);
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some("redacted: leaked"));
    let r = head("/fp/b.txt");
    assert_eq!(r.status, 200, "{:?}", r.headers);
    assert_eq!(r.h("content-length").as_deref(), Some("14"));
    assert_eq!(anon(&s, "/fp/a.txt").status, 410);
}

/// NuGet's search lists no version hidden or quarantined: a package's
/// newest version left is the one it shows, and a package with none
/// left is not listed.
#[test]
fn nuget_search_leaves_out_hidden_versions() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    repo(&s, "ng --format nuget -s visibility=public");
    for v in ["1.0.0", "1.1.0"] {
        let dir = s.dir.path().join(format!("pk-{v}"));
        let nuspec = format!(
            "<?xml version=\"1.0\"?><package><metadata><id>Hello.Pk</id>\
             <version>{v}</version><authors>t</authors><description>hello</description>\
             </metadata></package>"
        );
        write_files(&dir, &[("Hello.Pk.nuspec", &nuspec)]);
        let pkg = s.dir.path().join(format!("hello.pk.{v}.nupkg"));
        std::fs::write(&pkg, zip_of(&dir, &["."])).unwrap();
        s.cli(&["upload", "ng", pkg.to_str().unwrap()]).unwrap();
    }
    let search = || -> Value { serde_json::from_str(&anon(&s, "/ng/query?q=hello").body).unwrap() };
    let listed = |v: &Value| -> (String, Vec<String>) {
        let d = &v["data"][0];
        let vs = d["versions"].as_array().unwrap();
        let vs = vs
            .iter()
            .map(|x| x["version"].as_str().unwrap().to_string());
        (d["version"].as_str().unwrap().to_string(), vs.collect())
    };
    let all = search();
    assert_eq!(
        listed(&all),
        ("1.1.0".into(), vec!["1.0.0".into(), "1.1.0".into()])
    );
    cli_ok(&s, "state set ng Hello.Pk@1.1.0 hidden --reason old");
    assert_eq!(listed(&search()), ("1.0.0".into(), vec!["1.0.0".into()]));
    cli_ok(&s, "state set ng Hello.Pk@1.0.0 quarantined --reason bad");
    let none = search();
    assert_eq!((&none["totalHits"], &none["data"]), (&json!(0), &json!([])));
}

/// What a hosted repository withholds is read again as it changes: a
/// state set is seen by the next request, and so is a version that
/// retention lets go. An orig tarball two revisions of a source package
/// share is served while the one not quarantined has it in any version
/// kept, and refused once none does.
#[test]
fn withheld_follows_states_and_versions_kept() {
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
    let (dsc, tar) = ("hello_1.0-1.dsc", "hello_1.0.orig.tar.gz");
    assert_eq!(pool(dsc).status, 200);
    cli_ok(&s, "state set src hello@1.0-1 quarantined --reason bad");
    assert_eq!(pool(dsc).status, 403);
    assert_eq!(pool(tar).status, 200, "1.0-2 has it too");
    cli_ok(&s, "rm src dists/noble/main/hello_1.0-2_source -y");
    assert_eq!(pool(tar).status, 200, "a version kept has 1.0-2 still");
    cli_ok(&s, "repo set src -s keep_versions=0 -s keep_days=0 -y");
    cli_ok(&s, "gc");
    let r = pool(tar);
    assert_eq!(r.status, 403, "{}", r.body);
    let why = r.h("x-pkgpod-why").unwrap_or_default();
    assert_eq!(why, "hello 1.0-1 is quarantined: bad");
    cli_ok(&s, "state set src hello@1.0-1 available");
    for f in [dsc, tar] {
        assert_eq!(pool(f).status, 200, "{f}");
    }
}
