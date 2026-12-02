// SPDX-License-Identifier: AGPL-3.0-only

//! HTTP caching: cache classes, validators and revalidation, and what
//! shared caches may keep.

use std::path::Path;

use pkgpod_deb::testutil::{build_deb, have};
use serde_json::{Value, json};

use crate::common::*;

/// The sha256 a Release lists for `path`.
fn release_sha256(release: &str, path: &str) -> String {
    let mut in_sha = false;
    for l in release.lines() {
        if l.starts_with("SHA256:") {
            in_sha = true;
            continue;
        }
        if in_sha && !l.starts_with(' ') {
            in_sha = false;
        }
        if in_sha {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() == 3 && f[2] == path {
                return f[0].to_string();
            }
        }
    }
    panic!("{path} not in Release:\n{release}")
}

/// A GET (with If-None-Match `inm`) of `path`: its status, the headers
/// the cache_class tests look at, and whether it had a body's headers.
fn cache_class_get(s: &Server, path: &str, auth: Option<(&str, &str)>, inm: Option<&str>) -> Seen {
    let mut r = reqwest::blocking::Client::new().get(s.url(path));
    if let Some((u, p)) = auth {
        r = r.basic_auth(u, Some(p));
    }
    if let Some(e) = inm {
        r = r.header("if-none-match", e);
    }
    seen(r.send().unwrap())
}

/// A mirror (whose source is never asked here) with `files` written
/// into its received tree.
fn cache_class_mirror(s: &Server, name: &str, format: &str, files: &[(&str, &str)]) {
    s.cli(&[
        "repo",
        "create",
        name,
        "-f",
        format,
        "-k",
        "mirror",
        "-s",
        "source=rsync://127.0.0.1:9/m/",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tree = s.dir.path().join("data/storages/main/trees").join(name);
    for (path, body) in files {
        let p = tree.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
}

/// A tree's files are kept as their own format's rows say, never
/// another format's: deb's `dists/` rule is not an apk mirror's. What a
/// format names by its content is kept a year, hosted or mirrored
/// (rpm's `<sha256>-*` repodata by rpm's own rule, which another name
/// under repodata/ is not); a hosted repository's other files are
/// revalidated, and every file of a files tree.
#[test]
fn cache_class_trees_keep_by_their_format() {
    let s = Server::start();
    const YEAR: &str = "public, max-age=31536000, immutable";
    const HOUR: &str = "public, max-age=3600";
    // A hosted rpm repository: repomd.xml revalidated, the repodata it
    // lists kept.
    s.cli(&[
        "repo",
        "create",
        "rpms",
        "-f",
        "rpm",
        "-s",
        "sign=false",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = ("admin", pw.trim());
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    let r = reqwest::blocking::Client::new()
        .put(s.url("/rpms/upload?group=el"))
        .basic_auth(admin.0, Some(admin.1))
        .body(std::fs::read(fixtures.join("hello-rpm-1.0-1.noarch.rpm")).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let repomd = cache_class_get(&s, "/rpms/el/repodata/repomd.xml", None, None);
    assert_eq!((repomd.status, repomd.cache.as_str()), (200, "no-cache"));
    let primary = repomd
        .body
        .split("href=\"")
        .skip(1)
        .map(|h| h.split('"').next().unwrap())
        .find(|h| h.ends_with("-primary.xml.gz"))
        .unwrap()
        .to_string();
    let r = cache_class_get(&s, &format!("/rpms/el/{primary}"), None, None);
    assert_eq!((r.status, r.cache.as_str()), (200, YEAR), "{primary}");
    let pkg = cache_class_get(
        &s,
        "/rpms/el/Packages/hello-rpm-1.0-1.noarch.rpm",
        None,
        None,
    );
    assert_eq!((pkg.status, pkg.cache.as_str()), (200, "no-cache"));

    // Mirrors, each of its own format's rows and the rows of every tree.
    let hex = "ab".repeat(32);
    let named = format!("el/repodata/{hex}-primary.xml.gz");
    cache_class_mirror(
        &s,
        "rmir",
        "rpm",
        &[
            (named.as_str(), "primary"),
            ("el/repodata/repomd.xml", "repomd"),
            ("el/repodata/comps-f40.xml", "comps"),
            ("el/hello-1.0-1.noarch.rpm", "rpm"),
            ("dists/x/InRelease", "not deb's"),
            ("SHA256SUMS", "sums"),
        ],
    );
    cache_class_mirror(
        &s,
        "amir",
        "apk",
        &[
            ("v3.22/main/x86_64/APKINDEX.tar.gz", "index"),
            ("v3.22/main/x86_64/hello-1.0-r0.apk", "apk"),
            ("dists/x/InRelease", "not deb's"),
            ("pool/main/h/hello.deb", "not deb's"),
        ],
    );
    cache_class_mirror(
        &s,
        "dmir",
        "deb",
        &[
            ("dists/x/InRelease", "release"),
            (&format!("dists/x/main/by-hash/SHA256/{hex}"), "index"),
            (named.as_str(), "not rpm's"),
            ("README", "readme"),
        ],
    );
    cache_class_mirror(
        &s,
        "fmir",
        "files",
        &[
            ("images/disk.img", "disk"),
            (&format!("dists/x/main/by-hash/SHA256/{hex}"), "a path"),
        ],
    );
    for (path, want) in [
        (format!("/rmir/{named}"), YEAR),
        ("/rmir/el/repodata/repomd.xml".into(), "no-cache"),
        ("/rmir/el/repodata/comps-f40.xml".into(), HOUR),
        ("/rmir/el/hello-1.0-1.noarch.rpm".into(), HOUR),
        ("/rmir/dists/x/InRelease".into(), HOUR),
        ("/rmir/SHA256SUMS".into(), "no-cache"),
        ("/amir/v3.22/main/x86_64/APKINDEX.tar.gz".into(), "no-cache"),
        ("/amir/v3.22/main/x86_64/hello-1.0-r0.apk".into(), HOUR),
        ("/amir/dists/x/InRelease".into(), HOUR),
        ("/amir/pool/main/h/hello.deb".into(), HOUR),
        ("/dmir/dists/x/InRelease".into(), "no-cache"),
        (format!("/dmir/dists/x/main/by-hash/SHA256/{hex}"), YEAR),
        (format!("/dmir/{named}"), HOUR),
        ("/dmir/README".into(), HOUR),
        ("/fmir/images/disk.img".into(), "no-cache"),
        (
            format!("/fmir/dists/x/main/by-hash/SHA256/{hex}"),
            "no-cache",
        ),
    ] {
        let r = cache_class_get(&s, &path, None, None);
        assert_eq!((r.status, r.cache.as_str()), (200, want), "{path}");
        // Its 304 says the same.
        let n = cache_class_get(&s, &path, None, Some(&r.etag));
        assert_eq!(
            (n.status, n.cache.as_str(), n.etag.as_str()),
            (304, want, r.etag.as_str()),
            "{path}"
        );
    }
}

/// Each tree is kept by its own format's rules: a files mirror's
/// `dists/` is revalidated as a stored file is, not kept by deb's rows;
/// rpm's content-named repodata (`<sha256>-*.xml.gz`, `*.sqlite.bz2`)
/// is kept a year, by shared caches only where the repository is
/// public, and repomd.xml revalidated; deb's Release, InRelease and
/// Packages are revalidated and its by-hash kept, but not a package in
/// the pool directory of a source named by-hash.
#[test]
fn tree_cache_by_each_format_s_rules() {
    if !have("dpkg-deb") {
        return;
    }
    const YEAR: &str = "public, max-age=31536000, immutable";
    const MINE: &str = "private, max-age=31536000, immutable";
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = ("admin", pw.as_str());
    let hex = "ab".repeat(32);
    let primary = format!("el/repodata/{hex}-primary.xml.gz");
    let sqlite = format!("el/repodata/{hex}-primary.sqlite.bz2");
    let by_hash = format!("dists/x/main/binary-amd64/by-hash/SHA256/{hex}");
    let pool = "pool/main/b/by-hash/by-hash_1.0_all.deb";
    cache_class_mirror(
        &s,
        "fmir",
        "files",
        &[("dists/x/InRelease", "a file"), (&by_hash, "a file")],
    );
    cache_class_mirror(
        &s,
        "dmir",
        "deb",
        &[
            ("dists/x/Release", "release"),
            ("dists/x/InRelease", "release"),
            ("dists/x/main/binary-amd64/Packages", "index"),
            ("dists/x/main/binary-amd64/Packages.xz", "index"),
            (&by_hash, "index"),
            (pool, "package"),
        ],
    );
    for name in ["rmir", "rmirp"] {
        cache_class_mirror(
            &s,
            name,
            "rpm",
            &[
                (&primary, "primary"),
                (&sqlite, "primary"),
                ("el/repodata/repomd.xml", "repomd"),
            ],
        );
    }
    s.cli(&["repo", "set", "rmirp", "visibility=private"])
        .unwrap();
    // Hosted rpm repositories, one public and one private.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    let mut hosted = vec![];
    for (name, vis) in [("rpub", "public"), ("rpriv", "private")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "rpm",
            "-s",
            "sign=false",
            "-s",
            &format!("visibility={vis}"),
        ])
        .unwrap();
        let r = reqwest::blocking::Client::new()
            .put(s.url(&format!("/{name}/upload?group=el")))
            .basic_auth(admin.0, Some(admin.1))
            .body(std::fs::read(fixtures.join("hello-rpm-1.0-1.noarch.rpm")).unwrap())
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201);
        let repomd = format!("/{name}/el/repodata/repomd.xml");
        let body = cache_class_get(&s, &repomd, Some(admin), None).body;
        let named = body
            .split("href=\"")
            .skip(1)
            .map(|h| h.split('"').next().unwrap())
            .find(|h| h.ends_with("-primary.xml.gz"))
            .unwrap();
        hosted.push((repomd, format!("/{name}/el/{named}")));
    }
    // A hosted deb repository, signed, with a source named by-hash.
    s.cli(&["key", "generate", "main", "acme <acme@example.invalid>"])
        .unwrap();
    s.cli(&["repo", "create", "debs", "-s", "visibility=public"])
        .unwrap();
    s.cli(&["op", "debs", "dist-set", "name=noble", "-y"])
        .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let deb = build_deb(&debs, "by-hash", "1.0", "all", "xz", "");
    s.cli(&["upload", "debs", deb.to_str().unwrap()]).unwrap();
    let packages = "/debs/dists/noble/main/binary-all/Packages";
    let filename = cache_class_get(&s, packages, None, None)
        .body
        .lines()
        .find_map(|l| l.strip_prefix("Filename: "))
        .unwrap()
        .to_string();
    assert_eq!(filename, pool);
    let release = cache_class_get(&s, "/debs/dists/noble/Release", None, None).body;
    let deb_by_hash = format!(
        "/debs/dists/noble/main/binary-all/by-hash/SHA256/{}",
        release_sha256(&release, "main/binary-all/Packages")
    );

    let (rpub, rpriv) = (&hosted[0], &hosted[1]);
    for (path, private, want) in [
        ("/fmir/dists/x/InRelease".to_string(), false, "no-cache"),
        (format!("/fmir/{by_hash}"), false, "no-cache"),
        ("/dmir/dists/x/Release".into(), false, "no-cache"),
        ("/dmir/dists/x/InRelease".into(), false, "no-cache"),
        (
            "/dmir/dists/x/main/binary-amd64/Packages".into(),
            false,
            "no-cache",
        ),
        (
            "/dmir/dists/x/main/binary-amd64/Packages.xz".into(),
            false,
            "no-cache",
        ),
        (format!("/dmir/{by_hash}"), false, YEAR),
        (format!("/dmir/{pool}"), false, "no-cache"),
        (format!("/rmir/{primary}"), false, YEAR),
        (format!("/rmir/{sqlite}"), false, YEAR),
        ("/rmir/el/repodata/repomd.xml".into(), false, "no-cache"),
        (format!("/rmirp/{primary}"), true, MINE),
        (
            "/rmirp/el/repodata/repomd.xml".into(),
            true,
            "private, no-cache",
        ),
        (rpub.1.clone(), false, YEAR),
        (rpub.0.clone(), false, "no-cache"),
        (rpriv.1.clone(), true, MINE),
        (rpriv.0.clone(), true, "private, no-cache"),
        ("/debs/dists/noble/Release".into(), false, "no-cache"),
        ("/debs/dists/noble/InRelease".into(), false, "no-cache"),
        (packages.into(), false, "no-cache"),
        (deb_by_hash, false, YEAR),
        (format!("/debs/{pool}"), false, "no-cache"),
    ] {
        let auth = private.then_some(admin);
        let r = cache_class_get(&s, &path, auth, None);
        assert_eq!((r.status, r.cache.as_str()), (200, want), "{path}");
        assert_eq!(r.vary.contains("Authorization"), private, "{path}");
        // Its 304 says the same.
        let n = cache_class_get(&s, &path, auth, Some(&r.etag));
        assert_eq!(
            (n.status, n.cache.as_str(), n.etag.as_str()),
            (304, want, r.etag.as_str()),
            "{path}"
        );
        if private {
            assert_eq!(cache_class_get(&s, &path, None, None).status, 401, "{path}");
        }
    }
}

/// A conditional GET of each kind of answer, of a tree, a format's
/// document, a proxy, a group and a badge, with credentials and
/// without: its 304 carries the GET's Cache-Control, ETag and Vary, and
/// nothing of a body (no Content-Type, no Content-Length).
#[test]
fn cache_class_304_carries_the_get_s_headers() {
    let s = Server::start();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = ("admin", pw.trim());
    let c = reqwest::blocking::Client::new();
    // A hosted files repository and a group of it.
    for args in [
        &[
            "repo",
            "create",
            "fh",
            "-f",
            "files",
            "-s",
            "visibility=public",
        ][..],
        &["repo", "create", "fp", "-f", "files"][..],
        &[
            "repo",
            "create",
            "fg",
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            "members=fh",
            "-s",
            "visibility=public",
        ][..],
        &[
            "repo",
            "create",
            "js",
            "-f",
            "npm",
            "-s",
            "visibility=public",
        ][..],
        &[
            "repo",
            "create",
            "crates",
            "-f",
            "cargo",
            "-s",
            "visibility=public",
        ][..],
    ] {
        s.cli(args).unwrap();
    }
    for r in ["fh", "fp"] {
        let put = c
            .put(s.url(&format!("/{r}/docs/hello.txt")))
            .basic_auth(admin.0, Some(admin.1))
            .body("hello")
            .send()
            .unwrap();
        assert_eq!(put.status().as_u16(), 201, "{r}");
    }
    // An npm package, its packument made per request.
    let tgz = b"hello 1.0.0".to_vec();
    let doc = json!({
        "name": "hello",
        "versions": {"1.0.0": {"name": "hello", "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"hello-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let put = c
        .put(s.url("/js/hello"))
        .basic_auth(admin.0, Some(admin.1))
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(put.status().as_u16(), 201);
    // A mirror's tree, a re-signing mirror's own key, a proxy.
    cache_class_mirror(
        &s,
        "dmir",
        "deb",
        &[("pool/main/h/hello_1.0_all.deb", "deb")],
    );
    s.cli(&["key", "generate", "ours", "acme <acme@example.invalid>"])
        .unwrap();
    let ring = s.cli(&["key", "public", "ours"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "rmir",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "dists=x",
        "-s",
        "resign=true",
        "-s",
        "key=ours",
        "-s",
        &format!("keyring={ring}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let port = stub_upstream_on(
        0,
        vec![
            (
                "/org/acme/hello/maven-metadata.xml".into(),
                b"<metadata><groupId>org.acme</groupId></metadata>".to_vec(),
            ),
            (
                "/org/acme/hello/1.0.0/hello-1.0.0.jar".into(),
                b"JAR".to_vec(),
            ),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "mp",
        "-f",
        "maven",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ask = |path: &str, auth: bool, inm: Option<&str>| {
        let mut r = c.get(s.url(path));
        if auth {
            r = r.basic_auth(admin.0, Some(admin.1));
        }
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        let r = r.send().unwrap();
        let h = |k: &str| {
            r.headers()
                .get_all(k)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let said = (h("cache-control"), h("etag"), h("vary"));
        let body = (h("content-type"), h("content-length"));
        (r.status().as_u16(), said, body)
    };
    for (path, cc) in [
        ("/fh/docs/hello.txt", "no-cache"),
        ("/fp/docs/hello.txt", "no-cache"),
        ("/fg/docs/", "no-cache"),
        ("/fg/docs/hello.txt", "no-cache"),
        ("/js/hello", "no-cache"),
        ("/crates/index/config.json", "no-cache"),
        ("/dmir/pool/main/h/hello_1.0_all.deb", "no-cache"),
        ("/rmir/key.asc", "no-cache"),
        ("/mp/org/acme/hello/maven-metadata.xml", "no-cache"),
        (
            "/mp/org/acme/hello/1.0.0/hello-1.0.0.jar",
            "public, max-age=3600",
        ),
        ("/.well-known/pkgpod/badges/fh/status.svg", "no-cache"),
    ] {
        // A public repository's badge is the same to every caller, who
        // ever asks; a private repository's files only with credentials.
        let badge = path.starts_with("/.well-known/");
        for auth in [false, true] {
            let private = (auth && !badge) || path.starts_with("/fp/");
            if path.starts_with("/fp/") && !auth {
                continue;
            }
            let at = format!("{path} with credentials: {auth}");
            let (st, ok, body) = ask(path, auth, None);
            assert_eq!(st, 200, "{at}");
            let want = if private && cc.starts_with("public") {
                cc.replacen("public", "private", 1)
            } else if private {
                format!("private, {cc}")
            } else {
                cc.to_string()
            };
            assert_eq!(ok.0, want, "{at}");
            assert!(!ok.1.is_empty(), "{at}: no ETag");
            assert_eq!(ok.2.contains("Authorization"), private, "{at}: {}", ok.2);
            assert!(!body.0.is_empty(), "{at}: no type");
            let (st, not_modified, body) = ask(path, auth, Some(&ok.1));
            assert_eq!(st, 304, "{at}");
            assert_eq!(not_modified, ok, "{at}");
            assert_eq!(body, (String::new(), String::new()), "{at}");
        }
    }
    // The console's download of a stored file: its 304 is the file's
    // too, without the download's type or disposition.
    let (cc, sid, _) = console_session(&s, "pk", "pk-password");
    let download = |inm: Option<&str>| {
        let mut r = cc
            .get(format!(
                "{}/r/fh/file?path=docs%2Fhello.txt&served=1",
                s.api
            ))
            .header("cookie", format!("pkgpod_session={sid}"));
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        let r = r.send().unwrap();
        let h = |k: &str| {
            r.headers()
                .get(k)
                .map(|v| v.to_str().unwrap().to_string())
                .unwrap_or_default()
        };
        let said = (h("cache-control"), h("etag"), h("vary"));
        let body = (h("content-type"), h("content-disposition"));
        (r.status().as_u16(), said, body)
    };
    let (st, ok, body) = download(None);
    assert_eq!((st, ok.0.as_str()), (200, "private, no-cache"));
    assert_eq!(body.0, "application/octet-stream");
    let (st, not_modified, body) = download(Some(&ok.1));
    assert_eq!((st, &not_modified), (304, &ok));
    assert_eq!(body, (String::new(), String::new()));
}

/// Each cache class at a route of each kind of repository that gives
/// it: a tree (a files repository, a deb mirror), a format's protocol
/// (npm, conan), a proxy and a group. Stored files and what is made per
/// request are revalidated; what is named by its content kept a year;
/// a mirror's files and a proxy's as their format's rows say; notes,
/// answers and errors revalidated; what is about the caller (npm's
/// whoami, conan's token given back) kept by no cache, nor a file the
/// store lost.
#[test]
fn cache_class_of_each_answer() {
    let s = Server::start();
    const YEAR: &str = "public, max-age=31536000, immutable";
    const HOUR: &str = "public, max-age=3600";
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = ("admin", pw.trim());
    let c = reqwest::blocking::Client::new();
    for args in [
        &[
            "repo",
            "create",
            "fh",
            "-f",
            "files",
            "-s",
            "visibility=public",
        ][..],
        &[
            "repo",
            "create",
            "fg",
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            "members=fh",
            "-s",
            "visibility=public",
        ][..],
        &[
            "repo",
            "create",
            "js",
            "-f",
            "npm",
            "-s",
            "visibility=public",
        ][..],
        &[
            "repo",
            "create",
            "jg",
            "-f",
            "npm",
            "-k",
            "group",
            "-s",
            "members=js",
            "-s",
            "visibility=public",
        ][..],
        &[
            "repo",
            "create",
            "cn",
            "-f",
            "conan",
            "-s",
            "visibility=public",
        ][..],
    ] {
        s.cli(args).unwrap();
    }
    for f in ["docs/hello.txt", "docs/lost.txt"] {
        let put = c
            .put(s.url(&format!("/fh/{f}")))
            .basic_auth(admin.0, Some(admin.1))
            .body(format!("{f} of acme"))
            .send()
            .unwrap();
        assert_eq!(put.status().as_u16(), 201, "{f}");
    }
    let tgz = b"hello 1.0.0".to_vec();
    let doc = json!({
        "name": "hello",
        "versions": {"1.0.0": {"name": "hello", "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"hello-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let publish = seen(
        c.put(s.url("/js/hello"))
            .basic_auth(admin.0, Some(admin.1))
            .json(&doc)
            .send()
            .unwrap(),
    );
    // An answer to a write, with credentials: the client's alone.
    assert_eq!(
        (publish.status, publish.cache.as_str()),
        (201, "private, no-cache")
    );
    let hex = "ab".repeat(32);
    let by_hash = format!("dists/x/main/by-hash/SHA256/{hex}");
    cache_class_mirror(
        &s,
        "dmir",
        "deb",
        &[
            ("dists/x/InRelease", "release"),
            (&by_hash, "index"),
            ("README", "readme"),
        ],
    );
    let port = stub_upstream_on(
        0,
        vec![
            (
                "/org/acme/hello/maven-metadata.xml".into(),
                b"<metadata><groupId>org.acme</groupId></metadata>".to_vec(),
            ),
            (
                "/org/acme/hello/1.0.0/hello-1.0.0.jar".into(),
                b"JAR".to_vec(),
            ),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "mp",
        "-f",
        "maven",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "cn"])
        .unwrap()
        .trim()
        .to_string();
    // The store loses a file a version names.
    let h = pkgpod_deb::hash::hash_bytes(b"docs/lost.txt of acme").sha256;
    std::fs::remove_file(
        s.dir
            .path()
            .join(format!("data/storages/main/store/{}/{h}", &h[..2])),
    )
    .unwrap();
    let anon = None;
    let token = Some(("token", tok.as_str()));
    // (class, path, credentials, status, Cache-Control)
    for (class, path, auth, st, cc) in [
        ("Stored", "/fh/docs/hello.txt", anon, 200, "no-cache"),
        (
            "Stored",
            "/js/hello/-/hello-1.0.0.tgz",
            anon,
            200,
            "no-cache",
        ),
        ("Stored", "/fg/docs/hello.txt", anon, 200, "no-cache"),
        ("Content", &format!("/dmir/{by_hash}"), anon, 200, YEAR),
        ("Index", "/fh/docs/", anon, 200, "no-cache"),
        ("Index", "/js/hello", anon, 200, "no-cache"),
        ("Index", "/jg/hello", anon, 200, "no-cache"),
        ("Index", "/fg/docs/", anon, 200, "no-cache"),
        // The host's index lists what the caller may read: its own.
        ("Index", "/", anon, 200, "private, no-cache"),
        ("Tree", "/dmir/dists/x/InRelease", anon, 200, "no-cache"),
        ("Tree", "/dmir/README", anon, 200, HOUR),
        (
            "Upstream meta",
            "/mp/org/acme/hello/maven-metadata.xml",
            anon,
            200,
            "no-cache",
        ),
        (
            "Upstream file",
            "/mp/org/acme/hello/1.0.0/hello-1.0.0.jar",
            anon,
            200,
            HOUR,
        ),
        ("Note", "/js/", anon, 200, "no-cache"),
        ("Note", "/jg/", anon, 200, "no-cache"),
        ("Note", "/mp/", anon, 200, "no-cache"),
        ("Answer", "/js/-/ping", anon, 200, "no-cache"),
        ("Personal", "/js/-/whoami", Some(admin), 200, "no-store"),
        ("Personal", "/jg/-/whoami", Some(admin), 200, "no-store"),
        (
            "Personal",
            "/cn/v2/users/authenticate",
            token,
            200,
            "no-store",
        ),
        (
            "Personal",
            "/cn/v2/users/check_credentials",
            token,
            200,
            "no-store",
        ),
        ("Error", "/js/nope", anon, 404, "no-cache"),
        ("Error", "/fh/docs/lost.txt", anon, 500, "no-store"),
    ] {
        let r = cache_class_get(&s, path, auth, None);
        assert_eq!((r.status, r.cache.as_str()), (st, cc), "{class} {path}");
        // Never shared with another caller.
        if cc == "no-store" && auth.is_some() {
            assert!(
                r.vary.contains("Authorization"),
                "{class} {path}: {}",
                r.vary
            );
        }
    }
    // A token given back is the caller's own.
    let r = cache_class_get(&s, "/cn/v2/users/authenticate", token, None);
    assert_eq!(r.body, tok);
}

/// A by-hash name is served for the indexes of the version it is asked
/// of only: once a new version replaces an index, its old by-hash name
/// is not found, as Debian's archive answers after its retention, never
/// a stale file; a label still names its version's own. Readers that
/// fetch as apt does while uploads make versions get every index a
/// Release they read lists, or a 404 only once a newer Release lists
/// another.
#[test]
fn cache_class_by_hash_only_of_the_current_indexes() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    s.cli(&["repo", "create", "busy", "-s", "visibility=public"])
        .unwrap();
    s.cli(&["op", "busy", "dist-set", "name=stable", "-y"])
        .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let first = build_deb(&debs, "first", "1", "amd64", "xz", "");
    s.cli(&["upload", "busy", first.to_str().unwrap()]).unwrap();
    s.cli(&["label", "busy", "first"]).unwrap();
    let idx = "main/binary-amd64/Packages.xz";
    let by_hash = |at: &str, sha: &str| {
        s.url(&format!(
            "/busy/{at}dists/stable/main/binary-amd64/by-hash/SHA256/{sha}"
        ))
    };

    // A client read the Release of one version; a new version comes;
    // what it listed is gone by hash, what the new one lists is there.
    let (_, rel) = get(&s.url("/busy/dists/stable/Release"), None);
    let old = release_sha256(&rel, idx);
    assert_eq!(get(&by_hash("", &old), None).0, 200);
    let second = build_deb(&debs, "second", "1", "amd64", "xz", "");
    s.cli(&["upload", "busy", second.to_str().unwrap()])
        .unwrap();
    let (_, rel2) = get(&s.url("/busy/dists/stable/Release"), None);
    let new = release_sha256(&rel2, idx);
    assert_ne!(new, old);
    let r = cache_class_get(&s, &by_hash("", &old)[s.url("").len()..], None, None);
    assert_eq!((r.status, r.cache.as_str()), (404, ""), "an old index");
    let r = reqwest::blocking::get(by_hash("", &new)).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(
        r.headers()["cache-control"],
        "public, max-age=31536000, immutable"
    );
    assert_eq!(
        pkgpod_deb::hash::hash_bytes(&r.bytes().unwrap()).sha256,
        new
    );
    assert_eq!(get(&by_hash("", &"0".repeat(64)), None).0, 404);
    // The labelled version's own, through its label.
    let r = reqwest::blocking::get(by_hash("@first/", &old)).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(
        pkgpod_deb::hash::hash_bytes(&r.bytes().unwrap()).sha256,
        old
    );
    assert_eq!(get(&by_hash("@first/", &new), None).0, 404);

    // Readers fetching as apt does while uploads make versions: an index
    // listed is served with that content, or is gone only because a
    // newer Release lists another.
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|sc| {
        let readers: Vec<_> = (0..4)
            .map(|_| {
                sc.spawn(|| {
                    let c = reqwest::blocking::Client::new();
                    let inrelease = || {
                        c.get(s.url("/busy/dists/stable/InRelease"))
                            .send()
                            .unwrap()
                            .text()
                            .unwrap()
                    };
                    let (mut served, mut gone) = (0, 0);
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let sha = release_sha256(&inrelease(), idx);
                        let r = c.get(by_hash("", &sha)).send().unwrap();
                        match r.status().as_u16() {
                            200 => {
                                let b = r.bytes().unwrap();
                                assert_eq!(pkgpod_deb::hash::hash_bytes(&b).sha256, sha);
                                served += 1;
                            }
                            404 => {
                                let now = release_sha256(&inrelease(), idx);
                                assert_ne!(now, sha, "{sha} gone while listed");
                                gone += 1;
                            }
                            st => panic!("{sha}: {st}"),
                        }
                    }
                    (served, gone)
                })
            })
            .collect();
        for i in 0..8 {
            let d = build_deb(&debs, &format!("load{i}"), "1", "amd64", "xz", "");
            s.cli(&["upload", "busy", d.to_str().unwrap()]).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let served: usize = readers.into_iter().map(|h| h.join().unwrap().0).sum();
        assert!(served > 8, "{served} reads");
    });
}

/// The note at a registry's address (a hosted repository's, a proxy's,
/// a group's) is asked for again each time: it names the address it was
/// asked at, and a setting changed since may change it.
#[test]
fn index_etag_client_notes_are_no_cache() {
    let s = Server::start();
    let dead = format!("127.0.0.1:{}/", dead_port());
    let made = |name: &str, f: &str, more: &[&str]| {
        let mut args = vec!["repo", "create", name, "-f", f, "-s", "visibility=public"];
        args.extend_from_slice(more);
        s.cli(&args).unwrap();
    };
    for (name, f) in [
        ("gomods", "go"),
        ("npmr", "npm"),
        ("crates", "cargo"),
        ("dart", "pub"),
        ("php", "composer"),
        ("nu", "nuget"),
        ("sw", "swift"),
        ("tf", "terraform"),
        ("cn", "conan"),
        ("img", "oci"),
    ] {
        made(name, f, &[]);
    }
    let up = format!("upstream=http://{dead}");
    made("np", "npm", &["-k", "proxy", "-s", &up]);
    made("ng", "npm", &["-k", "group", "-s", "members=npmr,np"]);
    let c = reqwest::blocking::Client::new();
    let mut wrong = Vec::new();
    for name in [
        "gomods", "npmr", "crates", "dart", "php", "nu", "sw", "tf", "cn", "img", "np", "ng",
    ] {
        for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
            let r = c
                .request(method.clone(), s.url(&format!("/{name}/")))
                .send()
                .unwrap();
            let said = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
            let got = (
                r.status().as_u16(),
                said("cache-control"),
                said("content-type"),
            );
            let want = (
                200,
                Some("no-cache".to_string()),
                Some("text/plain; charset=utf-8".to_string()),
            );
            if got != want {
                wrong.push(format!("{method} /{name}/: {got:?}, {want:?} expected"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// cargo's config.json of a proxy and of a group is made for each
/// request: an ETag of what is sent, a 304 to an If-None-Match that names
/// it, asked for again each time; so is the search a group merges from
/// its members (npm's and cargo's), asked for again each time.
#[test]
fn index_etag_cargo_configs_and_group_searches() {
    let s = Server::start();
    let dead = format!("upstream=http://127.0.0.1:{}/", dead_port());
    let made = |name: &str, f: &str, more: &[&str]| {
        let mut args = vec!["repo", "create", name, "-f", f, "-s", "visibility=public"];
        args.extend_from_slice(more);
        s.cli(&args).unwrap();
    };
    made("ch", "cargo", &[]);
    made("cp", "cargo", &["-k", "proxy", "-s", &dead]);
    made("cg", "cargo", &["-k", "group", "-s", "members=ch"]);
    made("nh", "npm", &[]);
    made("ngr", "npm", &["-k", "group", "-s", "members=nh"]);
    let c = reqwest::blocking::Client::new();
    let mut wrong = Vec::new();
    for path in ["/cp/index/config.json", "/cg/index/config.json"] {
        wrong.extend(index_etag_wrongs(&c, &s.url(path), "application/json"));
    }
    for path in ["/cg/api/v1/crates?q=hello", "/ngr/-/v1/search?text=hello"] {
        let r = c.get(s.url(path)).send().unwrap();
        let cc = r
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap().to_string());
        let got = (r.status().as_u16(), cc);
        if got != (200, Some("no-cache".to_string())) {
            wrong.push(format!("GET {path}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What caches in front may keep: answers of a repository that is not
/// public, and answers to a request with credentials, only the client
/// (`private`, varying by Authorization); a hosted repository's pool
/// files are revalidated (a replace puts other content at the same
/// name), its by-hash indexes kept.
#[test]
fn shared_caches_keep_only_what_anyone_may_read() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    for (name, public) in [("pd", false), ("pubd", true)] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-s",
            "sign=false",
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
        s.cli(&["op", name, "dist-set", "name=noble", "-y"])
            .unwrap();
    }
    let tok = s
        .cli(&["token", "create", "r", "--repos", "pd,pubd"])
        .unwrap()
        .trim()
        .to_string();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let one = build_deb(&debs, "hello", "1.0", "all", "xz", "");
    for name in ["pd", "pubd"] {
        s.cli(&["upload", name, one.to_str().unwrap()]).unwrap();
    }
    let c = reqwest::blocking::Client::new();
    let fetch = |path: &str, auth: bool, inm: Option<&str>| {
        let mut r = c.get(s.url(path));
        if auth {
            r = r.basic_auth("token", Some(&tok));
        }
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        seen(r.send().unwrap())
    };
    let packages = fetch("/pubd/dists/noble/main/binary-all/Packages", false, None);
    let pool = packages
        .body
        .lines()
        .find_map(|l| l.strip_prefix("Filename: "))
        .unwrap()
        .to_string();
    let release = fetch("/pubd/dists/noble/Release", false, None).body;
    let by_hash = format!(
        "dists/noble/main/binary-all/by-hash/SHA256/{}",
        release_sha256(&release, "main/binary-all/Packages")
    );
    // A public repository to anyone: kept by any cache.
    let r = fetch(&format!("/pubd/{by_hash}"), false, None);
    assert_eq!(r.status, 200);
    assert_eq!(r.cache, "public, max-age=31536000, immutable");
    assert_eq!(r.vary, "");
    // To a caller with credentials, or of a private repository: by the
    // client only, and never the answer to another Authorization.
    for repo in ["pubd", "pd"] {
        let r = fetch(&format!("/{repo}/{by_hash}"), true, None);
        assert_eq!(r.status, 200, "{repo}");
        assert_eq!(r.cache, "private, max-age=31536000, immutable", "{repo}");
        assert!(r.vary.contains("Authorization"), "{repo}: {}", r.vary);
        let r = fetch(&format!("/{repo}/{pool}"), true, None);
        assert_eq!(r.status, 200, "{repo}");
        assert!(r.vary.contains("Authorization"), "{repo}: {}", r.vary);
    }
    // A console download goes by a session cookie: the browser's only,
    // even of a public repository.
    let (cc, sid, _) = console_session(&s, "pk", "pk-password");
    let r = seen(
        cc.get(format!(
            "{}/r/pubd/file?path={}&served=1",
            s.api,
            pool.replace('/', "%2F")
        ))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.cache, "private, no-cache");
    // What is named by its content is kept there too.
    let r = seen(
        cc.get(format!(
            "{}/r/pubd/file?path={}&served=1",
            s.api,
            by_hash.replace('/', "%2F")
        ))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.cache, "private, max-age=31536000, immutable");
    // A pool file is asked again each time: a replace puts other content
    // at its name, and the ETag tells. The 304 says so too, so a cache
    // that kept it under an older rule learns the new one.
    let r = fetch(&format!("/pubd/{pool}"), false, None);
    assert_eq!(r.cache, "no-cache");
    let old = r.etag;
    for (auth, cache) in [(false, "no-cache"), (true, "private, no-cache")] {
        let r = fetch(&format!("/pubd/{pool}"), auth, Some(&old));
        assert_eq!((r.status, r.cache.as_str()), (304, cache), "{auth}");
    }
    let other = s.dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let two = build_deb(&other, "hello", "1.0", "all", "xz", "Depends: libc6\n");
    s.cli(&[
        "upload",
        "pubd",
        two.to_str().unwrap(),
        "-s",
        "replace=true",
    ])
    .unwrap();
    let r = fetch(&format!("/pubd/{pool}"), false, Some(&old));
    assert_eq!(r.status, 200);
    assert_ne!(r.etag, old);
    assert_eq!(r.cache, "no-cache");
}

/// A public group with a member that is not public is not public: a
/// caller without credentials is asked to log in, and one who may read
/// it is answered from every member, the answer kept from caches in
/// between, which would hand it to the next caller. A group of public
/// members answers all alike.
#[test]
fn groups_with_a_private_member_are_kept_by_clients_only() {
    let s = Server::start();
    // mpriv is made private once the public group lists it.
    for name in ["mpriv", "mpub"] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "maven",
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    for (name, members) in [("mgrp", "mpriv,mpub"), ("mall", "mpub")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "maven",
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    s.cli(&["repo", "set", "mpriv", "visibility=private"])
        .unwrap();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let pw = pw.trim();
    let c = reqwest::blocking::Client::new();
    let dir = "com/acme/x/1.0";
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId>\
               <artifactId>x</artifactId><version>1.0</version></project>";
    for (name, jar) in [("mpriv", "PRIVATE-BUILD"), ("mpub", "PUBLIC-SQUAT")] {
        for (file, body) in [("x-1.0.pom", pom), ("x-1.0.jar", jar)] {
            let r = c
                .put(s.url(&format!("/{name}/{dir}/{file}")))
                .basic_auth("admin", Some(pw))
                .body(body)
                .send()
                .unwrap();
            assert_eq!(r.status().as_u16(), 201, "{name} {file}");
        }
    }
    let fetch = |path: &str, auth: bool| {
        let mut r = c.get(s.url(path));
        if auth {
            r = r.basic_auth("admin", Some(pw));
        }
        seen(r.send().unwrap())
    };
    let jar = format!("/mgrp/{dir}/x-1.0.jar");
    assert_eq!(fetch(&jar, false).status, 401);
    let r = fetch(&jar, true);
    assert_eq!((r.status, r.body.as_str()), (200, "PRIVATE-BUILD"));
    // Asked again each time (a rollback may change it), kept from shared
    // caches and apart by Authorization.
    assert_eq!(r.cache, "private, no-cache");
    assert!(r.vary.contains("Authorization"), "{}", r.vary);
    let r = fetch(&format!("/mall/{dir}/x-1.0.jar"), false);
    assert_eq!(
        (r.status, r.body.as_str(), r.cache.as_str(), r.vary.as_str()),
        (200, "PUBLIC-SQUAT", "no-cache", "")
    );
}

/// A caller's answer: (status, challenge, cache-control, vary, body).
type Answered = (u16, Option<String>, String, String, String);

/// Asks `path` of server `s` (an /api/ path of its API) by `m`, as
/// `who` (a user and its password) or anonymously, with `accept`.
fn answered(
    s: &Server,
    m: reqwest::Method,
    path: &str,
    who: Option<(&str, &str)>,
    accept: Option<&str>,
) -> Answered {
    let url = if path.starts_with("/api/") {
        format!("{}{path}", s.api)
    } else {
        s.url(path)
    };
    let mut b = reqwest::blocking::Client::new().request(m, url);
    if let Some((u, p)) = who {
        b = b.basic_auth(u, Some(p));
    }
    if let Some(a) = accept {
        b = b.header("accept", a);
    }
    let r = b.send().unwrap();
    let h = |k: &str| {
        r.headers()
            .get_all(k)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let challenge = Some(h("www-authenticate")).filter(|c| !c.is_empty());
    let (cache, vary) = (h("cache-control"), h("vary"));
    (
        r.status().as_u16(),
        challenge,
        cache,
        vary,
        r.text().unwrap(),
    )
}

/// A group is public only when its own setting says so and every member
/// it lists is there and public: its effective public. A public group
/// with a private member is read as a private repository is, in every
/// format: an anonymous caller is asked to log in, with the format's
/// challenge, and one who logged in without a role on it is told it is
/// not there; neither finds it on the host's index, in the API or on a
/// badge. Whoever may read the group reads every member through it, the
/// private one too: the answers are theirs alone (kept from shared
/// caches, apart by Authorization), and How to use asks for a token.
#[test]
fn effective_public_group_with_a_private_member_is_read_as_private() {
    use reqwest::Method as M;
    let s = Server::start();
    for u in ["gr", "dev"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    // Of each format: a public member, a private one, a public group of
    // the two, which gr may read, and a private group to compare with.
    let formats = [
        ("npm", "n"),
        ("pypi", "p"),
        ("cargo", "c"),
        ("maven", "m"),
        ("go", "g"),
        ("files", "f"),
        ("oci", "o"),
    ];
    for (f, x) in formats {
        // The private one is made private once the public group lists
        // it.
        for r in ["pub", "sec"] {
            let name = format!("{x}{r}");
            s.cli(&["repo", "create", &name, "-f", f, "-s", "visibility=public"])
                .unwrap();
        }
        for (g, members, public) in [
            (format!("{x}mix"), format!("members={x}sec,{x}pub"), true),
            (format!("{x}shut"), format!("members={x}pub"), false),
        ] {
            s.cli(&[
                "repo",
                "create",
                &g,
                "-f",
                f,
                "-k",
                "group",
                "-s",
                &members,
                "-s",
                &visibility_of(public),
            ])
            .unwrap();
        }
        s.cli(&["repo", "set", &format!("{x}sec"), "visibility=private"])
            .unwrap();
        s.cli(&["grant", "set", &format!("{x}mix"), "user:gr", "read"])
            .unwrap();
    }
    let groups = formats.map(|(_, x)| format!("{x}mix"));
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = ("admin", pw.trim());
    let c = reqwest::blocking::Client::new();
    // What the private member and the public one have of one name.
    for (r, v) in [("nsec", "5.0.0"), ("npub", "1.0.0")] {
        let tgz = format!("hello {v}").into_bytes();
        let doc = json!({
            "name": "hello",
            "versions": {v: {"name": "hello", "version": v}},
            "dist-tags": {"latest": v},
            "_attachments": {format!("hello-{v}.tgz"): {"data": b64(&tgz), "length": tgz.len()}},
        });
        let r = c
            .put(s.url(&format!("/{r}/hello")))
            .basic_auth(admin.0, Some(admin.1))
            .json(&doc)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    }
    let jar = "com/acme/x/1.0/x-1.0.jar";
    for (p, body) in [
        (format!("/msec/{jar}"), "PRIVATE-BUILD"),
        (format!("/mpub/{jar}"), "PUBLIC-SQUAT"),
        ("/fsec/a.txt".to_string(), "private a"),
        ("/fpub/a.txt".to_string(), "public a"),
    ] {
        let r = c
            .put(s.url(&p))
            .basic_auth(admin.0, Some(admin.1))
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{p}");
    }
    let tok = s
        .cli(&["token", "create", "push", "--repos", "osec", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let config = reg.blob("osec/app", b"{}");
    let layer = reg.blob("osec/app", b"private layer");
    let image = image_manifest(&config, &[(&layer, 13)], None);
    assert_eq!(reg.manifest("osec/app", "1", OCI_M, &image).0, 201);
    let gr = Some(("gr", "gr-password"));
    let dev = Some(("dev", "dev-password"));
    for (f, x) in formats {
        // A read of each format at the group, and at the private group.
        let read = match x {
            "n" => "hello",
            "p" => "simple/hello/",
            "c" => "index/config.json",
            "m" => jar,
            "g" => "example.com/hello/@v/list",
            "f" => "a.txt",
            _ => "app/manifests/1",
        };
        let at = |r: &str| match x {
            "o" => format!("/v2/{x}{r}/{read}"),
            _ => format!("/{x}{r}/{read}"),
        };
        let (path, private) = (at("mix"), at("shut"));
        // Asked to log in as at a private group, with its challenge.
        let anon = answered(&s, M::GET, &path, None, Some(OCI_M));
        let theirs = answered(&s, M::GET, &private, None, Some(OCI_M));
        assert_eq!(
            (anon.0, anon.1.is_some()),
            (401, true),
            "{f} {path} anonymously: {anon:?}"
        );
        assert_eq!((&anon.0, &anon.1), (&theirs.0, &theirs.1), "{f} {path}");
        // Not there to one who logged in without a role on it.
        let by_dev = answered(&s, M::GET, &path, dev, Some(OCI_M));
        let theirs = answered(&s, M::GET, &private, dev, Some(OCI_M));
        assert_eq!((by_dev.0, theirs.0), (404, 404), "{f} {path}: {by_dev:?}");
        // Nor are its badges; to gr they are its own.
        let badge = format!("/.well-known/pkgpod/badges/{x}mix/status.svg");
        for who in [None, dev] {
            let b = answered(&s, M::GET, &badge, who, None);
            assert_eq!(b.0, 404, "{badge} {who:?}: {b:?}");
        }
        let b = answered(&s, M::GET, &badge, gr, None);
        assert_eq!(
            (b.0, b.2.as_str()),
            (200, "private, no-cache"),
            "{badge}: {b:?}"
        );
        // The API, as of a private repository; gr reads.
        let api = format!("/api/v1/repos/{x}mix");
        assert_eq!(answered(&s, M::GET, &api, None, None).0, 401, "{api}");
        assert_eq!(answered(&s, M::GET, &api, dev, None).0, 404, "{api}");
        let (st, _, _, _, body) = answered(&s, M::GET, &api, gr, None);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!((st, &v["role"]), (200, &json!("read")), "{api}: {body}");
        let status = format!("{api}/status");
        let (st, _, _, _, body) = answered(&s, M::GET, &status, gr, None);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (st, &v["visibility"]),
            (200, &json!("private")),
            "{status}: {body}"
        );
    }
    // gr reads the private member through the group, first as it is
    // listed; the answers are kept from shared caches.
    for (path, want) in [
        (format!("/mmix/{jar}"), "PRIVATE-BUILD"),
        ("/fmix/a.txt".to_string(), "private a"),
    ] {
        let (st, _, cache, vary, body) = answered(&s, M::GET, &path, gr, None);
        assert_eq!((st, body.as_str()), (200, want), "{path}");
        assert!(
            cache.contains("private") && vary.contains("Authorization"),
            "{path}: {cache} {vary}"
        );
    }
    let (st, _, cache, _, body) = answered(&s, M::GET, "/nmix/hello", gr, None);
    let v: Value = serde_json::from_str(&body).unwrap();
    let latest = &v["dist-tags"]["latest"];
    assert_eq!((st, latest), (200, &json!("5.0.0")), "{body}");
    assert!(cache.contains("private"), "{cache}");
    let r = answered(&s, M::GET, "/v2/omix/app/manifests/1", gr, Some(OCI_M));
    assert_eq!((r.0, r.4.as_str()), (200, image.as_str()), "{r:?}");
    // cargo is told to send its token.
    let (st, _, _, _, body) = answered(&s, M::GET, "/cmix/index/config.json", gr, None);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!((st, &v["auth-required"]), (200, &json!(true)), "{body}");
    // The host's index and the API's list: none of the groups to an
    // anonymous caller or to dev; to gr, with How to use asking for a
    // token.
    for who in [None, dev] {
        let (st, _, _, _, index) = answered(&s, M::GET, "/", who, None);
        let (_, _, _, _, all) = answered(&s, M::GET, "/api/v1/repos", who, None);
        for g in &groups {
            assert!(st == 200 && !index.contains(g.as_str()), "{who:?}: {index}");
            assert!(!all.contains(g.as_str()), "{who:?}: {all}");
        }
    }
    let (st, _, _, _, index) = answered(&s, M::GET, "/", gr, None);
    assert!(
        st == 200 && index.contains("nmix") && index.contains("_authToken"),
        "{index}"
    );
}

/// A member's visibility=private is never refused: its groups are effectively
/// private at once, and public again with it. A public group of public
/// members is read by anyone, its answers kept by shared caches; once a
/// member is made private, an anonymous caller is asked to log in (cargo
/// to send its token) and a reader of the group is answered alone.
#[test]
fn effective_public_ends_when_a_member_turns_private() {
    use reqwest::Method as M;
    let s = Server::start();
    s.cli_in(&["user", "add", "gr", "--password-stdin"], "gr-password")
        .unwrap();
    let formats = [("maven", "m"), ("cargo", "c"), ("npm", "n")];
    for (f, x) in formats {
        for r in ["one", "two"] {
            let name = format!("{x}{r}");
            s.cli(&["repo", "create", &name, "-f", f, "-s", "visibility=public"])
                .unwrap();
        }
        let (g, members) = (format!("{x}g"), format!("members={x}one,{x}two"));
        s.cli(&[
            "repo",
            "create",
            &g,
            "-f",
            f,
            "-k",
            "group",
            "-s",
            &members,
            "-s",
            "visibility=public",
        ])
        .unwrap();
        s.cli(&["grant", "set", &g, "user:gr", "read"]).unwrap();
    }
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let jar = "com/acme/x/1.0/x-1.0.jar";
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/mtwo/{jar}")))
        .basic_auth("admin", Some(pw.trim()))
        .body("hello")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let (jar, badge) = (
        format!("/mg/{jar}"),
        "/.well-known/pkgpod/badges/mg/status.svg",
    );
    let gr = Some(("gr", "gr-password"));
    let config = |who: Option<(&str, &str)>| {
        let (st, _, _, _, body) = answered(&s, M::GET, "/cg/index/config.json", who, None);
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        (st, v["auth-required"].clone())
    };
    let open = || {
        let r = answered(&s, M::GET, &jar, None, None);
        assert_eq!((r.0, r.4.as_str()), (200, "hello"), "{r:?}");
        assert!(!r.2.contains("private"), "shared: {r:?}");
        let b = answered(&s, M::GET, badge, None, None);
        assert_eq!((b.0, b.2.as_str()), (200, "no-cache"), "{b:?}");
        assert_eq!(config(None), (200, json!(false)));
        assert_eq!(answered(&s, M::GET, "/ng/hello", None, None).0, 404);
    };
    open();
    for (_, x) in formats {
        s.cli(&["repo", "set", &format!("{x}one"), "visibility=private"])
            .unwrap();
    }
    let r = answered(&s, M::GET, &jar, None, None);
    let theirs = answered(&s, M::GET, "/mone/com/acme/x/1.0/x-1.0.jar", None, None);
    assert_eq!((r.0, r.1.is_some()), (401, true), "{r:?}");
    assert_eq!(r.1, theirs.1);
    assert_eq!(answered(&s, M::GET, badge, None, None).0, 404);
    assert_eq!(config(None).0, 401);
    assert_eq!(config(gr), (200, json!(true)));
    let n = answered(&s, M::GET, "/ng/hello", None, None);
    assert_eq!((n.0, n.1.is_some()), (401, true), "{n:?}");
    let r = answered(&s, M::GET, &jar, gr, None);
    assert_eq!((r.0, r.4.as_str()), (200, "hello"), "{r:?}");
    assert!(
        r.2.contains("private") && r.3.contains("Authorization"),
        "{r:?}"
    );
    for (_, x) in formats {
        s.cli(&["repo", "set", &format!("{x}one"), "visibility=public"])
            .unwrap();
    }
    open();
}

/// What a group answers for a name is revalidated, a proxy member's
/// file too (which the proxy itself has kept for an hour): a member
/// before it may come to have the name, and the group's address then
/// names that member's file, while a cache in front would still hand
/// out the one it kept, whose checksum no longer matches.
#[test]
fn group_answers_are_revalidated() {
    let s = Server::start();
    let dir = "org/lib/lib/1.0";
    let port = stub_upstream_on(
        0,
        vec![
            (
                "/org/lib/lib/maven-metadata.xml".into(),
                b"<metadata><groupId>org.lib</groupId><artifactId>lib</artifactId></metadata>"
                    .to_vec(),
            ),
            (format!("/{dir}/lib-1.0.jar"), b"UPSTREAM-JAR".to_vec()),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "mh",
        "-f",
        "maven",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "mp",
        "-f",
        "maven",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "mg",
        "-f",
        "maven",
        "-k",
        "group",
        "-s",
        "members=mh,mp",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let fetch = |path: &str, inm: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        seen(r.send().unwrap())
    };
    let jar = format!("/mg/{dir}/lib-1.0.jar");
    let first = fetch(&jar, None);
    assert_eq!(
        (first.status, first.body.as_str(), first.cache.as_str()),
        (200, "UPSTREAM-JAR", "no-cache")
    );
    let r = fetch(&jar, Some(&first.etag));
    assert_eq!((r.status, r.cache.as_str()), (304, "no-cache"));
    // The proxy alone keeps it: what its upstream released stays.
    let r = fetch(&format!("/mp/{dir}/lib-1.0.jar"), None);
    assert_eq!((r.status, r.cache.as_str()), (200, "public, max-age=3600"));
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.lib</groupId>\
               <artifactId>lib</artifactId><version>1.0</version></project>";
    for (file, body) in [("lib-1.0.pom", pom), ("lib-1.0.jar", "INTERNAL-JAR")] {
        let r = c
            .put(s.url(&format!("/mh/{dir}/{file}")))
            .basic_auth("admin", Some(pw.trim()))
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{file}");
    }
    let r = fetch(&jar, Some(&first.etag));
    assert_eq!(
        (r.status, r.body.as_str(), r.cache.as_str()),
        (200, "INTERNAL-JAR", "no-cache")
    );
    assert_ne!(r.etag, first.etag);
}

/// A hosted repository's files are asked again each time in every
/// format, as deb's pool files are (a replace or a rollback puts other
/// content at a name): here one a format's own protocol serves.
#[test]
fn hosted_package_files_are_revalidated() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "cpp",
        "-f",
        "conan",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "cpp", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let rev = "/cpp/v2/conans/hello/1.0/_/_/revisions/0123abcd/files";
    for (file, body) in [
        ("conanfile.py", "from conan import ConanFile\n"),
        ("conanmanifest.txt", "1\n"),
    ] {
        let r = c
            .put(s.url(&format!("{rev}/{file}")))
            .bearer_auth(&tok)
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{file}");
    }
    let file = s.url(&format!("{rev}/conanfile.py"));
    let r = seen(c.get(&file).send().unwrap());
    assert_eq!((r.status, r.cache.as_str()), (200, "no-cache"));
    let r = c
        .get(&file)
        .header("if-none-match", &r.etag)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 304);
}

/// Conditional requests as caches in front send them (a CDN that
/// compresses marks the ETag weak), a directory's redirect never to
/// another host, and a file its tree names but the store lost.
#[test]
fn weak_validators_redirects_and_lost_files() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "f",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let up = s.dir.path().join("up");
    std::fs::create_dir_all(&up).unwrap();
    std::fs::write(up.join("t.txt"), "lost soon").unwrap();
    s.cli(&[
        "upload",
        "f",
        up.join("t.txt").to_str().unwrap(),
        "-s",
        "path=tools/",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let fetch = |path: &str, inm: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        seen(r.send().unwrap())
    };
    let etag = fetch("/f/tools/t.txt", None).etag;
    assert!(etag.starts_with('"'), "{etag}");
    for inm in [format!("W/{etag}"), format!("\"other\", W/{etag}")] {
        assert_eq!(fetch("/f/tools/t.txt", Some(&inm)).status, 304, "{inm}");
    }
    // A 304 says how long to keep the file as the 200 does (a cache in
    // front takes that in place of what it kept), with no body, nor
    // that body's type and length.
    let r = c
        .get(s.url("/f/tools/t.txt"))
        .header("if-none-match", &etag)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 304);
    assert_eq!(r.headers()["cache-control"], "no-cache");
    for h in ["content-type", "content-length"] {
        assert!(r.headers().get(h).is_none(), "{h}: {:?}", r.headers());
    }
    assert_eq!(fetch("/f/tools/t.txt", Some("W/\"other\"")).status, 200);
    let badge = "/.well-known/pkgpod/badges/f/status.svg";
    let etag = fetch(badge, None).etag;
    assert_eq!(fetch(badge, Some(&format!("W/{etag}"))).status, 304);
    // A path beginning with // redirects within this host.
    let r = fetch("//f/tools", None);
    assert_eq!(r.status, 308);
    assert_eq!(r.location, "/f/tools/");
    // The store lost the file: an error, logged, that no cache keeps;
    // not the 404 of a path that never was.
    let h = pkgpod_deb::hash::hash_bytes(b"lost soon").sha256;
    std::fs::remove_file(
        s.dir
            .path()
            .join(format!("data/storages/main/store/{}/{h}", &h[..2])),
    )
    .unwrap();
    let r = fetch("/f/tools/t.txt", None);
    assert_eq!(r.status, 500);
    assert_eq!(r.cache, "no-store");
    let l = s
        .cli(&[
            "logs",
            "--level",
            "error",
            "--grep",
            "missing from the store",
        ])
        .unwrap();
    assert!(l.contains("tools/t.txt"), "{l}");
}
