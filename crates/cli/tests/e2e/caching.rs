// SPDX-License-Identifier: AGPL-3.0-only

//! HTTP caching: cache classes, validators and revalidation, and what
//! shared caches may keep.

use std::path::Path;

use pkgpod_deb::testutil::{build_deb, have};
use reqwest::Method as M;
use serde_json::{Value, json};

use crate::common::*;

const YEAR: &str = "public, max-age=31536000, immutable";

const MINE: &str = "private, max-age=31536000, immutable";

const HOUR: &str = "public, max-age=3600";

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

/// A GET (with If-None-Match `inm`) of `path`: its status and the
/// headers these tests look at.
fn fetch(s: &Server, path: &str, auth: Option<(&str, &str)>, inm: Option<&str>) -> Seen {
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
fn mirror_with(s: &Server, name: &str, format: &str, files: &[(&str, &str)]) {
    let source = "source=rsync://127.0.0.1:9/m/";
    s.mkrepo(&format!(
        "{name} --format {format} -k mirror -s {source} -s visibility=public"
    ));
    let tree = s.dir.path().join("data/storages/main/trees").join(name);
    for (path, body) in files {
        let p = tree.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
}

/// The store loses the file of content `data`, which a version names.
fn lose(s: &Server, data: &[u8]) {
    let h = pkgpod_deb::hash::hash_bytes(data).sha256;
    let at = format!("data/storages/main/store/{}/{h}", &h[..2]);
    std::fs::remove_file(s.dir.path().join(at)).unwrap();
}

/// npm's hello `version` published to `repo` as `auth`: the answer.
fn npm_publish(s: &Server, repo: &str, version: &str, auth: (&str, &str)) -> Seen {
    let tgz = format!("hello {version}").into_bytes();
    let doc = json!({
        "name": "hello",
        "versions": {version: {"name": "hello", "version": version}},
        "dist-tags": {"latest": version},
        "_attachments": {
            format!("hello-{version}.tgz"): {"data": b64(&tgz), "length": tgz.len()}
        },
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/{repo}/hello")))
        .basic_auth(auth.0, Some(auth.1))
        .json(&doc);
    seen(r.send().unwrap())
}

/// A tree's files are kept as their own format's rows say, never
/// another format's: deb's `dists/` rule is not an apk mirror's, an rpm
/// mirror's or a files mirror's, which revalidates every file. What a
/// format names by its content is kept a year, hosted or mirrored
/// (deb's by-hash; rpm's `<sha256>-*` repodata, `*.xml.gz` and
/// `*.sqlite.bz2`, by rpm's own rule, which another name under
/// repodata/ is not), by shared caches only where the repository is
/// public; indexes (Release, InRelease, Packages, repomd.xml, APKINDEX)
/// are revalidated, and a hosted repository's other files, a package
/// in a pool directory named by-hash too; a mirror's other files are
/// kept an hour.
#[test]
fn tree_cache_by_each_format_s_rules() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = ("admin", pw.as_str());
    let hex = "ab".repeat(32);
    let primary = format!("el/repodata/{hex}-primary.xml.gz");
    let sqlite = format!("el/repodata/{hex}-primary.sqlite.bz2");
    let by_hash = format!("dists/x/main/binary-amd64/by-hash/SHA256/{hex}");
    let pool = "pool/main/b/by-hash/by-hash_1.0_all.deb";
    let fmir = [
        ("images/disk.img", "disk"),
        ("dists/x/InRelease", "a file"),
        (&by_hash, "a file"),
    ];
    mirror_with(&s, "fmir", "files", &fmir);
    let dmir = [
        ("dists/x/Release", "release"),
        ("dists/x/InRelease", "release"),
        ("dists/x/main/binary-amd64/Packages", "index"),
        ("dists/x/main/binary-amd64/Packages.xz", "index"),
        (&by_hash, "index"),
        (pool, "package"),
        (&primary, "not rpm's"),
        ("README", "readme"),
    ];
    mirror_with(&s, "dmir", "deb", &dmir);
    let amir = [
        ("v3.22/main/x86_64/APKINDEX.tar.gz", "index"),
        ("v3.22/main/x86_64/hello-1.0-r0.apk", "apk"),
        ("dists/x/InRelease", "not deb's"),
        ("pool/main/h/hello.deb", "not deb's"),
    ];
    mirror_with(&s, "amir", "apk", &amir);
    let rpms: [(&str, &str); 7] = [
        (primary.as_str(), "primary"),
        (sqlite.as_str(), "primary"),
        ("el/repodata/repomd.xml", "repomd"),
        ("el/repodata/comps-f40.xml", "comps"),
        ("el/hello-1.0-1.noarch.rpm", "rpm"),
        ("dists/x/InRelease", "not deb's"),
        ("SHA256SUMS", "sums"),
    ];
    mirror_with(&s, "rmir", "rpm", &rpms);
    mirror_with(&s, "rmirp", "rpm", &rpms);
    s.cli(&["repo", "set", "rmirp", "visibility=private"])
        .unwrap();
    // Hosted rpm repositories, one public and one private.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    let rpm = std::fs::read(fixtures.join("hello-rpm-1.0-1.noarch.rpm")).unwrap();
    for (name, vis) in [("rpub", "public"), ("rpriv", "private")] {
        s.mkrepo(&format!(
            "{name} --format rpm -s sign=false -s visibility={vis}"
        ));
        let at = s.url(&format!("/{name}/upload?group=el"));
        let (st, out) = put_with(&at, admin, rpm.clone());
        assert_eq!(st, 201, "{name}: {out}");
    }
    let named = |repo: &str| {
        let repomd = fetch(
            &s,
            &format!("/{repo}/el/repodata/repomd.xml"),
            Some(admin),
            None,
        );
        let href = repomd.body.split("href=\"").skip(1);
        let mut href = href.map(|h| h.split('"').next().unwrap());
        let primary = href.find(|h| h.ends_with("-primary.xml.gz")).unwrap();
        format!("/{repo}/el/{primary}")
    };
    let no = "no-cache";
    let theirs = "private, no-cache";
    // (path, private, Cache-Control)
    let mut rows: Vec<(String, bool, &str)> = vec![
        ("/fmir/images/disk.img".into(), false, no),
        ("/fmir/dists/x/InRelease".into(), false, no),
        (format!("/fmir/{by_hash}"), false, no),
        ("/dmir/dists/x/Release".into(), false, no),
        ("/dmir/dists/x/InRelease".into(), false, no),
        ("/dmir/dists/x/main/binary-amd64/Packages".into(), false, no),
        (
            "/dmir/dists/x/main/binary-amd64/Packages.xz".into(),
            false,
            no,
        ),
        (format!("/dmir/{by_hash}"), false, YEAR),
        (format!("/dmir/{pool}"), false, no),
        (format!("/dmir/{primary}"), false, HOUR),
        ("/dmir/README".into(), false, HOUR),
        ("/amir/v3.22/main/x86_64/APKINDEX.tar.gz".into(), false, no),
        (
            "/amir/v3.22/main/x86_64/hello-1.0-r0.apk".into(),
            false,
            HOUR,
        ),
        ("/amir/dists/x/InRelease".into(), false, HOUR),
        ("/amir/pool/main/h/hello.deb".into(), false, HOUR),
        (format!("/rmir/{primary}"), false, YEAR),
        (format!("/rmir/{sqlite}"), false, YEAR),
        ("/rmir/el/repodata/repomd.xml".into(), false, no),
        ("/rmir/el/repodata/comps-f40.xml".into(), false, HOUR),
        ("/rmir/el/hello-1.0-1.noarch.rpm".into(), false, HOUR),
        ("/rmir/dists/x/InRelease".into(), false, HOUR),
        ("/rmir/SHA256SUMS".into(), false, no),
        (format!("/rmirp/{primary}"), true, MINE),
        ("/rmirp/el/repodata/repomd.xml".into(), true, theirs),
        (named("rpub"), false, YEAR),
        ("/rpub/el/repodata/repomd.xml".into(), false, no),
        (
            "/rpub/el/Packages/hello-rpm-1.0-1.noarch.rpm".into(),
            false,
            no,
        ),
        (named("rpriv"), true, MINE),
        ("/rpriv/el/repodata/repomd.xml".into(), true, theirs),
    ];
    // A hosted deb repository, signed, with a source named by-hash.
    if have("dpkg-deb") {
        s.cli(&["key", "generate", "main", "acme <acme@example.invalid>"])
            .unwrap();
        s.mkrepo("debs -s visibility=public");
        s.cli(&["op", "debs", "dist-set", "name=noble", "-y"])
            .unwrap();
        let debs = s.dir.path().join("debs");
        std::fs::create_dir_all(&debs).unwrap();
        let deb = build_deb(&debs, "by-hash", "1.0", "all", "xz", "");
        s.cli(&["upload", "debs", deb.to_str().unwrap()]).unwrap();
        let packages = "/debs/dists/noble/main/binary-all/Packages";
        let index = fetch(&s, packages, None, None).body;
        let filename = index.lines().find_map(|l| l.strip_prefix("Filename: "));
        assert_eq!(filename, Some(pool));
        let release = fetch(&s, "/debs/dists/noble/Release", None, None).body;
        let sha = release_sha256(&release, "main/binary-all/Packages");
        let by_hash = format!("/debs/dists/noble/main/binary-all/by-hash/SHA256/{sha}");
        rows.extend([
            ("/debs/dists/noble/Release".into(), false, no),
            ("/debs/dists/noble/InRelease".into(), false, no),
            (packages.into(), false, no),
            (by_hash, false, YEAR),
            (format!("/debs/{pool}"), false, no),
        ]);
    }
    for (path, private, want) in &rows {
        let auth = private.then_some(admin);
        let r = fetch(&s, path, auth, None);
        assert_eq!((r.status, r.cache.as_str()), (200, *want), "{path}");
        let vary = r.vary.contains("Authorization");
        assert_eq!(vary, *private, "{path}: {}", r.vary);
        // Its 304 says the same.
        let n = fetch(&s, path, auth, Some(&r.etag));
        assert_eq!(
            (n.status, n.cache.as_str(), n.etag.as_str()),
            (304, *want, r.etag.as_str()),
            "{path}"
        );
        if *private {
            assert_eq!(fetch(&s, path, None, None).status, 401, "{path}");
        }
    }
}

/// Answers of each kind of repository, for the cache class tests: the
/// files repositories fh (public: docs/hello.txt, docs/lost.txt) and
/// fp (private: docs/hello.txt), fh's group fg; npm's js with hello
/// 1.0.0 and its group jg; conan's cn; cargo's crates; a deb mirror
/// dmir; rmir, a deb mirror re-signed by its own key; mp, a maven
/// proxy. The answer to the npm publish, by `admin`.
fn answers_of_each_kind(s: &Server, admin: (&str, &str)) -> Seen {
    s.mkrepo("fh --format files -s visibility=public");
    s.mkrepo("fp --format files");
    s.mkrepo("fg --format files -k group -s members=fh -s visibility=public");
    s.mkrepo("js --format npm -s visibility=public");
    s.mkrepo("jg --format npm -k group -s members=js -s visibility=public");
    s.mkrepo("cn --format conan -s visibility=public");
    s.mkrepo("crates --format cargo -s visibility=public");
    for (r, f) in [
        ("fh", "docs/hello.txt"),
        ("fh", "docs/lost.txt"),
        ("fp", "docs/hello.txt"),
    ] {
        let (st, out) = put_with(&s.url(&format!("/{r}/{f}")), admin, format!("{f} of acme"));
        assert_eq!(st, 201, "{r} {f}: {out}");
    }
    // An npm package, its packument made per request.
    let publish = npm_publish(s, "js", "1.0.0", admin);
    assert_eq!(publish.status, 201, "{}", publish.body);
    let hex = "ab".repeat(32);
    let dmir = [
        ("dists/x/InRelease", "release"),
        (&format!("dists/x/main/by-hash/SHA256/{hex}"), "index"),
        ("README", "readme"),
        ("pool/main/h/hello_1.0_all.deb", "deb"),
    ];
    mirror_with(s, "dmir", "deb", &dmir);
    s.cli(&["key", "generate", "ours", "acme <acme@example.invalid>"])
        .unwrap();
    let keyring = format!("keyring={}", s.cli(&["key", "public", "ours"]).unwrap());
    let mut args = vec!["repo", "create", "rmir", "-k", "mirror"];
    for set in [
        "source=http://127.0.0.1:9/",
        "dists=x",
        "resign=true",
        "key=ours",
        &keyring,
        "visibility=public",
    ] {
        args.extend(["-s", set]);
    }
    s.cli(&args).unwrap();
    let port = stub_upstream_on(vec![
        (
            "/org/acme/hello/maven-metadata.xml".into(),
            b"<metadata><groupId>org.acme</groupId></metadata>".to_vec(),
        ),
        (
            "/org/acme/hello/1.0.0/hello-1.0.0.jar".into(),
            b"JAR".to_vec(),
        ),
    ]);
    let upstream = format!("upstream=http://127.0.0.1:{port}/");
    s.mkrepo(&format!(
        "mp --format maven -k proxy -s {upstream} -s visibility=public"
    ));
    publish
}

/// A conditional GET of each kind of answer, of a tree, a format's
/// document, a proxy, a group and a badge, with credentials and
/// without: its 304 carries the GET's Cache-Control, ETag and Vary, and
/// nothing of a body (no Content-Type, no Content-Length).
#[test]
fn cache_class_304_carries_the_get_s_headers() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = ("admin", pw.as_str());
    answers_of_each_kind(&s, admin);
    let c = reqwest::blocking::Client::new();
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
            let v = r.headers().get_all(k).iter();
            let v: Vec<_> = v.map(|v| v.to_str().unwrap()).collect();
            v.join(", ")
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
        ("/mp/org/acme/hello/1.0.0/hello-1.0.0.jar", HOUR),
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
    let console = Browser::admin(&s, "pk", "pk-password");
    let download = |inm: Option<&str>| {
        let mut r = console.get("/r/fh/file?path=docs%2Fhello.txt&served=1");
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        let r = r.send().unwrap();
        let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
        let h = |k: &str| h(k).unwrap_or_default();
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
    let pw = admin_password(&s);
    let admin = ("admin", pw.as_str());
    let publish = answers_of_each_kind(&s, admin);
    // An answer to a write, with credentials: the client's alone.
    let answer = (publish.status, publish.cache.as_str());
    assert_eq!(answer, (201, "private, no-cache"));
    let tok = s.mktoken("ci --repos cn");
    lose(&s, b"docs/lost.txt of acme");
    let by_hash = format!("/dmir/dists/x/main/by-hash/SHA256/{}", "ab".repeat(32));
    let (anon, token) = (None, Some(("token", tok.as_str())));
    let (meta, jar) = (
        "/mp/org/acme/hello/maven-metadata.xml",
        "/mp/org/acme/hello/1.0.0/hello-1.0.0.jar",
    );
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
        ("Content", &by_hash, anon, 200, YEAR),
        ("Index", "/fh/docs/", anon, 200, "no-cache"),
        ("Index", "/js/hello", anon, 200, "no-cache"),
        ("Index", "/jg/hello", anon, 200, "no-cache"),
        ("Index", "/fg/docs/", anon, 200, "no-cache"),
        // The host's index lists what the caller may read: its own.
        ("Index", "/", anon, 200, "private, no-cache"),
        ("Tree", "/dmir/dists/x/InRelease", anon, 200, "no-cache"),
        ("Tree", "/dmir/README", anon, 200, HOUR),
        ("Upstream meta", meta, anon, 200, "no-cache"),
        ("Upstream file", jar, anon, 200, HOUR),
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
        let r = fetch(&s, path, auth, None);
        assert_eq!((r.status, r.cache.as_str()), (st, cc), "{class} {path}");
        // Never shared with another caller.
        if cc == "no-store" && auth.is_some() {
            let vary = r.vary.contains("Authorization");
            assert!(vary, "{class} {path}: {}", r.vary);
        }
    }
    // A token given back is the caller's own.
    let r = fetch(&s, "/cn/v2/users/authenticate", token, None);
    assert_eq!(r.body, tok);
}

/// An index's by-hash name stays served once a new version replaces the
/// index, as Debian's archive keeps them: from the versions kept before
/// the one asked, however long ago they were replaced, never a later
/// one's (through a label or a version number, that version's own and
/// those before it); not once retention took them. Nothing else is
/// kept so: a file put beside the archive under a by-hash directory, a
/// files repository's. Readers that fetch as apt does while uploads
/// make versions get every index an InRelease they read lists, with
/// that content.
#[test]
fn cache_class_by_hash_kept_with_its_versions_while_versions_change() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    let uid = "pkgpod e2e <e2e@example.invalid>";
    s.cli(&["key", "generate", "main", uid]).unwrap();
    s.mkrepo("busy -s visibility=public");
    s.cli(&["op", "busy", "dist-set", "name=stable", "-y"])
        .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let upload = |name: &str| {
        let d = build_deb(&debs, name, "1", "amd64", "xz", "");
        s.cli(&["upload", "busy", d.to_str().unwrap()]).unwrap();
    };
    upload("first");
    s.cli(&["label", "set", "busy", "first"]).unwrap();
    let idx = "main/binary-amd64/Packages.xz";
    let by_hash = |at: &str, sha: &str| {
        format!("/busy/{at}dists/stable/main/binary-amd64/by-hash/SHA256/{sha}")
    };
    // A GET of `path`: its status and, served (kept a year), the SHA-256
    // of its body.
    let sha_of = |path: &str| {
        let r = reqwest::blocking::get(s.url(path)).unwrap();
        let st = r.status().as_u16();
        let cc = r.headers().get("cache-control").cloned();
        let sha = pkgpod_deb::hash::hash_bytes(&r.bytes().unwrap()).sha256;
        if st == 200 {
            assert_eq!(cc.unwrap(), YEAR, "{path}");
        }
        (st, (st == 200).then_some(sha))
    };

    // A client read the Release of one version; a new version comes;
    // what either lists is there by hash, with its content.
    let rel = fetch(&s, "/busy/dists/stable/Release", None, None).body;
    let old = release_sha256(&rel, idx);
    upload("second");
    let rel2 = fetch(&s, "/busy/dists/stable/Release", None, None).body;
    let new = release_sha256(&rel2, idx);
    assert_ne!(new, old);
    for sha in [&old, &new] {
        assert_eq!(sha_of(&by_hash("", sha)), (200, Some(sha.clone())));
    }
    let zero = "0".repeat(64);
    assert_eq!(sha_of(&by_hash("", &zero)).0, 404);
    // A label's version: its own and those before it, not a later one's;
    // a version number likewise.
    let seq = |i: usize| s.json(&["versions", "busy"])[i]["seq"].as_i64().unwrap();
    let (second, first) = (seq(0), seq(1));
    for (at, sha, want) in [
        ("@first/".to_string(), &old, 200),
        ("@first/".into(), &new, 404),
        (format!("@{first}/"), &old, 200),
        (format!("@{first}/"), &new, 404),
        (format!("@{second}/"), &old, 200),
        (format!("@{second}/"), &new, 200),
    ] {
        assert_eq!(sha_of(&by_hash(&at, sha)).0, want, "{at} {sha}");
    }
    // Kept while a version that listed it is kept, however long ago it
    // was replaced; not once retention took them.
    let busy = "(SELECT id FROM repos WHERE name = 'busy')";
    let aged = format!(
        "UPDATE versions SET created = created - 2 * 86400,
             replaced = replaced - 2 * 86400 WHERE repo = {busy}"
    );
    sql(&s, &aged);
    assert_eq!(sha_of(&by_hash("", &old)), (200, Some(old.clone())));
    s.cli(&["label", "delete", "busy", "first", "-y"]).unwrap();
    let taken = format!("DELETE FROM versions WHERE repo = {busy} AND seq < {second}");
    sql(&s, &taken);
    assert_eq!(sha_of(&by_hash("", &old)).0, 404, "its versions taken");
    assert_eq!(sha_of(&by_hash("", &new)).0, 200);

    // A file beside the archive under a by-hash directory, and a files
    // repository's, are not named by their content: revalidated, and not
    // found once removed.
    s.mkrepo("fbh --format files -s visibility=public");
    let hex = "ab".repeat(32);
    for (repo, path, state) in [
        ("busy", format!("docs/by-hash/SHA256/{hex}"), "extra/"),
        ("fbh", format!("dists/x/by-hash/SHA256/{hex}"), ""),
    ] {
        s.upload_text(repo, &path, "acme");
        let at = format!("/{repo}/{path}");
        let r = fetch(&s, &at, None, None);
        assert_eq!((r.status, r.cache.as_str()), (200, "no-cache"), "{at}");
        s.cli(&["rm", repo, &format!("{state}{path}"), "-y"])
            .unwrap();
        assert_eq!(fetch(&s, &at, None, None).status, 404, "{at}");
    }

    // Readers fetching as apt does while uploads make versions: every
    // index listed is served, with that content.
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|sc| {
        let readers: Vec<_> = (0..4)
            .map(|_| {
                sc.spawn(|| {
                    let c = reqwest::blocking::Client::new();
                    let mut n = 0;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let r = c.get(s.url("/busy/dists/stable/InRelease")).send();
                        let sha = release_sha256(&r.unwrap().text().unwrap(), idx);
                        let r = c.get(s.url(&by_hash("", &sha))).send().unwrap();
                        assert_eq!(r.status().as_u16(), 200, "{sha} listed");
                        let b = r.bytes().unwrap();
                        assert_eq!(pkgpod_deb::hash::hash_bytes(&b).sha256, sha);
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        for i in 0..8 {
            upload(&format!("load{i}"));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let reads: usize = readers.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(reads > 8, "{reads} reads");
    });
}

/// An rpm repository's repodata, named by its content, stays served
/// once a new version replaces it, as deb's by-hash names do: dnf reads
/// repomd.xml, then the files it lists, and an upload may come in
/// between. From the versions kept before the one asked, however long
/// ago they were replaced, never a later one's (through a label or a
/// version number, that version's own and those before it); not once
/// retention took them. Readers that fetch as dnf does while uploads
/// make versions get every file a repomd.xml they read lists, with that
/// content.
#[test]
fn cache_class_rpm_repodata_kept_with_its_versions_while_versions_change() {
    let s = Server::start();
    let tok = crate::formats::repo_token(&s, "rp --format rpm -s sign=false -s visibility=public");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    let tool = "tool-rpm-0.1-1.x86_64.rpm";
    let upload = |file: &str| {
        let rpm = std::fs::read(fixtures.join(file)).unwrap();
        let (st, out) = crate::formats::put_as(&s, "/rp/upload?group=el", &tok, rpm);
        assert_eq!(st, 201, "{file}: {out}");
    };
    // The names a repomd.xml lists under repodata/.
    let listed = |repomd: &str| -> Vec<String> {
        repomd
            .split("<location href=\"repodata/")
            .skip(1)
            .map(|x| x.split('"').next().unwrap().to_string())
            .collect()
    };
    let repomd = |at: &str| fetch(&s, &format!("/rp/{at}el/repodata/repomd.xml"), None, None).body;
    // A GET of `name` in el/repodata/ through `at`: its status and,
    // served (kept a year), whether its body's SHA-256 is the one its
    // name says.
    let get = |at: &str, name: &str| {
        let path = format!("/rp/{at}el/repodata/{name}");
        let r = reqwest::blocking::get(s.url(&path)).unwrap();
        let st = r.status().as_u16();
        let cc = r.headers().get("cache-control").cloned();
        let sha = pkgpod_deb::hash::hash_bytes(&r.bytes().unwrap()).sha256;
        if st == 200 {
            assert_eq!(cc.unwrap(), YEAR, "{path}");
            assert!(name.starts_with(&format!("{sha}-")), "{path}: {sha}");
        }
        st
    };
    upload("hello-rpm-1.0-1.noarch.rpm");
    s.cli(&["label", "set", "rp", "first"]).unwrap();

    // A client read the repomd.xml of one version; a new version comes;
    // what either lists is there, with its content.
    let old = listed(&repomd(""));
    upload("hello-rpm-1.1-1.noarch.rpm");
    let new = listed(&repomd(""));
    assert_eq!((old.len(), new.len()), (3, 3));
    assert!(old.iter().all(|n| !new.contains(n)), "{old:?} {new:?}");
    for name in old.iter().chain(&new) {
        assert_eq!(get("", name), 200, "{name}");
    }
    let zero = format!("{}-primary.xml.gz", "0".repeat(64));
    assert_eq!(get("", &zero), 404);
    // A label's version: its own and those before it, not a later one's;
    // a version number likewise.
    let seq = |i: usize| s.json(&["versions", "rp"])[i]["seq"].as_i64().unwrap();
    let (second, first) = (seq(0), seq(1));
    for (at, names, want) in [
        ("@first/".to_string(), &old, 200),
        ("@first/".into(), &new, 404),
        (format!("@{first}/"), &old, 200),
        (format!("@{first}/"), &new, 404),
        (format!("@{second}/"), &old, 200),
        (format!("@{second}/"), &new, 200),
    ] {
        for name in names {
            assert_eq!(get(&at, name), want, "{at} {name}");
        }
    }
    // Kept while a version that listed it is kept, however long ago it
    // was replaced; not once retention took them.
    let rp = "(SELECT id FROM repos WHERE name = 'rp')";
    let aged = format!(
        "UPDATE versions SET created = created - 2 * 86400,
             replaced = replaced - 2 * 86400 WHERE repo = {rp}"
    );
    sql(&s, &aged);
    assert_eq!(get("", &old[0]), 200);
    s.cli(&["label", "delete", "rp", "first", "-y"]).unwrap();
    let taken = format!("DELETE FROM versions WHERE repo = {rp} AND seq < {second}");
    sql(&s, &taken);
    assert_eq!(get("", &old[0]), 404, "its versions taken");
    assert_eq!(get("", &new[0]), 200);
    // Not every name under repodata/: one not named by its content is
    // only the version's own.
    assert_eq!(get("", "comps.xml"), 404);

    // Readers fetching as dnf does while uploads and removals make
    // versions: every file listed is served, with that content.
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|sc| {
        let readers: Vec<_> = (0..4)
            .map(|_| {
                sc.spawn(|| {
                    let c = reqwest::blocking::Client::new();
                    let mut n = 0;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let at = s.url("/rp/el/repodata/repomd.xml");
                        let names = listed(&c.get(at).send().unwrap().text().unwrap());
                        assert_eq!(names.len(), 3);
                        for name in names {
                            let at = s.url(&format!("/rp/el/repodata/{name}"));
                            let r = c.get(at).send().unwrap();
                            assert_eq!(r.status().as_u16(), 200, "{name} listed");
                            let sha = pkgpod_deb::hash::hash_bytes(&r.bytes().unwrap()).sha256;
                            assert!(name.starts_with(&format!("{sha}-")), "{name}: {sha}");
                        }
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        for _ in 0..4 {
            upload(tool);
            s.cli(&["rm", "rp", &format!("el/{tool}"), "-y"]).unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let reads: usize = readers.into_iter().map(|h| h.join().unwrap()).sum();
        assert!(reads > 8, "{reads} reads");
    });
}

/// What is made for each request at a registry's address is asked for
/// again each time: the note at a hosted repository's, a proxy's or a
/// group's address (it names the address it was asked at, and a
/// setting changed since may change it); cargo's config.json of a proxy
/// and of a group, with an ETag of what is sent and a 304 to an
/// If-None-Match that names it; the search a group merges from its
/// members, npm's and cargo's.
#[test]
fn index_etag_notes_configs_and_group_searches_are_no_cache() {
    let s = Server::start();
    let dead = format!("upstream=http://127.0.0.1:{}/", dead_port());
    let hosted = [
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
    ];
    for (name, f) in hosted {
        s.mkrepo(&format!("{name} --format {f} -s visibility=public"));
    }
    for more in [
        format!("np --format npm -k proxy -s {dead}"),
        "ng --format npm -k group -s members=npmr,np".into(),
        "ngr --format npm -k group -s members=npmr".into(),
        format!("cp --format cargo -k proxy -s {dead}"),
        "cg --format cargo -k group -s members=crates".into(),
    ] {
        s.mkrepo(&format!("{more} -s visibility=public"));
    }
    let c = reqwest::blocking::Client::new();
    let mut wrong = Vec::new();
    let notes = hosted.iter().map(|(name, _)| *name);
    for name in notes.chain(["np", "ng"]) {
        for method in [M::GET, M::HEAD] {
            let r = c.request(method.clone(), s.url(&format!("/{name}/")));
            let r = r.send().unwrap();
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
    for path in ["/cp/index/config.json", "/cg/index/config.json"] {
        wrong.extend(index_etag_wrongs(&c, &s.url(path), "application/json"));
    }
    for path in ["/cg/api/v1/crates?q=hello", "/ngr/-/v1/search?text=hello"] {
        let r = fetch(&s, path, None, None);
        if (r.status, r.cache.as_str()) != (200, "no-cache") {
            wrong.push(format!("GET {path}: {} {:?}", r.status, r.cache));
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
        s.mkrepo(&format!(
            "{name} -s sign=false -s {}",
            visibility_of(public)
        ));
        s.cli(&["op", name, "dist-set", "name=noble", "-y"])
            .unwrap();
    }
    let tok = s.mktoken("r --repos pd,pubd");
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let one = build_deb(&debs, "hello", "1.0", "all", "xz", "");
    for name in ["pd", "pubd"] {
        s.cli(&["upload", name, one.to_str().unwrap()]).unwrap();
    }
    let fetch = |path: &str, auth: bool, inm: Option<&str>| {
        fetch(&s, path, auth.then_some(("token", tok.as_str())), inm)
    };
    let packages = fetch("/pubd/dists/noble/main/binary-all/Packages", false, None);
    let pool = packages
        .body
        .lines()
        .find_map(|l| l.strip_prefix("Filename: "));
    let pool = pool.unwrap().to_string();
    let release = fetch("/pubd/dists/noble/Release", false, None).body;
    let by_hash = format!(
        "dists/noble/main/binary-all/by-hash/SHA256/{}",
        release_sha256(&release, "main/binary-all/Packages")
    );
    // A public repository to anyone: kept by any cache.
    let r = fetch(&format!("/pubd/{by_hash}"), false, None);
    let got = (r.status, r.cache.as_str(), r.vary.as_str());
    assert_eq!(got, (200, YEAR, ""));
    // To a caller with credentials, or of a private repository: by the
    // client only, and never the answer to another Authorization.
    for repo in ["pubd", "pd"] {
        let r = fetch(&format!("/{repo}/{by_hash}"), true, None);
        assert_eq!((r.status, r.cache.as_str()), (200, MINE), "{repo}");
        assert!(r.vary.contains("Authorization"), "{repo}: {}", r.vary);
        let r = fetch(&format!("/{repo}/{pool}"), true, None);
        assert_eq!(r.status, 200, "{repo}");
        assert!(r.vary.contains("Authorization"), "{repo}: {}", r.vary);
    }
    // A console download goes by a session cookie: the browser's only,
    // even of a public repository; what is named by its content is kept
    // there too.
    let console = Browser::admin(&s, "pk", "pk-password");
    for (path, want) in [(&pool, "private, no-cache"), (&by_hash, MINE)] {
        let at = format!("/r/pubd/file?path={}&served=1", path.replace('/', "%2F"));
        let r = seen(console.get(&at).send().unwrap());
        assert_eq!((r.status, r.cache.as_str()), (200, want), "{path}");
    }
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
    let two = two.to_str().unwrap();
    s.cli(&["upload", "pubd", two, "-s", "replace=true"])
        .unwrap();
    let r = fetch(&format!("/pubd/{pool}"), false, Some(&old));
    assert_eq!(r.status, 200);
    assert_ne!(r.etag, old);
    assert_eq!(r.cache, "no-cache");
}

/// A caller's answer: (status, challenge, cache-control, vary, body).
type Answered = (u16, Option<String>, String, String, String);

/// Asks `path` of server `s` (an /api/ path of its API) by `m`, as
/// `who` (a user and its password) or anonymously, with `accept`.
fn answered(
    s: &Server,
    m: M,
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
        let v = r.headers().get_all(k).iter();
        let v: Vec<_> = v.filter_map(|v| v.to_str().ok()).collect();
        v.join(", ")
    };
    let challenge = Some(h("www-authenticate")).filter(|c| !c.is_empty());
    let (st, cache, vary) = (r.status().as_u16(), h("cache-control"), h("vary"));
    (st, challenge, cache, vary, r.text().unwrap())
}

/// A group is public only when its own setting says so and every member
/// it lists is there and public: its effective public. A public group
/// with a private member is read as a private repository is, in every
/// format: an anonymous caller is asked to log in, with the format's
/// challenge, and one who logged in without a role on it is told it is
/// not there; neither finds it on the host's index, in the API or on a
/// badge. Whoever may read the group reads every member through it, the
/// private one too: the answers are theirs alone (kept from shared
/// caches, apart by Authorization), and How to install asks for a token.
#[test]
fn effective_public_group_with_a_private_member_is_read_as_private() {
    let s = Server::start();
    for u in ["gr", "dev"] {
        let pw = format!("{u}-password");
        s.cli_in(&["user", "create", u, "--password-stdin"], &pw)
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
        s.mkrepo(&format!("{x}pub --format {f} -s visibility=public"));
        s.mkrepo(&format!("{x}sec --format {f} -s visibility=public"));
        let group = format!("--format {f} -k group -s members={x}sec,{x}pub");
        s.mkrepo(&format!("{x}mix {group} -s visibility=public"));
        let group = format!("--format {f} -k group -s members={x}pub");
        s.mkrepo(&format!("{x}shut {group} -s visibility=private"));
        s.cli(&["repo", "set", &format!("{x}sec"), "visibility=private"])
            .unwrap();
        s.cli(&["grant", "set", &format!("{x}mix"), "user:gr", "read"])
            .unwrap();
    }
    let groups = formats.map(|(_, x)| format!("{x}mix"));
    let pw = admin_password(&s);
    let admin = ("admin", pw.as_str());
    // What the private member and the public one have of one name.
    for (r, v) in [("nsec", "5.0.0"), ("npub", "1.0.0")] {
        let p = npm_publish(&s, r, v, admin);
        assert_eq!(p.status, 201, "{r}: {}", p.body);
    }
    let jar = "com/acme/x/1.0/x-1.0.jar";
    for (p, body) in [
        (format!("/msec/{jar}"), "PRIVATE-BUILD"),
        (format!("/mpub/{jar}"), "PUBLIC-SQUAT"),
        ("/fsec/a.txt".to_string(), "private a"),
        ("/fpub/a.txt".to_string(), "public a"),
    ] {
        assert_eq!(put_with(&s.url(&p), admin, body).0, 201, "{p}");
    }
    let tok = s.mktoken("push --repos osec --write");
    let (image, _, _) = Reg::of(&s, Some(&tok)).push_image("osec/app", "1", b"private layer");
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
        let got = (anon.0, anon.1.is_some());
        assert_eq!(got, (401, true), "{f} {path} anonymously: {anon:?}");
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
        let got = (b.0, b.2.as_str());
        assert_eq!(got, (200, "private, no-cache"), "{badge}: {b:?}");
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
        let got = (st, &v["visibility"]);
        assert_eq!(got, (200, &json!("private")), "{status}: {body}");
    }
    // gr reads the private member through the group, first as it is
    // listed; the answers are asked for again each time (a rollback may
    // change them) and kept from shared caches.
    for (path, want) in [
        (format!("/mmix/{jar}"), "PRIVATE-BUILD"),
        ("/fmix/a.txt".to_string(), "private a"),
    ] {
        let (st, _, cache, vary, body) = answered(&s, M::GET, &path, gr, None);
        assert_eq!((st, body.as_str()), (200, want), "{path}");
        assert_eq!(cache, "private, no-cache", "{path}");
        assert!(vary.contains("Authorization"), "{path}: {vary}");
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
    // anonymous caller or to dev; to gr, with How to install asking for a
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

/// A member's visibility=private is never refused: its groups are
/// effectively private at once, and public again with it. A public
/// group of public members is read by anyone, its answers kept by
/// shared caches and alike to every caller; once a member is made
/// private, an anonymous caller is asked to log in (cargo to send its
/// token) and a reader of the group is answered alone.
#[test]
fn effective_public_ends_when_a_member_turns_private() {
    let s = Server::start();
    s.cli_in(&["user", "create", "gr", "--password-stdin"], "gr-password")
        .unwrap();
    let formats = [("maven", "m"), ("cargo", "c"), ("npm", "n")];
    for (f, x) in formats {
        s.mkrepo(&format!("{x}one --format {f} -s visibility=public"));
        s.mkrepo(&format!("{x}two --format {f} -s visibility=public"));
        let group = format!("--format {f} -k group -s members={x}one,{x}two");
        s.mkrepo(&format!("{x}g {group} -s visibility=public"));
        s.cli(&["grant", "set", &format!("{x}g"), "user:gr", "read"])
            .unwrap();
    }
    let pw = admin_password(&s);
    let jar = "com/acme/x/1.0/x-1.0.jar";
    let (st, out) = put_with(&s.url(&format!("/mtwo/{jar}")), ("admin", &pw), "hello");
    assert_eq!(st, 201, "{out}");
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
        let got = (r.0, r.4.as_str(), r.2.as_str(), r.3.as_str());
        assert_eq!(got, (200, "hello", "no-cache", ""), "shared: {r:?}");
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
    let mine = r.2.contains("private") && r.3.contains("Authorization");
    assert!(mine, "{r:?}");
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
    let port = stub_upstream_on(vec![
        (
            "/org/lib/lib/maven-metadata.xml".into(),
            b"<metadata><groupId>org.lib</groupId><artifactId>lib</artifactId></metadata>".to_vec(),
        ),
        (format!("/{dir}/lib-1.0.jar"), b"UPSTREAM-JAR".to_vec()),
    ]);
    s.mkrepo("mh --format maven -s visibility=public");
    let upstream = format!("upstream=http://127.0.0.1:{port}/");
    s.mkrepo(&format!(
        "mp --format maven -k proxy -s {upstream} -s visibility=public"
    ));
    s.mkrepo("mg --format maven -k group -s members=mh,mp -s visibility=public");
    let jar = format!("/mg/{dir}/lib-1.0.jar");
    let first = fetch(&s, &jar, None, None);
    let got = (first.status, first.body.as_str(), first.cache.as_str());
    assert_eq!(got, (200, "UPSTREAM-JAR", "no-cache"));
    let r = fetch(&s, &jar, None, Some(&first.etag));
    assert_eq!((r.status, r.cache.as_str()), (304, "no-cache"));
    // The proxy alone keeps it: what its upstream released stays.
    let r = fetch(&s, &format!("/mp/{dir}/lib-1.0.jar"), None, None);
    assert_eq!((r.status, r.cache.as_str()), (200, HOUR));
    let pw = admin_password(&s);
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.lib</groupId>\
               <artifactId>lib</artifactId><version>1.0</version></project>";
    // The proxy served its jar: a name seen upstream, claimed first.
    cli_ok(&s, "name claim mh org.lib:lib");
    for (file, body) in [("lib-1.0.pom", pom), ("lib-1.0.jar", "INTERNAL-JAR")] {
        let at = s.url(&format!("/mh/{dir}/{file}"));
        assert_eq!(put_with(&at, ("admin", &pw), body).0, 201, "{file}");
    }
    let r = fetch(&s, &jar, None, Some(&first.etag));
    let got = (r.status, r.body.as_str(), r.cache.as_str());
    assert_eq!(got, (200, "INTERNAL-JAR", "no-cache"));
    assert_ne!(r.etag, first.etag);
}

/// A hosted repository's files are asked again each time in every
/// format, as deb's pool files are (a replace or a rollback puts other
/// content at a name): here one a format's own protocol serves.
#[test]
fn hosted_package_files_are_revalidated() {
    let s = Server::start();
    s.mkrepo("cpp --format conan -s visibility=public");
    let tok = s.mktoken("ci --repos cpp --write");
    let c = reqwest::blocking::Client::new();
    let rev = "/cpp/v2/conans/hello/1.0/_/_/revisions/0123abcd/files";
    for (file, body) in [
        ("conanfile.py", "from conan import ConanFile\n"),
        ("conanmanifest.txt", "1\n"),
    ] {
        let r = c.put(s.url(&format!("{rev}/{file}"))).bearer_auth(&tok);
        assert_eq!(r.body(body).send().unwrap().status(), 201, "{file}");
    }
    let file = format!("{rev}/conanfile.py");
    let r = fetch(&s, &file, None, None);
    assert_eq!((r.status, r.cache.as_str()), (200, "no-cache"));
    assert_eq!(fetch(&s, &file, None, Some(&r.etag)).status, 304);
}

/// Conditional requests as caches in front send them (a CDN that
/// compresses marks the ETag weak), a directory's redirect never to
/// another host, and a file its tree names but the store lost.
#[test]
fn weak_validators_redirects_and_lost_files() {
    let s = Server::start();
    s.mkrepo("f --format files -s visibility=public");
    s.upload_text("f", "tools/t.txt", "lost soon");
    let t = "/f/tools/t.txt";
    let etag = fetch(&s, t, None, None).etag;
    assert!(etag.starts_with('"'), "{etag}");
    for inm in [format!("W/{etag}"), format!("\"other\", W/{etag}")] {
        assert_eq!(fetch(&s, t, None, Some(&inm)).status, 304, "{inm}");
    }
    // A 304 says how long to keep the file as the 200 does (a cache in
    // front takes that in place of what it kept), with no body, nor
    // that body's type and length.
    let r = reqwest::blocking::Client::new().get(s.url(t));
    let r = r.header("if-none-match", &etag).send().unwrap();
    assert_eq!(r.status().as_u16(), 304);
    assert_eq!(r.headers()["cache-control"], "no-cache");
    for h in ["content-type", "content-length"] {
        assert!(r.headers().get(h).is_none(), "{h}: {:?}", r.headers());
    }
    assert_eq!(fetch(&s, t, None, Some("W/\"other\"")).status, 200);
    let badge = "/.well-known/pkgpod/badges/f/status.svg";
    let etag = fetch(&s, badge, None, None).etag;
    let weak = format!("W/{etag}");
    assert_eq!(fetch(&s, badge, None, Some(&weak)).status, 304);
    // A path beginning with // redirects within this host.
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = seen(c.get(s.url("//f/tools")).send().unwrap());
    assert_eq!((r.status, r.location.as_str()), (308, "/f/tools/"));
    // The store lost the file: an error, logged, that no cache keeps;
    // not the 404 of a path that never was.
    lose(&s, b"lost soon");
    let r = fetch(&s, t, None, None);
    assert_eq!((r.status, r.cache.as_str()), (500, "no-store"));
    let grep = [
        "job",
        "log",
        "--level",
        "error",
        "--grep",
        "missing from the store",
    ];
    let l = s.cli(&grep).unwrap();
    assert!(l.contains("tools/t.txt"), "{l}");
}
