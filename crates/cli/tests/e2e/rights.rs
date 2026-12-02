// SPDX-License-Identifier: AGPL-3.0-only

//! Rights: visibility, users, tokens, trust and trusted publishing, and
//! refusals that tell nothing.

use std::process::Command;
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;

#[test]
fn rights_and_errors() {
    let s = Server::start();
    // A storage the server cannot write to is refused when it is set.
    let ro = s.dir.path().join("ro");
    std::fs::create_dir_all(&ro).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    let e = s
        .cli(&["storage", "set", "ro", ro.to_str().unwrap()])
        .unwrap_err();
    assert!(e.contains("the server cannot write there"), "{e}");
    let shared = s.dir.path().join("shared");
    s.cli(&["storage", "set", "shared", shared.to_str().unwrap()])
        .unwrap();
    assert!(shared.is_dir());
    s.cli(&["repo", "create", "a", "-s", "sign=false"]).unwrap();
    s.cli(&["repo", "create", "b", "-s", "sign=false"]).unwrap();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["grant", "set", "a", "user:dev", "write"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let as_dev = |m: reqwest::Method, p: &str, body: Value| {
        let r = c
            .request(m, format!("{}{p}", s.api))
            .basic_auth("dev", Some("dev-password"))
            .json(&body)
            .send()
            .unwrap();
        (
            r.status().as_u16(),
            r.json::<Value>().unwrap_or(Value::Null),
        )
    };
    let (st, v) = as_dev(reqwest::Method::GET, "/api/v1/repos", Value::Null);
    assert_eq!(st, 200);
    assert_eq!(v.as_array().unwrap().len(), 1, "dev sees only a: {v}");
    let (st, _) = as_dev(
        reqwest::Method::POST,
        "/api/v1/repos/a/ops/dist-set?apply=1",
        serde_json::json!({"name": "x"}),
    );
    assert_eq!(st, 200);
    let (st, _) = as_dev(
        reqwest::Method::POST,
        "/api/v1/repos/b/ops/dist-set?apply=1",
        serde_json::json!({"name": "x"}),
    );
    assert_eq!(st, 404, "b is invisible to dev");
    let (st, _) = as_dev(
        reqwest::Method::PATCH,
        "/api/v1/repos/a",
        serde_json::json!({"settings": {"visibility": "public"}}),
    );
    assert_eq!(st, 403, "settings need the admin role");
    let (st, _) = as_dev(reqwest::Method::GET, "/api/v1/users", Value::Null);
    assert_eq!(st, 403);
    // Bad input gives the usage exit code; a missing repository 4.
    let e = s.cli(&["repo", "create", "Bad Name"]).unwrap_err();
    assert!(e.starts_with("exit status: 2"), "{e}");
    let e = s.cli(&["versions", "nothing"]).unwrap_err();
    assert!(e.starts_with("exit status: 4"), "{e}");
    // Two repositories cannot share an address.
    s.cli(&["repo", "set", "a", "urls=http://pkg.example.org/x/"])
        .unwrap();
    let e = s
        .cli(&["repo", "set", "b", "urls=http://pkg.example.org/x/"])
        .unwrap_err();
    assert!(e.contains("already the address of a"), "{e}");
    // Host routing by the Host header.
    let r = c
        .get(s.url("/x/dists/x/Release"))
        .header("host", "pkg.example.org")
        .send()
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        401,
        "a is not public: asks for credentials"
    );
    let r = c
        .get(s.url("/x/dists/x/Release"))
        .header("host", "pkg.example.org")
        .basic_auth("dev", Some("dev-password"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().unwrap().contains("Suite: x"));
    let r = c
        .get(s.url("/x/dists/x/Release"))
        .header("host", "other.example.org")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}

/// A format's client protocol, as a private repository's table of them
/// asks it.
struct Proto {
    format: &'static str,
    /// Its index (`{r}` is the repository).
    index: &'static str,
    /// What a reader gets there in a new repository: some indexes are
    /// there only once a package is.
    reads: u16,
    /// How a client uploads, and where.
    method: &'static str,
    upload: &'static str,
}

/// A private repository of every format, at its clients' own addresses:
/// anonymous reads ask for credentials; a user without a grant finds
/// nothing there, to read or to upload to; a reader may not upload; none
/// of that makes a version, and a writer's upload gets past the rights.
#[test]
fn private_repositories_of_every_format() {
    let s = Server::start();
    for u in ["outsider", "reader", "writer"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    let p = |format, index, reads, method, upload| Proto {
        format,
        index,
        reads,
        method,
        upload,
    };
    let protos = [
        p(
            "deb",
            "/{r}/dists/noble/Release",
            200,
            "PUT",
            "/{r}/upload/?dists=noble",
        ),
        p("files", "/{r}/", 200, "PUT", "/{r}/a/b.txt"),
        p(
            "oci",
            "/v2/{r}/img/tags/list",
            404,
            "POST",
            "/v2/{r}/img/blobs/uploads/",
        ),
        p("pypi", "/{r}/simple/", 200, "POST", "/{r}/"),
        p("npm", "/{r}/-/v1/search?text=x", 200, "PUT", "/{r}/hello"),
        p(
            "cargo",
            "/{r}/index/config.json",
            200,
            "PUT",
            "/{r}/api/v1/crates/new",
        ),
        p(
            "go",
            "/{r}/example.org/m/@v/list",
            404,
            "PUT",
            "/{r}/upload",
        ),
        p(
            "apk",
            "/{r}/v3.22/main/x86_64/APKINDEX.tar.gz",
            404,
            "PUT",
            "/{r}/upload?branch=v3.22&repository=main",
        ),
        p(
            "rpm",
            "/{r}/el9/repodata/repomd.xml",
            404,
            "PUT",
            "/{r}/upload?group=el9",
        ),
        p("helm", "/{r}/index.yaml", 200, "POST", "/{r}/api/charts"),
        p(
            "maven",
            "/{r}/org/example/greet/maven-metadata.xml",
            404,
            "PUT",
            "/{r}/org/example/greet/1.0.0/greet-1.0.0.pom",
        ),
        p("gems", "/{r}/versions", 200, "POST", "/{r}/api/v1/gems"),
        p("arch", "/{r}/{r}/x86_64/{r}.db", 404, "PUT", "/{r}/upload"),
        p(
            "nuget",
            "/{r}/index.json",
            200,
            "PUT",
            "/{r}/api/v2/package",
        ),
        p(
            "composer",
            "/{r}/packages.json",
            200,
            "PUT",
            "/{r}/upload?version=1.0.0",
        ),
        p(
            "conda",
            "/{r}/noarch/repodata.json",
            200,
            "PUT",
            "/{r}/upload",
        ),
        p(
            "cran",
            "/{r}/src/contrib/PACKAGES",
            200,
            "PUT",
            "/{r}/upload",
        ),
        // dart pub publish starts by asking where to upload.
        p(
            "pub",
            "/{r}/api/packages/hello",
            404,
            "GET",
            "/{r}/api/packages/versions/new",
        ),
        p(
            "ipk",
            "/{r}/main/Packages",
            404,
            "PUT",
            "/{r}/upload?feed=main",
        ),
        p(
            "terraform",
            "/{r}/v1/providers/team/hello/versions",
            404,
            "PUT",
            "/{r}/upload?namespace=team",
        ),
        p(
            "galaxy",
            "/{r}/api/",
            200,
            "POST",
            "/{r}/api/v3/artifacts/collections/",
        ),
        p(
            "conan",
            "/{r}/v2/conans/search",
            200,
            "PUT",
            "/{r}/v2/conans/hello/1.0/_/_/revisions/0123abcd/files/conanfile.py",
        ),
        p(
            "swift",
            "/{r}/identifiers?url=x",
            404,
            "PUT",
            "/{r}/team/Greeting/1.0.0",
        ),
    ];
    let formats = get(&format!("{}/api/v1/formats", s.api), None).1;
    let formats: Value = serde_json::from_str(&formats).unwrap();
    assert_eq!(
        formats.as_array().map(Vec::len),
        Some(protos.len()),
        "a row for every format: {formats}"
    );
    let c = reqwest::blocking::Client::new();
    let ask = |m: &str, path: &str, who: Option<&str>| {
        let m = reqwest::Method::from_bytes(m.as_bytes()).unwrap();
        let mut r = c.request(m.clone(), s.url(path));
        if m != reqwest::Method::GET {
            r = r.body("x");
        }
        if let Some(u) = who {
            r = r.basic_auth(u, Some(format!("{u}-password")));
        }
        r.send().unwrap().status().as_u16()
    };
    for p in &protos {
        let r = format!("p-{}", p.format);
        let mut made = vec!["repo", "create", &r, "-f", p.format];
        if p.format == "deb" {
            made.extend(["-s", "sign=false"]);
        }
        s.cli(&made).unwrap();
        if p.format == "deb" {
            s.cli(&["op", &r, "dist-set", "name=noble", "-y"]).unwrap();
        }
        s.cli(&["grant", "set", &r, "user:reader", "read"]).unwrap();
        s.cli(&["grant", "set", &r, "user:writer", "write"])
            .unwrap();
        let (index, upload) = (p.index.replace("{r}", &r), p.upload.replace("{r}", &r));
        let versions = || s.json(&["versions", &r]).as_array().map_or(0, Vec::len);
        let before = versions();
        for path in [format!("/{r}/"), index.clone()] {
            assert_eq!(ask("GET", &path, None), 401, "{path}: anonymous");
            assert_eq!(ask("GET", &path, Some("outsider")), 404, "{path}: no grant");
        }
        // Conan's ping and login, which clients ask first: as the rest.
        if p.format == "conan" {
            for path in [
                "v1/ping",
                "v2/users/check_credentials",
                "v2/users/authenticate",
            ] {
                let path = format!("/{r}/{path}");
                assert_eq!(ask("GET", &path, None), 401, "{path}: anonymous");
                assert_eq!(ask("GET", &path, Some("outsider")), 404, "{path}: no grant");
            }
            assert_eq!(ask("GET", &format!("/{r}/v1/ping"), Some("reader")), 200);
        }
        assert_eq!(ask("GET", &format!("/{r}/"), Some("reader")), 200, "{r}");
        assert_eq!(ask("GET", &index, Some("reader")), p.reads, "{index}");
        assert_eq!(ask(p.method, &upload, None), 401, "{upload}: anonymous");
        assert_eq!(
            ask(p.method, &upload, Some("outsider")),
            404,
            "{upload}: no grant"
        );
        assert_eq!(
            ask(p.method, &upload, Some("reader")),
            403,
            "{upload}: reader"
        );
        assert_eq!(versions(), before, "{r}: refused uploads made a version");
        let st = ask(p.method, &upload, Some("writer"));
        assert!(
            !matches!(st, 401 | 403 | 404 | 405),
            "{upload}: writer {st}"
        );
    }
}

/// An internal repository of npm, pypi, cargo, maven, OCI and files is
/// read by every caller with a user: a password, a token of theirs that
/// names it or none, a trust rule's token for it. An anonymous caller is
/// asked to log in (401); a token scoped to another repository and a
/// trust rule's token for another one are told it is not there (404).
/// Its answers are kept from shared caches, a host page and the API's
/// list show it to its readers alone, and cargo's config.json asks for
/// a login.
#[test]
fn visibility_internal_repositories_are_read_by_every_user() {
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["repo", "create", "other", "-f", "files"]).unwrap();
    s.cli(&["grant", "set", "other", "user:dev", "read"])
        .unwrap();
    // Each format's internal repository and a path its readers are
    // answered 200 at besides its address.
    let reads = [
        ("npm", "/{r}/-/v1/search?text=x"),
        ("pypi", "/{r}/simple/"),
        ("cargo", "/{r}/index/config.json"),
        ("maven", "/{r}/org/acme/hello/1.0.0/hello-1.0.0.pom"),
        ("oci", "/v2/{r}/img/tags/list"),
        ("files", "/{r}/hello.txt"),
    ];
    let names: Vec<String> = reads.iter().map(|(f, _)| format!("i-{f}")).collect();
    for ((f, _), r) in reads.iter().zip(&names) {
        s.cli(&["repo", "create", r, "-f", f, "-s", "visibility=internal"])
            .unwrap();
    }
    let pw = admin_password(&s);
    let c = reqwest::blocking::Client::new();
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
               <artifactId>hello</artifactId><version>1.0.0</version></project>";
    for (p, body) in [
        ("/i-maven/org/acme/hello/1.0.0/hello-1.0.0.pom", pom),
        ("/i-files/hello.txt", "hello"),
    ] {
        let r = c
            .put(s.url(p))
            .basic_auth("admin", Some(&pw))
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{p}");
    }
    let push = s
        .cli(&["token", "create", "push", "--repos", "i-oci", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: c.clone(),
        base: s.url(""),
        tok: Some(&push),
        host: None,
    };
    let config = reg.blob("i-oci/img", b"{}");
    let layer = reg.blob("i-oci/img", b"internal layer");
    let image = image_manifest(&config, &[(&layer, 14)], None);
    assert_eq!(reg.manifest("i-oci/img", "1", OCI_M, &image).0, 201);
    // dev's tokens: for every repository of theirs, for each internal
    // one alone, for another one.
    let token = |name: &str, repos: &[&str]| {
        let v: Value = c
            .post(format!("{}/api/v1/tokens", s.api))
            .basic_auth("dev", Some("dev-password"))
            .json(&json!({"name": name, "repos": repos}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        v["token"]
            .as_str()
            .unwrap_or_else(|| panic!("{v}"))
            .to_string()
    };
    let all = token("all", &[]);
    let elsewhere = token("elsewhere", &["other"]);
    // Trust rules without a user: one for the internal repositories, one
    // for another.
    let (issuer, iss) = fake_issuer(json!({}));
    for (rule, repos) in [("ci-in", names.join(",")), ("ci-out", "other".into())] {
        s.cli(&[
            "trust",
            "add",
            rule,
            "--issuer",
            &issuer,
            "--claim",
            "repository=org/app",
            "--repos",
            &repos,
        ])
        .unwrap();
    }
    let exchange = |rule: &str| {
        let t = iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": rule}));
        let v: Value = c
            .post(format!("{}/api/v1/oidc/token", s.api))
            .json(&json!({"token": t, "rule": rule}))
            .send()
            .unwrap()
            .json()
            .unwrap();
        v["token"]
            .as_str()
            .unwrap_or_else(|| panic!("{v}"))
            .to_string()
    };
    let (trust_in, trust_out) = (exchange("ci-in"), exchange("ci-out"));
    // Status and headers of a GET of `path` as user `u` with password or
    // token `p`.
    let ask = |path: &str, who: Option<(&str, &str)>| {
        let mut r = c.get(s.url(path));
        if let Some((u, p)) = who {
            r = r.basic_auth(u, Some(p));
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.headers().clone(), r.text().unwrap())
    };
    for ((f, read), r) in reads.iter().zip(&names) {
        let mine = token(&format!("only-{f}"), &[r.as_str()]);
        let callers = [
            ("anonymous", None::<(&str, &str)>, 401),
            ("password", Some(("dev", "dev-password")), 200),
            ("token for all", Some(("token", &all)), 200),
            ("token for it", Some(("token", &mine)), 200),
            ("token for another", Some(("token", &elsewhere)), 404),
            ("trust token for it", Some(("token", &trust_in)), 200),
            ("trust token for another", Some(("token", &trust_out)), 404),
        ];
        for path in [format!("/{r}/"), read.replace("{r}", r)] {
            for (who, auth, want) in &callers {
                let (st, h, body) = ask(&path, *auth);
                assert_eq!(st, *want, "{path}, {who}: {body}");
                if st == 200 {
                    let cc = h.get("cache-control").map(|v| v.to_str().unwrap());
                    assert!(
                        cc.is_some_and(|v| v.starts_with("private")),
                        "{path}, {who}: {cc:?}"
                    );
                    let vary: Vec<_> = h.get_all("vary").iter().collect();
                    assert!(
                        vary.iter()
                            .any(|v| v.to_str().unwrap().contains("Authorization")),
                        "{path}, {who}: {vary:?}"
                    );
                }
            }
        }
    }
    let (_, _, config) = ask("/i-cargo/index/config.json", Some(("dev", "dev-password")));
    let config: Value = serde_json::from_str(&config).unwrap();
    assert_eq!(config["auth-required"], json!(true), "{config}");
    // The host page and the API list it to its readers alone, and say
    // it is internal.
    let (_, _, index) = ask("/", None);
    let listed = get(&format!("{}/api/v1/repos", s.api), None).1;
    for r in &names {
        assert!(!index.contains(&format!(">{r}<")), "{index}");
        assert!(!listed.contains(&format!("\"{r}\"")), "{listed}");
    }
    let (_, _, index) = ask("/", Some(("dev", "dev-password")));
    let api = |p: &str| {
        let r = c
            .get(format!("{}{p}", s.api))
            .basic_auth("dev", Some("dev-password"))
            .send()
            .unwrap();
        (r.status().as_u16(), r.json::<Value>().unwrap())
    };
    for r in &names {
        assert!(index.contains(&format!(">{r}<")), "{r}: {index}");
        let (st, v) = api(&format!("/api/v1/repos/{r}"));
        assert_eq!(st, 200, "{v}");
        assert_eq!(
            (&v["visibility"], &v["role"]),
            (&json!("internal"), &json!("read"))
        );
        assert_eq!(v["settings"]["visibility"], "internal", "{v}");
        let (st, v) = api(&format!("/api/v1/repos/{r}/status"));
        assert_eq!((st, &v["visibility"]), (200, &json!("internal")), "{v}");
    }
}

/// A group is read as open as its least open member: a public group of
/// public members is public, its anonymous answers shared; with an
/// internal member it is internal, read by every user and not without
/// logging in, its answers kept from shared caches; with a private
/// member it is private. A member made less open is never refused, and
/// its groups follow at once.
#[test]
fn visibility_of_a_group_is_its_least_open_member() {
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    let pw = admin_password(&s);
    let c = reqwest::blocking::Client::new();
    for r in ["hello", "acme", "tools"] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "files",
            "-s",
            "visibility=public",
        ])
        .unwrap();
        let r = c
            .put(s.url(&format!("/{r}/{r}.txt")))
            .basic_auth("admin", Some(&pw))
            .body(format!("from {r}"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201);
    }
    for (g, members) in [
        ("g-pub", "members=hello"),
        ("g-int", "members=hello,acme"),
        ("g-priv", "members=hello,acme,tools"),
    ] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            members,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let ask = |path: &str, dev: bool| {
        let mut r = c.get(s.url(path));
        if dev {
            r = r.basic_auth("dev", Some("dev-password"));
        }
        let r = r.send().unwrap();
        let cc = r
            .headers()
            .get("cache-control")
            .map_or(String::new(), |v| v.to_str().unwrap().to_string());
        (r.status().as_u16(), cc, r.text().unwrap())
    };
    for g in ["g-pub", "g-int", "g-priv"] {
        assert_eq!(ask(&format!("/{g}/hello.txt"), false).0, 200, "{g}");
        assert_eq!(s.json(&["status", g])["visibility"], "public", "{g}");
    }
    // Members made less open: never refused.
    s.cli(&["repo", "set", "acme", "visibility=internal"])
        .unwrap();
    s.cli(&["repo", "set", "tools", "visibility=private"])
        .unwrap();
    // (group, anonymous, dev, as what it is read)
    for (g, anon, dev, vis) in [
        ("g-pub", 200, 200, "public"),
        ("g-int", 401, 200, "internal"),
        ("g-priv", 401, 404, "private"),
    ] {
        let path = format!("/{g}/hello.txt");
        let (st, cc, _) = ask(&path, false);
        assert_eq!(st, anon, "{g}, anonymous");
        if st == 200 {
            assert!(!cc.contains("private"), "{g}: {cc}");
        }
        assert_eq!(ask(&path, true).0, dev, "{g}, dev");
        assert_eq!(s.json(&["status", g])["visibility"], vis, "{g}");
        let shown = s.json(&["repo", "show", g]);
        assert_eq!(shown["effective_visibility"], vis, "{g}");
        assert_eq!(
            (&shown["visibility"], &shown["settings"]["visibility"]),
            (&json!("public"), &json!("public")),
            "{g}: its own setting stays"
        );
    }
    // A user reads the internal member through the group, kept from
    // shared caches.
    let (st, cc, body) = ask("/g-int/acme.txt", true);
    assert_eq!((st, body.as_str()), (200, "from acme"));
    assert!(cc.starts_with("private"), "{cc}");
    // An internal group of public and internal members is internal.
    s.cli(&[
        "repo",
        "create",
        "g-int2",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=hello,acme",
        "-s",
        "visibility=internal",
    ])
    .unwrap();
    assert_eq!(s.json(&["status", "g-int2"])["visibility"], "internal");
    assert_eq!(ask("/g-int2/acme.txt", false).0, 401);
    assert_eq!(ask("/g-int2/acme.txt", true).0, 200);
}

/// A group is no more open than any member it lists: one set more open
/// than a member, at create or later, and a member less open than the
/// group added to it, are refused (400) naming the member. A member
/// made less open is never refused; the group then saved with its
/// visibility as it was, or other settings, is not refused for it, and
/// is read as its least open member until it is set to that.
#[test]
fn visibility_of_a_group_is_refused_more_open_than_a_member() {
    let s = Server::start();
    for (r, vis) in [
        ("hello", "public"),
        ("acme", "internal"),
        ("tools", "private"),
    ] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "files",
            "-s",
            &format!("visibility={vis}"),
        ])
        .unwrap();
    }
    let create = |g: &str, members: &str, vis: &str| {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "files",
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            &format!("visibility={vis}"),
        ])
    };
    let why = "(a group is no more open than any of its members)";
    let refused = |r: Result<String, String>, words: &str| {
        let e = r.expect_err(words);
        assert!(e.contains(&format!("{words} {why}")), "{e}");
    };
    refused(
        create("g", "hello,acme", "public"),
        "g cannot be public: member acme is internal",
    );
    refused(
        create("g", "hello,acme,tools", "internal"),
        "g cannot be internal: member tools is private",
    );
    assert!(s.cli(&["repo", "show", "g"]).is_err(), "not made");
    create("g", "hello,acme", "internal").unwrap();
    // More open than a member: refused, as the API answers it.
    let pw = admin_password(&s);
    let (st, v, _) = call(
        &s,
        reqwest::Method::PATCH,
        "/api/v1/repos/g",
        As::User("admin", &pw),
        json!({"settings": {"visibility": "public"}}),
    );
    assert_eq!(st, 400, "{v}");
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("g cannot be public: member acme is internal")),
        "{v}"
    );
    // A member less open than the group: refused when added.
    refused(
        s.cli(&["repo", "set", "g", "members=hello,acme,tools"]),
        "g cannot be internal: member tools is private",
    );
    let shown = s.json(&["repo", "show", "g"]);
    assert_eq!(shown["settings"]["members"], json!(["hello", "acme"]));
    assert_eq!(shown["settings"]["visibility"], "internal");
    // A member made less open: never refused; the group follows.
    s.cli(&["repo", "set", "acme", "visibility=private"])
        .unwrap();
    assert_eq!(s.json(&["status", "g"])["visibility"], "private");
    // Its visibility kept, or other settings changed: not refused.
    s.cli(&["repo", "set", "g", "visibility=internal", "description=all"])
        .unwrap();
    s.cli(&["repo", "set", "g", "members=acme,hello"]).unwrap();
    // Set to another: as any member is.
    refused(
        s.cli(&["repo", "set", "g", "visibility=public"]),
        "g cannot be public: member acme is private",
    );
    s.cli(&["repo", "set", "g", "visibility=private"]).unwrap();
    s.cli(&["repo", "set", "g", "members=acme,hello,tools"])
        .unwrap();
    assert_eq!(s.json(&["status", "g"])["visibility"], "private");
}

/// The API and the CLI show and set a repository's visibility: its own
/// as `visibility`, a group's as it is read as `effective_visibility`;
/// create and change take it in settings and refuse another word. The
/// list, search and metrics show a repository to who may read it alone,
/// with the visibility it is read with.
#[test]
fn visibility_surface_api_and_cli_show_set_and_list_it() {
    use reqwest::Method;
    type Rb = reqwest::blocking::RequestBuilder;
    type Auth = Box<dyn Fn(Rb) -> Rb>;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    let pw = admin_password(&s);
    // hello and lib public, acme internal (through the API), tools
    // private (the default).
    for r in ["hello", "lib"] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "files",
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let create = |name: &str, vis: &str| {
        call(
            &s,
            Method::POST,
            "/api/v1/repos",
            As::User("admin", &pw),
            json!({"name": name, "format": "files", "settings": {"visibility": vis}}),
        )
    };
    let (st, v, _) = create("acme", "internal");
    assert_eq!((st, &v["visibility"]), (201, &json!("internal")), "{v}");
    assert!(v.get("effective_visibility").is_none(), "{v}");
    assert_eq!(create("nope", "open").0, 400);
    s.cli(&["repo", "create", "tools", "-f", "files"]).unwrap();
    let c = reqwest::blocking::Client::new();
    for r in ["hello", "lib", "acme", "tools"] {
        let put = c
            .put(s.url(&format!("/{r}/{r}-file.txt")))
            .basic_auth("admin", Some(&pw))
            .body(r.to_string())
            .send()
            .unwrap();
        assert_eq!(put.status().as_u16(), 201, "{r}");
    }
    // A public group of hello and lib, read as internal once lib is.
    s.cli(&[
        "repo",
        "create",
        "pkgs",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=hello,lib",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "set", "lib", "visibility=internal"])
        .unwrap();
    let shown = s.json(&["repo", "show", "pkgs"]);
    assert_eq!(
        (&shown["visibility"], &shown["effective_visibility"]),
        (&json!("public"), &json!("internal")),
        "{shown}"
    );
    assert!(
        s.json(&["repo", "show", "lib"])
            .get("effective_visibility")
            .is_none()
    );
    let out = s.cli(&["repo", "show", "pkgs"]).unwrap();
    assert!(
        out.contains("\nvisibility public, read as internal (a member is less open)\n"),
        "{out}"
    );
    let out = s.cli(&["repo", "show", "lib"]).unwrap();
    assert!(out.contains("\nvisibility internal\n"), "{out}");
    let out = s.cli(&["status", "pkgs"]).unwrap();
    assert!(out.starts_with("pkgs (files group, internal): "), "{out}");
    // Changed in the API's settings; another word refused.
    for (vis, want) in [("private", 200), ("open", 400), ("internal", 200)] {
        let (st, v, _) = call(
            &s,
            Method::PATCH,
            "/api/v1/repos/acme",
            As::User("admin", &pw),
            json!({"settings": {"visibility": vis}}),
        );
        assert_eq!(st, want, "{vis}: {v}");
        if st == 200 {
            assert_eq!(v["visibility"], vis, "{v}");
        }
    }
    assert_eq!(s.json(&["repo", "show", "acme"])["visibility"], "internal");
    // Listed, found and measured: by an anonymous caller the public
    // ones; by dev, and dev's token for every repository, all but the
    // private one dev has no grant on; by dev's token for hello, hello.
    let token = |name: &str, repos: &[&str]| {
        let (_, v, _) = call(
            &s,
            Method::POST,
            "/api/v1/tokens",
            As::User("dev", "dev-password"),
            json!({"name": name, "repos": repos}),
        );
        v["token"]
            .as_str()
            .unwrap_or_else(|| panic!("{v}"))
            .to_string()
    };
    let (all, one) = (token("all", &[]), token("one", &["hello"]));
    let users = ["acme", "hello", "lib", "pkgs"];
    let callers: [(&str, Auth, &[&str]); 4] = [
        ("anonymous", Box::new(|b| b), &["hello"]),
        (
            "dev",
            Box::new(|b: Rb| b.basic_auth("dev", Some("dev-password"))),
            &users,
        ),
        (
            "dev's token",
            Box::new(move |b: Rb| b.bearer_auth(&all)),
            &users,
        ),
        (
            "dev's token for hello",
            Box::new(move |b: Rb| b.bearer_auth(&one)),
            &["hello"],
        ),
    ];
    for (who, auth, want) in &callers {
        let ask = |path: &str| {
            let r = auth(c.get(format!("{}{path}", s.api))).send().unwrap();
            assert_eq!(r.status().as_u16(), 200, "{who}: {path}");
            r.text().unwrap()
        };
        let names = |v: &Value, key: &str| {
            let mut n: Vec<String> = v
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r[key].as_str().unwrap().to_string())
                .collect();
            n.sort();
            n.dedup();
            n
        };
        let listed: Value = serde_json::from_str(&ask("/api/v1/repos")).unwrap();
        assert_eq!(names(&listed, "name"), *want, "{who}: {listed}");
        for r in listed.as_array().unwrap() {
            let (name, own) = (r["name"].as_str().unwrap(), &r["visibility"]);
            assert_eq!(own, &r["settings"]["visibility"], "{who}: {r}");
            let eff = &r["effective_visibility"];
            assert_eq!(eff.is_null(), name != "pkgs", "{who}: {r}");
        }
        let found: Value = serde_json::from_str(&ask("/api/v1/search?q=-file.txt")).unwrap();
        let files: Vec<&str> = want.iter().copied().filter(|r| *r != "pkgs").collect();
        assert_eq!(names(&found, "repo"), files, "{who}: {found}");
        let metrics = ask("/metrics");
        for r in ["hello", "lib", "acme", "tools", "pkgs"] {
            let vis = match r {
                "hello" => "public",
                "tools" => "private",
                _ => "internal",
            };
            let kind = if r == "pkgs" { "group" } else { "hosted" };
            let line = format!(
                "pkgpod_repository_info{{repo=\"{r}\",format=\"files\",kind=\"{kind}\",visibility=\"{vis}\"}} 1\n"
            );
            assert_eq!(metrics.contains(&line), want.contains(&r), "{who}: {line}");
        }
    }
}

/// The console shows a repository's visibility as it is read: the list
/// and the header tag a public group with an internal member internal,
/// its settings form keeps its own; the Access tab says every user who
/// logs in may read an internal one, and How to use begins with the
/// line on logging in.
#[test]
fn visibility_surface_console_shows_how_it_is_read() {
    let s = Server::start();
    for (r, vis) in [
        ("hello", "public"),
        ("lib", "public"),
        ("acme", "internal"),
        ("tools", "private"),
    ] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "files",
            "-s",
            &format!("visibility={vis}"),
        ])
        .unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "pkgs",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=hello,lib",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "set", "lib", "visibility=internal"])
        .unwrap();
    let pw = admin_password(&s);
    let (c, sid, _) = console_login(&s, "admin", &pw);
    let page = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    // The tags between `from` and the next `to`.
    let tags = |html: &str, from: &str, to: &str| -> Vec<String> {
        let at = html
            .find(from)
            .unwrap_or_else(|| panic!("no {from} in {html}"));
        let end = at + html[at..].find(to).unwrap();
        html[at..end]
            .split("<span class=\"tag\">")
            .skip(1)
            .map(|t| t[..t.find('<').unwrap()].to_string())
            .collect()
    };
    let index = page("/");
    for (r, want) in [
        ("hello", &["public"][..]),
        ("lib", &["internal"]),
        ("acme", &["internal"]),
        ("tools", &[]),
        ("pkgs", &["group", "internal"]),
    ] {
        let row = tags(&index, &format!("href=\"/r/{r}\">"), "</div>");
        assert_eq!(row, want, "{r}");
        let head = tags(&page(&format!("/r/{r}")), "<h1>", "</h1>");
        assert_eq!(head, want, "{r}");
    }
    let form = page("/r/pkgs/settings");
    assert!(
        form.contains("<option selected>public</option>") && !form.contains("name=\"public\""),
        "{form}"
    );
    for (r, internal) in [("hello", false), ("acme", true), ("pkgs", true)] {
        let access = page(&format!("/r/{r}/access"));
        let hint = "every user who logs in may read (internal)";
        assert_eq!(access.contains(hint), internal, "{r}: {access}");
        let usage = page(&format!("/r/{r}/use"));
        let line = format!("pkgpod token create {r}-read --repos {r}");
        assert_eq!(
            usage.contains("Log in (internal)") && usage.contains(&line),
            internal,
            "{r}: {usage}"
        );
    }
}

/// A disabled user gets in no longer: not with the password, a token, a
/// trust rule's token or the console session they had; nor logs in
/// again, nor gets a trust rule's token that works.
#[test]
fn a_disabled_user_gets_in_no_way() {
    let s = Server::start();
    s.cli(&["repo", "create", "priv", "-f", "files"]).unwrap();
    let f = s.dir.path().join("f.txt");
    std::fs::write(&f, "f").unwrap();
    s.cli(&["upload", "priv", f.to_str().unwrap(), "-s", "path=d/"])
        .unwrap();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["grant", "set", "priv", "user:dev", "write"])
        .unwrap();
    let tok = token_of(&s, "dev", "dev-password");
    let (issuer, iss) = fake_issuer(json!({}));
    s.cli(&[
        "trust",
        "add",
        "ci",
        "--issuer",
        &issuer,
        "--claim",
        "repository=org/app",
        "--user",
        "dev",
        "--repos",
        "priv",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let exchange = |jti: &str| {
        let t = iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": jti}));
        let r = c
            .post(format!("{}/api/v1/oidc/token", s.api))
            .json(&json!({ "token": t }))
            .send()
            .unwrap();
        (
            r.status().as_u16(),
            r.json::<Value>().unwrap_or(Value::Null),
        )
    };
    let (st, v) = exchange("one");
    assert_eq!(st, 200, "{v}");
    let ci = v["token"].as_str().unwrap().to_string();
    let (cs, sid, csrf) = console_login(&s, "dev", "dev-password");
    let api = format!("{}/api/v1/repos/priv", s.api);
    let file = s.url("/priv/d/f.txt");
    let code = |r: reqwest::blocking::RequestBuilder| r.send().unwrap().status().as_u16();
    let ways = || {
        let session = format!("pkgpod_session={sid}");
        [
            (
                "API, password",
                code(c.get(&api).basic_auth("dev", Some("dev-password"))),
            ),
            ("API, token", code(c.get(&api).bearer_auth(&tok))),
            ("API, trust token", code(c.get(&api).bearer_auth(&ci))),
            (
                "serving, password",
                code(c.get(&file).basic_auth("dev", Some("dev-password"))),
            ),
            (
                "serving, token",
                code(c.get(&file).basic_auth("token", Some(&tok))),
            ),
            (
                "serving, trust token",
                code(c.get(&file).basic_auth("token", Some(&ci))),
            ),
            (
                "console page",
                code(
                    cs.get(format!("{}/r/priv", s.api))
                        .header("cookie", &session),
                ),
            ),
            (
                "console change",
                code(
                    cs.post(format!("{}/c/r/priv/use-token", s.api))
                        .header("cookie", &session)
                        .header("x-csrf-token", &csrf)
                        .form(&[("days", "1")]),
                ),
            ),
        ]
    };
    for (way, st) in ways() {
        assert_eq!(st, 200, "{way}, enabled");
    }
    s.cli(&["user", "set", "dev", "--disabled", "true"])
        .unwrap();
    for (way, st) in ways() {
        // The console sends a session it does not know to the login page.
        let refused = if way.starts_with("console") { 303 } else { 401 };
        assert_eq!(st, refused, "{way}, disabled");
    }
    let c2 = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c2.get(format!("{}/login", s.api)).send().unwrap();
    let lc = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix("pkgpod_login="))
        .map(|v| v.split(';').next().unwrap().to_string())
        .unwrap();
    let r = c2
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[
            ("user", "dev"),
            ("password", "dev-password"),
            ("csrf", lc.as_str()),
        ])
        .send()
        .unwrap();
    let session = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|v| v.as_bytes().starts_with(b"pkgpod_session="));
    assert!(
        r.status().as_u16() == 200 && !session,
        "no session for a disabled user"
    );
    // A trust rule's token for them, asked for now, gets in nowhere.
    let (st, v) = exchange("two");
    match v["token"].as_str() {
        Some(t) => {
            assert_eq!(code(c.get(&api).bearer_auth(t)), 401, "{v}");
            assert_eq!(code(c.get(&file).basic_auth("token", Some(t))), 401, "{v}");
        }
        None => assert_ne!(st, 200, "{v}"),
    }
}

/// The CLI uploads with what trust rules give, as action.yml runs it: a
/// rule's own token (no user) and a user's token for one repository, each
/// asked about its repository before an upload; one file, then several,
/// each into its run's directory with the link moved to it. Another
/// repository is refused at that question, and gets nothing.
#[test]
fn cli_uploads_with_trust_tokens() {
    let s = Server::start();
    for r in ["out", "other"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    s.cli_in(&["user", "add", "ci", "--password-stdin"], "ci-password-1")
        .unwrap();
    s.cli(&["grant", "set", "*", "user:ci", "write"]).unwrap();
    let (issuer, _iss) = fake_issuer(json!({"repository": "org/app"}));
    for (rule, user) in [("pub", None), ("user", Some("ci"))] {
        let mut args = vec![
            "trust",
            "add",
            rule,
            "--issuer",
            &issuer,
            "--claim",
            "repository=org/app",
            "--repos",
            "out",
        ];
        if let Some(u) = user {
            args.extend(["--user", u]);
        }
        s.cli(&args).unwrap();
    }
    let dist = s.dir.path().join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let file = |n: &str| {
        let p = dist.join(n);
        std::fs::write(&p, n).unwrap();
        p.to_str().unwrap().to_string()
    };
    let (a, b) = (file("app.tar.gz"), file("SHA256SUMS"));
    let pw = admin_password(&s);
    let count = |r: &str| s.json(&["versions", r]).as_array().map_or(0, Vec::len);
    for (rule, who) in [("pub", "trust:pub"), ("user", "ci")] {
        let cfg = s.dir.path().join(format!("cfg-{rule}"));
        let run = |args: &[&str]| {
            let o = s
                .cmd()
                .env("XDG_CONFIG_HOME", &cfg)
                .env(
                    "ACTIONS_ID_TOKEN_REQUEST_URL",
                    format!("{issuer}/gha?api-version=2.0"),
                )
                .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ci-secret")
                .args(args)
                .output()
                .unwrap();
            (
                o.status.code(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            )
        };
        let (code, out) = run(&["login", "--oidc", "--rule", rule]);
        assert_eq!(code, Some(0), "{out}");
        assert!(
            out.contains(&format!(
                "logged in as {who} by trust rule {rule} (for out;"
            )),
            "{out}"
        );
        let before = count("out");
        for (n, files) in [(1, vec![a.as_str()]), (2, vec![a.as_str(), b.as_str()])] {
            let (path, link) = (
                format!("path={rule}/run-{n}/"),
                format!("link={rule}/latest"),
            );
            let mut args = vec!["upload", "out"];
            args.extend(&files);
            args.extend(["-s", &path, "-s", &link]);
            let (code, out) = run(&args);
            assert_eq!(code, Some(0), "{rule}, run {n}: {out}");
        }
        assert_eq!(count("out"), before + 2, "{rule}: a version an upload");
        let ls = s.cli(&["ls", "out", &format!("{rule}/run-2")]).unwrap();
        assert!(
            ls.contains("app.tar.gz") && ls.contains("SHA256SUMS"),
            "{ls}"
        );
        // Only the second run has SHA256SUMS: the link moved to it.
        let latest = s.url(&format!("/out/{rule}/latest/SHA256SUMS"));
        assert_eq!(
            get(&latest, Some(("admin", &pw))),
            (200, "SHA256SUMS".into())
        );
        let others = count("other");
        let (code, out) = run(&["upload", "other", &a, "-s", "path=x/"]);
        assert_ne!(code, Some(0), "{rule}: {out}");
        assert_eq!(count("other"), others, "{rule}: {out}");
    }
}

/// A repository's admin, a limited token and a caller without rights
/// keep to their own: no addresses of their choosing, no token that
/// outlives the one making it, no other tokens, no writes from another
/// site, no names they may not read. Failed logins are audited.
#[test]
fn repository_admins_and_tokens_keep_to_their_rights() {
    use reqwest::Method;
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "team",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "create", "bobs", "-f", "files"]).unwrap();
    s.cli_in(&["user", "add", "bob", "--password-stdin"], "bob-password")
        .unwrap();
    s.cli(&["grant", "set", "bobs", "user:bob", "admin"])
        .unwrap();
    let bob = As::User("bob", "bob-password");
    let patch = |who: As, settings: Value| {
        let (st, v, _) = call(
            &s,
            Method::PATCH,
            "/api/v1/repos/bobs",
            who,
            json!({ "settings": settings }),
        );
        (st, v)
    };
    // Its settings, and its addresses sent back as they are (the console
    // sends every field), but no address of its own: one could take over
    // another repository's paths.
    let (st, v) = patch(bob, json!({"urls": s.url("/team/")}));
    assert_eq!(st, 403, "{v}");
    s.cli(&["repo", "create", "hidden", "-f", "files"]).unwrap();
    s.cli(&["repo", "set", "hidden", "urls=http://secret.example.org/h/"])
        .unwrap();
    let (st, v) = patch(bob, json!({"urls": "http://secret.example.org/h/"}));
    assert_eq!(st, 403, "{v}");
    assert!(!v.to_string().contains("hidden"), "{v}");
    s.cli(&["repo", "set", "bobs", "urls=http://pkg.example.org:8080/b/"])
        .unwrap();
    let (st, v) = patch(
        bob,
        json!({"urls": "http://pkg.example.org:8080/b/", "description": "Bob's"}),
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["settings"]["description"], "Bob's", "{v}");
    // An address without a port is that address on every port.
    let e = s
        .cli(&["repo", "set", "team", "urls=http://pkg.example.org/b/"])
        .unwrap_err();
    assert!(e.contains("already the address of bobs"), "{e}");

    // Writes from another site (a browser sends its cached credentials
    // with them) are refused; from the same origin, and reads, are not.
    let c = reqwest::blocking::Client::new();
    let from = |m: Method, origin: Option<&str>, site: Option<&str>| {
        let mut r = c
            .request(m, format!("{}/api/v1/repos/bobs", s.api))
            .basic_auth("bob", Some("bob-password"))
            .json(&json!({"settings": {"description": "Bob's"}}));
        if let Some(o) = origin {
            r = r.header("origin", o);
        }
        if let Some(x) = site {
            r = r.header("sec-fetch-site", x);
        }
        r.send().unwrap().status().as_u16()
    };
    assert_eq!(from(Method::PATCH, Some("https://evil.example"), None), 403);
    assert_eq!(from(Method::PATCH, None, Some("cross-site")), 403);
    assert_eq!(
        from(Method::PATCH, Some(s.api.as_str()), Some("same-origin")),
        200
    );
    assert_eq!(from(Method::GET, Some("https://evil.example"), None), 200);

    // Tokens: a limited one neither lists nor deletes its user's others;
    // none makes a token that outlives it, nor one named as trust rules
    // name theirs.
    let mk = |who: As, body: Value| {
        let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", who, body);
        assert_eq!(st, 201, "{v}");
        v
    };
    let w = mk(bob, json!({"name": "w", "write": true}));
    let ro = mk(bob, json!({"name": "ro", "repos": ["bobs"]}));
    let ro = As::Token(ro["token"].as_str().unwrap());
    assert_eq!(
        call(&s, Method::GET, "/api/v1/tokens", ro, Value::Null).0,
        403
    );
    let wid = w["info"]["id"].as_i64().unwrap();
    let del = format!("/api/v1/tokens/{wid}");
    assert_eq!(call(&s, Method::DELETE, &del, ro, Value::Null).0, 403);
    let short = mk(
        bob,
        json!({"name": "short", "write": true, "expires_days": 1}),
    );
    let until = short["info"]["expires"].as_i64().unwrap();
    let short_tok = As::Token(short["token"].as_str().unwrap());
    for days in [None, Some(30)] {
        let mut b = json!({"name": "child", "write": true});
        if let Some(d) = days {
            b["expires_days"] = json!(d);
        }
        let v = mk(short_tok, b);
        assert!(
            v["info"]["expires"].as_i64().is_some_and(|e| e <= until),
            "{v}"
        );
    }
    for name in ["trust:mine x", "Trust:mine"] {
        let (code, v, _) = call(
            &s,
            Method::POST,
            "/api/v1/tokens",
            bob,
            json!({"name": name}),
        );
        assert_eq!(code, 400, "{name}: {v}");
    }
    // A password that reads as a token is refused.
    let e = s
        .cli_in(
            &["user", "add", "tok", "--password-stdin"],
            "pkgpod_0123456789",
        )
        .unwrap_err();
    assert!(e.contains("pkgpod_"), "{e}");

    // Names: teams of others; a cargo registry's owners below write; a
    // webhook or trust rule named in a form without the right to it.
    s.cli(&["team", "add", "ops"]).unwrap();
    s.cli(&["team", "add", "secret"]).unwrap();
    s.cli(&["team", "join", "ops", "bob"]).unwrap();
    let (_, v, _) = call(&s, Method::GET, "/api/v1/teams", bob, Value::Null);
    assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v[0]["name"], "ops", "{v}");
    s.cli(&[
        "webhook",
        "add",
        "secrethook",
        "https://hooks.example.invalid/x",
        "--events",
        "version",
    ])
    .unwrap();
    s.cli(&[
        "trust",
        "add",
        "secretrule",
        "--github",
        "org/app",
        "--repos",
        "team",
    ])
    .unwrap();
    let (cb, sid, csrf) = console_login(&s, "bob", "bob-password");
    let post = |p: &str, form: &[(&str, &str)]| {
        cb.post(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(form)
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let t = post(
        "/c/webhooks",
        &[
            ("new", "1"),
            ("name", "secrethook"),
            ("url", "https://other.example.invalid/"),
            ("events", "version"),
            ("repos", "bobs"),
        ],
    );
    assert!(
        !t.contains("there is a webhook") && t.contains("server admins only"),
        "{t}"
    );
    let t = post(
        "/c/trust",
        &[
            ("new", "1"),
            ("name", "secretrule"),
            ("github", "org/app"),
            ("repos", "team"),
        ],
    );
    assert!(
        !t.contains("there is a trust rule") && t.contains("repositories you admin"),
        "{t}"
    );
    if have("cargo") {
        s.cli(&[
            "repo",
            "create",
            "crates",
            "-f",
            "cargo",
            "-s",
            "visibility=public",
        ])
        .unwrap();
        s.cli(&["grant", "set", "crates", "user:bob", "write"])
            .unwrap();
        let tok = s
            .cli(&["token", "create", "ci", "--repos", "crates", "--write"])
            .unwrap()
            .trim()
            .to_string();
        let home = s.dir.path().join("cargohome");
        std::fs::create_dir_all(home.join("cargo")).unwrap();
        std::fs::write(
            home.join("cargo/config.toml"),
            format!(
                "[registries.crates]\nindex = \"sparse+{}index/\"\n\n\
                 [registry]\nglobal-credential-providers = [\"cargo:token\"]\n",
                s.url("/crates/")
            ),
        )
        .unwrap();
        let src = cargo_crate(
            &s.dir.path().join("cargosrc"),
            "owned",
            "0.1.0",
            "",
            ("lib.rs", ""),
        );
        let (ok, out) = cargo(
            &home,
            &src,
            &["publish", "--registry", "crates", "--no-verify"],
            &tok,
        );
        assert!(ok, "{out}");
        let owners = |auth: Option<&str>| {
            let mut r = c.get(s.url("/crates/api/v1/crates/owned/owners"));
            if let Some(t) = auth {
                r = r.header("authorization", t);
            }
            r.send().unwrap().text().unwrap()
        };
        assert!(!owners(None).contains("user:bob"), "{}", owners(None));
        assert!(
            owners(Some(&tok)).contains("user:bob"),
            "{}",
            owners(Some(&tok))
        );
    }

    // Grants on every repository are listed as they are given.
    s.cli(&["grant", "set", "*", "team:ops", "read"]).unwrap();
    let out = s.cli(&["grant", "list", "*"]).unwrap();
    assert!(out.contains("team:ops"), "{out}");

    // Failed logins: an audit row a user and place, counting them.
    let wrong = As::User("bob", "wrong-password");
    for _ in 0..2 {
        assert_eq!(
            call(&s, Method::GET, "/api/v1/repos", wrong, Value::Null).0,
            401
        );
    }
    let admin = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/audit",
        As::User("admin", admin.trim()),
        Value::Null,
    );
    let failed: Vec<&Value> = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["action"] == "login failed")
        .collect();
    assert_eq!(failed.len(), 1, "{v}");
    assert_eq!(failed[0]["target"], "bob", "{v}");
    assert_eq!(failed[0]["detail"], "api, 2 times", "{v}");
}

/// Tokens refused however they are sent (Bearer, alone as cargo sends
/// one, as nuget's API key) are failed logins too. A count held back is
/// written soon with no failure after it, and when the server stops.
#[test]
fn failed_logins_are_counted_whole() {
    use reqwest::Method;
    let mut s = Server::start();
    s.cli(&["repo", "create", "nug", "-f", "nuget"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let status = |r: reqwest::blocking::RequestBuilder| r.send().unwrap().status().as_u16();
    let bearer = |i: usize| {
        let r = c.get(format!("{}/api/v1/me", s.api));
        status(r.bearer_auth(format!("pkgpod_bad{i}")))
    };
    for i in 0..12 {
        assert_eq!(bearer(i), 401);
        let r = c.get(s.url("/nug/"));
        assert_eq!(
            status(r.header("authorization", format!("pkgpod_bad{i}"))),
            401
        );
    }
    for i in 0..3 {
        let r = c.put(s.url("/nug/api/v2/package"));
        assert_eq!(
            status(r.header("x-nuget-apikey", format!("pkgpod_bad{i}"))),
            403
        );
    }
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let failed = |s: &Server| -> Vec<String> {
        let admin = As::User("admin", pw.trim());
        let (_, v, _) = call(s, Method::GET, "/api/v1/audit", admin, Value::Null);
        let mut d: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["action"] == "login failed")
            .map(|r| r["detail"].as_str().unwrap().to_string())
            .collect();
        d.sort();
        d
    };
    let t = Instant::now();
    while failed(&s) != ["api, 12 times, tokens", "serving, 15 times, tokens"] {
        assert!(t.elapsed() < Duration::from_secs(30), "{:?}", failed(&s));
        std::thread::sleep(Duration::from_millis(200));
    }
    // Stopped in a burst.
    for i in 0..15 {
        assert_eq!(bearer(i), 401);
    }
    let st = Command::new("kill")
        .args(["-TERM", &s.child.id().to_string()])
        .status()
        .unwrap();
    assert!(st.success());
    let t = Instant::now();
    while s.child.try_wait().unwrap().is_none() {
        assert!(t.elapsed() < Duration::from_secs(40), "it did not stop");
        std::thread::sleep(Duration::from_millis(50));
    }
    s.restart();
    assert_eq!(
        failed(&s),
        ["api, 27 times, tokens", "serving, 15 times, tokens"]
    );
}

/// Tokens a trust rule gave act within it: they make no token of their
/// own, and go when the rule is saved again or removed. An OIDC token is
/// exchanged once, however its signature is written.
#[test]
fn trust_tokens_go_with_their_rule() {
    let s = Server::start();
    s.cli(&["repo", "create", "out", "-f", "files"]).unwrap();
    s.cli_in(&["user", "add", "ci", "--password-stdin"], "ci-password-1")
        .unwrap();
    s.cli(&["grant", "set", "out", "user:ci", "write"]).unwrap();
    let (issuer, iss) = fake_issuer(json!({}));
    let add = || {
        s.cli(&[
            "trust",
            "add",
            "ci-rule",
            "--issuer",
            &issuer,
            "--claim",
            "repository=org/app",
            "--user",
            "ci",
            "--repos",
            "out",
        ])
        .unwrap()
    };
    add();
    let c = reqwest::blocking::Client::new();
    let exchange = |t: &str| {
        let r = c
            .post(format!("{}/api/v1/oidc/token", s.api))
            .json(&json!({ "token": t }))
            .send()
            .unwrap();
        (
            r.status().as_u16(),
            r.json::<Value>().unwrap_or(Value::Null),
        )
    };
    let put = |tok: &str, path: &str| {
        c.put(s.url(&format!("/out/{path}")))
            .basic_auth("token", Some(tok))
            .body(path.to_string())
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    let t = iss.token(json!({"aud": "pkgpod", "repository": "org/app"}));
    let (st, v) = exchange(&t);
    assert_eq!(st, 200, "{v}");
    let tok = v["token"].as_str().unwrap().to_string();
    let (st, v) = exchange(&format!("{t}="));
    assert_eq!(st, 403, "{v}");
    // Claims of many-byte characters past the token name's length.
    let long = format!("x{}", "é".repeat(120));
    let (st, v) =
        exchange(&iss.token(json!({"aud": "pkgpod", "repository": "org/app", "ref": long})));
    assert_eq!(st, 200, "{v}");
    // It writes, but makes no token (that one would outlast it, and
    // could change trust rules).
    assert_eq!(put(&tok, "one.txt"), 201);
    let r = c
        .post(format!("{}/api/v1/tokens", s.api))
        .bearer_auth(&tok)
        .json(&json!({"name": "forever", "repos": ["out"], "write": true}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    // The rule saved again, or removed, takes its tokens.
    add();
    assert!(matches!(put(&tok, "two.txt"), 401 | 403));
    let (_, v) =
        exchange(&iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": "again"})));
    let tok = v["token"].as_str().unwrap().to_string();
    assert_eq!(put(&tok, "three.txt"), 201);
    s.cli(&["trust", "remove", "ci-rule"]).unwrap();
    assert!(matches!(put(&tok, "four.txt"), 401 | 403));
}

/// An anonymous write to a public proxy or group is asked for
/// credentials first, as at a hosted repository: a 401 with the
/// format's challenge (npm's in its JSON), before the 405 that says the
/// repository is read through, which those who log in get, a reader as
/// a writer. npm's own endpoints there are writes too (a dist-tag's):
/// an anonymous caller is asked to log in, one who did gets the hosted
/// registry's 404. `npm audit`'s POSTs are not writes: the hosted
/// registry's 404 to every caller.
#[test]
fn anon_write_to_a_public_proxy_or_group_is_asked_to_log_in() {
    use reqwest::Method as M;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    for (name, format) in [("fa", "files"), ("na", "npm")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    for (name, format, kind, set) in [
        ("fp", "files", "proxy", up.as_str()),
        ("np", "npm", "proxy", up.as_str()),
        ("fg", "files", "group", "members=fa"),
        ("ng", "npm", "group", "members=na"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            kind,
            "-s",
            set,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let w = s
        .cli(&["token", "create", "w", "--repos", "fp,np,fg,ng", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    // (status, challenge, allow, body)
    let ask = |m: &M, p: &str, who: Option<&str>| {
        let mut b = c.request(m.clone(), s.url(p)).body("{\"name\":\"hello\"}");
        b = match who {
            Some("dev") => b.basic_auth("dev", Some("dev-password")),
            Some(t) => b.bearer_auth(t),
            None => b,
        };
        let r = b.send().unwrap();
        let h = |k: &str| {
            r.headers()
                .get(k)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        };
        let (challenge, allow) = (h("www-authenticate"), h("allow"));
        (r.status().as_u16(), challenge, allow, r.text().unwrap())
    };
    let basic = Some("Basic realm=\"pkgpod\"".to_string());
    let npm_401 = json!({"error": "authentication required"}).to_string();
    for (m, p) in [
        (M::PUT, "/fp/a.txt"),
        (M::DELETE, "/fp/a.txt"),
        (M::PUT, "/fg/a.txt"),
        (M::POST, "/fg/"),
    ] {
        assert_eq!(
            ask(&m, p, None),
            (401, basic.clone(), None, "Unauthorized".into()),
            "{m} {p}"
        );
    }
    for (m, p) in [
        (M::PUT, "/np/hello"),
        (M::PUT, "/ng/hello"),
        (M::DELETE, "/ng/hello/-rev/1-x"),
        (M::POST, "/ng/hello"),
        (M::PUT, "/ng/-/package/hello/dist-tags/beta"),
    ] {
        assert_eq!(
            ask(&m, p, None),
            (401, basic.clone(), None, npm_401.clone()),
            "{m} {p}"
        );
    }
    // Who logged in is told it is read through, or not there.
    let reads = Some("GET, HEAD".to_string());
    for who in ["dev", w.as_str()] {
        for (m, p, want) in [
            (
                M::PUT,
                "/fp/a.txt",
                "fp is a proxy: it is read only\n".into(),
            ),
            (M::POST, "/fg/", "fg is a group: it is read only\n".into()),
            (
                M::PUT,
                "/np/hello",
                json!({"error": "np is a proxy: it is read only"}).to_string(),
            ),
            (
                M::DELETE,
                "/ng/hello/-rev/1-x",
                json!({"error": "ng is a group: it is read only"}).to_string(),
            ),
        ] {
            assert_eq!(
                ask(&m, p, Some(who)),
                (405, None, reads.clone(), want),
                "{m} {p} {who}"
            );
        }
        let not_found = json!({"error": "Not found"}).to_string();
        for p in [
            "/np/-/npm/v1/security/audits/quick",
            "/ng/-/npm/v1/security/audits/quick",
        ] {
            assert_eq!(
                ask(&M::POST, p, Some(who)),
                (404, None, None, not_found.clone()),
                "POST {p} {who}"
            );
        }
    }
    let not_found = json!({"error": "Not found"}).to_string();
    for p in [
        "/np/-/npm/v1/security/audits/quick",
        "/ng/-/npm/v1/security/audits/quick",
    ] {
        assert_eq!(
            ask(&M::POST, p, None),
            (404, None, None, not_found.clone()),
            "POST {p} anonymous"
        );
    }
}

/// An anonymous write to a labelled version is asked for credentials
/// first, in the format's words and with its challenge, where the
/// server's gate refuses it (cargo) as where the format's handler does
/// (Conan, whose 401 has none; Swift); who logged in is told the label
/// is read only, a reader as a writer.
#[test]
fn anon_write_to_a_label_is_asked_to_log_in() {
    if !have("tar") || !have("zip") {
        return;
    }
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    for (name, format) in [("crates", "cargo"), ("cpp", "conan"), ("sw", "swift")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let tok = s
        .cli(&[
            "token",
            "create",
            "w",
            "--repos",
            "crates,cpp,sw",
            "--write",
        ])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let work = s.dir.path().join("labelled");
    std::fs::create_dir_all(&work).unwrap();
    let run = |cmd: &str, args: &[&str]| {
        let ok = Command::new(cmd)
            .args(args)
            .current_dir(&work)
            .status()
            .unwrap();
        assert!(ok.success(), "{cmd} {args:?}");
    };
    // A version of each, then its label.
    std::fs::create_dir_all(work.join("hello_pod-1.0.0")).unwrap();
    std::fs::write(
        work.join("hello_pod-1.0.0/Cargo.toml"),
        "[package]\nname = \"hello_pod\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    run("tar", &["czf", "hello.crate", "hello_pod-1.0.0"]);
    let krate = std::fs::read(work.join("hello.crate")).unwrap();
    let meta = br#"{"name":"hello_pod","vers":"1.0.0","deps":[]}"#;
    let mut publish = (meta.len() as u32).to_le_bytes().to_vec();
    publish.extend_from_slice(meta);
    publish.extend_from_slice(&(krate.len() as u32).to_le_bytes());
    publish.extend_from_slice(&krate);
    let r = c
        .put(s.url("/crates/api/v1/crates/new"))
        .header("authorization", &tok)
        .body(publish.clone())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    let file = |f: &str| format!("/v2/conans/hello/1.0/_/_/revisions/0123abcd/files/{f}");
    for (f, body) in [
        ("conanfile.py", "from conan import ConanFile\n"),
        ("conanmanifest.txt", "1\n"),
    ] {
        let r = c
            .put(s.url(&format!("/cpp{}", file(f))))
            .bearer_auth(&tok)
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{f}");
    }
    std::fs::create_dir_all(work.join("G")).unwrap();
    std::fs::write(
        work.join("G/Package.swift"),
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeting\")\n",
    )
    .unwrap();
    run("zip", &["-qr", "g.zip", "G"]);
    let zip = work.join("g.zip");
    s.cli(&[
        "upload",
        "sw",
        zip.to_str().unwrap(),
        "-s",
        "scope=team",
        "-s",
        "name=Greeting",
        "-s",
        "version=1.0.0",
    ])
    .unwrap();
    for r in ["crates", "cpp", "sw"] {
        s.cli(&["label", r, "first"]).unwrap();
    }
    // (status, challenge, body)
    let ask = |m: reqwest::Method, p: &str, who: Option<&str>, body: Vec<u8>| {
        let mut b = c.request(m, s.url(p)).body(body);
        b = match who {
            Some("dev") => b.basic_auth("dev", Some("dev-password")),
            Some(t) => b.bearer_auth(t),
            None => b,
        };
        let r = b.send().unwrap();
        let challenge = r
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        (r.status().as_u16(), challenge, r.text().unwrap())
    };
    let cargo_err = |m: &str| json!({"errors": [{"detail": m}]}).to_string();
    let swift_err = |m: &str| json!({"detail": m}).to_string();
    let conan_401 = "log in: conan remote login <remote> token -p <token>".to_string();
    let label = "a labelled version is read-only";
    let cases = [
        (
            reqwest::Method::PUT,
            "/crates/@first/api/v1/crates/new".to_string(),
            publish,
            (Some("Cargo"), cargo_err("authentication required")),
            cargo_err(label),
        ),
        (
            reqwest::Method::DELETE,
            "/crates/@first/api/v1/crates/hello_pod/1.0.0/yank".to_string(),
            Vec::new(),
            (Some("Cargo"), cargo_err("authentication required")),
            cargo_err(label),
        ),
        (
            reqwest::Method::PUT,
            format!("/cpp/@first{}", file("conanfile.py")),
            b"from conan import ConanFile\n".to_vec(),
            (None, conan_401.clone()),
            label.to_string(),
        ),
        (
            reqwest::Method::DELETE,
            "/cpp/@first/v2/conans/hello/1.0/_/_".to_string(),
            Vec::new(),
            (None, conan_401),
            label.to_string(),
        ),
        (
            reqwest::Method::PUT,
            "/sw/@first/team/Greeting/2.0.0".to_string(),
            std::fs::read(&zip).unwrap(),
            (
                Some("Bearer realm=\"pkgpod\""),
                swift_err("authentication required"),
            ),
            swift_err(label),
        ),
    ];
    for (m, p, body, (challenge, said), read_only) in cases {
        assert_eq!(
            ask(m.clone(), &p, None, body.clone()),
            (401, challenge.map(String::from), said),
            "{m} {p} anonymous"
        );
        for who in ["dev", tok.as_str()] {
            assert_eq!(
                ask(m.clone(), &p, Some(who), body.clone()),
                (405, None, read_only.clone()),
                "{m} {p} {who}"
            );
        }
    }
}

/// An anonymous write to a public repository, which anyone may read, is
/// asked for credentials first (clients send theirs only after a 401),
/// in the format's words and with its challenge: pub's names the
/// repository's address, for `dart pub token add`; Conan's is none (it
/// logs in when told so); helm's API has the server's, as its reads of
/// a private repository do. Who logged in and may only read is refused
/// 403, as before.
#[test]
fn anon_reader_write_is_asked_to_log_in_in_the_format_s_words() {
    use reqwest::Method as M;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    for (name, format) in [
        ("dp", "pub"),
        ("nu", "nuget"),
        ("gal", "galaxy"),
        ("sw", "swift"),
        ("cpp", "conan"),
        ("charts", "helm"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    for (name, format) in [("dpriv", "pub"), ("hpriv", "helm")] {
        s.cli(&["repo", "create", name, "-f", format]).unwrap();
    }
    let c = reqwest::blocking::Client::new();
    // (status, challenge, body)
    let ask = |m: &M, p: &str, dev: bool| {
        let mut b = c.request(m.clone(), s.url(p)).body("hello");
        if dev {
            b = b.basic_auth("dev", Some("dev-password"));
        }
        let r = b.send().unwrap();
        let challenge = r
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        (r.status().as_u16(), challenge, r.text().unwrap())
    };
    let dart = |repo: &str| {
        Some(format!(
            "Bearer realm=\"pub\", message=\"use a pkgpod token: dart pub token add {}\"",
            s.url(&format!("/{repo}/"))
        ))
    };
    let pub_err = |code: &str, m: &str| json!({"error": {"code": code, "message": m}}).to_string();
    let galaxy_err = |code: &str, m: &str| {
        json!({"errors": [{"status": code, "code": "invalid", "title": m}]}).to_string()
    };
    let swift_err = |m: &str| json!({"detail": m}).to_string();
    let basic = Some("Basic realm=\"pkgpod\"".to_string());
    let conan_401 = "log in: conan remote login <remote> token -p <token>".to_string();
    let helm = json!({"error": "not allowed"}).to_string();
    let anon = "authentication required";
    let conan_file = "/cpp/v2/conans/hello/1.0/_/_/revisions/0123abcd/files/conanfile.py";
    // (method, path, the 401's challenge and body, a reader's 403)
    let cases = [
        (
            M::GET,
            "/dp/api/packages/versions/new",
            dart("dp"),
            pub_err("401", anon),
            pub_err("403", "no write access to dp"),
        ),
        (
            M::POST,
            "/dp/api/packages/versions/upload",
            dart("dp"),
            pub_err("401", anon),
            pub_err("403", "no write access to dp"),
        ),
        (
            M::PUT,
            "/nu/api/v2/package",
            basic.clone(),
            anon.to_string(),
            "no write access to nu".to_string(),
        ),
        (
            M::DELETE,
            "/nu/api/v2/package/Hello.Pk/1.0.0",
            basic.clone(),
            anon.to_string(),
            "no write access to nu".to_string(),
        ),
        (
            M::POST,
            "/gal/api/v3/artifacts/collections/",
            Some("Token realm=\"pkgpod\"".to_string()),
            galaxy_err("401", anon),
            galaxy_err("403", "no write access to gal"),
        ),
        (
            M::PUT,
            "/sw/team/hello/1.0.0",
            Some("Bearer realm=\"pkgpod\"".to_string()),
            swift_err(anon),
            swift_err("no write access to sw"),
        ),
        (
            M::PUT,
            conan_file,
            None,
            conan_401.clone(),
            "no write access to cpp".to_string(),
        ),
        (
            M::DELETE,
            "/cpp/v2/conans/hello/1.0/_/_",
            None,
            conan_401,
            "no write access to cpp".to_string(),
        ),
        (
            M::POST,
            "/charts/api/charts",
            basic.clone(),
            helm.clone(),
            helm.clone(),
        ),
        (
            M::DELETE,
            "/charts/api/charts/web/0.1.0",
            basic.clone(),
            helm.clone(),
            helm.clone(),
        ),
    ];
    for (m, p, challenge, said, forbidden) in cases {
        assert_eq!(
            ask(&m, p, false),
            (401, challenge, said),
            "{m} {p} anonymous"
        );
        assert_eq!(ask(&m, p, true), (403, None, forbidden), "{m} {p} dev");
    }
    // A private repository's reads: the same challenges.
    assert_eq!(
        ask(&M::GET, "/dpriv/api/packages/hello", false),
        (401, dart("dpriv"), pub_err("401", anon)),
        "pub read"
    );
    assert_eq!(
        ask(&M::GET, "/hpriv/api/charts", false),
        (401, basic, helm),
        "helm read"
    );
}

/// Who logged in without a role on a private Swift or Galaxy repository
/// finds it not there in the API's own words (its 404 of anything not
/// there), not in the server's plain text; and a write to a cargo proxy
/// or group is told it is read through in cargo's JSON errors, which
/// cargo shows, with the methods it takes, as a hosted registry's
/// refusals are in.
#[test]
fn anon_reader_write_neighbours_are_refused_in_the_format_s_words() {
    use reqwest::Method as M;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    for (name, format) in [("swpriv", "swift"), ("galpriv", "galaxy")] {
        s.cli(&["repo", "create", name, "-f", format]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "crates",
        "-f",
        "cargo",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    for (name, kind, set) in [
        ("cp", "proxy", up.as_str()),
        ("cg", "group", "members=crates"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "cargo",
            "-k",
            kind,
            "-s",
            set,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::new();
    // (status, content type, Content-Version, Allow, body)
    let ask = |m: &M, p: &str| {
        let r = c
            .request(m.clone(), s.url(p))
            .basic_auth("dev", Some("dev-password"))
            .body("hello")
            .send()
            .unwrap();
        let h = |k: &str| {
            r.headers()
                .get(k)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        };
        let seen = (
            h("content-type"),
            h("content-version"),
            h("allow"),
            h("www-authenticate"),
        );
        (r.status().as_u16(), seen, r.text().unwrap())
    };
    let problem = Some("application/problem+json".to_string());
    let json_type = Some("application/json".to_string());
    let swift_404 = json!({"detail": "not found"}).to_string();
    let galaxy_404 =
        json!({"errors": [{"status": "404", "code": "not_found", "title": "not found"}]})
            .to_string();
    for (m, p, seen, body) in [
        (
            M::GET,
            "/swpriv/identifiers?url=x",
            (problem.clone(), Some("1".to_string()), None, None),
            swift_404.clone(),
        ),
        (
            M::PUT,
            "/swpriv/team/hello/1.0.0",
            (problem, Some("1".to_string()), None, None),
            swift_404,
        ),
        (
            M::GET,
            "/galpriv/api/",
            (json_type.clone(), None, None, None),
            galaxy_404.clone(),
        ),
        (
            M::POST,
            "/galpriv/api/v3/artifacts/collections/",
            (json_type.clone(), None, None, None),
            galaxy_404,
        ),
    ] {
        assert_eq!(ask(&m, p), (404, seen, body), "{m} {p}");
    }
    let reads = Some("GET, HEAD".to_string());
    let cargo_err = |m: &str| json!({"errors": [{"detail": m}]}).to_string();
    for (m, p, said) in [
        (
            M::PUT,
            "/cp/api/v1/crates/new",
            "cp is a proxy: it is read only",
        ),
        (
            M::PUT,
            "/cg/api/v1/crates/new",
            "cg is a group: it is read only",
        ),
        (
            M::DELETE,
            "/cg/api/v1/crates/hello/1.0.0/yank",
            "cg is a group: it is read only",
        ),
    ] {
        assert_eq!(
            ask(&m, p),
            (
                405,
                (json_type.clone(), None, reads.clone(), None),
                cargo_err(said)
            ),
            "{m} {p}"
        );
    }
}

/// A path no repository holds is answered with the 404 a private
/// repository's gives one without a role, its headers alike: to a
/// caller with credentials (Authorization, or NuGet's key alone) it
/// varies on them, as that one does, at every method; else the two
/// told apart which private repository is there. An anonymous caller is
/// asked to log in at a private repository (rule 1), not at a path of
/// none, which no one's credentials change.
#[test]
fn no_repository_headers() {
    use reqwest::Method;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "fpriv",
        "-f",
        "files",
        "-s",
        "visibility=private",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "feed",
        "-f",
        "nuget",
        "-s",
        "visibility=private",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "open",
        "-f",
        "nuget",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    // A key that may read another feed only: no role on `feed`.
    let key = s
        .cli(&["token", "create", "other", "--repos", "open"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    // (status, the headers but Date, the body)
    type Seen = (u16, Vec<(String, String)>, String);
    let ask = |m: &Method, p: &str, who: &str| -> Seen {
        let mut b = c.request(m.clone(), s.url(p));
        if *m == Method::PUT || *m == Method::POST {
            b = b.body("hello");
        }
        b = match who {
            "dev" => b.basic_auth("dev", Some("dev-password")),
            "key" => b.header("X-NuGet-ApiKey", &key),
            _ => b,
        };
        let r = b.send().unwrap();
        let st = r.status().as_u16();
        let mut hd: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| k.as_str() != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        hd.sort();
        (st, hd, r.text().unwrap())
    };
    let methods = [
        Method::GET,
        Method::HEAD,
        Method::PUT,
        Method::POST,
        Method::DELETE,
    ];
    for m in &methods {
        let private = ask(m, "/fpriv/a.txt", "dev");
        let none = ask(m, "/fnone/a.txt", "dev");
        assert_eq!(private.0, 404, "{m}: {private:?}");
        assert_eq!(none, private, "{m}");
        assert!(
            none.1.contains(&("vary".into(), "Authorization".into())),
            "{m}: {none:?}"
        );
    }
    // NuGet's key alone, at a feed it has no role on: the feed's words
    // are its own, the headers those of a path of none.
    let varies = |(st, hd, _): Seen| -> (u16, Vec<(String, String)>) {
        let hd = hd
            .into_iter()
            .filter(|(k, _)| k == "vary" || k == "cache-control")
            .collect();
        (st, hd)
    };
    for m in &methods {
        let private = varies(ask(m, "/feed/index.json", "key"));
        let none = varies(ask(m, "/nofeed/index.json", "key"));
        assert_eq!(private.0, 404, "{m}: {private:?}");
        assert_eq!(none, private, "{m}");
        assert_eq!(
            none.1,
            [
                ("vary".to_string(), "Authorization".to_string()),
                ("vary".to_string(), "X-NuGet-ApiKey".to_string()),
            ],
            "{m}"
        );
    }
    // No credentials: a path of none is the same 404 to everyone.
    for m in &methods {
        let (st, hd, _) = ask(m, "/fnone/a.txt", "");
        assert_eq!(st, 404, "{m}");
        assert!(!hd.iter().any(|(k, _)| k == "vary"), "{m}: {hd:?}");
        let (st, _, _) = ask(m, "/fpriv/a.txt", "");
        assert_eq!(st, 401, "{m}");
    }
}

/// Search looks only through what the caller may read: neither what it
/// lists nor whether the list was cut tells of a private repository's
/// packages, and a private repository is answered as one not there.
#[test]
fn search_tells_nothing_of_private_repositories() {
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["repo", "create", "hidden", "-f", "files"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "open",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let upload = |repo: &str, name: &str| {
        let f = s.dir.path().join(name);
        std::fs::write(&f, name).unwrap();
        s.cli(&[
            "upload",
            repo,
            f.to_str().unwrap(),
            "-s",
            &format!("path=lib/{name}"),
        ])
        .unwrap();
    };
    upload("hidden", "classified-tool.txt");
    for n in 1..=5 {
        upload("hidden", &format!("inner-{n}.txt"));
    }
    upload("open", "inner-z.txt");
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let c = reqwest::blocking::Client::new();
    let search = |q: &str, who: Option<(&str, &str)>| {
        let mut r = c.get(format!("{}/api/v1/search?{q}", s.api));
        if let Some((u, p)) = who {
            r = r.basic_auth(u, Some(p));
        }
        let r = r.send().unwrap();
        let st = r.status().as_u16();
        let more = r.headers().contains_key("x-pkgpod-more");
        let v: Value = r.json().unwrap_or(Value::Null);
        let repos: Vec<String> = v
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| h["repo"].as_str().unwrap_or("").to_string())
            .collect();
        (st, repos, more)
    };
    for who in [None, Some(("dev", "dev-password"))] {
        assert_eq!(
            search("q=classified&limit=0", who),
            (200, vec![], false),
            "{who:?}"
        );
        assert_eq!(search("q=classified", who), (200, vec![], false), "{who:?}");
        // Five private matches come first: the public one is still found.
        assert_eq!(
            search("q=inner&limit=1", who),
            (200, vec!["open".to_string()], false),
            "{who:?}"
        );
        let hidden = search("q=&repo=hidden&limit=0", who);
        assert_eq!(hidden, search("q=&repo=nosuch&limit=0", who), "{who:?}");
        assert_ne!(hidden.0, 200, "{who:?}");
    }
    // Whoever may read them all is told there are more.
    let admin = Some(("admin", pw.trim()));
    let (st, repos, more) = search("q=inner&limit=1", admin);
    assert_eq!((st, repos.len(), more), (200, 1, true));
    assert_eq!(search("q=inner", admin).1.len(), 6);
}

/// A caller without a right to a repository learns nothing of it: not
/// its notes, not which labels it has; a logged-in one is answered as if
/// it were not there, and only a reader who may not write is refused.
#[test]
fn refusals_tell_nothing_of_what_is_there() {
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    for (name, format) in [
        ("cpp", "conan"),
        ("charts", "helm"),
        ("rb", "gems"),
        ("sw", "swift"),
        ("gal", "galaxy"),
        ("cr", "cargo"),
        ("dp", "pub"),
        ("nu", "nuget"),
    ] {
        s.cli(&["repo", "create", name, "-f", format]).unwrap();
    }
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
    s.cli(&["label", "cpp", "first"]).unwrap();
    let status = |m: reqwest::Method, path: &str, dev: bool| {
        let mut r = c.request(m, s.url(path));
        if dev {
            r = r.basic_auth("dev", Some("dev-password"));
        }
        r.send().unwrap().status().as_u16()
    };
    let get = reqwest::Method::GET;
    assert_eq!(
        status(get.clone(), "/cpp/", false),
        401,
        "the remote's note"
    );
    // A label that is there and one that is not: the same refusal.
    for repo in ["cpp", "sw", "gal", "cr", "dp", "nu"] {
        let known = status(get.clone(), &format!("/{repo}/@first/x"), false);
        let unknown = status(get.clone(), &format!("/{repo}/@nothere/x"), false);
        assert_eq!(unknown, 401, "{repo}");
        if repo == "cpp" {
            assert_eq!(known, 401, "{repo}");
        }
    }
    // Logged in, without a right: not there.
    for path in [
        "/cpp/v2/conans/search",
        "/charts/api/charts",
        "/sw/identifiers?url=x",
        "/gal/api/",
    ] {
        assert_eq!(status(get.clone(), path, true), 404, "{path}");
    }
    assert_eq!(
        status(reqwest::Method::POST, "/rb/api/v1/gems", true),
        404,
        "gem push"
    );
    // A reader who may not write: refused.
    s.cli(&["grant", "set", "rb", "user:dev", "read"]).unwrap();
    assert_eq!(status(reqwest::Method::POST, "/rb/api/v1/gems", true), 403);
    // Not there, whatever the method: twine's upload too.
    for (name, format) in [
        ("fpriv", "files"),
        ("dpriv", "deb"),
        ("rpriv", "rpm"),
        ("mpriv", "maven"),
        ("ppriv", "pypi"),
    ] {
        let mut args = vec!["repo", "create", name, "-f", format];
        if format == "deb" {
            args.extend(["-s", "sign=false"]);
        }
        s.cli(&args).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "fpub",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    use reqwest::Method;
    for m in [Method::DELETE, Method::POST, Method::PUT, Method::GET] {
        for repo in ["nosuch", "fpriv", "dpriv", "rpriv", "mpriv", "ppriv"] {
            for path in ["a/b.txt", "", "legacy/"] {
                let path = format!("/{repo}/{path}");
                assert_eq!(status(m.clone(), &path, true), 404, "{m} {path}");
            }
        }
    }
    // Without credentials they are asked for (twine sends them then); a
    // public repository says what may not be done.
    for path in ["/ppriv/", "/ppriv/legacy/", "/fpriv/a.txt"] {
        assert_eq!(status(Method::POST, path, false), 401, "{path}");
    }
    assert_eq!(status(Method::DELETE, "/fpub/a.txt", false), 405);
}

/// Trusted publishing: a CI job's OIDC token, as a rule allows, for a
/// short-lived token of the rule's user, limited to its repositories.
/// Trust rules without a user: their tokens write to their repositories
/// and nothing else; a repository's admins make such rules for it.
#[test]
fn trusted_publishing_without_a_user() {
    let s = Server::start();
    for r in ["out", "mine", "theirs"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    // A server admin's rule, no user (the fake issuer is not GitHub's).
    let out = s
        .cli(&[
            "trust",
            "add",
            "pub",
            "--issuer",
            &issuer,
            "--claim",
            "repository=org/app",
            "--repos",
            "out",
        ])
        .unwrap();
    assert!(out.contains("token of trust:pub for out"), "{out}");
    let api = reqwest::blocking::Client::new();
    let r = api
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({"token": iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": "p1"}))}))
        .send()
        .unwrap();
    let v: Value = r.json().unwrap();
    assert!(v["user"].is_null() && v["rule"] == "pub", "{v}");
    let tok = v["token"].as_str().unwrap().to_string();
    let put = |repo: &str| {
        api.put(s.url(&format!("/{repo}/app-1.0.tar.gz")))
            .basic_auth("token", Some(&tok))
            .body("app")
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    // Its repository, written to; another not; its settings, grants and
    // rules not; nothing that needs a user.
    assert_eq!(put("out"), 201);
    assert!(matches!(put("theirs"), 401 | 403 | 404));
    let call = |m: reqwest::Method, p: &str, body: Value| {
        api.request(m, format!("{}{p}", s.api))
            .bearer_auth(&tok)
            .json(&body)
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(
        call(
            reqwest::Method::PATCH,
            "/api/v1/repos/out",
            json!({"settings": {"description": "x"}})
        ),
        403
    );
    assert_eq!(
        call(
            reqwest::Method::PUT,
            "/api/v1/repos/out/grants",
            json!({"subject": "user:x", "role": "read"})
        ),
        403
    );
    assert_eq!(
        call(
            reqwest::Method::POST,
            "/api/v1/trust",
            json!({"name": "more", "claims": {"repository": "org/app"}, "repos": ["out"]})
        ),
        403
    );
    // It logged in, as no user: not asked to log in again (401).
    assert_eq!(
        call(reqwest::Method::GET, "/api/v1/tokens", Value::Null),
        403
    );
    let log = s.json(&["versions", "out"]);
    assert_eq!(log[0]["actor"], "trust:pub", "{log}");
    // A rule saved again drops the tokens it gave before; one removed
    // takes its tokens' rights with it.
    s.cli(&[
        "trust",
        "add",
        "pub",
        "--issuer",
        &issuer,
        "--claim",
        "repository=org/app",
        "--repos",
        "out,theirs",
    ])
    .unwrap();
    assert!(matches!(put("theirs"), 401 | 403));
    assert!(matches!(put("out"), 401 | 403));
    s.cli(&["trust", "remove", "pub"]).unwrap();

    // A repository's admin: rules without a user, GitHub's, for what they
    // admin; nothing else, nor others' rules.
    s.cli_in(
        &["user", "add", "lead", "--password-stdin"],
        "lead-password",
    )
    .unwrap();
    s.cli(&["grant", "set", "mine", "user:lead", "admin"])
        .unwrap();
    s.cli(&["grant", "set", "theirs", "user:lead", "write"])
        .unwrap();
    s.cli_in(&["user", "add", "ci", "--password-stdin"], "ci-password-1")
        .unwrap();
    let as_lead = |m: reqwest::Method, p: &str, body: Value| {
        let r = api
            .request(m, format!("{}{p}", s.api))
            .basic_auth("lead", Some("lead-password"))
            .json(&body)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let rule = |name: &str, extra: Value| {
        let mut b = json!({"name": name, "claims": {"repository": "org/app"}, "repos": ["mine"]});
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    let (st, t) = as_lead(
        reqwest::Method::POST,
        "/api/v1/trust",
        rule("lead-pub", json!({})),
    );
    assert_eq!(st, 201, "{t}");
    for (extra, why) in [
        (json!({"user": "ci"}), "server admins"),
        (json!({"issuer": issuer}), "other issuers"),
        (
            json!({"repos": ["mine", "theirs"]}),
            "repositories you admin",
        ),
    ] {
        let (st, t) = as_lead(
            reqwest::Method::POST,
            "/api/v1/trust",
            rule("x", extra.clone()),
        );
        assert_eq!(st, 403, "{extra} {t}");
        assert!(t.contains(why), "{extra} {t}");
    }
    // Others' rules: one with a user, one for a repository they do not
    // admin; neither replaced nor removed.
    s.cli(&[
        "trust", "add", "admins", "--github", "org/app", "--user", "ci", "--repos", "mine",
    ])
    .unwrap();
    s.cli(&[
        "trust",
        "add",
        "elsewhere",
        "--github",
        "org/app",
        "--repos",
        "theirs",
    ])
    .unwrap();
    for name in ["admins", "elsewhere"] {
        let (st, t) = as_lead(
            reqwest::Method::POST,
            "/api/v1/trust",
            rule(name, json!({})),
        );
        assert_eq!(st, 403, "{name} {t}");
        let (st, t) = as_lead(
            reqwest::Method::DELETE,
            &format!("/api/v1/trust/{name}"),
            Value::Null,
        );
        assert_eq!(st, 403, "{name} {t}");
    }
    let (st, t) = as_lead(reqwest::Method::GET, "/api/v1/trust", Value::Null);
    assert_eq!(st, 200);
    let names: Vec<String> = serde_json::from_str::<Value>(&t)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        ["admins", "lead-pub"],
        "only those naming a repository they admin"
    );
    let (st, _) = as_lead(
        reqwest::Method::DELETE,
        "/api/v1/trust/lead-pub",
        Value::Null,
    );
    assert_eq!(st, 204);
    // A writer makes none.
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["grant", "set", "mine", "user:dev", "write"])
        .unwrap();
    let r = api
        .post(format!("{}/api/v1/trust", s.api))
        .basic_auth("dev", Some("dev-password"))
        .json(&rule("dev-pub", json!({})))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    // Nor sees the Access tab, nor opens it.
    let (cd, sidd, _) = console_login(&s, "dev", "dev-password");
    let get = |p: &str| {
        cd.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sidd}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    assert!(!get("/r/mine").contains("tab=access"));
    let acc = get("/r/mine/access");
    assert!(
        !acc.contains("Who has access") && !acc.contains("repo-trust"),
        "{acc}"
    );
    // The console: the card for the repository's admin, without a user.
    let (c, sid, _) = console_login(&s, "lead", "lead-password");
    let st = c
        .get(format!("{}/r/mine/access", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        st.contains(r#"id="repo-trust""#) && !st.contains(r#"name="user""#),
        "{st}"
    );
    // The workflow to use, with this server's address and this
    // repository, as the files format uploads.
    assert!(
        st.contains(&format!("url: {}\n", s.api))
            && st.contains(&format!("curl -fsSL {}/cli/install.sh", s.api))
            && st.contains("repository: mine")
            && st.contains("pkgpod upload mine dist/* -s path=")
            && st.contains("uses: &#60;owner&#62;/pkgpod@master")
            && !st.contains("this server"),
        "{st}"
    );
    assert!(
        !st.contains(r#"id="repo-webhooks""#),
        "webhooks stay with server admins"
    );
    // A repository deleted: rules without a user name it no more, and
    // go when they name nothing.
    s.cli(&["repo", "delete", "theirs", "-y"]).unwrap();
    let rules = s.cli(&["trust", "list"]).unwrap();
    assert!(
        !rules.contains("elsewhere") && rules.contains("admins"),
        "{rules}"
    );
}

/// A trust rule without a user, `rule`, for `repos`, and the token a CI
/// job's OIDC token is given for it (`trust:<rule>`).
fn publisher_token_of(s: &Server, rule: &str, repos: &str) -> String {
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    s.cli(&[
        "trust",
        "add",
        rule,
        "--issuer",
        &issuer,
        "--claim",
        "repository=org/app",
        "--repos",
        repos,
    ])
    .unwrap();
    let t = iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": rule}));
    let v: Value = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({ "token": t }))
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert!(v["user"].is_null() && v["rule"] == rule, "{v}");
    v["token"].as_str().unwrap().to_string()
}

/// A trust rule's token without a user is a caller who logged in, as
/// `trust:<rule>`: asked who it is, npm's whoami, a registry's version
/// check (where docker logs in) and Conan's login say so, where an
/// anonymous caller is asked to log in; so does the API's status.
#[test]
fn trust_token_logs_in_as_its_rule() {
    let s = Server::start();
    for (name, format) in [("na", "npm"), ("img", "oci"), ("cpp", "conan")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    s.cli(&["repo", "create", "out", "-f", "files"]).unwrap();
    let tok = publisher_token_of(&s, "ci", "out");
    let c = reqwest::blocking::Client::new();
    // (status, body): anonymous, as npm sends a token (Bearer), or as
    // docker and Conan send it (Basic, the token as the password).
    let ask = |url: String, who: Option<&str>| {
        let b = c.get(url);
        let b = match who {
            Some("bearer") => b.bearer_auth(&tok),
            Some(_) => b.basic_auth("token", Some(&tok)),
            None => b,
        };
        let r = b.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let whoami = s.url("/na/-/whoami");
    assert_eq!(ask(whoami.clone(), None).0, 401);
    assert_eq!(
        ask(whoami, Some("bearer")),
        (200, json!({"username": "trust:ci"}).to_string())
    );
    let v2 = s.url("/v2/");
    assert_eq!(ask(v2.clone(), None).0, 401);
    assert_eq!(ask(v2, Some("basic")), (200, "{}".into()));
    let check = s.url("/cpp/v2/users/check_credentials");
    assert_eq!(ask(check.clone(), None).0, 401);
    assert_eq!(ask(check, Some("basic")), (200, "trust:ci".into()));
    assert_eq!(
        ask(s.url("/cpp/v2/users/authenticate"), Some("basic")),
        (200, tok.clone())
    );
    let status = format!("{}/api/v1/status", s.api);
    let v: Value = serde_json::from_str(&ask(status.clone(), Some("bearer")).1).unwrap();
    assert_eq!(
        (&v["user"], &v["admin"]),
        (&json!("trust:ci"), &json!(false))
    );
    let v: Value = serde_json::from_str(&ask(status, None).1).unwrap();
    assert!(v["user"].is_null(), "{v}");
}

/// A trust rule's token without a user has its rule's rights and no
/// other, as a caller who logged in: a private repository it may not
/// read is not there for it (404, where an anonymous caller is asked to
/// log in), whether the server's gate refuses it or a format's own
/// handler (pub's publishing); a public one it may only read refuses
/// its write (403, a group's says it is read through, 405); its own
/// repository it writes. The API answers it alike, and what needs a
/// user it refuses (403) rather than asking it to log in.
#[test]
fn trust_token_has_its_rule_s_rights_only() {
    use reqwest::Method as M;
    let s = Server::start();
    for r in ["out", "secret"] {
        s.cli(&["repo", "create", r, "-f", "files"]).unwrap();
    }
    s.cli(&["repo", "create", "dp", "-f", "pub"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "open",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "fg",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=open",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = publisher_token_of(&s, "ci", "out");
    let c = reqwest::blocking::Client::new();
    let ask = |m: M, url: String, auth: bool| {
        let b = c.request(m, url).body("hello\n");
        let b = if auth {
            b.basic_auth("token", Some(&tok))
        } else {
            b
        };
        b.send().unwrap().status().as_u16()
    };
    for (m, p, anonymous, token) in [
        (M::GET, "/secret/", 401, 404),
        (M::GET, "/secret/a.txt", 401, 404),
        (M::PUT, "/secret/a.txt", 401, 404),
        (M::GET, "/dp/api/packages/versions/new", 401, 404),
        (M::PUT, "/open/a.txt", 401, 403),
        (M::PUT, "/fg/a.txt", 401, 405),
        (M::PUT, "/out/a.txt", 401, 201),
    ] {
        assert_eq!(
            ask(m.clone(), s.url(p), false),
            anonymous,
            "{m} {p} anonymous"
        );
        assert_eq!(ask(m.clone(), s.url(p), true), token, "{m} {p} trust token");
    }
    let log = s.json(&["versions", "out"]);
    assert_eq!(log[0]["actor"], "trust:ci", "{log}");
    let api = |p: &str| format!("{}/api/v1{p}", s.api);
    for (p, anonymous, token) in [
        ("/repos/secret", 401, 404),
        ("/repos/out", 401, 200),
        ("/tokens", 401, 403),
        ("/me", 401, 403),
    ] {
        assert_eq!(ask(M::GET, api(p), false), anonymous, "GET {p} anonymous");
        assert_eq!(ask(M::GET, api(p), true), token, "GET {p} trust token");
    }
}

#[test]
fn trusted_publishing() {
    let s = Server::start();
    s.cli(&["repo", "create", "out", "-f", "files"]).unwrap();
    s.cli(&["repo", "create", "other", "-f", "files"]).unwrap();
    s.cli_in(
        &["user", "add", "ci", "--password-stdin"],
        "ci-password-1234",
    )
    .unwrap();
    s.cli(&["grant", "set", "out", "user:ci", "write"]).unwrap();
    s.cli(&["grant", "set", "other", "user:ci", "write"])
        .unwrap();
    let (issuer, iss) = fake_issuer(json!({
        "repository": "org/app", "ref": "refs/tags/v1.0",
        "workflow_ref": "org/app/.github/workflows/release.yml@refs/tags/v1.0",
    }));

    // Rules say who they trust; a GitHub one names its repository.
    let e = s
        .cli(&[
            "trust", "add", "loose", "--issuer", &issuer, "--claim", "ref=*", "--user", "ci",
            "--repos", "out",
        ])
        .unwrap_err();
    assert!(e.contains("names who it trusts"), "{e}");
    let e = s
        .cli(&[
            "trust", "add", "gh", "--github", "org/*", "--user", "ci", "--repos", "out",
        ])
        .unwrap_err();
    assert!(e.contains("names its repository"), "{e}");
    let e = s
        .cli(&[
            "trust",
            "add",
            "r",
            "--issuer",
            "http://example.org",
            "--claim",
            "repository=org/app",
            "--user",
            "ci",
            "--repos",
            "out",
        ])
        .unwrap_err();
    assert!(e.contains("https address"), "{e}");
    let out = s
        .cli(&[
            "trust",
            "add",
            "release",
            "--issuer",
            &issuer,
            "--claim",
            "repository=org/app",
            "--ref",
            "refs/tags/v*",
            "--user",
            "ci",
            "--repos",
            "out",
            "--minutes",
            "5",
        ])
        .unwrap();
    assert!(
        out.contains("trust rule release") && out.contains("5-minute token of ci for out"),
        "{out}"
    );
    assert!(
        s.cli(&["trust", "list"])
            .unwrap()
            .contains("ref=refs/tags/v* repository=org/app")
    );

    let exchange = |token: &str| {
        let r = reqwest::blocking::Client::new()
            .post(format!("{}/api/v1/oidc/token", s.api))
            .json(&json!({"token": token}))
            .send()
            .unwrap();
        (r.status().as_u16(), r.json::<Value>().unwrap_or_default())
    };
    let claims = |extra: Value| {
        let mut c = json!({"aud": "pkgpod", "repository": "org/app", "ref": "refs/tags/v1.0"});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        c
    };
    // Matching: a token of ci, for out only, that writes and expires.
    let first = iss.token(claims(json!({"jti": "one"})));
    let (st, v) = exchange(&first);
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (v["user"].as_str(), v["rule"].as_str()),
        (Some("ci"), Some("release"))
    );
    let tok = v["token"].as_str().unwrap().to_string();
    let left = v["expires"].as_i64().unwrap() - pkgpod_base_now();
    assert!((240..=300).contains(&left), "{left}");
    let c = reqwest::blocking::Client::new();
    let put = |repo: &str| {
        c.put(s.url(&format!("/{repo}/app-1.0.tar.gz")))
            .basic_auth("token", Some(&tok))
            .body("app")
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(put("out"), 201);
    // Limited to the rule's repositories (another, private, is not even
    // there for it).
    assert!(matches!(put("other"), 403 | 404));
    // Used once only: the same token, and another one with its jti
    // (issued at another second, say).
    for again in [first, iss.token(claims(json!({"jti": "one", "run": 2})))] {
        let (st, v) = exchange(&again);
        assert_eq!(st, 403, "{v}");
        assert!(v.to_string().contains("exchanged already"), "{v}");
    }
    // What does not match is refused, and says what it was.
    for (extra, why) in [
        (
            json!({"ref": "refs/heads/master", "jti": "2"}),
            "no trust rule matches",
        ),
        (
            json!({"repository": "org/other", "jti": "3"}),
            "no trust rule matches",
        ),
        (
            json!({"aud": "something-else", "jti": "4"}),
            "no trust rule matches",
        ),
        (
            json!({"exp": pkgpod_base_now() - 600, "jti": "5"}),
            "expired",
        ),
        (
            json!({"iss": "https://elsewhere.example.org", "jti": "6"}),
            "issuer",
        ),
    ] {
        let (st, v) = exchange(&iss.token(claims(extra.clone())));
        assert_eq!(st, 403, "{extra} {v}");
        assert!(v.to_string().contains(why), "{extra} {v}");
    }
    // A token another key signed (or tampered with) does not verify.
    let t = iss.token(claims(json!({"jti": "7"})));
    let (h, rest) = t.split_once('.').unwrap();
    let (p, sig) = rest.split_once('.').unwrap();
    use base64::Engine as _;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    // The same claims but another ref, under the old signature.
    let mut c: Value = serde_json::from_slice(&b.decode(p).unwrap()).unwrap();
    c["ref"] = json!("refs/tags/v9.9");
    c["jti"] = json!("8");
    let forged = b.encode(c.to_string());
    let (st, v) = exchange(&format!("{h}.{forged}.{sig}"));
    assert_eq!(st, 403);
    assert!(v.to_string().contains("signature"), "{v}");
    let (st, _) = exchange("not.a.jwt");
    assert_eq!(st, 403);

    // The CLI in GitHub Actions: asks the runner for its token, logs in.
    let cfg = s.dir.path().join("ci-cfg");
    let out = s
        .cmd()
        .env("XDG_CONFIG_HOME", &cfg)
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("{issuer}/gha?api-version=2.0"),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ci-secret")
        .args(["login", "--oidc"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.contains("logged in as ci by trust rule release (for out;"),
        "{said}"
    );
    // A CI run's files in one upload: one version, under one directory.
    let before = s.json(&["versions", "out"]).as_array().unwrap().len();
    let (a, b) = (cfg.join("ci.tar.gz"), cfg.join("SHA256SUMS"));
    std::fs::write(&a, "ci").unwrap();
    std::fs::write(&b, "sums").unwrap();
    let out = s
        .cmd()
        .env("XDG_CONFIG_HOME", &cfg)
        .args([
            "upload",
            "out",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "-s",
            "path=ci/run-1/",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = s.json(&["versions", "out"]);
    assert_eq!(v.as_array().unwrap().len(), before + 1, "{v}");
    assert_eq!(
        get(&s.url("/out/ci/run-1/SHA256SUMS"), None).0,
        401,
        "private"
    );
    let ls = s.cli(&["ls", "out", "ci/run-1"]).unwrap();
    assert!(
        ls.contains("ci.tar.gz") && ls.contains("SHA256SUMS"),
        "{ls}"
    );
    // Without the job's permission there is nothing to exchange.
    let out = s
        .cmd()
        .env("XDG_CONFIG_HOME", &cfg)
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
        .env_remove("PKGPOD_OIDC_TOKEN")
        .args(["login", "--oidc"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("id-token: write"));

    // A removed rule trusts no one.
    s.cli(&["trust", "remove", "release"]).unwrap();
    let (st, _) = exchange(&iss.token(claims(json!({"jti": "9"}))));
    assert_eq!(st, 403);
    // Others see the rules for repositories they admin (none here) and
    // make none.
    let r = reqwest::blocking::Client::new()
        .get(format!("{}/api/v1/trust", s.api))
        .basic_auth("ci", Some("ci-password-1234"))
        .send()
        .unwrap();
    assert_eq!(r.json::<Value>().unwrap(), json!([]));
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/trust", s.api))
        .basic_auth("ci", Some("ci-password-1234"))
        .json(&json!({"name": "x", "claims": {"repository": "org/app"}, "repos": ["out"]}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
}
