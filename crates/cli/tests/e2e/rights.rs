// SPDX-License-Identifier: AGPL-3.0-only

//! Rights: visibility, users, tokens, trust and trusted publishing, and
//! refusals that tell nothing.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::have;
use pkgpod_server::auth::oidc::testutil::Issuer;
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// The claims of a CI job's OIDC token for org/app, with `jti`.
fn ci_claims(jti: &str) -> Value {
    json!({"aud": "pkgpod", "repository": "org/app", "jti": jti})
}

/// An OIDC token exchanged at the API: the status and answer.
fn exchange(s: &Server, token: &str) -> (u16, Value) {
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({ "token": token }))
        .send()
        .unwrap();
    (r.status().as_u16(), r.json().unwrap_or(Value::Null))
}

/// A fake issuer, and trust rule `rule` trusting its tokens of org/app
/// for audience pkgpod, with `more` (its user and repositories).
fn trust_rule(s: &Server, rule: &str, more: &str) -> (String, Arc<Issuer>) {
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    let add = format!(
        "trust create {rule} --issuer {issuer} --claim repository=org/app --audience pkgpod"
    );
    cli_ok(s, &format!("{add} {more}"));
    (issuer, iss)
}

/// A trust rule without a user, `rule`, for `repos`, and the token a CI
/// job's OIDC token is given for it (`trust:<rule>`).
fn publisher_token_of(s: &Server, rule: &str, repos: &str) -> String {
    let (_, iss) = trust_rule(s, rule, &format!("--repos {repos}"));
    let (_, v) = exchange(s, &iss.token(ci_claims(rule)));
    assert!(v["user"].is_null() && v["rule"] == rule, "{v}");
    v["token"].as_str().unwrap().to_string()
}

/// A token of dev's (password dev-password), named `name`, for `repos`.
fn dev_token(s: &Server, name: &str, repos: &[&str]) -> String {
    let body = json!({"name": name, "repos": repos});
    let dev = As::User("dev", "dev-password");
    let (_, v, _) = call(s, Method::POST, "/api/v1/tokens", dev, body);
    v["token"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_string()
}

/// The CLI with its config in `cfg`, in a GitHub Actions job whose
/// runner gives out `issuer`'s tokens (none: a job without the
/// permission): its exit code, and its output and errors.
fn ci_cli(s: &Server, cfg: &Path, issuer: Option<&str>, args: &[&str]) -> (Option<i32>, String) {
    let mut c = s.cmd();
    c.env("XDG_CONFIG_HOME", cfg);
    match issuer {
        Some(i) => c
            .env(
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                format!("{i}/gha?api-version=2.0"),
            )
            .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ci-secret"),
        None => c
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
            .env_remove("PKGPOD_OIDC_TOKEN"),
    };
    let o = c.args(args).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    let err = String::from_utf8_lossy(&o.stderr);
    (o.status.code(), format!("{out}{err}"))
}

/// The audit's rows of failed logins: their targets and details.
fn failed_logins(s: &Server) -> Vec<(Value, Value)> {
    let pw = admin_password(s);
    let admin = As::User("admin", &pw);
    let (_, v, _) = call(
        s,
        Method::GET,
        "/api/v1/audit?limit=500",
        admin,
        Value::Null,
    );
    let mut rows: Vec<(Value, Value)> = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["action"] == "login failed")
        .map(|r| (r["target"].clone(), r["detail"].clone()))
        .collect();
    rows.sort_by_key(|r| r.1.to_string());
    rows
}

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
    let e = cli_fails(&s, &format!("storage set ro {}", ro.display()));
    assert!(e.contains("the server cannot write there"), "{e}");
    let shared = s.dir.path().join("shared");
    cli_ok(&s, &format!("storage set shared {}", shared.display()));
    assert!(shared.is_dir());
    cli_ok(&s, "repo create a -s sign=false");
    cli_ok(&s, "repo create b -s sign=false");
    add_users(&s, &["dev"]);
    cli_ok(&s, "grant set a user:dev write");
    let dev = |m: Method, p: &str, body: Value| {
        let (st, v, _) = call(&s, m, p, As::User("dev", "dev-password"), body);
        (st, v)
    };
    let (st, v) = dev(Method::GET, "/api/v1/repos", Value::Null);
    assert_eq!(st, 200);
    assert_eq!(v.as_array().unwrap().len(), 1, "dev sees only a: {v}");
    let dist = |r: &str| format!("/api/v1/repos/{r}/ops/dist-set?apply=1");
    assert_eq!(dev(Method::POST, &dist("a"), json!({"name": "x"})).0, 200);
    let (st, _) = dev(Method::POST, &dist("b"), json!({"name": "x"}));
    assert_eq!(st, 404, "b is invisible to dev");
    let public = json!({"settings": {"visibility": "public"}});
    let (st, _) = dev(Method::PATCH, "/api/v1/repos/a", public);
    assert_eq!(st, 403, "settings need the admin role");
    assert_eq!(dev(Method::GET, "/api/v1/users", Value::Null).0, 403);
    // Bad input gives the usage exit code; a missing repository 4.
    let e = s.cli(&["repo", "create", "Bad Name"]).unwrap_err();
    assert!(e.starts_with("exit status: 2"), "{e}");
    let e = cli_fails(&s, "versions nothing");
    assert!(e.starts_with("exit status: 4"), "{e}");
    // Two repositories cannot share an address.
    cli_ok(&s, "repo set a urls=http://pkg.example.org/x/");
    let e = cli_fails(&s, "repo set b urls=http://pkg.example.org/x/");
    assert!(e.contains("already the address of a"), "{e}");
    // Host routing by the Host header.
    let release = |host: &str, dev: bool| {
        let c = reqwest::blocking::Client::new();
        let mut r = c.get(s.url("/x/dists/x/Release")).header("host", host);
        if dev {
            r = r.basic_auth("dev", Some("dev-password"));
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, _) = release("pkg.example.org", false);
    assert_eq!(st, 401, "a is not public: asks for credentials");
    let (st, body) = release("pkg.example.org", true);
    assert!(st == 200 && body.contains("Suite: x"), "{st}: {body}");
    assert_eq!(release("other.example.org", false).0, 404);
}

/// Each format's client protocol, as a private repository's table of
/// them asks it: its index (`{r}` is the repository), what a reader gets
/// there in a new repository (some indexes are there only once a package
/// is), and how a client uploads, and where (pub's GET is the one `dart
/// pub publish` starts with, asking where to upload).
const PROTOS: &str = "
    deb       /{r}/dists/noble/Release                 200  PUT   /{r}/upload/?dists=noble
    files     /{r}/                                    200  PUT   /{r}/a/b.txt
    oci       /v2/{r}/img/tags/list                    404  POST  /v2/{r}/img/blobs/uploads/
    pypi      /{r}/simple/                             200  POST  /{r}/
    npm       /{r}/-/v1/search?text=x                  200  PUT   /{r}/hello
    cargo     /{r}/index/config.json                   200  PUT   /{r}/api/v1/crates/new
    go        /{r}/example.org/m/@v/list               404  PUT   /{r}/upload
    apk       /{r}/v3.22/main/x86_64/APKINDEX.tar.gz   404  PUT   /{r}/upload?branch=v3.22&repository=main
    rpm       /{r}/el9/repodata/repomd.xml             404  PUT   /{r}/upload?group=el9
    helm      /{r}/index.yaml                          200  POST  /{r}/api/charts
    maven     /{r}/org/example/greet/maven-metadata.xml  404  PUT  /{r}/org/example/greet/1.0.0/greet-1.0.0.pom
    gems      /{r}/versions                            200  POST  /{r}/api/v1/gems
    arch      /{r}/{r}/x86_64/{r}.db                   404  PUT   /{r}/upload
    nuget     /{r}/index.json                          200  PUT   /{r}/api/v2/package
    composer  /{r}/packages.json                       200  PUT   /{r}/upload?version=1.0.0
    conda     /{r}/noarch/repodata.json                200  PUT   /{r}/upload
    cran      /{r}/src/contrib/PACKAGES                200  PUT   /{r}/upload
    pub       /{r}/api/packages/hello                  404  GET   /{r}/api/packages/versions/new
    ipk       /{r}/main/Packages                       404  PUT   /{r}/upload?feed=main
    terraform /{r}/v1/providers/team/hello/versions    404  PUT   /{r}/upload?namespace=team
    galaxy    /{r}/api/                                200  POST  /{r}/api/v3/artifacts/collections/
    conan     /{r}/v2/conans/search                    200  PUT   /{r}/v2/conans/hello/1.0/_/_/revisions/0123abcd/files/conanfile.py
    swift     /{r}/identifiers?url=x                   404  PUT   /{r}/team/Greeting/1.0.0
";

/// A private repository of every format, at its clients' own addresses:
/// anonymous reads ask for credentials; a user without a grant finds
/// nothing there, to read or to upload to; a reader may not upload; none
/// of that makes a version, and a writer's upload gets past the rights.
#[test]
fn private_repositories_of_every_format() {
    let s = Server::start();
    add_users(&s, &["outsider", "reader", "writer"]);
    let protos: Vec<Vec<&str>> = PROTOS
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|f| !f.is_empty())
        .collect();
    let formats = get(&format!("{}/api/v1/formats", s.api), None).1;
    let formats: Value = serde_json::from_str(&formats).unwrap();
    let n = formats.as_array().map(Vec::len);
    assert_eq!(n, Some(protos.len()), "a row for every format: {formats}");
    let ask = |m: &str, path: &str, who: Who| {
        let m = Method::from_bytes(m.as_bytes()).unwrap();
        let body = if m == Method::GET { "" } else { "x" };
        send_as(m, &s.url(path), who, body).status
    };
    for p in &protos {
        let [format, index, reads, method, upload] = p[..] else {
            panic!("{p:?}")
        };
        let r = format!("p-{format}");
        if format == "deb" {
            cli_ok(&s, &format!("repo create {r} --format deb -s sign=false"));
            cli_ok(&s, &format!("op {r} dist-set name=noble -y"));
        } else {
            cli_ok(&s, &format!("repo create {r} --format {format}"));
        }
        cli_ok(&s, &format!("grant set {r} user:reader read"));
        cli_ok(&s, &format!("grant set {r} user:writer write"));
        let (index, upload) = (index.replace("{r}", &r), upload.replace("{r}", &r));
        let versions = || s.json(&["versions", &r]).as_array().map_or(0, Vec::len);
        let before = versions();
        let mut paths = vec![format!("/{r}/"), index.clone()];
        // Conan's ping and login, which clients ask first: as the rest.
        if format == "conan" {
            for p in [
                "v1/ping",
                "v2/users/check_credentials",
                "v2/users/authenticate",
            ] {
                paths.push(format!("/{r}/{p}"));
            }
            assert_eq!(
                ask("GET", &format!("/{r}/v1/ping"), Who::User("reader")),
                200
            );
        }
        for path in &paths {
            assert_eq!(ask("GET", path, Who::Anon), 401, "{path}: anonymous");
            assert_eq!(
                ask("GET", path, Who::User("outsider")),
                404,
                "{path}: no grant"
            );
        }
        assert_eq!(
            ask("GET", &format!("/{r}/"), Who::User("reader")),
            200,
            "{r}"
        );
        let reads: u16 = reads.parse().unwrap();
        assert_eq!(ask("GET", &index, Who::User("reader")), reads, "{index}");
        for (who, want) in [
            (Who::Anon, 401),
            (Who::User("outsider"), 404),
            (Who::User("reader"), 403),
        ] {
            assert_eq!(ask(method, &upload, who), want, "{upload}: {who:?}");
        }
        assert_eq!(versions(), before, "{r}: refused uploads made a version");
        let st = ask(method, &upload, Who::User("writer"));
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
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create other --format files");
    cli_ok(&s, "grant set other user:dev read");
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
    for (f, _) in reads {
        cli_ok(
            &s,
            &format!("repo create i-{f} --format {f} -s visibility=internal"),
        );
    }
    let pw = admin_password(&s);
    let pom = "<project><modelVersion>4.0.0</modelVersion><groupId>org.acme</groupId>\
               <artifactId>hello</artifactId><version>1.0.0</version></project>";
    for (p, body) in [
        ("/i-maven/org/acme/hello/1.0.0/hello-1.0.0.pom", pom),
        ("/i-files/hello.txt", "hello"),
    ] {
        let r = send_as(Method::PUT, &s.url(p), Who::Pw("admin", &pw), body);
        assert_eq!(r.status, 201, "{p}");
    }
    let push = cli_token(&s, "push --repos i-oci --write");
    let c = reqwest::blocking::Client::new();
    let (base, tok) = (s.url(""), Some(push.as_str()));
    let reg = Reg {
        c,
        base,
        tok,
        host: None,
    };
    let config = reg.blob("i-oci/img", b"{}");
    let layer = reg.blob("i-oci/img", b"internal layer");
    let image = image_manifest(&config, &[(&layer, 14)], None);
    assert_eq!(reg.manifest("i-oci/img", "1", OCI_M, &image).0, 201);
    // dev's tokens: for every repository of theirs, for each internal
    // one alone, for another one; trust rules without a user, one for
    // the internal repositories, one for another.
    let all = dev_token(&s, "all", &[]);
    let elsewhere = dev_token(&s, "elsewhere", &["other"]);
    let trust_in = publisher_token_of(&s, "ci-in", &names.join(","));
    let trust_out = publisher_token_of(&s, "ci-out", "other");
    for ((f, read), r) in reads.iter().zip(&names) {
        let mine = dev_token(&s, &format!("only-{f}"), &[r.as_str()]);
        let callers = [
            ("anonymous", Who::Anon, 401),
            ("password", Who::User("dev"), 200),
            ("token for all", Who::Basic(&all), 200),
            ("token for it", Who::Basic(&mine), 200),
            ("token for another", Who::Basic(&elsewhere), 404),
            ("trust token for it", Who::Basic(&trust_in), 200),
            ("trust token for another", Who::Basic(&trust_out), 404),
        ];
        for path in [format!("/{r}/"), read.replace("{r}", r)] {
            for (who, auth, want) in callers {
                let a = send_as(Method::GET, &s.url(&path), auth, "");
                assert_eq!(a.status, want, "{path}, {who}: {}", a.body);
                if a.status != 200 {
                    continue;
                }
                let cc = a.h("cache-control");
                let private = cc.as_deref().is_some_and(|v| v.starts_with("private"));
                assert!(private, "{path}, {who}: {cc:?}");
                let vary: Vec<_> = a.headers.get_all("vary").iter().collect();
                let varies = vary
                    .iter()
                    .any(|v| v.to_str().unwrap().contains("Authorization"));
                assert!(varies, "{path}, {who}: {vary:?}");
            }
        }
    }
    let dev = |p: &str| send_as(Method::GET, &s.url(p), Who::User("dev"), "").body;
    let config: Value = serde_json::from_str(&dev("/i-cargo/index/config.json")).unwrap();
    assert_eq!(config["auth-required"], json!(true), "{config}");
    // The host page and the API list it to its readers alone, and say
    // it is internal.
    let index = get(&s.url("/"), None).1;
    let listed = get(&format!("{}/api/v1/repos", s.api), None).1;
    for r in &names {
        assert!(!index.contains(&format!(">{r}<")), "{index}");
        assert!(!listed.contains(&format!("\"{r}\"")), "{listed}");
    }
    let index = dev("/");
    let api = |p: &str| {
        let (st, v, _) = call(
            &s,
            Method::GET,
            p,
            As::User("dev", "dev-password"),
            Value::Null,
        );
        (st, v)
    };
    for r in &names {
        assert!(index.contains(&format!(">{r}<")), "{r}: {index}");
        let (st, v) = api(&format!("/api/v1/repos/{r}"));
        assert_eq!(st, 200, "{v}");
        let seen = (&v["visibility"], &v["role"]);
        assert_eq!(seen, (&json!("internal"), &json!("read")));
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
    add_users(&s, &["dev"]);
    let pw = admin_password(&s);
    for r in ["hello", "acme", "tools"] {
        cli_ok(
            &s,
            &format!("repo create {r} --format files -s visibility=public"),
        );
        let url = s.url(&format!("/{r}/{r}.txt"));
        let put = send_as(
            Method::PUT,
            &url,
            Who::Pw("admin", &pw),
            format!("from {r}"),
        );
        assert_eq!(put.status, 201);
    }
    cli_each(
        &s,
        "repo create g-pub --format files -k group -s members=hello -s visibility=public
         repo create g-int --format files -k group -s members=hello,acme -s visibility=public
         repo create g-priv --format files -k group -s members=hello,acme,tools -s visibility=public",
    );
    let ask = |path: &str, who: Who| {
        let r = send_as(Method::GET, &s.url(path), who, "");
        (r.status, r.h("cache-control").unwrap_or_default(), r.body)
    };
    let read_as = |g: &str| s.json(&["status", g])["visibility"].clone();
    for g in ["g-pub", "g-int", "g-priv"] {
        assert_eq!(ask(&format!("/{g}/hello.txt"), Who::Anon).0, 200, "{g}");
        assert_eq!(read_as(g), "public", "{g}");
    }
    // Members made less open: never refused.
    cli_ok(&s, "repo set acme visibility=internal");
    cli_ok(&s, "repo set tools visibility=private");
    // (group, anonymous, dev, as what it is read)
    for (g, anon, dev, vis) in [
        ("g-pub", 200, 200, "public"),
        ("g-int", 401, 200, "internal"),
        ("g-priv", 401, 404, "private"),
    ] {
        let path = format!("/{g}/hello.txt");
        let (st, cc, _) = ask(&path, Who::Anon);
        assert_eq!(st, anon, "{g}, anonymous");
        if st == 200 {
            assert!(!cc.contains("private"), "{g}: {cc}");
        }
        assert_eq!(ask(&path, Who::User("dev")).0, dev, "{g}, dev");
        assert_eq!(read_as(g), vis, "{g}");
        let shown = s.json(&["repo", "show", g]);
        assert_eq!(shown["effective_visibility"], vis, "{g}");
        let own = (&shown["visibility"], &shown["settings"]["visibility"]);
        assert_eq!(
            own,
            (&json!("public"), &json!("public")),
            "{g}: its own stays"
        );
    }
    // A user reads the internal member through the group, kept from
    // shared caches.
    let (st, cc, body) = ask("/g-int/acme.txt", Who::User("dev"));
    assert_eq!((st, body.as_str()), (200, "from acme"));
    assert!(cc.starts_with("private"), "{cc}");
    // An internal group of public and internal members is internal.
    let line = "repo create g-int2 --format files -k group -s members=hello,acme";
    cli_ok(&s, &format!("{line} -s visibility=internal"));
    assert_eq!(read_as("g-int2"), "internal");
    assert_eq!(ask("/g-int2/acme.txt", Who::Anon).0, 401);
    assert_eq!(ask("/g-int2/acme.txt", Who::User("dev")).0, 200);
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
    cli_each(
        &s,
        "repo create hello --format files -s visibility=public
         repo create acme --format files -s visibility=internal
         repo create tools --format files -s visibility=private",
    );
    let group = "repo create g --format files -k group -s members";
    let why = "(a group is no more open than any of its members)";
    let refused = |line: &str, words: &str| {
        let e = cli_fails(&s, line);
        assert!(e.contains(&format!("{words} {why}")), "{e}");
    };
    refused(
        &format!("{group}=hello,acme -s visibility=public"),
        "g cannot be public: member acme is internal",
    );
    refused(
        &format!("{group}=hello,acme,tools -s visibility=internal"),
        "g cannot be internal: member tools is private",
    );
    assert!(s.cli(&["repo", "show", "g"]).is_err(), "not made");
    cli_ok(&s, &format!("{group}=hello,acme -s visibility=internal"));
    // More open than a member: refused, as the API answers it.
    let pw = admin_password(&s);
    let body = json!({"settings": {"visibility": "public"}});
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/repos/g",
        As::User("admin", &pw),
        body,
    );
    assert_eq!(st, 400, "{v}");
    let e = v["error"].as_str().unwrap_or_default();
    assert!(
        e.contains("g cannot be public: member acme is internal"),
        "{v}"
    );
    // A member less open than the group: refused when added.
    refused(
        "repo set g members=hello,acme,tools",
        "g cannot be internal: member tools is private",
    );
    let shown = s.json(&["repo", "show", "g"]);
    assert_eq!(shown["settings"]["members"], json!(["hello", "acme"]));
    assert_eq!(shown["settings"]["visibility"], "internal");
    // A member made less open: never refused; the group follows.
    cli_ok(&s, "repo set acme visibility=private");
    assert_eq!(s.json(&["status", "g"])["visibility"], "private");
    // Its visibility kept, or other settings changed: not refused.
    cli_ok(&s, "repo set g visibility=internal description=all");
    cli_ok(&s, "repo set g members=acme,hello");
    // Set to another: as any member is.
    refused(
        "repo set g visibility=public",
        "g cannot be public: member acme is private",
    );
    cli_ok(&s, "repo set g visibility=private");
    cli_ok(&s, "repo set g members=acme,hello,tools");
    assert_eq!(s.json(&["status", "g"])["visibility"], "private");
}

/// The API and the CLI show and set a repository's visibility: its own
/// as `visibility`, a group's as it is read as `effective_visibility`;
/// create and change take it in settings and refuse another word. The
/// list, search and metrics show a repository to who may read it alone,
/// with the visibility it is read with.
#[test]
fn visibility_surface_api_and_cli_show_set_and_list_it() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    // hello and lib public, acme internal (through the API), tools
    // private (the default).
    cli_ok(&s, "repo create hello --format files -s visibility=public");
    cli_ok(&s, "repo create lib --format files -s visibility=public");
    let create = |name: &str, vis: &str| {
        let body = json!({"name": name, "format": "files", "settings": {"visibility": vis}});
        call(&s, Method::POST, "/api/v1/repos", admin, body)
    };
    let (st, v, _) = create("acme", "internal");
    assert_eq!((st, &v["visibility"]), (201, &json!("internal")), "{v}");
    assert!(v.get("effective_visibility").is_none(), "{v}");
    assert_eq!(create("nope", "open").0, 400);
    cli_ok(&s, "repo create tools --format files");
    for r in ["hello", "lib", "acme", "tools"] {
        let url = s.url(&format!("/{r}/{r}-file.txt"));
        let put = send_as(Method::PUT, &url, Who::Pw("admin", &pw), r);
        assert_eq!(put.status, 201, "{r}");
    }
    // A public group of hello and lib, read as internal once lib is.
    let line = "repo create pkgs --format files -k group -s members=hello,lib";
    cli_ok(&s, &format!("{line} -s visibility=public"));
    cli_ok(&s, "repo set lib visibility=internal");
    let shown = s.json(&["repo", "show", "pkgs"]);
    let vis = (&shown["visibility"], &shown["effective_visibility"]);
    assert_eq!(vis, (&json!("public"), &json!("internal")), "{shown}");
    let lib = s.json(&["repo", "show", "lib"]);
    assert!(lib.get("effective_visibility").is_none(), "{lib}");
    let out = cli_ok(&s, "repo show pkgs");
    let says = "\nvisibility public, read as internal (a member is less open)\n";
    assert!(out.contains(says), "{out}");
    let out = cli_ok(&s, "repo show lib");
    assert!(out.contains("\nvisibility internal\n"), "{out}");
    let out = cli_ok(&s, "status pkgs");
    assert!(out.starts_with("pkgs (files group, internal): "), "{out}");
    // Changed in the API's settings; another word refused.
    for (vis, want) in [("private", 200), ("open", 400), ("internal", 200)] {
        let body = json!({"settings": {"visibility": vis}});
        let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/acme", admin, body);
        assert_eq!(st, want, "{vis}: {v}");
        if st == 200 {
            assert_eq!(v["visibility"], vis, "{v}");
        }
    }
    assert_eq!(s.json(&["repo", "show", "acme"])["visibility"], "internal");
    // Listed, found and measured: by an anonymous caller the public
    // ones; by dev, and dev's token for every repository, all but the
    // private one dev has no grant on; by dev's token for hello, hello.
    let (all, one) = (dev_token(&s, "all", &[]), dev_token(&s, "one", &["hello"]));
    let users = ["acme", "hello", "lib", "pkgs"];
    for (who, auth, want) in [
        ("anonymous", Who::Anon, &["hello"][..]),
        ("dev", Who::User("dev"), &users[..]),
        ("dev's token", Who::Bearer(&all), &users[..]),
        ("dev's token for hello", Who::Bearer(&one), &["hello"][..]),
    ] {
        let ask = |path: &str| {
            let r = send_as(Method::GET, &format!("{}{path}", s.api), auth, "");
            assert_eq!(r.status, 200, "{who}: {path}");
            r.body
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
/// logs in may read an internal one, and How to install begins with the
/// line on logging in.
#[test]
fn visibility_surface_console_shows_how_it_is_read() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create hello --format files -s visibility=public
         repo create lib --format files -s visibility=public
         repo create acme --format files -s visibility=internal
         repo create tools --format files -s visibility=private
         repo create pkgs --format files -k group -s members=hello,lib -s visibility=public
         repo set lib visibility=internal",
    );
    let con = ConsoleUser::login(&s, "admin", &admin_password(&s));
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
    let index = con.page("/repos");
    for (r, want) in [
        ("hello", &["public"][..]),
        ("lib", &["internal"]),
        ("acme", &["internal"]),
        ("tools", &[]),
        ("pkgs", &["group", "internal"]),
    ] {
        // The list's row: its visibility by its name, its kind in a
        // column of its own.
        let shown: Vec<&str> = want.iter().copied().filter(|t| *t != "group").collect();
        let row = tags(&index, &format!("href=\"/r/{r}\">"), "</td>");
        assert_eq!(row, shown, "{r}");
        let page = con.page(&format!("/r/{r}"));
        if r == "pkgs" {
            // A group says how it is read in its sentence.
            let said = "Most people install from here. Anyone with an account can read it.";
            assert!(page.contains(said), "{r}: {page}");
        } else {
            // A hosted one's head says who may install from it.
            let said = match want.first() {
                Some(&"public") => "Public: anyone can install them",
                Some(&"internal") => "For accounts: anyone who logs in can install them",
                _ => "Private: only people given access can install them",
            };
            assert!(page.contains(said), "{r}: {said}: {page}");
        }
    }
    assert!(
        index.contains("<span class=\"kind\">Group</span>"),
        "{index}"
    );
    let form = con.page("/r/pkgs/settings");
    let public = "name=\"visibility\" value=\"public\" form=\"set-form\" checked>";
    let own = form.contains(public) && !form.contains("name=\"public\"");
    assert!(own, "{form}");
    for (r, internal) in [("hello", false), ("acme", true), ("pkgs", true)] {
        let access = con.page(&format!("/r/{r}/access"));
        let hint = "everyone who logs in may read it";
        assert_eq!(access.contains(hint), internal, "{r}: {access}");
        let usage = con.page(&format!("/r/{r}/use"));
        let line = format!("pkgpod token create {r}-read --repos {r}");
        let says = usage.contains("Log in (internal)") && usage.contains(&line);
        assert_eq!(says, internal, "{r}: {usage}");
    }
}

/// A disabled user gets in no longer: not with the password, a token, a
/// trust rule's token or the console session they had; nor logs in
/// again, nor gets a trust rule's token that works.
#[test]
fn a_disabled_user_gets_in_no_way() {
    let s = Server::start();
    cli_ok(&s, "repo create priv --format files");
    upload_text(&s, "priv", "d/f.txt", "f");
    add_users(&s, &["dev"]);
    cli_ok(&s, "grant set priv user:dev write");
    let tok = token_of(&s, "dev", "dev-password");
    let (_, iss) = trust_rule(&s, "ci", "--user dev --repos priv");
    let (st, v) = exchange(&s, &iss.token(ci_claims("one")));
    assert_eq!(st, 200, "{v}");
    let ci = v["token"].as_str().unwrap().to_string();
    let con = ConsoleUser::login(&s, "dev", "dev-password");
    let (api, file) = (
        format!("{}/api/v1/repos/priv", s.api),
        s.url("/priv/d/f.txt"),
    );
    let st = |url: &str, who: Who| send_as(Method::GET, url, who, "").status;
    let ways = || {
        let change = con.post("/c/r/priv/use-token", &[("days", "1")]);
        [
            ("API, password", st(&api, Who::User("dev"))),
            ("API, token", st(&api, Who::Bearer(&tok))),
            ("API, trust token", st(&api, Who::Bearer(&ci))),
            ("serving, password", st(&file, Who::User("dev"))),
            ("serving, token", st(&file, Who::Basic(&tok))),
            ("serving, trust token", st(&file, Who::Basic(&ci))),
            ("console page", con.get("/r/priv").0),
            ("console change", change.status),
        ]
    };
    for (way, st) in ways() {
        assert_eq!(st, 200, "{way}, enabled");
    }
    cli_ok(&s, "user set dev --disabled true");
    for (way, st) in ways() {
        // The console sends a session it does not know to the login page.
        let refused = if way.starts_with("console") { 303 } else { 401 };
        assert_eq!(st, refused, "{way}, disabled");
    }
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix("pkgpod_login="))
        .map(|v| v.split(';').next().unwrap().to_string())
        .unwrap();
    let form = [
        ("user", "dev"),
        ("password", "dev-password"),
        ("csrf", lc.as_str()),
    ];
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&form)
        .send()
        .unwrap();
    let session = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|v| v.as_bytes().starts_with(b"pkgpod_session="));
    let refused = r.status().as_u16() == 200 && !session;
    assert!(refused, "no session for a disabled user");
    // A trust rule's token for them, asked for now, gets in nowhere.
    let (code, v) = exchange(&s, &iss.token(ci_claims("two")));
    match v["token"].as_str() {
        Some(t) => {
            assert_eq!(st(&api, Who::Bearer(t)), 401, "{v}");
            assert_eq!(st(&file, Who::Basic(t)), 401, "{v}");
        }
        None => assert_ne!(code, 200, "{v}"),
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
    cli_ok(&s, "repo create out --format files");
    cli_ok(&s, "repo create other --format files");
    add_users(&s, &["ci"]);
    cli_ok(&s, "grant set * user:ci write");
    let (issuer, _iss) = trust_rule(&s, "pub", "--repos out");
    let add = format!("trust create user --issuer {issuer} --claim repository=org/app");
    cli_ok(
        &s,
        &format!("{add} --repos out --user ci --audience pkgpod"),
    );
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
        let run = |args: &[&str]| ci_cli(&s, &cfg, Some(&issuer), args);
        let (code, out) = run(&["login", "--oidc", "--rule", rule, "--audience", "pkgpod"]);
        assert_eq!(code, Some(0), "{out}");
        let said = format!("logged in as {who} by trust rule {rule} (for out;");
        assert!(out.contains(&said), "{out}");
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
        let ls = cli_ok(&s, &format!("ls out {rule}/run-2"));
        assert!(
            ls.contains("app.tar.gz") && ls.contains("SHA256SUMS"),
            "{ls}"
        );
        // Only the second run has SHA256SUMS: the link moved to it.
        let latest = s.url(&format!("/out/{rule}/latest/SHA256SUMS"));
        let got = get(&latest, Some(("admin", &pw)));
        assert_eq!(got, (200, "SHA256SUMS".into()));
        let others = count("other");
        let (code, out) = run(&["upload", "other", &a, "-s", "path=x/"]);
        assert_ne!(code, Some(0), "{rule}: {out}");
        assert_eq!(count("other"), others, "{rule}: {out}");
    }
}

/// The claims of a GitHub Actions job of org/app's release workflow:
/// those a deploy it makes keeps, and one it does not (`actor`).
fn release_claims() -> Value {
    json!({
        "repository": "org/app",
        "workflow": "Release",
        "workflow_ref": "org/app/.github/workflows/release.yml@refs/tags/v1.0.0",
        "ref": "refs/tags/v1.0.0",
        "sha": "0123456789abcdef0123456789abcdef01234567",
        "run_id": "4242",
        "actor": "acme",
    })
}

/// A deploy made with a token a trust rule gave keeps where it came
/// from, its CI job's repository, workflow, ref, commit and run: on the
/// version an upload with the CLI makes (as action.yml runs it, with a
/// user's token) and on the one a PUT makes (a publisher token). Who
/// logged in reads it, in the API and the console's Versions tab; an
/// anonymous reader of the public repository reads the versions without
/// it; a version the admin made has none.
#[test]
fn provenance_of_deploys_by_trust_tokens() {
    let s = Server::start();
    cli_ok(&s, "repo create out --format files -s visibility=public");
    add_users(&s, &["ci", "dev"]);
    cli_each(
        &s,
        "grant set out user:ci write
         grant set out user:dev read",
    );
    let (issuer, iss) = fake_issuer(release_claims());
    let add = format!("trust create {{}} --issuer {issuer} --claim repository=org/app");
    let add = |rule: &str, more: &str| {
        let line = add.replace("{}", rule);
        cli_ok(&s, &format!("{line} --audience pkgpod --repos out {more}"));
    };
    add("user", "--user ci");
    add("pub", "");
    // A user's token, as action.yml logs in and uploads.
    let cfg = s.dir.path().join("cfg-ci");
    let run = |args: &[&str]| ci_cli(&s, &cfg, Some(&issuer), args);
    let (code, out) = run(&["login", "--oidc", "--rule", "user", "--audience", "pkgpod"]);
    assert_eq!(code, Some(0), "{out}");
    let f = s.dir.path().join("app.tar.gz");
    std::fs::write(&f, "app 1.0.0").unwrap();
    let (code, out) = run(&["upload", "out", f.to_str().unwrap(), "-s", "path=v1.0.0/"]);
    assert_eq!(code, Some(0), "{out}");
    // A publisher token's PUT, of a run whose id is a number.
    let mut claims = release_claims();
    claims["aud"] = json!("pkgpod");
    claims["jti"] = json!("provenance-pub");
    claims["run_id"] = json!(4243);
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({"token": iss.token(claims), "rule": "pub"}))
        .send()
        .unwrap();
    let v: Value = r.json().unwrap();
    let tok = v["token"].as_str().unwrap_or_else(|| panic!("{v}"));
    let url = s.url("/out/v1.0.0/SHA256SUMS");
    let put = send_as(Method::PUT, &url, Who::Basic(tok), "sums");
    assert_eq!(put.status, 201, "{}", put.body);
    // The admin's own.
    upload_text(&s, "out", "notes/hello.txt", "hello");

    let mut want = release_claims();
    want.as_object_mut().unwrap().remove("actor");
    let mut pubs = want.clone();
    pubs["run_id"] = json!("4243");
    let list = |who: Option<As>| {
        let path = "/api/v1/repos/out/versions";
        let (st, v) = match who {
            Some(w) => {
                let (st, v, _) = call(&s, Method::GET, path, w, Value::Null);
                (st, v)
            }
            None => {
                let r = send_as(Method::GET, &format!("{}{path}", s.api), Who::Anon, "");
                (r.status, serde_json::from_str(&r.body).unwrap())
            }
        };
        assert_eq!(st, 200, "{v}");
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x["actor"].as_str().unwrap().to_string(),
                    x.get("provenance").cloned(),
                )
            })
            .collect::<Vec<_>>()
    };
    let shown = vec![
        ("admin".to_string(), None),
        ("trust:pub".to_string(), Some(pubs.clone())),
        ("ci".to_string(), Some(want.clone())),
        ("admin".to_string(), None),
    ];
    let pw = admin_password(&s);
    assert_eq!(list(Some(As::User("admin", &pw))), shown);
    assert_eq!(list(Some(As::User("dev", "dev-password"))), shown);
    let anon = list(None);
    assert_eq!(anon.len(), 4, "{anon:?}");
    assert!(anon.iter().all(|(_, p)| p.is_none()), "{anon:?}");
    // One version, by its number.
    let one = |who: Who| {
        let url = format!("{}/api/v1/repos/out/versions/2", s.api);
        let r = send_as(Method::GET, &url, who, "");
        assert_eq!(r.status, 200, "{}", r.body);
        serde_json::from_str::<Value>(&r.body).unwrap()
    };
    let second = one(Who::User("dev"));
    assert_eq!(second["provenance"], want);
    assert!(one(Who::Anon).get("provenance").is_none());
    // As the API's description says it.
    let doc = send_as(
        Method::GET,
        &format!("{}/api/v1/openapi.json", s.api),
        Who::Anon,
        "",
    );
    let doc: Value = serde_json::from_str(&doc.body).unwrap();
    let schema = json!({"$ref": "#/components/schemas/Version"});
    assert_eq!(validate(&doc, &schema, &second, ""), Ok(()));
    let mut bad = second.clone();
    bad["provenance"]["run_id"] = json!(4242);
    assert!(validate(&doc, &schema, &bad, "").is_err(), "{bad}");
    // The console's Versions tab, to a reader.
    let con = ConsoleUser::login(&s, "dev", "dev-password");
    let tab = con.page("/r/out/versions");
    for line in [
        "repository org/app · workflow Release · workflow_ref org/app/.github/workflows/release.yml@refs/tags/v1.0.0 · ref refs/tags/v1.0.0 · sha 0123456789abcdef0123456789abcdef01234567 · run_id 4242",
        "run_id 4243",
    ] {
        assert!(tab.contains(line), "{line}: {tab}");
    }
    assert!(!tab.contains("acme"), "{tab}");
}

/// Where a trust rule's token deploys from is kept with the token: a
/// version it makes after the server restarted keeps it as one made
/// before does, a user's token's (the CLI logged in with the CI's
/// token) and a publisher token's alike.
#[test]
fn provenance_survives_a_restart_of_the_server() {
    let mut s = Server::start();
    cli_ok(&s, "repo create out --format files");
    add_users(&s, &["ci"]);
    cli_ok(&s, "grant set out user:ci write");
    let (issuer, iss) = fake_issuer(release_claims());
    for (rule, more) in [("user", "--user ci"), ("pub", "")] {
        cli_ok(
            &s,
            &format!(
                "trust create {rule} --issuer {issuer} --claim repository=org/app \
                 --audience pkgpod --repos out {more}"
            ),
        );
    }
    let cfg = s.dir.path().join("cfg-ci");
    let (code, out) = ci_cli(
        &s,
        &cfg,
        Some(&issuer),
        &["login", "--oidc", "--rule", "user", "--audience", "pkgpod"],
    );
    assert_eq!(code, Some(0), "{out}");
    let mut claims = release_claims();
    claims["aud"] = json!("pkgpod");
    claims["jti"] = json!("provenance-restart");
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({"token": iss.token(claims), "rule": "pub"}))
        .send()
        .unwrap();
    let v: Value = r.json().unwrap();
    let publisher = v["token"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_string();
    // A file uploaded with the CLI (its user's token), one PUT with the
    // publisher token.
    let deploy = |s: &Server, n: u32| {
        let f = s.dir.path().join(format!("app-{n}.tar.gz"));
        std::fs::write(&f, format!("app 1.0.{n}")).unwrap();
        let at = format!("path=v1.0.{n}/");
        let args = ["upload", "out", f.to_str().unwrap(), "-s", &at];
        let (code, out) = ci_cli(s, &cfg, None, &args);
        assert_eq!(code, Some(0), "{out}");
        let url = s.url(&format!("/out/v1.0.{n}/SHA256SUMS"));
        let put = send_as(Method::PUT, &url, Who::Basic(&publisher), "sums");
        assert_eq!(put.status, 201, "{}", put.body);
    };
    deploy(&s, 0);
    s.restart();
    deploy(&s, 1);
    let mut want = release_claims();
    want.as_object_mut().unwrap().remove("actor");
    let pw = admin_password(&s);
    let path = "/api/v1/repos/out/versions";
    let (st, v, _) = call(&s, Method::GET, path, As::User("admin", &pw), Value::Null);
    assert_eq!(st, 200, "{v}");
    // The admin's own (the repository's first) aside.
    let got: Vec<(String, Value)> = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["actor"] != "admin")
        .map(|x| (x["actor"].as_str().unwrap().into(), x["provenance"].clone()))
        .collect();
    let (ci, publisher) = (
        ("ci".to_string(), want.clone()),
        ("trust:pub".to_string(), want),
    );
    assert_eq!(
        got,
        [publisher.clone(), ci.clone(), publisher, ci],
        "newest first"
    );
}

/// A repository's admin, a limited token and a caller without rights
/// keep to their own: no addresses of their choosing, no token that
/// outlives the one making it, no other tokens, no writes from another
/// site, no names they may not read. Failed logins are audited.
#[test]
fn repository_admins_and_tokens_keep_to_their_rights() {
    let s = Server::start();
    cli_ok(&s, "repo create team --format files -s visibility=public");
    cli_ok(&s, "repo create bobs --format files");
    add_users(&s, &["bob"]);
    cli_ok(&s, "grant set bobs user:bob admin");
    let bob = As::User("bob", "bob-password");
    let patch = |settings: Value| {
        let body = json!({ "settings": settings });
        let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/bobs", bob, body);
        (st, v)
    };
    // Its settings, and its addresses sent back as they are (the console
    // sends every field), but no address of its own: one could take over
    // another repository's paths.
    let (st, v) = patch(json!({"urls": s.url("/team/")}));
    assert_eq!(st, 403, "{v}");
    cli_ok(&s, "repo create hidden --format files");
    cli_ok(&s, "repo set hidden urls=http://secret.example.org/h/");
    let (st, v) = patch(json!({"urls": "http://secret.example.org/h/"}));
    assert_eq!(st, 403, "{v}");
    assert!(!v.to_string().contains("hidden"), "{v}");
    cli_ok(&s, "repo set bobs urls=http://pkg.example.org:8080/b/");
    let (st, v) = patch(json!({"urls": "http://pkg.example.org:8080/b/", "description": "Bob's"}));
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["settings"]["description"], "Bob's", "{v}");
    // An address without a port is that address on every port.
    let e = cli_fails(&s, "repo set team urls=http://pkg.example.org/b/");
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
    let evil = Some("https://evil.example");
    assert_eq!(from(Method::PATCH, evil, None), 403);
    assert_eq!(from(Method::PATCH, None, Some("cross-site")), 403);
    let same = from(Method::PATCH, Some(s.api.as_str()), Some("same-origin"));
    assert_eq!(same, 200);
    assert_eq!(from(Method::GET, evil, None), 200);

    // Tokens: a limited one neither lists nor deletes its user's others;
    // none makes a token that outlives it.
    let mk = |who: As, body: Value| {
        let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", who, body);
        assert_eq!(st, 201, "{v}");
        v
    };
    let w = mk(bob, json!({"name": "w", "role": "write"}));
    let ro = mk(bob, json!({"name": "ro", "repos": ["bobs"]}));
    let ro = As::Token(ro["token"].as_str().unwrap());
    assert_eq!(
        call(&s, Method::GET, "/api/v1/tokens", ro, Value::Null).0,
        403
    );
    let del = format!("/api/v1/tokens/{}", w["info"]["id"].as_i64().unwrap());
    assert_eq!(call(&s, Method::DELETE, &del, ro, Value::Null).0, 403);
    let short = mk(
        bob,
        json!({"name": "short", "role": "write", "expires_days": 1}),
    );
    let until = short["info"]["expires"].as_i64().unwrap();
    let short_tok = As::Token(short["token"].as_str().unwrap());
    for body in [
        json!({"name": "child", "role": "write"}),
        json!({"name": "child", "role": "write", "expires_days": 30}),
    ] {
        let v = mk(short_tok, body);
        let within = v["info"]["expires"].as_i64().is_some_and(|e| e <= until);
        assert!(within, "{v}");
    }
    // A password that reads as a token is refused.
    let e = s
        .cli_in(
            &["user", "create", "tok", "--password-stdin"],
            "pkgpod_0123456789",
        )
        .unwrap_err();
    assert!(e.contains("pkgpod_"), "{e}");

    // Names: teams of others; a cargo registry's owners below write; a
    // webhook or trust rule named in a form without the right to it.
    cli_each(
        &s,
        "team create ops
         team create secret
         team add ops bob
         webhook create secrethook https://hooks.example.invalid/x --events version
         trust create secretrule --github org/app --repos team --audience pkgpod",
    );
    let (_, v, _) = call(&s, Method::GET, "/api/v1/teams", bob, Value::Null);
    assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v[0]["name"], "ops", "{v}");
    let con = ConsoleUser::login(&s, "bob", "bob-password");
    let t = con
        .post(
            "/c/webhooks",
            &[
                ("new", "1"),
                ("name", "secrethook"),
                ("url", "https://other.example.invalid/"),
                ("events", "version"),
                ("repos", "bobs"),
            ],
        )
        .body;
    let hidden = !t.contains("there is a webhook") && t.contains("server admins only");
    assert!(hidden, "{t}");
    let form = [
        ("new", "1"),
        ("name", "secretrule"),
        ("github", "org/app"),
        ("repos", "team"),
    ];
    let t = con.post("/c/trust", &form).body;
    let hidden = !t.contains("there is a trust rule") && t.contains("repositories you admin");
    assert!(hidden, "{t}");
    if have("cargo") {
        cli_ok(&s, "repo create crates --format cargo -s visibility=public");
        cli_ok(&s, "grant set crates user:bob write");
        let tok = cli_token(&s, "ci --repos crates --write");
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
        let src = s.dir.path().join("cargosrc");
        let src = cargo_crate(&src, "owned", "0.1.0", "", ("lib.rs", ""));
        let publish = ["publish", "--registry", "crates", "--no-verify"];
        let (ok, out) = cargo(&home, &src, &publish, &tok);
        assert!(ok, "{out}");
        let owners = |auth: Option<&str>| {
            let mut r = c.get(s.url("/crates/api/v1/crates/owned/owners"));
            if let Some(t) = auth {
                r = r.header("authorization", t);
            }
            r.send().unwrap().text().unwrap()
        };
        let (anon, writer) = (owners(None), owners(Some(&tok)));
        assert!(!anon.contains("user:bob"), "{anon}");
        assert!(writer.contains("user:bob"), "{writer}");
    }

    // Grants on every repository are listed as they are given.
    cli_ok(&s, "grant set * team:ops read");
    let out = cli_ok(&s, "grant list *");
    assert!(out.contains("team:ops"), "{out}");

    // Failed logins: an audit row a user and place, counting them.
    let wrong = As::User("bob", "wrong-password");
    for _ in 0..2 {
        assert_eq!(
            call(&s, Method::GET, "/api/v1/repos", wrong, Value::Null).0,
            401
        );
    }
    let failed = failed_logins(&s);
    assert_eq!(failed, [(json!("bob"), json!("api, 2 times"))]);
}

/// Tokens refused however they are sent (Bearer, alone as cargo sends
/// one, as nuget's API key) are failed logins too. A count held back is
/// written soon with no failure after it, and when the server stops.
#[test]
fn failed_logins_are_counted_whole() {
    let mut s = Server::start();
    cli_ok(&s, "repo create nug --format nuget");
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
    let failed = |s: &Server| -> Vec<String> {
        let rows = failed_logins(s).into_iter();
        rows.map(|(_, d)| d.as_str().unwrap().to_string()).collect()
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
    let pid = s.child.id().to_string();
    let st = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(st.success());
    let t = Instant::now();
    while s.child.try_wait().unwrap().is_none() {
        assert!(t.elapsed() < Duration::from_secs(40), "it did not stop");
        std::thread::sleep(Duration::from_millis(50));
    }
    s.restart();
    let want = ["api, 27 times, tokens", "serving, 15 times, tokens"];
    assert_eq!(failed(&s), want);
}

/// Tokens a trust rule gave act within it: they make no token of their
/// own, and go when the rule is saved again or removed. An OIDC token is
/// exchanged once, however its signature is written.
#[test]
fn trust_tokens_go_with_their_rule() {
    let s = Server::start();
    cli_ok(&s, "repo create out --format files");
    add_users(&s, &["ci"]);
    cli_ok(&s, "grant set out user:ci write");
    let (issuer, iss) = trust_rule(&s, "ci-rule", "--user ci --repos out");
    let put = |tok: &str, path: &str| {
        let url = s.url(&format!("/out/{path}"));
        send_as(Method::PUT, &url, Who::Basic(tok), path).status
    };
    let t = iss.token(json!({"aud": "pkgpod", "repository": "org/app"}));
    let (st, v) = exchange(&s, &t);
    assert_eq!(st, 200, "{v}");
    let tok = v["token"].as_str().unwrap().to_string();
    let (st, v) = exchange(&s, &format!("{t}="));
    assert_eq!(st, 403, "{v}");
    // Claims of many-byte characters past the token name's length.
    let long = format!("x{}", "é".repeat(120));
    let claims = json!({"aud": "pkgpod", "repository": "org/app", "ref": long});
    let (st, v) = exchange(&s, &iss.token(claims));
    assert_eq!(st, 200, "{v}");
    // It writes, but makes no token (that one would outlast it, and
    // could change trust rules).
    assert_eq!(put(&tok, "one.txt"), 201);
    let body = json!({"name": "forever", "repos": ["out"], "role": "write"});
    let (st, ..) = call(&s, Method::POST, "/api/v1/tokens", As::Token(&tok), body);
    assert_eq!(st, 403);
    // The rule saved again, or removed, takes its tokens.
    let add = format!("trust create ci-rule --issuer {issuer} --claim repository=org/app");
    cli_ok(
        &s,
        &format!("{add} --user ci --repos out --audience pkgpod"),
    );
    assert!(matches!(put(&tok, "two.txt"), 401 | 403));
    let (_, v) = exchange(&s, &iss.token(ci_claims("again")));
    let tok = v["token"].as_str().unwrap().to_string();
    assert_eq!(put(&tok, "three.txt"), 201);
    cli_ok(&s, "trust delete ci-rule -y");
    assert!(matches!(put(&tok, "four.txt"), 401 | 403));
}

/// An OIDC token exchanged is refused again after the server restarts:
/// what was exchanged is in the database, not in memory alone.
#[test]
fn oidc_seen_refused_again_after_a_restart() {
    let mut s = Server::start();
    cli_ok(&s, "repo create out --format files");
    let (_, iss) = trust_rule(&s, "rel", "--repos out");
    let t = iss.token(ci_claims("once"));
    let (st, v) = exchange(&s, &t);
    assert_eq!(st, 200, "{v}");
    s.restart();
    let (st, v) = exchange(&s, &t);
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("exchanged already"),
        "{v}"
    );
    // Another of the same job's, by its jti too.
    let (st, v) = exchange(&s, &iss.token(ci_claims("once-more")));
    assert_eq!(st, 200, "{v}");
}

/// A trust rule made without an audience takes the server's console_url
/// as it is then, and the CLI in a CI job asks for a token for the
/// server it talks to: they meet. A token that would live more than an
/// hour more is refused.
#[test]
fn oidc_d7_rule_audience_is_the_server_the_cli_talks_to() {
    let s = Server::start();
    cli_ok(&s, "repo create out --format files");
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    let add = format!("trust create rel --issuer {issuer} --claim repository=org/app --repos out");
    let e = cli_fails(&s, &add);
    assert!(e.contains("console_url"), "{e}");
    cli_ok(&s, &format!("settings set --console-url {}/", s.api));
    cli_ok(&s, &add);
    // Kept as it was when made.
    cli_ok(&s, "settings set --console-url https://pkg.example.org");
    let rules = s.json(&["trust", "list"]);
    assert_eq!(rules[0]["audience"], json!(s.api), "{rules}");
    let cfg = s.dir.path().join("ci-cfg");
    let (code, out) = ci_cli(&s, &cfg, Some(&issuer), &["login", "--oidc"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("by trust rule rel"), "{out}");
    let at = |exp: i64, jti: &str| {
        let c = json!({"aud": s.api, "repository": "org/app", "jti": jti, "exp": exp});
        exchange(&s, &iss.token(c))
    };
    let (st, v) = at(pkgpod_base_now() + 3700, "far");
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("more than an hour"),
        "{v}"
    );
    assert_eq!(at(pkgpod_base_now() + 3500, "near").0, 200);
}

/// Each way a token is made gives a row of its kind: `pkgpod login`'s
/// (the admin's, as the server started, of role admin as it asked),
/// `token create`'s, and a trust rule's, of that rule; its role as it
/// writes or reads.
#[test]
fn schema_tokens_are_rows_of_their_kind_and_role() {
    let s = Server::start();
    cli_ok(&s, "repo create out --format files");
    add_users(&s, &["dev", "ci"]);
    cli_ok(&s, "grant set out user:ci write");
    dev_token(&s, "laptop", &[]);
    cli_token(&s, "deploy --write");
    let (_, iss) = trust_rule(&s, "rel", "--user ci --repos out");
    let (st, v) = exchange(&s, &iss.token(ci_claims("one")));
    assert_eq!(st, 200, "{v}");
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let rule: i64 = c
        .query_row("SELECT id FROM trust_rules WHERE name = 'rel'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let rows: Vec<(String, String, Option<i64>, String)> = c
        .prepare(
            "SELECT u.name, t.kind, t.rule, t.role FROM tokens t JOIN users u ON u.id = t.user
             ORDER BY t.id",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let row = |u: &str, k: &str, rule, role: &str| (u.into(), k.into(), rule, role.into());
    assert_eq!(
        rows,
        [
            row("admin", "login", None, "admin"),
            row("dev", "user", None, "read"),
            row("admin", "user", None, "write"),
            row("ci", "trust", Some(rule), "write"),
        ]
    );
}

/// A trust rule's tokens are those of its row, whatever their names: an
/// edit of the rule (which keeps its id) and its removal take them, and
/// a user's own token named as a rule's tokens are shown stays.
#[test]
fn tokens_editing_a_trust_rule_drops_its_tokens_alone() {
    let s = Server::start();
    cli_ok(&s, "repo create out --format files");
    add_users(&s, &["ci"]);
    cli_ok(&s, "grant set out user:ci write");
    let (issuer, iss) = trust_rule(&s, "rel", "--user ci --repos out");
    let ci = As::User("ci", "ci-password");
    let body = json!({"name": "trust:rel mine", "role": "write"});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", ci, body);
    assert_eq!(st, 201, "{v}");
    let own = v["token"].as_str().unwrap().to_string();
    let given = |jti: &str| {
        let (st, v) = exchange(&s, &iss.token(ci_claims(jti)));
        assert_eq!(st, 200, "{v}");
        v["token"].as_str().unwrap().to_string()
    };
    let t = given("one");
    assert!(tokens_work(&s, &t) && tokens_work(&s, &own));
    // Edited: the same id, its tokens gone.
    let id = |s: &Server| -> i64 {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        c.query_row("SELECT id FROM trust_rules WHERE name = 'rel'", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    let before = id(&s);
    let add = format!("trust create rel --issuer {issuer} --claim repository=org/app");
    cli_ok(&s, &format!("{add} --user ci --repos out --expires 5m"));
    assert_eq!(id(&s), before);
    assert!(!tokens_work(&s, &t));
    assert!(tokens_work(&s, &own));
    // Removed: the same.
    let t = given("two");
    assert!(tokens_work(&s, &t));
    cli_ok(&s, "trust delete rel -y");
    assert!(!tokens_work(&s, &t));
    assert!(tokens_work(&s, &own));
}

/// `pkgpod login -u <user>` with the password `<user>-password` and
/// `args`, saved in a configuration of its own: the token it saved.
fn tokens_login(s: &Server, user: &str, args: &[&str]) -> Result<String, String> {
    tokens_cli(
        s,
        user,
        &["login", "-u", user],
        args,
        &format!("{user}-password"),
    )?;
    let cfg = s.dir.path().join(format!("cfg-{user}"));
    let saved = std::fs::read_to_string(cfg.join("pkgpod/client.json")).unwrap();
    let saved: Value = serde_json::from_str(&saved).unwrap();
    Ok(saved["token"].as_str().unwrap().to_string())
}

/// `pkgpod <cmd> --password-stdin <args>` with `stdin`, in `user`'s
/// configuration (its saved login): its output, or its error.
fn tokens_cli(
    s: &Server,
    user: &str,
    cmd: &[&str],
    args: &[&str],
    stdin: &str,
) -> Result<String, String> {
    use std::io::Write;
    let cfg = s.dir.path().join(format!("cfg-{user}"));
    let mut c = s.cmd();
    c.env("XDG_CONFIG_HOME", &cfg)
        .args(cmd)
        .arg("--password-stdin")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut ch = c.spawn().unwrap();
    let _ = ch
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{stdin}\n").as_bytes());
    let out = ch.wait_with_output().unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Whether a token is that of a user (the API's `me` answers it).
fn tokens_work(s: &Server, token: &str) -> bool {
    call(s, Method::GET, "/api/v1/me", As::Token(token), Value::Null).0 == 200
}

/// How many days from now unix time `t` is.
fn tokens_days(t: &Value) -> f64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as f64;
    (t.as_f64().expect("a time") - now) / 86400.0
}

/// A login token (`pkgpod login`) writes at most and lasts 90 days, or
/// with --admin is of role admin, as long: a server admin's acts as a
/// server admin, another user's as their user's admin where they are
/// one. The API's `login` field is taken with a password (or a session)
/// alone, never from a token, for 1 to 90 days. `token create` makes
/// one as long as asked, or one that never expires.
#[test]
fn tokens_login_tokens_last_90_days() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    let near = |t: &Value, days: f64| (tokens_days(t) - days).abs() < 0.01;
    // The admin's, as the server started: --admin.
    let mine = s.json(&["token", "list"]);
    let login = mine
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["kind"] == "login");
    let login = login.expect("the admin's login token");
    assert_eq!(login["role"], "admin", "{login}");
    assert!(near(&login["expires"], 90.0), "{login}");
    let dev = As::User("dev", "dev-password");
    let dev_tok = tokens_login(&s, "dev", &[]).unwrap();
    let (st, v, _) = call(&s, Method::GET, "/api/v1/tokens", dev, Value::Null);
    assert_eq!(st, 200, "{v}");
    let t = &v[0];
    assert_eq!((&t["kind"], &t["role"]), (&json!("login"), &json!("write")));
    assert!(near(&t["expires"], 90.0), "{t}");
    let mk = |who: As, body: Value| call(&s, Method::POST, "/api/v1/tokens", who, body);
    let (st, v, _) = mk(dev, json!({"name": "l", "login": true, "expires_days": 91}));
    assert_eq!((st, &v["field"]), (400, &json!("expires_days")), "{v}");
    let (st, v, _) = mk(dev, json!({"name": "l", "login": true, "expires_days": 7}));
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["info"]["kind"], "login", "{v}");
    assert!(near(&v["info"]["expires"], 7.0), "{v}");
    let (st, v, _) = mk(As::Token(&dev_tok), json!({"name": "l", "login": true}));
    assert_eq!(st, 403, "{v}");
    assert!(v["error"].as_str().unwrap().contains("password"), "{v}");
    // token create: never expires, or as long as asked (a year here);
    // one a login token makes lasts no longer than it.
    let (st, v, _) = mk(As::Token(&dev_tok), json!({"name": "f"}));
    assert_eq!(st, 201, "{v}");
    assert!(near(&v["info"]["expires"], 90.0), "{v}");
    let (st, v, _) = mk(dev, json!({"name": "f"}));
    assert_eq!(st, 201, "{v}");
    assert_eq!(
        (&v["info"]["kind"], &v["info"]["expires"]),
        (&json!("user"), &Value::Null)
    );
    let (st, v, _) = mk(dev, json!({"name": "y", "expires_days": 365}));
    assert_eq!(st, 201, "{v}");
    assert!(near(&v["info"]["expires"], 365.0), "{v}");
}

/// A password its user changes keeps the user's tokens unless asked
/// (`revoke_tokens`, `user passwd --revoke-tokens`); one a server admin
/// sets (`user set --password`, `pkgpod admin reset-password`) deletes them
/// unless --keep-tokens. The user's console sessions end either way.
#[test]
fn tokens_a_password_change_keeps_or_revokes_them() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    // By the user, with the API: kept unless asked.
    let t1 = token_of(&s, "dev", "dev-password");
    let con = ConsoleUser::login(&s, "dev", "dev-password");
    assert_eq!(con.get("/account").0, 200);
    let change = |old: &str, new: &str, revoke: bool| {
        let body = json!({"old": old, "new": new, "revoke_tokens": revoke});
        let path = "/api/v1/me/password";
        call(&s, Method::POST, path, As::User("dev", old), body).0
    };
    assert_eq!(change("dev-password", "dev-password-2", false), 204);
    assert!(tokens_work(&s, &t1));
    assert_ne!(con.get("/account").0, 200, "the session ended");
    assert_eq!(change("dev-password-2", "dev-password", true), 204);
    assert!(!tokens_work(&s, &t1));
    // By the user, with the CLI and its login.
    let t2 = tokens_login(&s, "dev", &[]).unwrap();
    let passwd = |args: &[&str], pws: &str| tokens_cli(&s, "dev", &["user", "passwd"], args, pws);
    passwd(&[], "dev-password\ndev-password-2").unwrap();
    assert!(tokens_work(&s, &t2));
    let out = passwd(&["--revoke-tokens"], "dev-password-2\ndev-password-3").unwrap();
    assert!(out.contains("deleted"), "{out}");
    assert!(!tokens_work(&s, &t2));
    // By a server admin: deleted unless kept.
    let t3 = token_of(&s, "dev", "dev-password-3");
    let set = |args: &[&str], pw: &str| {
        let mut a = vec!["user", "set", "dev", "--password-stdin"];
        a.extend_from_slice(args);
        s.cli_in(&a, pw).unwrap();
    };
    set(&["--keep-tokens"], "dev-password-4");
    assert!(tokens_work(&s, &t3));
    set(&[], "dev-password-5");
    assert!(!tokens_work(&s, &t3));
    let e = cli_fails(&s, "user set dev --admin false --keep-tokens");
    assert!(e.contains("--keep-tokens goes with"), "{e}");
    // pkgpod admin reset-password, on the database: deleted unless kept.
    let t4 = token_of(&s, "dev", "dev-password-5");
    let cfg = s.dir.path().join("pkgpod.toml");
    let cfg = cfg.to_str().unwrap();
    let admin = |args: &[&str], pw: &str| {
        let mut a = vec!["admin", "-c", cfg, "reset-password", "dev"];
        a.extend_from_slice(args);
        tokens_cli(&s, "admin", &a, &[], pw).unwrap()
    };
    let out = admin(&["--keep-tokens"], "dev-password-6");
    assert!(out.contains("tokens kept"), "{out}");
    assert!(tokens_work(&s, &t4));
    let out = admin(&[], "dev-password-7");
    assert!(out.contains("1 token(s) of it deleted"), "{out}");
    assert!(!tokens_work(&s, &t4));
    assert_eq!(
        get(
            &format!("{}/api/v1/me", s.api),
            Some(("dev", "dev-password-7"))
        )
        .0,
        200
    );
}

/// A token's role is its ceiling: one that writes is refused at a
/// server admin's calls, whoever made it, and only a server admin's of
/// role admin acts as one. Any user may ask for role admin (`token
/// create --admin`, `login --admin`, a password or such a token): it
/// does what the user may and no more, so one a user no longer a server
/// admin made stays of role admin and is no server admin. A token makes
/// none above its own role. A repository's admin does not choose its
/// signing key.
#[test]
fn tokens_role_is_a_ceiling_and_admin_acts_as_its_user() {
    let s = Server::start();
    add_users(&s, &["dev", "root2"]);
    cli_ok(&s, "repo create ppa --format deb");
    cli_ok(&s, "grant set ppa user:dev admin");
    let get = |path: &str, who: As| call(&s, Method::GET, path, who, Value::Null);
    let write = cli_token(&s, "w --write");
    let admin = cli_token(&s, "a --admin");
    for path in ["/api/v1/users", "/api/v1/settings", "/api/v1/audit"] {
        assert_eq!(get(path, As::Token(&write)).0, 403, "{path}");
        assert_eq!(get(path, As::Token(&admin)).0, 200, "{path}");
    }
    let body = json!({"name": "x", "password": "a long password"});
    let (st, ..) = call(&s, Method::POST, "/api/v1/users", As::Token(&write), body);
    assert_eq!(st, 403);
    assert_eq!(get("/api/v1/status", As::Token(&write)).1["admin"], false);
    assert_eq!(get("/api/v1/status", As::Token(&admin)).1["admin"], true);
    // A write token writes, as its user may.
    let (st, v, _) = get("/api/v1/repos/ppa/grants", As::Token(&write));
    assert_eq!(st, 403, "{v}");
    // Of role admin: anyone's who asks, never made by a token below it.
    let mk = |who: As, role: &str| {
        let body = json!({"name": "t", "role": role});
        call(&s, Method::POST, "/api/v1/tokens", who, body).0
    };
    let dev = As::User("dev", "dev-password");
    assert_eq!(mk(dev, "admin"), 201);
    assert_eq!(mk(dev, "write"), 201);
    assert_eq!(mk(As::Token(&write), "admin"), 403);
    assert_eq!(mk(As::Token(&admin), "admin"), 201);
    let dev_login = tokens_login(&s, "dev", &[]).unwrap();
    assert_eq!(get("/api/v1/repos/ppa", As::Token(&dev_login)).0, 200);
    assert_eq!(mk(As::Token(&dev_login), "admin"), 403);
    // A repository's admin by its admin token, not by one that writes.
    let (st, v, _) = get("/api/v1/repos/ppa/grants", As::Token(&dev_login));
    assert_eq!(st, 403, "{v}");
    let dev_admin = tokens_login(&s, "dev", &["--admin"]).unwrap();
    let (st, v, _) = get("/api/v1/repos/ppa/grants", As::Token(&dev_admin));
    assert_eq!(st, 200, "{v}");
    assert_eq!(get("/api/v1/users", As::Token(&dev_admin)).0, 403);
    // A server admin's admin token goes on as its user does.
    cli_ok(&s, "user set root2 --admin true");
    let root2 = tokens_login(&s, "root2", &["--admin"]).unwrap();
    assert_eq!(get("/api/v1/users", As::Token(&root2)).0, 200);
    assert_eq!(get("/api/v1/repos/ppa", As::Token(&root2)).0, 200);
    cli_ok(&s, "user set root2 --admin false");
    assert_eq!(get("/api/v1/users", As::Token(&root2)).0, 403);
    assert_eq!(get("/api/v1/repos/ppa", As::Token(&root2)).0, 404);
    let all = s.json(&["token", "list", "--all"]);
    let roles: Vec<&str> = all
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["user"] == "root2")
        .map(|t| t["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["admin"]);

    // The signing key: a server admin's choice, sent back as it is by
    // the repository's admin (the console sends every field).
    s.cli(&["key", "generate", "k", "K <k@example.invalid>"])
        .unwrap();
    let patch = |settings: Value| {
        let body = json!({ "settings": settings });
        call(&s, Method::PATCH, "/api/v1/repos/ppa", dev, body)
    };
    let (st, v, _) = patch(json!({"key": "k"}));
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("server admins"),
        "{v}"
    );
    let (st, v, _) = patch(json!({"key": "", "description": "one"}));
    assert_eq!(st, 200, "{v}");
    cli_ok(&s, "repo set ppa key=k");
    let (st, v, _) = patch(json!({"key": "k", "description": "two"}));
    assert_eq!(st, 200, "{v}");
    let (st, v, _) = patch(json!({"key": ""}));
    assert_eq!(st, 403, "{v}");
    assert_eq!(s.json(&["repo", "show", "ppa"])["settings"]["key"], "k");
}

/// Files repositories ppa (dev its admin), wr (dev writes it), rd (dev
/// reads it) and hid (no grant), and user other; dev is no server
/// admin. The server.
fn tokens_repo_admin_server() -> Server {
    let s = Server::start();
    for r in ["ppa", "wr", "rd", "hid"] {
        s.add_repo(&format!("{r} files"));
    }
    s.add_user("dev", &[("ppa", "admin"), ("wr", "write"), ("rd", "read")]);
    add_users(&s, &["other"]);
    s
}

/// `pkgpod <args>` with `token` and the JSON it prints, or its error.
fn tokens_with(s: &Server, token: &str, args: &[&str]) -> Result<Value, String> {
    let out = s
        .cmd()
        .env("PKGPOD_TOKEN", token)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(serde_json::from_slice(&out.stdout).unwrap_or(Value::Null))
}

/// A user who is no server admin asks for a token of role admin, by
/// `pkgpod login --admin`, `token create --admin` with that login, the
/// API with a password or the console's Account page (which offers the
/// role and says what it gives): each changes the settings of the
/// repository the user administers and its grants, by the API and the
/// CLI, and is no server admin.
#[test]
fn tokens_repo_admin_token_changes_its_user_s_repository() {
    let s = tokens_repo_admin_server();
    let login = tokens_login(&s, "dev", &["--admin"]).unwrap();
    let made = tokens_with(&s, &login, &["token", "create", "cli", "--admin"]).unwrap();
    let made = made["token"].as_str().unwrap().to_string();
    let by_pw = admin_token_of(&s, "dev", "dev-password");
    let con = ConsoleUser::login(&s, "dev", "dev-password");
    let page = con.page("/account");
    // Lane p (P10e): the Make a token drawer, as on People: Manage, of
    // the repositories one manages, and no server admin's word.
    assert!(
        page.contains(r#"<input type="radio" name="role" value="admin"><div><b>Manage</b>"#),
        "{page}"
    );
    assert!(
        page.contains("Also the settings and access of the repositories you manage.</span>"),
        "{page}"
    );
    assert!(!page.contains("all a server admin does"), "{page}");
    let r = con.post("/c/tokens", &[("name", "web"), ("role", "admin")]);
    assert!(r.body.contains("Token made"), "{}", r.body);
    let at = r.body.find("pkgpod_").expect("a token");
    let by_console: String = r.body[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let mine = s.json(&["token", "list", "--all"]);
    let roles: Vec<(&str, &str)> = mine
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["user"] == "dev")
        .map(|t| (t["name"].as_str().unwrap(), t["role"].as_str().unwrap()))
        .collect();
    assert_eq!(roles.len(), 4, "{roles:?}");
    assert!(roles.iter().all(|(_, r)| *r == "admin"), "{roles:?}");
    for (i, tok) in [&login, &made, &by_pw, &by_console].into_iter().enumerate() {
        let who = As::Token(tok);
        let (st, v, _) = call(&s, Method::GET, "/api/v1/status", who, Value::Null);
        assert_eq!((st, &v["admin"]), (200, &json!(false)), "{i}: {v}");
        // Its settings, by the API and by the CLI.
        let body = json!({"settings": {"description": format!("api {i}")}});
        let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/ppa", who, body);
        assert_eq!(st, 200, "{i}: {v}");
        let cli = format!("description=cli {i}");
        tokens_with(&s, tok, &["repo", "set", "ppa", &cli]).unwrap();
        let shown = s.json(&["repo", "show", "ppa"]);
        assert_eq!(shown["settings"]["description"], format!("cli {i}"));
        // Its grants, by the API and by the CLI.
        let body = json!({"subject": "user:other", "role": "read"});
        let (st, v, _) = call(&s, Method::PUT, "/api/v1/repos/ppa/grants", who, body);
        assert_eq!(st, 204, "{i}: {v}");
        tokens_with(&s, tok, &["grant", "set", "ppa", "user:other", "write"]).unwrap();
        let path = "/api/v1/repos/ppa/grants";
        let (st, v, _) = call(&s, Method::GET, path, who, Value::Null);
        assert_eq!(st, 200, "{i}: {v}");
        let other = json!({"repo": "ppa", "subject": "user:other", "role": "write"});
        assert!(v.as_array().unwrap().contains(&other), "{i}: {v}");
        let path = "/api/v1/repos/ppa/grants/user:other";
        let (st, v, _) = call(&s, Method::DELETE, path, who, Value::Null);
        assert_eq!(st, 204, "{i}: {v}");
    }
}

/// A user made a server admin loses its tokens of role admin that name
/// no repository (made as a repository admin's, they would act as a
/// server admin's): `user set --admin true` says how many went, as the
/// API's reply and the audit row do; its other tokens stay. A new
/// `login --admin` acts as a server admin. Made one again, nothing
/// goes; made one after being none, the admin tokens of then go.
#[test]
fn tokens_admin_ones_go_when_their_user_is_made_a_server_admin() {
    let s = tokens_repo_admin_server();
    let login = tokens_login(&s, "dev", &["--admin"]).unwrap();
    let made = admin_token_of(&s, "dev", "dev-password");
    let dev = As::User("dev", "dev-password");
    let body = json!({"name": "p", "repos": ["ppa"], "role": "admin"});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", dev, body);
    assert_eq!(st, 201, "{v}");
    let scoped = v["token"].as_str().unwrap().to_string();
    let write = token_of(&s, "dev", "dev-password");
    let out = cli_ok(&s, "user set dev --admin true");
    let said = "2 admin token(s) of dev deleted: made before it was a server admin";
    assert!(out.contains(said), "{out}");
    assert!(out.contains("pkgpod login --admin"), "{out}");
    assert!(!tokens_work(&s, &login) && !tokens_work(&s, &made));
    assert!(tokens_work(&s, &scoped) && tokens_work(&s, &write));
    let rows = audited_rows(&s, "dev", "user change");
    let row = "made a server admin: 2 admin tokens naming no repository deleted";
    assert_eq!(rows, [row]);
    // A new one is a server admin's.
    let again = tokens_login(&s, "dev", &["--admin"]).unwrap();
    let users = |t: &str| call(&s, Method::GET, "/api/v1/users", As::Token(t), Value::Null).0;
    assert_eq!(users(&again), 200);
    // Made one again: nothing goes. No longer one, then one again: the
    // admin token of then goes, the API's reply says how many.
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let patch = |admin_flag: bool| {
        let body = json!({ "admin": admin_flag });
        let (st, v, _) = call(&s, Method::PATCH, "/api/v1/users/dev", admin, body);
        assert_eq!(st, 200, "{v}");
        (v["admin"].clone(), v["tokens_deleted"].clone())
    };
    assert_eq!(patch(true), (json!(true), json!(0)));
    assert_eq!(users(&again), 200);
    assert_eq!(patch(false), (json!(false), json!(0)));
    assert_eq!(users(&again), 403);
    assert_eq!(patch(true), (json!(true), json!(1)));
    assert!(!tokens_work(&s, &again));
    assert!(tokens_work(&s, &scoped) && tokens_work(&s, &write));
}

/// A token of role admin of a user who is no server admin gives what
/// the user holds and nothing more: refused at a server admin's calls
/// (users, server settings, storages, a grant on `*`, a new repository,
/// a repository's signing key), it writes where the user writes, reads
/// where the user reads, and does not see where the user has no grant.
#[test]
fn tokens_repo_admin_token_is_no_more_than_its_user() {
    let s = tokens_repo_admin_server();
    let tok = tokens_login(&s, "dev", &["--admin"]).unwrap();
    let who = As::Token(&tok);
    let at = |m: Method, path: &str, body: Value| call(&s, m, path, who, body);
    for path in ["/api/v1/users", "/api/v1/settings", "/api/v1/storages"] {
        let (st, v, _) = at(Method::GET, path, Value::Null);
        assert_eq!(st, 403, "{path}: {v}");
    }
    let user = json!({"name": "x", "password": "a long password"});
    assert_eq!(at(Method::POST, "/api/v1/users", user).0, 403);
    let settings = json!({"console_url": "http://127.0.0.1:1/"});
    assert_eq!(at(Method::PATCH, "/api/v1/settings", settings).0, 403);
    let every = json!({"subject": "user:dev", "role": "admin"});
    assert_eq!(at(Method::PUT, "/api/v1/repos/*/grants", every).0, 403);
    let e = tokens_with(&s, &tok, &["repo", "create", "new", "--format", "files"]).unwrap_err();
    assert!(e.contains("server admins only"), "{e}");
    s.cli(&["key", "generate", "k", "K <k@example.invalid>"])
        .unwrap();
    let key = json!({"settings": {"key": "k"}});
    let (st, v, _) = at(Method::PATCH, "/api/v1/repos/ppa", key);
    assert_eq!(st, 403, "{v}");
    // wr: it writes, as dev may, and does not administer it.
    let put = |repo: &str| {
        let url = s.url(&format!("/{repo}/hello.txt"));
        send_as(Method::PUT, &url, Who::Bearer(&tok), "hello").status
    };
    assert_eq!(put("wr"), 201);
    let desc = json!({"settings": {"description": "x"}});
    let admin_needed = |r: &str| format!("dev may not do that on {r} (admin needed)");
    for r in ["wr", "rd"] {
        let (st, v, _) = at(Method::PATCH, &format!("/api/v1/repos/{r}"), desc.clone());
        assert_eq!((st, v["error"].as_str()), (403, Some(&*admin_needed(r))));
        let path = format!("/api/v1/repos/{r}/grants");
        assert_eq!(at(Method::GET, &path, Value::Null).0, 403, "{r}");
    }
    // rd: it reads, as dev may.
    assert_eq!(at(Method::GET, "/api/v1/repos/rd", Value::Null).0, 200);
    assert_eq!(put("rd"), 403);
    // hid: not there for it.
    for (m, path, body) in [
        (Method::GET, "/api/v1/repos/hid", Value::Null),
        (Method::PATCH, "/api/v1/repos/hid", desc.clone()),
        (Method::GET, "/api/v1/repos/hid/grants", Value::Null),
    ] {
        let (st, v, _) = at(m, path, body);
        assert_eq!((st, v["error"].as_str()), (404, Some("no repository hid")));
    }
    assert_eq!(put("hid"), 404);
}

/// A token that writes, of a repository's admin (`pkgpod login`, or one
/// made so), is refused at the repository admin's calls: its settings,
/// its grants, its badge token and a trust rule for it; the user's
/// password does each.
#[test]
fn tokens_repo_admin_write_token_is_refused_at_admin_calls() {
    let s = tokens_repo_admin_server();
    let login = tokens_login(&s, "dev", &[]).unwrap();
    let made = token_of(&s, "dev", "dev-password");
    let refused = "dev may not do that on ppa (admin needed)";
    let desc = json!({"settings": {"description": "x"}});
    let grant = json!({"subject": "user:other", "role": "read"});
    let claims = json!({"repository": "org/app"});
    let rule = json!({"name": "rel", "claims": claims, "repos": ["ppa"], "audience": "pkgpod"});
    let calls = [
        (Method::PATCH, "/api/v1/repos/ppa", desc),
        (Method::GET, "/api/v1/repos/ppa/grants", Value::Null),
        (Method::PUT, "/api/v1/repos/ppa/grants", grant),
        (Method::POST, "/api/v1/repos/ppa/badge-token", Value::Null),
        (Method::POST, "/api/v1/trust", rule),
    ];
    for tok in [&login, &made] {
        for (m, path, body) in calls.clone() {
            let (st, v, _) = call(&s, m.clone(), path, As::Token(tok), body);
            assert_eq!(st, 403, "{m} {path}: {v}");
            if path != "/api/v1/trust" {
                assert_eq!(v["error"].as_str(), Some(refused), "{m} {path}");
            }
        }
        let e = tokens_with(&s, tok, &["repo", "set", "ppa", "description=y"]).unwrap_err();
        assert!(e.contains(refused), "{e}");
        let e = tokens_with(&s, tok, &["grant", "set", "ppa", "user:other", "read"]).unwrap_err();
        assert!(e.contains(refused), "{e}");
    }
    let dev = As::User("dev", "dev-password");
    for (m, path, body) in calls {
        let (st, v, _) = call(&s, m.clone(), path, dev, body);
        assert!((200..300).contains(&st), "{m} {path}: {st} {v}");
    }
    assert_eq!(
        s.json(&["repo", "show", "ppa"])["settings"]["description"],
        "x"
    );
}

/// A write to a public proxy or group, or to a private proxy, names no
/// upstream and no member. An anonymous caller is asked for credentials
/// first, as at a hosted repository: a 401 with the format's challenge
/// (npm's in its JSON), before the 405 that says the repository is read
/// through, with the methods it takes, which those who log in and may
/// read it get, a reader as a writer; who may not read a private proxy
/// is refused before it says anything (404). npm's own endpoints there
/// are writes too (a dist-tag's): an anonymous caller is asked to log
/// in. `npm audit`'s POSTs are not writes: the hosted registry's 404 to
/// every caller who may read the repository; at a public group whose
/// first member is private (nsg), which is then not public, an
/// anonymous caller is asked to log in there too.
#[test]
fn write_to_a_proxy_or_group_asks_to_log_in_then_says_it_is_read_only() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    cli_each(
        &s,
        &format!(
            "repo create fa --format files -s visibility=public
             repo create na --format npm -s visibility=public
             repo create other --format npm
             repo create fp --format files -k proxy -s {up} -s visibility=public
             repo create np --format npm -k proxy -s {up} -s visibility=public
             repo create npriv --format npm -k proxy -s {up} -s visibility=private
             repo create fg --format files -k group -s members=fa -s visibility=public
             repo create ng --format npm -k group -s members=na -s visibility=public
             repo create nsec --format npm -s visibility=public
             repo create nsg --format npm -k group -s members=nsec,na -s visibility=public
             repo set nsec visibility=private
             grant set nsg user:dev read"
        ),
    );
    let w = cli_token(&s, "w --repos fp,np,npriv,fg,ng,nsg --write");
    let o = cli_token(&s, "o --repos other --write");
    // (status, challenge, allow, body)
    let ask = |m: &Method, p: &str, who: Who| {
        let r = send_as(m.clone(), &s.url(p), who, "{\"name\":\"hello\"}");
        (r.status, r.h("www-authenticate"), r.h("allow"), r.body)
    };
    let basic = Some("Basic realm=\"pkgpod\"".to_string());
    let reads = Some("GET, HEAD".to_string());
    // npm's words are in its JSON; the server's own are a line.
    let npm = |words: &str| json!({ "error": words }).to_string();
    // (method, path, whether one who logged in is asked too)
    for (m, p, logged) in [
        (Method::PUT, "/fp/a.txt", true),
        (Method::DELETE, "/fp/a.txt", false),
        (Method::PUT, "/fg/a.txt", false),
        (Method::POST, "/fg/", true),
        (Method::PUT, "/np/hello", true),
        (Method::DELETE, "/np/hello/-rev/1-x", true),
        (Method::POST, "/np/hello", true),
        (Method::PUT, "/npriv/hello", false),
        (Method::PUT, "/ng/hello", false),
        (Method::DELETE, "/ng/hello/-rev/1-x", true),
        (Method::POST, "/ng/hello", false),
        (Method::PUT, "/ng/-/package/hello/dist-tags/beta", false),
        (Method::PUT, "/nsg/hello", true),
        (Method::PUT, "/nsg/@team%2fhello", true),
        (Method::DELETE, "/nsg/hello/-rev/1-x", true),
        (Method::POST, "/nsg/hello", true),
    ] {
        let repo = p.split('/').nth(1).unwrap();
        let is_npm = repo.starts_with('n');
        let anon = if is_npm {
            npm("authentication required")
        } else {
            "Unauthorized".to_string()
        };
        let want = (401, basic.clone(), None, anon);
        assert_eq!(ask(&m, p, Who::Anon), want, "{m} {p} anonymous");
        if !logged {
            continue;
        }
        let kind = if repo.ends_with('g') {
            "group"
        } else {
            "proxy"
        };
        let words = format!("{repo} is a {kind}: it is read only");
        let words = if is_npm {
            npm(&words)
        } else {
            format!("{words}\n")
        };
        for who in [Who::User("dev"), Who::Bearer(&w)] {
            let want = (405, None, reads.clone(), words.clone());
            assert_eq!(ask(&m, p, who), want, "{m} {p} {who:?}");
        }
    }
    // A private proxy: its writer is told it is read only; who may not
    // read it is refused before it says anything.
    let words = npm("npriv is a proxy: it is read only");
    let want = (405, None, reads.clone(), words);
    assert_eq!(ask(&Method::PUT, "/npriv/hello", Who::Bearer(&w)), want);
    assert_eq!(ask(&Method::PUT, "/npriv/hello", Who::Bearer(&o)).0, 404);
    let not_found = (404, None, None, json!({"error": "Not found"}).to_string());
    for r in ["np", "ng", "nsg"] {
        let p = format!("/{r}/-/npm/v1/security/audits/quick");
        for who in [Who::Anon, Who::User("dev"), Who::Bearer(&w)] {
            let got = ask(&Method::POST, &p, who);
            if r == "nsg" && matches!(who, Who::Anon) {
                assert_eq!(got.0, 401, "POST {p} anonymous");
            } else {
                assert_eq!(got, not_found, "POST {p} {who:?}");
            }
        }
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
    add_users(&s, &["dev"]);
    cli_each(
        &s,
        "repo create crates --format cargo -s visibility=public
         repo create cpp --format conan -s visibility=public
         repo create sw --format swift -s visibility=public",
    );
    let tok = cli_token(&s, "w --repos crates,cpp,sw --write");
    let work = s.dir.path().join("labelled");
    std::fs::create_dir_all(work.join("G")).unwrap();
    // A version of each, then its label.
    let publish = crate_publish_body(&work, "hello_pod", "1.0.0");
    let r = reqwest::blocking::Client::new()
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
        let url = s.url(&format!("/cpp{}", file(f)));
        assert_eq!(
            send_as(Method::PUT, &url, Who::Bearer(&tok), body).status,
            201,
            "{f}"
        );
    }
    std::fs::write(
        work.join("G/Package.swift"),
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeting\")\n",
    )
    .unwrap();
    let zipped = Command::new("zip")
        .args(["-qr", "g.zip", "G"])
        .current_dir(&work)
        .status()
        .unwrap();
    assert!(zipped.success(), "zip");
    let zip = work.join("g.zip");
    let upload = format!("upload sw {} -s scope=team", zip.display());
    cli_ok(&s, &format!("{upload} -s name=Greeting -s version=1.0.0"));
    for r in ["crates", "cpp", "sw"] {
        cli_ok(&s, &format!("label set {r} first"));
    }
    // (status, challenge, body)
    let ask = |m: &Method, p: &str, who: Who, body: &[u8]| {
        let r = send_as(m.clone(), &s.url(p), who, body);
        (r.status, r.h("www-authenticate"), r.body)
    };
    let cargo_err = |m: &str| json!({"errors": [{"detail": m}]}).to_string();
    let swift_err = |m: &str| json!({"detail": m}).to_string();
    let (anon, label) = ("authentication required", "a labelled version is read-only");
    let zip = std::fs::read(&zip).unwrap();
    let conan_file = format!("/cpp/@first{}", file("conanfile.py"));
    for (m, p, body) in [
        (
            Method::PUT,
            "/crates/@first/api/v1/crates/new",
            &publish[..],
        ),
        (
            Method::DELETE,
            "/crates/@first/api/v1/crates/hello_pod/1.0.0/yank",
            &[][..],
        ),
        (
            Method::PUT,
            conan_file.as_str(),
            &b"from conan import ConanFile\n"[..],
        ),
        (
            Method::DELETE,
            "/cpp/@first/v2/conans/hello/1.0/_/_",
            &[][..],
        ),
        (Method::PUT, "/sw/@first/team/Greeting/2.0.0", &zip[..]),
    ] {
        // The 401's challenge and body, and the 405's body.
        let (challenge, said, read_only) = match p.split('/').nth(1).unwrap() {
            "crates" => (Some("Cargo"), cargo_err(anon), cargo_err(label)),
            "cpp" => (
                None,
                "log in: conan remote login <remote> token -p <token>".to_string(),
                label.to_string(),
            ),
            _ => (
                Some("Bearer realm=\"pkgpod\""),
                swift_err(anon),
                swift_err(label),
            ),
        };
        let want = (401, challenge.map(String::from), said);
        assert_eq!(ask(&m, p, Who::Anon, body), want, "{m} {p} anonymous");
        for who in [Who::User("dev"), Who::Bearer(&tok)] {
            let want = (405, None, read_only.clone());
            assert_eq!(ask(&m, p, who, body), want, "{m} {p} {who:?}");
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
    let s = Server::start();
    add_users(&s, &["dev"]);
    for (name, format) in [
        ("dp", "pub"),
        ("nu", "nuget"),
        ("gal", "galaxy"),
        ("sw", "swift"),
        ("cpp", "conan"),
        ("charts", "helm"),
    ] {
        cli_ok(
            &s,
            &format!("repo create {name} --format {format} -s visibility=public"),
        );
    }
    cli_ok(&s, "repo create dpriv --format pub");
    cli_ok(&s, "repo create hpriv --format helm");
    // (status, challenge, body)
    let ask = |m: &Method, p: &str, who: Who| {
        let r = send_as(m.clone(), &s.url(p), who, "hello");
        (r.status, r.h("www-authenticate"), r.body)
    };
    let anon = "authentication required";
    let dart = |repo: &str| {
        let at = s.url(&format!("/{repo}/"));
        let m = format!("use a pkgpod token: dart pub token add {at}");
        Some(format!("Bearer realm=\"pub\", message=\"{m}\""))
    };
    let pub_err = |code: &str, m: &str| json!({"error": {"code": code, "message": m}}).to_string();
    let galaxy_err = |status: &str, m: &str| {
        let code = match status {
            "401" => "not_authenticated",
            _ => "permission_denied",
        };
        json!({"errors": [{"status": status, "code": code, "title": m}]}).to_string()
    };
    let swift_err = |m: &str| json!({"detail": m}).to_string();
    let basic = Some("Basic realm=\"pkgpod\"".to_string());
    let helm = json!({"error": "not allowed"}).to_string();
    // A repository's 401 (its challenge and body), and a reader's 403.
    let words = |repo: &str| {
        let no = format!("no write access to {repo}");
        match repo {
            "dp" => (dart(repo), pub_err("401", anon), pub_err("403", &no)),
            "nu" => (basic.clone(), anon.to_string(), no),
            "gal" => (
                Some("Token realm=\"pkgpod\"".into()),
                galaxy_err("401", anon),
                galaxy_err("403", &no),
            ),
            "sw" => (
                Some("Bearer realm=\"pkgpod\"".into()),
                swift_err(anon),
                swift_err(&no),
            ),
            "cpp" => (
                None,
                "log in: conan remote login <remote> token -p <token>".into(),
                no,
            ),
            _ => (basic.clone(), helm.clone(), helm.clone()),
        }
    };
    for (m, p) in [
        (Method::GET, "/dp/api/packages/versions/new"),
        (Method::POST, "/dp/api/packages/versions/upload"),
        (Method::PUT, "/nu/api/v2/package"),
        (Method::DELETE, "/nu/api/v2/package/Hello.Pk/1.0.0"),
        (Method::POST, "/gal/api/v3/artifacts/collections/"),
        (Method::PUT, "/sw/team/hello/1.0.0"),
        (
            Method::PUT,
            "/cpp/v2/conans/hello/1.0/_/_/revisions/0123abcd/files/conanfile.py",
        ),
        (Method::DELETE, "/cpp/v2/conans/hello/1.0/_/_"),
        (Method::POST, "/charts/api/charts"),
        (Method::DELETE, "/charts/api/charts/web/0.1.0"),
    ] {
        let (challenge, said, forbidden) = words(p.split('/').nth(1).unwrap());
        let want = (401, challenge, said);
        assert_eq!(ask(&m, p, Who::Anon), want, "{m} {p} anonymous");
        let want = (403, None, forbidden);
        assert_eq!(ask(&m, p, Who::User("dev")), want, "{m} {p} dev");
    }
    // A private repository's reads: the same challenges.
    let got = ask(&Method::GET, "/dpriv/api/packages/hello", Who::Anon);
    assert_eq!(got, (401, dart("dpriv"), pub_err("401", anon)), "pub read");
    let got = ask(&Method::GET, "/hpriv/api/charts", Who::Anon);
    assert_eq!(got, (401, basic, helm), "helm read");
}

/// Who logged in without a role on a private Swift or Galaxy repository
/// finds it not there in the server's plain text, as a path no
/// repository holds (the API's own 404 would tell it is there); and a
/// write to a cargo proxy or group is told it is read through in
/// cargo's JSON errors, which cargo shows, with the methods it takes,
/// as a hosted registry's refusals are in.
#[test]
fn anon_reader_write_neighbours_are_refused_in_the_format_s_words() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    cli_each(
        &s,
        &format!(
            "repo create swpriv --format swift
             repo create galpriv --format galaxy
             repo create crates --format cargo -s visibility=public
             repo create cp --format cargo -k proxy -s {up} -s visibility=public
             repo create cg --format cargo -k group -s members=crates -s visibility=public"
        ),
    );
    // (status, (content type, Content-Version, Allow, challenge), body)
    let ask = |m: &Method, p: &str| {
        let r = send_as(m.clone(), &s.url(p), Who::User("dev"), "hello");
        let h = |k: &str| r.h(k);
        let seen = (
            h("content-type"),
            h("content-version"),
            h("allow"),
            h("www-authenticate"),
        );
        (r.status, seen, r.body)
    };
    let some = |v: &str| Some(v.to_string());
    let json_type = some("application/json");
    let plain = (some("text/plain; charset=utf-8"), None, None, None);
    for (m, p) in [
        (Method::GET, "/swpriv/identifiers?url=x"),
        (Method::PUT, "/swpriv/team/hello/1.0.0"),
        (Method::GET, "/galpriv/api/"),
        (Method::POST, "/galpriv/api/v3/artifacts/collections/"),
    ] {
        let want = (404, plain.clone(), "Not Found".to_string());
        assert_eq!(ask(&m, p), want, "{m} {p}");
    }
    let cargo_err = |m: &str| json!({"errors": [{"detail": m}]}).to_string();
    for (m, p) in [
        (Method::PUT, "/cp/api/v1/crates/new"),
        (Method::PUT, "/cg/api/v1/crates/new"),
        (Method::DELETE, "/cg/api/v1/crates/hello/1.0.0/yank"),
    ] {
        let repo = p.split('/').nth(1).unwrap();
        let kind = if repo == "cp" { "proxy" } else { "group" };
        let said = cargo_err(&format!("{repo} is a {kind}: it is read only"));
        let want = (
            405,
            (json_type.clone(), None, some("GET, HEAD"), None),
            said,
        );
        assert_eq!(ask(&m, p), want, "{m} {p}");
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
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_each(
        &s,
        "repo create fpriv --format files -s visibility=private
         repo create feed --format nuget -s visibility=private
         repo create open --format nuget -s visibility=public",
    );
    // A key that may read another feed only: no role on `feed`.
    let key = cli_token(&s, "other --repos open");
    let c = reqwest::blocking::Client::new();
    // (status, the headers but Date, the body)
    type Heads = (u16, Vec<(String, String)>, String);
    let ask = |m: &Method, p: &str, who: &str| -> Heads {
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
    // What an answer varies on, and whether a cache may keep it.
    let varies = |(st, hd, _): Heads| -> (u16, Vec<(String, String)>) {
        let hd = hd
            .into_iter()
            .filter(|(k, _)| k == "vary" || k == "cache-control")
            .collect();
        (st, hd)
    };
    let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
    let both = [
        pair("vary", "Authorization"),
        pair("vary", "X-NuGet-ApiKey"),
    ];
    for m in [
        Method::GET,
        Method::HEAD,
        Method::PUT,
        Method::POST,
        Method::DELETE,
    ] {
        let private = ask(&m, "/fpriv/a.txt", "dev");
        let none = ask(&m, "/fnone/a.txt", "dev");
        assert_eq!(private.0, 404, "{m}: {private:?}");
        assert_eq!(none, private, "{m}");
        assert!(
            none.1.contains(&pair("vary", "Authorization")),
            "{m}: {none:?}"
        );
        // NuGet's key alone, at a feed it has no role on.
        let private = ask(&m, "/feed/index.json", "key");
        let none = ask(&m, "/nofeed/index.json", "key");
        assert_eq!(private.0, 404, "{m}: {private:?}");
        assert_eq!(none, private, "{m}");
        assert_eq!(varies(none).1, both, "{m}");
        // No credentials: a path of none is the same 404 to everyone.
        let (st, hd, _) = ask(&m, "/fnone/a.txt", "");
        assert_eq!(st, 404, "{m}");
        assert!(!hd.iter().any(|(k, _)| k == "vary"), "{m}: {hd:?}");
        assert_eq!(ask(&m, "/fpriv/a.txt", "").0, 401, "{m}");
    }
}

/// A caller who logged in without a role on a private repository is
/// answered as at a path no repository holds, byte for byte but the
/// date, in every format: at the repository's address, its index and
/// its upload, whatever the method, with a password, a token or NuGet's
/// key alone, at an npm and a cargo proxy and group too. Both are the
/// server's plain 404: the format's words would tell that a repository
/// is there. OCI's registry answers both in its own words, which name
/// the image asked.
#[test]
fn hidden_like_nothing_in_every_format() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create open --format files -s visibility=public");
    // A token that may read another repository only: no role here.
    let tok = cli_token(&s, "other --repos open");
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    // (format, private repository, its paths); a name no repository
    // holds is its name with an `n` for its first letter.
    let mut repos: Vec<(String, String, Vec<String>)> = Vec::new();
    for line in PROTOS.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [format, index, _, _, upload] = f[..] else {
            continue;
        };
        let mut made = vec![("p", format!("--format {format}"))];
        if format == "deb" {
            made[0].1.push_str(" -s sign=false");
        }
        if format == "npm" || format == "cargo" {
            made.push(("pp", format!("--format {format} -k proxy -s {up}")));
            made.push((
                "pg",
                format!("--format {format} -k group -s members=p-{format}"),
            ));
        }
        for (prefix, spec) in made {
            let r = format!("{prefix}-{format}");
            cli_ok(&s, &format!("repo create {r} {spec}"));
            let paths = vec![
                format!("/{r}/"),
                index.replace("{r}", &r),
                upload.replace("{r}", &r),
            ];
            repos.push((format.to_string(), r, paths));
        }
    }
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    // (status, the headers but Date, sorted, the body)
    type Said = (u16, Vec<(String, String)>, String);
    let ask = |m: &Method, p: &str, who: &str| -> Said {
        let mut b = c.request(m.clone(), s.url(p));
        if *m == Method::PUT || *m == Method::POST {
            b = b.body("hello");
        }
        b = match who {
            "dev" => b.basic_auth("dev", Some("dev-password")),
            "token" => b.bearer_auth(&tok),
            _ => b.header("X-NuGet-ApiKey", &tok),
        };
        let r = b.send().unwrap();
        let mut hd: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| k.as_str() != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        hd.sort();
        (r.status().as_u16(), hd, r.text().unwrap())
    };
    let methods = [
        Method::GET,
        Method::HEAD,
        Method::PUT,
        Method::POST,
        Method::DELETE,
    ];
    let plain = (
        "content-type".to_string(),
        "text/plain; charset=utf-8".into(),
    );
    for (format, r, paths) in &repos {
        let none = format!("n{}", &r[1..]);
        for p in paths {
            let elsewhere = p.replace(r.as_str(), &none);
            for m in &methods {
                // A password's check is slow on purpose: a GET with it.
                let mut whos = vec!["token"];
                if *m == Method::GET {
                    whos.push("dev");
                }
                if format == "nuget" {
                    whos.push("key");
                }
                for who in whos {
                    let at = ask(m, p, who);
                    let mut nothing = ask(m, &elsewhere, who);
                    let what = format!("{m} {p} {who}: {at:?}");
                    assert_eq!(at.0, 404, "{what}");
                    if format == "oci" && p.starts_with("/v2/") {
                        nothing.2 = nothing.2.replace(&none, r);
                    } else {
                        assert!(at.1.contains(&plain), "{what}");
                        let body = if *m == Method::HEAD { "" } else { "Not Found" };
                        assert_eq!(at.2, body, "{what}");
                    }
                    assert_eq!(at, nothing, "{m} {p} {who}");
                }
            }
        }
    }
}

/// Search looks only through what the caller may read: neither what it
/// lists nor whether the list was cut tells of a private repository's
/// packages, and a private repository is answered as one not there.
#[test]
fn search_tells_nothing_of_private_repositories() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create hidden --format files");
    cli_ok(&s, "repo create open --format files -s visibility=public");
    let upload = |repo: &str, name: &str| upload_text(&s, repo, &format!("lib/{name}"), name);
    upload("hidden", "classified-tool.txt");
    for n in 1..=5 {
        upload("hidden", &format!("inner-{n}.txt"));
    }
    upload("open", "inner-z.txt");
    let pw = admin_password(&s);
    let search = |q: &str, who: Who| {
        let r = send_as(
            Method::GET,
            &format!("{}/api/v1/search?{q}", s.api),
            who,
            "",
        );
        let more = r.headers.contains_key("x-pkgpod-more");
        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
        let repos: Vec<String> = v
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| h["repo"].as_str().unwrap_or("").to_string())
            .collect();
        (r.status, repos, more)
    };
    for who in [Who::Anon, Who::User("dev")] {
        let none = (200, vec![], false);
        assert_eq!(search("q=classified&limit=0", who), none, "{who:?}");
        assert_eq!(search("q=classified", who), none, "{who:?}");
        // Five private matches come first: the public one is still found.
        let open = (200, vec!["open".to_string()], false);
        assert_eq!(search("q=inner&limit=1", who), open, "{who:?}");
        let hidden = search("q=&repo=hidden&limit=0", who);
        assert_eq!(hidden, search("q=&repo=nosuch&limit=0", who), "{who:?}");
        assert_ne!(hidden.0, 200, "{who:?}");
    }
    // Whoever may read them all is told there are more.
    let admin = Who::Pw("admin", &pw);
    let (st, repos, more) = search("q=inner&limit=1", admin);
    assert_eq!((st, repos.len(), more), (200, 1, true));
    assert_eq!(search("q=inner", admin).1.len(), 6);
}

/// Who reads a group finds through it what its members have, answered
/// as the group's: what a member they may not read has (the member named
/// nowhere), what a member pinned at a label has there (not what it has
/// now), and, where groups are asked, what any member has. What is not
/// answered counts nothing to the limit; who does not read the group
/// finds nothing of it.
#[test]
fn search_finds_through_a_group_naming_no_member_unread() {
    let s = Server::start();
    s.add_repo("vault files");
    s.add_repo("open files visibility=public");
    s.upload_text("vault", "lib/zeta.txt", "zeta");
    s.pkgpod("label set vault stable");
    s.upload_text("vault", "lib/zeta-later.txt", "later");
    s.upload_text("open", "lib/zeta-open.txt", "open");
    s.add_repo("inner-all files group members=vault");
    s.add_repo("pinned-all files group members=vault@stable");
    s.add_user("gr", &[("inner-all", "read")]);
    s.add_user("pr", &[("pinned-all", "read")]);
    s.add_user("both", &[("vault", "read"), ("pinned-all", "read")]);
    s.add_user("rd", &[]);
    let search = |q: &str, who: Who| {
        let url = format!("{}/api/v1/search?{q}", s.api);
        let r = send_as(Method::GET, &url, who, "");
        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
        let rows: Vec<String> = v
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| {
                format!(
                    "{} {}",
                    h["repo"].as_str().unwrap(),
                    h["name"].as_str().unwrap()
                )
            })
            .collect();
        let more = r.headers.contains_key("x-pkgpod-more");
        (r.status, rows, more, r.body)
    };
    let rows = |q: &str, who: Who| {
        let (st, rows, more, body) = search(q, who);
        assert_eq!(st, 200, "{q}: {body}");
        assert!(
            !body.contains("vault@") && !body.contains("stable"),
            "{q}: {body}"
        );
        (rows, more)
    };
    let open = "open zeta-open.txt";
    // Through the group alone: answered as the group's, the member
    // never named.
    let (got, more) = rows("q=zeta", Who::User("gr"));
    assert_eq!(
        (got, more),
        (
            vec![
                "inner-all zeta-later.txt".into(),
                open.into(),
                "inner-all zeta.txt".into()
            ],
            false
        )
    );
    assert!(!search("q=zeta", Who::User("gr")).3.contains("vault"));
    let (got, more) = rows("q=zeta&limit=1", Who::User("gr"));
    assert_eq!((got, more), (vec!["inner-all zeta-later.txt".into()], true));
    // Under another kind its members are not looked through: they take
    // no place under the limit, nor tell there are more.
    let (got, more) = rows("q=zeta&kind=hosted&limit=1", Who::User("gr"));
    assert_eq!((got, more), (vec![open.to_string()], false));
    for q in ["q=zeta&repo=inner-all", "q=zeta&kind=group"] {
        let (got, _) = rows(q, Who::User("gr"));
        let want = ["inner-all zeta-later.txt", "inner-all zeta.txt"];
        assert_eq!(got, want, "{q}");
    }
    // Pinned at a label: what it had there.
    let (got, _) = rows("q=zeta", Who::User("pr"));
    assert_eq!(got, [open, "pinned-all zeta.txt"]);
    assert!(!search("q=zeta", Who::User("pr")).3.contains("vault"));
    // Who reads the member too finds what it has as its own, and the
    // pinned group's only where its label has it.
    let (got, _) = rows("q=zeta", Who::User("both"));
    let want = [
        "vault zeta-later.txt",
        open,
        "pinned-all zeta.txt",
        "vault zeta.txt",
    ];
    assert_eq!(got, want);
    // Who reads no group: nothing of them, a group as one not there.
    for who in [Who::User("rd"), Who::Anon] {
        assert_eq!(rows("q=zeta", who), (vec![open.to_string()], false));
        let group = search("q=zeta&repo=inner-all", who);
        let nosuch = search("q=zeta&repo=nosuch", who);
        assert_ne!(group.0, 200);
        assert_eq!(group.0, nosuch.0);
    }
}

/// A caller without a right to a repository learns nothing of it: not
/// its notes, not which labels it has; a logged-in one is answered as if
/// it were not there, and only a reader who may not write is refused.
#[test]
fn refusals_tell_nothing_of_what_is_there() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    for (name, format) in [
        ("cpp", "conan"),
        ("charts", "helm"),
        ("rb", "gems"),
        ("sw", "swift"),
        ("gal", "galaxy"),
        ("cr", "cargo"),
        ("dp", "pub"),
        ("nu", "nuget"),
        ("fpriv", "files"),
        ("rpriv", "rpm"),
        ("mpriv", "maven"),
        ("ppriv", "pypi"),
    ] {
        cli_ok(&s, &format!("repo create {name} --format {format}"));
    }
    cli_ok(&s, "repo create dpriv --format deb -s sign=false");
    cli_ok(&s, "repo create fpub --format files -s visibility=public");
    let tok = cli_token(&s, "ci --repos cpp --write");
    let rev = "/cpp/v2/conans/hello/1.0/_/_/revisions/0123abcd/files";
    for (file, body) in [
        ("conanfile.py", "from conan import ConanFile\n"),
        ("conanmanifest.txt", "1\n"),
    ] {
        let url = s.url(&format!("{rev}/{file}"));
        assert_eq!(
            send_as(Method::PUT, &url, Who::Bearer(&tok), body).status,
            201,
            "{file}"
        );
    }
    cli_ok(&s, "label set cpp first");
    let status = |m: Method, path: &str, dev: bool| {
        let who = if dev { Who::User("dev") } else { Who::Anon };
        send_as(m, &s.url(path), who, "").status
    };
    assert_eq!(
        status(Method::GET, "/cpp/", false),
        401,
        "the remote's note"
    );
    // A label that is there and one that is not: the same refusal.
    for repo in ["cpp", "sw", "gal", "cr", "dp", "nu"] {
        let unknown = status(Method::GET, &format!("/{repo}/@nothere/x"), false);
        assert_eq!(unknown, 401, "{repo}");
    }
    assert_eq!(status(Method::GET, "/cpp/@first/x", false), 401, "cpp");
    // Logged in, without a right: not there.
    for path in [
        "/cpp/v2/conans/search",
        "/charts/api/charts",
        "/sw/identifiers?url=x",
        "/gal/api/",
    ] {
        assert_eq!(status(Method::GET, path, true), 404, "{path}");
    }
    assert_eq!(
        status(Method::POST, "/rb/api/v1/gems", true),
        404,
        "gem push"
    );
    // A reader who may not write: refused.
    cli_ok(&s, "grant set rb user:dev read");
    assert_eq!(status(Method::POST, "/rb/api/v1/gems", true), 403);
    // Not there, whatever the method: twine's upload too.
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
        cli_ok(&s, &format!("repo create {r} --format files"));
    }
    // A server admin's rule, no user (the fake issuer is not GitHub's).
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    let add = format!(
        "trust create pub --issuer {issuer} --claim repository=org/app --audience pkgpod --repos"
    );
    let out = cli_ok(&s, &format!("{add} out"));
    assert!(out.contains("token of trust:pub for out"), "{out}");
    let (_, v) = exchange(&s, &iss.token(ci_claims("p1")));
    assert!(v["user"].is_null() && v["rule"] == "pub", "{v}");
    let tok = v["token"].as_str().unwrap().to_string();
    let put = |repo: &str| {
        let url = s.url(&format!("/{repo}/app-1.0.tar.gz"));
        send_as(Method::PUT, &url, Who::Basic(&tok), "app").status
    };
    // Its repository, written to; another not; its settings, grants and
    // rules not; nothing that needs a user.
    assert_eq!(put("out"), 201);
    assert!(matches!(put("theirs"), 401 | 403 | 404));
    let api = |m: Method, p: &str, body: Value| call(&s, m, p, As::Token(&tok), body).0;
    let settings = json!({"settings": {"description": "x"}});
    assert_eq!(api(Method::PATCH, "/api/v1/repos/out", settings), 403);
    let grant = json!({"subject": "user:x", "role": "read"});
    assert_eq!(api(Method::PUT, "/api/v1/repos/out/grants", grant), 403);
    let rule = json!({"name": "more", "claims": {"repository": "org/app"}, "repos": ["out"]});
    assert_eq!(api(Method::POST, "/api/v1/trust", rule), 403);
    // It logged in, as no user: not asked to log in again (401).
    assert_eq!(api(Method::GET, "/api/v1/tokens", Value::Null), 403);
    let log = s.json(&["versions", "out"]);
    assert_eq!(log[0]["actor"], "trust:pub", "{log}");
    // A rule saved again drops the tokens it gave before; one removed
    // takes its tokens' rights with it.
    cli_ok(&s, &format!("{add} out,theirs"));
    assert!(matches!(put("theirs"), 401 | 403));
    assert!(matches!(put("out"), 401 | 403));
    cli_ok(&s, "trust delete pub -y");

    // A repository's admin: rules without a user, GitHub's, for what they
    // admin; nothing else, nor others' rules.
    add_users(&s, &["lead", "ci", "dev"]);
    cli_each(
        &s,
        "grant set mine user:lead admin
         grant set theirs user:lead write
         grant set mine user:dev write",
    );
    let lead = |m: Method, p: &str, body: Value| {
        let (st, v, _) = call(&s, m, p, As::User("lead", "lead-password"), body);
        (st, v.to_string())
    };
    let rule = |name: &str, extra: Value| {
        let mut b = json!({"name": name, "claims": {"repository": "org/app"}, "repos": ["mine"],
                           "audience": "pkgpod"});
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    let (st, t) = lead(Method::POST, "/api/v1/trust", rule("lead-pub", json!({})));
    assert_eq!(st, 201, "{t}");
    for (extra, why) in [
        (json!({"user": "ci"}), "server admins"),
        (json!({"issuer": issuer}), "other issuers"),
        (
            json!({"repos": ["mine", "theirs"]}),
            "repositories you admin",
        ),
    ] {
        let (st, t) = lead(Method::POST, "/api/v1/trust", rule("x", extra.clone()));
        assert_eq!(st, 403, "{extra} {t}");
        assert!(t.contains(why), "{extra} {t}");
    }
    // Others' rules: one with a user, one for a repository they do not
    // admin; neither replaced nor removed.
    cli_each(
        &s,
        "trust create admins --github org/app --user ci --repos mine --audience pkgpod
         trust create elsewhere --github org/app --repos theirs --audience pkgpod",
    );
    for name in ["admins", "elsewhere"] {
        let (st, t) = lead(Method::POST, "/api/v1/trust", rule(name, json!({})));
        assert_eq!(st, 403, "{name} {t}");
        let (st, t) = lead(
            Method::DELETE,
            &format!("/api/v1/trust/{name}"),
            Value::Null,
        );
        assert_eq!(st, 403, "{name} {t}");
    }
    let (st, t) = lead(Method::GET, "/api/v1/trust", Value::Null);
    assert_eq!(st, 200);
    let names: Vec<String> = serde_json::from_str::<Value>(&t)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_string())
        .collect();
    let only = "only those naming a repository they admin";
    assert_eq!(names, ["admins", "lead-pub"], "{only}");
    let (st, _) = lead(Method::DELETE, "/api/v1/trust/lead-pub", Value::Null);
    assert_eq!(st, 204);
    // A writer makes none.
    let dev = As::User("dev", "dev-password");
    let (st, ..) = call(
        &s,
        Method::POST,
        "/api/v1/trust",
        dev,
        rule("dev-pub", json!({})),
    );
    assert_eq!(st, 403);
    // Nor sees the Access tab, nor opens it.
    let dev = ConsoleUser::login(&s, "dev", "dev-password");
    assert!(!dev.get("/r/mine").1.contains("tab=access"));
    let acc = dev.get("/r/mine/access").1;
    let shut = !acc.contains("Who has access") && !acc.contains("repo-trust");
    assert!(shut, "{acc}");
    // The console: the card for the repository's admin, without a user.
    let st = ConsoleUser::login(&s, "lead", "lead-password")
        .get("/r/mine/access")
        .1;
    let card = st.contains(r#"id="repo-trust""#) && !st.contains(r#"name="user""#);
    assert!(card, "{st}");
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
    let hooks = !st.contains(r#"id="repo-webhooks""#);
    assert!(hooks, "webhooks stay with server admins");
    // A repository deleted: rules without a user name it no more, and
    // go when they name nothing.
    cli_ok(&s, "repo delete theirs -y");
    let rules = cli_ok(&s, "trust list");
    let gone = !rules.contains("elsewhere") && rules.contains("admins");
    assert!(gone, "{rules}");
}

/// A repository's admin is shown the trust rules naming it, but of
/// their repositories only those they may read, the others counted, as
/// a group's members are: the API's rules, the CLI's list (with a
/// token of role admin) and the console's Access tab. A server admin is
/// shown all of them.
#[test]
fn trust_rule_names() {
    let s = Server::start();
    for r in ["zqmine", "zqread", "zqhidden"] {
        s.add_repo(&format!("{r} files"));
    }
    s.add_user("lead", &[("zqmine", "admin"), ("zqread", "read")]);
    s.pkgpod("trust create wide --github org/app --repos zqmine,zqread,zqhidden --audience pkgpod");
    let rules = |who: As| {
        let (st, v, _) = call(&s, Method::GET, "/api/v1/trust", who, Value::Null);
        assert_eq!(st, 200, "{v}");
        let r = &v[0];
        (
            r["repos"].clone(),
            r["hidden"]["repos"].clone(),
            v.to_string(),
        )
    };
    let (repos, hidden, all) = rules(As::User("lead", "lead-password"));
    assert_eq!((repos, hidden), (json!(["zqmine", "zqread"]), json!(1)));
    assert!(!all.contains("zqhidden"), "{all}");
    let pw = admin_password(&s);
    let (repos, hidden, _) = rules(As::User("admin", &pw));
    let every = json!(["zqmine", "zqread", "zqhidden"]);
    assert_eq!((repos, hidden), (every, json!(0)));
    // The CLI, with lead's token of role admin.
    let tok = admin_token_of(&s, "lead", "lead-password");
    let mut cli = s.cmd();
    let out = cli.env("PKGPOD_TOKEN", &tok).args(["trust", "list"]);
    let out = out.output().unwrap();
    let list = String::from_utf8_lossy(&out.stdout);
    let shown = list.contains("zqmine,zqread (+1 not shown)") && !list.contains("zqhidden");
    assert!(out.status.success() && shown, "{list}");
    // The console's Access tab.
    let page = ConsoleUser::login(&s, "lead", "lead-password").page("/r/zqmine/access");
    let shown = page.contains("zqmine, zqread and 1 other repository");
    assert!(shown && !page.contains("zqhidden"), "{page}");
}

/// A promote's version names its source only to who may read the
/// source: a public repository's anonymous readers, a reader and a
/// writer of it alone are told the source is not shown, in its versions,
/// a version, its status and the console's Versions and Activity tabs;
/// a reader of both and a server admin are told its name.
#[test]
fn promote_source_hidden() {
    let s = Server::start();
    s.add_repo("zqsrc files");
    s.add_repo("zqdst files visibility=public");
    s.upload_text("zqsrc", "hello.txt", "hello");
    s.pkgpod("promote zqsrc zqdst hello.txt -y");
    s.add_user("wr", &[("zqdst", "write")]);
    s.add_user("both", &[("zqdst", "write"), ("zqsrc", "read")]);
    let pw = admin_password(&s);
    let hidden = "promoted 1 path(s) from a repository not shown";
    let named = "promoted 1 path(s) from zqsrc version 2";
    let mut wrong = Vec::new();
    for (who, user, says) in [
        (Who::Anon, None, hidden),
        (Who::User("wr"), Some("wr"), hidden),
        (Who::User("both"), Some("both"), named),
        (Who::Pw("admin", &pw), None, named),
    ] {
        let api = |p: &str| {
            let r = send_as(
                Method::GET,
                &format!("{}/api/v1/repos/zqdst{p}", s.api),
                who,
                "",
            );
            assert_eq!(r.status, 200, "{p}: {}", r.body);
            serde_json::from_str::<Value>(&r.body).unwrap()
        };
        let seq = api("/versions")[0]["seq"].as_i64().unwrap();
        for (what, got) in [
            ("versions", api("/versions")[0]["summary"].clone()),
            (
                "version",
                api(&format!("/versions/{seq}"))["summary"].clone(),
            ),
            ("status", api("/status")["version"]["summary"].clone()),
        ] {
            if got != says {
                wrong.push(format!("{user:?} {what}: {got}"));
            }
        }
        let Some(user) = user else { continue };
        let console = ConsoleUser::login(&s, user, &format!("{user}-password"));
        for tab in ["versions", "activity"] {
            let page = console.page(&format!("/r/zqdst/{tab}"));
            if !page.contains(says) || (says == hidden && page.contains("zqsrc")) {
                wrong.push(format!("{user} console {tab}: {page}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A trust rule's token without a user is a caller who logged in, as
/// `trust:<rule>`: asked who it is, npm's whoami, a registry's version
/// check (where docker logs in) and Conan's login say so, where an
/// anonymous caller is asked to log in; so does the API's status.
#[test]
fn trust_token_logs_in_as_its_rule() {
    let s = Server::start();
    cli_each(
        &s,
        "repo create na --format npm -s visibility=public
         repo create img --format oci -s visibility=public
         repo create cpp --format conan -s visibility=public
         repo create out --format files",
    );
    let tok = publisher_token_of(&s, "ci", "out");
    // (status, body): anonymous, as npm sends a token (Bearer), or as
    // docker and Conan send it (Basic, the token as the password).
    let ask = |url: &str, who: Who| {
        let r = send_as(Method::GET, url, who, "");
        (r.status, r.body)
    };
    let (bearer, basic) = (Who::Bearer(&tok), Who::Basic(&tok));
    let whoami = s.url("/na/-/whoami");
    assert_eq!(ask(&whoami, Who::Anon).0, 401);
    let named = json!({"username": "trust:ci"}).to_string();
    assert_eq!(ask(&whoami, bearer), (200, named));
    let v2 = s.url("/v2/");
    assert_eq!(ask(&v2, Who::Anon).0, 401);
    assert_eq!(ask(&v2, basic), (200, "{}".into()));
    let check = s.url("/cpp/v2/users/check_credentials");
    assert_eq!(ask(&check, Who::Anon).0, 401);
    assert_eq!(ask(&check, basic), (200, "trust:ci".into()));
    let login = ask(&s.url("/cpp/v2/users/authenticate"), basic);
    assert_eq!(login, (200, tok.clone()));
    let status = format!("{}/api/v1/status", s.api);
    let v: Value = serde_json::from_str(&ask(&status, bearer).1).unwrap();
    let seen = (&v["user"], &v["admin"]);
    assert_eq!(seen, (&json!("trust:ci"), &json!(false)));
    let v: Value = serde_json::from_str(&ask(&status, Who::Anon).1).unwrap();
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
    let s = Server::start();
    cli_each(
        &s,
        "repo create out --format files
         repo create secret --format files
         repo create dp --format pub
         repo create open --format files -s visibility=public
         repo create fg --format files -k group -s members=open -s visibility=public",
    );
    let tok = publisher_token_of(&s, "ci", "out");
    let ask = |m: Method, url: String, who: Who| send_as(m, &url, who, "hello\n").status;
    let api = |p: &str| format!("{}/api/v1{p}", s.api);
    for (m, url, anonymous, token) in [
        (Method::GET, s.url("/secret/"), 401, 404),
        (Method::GET, s.url("/secret/a.txt"), 401, 404),
        (Method::PUT, s.url("/secret/a.txt"), 401, 404),
        (
            Method::GET,
            s.url("/dp/api/packages/versions/new"),
            401,
            404,
        ),
        (Method::PUT, s.url("/open/a.txt"), 401, 403),
        (Method::PUT, s.url("/fg/a.txt"), 401, 405),
        (Method::PUT, s.url("/out/a.txt"), 401, 201),
        (Method::GET, api("/repos/secret"), 401, 404),
        (Method::GET, api("/repos/out"), 401, 200),
        (Method::GET, api("/tokens"), 401, 403),
        // Lane s (P11a): it is told what it is (its rule, no user).
        (Method::GET, api("/me"), 401, 200),
    ] {
        let st = ask(m.clone(), url.clone(), Who::Anon);
        assert_eq!(st, anonymous, "{m} {url} anonymous");
        let st = ask(m.clone(), url.clone(), Who::Basic(&tok));
        assert_eq!(st, token, "{m} {url} trust token");
    }
    let log = s.json(&["versions", "out"]);
    assert_eq!(log[0]["actor"], "trust:ci", "{log}");
}

#[test]
fn trusted_publishing() {
    let s = Server::start();
    cli_ok(&s, "repo create out --format files");
    cli_ok(&s, "repo create other --format files");
    // Rules made without an audience take the server's address.
    cli_ok(&s, &format!("settings set --console-url {}", s.api));
    add_users(&s, &["ci"]);
    cli_ok(&s, "grant set out user:ci write");
    cli_ok(&s, "grant set other user:ci write");
    let (issuer, iss) = fake_issuer(json!({
        "repository": "org/app", "ref": "refs/tags/v1.0",
        "workflow_ref": "org/app/.github/workflows/release.yml@refs/tags/v1.0",
    }));

    // Rules say who they trust; a GitHub one names its repository.
    for (args, why) in [
        (
            format!("loose --issuer {issuer} --claim ref=*"),
            "names who it trusts",
        ),
        ("gh --github org/*".to_string(), "names its repository"),
        (
            "r --issuer http://example.org --claim repository=org/app".to_string(),
            "https address",
        ),
    ] {
        let e = cli_fails(&s, &format!("trust create {args} --user ci --repos out"));
        assert!(e.contains(why), "{e}");
    }
    let add = format!("trust create release --issuer {issuer} --claim repository=org/app");
    let out = cli_ok(
        &s,
        &format!("{add} --ref refs/tags/v* --user ci --repos out --expires 5m"),
    );
    let said = out.contains("trust rule release") && out.contains("5-minute token of ci for out");
    assert!(said, "{out}");
    let rules = cli_ok(&s, "trust list");
    assert!(
        rules.contains("ref=refs/tags/v* repository=org/app"),
        "{rules}"
    );

    let claims = |extra: Value| {
        let mut c = json!({"aud": s.api, "repository": "org/app", "ref": "refs/tags/v1.0"});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        c
    };
    // Matching: a token of ci, for out only, that writes and expires.
    let first = iss.token(claims(json!({"jti": "one"})));
    let (st, v) = exchange(&s, &first);
    assert_eq!(st, 200, "{v}");
    let who = (v["user"].as_str(), v["rule"].as_str());
    assert_eq!(who, (Some("ci"), Some("release")));
    let tok = v["token"].as_str().unwrap().to_string();
    let left = v["expires"].as_i64().unwrap() - pkgpod_base_now();
    assert!((240..=300).contains(&left), "{left}");
    let put = |repo: &str| {
        let url = s.url(&format!("/{repo}/app-1.0.tar.gz"));
        send_as(Method::PUT, &url, Who::Basic(&tok), "app").status
    };
    assert_eq!(put("out"), 201);
    // Limited to the rule's repositories (another, private, is not even
    // there for it).
    assert!(matches!(put("other"), 403 | 404));
    // Used once only: the same token, and another one with its jti
    // (issued at another second, say).
    for again in [first, iss.token(claims(json!({"jti": "one", "run": 2})))] {
        let (st, v) = exchange(&s, &again);
        assert_eq!(st, 403, "{v}");
        assert!(v.to_string().contains("exchanged already"), "{v}");
    }
    // What does not match is refused, and says what it was.
    let no_rule = "no trust rule matches";
    for (extra, why) in [
        (json!({"ref": "refs/heads/master", "jti": "2"}), no_rule),
        (json!({"repository": "org/other", "jti": "3"}), no_rule),
        (json!({"aud": "something-else", "jti": "4"}), no_rule),
        (
            json!({"exp": pkgpod_base_now() - 600, "jti": "5"}),
            "expired",
        ),
        (
            json!({"iss": "https://elsewhere.example.org", "jti": "6"}),
            "issuer",
        ),
    ] {
        let (st, v) = exchange(&s, &iss.token(claims(extra.clone())));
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
    let (st, v) = exchange(&s, &format!("{h}.{forged}.{sig}"));
    assert_eq!(st, 403);
    assert!(v.to_string().contains("signature"), "{v}");
    assert_eq!(exchange(&s, "not.a.jwt").0, 403);

    // The CLI in GitHub Actions: asks the runner for its token, logs in.
    let cfg = s.dir.path().join("ci-cfg");
    let (code, out) = ci_cli(&s, &cfg, Some(&issuer), &["login", "--oidc"]);
    assert_eq!(code, Some(0), "{out}");
    let said = "logged in as ci by trust rule release (for out;";
    assert!(out.contains(said), "{out}");
    // A CI run's files in one upload: one version, under one directory.
    let before = s.json(&["versions", "out"]).as_array().unwrap().len();
    let (a, b) = (cfg.join("ci.tar.gz"), cfg.join("SHA256SUMS"));
    std::fs::write(&a, "ci").unwrap();
    std::fs::write(&b, "sums").unwrap();
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    let upload = ["upload", "out", a, b, "-s", "path=ci/run-1/"];
    let (code, out) = ci_cli(&s, &cfg, None, &upload);
    assert_eq!(code, Some(0), "{out}");
    let v = s.json(&["versions", "out"]);
    assert_eq!(v.as_array().unwrap().len(), before + 1, "{v}");
    let private = get(&s.url("/out/ci/run-1/SHA256SUMS"), None).0;
    assert_eq!(private, 401, "private");
    let ls = cli_ok(&s, "ls out ci/run-1");
    assert!(
        ls.contains("ci.tar.gz") && ls.contains("SHA256SUMS"),
        "{ls}"
    );
    // Without the job's permission there is nothing to exchange.
    let (code, out) = ci_cli(&s, &cfg, None, &["login", "--oidc"]);
    assert_ne!(code, Some(0), "{out}");
    assert!(out.contains("id-token: write"), "{out}");

    // A removed rule trusts no one.
    cli_ok(&s, "trust delete release -y");
    assert_eq!(exchange(&s, &iss.token(claims(json!({"jti": "9"})))).0, 403);
    // Others see the rules for repositories they admin (none here) and
    // make none.
    let ci = As::User("ci", "ci-password");
    let (_, v, _) = call(&s, Method::GET, "/api/v1/trust", ci, Value::Null);
    assert_eq!(v, json!([]));
    let rule = json!({"name": "x", "claims": {"repository": "org/app"}, "repos": ["out"]});
    assert_eq!(call(&s, Method::POST, "/api/v1/trust", ci, rule).0, 403);
}

/// The words a token that writes only under storage's monthly/ and
/// status/ is refused in.
const TOKEN_PREFIX_SAID: &str = "this token may write only under storage:monthly/, storage:status/";

/// Files repositories storage (top.txt and other/b.img in it) and
/// other, a deb repository debs, and the admin's token that names
/// storage by the prefixes monthly/ and status/ and writes, and debs by
/// pool/. The server and the token.
fn token_prefix_server() -> (Server, String) {
    let s = Server::start();
    s.add_repo("storage files");
    s.add_repo("other files");
    s.add_repo("debs deb");
    s.upload_text("storage", "top.txt", "top");
    s.upload_text("storage", "other/b.img", "b");
    s.upload_text("other", "a.txt", "a");
    let tok = s.add_token("ci --repos storage:monthly/,storage:status/,debs:pool/ --write");
    (s, tok)
}

/// A token that names a files repository by path prefixes reads all of
/// it and writes only under them: a PUT, an upload of the API (a raw
/// body, a form) and of the CLI, and the link either asks for; elsewhere
/// (a name that only begins as a prefix does too) it is refused, 403 in
/// words that say where it may write, and nothing is written. A
/// repository it does not name is not there to it; one of another
/// format named by a prefix is read, never written.
#[test]
fn token_prefix_puts_and_uploads_only_under_its_prefixes() {
    let (s, tok) = token_prefix_server();
    let put = |path: &str| {
        let url = s.url(&format!("/storage/{path}"));
        let file = path.split('?').next().unwrap();
        put_with(&url, ("token", &tok), format!("put {file}"))
    };
    for path in ["monthly/acme/hello-1.0.0.img", "status/acme.json"] {
        let (st, body) = put(path);
        assert_eq!(st, 201, "{path}: {body}");
    }
    let before = s.json(&["versions", "storage"]).as_array().unwrap().len();
    for path in [
        "top.txt",
        "new.txt",
        "monthly2/x.img",
        "monthly",
        "other/b.img",
    ] {
        let (st, body) = put(path);
        assert_eq!(st, 403, "{path}: {body}");
        assert!(body.contains(TOKEN_PREFIX_SAID), "{path}: {body}");
    }
    // The link an upload asks for is a path it writes too.
    let (st, body) = put("monthly/acme/hello-1.0.1.img?link=latest");
    assert_eq!(st, 403, "{body}");
    assert!(body.contains("not at latest"), "{body}");
    let (st, body) = put("monthly/acme/hello-1.0.1.img?link=monthly/acme/latest");
    assert_eq!(st, 201, "{body}");
    let (st, body) = get(
        &s.url("/storage/monthly/acme/latest"),
        Some(("token", &tok)),
    );
    assert_eq!(
        (st, body.as_str()),
        (200, "put monthly/acme/hello-1.0.1.img")
    );

    // The API's upload: a raw body and a form.
    let api = |q: &str| format!("{}/api/v1/repos/storage/upload?{q}", s.api);
    let raw = |q: &str| send_as(Method::POST, &api(q), Who::Bearer(&tok), "raw");
    let r = raw("path=status/raw.txt");
    assert_eq!(r.status, 200, "{}", r.body);
    for q in [
        "filename=raw.txt",
        "path=top.txt",
        "path=monthly/a&link=top",
    ] {
        let r = raw(q);
        assert_eq!(r.status, 403, "{q}: {}", r.body);
        assert!(r.body.contains(TOKEN_PREFIX_SAID), "{q}: {}", r.body);
    }
    let form = |q: &str| {
        let (ct, body) = form_of("file", b"form");
        let r = reqwest::blocking::Client::new()
            .post(api(q))
            .bearer_auth(&tok)
            .header("content-type", ct)
            .body(body)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, body) = form("path=monthly/acme/");
    assert_eq!(st, 200, "{body}");
    for q in ["", "path=other/", "path=monthly/acme/&link=a"] {
        let (st, body) = form(q);
        assert_eq!(st, 403, "{q}: {body}");
        assert!(body.contains(TOKEN_PREFIX_SAID), "{q}: {body}");
    }

    // The CLI uploads with it, where the server lets it.
    let file = s.dir.path().join("hello-1.0.2.img");
    std::fs::write(&file, "cli").unwrap();
    let file = file.to_str().unwrap();
    let up = |path: &str| {
        let at = format!("path={path}");
        tokens_with(&s, &tok, &["upload", "storage", file, "-s", &at])
    };
    up("monthly/acme/").unwrap();
    let e = up("elsewhere/").unwrap_err();
    assert!(e.contains(TOKEN_PREFIX_SAID), "{e}");

    // What was written: under the prefixes alone.
    let after = s.json(&["versions", "storage"]).as_array().unwrap().len();
    assert_eq!(after, before + 4);
    let (st, body) = get(&s.url("/storage/top.txt"), Some(("token", &tok)));
    assert_eq!((st, body.as_str()), (200, "top"));
    for path in [
        "new.txt",
        "monthly2/x.img",
        "latest",
        "elsewhere/hello-1.0.2.img",
    ] {
        assert_eq!(
            get(&s.url(&format!("/storage/{path}")), None).0,
            401,
            "{path}"
        );
        let (st, _) = get(&s.url(&format!("/storage/{path}")), Some(("token", &tok)));
        assert_eq!(st, 404, "{path}");
    }
    let (st, body) = get(
        &s.url("/storage/monthly/acme/hello-1.0.2.img"),
        Some(("token", &tok)),
    );
    assert_eq!((st, body.as_str()), (200, "cli"));
    // Not named: not there. Another format's prefix: read, not written.
    assert_eq!(get(&s.url("/other/a.txt"), Some(("token", &tok))).0, 404);
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/debs",
        As::Token(&tok),
        Value::Null,
    );
    assert_eq!((st, &v["role"]), (200, &json!("read")), "{v}");
    assert!(v.get("writes_under").is_none(), "{v}");
    let r = send_as(
        Method::POST,
        &format!("{}/api/v1/repos/debs/upload?filename=pool/x.deb", s.api),
        Who::Bearer(&tok),
        "x",
    );
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(!r.body.contains("this token may write only"), "{}", r.body);
}

/// A token that writes only under some paths changes by an operation, a
/// removal or a plan only paths under them (both ends of a move, a
/// link's path), whoever made the plan; a change that is not of paths
/// (a rollback, a label) it makes none of.
#[test]
fn token_prefix_operations_and_removals_change_only_paths_under_them() {
    let (s, tok) = token_prefix_server();
    s.upload_text("storage", "monthly/acme/a.img", "a");
    let with = |args: &[&str]| tokens_with(&s, &tok, args);
    with(&[
        "op",
        "storage",
        "move",
        "from=monthly/acme/a.img",
        "to=monthly/acme/a-1.img",
        "-y",
    ])
    .unwrap();
    for args in [
        [
            "op",
            "storage",
            "move",
            "from=monthly/acme/a-1.img",
            "to=a-1.img",
            "-y",
        ],
        [
            "op",
            "storage",
            "move",
            "from=other/b.img",
            "to=monthly/b.img",
            "-y",
        ],
        [
            "op",
            "storage",
            "move",
            "from=other",
            "to=monthly/other",
            "-y",
        ],
        [
            "op",
            "storage",
            "link",
            "path=latest",
            "to=monthly/acme/a-1.img",
            "-y",
        ],
    ] {
        let e = with(&args).unwrap_err();
        assert!(e.contains(TOKEN_PREFIX_SAID), "{args:?}: {e}");
    }
    with(&[
        "op",
        "storage",
        "link",
        "path=monthly/latest",
        "to=other/b.img",
        "-y",
    ])
    .unwrap();
    let e = with(&["rm", "storage", "other/b.img", "-y"]).unwrap_err();
    assert!(e.contains(TOKEN_PREFIX_SAID), "{e}");
    with(&["rm", "storage", "monthly/latest", "-y"]).unwrap();
    // Not a change of paths: refused, saying what it may do.
    for args in [
        &["rollback", "storage", "1", "-y"][..],
        &["label", "set", "storage", "x", "--note", "n"],
    ] {
        let e = with(args).unwrap_err();
        assert!(
            e.contains(&format!(
                "{TOKEN_PREFIX_SAID}: by uploads, operations and removals"
            )),
            "{args:?}: {e}"
        );
    }
    // A plan its user made elsewhere, applied with it: checked as made.
    let admin = admin_token_of(&s, "admin", &admin_password(&s));
    let plan = |paths: Value| {
        let (st, v, _) = call(
            &s,
            Method::POST,
            "/api/v1/repos/storage/remove",
            As::Token(&admin),
            json!({ "paths": paths }),
        );
        assert_eq!(st, 200, "{v}");
        v["plan"].as_str().unwrap().to_string()
    };
    let apply = |id: &str| {
        let path = format!("/api/v1/plans/{id}/apply");
        call(&s, Method::POST, &path, As::Token(&tok), Value::Null)
    };
    let (st, v, _) = apply(&plan(json!(["other/b.img"])));
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains(TOKEN_PREFIX_SAID),
        "{v}"
    );
    let (st, v, _) = apply(&plan(json!(["monthly/acme/a-1.img"])));
    assert_eq!(st, 200, "{v}");
    // What is left: all but under monthly/ as it was.
    let tree = cli_ok(&s, "ls storage");
    assert!(tree.contains("top.txt") && tree.contains("other"), "{tree}");
    let (st, body) = get(&s.url("/storage/other/b.img"), Some(("token", &tok)));
    assert_eq!((st, body.as_str()), (200, "b"));
    assert_eq!(
        get(
            &s.url("/storage/monthly/acme/a-1.img"),
            Some(("token", &tok))
        )
        .0,
        404
    );
}

/// A token that writes only under some paths folds dated files there
/// (fold-dates of its directory), and is refused one whose changes
/// reach elsewhere (another directory, the whole tree); a file's
/// version it deletes nowhere (lane d, P10b: its repository's admins
/// who may destroy do).
#[test]
fn token_prefix_fold_dates_and_version_deletes_only_under_its_prefixes() {
    let (s, tok) = token_prefix_server();
    cli_ok(&s, "repo set storage file_history=monthly/=0,other/=0");
    for dir in ["monthly/acme", "other"] {
        for m in ["20261101", "20261201"] {
            s.upload_text("storage", &format!("{dir}/hello-{m}.img"), m);
        }
    }
    let with = |args: &[&str]| tokens_with(&s, &tok, args);
    for args in [
        &["op", "storage", "fold-dates", "path=other", "-y"][..],
        &["op", "storage", "fold-dates", "-y"],
    ] {
        let e = with(args).unwrap_err();
        assert!(e.contains(TOKEN_PREFIX_SAID), "{args:?}: {e}");
    }
    with(&["op", "storage", "fold-dates", "path=monthly", "-y"]).unwrap();
    let (st, body) = get(
        &s.url("/storage/monthly/acme/hello.img"),
        Some(("token", &tok)),
    );
    assert_eq!((st, body.as_str()), (200, "20261201"));
    // The rest as it was, folded by the admin.
    let (st, _) = get(&s.url("/storage/other/hello.img"), Some(("token", &tok)));
    assert_eq!(st, 404);
    cli_ok(&s, "op storage fold-dates path=other -y");

    // A version: not under its prefixes either; the admin deletes it.
    for p in ["monthly/acme/hello.img", "other/hello.img"] {
        let e = with(&["history", "rm", "storage", p, "1", "-y"]).unwrap_err();
        assert!(e.contains(TOKEN_PREFIX_SAID), "{p}: {e}");
    }
    cli_ok(&s, "history rm storage monthly/acme/hello.img 1 -y");
    let n = |p: &str| {
        s.json(&["history", "list", "storage", p])["versions"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!((n("monthly/acme/hello.img"), n("other/hello.img")), (1, 2));
}

/// A token's prefix entries are kept as `repo:prefix/` (blanks and
/// slashes evened out) and refused where they name no path or no
/// repository the user may read; such a token makes tokens of its
/// entries or narrower ones only, and the repository says where it
/// writes. Its user's role still caps it: a reader's writes nowhere.
/// Named whole as well, the repository is written anywhere.
#[test]
fn token_prefix_entries_are_kept_and_narrowed_only() {
    let (s, tok) = token_prefix_server();
    s.add_user("dev", &[("storage", "read")]);
    let make = |who: As, repos: Value| {
        let body = json!({"name": "t", "repos": repos, "role": "write"});
        call(&s, Method::POST, "/api/v1/tokens", who, body)
    };
    let admin = admin_token_of(&s, "admin", &admin_password(&s));
    let (st, v, _) = make(
        As::Token(&admin),
        json!([" storage:/monthly ", "storage:status/"]),
    );
    assert_eq!(st, 201, "{v}");
    assert_eq!(
        v["info"]["repos"],
        json!(["storage:monthly/", "storage:status/"])
    );
    for (repos, want) in [
        (json!(["storage:"]), 400),
        (json!(["storage:a/../b"]), 400),
        (json!([""]), 400),
        (json!(["nope:monthly/"]), 404),
    ] {
        let (st, v, _) = make(As::Token(&admin), repos.clone());
        assert_eq!(st, want, "{repos}: {v}");
    }
    // Made by such a token: its entries or narrower ones.
    for (repos, want) in [
        (json!(["storage:monthly/acme/"]), 201),
        (json!(["storage:status/", "debs:pool/"]), 201),
        (json!(["storage"]), 403),
        (json!(["storage:other/"]), 403),
        (json!(["other"]), 403),
        (json!([]), 403),
    ] {
        let (st, v, _) = make(As::Token(&tok), repos.clone());
        assert_eq!(st, want, "{repos}: {v}");
    }
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/storage",
        As::Token(&tok),
        Value::Null,
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["role"], "read");
    assert_eq!(v["writes_under"], json!(["monthly/", "status/"]));
    // Its user only reads: it writes nowhere, and is told so as a reader.
    let (_, v, _) = make(As::User("dev", "dev-password"), json!(["storage:monthly/"]));
    let dev = v["token"].as_str().unwrap().to_string();
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/storage",
        As::Token(&dev),
        Value::Null,
    );
    assert!(v.get("writes_under").is_none(), "{v}");
    let (st, body) = put_with(&s.url("/storage/monthly/x.img"), ("token", &dev), "x");
    assert_eq!(st, 403, "{body}");
    assert!(!body.contains("this token may write only"), "{body}");
    // Whole and by a prefix: whole.
    let both = s.add_token("both --repos storage,storage:monthly/ --write");
    let (st, body) = put_with(&s.url("/storage/anywhere.txt"), ("token", &both), "x");
    assert_eq!(st, 201, "{body}");
    let listed = s.json(&["token", "list"]);
    let ci = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "ci")
        .unwrap();
    assert_eq!(
        ci["repos"],
        json!(["storage:monthly/", "storage:status/", "debs:pool/"])
    );
}

/// `pkgpod admin token <args>` on `s`'s data: the token it prints (its
/// stdout, one line) and what it says on stderr, or why it failed.
fn admin_token(s: &Server, args: &[&str]) -> Result<(String, String), String> {
    let o = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .arg("admin")
        .arg("-c")
        .arg(s.dir.path().join("pkgpod.toml"))
        .arg("token")
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    if !o.status.success() {
        return Err(err);
    }
    Ok((String::from_utf8(o.stdout).unwrap(), err))
}

/// On the server's host, the server stopped or running, `pkgpod admin
/// token` makes a token for a user there is, printed alone on stdout:
/// of role admin with --admin, a server admin's (it acts as one), and
/// otherwise one that writes at most, as its user may; its audit row's
/// actor is `host`. No user, a user who is no server admin with
/// --admin, a repository not there and days out of range are refused,
/// and no data directory is made where there is none.
#[test]
fn admin_token_makes_a_user_s_token_on_the_host() {
    let mut s = Server::start();
    s.add_repo("storage files");
    s.add_user("dev", &[("storage", "write")]);
    // The server stopped, as after an import, before anyone logs in.
    let _ = s.child.kill();
    let _ = s.child.wait();
    let (out, said) = admin_token(&s, &["--user", "admin", "--admin"]).unwrap();
    let root = out.trim_end_matches('\n');
    assert!(!root.contains('\n') && root.starts_with("pkgpod_"), "{out}");
    assert_eq!(root.len(), "pkgpod_".len() + 36, "{out}");
    assert!(
        said.contains("role admin") && said.contains("shown once"),
        "{said}"
    );
    s.restart();
    let get = |path: &str, tok: &str| call(&s, Method::GET, path, As::Token(tok), Value::Null);
    assert_eq!(get("/api/v1/users", root).0, 200);
    assert_eq!(get("/api/v1/status", root).1["admin"], true);
    let (_, rows, _) = get("/api/v1/audit?limit=500", root);
    let made = rows["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["action"] == "token create" && r["target"] == "admin")
        .unwrap();
    assert_eq!(
        (&made["actor"], &made["detail"]),
        (&json!("host"), &json!("host"))
    );

    // The server running: a user's own, writing at most, limited as asked.
    let args = [
        "--user",
        "dev",
        "--repos",
        "storage:monthly/",
        "--expires",
        "1",
        "--name",
        "images",
    ];
    let (out, _) = admin_token(&s, &args).unwrap();
    let dev = out.trim();
    assert_eq!(get("/api/v1/users", dev).0, 403);
    let at = |path: &str| s.url(&format!("/storage/{path}"));
    assert_eq!(put_with(&at("monthly/a.img"), ("token", dev), "a").0, 201);
    assert_eq!(put_with(&at("top.img"), ("token", dev), "t").0, 403);
    let all = s.json(&["token", "list", "--all"]);
    let t = all
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "images")
        .unwrap();
    assert_eq!((&t["user"], &t["role"]), (&json!("dev"), &json!("write")));
    assert_eq!(t["repos"], json!(["storage:monthly/"]));
    let left = t["expires"].as_i64().unwrap() - pkgpod_base_now();
    assert!((86000..=86400).contains(&left), "{left}");
    let (out, _) = admin_token(&s, &["--user", "dev"]).unwrap();
    assert_eq!(put_with(&at("top.img"), ("token", out.trim()), "t").0, 201);

    for (args, why) in [
        (&["--user", "nobody"][..], "no user nobody"),
        (&["--user", "dev", "--admin"], "dev is no server admin"),
        (&["--user", "dev", "--repos", "nope"], "no repository nope"),
        (
            &["--user", "dev", "--expires", "0"],
            "expires_days 0: 1 to 36500",
        ),
        (
            &["--user", "dev", "--repos", "storage:"],
            "a path prefix after ':'",
        ),
    ] {
        let e = admin_token(&s, args).unwrap_err();
        assert!(e.contains(why), "{args:?}: {e}");
    }
    // No data: nothing made, the user told.
    let cfg = s.dir.path().join("empty.toml");
    let empty = s.dir.path().join("empty");
    std::fs::write(&cfg, format!("data_dir = \"{}\"\n", empty.display())).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .args(["admin", "-c"])
        .arg(&cfg)
        .args(["token", "--user", "admin"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no pkgpod data in"));
    assert!(!empty.exists());
}

/// Lane s (P10c): `pkgpod admin token --destroy`, with --admin only,
/// makes a token that may do what cannot be undone, as its user may:
/// for a day unless --expires says otherwise, its audit row's actor
/// `host`. With --repos it may only there: another repository's
/// destroy and the server's own (a user's delete) are refused. One made
/// without it is refused before any loss is told.
#[test]
fn admin_token_may_destroy_when_asked() {
    let s = Server::start();
    crate::formats::repo(&s, "storage --format files -s file_history=monthly/=3");
    crate::formats::repo(&s, "other --format files -s file_history=monthly/=3");
    for repo in ["storage", "other"] {
        for body in ["one", "two", "three"] {
            upload_text(&s, repo, "monthly/hello.img", body);
        }
    }
    s.add_user("dev", &[]);
    let e = admin_token(&s, &["--user", "admin", "--destroy"]).unwrap_err();
    assert!(e.contains("--destroy goes with --admin"), "{e}");

    let now = pkgpod_base_now();
    let (out, said) = admin_token(&s, &["--user", "admin", "--admin", "--destroy"]).unwrap();
    let all = out.trim().to_string();
    assert!(
        said.contains("may destroy") && said.contains("until"),
        "{said}"
    );
    let (out, _) = admin_token(
        &s,
        &[
            "--user",
            "admin",
            "--admin",
            "--destroy",
            "--repos",
            "storage",
            "--expires",
            "3",
            "--name",
            "rm",
        ],
    )
    .unwrap();
    let rm = out.trim().to_string();
    let (out, _) = admin_token(&s, &["--user", "admin", "--admin", "--name", "plain"]).unwrap();
    let plain = out.trim().to_string();
    let list = s.json(&["token", "list", "--all"]);
    let of = |name: &str| {
        let t = list.as_array().unwrap().iter().find(|t| t["name"] == name);
        t.unwrap().clone()
    };
    let (host, rm_t) = (of("host"), of("rm"));
    assert_eq!(
        (&host["destroy"], &rm_t["destroy"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(of("plain")["destroy"], false);
    let ends = |t: &Value| t["expires"].as_i64().unwrap() - now;
    assert!((86_000..=86_500).contains(&ends(&host)), "{host}");
    assert!(
        (3 * 86_400 - 400..=3 * 86_400 + 100).contains(&ends(&rm_t)),
        "{rm_t}"
    );
    let (_, rows, _) = call(
        &s,
        Method::GET,
        "/api/v1/audit?limit=500",
        As::Token(&all),
        Value::Null,
    );
    let made: Vec<(&Value, &Value)> = rows["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["action"] == "token create" && r["target"] == "admin")
        .map(|r| (&r["actor"], &r["detail"]))
        .collect();
    assert!(
        made.contains(&(&json!("host"), &json!("host (destroy)"))),
        "{made:?}"
    );

    // Limited to storage: there, asked then done; elsewhere refused,
    // nothing told of what would go.
    let del = |repo: &str, v: u32| {
        format!("/api/v1/repos/{repo}/history?path=monthly/hello.img&version={v}")
    };
    let (st, v, _) = call_confirmed(
        &s,
        Method::DELETE,
        &del("storage", 1),
        As::Token(&rm),
        Value::Null,
    );
    assert_eq!((st, &v["deleted"]["seq"]), (200, &json!(1)), "{v}");
    let (st, v, _) = call(
        &s,
        Method::DELETE,
        &del("other", 1),
        As::Token(&rm),
        Value::Null,
    );
    assert!(
        matches!(st, 403 | 404) && v.get("loss").is_none(),
        "{st} {v}"
    );
    let (st, v, _) = call(
        &s,
        Method::DELETE,
        "/api/v1/users/dev",
        As::Token(&rm),
        Value::Null,
    );
    assert!(st == 403 && v.get("loss").is_none(), "{st} {v}");
    // Made without --destroy: refused before any loss.
    let (st, v, _) = call(
        &s,
        Method::DELETE,
        &del("storage", 2),
        As::Token(&plain),
        Value::Null,
    );
    assert_eq!((st, &v["code"]), (403, &json!("destroy_required")), "{v}");
    assert!(v.get("loss").is_none(), "{v}");
    // Of every repository and the server's own: both.
    let (st, v, _) = call_confirmed(
        &s,
        Method::DELETE,
        &del("other", 1),
        As::Token(&all),
        Value::Null,
    );
    assert_eq!(st, 200, "{v}");
    let (st, v, _) = call_confirmed(
        &s,
        Method::DELETE,
        "/api/v1/users/dev",
        As::Token(&all),
        Value::Null,
    );
    assert_eq!(st, 204, "{v}");
}

/// Lane s (P10c): a delete of the last server admin is refused before
/// anything is asked (no confirm id is given for it); a user's delete
/// names its linked accounts, its console sessions and the
/// repositories it leaves with no admin, besides its grants, tokens
/// and teams.
#[test]
fn a_user_delete_names_all_it_takes_and_spares_the_last_admin() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let (st, v, _) = call(
        &s,
        Method::DELETE,
        "/api/v1/users/admin",
        admin,
        Value::Null,
    );
    assert_eq!(st, 400, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("the last admin"),
        "{v}"
    );
    assert!(v.get("confirm").is_none() && v.get("loss").is_none(), "{v}");

    s.add_repo("acme files");
    s.add_repo("debs files");
    s.add_user("bob", &[("acme", "admin"), ("debs", "admin")]);
    s.add_user("carol", &[("debs", "admin")]);
    let _bob = ConsoleUser::login(&s, "bob", "bob-password");
    sql(
        &s,
        "INSERT INTO idps (name, kind, config, created) VALUES ('corp', 'oidc', '{}', 0);
         INSERT INTO identities (user, idp, subject, username, created)
         SELECT u.id, i.id, 'sub-1', 'bob', 0 FROM users u, idps i
         WHERE u.name = 'bob' AND i.name = 'corp'",
    );
    let (st, v, _) = call(&s, Method::DELETE, "/api/v1/users/bob", admin, Value::Null);
    assert!(confirm_id(st, &v).is_some(), "{st} {v}");
    let said = v["error"].as_str().unwrap();
    assert!(
        said.contains("1 linked account and 1 console session")
            && said.contains("It leaves acme with no admin."),
        "{said}"
    );
    let names = v["loss"]["names"].to_string();
    for n in [
        "admin on acme",
        "linked account at corp (bob)",
        "1 console session",
        "acme left with no admin",
    ] {
        assert!(names.contains(n), "{n}: {names}");
    }
    assert!(!names.contains("debs left"), "{names}");
    let (st, v, _) = call_confirmed(&s, Method::DELETE, "/api/v1/users/bob", admin, Value::Null);
    assert_eq!(st, 204, "{v}");
}
