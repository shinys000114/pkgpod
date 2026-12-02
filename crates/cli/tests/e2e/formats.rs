// SPDX-License-Identifier: AGPL-3.0-only

//! What the format modules share: fixtures (repositories, tokens,
//! uploads, archives, a TLS listener, a client's output), and the checks
//! that are one table over formats.

use std::path::Path;
use std::process::{Command, Output};

use pkgpod_deb::testutil::have;
use reqwest::blocking::Body;

use crate::common::*;

/// Creates a repository: `spec` is what `pkgpod repo create` takes, split
/// at spaces ("pp -f pypi -k proxy -s visibility=public").
#[track_caller]
pub(crate) fn repo(s: &Server, spec: &str) {
    let mut args = vec!["repo", "create"];
    args.extend(spec.split_whitespace());
    s.cli(&args).unwrap();
}

/// [`repo`] of each of `specs`.
#[track_caller]
pub(crate) fn repos(s: &Server, specs: &[&str]) {
    for spec in specs {
        repo(s, spec);
    }
}

/// A user `name`, whose password is `<name>-password`.
#[track_caller]
pub(crate) fn user(s: &Server, name: &str) {
    let password = format!("{name}-password");
    s.cli_in(&["user", "add", name, "--password-stdin"], &password)
        .unwrap();
}

/// A token `name` for `repos` (comma-separated), which may write there
/// when `write`.
#[track_caller]
pub(crate) fn token(s: &Server, name: &str, repos: &str, write: bool) -> String {
    let mut args = vec!["token", "create", name, "--repos", repos];
    if write {
        args.push("--write");
    }
    s.cli(&args).unwrap().trim().to_string()
}

/// [`repo`], and a token "ci" that may write to it.
#[track_caller]
pub(crate) fn repo_token(s: &Server, spec: &str) -> String {
    repo(s, spec);
    token(s, "ci", spec.split_whitespace().next().unwrap(), true)
}

/// Whether a command succeeded, and what it said (stdout, then stderr).
pub(crate) fn outcome(o: Output) -> (bool, String) {
    let out = String::from_utf8_lossy(&o.stdout);
    let err = String::from_utf8_lossy(&o.stderr);
    (o.status.success(), format!("{out}{err}"))
}

/// `PUT path` at the serving listener with `body`, the token as Basic
/// credentials (user "token"): the status and the text.
pub(crate) fn put_as(s: &Server, path: &str, tok: &str, body: impl Into<Body>) -> (u16, String) {
    let r = reqwest::blocking::Client::new().put(s.url(path));
    let r = r.basic_auth("token", Some(tok)).body(body).send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// `GET path` at the serving listener, the token as Basic credentials:
/// the status and the text.
pub(crate) fn get_as(s: &Server, path: &str, tok: &str) -> (u16, String) {
    get(&s.url(path), Some(("token", tok)))
}

/// `url` (http) with the token as its credentials (user "token").
pub(crate) fn with_token(url: &str, tok: &str) -> String {
    url.replacen("http://", &format!("http://token:{tok}@"), 1)
}

/// The signing key "main", made by the server.
#[track_caller]
pub(crate) fn main_key(s: &Server) {
    let who = "pkgpod e2e <e2e@example.invalid>";
    s.cli(&["key", "generate", "main", who]).unwrap();
}

/// A listener "tls" of `s` on a port of its own, with a certificate for
/// `name` (an IP address or a DNS name) that openssl makes, `dir`/ca.pem
/// (its key `dir`/key.pem): the port.
#[track_caller]
pub(crate) fn tls_listener(s: &mut Server, dir: &Path, name: &str) -> u16 {
    let (cert, key) = (dir.join("ca.pem"), dir.join("key.pem"));
    let kind = if name.parse::<std::net::IpAddr>().is_ok() {
        "IP"
    } else {
        "DNS"
    };
    let mut c = Command::new("openssl");
    c.args([
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    ])
    .args(["-subj", &format!("/CN={name}")])
    .args(["-addext", &format!("subjectAltName={kind}:{name}")])
    .arg("-keyout")
    .arg(&key)
    .arg("-out")
    .arg(&cert);
    let (ok, out) = outcome(c.output().unwrap());
    assert!(ok, "{out}");
    let port = free_port();
    let at = format!("127.0.0.1:{port}");
    let (cert, key) = (cert.to_str().unwrap(), key.to_str().unwrap());
    s.cli(&["listener", "set", "tls", &at, "--cert", cert, "--key", key])
        .unwrap();
    s.wait_listening(port, Some("tls"));
    port
}

/// A console page as a new admin, "viewer", sees it.
pub(crate) fn console_page(s: &Server, path: &str) -> String {
    let (c, sid, _) = console_session(s, "viewer", "viewer-password");
    let r = c.get(format!("{}{path}", s.api));
    let r = r.header("cookie", format!("pkgpod_session={sid}"));
    r.send().unwrap().text().unwrap()
}

/// Writes `files` (a path under `dir`, its text), making directories.
pub(crate) fn write_files(dir: &Path, files: &[(&str, &str)]) {
    for (path, text) in files {
        let p = dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
}

/// `tar czf` of `items` in `dir`, kept as `dir`.tgz: its bytes.
#[track_caller]
pub(crate) fn tar_gz(dir: &Path, items: &[&str]) -> Vec<u8> {
    archive(dir, "tgz", Command::new("tar").arg("czf"), items)
}

/// `zip -qr` of `items` in `dir`, kept as `dir`.zip: its bytes.
#[track_caller]
pub(crate) fn zip_of(dir: &Path, items: &[&str]) -> Vec<u8> {
    archive(dir, "zip", Command::new("zip").arg("-qr"), items)
}

#[track_caller]
fn archive(dir: &Path, ext: &str, c: &mut Command, items: &[&str]) -> Vec<u8> {
    // Next to it, by its whole name: a version's dots are no extension.
    let out = std::path::PathBuf::from(format!("{}.{ext}", dir.display()));
    let (ok, said) = outcome(c.arg(&out).args(items).current_dir(dir).output().unwrap());
    assert!(ok, "{said}");
    std::fs::read(out).unwrap()
}

/// What a client reads to find packages is made for each request: an
/// ETag of what is sent, a 304 to an If-None-Match that names it, asked
/// for again each time ([`index_etag_wrongs`] says exactly). composer's
/// packages.json and a package's p2 document; pub's package document;
/// what ChartMuseum's API reads (the charts, a chart's versions, one
/// version); go's version list, a version's `.info` and `@latest`.
#[test]
fn index_documents_revalidate_by_their_etag() {
    let s = Server::start();
    let all = [
        "php -f composer",
        "dart -f pub",
        "hc -f helm",
        "gomods -f go",
    ];
    for spec in all {
        repo(&s, &format!("{spec} -s visibility=public"));
    }
    let tok = token(&s, "ci", "php,dart,hc,gomods", true);
    let work = s.dir.path().join("etag");
    let json = "application/json";
    let mut rows = Vec::new();
    if have("zip") {
        let zip = crate::composer::hello_zip(&work.join("php"), &[crate::composer::HELLO]);
        assert_eq!(put_as(&s, "/php/upload?version=1.0.0", &tok, zip).0, 201);
        rows.extend([
            ("/php/packages.json", json),
            ("/php/p2/acme/hello.json", json),
        ]);
    }
    if have("tar") {
        let archive = crate::dart::pub_archive(&work.join("dart"), "1.0.0", 0);
        let q = crate::dart::pub_publish(&s, "dart", &tok, &archive);
        assert!(q.starts_with("message=Successfully"), "{q}");
        rows.push(("/dart/api/packages/hello_pk", "application/vnd.pub.v2+json"));
        let chart = crate::helm::chart(&work.join("hc"), "0.1.0", "one");
        let (st, out) = crate::helm::post_chart(&s, "hc", &tok, "", "application/gzip", chart);
        assert_eq!(st, 201, "{out}");
        rows.extend(
            [
                "/hc/api/charts",
                "/hc/api/charts/web",
                "/hc/api/charts/web/0.1.0",
            ]
            .map(|p| (p, json)),
        );
    }
    if have("git") {
        for v in ["v1.0.0", "v1.1.0"] {
            let zip = crate::go::go_module_zip(&work.join("go"), "example.com/hello", v, v);
            assert_eq!(put_as(&s, "/gomods/upload", &tok, zip).0, 201, "{v}");
        }
        rows.extend([
            (
                "/gomods/example.com/hello/@v/list",
                "text/plain; charset=utf-8",
            ),
            ("/gomods/example.com/hello/@v/v1.0.0.info", json),
            ("/gomods/example.com/hello/@latest", json),
        ]);
    }
    let c = reqwest::blocking::Client::new();
    let mut wrong = Vec::new();
    for (path, ct) in rows {
        wrong.extend(index_etag_wrongs(&c, &s.url(path), ct));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A tree that cannot be read (its objects gone, and none kept in
/// memory) answers 500 where a format reads it, not a repository without
/// packages or a package not there: composer's packages.json and p2
/// document, pub's package document, ChartMuseum's charts and a chart's
/// versions, a terraform module's versions and download, and a
/// provider's versions. It says "internal error", not what failed.
#[test]
fn unreadable_tree_error_bodies_name_no_path() {
    let mut s = Server::start();
    repos(
        &s,
        &[
            "php -f composer",
            "dart -f pub",
            "hc -f helm",
            "tf -f terraform",
        ],
    );
    let tok = token(&s, "ci", "php,dart,hc,tf", true);
    let work = s.dir.path().join("broken");
    // (path, the token as a bearer's (pub) or as Basic credentials,
    // the status before)
    let mut rows = Vec::new();
    if have("zip") {
        let zip = crate::composer::hello_zip(&work.join("php"), &[crate::composer::HELLO]);
        assert_eq!(put_as(&s, "/php/upload?version=1.0.0", &tok, zip).0, 201);
        rows.extend([
            ("/php/packages.json", false, Some(200)),
            ("/php/p2/acme/hello.json", false, Some(200)),
        ]);
    }
    if have("tar") {
        let archive = crate::dart::pub_archive(&work.join("dart"), "1.0.0", 0);
        let q = crate::dart::pub_publish(&s, "dart", &tok, &archive);
        assert!(q.starts_with("message=Successfully"), "{q}");
        rows.push(("/dart/api/packages/hello_pk", true, Some(200)));
        let chart = crate::helm::chart(&work.join("hc"), "0.1.0", "one");
        let (st, out) = crate::helm::post_chart(&s, "hc", &tok, "", "application/gzip", chart);
        assert_eq!(st, 201, "{out}");
        rows.extend([
            ("/hc/api/charts", false, Some(200)),
            ("/hc/api/charts/web", false, Some(200)),
        ]);
        let module = crate::terraform::tf_module(&work.join("tf"), 0);
        let q = "namespace=team&name=greeting&system=null&version=1.0.0";
        assert_eq!(put_as(&s, &format!("/tf/upload?{q}"), &tok, module).0, 201);
        rows.extend([
            (
                "/tf/v1/modules/team/greeting/null/versions",
                false,
                Some(200),
            ),
            (
                "/tf/v1/modules/team/greeting/null/1.0.0/download",
                false,
                None,
            ),
            ("/tf/v1/providers/team/hello/versions", false, Some(404)),
        ]);
    }
    let answer = |s: &Server, path: &str, bearer: bool| {
        let r = reqwest::blocking::Client::new().get(s.url(path));
        let r = if bearer {
            r.bearer_auth(&tok)
        } else {
            r.basic_auth("token", Some(&tok))
        };
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for (path, bearer, before) in &rows {
        if let Some(want) = before {
            assert_eq!(answer(&s, path, *bearer).0, *want, "{path} before");
        }
    }
    // Its tree objects gone, and none kept in memory.
    sql(&s, "DELETE FROM objects");
    s.restart();
    for (path, bearer, _) in rows {
        let (st, body) = answer(&s, path, bearer);
        assert_eq!(st, 500, "{path}");
        let fixed = body.contains("internal error") && !body.contains("tree object");
        assert!(fixed, "{path}: {body}");
    }
}

/// What a command said, which must have succeeded.
#[track_caller]
pub(crate) fn succeeded((ok, out): (bool, String)) -> String {
    assert!(ok, "{out}");
    out
}

/// What a request was answered, whose status must be `want`.
#[track_caller]
pub(crate) fn answered(want: u16, (st, out): (u16, String)) -> String {
    assert_eq!(st, want, "{out}");
    out
}
