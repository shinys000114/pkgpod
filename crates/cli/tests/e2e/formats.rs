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
/// at spaces ("pp --format pypi -k proxy -s visibility=public").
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
    s.cli_in(&["user", "create", name, "--password-stdin"], &password)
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
        "php --format composer",
        "dart --format pub",
        "hc --format helm",
        "gomods --format go",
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
            "php --format composer",
            "dart --format pub",
            "hc --format helm",
            "tf --format terraform",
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

/// A key rotated to another gives rpm, arch and terraform clients both
/// keys for its days. rpm's and arch's `key.asc` holds both while what
/// they sign stays signed by the old key alone (their clients refuse a
/// signature by a key they do not hold), so a client that imports it
/// then takes the next key's signatures after; terraform's sums are
/// signed by both and its download answer lists both, the client
/// checking them with the one it finds. When the days are over (the
/// server started again then) the next key signs alone everywhere. A
/// terraform label's version made before lists the key that signed its
/// sums, whatever signs now, the old key deleted since too.
#[test]
fn key_rotation_gives_rpm_arch_and_terraform_both_keys() {
    if !have("gpg") || !have("gpgv") || !have("tar") || !have("zip") {
        return;
    }
    let mut s = Server::start();
    main_key(&s);
    let next = "pkgpod e2e next <next@example.invalid>";
    s.cli(&["key", "generate", "next", next]).unwrap();
    repos(
        &s,
        &[
            "rpms --format rpm -s visibility=public",
            "archrepo --format arch -s visibility=public",
            "tf --format terraform -s visibility=public",
        ],
    );
    let tok = token(&s, "ci", "rpms,archrepo,tf", true);
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/rpm/tests/fixtures");
    let rpm = std::fs::read(fixtures.join("hello-rpm-1.0-1.noarch.rpm")).unwrap();
    answered(201, put_as(&s, "/rpms/upload?group=el", &tok, rpm));
    let work = s.dir.path().join("keywork");
    let pkg = work.join("hello-1.0-1");
    write_files(
        &pkg,
        &[
            (
                ".PKGINFO",
                "pkgname = hello\npkgbase = hello\npkgver = 1.0-1\npkgdesc = test\n\
                 builddate = 1700000000\npackager = t\nsize = 30\narch = any\nlicense = MIT\n",
            ),
            ("usr/bin/hello", "#!/bin/sh\necho hello\n"),
        ],
    );
    let arch = tar_gz(&pkg, &[".PKGINFO", "usr"]);
    answered(
        201,
        put_as(&s, "/archrepo/upload?repository=pk", &tok, arch),
    );
    let prov = work.join("prov");
    write_files(&prov, &[("terraform-provider-hello_v1.0.0", "hello\n")]);
    let zip = zip_of(&prov, &["terraform-provider-hello_v1.0.0"]);
    let up = "/tf/upload/terraform-provider-hello_1.0.0_linux_amd64.zip?namespace=team";
    answered(201, put_as(&s, up, &tok, zip));
    s.cli(&["label", "set", "tf", "before"]).unwrap();
    let keys = s.json(&["key", "list"]);
    let fpr = |n: &str| {
        let k = keys.as_array().unwrap().iter().find(|k| k["name"] == n);
        k.unwrap()["fingerprint"].as_str().unwrap().to_string()
    };
    let (old, new) = (fpr("main"), fpr("next"));
    // Each key alone, binary, for gpgv.
    let home = tempfile::Builder::new().prefix("gpgh").tempdir_in("/tmp");
    let home = home.unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(home.path(), mode).unwrap();
    let gpg = |args: &[&str], input: &Path| {
        let o = Command::new("gpg")
            .arg("--homedir")
            .arg(home.path())
            .args(["--batch", "--yes"])
            .args(args)
            .arg(input)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let ring = |n: &str| {
        let asc = work.join(format!("{n}.asc"));
        std::fs::write(&asc, s.cli(&["key", "public", n]).unwrap()).unwrap();
        let ring = work.join(format!("{n}.gpg"));
        gpg(&["--dearmor", "-o", ring.to_str().unwrap()], &asc);
        ring
    };
    let rings = [ring("main"), ring("next")];
    let bytes = |url: &str| {
        let r = reqwest::blocking::get(url).unwrap();
        assert_eq!(r.status().as_u16(), 200, "{url}");
        r.bytes().unwrap().to_vec()
    };
    // The serving listener's address, the same after a restart.
    let at = s.url("");
    let url = |p: &str| format!("{at}{p}");
    let saved = |name: &str, url: &str| {
        let p = work.join(name);
        std::fs::write(&p, bytes(url)).unwrap();
        p
    };
    // The primary keys a key.asc holds.
    let held = |path: &str| {
        let p = saved("key.asc", &url(path));
        let out = gpg(&["--show-keys", "--with-colons"], &p);
        let mut fprs = Vec::new();
        let mut primary = false;
        for l in out.lines() {
            primary |= l.starts_with("pub:");
            if primary && let Some(f) = l.strip_prefix("fpr:") {
                fprs.push(f.trim_matches(':').to_string());
                primary = false;
            }
        }
        fprs
    };
    // The primary keys whose good signature gpgv finds by a ring.
    let validsig = |ring: &Path, sig: &Path, data: &Path| -> Vec<String> {
        let o = Command::new("gpgv")
            .arg("--homedir")
            .arg(home.path())
            .args(["--status-fd", "1", "--keyring"])
            .arg(ring)
            .arg(sig)
            .arg(data)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|l| l.strip_prefix("[GNUPG:] VALIDSIG "))
            .filter_map(|l| l.split_whitespace().last().map(String::from))
            .collect()
    };
    // By each ring.
    let valid = |sig: &Path, data: &Path| -> Vec<Vec<String>> {
        rings.iter().map(|ring| validsig(ring, sig, data)).collect()
    };
    let rpm_signed = || {
        let sig = saved("repomd.xml.asc", &url("/rpms/el/repodata/repomd.xml.asc"));
        let data = saved("repomd.xml", &url("/rpms/el/repodata/repomd.xml"));
        valid(&sig, &data)
    };
    let arch_signed = || {
        let base = url("/archrepo/pk/x86_64/");
        let sig = saved("pk.db.sig", &format!("{base}pk.db.sig"));
        let data = saved("pk.db", &format!("{base}pk.db"));
        valid(&sig, &data)
    };
    // terraform, at the registry's path `base` (the repository's, or a
    // label's): the keys the download answer lists, the sums' signers
    // by each ring, and by each key listed.
    let tf_at = |base: &str| {
        let at = url(&format!(
            "{base}v1/providers/team/hello/1.0.0/download/linux/amd64"
        ));
        let v: serde_json::Value = serde_json::from_slice(&bytes(&at)).unwrap();
        let listed = v["signing_keys"]["gpg_public_keys"].as_array().unwrap();
        let ids: Vec<String> = listed
            .iter()
            .map(|k| k["key_id"].as_str().unwrap().to_string())
            .collect();
        let sig = saved(
            "SHA256SUMS.sig",
            v["shasums_signature_url"].as_str().unwrap(),
        );
        let data = saved("SHA256SUMS", v["shasums_url"].as_str().unwrap());
        let by_listed: Vec<Vec<String>> = listed
            .iter()
            .map(|k| {
                let asc = work.join("listed.asc");
                std::fs::write(&asc, k["ascii_armor"].as_str().unwrap()).unwrap();
                let ring = work.join("listed.gpg");
                gpg(&["--dearmor", "-o", ring.to_str().unwrap()], &asc);
                validsig(&ring, &sig, &data)
            })
            .collect();
        (ids, valid(&sig, &data), by_listed)
    };
    let tf = || {
        let (ids, signed, _) = tf_at("/tf/");
        (ids, signed)
    };
    let tf_label = || tf_at("/tf/@before/");
    let id = |f: &str| f[f.len() - 16..].to_string();
    let none: Vec<String> = Vec::new();
    for path in ["/rpms/key.asc", "/archrepo/key.asc"] {
        assert_eq!(held(path), std::slice::from_ref(&old), "{path}");
    }
    assert_eq!(rpm_signed(), [vec![old.clone()], none.clone()]);
    assert_eq!(arch_signed(), [vec![old.clone()], none.clone()]);
    assert_eq!(
        tf(),
        (vec![id(&old)], vec![vec![old.clone()], none.clone()])
    );
    // The label's version: signed by the old key, which it lists, as
    // long as it is kept.
    let labelled = (
        vec![id(&old)],
        vec![vec![old.clone()], none.clone()],
        vec![vec![old.clone()]],
    );
    assert_eq!(tf_label(), labelled);

    // Until the republish each starts is done.
    let until = |done: &dyn Fn() -> bool| {
        let t = std::time::Instant::now();
        while !done() {
            assert!(t.elapsed().as_secs() < 30, "republished in time");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    s.cli(&["key", "rotate", "main", "--to", "next"]).unwrap();
    let both = (
        vec![id(&old), id(&new)],
        vec![vec![old.clone()], vec![new.clone()]],
    );
    until(&|| {
        held("/archrepo/key.asc").len() == 2 && held("/rpms/key.asc").len() == 2 && tf() == both
    });
    for path in ["/rpms/key.asc", "/archrepo/key.asc"] {
        assert_eq!(held(path), [old.clone(), new.clone()], "{path}");
    }
    assert_eq!(rpm_signed(), [vec![old.clone()], none.clone()]);
    assert_eq!(arch_signed(), [vec![old.clone()], none.clone()]);
    assert_eq!(tf_label(), labelled);
    // The key list says what rpm and arch clients do meanwhile.
    let said = s.cli(&["key", "list"]).unwrap();
    assert!(
        said.contains("rpm and arch clients import key.asc again"),
        "{said}"
    );

    // The days over: the next key alone.
    sql(
        &s,
        "UPDATE settings SET value = 'main:next:1' WHERE name = 'key_rotations'",
    );
    s.restart();
    let alone = (vec![id(&new)], vec![none.clone(), vec![new.clone()]]);
    until(&|| {
        held("/archrepo/key.asc") == std::slice::from_ref(&new)
            && held("/rpms/key.asc") == std::slice::from_ref(&new)
            && tf() == alone
    });
    assert_eq!(rpm_signed(), [none.clone(), vec![new.clone()]]);
    assert_eq!(arch_signed(), [none.clone(), vec![new.clone()]]);
    // The label's version still lists the old key, which signed it,
    // after the rotation and once that key is deleted.
    assert_eq!(tf_label(), labelled);
    s.cli(&["key", "delete", "main", "-y"]).unwrap();
    assert_eq!(tf_label(), labelled);
    assert_eq!(tf(), alone);
}
