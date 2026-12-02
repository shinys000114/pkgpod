// SPDX-License-Identifier: AGPL-3.0-only

//! PyPI repositories: hosted, proxies and groups, with pip and twine.

use std::path::Path;
use std::process::Command;

use pkgpod_deb::testutil::{have, missing_tool};
use serde_json::Value;

use crate::common::*;

/// A group of PyPI repositories with pip.
#[test]
fn group_of_pypi_repositories() {
    if !have_pip() {
        return;
    }
    let s = Server::start();
    for r in ["py1", "py2"] {
        s.cli(&["repo", "create", r, "-f", "pypi"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "pyg",
        "-f",
        "pypi",
        "-k",
        "group",
        "-s",
        "members=py1,py2",
    ])
    .unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "py1,py2", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    for (r, n, v) in [
        ("py1", "Shared_Pkg", "1.0"),
        ("py2", "Shared_Pkg", "2.0"),
        ("py2", "only-two", "1.0"),
    ] {
        std::fs::create_dir_all(d.join(r)).unwrap();
        let f = make_dist(&d.join(r), n, v, "wheel", "", 0);
        let (st, body) = twine_upload(&s.url(&format!("/{r}/")), Some(("__token__", &w)), &f);
        assert_eq!(st, 200, "{body}");
    }
    let gt = s
        .cli(&["token", "create", "r", "--repos", "pyg"])
        .unwrap()
        .trim()
        .to_string();
    let port = s.serve_port;
    let index = format!("http://__token__:{gt}@127.0.0.1:{port}/pyg/simple/");
    let t = s.dir.path().join("t1");
    let (ok, out) = pip(&["--index-url", &index, "shared-pkg", "only-two"], &t);
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(t.join("shared_pkg/__init__.py")).unwrap();
    assert!(v.contains("'1.0'"), "the first member's: {v}");
    assert!(t.join("only_two/__init__.py").is_file());
    let (ok, out) = pip(
        &["--index-url", &index, "shared-pkg==2.0"],
        &s.dir.path().join("t2"),
    );
    assert!(!ok, "a later member's version: {out}");
    // The project list has both members'.
    let r = reqwest::blocking::Client::new()
        .get(s.url("/pyg/simple/"))
        .basic_auth("__token__", Some(&gt))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(r.contains("shared-pkg") && r.contains("only-two"), "{r}");
    // Uploads go to a member.
    std::fs::create_dir_all(d.join("g")).unwrap();
    let f = make_dist(&d.join("g"), "new-pkg", "1.0", "wheel", "", 0);
    let (st, body) = twine_upload(&s.url("/pyg/"), Some(("__token__", &w)), &f);
    // Refused (the token cannot see the group), and answered: not a
    // connection closed under the upload.
    assert_eq!(st, 404, "{body}");
    let gt2 = s
        .cli(&["token", "create", "gw", "--repos", "pyg", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let (st, body) = twine_upload(&s.url("/pyg/"), Some(("__token__", &gt2)), &f);
    assert_eq!(
        (st, body.as_str()),
        (405, "pyg is a group: it is read only\n")
    );
}

/// pypi documents through a group say they vary by Accept: the group's
/// own project list, which has an ETag of its body and answers a HEAD
/// with the GET's length, and a proxy member's project page, which
/// does too, read through the group or from the proxy itself.
#[test]
fn group_pypi_documents_vary_by_accept() {
    let s = Server::start();
    let port = stub_upstream_on(
        0,
        vec![(
            "/simple/remote-pkg/".into(),
            pypi_doc("remote-pkg", "remote_pkg-1.0.tar.gz"),
        )],
    );
    s.cli(&[
        "repo",
        "create",
        "ph",
        "-f",
        "pypi",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "pp",
        "-f",
        "pypi",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/simple/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "pg",
        "-f",
        "pypi",
        "-k",
        "group",
        "-s",
        "members=ph,pp",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let ask = |head: bool, path: &str, h: &[(&str, &str)]| {
        let mut b = if head {
            c.head(s.url(path))
        } else {
            c.get(s.url(path))
        };
        for (k, v) in h {
            b = b.header(*k, *v);
        }
        let r = b.send().unwrap();
        let len = r
            .headers()
            .get("content-length")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        (len, seen(r))
    };
    let json = ("accept", "application/vnd.pypi.simple.v1+json");
    let html = ("accept", "text/html");
    let mut tags = Vec::new();
    for accept in [html, json] {
        let (len, r) = ask(false, "/pg/simple/", &[accept]);
        assert_eq!(
            (
                r.status,
                r.vary.as_str(),
                r.cache.as_str(),
                r.etag.is_empty()
            ),
            (200, "Accept", "no-cache", false),
            "/pg/simple/ {accept:?}"
        );
        assert_eq!(len, r.body.len().to_string());
        let (hlen, h) = ask(true, "/pg/simple/", &[accept]);
        assert_eq!(
            (h.status, hlen, h.etag.as_str(), h.vary.as_str()),
            (200, len.clone(), r.etag.as_str(), "Accept"),
            "HEAD /pg/simple/ {accept:?}"
        );
        let (_, n) = ask(
            false,
            "/pg/simple/",
            &[accept, ("if-none-match", r.etag.as_str())],
        );
        assert_eq!(
            (n.status, n.etag.as_str(), n.vary.as_str(), n.body.as_str()),
            (304, r.etag.as_str(), "Accept", ""),
            "If-None-Match /pg/simple/ {accept:?}"
        );
        tags.push(r.etag);
        for path in ["/pp/simple/remote-pkg/", "/pg/simple/remote-pkg/"] {
            let (len, r) = ask(false, path, &[accept]);
            assert_eq!(
                (
                    r.status,
                    r.vary.as_str(),
                    r.body.contains("remote_pkg-1.0.tar.gz")
                ),
                (200, "Accept", true),
                "{path} {accept:?}"
            );
            let (hlen, h) = ask(true, path, &[accept]);
            assert_eq!(
                (h.status, hlen, h.vary.as_str()),
                (200, len, "Accept"),
                "HEAD {path} {accept:?}"
            );
        }
    }
    assert_ne!(tags[0], tags[1], "the HTML list's and the JSON list's");
}

/// pypi pages weigh every Accept line a client sends, as one list (RFC
/// 9110, 5.3), not the first alone: a hosted repository's, a proxy's,
/// a group's own project list and the pages it relays.
#[test]
fn pypi_pages_read_every_accept_line() {
    if !have("python3") {
        return;
    }
    let s = Server::start();
    let port = stub_upstream_on(
        0,
        vec![(
            "/simple/remote-pkg/".into(),
            pypi_doc("remote-pkg", "remote_pkg-1.0.tar.gz"),
        )],
    );
    s.cli(&[
        "repo",
        "create",
        "ph",
        "-f",
        "pypi",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    let w = make_dist(&d, "hello", "1.0", "wheel", "", 0);
    s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "pp",
        "-f",
        "pypi",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/simple/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "pg",
        "-f",
        "pypi",
        "-k",
        "group",
        "-s",
        "members=ph,pp",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let json = "application/vnd.pypi.simple.v1+json";
    let cases = [
        (["text/html; q=0.5", json], json),
        (
            ["application/vnd.pypi.simple.v1+json; q=0.5", "text/html"],
            "text/html; charset=utf-8",
        ),
    ];
    let mut wrong = Vec::new();
    for path in [
        "/ph/simple/",
        "/ph/simple/hello/",
        "/pp/simple/remote-pkg/",
        "/pg/simple/",
        "/pg/simple/hello/",
        "/pg/simple/remote-pkg/",
    ] {
        for (lines, want) in cases {
            let mut b = c.get(s.url(path));
            for l in lines {
                b = b.header("accept", l);
            }
            let req = b.build().unwrap();
            assert_eq!(req.headers().get_all("accept").iter().count(), 2);
            let r = c.execute(req).unwrap();
            let got = (
                r.status().as_u16(),
                r.headers()
                    .get("content-type")
                    .map(|v| v.to_str().unwrap().to_string()),
            );
            if got != (200, Some(want.to_string())) {
                wrong.push(format!("{path} {lines:?}: {got:?}, {want} expected"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A PyPI proxy of another pkgpod's index, with pip.
#[test]
fn pypi_proxy_cache() {
    if !have_pip() {
        return;
    }
    let up = Server::start();
    up.cli(&[
        "repo",
        "create",
        "py",
        "-f",
        "pypi",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = up
        .cli(&["token", "create", "w", "--repos", "py", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let d = up.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    for (v, kind) in [("1.0", "wheel"), ("1.0", "sdist"), ("1.1", "wheel")] {
        let f = make_dist(&d, "Foo.Bar_baz", v, kind, "", 0);
        let (st, body) = twine_upload(&up.url("/py/"), Some(("__token__", &ut)), &f);
        assert_eq!(st, 200, "{body}");
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "pp",
        "-f",
        "pypi",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={}", up.url("/py/simple/")),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let index = s.url("/pp/simple/");
    let (ok, out) = pip(
        &["--index-url", &index, "foo-bar-baz==1.0"],
        &s.dir.path().join("t1"),
    );
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(s.dir.path().join("t1/foo_bar_baz/__init__.py")).unwrap();
    assert!(v.contains("'1.0'"), "{v}");
    // The page links files through here, with their hashes.
    let page = reqwest::blocking::get(s.url("/pp/simple/foo-bar-baz/"))
        .unwrap()
        .text()
        .unwrap();
    assert!(
        page.contains(&format!(
            "href=\"{}files/foo-bar-baz/foo_bar_baz-1.1-",
            s.url("/pp/")
        )),
        "{page}"
    );
    assert!(page.contains("#sha256="), "{page}");
    assert_eq!(s.json(&["downloads", "pp"])["total"], 1);
    // With the upstream gone, from the cache (pages as they were).
    s.cli(&["repo", "set", "pp", "metadata_minutes=0"]).unwrap();
    drop(up);
    let (ok, out) = pip(
        &["--index-url", &index, "foo-bar-baz==1.0"],
        &s.dir.path().join("t2"),
    );
    assert!(ok, "{out}");
    // A file whose hash is not the page's.
    let sport = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let doc = serde_json::json!({
        "meta": {"api-version": "1.0"}, "name": "bad",
        "files": [{"filename": "bad-1.0.tar.gz", "url": format!("http://127.0.0.1:{sport}/files/bad-1.0.tar.gz"),
                   "hashes": {"sha256": "0".repeat(64)}}],
    });
    stub_upstream_on(
        sport,
        vec![
            ("/simple/bad/".into(), doc.to_string().into_bytes()),
            ("/files/bad-1.0.tar.gz".into(), b"not it".to_vec()),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "bp",
        "-f",
        "pypi",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{sport}/simple/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let r = reqwest::blocking::get(s.url("/bp/files/bad/bad-1.0.tar.gz")).unwrap();
    assert_eq!(r.status().as_u16(), 502);
    assert!(
        !s.json(&["cache", "bp"])
            .to_string()
            .contains("bad-1.0.tar.gz")
    );
}

/// Whether python3 has pip, as [`have`] says of a tool.
fn have_pip() -> bool {
    if !have("python3") {
        return false;
    }
    let ok = Command::new("python3")
        .args(["-m", "pip", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        missing_tool("pip");
    }
    ok
}

fn pip(args: &[&str], target: &Path) -> (bool, String) {
    let o = Command::new("python3")
        .args([
            "-m",
            "pip",
            "install",
            "--isolated",
            "--no-cache-dir",
            "--no-input",
            "--disable-pip-version-check",
            "--no-deps",
            "--target",
        ])
        .arg(target)
        .args(args)
        .output()
        .unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

#[test]
fn pypi_with_pip() {
    if !have_pip() {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "py", "-f", "pypi"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "py", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let auth = Some(("__token__", tok.as_str()));
    let up = s.url("/py/");
    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    let w10 = make_dist(&d, "Foo.Bar_baz", "1.0", "wheel", "", 0);
    let (st, body) = twine_upload(&up, auth, &w10);
    assert_eq!(st, 200, "{body}");
    s.cli(&["label", "py", "first"]).unwrap();
    for (v, req) in [("1.1", ""), ("2.0", ">=99")] {
        let w = make_dist(&d, "Foo.Bar_baz", v, "wheel", req, 0);
        assert_eq!(twine_upload(&up, auth, &w).0, 200);
    }
    let sd = make_dist(&d, "Foo.Bar_baz", "1.0", "sdist", "", 0);
    let (st, body) = twine_upload(&format!("{up}legacy/"), auth, &sd);
    assert_eq!(st, 200, "{body}");
    // The same file again changes nothing; other content is refused.
    assert_eq!(twine_upload(&up, auth, &w10).0, 200);
    let other = s.dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let w10b = make_dist(&other, "Foo.Bar_baz", "1.0", "wheel", "", 10);
    let (st, body) = twine_upload(&up, auth, &w10b);
    assert_eq!(st, 400);
    assert!(body.contains("already exists"), "{body}");
    assert_eq!(twine_upload(&up, None, &w10).0, 401, "anonymous");
    // Bigger than a form's default limit, through the serving listener.
    let big = make_dist(&d, "big-pkg", "1.0", "wheel", "", 3 << 20);
    let (st, body) = twine_upload(&up, auth, &big);
    assert_eq!(st, 200, "{body}");
    s.cli(&[
        "op",
        "py",
        "yank",
        "project=foo-bar-baz",
        "version=1.1",
        "reason=broken <b>",
        "-y",
    ])
    .unwrap();
    // The CLI's upload takes a wheel too.
    let w3 = make_dist(&d, "cli-pkg", "3.0", "wheel", "", 0);
    let out = s.cli(&["upload", "py", w3.to_str().unwrap()]).unwrap();
    assert!(out.contains("added cli-pkg 3.0"), "{out}");

    // The index: HTML as asked, JSON for pip, names normalized.
    let c = reqwest::blocking::Client::new();
    let r = c
        .get(s.url("/py/simple/foo-bar-baz/"))
        .basic_auth("__token__", Some(&tok))
        .header("accept", "text/html")
        .send()
        .unwrap();
    assert_eq!(r.headers()["cache-control"], "private, no-cache");
    let html = r.text().unwrap();
    assert!(html.contains("data-yanked=\"broken &lt;b&gt;\""), "{html}");
    assert!(html.contains("data-requires-python=\"&gt;=99\""), "{html}");
    assert!(html.contains("data-core-metadata=\"sha256="), "{html}");
    assert!(html.contains("foo_bar_baz-1.0.tar.gz#sha256="), "{html}");
    let r = c
        .get(s.url("/py/simple/foo-bar-baz/"))
        .basic_auth("__token__", Some(&tok))
        .header(
            "accept",
            "application/vnd.pypi.simple.v1+json, text/html; q=0.01",
        )
        .send()
        .unwrap();
    assert_eq!(
        r.headers()["content-type"],
        "application/vnd.pypi.simple.v1+json"
    );
    let j: Value = r.json().unwrap();
    let wheel = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["filename"] == "foo_bar_baz-1.0-py3-none-any.whl")
        .unwrap();
    let md = wheel["core-metadata"]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let meta = c
        .get(s.url("/py/files/foo-bar-baz/foo_bar_baz-1.0-py3-none-any.whl.metadata"))
        .basic_auth("__token__", Some(&tok))
        .send()
        .unwrap()
        .bytes()
        .unwrap();
    assert_eq!(pkgpod_deb::hash::hash_bytes(&meta).sha256, md);
    let r = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(s.url("/py/simple/Foo.Bar_baz/"))
        .basic_auth("__token__", Some(&tok))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 308);
    assert_eq!(r.headers()["location"], "/py/simple/foo-bar-baz/");

    // pip: the newest it may have (2.0 needs Python 99, 1.1 is yanked).
    let port = s.serve_port;
    let index = format!("http://__token__:{tok}@127.0.0.1:{port}/py/simple/");
    let t = s.dir.path().join("t1");
    let (ok, out) = pip(&["--index-url", &index, "foo-bar-baz"], &t);
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(t.join("foo_bar_baz/__init__.py")).unwrap();
    assert!(v.contains("'1.0'"), "{v}");
    // A yanked release when asked for exactly.
    let t = s.dir.path().join("t2");
    let (ok, out) = pip(&["--index-url", &index, "foo-bar-baz==1.1"], &t);
    assert!(ok, "{out}");
    assert!(
        std::fs::read_to_string(t.join("foo_bar_baz/__init__.py"))
            .unwrap()
            .contains("'1.1'")
    );
    // The label: the index as it was.
    let t = s.dir.path().join("t3");
    let at = format!("http://__token__:{tok}@127.0.0.1:{port}/py/@first/simple/");
    assert!(!pip(&["--index-url", &at, "foo-bar-baz==1.1"], &t).0);
    assert!(pip(&["--index-url", &at, "foo-bar-baz==1.0"], &t).0);
    // Without credentials: nothing.
    let t = s.dir.path().join("t4");
    let anon = format!("http://127.0.0.1:{port}/py/simple/");
    assert!(!pip(&["--index-url", &anon, "foo-bar-baz"], &t).0);
    // The big one installs whole.
    let t = s.dir.path().join("t5");
    let (ok, out) = pip(&["--index-url", &index, "big-pkg"], &t);
    assert!(ok, "{out}");
    assert_eq!(
        std::fs::metadata(t.join("big_pkg/pad.bin")).unwrap().len(),
        3 << 20
    );
    let found = s.json(&["search", "foo"]);
    assert!(found.to_string().contains("(yanked)"), "{found}");
}

/// A pypi page revalidates and names its form as PEP 691 asks. A
/// hosted repository's page, and a group's relayed from its hosted
/// member, answers an If-None-Match that names its ETag (weakly too)
/// or `*` with a 304 keeping the ETag, Cache-Control and Vary, by GET
/// and HEAD; pip's second install revalidates the page it kept so. A
/// client asking for PEP 691's HTML name gets that type, the `latest`
/// names are the v1 forms', and Accept is read as RFC 9110 has it (a
/// quoted comma separates nothing, a range with more parameters is
/// more specific): at a hosted page, a group's project list and the
/// pages it relays, and a proxy's project page.
#[test]
fn pypi_pages_revalidate_and_name_their_form() {
    if !have_pip() {
        return;
    }
    let s = Server::start();
    let port = stub_upstream_on(
        0,
        vec![(
            "/simple/remote-pkg/".into(),
            pypi_doc("remote-pkg", "remote_pkg-1.0.tar.gz"),
        )],
    );
    s.cli(&[
        "repo",
        "create",
        "ph",
        "-f",
        "pypi",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    let w = make_dist(&d, "hello", "1.0", "wheel", "", 0);
    s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "pp",
        "-f",
        "pypi",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/simple/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "pg",
        "-f",
        "pypi",
        "-k",
        "group",
        "-s",
        "members=ph,pp",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let ask = |method: reqwest::Method, path: &str, h: &[(&str, &str)]| {
        let mut b = c.request(method, s.url(path));
        for (k, v) in h {
            b = b.header(*k, *v);
        }
        b.send().unwrap()
    };
    let said = |r: &reqwest::blocking::Response, k: &str| {
        let v: Vec<_> = r
            .headers()
            .get_all(k)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        (!v.is_empty()).then(|| v.join(", "))
    };
    let json = "application/vnd.pypi.simple.v1+json";
    let mut wrong = Vec::new();
    for path in [
        "/ph/simple/",
        "/ph/simple/hello/",
        "/pg/simple/",
        "/pg/simple/hello/",
    ] {
        for accept in ["text/html", json] {
            let ok = ask(reqwest::Method::GET, path, &[("accept", accept)]);
            let (etag, cc, vary) = (
                said(&ok, "etag"),
                said(&ok, "cache-control"),
                said(&ok, "vary"),
            );
            let Some(tag) = etag.clone() else {
                wrong.push(format!("{path} {accept}: no etag: {:?}", ok.headers()));
                continue;
            };
            let weak = format!("W/{tag}");
            let listed = format!("\"other\", {tag}");
            for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
                for inm in [tag.as_str(), &weak, "*", &listed] {
                    let r = ask(
                        method.clone(),
                        path,
                        &[("accept", accept), ("if-none-match", inm)],
                    );
                    let got = (
                        r.status().as_u16(),
                        said(&r, "etag"),
                        said(&r, "cache-control"),
                        said(&r, "vary"),
                        said(&r, "content-type"),
                    );
                    let body = r.bytes().unwrap();
                    let want = (304, etag.clone(), cc.clone(), vary.clone(), None);
                    if got != want || !body.is_empty() {
                        wrong.push(format!(
                            "{method} {path} {accept} If-None-Match {inm}: {got:?} ({} bytes), {want:?} expected",
                            body.len()
                        ));
                    }
                }
                let r = ask(
                    method.clone(),
                    path,
                    &[("accept", accept), ("if-none-match", "\"other\"")],
                );
                let got = (r.status().as_u16(), said(&r, "etag"));
                if got != (200, etag.clone()) {
                    wrong.push(format!(
                        "{method} {path} {accept} If-None-Match of another: {got:?}"
                    ));
                }
            }
        }
    }
    let html = "text/html; charset=utf-8";
    let pep = "application/vnd.pypi.simple.v1+html";
    let forms = [
        (pep, pep),
        ("application/vnd.pypi.simple.latest+html", pep),
        ("application/vnd.pypi.simple.latest+json", json),
        (
            "application/vnd.pypi.simple.v1+json; q=0, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01",
            pep,
        ),
        (
            "application/*, application/vnd.pypi.simple.v1+json; q=0",
            pep,
        ),
        ("text/html, application/vnd.pypi.simple.v1+html", html),
        ("*/*", html),
        ("", html),
        (
            "application/vnd.pypi.simple.v1+json; q=0.5, image/png; x=\"a, text/html, b\"",
            json,
        ),
        (
            "text/html; q=0.9, text/html; charset=utf-8; q=0.1, application/vnd.pypi.simple.v1+json; q=0.5",
            json,
        ),
    ];
    for path in [
        "/ph/simple/",
        "/ph/simple/hello/",
        "/pg/simple/",
        "/pg/simple/hello/",
        "/pp/simple/remote-pkg/",
        "/pg/simple/remote-pkg/",
    ] {
        for (accept, want) in forms {
            let r = ask(reqwest::Method::GET, path, &[("accept", accept)]);
            let got = (r.status().as_u16(), said(&r, "content-type"));
            if got != (200, Some(want.to_string())) {
                wrong.push(format!(
                    "{path} Accept {accept:?}: {got:?}, {want} expected"
                ));
            }
        }
    }
    // pip keeps the page it read (by its ETag) and asks again with it:
    // the second install's page is a 304.
    let cache = s.dir.path().join("pip-cache");
    let index = format!("http://127.0.0.1:{}/ph/simple/", s.serve_port);
    let install = |t: &str| {
        let o = Command::new("python3")
            .args([
                "-m",
                "pip",
                "install",
                "--isolated",
                "--no-input",
                "--disable-pip-version-check",
                "--no-deps",
                "-vv",
                "--trusted-host",
                "127.0.0.1",
                "--index-url",
                &index,
                "--cache-dir",
            ])
            .arg(&cache)
            .arg("--target")
            .arg(s.dir.path().join(t))
            .arg("hello")
            .output()
            .unwrap();
        let out = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        (o.status.success(), out)
    };
    let (ok, out) = install("t1");
    assert!(ok, "{out}");
    let (ok, out) = install("t2");
    assert!(ok, "{out}");
    let page: Vec<&str> = out
        .lines()
        .filter(|l| l.contains("GET /ph/simple/hello/ "))
        .collect();
    if !page.iter().any(|l| l.contains(" 304")) {
        wrong.push(format!("pip's second install, its page: {page:#?}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A hosted repository's simple index pages, its project list and a
/// project's page, are asked for again each time with an ETag of what is
/// sent, answered 304 to an If-None-Match that names it.
#[test]
fn pypi_index_etag_revalidates() {
    if !have("python3") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "ph",
        "-f",
        "pypi",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let d = s.dir.path().join("dists");
    std::fs::create_dir_all(&d).unwrap();
    let w = make_dist(&d, "hello", "1.0", "wheel", "", 0);
    s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
    let c = reqwest::blocking::Client::new();
    let mut wrong = Vec::new();
    for path in ["/ph/simple/", "/ph/simple/hello/"] {
        wrong.extend(index_etag_wrongs(
            &c,
            &s.url(path),
            "text/html; charset=utf-8",
        ));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A pypi proxy's project page is a hosted page's equal, at the proxy
/// and through a group. A name not normalized is a 308 to the
/// normalized one, the name encoded, and one that is nothing
/// normalized (`-`) a 404, before the upstream is asked for anything
/// (it is never asked for its index's `simple//`). The page has an ETag
/// of the bytes sent, HTML or JSON, a HEAD's too, and an If-None-Match
/// that names it (weakly too) or `*` is answered 304 with that ETag,
/// Cache-Control and Vary, by GET and HEAD. Its file links have the
/// project encoded, as a path is.
#[test]
fn pypi_proxy_pages_revalidate_and_redirect_as_hosted_ones() {
    use sha2::Digest as _;
    let s = Server::start();
    let (port, asked) = stub_upstream_log(
        0,
        vec![
            (
                "/simple/remote-pkg/".into(),
                pypi_doc("remote-pkg", "remote_pkg-1.0.tar.gz"),
            ),
            ("/simple/a%3Fb/".into(), pypi_doc("a?b", "a_b-1.0.tar.gz")),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "ph",
        "-f",
        "pypi",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "pp",
        "-f",
        "pypi",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/simple/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "pg",
        "-f",
        "pypi",
        "-k",
        "group",
        "-s",
        "members=ph,pp",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let ask = |method: reqwest::Method, path: &str, h: &[(&str, &str)]| {
        let mut b = c.request(method, s.url(path));
        for (k, v) in h {
            b = b.header(*k, *v);
        }
        b.send().unwrap()
    };
    let said = |r: &reqwest::blocking::Response, k: &str| {
        let v: Vec<_> = r
            .headers()
            .get_all(k)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        (!v.is_empty()).then(|| v.join(", "))
    };
    let mut wrong = Vec::new();
    // Before any page is kept: what is a 308 or a 404 asks nothing.
    let redirects = |repo: &str| {
        let at = |p: &str| format!("/{repo}/simple/{p}");
        [
            (at("Remote_Pkg/"), Some(at("remote-pkg/"))),
            (at("remote.pkg/"), Some(at("remote-pkg/"))),
            (at("REMOTE-PKG"), Some(at("remote-pkg/"))),
            (at("A%3FB/"), Some(at("a%3Fb/"))),
            (at("-/"), None),
            (at("_./"), None),
            (format!("/{repo}/files/-/remote_pkg-1.0.tar.gz"), None),
        ]
    };
    for repo in ["pp", "pg"] {
        for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
            for (path, to) in redirects(repo) {
                let r = ask(method.clone(), &path, &[]);
                let got = (r.status().as_u16(), said(&r, "location"));
                let want = (if to.is_some() { 308 } else { 404 }, to);
                if got != want {
                    wrong.push(format!("{method} {path}: {got:?}, {want:?} expected"));
                }
            }
        }
        if repo == "pp" {
            let up = asked.lock().unwrap().clone();
            if !up.is_empty() {
                wrong.push(format!("the proxy asked its upstream for {up:?}"));
            }
        }
    }
    // A group looks the normalized name up at its proxy member (the
    // upstream asked for that name): never for no name.
    let up = asked.lock().unwrap().clone();
    if up.iter().any(|p| p.contains("//")) {
        wrong.push(format!("the upstream asked for no name: {up:?}"));
    }
    let json = "application/vnd.pypi.simple.v1+json";
    for path in ["/pp/simple/remote-pkg/", "/pg/simple/remote-pkg/"] {
        for accept in ["text/html", json] {
            let ok = ask(reqwest::Method::GET, path, &[("accept", accept)]);
            let heads = |r: &reqwest::blocking::Response| {
                [
                    r.status().as_u16().to_string(),
                    format!("{:?}", said(r, "etag")),
                    format!("{:?}", said(r, "cache-control")),
                    format!("{:?}", said(r, "vary")),
                    format!("{:?}", said(r, "content-type")),
                    format!("{:?}", said(r, "content-length")),
                ]
            };
            let h = heads(&ok);
            let (etag, cc, vary) = (
                said(&ok, "etag"),
                said(&ok, "cache-control"),
                said(&ok, "vary"),
            );
            let body = ok.bytes().unwrap();
            let hex: String = sha2::Sha256::digest(&body)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect();
            let tag = format!("\"{hex}\"");
            if etag.as_ref() != Some(&tag) {
                wrong.push(format!("{path} {accept}: ETag {etag:?}, {tag} expected"));
                continue;
            }
            let r = ask(reqwest::Method::HEAD, path, &[("accept", accept)]);
            let hh = heads(&r);
            if hh != h || !r.bytes().unwrap().is_empty() {
                wrong.push(format!("HEAD {path} {accept}: {hh:?}, {h:?} expected"));
            }
            let weak = format!("W/{tag}");
            let listed = format!("\"other\", {tag}");
            for method in [reqwest::Method::GET, reqwest::Method::HEAD] {
                for inm in [tag.as_str(), &weak, "*", &listed] {
                    let r = ask(
                        method.clone(),
                        path,
                        &[("accept", accept), ("if-none-match", inm)],
                    );
                    let got = (
                        r.status().as_u16(),
                        said(&r, "etag"),
                        said(&r, "cache-control"),
                        said(&r, "vary"),
                        said(&r, "content-type"),
                    );
                    let b = r.bytes().unwrap();
                    let want = (304, etag.clone(), cc.clone(), vary.clone(), None);
                    if got != want || !b.is_empty() {
                        wrong.push(format!(
                            "{method} {path} {accept} If-None-Match {inm}: {got:?} ({} bytes), {want:?} expected",
                            b.len()
                        ));
                    }
                }
                let r = ask(
                    method.clone(),
                    path,
                    &[("accept", accept), ("if-none-match", "\"other\"")],
                );
                let got = (r.status().as_u16(), said(&r, "etag"));
                if got != (200, etag.clone()) {
                    wrong.push(format!(
                        "{method} {path} {accept} If-None-Match of another: {got:?}"
                    ));
                }
            }
        }
    }
    // A file's link has its project encoded: a '?' would cut the path.
    let link = format!("{}files/a%3Fb/a_b-1.0.tar.gz", s.url("/pp/"));
    for accept in ["text/html", json] {
        let r = ask(
            reqwest::Method::GET,
            "/pp/simple/a%3Fb/",
            &[("accept", accept)],
        );
        let st = r.status().as_u16();
        let page = r.text().unwrap();
        let has = if accept == json {
            page.contains(&format!("\"url\":\"{link}\""))
        } else {
            page.contains(&format!("href=\"{link}#sha256="))
        };
        if st != 200 || !has {
            wrong.push(format!(
                "{accept} page of a?b: {st}, no link {link}: {page}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
