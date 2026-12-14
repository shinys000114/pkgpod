// SPDX-License-Identifier: AGPL-3.0-only

//! PyPI repositories: hosted, proxies and groups, with pip and twine.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use pkgpod_deb::testutil::{have, missing_tool};
use reqwest::Method;
use reqwest::blocking::Response;
use serde_json::Value;

use crate::common::*;
use crate::formats::{outcome, repo, repo_token, succeeded, token};

const JSON: &str = "application/vnd.pypi.simple.v1+json";
const HTML: &str = "text/html; charset=utf-8";

/// The pages of [`trio`]'s repositories: the hosted one's, the proxy's,
/// the group's own project list and the pages it relays.
const PAGES: [&str; 6] = [
    "/ph/simple/",
    "/ph/simple/hello/",
    "/pp/simple/remote-pkg/",
    "/pg/simple/",
    "/pg/simple/hello/",
    "/pg/simple/remote-pkg/",
];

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

/// pip installing `args` into `target`, with no cache and no
/// dependencies.
fn pip(args: &[&str], target: &Path) -> (bool, String) {
    let mut c = Command::new("python3");
    c.args(["-m", "pip", "install", "--isolated", "--no-cache-dir"])
        .args(["--no-input", "--disable-pip-version-check", "--no-deps"])
        .arg("--target")
        .arg(target);
    outcome(c.args(args).output().unwrap())
}

/// What pip installed of `module` into `target` (its version is there).
fn installed(target: &Path, module: &str) -> String {
    std::fs::read_to_string(target.join(module).join("__init__.py")).unwrap()
}

/// A directory `name` for distributions, under the server's.
fn dists(s: &Server, name: &str) -> PathBuf {
    let d = s.dir.path().join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A public hosted repository ph with hello 1.0, a public proxy pp of a
/// stand-in upstream with remote-pkg and a?b, and a public group pg of
/// the two: the paths the upstream was asked for.
fn trio(s: &Server) -> Arc<Mutex<Vec<String>>> {
    let (port, asked) = stub_upstream_log(vec![
        (
            "/simple/remote-pkg/".into(),
            pypi_doc("remote-pkg", "remote_pkg-1.0.tar.gz"),
        ),
        ("/simple/a%3Fb/".into(), pypi_doc("a?b", "a_b-1.0.tar.gz")),
    ]);
    repo(s, "ph --format pypi -s visibility=public");
    let w = make_dist(&dists(s, "dists"), "hello", "1.0", "wheel", "", 0);
    s.cli(&["upload", "ph", w.to_str().unwrap()]).unwrap();
    let up = format!("upstream=http://127.0.0.1:{port}/simple/");
    let spec = format!("pp --format pypi -k proxy -s {up} -s visibility=public");
    repo(s, &spec);
    let spec = "pg --format pypi -k group -s members=ph,pp -s visibility=public";
    repo(s, spec);
    asked
}

/// A header's values, joined; none when it has none.
fn heard(r: &Response, k: &str) -> Option<String> {
    let v: Vec<&str> = r
        .headers()
        .get_all(k)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    (!v.is_empty()).then(|| v.join(", "))
}

/// A response's status, and its ETag, Cache-Control, Vary, Content-Type
/// and Content-Length.
type Heads = (u16, [Option<String>; 5]);

fn heads(r: &Response) -> Heads {
    let h = |k| heard(r, k);
    let named = ["etag", "cache-control", "vary", "content-type"];
    let [e, cc, v, ct] = named.map(h);
    (r.status().as_u16(), [e, cc, v, ct, h("content-length")])
}

/// A group of PyPI repositories with pip: each project from the first
/// member that has it, its project list both members'; an upload there
/// is refused.
/// The server's own failure is told in words that name nothing of the
/// server: an upload the database does not record answers 500
/// "internal error".
#[test]
fn pypi_error_bodies_name_no_path() {
    if !have("python3") {
        return;
    }
    let s = Server::start();
    let w = repo_token(&s, "py --format pypi");
    let f = make_dist(&dists(&s, "py"), "hello", "1.0.0", "wheel", "", 0);
    no_versions(&s);
    let said = twine_upload(&s.url("/py/"), Some(("__token__", &w)), &f);
    assert_eq!(said, (500, "internal error".to_string()));
}

#[test]
fn group_of_pypi_repositories() {
    if !have_pip() {
        return;
    }
    let s = Server::start();
    repo(&s, "py1 --format pypi");
    repo(&s, "py2 --format pypi");
    repo(&s, "pyg --format pypi -k group -s members=py1,py2");
    let w = token(&s, "w", "py1,py2", true);
    for (r, n, v) in [
        ("py1", "Shared_Pkg", "1.0"),
        ("py2", "Shared_Pkg", "2.0"),
        ("py2", "only-two", "1.0"),
    ] {
        let f = make_dist(&dists(&s, r), n, v, "wheel", "", 0);
        let (st, body) = twine_upload(&s.url(&format!("/{r}/")), Some(("__token__", &w)), &f);
        assert_eq!(st, 200, "{body}");
    }
    let gt = token(&s, "r", "pyg", false);
    let index = format!(
        "http://__token__:{gt}@127.0.0.1:{}/pyg/simple/",
        s.serve_port
    );
    let t = s.dir.path().join("t1");
    succeeded(pip(&["--index-url", &index, "shared-pkg", "only-two"], &t));
    let v = installed(&t, "shared_pkg");
    assert!(v.contains("'1.0'"), "the first member's: {v}");
    assert!(t.join("only_two/__init__.py").is_file());
    let t = s.dir.path().join("t2");
    let (ok, out) = pip(&["--index-url", &index, "shared-pkg==2.0"], &t);
    assert!(!ok, "a later member's version: {out}");
    let (_, list) = get(&s.url("/pyg/simple/"), Some(("__token__", &gt)));
    assert!(
        list.contains("shared-pkg") && list.contains("only-two"),
        "{list}"
    );
    // Uploads go to a member. Refused, and answered (not a connection
    // closed under the upload): to a token that cannot see the group, and
    // in the group's words.
    let f = make_dist(&dists(&s, "g"), "new-pkg", "1.0", "wheel", "", 0);
    let (st, body) = twine_upload(&s.url("/pyg/"), Some(("__token__", &w)), &f);
    assert_eq!(st, 404, "{body}");
    let gw = token(&s, "gw", "pyg", true);
    let (st, body) = twine_upload(&s.url("/pyg/"), Some(("__token__", &gw)), &f);
    let said = (st, body.as_str());
    assert_eq!(said, (405, "pyg is a group: it is read only\n"));
}

/// A PyPI proxy of another pkgpod's index, with pip; a file whose hash
/// is not the page's is refused and not kept.
#[test]
fn pypi_proxy_cache() {
    if !have_pip() {
        return;
    }
    let up = Server::start();
    let ut = repo_token(&up, "py --format pypi -s visibility=public");
    for (v, kind) in [("1.0", "wheel"), ("1.0", "sdist"), ("1.1", "wheel")] {
        let f = make_dist(&dists(&up, "dists"), "Foo.Bar_baz", v, kind, "", 0);
        let (st, body) = twine_upload(&up.url("/py/"), Some(("__token__", &ut)), &f);
        assert_eq!(st, 200, "{body}");
    }
    let s = Server::start();
    let upstream = format!("upstream={}", up.url("/py/simple/"));
    let spec = format!("pp --format pypi -k proxy -s {upstream} -s visibility=public");
    repo(&s, &spec);
    let index = s.url("/pp/simple/");
    let t = s.dir.path().join("t1");
    succeeded(pip(&["--index-url", &index, "foo-bar-baz==1.0"], &t));
    let v = installed(&t, "foo_bar_baz");
    assert!(v.contains("'1.0'"), "{v}");
    // The page links files through here, with their hashes.
    let (_, page) = get(&s.url("/pp/simple/foo-bar-baz/"), None);
    let link = format!("href=\"{}files/foo-bar-baz/foo_bar_baz-1.1-", s.url("/pp/"));
    assert!(page.contains(&link) && page.contains("#sha256="), "{page}");
    assert_eq!(s.json(&["downloads", "pp"])["total"], 1);
    // With the upstream gone, from the cache (pages as they were).
    s.cli(&["repo", "set", "pp", "metadata_minutes=0"]).unwrap();
    drop(up);
    let t = s.dir.path().join("t2");
    succeeded(pip(&["--index-url", &index, "foo-bar-baz==1.0"], &t));
    // A file whose hash is not the page's.
    let (sport, _) = stub_upstream_at(|sport| {
        let doc = serde_json::json!({
            "meta": {"api-version": "1.0"}, "name": "bad",
            "files": [{"filename": "bad-1.0.tar.gz",
                       "url": format!("http://127.0.0.1:{sport}/files/bad-1.0.tar.gz"),
                       "hashes": {"sha256": "0".repeat(64)}}],
        });
        vec![
            ("/simple/bad/".into(), doc.to_string().into_bytes()),
            ("/files/bad-1.0.tar.gz".into(), b"not it".to_vec()),
        ]
    });
    let upstream = format!("upstream=http://127.0.0.1:{sport}/simple/");
    let spec = format!("bp --format pypi -k proxy -s {upstream} -s visibility=public");
    repo(&s, &spec);
    assert_eq!(get(&s.url("/bp/files/bad/bad-1.0.tar.gz"), None).0, 502);
    let cache = s.json(&["cache", "list", "bp"]).to_string();
    assert!(!cache.contains("bad-1.0.tar.gz"), "{cache}");
}

#[test]
fn pypi_with_pip() {
    if !have_pip() {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "py --format pypi");
    let auth = Some(("__token__", tok.as_str()));
    let up = s.url("/py/");
    let d = dists(&s, "dists");
    let w10 = make_dist(&d, "Foo.Bar_baz", "1.0", "wheel", "", 0);
    let (st, body) = twine_upload(&up, auth, &w10);
    assert_eq!(st, 200, "{body}");
    s.cli(&["label", "set", "py", "first"]).unwrap();
    for (v, req) in [("1.1", ""), ("2.0", ">=99")] {
        let w = make_dist(&d, "Foo.Bar_baz", v, "wheel", req, 0);
        assert_eq!(twine_upload(&up, auth, &w).0, 200, "{v}");
    }
    let sd = make_dist(&d, "Foo.Bar_baz", "1.0", "sdist", "", 0);
    let (st, body) = twine_upload(&format!("{up}legacy/"), auth, &sd);
    assert_eq!(st, 200, "{body}");
    // The same file again changes nothing; other content is refused.
    assert_eq!(twine_upload(&up, auth, &w10).0, 200);
    let w10b = make_dist(&dists(&s, "other"), "Foo.Bar_baz", "1.0", "wheel", "", 10);
    let (st, body) = twine_upload(&up, auth, &w10b);
    assert!(st == 400 && body.contains("already exists"), "{st} {body}");
    assert_eq!(twine_upload(&up, None, &w10).0, 401, "anonymous");
    // Bigger than a form's default limit, through the serving listener.
    let big = make_dist(&d, "big-pkg", "1.0", "wheel", "", 3 << 20);
    let (st, body) = twine_upload(&up, auth, &big);
    assert_eq!(st, 200, "{body}");
    let reason = "reason=broken <b>";
    let yank = [
        "op",
        "py",
        "yank",
        "project=foo-bar-baz",
        "version=1.1",
        reason,
        "-y",
    ];
    s.cli(&yank).unwrap();
    // The CLI's upload takes a wheel too.
    let w3 = make_dist(&d, "cli-pkg", "3.0", "wheel", "", 0);
    let out = s.cli(&["upload", "py", w3.to_str().unwrap()]).unwrap();
    assert!(out.contains("added cli-pkg 3.0"), "{out}");

    // The index: HTML as asked, JSON for pip, names normalized.
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let ask = |path: &str, accept: &str| {
        let r = c.get(s.url(path)).basic_auth("__token__", Some(&tok));
        r.header("accept", accept).send().unwrap()
    };
    let r = ask("/py/simple/foo-bar-baz/", "text/html");
    assert_eq!(r.headers()["cache-control"], "private, no-cache");
    let html = r.text().unwrap();
    for has in [
        "data-yanked=\"broken &lt;b&gt;\"",
        "data-requires-python=\"&gt;=99\"",
        "data-core-metadata=\"sha256=",
        "foo_bar_baz-1.0.tar.gz#sha256=",
    ] {
        assert!(html.contains(has), "{has}: {html}");
    }
    let r = ask(
        "/py/simple/foo-bar-baz/",
        &format!("{JSON}, text/html; q=0.01"),
    );
    assert_eq!(r.headers()["content-type"], JSON);
    let j: Value = r.json().unwrap();
    let whl = "foo_bar_baz-1.0-py3-none-any.whl";
    let files = j["files"].as_array().unwrap();
    let wheel = files.iter().find(|f| f["filename"] == whl).unwrap();
    let meta = ask(&format!("/py/files/foo-bar-baz/{whl}.metadata"), "*/*");
    let md = pkgpod_deb::hash::hash_bytes(&meta.bytes().unwrap()).sha256;
    assert_eq!(wheel["core-metadata"]["sha256"], md);
    let r = ask("/py/simple/Foo.Bar_baz/", "text/html");
    assert_eq!(r.status().as_u16(), 308);
    assert_eq!(r.headers()["location"], "/py/simple/foo-bar-baz/");

    let port = s.serve_port;
    let index = format!("http://__token__:{tok}@127.0.0.1:{port}/py/simple/");
    let t = |n: &str| s.dir.path().join(n);
    // pip: the newest it may have (2.0 needs Python 99, 1.1 is yanked);
    // a yanked release when asked for exactly.
    for (n, asked, want) in [
        ("t1", "foo-bar-baz", "'1.0'"),
        ("t2", "foo-bar-baz==1.1", "'1.1'"),
    ] {
        let (ok, out) = pip(&["--index-url", &index, asked], &t(n));
        assert!(ok, "{asked}: {out}");
        let v = installed(&t(n), "foo_bar_baz");
        assert!(v.contains(want), "{asked}: {v}");
    }
    // The label: the index as it was.
    let at = format!("http://__token__:{tok}@127.0.0.1:{port}/py/@first/simple/");
    assert!(!pip(&["--index-url", &at, "foo-bar-baz==1.1"], &t("t3")).0);
    assert!(pip(&["--index-url", &at, "foo-bar-baz==1.0"], &t("t3")).0);
    // Without credentials: nothing.
    let anon = format!("http://127.0.0.1:{port}/py/simple/");
    assert!(!pip(&["--index-url", &anon, "foo-bar-baz"], &t("t4")).0);
    // The big one installs whole.
    succeeded(pip(&["--index-url", &index, "big-pkg"], &t("t5")));
    let pad = std::fs::metadata(t("t5").join("big_pkg/pad.bin")).unwrap();
    assert_eq!(pad.len(), 3 << 20);
    let found = s.json(&["search", "foo"]);
    assert!(found.to_string().contains("(yanked)"), "{found}");
}

/// pypi pages redirect and revalidate as PEP 691 and RFC 9110 ask, at a
/// hosted repository (ph), a proxy (pp) and a group of the two (pg): its
/// own project list and the pages it relays. A name not normalized is a
/// 308 to the normalized one, the name encoded, and one that is nothing
/// normalized (`-`) a 404, before the upstream is asked for anything (it
/// is never asked for its index's `simple//`). Every page, HTML or JSON,
/// varies by Accept, is no-cache, has an ETag of the bytes sent (the
/// HTML's another than the JSON's) and their length, and a HEAD has the
/// GET's headers. An If-None-Match that names the ETag (weakly too, or
/// in a list) or `*` is a 304 keeping the ETag, Cache-Control and Vary,
/// with neither a body nor a Content-Type, by GET and HEAD; another tag
/// gets the page. pip's second install revalidates the page it kept so.
#[test]
fn pypi_pages_redirect_and_revalidate_by_their_etag() {
    if !have("python3") {
        return;
    }
    let s = Server::start();
    let asked = trio(&s);
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let ask = |m: &Method, path: &str, h: &[(&str, &str)]| {
        let mut b = c.request(m.clone(), s.url(path));
        for (k, v) in h {
            b = b.header(*k, *v);
        }
        b.send().unwrap()
    };
    let (get, head) = (Method::GET, Method::HEAD);
    let mut wrong = Vec::new();
    // Before any page is kept: what is a 308 or a 404 asks nothing.
    for repo in ["pp", "pg"] {
        let at = |p: &str| format!("/{repo}/simple/{p}");
        let redirects = [
            (at("Remote_Pkg/"), Some(at("remote-pkg/"))),
            (at("remote.pkg/"), Some(at("remote-pkg/"))),
            (at("REMOTE-PKG"), Some(at("remote-pkg/"))),
            (at("A%3FB/"), Some(at("a%3Fb/"))),
            (at("-/"), None),
            (at("_./"), None),
            (format!("/{repo}/files/-/remote_pkg-1.0.tar.gz"), None),
        ];
        for m in [&get, &head] {
            for (path, to) in &redirects {
                let r = ask(m, path, &[]);
                let got = (r.status().as_u16(), heard(&r, "location"));
                let want = (if to.is_some() { 308 } else { 404 }, to.clone());
                if got != want {
                    wrong.push(format!("{m} {path}: {got:?}, {want:?} expected"));
                }
            }
        }
        let up = asked.lock().unwrap().clone();
        if repo == "pp" && !up.is_empty() {
            wrong.push(format!("the proxy asked its upstream for {up:?}"));
        }
    }
    // A group looks the normalized name up at its proxy member (the
    // upstream asked for that name): never for no name.
    let up = asked.lock().unwrap().clone();
    if up.iter().any(|p| p.contains("//")) {
        wrong.push(format!("the upstream asked for no name: {up:?}"));
    }
    for path in PAGES {
        let mut tags = Vec::new();
        for accept in ["text/html", JSON] {
            let at = format!("{path} {accept}");
            let accepts = ("accept", accept);
            let r = ask(&get, path, &[accepts]);
            let h = heads(&r);
            let body = r.bytes().unwrap();
            let tag = format!("\"{}\"", pkgpod_base::Digest::of(&body).hex());
            let (tagged, cc, vary) = (
                Some(tag.clone()),
                Some("no-cache".into()),
                Some("Accept".into()),
            );
            let want = (
                200,
                [
                    tagged,
                    cc,
                    vary,
                    h.1[3].clone(),
                    Some(body.len().to_string()),
                ],
            );
            if h != want {
                wrong.push(format!("GET {at}: {h:?}, {want:?} expected"));
                continue;
            }
            let r = ask(&head, path, &[accepts]);
            let hh = heads(&r);
            if hh != h || !r.bytes().unwrap().is_empty() {
                wrong.push(format!("HEAD {at}: {hh:?}, {h:?} expected"));
            }
            let weak = format!("W/{tag}");
            let listed = format!("\"other\", {tag}");
            let fresh = [h.1[0].clone(), h.1[1].clone(), h.1[2].clone(), None];
            for m in [&get, &head] {
                for inm in [tag.as_str(), &weak, "*", &listed, "\"other\""] {
                    let r = ask(m, path, &[accepts, ("if-none-match", inm)]);
                    let (st, got) = heads(&r);
                    let b = r.bytes().unwrap();
                    let (want, want_body): (_, &[u8]) = match inm {
                        "\"other\"" if *m == get => ((200, &h.1[..4]), &body),
                        "\"other\"" => ((200, &h.1[..4]), &[]),
                        _ => ((304, &fresh[..]), &[]),
                    };
                    if (st, &got[..4]) != want || b != want_body {
                        let n = b.len();
                        let got = (st, &got[..4]);
                        wrong.push(format!(
                            "{m} {at} If-None-Match {inm}: {got:?} ({n} bytes), {want:?} expected"
                        ));
                    }
                }
            }
            tags.push(tag);
        }
        if tags.len() == 2 && tags[0] == tags[1] {
            wrong.push(format!("{path}: the HTML's ETag is the JSON's"));
        }
    }
    // Asked for with no Accept, as the hosted repository's index.
    for path in ["/ph/simple/", "/ph/simple/hello/"] {
        wrong.extend(index_etag_wrongs(&c, &s.url(path), HTML));
    }
    // pip keeps the page it read (by its ETag) and asks again with it:
    // the second install's page is a 304.
    if have_pip() {
        let cache = s.dir.path().join("pip-cache");
        let index = s.url("/ph/simple/");
        let install = |t: &str| {
            let mut c = Command::new("python3");
            c.args(["-m", "pip", "install", "--isolated", "--no-input"])
                .args(["--disable-pip-version-check", "--no-deps", "-vv"])
                .args(["--trusted-host", "127.0.0.1", "--index-url", &index])
                .arg("--cache-dir")
                .arg(&cache)
                .arg("--target")
                .arg(s.dir.path().join(t));
            outcome(c.arg("hello").output().unwrap())
        };
        succeeded(install("t1"));
        let (ok, out) = install("t2");
        assert!(ok, "{out}");
        let page: Vec<&str> = out
            .lines()
            .filter(|l| l.contains("GET /ph/simple/hello/ "))
            .collect();
        if !page.iter().any(|l| l.contains(" 304")) {
            wrong.push(format!("pip's second install, its page: {page:#?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A pypi page is sent in the form Accept asks for, every Accept line
/// weighed, as one list (RFC 9110, 5.3), not the first alone: PEP 691's
/// HTML name gets that type, the `latest` names are the v1 forms', a
/// quoted comma separates nothing, and a range with more parameters is
/// more specific. At a hosted repository, a proxy, a group's own project
/// list and the pages it relays. A file's link has its project encoded,
/// as a path is: a `?` would cut it.
#[test]
fn pypi_pages_take_the_form_accept_asks_for() {
    if !have("python3") {
        return;
    }
    let s = Server::start();
    trio(&s);
    let pep = "application/vnd.pypi.simple.v1+html";
    let forms: [(&[&str], &str); 12] = [
        (&["text/html; q=0.5", JSON], JSON),
        (&[&format!("{JSON}; q=0.5"), "text/html"], HTML),
        (&[pep], pep),
        (&["application/vnd.pypi.simple.latest+html"], pep),
        (&["application/vnd.pypi.simple.latest+json"], JSON),
        (
            &[&format!("{JSON}; q=0, {pep}; q=0.1, text/html; q=0.01")],
            pep,
        ),
        (&[&format!("application/*, {JSON}; q=0")], pep),
        (&[&format!("text/html, {pep}")], HTML),
        (&["*/*"], HTML),
        (&[""], HTML),
        (
            &[&format!("{JSON}; q=0.5, image/png; x=\"a, text/html, b\"")],
            JSON,
        ),
        (
            &[&format!(
                "text/html; q=0.9, text/html; charset=utf-8; q=0.1, {JSON}; q=0.5"
            )],
            JSON,
        ),
    ];
    let c = reqwest::blocking::Client::new();
    let mut wrong = Vec::new();
    for path in PAGES {
        for (lines, want) in forms {
            let mut b = c.get(s.url(path));
            for l in lines {
                b = b.header("accept", *l);
            }
            let req = b.build().unwrap();
            assert_eq!(req.headers().get_all("accept").iter().count(), lines.len());
            let r = c.execute(req).unwrap();
            let got = (r.status().as_u16(), heard(&r, "content-type"));
            if got != (200, Some(want.to_string())) {
                wrong.push(format!("{path} {lines:?}: {got:?}, {want} expected"));
            }
        }
    }
    let link = format!("{}files/a%3Fb/a_b-1.0.tar.gz", s.url("/pp/"));
    for (accept, has) in [
        ("text/html", format!("href=\"{link}#sha256=")),
        (JSON, format!("\"url\":\"{link}\"")),
    ] {
        let r = c.get(s.url("/pp/simple/a%3Fb/")).header("accept", accept);
        let r = r.send().unwrap();
        let (st, page) = (r.status().as_u16(), r.text().unwrap());
        if st != 200 || !page.contains(&has) {
            wrong.push(format!("{accept} page of a?b: {st}, no {has}: {page}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
