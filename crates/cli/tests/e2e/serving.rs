// SPDX-License-Identifier: AGPL-3.0-only

//! Serving addresses: host pages and indexes, path prefixes, the serving
//! root and the tree gate.

use std::path::PathBuf;
use std::process::Command;

use pkgpod_deb::testutil::have;
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// A request of `path` from the serving listener, for `host`.
fn on_host(s: &Server, m: Method, host: &str, path: &str) -> reqwest::blocking::RequestBuilder {
    let c = reqwest::blocking::Client::new();
    c.request(m, s.url(path)).header("host", host)
}

/// A host page for a host that no address names: its root lists what
/// every serving listener serves without an address, and its link is of
/// the scheme it is served by.
#[test]
fn host_page_of_a_host_without_addresses() {
    let s = Server::start();
    s.add_repo("a files visibility=public");
    s.add_repo("b files visibility=public");
    s.pkgpod("host set plain.test --title Plain");
    let hosts = s.json(&["host", "list"]);
    let h = hosts
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["host"] == "plain.test");
    let h = h.unwrap();
    assert_eq!(h["url"], "http://plain.test/", "{h}");
    assert_eq!(h["repos"], json!(["a", "b"]), "{h}");
    let page = on_host(&s, Method::GET, "plain.test", "/").send().unwrap();
    let page = page.text().unwrap();
    assert!(page.contains("2 repositories"), "{page}");
}

/// A host's root without a repository of its own: a page of its
/// repositories, whatever their format, with a title and Markdown set by
/// server admins.
#[test]
fn host_pages() {
    let s = Server::start();
    let mk = |spec: &str, desc: &str| {
        let name = spec.split(' ').next().unwrap();
        let spec = format!("{spec} urls=http://pkgs.test/{name}/");
        s.add_repo_with(&spec, &[&format!("description={desc}")]);
    };
    mk("tools files visibility=public", "Build tools");
    mk("js npm visibility=public", "JavaScript packages");
    mk("secret files visibility=private", "Not for everyone");
    let page = |auth: Option<(&str, &str)>| {
        let mut r = on_host(&s, Method::GET, "pkgs.test", "/");
        if let Some((u, p)) = auth {
            r = r.basic_auth(u, Some(p));
        }
        let r = r.send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        r.text().unwrap()
    };
    // Every format, each as it is used (an npm registry is not a tree);
    // what the reader may not read is not there, nor how to publish.
    let p = page(None);
    for (text, there) in [
        (r#"<a class="name" href="tools/">tools</a>"#, true),
        (r#"<span class="name">js</span>"#, true),
        ("JavaScript packages", true),
        ("registry=http://pkgs.test/js/", true),
        ("version 1 ·", true),
        ("2 repositories", true),
        ("secret", false),
        ("_authToken", false),
    ] {
        assert_eq!(p.contains(text), there, "{text}: {p}");
    }
    // A title and Markdown above and below, rendered safely.
    let md = s.dir.path().join("head.md");
    let head = "# Team packages\n\nAsk **the team**.\n\n<script>alert(1)</script>\n";
    std::fs::write(&md, head).unwrap();
    let out = s.pkgpod(&format!(
        "host set pkgs.test --title Packages --header {}",
        md.display()
    ));
    assert!(out.contains("page of pkgs.test set"), "{out}");
    s.cli_in(
        &["host", "set", "pkgs.test", "--footer", "-"],
        "Kept by *ops*.",
    )
    .unwrap();
    let p = page(None);
    assert!(p.contains("<title>Packages</title>"), "{p}");
    // A HEAD says the GET's length, notes and all, and sends none of it.
    let r = on_host(&s, Method::HEAD, "pkgs.test", "/").send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let len = r.headers().get("content-length").unwrap();
    assert_eq!(
        len.to_str().unwrap(),
        p.len().to_string(),
        "HEAD: the GET's length"
    );
    assert!(r.bytes().unwrap().is_empty(), "HEAD: no body");
    let (h, list, f) = (
        p.find("<h1>Team packages</h1>").expect("header"),
        p.find(r#"href="tools/""#).unwrap(),
        p.find("Kept by <em>ops</em>").expect("footer"),
    );
    assert!(h < list && list < f, "{p}");
    let ok = p.contains("&lt;script&gt;") && !p.contains("<script");
    assert!(ok, "{p}");
    // The admin sees the private one too.
    let pw = admin_password(&s);
    let p = page(Some(("admin", &pw)));
    let ok = p.contains("Not for everyone") && p.contains("3 repositories");
    assert!(ok, "{p}");
    // Listed with its page; shown as written; removed.
    let l = s.pkgpod("host list");
    let ok = l.contains("pkgs.test") && l.contains("Packages, header, footer");
    assert!(ok, "{l}");
    let sh = s.pkgpod("host show pkgs.test");
    assert!(sh.contains("# Team packages"), "{sh}");
    s.pkgpod("host delete pkgs.test -y");
    let p = page(None);
    let cleared = !p.contains("Team packages") && p.contains("<title>pkgs.test</title>");
    assert!(cleared, "{p}");
    // A host whose root is a repository: that answers there.
    mk("root files visibility=public", "The top");
    s.pkgpod("repo set root urls=http://pkgs.test/");
    let l = s.pkgpod("host list");
    assert!(l.contains("repository root"), "{l}");
    let p = page(None);
    let ok = !p.contains("repositories</div>");
    assert!(ok, "the repository's own listing: {p}");
}

/// A host's index lists the repositories its caller may read: another
/// list to another caller at the same URL. A cache in between keeps it
/// for no one else, whoever asked (a listener's root, a host's shared
/// prefix), its HEAD as its GET.
#[test]
fn host_index_is_private_to_each_caller() {
    let s = Server::start();
    s.add_repo("hello files visibility=public");
    s.add_repo("acme files visibility=private");
    s.add_repo("el9 files visibility=public urls=http://pkgs.test/dnf/el9/");
    let pw = admin_password(&s);
    let c = reqwest::blocking::Client::new();
    let ask = |m: Method, host: Option<&str>, path: &str, login: bool| {
        let mut r = c.request(m, s.url(path));
        if let Some(h) = host {
            r = r.header("host", h);
        }
        if login {
            r = r.basic_auth("admin", Some(&pw));
        }
        seen(r.send().unwrap())
    };
    // The list is the caller's.
    let anon = ask(Method::GET, None, "/", false);
    let admin = ask(Method::GET, None, "/", true);
    assert!(
        !anon.body.contains("acme") && admin.body.contains("acme"),
        "anonymous: {}\nadmin: {}",
        anon.body,
        admin.body
    );
    for (host, path) in [(None, "/"), (Some("pkgs.test"), "/dnf/")] {
        for m in [Method::GET, Method::HEAD] {
            for login in [false, true] {
                let r = ask(m.clone(), host, path, login);
                let what = format!("{m} {host:?} {path} login {login}");
                assert_eq!(r.status, 200, "{what}: {}", r.body);
                assert_eq!(r.cache, "private, no-cache", "{what}");
                let vary = r.vary.split(',').any(|v| v.trim() == "Authorization");
                assert!(vary, "{what}: Vary {:?}", r.vary);
            }
        }
    }
}

/// A host's shared prefix above repositories its caller may read none
/// of is answered as a path with nothing there, whatever the method,
/// to an anonymous caller and to one logged in without a role: its
/// status, headers and body alike. One who may read a repository under
/// it is shown that one; a prefix over a public and a private one lists
/// the public one to anyone.
#[test]
fn host_prefix_index_of_nothing_readable_is_as_nothing_there() {
    let s = Server::start();
    s.add_repo("acme files visibility=private urls=http://pkgs.test/team/acme/");
    s.add_repo("hello files visibility=public urls=http://pkgs.test/mixed/hello/");
    s.add_repo("secret files visibility=private urls=http://pkgs.test/mixed/secret/");
    s.add_user("dev", &[]);
    s.add_user("rd", &[("acme", "read")]);
    let ask = |m: &str, path: &str, who: Option<&str>| {
        let m = Method::from_bytes(m.as_bytes()).unwrap();
        let mut r = on_host(&s, m, "pkgs.test", path);
        if let Some(u) = who {
            r = r.basic_auth(u, Some(format!("{u}-password")));
        }
        let r = r.send().unwrap();
        let mut headers: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        headers.sort();
        (r.status().as_u16(), headers, r.text().unwrap_or_default())
    };
    for who in [None, Some("dev")] {
        for m in ["GET", "HEAD", "PUT", "POST", "DELETE", "PATCH", "OPTIONS"] {
            for (prefix, none) in [("/team/", "/nothing/"), ("/team", "/nothing")] {
                let at = ask(m, prefix, who);
                assert_eq!(at, ask(m, none, who), "{m} {prefix} {who:?}");
                if m == "GET" {
                    assert_eq!(at.0, 404, "{prefix} {who:?}");
                }
            }
        }
    }
    let (st, _, body) = ask("GET", "/team/", Some("rd"));
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("acme"), "{body}");
    for who in [None, Some("dev")] {
        let (st, _, body) = ask("GET", "/mixed/", who);
        assert_eq!(st, 200, "{who:?}: {body}");
        let ok = body.contains("hello") && !body.contains("secret");
        assert!(ok, "{who:?}: {body}");
    }
}

/// A host's root lists what its caller may read the same way on every
/// host: the addresses there it may read, and with none of them the
/// repositories without an address it may read. A host whose addresses
/// are all private lists an anonymous caller, and one logged in without
/// a role, what a host without addresses does, headers and all (the
/// host's name aside), so it tells nothing of its addresses; a reader
/// of one is shown that one, and a host with a public address shows
/// that one to anyone. A HEAD has the GET's headers.
#[test]
fn host_root_lists_alike_on_every_host() {
    let s = Server::start();
    s.add_repo("acme files visibility=private urls=http://priv.test/acme/");
    s.add_repo("open files visibility=public urls=http://pubs.test/open/");
    s.add_repo("shut files visibility=private urls=http://pubs.test/shut/");
    s.add_repo("hello files visibility=public");
    s.add_repo("secret files visibility=private");
    s.add_user("dev", &[]);
    s.add_user("rd", &[("acme", "read")]);
    // (status, the headers but Date, sorted, the body)
    let ask = |m: Method, host: &str, who: Option<&str>| {
        let mut r = on_host(&s, m, host, "/");
        if let Some(u) = who {
            r = r.basic_auth(u, Some(format!("{u}-password")));
        }
        let r = r.send().unwrap();
        let mut headers: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        headers.sort();
        (r.status().as_u16(), headers, r.text().unwrap_or_default())
    };
    // The repositories a page lists, by their names' elements.
    let listed = |body: &str| -> Vec<&str> {
        let names = ["acme", "hello", "open", "secret", "shut"];
        let named = |n: &&str| body.contains(&format!(">{n}</"));
        names.into_iter().filter(named).collect()
    };
    for who in [None, Some("dev")] {
        let get = ask(Method::GET, "priv.test", who);
        let mut nothing = ask(Method::GET, "none.test", who);
        nothing.2 = nothing.2.replace("none.test", "priv.test");
        assert_eq!(get.0, 200, "{who:?}: {}", get.2);
        assert_eq!(get, nothing, "{who:?}");
        assert_eq!(listed(&get.2), ["hello"], "{who:?}: {}", get.2);
        let head = ask(Method::HEAD, "priv.test", who);
        assert_eq!(head, (200, get.1.clone(), String::new()), "HEAD {who:?}");
        let pubs = ask(Method::GET, "pubs.test", who);
        assert_eq!(listed(&pubs.2), ["open"], "{who:?}: {}", pubs.2);
    }
    let (st, _, body) = ask(Method::GET, "priv.test", Some("rd"));
    assert_eq!((st, listed(&body)), (200, vec!["acme"]), "{body}");
    let (st, _, body) = ask(Method::GET, "none.test", Some("rd"));
    assert_eq!((st, listed(&body)), (200, vec!["hello"]), "{body}");
}

#[test]
fn v2_paths_stay_with_file_trees() {
    let s = Server::start();
    s.add_repo("ft files visibility=public urls=http://files.test/");
    let tok = s.add_token("ci --repos ft --write");
    let on = |m: Method, path: &str| on_host(&s, m, "files.test", path);
    // Anonymous writes get 401 (clients send credentials after it).
    let r = on(Method::PUT, "/v2/readme.txt").body("x").send().unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert!(r.headers().contains_key("www-authenticate"));
    let r = on(Method::PUT, "/v2/readme.txt").basic_auth("token", Some(&tok));
    let r = r.body("a file under v2/").send().unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    let check = || {
        let r = on(Method::GET, "/v2/readme.txt").send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.text().unwrap(), "a file under v2/");
        let r = on(Method::GET, "/v2/").send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert!(r.text().unwrap().contains("readme.txt"));
    };
    check();
    // An OCI repository without an address (reached on every host) does
    // not take them over.
    s.add_repo("o oci");
    check();
    let (st, _) = get(&s.url("/v2/"), None);
    assert_eq!(st, 401, "the registry on other hosts");
}

#[test]
fn serving_root_links_trees_and_names_registries() {
    let s = Server::start();
    let trees = "deb files pypi apk rpm helm maven conda cran gems arch ipk";
    let registries = "npm oci cargo nuget composer terraform galaxy conan swift pub go";
    for f in trees.split(' ') {
        let sign = if f == "deb" { "sign=false" } else { "" };
        s.add_repo(&format!("tree-{f} {f} visibility=public {sign}"));
    }
    for f in registries.split(' ') {
        s.add_repo(&format!("reg-{f} {f} visibility=public"));
    }
    s.add_repo("hidden-oci oci");
    // Every repository there: a tree linked to be browsed, a registry
    // named with how its clients use it; a private one not to strangers.
    let (st, root) = get(&s.url("/"), None);
    assert_eq!(st, 200);
    for f in trees.split(' ') {
        assert!(root.contains(&format!("href=\"tree-{f}/\"")), "{f}: {root}");
    }
    for f in registries.split(' ') {
        let name = format!("reg-{f}");
        assert!(
            root.contains(&format!("<span class=\"name\">{name}</span>"))
                && !root.contains(&format!("href=\"{name}/\"")),
            "{name}: {root}"
        );
    }
    assert!(!root.contains("hidden-oci"), "{root}");
    for (path, says) in [
        ("/reg-oci/", "docker pull 127.0.0.1:"),
        ("/reg-oci/", "/reg-oci/<image>:<tag>"),
        ("/reg-npm/", "npm install --registry http://127.0.0.1:"),
        ("/reg-cargo/", "index = \"sparse+http://127.0.0.1:"),
        ("/reg-go/", "GOPROXY=http://127.0.0.1:"),
    ] {
        let (st, note) = get(&s.url(path), None);
        assert!(st == 200 && note.contains(says), "{path}: {st} {note}");
    }
    let (st, _) = get(&s.url("/reg-oci/x/_tags/"), None);
    assert_eq!(st, 404, "the stored tree is not served");
    let (st, _) = get(&s.url("/hidden-oci/"), None);
    assert_eq!(st, 401, "a private registry's address says nothing");
}

#[test]
fn addresses_with_a_path_prefix() {
    let s = Server::start();
    s.add_repo("team oci visibility=public urls=http://reg.test/team/");
    s.add_repo("rs cargo visibility=public urls=http://crates.test/team/");
    s.add_repo("feed nuget visibility=public urls=http://nuget.test/feeds/main/");
    let tok = s.add_token("ci --repos team --write");
    // OCI: /v2/ stays at the host's root; the address's path starts the
    // image's name (reg.test/team/app).
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: Some("reg.test"),
    };
    let cfg = reg.blob("team/app", b"{}");
    let layer = reg.blob("team/app", b"layer");
    let manifest = image_manifest(&cfg, &[(&layer, 5)], None);
    let (st, out) = reg.manifest("team/app", "1.0", OCI_M, &manifest);
    assert_eq!(st, 201, "{out}");
    let tags = |reg: &Reg, path: &str| reg.req(Method::GET, path).send().unwrap();
    let r = tags(&reg, "/v2/team/app/tags/list");
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().unwrap().contains("1.0"));
    let st = tags(&reg, "/team/v2/app/tags/list").status().as_u16();
    assert_ne!(st, 200, "not the registry under the path");
    let elsewhere = Reg { host: None, ..reg };
    let st = tags(&elsewhere, "/v2/team/app/tags/list").status().as_u16();
    assert_ne!(st, 200, "an address is its host's only");
    // cargo and NuGet hand their clients URLs under the address.
    let on = |host: &str, path: &str| -> Value {
        let r = on_host(&s, Method::GET, host, path).send().unwrap();
        r.json().unwrap()
    };
    let cfg = on("crates.test", "/team/index/config.json");
    assert_eq!(cfg["dl"], "http://crates.test/team/api/v1/crates", "{cfg}");
    assert_eq!(cfg["api"], "http://crates.test/team");
    let idx = on("nuget.test", "/feeds/main/index.json");
    for r in idx["resources"].as_array().unwrap() {
        let id = r["@id"].as_str().unwrap();
        assert!(id.starts_with("http://nuget.test/feeds/main/"), "{id}");
    }
}

/// The files of `s`'s stores (blobs, and uploads being written), with
/// their sizes: what a refused upload leaves as it was.
fn store_files(s: &Server) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut dirs = vec![s.dir.path().join("data")];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.components().any(|c| c.as_os_str() == "store") {
                out.push((p, e.metadata().map(|m| m.len()).unwrap_or(0)));
            }
        }
    }
    out.sort();
    out
}

/// A PUT under a label's path is refused before its body is read: a
/// labelled version is read only (405, an anonymous caller asked to log
/// in first), a label not there is not found (404, as a read of it
/// is). Nothing of the body is stored and no version gets a package;
/// the repository's own address takes uploads as before.
#[test]
fn tree_gate_label_puts_are_refused_before_their_body() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    s.add_repo("php composer visibility=public");
    s.add_repo("f files visibility=public");
    let tok = s.add_token("ci --repos php,f --write");
    let rtok = s.add_token("ro --repos php,f");
    let work = s.dir.path().join("treegate");
    let zip = |name: &str| {
        let d = work.join(name).join("pkg");
        std::fs::create_dir_all(&d).unwrap();
        let json = format!(r#"{{"name": "acme/{name}"}}"#);
        std::fs::write(d.join("composer.json"), json).unwrap();
        let zip = work.join(format!("{name}.zip"));
        let mut c = Command::new("zip");
        let ok = c
            .arg("-qr")
            .arg(&zip)
            .arg("pkg")
            .current_dir(work.join(name));
        assert!(ok.status().unwrap().success());
        std::fs::read(zip).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let put = |path: &str, token: Option<&str>, body: Vec<u8>| {
        let mut b = c.put(s.url(path)).body(body);
        if let Some(t) = token {
            b = b.basic_auth("token", Some(t));
        }
        let r = b.send().unwrap();
        let challenge = r.headers().contains_key("www-authenticate");
        (r.status().as_u16(), challenge, r.text().unwrap())
    };
    let (st, _, out) = put("/php/upload?version=1.0.0", Some(&tok), zip("hello"));
    assert_eq!(st, 201, "{out}");
    let (st, _, out) = put("/f/a.txt", Some(&tok), b"a".to_vec());
    assert_eq!(st, 201, "{out}");
    s.pkgpod("label set php first");
    s.pkgpod("label set f first");
    let before = store_files(&s);
    let l = zip("l");
    // (path, a writer's, a reader's, an anonymous caller's)
    for (path, writer, reader, anon) in [
        ("/php/@first/l.zip?version=1.0.0", 405, 405, 401),
        ("/php/@nope/l.zip?version=1.0.0", 404, 404, 404),
        ("/php/@1/l.zip?version=1.0.0", 405, 405, 401),
        ("/f/@first/b.txt", 405, 405, 401),
        ("/f/@nope/b.txt", 404, 404, 404),
    ] {
        for (who, token, want) in [
            ("writer", Some(tok.as_str()), writer),
            ("reader", Some(rtok.as_str()), reader),
            ("anonymous", None, anon),
        ] {
            let (st, challenge, out) = put(path, token, l.clone());
            assert_eq!((st, challenge), (want, want == 401), "{path} {who}: {out}");
        }
    }
    assert_eq!(store_files(&s), before, "a refused PUT kept its body");
    // No version has the package, nor the file.
    for p in ["/php/packages.json", "/php/@first/packages.json"] {
        let v: Value = c.get(s.url(p)).send().unwrap().json().unwrap();
        assert_eq!(v["available-packages"], json!(["acme/hello"]), "{p}: {v}");
    }
    for p in ["/f/b.txt", "/f/@first/b.txt", "/f/@nope/b.txt"] {
        assert_eq!(get(&s.url(p), None).0, 404, "{p}");
    }
    // The repository's address still takes an upload.
    let (st, _, out) = put("/php/upload?version=1.0.0", Some(&tok), l);
    assert_eq!(st, 201, "{out}");
}

/// An upload by PUT larger than its format takes (a Helm chart over its
/// 256 MiB) is refused as the body passes the limit, and nothing of it
/// is kept: not stored, not left half written.
#[test]
fn tree_gate_upload_over_the_formats_limit_keeps_nothing() {
    use std::io::Read;
    let s = Server::start();
    s.add_repo("charts helm");
    let tok = s.add_token("ci --repos charts --write");
    let before = store_files(&s);
    let limit: u64 = 256 << 20;
    let n = limit + 1;
    let body = reqwest::blocking::Body::sized(std::io::repeat(0).take(n), n);
    let r = reqwest::blocking::Client::new().put(s.url("/charts/huge-0.1.0.tgz"));
    let r = r.basic_auth("token", Some(&tok)).body(body).send().unwrap();
    let st = r.status().as_u16();
    let out = r.text().unwrap();
    assert_eq!(store_files(&s), before, "{st} {out}");
    assert_eq!(st, 400, "{out}");
    assert!(out.contains(&format!("larger than {limit} bytes")), "{out}");
}

/// What a 405 allows: a host's index (here listing a public repository)
/// is read only whatever the method (GET, HEAD); /v2/ where no registry
/// answers takes only what a repository there might (GET, HEAD, PUT). A
/// Conan remote at a host's root answers its own API under /v2/, a
/// DELETE too.
#[test]
fn tree_gate_405s_say_what_they_allow() {
    let s = Server::start();
    s.add_repo("f files visibility=public");
    s.add_repo("cpp conan urls=http://conan.test/");
    let tok = s.add_token("ci --repos cpp --write");
    let c = reqwest::blocking::Client::new();
    let ask = |m: &str, p: &str| {
        let m = Method::from_bytes(m.as_bytes()).unwrap();
        let r = c.request(m, s.url(p)).send().unwrap();
        let allow = r
            .headers()
            .get("allow")
            .map(|v| v.to_str().unwrap().to_string());
        (r.status().as_u16(), allow)
    };
    for m in ["PATCH", "OPTIONS", "PUT", "POST", "DELETE"] {
        assert_eq!(ask(m, "/"), (405, Some("GET, HEAD".into())), "{m} /");
    }
    for m in ["PATCH", "OPTIONS", "POST", "DELETE"] {
        let want = (405, Some("GET, HEAD, PUT".into()));
        assert_eq!(ask(m, "/v2/img/blobs/x"), want, "{m} /v2/img/blobs/x");
    }
    // A revision put at the Conan root, removed, not there any more.
    let rev = "/v2/conans/hello/1.0/_/_/revisions/0123abcd";
    let at_root = |m: Method, p: &str, body: &str| {
        let r = on_host(&s, m, "conan.test", p).bearer_auth(&tok);
        let r = r.body(body.to_string()).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for (f, body) in [
        ("conanfile.py", "from conan import ConanFile\n"),
        ("conanmanifest.txt", "1\n"),
    ] {
        let (st, out) = at_root(Method::PUT, &format!("{rev}/files/{f}"), body);
        assert_eq!(st, 201, "{f}: {out}");
    }
    let (st, out) = at_root(Method::DELETE, rev, "");
    assert!((200..300).contains(&st), "DELETE {rev}: {st} {out}");
    let (st, out) = at_root(Method::GET, "/v2/conans/hello/1.0/_/_/revisions", "");
    assert_eq!(st, 404, "{out}");
}

/// What an anonymous page holds that would load anything: a script, a
/// stylesheet or an image from anywhere (its style is inline).
fn loads_of(page: &str) -> Vec<String> {
    let mut out = Vec::new();
    for not in ["<script", "<link", " src=", "url(", "@import", "<iframe"] {
        if page.contains(not) {
            out.push(not.to_string());
        }
    }
    out
}

/// A repository's root, to anyone who reads it: what it is, how to use
/// it in ways to pick (no script), its signing key's fingerprint and
/// what its Release files say, its packages by dist, then its files;
/// nothing of publishing or tokens to a public repository's readers,
/// and nothing loaded from anywhere. A label's address and another
/// directory are plain listings; a private repository's root says
/// nothing to a stranger.
#[test]
fn console_public_root_page_of_a_repository() {
    let s = Server::start();
    s.cli(&["key", "generate", "main", "acme <acme@example.invalid>"])
        .unwrap();
    s.add_repo_with(
        "web deb visibility=public origin=Acme valid_days=7",
        &["description=Our <b>tools</b>"],
    );
    s.pkgpod("op web dist-set name=noble -y");
    s.pkgpod("op web dist-set name=jammy -y");
    if have("dpkg-deb") {
        let deb = pkgpod_deb::testutil::build_deb(s.dir.path(), "hello", "1.0", "all", "gzip", "");
        s.pkgpod(&format!("upload web {} -s dists=noble", deb.display()));
    }
    s.pkgpod("label set web stable");
    let fpr = s.json(&["key", "list"])[0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, page) = get(&s.url("/web/"), None);
    assert_eq!(st, 200, "{page}");
    let four = fpr[..4].to_string();
    for want in [
        "<title>web</title>",
        "<h1>web</h1>",
        "<span class=\"fmt\">Debian</span>",
        "<span class=\"pill ok\">signed</span>",
        "Our &#60;b&#62;tools&#60;/b&#62;",
        "<h2>Use this repository</h2>",
        "<input type=\"radio\" name=\"way\" id=\"way-steps\" checked>",
        "id=\"way-deb822\"",
        "id=\"way-pin\"",
        "@stable/",
        "Signed with</span> <span class=\"mono\">",
        &four,
        "<a href=\"key.asc\">key.asc</a>",
        "<dt>Origin</dt><dd>Acme</dd>",
        "<dt>Valid-Until</dt><dd>7 days after each signing</dd>",
        "<table class=\"list\">",
        "href=\"dists/\"",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    for not in [
        "<b>tools</b>",
        "Upload",
        "upload/?dists",
        "&#60;token&#62;",
        "token:",
        "main ·",
    ] {
        assert!(!page.contains(not), "{not}: {page}");
    }
    assert!(loads_of(&page).is_empty(), "{:?}", loads_of(&page));
    if have("dpkg-deb") {
        let ok = page.contains("<td><b>hello</b></td><td class=\"mono\">1.0</td><td class=\"mono\">noble/main all</td>")
            && page.contains("href=\"?dist=jammy\"");
        assert!(ok, "{page}");
        let (_, jammy) = get(&s.url("/web/?dist=jammy"), None);
        let ok = jammy.contains("href=\"?dist=jammy\" aria-current=\"true\"")
            && !jammy.contains("<td><b>hello</b>")
            && jammy.contains(" jammy main");
        assert!(ok, "{jammy}");
    }
    // A HEAD says the GET's length.
    let r = reqwest::blocking::Client::new()
        .head(s.url("/web/"))
        .send()
        .unwrap();
    assert_eq!(
        r.headers()["content-length"].to_str().unwrap(),
        page.len().to_string()
    );
    // A label's root and a directory: listings, in the same design.
    for p in ["/web/@stable/", "/web/dists/"] {
        let (st, l) = get(&s.url(p), None);
        assert_eq!(st, 200, "{p}: {l}");
        let ok = l.contains("<table class=\"list\">")
            && !l.contains("Use this repository")
            && loads_of(&l).is_empty();
        assert!(ok, "{p}: {l}");
    }
    // A private repository: nothing to a stranger, its page to a reader,
    // with what its readers need (a login) and tagged.
    s.add_repo("acme deb visibility=private sign=false");
    let (st, said) = get(&s.url("/acme/"), None);
    assert!(st == 401 && !said.contains("acme deb"), "{st} {said}");
    s.add_user("dev", &[("acme", "read")]);
    let (st, own) = get(&s.url("/acme/"), Some(("dev", "dev-password")));
    let ok = st == 200
        && own.contains("<span class=\"tag\">private</span>")
        && own.contains("machine http")
        && !own.contains("signed</span>");
    assert!(ok, "{st} {own}");
    // A host's page, in the same design and loading nothing either.
    s.add_repo("tools files visibility=public urls=http://pkgs.test/tools/");
    let page = on_host(&s, Method::GET, "pkgs.test", "/")
        .send()
        .unwrap()
        .text()
        .unwrap();
    let ok = page.contains("<h1>pkgs.test</h1>")
        && page.contains("<a class=\"name\" href=\"tools/\">tools</a>")
        && page.contains("<header class=\"bar\">");
    assert!(ok, "{page}");
    assert!(loads_of(&page).is_empty(), "{page}");
}
