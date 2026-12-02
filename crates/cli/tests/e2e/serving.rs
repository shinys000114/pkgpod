// SPDX-License-Identifier: AGPL-3.0-only

//! Serving addresses: host pages and indexes, path prefixes, the serving
//! root and the tree gate.

use std::path::PathBuf;
use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;

/// A host page for a host that no address names: its root lists what
/// every serving listener serves without an address, and its link is of
/// the scheme it is served by.
#[test]
fn host_page_of_a_host_without_addresses() {
    let s = Server::start();
    for name in ["a", "b"] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "files",
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    s.cli(&["host", "set", "plain.test", "--title", "Plain"])
        .unwrap();
    let hosts = s.json(&["host", "list"]);
    let h = hosts
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["host"] == "plain.test")
        .unwrap();
    assert_eq!(h["url"], "http://plain.test/", "{h}");
    assert_eq!(h["repos"], json!(["a", "b"]), "{h}");
    let page = reqwest::blocking::Client::new()
        .get(s.url("/"))
        .header("host", "plain.test")
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(page.contains("2 repositories"), "{page}");
}

/// A host's root without a repository of its own: a page of its
/// repositories, whatever their format, with a title and Markdown set by
/// server admins.
#[test]
fn host_pages() {
    let s = Server::start();
    let mk = |name: &str, f: &str, public: bool, desc: &str| {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            f,
            "-s",
            &format!("urls=http://pkgs.test/{name}/"),
            "-s",
            &visibility_of(public),
            "-s",
            &format!("description={desc}"),
        ])
        .unwrap();
    };
    mk("tools", "files", true, "Build tools");
    mk("js", "npm", true, "JavaScript packages");
    mk("secret", "files", false, "Not for everyone");
    let c = reqwest::blocking::Client::new();
    let page = |auth: Option<(&str, &str)>| {
        let mut r = c.get(s.url("/")).header("host", "pkgs.test");
        if let Some((u, p)) = auth {
            r = r.basic_auth(u, Some(p));
        }
        let r = r.send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        r.text().unwrap()
    };
    // Every format, each as it is used; what the reader may not read is
    // not there.
    let p = page(None);
    assert!(
        p.contains(r#"<a class="name" href="tools/">tools</a>"#),
        "{p}"
    );
    assert!(
        p.contains(r#"<span class="name">js</span>"#),
        "an npm registry is not a tree: {p}"
    );
    assert!(
        p.contains("JavaScript packages") && p.contains("registry=http://pkgs.test/js/"),
        "{p}"
    );
    assert!(p.contains("version 1 ·"), "{p}");
    assert!(!p.contains("secret") && p.contains("2 repositories"), "{p}");
    assert!(
        !p.contains("_authToken"),
        "how to publish is not for readers: {p}"
    );
    // A title and Markdown above and below, rendered safely.
    let md = s.dir.path().join("head.md");
    std::fs::write(
        &md,
        "# Team packages\n\nAsk **the team**.\n\n<script>alert(1)</script>\n",
    )
    .unwrap();
    let out = s
        .cli(&[
            "host",
            "set",
            "pkgs.test",
            "--title",
            "Packages",
            "--header",
            md.to_str().unwrap(),
        ])
        .unwrap();
    assert!(out.contains("page of pkgs.test set"), "{out}");
    s.cli_in(
        &["host", "set", "pkgs.test", "--footer", "-"],
        "Kept by *ops*.",
    )
    .unwrap();
    let p = page(None);
    assert!(p.contains("<title>Packages</title>"), "{p}");
    // A HEAD says the GET's length, notes and all, and sends none of it.
    let r = c
        .head(s.url("/"))
        .header("host", "pkgs.test")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(
        r.headers()
            .get("content-length")
            .map(|v| v.to_str().unwrap().to_string()),
        Some(p.len().to_string()),
        "HEAD: the GET's length"
    );
    assert!(r.bytes().unwrap().is_empty(), "HEAD: no body");
    let (h, list, f) = (
        p.find("<h1>Team packages</h1>").expect("header"),
        p.find(r#"href="tools/""#).unwrap(),
        p.find("Kept by <em>ops</em>").expect("footer"),
    );
    assert!(h < list && list < f, "{p}");
    assert!(
        p.contains("&lt;script&gt;") && !p.contains("<script"),
        "{p}"
    );
    // The admin sees the private one too.
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let p = page(Some(("admin", pw.trim())));
    assert!(
        p.contains("Not for everyone") && p.contains("3 repositories"),
        "{p}"
    );
    // Listed with its page; shown as written; removed.
    let l = s.cli(&["host", "list"]).unwrap();
    assert!(
        l.contains("pkgs.test") && l.contains("Packages, header, footer"),
        "{l}"
    );
    let sh = s.cli(&["host", "show", "pkgs.test"]).unwrap();
    assert!(sh.contains("# Team packages"), "{sh}");
    s.cli(&["host", "clear", "pkgs.test"]).unwrap();
    let p = page(None);
    assert!(
        !p.contains("Team packages") && p.contains("<title>pkgs.test</title>"),
        "{p}"
    );
    // A host whose root is a repository: that answers there.
    mk("root", "files", true, "The top");
    s.cli(&["repo", "set", "root", "urls=http://pkgs.test/"])
        .unwrap();
    let l = s.cli(&["host", "list"]).unwrap();
    assert!(l.contains("repository root"), "{l}");
    let p = page(None);
    assert!(
        !p.contains("repositories</div>"),
        "the repository's own listing: {p}"
    );
}

/// A host's index lists the repositories its caller may read: another
/// list to another caller at the same URL. A cache in between keeps it
/// for no one else, whoever asked (a listener's root, a host's shared
/// prefix), its HEAD as its GET.
#[test]
fn host_index_is_private_to_each_caller() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "hello",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "acme",
        "-f",
        "files",
        "-s",
        "visibility=private",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "el9",
        "-f",
        "files",
        "-s",
        "visibility=public",
        "-s",
        "urls=http://pkgs.test/dnf/el9/",
    ])
    .unwrap();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let c = reqwest::blocking::Client::new();
    let ask = |m: reqwest::Method, host: Option<&str>, path: &str, login: bool| {
        let mut r = c.request(m, s.url(path));
        if let Some(h) = host {
            r = r.header("host", h);
        }
        if login {
            r = r.basic_auth("admin", Some(pw.trim()));
        }
        seen(r.send().unwrap())
    };
    // The list is the caller's.
    let anon = ask(reqwest::Method::GET, None, "/", false);
    let admin = ask(reqwest::Method::GET, None, "/", true);
    assert!(
        !anon.body.contains("acme") && admin.body.contains("acme"),
        "anonymous: {}\nadmin: {}",
        anon.body,
        admin.body
    );
    for (host, path) in [(None, "/"), (Some("pkgs.test"), "/dnf/")] {
        for m in [reqwest::Method::GET, reqwest::Method::HEAD] {
            for login in [false, true] {
                let r = ask(m.clone(), host, path, login);
                let what = format!("{m} {host:?} {path} login {login}");
                assert_eq!(r.status, 200, "{what}: {}", r.body);
                assert_eq!(r.cache, "private, no-cache", "{what}");
                assert!(
                    r.vary.split(',').any(|v| v.trim() == "Authorization"),
                    "{what}: Vary {:?}",
                    r.vary
                );
            }
        }
    }
}

/// A host's index is read only: a write to it is refused saying what
/// it answers.
#[test]
fn host_index_refuses_writes_with_allow() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "hello",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    for m in [
        reqwest::Method::POST,
        reqwest::Method::PUT,
        reqwest::Method::DELETE,
    ] {
        let r = c.request(m.clone(), s.url("/")).send().unwrap();
        assert_eq!(r.status().as_u16(), 405, "{m}");
        assert_eq!(
            r.headers()
                .get("allow")
                .map(|v| v.to_str().unwrap().to_string()),
            Some("GET, HEAD".to_string()),
            "{m}: Allow"
        );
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
    for (name, vis, url) in [
        ("acme", "private", "http://pkgs.test/team/acme/"),
        ("hello", "public", "http://pkgs.test/mixed/hello/"),
        ("secret", "private", "http://pkgs.test/mixed/secret/"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "files",
            "-s",
            &format!("visibility={vis}"),
            "-s",
            &format!("urls={url}"),
        ])
        .unwrap();
    }
    for u in ["dev", "rd"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    s.cli(&["grant", "set", "acme", "user:rd", "read"]).unwrap();
    let c = reqwest::blocking::Client::new();
    let ask = |m: &str, path: &str, who: Option<&str>| {
        let m = reqwest::Method::from_bytes(m.as_bytes()).unwrap();
        let mut r = c.request(m, s.url(path)).header("host", "pkgs.test");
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
        assert!(
            body.contains("hello") && !body.contains("secret"),
            "{who:?}: {body}"
        );
    }
}

#[test]
fn v2_paths_stay_with_file_trees() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "ft",
        "-f",
        "files",
        "-s",
        "visibility=public",
        "-s",
        "urls=http://files.test/",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "ft", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let on_host =
        |m: reqwest::Method, path: &str| c.request(m, s.url(path)).header("host", "files.test");
    // Anonymous writes get 401 (clients send credentials after it).
    let r = on_host(reqwest::Method::PUT, "/v2/readme.txt")
        .body("x")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert!(r.headers().contains_key("www-authenticate"));
    let r = on_host(reqwest::Method::PUT, "/v2/readme.txt")
        .basic_auth("token", Some(&tok))
        .body("a file under v2/")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    let check = || {
        let r = on_host(reqwest::Method::GET, "/v2/readme.txt")
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.text().unwrap(), "a file under v2/");
        let r = on_host(reqwest::Method::GET, "/v2/").send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert!(r.text().unwrap().contains("readme.txt"));
    };
    check();
    // An OCI repository without an address (reached on every host) does
    // not take them over.
    s.cli(&["repo", "create", "o", "-f", "oci"]).unwrap();
    check();
    let r = c.get(s.url("/v2/")).send().unwrap();
    assert_eq!(r.status().as_u16(), 401, "the registry on other hosts");
}

#[test]
fn serving_root_links_trees_and_names_registries() {
    let s = Server::start();
    for (name, format) in [
        ("tree-deb", "deb"),
        ("tree-files", "files"),
        ("tree-pypi", "pypi"),
        ("tree-apk", "apk"),
        ("tree-rpm", "rpm"),
        ("tree-helm", "helm"),
        ("tree-maven", "maven"),
        ("tree-conda", "conda"),
        ("tree-cran", "cran"),
        ("tree-gems", "gems"),
        ("tree-arch", "arch"),
        ("tree-ipk", "ipk"),
        ("reg-npm", "npm"),
        ("reg-oci", "oci"),
        ("reg-cargo", "cargo"),
        ("reg-nuget", "nuget"),
        ("reg-composer", "composer"),
        ("reg-terraform", "terraform"),
        ("reg-galaxy", "galaxy"),
        ("reg-conan", "conan"),
        ("reg-swift", "swift"),
        ("reg-pub", "pub"),
        ("reg-go", "go"),
    ] {
        let mut args = vec![
            "repo",
            "create",
            name,
            "-f",
            format,
            "-s",
            "visibility=public",
        ];
        if format == "deb" {
            args.extend(["-s", "sign=false"]);
        }
        s.cli(&args).unwrap();
    }
    s.cli(&["repo", "create", "hidden-oci", "-f", "oci"])
        .unwrap();
    // Every repository there: a tree linked to be browsed, a registry
    // named with how its clients use it; a private one not to strangers.
    let (st, root) = get(&s.url("/"), None);
    assert_eq!(st, 200);
    for name in [
        "tree-deb",
        "tree-files",
        "tree-pypi",
        "tree-apk",
        "tree-rpm",
        "tree-helm",
        "tree-maven",
        "tree-conda",
        "tree-cran",
        "tree-gems",
        "tree-arch",
        "tree-ipk",
    ] {
        assert!(
            root.contains(&format!("href=\"{name}/\"")),
            "{name}: {root}"
        );
    }
    for name in [
        "reg-npm",
        "reg-oci",
        "reg-cargo",
        "reg-go",
        "reg-nuget",
        "reg-composer",
        "reg-pub",
        "reg-terraform",
        "reg-galaxy",
        "reg-conan",
        "reg-swift",
    ] {
        assert!(
            root.contains(&format!("<span class=\"name\">{name}</span>"))
                && !root.contains(&format!("href=\"{name}/\"")),
            "{name}: {root}"
        );
    }
    assert!(!root.contains("hidden-oci"), "{root}");
    let (st, note) = get(&s.url("/reg-oci/"), None);
    assert_eq!(st, 200);
    assert!(
        note.contains("docker pull 127.0.0.1:") && note.contains("/reg-oci/<image>:<tag>"),
        "{note}"
    );
    let (st, _) = get(&s.url("/reg-oci/x/_tags/"), None);
    assert_eq!(st, 404, "the stored tree is not served");
    let (st, note) = get(&s.url("/reg-npm/"), None);
    assert_eq!(st, 200);
    assert!(
        note.contains("npm install --registry http://127.0.0.1:"),
        "{note}"
    );
    let (st, note) = get(&s.url("/reg-cargo/"), None);
    assert_eq!(st, 200);
    assert!(
        note.contains("index = \"sparse+http://127.0.0.1:"),
        "{note}"
    );
    let (st, note) = get(&s.url("/reg-go/"), None);
    assert_eq!(st, 200);
    assert!(note.contains("GOPROXY=http://127.0.0.1:"), "{note}");
    let (st, _) = get(&s.url("/hidden-oci/"), None);
    assert_eq!(st, 401, "a private registry's address says nothing");
}

#[test]
fn addresses_with_a_path_prefix() {
    let s = Server::start();
    for (name, format, url) in [
        ("team", "oci", "http://reg.test/team/"),
        ("rs", "cargo", "http://crates.test/team/"),
        ("feed", "nuget", "http://nuget.test/feeds/main/"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-s",
            "visibility=public",
            "-s",
            &format!("urls={url}"),
        ])
        .unwrap();
    }
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "team", "--write"])
        .unwrap()
        .trim()
        .to_string();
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
    let (st, out) = reg.manifest(
        "team/app",
        "1.0",
        OCI_M,
        &image_manifest(&cfg, &[(&layer, 5)], None),
    );
    assert_eq!(st, 201, "{out}");
    let r = reg
        .req(reqwest::Method::GET, "/v2/team/app/tags/list")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().unwrap().contains("1.0"));
    let r = reg
        .req(reqwest::Method::GET, "/team/v2/app/tags/list")
        .send()
        .unwrap();
    assert_ne!(r.status().as_u16(), 200, "not the registry under the path");
    let elsewhere = Reg { host: None, ..reg };
    let r = elsewhere
        .req(reqwest::Method::GET, "/v2/team/app/tags/list")
        .send()
        .unwrap();
    assert_ne!(r.status().as_u16(), 200, "an address is its host's only");
    // cargo and NuGet hand their clients URLs under the address.
    let c = reqwest::blocking::Client::new();
    let on = |host: &str, path: &str| -> Value {
        c.get(s.url(path))
            .header("host", host)
            .send()
            .unwrap()
            .json()
            .unwrap()
    };
    let cfg = on("crates.test", "/team/index/config.json");
    assert_eq!(cfg["dl"], "http://crates.test/team/api/v1/crates", "{cfg}");
    assert_eq!(cfg["api"], "http://crates.test/team");
    let idx = on("nuget.test", "/feeds/main/index.json");
    let ids: Vec<&str> = idx["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["@id"].as_str().unwrap())
        .collect();
    assert!(
        ids.iter()
            .all(|i| i.starts_with("http://nuget.test/feeds/main/")),
        "{ids:?}"
    );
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
    s.cli(&[
        "repo",
        "create",
        "php",
        "-f",
        "composer",
        "-s",
        "visibility=public",
    ])
    .unwrap();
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
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "php,f", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let rtok = s
        .cli(&["token", "create", "ro", "--repos", "php,f"])
        .unwrap()
        .trim()
        .to_string();
    let work = s.dir.path().join("treegate");
    let zip = |name: &str| {
        let d = work.join(name).join("pkg");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("composer.json"),
            format!(r#"{{"name": "acme/{name}"}}"#),
        )
        .unwrap();
        let zip = work.join(format!("{name}.zip"));
        let ok = Command::new("zip")
            .arg("-qr")
            .arg(&zip)
            .arg("pkg")
            .current_dir(work.join(name))
            .status()
            .unwrap();
        assert!(ok.success());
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
    s.cli(&["label", "php", "first"]).unwrap();
    s.cli(&["label", "f", "first"]).unwrap();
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
        let st = c.get(s.url(p)).send().unwrap().status().as_u16();
        assert_eq!(st, 404, "{p}");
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
    s.cli(&["repo", "create", "charts", "-f", "helm"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "charts", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let before = store_files(&s);
    let limit: u64 = 256 << 20;
    let n = limit + 1;
    let r = reqwest::blocking::Client::new()
        .put(s.url("/charts/huge-0.1.0.tgz"))
        .basic_auth("token", Some(&tok))
        .body(reqwest::blocking::Body::sized(
            std::io::repeat(0).take(n),
            n,
        ))
        .send()
        .unwrap();
    let st = r.status().as_u16();
    let out = r.text().unwrap();
    assert_eq!(store_files(&s), before, "{st} {out}");
    assert_eq!(st, 400, "{out}");
    assert!(out.contains(&format!("larger than {limit} bytes")), "{out}");
}

/// What a 405 allows: a host's index is read only whatever the method
/// (GET, HEAD); /v2/ where no registry answers takes only what a
/// repository there might (GET, HEAD, PUT). A Conan remote at a host's
/// root answers its own API under /v2/, a DELETE too.
#[test]
fn tree_gate_405s_say_what_they_allow() {
    let s = Server::start();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "cpp",
        "-f",
        "conan",
        "-s",
        "urls=http://conan.test/",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "cpp", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let ask = |m: &str, p: &str| {
        let m = reqwest::Method::from_bytes(m.as_bytes()).unwrap();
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
        assert_eq!(
            ask(m, "/v2/img/blobs/x"),
            (405, Some("GET, HEAD, PUT".into())),
            "{m} /v2/img/blobs/x"
        );
    }
    // A revision put at the Conan root, removed, not there any more.
    let rev = "/v2/conans/hello/1.0/_/_/revisions/0123abcd";
    let at_root = |m: reqwest::Method, p: &str, body: &str| {
        let r = c
            .request(m, s.url(p))
            .header("host", "conan.test")
            .bearer_auth(&tok)
            .body(body.to_string())
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for (f, body) in [
        ("conanfile.py", "from conan import ConanFile\n"),
        ("conanmanifest.txt", "1\n"),
    ] {
        let (st, out) = at_root(reqwest::Method::PUT, &format!("{rev}/files/{f}"), body);
        assert_eq!(st, 201, "{f}: {out}");
    }
    let (st, out) = at_root(reqwest::Method::DELETE, rev, "");
    assert!((200..300).contains(&st), "DELETE {rev}: {st} {out}");
    let (st, out) = at_root(
        reqwest::Method::GET,
        "/v2/conans/hello/1.0/_/_/revisions",
        "",
    );
    assert_eq!(st, 404, "{out}");
}
