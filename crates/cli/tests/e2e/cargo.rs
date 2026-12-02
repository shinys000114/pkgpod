// SPDX-License-Identifier: AGPL-3.0-only

//! Cargo registries: hosted, proxies and groups, with cargo.

use std::path::{Path, PathBuf};

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;

/// A cargo group's index/config.json is its own: downloads and the api
/// at the group's address (cargo searches and logs in there; a publish
/// there the group refuses), and auth required unless the group and
/// every member it lists are public. Its ETag is of the body, answered
/// 304 to an If-None-Match it matches (or any), by GET and HEAD. A HEAD
/// answers the same headers with no body, with a hosted member first
/// too. Callers with no role are refused as before, at a public group
/// with a private member as at a private group.
#[test]
fn group_answers_its_own_cargo_config() {
    let s = Server::start();
    let c = reqwest::blocking::Client::new();
    // csec is made private once the public group lists it.
    for r in ["cpub", "csec"] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "cargo",
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    // Public members only; a private member; a private group of a
    // public member: auth is required by the last two.
    for (g, members, public) in [
        ("cgopen", "cpub", "true"),
        ("cgmixed", "csec,cpub", "true"),
        ("cgclosed", "cpub", "false"),
    ] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "cargo",
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    }
    s.cli(&["repo", "set", "csec", "visibility=private"])
        .unwrap();
    let token = |repos: &str| {
        s.cli(&["token", "create", repos, "--repos", repos])
            .unwrap()
            .trim()
            .to_string()
    };
    let (closed, other) = (token("cgclosed"), token("cpub"));
    let mixed = token("cgmixed");
    for (g, auth, ts) in [
        ("cgopen", false, vec![None, Some(&other)]),
        ("cgmixed", true, vec![Some(&mixed)]),
        ("cgclosed", true, vec![Some(&closed)]),
    ] {
        let path = format!("/{g}/index/config.json");
        let want = json!({
            "dl": s.url(&format!("/{g}/api/v1/crates")),
            "api": s.url(&format!("/{g}")),
            "auth-required": auth,
        });
        for t in &ts {
            let with = |b: reqwest::blocking::RequestBuilder| match t {
                Some(t) => b.bearer_auth(t),
                None => b,
            };
            // Kept by shared caches only where every caller reads the
            // same: anonymously, at a group of public members only.
            let cc = if g == "cgopen" && t.is_none() {
                "no-cache"
            } else {
                "private, no-cache"
            };
            let r = with(c.get(s.url(&path))).send().unwrap();
            let st = r.status().as_u16();
            let h = |r: &reqwest::blocking::Response, k: &str| {
                r.headers()
                    .get(k)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string()
            };
            let (ty, got_cc) = (h(&r, "content-type"), h(&r, "cache-control"));
            let etag = h(&r, "etag");
            let body = r.text().unwrap();
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let of_body = format!("\"{}\"", pkgpod_base::Digest::of(body.as_bytes()).hex());
            assert_eq!(
                (st, ty.as_str(), got_cc.as_str(), &v, etag.as_str()),
                (200, "application/json", cc, &want, of_body.as_str()),
                "GET {path} {t:?}: {body}"
            );
            let r = with(c.head(s.url(&path))).send().unwrap();
            let (st, ty, got_cc, got_etag) = (
                r.status().as_u16(),
                h(&r, "content-type"),
                h(&r, "cache-control"),
                h(&r, "etag"),
            );
            let len = h(&r, "content-length");
            let rest = r.text().unwrap();
            assert_eq!(
                (
                    st,
                    ty.as_str(),
                    got_cc.as_str(),
                    len,
                    rest.as_str(),
                    got_etag
                ),
                (
                    200,
                    "application/json",
                    cc,
                    body.len().to_string(),
                    "",
                    etag.clone()
                ),
                "HEAD {path} {t:?}"
            );
            // Its own ETag, or any: not modified; another's: the
            // document again.
            for (inm, want_st) in [(etag.as_str(), 304), ("*", 304), ("\"other\"", 200)] {
                for head in [false, true] {
                    let b = if head {
                        c.head(s.url(&path))
                    } else {
                        c.get(s.url(&path))
                    };
                    let r = with(b.header("if-none-match", inm)).send().unwrap();
                    let (st, got_etag) = (r.status().as_u16(), h(&r, "etag"));
                    let rest = r.text().unwrap();
                    let want_body = if want_st == 200 && !head { &body } else { "" };
                    assert_eq!(
                        (st, got_etag.as_str(), rest.as_str()),
                        (want_st, etag.as_str(), want_body),
                        "If-None-Match {inm} {path} {t:?} head {head}"
                    );
                }
            }
        }
    }
    // Refused as before: anonymously (401), and by a token for another
    // repository (404); at a public group with a private member too.
    for path in ["/cgclosed/index/config.json", "/cgmixed/index/config.json"] {
        for (t, want) in [(None, 401), (Some(&other), 404)] {
            for head in [false, true] {
                let b = if head {
                    c.head(s.url(path))
                } else {
                    c.get(s.url(path))
                };
                let b = match t {
                    Some(t) => b.bearer_auth(t),
                    None => b,
                };
                let st = b.send().unwrap().status().as_u16();
                assert_eq!(st, want, "{path} {t:?} head {head}");
            }
        }
    }
}

/// A group of cargo registries with cargo: each crate from the first
/// member that has it; cargo search and cargo login through the group,
/// whose config names its own address as the api; a publish there
/// refused in the group's words.
#[test]
fn group_of_cargo_registries() {
    if !have("cargo") {
        return;
    }
    let s = Server::start();
    for r in ["c1", "c2"] {
        s.cli(&["repo", "create", r, "-f", "cargo"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "cg",
        "-f",
        "cargo",
        "-k",
        "group",
        "-s",
        "members=c1,c2",
    ])
    .unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "c1,c2", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let home_for = |r: &str| {
        let home = s.dir.path().join(format!("home-{r}"));
        std::fs::create_dir_all(home.join("cargo")).unwrap();
        std::fs::write(
            home.join("cargo").join("config.toml"),
            format!(
                "[registries.crates]\nindex = \"sparse+{}index/\"\n\n\
                 [registry]\nglobal-credential-providers = [\"cargo:token\"]\n",
                s.url(&format!("/{r}/"))
            ),
        )
        .unwrap();
        home
    };
    for (r, n, v) in [
        ("c1", "hello_pod", "0.1.0"),
        ("c2", "hello_pod", "0.2.0"),
        ("c2", "only_two", "1.0.0"),
    ] {
        let d = cargo_crate(
            &s.dir.path().join(format!("src-{r}")),
            n,
            v,
            "",
            (
                "lib.rs",
                &format!("pub fn hello() -> &'static str {{ \"{n} {v}\" }}\n"),
            ),
        );
        let (ok, out) = cargo(
            &home_for(r),
            &d,
            &["publish", "--registry", "crates", "--no-verify"],
            &w,
        );
        assert!(ok, "{out}");
    }
    let gt = s
        .cli(&["token", "create", "r", "--repos", "cg"])
        .unwrap()
        .trim()
        .to_string();
    let home = home_for("cg");
    let app = |name: &str, deps: &str| {
        cargo_crate(
            &s.dir.path().join("apps"),
            name,
            "0.1.0",
            deps,
            (
                "main.rs",
                "fn main() { println!(\"{} {}\", hello_pod::hello(), only_two::hello()); }\n",
            ),
        )
    };
    let a = app(
        "app",
        "hello_pod = { version = \"0.1\", registry = \"crates\" }\nonly_two = { version = \"1\", registry = \"crates\" }\n",
    );
    let (ok, out) = cargo(&home, &a, &["run", "-q"], &gt);
    assert!(
        ok && out.contains("hello_pod 0.1.0 only_two 1.0.0"),
        "{out}"
    );
    let b = app(
        "app2",
        "hello_pod = { version = \"0.2\", registry = \"crates\" }\nonly_two = { version = \"1\", registry = \"crates\" }\n",
    );
    let (ok, out) = cargo(&home, &b, &["run", "-q"], &gt);
    assert!(!ok, "a later member's version: {out}");
    // The group's config: its own rights and download address.
    let cfg: Value = reqwest::blocking::Client::new()
        .get(s.url("/cg/index/config.json"))
        .header("authorization", &gt)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(cfg["auth-required"], true, "{cfg}");
    assert!(cfg["dl"].as_str().unwrap().contains("/cg/"), "{cfg}");
    // cargo search through the group: every member's crates, a name
    // the first member's (o is in both names).
    let search = |token: Option<&str>| {
        cargo_with(
            &home,
            &home,
            &["search", "--registry", "crates", "o"],
            token,
            None,
        )
    };
    let found = |out: &str| {
        out.contains("hello_pod = \"0.1.0\"")
            && out.contains("only_two = \"1.0.0\"")
            && !out.contains("0.2.0")
    };
    let (ok, out) = search(Some(&gt));
    assert!(ok && found(&out), "cargo search: {out}");
    // cargo login as How to use says (the token on its stdin),
    // into cargo's own credentials: its search then sends that token.
    let (ok, out) = cargo_with(
        &home,
        &home,
        &["login", "--registry", "crates"],
        None,
        Some(&format!("{gt}\n")),
    );
    assert!(ok, "cargo login: {out}");
    let (ok, out) = search(None);
    assert!(ok && found(&out), "cargo search after login: {out}");
    // Publishing goes to a member: the group refuses it, in its words.
    let d = cargo_crate(
        &s.dir.path().join("src-g"),
        "new_one",
        "1.0.0",
        "",
        ("lib.rs", ""),
    );
    let (ok, out) = cargo(
        &home,
        &d,
        &["publish", "--registry", "crates", "--no-verify"],
        &gt,
    );
    assert!(
        !ok && out.contains("cg is a group: it is read only"),
        "{out}"
    );
    // A public group of public members: cargo reads the config with no
    // token, and logs in only where it names an api.
    for r in ["c1", "c2", "cg"] {
        s.cli(&["repo", "set", r, "visibility=public"]).unwrap();
    }
    let open = s.dir.path().join("home-open");
    std::fs::create_dir_all(open.join("cargo")).unwrap();
    std::fs::write(
        open.join("cargo").join("config.toml"),
        format!(
            "[registries.crates]\nindex = \"sparse+{}index/\"\n",
            s.url("/cg/")
        ),
    )
    .unwrap();
    let (ok, out) = cargo_with(
        &open,
        &open,
        &["login", "--registry", "crates"],
        None,
        Some(&format!("{gt}\n")),
    );
    assert!(ok, "cargo login at the public group: {out}");
    let (ok, out) = cargo_with(
        &open,
        &open,
        &["search", "--registry", "crates", "o"],
        None,
        None,
    );
    assert!(ok && found(&out), "cargo search at the public group: {out}");
}

/// A Cargo proxy of another pkgpod's registry, with cargo.
#[test]
fn cargo_proxy_cache() {
    if !have("cargo") {
        return;
    }
    let up = Server::start();
    up.cli(&[
        "repo",
        "create",
        "crates",
        "-f",
        "cargo",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = up
        .cli(&["token", "create", "w", "--repos", "crates", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let home_for = |name: &str, index: &str| {
        let home = up.dir.path().join(name);
        std::fs::create_dir_all(home.join("cargo")).unwrap();
        std::fs::write(
            home.join("cargo").join("config.toml"),
            format!(
                "[registries.crates]\nindex = \"sparse+{index}\"\n\n\
                 [registry]\nglobal-credential-providers = [\"cargo:token\"]\n"
            ),
        )
        .unwrap();
        home
    };
    let uindex = up.url("/crates/index/");
    let d = cargo_crate(
        &up.dir.path().join("src"),
        "hello_pod",
        "0.1.0",
        "",
        (
            "lib.rs",
            "pub fn hello() -> &'static str { \"hello 0.1.0\" }\n",
        ),
    );
    let (ok, out) = cargo(
        &home_for("pub", &uindex),
        &d,
        &["publish", "--registry", "crates", "--no-verify"],
        &ut,
    );
    assert!(ok, "{out}");
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "cp",
        "-f",
        "cargo",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={uindex}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let pindex = s.url("/cp/index/");
    let cfg: Value = reqwest::blocking::get(format!("{pindex}config.json"))
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(cfg["dl"], s.url("/cp/api/v1/crates"), "{cfg}");
    let app = cargo_crate(
        &s.dir.path().join("apps"),
        "app",
        "0.1.0",
        "hello_pod = { version = \"0.1\", registry = \"crates\" }\n",
        (
            "main.rs",
            "fn main() { println!(\"{}\", hello_pod::hello()); }\n",
        ),
    );
    let (ok, out) = cargo(&home_for("c1", &pindex), &app, &["run", "-q"], "");
    assert!(ok && out.contains("hello 0.1.0"), "{out}");
    assert_eq!(
        s.json(&["downloads", "cp"])["packages"][0]["name"],
        "hello_pod"
    );
    // With the upstream gone, from the cache (index files as they were).
    s.cli(&["repo", "set", "cp", "metadata_minutes=0"]).unwrap();
    drop(up);
    let (ok, out) = cargo(&home_for_in(&s, "c2", &pindex), &app, &["run", "-q"], "");
    assert!(ok && out.contains("hello 0.1.0"), "{out}");
    // A crate whose checksum is not the index's.
    let sport = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    stub_upstream_on(
        sport,
        vec![
            ("/index/config.json".into(), format!("{{\"dl\":\"http://127.0.0.1:{sport}/dl\"}}").into_bytes()),
            (
                "/index/ba/d_/bad_crate".into(),
                format!("{{\"name\":\"bad_crate\",\"vers\":\"1.0.0\",\"deps\":[],\"features\":{{}},\"cksum\":\"{}\"}}\n", "0".repeat(64)).into_bytes(),
            ),
            ("/dl/bad_crate/1.0.0/download".into(), b"not it".to_vec()),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "bp",
        "-f",
        "cargo",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{sport}/index/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let r = reqwest::blocking::get(s.url("/bp/api/v1/crates/bad_crate/1.0.0/download")).unwrap();
    assert_eq!(r.status().as_u16(), 502);
    assert!(!s.json(&["cache", "bp"]).to_string().contains("download"));
}

/// A cargo home under the server's directory, its registry at `index`.
fn home_for_in(s: &Server, name: &str, index: &str) -> PathBuf {
    let home = s.dir.path().join(name);
    std::fs::create_dir_all(home.join("cargo")).unwrap();
    std::fs::write(
        home.join("cargo").join("config.toml"),
        format!(
            "[registries.crates]\nindex = \"sparse+{index}\"\n\n\
             [registry]\nglobal-credential-providers = [\"cargo:token\"]\n"
        ),
    )
    .unwrap();
    home
}

/// A cargo proxy's index/config.json is its own, as a group's is:
/// downloads and the api at the proxy's address (cargo logs in there;
/// a publish there the proxy refuses), and auth required unless the
/// proxy is public, with an upstream that cannot be reached too. Its
/// ETag is of the body, answered 304 to an If-None-Match it matches (or
/// any), by GET and HEAD; a HEAD has the GET's headers and no body.
/// Callers with no role are refused as before. cargo logs in at a
/// private proxy, again with the token it keeps (it then reads the
/// config with that token, and needs its api).
#[test]
fn cargo_proxy_answers_its_own_config() {
    let s = Server::start();
    let c = reqwest::blocking::Client::new();
    let gone = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    for (p, public) in [("cpopen", "true"), ("cpclosed", "false")] {
        s.cli(&[
            "repo",
            "create",
            p,
            "-f",
            "cargo",
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://127.0.0.1:{gone}/index/"),
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    }
    let token = |repos: &str| {
        s.cli(&["token", "create", repos, "--repos", repos])
            .unwrap()
            .trim()
            .to_string()
    };
    let (closed, other) = (token("cpclosed"), token("cpopen"));
    let h = |r: &reqwest::blocking::Response, k: &str| {
        r.headers()
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    for (p, auth, ts) in [
        ("cpopen", false, vec![None, Some(&other)]),
        ("cpclosed", true, vec![Some(&closed)]),
    ] {
        let path = format!("/{p}/index/config.json");
        let want = json!({
            "dl": s.url(&format!("/{p}/api/v1/crates")),
            "api": s.url(&format!("/{p}")),
            "auth-required": auth,
        });
        for t in &ts {
            let with = |b: reqwest::blocking::RequestBuilder| match t {
                Some(t) => b.bearer_auth(t),
                None => b,
            };
            // Kept by shared caches only where every caller reads the
            // same: anonymously, at a public proxy.
            let cc = if t.is_none() {
                "no-cache"
            } else {
                "private, no-cache"
            };
            let r = with(c.get(s.url(&path))).send().unwrap();
            let st = r.status().as_u16();
            let (ty, got_cc, etag) = (h(&r, "content-type"), h(&r, "cache-control"), h(&r, "etag"));
            let body = r.text().unwrap();
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let of_body = format!("\"{}\"", pkgpod_base::Digest::of(body.as_bytes()).hex());
            assert_eq!(
                (st, ty.as_str(), got_cc.as_str(), &v, etag.as_str()),
                (200, "application/json", cc, &want, of_body.as_str()),
                "GET {path} {t:?}: {body}"
            );
            let r = with(c.head(s.url(&path))).send().unwrap();
            let (st, ty, got_cc, got_etag, len) = (
                r.status().as_u16(),
                h(&r, "content-type"),
                h(&r, "cache-control"),
                h(&r, "etag"),
                h(&r, "content-length"),
            );
            let rest = r.text().unwrap();
            assert_eq!(
                (
                    st,
                    ty.as_str(),
                    got_cc.as_str(),
                    len,
                    rest.as_str(),
                    got_etag
                ),
                (
                    200,
                    "application/json",
                    cc,
                    body.len().to_string(),
                    "",
                    etag.clone()
                ),
                "HEAD {path} {t:?}"
            );
            // Its own ETag, or any: not modified; another's: the
            // document again.
            for (inm, want_st) in [(etag.as_str(), 304), ("*", 304), ("\"other\"", 200)] {
                for head in [false, true] {
                    let b = if head {
                        c.head(s.url(&path))
                    } else {
                        c.get(s.url(&path))
                    };
                    let r = with(b.header("if-none-match", inm)).send().unwrap();
                    let (st, got_etag) = (r.status().as_u16(), h(&r, "etag"));
                    let rest = r.text().unwrap();
                    let want_body = if want_st == 200 && !head { &body } else { "" };
                    assert_eq!(
                        (st, got_etag.as_str(), rest.as_str()),
                        (want_st, etag.as_str(), want_body),
                        "If-None-Match {inm} {path} {t:?} head {head}"
                    );
                }
            }
        }
    }
    // Refused as before: anonymously (401), and by a token for another
    // repository (404).
    let path = "/cpclosed/index/config.json";
    for (t, want) in [(None, 401), (Some(&other), 404)] {
        for head in [false, true] {
            let b = if head {
                c.head(s.url(path))
            } else {
                c.get(s.url(path))
            };
            let b = match t {
                Some(t) => b.bearer_auth(t),
                None => b,
            };
            let st = b.send().unwrap().status().as_u16();
            assert_eq!(st, want, "{path} {t:?} head {head}");
        }
    }
    if have("cargo") {
        let home = home_for_in(&s, "home-login", &s.url("/cpclosed/index/"));
        for n in ["first", "again"] {
            let (ok, out) = cargo_with(
                &home,
                &home,
                &["login", "--registry", "crates"],
                None,
                Some(&format!("{closed}\n")),
            );
            assert!(ok, "cargo login at the proxy, {n}: {out}");
        }
    }
}

/// A cargo name that is not a crate name (here one not ASCII: "éa",
/// "aéb", "éab") names no crate: a hosted registry, a proxy and a
/// group of the two answer 404 for its index file and its download,
/// and no upstream is asked for it (nor for the config that names
/// where downloads are); a publish of it is refused as a hosted
/// registry refuses any name that is not a crate name. The server
/// serves on.
#[test]
fn cargo_names_that_are_not_crate_names() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "ch",
        "-f",
        "cargo",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let port = free_port();
    let (port, log) = stub_upstream_log(
        port,
        vec![(
            "/index/config.json".into(),
            format!("{{\"dl\":\"http://127.0.0.1:{port}/dl\"}}").into_bytes(),
        )],
    );
    s.cli(&[
        "repo",
        "create",
        "cpx",
        "-f",
        "cargo",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/index/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "cgx",
        "-f",
        "cargo",
        "-k",
        "group",
        "-s",
        "members=cpx,ch",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    // What the client gets: a status, or the error of no answer.
    let got = |r: reqwest::Result<reqwest::blocking::Response>| {
        r.map(|r| r.status().as_u16()).map_err(|e| e.to_string())
    };
    let mut paths = Vec::new();
    for repo in ["ch", "cpx", "cgx"] {
        for rel in [
            "index/3/%C3%A9/%C3%A9a",
            "index/a/b/a%C3%A9b",
            "index/%C3%A9/ab/%C3%A9ab",
            "api/v1/crates/%C3%A9a/1.0.0/download",
            "api/v1/crates/a%C3%A9b/1.0.0/download",
            "api/v1/crates/%C3%A9ab/1.0.0/download",
        ] {
            paths.push(format!("/{repo}/{rel}"));
        }
    }
    let answers: Vec<(String, std::result::Result<u16, String>)> = paths
        .iter()
        .map(|p| (p.clone(), got(c.get(s.url(p)).send())))
        .collect();
    let want: Vec<(String, std::result::Result<u16, String>)> =
        paths.iter().map(|p| (p.clone(), Ok(404))).collect();
    assert_eq!(answers, want);
    assert_eq!(*log.lock().unwrap(), Vec::<String>::new(), "upstream asked");
    // A publish of such a name: the hosted registry's refusal.
    let w = s
        .cli(&["token", "create", "w", "--repos", "ch", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let meta = json!({"name": "éa", "vers": "1.0.0", "deps": []}).to_string();
    let mut body = (meta.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(meta.as_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    let r = c
        .put(s.url("/ch/api/v1/crates/new"))
        .header("authorization", &w)
        .body(body)
        .send()
        .unwrap();
    let st = r.status().as_u16();
    let text = r.text().unwrap();
    assert!(
        st == 400 && text.contains("is not a crate name"),
        "{st} {text}"
    );
    // And the server serves on.
    for p in [
        "/ch/index/config.json",
        "/cpx/index/config.json",
        "/cgx/index/config.json",
    ] {
        assert_eq!(got(c.get(s.url(p)).send()), Ok(200), "{p}");
    }
}

#[test]
fn cargo_publish_build_yank() {
    if !have("cargo") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "crates", "-f", "cargo"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "crates", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = s.url("/crates/");
    let home = s.dir.path().join("cargohome");
    std::fs::create_dir_all(home.join("cargo")).unwrap();
    std::fs::write(
        home.join("cargo").join("config.toml"),
        format!(
            "[registries.crates]\nindex = \"sparse+{reg}index/\"\n\n\
             [registry]\nglobal-credential-providers = [\"cargo:token\"]\n"
        ),
    )
    .unwrap();
    let src = s.dir.path().join("cargosrc");
    let lib = |v: &str| {
        cargo_crate(
            &src,
            "hello_pod",
            v,
            "",
            (
                "lib.rs",
                &format!("pub fn hello() -> &'static str {{ \"hello {v}\" }}\n"),
            ),
        )
    };
    let publish = |d: &Path| {
        cargo(
            &home,
            d,
            &["publish", "--registry", "crates", "--no-verify"],
            &tok,
        )
    };
    let (ok, out) = publish(&lib("0.1.0"));
    assert!(ok, "{out}");
    s.cli(&["label", "crates", "first"]).unwrap();
    let (ok, out) = publish(&lib("0.2.0"));
    assert!(ok, "{out}");
    // A version is published once, build metadata or not (cargo checks
    // the index itself first).
    let (ok, out) = publish(&lib("0.1.0+again"));
    assert!(
        !ok && (out.contains("already uploaded") || out.contains("already exists")),
        "{out}"
    );
    // The server refuses it too (a raw publish, as cargo sends one).
    let krate = reqwest::blocking::Client::new()
        .get(s.url("/crates/api/v1/crates/hello_pod/0.1.0/download"))
        .header("authorization", &tok)
        .send()
        .unwrap()
        .bytes()
        .unwrap()
        .to_vec();
    let meta = br#"{"name":"hello_pod","vers":"0.1.0","deps":[]}"#;
    let mut body = (meta.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(meta);
    body.extend_from_slice(&(krate.len() as u32).to_le_bytes());
    body.extend_from_slice(&krate);
    let r = reqwest::blocking::Client::new()
        .put(s.url("/crates/api/v1/crates/new"))
        .header("authorization", &tok)
        .body(body)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert!(r.text().unwrap().contains("already uploaded"));
    // A crate built from the registry.
    let app = cargo_crate(
        &src,
        "app",
        "0.1.0",
        "hello_pod = { version = \"0.1\", registry = \"crates\" }\n",
        (
            "main.rs",
            "fn main() { println!(\"{}\", hello_pod::hello()); }\n",
        ),
    );
    let (ok, out) = cargo(&home, &app, &["run", "-q"], &tok);
    assert!(ok && out.contains("hello 0.1.0"), "{out}");
    // Yanked: in the index, and new resolutions leave it out.
    let (ok, out) = cargo(
        &home,
        &app,
        &["yank", "--registry", "crates", "hello_pod@0.2.0"],
        &tok,
    );
    assert!(ok, "{out}");
    let c = reqwest::blocking::Client::new();
    let index = |path: &str| {
        let r = c
            .get(s.url(path))
            .header("authorization", &tok)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, lines) = index("/crates/index/he/ll/hello_pod");
    assert_eq!(st, 200);
    let lines: Vec<Value> = lines
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["vers"], "0.1.0");
    assert_eq!(lines[1]["yanked"], true);
    // The label is a registry of its own, read-only.
    let (_, first) = index("/crates/@first/index/he/ll/hello_pod");
    assert_eq!(first.lines().count(), 1, "{first}");
    let (_, cfg) = index("/crates/@first/index/config.json");
    let cfg: Value = serde_json::from_str(&cfg).unwrap();
    assert_eq!(cfg["dl"], format!("{reg}@first/api/v1/crates"));
    assert_eq!(cfg["auth-required"], true);
    // Owners are who may write: listed, not changed through cargo.
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["grant", "set", "crates", "user:dev", "write"])
        .unwrap();
    let (ok, out) = cargo(
        &home,
        &app,
        &["owner", "--list", "hello_pod", "--registry", "crates"],
        &tok,
    );
    assert!(ok && out.contains("user:dev"), "{out}");
    let (ok, out) = cargo(
        &home,
        &app,
        &[
            "owner",
            "--add",
            "someone",
            "hello_pod",
            "--registry",
            "crates",
        ],
        &tok,
    );
    assert!(!ok && out.contains("pkgpod's rights"), "{out}");
    let (ok, out) = cargo(
        &home,
        &app,
        &["search", "--registry", "crates", "hello"],
        &tok,
    );
    assert!(ok && out.contains("hello_pod = \"0.1.0\""), "{out}");
    // A private registry asks for the token.
    let r = c.get(s.url("/crates/index/config.json")).send().unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Cleanup keeping the newest: the index has it alone, and cargo
    // builds with it.
    let (ok, out) = publish(&lib("0.3.0"));
    assert!(ok, "{out}");
    s.cli(&["repo", "set", "crates", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "crates", "-y"]);
    let gone: Vec<&str> = p["removals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["version"].as_str().unwrap())
        .collect();
    assert_eq!(gone, ["0.1.0", "0.2.0"], "{p}");
    let (_, lines) = index("/crates/index/he/ll/hello_pod");
    assert_eq!(lines.lines().count(), 1, "{lines}");
    assert!(lines.contains("\"vers\":\"0.3.0\""), "{lines}");
    let app = cargo_crate(
        &src,
        "app3",
        "0.1.0",
        "hello_pod = { version = \"0.3\", registry = \"crates\" }\n",
        (
            "main.rs",
            "fn main() { println!(\"{}\", hello_pod::hello()); }\n",
        ),
    );
    let (ok, out) = cargo(&home, &app, &["run", "-q"], &tok);
    assert!(ok && out.contains("hello 0.3.0"), "{out}");
}
