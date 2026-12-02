// SPDX-License-Identifier: AGPL-3.0-only

//! OCI registries: the protocol, proxies and groups, imports, with
//! docker.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::common::*;

/// An OCI proxy's or group's write: an anonymous caller is asked to log
/// in (docker sends its credentials after a 401), and any who logged in
/// and may read it is told it is read through (405 UNSUPPORTED), a
/// reader as an admin; who may not read a private group finds no
/// repository there.
#[test]
fn oci_anon_write_to_a_proxy_or_group_and_a_reader_s() {
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "mine",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let up = format!("upstream=http://127.0.0.1:{}/img", dead_port());
    for (name, kind, set, public) in [
        ("op", "proxy", up.as_str(), "visibility=public"),
        ("og", "group", "members=mine,op", "visibility=public"),
        ("ogp", "group", "members=mine", "visibility=private"),
    ] {
        s.cli(&[
            "repo", "create", name, "-f", "oci", "-k", kind, "-s", set, "-s", public,
        ])
        .unwrap();
    }
    let admin = s
        .cli(&["token", "create", "a", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    // (status, challenge, the error's code)
    let ask = |m: reqwest::Method, p: &str, who: Option<&str>| {
        let mut b = c.request(m, s.url(p)).body("{}");
        b = match who {
            Some("dev") => b.basic_auth("dev", Some("dev-password")),
            Some(t) => b.basic_auth("token", Some(t)),
            None => b,
        };
        let r = b.send().unwrap();
        let challenge = r
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let st = r.status().as_u16();
        let v: Value = r.json().unwrap();
        let code = v["errors"][0]["code"].as_str().map(String::from);
        (st, challenge, code)
    };
    let basic = Some("Basic realm=\"pkgpod\"".to_string());
    for repo in ["op", "og"] {
        for (m, p) in [
            (
                reqwest::Method::POST,
                format!("/v2/{repo}/w/blobs/uploads/"),
            ),
            (reqwest::Method::PUT, format!("/v2/{repo}/w/manifests/1")),
            (reqwest::Method::DELETE, format!("/v2/{repo}/w/manifests/1")),
        ] {
            assert_eq!(
                ask(m.clone(), &p, None),
                (401, basic.clone(), Some("UNAUTHORIZED".into())),
                "{m} {p} anonymous"
            );
            for who in ["dev", admin.as_str()] {
                assert_eq!(
                    ask(m.clone(), &p, Some(who)),
                    (405, None, Some("UNSUPPORTED".into())),
                    "{m} {p} {who}"
                );
            }
        }
    }
    let p = "/v2/ogp/w/blobs/uploads/";
    assert_eq!(
        ask(reqwest::Method::POST, p, None),
        (401, basic, Some("UNAUTHORIZED".into()))
    );
    assert_eq!(
        ask(reqwest::Method::POST, p, Some("dev")),
        (404, None, Some("NAME_UNKNOWN".into()))
    );
    assert_eq!(
        ask(reqwest::Method::POST, p, Some(&admin)),
        (405, None, Some("UNSUPPORTED".into()))
    );
}

/// An image name that is not one (400 NAME_INVALID) is told only to a
/// caller the rights let through. One they refuse is answered as at a
/// valid name: who has no role on a private repository is not told it
/// is there by its name check (asked to log in when anonymous, else
/// told no repository holds the name), and a write by one who may not
/// write is refused first (401, 403, or 405 at a proxy or a group).
#[test]
fn oci_name_invalid_only_after_the_rights() {
    use reqwest::Method;
    let s = Server::start();
    for u in ["dev", "rd"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "opub",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "opriv",
        "-f",
        "oci",
        "-s",
        "visibility=private",
    ])
    .unwrap();
    let up = format!("upstream=http://127.0.0.1:{}/img", dead_port());
    for (name, kind, set) in [
        ("op", "proxy", up.as_str()),
        ("og", "group", "members=opub,op"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "oci",
            "-k",
            kind,
            "-s",
            set,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    s.cli(&["grant", "set", "opriv", "user:rd", "read"])
        .unwrap();
    let admin = s
        .cli(&["token", "create", "a", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    // (status, challenge, the error's code)
    let ask = |m: Method, p: &str, who: Option<&str>| {
        let mut b = c.request(m, s.url(p)).body("{}");
        b = match who {
            Some(u @ ("dev" | "rd")) => b.basic_auth(u, Some(format!("{u}-password"))),
            Some(t) => b.basic_auth("token", Some(t)),
            None => b,
        };
        let r = b.send().unwrap();
        let challenge = r
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let st = r.status().as_u16();
        let v: Value = r.json().unwrap();
        let code = v["errors"][0]["code"].as_str().map(String::from);
        (st, challenge, code)
    };
    let basic = Some("Basic realm=\"pkgpod\"".to_string());
    let unauthorized = (401, basic, Some("UNAUTHORIZED".to_string()));
    let hidden = (404, None, Some("NAME_UNKNOWN".to_string()));
    let invalid = (400, None, Some("NAME_INVALID".to_string()));
    let denied = (403, None, Some("DENIED".to_string()));
    let read_through = (405, None, Some("UNSUPPORTED".to_string()));
    // A private repository, to who has no role on it: as at a valid
    // name, a read and a write alike.
    let at = "/v2/opriv/App/manifests/1";
    assert_eq!(
        ask(Method::GET, at, None),
        unauthorized,
        "GET {at} anonymous"
    );
    assert_eq!(ask(Method::GET, at, Some("dev")), hidden, "GET {at} dev");
    let up_at = "/v2/opriv/App/blobs/uploads/x";
    assert_eq!(
        ask(Method::PATCH, up_at, Some("dev")),
        hidden,
        "PATCH {up_at}"
    );
    for who in [None, Some("dev")] {
        for (m, p) in [(Method::GET, at), (Method::PATCH, up_at)] {
            let valid = p.replace("/App/", "/app/");
            assert_eq!(
                ask(m.clone(), p, who),
                ask(m.clone(), &valid, who),
                "{m} {p} {who:?}"
            );
        }
    }
    // Who may read it is told the name is not an image's.
    for who in ["rd", admin.as_str()] {
        assert_eq!(ask(Method::GET, at, Some(who)), invalid, "GET {at} {who}");
    }
    // A write: refused first to who may not write.
    let at = "/v2/opub/App/manifests/1";
    assert_eq!(
        ask(Method::PUT, at, None),
        unauthorized,
        "PUT {at} anonymous"
    );
    for who in ["dev", "rd"] {
        assert_eq!(ask(Method::PUT, at, Some(who)), denied, "PUT {at} {who}");
    }
    assert_eq!(
        ask(Method::PUT, at, Some(&admin)),
        invalid,
        "PUT {at} admin"
    );
    assert_eq!(ask(Method::GET, at, None), invalid, "GET {at} anonymous");
    // A proxy and a group are read through, whatever the name; a read
    // is told it is not an image's, without asking an upstream.
    for repo in ["op", "og"] {
        let at = format!("/v2/{repo}/App/manifests/1");
        assert_eq!(
            ask(Method::PUT, &at, None),
            unauthorized,
            "PUT {at} anonymous"
        );
        for who in ["dev", admin.as_str()] {
            assert_eq!(
                ask(Method::PUT, &at, Some(who)),
                read_through,
                "PUT {at} {who}"
            );
        }
        assert_eq!(ask(Method::GET, &at, None), invalid, "GET {at} anonymous");
    }
}

/// A name no repository holds is answered as a private repository is to
/// who has no role on it (the rule: as if it were not there), byte for
/// byte but the name, at every kind of request, a read or a write: an
/// anonymous caller is asked to log in, one who logged in is told no
/// repository holds the name. The server's own 404 at a name of none
/// told the two apart, and so that the private one is there. Where the
/// host's root is another format's repository, /v2/ that no registry
/// claims is still that repository's.
#[test]
fn oci_unknown_name_is_answered_as_a_private_repository() {
    use reqwest::Method;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "opriv",
        "-f",
        "oci",
        "-s",
        "visibility=private",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "site",
        "-f",
        "files",
        "-s",
        "visibility=public",
        "-s",
        "urls=http://files.test/",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    // (status, the headers but Date, the body)
    type Seen = (u16, Vec<(String, String)>, String);
    let ask = |m: &Method, p: &str, who: Option<&str>, body: &str, host: Option<&str>| -> Seen {
        let mut b = c.request(m.clone(), s.url(p));
        if !body.is_empty() {
            b = b.body(body.to_string());
        }
        if let Some(h) = host {
            b = b.header("host", h);
        }
        if let Some(u) = who {
            b = b.basic_auth(u, Some(format!("{u}-password")));
        }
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
    // The same answer, the private repository's name put in its place.
    let named = |(st, hd, body): Seen| -> Seen {
        let n = |v: String| v.replace("opriv", "onone");
        (
            st,
            hd.into_iter().map(|(k, v)| (k, n(v))).collect(),
            n(body),
        )
    };
    let zero = format!("sha256:{}", "0".repeat(64));
    let kinds = [
        (Method::GET, "app/manifests/1".to_string(), ""),
        (Method::HEAD, "app/manifests/1".to_string(), ""),
        (Method::GET, format!("app/blobs/{zero}"), ""),
        (Method::HEAD, format!("app/blobs/{zero}"), ""),
        (Method::GET, "app/tags/list".to_string(), ""),
        (Method::GET, format!("app/referrers/{zero}"), ""),
        (Method::POST, "app/blobs/uploads/".to_string(), "layer"),
        (Method::PATCH, "app/blobs/uploads/x".to_string(), "layer"),
        (Method::PUT, "app/manifests/1".to_string(), "{}"),
        (Method::DELETE, "app/manifests/1".to_string(), ""),
    ];
    for (m, rel, body) in &kinds {
        for who in [None, Some("dev")] {
            let private = ask(m, &format!("/v2/opriv/{rel}"), who, body, None);
            let unknown = ask(m, &format!("/v2/onone/{rel}"), who, body, None);
            assert_eq!(unknown, named(private), "{m} {rel} {who:?}");
        }
    }
    // What they are: the registry's challenge, and its NAME_UNKNOWN.
    let (st, hd, _) = ask(&Method::GET, "/v2/onone/app/manifests/1", None, "", None);
    assert_eq!(st, 401);
    assert!(hd.contains(&("www-authenticate".into(), "Basic realm=\"pkgpod\"".into())));
    assert!(hd.contains(&("vary".into(), "Authorization".into())));
    let (st, hd, body) = ask(
        &Method::GET,
        "/v2/onone/app/manifests/1",
        Some("dev"),
        "",
        None,
    );
    assert_eq!(st, 404, "{body}");
    assert!(hd.contains(&(
        "docker-distribution-api-version".into(),
        "registry/2.0".into()
    )));
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["errors"][0]["code"], "NAME_UNKNOWN", "{body}");
    assert_eq!(
        v["errors"][0]["message"], "no repository holds onone/app",
        "{body}"
    );
    // A file tree at a host's root keeps the /v2/ no registry claims.
    for who in [None, Some("dev")] {
        let (st, hd, body) = ask(
            &Method::GET,
            "/v2/onone/app/manifests/1",
            who,
            "",
            Some("files.test"),
        );
        assert_eq!(st, 404, "{who:?}: {body}");
        assert!(
            !hd.iter()
                .any(|(k, _)| k == "docker-distribution-api-version"),
            "{who:?}: {hd:?}"
        );
    }
}

/// An OCI proxy of another pkgpod's registry, and a group of a hosted
/// registry and the proxy, with docker.
#[test]
fn oci_proxy_and_group_with_docker() {
    let probe = Command::new("docker").arg("info").output();
    if !probe.is_ok_and(|o| o.status.success()) {
        return;
    }
    let up = Server::start();
    up.cli(&[
        "repo",
        "create",
        "img",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = up
        .cli(&["token", "create", "w", "--repos", "img", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "mine",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let st = s
        .cli(&["token", "create", "w", "--repos", "mine", "--write"])
        .unwrap()
        .trim()
        .to_string();
    s.cli(&[
        "repo",
        "create",
        "op",
        "-f",
        "oci",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{}/img", up.serve_port),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "og",
        "-f",
        "oci",
        "-k",
        "group",
        "-s",
        "members=mine,op",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let cfg = s.dir.path().join("docker");
    std::fs::create_dir_all(&cfg).unwrap();
    let unique = format!("pkgpod {} {}", up.serve_port, s.serve_port);
    let build = |tag: &str, text: &str| {
        let d = s
            .dir
            .path()
            .join(format!("ctx-{}", tag.replace(['/', ':'], "_")));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("hello.txt"), text).unwrap();
        std::fs::write(
            d.join("Dockerfile"),
            "FROM scratch\nCOPY hello.txt /hello.txt\n",
        )
        .unwrap();
        let (ok, out) = docker(&cfg, &["build", "-q", "-t", tag, d.to_str().unwrap()], None);
        assert!(ok, "{out}");
    };
    let content = |tag: &str| {
        let (ok, id) = docker(&cfg, &["create", tag, "/x"], None);
        assert!(ok, "{id}");
        let id = id.trim().to_string();
        let (ok, out) = docker(&cfg, &["cp", &format!("{id}:/hello.txt"), "-"], None);
        docker(&cfg, &["rm", &id], None);
        assert!(ok, "{out}");
        out
    };
    let uhost = format!("127.0.0.1:{}", up.serve_port);
    let host = format!("127.0.0.1:{}", s.serve_port);
    let tags: Vec<String> = vec![
        format!("{uhost}/img/up:1"),
        format!("{host}/mine/own:1"),
        format!("{host}/op/up:1"),
        format!("{host}/og/up:1"),
        format!("{host}/og/own:1"),
    ];
    struct Cleanup(PathBuf, Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for t in &self.1 {
                docker(&self.0, &["rmi", "-f", t], None);
            }
        }
    }
    let _cleanup = Cleanup(cfg.clone(), tags.clone());
    let login = |h: &str, t: &str| {
        let (ok, out) = docker(
            &cfg,
            &["login", h, "-u", "token", "--password-stdin"],
            Some(t),
        );
        assert!(ok, "{out}");
    };
    // Upstream: an image pushed there.
    login(&uhost, &ut);
    build(&tags[0], &format!("{unique} upstream"));
    let (ok, out) = docker(&cfg, &["push", &tags[0]], None);
    assert!(ok, "{out}");
    docker(&cfg, &["rmi", "-f", &tags[0]], None);
    // Ours: one pushed to the hosted member.
    login(&host, &st);
    build(&tags[1], &format!("{unique} ours"));
    let (ok, out) = docker(&cfg, &["push", &tags[1]], None);
    assert!(ok, "{out}");
    docker(&cfg, &["rmi", "-f", &tags[1]], None);
    docker(&cfg, &["logout", &host], None);
    // Through the proxy, anonymous.
    let (ok, out) = docker(&cfg, &["pull", &tags[2]], None);
    assert!(ok, "{out}");
    assert!(content(&tags[2]).contains(&format!("{unique} upstream")));
    let cache = s.json(&["cache", "op"]).to_string();
    assert!(
        cache.contains("up/manifests/1") && cache.contains("up/blobs/sha256:"),
        "{cache}"
    );
    // Through the group: ours from the hosted member, the other through
    // the proxy.
    let (ok, out) = docker(&cfg, &["pull", &tags[4]], None);
    assert!(ok, "{out}");
    assert!(content(&tags[4]).contains(&format!("{unique} ours")));
    let (ok, out) = docker(&cfg, &["pull", &tags[3]], None);
    assert!(ok, "{out}");
    // With the upstream gone, from the cache (tags as they were).
    s.cli(&["repo", "set", "op", "metadata_minutes=0"]).unwrap();
    drop(up);
    for t in &tags[2..4] {
        docker(&cfg, &["rmi", "-f", t], None);
    }
    let (ok, out) = docker(&cfg, &["pull", &tags[2]], None);
    assert!(ok, "{out}");
    assert!(content(&tags[2]).contains(&format!("{unique} upstream")));
    // Pushing to the proxy or the group is refused.
    let (ok, _) = docker(&cfg, &["push", &tags[3]], None);
    assert!(!ok);
    // A pinned tag keeps its manifests and layers over the size limit;
    // what the cache names passes the deep check.
    let out = s.cli(&["cache", "op", "pin", "up/manifests/1"]).unwrap();
    let n: usize = out.split_whitespace().next().unwrap().parse().unwrap();
    assert!(n >= 1, "the tag's manifest and what it names: {out}");
    // (docker fetched only what its own store lacked: what the cached
    // manifests name and the cache has is pinned.)
    let cache = s.json(&["cache", "op"]);
    let pinned = cache["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["pinned"] == true)
        .count();
    assert!(pinned >= 1 && n >= pinned, "{cache}");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && !out.contains("missing"), "{out}");
    // A registry named by its host, as docker names it.
    s.cli(&[
        "repo",
        "create",
        "hub",
        "-f",
        "oci",
        "-k",
        "proxy",
        "-s",
        "upstream=docker.io",
    ])
    .unwrap();
}

/// [`groups_with_a_private_member_are_kept_by_clients_only`] for a group
/// of registries: what a tag names, the tags list and a blob there are
/// each caller's own, varying by Authorization; a group of public
/// members is kept by any.
#[test]
fn oci_groups_with_a_private_member_are_kept_by_clients_only() {
    let s = Server::start();
    // opriv is made private once the public group lists it.
    for name in ["opriv", "opub"] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "oci",
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    for (name, members) in [("ogrp", "opriv,opub"), ("oall", "opub")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "oci",
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    s.cli(&["repo", "set", "opriv", "visibility=private"])
        .unwrap();
    let tok = s
        .cli(&[
            "token",
            "create",
            "ci",
            "--repos",
            "opriv,opub,ogrp",
            "--write",
        ])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let anon = Reg {
        tok: None,
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        host: None,
    };
    let mut layers = Vec::new();
    for (name, layer) in [("opriv", b"PRIVATE-LAYER"), ("opub", b"PUBLIC-SQUAT!")] {
        let cfg = reg.blob(&format!("{name}/app"), b"{}");
        let layer = reg.blob(&format!("{name}/app"), layer);
        let m = image_manifest(&cfg, &[(&layer, 13)], None);
        let (st, digest) = reg.manifest(&format!("{name}/app"), "1", OCI_M, &m);
        assert_eq!(st, 201, "{name}: {digest}");
        layers.push(layer);
    }
    let private_layer = format!("/v2/ogrp/app/blobs/{}", layers[0]);
    for (m, path) in [
        (reqwest::Method::GET, "/v2/ogrp/app/manifests/1"),
        (reqwest::Method::HEAD, "/v2/ogrp/app/manifests/1"),
        (reqwest::Method::GET, "/v2/ogrp/app/tags/list"),
        (reqwest::Method::GET, private_layer.as_str()),
    ] {
        for who in [&anon, &reg] {
            let r = seen(who.req(m.clone(), path).send().unwrap());
            let auth = who.tok.is_some();
            assert!(
                r.vary.contains("Authorization"),
                "{m} {path} {auth}: {} {}",
                r.status,
                r.vary
            );
            if r.status == 200 {
                assert!(
                    r.cache == "no-cache" || r.cache.starts_with("private"),
                    "{m} {path} {auth}: {}",
                    r.cache
                );
            }
        }
    }
    let r = seen(
        anon.req(reqwest::Method::GET, "/v2/oall/app/manifests/1")
            .send()
            .unwrap(),
    );
    assert_eq!(
        (r.status, r.cache.as_str(), r.vary.as_str()),
        (200, "no-cache", "")
    );
}

/// What a tag names, and the tags list, change in place: asked again
/// each time.
#[test]
fn oci_tags_are_revalidated() {
    let s = Server::start();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "img", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let cfg = reg.blob("img/app", b"{}");
    let layer = reg.blob("img/app", &[7u8; 1000]);
    let m = image_manifest(&cfg, &[(&layer, 1000)], None);
    let (st, digest) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    for path in ["/v2/img/app/manifests/1.0", "/v2/img/app/tags/list"] {
        let r = seen(reg.req(reqwest::Method::GET, path).send().unwrap());
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.cache, "private, no-cache", "{path}");
        assert!(r.vary.contains("Authorization"), "{path}: {}", r.vary);
    }
    let r = seen(
        reg.req(reqwest::Method::GET, &format!("/v2/img/app/blobs/{layer}"))
            .send()
            .unwrap(),
    );
    assert_eq!(r.status, 200);
    assert!(r.cache.starts_with("private"), "{}", r.cache);
}

/// An anonymous registry client of the tests' server `s`.
fn anon_reg(s: &Server) -> Reg<'static> {
    Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: None,
        host: None,
    }
}

/// A registry request `m` of `path` by `who`, with If-None-Match `inm`.
fn reg_ask(who: &Reg, m: reqwest::Method, path: &str, inm: Option<&str>) -> Seen {
    let mut r = who.req(m, path);
    if let Some(e) = inm {
        r = r.header("if-none-match", e);
    }
    seen(r.send().unwrap())
}

const OCI_YEAR: &str = "public, max-age=31536000, immutable";

/// What a registry names by its content, a blob and a manifest by its
/// digest, never changes: a public repository's are kept a year by any
/// cache, never asked again (`immutable`), a HEAD's and a 304's saying
/// so too; an answer to a request with credentials by its client alone.
#[test]
fn oci_cache_a_public_blob_is_immutable() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "opub",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "opub", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let anon = anon_reg(&s);
    let cfg = reg.blob("opub/app", b"{}");
    let layer = reg.blob("opub/app", b"hello layer");
    let m = image_manifest(&cfg, &[(&layer, 11)], None);
    let (st, digest) = reg.manifest("opub/app", "1.0.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    let (get, head) = (reqwest::Method::GET, reqwest::Method::HEAD);
    let blob = format!("/v2/opub/app/blobs/{layer}");
    let by_digest = format!("/v2/opub/app/manifests/{digest}");
    for path in [&blob, &by_digest] {
        let ok = reg_ask(&anon, get.clone(), path, None);
        assert_eq!(
            (ok.status, ok.cache.as_str(), ok.vary.as_str()),
            (200, OCI_YEAR, ""),
            "{path}"
        );
        assert!(!ok.etag.is_empty(), "{path}");
        let h = reg_ask(&anon, head.clone(), path, None);
        assert_eq!(
            (h.status, h.cache.as_str(), h.vary.as_str(), h.etag.as_str()),
            (200, OCI_YEAR, "", ok.etag.as_str()),
            "HEAD {path}"
        );
        for m in [&get, &head] {
            let r = reg_ask(&anon, m.clone(), path, Some(&ok.etag));
            assert_eq!(
                (r.status, r.cache.as_str(), r.vary.as_str(), r.etag.as_str()),
                (304, OCI_YEAR, "", ok.etag.as_str()),
                "{m} {path}"
            );
        }
        let r = reg_ask(&reg, get.clone(), path, None);
        assert_eq!(
            (r.status, r.cache.as_str()),
            (200, "private, max-age=31536000, immutable"),
            "{path} with credentials"
        );
        assert!(r.vary.contains("Authorization"), "{path}: {}", r.vary);
    }
    // A manifest's ETag is its digest.
    let r = reg_ask(&anon, get, &by_digest, None);
    assert_eq!(r.etag, format!("\"{digest}\""));
    assert_eq!(r.body, m);
}

/// A repository that is not public has its blobs and manifests by
/// digest kept by its client alone (`private`, varying by
/// Authorization), for a year as a public one's; so has a group with
/// such a member, which passes its member's answer on.
#[test]
fn oci_cache_a_private_blob_is_private() {
    let s = Server::start();
    s.cli(&["repo", "create", "opriv", "-f", "oci"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "ogrp",
        "-f",
        "oci",
        "-k",
        "group",
        "-s",
        "members=opriv",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "opriv,ogrp", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let cfg = reg.blob("opriv/app", b"{}");
    let layer = reg.blob("opriv/app", b"hello layer");
    let m = image_manifest(&cfg, &[(&layer, 11)], None);
    let (st, digest) = reg.manifest("opriv/app", "1.0.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    let mine = "private, max-age=31536000, immutable";
    for repo in ["opriv", "ogrp"] {
        for path in [
            format!("/v2/{repo}/app/blobs/{layer}"),
            format!("/v2/{repo}/app/manifests/{digest}"),
        ] {
            for m in [reqwest::Method::GET, reqwest::Method::HEAD] {
                let r = reg_ask(&reg, m.clone(), &path, None);
                assert_eq!((r.status, r.cache.as_str()), (200, mine), "{m} {path}");
                assert!(r.vary.contains("Authorization"), "{m} {path}: {}", r.vary);
                let n = reg_ask(&reg, m.clone(), &path, Some(&r.etag));
                assert_eq!((n.status, n.cache.as_str()), (304, mine), "{m} {path}");
                assert!(n.vary.contains("Authorization"), "{m} {path}: {}", n.vary);
            }
            let r = reg_ask(&anon_reg(&s), reqwest::Method::GET, &path, None);
            assert_eq!(r.status, 401, "{path}");
        }
    }
}

/// What a tag names changes in place: asked again each time
/// (`no-cache`), by its ETag, the manifest's digest, which an
/// If-None-Match names to be answered 304 with the ETag and the
/// Cache-Control, no body; a HEAD has the GET's headers. A tag pushed
/// again names another manifest: the old ETag gets it whole.
#[test]
fn oci_cache_a_manifest_by_tag_is_revalidated_by_its_etag() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "opub",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "opub", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let anon = anon_reg(&s);
    let cfg = reg.blob("opub/app", b"{}");
    let push = |layer: &[u8]| {
        let layer = reg.blob("opub/app", layer);
        let m = image_manifest(&cfg, &[(&layer, 11)], None);
        let (st, digest) = reg.manifest("opub/app", "1.0.0", OCI_M, &m);
        assert_eq!(st, 201, "{digest}");
        (m, digest)
    };
    let (m, digest) = push(b"hello layer");
    let path = "/v2/opub/app/manifests/1.0.0";
    let etag = format!("\"{digest}\"");
    let (get, head) = (reqwest::Method::GET, reqwest::Method::HEAD);
    let r = reg_ask(&anon, get.clone(), path, None);
    assert_eq!(
        (r.status, r.cache.as_str(), r.vary.as_str(), r.etag.as_str()),
        (200, "no-cache", "", etag.as_str())
    );
    assert_eq!(r.body, m);
    let h = anon.req(head.clone(), path).send().unwrap();
    assert_eq!(h.status().as_u16(), 200);
    for k in [
        "content-type",
        "content-length",
        "docker-content-digest",
        "etag",
        "cache-control",
    ] {
        assert!(h.headers().contains_key(k), "HEAD {k}");
    }
    assert_eq!(h.headers()["content-length"], m.len().to_string().as_str());
    assert_eq!(h.headers()["etag"], etag.as_str());
    let weak = format!("W/{etag}");
    for m in [&get, &head] {
        for inm in [etag.as_str(), weak.as_str(), "\"other\", *"] {
            let r = anon
                .req(m.clone(), path)
                .header("if-none-match", inm)
                .send()
                .unwrap();
            let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
            assert_eq!(
                (
                    r.status().as_u16(),
                    h("cache-control"),
                    h("etag"),
                    h("docker-content-digest"),
                    h("content-type"),
                ),
                (
                    304,
                    Some("no-cache".to_string()),
                    Some(etag.clone()),
                    Some(digest.clone()),
                    None
                ),
                "{m} {inm}"
            );
            assert!(r.bytes().unwrap().is_empty(), "{m} {inm}");
        }
    }
    // With credentials: the client's alone, revalidated all the same.
    let r = reg_ask(&reg, get.clone(), path, Some(&etag));
    assert_eq!((r.status, r.cache.as_str()), (304, "private, no-cache"));
    assert!(r.vary.contains("Authorization"), "{}", r.vary);
    // Pushed again: the tag names another manifest.
    let (m2, digest2) = push(b"hello again");
    assert_ne!(digest2, digest);
    let r = reg_ask(&anon, get, path, Some(&etag));
    assert_eq!(
        (r.status, r.etag.as_str(), r.body.as_str()),
        (200, format!("\"{digest2}\"").as_str(), m2.as_str())
    );
}

/// A proxy's manifest is answered as a hosted repository's: by a tag
/// revalidated by its ETag, the digest (none was sent), a 304 to an
/// If-None-Match that names it; by its digest, and its blobs, kept a
/// year. A public group passes either on, its hosted member's and its
/// proxy's alike.
#[test]
fn oci_cache_a_proxied_manifest_has_an_etag() {
    let up = Server::start();
    up.cli(&[
        "repo",
        "create",
        "img",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = up
        .cli(&["token", "create", "w", "--repos", "img", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let upreg = Reg {
        c: reqwest::blocking::Client::new(),
        base: up.url(""),
        tok: Some(&ut),
        host: None,
    };
    let cfg = upreg.blob("img/app", b"{}");
    let layer = upreg.blob("img/app", b"hello layer");
    let m = image_manifest(&cfg, &[(&layer, 11)], None);
    let (st, digest) = upreg.manifest("img/app", "1.0.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "mine",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "op",
        "-f",
        "oci",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{}/img", up.serve_port),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "og",
        "-f",
        "oci",
        "-k",
        "group",
        "-s",
        "members=mine,op",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let wt = s
        .cli(&["token", "create", "w", "--repos", "mine", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&wt),
        host: None,
    };
    let own_layer = reg.blob("mine/own", b"own layer!!");
    let own_cfg = reg.blob("mine/own", b"{}");
    let own = image_manifest(&own_cfg, &[(&own_layer, 11)], None);
    let (code, own_digest) = reg.manifest("mine/own", "1.0.0", OCI_M, &own);
    assert_eq!(code, 201, "{own_digest}");
    let anon = anon_reg(&s);
    let (get, head) = (reqwest::Method::GET, reqwest::Method::HEAD);
    for (path, digest, layer) in [
        ("/v2/op/app", &digest, &layer),
        ("/v2/og/app", &digest, &layer),
        ("/v2/og/own", &own_digest, &own_layer),
    ] {
        let etag = format!("\"{digest}\"");
        let tag = format!("{path}/manifests/1.0.0");
        for m in [&get, &head] {
            let r = reg_ask(&anon, m.clone(), &tag, None);
            assert_eq!(
                (r.status, r.cache.as_str(), r.vary.as_str(), r.etag.as_str()),
                (200, "no-cache", "", etag.as_str()),
                "{m} {tag}"
            );
            let r = reg_ask(&anon, m.clone(), &tag, Some(&etag));
            assert_eq!(
                (r.status, r.cache.as_str(), r.vary.as_str(), r.etag.as_str()),
                (304, "no-cache", "", etag.as_str()),
                "{m} {tag}"
            );
        }
        for named in [
            format!("{path}/manifests/{digest}"),
            format!("{path}/blobs/{layer}"),
        ] {
            let r = reg_ask(&anon, get.clone(), &named, None);
            assert_eq!(
                (r.status, r.cache.as_str(), r.vary.as_str()),
                (200, OCI_YEAR, ""),
                "{named}: {}",
                r.body
            );
            let n = reg_ask(&anon, get.clone(), &named, Some(&r.etag));
            assert_eq!((n.status, n.cache.as_str()), (304, OCI_YEAR), "{named}");
        }
    }
}

#[test]
fn oci_registry_protocol() {
    let s = Server::start();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    s.cli(&["repo", "create", "other", "-f", "oci"]).unwrap();
    assert!(
        s.cli(&["repo", "create", "v2", "-f", "files"]).is_err(),
        "v2 is kept"
    );
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "img", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let tok2 = s
        .cli(&["token", "create", "ci2", "--repos", "other", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let base = s.url("");
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: base.clone(),
        tok: Some(&tok),
        host: None,
    };
    let anon = Reg {
        c: reqwest::blocking::Client::new(),
        base: base.clone(),
        tok: None,
        host: None,
    };
    // The version check: 401 with a challenge without credentials.
    let r = anon.req(reqwest::Method::GET, "/v2/").send().unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    assert_eq!(
        reg.req(reqwest::Method::GET, "/v2/")
            .send()
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let cfg = reg.blob("img/app", b"{}");
    let layer = reg.blob("img/app", &vec![7u8; 100_000]);
    // A manifest naming a blob not uploaded is refused.
    let missing = format!("sha256:{}", "e".repeat(64));
    let (st, body) = reg.manifest(
        "img/app",
        "1.0",
        OCI_M,
        &image_manifest(&cfg, &[(&missing, 1)], None),
    );
    assert_eq!(st, 400);
    assert!(body.contains("MANIFEST_BLOB_UNKNOWN"), "{body}");
    let m = image_manifest(&cfg, &[(&layer, 100_000)], None);
    let (st, digest) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    // Pull by tag and by digest.
    let r = reg
        .req(reqwest::Method::GET, "/v2/img/app/manifests/1.0")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-type"], OCI_M);
    assert_eq!(r.headers()["docker-content-digest"], digest.as_str());
    assert_eq!(r.text().unwrap(), m);
    let r = reg
        .req(
            reqwest::Method::HEAD,
            &format!("/v2/img/app/manifests/{digest}"),
        )
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    // Pulls counted: a GET of the tagged manifest by tag or by digest;
    // not a HEAD, nor its blobs.
    let r = reg
        .req(
            reqwest::Method::GET,
            &format!("/v2/img/app/manifests/{digest}"),
        )
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let d = s.json(&["downloads", "img"]);
    assert_eq!(d["total"], 2, "{d}");
    assert_eq!(d["packages"][0]["name"], "app", "{d}");
    assert_eq!(d["packages"][0]["version"], "1.0", "{d}");
    let r = reg
        .req(reqwest::Method::GET, &format!("/v2/img/app/blobs/{layer}"))
        .header("range", "bytes=0-9")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().unwrap().as_ref(), &[7u8; 10]);
    // A signature referring to it, and the referrers API.
    let sig_cfg = reg.blob("img/app", b"{\"sig\":1}");
    let (st, sig) = reg.manifest(
        "img/app",
        &format!(
            "sha256:{}",
            pkgpod_deb::hash::hash_bytes(image_manifest(&sig_cfg, &[], Some(&digest)).as_bytes())
                .sha256
        ),
        OCI_M,
        &image_manifest(&sig_cfg, &[], Some(&digest)),
    );
    assert_eq!(st, 201, "{sig}");
    let refs: Value = reg
        .req(
            reqwest::Method::GET,
            &format!("/v2/img/app/referrers/{digest}"),
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(refs["manifests"][0]["digest"], sig.as_str(), "{refs}");
    // An index, whose children must be there.
    let index = |child: &str| {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"{OCI_M}","digest":"{child}","size":1}}]}}"#
        )
    };
    let idx = "application/vnd.oci.image.index.v1+json";
    assert_eq!(
        reg.manifest("img/app", "multi", idx, &index(&missing)).0,
        400
    );
    assert_eq!(
        reg.manifest("img/app", "multi", idx, &index(&digest)).0,
        201
    );
    // Tags, paged.
    for t in ["a", "b", "c"] {
        assert_eq!(reg.manifest("img/app", t, OCI_M, &m).0, 201);
    }
    let r = reg
        .req(reqwest::Method::GET, "/v2/img/app/tags/list?n=2")
        .send()
        .unwrap();
    assert!(r.headers()["link"].to_str().unwrap().contains("last=a"));
    let t: Value = r.json().unwrap();
    assert_eq!(t["tags"], serde_json::json!(["1.0", "a"]));
    let t: Value = reg
        .req(reqwest::Method::GET, "/v2/img/app/tags/list?last=b")
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(t["tags"], serde_json::json!(["c", "multi"]));
    // A manifest a tag names cannot be removed by path; by the API its
    // tags go with it.
    let path = format!("app/_manifests/{digest}");
    assert!(s.cli(&["rm", "img", &path, "-y"]).is_err());
    assert_eq!(
        reg.req(reqwest::Method::DELETE, "/v2/img/app/manifests/c")
            .send()
            .unwrap()
            .status()
            .as_u16(),
        202
    );
    assert_eq!(
        reg.req(reqwest::Method::GET, "/v2/img/app/manifests/c")
            .send()
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    // Docker's own schema2 manifests, as the classic image store pushes
    // them; a blob of a few MiB in chunks; references checked.
    let big = reg.blob("img/d2", &vec![3u8; 5 << 20]);
    let c2 = reg.blob("img/d2", b"{\"d2\":1}");
    let d2m = "application/vnd.docker.distribution.manifest.v2+json";
    let schema2 = format!(
        r#"{{"schemaVersion":2,"mediaType":"{d2m}","config":{{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"{c2}","size":8}},"layers":[{{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":"{big}","size":{}}}]}}"#,
        5 << 20
    );
    assert_eq!(reg.manifest("img/d2", "latest", d2m, &schema2).0, 201);
    let r = reg
        .req(reqwest::Method::GET, "/v2/img/d2/manifests/latest")
        .send()
        .unwrap();
    assert_eq!(r.headers()["content-type"], d2m);
    assert_eq!(r.text().unwrap(), schema2);
    let r = reg
        .req(reqwest::Method::GET, &format!("/v2/img/d2/blobs/{big}"))
        .send()
        .unwrap();
    assert_eq!(r.bytes().unwrap().len(), 5 << 20);
    for bad in ["sha256:xyz", "-bad", "sha512:aa"] {
        let r = reg
            .req(reqwest::Method::GET, &format!("/v2/img/d2/manifests/{bad}"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{bad}");
    }

    // Open uploads are bounded per repository.
    let mut started = 0;
    loop {
        let r = reg
            .req(reqwest::Method::POST, "/v2/img/many/blobs/uploads/")
            .send()
            .unwrap();
        if r.status().as_u16() != 202 {
            assert_eq!(r.status().as_u16(), 429);
            break;
        }
        started += 1;
        assert!(started <= 64, "no bound");
    }
    assert_eq!(started, 64);

    // Another repository: neither sees nor mounts img's blobs without
    // read access to img.
    let reg2 = Reg {
        c: reqwest::blocking::Client::new(),
        base: base.clone(),
        tok: Some(&tok2),
        host: None,
    };
    let r = reg2
        .req(reqwest::Method::GET, &format!("/v2/other/x/blobs/{layer}"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let r = reg2
        .req(
            reqwest::Method::POST,
            &format!("/v2/other/x/blobs/uploads/?mount={layer}&from=img/app"),
        )
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 202, "no mount: a new upload instead");
    // With read access to both, the mount is made.
    let both = s
        .cli(&["token", "create", "both", "--repos", "img,other", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg3 = Reg {
        c: reqwest::blocking::Client::new(),
        base,
        tok: Some(&both),
        host: None,
    };
    let r = reg3
        .req(
            reqwest::Method::POST,
            &format!("/v2/other/x/blobs/uploads/?mount={layer}&from=img/app"),
        )
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    assert_eq!(
        reg2.req(reqwest::Method::HEAD, &format!("/v2/other/x/blobs/{layer}"))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // Writing without the right: 403 for a known caller, 401 without.
    assert_eq!(
        reg2.req(reqwest::Method::POST, "/v2/img/app/blobs/uploads/")
            .send()
            .unwrap()
            .status()
            .as_u16(),
        404,
        "img is not other's to see"
    );
    assert_eq!(
        anon.req(reqwest::Method::POST, "/v2/img/app/blobs/uploads/")
            .send()
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    // Every push was a version; the catalog has the tags.
    let found = s.json(&["search", "app"]);
    assert!(found.to_string().contains("multi"), "{found}");
}

/// A mount's `from` is a name of the registry the request came to: a
/// registry at some host's root does not take every name.
#[test]
fn oci_mounts_name_a_repository_of_the_same_registry() {
    let s = Server::start();
    for (name, extra) in [
        ("img", None),
        ("other", None),
        ("rooted", Some("urls=http://reg.test/")),
    ] {
        let mut args = vec!["repo", "create", name, "-f", "oci"];
        if let Some(e) = extra {
            args.extend(["-s", e]);
        }
        s.cli(&args).unwrap();
    }
    let tok = s
        .cli(&[
            "token",
            "create",
            "ci",
            "--repos",
            "img,other,rooted",
            "--write",
        ])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let layer = reg.blob("img/app", b"a layer to mount");
    let mount = |reg: &Reg, into: &str, from: &str| {
        reg.req(
            reqwest::Method::POST,
            &format!("/v2/{into}/blobs/uploads/?mount={layer}&from={from}"),
        )
        .send()
        .unwrap()
        .status()
        .as_u16()
    };
    assert_eq!(mount(&reg, "other/x", "img/app"), 201);
    assert_eq!(
        reg.req(reqwest::Method::HEAD, &format!("/v2/other/x/blobs/{layer}"))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // On the rooted registry's host, its own names: img/app there is
    // rooted's (which has no such blob), so no mount.
    let rooted = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: Some("reg.test"),
    };
    assert_eq!(mount(&rooted, "y", "img/app"), 202);
    let own = rooted.blob("app", b"a layer of rooted's");
    let r = rooted
        .req(
            reqwest::Method::POST,
            &format!("/v2/z/blobs/uploads/?mount={own}&from=app"),
        )
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
}

/// A blob uploaded to a repository, which no manifest names yet, is
/// that repository's alone and only while it lives: another repository
/// does not serve it by its digest, and a repository deleted and made
/// again under the same name has had nothing uploaded.
#[test]
fn oci_uploads_are_their_repositorys_until_it_is_deleted() {
    let s = Server::start();
    for name in ["img", "other"] {
        s.cli(&["repo", "create", name, "-f", "oci"]).unwrap();
    }
    let token = |name: &str| {
        s.cli(&["token", "create", name, "--repos", "img,other", "--write"])
            .unwrap()
            .trim()
            .to_string()
    };
    let tok = token("ci");
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let status = |reg: &Reg, m: reqwest::Method, path: &str| {
        reg.req(m, path).send().unwrap().status().as_u16()
    };
    // One in chunks, one in a single request.
    let chunked: &[u8] = b"hello, a layer of acme 1.0.0";
    let layer = reg.blob("img/app", chunked);
    let single: &[u8] = b"hello, acme 1.0.0 in one request";
    let one = format!("sha256:{}", pkgpod_deb::hash::hash_bytes(single).sha256);
    let r = reg
        .req(
            reqwest::Method::POST,
            &format!("/v2/img/app/blobs/uploads/?digest={one}"),
        )
        .body(single.to_vec())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let r = reg
        .req(reqwest::Method::GET, &format!("/v2/img/app/blobs/{layer}"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().unwrap().as_ref(), chunked);
    for d in [&layer, &one] {
        let at = |repo: &str| format!("/v2/{repo}/app/blobs/{d}");
        assert_eq!(status(&reg, reqwest::Method::HEAD, &at("img")), 200, "{d}");
        // Mounted into another image of its own.
        let mount = format!("/v2/img/copy/blobs/uploads/?mount={d}&from=img/app");
        assert_eq!(status(&reg, reqwest::Method::POST, &mount), 201, "{d}");
        // Not another repository's, to a caller who may write both.
        let r = reg.req(reqwest::Method::GET, &at("other")).send().unwrap();
        assert_eq!(r.status().as_u16(), 404, "{d}");
        assert!(r.text().unwrap().contains("BLOB_UNKNOWN"), "{d}");
        assert_eq!(status(&reg, reqwest::Method::HEAD, &at("other")), 404);
        let mount = format!("/v2/other/copy/blobs/uploads/?mount={d}&from=other/app");
        assert_eq!(
            status(&reg, reqwest::Method::POST, &mount),
            202,
            "no mount of {d}: a new upload instead"
        );
    }
    // The same bytes uploaded to other are other's (and stay stored
    // when img goes).
    assert_eq!(reg.blob("other/app", chunked), layer);
    assert_eq!(reg.blob("other/app", single), one);

    // Deleted and made again: what was uploaded before is not its.
    s.cli(&["repo", "delete", "img", "-y"]).unwrap();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    let tok2 = token("ci2");
    let reg2 = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok2),
        host: None,
    };
    for d in [&layer, &one] {
        let at = |repo: &str| format!("/v2/{repo}/app/blobs/{d}");
        let r = reg2.req(reqwest::Method::GET, &at("img")).send().unwrap();
        assert_eq!(r.status().as_u16(), 404, "{d}");
        assert!(r.text().unwrap().contains("BLOB_UNKNOWN"), "{d}");
        assert_eq!(status(&reg2, reqwest::Method::HEAD, &at("other")), 200);
        let mount = format!("/v2/img/copy/blobs/uploads/?mount={d}&from=img/app");
        assert_eq!(status(&reg2, reqwest::Method::POST, &mount), 202, "{d}");
    }
    // A blob uploaded now is its; a manifest naming an old one is not.
    let cfg = reg2.blob("img/app", b"{}");
    assert_eq!(
        status(
            &reg2,
            reqwest::Method::HEAD,
            &format!("/v2/img/app/blobs/{cfg}")
        ),
        200
    );
    let (st, body) = reg2.manifest(
        "img/app",
        "1.0",
        OCI_M,
        &image_manifest(&cfg, &[(&layer, chunked.len())], None),
    );
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("MANIFEST_BLOB_UNKNOWN"), "{body}");
}

/// What a deleted repository's format state left under its name (its
/// forget failed, or an upload begun before the delete was recorded
/// after it) is not the state of one made again under that name: the
/// registry neither serves nor mounts a blob never uploaded to it,
/// though its bytes are in the store. What is uploaded to the new one
/// is its.
#[test]
fn oci_format_state_left_by_a_deleted_repository_is_not_a_new_ones() {
    let s = Server::start();
    for name in ["img", "other"] {
        s.cli(&["repo", "create", name, "-f", "oci"]).unwrap();
    }
    let token = |name: &str| {
        s.cli(&["token", "create", name, "--repos", "img,other", "--write"])
            .unwrap()
            .trim()
            .to_string()
    };
    let tok = token("ci");
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    // The bytes are in the store, uploaded to other.
    let layer = reg.blob("other/app", b"hello, a layer of acme 1.0.0");
    let hex = layer.trim_start_matches("sha256:").to_string();
    s.cli(&["repo", "delete", "img", "-y"]).unwrap();
    // The row such a delete leaves behind.
    sql(
        &s,
        &format!(
            "INSERT INTO format_state (format, repo, key, value, created)
             VALUES ('oci', 'img', '{hex}', x'', 0)"
        ),
    );
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    let tok2 = token("ci2");
    let reg2 = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok2),
        host: None,
    };
    let status =
        |m: reqwest::Method, path: &str| reg2.req(m, path).send().unwrap().status().as_u16();
    let at = format!("/v2/img/app/blobs/{layer}");
    let r = reg2.req(reqwest::Method::GET, &at).send().unwrap();
    assert_eq!(r.status().as_u16(), 404, "a blob never uploaded to img");
    assert!(r.text().unwrap().contains("BLOB_UNKNOWN"));
    assert_eq!(status(reqwest::Method::HEAD, &at), 404);
    let mount = format!("/v2/other/copy/blobs/uploads/?mount={layer}&from=img/app");
    assert_eq!(
        status(reqwest::Method::POST, &mount),
        202,
        "no mount from img: a new upload instead"
    );
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    let left: i64 = c
        .query_row(
            "SELECT count(*) FROM format_state WHERE repo = 'img'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0, "making img dropped what was left under its name");
    // Uploaded to the new img: its.
    assert_eq!(reg2.blob("img/app", b"hello, a layer of acme 1.0.0"), layer);
    assert_eq!(status(reqwest::Method::HEAD, &at), 200);
}

/// An upload begun in a repository since deleted is unknown to one made
/// again under its name, to a writer of that one who holds the old
/// upload's address: neither finished (the new repository would serve
/// a blob never uploaded to it), continued, read nor cancelled there.
/// It is dropped, and does not count against the new one's uploads.
#[test]
fn oci_uploads_begun_in_a_deleted_repository_are_unknown_in_a_new_one() {
    use reqwest::Method;
    let s = Server::start();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    let token = |name: &str| {
        s.cli(&["token", "create", name, "--repos", "img", "--write"])
            .unwrap()
            .trim()
            .to_string()
    };
    let tok = token("ci");
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let data: &[u8] = b"hello, a layer of acme 1.0.0";
    let d = format!("sha256:{}", pkgpod_deb::hash::hash_bytes(data).sha256);
    let start = |reg: &Reg| {
        reg.req(Method::POST, "/v2/img/app/blobs/uploads/")
            .send()
            .unwrap()
    };
    // Four begun with a first chunk, and as many more as a repository
    // may have open.
    let begun: Vec<String> = (0..4)
        .map(|_| {
            let r = start(&reg);
            assert_eq!(r.status().as_u16(), 202);
            let loc = r.headers()["location"].to_str().unwrap().to_string();
            let r = reg
                .req(Method::PATCH, &loc)
                .header("content-range", "0-4")
                .body(data[..5].to_vec())
                .send()
                .unwrap();
            assert_eq!(r.status().as_u16(), 202);
            loc
        })
        .collect();
    for _ in 4..64 {
        assert_eq!(start(&reg).status().as_u16(), 202);
    }
    assert_eq!(
        start(&reg).status().as_u16(),
        429,
        "img's uploads at the bound"
    );

    s.cli(&["repo", "delete", "img", "-y"]).unwrap();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    let tok2 = token("ci2");
    let reg2 = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok2),
        host: None,
    };
    // The old uploads, none used yet, do not count against the new
    // img's: it may begin its own.
    assert_eq!(
        start(&reg2).status().as_u16(),
        202,
        "the old uploads are not img's"
    );
    let unknown = |r: reqwest::blocking::Response, what: &str| {
        assert_eq!(r.status().as_u16(), 404, "{what} of an old upload");
        let body = r.text().unwrap();
        assert!(body.contains("BLOB_UPLOAD_UNKNOWN"), "{what}: {body}");
    };
    let finish = format!("{}?digest={d}", begun[0]);
    let rest = |m: Method, at: &str| reg2.req(m, at).body(data[5..].to_vec()).send().unwrap();
    unknown(rest(Method::PUT, &finish), "PUT");
    unknown(rest(Method::PATCH, &begun[1]), "PATCH");
    unknown(reg2.req(Method::GET, &begun[2]).send().unwrap(), "GET");
    unknown(
        reg2.req(Method::DELETE, &begun[3]).send().unwrap(),
        "DELETE",
    );
    // Dropped: asked again, still unknown.
    unknown(rest(Method::PUT, &finish), "PUT again");
    let at = format!("/v2/img/app/blobs/{d}");
    let r = reg2.req(Method::HEAD, &at).send().unwrap();
    assert_eq!(r.status().as_u16(), 404, "a blob never uploaded to img");
    // Its own uploads are its.
    assert_eq!(reg2.blob("img/app", data), d);
    assert_eq!(
        reg2.req(Method::HEAD, &at)
            .send()
            .unwrap()
            .status()
            .as_u16(),
        200
    );
}

#[test]
fn oci_upload_sessions_referrers_and_index_children() {
    let s = Server::start();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    s.cli(&["repo", "create", "other", "-f", "oci"]).unwrap();
    let token = |name: &str, repo: &str| {
        s.cli(&["token", "create", name, "--repos", repo, "--write"])
            .unwrap()
            .trim()
            .to_string()
    };
    let (tok, tok2) = (token("ci", "img"), token("ci2", "other"));
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    let reg2 = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok2),
        host: None,
    };
    let status = |reg: &Reg, m: reqwest::Method, path: &str| {
        reg.req(m, path).send().unwrap().status().as_u16()
    };
    // An upload session is its repository's: another repository's
    // writer cannot cancel it, and an unknown one is not cancelled.
    let r = reg
        .req(reqwest::Method::POST, "/v2/img/app/blobs/uploads/")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let id = r.headers()["docker-upload-uuid"]
        .to_str()
        .unwrap()
        .to_string();
    let theirs = format!("/v2/other/x/blobs/uploads/{id}");
    let mine = format!("/v2/img/app/blobs/uploads/{id}");
    assert_eq!(status(&reg2, reqwest::Method::DELETE, &theirs), 404);
    assert_eq!(status(&reg, reqwest::Method::GET, &mine), 204, "still open");
    assert_eq!(status(&reg, reqwest::Method::DELETE, &mine), 204);
    assert_eq!(status(&reg, reqwest::Method::DELETE, &mine), 404);

    // A referrer's annotations are in its descriptor.
    let cfg = reg.blob("img/app", b"{}");
    let m = image_manifest(&cfg, &[], None);
    let (st, digest) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 201, "{digest}");
    let sig = image_manifest(&cfg, &[], Some(&digest));
    let sig = format!(
        r#"{},"annotations":{{"org.example.signer":"ci"}}}}"#,
        &sig[..sig.len() - 1]
    );
    let sig_digest = format!(
        "sha256:{}",
        pkgpod_deb::hash::hash_bytes(sig.as_bytes()).sha256
    );
    assert_eq!(reg.manifest("img/app", &sig_digest, OCI_M, &sig).0, 201);
    let refs: Value = reg
        .req(
            reqwest::Method::GET,
            &format!("/v2/img/app/referrers/{digest}"),
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(
        refs["manifests"][0]["annotations"]["org.example.signer"], "ci",
        "{refs}"
    );

    // A manifest an index lists stays: a conflict that names the index,
    // not a denial.
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"{OCI_M}","digest":"{digest}","size":1}}]}}"#
    );
    let (st, idx) = reg.manifest(
        "img/app",
        "multi",
        "application/vnd.oci.image.index.v1+json",
        &index,
    );
    assert_eq!(st, 201, "{idx}");
    let r = reg
        .req(
            reqwest::Method::DELETE,
            &format!("/v2/img/app/manifests/{digest}"),
        )
        .send()
        .unwrap();
    let st = r.status().as_u16();
    let body = r.text().unwrap();
    assert_eq!(st, 409, "{body}");
    assert!(
        body.contains("MANIFEST_INVALID") && body.contains(&idx[7..]),
        "{body}"
    );
    assert_eq!(
        status(
            &reg,
            reqwest::Method::GET,
            &format!("/v2/img/app/manifests/{digest}")
        ),
        200
    );
}

/// docker with its own config directory; (ok, output).
fn docker(cfg: &Path, args: &[&str], stdin: Option<&str>) -> (bool, String) {
    use std::io::Write;
    let mut c = Command::new("docker");
    c.env("DOCKER_CONFIG", cfg)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut ch = c.spawn().unwrap();
    if let Some(i) = stdin {
        ch.stdin.take().unwrap().write_all(i.as_bytes()).unwrap();
    }
    drop(ch.stdin.take());
    let o = ch.wait_with_output().unwrap();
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
fn oci_with_docker() {
    let probe = Command::new("docker").arg("info").output();
    if !probe.is_ok_and(|o| o.status.success()) {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "pub",
        "-f",
        "oci",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["repo", "create", "copy", "-f", "oci"]).unwrap();
    let tok = s
        .cli(&[
            "token",
            "create",
            "ci",
            "--repos",
            "img,pub,copy",
            "--write",
        ])
        .unwrap()
        .trim()
        .to_string();
    let host = format!("127.0.0.1:{}", s.serve_port);
    let cfg = s.dir.path().join("docker");
    std::fs::create_dir_all(&cfg).unwrap();
    // Images built here, from nothing: no network.
    let build = |tag: &str, text: &str| {
        let d = s
            .dir
            .path()
            .join(format!("ctx-{}", tag.replace(['/', ':'], "_")));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("hello.txt"), text).unwrap();
        std::fs::write(
            d.join("Dockerfile"),
            "FROM scratch\nCOPY hello.txt /hello.txt\n",
        )
        .unwrap();
        let (ok, out) = docker(&cfg, &["build", "-q", "-t", tag, d.to_str().unwrap()], None);
        assert!(ok, "{out}");
    };
    let content = |tag: &str| {
        let (ok, id) = docker(&cfg, &["create", tag, "/x"], None);
        assert!(ok, "{id}");
        let id = id.trim().to_string();
        let (ok, out) = docker(&cfg, &["cp", &format!("{id}:/hello.txt"), "-"], None);
        docker(&cfg, &["rm", &id], None);
        assert!(ok, "{out}");
        out
    };
    let mine: Vec<String> = ["img/hello:1", "pub/hello:1", "copy/hello:1"]
        .iter()
        .map(|t| format!("{host}/{t}"))
        .collect();
    // Only the tags made here go, also when an assertion fails.
    struct Cleanup(PathBuf, Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for t in &self.1 {
                docker(&self.0, &["rmi", "-f", t], None);
            }
        }
    }
    let _cleanup = Cleanup(cfg.clone(), mine.clone());
    for t in &mine {
        docker(&cfg, &["rmi", "-f", t], None);
    }
    let unique = format!("pkgpod {}", s.serve_port);

    // A private repository: login with a token, push, remove, pull.
    let (ok, out) = docker(
        &cfg,
        &["login", &host, "-u", "token", "--password-stdin"],
        Some(&tok),
    );
    assert!(ok, "{out}");
    build(&mine[0], &format!("{unique} one"));
    let (ok, out) = docker(&cfg, &["push", &mine[0]], None);
    assert!(ok, "{out}");
    docker(&cfg, &["rmi", "-f", &mine[0]], None);
    let (ok, out) = docker(&cfg, &["pull", &mine[0]], None);
    assert!(ok, "{out}");
    assert!(content(&mine[0]).contains(&format!("{unique} one")));
    // Pushed again with other content, then rolled back: the old one.
    let first = s.json(&["versions", "img"])[0]["seq"].as_i64().unwrap();
    build(&mine[0], &format!("{unique} two"));
    let (ok, out) = docker(&cfg, &["push", &mine[0]], None);
    assert!(ok, "{out}");
    let plan = s
        .cli(&["rollback", "img", &first.to_string(), "-y"])
        .unwrap();
    assert!(!plan.contains("not applied"), "{plan}");
    docker(&cfg, &["rmi", "-f", &mine[0]], None);
    let (ok, out) = docker(&cfg, &["pull", &mine[0]], None);
    assert!(ok, "{out}");
    assert!(content(&mine[0]).contains(&format!("{unique} one")));
    // Promoted into another repository, pulled from there.
    s.cli(&["promote", "img", "copy", "hello", "-y"]).unwrap();
    let (ok, out) = docker(&cfg, &["pull", &mine[2]], None);
    assert!(ok, "{out}");
    assert!(content(&mine[2]).contains(&format!("{unique} one")));

    // A public repository: pushed with the token, pulled without, and
    // no push without.
    build(&mine[1], &format!("{unique} public"));
    let (ok, out) = docker(&cfg, &["push", &mine[1]], None);
    assert!(ok, "{out}");
    docker(&cfg, &["logout", &host], None);
    docker(&cfg, &["rmi", "-f", &mine[1]], None);
    let (ok, out) = docker(&cfg, &["pull", &mine[1]], None);
    assert!(ok, "anonymous pull: {out}");
    assert!(content(&mine[1]).contains(&format!("{unique} public")));
    build(&mine[1], &format!("{unique} anonymous"));
    let (ok, out) = docker(&cfg, &["push", &mine[1]], None);
    assert!(!ok, "anonymous push: {out}");
}

#[test]
fn oci_import_of_chosen_images() {
    let s = Server::start();
    s.cli(&["repo", "create", "src", "-f", "oci"]).unwrap();
    s.cli(&["repo", "create", "dst", "-f", "oci"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "src,dst", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let reg = Reg {
        c: reqwest::blocking::Client::new(),
        base: s.url(""),
        tok: Some(&tok),
        host: None,
    };
    // A two-platform image upstream.
    let mut kids = Vec::new();
    for arch in ["amd64", "arm64"] {
        let cfg = reg.blob("src/app", format!("{{\"arch\":\"{arch}\"}}").as_bytes());
        let layer = reg.blob("src/app", format!("layer for {arch}").as_bytes());
        let m = image_manifest(&cfg, &[(&layer, 13)], None);
        let (st, d) = reg.manifest(
            "src/app",
            &format!(
                "sha256:{}",
                pkgpod_deb::hash::hash_bytes(m.as_bytes()).sha256
            ),
            OCI_M,
            &m,
        );
        assert_eq!(st, 201, "{d}");
        kids.push(format!(
            r#"{{"mediaType":"{OCI_M}","digest":"{d}","size":{},"platform":{{"os":"linux","architecture":"{arch}"}}}}"#,
            m.len()
        ));
    }
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}}"#,
        kids.join(",")
    );
    let (st, idx) = reg.manifest(
        "src/app",
        "multi",
        "application/vnd.oci.image.index.v1+json",
        &index,
    );
    assert_eq!(st, 201, "{idx}");

    let source = s.url("");
    // Without credentials a private registry says no: the job fails.
    assert!(
        s.cli(&[
            "import",
            "dst",
            &source,
            "--image",
            "src/app:multi",
            "--wait"
        ])
        .is_err()
    );
    // All platforms: the index as it was, with its children.
    let out = s
        .cli_in(
            &[
                "import",
                "dst",
                &source,
                "--image",
                "src/app:multi",
                "--username",
                "token",
                "--wait",
            ],
            &tok,
        )
        .unwrap();
    assert!(out.contains("imported 1 image(s)"), "{out}");
    let r = reg
        .req(reqwest::Method::GET, "/v2/dst/src/app/manifests/multi")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["docker-content-digest"], idx.as_str());
    // One platform, under a path: its manifest is the image.
    let out = s
        .cli_in(
            &[
                "import",
                "dst",
                &source,
                "--image",
                "src/app:multi",
                "--platform",
                "linux/arm64",
                "--path",
                "only-arm",
                "--username",
                "token",
                "--wait",
            ],
            &tok,
        )
        .unwrap();
    assert!(out.contains("imported"), "{out}");
    let r = reg
        .req(
            reqwest::Method::GET,
            "/v2/dst/only-arm/src/app/manifests/multi",
        )
        .send()
        .unwrap();
    assert_eq!(r.headers()["content-type"], OCI_M);
    let body: Value = r.json().unwrap();
    let layer = body["layers"][0]["digest"].as_str().unwrap().to_string();
    let r = reg
        .req(
            reqwest::Method::GET,
            &format!("/v2/dst/only-arm/src/app/blobs/{layer}"),
        )
        .send()
        .unwrap();
    assert_eq!(r.text().unwrap(), "layer for arm64");
    // A platform the image does not have fails the job.
    assert!(
        s.cli_in(
            &[
                "import",
                "dst",
                &source,
                "--image",
                "src/app:multi",
                "--platform",
                "linux/s390x",
                "--username",
                "token",
                "--wait"
            ],
            &tok,
        )
        .is_err()
    );
}

#[test]
fn oci_at_a_host_root() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "rootreg",
        "-f",
        "oci",
        "-s",
        "urls=http://reg.test/",
    ])
    .unwrap();
    // A file tree at another host's root, with a registry under a path
    // on that host too.
    s.cli(&[
        "repo",
        "create",
        "site",
        "-f",
        "files",
        "-s",
        "visibility=public",
        "-s",
        "urls=http://both.test/",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "imgs",
        "-f",
        "oci",
        "-s",
        "urls=http://both.test/team/",
    ])
    .unwrap();
    let tok = s
        .cli(&[
            "token",
            "create",
            "ci",
            "--repos",
            "rootreg,imgs,site",
            "--write",
        ])
        .unwrap()
        .trim()
        .to_string();
    for (host, name) in [("reg.test", "app"), ("both.test", "team/app")] {
        let reg = Reg {
            c: reqwest::blocking::Client::new(),
            base: s.url(""),
            tok: Some(&tok),
            host: Some(host),
        };
        // The version check, before any login and with one.
        let anon = Reg {
            c: reqwest::blocking::Client::new(),
            base: s.url(""),
            tok: None,
            host: Some(host),
        };
        let r = anon.req(reqwest::Method::GET, "/v2/").send().unwrap();
        assert_eq!(r.status().as_u16(), 401, "{host}");
        assert!(
            r.headers()["www-authenticate"]
                .to_str()
                .unwrap()
                .starts_with("Basic")
        );
        let r = reg.req(reqwest::Method::GET, "/v2/").send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{host}: {}", r.text().unwrap());
        let cfg = reg.blob(name, b"{}");
        let layer = reg.blob(name, b"layer");
        let (st, out) = reg.manifest(
            name,
            "1.0",
            OCI_M,
            &image_manifest(&cfg, &[(&layer, 5)], None),
        );
        assert_eq!(st, 201, "{host}: {out}");
    }
    // The file tree at both.test's root is served as before.
    let r = reqwest::blocking::Client::new()
        .put(s.url("/hello.txt"))
        .header("host", "both.test")
        .basic_auth("token", Some(&tok))
        .body("hi")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let r = reqwest::blocking::Client::new()
        .get(s.url("/hello.txt"))
        .header("host", "both.test")
        .send()
        .unwrap();
    assert_eq!(r.text().unwrap(), "hi");
}

#[test]
fn oci_with_docker_on_its_own_host() {
    let probe = Command::new("docker").arg("info").output();
    if !probe.is_ok_and(|o| o.status.success()) {
        return;
    }
    // A registry at a host's root, as docker.example.org would be; docker
    // talks plain HTTP to localhost only, so the host is localhost:<port>.
    let s = Server::start();
    let host = format!("localhost:{}", s.serve_port);
    s.cli(&[
        "repo",
        "create",
        "images",
        "-f",
        "oci",
        "-s",
        &format!("urls=http://{host}/"),
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "images", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let cfg = s.dir.path().join("docker");
    std::fs::create_dir_all(&cfg).unwrap();
    let ctx = s.dir.path().join("ctx");
    std::fs::create_dir_all(&ctx).unwrap();
    std::fs::write(ctx.join("hello.txt"), "own host").unwrap();
    std::fs::write(
        ctx.join("Dockerfile"),
        "FROM scratch\nCOPY hello.txt /hello.txt\n",
    )
    .unwrap();
    let image = format!("{host}/app:1");
    let (ok, out) = docker(
        &cfg,
        &["build", "-q", "-t", &image, ctx.to_str().unwrap()],
        None,
    );
    assert!(ok, "{out}");
    let (ok, out) = docker(
        &cfg,
        &["login", &host, "-u", "token", "--password-stdin"],
        Some(&tok),
    );
    assert!(ok, "{out}");
    let (ok, out) = docker(&cfg, &["push", &image], None);
    assert!(ok, "{out}");
    let (ok, out) = docker(&cfg, &["rmi", &image], None);
    assert!(ok, "{out}");
    let (ok, out) = docker(&cfg, &["pull", &image], None);
    assert!(ok, "{out}");
    let _ = docker(&cfg, &["rmi", &image], None);
    // Its address is that host's: by another, the image is not there.
    let r = reqwest::blocking::Client::new()
        .get(s.url("/v2/images/app/tags/list"))
        .basic_auth("token", Some(&tok))
        .send()
        .unwrap();
    assert_ne!(r.status().as_u16(), 200);
}
