// SPDX-License-Identifier: AGPL-3.0-only

//! npm registries: hosted, proxies and groups, with npm.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;

/// A group of npm registries with npm: a package from the first member
/// that has it, alone. What the group refuses, npm shows the group's
/// reason for, as a hosted registry's: a package no member has, and a
/// publish, which goes to a member.
#[test]
fn group_of_npm_registries() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    for r in ["js1", "js2"] {
        s.cli(&["repo", "create", r, "-f", "npm"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "jsg",
        "-f",
        "npm",
        "-k",
        "group",
        "-s",
        "members=js1,js2",
    ])
    .unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "js1,js2", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let port = s.serve_port;
    let src = s.dir.path().join("src");
    for (r, n, v) in [
        ("js1", "hello-pkg", "1.0.0"),
        ("js2", "hello-pkg", "2.0.0"),
        ("js2", "other-pkg", "1.0.0"),
    ] {
        let home = s.dir.path().join(format!("pub-{r}"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("npmrc"),
            format!(
                "registry=http://127.0.0.1:{port}/{r}/\n//127.0.0.1:{port}/{r}/:_authToken={w}\n"
            ),
        )
        .unwrap();
        let d = npm_package(&src.join(r), n, v);
        let (ok, out) = npm(&home, &d, &["publish"]);
        assert!(ok, "{out}");
    }
    let gt = s
        .cli(&["token", "create", "r", "--repos", "jsg"])
        .unwrap()
        .trim()
        .to_string();
    let home = s.dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("npmrc"),
        format!("registry=http://127.0.0.1:{port}/jsg/\n//127.0.0.1:{port}/jsg/:_authToken={gt}\n"),
    )
    .unwrap();
    let app = s.dir.path().join("app");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(&home, &app, &["install", "hello-pkg", "other-pkg"]);
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(app.join("node_modules/hello-pkg/index.js")).unwrap();
    assert!(v.contains("1.0.0"), "the first member's: {v}");
    assert!(app.join("node_modules/other-pkg/index.js").is_file());
    let (ok, out) = npm(&home, &app, &["install", "hello-pkg@2.0.0"]);
    assert!(!ok, "a later member's version: {out}");
    // A package no member has: npm's 404, with the registry's reason.
    let (ok, out) = npm(&home, &app, &["install", "nope-pkg"]);
    let said = format!("404 Not Found - GET http://127.0.0.1:{port}/jsg/nope-pkg - Not found");
    assert!(!ok && out.contains(&said), "{out}");
    // Search shows both members' packages.
    let r: Value = reqwest::blocking::Client::new()
        .get(s.url("/jsg/-/v1/search?text=pkg"))
        .bearer_auth(&gt)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let names: Vec<&str> = r["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["package"]["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"hello-pkg") && names.contains(&"other-pkg"),
        "{r}"
    );
    // Publishing goes to a member; downloads count there.
    let d = npm_package(&src.join("g"), "new-pkg", "1.0.0");
    let (ok, out) = npm(&home, &d, &["publish"]);
    let said = format!(
        "405 Method Not Allowed - PUT http://127.0.0.1:{port}/jsg/new-pkg - jsg is a group: it is read only"
    );
    assert!(!ok && out.contains(&said), "{out}");
    assert_eq!(
        s.json(&["downloads", "js2"])["packages"][0]["name"],
        "other-pkg"
    );
    assert_eq!(s.json(&["downloads", "js1"])["total"], 1);
}

/// `npm audit`'s POSTs (`-/npm/v1/security/advisories/bulk` and
/// `-/npm/v1/security/audits/quick`, which `npm install` sends unless
/// told not to) ask, not write: a public npm group or proxy answers
/// them as a public hosted registry does, its 404 in npm's JSON, to an
/// anonymous caller as to one who logged in, its upstream not asked.
/// Who may not read it is refused as for a read, and npm's other writes
/// under `-/` (a dist-tag's) are still writes.
#[test]
fn npm_audit_is_a_query_not_a_stale_rev_write() {
    use reqwest::Method as M;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    for (name, public) in [("na", "true"), ("nsec", "false")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "npm",
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    }
    for (name, kind, set, public) in [
        ("np", "proxy", up.as_str(), "true"),
        ("ng", "group", "members=na", "true"),
        ("nps", "proxy", up.as_str(), "false"),
        ("ngs", "group", "members=nsec", "false"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "npm",
            "-k",
            kind,
            "-s",
            set,
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::new();
    // (status, (content type, cache control, challenge, allow), body)
    let ask = |m: &M, p: &str, dev: bool| {
        let mut b = c
            .request(m.clone(), s.url(p))
            .header("content-type", "application/json")
            .body("{}");
        if dev {
            b = b.basic_auth("dev", Some("dev-password"));
        }
        let r = b.send().unwrap();
        let h = |k: &str| {
            r.headers()
                .get(k)
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        };
        let head = (
            h("content-type"),
            h("cache-control"),
            h("www-authenticate"),
            h("allow"),
        );
        (r.status().as_u16(), head, r.text().unwrap())
    };
    let not_found = json!({"error": "Not found"}).to_string();
    for audit in [
        "-/npm/v1/security/advisories/bulk",
        "-/npm/v1/security/audits/quick",
    ] {
        for dev in [false, true] {
            let hosted = ask(&M::POST, &format!("/na/{audit}"), dev);
            assert_eq!(
                (hosted.0, hosted.1.2.as_deref(), hosted.2.as_str()),
                (404, None, not_found.as_str()),
                "/na/{audit} {dev}"
            );
            for r in ["np", "ng"] {
                assert_eq!(
                    ask(&M::POST, &format!("/{r}/{audit}"), dev),
                    hosted,
                    "/{r}/{audit} {dev}"
                );
            }
        }
        // Who may not read it: an anonymous caller is asked to log in.
        for r in ["nps", "ngs"] {
            let (st, (_, _, challenge, _), _) = ask(&M::POST, &format!("/{r}/{audit}"), false);
            assert_eq!(
                (st, challenge.as_deref()),
                (401, Some("Basic realm=\"pkgpod\"")),
                "/{r}/{audit}"
            );
        }
    }
    // A dist-tag's write is a write: an anonymous caller is asked to log
    // in, one who did is answered the hosted registry's 404.
    for r in ["np", "ng"] {
        let p = format!("/{r}/-/package/hello/dist-tags/beta");
        assert_eq!(ask(&M::PUT, &p, false).0, 401, "{p}");
        assert_eq!(ask(&M::PUT, &p, true).0, 404, "{p} dev");
    }
}

/// An npm group or proxy is not asked for a lone scope ("@first"),
/// which names no package: it answers the hosted registry's 404, asking
/// no member and no upstream (a hosted member holding the scope's
/// packages, or a proxy member whose upstream is down, made it another
/// answer). A scope and a name are a scoped package's, asked for as
/// before.
#[test]
fn group_and_proxy_ask_for_no_lone_npm_scope() {
    let s = Server::start();
    let (port, log) = stub_upstream_log(0, vec![]);
    for (r, port) in [("nup", port), ("ndown", dead_port())] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "npm",
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://127.0.0.1:{port}/"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "nh",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    for (g, members) in [("ng", "nup,nh"), ("ngd", "ndown,nh")] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            "npm",
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let w = s
        .cli(&["token", "create", "w", "--repos", "nh", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let tgz = b"lib 1.0.0".to_vec();
    let doc = json!({
        "name": "@team/lib",
        "versions": {"1.0.0": {"name": "@team/lib", "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"lib-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = c
        .put(s.url("/nh/@team%2flib"))
        .bearer_auth(&w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    let get = |p: &str| {
        let r = c.get(s.url(p)).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for p in [
        "/ng/@team",
        "/ng/@first",
        "/ngd/@team",
        "/ngd/@first/",
        "/nup/@team",
        "/nup/@first/",
    ] {
        let nf = r#"{"error":"Not found"}"#;
        assert_eq!(get(p), (404, nf.to_string()), "{p}");
    }
    assert_eq!(*log.lock().unwrap(), Vec::<String>::new(), "upstream asked");
    let (st, body) = get("/ng/@team/lib");
    assert_eq!(st, 200, "{body}");
    assert_eq!(*log.lock().unwrap(), ["/@team%2Flib"], "upstream asked");
}

/// A request to npm's own endpoints (`/-/`) of a group or a proxy with
/// a body is answered once its body is read: `npm audit`'s POST 404 as
/// a hosted registry's to every caller, a write (a dist-tag's) 404 to
/// one who logged in, 401 to an anonymous caller; not before the body
/// is there, and the connection serves the client's next request.
#[test]
fn group_and_proxy_read_a_refused_npm_body() {
    use std::io::{Read, Write};
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "np",
        "-f",
        "npm",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{}/", dead_port()),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "ng",
        "-f",
        "npm",
        "-k",
        "group",
        "-s",
        "members=np",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let t = s
        .cli(&["token", "create", "t", "--repos", "ng,np"])
        .unwrap()
        .trim()
        .to_string();
    let logged_in = format!("Authorization: Bearer {t}\r\n");
    let audit = "POST /{r}/-/npm/v1/security/audits/quick";
    let tag = "PUT /{r}/-/package/hello/dist-tags/beta";
    for (r, auth, asked, st) in [
        ("ng", logged_in.as_str(), audit, "404"),
        ("np", logged_in.as_str(), audit, "404"),
        ("ng", "", audit, "404"),
        ("np", "", audit, "404"),
        ("ng", logged_in.as_str(), tag, "404"),
        ("np", logged_in.as_str(), tag, "404"),
        ("ng", "", tag, "401"),
        ("np", "", tag, "401"),
    ] {
        let asked = asked.replace("{r}", r);
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        c.write_all(
            format!(
                "{asked} HTTP/1.1\r\nHost: t\r\n{auth}\
                 Content-Type: application/json\r\nContent-Length: 2\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut buf = [0u8; 1024];
        let early = c.read(&mut buf);
        assert!(
            early.is_err(),
            "{asked}: answered before its body was sent: {:?}",
            early.map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
        );
        c.write_all(
            format!("{{}}GET /{r}/ HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let out = String::from_utf8_lossy(&out);
        // The refusal's body ends in no newline: the next answer
        // follows it.
        let answers: Vec<&str> = out
            .match_indices("HTTP/1.1 ")
            .map(|(i, _)| &out[i + 9..i + 12])
            .collect();
        assert_eq!(answers, [st, "200"], "{asked} {st}: {out}");
    }
}

/// An npm group's and an npm proxy's own refusals are a hosted
/// registry's errors: `{"error": ...}` as application/json, not to be
/// cached, which npm prints after the status as the registry's reason
/// (of a text body it prints none). A name no member has, npm's endpoint
/// no member answers, a label, a lone scope; a name the upstream has
/// not (through a group too), one the proxy excludes, dist-tags its
/// packument has not, npm's endpoint: the hosted registry's 404, its
/// headers alike. To a caller who may not read them, at their address
/// too: the hosted registry's 401 and 404, their Basic challenge kept
/// (one). A write: to an anonymous caller the hosted registry's 401, at
/// a public one too; to one who logged in their 405 in their own words,
/// Allow kept. A HEAD has the GET's headers. A group and a proxy of
/// another format answer as before.
#[test]
fn npm_group_and_proxy_refuse_as_a_hosted_registry() {
    let s = Server::start();
    let doc = json!({"name": "hello", "versions": {}}).to_string();
    let (port, log) = stub_upstream_log(0, vec![("/hello".into(), doc.into_bytes())]);
    for (r, format, public) in [
        ("np", "npm", "true"),
        ("npp", "npm", "false"),
        ("fp", "files", "false"),
    ] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://127.0.0.1:{port}/"),
            "-s",
            &visibility_of(public),
            "-s",
            "exclude=mine*",
        ])
        .unwrap();
    }
    for (r, public) in [("nh", "true"), ("nhp", "false")] {
        s.cli(&[
            "repo",
            "create",
            r,
            "-f",
            "npm",
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    }
    for (g, format, members, public) in [
        ("ng", "npm", "np,nh", "true"),
        ("ngp", "npm", "np,nh", "false"),
        ("fg", "files", "fp", "false"),
    ] {
        s.cli(&[
            "repo",
            "create",
            g,
            "-f",
            format,
            "-k",
            "group",
            "-s",
            &format!("members={members}"),
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    }
    // One who may read another repository alone.
    let o = s
        .cli(&["token", "create", "o", "--repos", "nh"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    // The status, every header but Date (each value, sorted), the body.
    type Said = (u16, Vec<(String, String)>, String);
    let ask = |m: &reqwest::Method, p: &str, t: Option<&str>| -> Said {
        let mut b = c.request(m.clone(), s.url(p));
        if let Some(t) = t {
            b = b.bearer_auth(t);
        }
        if *m == reqwest::Method::PUT {
            b = b.body("{}");
        }
        let r = b.send().unwrap();
        let mut hs: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        hs.sort();
        (r.status().as_u16(), hs, r.text().unwrap())
    };
    let (get, put, head) = (
        reqwest::Method::GET,
        reqwest::Method::PUT,
        reqwest::Method::HEAD,
    );
    let h = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        v.sort();
        v
    };
    // What a hosted registry answers: a name it has not, to anyone; a
    // caller who may not read it, known and not (its challenge Bearer).
    let lost = ask(&get, "/nh/nope-pkg", None);
    let hidden = ask(&get, "/nhp/hello", Some(o.as_str()));
    let unknown = ask(&get, "/nhp/hello", None);
    let nf = r#"{"error":"Not found"}"#;
    let au = r#"{"error":"authentication required"}"#;
    let json = ("content-type", "application/json");
    assert_eq!(
        lost,
        (
            404,
            h(&[
                json,
                ("cache-control", "no-cache"),
                ("content-length", "21")
            ]),
            nf.into()
        )
    );
    let private = [
        json,
        ("cache-control", "private, no-cache"),
        ("vary", "Authorization"),
    ];
    let mut want = private.to_vec();
    want.push(("content-length", "21"));
    assert_eq!(hidden, (404, h(&want), nf.into()));
    want.pop();
    want.extend([
        ("content-length", "35"),
        ("www-authenticate", "Bearer realm=\"pkgpod\""),
    ]);
    assert_eq!(unknown, (401, h(&want), au.into()));
    want.pop();
    want.push(("www-authenticate", "Basic realm=\"pkgpod\""));
    let refused = (401, h(&want), au.to_string());
    let o = Some(o.as_str());
    let mut asked: Vec<(&reqwest::Method, &str, Option<&str>, &Said)> = Vec::new();
    for p in [
        // A name no member has, npm's endpoint no member answers, a
        // label, a lone scope, a name a proxy member has and not its
        // tarball (its 404).
        "/ng/nope-pkg",
        "/ng/-/nope",
        "/ng/-/label/x/hello",
        "/ng/@first",
        "/ng/hello/-/hello-9.9.9.tgz",
        // A name the upstream has not, one excluded, dist-tags of a
        // packument with none, npm's endpoint, a tarball not there.
        "/np/nope-pkg",
        "/np/mine-pkg",
        "/np/-/package/hello/dist-tags",
        "/np/-/ping",
        "/np/hello/-/hello-9.9.9.tgz",
    ] {
        asked.push((&get, p, None, &lost));
    }
    for p in ["/ngp/hello", "/npp/hello", "/ngp/", "/npp/"] {
        asked.push((&get, p, o, &hidden));
        asked.push((&get, p, None, &refused));
    }
    for p in ["/ngp/hello", "/npp/"] {
        asked.push((&put, p, o, &hidden));
        asked.push((&put, p, None, &refused));
    }
    for (m, p, t, want) in asked {
        let said = ask(m, p, t);
        assert_eq!(&said, want, "{m} {p} {t:?}");
        if *m == get {
            let (st, hs, _) = want;
            let headed = (*st, hs.clone(), String::new());
            assert_eq!(ask(&head, p, t), headed, "HEAD {p} {t:?}");
        }
    }
    // A write: an anonymous caller is asked to log in; one who did is
    // told it is read only, in their own words, with the methods they
    // take.
    for (p, words) in [
        ("/ng/hello", "ng is a group: it is read only"),
        ("/np/hello", "np is a proxy: it is read only"),
    ] {
        let body = json!({ "error": words }).to_string();
        let len = body.len().to_string();
        let hs = h(&[
            json,
            ("cache-control", "private, no-cache"),
            ("vary", "Authorization"),
            ("allow", "GET, HEAD"),
            ("content-length", &len),
        ]);
        assert_eq!(ask(&put, p, o), (405, hs, body), "PUT {p}");
        let hs = h(&[
            json,
            ("cache-control", "no-cache"),
            ("content-length", "35"),
            ("www-authenticate", "Basic realm=\"pkgpod\""),
        ]);
        assert_eq!(
            ask(&put, p, None),
            (401, hs, au.to_string()),
            "PUT {p} anonymous"
        );
    }
    assert!(
        !log.lock().unwrap().iter().any(|p| p.contains("mine")),
        "an excluded name was asked: {:?}",
        log.lock().unwrap()
    );
    // A group and a proxy of another format refuse in text, as before.
    let text = ("content-type", "text/plain; charset=utf-8");
    for p in ["/fg/x.txt", "/fp/x.txt"] {
        let (st, hs, body) = ask(&get, p, None);
        assert_eq!((st, body.as_str()), (401, "Unauthorized"), "{p}: {hs:?}");
        assert!(hs.contains(&h(&[text])[0]), "{p}: {hs:?}");
        let (st, hs, body) = ask(&get, p, o);
        assert_eq!((st, body.as_str()), (404, "Not Found"), "{p}: {hs:?}");
        assert!(hs.contains(&h(&[text])[0]), "{p}: {hs:?}");
    }
}

/// An npm proxy answers a package's dist-tags
/// (`-/package/<name>/dist-tags`, a scoped name's as `@scope%2fname` or
/// `@scope/name`) from its packument of the name, read as the packument
/// is (asked of the upstream once and kept, never for an excluded
/// name), and as a hosted registry answers them. Through a group, the
/// proxy that has the name answers, not a later member with tags of its
/// own. npm's other endpoints of a proxy stay 404.
#[test]
fn npm_proxy_answers_dist_tags_from_its_packument() {
    let s = Server::start();
    let doc = |name: &str| {
        json!({
            "name": name,
            "versions": {
                "1.0.0": {"name": name, "version": "1.0.0"},
                "1.1.0": {"name": name, "version": "1.1.0"},
            },
            "dist-tags": {"latest": "1.0.0", "beta": "1.1.0"},
        })
        .to_string()
        .into_bytes()
    };
    let (port, log) = stub_upstream_log(
        0,
        vec![
            ("/hello".into(), doc("hello")),
            ("/@team%2Flib".into(), doc("@team/lib")),
            ("/hidden-pkg".into(), doc("hidden-pkg")),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "np",
        "-f",
        "npm",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "exclude=hidden*",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "nh",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "ng",
        "-f",
        "npm",
        "-k",
        "group",
        "-s",
        "members=np,nh",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "nh", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    // The hosted registry's hello, of tags of its own.
    let tgz = b"hello 2.0.0".to_vec();
    let hosted = json!({
        "name": "hello",
        "versions": {"2.0.0": {"name": "hello", "version": "2.0.0"}},
        "dist-tags": {"latest": "2.0.0"},
        "_attachments": {"hello-2.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = c
        .put(s.url("/nh/hello"))
        .bearer_auth(&w)
        .json(&hosted)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    // Status, (content-type, cache-control, etag, content-length), body.
    let ask = |m: reqwest::Method, p: &str| {
        let r = c.request(m, s.url(p)).send().unwrap();
        let st = r.status().as_u16();
        let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
        let hs = [
            h("content-type"),
            h("cache-control"),
            h("etag"),
            h("content-length"),
        ];
        (st, hs, r.text().unwrap())
    };
    let get = |p: &str| ask(reqwest::Method::GET, p);
    let tags = json!({"beta": "1.1.0", "latest": "1.0.0"});
    let (st, hs, body) = get("/np/-/package/hello/dist-tags");
    assert_eq!(st, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        tags,
        "{body}"
    );
    // As the hosted registry answers its own: its type, no-cache, no
    // ETag, the JSON's length (a HEAD's too, with no body).
    let (hst, hhs, hbody) = get("/nh/-/package/hello/dist-tags");
    assert_eq!(hst, 200, "{hbody}");
    assert_eq!(hs[..3], hhs[..3], "{hs:?} {hhs:?}");
    assert_eq!(hs[3], Some(body.len().to_string()));
    let (st, head, b) = ask(reqwest::Method::HEAD, "/np/-/package/hello/dist-tags");
    assert_eq!((st, &head, b.as_str()), (200, &hs, ""));
    let (st, hhead, _) = ask(reqwest::Method::HEAD, "/nh/-/package/hello/dist-tags");
    assert_eq!((st, hhead[..3].to_vec()), (200, hs[..3].to_vec()));
    for p in [
        "/np/-/package/@team%2flib/dist-tags",
        "/np/-/package/@team/lib/dist-tags",
    ] {
        let (st, _, body) = get(p);
        assert_eq!(st, 200, "{p}: {body}");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), tags, "{p}");
    }
    // Through the group, the proxy's tags: it has hello.
    let (st, _, body) = get("/ng/-/package/hello/dist-tags");
    assert_eq!(st, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        tags,
        "{body}"
    );
    // An excluded name, a missing one (twice: its miss is kept), a lone
    // scope and npm's other endpoints: 404, as before.
    for p in [
        "/np/-/package/hidden-pkg/dist-tags",
        "/np/-/package/nope/dist-tags",
        "/np/-/package/nope/dist-tags",
        "/np/-/package/@team/dist-tags",
        "/np/-/package/hello/dist-tags/latest",
        "/np/-/package/hello",
        "/np/-/ping",
    ] {
        assert_eq!(get(p).0, 404, "{p}");
    }
    // The packument read again is the one kept: each name was asked of
    // the upstream once, the excluded one never.
    let (st, _, body) = get("/np/hello");
    assert_eq!(st, 200, "{body}");
    assert_eq!(
        *log.lock().unwrap(),
        ["/hello", "/@team%2Flib", "/nope"],
        "upstream asked"
    );
}

/// An npm proxy's packument, read from the proxy or through a group,
/// has an ETag of the body it sends, as a hosted registry's has: a HEAD
/// has the GET's headers, and an If-None-Match it matches (weakly too,
/// in a list, or `*`) is answered 304 with that ETag and Cache-Control,
/// by GET and HEAD; another tag gets the document.
#[test]
fn npm_proxy_packument_is_revalidated_by_its_etag() {
    let s = Server::start();
    let doc = json!({
        "name": "hello",
        "versions": {"1.0.0": {"name": "hello", "version": "1.0.0",
            "dist": {"tarball": "http://upstream.invalid/hello/-/hello-1.0.0.tgz"}}},
        "dist-tags": {"latest": "1.0.0"},
    })
    .to_string()
    .into_bytes();
    let (port, log) = stub_upstream_log(0, vec![("/hello".into(), doc)]);
    s.cli(&[
        "repo",
        "create",
        "np",
        "-f",
        "npm",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "ng",
        "-f",
        "npm",
        "-k",
        "group",
        "-s",
        "members=np",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    // Status, (content-type, cache-control, etag, content-length), body.
    let ask = |head: bool, p: &str, inm: Option<&str>| {
        let mut b = if head {
            c.head(s.url(p))
        } else {
            c.get(s.url(p))
        };
        if let Some(t) = inm {
            b = b.header("if-none-match", t);
        }
        let r = b.send().unwrap();
        let h = |k: &str| {
            r.headers()
                .get(k)
                .map_or(String::new(), |v| v.to_str().unwrap().to_string())
        };
        let hs = [
            h("content-type"),
            h("cache-control"),
            h("etag"),
            h("content-length"),
        ];
        (r.status().as_u16(), hs, r.text().unwrap())
    };
    let mut tags = Vec::new();
    for p in ["/np/hello", "/ng/hello"] {
        let (st, hs, body) = ask(false, p, None);
        let etag = format!("\"{}\"", pkgpod_base::Digest::of(body.as_bytes()).hex());
        assert_eq!(st, 200, "GET {p}: {body}");
        assert_eq!(
            hs,
            [
                "application/json".to_string(),
                "no-cache".into(),
                etag.clone(),
                body.len().to_string(),
            ],
            "GET {p}"
        );
        assert_eq!(
            ask(true, p, None),
            (200, hs.clone(), String::new()),
            "HEAD {p}"
        );
        let weak = format!("W/{etag}");
        let listed = format!("\"other\", {etag}");
        for (inm, want) in [
            (etag.as_str(), 304),
            ("*", 304),
            (weak.as_str(), 304),
            (listed.as_str(), 304),
            ("\"other\"", 200),
        ] {
            for head in [false, true] {
                let (st, got, rest) = ask(head, p, Some(inm));
                let want_body = if want == 200 && !head { &body } else { "" };
                assert_eq!(
                    (st, &got[1..3], rest.as_str()),
                    (want, &hs[1..3], want_body),
                    "If-None-Match {inm} {p} head {head}"
                );
            }
        }
        tags.push(etag);
    }
    // The group's packument names its own tarball URLs: another body,
    // another tag. Both were read from what the proxy kept.
    assert_ne!(tags[0], tags[1]);
    assert_eq!(*log.lock().unwrap(), ["/hello"], "upstream asked");
}

/// An npm proxy of another pkgpod's registry, with npm: tarballs from
/// where the document says, checked against its integrity.
#[test]
fn npm_proxy_cache() {
    if !have("npm") {
        return;
    }
    let up = Server::start();
    up.cli(&[
        "repo",
        "create",
        "js",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = up
        .cli(&["token", "create", "w", "--repos", "js", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let uport = up.serve_port;
    let pubhome = up.dir.path().join("pub");
    std::fs::create_dir_all(&pubhome).unwrap();
    std::fs::write(
        pubhome.join("npmrc"),
        format!("registry=http://127.0.0.1:{uport}/js/\n//127.0.0.1:{uport}/js/:_authToken={ut}\n"),
    )
    .unwrap();
    for (n, v) in [("hello-pkg", "1.0.0"), ("@team/lib", "1.0.0")] {
        let d = npm_package(&up.dir.path().join("src"), n, v);
        let (ok, out) = npm(&pubhome, &d, &["publish"]);
        assert!(ok, "{out}");
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "np",
        "-f",
        "npm",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{uport}/js/"),
        "-s",
        "visibility=public",
        "-s",
        "exclude=@acme/*",
    ])
    .unwrap();
    let port = s.serve_port;
    let client = |name: &str| {
        let home = s.dir.path().join(name);
        std::fs::create_dir_all(home.join("app")).unwrap();
        std::fs::write(
            home.join("npmrc"),
            format!("registry=http://127.0.0.1:{port}/np/\n"),
        )
        .unwrap();
        home
    };
    // The document's tarballs are ours.
    let doc: Value = reqwest::blocking::get(s.url("/np/hello-pkg"))
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(
        doc["versions"]["1.0.0"]["dist"]["tarball"],
        format!("http://127.0.0.1:{port}/np/hello-pkg/-/hello-pkg-1.0.0.tgz"),
        "{doc}"
    );
    let h = client("c1");
    let (ok, out) = npm(
        &h,
        &h.join("app"),
        &["install", "--no-audit", "hello-pkg", "@team/lib"],
    );
    assert!(ok, "{out}");
    assert!(h.join("app/node_modules/@team/lib/index.js").is_file());
    let d = s.json(&["downloads", "np"]);
    assert_eq!(d["total"], 2, "{d}");
    // With the upstream gone, from the cache (documents as they were).
    s.cli(&["repo", "set", "np", "metadata_minutes=0"]).unwrap();
    drop(up);
    let h = client("c2");
    let (ok, out) = npm(&h, &h.join("app"), &["install", "hello-pkg", "@team/lib"]);
    assert!(ok, "{out}");
    // An excluded name is not asked for.
    let r = reqwest::blocking::get(s.url("/np/@acme%2fsecret")).unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert!(!s.json(&["cache", "np"]).to_string().contains("acme"));
    // A tarball whose integrity is not the document's.
    let stub = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sport = stub.local_addr().unwrap().port();
    drop(stub);
    let doc = serde_json::json!({
        "name": "bad", "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {"name": "bad", "version": "1.0.0", "dist": {
            "tarball": format!("http://127.0.0.1:{sport}/r/bad/-/bad-1.0.0.tgz"),
            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        }}},
    });
    let _ = stub_upstream_on(
        sport,
        vec![
            ("/r/bad".into(), doc.to_string().into_bytes()),
            ("/r/bad/-/bad-1.0.0.tgz".into(), b"not a tarball".to_vec()),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "bp",
        "-f",
        "npm",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{sport}/r/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let r = reqwest::blocking::get(s.url("/bp/bad/-/bad-1.0.0.tgz")).unwrap();
    assert_eq!(r.status().as_u16(), 502);
    let cache = s.json(&["cache", "bp"]).to_string();
    assert!(!cache.contains("bad-1.0.0.tgz"), "{cache}");
}

/// npm with its own home, config and cache under `dir`.
fn npm(dir: &Path, cwd: &Path, args: &[&str]) -> (bool, String) {
    let o = Command::new("npm")
        .args(args)
        .arg("--userconfig")
        .arg(dir.join("npmrc"))
        .arg("--cache")
        .arg(dir.join("cache"))
        .env("HOME", dir)
        .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
        .env_remove("NPM_CONFIG_REGISTRY")
        .current_dir(cwd)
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

fn npm_package(dir: &Path, name: &str, version: &str) -> PathBuf {
    let d = dir.join(format!("{}-{version}", name.replace('/', "_")));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join("package.json"),
        format!(r#"{{"name":"{name}","version":"{version}","main":"index.js","license":"MIT","description":"test"}}"#),
    )
    .unwrap();
    std::fs::write(
        d.join("index.js"),
        format!("module.exports = {version:?};\n"),
    )
    .unwrap();
    std::fs::write(
        d.join("README.md"),
        format!("# {name}\n\n{}\n", "words ".repeat(200)),
    )
    .unwrap();
    d
}

#[test]
fn npm_publish_and_install() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "js", "-f", "npm"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "js", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let port = s.serve_port;
    let reg = format!("http://127.0.0.1:{port}/js/");
    let home = s.dir.path().join("npmhome");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("npmrc"),
        format!("registry={reg}\n//127.0.0.1:{port}/js/:_authToken={tok}\n"),
    )
    .unwrap();
    let src = s.dir.path().join("npmsrc");
    for (n, v) in [("hello-pkg", "1.0.0"), ("@team/lib", "1.0.0")] {
        let d = npm_package(&src, n, v);
        let (ok, out) = npm(&home, &d, &["publish"]);
        assert!(ok, "{out}");
    }
    s.cli(&["label", "js", "first"]).unwrap();
    // A version is published once; another goes to beta, latest stays.
    let d = npm_package(&src, "hello-pkg", "1.0.0");
    std::fs::write(d.join("index.js"), "module.exports = 'changed';\n").unwrap();
    let (ok, out) = npm(&home, &d, &["publish"]);
    assert!(!ok, "republished: {out}");
    let d = npm_package(&src, "hello-pkg", "1.1.0");
    let (ok, out) = npm(&home, &d, &["publish", "--tag", "beta"]);
    assert!(ok, "{out}");
    let c = reqwest::blocking::Client::new();
    let doc: Value = c
        .get(format!("{reg}hello-pkg"))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(doc["dist-tags"]["latest"], "1.0.0", "{doc}");
    assert_eq!(doc["dist-tags"]["beta"], "1.1.0");
    assert_eq!(
        doc["versions"]["1.0.0"]["dist"]["tarball"],
        format!("{reg}hello-pkg/-/hello-pkg-1.0.0.tgz")
    );
    let scoped: Value = c
        .get(format!("{reg}@team%2flib"))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(scoped["name"], "@team/lib");

    // Install: latest of each, the scoped one too; npm sends the token
    // to the tarball URLs it was given.
    let app = s.dir.path().join("app1");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(
        &home,
        &app,
        &[
            "install",
            "--no-audit",
            "--no-fund",
            "hello-pkg",
            "@team/lib",
        ],
    );
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(app.join("node_modules/hello-pkg/index.js")).unwrap();
    assert!(v.contains("1.0.0"), "{v}");
    assert!(app.join("node_modules/@team/lib/index.js").is_file());
    // dist-tag from the client moves latest.
    let (ok, out) = npm(
        &home,
        &src,
        &["dist-tag", "add", "hello-pkg@1.1.0", "latest"],
    );
    assert!(ok, "{out}");
    let (ok, out) = npm(&home, &src, &["dist-tag", "ls", "hello-pkg"]);
    assert!(ok && out.contains("latest: 1.1.0"), "{out}");
    // An install as users run it (audit on): it works.
    let app = s.dir.path().join("app2");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(&home, &app, &["install", "hello-pkg"]);
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(app.join("node_modules/hello-pkg/index.js")).unwrap();
    assert!(v.contains("1.1.0"), "{v}");
    // The label: as it was, through its own address.
    let app = s.dir.path().join("app3");
    std::fs::create_dir_all(&app).unwrap();
    let at = format!("{reg}-/label/first/");
    let (ok, out) = npm(
        &home,
        &app,
        &["install", "--no-audit", "--registry", &at, "hello-pkg"],
    );
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(app.join("node_modules/hello-pkg/index.js")).unwrap();
    assert!(v.contains("1.0.0"), "{v}");
    // Without the token: nothing.
    let anon = s.dir.path().join("anon");
    std::fs::create_dir_all(&anon).unwrap();
    std::fs::write(anon.join("npmrc"), format!("registry={reg}\n")).unwrap();
    let app = s.dir.path().join("app4");
    std::fs::create_dir_all(&app).unwrap();
    assert!(!npm(&anon, &app, &["install", "--no-audit", "hello-pkg"]).0);
    // The tarballs fetched are counted, the packuments not. (Above, npm
    // had them in the cache publish filled.)
    assert_eq!(s.json(&["downloads", "js"])["total"], 0);
    let fresh = s.dir.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(home.join("npmrc"), fresh.join("npmrc")).unwrap();
    let app = s.dir.path().join("app5");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(&fresh, &app, &["install", "--no-audit", "hello-pkg"]);
    assert!(ok, "{out}");
    let d = s.json(&["downloads", "js"]);
    assert_eq!(d["total"], 1, "{d}");
    assert_eq!(d["packages"][0]["name"], "hello-pkg", "{d}");
    assert_eq!(d["packages"][0]["version"], "1.1.0", "{d}");
    let found = s.json(&["search", "hello-pkg"]);
    assert!(found.to_string().contains("1.1.0"), "{found}");
    // No READMEs in the kept manifests.
    let doc: Value = c
        .get(format!("{reg}hello-pkg"))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert!(doc["versions"]["1.0.0"].get("readme").is_none(), "{doc}");
    // Behind a proxy that says https.
    let doc: Value = c
        .get(format!("{reg}hello-pkg"))
        .bearer_auth(&tok)
        .header("x-forwarded-proto", "https")
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert!(
        doc["versions"]["1.0.0"]["dist"]["tarball"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );
    // dist-tag rm from the client.
    let (ok, out) = npm(&home, &src, &["dist-tag", "rm", "hello-pkg", "beta"]);
    assert!(ok, "{out}");
    let (_, out) = npm(&home, &src, &["dist-tag", "ls", "hello-pkg"]);
    assert!(!out.contains("beta"), "{out}");

    // A read-only token installs, audit on, and cannot publish.
    let ro = s
        .cli(&["token", "create", "ro", "--repos", "js"])
        .unwrap()
        .trim()
        .to_string();
    let rohome = s.dir.path().join("rohome");
    std::fs::create_dir_all(&rohome).unwrap();
    std::fs::write(
        rohome.join("npmrc"),
        format!("registry={reg}\n//127.0.0.1:{port}/js/:_authToken={ro}\n"),
    )
    .unwrap();
    let app = s.dir.path().join("app5");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(&rohome, &app, &["install", "hello-pkg"]);
    assert!(ok, "read-only install: {out}");
    let d = npm_package(&src, "hello-pkg", "9.0.0");
    assert!(!npm(&rohome, &d, &["publish"]).0);

    // A public repository: anonymous installs, audit on.
    s.cli(&[
        "repo",
        "create",
        "pubjs",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let pt = s
        .cli(&["token", "create", "pub", "--repos", "pubjs", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let preg = format!("http://127.0.0.1:{port}/pubjs/");
    let phome = s.dir.path().join("phome");
    std::fs::create_dir_all(&phome).unwrap();
    std::fs::write(
        phome.join("npmrc"),
        format!("registry={preg}\n//127.0.0.1:{port}/pubjs/:_authToken={pt}\n"),
    )
    .unwrap();
    let d = npm_package(&s.dir.path().join("pubsrc"), "open-pkg", "1.0.0");
    let (ok, out) = npm(&phome, &d, &["publish"]);
    assert!(ok, "{out}");
    let ahome = s.dir.path().join("ahome");
    std::fs::create_dir_all(&ahome).unwrap();
    std::fs::write(ahome.join("npmrc"), format!("registry={preg}\n")).unwrap();
    let app = s.dir.path().join("app6");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(&ahome, &app, &["install", "open-pkg"]);
    assert!(ok, "anonymous install: {out}");
    assert!(!npm(&ahome, &d, &["publish"]).0, "anonymous publish");

    // A repository with an address: tarball URLs at that host, with the
    // port asked.
    s.cli(&[
        "repo",
        "create",
        "rjs",
        "-f",
        "npm",
        "-s",
        "visibility=public",
        "-s",
        "urls=http://npm.test/",
    ])
    .unwrap();
    let rt = s
        .cli(&["token", "create", "r", "--repos", "rjs", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let tgz = b"not really a tarball".to_vec();
    let (sha1, integrity) = npm_hashes(&tgz);
    let body = serde_json::json!({
        "name": "routed",
        "versions": {"1.0.0": {"name": "routed", "version": "1.0.0", "dist": {"shasum": sha1, "integrity": integrity}}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"routed-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let host = format!("npm.test:{port}");
    // A fresh client: the old one's pooled connection may have idled
    // past the server's keep-alive while npm ran.
    let c = reqwest::blocking::Client::new();
    let r = c
        .put(s.url("/routed"))
        .header("host", &host)
        .bearer_auth(&rt)
        .json(&body)
        .send()
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    let doc: Value = c
        .get(s.url("/routed"))
        .header("host", &host)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let url = doc["versions"]["1.0.0"]["dist"]["tarball"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(url, format!("http://{host}/routed/-/routed-1.0.0.tgz"));
    let path = url
        .trim_start_matches(&format!("http://{host}"))
        .to_string();
    let got = c
        .get(s.url(&path))
        .header("host", &host)
        .send()
        .unwrap()
        .bytes()
        .unwrap();
    assert_eq!(got.as_ref(), tgz.as_slice());

    // Cleanup keeping the newest: 1.0.0 goes, with the dist-tag naming
    // it; npm installs what is left, the label still has the old one.
    let (ok, out) = npm(&home, &src, &["dist-tag", "add", "hello-pkg@1.0.0", "old"]);
    assert!(ok, "{out}");
    s.cli(&["repo", "set", "js", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "js", "-y"]);
    let gone: Vec<String> = p["removals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{}@{}",
                r["name"].as_str().unwrap(),
                r["version"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(gone, ["hello-pkg@1.0.0"], "{p}");
    let doc: Value = c
        .get(format!("{reg}hello-pkg"))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert!(doc["versions"]["1.0.0"].is_null(), "{doc}");
    assert_eq!(doc["dist-tags"]["latest"], "1.1.0", "{doc}");
    assert!(doc["dist-tags"]["old"].is_null(), "{doc}");
    let fresh = s.dir.path().join("fresh2");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(home.join("npmrc"), fresh.join("npmrc")).unwrap();
    let app = s.dir.path().join("app6");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(&fresh, &app, &["install", "--no-audit", "hello-pkg"]);
    assert!(ok, "{out}");
    let v = std::fs::read_to_string(app.join("node_modules/hello-pkg/index.js")).unwrap();
    assert!(v.contains("1.1.0"), "{v}");
    let app = s.dir.path().join("app7");
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(
        &fresh,
        &app,
        &[
            "install",
            "--no-audit",
            "--registry",
            &at,
            "hello-pkg@1.0.0",
        ],
    );
    assert!(ok, "{out}");
}

/// sha1 hex and sha512 integrity of a tarball, as npm computes them
/// (with the system's tools, so the test does not share the server's
/// code).
fn npm_hashes(data: &[u8]) -> (String, String) {
    let run = |args: &[&str]| {
        use std::io::Write;
        let mut ch = Command::new(args[0])
            .args(&args[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(data).unwrap();
        ch.wait_with_output().unwrap().stdout
    };
    let sha1 = String::from_utf8(run(&["sha1sum"])).unwrap();
    let raw = run(&["openssl", "dgst", "-sha512", "-binary"]);
    (
        sha1.split_whitespace().next().unwrap().to_string(),
        format!("sha512-{}", b64(&raw)),
    )
}

#[test]
fn npm_deprecate_and_unpublish_with_npm() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    s.cli(&["repo", "create", "js", "-f", "npm"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "js", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let port = s.serve_port;
    let reg = format!("http://127.0.0.1:{port}/js/");
    let home = s.dir.path().join("npmhome");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("npmrc"),
        format!("registry={reg}\n//127.0.0.1:{port}/js/:_authToken={tok}\n"),
    )
    .unwrap();
    let src = s.dir.path().join("npmsrc");
    for v in ["1.0.0", "1.1.0", "1.2.0"] {
        let d = npm_package(&src, "hello-pkg", v);
        let (ok, out) = npm(&home, &d, &["publish"]);
        assert!(ok, "{out}");
    }
    let doc = || -> Value {
        reqwest::blocking::Client::new()
            .get(format!("{reg}hello-pkg"))
            .bearer_auth(&tok)
            .send()
            .unwrap()
            .json()
            .unwrap()
    };
    let (ok, out) = npm(&home, &src, &["search", "hello", "--json"]);
    assert!(
        ok && out.contains("hello-pkg") && out.contains("1.2.0"),
        "{out}"
    );
    let (ok, out) = npm(&home, &src, &["search", "nothing-like-it", "--json"]);
    assert!(ok && !out.contains("hello-pkg"), "{out}");
    let (ok, out) = npm(&home, &src, &["deprecate", "hello-pkg@1.0.0", "use 1.2"]);
    assert!(ok, "{out}");
    assert_eq!(doc()["versions"]["1.0.0"]["deprecated"], "use 1.2");
    let (ok, out) = npm(&home, &src, &["deprecate", "hello-pkg@1.0.0", ""]);
    assert!(ok, "{out}");
    assert!(doc()["versions"]["1.0.0"].get("deprecated").is_none());
    // A packument read before another's publish cannot unpublish: the
    // revision has changed.
    let stale = doc();
    let d = npm_package(&src, "hello-pkg", "1.3.0");
    let (ok, out) = npm(&home, &d, &["publish"]);
    assert!(ok, "{out}");
    let mut body = stale.clone();
    body["versions"].as_object_mut().unwrap().remove("1.1.0");
    let r = reqwest::blocking::Client::new()
        .put(format!(
            "{reg}hello-pkg/-rev/{}",
            stale["_rev"].as_str().unwrap()
        ))
        .bearer_auth(&tok)
        .json(&body)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 409, "{}", r.text().unwrap());
    let d = doc();
    assert!(
        d["versions"].get("1.3.0").is_some() && d["versions"].get("1.1.0").is_some(),
        "{d}"
    );
    // One version, then the whole package.
    let (ok, out) = npm(&home, &src, &["unpublish", "hello-pkg@1.1.0"]);
    assert!(ok, "{out}");
    let d = doc();
    assert!(
        d["versions"].get("1.1.0").is_none() && d["versions"].get("1.2.0").is_some(),
        "{d}"
    );
    let (ok, out) = npm(&home, &src, &["unpublish", "hello-pkg", "--force"]);
    assert!(ok, "{out}");
    let r = reqwest::blocking::Client::new()
        .get(format!("{reg}hello-pkg"))
        .bearer_auth(&tok)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}

/// An unpublish or a deprecation at a package's revision (a `PUT` or a
/// `DELETE` of `<name>/-rev/<rev>`) is a write, refused before its
/// revision is looked at: an anonymous caller is asked to log in (npm's
/// 401 and challenge), one who may only read is told so (403), whether
/// the revision is stale or the package's own. Only one who may write
/// is told it is stale (409); the package is as it was.
#[test]
fn npm_stale_rev_is_told_only_to_a_writer() {
    use reqwest::Method as M;
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "js",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "js", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let r = s
        .cli(&["token", "create", "r", "--repos", "js"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let tgz = b"hello 1.0.0".to_vec();
    let doc = json!({
        "name": "hello",
        "versions": {"1.0.0": {"name": "hello", "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"hello-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let put = c
        .put(s.url("/js/hello"))
        .bearer_auth(&w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(put.status().as_u16(), 201, "{}", put.text().unwrap());
    let read = || -> Value { c.get(s.url("/js/hello")).send().unwrap().json().unwrap() };
    let before = read();
    let rev = before["_rev"].as_str().unwrap().to_string();
    // (status, challenge, body)
    let ask = |m: &M, p: &str, who: Option<&str>| {
        let mut b = c
            .request(m.clone(), s.url(p))
            .json(&json!({"name": "hello", "versions": {}}));
        b = match who {
            Some("dev") => b.basic_auth("dev", Some("dev-password")),
            Some(t) => b.bearer_auth(t),
            None => b,
        };
        let res = b.send().unwrap();
        let challenge = res
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        (res.status().as_u16(), challenge, res.text().unwrap())
    };
    let login = (
        401,
        Some("Bearer realm=\"pkgpod\"".to_string()),
        json!({"error": "authentication required"}).to_string(),
    );
    let reader = (
        403,
        None,
        json!({"error": "no write access to js"}).to_string(),
    );
    for p in [
        "/js/hello/-rev/1-stale".to_string(),
        format!("/js/hello/-rev/{rev}"),
    ] {
        for m in [M::PUT, M::DELETE] {
            assert_eq!(ask(&m, &p, None), login, "{m} {p} anonymous");
            for who in ["dev", r.as_str()] {
                assert_eq!(ask(&m, &p, Some(who)), reader, "{m} {p} {who}");
            }
        }
    }
    let stale = json!({
        "error": "hello changed since it was read (revision 1-stale): read it again"
    })
    .to_string();
    for m in [M::PUT, M::DELETE] {
        assert_eq!(
            ask(&m, "/js/hello/-rev/1-stale", Some(&w)),
            (409, None, stale.clone()),
            "{m} writer"
        );
    }
    assert_eq!(read(), before);
}

/// A dist-tag set or removed (`npm dist-tag add`, `npm dist-tag rm`) is
/// recorded in the audit log as a change to its repository by who made
/// it, as a publish is: `dist-tag`, `<pkg> <tag> -> <version>` or
/// `<pkg> <tag> removed`. One refused (an anonymous caller, a reader)
/// or that fails (a version or a tag not there, latest removed, a body
/// that is not a version) records none.
#[test]
fn npm_dist_tag_audit_rows_name_the_change() {
    use reqwest::Method as M;
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "js",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["grant", "set", "js", "user:dev", "write"]).unwrap();
    let r = s
        .cli(&["token", "create", "r", "--repos", "js"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    for (name, at, file) in [
        ("hello", "hello", "hello-1.0.0.tgz"),
        ("@team/lib", "@team%2flib", "lib-1.0.0.tgz"),
    ] {
        let tgz = format!("{name} 1.0.0").into_bytes();
        let doc = json!({
            "name": name,
            "versions": {"1.0.0": {"name": name, "version": "1.0.0"}},
            "dist-tags": {"latest": "1.0.0"},
            "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
        });
        let put = c
            .put(s.url(&format!("/js/{at}")))
            .basic_auth("dev", Some("dev-password"))
            .json(&doc)
            .send()
            .unwrap();
        assert_eq!(
            put.status().as_u16(),
            201,
            "{name}: {}",
            put.text().unwrap()
        );
    }
    // (status, body) of a dist-tag request at `/js/-/package/<at>`.
    let ask = |m: &M, at: &str, body: Option<&str>, who: &str| {
        let mut b = c.request(m.clone(), s.url(&format!("/js/-/package/{at}")));
        if let Some(body) = body {
            b = b
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        b = match who {
            "dev" => b.basic_auth("dev", Some("dev-password")),
            "reader" => b.bearer_auth(&r),
            _ => b,
        };
        let res = b.send().unwrap();
        (res.status().as_u16(), res.text().unwrap())
    };
    let one = Some("\"1.0.0\"");
    for (m, at, body, who, st) in [
        (M::PUT, "hello/dist-tags/beta", one, "anon", 401),
        (M::PUT, "hello/dist-tags/beta", one, "reader", 403),
        (
            M::PUT,
            "hello/dist-tags/beta",
            Some("\"7.7.7\""),
            "dev",
            404,
        ),
        (M::PUT, "hello/dist-tags/beta", Some("1.0.0"), "dev", 400),
        (M::DELETE, "hello/dist-tags/never", None, "dev", 404),
        (M::DELETE, "hello/dist-tags/latest", None, "dev", 400),
        (M::PUT, "hello/dist-tags/beta", one, "dev", 200),
        (M::PUT, "@team%2flib/dist-tags/next", one, "dev", 200),
        (M::DELETE, "hello/dist-tags/beta", None, "reader", 403),
        (M::DELETE, "hello/dist-tags/beta", None, "anon", 401),
        (M::DELETE, "hello/dist-tags/beta", None, "dev", 200),
    ] {
        let (got, text) = ask(&m, at, body, who);
        assert_eq!(got, st, "{m} {at} {who}: {text}");
    }
    let tags = |at: &str| -> Value {
        c.get(s.url(&format!("/js/-/package/{at}/dist-tags")))
            .send()
            .unwrap()
            .json()
            .unwrap()
    };
    assert_eq!(tags("hello"), json!({"latest": "1.0.0"}));
    assert_eq!(
        tags("@team%2flib"),
        json!({"latest": "1.0.0", "next": "1.0.0"})
    );
    let pw = admin_password(&s);
    let (st, log, _) = call(
        &s,
        M::GET,
        "/api/v1/audit",
        As::User("admin", &pw),
        Value::Null,
    );
    assert_eq!(st, 200, "{log}");
    // Newest first.
    let rows: Vec<[&str; 3]> = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["action"] == "dist-tag")
        .map(|a| {
            [
                a["actor"].as_str().unwrap(),
                a["target"].as_str().unwrap(),
                a["detail"].as_str().unwrap(),
            ]
        })
        .collect();
    assert_eq!(
        rows,
        [
            ["dev", "js", "hello beta removed"],
            ["dev", "js", "@team/lib next -> 1.0.0"],
            ["dev", "js", "hello beta -> 1.0.0"],
        ],
        "{log}"
    );
}

/// `npm audit`'s POST, which npm's registry does not offer, is read off
/// as any refused body is: within the server's limits of size and time.
/// A body sent slowly gets its 404 after a few seconds at most, the
/// connection closed, where npm read it to its end, however slowly it
/// came; one sent whole gets its 404 and keeps its connection. At a
/// hosted registry as at a group, where the query is the hosted one's.
#[test]
fn npm_audit_slow() {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "na",
        "-f",
        "npm",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "ng",
        "-f",
        "npm",
        "-k",
        "group",
        "-s",
        "members=na",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    for r in ["na", "ng"] {
        let audit = format!("POST /{r}/-/npm/v1/security/audits/quick");
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        c.write_all(
            format!(
                "{audit} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                1 << 20
            )
            .as_bytes(),
        )
        .unwrap();
        // 4 KiB every 100 ms: the whole MiB would take 25 s.
        let stop = Arc::new(AtomicBool::new(false));
        let (mut w, stop2) = (c.try_clone().unwrap(), stop.clone());
        let writer = std::thread::spawn(move || {
            for _ in 0..256 {
                if stop2.load(Ordering::Relaxed) || w.write_all(&[b' '; 4096]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let t = Instant::now();
        let answer = answer_on(&mut c);
        let took = t.elapsed();
        let (closed, more) = closed_after(&mut c);
        stop.store(true, Ordering::Relaxed);
        let _ = c.shutdown(std::net::Shutdown::Both);
        writer.join().unwrap();
        let (head, body) = answer.unwrap_or_else(|| panic!("{r}: no answer in {took:?}"));
        assert!(head.starts_with("HTTP/1.1 404 "), "{r}: {head}");
        assert_eq!(body, br#"{"error":"Not found"}"#, "{r}: {head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nconnection: close\r\n"),
            "{r}: answered after {took:?}: {head}"
        );
        assert!(took < Duration::from_secs(15), "{r}: {took:?}");
        assert!(
            closed && more.is_empty(),
            "{r}: the connection stayed open: {:?}",
            String::from_utf8_lossy(&more)
        );
        // Sent whole: read off, the connection kept for the next one.
        let next = "GET /na/-/ping HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (head, next) = refused_then(
            s.serve_port,
            "POST",
            &format!("/{r}/-/npm/v1/security/audits/quick"),
            "Content-Type: application/json\r\n",
            &vec![b' '; 1 << 20],
            next,
        );
        let head = head.unwrap_or_else(|| panic!("{r}: no answer"));
        assert!(head.starts_with("HTTP/1.1 404 "), "{r}: {head}");
        assert!(
            !head
                .to_ascii_lowercase()
                .contains("\r\nconnection: close\r\n"),
            "{r}: {head}"
        );
        assert!(
            next.as_ref()
                .is_some_and(|(h, b)| h.starts_with("HTTP/1.1 200 ") && b == b"{}"),
            "{r}: the connection's next request: {:?}",
            next.map(|(h, _)| h)
        );
    }
}
