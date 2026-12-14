// SPDX-License-Identifier: AGPL-3.0-only

//! npm registries: hosted, proxies and groups, with npm.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::have;
use reqwest::Method as M;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{answered, repo, repo_token, repos, succeeded, token, user};

const NOT_FOUND: &str = r#"{"error":"Not found"}"#;

/// npm with its own home, config and cache under `home`, for at most
/// [`NPM_SECS`]: one that has not ended then (npm once hung for good in
/// npm install, waiting on nothing) is killed, and the test fails.
fn npm(home: &Path, cwd: &Path, args: &[&str]) -> (bool, String) {
    let mut c = Command::new("npm");
    c.args(args)
        .arg("--userconfig")
        .arg(home.join("npmrc"))
        .arg("--cache")
        .arg(home.join("cache"))
        .env("HOME", home)
        .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
        .env_remove("NPM_CONFIG_REGISTRY")
        .current_dir(cwd);
    run_within(c, Duration::from_secs(NPM_SECS)).unwrap_or_else(|e| panic!("npm {args:?}: {e}"))
}

/// How long an npm command of these tests may take: a few seconds
/// each, on a loaded machine many times that.
const NPM_SECS: u64 = 180;

/// An npm home `dir`/`name` whose registry is `reg` (an http URL), with
/// `tok` as its token there when given.
fn npm_home(dir: &Path, name: &str, reg: &str, tok: Option<&str>) -> PathBuf {
    let home = dir.join(name);
    std::fs::create_dir_all(&home).unwrap();
    let mut rc = format!("registry={reg}\n");
    if let Some(t) = tok {
        let at = reg.trim_start_matches("http:");
        rc.push_str(&format!("{at}:_authToken={t}\n"));
    }
    std::fs::write(home.join("npmrc"), rc).unwrap();
    home
}

/// A package `name` `version` to publish, in `dir`: its index.js says
/// its version, its README is long.
fn npm_package(dir: &Path, name: &str, version: &str) -> PathBuf {
    let d = dir.join(format!("{}-{version}", name.replace('/', "_")));
    std::fs::create_dir_all(&d).unwrap();
    let manifest = json!({"name": name, "version": version, "main": "index.js",
                          "license": "MIT", "description": "test"});
    std::fs::write(d.join("package.json"), manifest.to_string()).unwrap();
    let index = format!("module.exports = {version:?};\n");
    std::fs::write(d.join("index.js"), index).unwrap();
    let readme = format!("# {name}\n\n{}\n", "words ".repeat(200));
    std::fs::write(d.join("README.md"), readme).unwrap();
    d
}

/// An empty directory `name` under the server's, for an app.
fn fresh(s: &Server, name: &str) -> PathBuf {
    let d = s.dir.path().join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The index.js of `pkg` installed in `app` (which says its version).
fn installed(app: &Path, pkg: &str) -> String {
    std::fs::read_to_string(app.join("node_modules").join(pkg).join("index.js")).unwrap()
}

/// npm's publish of `name` `version` (latest), its tarball made up, PUT
/// at `path` by `who`: the status and the text.
fn put_packument(s: &Server, path: &str, who: As, name: &str, version: &str) -> (u16, String) {
    let file = format!("{}-{version}.tgz", name.rsplit('/').next().unwrap());
    let tgz = format!("{name} {version}").into_bytes();
    let doc = json!({
        "name": name,
        "versions": {version: {"name": name, "version": version}},
        "dist-tags": {"latest": version},
        "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new().put(s.url(path)).json(&doc);
    let r = match who {
        As::User(u, p) => r.basic_auth(u, Some(p)),
        As::Token(t) => r.bearer_auth(t),
    };
    let r = r.send().unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// The server's own failures are told in words that name nothing of
/// the server: a publish and a dist-tag the database does not record
/// answer 500 "internal error", a publish whose tarball cannot be
/// stored (the store's error names its path) the store's words.
#[test]
fn npm_error_bodies_name_no_path() {
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    let publish = |v: &str| {
        let (st, out) = put_packument(&s, "/js/hello", As::Token(&tok), "hello", v);
        (st, serde_json::from_str::<Value>(&out).unwrap())
    };
    assert_eq!(publish("1.0.0").0, 201);
    no_versions(&s);
    let failed = (500, json!({"error": "internal error"}));
    assert_eq!(publish("1.1.0"), failed);
    let r = reqwest::blocking::Client::new()
        .put(s.url("/js/-/package/hello/dist-tags/beta"))
        .bearer_auth(&tok)
        .json(&"1.0.0")
        .send()
        .unwrap();
    assert_eq!((r.status().as_u16(), r.json::<Value>().unwrap()), failed);
    versions_again(&s);
    store_unwritable(&s);
    let not_stored = json!({"error": "the server could not store the upload"});
    assert_eq!(publish("1.2.0"), (500, not_stored));
}

/// sha1 hex and sha512 integrity of a tarball, as npm computes them
/// (with the system's tools, so the test does not share the server's
/// code).
fn npm_hashes(data: &[u8]) -> (String, String) {
    let run = |args: &[&str]| {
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
    let sha1 = sha1.split_whitespace().next().unwrap().to_string();
    (sha1, format!("sha512-{}", b64(&raw)))
}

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
    repo(&s, "js1 --format npm");
    repo(&s, "js2 --format npm");
    repo(&s, "jsg --format npm -k group -s members=js1,js2");
    let w = token(&s, "w", "js1,js2", true);
    let (dir, port) = (s.dir.path(), s.serve_port);
    for (r, n, v) in [
        ("js1", "hello-pkg", "1.0.0"),
        ("js2", "hello-pkg", "2.0.0"),
        ("js2", "other-pkg", "1.0.0"),
    ] {
        let (name, reg) = (format!("pub-{r}"), s.url(&format!("/{r}/")));
        let home = npm_home(dir, &name, &reg, Some(&w));
        let d = npm_package(&dir.join("src").join(r), n, v);
        succeeded(npm(&home, &d, &["publish"]));
    }
    let gt = token(&s, "r", "jsg", false);
    let home = npm_home(dir, "home", &s.url("/jsg/"), Some(&gt));
    let app = fresh(&s, "app");
    succeeded(npm(&home, &app, &["install", "hello-pkg", "other-pkg"]));
    let v = installed(&app, "hello-pkg");
    assert!(v.contains("1.0.0"), "the first member's: {v}");
    assert!(app.join("node_modules/other-pkg/index.js").is_file());
    let (ok, out) = npm(&home, &app, &["install", "hello-pkg@2.0.0"]);
    assert!(!ok, "a later member's version: {out}");
    // A package no member has: npm's 404, with the registry's reason.
    let (ok, out) = npm(&home, &app, &["install", "nope-pkg"]);
    let said = format!("404 Not Found - GET http://127.0.0.1:{port}/jsg/nope-pkg - Not found");
    assert!(!ok && out.contains(&said), "{out}");
    // Search shows both members' packages.
    let r = reqwest::blocking::Client::new().get(s.url("/jsg/-/v1/search?text=pkg"));
    let r: Value = r.bearer_auth(&gt).send().unwrap().json().unwrap();
    let names = r["objects"].as_array().unwrap();
    let names: Vec<_> = names.iter().map(|o| &o["package"]["name"]).collect();
    let both = names.contains(&&json!("hello-pkg")) && names.contains(&&json!("other-pkg"));
    assert!(both, "{r}");
    // Publishing goes to a member; downloads count there.
    let d = npm_package(&dir.join("src/g"), "new-pkg", "1.0.0");
    let (ok, out) = npm(&home, &d, &["publish"]);
    let said = format!(
        "405 Method Not Allowed - PUT http://127.0.0.1:{port}/jsg/new-pkg - jsg is a group: it is read only"
    );
    assert!(!ok && out.contains(&said), "{out}");
    let downloads = s.json(&["downloads", "js2"]);
    assert_eq!(downloads["packages"][0]["name"], "other-pkg", "{downloads}");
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
    let s = Server::start();
    user(&s, "dev");
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    repos(
        &s,
        &[
            "na --format npm -s visibility=public",
            "nsec --format npm -s visibility=private",
            &format!("np --format npm -k proxy -s {up} -s visibility=public"),
            "ng --format npm -k group -s members=na -s visibility=public",
            &format!("nps --format npm -k proxy -s {up} -s visibility=private"),
            "ngs --format npm -k group -s members=nsec -s visibility=private",
        ],
    );
    let c = reqwest::blocking::Client::new();
    // (status, (content type, cache control, challenge, allow), body)
    let ask = |m: &M, p: &str, dev: bool| {
        let mut b = c.request(m.clone(), s.url(p));
        b = b.header("content-type", "application/json").body("{}");
        if dev {
            b = b.basic_auth("dev", Some("dev-password"));
        }
        let r = b.send().unwrap();
        let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
        let head = (
            h("content-type"),
            h("cache-control"),
            h("www-authenticate"),
            h("allow"),
        );
        (r.status().as_u16(), head, r.text().unwrap())
    };
    for audit in [
        "-/npm/v1/security/advisories/bulk",
        "-/npm/v1/security/audits/quick",
    ] {
        for dev in [false, true] {
            let hosted = ask(&M::POST, &format!("/na/{audit}"), dev);
            let said = (hosted.0, hosted.1.2.as_deref(), hosted.2.as_str());
            assert_eq!(said, (404, None, NOT_FOUND), "/na/{audit} {dev}");
            for r in ["np", "ng"] {
                let p = format!("/{r}/{audit}");
                assert_eq!(ask(&M::POST, &p, dev), hosted, "{p} {dev}");
            }
        }
        // Who may not read it: an anonymous caller is asked to log in.
        for r in ["nps", "ngs"] {
            let p = format!("/{r}/{audit}");
            let (st, (_, _, challenge, _), _) = ask(&M::POST, &p, false);
            let basic = Some("Basic realm=\"pkgpod\"");
            assert_eq!((st, challenge.as_deref()), (401, basic), "{p}");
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
    let (port, log) = stub_upstream_log(vec![]);
    let (up, down) = (port, dead_port());
    let w = repo_token(&s, "nh --format npm -s visibility=public");
    repos(
        &s,
        &[
            &format!(
                "nup --format npm -k proxy -s upstream=http://127.0.0.1:{up}/ -s visibility=public"
            ),
            &format!(
                "ndown --format npm -k proxy -s upstream=http://127.0.0.1:{down}/ -s visibility=public"
            ),
            "ng --format npm -k group -s members=nh,nup -s visibility=public",
            "ngd --format npm -k group -s members=nh,ndown -s visibility=public",
        ],
    );
    let said = put_packument(&s, "/nh/@team%2flib", As::Token(&w), "@team/lib", "1.0.0");
    answered(201, said);
    for p in [
        "/ng/@team",
        "/ng/@first",
        "/ngd/@team",
        "/ngd/@first/",
        "/nup/@team",
        "/nup/@first/",
    ] {
        assert_eq!(get(&s.url(p), None), (404, NOT_FOUND.to_string()), "{p}");
    }
    assert_eq!(*log.lock().unwrap(), Vec::<String>::new(), "upstream asked");
    // The hosted member, asked first, has it.
    let (st, body) = get(&s.url("/ng/@team/lib"), None);
    assert_eq!(st, 200, "{body}");
    assert_eq!(*log.lock().unwrap(), Vec::<String>::new(), "upstream asked");
    let (st, body) = get(&s.url("/ng/@team/other"), None);
    assert_eq!(st, 404, "{body}");
    assert_eq!(*log.lock().unwrap(), ["/@team%2Fother"], "upstream asked");
}

/// A request to npm's own endpoints (`/-/`) with a body is answered once
/// its body is read, within the server's limits of size and time. At a
/// group and a proxy: `npm audit`'s POST 404 as a hosted registry's to
/// every caller, a write (a dist-tag's) 404 to one who logged in, 401 to
/// an anonymous caller; not before the body is there, and the connection
/// serves the client's next request. `npm audit`'s POST at a hosted
/// registry and at a group of it, where the query is the hosted one's: a
/// body sent slowly gets its 404 after a few seconds at most, the
/// connection closed, where npm read it to its end however slowly it
/// came; one sent whole gets its 404 and keeps its connection.
#[test]
fn npm_refused_bodies_are_read_off() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let s = Server::start();
    let up = format!("upstream=http://127.0.0.1:{}/", dead_port());
    repos(
        &s,
        &[
            &format!("np --format npm -k proxy -s {up} -s visibility=public"),
            "ng --format npm -k group -s members=np -s visibility=public",
            "na --format npm -s visibility=public",
            "nga --format npm -k group -s members=na -s visibility=public",
        ],
    );
    let t = token(&s, "t", "ng,np", false);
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
        let wait = Duration::from_millis(500);
        c.set_read_timeout(Some(wait)).unwrap();
        let head = format!(
            "{asked} HTTP/1.1\r\nHost: t\r\n{auth}Content-Type: application/json\r\nContent-Length: 2\r\n\r\n"
        );
        c.write_all(head.as_bytes()).unwrap();
        let mut buf = [0u8; 1024];
        let early = c.read(&mut buf);
        let early = early.map(|n| String::from_utf8_lossy(&buf[..n]).into_owned());
        let at_once = "answered before its body was sent";
        assert!(early.is_err(), "{asked}: {at_once}: {early:?}");
        let next = format!("{{}}GET /{r}/ HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        c.write_all(next.as_bytes()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let out = String::from_utf8_lossy(&out);
        // The refusal's body ends in no newline: the next answer follows
        // it.
        let answers: Vec<&str> = out
            .match_indices("HTTP/1.1 ")
            .map(|(i, _)| &out[i + 9..i + 12])
            .collect();
        assert_eq!(answers, [st, "200"], "{asked} {st}: {out}");
    }
    for r in ["na", "nga"] {
        let audit = format!("/{r}/-/npm/v1/security/audits/quick");
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let head = format!(
            "POST {audit} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            1 << 20
        );
        c.write_all(head.as_bytes()).unwrap();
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
        assert_eq!(body, NOT_FOUND.as_bytes(), "{r}: {head}");
        let close = "\r\nconnection: close\r\n";
        let closing = head.to_ascii_lowercase().contains(close);
        assert!(closing, "{r}: answered after {took:?}: {head}");
        assert!(took < Duration::from_secs(15), "{r}: {took:?}");
        let more = String::from_utf8_lossy(&more);
        let open = !closed || !more.is_empty();
        assert!(!open, "{r}: the connection stayed open: {more:?}");
        // Sent whole: read off, the connection kept for the next one.
        let next = "GET /na/-/ping HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let ct = "Content-Type: application/json\r\n";
        let body = vec![b' '; 1 << 20];
        let (head, next) = refused_then(s.serve_port, "POST", &audit, ct, &body, next);
        let head = head.unwrap_or_else(|| panic!("{r}: no answer"));
        assert!(head.starts_with("HTTP/1.1 404 "), "{r}: {head}");
        assert!(!head.to_ascii_lowercase().contains(close), "{r}: {head}");
        let ok = |(h, b): &(String, Vec<u8>)| h.starts_with("HTTP/1.1 200 ") && b == b"{}";
        let served = next.as_ref().is_some_and(ok);
        let next = next.map(|(h, _)| h);
        assert!(served, "{r}: the connection's next request: {next:?}");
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
/// too: the hosted registry's 401, their Basic challenge kept (one), and
/// the server's 404, as a hosted registry's and a path of no repository
/// answer. A write: to an anonymous caller the hosted registry's 401, at
/// a public one too; to one who logged in their 405 in their own words,
/// Allow kept. A HEAD has the GET's headers. A group and a proxy of
/// another format answer as before.
#[test]
fn npm_group_and_proxy_refuse_as_a_hosted_registry() {
    let s = Server::start();
    let doc = json!({"name": "hello", "versions": {}}).to_string();
    let (port, log) = stub_upstream_log(vec![("/hello".into(), doc.into_bytes())]);
    let up = format!("upstream=http://127.0.0.1:{port}/ -s exclude=mine*");
    repos(
        &s,
        &[
            &format!("np --format npm -k proxy -s {up} -s visibility=public"),
            &format!("npp --format npm -k proxy -s {up} -s visibility=private"),
            &format!("fp --format files -k proxy -s {up} -s visibility=private"),
            "nh --format npm -s visibility=public",
            "nhp --format npm -s visibility=private",
            "ng --format npm -k group -s members=nh,np -s visibility=public",
            "ngp --format npm -k group -s members=nh,np -s visibility=private",
            "fg --format files -k group -s members=fp -s visibility=private",
        ],
    );
    // One who may read another repository alone.
    let o = token(&s, "o", "nh", false);
    let c = reqwest::blocking::Client::new();
    let h = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        let mut v: Vec<_> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        v.sort();
        v
    };
    // The status, every header but Date (each value, sorted), the body.
    type Said = (u16, Vec<(String, String)>, String);
    let ask = |m: &M, p: &str, t: Option<&str>| -> Said {
        let mut b = c.request(m.clone(), s.url(p));
        if let Some(t) = t {
            b = b.bearer_auth(t);
        }
        if *m == M::PUT {
            b = b.body("{}");
        }
        let r = b.send().unwrap();
        let hs = r.headers().iter().filter(|(k, _)| *k != "date");
        let hs = hs.map(|(k, v)| (k.as_str(), v.to_str().unwrap()));
        let hs = h(&hs.collect::<Vec<_>>());
        (r.status().as_u16(), hs, r.text().unwrap())
    };
    // What a hosted registry answers: a name it has not, to anyone; a
    // caller who may not read it, known and not (its challenge Bearer).
    let lost = ask(&M::GET, "/nh/nope-pkg", None);
    let hidden = ask(&M::GET, "/nhp/hello", Some(o.as_str()));
    let unknown = ask(&M::GET, "/nhp/hello", None);
    let au = r#"{"error":"authentication required"}"#;
    let json = ("content-type", "application/json");
    let open = [
        json,
        ("cache-control", "no-cache"),
        ("content-length", "21"),
    ];
    assert_eq!(lost, (404, h(&open), NOT_FOUND.into()));
    let plain = [
        ("content-type", "text/plain; charset=utf-8"),
        ("content-length", "9"),
        ("vary", "Authorization"),
    ];
    assert_eq!(hidden, (404, h(&plain), "Not Found".into()));
    assert_eq!(ask(&M::GET, "/nnone/hello", Some(o.as_str())), hidden);
    let private = [
        json,
        ("cache-control", "private, no-cache"),
        ("vary", "Authorization"),
    ];
    let mut want = private.to_vec();
    want.extend([
        ("content-length", "35"),
        ("www-authenticate", "Bearer realm=\"pkgpod\""),
    ]);
    assert_eq!(unknown, (401, h(&want), au.into()));
    want.pop();
    want.push(("www-authenticate", "Basic realm=\"pkgpod\""));
    let refused = (401, h(&want), au.to_string());
    let o = Some(o.as_str());
    let mut asked: Vec<(M, &str, Option<&str>, &Said)> = Vec::new();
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
        asked.push((M::GET, p, None, &lost));
    }
    for p in ["/ngp/hello", "/npp/hello", "/ngp/", "/npp/"] {
        asked.push((M::GET, p, o, &hidden));
        asked.push((M::GET, p, None, &refused));
    }
    for p in ["/ngp/hello", "/npp/"] {
        asked.push((M::PUT, p, o, &hidden));
        asked.push((M::PUT, p, None, &refused));
    }
    for (m, p, t, want) in asked {
        assert_eq!(&ask(&m, p, t), want, "{m} {p} {t:?}");
        if m == M::GET {
            let headed = (want.0, want.1.clone(), String::new());
            assert_eq!(ask(&M::HEAD, p, t), headed, "HEAD {p} {t:?}");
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
        let mut hs = private.to_vec();
        hs.extend([("allow", "GET, HEAD"), ("content-length", &len)]);
        assert_eq!(ask(&M::PUT, p, o), (405, h(&hs), body), "PUT {p}");
        let hs = h(&[
            json,
            ("cache-control", "no-cache"),
            ("content-length", "35"),
            ("www-authenticate", "Basic realm=\"pkgpod\""),
        ]);
        let want = (401, hs, au.to_string());
        assert_eq!(ask(&M::PUT, p, None), want, "PUT {p} anonymous");
    }
    let upstream = log.lock().unwrap().clone();
    let excluded = upstream.iter().any(|p| p.contains("mine"));
    assert!(!excluded, "an excluded name was asked: {upstream:?}");
    // A group and a proxy of another format refuse in text, as before.
    let text = h(&[("content-type", "text/plain; charset=utf-8")]);
    for p in ["/fg/x.txt", "/fp/x.txt"] {
        for (t, st, said) in [(None, 401, "Unauthorized"), (o, 404, "Not Found")] {
            let (got, hs, body) = ask(&M::GET, p, t);
            assert_eq!((got, body.as_str()), (st, said), "{p} {t:?}: {hs:?}");
            assert!(hs.contains(&text[0]), "{p} {t:?}: {hs:?}");
        }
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
    let (port, log) = stub_upstream_log(vec![
        ("/hello".into(), doc("hello")),
        ("/@team%2Flib".into(), doc("@team/lib")),
        ("/hidden-pkg".into(), doc("hidden-pkg")),
    ]);
    let up = format!("upstream=http://127.0.0.1:{port}/ -s exclude=hidden*");
    let spec = format!("np --format npm -k proxy -s {up} -s visibility=public");
    repo(&s, &spec);
    // It leaves its names to proxies (protect_names off): the proxy's
    // hello is the upstream's.
    let w = repo_token(
        &s,
        "nh --format npm -s visibility=public -s protect_names=false",
    );
    let spec = "ng --format npm -k group -s members=nh,np -s visibility=public";
    repo(&s, spec);
    // The hosted registry's hello, of tags of its own.
    let (st, out) = put_packument(&s, "/nh/hello", As::Token(&w), "hello", "2.0.0");
    assert_eq!(st, 201, "{out}");
    let c = reqwest::blocking::Client::new();
    // Status, (content-type, cache-control, etag, content-length), body.
    let ask = |m: M, p: &str| {
        let r = c.request(m, s.url(p)).send().unwrap();
        let st = r.status().as_u16();
        let h = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string());
        let hs = ["content-type", "cache-control", "etag", "content-length"].map(h);
        (st, hs, r.text().unwrap())
    };
    let tags = json!({"beta": "1.1.0", "latest": "1.0.0"});
    let tags_of = |p: &str| {
        let (st, _, body) = ask(M::GET, p);
        assert_eq!(st, 200, "{p}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v, tags, "{p}");
    };
    // As the hosted registry answers its own: its type, no-cache, no
    // ETag, the JSON's length (a HEAD's too, with no body).
    let (st, hs, body) = ask(M::GET, "/np/-/package/hello/dist-tags");
    assert_eq!(st, 200, "{body}");
    let (hst, hhs, hbody) = ask(M::GET, "/nh/-/package/hello/dist-tags");
    assert_eq!(hst, 200, "{hbody}");
    assert_eq!(hs[..3], hhs[..3], "{hs:?} {hhs:?}");
    assert_eq!(hs[3], Some(body.len().to_string()));
    let (st, head, b) = ask(M::HEAD, "/np/-/package/hello/dist-tags");
    assert_eq!((st, &head, b.as_str()), (200, &hs, ""));
    let (st, hhead, _) = ask(M::HEAD, "/nh/-/package/hello/dist-tags");
    assert_eq!((st, hhead[..3].to_vec()), (200, hs[..3].to_vec()));
    // Plain, scoped both ways, and through the group the proxy's tags
    // of a name its hosted member, asked first, has not.
    for p in [
        "/np/-/package/hello/dist-tags",
        "/np/-/package/@team%2flib/dist-tags",
        "/np/-/package/@team/lib/dist-tags",
        "/ng/-/package/@team%2flib/dist-tags",
    ] {
        tags_of(p);
    }
    let (st, _, body) = ask(M::GET, "/ng/-/package/hello/dist-tags");
    assert!(st == 200 && body.contains("\"2.0.0\""), "{st} {body}");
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
        assert_eq!(ask(M::GET, p).0, 404, "{p}");
    }
    // The packument read again is the one kept: each name was asked of
    // the upstream once, the excluded one never.
    let (st, _, body) = ask(M::GET, "/np/hello");
    assert_eq!(st, 200, "{body}");
    let asked = ["/hello", "/@team%2Flib", "/nope"];
    assert_eq!(*log.lock().unwrap(), asked, "upstream asked");
}

/// An npm proxy's packument, read from the proxy or through a group,
/// has an ETag of the body it sends, as a hosted registry's has: a HEAD
/// has the GET's headers, and an If-None-Match it matches (weakly too,
/// in a list, or `*`) is answered 304 with that ETag and Cache-Control,
/// by GET and HEAD; another tag gets the document.
#[test]
fn npm_proxy_packument_is_revalidated_by_its_etag() {
    let s = Server::start();
    let tarball = "http://upstream.invalid/hello/-/hello-1.0.0.tgz";
    let doc = json!({
        "name": "hello",
        "versions": {"1.0.0": {"name": "hello", "version": "1.0.0", "dist": {"tarball": tarball}}},
        "dist-tags": {"latest": "1.0.0"},
    });
    let (port, log) = stub_upstream_log(vec![("/hello".into(), doc.to_string().into_bytes())]);
    let up = format!("upstream=http://127.0.0.1:{port}/");
    let spec = format!("np --format npm -k proxy -s {up} -s visibility=public");
    repo(&s, &spec);
    repo(
        &s,
        "ng --format npm -k group -s members=np -s visibility=public",
    );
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
        let h = |k: &str| r.headers().get(k).map_or("", |v| v.to_str().unwrap());
        let hs =
            ["content-type", "cache-control", "etag", "content-length"].map(|k| h(k).to_string());
        (r.status().as_u16(), hs, r.text().unwrap())
    };
    let mut tags = Vec::new();
    for p in ["/np/hello", "/ng/hello"] {
        let (st, hs, body) = ask(false, p, None);
        let etag = format!("\"{}\"", pkgpod_base::Digest::of(body.as_bytes()).hex());
        assert_eq!(st, 200, "GET {p}: {body}");
        let len = body.len().to_string();
        let want = [
            "application/json".into(),
            "no-cache".into(),
            etag.clone(),
            len,
        ];
        assert_eq!(hs, want, "GET {p}");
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
    let ut = repo_token(&up, "js --format npm -s visibility=public");
    let pubhome = npm_home(up.dir.path(), "pub", &up.url("/js/"), Some(&ut));
    for (n, v) in [("hello-pkg", "1.0.0"), ("@team/lib", "1.0.0")] {
        let d = npm_package(&up.dir.path().join("src"), n, v);
        succeeded(npm(&pubhome, &d, &["publish"]));
    }
    let s = Server::start();
    let upstream = format!("upstream={} -s exclude=@acme/*", up.url("/js/"));
    let spec = format!("np --format npm -k proxy -s {upstream} -s visibility=public");
    repo(&s, &spec);
    let client = |name: &str| {
        let home = npm_home(s.dir.path(), name, &s.url("/np/"), None);
        std::fs::create_dir_all(home.join("app")).unwrap();
        home
    };
    // The document's tarballs are ours.
    let doc: Value = serde_json::from_str(&get(&s.url("/np/hello-pkg"), None).1).unwrap();
    let tarball = s.url("/np/hello-pkg/-/hello-pkg-1.0.0.tgz");
    let dist = &doc["versions"]["1.0.0"]["dist"];
    assert_eq!(dist["tarball"], tarball, "{doc}");
    let h = client("c1");
    let install = ["install", "--no-audit", "hello-pkg", "@team/lib"];
    succeeded(npm(&h, &h.join("app"), &install));
    assert!(h.join("app/node_modules/@team/lib/index.js").is_file());
    let d = s.json(&["downloads", "np"]);
    assert_eq!(d["total"], 2, "{d}");
    // With the upstream gone, from the cache (documents as they were).
    s.cli(&["repo", "set", "np", "metadata_minutes=0"]).unwrap();
    drop(up);
    let h = client("c2");
    succeeded(npm(
        &h,
        &h.join("app"),
        &["install", "hello-pkg", "@team/lib"],
    ));
    // An excluded name is not asked for.
    assert_eq!(get(&s.url("/np/@acme%2fsecret"), None).0, 404);
    assert!(
        !s.json(&["cache", "list", "np"])
            .to_string()
            .contains("acme")
    );
    // A tarball whose integrity is not the document's.
    let integrity = format!("sha512-{}==", "A".repeat(86));
    let (sport, _) = stub_upstream_at(|sport| {
        let doc = json!({
            "name": "bad", "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": {"name": "bad", "version": "1.0.0", "dist": {
                "tarball": format!("http://127.0.0.1:{sport}/r/bad/-/bad-1.0.0.tgz"),
                "integrity": integrity,
            }}},
        });
        vec![
            ("/r/bad".into(), doc.to_string().into_bytes()),
            ("/r/bad/-/bad-1.0.0.tgz".into(), b"not a tarball".to_vec()),
        ]
    });
    let up = format!("upstream=http://127.0.0.1:{sport}/r/");
    let spec = format!("bp --format npm -k proxy -s {up} -s visibility=public");
    repo(&s, &spec);
    assert_eq!(get(&s.url("/bp/bad/-/bad-1.0.0.tgz"), None).0, 502);
    let cache = s.json(&["cache", "list", "bp"]).to_string();
    assert!(!cache.contains("bad-1.0.0.tgz"), "{cache}");
}

#[test]
fn npm_publish_and_install() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    let port = s.serve_port;
    let reg = s.url("/js/");
    let home = npm_home(s.dir.path(), "npmhome", &reg, Some(&tok));
    let src = s.dir.path().join("npmsrc");
    for (n, v) in [("hello-pkg", "1.0.0"), ("@team/lib", "1.0.0")] {
        succeeded(npm(&home, &npm_package(&src, n, v), &["publish"]));
    }
    s.cli(&["label", "set", "js", "first"]).unwrap();
    // A version is published once; another goes to beta, latest stays.
    let d = npm_package(&src, "hello-pkg", "1.0.0");
    std::fs::write(d.join("index.js"), "module.exports = 'changed';\n").unwrap();
    let (ok, out) = npm(&home, &d, &["publish"]);
    assert!(!ok, "republished: {out}");
    let d = npm_package(&src, "hello-pkg", "1.1.0");
    succeeded(npm(&home, &d, &["publish", "--tag", "beta"]));
    let doc = |path: &str| -> Value {
        let r = reqwest::blocking::Client::new().get(format!("{reg}{path}"));
        r.bearer_auth(&tok).send().unwrap().json().unwrap()
    };
    let d = doc("hello-pkg");
    assert_eq!(d["dist-tags"]["latest"], "1.0.0", "{d}");
    assert_eq!(d["dist-tags"]["beta"], "1.1.0");
    let tarball = format!("{reg}hello-pkg/-/hello-pkg-1.0.0.tgz");
    assert_eq!(d["versions"]["1.0.0"]["dist"]["tarball"], tarball);
    assert_eq!(doc("@team%2flib")["name"], "@team/lib");

    // Install: latest of each, the scoped one too; npm sends the token
    // to the tarball URLs it was given.
    let app = fresh(&s, "app1");
    let install = [
        "install",
        "--no-audit",
        "--no-fund",
        "hello-pkg",
        "@team/lib",
    ];
    succeeded(npm(&home, &app, &install));
    let v = installed(&app, "hello-pkg");
    assert!(v.contains("1.0.0"), "{v}");
    assert!(app.join("node_modules/@team/lib/index.js").is_file());
    // dist-tag from the client moves latest.
    let add = ["dist-tag", "add", "hello-pkg@1.1.0", "latest"];
    succeeded(npm(&home, &src, &add));
    let (ok, out) = npm(&home, &src, &["dist-tag", "ls", "hello-pkg"]);
    assert!(ok && out.contains("latest: 1.1.0"), "{out}");
    // An install as users run it (audit on): it works.
    let app = fresh(&s, "app2");
    succeeded(npm(&home, &app, &["install", "hello-pkg"]));
    let v = installed(&app, "hello-pkg");
    assert!(v.contains("1.1.0"), "{v}");
    // The label: as it was, through its own address.
    let app = fresh(&s, "app3");
    let at = format!("{reg}-/label/first/");
    let install = ["install", "--no-audit", "--registry", &at, "hello-pkg"];
    succeeded(npm(&home, &app, &install));
    let v = installed(&app, "hello-pkg");
    assert!(v.contains("1.0.0"), "{v}");
    // Without the token: nothing.
    let anon = npm_home(s.dir.path(), "anon", &reg, None);
    let app = fresh(&s, "app4");
    assert!(!npm(&anon, &app, &["install", "--no-audit", "hello-pkg"]).0);
    // The tarballs fetched are counted, the packuments not. (Above, npm
    // had them in the cache publish filled.)
    assert_eq!(s.json(&["downloads", "js"])["total"], 0);
    let fresh_home = npm_home(s.dir.path(), "fresh", &reg, Some(&tok));
    let app = fresh(&s, "app5");
    succeeded(npm(
        &fresh_home,
        &app,
        &["install", "--no-audit", "hello-pkg"],
    ));
    let d = s.json(&["downloads", "js"]);
    assert_eq!(d["total"], 1, "{d}");
    let first = &d["packages"][0];
    assert_eq!(
        (&first["name"], &first["version"]),
        (&json!("hello-pkg"), &json!("1.1.0"))
    );
    let found = s.json(&["search", "hello-pkg"]);
    assert!(found.to_string().contains("1.1.0"), "{found}");
    // No READMEs in the kept manifests.
    let d = doc("hello-pkg");
    assert!(d["versions"]["1.0.0"].get("readme").is_none(), "{d}");
    // Behind a proxy that says https.
    let r = reqwest::blocking::Client::new().get(format!("{reg}hello-pkg"));
    let r = r.bearer_auth(&tok).header("x-forwarded-proto", "https");
    let d: Value = r.send().unwrap().json().unwrap();
    let tarball = d["versions"]["1.0.0"]["dist"]["tarball"].as_str().unwrap();
    assert!(tarball.starts_with("https://"), "{tarball}");
    // dist-tag rm from the client.
    succeeded(npm(&home, &src, &["dist-tag", "rm", "hello-pkg", "beta"]));
    let (_, out) = npm(&home, &src, &["dist-tag", "ls", "hello-pkg"]);
    assert!(!out.contains("beta"), "{out}");

    // A read-only token installs, audit on, and cannot publish.
    let ro = token(&s, "ro", "js", false);
    let rohome = npm_home(s.dir.path(), "rohome", &reg, Some(&ro));
    let app = fresh(&s, "app5");
    let (ok, out) = npm(&rohome, &app, &["install", "hello-pkg"]);
    assert!(ok, "read-only install: {out}");
    let d = npm_package(&src, "hello-pkg", "9.0.0");
    assert!(!npm(&rohome, &d, &["publish"]).0);

    // A public repository: anonymous installs, audit on.
    let pt = repo_token(&s, "pubjs --format npm -s visibility=public");
    let preg = s.url("/pubjs/");
    let phome = npm_home(s.dir.path(), "phome", &preg, Some(&pt));
    let d = npm_package(&s.dir.path().join("pubsrc"), "open-pkg", "1.0.0");
    succeeded(npm(&phome, &d, &["publish"]));
    let ahome = npm_home(s.dir.path(), "ahome", &preg, None);
    let app = fresh(&s, "app6");
    let (ok, out) = npm(&ahome, &app, &["install", "open-pkg"]);
    assert!(ok, "anonymous install: {out}");
    assert!(!npm(&ahome, &d, &["publish"]).0, "anonymous publish");

    // A repository with an address: tarball URLs at that host, with the
    // port asked.
    let spec = "rjs --format npm -s visibility=public -s urls=http://npm.test/";
    let rt = repo_token(&s, spec);
    let tgz = b"not really a tarball".to_vec();
    let (sha1, integrity) = npm_hashes(&tgz);
    let dist = json!({"shasum": sha1, "integrity": integrity});
    let body = json!({
        "name": "routed",
        "versions": {"1.0.0": {"name": "routed", "version": "1.0.0", "dist": dist}},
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
        .bearer_auth(&rt);
    let r = r.json(&body).send().unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    let r = c
        .get(s.url("/routed"))
        .header("host", &host)
        .send()
        .unwrap();
    let d: Value = r.json().unwrap();
    let url = d["versions"]["1.0.0"]["dist"]["tarball"].as_str().unwrap();
    assert_eq!(url, format!("http://{host}/routed/-/routed-1.0.0.tgz"));
    let path = url.trim_start_matches(&format!("http://{host}"));
    let r = c.get(s.url(path)).header("host", &host).send().unwrap();
    assert_eq!(r.bytes().unwrap().as_ref(), tgz.as_slice());

    // Cleanup keeping the newest: 1.0.0 goes, with the dist-tag naming
    // it; npm installs what is left, the label still has the old one.
    succeeded(npm(
        &home,
        &src,
        &["dist-tag", "add", "hello-pkg@1.0.0", "old"],
    ));
    s.cli(&["repo", "set", "js", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "js", "-y"]);
    let removals = p["removals"].as_array().unwrap();
    let gone: Vec<String> = removals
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
    let d = doc("hello-pkg");
    assert!(d["versions"]["1.0.0"].is_null(), "{d}");
    assert_eq!(d["dist-tags"]["latest"], "1.1.0", "{d}");
    assert!(d["dist-tags"]["old"].is_null(), "{d}");
    let fresh_home = npm_home(s.dir.path(), "fresh2", &reg, Some(&tok));
    let app = fresh(&s, "app6");
    succeeded(npm(
        &fresh_home,
        &app,
        &["install", "--no-audit", "hello-pkg"],
    ));
    let v = installed(&app, "hello-pkg");
    assert!(v.contains("1.1.0"), "{v}");
    let app = fresh(&s, "app7");
    let install = [
        "install",
        "--no-audit",
        "--registry",
        &at,
        "hello-pkg@1.0.0",
    ];
    succeeded(npm(&fresh_home, &app, &install));
}

#[test]
fn npm_deprecate_and_unpublish_with_npm() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    let reg = s.url("/js/");
    let home = npm_home(s.dir.path(), "npmhome", &reg, Some(&tok));
    let src = s.dir.path().join("npmsrc");
    for v in ["1.0.0", "1.1.0", "1.2.0"] {
        succeeded(npm(&home, &npm_package(&src, "hello-pkg", v), &["publish"]));
    }
    let c = reqwest::blocking::Client::new();
    let read = || {
        c.get(format!("{reg}hello-pkg"))
            .bearer_auth(&tok)
            .send()
            .unwrap()
    };
    let doc = || -> Value { read().json().unwrap() };
    let (ok, out) = npm(&home, &src, &["search", "hello", "--json"]);
    let found = out.contains("hello-pkg") && out.contains("1.2.0");
    assert!(ok && found, "{out}");
    let (ok, out) = npm(&home, &src, &["search", "nothing-like-it", "--json"]);
    assert!(ok && !out.contains("hello-pkg"), "{out}");
    succeeded(npm(
        &home,
        &src,
        &["deprecate", "hello-pkg@1.0.0", "use 1.2"],
    ));
    assert_eq!(doc()["versions"]["1.0.0"]["deprecated"], "use 1.2");
    succeeded(npm(&home, &src, &["deprecate", "hello-pkg@1.0.0", ""]));
    assert!(doc()["versions"]["1.0.0"].get("deprecated").is_none());
    // A packument read before another's publish cannot unpublish: the
    // revision has changed.
    let stale = doc();
    let d = npm_package(&src, "hello-pkg", "1.3.0");
    succeeded(npm(&home, &d, &["publish"]));
    let mut body = stale.clone();
    body["versions"].as_object_mut().unwrap().remove("1.1.0");
    let rev = stale["_rev"].as_str().unwrap();
    let r = c
        .put(format!("{reg}hello-pkg/-rev/{rev}"))
        .bearer_auth(&tok);
    let r = r.json(&body).send().unwrap();
    assert_eq!(r.status().as_u16(), 409, "{}", r.text().unwrap());
    let d = doc();
    let has = |d: &Value, v: &str| d["versions"].get(v).is_some();
    assert!(has(&d, "1.3.0") && has(&d, "1.1.0"), "{d}");
    // One version, then the whole package.
    succeeded(npm(&home, &src, &["unpublish", "hello-pkg@1.1.0"]));
    let d = doc();
    assert!(!has(&d, "1.1.0") && has(&d, "1.2.0"), "{d}");
    succeeded(npm(&home, &src, &["unpublish", "hello-pkg", "--force"]));
    assert_eq!(read().status().as_u16(), 404);
}

/// An unpublish or a deprecation at a package's revision (a `PUT` or a
/// `DELETE` of `<name>/-rev/<rev>`) is a write, refused before its
/// revision is looked at: an anonymous caller is asked to log in (npm's
/// 401 and challenge), one who may only read is told so (403), whether
/// the revision is stale or the package's own. Only one who may write
/// is told it is stale (409); the package is as it was.
#[test]
fn npm_stale_rev_is_told_only_to_a_writer() {
    let s = Server::start();
    let w = repo_token(&s, "js --format npm -s visibility=public");
    user(&s, "dev");
    let r = token(&s, "r", "js", false);
    let said = put_packument(&s, "/js/hello", As::Token(&w), "hello", "1.0.0");
    answered(201, said);
    let c = reqwest::blocking::Client::new();
    let read = || -> Value { c.get(s.url("/js/hello")).send().unwrap().json().unwrap() };
    let before = read();
    let rev = before["_rev"].as_str().unwrap().to_string();
    // (status, challenge, body)
    let ask = |m: &M, p: &str, who: Option<&str>| {
        let b = c.request(m.clone(), s.url(p));
        let b = b.json(&json!({"name": "hello", "versions": {}}));
        let b = match who {
            Some("dev") => b.basic_auth("dev", Some("dev-password")),
            Some(t) => b.bearer_auth(t),
            None => b,
        };
        let res = b.send().unwrap();
        let challenge = res.headers().get("www-authenticate");
        let challenge = challenge.map(|v| v.to_str().unwrap().to_string());
        (res.status().as_u16(), challenge, res.text().unwrap())
    };
    let error = |e: &str| json!({ "error": e }).to_string();
    let login = (
        401,
        Some("Bearer realm=\"pkgpod\"".to_string()),
        error("authentication required"),
    );
    let reader = (403, None, error("no write access to js"));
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
    let stale = error("hello changed since it was read (revision 1-stale): read it again");
    for m in [M::PUT, M::DELETE] {
        let said = ask(&m, "/js/hello/-rev/1-stale", Some(&w));
        assert_eq!(said, (409, None, stale.clone()), "{m} writer");
    }
    assert_eq!(read(), before);
}

/// While the disk refuses new bytes, a publish is refused (507) before
/// its body is read, but `npm unpublish` goes on: the packument put
/// back without the version (a `PUT` of `<name>/-rev/<rev>` with a
/// body), then its tarball deleted, add no bytes. The version is gone,
/// and a publish is refused still.
#[test]
fn npm_disk_guard_lets_unpublish_on() {
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    for v in ["1.0.0", "1.1.0"] {
        answered(
            201,
            put_packument(&s, "/js/hello", As::Token(&tok), "hello", v),
        );
    }
    disk_refusing(&s);
    let (st, said) = put_packument(&s, "/js/hello", As::Token(&tok), "hello", "1.2.0");
    assert!(st == 507 && disk_full(&said), "{st} {said}");
    let c = reqwest::blocking::Client::new();
    let read = || -> Value {
        let r = c.get(s.url("/js/hello")).bearer_auth(&tok);
        r.send().unwrap().json().unwrap()
    };
    let mut doc = read();
    let rev = doc["_rev"].as_str().unwrap().to_string();
    doc["versions"].as_object_mut().unwrap().remove("1.0.0");
    let r = c.put(s.url(&format!("/js/hello/-rev/{rev}")));
    let r = r.bearer_auth(&tok).json(&doc).send().unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    let rev = read()["_rev"].as_str().unwrap().to_string();
    let r = c.delete(s.url(&format!("/js/hello/-/hello-1.0.0.tgz/-rev/{rev}")));
    let r = r.bearer_auth(&tok).send().unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    let d = read();
    let has = |v: &str| d["versions"].get(v).is_some();
    assert!(!has("1.0.0") && has("1.1.0"), "{d}");
    let (st, said) = put_packument(&s, "/js/hello", As::Token(&tok), "hello", "1.2.0");
    assert!(st == 507 && disk_full(&said), "{st} {said}");
}

/// A dist-tag set or removed (`npm dist-tag add`, `npm dist-tag rm`) is
/// recorded in the audit log as a change to its repository by who made
/// it, in the words of the API's `dist-tag` operation: `change`,
/// `<pkg>@<tag> -> <version>` or `removed <pkg>@<tag>`. One refused (an
/// anonymous caller, a reader), that fails (a version or a tag not
/// there, latest removed, a body that is not a version) or that changes
/// nothing (a tag already on its version) records none.
#[test]
fn npm_dist_tag_audit_rows_name_the_change() {
    let s = Server::start();
    repo(&s, "js --format npm -s visibility=public");
    user(&s, "dev");
    s.cli(&["grant", "set", "js", "user:dev", "write"]).unwrap();
    let r = token(&s, "r", "js", false);
    let dev = As::User("dev", "dev-password");
    for (name, at) in [("hello", "hello"), ("@team/lib", "@team%2flib")] {
        let (st, out) = put_packument(&s, &format!("/js/{at}"), dev, name, "1.0.0");
        assert_eq!(st, 201, "{name}: {out}");
    }
    let c = reqwest::blocking::Client::new();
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
    let beta = "hello/dist-tags/beta";
    for (m, at, body, who, st) in [
        (M::PUT, beta, one, "anon", 401),
        (M::PUT, beta, one, "reader", 403),
        (M::PUT, beta, Some("\"7.7.7\""), "dev", 404),
        (M::PUT, beta, Some("1.0.0"), "dev", 400),
        (M::DELETE, "hello/dist-tags/never", None, "dev", 404),
        (M::DELETE, "hello/dist-tags/latest", None, "dev", 400),
        (M::PUT, beta, one, "dev", 200),
        (M::PUT, beta, one, "dev", 200),
        (M::PUT, "@team%2flib/dist-tags/next", one, "dev", 200),
        (M::DELETE, beta, None, "reader", 403),
        (M::DELETE, beta, None, "anon", 401),
        (M::DELETE, beta, None, "dev", 200),
    ] {
        let (got, text) = ask(&m, at, body, who);
        assert_eq!(got, st, "{m} {at} {who}: {text}");
    }
    let tags = |at: &str| -> Value {
        let r = c.get(s.url(&format!("/js/-/package/{at}/dist-tags")));
        r.send().unwrap().json().unwrap()
    };
    assert_eq!(tags("hello"), json!({"latest": "1.0.0"}));
    let lib = json!({"latest": "1.0.0", "next": "1.0.0"});
    assert_eq!(tags("@team%2flib"), lib);
    let pw = admin_password(&s);
    let admin = || As::User("admin", &pw);
    // The API's operation, for its words.
    let at = "/api/v1/repos/js/ops/dist-tag?apply=1";
    let tag = json!({"package": "hello", "tag": "rc", "version": "1.0.0"});
    let (st, out, _) = call(&s, M::POST, at, admin(), tag);
    assert_eq!(st, 200, "{out}");
    let (st, log, _) = call(&s, M::GET, "/api/v1/audit?limit=500", admin(), Value::Null);
    assert_eq!(st, 200, "{log}");
    // Newest first.
    let rows: Vec<[&str; 3]> = log["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["action"] == "change" || a["action"] == "dist-tag")
        .map(|a| ["actor", "target", "detail"].map(|k| a[k].as_str().unwrap()))
        .collect();
    let want = [
        ["admin", "js", "hello@rc -> 1.0.0"],
        ["dev", "js", "removed hello@beta"],
        ["dev", "js", "@team/lib@next -> 1.0.0"],
        ["dev", "js", "hello@beta -> 1.0.0"],
    ];
    assert_eq!(rows, want, "{log}");
}

/// Lane g: a publish the repository's checks hold for review is
/// answered 202 in npm's shape with why; npm takes it as published
/// (exit 0) though nothing is installable until a repository admin
/// releases it. A rejected one never is.
#[test]
fn npm_publish_held_for_review() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    crate::held::hold_uploads(&s, "js");
    let reg = s.url("/js/");
    let home = npm_home(s.dir.path(), "npmhome", &reg, Some(&tok));
    let src = s.dir.path().join("npmsrc");
    let (ok, out) = npm(
        &home,
        &npm_package(&src, "hello-pkg", "1.0.0"),
        &["publish"],
    );
    eprintln!("npm publish, held: ok {ok}: {out}");
    assert!(ok, "{out}");
    let install = ["install", "--no-audit", "--no-fund", "hello-pkg@1.0.0"];
    let app = fresh(&s, "app1");
    let (ok, out) = npm(&home, &app, &install);
    assert!(!ok, "installed before its release: {out}");
    let id = crate::held::held_id(&s, "js");
    s.cli(&["held", "release", "js", &id]).unwrap();
    let app = fresh(&s, "app2");
    succeeded(npm(&home, &app, &install));
    assert!(installed(&app, "hello-pkg").contains("1.0.0"));
    // Rejected: never there.
    succeeded(npm(
        &home,
        &npm_package(&src, "hello-pkg", "1.1.0"),
        &["publish"],
    ));
    let id = crate::held::held_id(&s, "js");
    s.cli(&["held", "reject", "js", &id, "-y"]).unwrap();
    let app = fresh(&s, "app3");
    let install = ["install", "--no-audit", "--no-fund", "hello-pkg@1.1.0"];
    assert!(!npm(&home, &app, &install).0);
    // The answer npm read.
    let (st, body) = put_packument(&s, "/js/hello-raw", As::Token(&tok), "hello-raw", "1.0.0");
    assert_eq!(st, 202, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .starts_with("held for review: q: q looked"),
        "{v}"
    );
}

/// A publish the repository's checks reject is forbidden (403) in the
/// checks' words, as a version there already is: npm prints them, for
/// a new package too, and puts it once (a 409 would have it read the
/// packument again, a 404 for a new package, and put it twice).
#[test]
fn npm_publish_rejected_by_checks_is_forbidden_in_their_words() {
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    assert_eq!(
        put_packument(&s, "/js/hello", As::Token(&tok), "hello", "1.0.0").0,
        201
    );
    let runs = s.dir.path().join("runs");
    let say = format!(
        "echo run >> {}; echo '{{\"result\":\"reject\",\"message\":\"r looked\"}}'",
        runs.display()
    );
    s.cli(&["hook", "create", "r", "--command", "/bin/sh", "-c", &say])
        .unwrap();
    s.cli(&["repo", "set", "js", "hooks_before=r"]).unwrap();
    let (st, body) = put_packument(&s, "/js/hello", As::Token(&tok), "hello", "1.1.0");
    assert_eq!(st, 403, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let said = v["error"].as_str().unwrap_or("");
    assert!(said.starts_with("rejected by the checks: "), "{v}");
    assert!(said.contains("r looked"), "{v}");
    if have("npm") {
        std::fs::remove_file(&runs).unwrap();
        let reg = s.url("/js/");
        let home = npm_home(s.dir.path(), "npmhome", &reg, Some(&tok));
        let src = s.dir.path().join("npmsrc");
        let (ok, out) = npm(&home, &npm_package(&src, "acme-new", "1.0.0"), &["publish"]);
        assert!(!ok, "{out}");
        assert!(out.contains("403") && out.contains("r looked"), "{out}");
        assert_eq!(std::fs::read_to_string(&runs).unwrap(), "run\n");
    }
    s.cli(&["repo", "set", "js", "hooks_before="]).unwrap();
    let (st, body) = put_packument(&s, "/js/hello", As::Token(&tok), "hello", "1.0.0");
    assert_eq!(st, 403, "{body}");
}

/// Two first publishes of a package checked at once: 2.0.0-beta.1
/// tagged beta, whose check waits, and 1.0.0 published meanwhile. The
/// beta's first version would be latest only where none is: latest
/// stays 1.0.0, and the beta's answer and version say beta alone.
#[test]
fn npm_first_publish_tagged_beta_leaves_a_latest_set_meanwhile() {
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    let d = s.dir.path().join("hook");
    std::fs::create_dir_all(&d).unwrap();
    let (beta, one) = (d.join("beta"), d.join("one"));
    // The beta's check waits for 1.0.0's to end, and a moment more.
    let script = format!(
        "input=$(cat); case \"$input\" in *beta*) : > {b}; n=0; \
         while [ ! -e {o} ] && [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done; sleep 1;; \
         *) : > {o};; esac; echo '{{\"result\":\"pass\"}}'",
        b = beta.display(),
        o = one.display()
    );
    s.cli(&["hook", "create", "w", "--command", "/bin/sh", "-c", &script])
        .unwrap();
    s.cli(&["repo", "set", "js", "hooks_before=w"]).unwrap();
    let put = |url: String, tok: String, version: &str, tag: &str| {
        let tgz = format!("hello {version}").into_bytes();
        let file = format!("hello-{version}.tgz");
        let doc = json!({
            "name": "hello",
            "versions": {version: {"name": "hello", "version": version}},
            "dist-tags": {tag: version},
            "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
        });
        let r = reqwest::blocking::Client::new()
            .put(url)
            .bearer_auth(tok)
            .json(&doc)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (url, t) = (s.url("/js/hello"), tok.clone());
    let first = std::thread::spawn(move || put(url, t, "2.0.0-beta.1", "beta"));
    let at = Instant::now();
    while !beta.exists() {
        assert!(at.elapsed() < Duration::from_secs(30), "the beta's check");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (st, body) = put(s.url("/js/hello"), tok.clone(), "1.0.0", "latest");
    assert_eq!(st, 201, "{body}");
    let (st, body) = first.join().unwrap();
    assert_eq!(st, 201, "{body}");
    let said: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(said["summary"], "publish hello@2.0.0-beta.1 (beta)");
    let r = reqwest::blocking::Client::new()
        .get(s.url("/js/hello"))
        .bearer_auth(&tok)
        .send()
        .unwrap();
    let doc: Value = r.json().unwrap();
    assert_eq!(
        doc["dist-tags"],
        json!({"latest": "1.0.0", "beta": "2.0.0-beta.1"}),
        "{doc}"
    );
    let vs = s.json(&["versions", "js"]);
    let said: Vec<&str> = vs
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["summary"].as_str())
        .collect();
    assert!(
        said.contains(&"publish hello@2.0.0-beta.1 (beta)"),
        "{said:?}"
    );
}

/// A first publish tagged beta held for review, released after a
/// release of the package took latest: its version says the tags it
/// has, beta alone. A lone first publish tagged beta is latest too, and
/// says so.
#[test]
fn npm_held_first_publish_tagged_beta_says_the_tags_it_has() {
    let s = Server::start();
    let tok = repo_token(&s, "js --format npm");
    let put = |name: &str, version: &str, tag: &str| {
        let tgz = format!("{name} {version}").into_bytes();
        let file = format!("{name}-{version}.tgz");
        let doc = json!({
            "name": name,
            "versions": {version: {"name": name, "version": version}},
            "dist-tags": {tag: version},
            "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
        });
        let r = reqwest::blocking::Client::new()
            .put(s.url(&format!("/js/{name}")))
            .bearer_auth(&tok)
            .json(&doc)
            .send()
            .unwrap();
        let st = r.status().as_u16();
        let v: Value = r.json().unwrap();
        (st, v)
    };
    let (st, v) = put("acme", "1.0.0-beta.1", "beta");
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["summary"], "publish acme@1.0.0-beta.1 (beta, latest)");

    crate::held::hold_uploads(&s, "js");
    let (st, v) = put("hello", "2.0.0-beta.1", "beta");
    assert_eq!(st, 202, "{v}");
    let beta = v["held"].to_string();
    let (st, v) = put("hello", "1.0.0", "latest");
    assert_eq!(st, 202, "{v}");
    let one = v["held"].to_string();
    for id in [one, beta] {
        s.cli(&["held", "release", "js", &id]).unwrap();
    }
    let vs = s.json(&["versions", "js"]);
    let said = vs[0]["summary"].as_str().unwrap_or_default();
    assert!(
        said.starts_with("publish hello@2.0.0-beta.1 (beta) (held change "),
        "{vs}"
    );
    let doc: Value = reqwest::blocking::Client::new()
        .get(s.url("/js/hello"))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(
        doc["dist-tags"],
        json!({"latest": "1.0.0", "beta": "2.0.0-beta.1"}),
        "{doc}"
    );
}
