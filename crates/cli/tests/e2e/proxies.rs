// SPDX-License-Identifier: AGPL-3.0-only

//! Proxies: refusals, upstreams hidden, documents marked used, and
//! upstreams that hang or answer late.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::common::*;

/// A proxy's write refusal does not show its upstream: every caller
/// who logged in and may read the proxy is told it is read only, with
/// the methods it takes, as a group's are (an npm proxy's in the JSON
/// npm reads a registry's reason from); an anonymous one is asked to log
/// in first. Callers who may not read it are refused as before, and
/// npm's own endpoints answer as a hosted registry's do (`npm audit`'s
/// 404 to an anonymous caller too).
#[test]
fn proxy_refusals_name_no_upstream() {
    let s = Server::start();
    let up = format!("http://127.0.0.1:{}/", dead_port());
    for (name, format, public) in [
        ("np", "npm", "true"),
        ("fp", "files", "true"),
        ("npriv", "npm", "false"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream={up}"),
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    }
    s.cli(&["repo", "create", "other", "-f", "npm"]).unwrap();
    let w = s
        .cli(&["token", "create", "pw", "--repos", "np,fp,npriv", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let o = s
        .cli(&["token", "create", "po", "--repos", "other", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let ask = |m: reqwest::Method, p: &str, t: Option<&str>| {
        let mut b = c.request(m, s.url(p)).body("{\"name\":\"hello\"}");
        if let Some(t) = t {
            b = b.bearer_auth(t);
        }
        let r = b.send().unwrap();
        let st = r.status().as_u16();
        let allow = r
            .headers()
            .get("allow")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        (st, r.text().unwrap(), allow)
    };
    for (m, p, t) in [
        (reqwest::Method::PUT, "/np/hello", Some(w.as_str())),
        (
            reqwest::Method::DELETE,
            "/np/hello/-rev/1-x",
            Some(w.as_str()),
        ),
        (reqwest::Method::POST, "/np/hello", Some(w.as_str())),
        (reqwest::Method::PUT, "/fp/a.txt", Some(w.as_str())),
        (reqwest::Method::PUT, "/npriv/hello", Some(w.as_str())),
    ] {
        let repo = p.split('/').nth(1).unwrap();
        let (st, body, allow) = ask(m.clone(), p, t);
        let words = format!("{repo} is a proxy: it is read only");
        let want = if repo == "fp" {
            format!("{words}\n")
        } else {
            json!({ "error": words }).to_string()
        };
        assert_eq!(
            (st, body.as_str(), allow.as_deref()),
            (405, want.as_str(), Some("GET, HEAD")),
            "{m} {p} {t:?}"
        );
    }
    // An anonymous caller is asked to log in, at a public proxy too.
    let npm_401 = r#"{"error":"authentication required"}"#;
    for (m, p, want) in [
        (reqwest::Method::PUT, "/np/hello", npm_401),
        (reqwest::Method::POST, "/np/hello", npm_401),
        (reqwest::Method::PUT, "/fp/a.txt", "Unauthorized"),
        (reqwest::Method::PUT, "/npriv/hello", npm_401),
    ] {
        let (st, body, allow) = ask(m.clone(), p, None);
        assert_eq!((st, body.as_str(), allow), (401, want, None), "{m} {p}");
    }
    // Who may not read the proxy is refused before it says anything.
    let (st, _, _) = ask(reqwest::Method::PUT, "/npriv/hello", Some(&o));
    assert_eq!(st, 404);
    let audit = "/np/-/npm/v1/security/audits/quick";
    for t in [None, Some(w.as_str())] {
        let (st, body, _) = ask(reqwest::Method::POST, audit, t);
        assert_eq!(
            (st, body.as_str()),
            (404, r#"{"error":"Not found"}"#),
            "{t:?}"
        );
    }
}

/// A proxy's 502 is one text, the same to every caller, which names no
/// upstream, whatever failed (its upstream not there, a document it
/// sent that could not be read): `<proxy>: its upstream could not be
/// asked`, and a HEAD has its length. An OCI proxy's blob error says it
/// in the registry's JSON, as `the proxy's upstream could not be
/// asked`, its code and status as before. The note at a proxy's
/// address names no upstream either. What failed, and where, is the
/// server log's.
#[test]
fn proxy_502s_and_note_upstream_hidden() {
    use reqwest::Method;
    let s = Server::start();
    let port = dead_port();
    let dead = format!("http://127.0.0.1:{port}");
    let live = stub_upstream_on(0, vec![("/npm/bad".into(), b"not json".to_vec())]);
    let live = format!("http://127.0.0.1:{live}");
    for (name, format, up) in [
        ("np", "npm", format!("{dead}/npm/")),
        ("nbad", "npm", format!("{live}/npm/")),
        ("pp", "pypi", format!("{dead}/simple/")),
        ("mp", "maven", format!("{dead}/maven2")),
        ("fp", "files", format!("{dead}/files/")),
        ("op", "oci", dead.clone()),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream={up}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::new();
    let ask = |m: Method, p: &str| {
        let r = c.request(m, s.url(p)).send().unwrap();
        let st = r.status().as_u16();
        let len = r
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        (st, len, r.text().unwrap())
    };
    for p in [
        "/np/hello",
        "/nbad/bad",
        "/pp/simple/hello/",
        "/mp/org/acme/hello/1.0.0/hello-1.0.0.jar",
        "/fp/a.txt",
        "/fp/dir/",
    ] {
        let repo = p.split('/').nth(1).unwrap();
        let want = format!("{repo}: its upstream could not be asked\n");
        let (st, _, body) = ask(Method::GET, p);
        assert_eq!((st, body.as_str()), (502, want.as_str()), "GET {p}");
        let (st, len, body) = ask(Method::HEAD, p);
        assert_eq!(
            (st, len, body.as_str()),
            (502, Some(want.len().to_string()), ""),
            "HEAD {p}"
        );
    }
    let blob = format!("/v2/op/hello/blobs/sha256:{}", "0".repeat(64));
    let (st, _, body) = ask(Method::GET, &blob);
    assert_eq!(st, 502, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["errors"][0]["code"], "BLOB_UNKNOWN", "{body}");
    assert_eq!(
        v["errors"][0]["message"], "the proxy's upstream could not be asked",
        "{body}"
    );
    for repo in ["np", "pp", "mp"] {
        let (st, _, body) = ask(Method::GET, &format!("/{repo}/"));
        assert_eq!(
            (st, body),
            (
                200,
                format!(
                    "{repo}: a proxy: what is not here yet is fetched from its upstream when \
                     first asked for, then kept.\n\nIts cache is listed in pkgpod's console.\n"
                )
            ),
            "{repo}"
        );
    }
}

/// Where a proxy or a mirror fetches from, a proxy's upstream or a
/// mirror's source, is shown only to those who may write it: on the
/// host index a proxy's row says "proxy of <upstream>" to them and
/// "proxy" to the others; the API's repository leaves the setting out
/// of its settings for the others, and says so in `hidden`; the
/// console's repository page, How to use, Settings and Sync tabs name
/// it to them alone. A writer who is not an admin sees it, as an admin
/// does.
#[test]
fn upstream_hidden_from_callers_below_write() {
    let s = Server::start();
    let (up_port, src_port) = (dead_port(), dead_port());
    let up = format!("http://127.0.0.1:{up_port}/npm/");
    let src = format!("http://127.0.0.1:{src_port}/files/");
    s.cli(&[
        "repo",
        "create",
        "np",
        "-f",
        "npm",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={up}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "fm",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        &format!("source={src}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    for u in ["rd", "wr"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    for r in ["np", "fm"] {
        s.cli(&["grant", "set", r, "user:rd", "read"]).unwrap();
        s.cli(&["grant", "set", r, "user:wr", "write"]).unwrap();
    }
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let pw = pw.trim().to_string();
    // The addresses as any page has them, escaped or not.
    let (up_at, src_at) = (
        format!("127.0.0.1:{up_port}"),
        format!("127.0.0.1:{src_port}"),
    );
    let c = reqwest::blocking::Client::new();
    let who: [(&str, Option<(&str, &str)>); 4] = [
        ("anonymous", None),
        ("rd", Some(("rd", "rd-password"))),
        ("wr", Some(("wr", "wr-password"))),
        ("admin", Some(("admin", pw.as_str()))),
    ];
    for (name, auth) in who {
        let sees = matches!(name, "wr" | "admin");
        let ask = |url: String| {
            let mut r = c.get(url);
            if let Some((u, p)) = auth {
                r = r.basic_auth(u, Some(p));
            }
            let r = r.send().unwrap();
            let st = r.status().as_u16();
            let body = r.text().unwrap();
            assert_eq!(st, 200, "{name}: {body}");
            body
        };
        let index = ask(s.url("/"));
        assert_eq!(
            index.contains(&format!("proxy of {up}")),
            sees,
            "{name}: {index}"
        );
        assert_eq!(index.contains(&up_at), sees, "{name}: {index}");
        assert!(!index.contains(&src_at), "{name}: {index}");
        let np: Value = serde_json::from_str(&ask(format!("{}/api/v1/repos/np", s.api))).unwrap();
        let fm: Value = serde_json::from_str(&ask(format!("{}/api/v1/repos/fm", s.api))).unwrap();
        let all = ask(format!("{}/api/v1/repos", s.api));
        if sees {
            assert_eq!(np["settings"]["upstream"], json!(up), "{name}: {np}");
            assert_eq!(np["hidden"], json!({"upstream": false}), "{name}: {np}");
            assert_eq!(fm["settings"]["source"], json!(src), "{name}: {fm}");
            assert_eq!(fm["hidden"], json!({"source": false}), "{name}: {fm}");
        } else {
            assert_eq!(np["settings"].get("upstream"), None, "{name}: {np}");
            assert_eq!(np["hidden"], json!({"upstream": true}), "{name}: {np}");
            assert_eq!(fm["settings"].get("source"), None, "{name}: {fm}");
            assert_eq!(fm["hidden"], json!({"source": true}), "{name}: {fm}");
        }
        assert_eq!(all.contains(&up_at), sees, "{name}: {all}");
        assert_eq!(all.contains(&src_at), sees, "{name}: {all}");
        // The console, as each user (anonymous callers have none).
        let Some((user, password)) = auth else {
            continue;
        };
        let (cc, sid, _) = console_login(&s, user, password);
        let page = |p: &str| {
            let r = cc
                .get(format!("{}{p}", s.api))
                .header("cookie", format!("pkgpod_session={sid}"))
                .send()
                .unwrap();
            assert_eq!(r.status().as_u16(), 200, "{name} {p}");
            r.text().unwrap()
        };
        for (p, at) in [
            ("/r/np", &up_at),
            ("/r/np/use", &up_at),
            ("/r/np/settings", &up_at),
            ("/r/fm", &src_at),
            ("/r/fm/actions", &src_at),
            ("/r/fm/settings", &src_at),
        ] {
            let body = page(p);
            assert_eq!(body.contains(at.as_str()), sees, "{name} {p}: {body}");
        }
        if !sees {
            let usage = page("/r/fm/use");
            assert!(!usage.contains(&src_at), "{name}: {usage}");
            let usage = page("/r/np/use");
            assert!(
                usage.contains("A proxy: what is not here yet is fetched from its upstream"),
                "{name}: {usage}"
            );
        }
    }
}

/// What a proxy serves of the documents it keeps is marked used when it
/// is read, as a file it keeps is: an npm packument, a package's
/// dist-tags (read from its packument's row) and a pypi project page,
/// so the cache's last use (the console's, and the order in which the
/// least used are evicted) sees them read.
#[test]
fn proxy_documents_read_are_marked_used() {
    let s = Server::start();
    let packument = |name: &str| {
        json!({
            "name": name,
            "versions": {"1.0.0": {"name": name, "version": "1.0.0"}},
            "dist-tags": {"latest": "1.0.0"},
        })
        .to_string()
        .into_bytes()
    };
    let port = stub_upstream_on(
        0,
        vec![
            ("/hello".into(), packument("hello")),
            ("/tagged".into(), packument("tagged")),
            (
                "/simple/hello/".into(),
                pypi_doc("hello", "hello-1.0.0.tar.gz"),
            ),
        ],
    );
    for (name, format, upstream) in [
        ("np", "npm", format!("http://127.0.0.1:{port}/")),
        ("pp", "pypi", format!("http://127.0.0.1:{port}/simple/")),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream={upstream}"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    // A row's (fetched, used), as the cache lists it (the marks of use
    // are written then).
    let row = |repo: &str, path: &str| {
        let v = s.json(&["cache", repo]);
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == path)
            .map(|r| (r["fetched"].as_i64().unwrap(), r["used"].as_i64().unwrap()))
            .unwrap_or_else(|| panic!("{repo} {path}: {v}"))
    };
    let ok = |p: &str| {
        let r = reqwest::blocking::get(s.url(p)).unwrap();
        assert_eq!(r.status().as_u16(), 200, "{p}");
    };
    for (repo, fetch, read, path) in [
        ("np", "/np/hello", "/np/hello", "hello"),
        (
            "np",
            "/np/tagged",
            "/np/-/package/tagged/dist-tags",
            "tagged",
        ),
        (
            "pp",
            "/pp/simple/hello/",
            "/pp/simple/hello/",
            "simple/hello/",
        ),
    ] {
        ok(fetch);
        let (fetched, used) = row(repo, path);
        // Read in a later second than its last use, from the cache.
        while pkgpod_base_now() <= used {
            std::thread::sleep(Duration::from_millis(50));
        }
        ok(read);
        // Marked once the answer is sent: soon after.
        let t = Instant::now();
        let mut now = row(repo, path);
        while now.1 == used && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(100));
            now = row(repo, path);
        }
        assert_eq!(now.0, fetched, "{read}: {path} fetched again");
        assert!(
            now.1 > used,
            "{read}: {path} not marked used: used {} as before the read",
            now.1
        );
    }
}

/// A proxy's 304 (to an If-None-Match of its ETag) says no Content-Type,
/// as RFC 9110 has it: a 304 carries what a cache revalidates with, the
/// ETag and Cache-Control, and no body's headers; the type the proxy
/// keeps is on its 200 alone. A group relays its proxy member's 304 as
/// the member says it, adding none. By GET and HEAD, through the common
/// path (a cargo proxy's index file) and a files proxy's.
#[test]
fn proxy_and_group_304s_carry_no_content_type() {
    let s = Server::start();
    let (port, _, _) = stub_upstream_held(vec![
        (
            "/he/ll/hello".into(),
            "text/plain",
            b"{\"name\":\"hello\",\"vers\":\"1.0.0\"}\n".to_vec(),
        ),
        ("/a.txt".into(), "text/x-hello", b"hello\n".to_vec()),
    ]);
    let up = format!("upstream=http://127.0.0.1:{port}/");
    for (name, format, kind, setting) in [
        ("cp", "cargo", "proxy", up.as_str()),
        ("fp", "files", "proxy", up.as_str()),
        ("cg", "cargo", "group", "members=cp"),
        ("fg", "files", "group", "members=fp"),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            kind,
            "-s",
            setting,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::new();
    for (path, ct) in [
        ("/cp/index/he/ll/hello", "text/plain"),
        ("/cg/index/he/ll/hello", "text/plain"),
        ("/fp/a.txt", "text/x-hello"),
        ("/fg/a.txt", "text/x-hello"),
    ] {
        // Its ETag, once kept (a files proxy's first answer, streamed
        // as it arrives, has none, and is kept once read whole).
        let mut etag = None;
        for _ in 0..2 {
            let r = c.get(s.url(path)).send().unwrap();
            assert_eq!(r.status().as_u16(), 200, "{path}");
            let got = r.headers().get("content-type").map(|v| v.to_str().unwrap());
            assert_eq!(got, Some(ct), "{path}: the 200's type");
            etag = r.headers().get("etag").cloned();
            assert!(!r.bytes().unwrap().is_empty(), "{path}: no body");
            if etag.is_some() {
                break;
            }
        }
        let etag = etag.unwrap_or_else(|| panic!("{path}: no ETag"));
        for head in [false, true] {
            let b = if head {
                c.head(s.url(path))
            } else {
                c.get(s.url(path))
            };
            let r = b.header("if-none-match", etag.clone()).send().unwrap();
            assert_eq!(r.status().as_u16(), 304, "{path} head {head}");
            let h = r.headers();
            assert_eq!(
                h.get("content-type"),
                None,
                "{path} head {head}: a 304 with a type"
            );
            assert_eq!(
                (
                    h.get("etag"),
                    h.get("cache-control").map(|v| v.to_str().unwrap())
                ),
                (Some(&etag), Some("no-cache")),
                "{path} head {head}"
            );
        }
    }
}

/// While the upstream does not answer, a proxy serves the metadata it
/// keeps after a short wait, and for a while then without asking.
#[test]
fn proxy_serves_kept_metadata_soon_while_its_upstream_hangs() {
    use std::io::{BufRead, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let hang = Arc::new(AtomicBool::new(false));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let doc = pypi_doc("slow-pkg", "slow_pkg-1.0.tar.gz");
    let h = hang.clone();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (h, doc) = (h.clone(), doc.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).is_err() || line.trim().is_empty() {
                        break;
                    }
                }
                if h.load(Ordering::Relaxed) {
                    // Connected, never answered.
                    std::thread::sleep(Duration::from_secs(300));
                    return;
                }
                let _ = c.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        doc.len()
                    )
                    .as_bytes(),
                );
                let _ = c.write_all(&doc);
            });
        }
    });
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "sp",
        "-f",
        "pypi",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/simple/"),
        "-s",
        "metadata_minutes=0",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap();
    let get = || {
        let t = Instant::now();
        let r = c.get(s.url("/sp/simple/slow-pkg/")).send().unwrap();
        let st = r.status().as_u16();
        let body = r.text().unwrap();
        assert!(body.contains("slow_pkg-1.0.tar.gz"), "{body}");
        (st, t.elapsed())
    };
    assert_eq!(get().0, 200);
    hang.store(true, Ordering::Relaxed);
    let (st, took) = get();
    assert_eq!(st, 200);
    assert!(took < Duration::from_secs(20), "{took:?}");
    let (st, took) = get();
    assert_eq!(st, 200);
    assert!(took < Duration::from_secs(3), "asked again: {took:?}");
}

/// [`proxy_serves_kept_metadata_soon_while_its_upstream_hangs`] for a
/// file server's kept file and for what an image proxy keeps of a tag:
/// neither waits for the upstream long.
#[test]
fn proxies_serve_kept_files_and_tags_soon_while_their_upstream_hangs() {
    use std::sync::atomic::Ordering;
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": format!("sha256:{}", "0".repeat(64)), "size": 2},
        "layers": [],
    })
    .to_string();
    let (port, log, held) = stub_upstream_held(vec![
        ("/f.txt".into(), "text/plain", b"hello".to_vec()),
        (
            "/v2/x/app/manifests/1.0".into(),
            "application/vnd.oci.image.manifest.v1+json",
            manifest.clone().into_bytes(),
        ),
    ]);
    let s = Server::start();
    for (name, format, upstream) in [
        ("fprox", "files", format!("http://127.0.0.1:{port}/")),
        ("oprox", "oci", format!("http://127.0.0.1:{port}/x")),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream={upstream}"),
            "-s",
            "metadata_minutes=0",
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(90))
        .build()
        .unwrap();
    for (path, want) in [
        ("/fprox/f.txt", "hello"),
        ("/v2/oprox/app/manifests/1.0", manifest.as_str()),
    ] {
        held.store(false, Ordering::Relaxed);
        let get = || {
            let t = Instant::now();
            let r = c.get(s.url(path)).send().unwrap();
            let st = r.status().as_u16();
            assert_eq!(r.text().unwrap(), want, "{path}");
            (st, t.elapsed())
        };
        assert_eq!(get().0, 200, "{path}");
        held.store(true, Ordering::Relaxed);
        let (st, took) = get();
        assert_eq!(st, 200, "{path}");
        assert!(took < Duration::from_secs(20), "{path}: {took:?}");
        let asked = log.lock().unwrap().len();
        let (st, took) = get();
        assert_eq!(st, 200, "{path}");
        assert!(took < Duration::from_secs(3), "{path}: {took:?}");
        assert_eq!(log.lock().unwrap().len(), asked, "{path}: asked again");
    }
}

/// A stand-in upstream that answers each path with its content type and
/// body as they are now (and 404), with the body's SHA-256 as its ETag
/// (304 when asked with it), each after the delay set (milliseconds).
#[allow(clippy::type_complexity)]
fn stub_upstream_slow(
    files: Vec<(String, &'static str, Vec<u8>)>,
) -> (
    u16,
    std::sync::Arc<std::sync::Mutex<Vec<(String, &'static str, Vec<u8>)>>>,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
) {
    use std::io::{BufRead, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let files = Arc::new(Mutex::new(files));
    let delay = Arc::new(AtomicU64::new(0));
    let (files2, delay2) = (files.clone(), delay.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (files, delay) = (files2.clone(), delay2.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    return;
                }
                let mut inm = String::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("if-none-match")
                    {
                        inm = v.trim().to_string();
                    }
                }
                std::thread::sleep(Duration::from_millis(delay.load(Ordering::Relaxed)));
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let found = files
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(p, _, _)| *p == path)
                    .map(|(_, ct, b)| (*ct, b.clone()));
                let (head, body) = match found {
                    Some((ct, b)) => {
                        let tag = format!("\"{}\"", pkgpod_deb::hash::hash_bytes(&b).sha256);
                        if inm == tag {
                            (format!("304 Not Modified\r\nETag: {tag}"), Vec::new())
                        } else {
                            (format!("200 OK\r\nETag: {tag}\r\nContent-Type: {ct}"), b)
                        }
                    }
                    None => ("404 Not Found".to_string(), Vec::new()),
                };
                let _ = c.write_all(
                    format!(
                        "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                );
                let _ = c.write_all(&body);
            });
        }
    });
    (port, files, delay)
}

/// An upstream slower to answer than a proxy waits for what it keeps:
/// the kept copy is served meanwhile, and what the upstream sends late
/// is kept all the same, for metadata, for a file server's file and for
/// what an image proxy keeps of a tag.
#[test]
fn proxies_keep_what_a_slow_upstream_sends_late() {
    use std::sync::atomic::Ordering;
    let manifest = |config: char| {
        json!({
            "schemaVersion": 2,
            "mediaType": OCI_M,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "digest": format!("sha256:{}", config.to_string().repeat(64)), "size": 2},
            "layers": [],
        })
        .to_string()
    };
    let (tag, list) = ("/v2/x/app/manifests/1.0", "/example.com/m/@v/list");
    let (port, files, delay) = stub_upstream_slow(vec![
        (list.into(), "text/plain", b"v1.0.0\n".to_vec()),
        ("/f.txt".into(), "text/plain", b"OLD".to_vec()),
        (tag.into(), OCI_M, manifest('0').into_bytes()),
    ]);
    let s = Server::start();
    for (name, format, upstream) in [
        ("gprox", "go", format!("http://127.0.0.1:{port}/")),
        ("fprox", "files", format!("http://127.0.0.1:{port}/")),
        ("oprox", "oci", format!("http://127.0.0.1:{port}/x")),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream={upstream}"),
            "-s",
            "metadata_minutes=0",
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(90))
        .build()
        .unwrap();
    for (path, up, old, new) in [
        (
            "/gprox/example.com/m/@v/list",
            list,
            "v1.0.0\n".to_string(),
            "v1.0.0\nv1.1.0\n".to_string(),
        ),
        (
            "/fprox/f.txt",
            "/f.txt",
            "OLD".to_string(),
            "NEW".to_string(),
        ),
        (
            "/v2/oprox/app/manifests/1.0",
            tag,
            manifest('0'),
            manifest('1'),
        ),
    ] {
        delay.store(0, Ordering::Relaxed);
        let get = || {
            let t = Instant::now();
            let body = c.get(s.url(path)).send().unwrap().text().unwrap();
            (body, t.elapsed())
        };
        assert_eq!(get().0, old, "{path}");
        for f in files.lock().unwrap().iter_mut().filter(|f| f.0 == up) {
            f.2 = new.clone().into_bytes();
        }
        delay.store(8000, Ordering::Relaxed);
        let (body, took) = get();
        assert_eq!(body, old, "{path}: before the upstream answered");
        assert!(took < Duration::from_secs(8), "{path}: {took:?}");
        let t = Instant::now();
        loop {
            let (body, took) = get();
            if body == new {
                break;
            }
            assert_eq!(body, old, "{path}");
            assert!(took < Duration::from_secs(8), "{path}: {took:?}");
            assert!(
                t.elapsed() < Duration::from_secs(30),
                "{path}: what the upstream sent late was not kept"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// A fetch from a proxy's old upstream that ends after the upstream was
/// changed reaches its client, but is not kept: the next request asks
/// the new upstream.
#[test]
fn proxies_keep_nothing_their_old_upstream_sends_late() {
    use std::sync::atomic::Ordering;
    let zip = "/example.com/m/@v/v1.0.0.zip";
    let (old, old_log, held) = stub_upstream_held(vec![
        (zip.into(), "application/zip", b"OLD".to_vec()),
        ("/f.txt".into(), "text/plain", b"OLD".to_vec()),
    ]);
    let (new, new_log) = stub_upstream_log(
        0,
        vec![
            (zip.into(), b"NEW".to_vec()),
            ("/f.txt".into(), b"NEW".to_vec()),
        ],
    );
    let s = Server::start();
    for (name, format, path) in [("gp", "go", zip), ("fp", "files", "/f.txt")] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            format,
            "-k",
            "proxy",
            "-s",
            &format!("upstream=http://127.0.0.1:{old}/"),
            "-s",
            "visibility=public",
        ])
        .unwrap();
        held.store(true, Ordering::Relaxed);
        let url = s.url(&format!("/{name}{path}"));
        let first =
            std::thread::spawn(move || reqwest::blocking::get(url).unwrap().text().unwrap());
        let t = Instant::now();
        while !old_log.lock().unwrap().iter().any(|p| p == path) {
            assert!(t.elapsed() < Duration::from_secs(20), "{name}: not asked");
            std::thread::sleep(Duration::from_millis(20));
        }
        s.cli(&[
            "repo",
            "set",
            name,
            &format!("upstream=http://127.0.0.1:{new}/"),
        ])
        .unwrap();
        held.store(false, Ordering::Relaxed);
        assert_eq!(first.join().unwrap(), "OLD", "{name}");
        let (st, body) = get(&s.url(&format!("/{name}{path}")), None);
        assert_eq!((st, body.as_str()), (200, "NEW"), "{name}");
        assert!(
            new_log.lock().unwrap().iter().any(|p| p == path),
            "{name}: the new upstream was not asked"
        );
    }
}

/// A stand-in upstream that answers each path with its content type and
/// body (and 404), noting the path first; while `held` is set, a
/// request is answered only once it is cleared (connected, not
/// answered: an upstream slow to answer, or that hangs).
fn stub_upstream_held(
    files: Vec<(String, &'static str, Vec<u8>)>,
) -> (
    u16,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    use std::io::{BufRead, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let held = Arc::new(AtomicBool::new(false));
    let (log2, held2, files) = (log.clone(), held.clone(), Arc::new(files));
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (log, held, files) = (log2.clone(), held2.clone(), files.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    return;
                }
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push(path.clone());
                let t = Instant::now();
                while held.load(Ordering::Relaxed) && t.elapsed() < Duration::from_secs(300) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let (st, ct, body) = match files.iter().find(|(p, _, _)| *p == path) {
                    Some((_, ct, b)) => ("200 OK", *ct, b.clone()),
                    None => ("404 Not Found", "text/plain", Vec::new()),
                };
                let _ = c.write_all(
                    format!(
                        "HTTP/1.1 {st}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                );
                let _ = c.write_all(&body);
            });
        }
    });
    (port, log, held)
}
