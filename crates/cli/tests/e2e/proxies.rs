// SPDX-License-Identifier: AGPL-3.0-only

//! Proxies: refusals, upstreams hidden, documents marked used, and
//! upstreams that hang or answer late. A proxy's write refusals are
//! rights::write_to_a_proxy_or_group_asks_to_log_in_then_says_it_is_read_only.

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// Makes proxy `name` of `format` for `upstream`, public, with `more`
/// (other settings, each after `-s`).
fn proxy(s: &Server, name: &str, format: &str, upstream: &str, more: &str) {
    let line = format!("repo create {name} --format {format} -k proxy -s upstream={upstream}");
    cli_ok(s, &format!("{line} -s visibility=public {more}"));
}

/// A stand-in upstream: it answers each path with its content type
/// (none if empty) and body as they are now (and 404), noting the path
/// first. While `held` is set, a request is answered only once it is
/// cleared (connected, not answered: an upstream slow to answer, or
/// that hangs); each waits `delay` milliseconds besides. With ETags, a
/// body's SHA-256 is its ETag, and an If-None-Match of it is answered
/// 304.
struct Upstream {
    port: u16,
    files: Arc<Mutex<Vec<Served>>>,
    log: Arc<Mutex<Vec<String>>>,
    held: Arc<AtomicBool>,
    delay: Arc<AtomicU64>,
}

/// A path an [`Upstream`] answers, its content type and body.
type Served = (String, &'static str, Vec<u8>);

fn upstream(files: &[(&str, &'static str, &[u8])], etags: bool) -> Upstream {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let files = files
        .iter()
        .map(|(p, ct, b)| (p.to_string(), *ct, b.to_vec()));
    let up = Upstream {
        port: l.local_addr().unwrap().port(),
        files: Arc::new(Mutex::new(files.collect())),
        log: Default::default(),
        held: Default::default(),
        delay: Default::default(),
    };
    let (files, log) = (up.files.clone(), up.log.clone());
    let (held, delay) = (up.held.clone(), up.delay.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (files, log) = (files.clone(), log.clone());
            let (held, delay) = (held.clone(), delay.clone());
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
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push(path.clone());
                let t = Instant::now();
                while held.load(Ordering::Relaxed) && t.elapsed() < Duration::from_secs(300) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                std::thread::sleep(Duration::from_millis(delay.load(Ordering::Relaxed)));
                let found = files.lock().unwrap().iter().find(|f| f.0 == path).cloned();
                let tag = |b: &[u8]| format!("\"{}\"", pkgpod_deb::hash::hash_bytes(b).sha256);
                let (head, body) = match found {
                    None => ("404 Not Found".to_string(), Vec::new()),
                    Some((_, _, b)) if etags && inm == tag(&b) => {
                        (format!("304 Not Modified\r\nETag: {inm}"), Vec::new())
                    }
                    Some((_, ct, b)) => {
                        let mut head = "200 OK".to_string();
                        if etags {
                            head.push_str(&format!("\r\nETag: {}", tag(&b)));
                        }
                        if !ct.is_empty() {
                            head.push_str(&format!("\r\nContent-Type: {ct}"));
                        }
                        (head, b)
                    }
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
    up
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
    let s = Server::start();
    let dead = format!("http://127.0.0.1:{}", dead_port());
    let live = stub_upstream_on(vec![("/npm/bad".into(), b"not json".to_vec())]);
    proxy(&s, "np", "npm", &format!("{dead}/npm/"), "");
    proxy(
        &s,
        "nbad",
        "npm",
        &format!("http://127.0.0.1:{live}/npm/"),
        "",
    );
    proxy(&s, "pp", "pypi", &format!("{dead}/simple/"), "");
    proxy(&s, "mp", "maven", &format!("{dead}/maven2"), "");
    proxy(&s, "fp", "files", &format!("{dead}/files/"), "");
    proxy(&s, "op", "oci", &dead, "");
    let ask = |m: Method, p: &str| send_as(m, &s.url(p), Who::Anon, "");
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
        let r = ask(Method::GET, p);
        assert_eq!((r.status, r.body.as_str()), (502, want.as_str()), "GET {p}");
        let r = ask(Method::HEAD, p);
        let got = (r.status, r.h("content-length"), r.body.as_str());
        assert_eq!(got, (502, Some(want.len().to_string()), ""), "HEAD {p}");
    }
    let r = ask(
        Method::GET,
        &format!("/v2/op/hello/blobs/sha256:{}", "0".repeat(64)),
    );
    assert_eq!(r.status, 502, "{}", r.body);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    let e = &v["errors"][0];
    let said = (&e["code"], &e["message"]);
    let want = (
        &json!("BLOB_UNKNOWN"),
        &json!("the proxy's upstream could not be asked"),
    );
    assert_eq!(said, want, "{v}");
    for repo in ["np", "pp", "mp"] {
        let r = ask(Method::GET, &format!("/{repo}/"));
        let note = format!(
            "{repo}: a proxy: what is not here yet is fetched from its upstream when \
             first asked for, then kept.\n\nIts cache is listed in pkgpod's console.\n"
        );
        assert_eq!((r.status, r.body), (200, note), "{repo}");
    }
}

/// Where a proxy or a mirror fetches from, a proxy's upstream or a
/// mirror's source, is shown only to those who may write it: on the
/// host index a proxy's row says "proxy of <upstream>" to them and
/// "proxy" to the others, and a mirror's row of the mirrors' table its
/// source to them and its host name alone to the others; the API's repository leaves the setting out
/// of its settings for the others, and says so in `hidden`; the
/// console's repository page, How to install, Settings and Sync tabs name
/// it to them alone. A writer who is not an admin sees it, as an admin
/// does.
#[test]
fn upstream_hidden_from_callers_below_write() {
    let s = Server::start();
    let (up_port, src_port) = (dead_port(), dead_port());
    let up = format!("http://127.0.0.1:{up_port}/npm/");
    let src = format!("http://127.0.0.1:{src_port}/files/");
    proxy(&s, "np", "npm", &up, "");
    let mirror = format!("repo create fm --format files -k mirror -s source={src}");
    cli_ok(&s, &format!("{mirror} -s visibility=public"));
    add_users(&s, &["rd", "wr"]);
    cli_each(
        &s,
        "grant set np user:rd read
         grant set np user:wr write
         grant set fm user:rd read
         grant set fm user:wr write",
    );
    let pw = admin_password(&s);
    // The addresses as any page has them, escaped or not.
    let (up_at, src_at) = (
        format!("127.0.0.1:{up_port}"),
        format!("127.0.0.1:{src_port}"),
    );
    for (name, who) in [
        ("anonymous", Who::Anon),
        ("rd", Who::User("rd")),
        ("wr", Who::User("wr")),
        ("admin", Who::Pw("admin", &pw)),
    ] {
        let sees = matches!(name, "wr" | "admin");
        let ask = |url: String| {
            let r = send_as(Method::GET, &url, who, "");
            assert_eq!(r.status, 200, "{name}: {}", r.body);
            r.body
        };
        let index = ask(s.url("/"));
        let named = index.contains(&format!("proxy of {up}"));
        assert_eq!(named, sees, "{name}: {index}");
        assert_eq!(index.contains(&up_at), sees, "{name}: {index}");
        assert_eq!(index.contains(&src_at), sees, "{name}: {index}");
        let repo = |r: &str| -> Value {
            serde_json::from_str(&ask(format!("{}/api/v1/repos/{r}", s.api))).unwrap()
        };
        let (np, fm) = (repo("np"), repo("fm"));
        let (up, src) = (json!(up), json!(src));
        assert_eq!(
            np["settings"].get("upstream"),
            sees.then_some(&up),
            "{name}: {np}"
        );
        assert_eq!(np["hidden"], json!({"upstream": !sees}), "{name}: {np}");
        assert_eq!(
            fm["settings"].get("source"),
            sees.then_some(&src),
            "{name}: {fm}"
        );
        assert_eq!(fm["hidden"], json!({"source": !sees}), "{name}: {fm}");
        let all = ask(format!("{}/api/v1/repos", s.api));
        assert_eq!(all.contains(&up_at), sees, "{name}: {all}");
        assert_eq!(all.contains(&src_at), sees, "{name}: {all}");
        // The console, as each user (anonymous callers have none).
        let password = match who {
            Who::User(u) => format!("{u}-password"),
            Who::Pw(_, p) => p.to_string(),
            _ => continue,
        };
        let con = ConsoleUser::login(&s, name, &password);
        for (p, at) in [
            ("/r/np", &up_at),
            ("/r/np/use", &up_at),
            ("/r/np/settings", &up_at),
            ("/r/fm", &src_at),
            ("/r/fm/actions", &src_at),
            ("/r/fm/settings", &src_at),
        ] {
            let body = con.page(p);
            assert_eq!(body.contains(at.as_str()), sees, "{name} {p}: {body}");
        }
        if !sees {
            let usage = con.page("/r/fm/use");
            assert!(!usage.contains(&src_at), "{name}: {usage}");
            let usage = con.page("/r/np/use");
            let note = "A proxy: what is not here yet is fetched from its upstream";
            assert!(usage.contains(note), "{name}: {usage}");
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
    let port = stub_upstream_on(vec![
        ("/hello".into(), packument("hello")),
        ("/tagged".into(), packument("tagged")),
        (
            "/simple/hello/".into(),
            pypi_doc("hello", "hello-1.0.0.tar.gz"),
        ),
    ]);
    proxy(&s, "np", "npm", &format!("http://127.0.0.1:{port}/"), "");
    proxy(
        &s,
        "pp",
        "pypi",
        &format!("http://127.0.0.1:{port}/simple/"),
        "",
    );
    // A row's (fetched, used), as the cache lists it (the marks of use
    // are written then).
    let row = |repo: &str, path: &str| {
        let v = s.json(&["cache", "list", repo]);
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == path)
            .map(|r| (r["fetched"].as_i64().unwrap(), r["used"].as_i64().unwrap()))
            .unwrap_or_else(|| panic!("{repo} {path}: {v}"))
    };
    let ok = |p: &str| {
        let st = send_as(Method::GET, &s.url(p), Who::Anon, "").status;
        assert_eq!(st, 200, "{p}");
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
        let marked = now.1 > used;
        assert!(
            marked,
            "{read}: {path} not marked used: used {} as before",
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
    let index = b"{\"name\":\"hello\",\"vers\":\"1.0.0\"}\n";
    let up = upstream(
        &[
            ("/he/ll/hello", "text/plain", index),
            ("/a.txt", "text/x-hello", b"hello\n"),
        ],
        false,
    );
    let at = format!("http://127.0.0.1:{}/", up.port);
    proxy(&s, "cp", "cargo", &at, "");
    proxy(&s, "fp", "files", &at, "");
    cli_each(
        &s,
        "repo create cg --format cargo -k group -s members=cp -s visibility=public
         repo create fg --format files -k group -s members=fp -s visibility=public",
    );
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
            let r = send_as(Method::GET, &s.url(path), Who::Anon, "");
            assert_eq!(r.status, 200, "{path}");
            let got = r.h("content-type");
            assert_eq!(got.as_deref(), Some(ct), "{path}: the 200's type");
            assert!(!r.body.is_empty(), "{path}: no body");
            etag = r.headers.get("etag").cloned();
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
            let typed = h.get("content-type");
            assert_eq!(typed, None, "{path} head {head}: a 304 with a type");
            let cache = h.get("cache-control").map(|v| v.to_str().unwrap());
            let got = (h.get("etag"), cache);
            assert_eq!(got, (Some(&etag), Some("no-cache")), "{path} head {head}");
        }
    }
}

/// While the upstream does not answer, a proxy serves the metadata it
/// keeps (a pypi project page), a file server's kept file and what an
/// image proxy keeps of a tag after a short wait, and for a while then
/// without asking.
#[test]
fn proxies_serve_kept_metadata_files_and_tags_soon_while_their_upstream_hangs() {
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": format!("sha256:{}", "0".repeat(64)), "size": 2},
        "layers": [],
    })
    .to_string();
    let page = pypi_doc("slow-pkg", "slow_pkg-1.0.tar.gz");
    let up = upstream(
        &[
            ("/simple/slow-pkg/", "", &page),
            ("/f.txt", "text/plain", b"hello"),
            ("/v2/x/app/manifests/1.0", OCI_M, manifest.as_bytes()),
        ],
        false,
    );
    let s = Server::start();
    let at = format!("http://127.0.0.1:{}", up.port);
    let fresh = "-s metadata_minutes=0";
    proxy(&s, "sp", "pypi", &format!("{at}/simple/"), fresh);
    proxy(&s, "fprox", "files", &format!("{at}/"), fresh);
    proxy(&s, "oprox", "oci", &format!("{at}/x"), fresh);
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(90))
        .build()
        .unwrap();
    // (path, what its answer is: pypi's page is the proxy's own, which
    // lists the file)
    for (path, want) in [
        ("/sp/simple/slow-pkg/", "slow_pkg-1.0.tar.gz"),
        ("/fprox/f.txt", "hello"),
        ("/v2/oprox/app/manifests/1.0", manifest.as_str()),
    ] {
        up.held.store(false, Ordering::Relaxed);
        let get = || {
            let t = Instant::now();
            let r = c.get(s.url(path)).send().unwrap();
            let st = r.status().as_u16();
            let body = r.text().unwrap();
            let is = if path.starts_with("/sp/") {
                body.contains(want)
            } else {
                body == want
            };
            assert!(is, "{path}: {body}");
            (st, t.elapsed())
        };
        assert_eq!(get().0, 200, "{path}");
        up.held.store(true, Ordering::Relaxed);
        let (st, took) = get();
        assert_eq!(st, 200, "{path}");
        assert!(took < Duration::from_secs(20), "{path}: {took:?}");
        let asked = up.log.lock().unwrap().len();
        let (st, took) = get();
        assert_eq!(st, 200, "{path}");
        assert!(
            took < Duration::from_secs(3),
            "{path}: asked again: {took:?}"
        );
        assert_eq!(up.log.lock().unwrap().len(), asked, "{path}: asked again");
    }
}

/// An upstream slower to answer than a proxy waits for what it keeps:
/// the kept copy is served meanwhile, and what the upstream sends late
/// is kept all the same, for metadata, for a file server's file and for
/// what an image proxy keeps of a tag.
#[test]
fn proxies_keep_what_a_slow_upstream_sends_late() {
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
    let up = upstream(
        &[
            (list, "text/plain", b"v1.0.0\n"),
            ("/f.txt", "text/plain", b"OLD"),
            (tag, OCI_M, manifest('0').as_bytes()),
        ],
        true,
    );
    let s = Server::start();
    let at = format!("http://127.0.0.1:{}", up.port);
    let fresh = "-s metadata_minutes=0";
    proxy(&s, "gprox", "go", &format!("{at}/"), fresh);
    proxy(&s, "fprox", "files", &format!("{at}/"), fresh);
    proxy(&s, "oprox", "oci", &format!("{at}/x"), fresh);
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(90))
        .build()
        .unwrap();
    for (path, at, old, new) in [
        (
            "/gprox/example.com/m/@v/list",
            list,
            "v1.0.0\n".to_string(),
            "v1.0.0\nv1.1.0\n".to_string(),
        ),
        ("/fprox/f.txt", "/f.txt", "OLD".into(), "NEW".into()),
        (
            "/v2/oprox/app/manifests/1.0",
            tag,
            manifest('0'),
            manifest('1'),
        ),
    ] {
        up.delay.store(0, Ordering::Relaxed);
        let get = || {
            let t = Instant::now();
            let body = c.get(s.url(path)).send().unwrap().text().unwrap();
            (body, t.elapsed())
        };
        assert_eq!(get().0, old, "{path}");
        for f in up.files.lock().unwrap().iter_mut().filter(|f| f.0 == at) {
            f.2 = new.clone().into_bytes();
        }
        up.delay.store(8000, Ordering::Relaxed);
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
            let late = t.elapsed() < Duration::from_secs(30);
            assert!(late, "{path}: what the upstream sent late was not kept");
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// A maven SNAPSHOT's file, a document that may be as large as a file,
/// sent by its upstream a part at a time, is fetched as a file is, with
/// no cap on the whole (the server's paused-clock test of its fetches
/// goes past a document's minute; this one takes a second): served
/// whole, kept as a document, and asked for again once older than
/// `metadata_minutes`, the new build then served.
#[test]
fn maven_snapshot_slow_file_is_served_whole_and_asked_again() {
    let build = |n: u8| -> Vec<u8> { (0..64 * 1024u32).map(|i| (i % 251) as u8 ^ n).collect() };
    let jar = Arc::new(Mutex::new(build(1)));
    let asked = Arc::new(AtomicU64::new(0));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (j, n) = (jar.clone(), asked.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (j, n) = (j.clone(), n.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                        break;
                    }
                }
                n.fetch_add(1, Ordering::SeqCst);
                let body = j.lock().unwrap().clone();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = c.write_all(head.as_bytes());
                // Eight parts, 100 ms apart.
                for part in body.chunks(body.len() / 8) {
                    std::thread::sleep(Duration::from_millis(100));
                    if c.write_all(part).is_err() {
                        return;
                    }
                }
            });
        }
    });
    let s = Server::start();
    let up = format!("http://127.0.0.1:{port}/");
    proxy(&s, "snap", "maven", &up, "-s metadata_minutes=0");
    let path = "/snap/org/acme/hello/1.0-SNAPSHOT/hello-1.0-SNAPSHOT.jar";
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let got = || {
        let r = c.get(s.url(path)).send().unwrap();
        (r.status().as_u16(), r.bytes().unwrap().to_vec())
    };
    assert_eq!(got(), (200, build(1)));
    let rows = s.json(&["cache", "list", "snap"])["rows"].clone();
    let row = (&rows[0]["kind"], &rows[0]["size"]);
    assert_eq!(row, (&json!("meta"), &json!(64 * 1024)), "{rows}");
    *jar.lock().unwrap() = build(2);
    assert_eq!(got(), (200, build(2)));
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

/// A fetch from a proxy's old upstream still running when the upstream
/// is changed is stopped: its client is answered at once (the proxy's
/// 502, not what the old upstream sends later), nothing of it is kept,
/// and the next request asks the new upstream.
#[test]
fn proxies_keep_nothing_their_old_upstream_sends_late() {
    let zip = "/example.com/m/@v/v1.0.0.zip";
    let old = upstream(
        &[
            (zip, "application/zip", b"OLD"),
            ("/f.txt", "text/plain", b"OLD"),
        ],
        false,
    );
    let (new, new_log) = stub_upstream_log(vec![
        (zip.into(), b"NEW".to_vec()),
        ("/f.txt".into(), b"NEW".to_vec()),
    ]);
    let s = Server::start();
    for (name, format, path) in [("gp", "go", zip), ("fp", "files", "/f.txt")] {
        proxy(
            &s,
            name,
            format,
            &format!("http://127.0.0.1:{}/", old.port),
            "",
        );
        old.held.store(true, Ordering::Relaxed);
        let url = s.url(&format!("/{name}{path}"));
        let first = std::thread::spawn(move || get(&url, None));
        let t = Instant::now();
        while !old.log.lock().unwrap().iter().any(|p| p == path) {
            assert!(t.elapsed() < Duration::from_secs(20), "{name}: not asked");
            std::thread::sleep(Duration::from_millis(20));
        }
        cli_ok(
            &s,
            &format!("repo set {name} upstream=http://127.0.0.1:{new}/"),
        );
        // Answered while the old upstream still holds its answer.
        let t = Instant::now();
        let (st, body) = first.join().unwrap();
        assert!(t.elapsed() < Duration::from_secs(10), "{name}");
        let failed = format!("{name}: its upstream could not be asked\n");
        assert_eq!((st, body), (502, failed), "{name}");
        old.held.store(false, Ordering::Relaxed);
        let (st, body) = get(&s.url(&format!("/{name}{path}")), None);
        assert_eq!((st, body.as_str()), (200, "NEW"), "{name}");
        let asked = new_log.lock().unwrap().iter().any(|p| p == path);
        assert!(asked, "{name}: the new upstream was not asked");
    }
}

/// A proxy's upstream secret: set by those who may change its upstream,
/// for the upstream's origin or one named; read back as its origin,
/// kind, setter and time, never its value (not in a reply, the CLI's
/// output, the repository or the audit log); kept sealed, no file of
/// the data holding it; a value refused is not quoted.
#[test]
fn secret_sealed_at_rest_and_never_echoed() {
    let s = Server::start();
    proxy(&s, "px", "files", "http://127.0.0.1:9/files/", "");
    s.add_repo("h files");
    s.add_user("boss", &[("px", "admin"), ("h", "admin")]);
    s.add_user("dev", &[("px", "write")]);
    let (pass, token) = ("hello-pass-1", "hello-token-1");
    let set = ["repo", "secret", "set", "px", "basic", "--user", "acme"];
    let out = s.cli_in(&[&set[..], &["--secret-stdin"]].concat(), pass);
    assert_eq!(
        out.unwrap().trim(),
        "px: basic secret set for http://127.0.0.1:9"
    );
    // The CLI refuses what it can before it asks for the value.
    let err = cli_fails(&s, "repo secret set px basic --secret-stdin");
    assert!(err.contains("needs --user"), "{err}");
    let err = cli_fails(&s, "repo secret set px digest --secret-stdin");
    assert!(err.contains("basic or bearer"), "{err}");
    let at = "/api/v1/repos/px/secrets";
    let boss = As::User("boss", "boss-password");
    let other = json!({"kind": "bearer", "secret": token,
                       "origin": "https://other.example.org/x/"});
    let (st, v, _) = call(&s, Method::PUT, at, boss, other);
    assert_eq!(st, 200, "{v}");
    let said = (&v["origin"], &v["used"], &v["actor"]);
    let want = (
        &json!("https://other.example.org"),
        &json!(false),
        &json!("boss"),
    );
    assert_eq!(said, want);
    // A writer may not set one, nor read them; a hosted repository has
    // none.
    let dev = As::User("dev", "dev-password");
    let bearer = json!({"kind": "bearer", "secret": token});
    let (st, v, _) = call(&s, Method::PUT, at, dev, bearer.clone());
    assert_eq!(st, 403, "{v}");
    assert_eq!(call(&s, Method::GET, at, dev, Value::Null).0, 403);
    let hosted = "/api/v1/repos/h/secrets";
    let (st, v, _) = call(&s, Method::PUT, hosted, boss, bearer);
    assert_eq!(st, 400, "{v}");
    // What cannot be sent as it is is refused, and not quoted.
    for bad in [
        json!({"kind": "bearer", "secret": "hello token-2"}),
        json!({"kind": "basic", "user": "acme", "secret": "hello\r\nX: token-3"}),
        json!({"kind": "basic", "secret": "hello-pass-4"}),
        json!({"kind": "digest", "secret": "hello-token-5"}),
    ] {
        let (st, v, _) = call(&s, Method::PUT, at, boss, bad);
        assert_eq!(st, 400, "{v}");
        assert!(!v.to_string().contains("hello"), "{v}");
    }

    // Listed by origin: whose upstream it is now, who set it.
    let list = s.pkgpod("repo secret list px");
    let rows = s.json(&["repo", "secret", "list", "px"]);
    let seen: Vec<(&str, &str, &str, bool)> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let t = |k: &str| r[k].as_str().unwrap();
            (t("origin"), t("kind"), t("actor"), r["used"] == true)
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("http://127.0.0.1:9", "basic", "admin", true),
            ("https://other.example.org", "bearer", "boss", false)
        ]
    );
    let audited = audited_rows(&s, "px", "upstream secret");
    assert_eq!(
        audited,
        [
            "bearer for https://other.example.org set",
            "basic for http://127.0.0.1:9 set"
        ]
    );
    let shown = format!(
        "{list}{rows}{}{}",
        s.pkgpod("repo show px"),
        s.json(&["repo", "show", "px"])
    );
    for v in [pass, token, "acme"] {
        assert!(!shown.contains(v), "{v} shown: {shown}");
    }
    // Sealed: no file of the data holds a value (the database, its
    // log); the key is its owner's alone.
    let data = s.dir.path().join("data");
    for v in [pass, token] {
        assert_eq!(files_holding(&data, v), Vec::<std::path::PathBuf>::new());
    }
    assert_eq!(mode_of(&data.join("secrets.key")), 0o600);

    // Removed: the upstream's, then the one named.
    assert_eq!(
        s.pkgpod("repo secret delete px -y").trim(),
        "px: secret deleted"
    );
    let err = cli_fails(&s, "repo secret delete px -y");
    assert!(
        err.contains("no upstream secret for http://127.0.0.1:9"),
        "{err}"
    );
    s.pkgpod("repo secret delete px --origin https://other.example.org/ -y");
    assert_eq!(s.json(&["repo", "secret", "list", "px"]), json!([]));
}

/// A proxy's secrets go with it: none is left, and one made again
/// under its name has none.
#[test]
fn secret_gone_with_the_repository() {
    let s = Server::start();
    proxy(&s, "px", "npm", "http://127.0.0.1:9/", "");
    let set = ["repo", "secret", "set", "px", "bearer", "--secret-stdin"];
    s.cli_in(&set, "hello-token-1").unwrap();
    let rows = s.json(&["repo", "secret", "list", "px"]);
    assert_eq!(rows.as_array().unwrap().len(), 1, "{rows}");
    s.pkgpod("repo delete px -y");
    let db = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    let left: i64 = db
        .query_row("SELECT count(*) FROM upstream_secrets", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0);
    proxy(&s, "px", "npm", "http://127.0.0.1:9/", "");
    assert_eq!(s.json(&["repo", "secret", "list", "px"]), json!([]));
}

/// What a [`noting`] upstream was sent: each request's path and its
/// Authorization ("" where none).
type Noted = Arc<Mutex<Vec<(String, String)>>>;

/// What a [`noting`] upstream answers a path with: its status line and
/// header lines, and its body.
type Answer = (String, Vec<u8>);

/// A stand-in upstream on the loopback, at the port returned: it
/// answers a path with what `answer` gives for it (given its own port,
/// to name itself), and 404, noting each request's path and
/// Authorization first.
fn noting(answer: impl Fn(u16, &str) -> Option<Answer> + Send + Sync + 'static) -> (u16, Noted) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let noted: Noted = Default::default();
    let (answer, log) = (Arc::new(answer), noted.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (answer, log) = (answer.clone(), log.clone());
            std::thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    return;
                }
                let mut auth = String::new();
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.eq_ignore_ascii_case("authorization")
                    {
                        auth = v.trim().to_string();
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                log.lock().unwrap().push((path.clone(), auth));
                let (head, body) = answer(port, &path).unwrap_or(("404 Not Found".into(), vec![]));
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
    (port, noted)
}

/// An npm packument of package `name`, its versions' tarballs at
/// `tarballs` (version, URL).
fn packument(name: &str, tarballs: &[(&str, String)]) -> Vec<u8> {
    let versions: serde_json::Map<String, Value> = tarballs
        .iter()
        .map(|(v, url)| {
            let m = json!({"name": name, "version": v, "dist": {"tarball": url}});
            (v.to_string(), m)
        })
        .collect();
    json!({"name": name, "versions": versions, "dist-tags": {}})
        .to_string()
        .into_bytes()
}

/// The paths a [`noting`] upstream was asked for.
fn paths(noted: &Noted) -> Vec<String> {
    noted.lock().unwrap().iter().map(|n| n.0.clone()).collect()
}

/// A proxy a server admin set reaches its upstream's own host, on the
/// loopback, and no other internal one: not a tarball URL its
/// packument names on another (A19), nor a redirect to one (A18), where
/// it answers 502 and keeps nothing, asking that host nothing. A URL or
/// a redirect on its own host is followed.
#[test]
fn meta_fetch_named_urls_and_redirects_stay_within_reach() {
    let s = Server::start_without_allow();
    let (port, noted) = noting(|port, path| {
        let ok = |b: &[u8]| Some(("200 OK".to_string(), b.to_vec()));
        let moved = |to: String| Some((format!("302 Found\r\nLocation: {to}"), vec![]));
        match path {
            "/hello" => ok(&packument(
                "hello",
                &[
                    (
                        "1.0.0",
                        format!("http://127.0.0.1:{port}/t/hello-1.0.0.tgz"),
                    ),
                    (
                        "2.0.0",
                        format!("http://localhost:{port}/t/hello-2.0.0.tgz"),
                    ),
                ],
            )),
            "/t/hello-1.0.0.tgz" | "/t/hello-2.0.0.tgz" => ok(b"hello"),
            "/away" => moved(format!("http://localhost:{port}/elsewhere")),
            "/near" => moved(format!("http://127.0.0.1:{port}/acme")),
            "/elsewhere" | "/acme" => ok(&packument("acme", &[])),
            _ => None,
        }
    });
    proxy(&s, "np", "npm", &format!("http://127.0.0.1:{port}/"), "");
    let ask = |p: &str| get(&s.url(p), None);
    assert_eq!(ask("/np/hello/-/hello-1.0.0.tgz"), (200, "hello".into()));
    let refused = "np: its upstream could not be asked\n".to_string();
    assert_eq!(ask("/np/hello/-/hello-2.0.0.tgz"), (502, refused.clone()));
    assert_eq!(ask("/np/away"), (502, refused));
    let near = ask("/np/near");
    assert_eq!(near.0, 200, "{}", near.1);
    let asked = paths(&noted);
    for p in ["/t/hello-2.0.0.tgz", "/elsewhere"] {
        assert!(!asked.iter().any(|a| a == p), "{p} asked: {asked:?}");
    }
    assert!(asked.iter().any(|a| a == "/acme"), "{asked:?}");
    let rows = s.json(&["cache", "list", "np"])["rows"].clone();
    // Rows come newest use first; the three may fall in two seconds.
    let mut kept: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["path"].as_str().unwrap())
        .collect();
    kept.sort_unstable();
    assert_eq!(kept, ["hello", "hello/-/hello-1.0.0.tgz", "near"], "{rows}");
}

/// A proxy's upstream secret goes to its upstream's origin alone: with
/// each request for its documents, not with a tarball its packument
/// names at another origin, nor past a redirect to one (A21).
#[test]
fn meta_fetch_sends_a_secret_to_its_upstream_s_origin_alone() {
    let s = Server::start();
    let (other, other_noted) = noting(|_, path| match path {
        "/hello-1.0.0.tgz" => Some(("200 OK".into(), b"hello".to_vec())),
        "/landed" => Some(("200 OK".into(), packument("acme", &[]))),
        _ => None,
    });
    let (port, noted) = noting(move |_, path| match path {
        "/hello" => {
            let tgz = format!("http://127.0.0.1:{other}/hello-1.0.0.tgz");
            Some(("200 OK".into(), packument("hello", &[("1.0.0", tgz)])))
        }
        "/hop" => Some((
            format!("302 Found\r\nLocation: http://127.0.0.1:{other}/landed"),
            vec![],
        )),
        _ => None,
    });
    proxy(&s, "np", "npm", &format!("http://127.0.0.1:{port}/"), "");
    let set = ["repo", "secret", "set", "np", "basic", "--user", "ci"];
    s.cli_in(&[&set[..], &["--secret-stdin"]].concat(), "hello")
        .unwrap();
    for p in ["/np/hello", "/np/hello/-/hello-1.0.0.tgz", "/np/hop"] {
        assert_eq!(get(&s.url(p), None).0, 200, "{p}");
    }
    let basic = format!("Basic {}", b64(b"ci:hello"));
    let mine = noted.lock().unwrap().clone();
    assert_eq!(
        mine,
        [
            ("/hello".to_string(), basic.clone()),
            ("/hop".into(), basic)
        ]
    );
    let theirs = other_noted.lock().unwrap().clone();
    assert_eq!(
        theirs,
        [
            ("/hello-1.0.0.tgz".to_string(), String::new()),
            ("/landed".into(), String::new())
        ]
    );
}

/// Requests for one document at once, to a proxy and to a group of it,
/// follow one fetch: the upstream is asked once (C1, C19).
#[test]
fn meta_fetch_asks_once_for_requests_at_once() {
    let s = Server::start();
    let (port, noted) = noting(|_, path| {
        (path == "/hello").then(|| {
            std::thread::sleep(Duration::from_millis(1500));
            ("200 OK".to_string(), packument("hello", &[]))
        })
    });
    proxy(&s, "np", "npm", &format!("http://127.0.0.1:{port}/"), "");
    cli_ok(
        &s,
        "repo create ng --format npm -k group -s members=np -s visibility=public",
    );
    let asks: Vec<_> = [
        "/np/hello",
        "/np/hello",
        "/np/hello",
        "/ng/hello",
        "/ng/hello",
    ]
    .into_iter()
    .map(|p| {
        let url = s.url(p);
        std::thread::spawn(move || get(&url, None))
    })
    .collect();
    for a in asks {
        let (st, body) = a.join().unwrap();
        assert_eq!(st, 200, "{body}");
        assert!(body.contains("\"hello\""), "{body}");
    }
    assert_eq!(paths(&noted), ["/hello"]);
}

/// A proxy takes no proxy from the server's environment (`HTTP_PROXY`,
/// `HTTPS_PROXY`, `ALL_PROXY`): its upstream is asked directly, and the
/// proxy named there is sent nothing (A22).
#[test]
fn meta_fetch_takes_no_proxy_from_the_environment() {
    let (via, via_noted) = noting(|_, _| Some(("502 Bad Gateway".into(), vec![])));
    let via = format!("http://127.0.0.1:{via}");
    let mut env = vec![("NO_PROXY", ""), ("no_proxy", "")];
    for k in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
    ] {
        env.push((k, via.as_str()));
    }
    let s = Server::start_with_env(&env);
    let (port, noted) = noting(|_, path| {
        (path == "/hello").then(|| ("200 OK".to_string(), packument("hello", &[])))
    });
    proxy(&s, "np", "npm", &format!("http://127.0.0.1:{port}/"), "");
    let (st, body) = get(&s.url("/np/hello"), None);
    assert_eq!(st, 200, "{body}");
    assert_eq!(paths(&noted), ["/hello"]);
    assert!(via_noted.lock().unwrap().is_empty());
}

/// A files proxy's own requests for its files go as its flights do,
/// through its Egress client: its secret to its upstream's origin, and a
/// redirect to another internal host refused (502), by GET and HEAD.
#[test]
fn meta_fetch_a_files_proxy_s_own_requests_go_as_its_flights_do() {
    let s = Server::start_without_allow();
    let (port, noted) = noting(|port, path| match path {
        "/a.txt" => Some(("200 OK".into(), b"hello".to_vec())),
        "/b.txt" => Some((
            format!("302 Found\r\nLocation: http://localhost:{port}/c.txt"),
            vec![],
        )),
        "/c.txt" => Some(("200 OK".into(), b"acme".to_vec())),
        _ => None,
    });
    proxy(&s, "fp", "files", &format!("http://127.0.0.1:{port}/"), "");
    let set = ["repo", "secret", "set", "fp", "bearer", "--secret-stdin"];
    s.cli_in(&set, "hello").unwrap();
    let ask = |m: Method, p: &str| send_as(m, &s.url(p), Who::Anon, "");
    assert_eq!(ask(Method::HEAD, "/fp/a.txt").status, 200);
    let r = ask(Method::GET, "/fp/a.txt");
    assert_eq!((r.status, r.body.as_str()), (200, "hello"));
    for m in [Method::HEAD, Method::GET] {
        assert_eq!(ask(m.clone(), "/fp/b.txt").status, 502, "{m}");
    }
    let seen = noted.lock().unwrap().clone();
    assert!(!seen.is_empty());
    for (path, auth) in &seen {
        assert_ne!(path, "/c.txt", "{seen:?}");
        assert_eq!(auth, "Bearer hello", "{path}");
    }
}

/// An npm packument of `name` 1.0.0, its tarball at `url`, whose
/// integrity is that of `tgz`.
fn packument_of(name: &str, url: &str, tgz: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let integrity = format!("sha512-{}", b64(&sha2::Sha512::digest(tgz)));
    let dist = json!({"tarball": url, "integrity": integrity});
    let v = json!({"name": name, "version": "1.0.0", "dist": dist});
    json!({"name": name, "versions": {"1.0.0": v}, "dist-tags": {"latest": "1.0.0"}})
        .to_string()
        .into_bytes()
}

/// The paths of a proxy's cache.
fn cached(s: &Server, repo: &str) -> Vec<String> {
    let rows = s.json(&["cache", "list", repo])["rows"].clone();
    let mut kept: Vec<String> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["path"].as_str().unwrap().to_string())
        .collect();
    kept.sort();
    kept
}

/// A tarball whose integrity the packument gives comes from a fallback,
/// in their order, where the host the packument names fails (a 503): at
/// its path under the fallback's address, and kept. The fallbacks are
/// asked for no document, and for no tarball the upstream has not (a
/// 404); a fallback whose bytes are not of their digest is not kept
/// from (a 502). A fallback a server admin set is reached on its own
/// internal host (localhost, the upstream being at 127.0.0.1).
#[test]
fn fallback_a_tarball_comes_from_one_where_the_upstream_fails() {
    let s = Server::start_without_allow();
    let tgz = b"hello tarball".to_vec();
    let (cdn, cdn_noted) = noting(|_, path| match path {
        "/acme-1.0.0.tgz" => None,
        _ => Some(("503 Service Unavailable".into(), vec![])),
    });
    let t = tgz.clone();
    let (up, _) = noting(move |_, path| {
        let name = path.trim_start_matches('/');
        let url = format!("http://127.0.0.1:{cdn}/{name}-1.0.0.tgz");
        Some(("200 OK".into(), packument_of(name, &url, &t)))
    });
    let (fb0, fb0_noted) = noting(|_, _| Some(("500 Internal Server Error".into(), vec![])));
    let t = tgz.clone();
    let (fb1, fb1_noted) = noting(move |_, path| match path {
        "/hello/-/hello-1.0.0.tgz" => Some(("200 OK".into(), t.clone())),
        "/bad/-/bad-1.0.0.tgz" => Some(("200 OK".into(), b"not hello".to_vec())),
        _ => None,
    });
    let fallbacks = format!("-s fallbacks=http://127.0.0.1:{fb0}/,http://localhost:{fb1}/");
    proxy(
        &s,
        "np",
        "npm",
        &format!("http://127.0.0.1:{up}/"),
        &fallbacks,
    );
    let shown = s.json(&["repo", "show", "np"])["settings"]["fallbacks"].clone();
    let both = [
        format!("http://127.0.0.1:{fb0}/"),
        format!("http://localhost:{fb1}/"),
    ];
    assert_eq!(shown, json!(both));
    let ask = |p: &str| get(&s.url(p), None);
    // Not there upstream: not there, the fallbacks not asked.
    assert_eq!(ask("/np/acme/-/acme-1.0.0.tgz").0, 404);
    assert!(paths(&fb0_noted).is_empty() && paths(&fb1_noted).is_empty());
    let r = ask("/np/hello/-/hello-1.0.0.tgz");
    assert_eq!((r.0, r.1.as_bytes()), (200, &tgz[..]));
    assert_eq!(paths(&fb0_noted), ["/hello/-/hello-1.0.0.tgz"]);
    assert_eq!(paths(&fb1_noted), ["/hello/-/hello-1.0.0.tgz"]);
    assert_eq!(paths(&cdn_noted), ["/acme-1.0.0.tgz", "/hello-1.0.0.tgz"]);
    // Kept: asked of no one again.
    assert_eq!(ask("/np/hello/-/hello-1.0.0.tgz").0, 200);
    assert_eq!(paths(&fb1_noted).len(), 1);
    let failed = "np: its upstream could not be asked\n".to_string();
    assert_eq!(ask("/np/bad/-/bad-1.0.0.tgz"), (502, failed));
    assert_eq!(
        cached(&s, "np"),
        [
            "acme",
            "acme/-/acme-1.0.0.tgz",
            "bad",
            "hello",
            "hello/-/hello-1.0.0.tgz"
        ]
    );
}

/// A proxy's source that fails is told to the webhooks of `upstream`
/// as failing, once its fallbacks rule rests it, and as recovered once
/// it answers again (asked while it rests, a fallback having nothing
/// there): the repository and the origin, nothing of the file.
#[test]
fn webhooks_upstream_tell_a_failing_source_and_its_recovery() {
    let s = Server::start_without_allow();
    let tgz = b"hello tarball".to_vec();
    // The host the packuments name: hello's tarball fails there.
    let t = tgz.clone();
    let (cdn, _) = noting(move |_, path| match path {
        "/world-1.0.0.tgz" => Some(("200 OK".into(), t.clone())),
        _ => Some(("503 Service Unavailable".into(), vec![])),
    });
    let t = tgz.clone();
    let (up, _) = noting(move |_, path| {
        let name = path.trim_start_matches('/');
        let url = format!("http://127.0.0.1:{cdn}/{name}-1.0.0.tgz");
        Some(("200 OK".into(), packument_of(name, &url, &t)))
    });
    // The fallback has hello's alone.
    let t = tgz.clone();
    let (fb, _) = noting(move |_, path| match path {
        "/hello/-/hello-1.0.0.tgz" => Some(("200 OK".into(), t.clone())),
        _ => None,
    });
    let (url, got) = receiver(Arc::new(AtomicU16::new(200)));
    let to = format!("{url}/up");
    s.cli(&["webhook", "create", "up", &to, "--events", "upstream"])
        .unwrap();
    let fallbacks = format!("-s fallbacks=http://127.0.0.1:{fb}/");
    proxy(
        &s,
        "np",
        "npm",
        &format!("http://127.0.0.1:{up}/"),
        &fallbacks,
    );
    let ask = |p: &str| get(&s.url(p), None).0;
    assert_eq!(ask("/np/hello/-/hello-1.0.0.tgz"), 200);
    assert_eq!(ask("/np/world/-/world-1.0.0.tgz"), 200);
    // The deliveries, in the order sent, each without its time.
    let sent = || {
        let got = got.lock().unwrap();
        let bodies = got.iter().filter(|g| g.0 == "/up").map(|g| {
            let mut v: Value = serde_json::from_str(&g.2).unwrap();
            v.as_object_mut().unwrap().remove("time");
            v
        });
        bodies.collect::<Vec<_>>()
    };
    let t0 = Instant::now();
    while sent().len() < 2 {
        assert!(t0.elapsed() < Duration::from_secs(15), "{:?}", sent());
        std::thread::sleep(Duration::from_millis(100));
    }
    let origin = format!("http://127.0.0.1:{cdn}");
    let told =
        |state: &str| json!({"event": "upstream", "repo": "np", "origin": origin, "state": state});
    assert_eq!(sent(), [told("failing"), told("recovered")]);
}

/// A pypi proxy's fallback is an index: a file the upstream's page names
/// at a host that fails is where the fallback's page for the project
/// says (read in PEP 691 JSON, served to no one), checked against the
/// sha256 the upstream's page gave. The project's page is the
/// upstream's.
#[test]
fn fallback_a_pypi_file_is_where_the_fallback_s_page_says() {
    let s = Server::start();
    let file = b"hello sdist".to_vec();
    let sha = pkgpod_deb::hash::hash_bytes(&file).sha256;
    let (cdn, _) = noting(|_, _| Some(("503 Service Unavailable".into(), vec![])));
    let page = |url: String, sha: &str| {
        json!({
            "meta": {"api-version": "1.0"}, "name": "hello",
            "files": [{"filename": "hello-1.0.0.tar.gz", "url": url,
                       "hashes": {"sha256": sha}}],
        })
        .to_string()
        .into_bytes()
    };
    let up_page = page(
        format!("http://127.0.0.1:{cdn}/packages/hello-1.0.0.tar.gz"),
        &sha,
    );
    let (up, _) = noting(move |_, path| {
        (path == "/simple/hello/").then(|| ("200 OK".to_string(), up_page.clone()))
    });
    let fb_page = page("../../files/hello-1.0.0.tar.gz".into(), &"0".repeat(64));
    let f = file.clone();
    let (fb, fb_noted) = noting(move |_, path| match path {
        "/simple/hello/" => Some(("200 OK".into(), fb_page.clone())),
        "/files/hello-1.0.0.tar.gz" => Some(("200 OK".into(), f.clone())),
        _ => None,
    });
    let more = format!("-s fallbacks=http://127.0.0.1:{fb}/simple/");
    proxy(
        &s,
        "pp",
        "pypi",
        &format!("http://127.0.0.1:{up}/simple/"),
        &more,
    );
    let r = get(&s.url("/pp/files/hello/hello-1.0.0.tar.gz"), None);
    assert_eq!((r.0, r.1.as_bytes()), (200, &file[..]));
    assert_eq!(
        paths(&fb_noted),
        ["/simple/hello/", "/files/hello-1.0.0.tar.gz"]
    );
    // The page served is the upstream's (its file through the proxy).
    let r = send_as(Method::GET, &s.url("/pp/simple/hello/"), Who::Anon, "");
    assert!(r.body.contains(&sha), "{}", r.body);
}

/// A cargo proxy's fallback is a sparse index: a .crate whose host
/// fails is where the fallback's config.json says (its dl), checked
/// against the cksum the upstream's index gave.
#[test]
fn fallback_a_crate_is_where_the_fallback_s_config_says() {
    let s = Server::start();
    let krate = b"hello crate".to_vec();
    let sum = pkgpod_deb::hash::hash_bytes(&krate).sha256;
    let (cdn, _) = noting(|_, _| Some(("503 Service Unavailable".into(), vec![])));
    let line = json!({"name": "hello", "vers": "1.0.0", "deps": [], "cksum": sum,
                      "features": {}, "yanked": false})
    .to_string();
    let (up, _) = noting(move |_, path| match path {
        "/config.json" => {
            let dl = format!("http://127.0.0.1:{cdn}/crates");
            Some((
                "200 OK".into(),
                json!({ "dl": dl }).to_string().into_bytes(),
            ))
        }
        "/he/ll/hello" => Some(("200 OK".into(), line.clone().into_bytes())),
        _ => None,
    });
    let k = krate.clone();
    let (fb, fb_noted) = noting(move |port, path| match path {
        "/index/config.json" => {
            let dl = format!("http://127.0.0.1:{port}/dl/{{crate}}/{{version}}");
            Some((
                "200 OK".into(),
                json!({ "dl": dl }).to_string().into_bytes(),
            ))
        }
        "/dl/hello/1.0.0" => Some(("200 OK".into(), k.clone())),
        _ => None,
    });
    let more = format!("-s fallbacks=http://127.0.0.1:{fb}/index/");
    proxy(&s, "cp", "cargo", &format!("http://127.0.0.1:{up}/"), &more);
    let r = get(&s.url("/cp/api/v1/crates/hello/1.0.0/download"), None);
    assert_eq!((r.0, r.1.as_bytes()), (200, &krate[..]));
    assert_eq!(paths(&fb_noted), ["/index/config.json", "/dl/hello/1.0.0"]);
}

/// A maven release's file comes from a fallback where the upstream has a
/// `.sha1` beside it (what it must hash to) and fails for the file: at
/// its path under the fallback. One with no `.sha1` upstream comes from
/// the upstream alone, whose failure is the proxy's 502.
#[test]
fn fallback_a_maven_file_with_a_sha1_comes_from_one() {
    let s = Server::start();
    let jar = b"hello jar".to_vec();
    let sha1 = pkgpod_deb::hash::hash_bytes(&jar).sha1;
    let dir = "/org/acme/hello/1.0.0";
    let (up, _) = noting(move |_, path| match path.strip_prefix(dir) {
        Some("/hello-1.0.0.jar.sha1") => Some(("200 OK".into(), sha1.clone().into_bytes())),
        Some("/hello-1.0.0.jar" | "/hello-1.0.0.pom") => {
            Some(("503 Service Unavailable".into(), vec![]))
        }
        _ => None,
    });
    let j = jar.clone();
    let (fb, fb_noted) = noting(move |_, path| {
        path.starts_with("/maven2/")
            .then(|| ("200 OK".to_string(), j.clone()))
    });
    let more = format!("-s fallbacks=http://127.0.0.1:{fb}/maven2/");
    proxy(&s, "mp", "maven", &format!("http://127.0.0.1:{up}/"), &more);
    let r = get(&s.url(&format!("/mp{dir}/hello-1.0.0.jar")), None);
    assert_eq!((r.0, r.1.as_bytes()), (200, &jar[..]));
    assert_eq!(paths(&fb_noted), [format!("/maven2{dir}/hello-1.0.0.jar")]);
    let failed = "mp: its upstream could not be asked\n".to_string();
    let r = get(&s.url(&format!("/mp{dir}/hello-1.0.0.pom")), None);
    assert_eq!(r, (502, failed));
    assert_eq!(paths(&fb_noted).len(), 1);
}

/// Fallbacks are set as the upstream is: parsed for the format's
/// proxies and kept in their normal form, refused where the format's
/// files' digests are not known (go, files); one not a server admin
/// changes is checked with the upstream at public reach (and what
/// upstream_allow lists), and the trust is then theirs; a caller below
/// write is shown neither.
#[test]
fn fallback_settings_are_set_as_the_upstream_is() {
    let s = Server::start_without_allow();
    for (format, up) in [
        ("go", "http://127.0.0.1:9/"),
        ("files", "http://127.0.0.1:9/"),
    ] {
        let line = format!(
            "repo create x{format} --format {format} -k proxy -s upstream={up} -s fallbacks=http://127.0.0.1:8/"
        );
        let e = s.try_pkgpod(&line).unwrap_err();
        assert!(e.contains("setting fallbacks: "), "{format}: {e}");
    }
    s.add_repo("np npm proxy upstream=http://127.0.0.1:9/ fallbacks=HTTP://127.0.0.1:8");
    let shown = s.json(&["repo", "show", "np"]);
    assert_eq!(
        shown["settings"]["fallbacks"],
        json!(["http://127.0.0.1:8/"])
    );
    assert_eq!(shown["address_trusted"], true, "{shown}");
    s.add_user("dev", &[("np", "admin")]);
    s.add_user("ro", &[("np", "read")]);
    let dev = As::User("dev", "dev-password");
    let patch = |body: Value| {
        let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/np", dev, body);
        (st, v)
    };
    // Sent back as they are: kept, trusted.
    let same = json!({"settings": {"fallbacks": ["http://127.0.0.1:8"], "description": "x"}});
    let (st, v) = patch(same);
    assert_eq!((st, &v["address_trusted"]), (200, &json!(true)), "{v}");
    // Another fallback: every address is then the developer's, the
    // upstream's internal one too: refused, nothing changed.
    let (st, v) = patch(json!({"settings": {"fallbacks": ["http://127.0.0.1:7/"]}}));
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("server admins"),
        "{v}"
    );
    s.pkgpod("settings set --upstream-allow 127.0.0.2");
    let to = json!({"settings": {"upstream": "http://127.0.0.2:9/", "fallbacks": ["http://127.0.0.1:7/"]}});
    let (st, v) = patch(to);
    assert_eq!(st, 403, "{v}");
    let e = v["error"].as_str().unwrap();
    assert!(e.starts_with("setting fallbacks: "), "{e}");
    let to = json!({"settings": {"upstream": "http://127.0.0.2:9/", "fallbacks": ["http://127.0.0.2:7/"]}});
    let (st, v) = patch(to);
    assert_eq!((st, &v["address_trusted"]), (200, &json!(false)), "{v}");
    assert_eq!(v["settings"]["fallbacks"], json!(["http://127.0.0.2:7/"]));
    // A reader is told neither address.
    let ro = As::User("ro", "ro-password");
    let (st, v, _) = call(&s, Method::GET, "/api/v1/repos/np", ro, Value::Null);
    assert_eq!(st, 200, "{v}");
    let set = &v["settings"];
    assert!(
        set.get("upstream").is_none() && set.get("fallbacks").is_none(),
        "{v}"
    );
}
