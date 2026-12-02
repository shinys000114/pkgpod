// SPDX-License-Identifier: AGPL-3.0-only

//! Files repositories: hosted trees, proxies, links and listings.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::common::*;

/// A files proxy's listing of a directory is read from the upstream's
/// listing it keeps, and marks that row used as the proxy's other
/// documents are, a group's listing too: a directory listed every day
/// is not the least used to the console, or to an eviction.
#[test]
fn files_proxy_listing_read_is_marked_used() {
    let s = Server::start();
    let port = stub_upstream_on(
        0,
        vec![(
            "/".into(),
            b"<html><body><a href=\"a.txt\">a.txt</a></body></html>\n".to_vec(),
        )],
    );
    for (name, kind, setting) in [
        ("fp", "proxy", format!("upstream=http://127.0.0.1:{port}/")),
        ("fg", "group", "members=fp".to_string()),
    ] {
        s.cli(&[
            "repo",
            "create",
            name,
            "-f",
            "files",
            "-k",
            kind,
            "-s",
            &setting,
            "-s",
            "visibility=public",
        ])
        .unwrap();
    }
    // The root's row (fetched, used), as the cache lists it (the marks
    // of use are written then).
    let row = || {
        let v = s.json(&["cache", "fp"]);
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == "/")
            .map(|r| (r["fetched"].as_i64().unwrap(), r["used"].as_i64().unwrap()))
            .unwrap_or_else(|| panic!("fp /: {v}"))
    };
    let ok = |p: &str| {
        let r = reqwest::blocking::get(s.url(p)).unwrap();
        assert_eq!(r.status().as_u16(), 200, "{p}");
        let page = r.text().unwrap();
        assert!(page.contains("a.txt"), "{p}: {page}");
    };
    ok("/fp/");
    for read in ["/fp/", "/fg/"] {
        let (fetched, used) = row();
        // Read in a later second than its last use, from the cache.
        while pkgpod_base_now() <= used {
            std::thread::sleep(Duration::from_millis(50));
        }
        ok(read);
        // Marked once the answer is sent: soon after.
        let t = Instant::now();
        let mut now = row();
        while now.1 == used && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(100));
            now = row();
        }
        assert_eq!(now.0, fetched, "{read}: the listing fetched again");
        assert!(
            now.1 > used,
            "{read}: the listing's row not marked used: used {} as before the read",
            now.1
        );
    }
}

#[test]
fn files_hosted() {
    let s = Server::start();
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
        .cli(&["token", "create", "ci", "--repos", "f", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let put = |path: &str, body: &'static [u8]| {
        let r = c
            .put(s.url(&format!("/f/{path}")))
            .basic_auth("token", Some(&tok))
            .body(body)
            .send()
            .unwrap();
        let st = r.status().as_u16();
        (st, r.text().unwrap())
    };
    let (st, body) = put("tools/v1/tool.tar.gz", b"tool one");
    assert_eq!(st, 201, "{body}");
    let r = c.get(s.url("/f/tools/v1/tool.tar.gz")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-security-policy"], "sandbox");
    assert_eq!(r.headers()["cache-control"], "no-cache");
    let lm = r.headers()["last-modified"].to_str().unwrap().to_string();
    assert_eq!(r.bytes().unwrap().as_ref(), b"tool one");
    // Since then: not modified, by our time.
    let r = c
        .get(s.url("/f/tools/v1/tool.tar.gz"))
        .header("if-modified-since", &lm)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 304);

    // The same again changes nothing; other content needs replace.
    let n = s.json(&["versions", "f"]).as_array().unwrap().len();
    let (st, body) = put("tools/v1/tool.tar.gz", b"tool one");
    assert_eq!(st, 201, "{body}");
    assert!(body.contains("unchanged"), "{body}");
    assert_eq!(s.json(&["versions", "f"]).as_array().unwrap().len(), n);
    let (st, body) = put("tools/v1/tool.tar.gz", b"tool one, changed");
    assert_eq!(st, 409, "{body}");
    let old_etag = c
        .head(s.url("/f/tools/v1/tool.tar.gz"))
        .send()
        .unwrap()
        .headers()["etag"]
        .to_str()
        .unwrap()
        .to_string();
    let (st, _) = put("tools/v1/tool.tar.gz?replace=1", b"tool one, changed");
    assert_eq!(st, 201);
    // A download resumed across the change gets the new file whole.
    for cond in [&old_etag, &lm] {
        let r = c
            .get(s.url("/f/tools/v1/tool.tar.gz"))
            .header("range", "bytes=4-")
            .header("if-range", cond.as_str())
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "If-Range {cond}");
        assert_eq!(r.bytes().unwrap().as_ref(), b"tool one, changed");
    }
    let r = c
        .get(s.url("/f/tools/v1/tool.tar.gz"))
        .header("range", "bytes=5-")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().unwrap().as_ref(), b"one, changed");
    let etag = c
        .head(s.url("/f/tools/v1/tool.tar.gz"))
        .send()
        .unwrap()
        .headers()["etag"]
        .to_str()
        .unwrap()
        .to_string();
    let r = c
        .get(s.url("/f/tools/v1/tool.tar.gz"))
        .header("range", "bytes=5-")
        .header("if-range", etag.as_str())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 206, "the same content: the range");
    assert_eq!(r.bytes().unwrap().as_ref(), b"one, changed");
    // Never over a directory, nor at a label's address (one not there:
    // not found), nor elsewhere than the URL says.
    assert_eq!(put("tools", b"x").0, 409);
    assert_eq!(put("tools/v1/tool.tar.gz/inner", b"x").0, 409);
    assert_eq!(put("@first/x", b"x").0, 404);
    assert_eq!(put("a/b?path=c/d", b"x").0, 400);
    // A write from a page of another site (a browser sends the credentials
    // it has, and where the page came from) is refused.
    let r = c
        .put(s.url("/f/from-elsewhere.txt"))
        .basic_auth("token", Some(&tok))
        .header("origin", "http://evil.example")
        .body("x")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let r = c
        .put(s.url("/f/from-here.txt"))
        .basic_auth("token", Some(&tok))
        .header("origin", s.url("").trim_end_matches('/'))
        .body("x")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    assert_eq!(
        get(&s.url("/f/tools/v1/tool.tar.gz"), None).1,
        "tool one, changed"
    );

    // A listing, several files as one version, a move, a label.
    let (st, list) = get(&s.url("/f/tools/"), None);
    assert_eq!(st, 200);
    assert!(list.contains("href=\"v1/\""), "{list}");
    let dir = s.dir.path().join("up");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "a").unwrap();
    std::fs::write(dir.join("b.txt"), "b").unwrap();
    let n = s.json(&["versions", "f"]).as_array().unwrap().len();
    s.cli(&[
        "upload",
        "f",
        dir.join("a.txt").to_str().unwrap(),
        dir.join("b.txt").to_str().unwrap(),
        "-s",
        "path=docs/",
    ])
    .unwrap();
    assert_eq!(s.json(&["versions", "f"]).as_array().unwrap().len(), n + 1);
    s.cli(&["label", "f", "first"]).unwrap();
    s.cli(&["op", "f", "move", "from=docs", "to=manual", "-y"])
        .unwrap();
    assert_eq!(get(&s.url("/f/manual/b.txt"), None).1, "b");
    assert_eq!(get(&s.url("/f/docs/b.txt"), None).0, 404);
    assert_eq!(get(&s.url("/f/@first/docs/b.txt"), None).1, "b");
    // Found by the file's name, with the version its directory gives.
    let found = s.json(&["search", "tool.tar"]);
    assert!(
        found.to_string().contains("tools/v1/tool.tar.gz") && found.to_string().contains("\"v1\""),
        "{found}"
    );
}

/// A files proxy: a file asked for by several at once is fetched once;
/// as a group's last member it answers what the others do not have.
#[test]
fn files_proxy_shared_and_grouped() {
    let s = Server::start();
    let (up, asked) = slow_files_counted(Duration::from_millis(1500));
    s.cli(&[
        "repo",
        "create",
        "p",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={up}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    // Three at once: one upstream fetch, three answers.
    let got: Vec<(u16, String)> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..3)
            .map(|i| {
                let u = s.url("/p/a/x.txt");
                sc.spawn(move || {
                    std::thread::sleep(Duration::from_millis(100 * i));
                    get(&u, None)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (st, body) in &got {
        assert_eq!((*st, body.as_str()), (200, "x"), "{got:?}");
    }
    let n = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/a/x.txt")
        .count();
    assert_eq!(n, 1, "{:?}", asked.lock().unwrap());
    assert!(s.cli(&["cache", "p"]).unwrap().contains("a/x.txt"));
    // A large one arriving slowly: those who come while it does read it
    // as it is written, whole.
    let want: Vec<u8> = (0..64u32)
        .flat_map(|i| (0..(64u32 << 10)).map(move |j| ((i * 7 + j) % 251) as u8))
        .collect();
    let bodies: Vec<Vec<u8>> = std::thread::scope(|sc| {
        let hs: Vec<_> = [0u64, 1700, 2200]
            .into_iter()
            .map(|wait| {
                let u = s.url("/p/big.bin");
                sc.spawn(move || {
                    std::thread::sleep(Duration::from_millis(wait));
                    reqwest::blocking::get(&u)
                        .unwrap()
                        .bytes()
                        .unwrap()
                        .to_vec()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for b in &bodies {
        assert!(b.len() == want.len() && *b == want, "{} bytes", b.len());
    }
    let big = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/big.bin")
        .count();
    assert_eq!(big, 1, "{:?}", asked.lock().unwrap());

    // In a group, after a hosted repository: what that has comes from it,
    // the rest from the upstream; listings show both.
    s.cli(&[
        "repo",
        "create",
        "h",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let f = s.dir.path().join("own.txt");
    std::fs::write(&f, "own").unwrap();
    s.cli(&["upload", "h", f.to_str().unwrap(), "-s", "path=a/own.txt"])
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=h,p",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    assert_eq!(get(&s.url("/g/a/own.txt"), None).1, "own");
    assert_eq!(get(&s.url("/g/a/x.txt"), None).1, "x");
    let (st, l) = get(&s.url("/g/a/"), None);
    assert_eq!(st, 200, "{l}");
    assert!(
        l.contains(r#"href="own.txt""#) && l.contains(r#"href="x.txt""#),
        "{l}"
    );
    assert_eq!(
        get(&s.url("/g/a/nothing.txt"), None).0,
        200,
        "the upstream answers every file here"
    );
    // The repository list says what a proxy keeps and a group reads.
    let (c, sid, _) = console_session(&s, "ops", "ops-password");
    let home = c
        .get(format!("{}/", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(home.contains(" files kept · "), "{home}");
    assert!(home.contains("2 members"), "{home}");
}

/// Links in a files repository (a stable address for the newest build)
/// and cleanup of old build directories.
#[test]
fn files_links_and_cleanup() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "b",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let w = s.dir.path().join("w");
    std::fs::create_dir_all(&w).unwrap();
    let build = |run: &str| {
        let (a, sums) = (w.join("app.bin"), w.join("SHA256SUMS"));
        std::fs::write(&a, format!("app {run}")).unwrap();
        std::fs::write(&sums, format!("sums {run}")).unwrap();
        let out = s
            .cli(&[
                "upload",
                "b",
                a.to_str().unwrap(),
                sums.to_str().unwrap(),
                "-s",
                &format!("path=master/{run}/"),
                "-s",
                "link=master/latest",
            ])
            .unwrap();
        assert!(out.contains("linked master/latest to master/"), "{out}");
    };
    let n0 = s.json(&["versions", "b"]).as_array().unwrap().len();
    build("r1");
    assert_eq!(s.json(&["versions", "b"]).as_array().unwrap().len(), n0 + 1);
    // The link serves what it points at, files and listings.
    assert_eq!(get(&s.url("/b/master/latest/app.bin"), None).1, "app r1");
    for r in ["r2", "r3", "r4"] {
        build(r);
    }
    assert_eq!(get(&s.url("/b/master/latest/app.bin"), None).1, "app r4");
    let (st, l) = get(&s.url("/b/master/"), None);
    assert_eq!(st, 200);
    assert!(
        l.contains(r#"href="latest/""#) && l.contains(r#"href="r1/""#),
        "{l}"
    );
    let (_, l) = get(&s.url("/b/master/latest/"), None);
    assert!(l.contains(r#"href="SHA256SUMS""#), "{l}");
    let r = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(s.url("/b/master/latest"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 308);
    // Another link by hand; nothing is uploaded through a link.
    s.cli(&[
        "op",
        "b",
        "link",
        "path=master/stable",
        "to=master/r1",
        "-y",
    ])
    .unwrap();
    assert_eq!(get(&s.url("/b/master/stable/app.bin"), None).1, "app r1");
    // Browsed: a link says where it leads in this tree, and is followed
    // there (a directory opened, a file downloaded); one whose target
    // went is shown as such; one naming .. is refused when made.
    let tmp = w.join("x.txt");
    std::fs::write(&tmp, "x").unwrap();
    s.cli(&["upload", "b", tmp.to_str().unwrap(), "-s", "path=tmp/x/"])
        .unwrap();
    for (path, to) in [("links/app", "master/r1/app.bin"), ("links/gone", "tmp/x")] {
        s.cli(&[
            "op",
            "b",
            "link",
            &format!("path={path}"),
            &format!("to={to}"),
            "-y",
        ])
        .unwrap();
    }
    s.cli(&["op", "b", "move", "from=tmp/x", "to=tmp/y", "-y"])
        .unwrap();
    assert!(
        s.cli(&["op", "b", "link", "path=links/up", "to=../x", "-y"])
            .is_err()
    );
    let tree_of = |p: &str| -> Value {
        reqwest::blocking::get(format!("{}/api/v1/repos/b/tree?path={p}", s.api))
            .unwrap()
            .json()
            .unwrap()
    };
    let entry = |t: &Value, n: &str| {
        t["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == n)
            .unwrap()
            .clone()
    };
    let m = tree_of("master");
    assert_eq!(
        (
            entry(&m, "latest")["to"].clone(),
            entry(&m, "latest")["resolved"].clone()
        ),
        (json!("dir"), json!("master/r4"))
    );
    let l = tree_of("links");
    assert_eq!(entry(&l, "app")["to"], "file");
    assert!(entry(&l, "gone")["to"].is_null(), "{l}");
    let (c, sid, _) = console_session(&s, "ops", "ops-password");
    let page = |p: &str| {
        c.get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
    };
    let tree = page("/r/b/tree?path=master").text().unwrap();
    assert!(
        tree.contains("tree?path=master/r4&version=") && tree.contains("🔗 latest/"),
        "{tree}"
    );
    let links = page("/r/b/tree?path=links").text().unwrap();
    assert!(links.contains("→ tmp/x (not there)"), "{links}");
    let d = page("/r/b/file?path=links%2Fapp&served=1");
    assert_eq!(d.status().as_u16(), 200);
    assert_eq!(d.text().unwrap(), "app r1");
    let e = s
        .cli(&[
            "upload",
            "b",
            w.join("app.bin").to_str().unwrap(),
            "-s",
            "path=master/latest/",
        ])
        .unwrap_err();
    assert!(e.contains("is a link"), "{e}");
    let e = s
        .cli(&["op", "b", "link", "path=master/r2", "to=master/r1", "-y"])
        .unwrap_err();
    assert!(e.contains("not a link"), "{e}");
    let e = s
        .cli(&["op", "b", "link", "path=x", "to=nowhere", "-y"])
        .unwrap_err();
    assert!(e.contains("is not there"), "{e}");

    // Cleanup keeps the newest two and what a link points at.
    s.cli(&[
        "repo",
        "set",
        "b",
        "cleanup_dirs=master",
        "cleanup_keep_last=2",
    ])
    .unwrap();
    let plan = s.cli(&["cleanup", "b"]).unwrap();
    assert!(
        plan.contains("master/r2") && !plan.contains("master/r1") && !plan.contains("master/r3"),
        "{plan}"
    );
    s.cli(&["cleanup", "b", "-y"]).unwrap();
    assert_eq!(get(&s.url("/b/master/r2/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/master/r3/app.bin"), None).1, "app r3");
    assert_eq!(get(&s.url("/b/master/stable/app.bin"), None).1, "app r1");
    assert_eq!(get(&s.url("/b/master/latest/app.bin"), None).1, "app r4");
    // By age: older than a day goes, the newest stays whatever its age.
    sql(
        &s,
        "UPDATE catalog SET added = added - 3 * 86400 WHERE path LIKE 'master/r3/%' OR path LIKE 'master/r4/%'",
    );
    s.cli(&[
        "repo",
        "set",
        "b",
        "cleanup_keep_last=0",
        "cleanup_older_days=1",
    ])
    .unwrap();
    s.cli(&["cleanup", "b", "-y"]).unwrap();
    assert_eq!(get(&s.url("/b/master/r3/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/master/latest/app.bin"), None).1, "app r4");
    // A removed link stops serving; its target stays.
    s.cli(&["op", "b", "link", "path=master/stable", "to=", "-y"])
        .unwrap();
    assert_eq!(get(&s.url("/b/master/stable/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/master/r1/app.bin"), None).1, "app r1");
}

/// A files proxy of a file server: its directories listed as the
/// upstream lists them, files streamed through and kept, renewed when the
/// upstream changes them, gone when it drops them.
#[test]
fn files_proxy() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "src",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "src", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let put = |path: &str, body: Vec<u8>| {
        let r = c
            .put(s.url(&format!("/src/{path}?replace=1")))
            .basic_auth("token", Some(&tok))
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{path}");
    };
    let image: Vec<u8> = (0..(3u32 << 20)).map(|i| (i % 251) as u8).collect();
    put("img/disk.qcow2", image.clone());
    put("img/latest/SHA256SUMS", b"one".to_vec());
    put("README.txt", b"read me".to_vec());

    let e = s
        .cli(&["repo", "create", "nop", "-f", "files", "-k", "proxy"])
        .unwrap_err();
    assert!(e.contains("needs upstream"), "{e}");
    s.cli(&[
        "repo",
        "create",
        "p",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={}", s.url("/src/")),
        "-s",
        "visibility=public",
        "-s",
        "metadata_minutes=0",
    ])
    .unwrap();

    // Listed as the upstream lists it; nothing kept yet, so no sizes.
    let (st, root) = get(&s.url("/p/"), None);
    assert_eq!(st, 200, "{root}");
    assert!(
        root.contains(r#"href="img/""#) && root.contains(r#"href="README.txt""#),
        "{root}"
    );
    // Not fetched: a HEAD asks the upstream and keeps nothing.
    let r = c.head(s.url("/p/img/disk.qcow2")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-length"], "3145728");
    assert!(!s.cli(&["cache", "p"]).unwrap().contains("disk.qcow2"));
    // A part of what is not here: fetched whole, then the part.
    let r = c
        .get(s.url("/p/README.txt"))
        .header("range", "bytes=0-3")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.text().unwrap(), "read");
    // Streamed through, kept, then served from here.
    let r = c.get(s.url("/p/img/disk.qcow2")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-length"], "3145728");
    assert_eq!(r.headers()["content-security-policy"], "sandbox");
    assert!(r.bytes().unwrap().as_ref() == image.as_slice());
    let cache = s.cli(&["cache", "p"]).unwrap();
    assert!(cache.contains("img/disk.qcow2"), "{cache}");
    let (_, img) = get(&s.url("/p/img/"), None);
    assert!(
        img.contains("3.0 MiB") && img.contains(r#"href="latest/""#),
        "{img}"
    );
    let r = c
        .get(s.url("/p/img/disk.qcow2"))
        .header("range", "bytes=10-19")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().unwrap().as_ref(), &image[10..20]);

    // Replaced upstream under the same name: the new one (renewed at
    // once here, metadata_minutes=0).
    assert_eq!(get(&s.url("/p/img/latest/SHA256SUMS"), None).1, "one");
    put("img/latest/SHA256SUMS", b"two".to_vec());
    assert_eq!(get(&s.url("/p/img/latest/SHA256SUMS"), None).1, "two");
    assert_eq!(get(&s.url("/p/img/latest/SHA256SUMS"), None).1, "two");
    // Dropped upstream: gone here too.
    s.cli(&[
        "op",
        "src",
        "move",
        "from=img/latest/SHA256SUMS",
        "to=old/SHA256SUMS",
        "-y",
    ])
    .unwrap();
    assert_eq!(get(&s.url("/p/img/latest/SHA256SUMS"), None).0, 404);
    assert_eq!(get(&s.url("/p/nowhere/x"), None).0, 404);
    assert_eq!(get(&s.url("/p/nowhere/"), None).0, 404);
    // Read only.
    let r = c
        .put(s.url("/p/x"))
        .basic_auth("token", Some(&tok))
        .body("x")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 405);
    // Downloads counted by path.
    let d = s.json(&["downloads", "p"]);
    assert!(d.to_string().contains("img/disk.qcow2"), "{d}");
}

/// A files proxy's HEAD of a file it has not kept (asked of the
/// upstream by HEAD, nothing fetched) has the headers its GET then has,
/// streamed through: the length, the type (bytes where the upstream
/// gives none), asked for again each time, sandboxed. A directory's
/// HEAD has its GET's headers and no body.
#[test]
fn files_proxy_head_says_what_its_get_does() {
    let s = Server::start();
    let port = stub_upstream_on(
        0,
        vec![
            (
                "/".into(),
                b"<html><body><a href=\"a.bin\">a.bin</a></body></html>\n".to_vec(),
            ),
            ("/a.bin".into(), b"hello bytes\n".to_vec()),
        ],
    );
    s.cli(&[
        "repo",
        "create",
        "fp",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    // Every header but the date, in order.
    let headers = |r: &reqwest::blocking::Response| {
        let mut v: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        v.sort();
        v
    };
    let r = c.head(s.url("/fp/a.bin")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let head = headers(&r);
    assert!(!s.cli(&["cache", "fp"]).unwrap().contains("a.bin"));
    let r = c.get(s.url("/fp/a.bin")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let get = headers(&r);
    assert_eq!(r.bytes().unwrap().as_ref(), b"hello bytes\n");
    for (k, v) in [
        ("cache-control", "no-cache"),
        ("content-length", "12"),
        ("content-type", "application/octet-stream"),
    ] {
        assert!(get.contains(&(k.into(), v.into())), "GET {k}: {get:?}");
    }
    assert_eq!(head, get, "the HEAD of a file not kept, and its GET");
    for p in ["/fp/", "/fp/?sort=size&order=desc"] {
        let r = c.get(s.url(p)).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{p}");
        let get = headers(&r);
        let page = r.text().unwrap();
        assert!(page.contains("a.bin"), "{p}: {page}");
        let r = c.head(s.url(p)).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "HEAD {p}");
        assert_eq!(headers(&r), get, "HEAD {p}");
        assert!(
            get.contains(&("content-length".into(), page.len().to_string())),
            "{p}: {get:?}"
        );
        assert_eq!(r.text().unwrap(), "", "HEAD {p}");
    }
}

/// A GET of a file a files proxy is fetching for another GET reads it
/// as it is written, with the headers that first GET has, and the HEAD
/// before it of the file not kept: the length, the upstream's type and
/// time, asked for again each time, sandboxed. The upstream is asked
/// for it once.
#[test]
fn files_proxy_follower_has_the_first_get_s_headers() {
    use std::io::{BufRead, Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let s = Server::start();
    let body: Vec<u8> = (0..(256u32 << 10)).map(|i| (i % 251) as u8).collect();
    let half = body.len() / 2;
    // An upstream that sends the head and half the file, then the rest
    // once released.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (release, gets) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (body2, release2, gets2) = (body.clone(), release.clone(), gets.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let (body, release, gets) = (body2.clone(), release2.clone(), gets2.clone());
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
                let _ = c.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-hello\r\nContent-Length: {}\r\nLast-Modified: Mon, 02 Nov 2026 10:00:00 GMT\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                );
                if line.starts_with("HEAD ") {
                    return;
                }
                gets.fetch_add(1, Ordering::SeqCst);
                let _ = c.write_all(&body[..half]);
                let t = Instant::now();
                while !release.load(Ordering::SeqCst) && t.elapsed() < Duration::from_secs(60) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _ = c.write_all(&body[half..]);
            });
        }
    });
    s.cli(&[
        "repo",
        "create",
        "fp",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{port}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    // Every header but the date, in order.
    let headers = |r: &reqwest::blocking::Response| {
        let mut v: Vec<(String, String)> = r
            .headers()
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_string()))
            .collect();
        v.sort();
        v
    };
    let url = s.url("/fp/big.bin");
    let r = c.head(&url).send().unwrap();
    assert_eq!(r.status().as_u16(), 200, "HEAD");
    let head = headers(&r);
    let mut first = c.get(&url).send().unwrap();
    assert_eq!(first.status().as_u16(), 200, "the first GET");
    // Half of it written here: the next GET follows this one.
    let mut got = vec![0u8; half];
    first.read_exact(&mut got).unwrap();
    let mut next = c.get(&url).send().unwrap();
    assert_eq!(next.status().as_u16(), 200, "the GET that follows");
    let lead = headers(&first);
    for (k, v) in [
        ("cache-control", "no-cache"),
        ("content-length", "262144"),
        ("content-security-policy", "sandbox"),
        ("content-type", "application/x-hello"),
        ("last-modified", "Mon, 02 Nov 2026 10:00:00 GMT"),
    ] {
        assert!(
            lead.contains(&(k.into(), v.into())),
            "first GET {k}: {lead:?}"
        );
    }
    assert_eq!(headers(&next), lead, "the GET that follows, and the first");
    assert_eq!(head, lead, "the HEAD of the file not kept, and its GET");
    release.store(true, Ordering::SeqCst);
    first.read_to_end(&mut got).unwrap();
    assert!(got == body, "the first GET: {} bytes", got.len());
    let mut all = Vec::new();
    next.read_to_end(&mut all).unwrap();
    assert!(all == body, "the GET that follows: {} bytes", all.len());
    assert_eq!(gets.load(Ordering::SeqCst), 1, "GETs the upstream had");
}

/// `.HEADER.md` and `.FOOTER.md` in a files repository's directory are
/// rendered above and below its listing, safely, per version.
#[test]
fn files_directory_notes() {
    let s = Server::start();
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
        .cli(&["token", "create", "ci", "--repos", "f", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let put = |path: &str, body: Vec<u8>| {
        let r = c
            .put(s.url(&format!("/f/{path}?replace=1")))
            .basic_auth("token", Some(&tok))
            .body(body)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{path}: {}", r.text().unwrap());
    };
    let page = |path: &str| {
        let r = c.get(s.url(path)).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        let csp = r.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .to_string();
        (csp, r.text().unwrap())
    };
    put("tool.tar.gz", b"tool".to_vec());
    put("docs/guide.txt", b"guide".to_vec());
    // Without notes the listing is as before.
    let (csp, plain) = page("/f/");
    assert!(
        csp.contains("default-src 'none'") && !csp.contains("script-src"),
        "{csp}"
    );
    assert!(!plain.contains("class=\"note"), "{plain}");

    put(
        ".HEADER.md",
        b"# Team files\n\nBuilds and [the guide](docs/).\n\n<script>alert(1)</script>\n\n[x](javascript:alert(1))\n".to_vec(),
    );
    put(".FOOTER.md", b"Questions: *the team*".to_vec());
    let (_, h) = page("/f/");
    let head = h
        .find("<section class=\"note head\"><h1>Team files</h1>")
        .expect(&h);
    let table = h.find("<table class=\"list\">").unwrap();
    let foot = h
        .find("<section class=\"note foot\"><p>Questions: <em>the team</em></p>")
        .expect(&h);
    assert!(head < table && table < foot, "{h}");
    assert!(h.contains(r#"<a href="docs/">the guide</a>"#), "{h}");
    assert!(
        h.contains("&lt;script&gt;") && !h.contains("<script"),
        "{h}"
    );
    assert!(h.contains(r##"<a href="#">x</a>"##), "{h}");
    // Rendered, not listed; still there to download.
    assert!(
        !h.contains(">.HEADER.md<") && !h.contains(">.FOOTER.md<"),
        "{h}"
    );
    assert!(h.contains(">tool.tar.gz<"), "{h}");
    let (st, raw) = get(&s.url("/f/.FOOTER.md"), None);
    assert_eq!((st, raw.as_str()), (200, "Questions: *the team*"));
    // HEAD sends no body, and the length of the GET's page, notes and
    // all.
    let r = c.head(s.url("/f/")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-length"], h.len().to_string());

    // A directory's own notes; another directory's are not inherited.
    put("docs/.HEADER.md", b"## Docs".to_vec());
    let (_, d) = page("/f/docs/");
    assert!(
        d.contains("<h2>Docs</h2>") && !d.contains("Team files"),
        "{d}"
    );
    // Too large: not rendered, listed as a file.
    put("big/.HEADER.md", vec![b'x'; 64 * 1024 + 1]);
    let (_, b) = page("/f/big/");
    assert!(
        !b.contains("class=\"note") && b.contains(">.HEADER.md<"),
        "{b}"
    );

    // A label keeps the notes of its version.
    s.cli(&["label", "f", "before"]).unwrap();
    put(".HEADER.md", b"# Changed".to_vec());
    assert!(page("/f/").1.contains("<h1>Changed</h1>"));
    let (_, old) = page("/f/@before/");
    assert!(
        old.contains("<h1>Team files</h1>") && !old.contains("Changed"),
        "{old}"
    );
}

/// A HEAD of a directory listing says the length of the GET's page and
/// sends none of it: a hosted tree's (with its notes, sorted too), a
/// files proxy's, a mirror's received tree (with its notes) and a
/// group's of them.
#[test]
fn listing_head_says_the_get_length() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "h",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let f = s.dir.path().join("hello.txt");
    std::fs::write(&f, "hello").unwrap();
    let note = s.dir.path().join("note.md");
    std::fs::write(&note, "# Acme files\n\nThe *team's* builds.\n").unwrap();
    for (file, path) in [
        (&f, "hello.txt"),
        (&f, "a/hello.txt"),
        (&note, ".HEADER.md"),
    ] {
        s.cli(&[
            "upload",
            "h",
            file.to_str().unwrap(),
            "-s",
            &format!("path={path}"),
        ])
        .unwrap();
    }
    let up = stub_upstream_on(
        0,
        vec![(
            "/".into(),
            b"<html><body><a href=\"up.txt\">up.txt</a></body></html>\n".to_vec(),
        )],
    );
    s.cli(&[
        "repo",
        "create",
        "p",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        &format!("upstream=http://127.0.0.1:{up}/"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "m",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", s.url("/h/")),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let out = s.cli(&["sync", "m", "--wait"]).unwrap();
    assert!(out.contains("2 file(s) transferred"), "{out}");
    let tree = s.dir.path().join("data/storages/main/trees/m");
    std::fs::write(tree.join(".HEADER.md"), "# Mirrored *files*").unwrap();
    s.cli(&[
        "repo",
        "create",
        "g",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=h,m,p",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let c = reqwest::blocking::Client::new();
    let same = |path: &str| {
        let r = c.get(s.url(path)).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "GET {path}");
        let page = r.text().unwrap();
        let r = c.head(s.url(path)).send().unwrap();
        assert_eq!(r.status().as_u16(), 200, "HEAD {path}");
        let len = r
            .headers()
            .get("content-length")
            .map(|v| v.to_str().unwrap().to_string());
        assert_eq!(
            len,
            Some(page.len().to_string()),
            "HEAD {path}: the GET's length"
        );
        assert!(r.bytes().unwrap().is_empty(), "HEAD {path}: no body");
        page
    };
    let page = same("/h/");
    assert!(
        page.contains("<h1>Acme files</h1>") && !page.contains(">.HEADER.md<"),
        "{page}"
    );
    same("/h/?sort=size&order=desc");
    same("/h/a/");
    assert!(same("/p/").contains("up.txt"));
    let page = same("/m/");
    assert!(
        page.contains("<h1>Mirrored <em>files</em></h1>") && page.contains("hello.txt"),
        "{page}"
    );
    same("/m/a/");
    let page = same("/g/");
    assert!(
        page.contains("up.txt") && page.contains("href=\"a/\""),
        "{page}"
    );
    same("/g/a/");
}
