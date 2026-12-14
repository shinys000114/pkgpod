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
    let port = stub_upstream_on(vec![(
        "/".into(),
        b"<html><body><a href=\"a.txt\">a.txt</a></body></html>\n".to_vec(),
    )]);
    s.mkrepo(&format!(
        "fp --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
    ));
    s.mkrepo("fg --format files -k group -s members=fp -s visibility=public");
    // The root's row (fetched, used), as the cache lists it (the marks
    // of use are written then).
    let row = || {
        let v = s.json(&["cache", "list", "fp"]);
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
    s.mkrepo("f --format files -s visibility=public");
    let tok = s.mktoken("ci --repos f --write");
    let c = reqwest::blocking::Client::new();
    let put =
        |path: &str, body: &[u8]| put_with(&s.url(&format!("/f/{path}")), ("token", &tok), body);
    let tool = s.url("/f/tools/v1/tool.tar.gz");
    let etag = || c.head(&tool).send().unwrap().headers()["etag"].clone();
    // A GET of the tool with these headers: (status, body).
    let ask = |h: &[(&str, &str)]| {
        let mut r = c.get(&tool);
        for (k, v) in h {
            r = r.header(*k, *v);
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.bytes().unwrap().to_vec())
    };
    let (st, body) = put("tools/v1/tool.tar.gz", b"tool one");
    assert_eq!(st, 201, "{body}");
    let r = c.get(&tool).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-security-policy"], "sandbox");
    assert_eq!(r.headers()["cache-control"], "no-cache");
    let lm = r.headers()["last-modified"].to_str().unwrap().to_string();
    assert_eq!(r.bytes().unwrap().as_ref(), b"tool one");
    // Since then: not modified, by our time.
    assert_eq!(ask(&[("if-modified-since", &lm)]).0, 304);

    // The same again changes nothing; other content needs replace.
    let n = s.json(&["versions", "f"]).as_array().unwrap().len();
    let (st, body) = put("tools/v1/tool.tar.gz", b"tool one");
    assert_eq!(st, 201, "{body}");
    assert!(body.contains("unchanged"), "{body}");
    assert_eq!(s.json(&["versions", "f"]).as_array().unwrap().len(), n);
    let (st, body) = put("tools/v1/tool.tar.gz", b"tool one, changed");
    assert_eq!(st, 409, "{body}");
    let old_etag = etag();
    let (st, _) = put("tools/v1/tool.tar.gz?replace=1", b"tool one, changed");
    assert_eq!(st, 201);
    // A download resumed across the change gets the new file whole.
    for cond in [old_etag.to_str().unwrap(), lm.as_str()] {
        let got = ask(&[("range", "bytes=4-"), ("if-range", cond)]);
        assert_eq!(got, (200, b"tool one, changed".to_vec()), "If-Range {cond}");
    }
    let part = (206, b"one, changed".to_vec());
    assert_eq!(ask(&[("range", "bytes=5-")]), part);
    let same = ask(&[
        ("range", "bytes=5-"),
        ("if-range", etag().to_str().unwrap()),
    ]);
    assert_eq!(same, part, "the same content: the range");
    // Never over a directory, nor at a label's address (one not there:
    // not found), nor elsewhere than the URL says.
    assert_eq!(put("tools", b"x").0, 409);
    assert_eq!(put("tools/v1/tool.tar.gz/inner", b"x").0, 409);
    assert_eq!(put("@first/x", b"x").0, 404);
    assert_eq!(put("a/b?path=c/d", b"x").0, 400);
    // A write from a page of another site (a browser sends the credentials
    // it has, and where the page came from) is refused.
    let here = s.url("");
    for (file, origin, want) in [
        ("from-elsewhere.txt", "http://evil.example", 403),
        ("from-here.txt", here.trim_end_matches('/'), 201),
    ] {
        let r = c
            .put(s.url(&format!("/f/{file}")))
            .basic_auth("token", Some(&tok))
            .header("origin", origin)
            .body("x")
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), want, "{origin}");
    }
    assert_eq!(get(&tool, None).1, "tool one, changed");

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
    s.cli(&["label", "set", "f", "first"]).unwrap();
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
    s.mkrepo(&format!(
        "p --format files -k proxy -s upstream={up}/ -s visibility=public"
    ));
    // GETs of `path` at once, each begun after its delay in ms: their
    // statuses and bodies.
    let at_once = |path: &str, delays: &[u64]| -> Vec<(u16, Vec<u8>)> {
        std::thread::scope(|sc| {
            let hs: Vec<_> = delays
                .iter()
                .map(|&ms| {
                    let u = s.url(path);
                    sc.spawn(move || {
                        std::thread::sleep(Duration::from_millis(ms));
                        let r = reqwest::blocking::get(&u).unwrap();
                        (r.status().as_u16(), r.bytes().unwrap().to_vec())
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        })
    };
    // Three at once: one upstream fetch, three answers.
    let got = at_once("/p/a/x.txt", &[0, 100, 200]);
    for (st, body) in &got {
        assert_eq!((*st, body.as_slice()), (200, &b"x"[..]), "{got:?}");
    }
    let fetched = |path: &str| asked.lock().unwrap().iter().filter(|p| *p == path).count();
    assert_eq!(fetched("/a/x.txt"), 1, "{:?}", asked.lock().unwrap());
    assert!(s.cli(&["cache", "list", "p"]).unwrap().contains("a/x.txt"));
    // A large one arriving slowly: those who come while it does read it
    // as it is written, whole.
    let want: Vec<u8> = (0..64u32)
        .flat_map(|i| (0..(64u32 << 10)).map(move |j| ((i * 7 + j) % 251) as u8))
        .collect();
    for (st, b) in at_once("/p/big.bin", &[0, 1700, 2200]) {
        assert!(st == 200 && b == want, "{st}: {} bytes", b.len());
    }
    assert_eq!(fetched("/big.bin"), 1, "{:?}", asked.lock().unwrap());

    // In a group, after a hosted repository: what that has comes from it,
    // the rest from the upstream; listings show both.
    s.mkrepo("h --format files -s visibility=public");
    s.upload_text("h", "a/own.txt", "own");
    s.mkrepo("g --format files -k group -s members=h,p -s visibility=public");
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
    let home = Browser::admin(&s, "ops", "ops-password").page("/repos");
    assert!(home.contains(" kept</td>"), "{home}");
    assert!(home.contains("2 members"), "{home}");
}

/// Links in a files repository (a stable address for the newest build)
/// and cleanup of old build directories.
#[test]
fn files_links_and_cleanup() {
    let s = Server::start();
    s.mkrepo("b --format files -s visibility=public");
    let link = |path: &str, to: &str| {
        let (path, to) = (format!("path={path}"), format!("to={to}"));
        s.cli(&["op", "b", "link", &path, &to, "-y"])
    };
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
    link("master/stable", "master/r1").unwrap();
    assert_eq!(get(&s.url("/b/master/stable/app.bin"), None).1, "app r1");
    // Browsed: a link says where it leads in this tree, and is followed
    // there (a directory opened, a file downloaded); one whose target
    // went is shown as such; one naming .. is refused when made.
    s.upload_text("b", "tmp/x/x.txt", "x");
    link("links/app", "master/r1/app.bin").unwrap();
    link("links/gone", "tmp/x").unwrap();
    s.cli(&["op", "b", "move", "from=tmp/x", "to=tmp/y", "-y"])
        .unwrap();
    assert!(link("links/up", "../x").is_err());
    // The API's entry of `name` in directory `dir`.
    let entry = |dir: &str, name: &str| {
        let url = format!("{}/api/v1/repos/b/tree?path={dir}", s.api);
        let t: Value = reqwest::blocking::get(url).unwrap().json().unwrap();
        let e = t["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == name);
        e.unwrap_or_else(|| panic!("{dir}/{name}: {t}")).clone()
    };
    let latest = entry("master", "latest");
    assert_eq!(
        (&latest["to"], &latest["resolved"]),
        (&json!("dir"), &json!("master/r4"))
    );
    assert_eq!(entry("links", "app")["to"], "file");
    assert!(entry("links", "gone")["to"].is_null());
    let console = Browser::admin(&s, "ops", "ops-password");
    let tree = console.page("/r/b/tree?path=master");
    assert!(
        tree.contains("tree?path=master/r4&version=") && tree.contains("🔗 latest/"),
        "{tree}"
    );
    let links = console.page("/r/b/tree?path=links");
    assert!(links.contains("→ tmp/x (not there)"), "{links}");
    let d = console
        .get("/r/b/file?path=links%2Fapp&served=1")
        .send()
        .unwrap();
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
    let e = link("master/r2", "master/r1").unwrap_err();
    assert!(e.contains("not a link"), "{e}");
    let e = link("x", "nowhere").unwrap_err();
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
    let plan = s.cli(&["cleanup", "b", "--plan"]).unwrap();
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
    let older = [
        "repo",
        "set",
        "b",
        "cleanup_keep_last=0",
        "cleanup_older_days=1",
    ];
    s.cli(&older).unwrap();
    s.cli(&["cleanup", "b", "-y"]).unwrap();
    assert_eq!(get(&s.url("/b/master/r3/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/master/latest/app.bin"), None).1, "app r4");
    // A removed link stops serving; its target stays.
    link("master/stable", "").unwrap();
    assert_eq!(get(&s.url("/b/master/stable/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/master/r1/app.bin"), None).1, "app r1");
}

/// D16: a plan says which links it leaves pointing at nothing, before
/// it is applied (the CLI, its JSON, the console) and with what was
/// done: a link's target removed, a lone link promoted.
#[test]
fn files_d16_a_plan_warns_of_a_link_left_pointing_at_nothing() {
    let s = Server::start();
    s.mkrepo("b --format files -s visibility=public");
    s.mkrepo("c --format files -s visibility=public");
    upload_text(&s, "b", "rel/1.0/app.bin", "app 1.0");
    upload_text(&s, "b", "rel/2.0/app.bin", "app 2.0");
    for (path, to) in [("stable", "rel/1.0"), ("latest", "rel/2.0")] {
        let (path, to) = (format!("path={path}"), format!("to={to}"));
        s.cli(&["op", "b", "link", &path, &to, "-y"]).unwrap();
    }
    let said = "link stable points at rel/1.0, which is not there";
    let warning = format!("warning: {said}");
    // Shown with the plan (--plan: not applied), and in its JSON.
    let plan = s
        .cli_said(&["rm", "b", "rel/1.0/app.bin", "--plan"])
        .unwrap();
    assert!(
        plan.contains(&warning) && plan.contains("pkgpod apply "),
        "{plan}"
    );
    let p = s.json(&["rm", "b", "rel/1.0/app.bin"]);
    assert_eq!(p["warnings"], json!([said]), "{p}");
    let console = Browser::admin(&s, "ops", "ops-password");
    let (_, part) = console.post("/c/r/b/remove", &[("path", "rel/1.0/app.bin")]);
    assert!(part.contains(&format!("Warning: {said}")), "{part}");
    // What no link points at: nothing to say.
    upload_text(&s, "b", "notes.txt", "notes");
    let plan = s.cli_said(&["rm", "b", "notes.txt", "--plan"]).unwrap();
    assert!(!plan.contains("warning"), "{plan}");
    // Applied at once: said with what was done.
    let done = s.cli_said(&["rm", "b", "rel/1.0/app.bin", "-y"]).unwrap();
    assert!(done.contains(&warning), "{done}");
    assert_eq!(get(&s.url("/b/stable/app.bin"), None).0, 404);
    // A lone link promoted; with its target, nothing to say.
    let lone = s
        .cli_said(&["promote", "b", "c", "latest", "--plan"])
        .unwrap();
    assert!(
        lone.contains("warning: link latest points at rel/2.0, which is not there"),
        "{lone}"
    );
    let both = s
        .cli_said(&["promote", "b", "c", "latest", "rel/2.0", "-y"])
        .unwrap();
    assert!(!both.contains("warning"), "{both}");
    assert_eq!(get(&s.url("/c/latest/app.bin"), None).1, "app 2.0");
}

/// A files proxy of a file server: its directories listed as the
/// upstream lists them, files streamed through and kept, renewed when the
/// upstream changes them, gone when it drops them.
#[test]
fn files_proxy() {
    let s = Server::start();
    s.mkrepo("src --format files -s visibility=public");
    let tok = s.mktoken("ci --repos src --write");
    let c = reqwest::blocking::Client::new();
    let put = |path: &str, body: Vec<u8>| {
        let at = s.url(&format!("/src/{path}?replace=1"));
        assert_eq!(put_with(&at, ("token", &tok), body).0, 201, "{path}");
    };
    let image: Vec<u8> = (0..(3u32 << 20)).map(|i| (i % 251) as u8).collect();
    put("img/disk.qcow2", image.clone());
    put("img/latest/SHA256SUMS", b"one".to_vec());
    put("README.txt", b"read me".to_vec());

    let e = s
        .cli(&["repo", "create", "nop", "--format", "files", "-k", "proxy"])
        .unwrap_err();
    assert!(e.contains("needs upstream"), "{e}");
    s.mkrepo(&format!(
        "p --format files -k proxy -s upstream={} -s visibility=public -s metadata_minutes=0",
        s.url("/src/")
    ));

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
    assert!(
        !s.cli(&["cache", "list", "p"])
            .unwrap()
            .contains("disk.qcow2")
    );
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
    let cache = s.cli(&["cache", "list", "p"]).unwrap();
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
    let from = "from=img/latest/SHA256SUMS";
    s.cli(&["op", "src", "move", from, "to=old/SHA256SUMS", "-y"])
        .unwrap();
    assert_eq!(get(&s.url("/p/img/latest/SHA256SUMS"), None).0, 404);
    assert_eq!(get(&s.url("/p/nowhere/x"), None).0, 404);
    assert_eq!(get(&s.url("/p/nowhere/"), None).0, 404);
    // Read only.
    assert_eq!(put_with(&s.url("/p/x"), ("token", &tok), "x").0, 405);
    // Downloads counted by path.
    let d = s.json(&["downloads", "p"]);
    assert!(d.to_string().contains("img/disk.qcow2"), "{d}");
}

/// D16: a pinned file of a files proxy stays served when the upstream
/// drops it (asked for again, the upstream's 404 renews it, as a miss
/// would be kept), a HEAD of it too, and the cache lists it as a pinned
/// file; one not pinned (or no longer) answers 404, a miss.
#[test]
fn files_d16_a_pinned_proxy_file_stays_when_the_upstream_drops_it() {
    let s = Server::start();
    s.mkrepo("src --format files -s visibility=public");
    upload_text(&s, "src", "img/a.iso", "image a");
    upload_text(&s, "src", "img/b.iso", "image b");
    s.mkrepo(&format!(
        "p --format files -k proxy -s upstream={} -s visibility=public -s metadata_minutes=0",
        s.url("/src/")
    ));
    for f in ["a", "b"] {
        let (st, body) = get(&s.url(&format!("/p/img/{f}.iso")), None);
        assert_eq!((st, body), (200, format!("image {f}")));
    }
    s.cli(&["cache", "pin", "p", "img/a.iso"]).unwrap();
    s.cli(&["rm", "src", "img/a.iso", "img/b.iso", "-y"])
        .unwrap();
    // Asked for again at once (metadata_minutes=0): the upstream has
    // neither.
    for _ in 0..2 {
        let a = get(&s.url("/p/img/a.iso"), None);
        assert_eq!(a, (200, "image a".to_string()));
    }
    assert_eq!(get(&s.url("/p/img/b.iso"), None).0, 404);
    let c = reqwest::blocking::Client::new();
    let r = c.head(s.url("/p/img/a.iso")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-length"], "7");
    let row = |path: &str| {
        let v = s.json(&["cache", "list", "p"]);
        let rows = v["rows"].as_array().unwrap();
        let r = rows.iter().find(|r| r["path"] == path);
        let r = r.unwrap_or_else(|| panic!("{path}: {v}"));
        (r["kind"].clone(), r["pinned"].clone())
    };
    assert_eq!(row("img/a.iso"), (json!("file"), json!(true)));
    assert_eq!(row("img/b.iso"), (json!("miss"), json!(false)));
    // No longer pinned: it goes as the other did.
    s.cli(&["cache", "unpin", "p", "img/a.iso"]).unwrap();
    assert_eq!(get(&s.url("/p/img/a.iso"), None).0, 404);
    assert_eq!(row("img/a.iso"), (json!("miss"), json!(false)));
}

/// A files proxy's HEAD of a file it has not kept (asked of the
/// upstream by HEAD, nothing fetched) has the headers its GET then has,
/// streamed through: the length, the type (bytes where the upstream
/// gives none), asked for again each time, sandboxed. A directory's
/// HEAD has its GET's headers and no body.
#[test]
fn files_proxy_head_says_what_its_get_does() {
    let s = Server::start();
    let port = stub_upstream_on(vec![
        (
            "/".into(),
            b"<html><body><a href=\"a.bin\">a.bin</a></body></html>\n".to_vec(),
        ),
        ("/a.bin".into(), b"hello bytes\n".to_vec()),
    ]);
    s.mkrepo(&format!(
        "fp --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
    ));
    let c = reqwest::blocking::Client::new();
    let headers = headers_but_date;
    let r = c.head(s.url("/fp/a.bin")).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let head = headers(&r);
    assert!(!s.cli(&["cache", "list", "fp"]).unwrap().contains("a.bin"));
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
    s.mkrepo(&format!(
        "fp --format files -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
    ));
    let c = reqwest::blocking::Client::new();
    let headers = headers_but_date;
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
    s.mkrepo("f --format files -s visibility=public");
    let tok = s.mktoken("ci --repos f --write");
    let c = reqwest::blocking::Client::new();
    let put = |path: &str, body: Vec<u8>| {
        let at = s.url(&format!("/f/{path}?replace=1"));
        let (st, out) = put_with(&at, ("token", &tok), body);
        assert_eq!(st, 201, "{path}: {out}");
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
    s.cli(&["label", "set", "f", "before"]).unwrap();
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
    s.mkrepo("h --format files -s visibility=public");
    s.upload_text("h", "hello.txt", "hello");
    s.upload_text("h", "a/hello.txt", "hello");
    s.upload_text("h", ".HEADER.md", "# Acme files\n\nThe *team's* builds.\n");
    let up = stub_upstream_on(vec![(
        "/".into(),
        b"<html><body><a href=\"up.txt\">up.txt</a></body></html>\n".to_vec(),
    )]);
    s.mkrepo(&format!(
        "p --format files -k proxy -s upstream=http://127.0.0.1:{up}/ -s visibility=public"
    ));
    let source = s.url("/h/");
    s.mkrepo(&format!(
        "m --format files -k mirror -s source={source} -s visibility=public"
    ));
    let out = s.cli(&["sync", "m", "--wait"]).unwrap();
    assert!(out.contains("2 file(s) transferred"), "{out}");
    let tree = s.dir.path().join("data/storages/main/trees/m");
    std::fs::write(tree.join(".HEADER.md"), "# Mirrored *files*").unwrap();
    s.mkrepo("g --format files -k group -s members=h,m,p -s visibility=public");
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

/// A file server that answers each file with `body`, its length said:
/// the head and the first `sent` bytes at once, the rest once `release`
/// is set (a minute at most); a HEAD with the head alone. It notes each
/// request's method and path.
struct Held {
    port: u16,
    release: std::sync::Arc<std::sync::atomic::AtomicBool>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

impl Held {
    fn start(body: Vec<u8>, sent: usize) -> Held {
        use std::io::{BufRead, Write};
        use std::sync::atomic::Ordering;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let held = Held {
            port: l.local_addr().unwrap().port(),
            release: Default::default(),
            asked: Default::default(),
        };
        let (release, asked) = (held.release.clone(), held.asked.clone());
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let (body, release, asked) = (body.clone(), release.clone(), asked.clone());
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
                    let mut words = line.split_whitespace();
                    let method = words.next().unwrap_or("").to_string();
                    let path = words.next().unwrap_or("").to_string();
                    asked.lock().unwrap().push((method.clone(), path));
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    if c.write_all(head.as_bytes()).is_err() || method == "HEAD" {
                        return;
                    }
                    let _ = c.write_all(&body[..sent]);
                    let t = Instant::now();
                    while !release.load(Ordering::SeqCst) && t.elapsed() < Duration::from_secs(60) {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    let _ = c.write_all(&body[sent..]);
                });
            }
        });
        held
    }

    fn release(&self) {
        self.release
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// How many requests of `method` it had.
    fn asked(&self, method: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|(m, _)| m == method).count()
    }

    /// The requests it had, in order: their method and path.
    fn requests(&self) -> Vec<(String, String)> {
        self.asked.lock().unwrap().clone()
    }
}

/// Waits until files proxy `repo` keeps `path`.
fn kept_soon(s: &Server, repo: &str, path: &str) {
    let t = Instant::now();
    while !s.cli(&["cache", "list", repo]).unwrap().contains(path) {
        assert!(t.elapsed() < Duration::from_secs(20), "{path} not kept");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A file a files proxy fetches is the proxy's one fetch, not a
/// client's: a client that leaves cuts no other, who reads it whole; one
/// that every client left is kept all the same, and served from here.
/// The upstream is asked for each once.
#[test]
fn files_fetch_a_client_leaving_cuts_no_other() {
    use std::io::Read;
    let s = Server::start();
    let body: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
    let up = Held::start(body.clone(), 256 << 10);
    s.mkrepo(&format!(
        "fp --format files -k proxy -s upstream=http://127.0.0.1:{}/ -s visibility=public",
        up.port
    ));
    let c = reqwest::blocking::Client::new();
    // The first reads some, then leaves; the second reads it whole.
    let mut first = c.get(s.url("/fp/a.bin")).send().unwrap();
    assert_eq!(first.status().as_u16(), 200);
    let mut some = vec![0u8; 64 << 10];
    first.read_exact(&mut some).unwrap();
    let second = c.get(s.url("/fp/a.bin")).send().unwrap();
    assert_eq!(second.status().as_u16(), 200);
    drop(first);
    up.release();
    let got = second.bytes().unwrap();
    assert!(got.as_ref() == body.as_slice(), "{} bytes", got.len());
    assert_eq!(some, body[..64 << 10]);
    assert_eq!(up.asked("GET"), 1);
    kept_soon(&s, "fp", "a.bin");

    // Every client leaves before it is all here: kept, then served
    // from here.
    let up = Held::start(body.clone(), 256 << 10);
    s.mkrepo(&format!(
        "fq --format files -k proxy -s upstream=http://127.0.0.1:{}/ -s visibility=public",
        up.port
    ));
    let mut only = c.get(s.url("/fq/b.bin")).send().unwrap();
    only.read_exact(&mut some).unwrap();
    drop(only);
    std::thread::sleep(Duration::from_millis(200));
    up.release();
    kept_soon(&s, "fq", "b.bin");
    let again = c.get(s.url("/fq/b.bin")).send().unwrap();
    assert_eq!(again.status().as_u16(), 200);
    assert!(again.bytes().unwrap().as_ref() == body.as_slice());
    assert_eq!(up.asked("GET"), 1);
}

/// A part of a file a files proxy has not kept is served from the file
/// as it arrives, once its bytes are in, not after all of it; the file
/// is fetched once, and kept.
#[test]
fn files_fetch_a_part_of_a_file_not_kept_comes_as_it_arrives() {
    let s = Server::start();
    let body: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
    let up = Held::start(body.clone(), 256 << 10);
    s.mkrepo(&format!(
        "fp --format files -k proxy -s upstream=http://127.0.0.1:{}/ -s visibility=public",
        up.port
    ));
    let c = reqwest::blocking::Client::new();
    for (range, from, to) in [("bytes=0-1023", 0, 1023), ("bytes=1000-2047", 1000, 2047)] {
        let r = c
            .get(s.url("/fp/a.iso"))
            .header("range", range)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 206, "{range}");
        let said = r.headers()["content-range"].to_str().unwrap().to_string();
        assert_eq!(said, format!("bytes {from}-{to}/{}", body.len()));
        assert_eq!(r.headers()["content-length"], (to - from + 1).to_string());
        assert_eq!(r.bytes().unwrap().as_ref(), &body[from..=to], "{range}");
    }
    // A part past what has arrived waits for it.
    let late = std::thread::spawn({
        let url = s.url("/fp/a.iso");
        move || {
            let r = reqwest::blocking::Client::new()
                .get(url)
                .header("range", "bytes=-16")
                .send()
                .unwrap();
            (r.status().as_u16(), r.bytes().unwrap().to_vec())
        }
    });
    std::thread::sleep(Duration::from_millis(300));
    up.release();
    let (st, tail) = late.join().unwrap();
    assert_eq!((st, tail.as_slice()), (206, &body[body.len() - 16..]));
    assert_eq!(up.asked("GET"), 1);
    kept_soon(&s, "fp", "a.iso");
}

/// A HEAD of a file a files proxy has not kept asks the upstream's HEAD
/// alone, one for those asking at once: nothing fetched, nothing kept.
#[test]
fn files_fetch_a_head_of_a_file_not_kept_asks_only_head() {
    let s = Server::start();
    let up = Held::start(b"hello head\n".to_vec(), 11);
    s.mkrepo(&format!(
        "fp --format files -k proxy -s upstream=http://127.0.0.1:{}/ -s visibility=public",
        up.port
    ));
    let c = reqwest::blocking::Client::new();
    for _ in 0..3 {
        let r = c.head(s.url("/fp/a.txt")).send().unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.headers()["content-length"], "11");
    }
    assert_eq!(
        (up.asked("HEAD"), up.asked("GET")),
        (3, 0),
        "the upstream had: {:?}",
        up.requests()
    );
    assert!(!s.cli(&["cache", "list", "fp"]).unwrap().contains("a.txt"));
    let (st, got) = get(&s.url("/fp/a.txt"), None);
    assert_eq!((st, got.as_str()), (200, "hello head\n"));
    assert_eq!(up.asked("GET"), 1);
}

/// A write that changes nothing (the same file PUT again, uploaded
/// again through the API) writes no audit row; the one that changed the
/// tree writes its one. A tree PUT's answer is revalidated, as a write's
/// answer is (it had no Cache-Control).
#[test]
fn errors_a_write_that_changes_nothing_writes_no_audit_row() {
    let s = Server::start();
    cli_ok(&s, "repo create acme --format files");
    let tok = cli_token(&s, "writer --write");
    let put = || {
        let r = send_as(
            reqwest::Method::PUT,
            &s.url("/acme/docs/hello.txt"),
            Who::Bearer(&tok),
            "hello",
        );
        assert_eq!(r.status, 201, "{}", r.body);
        // Of a caller with credentials: kept out of shared caches too.
        assert_eq!(r.h("cache-control").as_deref(), Some("private, no-cache"));
        serde_json::from_str::<Value>(&r.body).unwrap()["version"].clone()
    };
    let first = put();
    assert!(first.is_u64(), "{first}");
    assert_eq!(put(), Value::Null);
    assert_eq!(audited_rows(&s, "acme", "upload").len(), 1);
    upload_text(&s, "acme", "docs/hello.txt", "hello");
    assert_eq!(audited_rows(&s, "acme", "upload").len(), 1);
    upload_text(&s, "acme", "docs/other.txt", "hello, again");
    assert_eq!(audited_rows(&s, "acme", "upload").len(), 2);
}

fn sha(s: &str) -> String {
    pkgpod_base::Digest::of(s.as_bytes()).hex()
}

/// A GET (or another method) of `url` with headers `h`: its status, its
/// headers and its body.
fn fetch(
    method: reqwest::Method,
    url: &str,
    h: &[(&str, &str)],
) -> (u16, reqwest::header::HeaderMap, String) {
    let mut r = reqwest::blocking::Client::new().request(method, url);
    for (k, v) in h {
        r = r.header(*k, *v);
    }
    let r = r.send().unwrap();
    let (st, hs) = (r.status().as_u16(), r.headers().clone());
    (st, hs, r.text().unwrap_or_default())
}

fn disposition(h: &reqwest::header::HeaderMap) -> String {
    h.get("content-disposition")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

/// A path a file_history rule matches keeps its files' versions: an
/// upload replaces the file without replace, the CLI gives the file's
/// own (dated) name as its download name, and each version is served by
/// its number, a date and its name in the directory, with ranges,
/// conditions and HEAD as any file, and Content-Disposition; sums are
/// made where no file is; the listing links the versions' page; the
/// oldest beyond the rule's count go, the rest stay through retention
/// and garbage collection, and through the file's removal. A path no
/// rule matches still needs replace.
#[test]
fn history_uploads_keep_versions_served_by_number_date_and_name() {
    let s = Server::start();
    s.add_repo(
        "storage files visibility=public keep_versions=0 keep_days=0 file_history=monthly/=3,status/=1",
    );
    let dir = s.dir.path().join("up");
    std::fs::create_dir_all(&dir).unwrap();
    let months = ["20261001", "20261101", "20261201", "20270101"];
    for m in months {
        let f = dir.join(format!("hello-{m}.img.xz"));
        std::fs::write(&f, format!("image {m}")).unwrap();
        s.cli(&[
            "upload",
            "storage",
            f.to_str().unwrap(),
            "-s",
            "path=monthly/acme/hello.img.xz",
        ])
        .unwrap();
    }
    let base = s.url("/storage/monthly/acme/");
    let at = |p: &str| format!("{base}{p}");
    let get = |p: &str| fetch(reqwest::Method::GET, &at(p), &[]);
    let named = |m: &str| format!("hello-{m}.img.xz");
    let attach = |m: &str| {
        let n = named(m);
        format!("attachment; filename=\"{n}\"; filename*=UTF-8''{n}")
    };

    // The current file, by its download name.
    let (st, h, body) = get("hello.img.xz");
    assert_eq!((st, body.as_str()), (200, "image 20270101"));
    assert_eq!(disposition(&h), attach("20270101"));
    // A version by its number, its name's date, its name: the oldest
    // went (3 kept, the current one counted).
    for (p, m) in [
        ("hello.img.xz?version=2", "20261101"),
        ("hello.img.xz?version=20261201", "20261201"),
        ("hello-20261101.img.xz", "20261101"),
        ("hello-20270101.img.xz", "20270101"),
    ] {
        let (st, h, body) = get(p);
        assert_eq!((st, body), (200, format!("image {m}")), "{p}");
        assert_eq!(disposition(&h), attach(m), "{p}");
        assert_eq!(
            h["etag"],
            format!("\"{}\"", sha(&format!("image {m}"))),
            "{p}"
        );
    }
    for gone in [
        "hello.img.xz?version=1",
        "hello.img.xz?version=20261001",
        "hello-20261001.img.xz",
        "hello.img.xz?version=x",
    ] {
        assert!(matches!(get(gone).0, 404 | 400), "{gone}");
    }
    // Ranges, conditions and HEAD as for a file.
    let v2 = at("hello.img.xz?version=2");
    let (st, _, body) = fetch(reqwest::Method::GET, &v2, &[("range", "bytes=6-")]);
    assert_eq!((st, body.as_str()), (206, "20261101"));
    let etag = format!("\"{}\"", sha("image 20261101"));
    let (st, _, _) = fetch(reqwest::Method::GET, &v2, &[("if-none-match", &etag)]);
    assert_eq!(st, 304);
    let (st, h, body) = fetch(reqwest::Method::HEAD, &v2, &[]);
    assert_eq!((st, body.as_str()), (200, ""));
    assert_eq!(h["content-length"], "14");

    // Sums where no file is: the current one's, a version's, by its
    // address too; a directory's.
    let line = |m: &str, n: &str| format!("{}  {n}\n", sha(&format!("image {m}")));
    assert_eq!(
        get("hello.img.xz.sha256").2,
        line("20270101", &named("20270101"))
    );
    assert_eq!(
        get("hello.img.xz.sha256?version=3").2,
        line("20261201", &named("20261201"))
    );
    assert_eq!(
        get("hello-20261101.img.xz.sha256").2,
        line("20261101", &named("20261101"))
    );
    assert_eq!(get("SHA256SUMS").2, line("20270101", "hello.img.xz"));
    assert_eq!(get("nothing.sha256").0, 404);

    // The listing links the versions' page.
    let (_, _, list) = get("");
    assert!(
        list.contains("href=\"hello.img.xz?versions\">3 versions</a>"),
        "{list}"
    );
    let (st, _, page) = get("hello.img.xz?versions");
    assert_eq!(st, 200);
    for m in ["20261101", "20261201", "20270101"] {
        assert!(page.contains(&named(m)), "{m}: {page}");
    }
    assert!(
        page.contains("(current)") && page.contains("?version=2"),
        "{page}"
    );

    // The API and the CLI: newest first, the current one marked.
    let h = s.json(&["history", "list", "storage", "monthly/acme/hello.img.xz"]);
    let seqs: Vec<(i64, bool, String)> = h["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["seq"].as_i64().unwrap(),
                v["current"].as_bool().unwrap(),
                v["date"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        seqs,
        [
            (4, true, "20270101".to_string()),
            (3, false, "20261201".into()),
            (2, false, "20261101".into())
        ]
    );
    let out = s
        .cli(&["history", "list", "storage", "monthly/acme/hello.img.xz"])
        .unwrap();
    assert!(
        out.contains("4 *") && out.contains(&named("20261101")),
        "{out}"
    );
    assert!(
        s.cli(&["history", "list", "storage", "monthly/none"])
            .is_err()
    );

    // A path of status/ keeps one: replaced freely, nothing kept; one
    // no rule matches needs replace.
    let tok = s.mktoken("ci --repos storage --write");
    let put = |p: &str, b: &str| put_with(&s.url(&format!("/storage/{p}")), ("token", &tok), b);
    assert_eq!(put("status/now.json", "1").0, 201);
    assert_eq!(put("status/now.json", "2").0, 201);
    let h = s.json(&["history", "list", "storage", "status/now.json"]);
    assert_eq!(h["versions"].as_array().unwrap().len(), 1);
    assert_eq!(put("other/x.txt", "1").0, 201);
    assert_eq!(put("other/x.txt", "2").0, 409);
    // A name given on a PUT.
    let (st, body) = put("status/named.txt?name=named-20261201.txt", "n");
    assert_eq!(st, 201, "{body}");
    let (_, h, _) = fetch(
        reqwest::Method::GET,
        &s.url("/storage/status/named.txt"),
        &[],
    );
    assert!(disposition(&h).contains("named-20261201.txt"), "{h:?}");

    // Retention keeps the current version only; garbage collection
    // leaves the versions' blobs.
    s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    assert_eq!(
        s.json(&["versions", "storage"]).as_array().unwrap().len(),
        1
    );
    assert_eq!(get("hello.img.xz?version=2").2, "image 20261101");

    // Removed, the file keeps its versions, listed by the API (none
    // current), not in the directory.
    s.cli(&["rm", "storage", "monthly/acme/hello.img.xz", "-y"])
        .unwrap();
    assert_eq!(get("hello.img.xz").0, 404);
    assert_eq!(get("hello.img.xz?version=4").2, "image 20270101");
    assert_eq!(get("hello-20261201.img.xz").2, "image 20261201");
    let h = s.json(&["history", "list", "storage", "monthly/acme/hello.img.xz"]);
    let v = h["versions"].as_array().unwrap();
    assert_eq!(v.len(), 3);
    assert!(v.iter().all(|v| v["current"] == false), "{h}");
    assert!(!get("").2.contains("hello"));
}

/// fold-dates turns an imported tree of dated files into versions: each
/// directory's files that differ only by a date become the file named
/// without it, newest current; their dated addresses still answer what
/// they did (a dated .sha256 too), and later uploads to the undated
/// path go on numbering them.
#[test]
fn history_fold_dates_turns_dated_files_into_versions() {
    let s = Server::start();
    // A rule already there: the dated files keep no versions of their
    // own once folded.
    s.add_repo("storage files visibility=public file_history=m/=0");
    let tok = s.mktoken("ci --repos storage --write");
    let put = |p: &str, b: &str| {
        let (st, body) = put_with(&s.url(&format!("/storage/{p}")), ("token", &tok), b);
        assert_eq!(st, 201, "{p}: {body}");
    };
    for m in ["20261001", "20261101", "20261201"] {
        put(&format!("m/acme/hello-{m}.img"), &format!("image {m}"));
        put(&format!("m/acme/hello-{m}.img.sha256"), &format!("sum {m}"));
    }
    put("m/acme/readme.txt", "plain");
    let out = s
        .cli(&["op", "storage", "fold-dates", "path=m", "-y"])
        .unwrap();
    assert!(
        out.contains("folded 6 dated file(s) into 2 file(s) with versions"),
        "{out}"
    );
    let get = |p: &str| {
        fetch(
            reqwest::Method::GET,
            &s.url(&format!("/storage/m/acme/{p}")),
            &[],
        )
    };
    let (st, h, body) = get("hello.img");
    assert_eq!((st, body.as_str()), (200, "image 20261201"));
    assert!(
        disposition(&h).contains("filename=\"hello-20261201.img\""),
        "{h:?}"
    );
    for m in ["20261001", "20261101", "20261201"] {
        assert_eq!(get(&format!("hello-{m}.img")).2, format!("image {m}"));
        assert_eq!(get(&format!("hello-{m}.img.sha256")).2, format!("sum {m}"));
    }
    assert_eq!(get("hello.img.sha256").2, "sum 20261201");
    assert_eq!(get("readme.txt").2, "plain");
    let list = get("").2;
    assert!(!list.contains("hello-2026"), "{list}");
    assert!(list.contains("3 versions"), "{list}");
    // Nothing more to fold, nor a version left at a dated path.
    assert!(s.cli(&["op", "storage", "fold-dates", "-y"]).is_err());
    for p in [
        "m/acme/hello-20261101.img",
        "m/acme/hello-20261101.img.sha256",
    ] {
        let e = s.cli(&["history", "list", "storage", p]).unwrap_err();
        assert!(e.contains("nor versions of it"), "{p}: {e}");
    }

    // The next month goes to the undated path.
    let f = s.dir.path().join("hello-20270101.img");
    std::fs::write(&f, "image 20270101").unwrap();
    s.cli(&[
        "upload",
        "storage",
        f.to_str().unwrap(),
        "-s",
        "path=m/acme/hello.img",
    ])
    .unwrap();
    let h = s.json(&["history", "list", "storage", "m/acme/hello.img"]);
    let names: Vec<&str> = h["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "hello-20270101.img",
            "hello-20261201.img",
            "hello-20261101.img",
            "hello-20261001.img"
        ]
    );
    assert_eq!(get("hello-20261001.img").2, "image 20261001");
    assert_eq!(get("hello.img?version=4").2, "image 20270101");
}

/// A version is a content and a download name: fold-dates gives each
/// dated file a version of its own, those whose content is the one
/// before them too (a monthly file that did not change), so each dated
/// address still answers, its own name in Content-Disposition.
#[test]
fn history_fold_dates_keeps_each_dated_file_of_one_content() {
    let s = Server::start();
    s.add_repo("storage files visibility=public file_history=m/=0");
    let tok = s.mktoken("ci --repos storage --write");
    let months = [
        ("20260803", "a"),
        ("20260901", "a"),
        ("20261001", "b"),
        ("20261101", "b"),
    ];
    for (m, body) in months {
        let p = format!("/storage/m/acme/hello-{m}.manifest");
        let (st, out) = put_with(&s.url(&p), ("token", &tok), body);
        assert_eq!(st, 201, "{m}: {out}");
    }
    let out = s
        .cli(&["op", "storage", "fold-dates", "path=m", "-y"])
        .unwrap();
    assert!(
        out.contains("folded 4 dated file(s) into 1 file(s) with versions"),
        "{out}"
    );
    let get = |p: &str| {
        fetch(
            reqwest::Method::GET,
            &s.url(&format!("/storage/m/acme/{p}")),
            &[],
        )
    };
    for (m, body) in months {
        let n = format!("hello-{m}.manifest");
        let (st, h, got) = get(&n);
        assert_eq!((st, got.as_str()), (200, body), "{n}");
        assert!(
            disposition(&h).contains(&format!("filename=\"{n}\"")),
            "{n}: {h:?}"
        );
    }
    let (_, h, got) = get("hello.manifest");
    assert_eq!(got, "b");
    assert!(
        disposition(&h).contains("filename=\"hello-20261101.manifest\""),
        "{h:?}"
    );
    let h = s.json(&["history", "list", "storage", "m/acme/hello.manifest"]);
    let v: Vec<(i64, &str, bool)> = h["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["seq"].as_i64().unwrap(),
                v["name"].as_str().unwrap(),
                v["current"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        v,
        [
            (4, "hello-20261101.manifest", true),
            (3, "hello-20261001.manifest", false),
            (2, "hello-20260901.manifest", false),
            (1, "hello-20260803.manifest", false),
        ]
    );
    assert_eq!(get("hello.manifest?version=20260901").2, "a");
}

/// An upload of the content a path already holds under another
/// download name, where a rule keeps the path's versions, is a version
/// of its own: the file is served by its new name, the old name still
/// answers, nothing else of the file changes. The same name again, or
/// no name, leaves it unchanged; so does another name at a path no rule
/// matches.
#[test]
fn history_uploads_of_one_content_under_a_new_name_add_a_version() {
    let s = Server::start();
    s.add_repo("storage files visibility=public file_history=monthly/=0");
    let dir = s.dir.path().join("up");
    std::fs::create_dir_all(&dir).unwrap();
    let up = |m: &str, extra: &[&str]| {
        let f = dir.join(format!("hello-{m}.manifest"));
        std::fs::write(&f, "same").unwrap();
        let mut a = vec![
            "upload",
            "storage",
            f.to_str().unwrap(),
            "-s",
            "path=monthly/acme/hello.manifest",
        ];
        for x in extra {
            a.extend(["-s", x]);
        }
        s.cli(&a).unwrap()
    };
    up(
        "20260803",
        &["content_type=text/plain", "meta.board=acme-1"],
    );
    let out = up("20260901", &["content_type=application/json"]);
    assert!(
        out.contains("the same content, now named hello-20260901.manifest"),
        "{out}"
    );
    let url = |p: &str| s.url(&format!("/storage/monthly/acme/{p}"));
    let get = |p: &str| fetch(reqwest::Method::GET, &url(p), &[]);
    let (st, h, body) = get("hello.manifest");
    assert_eq!((st, body.as_str()), (200, "same"));
    assert!(
        disposition(&h).contains("filename=\"hello-20260901.manifest\""),
        "{h:?}"
    );
    // Its name alone changed: the metadata it had stays.
    assert_eq!(h["content-type"], "text/plain");
    assert_eq!(h["x-pkgpod-meta-board"], "acme-1");
    for m in ["20260803", "20260901"] {
        let n = format!("hello-{m}.manifest");
        let (st, h, body) = get(&n);
        assert_eq!((st, body.as_str()), (200, "same"), "{n}");
        assert!(
            disposition(&h).contains(&format!("filename=\"{n}\"")),
            "{n}"
        );
    }
    let names = || -> Vec<String> {
        let h = s.json(&["history", "list", "storage", "monthly/acme/hello.manifest"]);
        h["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap().to_string())
            .collect()
    };
    let both = ["hello-20260901.manifest", "hello-20260803.manifest"];
    assert_eq!(names(), both);
    // The same name again, or none (a plain PUT): unchanged.
    let out = up("20260901", &[]);
    assert!(out.contains("unchanged"), "{out}");
    let tok = s.mktoken("ci --repos storage --write");
    let (st, out) = put_with(&url("hello.manifest"), ("token", &tok), "same");
    assert_eq!(st, 201, "{out}");
    assert_eq!(names(), both);
    // The path's own name is a name too: the dated one goes from the
    // file, which keeps its versions.
    let (st, out) = put_with(
        &url("hello.manifest?name=hello.manifest"),
        ("token", &tok),
        "same",
    );
    assert_eq!(st, 201, "{out}");
    assert_eq!(
        names(),
        [
            "hello.manifest",
            "hello-20260901.manifest",
            "hello-20260803.manifest"
        ]
    );
    assert_eq!(disposition(&get("hello.manifest").1), "");
    assert_eq!(get("hello-20260901.manifest").2, "same");
    // A path no rule matches: unchanged, its name too.
    let other = |q: &str| {
        put_with(
            &s.url(&format!("/storage/other/x.txt{q}")),
            ("token", &tok),
            "x",
        )
    };
    assert_eq!(other("?name=x-1.txt").0, 201);
    assert_eq!(other("?name=x-2.txt").0, 201);
    let (_, h, _) = fetch(reqwest::Method::GET, &s.url("/storage/other/x.txt"), &[]);
    assert!(disposition(&h).contains("x-1.txt"), "{h:?}");
}

/// One version of a file is deleted by its number (S3's
/// DeleteObjectVersion), by the API and `pkgpod history rm`: a
/// writer's, with an audit row; its addresses answer 404 after. The
/// file there now is not deleted so (409) until it is removed; a
/// number deleted is not given again; what is not a version's number,
/// or names none, is refused.
#[test]
fn history_delete_takes_one_version_never_the_current_file() {
    let s = Server::start();
    s.add_repo("storage files visibility=public file_history=monthly/=0");
    let dir = s.dir.path().join("up");
    std::fs::create_dir_all(&dir).unwrap();
    for (m, body) in [
        ("20261001", "one"),
        ("20261101", "two"),
        ("20261201", "three"),
    ] {
        let f = dir.join(format!("hello-{m}.img"));
        std::fs::write(&f, body).unwrap();
        s.cli(&[
            "upload",
            "storage",
            f.to_str().unwrap(),
            "-s",
            "path=monthly/acme/hello.img",
        ])
        .unwrap();
    }
    let path = "monthly/acme/hello.img";
    let seqs = || -> Vec<i64> {
        let h = s.json(&["history", "list", "storage", path]);
        h["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["seq"].as_i64().unwrap())
            .collect()
    };
    let rm = |n: &str| s.cli(&["history", "rm", "storage", path, n, "-y"]);
    let e = rm("3").unwrap_err();
    assert!(e.contains("remove or replace the file first"), "{e}");
    let out = rm("2").unwrap();
    assert!(
        out.contains(&format!(
            "deleted version 2 of {path} (hello-20261101.img, sha256 {})",
            sha("two")
        )),
        "{out}"
    );
    assert_eq!(seqs(), [3, 1]);
    let get = |p: &str| {
        let url = s.url(&format!("/storage/monthly/acme/{p}"));
        fetch(reqwest::Method::GET, &url, &[]).0
    };
    for gone in [
        "hello.img?version=2",
        "hello-20261101.img",
        "hello.img?version=20261101",
    ] {
        assert_eq!(get(gone), 404, "{gone}");
    }
    assert_eq!(get("hello-20261001.img"), 200);
    let rows = audited_rows(&s, "storage", "file version delete");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].contains("hello-20261101.img"), "{rows:?}");
    for (n, says) in [("2", "keeps no version 2"), ("9", "keeps no version 9")] {
        let e = rm(n).unwrap_err();
        assert!(e.contains(says), "{n}: {e}");
    }

    // By the API: a reader may not, nor (lane d, P10b) a writer: its
    // admins who may destroy do; a number it must be.
    let api = |q: &str| format!("{}/api/v1/repos/storage/history?path={path}{q}", s.api);
    let reader = s.mktoken("reader --repos storage");
    let r = send_as(
        reqwest::Method::DELETE,
        &api("&version=1"),
        Who::Bearer(&reader),
        "",
    );
    assert_eq!(r.status, 403, "{}", r.body);
    let writer = s.mktoken("ci --repos storage --write");
    let r = send_as(
        reqwest::Method::DELETE,
        &api("&version=1"),
        Who::Bearer(&writer),
        "",
    );
    assert_eq!(r.status, 403, "{}", r.body);
    let pw = admin_password(&s);
    for q in ["&version=x", "&version=0", ""] {
        let r = send_as(reqwest::Method::DELETE, &api(q), Who::Pw("admin", &pw), "");
        assert_eq!(r.status, 400, "{q}: {}", r.body);
    }
    assert_eq!(seqs(), [3, 1]);

    // Removed, the file's newest version may go; its number is not
    // given again.
    s.cli(&["rm", "storage", path, "-y"]).unwrap();
    rm("3").unwrap();
    assert_eq!(seqs(), [1]);
    let (st, out) = put_with(
        &s.url(&format!("/storage/{path}")),
        ("token", &writer),
        "four",
    );
    assert_eq!(st, 201, "{out}");
    assert_eq!(seqs(), [4, 1]);
    assert_eq!(get("hello.img?version=4"), 200);
    assert_eq!(get("hello.img?version=3"), 404);
}

/// An upload's content_type, cache_control and meta.<key> parameters
/// stay with the file and each of its versions: served as its
/// Content-Type, Cache-Control (on a 304 too, made private where the
/// repository is) and X-Pkgpod-Meta-<key>, shown by the listing, the
/// versions' page, the API, `pkgpod ls` and `pkgpod history`. What would
/// not make a header, or says who may keep the file, is refused; the
/// same content again changes nothing, its metadata neither.
#[test]
fn meta_uploads_keep_type_cache_and_keys_served_listed_and_versioned() {
    let s = Server::start();
    s.add_repo("storage files visibility=public file_history=monthly/=3");
    let f = s.dir.path().join("hello-20261201.img.xz");
    std::fs::write(&f, "image 20261201").unwrap();
    let upload = |extra: &[&str]| {
        let mut a = vec![
            "upload",
            "storage",
            f.to_str().unwrap(),
            "-s",
            "path=monthly/acme/hello.img.xz",
        ];
        for x in extra {
            a.extend(["-s", x]);
        }
        s.cli(&a)
    };
    upload(&[
        "content_type=application/x-xz",
        "cache_control=max-age=60",
        "meta.board=acme-1",
        "meta.OS=noble",
    ])
    .unwrap();
    let url = s.url("/storage/monthly/acme/hello.img.xz");
    let header = |h: &reqwest::header::HeaderMap, k: &str| {
        h.get(k)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default()
    };
    let served = |h: &reqwest::header::HeaderMap| {
        [
            "content-type",
            "cache-control",
            "x-pkgpod-meta-board",
            "x-pkgpod-meta-os",
        ]
        .map(|k| header(h, k))
    };
    let first = ["application/x-xz", "max-age=60", "acme-1", "noble"].map(String::from);
    for (m, h) in [
        (reqwest::Method::GET, vec![]),
        (reqwest::Method::HEAD, vec![]),
        (reqwest::Method::GET, vec![("range", "bytes=6-")]),
    ] {
        let (st, hs, _) = fetch(m.clone(), &url, &h);
        assert!(matches!(st, 200 | 206), "{m} {h:?}: {st}");
        assert_eq!(served(&hs), first, "{m} {h:?}");
    }
    let etag = format!("\"{}\"", sha("image 20261201"));
    let (st, hs, _) = fetch(reqwest::Method::GET, &url, &[("if-none-match", &etag)]);
    assert_eq!(st, 304);
    assert_eq!(header(&hs, "cache-control"), "max-age=60");
    assert_eq!(header(&hs, "x-pkgpod-meta-board"), "");

    // Bad metadata is refused, and changes nothing.
    for bad in [
        "content_type=xz",
        "cache_control=public, max-age=60",
        "cache_control=x-mine",
        "meta.a_b=1",
        "meta.board=a\u{7f}b",
    ] {
        let e = upload(&[bad]).unwrap_err();
        assert!(e.contains("monthly/acme/hello.img.xz"), "{bad}: {e}");
    }
    // The same content again, with other metadata: unchanged.
    let out = upload(&["content_type=text/plain"]).unwrap();
    assert!(out.contains("unchanged"), "{out}");
    assert_eq!(served(&fetch(reqwest::Method::GET, &url, &[]).1), first);

    // A PUT of new content with its own: the version before keeps its.
    let tok = s.mktoken("ci --repos storage --write");
    let (st, body) = put_with(
        &format!("{url}?content_type=text/plain;%20charset=utf-8&meta.board=acme-2"),
        ("token", &tok),
        "image 20270101",
    );
    assert_eq!(st, 201, "{body}");
    let (_, hs, body) = fetch(reqwest::Method::GET, &url, &[]);
    assert_eq!(body, "image 20270101");
    assert_eq!(
        served(&hs),
        ["text/plain; charset=utf-8", "no-cache", "acme-2", ""].map(String::from)
    );
    let (_, hs, body) = fetch(reqwest::Method::GET, &format!("{url}?version=1"), &[]);
    assert_eq!(body, "image 20261201");
    assert_eq!(served(&hs), first);
    let (_, hs, _) = fetch(
        reqwest::Method::GET,
        &s.url("/storage/monthly/acme/hello-20261201.img.xz"),
        &[],
    );
    assert_eq!(served(&hs), first);

    // Shown: the listing, the versions' page, the API, ls and history.
    let (_, _, list) = fetch(reqwest::Method::GET, &s.url("/storage/monthly/acme/"), &[]);
    assert!(
        list.contains("<span class=\"tag\">text/plain; charset=utf-8 · board=acme-2</span>"),
        "{list}"
    );
    let (_, _, page) = fetch(reqwest::Method::GET, &format!("{url}?versions"), &[]);
    assert!(
        page.contains(
            "content_type=application/x-xz cache_control=max-age=60 meta.board=acme-1 meta.os=noble"
        ),
        "{page}"
    );
    let tree = s.json(&["ls", "storage", "monthly/acme"]);
    assert_eq!(
        tree["entries"][0]["meta"]["meta"],
        json!({"board": "acme-2"}),
        "{tree}"
    );
    let out = s.cli(&["ls", "storage", "monthly/acme"]).unwrap();
    assert!(
        out.contains("content_type=text/plain; charset=utf-8 meta.board=acme-2"),
        "{out}"
    );
    let h = s.json(&["history", "list", "storage", "monthly/acme/hello.img.xz"]);
    assert_eq!(
        h["versions"][1]["meta"]["content_type"], "application/x-xz",
        "{h}"
    );
    assert_eq!(h["versions"][1]["meta"]["meta"]["os"], "noble", "{h}");
    let out = s
        .cli(&["history", "list", "storage", "monthly/acme/hello.img.xz"])
        .unwrap();
    assert!(out.contains("meta.os=noble"), "{out}");

    // In a private repository, its Cache-Control is kept from shared
    // caches.
    s.add_repo("hidden files");
    let (st, body) = put_with(
        &s.url("/hidden/hello.txt?cache_control=max-age=60,immutable"),
        ("token", &s.mktoken("ci2 --repos hidden --write")),
        "hello",
    );
    assert_eq!(st, 201, "{body}");
    let r = send_as(
        reqwest::Method::GET,
        &s.url("/hidden/hello.txt"),
        Who::Bearer(&tok_for(&s, "hidden")),
        "",
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.h("cache-control").as_deref(),
        Some("private, max-age=60, immutable")
    );
}

/// A token that reads `repo`.
fn tok_for(s: &Server, repo: &str) -> String {
    s.mktoken(&format!("reader-{repo} --repos {repo}"))
}

/// `m url` with token `tok`, headers `h` and body `body`: its status,
/// body and headers.
fn send_with(
    m: reqwest::Method,
    url: &str,
    tok: &str,
    h: &[(&str, &str)],
    body: reqwest::blocking::Body,
) -> (u16, String, reqwest::header::HeaderMap) {
    let mut r = reqwest::blocking::Client::new()
        .request(m, url)
        .bearer_auth(tok)
        .body(body);
    for (k, v) in h {
        r = r.header(*k, *v);
    }
    let r = r.send().unwrap();
    let (st, hs) = (r.status().as_u16(), r.headers().clone());
    (st, r.text().unwrap_or_default(), hs)
}

/// An upload is checked against the sha256 its client sends (a PUT's
/// X-Checksum-Sha256 or ?sha256=, the API's sha256, one for each file
/// of a form): what did not arrive as sent is refused, 400, and the
/// repository keeps nothing of it. The CLI sends each file's.
#[test]
fn meta_checksums_refuse_what_did_not_arrive() {
    let s = Server::start();
    s.add_repo("tools files");
    let tok = s.mktoken("ci --repos tools --write");
    let put = |p: &str, h: &[(&str, &str)], body: &str| {
        let (st, b, _) = send_with(
            reqwest::Method::PUT,
            &s.url(&format!("/tools/{p}")),
            &tok,
            h,
            body.to_string().into(),
        );
        (st, b)
    };
    let there = |p: &str| {
        send_with(
            reqwest::Method::GET,
            &s.url(&format!("/tools/{p}")),
            &tok,
            &[],
            "".into(),
        )
        .0
    };
    let (hello, other) = (sha("hello"), sha("other"));
    assert_eq!(
        put("a.txt", &[("x-checksum-sha256", &hello)], "hello").0,
        201
    );
    let (st, body) = put("b.txt", &[("x-checksum-sha256", &other)], "hello");
    assert_eq!(st, 400, "{body}");
    assert!(
        body.contains(&format!("arrived with sha256 {hello}, not {other}")),
        "{body}"
    );
    assert_eq!(put(&format!("b.txt?sha256={other}"), &[], "hello").0, 400);
    assert_eq!(
        put(
            &format!("b.txt?sha256={hello}"),
            &[("x-checksum-sha256", &other)],
            "hello"
        )
        .0,
        400
    );
    assert_eq!(put("b.txt?sha256=abc", &[], "hello").0, 400);
    assert_eq!(there("b.txt"), 404);
    assert_eq!(put(&format!("b.txt?sha256={hello}"), &[], "hello").0, 201);

    // The API: a raw body, a form of several files (one sum each).
    let api = |q: &str, body: reqwest::blocking::Body, h: &[(&str, &str)]| {
        let (st, b, _) = send_with(
            reqwest::Method::POST,
            &format!("{}/api/v1/repos/tools/upload?{q}", s.api),
            &tok,
            h,
            body,
        );
        (st, b)
    };
    let (st, body) = api(&format!("path=c.txt&sha256={other}"), "hello".into(), &[]);
    assert_eq!(st, 400, "{body}");
    assert_eq!(there("c.txt"), 404);
    let form = |sums: &str| {
        let f = reqwest::blocking::multipart::Form::new()
            .text("sha256", sums.to_string())
            .part(
                "file",
                reqwest::blocking::multipart::Part::bytes(b"hello".to_vec()).file_name("d1.txt"),
            )
            .part(
                "file",
                reqwest::blocking::multipart::Part::bytes(b"other".to_vec()).file_name("d2.txt"),
            );
        let r = reqwest::blocking::Client::new()
            .post(format!("{}/api/v1/repos/tools/upload?path=d/", s.api))
            .bearer_auth(&tok)
            .multipart(f)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for bad in [hello.clone(), format!("{other},{hello}")] {
        let (st, body) = form(&bad);
        assert_eq!(st, 400, "{bad}: {body}");
    }
    assert_eq!(there("d/d1.txt"), 404);
    let (st, body) = form(&format!("{hello},{other}"));
    assert_eq!(st, 200, "{body}");
    assert_eq!(there("d/d2.txt"), 200);

    // The CLI sends each file's sum; one given with -s goes as given.
    let f = s.dir.path().join("e.txt");
    std::fs::write(&f, "hello").unwrap();
    let e = s
        .cli(&[
            "upload",
            "tools",
            f.to_str().unwrap(),
            "-s",
            &format!("sha256={other}"),
        ])
        .unwrap_err();
    assert!(
        e.contains("exit status: 2") && e.contains("arrived with sha256"),
        "{e}"
    );
    s.cli(&["upload", "tools", f.to_str().unwrap()]).unwrap();
    let g = s.dir.path().join("g.txt");
    std::fs::write(&g, "other").unwrap();
    s.cli(&[
        "upload",
        "tools",
        f.to_str().unwrap(),
        g.to_str().unwrap(),
        "-s",
        "path=h/",
    ])
    .unwrap();
    assert_eq!(there("h/g.txt"), 200);
}

/// Conditional uploads as S3 takes a conditional PUT: If-None-Match: *
/// stores only where nothing is at the path (the same content there too
/// is refused), If-Match only where the file is one it names, which it
/// then replaces without replace; otherwise 412, nothing stored. The
/// API takes them as headers or as if_absent and if_match; the CLI as
/// --if-absent and --if-match (exit code 3 when refused). Another
/// format refuses them.
#[test]
fn meta_conditional_uploads_store_only_as_asked() {
    let s = Server::start();
    s.add_repo("tools files");
    s.add_repo("jars maven");
    let tok = s.mktoken("ci --repos tools,jars --write");
    let put = |p: &str, h: &[(&str, &str)], body: &str| {
        let (st, b, _) = send_with(
            reqwest::Method::PUT,
            &s.url(&format!("/tools/{p}")),
            &tok,
            h,
            body.to_string().into(),
        );
        (st, b)
    };
    let get = |p: &str| {
        let (st, b, h) = send_with(
            reqwest::Method::GET,
            &s.url(&format!("/tools/{p}")),
            &tok,
            &[],
            "".into(),
        );
        (st, b, h)
    };
    let absent = [("if-none-match", "*")];
    assert_eq!(put("a.txt", &absent, "one").0, 201);
    for body in ["one", "two"] {
        let (st, b) = put("a.txt", &absent, body);
        assert_eq!(st, 412, "{b}");
        assert!(
            b.contains("precondition_failed") && b.contains("a.txt is there already"),
            "{b}"
        );
    }
    let (_, body, h) = get("a.txt");
    assert_eq!(body, "one");
    let etag = h["etag"].to_str().unwrap().to_string();
    assert_eq!(put("a.txt", &[("if-match", &sha("two"))], "two").0, 412);
    assert_eq!(put("none.txt", &[("if-match", "*")], "two").0, 412);
    assert_eq!(get("none.txt").0, 404);
    // A match replaces the file, though uploads may not overwrite.
    assert_eq!(put("a.txt", &[("if-match", &etag)], "two").0, 201);
    assert_eq!(get("a.txt").1, "two");
    assert_eq!(put("a.txt", &[("if-match", "*")], "three").0, 201);
    assert_eq!(put("a.txt", &[], "four").0, 409);
    for bad in [("if-none-match", "\"abc\""), ("if-match", "abc")] {
        assert_eq!(put("a.txt", &[bad], "four").0, 400, "{bad:?}");
    }
    assert_eq!(get("a.txt").1, "three");

    // The API: by header, or by parameter.
    let api = |repo: &str, q: &str, h: &[(&str, &str)], body: &str| {
        let (st, b, _) = send_with(
            reqwest::Method::POST,
            &format!("{}/api/v1/repos/{repo}/upload?{q}", s.api),
            &tok,
            h,
            body.to_string().into(),
        );
        (st, b)
    };
    assert_eq!(api("tools", "path=b.txt", &absent, "one").0, 200);
    assert_eq!(api("tools", "path=b.txt", &absent, "one").0, 412);
    assert_eq!(api("tools", "path=b.txt&if_absent=true", &[], "two").0, 412);
    let q = format!("path=b.txt&if_match={}", sha("one"));
    assert_eq!(api("tools", &q, &[], "two").0, 200);
    assert_eq!(get("b.txt").1, "two");
    let (st, b) = api("jars", "filename=hello-1.0.0.jar", &absent, "jar");
    assert_eq!(st, 400, "{b}");
    assert!(b.contains("files repositories only"), "{b}");

    // The CLI.
    let f = s.dir.path().join("hello.txt");
    std::fs::write(&f, "hello").unwrap();
    let up = |extra: &[&str]| {
        let mut a = vec![
            "upload",
            "tools",
            f.to_str().unwrap(),
            "-s",
            "path=c/hello.txt",
        ];
        a.extend_from_slice(extra);
        s.cli(&a)
    };
    up(&["--if-absent"]).unwrap();
    let e = up(&["--if-absent"]).unwrap_err();
    assert!(
        e.contains("exit status: 3") && e.contains("c/hello.txt is there already"),
        "{e}"
    );
    std::fs::write(&f, "hello, again").unwrap();
    let e = up(&["--if-match", &sha("other")]).unwrap_err();
    assert!(e.contains("exit status: 3"), "{e}");
    up(&["--if-match", &sha("hello")]).unwrap();
    assert_eq!(get("c/hello.txt").1, "hello, again");
    let e = s
        .cli(&[
            "upload",
            "tools",
            f.to_str().unwrap(),
            f.to_str().unwrap(),
            "--if-match",
            "*",
        ])
        .unwrap_err();
    assert!(e.contains("exit status: 2"), "{e}");
}

// Lane c (P10e).
/// Browse links a file's versions where more than one is kept: their
/// list marks the current one, and the repository's admins who may
/// delete for good delete another there, asked first. A writer is shown
/// no Delete… and refused it; an admin who may not delete for good sees
/// it off and why, and is refused it; the current one is not deleted so.
#[test]
fn console_file_versions_listed_and_one_deleted() {
    let s = Server::start();
    s.add_repo("storage files file_history=m/=0");
    for body in ["one", "two", "three"] {
        s.upload_text("storage", "m/a.txt", body);
    }
    s.add_user("writer", &[("storage", "write")]);
    s.add_user("lead", &[]);
    s.pkgpod("grant set storage user:lead admin --no-destroy");
    let seqs = || -> Vec<i64> {
        let h = s.json(&["history", "list", "storage", "m/a.txt"]);
        let v = h["versions"].as_array().unwrap().iter();
        v.map(|v| v["seq"].as_i64().unwrap()).collect()
    };
    let boss = Console::admin(&s, "boss");
    let tree = boss.text("/r/storage/tree?path=m");
    assert!(
        tree.contains("hx-get=\"/r/storage/history?path=m") && tree.contains("Versions (3)"),
        "{tree}"
    );
    let list = boss.text("/r/storage/history?path=m/a.txt");
    assert!(list.contains("Versions of m/a.txt"), "{list}");
    assert_eq!(
        list.matches("<span class=\"state ok\">Current</span>")
            .count(),
        1
    );
    assert_eq!(list.matches(">Delete…</button>").count(), 2, "{list}");

    let writer = Console::login(&s, "writer", "writer-password");
    let mine = writer.text("/r/storage/history?path=m/a.txt");
    assert!(
        mine.contains("Versions of m/a.txt") && !mine.contains("Delete…"),
        "{mine}"
    );
    let one = [("path", "m/a.txt"), ("version", "1")];
    let said = writer.send_confirmed("/c/r/storage/history/delete", &one);
    assert!(said.contains("class=\"error\""), "{said}");

    let lead = Console::login(&s, "lead", "lead-password");
    let mine = lead.text("/r/storage/history?path=m/a.txt");
    assert!(
        mine.contains(
            "<button class=\"btn small danger\" type=\"button\" disabled>Delete…</button>"
        ) && mine.contains("does not let you delete for good"),
        "{mine}"
    );
    let said = lead.send_confirmed("/c/r/storage/history/delete", &one);
    assert!(said.contains("Not done"), "{said}");
    assert_eq!(seqs(), [3, 2, 1]);

    // Asked first: what it deletes, nothing gone yet; then deleted, the
    // list shown again in its place.
    let said = boss.send("/c/r/storage/history/delete", &one);
    let id = console_confirm_id(&said).unwrap_or_else(|| panic!("{said}"));
    assert!(said.contains("Delete this version?"), "{said}");
    assert_eq!(seqs(), [3, 2, 1]);
    let r = boss
        .post("/c/r/storage/history/delete")
        .form(&[("path", "m/a.txt"), ("version", "1"), ("confirm_id", &id)])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-retarget"], "#hist");
    // Toasted at once (pkgpod-made waits for a redirect's next page).
    let raised = r.headers()["hx-trigger"].to_str().unwrap().to_string();
    assert!(raised.contains("\"pkgpod-toast\""), "{raised}");
    let said = r.text().unwrap();
    assert!(said.contains("Deleted version 1 of m/a.txt."), "{said}");
    assert_eq!(said.matches(">Delete…</button>").count(), 1, "{said}");
    assert_eq!(seqs(), [3, 2]);
    let said = boss.send_confirmed(
        "/c/r/storage/history/delete",
        &[("path", "m/a.txt"), ("version", "3")],
    );
    assert!(said.contains("class=\"error\""), "{said}");
    assert_eq!(seqs(), [3, 2]);
}
