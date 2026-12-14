// SPDX-License-Identifier: AGPL-3.0-only

//! Go module proxies, with go.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkgpod_deb::testutil::have;

use crate::common::*;
use crate::formats::{
    answered, get_as, outcome, put_as, repo, repo_token, repos, succeeded, tls_listener, token,
};

/// Runs go with its own home, module cache and build cache in `home`,
/// GOPROXY set to `proxy`, credentials from `home/netrc` (go sends them
/// over https only) and `home/ca.pem` trusted.
fn go(home: &Path, cwd: &Path, proxy: &str, args: &[&str]) -> (bool, String) {
    let mut c = Command::new("go");
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("GOPATH", home.join("gopath"))
        .env("GOCACHE", home.join("gocache"))
        .env("GOPROXY", proxy)
        .env("GOSUMDB", "off")
        // A writable module cache: the test's directory goes with it.
        .env("GOFLAGS", "-mod=mod -modcacherw")
        .env("GOTOOLCHAIN", "local")
        .env("NETRC", home.join("netrc"))
        .env("SSL_CERT_FILE", home.join("ca.pem"));
    outcome(c.args(args).current_dir(cwd).output().unwrap())
}

/// A home for go, `dir`/`name`, and an app module in it.
fn go_env(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    let home = dir.join(name);
    let app = home.join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("go.mod"), "module app\n\ngo 1.21\n").unwrap();
    (home, app)
}

/// What go lists of `module`'s versions through `proxy` (one line), or
/// what it said when it failed.
fn listed(home: &Path, app: &Path, proxy: &str, module: &str) -> String {
    let (ok, out) = go(home, app, proxy, &["list", "-m", "-versions", module]);
    if ok {
        out.trim().to_string()
    } else {
        format!("failed: {out}")
    }
}

/// The source of a Go package `pkg` whose `Hello` returns `body`.
fn hello_go(pkg: &str, body: &str) -> String {
    format!("package {pkg}\n\nfunc Hello() string {{ return {body:?} }}\n")
}

/// A module zip as `git archive` makes it, of a module with one package.
pub(crate) fn go_module_zip(dir: &Path, module: &str, version: &str, body: &str) -> Vec<u8> {
    let pkg = module.rsplit('/').next().unwrap().to_lowercase();
    let file = format!("{pkg}.go");
    module_zip_of(dir, module, version, &[(&file, &hello_go(&pkg, body))])
}

/// A module zip as `git archive` makes it, of a module with its go.mod
/// and `files` (path in the module, content).
fn module_zip_of(dir: &Path, module: &str, version: &str, files: &[(&str, &str)]) -> Vec<u8> {
    let d = dir.join(format!("{}-{version}", module.replace('/', "_")));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("go.mod"), format!("module {module}\n\ngo 1.21\n")).unwrap();
    for (path, content) in files {
        let p = d.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
    let git = |args: &[&str]| {
        let mut c = Command::new("git");
        c.args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"]);
        succeeded(outcome(c.args(args).current_dir(&d).output().unwrap()));
    };
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["commit", "-qm", version]);
    let out = d.join("module.zip");
    let prefix = format!("--prefix={module}@{version}/");
    git(&[
        "archive",
        "--format=zip",
        &prefix,
        "-o",
        out.to_str().unwrap(),
        "HEAD",
    ]);
    std::fs::read(out).unwrap()
}

/// A group of Go module proxies with go.
#[test]
fn group_of_go_proxies() {
    if !have("go") {
        return;
    }
    let s = Server::start();
    repos(
        &s,
        &[
            "g1 --format go",
            "g2 --format go",
            "gg --format go -k group -s members=g1,g2",
        ],
    );
    let w = token(&s, "w", "g1,g2", true);
    let src = s.dir.path().join("src");
    for (r, m, v) in [
        ("g1", "example.com/greet", "v1.0.0"),
        ("g2", "example.com/greet", "v1.1.0"),
        ("g2", "example.com/other", "v0.3.0"),
    ] {
        let zip = go_module_zip(&src.join(r), m, v, &format!("{m} {v}"));
        answered(201, put_as(&s, &format!("/{r}/upload"), &w, zip));
    }
    let gt = token(&s, "r", "gg", false);
    let get = |p: &str| get_as(&s, p, &gt);
    // A module from the first member that has it, alone: its list, and
    // not a later member's version even when asked for by name; a
    // member's address is not the group's.
    assert_eq!(
        get("/gg/example.com/greet/@v/list"),
        (200, "v1.0.0\n".into())
    );
    assert_eq!(get("/gg/example.com/greet/@v/v1.1.0.info").0, 404);
    assert_eq!(
        get("/gg/example.com/other/@v/list"),
        (200, "v0.3.0\n".into())
    );
    assert_eq!(get("/g1/example.com/greet/@v/list").0, 404);
    // go itself, through the group (public: go sends credentials only
    // over https).
    for r in ["g1", "g2", "gg"] {
        s.cli(&["repo", "set", r, "visibility=public"]).unwrap();
    }
    let (home, app) = go_env(s.dir.path(), "gohome");
    let reg = s.url("/gg/");
    let greet = listed(&home, &app, &reg, "example.com/greet");
    assert_eq!(greet, "example.com/greet v1.0.0");
    let download = ["mod", "download", "-json", "example.com/other@v0.3.0"];
    succeeded(go(&home, &app, &reg, &download));
}

/// A Go proxy of another pkgpod's module proxy, with go: cold and warm
/// with the upstream gone, metadata asked for again after its time,
/// eviction, pins over the size limit, garbage collection, and groups.
#[test]
fn go_proxy_cache() {
    if !have("go") {
        return;
    }
    let mut up = Server::start();
    let ut = repo_token(&up, "mods --format go -s visibility=public");
    let src = up.dir.path().join("src");
    let upload = |s: &Server, repo: &str, tok: &str, m: &str, v: &str, body: &str| {
        let zip = go_module_zip(&src.join(repo), m, v, body);
        answered(201, put_as(s, &format!("/{repo}/upload"), tok, zip));
    };
    let upstream_has = |m: &str, v: &str, body: &str| upload(&up, "mods", &ut, m, v, body);
    // Big even zipped: hex from a xorshift, 1.2 MB (about 0.6 zipped).
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let big: String = (0..(1200 << 10) / 16)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            format!("{x:016x}")
        })
        .collect();
    upstream_has("example.com/greet", "v1.0.0", "greet v1.0.0");
    upstream_has("example.com/big", "v1.0.0", &format!("big one {big}"));
    upstream_has("example.com/big2", "v1.0.0", &format!("big two {big}"));
    let s = Server::start();
    let upstream = format!("http://127.0.0.1:{}/mods/", up.serve_port);
    let spec = format!(
        "gp --format go -k proxy -s upstream={upstream} -s visibility=public -s exclude=example.com/internal/*"
    );
    repo(&s, &spec);
    let np: Vec<&str> = "repo create np --format deb -k proxy -s upstream=http://x/"
        .split(' ')
        .collect();
    let e = s.cli(&np).unwrap_err();
    assert!(e.contains("have no proxies"), "{e}");
    let reg = s.url("/gp/");
    // Cold: fetched from the upstream, and counted.
    let (home, app) = go_env(s.dir.path(), "h1");
    let at = |args: &[&str]| go(&home, &app, &reg, args);
    let list = || listed(&home, &app, &reg, "example.com/greet");
    succeeded(at(&[
        "mod",
        "download",
        "-json",
        "example.com/greet@v1.0.0",
    ]));
    assert_eq!(list(), "example.com/greet v1.0.0");
    let d = s.json(&["downloads", "gp"]);
    assert_eq!(d["packages"][0]["name"], "example.com/greet", "{d}");
    let cache = s.json(&["cache", "list", "gp"]);
    let rows = cache["rows"].as_array().unwrap();
    let paths: Vec<&str> = rows.iter().map(|r| r["path"].as_str().unwrap()).collect();
    for p in [
        "example.com/greet/@v/v1.0.0.zip",
        "example.com/greet/@v/v1.0.0.mod",
        "example.com/greet/@v/list",
    ] {
        assert!(paths.contains(&p), "{p}: {cache}");
    }
    // A new version upstream: seen once the list is older than its time.
    upstream_has("example.com/greet", "v1.1.0", "greet v1.1.0");
    assert_eq!(list(), "example.com/greet v1.0.0", "still the cached list");
    s.cli(&["repo", "set", "gp", "metadata_minutes=0"]).unwrap();
    assert_eq!(list(), "example.com/greet v1.0.0 v1.1.0");
    // An excluded name is not asked for upstream.
    let st = get(&s.url("/gp/example.com/internal/tool/@v/list"), None).0;
    assert_eq!(st, 404);
    let kept = s.json(&["cache", "list", "gp", "example.com/internal"]);
    assert!(!kept.to_string().contains("internal"), "{kept}");
    // Pinned, and the size limit: the least recently used unpinned go.
    succeeded(at(&["mod", "download", "example.com/big@v1.0.0"]));
    let zips = [
        "example.com/big/@v/v1.0.0.zip",
        "example.com/greet/@v/v1.0.0.zip",
    ];
    let out = s
        .cli(&[&["cache", "pin", "gp"][..], &zips].concat())
        .unwrap();
    let with = "the zips with their .info and .mod";
    assert!(out.contains("6 changed"), "{with}: {out}");
    // go reads the latest version's go.mod for retractions: kept too.
    let info = "example.com/greet/@v/v1.1.0.info";
    s.cli(&["cache", "pin", "gp", info]).unwrap();
    s.cli(&["repo", "set", "gp", "max_mib=1"]).unwrap();
    let (ok, out) = at(&["mod", "download", "example.com/big2@v1.0.0"]);
    assert!(ok, "{out}");
    let cache = s.json(&["cache", "list", "gp"]).to_string();
    assert!(cache.contains("example.com/big/@v/v1.0.0.zip"), "{cache}");
    assert!(!cache.contains("example.com/big2/@v/v1.0.0.zip"), "{cache}");
    s.cli(&["repo", "set", "gp", "max_mib=0"]).unwrap();
    // Garbage collection keeps what the cache names; with the upstream
    // gone, what is cached still installs (metadata as it was).
    s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    let pid = up.child.id().to_string();
    Command::new("kill").arg(pid).status().unwrap();
    let _ = up.child.wait();
    let (home2, app2) = go_env(s.dir.path(), "h2");
    for args in [
        &["mod", "download", "-json", "example.com/greet@v1.0.0"][..],
        &["mod", "download", "example.com/big@v1.0.0"],
    ] {
        let (ok, out) = go(&home2, &app2, &reg, args);
        assert!(ok, "{args:?}: {out}");
    }
    let greet = listed(&home2, &app2, &reg, "example.com/greet");
    assert_eq!(greet, "example.com/greet v1.0.0 v1.1.0");
    // Evicted: gone until the upstream is back.
    let evict = [
        "cache",
        "evict",
        "gp",
        "example.com/greet/@v/v1.0.0.zip",
        "-y",
    ];
    let out = s.cli(&evict).unwrap();
    assert!(out.contains("1 changed"), "{out}");
    let zip = s.url("/gp/example.com/greet/@v/v1.0.0.zip");
    assert_eq!(get(&zip, None).0, 502);
    up.restart();
    assert_eq!(get(&zip, None).0, 200);
    let prefetch = ["cache", "prefetch", "gp", "example.com/greet/@v/v1.1.0.zip"];
    let out = s.cli(&prefetch).unwrap();
    assert!(out.contains("cached"), "{out}");
    // In a group after a hosted repository: its own module wins; the
    // others come through the proxy. The proxy fetched it first: it is
    // claimed before its first upload (protect_names).
    let ot = repo_token(&s, "own --format go -s visibility=public");
    s.cli(&["name", "claim", "own", "example.com/greet"])
        .unwrap();
    upload(&s, "own", &ot, "example.com/greet", "v1.9.0", "ours");
    let spec = "all --format go -k group -s members=own,gp -s visibility=public";
    repo(&s, spec);
    let (home3, app3) = go_env(s.dir.path(), "h3");
    let greg = s.url("/all/");
    let greet = listed(&home3, &app3, &greg, "example.com/greet");
    assert_eq!(greet, "example.com/greet v1.9.0");
    let download = ["mod", "download", "example.com/big2@v1.0.0"];
    succeeded(go(&home3, &app3, &greg, &download));
    // Writes are refused: an anonymous caller is asked to log in first.
    let r = reqwest::blocking::Client::new().put(s.url("/gp/upload"));
    assert_eq!(r.body("x").send().unwrap().status().as_u16(), 401);
    // The console's pages of a proxy.
    let (cc, sid, csrf) = console_session(&s, "pc", "pc-password");
    let cookie = format!("pkgpod_session={sid}");
    let page = |p: &str| {
        let r = cc.get(format!("{}{p}", s.api)).header("cookie", &cookie);
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, body) = page("/r/gp");
    let host = format!("A cache of 127.0.0.1:{}.", up.serve_port);
    let shown = body.contains("files kept") && body.contains(&host);
    assert!(st == 200 && shown, "{body}");
    let (st, body) = page("/r/gp/cache");
    let shown = body.contains("example.com/big/@v/v1.0.0.zip") && body.contains("pinned");
    assert!(st == 200 && shown, "{body}");
    for p in ["/r/gp/use", "/r/gp/settings"] {
        assert_eq!(page(p).0, 200, "{p}");
    }
    let r = cc.post(format!("{}/c/r/gp/cache/unpin", s.api));
    let r = r.header("cookie", &cookie).header("x-csrf-token", &csrf);
    let r = r.form(&[("path", "example.com/big/@v/v1.0.0.zip")]);
    let said = r.send().unwrap().text().unwrap();
    assert!(said.contains("3 files unpinned."), "{said}");
}

#[test]
fn go_modules_through_the_proxy() {
    if !have("go") || !have("git") || !have("openssl") {
        return;
    }
    let mut s = Server::start();
    // A private proxy is reached over https: a listener with a
    // certificate of its own for 127.0.0.1.
    let home = s.dir.path().join("gohome");
    std::fs::create_dir_all(&home).unwrap();
    let tls = tls_listener(&mut s, &home, "127.0.0.1");
    let tok = repo_token(&s, "gomods --format go");
    let src = s.dir.path().join("gosrc");
    let upload = |m: &str, v: &str, body: &str| {
        put_as(&s, "/gomods/upload", &tok, go_module_zip(&src, m, v, body))
    };
    for (m, v) in [
        ("example.com/greet", "v1.0.0"),
        ("example.com/Team/tool", "v0.1.0"),
    ] {
        answered(201, upload(m, v, &format!("{m} {v}")));
    }
    s.cli(&["label", "set", "gomods", "first"]).unwrap();
    answered(201, upload("example.com/greet", "v1.1.0", "greet v1.1.0"));
    // A version is published once.
    answered(409, upload("example.com/greet", "v1.0.0", "changed"));
    // go matches the machine against host:port.
    let netrc = format!("machine 127.0.0.1:{tls} login token password {tok}\n");
    std::fs::write(home.join("netrc"), netrc).unwrap();
    let reg = format!("https://127.0.0.1:{tls}/gomods/");
    let app = src.join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("go.mod"),
        "module example.com/app\n\ngo 1.21\n\nrequire (\n\texample.com/greet v1.0.0\n\texample.com/Team/tool v0.1.0\n)\n",
    )
    .unwrap();
    std::fs::write(
        app.join("main.go"),
        "package main\n\nimport (\n\t\"fmt\"\n\t\"example.com/greet\"\n\t\"example.com/Team/tool\"\n)\n\nfunc main() { fmt.Println(greet.Hello(), \"|\", tool.Hello()) }\n",
    )
    .unwrap();
    let (ok, out) = go(&home, &app, &reg, &["run", "."]);
    let both = "example.com/greet v1.0.0 | example.com/Team/tool v0.1.0";
    assert!(ok && out.contains(both), "{out}");
    let greet = listed(&home, &app, &reg, "example.com/greet");
    assert_eq!(greet, "example.com/greet v1.0.0 v1.1.0");
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["list", "-m", "example.com/greet@latest"],
    );
    assert!(ok && out.trim() == "example.com/greet v1.1.0", "{out}");
    // A module not here is a 404, so go moves on to the next proxy.
    let other = src.join("otherproxy/example.org/other/@v");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("list"), "v0.3.0\n").unwrap();
    let info = r#"{"Version":"v0.3.0","Time":"2026-01-01T00:00:00Z"}"#;
    std::fs::write(other.join("v0.3.0.info"), info).unwrap();
    std::fs::write(other.join("v0.3.0.mod"), "module example.org/other\n").unwrap();
    let both = format!("{reg},file://{}", src.join("otherproxy").display());
    let other = listed(&home, &app, &both, "example.org/other");
    assert_eq!(other, "example.org/other v0.3.0");
    // A label is a proxy of its own.
    let first = format!("{reg}@first/");
    let greet = listed(&home, &app, &first, "example.com/greet");
    assert_eq!(greet, "example.com/greet v1.0.0");
    // A private proxy asks who is there, for every file.
    for f in ["list", "v1.0.0.info", "v1.0.0.mod", "v1.0.0.zip"] {
        let url = s.url(&format!("/gomods/example.com/greet/@v/{f}"));
        assert_eq!(get(&url, None).0, 401, "{f}");
    }

    // Cleanup keeping the newest: v1.0.0's zip and go.mod go; go lists
    // what is left.
    s.cli(&["repo", "set", "gomods", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "gomods", "-y"]);
    assert_eq!(p["removals"][0]["version"], "v1.0.0", "{p}");
    assert_eq!(p["removals"].as_array().unwrap().len(), 1, "{p}");
    assert_eq!(p["total_changes"], 2, "the zip and its go.mod: {p}");
    let greet = listed(&home, &app, &reg, "example.com/greet");
    assert_eq!(greet, "example.com/greet v1.1.0");
}

/// A go group's policy refusals answer 403, so that go stops there
/// rather than go on to the next GOPROXY entry (`,direct`, the source)
/// for a module the group keeps or blocks: a reserved one, one a member
/// that left it held, one nested in it, a blocked one (inside a hosted
/// module too). A path inside a module a hosted member has, which go
/// asks as a module on its way to that one, is a 404, held (nested in
/// the module) or reserved alike; so is a path above one, released
/// too, in its escaped form or not, while a reserved or blocked one
/// above is refused as before. None asks the proxy's upstream; another
/// module comes from it as before, one whose path only begins with a
/// hosted module's letters too.
#[test]
fn go_group_answers_404_in_and_above_a_hosted_module_and_403_to_kept_ones() {
    if !have("git") {
        return;
    }
    let s = Server::start();
    let (port, log) = stub_upstream_log(vec![
        ("/example.com/hello/@v/list".into(), b"v1.0.0\n".to_vec()),
        ("/example.com/acme/to/@v/list".into(), b"v0.1.0\n".to_vec()),
    ]);
    let up = format!(
        "gp --format go -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
    );
    repos(
        &s,
        &[
            "gh --format go -s visibility=public",
            "gold --format go -s visibility=public",
            &up,
            "gg --format go -k group -s members=gh,gold,gp -s visibility=public -s reserve=example.com/corp/* -s block=example.com/evil,example.com/acme/tool/bad,example.com/corp -s release=example.com/corp/kit",
        ],
    );
    let w = token(&s, "w", "gh,gold", true);
    let src = s.dir.path().join("src");
    for (r, m) in [
        ("gh", "example.com/acme/tool"),
        ("gh", "example.com/corp/tool"),
        ("gh", "example.com/corp/team/tool"),
        ("gh", "example.com/corp/kit/tool"),
        ("gh", "example.com/Upper/tool"),
        ("gold", "example.com/acme/old"),
    ] {
        let zip = go_module_zip(&src.join(r), m, "v1.0.0", m);
        answered(201, put_as(&s, &format!("/{r}/upload"), &w, zip));
    }
    // gold leaves; the group keeps the name it held.
    cli_ok(&s, "repo set gg members=gh,gp");
    let get = |p: &str| get(&s.url(p), None);
    let kept = |m: &str| {
        let why = "kept for this group's own members; not looked up upstream";
        (403, format!("gg: {m}: {why}\n"))
    };
    let blocked = |m: &str| (403, format!("gg: {m}: blocked in this group\n"));
    assert_eq!(
        get("/gg/example.com/acme/tool/@v/list"),
        (200, "v1.0.0\n".into())
    );
    for p in [
        "example.com/acme/tool/sub/@v/list",
        "example.com/acme/tool/sub/@latest",
        "example.com/acme/tool/sub/@v/v1.0.0.info",
        "example.com/acme/tool/sub/deeper/@v/list",
        "example.com/corp/tool/sub/@v/list",
        // Above: example.com/acme and example.com, example.com/Upper
        // as go escapes it and as a client may send it, and
        // example.com/corp/kit, reserved but released.
        "example.com/acme/@v/list",
        "example.com/acme/@latest",
        "example.com/acme/@v/v1.0.0.info",
        "example.com/@v/list",
        "example.com/@latest",
        "example.com/!upper/@v/list",
        "example.com/Upper/@latest",
        "example.com/corp/kit/@v/list",
    ] {
        let (st, body) = get(&format!("/gg/{p}"));
        assert_eq!(st, 404, "{p}: {body}");
        assert!(!body.contains("gg:"), "{p}: {body}");
    }
    // Reserved, and only a directory of the hosted member's (its
    // module example.com/corp/tool), no module of it.
    assert_eq!(
        get("/gg/example.com/corp/x/@latest"),
        kept("example.com/corp/x")
    );
    // Above a hosted module, and reserved or blocked: refused.
    assert_eq!(
        get("/gg/example.com/corp/team/@v/list"),
        kept("example.com/corp/team")
    );
    assert_eq!(
        get("/gg/example.com/corp/@v/list"),
        blocked("example.com/corp")
    );
    assert_eq!(
        get("/gg/example.com/acme/old/@v/list"),
        kept("example.com/acme/old")
    );
    assert_eq!(
        get("/gg/example.com/acme/old/sub/@v/list"),
        kept("example.com/acme/old/sub")
    );
    assert_eq!(
        get("/gg/example.com/evil/@v/list"),
        blocked("example.com/evil")
    );
    assert_eq!(
        get("/gg/example.com/acme/tool/bad/@v/list"),
        blocked("example.com/acme/tool/bad")
    );
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
    assert_eq!(
        get("/gg/example.com/hello/@v/list"),
        (200, "v1.0.0\n".into())
    );
    // A path whose letters begin a hosted module's, not at the end of
    // a segment: above no module of it.
    assert_eq!(
        get("/gg/example.com/acme/to/@v/list"),
        (200, "v0.1.0\n".into())
    );
    assert_eq!(
        *log.lock().unwrap(),
        ["/example.com/hello/@v/list", "/example.com/acme/to/@v/list"]
    );
}

/// go itself, with the group alone in GOPROXY, gets a package inside a
/// hosted member's module (`go get example.com/acme/tool/sub@latest`)
/// and builds with it: the group's 404 for the package's path as a
/// module sends go on to the module, and its 404 for the paths above
/// the module (`example.com/acme`, `example.com`), which go asks as
/// modules too, leaves the module go's. The proxy member's upstream is
/// asked nothing.
#[test]
fn go_group_gets_a_package_inside_a_hosted_module_with_go() {
    if !have("go") || !have("git") {
        return;
    }
    let s = Server::start();
    let (port, log) = stub_upstream_log(Vec::new());
    let up = format!(
        "gp --format go -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
    );
    repos(
        &s,
        &[
            "gh --format go -s visibility=public",
            &up,
            "gg --format go -k group -s members=gh,gp -s visibility=public",
        ],
    );
    let w = token(&s, "w", "gh", true);
    let files = [
        ("tool.go", hello_go("tool", "tool v1.0.0")),
        ("sub/sub.go", hello_go("sub", "sub v1.0.0")),
    ];
    let files: Vec<(&str, &str)> = files.iter().map(|(p, c)| (*p, c.as_str())).collect();
    let src = s.dir.path().join("src");
    let zip = module_zip_of(&src, "example.com/acme/tool", "v1.0.0", &files);
    answered(201, put_as(&s, "/gh/upload", &w, zip));
    let (home, app) = go_env(s.dir.path(), "gohome");
    let main = "package main\n\nimport (\n\t\"fmt\"\n\t\"example.com/acme/tool/sub\"\n)\n\nfunc main() { fmt.Println(sub.Hello()) }\n";
    std::fs::write(app.join("main.go"), main).unwrap();
    let reg = s.url("/gg/");
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["get", "example.com/acme/tool/sub@latest"],
    );
    assert!(ok, "{out}");
    let gomod = std::fs::read_to_string(app.join("go.mod")).unwrap();
    assert!(gomod.contains("example.com/acme/tool v1.0.0"), "{gomod}");
    let (ok, out) = go(&home, &app, &reg, &["run", "."]);
    assert!(ok && out.contains("sub v1.0.0"), "{out}");
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
}

/// A hosted member has a module where it has the module's version
/// directory, not where its tree has a directory on the way to one: a
/// hosted module example.com/acme/tool/sub leaves its parent
/// example.com/acme/tool to a later hosted member that has it. A path
/// above a hosted module that no hosted member has is the group's 404,
/// and the proxy member's upstream is not asked for it (a public module
/// there does not come through the group): the team's own module paths
/// are not told to it.
#[test]
fn go_group_answers_404_above_a_hosted_module_and_asks_no_proxy() {
    if !have("git") {
        return;
    }
    let s = Server::start();
    let (port, log) = stub_upstream_log(vec![
        (
            "/example.com/acme/tool/@v/list".into(),
            b"v1.2.0\n".to_vec(),
        ),
        ("/example.com/acme/tool/@latest".into(), b"{}".to_vec()),
    ]);
    let up = format!(
        "gp --format go -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public"
    );
    repos(
        &s,
        &[
            "gh --format go -s visibility=public",
            "gh2 --format go -s visibility=public",
            &up,
            "gg --format go -k group -s members=gh,gp -s visibility=public",
        ],
    );
    let w = token(&s, "w", "gh,gh2", true);
    let src = s.dir.path().join("src");
    for (r, m, v) in [
        ("gh", "example.com/acme/tool/sub", "v1.0.0"),
        ("gh2", "example.com/acme/tool", "v1.1.0"),
    ] {
        let zip = go_module_zip(&src.join(r), m, v, m);
        answered(201, put_as(&s, &format!("/{r}/upload"), &w, zip));
    }
    let get = |p: &str| get(&s.url(p), None);
    for p in [
        "example.com/acme/tool/@v/list",
        "example.com/acme/tool/@latest",
        "example.com/acme/tool/@v/v1.2.0.info",
        "example.com/acme/tool/@v/v1.2.0.zip",
    ] {
        let (st, body) = get(&format!("/gg/{p}"));
        assert_eq!(st, 404, "{p}: {body}");
        assert!(!body.contains("gg:"), "{p}: {body}");
    }
    assert_eq!(
        get("/gg/example.com/acme/tool/sub/@v/list"),
        (200, "v1.0.0\n".into())
    );
    cli_ok(&s, "repo set gg members=gh,gh2,gp");
    assert_eq!(
        get("/gg/example.com/acme/tool/@v/list"),
        (200, "v1.1.0\n".into())
    );
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
}

/// A module zip in zip64's form (`zip -fz`: its directory's end in a
/// zip64 end record, each member's sizes in a zip64 extra field) is
/// taken as any module zip, the scanner reading it too, and served as
/// uploaded.
#[test]
fn go_module_zip64_upload() {
    if !have("zip") {
        return;
    }
    let s = Server::start();
    repo(&s, "gz --format go -s visibility=public");
    let w = token(&s, "w", "gz", true);
    let dir = s.dir.path().join("z64");
    let top = dir.join("example.com/acme/big@v1.0.0");
    std::fs::create_dir_all(&top).unwrap();
    let gomod = "module example.com/acme/big\n\ngo 1.21\n";
    std::fs::write(top.join("go.mod"), gomod).unwrap();
    std::fs::write(top.join("big.go"), hello_go("big", "big v1.0.0")).unwrap();
    // No directory entries (-D): a module zip's names are its files'.
    let out = Command::new("zip")
        .args(["-q", "-fz", "-D", "-r", "../m.zip", "example.com"])
        .current_dir(&dir)
        .output()
        .unwrap();
    succeeded(outcome(out));
    let zip = std::fs::read(s.dir.path().join("m.zip")).unwrap();
    assert!(zip.windows(4).any(|w| w == b"PK\x06\x06"), "not zip64");
    answered(201, put_as(&s, "/gz/upload", &w, zip.clone()));
    let at = |p: &str| s.url(&format!("/gz/example.com/acme/big/@v/{p}"));
    assert_eq!(get(&at("list"), None), (200, "v1.0.0\n".into()));
    assert_eq!(get(&at("v1.0.0.mod"), None), (200, gomod.into()));
    let r = reqwest::blocking::get(at("v1.0.0.zip")).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().unwrap().to_vec(), zip);
}
