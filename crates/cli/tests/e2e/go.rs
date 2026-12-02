// SPDX-License-Identifier: AGPL-3.0-only

//! Go module proxies, with go.

use std::path::Path;
use std::process::Command;

use pkgpod_deb::testutil::have;

use crate::common::*;

/// A group of Go module proxies with go.
#[test]
fn group_of_go_proxies() {
    if !have("go") {
        return;
    }
    let s = Server::start();
    for r in ["g1", "g2"] {
        s.cli(&["repo", "create", r, "-f", "go"]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "gg",
        "-f",
        "go",
        "-k",
        "group",
        "-s",
        "members=g1,g2",
    ])
    .unwrap();
    let w = s
        .cli(&["token", "create", "w", "--repos", "g1,g2", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let src = s.dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    let c = reqwest::blocking::Client::new();
    for (r, m, v) in [
        ("g1", "example.com/greet", "v1.0.0"),
        ("g2", "example.com/greet", "v1.1.0"),
        ("g2", "example.com/other", "v0.3.0"),
    ] {
        let zip = go_module_zip(&src.join(r), m, v, &format!("{m} {v}"));
        let r = c
            .put(s.url(&format!("/{r}/upload")))
            .basic_auth("token", Some(&w))
            .body(zip)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    }
    let gt = s
        .cli(&["token", "create", "r", "--repos", "gg"])
        .unwrap()
        .trim()
        .to_string();
    let get = |p: &str| {
        let r = c
            .get(s.url(&format!("/gg/{p}")))
            .basic_auth("token", Some(&gt))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    // A module from the first member that has it, alone: its list, and
    // not a later member's version even when asked for by name.
    assert_eq!(get("example.com/greet/@v/list"), (200, "v1.0.0\n".into()));
    assert_eq!(get("example.com/greet/@v/v1.1.0.info").0, 404);
    assert_eq!(get("example.com/other/@v/list"), (200, "v0.3.0\n".into()));
    assert_eq!(
        c.get(s.url("/g1/example.com/greet/@v/list"))
            .basic_auth("token", Some(&gt))
            .send()
            .unwrap()
            .status(),
        404
    );
    // go itself, through the group (public: go sends credentials only
    // over https).
    for r in ["g1", "g2", "gg"] {
        s.cli(&["repo", "set", r, "visibility=public"]).unwrap();
    }
    let home = s.dir.path().join("gohome");
    std::fs::create_dir_all(&home).unwrap();
    let app = s.dir.path().join("goapp");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("go.mod"), "module app\n\ngo 1.21\n").unwrap();
    let reg = s.url("/gg/");
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(ok && out.trim() == "example.com/greet v1.0.0", "{out}");
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["mod", "download", "-json", "example.com/other@v0.3.0"],
    );
    assert!(ok, "{out}");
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
    up.cli(&[
        "repo",
        "create",
        "mods",
        "-f",
        "go",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = up
        .cli(&["token", "create", "w", "--repos", "mods", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let src = up.dir.path().join("src");
    let c = reqwest::blocking::Client::new();
    let upload = |s: &Server, repo: &str, tok: &str, m: &str, v: &str, body: &str| {
        let zip = go_module_zip(&src.join(repo), m, v, body);
        let r = c
            .put(s.url(&format!("/{repo}/upload")))
            .basic_auth("token", Some(tok))
            .body(zip)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    };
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
    upload(
        &up,
        "mods",
        &ut,
        "example.com/greet",
        "v1.0.0",
        "greet v1.0.0",
    );
    upload(
        &up,
        "mods",
        &ut,
        "example.com/big",
        "v1.0.0",
        &format!("big one {big}"),
    );
    upload(
        &up,
        "mods",
        &ut,
        "example.com/big2",
        "v1.0.0",
        &format!("big two {big}"),
    );
    let s = Server::start();
    let upstream = format!("http://127.0.0.1:{}/mods/", up.serve_port);
    s.cli(&[
        "repo",
        "create",
        "gp",
        "-f",
        "go",
        "-k",
        "proxy",
        "-s",
        &format!("upstream={upstream}"),
        "-s",
        "visibility=public",
        "-s",
        "exclude=example.com/internal/*",
    ])
    .unwrap();
    let e = s
        .cli(&[
            "repo",
            "create",
            "np",
            "-f",
            "deb",
            "-k",
            "proxy",
            "-s",
            "upstream=http://x/",
        ])
        .unwrap_err();
    assert!(e.contains("have no proxies"), "{e}");
    let goenv = |name: &str| {
        let home = s.dir.path().join(name);
        let app = home.join("app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("go.mod"), "module app\n\ngo 1.21\n").unwrap();
        (home, app)
    };
    let reg = s.url("/gp/");
    // Cold: fetched from the upstream, and counted.
    let (home, app) = goenv("h1");
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["mod", "download", "-json", "example.com/greet@v1.0.0"],
    );
    assert!(ok, "{out}");
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(ok && out.trim() == "example.com/greet v1.0.0", "{out}");
    assert_eq!(
        s.json(&["downloads", "gp"])["packages"][0]["name"],
        "example.com/greet"
    );
    let cache = s.json(&["cache", "gp"]);
    let paths: Vec<&str> = cache["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["path"].as_str().unwrap())
        .collect();
    for p in [
        "example.com/greet/@v/v1.0.0.zip",
        "example.com/greet/@v/v1.0.0.mod",
        "example.com/greet/@v/list",
    ] {
        assert!(paths.contains(&p), "{p}: {cache}");
    }
    // A new version upstream: seen once the list is older than its time.
    upload(
        &up,
        "mods",
        &ut,
        "example.com/greet",
        "v1.1.0",
        "greet v1.1.0",
    );
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(
        ok && out.trim() == "example.com/greet v1.0.0",
        "still the cached list: {out}"
    );
    s.cli(&["repo", "set", "gp", "metadata_minutes=0"]).unwrap();
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(
        ok && out.trim() == "example.com/greet v1.0.0 v1.1.0",
        "{out}"
    );
    // An excluded name is not asked for upstream.
    let r = c
        .get(s.url("/gp/example.com/internal/tool/@v/list"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert!(
        !s.json(&["cache", "gp", "list", "example.com/internal"])
            .to_string()
            .contains("internal")
    );
    // Pinned, and the size limit: the least recently used unpinned go.
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["mod", "download", "example.com/big@v1.0.0"],
    );
    assert!(ok, "{out}");
    let out = s
        .cli(&[
            "cache",
            "gp",
            "pin",
            "example.com/big/@v/v1.0.0.zip",
            "example.com/greet/@v/v1.0.0.zip",
        ])
        .unwrap();
    assert!(
        out.contains("6 changed"),
        "the zips with their .info and .mod: {out}"
    );
    // go reads the latest version's go.mod for retractions: kept too.
    s.cli(&["cache", "gp", "pin", "example.com/greet/@v/v1.1.0.info"])
        .unwrap();
    s.cli(&["repo", "set", "gp", "max_mib=1"]).unwrap();
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["mod", "download", "example.com/big2@v1.0.0"],
    );
    assert!(ok, "{out}");
    let cache = s.json(&["cache", "gp"]).to_string();
    assert!(cache.contains("example.com/big/@v/v1.0.0.zip"), "{cache}");
    assert!(!cache.contains("example.com/big2/@v/v1.0.0.zip"), "{cache}");
    s.cli(&["repo", "set", "gp", "max_mib=0"]).unwrap();
    // Garbage collection keeps what the cache names; with the upstream
    // gone, what is cached still installs (metadata as it was).
    s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    Command::new("kill")
        .arg(up.child.id().to_string())
        .status()
        .unwrap();
    let _ = up.child.wait();
    let (home2, app2) = goenv("h2");
    let (ok, out) = go(
        &home2,
        &app2,
        &reg,
        &["mod", "download", "-json", "example.com/greet@v1.0.0"],
    );
    assert!(ok, "{out}");
    let (ok, out) = go(
        &home2,
        &app2,
        &reg,
        &["mod", "download", "example.com/big@v1.0.0"],
    );
    assert!(ok, "{out}");
    let (ok, out) = go(
        &home2,
        &app2,
        &reg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(
        ok && out.trim() == "example.com/greet v1.0.0 v1.1.0",
        "{out}"
    );
    // Evicted: gone until the upstream is back.
    let out = s
        .cli(&["cache", "gp", "evict", "example.com/greet/@v/v1.0.0.zip"])
        .unwrap();
    assert!(out.contains("1 changed"), "{out}");
    let r = c
        .get(s.url("/gp/example.com/greet/@v/v1.0.0.zip"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 502);
    up.restart();
    let r = c
        .get(s.url("/gp/example.com/greet/@v/v1.0.0.zip"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let out = s
        .cli(&["cache", "gp", "prefetch", "example.com/greet/@v/v1.1.0.zip"])
        .unwrap();
    assert!(out.contains("cached"), "{out}");
    // In a group after a hosted repository: its own module wins; the
    // others come through the proxy.
    s.cli(&[
        "repo",
        "create",
        "own",
        "-f",
        "go",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ot = s
        .cli(&["token", "create", "o", "--repos", "own", "--write"])
        .unwrap()
        .trim()
        .to_string();
    upload(&s, "own", &ot, "example.com/greet", "v1.9.0", "ours");
    s.cli(&[
        "repo",
        "create",
        "all",
        "-f",
        "go",
        "-k",
        "group",
        "-s",
        "members=own,gp",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let (home3, app3) = goenv("h3");
    let greg = s.url("/all/");
    let (ok, out) = go(
        &home3,
        &app3,
        &greg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(ok && out.trim() == "example.com/greet v1.9.0", "{out}");
    let (ok, out) = go(
        &home3,
        &app3,
        &greg,
        &["mod", "download", "example.com/big2@v1.0.0"],
    );
    assert!(ok, "{out}");
    // Writes are refused: an anonymous caller is asked to log in first.
    let r = c.put(s.url("/gp/upload")).body("x").send().unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // The console's pages of a proxy.
    let (cc, sid, csrf) = console_session(&s, "pc", "pc-password");
    let page = |p: &str| {
        let r = cc
            .get(format!("{}{p}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, body) = page("/r/gp");
    assert!(
        st == 200 && body.contains("Cached") && body.contains(&upstream),
        "{body}"
    );
    let (st, body) = page("/r/gp/cache");
    assert!(
        st == 200 && body.contains("example.com/big/@v/v1.0.0.zip") && body.contains("pinned"),
        "{body}"
    );
    for p in ["/r/gp/use", "/r/gp/settings"] {
        assert_eq!(page(p).0, 200, "{p}");
    }
    let r = cc
        .post(format!("{}/c/r/gp/cache/unpin", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[("path", "example.com/big/@v/v1.0.0.zip")])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(r.contains("unpin: 3 changed"), "{r}");
}

/// Runs go with its own home, module cache and build cache in `home`,
/// GOPROXY set to `proxy`, credentials from `home/netrc` (go sends them
/// over https only) and `home/ca.pem` trusted.
fn go(home: &Path, cwd: &Path, proxy: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new("go")
        .env_clear()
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
        .env("SSL_CERT_FILE", home.join("ca.pem"))
        .args(args)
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

/// A module zip as `git archive` makes it, of a module with one package.
fn go_module_zip(dir: &Path, module: &str, version: &str, body: &str) -> Vec<u8> {
    let d = dir.join(format!("{}-{version}", module.replace('/', "_")));
    std::fs::create_dir_all(&d).unwrap();
    let pkg = module.rsplit('/').next().unwrap().to_lowercase();
    std::fs::write(d.join("go.mod"), format!("module {module}\n\ngo 1.21\n")).unwrap();
    std::fs::write(
        d.join(format!("{pkg}.go")),
        format!("package {pkg}\n\nfunc Hello() string {{ return {body:?} }}\n"),
    )
    .unwrap();
    let git = |args: &[&str]| {
        let o = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(&d)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["commit", "-qm", version]);
    let out = d.join("module.zip");
    git(&[
        "archive",
        "--format=zip",
        &format!("--prefix={module}@{version}/"),
        "-o",
        out.to_str().unwrap(),
        "HEAD",
    ]);
    std::fs::read(out).unwrap()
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
    let (cert, key) = (home.join("ca.pem"), home.join("key.pem"));
    let o = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args([
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let tls_port = free_port();
    s.cli(&[
        "listener",
        "set",
        "tls",
        &format!("127.0.0.1:{tls_port}"),
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ])
    .unwrap();
    s.wait_listening(tls_port, Some("tls"));
    s.cli(&["repo", "create", "gomods", "-f", "go"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "gomods", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let src = s.dir.path().join("gosrc");
    let c = reqwest::blocking::Client::new();
    let upload = |zip: Vec<u8>| {
        let r = c
            .put(s.url("/gomods/upload"))
            .basic_auth("token", Some(&tok))
            .body(zip)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    for (m, v) in [
        ("example.com/greet", "v1.0.0"),
        ("example.com/Team/tool", "v0.1.0"),
    ] {
        let (st, out) = upload(go_module_zip(&src, m, v, &format!("{m} {v}")));
        assert_eq!(st, 201, "{out}");
    }
    s.cli(&["label", "gomods", "first"]).unwrap();
    let (st, out) = upload(go_module_zip(
        &src,
        "example.com/greet",
        "v1.1.0",
        "greet v1.1.0",
    ));
    assert_eq!(st, 201, "{out}");
    // A version is published once.
    let (st, out) = upload(go_module_zip(
        &src,
        "example.com/greet",
        "v1.0.0",
        "changed",
    ));
    assert_eq!(st, 409, "{out}");
    std::fs::write(
        home.join("netrc"),
        // go matches the machine against host:port.
        format!("machine 127.0.0.1:{tls_port} login token password {tok}\n"),
    )
    .unwrap();
    let reg = format!("https://127.0.0.1:{tls_port}/gomods/");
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
    assert!(
        ok && out.contains("example.com/greet v1.0.0 | example.com/Team/tool v0.1.0"),
        "{out}"
    );
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(
        ok && out.contains("example.com/greet v1.0.0 v1.1.0"),
        "{out}"
    );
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
    std::fs::write(
        other.join("v0.3.0.info"),
        r#"{"Version":"v0.3.0","Time":"2026-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    std::fs::write(other.join("v0.3.0.mod"), "module example.org/other\n").unwrap();
    let (ok, out) = go(
        &home,
        &app,
        &format!("{reg},file://{}", src.join("otherproxy").display()),
        &["list", "-m", "-versions", "example.org/other"],
    );
    assert!(ok && out.trim() == "example.org/other v0.3.0", "{out}");
    // A label is a proxy of its own.
    let (ok, out) = go(
        &home,
        &app,
        &format!("{reg}@first/"),
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(ok && out.trim() == "example.com/greet v1.0.0", "{out}");
    // A private proxy asks who is there, for every file.
    for f in ["list", "v1.0.0.info", "v1.0.0.mod", "v1.0.0.zip"] {
        let r = c
            .get(s.url(&format!("/gomods/example.com/greet/@v/{f}")))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 401, "{f}");
    }

    // Cleanup keeping the newest: v1.0.0's zip and go.mod go; go lists
    // what is left.
    s.cli(&["repo", "set", "gomods", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "gomods", "-y"]);
    assert_eq!(p["removals"][0]["version"], "v1.0.0", "{p}");
    assert_eq!(p["removals"].as_array().unwrap().len(), 1, "{p}");
    assert_eq!(p["total_changes"], 2, "the zip and its go.mod: {p}");
    let (ok, out) = go(
        &home,
        &app,
        &reg,
        &["list", "-m", "-versions", "example.com/greet"],
    );
    assert!(ok && out.trim() == "example.com/greet v1.1.0", "{out}");
}

/// go's version list, a version's `.info` and `@latest` are made for each
/// request: an ETag of what is sent, a 304 to an If-None-Match that names
/// it, asked for again each time.
#[test]
fn go_index_etag_revalidates() {
    if !have("git") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "gomods",
        "-f",
        "go",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "gomods", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let src = s.dir.path().join("gosrc");
    for v in ["v1.0.0", "v1.1.0"] {
        let r = c
            .put(s.url("/gomods/upload"))
            .basic_auth("token", Some(&tok))
            .body(go_module_zip(&src, "example.com/hello", v, v))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201);
    }
    let mut wrong = Vec::new();
    for (path, ct) in [
        ("example.com/hello/@v/list", "text/plain; charset=utf-8"),
        ("example.com/hello/@v/v1.0.0.info", "application/json"),
        ("example.com/hello/@latest", "application/json"),
    ] {
        wrong.extend(index_etag_wrongs(
            &c,
            &s.url(&format!("/gomods/{path}")),
            ct,
        ));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
