// SPDX-License-Identifier: AGPL-3.0-only

//! Phase 9 as a user's clients see it: npm, pip, cargo and apt against
//! versions hidden, quarantined and redacted, proxies' cooldowns,
//! uploads held for review, uploads at once under a slow hook, a dump
//! taken in elsewhere, and who replaces a package's file.

use std::path::{Path, PathBuf};
use std::process::Command;

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{outcome, repo, succeeded, token};

/// npm with its own home, config and cache under `home`.
fn npm(home: &Path, cwd: &Path, args: &[&str]) -> (bool, String) {
    let mut c = Command::new("npm");
    c.args(args)
        .arg("--userconfig")
        .arg(home.join("npmrc"))
        .arg("--cache")
        .arg(home.join("cache"))
        .env("HOME", home)
        .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
        .env_remove("NPM_CONFIG_REGISTRY");
    outcome(c.current_dir(cwd).output().unwrap())
}

/// A new npm home `dir`/`name` (an empty cache) whose registry is `reg`,
/// with `tok` as its token there when given.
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

/// A package `name` `version` to publish, in `dir`, with `extra` files:
/// its index.js says its version.
fn npm_package(dir: &Path, name: &str, version: &str, extra: &[(&str, &str)]) -> PathBuf {
    let d = dir.join(format!("{name}-{version}"));
    std::fs::create_dir_all(&d).unwrap();
    let manifest = json!({"name": name, "version": version, "main": "index.js",
                          "license": "MIT", "description": "test"});
    std::fs::write(d.join("package.json"), manifest.to_string()).unwrap();
    std::fs::write(
        d.join("index.js"),
        format!("module.exports = {version:?};\n"),
    )
    .unwrap();
    for (f, text) in extra {
        std::fs::write(d.join(f), text).unwrap();
    }
    d
}

/// npm's install of `spec` into a new app `name` under `dir`, by home
/// `home`.
fn npm_install(home: &Path, dir: &Path, name: &str, spec: &str) -> (bool, String, PathBuf) {
    let app = dir.join(name);
    std::fs::create_dir_all(&app).unwrap();
    let (ok, out) = npm(home, &app, &["install", "--no-audit", "--no-fund", spec]);
    (ok, out, app)
}

/// The version of npm package `pkg` installed in `app` (its index.js
/// says it).
fn npm_installed(app: &Path, pkg: &str) -> String {
    let js = std::fs::read_to_string(app.join("node_modules").join(pkg).join("index.js"));
    js.unwrap_or_default()
}

/// A directory `name` under the server's, made.
fn dir_of(s: &Server, name: &str) -> PathBuf {
    let d = s.dir.path().join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A version hidden in an npm registry is passed over by npm: a range
/// installs the older one, and so does a bare install (latest is moved
/// off it, `npm dist-tag ls` says so too); its tarball is installed
/// still by its address. A version quarantined fails `npm ci` of a
/// lockfile that names it, and `npm install` of its tarball's address,
/// 403, npm saying why (the JSON body's error); available again, it
/// installs.
#[test]
fn npm_passes_over_hidden_and_refuses_quarantined() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    repo(&s, "js --format npm -s visibility=public");
    let w = token(&s, "w", "js", true);
    let reg = s.url("/js/");
    let dir = s.dir.path();
    let publisher = npm_home(dir, "pub", &reg, Some(&w));
    let src = dir_of(&s, "src");
    for v in ["1.0.0", "1.1.0"] {
        let p = npm_package(&src, "hello-pkg", v, &[]);
        succeeded(npm(&publisher, &p, &["publish"]));
    }
    let apps = dir_of(&s, "apps");

    cli_ok(&s, "state set js hello-pkg@1.1.0 hidden --reason yanked");
    let home = npm_home(dir, "h1", &reg, None);
    let (ok, out, app) = npm_install(&home, &apps, "range", "hello-pkg@^1.0.0");
    assert!(ok, "{out}");
    assert!(npm_installed(&app, "hello-pkg").contains("1.0.0"));
    let (ok, out, app) = npm_install(&home, &apps, "bare", "hello-pkg");
    assert!(ok, "{out}");
    assert!(npm_installed(&app, "hello-pkg").contains("1.0.0"));
    // npm dist-tag ls reads the tags as the packument has them.
    let (ok, out) = npm(&home, &apps, &["dist-tag", "ls", "hello-pkg"]);
    assert!(ok && out.trim() == "latest: 1.0.0", "{out}");
    let tgz = s.url("/js/hello-pkg/-/hello-pkg-1.1.0.tgz");
    let (ok, out, app) = npm_install(&home, &apps, "exact", &tgz);
    assert!(ok, "{out}");
    assert!(npm_installed(&app, "hello-pkg").contains("1.1.0"));
    cli_ok(&s, "state set js hello-pkg@1.1.0 available");

    // A lockfile names 1.0.0; quarantined, npm ci (a new cache) fails.
    let home = npm_home(dir, "h2", &reg, None);
    let (ok, out, app) = npm_install(&home, &apps, "locked", "hello-pkg@1.0.0");
    assert!(ok, "{out}");
    s.cli(&[
        "state",
        "set",
        "js",
        "hello-pkg@1.0.0",
        "quarantined",
        "--reason",
        "a bad build",
    ])
    .unwrap();
    std::fs::remove_dir_all(app.join("node_modules")).unwrap();
    let home = npm_home(dir, "h3", &reg, None);
    let (ok, out) = npm(&home, &app, &["ci", "--no-audit", "--no-fund"]);
    let tgz = s.url("/js/hello-pkg/-/hello-pkg-1.0.0.tgz");
    let why = "hello-pkg 1.0.0 is quarantined: a bad build";
    let refused = format!("403 Forbidden - GET {tgz} - {why}");
    assert!(!ok && out.contains(&refused), "{out}");
    let (ok, out, _) = npm_install(&home, &apps, "quarantined", &tgz);
    assert!(!ok && out.contains(&refused), "{out}");
    let r = send_as(reqwest::Method::GET, &tgz, Who::Anon, "");
    assert_eq!((r.status, r.h("x-pkgpod-why")), (403, Some(why.into())));
    cli_ok(&s, "state set js hello-pkg@1.0.0 available");
    let home = npm_home(dir, "h4", &reg, None);
    succeeded(npm(&home, &app, &["ci", "--no-audit", "--no-fund"]));
    assert!(npm_installed(&app, "hello-pkg").contains("1.0.0"));
}

/// Whether python3 has pip, as [`have`] says of a tool.
fn have_pip() -> bool {
    if !have("python3") {
        return false;
    }
    let ok = Command::new("python3")
        .args(["-m", "pip", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        pkgpod_deb::testutil::missing_tool("pip");
    }
    ok
}

/// pip installing `args` into a new `target`, with no cache and no
/// dependencies.
fn pip(args: &[&str], target: &Path) -> (bool, String) {
    let _ = std::fs::remove_dir_all(target);
    let mut c = Command::new("python3");
    c.args(["-m", "pip", "install", "--isolated", "--no-cache-dir"])
        .args(["--no-input", "--disable-pip-version-check", "--no-deps"])
        .arg("--target")
        .arg(target);
    outcome(c.args(args).output().unwrap())
}

/// The version pip installed of `module` into `target` (its
/// `__init__.py` says it).
fn pip_installed(target: &Path, module: &str) -> String {
    std::fs::read_to_string(target.join(module).join("__init__.py")).unwrap_or_default()
}

/// A version hidden in a PyPI repository is passed over by pip, which
/// installs the older one and finds no such version when asked for it
/// by number; it is installed still by its file's address. A
/// quarantined one's file is refused to pip (403, why in the answer,
/// which pip does not show); available again, it installs.
#[test]
fn pip_passes_over_hidden_and_refuses_quarantined() {
    if !have_pip() {
        return;
    }
    let s = Server::start();
    repo(&s, "py --format pypi -s visibility=public");
    let dists = dir_of(&s, "dists");
    for v in ["1.0", "2.0"] {
        let w = make_dist(&dists, "hello", v, "wheel", "", 0);
        s.cli(&["upload", "py", w.to_str().unwrap()]).unwrap();
    }
    let index = s.url("/py/simple/");
    let t = s.dir.path().join("t");

    cli_ok(&s, "state set py hello@2.0 hidden --reason yanked");
    succeeded(pip(&["--index-url", &index, "hello"], &t));
    assert_eq!(pip_installed(&t, "hello"), "VALUE = '1.0'\n");
    let (ok, out) = pip(&["--index-url", &index, "hello==2.0"], &t);
    assert!(!ok && out.contains("(from versions: 1.0)"), "{out}");
    let two = s.url("/py/files/hello/hello-2.0-py3-none-any.whl");
    succeeded(pip(&[&two], &t));
    assert_eq!(pip_installed(&t, "hello"), "VALUE = '2.0'\n");

    cli_ok(&s, "state set py hello@2.0 available");
    s.cli(&[
        "state",
        "set",
        "py",
        "hello@1.0",
        "quarantined",
        "--reason",
        "a bad build",
    ])
    .unwrap();
    let one = s.url("/py/files/hello/hello-1.0-py3-none-any.whl");
    let (ok, out) = pip(&[&one], &t);
    assert!(!ok && out.contains("HTTP error 403"), "{out}");
    let r = send_as(reqwest::Method::GET, &one, Who::Anon, "");
    let why = "hello 1.0 is quarantined: a bad build";
    assert_eq!((r.status, r.h("x-pkgpod-why")), (403, Some(why.into())));
    let (ok, out) = pip(&["--index-url", &index, "hello==1.0"], &t);
    assert!(!ok, "{out}");
    cli_ok(&s, "state set py hello@1.0 available");
    succeeded(pip(&["--index-url", &index, "hello==1.0"], &t));
    assert_eq!(pip_installed(&t, "hello"), "VALUE = '1.0'\n");
}

/// Time `t` as `fmt` writes it, in UTC.
fn utc(t: i64, fmt: &str) -> String {
    jiff::Timestamp::from_second(t)
        .unwrap()
        .strftime(fmt)
        .to_string()
}

/// npm's tarball of package `name` `version` (made by npm pack, by
/// `home`, in `dir`).
fn npm_tarball(home: &Path, dir: &Path, name: &str, version: &str) -> Vec<u8> {
    let p = npm_package(dir, name, version, &[]);
    let out = succeeded(npm(home, &p, &["pack"]));
    let file = p.join(format!("{name}-{version}.tgz"));
    std::fs::read(&file).unwrap_or_else(|e| panic!("{e}: {out}"))
}

/// An npm proxy whose cooldown holds back what its upstream published
/// a day ago, with npm: a bare install and a range install the older
/// version, `npm dist-tag ls` says so, the new one is not found, and its
/// tarball asked for by its address is refused (403, npm saying when it
/// opens); a name `cooldown_exempt` matches installs the new one.
#[test]
fn npm_proxy_cooldown_with_npm() {
    if !have("npm") {
        return;
    }
    let fresh = pkgpod_base_now() - 86_400;
    let work = tempfile::tempdir().unwrap();
    let home = npm_home(work.path(), "packer", "http://127.0.0.1:9/", None);
    let mut tgz = Vec::new();
    for name in ["hello-pkg", "acme-pkg"] {
        for v in ["1.0.0", "2.0.0"] {
            tgz.push((name, v, npm_tarball(&home, work.path(), name, v)));
        }
    }
    let (port, asked) = stub_upstream_at(|port| {
        let mut files = Vec::new();
        for name in ["hello-pkg", "acme-pkg"] {
            let mut versions = serde_json::Map::new();
            for (n, v, data) in &tgz {
                if *n != name {
                    continue;
                }
                let at = format!("http://127.0.0.1:{port}/{name}/-/{name}-{v}.tgz");
                versions.insert(
                    v.to_string(),
                    json!({"name": name, "version": v, "main": "index.js",
                           "dist": {"tarball": at}}),
                );
                files.push((format!("/{name}/-/{name}-{v}.tgz"), data.clone()));
            }
            let doc = json!({
                "name": name,
                "versions": versions,
                "time": {
                    "1.0.0": "2020-01-01T00:00:00.000Z",
                    "2.0.0": utc(fresh, "%Y-%m-%dT%H:%M:%S.000Z"),
                },
                "dist-tags": {"latest": "2.0.0"},
            });
            files.push((format!("/{name}"), doc.to_string().into_bytes()));
        }
        files
    });
    let s = Server::start();
    repo(
        &s,
        &format!(
            "np --format npm -k proxy -s upstream=http://127.0.0.1:{port}/ -s visibility=public \
             -s cooldown_days=7 -s cooldown_exempt=acme-*"
        ),
    );
    let reg = s.url("/np/");
    let dir = s.dir.path();
    let apps = dir_of(&s, "apps");
    let home = npm_home(dir, "h1", &reg, None);
    let (ok, out, app) = npm_install(&home, &apps, "bare", "hello-pkg");
    assert!(ok, "{out}");
    assert!(npm_installed(&app, "hello-pkg").contains("1.0.0"));
    let (ok, out, app) = npm_install(&home, &apps, "range", "hello-pkg@>=1");
    assert!(ok, "{out}");
    assert!(npm_installed(&app, "hello-pkg").contains("1.0.0"));
    let (ok, out) = npm(&home, &apps, &["dist-tag", "ls", "hello-pkg"]);
    assert!(ok && out.trim() == "latest: 1.0.0", "{out}");
    let (ok, out, _) = npm_install(&home, &apps, "new", "hello-pkg@2.0.0");
    assert!(!ok && out.contains("ETARGET"), "{out}");
    let tgz = s.url("/np/hello-pkg/-/hello-pkg-2.0.0.tgz");
    let (ok, out, _) = npm_install(&home, &apps, "byurl", &tgz);
    let opens = utc(fresh + 7 * 86_400, "%Y-%m-%dT%H:%M:%SZ");
    let why = format!("hello-pkg 2.0.0 opens at {opens} (cooldown)");
    // npm says why: the JSON body's error.
    assert!(!ok && out.contains("403") && out.contains(&why), "{out}");
    let r = send_as(reqwest::Method::GET, &tgz, Who::Anon, "");
    assert_eq!((r.status, r.h("x-pkgpod-why")), (403, Some(why)));
    let fetched = asked.lock().unwrap().clone();
    assert!(
        !fetched.iter().any(|p| p.ends_with("hello-pkg-2.0.0.tgz")),
        "{fetched:?}"
    );

    let (ok, out, app) = npm_install(&home, &apps, "exempt", "acme-pkg");
    assert!(ok, "{out}");
    assert!(npm_installed(&app, "acme-pkg").contains("2.0.0"));
}

/// The sha256 of `data`, as hex.
fn sha_of(data: &[u8]) -> String {
    pkgpod_deb::hash::hash_bytes(data).sha256
}

/// A PyPI proxy whose cooldown holds back what its upstream uploaded a
/// day ago (PEP 700's upload-time), with pip: an install picks the older
/// version, the new one is not found, and its file asked for by its
/// address is refused (403, saying when it opens); a project
/// `cooldown_exempt` names installs the new one.
#[test]
fn pypi_proxy_cooldown_with_pip() {
    if !have_pip() {
        return;
    }
    let fresh = pkgpod_base_now() - 86_400;
    let work = tempfile::tempdir().unwrap();
    let mut files = Vec::new();
    for name in ["hello", "acme"] {
        let mut listed = Vec::new();
        for (v, at) in [("1.0", 1_577_836_800), ("2.0", fresh)] {
            let whl = make_dist(work.path(), name, v, "wheel", "", 0);
            let data = std::fs::read(&whl).unwrap();
            let file = whl.file_name().unwrap().to_str().unwrap().to_string();
            listed.push(json!({
                "filename": file,
                "url": format!("../../files/{file}"),
                "hashes": {"sha256": sha_of(&data)},
                "upload-time": utc(at, "%Y-%m-%dT%H:%M:%S.000000Z"),
            }));
            files.push((format!("/files/{file}"), data));
        }
        let page = json!({"meta": {"api-version": "1.1"}, "name": name, "files": listed});
        files.push((format!("/simple/{name}/"), page.to_string().into_bytes()));
    }
    let (port, asked) = stub_upstream_log(files);
    let s = Server::start();
    repo(
        &s,
        &format!(
            "pp --format pypi -k proxy -s upstream=http://127.0.0.1:{port}/simple/ -s visibility=public \
             -s cooldown_days=7 -s cooldown_exempt=acme"
        ),
    );
    let index = s.url("/pp/simple/");
    let t = s.dir.path().join("t");
    succeeded(pip(&["--index-url", &index, "hello"], &t));
    assert_eq!(pip_installed(&t, "hello"), "VALUE = '1.0'\n");
    let (ok, out) = pip(&["--index-url", &index, "hello==2.0"], &t);
    assert!(!ok && out.contains("(from versions: 1.0)"), "{out}");
    let two = s.url("/pp/files/hello/hello-2.0-py3-none-any.whl");
    let (ok, out) = pip(&[&two], &t);
    assert!(!ok && out.contains("403"), "{out}");
    let r = send_as(reqwest::Method::GET, &two, Who::Anon, "");
    let opens = utc(fresh + 7 * 86_400, "%Y-%m-%dT%H:%M:%SZ");
    let why = format!("hello 2.0 opens at {opens} (cooldown)");
    assert_eq!((r.status, r.h("x-pkgpod-why")), (403, Some(why)));
    let fetched = asked.lock().unwrap().clone();
    assert!(
        !fetched.iter().any(|p| p.contains("hello-2.0")),
        "{fetched:?}"
    );

    succeeded(pip(&["--index-url", &index, "acme"], &t));
    assert_eq!(pip_installed(&t, "acme"), "VALUE = '2.0'\n");
}

/// apt-get `args` with its state in `dir`, its sources.list the dist
/// noble of the repository at `base`, trusted (unsigned).
fn apt_at(dir: &Path, base: &str, args: &[&str]) -> (bool, String) {
    for d in ["etc", "state/lists/partial", "cache/archives/partial"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    if !dir.join("status").exists() {
        std::fs::write(dir.join("status"), "").unwrap();
    }
    let line = format!("deb [trusted=yes] {base} noble main\n");
    std::fs::write(dir.join("etc/sources.list"), line).unwrap();
    outcome(apt(dir, args))
}

/// A redacted file is gone at its every address: apt fails to fetch a
/// redacted package from the repository and from an older version of
/// it (`@<n>/`), 410 with why, and pip to install a redacted wheel from
/// the repository and through a group; the repository's admins
/// download it still. Unredacted, apt and pip install it.
#[test]
fn redacted_files_are_gone_for_apt_and_pip() {
    let s = Server::start();
    if have("dpkg-deb") && have("apt-get") {
        repo(&s, "ppa -s sign=false -s visibility=public");
        s.cli(&[
            "op",
            "ppa",
            "dist-set",
            "name=noble",
            "components=main",
            "-y",
        ])
        .unwrap();
        let debs = dir_of(&s, "debs");
        let deb = pkgpod_deb::testutil::build_deb(&debs, "hello", "1.0", "all", "xz", "");
        s.cli(&["upload", "ppa", deb.to_str().unwrap()]).unwrap();
        let v = s.json(&["versions", "ppa"]);
        let seq = v[0]["seq"].as_i64().unwrap();
        // A later version, so that @seq is an older one's address.
        let other = pkgpod_deb::testutil::build_deb(&debs, "acme", "1.0", "all", "xz", "");
        s.cli(&["upload", "ppa", other.to_str().unwrap()]).unwrap();
        let packages = get(&s.url("/ppa/dists/noble/main/binary-all/Packages"), None).1;
        let pool = packages
            .split("\n\n")
            .find(|p| p.contains("Package: hello\n"))
            .and_then(|p| p.lines().find_map(|l| l.strip_prefix("Filename: ")))
            .unwrap()
            .to_string();
        let bases = [s.url("/ppa/"), s.url(&format!("/ppa/@{seq}/"))];
        for (n, base) in bases.iter().enumerate() {
            let a = s.dir.path().join(format!("apt{n}"));
            succeeded(apt_at(&a, base, &["update"]));
        }
        s.cli(&[
            "redaction",
            "create",
            "ppa",
            &pool,
            "--reason",
            "holds a key",
        ])
        .unwrap();
        for (n, base) in bases.iter().enumerate() {
            let a = s.dir.path().join(format!("apt{n}"));
            let (ok, out) = apt_at(&a, base, &["download", "hello"]);
            assert!(!ok && out.contains("410"), "{base}: {out}");
            let r = send_as(
                reqwest::Method::GET,
                &format!("{base}{pool}"),
                Who::Anon,
                "",
            );
            let why = Some("redacted: holds a key".to_string());
            assert_eq!((r.status, r.h("x-pkgpod-why")), (410, why), "{base}");
        }
        let data = std::fs::read(&deb).unwrap();
        let file = format!(
            "{}/api/v1/repos/ppa/redactions/{}/file",
            s.api,
            sha_of(&data)
        );
        let admin = admin_password(&s);
        let r = reqwest::blocking::Client::new()
            .get(&file)
            .basic_auth("admin", Some(&admin))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.bytes().unwrap().as_ref(), data.as_slice());
        s.cli(&["redaction", "delete", "ppa", &pool, "-y"]).unwrap();
        for (n, base) in bases.iter().enumerate() {
            let a = s.dir.path().join(format!("apt{n}"));
            succeeded(apt_at(&a, base, &["download", "hello"]));
            assert!(a.join("hello_1.0_all.deb").is_file(), "{base}");
        }
    }
    if have_pip() {
        repo(&s, "py --format pypi -s visibility=public");
        repo(
            &s,
            "pg --format pypi -k group -s members=py -s visibility=public",
        );
        let whl = make_dist(&dir_of(&s, "dists"), "hello", "1.0", "wheel", "", 0);
        s.cli(&["upload", "py", whl.to_str().unwrap()]).unwrap();
        let sha = format!("sha256:{}", sha_of(&std::fs::read(&whl).unwrap()));
        s.cli(&["redaction", "create", "py", &sha, "--reason", "holds a key"])
            .unwrap();
        let t = s.dir.path().join("t");
        for r in ["py", "pg"] {
            let index = s.url(&format!("/{r}/simple/"));
            let (ok, out) = pip(&["--index-url", &index, "hello"], &t);
            assert!(!ok && out.contains("410"), "{r}: {out}");
        }
        s.cli(&["redaction", "delete", "py", &sha, "-y"]).unwrap();
        for r in ["py", "pg"] {
            let index = s.url(&format!("/{r}/simple/"));
            succeeded(pip(&["--index-url", &index, "hello"], &t));
            assert_eq!(pip_installed(&t, "hello"), "VALUE = '1.0'\n");
        }
    }
}

/// A GitLab token's shape, made of parts here (the scanner finds it).
fn planted_token() -> String {
    format!("{}{}", ["gl", "pat", "-"].concat(), "x1-_".repeat(5))
}

/// `m path` of the API as the server's admin, with a JSON body if
/// given: the status and the JSON (or the text as a string).
fn api(s: &Server, m: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
    let pw = admin_password(s);
    let mut r = reqwest::blocking::Client::new()
        .request(m, format!("{}{path}", s.api))
        .basic_auth("admin", Some(pw));
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().unwrap();
    let st = r.status().as_u16();
    let t = r.text().unwrap();
    (st, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

/// The changes held in `repo`, by the API.
fn held_list(s: &Server, repo: &str) -> Vec<Value> {
    let (st, v) = api(
        s,
        reqwest::Method::GET,
        &format!("/api/v1/repos/{repo}/held"),
        None,
    );
    assert_eq!(st, 200, "{v}");
    v.as_array().unwrap().clone()
}

/// The only change held in `repo`, found the planted token in a file
/// whose path has `inside`: its id.
#[track_caller]
fn held_one(s: &Server, repo: &str, inside: &str) -> i64 {
    let all = held_list(s, repo);
    assert_eq!(all.len(), 1, "{all:?}");
    let h = &all[0];
    let found = h["findings"][0].clone();
    assert_eq!(found["rule"], "gitlab-token", "{h}");
    let at = found["path"].as_str().unwrap_or_default();
    assert!(at.contains(inside), "{at}: {h}");
    h["id"].as_i64().unwrap()
}

/// Releases (`release`) or rejects (`reject`) held change `id` of
/// `repo` by the API: what it answered.
fn held_do(s: &Server, repo: &str, id: i64, what: &str) -> Value {
    let at = format!("/api/v1/repos/{repo}/held/{id}/{what}");
    let (mut st, mut v) = api(s, reqwest::Method::POST, &at, Some(json!({})));
    // Lane d (P10b): a rejection is asked first; the same call with its
    // confirm id does it.
    if let Some(asked) = confirm_id(st, &v) {
        let again = with_confirm(&at, &asked);
        (st, v) = api(s, reqwest::Method::POST, &again, Some(json!({})));
    }
    assert_eq!(st, 200, "{what}: {v}");
    v
}

/// A wheel `name` `version` in `dir` with a file `name`/settings.py
/// holding `text`.
fn wheel_with(dir: &Path, name: &str, version: &str, text: &str) -> PathBuf {
    let whl = make_dist(dir, name, version, "wheel", "", 0);
    let add = "import sys, zipfile\nwith zipfile.ZipFile(sys.argv[1], 'a') as z: z.writestr(sys.argv[2], sys.argv[3])\n";
    let inner = format!("{name}/settings.py");
    let o = Command::new("python3")
        .args(["-I", "-c", add])
        .arg(&whl)
        .args([inner.as_str(), text])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    whl
}

/// twine's upload of a wheel holding a token, to a repository whose
/// scanner holds what it finds (scan_verdict=quarantine): 202 with why;
/// pip finds nothing until a repository admin releases it (the API's
/// held list says what was found where), then installs it; a rejected
/// one is never there.
#[test]
fn twine_upload_with_a_secret_is_held() {
    if !have_pip() {
        return;
    }
    let s = Server::start();
    repo(
        &s,
        "py --format pypi -s visibility=public -s scan_verdict=quarantine",
    );
    let w = token(&s, "w", "py", true);
    let dists = dir_of(&s, "dists");
    let secret = format!("TOKEN = {:?}\n", planted_token());
    let index = s.url("/py/simple/");
    let t = s.dir.path().join("t");

    let whl = wheel_with(&dists, "hello", "1.0", &secret);
    let (st, said) = twine_upload(&s.url("/py/"), Some(("__token__", &w)), &whl);
    assert_eq!(st, 202, "{said}");
    assert!(said.starts_with("held for review: secrets"), "{said}");
    let id = held_one(&s, "py", "hello/settings.py");
    assert!(!pip(&["--index-url", &index, "hello"], &t).0);
    held_do(&s, "py", id, "release");
    succeeded(pip(&["--index-url", &index, "hello"], &t));
    assert_eq!(pip_installed(&t, "hello"), "VALUE = '1.0'\n");

    let whl = wheel_with(&dists, "hello", "2.0", &secret);
    let (st, said) = twine_upload(&s.url("/py/"), Some(("__token__", &w)), &whl);
    assert_eq!(st, 202, "{said}");
    let id = held_one(&s, "py", "hello/settings.py");
    held_do(&s, "py", id, "reject");
    assert!(held_list(&s, "py").is_empty());
    let (ok, out) = pip(&["--index-url", &index, "hello==2.0"], &t);
    assert!(!ok && out.contains("(from versions: 1.0)"), "{out}");
}

/// npm's publish of a package holding a token, to a repository whose
/// scanner holds what it finds: answered 202, which npm takes as
/// published, though npm install finds no such version until a
/// repository admin releases it, then installs it; a rejected one is
/// never there.
#[test]
fn npm_publish_with_a_secret_is_held() {
    if !have("npm") {
        return;
    }
    let s = Server::start();
    repo(
        &s,
        "js --format npm -s visibility=public -s scan_verdict=quarantine",
    );
    let w = token(&s, "w", "js", true);
    let reg = s.url("/js/");
    let dir = s.dir.path();
    let publisher = npm_home(dir, "pub", &reg, Some(&w));
    let src = dir_of(&s, "src");
    let apps = dir_of(&s, "apps");
    let secret = format!("token={}\n", planted_token());
    let extra = [("settings.txt", secret.as_str())];

    let p = npm_package(&src, "hello-pkg", "1.0.0", &extra);
    // npm prints "+ hello-pkg@1.0.0" of a 202 too: the answer's message
    // is not shown.
    succeeded(npm(&publisher, &p, &["publish"]));
    let id = held_one(&s, "js", "settings.txt");
    let home = npm_home(dir, "h1", &reg, None);
    assert!(!npm_install(&home, &apps, "before", "hello-pkg@1.0.0").0);
    held_do(&s, "js", id, "release");
    let home = npm_home(dir, "h2", &reg, None);
    let (ok, out, app) = npm_install(&home, &apps, "after", "hello-pkg@1.0.0");
    assert!(ok, "{out}");
    assert!(npm_installed(&app, "hello-pkg").contains("1.0.0"));

    let p = npm_package(&src, "hello-pkg", "1.1.0", &extra);
    succeeded(npm(&publisher, &p, &["publish"]));
    let id = held_one(&s, "js", "settings.txt");
    held_do(&s, "js", id, "reject");
    assert!(held_list(&s, "js").is_empty());
    let home = npm_home(dir, "h3", &reg, None);
    let (ok, out, _) = npm_install(&home, &apps, "rejected", "hello-pkg@1.1.0");
    assert!(!ok && out.contains("ETARGET"), "{out}");
}

/// cargo with its own home `home` (as [`cargo_with`] runs it), `args`
/// in `cwd` with the token of registry `crates`: not run yet.
fn cargo_cmd(home: &Path, cwd: &Path, args: &[&str], tok: &str) -> Command {
    let mut c = Command::new("cargo");
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("CARGO_HOME", home.join("cargo"))
        .env("CARGO_TARGET_DIR", home.join("target"))
        .env("CARGO_TERM_COLOR", "never")
        .env("CARGO_REGISTRIES_CRATES_TOKEN", tok);
    let rustup = std::env::var_os("RUSTUP_HOME").or_else(|| {
        std::env::var_os("HOME").map(|h| Path::new(&h).join(".rustup").into_os_string())
    });
    if let Some(r) = rustup {
        c.env("RUSTUP_HOME", r);
    }
    if let Some(t) = std::env::var_os("RUSTUP_TOOLCHAIN") {
        c.env("RUSTUP_TOOLCHAIN", t);
    }
    c.args(args).current_dir(cwd);
    c
}

/// A cargo home under the server's directory, its registry "crates"
/// the server's repository crates, its token from cargo's environment.
fn cargo_home(s: &Server) -> PathBuf {
    let home = s.dir.path().join("cargohome");
    std::fs::create_dir_all(home.join("cargo")).unwrap();
    let cfg = format!(
        "[registries.crates]\nindex = \"sparse+{}\"\n\n\
         [registry]\nglobal-credential-providers = [\"cargo:token\"]\n",
        s.url("/crates/index/")
    );
    std::fs::write(home.join("cargo/config.toml"), cfg).unwrap();
    home
}

/// cargo's publish of a crate holding a token, to a repository whose
/// scanner holds what it finds: cargo is told why and waits for the
/// crate; a repository admin releases it, cargo sees it in the index and
/// an app builds with it. A rejected one never comes (cargo, waiting,
/// is stopped) and an app that asks for it does not build.
#[test]
fn cargo_publish_with_a_secret_is_held() {
    if !have("cargo") {
        return;
    }
    let s = Server::start();
    repo(&s, "crates --format cargo -s scan_verdict=quarantine");
    let tok = token(&s, "w", "crates", true);
    let home = cargo_home(&s);
    let src = dir_of(&s, "src");
    let secret = format!("pub const TOKEN: &str = {:?};\n", planted_token());
    let lib = |v: &str| {
        let body = format!("{secret}pub fn hello() -> &'static str {{ \"hello_pod {v}\" }}\n");
        cargo_crate(&src, "hello_pod", v, "", ("lib.rs", &body))
    };
    let publish = ["publish", "--registry", "crates", "--no-verify"];
    let wait_held = || {
        let t0 = std::time::Instant::now();
        loop {
            if !held_list(&s, "crates").is_empty() {
                return held_one(&s, "crates", "src/lib.rs");
            }
            assert!(t0.elapsed().as_secs() < 60, "never held");
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    };
    let run = |c: &mut Command| {
        c.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };

    let cargo = run(&mut cargo_cmd(&home, &lib("0.1.0"), &publish, &tok));
    let id = wait_held();
    held_do(&s, "crates", id, "release");
    let (ok, out) = outcome(cargo.wait_with_output().unwrap());
    assert!(ok && out.contains("held for review: secrets"), "{out}");
    let main = "fn main() { println!(\"{}\", hello_pod::hello()); }\n";
    let dep = |v: &str| format!("hello_pod = {{ version = \"={v}\", registry = \"crates\" }}\n");
    let app = cargo_crate(&src, "app", "0.1.0", &dep("0.1.0"), ("main.rs", main));
    let (ok, out) = outcome(
        cargo_cmd(&home, &app, &["run", "-q"], &tok)
            .output()
            .unwrap(),
    );
    assert!(ok && out.contains("hello_pod 0.1.0"), "{out}");

    let mut cargo = run(&mut cargo_cmd(&home, &lib("0.2.0"), &publish, &tok));
    let id = wait_held();
    held_do(&s, "crates", id, "reject");
    let _ = cargo.kill();
    let _ = cargo.wait();
    assert!(held_list(&s, "crates").is_empty());
    let app = cargo_crate(&src, "app2", "0.1.0", &dep("0.2.0"), ("main.rs", main));
    let (ok, out) = outcome(
        cargo_cmd(&home, &app, &["run", "-q"], &tok)
            .output()
            .unwrap(),
    );
    assert!(!ok && out.contains("hello_pod"), "{out}");
}

/// A hook "slow" that takes two seconds to pass each upload, run by
/// `repos`.
fn slow_hook(s: &Server, repos: &[&str]) {
    let say = "sleep 2; echo '{\"result\":\"pass\"}'";
    s.cli(&["hook", "create", "slow", "--command", "/bin/sh", "-c", say])
        .unwrap();
    for r in repos {
        s.cli(&["repo", "set", r, "hooks_before=slow"]).unwrap();
    }
}

/// Two npm publishes of one package while a slow hook checks each, the
/// second begun while the first is checked: both are published, no
/// conflict, and latest is the one published last. Two uploads of other
/// content to one file path at once: one is published, the other
/// refused (409) as changed while it was checked.
#[test]
fn uploads_at_once_under_a_slow_hook() {
    let s = Server::start();
    repo(&s, "js --format npm -s visibility=public");
    repo(&s, "f --format files -s visibility=public");
    slow_hook(&s, &["js", "f"]);
    let w = token(&s, "w", "js,f", true);
    if have("npm") {
        let reg = s.url("/js/");
        let dir = s.dir.path();
        let src = dir_of(&s, "src");
        let mut runs = Vec::new();
        for (n, v) in ["1.0.0", "1.1.0"].into_iter().enumerate() {
            let home = npm_home(dir, &format!("pub{n}"), &reg, Some(&w));
            let p = npm_package(&src, "hello-pkg", v, &[]);
            runs.push(std::thread::spawn(move || npm(&home, &p, &["publish"])));
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        for r in runs {
            succeeded(r.join().unwrap());
        }
        let doc: Value = serde_json::from_str(&get(&s.url("/js/hello-pkg"), None).1).unwrap();
        let mut vs: Vec<&String> = doc["versions"].as_object().unwrap().keys().collect();
        vs.sort();
        assert_eq!(vs, ["1.0.0", "1.1.0"], "{doc}");
        // The one published last, whichever npm got there first.
        let v = s.json(&["versions", "js"]);
        let last = v
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| {
                let said = x["summary"].as_str()?.strip_prefix("publish hello-pkg@")?;
                Some((x["seq"].as_i64()?, said.split(' ').next()?.to_string()))
            })
            .max()
            .unwrap();
        assert_eq!(doc["dist-tags"]["latest"], last.1.as_str(), "{doc} {v}");
    }
    let put = |body: &'static str| {
        let (url, w) = (s.url("/f/conf/a.txt"), w.clone());
        std::thread::spawn(move || put_with(&url, ("token", &w), body))
    };
    let one = put("hello");
    std::thread::sleep(std::time::Duration::from_millis(500));
    let two = put("acme");
    let (one, two) = (one.join().unwrap(), two.join().unwrap());
    let mut st = [one.0, two.0];
    st.sort();
    assert_eq!(st, [201, 409], "{one:?} {two:?}");
    let refused = if one.0 == 409 { &one.1 } else { &two.1 };
    let said = "changed while the upload was checked: conf/a.txt";
    assert!(refused.contains(said), "{refused}");
    let kept = if one.0 == 201 { "hello" } else { "acme" };
    assert_eq!(get(&s.url("/f/conf/a.txt"), None), (200, kept.to_string()));
}

/// npm's publish of `name` `version` to `repo` (its tarball made up)
/// with token `w`, as npm sends it.
fn npm_put(s: &Server, w: &str, repo: &str, name: &str, version: &str) {
    let tgz = format!("{name} {version}").into_bytes();
    let file = format!("{name}-{version}.tgz");
    let doc = json!({
        "name": name,
        "versions": {version: {"name": name, "version": version}},
        "dist-tags": {"latest": version},
        "_attachments": {file: {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/{repo}/{name}")))
        .bearer_auth(w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{name}: {}", r.text().unwrap());
}

/// A dump taken in by a new server on new data keeps what was withheld
/// and held: a redacted file answers 410 still (its admins download
/// it), a quarantined version's tarball 403, a hidden one is left out of
/// its packument and downloaded still, and a change held for review is
/// listed and released there, its file then served. The dump alone
/// carries their files (`--blobs copy`: none is taken from the old
/// store).
#[test]
fn a_dump_keeps_what_is_withheld_and_held() {
    let mut s = Server::start();
    repo(&s, "f --format files -s visibility=public");
    upload_text(&s, "f", "conf/a.txt", "hello key\n");
    s.cli(&[
        "redaction",
        "create",
        "f",
        "conf/a.txt",
        "--reason",
        "holds a key",
    ])
    .unwrap();
    let secret = format!("token: {}\n", planted_token());
    let held = s.dir.path().join("b.txt");
    std::fs::write(&held, &secret).unwrap();
    let out = s
        .cli(&[
            "upload",
            "f",
            held.to_str().unwrap(),
            "-s",
            "path=conf/b.txt",
        ])
        .unwrap();
    assert!(out.contains("held for review"), "{out}");
    repo(&s, "js --format npm -s visibility=public");
    let w = token(&s, "w", "js", true);
    for v in ["1.0.0", "2.0.0", "3.0.0"] {
        npm_put(&s, &w, "js", "hello", v);
    }
    s.cli(&[
        "state",
        "set",
        "js",
        "hello@1.0.0",
        "quarantined",
        "--reason",
        "a bad build",
    ])
    .unwrap();
    cli_ok(&s, "state set js hello@2.0.0 hidden --reason yanked");
    let states = s.json(&["state", "list", "js"]);

    let _ = s.child.kill();
    let _ = s.child.wait();
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap(), "--blobs", "copy"]);
    assert!(ok, "{out}");
    let cfg = s.dir.path().join("new.toml");
    let mport = free_port();
    let listen = format!("127.0.0.1:{mport}");
    crate::server::write_config(&cfg, &s.dir.path().join("new"), &listen, "log = \"warn\"\n");
    let (ok, out) = crate::server::admin_of(&cfg, &["import", dump.to_str().unwrap()]);
    assert!(ok && !out.contains("warning"), "{out}");
    s.api = format!("http://127.0.0.1:{mport}");
    s.child = crate::server::serve(&cfg, std::process::Stdio::inherit());
    s.wait_api();
    s.wait_listening(s.serve_port, Some("default"));
    let pw = admin_password(&s);
    s.cli_in(
        &["login", "-u", "admin", "--admin", "--password-stdin"],
        &pw,
    )
    .unwrap();

    let anon = |p: &str| send_as(reqwest::Method::GET, &s.url(p), Who::Anon, "");
    let r = anon("/f/conf/a.txt");
    let why = Some("redacted: holds a key".to_string());
    assert_eq!((r.status, r.h("x-pkgpod-why")), (410, why), "{}", r.body);
    let sha = sha_of(b"hello key\n");
    let (st, body) = api(
        &s,
        reqwest::Method::GET,
        &format!("/api/v1/repos/f/redactions/{sha}/file"),
        None,
    );
    assert_eq!((st, body), (200, Value::String("hello key\n".into())));
    let r = anon("/js/hello/-/hello-1.0.0.tgz");
    let why = Some("hello 1.0.0 is quarantined: a bad build".to_string());
    assert_eq!((r.status, r.h("x-pkgpod-why")), (403, why), "{}", r.body);
    assert_eq!(anon("/js/hello/-/hello-2.0.0.tgz").status, 200);
    let doc: Value = serde_json::from_str(&anon("/js/hello").body).unwrap();
    let vs: Vec<&String> = doc["versions"].as_object().unwrap().keys().collect();
    assert_eq!(vs, ["3.0.0"], "{doc}");
    assert_eq!(s.json(&["state", "list", "js"]), states);

    assert_eq!(anon("/f/conf/b.txt").status, 404);
    let id = held_one(&s, "f", "conf/b.txt");
    held_do(&s, "f", id, "release");
    assert_eq!(anon("/f/conf/b.txt").body, secret);
}

/// With the default `replace` (admin), a package version's file of other
/// content replaces the old one when a repository admin's token uploads
/// it, a Debian package (asking to replace) and a Maven release file,
/// and is refused to a writer (409, saying who may); apt fetches the
/// admin's package.
#[test]
fn admins_replace_package_files_by_default() {
    let s = Server::start();
    repo(&s, "m --format maven -s visibility=public");
    let w = token(&s, "w", "m", true);
    let a = s
        .cli(&["token", "create", "a", "--repos", "m", "--admin"])
        .unwrap()
        .trim()
        .to_string();
    let jar = "/m/org/acme/hello/1.0/hello-1.0.jar";
    assert_eq!(put_with(&s.url(jar), ("token", &w), "one").0, 201);
    let (st, said) = put_with(&s.url(jar), ("token", &w), "two");
    assert_eq!(st, 409, "{said}");
    let sentence = "org/acme/hello/1.0/hello-1.0.jar is there with other content: \
                    only an admin of m replaces a package version's file (replace=admin)";
    assert!(said.contains(sentence), "{said}");
    assert_eq!(put_with(&s.url(jar), ("token", &a), "two").0, 201);
    assert_eq!(get(&s.url(jar), None), (200, "two".to_string()));

    if !have("dpkg-deb") {
        return;
    }
    repo(&s, "ppa -s sign=false -s visibility=public");
    s.cli(&[
        "op",
        "ppa",
        "dist-set",
        "name=noble",
        "components=main",
        "-y",
    ])
    .unwrap();
    let w = token(&s, "dw", "ppa", true);
    let a = s
        .cli(&["token", "create", "da", "--repos", "ppa", "--admin"])
        .unwrap()
        .trim()
        .to_string();
    let deb = |dir: &str, depends: &str| {
        let d = dir_of(&s, dir);
        std::fs::read(pkgpod_deb::testutil::build_deb(
            &d, "hello", "1.0", "all", "xz", depends,
        ))
        .unwrap()
    };
    let at = s.url("/ppa/x/hello_1.0_all.deb?dists=noble");
    assert_eq!(put_with(&at, ("token", &w), deb("one", "")).0, 201);
    let other = deb("two", "Depends: libc6\n");
    let at = format!("{at}&replace=1");
    let (st, said) = put_with(&at, ("token", &w), other.clone());
    assert_eq!(st, 409, "{said}");
    let sentence = "is there with other content: only an admin of ppa replaces a package \
                    version's file (replace=admin)";
    assert!(said.contains(sentence), "{said}");
    assert_eq!(put_with(&at, ("token", &a), other.clone()).0, 201);
    let packages = get(&s.url("/ppa/dists/noble/main/binary-all/Packages"), None).1;
    assert!(packages.contains("Depends: libc6"), "{packages}");
    if have("apt-get") {
        let dir = s.dir.path().join("apt");
        succeeded(apt_at(&dir, &s.url("/ppa/"), &["update"]));
        succeeded(apt_at(&dir, &s.url("/ppa/"), &["download", "hello"]));
        let got = std::fs::read(dir.join("hello_1.0_all.deb")).unwrap();
        assert!(got == other, "apt fetched the old package");
    }
}

/// `publish_rules` set through the API give a new name matching one to
/// the repository's admins: cargo's publish of such a crate by a writer
/// is refused, saying so; by an admin's token, published; its next
/// version then by the writer.
#[test]
fn publish_rules_through_the_api_with_cargo() {
    if !have("cargo") {
        return;
    }
    let s = Server::start();
    repo(&s, "crates --format cargo");
    let (st, v) = api(
        &s,
        reqwest::Method::PATCH,
        "/api/v1/repos/crates",
        Some(json!({"settings": {"publish_rules": [{"pattern": "acme_*", "role": "admin"}]}})),
    );
    assert_eq!(st, 200, "{v}");
    let w = token(&s, "w", "crates", true);
    let a = s
        .cli(&["token", "create", "a", "--repos", "crates", "--admin"])
        .unwrap()
        .trim()
        .to_string();
    let home = cargo_home(&s);
    let src = dir_of(&s, "src");
    let publish = ["publish", "--registry", "crates", "--no-verify"];
    let krate = |name: &str, v: &str| cargo_crate(&src, name, v, "", ("lib.rs", ""));
    let run =
        |dir: &Path, tok: &str| outcome(cargo_cmd(&home, dir, &publish, tok).output().unwrap());

    let (ok, out) = run(&krate("acme_tool", "0.1.0"), &w);
    let said = "acme_tool is a new name in crates, whose publish_rules give it to its admins";
    assert!(!ok && out.contains(said), "{out}");
    succeeded(run(&krate("hello_pod", "0.1.0"), &w));
    succeeded(run(&krate("acme_tool", "0.1.0"), &a));
    succeeded(run(&krate("acme_tool", "0.2.0"), &w));
    let index = get(&s.url("/crates/index/ac/me/acme_tool"), Some(("token", &w))).1;
    assert_eq!(index.lines().count(), 2, "{index}");
}
