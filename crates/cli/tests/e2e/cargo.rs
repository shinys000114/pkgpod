// SPDX-License-Identifier: AGPL-3.0-only

//! Cargo registries: hosted, proxies and groups, with cargo.

use std::path::{Path, PathBuf};

use pkgpod_deb::testutil::have;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{repo, repo_token, succeeded, tar_gz, token, write_files};

const PUBLISH: [&str; 4] = ["publish", "--registry", "crates", "--no-verify"];

/// What an app made by [`app`] prints with this: hello_pod's hello().
const PRINT_HELLO: &str = "println!(\"{}\", hello_pod::hello());";

/// A cargo home `dir`/`name`, its registry "crates" at the sparse index
/// `index`; cargo keeps a token in its credentials when `creds`.
fn cargo_home(dir: &Path, name: &str, index: &str, creds: bool) -> PathBuf {
    let home = dir.join(name);
    std::fs::create_dir_all(home.join("cargo")).unwrap();
    let mut cfg = format!("[registries.crates]\nindex = \"sparse+{index}\"\n");
    if creds {
        cfg.push_str("\n[registry]\nglobal-credential-providers = [\"cargo:token\"]\n");
    }
    std::fs::write(home.join("cargo/config.toml"), cfg).unwrap();
    home
}

/// A library crate in `dir` whose hello() says its name and version.
fn lib(dir: &Path, name: &str, version: &str) -> PathBuf {
    let src = format!("pub fn hello() -> &'static str {{ \"{name} {version}\" }}\n");
    cargo_crate(dir, name, version, "", ("lib.rs", &src))
}

/// An app 0.1.0 in `dir` with `deps`, whose main runs `main`.
fn app(dir: &Path, name: &str, deps: &str, main: &str) -> PathBuf {
    let main = format!("fn main() {{ {main} }}\n");
    cargo_crate(dir, name, "0.1.0", deps, ("main.rs", &main))
}

/// A dependency on `name` `req` of registry "crates".
fn dep(name: &str, req: &str) -> String {
    format!("{name} = {{ version = \"{req}\", registry = \"crates\" }}\n")
}

/// A publish's body as cargo sends it: the metadata, then the crate.
fn publish_body(meta: &[u8], krate: &[u8]) -> Vec<u8> {
    let mut body = (meta.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(meta);
    body.extend_from_slice(&(krate.len() as u32).to_le_bytes());
    body.extend_from_slice(krate);
    body
}

/// A cargo group's and a cargo proxy's index/config.json are their own:
/// downloads and the api at their address (cargo searches and logs in
/// there; a publish there they refuse), and auth required unless they
/// are public and so is every member a group lists (a proxy's upstream
/// that cannot be reached too). Shared caches keep it only where every
/// caller reads the same: anonymously. Its ETag is of the body, answered
/// 304 to an If-None-Match it matches (or `*`), by GET and HEAD, and a
/// HEAD has the GET's headers and no body. Callers with no role are
/// refused as before, at a public group with a private member as at a
/// private group. cargo logs in at a private proxy, again with the token
/// it keeps (it then reads the config with that token, and needs its
/// api).
#[test]
fn cargo_group_and_proxy_answer_their_own_config() {
    let s = Server::start();
    // csec is made private once the public group lists it.
    repo(&s, "cpub --format cargo -s visibility=public");
    repo(&s, "csec --format cargo -s visibility=public");
    for (g, members, vis) in [
        ("cgopen", "cpub", "public"),
        ("cgmixed", "csec,cpub", "public"),
        ("cgclosed", "cpub", "private"),
    ] {
        let spec = format!("{g} --format cargo -k group -s members={members} -s visibility={vis}");
        repo(&s, &spec);
    }
    s.cli(&["repo", "set", "csec", "visibility=private"])
        .unwrap();
    let up = format!("upstream=http://127.0.0.1:{}/index/", dead_port());
    for (p, vis) in [("cpopen", "public"), ("cpclosed", "private")] {
        let spec = format!("{p} --format cargo -k proxy -s {up} -s visibility={vis}");
        repo(&s, &spec);
    }
    // One who may read others alone, and one for each repository.
    let other = token(&s, "other", "cpub,cpopen", false);
    let own = |r: &str| token(&s, r, r, false);
    let (mixed, gclosed, pclosed) = (own("cgmixed"), own("cgclosed"), own("cpclosed"));
    let c = reqwest::blocking::Client::new();
    // ((status, [content-type, cache-control, etag, content-length]), body)
    let ask = |head: bool, path: &str, t: Option<&str>, inm: Option<&str>| {
        let mut b = if head {
            c.head(s.url(path))
        } else {
            c.get(s.url(path))
        };
        if let Some(t) = t {
            b = b.bearer_auth(t);
        }
        if let Some(v) = inm {
            b = b.header("if-none-match", v);
        }
        let r = b.send().unwrap();
        let h = |k: &str| r.headers().get(k).map_or("", |v| v.to_str().unwrap());
        let hs =
            ["content-type", "cache-control", "etag", "content-length"].map(|k| h(k).to_string());
        ((r.status().as_u16(), hs), r.text().unwrap())
    };
    let ty = "application/json".to_string();
    for (r, auth, callers) in [
        ("cgopen", false, vec![None, Some(other.as_str())]),
        ("cgmixed", true, vec![Some(mixed.as_str())]),
        ("cgclosed", true, vec![Some(gclosed.as_str())]),
        ("cpopen", false, vec![None, Some(other.as_str())]),
        ("cpclosed", true, vec![Some(pclosed.as_str())]),
    ] {
        let path = format!("/{r}/index/config.json");
        let want = json!({
            "dl": s.url(&format!("/{r}/api/v1/crates")),
            "api": s.url(&format!("/{r}")),
            "auth-required": auth,
        });
        for t in callers {
            let cc = if t.is_none() {
                "no-cache"
            } else {
                "private, no-cache"
            };
            let ((st, hs), body) = ask(false, &path, t, None);
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let etag = format!("\"{}\"", pkgpod_base::Digest::of(body.as_bytes()).hex());
            let heads = [ty.clone(), cc.into(), etag.clone(), body.len().to_string()];
            assert_eq!(
                (st, &hs[..3], &v),
                (200, &heads[..3], &want),
                "GET {path} {t:?}: {body}"
            );
            let headed = ((200, heads), String::new());
            assert_eq!(ask(true, &path, t, None), headed, "HEAD {path} {t:?}");
            // Its own ETag, or any: not modified; another's: the document
            // again.
            for (inm, want_st) in [(etag.as_str(), 304), ("*", 304), ("\"other\"", 200)] {
                for head in [false, true] {
                    let ((st, hs), rest) = ask(head, &path, t, Some(inm));
                    let want_body = if want_st == 200 && !head { &body } else { "" };
                    assert_eq!(
                        (st, hs[2].as_str(), rest.as_str()),
                        (want_st, etag.as_str(), want_body),
                        "If-None-Match {inm} {path} {t:?} head {head}"
                    );
                }
            }
        }
    }
    // Refused as before: anonymously (401), and by a token for another
    // repository (404); at a public group with a private member too.
    for r in ["cgclosed", "cgmixed", "cpclosed"] {
        let path = format!("/{r}/index/config.json");
        for (t, want) in [(None, 401), (Some(other.as_str()), 404)] {
            for head in [false, true] {
                let ((st, _), _) = ask(head, &path, t, None);
                assert_eq!(st, want, "{path} {t:?} head {head}");
            }
        }
    }
    if have("cargo") {
        let index = s.url("/cpclosed/index/");
        let home = cargo_home(s.dir.path(), "home-login", &index, true);
        for n in ["first", "again"] {
            let login = ["login", "--registry", "crates"];
            let (ok, out) = cargo_with(&home, &home, &login, None, Some(&format!("{pclosed}\n")));
            assert!(ok, "cargo login at the proxy, {n}: {out}");
        }
    }
}

/// A group of cargo registries with cargo: each crate from the first
/// member that has it; cargo search and cargo login through the group,
/// whose config names its own address as the api; a publish there
/// refused in the group's words.
#[test]
fn group_of_cargo_registries() {
    if !have("cargo") {
        return;
    }
    let s = Server::start();
    let dir = s.dir.path();
    repo(&s, "c1 --format cargo");
    repo(&s, "c2 --format cargo");
    repo(&s, "cg --format cargo -k group -s members=c1,c2");
    let w = token(&s, "w", "c1,c2", true);
    let home_for = |r: &str| {
        cargo_home(
            dir,
            &format!("home-{r}"),
            &s.url(&format!("/{r}/index/")),
            true,
        )
    };
    for (r, n, v) in [
        ("c1", "hello_pod", "0.1.0"),
        ("c2", "hello_pod", "0.2.0"),
        ("c2", "only_two", "1.0.0"),
    ] {
        let d = lib(&dir.join(format!("src-{r}")), n, v);
        succeeded(cargo(&home_for(r), &d, &PUBLISH, &w));
    }
    let gt = token(&s, "r", "cg", false);
    let home = home_for("cg");
    let main = "println!(\"{} {}\", hello_pod::hello(), only_two::hello());";
    let both = |hello: &str| dep("hello_pod", hello) + &dep("only_two", "1");
    let a = app(&dir.join("apps"), "app", &both("0.1"), main);
    let (ok, out) = cargo(&home, &a, &["run", "-q"], &gt);
    assert!(
        ok && out.contains("hello_pod 0.1.0 only_two 1.0.0"),
        "{out}"
    );
    let b = app(&dir.join("apps"), "app2", &both("0.2"), main);
    let (ok, out) = cargo(&home, &b, &["run", "-q"], &gt);
    assert!(!ok, "a later member's version: {out}");
    // The group's config: its own rights and download address.
    let r = reqwest::blocking::Client::new().get(s.url("/cg/index/config.json"));
    let cfg: Value = r
        .header("authorization", &gt)
        .send()
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(cfg["auth-required"], true, "{cfg}");
    assert!(cfg["dl"].as_str().unwrap().contains("/cg/"), "{cfg}");
    // cargo search through the group: every member's crates, a name the
    // first member's (o is in both names).
    let search = ["search", "--registry", "crates", "o"];
    let login = ["login", "--registry", "crates"];
    let found = |out: &str| {
        out.contains("hello_pod = \"0.1.0\"")
            && out.contains("only_two = \"1.0.0\"")
            && !out.contains("0.2.0")
    };
    let (ok, out) = cargo_with(&home, &home, &search, Some(&gt), None);
    assert!(ok && found(&out), "cargo search: {out}");
    // cargo login as How to install says (the token on its stdin), into
    // cargo's own credentials: its search then sends that token.
    let (ok, out) = cargo_with(&home, &home, &login, None, Some(&format!("{gt}\n")));
    assert!(ok, "cargo login: {out}");
    let (ok, out) = cargo_with(&home, &home, &search, None, None);
    assert!(ok && found(&out), "cargo search after login: {out}");
    // Publishing goes to a member: the group refuses it, in its words.
    let d = cargo_crate(&dir.join("src-g"), "new_one", "1.0.0", "", ("lib.rs", ""));
    let (ok, out) = cargo(&home, &d, &PUBLISH, &gt);
    assert!(
        !ok && out.contains("cg is a group: it is read only"),
        "{out}"
    );
    // A public group of public members: cargo reads the config with no
    // token, and logs in only where it names an api.
    for r in ["c1", "c2", "cg"] {
        s.cli(&["repo", "set", r, "visibility=public"]).unwrap();
    }
    let open = cargo_home(dir, "home-open", &s.url("/cg/index/"), false);
    let (ok, out) = cargo_with(&open, &open, &login, None, Some(&format!("{gt}\n")));
    assert!(ok, "cargo login at the public group: {out}");
    let (ok, out) = cargo_with(&open, &open, &search, None, None);
    assert!(ok && found(&out), "cargo search at the public group: {out}");
}

/// A Cargo proxy of another pkgpod's registry, with cargo; a crate whose
/// checksum is not the index's is refused and not kept.
#[test]
fn cargo_proxy_cache() {
    if !have("cargo") {
        return;
    }
    let up = Server::start();
    let ut = repo_token(&up, "crates --format cargo -s visibility=public");
    let uindex = up.url("/crates/index/");
    let d = lib(&up.dir.path().join("src"), "hello_pod", "0.1.0");
    let (ok, out) = cargo(
        &cargo_home(up.dir.path(), "pub", &uindex, true),
        &d,
        &PUBLISH,
        &ut,
    );
    assert!(ok, "{out}");
    let s = Server::start();
    let spec = format!("cp --format cargo -k proxy -s upstream={uindex} -s visibility=public");
    repo(&s, &spec);
    let pindex = s.url("/cp/index/");
    let cfg: Value = serde_json::from_str(&get(&format!("{pindex}config.json"), None).1).unwrap();
    assert_eq!(cfg["dl"], s.url("/cp/api/v1/crates"), "{cfg}");
    let a = app(
        &s.dir.path().join("apps"),
        "app",
        &dep("hello_pod", "0.1"),
        PRINT_HELLO,
    );
    let run = |home: &str| {
        cargo(
            &cargo_home(s.dir.path(), home, &pindex, true),
            &a,
            &["run", "-q"],
            "",
        )
    };
    let (ok, out) = run("c1");
    assert!(ok && out.contains("hello_pod 0.1.0"), "{out}");
    let d = s.json(&["downloads", "cp"]);
    assert_eq!(d["packages"][0]["name"], "hello_pod", "{d}");
    // With the upstream gone, from the cache (index files as they were).
    s.cli(&["repo", "set", "cp", "metadata_minutes=0"]).unwrap();
    drop(up);
    let (ok, out) = run("c2");
    assert!(ok && out.contains("hello_pod 0.1.0"), "{out}");
    // A crate whose checksum is not the index's.
    let line = json!({"name": "bad_crate", "vers": "1.0.0", "deps": [], "features": {},
                      "cksum": "0".repeat(64)});
    let (sport, _) = stub_upstream_at(|sport| {
        vec![
            (
                "/index/config.json".into(),
                json!({"dl": format!("http://127.0.0.1:{sport}/dl")})
                    .to_string()
                    .into_bytes(),
            ),
            (
                "/index/ba/d_/bad_crate".into(),
                format!("{line}\n").into_bytes(),
            ),
            ("/dl/bad_crate/1.0.0/download".into(), b"not it".to_vec()),
        ]
    });
    let up = format!("upstream=http://127.0.0.1:{sport}/index/");
    let spec = format!("bp --format cargo -k proxy -s {up} -s visibility=public");
    repo(&s, &spec);
    let st = get(&s.url("/bp/api/v1/crates/bad_crate/1.0.0/download"), None).0;
    assert_eq!(st, 502);
    assert!(
        !s.json(&["cache", "list", "bp"])
            .to_string()
            .contains("download")
    );
}

/// A cargo name that is not a crate name (here one not ASCII: "éa",
/// "aéb", "éab") names no crate: a hosted registry, a proxy and a group
/// of the two answer 404 for its index file and its download, and no
/// upstream is asked for it (nor for the config that names where
/// downloads are); a publish of it is refused as a hosted registry
/// refuses any name that is not a crate name. The server serves on.
#[test]
fn cargo_names_that_are_not_crate_names() {
    let s = Server::start();
    let w = repo_token(&s, "ch --format cargo -s visibility=public");
    let (port, log) = stub_upstream_at(|port| {
        let cfg = json!({"dl": format!("http://127.0.0.1:{port}/dl")}).to_string();
        vec![("/index/config.json".into(), cfg.into_bytes())]
    });
    let up = format!("upstream=http://127.0.0.1:{port}/index/");
    let spec = format!("cpx --format cargo -k proxy -s {up} -s visibility=public");
    repo(&s, &spec);
    let spec = "cgx --format cargo -k group -s members=ch,cpx -s visibility=public";
    repo(&s, spec);
    let c = reqwest::blocking::Client::new();
    // What the client gets: a status, or the error of no answer.
    let got = |p: &str| {
        let r = c.get(s.url(p)).send();
        r.map(|r| r.status().as_u16()).map_err(|e| e.to_string())
    };
    let mut answers = Vec::new();
    for repo in ["ch", "cpx", "cgx"] {
        for rel in [
            "index/3/%C3%A9/%C3%A9a",
            "index/a/b/a%C3%A9b",
            "index/%C3%A9/ab/%C3%A9ab",
            "api/v1/crates/%C3%A9a/1.0.0/download",
            "api/v1/crates/a%C3%A9b/1.0.0/download",
            "api/v1/crates/%C3%A9ab/1.0.0/download",
        ] {
            let p = format!("/{repo}/{rel}");
            answers.push((got(&p), p));
        }
    }
    let want: Vec<_> = answers.iter().map(|(_, p)| (Ok(404), p.clone())).collect();
    assert_eq!(answers, want);
    assert_eq!(*log.lock().unwrap(), Vec::<String>::new(), "upstream asked");
    // A publish of such a name: the hosted registry's refusal.
    let meta = json!({"name": "éa", "vers": "1.0.0", "deps": []}).to_string();
    let r = c
        .put(s.url("/ch/api/v1/crates/new"))
        .header("authorization", &w);
    let r = r.body(publish_body(meta.as_bytes(), b"")).send().unwrap();
    let (st, text) = (r.status().as_u16(), r.text().unwrap());
    assert!(
        st == 400 && text.contains("is not a crate name"),
        "{st} {text}"
    );
    // And the server serves on.
    for r in ["ch", "cpx", "cgx"] {
        let p = format!("/{r}/index/config.json");
        assert_eq!(got(&p), Ok(200), "{p}");
    }
}

/// The server's own failures are told in words that name nothing of
/// the server: a yank and a publish the database does not record answer
/// 500 "internal error", a publish whose crate cannot be stored (the
/// store's error names its path) the store's words.
#[test]
fn cargo_error_bodies_name_no_path() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "ch --format cargo");
    let work = s.dir.path().join("cratefail");
    let c = reqwest::blocking::Client::new();
    let publish = |v: &str| {
        let top = format!("hello-{v}");
        let dir = work.join(v);
        let manifest = format!("[package]\nname = \"hello\"\nversion = \"{v}\"\n");
        write_files(&dir, &[(&format!("{top}/Cargo.toml"), &manifest)]);
        let meta = json!({"name": "hello", "vers": v, "deps": []}).to_string();
        let body = publish_body(meta.as_bytes(), &tar_gz(&dir, &[&top]));
        let r = c.put(s.url("/ch/api/v1/crates/new"));
        let r = r.header("authorization", &tok).body(body).send().unwrap();
        (r.status().as_u16(), r.json::<Value>().unwrap())
    };
    let said = |m: &str| json!({"errors": [{"detail": m}]});
    assert_eq!(publish("1.0.0").0, 200);
    no_versions(&s);
    let r = c.delete(s.url("/ch/api/v1/crates/hello/1.0.0/yank"));
    let r = r.header("authorization", &tok).send().unwrap();
    let failed = (500, said("internal error"));
    assert_eq!((r.status().as_u16(), r.json::<Value>().unwrap()), failed);
    assert_eq!(publish("1.1.0"), failed);
    versions_again(&s);
    store_unwritable(&s);
    let not_stored = said("the server could not store the upload");
    assert_eq!(publish("1.2.0"), (500, not_stored));
}

#[test]
fn cargo_publish_build_yank() {
    if !have("cargo") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "crates --format cargo");
    let reg = s.url("/crates/");
    let home = cargo_home(s.dir.path(), "cargohome", &format!("{reg}index/"), true);
    let src = s.dir.path().join("cargosrc");
    let publish = |v: &str| cargo(&home, &lib(&src, "hello_pod", v), &PUBLISH, &tok);
    succeeded(publish("0.1.0"));
    s.cli(&["label", "set", "crates", "first"]).unwrap();
    succeeded(publish("0.2.0"));
    // A version is published once, build metadata or not (cargo checks
    // the index itself first).
    let (ok, out) = publish("0.1.0+again");
    let refused = out.contains("already uploaded") || out.contains("already exists");
    assert!(!ok && refused, "{out}");
    // The server refuses it too (a raw publish, as cargo sends one).
    let c = reqwest::blocking::Client::new();
    let index = |path: &str| {
        let r = c
            .get(s.url(path))
            .header("authorization", &tok)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let dl = c.get(s.url("/crates/api/v1/crates/hello_pod/0.1.0/download"));
    let krate = dl
        .header("authorization", &tok)
        .send()
        .unwrap()
        .bytes()
        .unwrap();
    let meta = br#"{"name":"hello_pod","vers":"0.1.0","deps":[]}"#;
    let r = c
        .put(s.url("/crates/api/v1/crates/new"))
        .header("authorization", &tok);
    let r = r.body(publish_body(meta, &krate)).send().unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert!(r.text().unwrap().contains("already uploaded"));
    // A crate built from the registry.
    let a = app(&src, "app", &dep("hello_pod", "0.1"), PRINT_HELLO);
    let (ok, out) = cargo(&home, &a, &["run", "-q"], &tok);
    assert!(ok && out.contains("hello_pod 0.1.0"), "{out}");
    // Yanked: in the index, and new resolutions leave it out.
    let (ok, out) = cargo(
        &home,
        &a,
        &["yank", "--registry", "crates", "hello_pod@0.2.0"],
        &tok,
    );
    assert!(ok, "{out}");
    let (st, lines) = index("/crates/index/he/ll/hello_pod");
    assert_eq!(st, 200);
    let lines: Vec<Value> = lines
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(
        (&lines[0]["vers"], &lines[1]["yanked"]),
        (&json!("0.1.0"), &json!(true))
    );
    // The label is a registry of its own, read-only.
    let (_, first) = index("/crates/@first/index/he/ll/hello_pod");
    assert_eq!(first.lines().count(), 1, "{first}");
    let (_, cfg) = index("/crates/@first/index/config.json");
    let cfg: Value = serde_json::from_str(&cfg).unwrap();
    assert_eq!(cfg["dl"], format!("{reg}@first/api/v1/crates"));
    assert_eq!(cfg["auth-required"], true);
    // Owners are who may write: listed, not changed through cargo.
    s.cli_in(
        &["user", "create", "dev", "--password-stdin"],
        "dev-password",
    )
    .unwrap();
    s.cli(&["grant", "set", "crates", "user:dev", "write"])
        .unwrap();
    let owner = |args: &[&str]| {
        let args = [&["owner"], args, &["hello_pod", "--registry", "crates"]].concat();
        cargo(&home, &a, &args, &tok)
    };
    let (ok, out) = owner(&["--list"]);
    assert!(ok && out.contains("user:dev"), "{out}");
    let (ok, out) = owner(&["--add", "someone"]);
    assert!(!ok && out.contains("pkgpod's rights"), "{out}");
    let (ok, out) = cargo(
        &home,
        &a,
        &["search", "--registry", "crates", "hello"],
        &tok,
    );
    assert!(ok && out.contains("hello_pod = \"0.1.0\""), "{out}");
    // A private registry asks for the token.
    assert_eq!(get(&s.url("/crates/index/config.json"), None).0, 401);

    // Cleanup keeping the newest: the index has it alone, and cargo
    // builds with it.
    succeeded(publish("0.3.0"));
    s.cli(&["repo", "set", "crates", "cleanup_keep_last=1"])
        .unwrap();
    let p = s.json(&["cleanup", "crates", "-y"]);
    let removals = p["removals"].as_array().unwrap();
    let gone: Vec<&str> = removals
        .iter()
        .map(|r| r["version"].as_str().unwrap())
        .collect();
    assert_eq!(gone, ["0.1.0", "0.2.0"], "{p}");
    let (_, lines) = index("/crates/index/he/ll/hello_pod");
    assert_eq!(lines.lines().count(), 1, "{lines}");
    assert!(lines.contains("\"vers\":\"0.3.0\""), "{lines}");
    let a = app(&src, "app3", &dep("hello_pod", "0.3"), PRINT_HELLO);
    let (ok, out) = cargo(&home, &a, &["run", "-q"], &tok);
    assert!(ok && out.contains("hello_pod 0.3.0"), "{out}");
}

/// Lane g: a publish the repository's checks hold for review is
/// answered 202 with why among the warnings cargo prints; cargo then
/// waits for the crate in the index, which it finds once a repository
/// admin releases it, and builds with it.
#[test]
fn cargo_publish_held_for_review() {
    if !have("cargo") {
        return;
    }
    let s = Server::start();
    let tok = repo_token(&s, "crates --format cargo");
    crate::held::hold_uploads(&s, "crates");
    let reg = s.url("/crates/");
    let home = cargo_home(s.dir.path(), "cargohome", &format!("{reg}index/"), true);
    let src = s.dir.path().join("cargosrc");
    let krate = lib(&src, "hello_pod", "0.1.0");
    let (h2, t2) = (home.clone(), tok.clone());
    let t0 = std::time::Instant::now();
    let publish = std::thread::spawn(move || cargo(&h2, &krate, &PUBLISH, &t2));
    // Released while cargo waits for it.
    let id = loop {
        let v = s.json(&["held", "list", "crates"]);
        if let Some(id) = v[0]["id"].as_i64() {
            break id.to_string();
        }
        assert!(t0.elapsed().as_secs() < 60, "never held");
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    s.cli(&["held", "release", "crates", &id]).unwrap();
    let (ok, out) = publish.join().unwrap();
    eprintln!(
        "cargo publish, held then released: ok {ok} in {:?}: {out}",
        t0.elapsed()
    );
    assert!(ok, "{out}");
    assert!(out.contains("held for review: q: q looked"), "{out}");
    let a = app(&src, "app", &dep("hello_pod", "0.1"), PRINT_HELLO);
    let (ok, out) = cargo(&home, &a, &["run", "-q"], &tok);
    assert!(ok && out.contains("hello_pod 0.1.0"), "{out}");
}
