// SPDX-License-Identifier: AGPL-3.0-only

//! Lane d (P10b): hosted repositories' quotas (quota_mib, quota_refuse,
//! the server's quota_default_mib): measured, warned of once per
//! crossing (webhook event quota), uploads past one that refuses
//! refused (507, code quota_exceeded) before their body or at commit,
//! promotes at plan time, deletes passing; and what real clients do
//! with that 507.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::have;
use reqwest::Method as M;
use serde_json::{Value, json};

use crate::common::*;
use crate::formats::{repo, token, user};

const KIB: usize = 1024;

/// `n` bytes no compressor shrinks, different for each `seed`.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// What `repo` holds and its quota, as the API answers.
fn usage(s: &Server, repo: &str) -> Value {
    s.json(&["repo", "usage", repo])
}

/// Makes `repo` past its 1 MiB quota that refuses: its quota set, it
/// measured, then its measure made 2 MiB (what it holds is not what
/// these tests are about; what a client does with the refusal is).
fn past_quota(s: &Server, repo: &str) {
    cli_ok(s, &format!("repo set {repo} quota_mib=1 quota_refuse=true"));
    cli_ok(s, &format!("repo usage {repo} --measure"));
    sql(
        s,
        &format!(
            "UPDATE repo_usage SET bytes = 2097152 \
             WHERE repo = (SELECT id FROM repos WHERE name = '{repo}')"
        ),
    );
    assert_eq!(usage(s, repo)["level"], "over");
}

/// The refusals of `repo` the server counted (its metric).
fn refusals(s: &Server, tok: &str, repo: &str) -> u64 {
    let r = reqwest::blocking::Client::new()
        .get(format!("{}/metrics", s.api))
        .bearer_auth(tok)
        .send()
        .unwrap();
    let text = r.text().unwrap();
    let line = format!("pkgpod_repo_quota_refusals_total{{repo=\"{repo}\"}} ");
    text.lines()
        .find_map(|l| l.strip_prefix(&line))
        .map_or(0, |n| n.trim().parse().unwrap())
}

/// Runs `c` for at most `secs` seconds (killed then: a client that
/// would retry for ever): whether it succeeded, what it said, how long
/// it took.
fn bounded(mut c: Command, secs: u64) -> (bool, String, Duration) {
    let t = Instant::now();
    let mut ch = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    loop {
        if ch.try_wait().unwrap().is_some() {
            break;
        }
        if t.elapsed() > Duration::from_secs(secs) {
            let _ = ch.kill();
            let o = ch.wait_with_output().unwrap();
            panic!(
                "still running after {secs}s, retrying for ever: {}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let o = ch.wait_with_output().unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    (o.status.success(), out, t.elapsed())
}

/// curl's PUT of `body` at `url` as token `tok`, from a file (with its
/// length) or, `chunked`, from its standard input (without): the status
/// and the body.
fn curl_put(url: &str, tok: &str, body: &[u8], chunked: bool, dir: &Path) -> (u16, String) {
    let f = dir.join("curl-body");
    std::fs::write(&f, body).unwrap();
    let mut c = Command::new("curl");
    c.args(["-sS", "-o", "-", "-w", "\n%{http_code}", "-u"])
        .arg(format!("token:{tok}"));
    if chunked {
        c.args(["-H", "Transfer-Encoding: chunked", "-T", "-"])
            .stdin(std::fs::File::open(&f).unwrap());
    } else {
        c.arg("-T").arg(&f);
    }
    let o = c.arg(url).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let (body, code) = out.rsplit_once('\n').unwrap();
    (code.trim().parse().unwrap(), body.to_string())
}

/// The quota's refusal of `repo`, in the words a client is shown.
fn refused(said: &str, repo: &str) -> bool {
    said.contains(&format!("{repo} holds "))
        && said.contains("quota")
        && said.contains(&format!("pkgpod repo usage {repo} --measure"))
}

/// The bodies of the webhook events of `got` named `event`, as JSON.
fn events(got: &Got, event: &str) -> Vec<Value> {
    got.lock()
        .unwrap()
        .iter()
        .filter_map(|(_, _, b)| serde_json::from_str::<Value>(b).ok())
        .filter(|v| v["event"] == event)
        .collect()
}

/// Waits up to 10s for `n` webhook events of `got` named `event`.
fn wait_events(got: &Got, event: &str, n: usize) -> Vec<Value> {
    let t = Instant::now();
    loop {
        let e = events(got, event);
        if e.len() >= n || t.elapsed() > Duration::from_secs(10) {
            return e;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// An upload of `body` as `path` to `repo` by the API, as `tok`.
fn api_put(s: &Server, tok: &str, repo: &str, path: &str, body: Vec<u8>) -> Reply {
    let url = format!("{}/api/v1/repos/{repo}/upload?path={path}", s.api);
    send_as(M::POST, &url, Who::Bearer(tok), body)
}

/// Without quota_refuse, uploads past 90% and past the quota pass, each
/// answered with a warning; the webhook is told each crossing once
/// (warn, over), and back under once removals were measured; each is
/// audited. Then, refusing: an upload refused before its body by its
/// length (507, code quota_exceeded, class permanent, the quota and
/// how to make room named), by curl too; a delete passes; and one sent
/// without a length refused at commit, in the same words.
#[test]
fn quota_warns_once_per_crossing_then_refuses() {
    if !have("curl") {
        return;
    }
    let s = Server::start();
    repo(
        &s,
        "acme --format files -s quota_mib=1 -s keep_versions=0 -s keep_days=0",
    );
    let tok = token(&s, "ci", "acme", true);
    let code = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200));
    let (url, got) = receiver(code);
    cli_ok(
        &s,
        &format!("webhook create q {url} --events quota --repos acme"),
    );
    let u = usage(&s, "acme");
    assert_eq!(
        (&u["quota"], &u["measured"]),
        (&json!(1 << 20), &Value::Null)
    );
    assert_eq!(usage(&s, "acme")["refuse"], false);
    let u = s.json(&["repo", "usage", "acme", "--measure"]);
    assert_eq!(
        (&u["bytes"], &u["level"]),
        (&json!(0), &json!("under")),
        "{u}"
    );

    let r = api_put(&s, &tok, "acme", "a.bin", noise(950 * KIB, 1));
    assert_eq!(r.status, 200, "{}", r.body);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    let w = v[0]["warnings"].to_string();
    assert!(
        w.contains("acme holds 950 KiB of its 1 MiB quota (92%)"),
        "{v}"
    );
    let e = wait_events(&got, "quota", 1);
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(
        (&e[0]["state"], &e[0]["repo"]),
        (&json!("warn"), &json!("acme"))
    );
    // Another upload under the same level: told nothing more.
    let r = api_put(&s, &tok, "acme", "b.bin", noise(10 * KIB, 2));
    assert_eq!(r.status, 200, "{}", r.body);
    let r = api_put(&s, &tok, "acme", "c.bin", noise(200 * KIB, 3));
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains("past its 1 MiB quota"), "{}", r.body);
    let e = wait_events(&got, "quota", 2);
    assert_eq!(e.len(), 2, "{e:?}");
    assert_eq!(e[1]["state"], "over", "{e:?}");
    assert_eq!(usage(&s, "acme")["level"], "over");

    // Refusing now (a server admin's setting): what it would refuse is
    // said first, and asked.
    let e = cli_fails(&s, "repo set acme quota_refuse=true");
    assert!(
        e.contains("every upload that adds bytes is refused") && e.contains("not changed"),
        "{e}"
    );
    assert_eq!(usage(&s, "acme")["refuse"], false);
    cli_ok(&s, "repo set acme quota_refuse=true -y");
    let r = api_put(&s, &tok, "acme", "d.bin", noise(KIB, 4));
    assert_eq!(r.status, 507, "{}", r.body);
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        (&v["code"], &v["class"]),
        (&json!("quota_exceeded"), &json!("permanent"))
    );
    assert!(refused(v["error"].as_str().unwrap(), "acme"), "{v}");
    let work = s.dir.path().join("curl");
    std::fs::create_dir_all(&work).unwrap();
    let at = s.url("/acme/d.bin");
    let (st, said) = curl_put(&at, &tok, &noise(KIB, 5), false, &work);
    assert!(st == 507 && refused(&said, "acme"), "{st} {said}");
    // A delete passes over the quota; measured (the current version
    // alone kept), it
    // is back under.
    for p in ["c.bin", "b.bin"] {
        cli_ok(&s, &format!("rm acme {p} -y"));
    }
    let u = s.json(&["repo", "usage", "acme", "--measure"]);
    assert_eq!(u["level"], "warn", "{u}");
    cli_ok(&s, "rm acme a.bin -y");
    let u = s.json(&["repo", "usage", "acme", "--measure"]);
    assert_eq!(
        (&u["bytes"], &u["level"]),
        (&json!(0), &json!("under")),
        "{u}"
    );
    let e = wait_events(&got, "quota", 4);
    let states: Vec<&Value> = e.iter().map(|e| &e["state"]).collect();
    assert_eq!(states, ["warn", "over", "warn", "under"], "{e:?}");
    assert_eq!(audited_rows(&s, "acme", "quota").len(), 4);

    // At commit: 900 KiB held, 200 KiB more sent without a length (its
    // body read, then refused by what the change adds).
    let r = api_put(&s, &tok, "acme", "e.bin", noise(900 * KIB, 6));
    assert_eq!(r.status, 200, "{}", r.body);
    let (st, said) = curl_put(&at, &tok, &noise(200 * KIB, 7), true, &work);
    assert!(st == 507 && refused(&said, "acme"), "{st} {said}");
    assert!(said.contains("and this adds 200 KiB"), "{said}");
    assert_eq!(get(&at, Some(("token", &tok))).0, 404, "not stored");
    // The same bytes again add nothing: sent without a length, they
    // pass (with it, they are refused before the body, which is not
    // read to know they are held).
    let again = s.url("/acme/e-again.bin");
    let (st, said) = curl_put(&again, &tok, &noise(900 * KIB, 6), true, &work);
    assert!(st < 300, "{st} {said}");
    let (st, said) = curl_put(&again, &tok, &noise(900 * KIB, 6), false, &work);
    assert!(st == 507 && refused(&said, "acme"), "{st} {said}");
}

/// A promote that would take its target past a quota that refuses is
/// refused as it is planned; a repository's admin may not change its
/// quota (403, naming the field), which its console form keeps; and a
/// new hosted repository gets the server's quota_default_mib.
#[test]
fn quota_promote_refused_and_set_by_server_admins() {
    let s = Server::start();
    repo(&s, "dev --format files");
    repo(
        &s,
        "prod --format files -s quota_mib=1 -s quota_refuse=true",
    );
    cli_ok(&s, "repo usage prod --measure");
    let tok = token(&s, "ci", "dev,prod", true);
    let r = api_put(&s, &tok, "dev", "big.bin", noise(1100 * KIB, 8));
    assert_eq!(r.status, 200, "{}", r.body);
    let r = api_put(&s, &tok, "dev", "small.txt", b"hello\n".to_vec());
    assert_eq!(r.status, 200, "{}", r.body);
    let e = cli_fails(&s, "promote dev prod big.bin");
    assert!(
        refused(&e, "prod") && e.contains("this adds 1.1 MiB"),
        "{e}"
    );
    cli_ok(&s, "promote dev prod small.txt -y");

    // Its admin, not a server admin.
    user(&s, "alice");
    cli_ok(&s, "grant set prod user:alice admin");
    let alice = As::User("alice", "alice-password");
    for (k, v) in [("quota_mib", json!(5)), ("quota_refuse", json!(false))] {
        let body = json!({"settings": {k: v}});
        let (st, r, _) = call(&s, M::PATCH, "/api/v1/repos/prod", alice, body);
        assert_eq!(st, 403, "{r}");
        let e = r["error"].as_str().unwrap();
        assert!(e.starts_with(&format!("{k}: ")), "{r}");
    }
    // As it is: passes (the console sends every field back).
    let body = json!({"settings": {"quota_mib": 1, "description": "hello"}});
    let (st, r, _) = call(&s, M::PATCH, "/api/v1/repos/prod", alice, body);
    assert_eq!(st, 200, "{r}");
    let c = Console::login(&s, "alice", "alice-password");
    let page = c.text("/r/prod/settings");
    assert!(page.contains("Server admins set it."), "{page}");
    let out = c.send(
        "/c/r/prod/settings",
        &[("description", "hello again"), ("keep_versions", "0")],
    );
    assert!(out.contains("Saved"), "{out}");
    let shown = s.json(&["repo", "show", "prod"]);
    let set = &shown["settings"];
    assert_eq!(
        (&set["quota_mib"], &set["quota_refuse"]),
        (&json!(1), &json!(true)),
        "{shown}"
    );

    // The server's default, for new hosted repositories only.
    cli_ok(&s, "settings set --quota-default-mib 3");
    repo(&s, "new --format files");
    repo(&s, "own --format files -s quota_mib=0");
    assert_eq!(usage(&s, "new")["quota"], json!(3 << 20));
    assert_eq!(usage(&s, "own")["quota"], Value::Null);
    assert_eq!(usage(&s, "dev")["quota"], Value::Null);
    // Mirrors and proxies are shown, not limited.
    repo(&s, "pp --format pypi -k proxy");
    let u = usage(&s, "pp");
    assert_eq!(
        (&u["kind"], &u["quota"]),
        (&json!("proxy"), &Value::Null),
        "{u}"
    );
    let e = cli_fails(&s, "repo usage pp --measure");
    assert!(e.contains("only hosted ones are measured"), "{e}");
}

/// The 507 of a repository past a quota that refuses, as each client
/// sees it: curl (a file, and a .deb by the API), a twine upload (as
/// twine sends it: twine itself is not installed here), npm, cargo,
/// docker and helm each stop without retrying for ever (bounded here),
/// and how many times each asked is counted.
#[test]
fn quota_refusal_stops_real_clients() {
    let s = Server::start();
    let admin = admin_token_of(&s, "admin", admin_password(&s).trim());
    let host = format!("127.0.0.1:{}", s.serve_port);
    let work = s.dir.path().join("clients");
    std::fs::create_dir_all(&work).unwrap();
    let mut asked: Vec<(&str, u64, Duration)> = Vec::new();

    // curl: a file, and a .deb to the API.
    if have("curl") && have("dpkg-deb") {
        repo(&s, "f --format files");
        repo(&s, "debs --format deb");
        let tok = token(&s, "c", "f,debs", true);
        past_quota(&s, "f");
        past_quota(&s, "debs");
        let mut c = Command::new("curl");
        c.args(["-sS", "-w", "\n%{http_code}", "-u", &format!("token:{tok}")])
            .arg("-T")
            .arg(work.join("../pkgpod.toml"))
            .arg(s.url("/f/x.toml"));
        let (_, out, t) = bounded(c, 60);
        assert!(out.ends_with("507") && refused(&out, "f"), "{out}");
        asked.push(("curl", refusals(&s, &admin, "f"), t));
        let deb = pkgpod_deb::testutil::build_deb(&work, "hello", "1.0.0", "amd64", "gzip", "");
        let mut c = Command::new("curl");
        c.args(["-sS", "-H", &format!("Authorization: Bearer {tok}"), "-F"])
            .arg(format!("file=@{}", deb.display()))
            .arg(format!("{}/api/v1/repos/debs/upload", s.api));
        let (_, out, t) = bounded(c, 60);
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            (&v["code"], &v["class"]),
            (&json!("quota_exceeded"), &json!("permanent"))
        );
        asked.push(("curl (deb, API)", refusals(&s, &admin, "debs"), t));
    }

    // twine's upload, as twine sends it.
    {
        repo(&s, "py --format pypi");
        let tok = token(&s, "p", "py", true);
        past_quota(&s, "py");
        let dist = make_dist(&work, "hello-pk", "1.0.0", "wheel", "", 0);
        let t = Instant::now();
        let (st, said) = twine_upload(&s.url("/py/legacy/"), Some(("token", &tok)), &dist);
        assert!(st == 507 && refused(&said, "py"), "{st} {said}");
        asked.push(("twine (stand-in)", refusals(&s, &admin, "py"), t.elapsed()));
    }

    // npm.
    if have("npm") {
        repo(&s, "js --format npm");
        let tok = token(&s, "n", "js", true);
        past_quota(&s, "js");
        let home = work.join("npmhome");
        std::fs::create_dir_all(&home).unwrap();
        let reg = s.url("/js/");
        let at = reg.trim_start_matches("http:");
        std::fs::write(
            home.join("npmrc"),
            format!("registry={reg}\n{at}:_authToken={tok}\n"),
        )
        .unwrap();
        let pkg = work.join("npmpkg");
        std::fs::create_dir_all(&pkg).unwrap();
        let manifest = json!({"name": "hello-pkg", "version": "1.0.0", "license": "MIT"});
        std::fs::write(pkg.join("package.json"), manifest.to_string()).unwrap();
        std::fs::write(pkg.join("index.js"), "module.exports = 1;\n").unwrap();
        // npm waits 10s, then 60s, before it asks again (twice): shorter
        // here, the times it asks the same.
        let mut c = Command::new("npm");
        c.args(["publish", "--fetch-retry-mintimeout", "500"])
            .args(["--fetch-retry-maxtimeout", "1000", "--userconfig"])
            .arg(home.join("npmrc"))
            .arg("--cache")
            .arg(home.join("cache"))
            .env("HOME", &home)
            .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
            .env_remove("NPM_CONFIG_REGISTRY")
            .current_dir(&pkg);
        let (ok, out, t) = bounded(c, 240);
        assert!(!ok && out.contains("507"), "{out}");
        asked.push(("npm", refusals(&s, &admin, "js"), t));
    }

    // cargo.
    if have("cargo") {
        repo(&s, "crates --format cargo");
        let tok = token(&s, "k", "crates", true);
        past_quota(&s, "crates");
        let home = work.join("cargohome");
        std::fs::create_dir_all(home.join("cargo")).unwrap();
        let index = s.url("/crates/index/");
        std::fs::write(
            home.join("cargo/config.toml"),
            format!(
                "[registries.crates]\nindex = \"sparse+{index}\"\n\n\
                 [registry]\nglobal-credential-providers = [\"cargo:token\"]\n"
            ),
        )
        .unwrap();
        let src = "pub fn hello() -> &'static str { \"hello\" }\n";
        let d = cargo_crate(
            &work.join("cargosrc"),
            "hello_pod",
            "0.1.0",
            "",
            ("lib.rs", src),
        );
        let (ok, out) = {
            let t = Instant::now();
            let r = cargo(
                &home,
                &d,
                &["publish", "--registry", "crates", "--no-verify"],
                &tok,
            );
            asked.push(("cargo", 0, t.elapsed()));
            r
        };
        assert!(!ok && out.contains("507"), "{out}");
        asked.last_mut().unwrap().1 = refusals(&s, &admin, "crates");
    }

    // docker and each helm.
    let helm = images_here(&["alpine/helm:3.19.0", "alpine/helm:4.3.2"]);
    if !helm.is_empty() {
        repo(&s, "img --format oci");
        let tok = token(&s, "d", "img", true);
        past_quota(&s, "img");
        let cfg = work.join("dockercfg");
        std::fs::create_dir_all(&cfg).unwrap();
        let docker = |args: &[&str], stdin: Option<&str>| {
            use std::io::Write;
            let mut c = Command::new("docker");
            c.env("DOCKER_CONFIG", &cfg).args(args);
            c.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut ch = c.spawn().unwrap();
            if let Some(i) = stdin {
                ch.stdin.take().unwrap().write_all(i.as_bytes()).unwrap();
            }
            drop(ch.stdin.take());
            let o = ch.wait_with_output().unwrap();
            let out = String::from_utf8_lossy(&o.stdout) + String::from_utf8_lossy(&o.stderr);
            (o.status.success(), out.into_owned())
        };
        let tag = format!("{host}/img/hello:1");
        let ctx = work.join("ctx");
        std::fs::create_dir_all(&ctx).unwrap();
        std::fs::write(ctx.join("hello.txt"), format!("hello {}", s.serve_port)).unwrap();
        std::fs::write(
            ctx.join("Dockerfile"),
            "FROM scratch\nCOPY hello.txt /hello.txt\n",
        )
        .unwrap();
        let (ok, out) = docker(&["build", "-q", "-t", &tag, ctx.to_str().unwrap()], None);
        assert!(ok, "{out}");
        let (ok, out) = docker(
            &["login", &host, "-u", "token", "--password-stdin"],
            Some(&tok),
        );
        assert!(ok, "{out}");
        let mut c = Command::new("docker");
        c.env("DOCKER_CONFIG", &cfg).args(["push", &tag]);
        let (ok, out, t) = bounded(c, 240);
        docker(&["rmi", "-f", &tag], None);
        assert!(!ok && out.contains("img holds"), "{out}");
        asked.push(("docker", refusals(&s, &admin, "img"), t));

        for image in helm {
            let before = refusals(&s, &admin, "img");
            let script = format!(
                "set -e; export HOME=/tmp; cd /tmp; helm create web >/dev/null; helm package web >/dev/null; \
                 helm registry login {host} --insecure --plain-http -u token -p {tok}; \
                 helm push web-0.1.0.tgz oci://{host}/img --plain-http"
            );
            let mut c = Command::new("docker");
            c.args(["run", "--rm", "--network", "host", "--entrypoint", "sh"])
                .arg(image)
                .args(["-c", &script]);
            let (ok, out, t) = bounded(c, 240);
            assert!(!ok && out.contains("img holds"), "{image}: {out}");
            asked.push((image, refusals(&s, &admin, "img") - before, t));
        }
    }

    for (client, n, t) in &asked {
        eprintln!(
            "{client}: asked {n} times, stopped after {:.1}s",
            t.as_secs_f64()
        );
        // helm asks again 5 times for each of its two blobs.
        assert!(*n >= 1 && *n <= 12, "{client} asked {n} times");
    }
}

/// What cannot be undone is asked for first (428, code
/// confirm_required, what it loses and an id), and done by the same
/// call with the id: by the same caller, once, within 10 minutes. A
/// change that loses nothing is done at once. The CLI shows what goes
/// and asks unless -y; the console's dialog lists it, its button sends
/// the form again with the id.
#[test]
fn destroy_previews_ask_first_then_do_it_once_confirmed() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    repo(&s, "acme --format files -s keep_versions=10 -s keep_days=0");
    for (i, f) in ["a.txt", "b.txt", "c.txt"].iter().enumerate() {
        upload_text(&s, "acme", f, &format!("hello {i}"));
    }

    // Keeping fewer versions: asked, what goes named; another body is
    // not the id's call, nor another caller.
    let fewer = json!({"settings": {"keep_versions": 1}});
    let (st, v, _) = call(&s, M::PATCH, "/api/v1/repos/acme", admin, fewer.clone());
    let id = confirm_id(st, &v).unwrap_or_else(|| panic!("{st} {v}"));
    assert_eq!(v["class"], "validation", "{v}");
    assert!(v["loss"]["versions"].as_u64().unwrap() >= 1, "{v}");
    assert!(!v["loss"]["names"].as_array().unwrap().is_empty(), "{v}");
    assert!(v["error"].as_str().unwrap().contains("?confirm="), "{v}");
    let at = with_confirm("/api/v1/repos/acme", &id);
    let two = json!({"settings": {"keep_versions": 2}});
    let (st, v, _) = call(&s, M::PATCH, &at, admin, two);
    assert!(confirm_id(st, &v).is_some(), "{st} {v}");
    assert!(
        v["error"].as_str().unwrap().contains("is not this call's"),
        "{v}"
    );
    let (st, v, _) = call(&s, M::PATCH, "/api/v1/repos/acme", admin, fewer.clone());
    let id = confirm_id(st, &v).unwrap();
    // A token not made to destroy is refused, before any loss is told.
    let other = s.mktoken("other --admin");
    let at = with_confirm("/api/v1/repos/acme", &id);
    let (st, v, _) = call(&s, M::PATCH, &at, As::Token(&other), fewer.clone());
    assert_eq!((st, &v["code"]), (403, &json!("destroy_required")), "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("pkgpod login --admin --destroy"),
        "{v}"
    );
    assert!(v.get("loss").is_none(), "{v}");
    let (st, v, _) = call(
        &s,
        M::DELETE,
        "/api/v1/users/admin",
        As::Token(&other),
        Value::Null,
    );
    assert_eq!((st, &v["code"]), (403, &json!("destroy_required")), "{v}");
    // One that is (as login --destroy makes one): not the id's caller.
    sql(&s, "UPDATE tokens SET destroy = 1 WHERE name = 'other'");
    let (st, v, _) = call(&s, M::PATCH, &at, As::Token(&other), fewer.clone());
    assert!(confirm_id(st, &v).is_some(), "{st} {v}");
    assert_eq!(
        s.json(&["repo", "show", "acme"])["settings"]["keep_versions"],
        10
    );
    let (st, v, _) = call(&s, M::PATCH, "/api/v1/repos/acme", admin, fewer.clone());
    let id = confirm_id(st, &v).unwrap();
    let at = with_confirm("/api/v1/repos/acme", &id);
    let (st, v, _) = call(&s, M::PATCH, &at, admin, fewer.clone());
    assert_eq!(st, 200, "{v}");
    // Once.
    let (st, v, _) = call(&s, M::PATCH, &at, admin, fewer);
    assert_eq!(st, 200, "{v}: kept as many, nothing lost now");
    // More kept: at once.
    let more = json!({"settings": {"keep_versions": 20}});
    let (st, v, _) = call(&s, M::PATCH, "/api/v1/repos/acme", admin, more);
    assert_eq!(st, 200, "{v}");

    // A file's version: asked, named.
    repo(&s, "storage --format files -s file_history=monthly/=3");
    upload_text(&s, "storage", "monthly/hello.img", "one");
    upload_text(&s, "storage", "monthly/hello.img", "two");
    upload_text(&s, "storage", "monthly/hello.img", "three");
    let del = "/api/v1/repos/storage/history?path=monthly/hello.img&version=1";
    let (st, v, _) = call(&s, M::DELETE, del, admin, Value::Null);
    assert!(confirm_id(st, &v).is_some(), "{st} {v}");
    let names = v["loss"]["names"].to_string();
    assert!(names.contains("monthly/hello.img version 1"), "{v}");
    let (st, v, _) = call_confirmed(&s, M::DELETE, del, admin, Value::Null);
    assert_eq!((st, &v["deleted"]["seq"]), (200, &json!(1)), "{v}");

    // An admin grant made not to destroy: all else, not that, refused
    // before any loss is told. Its holder may not give itself the right
    // back.
    user(&s, "alice");
    cli_ok(&s, "grant set storage user:alice admin --no-destroy");
    let listed = cli_ok(&s, "grant list storage");
    assert!(listed.contains("admin (no destroy)"), "{listed}");
    let alice = As::User("alice", "alice-password");
    let grants = "/api/v1/repos/storage/grants";
    let (st, v, _) = call(&s, M::GET, grants, alice, Value::Null);
    assert_eq!((st, &v[0]["destroy"]), (200, &json!(false)), "{v}");
    let del = "/api/v1/repos/storage/history?path=monthly/hello.img&version=2";
    let (st, v, _) = call(&s, M::DELETE, del, alice, Value::Null);
    assert_eq!((st, &v["code"]), (403, &json!("destroy_required")), "{v}");
    assert!(v.get("loss").is_none(), "{v}");
    let keep = json!({"settings": {"description": "kept"}});
    let (st, v, _) = call(&s, M::PATCH, "/api/v1/repos/storage", alice, keep);
    assert_eq!(st, 200, "{v}");
    let again = json!({"subject": "user:alice", "role": "admin", "destroy": true});
    let (st, v, _) = call(&s, M::PUT, grants, alice, again);
    assert_eq!((st, &v["code"]), (403, &json!("destroy_required")), "{v}");
    // Left unsaid, an admin grant may destroy: refused too, never
    // given quietly without it; said, given so.
    let plain = json!({"subject": "user:alice", "role": "admin"});
    let (st, v, _) = call(&s, M::PUT, grants, alice, plain);
    assert_eq!((st, &v["code"]), (403, &json!("destroy_required")), "{v}");
    assert!(v["error"].as_str().unwrap().contains("--no-destroy"), "{v}");
    let without = json!({"subject": "user:alice", "role": "admin", "destroy": false});
    let (st, v, _) = call(&s, M::PUT, grants, alice, without);
    assert_eq!(st, 204, "{v}");
    assert!(cli_ok(&s, "grant list storage").contains("admin (no destroy)"));
    // Given by the admin, it may: asked, then done.
    cli_ok(&s, "grant set storage user:alice admin");
    let (st, v, _) = call(&s, M::DELETE, del, alice, Value::Null);
    assert!(confirm_id(st, &v).is_some(), "{st} {v}");
    let (st, v, _) = call_confirmed(&s, M::DELETE, del, alice, Value::Null);
    assert_eq!((st, &v["deleted"]["seq"]), (200, &json!(2)), "{v}");

    // Fewer days of ended jobs: asked; more: at once.
    let jobs = json!({"jobs_days": 30});
    let (st, v, _) = call(&s, M::PATCH, "/api/v1/settings", admin, jobs.clone());
    assert!(confirm_id(st, &v).is_some(), "{st} {v}");
    assert!(
        v["loss"]["names"]
            .to_string()
            .contains("ended jobs older than 30 days"),
        "{v}"
    );
    let (st, v, _) = call_confirmed(&s, M::PATCH, "/api/v1/settings", admin, jobs);
    assert_eq!((st, &v["jobs_days"]), (200, &json!(30)), "{v}");
    let (st, v, _) = call(
        &s,
        M::PATCH,
        "/api/v1/settings",
        admin,
        json!({"jobs_days": 60}),
    );
    assert_eq!(st, 200, "{v}");

    // A repository: the CLI shows what goes and, without a terminal or
    // -y, does not delete it.
    let e = cli_fails(&s, "repo delete acme");
    assert!(
        e.contains("Deleting acme loses") && e.contains("not deleted"),
        "{e}"
    );
    assert_eq!(s.json(&["repo", "show", "acme"])["name"], "acme");
    cli_ok(&s, "repo delete acme -y");
    assert!(s.cli(&["repo", "show", "acme"]).is_err());

    // The console's dialog: the typed name, then what goes, then its
    // button (the form again with the id).
    repo(&s, "gone --format files");
    upload_text(&s, "gone", "x.txt", "x");
    let c = Console::admin(&s, "boss");
    let said = c.send("/c/r/gone/delete", &[("confirm", "gone")]);
    let id = console_confirm_id(&said).unwrap_or_else(|| panic!("{said}"));
    assert!(
        said.contains("Deleting gone loses") && said.contains("Delete gone"),
        "{said}"
    );
    assert!(!said.contains("style="), "{said}");
    assert_eq!(s.json(&["repo", "show", "gone"])["name"], "gone");
    let done = c.send(
        "/c/r/gone/delete",
        &[("confirm", "gone"), ("confirm_id", &id)],
    );
    assert!(done.contains("deleted"), "{done}");
    assert!(s.cli(&["repo", "show", "gone"]).is_err());
    // A user: their grants and tokens named.
    user(&s, "carol");
    repo(&s, "web --format files");
    cli_ok(&s, "grant set web user:carol write");
    let said = c.send("/c/users/carol/delete", &[]);
    assert!(
        said.contains("write on web") && console_confirm_id(&said).is_some(),
        "{said}"
    );
    c.send_confirmed("/c/users/carol/delete", &[]);
    assert!(
        s.cli(&["user", "list"])
            .unwrap()
            .lines()
            .all(|l| !l.starts_with("carol"))
    );
}

// Lane c (P10e).
/// An image's layer counts against its repository's quota as its upload
/// completes, sent in chunks without a length too, not at the next
/// measure: the manifest that names it and a measure count it once, and
/// once a refusing quota is past, the next upload is refused before its
/// body.
#[test]
fn quota_counts_an_image_layer_as_its_upload_completes() {
    let s = Server::start();
    repo(&s, "img --format oci");
    let tok = token(&s, "ci", "img", true);
    cli_ok(&s, "repo set img quota_mib=1");
    cli_ok(&s, "repo usage img --measure");
    let used = || usage(&s, "img")["used"].as_u64().unwrap();
    assert_eq!(used(), 0);
    let reg = Reg::of(&s, Some(&tok));
    let cfg = reg.blob("img/app", b"{}");
    let layer = noise(600 * KIB, 1);
    let one = reg.blob("img/app", &layer);
    assert_eq!(used(), 600 * KIB as u64 + 2);
    // Again: nothing more.
    reg.blob("img/app", &layer);
    assert_eq!(used(), 600 * KIB as u64 + 2);
    let m = image_manifest(&cfg, &[(&one, layer.len())], None);
    let (st, out) = reg.manifest("img/app", "1.0", OCI_M, &m);
    assert_eq!(st, 201, "{out}");
    let pushed = used();
    assert_eq!(pushed, 600 * KIB as u64 + 2 + m.len() as u64);
    cli_ok(&s, "repo usage img --measure");
    assert_eq!(used(), pushed);

    // Refusing: a layer sent without a length passes (its chunks fit),
    // and counts; the next upload is refused before its body.
    cli_ok(&s, "repo set img quota_refuse=true");
    let r = reg
        .req(M::POST, "/v2/img/app/blobs/uploads/")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let at = r.headers()["location"].to_str().unwrap().to_string();
    let two = noise(600 * KIB, 2);
    let d = format!("sha256:{}", pkgpod_deb::hash::hash_bytes(&two).sha256);
    let chunked = reqwest::blocking::Body::new(std::io::Cursor::new(two.clone()));
    let r = reg
        .req(M::PUT, &format!("{at}?digest={d}"))
        .body(chunked)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    assert_eq!(used(), pushed + 600 * KIB as u64);
    let r = reg
        .req(M::POST, "/v2/img/app/blobs/uploads/")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 507);
    assert!(refused(&r.text().unwrap(), "img"));
}
