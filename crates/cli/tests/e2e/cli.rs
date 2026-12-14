// SPDX-License-Identifier: AGPL-3.0-only

//! The command line client: as the server hands it out, its errors,
//! saved token, scripts, tables and help.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::common::*;

/// The server hands out its own binary as the CLI, with its SHA-256 and
/// an install script that checks it.
#[test]
fn cli_from_the_server() {
    use sha2::Digest as _;
    let s = Server::start();
    let at = |p: &str| format!("{}{p}", s.api);
    let v: Value = serde_json::from_str(&get(&at("/api/v1/cli"), None).1).unwrap();
    let own = std::fs::read(env!("CARGO_BIN_EXE_pkgpod")).unwrap();
    let want: String = sha2::Sha256::digest(&own)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(v["sha256"], json!(want), "{v}");
    assert_eq!(v["size"], json!(own.len()), "{v}");
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    assert_eq!(v["platform"], json!(platform));
    assert_eq!(v["url"], json!(at("/cli/pkgpod")), "{v}");
    // No client build is there (cli_dir is empty): the server's own
    // binary, for its own platform alone.
    let own_build = json!([{"platform": platform, "sha256": want, "size": own.len(),
        "url": at(&format!("/cli/pkgpod-{platform}")), "client": false}]);
    assert_eq!(v["builds"], own_build, "{v}");
    let r = reqwest::blocking::get(at("/cli/pkgpod")).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{want}\"").as_str());
    let got = r.bytes().unwrap();
    assert!(got.len() == own.len() && got.as_ref() == own.as_slice());
    // The script installs it where told, checked, and it runs.
    let script = get(&at("/cli/install.sh"), None).1;
    assert!(script.contains(&want), "the script checks the digest");
    let install = |script: &str, dir: &str| {
        let bin = s.dir.path().join(dir);
        let mut sh = Command::new("sh");
        let out = sh.arg("-c").arg(script).env("PKGPOD_BIN", &bin).output();
        let out = out.unwrap();
        (bin, out)
    };
    let (bin, out) = install(&script, "bin");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("installed as"));
    assert!(std::fs::read(bin.join("pkgpod")).unwrap() == own);
    let out = Command::new(bin.join("pkgpod")).arg("--help").output();
    assert!(out.unwrap().status.success());
    // A changed download is refused, and nothing is left behind.
    let (bin, out) = install(&script.replace(&want, &"0".repeat(64)), "bin2");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("SHA-256"));
    assert_eq!(std::fs::read_dir(&bin).unwrap().count(), 0, "nothing left");

    // The console's public address, as set, whatever a request names;
    // nothing a cache keeps for others.
    cli_ok(
        &s,
        "settings set --console-url https://pkg.example.org/ --ci-action team/pkgpod@v1",
    );
    let r = reqwest::blocking::Client::new()
        .get(at("/cli/install.sh"))
        .header("host", "evil.example.net")
        .send()
        .unwrap();
    assert_eq!(r.headers()["cache-control"], "no-store");
    let sh = r.text().unwrap();
    let url = format!("url=\"https://pkg.example.org/cli/pkgpod-{platform}\"");
    assert!(sh.contains(&url) && !sh.contains("evil"), "{sh}");
    let settings = |action: &str| {
        let st = cli_ok(&s, "settings show");
        let url = st.contains("console_url = https://pkg.example.org");
        assert!(url && st.contains(&format!("ci_action = {action}")), "{st}");
    };
    settings("team/pkgpod@v1");
    for bad in [
        "--console-url ftp://x",
        "--console-url https://x/path",
        "--ci-action no-ref",
    ] {
        cli_fails(&s, &format!("settings set {bad}"));
    }
    assert!(
        s.cli(&["settings", "set", "--ci-action", "a b/c@d"])
            .is_err()
    );
    // In the console: the address with the listener, the action beside
    // the example; saving one leaves the other.
    let con = ConsoleUser::login(&s, "admin", &admin_password(&s));
    let r = con.post("/c/settings/ci", &[("ci_action", "team/pkgpod@v2")]);
    assert!(r.headers.contains_key("hx-refresh"));
    settings("team/pkgpod@v2");
    let serving = con.page("/admin/server/serving");
    let shown = serving.contains(r#"id="console-address""#)
        && serving.contains(r#"value="https://pkg.example.org""#);
    assert!(shown, "{serving}");
    s.cli(&["settings", "set", "--console-url", ""]).unwrap();
    let sh = get(&at("/cli/install.sh"), None).1;
    assert!(sh.contains(&at("/cli/pkgpod")), "{sh}");
}

/// With the client builds in the server's cli_dir (as its package puts
/// them), /cli/ hands out each platform's, the install script picks the
/// one of its machine and checks it; a build replaced is read again;
/// without its own platform's, the server's own binary again.
#[test]
fn cli_client_builds_from_the_server() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::start();
    let at = |p: &str| format!("{}{p}", s.api);
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let other = if platform == "linux-aarch64" {
        "linux-x86_64"
    } else {
        "linux-aarch64"
    };
    let sha = |b: &[u8]| -> String {
        use sha2::Digest as _;
        sha2::Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    let info = || -> Value { serde_json::from_str(&get(&at("/api/v1/cli"), None).1).unwrap() };
    let fetch = |p: &str| {
        let r = reqwest::blocking::get(at(p)).unwrap();
        let (st, etag) = (r.status().as_u16(), r.headers().get("etag").cloned());
        (st, etag, r.bytes().unwrap().to_vec())
    };
    assert_eq!(fetch(&format!("/cli/pkgpod-{other}")).0, 404);

    // A stand-in client for this machine (a script that runs), made-up
    // bytes for the other platform.
    let dir = s.dir.path().join("cli");
    std::fs::create_dir(&dir).unwrap();
    let mine = b"#!/bin/sh\necho hello from the client\n".to_vec();
    let theirs = b"acme aarch64 bytes".to_vec();
    let put = |name: &str, b: &[u8]| {
        let tmp = dir.join(".new");
        std::fs::write(&tmp, b).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, dir.join(name)).unwrap();
    };
    put(&format!("pkgpod-{platform}"), &mine);
    put(&format!("pkgpod-{other}"), &theirs);

    let v = info();
    assert_eq!(
        (&v["platform"], &v["sha256"]),
        (&json!(platform), &json!(sha(&mine))),
        "{v}"
    );
    let builds = v["builds"].as_array().unwrap();
    for (p, b) in [(platform.as_str(), &mine), (other, &theirs)] {
        let it = builds.iter().find(|x| x["platform"] == p).unwrap();
        let want = json!({"platform": p, "sha256": sha(b), "size": b.len(),
            "url": at(&format!("/cli/pkgpod-{p}")), "client": true});
        assert_eq!(it, &want, "{v}");
        let (st, etag, got) = fetch(&format!("/cli/pkgpod-{p}"));
        assert_eq!((st, &got), (200, b), "{p}");
        assert_eq!(etag.unwrap(), format!("\"{}\"", sha(b)).as_str());
    }
    assert_eq!(fetch("/cli/pkgpod").2, mine, "the own platform's");

    // The script installs this machine's, checked, and it runs.
    let script = get(&at("/cli/install.sh"), None).1;
    assert!(script.contains(&sha(&theirs)), "{script}");
    let bin = s.dir.path().join("bin");
    let out = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .env("PKGPOD_BIN", &bin)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = Command::new(bin.join("pkgpod")).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "hello from the client\n"
    );

    // Replaced under the running server: the new one, its new digest.
    let newer = b"#!/bin/sh\necho hello again\n".to_vec();
    put(&format!("pkgpod-{platform}"), &newer);
    assert_eq!(info()["sha256"], json!(sha(&newer)));
    assert_eq!(fetch("/cli/pkgpod").2, newer);

    // Gone: the server's own binary for its platform, nothing for the
    // other.
    std::fs::remove_file(dir.join(format!("pkgpod-{platform}"))).unwrap();
    std::fs::remove_file(dir.join(format!("pkgpod-{other}"))).unwrap();
    let own = std::fs::read(env!("CARGO_BIN_EXE_pkgpod")).unwrap();
    let v = info();
    assert_eq!(v["sha256"], json!(sha(&own)), "{v}");
    assert_eq!(v["builds"].as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(fetch(&format!("/cli/pkgpod-{other}")).0, 404);
}

/// `pkgpod settings set` takes the settings the server describes (GET
/// /api/v1/settings/schema), each as its flag or as NAME=VALUE, and its
/// help lists them with what the server says of each; a global option
/// after them still counts; a name the server does not have is refused,
/// and nothing is sent.
#[test]
fn settings_flags_come_from_the_server() {
    let s = Server::start();
    let help = cli_ok(&s, "settings set --help");
    let listed = help.contains("--jobs-days <N>")
        && help.contains("At most 3650.")
        && help.contains("--two-factor <TEXT>")
        && help.contains("One of: off, admins, everyone.")
        && help.contains("--trusted-proxies <LIST>")
        && help.contains("NAME=VALUE");
    assert!(listed, "{help}");
    let schema: Value =
        serde_json::from_str(&get(&format!("{}/api/v1/settings/schema", s.api), None).1).unwrap();
    for d in schema.as_array().unwrap() {
        let flag = format!("--{}", d["name"].as_str().unwrap().replace('_', "-"));
        assert!(help.contains(&flag), "{flag}: {help}");
    }

    let out = s
        .cli(&[
            "settings",
            "set",
            "--jobs-days",
            "120",
            "syncs_per_storage=4",
            "device-login=true",
            "--json",
        ])
        .unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    let set = (&v["jobs_days"], &v["syncs_per_storage"], &v["device_login"]);
    assert_eq!(set, (&json!(120), &json!(4), &json!(true)), "{v}");
    let out = cli_ok(
        &s,
        "settings set trusted_proxies=127.0.0.1,::1 ci_action=team/pkgpod@v1",
    );
    let shown = out.contains("trusted_proxies = 127.0.0.1, ::1\n")
        && out.contains("ci_action = team/pkgpod@v1\n")
        && out.contains("console_url = \n");
    assert!(shown, "{out}");
    assert_eq!(
        s.cli(&["settings", "set", "device_login=false", "-q"])
            .unwrap(),
        ""
    );
    assert_eq!(s.json(&["settings", "show"])["device_login"], false);

    let e = cli_fails(&s, "settings set acme=1");
    assert!(e.contains("no setting acme on this server"), "{e}");
    let e = cli_fails(&s, "settings set jobs_days=many");
    assert!(e.contains("jobs_days: a whole number"), "{e}");
    let e = cli_fails(&s, "settings set");
    assert!(e.contains("nothing to change"), "{e}");
    let (code, e) = s.unparsed("settings set --acme 1");
    assert!(code == 2 && e.contains("--acme"), "{code} {e}");
    assert_eq!(s.json(&["settings", "show"])["jobs_days"], 120);
}

/// A server without the settings' schema route (a pkgpod before it):
/// `settings set` makes its flags from its settings' values, each of
/// the kind its value shows, says so in its help, and refuses a name it
/// does not have before sending anything.
#[test]
fn settings_flags_of_an_older_server() {
    let (old, heads) = fake_server(|m, p| match (m, p) {
        ("GET", "/api/v1/settings") => {
            let v = json!({"jobs_days": 90, "device_login": false,
                           "console_url": null, "trusted_proxies": []});
            ("200 OK", "application/json", v.to_string())
        }
        _ => (
            "404 Not Found",
            "application/json",
            json!({"error": "not found"}).to_string(),
        ),
    });
    let cfg = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
            .env("XDG_CONFIG_HOME", cfg.path())
            .env("PKGPOD_URL", &old)
            .env("PKGPOD_TOKEN", "x")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        (
            out.status.code(),
            text,
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (code, help, _) = run(&["settings", "set", "--help"]);
    let listed = help.contains("--jobs-days <N>")
        && help.contains("--device-login <BOOL>")
        && help.contains("--console-url <TEXT>")
        && help.contains("--trusted-proxies <LIST>")
        && help.contains("does not describe its settings");
    assert!(code == Some(0) && listed, "{help}");
    let (code, _, err) = run(&["settings", "set", "acme=1"]);
    assert!(code == Some(2) && err.contains("no setting acme"), "{err}");
    let sent = heads.lock().unwrap().clone();
    assert!(sent.iter().all(|h| h.starts_with("GET ")), "{sent:?}");
}

/// A stand-in for a server, or for a proxy in front of one: `answer`
/// gives the status, content type and body for a method and path. It
/// keeps the request heads, reads no body and closes the connection
/// after each answer.
fn fake_server(
    answer: impl Fn(&str, &str) -> (&'static str, &'static str, String) + Send + 'static,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let heads2 = heads.clone();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut r = std::io::BufReader::new(c.try_clone().unwrap());
            let mut head = String::new();
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
                head.push_str(&line);
            }
            let mut first = head.split_whitespace();
            let (m, p) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
            let (st, ct, body) = answer(m, p);
            heads2.lock().unwrap().push(head.clone());
            let _ = c.write_all(
                format!(
                    "HTTP/1.1 {st}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    (url, heads)
}

/// An upload the server, or a proxy in front, refuses before it reads
/// it: the CLI says why, not that the connection went away while it was
/// still sending. A long call a proxy gave up on may still finish.
#[test]
fn cli_says_why_an_upload_or_call_failed() {
    let s = Server::start();
    cli_ok(&s, "repo create r --format files -s visibility=public");
    let (f, g) = (s.dir.path().join("a.bin"), s.dir.path().join("b.bin"));
    std::fs::write(&f, vec![1u8; 8 << 20]).unwrap();
    std::fs::write(&g, vec![2u8; 8 << 20]).unwrap();
    let up = |env: &[(&str, &str)], args: &[&str]| {
        let mut c = s.cmd();
        c.envs(env.iter().copied());
        let out = c.args(args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr).to_string();
        (out.status.code(), err)
    };
    let (fs, gs) = (f.to_str().unwrap(), g.to_str().unwrap());
    for args in [
        vec!["upload", "nothing-here", fs],
        vec!["upload", "nothing-here", fs, gs],
    ] {
        let (code, err) = up(&[], &args);
        assert_eq!(code, Some(4), "{err}");
        assert!(err.contains("no repository nothing-here"), "{err}");
    }
    add_users(&s, &["reader"]);
    cli_ok(&s, "grant set r user:reader read");
    let tok = token_of(&s, "reader", "reader-password");
    let (code, err) = up(&[("PKGPOD_TOKEN", &tok)], &["upload", "r", fs]);
    assert_eq!(code, Some(7), "{err}");
    assert!(err.contains("write"), "{err}");

    // A proxy in front with a limit on the size of a request.
    let (proxy, _) = fake_server(|m, _| match m {
        "GET" => {
            let repo = json!({"name": "r", "role": "write"}).to_string();
            ("200 OK", "application/json", repo)
        }
        _ => (
            "413 Payload Too Large",
            "text/html",
            "<html>413</html>".into(),
        ),
    });
    for args in [vec!["upload", "r", fs], vec!["upload", "r", fs, gs]] {
        let (code, err) = up(&[("PKGPOD_URL", &proxy), ("PKGPOD_TOKEN", "x")], &args);
        assert_ne!(code, Some(0));
        assert!(err.contains("proxy") && err.contains("100 MB"), "{err}");
        assert!(!err.contains("receiver is gone"), "{err}");
    }
    // One that stopped waiting for a long call (Cloudflare's 524).
    let (proxy, _) = fake_server(|_, _| {
        (
            "524 A timeout occurred",
            "text/html",
            "<html>524</html>".into(),
        )
    });
    let (code, err) = up(&[("PKGPOD_URL", &proxy), ("PKGPOD_TOKEN", "x")], &["gc"]);
    assert_eq!(code, Some(1), "{err}");
    let says = err.contains("524") && err.contains("may still finish") && !err.contains("unknown");
    assert!(says, "{err}");
}

/// An error the server answers is printed with its id, which the
/// server's log line of it carries too.
#[test]
fn errors_the_cli_prints_an_error_with_its_id() {
    let s = Server::start();
    let e = cli_fails(&s, "repo show nosuch");
    let (said, id) = e
        .split_once("pkgpod: no repository nosuch (error id ")
        .unwrap_or_else(|| panic!("{e}"));
    assert!(said.contains("exit status: 4"), "{e}");
    let id = id
        .trim_end()
        .strip_suffix(')')
        .unwrap_or_else(|| panic!("{e}"));
    assert!(
        id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "{e}"
    );
}

/// The saved login's token goes only to the server it is for; another
/// address (--url, PKGPOD_URL) gets none, unless one is given.
#[test]
fn cli_sends_the_saved_token_only_to_its_server() {
    let s = Server::start();
    let (other, heads) = fake_server(|_, _| {
        (
            "200 OK",
            "application/json",
            json!({"pkgpod": "x"}).to_string(),
        )
    });
    let run = |c: &mut Command| {
        let out = c.output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let text = |b: &[u8]| String::from_utf8_lossy(b).to_string();
        (text(&out.stdout), text(&out.stderr))
    };
    let (out, err) = run(s.cmd().env("PKGPOD_URL", &other).arg("status"));
    assert!(out.contains("not logged in"), "{out}");
    let warned = err.starts_with("pkgpod: ") && err.contains("not sent");
    assert!(warned, "{err}");
    run(s.cmd().args(["--url", &other, "status"]));
    run(s
        .cmd()
        .args(["--url", &other, "status"])
        .env("PKGPOD_TOKEN", "given-token"));
    let heads = heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 3, "{heads:?}");
    for h in &heads[..2] {
        let h = h.to_ascii_lowercase();
        assert!(!h.contains("authorization"), "{h}");
        assert!(h.contains("\r\nuser-agent: pkgpod/"), "{h}");
    }
    let sent = heads[2].to_ascii_lowercase();
    assert!(sent.contains("authorization: bearer given-token"), "{sent}");
    // The same server written another way is still the saved login's.
    let url = format!("{}/", s.api);
    for (out, err) in [
        run(s.cmd().env("PKGPOD_URL", &url).arg("status")),
        run(s.cmd().args(["--url", &url, "status"])),
    ] {
        assert!(out.contains("logged in as admin (admin)"), "{out}");
        assert!(err.is_empty(), "{err}");
    }
}

/// Commands in scripts: they end on a refusal, read passwords from
/// stdin, and say so when there is no terminal to ask on.
#[test]
fn cli_commands_in_scripts() {
    use std::os::unix::process::CommandExt as _;
    let s = Server::start();
    add_users(&s, &["dev"]);
    let e = cli_fails(&s, "user set dev");
    let said = e.contains("exit status: 2") && e.contains("nothing to change");
    assert!(said, "{e}");
    s.cli_in(
        &["user", "set", "dev", "--password-stdin"],
        "dev-password-2",
    )
    .unwrap();
    let user = |pw: &str| {
        let v = get(&format!("{}/api/v1/status", s.api), Some(("dev", pw))).1;
        serde_json::from_str::<Value>(&v).unwrap()["user"].clone()
    };
    assert_eq!(user("dev-password-2"), json!("dev"));
    let tok = token_of(&s, "dev", "dev-password-2");
    let mut c = s.cmd();
    c.env("PKGPOD_TOKEN", &tok)
        .args(["user", "passwd", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    let mut ch = c.spawn().unwrap();
    let both = b"dev-password-2\ndev-password-3\n";
    std::io::Write::write_all(ch.stdin.as_mut().unwrap(), both).unwrap();
    assert!(ch.wait().unwrap().success());
    assert_eq!(user("dev-password-3"), json!("dev"));
    // No terminal (a new session has none): the password cannot be
    // asked for.
    let mut c = s.cmd();
    c.args(["user", "set", "dev", "--password"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let out = c.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    let refused = !out.status.success() && err.contains("--password-stdin");
    assert!(refused, "{err}");

    // `logs -f` ends once its token is gone, instead of asking forever.
    let follow = cli_token(&s, "follow --write");
    let mut ch = s
        .cmd()
        .env("PKGPOD_TOKEN", &follow)
        .args(["job", "log", "-f"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let tokens = s.json(&["token", "list"]);
    let id = tokens
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "follow");
    cli_ok(&s, &format!("token delete {} -y", id.unwrap()["id"]));
    let t0 = Instant::now();
    let status = loop {
        if let Some(st) = ch.try_wait().unwrap() {
            break Some(st);
        }
        if t0.elapsed() > Duration::from_secs(10) {
            let _ = ch.kill();
            let _ = ch.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let status = status.expect("logs -f went on without a token");
    assert_eq!(status.code(), Some(7), "{status}");

    // `admin -c` after its subcommand too.
    let cfg = s.dir.path().join("pkgpod.toml");
    let out = s.cmd().args(["admin", "check", "-c"]).arg(cfg).output();
    let out = out.unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).ends_with("ok\n"));
}

/// Tables have headers, and the help names the list of formats.
#[test]
fn cli_tables_and_help() {
    let s = Server::start();
    cli_ok(&s, "repo create r --format files");
    cli_ok(&s, "team create t");
    s.cli(&["key", "generate", "k", "K <k@example.invalid>"])
        .unwrap();
    let first = |line: &str| cli_ok(&s, line).lines().next().unwrap_or("").to_string();
    assert_eq!(first("team list"), "NAME  ADMINS  MEMBERS");
    assert_eq!(first("grant list r"), "SUBJECT  ROLE");
    assert!(first("key list").starts_with("NAME  FINGERPRINT"));
    let head = first("storage list");
    let words: Vec<&str> = head.split_whitespace().collect();
    assert_eq!(words, ["NAME", "PATH", "USED", "FREE", "DISK", "STATE"]);
    let jobs = first("job list");
    assert!(jobs.starts_with("JOB  KIND  REPO"), "{jobs}");
    // Each format's lists line up on its own names; no empty
    // operations list.
    let f = cli_ok(&s, "repo formats");
    // Where the second column of an entry starts.
    let col = |l: &str| {
        let end = 4 + l[4..].find(' ').unwrap();
        end + l[end..].len() - l[end..].trim_start().len()
    };
    let lines: Vec<&str> = f.lines().collect();
    for block in lines.split(|l| !l.starts_with(' ')) {
        let at = block
            .iter()
            .position(|l| l.trim() == "operations:")
            .unwrap_or(block.len());
        assert!(at + 1 != block.len(), "an empty list: {block:#?}");
        let (settings, ops) = block.split_at(at);
        for part in [settings, ops] {
            let mut cols: Vec<usize> = part
                .iter()
                .filter(|l| l.starts_with("    "))
                .map(|l| col(l))
                .collect();
            cols.sort();
            cols.dedup();
            assert!(cols.len() <= 1, "not lined up: {part:#?}");
        }
    }
    let help = cli_ok(&s, "repo create --help");
    assert!(help.contains("pkgpod repo formats"), "{help}");
    let help = cli_ok(&s, "status --help");
    assert!(help.contains("Server:") && help.contains("--url"), "{help}");
}

/// `--expires` takes a duration wherever a lifetime is given: 90m, 12h,
/// 30d, a number alone being days. Where the server counts in days
/// (user tokens), a part of a day is refused before anything is sent;
/// the old `--expires-days` is gone.
#[test]
fn cli_expires_takes_a_duration() {
    let s = Server::start();
    cli_ok(&s, "repo create docs --format files");
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    };
    let lasts = |v: &Value| v["info"]["expires"].as_i64().unwrap() - now();
    for (given, secs) in [("12h", 12 * 3600), ("90m", 5400), ("2", 2 * 86400)] {
        let name = format!("ci-{given}");
        let v = s.json(&["repo", "token", "create", "docs", &name, "--expires", given]);
        assert!((lasts(&v) - secs).abs() < 120, "{given}: {v}");
    }
    let v = s.json(&["token", "create", "nightly", "--expires", "30d"]);
    assert!((lasts(&v) - 30 * 86400).abs() < 120, "{v}");
    let (code, e) = s.unparsed("token create nightly --expires 12h");
    assert_eq!(code, 2, "{e}");
    assert!(e.contains("whole days"), "{e}");
    let (code, e) = s.unparsed("token create nightly --expires-days 30");
    assert_eq!(code, 2, "{e}");
    assert!(e.contains("'--expires-days'"), "{e}");
}

/// `pkgpod <line>` with `env`, stdin no terminal: its exit code, output
/// and errors (it may fail).
fn run_cli(s: &Server, line: &str, env: &[(&str, &str)]) -> (i32, String, String) {
    let out = s
        .cmd()
        .args(line.split_whitespace())
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// What deletes something or cannot be undone asks first. Where no one
/// can answer (no terminal, --no-input, PKGPOD_NO_INPUT=1) nothing is
/// done: exit 2 and a line naming -y. A plan is shown and not applied
/// (exit 2, naming pkgpod apply); --plan shows it with its id and exits
/// 0, as --json prints it, neither applying it; -y applies.
#[test]
fn cli_asks_first_and_exits_2_where_no_one_answers() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create r --format files");
    upload_text(&s, "r", "a.txt", "hello");
    cli_ok(&s, "grant set r user:dev read");
    let granted = || cli_ok(&s, "grant list r").contains("user:dev");
    // A delete the server does not ask about, and one it does.
    let no = [("PKGPOD_NO_INPUT", "1")];
    for (line, env) in [
        ("grant delete r user:dev", &[][..]),
        ("--no-input grant delete r user:dev", &[]),
        ("grant delete r user:dev", &no),
        ("repo delete r", &[]),
        ("repo delete r --no-input", &[]),
    ] {
        let (code, _, e) = run_cli(&s, line, env);
        assert_eq!(code, 2, "{line}: {e}");
        assert!(e.contains("not deleted") && e.contains("-y"), "{line}: {e}");
        assert_eq!(
            e.trim().lines().last().map(|l| l.contains("-y")),
            Some(true)
        );
    }
    assert!(granted() && cli_ok(&s, "repo list").contains('r'));
    // A password is not asked for either: it says how to give it.
    let (code, _, e) = run_cli(&s, "login -u dev --no-input", &[]);
    assert_eq!(code, 2, "{e}");
    assert!(e.contains("--password-stdin"), "{e}");
    // A plan: shown, not applied.
    let kept = || cli_ok(&s, "ls r").contains("a.txt");
    let (code, out, e) = run_cli(&s, "rm r a.txt", &[]);
    assert_eq!(code, 2, "{out} {e}");
    assert!(
        out.contains("a.txt") && e.contains("pkgpod apply"),
        "{out} {e}"
    );
    assert!(kept());
    let (code, out, e) = run_cli(&s, "rm r a.txt --plan", &[]);
    assert_eq!(code, 0, "{out} {e}");
    let id = out
        .split("pkgpod apply ")
        .nth(1)
        .and_then(|t| t.split_whitespace().next())
        .unwrap_or_else(|| panic!("no plan id: {out}"))
        .to_string();
    assert!(out.contains(&format!("plan {id}")), "{out}");
    let v = s.json(&["rm", "r", "a.txt"]);
    assert!(v["plan"].is_string(), "{v}");
    assert!(kept());
    cli_ok(&s, &format!("apply {id}"));
    assert!(!kept());
    cli_ok(&s, "grant delete r user:dev -y");
    assert!(!granted());
}

/// On a terminal the question is asked and its answer taken; with
/// --no-input (or PKGPOD_NO_INPUT=1) nothing is asked there either.
#[test]
fn cli_no_input_asks_nothing_on_a_terminal() {
    if !pkgpod_deb::testutil::have("script") {
        return;
    }
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create r --format files");
    for u in ["dev", "admin"] {
        cli_ok(&s, &format!("grant set r user:{u} read"));
    }
    // `pkgpod <args>` on a pseudo-terminal (script(1)), `answer` typed.
    let on_tty = |args: &str, answer: &str, env: &[(&str, &str)]| {
        use std::io::Write;
        let mut sh = Command::new("script");
        sh.args(["-qec", &format!("exec \"$PKGPOD\" {args}"), "/dev/null"])
            .env("PKGPOD", env!("CARGO_BIN_EXE_pkgpod"))
            .env("SHELL", "/bin/sh")
            .env("XDG_CONFIG_HOME", s.dir.path().join("cfg"))
            .env("PKGPOD_URL", &s.api)
            .env_remove("PKGPOD_TOKEN")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = sh.spawn().unwrap();
        let _ = ch.stdin.take().unwrap().write_all(answer.as_bytes());
        let out = ch.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout).to_string();
        (out.status.code().unwrap_or(-1), said)
    };
    let granted = |u: &str| cli_ok(&s, "grant list r").contains(&format!("user:{u}"));
    let (code, said) = on_tty("grant delete r user:dev", "y\n", &[]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("[y/N]"), "{said}");
    assert!(!granted("dev"));
    let (code, said) = on_tty("--no-input grant delete r user:admin", "y\n", &[]);
    assert_eq!(code, 2, "{said}");
    assert!(!said.contains("[y/N]") && said.contains("add -y"), "{said}");
    let no = [("PKGPOD_NO_INPUT", "1")];
    let (code, said) = on_tty("grant delete r user:admin", "y\n", &no);
    assert_eq!(code, 2, "{said}");
    assert!(granted("admin"));
    let (code, said) = on_tty("login -u dev", "dev-password\n", &no);
    assert_eq!(code, 2, "{said}");
    assert!(said.contains("--password-stdin"), "{said}");
}

/// -q: a list prints a name or id a line and nothing else; any other
/// command nothing when it succeeds, but a token or link it makes (and
/// a plan's id with --plan). --json prints JSON from every command: a
/// delete, and a login (who, never the token).
#[test]
fn cli_quiet_lists_and_json_everywhere() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create b --format files");
    cli_ok(&s, "repo create a --format files");
    // A list of names, and one of ids.
    let (code, out, e) = run_cli(&s, "repo list -q", &[]);
    assert_eq!((code, out.as_str(), e.as_str()), (0, "a\nb\n", ""));
    let mut ids = Vec::new();
    for name in ["ci-1", "ci-2"] {
        let made = cli_ok(&s, &format!("--json repo token create a {name}"));
        let made: Value = serde_json::from_str(&made).unwrap();
        ids.push(made["info"]["id"].to_string());
    }
    let (code, out, e) = run_cli(&s, "-q repo token list a", &[]);
    assert_eq!(code, 0, "{e}");
    let mut got: Vec<&str> = out.lines().collect();
    got.sort();
    ids.sort();
    assert_eq!(got, ids, "{out}");
    // The rest: nothing, but what is shown once.
    let (code, out, e) = run_cli(&s, "-q grant set a user:dev read", &[]);
    assert_eq!((code, out.as_str(), e.as_str()), (0, "", ""));
    let (code, out, e) = run_cli(&s, "repo token create a ci-3 -q", &[]);
    assert_eq!((code, e.as_str()), (0, ""), "{out}");
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(!out.trim().is_empty() && !out.contains(' '), "{out}");
    upload_text(&s, "a", "x.txt", "hello");
    let (code, id, e) = run_cli(&s, "-q rm a x.txt --plan", &[]);
    assert_eq!(code, 0, "{e}");
    assert_eq!(id.lines().count(), 1, "{id}");
    let (code, out, e) = run_cli(&s, &format!("-q apply {}", id.trim()), &[]);
    assert_eq!((code, out.as_str(), e.as_str()), (0, "", ""));
    assert!(!cli_ok(&s, "ls a").contains("x.txt"));
    // --json on a delete; -q on one says nothing.
    let (code, out, e) = run_cli(&s, "--json repo delete b -y", &[]);
    assert_eq!(code, 0, "{e}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}"));
    assert_eq!(v["deleted"], "b", "{out}");
    // (What it lost is said on stderr still.)
    let (code, out, e) = run_cli(&s, "repo delete a -y -q", &[]);
    assert_eq!((code, out.as_str()), (0, ""), "{e}");
    assert!(e.contains("Deleting a loses"), "{e}");
    assert_eq!(cli_ok(&s, "repo list -q"), "");
    // A login: who it is, never the token (saved, not printed).
    let cfg = s.dir.path().join("json-login");
    let login = |args: &[&str]| {
        let mut c = s.cmd();
        c.env("XDG_CONFIG_HOME", &cfg)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"dev-password\n").unwrap();
        drop(stdin);
        let o = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(o.status.success(), "{args:?}: {err}");
        String::from_utf8_lossy(&o.stdout).to_string()
    };
    let out = login(&["login", "-u", "dev", "--password-stdin", "--json"]);
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}"));
    assert_eq!(v["user"], "dev", "{out}");
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(cfg.join("pkgpod/client.json")).unwrap())
            .unwrap();
    let token = saved["token"].as_str().unwrap();
    assert!(!token.is_empty() && !out.contains(token), "{out}");
    assert!(v.get("token").is_none(), "{out}");
    let out = login(&["-q", "login", "-u", "dev", "--password-stdin"]);
    assert_eq!(out, "");
}
