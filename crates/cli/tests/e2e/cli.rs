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
    let c = reqwest::blocking::Client::new();
    let v: Value = c
        .get(format!("{}/api/v1/cli", s.api))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let own = std::fs::read(env!("CARGO_BIN_EXE_pkgpod")).unwrap();
    let want = sha2::Sha256::digest(&own)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(v["sha256"], json!(want), "{v}");
    assert_eq!(v["size"], json!(own.len()), "{v}");
    assert_eq!(
        v["platform"],
        json!(format!(
            "{}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    );
    assert_eq!(v["url"], json!(format!("{}/cli/pkgpod", s.api)), "{v}");
    let r = c.get(format!("{}/cli/pkgpod", s.api)).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{want}\"").as_str());
    let got = r.bytes().unwrap();
    assert!(got.len() == own.len() && got.as_ref() == own.as_slice());
    // The script installs it where told, checked, and it runs.
    let script = c
        .get(format!("{}/cli/install.sh", s.api))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(script.contains(&want), "the script checks the digest");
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
    assert!(String::from_utf8_lossy(&out.stdout).contains("installed as"));
    let installed = std::fs::read(bin.join("pkgpod")).unwrap();
    assert!(installed == own);
    let out = Command::new(bin.join("pkgpod"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    // A changed download is refused, and nothing is left behind.
    let bad = script.replace(&want, &"0".repeat(64));
    let bin2 = s.dir.path().join("bin2");
    let out = Command::new("sh")
        .arg("-c")
        .arg(&bad)
        .env("PKGPOD_BIN", &bin2)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("SHA-256"));
    assert_eq!(std::fs::read_dir(&bin2).unwrap().count(), 0, "nothing left");

    // The console's public address, as set, whatever a request names;
    // nothing a cache keeps for others.
    s.cli(&[
        "settings",
        "--console-url",
        "https://pkg.example.org/",
        "--ci-action",
        "team/pkgpod@v1",
    ])
    .unwrap();
    let r = reqwest::blocking::Client::new()
        .get(format!("{}/cli/install.sh", s.api))
        .header("host", "evil.example.net")
        .send()
        .unwrap();
    assert_eq!(r.headers()["cache-control"], "no-store");
    let sh = r.text().unwrap();
    assert!(
        sh.contains("curl -fsSL \"https://pkg.example.org/cli/pkgpod\"") && !sh.contains("evil"),
        "{sh}"
    );
    let st = s.cli(&["settings"]).unwrap();
    assert!(
        st.contains("console_url = https://pkg.example.org")
            && st.contains("ci_action = team/pkgpod@v1"),
        "{st}"
    );
    for bad in [
        ["--console-url", "ftp://x"],
        ["--console-url", "https://x/path"],
        ["--ci-action", "no-ref"],
        ["--ci-action", "a b/c@d"],
    ] {
        let mut a = vec!["settings"];
        a.extend_from_slice(&bad);
        assert!(s.cli(&a).is_err(), "{bad:?}");
    }
    // In the console: the address with the listener, the action beside
    // the example; saving one leaves the other.
    let (c, sid, csrf) = console_session(&s, "ops", "ops-password");
    let r = c
        .post(format!("{}/c/settings/ci", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .form(&[("ci_action", "team/pkgpod@v2")])
        .send()
        .unwrap();
    assert!(r.headers().contains_key("hx-refresh"));
    let st = s.cli(&["settings"]).unwrap();
    assert!(
        st.contains("console_url = https://pkg.example.org")
            && st.contains("ci_action = team/pkgpod@v2"),
        "{st}"
    );
    let serving = c
        .get(format!("{}/admin/server/serving", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        serving.contains(r#"id="console-address""#)
            && serving.contains(r#"value="https://pkg.example.org""#),
        "{serving}"
    );
    s.cli(&["settings", "--console-url", ""]).unwrap();
    let sh = reqwest::blocking::get(format!("{}/cli/install.sh", s.api))
        .unwrap()
        .text()
        .unwrap();
    assert!(sh.contains(&format!("{}/cli/pkgpod", s.api)), "{sh}");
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
    s.cli(&[
        "repo",
        "create",
        "r",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let (f, g) = (s.dir.path().join("a.bin"), s.dir.path().join("b.bin"));
    std::fs::write(&f, vec![1u8; 8 << 20]).unwrap();
    std::fs::write(&g, vec![2u8; 8 << 20]).unwrap();
    let up = |env: &[(&str, &str)], args: &[&str]| {
        let mut c = s.cmd();
        for (k, v) in env {
            c.env(k, v);
        }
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
    s.cli_in(
        &["user", "add", "reader", "--password-stdin"],
        "reader-password-1",
    )
    .unwrap();
    s.cli(&["grant", "set", "r", "user:reader", "read"])
        .unwrap();
    let tok = token_of(&s, "reader", "reader-password-1");
    let (code, err) = up(&[("PKGPOD_TOKEN", &tok)], &["upload", "r", fs]);
    assert_eq!(code, Some(7), "{err}");
    assert!(err.contains("write"), "{err}");

    // A proxy in front with a limit on the size of a request.
    let (proxy, _) = fake_server(|m, _| match m {
        "GET" => (
            "200 OK",
            "application/json",
            json!({"name": "r", "role": "write"}).to_string(),
        ),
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
    assert!(
        err.contains("524") && err.contains("may still finish") && !err.contains("unknown"),
        "{err}"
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
        (
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (out, err) = run(s.cmd().env("PKGPOD_URL", &other).arg("status"));
    assert!(out.contains("not logged in"), "{out}");
    assert!(
        err.starts_with("pkgpod: ") && err.contains("not sent"),
        "{err}"
    );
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
    assert!(
        heads[2]
            .to_ascii_lowercase()
            .contains("authorization: bearer given-token"),
        "{}",
        heads[2]
    );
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
    s.cli_in(
        &["user", "add", "dev", "--password-stdin"],
        "dev-password-1",
    )
    .unwrap();
    let e = s.cli(&["user", "set", "dev"]).unwrap_err();
    assert!(
        e.contains("exit status: 2") && e.contains("nothing to change"),
        "{e}"
    );
    s.cli_in(
        &["user", "set", "dev", "--password-stdin"],
        "dev-password-2",
    )
    .unwrap();
    let st = |pw: &str| {
        reqwest::blocking::Client::new()
            .get(format!("{}/api/v1/status", s.api))
            .basic_auth("dev", Some(pw))
            .send()
            .unwrap()
            .json::<Value>()
            .unwrap()["user"]
            .clone()
    };
    assert_eq!(st("dev-password-2"), json!("dev"));
    let tok = token_of(&s, "dev", "dev-password-2");
    let mut c = s.cmd();
    c.env("PKGPOD_TOKEN", &tok)
        .args(["user", "passwd", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    let mut ch = c.spawn().unwrap();
    std::io::Write::write_all(
        ch.stdin.as_mut().unwrap(),
        b"dev-password-2\ndev-password-3\n",
    )
    .unwrap();
    assert!(ch.wait().unwrap().success());
    assert_eq!(st("dev-password-3"), json!("dev"));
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
    assert!(
        !out.status.success() && err.contains("--password-stdin"),
        "{err}"
    );

    // `logs -f` ends once its token is gone, instead of asking forever.
    let follow = s.cli(&["token", "create", "follow", "--write"]).unwrap();
    let mut ch = s
        .cmd()
        .env("PKGPOD_TOKEN", follow.trim())
        .args(["logs", "-f"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let id = s
        .json(&["token", "list"])
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "follow")
        .unwrap()["id"]
        .to_string();
    s.cli(&["token", "delete", &id]).unwrap();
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
    let out = s
        .cmd()
        .args(["admin", "check", "-c"])
        .arg(s.dir.path().join("pkgpod.toml"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).ends_with("ok\n"));
}

/// Tables have headers, and the help names the list of formats.
#[test]
fn cli_tables_and_help() {
    let s = Server::start();
    s.cli(&["repo", "create", "r", "-f", "files"]).unwrap();
    s.cli(&["team", "add", "t"]).unwrap();
    s.cli(&["key", "generate", "k", "K <k@example.invalid>"])
        .unwrap();
    let first = |args: &[&str]| {
        let out = s.cli(args).unwrap();
        out.lines().next().unwrap_or("").to_string()
    };
    assert_eq!(first(&["team", "list"]), "NAME  MEMBERS");
    assert_eq!(first(&["grant", "list", "r"]), "SUBJECT  ROLE");
    assert!(first(&["key", "list"]).starts_with("NAME  FINGERPRINT"));
    assert!(first(&["storage", "list"]).starts_with("NAME  PATH"));
    let jobs = first(&["jobs"]);
    assert!(jobs.starts_with("JOB  KIND  REPO"), "{jobs}");
    // Each format's lists line up on its own names; no empty
    // operations list.
    let f = s.cli(&["repo", "formats"]).unwrap();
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
    let help = s.cli(&["repo", "create", "--help"]).unwrap();
    assert!(help.contains("pkgpod repo formats"), "{help}");
    let help = s.cli(&["status", "--help"]).unwrap();
    assert!(help.contains("Server:") && help.contains("--url"), "{help}");
}
