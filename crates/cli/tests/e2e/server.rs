// SPDX-License-Identifier: AGPL-3.0-only

//! The server itself: its data directory, listeners, stopping, killed
//! and restarted, uploads and refused bodies drained.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::have;
use serde_json::json;

use crate::common::*;

/// One server per data directory: a second one on the same data (on
/// another address) refuses to start, and leaves the first one's
/// running job alone.
#[test]
fn one_server_per_data_directory() {
    let s = Server::start();
    let up = slow_files(Duration::from_secs(60));
    s.cli(&[
        "repo",
        "create",
        "slow",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        &format!("source={up}/"),
    ])
    .unwrap();
    s.cli(&["sync", "slow"]).unwrap();
    let cfg = s.dir.path().join("second.toml");
    std::fs::write(
        &cfg,
        format!(
            "data_dir = \"{}\"\nlisten = \"127.0.0.1:{}\"\nlog = \"warn\"\n",
            s.dir.path().join("data").display(),
            free_port()
        ),
    )
    .unwrap();
    let mut second = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .args(["serve", "-c"])
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while second.try_wait().unwrap().is_none() {
        if t.elapsed() > Duration::from_secs(10) {
            let _ = second.kill();
            let _ = second.wait();
            panic!("a second server runs on the same data");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = second.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("another pkgpod (pid "),
        "{err}"
    );
    let j = &s.json(&["jobs", "slow"])[0];
    assert_eq!(j["state"], "running", "{j}");
}

/// What a server killed during an import or an upload left is removed
/// when it starts again, and when its repository is deleted; a mirror's
/// state that happens to be named as imports were stays, and imports
/// leave it alone.
#[test]
fn leftovers_of_a_killed_server_are_removed() {
    let mut s = Server::start();
    s.cli(&["repo", "create", "k", "-f", "files"]).unwrap();
    s.cli(&["repo", "create", "h", "-f", "files"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "h.import",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
    ])
    .unwrap();
    let main = s.dir.path().join("data/storages/main");
    let state = main.join("state");
    let left = [
        state.join(".k.import/pool/a.deb"),
        state.join(".k.import-cache/hashes"),
        // As servers before this one named them.
        state.join("k.import/pool/a.deb"),
        state.join("k.import-cache/hashes"),
        state.join("h.import/the-mirrors-own"),
        main.join("store/tmp/.tmpAbC123"),
    ];
    for f in &left {
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "x").unwrap();
    }
    s.restart();
    for d in [".k.import", ".k.import-cache", "k.import", "k.import-cache"] {
        assert!(!state.join(d).exists(), "{d}");
    }
    assert!(!left[5].exists());
    assert!(left[4].exists(), "a mirror's state is its own");
    // An import stages elsewhere (and clears what it staged).
    let _ = s.cli(&["import", "h", "http://127.0.0.1:9/", "--wait"]);
    assert_eq!(s.json(&["jobs", "h"])[0]["state"], "failed");
    assert!(left[4].exists(), "an import leaves a mirror's state alone");
    assert!(!state.join(".h.import").exists());
    std::fs::create_dir_all(state.join(".k.import")).unwrap();
    s.cli(&["repo", "delete", "k", "-y"]).unwrap();
    assert!(!state.join(".k.import").exists());
}

#[test]
fn stopping_answers_the_requests_in_flight() {
    use std::io::{Read, Write};
    let mut s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "big",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "dists=x",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tree = s.dir.path().join("data/storages/main/trees/big");
    std::fs::create_dir_all(&tree).unwrap();
    let size = 64usize << 20;
    std::fs::write(tree.join("big.bin"), vec![7u8; size]).unwrap();

    let port = s.serve_port;
    // A download in flight, and an idle connection.
    let mut dl = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    dl.write_all(b"GET /big/big.bin HTTP/1.1\r\nHost: t\r\n\r\n")
        .unwrap();
    let mut got = vec![0u8; 64 << 10];
    let mut n = 0;
    while n < got.len() {
        n += dl.read(&mut got[n..]).unwrap();
    }
    let head_end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(
        got.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&got[..head_end])
    );
    let mut idle = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();

    let t = Instant::now();
    Command::new("kill")
        .arg(s.child.id().to_string())
        .status()
        .unwrap();
    // New connections are refused soon.
    let mut refused = false;
    while t.elapsed() < Duration::from_secs(5) {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            refused = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(refused, "still accepting after SIGTERM");
    // The idle connection is closed.
    idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut b = [0u8; 16];
    assert_eq!(idle.read(&mut b).unwrap_or(0), 0);
    // The download finishes whole.
    let mut rest = Vec::new();
    dl.read_to_end(&mut rest).unwrap();
    assert_eq!(n - head_end + rest.len(), size, "the whole body");
    // And then the server is gone, well before the drain deadline.
    let mut status = None;
    while t.elapsed() < Duration::from_secs(20) {
        if let Some(st) = s.child.try_wait().unwrap() {
            status = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = status.expect("the server did not exit");
    assert!(status.success(), "{status}");
}

#[test]
fn aborted_transfers_leave_server_and_cli_alone() {
    use std::io::{Read, Write};
    let mut s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "big",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "dists=x",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tree = s.dir.path().join("data/storages/main/trees/big");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("big.bin"), vec![7u8; 32 << 20]).unwrap();
    // Clients that give up on a download part way: the server writes on
    // into a closed connection, and goes on serving.
    for _ in 0..8 {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        c.write_all(b"GET /big/big.bin HTTP/1.1\r\nHost: t\r\n\r\n")
            .unwrap();
        let mut b = vec![0u8; 64 << 10];
        c.read_exact(&mut b).unwrap();
        drop(c);
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(s.child.try_wait().unwrap().is_none(), "the server died");
    assert_eq!(get(&s.url("/big/big.bin"), None).0, 200);
    // An upload the server refuses before reading it: the CLI says why
    // instead of dying of the closed connection without a word.
    let f = s.dir.path().join("refused.bin");
    std::fs::write(&f, vec![1u8; 8 << 20]).unwrap();
    let out = s
        .cmd()
        .args(["upload", "nothing-here"])
        .arg(&f)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.status.code().is_some(), "killed: {}", out.status);
    assert!(
        String::from_utf8_lossy(&out.stderr).starts_with("pkgpod: "),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = s.child.kill();
}

/// The server's log is plain text where it is not a terminal, and has no
/// time of its own where the journal stamps each line (not where
/// JOURNAL_STREAM is only inherited, as in a shell a service started).
#[test]
fn server_log_off_a_terminal() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let cfg = dir.path().join("pkgpod.toml");
    std::fs::write(
        &cfg,
        format!(
            "data_dir = \"{}\"\nlisten = \"127.0.0.1:{port}\"\nlog = \"info\"\n",
            dir.path().join("data").display()
        ),
    )
    .unwrap();
    // None: no JOURNAL_STREAM; Some(true): it names stdout; Some(false):
    // it names another stream.
    let run = |journal: Option<bool>| {
        let log = dir.path().join(format!("log-{journal:?}"));
        let out = std::fs::File::create(&log).unwrap();
        let m = out.metadata().unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_pkgpod"));
        c.args(["serve", "-c"])
            .arg(&cfg)
            .env_remove("JOURNAL_STREAM")
            .stdout(out)
            .stderr(Stdio::null());
        match journal {
            Some(true) => c.env("JOURNAL_STREAM", format!("{}:{}", m.dev(), m.ino())),
            Some(false) => c.env("JOURNAL_STREAM", format!("{}:{}", m.dev(), m.ino() + 1)),
            None => &mut c,
        };
        let mut ch = c.spawn().unwrap();
        let t = Instant::now();
        while !std::fs::read_to_string(&log)
            .unwrap()
            .contains("management:")
        {
            assert!(t.elapsed() < Duration::from_secs(20), "no log");
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = ch.kill();
        let _ = ch.wait();
        std::fs::read_to_string(&log).unwrap()
    };
    for journal in [None, Some(false)] {
        let text = run(journal);
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(text.lines().all(|l| l.starts_with("20")), "{text}");
    }
    let text = run(Some(true));
    assert!(!text.contains('\x1b'), "{text:?}");
    for l in text.lines() {
        let level = l.split_whitespace().next().unwrap_or("");
        assert!(
            ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"].contains(&level),
            "{l}"
        );
    }
}

#[test]
fn a_listener_moved_while_retrying_keeps_serving() {
    let s = Server::start();
    // An address in use: the listener retries it for a while.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    s.cli(&[
        "listener",
        "set",
        "default",
        &format!("127.0.0.1:{busy_port}"),
    ])
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    // Not running until it listens.
    let ls = s.cli(&["listener", "list"]).unwrap();
    assert!(ls.contains("starting") && !ls.contains("running"), "{ls}");
    let v = s.json(&["listener", "list"]);
    assert_eq!(
        (&v[0]["running"], &v[0]["starting"]),
        (&json!(false), &json!(true)),
        "{v}"
    );
    // Moved meanwhile: the new address serves, and keeps serving after
    // the old attempt gives up.
    let port = free_port();
    s.cli(&["listener", "set", "default", &format!("127.0.0.1:{port}")])
        .unwrap();
    std::thread::sleep(Duration::from_secs(6));
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(),
        "the moved listener stopped"
    );
    let ls = s.cli(&["listener", "list"]).unwrap();
    assert!(ls.contains("running"), "{ls}");
    drop(busy);
}

#[test]
fn killed_and_restarted_the_data_holds() {
    let mut s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "f",
        "-f",
        "files",
        "-s",
        "visibility=public",
        "-s",
        "keep_versions=3",
    ])
    .unwrap();
    s.cli(&["repo", "create", "copy", "-f", "files"]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "f", "--write"])
        .unwrap()
        .trim()
        .to_string();
    // Something to import while the uploads go on.
    let src = s.dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    for i in 0..300 {
        std::fs::write(src.join(format!("s{i}.bin")), vec![i as u8; 20_000]).unwrap();
    }
    s.cli(&[
        "repo",
        "create",
        "up",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let ut = s
        .cli(&["token", "create", "up", "--repos", "up", "--write"])
        .unwrap()
        .trim()
        .to_string();
    for i in 0..300 {
        let r = reqwest::blocking::Client::new()
            .put(s.url(&format!("/up/s{i}.bin")))
            .basic_auth("token", Some(&ut))
            .body(vec![i as u8; 20_000])
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201);
    }
    for round in 0..3 {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writers: Vec<_> = (0..4)
            .map(|w| {
                let (stop, url, tok) = (stop.clone(), s.url("/f/"), tok.clone());
                std::thread::spawn(move || {
                    let c = reqwest::blocking::Client::new();
                    let mut n = 0;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = c
                            .put(format!("{url}w{w}/r{round}-{n}.bin"))
                            .basic_auth("token", Some(&tok))
                            .body(vec![n as u8; 50_000])
                            .send();
                        n += 1;
                    }
                })
            })
            .collect();
        if round == 0 {
            let _ = s.cli(&["import", "copy", &s.url("/up/"), "--path", "imp"]);
        }
        if round == 1 {
            let _ = s.cli(&["gc", "--grace-hours", "0"]);
        }
        std::thread::sleep(Duration::from_millis(700));
        Command::new("kill")
            .args(["-9", &s.child.id().to_string()])
            .status()
            .unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for w in writers {
            w.join().unwrap();
        }
        s.restart();
        let (ok, out) = s.admin(&["check", "--deep"]);
        assert!(ok, "round {round}: {out}");
    }
    // It goes on working: uploads, a collection, reads.
    let r = reqwest::blocking::Client::new()
        .put(s.url("/f/after.txt"))
        .basic_auth("token", Some(&tok))
        .body("after")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    s.restart();
    assert_eq!(get(&s.url("/f/after.txt"), None).1, "after");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok, "{out}");
    // The import killed midway is not left running.
    let jobs = s.json(&["jobs", "copy"]);
    assert!(
        jobs.as_array()
            .unwrap()
            .iter()
            .all(|j| j["state"] != "running"),
        "{jobs}"
    );
}

/// A request refused before anything reads its body has the body read
/// (and dropped) first, up to 16 MiB: a client still sending it gets
/// the refusal rather than a reset, and its connection stays open for
/// the next request. So at each place a request is refused before its
/// body: the rights gate (a hosted repository's 401, 404 and 403 in
/// the server's words or a format's, a label's 405, a proxy's 405), a
/// label not there, the tree's DELETE and POST, a PUT to no file, bad
/// credentials, a write from another site, a bad path, the host
/// index's 405s, /v2/ where no registry answers, no repository.
#[test]
fn drain_refused_bodies_and_keep_the_connection() {
    use std::io::Write;

    use base64::Engine as _;
    let s = Server::start();
    for (u, pw) in [
        ("dev", "dev-password"),
        ("ro", "ro-password"),
        ("nobody", "nobody-password"),
    ] {
        s.cli_in(&["user", "add", u, "--password-stdin"], pw)
            .unwrap();
    }
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    s.cli(&["repo", "create", "gm", "-f", "gems"]).unwrap();
    s.cli(&["repo", "create", "nu", "-f", "nuget"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "fp",
        "-f",
        "files",
        "-k",
        "proxy",
        "-s",
        "upstream=http://127.0.0.1:9/",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["grant", "set", "f", "user:dev", "write"]).unwrap();
    s.cli(&["grant", "set", "f", "user:ro", "read"]).unwrap();
    let r = reqwest::blocking::Client::new()
        .put(s.url("/f/a.txt"))
        .basic_auth("dev", Some("dev-password"))
        .body("a")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    s.cli(&["label", "f", "first"]).unwrap();
    let basic = |u: &str, pw: &str| {
        let b = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{pw}"));
        format!("Authorization: Basic {b}\r\n")
    };
    let dev = basic("dev", "dev-password");
    let fields = |who: &str| match who {
        "anon" => String::new(),
        "dev" => dev.clone(),
        "ro" => basic("ro", "ro-password"),
        "nobody" => basic("nobody", "nobody-password"),
        "wrong" => basic("dev", "not-the-password"),
        "elsewhere" => format!("{dev}Origin: http://elsewhere.example\r\n"),
        "badkey" => "X-NuGet-ApiKey: no-such-key\r\n".to_string(),
        _ => unreachable!(),
    };
    let body = vec![b'x'; 1 << 20];
    for (method, path, who, want) in [
        ("PUT", "/f/b.bin", "anon", 401),
        ("PUT", "/f/b.bin", "nobody", 404),
        ("PUT", "/f/b.bin", "ro", 403),
        ("PUT", "/f/@first/b.bin", "dev", 405),
        ("PUT", "/f/@nope/b.bin", "dev", 404),
        ("POST", "/gm/api/v1/gems", "anon", 401),
        ("PUT", "/nu/api/v2/package", "badkey", 403),
        ("PUT", "/fp/b.bin", "dev", 405),
        ("DELETE", "/f/a.txt", "dev", 405),
        ("POST", "/f/b.bin", "dev", 405),
        ("PUT", "/f/", "dev", 400),
        ("PUT", "/f/b.bin", "wrong", 401),
        ("PUT", "/f/b.bin", "elsewhere", 403),
        ("PUT", "/f/%2e%2e/b.bin", "dev", 400),
        ("PATCH", "/", "anon", 405),
        ("POST", "/", "anon", 405),
        ("POST", "/v2/x", "anon", 405),
        ("PUT", "/nowhere/b.bin", "dev", 404),
    ] {
        let case = format!("{method} {path} {who}");
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        // Sent whole before the answer is read, as a client that
        // uploads does; a write cut short by a reset shows below.
        let _ = c.write_all(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: t\r\n{}Content-Length: {}\r\n\r\n",
                fields(who),
                body.len()
            )
            .as_bytes(),
        );
        let _ = c.write_all(&body);
        let (head, _) = answer_on(&mut c).unwrap_or_else(|| panic!("{case}: no answer"));
        assert!(
            head.starts_with(&format!("HTTP/1.1 {want} ")),
            "{case}: {head}"
        );
        assert!(
            !head
                .to_ascii_lowercase()
                .contains("\r\nconnection: close\r\n"),
            "{case}: {head}"
        );
        let _ = c.write_all(
            format!("GET /f/a.txt HTTP/1.1\r\nHost: t\r\n{dev}Connection: close\r\n\r\n")
                .as_bytes(),
        );
        let next = answer_on(&mut c);
        assert!(
            next.as_ref()
                .is_some_and(|(h, b)| h.starts_with("HTTP/1.1 200 ") && b == b"a"),
            "{case}: the connection's next request: {:?}",
            next.map(|(h, _)| h)
        );
    }
}

/// A refused request's body is read off up to 16 MiB, no further: past
/// that the refusal is answered, says the connection closes and closes
/// it; at once where the body's Content-Length says it is larger, none
/// of it read, and where the client waits to be asked for its body
/// (Expect: 100-continue): it is not asked, and gets the refusal.
#[test]
fn drain_no_more_than_16_mib_of_a_refused_body() {
    use std::io::Write;
    let s = Server::start();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    let piece = vec![b'x'; 1 << 20];
    let mut chunked = Vec::new();
    for _ in 0..32 {
        chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        chunked.extend_from_slice(&piece);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    for (case, fields, body) in [
        (
            "a body of 32 MiB",
            format!("Content-Length: {}\r\n", 32 << 20),
            piece.repeat(32),
        ),
        (
            "a body of 32 MiB in chunks",
            "Transfer-Encoding: chunked\r\n".to_string(),
            chunked,
        ),
        (
            "a body said to be of 32 MiB, not sent",
            format!("Content-Length: {}\r\n", 32 << 20),
            Vec::new(),
        ),
        (
            "a body of 1 MiB sent when asked for",
            format!("Content-Length: {}\r\nExpect: 100-continue\r\n", 1 << 20),
            Vec::new(),
        ),
    ] {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.write_all(format!("PUT /f/b.bin HTTP/1.1\r\nHost: t\r\n{fields}\r\n").as_bytes())
            .unwrap();
        // The body as it is sent, while its answer is read: the write
        // ends when the server closes the connection under it.
        let mut w = c.try_clone().unwrap();
        let writer = std::thread::spawn(move || {
            let _ = w.write_all(&body);
        });
        let answer = answer_on(&mut c);
        let (closed, more) = closed_after(&mut c);
        let _ = c.shutdown(std::net::Shutdown::Both);
        writer.join().unwrap();
        let (head, _) = answer.unwrap_or_else(|| panic!("{case}: no answer"));
        assert!(head.starts_with("HTTP/1.1 401 "), "{case}: {head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nconnection: close\r\n"),
            "{case}: {head}"
        );
        assert!(
            closed && more.is_empty(),
            "{case}: the connection stayed open: {:?}",
            String::from_utf8_lossy(&more)
        );
    }
}

/// `Authorization: Basic` of `user` and `pw`, as a header line.
fn basic_field(user: &str, pw: &str) -> String {
    use base64::Engine as _;
    let b = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pw}"));
    format!("Authorization: Basic {b}\r\n")
}

/// The registry's own refusals on a name under /v2/ read the refused
/// body off first, as the server's do: a docker blob PATCH or PUT, or
/// a manifest PUT, refused by the registry's gate (an anonymous caller,
/// one without a role, a reader), at an upload no one began, without a
/// digest, at a name that is no image's or that no repository holds,
/// by a method not there; a manifest past its 4 MiB has the rest read
/// off. The client gets the refusal, not a reset, and its connection
/// answers the next request.
#[test]
fn drain_refused_registry_bodies_and_keep_the_connection() {
    let s = Server::start();
    for (u, pw) in [
        ("dev", "dev-password"),
        ("ro", "ro-password"),
        ("nobody", "nobody-password"),
    ] {
        s.cli_in(&["user", "add", u, "--password-stdin"], pw)
            .unwrap();
    }
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    s.cli(&["grant", "set", "img", "user:dev", "write"])
        .unwrap();
    s.cli(&["grant", "set", "img", "user:ro", "read"]).unwrap();
    let dev = basic_field("dev", "dev-password");
    let fields = |who: &str| match who {
        "anon" => String::new(),
        "dev" => dev.clone(),
        "ro" => basic_field("ro", "ro-password"),
        "nobody" => basic_field("nobody", "nobody-password"),
        _ => unreachable!(),
    };
    let up = "/v2/img/app/blobs/uploads/nosuch";
    let digest = format!("?digest=sha256:{}", "0".repeat(64));
    let (mib, five) = (vec![b'x'; 1 << 20], vec![b'x'; 5 << 20]);
    for (method, path, who, body, want) in [
        ("PATCH", up.to_string(), "anon", &mib, 401),
        ("PUT", format!("{up}{digest}"), "anon", &mib, 401),
        ("PATCH", up.to_string(), "nobody", &mib, 404),
        ("PATCH", up.to_string(), "ro", &mib, 403),
        ("PATCH", up.to_string(), "dev", &mib, 404),
        ("PUT", format!("{up}{digest}"), "dev", &mib, 404),
        ("PUT", up.to_string(), "dev", &mib, 400),
        ("PUT", "/v2/img/app/manifests/1.0".into(), "anon", &mib, 401),
        ("PUT", "/v2/img/App/manifests/1.0".into(), "dev", &mib, 400),
        (
            "DELETE",
            format!("/v2/img/app/blobs/sha256:{}", "0".repeat(64)),
            "dev",
            &mib,
            405,
        ),
        ("POST", "/v2/img/app/tags/list".into(), "dev", &mib, 405),
        (
            "PATCH",
            "/v2/none/app/blobs/uploads/x".into(),
            "anon",
            &mib,
            401,
        ),
        (
            "PATCH",
            "/v2/none/app/blobs/uploads/x".into(),
            "dev",
            &mib,
            404,
        ),
        ("PUT", "/v2/img/app/manifests/1.0".into(), "dev", &five, 413),
    ] {
        let case = format!("{method} {path} {who}");
        let next = format!("GET /v2/ HTTP/1.1\r\nHost: t\r\n{dev}Connection: close\r\n\r\n");
        let (head, next) = refused_then(s.serve_port, method, &path, &fields(who), body, &next);
        let head = head.unwrap_or_else(|| panic!("{case}: no answer"));
        assert!(
            head.starts_with(&format!("HTTP/1.1 {want} ")),
            "{case}: {head}"
        );
        assert!(
            !head
                .to_ascii_lowercase()
                .contains("\r\nconnection: close\r\n"),
            "{case}: {head}"
        );
        assert!(
            next.as_ref()
                .is_some_and(|(h, b)| h.starts_with("HTTP/1.1 200 ") && b == b"{}"),
            "{case}: the connection's next request: {:?}",
            next.map(|(h, _)| h)
        );
    }
}

/// Refusals on the management listener read the refused body off
/// first: a CLI upload with bad credentials gets its 401 rather than a
/// reset, and so does one without a login, by one without a role, by a
/// reader, to no repository, from another site, by a method not there,
/// to a path nothing has; a JSON body past its limit has the rest read
/// off. The connection answers the next request.
#[test]
fn drain_refused_api_bodies_and_keep_the_connection() {
    let s = Server::start();
    for (u, pw) in [
        ("dev", "dev-password"),
        ("ro", "ro-password"),
        ("nobody", "nobody-password"),
    ] {
        s.cli_in(&["user", "add", u, "--password-stdin"], pw)
            .unwrap();
    }
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    s.cli(&["grant", "set", "f", "user:dev", "write"]).unwrap();
    s.cli(&["grant", "set", "f", "user:ro", "read"]).unwrap();
    let api: u16 = s.api.rsplit(':').next().unwrap().parse().unwrap();
    let dev = basic_field("dev", "dev-password");
    let fields = |who: &str| match who {
        "anon" => String::new(),
        "dev" => dev.clone(),
        "ro" => basic_field("ro", "ro-password"),
        "nobody" => basic_field("nobody", "nobody-password"),
        "wrong" => basic_field("dev", "not-the-password"),
        "elsewhere" => format!("{dev}Origin: http://elsewhere.example\r\n"),
        "json" => format!("{dev}Content-Type: application/json\r\n"),
        _ => unreachable!(),
    };
    let up = "/api/v1/repos/f/upload?filename=b.bin";
    let (mib, three) = (vec![b'x'; 1 << 20], vec![b'x'; 3 << 20]);
    for (method, path, who, body, want) in [
        ("POST", up, "wrong", &mib, 401),
        ("POST", up, "anon", &mib, 401),
        ("POST", up, "nobody", &mib, 404),
        ("POST", up, "ro", &mib, 403),
        ("POST", up, "elsewhere", &mib, 403),
        ("POST", "/api/v1/repos/none/upload", "dev", &mib, 404),
        ("PUT", up, "dev", &mib, 405),
        ("POST", "/api/v1/nowhere", "dev", &mib, 404),
        ("POST", "/api/v1/repos", "json", &three, 413),
    ] {
        let case = format!("{method} {path} {who}");
        let next = "GET /api/v1/status HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (head, next) = refused_then(api, method, path, &fields(who), body, next);
        let head = head.unwrap_or_else(|| panic!("{case}: no answer"));
        assert!(
            head.starts_with(&format!("HTTP/1.1 {want} ")),
            "{case}: {head}"
        );
        assert!(
            !head
                .to_ascii_lowercase()
                .contains("\r\nconnection: close\r\n"),
            "{case}: {head}"
        );
        assert!(
            next.as_ref()
                .is_some_and(|(h, _)| h.starts_with("HTTP/1.1 200 ")),
            "{case}: the connection's next request: {:?}",
            next.map(|(h, _)| h)
        );
    }
}

/// The registry's 429 (too many uploads under way) sheds load: what
/// the refused POST sent is not read off, and its HTTP/1.1 connection
/// closes after the answer, where a refusal of another kind keeps it.
/// Over HTTP/2 a refusal ends its own stream: it is answered at once,
/// not after the body still coming is read for its five seconds.
#[test]
fn drain_skip_a_429_and_http2_refusals() {
    use std::io::Write;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    s.cli(&["grant", "set", "img", "user:dev", "write"])
        .unwrap();
    let c = reqwest::blocking::Client::new();
    // Each repository holds 64 uploads under way at most.
    for _ in 0..64 {
        let r = c
            .post(s.url("/v2/img/app/blobs/uploads/"))
            .basic_auth("dev", Some("dev-password"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 202);
    }
    let dev = basic_field("dev", "dev-password");
    let mut t = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    t.write_all(
        format!(
            "POST /v2/img/app/blobs/uploads/ HTTP/1.1\r\nHost: t\r\n{dev}Content-Length: 5\r\n\r\nhello"
        )
        .as_bytes(),
    )
    .unwrap();
    let (head, body) = answer_on(&mut t).expect("an answer");
    assert!(head.starts_with("HTTP/1.1 429 "), "{head}");
    assert!(
        String::from_utf8_lossy(&body).contains("TOOMANYREQUESTS"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("\r\nconnection: close\r\n"),
        "{head}"
    );
    let (closed, more) = closed_after(&mut t);
    assert!(
        closed && more.is_empty(),
        "the connection stayed open: {:?}",
        String::from_utf8_lossy(&more)
    );
    // Over HTTP/2 (prior knowledge), a PUT to no repository, its body
    // still coming: its 404 comes before a drain's five seconds.
    let frame = |kind: u8, flags: u8, stream: u32, payload: &[u8]| {
        let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        f.extend([kind, flags]);
        f.extend(stream.to_be_bytes());
        f.extend(payload);
        f
    };
    let auth = dev
        .trim_end()
        .strip_prefix("Authorization: ")
        .unwrap()
        .to_string();
    // :method PUT, :scheme http, :path, :authority, authorization: each
    // a literal of a name in the static table, not indexed.
    let mut block = vec![0x02, 3];
    block.extend(b"PUT");
    block.push(0x86);
    block.extend([0x04, 14]);
    block.extend(b"/nowhere/b.bin");
    block.extend([0x01, 1, b't']);
    block.extend([0x0f, 23 - 15, auth.len() as u8]);
    block.extend(auth.as_bytes());
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend(frame(4, 0, 0, &[]));
    hello.extend(frame(1, 4, 1, &block));
    hello.extend(frame(0, 0, 1, b"hello"));
    let mut t = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let at = std::time::Instant::now();
    t.write_all(&hello).unwrap();
    let answer = loop {
        use std::io::Read;
        let mut head = [0u8; 9];
        t.read_exact(&mut head).expect("a frame");
        let mut payload = vec![0u8; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
        t.read_exact(&mut payload).expect("a frame's payload");
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        match (head[3], head[4] & 1) {
            (1, _) if stream == 1 => break payload,
            (4, 0) => t.write_all(&frame(4, 1, 0, &[])).unwrap(),
            (7, _) => panic!("GOAWAY: {payload:?}"),
            _ => {}
        }
    };
    let took = at.elapsed();
    // :status 404, from the static table.
    assert_eq!(answer.first(), Some(&0x8d), "{answer:?}");
    assert!(took < Duration::from_secs(5), "answered after {took:?}");
}

/// An upload the store cannot take is the server's fault: a 500 that
/// names no path of the store (the log has it), whoever takes the body
/// in: the tree's PUT, the API's upload, gems, helm, PyPI and the
/// registry, whole or in parts. Here a file is where the store starts
/// its files, then where an uploaded blob's directory goes.
#[test]
fn store_error_is_a_500_that_names_no_path() {
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    for (name, format) in [
        ("f", "files"),
        ("gm", "gems"),
        ("hc", "helm"),
        ("py", "pypi"),
        ("img", "oci"),
    ] {
        s.cli(&["repo", "create", name, "-f", format]).unwrap();
        s.cli(&["grant", "set", name, "user:dev", "write"]).unwrap();
    }
    let c = reqwest::blocking::Client::new();
    let r = c
        .put(s.url("/f/a.txt"))
        .basic_auth("dev", Some("dev-password"))
        .body("a")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let store = s.dir.path().join("data/storages/main/store");
    let data = s.dir.path().join("data").display().to_string();
    let names_none = |case: &str, st: u16, body: &str| {
        assert_eq!(st, 500, "{case}: {body}");
        assert!(
            !body.contains(&data) && !body.contains("tmp"),
            "{case}: {body}"
        );
    };
    let tmp = store.join("tmp");
    std::fs::remove_dir_all(&tmp).unwrap();
    std::fs::write(&tmp, "").unwrap();
    let send = |r: reqwest::blocking::RequestBuilder| {
        let r = r.basic_auth("dev", Some("dev-password")).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let hello = format!("sha256:{}", pkgpod_deb::hash::hash_bytes(b"hello").sha256);
    for (case, r) in [
        ("tree", c.put(s.url("/f/b.txt")).body("hello")),
        (
            "api",
            c.post(format!("{}/api/v1/repos/f/upload?filename=b.txt", s.api))
                .body("hello"),
        ),
        ("gems", c.post(s.url("/gm/api/v1/gems")).body("hello")),
        ("helm", c.post(s.url("/hc/api/charts")).body("hello")),
        (
            "registry",
            c.post(s.url(&format!("/v2/img/app/blobs/uploads/?digest={hello}")))
                .body("hello"),
        ),
    ] {
        let (st, body) = send(r);
        names_none(case, st, &body);
    }
    let file = s.dir.path().join("hello-1.0.0.tar.gz");
    std::fs::write(&file, "hello").unwrap();
    let (st, body) = twine_upload(&s.url("/py/"), Some(("dev", "dev-password")), &file);
    names_none("pypi", st, &body);
    // The registry's upload in parts: begun, then its blob's directory
    // cannot be made.
    std::fs::remove_file(&tmp).unwrap();
    std::fs::create_dir(&tmp).unwrap();
    let r = c
        .post(s.url("/v2/img/app/blobs/uploads/"))
        .basic_auth("dev", Some("dev-password"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let loc = r.headers()["location"].to_str().unwrap().to_string();
    let hex = pkgpod_deb::hash::hash_bytes(b"hello").sha256;
    std::fs::write(store.join(&hex[..2]), "").unwrap();
    let (st, body) = send(c.put(s.url(&format!("{loc}?digest={hello}"))).body("hello"));
    names_none("registry in parts", st, &body);
    assert!(body.contains("UNKNOWN"), "{body}");
}

/// A refused body sent slowly is read off for a few seconds at most:
/// then the refusal is answered, says the connection closes, and
/// closes it. An anonymous caller at a private repository cannot hold
/// a connection by announcing a body and sending it slowly, where it
/// got its 401 at once before bodies were read off. So for the server's
/// refusals, the registry's and the management listener's.
#[test]
fn drain_a_slow_refused_body_for_a_few_seconds_only() {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let s = Server::start();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    let api: u16 = s.api.rsplit(':').next().unwrap().parse().unwrap();
    let wrong = basic_field("someone", "not-the-password");
    for (case, port, request, fields) in [
        ("a tree PUT", s.serve_port, "PUT /f/b.bin", ""),
        (
            "a blob PATCH",
            s.serve_port,
            "PATCH /v2/img/app/blobs/uploads/nosuch",
            "",
        ),
        (
            "an API upload",
            api,
            "POST /api/v1/repos/f/upload?filename=b.bin",
            wrong.as_str(),
        ),
    ] {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        c.write_all(
            format!(
                "{request} HTTP/1.1\r\nHost: t\r\n{fields}Content-Length: {}\r\n\r\n",
                1 << 20
            )
            .as_bytes(),
        )
        .unwrap();
        // 4 KiB every 100 ms: the whole MiB would take 25 s.
        let stop = Arc::new(AtomicBool::new(false));
        let (mut w, stop2) = (c.try_clone().unwrap(), stop.clone());
        let writer = std::thread::spawn(move || {
            for _ in 0..256 {
                if stop2.load(Ordering::Relaxed) || w.write_all(&[b'x'; 4096]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let t = Instant::now();
        let answer = answer_on(&mut c);
        let took = t.elapsed();
        let (closed, more) = closed_after(&mut c);
        stop.store(true, Ordering::Relaxed);
        let _ = c.shutdown(std::net::Shutdown::Both);
        writer.join().unwrap();
        let (head, _) = answer.unwrap_or_else(|| panic!("{case}: no answer in {took:?}"));
        assert!(head.starts_with("HTTP/1.1 401 "), "{case}: {head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nconnection: close\r\n"),
            "{case}: answered after {took:?}: {head}"
        );
        assert!(took < Duration::from_secs(15), "{case}: {took:?}");
        assert!(
            closed && more.is_empty(),
            "{case}: the connection stayed open: {:?}",
            String::from_utf8_lossy(&more)
        );
    }
}

#[test]
fn upload_forms_bound_their_fields() {
    if !have("tar") {
        return;
    }
    let s = Server::start();
    for (name, format) in [
        ("ans", "galaxy"),
        ("py", "pypi"),
        ("sw", "swift"),
        ("f", "files"),
    ] {
        s.cli(&["repo", "create", name, "-f", format]).unwrap();
    }
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "ans,py,sw,f", "--write"])
        .unwrap()
        .trim()
        .to_string();
    // Collections packed by hand: MANIFEST.json at the top.
    let work = s.dir.path().join("forms");
    let collection = |ver: &str| {
        let d = work.join(ver);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("MANIFEST.json"),
            format!(
                r#"{{"collection_info": {{"namespace": "team", "name": "hello", "version": "{ver}"}}}}"#
            ),
        )
        .unwrap();
        let ok = Command::new("tar")
            .args(["czf", "a.tar.gz", "MANIFEST.json"])
            .current_dir(&d)
            .status()
            .unwrap();
        assert!(ok.success());
        std::fs::read(d.join("a.tar.gz")).unwrap()
    };
    use reqwest::blocking::multipart::{Form, Part};
    let c = reqwest::blocking::Client::new();
    let send = |r: reqwest::blocking::RequestBuilder, form: Form| {
        let r = r
            .basic_auth("token", Some(&tok))
            .multipart(form)
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let galaxy = |form: Form| send(c.post(s.url("/ans/api/v3/artifacts/collections/")), form);
    let one = collection("1.0.0");
    let file = |data: &[u8]| Part::bytes(data.to_vec()).file_name("a.tar.gz");
    // A sha256 longer than any is refused; a field of another name, of
    // any size, is passed over.
    let (st, out) = galaxy(
        Form::new()
            .text("sha256", "a".repeat(200))
            .part("file", file(&one)),
    );
    assert!(st == 400 && out.contains("larger than"), "{out}");
    let (st, out) = galaxy(
        Form::new()
            .part("junk", Part::bytes(vec![b'j'; 3 << 20]))
            .text("sha256", pkgpod_deb::hash::hash_bytes(&one).sha256)
            .part("file", file(&one)),
    );
    assert_eq!(st, 202, "{out}");
    // The file in base64, as ansible-galaxy may send it.
    let two = collection("1.0.1");
    let mut h = reqwest::header::HeaderMap::new();
    h.insert("content-transfer-encoding", "base64".parse().unwrap());
    {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&two);
        let (st, out) = galaxy(Form::new().part("file", file(b64.as_bytes()).headers(h)));
        assert_eq!(st, 202, "{out}");
    }
    let found = s.json(&["repo", "packages", "ans"]);
    assert_eq!(found.as_array().unwrap().len(), 2, "{found}");

    // Text fields of twine's, SwiftPM's and pkgpod's own upload forms are
    // read up to 64 KiB.
    let big = "x".repeat(70 << 10);
    let (st, out) = send(
        c.post(s.url("/py/")),
        Form::new().text(":action", big.clone()).part(
            "content",
            Part::bytes(b"x".to_vec()).file_name("a-1.0.tar.gz"),
        ),
    );
    assert!(st == 400 && out.contains("larger than"), "{out}");
    let (st, out) = send(
        c.put(s.url("/sw/team/Greeting/1.0.0")),
        Form::new()
            .text("metadata", format!(r#"{{"description": "{big}"}}"#))
            .part(
                "source-archive",
                Part::bytes(b"x".to_vec()).file_name("a.zip"),
            ),
    );
    assert!(st == 400 && out.contains("larger than"), "{out}");
    let (st, out) = send(
        c.post(format!("{}/api/v1/repos/f/upload", s.api)),
        Form::new()
            .text("path", big)
            .part("file", Part::bytes(b"x".to_vec()).file_name("a.txt")),
    );
    assert!(st == 400 && out.contains("larger than"), "{out}");
    // And so are they together, each under the bound.
    let half = "x".repeat(40 << 10);
    let (st, out) = send(
        c.post(format!("{}/api/v1/repos/f/upload", s.api)),
        Form::new()
            .text("note", half.clone())
            .text("note", half)
            .part("file", Part::bytes(b"x".to_vec()).file_name("a.txt")),
    );
    assert!(st == 400 && out.contains("together"), "{out}");
}

/// A galaxy artifact (sent as it is and in base64) and an ipk go to the
/// store as they come and are read from there: the server never holds
/// one whole, so its peak memory hardly grows with their size.
#[test]
fn uploads_are_not_held_in_memory() {
    use std::io::Read as _;
    let s = Server::start();
    let pid = s.child.id();
    let peak = || -> Option<u64> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let kib = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
        Some(
            kib.trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .ok()?
                << 10,
        )
    };
    if peak().is_none() {
        return;
    }
    for (name, format) in [("ans", "galaxy"), ("ipks", "ipk")] {
        s.cli(&["repo", "create", name, "-f", format]).unwrap();
    }
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "ans,ipks", "--write"])
        .unwrap()
        .trim()
        .to_string();
    const SIZE: u64 = 128 << 20;
    // None of them is a package: each is refused once it is read. The
    // allocator keeps what was freed, so they go from the one that
    // would take the least to the one that would take the most.
    let grew = |send: &dyn Fn() -> reqwest::blocking::RequestBuilder| -> u64 {
        // The peak from here on, where the kernel can start it again.
        let _ = std::fs::write(format!("/proc/{pid}/clear_refs"), "5");
        let before = peak().unwrap();
        let r = send().basic_auth("token", Some(&tok)).send().unwrap();
        let st = r.status().as_u16();
        let out = r.text().unwrap();
        assert!((400..500).contains(&st), "{st} {out}");
        peak().unwrap().saturating_sub(before)
    };
    use reqwest::blocking::multipart::{Form, Part};
    // Each takes seconds on a debug server, more when tests run beside
    // it: past the default 30 s.
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap();
    let galaxy = |part: Part| {
        c.post(s.url("/ans/api/v3/artifacts/collections/"))
            .multipart(Form::new().part("file", part.file_name("a.tar.gz")))
    };
    let ipk = grew(&|| {
        let gzip = std::io::Cursor::new([0x1f, 0x8b]).chain(std::io::repeat(0).take(SIZE));
        c.put(s.url("/ipks/upload?feed=main"))
            .body(reqwest::blocking::Body::new(gzip))
    });
    let raw = grew(&|| galaxy(Part::reader(std::io::repeat(0).take(SIZE))));
    let b64 = grew(&|| {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("content-transfer-encoding", "base64".parse().unwrap());
        galaxy(Part::reader(std::io::repeat(b'A').take(SIZE)).headers(h))
    });
    for (what, grew) in [("ipk", ipk), ("galaxy", raw), ("galaxy in base64", b64)] {
        assert!(
            grew < 48 << 20,
            "{what}: the server's peak memory grew by {} MiB",
            grew >> 20
        );
    }
}

#[test]
fn a_management_listener_that_cannot_start_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let serve = |extra: &str, listen: &str| {
        let cfg = dir.path().join("pkgpod.toml");
        std::fs::write(
            &cfg,
            format!(
                "data_dir = \"{}\"\nlisten = \"{listen}\"\nlog = \"warn\"\n{extra}",
                dir.path().join("data").display()
            ),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
            .args(["serve", "-c"])
            .arg(&cfg)
            .output()
            .unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    // Half a TLS setup is refused rather than served as plain HTTP.
    let cert = dir.path().join("cert.pem");
    std::fs::write(&cert, "").unwrap();
    let err = serve(
        &format!("tls_cert = \"{}\"\n", cert.display()),
        &format!("127.0.0.1:{}", free_port()),
    );
    assert!(err.contains("tls_cert and tls_key go together"), "{err}");
    // An address in use: where to change it, for this listener.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let err = serve("", &taken.local_addr().unwrap().to_string());
    assert!(
        err.contains("another program has that address")
            && err.contains("listen in the configuration file"),
        "{err}"
    );
}

/// A test's server waits for listeners of its own: a port another
/// program holds (a server of another test run, say) is not taken for
/// its serving listener, and the failure says why.
#[test]
fn a_test_server_does_not_take_another_programs_port_for_its_own() {
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = other.local_addr().unwrap().port();
    let Err(e) = std::panic::catch_unwind(|| drop(Server::start_serving_on(port))) else {
        panic!("started on port {port}, which another program holds");
    };
    let e = e.downcast_ref::<String>().map_or("", String::as_str);
    assert!(e.contains("another program has that address"), "{e}");
}
