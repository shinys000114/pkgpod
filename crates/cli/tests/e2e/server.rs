// SPDX-License-Identifier: AGPL-3.0-only

//! The server itself: its data directory, listeners, stopping, killed
//! and restarted, uploads and refused bodies drained.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::have;
use serde_json::json;

use crate::common::*;

/// Writes a configuration at `path`: its data in `data`, its management
/// listener on `listen`, then the lines of `rest`.
pub(crate) fn write_config(path: &Path, data: &Path, listen: &str, rest: &str) {
    let text = format!(
        "data_dir = \"{}\"\nlisten = \"{listen}\"\n{rest}",
        data.display()
    );
    std::fs::write(path, text).unwrap();
}

/// `pkgpod serve` of the configuration `cfg`, its log to `stderr`.
pub(crate) fn serve(cfg: &Path, stderr: Stdio) -> Child {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pkgpod"));
    c.args(["serve", "-c"]).arg(cfg).stdout(Stdio::null());
    c.stderr(stderr).spawn().unwrap()
}

/// `pkgpod admin <args>` of the configuration `cfg`: (ok, output).
pub(crate) fn admin_of(cfg: &Path, args: &[&str]) -> (bool, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pkgpod"));
    let o = c.arg("admin").arg("-c").arg(cfg).args(args).output();
    let o = o.unwrap();
    let (out, err) = (&o.stdout, &o.stderr);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(out),
        String::from_utf8_lossy(err)
    );
    (o.status.success(), text)
}

/// One server per data directory: a second one on the same data (on
/// another address) refuses to start, and leaves the first one's
/// running job alone.
#[test]
fn one_server_per_data_directory() {
    let s = Server::start();
    let up = slow_files(Duration::from_secs(60));
    s.add_repo(&format!("slow files mirror source={up}/"));
    s.pkgpod("sync slow");
    let cfg = s.dir.path().join("second.toml");
    let listen = format!("127.0.0.1:{}", free_port());
    write_config(
        &cfg,
        &s.dir.path().join("data"),
        &listen,
        "log = \"warn\"\n",
    );
    let mut second = serve(&cfg, Stdio::piped());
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
    let ok = !out.status.success() && err.contains("another pkgpod (pid ");
    assert!(ok, "{err}");
    let j = &s.json(&["job", "list", "slow"])[0];
    assert_eq!(j["state"], "running", "{j}");
}

/// What a server killed during an import or an upload left is removed
/// when it starts again, and when its repository is deleted. Imports
/// stage by their repository's id: a mirror's state, named after the
/// mirror, is never theirs, and they leave it alone.
#[test]
fn leftovers_of_a_killed_server_are_removed() {
    let mut s = Server::start();
    s.add_repo("k files");
    s.add_repo("h files");
    s.add_repo("h.import files mirror source=http://127.0.0.1:9/");
    let (k, h) = (repo_id(&s, "k"), repo_id(&s, "h"));
    let main = s.dir.path().join("data/storages/main");
    let state = main.join("state");
    let left = [
        state.join(format!(".{k}.import/pool/a.deb")),
        state.join(format!(".{k}.import-cache/hashes")),
        state.join("h.import/the-mirrors-own"),
        main.join("store/tmp/.tmpAbC123"),
    ];
    for f in &left {
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "x").unwrap();
    }
    s.restart();
    for d in [format!(".{k}.import"), format!(".{k}.import-cache")] {
        assert!(!state.join(&d).exists(), "{d}");
    }
    assert!(!left[3].exists());
    assert!(left[2].exists(), "a mirror's state is its own");
    // An import stages elsewhere (and clears what it staged).
    let _ = s.cli(&["import", "h", "http://127.0.0.1:9/", "--wait"]);
    assert_eq!(s.json(&["job", "list", "h"])[0]["state"], "failed");
    assert!(left[2].exists(), "an import leaves a mirror's state alone");
    assert!(!state.join(format!(".{h}.import")).exists());
    std::fs::create_dir_all(state.join(format!(".{k}.import"))).unwrap();
    s.pkgpod("repo delete k -y");
    assert!(!state.join(format!(".{k}.import")).exists());
}

/// Repository `name`'s id, as the database keeps it.
fn repo_id(s: &Server, name: &str) -> i64 {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    c.query_row("SELECT id FROM repos WHERE name = ?1", [name], |r| r.get(0))
        .unwrap()
}

/// A public mirror `big` with nowhere to sync from, whose tree has
/// big.bin: `size` bytes.
fn big_mirror(s: &Server, size: usize) {
    s.add_repo("big deb mirror source=http://127.0.0.1:9/ dists=x visibility=public");
    let tree = s.dir.path().join("data/storages/main/trees/big");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("big.bin"), vec![7u8; size]).unwrap();
}

#[test]
fn stopping_answers_the_requests_in_flight() {
    use std::io::{Read, Write};
    let mut s = Server::start();
    let size = 64usize << 20;
    big_mirror(&s, size);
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
    let head = String::from_utf8_lossy(&got[..head_end]);
    assert!(got.starts_with(b"HTTP/1.1 200"), "{head}");
    let mut idle = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();

    let t = Instant::now();
    let pid = s.child.id().to_string();
    Command::new("kill").arg(&pid).status().unwrap();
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
    big_mirror(&s, 32 << 20);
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
    let out = s.cmd().args(["upload", "nothing-here"]).arg(&f).output();
    let out = out.unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(out.status.code().is_some(), "killed: {}", out.status);
    assert!(err.starts_with("pkgpod: "), "{err}");
    let _ = s.child.kill();
}

/// The server's log is plain text where it is not a terminal, and has no
/// time of its own where the journal stamps each line (not where
/// JOURNAL_STREAM is only inherited, as in a shell a service started).
#[test]
fn server_log_off_a_terminal() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("pkgpod.toml");
    let listen = format!("127.0.0.1:{}", free_port());
    write_config(&cfg, &dir.path().join("data"), &listen, "log = \"info\"\n");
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
        let levels = ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"];
        assert!(levels.contains(&level), "{l}");
    }
}

#[test]
fn a_listener_moved_while_retrying_keeps_serving() {
    let s = Server::start();
    // An address in use: the listener retries it for a while.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    s.pkgpod(&format!("listener set default 127.0.0.1:{busy_port}"));
    std::thread::sleep(Duration::from_millis(300));
    // Not running until it listens.
    let ls = s.pkgpod("listener list");
    assert!(ls.contains("starting") && !ls.contains("running"), "{ls}");
    let v = s.json(&["listener", "list"]);
    let want = (&json!(false), &json!(true));
    assert_eq!((&v[0]["running"], &v[0]["starting"]), want, "{v}");
    // Moved meanwhile: the new address serves, and keeps serving after
    // the old attempt gives up.
    let port = free_port();
    s.pkgpod(&format!("listener set default 127.0.0.1:{port}"));
    std::thread::sleep(Duration::from_secs(6));
    let up = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
    assert!(up, "the moved listener stopped");
    let ls = s.pkgpod("listener list");
    assert!(ls.contains("running"), "{ls}");
    drop(busy);
}

#[test]
fn killed_and_restarted_the_data_holds() {
    let mut s = Server::start();
    s.add_repo("f files visibility=public keep_versions=3");
    s.add_repo("copy files");
    let tok = s.add_token("ci --repos f --write");
    // Something to import while the uploads go on.
    s.add_repo("up files visibility=public");
    let ut = s.add_token("up --repos up --write");
    let c = reqwest::blocking::Client::new();
    for i in 0..300 {
        let r = c
            .put(s.url(&format!("/up/s{i}.bin")))
            .basic_auth("token", Some(&ut));
        let r = r.body(vec![i as u8; 20_000]).send().unwrap();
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
        let pid = s.child.id().to_string();
        Command::new("kill").args(["-9", &pid]).status().unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for w in writers {
            w.join().unwrap();
        }
        s.restart();
        let (ok, out) = s.admin(&["check", "--deep"]);
        assert!(ok, "round {round}: {out}");
    }
    // It goes on working: uploads, a collection, reads.
    let r = c.put(s.url("/f/after.txt")).basic_auth("token", Some(&tok));
    assert_eq!(r.body("after").send().unwrap().status().as_u16(), 201);
    s.pkgpod("gc --grace-hours 0");
    s.restart();
    assert_eq!(get(&s.url("/f/after.txt"), None).1, "after");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok, "{out}");
    // The import killed midway is not left running.
    let jobs = s.json(&["job", "list", "copy"]);
    let ended = jobs
        .as_array()
        .unwrap()
        .iter()
        .all(|j| j["state"] != "running");
    assert!(ended, "{jobs}");
}

/// `Authorization: Basic` of `user` and `pw`, as a header line.
fn basic_field(user: &str, pw: &str) -> String {
    use base64::Engine as _;
    let b = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pw}"));
    format!("Authorization: Basic {b}\r\n")
}

/// The header lines of a request by `who`: no one (anon), a user by its
/// password `{who}-password`, dev with a wrong password, from another
/// site, with a JSON body, or with a NuGet key no one has.
fn fields_of(who: &str) -> String {
    let dev = basic_field("dev", "dev-password");
    match who {
        "anon" => String::new(),
        "wrong" => basic_field("dev", "not-the-password"),
        "elsewhere" => format!("{dev}Origin: http://elsewhere.example\r\n"),
        "json" => format!("{dev}Content-Type: application/json\r\n"),
        "badkey" => "X-NuGet-ApiKey: no-such-key\r\n".to_string(),
        user => basic_field(user, &format!("{user}-password")),
    }
}

/// Whether an answer's `head` says its connection closes.
fn says_close(head: &str) -> bool {
    head.to_ascii_lowercase()
        .contains("\r\nconnection: close\r\n")
}

/// A refused request, sent whole: (method, path, who, body, status).
type Refused<'a> = (&'a str, &'a str, &'a str, &'a [u8], u16);

/// Sends each of `rows` to `port` (see [`refused_then`]): it is refused
/// with its status, the connection kept, and then the connection
/// answers `next` as `answered` wants.
#[track_caller]
fn assert_drained(port: u16, rows: &[Refused], next: &str, answered: fn(&str, &[u8]) -> bool) {
    for (method, path, who, body, want) in rows {
        let case = format!("{method} {path} {who}");
        let (head, next) = refused_then(port, method, path, &fields_of(who), body, next);
        let head = head.unwrap_or_else(|| panic!("{case}: no answer"));
        let ok = head.starts_with(&format!("HTTP/1.1 {want} "));
        assert!(ok, "{case}: {head}");
        assert!(!says_close(&head), "{case}: {head}");
        let ok = next.as_ref().is_some_and(|(h, b)| answered(h, b));
        let next = next.map(|(h, _)| h);
        assert!(ok, "{case}: the connection's next request: {next:?}");
    }
}

/// An answer's head and body, if one came (see [`answer_on`]).
type Answer = Option<(String, Vec<u8>)>;

/// That a refused body's `answer` has the status `want` and says the
/// connection closes, which it did (`closed`, nothing `more` sent); the
/// answer's body.
#[track_caller]
fn assert_closed_after(
    case: &str,
    want: u16,
    answer: Answer,
    (closed, more): (bool, Vec<u8>),
) -> Vec<u8> {
    let (head, body) = answer.unwrap_or_else(|| panic!("{case}: no answer"));
    let ok = head.starts_with(&format!("HTTP/1.1 {want} "));
    assert!(ok, "{case}: {head}");
    assert!(says_close(&head), "{case}: {head}");
    let more = String::from_utf8_lossy(&more);
    let ok = closed && more.is_empty();
    assert!(ok, "{case}: the connection stayed open: {more:?}");
    body
}

/// Sends `head` on a new connection to `port`, then a body as `send`
/// writes it while the answer is read (with a read timeout of `wait`):
/// the answer, how long it took, and whether the connection was closed
/// after it, with what came after (see [`closed_after`]).
fn answer_while_sending(
    port: u16,
    wait: Duration,
    head: &str,
    send: impl FnOnce(std::net::TcpStream) + Send + 'static,
) -> (Answer, Duration, (bool, Vec<u8>)) {
    use std::io::Write;
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(wait)).unwrap();
    c.write_all(head.as_bytes()).unwrap();
    // The write ends when the server closes the connection under it.
    let w = c.try_clone().unwrap();
    let writer = std::thread::spawn(move || send(w));
    let t = Instant::now();
    let answer = answer_on(&mut c);
    let took = t.elapsed();
    let after = closed_after(&mut c);
    let _ = c.shutdown(std::net::Shutdown::Both);
    writer.join().unwrap();
    (answer, took, after)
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
    let s = Server::start();
    s.add_repo("f files");
    s.add_repo("gm gems");
    s.add_repo("nu nuget");
    s.add_repo("fp files proxy upstream=http://127.0.0.1:9/ visibility=public");
    s.add_user("dev", &[("f", "write")]);
    s.add_user("ro", &[("f", "read")]);
    s.add_user("nobody", &[]);
    let r = reqwest::blocking::Client::new().put(s.url("/f/a.txt"));
    let r = r.basic_auth("dev", Some("dev-password")).body("a").send();
    assert_eq!(r.unwrap().status().as_u16(), 201);
    s.pkgpod("label set f first");
    let mib = &vec![b'x'; 1 << 20][..];
    let next = format!(
        "GET /f/a.txt HTTP/1.1\r\nHost: t\r\n{}Connection: close\r\n\r\n",
        fields_of("dev")
    );
    let rows: &[Refused] = &[
        ("PUT", "/f/b.bin", "anon", mib, 401),
        ("PUT", "/f/b.bin", "nobody", mib, 404),
        ("PUT", "/f/b.bin", "ro", mib, 403),
        ("PUT", "/f/@first/b.bin", "dev", mib, 405),
        ("PUT", "/f/@nope/b.bin", "dev", mib, 404),
        ("POST", "/gm/api/v1/gems", "anon", mib, 401),
        ("PUT", "/nu/api/v2/package", "badkey", mib, 403),
        ("PUT", "/fp/b.bin", "dev", mib, 405),
        ("DELETE", "/f/a.txt", "dev", mib, 405),
        ("POST", "/f/b.bin", "dev", mib, 405),
        ("PUT", "/f/", "dev", mib, 400),
        ("PUT", "/f/b.bin", "wrong", mib, 401),
        ("PUT", "/f/b.bin", "elsewhere", mib, 403),
        ("PUT", "/f/%2e%2e/b.bin", "dev", mib, 400),
        ("PATCH", "/", "anon", mib, 405),
        ("POST", "/", "anon", mib, 405),
        ("POST", "/v2/x", "anon", mib, 405),
        ("PUT", "/nowhere/b.bin", "dev", mib, 404),
    ];
    assert_drained(s.serve_port, rows, &next, |h, b| {
        h.starts_with("HTTP/1.1 200 ") && b == b"a"
    });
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
    s.add_repo("f files");
    let piece = vec![b'x'; 1 << 20];
    let mut chunked = Vec::new();
    for _ in 0..32 {
        chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        chunked.extend_from_slice(&piece);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let len_32 = format!("Content-Length: {}\r\n", 32 << 20);
    let asked = format!("Content-Length: {}\r\nExpect: 100-continue\r\n", 1 << 20);
    let chunks = "Transfer-Encoding: chunked\r\n".to_string();
    for (case, fields, body) in [
        ("a body of 32 MiB", len_32.clone(), piece.repeat(32)),
        ("a body of 32 MiB in chunks", chunks, chunked),
        ("a body said to be of 32 MiB, not sent", len_32, vec![]),
        ("a body of 1 MiB sent when asked for", asked, vec![]),
    ] {
        let head = format!("PUT /f/b.bin HTTP/1.1\r\nHost: t\r\n{fields}\r\n");
        let wait = Duration::from_secs(20);
        let (answer, _, after) = answer_while_sending(s.serve_port, wait, &head, move |mut w| {
            let _ = w.write_all(&body);
        });
        assert_closed_after(case, 401, answer, after);
    }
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
    s.add_repo("img oci");
    s.add_user("dev", &[("img", "write")]);
    s.add_user("ro", &[("img", "read")]);
    s.add_user("nobody", &[]);
    let up = "/v2/img/app/blobs/uploads/nosuch";
    let up_digest = &format!("{up}?digest=sha256:{}", "0".repeat(64));
    let blob = &format!("/v2/img/app/blobs/sha256:{}", "0".repeat(64));
    let (mib, five) = (&vec![b'x'; 1 << 20][..], &vec![b'x'; 5 << 20][..]);
    let none = "/v2/none/app/blobs/uploads/x";
    let rows: &[Refused] = &[
        ("PATCH", up, "anon", mib, 401),
        ("PUT", up_digest, "anon", mib, 401),
        ("PATCH", up, "nobody", mib, 404),
        ("PATCH", up, "ro", mib, 403),
        ("PATCH", up, "dev", mib, 404),
        ("PUT", up_digest, "dev", mib, 404),
        ("PUT", up, "dev", mib, 400),
        ("PUT", "/v2/img/app/manifests/1.0", "anon", mib, 401),
        ("PUT", "/v2/img/App/manifests/1.0", "dev", mib, 400),
        ("DELETE", blob, "dev", mib, 405),
        ("POST", "/v2/img/app/tags/list", "dev", mib, 405),
        ("PATCH", none, "anon", mib, 401),
        ("PATCH", none, "dev", mib, 404),
        ("PUT", "/v2/img/app/manifests/1.0", "dev", five, 413),
    ];
    let next = format!(
        "GET /v2/ HTTP/1.1\r\nHost: t\r\n{}Connection: close\r\n\r\n",
        fields_of("dev")
    );
    assert_drained(s.serve_port, rows, &next, |h, b| {
        h.starts_with("HTTP/1.1 200 ") && b == b"{}"
    });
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
    s.add_repo("f files");
    s.add_user("dev", &[("f", "write")]);
    s.add_user("ro", &[("f", "read")]);
    s.add_user("nobody", &[]);
    let api: u16 = s.api.rsplit(':').next().unwrap().parse().unwrap();
    let up = "/api/v1/repos/f/upload?filename=b.bin";
    let (mib, three) = (&vec![b'x'; 1 << 20][..], &vec![b'x'; 3 << 20][..]);
    let rows: &[Refused] = &[
        ("POST", up, "wrong", mib, 401),
        ("POST", up, "anon", mib, 401),
        ("POST", up, "nobody", mib, 404),
        ("POST", up, "ro", mib, 403),
        ("POST", up, "elsewhere", mib, 403),
        ("POST", "/api/v1/repos/none/upload", "dev", mib, 404),
        ("PUT", up, "dev", mib, 405),
        ("POST", "/api/v1/nowhere", "dev", mib, 404),
        ("POST", "/api/v1/repos", "json", three, 413),
    ];
    let next = "GET /api/v1/status HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    assert_drained(api, rows, next, |h, _| h.starts_with("HTTP/1.1 200 "));
}

/// The registry's 429 (too many uploads under way) sheds load: what
/// the refused POST sent is not read off, and its HTTP/1.1 connection
/// closes after the answer, where a refusal of another kind keeps it.
/// Over HTTP/2 a refusal ends its own stream: it is answered at once,
/// not after the body still coming is read for its five seconds.
#[test]
fn drain_skip_a_429_and_http2_refusals() {
    use std::io::{Read, Write};
    let s = Server::start();
    s.add_repo("f files");
    s.add_repo("img oci");
    s.add_user("dev", &[("img", "write")]);
    let c = reqwest::blocking::Client::new();
    // Each repository holds 64 uploads under way at most.
    for _ in 0..64 {
        let r = c.post(s.url("/v2/img/app/blobs/uploads/"));
        let r = r.basic_auth("dev", Some("dev-password")).send().unwrap();
        assert_eq!(r.status().as_u16(), 202);
    }
    let dev = basic_field("dev", "dev-password");
    let mut t = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let post = "POST /v2/img/app/blobs/uploads/ HTTP/1.1\r\nHost: t\r\n";
    t.write_all(format!("{post}{dev}Content-Length: 5\r\n\r\nhello").as_bytes())
        .unwrap();
    let answer = answer_on(&mut t);
    let body = assert_closed_after("the 429", 429, answer, closed_after(&mut t));
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("TOOMANYREQUESTS"), "{body}");
    // Over HTTP/2 (prior knowledge), a PUT to no repository, its body
    // still coming: its 404 comes before a drain's five seconds.
    let frame = |kind: u8, flags: u8, stream: u32, payload: &[u8]| {
        let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        f.extend([kind, flags]);
        f.extend(stream.to_be_bytes());
        f.extend(payload);
        f
    };
    let auth = dev.trim_end().strip_prefix("Authorization: ").unwrap();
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
/// its files, then where an uploaded blob's directory goes (a blob of
/// its own: the helm repository's index, dated, is in a directory of
/// the store that changes with the second).
#[test]
fn store_error_is_a_500_that_names_no_path() {
    let s = Server::start();
    for spec in ["f files", "gm gems", "hc helm", "py pypi", "img oci"] {
        s.add_repo(spec);
    }
    let w = "write";
    let grants = [("f", w), ("gm", w), ("hc", w), ("py", w), ("img", w)];
    s.add_user("dev", &grants);
    let c = reqwest::blocking::Client::new();
    let send = |r: reqwest::blocking::RequestBuilder| {
        let r = r.basic_auth("dev", Some("dev-password")).send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    assert_eq!(send(c.put(s.url("/f/a.txt")).body("a")).0, 201);
    let store = s.dir.path().join("data/storages/main/store");
    let data = s.dir.path().join("data").display().to_string();
    let names_none = |case: &str, st: u16, body: &str| {
        assert_eq!(st, 500, "{case}: {body}");
        let ok = !body.contains(&data) && !body.contains("tmp");
        assert!(ok, "{case}: {body}");
    };
    let tmp = store.join("tmp");
    std::fs::remove_dir_all(&tmp).unwrap();
    std::fs::write(&tmp, "").unwrap();
    let hello = format!("sha256:{}", pkgpod_deb::hash::hash_bytes(b"hello").sha256);
    let api_upload = format!("{}/api/v1/repos/f/upload?filename=b.txt", s.api);
    let blob = s.url(&format!("/v2/img/app/blobs/uploads/?digest={hello}"));
    for (case, r) in [
        ("tree", c.put(s.url("/f/b.txt"))),
        ("api", c.post(api_upload)),
        ("gems", c.post(s.url("/gm/api/v1/gems"))),
        ("helm", c.post(s.url("/hc/api/charts"))),
        ("registry", c.post(blob)),
    ] {
        let (st, body) = send(r.body("hello"));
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
    let r = c.post(s.url("/v2/img/app/blobs/uploads/"));
    let r = r.basic_auth("dev", Some("dev-password")).send().unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let loc = r.headers()["location"].to_str().unwrap().to_string();
    let (blob, hex) = (0..)
        .map(|i| {
            let b = format!("hello {i}");
            let hex = pkgpod_deb::hash::hash_bytes(b.as_bytes()).sha256;
            (b, hex)
        })
        .find(|(_, hex)| !store.join(&hex[..2]).exists())
        .unwrap();
    std::fs::write(store.join(&hex[..2]), "").unwrap();
    let put = c.put(s.url(&format!("{loc}?digest=sha256:{hex}")));
    let (st, body) = send(put.body(blob));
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
    let s = Server::start();
    s.add_repo("f files");
    s.add_repo("img oci");
    let api: u16 = s.api.rsplit(':').next().unwrap().parse().unwrap();
    let wrong = basic_field("someone", "not-the-password");
    let (serving, blob) = (s.serve_port, "PATCH /v2/img/app/blobs/uploads/nosuch");
    let upload = "POST /api/v1/repos/f/upload?filename=b.bin";
    for (case, port, request, fields) in [
        ("a tree PUT", serving, "PUT /f/b.bin", ""),
        ("a blob PATCH", serving, blob, ""),
        ("an API upload", api, upload, wrong.as_str()),
    ] {
        let len = format!("Content-Length: {}\r\n", 1 << 20);
        let head = format!("{request} HTTP/1.1\r\nHost: t\r\n{fields}{len}\r\n");
        // 4 KiB every 100 ms: the whole MiB would take 25 s.
        let (answer, took, after) =
            answer_while_sending(port, Duration::from_secs(15), &head, |mut w| {
                for _ in 0..256 {
                    if w.write_all(&[b'x'; 4096]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
        let case = format!("{case}, answered after {took:?}");
        assert_closed_after(&case, 401, answer, after);
        assert!(took < Duration::from_secs(15), "{case}: {took:?}");
    }
}

#[test]
fn upload_forms_bound_their_fields() {
    use reqwest::blocking::multipart::{Form, Part};
    if !have("tar") {
        return;
    }
    let s = Server::start();
    for spec in ["ans galaxy", "py pypi", "sw swift", "f files"] {
        s.add_repo(spec);
    }
    let tok = s.add_token("ci --repos ans,py,sw,f --write");
    // Collections packed by hand: MANIFEST.json at the top.
    let work = s.dir.path().join("forms");
    let collection = |ver: &str| {
        let d = work.join(ver);
        std::fs::create_dir_all(&d).unwrap();
        let info = format!(r#"{{"namespace": "team", "name": "hello", "version": "{ver}"}}"#);
        let manifest = format!(r#"{{"collection_info": {info}}}"#);
        std::fs::write(d.join("MANIFEST.json"), manifest).unwrap();
        let mut tar = Command::new("tar");
        let tar = tar
            .args(["czf", "a.tar.gz", "MANIFEST.json"])
            .current_dir(&d);
        assert!(tar.status().unwrap().success());
        std::fs::read(d.join("a.tar.gz")).unwrap()
    };
    let c = reqwest::blocking::Client::new();
    let send = |r: reqwest::blocking::RequestBuilder, form: Form| {
        let r = r.basic_auth("token", Some(&tok)).multipart(form);
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let galaxy = |form: Form| send(c.post(s.url("/ans/api/v3/artifacts/collections/")), form);
    let one = collection("1.0.0");
    let file = |data: &[u8], name: &str| Part::bytes(data.to_vec()).file_name(name.to_string());
    // A sha256 longer than any is refused; a field of another name, of
    // any size, is passed over.
    let form = Form::new().text("sha256", "a".repeat(200));
    let (st, out) = galaxy(form.part("file", file(&one, "a.tar.gz")));
    assert!(st == 400 && out.contains("larger than"), "{out}");
    let sha = pkgpod_deb::hash::hash_bytes(&one).sha256;
    let form = Form::new().part("junk", Part::bytes(vec![b'j'; 3 << 20]));
    let (st, out) = galaxy(
        form.text("sha256", sha)
            .part("file", file(&one, "a.tar.gz")),
    );
    assert_eq!(st, 202, "{out}");
    // The file in base64, as ansible-galaxy may send it.
    let two = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(collection("1.0.1"))
    };
    let mut h = reqwest::header::HeaderMap::new();
    h.insert("content-transfer-encoding", "base64".parse().unwrap());
    let part = file(two.as_bytes(), "a.tar.gz").headers(h);
    let (st, out) = galaxy(Form::new().part("file", part));
    assert_eq!(st, 202, "{out}");
    let found = s.json(&["repo", "packages", "ans"]);
    assert_eq!(found.as_array().unwrap().len(), 2, "{found}");

    // Text fields of twine's, SwiftPM's and pkgpod's own upload forms are
    // read up to 64 KiB, and so are they together, each under the bound.
    let big = "x".repeat(70 << 10);
    let half = "x".repeat(40 << 10);
    let api = format!("{}/api/v1/repos/f/upload", s.api);
    for (case, r, form, says) in [
        (
            "twine's :action",
            c.post(s.url("/py/")),
            Form::new()
                .text(":action", big.clone())
                .part("content", file(b"x", "a-1.0.tar.gz")),
            "larger than",
        ),
        (
            "SwiftPM's metadata",
            c.put(s.url("/sw/team/Greeting/1.0.0")),
            Form::new()
                .text("metadata", format!(r#"{{"description": "{big}"}}"#))
                .part("source-archive", file(b"x", "a.zip")),
            "larger than",
        ),
        (
            "pkgpod's path",
            c.post(&api),
            Form::new()
                .text("path", big.clone())
                .part("file", file(b"x", "a.txt")),
            "larger than",
        ),
        (
            "two notes",
            c.post(&api),
            Form::new()
                .text("note", half.clone())
                .text("note", half.clone())
                .part("file", file(b"x", "a.txt")),
            "together",
        ),
    ] {
        let (st, out) = send(r, form);
        assert!(st == 400 && out.contains(says), "{case}: {st} {out}");
    }
}

/// A galaxy artifact (sent as it is and in base64) and an ipk go to the
/// store as they come and are read from there: the server never holds
/// one whole, so its peak memory hardly grows with their size.
#[test]
fn uploads_are_not_held_in_memory() {
    use std::io::Read as _;

    use reqwest::blocking::multipart::{Form, Part};
    let s = Server::start();
    let pid = s.child.id();
    let peak = || -> Option<u64> {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let kib = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
        let kib = kib.trim().trim_end_matches("kB").trim();
        Some(kib.parse::<u64>().ok()? << 10)
    };
    if peak().is_none() {
        return;
    }
    s.add_repo("ans galaxy");
    s.add_repo("ipks ipk");
    let tok = s.add_token("ci --repos ans,ipks --write");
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
    // Each takes seconds on a debug server, more when tests run beside
    // it: past the default 30 s.
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap();
    let galaxy = |part: Part| {
        let form = Form::new().part("file", part.file_name("a.tar.gz"));
        c.post(s.url("/ans/api/v3/artifacts/collections/"))
            .multipart(form)
    };
    let ipk = grew(&|| {
        let gzip = std::io::Cursor::new([0x1f, 0x8b]).chain(std::io::repeat(0).take(SIZE));
        let body = reqwest::blocking::Body::new(gzip);
        c.put(s.url("/ipks/upload?feed=main")).body(body)
    });
    let raw = grew(&|| galaxy(Part::reader(std::io::repeat(0).take(SIZE))));
    let b64 = grew(&|| {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("content-transfer-encoding", "base64".parse().unwrap());
        galaxy(Part::reader(std::io::repeat(b'A').take(SIZE)).headers(h))
    });
    for (what, grew) in [("ipk", ipk), ("galaxy", raw), ("galaxy in base64", b64)] {
        let mib = grew >> 20;
        let ok = grew < 48 << 20;
        assert!(ok, "{what}: the server's peak memory grew by {mib} MiB");
    }
}

#[test]
fn a_management_listener_that_cannot_start_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let serve = |listen: &str, rest: &str| {
        let cfg = dir.path().join("pkgpod.toml");
        let rest = format!("log = \"warn\"\n{rest}");
        write_config(&cfg, &dir.path().join("data"), listen, &rest);
        let mut c = Command::new(env!("CARGO_BIN_EXE_pkgpod"));
        let out = c.args(["serve", "-c"]).arg(&cfg).output().unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    // Half a TLS setup is refused rather than served as plain HTTP.
    let cert = dir.path().join("cert.pem");
    std::fs::write(&cert, "").unwrap();
    let listen = format!("127.0.0.1:{}", free_port());
    let err = serve(&listen, &format!("tls_cert = \"{}\"\n", cert.display()));
    assert!(err.contains("tls_cert and tls_key go together"), "{err}");
    // An address in use: where to change it, for this listener.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let err = serve(&taken.local_addr().unwrap().to_string(), "");
    let says = err.contains("another program has that address")
        && err.contains("listen in the configuration file");
    assert!(says, "{err}");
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

/// `pkgpod settings` has a flag and a line for each setting the API
/// sets, from the server's list of them: a new server's, then each set
/// to a value not its default, shown so by the CLI and the API; and
/// `admin export` then `admin import` into another data directory
/// carries every setting a dump carries as it was (audit_days too).
#[test]
fn settings_the_cli_sets_each_and_a_dump_carries_it() {
    use pkgpod_server::ops::settings::{LIST, api};
    let s = Server::start();
    let out = s.pkgpod("settings show");
    // The disk thresholds as a test server has them: off.
    for line in [
        "audit_days = 0",
        "disk_warn_percent = 0",
        "disk_refuse_percent = 0",
        "max_requests = 256",
        "scrub_days = 30",
    ] {
        assert!(out.contains(&format!("{line}\n")), "{out}");
    }
    // (name, as given, as shown)
    let set = [
        ("downloads_days", "400", "400"),
        ("syncs_per_storage", "3", "3"),
        ("jobs_days", "30", "30"),
        ("audit_days", "400", "400"),
        ("schedules_paused", "true", "true"),
        (
            "console_url",
            "https://pkg.example.org/",
            "https://pkg.example.org",
        ),
        ("public_pages", "Console", "console"),
        ("ci_action", "acme/pkgpod@v1", "acme/pkgpod@v1"),
        (
            "upstream_allow",
            "10.20.0.0/16, Mirror.LAN.",
            "mirror.lan, 10.20.0.0/16",
        ),
        (
            "egress_proxy",
            "HTTP://Proxy.Example.org:3128",
            "http://proxy.example.org:3128/",
        ),
        ("trusted_proxies", "192.0.2.7", "192.0.2.7"),
        // Off, but set: the admin this test acts as needs no second
        // step.
        ("two_factor", "Off", "off"),
        ("disk_warn_percent", "0", "0"),
        ("disk_refuse_percent", "0", "0"),
        ("max_requests", "1000", "1000"),
        ("scrub_days", "7", "7"),
        ("backup_dir", "/srv/backups/", "/srv/backups"),
        (
            "storage_cache",
            "main=/srv/cache//acme/:5",
            "main=/srv/cache/acme:5",
        ),
        // Lane c (P10b).
        ("device_login", "true", "true"),
        ("token_idle_days", "400", "400"),
        // Lane d (P10b).
        ("quota_default_mib", "5", "5"),
        // Lane k (P12a).
        ("brand_name", " Packages here ", "Packages here"),
        ("brand_accent", "Teal", "teal"),
    ];
    let names: Vec<&str> = set.iter().map(|x| x.0).collect();
    assert_eq!(names, api().map(|s| s.name).collect::<Vec<_>>());
    let help = s.pkgpod("settings set --help");
    let mut args = vec!["settings".to_string(), "set".to_string()];
    for (name, given, _) in set {
        let flag = format!("--{}", name.replace('_', "-"));
        assert!(help.contains(&format!("{flag} <")), "{flag}: {help}");
        args.extend([flag, given.to_string()]);
    }
    // Lane d (P10b): fewer days kept (jobs_days, audit_days) without
    // asking.
    args.push("-y".to_string());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = s.cli(&args).unwrap();
    let want: String = set
        .iter()
        .map(|(name, _, shown)| format!("{name} = {shown}\n"))
        .collect();
    assert_eq!(out, want);
    let v = s.json(&["settings", "show"]);
    assert_eq!(v.as_object().unwrap().len(), set.len(), "{v}");
    let shown = (
        &v["audit_days"],
        &v["upstream_allow"],
        &v["schedules_paused"],
    );
    let want = (
        &json!(400),
        &json!(["mirror.lan", "10.20.0.0/16"]),
        &json!(true),
    );
    assert_eq!(shown, want);

    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    let cfg = s.dir.path().join("other.toml");
    let other = s.dir.path().join("other");
    write_config(&cfg, &other, &format!("127.0.0.1:{}", free_port()), "");
    let o = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .args(["admin", "-c"])
        .arg(&cfg)
        .arg("import")
        .arg(&dump)
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success() && !said.contains("warning"), "{said}");
    let rows = |db: &Path| -> Vec<(String, String)> {
        let c = rusqlite::Connection::open(db).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        let mut st = c
            .prepare("SELECT name, value FROM settings ORDER BY name")
            .unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let old = rows(&s.dir.path().join("data/pkgpod.db"));
    for (name, _, _) in set {
        assert!(old.iter().any(|(n, _)| n == name), "{name}: {old:?}");
    }
    let carried: Vec<(String, String)> = old
        .into_iter()
        .filter(|(n, _)| LIST.iter().any(|s| s.name == n && s.dump))
        .collect();
    assert_eq!(rows(&other.join("pkgpod.db")), carried);
}

/// The server's own markers are kept apart from the settings: each
/// survives a restart (its value not made again), none is shown by the
/// settings API or written in a dump, and none is a setting to set.
#[test]
fn state_markers_are_kept_apart_from_the_settings() {
    let mut s = Server::start();
    let pw = admin_password(&s);
    let hint = |s: &Server| {
        let page = reqwest::blocking::get(format!("{}/login", s.api)).unwrap();
        page.text().unwrap().contains("first-login")
    };
    assert!(hint(&s));
    console_login(&s, "admin", &pw);
    assert!(!hint(&s));
    let markers = [
        "console_logged_in",
        "downloads_since",
        "listeners_initialized",
        "webhooks.cursor",
    ];
    let rows = |s: &Server, table: &str| -> Vec<(String, String)> {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        let q = format!(
            "SELECT name, value FROM {table} WHERE name IN ({}) ORDER BY name",
            markers.map(|m| format!("'{m}'")).join(", ")
        );
        let mut st = c.prepare(&q).unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    // Counting and the webhooks' watch begin as the server starts.
    let t = Instant::now();
    while rows(&s, "state").len() < markers.len() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "{:?}",
            rows(&s, "state")
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(rows(&s, "settings"), []);
    // Values the server would not make again.
    sql(
        &s,
        "UPDATE state SET value = '2' WHERE name IN ('console_logged_in', 'listeners_initialized');
         UPDATE state SET value = '19000' WHERE name = 'downloads_since';
         UPDATE state SET value = '{\"version\":1000,\"label\":1000,\"job_time\":4102444800,\"job_ids\":[]}'
           WHERE name = 'webhooks.cursor';",
    );
    let kept = rows(&s, "state");
    s.restart();
    // A round of the webhooks' watch and of the counts' writer.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(rows(&s, "state"), kept);
    assert_eq!(rows(&s, "settings"), []);
    assert!(!hint(&s));

    let (c, url) = (
        reqwest::blocking::Client::new(),
        format!("{}/api/v1/settings", s.api),
    );
    let call = |m: reqwest::Method, body: Option<serde_json::Value>| {
        let r = c.request(m, &url).basic_auth("admin", Some(&pw));
        let r = match body {
            Some(b) => r.json(&b),
            None => r,
        };
        let r = r.send().unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, body) = call(reqwest::Method::GET, None);
    assert_eq!(st, 200, "{body}");
    let shown: serde_json::Value = serde_json::from_str(&body).unwrap();
    for m in markers {
        assert!(shown.get(m).is_none(), "{m}: {shown}");
        let (st, body) = call(reqwest::Method::PATCH, Some(json!({m: "1"})));
        assert!((400..500).contains(&st), "{m}: {st} {body}");
        assert!(
            body.contains(&format!("unknown field `{m}`")),
            "{m}: {body}"
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (&v["code"], &v["field"]),
            (&json!("unknown_field"), &json!(m))
        );
    }
    assert_eq!(rows(&s, "state"), kept);
    assert_eq!(rows(&s, "settings"), []);

    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", "--downloads", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    for m in markers {
        assert_eq!(
            files_holding(&dump, m),
            Vec::<std::path::PathBuf>::new(),
            "{m}"
        );
    }
}

/// Storage `name` as `storage list` has it.
fn storage_of(s: &Server, name: &str) -> serde_json::Value {
    let all = s.json(&["storage", "list"]);
    let found = all.as_array().unwrap().iter().find(|x| x["name"] == name);
    found
        .cloned()
        .unwrap_or_else(|| panic!("no storage {name}: {all}"))
}

/// A storage's directory holds its mark, with its id: a new data
/// directory's main, and a storage set on an empty directory. One that
/// holds other files and no mark of the storage's is refused, and so
/// is an empty one for a storage that holds repositories (a disk not
/// mounted) unless it is to start empty.
#[test]
fn storage_f27_set_marks_an_empty_directory_and_refuses_files() {
    let s = Server::start();
    let mark = |dir: &Path| std::fs::read_to_string(dir.join(".pkgpod-storage")).unwrap();
    let main = storage_of(&s, "main");
    let id = main["id"].as_str().unwrap();
    assert_eq!(id.len(), 32, "{main}");
    assert!(mark(&s.dir.path().join("data/storages/main")).contains(&format!("\nid {id}\n")));
    let hdd = s.dir.path().join("hdd");
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    let st = storage_of(&s, "hdd");
    assert_eq!(st["offline"], json!(null), "{st}");
    let id = st["id"].as_str().unwrap();
    assert!(mark(&hdd).contains(&format!("\nid {id}\n")));
    let other = s.dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("hello.txt"), "hello").unwrap();
    for name in ["acme", "hdd"] {
        let e = s
            .try_pkgpod(&format!("storage set {name} {}", other.display()))
            .unwrap_err();
        assert!(e.contains("holds files and no mark of storage"), "{e}");
    }
    assert_eq!(storage_of(&s, "hdd")["path"], hdd.display().to_string());
    // Its files moved there with its mark: taken.
    std::fs::copy(hdd.join(".pkgpod-storage"), other.join(".pkgpod-storage")).unwrap();
    s.pkgpod(&format!("storage set hdd {}", other.display()));
    assert_eq!(storage_of(&s, "hdd")["path"], other.display().to_string());
    // Holding a repository: neither made nor marked, unless told.
    s.pkgpod("repo create f --format files --storage hdd");
    let empty = s.dir.path().join("empty");
    let set = format!("storage set hdd {}", empty.display());
    let e = s.try_pkgpod(&set).unwrap_err();
    assert!(e.contains("not mounted?") && e.contains("--empty"), "{e}");
    assert!(!empty.exists());
    assert_eq!(storage_of(&s, "hdd")["path"], other.display().to_string());
    s.pkgpod(&format!("{set} --empty"));
    assert_eq!(storage_of(&s, "hdd")["path"], empty.display().to_string());
    assert!(mark(&empty).contains(&format!("\nid {id}\n")));
}

/// The server started while a storage's disk is not mounted (its mount
/// point empty): the storage is offline, its repositories answer 503 in
/// fixed words and take no write, and a group listing one answers so
/// too; the status, /metrics, the storage list and the log say so. The
/// other storages serve. Mounted again, the next start serves it.
#[test]
fn storage_f27_a_storage_not_mounted_is_offline_alone() {
    let mut s = Server::start();
    let hdd = s.dir.path().join("hdd");
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    s.pkgpod("repo create f --format files --storage hdd -s visibility=public");
    s.add_repo("acme files visibility=public");
    s.add_repo("all files group members=f,acme visibility=public");
    s.add_repo("rest files group members=acme visibility=public");
    upload_text(&s, "f", "hello.txt", "hello\n");
    upload_text(&s, "acme", "acme.txt", "acme\n");
    let code = |s: &Server, p: &str| get(&s.url(p), None).0;
    assert_eq!(code(&s, "/f/hello.txt"), 200);

    // Not mounted: the mount point is there, empty.
    let away = s.dir.path().join("hdd.away");
    std::fs::rename(&hdd, &away).unwrap();
    std::fs::create_dir(&hdd).unwrap();
    s.restart();
    let (st, body) = get(&s.url("/f/hello.txt"), None);
    assert_eq!(
        (st, body.as_str()),
        (
            503,
            "the repository's storage is offline: try again later\n"
        )
    );
    assert_eq!(get(&s.url("/all/acme.txt"), None).0, 503);
    assert_eq!(code(&s, "/acme/acme.txt"), 200);
    assert_eq!(code(&s, "/rest/acme.txt"), 200);
    let e = s.cli(&["upload", "f", "/dev/null", "-s", "path=more.txt"]);
    let e = e.unwrap_err();
    assert!(e.contains("the repository's storage is offline"), "{e}");
    assert!(
        std::fs::read_dir(&hdd).unwrap().next().is_none(),
        "written to"
    );
    let st = s.json(&["status", "f"]);
    assert_eq!(
        (&st["offline"], &st["ok"]),
        (&json!(true), &json!(false)),
        "{st}"
    );
    assert_eq!(s.json(&["status", "acme"])["offline"], false);
    let why = storage_of(&s, "hdd")["offline"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(why.contains("not mounted?"), "{why}");
    assert_eq!(storage_of(&s, "main")["offline"], json!(null));
    let tok = admin_token_of(&s, "admin", &admin_password(&s));
    let metrics = reqwest::blocking::Client::new()
        .get(format!("{}/metrics", s.api))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .text()
        .unwrap();
    for line in [
        "pkgpod_repository_offline{repo=\"f\"} 1",
        "pkgpod_repository_offline{repo=\"all\"} 1",
        "pkgpod_repository_offline{repo=\"acme\"} 0",
        "pkgpod_storage_offline{storage=\"hdd\"} 1",
        "pkgpod_storage_offline{storage=\"main\"} 0",
    ] {
        assert!(metrics.lines().any(|l| l == line), "{line}:\n{metrics}");
    }
    let log = s
        .cli(&["job", "log", "--level", "error", "--grep", "is offline"])
        .unwrap();
    assert!(log.contains("storage hdd"), "{log}");
    // Garbage collection leaves it alone, and the empty mount point is
    // not adopted.
    s.pkgpod("gc");
    let e = s.try_pkgpod("storage adopt hdd").unwrap_err();
    assert!(e.contains("mount its disk"), "{e}");
    assert!(std::fs::read_dir(&hdd).unwrap().next().is_none());
    // A group is changed (its own storage is online): without the
    // member, it serves.
    s.pkgpod("repo set all members=acme");
    assert_eq!(code(&s, "/all/acme.txt"), 200);

    // Mounted again.
    std::fs::remove_dir(&hdd).unwrap();
    std::fs::rename(&away, &hdd).unwrap();
    s.restart();
    assert_eq!(code(&s, "/f/hello.txt"), 200);
    s.pkgpod("repo set all members=f,acme");
    assert_eq!(code(&s, "/all/hello.txt"), 200);
    assert_eq!(storage_of(&s, "hdd")["offline"], json!(null));
}

/// A test server's disk thresholds are off: each online storage is
/// listed with its filesystem's use, room and state, ok. A threshold
/// set takes at once (warn and refuse from 1%; at 100% only a full
/// disk is past it), a storage set is read at once, one offline is not
/// read, and the console has one figure per filesystem.
#[test]
fn disk_readings_are_listed_with_each_storage() {
    let mut s = Server::start();
    let v = s.json(&["settings", "show"]);
    let off = (&v["disk_warn_percent"], &v["disk_refuse_percent"]);
    assert_eq!(off, (&json!(0), &json!(0)), "{v}");
    let main = storage_of(&s, "main");
    assert!(main["used"].as_u64().is_some_and(|u| u <= 100), "{main}");
    assert!(main["free"].as_u64().is_some(), "{main}");
    assert_eq!(main["state"], "ok", "{main}");
    // (used, state) of main as the thresholds just set read it.
    let set = |warn: u64, refuse: u64| {
        s.pkgpod(&format!(
            "settings set --disk-warn-percent {warn} --disk-refuse-percent {refuse}"
        ));
        let m = storage_of(&s, "main");
        let used = m["used"].as_u64().unwrap();
        (used, m["state"].as_str().unwrap().to_string())
    };
    let (used, state) = set(1, 0);
    assert_eq!(state, if used >= 1 { "warn" } else { "ok" });
    let (used, state) = set(1, 1);
    assert_eq!(state, if used >= 1 { "refuse" } else { "ok" });
    let (used, state) = set(100, 100);
    assert_eq!(state, if used >= 100 { "refuse" } else { "ok" });

    let hdd = s.dir.path().join("hdd");
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    let h = storage_of(&s, "hdd");
    assert!(h["used"].as_u64().is_some() && h["state"] == "ok", "{h}");
    let con = ConsoleUser::login(&s, "admin", &admin_password(&s));
    let page = con.page("/admin/server");
    let one = "Free in storages hdd, main and the data directory";
    assert!(page.contains(one), "{page}");

    // Not mounted: offline, not read.
    let away = s.dir.path().join("hdd.away");
    std::fs::rename(&hdd, &away).unwrap();
    std::fs::create_dir(&hdd).unwrap();
    s.restart();
    let h = storage_of(&s, "hdd");
    let none = (&h["used"], &h["free"], &h["state"]);
    assert_eq!(none, (&json!(null), &json!(null), &json!(null)), "{h}");
    assert_eq!(storage_of(&s, "main")["state"], "ok");
    // A new session: the old one's connection went with the server.
    let con = ConsoleUser::login(&s, "admin", &admin_password(&s));
    let page = con.page("/admin/server");
    let alone = "Free in storage main and the data directory";
    assert!(page.contains(alone), "{page}");
}

/// B15: every audit row is chained to the one before by its hash.
/// `admin check`, and the daily run (its log, `/metrics` for server
/// admins), find a row changed by hand and name it; a broken chain is
/// not pruned. The export carries each row's kind, repository and hash.
#[test]
fn audit_chain_check_names_a_changed_row() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_user("dev", &[("hello", "write")]);
    upload_text(&s, "hello", "hello.txt", "hello");
    let (ok, out) = s.admin(&["check"]);
    assert!(
        ok && out.contains(" audit rows") && out.ends_with("ok\n"),
        "{out}"
    );
    let db = || {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        c
    };
    let (id, detail): (i64, String) = db()
        .query_row(
            "SELECT id, detail FROM audit WHERE action = 'upload' AND target = 'hello'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let set = |d: &str| {
        let q = "UPDATE audit SET detail = ?1 WHERE id = ?2";
        db().execute(q, rusqlite::params![d, id]).unwrap();
    };
    set("acme-1.0.0.txt");
    let (ok, out) = s.admin(&["check"]);
    let said = format!("problem: audit row {id}: its hash does not follow");
    assert!(!ok && out.contains(&said), "{out}");
    // Rows written meanwhile go on from it.
    s.add_user("ops", &[]);
    let out = s.pkgpod("settings set --audit-days 1 -y");
    assert!(out.contains("audit_days = 1"), "{out}");
    let rows = || -> i64 {
        db().query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0))
            .unwrap()
    };
    let n = rows();
    let out = s.pkgpod("cleanup");
    let said = format!("(audit log): failed audit row {id}: its hash");
    assert!(
        out.contains(&said) && out.contains("no row pruned"),
        "{out}"
    );
    let pw = admin_password(&s);
    let metrics = |auth| get(&format!("{}/metrics", s.api), auth).1;
    let m = metrics(Some(("admin", pw.as_str())));
    assert!(m.contains("\npkgpod_audit_chain_broken 1\n"), "{m}");
    assert!(!metrics(None).contains("pkgpod_audit_chain"));
    assert!(rows() >= n, "none pruned");

    set(&detail);
    let (ok, out) = s.admin(&["check"]);
    assert!(ok, "{out}");
    let out = s.pkgpod("cleanup");
    assert!(out.contains("(audit log): nothing "), "{out}");
    let m = metrics(Some(("admin", pw.as_str())));
    assert!(m.contains("\npkgpod_audit_chain_broken 0\n"), "{m}");

    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", "--audit", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    let text = std::fs::read_to_string(dump.join("audit.jsonl")).unwrap();
    let rows: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let up = rows.iter().find(|r| r["id"] == id).unwrap();
    assert_eq!(
        (&up["kind"], &up["detail"]),
        (&json!("repo"), &json!(detail))
    );
    assert!(up["repo"].is_i64(), "{up}");
    let hashed = |r: &serde_json::Value| r["hash"].as_str().is_some_and(|h| h.len() == 64);
    assert!(rows.iter().all(hashed), "{text}");
}

/// The server's RSA key (apk) and usign key (ipk) that it cannot read
/// (a directory where their files go): an upload or a new repository
/// that needs one is answered 500 in fixed words, which name nothing of
/// the data directory, never a 400 that names it.
#[test]
fn tokens_unread_server_keys_answer_500_in_fixed_words() {
    let mut s = Server::start();
    s.add_repo("alp apk");
    s.add_repo("ipks ipk");
    let data = s.dir.path().join("data");
    for f in ["server.rsa", "server.usign"] {
        let f = data.join("rsa").join(f);
        std::fs::remove_file(&f).unwrap();
        std::fs::create_dir_all(&f).unwrap();
    }
    s.restart();
    let apk = pkgpod_apk::testutil::make_apk("hello", "1.0-r0", "x86_64", ("usr/bin/hello", b"hi"));
    let control = "Package: hello\nVersion: 1.0.0-1\nArchitecture: all\nDescription: hello\n";
    let ipk = pkgpod_ipk::make_ipk(control, &[("./usr/share/hello/msg", b"hello")]);
    let at = data.display().to_string();
    for (file, body, repo, flags) in [
        ("hello-1.0-r0.apk", apk, "alp", ""),
        ("hello_1.0.0-1_all.ipk", ipk, "ipks", "-s feed=main"),
    ] {
        let path = s.dir.path().join(file);
        std::fs::write(&path, body).unwrap();
        let e = s
            .try_pkgpod(&format!("upload {repo} {} {flags}", path.display()))
            .map(|_| String::new())
            .unwrap_err();
        assert!(e.contains("internal error"), "{file}: {e}");
        assert!(!e.contains(&at) && !e.contains("rsa/"), "{file}: {e}");
    }
    for format in ["apk", "ipk"] {
        let e = s
            .try_pkgpod(&format!("repo create new-{format} --format {format}"))
            .map(|_| String::new())
            .unwrap_err();
        assert!(e.contains("internal error"), "{format}: {e}");
        assert!(!e.contains(&at) && !e.contains("rsa/"), "{format}: {e}");
    }
}

/// Rows removed from the end of the audit log leave its chain whole:
/// once a daily run has checked them, `admin check` finds them gone.
#[test]
fn tokens_audit_rows_removed_from_the_end_are_found() {
    let s = Server::start();
    s.add_repo("hello files");
    upload_text(&s, "hello", "hello.txt", "hello");
    s.pkgpod("cleanup");
    let (ok, out) = s.admin(&["check"]);
    assert!(ok, "{out}");
    sql(
        &s,
        "DELETE FROM audit WHERE id >= (SELECT CAST(substr(value, 1, instr(value, ' ') - 1)
                                        AS INTEGER) FROM state WHERE name = 'audit_seen')",
    );
    let (ok, out) = s.admin(&["check"]);
    assert!(
        !ok && out.contains("problem: audit row ") && out.contains("is gone"),
        "{out}"
    );
}
