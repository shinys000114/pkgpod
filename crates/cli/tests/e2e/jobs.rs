// SPDX-License-Identifier: AGPL-3.0-only

//! Jobs: mirrors, syncs, imports and exports, cleanup, backups and job
//! logs.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::{build_deb, have};
use serde_json::{Value, json};

use crate::common::*;

/// A repository's package count in its status.
fn st_packages(s: &Server, repo: &str) -> i64 {
    s.json(&["status", repo])["packages"].as_i64().unwrap_or(-1)
}

/// Moves a package version's catalog rows `days` back, as if it came
/// in then.
fn age_rows(s: &Server, repo: &str, name: &str, version: &str, days: i64) {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let n = c
        .execute(
            "UPDATE catalog SET added = added - ?4 * 86400
             WHERE repo = (SELECT id FROM repos WHERE name = ?1) AND name = ?2 AND version = ?3",
            rusqlite::params![repo, name, version, days],
        )
        .unwrap();
    assert!(n > 0, "no {name} {version} in {repo}");
}

/// Cleanup rules on a Debian repository, checked with apt: per dist,
/// the newest always kept, pre-releases and unused versions by age.
#[test]
fn cleanup_rules_with_apt() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    s.cli(&["repo", "create", "ppa", "-s", "visibility=public"])
        .unwrap();
    for d in ["noble", "jammy"] {
        s.cli(&[
            "op",
            "ppa",
            "dist-set",
            &format!("name={d}"),
            "components=main",
            "-y",
        ])
        .unwrap();
    }
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let up = |v: &str, dist: &str| {
        let f = build_deb(&debs, "hello", v, "all", "xz", "");
        s.cli(&[
            "upload",
            "ppa",
            f.to_str().unwrap(),
            "-s",
            &format!("dists={dist}"),
        ])
        .unwrap();
    };
    for v in ["1.0", "1.1", "2.0~rc1", "2.0"] {
        up(v, "noble");
    }
    up("0.9", "jammy");
    let packages = |d: &str| {
        let (st, body) = get(
            &s.url(&format!("/ppa/dists/{d}/main/binary-all/Packages")),
            None,
        );
        assert_eq!(st, 200);
        let mut v: Vec<String> = body
            .lines()
            .filter_map(|l| l.strip_prefix("Version: "))
            .map(String::from)
            .collect();
        v.sort();
        v
    };
    // No rules: nothing; not a format without them.
    let p = s.json(&["cleanup", "ppa"]);
    assert_eq!(p["total_changes"], 0, "{p}");
    assert_eq!(p["notes"][0], "no cleanup rules are set", "{p}");
    s.cli(&["repo", "create", "img", "-f", "oci"]).unwrap();
    let e = s.cli(&["cleanup", "img"]).unwrap_err();
    assert!(e.contains("no cleanup rules"), "{e}");
    assert!(
        s.cli(&["repo", "set", "img", "cleanup_keep_last=1"])
            .is_err()
    );

    // Keep two: noble's 1.0 and 1.1 go; jammy's only one stays.
    s.cli(&["repo", "set", "ppa", "cleanup_keep_last=2"])
        .unwrap();
    let p = s.json(&["cleanup", "ppa"]);
    let gone: Vec<String> = p["removals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| format!("{} {} {}", r["version"], r["place"], r["why"]))
        .collect();
    assert_eq!(gone.len(), 2, "{p}");
    assert!(
        gone[0].contains("\"1.0\" \"noble/main all\" \"3 newer"),
        "{gone:?}"
    );
    assert_eq!(packages("noble").len(), 4, "a preview changes nothing");
    let out = s.cli(&["cleanup", "ppa", "-y"]).unwrap();
    assert!(out.contains("removed 2 versions"), "{out}");
    assert_eq!(packages("noble"), ["2.0", "2.0~rc1"]);
    assert_eq!(packages("jammy"), ["0.9"]);
    // Nothing of them is left.
    assert_eq!(
        get(&s.url("/ppa/pool/main/h/hello/hello_1.0_all.deb"), None).0,
        404
    );
    assert_eq!(
        get(&s.url("/ppa/pool/main/h/hello/hello_2.0_all.deb"), None).0,
        200
    );
    // Undone by a rollback while retention keeps the version before.
    let v = s.json(&["versions", "ppa"]);
    assert!(
        v[0]["summary"]
            .as_str()
            .unwrap()
            .starts_with("cleanup: removed 2"),
        "{v}"
    );

    // Pre-releases in for over a week go (not the newest).
    s.cli(&[
        "repo",
        "set",
        "ppa",
        "cleanup_keep_last=0",
        "cleanup_prerelease_days=7",
    ])
    .unwrap();
    assert_eq!(s.json(&["cleanup", "ppa"])["total_changes"], 0);
    age_rows(&s, "ppa", "hello", "2.0~rc1", 10);
    let p = s.json(&["cleanup", "ppa", "-y"]);
    assert_eq!(p["removals"][0]["version"], "2.0~rc1", "{p}");
    assert!(
        p["removals"][0]["why"]
            .as_str()
            .unwrap()
            .contains("pre-release"),
        "{p}"
    );
    assert_eq!(packages("noble"), ["2.0"]);

    // Not downloaded for 30 days: waits until downloads have been
    // counted that long.
    up("3.0", "noble");
    s.cli(&[
        "repo",
        "set",
        "ppa",
        "cleanup_prerelease_days=0",
        "cleanup_unused_days=30",
    ])
    .unwrap();
    age_rows(&s, "ppa", "hello", "2.0", 40);
    let p = s.json(&["cleanup", "ppa"]);
    assert_eq!(p["total_changes"], 0, "{p}");
    assert!(
        p["notes"][0]
            .as_str()
            .unwrap()
            .contains("counted for 1 days"),
        "{p}"
    );
    sql(
        &s,
        "UPDATE settings SET value = CAST(value AS INTEGER) - 60 WHERE name = 'downloads_since'",
    );
    // Downloaded today: kept.
    let (st, _) = get(&s.url("/ppa/pool/main/h/hello/hello_2.0_all.deb"), None);
    assert_eq!(st, 200);
    assert_eq!(s.json(&["cleanup", "ppa"])["total_changes"], 0);
    // Last downloaded 31 days ago: goes.
    sql(&s, "UPDATE downloads SET day = day - 31 WHERE repo = 'ppa'");
    let p = s.json(&["cleanup", "ppa", "-y"]);
    assert_eq!(p["removals"][0]["version"], "2.0", "{p}");
    assert!(
        p["removals"][0]["why"]
            .as_str()
            .unwrap()
            .contains("not downloaded"),
        "{p}"
    );
    assert_eq!(packages("noble"), ["3.0"]);
    // Counting kept for fewer days than the rule: it waits.
    s.cli(&["settings", "--downloads-days", "20"]).unwrap();
    let p = s.json(&["cleanup", "ppa"]);
    assert!(
        p["notes"][0].as_str().unwrap().contains("kept 20 days"),
        "{p}"
    );
    // The console previews it, with why.
    s.cli(&[
        "repo",
        "set",
        "ppa",
        "cleanup_unused_days=0",
        "cleanup_keep_last=1",
    ])
    .unwrap();
    let (c, sid, csrf) = console_session(&s, "cl", "cl-password");
    let settings = c
        .get(format!("{}/r/ppa/settings", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(settings.contains("Preview cleanup") && settings.contains("cleanup_keep_last"));
    let plan = c
        .post(format!("{}/c/r/ppa/cleanup", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        plan.contains("Preview:") && plan.contains("nothing to remove"),
        "{plan}"
    );
    s.cli(&["repo", "set", "ppa", "cleanup_keep_last=0"])
        .unwrap();

    // apt installs what is left.
    if have("apt-get") {
        let a = s.dir.path().join("apt");
        for d in ["etc", "state/lists/partial", "cache/archives/partial"] {
            std::fs::create_dir_all(a.join(d)).unwrap();
        }
        std::fs::write(a.join("status"), "").unwrap();
        std::fs::write(
            a.join("etc/sources.list"),
            format!(
                "deb [trusted=yes] {} noble main\ndeb [trusted=yes] {} jammy main\n",
                s.url("/ppa/"),
                s.url("/ppa/")
            ),
        )
        .unwrap();
        let out = apt(&a, &["update"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = apt(&a, &["download", "hello"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(a.join("hello_3.0_all.deb").is_file());
        let out = apt(&a, &["download", "hello=0.9"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // The daily run (here at once): held over cleanup_max, applied
    // under it.
    up("3.1", "noble");
    up("3.2", "noble");
    s.cli(&["repo", "set", "ppa", "cleanup_keep_last=1", "cleanup_max=1"])
        .unwrap();
    let out = s.cli(&["cleanup"]).unwrap();
    assert!(out.contains("ppa: held would remove 2 versions"), "{out}");
    assert_eq!(packages("noble"), ["3.0", "3.1", "3.2"]);
    let admin = s
        .cli(&["token", "create", "au", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let audit = reqwest::blocking::Client::new()
        .get(format!("{}/api/v1/audit", s.api))
        .bearer_auth(&admin)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(audit.contains("cleanup held"), "{audit}");
    s.cli(&["repo", "set", "ppa", "cleanup_max=5"]).unwrap();
    let out = s.cli(&["cleanup"]).unwrap();
    assert!(
        out.contains("ppa: applied cleanup: removed 2 versions"),
        "{out}"
    );
    assert_eq!(packages("noble"), ["3.2"]);
    let v = s.json(&["versions", "ppa"]);
    assert_eq!(v[0]["actor"], "cleanup", "{v}");
}

/// A job's log is read in parts: its end, or on from a byte; all of it
/// only as a download. Who may not read the repository reads none.
#[test]
fn job_logs_are_read_in_parts() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "dists=x",
    ])
    .unwrap();
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    // A log of some MiB, as an rsync mirror's grows.
    let path = s.dir.path().join("data/jobs/1.log");
    let mut log = std::fs::read_to_string(&path).unwrap();
    for i in 0..60_000 {
        log.push_str(&format!(
            "2026-11-25 00:00:00 file {i:08} of the tree, transferred\n"
        ));
    }
    std::fs::write(&path, &log).unwrap();
    let pw = admin_password(&s);
    let c = reqwest::blocking::Client::new();
    let job = |q: &str| -> Value {
        let r = c
            .get(format!("{}/api/v1/jobs/1{q}", s.api))
            .basic_auth("admin", Some(&pw))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        r.json().unwrap()
    };
    let end = job("");
    let text = end["log"].as_str().unwrap();
    assert!(
        text.len() <= 256 << 10 && text.ends_with("transferred\n"),
        "{}",
        text.len()
    );
    assert_eq!(end["log_size"], json!(log.len()));
    assert_eq!(end["log_next"], json!(log.len()));
    let from = end["log_from"].as_u64().unwrap() as usize;
    assert!(from > 0 && log[from..] == *text, "{from}");
    // Paged from the start, whole lines each time, all of it in the end.
    let first = job("?from=0&max=1000");
    let t = first["log"].as_str().unwrap();
    assert!(
        t.len() <= 1000 && t.ends_with('\n') && log.starts_with(t),
        "{t}"
    );
    let (mut at, mut all) = (0u64, String::new());
    while at < log.len() as u64 {
        let p = job(&format!("?from={at}"));
        assert_eq!(p["log_from"], json!(at));
        all.push_str(p["log"].as_str().unwrap());
        at = p["log_next"].as_u64().unwrap();
    }
    assert!(all == log, "{} of {} bytes", all.len(), log.len());
    // All of it, as a download.
    let r = c
        .get(format!("{}/api/v1/jobs/1/log", s.api))
        .basic_auth("admin", Some(&pw))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert!(r.text().unwrap() == log);
    // The CLI shows the end and says where the rest is.
    let out = s.cli(&["job", "1"]).unwrap();
    assert!(
        out.contains("(the log's end; all of it: GET /api/v1/jobs/1/log)") && out.len() < 300 << 10,
        "{}",
        out.len()
    );
    // So does the console's job page.
    let (cc, sid, _) = console_session(&s, "ops", "ops-password");
    let page = cc
        .get(format!("{}/jobs/1", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        page.contains(r#"<a href="/api/v1/jobs/1/log">download the whole log</a>"#)
            && page.len() < (1 << 20) + (64 << 10),
        "{}",
        page.len()
    );
    // Not for others: anonymous, or a user with no role on the mirror.
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    for q in ["", "?from=0", "?from=0&max=10", "/log"] {
        let r = c.get(format!("{}/api/v1/jobs/1{q}", s.api)).send().unwrap();
        assert_eq!(r.status().as_u16(), 401, "{q}");
        let r = c
            .get(format!("{}/api/v1/jobs/1{q}", s.api))
            .basic_auth("dev", Some("dev-password"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 404, "{q}");
    }
}

/// An rsync daemon on the loopback serving `root` as the module `up`.
struct RsyncDaemon {
    child: Child,
    url: String,
    _dir: tempfile::TempDir,
}

impl RsyncDaemon {
    fn start(root: &Path) -> RsyncDaemon {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("rsyncd.conf");
        std::fs::write(
            &conf,
            format!(
                "use chroot = no\n[up]\npath = {}\nread only = yes\n",
                root.display()
            ),
        )
        .unwrap();
        // The port can be taken before rsync binds it: wait for its
        // greeting, and try another if it died.
        for _ in 0..10 {
            let port = free_port();
            let mut child = Command::new("rsync")
                .args(["--daemon", "--no-detach", "--address=127.0.0.1"])
                .arg(format!("--port={port}"))
                .arg(format!("--config={}", conf.display()))
                .stdin(Stdio::null())
                .spawn()
                .unwrap();
            for _ in 0..100 {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                let greets =
                    std::net::TcpStream::connect(("127.0.0.1", port)).is_ok_and(|mut c| {
                        use std::io::Read;
                        let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 8];
                        c.read_exact(&mut buf).is_ok() && &buf == b"@RSYNCD:"
                    });
                if greets {
                    return RsyncDaemon {
                        child,
                        url: format!("rsync://127.0.0.1:{port}/up/"),
                        _dir: dir,
                    };
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("rsync daemon did not start");
    }
}

impl Drop for RsyncDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The rsync processes whose command line names `dir`.
fn rsyncs_in(dir: &Path) -> Vec<u32> {
    let needle = dir.to_string_lossy().to_string();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            let cmd = std::fs::read(e.path().join("cmdline")).ok()?;
            let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ");
            (cmd.starts_with("rsync ") && cmd.contains(&needle)).then_some(pid)
        })
        .collect()
}

/// A stopping server stops its jobs first: a sync's rsync goes with it,
/// and the job ends cancelled by the server's stop.
#[test]
fn a_stopping_server_stops_its_syncs() {
    if !have("rsync") {
        return;
    }
    let mut s = Server::start();
    let up = tempfile::tempdir().unwrap();
    let big: Vec<u8> = (0..8u32 << 20).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(up.path().join("big.bin"), big).unwrap();
    let d = RsyncDaemon::start(up.path());
    s.cli(&[
        "repo",
        "create",
        "rs",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", d.url),
        "-s",
        "bwlimit=32",
    ])
    .unwrap();
    s.cli(&["sync", "rs"]).unwrap();
    let t = Instant::now();
    while rsyncs_in(s.dir.path()).is_empty() {
        assert!(t.elapsed() < Duration::from_secs(20), "no rsync started");
        std::thread::sleep(Duration::from_millis(100));
    }
    let st = Command::new("kill")
        .args(["-TERM", &s.child.id().to_string()])
        .status()
        .unwrap();
    assert!(st.success());
    let t = Instant::now();
    while s.child.try_wait().unwrap().is_none() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "the server did not stop"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let left = rsyncs_in(s.dir.path());
    for p in &left {
        let _ = Command::new("kill")
            .args(["-KILL", &p.to_string()])
            .status();
    }
    assert!(left.is_empty(), "rsync left running: {left:?}");
    s.restart();
    let j = &s.json(&["jobs", "rs"])[0];
    assert_eq!(
        (j["state"].as_str(), j["summary"].as_str()),
        (Some("cancelled"), Some("the server stopped")),
        "{j}"
    );
}

/// Files cleanup keeps a build that a link outside the cleaned
/// directory points at.
#[test]
fn files_cleanup_keeps_builds_linked_from_anywhere() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "b",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let a = s.dir.path().join("app.bin");
    for run in ["b1", "b2", "b3", "b4"] {
        std::fs::write(&a, format!("app {run}")).unwrap();
        s.cli(&[
            "upload",
            "b",
            a.to_str().unwrap(),
            "-s",
            &format!("path=builds/{run}/"),
        ])
        .unwrap();
    }
    s.cli(&["op", "b", "link", "path=stable", "to=builds/b1", "-y"])
        .unwrap();
    s.cli(&[
        "op",
        "b",
        "link",
        "path=docs/app.bin",
        "to=builds/b2/app.bin",
        "-y",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "set",
        "b",
        "cleanup_dirs=builds",
        "cleanup_keep_last=1",
    ])
    .unwrap();
    let plan = s.cli(&["cleanup", "b"]).unwrap();
    assert!(
        plan.contains("builds/b3")
            && !plan.contains("builds/b1")
            && !plan.contains("builds/b2")
            && !plan.contains("builds/b4"),
        "{plan}"
    );
    s.cli(&["cleanup", "b", "-y"]).unwrap();
    assert_eq!(get(&s.url("/b/builds/b3/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/stable/app.bin"), None).1, "app b1");
    assert_eq!(get(&s.url("/b/docs/app.bin"), None).1, "app b2");
    assert_eq!(get(&s.url("/b/builds/b4/app.bin"), None).1, "app b4");
}

/// A link in a build that goes keeps nothing: not its own build, not
/// another that goes too; one in a build that stays keeps its target.
#[test]
fn files_cleanup_ignores_links_in_the_builds_it_removes() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "b",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let a = s.dir.path().join("app.bin");
    let link = |path: &str, to: &str| {
        s.cli(&[
            "op",
            "b",
            "link",
            &format!("path=builds/{path}"),
            &format!("to=builds/{to}"),
            "-y",
        ])
        .unwrap();
    };
    for run in ["b1", "b2", "b3", "b4"] {
        std::fs::write(&a, format!("app {run}")).unwrap();
        s.cli(&[
            "upload",
            "b",
            a.to_str().unwrap(),
            "-s",
            &format!("path=builds/{run}/"),
        ])
        .unwrap();
        link(&format!("{run}/current.bin"), &format!("{run}/app.bin"));
    }
    link("b1/next", "b2");
    link("b2/prev", "b1");
    link("b4/prev", "b3");
    s.cli(&[
        "repo",
        "set",
        "b",
        "cleanup_dirs=builds",
        "cleanup_keep_last=1",
    ])
    .unwrap();
    let plan = s.cli(&["cleanup", "b"]).unwrap();
    assert!(
        plan.contains("builds/b1")
            && plan.contains("builds/b2")
            && !plan.contains("builds/b3")
            && !plan.contains("builds/b4"),
        "{plan}"
    );
    s.cli(&["cleanup", "b", "-y"]).unwrap();
    assert_eq!(get(&s.url("/b/builds/b1/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/builds/b2/app.bin"), None).0, 404);
    assert_eq!(get(&s.url("/b/builds/b4/prev/app.bin"), None).1, "app b3");
    assert_eq!(get(&s.url("/b/builds/b4/current.bin"), None).1, "app b4");
}

#[test]
fn deb_mirror_of_a_hosted_repository() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    // The upstream: a public hosted repository of the same server.
    s.cli(&["repo", "create", "up", "-s", "visibility=public"])
        .unwrap();
    s.cli(&[
        "op",
        "up",
        "dist-set",
        "name=stable",
        "components=main,contrib",
        "-y",
    ])
    .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let one = build_deb(&debs, "mirrored", "1.0", "amd64", "xz", "");
    s.cli(&["upload", "up", one.to_str().unwrap()]).unwrap();
    let (_, key) = get(&s.url("/up/key.asc"), None);

    let keyring = format!("keyring={key}");
    let source = format!("source={}", s.url("/up/"));
    s.cli(&[
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        &source,
        "-s",
        "dists=stable",
        "-s",
        "components=main",
        "-s",
        &keyring,
    ])
    .unwrap();
    let out = s.cli(&["sync", "mir", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");
    let (st, pk) = get(&s.url("/mir/dists/stable/main/binary-amd64/Packages"), None);
    assert_eq!(st, 401, "the mirror is not public");
    let (st, pk2) = get(
        &s.url("/mir/dists/stable/main/binary-amd64/Packages"),
        Some(("admin", "x")),
    );
    assert_eq!(st, 401, "{pk}{pk2}");
    s.cli(&["repo", "set", "mir", "visibility=public"]).unwrap();
    let (st, pk) = get(&s.url("/mir/dists/stable/main/binary-amd64/Packages"), None);
    assert_eq!(st, 200);
    assert!(pk.contains("Package: mirrored"), "{pk}");
    let (st, _) = get(
        &s.url("/mir/pool/main/m/mirrored/mirrored_1.0_amd64.deb"),
        None,
    );
    assert_eq!(st, 200);
    // A mirror's pool packages are counted by their file names.
    let d = s.json(&["downloads", "mir"]);
    assert_eq!(d["packages"][0]["name"], "mirrored", "{d}");
    assert_eq!(d["packages"][0]["version"], "1.0", "{d}");
    assert_eq!(d["total"], 1, "{d}");
    // The mirror verbatim: the upstream's signature, checked by apt.
    let (_, inrel) = get(&s.url("/mir/dists/stable/InRelease"), None);
    assert!(inrel.contains("BEGIN PGP SIGNED MESSAGE"));
    let jobs = s.json(&["jobs", "mir"]);
    assert_eq!(jobs[0]["state"], "ok");
    // The console streams a job's log (Server-Sent Events): its lines
    // from where the page had it, then the state, and the stream ends.
    let (cc, sid, csrf) = console_session(&s, "logs", "logs-password");
    let stream = |from: usize| {
        let r = cc
            .get(format!(
                "{}/jobs/{}/stream?from={from}",
                s.api, jobs[0]["id"]
            ))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap();
        let ct = r.headers()["content-type"].to_str().unwrap().to_string();
        (ct, r.text().unwrap())
    };
    let (ct, all) = stream(0);
    assert_eq!(ct, "text/event-stream");
    assert!(all.contains("event: log") && all.contains("ok:"), "{all}");
    assert!(all.trim_end().ends_with("event: end\ndata: ok"), "{all}");
    let log = s.json(&["job", &jobs[0]["id"].to_string()]);
    let len = log["log"].as_str().map_or(0, str::len);
    let (_, rest) = stream(len);
    assert!(!rest.contains("event: log"), "{rest}");
    assert!(rest.contains("event: end"), "{rest}");
    // Its status and badge: the last sync.
    let st = s.json(&["status", "mir"]);
    assert_eq!(st["ok"], true, "{st}");
    assert_eq!(st["sync"]["state"], "ok", "{st}");
    assert!(st["sync"]["last_ok"].is_i64(), "{st}");
    let (st, svg) = get(&s.url("/.well-known/pkgpod/badges/mir/status.svg"), None);
    assert_eq!(st, 200);
    assert!(svg.contains(">synced<"), "{svg}");
    // Its packages: the pool files its indexes list, as the sync counted.
    let n = st_packages(&s, "mir");
    assert!(n > 0, "{n}");
    let (_, svg) = get(&s.url("/.well-known/pkgpod/badges/mir/packages.svg"), None);
    assert!(svg.contains(&format!(">{n}<")), "{svg}");

    // A file gone upstream: the job says so, its page lists it, and one
    // button allows it to be missing and syncs again.
    let pooled = s
        .dir
        .path()
        .join("data/storages/main/trees/mir/pool/main/m/mirrored/mirrored_1.0_amd64.deb");
    let good = std::fs::read(&pooled).unwrap();
    std::fs::remove_file(&pooled).unwrap();
    let source2 = format!("source={}", s.url("/mir/"));
    s.cli(&[
        "repo",
        "create",
        "mir2",
        "-k",
        "mirror",
        "-s",
        &source2,
        "-s",
        "dists=stable",
        "-s",
        "components=main",
        "-s",
        &keyring,
    ])
    .unwrap();
    assert!(s.cli(&["sync", "mir2", "--wait"]).is_err());
    let jobs2 = s.json(&["jobs", "mir2"]);
    let failed = jobs2[0]["id"].as_i64().unwrap();
    assert!(
        jobs2[0]["summary"]
            .as_str()
            .unwrap()
            .contains("1 file(s) gone upstream"),
        "{jobs2}"
    );
    let gone = "pool/main/m/mirrored/mirrored_1.0_amd64.deb";
    let console_get = |path: &str| {
        cc.get(format!("{}{path}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let page = console_get(&format!("/jobs/{failed}"));
    assert!(
        page.contains("1 file(s) gone upstream</h2>") && page.contains("Allow these"),
        "{page}"
    );
    // The list names each mirror's last sync and links its job; the
    // states it follows without reloading say the same.
    let list = console_get("/");
    assert!(
        list.contains(&format!("<a href=\"/jobs/{failed}\">sync failed · ")),
        "{list}"
    );
    assert!(
        list.contains("<a href=\"/jobs/") && list.contains(">synced · "),
        "{list}"
    );
    let syncs: Value = serde_json::from_str(&console_get("/c/repos/syncs")).unwrap();
    assert_eq!(syncs["mir2"]["state"], "bad", "{syncs}");
    assert_eq!(syncs["mir2"]["job"], failed, "{syncs}");
    assert!(
        syncs["mir"]["content"] == "synced ·" && syncs["mir"]["when"].as_str().unwrap().len() == 16,
        "{syncs}"
    );
    assert!(syncs.get("ppa").is_none(), "{syncs}");
    let allowed = cc
        .post(format!("{}/c/jobs/{failed}/allow-missing", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(allowed.contains("Allowed 1 file(s)"), "{allowed}");
    let shown = s.json(&["repo", "show", "mir2"]);
    assert_eq!(shown["settings"]["ignore_missing"][0], gone, "{shown}");
    let t = Instant::now();
    let again = loop {
        let j = s.json(&["jobs", "mir2"]);
        if j[0]["id"].as_i64() != Some(failed) && j[0]["state"] != "running" {
            break j[0].clone();
        }
        assert!(t.elapsed() < Duration::from_secs(30), "{j}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(again["state"], "ok", "{again}");
    // Allowed now: the page no longer offers it.
    let page = console_get(&format!("/jobs/{failed}"));
    assert!(!page.contains("Allow these"), "{page}");
    std::fs::write(&pooled, &good).unwrap();

    // Promotion from the mirror into a hosted repository, as a plan.
    s.cli(&["repo", "create", "kept"]).unwrap();
    s.cli(&[
        "op",
        "kept",
        "dist-set",
        "name=pinned",
        "components=main",
        "-y",
    ])
    .unwrap();
    let e = s
        .cli(&[
            "promote", "mir", "kept", "--dist", "stable", "nothere", "-y",
        ])
        .unwrap_err();
    assert!(e.contains("nothere"), "{e}");
    let e = s
        .cli(&[
            "promote", "mir", "kept", "--dist", "stable", "mirrored", "-y",
        ])
        .unwrap_err();
    assert!(e.contains("no dist stable"), "{e}");
    let plan = s
        .cli(&[
            "promote",
            "mir",
            "kept",
            "--dist",
            "stable",
            "--into",
            "pinned",
            "mirr*=1.0",
        ])
        .unwrap();
    assert!(plan.contains("not applied"), "{plan}");
    s.cli(&[
        "promote", "mir", "kept", "--dist", "stable", "--into", "pinned", "mirrored", "-y",
    ])
    .unwrap();
    let v = s.json(&["versions", "kept"]);
    assert!(
        v[0]["summary"]
            .as_str()
            .unwrap()
            .contains("promoted 1 package file(s) from mir stable"),
        "{v}"
    );
    let ls = s.cli(&["ls", "kept", "dists/pinned/main"]).unwrap();
    assert!(ls.contains("mirrored_1.0_amd64.deb"), "{ls}");
    // A file that is not what the index says is refused.
    let pooled = s
        .dir
        .path()
        .join("data/storages/main/trees/mir/pool/main/m/mirrored/mirrored_1.0_amd64.deb");
    let good = std::fs::read(&pooled).unwrap();
    std::fs::write(&pooled, b"not a deb").unwrap();
    let e = s
        .cli(&[
            "promote", "mir", "kept", "--dist", "stable", "--into", "pinned", "mirrored", "-y",
        ])
        .unwrap_err();
    assert!(e.contains("not what its index says"), "{e}");
    // The promoted copy is the repository's own, whatever the tree does.
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let kept = reqwest::blocking::Client::new()
        .get(s.url("/kept/pool/main/m/mirrored/mirrored_1.0_amd64.deb"))
        .basic_auth("admin", Some(pw.trim()))
        .send()
        .unwrap();
    assert_eq!(kept.status().as_u16(), 200);
    assert_eq!(kept.bytes().unwrap().as_ref(), good.as_slice());
    std::fs::write(&pooled, good).unwrap();

    // A wrong keyring fails the sync and leaves the tree as it was.
    s.cli(&[
        "repo",
        "set",
        "mir",
        "keyring=-----BEGIN PGP PUBLIC KEY BLOCK-----\nbroken\n-----END PGP PUBLIC KEY BLOCK-----",
    ])
    .unwrap();
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    assert_eq!(
        get(&s.url("/mir/dists/stable/main/binary-amd64/Packages"), None).0,
        200
    );
    // Mirrors take no uploads and have no versions.
    assert!(s.cli(&["upload", "mir", one.to_str().unwrap()]).is_err());
    assert!(s.json(&["versions", "mir"]).as_array().unwrap().is_empty());
    // A bad schedule is refused.
    assert!(
        s.cli(&["repo", "set", "mir", "schedule=every day"])
            .is_err()
    );
    s.cli(&["repo", "set", "mir", "schedule=0 */6 * * *"])
        .unwrap();
}

/// An import's source goes into its job's log and summary and the
/// version's, which every reader sees: one with a user or a password in
/// it is refused before any job, and not echoed.
#[test]
fn imports_from_addresses_with_secrets_are_refused() {
    let s = Server::start();
    s.cli(&["repo", "create", "d", "-s", "visibility=public"])
        .unwrap();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    s.cli(&["repo", "create", "o", "-f", "oci"]).unwrap();
    for (repo, source, more) in [
        (
            "d",
            "http://u:secret@127.0.0.1:9/",
            &["--dists", "stable"][..],
        ),
        ("d", "HTTPS://u:secret@127.0.0.1:9/", &["--dists", "stable"]),
        // A user to the HTTP client, which skips the extra slash.
        ("d", "http:///u:secret@127.0.0.1:9/", &["--dists", "stable"]),
        // Port 12 and a fragment to the HTTP client, which still hold
        // the password.
        (
            "d",
            "http:///u:12#secret@127.0.0.1:9/",
            &["--dists", "stable"],
        ),
        ("f", "https://u:secret@127.0.0.1:9/d/", &[]),
        // A / in the password: no address, but one that may hold it.
        ("f", "https://u:a/secret@127.0.0.1:9/d/", &[]),
        ("o", "u:secret@127.0.0.1:9", &["--image", "app:1"]),
        ("o", "u:a/secret@127.0.0.1:9", &["--image", "app:1"]),
        ("o", "https://u:secret@127.0.0.1:9", &["--image", "app:1"]),
    ] {
        let e = s
            .cli(&[&["import", repo, source][..], more].concat())
            .unwrap_err();
        assert!(
            e.contains("no user or password") && !e.contains("secret"),
            "{source}: {e}"
        );
    }
    assert!(s.json(&["jobs"]).as_array().unwrap().is_empty());
}

#[test]
fn import_an_apt_repository_as_one_version() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    s.cli(&["repo", "create", "old", "-s", "visibility=public"])
        .unwrap();
    s.cli(&[
        "op",
        "old",
        "dist-set",
        "name=focal",
        "components=main,extra",
        "suite=stable",
        "-y",
    ])
    .unwrap();
    s.cli(&["op", "old", "dist-set", "name=jammy", "-y"])
        .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    for (n, v) in [("one", "1.0"), ("two", "2.0")] {
        let d = build_deb(&debs, n, v, "amd64", "xz", "");
        s.cli(&["upload", "old", d.to_str().unwrap(), "-s", "dists=focal"])
            .unwrap();
    }
    let x = build_deb(&debs, "extra-tool", "3", "all", "gzip", "");
    s.cli(&[
        "upload",
        "old",
        x.to_str().unwrap(),
        "-s",
        "dists=focal",
        "-s",
        "component=extra",
    ])
    .unwrap();
    // A source package, which comes along.
    let dsc = write_source(
        &s.dir.path().join("src"),
        "1.0-1",
        &[
            ("hello_1.0.orig.tar.gz", b"upstream\n"),
            ("hello_1.0-1.debian.tar.xz", b"packaging\n"),
        ],
    );
    s.cli(&["upload", "old", dsc.to_str().unwrap(), "-s", "dists=focal"])
        .unwrap();
    let (_, key) = get(&s.url("/old/key.asc"), None);
    let kf = s.dir.path().join("old.asc");
    std::fs::write(&kf, key).unwrap();

    s.cli(&["repo", "create", "new"]).unwrap();
    let out = s
        .cli(&[
            "import",
            "new",
            &s.url("/old/"),
            "--dists",
            "focal",
            "--keyring",
            kf.to_str().unwrap(),
            "--wait",
        ])
        .unwrap();
    assert!(
        out.contains("imported 3 package file(s) and 1 source package(s)"),
        "{out}"
    );
    let v = s.json(&["versions", "new"]);
    assert_eq!(
        v.as_array().unwrap().len(),
        2,
        "one version for the whole import: {v}"
    );
    let hits = s.json(&["repo", "packages", "new"]);
    let mut names: Vec<String> = hits
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            format!(
                "{} {}",
                h["name"].as_str().unwrap(),
                h["extra"].as_str().unwrap()
            )
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "extra-tool focal/extra all",
            "hello focal/main source",
            "one focal/main amd64",
            "two focal/main amd64"
        ]
    );
    let (_, srcs) = get(&s.url("/old/dists/focal/main/source/Sources"), None);
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let (_, imported) = get(
        &s.url("/new/dists/focal/main/source/Sources"),
        Some(("admin", pw.trim())),
    );
    assert_eq!(srcs, imported, "the same source stanza");
    // The dist as upstream had it.
    let dist = s.json(&["ls", "new", "dists/focal"]);
    let def = dist["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "_dist")
        .unwrap();
    assert_eq!(def["value"]["suite"], "stable");
    assert_eq!(
        def["value"]["components"],
        serde_json::json!(["main", "extra"])
    );
    // Again: nothing changes.
    let out = s
        .cli(&[
            "import",
            "new",
            &s.url("/old/"),
            "--dists",
            "focal",
            "--keyring",
            kf.to_str().unwrap(),
            "--wait",
        ])
        .unwrap();
    assert!(out.contains("nothing changed"), "{out}");
    // A wrong key: refused, nothing taken in.
    let bad = s.dir.path().join("bad.asc");
    std::fs::write(
        &bad,
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nbroken\n-----END PGP PUBLIC KEY BLOCK-----\n",
    )
    .unwrap();
    assert!(
        s.cli(&[
            "import",
            "new",
            &s.url("/old/"),
            "--dists",
            "jammy",
            "--keyring",
            bad.to_str().unwrap(),
            "--wait"
        ])
        .is_err()
    );
    assert_eq!(s.json(&["versions", "new"]).as_array().unwrap().len(), 2);

    // From a directory on the server, checked the same way: a mirror's
    // tree is an apt archive.
    let key = std::fs::read_to_string(&kf).unwrap();
    s.cli(&[
        "repo",
        "create",
        "oldmir",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", s.url("/old/")),
        "-s",
        "dists=focal",
        "-s",
        "sources=true",
        "-s",
        &format!("keyring={key}"),
    ])
    .unwrap();
    s.cli(&["sync", "oldmir", "--wait"]).unwrap();
    let tree = s.dir.path().join("data/storages/main/trees/oldmir");
    let before = tree_files(&tree);
    s.cli(&["repo", "create", "new2"]).unwrap();
    let out = s
        .cli(&[
            "import",
            "new2",
            tree.to_str().unwrap(),
            "--dists",
            "focal",
            "--keyring",
            kf.to_str().unwrap(),
            "--wait",
        ])
        .unwrap();
    assert!(
        out.contains("imported 3 package file(s) and 1 source package(s)"),
        "{out}"
    );
    let (_, imported) = get(
        &s.url("/new2/dists/focal/main/source/Sources"),
        Some(("admin", pw.trim())),
    );
    assert_eq!(srcs, imported);
    assert_eq!(tree_files(&tree), before, "the directory is left as it was");
    let out = s
        .cli(&[
            "import",
            "new2",
            &format!("file://{}", tree.display()),
            "--dists",
            "focal",
            "--keyring",
            kf.to_str().unwrap(),
            "--wait",
        ])
        .unwrap();
    assert!(out.contains("nothing changed"), "{out}");
    let e = s
        .cli(&["import", "new2", "/nowhere/at/all", "--dists", "focal"])
        .unwrap_err();
    assert!(e.contains("/nowhere/at/all"), "{e}");
    // Only for server admins: the server's disk is not a repository's.
    s.cli_in(&["user", "add", "w", "--password-stdin"], "w-password")
        .unwrap();
    s.cli(&["grant", "set", "new2", "user:w", "admin"]).unwrap();
    s.cli(&["grant", "set", "oldmir", "user:w", "admin"])
        .unwrap();
    let c = reqwest::blocking::Client::new();
    let r = c
        .post(format!("{}/api/v1/repos/new2/import", s.api))
        .basic_auth("w", Some("w-password"))
        .json(&serde_json::json!({"source": tree, "dists": ["focal"]}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert!(r.text().unwrap().contains("server admins"));
    let r = c
        .patch(format!("{}/api/v1/repos/oldmir", s.api))
        .basic_auth("w", Some("w-password"))
        .json(&serde_json::json!({"settings": {"source": "file:///etc/"}}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // Other files beside the archive: a README, a keyring.
    let readme = s.dir.path().join("README.md");
    std::fs::write(&readme, "# packages\n").unwrap();
    let out = s
        .cli(&[
            "upload",
            "new",
            readme.to_str().unwrap(),
            "-s",
            "path=README.md",
        ])
        .unwrap();
    assert!(out.contains("README.md put beside the archive"), "{out}");
    s.cli(&[
        "upload",
        "new",
        kf.to_str().unwrap(),
        "-s",
        "path=keys/old.asc",
    ])
    .unwrap();
    let auth = Some(("admin", pw.trim()));
    assert_eq!(
        get(&s.url("/new/README.md"), auth),
        (200, "# packages\n".into())
    );
    assert_eq!(get(&s.url("/new/keys/old.asc"), auth).1, key);
    assert_eq!(get(&s.url("/new/dists/focal/InRelease"), auth).0, 200);
    let out = s
        .cli(&[
            "upload",
            "new",
            readme.to_str().unwrap(),
            "-s",
            "path=README.md",
        ])
        .unwrap();
    assert!(out.contains("unchanged"), "{out}");
    for bad in ["dists/focal/Release", "pool/x", "key.asc", "../x", "a//b"] {
        let e = s
            .cli(&[
                "upload",
                "new",
                readme.to_str().unwrap(),
                "-s",
                &format!("path={bad}"),
            ])
            .unwrap_err();
        assert!(
            e.contains(bad.trim_matches('/')) || e.contains("path"),
            "{bad}: {e}"
        );
    }
    assert_eq!(
        s.json(&["repo", "packages", "new"])
            .as_array()
            .unwrap()
            .len(),
        4
    );
    s.cli(&["op", "new", "file-remove", "path=keys/old.asc", "-y"])
        .unwrap();
    assert_eq!(get(&s.url("/new/keys/old.asc"), auth).0, 404);
    assert_eq!(get(&s.url("/new/README.md"), auth).0, 200);
}

/// An apt state directory whose sources.list reads `base` (dist `stable`)
/// trusting only `key`.
fn apt_dir(root: &Path, name: &str, base: &str, key: &str) -> PathBuf {
    let a = root.join(name);
    for d in [
        "etc/keyrings",
        "state/lists/partial",
        "cache/archives/partial",
    ] {
        std::fs::create_dir_all(a.join(d)).unwrap();
    }
    std::fs::write(a.join("status"), "").unwrap();
    let kr = a.join("etc/keyrings/k.asc");
    std::fs::write(&kr, key).unwrap();
    std::fs::write(
        a.join("etc/sources.list"),
        format!("deb [signed-by={}] {base} stable main\n", kr.display()),
    )
    .unwrap();
    a
}

#[test]
fn resigned_deb_mirror_with_apt() {
    if !have("dpkg-deb") || !have("gpg") || !have("apt-get") {
        return;
    }
    let s = Server::start();
    s.cli(&["key", "generate", "main", "upstream <up@example.invalid>"])
        .unwrap();
    s.cli(&["key", "generate", "ours", "mirror <mir@example.invalid>"])
        .unwrap();
    s.cli(&["repo", "create", "up", "-s", "visibility=public"])
        .unwrap();
    s.cli(&[
        "op",
        "up",
        "dist-set",
        "name=stable",
        "components=main",
        "-y",
    ])
    .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let one = build_deb(&debs, "resigned", "1.0", "amd64", "xz", "");
    s.cli(&["upload", "up", one.to_str().unwrap()]).unwrap();
    let (_, up_key) = get(&s.url("/up/key.asc"), None);

    // Re-signing needs a checked source: a keyring, over http.
    let source = format!("source={}", s.url("/up/"));
    let keyring = format!("keyring={up_key}");
    let base = [
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        "dists=stable",
        "-s",
        "visibility=public",
        "-s",
        "resign=true",
        "-s",
        "key=ours",
    ];
    let with = |extra: &[&str]| {
        let mut a = base.to_vec();
        for e in extra {
            a.extend_from_slice(&["-s", e]);
        }
        s.cli(&a)
    };
    let e = with(&[&source]).unwrap_err();
    assert!(e.contains("keyring"), "{e}");
    let e = with(&["source=rsync://127.0.0.1/x/", &keyring]).unwrap_err();
    assert!(e.contains("http"), "{e}");
    with(&[&source, &keyring]).unwrap();
    let out = s.cli(&["sync", "mir", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");

    // Our key is served, the tree keeps the upstream's files.
    let (st, our_key) = get(&s.url("/mir/key.asc"), None);
    assert_eq!(st, 200);
    assert!(our_key.contains("BEGIN PGP PUBLIC KEY BLOCK"));
    assert_ne!(our_key, up_key);
    let tree_inrel = std::fs::read_to_string(
        s.dir
            .path()
            .join("data/storages/main/trees/mir/dists/stable/InRelease"),
    )
    .unwrap();
    let (_, served) = get(&s.url("/mir/dists/stable/InRelease"), None);
    assert!(served.contains("BEGIN PGP SIGNED MESSAGE"));
    assert_ne!(tree_inrel, served, "the served InRelease is ours");
    let (st, rel) = get(&s.url("/mir/dists/stable/Release"), None);
    assert_eq!(st, 200);
    assert!(rel.contains("main/binary-amd64/Packages"), "{rel}");
    assert_eq!(get(&s.url("/mir/dists/stable/Release.gpg"), None).0, 200);

    let root = s.dir.path();
    let mir = s.url("/mir/");
    // Trusting our key: apt reads the mirror.
    let a = apt_dir(root, "apt-ours", &mir, &our_key);
    let out = apt(&a, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = apt(&a, &["download", "resigned"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Trusting only the upstream's: refused.
    let b = apt_dir(root, "apt-up", &mir, &up_key);
    let out = apt(&b, &["update"]);
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        !out.status.success() || err.contains("NO_PUBKEY") || err.contains("not signed"),
        "{err}"
    );
    let out = apt(&b, &["download", "resigned"]);
    assert!(!out.status.success());

    // An unknown key is refused when set.
    let e = s.cli(&["repo", "set", "mir", "key=nosuch"]).unwrap_err();
    assert!(e.contains("nosuch"), "{e}");
    // A component's Release is the tree's, not signed by us.
    let (st, crel) = get(&s.url("/mir/dists/stable/main/binary-amd64/Release"), None);
    assert_eq!(st, 200);
    assert!(!crel.contains("PGP"), "{crel}");
    assert_eq!(
        get(
            &s.url("/mir/dists/stable/main/binary-amd64/InRelease"),
            None
        )
        .0,
        404
    );

    // A tree received unchecked is checked before it is signed: with a
    // keyring that is not the upstream's, nothing is signed.
    s.cli(&[
        "repo",
        "create",
        "raw",
        "-k",
        "mirror",
        "-s",
        &source,
        "-s",
        "dists=stable",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let out = s.cli(&["sync", "raw", "--wait"]).unwrap();
    assert!(out.contains("ok:"), "{out}");
    let wrong = format!("keyring={our_key}");
    s.cli(&["repo", "set", "raw", "resign=true", "key=ours", &wrong])
        .unwrap();
    assert_eq!(get(&s.url("/raw/dists/stable/InRelease"), None).0, 503);
    assert_eq!(get(&s.url("/raw/dists/stable/Release.gpg"), None).0, 503);

    // A change of key is followed without a sync.
    s.cli(&["repo", "set", "mir", "key=main"]).unwrap();
    assert_eq!(get(&s.url("/mir/key.asc"), None).1, up_key);
    let out = apt(&b, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Off: the upstream's files as received.
    s.cli(&["repo", "set", "mir", "resign=false"]).unwrap();
    assert_eq!(get(&s.url("/mir/key.asc"), None).0, 404);
    assert_eq!(
        get(&s.url("/mir/dists/stable/InRelease"), None).1,
        tree_inrel
    );
}

/// What a mirror's sync did, and why it failed, can name its source: a
/// failed sync's summary holds the error, the address it could not
/// reach, and its log names the source as it fetches. They are shown
/// whole only to those who see the source, who may write the mirror. A
/// reader, an anonymous one of a public mirror too, is shown the sync's
/// state and times, a summary that says who is shown it, and no log: the
/// mirror's status, its jobs, a job and its log, the schedules, and the
/// console's Sync tab, job page, log and log stream name no address. A
/// writer and an admin are shown the reason as before.
#[test]
fn sync_results_upstream_hidden_below_write() {
    let s = Server::start();
    let port = dead_port();
    let src = format!("http://127.0.0.1:{port}/files/");
    let at = format!("127.0.0.1:{port}");
    s.cli(&[
        "repo",
        "create",
        "fm",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        &format!("source={src}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    for u in ["rd", "wr"] {
        s.cli_in(
            &["user", "add", u, "--password-stdin"],
            &format!("{u}-password"),
        )
        .unwrap();
    }
    s.cli(&["grant", "set", "fm", "user:rd", "read"]).unwrap();
    s.cli(&["grant", "set", "fm", "user:wr", "write"]).unwrap();
    // A sync that fails: nothing listens at the source.
    assert!(s.cli(&["sync", "fm", "--wait"]).is_err());
    let jobs = s.json(&["jobs", "fm"]);
    let id = jobs[0]["id"].as_i64().unwrap();
    assert_eq!(jobs[0]["state"], "failed", "{jobs}");
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let pw = pw.trim().to_string();
    let c = reqwest::blocking::Client::new();
    let who: [(&str, Option<(&str, &str)>); 4] = [
        ("anonymous", None),
        ("rd", Some(("rd", "rd-password"))),
        ("wr", Some(("wr", "wr-password"))),
        ("admin", Some(("admin", pw.as_str()))),
    ];
    // Each caller's surfaces that do not show what they should: the
    // address to who sees it, none to the others.
    let mut wrong = Vec::new();
    for (name, auth) in who {
        let sees = matches!(name, "wr" | "admin");
        let get = |url: String| {
            let mut r = c.get(url);
            if let Some((u, p)) = auth {
                r = r.basic_auth(u, Some(p));
            }
            let r = r.send().unwrap();
            (r.status().as_u16(), r.text().unwrap())
        };
        let api = |p: &str| format!("{}/api/v1{p}", s.api);
        let mut bodies = Vec::new();
        for (what, url) in [
            ("status", api("/repos/fm/status")),
            ("jobs", api("/repos/fm/jobs")),
            ("job", api(&format!("/jobs/{id}"))),
            ("job log", api(&format!("/jobs/{id}/log"))),
            ("schedules", api("/schedules")),
        ] {
            let (st, body) = get(url);
            bodies.push((what.to_string(), st, body));
        }
        // The state is everyone's; what it did and why, who sees the
        // source's.
        let status: Value = serde_json::from_str(&bodies[0].2).unwrap();
        assert_eq!(status["sync"]["state"], "failed", "{name}: {status}");
        let list: Value = serde_json::from_str(&bodies[1].2).unwrap();
        assert_eq!(list[0]["state"], "failed", "{name}: {list}");
        let hidden = (
            &json!("its summary and log are shown to those who may sync the mirror"),
            &Value::Null,
        );
        if !sees && (&list[0]["summary"], &list[0]["report"]) != hidden {
            wrong.push(format!("{name}: its summary and report: {list}"));
        }
        if let Some((user, password)) = auth {
            let (cc, sid, _) = console_login(&s, user, password);
            for p in [
                "/r/fm/jobs".to_string(),
                format!("/jobs/{id}"),
                format!("/jobs/{id}/log"),
                format!("/jobs/{id}/stream?from=0"),
                "/schedules".to_string(),
            ] {
                let r = cc
                    .get(format!("{}{p}", s.api))
                    .header("cookie", format!("pkgpod_session={sid}"))
                    .send()
                    .unwrap();
                let st = r.status().as_u16();
                bodies.push((format!("console {p}"), st, r.text().unwrap()));
            }
        }
        for (what, st, body) in bodies {
            let names = body.contains(&at);
            // The console's schedules show no summary, to anyone.
            let should = sees && what != "console /schedules";
            if names != should {
                wrong.push(format!("{name}: {what} ({st}) names the source: {names}"));
            }
            let refused = !sees && what == "job log";
            if (st == 200) == refused {
                wrong.push(format!("{name}: {what}: {st}: {body}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A deb mirror does not take an older Release than the one it serves
/// (here: its source moved to an upstream that is behind) unless
/// allowed to.
#[test]
fn deb_mirror_of_an_upstream_that_is_behind() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    for (r, pkgs) in [("behind", &["one"][..]), ("up", &["one", "two"][..])] {
        s.cli(&["repo", "create", r, "-s", "visibility=public"])
            .unwrap();
        s.cli(&["op", r, "dist-set", "name=stable", "components=main", "-y"])
            .unwrap();
        for p in pkgs {
            let d = build_deb(&debs.join(r), p, "1.0", "amd64", "xz", "");
            s.cli(&["upload", r, d.to_str().unwrap()]).unwrap();
        }
        // Release dates are in seconds.
        std::thread::sleep(Duration::from_millis(1100));
    }
    let (_, key) = get(&s.url("/up/key.asc"), None);
    s.cli(&[
        "repo",
        "create",
        "mir",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", s.url("/up/")),
        "-s",
        "dists=stable",
        "-s",
        &format!("keyring={key}"),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    s.cli(&["sync", "mir", "--wait"]).unwrap();
    let packages = || get(&s.url("/mir/dists/stable/main/binary-amd64/Packages"), None).1;
    assert!(packages().contains("Package: two"));
    s.cli(&[
        "repo",
        "set",
        "mir",
        &format!("source={}", s.url("/behind/")),
    ])
    .unwrap();
    let err = s.cli(&["sync", "mir", "--wait"]).unwrap_err();
    assert!(err.contains("older than the one served"), "{err}");
    assert!(packages().contains("Package: two"));
    s.cli(&["repo", "set", "mir", "allow_older=true"]).unwrap();
    s.cli(&["sync", "mir", "--wait"]).unwrap();
    let p = packages();
    assert!(
        p.contains("Package: one") && !p.contains("Package: two"),
        "{p}"
    );
}

/// What a sync leaves while it runs (a partial download) is not served
/// from a mirror's tree, nor listed.
#[test]
fn mirror_trees_hide_partial_files() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "mir",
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
    let dir = s
        .dir
        .path()
        .join("data/storages/main/trees/mir/pool/main/f");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f_1_amd64.deb"), "whole").unwrap();
    std::fs::write(dir.join("f_1_amd64.deb.pkgpod-part"), "half").unwrap();
    // A replacement waiting for its dist to switch.
    std::fs::write(dir.join("f_1_amd64.deb.pkgpod-next"), "other").unwrap();
    assert_eq!(get(&s.url("/mir/pool/main/f/f_1_amd64.deb"), None).0, 200);
    for name in ["f_1_amd64.deb.pkgpod-part", "f_1_amd64.deb.pkgpod-next"] {
        assert_eq!(
            get(&s.url(&format!("/mir/pool/main/f/{name}")), None).0,
            404,
            "{name}"
        );
    }
    let (st, list) = get(&s.url("/mir/pool/main/f/"), None);
    assert_eq!(st, 200);
    assert!(
        list.contains("f_1_amd64.deb")
            && !list.contains("pkgpod-part")
            && !list.contains("pkgpod-next"),
        "{list}"
    );
    // Served with the types a hosted repository gives them.
    let dist = s.dir.path().join("data/storages/main/trees/mir/dists/x");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(dist.join("InRelease"), "Origin: x\n").unwrap();
    let ty = |path: &str| {
        let r = reqwest::blocking::get(s.url(path)).unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        r.headers()["content-type"].to_str().unwrap().to_string()
    };
    assert_eq!(ty("/mir/dists/x/InRelease"), "text/plain; charset=utf-8");
    assert_eq!(
        ty("/mir/pool/main/f/f_1_amd64.deb"),
        "application/vnd.debian.binary-package"
    );
    // A files mirror keeps the types of names the table does not have.
    s.cli(&[
        "repo",
        "create",
        "fm",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:9/",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let fm = s.dir.path().join("data/storages/main/trees/fm");
    std::fs::create_dir_all(&fm).unwrap();
    std::fs::write(fm.join("logo.png"), "png").unwrap();
    std::fs::write(fm.join("notes.txt"), "notes").unwrap();
    assert_eq!(ty("/fm/logo.png"), "image/png");
    assert_eq!(ty("/fm/notes.txt"), "text/plain; charset=utf-8");
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let (st, tree) = get(
        &format!("{}/api/v1/repos/mir/tree?path=pool/main/f", s.api),
        Some(("admin", pw.trim())),
    );
    assert_eq!(st, 200);
    assert!(
        tree.contains("f_1_amd64.deb") && !tree.contains("pkgpod-part"),
        "{tree}"
    );
}

/// A mirror's pool file is asked again by caches in front (a sync may
/// put other content at its name), cheaply by its ETag; its by-hash
/// files are kept.
#[test]
fn mirror_pool_files_are_revalidated() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "mir",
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
    let tree = s.dir.path().join("data/storages/main/trees/mir");
    let pool = tree.join("pool/main/f");
    std::fs::create_dir_all(&pool).unwrap();
    std::fs::write(pool.join("f_1_amd64.deb"), "one").unwrap();
    let hash = "0".repeat(64);
    let by_hash = tree.join("dists/x/main/binary-amd64/by-hash/SHA256");
    std::fs::create_dir_all(&by_hash).unwrap();
    std::fs::write(by_hash.join(&hash), "index").unwrap();
    let c = reqwest::blocking::Client::new();
    let fetch = |path: &str, inm: Option<&str>| {
        let mut r = c.get(s.url(path));
        if let Some(e) = inm {
            r = r.header("if-none-match", e);
        }
        seen(r.send().unwrap())
    };
    let deb = "/mir/pool/main/f/f_1_amd64.deb";
    let r = fetch(deb, None);
    assert_eq!((r.status, r.cache.as_str()), (200, "no-cache"));
    assert!(!r.etag.is_empty());
    // The 304 says so too, so a cache that kept the file under an older
    // rule learns the new one.
    for inm in [r.etag.clone(), format!("W/{}", r.etag)] {
        let r = fetch(deb, Some(&inm));
        assert_eq!((r.status, r.cache.as_str()), (304, "no-cache"), "{inm}");
    }
    let r = fetch(
        &format!("/mir/dists/x/main/binary-amd64/by-hash/SHA256/{hash}"),
        None,
    );
    assert_eq!(
        (r.status, r.cache.as_str()),
        (200, "public, max-age=31536000, immutable")
    );
}

/// Ended jobs past jobs_days go with their logs (each repository's
/// newest ten stay); logs are in backups.
#[test]
fn job_logs_are_pruned_and_backed_up() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "m",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:1/x/",
    ])
    .unwrap();
    // One real job, and twelve more as the server would have recorded them.
    let _ = s.cli(&["sync", "m", "--wait"]);
    let logs = s.dir.path().join("data/jobs");
    for i in 0..12 {
        sql(
            &s,
            "INSERT INTO jobs (repo, kind, state, actor, created, started, finished, summary)
             SELECT 'm', 'sync', 'failed', 'admin', created, started, finished, 'old' FROM jobs LIMIT 1",
        );
        let id = s.json(&["jobs", "m"])[0]["id"].as_i64().unwrap();
        std::fs::write(logs.join(format!("{id}.log")), format!("log {i}")).unwrap();
    }
    let count = || std::fs::read_dir(&logs).unwrap().count();
    assert_eq!(count(), 13);
    std::fs::write(logs.join("99999.log"), "a job long gone").unwrap();
    // Nothing is old yet.
    let out = s.cli(&["cleanup"]).unwrap();
    assert!(out.contains("(job logs): applied 0 jobs"), "{out}");
    assert_eq!(count(), 13, "only the orphan went");
    // Old: all but the newest ten go, logs too.
    sql(&s, "UPDATE jobs SET finished = finished - 100 * 86400");
    let out = s.cli(&["settings", "--jobs-days", "30"]).unwrap();
    assert!(out.contains("jobs_days = 30"), "{out}");
    let out = s.cli(&["cleanup"]).unwrap();
    assert!(
        out.contains("(job logs): applied 3 jobs older than 30 days"),
        "{out}"
    );
    assert_eq!(s.json(&["jobs", "m"]).as_array().unwrap().len(), 10);
    assert_eq!(count(), 10);
    // 0 keeps all.
    s.cli(&["settings", "--jobs-days", "0"]).unwrap();
    let out = s.cli(&["cleanup"]).unwrap();
    assert!(out.contains("(job logs): nothing 0 jobs"), "{out}");
    // A backup has the logs; a restore brings them back.
    let backup = s.dir.path().join("backup");
    let (ok, out) = s.admin(&["backup", backup.to_str().unwrap()]);
    assert!(ok, "{out}");
    assert_eq!(std::fs::read_dir(backup.join("jobs")).unwrap().count(), 10);
    let id = s.json(&["jobs", "m"])[0]["id"].as_i64().unwrap();
    assert_eq!(
        std::fs::read(backup.join(format!("jobs/{id}.log"))).unwrap(),
        std::fs::read(logs.join(format!("{id}.log"))).unwrap()
    );
}

/// The console's stream of a job's log passes a line longer than one
/// read in pieces that end at a character's end, and goes on after it.
#[test]
fn job_log_stream_passes_a_line_longer_than_a_read() {
    use std::io::Write;
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "m",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        "source=http://127.0.0.1:1/x/",
    ])
    .unwrap();
    let _ = s.cli(&["sync", "m", "--wait"]);
    let id = s.json(&["jobs", "m"])[0]["id"].as_i64().unwrap();
    let log = s.dir.path().join(format!("data/jobs/{id}.log"));
    let from = std::fs::metadata(&log).unwrap().len();
    // Over 1 MiB of 3-byte characters: a read of 1 MiB ends inside one.
    let long = format!("LONG {}\n", "가".repeat(400_000));
    let added = format!("{long}after the long line\n");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(added.as_bytes())
        .unwrap();
    let size = from + added.len() as u64;
    let (_, sid, _) = console_session(&s, "long", "long-password");
    let c = reqwest::blocking::Client::new();
    // (event, id, data) as a browser reads them.
    let stream = |last: Option<u64>| -> Vec<(String, u64, String)> {
        let mut r = c
            .get(format!("{}/jobs/{id}/stream?from={from}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"));
        if let Some(n) = last {
            r = r.header("last-event-id", n.to_string());
        }
        let text = r.send().unwrap().text().unwrap();
        text.split("\n\n")
            .filter(|e| !e.trim().is_empty())
            .map(|e| {
                let (mut ev, mut at, mut data) = (String::new(), 0, Vec::new());
                for l in e.lines() {
                    if let Some(v) = l.strip_prefix("event: ") {
                        ev = v.to_string();
                    } else if let Some(v) = l.strip_prefix("id: ") {
                        at = v.parse().unwrap();
                    } else if let Some(v) = l.strip_prefix("data:") {
                        data.push(v.strip_prefix(' ').unwrap_or(v));
                    }
                }
                (ev, at, data.join("\n"))
            })
            .collect()
    };
    let all = stream(None);
    let pieces: Vec<_> = all.iter().filter(|e| e.0 == "log").collect();
    let text: String = pieces.iter().map(|e| e.2.as_str()).collect();
    let seen: Vec<_> = all.iter().map(|e| (&e.0, e.1, e.2.len())).collect();
    assert!(
        text == added,
        "{} of {} bytes: {seen:?}",
        text.len(),
        added.len()
    );
    assert!(pieces.len() >= 2, "{}", pieces.len());
    let first = pieces[0];
    assert!(first.1 - from < 1 << 20, "{}", first.1 - from);
    assert!(first.2.starts_with("LONG 가") && !first.2.contains('\n'));
    assert!(!text.contains('\u{fffd}'));
    assert_eq!(pieces.last().unwrap().1, size);
    let end = all.last().unwrap();
    assert_eq!((end.0.as_str(), end.2.as_str()), ("end", "failed"));
    // A browser coming back goes on from the piece it had.
    let again = stream(Some(first.1));
    let rest: String = again
        .iter()
        .filter(|e| e.0 == "log")
        .map(|e| e.2.as_str())
        .collect();
    assert!(rest == added[(first.1 - from) as usize..], "{}", rest.len());
    assert_eq!(again.last().unwrap().0, "end");
}

/// Syncs on one storage wait for a slot (syncs_per_storage).
#[test]
fn syncs_wait_for_a_slot_on_their_storage() {
    let s = Server::start();
    let up = slow_files(Duration::from_secs(2));
    for m in ["m1", "m2", "m3"] {
        s.cli(&[
            "repo",
            "create",
            m,
            "-f",
            "files",
            "-k",
            "mirror",
            "-s",
            &format!("source={up}/{m}/"),
        ])
        .unwrap();
    }
    let out = s.cli(&["settings", "--syncs-per-storage", "1"]).unwrap();
    assert!(out.contains("syncs_per_storage = 1"), "{out}");
    let job = |m: &str| -> i64 {
        let out = s.cli(&["sync", m]).unwrap();
        out.split_whitespace().nth(1).unwrap().parse().unwrap()
    };
    let (j1, j2, j3) = (job("m1"), job("m2"), job("m3"));
    let state = |id: i64| -> String {
        let all = s.json(&["jobs"]);
        all.as_array()
            .unwrap()
            .iter()
            .find(|j| j["id"] == json!(id))
            .map(|j| j["state"].as_str().unwrap().to_string())
            .unwrap()
    };
    // One runs; the others wait, queued, and say why.
    let t = Instant::now();
    while state(j2) != "queued" || state(j3) != "queued" {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "{} {}",
            state(j2),
            state(j3)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(state(j1), "running");
    let log = s.cli(&["job", &j2.to_string()]).unwrap();
    assert!(
        log.contains("waiting: 1 syncs run on storage main at once"),
        "{log}"
    );
    // The console's stream of a waiting job says when it starts.
    let (_, sid, _) = console_session(&s, "slots", "slots-password");
    let url = format!("{}/jobs/{j2}/stream", s.api);
    let follow = std::thread::spawn(move || {
        let c = reqwest::blocking::Client::builder()
            .timeout(None)
            .build()
            .unwrap();
        let r = c.get(url).header("cookie", format!("pkgpod_session={sid}"));
        r.send().unwrap().text().unwrap()
    });
    // A queued job can be cancelled; the rest go one after another.
    s.cli(&["job", &j3.to_string(), "--cancel"]).unwrap();
    let t = Instant::now();
    while state(j1) != "ok" || state(j2) != "ok" || state(j3) != "cancelled" {
        assert!(
            t.elapsed() < Duration::from_secs(40),
            "{} {} {}",
            state(j1),
            state(j2),
            state(j3)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let jobs = s.json(&["jobs"]);
    let f = |id: i64, k: &str| {
        jobs.as_array()
            .unwrap()
            .iter()
            .find(|j| j["id"] == json!(id))
            .unwrap()[k]
            .as_i64()
            .unwrap()
    };
    assert!(f(j2, "started") >= f(j1, "finished"), "{jobs}");
    let seen = follow.join().unwrap();
    let at = |e: &str| seen.find(e).unwrap_or_else(|| panic!("{e}: {seen}"));
    let (queued, running) = (
        at("event: state\ndata: queued"),
        at("event: state\ndata: running"),
    );
    assert!(
        queued < running && running < at("event: end\ndata: ok"),
        "{seen}"
    );
    // 0: no limit.
    s.cli(&["settings", "--syncs-per-storage", "0"]).unwrap();
    let (a, b) = (job("m1"), job("m2"));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!((state(a), state(b)), ("running".into(), "running".into()));
    let e = s
        .cli(&["settings", "--syncs-per-storage", "99"])
        .unwrap_err();
    assert!(e.contains("0 (no limit) to 64"), "{e}");
}

#[test]
fn files_mirror_and_import_over_http_listings() {
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "src",
        "-f",
        "files",
        "-s",
        "visibility=public",
        "-s",
        "overwrite=true",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "src", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let c = reqwest::blocking::Client::new();
    let put = |path: &str, body: &[u8]| {
        let r = c
            .put(s.url(&format!("/src/{path}")))
            .basic_auth("token", Some(&tok))
            .body(body.to_vec())
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{path}: {}", r.text().unwrap());
    };
    put("iso/a.iso", &vec![1u8; 300_000]);
    put("iso/b.iso", b"bbb");
    put("docs/read me.txt", b"spaces in names");
    put(".treeinfo", b"[general]\n");

    let source = format!("source={}", s.url("/src/"));
    s.cli(&[
        "repo",
        "create",
        "m",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        &source,
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let out = s.cli(&["sync", "m", "--wait"]).unwrap();
    assert!(out.contains("4 file(s) transferred"), "{out}");
    assert_eq!(
        get(&s.url("/m/docs/read%20me.txt"), None).1,
        "spaces in names"
    );
    assert_eq!(get(&s.url("/m/.treeinfo"), None).1, "[general]\n");
    let (_, listing) = get(&s.url("/m/"), None);
    assert!(listing.contains(".treeinfo"), "{listing}");
    // Nothing changed upstream: nothing is fetched.
    let out = s.cli(&["sync", "m", "--wait"]).unwrap();
    assert!(out.contains("0 file(s) transferred"), "{out}");
    assert!(out.contains("4 unchanged"), "{out}");
    // Changes upstream are followed, deletions too.
    put("iso/b.iso", b"bbb, newer");
    s.cli(&["rm", "src", "docs", "-y"]).unwrap();
    let out = s.cli(&["sync", "m", "--wait"]).unwrap();
    assert!(out.contains("1 file(s) transferred"), "{out}");
    assert_eq!(get(&s.url("/m/iso/b.iso"), None).1, "bbb, newer");
    assert_eq!(get(&s.url("/m/docs/read%20me.txt"), None).0, 404);
    // What the engine keeps for itself is not served.
    let tree = s.dir.path().join("data/storages/main/trees/m");
    std::fs::write(tree.join("x.iso.pkgpod-part"), "partial").unwrap();
    assert_eq!(get(&s.url("/m/x.iso.pkgpod-part"), None).0, 404);
    assert!(!get(&s.url("/m/"), None).1.contains("pkgpod-part"));
    // Links in a received tree: within it served, out of it not.
    let secret = s.dir.path().join("data/admin-password");
    std::os::unix::fs::symlink(&secret, tree.join("leak")).unwrap();
    std::os::unix::fs::symlink("../../../admin-password", tree.join("iso/up")).unwrap();
    std::os::unix::fs::symlink("iso/b.iso", tree.join("inner")).unwrap();
    assert_eq!(get(&s.url("/m/leak"), None).0, 404);
    assert_eq!(get(&s.url("/m/iso/up"), None).0, 404);
    assert_eq!(get(&s.url("/m/inner"), None).1, "bbb, newer");
    let (_, listing) = get(&s.url("/m/"), None);
    assert!(
        listing.contains("inner") && !listing.contains("leak"),
        "{listing}"
    );
    // Notes in a received tree are rendered; through a link they are not.
    std::fs::write(tree.join(".HEADER.md"), "# Mirrored *files*").unwrap();
    std::os::unix::fs::symlink(&secret, tree.join("iso/.HEADER.md")).unwrap();
    let (_, listing) = get(&s.url("/m/"), None);
    assert!(
        listing.contains("<section class=\"note head\"><h1>Mirrored <em>files</em></h1>"),
        "{listing}"
    );
    let (_, iso) = get(&s.url("/m/iso/"), None);
    assert!(!iso.contains("class=\"note"), "{iso}");
    std::fs::remove_file(tree.join("iso/.HEADER.md")).unwrap();
    std::os::unix::fs::symlink(s.dir.path().join("data"), tree.join("datadir")).unwrap();
    assert!(
        s.cli(&["ls", "m", "datadir"]).is_err(),
        "a linked directory out of the tree"
    );
    let ls = s.cli(&["ls", "m", ""]).unwrap();
    assert!(
        ls.contains(".treeinfo") && !ls.contains("leak") && !ls.contains("datadir"),
        "{ls}"
    );

    // Import into a hosted repository: one version, under a path.
    s.cli(&["repo", "create", "copy", "-f", "files"]).unwrap();
    let out = s
        .cli(&[
            "import",
            "copy",
            &s.url("/src/"),
            "--path",
            "upstream",
            "--wait",
        ])
        .unwrap();
    assert!(out.contains("imported 3 file(s)"), "{out}");
    let v = s.json(&["versions", "copy"]);
    assert_eq!(v.as_array().unwrap().len(), 2, "made, then imported: {v}");
    let ls = s.cli(&["ls", "copy", "upstream/iso"]).unwrap();
    assert!(ls.contains("a.iso") && ls.contains("b.iso"), "{ls}");
    // The upstream's times come along.
    let up_lm = c.head(s.url("/src/iso/a.iso")).send().unwrap().headers()["last-modified"]
        .to_str()
        .unwrap()
        .to_string();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let r = c
        .head(s.url("/copy/upstream/iso/a.iso"))
        .basic_auth("admin", Some(pw.trim()))
        .send()
        .unwrap_or_else(|e| panic!("{e:?}"));
    let st = r.status().as_u16();
    let hs = format!("{:?}", r.headers());
    let copy_lm = r
        .headers()
        .get("last-modified")
        .unwrap_or_else(|| panic!("{st} {hs}"))
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(up_lm, copy_lm);

    // From a directory on the server: read where it is, excludes and
    // links left out, times kept.
    let local = s.dir.path().join("local-tree");
    std::fs::create_dir_all(local.join("docs/old")).unwrap();
    std::fs::write(local.join("README"), "read me\n").unwrap();
    std::fs::write(local.join("docs/guide.txt"), "guide\n").unwrap();
    std::fs::write(local.join("docs/old/gone.txt"), "old\n").unwrap();
    std::fs::write(local.join("docs/x.tmp"), "tmp\n").unwrap();
    std::os::unix::fs::symlink(&secret, local.join("docs/leak")).unwrap();
    let t = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000);
    std::fs::File::options()
        .write(true)
        .open(local.join("README"))
        .unwrap()
        .set_modified(t)
        .unwrap();
    let before = tree_files(&local);
    let out = s
        .cli(&[
            "import",
            "copy",
            local.to_str().unwrap(),
            "--path",
            "local",
            "--exclude",
            "*.tmp",
            "--exclude",
            "/docs/old/",
            "--wait",
        ])
        .unwrap();
    assert!(out.contains("imported 2 file(s)"), "{out}");
    let ls = s.cli(&["ls", "copy", "local/docs"]).unwrap();
    assert!(
        ls.contains("guide.txt")
            && !ls.contains("x.tmp")
            && !ls.contains("old")
            && !ls.contains("leak"),
        "{ls}"
    );
    let r = c
        .head(s.url("/copy/local/README"))
        .basic_auth("admin", Some(pw.trim()))
        .send()
        .unwrap();
    assert_eq!(
        r.headers()["last-modified"].to_str().unwrap(),
        "Fri, 14 Jul 2017 02:40:00 GMT"
    );
    assert_eq!(
        tree_files(&local),
        before,
        "the directory is left as it was"
    );
    let job = &s.json(&["jobs", "copy"])[0];
    let log = s.json(&["job", &job["id"].to_string()]);
    assert!(
        log["log"]
            .as_str()
            .unwrap()
            .contains("left out 1 symbolic link(s)"),
        "{log}"
    );
}

/// A mirror's directory that cannot be read is an error, not an empty
/// listing: 500, with a text that names no path of the server's (its
/// log does). Readable again, it is listed; one that is not there is
/// not found, as before.
#[test]
fn mirror_listing_that_cannot_be_read_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "src",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let f = s.dir.path().join("hello.txt");
    std::fs::write(&f, "hello").unwrap();
    s.cli(&[
        "upload",
        "src",
        f.to_str().unwrap(),
        "-s",
        "path=iso/hello.txt",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "m",
        "-f",
        "files",
        "-k",
        "mirror",
        "-s",
        &format!("source={}", s.url("/src/")),
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let out = s.cli(&["sync", "m", "--wait"]).unwrap();
    assert!(out.contains("1 file(s) transferred"), "{out}");
    let (st, page) = get(&s.url("/m/iso/"), None);
    assert!(st == 200 && page.contains("hello.txt"), "{st}: {page}");
    let iso = s.dir.path().join("data/storages/main/trees/m/iso");
    let c = reqwest::blocking::Client::new();
    std::fs::set_permissions(&iso, std::fs::Permissions::from_mode(0o000)).unwrap();
    let stopped = std::fs::read_dir(&iso).is_err();
    let r = c.get(s.url("/m/iso/")).send().unwrap();
    let head = c.head(s.url("/m/iso/")).send().unwrap();
    // Readable again before anything is asserted, for the directory to
    // be removed whatever the outcome.
    std::fs::set_permissions(&iso, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(stopped, "the tests run as a user whom mode 000 stops");
    let st = r.status().as_u16();
    let ct = r.headers().get("content-type").cloned();
    let body = r.text().unwrap();
    assert_eq!(st, 500, "{body}");
    assert_eq!(
        ct.as_ref().map(|v| v.to_str().unwrap()),
        Some("text/plain; charset=utf-8"),
        "{body}"
    );
    let dir = s.dir.path().to_str().unwrap();
    assert!(
        !body.contains(dir) && !body.contains("storages") && !body.contains("trees"),
        "{body}"
    );
    assert_eq!(head.status().as_u16(), 500);
    let (st, page) = get(&s.url("/m/iso/"), None);
    assert!(st == 200 && page.contains("hello.txt"), "{st}: {page}");
    assert_eq!(get(&s.url("/m/nothere/"), None).0, 404);
}

#[test]
fn a_large_directory_survives_garbage_collection() {
    let mut s = Server::start();
    s.cli(&[
        "repo",
        "create",
        "lots",
        "-f",
        "files",
        "-s",
        "visibility=public",
        "-s",
        "keep_versions=0",
    ])
    .unwrap();
    let dir = s.dir.path().join("lots");
    std::fs::create_dir_all(&dir).unwrap();
    let mut files = Vec::new();
    for i in 0..700 {
        let p = dir.join(format!("f{i:04}.txt"));
        std::fs::write(&p, format!("file {i}")).unwrap();
        files.push(p.to_string_lossy().to_string());
    }
    let mut args = vec!["upload", "lots"];
    args.extend(files.iter().map(String::as_str));
    args.extend(["-s", "path=many/"]);
    s.cli(&args).unwrap();
    // A second version, so the first one's objects become garbage.
    let extra = dir.join("extra.txt");
    std::fs::write(&extra, "extra").unwrap();
    s.cli(&[
        "upload",
        "lots",
        extra.to_str().unwrap(),
        "-s",
        "path=many/",
    ])
    .unwrap();
    let out = s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    assert!(out.contains("objects"), "{out}");
    // Read back cold, from what the collection left.
    s.restart();
    for i in [0, 345, 699] {
        let (st, body) = get(&s.url(&format!("/lots/many/f{i:04}.txt")), None);
        assert_eq!((st, body), (200, format!("file {i}")));
    }
    let (_, listing) = get(&s.url("/lots/many/"), None);
    assert!(listing.contains("f0699.txt") && listing.contains("extra.txt"));
}

#[test]
fn admin_check_finds_what_is_missing() {
    let s = Server::start();
    s.cli(&["repo", "create", "f", "-f", "files"]).unwrap();
    let d = s.dir.path().join("src");
    std::fs::create_dir_all(&d).unwrap();
    for (n, body) in [("a.txt", "alpha"), ("b.txt", "bravo"), ("c.txt", "charlie")] {
        std::fs::write(d.join(n), body).unwrap();
        s.cli(&["upload", "f", d.join(n).to_str().unwrap()])
            .unwrap();
    }
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && out.contains("ok"), "{out}");
    let blob = |body: &str| {
        let h = pkgpod_deb::hash::hash_bytes(body.as_bytes()).sha256;
        s.dir
            .path()
            .join(format!("data/storages/main/store/{}/{h}", &h[..2]))
    };
    // A blob gone.
    std::fs::remove_file(blob("alpha")).unwrap();
    let (ok, out) = s.admin(&["check"]);
    assert!(!ok && out.contains("is missing from the store"), "{out}");
    std::fs::write(blob("alpha"), "alpha").unwrap();
    // A blob changed in place, same size: only a deep check sees it.
    std::fs::write(blob("bravo"), "BRAVO").unwrap();
    assert!(s.admin(&["check"]).0);
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(!ok && out.contains("does not have that sha256"), "{out}");
    std::fs::write(blob("bravo"), "bravo").unwrap();
    assert!(s.admin(&["check", "--deep"]).0);
    // A tree object gone.
    let db = rusqlite_like_delete(&s.dir.path().join("data/pkgpod.db"));
    let (ok, out) = s.admin(&["check"]);
    assert!(!ok && out.contains("missing"), "{db} {out}");
}

/// Deletes one tree object (the oldest non-empty one); its id.
fn rusqlite_like_delete(db: &Path) -> String {
    let c = rusqlite::Connection::open(db).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let id: Vec<u8> = c
        .query_row(
            "SELECT id FROM objects WHERE length(data) > 2 ORDER BY created LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    c.execute("DELETE FROM objects WHERE id = ?1", [&id])
        .unwrap();
    id.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn backup_while_working_then_restore() {
    if !have("dpkg-deb") || !have("gpg") || !have("apt-get") {
        return;
    }
    let mut s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    s.cli(&["repo", "create", "ppa", "-s", "visibility=public"])
        .unwrap();
    s.cli(&["op", "ppa", "dist-set", "name=stable", "-y"])
        .unwrap();
    s.cli(&[
        "repo",
        "create",
        "f",
        "-f",
        "files",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    // An Alpine repository: its index is signed with the server's RSA
    // key, which must come back with the data.
    s.cli(&[
        "repo",
        "create",
        "alp",
        "-f",
        "apk",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let apk_dir = s.dir.path().to_path_buf();
    let apk_file = |name: &str| {
        let p = apk_dir.join(format!("{name}-1.0-r0.apk"));
        let apk = pkgpod_apk::testutil::make_apk(name, "1.0-r0", "x86_64", ("usr/bin/x", b"x"));
        std::fs::write(&p, apk).unwrap();
        p
    };
    s.cli(&["upload", "alp", apk_file("kept-apk").to_str().unwrap()])
        .unwrap();
    let alp = s.url("/alp/");
    let rsa_key = || {
        let (_, listing) = get(&alp, None);
        let name = listing
            .split(['"', '>', '<', '/'])
            .find(|w| w.starts_with("pkgpod-") && w.ends_with(".rsa.pub"))
            .unwrap_or_else(|| panic!("no key in {listing}"))
            .to_string();
        let (_, pem) = get(&format!("{alp}{name}"), None);
        (name, pem)
    };
    let rsa_before = rsa_key();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let one = build_deb(&debs, "kept", "1.0", "amd64", "xz", "");
    s.cli(&["upload", "ppa", one.to_str().unwrap()]).unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "f", "--write"])
        .unwrap()
        .trim()
        .to_string();
    // Uploads go on during the backup.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (stop, url, tok) = (stop.clone(), s.url("/f/"), tok.clone());
        std::thread::spawn(move || {
            let c = reqwest::blocking::Client::new();
            let mut n = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = c
                    .put(format!("{url}b{n}.bin"))
                    .basic_auth("token", Some(&tok))
                    .body(vec![n as u8; 30_000])
                    .send();
                n += 1;
            }
            n
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    let backup = s.dir.path().join("backup");
    let (ok, out) = s.admin(&["backup", backup.to_str().unwrap()]);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(writer.join().unwrap() > 0);
    assert!(ok, "{out}");
    assert!(!out.contains("missing"), "{out}");
    assert!(
        !backup.join("admin-password").exists(),
        "no secrets but the keys"
    );

    // The machine is lost: restore elsewhere and serve from there.
    let _ = s.child.kill();
    let _ = s.child.wait();
    let d2 = s.dir.path().join("restored");
    let cfg2 = s.dir.path().join("restored.toml");
    let mport = free_port();
    std::fs::write(
        &cfg2,
        format!(
            "data_dir = \"{}\"\nlisten = \"127.0.0.1:{mport}\"\nlog = \"warn\"\n",
            d2.display()
        ),
    )
    .unwrap();
    let admin2 = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
            .arg("admin")
            .arg("-c")
            .arg(&cfg2)
            .args(args)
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
    };
    let (ok, out) = admin2(&["restore", backup.to_str().unwrap()]);
    assert!(ok, "{out}");
    // The restored database and keys are copies: what the server writes
    // never reaches the backup (blobs may be shared, being immutable).
    {
        use std::os::unix::fs::MetadataExt;
        let ino = |p: &Path| std::fs::metadata(p).unwrap().ino();
        assert_ne!(ino(&backup.join("pkgpod.db")), ino(&d2.join("pkgpod.db")));
        for k in std::fs::read_dir(backup.join("keys")).unwrap().flatten() {
            assert_ne!(ino(&k.path()), ino(&d2.join("keys").join(k.file_name())));
        }
    }
    let (ok, out) = admin2(&["check", "--deep"]);
    assert!(ok, "{out}");
    s.child = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .args(["serve", "-c"])
        .arg(&cfg2)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    // Its management listener is on another port, which the saved login
    // does not know: no reason asked of it.
    s.wait_listening(s.serve_port, None);
    // The RSA key came back: the same, and new indexes are signed with it.
    assert_eq!(rsa_key(), rsa_before);
    let admin_pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let r = reqwest::blocking::Client::new()
        .put(s.url("/alp/upload"))
        .basic_auth("admin", Some(admin_pw.trim()))
        .body(std::fs::read(apk_file("after-apk")).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    assert_eq!(rsa_key(), rsa_before);
    // apt reads it with the key it had.
    let (_, key) = get(&s.url("/ppa/key.asc"), None);
    let a = apt_dir(s.dir.path(), "apt-restored", &s.url("/ppa/"), &key);
    let out = apt(&a, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = apt(&a, &["download", "kept"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // An index changed within the second a client last fetched it is not
    // "not modified" to that client.
    let c = reqwest::blocking::Client::new();
    let r = c.get(s.url("/ppa/dists/stable/InRelease")).send().unwrap();
    let ims = r
        .headers()
        .get("last-modified")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_else(httpdate_now);
    assert_eq!(r.headers()["content-security-policy"], "sandbox");
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    let before = r.text().unwrap();
    // And takes uploads, signed with that key.
    let two = build_deb(&debs, "after", "1.0", "amd64", "xz", "");
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let r = reqwest::blocking::Client::new()
        .put(s.url("/ppa/after_1.0_amd64.deb"))
        .basic_auth("admin", Some(pw.trim()))
        .body(std::fs::read(&two).unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
    let r = c
        .get(s.url("/ppa/dists/stable/InRelease"))
        .header("if-modified-since", &ims)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "If-Modified-Since {ims}");
    assert_ne!(r.text().unwrap(), before);
    let out = apt(&a, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = apt(&a, &["download", "after"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A restore never goes over data.
    assert!(!admin2(&["restore", backup.to_str().unwrap()]).0);
}

/// A dump of one server taken in by a new one, on new data: the same
/// repositories, served and signed as before; a storage elsewhere taken
/// over where it is, main's blobs taken from the old store.
#[test]
fn export_then_import_elsewhere() {
    if !have("dpkg-deb") || !have("apt-get") || !have("python3") {
        return;
    }
    let mut s = Server::start();
    s.cli(&[
        "key",
        "generate",
        "main",
        "pkgpod e2e <e2e@example.invalid>",
    ])
    .unwrap();
    let hdd = s.dir.path().join("hdd");
    std::fs::create_dir_all(&hdd).unwrap();
    s.cli(&["storage", "set", "hdd", hdd.to_str().unwrap()])
        .unwrap();
    // Debian, signed with the key; Alpine, with the server's RSA key;
    // files on the other storage, with a link; PyPI, whose metadata
    // files are blobs the entries name.
    s.cli(&["repo", "create", "ppa", "-s", "visibility=public"])
        .unwrap();
    s.cli(&["op", "ppa", "dist-set", "name=stable", "-y"])
        .unwrap();
    let debs = s.dir.path().join("debs");
    std::fs::create_dir_all(&debs).unwrap();
    let deb = build_deb(&debs, "kept", "1.0", "amd64", "xz", "");
    s.cli(&["upload", "ppa", deb.to_str().unwrap()]).unwrap();
    s.cli(&["label", "ppa", "first"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "alp",
        "-f",
        "apk",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let apk = s.dir.path().join("kept-1.0-r0.apk");
    std::fs::write(
        &apk,
        pkgpod_apk::testutil::make_apk("kept", "1.0-r0", "x86_64", ("usr/bin/x", b"x")),
    )
    .unwrap();
    s.cli(&["upload", "alp", apk.to_str().unwrap()]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "f",
        "-f",
        "files",
        "--storage",
        "hdd",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tool = s.dir.path().join("tool.tar.gz");
    std::fs::write(&tool, "tool 1.0").unwrap();
    s.cli(&[
        "upload",
        "f",
        tool.to_str().unwrap(),
        "-s",
        "path=tool/1.0/",
        "-s",
        "link=tool/latest",
    ])
    .unwrap();
    s.cli(&[
        "repo",
        "create",
        "py",
        "-f",
        "pypi",
        "-s",
        "visibility=public",
    ])
    .unwrap();
    let tok = s
        .cli(&["token", "create", "ci", "--repos", "py", "--write"])
        .unwrap()
        .trim()
        .to_string();
    let dists = s.dir.path().join("dists");
    std::fs::create_dir_all(&dists).unwrap();
    let whl = make_dist(&dists, "Foo.Bar_baz", "1.0", "wheel", "", 0);
    let (st, body) = twine_upload(&s.url("/py/"), Some(("__token__", &tok)), &whl);
    assert_eq!(st, 200, "{body}");
    s.cli_in(
        &["user", "add", "alice", "--password-stdin"],
        "alice password 1",
    )
    .unwrap();
    s.cli(&["grant", "set", "ppa", "user:alice", "read"])
        .unwrap();
    // Trust rules, with a user and without: made again by the commands
    // the import prints.
    s.cli(&[
        "trust",
        "add",
        "release",
        "--github",
        "example/project",
        "--ref",
        "refs/tags/v*",
        "--workflow",
        "release.yml",
        "--user",
        "alice",
        "--repos",
        "ppa,f",
        "--minutes",
        "20",
    ])
    .unwrap();
    s.cli(&[
        "trust",
        "add",
        "builds",
        "--github",
        "example/project",
        "--ref",
        "refs/heads/main",
        "--repos",
        "f",
        "--read-only",
    ])
    .unwrap();
    let rules = |s: &Server| {
        let mut v = s.json(&["trust", "list"]);
        for r in v.as_array_mut().unwrap() {
            let r = r.as_object_mut().unwrap();
            r.remove("created");
            r.remove("used");
        }
        v
    };
    let rules_before = rules(&s);
    assert_eq!(rules_before.as_array().unwrap().len(), 2);
    let served = |s: &Server| {
        [
            "/f/tool/latest/tool.tar.gz",
            "/py/files/foo-bar-baz/foo_bar_baz-1.0-py3-none-any.whl.metadata",
            "/py/simple/foo-bar-baz/",
        ]
        .map(|p| get(&s.url(p), None))
    };
    let before = served(&s);
    for (st, body) in &before {
        assert_eq!(*st, 200, "{body}");
    }
    let alp_key = |s: &Server| {
        let (_, listing) = get(&s.url("/alp/"), None);
        let name = listing
            .split(['"', '>', '<', '/'])
            .find(|w| w.starts_with("pkgpod-") && w.ends_with(".rsa.pub"))
            .unwrap_or_else(|| panic!("no key in {listing}"))
            .to_string();
        let (_, pem) = get(&s.url(&format!("/alp/{name}")), None);
        (name, pem)
    };
    let rsa_before = alp_key(&s);

    // Stopped, exported, taken in on new data.
    let _ = s.child.kill();
    let _ = s.child.wait();
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    let d2 = s.dir.path().join("new-data");
    let cfg2 = s.dir.path().join("new.toml");
    let mport = free_port();
    std::fs::write(
        &cfg2,
        format!(
            "data_dir = \"{}\"\nlisten = \"127.0.0.1:{mport}\"\nlog = \"warn\"\n",
            d2.display()
        ),
    )
    .unwrap();
    let admin2 = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
            .arg("admin")
            .arg("-c")
            .arg(&cfg2)
            .args(args)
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
    };
    let old_main = s.dir.path().join("data/storages/main/store");
    let (ok, out) = admin2(&[
        "import",
        dump.to_str().unwrap(),
        "--blobs-from",
        old_main.to_str().unwrap(),
    ]);
    assert!(ok, "{out}");
    let import_out = out.clone();
    for r in ["ppa", "alp", "f", "py"] {
        assert!(
            out.lines().any(
                |l| l.starts_with(&format!("{r} (hosted)")) && l.ends_with("the tree exported")
            ),
            "{r}: {out}"
        );
    }
    // The CLI login's and ci's.
    assert!(out.contains("to make again: 2 API token(s)"), "{out}");
    assert!(!out.contains("warning:"), "{out}");
    assert!(!d2.join("admin-password").exists());
    // Taken in once only.
    let (ok, out) = admin2(&["import", dump.to_str().unwrap()]);
    assert!(!ok && out.contains("new data directory"), "{out}");
    // A key that is not the one the dump names stops the import, which
    // says what is left.
    let bad = s.dir.path().join("bad-dump");
    assert!(
        Command::new("cp")
            .arg("-a")
            .arg(&dump)
            .arg(&bad)
            .status()
            .unwrap()
            .success()
    );
    let sj = bad.join("server.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&sj).unwrap()).unwrap();
    v["keys"][0]["fingerprint"] = "0000".into();
    std::fs::write(&sj, serde_json::to_vec(&v).unwrap()).unwrap();
    let cfg3 = s.dir.path().join("bad.toml");
    let d3 = s.dir.path().join("bad-data");
    std::fs::write(
        &cfg3,
        format!(
            "data_dir = \"{}\"\nlisten = \"127.0.0.1:{}\"\n",
            d3.display(),
            free_port()
        ),
    )
    .unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .args(["admin", "-c"])
        .arg(&cfg3)
        .args(["import", bad.to_str().unwrap()])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{err}");
    assert!(
        err.contains("fingerprint") && err.contains("half made"),
        "{err}"
    );
    let (ok, out) = admin2(&["check", "--deep"]);
    assert!(ok, "{out}");

    // Served from the new data on the old ports, by the old admin.
    s.api = format!("http://127.0.0.1:{mport}");
    s.child = Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .args(["serve", "-c"])
        .arg(&cfg2)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    s.wait_api();
    s.wait_listening(s.serve_port, Some("default"));
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    s.cli_in(&["login", "-u", "admin", "--password-stdin"], pw.trim())
        .unwrap();
    assert_eq!(served(&s), before);
    assert_eq!(alp_key(&s), rsa_before);
    // The trust rules are made again as the import said.
    assert_eq!(s.json(&["trust", "list"]), json!([]));
    let remake: Vec<&str> = import_out
        .lines()
        .filter_map(|l| l.strip_prefix("to make again: pkgpod trust add "))
        .collect();
    assert_eq!(remake.len(), 2, "{import_out}");
    for line in remake {
        let o = Command::new("sh")
            .arg("-c")
            .arg(format!("\"$PKGPOD\" trust add {line}"))
            .env("PKGPOD", env!("CARGO_BIN_EXE_pkgpod"))
            .env("XDG_CONFIG_HOME", s.dir.path().join("cfg"))
            .env("PKGPOD_URL", &s.api)
            .env_remove("PKGPOD_TOKEN")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{line}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert_eq!(rules(&s), rules_before);
    let grants = s.cli(&["grant", "list", "ppa"]).unwrap();
    assert!(grants.contains("alice"), "{grants}");
    let labels = s.cli(&["versions", "ppa"]).unwrap();
    assert!(labels.contains("first"), "{labels}");
    // apt reads the Debian repository with the key it had.
    let (_, key) = get(&s.url("/ppa/key.asc"), None);
    let a = apt_dir(s.dir.path(), "apt-imported", &s.url("/ppa/"), &key);
    let out = apt(&a, &["update"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = apt(&a, &["download", "kept"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The current time as an HTTP date (a client's If-Modified-Since).
fn httpdate_now() -> String {
    let o = Command::new("date")
        .args(["-u", "+%a, %d %b %Y %H:%M:%S GMT"])
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

#[test]
fn mirror_schedules_on_one_page() {
    let s = Server::start();
    let mk = |name: &str, public: bool| {
        s.cli(&[
            "repo",
            "create",
            name,
            "-k",
            "mirror",
            "-s",
            "source=http://127.0.0.1:9/",
            "-s",
            "dists=x",
            "-s",
            &visibility_of(public),
        ])
        .unwrap();
    };
    mk("open", true);
    mk("shut", false);
    // Set from the command line; a wrong one is refused and nothing of
    // the mirror changes.
    let out = s.cli(&["schedule", "set", "open", "0 */6 * * *"]).unwrap();
    assert!(out.contains("open: 0 */6 * * *"), "{out}");
    let e = s
        .cli(&["schedule", "set", "open", "every day"])
        .unwrap_err();
    assert!(e.contains("schedule"), "{e}");
    let r = s.json(&["repo", "show", "open"]);
    assert_eq!(r["settings"]["schedule"], "0 */6 * * *", "{r}");
    assert_eq!(r["settings"]["source"], "http://127.0.0.1:9/", "{r}");
    let l = s.cli(&["schedule", "list"]).unwrap();
    assert!(l.contains("0 */6 * * *") && l.contains("shut"), "{l}");
    // A day ahead: four syncs, one each six hours.
    let p = s.cli(&["schedule", "list", "--plan"]).unwrap();
    assert_eq!(p.lines().filter(|l| l.contains("open")).count(), 4, "{p}");

    // The console page: both, editable by an admin; saved through the
    // mirror's settings, the other settings as they were.
    let (c, sid, csrf) = console_session(&s, "ops", "ops-password");
    let page = || {
        c.get(format!("{}/schedules", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    let h = page();
    assert!(
        h.contains(r#"hx-post="/c/schedules/shut""#) && h.contains(r#"value="0 */6 * * *""#),
        "{h}"
    );
    let post = |path: &str, form: &[(&str, &str)]| {
        c.post(format!("{}{path}", s.api))
            .header("cookie", format!("pkgpod_session={sid}"))
            .header("x-csrf-token", &csrf)
            .form(form)
            .send()
            .unwrap()
    };
    let r = post("/c/schedules/shut", &[("schedule", "@daily")]);
    assert_eq!(r.headers()["hx-refresh"], "true");
    let r = s.json(&["repo", "show", "shut"]);
    assert_eq!(r["settings"]["schedule"], "@daily", "{r}");
    assert_eq!(r["settings"]["dists"], json!(["x"]), "{r}");
    let t = post("/c/schedules/shut", &[("schedule", "0 25 * * *")])
        .text()
        .unwrap();
    assert!(t.contains("schedule") && t.contains("25"), "{t}");
    assert_eq!(
        s.json(&["repo", "show", "shut"])["settings"]["schedule"],
        "@daily"
    );
    // As typed: the next times, or what is wrong.
    let pv = |e: &str| {
        c.get(format!("{}/c/schedules/preview", s.api))
            .query(&[("schedule", e)])
            .header("cookie", format!("pkgpod_session={sid}"))
            .send()
            .unwrap()
            .text()
            .unwrap()
    };
    assert!(pv("@hourly").contains("next: "), "{}", pv("@hourly"));
    assert!(pv("0 25 * * *").contains("not valid"));
    let anon = reqwest::blocking::get(format!("{}/c/schedules/preview?schedule=@hourly", s.api))
        .unwrap()
        .text()
        .unwrap();
    assert!(!anon.contains("next: "), "{anon}");

    // Readers see what they may read, and change nothing.
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["grant", "set", "shut", "user:dev", "read"])
        .unwrap();
    let api = reqwest::blocking::Client::new();
    let list = |auth: bool| {
        let mut r = api.get(format!("{}/api/v1/schedules", s.api));
        if auth {
            r = r.basic_auth("dev", Some("dev-password"));
        }
        r.send().unwrap().json::<Value>().unwrap()
    };
    let v = list(true);
    let names: Vec<_> = v["mirrors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["repo"].as_str().unwrap().to_string(),
                m["can_edit"] == true,
            )
        })
        .collect();
    assert_eq!(
        names,
        [("open".to_string(), false), ("shut".to_string(), false)],
        "{v}"
    );
    let v = list(false);
    assert_eq!(v["mirrors"].as_array().unwrap().len(), 1, "{v}");
    let r = api
        .patch(format!("{}/api/v1/repos/shut", s.api))
        .basic_auth("dev", Some("dev-password"))
        .json(&json!({"settings": {"schedule": ""}}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // Paused: the schedules stay, nothing is planned or next.
    s.cli(&["schedule", "pause"]).unwrap();
    let v = s.json(&["schedule", "list"]);
    assert_eq!(v["paused"], true);
    assert!(v["planned"].as_array().unwrap().is_empty(), "{v}");
    assert!(
        v["mirrors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["next"].is_null()),
        "{v}"
    );
    assert_eq!(
        s.json(&["repo", "show", "open"])["settings"]["schedule"],
        "0 */6 * * *"
    );
    assert!(page().contains("Schedules are paused"));
    let st = s.cli(&["settings"]).unwrap();
    assert!(st.contains("schedules_paused = true"), "{st}");
    let st = api
        .get(format!("{}/api/v1/repos/open/status", s.api))
        .send()
        .unwrap()
        .json::<Value>()
        .unwrap();
    assert!(
        st["sync"].is_object() && st["sync"]["next"].is_null(),
        "{st}"
    );
    s.cli(&["schedule", "resume"]).unwrap();
    let v = s.json(&["schedule", "list"]);
    assert_eq!(v["paused"], false);
    assert_eq!(
        v["planned"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["repo"] == "open")
            .count(),
        4
    );
}
