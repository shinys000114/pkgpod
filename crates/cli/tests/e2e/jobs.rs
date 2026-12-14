// SPDX-License-Identifier: AGPL-3.0-only

//! Jobs: mirrors, syncs, imports and exports, cleanup, backups and job
//! logs.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pkgpod_deb::testutil::{build_deb, have};
use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;
use crate::server::{admin_of, serve, write_config};

/// A repository's file count in its status.
fn st_files(s: &Server, repo: &str) -> i64 {
    s.json(&["status", repo])["files"].as_i64().unwrap_or(-1)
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

/// Generates the signing key `name`.
fn key(s: &Server, name: &str) {
    let uid = format!("{name} <{name}@example.invalid>");
    s.cli(&["key", "generate", name, &uid]).unwrap();
}

/// A public Debian repository `name` with the dist that `dist` (what
/// `op dist-set` takes) makes.
fn public_deb(s: &Server, name: &str, dist: &str) {
    s.add_repo(&format!("{name} deb visibility=public"));
    s.pkgpod(&format!("op {name} dist-set {dist} -y"));
}

/// Builds the deb `name` `version` for `arch` and uploads it to `repo`
/// with `flags`: the deb.
fn upload_deb(
    s: &Server,
    repo: &str,
    name: &str,
    version: &str,
    arch: &str,
    flags: &str,
) -> PathBuf {
    let debs = s.dir.path().join("debs").join(repo);
    std::fs::create_dir_all(&debs).unwrap();
    let deb = build_deb(&debs, name, version, arch, "xz", "");
    s.pkgpod(&format!("upload {repo} {} {flags}", deb.display()));
    deb
}

/// A keyring no one can read, as a key file holds it.
const BROKEN_KEY: &str =
    "-----BEGIN PGP PUBLIC KEY BLOCK-----\nbroken\n-----END PGP PUBLIC KEY BLOCK-----\n";

/// An apt state directory `name` in `root` whose sources.list reads each
/// of `lists` ("<base> <dist> <component>"), trusting only `key`, or
/// anything when there is none.
fn apt_dir(root: &Path, name: &str, key: Option<&str>, lists: &[String]) -> PathBuf {
    let a = root.join(name);
    for d in [
        "etc/keyrings",
        "state/lists/partial",
        "cache/archives/partial",
    ] {
        std::fs::create_dir_all(a.join(d)).unwrap();
    }
    std::fs::write(a.join("status"), "").unwrap();
    let trust = match key {
        Some(key) => {
            let kr = a.join("etc/keyrings/k.asc");
            std::fs::write(&kr, key).unwrap();
            format!("signed-by={}", kr.display())
        }
        None => "trusted=yes".to_string(),
    };
    let sources: String = lists
        .iter()
        .map(|l| format!("deb [{trust}] {l}\n"))
        .collect();
    std::fs::write(a.join("etc/sources.list"), sources).unwrap();
    a
}

/// That apt-get in `dir` does `args`.
#[track_caller]
fn apt_ok(dir: &Path, args: &[&str]) {
    let out = apt(dir, args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "apt-get {args:?}: {err}");
}

/// The RSA key an Alpine repository at `url` serves: its name and PEM.
fn rsa_key(url: &str) -> (String, String) {
    let (_, listing) = get(url, None);
    let mut words = listing.split(['"', '>', '<', '/']);
    let name = words.find(|w| w.starts_with("pkgpod-") && w.ends_with(".rsa.pub"));
    let name = name
        .unwrap_or_else(|| panic!("no key in {listing}"))
        .to_string();
    let (_, pem) = get(&format!("{url}{name}"), None);
    (name, pem)
}

/// Cleanup rules on a Debian repository, checked with apt: per dist,
/// the newest always kept, pre-releases and unused versions by age.
#[test]
fn cleanup_rules_with_apt() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    public_deb(&s, "ppa", "name=noble components=main");
    s.pkgpod("op ppa dist-set name=jammy components=main -y");
    let up = |v: &str, dist: &str| {
        upload_deb(&s, "ppa", "hello", v, "all", &format!("-s dists={dist}"));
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
    // A cleanup that removed `version`, saying why.
    let removed = |p: &Value, version: &str, why: &str| {
        assert_eq!(p["removals"][0]["version"], version, "{p}");
        let said = p["removals"][0]["why"].as_str().unwrap();
        assert!(said.contains(why), "{p}");
    };
    // No rules: nothing; not a format without them.
    let p = s.json(&["cleanup", "ppa"]);
    assert_eq!(p["total_changes"], 0, "{p}");
    assert_eq!(p["notes"][0], "no cleanup rules are set", "{p}");
    s.add_repo("img oci");
    let e = s.try_pkgpod("cleanup img").unwrap_err();
    assert!(e.contains("no cleanup rules"), "{e}");
    assert!(s.try_pkgpod("repo set img cleanup_keep_last=1").is_err());

    // Keep two: noble's 1.0 and 1.1 go; jammy's only one stays.
    s.pkgpod("repo set ppa cleanup_keep_last=2");
    let p = s.json(&["cleanup", "ppa"]);
    let gone: Vec<String> = p["removals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| format!("{} {} {}", r["version"], r["place"], r["why"]))
        .collect();
    assert_eq!(gone.len(), 2, "{p}");
    let ok = gone[0].contains("\"1.0\" \"noble/main all\" \"3 newer");
    assert!(ok, "{gone:?}");
    assert_eq!(packages("noble").len(), 4, "a preview changes nothing");
    let out = s.pkgpod("cleanup ppa -y");
    assert!(out.contains("removed 2 versions"), "{out}");
    assert_eq!(packages("noble"), ["2.0", "2.0~rc1"]);
    assert_eq!(packages("jammy"), ["0.9"]);
    // Nothing of them is left.
    let pool = |v: &str| {
        get(
            &s.url(&format!("/ppa/pool/main/h/hello/hello_{v}_all.deb")),
            None,
        )
        .0
    };
    assert_eq!(pool("1.0"), 404);
    assert_eq!(pool("2.0"), 200);
    // Undone by a rollback while retention keeps the version before.
    let v = s.json(&["versions", "ppa"]);
    let summary = v[0]["summary"].as_str().unwrap();
    assert!(summary.starts_with("cleanup: removed 2"), "{v}");

    // Pre-releases in for over a week go (not the newest).
    s.pkgpod("repo set ppa cleanup_keep_last=0 cleanup_prerelease_days=7");
    assert_eq!(s.json(&["cleanup", "ppa"])["total_changes"], 0);
    age_rows(&s, "ppa", "hello", "2.0~rc1", 10);
    removed(&s.json(&["cleanup", "ppa", "-y"]), "2.0~rc1", "pre-release");
    assert_eq!(packages("noble"), ["2.0"]);

    // Not downloaded for 30 days: waits until downloads have been
    // counted that long.
    up("3.0", "noble");
    s.pkgpod("repo set ppa cleanup_prerelease_days=0 cleanup_unused_days=30");
    age_rows(&s, "ppa", "hello", "2.0", 40);
    let p = s.json(&["cleanup", "ppa"]);
    assert_eq!(p["total_changes"], 0, "{p}");
    let note = p["notes"][0].as_str().unwrap();
    assert!(note.contains("counted for 1 days"), "{p}");
    sql(
        &s,
        "UPDATE state SET value = CAST(value AS INTEGER) - 60 WHERE name = 'downloads_since'",
    );
    // Downloaded today: kept.
    assert_eq!(pool("2.0"), 200);
    assert_eq!(s.json(&["cleanup", "ppa"])["total_changes"], 0);
    // Last downloaded 31 days ago: goes.
    sql(&s, "UPDATE downloads SET day = day - 31 WHERE repo = 'ppa'");
    removed(&s.json(&["cleanup", "ppa", "-y"]), "2.0", "not downloaded");
    assert_eq!(packages("noble"), ["3.0"]);
    // Counting kept for fewer days than the rule: it waits.
    s.pkgpod("settings set --downloads-days 20 -y");
    let p = s.json(&["cleanup", "ppa"]);
    let note = p["notes"][0].as_str().unwrap();
    assert!(note.contains("kept 20 days"), "{p}");
    // The console previews it, with why.
    s.pkgpod("repo set ppa cleanup_unused_days=0 cleanup_keep_last=1");
    let cl = Console::admin(&s, "cl");
    let settings = cl.text("/r/ppa/settings");
    let offered = settings.contains("Preview cleanup") && settings.contains("cleanup_keep_last");
    assert!(offered, "{settings}");
    let plan = cl.send("/c/r/ppa/cleanup", &[]);
    let nothing = plan.contains("Preview:") && plan.contains("nothing to remove");
    assert!(nothing, "{plan}");
    s.pkgpod("repo set ppa cleanup_keep_last=0");

    // apt installs what is left.
    if have("apt-get") {
        let ppa = s.url("/ppa/");
        let lists = [format!("{ppa} noble main"), format!("{ppa} jammy main")];
        let a = apt_dir(s.dir.path(), "apt", None, &lists);
        apt_ok(&a, &["update"]);
        apt_ok(&a, &["download", "hello"]);
        assert!(a.join("hello_3.0_all.deb").is_file());
        apt_ok(&a, &["download", "hello=0.9"]);
    }

    // The daily run (here at once): held over cleanup_max, applied
    // under it.
    up("3.1", "noble");
    up("3.2", "noble");
    s.pkgpod("repo set ppa cleanup_keep_last=1 cleanup_max=1");
    let out = s.pkgpod("cleanup");
    assert!(out.contains("ppa: held would remove 2 versions"), "{out}");
    assert_eq!(packages("noble"), ["3.0", "3.1", "3.2"]);
    let au = s.add_token("au --admin");
    let (_, audit, _) = call(
        &s,
        Method::GET,
        "/api/v1/audit?limit=500",
        As::Token(&au),
        Value::Null,
    );
    assert!(audit.to_string().contains("cleanup held"), "{audit}");
    s.pkgpod("repo set ppa cleanup_max=5");
    let out = s.pkgpod("cleanup");
    let ok = out.contains("ppa: applied cleanup: removed 2 versions");
    assert!(ok, "{out}");
    assert_eq!(packages("noble"), ["3.2"]);
    let v = s.json(&["versions", "ppa"]);
    assert_eq!(v[0]["actor"], "cleanup", "{v}");
}

/// A job's log is read in parts: its end, or on from a byte; all of it
/// only as a download. Who may not read the repository reads none.
#[test]
fn job_logs_are_read_in_parts() {
    let s = Server::start();
    s.add_repo("mir deb mirror source=http://127.0.0.1:9/ dists=x");
    assert!(s.try_pkgpod("sync mir --wait").is_err());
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
    let admin = Some(("admin", pw.as_str()));
    let job = |q: &str| -> Value {
        let (st, body) = get(&format!("{}/api/v1/jobs/1{q}", s.api), admin);
        assert_eq!(st, 200, "{q}: {body}");
        serde_json::from_str(&body).unwrap()
    };
    let end = job("");
    let text = end["log"].as_str().unwrap();
    let tail = text.len() <= 256 << 10 && text.ends_with("transferred\n");
    assert!(tail, "{}", text.len());
    assert_eq!(end["log_size"], json!(log.len()));
    assert_eq!(end["log_next"], json!(log.len()));
    let from = end["log_from"].as_u64().unwrap() as usize;
    assert!(from > 0 && log[from..] == *text, "{from}");
    // Paged from the start, whole lines each time, all of it in the end.
    let first = job("?from=0&max=1000");
    let t = first["log"].as_str().unwrap();
    let lines = t.len() <= 1000 && t.ends_with('\n') && log.starts_with(t);
    assert!(lines, "{t}");
    let (mut at, mut all) = (0u64, String::new());
    while at < log.len() as u64 {
        let p = job(&format!("?from={at}"));
        assert_eq!(p["log_from"], json!(at));
        all.push_str(p["log"].as_str().unwrap());
        at = p["log_next"].as_u64().unwrap();
    }
    assert!(all == log, "{} of {} bytes", all.len(), log.len());
    // All of it, as a download.
    let r = reqwest::blocking::Client::new().get(format!("{}/api/v1/jobs/1/log", s.api));
    let r = r.basic_auth("admin", Some(&pw)).send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let ty = r.headers()["content-type"].to_str().unwrap().to_string();
    assert!(ty.starts_with("text/plain"), "{ty}");
    assert!(r.text().unwrap() == log);
    // The CLI shows the end and says where the rest is.
    let out = s.pkgpod("job show 1");
    let says = out.contains("(the log's end; all of it: GET /api/v1/jobs/1/log)");
    assert!(says && out.len() < 300 << 10, "{}", out.len());
    // So does the console's job page.
    let page = Console::admin(&s, "ops").text("/jobs/1");
    let link = page.contains(r#"<a href="/api/v1/jobs/1/log">download the whole log</a>"#);
    assert!(
        link && page.len() < (1 << 20) + (64 << 10),
        "{}",
        page.len()
    );
    // Not for others: anonymous, or a user with no role on the mirror.
    s.add_user("dev", &[]);
    for q in ["", "?from=0", "?from=0&max=10", "/log"] {
        let url = format!("{}/api/v1/jobs/1{q}", s.api);
        assert_eq!(get(&url, None).0, 401, "{q}");
        assert_eq!(get(&url, Some(("dev", "dev-password"))).0, 404, "{q}");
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
        let text = format!(
            "use chroot = no\n[up]\npath = {}\nread only = yes\n",
            root.display()
        );
        std::fs::write(&conf, text).unwrap();
        // The port is this process's own (free_port): wait for rsync's
        // greeting there.
        let port = free_port();
        let mut child = Command::new("rsync")
            .args(["--daemon", "--no-detach", "--address=127.0.0.1"])
            .arg(format!("--port={port}"))
            .arg(format!("--config={}", conf.display()))
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if let Some(st) = child.try_wait().unwrap() {
                panic!("the rsync daemon ended: {st}");
            }
            let greets = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok_and(|mut c| {
                use std::io::Read;
                let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = [0u8; 8];
                c.read_exact(&mut buf).is_ok() && &buf == b"@RSYNCD:"
            });
            if greets {
                let url = format!("rsync://127.0.0.1:{port}/up/");
                return RsyncDaemon {
                    child,
                    url,
                    _dir: dir,
                };
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("the rsync daemon did not greet in 10 s");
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
/// and the job ends stopped by the server's stop. The next start runs it
/// again, as a new job by the server that names it.
#[test]
fn jobs_d4_a_stopping_server_stops_its_syncs_and_runs_them_again() {
    if !have("rsync") {
        return;
    }
    let mut s = Server::start();
    let up = tempfile::tempdir().unwrap();
    let big: Vec<u8> = (0..8u32 << 20).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(up.path().join("big.bin"), big).unwrap();
    let d = RsyncDaemon::start(up.path());
    s.add_repo(&format!("rs files mirror source={} bwlimit=32", d.url));
    s.pkgpod("sync rs");
    let t = Instant::now();
    while rsyncs_in(s.dir.path()).is_empty() {
        assert!(t.elapsed() < Duration::from_secs(20), "no rsync started");
        std::thread::sleep(Duration::from_millis(100));
    }
    let pid = s.child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let t = Instant::now();
    while s.child.try_wait().unwrap().is_none() {
        let ok = t.elapsed() < Duration::from_secs(20);
        assert!(ok, "the server did not stop");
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
    let jobs = s.json(&["job", "list", "rs"]);
    let (again, stopped) = (&jobs[0], &jobs[1]);
    let ended = (stopped["state"].as_str(), stopped["summary"].as_str());
    assert_eq!(
        ended,
        (Some("stopped"), Some("the server stopped")),
        "{stopped}"
    );
    assert_eq!(again["retry_of"], stopped["id"], "{again}");
    assert_eq!(again["actor"], "server", "{again}");
    // The run again is stopped here, and its rsync with it.
    let _ = s.try_pkgpod(&format!("job cancel {}", again["id"]));
    ended_job(&s, "rs");
    let t = Instant::now();
    while !rsyncs_in(s.dir.path()).is_empty() && t.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let left = rsyncs_in(s.dir.path());
    for p in &left {
        let _ = Command::new("kill")
            .args(["-KILL", &p.to_string()])
            .status();
    }
    assert!(left.is_empty(), "rsync of the run again left: {left:?}");
}

/// `repo`'s jobs, newest first.
fn jobs_of(s: &Server, repo: &str) -> Vec<Value> {
    s.json(&["job", "list", repo]).as_array().unwrap().clone()
}

/// A server killed during a sync (its row left running) marks it
/// stopped as it starts and runs it again; the status and /metrics say
/// so. A chain of runs that has started three times fails instead.
#[test]
fn jobs_d4_a_killed_server_runs_its_sync_again_up_to_three_starts() {
    let mut s = Server::start();
    // An upstream that drops every connection: each run fails at once
    // (a port only given up could be taken by another test's server).
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up = format!("http://{}/files/", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for c in l.incoming() {
            drop(c);
        }
    });
    s.add_repo(&format!("m files mirror source={up}"));
    let running = |s: &Server, retry_of: &str| {
        sql(
            s,
            &format!(
                "INSERT INTO jobs (repo, kind, state, actor, created, started, retry_of)
                 SELECT id, 'sync', 'running', 'admin', 1, 1, {retry_of} FROM repos WHERE name = 'm'"
            ),
        )
    };
    running(&s, "NULL");
    s.restart();
    ended_job(&s, "m");
    let jobs = jobs_of(&s, "m");
    assert_eq!(jobs.len(), 2, "{jobs:?}");
    let (again, stopped) = (&jobs[0], &jobs[1]);
    assert_eq!(
        (stopped["state"].as_str(), stopped["summary"].as_str()),
        (Some("stopped"), Some("the server stopped during the job")),
        "{stopped}"
    );
    assert_eq!(again["retry_of"], stopped["id"], "{again}");
    assert_eq!(again["state"], "failed", "{again}");
    let st = s.json(&["status", "m"]);
    assert_eq!(st["sync"]["retry_of"], stopped["id"], "{st}");
    let pw = admin_password(&s);
    let tok = admin_token_of(&s, "admin", &pw);
    let metrics = reqwest::blocking::Client::new()
        .get(format!("{}/metrics", s.api))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .text()
        .unwrap();
    for line in [
        "pkgpod_jobs_stopped{repo=\"m\"} 1",
        "pkgpod_jobs_retried{repo=\"m\"} 1",
    ] {
        assert!(metrics.lines().any(|l| l == line), "{line}:\n{metrics}");
    }

    // The run again stopped too, and a third run that started: the chain
    // has started three times.
    sql(
        &s,
        &format!(
            "UPDATE jobs SET state = 'stopped' WHERE id = {}",
            again["id"]
        ),
    );
    running(&s, &again["id"].to_string());
    s.restart();
    let jobs = jobs_of(&s, "m");
    assert_eq!(jobs.len(), 3, "{jobs:?}");
    assert_eq!(
        (jobs[0]["state"].as_str(), jobs[0]["summary"].as_str()),
        (
            Some("failed"),
            Some("the server stopped during it 3 times: not started again")
        ),
        "{jobs:?}"
    );
    assert_eq!(s.json(&["status", "m"])["sync"]["state"], "failed");
}

/// `repo`'s republishes, newest first, once none runs.
fn republishes(s: &Server, repo: &str) -> Vec<Value> {
    let t = Instant::now();
    loop {
        let jobs: Vec<Value> = jobs_of(s, repo)
            .into_iter()
            .filter(|j| j["kind"] == "republish")
            .collect();
        if jobs
            .iter()
            .all(|j| !matches!(j["state"].as_str(), Some("queued" | "running")))
        {
            return jobs;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "{jobs:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Waits until `repo` has `n` republishes, ended; returns them.
#[track_caller]
fn republished(s: &Server, repo: &str, n: usize) -> Vec<Value> {
    let t = Instant::now();
    loop {
        let jobs = republishes(s, repo);
        if jobs.len() >= n {
            return jobs;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "{jobs:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A republish that keeps killing the server (its rows left running) is
/// failed once its chain has started three times, and the server starts
/// no other as it starts again: it would with every start. A republish
/// by hand lets the server publish it again.
#[test]
fn jobs_d4_a_republish_that_kills_the_server_is_held_after_three_starts() {
    let mut s = Server::start();
    key(&s, "a");
    key(&s, "b");
    public_deb(&s, "ppa", "name=noble components=main");
    upload_deb(&s, "ppa", "hello", "1.0", "all", "-s dists=noble");
    sql(
        &s,
        "INSERT INTO jobs (repo, kind, state, actor, created, started)
         SELECT id, 'republish', 'stopped', 'server', 1, 1 FROM repos WHERE name = 'ppa';
         INSERT INTO jobs (repo, kind, state, actor, created, started, retry_of)
         SELECT repo, kind, 'stopped', actor, 2, 2, id FROM jobs ORDER BY id DESC LIMIT 1;
         INSERT INTO jobs (repo, kind, state, actor, created, started, retry_of)
         SELECT repo, kind, 'running', actor, 3, 3, id FROM jobs ORDER BY id DESC LIMIT 1;",
    );
    s.restart();
    let jobs = republishes(&s, "ppa");
    assert_eq!(jobs.len(), 3, "{jobs:?}");
    assert_eq!(
        (jobs[0]["state"].as_str(), jobs[0]["summary"].as_str()),
        (
            Some("failed"),
            Some("the server stopped during it 3 times: not started again")
        ),
        "{jobs:?}"
    );
    s.restart();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(republishes(&s, "ppa").len(), 3);
    s.pkgpod("repo republish ppa");
    s.pkgpod("key default b");
    let jobs = republished(&s, "ppa", 4);
    assert_eq!(
        (
            jobs[0]["state"].as_str(),
            jobs[0]["actor"].as_str(),
            &jobs[0]["retry_of"]
        ),
        (Some("ok"), Some("server"), &Value::Null),
        "{jobs:?}"
    );
}

/// A deb repository whose Release files are valid for a day is published
/// again by the server before they lapse (as it starts, and hourly);
/// one that does not lapse yet is not.
#[test]
fn jobs_d9_a_release_about_to_lapse_is_published_again() {
    let mut s = Server::start();
    key(&s, "a");
    s.add_repo("ppa deb visibility=public valid_days=1");
    s.pkgpod("op ppa dist-set name=noble components=main -y");
    upload_deb(&s, "ppa", "hello", "1.0", "all", "-s dists=noble");
    let seqs = |s: &Server| s.json(&["versions", "ppa"]).as_array().unwrap().len();
    // Published once by the server, which did not know its key.
    s.restart();
    let first = republished(&s, "ppa", 1);
    assert_eq!(first[0]["actor"], "server", "{first:?}");
    let n = seqs(&s);
    // Nothing due: no other.
    s.restart();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(republishes(&s, "ppa").len(), 1);
    assert_eq!(seqs(&s), n);
    // Published more than half a day ago.
    sql(
        &s,
        "UPDATE versions SET created = created - 43201
         WHERE id = (SELECT current FROM repos WHERE name = 'ppa')",
    );
    s.restart();
    let jobs = republished(&s, "ppa", 2);
    assert_eq!(jobs[0]["state"], "ok", "{jobs:?}");
    let log = s.pkgpod(&format!("job show {}", jobs[0]["id"]));
    assert!(
        log.contains("its Release files are valid for 1 day(s)"),
        "{log}"
    );
    assert_eq!(seqs(&s), n + 1);
    let v = &s.json(&["versions", "ppa"])[0];
    assert_eq!(
        (v["actor"].as_str(), v["summary"].as_str()),
        (Some("server"), Some("republished"))
    );
    let (st, inrel) = get(&s.url("/ppa/dists/noble/InRelease"), None);
    assert_eq!(st, 200);
    assert!(inrel.contains("Valid-Until: "), "{inrel}");
}

/// `key default` naming another key publishes again, at once, what signs
/// with the default; a repository that names its key keeps it (its
/// republish changes nothing).
#[test]
fn jobs_d9_key_default_republishes_what_signs_with_the_default() {
    let s = Server::start();
    key(&s, "a");
    key(&s, "b");
    public_deb(&s, "ppa", "name=noble components=main");
    s.add_repo("own deb visibility=public key=a");
    s.pkgpod("op own dist-set name=noble components=main -y");
    for r in ["ppa", "own"] {
        upload_deb(&s, r, "hello", "1.0", "all", "-s dists=noble");
    }
    let public = |k: &str| s.cli(&["key", "public", k]).unwrap().trim().to_string();
    let served = |r: &str| {
        get(&s.url(&format!("/{r}/key.asc")), None)
            .1
            .trim()
            .to_string()
    };
    assert_eq!(served("ppa"), public("a"));
    let own = s.json(&["versions", "own"]).as_array().unwrap().len();
    s.pkgpod("key default b");
    let jobs = republished(&s, "ppa", 1);
    assert_eq!(
        (jobs[0]["actor"].as_str(), jobs[0]["state"].as_str()),
        (Some("server"), Some("ok")),
        "{jobs:?}"
    );
    assert_eq!(served("ppa"), public("b"));
    let jobs = republished(&s, "own", 1);
    assert_eq!(jobs[0]["summary"], "nothing changed", "{jobs:?}");
    assert_eq!(served("own"), public("a"));
    assert_eq!(s.json(&["versions", "own"]).as_array().unwrap().len(), own);
}

/// A key imported again under its fingerprint (its expiry extended, as
/// gpg does it) is served at once as a re-signed mirror's `key.asc`, and
/// what signs with it is published again with the new one.
#[test]
fn jobs_d9_keyasc_follows_a_key_imported_again() {
    if !have("gpg") || !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    let home = tempfile::Builder::new().prefix("gpgh").tempdir_in("/tmp");
    let home = home.unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(home.path(), mode).unwrap();
    let gpg = |args: &[&str]| {
        let o = Command::new("gpg")
            .arg("--homedir")
            .arg(home.path())
            .args(["--batch", "--pinentry-mode", "loopback", "--passphrase", ""])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let uid = "acme <acme@example.invalid>";
    gpg(&["--quick-gen-key", uid, "default", "default", "1y"]);
    let secret = s.dir.path().join("secret.asc");
    std::fs::write(&secret, gpg(&["--armor", "--export-secret-keys"])).unwrap();
    let secret = secret.to_str().unwrap();
    s.cli(&["key", "import", "main", secret]).unwrap();
    public_deb(&s, "ppa", "name=noble components=main");
    upload_deb(&s, "ppa", "hello", "1.0", "all", "-s dists=noble");
    let served = |r: &str| get(&s.url(&format!("/{r}/key.asc")), None).1;
    let old = served("ppa");
    s.add_repo_with(
        &format!(
            "mir deb mirror source={} dists=noble visibility=public resign=true key=main",
            s.url("/ppa/")
        ),
        &[&format!("keyring={old}")],
    );
    let out = s.pkgpod("sync mir --wait");
    assert!(out.contains("ok:"), "{out}");
    assert_eq!(served("mir").trim(), old.trim());
    // Published by hand: the key it was signed with is known.
    s.pkgpod("repo republish ppa");
    let versions = || s.json(&["versions", "ppa"]).as_array().unwrap().len();
    let (n, seqs) = (republishes(&s, "ppa").len(), versions());

    // Its expiry extended: the same fingerprint, another public key.
    let fpr = gpg(&["--with-colons", "--list-secret-keys"])
        .lines()
        .find_map(|l| {
            l.strip_prefix("fpr:")
                .map(|f| f.trim_matches(':').to_string())
        })
        .unwrap();
    gpg(&["--quick-set-expire", &fpr, "2y"]);
    std::fs::write(secret, gpg(&["--armor", "--export-secret-keys"])).unwrap();
    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(home.path())
        .args(["--kill", "all"])
        .status();
    s.cli(&["key", "import", "main", secret, "--replace", "-y"])
        .unwrap();
    let new = s.cli(&["key", "public", "main"]).unwrap();
    assert_ne!(new.trim(), old.trim());
    assert_eq!(served("mir").trim(), new.trim(), "at once");
    let jobs = republished(&s, "ppa", n + 1);
    assert_eq!(jobs[0]["state"], "ok", "{jobs:?}");
    let log = s.pkgpod(&format!("job show {}", jobs[0]["id"]));
    assert!(log.contains("its signing key changed"), "{log}");
    assert_eq!(served("ppa").trim(), new.trim());
    assert_eq!(versions(), seqs + 1);
}

/// The server's RSA key (apk) and usign key (ipk) made anew, the old
/// files moved aside as the docs say: as it starts, the server publishes
/// every apk and ipk repository again, signed with the new keys, whose
/// public files are served beside them.
#[test]
fn jobs_d9_new_rsa_and_usign_keys_republish_apk_and_ipk() {
    let mut s = Server::start();
    s.add_repo("alp apk visibility=public");
    s.add_repo("ipks ipk visibility=public");
    let apk = pkgpod_apk::testutil::make_apk("hello", "1.0-r0", "x86_64", ("usr/bin/hello", b"hi"));
    let apk_file = s.dir.path().join("hello-1.0-r0.apk");
    std::fs::write(&apk_file, apk).unwrap();
    s.pkgpod(&format!("upload alp {}", apk_file.display()));
    let control = "Package: hello\nVersion: 1.0.0-1\nArchitecture: all\nDescription: hello\n";
    let ipk = pkgpod_ipk::make_ipk(control, &[("./usr/share/hello/msg", b"hello")]);
    let ipk_file = s.dir.path().join("hello_1.0.0-1_all.ipk");
    std::fs::write(&ipk_file, ipk).unwrap();
    s.pkgpod(&format!("upload ipks {} -s feed=main", ipk_file.display()));
    let usign = |s: &Server| get(&s.url("/ipks/key.pub"), None).1;
    let (rsa_before, usign_before) = (rsa_key(&s.url("/alp/")), usign(&s));
    // Known to the server as what they were last signed with.
    s.restart();
    republished(&s, "alp", 1);
    republished(&s, "ipks", 1);
    let rsa = s.dir.path().join("data/rsa");
    for f in ["server.rsa", "server.usign"] {
        std::fs::rename(rsa.join(f), rsa.join(format!("{f}.old"))).unwrap();
    }
    s.restart();
    for r in ["alp", "ipks"] {
        let jobs = republished(&s, r, 2);
        assert_eq!(jobs[0]["state"], "ok", "{jobs:?}");
        assert!(jobs[0]["summary"].as_str().unwrap().starts_with("version "));
    }
    let rsa_after = rsa_key(&s.url("/alp/"));
    assert_ne!(rsa_after.0, rsa_before.0);
    assert_ne!(rsa_after.1, rsa_before.1);
    assert_ne!(usign(&s), usign_before);
}

/// Sets whether `repo`'s address counts as a server admin's (what a
/// patch by one or by a repository admin leaves).
fn trusted(s: &Server, repo: &str, yes: bool) {
    sql(
        s,
        &format!(
            "UPDATE repos SET addr_trusted = {} WHERE name = '{repo}'",
            i32::from(yes)
        ),
    );
}

/// `repo`'s newest job: its state and summary.
fn last_job(s: &Server, repo: &str) -> (String, String) {
    let j = &s.json(&["job", "list", repo])[0];
    let text = |k: &str| j[k].as_str().unwrap_or("").to_string();
    (text("state"), text("summary"))
}

/// What a sync of an address only a server admin may give says.
const INTERNAL: &str = ": an internal address is for server admins (or upstream_allow)";

/// On a server without upstream_allow, a mirror whose source resolves
/// to the loopback syncs only while a server admin's address: else the
/// sync fails before anything is asked of it.
#[test]
fn egress_untrusted_mirror_source_on_the_loopback_is_refused() {
    let s = Server::start_without_allow();
    let (port, asked) = stub_upstream_log(vec![
        ("/".into(), b"<a href=\"hello.txt\">hello.txt</a>".to_vec()),
        ("/hello.txt".into(), b"hello".to_vec()),
    ]);
    s.add_repo(&format!(
        "m files mirror source=http://localhost:{port}/ visibility=public"
    ));
    trusted(&s, "m", false);
    let _ = s.try_pkgpod("sync m --wait");
    let (state, summary) = last_job(&s, "m");
    assert_eq!(state, "failed", "{summary}");
    assert_eq!(summary, format!("the source: localhost{INTERNAL}"));
    assert!(asked.lock().unwrap().is_empty(), "{:?}", asked.lock());
    assert_eq!(get(&s.url("/m/hello.txt"), None).0, 404);

    trusted(&s, "m", true);
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("1 file(s) transferred"), "{out}");
    assert_eq!(get(&s.url("/m/hello.txt"), None).1, "hello");
    assert!(!asked.lock().unwrap().is_empty());
}

/// The same for rsync: refused before rsync is run, while the source is
/// not a server admin's.
#[test]
fn egress_untrusted_rsync_source_on_the_loopback_is_refused() {
    if !have("rsync") {
        return;
    }
    let s = Server::start_without_allow();
    let up = tempfile::tempdir().unwrap();
    std::fs::write(up.path().join("hello.txt"), "hello").unwrap();
    let d = RsyncDaemon::start(up.path());
    s.add_repo(&format!(
        "rs files mirror source={} visibility=public",
        d.url
    ));
    trusted(&s, "rs", false);
    let _ = s.try_pkgpod("sync rs --wait");
    let (state, summary) = last_job(&s, "rs");
    assert_eq!(state, "failed", "{summary}");
    assert_eq!(summary, format!("the source: 127.0.0.1{INTERNAL}"));
    assert_eq!(get(&s.url("/rs/hello.txt"), None).0, 404);

    trusted(&s, "rs", true);
    let out = s.pkgpod("sync rs --wait");
    assert!(out.contains("1 file(s) transferred"), "{out}");
    assert_eq!(get(&s.url("/rs/hello.txt"), None).1, "hello");
}

/// `repo`'s newest job once it has ended: its state and summary.
fn ended_job(s: &Server, repo: &str) -> (String, String) {
    let t = Instant::now();
    loop {
        let (state, summary) = last_job(s, repo);
        if !matches!(state.as_str(), "queued" | "running") {
            return (state, summary);
        }
        assert!(t.elapsed() < Duration::from_secs(60), "{repo}: {state}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// On a server without upstream_allow, an import reaches the loopback
/// only when a server admin asks for it. One a repository's writer
/// starts fails before anything is asked of its source, over http(s),
/// rsync, from an apt archive or a registry; a directory on the server
/// is refused as it is asked for. The address is read once, as asked
/// for: the summary names it in its normal form.
#[test]
fn import_addr_reach_is_the_callers() {
    let s = Server::start_without_allow();
    let (port, asked) = stub_upstream_log(vec![
        ("/".into(), b"<a href=\"hello.txt\">hello.txt</a>".to_vec()),
        ("/hello.txt".into(), b"hello".to_vec()),
    ]);
    s.add_repo("f files visibility=public");
    s.add_repo("d deb");
    s.add_repo("o oci");
    s.add_user("w", &[("f", "write"), ("d", "write"), ("o", "write")]);
    let w = As::User("w", "w-password");
    let import = |repo: &str, body: Value| {
        let path = format!("/api/v1/repos/{repo}/import");
        let (st, v, _) = call(&s, Method::POST, &path, w, body);
        assert_eq!(st, 202, "{repo}: {v}");
        ended_job(&s, repo)
    };
    let refused = |host: &str| {
        (
            "failed".to_string(),
            format!("the source: {host}{INTERNAL}"),
        )
    };
    let named = format!("http://localhost:{port}/");
    let literal = format!("http://127.0.0.1:{port}");
    assert_eq!(import("f", json!({"source": named})), refused("localhost"));
    let deb = json!({"source": literal, "dists": ["stable"]});
    assert_eq!(import("d", deb), refused("127.0.0.1"));
    let oci = json!({"source": literal, "images": ["acme/hello:1.0.0"]});
    assert_eq!(import("o", oci), refused("127.0.0.1"));
    if have("rsync") {
        let up = tempfile::tempdir().unwrap();
        std::fs::write(up.path().join("hello.txt"), "hello").unwrap();
        let d = RsyncDaemon::start(up.path());
        assert_eq!(import("f", json!({"source": d.url})), refused("127.0.0.1"));
    }
    assert!(asked.lock().unwrap().is_empty(), "{:?}", asked.lock());
    let dir = s.dir.path().join("tree");
    std::fs::create_dir_all(&dir).unwrap();
    for src in [dir.to_str().unwrap(), "file:///nowhere/at/all"] {
        let body = json!({"source": src});
        let (st, v, _) = call(&s, Method::POST, "/api/v1/repos/f/import", w, body);
        assert_eq!(st, 403, "{src}: {v}");
        assert!(v.to_string().contains("server admins"), "{v}");
    }

    // A server admin's reaches it, its address written either way.
    let out = s.pkgpod(&format!("import f HTTP://LOCALHOST:{port} --wait"));
    let from = format!("imported 1 file(s) from http://localhost:{port}/");
    assert!(out.contains(&from), "{out}");
    assert_eq!(get(&s.url("/f/hello.txt"), None).1, "hello");
}

/// An rsync import's log and summary, which every reader of the
/// repository is shown, name its source as given: never the address its
/// host resolved to on the server (rsync's own errors included), nor
/// the directory the server stages it in.
#[test]
fn import_log_no_ip_names_the_rsync_source_alone() {
    if !have("rsync") {
        return;
    }
    let s = Server::start();
    s.add_repo("f files visibility=public");
    s.add_user("r", &[("f", "read")]);
    let up = tempfile::tempdir().unwrap();
    std::fs::write(up.path().join("hello.txt"), "hello").unwrap();
    let d = RsyncDaemon::start(up.path());
    let port = d.url.trim_end_matches("/up/").rsplit(':').next().unwrap();
    let reader = |src: &str| {
        let j = &s.json(&["job", "list", "f"])[0];
        let at = format!("{}/api/v1/jobs/{}", s.api, j["id"]);
        let (st, log) = get(&format!("{at}/log"), Some(("r", "r-password")));
        assert_eq!(st, 200, "{log}");
        let (st, job) = get(&at, Some(("r", "r-password")));
        assert_eq!(st, 200, "{job}");
        let job: Value = serde_json::from_str(&job).unwrap();
        let summary = job["summary"].as_str().unwrap().to_string();
        let text = format!("{log}\n{summary}");
        let data = s.dir.path().to_str().unwrap();
        for bad in ["127.0.0.1", "::1", data] {
            assert!(!text.contains(bad), "{bad}: {text}");
        }
        assert!(log.contains(&format!("rsync from {src}\n")), "{log}");
        (job["state"].as_str().unwrap().to_string(), summary, log)
    };

    let src = format!("rsync://localhost:{port}/up/");
    s.pkgpod(&format!("import f {src} --wait"));
    let (state, summary, _) = reader(&src);
    assert_eq!(state, "ok", "{summary}");
    assert_eq!(get(&s.url("/f/hello.txt"), None).1, "hello");

    // rsync's own error names the host it could not reach as given.
    let src = format!("rsync://localhost:{}/up/", free_port());
    assert!(s.try_pkgpod(&format!("import f {src} --wait")).is_err());
    let (state, summary, log) = reader(&src);
    assert_eq!(state, "failed", "{summary}");
    let why = "failed to connect to localhost (localhost)";
    assert!(
        summary.contains(why) && log.contains(why),
        "{summary}\n{log}"
    );
}

/// An import is its caller's change, as an upload is. A writer's that
/// would replace a package's file of other content in a deb repository
/// whose replace is admin (its default) fails, saying who may, and the
/// file stays; the same import by an admin of the repository replaces
/// it. A new name an OCI repository's publish_rules give to its admins
/// is refused in a writer's import and taken in by an admin's; another
/// name in a writer's.
#[test]
fn import_replaces_and_publishes_as_its_caller() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    // The source: a public deb repository of this server, unsigned, and
    // a public registry.
    s.add_repo("up deb visibility=public sign=false");
    s.pkgpod("op up dist-set name=stable components=main -y");
    let theirs = upload_deb(&s, "up", "hello", "1.0", "amd64", "");
    s.add_repo("reg oci visibility=public");
    let tok = s.mktoken("ci --repos reg --write");
    let reg = Reg::of(&s, Some(&tok));
    reg.push_image("reg/acme-tool", "1.0", b"acme layer");
    reg.push_image("reg/hello", "1.0", b"hello layer");
    // The targets: hello 1.0 here already, built otherwise; names
    // acme-* given to the admins.
    s.add_repo("d deb sign=false visibility=public");
    s.pkgpod("op d dist-set name=stable components=main -y");
    let own = s.dir.path().join("debs/own");
    std::fs::create_dir_all(&own).unwrap();
    let extra = "Homepage: https://example.invalid/\n";
    let ours = build_deb(&own, "hello", "1.0", "amd64", "xz", extra);
    s.pkgpod(&format!("upload d {}", ours.display()));
    let rules = r#"publish_rules=[{"pattern": "acme-*", "role": "admin"}]"#;
    s.add_repo_with("o oci visibility=public", &[rules]);
    s.add_user("w", &[("d", "write"), ("o", "write")]);
    s.add_user("a", &[("d", "admin"), ("o", "admin")]);
    let (w, a) = (As::User("w", "w-password"), As::User("a", "a-password"));
    let import = |who: As, repo: &str, body: Value| {
        let path = format!("/api/v1/repos/{repo}/import");
        let (st, v, _) = call(&s, Method::POST, &path, who, body);
        assert_eq!(st, 202, "{repo}: {v}");
        ended_job(&s, repo)
    };
    let sha = |p: &Path| pkgpod_deb::hash::hash_bytes(&std::fs::read(p).unwrap()).sha256;
    let listed = |deb: &Path| {
        let (_, pk) = get(&s.url("/d/dists/stable/main/binary-amd64/Packages"), None);
        pk.contains(&format!("SHA256: {}\n", sha(deb)))
    };
    assert!(listed(&ours));

    let deb = json!({"source": s.url("/up/"), "dists": ["stable"], "replace": true});
    let (state, summary) = import(w, "d", deb.clone());
    assert_eq!(state, "failed", "{summary}");
    let why = "is there with other content: only an admin of d replaces a package version's file (replace=admin)";
    assert!(summary.contains(why), "{summary}");
    assert!(listed(&ours));
    let (state, summary) = import(a, "d", deb);
    assert_eq!(state, "ok", "{summary}");
    assert!(listed(&theirs) && !listed(&ours));

    let image = |i: &str| json!({"source": s.url("/reg"), "images": [i]});
    let (state, summary) = import(w, "o", image("acme-tool:1.0"));
    assert_eq!(state, "failed", "{summary}");
    let why = "acme-tool is a new name in o, whose publish_rules give it to its admins";
    assert!(summary.contains(why), "{summary}");
    let pulled = |p: &str| get(&s.url(&format!("/v2/o/{p}/manifests/1.0")), None).0;
    assert_eq!(pulled("acme-tool"), 404);
    let (state, summary) = import(w, "o", image("hello:1.0"));
    assert_eq!(state, "ok", "{summary}");
    let (state, summary) = import(a, "o", image("acme-tool:1.0"));
    assert_eq!(state, "ok", "{summary}");
    assert_eq!((pulled("acme-tool"), pulled("hello")), (200, 200));
}

/// An import that would move an OCI repository's immutable tag is an
/// admin's, as a rollback is: a writer's fails, naming the tags, and the
/// tag stays; an admin's of the repository moves it, its summary and
/// its audit row naming the tags moved.
#[test]
fn import_moves_immutable_tags_as_an_admin_s() {
    let s = Server::start();
    s.add_repo("reg oci visibility=public");
    s.add_repo_with("o oci visibility=public", &["immutable_tags=v*"]);
    let tok = s.mktoken("ci --repos reg,o --write");
    let reg = Reg::of(&s, Some(&tok));
    let (theirs, _, _) = reg.push_image("reg/app", "v1", b"acme layer");
    let (ours, _, _) = reg.push_image("o/app", "v1", b"hello layer");
    s.add_user("w", &[("o", "write")]);
    s.add_user("a", &[("o", "admin")]);
    let (w, a) = (As::User("w", "w-password"), As::User("a", "a-password"));
    let import = |who: As| {
        let body = json!({"source": s.url("/reg"), "images": ["app:v1"]});
        let (st, v, _) = call(&s, Method::POST, "/api/v1/repos/o/import", who, body);
        assert_eq!(st, 202, "{v}");
        ended_job(&s, "o")
    };
    let tagged = || get(&s.url("/v2/o/app/manifests/v1"), None).1;

    let (state, summary) = import(w);
    assert_eq!(state, "failed", "{summary}");
    let why = "the import moves immutable tags of o (immutable_tags): app:v1; only an admin of o imports over them";
    assert!(summary.contains(why), "{summary}");
    assert_eq!(tagged(), ours);
    let (state, summary) = import(a);
    assert_eq!(state, "ok", "{summary}");
    assert!(
        summary.contains("(moves immutable tags app:v1): version"),
        "{summary}"
    );
    assert_eq!(tagged(), theirs);
    let rows = audited_rows(&s, "o", "import");
    assert!(
        rows.iter()
            .any(|r| r.ends_with("(moves immutable tags app:v1)")),
        "{rows:?}"
    );
}

/// An import says what its change warned of, as an upload does: its
/// job's summary how many, its log which (a package whose dependency
/// neither its dist nor deps_from meets).
#[test]
fn import_says_its_change_s_warnings() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    s.add_repo("up deb visibility=public sign=false");
    s.pkgpod("op up dist-set name=stable components=main -y");
    let debs = s.dir.path().join("debs/up");
    std::fs::create_dir_all(&debs).unwrap();
    let hello = build_deb(&debs, "hello", "1.0", "amd64", "xz", "Depends: libnone\n");
    s.pkgpod(&format!("upload up {}", hello.display()));
    s.add_repo("d deb sign=false");
    s.pkgpod("op d dist-set name=stable components=main -y");
    s.add_user("a", &[("d", "admin")]);
    let body = json!({"source": s.url("/up/"), "dists": ["stable"]});
    let a = As::User("a", "a-password");
    let (st, v, _) = call(&s, Method::POST, "/api/v1/repos/d/import", a, body);
    assert_eq!(st, 202, "{v}");
    let (state, summary) = ended_job(&s, "d");
    assert_eq!(state, "ok", "{summary}");
    assert!(summary.ends_with("; 1 warning(s), in the log"), "{summary}");
    let at = format!("{}/api/v1/jobs/{}/log", s.api, v["job"]);
    let (st, log) = get(&at, Some(("a", "a-password")));
    assert_eq!(st, 200, "{log}");
    let said = "warning: hello 1.0 (amd64) in stable needs libnone, which neither stable nor deps_from has";
    assert!(log.contains(said), "{log}");
}

/// Where its repository reads deps_from, an import's job log, which
/// every logged-in reader sees, says how many warnings alone: not what
/// the check found as its caller reads deps_from, nor that it left out
/// one its caller may not read. A reader who may not read that one is
/// told nothing of it.
#[test]
fn import_log_says_nothing_of_deps_from() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    s.add_repo("up deb visibility=public sign=false");
    s.pkgpod("op up dist-set name=stable components=main -y");
    let debs = s.dir.path().join("debs/up");
    std::fs::create_dir_all(&debs).unwrap();
    let hello = build_deb(&debs, "hello", "1.0", "amd64", "xz", "Depends: libnone\n");
    s.pkgpod(&format!("upload up {}", hello.display()));
    s.add_repo("base deb sign=false");
    s.pkgpod("op base dist-set name=stable components=main -y");
    s.add_repo_with("d deb sign=false", &["deps_from=base"]);
    s.pkgpod("op d dist-set name=stable components=main -y");
    s.add_user("a", &[("d", "admin")]);
    s.add_user("r", &[("d", "read")]);
    let body = json!({"source": s.url("/up/"), "dists": ["stable"]});
    let a = As::User("a", "a-password");
    let (st, v, _) = call(&s, Method::POST, "/api/v1/repos/d/import", a, body);
    assert_eq!(st, 202, "{v}");
    let (state, summary) = ended_job(&s, "d");
    assert_eq!(state, "ok", "{summary}");
    assert!(
        summary.ends_with(" warning(s), in the version's checks"),
        "{summary}"
    );
    let at = format!("{}/api/v1/jobs/{}/log", s.api, v["job"]);
    let (st, log) = get(&at, Some(("r", "r-password")));
    assert_eq!(st, 200, "{log}");
    assert!(
        log.contains("not written here: the repository reads deps_from"),
        "{log}"
    );
    for not in ["libnone", "left out", "deps_from base", "may not read"] {
        assert!(!log.contains(not), "{not}: {log}");
    }
}

/// A public files repository `b` with builds b1 to b4 of app.bin under
/// builds/, each linked as current.bin in it when `current`.
fn builds(s: &Server, current: bool) {
    s.add_repo("b files visibility=public");
    for run in ["b1", "b2", "b3", "b4"] {
        s.cli_upload_text(
            "app.bin",
            &format!("app {run}"),
            &format!("b -s path=builds/{run}/"),
        );
        if current {
            link(
                s,
                &format!("builds/{run}/current.bin"),
                &format!("builds/{run}/app.bin"),
            );
        }
    }
}

/// A link at `path` in repository `b` to `to`.
fn link(s: &Server, path: &str, to: &str) {
    s.pkgpod(&format!("op b link path={path} to={to} -y"));
}

/// Cleans up builds/ of repository `b`, keeping the last build: the
/// plan, then applied. That the plan removes the builds of `gone` and
/// no others, and that each (path, content) of `reads` is read after
/// ("" for a path not found).
#[track_caller]
fn clean_builds(s: &Server, gone: &[&str], reads: &[(&str, &str)]) {
    s.pkgpod("repo set b cleanup_dirs=builds cleanup_keep_last=1");
    let plan = s.pkgpod("cleanup b --plan");
    for b in ["b1", "b2", "b3", "b4"] {
        let goes = plan.contains(&format!("builds/{b}"));
        assert_eq!(goes, gone.contains(&b), "{b}: {plan}");
    }
    s.pkgpod("cleanup b -y");
    for (path, want) in reads {
        let (st, body) = get(&s.url(path), None);
        match *want {
            "" => assert_eq!(st, 404, "{path}: {body}"),
            want => assert_eq!(body, want, "{path}: {st}"),
        }
    }
}

/// Files cleanup keeps a build that a link outside the cleaned
/// directory points at.
#[test]
fn files_cleanup_keeps_builds_linked_from_anywhere() {
    let s = Server::start();
    builds(&s, false);
    link(&s, "stable", "builds/b1");
    link(&s, "docs/app.bin", "builds/b2/app.bin");
    let reads = [
        ("/b/builds/b3/app.bin", ""),
        ("/b/stable/app.bin", "app b1"),
        ("/b/docs/app.bin", "app b2"),
        ("/b/builds/b4/app.bin", "app b4"),
    ];
    clean_builds(&s, &["b3"], &reads);
}

/// A link in a build that goes keeps nothing: not its own build, not
/// another that goes too; one in a build that stays keeps its target.
#[test]
fn files_cleanup_ignores_links_in_the_builds_it_removes() {
    let s = Server::start();
    builds(&s, true);
    link(&s, "builds/b1/next", "builds/b2");
    link(&s, "builds/b2/prev", "builds/b1");
    link(&s, "builds/b4/prev", "builds/b3");
    let reads = [
        ("/b/builds/b1/app.bin", ""),
        ("/b/builds/b2/app.bin", ""),
        ("/b/builds/b4/prev/app.bin", "app b3"),
        ("/b/builds/b4/current.bin", "app b4"),
    ];
    clean_builds(&s, &["b1", "b2"], &reads);
}

#[test]
fn deb_mirror_of_a_hosted_repository() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    // The upstream: a public hosted repository of the same server.
    public_deb(&s, "up", "name=stable components=main,contrib");
    let one = upload_deb(&s, "up", "mirrored", "1.0", "amd64", "");
    let (_, key) = get(&s.url("/up/key.asc"), None);
    let keyring = format!("keyring={key}");
    let mirror = |name: &str, from: &str| {
        let source = s.url(from);
        let spec = format!("{name} deb mirror source={source} dists=stable components=main");
        s.add_repo_with(&spec, &[&keyring]);
    };
    mirror("mir", "/up/");
    let out = s.pkgpod("sync mir --wait");
    assert!(out.contains("ok:"), "{out}");
    let packages = s.url("/mir/dists/stable/main/binary-amd64/Packages");
    let (st, pk) = get(&packages, None);
    assert_eq!(st, 401, "the mirror is not public");
    let (st, pk2) = get(&packages, Some(("admin", "x")));
    assert_eq!(st, 401, "{pk}{pk2}");
    s.pkgpod("repo set mir visibility=public");
    let (st, pk) = get(&packages, None);
    assert_eq!(st, 200);
    assert!(pk.contains("Package: mirrored"), "{pk}");
    let gone = "pool/main/m/mirrored/mirrored_1.0_amd64.deb";
    assert_eq!(get(&s.url(&format!("/mir/{gone}")), None).0, 200);
    // A mirror's pool packages are counted by their file names.
    let d = s.json(&["downloads", "mir"]);
    assert_eq!(d["packages"][0]["name"], "mirrored", "{d}");
    assert_eq!(d["packages"][0]["version"], "1.0", "{d}");
    assert_eq!(d["total"], 1, "{d}");
    // The mirror verbatim: the upstream's signature, checked by apt.
    let (_, inrel) = get(&s.url("/mir/dists/stable/InRelease"), None);
    assert!(inrel.contains("BEGIN PGP SIGNED MESSAGE"));
    let jobs = s.json(&["job", "list", "mir"]);
    assert_eq!(jobs[0]["state"], "ok");
    // The console streams a job's log (Server-Sent Events): its lines
    // from where the page had it, then the state, and the stream ends.
    let logs = Console::admin(&s, "logs");
    let id = &jobs[0]["id"];
    let stream = |from: usize| {
        let r = logs
            .get(&format!("/jobs/{id}/stream?from={from}"))
            .send()
            .unwrap();
        let ct = r.headers()["content-type"].to_str().unwrap().to_string();
        (ct, r.text().unwrap())
    };
    let (ct, all) = stream(0);
    assert_eq!(ct, "text/event-stream");
    assert!(all.contains("event: log") && all.contains("ok:"), "{all}");
    assert!(all.trim_end().ends_with("event: end\ndata: ok"), "{all}");
    let log = s.json(&["job", "show", &id.to_string()]);
    let (_, rest) = stream(log["log"].as_str().map_or(0, str::len));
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
    // Its files: the pool files its indexes list, as the sync counted,
    // said as files; no packages by name.
    let n = st_files(&s, "mir");
    assert!(n > 0, "{n}");
    assert!(s.json(&["status", "mir"])["packages"].is_null());
    let (_, svg) = get(&s.url("/.well-known/pkgpod/badges/mir/packages.svg"), None);
    assert!(
        svg.contains(">files<") && svg.contains(&format!(">{n}<")),
        "{svg}"
    );

    // A file gone upstream: the job says so, its page lists it, and one
    // button allows it to be missing and syncs again.
    let pooled = s.dir.path().join("data/storages/main/trees/mir").join(gone);
    let good = std::fs::read(&pooled).unwrap();
    std::fs::remove_file(&pooled).unwrap();
    mirror("mir2", "/mir/");
    assert!(s.try_pkgpod("sync mir2 --wait").is_err());
    let jobs2 = s.json(&["job", "list", "mir2"]);
    let failed = jobs2[0]["id"].as_i64().unwrap();
    let summary = jobs2[0]["summary"].as_str().unwrap();
    assert!(summary.contains("1 file(s) gone upstream"), "{jobs2}");
    let page = logs.text(&format!("/jobs/{failed}"));
    let offered = page.contains("1 file(s) gone upstream</h2>") && page.contains("Allow these");
    assert!(offered, "{page}");
    // The list says each mirror's last sync in a sentence and links a
    // failed one's job; the states it follows without reloading say the
    // same.
    let list = logs.text("/repos");
    let named = list.contains("<span class=\"state bad\">Sync failed ")
        && list.contains(&format!("</span> <a href=\"/jobs/{failed}\">See why</a>"));
    assert!(named, "{list}");
    assert!(list.contains("\">Up to date"), "{list}");
    let syncs: Value = serde_json::from_str(&logs.text("/c/repos/syncs")).unwrap();
    assert_eq!(syncs["mir2"]["state"], "bad", "{syncs}");
    assert_eq!(syncs["mir2"]["href"], format!("/jobs/{failed}"), "{syncs}");
    let failed_text = syncs["mir2"]["text"].as_str().unwrap();
    assert!(failed_text.starts_with("Sync failed "), "{syncs}");
    let ok = syncs["mir"]["text"]
        .as_str()
        .unwrap()
        .starts_with("Up to date");
    assert!(ok, "{syncs}");
    // The Contents cell follows as well: the size of the last good sync
    // (none for mir2, whose only sync failed).
    assert_eq!(syncs["mir2"]["contents"], "", "{syncs}");
    assert!(syncs.get("ppa").is_none(), "{syncs}");
    let allowed = logs.send(&format!("/c/jobs/{failed}/allow-missing"), &[]);
    assert!(allowed.contains("Allowed 1 file(s)"), "{allowed}");
    let shown = s.json(&["repo", "show", "mir2"]);
    assert_eq!(shown["settings"]["ignore_missing"][0], gone, "{shown}");
    let t = Instant::now();
    let again = loop {
        let j = s.json(&["job", "list", "mir2"]);
        if j[0]["id"].as_i64() != Some(failed) && j[0]["state"] != "running" {
            break j[0].clone();
        }
        assert!(t.elapsed() < Duration::from_secs(30), "{j}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(again["state"], "ok", "{again}");
    // Allowed now: the page no longer offers it.
    let page = logs.text(&format!("/jobs/{failed}"));
    assert!(!page.contains("Allow these"), "{page}");
    std::fs::write(&pooled, &good).unwrap();

    // Promotion from the mirror into a hosted repository, as a plan.
    s.add_repo("kept deb");
    s.pkgpod("op kept dist-set name=pinned components=main -y");
    let promote = |args: &str| s.try_pkgpod(&format!("promote mir kept --dist stable {args}"));
    let e = promote("nothere -y").unwrap_err();
    assert!(e.contains("nothere"), "{e}");
    let e = promote("mirrored -y").unwrap_err();
    assert!(e.contains("no dist stable"), "{e}");
    let plan = promote("--into pinned mirr*=1.0 --plan").unwrap();
    assert!(plan.contains("pkgpod apply "), "{plan}");
    promote("--into pinned mirrored -y").unwrap();
    let v = s.json(&["versions", "kept"]);
    let summary = v[0]["summary"].as_str().unwrap();
    let ok = summary == "promoted 1 package file(s) into pinned from mir stable";
    assert!(ok, "{v}");
    let ls = s.pkgpod("ls kept dists/pinned/main");
    assert!(ls.contains("mirrored_1.0_amd64.deb"), "{ls}");
    // A file that is not what the index says is refused.
    std::fs::write(&pooled, b"not a deb").unwrap();
    let e = promote("--into pinned mirrored -y").unwrap_err();
    assert!(e.contains("not what its index says"), "{e}");
    // The promoted copy is the repository's own, whatever the tree does.
    let pw = admin_password(&s);
    let kept = s.url(&format!("/kept/{gone}"));
    let r = reqwest::blocking::Client::new()
        .get(kept)
        .basic_auth("admin", Some(&pw));
    let r = r.send().unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.bytes().unwrap().as_ref(), good.as_slice());
    std::fs::write(&pooled, good).unwrap();

    // A wrong keyring fails the sync and leaves the tree as it was.
    let broken = format!("keyring={}", BROKEN_KEY.trim_end());
    s.cli(&["repo", "set", "mir", &broken]).unwrap();
    assert!(s.try_pkgpod("sync mir --wait").is_err());
    assert_eq!(get(&packages, None).0, 200);
    // Mirrors take no uploads and have no versions.
    assert!(
        s.try_pkgpod(&format!("upload mir {}", one.display()))
            .is_err()
    );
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
    s.add_repo("d deb visibility=public");
    s.add_repo("f files");
    s.add_repo("o oci");
    for import in [
        "d http://u:secret@127.0.0.1:9/ --dists stable",
        "d HTTPS://u:secret@127.0.0.1:9/ --dists stable",
        // A user to the HTTP client, which skips the extra slash.
        "d http:///u:secret@127.0.0.1:9/ --dists stable",
        // Port 12 and a fragment to the HTTP client, which still hold
        // the password.
        "d http:///u:12#secret@127.0.0.1:9/ --dists stable",
        "f https://u:secret@127.0.0.1:9/d/",
        // A / in the password: no address, but one that may hold it.
        "f https://u:a/secret@127.0.0.1:9/d/",
        "o u:secret@127.0.0.1:9 --image app:1",
        "o u:a/secret@127.0.0.1:9 --image app:1",
        "o https://u:secret@127.0.0.1:9 --image app:1",
    ] {
        let e = s.try_pkgpod(&format!("import {import}")).unwrap_err();
        let refused = e.contains("no user or password") && !e.contains("secret");
        assert!(refused, "{import}: {e}");
    }
    assert!(s.json(&["job", "list"]).as_array().unwrap().is_empty());
}

/// A deb mirror of a directory on the server: its source, written
/// `file:///` in any case, is kept as the directory's path, which the
/// sync reads as an http source is (by its Release files). Setting one
/// is for server admins, however it is written.
#[test]
fn addr_setting_deb_mirror_of_a_directory() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    public_deb(&s, "old", "name=focal components=main suite=stable");
    upload_deb(&s, "old", "one", "1.0", "amd64", "-s dists=focal");
    let spec = format!("m1 deb mirror source={} dists=focal", s.url("/old/"));
    s.add_repo(&format!("{spec} visibility=public"));
    s.pkgpod("sync m1 --wait");
    let tree = s.dir.path().join("data/storages/main/trees/m1");
    let src = format!("source=FILE://{}", tree.display());
    let m2 = [
        "repo", "create", "m2", "--format", "deb", "-k", "mirror", "-s", &src,
    ];
    let e = s.cli(&m2).unwrap_err();
    assert!(e.contains("needs the dists"), "{e}");
    let more = ["-s", "dists=focal", "-s", "visibility=public"];
    s.cli(&[&m2[..], &more[..]].concat()).unwrap();
    let shown = s.json(&["repo", "show", "m2"]);
    let kept = format!("{}/", tree.display());
    assert_eq!(shown["settings"]["source"], kept.as_str(), "{shown}");
    let out = s.pkgpod("sync m2 --wait");
    assert!(out.contains("ok"), "{out}");
    let release = |r: &str| get(&s.url(&format!("/{r}/dists/focal/Release")), None);
    assert_eq!(release("m2").0, 200);
    assert_eq!(release("m2"), release("m1"));
    let pool = s.url("/m2/pool/main/o/one/one_1.0_amd64.deb");
    assert_eq!(get(&pool, None).0, 200);
    // A repository's admin may not set one, written any way.
    s.add_user("w", &[("m1", "admin")]);
    let w = As::User("w", "w-password");
    for src in ["FILE:///etc/", "file:///etc", "/etc", " /etc/ "] {
        let body = json!({"settings": {"source": src}});
        let (st, v, _) = call(&s, Method::PATCH, "/api/v1/repos/m1", w, body);
        assert_eq!(st, 403, "{src}: {v}");
    }
    let shown = s.json(&["repo", "show", "m1"]);
    assert_eq!(shown["settings"]["source"], s.url("/old/").as_str());
}

#[test]
fn import_an_apt_repository_as_one_version() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    public_deb(&s, "old", "name=focal components=main,extra suite=stable");
    s.pkgpod("op old dist-set name=jammy -y");
    for (n, v) in [("one", "1.0"), ("two", "2.0")] {
        upload_deb(&s, "old", n, v, "amd64", "-s dists=focal");
    }
    let x = build_deb(
        &s.dir.path().join("debs/old"),
        "extra-tool",
        "3",
        "all",
        "gzip",
        "",
    );
    s.pkgpod(&format!(
        "upload old {} -s dists=focal -s component=extra",
        x.display()
    ));
    // A source package, which comes along.
    let dsc = write_source(
        &s.dir.path().join("src"),
        "1.0-1",
        &[
            ("hello_1.0.orig.tar.gz", b"upstream\n"),
            ("hello_1.0-1.debian.tar.xz", b"packaging\n"),
        ],
    );
    s.pkgpod(&format!("upload old {} -s dists=focal", dsc.display()));
    let (_, key) = get(&s.url("/old/key.asc"), None);
    let kf = s.dir.path().join("old.asc");
    std::fs::write(&kf, &key).unwrap();
    let kf = kf.display();
    let import = |into: &str, from: &str, dists: &str| {
        let wait = format!("import {into} {from} --dists {dists} --keyring {kf} --wait");
        s.try_pkgpod(&wait)
    };
    let old = s.url("/old/");
    s.add_repo("new deb");
    let out = import("new", &old, "focal").unwrap();
    let all = "imported 3 package file(s) and 1 source package(s)";
    assert!(out.contains(all), "{out}");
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
    let pw = admin_password(&s);
    let auth = Some(("admin", pw.as_str()));
    let (_, srcs) = get(&s.url("/old/dists/focal/main/source/Sources"), None);
    let (_, imported) = get(&s.url("/new/dists/focal/main/source/Sources"), auth);
    assert_eq!(srcs, imported, "the same source stanza");
    // The dist as upstream had it.
    let dist = s.json(&["ls", "new", "dists/focal"]);
    let entries = dist["entries"].as_array().unwrap();
    let def = entries.iter().find(|e| e["name"] == "_dist").unwrap();
    assert_eq!(def["value"]["suite"], "stable");
    assert_eq!(def["value"]["components"], json!(["main", "extra"]));
    // Again: nothing changes.
    let out = import("new", &old, "focal").unwrap();
    assert!(out.contains("nothing changed"), "{out}");
    // A wrong key: refused, nothing taken in.
    let bad = s.dir.path().join("bad.asc");
    std::fs::write(&bad, BROKEN_KEY).unwrap();
    let wait = format!(
        "import new {old} --dists jammy --keyring {} --wait",
        bad.display()
    );
    assert!(s.try_pkgpod(&wait).is_err());
    assert_eq!(s.json(&["versions", "new"]).as_array().unwrap().len(), 2);

    // From a directory on the server, checked the same way: a mirror's
    // tree is an apt archive.
    let spec = format!("oldmir deb mirror source={old} dists=focal sources=true");
    s.add_repo_with(&spec, &[&format!("keyring={key}")]);
    s.pkgpod("sync oldmir --wait");
    let tree = s.dir.path().join("data/storages/main/trees/oldmir");
    let before = tree_files(&tree);
    s.add_repo("new2 deb");
    let out = import("new2", tree.to_str().unwrap(), "focal").unwrap();
    assert!(out.contains(all), "{out}");
    let (_, imported) = get(&s.url("/new2/dists/focal/main/source/Sources"), auth);
    assert_eq!(srcs, imported);
    assert_eq!(tree_files(&tree), before, "the directory is left as it was");
    let out = import("new2", &format!("file://{}", tree.display()), "focal").unwrap();
    assert!(out.contains("nothing changed"), "{out}");
    let e = s
        .try_pkgpod("import new2 /nowhere/at/all --dists focal")
        .unwrap_err();
    assert!(e.contains("/nowhere/at/all"), "{e}");
    // Only for server admins: the server's disk is not a repository's.
    s.add_user("w", &[("new2", "admin"), ("oldmir", "admin")]);
    let w = As::User("w", "w-password");
    let body = json!({"source": tree, "dists": ["focal"]});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/repos/new2/import", w, body);
    assert_eq!(st, 403);
    assert!(v.to_string().contains("server admins"), "{v}");
    let body = json!({"settings": {"source": "file:///etc/"}});
    assert_eq!(
        call(&s, Method::PATCH, "/api/v1/repos/oldmir", w, body).0,
        403
    );

    // Other files beside the archive: a README, a keyring.
    let out = s.cli_upload_text("README.md", "# packages\n", "new -s path=README.md");
    assert!(out.contains("README.md put beside the archive"), "{out}");
    s.pkgpod(&format!("upload new {kf} -s path=keys/old.asc"));
    assert_eq!(
        get(&s.url("/new/README.md"), auth),
        (200, "# packages\n".into())
    );
    assert_eq!(get(&s.url("/new/keys/old.asc"), auth).1, key);
    assert_eq!(get(&s.url("/new/dists/focal/InRelease"), auth).0, 200);
    let out = s.cli_upload_text("README.md", "# packages\n", "new -s path=README.md");
    assert!(out.contains("unchanged"), "{out}");
    let readme = s.dir.path().join("README.md");
    for bad in ["dists/focal/Release", "pool/x", "key.asc", "../x", "a//b"] {
        let up = format!("upload new {} -s path={bad}", readme.display());
        let e = s.try_pkgpod(&up).unwrap_err();
        let said = e.contains(bad.trim_matches('/')) || e.contains("path");
        assert!(said, "{bad}: {e}");
    }
    let packages = s.json(&["repo", "packages", "new"]);
    assert_eq!(packages.as_array().unwrap().len(), 4);
    s.pkgpod("op new file-remove path=keys/old.asc -y");
    assert_eq!(get(&s.url("/new/keys/old.asc"), auth).0, 404);
    assert_eq!(get(&s.url("/new/README.md"), auth).0, 200);
}

/// A dist an import makes names itself as the source's did: its
/// Origin and Label, which apt (2.8) refuses to see change, '' to a
/// value too, until told to take it, so every client moved over would
/// fail apt-get update; where the source has none, no field, the
/// repository's own notwithstanding (a dist's origin and label `none`).
/// The summary says what it took; a dist the repository has keeps its
/// own.
#[test]
fn import_a_new_dist_takes_the_source_s_origin_and_label() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    s.add_repo("old deb visibility=public origin=Acme label=AcmeArchive");
    s.pkgpod("op old dist-set name=focal suite=stable -y");
    s.pkgpod("op old dist-set name=jammy -y");
    s.pkgpod("op old dist-set name=noble origin=none label=none -y");
    upload_deb(&s, "old", "hello", "1.0.0", "amd64", "-s dists=focal");
    upload_deb(&s, "old", "acme", "1.0.0", "amd64", "-s dists=jammy");
    upload_deb(&s, "old", "acme-tools", "1.0.0", "amd64", "-s dists=noble");
    let (_, key) = get(&s.url("/old/key.asc"), None);
    let kf = s.dir.path().join("old.asc");
    std::fs::write(&kf, &key).unwrap();
    let old = s.url("/old/");
    s.add_repo("new deb origin=Ours");
    s.pkgpod("op new dist-set name=jammy origin=Own -y");
    let out = s.pkgpod(&format!(
        "import new {old} --dists focal,jammy,noble --keyring {} --wait",
        kf.display()
    ));
    let said = "into focal, jammy, noble (new: focal with the source's Origin \"Acme\" and Label \"AcmeArchive\"; noble, whose source names no Origin or Label)";
    assert!(out.contains(said), "{out}");
    let pw = admin_password(&s);
    let auth = Some(("admin", pw.as_str()));
    let (_, up) = get(&s.url("/old/dists/focal/Release"), None);
    let (_, rel) = get(&s.url("/new/dists/focal/Release"), auth);
    let head = "Origin: Acme\nLabel: AcmeArchive\nSuite: stable\nCodename: focal\n";
    assert!(up.starts_with(head), "{up}");
    assert!(rel.starts_with(head), "{rel}");
    let (_, rel) = get(&s.url("/new/dists/jammy/Release"), auth);
    assert!(rel.starts_with("Origin: Own\nSuite: jammy\n"), "{rel}");
    let (_, up) = get(&s.url("/old/dists/noble/Release"), None);
    let (_, rel) = get(&s.url("/new/dists/noble/Release"), auth);
    let head = "Suite: noble\nCodename: noble\n";
    assert!(up.starts_with(head), "{up}");
    assert!(rel.starts_with(head), "{rel}");
}

/// An archive that lists SHA512 alone, as Ubuntu's newest (its Release
/// a SHA512 table and Acquire-By-Hash, its Packages and Sources stanzas
/// no MD5sum, SHA1 or SHA256), is imported as any other: each file
/// checked by its SHA512, the repository's own indexes listing SHA256
/// and SHA512 of each; mirrored and promoted from the mirror the same
/// way. A pool file of the size listed whose SHA512 is another is
/// refused, and nothing is taken in.
#[test]
fn import_an_apt_archive_that_lists_sha512_only() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    let up = s.dir.path().join("tenacious-archive");
    let at = "pool/main/h/hello";
    let pool = up.join(at);
    std::fs::create_dir_all(&pool).unwrap();
    let built = build_deb(
        &s.dir.path().join("debs"),
        "hello",
        "1.0.0",
        "amd64",
        "xz",
        "",
    );
    let deb = pool.join("hello_1.0.0_amd64.deb");
    std::fs::copy(&built, &deb).unwrap();
    let info = pkgpod_deb::deb::read_deb(&deb).unwrap();
    let parts: [(&str, &[u8]); 2] = [
        ("hello_1.0.0.orig.tar.gz", b"upstream\n"),
        ("hello_1.0.0-1.debian.tar.xz", b"packaging\n"),
    ];
    let dsc = write_source(&pool, "1.0.0-1", &parts);
    let sha512 = |p: &Path| pkgpod_deb::hash::hash_file(p).unwrap();
    let only512 = |stanza: &str| {
        let drop = ["MD5sum:", "SHA1:", "SHA256:"];
        let lines = stanza
            .lines()
            .filter(|l| !drop.iter().any(|d| l.starts_with(d)));
        lines.map(|l| format!("{l}\n")).collect::<String>()
    };
    let packages = only512(
        &pkgpod_deb::index::IndexPackage {
            control: info.control.clone(),
            filename: format!("{at}/hello_1.0.0_amd64.deb"),
            hashes: info.hashes.clone(),
        }
        .stanza(),
    );
    assert!(packages.contains("\nSHA512: ") && !packages.contains("SHA256"));
    let mut sums = String::new();
    for name in ["hello_1.0.0-1.dsc", parts[0].0, parts[1].0] {
        let h = sha512(&pool.join(name));
        sums.push_str(&format!("\n {} {} {name}", h.sha512, h.size));
    }
    let sources = format!(
        "Package: hello\nBinary: hello\nVersion: 1.0.0-1\nMaintainer: e2e <e2e@example.invalid>\n\
         Architecture: any\nFormat: 3.0 (quilt)\nDirectory: {at}\nChecksums-Sha512:{sums}\n"
    );
    let dist = up.join("dists/tenacious");
    let mut table = String::new();
    for (path, text) in [
        ("main/binary-amd64/Packages", &packages),
        ("main/source/Sources", &sources),
    ] {
        let p = dist.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        let h = sha512(&p);
        let by_hash = p.parent().unwrap().join("by-hash/SHA512");
        std::fs::create_dir_all(&by_hash).unwrap();
        std::fs::write(by_hash.join(&h.sha512), text).unwrap();
        table.push_str(&format!("\n {} {} {path}", h.sha512, h.size));
    }
    let release = format!(
        "Origin: Acme\nLabel: Acme\nSuite: tenacious\nVersion: 27.04\nCodename: tenacious\n\
         Date: Tue, 08 Dec 2026 00:00:00 UTC\nArchitectures: amd64\nComponents: main\n\
         Description: Acme 27.04\nSHA512:{table}\nAcquire-By-Hash: yes\n"
    );
    std::fs::write(dist.join("Release"), &release).unwrap();
    s.add_repo("new deb");
    let import = |into: &str| {
        let line = format!("import {into} {} --dists tenacious --wait", up.display());
        s.try_pkgpod(&line)
    };
    let out = import("new").unwrap();
    let all = "imported 1 package file(s) and 1 source package(s)";
    assert!(out.contains(all), "{out}");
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
        ["hello tenacious/main amd64", "hello tenacious/main source"]
    );
    let pw = admin_password(&s);
    let auth = Some(("admin", pw.as_str()));
    let (_, ours) = get(
        &s.url("/new/dists/tenacious/main/binary-amd64/Packages"),
        auth,
    );
    let h = &info.hashes;
    let both = [
        format!("SHA256: {}", h.sha256),
        format!("SHA512: {}", h.sha512),
    ];
    assert!(both.iter().all(|l| ours.contains(l.as_str())), "{ours}");
    let (_, rel) = get(&s.url("/new/dists/tenacious/Release"), auth);
    assert!(
        rel.contains("\nSHA256:\n") && rel.contains("\nSHA512:\n"),
        "{rel}"
    );
    let (st, _) = get(&s.url(&format!("/new/{at}/hello_1.0.0-1.dsc")), auth);
    assert_eq!(st, 200, "{}", dsc.display());
    // Mirrored, and promoted from the mirror: its copy checked by its
    // SHA512 too.
    s.add_repo(&format!(
        "m512 deb mirror source={} dists=tenacious",
        up.display()
    ));
    let out = s.pkgpod("sync m512 --wait");
    assert!(out.contains("ok:"), "{out}");
    s.add_repo("kept deb");
    s.pkgpod("op kept dist-set name=tenacious components=main -y");
    let promote = || s.try_pkgpod("promote m512 kept --dist tenacious hello -y");
    promote().unwrap();
    let ls = s.pkgpod("ls kept dists/tenacious/main");
    assert!(ls.contains("hello_1.0.0_amd64.deb"), "{ls}");
    let mirrored = s.dir.path().join("data/storages/main/trees/m512").join(at);
    let mirrored = mirrored.join("hello_1.0.0_amd64.deb");
    let good = std::fs::read(&mirrored).unwrap();
    let mut spoilt = good.clone();
    let last = spoilt.len() - 1;
    spoilt[last] ^= 0xff;
    std::fs::write(&mirrored, &spoilt).unwrap();
    let e = promote().unwrap_err();
    assert!(e.contains("not what its index says"), "{e}");
    std::fs::write(&mirrored, &good).unwrap();
    // The deb of the size listed, another SHA512: refused.
    std::fs::write(&deb, &spoilt).unwrap();
    s.add_repo("new2 deb");
    let e = import("new2").unwrap_err();
    assert!(e.contains("hello_1.0.0_amd64.deb: sha512 "), "{e}");
    let v = s.json(&["versions", "new2"]);
    assert_eq!(v.as_array().unwrap().len(), 1, "nothing taken in: {v}");
}

#[test]
fn resigned_deb_mirror_with_apt() {
    if !have("dpkg-deb") || !have("gpg") || !have("apt-get") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    key(&s, "ours");
    public_deb(&s, "up", "name=stable components=main");
    upload_deb(&s, "up", "resigned", "1.0", "amd64", "");
    let (_, up_key) = get(&s.url("/up/key.asc"), None);

    // Re-signing needs a checked source: a keyring, over http.
    let source = format!("source={}", s.url("/up/"));
    let keyring = format!("keyring={up_key}");
    let mir = "mir deb mirror dists=stable visibility=public resign=true key=ours";
    let with = |extra: &[&str]| {
        let mut words = mir.split(' ');
        let (name, format, kind) = (words.next().unwrap(), words.next().unwrap(), words.next());
        let mut a = vec![
            "repo",
            "create",
            name,
            "--format",
            format,
            "-k",
            kind.unwrap(),
        ];
        for x in words.chain(extra.iter().copied()) {
            a.extend(["-s", x]);
        }
        s.cli(&a)
    };
    let e = with(&[&source]).unwrap_err();
    assert!(e.contains("keyring"), "{e}");
    let e = with(&["source=rsync://127.0.0.1/x/", &keyring]).unwrap_err();
    assert!(e.contains("http"), "{e}");
    with(&[&source, &keyring]).unwrap();
    let out = s.pkgpod("sync mir --wait");
    assert!(out.contains("ok:"), "{out}");

    // Our key is served, the tree keeps the upstream's files.
    let (st, our_key) = get(&s.url("/mir/key.asc"), None);
    assert_eq!(st, 200);
    assert!(our_key.contains("BEGIN PGP PUBLIC KEY BLOCK"));
    assert_ne!(our_key, up_key);
    let tree = s.dir.path().join("data/storages/main/trees/mir");
    let tree_inrel = std::fs::read_to_string(tree.join("dists/stable/InRelease")).unwrap();
    let (_, served) = get(&s.url("/mir/dists/stable/InRelease"), None);
    assert!(served.contains("BEGIN PGP SIGNED MESSAGE"));
    assert_ne!(tree_inrel, served, "the served InRelease is ours");
    let (st, rel) = get(&s.url("/mir/dists/stable/Release"), None);
    assert_eq!(st, 200);
    assert!(rel.contains("main/binary-amd64/Packages"), "{rel}");
    assert_eq!(get(&s.url("/mir/dists/stable/Release.gpg"), None).0, 200);

    let lists = [format!("{} stable main", s.url("/mir/"))];
    // Trusting our key: apt reads the mirror.
    let a = apt_dir(s.dir.path(), "apt-ours", Some(&our_key), &lists);
    apt_ok(&a, &["update"]);
    apt_ok(&a, &["download", "resigned"]);
    // Trusting only the upstream's: refused.
    let b = apt_dir(s.dir.path(), "apt-up", Some(&up_key), &lists);
    let out = apt(&b, &["update"]);
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    let refused = !out.status.success() || err.contains("NO_PUBKEY") || err.contains("not signed");
    assert!(refused, "{err}");
    assert!(!apt(&b, &["download", "resigned"]).status.success());

    // An unknown key is refused when set.
    let e = s.try_pkgpod("repo set mir key=nosuch").unwrap_err();
    assert!(e.contains("nosuch"), "{e}");
    // A component's Release is the tree's, not signed by us.
    let (st, crel) = get(&s.url("/mir/dists/stable/main/binary-amd64/Release"), None);
    assert_eq!(st, 200);
    assert!(!crel.contains("PGP"), "{crel}");
    let inrel = s.url("/mir/dists/stable/main/binary-amd64/InRelease");
    assert_eq!(get(&inrel, None).0, 404);

    // A tree received unchecked is checked before it is signed: with a
    // keyring that is not the upstream's, nothing is signed.
    s.add_repo(&format!(
        "raw deb mirror {source} dists=stable visibility=public"
    ));
    let out = s.pkgpod("sync raw --wait");
    assert!(out.contains("ok:"), "{out}");
    let wrong = format!("keyring={our_key}");
    s.cli(&["repo", "set", "raw", "resign=true", "key=ours", &wrong])
        .unwrap();
    assert_eq!(get(&s.url("/raw/dists/stable/InRelease"), None).0, 503);
    assert_eq!(get(&s.url("/raw/dists/stable/Release.gpg"), None).0, 503);

    // A change of key is followed without a sync.
    s.pkgpod("repo set mir key=main");
    assert_eq!(get(&s.url("/mir/key.asc"), None).1, up_key);
    apt_ok(&b, &["update"]);
    // Off: the upstream's files as received.
    s.pkgpod("repo set mir resign=false");
    assert_eq!(get(&s.url("/mir/key.asc"), None).0, 404);
    assert_eq!(
        get(&s.url("/mir/dists/stable/InRelease"), None).1,
        tree_inrel
    );
}

/// Job ids are sequential, and a job names its repository: a job of a
/// repository the caller may not read is answered as an id of no job.
/// A user with no role on a private mirror, and a user's token limited
/// to another repository on an internal one, get from the API's job,
/// log and cancel and from the console's job page, log, stream, cancel
/// and allow-missing what an id of no job gets, the id aside; an
/// anonymous caller gets 401 for both.
#[test]
fn job_ids_hide_names() {
    let s = Server::start();
    let src = format!("source=http://127.0.0.1:{}/files/", dead_port());
    s.add_repo(&format!("zqprivate files mirror {src}"));
    s.add_repo(&format!(
        "zqinternal files mirror {src} visibility=internal"
    ));
    s.add_repo("zqother files");
    s.add_user("ann", &[("zqother", "read")]);
    let id = |m: &str| {
        assert!(s.try_pkgpod(&format!("sync {m} --wait")).is_err(), "{m}");
        s.json(&["job", "list", m])[0]["id"].as_i64().unwrap()
    };
    let (private, internal) = (id("zqprivate"), id("zqinternal"));
    let missing = 4242;
    // ann's token for zqother alone: it reads no other internal one.
    let ann = As::User("ann", "ann-password");
    let body = json!({"name": "t", "repos": ["zqother"]});
    let (st, tok, _) = call(&s, Method::POST, "/api/v1/tokens", ann, body);
    assert_eq!(st, 201, "{tok}");
    let tok = tok["token"].as_str().unwrap().to_string();
    let n = |id: i64, (st, body): (u16, String)| {
        (st, without_id(&body).replace(&format!("job {id}"), "job N"))
    };
    let api = |id: i64, who: Who| -> Vec<(u16, String)> {
        let at = |p: &str| format!("{}/api/v1/jobs/{id}{p}", s.api);
        [
            (Method::GET, ""),
            (Method::GET, "/log"),
            (Method::POST, "/cancel"),
        ]
        .into_iter()
        .map(|(m, p)| {
            let r = send_as(m, &at(p), who, "");
            n(id, (r.status, r.body))
        })
        .collect()
    };
    let mut wrong = Vec::new();
    for (job, m, who, st) in [
        (private, "zqprivate", Who::User("ann"), 404),
        (internal, "zqinternal", Who::Bearer(&tok), 404),
        (private, "zqprivate", Who::Anon, 401),
        (internal, "zqinternal", Who::Anon, 401),
    ] {
        let (got, none) = (api(job, who), api(missing, who));
        if got != none || got.iter().any(|(s, b)| *s != st || b.contains(m)) {
            wrong.push(format!(
                "{m}'s job {job}: {got:?}, an id of no job: {none:?}"
            ));
        }
    }
    let console = ConsoleUser::login(&s, "ann", "ann-password");
    let pages = |id: i64| -> Vec<(u16, String)> {
        let mut v: Vec<_> = ["", "/log", "/stream?from=0"]
            .into_iter()
            .map(|p| console.get(&format!("/jobs/{id}{p}")))
            .collect();
        for p in ["cancel", "allow-missing"] {
            let r = console.post(&format!("/c/jobs/{id}/{p}"), &[]);
            v.push((r.status, r.body));
        }
        v.into_iter().map(|x| n(id, x)).collect()
    };
    let (got, none) = (pages(private), pages(missing));
    let named = got.iter().any(|(_, b)| b.contains("zqprivate"));
    if got != none || named {
        wrong.push(format!("console: {got:?}, an id of no job: {none:?}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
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
    let at = format!("127.0.0.1:{port}");
    s.add_repo(&format!(
        "fm files mirror source=http://{at}/files/ visibility=public"
    ));
    s.add_user("rd", &[("fm", "read")]);
    s.add_user("wr", &[("fm", "write")]);
    // A sync that fails: nothing listens at the source.
    assert!(s.try_pkgpod("sync fm --wait").is_err());
    let jobs = s.json(&["job", "list", "fm"]);
    let id = jobs[0]["id"].as_i64().unwrap();
    assert_eq!(jobs[0]["state"], "failed", "{jobs}");
    let pw = admin_password(&s);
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
        let api = |p: &str| format!("{}/api/v1{p}", s.api);
        let mut bodies = Vec::new();
        for (what, url) in [
            ("status", api("/repos/fm/status")),
            ("jobs", api("/repos/fm/jobs")),
            ("job", api(&format!("/jobs/{id}"))),
            ("job log", api(&format!("/jobs/{id}/log"))),
            ("schedules", api("/schedules")),
        ] {
            let (st, body) = get(&url, auth);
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
            let console = Console::login(&s, user, password);
            for p in [
                "/r/fm/jobs".to_string(),
                format!("/jobs/{id}"),
                format!("/jobs/{id}/log"),
                format!("/jobs/{id}/stream?from=0"),
                "/schedules".to_string(),
            ] {
                let r = console.get(&p).send().unwrap();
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
    key(&s, "main");
    for (r, pkgs) in [("behind", &["one"][..]), ("up", &["one", "two"][..])] {
        public_deb(&s, r, "name=stable components=main");
        for p in pkgs {
            upload_deb(&s, r, p, "1.0", "amd64", "");
        }
        // Release dates are in seconds.
        std::thread::sleep(Duration::from_millis(1100));
    }
    let (_, key) = get(&s.url("/up/key.asc"), None);
    let spec = format!(
        "mir deb mirror source={} dists=stable visibility=public",
        s.url("/up/")
    );
    s.add_repo_with(&spec, &[&format!("keyring={key}")]);
    s.pkgpod("sync mir --wait");
    let packages = || get(&s.url("/mir/dists/stable/main/binary-amd64/Packages"), None).1;
    assert!(packages().contains("Package: two"));
    s.pkgpod(&format!("repo set mir source={}", s.url("/behind/")));
    let err = s.try_pkgpod("sync mir --wait").unwrap_err();
    assert!(err.contains("older than the one served"), "{err}");
    assert!(packages().contains("Package: two"));
    s.pkgpod("repo set mir allow_older=true");
    s.pkgpod("sync mir --wait");
    let p = packages();
    let ok = p.contains("Package: one") && !p.contains("Package: two");
    assert!(ok, "{p}");
}

/// A public deb mirror `mir` (dist x) with nowhere to sync from: its
/// tree, where a test puts what a sync would.
fn tree_mirror(s: &Server) -> PathBuf {
    s.add_repo("mir deb mirror source=http://127.0.0.1:9/ dists=x visibility=public");
    s.dir.path().join("data/storages/main/trees/mir")
}

/// What a sync leaves while it runs (a partial download) is not served
/// from a mirror's tree, nor listed.
#[test]
fn mirror_trees_hide_partial_files() {
    let s = Server::start();
    let dir = tree_mirror(&s).join("pool/main/f");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f_1_amd64.deb"), "whole").unwrap();
    std::fs::write(dir.join("f_1_amd64.deb.pkgpod-part"), "half").unwrap();
    // A replacement waiting for its dist to switch.
    std::fs::write(dir.join("f_1_amd64.deb.pkgpod-next"), "other").unwrap();
    assert_eq!(get(&s.url("/mir/pool/main/f/f_1_amd64.deb"), None).0, 200);
    for name in ["f_1_amd64.deb.pkgpod-part", "f_1_amd64.deb.pkgpod-next"] {
        let url = s.url(&format!("/mir/pool/main/f/{name}"));
        assert_eq!(get(&url, None).0, 404, "{name}");
    }
    let (st, list) = get(&s.url("/mir/pool/main/f/"), None);
    assert_eq!(st, 200);
    let hidden = !list.contains("pkgpod-part") && !list.contains("pkgpod-next");
    assert!(list.contains("f_1_amd64.deb") && hidden, "{list}");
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
    let deb = "application/vnd.debian.binary-package";
    assert_eq!(ty("/mir/pool/main/f/f_1_amd64.deb"), deb);
    // A files mirror keeps the types of names the table does not have.
    s.add_repo("fm files mirror source=http://127.0.0.1:9/ visibility=public");
    let fm = s.dir.path().join("data/storages/main/trees/fm");
    std::fs::create_dir_all(&fm).unwrap();
    std::fs::write(fm.join("logo.png"), "png").unwrap();
    std::fs::write(fm.join("notes.txt"), "notes").unwrap();
    assert_eq!(ty("/fm/logo.png"), "image/png");
    assert_eq!(ty("/fm/notes.txt"), "text/plain; charset=utf-8");
    let pw = admin_password(&s);
    let url = format!("{}/api/v1/repos/mir/tree?path=pool/main/f", s.api);
    let (st, tree) = get(&url, Some(("admin", &pw)));
    assert_eq!(st, 200);
    let listed = tree.contains("f_1_amd64.deb") && !tree.contains("pkgpod-part");
    assert!(listed, "{tree}");
}

/// A mirror's pool file is asked again by caches in front (a sync may
/// put other content at its name), cheaply by its ETag; its by-hash
/// files are kept.
#[test]
fn mirror_pool_files_are_revalidated() {
    let s = Server::start();
    let tree = tree_mirror(&s);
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
    let kept = "public, max-age=31536000, immutable";
    assert_eq!((r.status, r.cache.as_str()), (200, kept));
}

/// A files mirror `m` whose one sync failed: its job's id.
fn failed_mirror(s: &Server) -> i64 {
    s.add_repo("m files mirror source=http://127.0.0.1:1/x/");
    let _ = s.try_pkgpod("sync m --wait");
    s.json(&["job", "list", "m"])[0]["id"].as_i64().unwrap()
}

/// Ended jobs past jobs_days go with their logs (each repository's
/// newest ten stay); logs are in backups.
#[test]
fn job_logs_are_pruned_and_backed_up() {
    let s = Server::start();
    // One real job, and twelve more as the server would have recorded them.
    failed_mirror(&s);
    let logs = s.dir.path().join("data/jobs");
    for i in 0..12 {
        sql(
            &s,
            "INSERT INTO jobs (repo, kind, state, actor, created, started, finished, summary)
             SELECT repo, 'sync', 'failed', 'admin', created, started, finished, 'old' FROM jobs LIMIT 1",
        );
        let id = s.json(&["job", "list", "m"])[0]["id"].as_i64().unwrap();
        std::fs::write(logs.join(format!("{id}.log")), format!("log {i}")).unwrap();
    }
    let count = || std::fs::read_dir(&logs).unwrap().count();
    assert_eq!(count(), 13);
    std::fs::write(logs.join("99999.log"), "a job long gone").unwrap();
    // Nothing is old yet.
    let out = s.pkgpod("cleanup");
    assert!(out.contains("(job logs): applied 0 jobs"), "{out}");
    assert_eq!(count(), 13, "only the orphan went");
    // Old: all but the newest ten go, logs too.
    sql(&s, "UPDATE jobs SET finished = finished - 100 * 86400");
    let out = s.pkgpod("settings set --jobs-days 30 -y");
    assert!(out.contains("jobs_days = 30"), "{out}");
    let out = s.pkgpod("cleanup");
    let ok = out.contains("(job logs): applied 3 jobs older than 30 days");
    assert!(ok, "{out}");
    assert_eq!(s.json(&["job", "list", "m"]).as_array().unwrap().len(), 10);
    assert_eq!(count(), 10);
    // 0 keeps all.
    s.pkgpod("settings set --jobs-days 0");
    let out = s.pkgpod("cleanup");
    assert!(out.contains("(job logs): nothing 0 jobs"), "{out}");
    // A backup has the logs; a restore brings them back.
    let backup = s.dir.path().join("backup");
    let (ok, out) = s.admin(&["backup", backup.to_str().unwrap()]);
    assert!(ok, "{out}");
    assert_eq!(std::fs::read_dir(backup.join("jobs")).unwrap().count(), 10);
    let id = s.json(&["job", "list", "m"])[0]["id"].as_i64().unwrap();
    let log = |dir: &Path| std::fs::read(dir.join(format!("{id}.log"))).unwrap();
    assert_eq!(log(&backup.join("jobs")), log(&logs));
}

/// A job's id is never given again: a deleted mirror's job goes with it
/// (its log too), and the job of one made again under its name has an
/// id of its own, as one has after the last job was removed.
#[test]
fn rekey_job_ids_are_not_given_again() {
    let s = Server::start();
    let logs = s.dir.path().join("data/jobs");
    let first = failed_mirror(&s);
    assert!(logs.join(format!("{first}.log")).exists());
    s.cli(&["repo", "delete", "m", "-y"]).unwrap();
    assert!(!logs.join(format!("{first}.log")).exists(), "its log");
    let second = failed_mirror(&s);
    assert!(second > first, "{second}: the deleted m's job's id");
    let ids: Vec<i64> = s
        .json(&["job", "list", "m"])
        .as_array()
        .unwrap()
        .iter()
        .map(|j| j["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [second], "the new m's jobs");
    sql(&s, "DELETE FROM jobs");
    let _ = s.try_pkgpod("sync m --wait");
    let third = s.json(&["job", "list", "m"])[0]["id"].as_i64().unwrap();
    assert!(third > second, "{third}: the last job's id again");
}

/// The console's stream of a job's log passes a line longer than one
/// read in pieces that end at a character's end, and goes on after it.
#[test]
fn job_log_stream_passes_a_line_longer_than_a_read() {
    use std::io::Write;
    let s = Server::start();
    let id = failed_mirror(&s);
    let log = s.dir.path().join(format!("data/jobs/{id}.log"));
    let from = std::fs::metadata(&log).unwrap().len();
    // Over 1 MiB of 3-byte characters: a read of 1 MiB ends inside one.
    let long = format!("LONG {}\n", "가".repeat(400_000));
    let added = format!("{long}after the long line\n");
    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(added.as_bytes()).unwrap();
    let size = from + added.len() as u64;
    let console = Console::admin(&s, "long");
    // (event, id, data) as a browser reads them.
    let stream = |last: Option<u64>| -> Vec<(String, u64, String)> {
        let mut r = console.get(&format!("/jobs/{id}/stream?from={from}"));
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
        s.add_repo(&format!("{m} files mirror source={up}/{m}/"));
    }
    let out = s.pkgpod("settings set --syncs-per-storage 1");
    assert!(out.contains("syncs_per_storage = 1"), "{out}");
    let job = |m: &str| -> i64 {
        let out = s.pkgpod(&format!("sync {m}"));
        out.split_whitespace().nth(1).unwrap().parse().unwrap()
    };
    let (j1, j2, j3) = (job("m1"), job("m2"), job("m3"));
    let jobs = || s.json(&["job", "list"]);
    let field = |jobs: &Value, id: i64, k: &str| {
        let mut all = jobs.as_array().unwrap().iter();
        all.find(|j| j["id"] == json!(id)).unwrap()[k].clone()
    };
    let state = |id: i64| field(&jobs(), id, "state").as_str().unwrap().to_string();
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
    let log = s.pkgpod(&format!("job show {j2}"));
    let ok = log.contains("waiting: 1 syncs run on storage main at once");
    assert!(ok, "{log}");
    // The console's stream of a waiting job says when it starts.
    let console = Console::admin(&s, "slots");
    let url = format!("{}/jobs/{j2}/stream", s.api);
    let cookie = format!("pkgpod_session={}", console.sid);
    let follow = std::thread::spawn(move || {
        let c = reqwest::blocking::Client::builder()
            .timeout(None)
            .build()
            .unwrap();
        c.get(url)
            .header("cookie", cookie)
            .send()
            .unwrap()
            .text()
            .unwrap()
    });
    // A queued job can be cancelled; the rest go one after another.
    s.pkgpod(&format!("job cancel {j3}"));
    let t = Instant::now();
    while state(j1) != "ok" || state(j2) != "ok" || state(j3) != "cancelled" {
        let states = (state(j1), state(j2), state(j3));
        assert!(t.elapsed() < Duration::from_secs(40), "{states:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let jobs = jobs();
    let (started, finished) = (field(&jobs, j2, "started"), field(&jobs, j1, "finished"));
    assert!(started.as_i64() >= finished.as_i64(), "{jobs}");
    let seen = follow.join().unwrap();
    let at = |e: &str| seen.find(e).unwrap_or_else(|| panic!("{e}: {seen}"));
    let queued = at("event: state\ndata: queued");
    let running = at("event: state\ndata: running");
    let ok = queued < running && running < at("event: end\ndata: ok");
    assert!(ok, "{seen}");
    // 0: no limit.
    s.pkgpod("settings set --syncs-per-storage 0");
    let (a, b) = (job("m1"), job("m2"));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!((state(a), state(b)), ("running".into(), "running".into()));
    let e = s
        .try_pkgpod("settings set --syncs-per-storage 99")
        .unwrap_err();
    assert!(e.contains("0 (no limit) to 64"), "{e}");
}

/// Syncs waiting for the one slot of their storage start in the order
/// they were asked, not as their threads wake: the upstream is asked
/// for one mirror's files after another's, in that order.
#[test]
fn sync_order_syncs_waiting_on_a_storage_run_in_the_order_asked() {
    let s = Server::start();
    let (up, asked) = slow_files_counted(Duration::from_millis(500));
    for m in ["m1", "m2", "m3", "m4"] {
        s.add_repo(&format!("{m} files mirror source={up}/{m}/"));
    }
    s.pkgpod("settings set --syncs-per-storage 1");
    let order = ["m3", "m1", "m4", "m2"];
    let ids: Vec<i64> = order
        .iter()
        .map(|m| {
            let out = s.pkgpod(&format!("sync {m}"));
            out.split_whitespace().nth(1).unwrap().parse().unwrap()
        })
        .collect();
    let t = Instant::now();
    let jobs = loop {
        let jobs = s.json(&["job", "list"]);
        let ended = ids.iter().all(|id| {
            let j = jobs
                .as_array()
                .unwrap()
                .iter()
                .find(|j| j["id"] == json!(id));
            j.is_some_and(|j| !matches!(j["state"].as_str(), Some("queued" | "running")))
        });
        if ended {
            break jobs;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "{jobs}");
        std::thread::sleep(Duration::from_millis(100));
    };
    let field = |id: i64, k: &str| {
        let mut all = jobs.as_array().unwrap().iter();
        all.find(|j| j["id"] == json!(id)).unwrap()[k].clone()
    };
    for id in &ids {
        assert_eq!(field(*id, "state"), "ok", "{jobs}");
    }
    // One after another, in the order asked.
    let mut ran: Vec<String> = Vec::new();
    for p in asked.lock().unwrap().iter() {
        let m = p
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap()
            .to_string();
        if ran.last() != Some(&m) {
            ran.push(m);
        }
    }
    assert_eq!(ran, order, "{:?}", asked.lock().unwrap());
    for w in ids.windows(2) {
        let (finished, started) = (field(w[0], "finished"), field(w[1], "started"));
        assert!(started.as_i64() >= finished.as_i64(), "{jobs}");
    }
}

#[test]
fn files_mirror_and_import_over_http_listings() {
    let s = Server::start();
    s.add_repo("src files visibility=public");
    let tok = s.add_token("ci --repos src --write");
    let put = |path: &str, body: &[u8]| {
        let auth = Some(("token", tok.as_str()));
        let (st, out) = put_as(&s.url(&format!("/src/{path}")), auth, body.to_vec());
        assert_eq!(st, 201, "{path}: {out}");
    };
    put("iso/a.iso", &vec![1u8; 300_000]);
    put("iso/b.iso", b"bbb");
    put("docs/read me.txt", b"spaces in names");
    put(".treeinfo", b"[general]\n");

    s.add_repo(&format!(
        "m files mirror source={} visibility=public",
        s.url("/src/")
    ));
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("4 file(s) transferred"), "{out}");
    let read = |path: &str| get(&s.url(path), None);
    assert_eq!(read("/m/docs/read%20me.txt").1, "spaces in names");
    assert_eq!(read("/m/.treeinfo").1, "[general]\n");
    let listing = read("/m/").1;
    assert!(listing.contains(".treeinfo"), "{listing}");
    // Nothing changed upstream: nothing is fetched.
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("0 file(s) transferred"), "{out}");
    assert!(out.contains("4 unchanged"), "{out}");
    // Changes upstream are followed, deletions too.
    put("iso/b.iso?replace=1", b"bbb, newer");
    s.pkgpod("rm src docs -y");
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("1 file(s) transferred"), "{out}");
    assert_eq!(read("/m/iso/b.iso").1, "bbb, newer");
    assert_eq!(read("/m/docs/read%20me.txt").0, 404);
    // What the engine keeps for itself is not served.
    let tree = s.dir.path().join("data/storages/main/trees/m");
    std::fs::write(tree.join("x.iso.pkgpod-part"), "partial").unwrap();
    assert_eq!(read("/m/x.iso.pkgpod-part").0, 404);
    assert!(!read("/m/").1.contains("pkgpod-part"));
    // Links in a received tree: within it served, out of it not.
    let secret = s.dir.path().join("data/admin-password");
    std::os::unix::fs::symlink(&secret, tree.join("leak")).unwrap();
    std::os::unix::fs::symlink("../../../admin-password", tree.join("iso/up")).unwrap();
    std::os::unix::fs::symlink("iso/b.iso", tree.join("inner")).unwrap();
    assert_eq!(read("/m/leak").0, 404);
    assert_eq!(read("/m/iso/up").0, 404);
    assert_eq!(read("/m/inner").1, "bbb, newer");
    let listing = read("/m/").1;
    let ok = listing.contains("inner") && !listing.contains("leak");
    assert!(ok, "{listing}");
    // Notes in a received tree are rendered; through a link they are not.
    std::fs::write(tree.join(".HEADER.md"), "# Mirrored *files*").unwrap();
    std::os::unix::fs::symlink(&secret, tree.join("iso/.HEADER.md")).unwrap();
    let listing = read("/m/").1;
    let note = "<section class=\"note head\"><h1>Mirrored <em>files</em></h1>";
    assert!(listing.contains(note), "{listing}");
    let iso = read("/m/iso/").1;
    assert!(!iso.contains("class=\"note"), "{iso}");
    std::fs::remove_file(tree.join("iso/.HEADER.md")).unwrap();
    std::os::unix::fs::symlink(s.dir.path().join("data"), tree.join("datadir")).unwrap();
    let e = s.try_pkgpod("ls m datadir");
    assert!(e.is_err(), "a linked directory out of the tree");
    let ls = s.cli(&["ls", "m", ""]).unwrap();
    let left_out = !ls.contains("leak") && !ls.contains("datadir");
    assert!(ls.contains(".treeinfo") && left_out, "{ls}");

    // Import into a hosted repository: one version, under a path.
    s.add_repo("copy files");
    let out = s.pkgpod(&format!(
        "import copy {} --path upstream --wait",
        s.url("/src/")
    ));
    assert!(out.contains("imported 3 file(s)"), "{out}");
    let v = s.json(&["versions", "copy"]);
    assert_eq!(v.as_array().unwrap().len(), 2, "made, then imported: {v}");
    let ls = s.pkgpod("ls copy upstream/iso");
    assert!(ls.contains("a.iso") && ls.contains("b.iso"), "{ls}");
    // The upstream's times come along.
    let pw = admin_password(&s);
    let modified = |path: &str| {
        let c = reqwest::blocking::Client::new();
        let r = c
            .head(s.url(path))
            .basic_auth("admin", Some(&pw))
            .send()
            .unwrap();
        let st = r.status().as_u16();
        let lm = r
            .headers()
            .get("last-modified")
            .unwrap_or_else(|| panic!("{path}: {st}"));
        lm.to_str().unwrap().to_string()
    };
    assert_eq!(
        modified("/src/iso/a.iso"),
        modified("/copy/upstream/iso/a.iso")
    );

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
    let readme = std::fs::File::options()
        .write(true)
        .open(local.join("README"));
    readme.unwrap().set_modified(t).unwrap();
    let before = tree_files(&local);
    let out = s.pkgpod(&format!(
        "import copy {} --path local --exclude *.tmp --exclude /docs/old/ --wait",
        local.display()
    ));
    assert!(out.contains("imported 2 file(s)"), "{out}");
    let ls = s.pkgpod("ls copy local/docs");
    let left_out = !ls.contains("x.tmp") && !ls.contains("old") && !ls.contains("leak");
    assert!(ls.contains("guide.txt") && left_out, "{ls}");
    assert_eq!(
        modified("/copy/local/README"),
        "Fri, 14 Jul 2017 02:40:00 GMT"
    );
    assert_eq!(
        tree_files(&local),
        before,
        "the directory is left as it was"
    );
    let job = &s.json(&["job", "list", "copy"])[0];
    let log = s.json(&["job", "show", &job["id"].to_string()]);
    let said = log["log"]
        .as_str()
        .unwrap()
        .contains("left out 1 symbolic link(s)");
    assert!(said, "{log}");
}

/// A mirror's directory that cannot be read is an error, not an empty
/// listing: 500, with a text that names no path of the server's (its
/// log does). Readable again, it is listed; one that is not there is
/// not found, as before.
#[test]
fn mirror_listing_that_cannot_be_read_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let s = Server::start();
    s.add_repo("src files visibility=public");
    s.cli_upload_text("hello.txt", "hello", "src -s path=iso/hello.txt");
    s.add_repo(&format!(
        "m files mirror source={} visibility=public",
        s.url("/src/")
    ));
    let out = s.pkgpod("sync m --wait");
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
    let ct = ct.as_ref().map(|v| v.to_str().unwrap());
    assert_eq!(ct, Some("text/plain; charset=utf-8"), "{body}");
    let dir = s.dir.path().to_str().unwrap();
    let names = body.contains(dir) || body.contains("storages") || body.contains("trees");
    assert!(!names, "{body}");
    assert_eq!(head.status().as_u16(), 500);
    let (st, page) = get(&s.url("/m/iso/"), None);
    assert!(st == 200 && page.contains("hello.txt"), "{st}: {page}");
    assert_eq!(get(&s.url("/m/nothere/"), None).0, 404);
}

#[test]
fn a_large_directory_survives_garbage_collection() {
    let mut s = Server::start();
    s.add_repo("lots files visibility=public keep_versions=0");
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
    s.cli_upload_text("lots/extra.txt", "extra", "lots -s path=many/");
    let out = s.pkgpod("gc --grace-hours 0");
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
    s.add_repo("f files");
    for (n, body) in [("a.txt", "alpha"), ("b.txt", "bravo"), ("c.txt", "charlie")] {
        s.cli_upload_text(&format!("src/{n}"), body, "f");
    }
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && out.contains("ok"), "{out}");
    let blob = |body: &str| {
        let h = pkgpod_deb::hash::hash_bytes(body.as_bytes()).sha256;
        let store = s.dir.path().join("data/storages/main/store");
        store.join(&h[..2]).join(h)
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
    let db = delete_a_tree_object(&s.dir.path().join("data/pkgpod.db"));
    let (ok, out) = s.admin(&["check"]);
    assert!(!ok && out.contains("missing"), "{db} {out}");
}

/// Deletes one tree object (the oldest non-empty one); its id.
fn delete_a_tree_object(db: &Path) -> String {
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

/// A configuration in `s`'s directory for a server of new data: its
/// path and data directory, and its management listener's port.
fn elsewhere(s: &Server, name: &str) -> (PathBuf, PathBuf, u16) {
    let (cfg, data) = (
        s.dir.path().join(format!("{name}.toml")),
        s.dir.path().join(name),
    );
    let port = free_port();
    write_config(
        &cfg,
        &data,
        &format!("127.0.0.1:{port}"),
        "log = \"warn\"\n",
    );
    (cfg, data, port)
}

#[test]
fn backup_while_working_then_restore() {
    if !have("dpkg-deb") || !have("gpg") || !have("apt-get") {
        return;
    }
    let mut s = Server::start();
    key(&s, "main");
    public_deb(&s, "ppa", "name=stable");
    s.add_repo("f files visibility=public");
    // An Alpine repository: its index is signed with the server's RSA
    // key, which must come back with the data.
    s.add_repo("alp apk visibility=public");
    let apk_dir = s.dir.path().to_path_buf();
    let apk_file = |name: &str| {
        let p = apk_dir.join(format!("{name}-1.0-r0.apk"));
        let apk = pkgpod_apk::testutil::make_apk(name, "1.0-r0", "x86_64", ("usr/bin/x", b"x"));
        std::fs::write(&p, apk).unwrap();
        p
    };
    s.pkgpod(&format!("upload alp {}", apk_file("kept-apk").display()));
    let alp = s.url("/alp/");
    let rsa_before = rsa_key(&alp);
    upload_deb(&s, "ppa", "kept", "1.0", "amd64", "");
    let tok = s.add_token("ci --repos f --write");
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
    let pw_saved = backup.join("admin-password").exists();
    assert!(!pw_saved, "no secrets but the keys");

    // The machine is lost: restore elsewhere and serve from there.
    let _ = s.child.kill();
    let _ = s.child.wait();
    let (cfg2, d2, _) = elsewhere(&s, "restored");
    let (ok, out) = admin_of(&cfg2, &["restore", backup.to_str().unwrap()]);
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
    let (ok, out) = admin_of(&cfg2, &["check", "--deep"]);
    assert!(ok, "{out}");
    s.child = serve(&cfg2, Stdio::inherit());
    // Its management listener is on another port, which the saved login
    // does not know: no reason asked of it.
    s.wait_listening(s.serve_port, None);
    // The RSA key came back: the same, and new indexes are signed with it.
    assert_eq!(rsa_key(&alp), rsa_before);
    let pw = admin_password(&s);
    let auth = Some(("admin", pw.as_str()));
    let (st, out) = put_as(
        &s.url("/alp/upload"),
        auth,
        std::fs::read(apk_file("after-apk")).unwrap(),
    );
    assert_eq!(st, 201, "{out}");
    assert_eq!(rsa_key(&alp), rsa_before);
    // apt reads it with the key it had.
    let (_, key) = get(&s.url("/ppa/key.asc"), None);
    let lists = [format!("{} stable main", s.url("/ppa/"))];
    let a = apt_dir(s.dir.path(), "apt-restored", Some(&key), &lists);
    apt_ok(&a, &["update"]);
    apt_ok(&a, &["download", "kept"]);
    // An index changed within the second a client last fetched it is not
    // "not modified" to that client.
    let c = reqwest::blocking::Client::new();
    let r = c.get(s.url("/ppa/dists/stable/InRelease")).send().unwrap();
    let lm = r
        .headers()
        .get("last-modified")
        .map(|v| v.to_str().unwrap().to_string());
    let ims = lm.unwrap_or_else(httpdate_now);
    assert_eq!(r.headers()["content-security-policy"], "sandbox");
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    let before = r.text().unwrap();
    // And takes uploads, signed with that key.
    let debs = s.dir.path().join("debs");
    let two = build_deb(&debs, "after", "1.0", "amd64", "xz", "");
    let (st, out) = put_as(
        &s.url("/ppa/after_1.0_amd64.deb"),
        auth,
        std::fs::read(&two).unwrap(),
    );
    assert_eq!(st, 201, "{out}");
    let r = c
        .get(s.url("/ppa/dists/stable/InRelease"))
        .header("if-modified-since", &ims);
    let r = r.send().unwrap();
    assert_eq!(r.status().as_u16(), 200, "If-Modified-Since {ims}");
    assert_ne!(r.text().unwrap(), before);
    apt_ok(&a, &["update"]);
    apt_ok(&a, &["download", "after"]);
    // A restore never goes over data.
    assert!(!admin_of(&cfg2, &["restore", backup.to_str().unwrap()]).0);
}

/// A proxy's upstream secrets come back with a restore: the key they
/// are sealed with is in the backup, its owner's alone. A dump made
/// without --secrets holds neither them nor the key, and its import
/// says how to set them again.
#[test]
fn secret_kept_across_a_backup_and_restore() {
    let mut s = Server::start();
    s.pkgpod("repo create px --format files -k proxy -s upstream=http://127.0.0.1:9/files/");
    let set = ["repo", "secret", "set", "px", "basic", "--user", "acme"];
    let pass = "hello-pass-1";
    s.cli_in(&[&set[..], &["--secret-stdin"]].concat(), pass)
        .unwrap();
    let data = s.dir.path().join("data");
    let backup = s.dir.path().join("backup");
    let (ok, out) = s.admin(&["backup", backup.to_str().unwrap()]);
    assert!(ok, "{out}");
    assert_eq!(mode_of(&backup.join("secrets.key")), 0o600);
    let key = |d: &Path| std::fs::read(d.join("secrets.key")).unwrap();
    assert_eq!(key(&backup), key(&data));
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    assert!(!dump.join("secrets.key").exists());
    for d in [&backup, &dump] {
        assert_eq!(files_holding(d, pass), Vec::<PathBuf>::new());
    }

    // Restored elsewhere: the secret and the key it opens with.
    let _ = s.child.kill();
    let _ = s.child.wait();
    let (cfg2, d2, port) = elsewhere(&s, "restored");
    let (ok, out) = admin_of(&cfg2, &["restore", backup.to_str().unwrap()]);
    assert!(ok, "{out}");
    assert_eq!(mode_of(&d2.join("secrets.key")), 0o600);
    assert_eq!(key(&d2), key(&data));
    s.child = serve(&cfg2, Stdio::inherit());
    s.wait_listening(port, None);
    let pw = admin_password(&s);
    let rows: Value = reqwest::blocking::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/v1/repos/px/secrets"))
        .basic_auth("admin", Some(&pw))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let row = &rows[0];
    let said = (&row["origin"], &row["kind"], &row["used"]);
    let want = (&json!("http://127.0.0.1:9"), &json!("basic"), &json!(true));
    assert_eq!(said, want, "{rows}");
    let _ = s.child.kill();
    let _ = s.child.wait();

    // Taken in from the dump: none, and the command that sets it again.
    let (cfg3, d3, _) = elsewhere(&s, "imported");
    let (ok, out) = admin_of(&cfg3, &["import", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    let again = "to make again: pkgpod repo secret set px basic --user USER \
                 --origin http://127.0.0.1:9 (its upstream secret is not in a dump made \
                 without --secrets)";
    assert!(out.contains(again), "{out}");
    let db = rusqlite::Connection::open(d3.join("pkgpod.db")).unwrap();
    let n: i64 = db
        .query_row("SELECT count(*) FROM upstream_secrets", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    assert!(!d3.join("secrets.key").exists());
}

/// A dump's group is taken in as it is read: a proxy listed before a
/// hosted member and a member not there (as a dump of another server
/// may list them) are kept, the import says how the group reads them,
/// and the new server asks the hosted member first: its file is
/// answered, not the proxy's failing upstream.
#[test]
fn group_check_import_takes_a_group_as_it_is_read() {
    let mut s = Server::start();
    cli_ok(&s, "repo create h --format files -s visibility=public");
    upload_text(&s, "h", "a/own.txt", "own");
    let dead = format!("http://127.0.0.1:{}/", dead_port());
    let proxy = format!("repo create px --format files -k proxy -s upstream={dead}");
    cli_ok(&s, &format!("{proxy} -s visibility=public"));
    cli_ok(
        &s,
        "repo create g --format files -k group -s members=h,px -s visibility=public",
    );
    assert_eq!(get(&s.url("/g/a/own.txt"), None), (200, "own".into()));
    let _ = s.child.kill();
    let _ = s.child.wait();
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    let at = dump.join("repos/g/repo.json");
    let mut r: Value = serde_json::from_slice(&std::fs::read(&at).unwrap()).unwrap();
    r["settings"]["members"] = json!(["px", "gone", "h"]);
    std::fs::write(&at, r.to_string()).unwrap();
    let (cfg2, d2, mport) = elsewhere(&s, "taken");
    let old_main = s.dir.path().join("data/storages/main/store");
    let (ok, out) = admin_of(
        &cfg2,
        &[
            "import",
            dump.to_str().unwrap(),
            "--blobs-from",
            old_main.to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    for said in [
        "warning: g: its member gone is not there: it is read without it\n",
        "warning: g: its members are read hosted and mirror ones first: h, px\n",
    ] {
        assert!(out.contains(said), "{said}: {out}");
    }
    let db = rusqlite::Connection::open(d2.join("pkgpod.db")).unwrap();
    let stored: String = db
        .query_row("SELECT settings FROM repos WHERE name = 'g'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    assert_eq!(stored["members"], json!(["px", "gone", "h"]));
    // Served from the new data on the old ports, to the old admin: the
    // group is read as private while it lists a member not there.
    s.api = format!("http://127.0.0.1:{mport}");
    s.child = serve(&cfg2, Stdio::inherit());
    s.wait_api();
    s.wait_listening(s.serve_port, Some("default"));
    let pw = admin_password(&s);
    let own = get(&s.url("/g/a/own.txt"), Some(("admin", &pw)));
    assert_eq!(own, (200, "own".into()));
}

/// A dump's addresses are read again as it is taken in: each is a
/// server admin's then (trusted, whoever set it), and the repositories
/// that fetch from an internal network are named. One address this
/// pkgpod refuses stops the import before any repository is made.
#[test]
fn import_addr_dump_addresses_are_read_again() {
    let mut s = Server::start_without_allow();
    s.add_repo("px files proxy upstream=http://127.0.0.1:9/");
    s.add_repo("m files mirror source=rsync://127.0.0.1:9/up/");
    // As a repository's admin would have left it.
    trusted(&s, "m", false);
    let _ = s.child.kill();
    let _ = s.child.wait();
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    let (cfg2, d2, _) = elsewhere(&s, "taken");
    let (ok, out) = admin_of(&cfg2, &["import", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    for l in [
        "m: source rsync://127.0.0.1:9/up/",
        "px: upstream http://127.0.0.1:9/",
    ] {
        let said = format!("on an internal network, trusted as imported: {l}\n");
        assert!(out.contains(&said), "{l}: {out}");
    }
    let count = |db: &Path, q: &str| -> i64 {
        let c = rusqlite::Connection::open(db.join("pkgpod.db")).unwrap();
        c.query_row(q, [], |r| r.get(0)).unwrap()
    };
    let untrusted = "SELECT count(*) FROM repos WHERE addr_trusted = 0";
    assert_eq!(count(&d2, untrusted), 0);

    let p = dump.join("repos/px/repo.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["settings"]["upstream"] = json!("http://127.0.0.1:9/a/../b/");
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let (cfg3, d3, _) = elsewhere(&s, "refused");
    let (ok, out) = admin_of(&cfg3, &["import", dump.to_str().unwrap()]);
    let said = "\n  px: setting upstream: \"http://127.0.0.1:9/a/../b/\": the path may not hold";
    assert!(!ok && out.contains(said), "{out}");
    assert_eq!(count(&d3, "SELECT count(*) FROM repos"), 0);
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
    key(&s, "main");
    let hdd = s.dir.path().join("hdd");
    std::fs::create_dir_all(&hdd).unwrap();
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    // Debian, signed with the key; Alpine, with the server's RSA key;
    // files on the other storage, with a link; PyPI, whose metadata
    // files are blobs the entries name.
    public_deb(&s, "ppa", "name=stable");
    upload_deb(&s, "ppa", "kept", "1.0", "amd64", "");
    s.pkgpod("label set ppa first");
    s.add_repo("alp apk visibility=public");
    let apk = pkgpod_apk::testutil::make_apk("kept", "1.0-r0", "x86_64", ("usr/bin/x", b"x"));
    let apk_file = s.dir.path().join("kept-1.0-r0.apk");
    std::fs::write(&apk_file, apk).unwrap();
    s.pkgpod(&format!("upload alp {}", apk_file.display()));
    s.pkgpod("repo create f --format files --storage hdd -s visibility=public");
    s.cli_upload_text(
        "tool.tar.gz",
        "tool 1.0",
        "f -s path=tool/1.0/ -s link=tool/latest",
    );
    s.add_repo("py pypi visibility=public");
    let tok = s.add_token("ci --repos py --write");
    let dists = s.dir.path().join("dists");
    std::fs::create_dir_all(&dists).unwrap();
    let whl = make_dist(&dists, "Foo.Bar_baz", "1.0", "wheel", "", 0);
    let (st, body) = twine_upload(&s.url("/py/"), Some(("__token__", &tok)), &whl);
    assert_eq!(st, 200, "{body}");
    s.cli_in(
        &["user", "create", "alice", "--password-stdin"],
        "alice password 1",
    )
    .unwrap();
    s.pkgpod("grant set ppa user:alice read");
    // Trust rules, with a user and without: made again by the commands
    // the import prints.
    s.pkgpod(
        "trust create release --github example/project --ref refs/tags/v* --workflow release.yml \
         --user alice --repos ppa,f --expires 20m --audience pkgpod",
    );
    s.pkgpod(
        "trust create builds --github example/project --ref refs/heads/main --repos f --read-only \
         --audience pkgpod",
    );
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
    let rsa_before = rsa_key(&s.url("/alp/"));

    // Stopped, exported, taken in on new data.
    let _ = s.child.kill();
    let _ = s.child.wait();
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    let (cfg2, d2, mport) = elsewhere(&s, "new-data");
    let old_main = s.dir.path().join("data/storages/main/store");
    let dump_arg = dump.to_str().unwrap();
    let (ok, out) = admin_of(
        &cfg2,
        &[
            "import",
            dump_arg,
            "--blobs-from",
            old_main.to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    let import_out = out.clone();
    for r in ["ppa", "alp", "f", "py"] {
        let mut lines = out.lines();
        let taken = lines
            .any(|l| l.starts_with(&format!("{r} (hosted)")) && l.ends_with("the tree exported"));
        assert!(taken, "{r}: {out}");
    }
    // The CLI login's and ci's.
    assert!(out.contains("to make again: 2 API token(s)"), "{out}");
    assert!(!out.contains("warning:"), "{out}");
    // The storage taken over where it is: offline until it is adopted,
    // as the server finds it, said with the command.
    let said = format!(
        "\nstorage hdd ({}) is offline: its directory holds another storage's mark; \
         if the files are this storage's, adopt them (pkgpod storage adopt hdd)",
        hdd.display()
    );
    assert!(out.contains(&said), "{out}");
    assert!(!d2.join("admin-password").exists());
    // Taken in once only.
    let (ok, out) = admin_of(&cfg2, &["import", dump_arg]);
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
    let listen = format!("127.0.0.1:{}", free_port());
    write_config(&cfg3, &s.dir.path().join("bad-data"), &listen, "");
    let (ok, err) = admin_of(&cfg3, &["import", bad.to_str().unwrap()]);
    assert!(!ok, "{err}");
    let ok = err.contains("fingerprint") && err.contains("half made");
    assert!(ok, "{err}");
    let (ok, out) = admin_of(&cfg2, &["check", "--deep"]);
    assert!(ok, "{out}");

    // Served from the new data on the old ports, by the old admin.
    s.api = format!("http://127.0.0.1:{mport}");
    s.child = serve(&cfg2, Stdio::inherit());
    s.wait_api();
    s.wait_listening(s.serve_port, Some("default"));
    let pw = admin_password(&s);
    s.cli_in(
        &["login", "-u", "admin", "--admin", "--password-stdin"],
        &pw,
    )
    .unwrap();
    // The storage taken over where it is holds the old server's mark:
    // offline until it is adopted.
    let st = s.json(&["storage", "list"]);
    let hdd_st = st.as_array().unwrap().iter().find(|x| x["name"] == "hdd");
    let why = hdd_st.and_then(|x| x["offline"].as_str()).unwrap_or("");
    assert!(why.contains("another storage's mark"), "{st}");
    assert_eq!(get(&s.url("/f/tool/latest/tool.tar.gz"), None).0, 503);
    s.pkgpod("storage adopt hdd");
    assert_eq!(served(&s), before);
    assert_eq!(rsa_key(&s.url("/alp/")), rsa_before);
    // The trust rules are made again as the import said.
    assert_eq!(s.json(&["trust", "list"]), json!([]));
    let remake: Vec<&str> = import_out
        .lines()
        .filter_map(|l| l.strip_prefix("to make again: pkgpod trust create "))
        .collect();
    assert_eq!(remake.len(), 2, "{import_out}");
    for line in remake {
        let mut sh = Command::new("sh");
        let sh = sh
            .arg("-c")
            .arg(format!("\"$PKGPOD\" trust create {line}"))
            .env("PKGPOD", env!("CARGO_BIN_EXE_pkgpod"))
            .env("XDG_CONFIG_HOME", s.dir.path().join("cfg"))
            .env("PKGPOD_URL", &s.api)
            .env_remove("PKGPOD_TOKEN");
        let o = sh.output().unwrap();
        assert!(
            o.status.success(),
            "{line}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert_eq!(rules(&s), rules_before);
    let grants = s.pkgpod("grant list ppa");
    assert!(grants.contains("alice"), "{grants}");
    let labels = s.pkgpod("versions ppa");
    assert!(labels.contains("first"), "{labels}");
    // apt reads the Debian repository with the key it had.
    let (_, key) = get(&s.url("/ppa/key.asc"), None);
    let lists = [format!("{} stable main", s.url("/ppa/"))];
    let a = apt_dir(s.dir.path(), "apt-imported", Some(&key), &lists);
    apt_ok(&a, &["update"]);
    apt_ok(&a, &["download", "kept"]);
}

/// Every names row of the data in `data_dir`: (repository, name, first,
/// origin), by repository and name.
fn names_rows(data_dir: &Path) -> Vec<(String, String, i64, String)> {
    let c = rusqlite::Connection::open(data_dir.join("pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let mut st = c
        .prepare(
            "SELECT r.name, n.name, n.first, n.origin FROM names n
             JOIN repos r ON r.id = n.repo ORDER BY r.name, n.name",
        )
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The names each repository has held go over in a dump, as the old
/// server held them and from when: a name a hosted repository held and
/// no longer has, and one a group kept of a member that left it. The
/// storage taken over where it is the import names, offline until it is
/// adopted, with the command that adopts it.
#[test]
fn dump_names_go_over_with_their_times() {
    let mut s = Server::start();
    let hdd = s.dir.path().join("hdd");
    std::fs::create_dir_all(&hdd).unwrap();
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    cli_each(
        &s,
        "repo create js1 --format npm --storage hdd
         repo create js2 --format npm
         repo create g --format npm -k group -s members=js1,js2",
    );
    let w = cli_token(&s, "w --repos js1,js2 --write");
    for (repo, name) in [("js1", "hello"), ("js2", "@acme/tools")] {
        let tgz = format!("{name} 1.0.0").into_bytes();
        let doc = json!({
            "name": name,
            "versions": {"1.0.0": {"name": name, "version": "1.0.0"}},
            "dist-tags": {"latest": "1.0.0"},
            "_attachments": {"p-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
        });
        let url = s.url(&format!("/{repo}/{}", name.replace('/', "%2f")));
        let r = reqwest::blocking::Client::new()
            .put(url)
            .bearer_auth(&w)
            .json(&doc)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 201, "{name}: {}", r.text().unwrap());
    }
    cli_ok(&s, "rm js1 hello -y");
    cli_ok(&s, "repo set g members=js1");
    let _ = s.child.kill();
    let _ = s.child.wait();
    // Held well before the import, so that a time it gives is told from
    // the old server's.
    let old = s.dir.path().join("data");
    sql(&s, "UPDATE names SET first = first - 1000");
    let was = names_rows(&old);
    let held: Vec<(&str, &str, &str)> = was
        .iter()
        .map(|(r, n, _, o)| (r.as_str(), n.as_str(), o.as_str()))
        .collect();
    assert_eq!(
        held,
        [
            ("g", "@acme/tools", "js2"),
            ("js1", "hello", ""),
            ("js2", "@acme/tools", "")
        ]
    );
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    assert!(out.contains(", 3 names held, 0 file versions)"), "{out}");

    let (cfg2, d2, _) = elsewhere(&s, "taken");
    let old_main = old.join("storages/main/store");
    let (ok, out) = admin_of(
        &cfg2,
        &[
            "import",
            dump.to_str().unwrap(),
            "--blobs-from",
            old_main.to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    assert_eq!(names_rows(&d2), was);
    let said = format!(
        "\nstorage hdd ({}) is offline: its directory holds another storage's mark; \
         if the files are this storage's, adopt them (pkgpod storage adopt hdd); \
         else set it where its files are\n",
        hdd.display()
    );
    assert!(out.contains(&said), "{out}");
}

/// Every API token of the data in `data_dir` as it is kept, a JSON
/// array a token: user, name, hash, kind, entries, role, expires,
/// created, used.
fn token_rows(data_dir: &Path) -> Vec<String> {
    let c = rusqlite::Connection::open(data_dir.join("pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let mut st = c
        .prepare(
            "SELECT json_array(u.name, t.name, hex(t.hash), t.kind, t.repos, t.role, t.expires,
                               t.created, t.used)
             FROM tokens t JOIN users u ON u.id = t.user ORDER BY u.name, t.name",
        )
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A dump made with --tokens carries the API tokens and the import
/// takes them in as they were (hashes, entries, times): on the new
/// server a token works with its secret as on the old one, a prefix
/// token writes only under its prefix, and an expired one stays
/// refused.
#[test]
fn dump_tokens_go_over_and_work_with_their_secrets() {
    let mut s = Server::start();
    s.add_repo("storage files");
    upload_text(&s, "storage", "top.txt", "top");
    let read = s.add_token("reader --repos storage");
    let pre = s.add_token("ci --repos storage:monthly/ --write");
    let late = s.add_token("late --repos storage --expires 1d");
    sql(&s, "UPDATE tokens SET expires = 1 WHERE name = 'late'");
    let top = s.url("/storage/top.txt");
    assert_eq!(get(&top, None).0, 401);
    assert_eq!(get(&top, Some(("token", &read))), (200, "top".into()));
    assert_eq!(get(&top, Some(("token", &late))).0, 401);
    let _ = s.child.kill();
    let _ = s.child.wait();
    let old = s.dir.path().join("data");
    let was = token_rows(&old);
    assert_eq!(was.len(), 4, "the CLI's login token and three: {was:?}");
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap(), "--tokens"]);
    assert!(ok, "{out}");

    let (cfg2, d2, mport) = elsewhere(&s, "taken");
    let old_main = old.join("storages/main/store");
    let (ok, out) = admin_of(
        &cfg2,
        &[
            "import",
            dump.to_str().unwrap(),
            "--blobs-from",
            old_main.to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    assert!(out.contains("\n4 API token(s) taken in\n"), "{out}");
    assert!(!out.contains("API token(s) of the old server"), "{out}");
    assert!(!out.contains("warning:"), "{out}");
    assert_eq!(token_rows(&d2), was);

    // Served from the new data, on the old serving port.
    s.api = format!("http://127.0.0.1:{mport}");
    s.child = serve(&cfg2, Stdio::inherit());
    s.wait_api();
    s.wait_listening(s.serve_port, Some("default"));
    assert_eq!(get(&top, Some(("token", &read))), (200, "top".into()));
    assert_eq!(get(&top, Some(("token", &late))).0, 401);
    let put = |path: &str| {
        let url = s.url(&format!("/storage/{path}"));
        put_with(&url, ("token", &pre), format!("put {path}"))
    };
    let (st, body) = put("monthly/hello.txt");
    assert_eq!(st, 201, "{body}");
    let (st, body) = put("hello.txt");
    assert_eq!(st, 403, "{body}");
    assert!(
        body.contains("this token may write only under storage:monthly/"),
        "{body}"
    );
}

/// A proxy's upstream generation goes up when a change of its settings
/// changes its upstream, and only then; a dump carries it, and each
/// cache row with the fetch it came from.
#[test]
fn schema_a_dump_carries_the_upstream_generation() {
    let up = stub_upstream_on(vec![("/f.txt".into(), b"hello".to_vec())]);
    let s = Server::start();
    cli_ok(
        &s,
        &format!(
            "repo create fp --format files -k proxy -s upstream=http://127.0.0.1:{up}/ -s visibility=public"
        ),
    );
    assert_eq!(get(&s.url("/fp/f.txt"), None), (200, "hello".into()));
    cli_ok(&s, "repo set fp description=acme");
    cli_ok(&s, &format!("repo set fp upstream=http://127.0.0.1:{up}/"));
    let dump = |n: &str| {
        let to = s.dir.path().join(n);
        let (ok, out) = s.admin(&["export", to.to_str().unwrap()]);
        assert!(ok, "{out}");
        let repo: Value =
            serde_json::from_slice(&std::fs::read(to.join("repos/fp/repo.json")).unwrap()).unwrap();
        let cache: Vec<Value> = std::fs::read_to_string(to.join("repos/fp/cache.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (repo["upstream_gen"].clone(), cache)
    };
    let (g, cache) = dump("one");
    assert_eq!(g, 0);
    assert_eq!(cache.len(), 1, "{cache:?}");
    assert_eq!(
        (&cache[0]["path"], &cache[0]["gen"]),
        (&json!("f.txt"), &json!(0))
    );
    assert!(cache[0]["seq"].as_i64().unwrap() > 0, "{cache:?}");
    // Another upstream: the next generation, and what the old one gave
    // is forgotten.
    let other = stub_upstream_on(vec![("/f.txt".into(), b"acme".to_vec())]);
    let out = cli_ok(
        &s,
        &format!("repo set fp upstream=http://127.0.0.1:{other}/"),
    );
    let (g, cache) = dump("two");
    assert_eq!(g, 1, "{out}");
    assert!(cache.is_empty(), "{cache:?}");
    assert_eq!(get(&s.url("/fp/f.txt"), None), (200, "acme".into()));
    let (g, cache) = dump("three");
    assert_eq!(g, 1);
    assert_eq!(cache[0]["gen"], 1, "{cache:?}");
}

/// The current time as an HTTP date (a client's If-Modified-Since).
fn httpdate_now() -> String {
    let mut date = Command::new("date");
    let o = date
        .args(["-u", "+%a, %d %b %Y %H:%M:%S GMT"])
        .env("LC_ALL", "C");
    String::from_utf8_lossy(&o.output().unwrap().stdout)
        .trim()
        .to_string()
}

#[test]
fn mirror_schedules_on_one_page() {
    let s = Server::start();
    let mirror = "deb mirror source=http://127.0.0.1:9/ dists=x";
    s.add_repo(&format!("open {mirror} visibility=public"));
    s.add_repo(&format!("shut {mirror} visibility=private"));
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
    let l = s.pkgpod("schedule list");
    assert!(l.contains("0 */6 * * *") && l.contains("shut"), "{l}");
    // A day ahead: four syncs, one each six hours.
    let p = s.pkgpod("schedule list --plan");
    assert_eq!(p.lines().filter(|l| l.contains("open")).count(), 4, "{p}");

    // The console page: both, editable by an admin; saved through the
    // mirror's settings, the other settings as they were.
    let ops = Console::admin(&s, "ops");
    let h = ops.text("/schedules");
    let both = h.contains(r#"hx-post="/c/schedules/shut""#) && h.contains(r#"value="0 */6 * * *""#);
    assert!(both, "{h}");
    let r = ops
        .post("/c/schedules/shut")
        .form(&[("schedule", "@daily")])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-refresh"], "true");
    let r = s.json(&["repo", "show", "shut"]);
    assert_eq!(r["settings"]["schedule"], "@daily", "{r}");
    assert_eq!(r["settings"]["dists"], json!(["x"]), "{r}");
    let t = ops.send("/c/schedules/shut", &[("schedule", "0 25 * * *")]);
    assert!(t.contains("schedule") && t.contains("25"), "{t}");
    let shut = s.json(&["repo", "show", "shut"]);
    assert_eq!(shut["settings"]["schedule"], "@daily");
    // As typed: the next times, or what is wrong.
    let pv = |e: &str| {
        let r = ops.get("/c/schedules/preview").query(&[("schedule", e)]);
        r.send().unwrap().text().unwrap()
    };
    assert!(pv("@hourly").contains("next: "), "{}", pv("@hourly"));
    assert!(pv("0 25 * * *").contains("not valid"));
    let anon = get(
        &format!("{}/c/schedules/preview?schedule=@hourly", s.api),
        None,
    )
    .1;
    assert!(!anon.contains("next: "), "{anon}");

    // Readers see what they may read, and change nothing.
    s.add_user("dev", &[("shut", "read")]);
    let list = |auth: Option<(&str, &str)>| -> Value {
        let (_, body) = get(&format!("{}/api/v1/schedules", s.api), auth);
        serde_json::from_str(&body).unwrap()
    };
    let v = list(Some(("dev", "dev-password")));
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
    let want = [("open".to_string(), false), ("shut".to_string(), false)];
    assert_eq!(names, want, "{v}");
    let v = list(None);
    assert_eq!(v["mirrors"].as_array().unwrap().len(), 1, "{v}");
    let dev = As::User("dev", "dev-password");
    let body = json!({"settings": {"schedule": ""}});
    assert_eq!(
        call(&s, Method::PATCH, "/api/v1/repos/shut", dev, body).0,
        403
    );

    // Paused: the schedules stay, nothing is planned or next.
    s.pkgpod("schedule pause");
    let v = s.json(&["schedule", "list"]);
    assert_eq!(v["paused"], true);
    assert!(v["planned"].as_array().unwrap().is_empty(), "{v}");
    let mirrors = v["mirrors"].as_array().unwrap();
    assert!(mirrors.iter().all(|m| m["next"].is_null()), "{v}");
    let open = s.json(&["repo", "show", "open"]);
    assert_eq!(open["settings"]["schedule"], "0 */6 * * *");
    assert!(ops.text("/schedules").contains("Schedules are paused"));
    let st = s.pkgpod("settings show");
    assert!(st.contains("schedules_paused = true"), "{st}");
    let (_, st) = get(&format!("{}/api/v1/repos/open/status", s.api), None);
    let st: Value = serde_json::from_str(&st).unwrap();
    let ok = st["sync"].is_object() && st["sync"]["next"].is_null();
    assert!(ok, "{st}");
    s.pkgpod("schedule resume");
    let v = s.json(&["schedule", "list"]);
    assert_eq!(v["paused"], false);
    let planned = v["planned"].as_array().unwrap();
    assert_eq!(planned.iter().filter(|p| p["repo"] == "open").count(), 4);
}

/// D6: who made a version, who started a job, and an import's summary
/// and log are shown to logged-in readers. An anonymous reader of a
/// public repository is given none of them by the API; the console
/// shows it the versions without them or where the import came from,
/// and asks it to log in for the jobs; a logged-in reader is shown all
/// of them.
#[test]
fn d6_actor_and_import_log_shown_to_logged_in_readers() {
    let s = Server::start();
    s.add_repo("src files visibility=public");
    upload_text(&s, "src", "hello.txt", "hello");
    s.add_repo("copy files visibility=public");
    s.pkgpod(&format!("import copy {} --wait", s.url("/src/")));
    s.add_user("rd", &[("copy", "read")]);
    let id = s.json(&["job", "list", "copy"])[0]["id"].as_i64().unwrap();
    let api = |p: &str| format!("{}/api/v1{p}", s.api);
    let json_of = |p: &str, auth| -> Value {
        let (st, body) = get(&api(p), auth);
        assert_eq!(st, 200, "{p}: {body}");
        serde_json::from_str(&body).unwrap()
    };
    let rd = Some(("rd", "rd-password"));
    let hidden = "its summary and log are shown to logged-in readers";

    // Anonymous: no actor, no import summary, report or log.
    let versions = json_of("/repos/copy/versions", None);
    let list = versions.as_array().unwrap();
    assert_eq!(list.len(), 2, "made, then imported: {versions}");
    assert!(list.iter().all(|v| v["actor"] == ""), "{versions}");
    assert_eq!(json_of("/repos/copy/versions/2", None)["actor"], "");
    let jobs = json_of("/repos/copy/jobs", None);
    assert_eq!(jobs[0]["kind"], "import", "{jobs}");
    assert_eq!(jobs[0]["actor"], "", "{jobs}");
    assert_eq!(jobs[0]["summary"], hidden, "{jobs}");
    assert!(jobs[0]["report"].is_null(), "{jobs}");
    let job = json_of(&format!("/jobs/{id}"), None);
    let shown = (&job["actor"], &job["summary"], &job["log"]);
    assert_eq!(shown, (&json!(""), &json!(hidden), &json!("")), "{job}");
    assert_eq!(get(&api(&format!("/jobs/{id}/log")), None).0, 401);
    for p in ["/r/copy/jobs", &format!("/jobs/{id}")] {
        let (_, body) = get(&format!("{}{p}", s.api), None);
        assert!(body.contains("action=\"/login\""), "{p}: {body}");
    }
    let (st, part) = get(&format!("{}/r/copy/versions", s.api), None);
    assert_eq!(st, 200, "{part}");
    assert!(part.contains(">imported 1 file(s)<"), "{part}");
    for x in [">admin<", "/src/", "/jobs/"] {
        assert!(!part.contains(x), "{x}: {part}");
    }

    // A logged-in reader: all of it.
    let versions = json_of("/repos/copy/versions", rd);
    assert_eq!(versions[0]["actor"], "admin", "{versions}");
    assert_eq!(json_of("/repos/copy/versions/2", rd)["actor"], "admin");
    let jobs = json_of("/repos/copy/jobs", rd);
    assert_eq!(jobs[0]["actor"], "admin", "{jobs}");
    let summary = jobs[0]["summary"].as_str().unwrap();
    assert!(summary.contains("imported"), "{jobs}");
    let job = json_of(&format!("/jobs/{id}"), rd);
    assert!(!job["log"].as_str().unwrap().is_empty(), "{job}");
    let (st, log) = get(&api(&format!("/jobs/{id}/log")), rd);
    assert_eq!(st, 200, "{log}");
    let console = Console::login(&s, "rd", "rd-password");
    let part = console.text("/r/copy/versions");
    assert!(part.contains(">admin<"), "{part}");
    let part = console.text("/r/copy/jobs");
    assert!(part.contains(">admin<") && part.contains(summary), "{part}");
}

/// A deb mirror's trace: after a sync that went well, over http and
/// over rsync, `project/trace/<its first address's host>` in ftpsync's
/// fields (the upstream named by its host alone) and `_hierarchy` below
/// the upstream's. An rsync mirror checks what it received (the
/// signature against its keyring, the indexes, the pool files); one
/// that keeps failing the check ends failed after the index pass ran
/// again twice, and writes no trace.
#[test]
fn deb_mirror_trace_and_rsync_checks() {
    if !have("dpkg-deb") || !have("gpg") || !have("rsync") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    public_deb(&s, "up", "name=stable components=main");
    upload_deb(&s, "up", "hello", "1.0", "amd64", "");
    let (_, key) = get(&s.url("/up/key.asc"), None);
    let keyring = format!("keyring={key}");
    let spec = format!(
        "src deb mirror source={} dists=stable urls=http://src.example.org/src/",
        s.url("/up/")
    );
    s.add_repo_with(&spec, &[&keyring]);
    s.pkgpod("sync src --wait");
    let trees = s.dir.path().join("data/storages/main/trees");
    let read = |p: &str| std::fs::read_to_string(trees.join(p)).unwrap_or_default();
    let text = read("src/project/trace/src.example.org");
    for line in [
        "Running on host: src.example.org",
        "Upstream-mirror: 127.0.0.1",
    ] {
        assert!(text.lines().any(|l| l == line), "{line}: {text}");
    }
    let fields: Vec<&str> = text
        .lines()
        .skip(1)
        .map(|l| l.split(':').next().unwrap())
        .collect();
    let want = [
        "Date",
        "Date-Started",
        "Creator",
        "Running on host",
        "Upstream-mirror",
    ];
    assert_eq!(fields, want, "{text}");
    let src_line = "src.example.org src.example.org src.example.org 127.0.0.1\n";
    assert_eq!(read("src/project/trace/_hierarchy"), src_line);

    // Over rsync, from a copy of that tree.
    let up = s.dir.path().join("rsync-up");
    std::fs::create_dir_all(&up).unwrap();
    let copied = Command::new("cp")
        .arg("-a")
        .arg(format!("{}/.", trees.join("src").display()))
        .arg(&up)
        .status()
        .unwrap();
    assert!(copied.success());
    let d = RsyncDaemon::start(&up);
    let spec = format!(
        "rs deb mirror source={} urls=http://rs.example.org/rs/",
        d.url
    );
    s.add_repo_with(&spec, &[&keyring]);
    s.pkgpod("sync rs --wait");
    let text = read("rs/project/trace/rs.example.org");
    assert!(text.contains("\nUpstream-mirror: 127.0.0.1\n"), "{text}");
    let rs_line = "rs.example.org rs.example.org rs.example.org 127.0.0.1\n";
    assert_eq!(
        read("rs/project/trace/_hierarchy"),
        format!("{src_line}{rs_line}")
    );
    let jobs = s.json(&["job", "list", "rs"]);
    assert_eq!(jobs[0]["report"]["reruns"], 0, "{jobs}");
    let log = s.json(&["job", "show", &jobs[0]["id"].to_string()])["log"].to_string();
    assert!(
        log.contains("checked: the tree is what its Release files list"),
        "{log}"
    );

    // An index the Release lists that the upstream no longer ships, an
    // old copy of it here: not received again by the rerun, so kept
    // (prune is off), told and not checked, where it failed every sync.
    let plain = "dists/stable/main/binary-amd64/Packages";
    assert!(up.join(plain).is_file());
    std::fs::remove_file(up.join(plain)).unwrap();
    std::fs::write(trees.join("rs").join(plain), "an old index").unwrap();
    s.pkgpod("sync rs --wait");
    let jobs = s.json(&["job", "list", "rs"]);
    assert_eq!(jobs[0]["state"], "ok", "{jobs}");
    assert_eq!(jobs[0]["report"]["reruns"], 1, "{jobs}");
    let warned = format!("are kept (prune is off) and not checked: {plain}");
    assert!(jobs[0]["report"].to_string().contains(&warned), "{jobs}");

    // An index upstream that is not what its Release lists.
    std::fs::remove_file(trees.join("rs/project/trace/rs.example.org")).unwrap();
    let packages = up.join("dists/stable/main/binary-amd64/Packages.gz");
    std::fs::remove_file(&packages).unwrap();
    std::fs::write(&packages, "not the index").unwrap();
    assert!(s.try_pkgpod("sync rs --wait").is_err());
    let jobs = s.json(&["job", "list", "rs"]);
    assert_eq!(jobs[0]["state"], "failed", "{jobs}");
    let summary = jobs[0]["summary"].as_str().unwrap();
    let said = summary.contains("the index pass ran again 2 time(s)")
        && summary.contains("Packages.gz is not what its Release lists");
    assert!(said, "{summary}");
    assert_eq!(jobs[0]["report"]["reruns"], 2, "{jobs}");
    assert!(!trees.join("rs/project/trace/rs.example.org").exists());
}

/// An http mirror of a private upstream logs in with its upstream
/// secret, set as a proxy's is (for its source's origin); the value is
/// in no job's log, summary or report, nor in the repository. A mirror
/// with no http(s) source has no origin to name one by.
#[test]
fn http_mirror_logs_in_with_its_upstream_secret() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    s.add_repo("up deb");
    s.pkgpod("op up dist-set name=stable components=main -y");
    upload_deb(&s, "up", "hello", "1.0", "amd64", "");
    s.add_user("acme", &[("up", "read")]);
    s.add_repo(&format!(
        "mir deb mirror source={} dists=stable",
        s.url("/up/")
    ));
    // Without one: the upstream answers 401.
    assert!(s.try_pkgpod("sync mir --wait").is_err());
    let jobs = s.json(&["job", "list", "mir"]);
    let summary = jobs[0]["summary"].as_str().unwrap();
    assert!(summary.contains("401"), "{summary}");
    let set = ["repo", "secret", "set", "mir", "basic", "--user", "acme"];
    let out = s.cli_in(&[&set[..], &["--secret-stdin"]].concat(), "acme-password");
    let origin = s.url("/").trim_end_matches('/').to_string();
    assert_eq!(
        out.unwrap().trim(),
        format!("mir: basic secret set for {origin}")
    );
    let rows = s.json(&["repo", "secret", "list", "mir"]);
    assert_eq!(rows[0]["used"], true, "{rows}");
    s.pkgpod("sync mir --wait");
    let tree = s.dir.path().join("data/storages/main/trees/mir");
    assert!(
        tree.join("pool/main/h/hello/hello_1.0_amd64.deb").is_file(),
        "{}",
        s.pkgpod("job list mir")
    );
    // Never shown: not in the jobs, their logs, the repository.
    let basic = "YWNtZTphY21lLXBhc3N3b3Jk"; // acme:acme-password
    let mut shown = s.json(&["job", "list", "mir"]).to_string();
    for j in s.json(&["job", "list", "mir"]).as_array().unwrap() {
        shown.push_str(&s.json(&["job", "show", &j["id"].to_string()]).to_string());
    }
    shown.push_str(&s.json(&["repo", "show", "mir"]).to_string());
    for v in ["acme-password", basic] {
        assert!(!shown.contains(v), "{v}: {shown}");
    }
    // An rsync source has no http(s) origin of its own.
    s.add_repo("rs deb mirror source=rsync://127.0.0.1:9/m/");
    let set = ["repo", "secret", "set", "rs", "bearer", "--secret-stdin"];
    let e = s.cli_in(&set, "hello-token-1").unwrap_err();
    assert!(e.contains("no http(s) upstream"), "{e}");
}

/// `t` (unix seconds) as a time's address names it, `YYYYMMDDTHHMMSSZ`.
fn mirror_time(t: i64) -> String {
    let ts = jiff::Timestamp::from_second(t).unwrap();
    ts.strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// A deb mirror that keeps its syncs as versions: each sync that brought
/// a change makes one, none where nothing changed (the trace it writes
/// of each sync aside); the current files are its tree's, and `@1/`
/// serves the first sync's from the store after the upstream changed
/// them, as apt reads them; a time and a label name a sync. Re-signed,
/// a version's Release files are signed with our key, without the
/// upstream's Valid-Until. A mirror that keeps none is as before: `@1`
/// is a name there.
#[test]
fn versioned_deb_mirror_serves_each_sync() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    key(&s, "ours");
    public_deb(&s, "up", "name=stable components=main");
    s.pkgpod("repo set up valid_days=7");
    upload_deb(&s, "up", "hello", "1.0", "amd64", "");
    let (_, up_key) = get(&s.url("/up/key.asc"), None);
    let keyring = format!("keyring={up_key}");
    let source = s.url("/up/");
    // Served where it is asked, so it writes a trace of each sync.
    let spec = |name: &str, more: &str| {
        let at = s.url(&format!("/{name}/"));
        format!(
            "{name} deb mirror source={source} dists=stable components=main visibility=public \
             urls={at} {more}"
        )
    };
    s.add_repo_with(
        &spec("mir", "versions=true resign=true key=ours"),
        &[&keyring],
    );
    s.add_repo_with(&spec("plain", ""), &[&keyring]);
    let sync = |name: &str| s.pkgpod(&format!("sync {name} --wait"));
    let out = sync("mir");
    assert!(out.contains("; version 1"), "{out}");
    let out = sync("plain");
    assert!(!out.contains("version"), "{out}");
    let read = |path: &str| get(&s.url(path), None);
    let packages = "dists/stable/main/binary-amd64/Packages";
    let first = read(&format!("/mir/{packages}")).1;
    assert!(first.contains("Version: 1.0"), "{first}");

    // A change upstream: the next version; none where nothing changed.
    upload_deb(&s, "up", "hello", "1.1", "amd64", "");
    let out = sync("mir");
    assert!(out.contains("; version 2"), "{out}");
    let out = sync("mir");
    assert!(out.contains("nothing changed: no version"), "{out}");
    let v = s.json(&["versions", "mir"]);
    let seqs: Vec<i64> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, [2, 1], "{v}");
    assert_eq!(v[0]["origin"]["kind"], "sync", "{v}");
    let jobs = s.json(&["job", "list", "mir"]);
    assert_eq!(jobs[1]["report"]["version"], 2, "{jobs}");
    // Its trace, written by each sync: in the tree, in no version.
    let trace = "project/trace/127.0.0.1";
    assert!(read(&format!("/mir/{trace}")).1.contains("Date:"));
    assert_eq!(read(&format!("/mir/@2/{trace}")).0, 404);

    // The tree now, the first sync from the store.
    assert!(read(&format!("/mir/{packages}")).1.contains("Version: 1.1"));
    assert_eq!(read(&format!("/mir/@1/{packages}")), (200, first.clone()));
    let pool = "pool/main/h/hello/hello_{}_amd64.deb";
    let deb = |v: &str| pool.replace("{}", v);
    assert_eq!(read(&format!("/mir/{}", deb("1.1"))).0, 200);
    assert_eq!(read(&format!("/mir/@1/{}", deb("1.1"))).0, 404);
    assert_eq!(read(&format!("/mir/@1/{}", deb("1.0"))).0, 200);
    // A time: the version current then; a label: the sync it names.
    let start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 30 * 86400;
    sql(
        &s,
        &format!(
            "UPDATE versions SET created = {start} + seq * 3600,
                 replaced = CASE WHEN replaced IS NULL THEN NULL
                                 ELSE {start} + (seq + 1) * 3600 END
             WHERE repo = (SELECT id FROM repos WHERE name = 'mir')"
        ),
    );
    let then = mirror_time(start + 3600 + 60);
    assert_eq!(
        read(&format!("/mir/@{then}/{packages}")),
        (200, first.clone())
    );
    s.pkgpod("label set mir first --version 1");
    assert_eq!(
        read(&format!("/mir/@first/{packages}")),
        (200, first.clone())
    );

    // Re-signed: the tree's Release keeps the upstream's end of
    // validity; the first sync's is ours, and has none.
    let (_, our_key) = read("/mir/key.asc");
    assert!(read("/mir/dists/stable/Release").1.contains("Valid-Until"));
    let (st, old) = read("/mir/@1/dists/stable/InRelease");
    assert_eq!(st, 200);
    assert!(old.contains("BEGIN PGP SIGNED MESSAGE"), "{old}");
    assert!(!old.contains("Valid-Until"), "{old}");
    let (st, rel) = read("/mir/@1/dists/stable/Release");
    assert!(st == 200 && !rel.contains("Valid-Until"), "{rel}");
    if have("apt-get") {
        let lists = [format!("{} stable main", s.url("/mir/@1/"))];
        let a = apt_dir(s.dir.path(), "apt-v1", Some(&our_key), &lists);
        apt_ok(&a, &["update"]);
        apt_ok(&a, &["download", "hello"]);
        let got: Vec<String> = std::fs::read_dir(&a)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".deb"))
            .collect();
        assert_eq!(got, ["hello_1.0_amd64.deb"], "the first sync's");
    }

    // A mirror that keeps none: no versions, `@1` a name.
    assert!(
        s.json(&["versions", "plain"])
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(read(&format!("/plain/@1/{packages}")).0, 404);
    assert!(
        read(&format!("/plain/{packages}"))
            .1
            .contains("Version: 1.0")
    );
}

/// A files mirror that keeps its syncs as versions: two syncs make two;
/// `@1/` serves a file as the first sync had it (its time too) after the
/// upstream changed it, and a label keeps that sync; retention drops a
/// version neither labelled nor young, and a collection frees the blobs
/// only it named, never a file of the received tree. One that keeps
/// none is as before: no versions, its files linked nowhere.
#[test]
fn versioned_files_mirror_keeps_and_drops_syncs() {
    use sha2::Digest as _;
    use std::os::unix::fs::MetadataExt;
    let s = Server::start();
    // Its versions keep no blob the mirror's do not.
    s.add_repo("src files visibility=public keep_versions=0 keep_days=0");
    let tok = s.add_token("ci --repos src --write");
    let put = |path: &str, body: &[u8]| {
        let auth = Some(("token", tok.as_str()));
        let (st, out) = put_as(&s.url(&format!("/src/{path}")), auth, body.to_vec());
        assert_eq!(st, 201, "{path}: {out}");
    };
    put("iso/a.iso", b"one");
    put("iso/b.iso", b"two");
    let src = s.url("/src/");
    s.add_repo(&format!(
        "m files mirror source={src} visibility=public versions=true keep_days=0"
    ));
    s.add_repo(&format!(
        "plain files mirror source={src} visibility=public"
    ));
    let sync = |name: &str| s.pkgpod(&format!("sync {name} --wait"));
    let out = sync("m");
    assert!(out.contains("; version 1"), "{out}");
    s.pkgpod("label set m first");
    put("iso/b.iso?replace=1", b"three");
    let out = sync("m");
    assert!(out.contains("; version 2"), "{out}");
    let out = sync("m");
    assert!(out.contains("nothing changed: no version"), "{out}");
    let read = |path: &str| get(&s.url(path), None);
    assert_eq!(read("/m/iso/b.iso").1, "three");
    for at in ["@1", "@first"] {
        assert_eq!(read(&format!("/m/{at}/iso/b.iso")), (200, "two".into()));
    }
    assert_eq!(read("/m/@2/iso/b.iso").1, "three");
    let listing = read("/m/@1/iso/").1;
    assert!(listing.contains("b.iso"), "{listing}");
    let modified = |path: &str| {
        let r = reqwest::blocking::Client::new()
            .head(s.url(path))
            .send()
            .unwrap();
        let lm = r.headers().get("last-modified").cloned();
        lm.map(|v| v.to_str().unwrap().to_string())
    };
    let a = modified("/m/iso/a.iso");
    assert!(a.is_some());
    assert_eq!(modified("/m/@1/iso/a.iso"), a);

    // A third change: version 2, neither labelled nor young, goes.
    put("iso/b.iso?replace=1", b"four");
    let out = sync("m");
    assert!(out.contains("; version 3"), "{out}");
    let seqs: Vec<i64> = s
        .json(&["versions", "m"])
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs, [3, 1]);
    let tree = s.dir.path().join("data/storages/main/trees/m");
    std::fs::write(tree.join("by-hand.txt"), "left here").unwrap();
    let before = tree_files(&tree);
    s.cli(&["gc", "--grace-hours", "0"]).unwrap();
    let blob = |body: &[u8]| {
        let hex: String = sha2::Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let store = s.dir.path().join("data/storages/main/store");
        store.join(&hex[..2]).join(hex)
    };
    assert!(!blob(b"three").exists(), "version 2's alone");
    for kept in [b"one".as_slice(), b"two", b"four"] {
        assert!(blob(kept).exists(), "{}", String::from_utf8_lossy(kept));
    }
    assert_eq!(tree_files(&tree), before, "the tree is left as it was");
    assert_eq!(read("/m/@1/iso/b.iso").1, "two");
    assert_eq!(read("/m/iso/b.iso").1, "four");

    // One that keeps none: no versions, its files its tree's alone.
    sync("plain");
    let out = sync("plain");
    assert!(!out.contains("version"), "{out}");
    assert!(
        s.json(&["versions", "plain"])
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(read("/plain/@1/iso/b.iso").0, 404);
    let plain = s
        .dir
        .path()
        .join("data/storages/main/trees/plain/iso/b.iso");
    assert_eq!(std::fs::metadata(plain).unwrap().nlink(), 1);
}

/// A backup without --mirrors leaves out a versioned mirror's versions
/// and labels, and the files only they name (the store keeps what a
/// hosted repository names too), saying so, naming its protected labels
/// and the groups that pin one; restored, it checks whole, the group
/// reading without that member. With --mirrors they are in, and a
/// restore serves the labelled sync again. `admin check --deep` reads
/// those files through only with --mirrors, and says so; --mirrors
/// without --deep is refused.
#[test]
fn versioned_mirror_backup_and_deep_check_follow_mirrors() {
    use sha2::Digest as _;
    let s = Server::start();
    s.add_repo("src files visibility=public keep_versions=0 keep_days=0");
    let tok = s.add_token("ci --repos src --write");
    let put = |path: &str, body: &[u8]| {
        let auth = Some(("token", tok.as_str()));
        let (st, out) = put_as(&s.url(&format!("/src/{path}")), auth, body.to_vec());
        assert_eq!(st, 201, "{path}: {out}");
    };
    put("a.txt", b"hosted too");
    put("b.txt", b"two");
    let src = s.url("/src/");
    s.add_repo(&format!(
        "m files mirror source={src} visibility=public versions=true"
    ));
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("; version 1"), "{out}");
    s.pkgpod("label set m first");
    s.pkgpod("label protect m first");
    s.add_repo("g files group members=m@first,src visibility=public");
    put("b.txt?replace=1", b"three");
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("; version 2"), "{out}");
    let blob = |root: &Path, body: &[u8]| {
        let hex: String = sha2::Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        root.join("storages/main/store").join(&hex[..2]).join(hex)
    };
    let data = s.dir.path().join("data");
    assert!(blob(&data, b"two").exists(), "version 1's alone");

    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("of versioned mirrors by their size alone: --mirrors hashes them"),
        "{out}"
    );
    let (ok, out) = s.admin(&["check", "--deep", "--mirrors"]);
    assert!(ok && out.contains(" blobs (hashed); "), "{out}");
    let (ok, out) = s.admin(&["check", "--mirrors"]);
    assert!(!ok && out.contains("--deep"), "{out}");

    let plain = s.dir.path().join("backup");
    let (ok, out) = s.admin(&["backup", plain.to_str().unwrap()]);
    assert!(ok, "{out}");
    assert!(
        out.contains("2 version(s) of 1 mirror(s) that keep their syncs, with their labels, and the 1 file(s) only they name are not in the backup: back up with --mirrors"),
        "{out}"
    );
    assert!(
        out.contains("protected labels of mirrors not in the backup: m@first"),
        "{out}"
    );
    assert!(
        out.contains("g: its member m@first is pinned at a mirror's label the backup does not hold: after a restore it is read without it"),
        "{out}"
    );
    assert!(!out.contains("missing"), "{out}");
    assert!(!blob(&plain, b"two").exists());
    for kept in [b"hosted too".as_slice(), b"three"] {
        assert!(
            blob(&plain, kept).exists(),
            "{}",
            String::from_utf8_lossy(kept)
        );
    }
    let c = rusqlite::Connection::open(plain.join("pkgpod.db")).unwrap();
    let n: i64 = c
        .query_row(
            "SELECT count(*) FROM versions v JOIN repos r ON r.id = v.repo WHERE r.name = 'm'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
    // Restored, it checks whole.
    drop(c);
    let back = s.dir.path().join("restored-plain");
    let cfg = s.dir.path().join("restored-plain.toml");
    write_config(&cfg, &back, "127.0.0.1:0", "");
    let (ok, out) = admin_of(&cfg, &["restore", plain.to_str().unwrap()]);
    assert!(ok && !out.contains("missing"), "{out}");
    assert!(!blob(&back, b"two").exists());
    for check in [&["check"][..], &["check", "--deep", "--mirrors"]] {
        let (ok, out) = admin_of(&cfg, check);
        assert!(ok && !out.contains("problem"), "{check:?}: {out}");
    }

    let all = s.dir.path().join("backup-all");
    let (ok, out) = s.admin(&["backup", all.to_str().unwrap(), "--mirrors"]);
    assert!(ok && !out.contains("version(s) of"), "{out}");
    assert!(blob(&all, b"two").exists());
    let restored = s.dir.path().join("restored");
    let cfg = s.dir.path().join("restored.toml");
    write_config(&cfg, &restored, "127.0.0.1:0", "");
    let (ok, out) = admin_of(&cfg, &["restore", all.to_str().unwrap()]);
    assert!(ok && !out.contains("missing"), "{out}");
    assert!(blob(&restored, b"two").exists());
    let (ok, out) = admin_of(&cfg, &["check", "--deep", "--mirrors"]);
    assert!(ok, "{out}");
}

/// A host's mirrors.json, after a sync: tunasync's fields of each
/// mirror the caller may read, its size as its tree was walked after
/// the sync (the job's report says what the sync took, and that size),
/// its upstream's host alone to an anonymous caller and the whole
/// address to a server admin; a private mirror only to who may read it.
#[test]
fn mirror_status_json_after_a_sync() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    public_deb(&s, "up", "name=stable components=main");
    upload_deb(&s, "up", "hello", "1.0", "amd64", "");
    let (_, key) = get(&s.url("/up/key.asc"), None);
    let keyring = format!("keyring={key}");
    let source = s.url("/up/");
    let spec = format!("mir deb mirror source={source} dists=stable visibility=public");
    s.add_repo_with(&spec, &[&keyring]);
    s.add_repo("acme deb mirror source=http://acme.example.org/debian/ dists=stable");
    s.pkgpod("sync mir --wait");
    // The tree is walked as the job has ended.
    let mut jobs = s.json(&["job", "list", "mir"]);
    for _ in 0..100 {
        if jobs[0]["report"]["measure"]["tree_files"].is_u64() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        jobs = s.json(&["job", "list", "mir"]);
    }
    let m = &jobs[0]["report"]["measure"];
    let measured = m["seconds"].is_u64()
        && m["samples"].as_u64() >= Some(1)
        && m["tree_files"].as_u64() > Some(0)
        && m["tree_bytes"].as_u64() > Some(0);
    assert!(measured, "{jobs}");
    let log = s.json(&["job", "show", &jobs[0]["id"].to_string()])["log"].to_string();
    assert!(log.contains("measured: "), "{log}");

    let url = s.url("/.well-known/pkgpod/mirrors.json");
    let (st, body) = get(&url, None);
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
    let mir = &v[0];
    assert_eq!(mir["name"], "mir", "{v}");
    assert_eq!(mir["status"], "success", "{v}");
    assert_eq!(mir["path"], "/mir/", "{v}");
    assert_eq!(mir["upstream"], "127.0.0.1", "{v}");
    assert_eq!(mir["size_bytes"], m["tree_bytes"], "{v}");
    assert!(
        mir["last_update_ts"].is_i64() && mir["last_update"].is_string(),
        "{v}"
    );
    assert_eq!(mir["last_ended_ts"], mir["last_update_ts"], "{v}");
    for k in ["next_schedule", "next_schedule_ts", "behind"] {
        assert!(mir[k].is_null(), "{k}: {v}");
    }
    assert!(!body.contains("/up/") && !body.contains("acme"), "{body}");

    let pw = admin_password(&s);
    let (_, body) = get(&url, Some(("admin", pw.as_str())));
    let v: Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["acme", "mir"], "{v}");
    assert_eq!(v[0]["status"], "none", "{v}");
    assert_eq!(v[1]["upstream"], source.as_str(), "{v}");
}

/// A re-signed deb mirror that keeps its syncs, with an address: the
/// Release files it signs, its tree's and each version's, name where its
/// snapshots are (once: the upstream's has an Origin, which apt reads
/// the line with), so `apt update --snapshot <time>` with nothing set on
/// the client reads the sync current then. A sync exported is what its
/// snapshot address serves: our key, which the version does not hold,
/// and its Release files with that line, without the upstream's
/// Valid-Until, signed by us; its number exports it too. A keyring that
/// drops the upstream's key keeps the syncs kept, checked as they were
/// made; one without that record (made before), and the tree, answer
/// 503.
#[test]
fn versioned_deb_mirror_snapshots_line_and_export() {
    if !have("dpkg-deb") || !have("gpg") || !have("tar") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    key(&s, "ours");
    public_deb(&s, "up", "name=stable components=main");
    s.pkgpod("repo set up valid_days=7 origin=acme");
    upload_deb(&s, "up", "hello", "1.0", "all", "");
    let (_, up_key) = get(&s.url("/up/key.asc"), None);
    let keyring = format!("keyring={up_key}");
    let base = s.url("/mir/");
    let spec = format!(
        "mir deb mirror source={} dists=stable components=main visibility=public \
         urls={base} versions=true resign=true key=ours",
        s.url("/up/")
    );
    s.add_repo_with(&spec, &[&keyring]);
    let out = s.pkgpod("sync mir --wait");
    assert!(out.contains("; version 1"), "{out}");
    upload_deb(&s, "up", "hello", "2.0", "all", "");
    let out = s.pkgpod("sync mir --wait");
    assert!(out.contains("; version 2"), "{out}");
    let read = |path: &str| get(&s.url(path), None);
    let up = read("/up/dists/stable/Release").1;
    assert!(up.starts_with("Origin: acme\n") && !up.contains("Snapshots:"));
    let line = format!("\nSnapshots: {base}@@SNAPSHOTID@/\n");
    for at in ["/mir/dists/stable/", "/mir/@1/dists/stable/"] {
        for f in ["Release", "InRelease"] {
            let (st, text) = read(&format!("{at}{f}"));
            assert_eq!(st, 200, "{at}{f}: {text}");
            assert!(text.contains(&line), "{at}{f}: {text}");
            assert_eq!(text.matches("Snapshots:").count(), 1, "{text}");
        }
    }
    assert!(read("/mir/dists/stable/Release").1.contains("Valid-Until"));
    assert!(
        !read("/mir/@1/dists/stable/Release")
            .1
            .contains("Valid-Until")
    );
    let (_, our_key) = read("/mir/key.asc");

    if have("apt-get") {
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            - 30 * 86400;
        sql(
            &s,
            &format!(
                "UPDATE versions SET created = {start} + seq * 3600,
                     replaced = CASE WHEN replaced IS NULL THEN NULL
                                     ELSE {start} + (seq + 1) * 3600 END
                 WHERE repo = (SELECT id FROM repos WHERE name = 'mir')"
            ),
        );
        let lists = [format!("{base} stable main")];
        let a = apt_dir(s.dir.path(), "apt-snapshot", Some(&our_key), &lists);
        apt_ok(&a, &["update"]);
        for (seq, want) in [(1, "1.0"), (2, "2.0")] {
            let id = mirror_time(start + seq * 3600 + 1800);
            apt_ok(&a, &["update", "--snapshot", &id]);
            apt_ok(&a, &["download", "--snapshot", &id, "hello"]);
            let deb = a.join(format!("hello_{want}_all.deb"));
            assert!(deb.is_file(), "{id}: hello {want} not fetched");
            std::fs::remove_file(deb).unwrap();
        }
    }

    // Exported: version 1 by its label, and by its number.
    s.pkgpod("label set mir first --version 1");
    for at in ["mir@first", "mir@1"] {
        let tar = s.dir.path().join(format!("{at}.tar"));
        let out = s.cli(&["export", at, "-o", tar.to_str().unwrap()]).unwrap();
        assert!(out.contains("version 1 exported"), "{out}");
        let dir = s.dir.path().join(format!("{at}.d"));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = Command::new("tar")
            .arg("-xf")
            .arg(&tar)
            .arg("-C")
            .arg(&dir)
            .status()
            .unwrap();
        assert!(ok.success());
        let file = |p: &str| std::fs::read_to_string(dir.join(p)).unwrap_or_default();
        assert_eq!(file("key.asc"), our_key, "{at}");
        let rel = file("dists/stable/Release");
        assert!(rel.contains(&line) && !rel.contains("Valid-Until"), "{rel}");
        let signed = file("dists/stable/InRelease");
        assert!(signed.contains("BEGIN PGP SIGNED MESSAGE"), "{signed}");
        assert!(signed.contains(&line), "{signed}");
        assert_eq!(signed, read("/mir/@1/dists/stable/InRelease").1, "{at}");
        let toc: Value = serde_json::from_str(&file("toc.json")).unwrap();
        assert_eq!(toc["version"], 1, "{toc}");
        let paths: Vec<&str> = toc["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["path"].as_str().unwrap())
            .collect();
        assert!(paths.contains(&"key.asc"), "{paths:?}");
        assert!(
            paths.contains(&"pool/main/h/hello/hello_1.0_all.deb"),
            "{paths:?}"
        );
        assert!(!paths.iter().any(|p| p.contains("hello_2.0")), "{paths:?}");
    }

    // The upstream's key dropped from the keyring: the syncs checked as
    // they were made stay; version 2 without that record does not.
    sql(
        &s,
        "UPDATE versions SET release_checked = NULL
         WHERE seq = 2 AND repo = (SELECT id FROM repos WHERE name = 'mir')",
    );
    let at_1 = read("/mir/@1/dists/stable/InRelease").1;
    s.cli(&["repo", "set", "mir", &format!("keyring={our_key}")])
        .unwrap();
    assert_eq!(read("/mir/@1/dists/stable/InRelease"), (200, at_1));
    let (st, text) = read("/mir/@first/dists/stable/Release");
    assert!(st == 200 && text.contains(&line), "{st}: {text}");
    for at in [
        "/mir/@2/dists/stable/InRelease",
        "/mir/dists/stable/InRelease",
    ] {
        assert_eq!(read(at).0, 503, "{at}");
    }
}

/// A re-signed deb mirror that keeps its syncs, with an address, whose
/// upstream's Release has neither an Origin nor a Label serves no
/// Snapshots line (apt would not read it): `repo show` (the API's
/// `warnings`) and the doctor say so, naming the dist, until a sync
/// brings a Release that names one.
#[test]
fn doctor_and_repo_show_warn_of_a_mirror_snapshots_line_left_out() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    key(&s, "ours");
    public_deb(&s, "up", "name=stable components=main");
    upload_deb(&s, "up", "hello", "1.0", "all", "");
    let (_, up_key) = get(&s.url("/up/key.asc"), None);
    let keyring = format!("keyring={up_key}");
    let spec = format!(
        "mir deb mirror source={} dists=stable components=main visibility=public \
         urls={} versions=true resign=true key=ours",
        s.url("/up/"),
        s.url("/mir/")
    );
    s.add_repo_with(&spec, &[&keyring]);
    s.pkgpod("sync mir --wait");
    let read = |path: &str| get(&s.url(path), None).1;
    let up = read("/up/dists/stable/Release");
    assert!(!up.contains("Origin:") && !up.contains("Label:"), "{up}");
    assert!(!read("/mir/dists/stable/Release").contains("Snapshots:"));
    let said = "mir: the upstream's Release of stable has neither Origin nor Label";
    let warnings = || s.json(&["repo", "show", "mir"])["warnings"].clone();
    assert!(warnings().to_string().contains(said), "{}", warnings());
    let out = s.cli_said(&["repo", "show", "mir"]).unwrap();
    assert!(out.contains(&format!("warning: {said}")), "{out}");
    let pw = admin_password(&s);
    let (st, doctor, _) = call(
        &s,
        Method::GET,
        "/api/v1/doctor",
        As::User("admin", &pw),
        Value::Null,
    );
    assert_eq!(st, 200, "{doctor}");
    let items = doctor["items"].as_array().unwrap();
    let warned: Vec<&Value> = items.iter().filter(|i| i["id"] == "snapshots").collect();
    assert_eq!(warned.len(), 1, "{doctor}");
    assert_eq!(
        (&warned[0]["of"], &warned[0]["level"]),
        (&"mir".into(), &"warn".into())
    );
    let w = warned[0]["said"].as_str().unwrap();
    assert!(
        w.starts_with("the upstream's Release of stable has neither"),
        "{w}"
    );

    // The upstream's Release names an origin: the line, no warning.
    s.pkgpod("repo set up origin=acme");
    s.pkgpod("sync mir --wait");
    assert!(read("/mir/dists/stable/Release").contains("\nSnapshots: "));
    assert_eq!(warnings(), Value::Null);
}

/// A files mirror over rsync with deletions that keeps its syncs (as a
/// mirror of dated cloud images is kept): a sync that moved `current` to
/// a new release and dropped the old one makes the next version, and
/// the first one still serves the release it had, through its link too.
/// A group pins it at a label: the group reads that sync (its files,
/// its listings) from the store while the tree moved on, follows the
/// label, and the label is not removed meanwhile; one that keeps no
/// versions is not pinned. The labelled sync exports with its link.
#[test]
fn versioned_files_mirror_over_rsync_pinned_in_a_group() {
    if !have("rsync") || !have("tar") {
        return;
    }
    let s = Server::start();
    let up = s.dir.path().join("rsync-images");
    let write = |rel: &str, body: &str| {
        let p = up.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    write("releases/20261101/hello.img", "one");
    write("README", "readme 1");
    std::os::unix::fs::symlink("20261101", up.join("releases/current")).unwrap();
    let d = RsyncDaemon::start(&up);
    s.add_repo(&format!(
        "m files mirror source={} visibility=public prune=true versions=true",
        d.url
    ));
    s.add_repo(&format!(
        "plain files mirror source={} visibility=public",
        d.url
    ));
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("; version 1"), "{out}");
    s.pkgpod("label set m first");
    write("releases/20261201/hello.img", "two");
    std::fs::remove_file(up.join("releases/current")).unwrap();
    std::os::unix::fs::symlink("20261201", up.join("releases/current")).unwrap();
    std::fs::remove_dir_all(up.join("releases/20261101")).unwrap();
    write("README", "readme 2");
    let out = s.pkgpod("sync m --wait");
    assert!(out.contains("; version 2"), "{out}");
    let read = |path: &str| get(&s.url(path), None);
    let now = [
        ("/m/releases/current/hello.img", 200, "two"),
        ("/m/README", 200, "readme 2"),
        ("/m/@1/releases/current/hello.img", 200, "one"),
        ("/m/@first/releases/20261101/hello.img", 200, "one"),
        ("/m/@first/README", 200, "readme 1"),
        ("/m/@2/releases/20261201/hello.img", 200, "two"),
    ];
    for (p, st, body) in now {
        assert_eq!(read(p), (st, body.to_string()), "{p}");
    }
    assert_eq!(read("/m/releases/20261101/hello.img").0, 404);
    assert_eq!(read("/m/@1/releases/20261201/hello.img").0, 404);

    // Pinned in a group: the labelled sync, its listings too.
    s.add_repo("h files visibility=public");
    s.cli_upload_text("extra.txt", "from h", "h -s path=extra.txt");
    s.add_repo("g files group members=m@first,h visibility=public");
    let pinned = [
        ("/g/releases/current/hello.img", 200, "one"),
        ("/g/releases/20261101/hello.img", 200, "one"),
        ("/g/README", 200, "readme 1"),
        ("/g/extra.txt", 200, "from h"),
    ];
    for (p, st, body) in pinned {
        assert_eq!(read(p), (st, body.to_string()), "{p}");
    }
    assert_eq!(read("/g/releases/20261201/hello.img").0, 404);
    let (st, list) = read("/g/releases/");
    assert_eq!(st, 200, "{list}");
    for n in ["20261101", "current"] {
        assert!(list.contains(&format!("href=\"{n}/\"")), "{n}: {list}");
    }
    assert!(!list.contains("20261201"), "{list}");
    let (_, top) = read("/g/");
    for n in ["README", "extra.txt", "releases/"] {
        assert!(top.contains(&format!("href=\"{n}\"")), "{n}: {top}");
    }
    let e = s.try_pkgpod("label delete m first -y").unwrap_err();
    let said = "label first of m is pinned by group g: take m@first out of its members first";
    assert!(e.contains(said), "{e}");
    // The label moved: the group follows.
    s.pkgpod("label set m first --version 2 --force");
    assert_eq!(
        read("/g/releases/current/hello.img"),
        (200, "two".to_string())
    );
    assert_eq!(read("/g/README"), (200, "readme 2".to_string()));
    s.pkgpod("label set m first --version 1 --force");
    // A mirror that keeps none is not pinned.
    s.pkgpod("sync plain --wait");
    let e = s
        .try_pkgpod("repo set g members=m@first,plain@first")
        .unwrap_err();
    assert!(
        e.contains("plain@first: plain is a mirror that keeps no versions"),
        "{e}"
    );

    // The labelled sync exported: its files, its link a link.
    let tar = s.dir.path().join("m-first.tar");
    let out = s
        .cli(&["export", "m@first", "-o", tar.to_str().unwrap()])
        .unwrap();
    assert!(out.contains("version 1 exported"), "{out}");
    let dir = s.dir.path().join("m-first");
    std::fs::create_dir_all(&dir).unwrap();
    let ok = Command::new("tar")
        .arg("-xf")
        .arg(&tar)
        .arg("-C")
        .arg(&dir)
        .status()
        .unwrap();
    assert!(ok.success());
    let link = std::fs::read_link(dir.join("releases/current")).unwrap();
    assert_eq!(link, PathBuf::from("../releases/20261101"));
    let file = |p: &str| std::fs::read_to_string(dir.join(p)).unwrap();
    assert_eq!(file("releases/current/hello.img"), "one");
    assert_eq!(file("README"), "readme 1");
    let toc: Value = serde_json::from_str(&file("toc.json")).unwrap();
    assert_eq!(
        toc["links"],
        json!([{"path": "releases/current", "target": "releases/20261101"}]),
        "{toc}"
    );
}

/// A deb mirror's syncs compared by package (`pkgpod diff --packages`):
/// read of the Packages each version holds (its pool files name no
/// package the catalog reads), each package at its dist's component and
/// its own architecture as a hosted repository's: one upgraded upstream
/// changed, one new added, one dropped removed; the other way round the
/// opposite; two versions alike, nothing.
#[test]
fn versioned_deb_mirror_diff_by_package() {
    if !have("dpkg-deb") || !have("gpg") {
        return;
    }
    let s = Server::start();
    key(&s, "main");
    public_deb(&s, "up", "name=stable components=main");
    upload_deb(&s, "up", "hello", "1.0", "amd64", "");
    upload_deb(&s, "up", "doc", "1.0", "all", "");
    let (_, up_key) = get(&s.url("/up/key.asc"), None);
    let keyring = format!("keyring={up_key}");
    let spec = format!(
        "mir deb mirror source={} dists=stable components=main versions=true",
        s.url("/up/")
    );
    s.add_repo_with(&spec, &[&keyring]);
    let out = s.pkgpod("sync mir --wait");
    assert!(out.contains("; version 1"), "{out}");
    upload_deb(&s, "up", "hello", "1.1", "amd64", "");
    upload_deb(&s, "up", "libfoo", "1.0", "amd64", "");
    s.pkgpod("op up remove packages=hello_1.0,doc_1.0 -y");
    let out = s.pkgpod("sync mir --wait");
    assert!(out.contains("; version 2"), "{out}");
    let rows = |from: &str, to: &str| {
        let v = s.json(&["diff", "mir", from, to, "--packages"]);
        assert_eq!(
            v["total_packages"].as_u64(),
            v["packages"].as_array().map(|a| a.len() as u64),
            "{v}"
        );
        v["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                format!(
                    "{} {} {} {} {} {}",
                    p["change"].as_str().unwrap(),
                    p["place"].as_str().unwrap(),
                    p["arch"].as_str().unwrap(),
                    p["package"].as_str().unwrap(),
                    p["old"],
                    p["new"]
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rows("1", "2"),
        [
            r#"removed stable/main all all doc ["1.0"] []"#,
            r#"changed stable/main amd64 amd64 hello ["1.0"] ["1.1"]"#,
            r#"added stable/main amd64 amd64 libfoo [] ["1.0"]"#,
        ]
    );
    assert_eq!(
        rows("2", "1"),
        [
            r#"added stable/main all all doc [] ["1.0"]"#,
            r#"changed stable/main amd64 amd64 hello ["1.1"] ["1.0"]"#,
            r#"removed stable/main amd64 amd64 libfoo ["1.0"] []"#,
        ]
    );
    assert!(rows("2", "2").is_empty());
    let table = s.cli(&["diff", "mir", "1", "--packages"]).unwrap();
    let line = table.lines().find(|l| l.contains("hello")).unwrap();
    let words: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(
        words,
        [
            "changed",
            "amd64",
            "hello",
            "1.0",
            "1.1",
            "stable/main",
            "amd64"
        ],
        "{table}"
    );
}

/// A schedule that matches no day of any year is refused wherever it is
/// set (the CLI, a mirror's settings, the console's preview), and the
/// mirror keeps none. Day fields are read as Vixie cron reads them: one
/// that starts with `*` (`*/2`) is not restricted, so both must match.
#[test]
fn schedule_that_never_runs_is_refused() {
    let s = Server::start();
    s.add_repo("m deb mirror source=http://127.0.0.1:9/ dists=x");
    let e = s.cli(&["schedule", "set", "m", "0 0 30 2 *"]).unwrap_err();
    assert!(e.contains("never runs"), "{e}");
    let e = s
        .cli(&["repo", "set", "m", "schedule=0 0 31 4,6,9,11 *"])
        .unwrap_err();
    assert!(e.contains("never runs"), "{e}");
    let r = s.json(&["repo", "show", "m"]);
    let none = r["settings"]["schedule"].as_str().unwrap_or("").is_empty();
    assert!(none, "{r}");
    let ops = Console::admin(&s, "ops");
    let pv = ops
        .get("/c/schedules/preview")
        .query(&[("schedule", "0 0 30 2 *")])
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(pv.contains("never runs"), "{pv}");

    // An odd day that is a Monday.
    s.cli(&["schedule", "set", "m", "0 0 */2 * mon"]).unwrap();
    let v = s.json(&["schedule", "list"]);
    let next = v["mirrors"][0]["next"].as_i64().unwrap();
    let next = jiff::Timestamp::from_second(next)
        .unwrap()
        .to_zoned_datetime(jiff::tz::TimeZone::system());
    assert_eq!(next.weekday(), jiff::civil::Weekday::Monday, "{next}");
    assert_eq!(next.day() % 2, 1, "{next}");
}

/// `pkgpod repo scan` reads every file of a hosted repository's current
/// version as the scanner reads an upload, packages opened: its log
/// names the file with a secret (a key pair built from parts, in a
/// .deb) and where in it, and ends with the command that would redact
/// it; its report lists the findings. It changes nothing, and is a
/// repository admin's: a reader may not start one, nor read one's
/// summary, report or log.
#[test]
fn jobs_repo_scan_finds_a_secret_in_a_package_and_changes_nothing() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    let id = ["AK", "IA", "QWERTY", "ASDFGH", "ZXCV"].concat();
    let secret = ["wJalrXUtnFEMI", "K7MDENGbPxRfi", "CYzZ8a9b0c1d2e"].concat();
    let root = s.dir.path().join("scan-build");
    std::fs::create_dir_all(root.join("DEBIAN")).unwrap();
    std::fs::create_dir_all(root.join("etc/acme")).unwrap();
    std::fs::write(
        root.join("DEBIAN/control"),
        "Package: hello\nVersion: 1.0.0\nArchitecture: all\nMaintainer: Test <test@example.invalid>\n\
         Description: test package hello\n",
    )
    .unwrap();
    std::fs::write(
        root.join("etc/acme/credentials"),
        format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n"),
    )
    .unwrap();
    let src = s.dir.path().join("scan-src");
    std::fs::create_dir_all(src.join("pool")).unwrap();
    std::fs::write(src.join("README.txt"), "hello 1.0.0\n").unwrap();
    let st = Command::new("dpkg-deb")
        .args(["--root-owner-group", "-Zgzip", "--build"])
        .arg(&root)
        .arg(src.join("pool/hello_1.0.0_all.deb"))
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    s.add_repo("acme files");
    s.pkgpod(&format!("import acme {} --wait", src.display()));
    let versions = || s.json(&["versions", "acme"]);
    let before = versions();
    let out = s.pkgpod("repo scan acme --wait");
    let deb = "pool/hello_1.0.0_all.deb";
    assert!(out.contains(&format!("{deb}: 1 secret(s)")), "{out}");
    assert!(
        out.contains("aws-access-key in pool/hello_1.0.0_all.deb!"),
        "{out}"
    );
    assert!(out.contains("etc/acme/credentials, line 2: AKIA…"), "{out}");
    assert!(!out.contains(&id) && !out.contains(&secret), "{out}");
    let redact = format!(
        "pkgpod redaction create acme {deb} --reason 'secret found by repo scan: aws-access-key'"
    );
    let lines: Vec<&str> = out.lines().collect();
    let at = lines.iter().position(|l| l.ends_with(&redact));
    assert!(at.is_some_and(|i| i + 2 == lines.len()), "{out}");
    assert!(
        lines[lines.len() - 1].contains("ok: 1 secret(s) found in 1 of 2 files"),
        "{out}"
    );
    assert_eq!(versions(), before, "changed nothing");
    let job = s.json(&["job", "list", "acme"])[0]["id"].as_i64().unwrap();
    let j = s.json(&["job", "show", &job.to_string()]);
    assert_eq!(j["kind"], "scan", "{j}");
    let found = &j["report"]["findings"][0];
    assert_eq!(found["file"], deb, "{j}");
    assert_eq!(found["rule"], "aws-access-key", "{j}");
    assert_eq!(found["line"], 2, "{j}");
    assert!(
        found["path"]
            .as_str()
            .unwrap()
            .ends_with("etc/acme/credentials"),
        "{j}"
    );
    assert!(
        found["preview"].as_str().unwrap().starts_with("AKIA…"),
        "{j}"
    );
    assert_eq!(j["report"]["commands"], json!([redact]), "{j}");
    s.add_user("bob", &[("acme", "write")]);
    let url = format!("{}/api/v1/jobs/{job}", s.api);
    let r = send_as(Method::GET, &url, Who::User("bob"), "");
    let v: Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        v["summary"],
        "its summary and log are shown to the repository's admins"
    );
    assert_eq!(v["report"], Value::Null);
    assert!(!r.body.contains("AKIA"), "{}", r.body);
    let r = send_as(Method::GET, &format!("{url}/log"), Who::User("bob"), "");
    assert_eq!(r.status, 403, "{}", r.body);
    let scan = format!("{}/api/v1/repos/acme/scan", s.api);
    assert_eq!(
        send_as(Method::POST, &scan, Who::User("bob"), "").status,
        403
    );
    // A mirror's files are not scanned.
    s.add_repo("m files mirror source=http://127.0.0.1:9/");
    let e = s.try_pkgpod("repo scan m").unwrap_err();
    assert!(e.contains("only a hosted repository"), "{e}");
}

/// `pkgpod repo scan` reads every version a hosted repository keeps: a
/// key pair two versions had and the next removed, still served under
/// their `@<n>/` paths, is found there, and the command its log ends
/// with (by the file's sha256: the current version has no path of it)
/// takes it out of serving there (410).
#[test]
fn jobs_repo_scan_finds_a_secret_only_an_older_version_has() {
    let s = Server::start();
    s.add_repo("acme files visibility=public scan_secrets=false");
    let id = ["AK", "IA", "QWERTY", "ASDFGH", "ZXCV"].concat();
    let secret = ["wJalrXUtnFEMI", "K7MDENGbPxRfi", "CYzZ8a9b0c1d2e"].concat();
    let body = format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n");
    upload_text(&s, "acme", "conf/token.ini", &body);
    upload_text(&s, "acme", "hello.txt", "hello 1.0.0\n");
    let v = s.json(&["versions", "acme"])[0]["seq"].as_i64().unwrap();
    s.pkgpod("rm acme conf/token.ini -y");
    let old = format!("/acme/@{v}/conf/token.ini");
    assert_eq!(get(&s.url(&old), None).0, 200);
    assert_eq!(get(&s.url("/acme/conf/token.ini"), None).0, 404);
    let out = s.pkgpod("repo scan acme --wait");
    assert!(
        out.contains(&format!("@{v}/conf/token.ini: 1 secret(s)")),
        "{out}"
    );
    assert!(!out.contains(&id) && !out.contains(&secret), "{out}");
    let sha = pkgpod_deb::hash::hash_bytes(body.as_bytes()).sha256;
    let why = "secret found by repo scan: aws-access-key";
    let redact = format!("pkgpod redaction create acme sha256:{sha} --reason '{why}'");
    let lines: Vec<&str> = out.lines().collect();
    let at = lines.iter().position(|l| l.ends_with(&redact));
    assert!(at.is_some_and(|i| i + 2 == lines.len()), "{out}");
    let job = s.json(&["job", "list", "acme"])[0]["id"].as_i64().unwrap();
    let j = s.json(&["job", "show", &job.to_string()]);
    let found = &j["report"]["findings"][0];
    assert_eq!(found["file"], format!("sha256:{sha}"), "{j}");
    assert_eq!(
        found["at"],
        json!([{"path": "conf/token.ini", "versions": [v, v - 1]}]),
        "{j}"
    );
    let file = format!("sha256:{sha}");
    s.cli(&["redaction", "create", "acme", &file, "--reason", why])
        .unwrap();
    assert_eq!(get(&s.url(&old), None).0, 410);
}

/// Lane x (P9c): repositories' tokens (of no user) go over in a dump
/// made with --tokens, as they were, and read their repositories on the
/// new server with their secrets.
#[test]
fn dump_carries_repository_tokens() {
    let mut s = Server::start();
    s.add_repo("docs files");
    s.add_repo("other files");
    upload_text(&s, "docs", "a.txt", "hello");
    let t = s.pkgpod("repo token create docs build-farm");
    let t = t.trim().to_string();
    s.pkgpod("repo token create other gone");
    let a = s.url("/docs/a.txt");
    assert_eq!(get(&a, Some(("token", &t))), (200, "hello".into()));
    let _ = s.child.kill();
    let _ = s.child.wait();
    let old = s.dir.path().join("data");
    let rows = |data: &Path| -> Vec<String> {
        let c = rusqlite::Connection::open(data.join("pkgpod.db")).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        let mut st = c
            .prepare(
                "SELECT json_array(name, hex(hash), repos, role, expires, created, used)
                 FROM tokens WHERE kind = 'repo' AND user IS NULL ORDER BY name",
            )
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let was = rows(&old);
    assert_eq!(was.len(), 2, "{was:?}");
    let dump = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", dump.to_str().unwrap(), "--tokens"]);
    assert!(ok, "{out}");

    let (cfg2, d2, mport) = elsewhere(&s, "taken");
    let old_main = old.join("storages/main/store");
    let (ok, out) = admin_of(
        &cfg2,
        &[
            "import",
            dump.to_str().unwrap(),
            "--blobs-from",
            old_main.to_str().unwrap(),
        ],
    );
    assert!(ok, "{out}");
    assert!(!out.contains("warning:"), "{out}");
    assert_eq!(rows(&d2), was);
    s.api = format!("http://127.0.0.1:{mport}");
    s.child = serve(&cfg2, Stdio::inherit());
    s.wait_api();
    s.wait_listening(s.serve_port, Some("default"));
    assert_eq!(get(&a, Some(("token", &t))), (200, "hello".into()));
}
