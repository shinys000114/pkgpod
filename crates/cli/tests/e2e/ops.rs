// SPDX-License-Identifier: AGPL-3.0-only

//! Running the server: what its collections and checks last did, and
//! what it tells of itself.

use serde_json::Value;

use crate::common::*;

/// `task`'s last run as the server keeps it (Null: none yet).
fn run_of(s: &Server, task: &str) -> Value {
    state_row(s, &format!("runs.{task}")).map_or(Value::Null, |v| serde_json::from_str(&v).unwrap())
}

/// A tree object: its id, data and when it was made.
type Object = (Vec<u8>, Vec<u8>, i64);

/// Every tree object of the server's database, taken out of it (the
/// server is to be started again, with none in memory): every version
/// is then broken, until [`put_back`].
fn take_objects(s: &Server) -> Vec<Object> {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    let mut st = c.prepare("SELECT id, data, created FROM objects").unwrap();
    let all = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<Object>>>()
        .unwrap();
    c.execute("DELETE FROM objects", []).unwrap();
    all
}

/// Puts back what [`take_objects`] took.
fn put_back(s: &Server, objects: &[Object]) {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    for (id, data, created) in objects {
        c.execute(
            "INSERT INTO objects (id, data, created) VALUES (?1, ?2, ?3)",
            rusqlite::params![id, data, created],
        )
        .unwrap();
    }
}

/// A garbage collection is kept as the last run, with what it removed
/// and who ran it; a dry run is none. One a broken version stops is
/// kept failed, with why, and the console's overview shows it so; one
/// that goes well after keeps when the last one failed.
#[test]
fn runs_gc_kept_failed_or_not() {
    let mut s = Server::start();
    s.mkrepo("f -f files");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    assert_eq!(run_of(&s, "gc"), Value::Null);
    s.cli(&["gc"]).unwrap();
    let ok = run_of(&s, "gc");
    let said = (ok["outcome"].as_str(), ok["actor"].as_str());
    assert_eq!(said, (Some("ok"), Some("admin")), "{ok}");
    for k in ["versions", "objects", "blobs", "bytes"] {
        assert!(ok["counts"][k].is_u64(), "{ok}");
    }
    assert!(ok["detail"].as_str().unwrap().ends_with(" removed"), "{ok}");
    assert_eq!(ok["ok_time"], ok["time"], "{ok}");
    s.cli(&["gc", "--dry-run"]).unwrap();
    assert_eq!(run_of(&s, "gc"), ok, "a dry run is no run");
    let e = s.cli(&["gc", "--grace-hours", "3000000000000000"]);
    assert!(e.unwrap_err().contains("at most"));
    assert_eq!(run_of(&s, "gc"), ok, "a refused one is no run");

    let objects = take_objects(&s);
    s.restart();
    let e = s.cli(&["gc"]).unwrap_err();
    let failed = run_of(&s, "gc");
    assert_eq!(failed["outcome"], "failed", "{failed}");
    assert!(failed["counts"].as_object().unwrap().is_empty(), "{failed}");
    let why = failed["detail"].as_str().unwrap();
    assert!(why.contains("tree object"), "{failed}");
    // The client is told no more than any server failure.
    assert!(!e.contains("tree object"), "{e}");
    assert_eq!(failed["ok_time"], ok["time"], "{failed}");
    assert_eq!(failed["failed_time"], failed["time"], "{failed}");
    let page = Console::admin(&s, "root").text("/admin/server");
    let shown = "Last garbage collection</span><span class=\"v st-bad\">";
    assert!(page.contains(shown), "{page}");
    assert!(page.contains(" · failed: "), "{page}");

    put_back(&s, &objects);
    s.cli(&["gc"]).unwrap();
    let again = run_of(&s, "gc");
    assert_eq!(again["outcome"], "ok", "{again}");
    assert_eq!(again["failed_time"], failed["time"], "{again}");
    let page = Console::admin(&s, "root2").text("/admin/server");
    assert!(!page.contains(shown), "{page}");
}

/// The daily check of the audit log, run now with `pkgpod cleanup`, is
/// kept as its run: the rows it read, and the first broken one when a
/// row was changed.
#[test]
fn runs_audit_check_kept() {
    let s = Server::start();
    assert_eq!(run_of(&s, "audit"), Value::Null);
    s.cli(&["cleanup"]).unwrap();
    let ok = run_of(&s, "audit");
    let said = (ok["outcome"].as_str(), ok["actor"].as_str());
    assert_eq!(said, (Some("ok"), Some("cleanup")), "{ok}");
    assert!(ok["counts"]["rows"].as_u64().unwrap() > 0, "{ok}");
    assert_eq!(ok["counts"]["broken"], 0, "{ok}");
    sql(&s, "UPDATE audit SET detail = 'hello' WHERE id = 1");
    s.cli(&["cleanup"]).unwrap();
    let found = run_of(&s, "audit");
    assert_eq!(found["outcome"], "problems", "{found}");
    assert_eq!(found["counts"]["broken"], 1, "{found}");
    assert_eq!(found["ok_time"], ok["time"], "{found}");
}

/// A failed garbage collection is told as event `server` to the
/// webhooks of every repository that take it, once a day: failing again
/// that day tells nothing more. A webhook of some repositories cannot
/// take it.
#[test]
fn hooks_server_a_failed_gc_is_told_once_a_day() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU16;
    use std::time::{Duration, Instant};
    let mut s = Server::start();
    s.mkrepo("f -f files");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    let (url, got) = receiver(Arc::new(AtomicU16::new(200)));
    let all = format!("{url}/all");
    s.cli(&["webhook", "add", "all", &all, "--events", "server"])
        .unwrap();
    let ver = format!("{url}/ver");
    s.cli(&["webhook", "add", "ver", &ver, "--events", "version"])
        .unwrap();
    let e = s
        .cli(&[
            "webhook", "add", "some", &all, "--events", "server", "--repos", "f",
        ])
        .unwrap_err();
    assert!(e.contains("every repository"), "{e}");

    take_objects(&s);
    s.restart();
    s.cli(&["gc"]).unwrap_err();
    s.cli(&["gc"]).unwrap_err();
    let t = Instant::now();
    let (h, body) = loop {
        let seen = got.lock().unwrap().clone();
        if let Some((_, h, b)) = seen.iter().find(|(p, _, _)| p == "/all") {
            break (h.clone(), b.clone());
        }
        assert!(t.elapsed() < Duration::from_secs(15), "{seen:?}");
        std::thread::sleep(Duration::from_millis(100));
    };
    let event = h.iter().find(|(k, _)| k == "x-pkgpod-event");
    assert_eq!(event.map(|(_, v)| v.as_str()), Some("server"), "{h:?}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let said = (
        v["event"].as_str(),
        v["subject"].as_str(),
        v["state"].as_str(),
    );
    assert_eq!(said, (Some("server"), Some("gc"), Some("failed")), "{v}");
    let summary = v["summary"].as_str().unwrap();
    assert!(summary.starts_with("garbage collection failed: "), "{v}");
    // Queued as the collection failed: the second, that day, to none.
    let server = |hook: &str| {
        let d = s.json(&["webhook", "deliveries", hook]);
        let d = d.as_array().unwrap().clone();
        d.into_iter().filter(|x| x["event"] == "server").count()
    };
    assert_eq!((server("all"), server("ver")), (1, 0));
}
