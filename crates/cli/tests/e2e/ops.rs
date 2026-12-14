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
/// kept failed, with why, and the console's Server page shows it so; one
/// that goes well after keeps when the last one failed.
#[test]
fn runs_gc_kept_failed_or_not() {
    let mut s = Server::start();
    s.mkrepo("f --format files");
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
    let shown = "<span class=\"state bad\">Last garbage collection</span>";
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
    s.mkrepo("f --format files");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    let (url, got) = receiver(Arc::new(AtomicU16::new(200)));
    let all = format!("{url}/all");
    s.cli(&["webhook", "create", "all", &all, "--events", "server"])
        .unwrap();
    let ver = format!("{url}/ver");
    s.cli(&["webhook", "create", "ver", &ver, "--events", "version"])
        .unwrap();
    let e = s
        .cli(&[
            "webhook", "create", "some", &all, "--events", "server", "--repos", "f",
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

/// What `method path` answers on `s`'s serving listener, sent with
/// `fields` and no body, as cargo sends a yank (a DELETE, no framing)
/// and an unyank (a PUT of `Content-Length: 0`): its status.
fn bodiless(s: &Server, method: &str, path: &str, fields: &str) -> u16 {
    use std::io::Write;
    let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
    c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: t\r\n{fields}Connection: close\r\n\r\n");
    c.write_all(req.as_bytes()).unwrap();
    let (head, _) = answer_on(&mut c).unwrap();
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

/// From `disk_refuse_percent` on, no new bytes go in: the serving
/// listener refuses a write that sends a body (a registry's push too,
/// to a caller who may write), the API and the console an upload, and
/// no sync or import starts, before any of the body is kept, in the
/// same words: a 507, but the console's form, answered 200 as every
/// one. Reads, deletes, yanks and unyanks (writes without a body),
/// labels, collections and logins (the console's) go on. The change is
/// told (an audit row, the `server` event) and `storage list` shows
/// it; below the threshold, uploads go in again. The threshold is 1%
/// here: the test's temporary directory is on a disk at least that
/// full. The audit rows the server wrote as it started, of how full
/// the disk itself was, are not looked at.
#[test]
fn disk_guard_refuses_new_bytes_and_keeps_the_rest() {
    use reqwest::Method;
    let s = Server::start();
    let before = audited_rows(&s, "", "disk").len();
    let disk_rows = |s: &Server| {
        let rows = audited_rows(s, "", "disk");
        rows[..rows.len() - before].to_vec()
    };
    s.mkrepo("f --format files");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    s.mkrepo("o --format oci");
    s.mkrepo("m --format files -k mirror -s source=rsync://127.0.0.1:9/m/");
    s.mkrepo("c --format cargo");
    let tok = s.mktoken("ci --repos f,o,c --write");
    let krate = s.dir.path().join("crate");
    let manifest = "[package]\nname = \"hello\"\nversion = \"1.0.0\"\n";
    crate::formats::write_files(&krate, &[("hello-1.0.0/Cargo.toml", manifest)]);
    let meta = br#"{"name":"hello","vers":"1.0.0","deps":[]}"#;
    let krate = crate::formats::tar_gz(&krate, &["hello-1.0.0"]);
    let mut body = (meta.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(meta);
    body.extend_from_slice(&(krate.len() as u32).to_le_bytes());
    body.extend_from_slice(&krate);
    let r = reqwest::blocking::Client::new()
        .put(s.url("/c/api/v1/crates/new"))
        .header("authorization", &tok)
        .body(body)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{:?}", r.text());
    let hook = format!("http://127.0.0.1:{}/hook", dead_port());
    s.cli(&["webhook", "create", "alerts", &hook, "--events", "server"])
        .unwrap();
    let main = |s: &Server| {
        let all = s.json(&["storage", "list"]);
        all.as_array().unwrap()[0].clone()
    };
    assert_eq!(main(&s)["state"], "ok");

    s.cli(&["settings", "set", "--disk-refuse-percent", "1"])
        .unwrap();
    let st = main(&s);
    assert_eq!(
        st["state"], "refuse",
        "the disk of the test's files is past 1%: {st}"
    );
    let used = st["used"].as_u64().unwrap();
    let full =
        format!("the disk of storage main is {used}% full: the server takes no new bytes from 1%");
    let listed = s.cli(&["storage", "list"]).unwrap();
    let head = listed.lines().next().unwrap();
    assert!(head.starts_with("NAME  PATH"), "{listed}");
    for col in ["USED", "FREE", "DISK", "STATE"] {
        assert!(head.contains(col), "{listed}");
    }
    let row = listed.lines().nth(1).unwrap();
    assert!(
        row.contains(&format!(" {used}% ")) && row.contains(" refuse "),
        "{listed}"
    );
    assert!(row.ends_with("online"), "{listed}");
    let told = format!(
        "disk of storage main and the data directory: {used}% used, at or past disk_refuse_percent (1%)"
    );
    assert_eq!(disk_rows(&s), std::slice::from_ref(&told));
    let d = s.json(&["webhook", "deliveries", "alerts"]);
    let p = &d[0]["payload"];
    let said = (&p["subject"], &p["state"], &p["summary"]);
    assert_eq!(
        said,
        (&"disk".into(), &"refuse".into(), &told.clone().into()),
        "{d}"
    );

    // Writes with a body: refused before it is read, in the same words.
    let put = send_as(Method::PUT, &s.url("/f/b.txt"), Who::Basic(&tok), "hello b");
    assert_eq!(
        (put.status, put.body.trim()),
        (507, full.as_str()),
        "{put:?}"
    );
    let b = s.dir.path().join("b.txt");
    std::fs::write(&b, "hello b").unwrap();
    let e = s
        .cli(&["upload", "f", b.to_str().unwrap(), "-s", "path=b.txt"])
        .unwrap_err();
    assert!(e.contains(&full), "{e}");
    let (c, sid, csrf) = console_login(&s, "admin", &admin_password(&s));
    let form = reqwest::blocking::multipart::Form::new()
        .text("path", "b.txt")
        .part(
            "file",
            reqwest::blocking::multipart::Part::text("hello b").file_name("b.txt"),
        );
    let r = c
        .post(format!("{}/c/r/f/upload", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .multipart(form)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let page = r.text().unwrap();
    assert!(page.contains(&full), "{page}");
    // A push, to a caller who may write; anyone else is answered as
    // ever.
    let reg = Reg::of(&s, Some(&tok));
    let r = reg
        .req(Method::POST, "/v2/o/hello/blobs/uploads/")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 507);
    let v: Value = r.json().unwrap();
    assert_eq!(v["errors"][0]["code"], "UNKNOWN", "{v}");
    assert_eq!(v["errors"][0]["message"], full.as_str(), "{v}");
    let anon = Reg::of(&s, None);
    assert_eq!(anon.status(Method::POST, "/v2/o/hello/blobs/uploads/"), 401);
    // Nothing starts that would fill the disk.
    assert!(s.cli(&["sync", "m"]).unwrap_err().contains(&full));
    let src = s.url("/f/");
    let e = s.cli(&["import", "f", &src]).unwrap_err();
    assert!(e.contains(&full), "{e}");
    assert!(s.json(&["job", "list"]).as_array().unwrap().is_empty());

    // What adds no bytes goes on.
    let got = send_as(Method::GET, &s.url("/f/a.txt"), Who::Basic(&tok), "");
    assert_eq!((got.status, got.body.as_str()), (200, "hello 1.0.0"));
    let auth = format!("Authorization: {tok}\r\n");
    let yank = "/c/api/v1/crates/hello/1.0.0/yank";
    assert_eq!(bodiless(&s, "DELETE", yank, &auth), 200);
    let yanked = |s: &Server| {
        let r = send_as(
            Method::GET,
            &s.url("/c/index/he/ll/hello"),
            Who::Basic(&tok),
            "",
        );
        let v: Value = serde_json::from_str(r.body.trim()).unwrap();
        v["yanked"].clone()
    };
    assert_eq!(yanked(&s), true);
    let unyank = "/c/api/v1/crates/hello/1.0.0/unyank";
    let fields = format!("{auth}Content-Length: 0\r\n");
    assert_eq!(bodiless(&s, "PUT", unyank, &fields), 200);
    assert_eq!(yanked(&s), false);
    s.cli(&["label", "set", "f", "first"]).unwrap();
    s.cli(&["rm", "f", "a.txt", "-y"]).unwrap();
    s.cli(&["gc"]).unwrap();
    let files = s.json(&["ls", "f"]);
    assert_eq!(
        files["entries"].as_array().map(Vec::len),
        Some(0),
        "{files}"
    );

    // Below the threshold (0: off): ok again, told; uploads go in, and
    // nothing of the refused ones was kept.
    s.cli(&["settings", "set", "--disk-refuse-percent", "0"])
        .unwrap();
    let st = main(&s);
    assert_eq!(st["state"], "ok");
    // As read then: the disk may have filled or emptied a little.
    let used = st["used"].as_u64().unwrap();
    let again = format!("disk of storage main and the data directory: {used}% used, ok again");
    assert_eq!(disk_rows(&s), [again, told]);
    let files = s.json(&["ls", "f"]);
    assert_eq!(
        files["entries"].as_array().map(Vec::len),
        Some(0),
        "{files}"
    );
    let put = send_as(Method::PUT, &s.url("/f/b.txt"), Who::Basic(&tok), "hello b");
    assert_eq!(put.status, 201, "{put:?}");
    s.cli(&["upload", "f", b.to_str().unwrap(), "-s", "path=c.txt"])
        .unwrap();
    reg.blob("o/hello", b"hello layer");
}

/// What health path `url` answers, `bearer`'s token sent if there is
/// one: the status, Cache-Control and the JSON.
fn health(url: &str, bearer: Option<&str>) -> (u16, String, Value) {
    let mut r = reqwest::blocking::Client::new().get(url);
    if let Some(t) = bearer {
        r = r.bearer_auth(t);
    }
    let r = r.send().unwrap();
    let cc = r
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap());
    let cc = cc.unwrap_or("").to_string();
    (r.status().as_u16(), cc, r.json().unwrap())
}

/// healthz and readyz on the management listener and every serving
/// one, kept by no cache (a token refused too): ok; a storage offline
/// is degraded, told by name to a server admin alone, on the
/// management listener.
#[test]
fn health_both_listeners_say_whether_the_server_is_ready() {
    use serde_json::json;
    let mut s = Server::start();
    let mgmt = |s: &Server, p: &str| format!("{}/{p}", s.api);
    let serving = |s: &Server, p: &str| s.url(&format!("/.well-known/pkgpod/{p}"));
    let alive = (200, "no-store".to_string(), json!({"status": "ok"}));
    let ok = (
        200,
        "no-store".to_string(),
        json!({"status": "ok", "reasons": []}),
    );
    for url in [mgmt(&s, "healthz"), serving(&s, "healthz")] {
        assert_eq!(health(&url, None), alive, "{url}");
    }
    for url in [mgmt(&s, "readyz"), serving(&s, "readyz")] {
        assert_eq!(health(&url, None), ok, "{url}");
    }

    let hdd = s.dir.path().join("hdd");
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    std::fs::rename(&hdd, s.dir.path().join("hdd.away")).unwrap();
    std::fs::create_dir(&hdd).unwrap();
    s.restart();
    let admin = s.add_token("health --admin");
    let degraded = json!({"status": "degraded", "reasons": ["storage_offline"]});
    for url in [mgmt(&s, "readyz"), serving(&s, "readyz")] {
        let (st, _, v) = health(&url, None);
        assert_eq!((st, &v), (200, &degraded), "{url}");
    }
    // The serving listeners tell a server admin no more.
    let (st, _, v) = health(&serving(&s, "readyz"), Some(&admin));
    assert_eq!((st, v), (200, degraded.clone()));
    let (st, cc, v) = health(&mgmt(&s, "readyz"), Some(&admin));
    assert_eq!((st, cc.as_str()), (200, "no-store"), "{v}");
    assert_eq!(v["reasons"], degraded["reasons"], "{v}");
    let d = &v["details"][0];
    assert_eq!(
        (&d["reason"], &d["storage"]),
        (&"storage_offline".into(), &"hdd".into())
    );
    assert!(d["error"].as_str().unwrap().contains("not mounted"), "{v}");
    assert_eq!(v["requests"]["serving"]["limit"], 256, "{v}");
    assert_eq!(v["requests"]["management"]["limit"], 64, "{v}");
    let (st, cc, v) = health(&mgmt(&s, "readyz"), Some("hello"));
    assert_eq!((st, cc.as_str()), (401, "no-store"), "{v}");
    assert_eq!(v["code"], "unauthorized", "{v}");
    assert_eq!(health(&serving(&s, "readyz"), Some("hello")).2, degraded);
}

/// readyz never checks a password, on either listener: Basic
/// credentials are as none, a wrong password neither refused nor
/// counted toward a lock (the user's password still logs in after two
/// dozen), a right one telling no more; a server admin is told more on
/// the management listener for a token or a console session alone.
#[test]
fn limit_readyz_never_checks_a_password() {
    use serde_json::json;
    let s = Server::start();
    s.mkrepo("f --format files");
    s.add_user("dev", &[("f", "read")]);
    let mgmt = format!("{}/readyz", s.api);
    let serving = s.url("/.well-known/pkgpod/readyz");
    let ok = json!({"status": "ok", "reasons": []});
    let basic = |url: &str, user: &str, pw: &str| {
        let r = reqwest::blocking::Client::new()
            .get(url)
            .basic_auth(user, Some(pw))
            .send()
            .unwrap();
        (r.status().as_u16(), r.json::<Value>().unwrap())
    };
    let pw = admin_password(&s);
    for url in [&mgmt, &serving] {
        for _ in 0..12 {
            assert_eq!(basic(url, "dev", "not-the-password"), (200, ok.clone()));
        }
        assert_eq!(basic(url, "admin", &pw), (200, ok.clone()), "{url}");
    }
    let repo = format!("{}/api/v1/repos/f", s.api);
    assert_eq!(get(&repo, Some(("dev", "dev-password"))).0, 200);

    let admin = s.add_token("ready --admin");
    assert_eq!(health(&serving, Some(&admin)).2, ok);
    let (st, _, v) = health(&mgmt, Some(&admin));
    assert_eq!((st, &v["details"]), (200, &json!([])), "{v}");
    let c = Console::admin(&s, "boss");
    let v: Value = c.get("/readyz").send().unwrap().json().unwrap();
    assert_eq!(v["details"], json!([]), "{v}");
    assert_eq!(v["requests"]["management"]["limit"], 64, "{v}");
}

/// The serving listeners take `max_requests` at once, an upload while
/// its body is read: one more is answered 503 at once, with
/// Retry-After: 1, while the health paths and the management listener
/// go on; a place is free again once its request ends, and 0 is no
/// limit.
#[test]
fn limit_serving_requests_past_max_requests_are_refused_at_once() {
    use std::io::Write;
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.mkrepo("f --format files -s visibility=public");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    let admin = s.add_token("limit --admin");
    let readyz = format!("{}/readyz", s.api);
    let serving = |v: &Value, k: &str| v["requests"]["serving"][k].as_u64().unwrap();
    let wait_for = |what: &str, done: &dyn Fn() -> bool| {
        let t = Instant::now();
        while !done() {
            assert!(t.elapsed() < Duration::from_secs(15), "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    // An upload whose client sends part of its body, then waits.
    let hold = || {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        let head = format!(
            "PUT /f/held.txt HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {admin}\r\n\
             Content-Length: 100\r\n\r\nhello"
        );
        c.write_all(head.as_bytes()).unwrap();
        wait_for("the upload in flight", &|| {
            serving(&health(&readyz, Some(&admin)).2, "in_flight") == 1
        });
        c
    };
    let file = || reqwest::blocking::get(s.url("/f/a.txt")).unwrap();

    s.pkgpod("settings set --max-requests 1");
    let up = hold();
    // max_requests is read again within a second.
    let t = Instant::now();
    let r = loop {
        let r = file();
        if r.status() == 503 {
            break r;
        }
        assert_eq!(r.status(), 200);
        assert!(t.elapsed() < Duration::from_secs(10), "never refused");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(r.headers()["retry-after"], "1");
    assert_eq!(r.headers()["cache-control"], "no-store");
    let said = r.text().unwrap();
    assert_eq!(said, "the server is busy: try again in a second\n");
    assert_eq!(get(&s.url("/.well-known/pkgpod/readyz"), None).0, 200);
    assert_eq!(get(&s.url("/.well-known/pkgpod/healthz"), None).0, 200);
    assert!(s.pkgpod("settings show").contains("max_requests"));
    let v = health(&readyz, Some(&admin)).2;
    assert_eq!(serving(&v, "limit"), 1, "{v}");
    assert!(serving(&v, "refused") >= 1, "{v}");

    // Its client gone, the upload ends and its place is free.
    drop(up);
    wait_for("a place again", &|| file().status() == 200);

    s.pkgpod("settings set --max-requests 0");
    let up = hold();
    // Past the second it takes to be read again, nothing is refused.
    std::thread::sleep(Duration::from_millis(1500));
    for _ in 0..3 {
        assert_eq!(file().status(), 200);
    }
    let v = health(&readyz, Some(&admin)).2;
    assert_eq!(serving(&v, "limit"), 0, "{v}");
    drop(up);
}

/// More refused requests whose clients send their bodies slowly than
/// either listener's limit leave every place free: each gives its
/// place back before its body is read off (for a few seconds, then
/// answered, saying the connection closes), so the requests after them
/// are answered, not 503. Past half the serving pool, a refusal in the
/// server's dispatch reads none of the body: it is answered at once.
#[test]
fn limit_refused_slow_bodies_hold_no_place() {
    use std::io::Write;
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.mkrepo("f --format files -s visibility=public");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    s.mkrepo("js --format npm -s visibility=public");
    let admin = s.add_token("limit --admin");
    let readyz = format!("{}/readyz", s.api);
    let api: u16 = s.api.rsplit(':').next().unwrap().parse().unwrap();
    let pools = || health(&readyz, Some(&admin)).2["requests"].clone();
    s.pkgpod("settings set --max-requests 8");
    let t = Instant::now();
    while pools()["serving"]["limit"] != 8 {
        assert!(t.elapsed() < Duration::from_secs(10), "{}", pools());
        std::thread::sleep(Duration::from_millis(100));
    }
    // A request that announces a body and sends one byte of it.
    let stalled = |port: u16, request: &str, fields: &str, len: usize| {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let head =
            format!("{request} HTTP/1.1\r\nHost: t\r\n{fields}Content-Length: {len}\r\n\r\nx");
        c.write_all(head.as_bytes()).unwrap();
        c
    };
    let mut sent = Vec::new();
    for _ in 0..4 {
        for (request, want) in [
            ("PUT /f/b.txt", 401),
            ("GET /nowhere/b.txt", 404),
            ("POST /js/-/npm/v1/security/audits/quick", 404),
        ] {
            sent.push((stalled(s.serve_port, request, "", 2), want));
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let upload = "POST /api/v1/repos/f/upload?filename=b.bin";
    for _ in 0..70 {
        sent.push((stalled(api, upload, "", 2), 401));
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(500));
    let file = || reqwest::blocking::get(s.url("/f/a.txt")).unwrap().status();
    for _ in 0..3 {
        assert_eq!(file(), 200);
        assert_eq!(get(&format!("{}/api/v1/repos", s.api), None).0, 200);
    }
    let p = pools();
    for pool in ["serving", "management"] {
        assert_eq!(p[pool]["in_flight"], 0, "{p}");
        assert_eq!(p[pool]["refused"], 0, "{p}");
    }
    for (mut c, want) in sent {
        let (head, _) = answer_on(&mut c).expect("an answer");
        let head = head.to_ascii_lowercase();
        assert!(head.starts_with(&format!("http/1.1 {want} ")), "{head}");
        assert!(head.contains("connection: close"), "{head}");
    }

    // Five uploads in flight, of eight: a refusal past half is
    // answered at once.
    let mut held = Vec::new();
    for i in 1..=5 {
        let fields = format!("Authorization: Bearer {admin}\r\n");
        held.push(stalled(
            s.serve_port,
            &format!("PUT /f/held{i}.txt"),
            &fields,
            100,
        ));
        let t = Instant::now();
        while pools()["serving"]["in_flight"] != i {
            assert!(t.elapsed() < Duration::from_secs(10), "{}", pools());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let t = Instant::now();
    let mut c = stalled(s.serve_port, "PUT /f/b.txt", "", 2);
    let (head, _) = answer_on(&mut c).expect("an answer");
    let head = head.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 401 "), "{head}");
    assert!(head.contains("connection: close"), "{head}");
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    drop(held);
}

/// A login form and an OIDC token's exchange, read before anyone is
/// known, whose clients dribble them (a byte every two seconds, never
/// idle long enough to be cut for it) hold their places for ten seconds
/// at most: then they are answered 408, the form on its page, the
/// exchange in the envelope, and the places are free. A change sent to
/// the API without credentials holds none while its body comes: it is
/// refused 401 before it is read. Larger bodies than their most are
/// refused 413; a login and an exchange go on as before.
#[test]
fn limit_slow_login_and_token_bodies_are_cut() {
    use serde_json::json;
    use std::io::{ErrorKind, Write};
    use std::net::TcpStream;
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.mkrepo("f --format files");
    let admin = s.add_token("limit --admin");
    let readyz = format!("{}/readyz", s.api);
    let api: u16 = s.api.rsplit(':').next().unwrap().parse().unwrap();
    let in_flight =
        || health(&readyz, Some(&admin)).2["requests"]["management"]["in_flight"].clone();
    let wait_for = |n: u64| {
        let t = Instant::now();
        while in_flight() != n {
            assert!(
                t.elapsed() < Duration::from_secs(15),
                "{} not {n}",
                in_flight()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let head_of = |request: &str, ty: &str| {
        format!(
            "{request} HTTP/1.1\r\nHost: t\r\nContent-Type: {ty}\r\nContent-Length: 100\r\n\r\nu"
        )
    };
    const FORM: &str = "application/x-www-form-urlencoded";
    const JSON: &str = "application/json";

    // A change to the API without credentials, its body stalled.
    let mut change = TcpStream::connect(("127.0.0.1", api)).unwrap();
    change
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    change
        .write_all(head_of("POST /api/v1/repos", JSON).as_bytes())
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));

    let dribble = |request: &'static str, ty: &'static str| {
        let head = head_of(request, ty);
        std::thread::spawn(move || {
            let t = Instant::now();
            let mut c = TcpStream::connect(("127.0.0.1", api)).unwrap();
            c.write_all(head.as_bytes()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut b = [0u8; 1];
            // A byte every two seconds, until the answer comes.
            loop {
                match c.peek(&mut b) {
                    Ok(_) => break,
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                        let _ = c.write_all(b"u");
                    }
                    Err(e) => panic!("{request}: {e}"),
                }
                assert!(
                    t.elapsed() < Duration::from_secs(50),
                    "{request}: no answer"
                );
            }
            c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            let (head, body) = answer_on(&mut c).expect("an answer");
            (request, head.to_ascii_lowercase(), body, t.elapsed())
        })
    };
    let sent = [
        dribble("POST /login", FORM),
        dribble("POST /api/v1/oidc/token", JSON),
        dribble("POST /login", FORM),
        dribble("POST /api/v1/oidc/token", JSON),
    ];
    // The four hold their places, the change none.
    wait_for(4);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(in_flight(), 4);
    for h in sent {
        let (request, head, body, took) = h.join().unwrap();
        assert!(head.starts_with("http/1.1 408 "), "{request}: {head}");
        assert!(head.contains("connection: close"), "{request}: {head}");
        assert!(took >= Duration::from_secs(9), "{request}: {took:?}");
        let text = String::from_utf8_lossy(&body);
        if request == "POST /login" {
            let said = "The login form was not sent within 10 seconds; try again.";
            assert!(text.contains(said), "{text}");
        } else {
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["code"], "timeout", "{v}");
        }
    }
    wait_for(0);
    let (head, body) = answer_on(&mut change).expect("an answer");
    let head = head.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 401 "), "{head}");
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["code"], "unauthorized", "{v}");

    // Larger than their most.
    let c = reqwest::blocking::Client::new();
    let r = c
        .post(format!("{}/login", s.api))
        .form(&[("user", "a".repeat(17 << 10))])
        .send()
        .unwrap();
    assert_eq!(r.status(), 413);
    assert!(r.text().unwrap().contains("The login form is too large."));
    let r = c
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({ "token": "a".repeat(65 << 10) }))
        .send()
        .unwrap();
    assert_eq!(r.status(), 413);
    assert_eq!(r.json::<Value>().unwrap()["code"], "too_large");

    // A login and an exchange as before.
    let console = Console::admin(&s, "boss");
    assert_eq!(console.get("/").send().unwrap().status(), 200);
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    s.pkgpod(&format!(
        "trust create ci --issuer {issuer} --claim repository=org/app --audience pkgpod --repos f"
    ));
    let claims = json!({"aud": "pkgpod", "repository": "org/app", "jti": "limit-1"});
    let r = c
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({ "token": iss.token(claims) }))
        .send()
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().unwrap();
    assert!(v["token"].as_str().is_some_and(|t| !t.is_empty()), "{v}");
}

/// Within the management listener's 64, one client address, as a
/// trusted proxy says it, holds 8 at once (uploads through the API whose
/// bodies come slowly, here): one more from it is answered 503 at once,
/// with Retry-After: 1, in the envelope, and counted apart in
/// `/metrics`; another client, the proxy's own requests and the health
/// paths go on. With `trusted_proxies` unset the cap is off.
#[test]
fn limit_per_address_caps_one_client_on_the_management_listener() {
    use std::io::Write;
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.mkrepo("f --format files");
    let admin = s.add_token("limit --admin");
    let api: u16 = s.api.rsplit(':').next().unwrap().parse().unwrap();
    let readyz = format!("{}/readyz", s.api);
    let in_flight =
        || health(&readyz, Some(&admin)).2["requests"]["management"]["in_flight"].clone();
    s.pkgpod("settings set --trusted-proxies 127.0.0.1");
    let c = reqwest::blocking::Client::new();
    let ask = |path: &str, xff: Option<&str>| {
        let mut r = c.get(format!("{}{path}", s.api)).bearer_auth(&admin);
        if let Some(x) = xff {
            r = r.header("x-forwarded-for", x);
        }
        r.send().unwrap()
    };
    // Uploads of 192.0.2.1 through the proxy, a byte of each sent.
    let held: Vec<_> = (0..8)
        .map(|i| {
            let mut c = std::net::TcpStream::connect(("127.0.0.1", api)).unwrap();
            let head = format!(
                "POST /api/v1/repos/f/upload?filename=held{i}.bin HTTP/1.1\r\nHost: t\r\n\
                 Authorization: Bearer {admin}\r\nX-Forwarded-For: 192.0.2.1\r\n\
                 Content-Length: 100\r\n\r\nx"
            );
            c.write_all(head.as_bytes()).unwrap();
            c
        })
        .collect();
    let t = Instant::now();
    while in_flight() != 8 {
        assert!(t.elapsed() < Duration::from_secs(15), "{}", in_flight());
        std::thread::sleep(Duration::from_millis(50));
    }

    let r = ask("/api/v1/repos", Some("192.0.2.1"));
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "1");
    let v: Value = r.json().unwrap();
    assert_eq!(v["code"], "unavailable", "{v}");
    let said = "too many requests at once from this client address: try again in a second";
    assert_eq!(v["error"], said, "{v}");
    for xff in [Some("192.0.2.2"), None] {
        assert_eq!(ask("/api/v1/repos", xff).status(), 200, "{xff:?}");
    }
    assert_eq!(ask("/healthz", Some("192.0.2.1")).status(), 200);
    let m = ask("/metrics", None).text().unwrap();
    for line in [
        "pkgpod_requests_rejected_total{listener=\"management\",reason=\"per_address\"} 1",
        "pkgpod_requests_rejected_total{listener=\"management\",reason=\"limit\"} 0",
    ] {
        assert!(m.lines().any(|l| l == line), "{line}:\n{m}");
    }

    // Unset, the cap is off.
    s.cli(&["settings", "set", "--trusted-proxies", ""])
        .unwrap();
    assert_eq!(ask("/api/v1/repos", Some("192.0.2.1")).status(), 200);
    assert_eq!(in_flight(), 8);
    drop(held);
}

/// The store file of `body` in storage `dir`'s store.
fn blob_file(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let h = pkgpod_deb::hash::hash_bytes(body.as_bytes()).sha256;
    dir.join("store").join(&h[..2]).join(h)
}

/// `admin check` names what each blob damaged or missing affects: the
/// versions that name it, the current one and the labelled ones said
/// so, and where in them; one a deep check marked damaged, a check that
/// reads no file names too. An upload of the same file mends each; a
/// copy put back by hand, once a deep check reads it.
#[test]
fn scrub_admin_check_names_what_a_bad_blob_affects() {
    let s = Server::start();
    s.mkrepo("hello --format files");
    s.upload_text("hello", "hello.txt", "hello 1.0.0");
    s.pkgpod("label set hello prod");
    s.upload_text("hello", "acme.txt", "acme 1.0.0");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && out.ends_with("ok\n"), "{out}");
    let main = s.dir.path().join("data/storages/main");
    std::fs::remove_file(blob_file(&main, "hello 1.0.0")).unwrap();
    std::fs::write(blob_file(&main, "acme 1.0.0"), "ACME 1.0.0").unwrap();
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(!ok, "{out}");
    let h = |b: &str| pkgpod_deb::hash::hash_bytes(b.as_bytes()).sha256;
    let gone = format!(
        "blob {} on storage main is missing from the store, named by:\n  hello version 3 (current): hello.txt\n  hello version 2 (labels prod): hello.txt\n",
        h("hello 1.0.0")
    );
    assert!(out.contains(&gone), "{out}");
    let changed = format!(
        "blob {} on storage main does not have that sha256, named by:\n  hello version 3 (current): acme.txt\n",
        h("acme 1.0.0")
    );
    assert!(out.contains(&changed), "{out}");
    assert!(out.contains("2 problem(s) found"), "{out}");
    let marked = format!(
        "blob {} on storage main is marked damaged by an earlier check, named by:\n  hello version 3 (current): acme.txt\n",
        h("acme 1.0.0")
    );
    let (ok, out) = s.admin(&["check"]);
    assert!(!ok && out.contains(&gone) && out.contains(&marked), "{out}");
    // Each comes back uploaded again: the one changed in place too,
    // though a file of its length is there, as the check marked it
    // damaged.
    s.upload_text("hello", "hello.txt", "hello 1.0.0");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(
        !ok && !out.contains(&gone) && out.contains(&changed),
        "{out}"
    );
    s.upload_text("hello", "acme.txt", "acme 1.0.0");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && out.ends_with("ok\n"), "{out}");
    let damaged = blob_file(&main, "acme 1.0.0").with_extension("damaged");
    assert!(!damaged.exists(), "its mark kept");
    // Changed again and found, then put back by hand: marked, and so
    // damaged to a check, until one reads it through.
    let file = blob_file(&main, "acme 1.0.0");
    std::fs::write(&file, "ACME 1.0.0").unwrap();
    assert!(!s.admin(&["check", "--deep"]).0);
    std::fs::write(&file, "acme 1.0.0").unwrap();
    let (ok, out) = s.admin(&["check"]);
    assert!(!ok && out.contains(&marked), "{out}");
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && out.ends_with("ok\n"), "{out}");
    assert!(!damaged.exists(), "its mark kept");
    let (ok, out) = s.admin(&["check"]);
    assert!(ok && out.ends_with("ok\n"), "{out}");
}

/// `admin check`, `export` and `backup` read the storages' marks first,
/// as the server does as it starts: a storage whose disk is not
/// mounted is skipped by the check and said so, not every file of it
/// missing, and no backup or dump is made without its files.
#[test]
fn scrub_admin_commands_read_the_storage_marks_first() {
    let s = Server::start();
    let hdd = s.dir.path().join("hdd");
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    s.mkrepo("f --format files --storage hdd");
    s.upload_text("f", "hello.txt", "hello 1.0.0");
    s.mkrepo("acme --format files");
    s.upload_text("acme", "acme.txt", "acme 1.0.0");
    // Not mounted: the mount point is there, empty.
    let away = s.dir.path().join("hdd.away");
    std::fs::rename(&hdd, &away).unwrap();
    std::fs::create_dir(&hdd).unwrap();
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok, "{out}");
    let said = format!(
        "not checked: storage hdd ({}) is offline: its directory is empty, without its mark (not mounted?); mount its disk",
        hdd.display()
    );
    assert!(out.contains(&said), "{out}");
    assert!(!out.contains("missing"), "{out}");
    assert!(
        out.ends_with("ok, but for 1 storage(s) offline, not checked\n"),
        "{out}"
    );
    for (cmd, done) in [
        ("export", "nothing exported"),
        ("backup", "nothing backed up"),
    ] {
        let to = s.dir.path().join(format!("{cmd}-out"));
        let (ok, out) = s.admin(&[cmd, to.to_str().unwrap()]);
        assert!(!ok, "{cmd}: {out}");
        assert!(
            out.contains(&format!("1 storage(s) offline: {done}")),
            "{out}"
        );
        assert!(out.contains("storage hdd ("), "{out}");
        assert!(!to.exists(), "{cmd}: written");
    }
    // Mounted again.
    std::fs::remove_dir(&hdd).unwrap();
    std::fs::rename(&away, &hdd).unwrap();
    let (ok, out) = s.admin(&["check", "--deep"]);
    assert!(ok && out.ends_with("ok\n"), "{out}");
    let to = s.dir.path().join("dump");
    let (ok, out) = s.admin(&["export", to.to_str().unwrap()]);
    assert!(ok, "{out}");
}

/// `pkgpod [--url ...] doctor` (`admin`: `pkgpod admin doctor -c` the
/// server's configuration) with `--json` and `extra`, run as the test's
/// admin (none: `XDG_CONFIG_HOME` without a login): whether it exited 0,
/// and its report.
fn doctor(s: &Server, admin: bool, extra: &[&str], logged_in: bool) -> (bool, Value) {
    let mut c = s.cmd();
    c.arg("--json");
    if admin {
        c.args(["admin", "doctor", "-c"])
            .arg(s.dir.path().join("pkgpod.toml"));
    } else {
        c.arg("doctor");
    }
    if !logged_in {
        c.env("XDG_CONFIG_HOME", s.dir.path().join("nobody"));
    }
    let out = c.args(extra).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.success(), v)
}

/// The item of `id` (of `of`, when given) in report `v`.
fn item<'a>(v: &'a Value, id: &str, of: &str) -> &'a Value {
    let items = v["items"].as_array().unwrap();
    items
        .iter()
        .find(|i| i["id"] == id && (of.is_empty() || i["of"] == of))
        .unwrap_or_else(|| panic!("no {id} {of} in {v:#}"))
}

/// `pkgpod admin doctor` on the server's host, the server running and
/// then stopped: each finding with what fixes it, and nothing fixed; a
/// failure exits 1, warnings alone 0 (1 with --strict). A storage whose
/// mark is gone fails as a start would find it.
#[test]
fn doctor_admin_on_the_host_running_or_stopped() {
    let mut s = Server::start();
    s.mkrepo("f --format files");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    let (ok, v) = doctor(&s, true, &[], true);
    assert!(ok, "{v:#}");
    assert_ne!(v["status"], "fail", "{v:#}");
    let running = item(&v, "server", "")["said"].as_str().unwrap();
    assert!(
        running.starts_with(&format!("running (pid {})", s.child.id())),
        "{v:#}"
    );
    for (id, of) in [
        ("database", ""),
        ("schema", ""),
        ("integrity", ""),
        ("storage", "main"),
    ] {
        assert_eq!(item(&v, id, of)["level"], "ok", "{id}: {v:#}");
    }
    // Its addresses are the server's: not tried.
    let addr = format!("127.0.0.1:{}", s.serve_port);
    assert_eq!(item(&v, "listener", "default")["said"], addr.as_str());
    // The first start's password is still there.
    assert_eq!(item(&v, "admin_password", "")["level"], "warn");
    let (ok, _) = doctor(&s, true, &["--strict"], true);
    assert!(!ok);

    let _ = s.child.kill();
    let _ = s.child.wait();
    let (ok, v) = doctor(&s, true, &[], true);
    assert!(ok, "{v:#}");
    assert_eq!(item(&v, "server", "")["said"], "not running");
    let free = format!("{addr}: free");
    assert_eq!(
        item(&v, "listener", "default")["said"],
        free.as_str(),
        "{v:#}"
    );

    let mark = s.dir.path().join("data/storages/main/.pkgpod-storage");
    std::fs::remove_file(&mark).unwrap();
    let (ok, v) = doctor(&s, true, &[], true);
    assert!(!ok);
    assert_eq!(v["status"], "fail");
    let main = item(&v, "storage", "main");
    assert_eq!(main["level"], "fail", "{v:#}");
    let said = main["said"].as_str().unwrap();
    assert!(said.contains("holds files and no mark"), "{main}");
    let fix = main["remedy"].as_str().unwrap();
    assert!(fix.contains("pkgpod storage adopt main"), "{main}");
    assert!(!mark.exists(), "doctor fixes nothing");
    // In words: each finding, and the fix under it.
    let out = s
        .cmd()
        .args(["admin", "doctor", "-c"])
        .arg(s.dir.path().join("pkgpod.toml"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("FAIL  storage main: offline: its directory holds files and no mark"),
        "{text}"
    );
    assert!(text.contains(&format!("      fix: {fix}")), "{text}");
    assert_eq!(out.status.code(), Some(1));
}

/// `pkgpod doctor`: from any host, the server reached, the versions (a
/// hand build's not compared), the token and the clocks; to a server
/// admin, the running server's own checks too: a login through a proxy
/// it does not trust, a settings row it does not know, an upstream that
/// does not answer, a storage whose mark went since it started. The
/// API's checks are a server admin's.
#[test]
fn doctor_cli_asks_a_server_admin_s_server_too() {
    let s = Server::start();
    let (ok, v) = doctor(&s, false, &[], true);
    assert!(ok, "{v:#}");
    assert_eq!(item(&v, "reach", "")["level"], "ok", "{v:#}");
    let version = item(&v, "version", "");
    assert!(
        version["said"]
            .as_str()
            .unwrap()
            .starts_with("a hand build (0.0.0)"),
        "{version}"
    );
    assert_eq!(item(&v, "token", "")["level"], "ok", "{v:#}");
    assert_eq!(item(&v, "clock_skew", "")["level"], "ok", "{v:#}");
    for id in [
        "schema",
        "integrity",
        "webhooks",
        "upstream",
        "trusted_proxies",
    ] {
        assert_eq!(item(&v, id, "")["level"], "ok", "{id}: {v:#}");
    }
    assert_eq!(item(&v, "storage", "main")["level"], "ok", "{v:#}");

    // A password login through a proxy, with X-Forwarded-For.
    let r = reqwest::blocking::Client::new()
        .get(format!("{}/api/v1/status", s.api))
        .basic_auth("admin", Some(admin_password(&s)))
        .header("x-forwarded-for", "192.0.2.7")
        .send()
        .unwrap();
    assert_eq!(r.status(), 200);
    sql(
        &s,
        "INSERT INTO settings (name, value) VALUES ('hello', '1')",
    );
    s.mkrepo(&format!(
        "p --format files -k proxy -s upstream=http://127.0.0.1:{}/",
        dead_port()
    ));
    let (ok, v) = doctor(&s, false, &[], true);
    assert!(ok, "warnings only: {v:#}");
    let t = item(&v, "trusted_proxies", "");
    assert_eq!(t["level"], "warn", "{v:#}");
    assert_eq!(
        t["remedy"],
        "pkgpod settings set --trusted-proxies '127.0.0.1' (if that is your reverse proxy)"
    );
    assert_eq!(item(&v, "settings", "hello")["level"], "warn", "{v:#}");
    let up = item(&v, "upstream", "p");
    assert_eq!(up["level"], "warn", "{v:#}");
    assert!(
        up["said"].as_str().unwrap().contains(": not reached: "),
        "{up}"
    );
    let (ok, _) = doctor(&s, false, &["--strict"], true);
    assert!(!ok);

    let mark = s.dir.path().join("data/storages/main/.pkgpod-storage");
    let kept = std::fs::read(&mark).unwrap();
    std::fs::remove_file(&mark).unwrap();
    let (ok, v) = doctor(&s, false, &[], true);
    assert!(!ok);
    let main = item(&v, "storage", "main");
    assert_eq!(main["level"], "fail", "{v:#}");
    assert!(
        main["said"]
            .as_str()
            .unwrap()
            .starts_with("online since the start, but now"),
        "{main}"
    );
    std::fs::write(&mark, kept).unwrap();

    // Not logged in: the client's checks alone.
    let (ok, v) = doctor(&s, false, &[], false);
    assert!(ok, "{v:#}");
    assert_eq!(
        item(&v, "token", "")["said"],
        "none sent (not logged in: pkgpod login)"
    );
    assert!(
        !v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "schema"),
        "{v:#}"
    );
    assert_eq!(get(&format!("{}/api/v1/doctor", s.api), None).0, 401);
    add_users(&s, &["bob"]);
    let bob = get(
        &format!("{}/api/v1/doctor", s.api),
        Some(("bob", "bob-password")),
    );
    assert_eq!(bob.0, 403, "{}", bob.1);

    // The console's Status has doctor's quick checks.
    let page = ConsoleUser::login(&s, "admin", &admin_password(&s)).page("/admin/server");
    for label in [
        "Free in storage main and the data directory",
        "Storages",
        "Last scrub",
        "Last audit check",
        "Clock",
    ] {
        assert!(
            page.contains(&format!("\">{label}</span>")),
            "{label}: {page}"
        );
    }
}

/// `/metrics` gives a server admin the server's own series, and no one
/// else: each disk's size, room and state, the requests each listener's
/// limit holds and refused, the last collection, the settings rows this
/// build does not know, the failing webhooks and the process; as
/// Prometheus reads it. The warn threshold is 1% here: the test's
/// temporary directory is on a disk at least that full.
#[test]
fn metrics_server_admin_sees_the_server_itself() {
    use std::io::Write;
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.mkrepo("f --format files -s visibility=public");
    s.upload_text("f", "a.txt", "hello 1.0.0");
    let pw = admin_password(&s);
    let metrics = |auth: Option<(&str, &str)>| {
        let (st, m) = get(&format!("{}/metrics", s.api), auth);
        assert_eq!(st, 200, "{m}");
        m
    };
    let admin = || metrics(Some(("admin", pw.as_str())));
    let has = |m: &str, line: &str| m.lines().any(|l| l == line);
    let value = |m: &str, series: &str| -> Option<f64> {
        let v = m
            .lines()
            .find_map(|l| l.strip_prefix(series)?.strip_prefix(' '));
        v.map(|v| v.parse().unwrap())
    };
    let wait_for = |what: &str, done: &dyn Fn() -> bool| {
        let t = Instant::now();
        while !done() {
            assert!(t.elapsed() < Duration::from_secs(15), "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let main = "storages=\"main\",data_dir=\"true\"";
    let state = |st: &str| format!("pkgpod_disk_state{{{main},state=\"{st}\"}}");

    let m = admin();
    for line in [
        format!("{} 1", state("ok")),
        "pkgpod_config_deprecated{reason=\"unknown_setting\"} 0".into(),
        "pkgpod_webhooks_failing 0".into(),
        "pkgpod_requests_limit{listener=\"serving\"} 256".into(),
        "pkgpod_requests_rejected_total{listener=\"serving\",reason=\"limit\"} 0".into(),
    ] {
        assert!(has(&m, &line), "{line}:\n{m}");
    }
    let size = value(&m, &format!("pkgpod_disk_size_bytes{{{main}}}"));
    assert!(size.is_some_and(|v| v > 0.0), "{m}");
    for name in [
        "process_resident_memory_bytes",
        "process_open_fds",
        "process_threads",
    ] {
        assert!(value(&m, name).is_some_and(|v| v > 0.0), "{name}:\n{m}");
    }
    let runs = |m: &str| m.lines().any(|l| l.starts_with("pkgpod_run_"));
    assert!(!runs(&m), "no run kept yet:\n{m}");

    // A disk past its warn threshold, told to a hook that fails.
    let hook = format!("http://127.0.0.1:{}/hook", dead_port());
    s.cli(&["webhook", "create", "alerts", &hook, "--events", "server"])
        .unwrap();
    s.pkgpod("settings set --disk-warn-percent 1");
    wait_for("the hook failing", &|| {
        has(&admin(), "pkgpod_webhooks_failing 1")
    });
    let m = admin();
    assert!(has(&m, &format!("{} 1", state("warn"))), "{m}");
    assert!(has(&m, &format!("{} 0", state("ok"))), "{m}");

    // The last collection; a settings row of another build.
    s.pkgpod("gc");
    sql(
        &s,
        "INSERT INTO settings (name, value) VALUES ('retired_setting', '1')",
    );
    let m = admin();
    let ok_time = run_of(&s, "gc")["ok_time"].as_f64();
    let series = "pkgpod_run_last_success_timestamp_seconds{task=\"gc\"}";
    assert_eq!(value(&m, series), ok_time, "{m}");
    for line in [
        "pkgpod_run_outcome{task=\"gc\",outcome=\"ok\"} 1",
        "pkgpod_run_problems{task=\"gc\"} 0",
        "pkgpod_config_deprecated{reason=\"unknown_setting\"} 1",
    ] {
        assert!(has(&m, line), "{line}:\n{m}");
    }

    // An upload held in flight, its client sending part of its body,
    // with a limit of one: the next request is refused.
    let tok = s.add_token("metrics --admin");
    s.pkgpod("settings set --max-requests 1");
    let mut up = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
    let head = format!(
        "PUT /f/held.txt HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {tok}\r\n\
         Content-Length: 100\r\n\r\nhello"
    );
    up.write_all(head.as_bytes()).unwrap();
    let in_flight = "pkgpod_requests_in_flight{listener=\"serving\"} 1";
    wait_for("the upload in flight", &|| has(&admin(), in_flight));
    // max_requests is read again within a second.
    wait_for("a request refused", &|| {
        reqwest::blocking::get(s.url("/f/a.txt")).unwrap().status() == 503
    });
    let m = admin();
    for line in [
        in_flight,
        "pkgpod_requests_limit{listener=\"serving\"} 1",
        "pkgpod_requests_rejected_total{listener=\"serving\",reason=\"limit\"} 1",
        "pkgpod_requests_rejected_total{listener=\"management\",reason=\"limit\"} 0",
    ] {
        assert!(has(&m, line), "{line}:\n{m}");
    }
    drop(up);

    // No one else: an anonymous caller, a user's token.
    let reader = s.mktoken("ci --repos f");
    let theirs = {
        let r = reqwest::blocking::Client::new()
            .get(format!("{}/metrics", s.api))
            .bearer_auth(&reader)
            .send()
            .unwrap();
        r.text().unwrap()
    };
    for other in [metrics(None), theirs] {
        assert!(other.contains("pkgpod_repository_info"), "{other}");
        for p in [
            "pkgpod_disk_",
            "pkgpod_requests_",
            "pkgpod_run_",
            "pkgpod_config_",
            "pkgpod_webhooks_",
            "process_",
            "pkgpod_cgroup_",
        ] {
            assert!(!other.contains(p), "{p}:\n{other}");
        }
    }

    // As Prometheus reads it.
    let imgs = images_here(&["prom/prometheus:v3.5.0"]);
    if let Some(img) = imgs.first() {
        let dir = s.dir.path().join("prom");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("m.txt"), admin()).unwrap();
        let (ok, out) = docker_sh_in(img, Some(&dir), "promtool check metrics < m.txt");
        assert!(ok, "{out}");
    }
}

/// Each listener's readyz judges its own: a serving listener that does
/// not listen, first starting, then failed for its address held, leaves
/// the others ready, degraded (by code; by name, address and why to a
/// server admin on the management listener), so that a reverse proxy
/// keeps them in; ok again once it is disabled. What readyz found is
/// kept a second, on every listener.
#[test]
fn health_a_listener_not_listening_leaves_the_others_ready() {
    use serde_json::json;
    use std::time::{Duration, Instant};
    let mut s = Server::start();
    let admin = s.add_token("health --admin");
    let port = free_port();
    s.pkgpod(&format!("listener set second 127.0.0.1:{port}"));
    s.wait_listening(port, Some("second"));
    let mgmt = format!("{}/readyz", s.api);
    let serving = [
        s.url("/.well-known/pkgpod/readyz"),
        format!("http://127.0.0.1:{port}/.well-known/pkgpod/readyz"),
    ];
    // `url`'s readyz once it is `want`, five seconds at most.
    let settles = |url: &str, want: &(u16, Value)| {
        let t = Instant::now();
        loop {
            let (st, _, v) = health(url, None);
            if (st, &v) == (want.0, &want.1) || t.elapsed() > Duration::from_secs(5) {
                return (st, v);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let ok = (200, json!({"status": "ok", "reasons": []}));
    for url in serving.iter().chain([&mgmt]) {
        assert_eq!(settles(url, &ok), ok, "{url}");
    }

    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = held.local_addr().unwrap().to_string();
    s.pkgpod(&format!("listener set extra {addr}"));
    let t = Instant::now();
    let mut seen: Vec<String> = Vec::new();
    let v = loop {
        let (st, _, v) = health(&mgmt, Some(&admin));
        assert_eq!(st, 200, "{v}");
        // Ok as found up to a second before.
        if v["reasons"] == json!([]) && seen.is_empty() {
            assert!(t.elapsed() < Duration::from_secs(5), "{v}");
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        assert_eq!(v["status"], "degraded", "{v}");
        let code = v["reasons"][0].as_str().unwrap().to_string();
        assert_eq!(v["reasons"], json!([code]), "{v}");
        if seen.last() != Some(&code) {
            seen.push(code.clone());
        }
        if code == "listener_failed" {
            break v;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "{v}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(seen, ["listener_starting", "listener_failed"]);
    let d = &v["details"][0];
    assert_eq!(
        (&d["listener"], &d["addr"]),
        (&"extra".into(), &addr.clone().into())
    );
    assert!(d["error"].as_str().unwrap().contains(&addr), "{v}");
    // The serving listeners that listen serve: degraded, by code, a
    // server admin told no more there.
    let failed = (
        200,
        json!({"status": "degraded", "reasons": ["listener_failed"]}),
    );
    for url in &serving {
        assert_eq!(settles(url, &failed), failed, "{url}");
        assert_eq!(health(url, Some(&admin)).2, failed.1, "{url}");
        let alive = url.replace("readyz", "healthz");
        assert_eq!(health(&alive, None).0, 200, "{alive}");
    }

    s.pkgpod(&format!("listener set extra {addr} --disabled"));
    for url in serving.iter().chain([&mgmt]) {
        assert_eq!(settles(url, &ok), ok, "{url}");
    }
    drop(held);
}

/// A directory for a read cache on another filesystem than the test's
/// storages: a tmpfs at /dev/shm. None where there is none (a failure
/// with PKGPOD_REQUIRE_TOOLS=1).
fn cache_dir(near: &std::path::Path) -> Option<tempfile::TempDir> {
    use std::os::unix::fs::MetadataExt;
    let d = tempfile::Builder::new()
        .prefix("pkgpod-cache-")
        .tempdir_in("/dev/shm")
        .ok();
    let dev = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.dev()).ok();
    match d {
        Some(d) if dev(d.path()) != dev(near) => Some(d),
        _ => {
            pkgpod_deb::testutil::missing_tool("a tmpfs at /dev/shm");
            None
        }
    }
}

/// The admin's `/metrics`' value of `series` (its name and labels), if
/// it has one.
fn metric(s: &Server, series: &str) -> Option<u64> {
    let pw = admin_password(s);
    let (st, m) = get(&format!("{}/metrics", s.api), Some(("admin", pw.as_str())));
    assert_eq!(st, 200, "{m}");
    m.lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

/// Waits until `done`, fifteen seconds at most.
fn until(what: &str, done: impl Fn() -> bool) {
    let t = std::time::Instant::now();
    while !done() {
        assert!(
            t.elapsed() < std::time::Duration::from_secs(15),
            "{what}: not in time"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// An answer as a client sees it: its status, every header but Date,
/// and its body.
type Seen = (u16, Vec<(String, String)>, Vec<u8>);

fn seen_of(r: reqwest::blocking::Response) -> Seen {
    let st = r.status().as_u16();
    let mut h: Vec<(String, String)> = r
        .headers()
        .iter()
        .filter(|(k, _)| *k != "date")
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    h.sort();
    (st, h, r.bytes().unwrap().to_vec())
}

/// A way of asking: its name, its method and its headers.
type Ask<'a> = (&'a str, reqwest::Method, Vec<(&'a str, &'a str)>);

/// Every way of asking for each of `paths`: GET and HEAD, ranges, the
/// validators of the GET's answer (If-None-Match, If-Modified-Since,
/// If-Range of the same and of another), by path.
fn every_answer(s: &Server, paths: &[&str]) -> Vec<(String, Seen)> {
    use reqwest::Method as M;
    let c = reqwest::blocking::Client::new();
    let mut out = Vec::new();
    for p in paths {
        let url = s.url(p);
        let first = c.get(&url).send().unwrap();
        let h = |n: &str| first.headers()[n].to_str().unwrap().to_string();
        let (etag, lm) = (h("etag"), h("last-modified"));
        out.push((format!("GET {p}"), seen_of(first)));
        let range = ("range", "bytes=2-6");
        let asks: Vec<Ask> = vec![
            ("HEAD", M::HEAD, vec![]),
            ("range", M::GET, vec![range]),
            ("tail", M::GET, vec![("range", "bytes=-3")]),
            ("inm", M::GET, vec![("if-none-match", &etag)]),
            ("ims", M::GET, vec![("if-modified-since", &lm)]),
            ("if-range", M::GET, vec![range, ("if-range", &etag)]),
            (
                "if-range another",
                M::GET,
                vec![range, ("if-range", "\"x\"")],
            ),
        ];
        for (what, m, hs) in asks {
            let mut r = c.request(m, &url);
            for (k, v) in hs {
                r = r.header(k, v);
            }
            out.push((format!("{what} {p}"), seen_of(r.send().unwrap())));
        }
    }
    out
}

/// A storage's read cache on another disk: a hosted files repository's
/// files and a mirror's received tree, both on the storage, are copied
/// in (a small file on its first read, a larger one on its second) and
/// then answered from their copies exactly as from the storage, every
/// way of asking; a mirror file a sync changes is never answered from
/// the old copy; a copy gone is dropped and the storage answers; what
/// the cache holds is read again as the server starts. Its counts are in
/// /metrics, its state in doctor. A file gone from the storage is never
/// answered from its copy.
#[test]
fn cache_answers_files_and_mirror_trees_alike_from_its_copies() {
    let mut s = Server::start();
    let Some(cdir) = cache_dir(s.dir.path()) else {
        return;
    };
    let hdd = s.dir.path().join("hdd");
    s.pkgpod(&format!("storage set hdd {}", hdd.display()));
    s.mkrepo("h --format files --storage hdd -s visibility=public");
    upload_text(&s, "h", "hello.txt", "hello 1.0.0\n");
    let big: Vec<u8> = (0..(2u32 << 20)).map(|i| (i % 251) as u8).collect();
    let file = s.dir.path().join("big.bin");
    std::fs::write(&file, &big).unwrap();
    s.cli(&["upload", "h", file.to_str().unwrap(), "-s", "path=big.bin"])
        .unwrap();
    let source = s.url("/h/");
    s.mkrepo(&format!(
        "m --format files -k mirror --storage hdd -s source={source} -s visibility=public"
    ));
    let out = s.cli(&["sync", "m", "--wait"]).unwrap();
    assert!(out.contains("2 file(s) transferred"), "{out}");
    let paths = ["/h/hello.txt", "/h/big.bin", "/m/hello.txt", "/m/big.bin"];
    let before = every_answer(&s, &paths);

    let up = "pkgpod_storage_cache_up{storage=\"hdd\"}";
    let entries = "pkgpod_storage_cache_entries{storage=\"hdd\"}";
    let hits = "pkgpod_storage_cache_hits_total{storage=\"hdd\"}";
    let served = "pkgpod_storage_cache_served_bytes_total{storage=\"hdd\"}";
    assert_eq!(metric(&s, up), None);
    s.pkgpod(&format!(
        "settings set --storage-cache hdd={}:1",
        cdir.path().display()
    ));
    until("the cache used", || metric(&s, up) == Some(1));
    // Small files at once, the larger on their second read.
    for p in paths {
        let (st, _) = get(&s.url(p), None);
        assert_eq!(st, 200, "{p}");
    }
    until("the small files copied", || metric(&s, entries) == Some(2));
    for p in paths {
        get(&s.url(p), None);
    }
    until("every file copied", || metric(&s, entries) == Some(4));
    let files = |sub: &str| tree_files(&cdir.path().join(sub)).len();
    assert_eq!((files("blobs"), files("tree"), files("tmp")), (2, 2, 0));
    let hit = metric(&s, hits).unwrap();
    let after = every_answer(&s, &paths);
    for ((what, a), (_, b)) in before.iter().zip(&after) {
        assert_eq!(a, b, "{what}");
    }
    // Each path: a GET, two ranges and an If-Range of the same, and one
    // of another (the whole file).
    assert_eq!(metric(&s, hits).unwrap(), hit + 4 * 5);
    assert!(metric(&s, served).unwrap() > 2 * big.len() as u64);

    // A sync's change of a file: its new bytes, never the old copy's
    // (copied in as the new file's, small).
    let tree = hdd.join("trees/m");
    std::fs::write(tree.join("hello.txt"), "hello 1.0.1, longer\n").unwrap();
    assert_eq!(get(&s.url("/m/hello.txt"), None).1, "hello 1.0.1, longer\n");
    until("the new file copied", || metric(&s, entries) == Some(5));

    // The copies gone: one read is dropped as it fails to open, and the
    // storage answers it (a large file is not copied in again on that
    // read).
    for b in tree_files(&cdir.path().join("blobs")) {
        std::fs::remove_file(b.0).unwrap();
    }
    let r = reqwest::blocking::get(s.url("/h/big.bin")).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.bytes().unwrap() == big, "the storage's bytes");
    assert_eq!(metric(&s, entries), Some(4));

    // Read again as the server starts: a hit at once.
    let held = tree_files(cdir.path()).len() as u64;
    s.restart();
    until("the cache used again", || metric(&s, up) == Some(1));
    assert_eq!(metric(&s, entries), Some(held));
    assert_eq!(get(&s.url("/m/big.bin"), None).0, 200);
    assert_eq!(metric(&s, hits), Some(1));
    let (_, v) = doctor(&s, false, &[], true);
    let c = item(&v, "cache", "hdd");
    assert_eq!(c["level"], "ok", "{v:#}");
    let said = c["said"].as_str().unwrap();
    let want = format!("{}: ", cdir.path().display());
    assert!(
        said.starts_with(&want) && said.contains("100% of 1 reads"),
        "{said}"
    );

    // A file gone from the storage is answered as without a cache: a
    // mirror's 404, a blob lost from the store the 500 of a lost blob,
    // its copy dropped.
    std::fs::remove_file(hdd.join("trees/m/big.bin")).unwrap();
    assert_eq!(get(&s.url("/m/big.bin"), None).0, 404);
    assert_eq!(get(&s.url("/h/hello.txt"), None).0, 200);
    until("hello.txt copied", || metric(&s, entries) == Some(held + 1));
    let lost = tree_files(&hdd.join("store"))
        .into_iter()
        .find(|f| std::fs::read(&f.0).unwrap() == b"hello 1.0.0\n")
        .expect("hello.txt's blob")
        .0;
    std::fs::remove_file(lost).unwrap();
    for _ in 0..2 {
        assert_eq!(get(&s.url("/h/hello.txt"), None).0, 500);
    }
    assert_eq!(metric(&s, entries), Some(held));
}

/// `storage_cache` is checked as it is set; a cache the server cannot
/// use (its directory not there, on the storage's own filesystem, its
/// storage not there) is a warning of doctor's saying why, and its
/// storage is read as ever.
#[test]
fn cache_setting_is_checked_and_doctor_tells_why_one_is_not_used() {
    let s = Server::start();
    let e = cli_fails(&s, "settings set --storage-cache main=cache:5");
    assert!(
        e.contains("storage_cache: \"main=cache:5\": the directory is to be an absolute path"),
        "{e}"
    );
    let e = cli_fails(
        &s,
        "settings set --storage-cache main=/srv/a:5,acme=/srv/a/b:5",
    );
    assert!(e.contains("share their files"), "{e}");
    let (_, v) = doctor(&s, false, &[], true);
    assert_eq!(
        item(&v, "cache", "")["said"],
        "none (storage_cache is not set)"
    );

    let inside = s.dir.path().join("data/cache");
    std::fs::create_dir(&inside).unwrap();
    s.pkgpod(&format!(
        "settings set --storage-cache main={}:5,acme=/srv/none:5",
        inside.display()
    ));
    // The warning doctor gives of storage `of`'s cache, if any.
    let why = |of: &str| {
        let (_, v) = doctor(&s, false, &[], true);
        let items = v["items"].as_array().unwrap();
        let i = items.iter().find(|i| i["id"] == "cache" && i["of"] == of)?;
        assert_eq!(i["level"], "warn", "{v:#}");
        i["said"].as_str().map(String::from)
    };
    until("the setting read", || {
        why("acme").as_deref() == Some("not used: there is no storage acme")
    });
    assert_eq!(
        why("main").unwrap(),
        format!(
            "not used: {} is on the storage's own filesystem: it would read the same disk",
            inside.display()
        )
    );
    s.mkrepo("h --format files -s visibility=public");
    upload_text(&s, "h", "hello.txt", "hello 1.0.0\n");
    assert_eq!(
        get(&s.url("/h/hello.txt"), None),
        (200, "hello 1.0.0\n".into())
    );
    assert!(tree_files(&inside).is_empty());
}

/// A command hook of the server's that a hosted repository names in
/// `hooks_after` is told of each new version once it is published (the
/// version's event on its standard input); what it notes is shown with
/// the version's checks in the API, to the repository's admins alone. A
/// name the server has no hook of is refused as the setting is saved,
/// and the setting is shown to the repository's admins alone.
#[test]
fn hooks_after_publish_notes_show_with_the_version() {
    use std::time::{Duration, Instant};
    let s = Server::start();
    let script = r#"read -r l; v=$(echo "$l" | sed 's/.*"version":\([0-9]*\).*/\1/')
        case "$l" in *'"event":"version"'*'"repo":"pub"'*) ;; *) exit 4;; esac
        echo "{\"notes\": [\"seen version $v\"]}""#;
    let argv = serde_json::json!(["/bin/sh", "-c", script]).to_string();
    sql(
        &s,
        &format!(
            "INSERT INTO hooks (name, kind, argv, created) VALUES ('notes', 'command', '{}', 0)",
            argv.replace('\'', "''")
        ),
    );
    let e = s
        .cli(&[
            "repo",
            "create",
            "pub",
            "--format",
            "files",
            "-s",
            "hooks_after=nope",
        ])
        .unwrap_err();
    assert!(e.contains(r#"no hook "nope""#), "{e}");
    s.mkrepo("pub --format files -s visibility=public -s hooks_after=notes");
    s.upload_text("pub", "hello.txt", "hello 1.0.0");
    let versions = |who| {
        let url = format!("{}/api/v1/repos/pub/versions", s.api);
        let r = send_as(reqwest::Method::GET, &url, who, "");
        assert_eq!(r.status, 200, "{}", r.body);
        serde_json::from_str::<Value>(&r.body).unwrap()
    };
    let pw = admin_password(&s);
    let t = Instant::now();
    let v = loop {
        let v = versions(Who::Pw("admin", &pw));
        if v[0]["checks"]["hooks"].is_object() && v[1]["checks"]["hooks"].is_object() {
            break v;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "no notes: {v}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(v[0]["seq"], 2, "{v}");
    let notes = |i: usize| v[i]["checks"]["hooks"]["notes"].clone();
    assert_eq!(notes(0), serde_json::json!(["seen version 2"]), "{v}");
    assert_eq!(notes(1), serde_json::json!(["seen version 1"]), "{v}");
    let read = versions(Who::Anon);
    assert!(read[0].get("checks").is_none(), "{read}");
    // The hooks it tells: its admins' to see, not a reader's.
    let repo = |who| {
        let url = format!("{}/api/v1/repos/pub", s.api);
        let r = send_as(reqwest::Method::GET, &url, who, "");
        serde_json::from_str::<Value>(&r.body).unwrap()
    };
    assert_eq!(repo(Who::Anon)["settings"].get("hooks_after"), None);
    let admin = s.json(&["repo", "show", "pub"]);
    assert_eq!(
        admin["settings"]["hooks_after"],
        serde_json::json!(["notes"])
    );
}

/// A command hook told of a new version answers by exiting with 0, as
/// one before publishing does: one that writes a hook's JSON, its notes
/// with it, and exits with 1 has failed, whatever the JSON says. Its
/// notes are not kept with the version (those of a hook that exited
/// with 0 are), and it is told again later, why kept.
#[test]
fn hooks_after_publish_answer_by_exiting_with_0() {
    use std::time::{Duration, Instant};
    let s = Server::start();
    for (name, exit) in [("good", 0), ("bad", 1)] {
        let say = format!(
            r#"cat >/dev/null; echo '{{"result": "pass", "notes": ["{name} looked"]}}'; exit {exit}"#
        );
        s.cli(&["hook", "create", name, "--command", "/bin/sh", "-c", &say])
            .unwrap();
    }
    s.mkrepo("pub --format files -s hooks_after=good,bad");
    s.upload_text("pub", "hello.txt", "hello 1.0.0");
    // The deliveries to hook `name`: their states, tries and errors.
    let db = s.dir.path().join("data/pkgpod.db");
    let deliveries = |name: &str| -> Vec<(String, i64, Option<String>)> {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        let mut st = c
            .prepare(
                "SELECT d.state, d.attempts, d.error FROM webhook_deliveries d
                 JOIN hooks k ON k.id = d.server_hook WHERE k.name = ?1 ORDER BY d.id",
            )
            .unwrap();
        st.query_map([name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let t = Instant::now();
    loop {
        let (good, bad) = (deliveries("good"), deliveries("bad"));
        let done = good.len() == 2
            && good.iter().all(|d| d.0 == "ok")
            && bad.len() == 2
            && bad.iter().all(|d| d.1 >= 1);
        if done {
            for d in &bad {
                assert_eq!(d.0, "pending", "{bad:?}");
                assert_eq!(d.2.as_deref(), Some("exited with 1"), "{bad:?}");
            }
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "{good:?} {bad:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let v = s.json(&["versions", "pub"]);
    for x in v.as_array().unwrap() {
        let hooks = &x["checks"]["hooks"];
        assert_eq!(hooks["good"], serde_json::json!(["good looked"]), "{v}");
        assert!(hooks.get("bad").is_none(), "{v}");
    }
}

/// A server hook's deliveries after publishing are listed to server
/// admins as a webhook's are (`pkgpod hook deliveries`, the API,
/// Server → Hooks), newest first: an HTTP hook whose receiver answers
/// 500 is listed trying again, its status and error kept; tried again
/// once the receiver answers 200, it is listed told, after 2 tries, the
/// receiver given each delivery twice, by its id. Others are refused
/// the list; a hook the server does not have has none.
#[test]
fn hooks_after_publish_deliveries_are_listed() {
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.cli(&["settings", "set", "--console-url", &s.api])
        .unwrap();
    let status = std::sync::Arc::new(AtomicU16::new(500));
    let (url, got) = receiver(status.clone());
    let to = format!("{url}/tell");
    s.cli(&["hook", "create", "tell", "--http", &to]).unwrap();
    s.mkrepo("pub --format files -s hooks_after=tell");
    s.upload_text("pub", "hello.txt", "hello 1.0.0");
    // The deliveries the CLI lists, once `done` says they are there.
    let listed = |done: &dyn Fn(&[Value]) -> bool| -> Vec<Value> {
        let t = Instant::now();
        loop {
            let v = s.json(&["hook", "deliveries", "tell"]);
            let d = v.as_array().unwrap().clone();
            if done(&d) {
                return d;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "{v}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let tried = |n: i64| move |d: &[Value]| d.len() == 2 && d.iter().all(|x| x["attempts"] == n);
    let first = listed(&tried(1));
    let versions: Vec<&Value> = first.iter().map(|x| &x["payload"]["version"]).collect();
    assert_eq!(versions, [&serde_json::json!(2), &serde_json::json!(1)]);
    let now = pkgpod_base_now();
    for d in &first {
        assert_eq!(
            (&d["state"], &d["status"]),
            (&"pending".into(), &500.into()),
            "{d}"
        );
        assert!(
            d["error"].as_str().unwrap().starts_with("answered 500"),
            "{d}"
        );
        assert!(d["next_try"].as_i64().unwrap() > now + 30, "{d}");
        assert!(d["done"].is_null(), "{d}");
    }
    let boss = Console::admin(&s, "boss");
    let page = boss.text("/admin/server/hooks");
    let trying = "<span class=\"state warn\">Trying again</span> pub version 2, ";
    assert!(page.contains(trying), "{page}");
    // Tried again, now, its receiver answering.
    let sent_first = got.lock().unwrap().len();
    status.store(200, Ordering::Relaxed);
    sql(
        &s,
        "UPDATE webhook_deliveries SET next_try = 0 WHERE server_hook IS NOT NULL AND state = 'pending'",
    );
    let second = listed(&|d: &[Value]| tried(2)(d) && d.iter().all(|x| x["state"] == "ok"));
    let ids = |d: &[Value]| {
        d.iter()
            .map(|x| x["id"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&second), ids(&first));
    for d in &second {
        assert_eq!(
            (&d["status"], &d["error"]),
            (&200.into(), &"".into()),
            "{d}"
        );
        assert!(d["done"].is_i64() && d["next_try"].is_null(), "{d}");
    }
    // Each delivery posted once answered 500, then once answered 200.
    let posted = |range: std::ops::Range<usize>| {
        let all = got.lock().unwrap().clone();
        let mut v: Vec<i64> = all[range]
            .iter()
            .filter(|(p, _, _)| p == "/tell")
            .map(|(_, h, _)| {
                let id = h.iter().find(|(k, _)| k == "x-pkgpod-delivery").unwrap();
                id.1.parse().unwrap()
            })
            .collect();
        v.sort_unstable();
        v
    };
    let mut want = ids(&first);
    want.sort_unstable();
    let sent = got.lock().unwrap().len();
    assert_eq!(posted(0..sent_first), want);
    assert_eq!(posted(sent_first..sent), want);
    let page = boss.text("/admin/server/hooks");
    let told = "<span class=\"state ok\">Told</span> pub version 2, ";
    assert!(
        page.contains(told) && page.contains("; 2 tries</span>"),
        "{page}"
    );
    // Server admins alone.
    add_users(&s, &["dev"]);
    let at = |hook: &str| format!("{}/api/v1/hooks/{hook}/deliveries", s.api);
    let r = send_as(reqwest::Method::GET, &at("tell"), Who::User("dev"), "");
    assert_eq!(r.status, 403, "{}", r.body);
    let pw = admin_password(&s);
    let r = send_as(reqwest::Method::GET, &at("nope"), Who::Pw("admin", &pw), "");
    assert_eq!(r.status, 404, "{}", r.body);
    let e = cli_fails(&s, "hook deliveries nope");
    assert!(e.contains("no hook nope"), "{e}");
}

/// What was queued for an HTTP hook after publishing before its URL
/// changed is not sent where it goes now, as a webhook's is not: listed
/// failed, saying so, with what its last try got. The new receiver is
/// told only of the versions after the change.
#[test]
fn hooks_after_publish_queued_before_a_url_change_are_not_sent() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU16;
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.cli(&["settings", "set", "--console-url", &s.api])
        .unwrap();
    let (old, got_old) = receiver(Arc::new(AtomicU16::new(500)));
    let (new, got_new) = receiver(Arc::new(AtomicU16::new(200)));
    s.cli(&["hook", "create", "tell", "--http", &format!("{old}/tell")])
        .unwrap();
    s.mkrepo("pub --format files -s hooks_after=tell");
    s.upload_text("pub", "hello.txt", "hello 1.0.0");
    let listed = |done: &dyn Fn(&[Value]) -> bool| -> Vec<Value> {
        let t = Instant::now();
        loop {
            let v = s.json(&["hook", "deliveries", "tell"]);
            let d = v.as_array().unwrap().clone();
            if done(&d) {
                return d;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "{v}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    // Tried once at the old address, to be tried again.
    let first = listed(&|d| d.len() == 2 && d.iter().all(|x| x["attempts"] == 1));
    for d in &first {
        assert_eq!(d["state"], "pending", "{d}");
    }
    let sent_old = got_old.lock().unwrap().len();
    assert_eq!(sent_old, 2);
    let pw = admin_password(&s);
    let r = reqwest::blocking::Client::new()
        .patch(format!("{}/api/v1/hooks/tell", s.api))
        .basic_auth("admin", Some(&pw))
        .json(&serde_json::json!({"url": format!("{new}/tell")}))
        .send()
        .unwrap();
    assert_eq!(r.status(), 200);
    let ids = |d: &[Value]| -> Vec<i64> { d.iter().map(|x| x["id"].as_i64().unwrap()).collect() };
    let not_sent = |d: &Value| {
        assert_eq!(
            (&d["state"], &d["error"], &d["status"], &d["attempts"]),
            (
                &"failed".into(),
                &"not sent: the hook's URL changed after it was queued".into(),
                &500.into(),
                &1.into()
            ),
            "{d}"
        );
    };
    let failed = s.json(&["hook", "deliveries", "tell"]);
    let failed = failed.as_array().unwrap();
    assert_eq!(ids(failed), ids(&first));
    for d in failed {
        not_sent(d);
        assert!(d["next_try"].is_null() && d["done"].is_i64(), "{d}");
    }
    // Were they due now, still not sent; what comes after is, there.
    sql(
        &s,
        "UPDATE webhook_deliveries SET next_try = 0 WHERE server_hook IS NOT NULL",
    );
    s.upload_text("pub", "bye.txt", "bye 1.0.0");
    let now = listed(&|d| d.len() == 3 && d[0]["state"] == "ok");
    assert_eq!(ids(&now[1..]), ids(failed));
    now[1..].iter().for_each(not_sent);
    let told: Vec<i64> = got_new
        .lock()
        .unwrap()
        .iter()
        .map(|(p, h, _)| {
            assert_eq!(p, "/tell");
            let id = h.iter().find(|(k, _)| k == "x-pkgpod-delivery").unwrap();
            id.1.parse().unwrap()
        })
        .collect();
    assert_eq!(told, [now[0]["id"].as_i64().unwrap()]);
    assert_eq!(got_old.lock().unwrap().len(), sent_old);
}

/// A server admin sends a hook's delivery after publishing again, now,
/// whatever its state, as a webhook's is (`pkgpod hook retry`, the
/// API, Send again in Server → Hooks): one that failed as its HTTP
/// hook's URL changed reaches the receiver the hook names now, told
/// after its second try; the other stays failed. A delivery of another
/// hook, or none, is 404 and changes nothing; others are refused.
#[test]
fn hooks_after_publish_deliveries_are_sent_again() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU16;
    use std::time::{Duration, Instant};
    let s = Server::start();
    s.cli(&["settings", "set", "--console-url", &s.api])
        .unwrap();
    let (old, _) = receiver(Arc::new(AtomicU16::new(500)));
    let (new, got) = receiver(Arc::new(AtomicU16::new(200)));
    s.cli(&["hook", "create", "tell", "--http", &format!("{old}/tell")])
        .unwrap();
    s.cli(&["hook", "create", "other", "--command", "/bin/true"])
        .unwrap();
    s.mkrepo("pub --format files -s hooks_after=tell");
    s.upload_text("pub", "hello.txt", "hello 1.0.0");
    let listed = |done: &dyn Fn(&[Value]) -> bool| -> Vec<Value> {
        let t = Instant::now();
        loop {
            let v = s.json(&["hook", "deliveries", "tell"]);
            let d = v.as_array().unwrap().clone();
            if done(&d) {
                return d;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "{v}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    listed(&|d| d.len() == 2 && d.iter().all(|x| x["attempts"] == 1));
    let pw = admin_password(&s);
    let r = reqwest::blocking::Client::new()
        .patch(format!("{}/api/v1/hooks/tell", s.api))
        .basic_auth("admin", Some(&pw))
        .json(&serde_json::json!({"url": format!("{new}/tell")}))
        .send()
        .unwrap();
    assert_eq!(r.status(), 200);
    let failed = listed(&|d| d.iter().all(|x| x["state"] == "failed"));
    let (id, kept) = (failed[0]["id"].as_i64().unwrap(), &failed[1]);
    let boss = Console::admin(&s, "boss");
    let again = format!("hx-post=\"/c/hooks/tell/retry/{id}\"");
    let page = boss.text("/admin/server/hooks");
    assert!(
        page.contains(&again) && page.contains(">Send again</button>"),
        "{page}"
    );

    // Another hook's, none, a hook there is not: not found; others may
    // not.
    add_users(&s, &["dev"]);
    let at = |hook: &str, id: i64| format!("{}/api/v1/hooks/{hook}/deliveries/{id}/retry", s.api);
    for (hook, id, who, want) in [
        ("other", id, Who::Pw("admin", &pw), 404),
        ("tell", 999_999, Who::Pw("admin", &pw), 404),
        ("nope", id, Who::Pw("admin", &pw), 404),
        ("tell", id, Who::User("dev"), 403),
    ] {
        let r = send_as(reqwest::Method::POST, &at(hook, id), who, "");
        assert_eq!(r.status, want, "{hook} {id}: {}", r.body);
    }
    let e = cli_fails(&s, &format!("hook retry other {id}"));
    assert!(e.contains(&format!("no delivery {id} of other")), "{e}");
    let v = s.json(&["hook", "deliveries", "tell"]);
    assert_eq!(v.as_array().unwrap(), &failed);
    assert!(got.lock().unwrap().is_empty());

    // Sent again: there, once, the other left as it was.
    s.cli(&["hook", "retry", "tell", &id.to_string()]).unwrap();
    let now = listed(&|d| d[0]["state"] == "ok");
    assert_eq!(
        (&now[0]["id"], &now[0]["attempts"], &now[0]["status"]),
        (&id.into(), &2.into(), &200.into()),
        "{}",
        now[0]
    );
    assert_eq!(&now[1], kept);
    let told: Vec<(String, i64)> = got
        .lock()
        .unwrap()
        .iter()
        .map(|(p, h, _)| {
            let d = h.iter().find(|(k, _)| k == "x-pkgpod-delivery").unwrap();
            (p.clone(), d.1.parse().unwrap())
        })
        .collect();
    assert_eq!(told, [("/tell".to_string(), id)]);
    let page = boss.text("/admin/server/hooks");
    assert!(!page.contains(&again), "{page}");
}
