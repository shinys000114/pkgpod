// SPDX-License-Identifier: AGPL-3.0-only

//! The console's People, Activity and Server pages (lane a).

use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::Value;

use crate::common::*;

/// Job `id` once it has ended, as a server admin is shown it.
fn ended(s: &Server, admin: As, id: i64) -> Value {
    let t = Instant::now();
    loop {
        let at = format!("/api/v1/jobs/{id}");
        let (st, v, _) = call(s, Method::GET, &at, admin, Value::Null);
        assert_eq!(st, 200, "{v}");
        if v["state"] != "running" && v["state"] != "queued" {
            return v;
        }
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "job {id} runs on: {v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A full check and a backup are jobs of the server's own, a server
/// admin's: started by the API, listed with the jobs, of no repository,
/// and ended ok; the backup into a new directory of backup_dir, refused
/// while none is set. Nobody else starts them, or sees their jobs.
#[test]
fn server_jobs_check_and_backup_through_the_api() {
    let s = Server::start();
    s.add_repo("hello files");
    s.cli_upload_text("a.txt", "a", "hello");
    s.add_user("dev", &[("*", "admin")]);
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let dev = As::User("dev", "dev-password");
    for p in ["/api/v1/check", "/api/v1/backup"] {
        let (st, v, _) = call(&s, Method::POST, p, dev, Value::Null);
        assert_eq!(st, 403, "{p}: {v}");
    }
    let (st, v, _) = call(&s, Method::POST, "/api/v1/check", admin, Value::Null);
    assert_eq!(st, 202, "{v}");
    let check = v["job"].as_i64().unwrap();
    let j = ended(&s, admin, check);
    let shown = (j["state"].as_str(), j["repo"].as_str(), j["kind"].as_str());
    assert_eq!(shown, (Some("ok"), Some(""), Some("check")), "{j}");
    assert!(j["log"].as_str().unwrap().contains("blobs checked"), "{j}");
    let (st, v, _) = call(&s, Method::POST, "/api/v1/backup", admin, Value::Null);
    assert!(
        st == 400 && v.to_string().contains("backup_dir"),
        "{st} {v}"
    );
    let root = s.dir.path().join("backups");
    s.pkgpod(&format!("settings --backup-dir {}", root.display()));
    let (st, v, _) = call(&s, Method::POST, "/api/v1/backup", admin, Value::Null);
    assert_eq!(st, 202, "{v}");
    let backup = v["job"].as_i64().unwrap();
    let j = ended(&s, admin, backup);
    assert_eq!(j["state"], "ok", "{j}");
    let made: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(made[0].path().join("pkgpod.db").is_file());
    let into = root.display().to_string();
    assert!(j["summary"].as_str().unwrap().contains(&into), "{j}");
    let v = s.json(&["jobs", "--kind", "backup"]);
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    for id in [check, backup] {
        let at = format!("/api/v1/jobs/{id}");
        let (st, v, _) = call(&s, Method::GET, &at, dev, Value::Null);
        assert_eq!(st, 404, "{v}");
        let at = format!("/api/v1/jobs/{id}/cancel");
        let (st, _, _) = call(&s, Method::POST, &at, admin, Value::Null);
        assert_eq!(st, 409);
    }
}
