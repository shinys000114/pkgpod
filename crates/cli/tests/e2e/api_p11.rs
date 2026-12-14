// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): the server's APIs for phase 11, called over HTTP: the
//! audit log asked and the client address its rows keep.

use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// Who sends a request: the server's admin (by password), a user by
/// password, a token, or no one.
#[derive(Clone, Copy)]
enum By<'a> {
    Admin,
    Pw(&'a str, &'a str),
    Token(&'a str),
    Anon,
}

/// `m path` of the API with `body` (none for null) by `by`, from client
/// address `from` (sent as X-Forwarded-For, which the server takes from
/// the loopback once it is a trusted proxy): its status, JSON answer
/// (null for none) and headers.
fn send(
    s: &Server,
    m: Method,
    path: &str,
    by: By,
    body: Value,
    from: Option<&str>,
) -> (u16, Value, reqwest::header::HeaderMap) {
    let mut r = reqwest::blocking::Client::new().request(m, format!("{}{path}", s.api));
    if !body.is_null() {
        r = r.json(&body);
    }
    if let Some(f) = from {
        r = r.header("x-forwarded-for", f);
    }
    let pw;
    r = match by {
        By::Admin => {
            pw = admin_password(s);
            r.basic_auth("admin", Some(pw.trim()))
        }
        By::Pw(u, p) => r.basic_auth(u, Some(p)),
        By::Token(t) => r.bearer_auth(t),
        By::Anon => r,
    };
    let r = r.send().unwrap();
    let (st, h) = (r.status().as_u16(), r.headers().clone());
    (st, r.json().unwrap_or(Value::Null), h)
}

/// [`send`] by the admin from nowhere in particular, which must answer
/// `want`: the answer.
#[track_caller]
fn admin_ok(s: &Server, m: Method, path: &str, body: Value, want: u16) -> Value {
    let (st, v, _) = send(s, m, path, By::Admin, body, None);
    assert_eq!(st, want, "{path}: {v}");
    v
}

/// Makes user `name` (password `<name>-password`), given `role` on each
/// of `repos`.
fn user_with(s: &Server, name: &str, repos: &[(&str, &str)]) {
    let pw = format!("{name}-password");
    let body = json!({"name": name, "password": pw});
    admin_ok(s, Method::POST, "/api/v1/users", body, 201);
    for (repo, role) in repos {
        let body = json!({"subject": format!("user:{name}"), "role": role});
        let path = format!("/api/v1/repos/{repo}/grants");
        admin_ok(s, Method::PUT, &path, body, 204);
    }
}

/// Makes repository `name` of `format` and `kind` with `settings`.
fn repo_with(s: &Server, name: &str, format: &str, kind: &str, settings: Value) {
    let body = json!({"name": name, "format": format, "kind": kind, "settings": settings});
    admin_ok(s, Method::POST, "/api/v1/repos", body, 201);
}

/// The audit rows of `action` on `target` that `path` (an audit reader)
/// answers to the admin.
fn rows_of(s: &Server, path: &str, action: &str, target: &str) -> Vec<Value> {
    let v = admin_ok(s, Method::GET, path, Value::Null, 200);
    v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["action"] == action && r["target"] == target)
        .cloned()
        .collect()
}

/// The client address of the newest audit row of `action` on `target`.
#[track_caller]
fn addr_of(s: &Server, action: &str, target: &str) -> Value {
    let rows = rows_of(s, "/api/v1/audit?limit=500", action, target);
    let Some(r) = rows.first() else {
        panic!("no row {action} {target}");
    };
    r["addr"].clone()
}

/// Waits for job `id` to end.
fn job_ended(s: &Server, id: i64) {
    let t = Instant::now();
    loop {
        let v = admin_ok(
            s,
            Method::GET,
            &format!("/api/v1/jobs/{id}"),
            Value::Null,
            200,
        );
        if !matches!(v["state"].as_str(), Some("queued" | "running")) {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "job {id}: {v}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A row written for a request keeps the client address the server took
/// for it, behind a trusted proxy: from an API call answered on the
/// async threads (a token's delete) or off them (a repository made), a
/// PUT to a repository's address, a format's publish (npm), and a
/// console form; a job's row has none, nor has any row while no proxy
/// is trusted. Server admins read it from GET /api/v1/audit; a
/// repository's admins read its rows from its own route, without it.
#[test]
fn audit_rows_keep_the_client_address_of_their_request() {
    let s = Server::start();
    let from = Some("192.0.2.7");
    // Not trusted yet: the address is no one's.
    repo_with(&s, "early", "files", "hosted", json!({}));
    assert_eq!(addr_of(&s, "repo create", "early"), Value::Null);
    let trust = json!({"trusted_proxies": ["127.0.0.1"]});
    admin_ok(&s, Method::PATCH, "/api/v1/settings", trust, 200);

    // Off the async threads.
    let body = json!({"name": "acme", "format": "files", "settings": {"visibility": "private"}});
    let (st, v, _) = send(&s, Method::POST, "/api/v1/repos", By::Admin, body, from);
    assert_eq!(st, 201, "{v}");
    assert_eq!(addr_of(&s, "repo create", "acme"), "192.0.2.7");
    // On them.
    let made = admin_ok(
        &s,
        Method::POST,
        "/api/v1/tokens",
        json!({"name": "x"}),
        201,
    );
    let id = made["info"]["id"].as_i64().unwrap();
    let path = format!("/api/v1/tokens/{id}");
    let (st, v, _) = send(&s, Method::DELETE, &path, By::Admin, Value::Null, from);
    assert_eq!(st, 204, "{v}");
    assert_eq!(addr_of(&s, "token delete", "admin"), "192.0.2.7");
    // A PUT to the repository's address.
    let pw = admin_password(&s);
    let r = reqwest::blocking::Client::new()
        .put(s.url("/acme/a.txt"))
        .basic_auth("admin", Some(pw.trim()))
        .header("x-forwarded-for", "198.51.100.4")
        .body("hello")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    assert_eq!(addr_of(&s, "upload", "acme"), "198.51.100.4");
    // A format's publish, its writes made off the async threads by the
    // format.
    repo_with(&s, "js", "npm", "hosted", json!({}));
    let tgz = b"hello 1.0.0".to_vec();
    let doc = json!({
        "name": "hello",
        "versions": {"1.0.0": {"name": "hello", "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"hello-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url("/js/hello"))
        .basic_auth("admin", Some(pw.trim()))
        .header("x-forwarded-for", "198.51.100.5")
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let published = rows_of(&s, "/api/v1/audit?kind=repo&repo=js", "publish", "js");
    assert_eq!(published.len(), 1, "{published:?}");
    assert_eq!(published[0]["addr"], "198.51.100.5");
    // A console form.
    let (c, sid, csrf) = console_login(&s, "admin", pw.trim());
    let r = c
        .post(format!("{}/c/teams", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .header("x-csrf-token", &csrf)
        .header("x-forwarded-for", "203.0.113.9")
        .form(&[("name", "qa"), ("admin", "")])
        .send()
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    assert_eq!(addr_of(&s, "team create", "qa"), "203.0.113.9");
    // A job's own row has none; its start, a request's, has one.
    let up = stub_upstream_on(vec![("/".into(), b"<a href=\"b.txt\">b.txt</a>".to_vec())]);
    let src = format!("http://127.0.0.1:{up}/");
    repo_with(&s, "m", "files", "mirror", json!({"source": src}));
    let (st, v, _) = send(
        &s,
        Method::POST,
        "/api/v1/repos/m/sync",
        By::Admin,
        Value::Null,
        from,
    );
    assert_eq!(st, 202, "{v}");
    job_ended(&s, v["job"].as_i64().unwrap());
    assert_eq!(addr_of(&s, "sync start", "m"), "192.0.2.7");
    assert_eq!(addr_of(&s, "sync", "m"), Value::Null);

    // A repository's admins read its rows without the address; a
    // writer reads none, and nobody but a server admin the server's.
    user_with(&s, "lead", &[("acme", "admin")]);
    user_with(&s, "dev", &[("acme", "write")]);
    let lead = By::Pw("lead", "lead-password");
    let dev = By::Pw("dev", "dev-password");
    let (st, v, _) = send(
        &s,
        Method::GET,
        "/api/v1/repos/acme/audit",
        lead,
        Value::Null,
        None,
    );
    assert_eq!(st, 200, "{v}");
    let rows = v["rows"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["action"] == "upload"), "{v}");
    assert!(rows.iter().all(|r| r.get("addr").is_none()), "{v}");
    assert!(!v.to_string().contains("198.51.100.4"), "{v}");
    for (by, path) in [
        (dev, "/api/v1/repos/acme/audit"),
        (lead, "/api/v1/audit"),
        (dev, "/api/v1/audit"),
    ] {
        let (st, v, _) = send(&s, Method::GET, path, by, Value::Null, None);
        assert_eq!(st, 403, "{path}: {v}");
    }
    let (st, ..) = send(
        &s,
        Method::GET,
        "/api/v1/repos/acme/audit",
        By::Anon,
        Value::Null,
        None,
    );
    assert_eq!(st, 401);
    // A server admin's token that writes at most is no server admin.
    let body = json!({"name": "w", "role": "write"});
    let w = admin_ok(&s, Method::POST, "/api/v1/tokens", body, 201);
    let w = w["token"].as_str().unwrap();
    let (st, v, _) = send(
        &s,
        Method::GET,
        "/api/v1/audit",
        By::Token(w),
        Value::Null,
        None,
    );
    assert_eq!(st, 403, "{v}");
    // The chain holds, the addresses in it.
    let (ok, out) = s.admin(&["check"]);
    assert!(ok, "{out}");
}

/// GET /api/v1/audit finds rows by actor, kind, repository, a part of
/// the target, time and page, newest first, with the next page's
/// cursor; a repository's route by the same filters, its own rows
/// alone. What cannot be read is refused, naming the field.
#[test]
fn audit_rows_found_by_filters_and_pages() {
    let s = Server::start();
    repo_with(&s, "acme", "files", "hosted", json!({}));
    repo_with(&s, "hello", "files", "hosted", json!({}));
    user_with(&s, "lead", &[("acme", "admin")]);
    for n in ["one", "two", "three"] {
        let body = json!({"name": format!("t-{n}")});
        admin_ok(&s, Method::POST, "/api/v1/tokens", body, 201);
    }
    for (repo, file) in [("acme", "a.txt"), ("hello", "b.txt"), ("acme", "c.txt")] {
        upload_text(&s, repo, file, "hello");
    }
    let page = |q: &str| {
        admin_ok(
            &s,
            Method::GET,
            &format!("/api/v1/audit?{q}"),
            Value::Null,
            200,
        )
    };
    let ids = |v: &Value| -> Vec<i64> {
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_i64().unwrap())
            .collect()
    };
    let all = page("limit=500");
    assert_eq!(all["next"], Value::Null, "{all}");
    let every = ids(&all);
    assert!(
        every.windows(2).all(|w| w[0] > w[1]),
        "newest first: {every:?}"
    );
    // Pages of two, until the last.
    let mut seen = Vec::new();
    let mut q = "limit=2".to_string();
    loop {
        let v = page(&q);
        seen.extend(ids(&v));
        match v["next"].as_i64() {
            Some(n) => q = format!("limit=2&before={n}"),
            None => break,
        }
    }
    assert_eq!(seen, every);
    // By actor and kind, by repository, by a part of the target.
    let v = page("who=admin&kind=user&target=dmi");
    let rows = v["rows"].as_array().unwrap();
    let ok = |r: &&Value| r["actor"] == "admin" && r["kind"] == "user" && r["target"] == "admin";
    assert!(rows.iter().all(|r| ok(&r)), "{v}");
    let made = rows.iter().filter(|r| {
        r["action"] == "token create" && r["detail"].as_str().unwrap().starts_with("t-")
    });
    assert_eq!(made.count(), 3, "{v}");
    let v = page("repo=acme&kind=repo");
    let rows = v["rows"].as_array().unwrap();
    assert!(rows.iter().all(|r| r["repo"] == "acme"), "{v}");
    assert_eq!(
        rows.iter().filter(|r| r["action"] == "upload").count(),
        2,
        "{v}"
    );
    let v = page("target=hell");
    assert!(
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["target"] == "hello"),
        "{v}"
    );
    // By time: nothing yet tomorrow, everything since yesterday.
    let today = pkgpod_base_now() / 86400;
    let day = |d: i64| {
        let t = jiff::Timestamp::from_second(d * 86400).unwrap();
        t.strftime("%Y-%m-%d").to_string()
    };
    assert_eq!(
        ids(&page(&format!("since={}", day(today + 1)))),
        Vec::<i64>::new()
    );
    assert_eq!(
        ids(&page(&format!("since={}&limit=500", day(today - 1)))),
        every
    );
    assert_eq!(
        ids(&page(&format!("until={}&limit=500", day(today)))),
        every
    );
    assert_eq!(
        ids(&page(&format!("until={}", day(today - 1)))),
        Vec::<i64>::new()
    );
    // A repository's route: its own rows alone.
    let lead = By::Pw("lead", "lead-password");
    let (st, v, _) = send(
        &s,
        Method::GET,
        "/api/v1/repos/acme/audit?limit=1",
        lead,
        Value::Null,
        None,
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["rows"][0]["action"], "upload", "{v}");
    assert!(v["next"].is_i64(), "{v}");
    let (_, v, _) = send(
        &s,
        Method::GET,
        "/api/v1/repos/acme/audit?limit=500",
        lead,
        Value::Null,
        None,
    );
    assert!(
        v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["repo"] == "acme"),
        "{v}"
    );
    // What is not read.
    for (q, field) in [
        ("kind=repos", "kind"),
        ("limit=501", "limit"),
        ("limit=0", "limit"),
        ("since=yesterday", "since"),
        ("until=2026-13-01", "until"),
    ] {
        let (st, v, _) = send(
            &s,
            Method::GET,
            &format!("/api/v1/audit?{q}"),
            By::Admin,
            Value::Null,
            None,
        );
        assert_eq!((st, v["field"].as_str()), (400, Some(field)), "{q}: {v}");
    }
    let path = "/api/v1/repos/acme/audit?repo=hello";
    let (st, v, _) = send(&s, Method::GET, path, lead, Value::Null, None);
    assert_eq!(st, 400, "{v}");
}
