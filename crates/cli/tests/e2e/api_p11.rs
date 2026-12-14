// SPDX-License-Identifier: AGPL-3.0-only

//! Lane s (P11a): the server's APIs for phase 11, called over HTTP: the
//! audit log asked and the client address its rows keep; the credential
//! in use told and deleted; presets; lists changed from what they were
//! read as; the settings described.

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

/// GET /api/v1/me tells each kind of credential, its user (or what it
/// stands for), id, limits, end and destroy, and nothing secret; DELETE
/// /api/v1/me/token deletes the token in use, of each kind, audited as
/// its kind's deletes are, and refuses a session and a password.
#[test]
fn me_tells_each_credential_and_deletes_the_token_in_use() {
    let s = Server::start();
    repo_with(&s, "acme", "files", "hosted", json!({}));
    user_with(&s, "dev", &[("acme", "write")]);
    let dev = By::Pw("dev", "dev-password");
    let me = |by: By| send(&s, Method::GET, "/api/v1/me", by, Value::Null, None);
    let drop = |by: By| {
        send(
            &s,
            Method::DELETE,
            "/api/v1/me/token",
            by,
            Value::Null,
            None,
        )
    };
    let said = |v: &Value, k: &[&str]| -> Vec<Value> { k.iter().map(|k| v[*k].clone()).collect() };

    // A password, a session: no token, and none to delete.
    let (st, v, _) = me(dev);
    assert_eq!(st, 200, "{v}");
    let want = json!(["password", false, null, null, null, [], null]);
    let keys = ["kind", "token", "id", "name", "role", "repos", "destroy"];
    assert_eq!(json!(said(&v, &keys)), want, "{v}");
    assert_eq!(v["user"]["name"], "dev", "{v}");
    let (st, v, _) = drop(dev);
    assert_eq!(st, 400, "{v}");
    assert!(
        v["error"].as_str().unwrap().starts_with("not a token"),
        "{v}"
    );
    let (c, sid, csrf) = console_login(&s, "dev", "dev-password");
    let cookie = format!("pkgpod_session={sid}");
    let r = c
        .get(format!("{}/api/v1/me", s.api))
        .header("cookie", &cookie);
    let v: Value = r.send().unwrap().json().unwrap();
    assert_eq!(
        (&v["kind"], &v["user"]["name"]),
        (&json!("session"), &json!("dev")),
        "{v}"
    );
    let r = c
        .delete(format!("{}/api/v1/me/token", s.api))
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf);
    assert_eq!(r.send().unwrap().status().as_u16(), 400);

    // A token of each kind: (its secret, what me says of it, the audit
    // row of its delete: action, target).
    let mut each: Vec<(String, Value, (&str, &str))> = Vec::new();
    let body = json!({"name": "ci", "repos": ["acme"], "role": "write", "expires_days": 30});
    let (st, t, _) = send(&s, Method::POST, "/api/v1/tokens", dev, body, None);
    assert_eq!(st, 201, "{t}");
    let id = t["info"]["id"].clone();
    let want = json!({"kind": "user", "id": id, "name": "ci", "role": "write", "repos": ["acme"], "destroy": false, "rule": null, "repo": null});
    each.push((
        t["token"].as_str().unwrap().into(),
        want,
        ("token delete", "dev"),
    ));
    let body = json!({"user": "dev", "password": "dev-password"});
    let (st, t, _) = send(&s, Method::POST, "/api/v1/login", By::Anon, body, None);
    assert_eq!(st, 201, "{t}");
    let want = json!({"kind": "login", "id": t["info"]["id"], "repos": [], "rule": null});
    each.push((
        t["token"].as_str().unwrap().into(),
        want,
        ("token delete", "dev"),
    ));
    let m = admin_ok(
        &s,
        Method::POST,
        "/api/v1/tokens",
        json!({"name": "fleet", "kind": "master"}),
        201,
    );
    let master = By::Token(m["token"].as_str().unwrap());
    let (st, t, _) = send(
        &s,
        Method::POST,
        "/api/v1/tokens/host",
        master,
        json!({"host": "web1"}),
        None,
    );
    assert_eq!(st, 201, "{t}");
    let want = json!({"kind": "host", "id": t["info"]["id"], "role": "read"});
    each.push((
        t["token"].as_str().unwrap().into(),
        want,
        ("token delete", "admin"),
    ));
    let t = admin_ok(
        &s,
        Method::POST,
        "/api/v1/repos/acme/tokens",
        json!({"name": "reader"}),
        201,
    );
    let want = json!({"kind": "repo", "id": t["info"]["id"], "name": "reader", "repo": "acme", "user": null, "role": "read", "repos": ["acme"]});
    each.push((
        t["token"].as_str().unwrap().into(),
        want,
        ("repo token revoke", "acme"),
    ));
    // A trust rule's, for dev and for no user.
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    for (rule, user) in [("ci-dev", "dev"), ("ci-pub", "")] {
        let body = json!({"name": rule, "issuer": issuer, "audience": "pkgpod", "claims": {"repository": "org/app"}, "user": user, "repos": ["acme"]});
        admin_ok(&s, Method::POST, "/api/v1/trust", body, 201);
        let jwt = iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": rule}));
        let body = json!({"token": jwt, "rule": rule});
        let (st, t, _) = send(&s, Method::POST, "/api/v1/oidc/token", By::Anon, body, None);
        assert_eq!(st, 200, "{t}");
        let (want, row) = match user {
            "" => (
                json!({"kind": "publisher", "id": null, "name": null, "rule": rule, "user": null, "repos": ["acme"]}),
                ("trust token delete", rule),
            ),
            _ => (
                json!({"kind": "trust", "rule": rule, "repos": ["acme"]}),
                ("token delete", "dev"),
            ),
        };
        each.push((t["token"].as_str().unwrap().into(), want, row));
    }
    for (token, want, (action, target)) in &each {
        let (st, v, _) = me(By::Token(token));
        assert_eq!(st, 200, "{want}: {v}");
        for (k, w) in want.as_object().unwrap() {
            assert_eq!(&v[k], w, "{k}: {v}");
        }
        assert_eq!(v["token"], true, "{v}");
        assert!(!v.to_string().contains(token.as_str()), "{v}");
        let before = rows_of(&s, "/api/v1/audit?limit=500", action, target).len();
        let (st, v, _) = drop(By::Token(token));
        assert_eq!(st, 204, "{want}: {v}");
        assert_eq!(me(By::Token(token)).0, 401, "{want}");
        assert_eq!(drop(By::Token(token)).0, 401, "{want}");
        let after = rows_of(&s, "/api/v1/audit?limit=500", action, target);
        assert_eq!(after.len(), before + 1, "{action} {target}: {after:?}");
    }
    // The user's tokens are deleted, the user is not.
    assert_eq!(me(dev).0, 200);
}

/// GET /api/v1/presets lists the upstreams a repository may start from;
/// POST /api/v1/repos with preset takes what is left out from it, the
/// settings given winning; a preset not there, or a format or kind not
/// its own, is refused. The console's questions offer the same ones.
#[test]
fn repositories_made_from_presets() {
    let s = Server::start();
    let r = reqwest::blocking::get(format!("{}/api/v1/presets", s.api)).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let all: Value = r.json().unwrap();
    let names: Vec<&str> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    for want in [
        "debian",
        "debian-security",
        "ubuntu",
        "ubuntu-ports",
        "alpine",
        "pypi",
        "npmjs",
        "crates-io",
        "docker-hub",
        "maven-central",
        "golang",
    ] {
        assert!(names.contains(&want), "{want}: {all}");
    }
    let debian = all
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "debian")
        .unwrap();
    assert_eq!(
        (&debian["format"], &debian["kind"]),
        (&json!("deb"), &json!("mirror"))
    );
    assert_eq!(
        debian["settings"]["components"],
        json!(["main"]),
        "{debian}"
    );

    // Its settings under those given; its name where none is given.
    // (Every address given here is the loopback's: nothing is fetched.)
    let body = json!({"preset": "debian", "name": "deb", "settings": {"source": "http://127.0.0.1:9/debian/", "dists": ["trixie"]}});
    let v = admin_ok(&s, Method::POST, "/api/v1/repos", body, 201);
    assert_eq!(
        (&v["format"], &v["kind"]),
        (&json!("deb"), &json!("mirror")),
        "{v}"
    );
    let got = &v["settings"];
    assert_eq!(
        (&got["dists"], &got["components"], &got["architectures"]),
        (&json!(["trixie"]), &json!(["main"]), &json!(["amd64"])),
        "{v}"
    );
    assert_eq!(got["source"], "http://127.0.0.1:9/debian/", "{v}");
    let body = json!({"preset": "golang", "settings": {"upstream": "http://127.0.0.1:9/"}});
    let v = admin_ok(&s, Method::POST, "/api/v1/repos", body, 201);
    assert_eq!(
        (&v["name"], &v["format"], &v["kind"]),
        (&json!("golang"), &json!("go"), &json!("proxy")),
        "{v}"
    );
    // Refused, naming what is wrong.
    for (body, field) in [
        (json!({"preset": "rubygems", "name": "x"}), "preset"),
        (
            json!({"preset": "npmjs", "name": "x", "format": "pypi"}),
            "format",
        ),
        (
            json!({"preset": "npmjs", "name": "x", "kind": "hosted"}),
            "kind",
        ),
        (json!({"name": "x"}), "format"),
        (json!({"format": "files"}), "name"),
    ] {
        let (st, v, _) = send(&s, Method::POST, "/api/v1/repos", By::Admin, body, None);
        assert_eq!((st, v["field"].as_str()), (400, Some(field)), "{v}");
    }
    // The console's questions: the same presets by the same names.
    let pw = admin_password(&s);
    let (c, sid, _) = console_login(&s, "admin", pw.trim());
    let page = c
        .get(format!("{}/new", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    for want in [
        "value=\"Debian security\"",
        "data-name=\"debian-security\"",
        "value=\"Docker Hub\"",
        "data-name=\"docker-hub\"",
    ] {
        assert!(page.contains(want), "{want}");
    }
}

/// A group's members, and the names it reserves, blocks and releases,
/// are changed from the list the client read: a stale one is refused
/// (409, with the list as it is now, as the caller is shown it), and
/// nothing changes. A repository that is no group has no such list.
#[test]
fn group_lists_changed_from_what_was_read() {
    let s = Server::start();
    for n in ["a", "b"] {
        repo_with(&s, n, "files", "hosted", json!({}));
    }
    repo_with(&s, "g", "files", "group", json!({"members": ["a", "b"]}));
    let patch = |by: By, body: Value| send(&s, Method::PATCH, "/api/v1/repos/g", by, body, None);
    let members = || {
        admin_ok(&s, Method::GET, "/api/v1/repos/g", Value::Null, 200)["settings"]["members"]
            .clone()
    };
    let body = json!({"settings": {"members": ["a"]}, "expect_members": ["a", "b"]});
    let (st, v, _) = patch(By::Admin, body);
    assert_eq!(st, 200, "{v}");
    // Another read the list before that change.
    let body = json!({"settings": {"members": ["a", "b", "c"]}, "expect_members": ["a", "b"]});
    let (st, v, _) = patch(By::Admin, body);
    assert_eq!(st, 409, "{v}");
    assert_eq!(
        (&v["field"], &v["current"], &v["code"]),
        (&json!("expect_members"), &json!(["a"]), &json!("conflict")),
        "{v}"
    );
    assert_eq!(members(), json!(["a"]));
    // The names it reserves.
    let body = json!({"settings": {"reserve": ["hello"]}, "expect_reserve": []});
    assert_eq!(patch(By::Admin, body).0, 200);
    let body = json!({"settings": {"reserve": ["acme"]}, "expect_reserve": []});
    let (st, v, _) = patch(By::Admin, body);
    assert_eq!((st, &v["current"]), (409, &json!(["hello"])), "{v}");
    // A member's admin leaving is told the members it may read alone.
    admin_ok(
        &s,
        Method::PATCH,
        "/api/v1/repos/g",
        json!({"settings": {"members": ["a", "b"]}}),
        200,
    );
    user_with(&s, "lead", &[("b", "admin")]);
    let lead = By::Pw("lead", "lead-password");
    let body = json!({"settings": {"members": []}, "expect_members": ["a", "b"]});
    let (st, v, _) = patch(lead, body);
    assert_eq!((st, &v["current"]), (409, &json!(["b"])), "{v}");
    let body = json!({"settings": {"members": []}, "expect_members": ["b"]});
    let (st, v, _) = patch(lead, body);
    assert_eq!(st, 200, "{v}");
    assert_eq!(members(), json!(["a"]));
    // No group, no list.
    let path = "/api/v1/repos/a";
    let (st, v, _) = send(
        &s,
        Method::PATCH,
        path,
        By::Admin,
        json!({"expect_members": []}),
        None,
    );
    assert_eq!(
        (st, v["field"].as_str()),
        (400, Some("expect_members")),
        "{v}"
    );
}

/// GET /api/v1/settings/schema describes each setting the settings API
/// sets, with no credentials: its kind, words, default, and a text's
/// choices.
#[test]
fn settings_described_for_clients() {
    let s = Server::start();
    let r = reqwest::blocking::get(format!("{}/api/v1/settings/schema", s.api)).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let all: Value = r.json().unwrap();
    let one = |n: &str| {
        all.as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == n)
            .cloned()
            .unwrap()
    };
    let audit = one("audit_days");
    assert_eq!(
        (&audit["kind"], &audit["default"], &audit["max"]),
        (&json!("count"), &json!(0), &json!(3650)),
        "{audit}"
    );
    assert!(
        audit["help"].as_str().unwrap().contains("audit rows"),
        "{audit}"
    );
    assert_eq!(
        one("two_factor")["choices"],
        json!(["off", "admins", "everyone"])
    );
    assert_eq!(one("trusted_proxies")["kind"], "items");
    assert_eq!(one("device_login")["kind"], "flag");
    // As many as the settings API shows.
    let shown = admin_ok(&s, Method::GET, "/api/v1/settings", Value::Null, 200);
    assert_eq!(
        all.as_array().unwrap().len(),
        shown.as_object().unwrap().len()
    );
}

/// `m` of `body` to `url` (a full address) by `by`: its status and
/// JSON answer (its text where it is not JSON).
fn raw(s: &Server, m: Method, url: &str, by: By, body: Vec<u8>) -> (u16, Value) {
    let mut r = reqwest::blocking::Client::new().request(m, url).body(body);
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
    let st = r.status().as_u16();
    let text = r.text().unwrap();
    (
        st,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

/// A dry run of an upload is answered 200 with what a real one would
/// get, inside: the status and words of its refusal, for each kind of
/// refusal; nothing is committed, and no hook is called.
#[test]
fn uploads_run_dry() {
    let s = Server::start();
    let dev = By::Pw("dev", "dev-password");
    repo_with(&s, "acme", "files", "hosted", json!({"replace": "never"}));
    user_with(&s, "dev", &[("acme", "write")]);
    user_with(&s, "eve", &[("acme", "read")]);
    let put = |path: &str, by: By, body: &str| {
        raw(&s, Method::PUT, &s.url(path), by, body.as_bytes().to_vec())
    };
    // What it would publish: its file, read as the format reads it.
    let (st, v) = put("/acme/hello/1.0.0/hello.txt?dry_run=1", dev, "hello");
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (&v["dry_run"], &v["repo"], &v["would"], &v["committed"]),
        (
            &json!(true),
            &json!("acme"),
            &json!("publish"),
            &json!(false)
        ),
        "{v}"
    );
    assert!(v["hooks"].as_str().unwrap().contains("calls none"), "{v}");
    let f = &v["files"][0];
    assert_eq!(
        (&f["path"], &f["name"], &f["version"], &f["size"]),
        (
            &json!("hello/1.0.0/hello.txt"),
            &json!("hello.txt"),
            &json!("1.0.0"),
            &json!(5)
        ),
        "{v}"
    );
    // As the API's description says.
    let doc: Value = reqwest::blocking::get(format!("{}/api/v1/openapi.json", s.api))
        .unwrap()
        .json()
        .unwrap();
    let schema = &doc["paths"]["/api/v1/repos/{repo}/upload"]["post"]["responses"]["200"]["content"]
        ["application/json"]["schema"];
    assert_eq!(validate(&doc, schema, &v, ""), Ok(()));
    // Nothing of it committed, nothing recorded.
    let (st, _) = raw(
        &s,
        Method::GET,
        &s.url("/acme/hello/1.0.0/hello.txt"),
        dev,
        vec![],
    );
    assert_eq!(st, 404);
    assert!(rows_of(&s, "/api/v1/audit?limit=500", "upload", "acme").is_empty());

    // Each refusal as the upload's own: its status and words.
    let same = |dry: (u16, Value), real: (u16, Value)| {
        let ((st, d), (rst, r)) = (dry, real);
        assert_eq!(st, 200, "{d}");
        assert_eq!(d["would"], "refuse", "{d}");
        assert_eq!(d["status"], json!(rst), "{d} / {r}");
        assert_eq!(d["error"], r["error"], "{d} / {r}");
        assert_eq!(d["code"], r["code"], "{d} / {r}");
    };
    // A version's file there already, with other content (replace).
    assert_eq!(put("/acme/hello/1.0.0/hello.txt", dev, "hello").0, 201);
    let path = "/acme/hello/1.0.0/hello.txt";
    same(
        put(&format!("{path}?dry_run=1"), dev, "other"),
        put(path, dev, "other"),
    );
    // A path the format does not take (its name rules), at the API.
    let api = |q: &str, by: By, body: &str| {
        let url = format!("{}/api/v1/repos/acme/upload?{q}", s.api);
        raw(&s, Method::POST, &url, by, body.as_bytes().to_vec())
    };
    let dry = api("path=a/../../b.txt&dry_run=1", dev, "hello");
    assert_eq!(dry.1["status"], 400, "{}", dry.1);
    same(dry, api("path=a/../../b.txt", dev, "hello"));
    // A sum it is not.
    let q = "path=x/1.0/x.txt&sha256=00";
    same(
        api(&format!("{q}&dry_run=1"), dev, "hello"),
        api(q, dev, "hello"),
    );
    // At the API, and as a form, what it would publish.
    let (st, v) = api("path=hello/2.0.0/hello.txt&dry_run=yes", dev, "hello");
    assert_eq!((st, &v["would"]), (200, &json!("publish")), "{v}");
    assert_eq!(v["files"][0]["version"], "2.0.0", "{v}");
    let form = reqwest::blocking::multipart::Form::new()
        .text("path", "hello/3.0.0/hello.txt")
        .text("dry_run", "1")
        .part(
            "file",
            reqwest::blocking::multipart::Part::text("hello").file_name("hello.txt"),
        );
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/repos/acme/upload", s.api))
        .basic_auth("dev", Some("dev-password"))
        .multipart(form)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().unwrap();
    assert_eq!(
        (&v["would"], &v["files"][0]["path"]),
        (&json!("publish"), &json!("hello/3.0.0/hello.txt")),
        "{v}"
    );
    // Wanting rights is answered as it is, not inside a 200.
    assert_eq!(
        put("/acme/hello/4.0.0/hello.txt?dry_run=1", By::Anon, "hello").0,
        401
    );
    let eve = By::Pw("eve", "eve-password");
    assert_eq!(
        api("path=hello/4.0.0/hello.txt&dry_run=1", eve, "hello").0,
        403
    );

    // The secret scanner: a held upload would be held, and one its
    // repository rejects would be refused.
    let token = format!("{}{}", ["gl", "pat", "-"].concat(), "x1-_".repeat(5));
    let leaky = format!("settings\ntoken: {token}\n");
    let (st, v) = put("/acme/leak/1.0.0/leak.yml?dry_run=1", dev, &leaky);
    assert_eq!((st, &v["would"]), (200, &json!("hold")), "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .starts_with("held for review"),
        "{v}"
    );
    let held = admin_ok(&s, Method::GET, "/api/v1/repos/acme/held", Value::Null, 200);
    assert_eq!(held.as_array().map(Vec::len), Some(0), "{held}");
    assert_eq!(put("/acme/leak/1.0.0/leak.yml", dev, &leaky).0, 202);
    repo_with(
        &s,
        "strict",
        "files",
        "hosted",
        json!({"scan_verdict": "reject"}),
    );
    user_with(&s, "ann", &[("strict", "write")]);
    let ann = By::Pw("ann", "ann-password");
    let path = "/strict/leak/1.0.0/leak.yml";
    same(
        put(&format!("{path}?dry_run=1"), ann, &leaky),
        put(path, ann, &leaky),
    );

    // A quota that refuses, past it.
    repo_with(
        &s,
        "small",
        "files",
        "hosted",
        json!({"quota_mib": 1, "quota_refuse": true}),
    );
    admin_ok(
        &s,
        Method::POST,
        "/api/v1/repos/small/usage/measure",
        Value::Null,
        200,
    );
    let big = "x".repeat(1_200_000);
    let path = "/small/big/1.0.0/big.bin";
    let dry = put(&format!("{path}?dry_run=1"), By::Admin, &big);
    assert_eq!(dry.1["code"], "quota_exceeded", "{}", dry.1);
    // The format's client is told it in its own words: the same.
    let real = put(path, By::Admin, &big);
    assert_eq!(dry.1["status"], json!(real.0), "{} / {}", dry.1, real.1);
    let said = real.1.to_string();
    assert!(
        said.contains("small holds 0 B of its 1 MiB quota"),
        "{said}"
    );

    // A format's own write is never run dry: refused, not made.
    repo_with(&s, "js", "npm", "hosted", json!({}));
    let doc = json!({"name": "hello", "versions": {}});
    let r = reqwest::blocking::Client::new()
        .put(s.url("/js/hello?dry_run=1"))
        .basic_auth("admin", Some(admin_password(&s).trim()))
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert!(r.text().unwrap().contains("this write would be made"));

    // Nor a registry's: a blob upload asked dry starts no session.
    repo_with(&s, "img", "oci", "hosted", json!({}));
    let (st, v) = raw(
        &s,
        Method::POST,
        &s.url("/v2/img/hello/blobs/uploads/?dry_run=1"),
        By::Admin,
        Vec::new(),
    );
    assert_eq!(st, 400, "{v}");
    assert!(v.to_string().contains("this write would be made"), "{v}");
}

/// A repository's addresses checked: one that reaches it here, one that
/// reaches another server, one nothing answers, an https one without
/// TLS; to its admins alone. Where the egress rules refuse the
/// loopback, that is the address's result.
#[test]
fn repository_addresses_checked() {
    let s = Server::start();
    repo_with(
        &s,
        "acme",
        "files",
        "hosted",
        json!({"visibility": "public"}),
    );
    user_with(&s, "ann", &[("acme", "admin")]);
    user_with(&s, "dev", &[("acme", "write")]);
    let here = s.url("/pub/");
    let nothing = format!("http://127.0.0.1:{}/x/", free_port());
    let other = format!("{}/elsewhere/", s.api);
    let tls = format!("https://127.0.0.1:{}/tls/", s.serve_port);
    let urls = json!([here, other, nothing, tls]);
    let body = json!({"settings": {"urls": urls}});
    admin_ok(&s, Method::PATCH, "/api/v1/repos/acme", body, 200);
    let path = "/api/v1/repos/acme/addresses/check";
    let (st, _, _) = send(
        &s,
        Method::POST,
        path,
        By::Pw("dev", "dev-password"),
        Value::Null,
        None,
    );
    assert_eq!(st, 403);
    let (st, v, _) = send(
        &s,
        Method::POST,
        path,
        By::Pw("ann", "ann-password"),
        Value::Null,
        None,
    );
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (&v["repo"], &v["ok"]),
        (&json!("acme"), &json!(false)),
        "{v}"
    );
    let of = |u: &str| {
        let all = v["addresses"].as_array().unwrap();
        all.iter()
            .find(|a| a["address"] == u)
            .cloned()
            .unwrap_or_else(|| panic!("{u}: {v}"))
    };
    let a = of(&here);
    assert_eq!(
        (&a["reaches"], &a["status"]),
        (&json!(true), &json!(200)),
        "{a}"
    );
    assert_eq!(a["dns"], json!(["127.0.0.1"]), "{a}");
    assert_eq!(a["reason"], "it reaches this repository here", "{a}");
    let a = of(&other);
    assert_eq!(a["reaches"], false, "{a}");
    assert!(
        a["reason"]
            .as_str()
            .unwrap()
            .starts_with("the name points elsewhere"),
        "{a}"
    );
    let a = of(&nothing);
    assert_eq!(a["reaches"], false, "{a}");
    assert!(
        a["reason"].as_str().unwrap().contains("connection refused"),
        "{a}"
    );
    let doc: Value = reqwest::blocking::get(format!("{}/api/v1/openapi.json", s.api))
        .unwrap()
        .json()
        .unwrap();
    let op = &doc["paths"]["/api/v1/repos/{repo}/addresses/check"]["post"];
    let schema = &op["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(validate(&doc, schema, &v, ""), Ok(()));
    let a = of(&tls);
    assert_eq!(a["reaches"], false, "{a}");
    assert!(a["tls"].as_str().unwrap().starts_with("TLS: "), "{a}");
    assert_eq!(a["tls"], a["reason"], "{a}");
    // A token of the check works no more once it has ended; a path of
    // the kind is answered as any other.
    let r = reqwest::blocking::get(s.url("/pub/.pkgpod-check/0123456789abcdef")).unwrap();
    assert_eq!(r.status().as_u16(), 404);
    // One address alone, all well.
    let body = json!({"settings": {"urls": [here]}});
    admin_ok(&s, Method::PATCH, "/api/v1/repos/acme", body, 200);
    let v = admin_ok(&s, Method::POST, path, Value::Null, 200);
    assert_eq!(v["ok"], true, "{v}");
    // None: said so.
    repo_with(&s, "bare", "files", "hosted", json!({}));
    let v = admin_ok(
        &s,
        Method::POST,
        "/api/v1/repos/bare/addresses/check",
        Value::Null,
        200,
    );
    assert_eq!(
        (&v["ok"], &v["addresses"]),
        (&json!(false), &json!([])),
        "{v}"
    );
    assert!(
        v["note"]
            .as_str()
            .unwrap()
            .contains("no addresses of its own"),
        "{v}"
    );

    // Egress rules that refuse the loopback: a result.
    let s = Server::start_without_allow();
    repo_with(
        &s,
        "acme",
        "files",
        "hosted",
        json!({"urls": [s.url("/pub/")]}),
    );
    let v = admin_ok(&s, Method::POST, path, Value::Null, 200);
    let a = &v["addresses"][0];
    assert_eq!(a["reaches"], false, "{v}");
    assert!(
        a["reason"]
            .as_str()
            .unwrap()
            .starts_with("pkgpod's egress rules refuse it"),
        "{v}"
    );
}

/// A deb repository's setup.sh, made of it: its dists and address; a
/// private one's to its readers, refused without a token when run. Run
/// into another root, it writes the source. Not of a files repository.
#[test]
fn setup_sh_served_for_a_deb_repository() {
    let s = Server::start();
    repo_with(
        &s,
        "acme",
        "deb",
        "hosted",
        json!({"sign": false, "visibility": "public"}),
    );
    let body = json!({"name": "stable", "components": "main", "architectures": "amd64"});
    admin_ok(
        &s,
        Method::POST,
        "/api/v1/repos/acme/ops/dist-set?apply=1",
        body,
        200,
    );
    let r = reqwest::blocking::get(s.url("/acme/setup.sh")).unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/x-shellscript"),
        "{:?}",
        r.headers()
    );
    let script = r.text().unwrap();
    assert!(script.starts_with("#!/bin/sh\n"), "{script}");
    assert!(script.contains("offered='stable'\n"), "{script}");
    assert!(
        script.contains(&format!("base='{}'\n", s.url("/acme/"))),
        "{script}"
    );
    // (A deb's upload is run dry as well: what is no package refused.)
    let url = s.url("/acme/upload/?dists=stable&dry_run=1");
    let (st, v) = raw(&s, Method::PUT, &url, By::Admin, b"hello".to_vec());
    assert_eq!(
        (st, &v["would"], &v["status"]),
        (200, &json!("refuse"), &json!(400)),
        "{v}"
    );
    let head = reqwest::blocking::Client::new()
        .head(s.url("/acme/setup.sh"))
        .send()
        .unwrap();
    assert_eq!(head.status().as_u16(), 200);
    // Run into a root of its own, as for an image.
    let root = s.dir.path().join("image");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/os-release"), "VERSION_CODENAME=stable\n").unwrap();
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(&script)
        .env("PKGPOD_ROOT", &root)
        .env_remove("PKGPOD_TOKEN")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sources =
        std::fs::read_to_string(root.join("etc/apt/sources.list.d/acme.sources")).unwrap();
    assert_eq!(
        sources,
        format!(
            "Types: deb\nURIs: {}\nSuites: stable\nComponents: main\nTrusted: yes\n",
            s.url("/acme/")
        )
    );

    // A private one's: to its readers; its script asks for a token.
    repo_with(&s, "priv", "deb", "hosted", json!({"sign": false}));
    let body = json!({"name": "stable", "components": "main", "architectures": "amd64"});
    admin_ok(
        &s,
        Method::POST,
        "/api/v1/repos/priv/ops/dist-set?apply=1",
        body,
        200,
    );
    user_with(&s, "dev", &[("priv", "read")]);
    let (st, _) = raw(&s, Method::GET, &s.url("/priv/setup.sh"), By::Anon, vec![]);
    assert_eq!(st, 401);
    let (st, v) = raw(
        &s,
        Method::GET,
        &s.url("/priv/setup.sh"),
        By::Pw("dev", "dev-password"),
        vec![],
    );
    assert_eq!(st, 200);
    let script = v.as_str().unwrap().to_string();
    assert!(script.contains("private=1\n"), "{script}");
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(&script)
        .env("PKGPOD_ROOT", &root)
        .env_remove("PKGPOD_TOKEN")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("priv is private: set PKGPOD_TOKEN"), "{said}");

    // Not a files repository's.
    repo_with(
        &s,
        "docs",
        "files",
        "hosted",
        json!({"visibility": "public"}),
    );
    let r = reqwest::blocking::get(s.url("/docs/setup.sh")).unwrap();
    assert_eq!(r.status().as_u16(), 404);
}
