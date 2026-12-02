// SPDX-License-Identifier: AGPL-3.0-only

//! A deleted repository: what it left by its name is not a new one's.

use std::time::Duration;

use serde_json::{Value, json};

use crate::common::*;

/// What a deleted repository left kept by its name, a step of its
/// delete having failed (here dropping its grants), is not that of one
/// made again under the name: dev, granted write on the deleted one,
/// does not see the new one; the group that listed the deleted one does
/// not list the new one; the deleted one's publisher trust rule, badge
/// token, downloads and formats' state are gone. While what it left
/// cannot be dropped, the name is not made again.
#[test]
fn what_a_deleted_repository_left_by_its_name_is_not_a_new_ones() {
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    s.cli(&["repo", "create", "hello", "-f", "files"]).unwrap();
    s.cli(&[
        "repo",
        "create",
        "all",
        "-f",
        "files",
        "-k",
        "group",
        "-s",
        "members=hello",
    ])
    .unwrap();
    s.cli(&["grant", "set", "hello", "user:dev", "write"])
        .unwrap();
    // The rest of what is kept by its name, as the server keeps it.
    sql(
        &s,
        "INSERT INTO trust_rules (name, issuer, audience, claims, user, repos, write,
           minutes, created)
           VALUES ('rel', 'http://127.0.0.1:1', 'pkgpod', '{\"repository\":\"acme/hello\"}',
             NULL, '[\"hello\"]', 1, 30, 0);
         INSERT INTO badge_tokens (repo, token, created) VALUES ('hello', 'acme', 0);
         INSERT INTO downloads (repo, day, name, version, n)
           VALUES ('hello', 1, 'hello', '1.0.0', 3);
         INSERT INTO format_state (format, repo, key, value, created)
           VALUES ('files', 'hello', 'hello', x'', 0);",
    );
    let kept = || -> (i64, i64, i64, i64, i64) {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.query_row(
            "SELECT (SELECT count(*) FROM grants WHERE repo = 'hello'),
               (SELECT count(*) FROM trust_rules WHERE repos LIKE '%\"hello\"%'),
               (SELECT count(*) FROM badge_tokens WHERE repo = 'hello'),
               (SELECT count(*) FROM downloads WHERE repo = 'hello'),
               (SELECT count(*) FROM format_state WHERE repo = 'hello')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap()
    };
    assert_eq!(kept(), (1, 1, 1, 1, 1));
    let dev = |path: &str| {
        reqwest::blocking::Client::new()
            .get(format!("{}{path}", s.api))
            .basic_auth("dev", Some("dev-password"))
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(dev("/api/v1/repos/hello"), 200);

    // Dropping its grants fails.
    sql(
        &s,
        "CREATE TRIGGER keep_grants BEFORE DELETE ON grants
         BEGIN SELECT RAISE(ABORT, 'grants kept'); END;",
    );
    let deleted = s.cli(&["repo", "delete", "hello", "-y"]);
    assert!(
        s.cli(&["repo", "show", "hello"]).is_err(),
        "hello is deleted"
    );
    let made = s.cli(&["repo", "create", "hello", "-f", "files"]);
    assert!(
        made.is_err(),
        "hello made again while the deleted one's grants are there"
    );
    assert!(s.cli(&["repo", "show", "hello"]).is_err(), "{made:?}");
    sql(&s, "DROP TRIGGER keep_grants");
    s.cli(&["repo", "create", "hello", "-f", "files"]).unwrap();
    assert_eq!(
        dev("/api/v1/repos/hello"),
        404,
        "dev's grant was the deleted hello's"
    );
    assert_eq!(
        kept(),
        (0, 0, 0, 0, 0),
        "grants, trust rule, badge token, downloads, formats' state"
    );
    assert_eq!(
        s.json(&["repo", "show", "all"])["settings"]["members"],
        json!([]),
        "all listed the deleted hello"
    );
    assert!(
        deleted.is_ok(),
        "hello is deleted; what failed of the rest is logged: {deleted:?}"
    );
}

/// A write is of the repository its request found: one whose body comes
/// after that repository was deleted and another made under its name is
/// refused, as a write to a repository not there, and the new one gets
/// nothing of it (dev could write the deleted one, not the new one).
/// Through the tree (a file's PUT) and a format's own protocol (Conan's
/// manifest, which makes a revision of the files put before it).
#[test]
fn a_write_to_a_deleted_repository_lands_in_no_new_one() {
    use std::io::{Read, Write};

    use base64::Engine as _;
    let s = Server::start();
    s.cli_in(&["user", "add", "dev", "--password-stdin"], "dev-password")
        .unwrap();
    let auth = base64::engine::general_purpose::STANDARD.encode("dev:dev-password");
    let make = |repo: &str, format: &str| {
        s.cli(&["repo", "create", repo, "-f", format]).unwrap();
    };
    // A PUT of `path` in `repo` whose body is sent once the server has
    // found the repository and asks for the body (100 Continue): by
    // then the repository is deleted and made again. Its answer.
    let late_put = |repo: &str, format: &str, path: &str, body: &str| {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", s.serve_port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        c.write_all(
            format!(
                "PUT /{repo}/{path} HTTP/1.1\r\nHost: t\r\nAuthorization: Basic {auth}\r\n\
                 Content-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = c.read(&mut b).unwrap();
            assert_eq!(n, 1, "closed after {:?}", String::from_utf8_lossy(&head));
            head.push(b[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        assert!(head.starts_with("HTTP/1.1 100 "), "{repo}: {head}");
        s.cli(&["repo", "delete", repo, "-y"]).unwrap();
        make(repo, format);
        c.write_all(body.as_bytes()).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    };
    make("hello", "files");
    make("cpp", "conan");
    for repo in ["hello", "cpp"] {
        s.cli(&["grant", "set", repo, "user:dev", "write"]).unwrap();
    }
    let dir = "v2/conans/hello/1.0.0/_/_/revisions/0123abcd/files";
    let r = reqwest::blocking::Client::new()
        .put(s.url(&format!("/cpp/{dir}/conanfile.py")))
        .basic_auth("dev", Some("dev-password"))
        .body("from conan import ConanFile\n# hello 1.0.0\n")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);

    let answers = [
        (
            "hello",
            late_put("hello", "files", "acme/hello.txt", "hello, acme 1.0.0\n"),
        ),
        (
            "cpp",
            late_put("cpp", "conan", &format!("{dir}/conanmanifest.txt"), "1\n"),
        ),
    ];
    let landed: Vec<&(&str, String)> = answers
        .iter()
        .filter(|(_, out)| !out.starts_with("HTTP/1.1 404 "))
        .collect();
    assert!(
        landed.is_empty(),
        "writes for the deleted one that landed in the new one: {landed:#?}"
    );
    for (repo, out) in answers {
        assert!(out.contains(&format!("{repo} was deleted")), "{out}");
        let v = s.json(&["versions", repo]);
        assert_eq!(
            v.as_array().map(Vec::len),
            Some(1),
            "{repo}: its first version alone: {v}"
        );
    }
}

/// A repository's console Activity tab, as its admin sees it: its
/// own rows' actions, newest first, and the page.
fn activity_actions(s: &Server, repo: &str) -> (Vec<String>, String) {
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let (c, sid, _) = console_login(s, "admin", pw.trim());
    let r = c
        .get(format!("{}/r/{repo}/activity", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{repo}");
    let page = r.text().unwrap();
    // <tr><td class="nowrap">when</td><td>who</td><td class="nowrap">what</td>
    let actions = page
        .split("<tr><td class=\"nowrap\">")
        .skip(1)
        .map(|row| {
            let what = row
                .split("<td class=\"nowrap\">")
                .nth(1)
                .unwrap_or_default();
            what.split("</td>").next().unwrap_or_default().to_string()
        })
        .collect();
    (actions, page)
}

/// A repository's Activity lists what was done to it, not what the
/// audit log keeps by the same name for anything else: a repository of
/// the name deleted before it was made (an upload, its settings, its
/// delete), nor a user, a team, a webhook (its address), a trust rule
/// (its claims) or a storage (its path) of the name. The server's audit
/// log keeps them all.
#[test]
fn a_deleted_repository_or_other_object_of_its_name_is_not_in_its_activity() {
    use reqwest::Method;
    let s = Server::start();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = As::User("admin", pw.trim());
    let upload = |name: &str| {
        let f = s.dir.path().join(name);
        std::fs::write(&f, "hello, acme 1.0.0\n").unwrap();
        s.cli(&[
            "upload",
            "hello",
            f.to_str().unwrap(),
            "-s",
            &format!("path={name}"),
        ])
        .unwrap();
    };
    s.cli(&["repo", "create", "hello", "-f", "files"]).unwrap();
    upload("gone.txt");
    s.cli(&["repo", "set", "hello", "description=the deleted one"])
        .unwrap();
    s.cli(&["repo", "delete", "hello", "-y"]).unwrap();
    s.cli(&["repo", "create", "hello", "-f", "files"]).unwrap();

    // Other things named hello, and what is done to them.
    s.cli_in(
        &["user", "add", "hello", "--password-stdin"],
        "hello-password",
    )
    .unwrap();
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens",
        As::User("hello", "hello-password"),
        json!({"name": "ci"}),
    );
    assert_eq!(st, 201, "{v}");
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos",
        As::User("hello", "not-the-password"),
        Value::Null,
    );
    assert_eq!(st, 401);
    console_login(&s, "hello", "hello-password");
    s.cli(&["team", "add", "hello"]).unwrap();
    s.cli(&["team", "join", "hello", "hello"]).unwrap();
    let hook = format!("http://127.0.0.1:{}/hook-of-hello", dead_port());
    s.cli(&["webhook", "add", "hello", &hook, "--events", "label"])
        .unwrap();
    s.cli(&[
        "trust",
        "add",
        "hello",
        "--github",
        "acme/hello-ci",
        "--repos",
        "hello",
    ])
    .unwrap();
    let extra = s.dir.path().join("storage-of-hello");
    s.cli(&["storage", "set", "hello", extra.to_str().unwrap()])
        .unwrap();

    // What is done to the new hello.
    upload("new.txt");
    s.cli(&["grant", "set", "hello", "user:hello", "read"])
        .unwrap();

    let (actions, page) = activity_actions(&s, "hello");
    assert_eq!(
        actions,
        ["grant", "upload", "repo create"],
        "hello's Activity: {page}"
    );
    for old in [
        "gone.txt",
        "the deleted one",
        "hook-of-hello",
        "acme/hello-ci",
        "storage-of-hello",
    ] {
        assert!(!page.contains(old), "{old}: {page}");
    }
    // The audit log keeps all that was done by the name.
    let (st, log, _) = call(&s, Method::GET, "/api/v1/audit", admin, Value::Null);
    assert_eq!(st, 200, "{log}");
    let kept: Vec<&str> = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["target"] == "hello")
        .map(|a| a["action"].as_str().unwrap())
        .collect();
    for a in [
        "repo delete",
        "repo settings",
        "user create",
        "token create",
        "login failed",
        "login",
        "team create",
        "team member",
        "webhook",
        "trust rule",
        "storage",
    ] {
        assert!(kept.contains(&a), "{a}: {kept:?}");
    }
}

/// A mirror deleted and made again under its name at once (in the same
/// second, as like as not) has none of the deleted one's history: its
/// jobs are none, the deleted one's sync and its log are not found (nor
/// kept in the data directory), its status says it never synced (not
/// the deleted one's failure naming its source), and its Activity lists
/// neither the deleted one's syncs nor its delete (which names the tree
/// it kept on the server).
#[test]
fn a_deleted_repositorys_jobs_status_and_activity_are_not_a_new_ones() {
    use reqwest::Method;
    let s = Server::start();
    let pw = std::fs::read_to_string(s.dir.path().join("data/admin-password")).unwrap();
    let admin = As::User("admin", pw.trim());
    let mirror = |source: &str| {
        s.cli(&[
            "repo",
            "create",
            "mir",
            "-k",
            "mirror",
            "-s",
            &format!("source=http://127.0.0.1:{}/{source}/", dead_port()),
            "-s",
            "dists=x",
        ])
        .unwrap();
    };
    mirror("old-source");
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    let jobs = s.json(&["jobs", "mir"]);
    assert_eq!(jobs[0]["state"], "failed", "{jobs}");
    let id = jobs[0]["id"].as_i64().unwrap();
    let log = s.dir.path().join(format!("data/jobs/{id}.log"));
    assert!(log.exists(), "{}", log.display());
    let st = s.json(&["status", "mir"]);
    assert_eq!(st["sync"]["state"], "failed", "{st}");

    s.cli(&["repo", "delete", "mir", "-y"]).unwrap();
    mirror("new-source");

    assert_eq!(s.json(&["jobs", "mir"]), json!([]), "mir's jobs");
    let st = s.json(&["status", "mir"]);
    assert_eq!(
        (&st["sync"]["state"], &st["sync"]["summary"]),
        (&Value::Null, &Value::Null),
        "mir's status: {st}"
    );
    for path in [
        format!("/api/v1/jobs/{id}"),
        format!("/api/v1/jobs/{id}/log"),
    ] {
        let (code, v, _) = call(&s, Method::GET, &path, admin, Value::Null);
        assert_eq!(code, 404, "{path}: {v}");
    }
    assert!(!log.exists(), "the deleted mir's job log is kept");
    let (actions, page) = activity_actions(&s, "mir");
    assert_eq!(actions, ["repo create"], "mir's Activity: {page}");
    assert!(!page.contains("old-source"), "{page}");
}
