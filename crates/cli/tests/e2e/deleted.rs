// SPDX-License-Identifier: AGPL-3.0-only

//! A deleted repository: what it left by its name is not a new one's.

use std::time::Duration;

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// What a deleted repository left kept by its name, a step of its
/// delete having failed (here dropping its badge token), is not that of
/// one made again under the name: dev, granted write on the deleted
/// one, does not see the new one (the grant went with it, as its
/// formats' state did); the group that listed the deleted one does not
/// list the new one; the deleted one's publisher trust rule, badge token
/// and downloads are gone. While what it left cannot be dropped, the
/// name is not made again.
#[test]
fn what_a_deleted_repository_left_by_its_name_is_not_a_new_ones() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_each(
        &s,
        "repo create hello --format files
         repo create all --format files -k group -s members=hello
         grant set hello user:dev write",
    );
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
           VALUES ('files', (SELECT id FROM repos WHERE name = 'hello'), 'hello', x'', 0);",
    );
    let kept = || -> (i64, i64, i64, i64, i64) {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.query_row(
            "SELECT (SELECT count(*) FROM grants),
               (SELECT count(*) FROM trust_rules WHERE repos LIKE '%\"hello\"%'),
               (SELECT count(*) FROM badge_tokens WHERE repo = 'hello'),
               (SELECT count(*) FROM downloads WHERE repo = 'hello'),
               (SELECT count(*) FROM format_state)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap()
    };
    assert_eq!(kept(), (1, 1, 1, 1, 1));
    let url = format!("{}/api/v1/repos/hello", s.api);
    let dev = || send_as(Method::GET, &url, Who::User("dev"), "").status;
    assert_eq!(dev(), 200);

    // Dropping its badge token fails.
    sql(
        &s,
        "CREATE TRIGGER keep_badge BEFORE DELETE ON badge_tokens
         BEGIN SELECT RAISE(ABORT, 'badge token kept'); END;",
    );
    let deleted = s.cli(&["repo", "delete", "hello", "-y"]);
    let show = || s.cli(&["repo", "show", "hello"]);
    assert!(show().is_err(), "hello is deleted");
    assert_eq!(kept(), (0, 0, 1, 0, 0), "all but its badge token dropped");
    let made = s.cli(&["repo", "create", "hello", "--format", "files"]);
    let refused = "hello made again while the deleted one's badge token is there";
    assert!(made.is_err(), "{refused}");
    assert!(show().is_err(), "{made:?}");
    sql(&s, "DROP TRIGGER keep_badge");
    cli_ok(&s, "repo create hello --format files");
    assert_eq!(dev(), 404, "dev's grant was the deleted hello's");
    let gone = "grants, trust rule, badge token, downloads, formats' state";
    assert_eq!(kept(), (0, 0, 0, 0, 0), "{gone}");
    let members = &s.json(&["repo", "show", "all"])["settings"]["members"];
    assert_eq!(members, &json!([]), "all listed the deleted hello");
    let logged = "hello is deleted; what failed of the rest is logged";
    assert!(deleted.is_ok(), "{logged}: {deleted:?}");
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
    add_users(&s, &["dev"]);
    let auth = base64::engine::general_purpose::STANDARD.encode("dev:dev-password");
    let make =
        |repo: &str, format: &str| cli_ok(&s, &format!("repo create {repo} --format {format}"));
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
        cli_ok(&s, &format!("repo delete {repo} -y"));
        make(repo, format);
        c.write_all(body.as_bytes()).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    };
    make("hello", "files");
    make("cpp", "conan");
    cli_ok(&s, "grant set hello user:dev write");
    cli_ok(&s, "grant set cpp user:dev write");
    let dir = "v2/conans/hello/1.0.0/_/_/revisions/0123abcd/files";
    let url = s.url(&format!("/cpp/{dir}/conanfile.py"));
    let conanfile = "from conan import ConanFile\n# hello 1.0.0\n";
    assert_eq!(
        send_as(Method::PUT, &url, Who::User("dev"), conanfile).status,
        201
    );

    let manifest = format!("{dir}/conanmanifest.txt");
    let answers = [
        (
            "hello",
            late_put("hello", "files", "acme/hello.txt", "hello, acme 1.0.0\n"),
        ),
        ("cpp", late_put("cpp", "conan", &manifest, "1\n")),
    ];
    let landed: Vec<&(&str, String)> = answers
        .iter()
        .filter(|(_, out)| !out.starts_with("HTTP/1.1 404 "))
        .collect();
    let what = "writes for the deleted one that landed in the new one";
    assert!(landed.is_empty(), "{what}: {landed:#?}");
    for (repo, out) in answers {
        assert!(out.contains(&format!("{repo} was deleted")), "{out}");
        let v = s.json(&["versions", repo]);
        let n = v.as_array().map(Vec::len);
        assert_eq!(n, Some(1), "{repo}: its first version alone: {v}");
    }
}

/// A repository's console Activity tab, as its admin sees it: its
/// own rows' actions, newest first, and the page.
fn activity_actions(s: &Server, repo: &str) -> (Vec<String>, String) {
    let con = ConsoleUser::login(s, "admin", &admin_password(s));
    let page = con.page(&format!("/r/{repo}/activity"));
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
    let s = Server::start();
    let pw = admin_password(&s);
    cli_ok(&s, "repo create hello --format files");
    upload_text(&s, "hello", "gone.txt", "hello, acme 1.0.0\n");
    s.cli(&["repo", "set", "hello", "description=the deleted one"])
        .unwrap();
    cli_ok(&s, "repo delete hello -y");
    cli_ok(&s, "repo create hello --format files");

    // Other things named hello, and what is done to them.
    add_users(&s, &["hello"]);
    let hello = As::User("hello", "hello-password");
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens",
        hello,
        json!({"name": "ci"}),
    );
    assert_eq!(st, 201, "{v}");
    let wrong = As::User("hello", "not-the-password");
    assert_eq!(
        call(&s, Method::GET, "/api/v1/repos", wrong, Value::Null).0,
        401
    );
    console_login(&s, "hello", "hello-password");
    let hook = format!("http://127.0.0.1:{}/hook-of-hello", dead_port());
    let extra = s.dir.path().join("storage-of-hello");
    cli_each(
        &s,
        &format!(
            "team create hello
             team add hello hello
             webhook create hello {hook} --events label
             trust create hello --github acme/hello-ci --repos hello --audience pkgpod
             storage set hello {}",
            extra.display()
        ),
    );

    // What is done to the new hello.
    upload_text(&s, "hello", "new.txt", "hello, acme 1.0.0\n");
    cli_ok(&s, "grant set hello user:hello read");

    let (actions, page) = activity_actions(&s, "hello");
    let want = ["grant", "upload", "repo create"];
    assert_eq!(actions, want, "hello's Activity: {page}");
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
    let admin = As::User("admin", &pw);
    let (st, log, _) = call(
        &s,
        Method::GET,
        "/api/v1/audit?limit=500",
        admin,
        Value::Null,
    );
    assert_eq!(st, 200, "{log}");
    let kept: Vec<&str> = log["rows"]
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
    // Each row says what it was done to, and of a repository's which
    // one by its name now: the deleted hello's rows none, the new one's
    // hello. As the API's description says it.
    let said: Vec<(&str, &str, &Value)> = log["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["target"] == "hello")
        .map(|a| {
            let t = |k: &str| a[k].as_str().unwrap();
            (t("action"), t("kind"), &a["repo"])
        })
        .collect();
    let (new, old) = (json!("hello"), Value::Null);
    for row in [
        ("upload", "repo", &new),
        ("grant", "repo", &new),
        ("repo create", "repo", &new),
        ("repo delete", "repo", &old),
        ("repo settings", "repo", &old),
        ("upload", "repo", &old),
        ("user create", "user", &old),
        ("team create", "team", &old),
        ("webhook", "webhook", &old),
        ("trust rule", "trust", &old),
        ("storage", "storage", &old),
    ] {
        assert!(said.contains(&row), "{row:?}: {said:?}");
    }
    let doc = get(&format!("{}/api/v1/openapi.json", s.api), None).1;
    let doc: Value = serde_json::from_str(&doc).unwrap();
    let schema = json!({"type": "array", "items": {"$ref": "#/components/schemas/AuditEntry"}});
    assert_eq!(validate(&doc, &schema, &log["rows"], ""), Ok(()));
    let entry = &doc["components"]["schemas"]["AuditEntry"]["properties"];
    let mut keys: Vec<&String> = log["rows"][0].as_object().unwrap().keys().collect();
    keys.sort();
    let mut described: Vec<&String> = entry.as_object().unwrap().keys().collect();
    described.sort();
    assert_eq!(keys, described);
}

/// A mirror deleted and made again under its name at once (in the same
/// second, as like as not) has none of the deleted one's history: its
/// jobs are none, the deleted one's sync and its log are not found (nor
/// kept in the data directory, nor its state directory), its status
/// says it never synced (not
/// the deleted one's failure naming its source), and its Activity lists
/// neither the deleted one's syncs nor its delete (which names the tree
/// it kept on the server).
#[test]
fn a_deleted_repositorys_jobs_status_and_activity_are_not_a_new_ones() {
    let s = Server::start();
    let pw = admin_password(&s);
    let mirror = |source: &str| {
        let src = format!("http://127.0.0.1:{}/{source}/", dead_port());
        cli_ok(
            &s,
            &format!("repo create mir -k mirror -s source={src} -s dists=x"),
        );
    };
    mirror("old-source");
    assert!(s.cli(&["sync", "mir", "--wait"]).is_err());
    let jobs = s.json(&["job", "list", "mir"]);
    assert_eq!(jobs[0]["state"], "failed", "{jobs}");
    let id = jobs[0]["id"].as_i64().unwrap();
    let log = s.dir.path().join(format!("data/jobs/{id}.log"));
    assert!(log.exists(), "{}", log.display());
    let st = s.json(&["status", "mir"]);
    assert_eq!(st["sync"]["state"], "failed", "{st}");
    // What its syncs keep beside its tree goes with it.
    let state = s.dir.path().join("data/storages/main/state/mir");
    assert!(state.is_dir(), "{}", state.display());

    cli_ok(&s, "repo delete mir -y");
    assert!(!state.exists(), "the deleted mir's state is kept");
    mirror("new-source");

    assert_eq!(s.json(&["job", "list", "mir"]), json!([]), "mir's jobs");
    let st = s.json(&["status", "mir"]);
    let sync = (&st["sync"]["state"], &st["sync"]["summary"]);
    assert_eq!(sync, (&Value::Null, &Value::Null), "mir's status: {st}");
    for path in [
        format!("/api/v1/jobs/{id}"),
        format!("/api/v1/jobs/{id}/log"),
    ] {
        let (code, v, _) = call(&s, Method::GET, &path, As::User("admin", &pw), Value::Null);
        assert_eq!(code, 404, "{path}: {v}");
    }
    assert!(!log.exists(), "the deleted mir's job log is kept");
    let (actions, page) = activity_actions(&s, "mir");
    assert_eq!(actions, ["repo create"], "mir's Activity: {page}");
    assert!(!page.contains("old-source"), "{page}");
}

/// A repository deleted and made again under its name gets nothing of
/// the deleted one's kept by its id: no grant (dev, a writer of the
/// deleted one, does not see the new one), no job, no formats' state,
/// no Activity row. Each audit row says what it was done to: those of
/// the user hello are not the repository's, and the deleted one's rows
/// name its id, not the new one's.
#[test]
fn rekey_a_repository_made_again_has_nothing_of_the_deleted_one() {
    let s = Server::start();
    add_users(&s, &["dev", "hello"]);
    let src = format!("http://127.0.0.1:{}/old-source/", dead_port());
    cli_ok(
        &s,
        &format!("repo create hello -k mirror -s source={src} -s dists=x"),
    );
    cli_ok(&s, "grant set hello user:dev write");
    assert!(s.cli(&["sync", "hello", "--wait"]).is_err());
    sql(
        &s,
        "INSERT INTO format_state (format, repo, key, value, created)
           VALUES ('files', (SELECT id FROM repos WHERE name = 'hello'), 'hello', x'', 0);",
    );
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(Duration::from_secs(10)).unwrap();
    let one = |q: &str| -> i64 { c.query_row(q, [], |r| r.get(0)).unwrap() };
    let old = one("SELECT id FROM repos WHERE name = 'hello'");
    let of = |id: i64| {
        one(&format!(
            "SELECT (SELECT count(*) FROM grants WHERE repo = {id})
               + (SELECT count(*) FROM jobs WHERE repo = {id})
               + (SELECT count(*) FROM format_state WHERE repo = {id})"
        ))
    };
    assert_eq!(of(old), 3, "a grant, a job, a formats' state row");
    let url = format!("{}/api/v1/repos/hello", s.api);
    let dev = || send_as(Method::GET, &url, Who::User("dev"), "").status;
    assert_eq!(dev(), 200);

    cli_ok(&s, "repo delete hello -y");
    assert_eq!(of(old), 0, "gone with the deleted hello");
    cli_ok(&s, "repo create hello --format files");
    let new = one("SELECT id FROM repos WHERE name = 'hello'");
    assert_ne!(new, old);
    assert_eq!(of(new), 0, "the new hello's");
    assert_eq!(dev(), 404, "dev's grant was the deleted hello's");
    assert_eq!(s.json(&["job", "list", "hello"]), json!([]), "hello's jobs");
    // The user hello's rows.
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens",
        As::User("hello", "hello-password"),
        json!({"name": "ci"}),
    );
    assert_eq!(st, 201, "{v}");
    let (actions, page) = activity_actions(&s, "hello");
    assert_eq!(actions, ["repo create"], "hello's Activity: {page}");

    let mut st = c
        .prepare("SELECT action, kind, repo FROM audit WHERE target = 'hello' ORDER BY id")
        .unwrap();
    let mut rows: Vec<(String, String, Option<i64>)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    // A sync's start and end rows in either order (it fails at once).
    rows.sort();
    let k = |a: &str, kind: &str, repo: Option<i64>| (a.to_string(), kind.to_string(), repo);
    let mut want = [
        k("user create", "user", None),
        k("repo create", "repo", Some(old)),
        k("grant", "repo", Some(old)),
        k("sync start", "repo", Some(old)),
        k("sync", "repo", Some(old)),
        k("repo delete", "repo", Some(old)),
        k("repo create", "repo", Some(new)),
        k("token create", "user", None),
    ];
    want.sort();
    assert_eq!(rows, want);
}

/// A repository's id is never given again, not even after the server
/// started again: one made after the repository with the largest id was
/// deleted gets a new one, so nothing the deleted one left by its id (a
/// proxy's fetch, an import's staging) is a new one's.
#[test]
fn repo_ids_never_reused_after_a_restart() {
    let mut s = Server::start();
    cli_ok(&s, "repo create hello --format files");
    cli_ok(
        &s,
        "repo create acme --format files -k proxy -s upstream=http://127.0.0.1:1/",
    );
    let id = |s: &Server, name: &str| -> i64 {
        let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
        c.busy_timeout(Duration::from_secs(10)).unwrap();
        c.query_row("SELECT id FROM repos WHERE name = ?1", [name], |r| r.get(0))
            .unwrap()
    };
    let old = id(&s, "acme");
    cli_ok(&s, "repo delete acme -y");
    s.restart();
    cli_ok(
        &s,
        "repo create acme --format files -k proxy -s upstream=http://127.0.0.1:1/",
    );
    let new = id(&s, "acme");
    assert!(new > old, "acme made again: id {new} after {old}");
}
