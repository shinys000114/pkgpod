// SPDX-License-Identifier: AGPL-3.0-only

//! Share links (lane x of P9c): one file of a repository, downloaded
//! without logging in by whoever has the link, until it expires and at
//! most so many times; what the repository withholds withheld there
//! too.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// A GET of `url` with no login: its answer.
fn fetch(url: &str) -> Reply {
    send_as(Method::GET, url, Who::Anon, "")
}

/// `POST /api/v1/repos/{repo}/share` with `body` by `who`: its status
/// and answer.
fn create(s: &Server, who: Who, repo: &str, body: Value) -> (u16, Value) {
    let url = format!("{}/api/v1/repos/{repo}/share", s.api);
    let r = reqwest::blocking::Client::new().post(url).json(&body);
    let r = match who {
        Who::User(u) => r.basic_auth(u, Some(format!("{u}-password"))),
        Who::Bearer(t) => r.bearer_auth(t),
        _ => r,
    };
    let r = r.send().unwrap();
    let st = r.status().as_u16();
    (st, r.json().unwrap_or(Value::Null))
}

/// A link to a file of the current version or of an older one, used up
/// after its uses (a HEAD, a part asked for, a 304 take none), listed
/// without its secret, revoked; each made and revoked audited. Its
/// writers make them, its readers may not; what it shares must be a
/// file there.
#[test]
fn share_a_file_until_its_uses_are_gone() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create docs --format files");
    cli_ok(&s, "grant set docs user:dev read");
    s.cli_upload_text("a.txt", "hello one\n", "docs -s path=conf/a.txt");
    s.cli_upload_text(
        "a.txt",
        "hello two\n",
        "docs -s path=conf/a.txt -s replace=true",
    );
    let private = s.url("/docs/conf/a.txt");
    assert_eq!(fetch(&private).status, 401);

    let out = s
        .cli(&[
            "share",
            "create",
            "docs",
            "conf/a.txt",
            "--uses",
            "2",
            "--note",
            "for acme",
        ])
        .unwrap();
    let url = out.trim().to_string();
    let token = url.rsplit('/').next().unwrap().to_string();
    assert_eq!(url, format!("{}/share/{token}", s.api));
    // Only its hash is kept.
    let db = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    let kept: Vec<u8> = db
        .query_row("SELECT hash FROM share_links", [], |r| r.get(0))
        .unwrap();
    let kept: String = kept.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(kept, pkgpod_deb::hash::hash_bytes(token.as_bytes()).sha256);
    let head = reqwest::blocking::Client::new().head(&url).send().unwrap();
    assert_eq!(head.status().as_u16(), 200);
    let r = fetch(&url);
    assert_eq!((r.status, r.body.as_str()), (200, "hello two\n"));
    assert_eq!(r.h("cache-control").as_deref(), Some("private, no-store"));
    assert_eq!(
        r.h("content-disposition").as_deref(),
        Some("attachment; filename=\"a.txt\"")
    );
    assert_eq!(
        r.h("content-type").as_deref(),
        Some("application/octet-stream")
    );
    // Not changed since: no use taken.
    let r = reqwest::blocking::Client::new()
        .get(&url)
        .header("if-none-match", r.h("etag").unwrap())
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 304);
    // A part asked for: the whole file, a use.
    let r = reqwest::blocking::Client::new()
        .get(&url)
        .header("range", "bytes=0-3")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().unwrap(), "hello two\n");
    let r = fetch(&url);
    assert_eq!(r.status, 404, "used up: {}", r.body);
    let listed = s.json(&["share", "list", "docs"]);
    let l = &listed[0];
    assert_eq!(
        (
            &l["path"],
            &l["uses"],
            &l["max_uses"],
            &l["works"],
            &l["note"],
            &l["actor"]
        ),
        (
            &json!("conf/a.txt"),
            &json!(2),
            &json!(2),
            &json!(false),
            &json!("for acme"),
            &json!("admin")
        ),
        "{listed}"
    );
    assert!(l.get("token").is_none() && l.get("url").is_none(), "{l}");

    // A version's file, by a writer's token; a reader may not.
    let w = cli_token(&s, "w --repos docs --write");
    let (st, v) = create(
        &s,
        Who::Bearer(&w),
        "docs",
        json!({"path": "@2/conf/a.txt"}),
    );
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["actor"], "admin", "the token's user");
    assert_eq!(
        v["expires"].as_i64().unwrap() - v["created"].as_i64().unwrap(),
        7 * 86_400
    );
    let one = v["url"].as_str().unwrap().to_string();
    for _ in 0..3 {
        let r = fetch(&one);
        assert_eq!((r.status, r.body.as_str()), (200, "hello one\n"));
    }
    let (st, v) = create(&s, Who::User("dev"), "docs", json!({"path": "conf/a.txt"}));
    assert_eq!(st, 403, "{v}");
    for (body, st) in [
        (json!({"path": "conf/a.txt", "expires_in": 60}), 400),
        (
            json!({"path": "conf/a.txt", "expires_in": 31 * 86_400}),
            400,
        ),
        (json!({"path": "conf/a.txt", "max_uses": 0}), 400),
        (json!({"path": "conf/"}), 400),
        (json!({"path": "conf/b.txt"}), 404),
        (json!({"path": "@9/conf/a.txt"}), 404),
        (json!({"path": "conf/a.txt", "token": "hello"}), 422),
    ] {
        let (got, v) = create(&s, Who::Bearer(&w), "docs", body.clone());
        assert_eq!(got, st, "{body}: {v}");
    }
    let e = cli_fails(&s, "share create docs conf/a.txt --expires 31d");
    assert!(e.contains("from an hour (3600) to 30 days"), "{e}");
    cli_ok(
        &s,
        "repo create np --format npm -k proxy -s upstream=http://127.0.0.1:9/",
    );
    let e = cli_fails(&s, "share create np hello/-/hello-1.0.0.tgz");
    assert!(
        e.contains("a link shares a file of a hosted repository"),
        "{e}"
    );

    // Expired: 404, though uses are left.
    sql(
        &s,
        "UPDATE share_links SET expires = 1 WHERE path = '@2/conf/a.txt'",
    );
    assert_eq!(fetch(&one).status, 404);
    // Revoked: 404; by its id, in its repository only.
    let (_, v) = create(&s, Who::Bearer(&w), "docs", json!({"path": "conf/a.txt"}));
    let (id, third) = (
        v["id"].as_i64().unwrap(),
        v["url"].as_str().unwrap().to_string(),
    );
    assert_eq!(fetch(&third).status, 200);
    cli_ok(&s, "repo create other --format files");
    let e = cli_fails(&s, &format!("share delete other {id} -y"));
    assert!(e.contains(&format!("no share link {id} in other")), "{e}");
    let out = cli_ok(&s, &format!("share delete docs {id} -y"));
    assert!(
        out.contains(&format!("share link {id} of docs deleted")),
        "{out}"
    );
    assert_eq!(fetch(&third).status, 404);
    assert_eq!(
        s.json(&["share", "list", "docs"]).as_array().unwrap().len(),
        2
    );
    let out = cli_ok(&s, "share list docs");
    assert!(
        out.contains("conf/a.txt") && out.contains("(no more)"),
        "{out}"
    );
    // A secret of no link, one not made by pkgpod.
    assert_eq!(fetch(&format!("{}/share/hello", s.api)).status, 404);
    let made_up = format!("{}/share/pkgpod_{}", s.api, "0".repeat(36));
    assert_eq!(fetch(&made_up).status, 404);

    let target = format!("docs/share/{id}");
    assert_eq!(audited_rows(&s, &target, "share revoke"), ["conf/a.txt"]);
    let made = audited_rows(&s, "docs/share/1", "share");
    assert_eq!(made.len(), 1);
    assert!(
        made[0].starts_with("conf/a.txt until ") && made[0].ends_with(", 2 use(s)"),
        "{made:?}"
    );
    // The server's log names their repository.
    let tok = cli_token(&s, "audit --admin");
    let rows: Value = reqwest::blocking::Client::new()
        .get(format!("{}/api/v1/audit?limit=500", s.api))
        .bearer_auth(&tok)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let shared: Vec<&Value> = rows["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["kind"] == "share")
        .collect();
    assert_eq!(shared.len(), 4, "{rows}");
    assert!(shared.iter().all(|a| a["repo"] == "docs"), "{rows}");
    // The console's Activity names the repository, and says what was
    // done in words.
    let act = Console::admin(&s, "boss").text("/activity?repo=docs");
    for want in [
        "made a share link to a file of <a href=\"/r/docs\">docs</a>",
        "revoked a share link of <a href=\"/r/docs\">docs</a>",
    ] {
        assert!(act.contains(want), "{want}: {act}");
    }
}

/// `pkgpod share create|list|revoke`: repositories named list and
/// revoke are shared, listed and revoked as any other.
#[test]
fn share_repositories_named_list_and_revoke() {
    let s = Server::start();
    for name in ["list", "revoke"] {
        cli_ok(&s, &format!("repo create {name} --format files"));
        s.cli_upload_text("a.txt", "hello\n", &format!("{name} -s path=a.txt"));
        let url = s
            .cli(&["share", "create", name, "a.txt"])
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(fetch(&url).body, "hello\n");
        let listed = s.json(&["share", "list", name]);
        assert_eq!(listed[0]["path"], "a.txt", "{listed}");
        let id = listed[0]["id"].to_string();
        cli_ok(&s, &format!("share delete {name} {id} -y"));
        assert_eq!(fetch(&url).status, 404);
    }
    let (_, e) = s.unparsed("share list");
    assert!(e.contains("REPO") || e.contains("<REPO>"), "{e}");
}

/// A link works no longer than the token that made it; a token a trust
/// rule gave (a CI job's) makes none, as it makes no token.
#[test]
fn share_links_last_no_longer_than_their_token() {
    let s = Server::start();
    add_users(&s, &["dev", "ci"]);
    cli_ok(&s, "repo create docs --format files");
    cli_ok(&s, "grant set docs user:dev write");
    cli_ok(&s, "grant set docs user:ci write");
    s.cli_upload_text("a.txt", "hello\n", "docs -s path=a.txt");
    let body = json!({"name": "brief", "repos": ["docs"], "role": "write", "expires_days": 1});
    let dev = As::User("dev", "dev-password");
    let (st, t, _) = call(&s, Method::POST, "/api/v1/tokens", dev, body);
    assert_eq!(st, 201, "{t}");
    let (until, tok) = (&t["info"]["expires"], t["token"].as_str().unwrap());
    let (st, v) = create(&s, Who::Bearer(tok), "docs", json!({"path": "a.txt"}));
    assert_eq!(st, 201, "{v}");
    assert_eq!(&v["expires"], until, "{v}");
    let (st, v) = create(&s, Who::User("dev"), "docs", json!({"path": "a.txt"}));
    assert_eq!(st, 201, "{v}");
    assert!(v["expires"].as_i64() > until.as_i64(), "{v}");

    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    cli_ok(
        &s,
        &format!(
            "trust create ci --issuer {issuer} --claim repository=org/app --audience pkgpod \
             --user ci --repos docs"
        ),
    );
    let claims = json!({"aud": "pkgpod", "repository": "org/app", "jti": "one"});
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({ "token": iss.token(claims) }))
        .send()
        .unwrap();
    let v: Value = r.json().unwrap();
    let ci = v["token"].as_str().unwrap_or_else(|| panic!("{v}"));
    let (st, v) = create(&s, Who::Bearer(ci), "docs", json!({"path": "a.txt"}));
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"].as_str().unwrap().contains("makes no share link"),
        "{v}"
    );
}

/// What the repository withholds a link withholds too, no use taken: a
/// redacted file (410), a quarantined version's (403), each with why.
#[test]
fn share_links_keep_redactions_and_states() {
    let s = Server::start();
    cli_ok(&s, "repo create docs --format files");
    s.cli_upload_text("a.txt", "hello key\n", "docs -s path=conf/a.txt");
    let url = s
        .cli(&["share", "create", "docs", "conf/a.txt", "--uses", "1"])
        .unwrap()
        .trim()
        .to_string();
    s.cli(&[
        "redaction",
        "create",
        "docs",
        "conf/a.txt",
        "--reason",
        "holds a key",
    ])
    .unwrap();
    let r = fetch(&url);
    assert_eq!(r.status, 410, "{}", r.body);
    assert_eq!(
        r.h("x-pkgpod-why").as_deref(),
        Some("redacted: holds a key")
    );
    assert_eq!(r.h("cache-control").as_deref(), Some("no-store"));
    cli_ok(&s, "redaction delete docs conf/a.txt -y");
    assert_eq!(fetch(&url).status, 200, "its one use left");
    assert_eq!(fetch(&url).status, 404);

    // A quarantined package version's file.
    cli_ok(&s, "repo create js --format npm");
    let w = cli_token(&s, "w --repos js --write");
    let tgz = b"hello 1.0.0".to_vec();
    let doc = json!({
        "name": "hello",
        "versions": {"1.0.0": {"name": "hello", "version": "1.0.0"}},
        "dist-tags": {"latest": "1.0.0"},
        "_attachments": {"hello-1.0.0.tgz": {"data": b64(&tgz), "length": tgz.len()}},
    });
    let r = reqwest::blocking::Client::new()
        .put(s.url("/js/hello"))
        .bearer_auth(&w)
        .json(&doc)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let (st, v) = create(
        &s,
        Who::Bearer(&w),
        "js",
        json!({"path": "hello/_versions/1.0.0"}),
    );
    assert_eq!(st, 201, "{v}");
    let url = v["url"].as_str().unwrap().to_string();
    s.cli(&[
        "state",
        "set",
        "js",
        "hello@1.0.0",
        "quarantined",
        "--reason",
        "a bad build",
    ])
    .unwrap();
    let r = fetch(&url);
    assert_eq!(r.status, 403, "{}", r.body);
    let why = "hello 1.0.0 is quarantined: a bad build";
    assert_eq!(r.h("x-pkgpod-why").as_deref(), Some(why));
    cli_ok(&s, "state set js hello@1.0.0 available");
    let r = fetch(&url);
    assert_eq!((r.status, r.body.as_str()), (200, "hello 1.0.0"));
    // Named as npm names the tarball, not "1.0.0".
    let named = Some("attachment; filename=\"hello-1.0.0.tgz\"");
    assert_eq!(r.h("content-disposition").as_deref(), named);
    assert_eq!(s.json(&["share", "list", "js"])[0]["uses"], 1);
    // By the path npm downloads it at, kept as the tree's.
    let (st, v) = create(
        &s,
        Who::Bearer(&w),
        "js",
        json!({"path": "hello/-/hello-1.0.0.tgz"}),
    );
    assert_eq!(
        (st, &v["path"]),
        (201, &json!("hello/_versions/1.0.0")),
        "{v}"
    );
    let r = fetch(v["url"].as_str().unwrap());
    assert_eq!((r.status, r.body.as_str()), (200, "hello 1.0.0"));
    assert_eq!(r.h("content-disposition").as_deref(), named);
    let (st, v) = create(
        &s,
        Who::Bearer(&w),
        "js",
        json!({"path": "hello/-/hello-9.9.9.tgz"}),
    );
    assert_eq!(st, 404, "{v}");
    // Gone with its repository.
    cli_ok(&s, "repo delete js -y");
    assert_eq!(fetch(&url).status, 404);
}

// Lane w (P9f): a link on the repository's own address.

/// A GET of `path` at the serving listener, sent for `host`.
fn on_host(s: &Server, host: &str, path: &str) -> Reply {
    let r = reqwest::blocking::Client::new()
        .get(s.url(path))
        .header("host", host)
        .send()
        .unwrap();
    let (status, headers) = (r.status().as_u16(), r.headers().clone());
    let body = r.text().unwrap_or_default();
    Reply {
        status,
        headers,
        body,
    }
}

/// A link to a file of a repository with an address of its own is on
/// that address's host, at /.well-known/pkgpod/share/<token> of the
/// serving listener: answered there for that host alone, and by the
/// management listener still. A files repository served at the host's
/// root keeps its own share/ directory. One without an address is the
/// console's, as before.
#[test]
fn share_link_on_the_repositorys_own_address() {
    let s = Server::start();
    cli_ok(
        &s,
        "repo create docs --format files -s urls=http://files.acme.test/ -s visibility=public",
    );
    s.cli_upload_text("a.txt", "hello\n", "docs -s path=conf/a.txt");
    s.cli_upload_text("b.txt", "acme\n", "docs -s path=share/b.txt");
    let url = s
        .cli(&["share", "create", "docs", "conf/a.txt", "--uses", "2"])
        .unwrap()
        .trim()
        .to_string();
    let token = url.rsplit('/').next().unwrap().to_string();
    let at = format!("/.well-known/pkgpod/share/{token}");
    assert_eq!(url, format!("http://files.acme.test{at}"));
    let r = on_host(&s, "files.acme.test", &at);
    assert_eq!((r.status, r.body.as_str()), (200, "hello\n"));
    assert_eq!(r.h("cache-control").as_deref(), Some("private, no-store"));
    assert_eq!(
        r.h("content-disposition").as_deref(),
        Some("attachment; filename=\"a.txt\"")
    );
    // Another host's, or a token of none: as if there were no link.
    assert_eq!(on_host(&s, "other.acme.test", &at).status, 404);
    let wrong = format!("/.well-known/pkgpod/share/{}", "x".repeat(token.len()));
    assert_eq!(on_host(&s, "files.acme.test", &wrong).status, 404);
    // The repository's own share/ directory, at the host's root.
    let r = on_host(&s, "files.acme.test", "/share/b.txt");
    assert_eq!((r.status, r.body.as_str()), (200, "acme\n"));
    // The management listener answers it too: its second use.
    let r = fetch(&format!("{}/share/{token}", s.api));
    assert_eq!((r.status, r.body.as_str()), (200, "hello\n"));
    assert_eq!(on_host(&s, "files.acme.test", &at).status, 404, "used up");
    assert_eq!(s.json(&["share", "list", "docs"])[0]["uses"], 2);

    // A repository without an address: the link is the console's.
    cli_ok(&s, "repo create plain --format files");
    s.cli_upload_text("a.txt", "hello\n", "plain -s path=a.txt");
    let url = s.cli(&["share", "create", "plain", "a.txt"]).unwrap();
    assert!(
        url.trim().starts_with(&format!("{}/share/", s.api)),
        "{url}"
    );
}
