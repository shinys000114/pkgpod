// SPDX-License-Identifier: AGPL-3.0-only

//! Repository tokens (lane x of P9c): a token of no user that reads one
//! repository and nothing else.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// A repository token reads its repository (a private one), and no
/// other: not an internal one, not a group its repository is in; it
/// uploads nothing, manages no token, administers nothing. Its
/// repository's admins make, list and revoke them, each audited; a
/// writer may not; a group has none. Deleting the repository revokes
/// them.
#[test]
fn a_repo_token_reads_its_repository_alone() {
    let s = Server::start();
    add_users(&s, &["dev"]);
    cli_ok(&s, "repo create docs --format files");
    cli_ok(
        &s,
        "repo create inner --format files -s visibility=internal",
    );
    cli_ok(
        &s,
        "repo create all --format files -k group -s members=docs",
    );
    for r in ["docs", "inner"] {
        upload_text(&s, r, "a.txt", "hello");
    }
    let out = s
        .cli(&[
            "repo",
            "token",
            "create",
            "docs",
            "build-farm",
            "--expires",
            "30d",
        ])
        .unwrap();
    let t = out.trim().to_string();
    assert!(t.starts_with("pkgpod_"), "{out}");
    let token = |path: &str| send_as(Method::GET, &s.url(path), Who::Basic(&t), "");
    let r = token("/docs/a.txt");
    assert_eq!((r.status, r.body.as_str()), (200, "hello"));
    let r = send_as(Method::GET, &s.url("/docs/a.txt"), Who::Bearer(&t), "");
    assert_eq!(r.status, 200);
    assert_eq!(token("/inner/a.txt").status, 404);
    assert_eq!(token("/all/a.txt").status, 404);
    // Writes nothing; manages nothing.
    let r = send_as(Method::PUT, &s.url("/docs/b.txt"), Who::Basic(&t), "hello");
    assert_eq!(r.status, 403, "{}", r.body);
    let api = |m: Method, path: &str, body: &str| {
        send_as(m, &format!("{}{path}", s.api), Who::Bearer(&t), body)
    };
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/tokens", s.api))
        .bearer_auth(&t)
        .json(&json!({"name": "more"}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let body = r.text().unwrap();
    assert!(
        body.contains("build-farm (repo token) reads its repository"),
        "{body}"
    );
    assert_eq!(
        api(Method::GET, "/api/v1/repos/docs/tokens", "").status,
        403
    );
    assert_eq!(api(Method::GET, "/api/v1/repos/docs", "").status, 200);
    assert_eq!(api(Method::GET, "/api/v1/repos/inner", "").status, 404);

    // Its list: no secret, last used.
    let listed = s.json(&["repo", "token", "list", "docs"]);
    let l = &listed[0];
    assert_eq!(
        (&l["name"], &l["repo"]),
        (&json!("build-farm"), &json!("docs")),
        "{listed}"
    );
    assert!(l["used"].is_i64() && l["expires"].is_i64(), "{l}");
    assert!(l.get("token").is_none(), "{l}");
    let out = cli_ok(&s, "repo token list docs");
    assert!(out.contains("build-farm"), "{out}");
    // Of the user tokens' list and delete it is not one.
    let all = s.json(&["token", "list", "--all"]);
    assert!(
        all.as_array()
            .unwrap()
            .iter()
            .all(|x| x["name"] != "build-farm"),
        "{all}"
    );
    let id = l["id"].as_i64().unwrap();
    let e = cli_fails(&s, &format!("token delete {id} -y"));
    assert!(e.contains(&format!("no token {id}")), "{e}");

    // Its repository's admins only; a name once; no group's.
    cli_ok(&s, "grant set docs user:dev write");
    // By `user` (with its password), else by the admin.
    let made = |user: Option<&str>, repo: &str, body: Value| {
        let url = format!("{}/api/v1/repos/{repo}/tokens", s.api);
        let r = reqwest::blocking::Client::new().post(url).json(&body);
        let r = match user {
            Some(u) => r.basic_auth(u, Some(format!("{u}-password"))),
            None => r.basic_auth("admin", Some(admin_password(&s))),
        };
        let r = r.send().unwrap();
        let st = r.status().as_u16();
        (st, r.json::<Value>().unwrap_or(Value::Null))
    };
    let (st, v) = made(Some("dev"), "docs", json!({"name": "mine"}));
    assert_eq!(st, 403, "{v}");
    let (st, v) = made(None, "docs", json!({"name": "build-farm"}));
    assert_eq!(st, 409, "{v}");
    let (st, v) = made(None, "all", json!({"name": "x"}));
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("is a group"), "{v}");
    let (st, v) = made(None, "docs", json!({"name": "x", "expires_in": 0}));
    assert_eq!(st, 400, "{v}");
    let (st, v) = made(None, "docs", json!({"name": "  "}));
    assert_eq!(st, 400, "{v}");
    let (st, v) = made(None, "docs", json!({"name": "never"}));
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["info"]["expires"], Value::Null);
    let never = v["token"].as_str().unwrap().to_string();

    // Revoked: refused; by its id, in its repository only.
    let e = cli_fails(&s, &format!("repo token delete inner {id} -y"));
    assert!(e.contains(&format!("inner has no token {id}")), "{e}");
    let out = cli_ok(&s, &format!("repo token delete docs {id} -y"));
    assert!(
        out.contains(&format!("token {id} of docs deleted")),
        "{out}"
    );
    assert_eq!(token("/docs/a.txt").status, 401);
    let rows = audited_rows(&s, "docs", "repo token create");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows[1].starts_with("build-farm (repo token), until "),
        "{rows:?}"
    );
    assert_eq!(rows[0], "never (repo token), never expires");
    assert_eq!(
        audited_rows(&s, "docs", "repo token revoke"),
        ["build-farm (repo token)"]
    );
    // Gone with its repository, not read by one made again.
    cli_ok(&s, "repo delete docs -y");
    cli_ok(&s, "repo create docs --format files");
    upload_text(&s, "docs", "a.txt", "hello");
    let r = send_as(Method::GET, &s.url("/docs/a.txt"), Who::Basic(&never), "");
    assert_eq!(r.status, 401);
    assert_eq!(s.json(&["repo", "token", "list", "docs"]), json!([]));
}
