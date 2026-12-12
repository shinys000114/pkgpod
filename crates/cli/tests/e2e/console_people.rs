// SPDX-License-Identifier: AGPL-3.0-only

//! Lane b (P10c): the console's People (how each signs in, their tokens,
//! locking out by the offboard plan), the access review, the Make a
//! token drawer and the home page's lines of them.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// A host's token from master token `master`, by the API.
fn host_token(s: &Server, master: &str, host: &str) {
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/tokens/host", s.api))
        .bearer_auth(master)
        .json(&json!({ "host": host }))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{host}");
}

/// The ids of `user`'s tokens named `name`, as a server admin lists
/// them.
fn token_ids(s: &Server, name: &str) -> Vec<i64> {
    let pw = admin_password(s);
    let (_, v, _) = call(
        s,
        Method::GET,
        "/api/v1/tokens?all=true",
        As::User("admin", &pw),
        Value::Null,
    );
    v.as_array()
        .unwrap()
        .iter()
        .filter(|t| t["name"] == name)
        .map(|t| t["id"].as_i64().unwrap())
        .collect()
}

/// The access review at the console: the flagged rows first, all of
/// them asked; a master token with its host tokens under it, deleted
/// with them; a grant removed in place; a repository's admin sees its
/// own and may not remove what is given on every repository; one who
/// administers nothing has no review; the CSV of the same rows. Home
/// tells server admins of the server admins with a password alone, and
/// a master's owner that its host tokens end with it.
#[test]
fn people_access_review_and_home_lines() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_repo("acme files");
    s.add_user("lead", &[("hello", "admin")]);
    s.add_user("dev", &[("hello", "write"), ("acme", "write")]);
    s.add_user("reader", &[("acme", "read")]);
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let ask = json!({"name": "apt-hosts", "kind": "master", "repos": ["hello"], "expires_days": 3});
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", admin, ask);
    assert_eq!(st, 201, "{v}");
    let master = v["token"].as_str().unwrap().to_string();
    for h in ["build-01", "build-02"] {
        host_token(&s, &master, h);
    }
    let ask = json!({"name": "stale", "repos": ["hello"]});
    let dev = As::User("dev", "dev-password");
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", dev, ask);
    assert_eq!(st, 201, "{v}");

    // Home: the server admins with a password alone, to server admins.
    let boss = Console::admin(&s, "boss");
    let home = boss.text("/");
    let line = "<b>admin and boss</b> are server admins who sign in with a password alone</span> \
                <a href=\"/people/review\">Review access</a>";
    assert!(home.contains(line), "{home}");
    let lead = Console::login(&s, "lead", "lead-password");
    assert!(!lead.text("/").contains("password alone"));
    // A master that ends soon: its host tokens end with it.
    let me = Console::login(&s, "admin", &pw);
    let home = me.text("/");
    assert!(
        home.contains("<b>apt-hosts</b> your token ends in 3 days (")
            && home.contains("), and its 2 host tokens with it</span>"),
        "{home}"
    );

    // The review: flagged rows, a master with its hosts under it.
    let people = boss.text("/people");
    assert!(
        people.contains("<a class=\"btn\" href=\"/people/review\">Review access</a>"),
        "{people}"
    );
    let page = boss.text("/people/review");
    for want in [
        "<h1>Access review</h1>",
        "<span class=\"name\">admin</span><span class=\"sub\">Server admin</span>",
        "<span class=\"pill bad\">No second step</span>",
        "<span class=\"name\">dev/stale</span><span class=\"sub\">Token</span>",
        "<span class=\"pill warn\">Never used</span>",
        "<span class=\"pill warn\">Never expires</span>",
        "<tr class=\"host\" data-kind=\"host\">",
        "<span class=\"name\">admin/build-01</span><span class=\"sub\">Host token of apt-hosts</span>",
        "aria-pressed=\"true\">Flagged",
        "href=\"/people/review.csv\"",
        "<option>hello</option>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    // Not flagged (dev has signed in): shown when all are asked for.
    let _dev = Console::login(&s, "dev", "dev-password");
    let page = boss.text("/people/review");
    assert!(
        !page.contains("<span class=\"name\">user:dev</span>"),
        "{page}"
    );
    let all = boss.text("/people/review?show=all");
    assert!(all.contains("aria-pressed=\"true\">All"), "{all}");
    assert!(
        all.contains("<span class=\"name\">user:dev</span><span class=\"sub\">Grant</span>"),
        "{all}"
    );
    let csv = boss.get("/people/review.csv").send().unwrap();
    assert_eq!(csv.status().as_u16(), 200);
    let ty = csv.headers()["content-type"].to_str().unwrap().to_string();
    assert!(ty.starts_with("text/csv"), "{ty}");
    let csv = csv.text().unwrap();
    assert!(
        csv.starts_with("kind,subject,repository,role,detail,last_used,flags\n"),
        "{csv}"
    );
    assert!(
        csv.contains("\nhost,admin/build-01,*,read,host token of apt-hosts,,never_used\n"),
        "{csv}"
    );
    assert!(
        csv.contains("\nadmin,user:boss,,admin,a server admin,"),
        "{csv}"
    );

    // The master deleted from it: its host tokens with it, in one tbody.
    let m = token_ids(&s, "apt-hosts")[0];
    let del = format!("hx-post=\"/c/tokens/{m}/delete\" hx-target=\"closest tbody\"");
    assert!(page.contains(&del), "{page}");
    assert!(
        page.contains(
            "Delete admin/apt-hosts and its 2 host tokens? Those hosts are refused from now on."
        ),
        "{page}"
    );
    assert_eq!(boss.send(&format!("/c/tokens/{m}/delete"), &[]), "");
    assert!(token_ids(&s, "apt-hosts").is_empty());
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/tokens?all=true",
        admin,
        Value::Null,
    );
    assert!(!v.to_string().contains("build-01"), "{v}");

    // A grant removed in place, by a repository's admin, who sees its
    // repository's alone.
    let theirs = lead.text("/people/review?show=all");
    assert!(
        theirs.contains("<span class=\"name\">dev/stale</span>"),
        "{theirs}"
    );
    assert!(!theirs.contains("acme"), "{theirs}");
    assert!(
        !theirs.contains("data-review-repo"),
        "one repository: {theirs}"
    );
    let form = [("repo", "hello"), ("subject", "user:dev")];
    assert_eq!(lead.send("/c/people/review/revoke", &form), "");
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos/hello/grants",
        admin,
        Value::Null,
    );
    assert!(!v.to_string().contains("user:dev"), "{v}");
    let r = lead
        .post("/c/people/review/revoke")
        .form(&[("repo", "*"), ("subject", "user:reader")])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-retarget"], "#review-result");
    assert!(r.text().unwrap().contains("class=\"error\""));
    // Who administers nothing has no review.
    let rd = Console::login(&s, "reader", "reader-password");
    assert!(!rd.text("/people").contains("/people/review"));
    let r = rd.get("/people/review").send().unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert!(
        r.text()
            .unwrap()
            .contains("the repositories you administer: none")
    );
}
