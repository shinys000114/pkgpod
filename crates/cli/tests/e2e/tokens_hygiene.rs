// SPDX-License-Identifier: AGPL-3.0-only

//! Tokens of more kinds and their care: master tokens and the host
//! tokens they make, tokens that may destroy.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// dev's (password dev-password) call of the API.
fn as_dev(s: &Server, m: Method, path: &str, body: Value) -> (u16, Value) {
    let (st, v, _) = call(s, m, path, As::User("dev", "dev-password"), body);
    (st, v)
}

/// A host's token from master token `master`, by the API: its status and
/// answer.
fn host_token(s: &Server, master: &str, host: &str) -> (u16, Value) {
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/tokens/host", s.api))
        .bearer_auth(master)
        .json(&json!({ "host": host }))
        .send()
        .unwrap();
    (r.status().as_u16(), r.json().unwrap_or(Value::Null))
}

/// A master token makes a host token that reads what it names (as apt
/// sends it) and lasts no longer; it does nothing else, everywhere
/// refused as a wrong token; the same host again revokes the host's
/// token before; the list shows each host's last use and address;
/// deleting the master deletes its hosts' tokens.
#[test]
fn tokens_master_makes_host_tokens_that_go_with_it() {
    let s = Server::start();
    // Addresses are kept where the server knows them.
    s.pkgpod("settings set --trusted-proxies 127.0.0.1");
    s.add_repo("hello files");
    s.upload_text("hello", "a.txt", "hello\n");
    s.add_repo("acme files");
    s.add_user("dev", &[("hello", "write"), ("acme", "write")]);
    let ask = json!({"name": "fleet", "kind": "master", "repos": ["hello"], "expires_days": 30});
    let (st, v) = as_dev(&s, Method::POST, "/api/v1/tokens", ask);
    assert_eq!(st, 201, "{v}");
    assert_eq!(
        (&v["info"]["kind"], &v["info"]["role"]),
        (&json!("master"), &json!("read"))
    );
    let master = v["token"].as_str().unwrap().to_string();
    let master_id = v["info"]["id"].as_i64().unwrap();
    let master_ends = v["info"]["expires"].as_i64().unwrap();
    // Refused as a wrong token elsewhere: the API, a serving listener,
    // as a password, a token made with it.
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos",
        As::Token(&master),
        Value::Null,
    );
    assert_eq!(st, 401);
    assert_eq!(get(&s.url("/hello/a.txt"), Some(("token", &master))).0, 401);
    assert_eq!(get(&s.url("/hello/a.txt"), Some(("dev", &master))).0, 401);
    let mint = json!({"name": "more"});
    let (st, _, _) = call(&s, Method::POST, "/api/v1/tokens", As::Token(&master), mint);
    assert_eq!(st, 401);
    // Asked with more than read, or as a login token, or with destroy.
    for bad in [
        json!({"name": "m", "kind": "master", "role": "write"}),
        json!({"name": "m", "kind": "master", "login": true}),
        json!({"name": "m", "kind": "master", "destroy": true}),
        json!({"name": "m", "kind": "other"}),
    ] {
        let (st, v) = as_dev(&s, Method::POST, "/api/v1/tokens", bad.clone());
        assert_eq!(st, 400, "{bad}: {v}");
    }

    // The CLI with the master token: an apt auth.conf.d file.
    let url = s.url("/hello/");
    let o = s
        .cmd()
        .env("PKGPOD_TOKEN", &master)
        .args(["token", "host", "web1", "--apt-auth", &url])
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let out = String::from_utf8(o.stdout).unwrap();
    let machine = format!("machine {}\nlogin token\n", url.trim_end_matches('/'));
    assert!(
        out.starts_with("# /etc/apt/auth.conf.d/pkgpod-hello.conf"),
        "{out}"
    );
    assert!(out.contains(&machine), "{out}");
    let web1 = out.split("password ").nth(1).unwrap().trim().to_string();
    // It reads what the master names, as apt sends it, and nothing more.
    let (st, body) = get(&s.url("/hello/a.txt"), Some(("token", &web1)));
    assert_eq!((st, body.as_str()), (200, "hello\n"));
    assert_eq!(get(&s.url("/acme/"), Some(("token", &web1))).0, 404);
    let put = put_with(&s.url("/hello/b.txt"), ("token", &web1), "b");
    assert_eq!(put.0, 403, "{put:?}");
    let (st, _, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens",
        As::Token(&web1),
        json!({"name": "x"}),
    );
    assert_eq!(st, 403, "a host token makes no token");
    let (st, _, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens/host",
        As::Token(&web1),
        json!({"host": "x"}),
    );
    assert_eq!(st, 401, "a host token is no master");

    // Listed under its master, with its last use and address.
    let (_, list) = as_dev(&s, Method::GET, "/api/v1/tokens", Value::Null);
    let m = list
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == master_id)
        .unwrap();
    assert!(
        !list.as_array().unwrap().iter().any(|t| t["kind"] == "host"),
        "{list}"
    );
    let h = &m["hosts"][0];
    assert_eq!(
        (&h["host"], &h["kind"]),
        (&json!("web1"), &json!("host")),
        "{m}"
    );
    assert!(h["used"].is_i64(), "{m}");
    assert_eq!(h["used_addr"], "127.0.0.1", "{m}");
    assert!(h["expires"].as_i64().unwrap() <= master_ends, "{m}");
    let shown = s.cli(&["token", "list", "--all"]).unwrap();
    assert!(
        shown.contains("  web1") && shown.contains("127.0.0.1"),
        "{shown}"
    );

    // The same host again: its token before is revoked.
    let (st, v) = host_token(&s, &master, "web1");
    assert_eq!((st, &v["replaced"]), (201, &json!(true)), "{v}");
    let again = v["token"].as_str().unwrap().to_string();
    assert_eq!(get(&s.url("/hello/a.txt"), Some(("token", &web1))).0, 401);
    assert_eq!(get(&s.url("/hello/a.txt"), Some(("token", &again))).0, 200);
    let (st, v) = host_token(&s, &master, "web2");
    assert_eq!((st, &v["replaced"]), (201, &json!(false)), "{v}");
    let web2 = v["token"].as_str().unwrap().to_string();
    let (st, v) = host_token(&s, &master, "bad host");
    assert_eq!(st, 400, "{v}");
    assert_eq!(host_token(&s, "pkgpod_nothing", "web3").0, 401);
    let rows = audited_rows(&s, "dev", "token create");
    assert!(
        rows.iter().any(|r| r.contains("web1 (host, replaced)")),
        "{rows:?}"
    );

    // Deleting the master deletes its hosts' tokens.
    s.pkgpod(&format!("token delete {master_id} -y"));
    for t in [&again, &web2] {
        assert_eq!(get(&s.url("/hello/a.txt"), Some(("token", t))).0, 401);
    }
    assert_eq!(host_token(&s, &master, "web3").0, 401);
}

/// A token may destroy only when made so, by token create or a login
/// (which then lasts a day), and a token makes one only if it may
/// itself; a trust rule's token never may.
#[test]
fn tokens_destroy_is_asked_for_and_kept() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_user("dev", &[("hello", "admin")]);
    // The admin's token, made without it, makes none with it (the
    // harness gives login tokens destroy: taken back here).
    sql(&s, "UPDATE tokens SET destroy = 0 WHERE kind = 'login'");
    let e = s
        .try_pkgpod("token create d --admin --destroy")
        .unwrap_err();
    assert!(e.contains("pkgpod login --admin --destroy"), "{e}");
    // Lane p (P10e): destroy goes with --admin, as the server asks.
    let (_, e) = s.unparsed("token create d --write --destroy");
    assert!(e.contains("--admin"), "{e}");
    // dev logs in with it (elsewhere: the admin's login stays).
    let cfg = s.dir.path().join("dev-cfg");
    let dev_cli = |args: &[&str], stdin: &str| {
        use std::io::Write;
        let mut c = s.cmd();
        c.env("XDG_CONFIG_HOME", &cfg).args(args);
        c.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut ch = c.spawn().unwrap();
        let _ = ch.stdin.take().unwrap().write_all(stdin.as_bytes());
        let o = ch.wait_with_output().unwrap();
        assert!(o.status.success(), "{args:?}: {o:?}");
        String::from_utf8(o.stdout).unwrap()
    };
    let out = dev_cli(
        &[
            "login",
            "-u",
            "dev",
            "--admin",
            "--destroy",
            "--password-stdin",
        ],
        "dev-password\n",
    );
    assert!(out.contains("(may destroy)"), "{out}");
    let d = dev_cli(&["token", "create", "d", "--destroy", "--admin"], "");
    let plain = dev_cli(&["token", "create", "plain", "--write"], "");
    let (d, plain) = (d.trim().to_string(), plain.trim().to_string());
    let all: Value = serde_json::from_str(&dev_cli(&["--json", "token", "list"], "")).unwrap();
    let of = |name: &str| {
        let t = all.as_array().unwrap().iter().find(|t| t["name"] == name);
        t.unwrap()["destroy"].clone()
    };
    assert_eq!((of("d"), of("plain")), (json!(true), json!(false)));
    let shown = dev_cli(&["token", "list"], "");
    assert!(shown.contains("admin+destroy"), "{shown}");
    // Lane p (P10e): of another role, destroy is refused plainly.
    for role in ["read", "write"] {
        let ask = json!({"name": "more", "role": role, "destroy": true});
        let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", As::Token(&d), ask);
        assert_eq!((st, &v["field"]), (400, &json!("destroy")), "{v}");
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("destroy needs an admin token"),
            "{v}"
        );
    }
    let ask = json!({"name": "more", "role": "admin", "destroy": true});
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens",
        As::Token(&plain),
        ask.clone(),
    );
    assert_eq!(st, 403, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("pkgpod login --admin --destroy"),
        "{v}"
    );
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", As::Token(&d), ask);
    assert_eq!((st, &v["info"]["destroy"]), (201, &json!(true)), "{v}");

    // A login token that may destroy lasts a day, by both ways of
    // logging in.
    let now = pkgpod_base_now();
    let login = json!({"name": "cli", "login": true, "role": "admin", "destroy": true});
    let (st, v) = as_dev(&s, Method::POST, "/api/v1/tokens", login);
    assert_eq!((st, &v["info"]["kind"]), (201, &json!("login")), "{v}");
    let ends = v["info"]["expires"].as_i64().unwrap();
    assert!((now + 86_000..=now + 86_500).contains(&ends), "{v}");
    let two = json!({"name": "cli", "login": true, "role": "admin", "destroy": true,
                     "expires_days": 2});
    assert_eq!(as_dev(&s, Method::POST, "/api/v1/tokens", two).0, 400);
    // Lane s (P10c): with admin only, as only an admin's token destroys;
    // the CLI asks for --admin too.
    let body = json!({"user": "dev", "password": "dev-password", "destroy": true});
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&body)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let v: Value = r.json().unwrap();
    assert_eq!(v["field"], "destroy", "{v}");
    let (_, e) = s.unparsed("login -u dev --destroy --password-stdin");
    assert!(e.contains("--admin"), "{e}");
    let body = json!({"user": "dev", "password": "dev-password", "destroy": true,
                      "admin": true});
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&body)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let v: Value = r.json().unwrap();
    assert_eq!(v["info"]["destroy"], true, "{v}");
    assert!(
        v["info"]["expires"].as_i64().unwrap() <= now + 86_500,
        "{v}"
    );

    // A trust rule's token never may, nor makes one that may.
    let (issuer, iss) = fake_issuer(json!({"repository": "org/app"}));
    s.pkgpod(&format!(
        "trust create ci --issuer {issuer} --claim repository=org/app --audience pkgpod --user dev --repos hello"
    ));
    let jwt = iss.token(json!({"aud": "pkgpod", "repository": "org/app", "jti": "one"}));
    let v: Value = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/oidc/token", s.api))
        .json(&json!({ "token": jwt }))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let trust = v["token"].as_str().unwrap().to_string();
    let (_, list) = as_dev(&s, Method::GET, "/api/v1/tokens", Value::Null);
    let t = list
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["kind"] == "trust");
    assert_eq!(t.unwrap()["destroy"], false, "{list}");
    let ask = json!({"name": "x", "role": "admin", "destroy": true});
    let (st, _, _) = call(&s, Method::POST, "/api/v1/tokens", As::Token(&trust), ask);
    assert_eq!(st, 403);
}

/// `pkgpod token create --master` makes one, of role read.
#[test]
fn tokens_master_by_the_cli() {
    let s = Server::start();
    s.add_repo("hello files");
    let m = s.add_token("fleet --master --repos hello --expires 30d");
    let all = s.json(&["token", "list"]);
    let t = all
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "fleet");
    let t = t.unwrap();
    assert_eq!(
        (&t["kind"], &t["role"]),
        (&json!("master"), &json!("read")),
        "{t}"
    );
    let (st, v) = host_token(&s, &m, "web1");
    assert_eq!(st, 201, "{v}");
    assert!(s.try_pkgpod("token create bad --master --write").is_err());
}

/// The days since `n` days ago, in seconds, for SQL.
fn ago(n: i64) -> i64 {
    pkgpod_base_now() - n * 86400
}

/// A token ending soon: the console's attention of its owner (a login
/// token too), `GET /api/v1/me`, the CLI's warning on stderr (not of one
/// made to last a day), and webhook event `token`, once at each mark.
#[test]
fn tokens_ending_are_told() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_user("dev", &[("hello", "write")]);
    let login = json!({"name": "cli", "login": true, "expires_days": 3});
    let (st, v) = as_dev(&s, Method::POST, "/api/v1/tokens", login);
    assert_eq!(st, 201, "{v}");
    let dev = ConsoleUser::login(&s, "dev", "dev-password");
    let home = dev.page("/");
    assert!(
        home.contains("<b>cli</b> your token ends in 3 days"),
        "{home}"
    );

    // Made for 30 days, ending in 3: warned of.
    let (_, v) = as_dev(
        &s,
        Method::POST,
        "/api/v1/tokens",
        json!({"name": "ci", "expires_days": 30}),
    );
    let ci = v["token"].as_str().unwrap().to_string();
    let ends = ago(-3);
    sql(
        &s,
        &format!(
            "UPDATE tokens SET created = {}, expires = {} WHERE name = 'ci'",
            ago(27),
            ends
        ),
    );
    let (_, me, h) = call(&s, Method::GET, "/api/v1/me", As::Token(&ci), Value::Null);
    assert_eq!(me["expires"], ends, "{me}");
    assert_eq!(h["pkgpod-token-ends"].to_str().unwrap(), ends.to_string());
    let o = s
        .cmd()
        .env("PKGPOD_TOKEN", &ci)
        .args(["repo", "list"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success() && err.contains("warning: this token ends in 3 days"),
        "{err}"
    );
    // Made for a day: not.
    let short = json!({"name": "rm", "login": true, "role": "admin", "destroy": true});
    let (_, v) = as_dev(&s, Method::POST, "/api/v1/tokens", short);
    let rm = v["token"].as_str().unwrap().to_string();
    let o = s
        .cmd()
        .env("PKGPOD_TOKEN", &rm)
        .args(["repo", "list"])
        .output()
        .unwrap();
    assert!(
        o.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    // Webhook event token: of every repository only, once at each mark.
    let (hook, _) = receiver(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200)));
    let e = s
        .try_pkgpod(&format!(
            "webhook create some {hook} --events token --repos hello"
        ))
        .unwrap_err();
    assert!(e.contains("event token"), "{e}");
    s.pkgpod(&format!("webhook create w {hook} --events token"));
    sql(&s, &format!("UPDATE webhooks SET created = {}", ago(1)));
    let out = s.pkgpod("cleanup");
    assert!(
        out.contains("(tokens): applied token_idle_days is 0"),
        "{out}"
    );
    // ci, at 7 days; cli and rm were made inside every mark.
    assert!(out.contains("1 told to webhooks as ending"), "{out}");
    let out = s.pkgpod("cleanup");
    assert!(out.contains("0 told to webhooks"), "{out}");
    let pw = admin_password(&s);
    let (_, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/webhooks/w/deliveries",
        As::User("admin", &pw),
        Value::Null,
    );
    let told: Vec<&Value> = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["event"] == "token")
        .collect();
    assert_eq!(told.len(), 1, "{v}");
}

/// token_idle_days: the preview lists what the daily cleanup then
/// revokes (never used: counted from made), audited; trust rules'
/// tokens, repositories' and those used lately are kept.
#[test]
fn tokens_idle_revoked_as_previewed() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_user("dev", &[("hello", "write")]);
    for n in ["old", "used", "fresh"] {
        let (st, _) = as_dev(&s, Method::POST, "/api/v1/tokens", json!({"name": n}));
        assert_eq!(st, 201);
    }
    let (_, v) = as_dev(&s, Method::POST, "/api/v1/tokens", json!({"name": "seen"}));
    let seen = v["token"].as_str().unwrap().to_string();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let (_, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/repos/hello/tokens",
        admin,
        json!({"name": "rt"}),
    );
    assert!(v["token"].is_string(), "{v}");
    sql(
        &s,
        &format!(
            "UPDATE tokens SET created = {} WHERE name IN ('old', 'used', 'seen', 'rt');
         UPDATE tokens SET used = {} WHERE name = 'used';",
            ago(100),
            ago(5)
        ),
    );
    // Used now: kept.
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos",
        As::Token(&seen),
        Value::Null,
    );
    assert_eq!(st, 200);
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/settings/token-idle-preview?days=30",
        admin,
        Value::Null,
    );
    assert_eq!(st, 200, "{v}");
    let names: Vec<&str> = v["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["old"], "{v}");
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/settings/token-idle-preview?days=30",
        As::User("dev", "dev-password"),
        Value::Null,
    );
    assert_eq!(st, 403);
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/settings/token-idle-preview?days=0",
        admin,
        Value::Null,
    );
    assert_eq!(st, 400);

    s.pkgpod("settings set --token-idle-days 30");
    let out = s.pkgpod("cleanup");
    assert!(
        out.contains("(tokens): applied revoked 1 unused for 30 days: dev/old (user, never used)"),
        "{out}"
    );
    let (_, list) = as_dev(&s, Method::GET, "/api/v1/tokens", Value::Null);
    let mut left: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["fresh", "seen", "used"], "{list}");
    let rows = audited_rows(&s, "dev", "token revoke");
    assert!(
        rows.iter()
            .any(|r| r.starts_with("old (user, unused for 100 days")),
        "{rows:?}"
    );
    let out = s.pkgpod("cleanup");
    assert!(
        out.contains("(tokens): nothing none unused for 30 days"),
        "{out}"
    );
}

/// The access review: a repository's admin sees its grants, members,
/// tokens, trust rules and hooks, flagged, naming no other repository;
/// a server admin sees every one; others are refused.
#[test]
fn access_review_flags_what_looks_forgotten() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_repo("acme files");
    s.add_user("lead", &[("hello", "admin")]);
    s.add_user("dev", &[("hello", "write"), ("acme", "write")]);
    s.add_user("other", &[("acme", "read")]);
    s.pkgpod("team create devs");
    s.pkgpod("team add devs other");
    s.pkgpod("grant set hello team:devs read");
    let (_, v) = as_dev(
        &s,
        Method::POST,
        "/api/v1/tokens",
        json!({"name": "both", "repos": ["hello", "acme"]}),
    );
    let both = v["token"].as_str().unwrap().to_string();
    as_dev(
        &s,
        Method::POST,
        "/api/v1/tokens",
        json!({"name": "dated", "expires_days": 30}),
    );
    as_dev(&s, Method::POST, "/api/v1/tokens", json!({"name": "stale"}));
    sql(
        &s,
        &format!("UPDATE tokens SET used = {} WHERE name = 'stale'", ago(120)),
    );
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos",
        As::Token(&both),
        Value::Null,
    );
    assert_eq!(st, 200);
    s.pkgpod("trust create ci --github org/app --user dev --repos hello --audience pkgpod");
    let (hook, _) = receiver(std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200)));
    s.pkgpod(&format!(
        "webhook create w {hook} --events version --repos hello"
    ));

    let lead = As::User("lead", "lead-password");
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/access-review?repo=hello",
        lead,
        Value::Null,
    );
    assert_eq!(st, 200, "{v}");
    let items = v["items"].as_array().unwrap();
    let find = |kind: &str, subject: &str| {
        items
            .iter()
            .find(|i| i["kind"] == kind && i["subject"] == subject)
            .unwrap_or_else(|| panic!("{kind} {subject}: {v}"))
    };
    let flags = |i: &Value| {
        i["flags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let g = find("grant", "user:lead");
    assert_eq!(g["role"], "admin");
    assert!(flags(g).contains(&"no_two_step".to_string()), "{g}");
    assert!(flags(find("member", "other")).contains(&"never_used".to_string()));
    let t = find("token", "dev/both");
    assert_eq!(flags(t), ["no_expiry"], "{t}");
    assert!(
        t["detail"]
            .as_str()
            .unwrap()
            .contains("hello (and maybe others)"),
        "{t}"
    );
    assert_eq!(flags(find("token", "dev/dated")), ["never_used"]);
    assert_eq!(
        flags(find("token", "dev/stale")),
        ["unused_90_days", "no_expiry"]
    );
    assert_eq!(flags(find("trust", "ci")), ["never_used"]);
    find("hook", "w");
    let text = v.to_string();
    assert!(!text.contains("acme"), "another repository named: {text}");
    // The CLI, as the repository's admin.
    let cfg = s.dir.path().join("lead-cfg");
    let mut c = s.cmd();
    c.env("XDG_CONFIG_HOME", &cfg)
        .args(["login", "-u", "lead", "--admin", "--password-stdin"]);
    c.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut ch = c.spawn().unwrap();
    std::io::Write::write_all(&mut ch.stdin.take().unwrap(), b"lead-password\n").unwrap();
    assert!(ch.wait().unwrap().success());
    let o = s
        .cmd()
        .env("XDG_CONFIG_HOME", &cfg)
        .args(["access", "review", "hello"])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && out.contains("no_two_step") && out.contains("flagged"),
        "{out}"
    );
    // Not an admin of acme: refused, as one not there.
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/access-review?repo=acme",
        lead,
        Value::Null,
    );
    assert_eq!(st, 404);
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/access-review",
        As::User("other", "other-password"),
        Value::Null,
    );
    assert_eq!(st, 403);
    // A server admin: every repository, and the server admins.
    let all = s.json(&["access", "review"]);
    let items = all["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|i| i["kind"] == "admin" && i["subject"] == "user:admin"),
        "{all}"
    );
    assert!(
        items
            .iter()
            .any(|i| i["subject"] == "user:other" && i["repo"] == "acme"),
        "{all}"
    );
}

/// Offboarding: the plan names what it does and what it leaves (the
/// trust rules acting as the user, the repositories it alone
/// administers); applied, the user is disabled, its sessions and tokens
/// gone, a team it was put in by hand kept; audited. The last server
/// admin is refused.
#[test]
fn offboard_plans_then_applies() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_user("leaver", &[("hello", "admin")]);
    s.pkgpod("team create devs");
    s.pkgpod("team add devs leaver");
    s.pkgpod("trust create ci --github org/app --user leaver --repos hello --audience pkgpod");
    let tok = token_of(&s, "leaver", "leaver-password");
    let session = ConsoleUser::login(&s, "leaver", "leaver-password");
    assert_eq!(session.get("/account").0, 200);

    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let (st, plan, _) = call(
        &s,
        Method::GET,
        "/api/v1/users/leaver/offboard",
        admin,
        Value::Null,
    );
    assert_eq!(st, 200, "{plan}");
    assert_eq!(plan["disable"], true, "{plan}");
    assert_eq!(plan["sessions"], 1, "{plan}");
    assert_eq!(plan["tokens"], json!(["t (user)"]), "{plan}");
    assert_eq!(plan["trust_rules"], json!(["ci"]), "{plan}");
    assert_eq!(plan["only_admin_of"], json!(["hello"]), "{plan}");
    assert_eq!(plan["teams"], json!([]), "{plan}");
    // Asked first: shown, and not applied without a terminal (exit 2).
    let out = s
        .cmd()
        .args(["user", "offboard", "leaver"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let (said, err) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(2), "{said} {err}");
    assert!(said.contains("trust rules acting as it"), "{said}");
    assert!(
        err.contains("not offboarded") && err.contains("-y"),
        "{err}"
    );
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos",
        As::Token(&tok),
        Value::Null,
    );
    assert_eq!(st, 200);
    let out = s.pkgpod("user offboard leaver --yes");
    assert!(out.contains("offboarded leaver: disable leaver"), "{out}");
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/repos",
        As::Token(&tok),
        Value::Null,
    );
    assert_eq!(st, 401);
    assert_eq!(session.get("/account").0, 303);
    let users = s.json(&["user", "list"]);
    let u = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "leaver")
        .unwrap();
    assert_eq!(u["disabled"], true, "{u}");
    let team = s.json(&["team", "show", "devs"]);
    assert!(team.to_string().contains("leaver"), "kept: {team}");
    let rows = audited_rows(&s, "leaver", "user offboard");
    assert!(
        rows.iter()
            .any(|r| r.contains("revoke 1 token(s)") && r.contains("only admin of: hello")),
        "{rows:?}"
    );
    // The last server admin.
    let (st, plan, _) = call(
        &s,
        Method::GET,
        "/api/v1/users/admin/offboard",
        admin,
        Value::Null,
    );
    assert_eq!(st, 200);
    assert!(
        plan["refused"].as_str().unwrap().contains("last admin"),
        "{plan}"
    );
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/users/admin/offboard",
        admin,
        Value::Null,
    );
    assert_eq!(st, 400, "{v}");
}
