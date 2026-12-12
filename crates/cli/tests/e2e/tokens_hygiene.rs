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
    s.pkgpod("settings --trusted-proxies 127.0.0.1");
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
    let (st, _) = as_dev(
        &s,
        Method::DELETE,
        &format!("/api/v1/tokens/{master_id}"),
        Value::Null,
    );
    assert_eq!(st, 204);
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
    // The admin's token, made without it, makes none with it.
    let e = s.try_pkgpod("token create d --destroy").unwrap_err();
    assert!(e.contains("pkgpod login --destroy"), "{e}");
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
        &["login", "-u", "dev", "--destroy", "--password-stdin"],
        "dev-password\n",
    );
    assert!(out.contains("(may destroy)"), "{out}");
    let d = dev_cli(&["token", "create", "d", "--destroy", "--write"], "");
    let plain = dev_cli(&["token", "create", "plain", "--write"], "");
    let (d, plain) = (d.trim().to_string(), plain.trim().to_string());
    let all: Value = serde_json::from_str(&dev_cli(&["--json", "token", "list"], "")).unwrap();
    let of = |name: &str| {
        let t = all.as_array().unwrap().iter().find(|t| t["name"] == name);
        t.unwrap()["destroy"].clone()
    };
    assert_eq!((of("d"), of("plain")), (json!(true), json!(false)));
    let shown = dev_cli(&["token", "list"], "");
    assert!(shown.contains("write+destroy"), "{shown}");
    let ask = json!({"name": "more", "destroy": true});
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
            .contains("pkgpod login --destroy"),
        "{v}"
    );
    let (st, v, _) = call(&s, Method::POST, "/api/v1/tokens", As::Token(&d), ask);
    assert_eq!((st, &v["info"]["destroy"]), (201, &json!(true)), "{v}");

    // A login token that may destroy lasts a day, by both ways of
    // logging in.
    let now = pkgpod_base_now();
    let login = json!({"name": "cli", "login": true, "destroy": true});
    let (st, v) = as_dev(&s, Method::POST, "/api/v1/tokens", login);
    assert_eq!((st, &v["info"]["kind"]), (201, &json!("login")), "{v}");
    let ends = v["info"]["expires"].as_i64().unwrap();
    assert!((now + 86_000..=now + 86_500).contains(&ends), "{v}");
    let two = json!({"name": "cli", "login": true, "destroy": true, "expires_days": 2});
    assert_eq!(as_dev(&s, Method::POST, "/api/v1/tokens", two).0, 400);
    let body = json!({"user": "dev", "password": "dev-password", "destroy": true});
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
        "trust add ci --issuer {issuer} --claim repository=org/app --audience pkgpod --user dev --repos hello"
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
    let ask = json!({"name": "x", "destroy": true});
    let (st, _, _) = call(&s, Method::POST, "/api/v1/tokens", As::Token(&trust), ask);
    assert_eq!(st, 403);
}
