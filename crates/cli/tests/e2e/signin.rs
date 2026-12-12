// SPDX-License-Identifier: AGPL-3.0-only

//! Sign-in integrations (lane b, P10b): set by server admins through
//! the API and the CLI, their secrets never answered.

use reqwest::Method;
use serde_json::{Value, json};

use crate::common::*;

/// An error's words.
fn said(v: &Value) -> String {
    v["error"].as_str().unwrap_or_default().to_string()
}

/// Integrations through the API: a provider's needs console_url, https
/// (plain http only when allowed, warned of), its client id and secret;
/// the secret is never answered; group rules name teams; server admins
/// alone; audited.
#[test]
fn signin_integrations_are_set_by_server_admins() {
    let s = Server::start();
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    let at = "/api/v1/signin";
    let gitea = json!({"name": "corp", "kind": "gitea", "secret": "hello-secret",
                       "config": {"client_id": "pkgpod", "issuer": "https://git.example.org"}});
    let (st, v, _) = call(&s, Method::POST, at, admin, gitea.clone());
    assert_eq!(st, 400, "{v}");
    assert!(said(&v).contains("set console_url first"), "{v}");
    s.cli(&["settings", "--console-url", "https://pkg.example.org"])
        .unwrap();

    // Plain http to a host not on the loopback: refused, or allowed and
    // warned of. Nothing is fetched (the name resolves nowhere).
    let mut plain = gitea.clone();
    plain["name"] = json!("lan");
    plain["config"]["issuer"] = json!("http://git.example.org");
    let (st, v, _) = call(&s, Method::POST, at, admin, plain.clone());
    assert_eq!((st, &v["field"]), (400, &json!("config")), "{v}");
    assert!(said(&v).contains("allow_http"), "{v}");
    plain["allow_http"] = json!(true);
    let (st, v, _) = call(&s, Method::POST, at, admin, plain);
    assert_eq!(st, 201, "{v}");
    assert!(
        v["warnings"][0].as_str().unwrap().contains("unencrypted"),
        "{v}"
    );

    // No secret for a preset that needs one.
    let mut bare = gitea.clone();
    bare.as_object_mut().unwrap().remove("secret");
    let (st, v, _) = call(&s, Method::POST, at, admin, bare);
    assert_eq!((st, &v["field"]), (400, &json!("secret")), "{v}");

    let (st, v, _) = call(&s, Method::POST, at, admin, gitea.clone());
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["secret_set"], true, "{v}");
    assert_eq!(
        v["redirect_uri"],
        "https://pkg.example.org/login/sso/corp/callback"
    );
    assert!(!v.to_string().contains("hello-secret"), "{v}");
    let (st, v, _) = call(&s, Method::POST, at, admin, gitea);
    assert_eq!(st, 409, "{v}");

    let (st, v, _) = call(&s, Method::GET, at, admin, Value::Null);
    assert_eq!(st, 200);
    assert_eq!(v.as_array().unwrap().len(), 2, "{v}");
    assert!(!v.to_string().contains("hello-secret"), "{v}");

    // Not a server admin's.
    add_users(&s, &["dev"]);
    let dev = As::User("dev", "dev-password");
    let (st, _, _) = call(&s, Method::GET, at, dev, Value::Null);
    assert_eq!(st, 403);
    let (st, _, _) = call(&s, Method::DELETE, "/api/v1/signin/corp", dev, Value::Null);
    assert_eq!(st, 403);

    // A change merges config, keeps what it leaves out.
    let one = "/api/v1/signin/corp";
    let p = json!({"config": {"client_id": "pkgpod-2"}, "enabled": false});
    let (st, v, _) = call(&s, Method::PATCH, one, admin, p);
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["config"]["client_id"], "pkgpod-2");
    assert_eq!(v["config"]["issuer"], "https://git.example.org");
    assert_eq!(
        (&v["enabled"], &v["secret_set"]),
        (&json!(false), &json!(true))
    );
    let (st, v, _) = call(&s, Method::PATCH, one, admin, json!({"secret": ""}));
    assert_eq!((st, &v["field"]), (400, &json!("secret")), "{v}");
    let (st, v, _) = call(&s, Method::PATCH, one, admin, json!({"kind": "github"}));
    assert_eq!((st, &v["code"]), (422, &json!("unknown_field")), "{v}");

    // Group rules name teams.
    s.cli(&["team", "add", "devs"]).unwrap();
    let rules = json!([{"pattern": "acme:devs", "team": "devs"},
                       {"pattern": "acme:*", "team": "devs", "role": "admin"}]);
    let (st, v, _) = call(&s, Method::PUT, &format!("{one}/groups"), admin, rules);
    assert_eq!(st, 200, "{v}");
    assert_eq!(v[0]["role"], "member", "{v}");
    let (_, v, _) = call(
        &s,
        Method::GET,
        &format!("{one}/groups"),
        admin,
        Value::Null,
    );
    assert_eq!(v.as_array().unwrap().len(), 2, "{v}");
    let (_, v, _) = call(&s, Method::GET, one, admin, Value::Null);
    assert_eq!(v["rules"], 2, "{v}");
    let bad = json!([{"pattern": "x", "team": "nobody"}]);
    let (st, _, _) = call(&s, Method::PUT, &format!("{one}/groups"), admin, bad);
    assert_eq!(st, 404);
    let bad = json!([{"pattern": "x", "team": "devs", "role": "owner"}]);
    let (st, _, _) = call(&s, Method::PUT, &format!("{one}/groups"), admin, bad);
    assert_eq!(st, 400);

    let rows = audited_rows(&s, "corp", "signin");
    assert!(rows.iter().any(|d| d == "gitea"), "{rows:?}");
    assert!(
        rows.iter()
            .any(|d| d.contains("config") && d.contains("disabled")),
        "{rows:?}"
    );
    assert_eq!(audited_rows(&s, "corp", "signin groups").len(), 1);

    let (st, _, _) = call(&s, Method::DELETE, one, admin, Value::Null);
    assert_eq!(st, 204);
    let (st, _, _) = call(&s, Method::GET, one, admin, Value::Null);
    assert_eq!(st, 404);
    assert_eq!(audited_rows(&s, "corp", "signin remove").len(), 1);
}

/// Integrations through the CLI: the secret from stdin, shown as set
/// and never printed; an LDAP directory by its config keys; group
/// rules.
#[test]
fn signin_integrations_through_the_cli() {
    let s = Server::start();
    s.cli(&["settings", "--console-url", "https://pkg.example.org"])
        .unwrap();
    let out = s
        .cli_in(
            &[
                "signin",
                "add",
                "corp",
                "--kind",
                "gitea",
                "--client-id",
                "pkgpod",
                "--issuer",
                "https://git.example.org",
                "--secret-stdin",
            ],
            "hello-secret",
        )
        .unwrap();
    assert!(out.contains("secret: set"), "{out}");
    assert!(
        out.contains("redirect URI: https://pkg.example.org/login/sso/corp/callback"),
        "{out}"
    );
    let e = s
        .cli_in(
            &[
                "signin",
                "add",
                "corp",
                "--kind",
                "github",
                "--secret-stdin",
            ],
            "x",
        )
        .unwrap_err();
    assert!(e.contains("there is a sign-in integration corp"), "{e}");
    let out = s
        .cli(&[
            "signin",
            "add",
            "dir",
            "--kind",
            "ldap",
            "--config",
            "ldap.url=ldaps://ldap.example.org",
            "--config",
            "ldap.user_dn=uid={user},ou=people,dc=example,dc=org",
            "--auto-signup",
            "true",
        ])
        .unwrap();
    assert!(out.contains("secret: not set"), "{out}");
    assert!(out.contains("ldap.user_dn: uid={user},ou=people"), "{out}");
    let list = s.cli(&["signin", "list"]).unwrap();
    assert!(list.contains("corp") && list.contains("dir"), "{list}");
    let all = format!(
        "{list}{}",
        s.cli(&["--json", "signin", "show", "corp"]).unwrap()
    );
    assert!(!all.contains("hello-secret"), "{all}");

    let out = s
        .cli(&[
            "signin",
            "set",
            "corp",
            "--enabled",
            "false",
            "--groups-claim",
            "x",
        ])
        .unwrap_err();
    assert!(out.contains("groups_claim"), "{out}");
    let out = s
        .cli(&[
            "signin",
            "set",
            "corp",
            "--enabled",
            "false",
            "--client-id",
            "two",
        ])
        .unwrap();
    assert!(
        out.contains("enabled: no") && out.contains("client_id: two"),
        "{out}"
    );
    let v = s.json(&["signin", "show", "corp"]);
    assert_eq!(v["config"]["issuer"], "https://git.example.org");

    s.cli(&["team", "add", "devs"]).unwrap();
    s.cli(&["team", "add", "ops"]).unwrap();
    let out = s
        .cli(&[
            "signin",
            "groups",
            "corp",
            "--set",
            "acme:devs=devs",
            "--set",
            "acme:ops=ops:admin",
        ])
        .unwrap();
    assert!(out.contains("acme:ops") && out.contains("admin"), "{out}");
    let v = s.json(&["signin", "groups", "corp"]);
    assert_eq!(
        v[1],
        json!({"pattern": "acme:ops", "team": "ops", "role": "admin"})
    );
    let out = s.cli(&["signin", "groups", "corp", "--clear"]).unwrap();
    assert!(out.contains("no group rules"), "{out}");

    s.cli(&["signin", "rm", "dir"]).unwrap();
    let e = s.cli(&["signin", "show", "dir"]).unwrap_err();
    assert!(e.contains("no sign-in integration dir"), "{e}");
}
