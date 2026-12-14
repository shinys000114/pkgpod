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
    s.cli(&[
        "settings",
        "set",
        "--console-url",
        "https://pkg.example.org",
    ])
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
    s.cli(&["team", "create", "devs"]).unwrap();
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
    s.cli(&[
        "settings",
        "set",
        "--console-url",
        "https://pkg.example.org",
    ])
    .unwrap();
    let out = s
        .cli_in(
            &[
                "signin",
                "create",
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
                "create",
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
            "create",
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

    s.cli(&["team", "create", "devs"]).unwrap();
    s.cli(&["team", "create", "ops"]).unwrap();
    let out = s
        .cli(&[
            "signin",
            "group",
            "set",
            "corp",
            "acme:devs=devs",
            "acme:ops=ops:admin",
        ])
        .unwrap();
    assert!(out.contains("acme:ops") && out.contains("admin"), "{out}");
    let v = s.json(&["signin", "group", "list", "corp"]);
    assert_eq!(
        v[1],
        json!({"pattern": "acme:ops", "team": "ops", "role": "admin"})
    );
    let out = s.cli(&["signin", "group", "delete", "corp", "-y"]).unwrap();
    assert!(out.contains("no group rules"), "{out}");

    s.cli(&["signin", "delete", "dir", "-y"]).unwrap();
    let e = s.cli(&["signin", "show", "dir"]).unwrap_err();
    assert!(e.contains("no sign-in integration dir"), "{e}");
}

// ---- signing in at the console through an integration ----

use pkgpod_server::auth::oidc::testutil::Idp;

/// A server whose console is at its own address, and integration corp
/// of a fake OpenID provider whose groups are in the claim `groups`.
fn with_idp(auto_signup: bool) -> (Server, Idp) {
    let s = Server::start();
    s.cli(&["settings", "set", "--console-url", &s.api])
        .unwrap();
    let idp = Idp::new("pkgpod", "hello-secret", &[]);
    let pw = admin_password(&s);
    let corp = json!({"name": "corp", "kind": "oidc", "secret": "hello-secret",
                      "auto_signup": auto_signup,
                      "config": {"client_id": "pkgpod", "issuer": idp.url,
                                 "groups_claim": "groups"}});
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/signin",
        As::User("admin", &pw),
        corp,
    );
    assert_eq!(st, 201, "{v}");
    (s, idp)
}

/// A browser of its own: no redirects followed, its cookies sent as
/// given.
fn browser() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The value of cookie `name` an answer sets, with its attributes.
fn set_cookie(h: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    h.get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&format!("{name}=")).map(String::from))
}

/// A sign-in begun at `path` with `cookie` sent: the provider's address
/// the browser is sent to, and the flow cookie's value.
fn begin(s: &Server, path: &str, cookie: &str) -> (String, String) {
    let r = browser()
        .get(format!("{}{path}", s.api))
        .header("cookie", cookie)
        .send()
        .unwrap();
    let h = r.headers().clone();
    assert_eq!(r.status().as_u16(), 303, "{path}: {}", r.text().unwrap());
    let to = h["location"].to_str().unwrap().to_string();
    let flow = set_cookie(&h, "pkgpod_sso").expect("a flow cookie");
    for want in ["Path=/;", "HttpOnly", "SameSite=Lax", "Max-Age=600"] {
        assert!(flow.contains(want), "{flow}");
    }
    assert!(!flow.contains("Secure"), "{flow}");
    (to, flow.split(';').next().unwrap().to_string())
}

/// The provider's sending the browser back (with flow cookie `flow`;
/// empty: none), the user having agreed at `to` as `claims` say.
fn back(s: &Server, idp: &Idp, to: &str, claims: Value, flow: &str) -> (u16, String, Hdrs) {
    let code = idp.consent(to, claims.clone(), json!({"sub": claims["sub"]}));
    let state = to
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let mut r = browser().get(format!(
        "{}/login/sso/corp/callback?code={code}&state={state}",
        s.api
    ));
    if !flow.is_empty() {
        r = r.header("cookie", format!("pkgpod_sso={flow}"));
    }
    let r = r.send().unwrap();
    let (st, h) = (r.status().as_u16(), r.headers().clone());
    (st, r.text().unwrap(), h)
}

type Hdrs = reqwest::header::HeaderMap;

/// A whole sign-in as `claims` say: the callback's answer.
fn sign_in(s: &Server, idp: &Idp, claims: Value) -> (u16, String, Hdrs) {
    let (to, flow) = begin(s, "/login/sso/corp", "");
    back(s, idp, &to, claims, &flow)
}

/// The session cookie a callback set, as a browser sends it back.
fn session_of(h: &Hdrs) -> String {
    let c = set_cookie(h, "pkgpod_session").expect("a session cookie");
    assert!(
        c.contains("SameSite=Strict") && c.contains("HttpOnly"),
        "{c}"
    );
    format!("pkgpod_session={}", c.split(';').next().unwrap())
}

/// A session's CSRF token, from the home page.
fn csrf_of(s: &Server, sid: &str) -> String {
    let home = browser()
        .get(format!("{}/", s.api))
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let csrf = home
        .split("\"X-CSRF-Token\": \"")
        .nth(1)
        .expect("signed in");
    csrf.split('"').next().unwrap().to_string()
}

/// A query's rows, each its columns joined by spaces.
fn rows(s: &Server, q: &str) -> Vec<String> {
    let c = rusqlite::Connection::open(s.dir.path().join("data/pkgpod.db")).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    let mut st = c.prepare(q).unwrap();
    let n = st.column_count();
    st.query_map([], |r| {
        Ok((0..n)
            .map(|i| match r.get_ref(i).unwrap() {
                rusqlite::types::ValueRef::Null => "null".to_string(),
                rusqlite::types::ValueRef::Integer(x) => x.to_string(),
                rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                _ => "?".to_string(),
            })
            .collect::<Vec<_>>()
            .join(" "))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// A user linked at the console, then signing in with the account: a
/// full session (method sso) set by a page that moves on, same-site, to
/// where they were going; a flow only the browser that began it can
/// end, once.
#[test]
fn signin_through_an_integration_at_the_console() {
    let (s, idp) = with_idp(false);
    add_users(&s, &["alice"]);
    let ann = json!({"sub": "a-1", "preferred_username": "ann"});

    // The login page offers it, as a plain link (lane a, P10c).
    let login = browser().get(format!("{}/login", s.api)).send().unwrap();
    let login = login.text().unwrap();
    assert!(
        login.contains("<a class=\"btn\" href=\"/login/sso/corp\">Continue with corp</a>"),
        "{login}"
    );
    // Lane a (P10e): where the person was going goes along; the page
    // loads no part for them.
    let r = browser()
        .get(format!("{}/login?next=/account", s.api))
        .send()
        .unwrap();
    let links = r.text().unwrap();
    assert!(
        links.contains("href=\"/login/sso/corp?next=/account\"")
            && links.contains("Continue with corp")
            && !links.contains("hx-get"),
        "{links}"
    );
    let r = browser()
        .get(format!("{}/login/sso", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404, "the part is gone");

    // No account linked: said what to do.
    let (st, page, _) = sign_in(&s, &idp, ann.clone());
    assert_eq!(st, 403, "{page}");
    assert!(
        page.contains(
            "No account is linked to this corp account. Sign in another way and link it under \
             My account."
        ),
        "{page}"
    );

    // Linking needs a session; alice links hers.
    let r = browser()
        .get(format!("{}/login/sso/corp?link=1", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let (_, sid, _) = console_login(&s, "alice", "alice-password");
    let me = format!("pkgpod_session={sid}");
    let account = browser()
        .get(format!("{}/account/linked", s.api))
        .header("cookie", &me)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        account.contains("href=\"/login/sso/corp?link=1\""),
        "{account}"
    );
    let (to, flow) = begin(&s, "/login/sso/corp?link=1", &me);
    let (st, page, _) = back(&s, &idp, &to, ann.clone(), &flow);
    assert_eq!(st, 200, "{page}");
    assert!(
        page.contains("url=/account") && page.contains("is linked"),
        "{page}"
    );
    let mine = browser()
        .get(format!("{}/api/v1/me/identities", s.api))
        .header("cookie", &me)
        .send()
        .unwrap()
        .json::<Value>()
        .unwrap();
    assert_eq!(mine[0]["integration"], "corp", "{mine}");
    assert_eq!(mine[0]["username"], "ann", "{mine}");
    assert!(
        audited_rows(&s, "alice", "identity link")
            .iter()
            .any(|d| d == "corp ann")
    );
    // The same account again, or a second one there: refused.
    let (to, flow) = begin(&s, "/login/sso/corp?link=1", &me);
    let (st, page, _) = back(&s, &idp, &to, ann.clone(), &flow);
    assert_eq!(st, 409, "{page}");

    // Signed in with it: a full session, moved on to where it was going.
    let (to, flow) = begin(&s, "/login/sso/corp?next=/account", "");
    let (st, page, h) = back(&s, &idp, &to, ann.clone(), &flow);
    assert_eq!(st, 200, "{page}");
    assert!(
        page.contains("<meta http-equiv=\"refresh\" content=\"0; url=/account\">")
            && page.contains("href=\"/account\""),
        "{page}"
    );
    let cleared = set_cookie(&h, "pkgpod_sso").unwrap();
    assert!(
        cleared.starts_with(';') && cleared.contains("Max-Age=0"),
        "{cleared}"
    );
    let sso = session_of(&h);
    let r = browser()
        .get(format!("{}/account", s.api))
        .header("cookie", &sso)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().unwrap().contains("<h1>alice</h1>"));
    let methods = rows(&s, "SELECT method, state FROM sessions");
    assert!(methods.contains(&"sso full".to_string()), "{methods:?}");
    assert!(
        audited_rows(&s, "alice", "login")
            .iter()
            .any(|d| d == "console, corp")
    );

    // A flow is the browser's that began it, and taken once.
    let (to, mine) = begin(&s, "/login/sso/corp", "");
    let (st, page, _) = back(&s, &idp, &to, ann.clone(), "");
    assert_eq!(st, 400, "{page}");
    assert!(page.contains("not begun in this browser"), "{page}");
    let (_, other) = begin(&s, "/login/sso/corp", "");
    assert_ne!(mine, other);
    let (st, _, h) = back(&s, &idp, &to, ann.clone(), &other);
    assert_eq!(st, 400);
    assert!(set_cookie(&h, "pkgpod_session").is_none());
    let (st, page, _) = back(&s, &idp, &to, ann.clone(), &mine);
    assert_eq!(st, 200, "{page}");
    let (st, _, _) = back(&s, &idp, &to, ann.clone(), &mine);
    assert_eq!(st, 400, "taken once");
    // Lane y (P10d): over https the flow cookie is __Host-, for the
    // whole host with no Domain (no sibling host plants one), and only
    // that one binds the flow there.
    let r = browser()
        .get(format!("{}/login/sso/corp", s.api))
        .header("x-forwarded-proto", "https")
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let h = r.headers().clone();
    let full = set_cookie(&h, "__Host-pkgpod_sso").expect("a __Host- flow cookie");
    let attrs: Vec<&str> = full.split(';').map(str::trim).collect();
    for want in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(attrs.contains(&want), "{full}");
    }
    assert!(!full.to_ascii_lowercase().contains("domain="), "{full}");
    assert!(set_cookie(&h, "pkgpod_sso").is_none(), "{h:?}");
    let to = h["location"].to_str().unwrap().to_string();
    let flow = attrs[0].to_string();
    let code = idp.consent(&to, ann.clone(), json!({"sub": ann["sub"]}));
    let state = to
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let callback = |cookie: &str| {
        let r = browser()
            .get(format!(
                "{}/login/sso/corp/callback?code={code}&state={state}",
                s.api
            ))
            .header("x-forwarded-proto", "https")
            .header("cookie", format!("{cookie}={flow}"))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    };
    let (st, page) = callback("pkgpod_sso");
    assert_eq!(st, 400, "a plain one is anyone's: {page}");
    let (st, page) = callback("__Host-pkgpod_sso");
    assert_eq!(st, 200, "{page}");

    // One browser's flows share its secret: two tabs both end.
    let (to1, c1) = begin(&s, "/login/sso/corp", "");
    let (to2, c2) = begin(&s, "/login/sso/corp", &format!("pkgpod_sso={c1}"));
    assert_eq!(c1, c2);
    assert_eq!(back(&s, &idp, &to1, ann.clone(), &c1).0, 200);
    assert_eq!(back(&s, &idp, &to2, ann.clone(), &c2).0, 200);

    // The provider's refusal, a disabled user: plain pages.
    let (to, flow) = begin(&s, "/login/sso/corp", "");
    let state = to
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let r = browser()
        .get(format!(
            "{}/login/sso/corp/callback?error=access_denied&state={state}",
            s.api
        ))
        .header("cookie", format!("pkgpod_sso={flow}"))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert!(
        r.text()
            .unwrap()
            .contains("corp did not sign you in: access_denied")
    );
    s.cli(&["user", "set", "alice", "--disabled", "true"])
        .unwrap();
    let (st, page, h) = sign_in(&s, &idp, ann.clone());
    assert_eq!(st, 403, "{page}");
    assert!(page.contains("Your account is disabled"), "{page}");
    assert!(set_cookie(&h, "pkgpod_session").is_none());
    // Lane y (P10d): let back in, the link kept while she was disabled
    // goes.
    let out = s
        .cli(&["user", "set", "alice", "--disabled", "false"])
        .unwrap();
    assert!(
        out.contains("1 linked account(s) of alice unlinked"),
        "{out}"
    );
    assert_eq!(sign_in(&s, &idp, ann.clone()).0, 403);

    // Linked again, unlinked (alice keeps her password), then nobody's
    // again.
    let (_, sid, csrf) = console_login(&s, "alice", "alice-password");
    let me = format!("pkgpod_session={sid}");
    let (to, flow) = begin(&s, "/login/sso/corp?link=1", &me);
    assert_eq!(back(&s, &idp, &to, ann.clone(), &flow).0, 200);
    let id = mine_id(&s, &me);
    let r = browser()
        .delete(format!("{}/api/v1/me/identities/{id}", s.api))
        .header("cookie", &me)
        .header("x-csrf-token", &csrf)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    assert_eq!(sign_in(&s, &idp, ann).0, 403);
    assert_eq!(audited_rows(&s, "alice", "identity unlink"), ["corp ann"]);

    // Turned off: offered no more.
    s.cli(&["signin", "set", "corp", "--enabled", "false"])
        .unwrap();
    let links = browser()
        .get(format!("{}/login", s.api))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(!links.contains("/login/sso/corp"), "{links}");
    let r = browser()
        .get(format!("{}/login/sso/corp", s.api))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}

/// The id of the first linked account of the session `cookie`'s user.
fn mine_id(s: &Server, cookie: &str) -> i64 {
    let v = browser()
        .get(format!("{}/api/v1/me/identities", s.api))
        .header("cookie", cookie)
        .send()
        .unwrap()
        .json::<Value>()
        .unwrap();
    v[0]["id"].as_i64().unwrap_or_else(|| panic!("{v}"))
}

/// With auto_signup, an account no user is linked to makes one of its
/// user name (with no password), unless the name is taken or not one
/// here; its only way to sign in is not unlinked but by an admin.
#[test]
fn signin_auto_signup_makes_users() {
    let (s, idp) = with_idp(true);
    let pw = admin_password(&s);
    let admin = As::User("admin", &pw);
    add_users(&s, &["alice"]);
    let (st, page, h) = sign_in(
        &s,
        &idp,
        json!({"sub": "n-1", "preferred_username": "newbie"}),
    );
    assert_eq!(st, 200, "{page}");
    let sid = session_of(&h);
    let (_, v, _) = call(&s, Method::GET, "/api/v1/users", admin, Value::Null);
    let newbie = v.as_array().unwrap().iter().find(|u| u["name"] == "newbie");
    assert_eq!(newbie.unwrap()["admin"], false, "{v}");
    assert_eq!(
        rows(&s, "SELECT password FROM users WHERE name = 'newbie'"),
        ["null"]
    );
    assert_eq!(
        audited_rows(&s, "newbie", "user create"),
        ["sign-in corp newbie"]
    );
    // Signs in as itself again; not as someone else of that name.
    let (st, page, _) = sign_in(
        &s,
        &idp,
        json!({"sub": "n-1", "preferred_username": "newbie"}),
    );
    assert_eq!(st, 200, "{page}");
    let (st, page, _) = sign_in(
        &s,
        &idp,
        json!({"sub": "n-2", "preferred_username": "alice"}),
    );
    assert_eq!(st, 403, "{page}");
    assert!(page.contains("the user name alice is taken here"), "{page}");
    let (st, page, _) = sign_in(
        &s,
        &idp,
        json!({"sub": "n-3", "preferred_username": "bad name!"}),
    );
    assert_eq!(st, 403, "{page}");
    assert!(page.contains("cannot be a user name here"), "{page}");
    assert_eq!(
        rows(&s, "SELECT count(*) FROM users WHERE name IN ('bad name!')"),
        ["0"]
    );

    // Its only way in stays.
    let me = sid.clone();
    let csrf = csrf_of(&s, sid.trim_start_matches("pkgpod_session="));
    let id = mine_id(&s, &me);
    let r = browser()
        .delete(format!("{}/api/v1/me/identities/{id}", s.api))
        .header("cookie", &me)
        .header("x-csrf-token", &csrf)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert!(r.text().unwrap().contains("only way to sign in"));

    // Server admins see and unlink it.
    let out = s.cli(&["user", "identity", "list", "newbie"]).unwrap();
    assert!(out.contains("corp") && out.contains("newbie"), "{out}");
    let v = s.json(&["user", "identity", "list", "newbie"]);
    assert_eq!(v[0]["subject"], "n-1", "{v}");
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/users/newbie/identities",
        As::User("alice", "alice-password"),
        Value::Null,
    );
    assert_eq!(st, 403);
    // Lane a (P10e): their only way in: said, not refused.
    let out = s
        .cli_said(&[
            "user",
            "identity",
            "delete",
            &id.to_string(),
            "--user",
            "newbie",
            "-y",
        ])
        .unwrap();
    assert!(
        out.contains("linked account") && out.contains("warning: newbie has no way to sign in"),
        "{out}"
    );
    let v = s.json(&["user", "identity", "list", "newbie"]);
    assert_eq!(v, json!([]));
}

/// Group rules set teams at each sign-in through the integration: added
/// with the rule's role, the role changed, taken out of teams no rule
/// gives any more; members added by hand never; nothing when the
/// provider gives no list, everything of its when it gives an empty one.
#[test]
fn signin_groups_set_teams() {
    let (s, idp) = with_idp(true);
    for t in ["devs", "ops", "hand"] {
        s.cli(&["team", "create", t]).unwrap();
    }
    s.cli(&[
        "signin",
        "group",
        "set",
        "corp",
        "acme:devs=devs",
        "acme:leads=devs:admin",
        "acme:ops=ops",
        "acme:*=hand:admin",
    ])
    .unwrap();
    let who = |groups: Value| {
        let mut c = json!({"sub": "c-1", "preferred_username": "carol"});
        if !groups.is_null() {
            c["groups"] = groups;
        }
        let (st, page, _) = sign_in(&s, &idp, c);
        assert_eq!(st, 200, "{page}");
    };
    let teams = || {
        rows(
            &s,
            "SELECT t.name, m.role, CASE WHEN m.source IS NULL THEN 'hand' ELSE 'corp' END
             FROM team_members m JOIN teams t ON t.id = m.team JOIN users u ON u.id = m.user
             WHERE u.name = 'carol' ORDER BY t.name",
        )
    };
    who(json!([]));
    s.cli(&["team", "add", "hand", "carol"]).unwrap();
    assert_eq!(teams(), ["hand member hand"]);

    who(json!(["acme:devs", "acme:ops", "other"]));
    assert_eq!(
        teams(),
        ["devs member corp", "hand member hand", "ops member corp"]
    );
    who(json!(["acme:devs", "acme:leads"]));
    assert_eq!(teams(), ["devs admin corp", "hand member hand"]);
    // No list given: as it was.
    who(Value::Null);
    assert_eq!(teams(), ["devs admin corp", "hand member hand"]);
    // An empty list: out of the teams the rules gave.
    who(json!([]));
    assert_eq!(teams(), ["hand member hand"]);

    let devs = audited_rows(&s, "devs", "team member");
    // Newest first.
    assert_eq!(devs, ["-carol", "carol admin", "+carol"], "{devs:?}");
    assert_eq!(audited_rows(&s, "ops", "team member"), ["-carol", "+carol"]);
    let by = rows(
        &s,
        "SELECT DISTINCT actor FROM audit WHERE action = 'team member' AND target = 'devs'",
    );
    assert_eq!(by, ["signin:corp"]);
}

// ---- passwords an LDAP directory checks ----

use pkgpod_server::sso::ldap::testutil::{Mode, fake};

/// A password sent with Basic: the answer's status and body.
fn basic(url: &str, user: &str, pw: &str) -> (u16, String) {
    let r = reqwest::blocking::Client::new()
        .get(url)
        .basic_auth(user, Some(pw))
        .send()
        .unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// The console's login form sent: its status, where it goes, the
/// session cookie it sets.
fn console_form(s: &Server, user: &str, pw: &str) -> (u16, String, Option<String>) {
    let c = browser();
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = set_cookie(r.headers(), "pkgpod_login").unwrap();
    let lc = lc.split(';').next().unwrap().to_string();
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[("user", user), ("password", pw), ("csrf", lc.as_str())])
        .send()
        .unwrap();
    let to = r
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let sid =
        set_cookie(r.headers(), "pkgpod_session").map(|c| c.split(';').next().unwrap().to_string());
    (r.status().as_u16(), to, sid)
}

/// An LDAP integration: a user it checks signs in with the directory's
/// password at the console (session method ldap) and at
/// POST /api/v1/login, made at their first sign-in with auto_signup and
/// put in teams by the groups; the two_factor policy asks a second
/// step. A password sent with Basic (API, serving listener) never
/// reaches the directory: an LDAP user is refused as a name no user
/// has is.
#[test]
fn signin_ldap_passwords() {
    let s = Server::start();
    let (url, seen) = fake(Mode::Answer);
    let binds = || seen.lock().unwrap().binds.len();
    s.add_repo("web files");
    s.upload_text("web", "a.txt", "a");
    s.cli(&["team", "create", "devs"]).unwrap();
    let pw = admin_password(&s);
    let dir = json!({"name": "dir", "kind": "ldap", "auto_signup": true,
                     "config": {"ldap": {"url": url, "plain": true,
                                         "user_dn": "uid={user},ou=people,dc=example,dc=org"}}});
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/signin",
        As::User("admin", &pw),
        dir,
    );
    assert_eq!(st, 201, "{v}");
    s.cli(&["signin", "group", "set", "dir", "devs=devs"])
        .unwrap();
    let me = format!("{}/api/v1/me", s.api);

    // Basic of a name no user has: refused, the directory not asked.
    for at in [me.clone(), s.url("/web/a.txt")] {
        assert_eq!(basic(&at, "alice", "hello123").0, 401, "{at}");
    }
    assert_eq!(binds(), 0);

    // A wrong password makes nobody; the right one makes alice.
    let (st, _, sid) = console_form(&s, "alice", "wrong-password");
    assert_eq!((st, sid), (200, None));
    assert_eq!(binds(), 1);
    let (st, to, sid) = console_form(&s, "alice", "hello123");
    assert_eq!((st, to.as_str()), (303, "/"));
    assert!(sid.is_some());
    assert_eq!(
        rows(
            &s,
            "SELECT password IS NULL, admin FROM users WHERE name = 'alice'"
        ),
        ["1 0"]
    );
    assert_eq!(
        rows(
            &s,
            "SELECT s.method, s.state FROM sessions s JOIN users u ON u.id = s.user
             WHERE u.name = 'alice'"
        ),
        ["ldap full"]
    );
    assert_eq!(
        audited_rows(&s, "alice", "user create"),
        ["sign-in dir alice"]
    );
    assert_eq!(audited_rows(&s, "devs", "team member"), ["+alice"]);
    let ids = s.json(&["user", "identity", "list", "alice"]);
    assert_eq!(
        ids[0]["subject"],
        pkgpod_server::sso::ldap::testutil::ALICE,
        "{ids}"
    );

    // Basic of an LDAP user: answered as Basic of a name no user has
    // (lane s, P10c: it does not tell the one from the other), the
    // directory not asked.
    let n = binds();
    let fields = |body: &str| {
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        (v["code"].clone(), v["error"].clone(), v["class"].clone())
    };
    for at in [me.clone(), s.url("/web/a.txt")] {
        let (st, body) = basic(&at, "alice", "hello123");
        let (st2, nobody) = basic(&at, "nobody", "hello123");
        assert_eq!((st, fields(&body)), (st2, fields(&nobody)), "{at}: {body}");
        assert_eq!(st, 401, "{at}: {body}");
    }
    assert_eq!(binds(), n, "Basic reached the directory");

    // The login API binds, and makes a login token.
    let login = |user: &str, pw: &str| {
        let r = reqwest::blocking::Client::new()
            .post(format!("{}/api/v1/login", s.api))
            .json(&json!({"user": user, "password": pw}))
            .send()
            .unwrap();
        (
            r.status().as_u16(),
            r.json::<Value>().unwrap_or(Value::Null),
        )
    };
    let (st, v) = login("alice", "hello123");
    assert_eq!(st, 201, "{v}");
    assert!(v["token"].is_string(), "{v}");
    assert_eq!(binds(), n + 1);
    assert_eq!(login("alice", "bob12345").0, 401);

    // Its password stays the directory's: none is set here.
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/me/password", s.api))
        .bearer_auth(v["token"].as_str().unwrap())
        .json(&json!({"old": "hello123", "new": "a-local-password"}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert_eq!(
        rows(
            &s,
            "SELECT password IS NULL FROM users WHERE name = 'alice'"
        ),
        ["1"]
    );

    // The policy asks a second step of whom it covers.
    s.cli(&["settings", "set", "--two-factor", "everyone"])
        .unwrap();
    let (st, v) = login("alice", "hello123");
    assert_eq!(
        (st, &v["code"]),
        (403, &json!("second_factor_setup")),
        "{v}"
    );
    let (st, to, sid) = console_form(&s, "alice", "hello123");
    assert_eq!((st, to.as_str()), (303, "/login/second"));
    assert!(sid.is_some());
    assert!(
        rows(
            &s,
            "SELECT s.method, s.state FROM sessions s JOIN users u ON u.id = s.user
             WHERE u.name = 'alice'"
        )
        .contains(&"ldap enroll".to_string())
    );
    s.cli(&["settings", "set", "--two-factor", "off"]).unwrap();

    // Without auto_signup, a name no user has stays nobody's.
    s.cli(&["signin", "set", "dir", "--auto-signup", "false"])
        .unwrap();
    let (st, _, sid) = console_form(&s, "bob", "bob12345");
    assert_eq!((st, sid), (200, None));
    assert_eq!(
        rows(&s, "SELECT count(*) FROM users WHERE name = 'bob'"),
        ["0"]
    );
    // Turned off, alice's directory is not asked.
    s.cli(&["signin", "set", "dir", "--enabled", "false"])
        .unwrap();
    let n = binds();
    let (st, _, sid) = console_form(&s, "alice", "hello123");
    assert_eq!((st, sid), (200, None));
    assert_eq!(binds(), n);
}
