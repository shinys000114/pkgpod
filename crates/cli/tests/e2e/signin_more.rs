// SPDX-License-Identifier: AGPL-3.0-only

//! Lane e (P10c): sign-in integrations where 10b's tests did not go,
//! with the fake OpenID provider and the fake LDAP directory: team
//! places an admin set by hand, or another integration's rules gave,
//! outlive an integration's rules; a disabled user is refused before
//! anything of theirs changes; offboarding unlinks the user's accounts
//! and takes the places the rules gave, leaving those given by hand,
//! and letting the user back in brings neither back.

use reqwest::Method;
use serde_json::{Value, json};

use pkgpod_server::auth::oidc::testutil::Idp;
use pkgpod_server::sso::ldap::testutil::{Mode, fake};

use crate::common::*;

/// The teams `user` is in: each team, the role, and what put them there
/// (an integration's name, or "hand").
fn places(s: &Server, user: &str) -> Vec<String> {
    db_rows(
        s,
        &format!(
            "SELECT t.name, m.role, coalesce(i.name, 'hand') FROM team_members m
             JOIN teams t ON t.id = m.team JOIN users u ON u.id = m.user
             LEFT JOIN idps i ON i.id = m.source WHERE u.name = '{user}' ORDER BY t.name"
        ),
    )
}

/// A sign-in through integration `name` as account `sub` (user name
/// `user` there) in `groups`, which gets in: the session cookie.
fn signs_in(s: &Server, idp: &Idp, name: &str, sub: &str, user: &str, groups: Value) -> String {
    let claims = json!({"sub": sub, "preferred_username": user, "groups": groups});
    let (st, page, h) = sso_sign_in(s, idp, name, claims);
    assert_eq!(st, 200, "{user} through {name}: {page}");
    cookie_set(&h, "pkgpod_session").expect("a session")
}

/// Account `sub` of integration `name` linked by `user` (password
/// `{user}-password`) from a console session of theirs.
fn link(s: &Server, idp: &Idp, name: &str, user: &str, sub: &str) {
    let (_, sid, _) = console_login(s, user, &format!("{user}-password"));
    let me = format!("pkgpod_session={sid}");
    let (to, flow) = sso_begin(s, &format!("/login/sso/{name}?link=1"), &me);
    let claims = json!({"sub": sub, "preferred_username": user});
    let (st, page, _) = sso_back(s, idp, name, &to, &flow, claims);
    assert_eq!(st, 200, "{user} linking {name}: {page}");
}

/// The console's login form sent with `user` and `password`: its status
/// and the session cookie it set, if one.
fn form(s: &Server, user: &str, password: &str) -> (u16, Option<String>) {
    let c = plain_browser();
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = cookie_set(r.headers(), "pkgpod_login").unwrap();
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[("user", user), ("password", password), ("csrf", &lc)])
        .send()
        .unwrap();
    (
        r.status().as_u16(),
        cookie_set(r.headers(), "pkgpod_session"),
    )
}

/// The fake LDAP directory (alice, password hello123; bob, bob12345)
/// as the server's integration dir, making users: how many binds it
/// has been asked for, now.
fn directory(s: &Server) -> impl Fn() -> usize {
    let (url, seen) = fake(Mode::Answer);
    s.pkgpod(&format!(
        "signin add dir --kind ldap --auto-signup true --config ldap.url={url} \
         --config ldap.plain=true --config ldap.user_dn=uid={{user}},ou=people,dc=example,dc=org"
    ));
    move || seen.lock().unwrap().binds.len()
}

/// An integration's rules change only the places they gave: one whose
/// role an admin changed is set by hand from then on (the next
/// sign-ins, an empty list of groups too, leave it); one put in a team
/// by hand before linking is neither raised nor taken out; a place
/// another integration's rules gave is that one's alone.
#[test]
fn signin_places_set_by_hand_outlive_the_rules() {
    let s = Server::start();
    let corp = oidc_signin(&s, "corp", true);
    for t in ["devs", "ops"] {
        s.pkgpod(&format!("team add {t}"));
    }
    s.pkgpod(
        "signin groups corp --set acme:devs=devs --set acme:ops=ops --set acme:leads=ops:admin",
    );
    signs_in(
        &s,
        &corp,
        "corp",
        "c-1",
        "carol",
        json!(["acme:devs", "acme:ops"]),
    );
    assert_eq!(places(&s, "carol"), ["devs member corp", "ops member corp"]);
    // An admin makes her devs' admin.
    s.pkgpod("team admin devs carol");
    assert_eq!(places(&s, "carol"), ["devs admin hand", "ops member corp"]);
    signs_in(&s, &corp, "corp", "c-1", "carol", json!(["acme:ops"]));
    assert_eq!(places(&s, "carol"), ["devs admin hand", "ops member corp"]);
    signs_in(&s, &corp, "corp", "c-1", "carol", json!([]));
    assert_eq!(places(&s, "carol"), ["devs admin hand"]);
    // Back in ops by the rule, then joined to it by hand: the hand's.
    signs_in(&s, &corp, "corp", "c-1", "carol", json!(["acme:ops"]));
    s.pkgpod("team join ops carol");
    assert_eq!(places(&s, "carol"), ["devs admin hand", "ops member hand"]);
    signs_in(&s, &corp, "corp", "c-1", "carol", json!([]));
    assert_eq!(places(&s, "carol"), ["devs admin hand", "ops member hand"]);

    // dave, in ops by hand, then linked.
    s.add_user("dave", &[]);
    s.pkgpod("team join ops dave");
    link(&s, &corp, "corp", "dave", "d-1");
    signs_in(&s, &corp, "corp", "d-1", "dave", json!(["acme:leads"]));
    assert_eq!(places(&s, "dave"), ["ops member hand"]);
    signs_in(&s, &corp, "corp", "d-1", "dave", json!([]));
    assert_eq!(places(&s, "dave"), ["ops member hand"]);

    // erin, linked to corp and to other, whose rules give ops.
    let other = oidc_signin(&s, "other", false);
    s.pkgpod("signin groups other --set x:ops=ops");
    s.add_user("erin", &[]);
    link(&s, &corp, "corp", "erin", "e-1");
    link(&s, &other, "other", "erin", "x-1");
    signs_in(&s, &other, "other", "x-1", "erin", json!(["x:ops"]));
    signs_in(&s, &corp, "corp", "e-1", "erin", json!(["acme:devs"]));
    assert_eq!(places(&s, "erin"), ["devs member corp", "ops member other"]);
    signs_in(&s, &corp, "corp", "e-1", "erin", json!([]));
    assert_eq!(places(&s, "erin"), ["ops member other"]);
    signs_in(&s, &other, "other", "x-1", "erin", json!([]));
    assert_eq!(places(&s, "erin"), Vec::<String>::new());
    let by = db_rows(
        &s,
        "SELECT DISTINCT actor FROM audit WHERE action = 'team member' AND detail LIKE '%erin%' \
         ORDER BY actor",
    );
    assert_eq!(by, ["signin:corp", "signin:other"]);
}

/// A disabled user is refused at the callback before anything of
/// theirs changes: no session, no new user (auto_signup), their teams
/// not set by the groups; a link begun before an admin disabled the
/// user links nothing. Let back in, the rules apply again. An LDAP
/// directory's disabled user is refused before the directory is asked.
#[test]
fn signin_a_disabled_user_is_refused_before_anything_changes() {
    let s = Server::start();
    let corp = oidc_signin(&s, "corp", true);
    s.pkgpod("team add devs");
    s.pkgpod("signin groups corp --set acme:devs=devs");
    signs_in(&s, &corp, "corp", "c-1", "carol", json!(["acme:devs"]));
    assert_eq!(places(&s, "carol"), ["devs member corp"]);
    let users = db_rows(&s, "SELECT count(*) FROM users");
    s.pkgpod("user set carol --disabled true");
    let claims = json!({"sub": "c-1", "preferred_username": "carol", "groups": []});
    let (st, page, h) = sso_sign_in(&s, &corp, "corp", claims);
    assert_eq!(st, 403, "{page}");
    assert!(page.contains("Your account is disabled"), "{page}");
    assert_eq!(cookie_set(&h, "pkgpod_session"), None);
    assert_eq!(places(&s, "carol"), ["devs member corp"], "not synced");
    assert_eq!(db_rows(&s, "SELECT count(*) FROM users"), users);

    // A link begun by dave, disabled before the provider sends him back.
    s.add_user("dave", &[]);
    let (_, sid, _) = console_login(&s, "dave", "dave-password");
    let me = format!("pkgpod_session={sid}");
    let (to, flow) = sso_begin(&s, "/login/sso/corp?link=1", &me);
    s.pkgpod("user set dave --disabled true");
    let claims = json!({"sub": "d-1", "preferred_username": "dave"});
    let (st, page, _) = sso_back(&s, &corp, "corp", &to, &flow, claims);
    assert_eq!(st, 403, "{page}");
    assert!(page.contains("disabled"), "{page}");
    let linked = "SELECT count(*) FROM identities x JOIN users u ON u.id = x.user \
                  WHERE u.name = 'dave'";
    assert_eq!(db_rows(&s, linked), ["0"]);

    // Let back in: the rules apply again.
    s.pkgpod("user set carol --disabled false");
    signs_in(&s, &corp, "corp", "c-1", "carol", json!([]));
    assert_eq!(places(&s, "carol"), Vec::<String>::new());

    // bob, the directory's, disabled.
    let binds = directory(&s);
    assert_eq!(form(&s, "bob", "bob12345").0, 303, "made");
    s.pkgpod("user set bob --disabled true");
    let n = binds();
    assert_eq!(form(&s, "bob", "bob12345"), (200, None));
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&json!({"user": "bob", "password": "bob12345"}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401, "{}", r.text().unwrap());
    assert_eq!(binds(), n, "the directory was asked");
}

/// Offboarding: the plan names the user's linked accounts (an OpenID
/// provider's, a directory's) and the places the rules gave; applied,
/// they are gone with the tokens (a master token's host token too) and
/// the session, and a place given by hand stays. The provider's account
/// no longer signs in (its user name is taken now), nor the directory's
/// password; letting the user back in brings none of it back.
#[test]
fn offboard_unlinks_and_takes_the_places_rules_gave() {
    let s = Server::start();
    s.add_repo("hello files");
    s.upload_text("hello", "a.txt", "a");
    let corp = oidc_signin(&s, "corp", true);
    for t in ["devs", "hand"] {
        s.pkgpod(&format!("team add {t}"));
    }
    s.pkgpod("signin groups corp --set acme:devs=devs");
    let sid = signs_in(&s, &corp, "corp", "c-1", "carol", json!(["acme:devs"]));
    s.pkgpod("team join hand carol");
    s.pkgpod("grant set hello user:carol read");
    let carol = console_of(&s, &sid);
    let v: Value = carol
        .post("/api/v1/tokens")
        .json(&json!({"name": "fleet", "kind": "master", "repos": ["hello"]}))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let master = v["token"].as_str().unwrap_or_else(|| panic!("{v}"));
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/tokens/host", s.api))
        .bearer_auth(master)
        .json(&json!({"host": "web1"}))
        .send()
        .unwrap();
    let v: Value = r.json().unwrap();
    let host = v["token"].as_str().unwrap_or_else(|| panic!("{v}"));
    let file = || get(&s.url("/hello/a.txt"), Some(("token", host))).0;
    assert_eq!(file(), 200);
    // bob, the directory's.
    let binds = directory(&s);
    assert_eq!(form(&s, "bob", "bob12345").0, 303, "made");

    let pw = admin_password(&s);
    let plan = |user: &str| {
        let path = format!("/api/v1/users/{user}/offboard");
        let (st, v, _) = call(&s, Method::GET, &path, As::User("admin", &pw), Value::Null);
        assert_eq!(st, 200, "{v}");
        v
    };
    let p = plan("carol");
    assert_eq!(p["identities"], json!(["corp carol"]), "{p}");
    assert_eq!(p["teams"], json!(["devs"]), "{p}");
    assert_eq!(p["tokens"], json!(["web1 (host)", "fleet (master)"]), "{p}");
    assert_eq!(p["sessions"], 1, "{p}");
    assert_eq!(plan("bob")["identities"], json!(["dir bob"]));
    for u in ["carol", "bob"] {
        let out = s.pkgpod(&format!("user offboard {u} --yes"));
        assert!(out.contains(&format!("offboarded {u}")), "{out}");
    }
    assert_eq!(places(&s, "carol"), ["hand member hand"]);
    let linked = "SELECT count(*) FROM identities x JOIN users u ON u.id = x.user \
                  WHERE u.name IN ('carol', 'bob')";
    assert_eq!(db_rows(&s, linked), ["0"]);
    assert_eq!(file(), 401);
    assert_eq!(carol.get("/account").send().unwrap().status().as_u16(), 303);

    // Let back in: none of it comes back.
    for u in ["carol", "bob"] {
        s.pkgpod(&format!("user set {u} --disabled false"));
    }
    let claims = json!({"sub": "c-1", "preferred_username": "carol", "groups": ["acme:devs"]});
    let (st, page, h) = sso_sign_in(&s, &corp, "corp", claims);
    assert_eq!(st, 403, "{page}");
    assert!(page.contains("the user name carol is taken here"), "{page}");
    assert_eq!(cookie_set(&h, "pkgpod_session"), None);
    assert_eq!(places(&s, "carol"), ["hand member hand"]);
    assert_eq!(file(), 401);
    let n = binds();
    assert_eq!(form(&s, "bob", "bob12345"), (200, None));
    assert_eq!(binds(), n, "no account of his there to ask");
}
