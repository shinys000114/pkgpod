// SPDX-License-Identifier: AGPL-3.0-only

//! Lane e (P10c): sign-in integrations where 10b's tests did not go,
//! with the fake OpenID provider and the fake LDAP directory: team
//! places an admin set by hand, or another integration's rules gave,
//! outlive an integration's rules; a disabled user is refused before
//! anything of theirs changes; offboarding keeps the user's accounts
//! linked while they are locked out (lane y, P10d: no new user is made
//! of one) and takes the places the rules gave, leaving those given by
//! hand; letting the user back in unlinks the accounts and brings
//! neither back. With no group rule left, a sign-in takes out the
//! places the rules gave.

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
/// user links nothing, even after they are let back in. Let back in,
/// their link is gone. An LDAP directory's disabled user is refused
/// before the directory is asked.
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

    // A link begun by dave, disabled before the provider sends him back
    // (lane y, P10d): the flow goes with the disabling, so it links
    // nothing, even once he is let back in.
    s.add_user("dave", &[]);
    let (_, sid, _) = console_login(&s, "dave", "dave-password");
    let me = format!("pkgpod_session={sid}");
    let (to, flow) = sso_begin(&s, "/login/sso/corp?link=1", &me);
    s.pkgpod("user set dave --disabled true");
    s.pkgpod("user set dave --disabled false");
    let claims = json!({"sub": "d-1", "preferred_username": "dave"});
    let (st, page, _) = sso_back(&s, &corp, "corp", &to, &flow, claims);
    assert_eq!(st, 400, "{page}");
    assert!(page.contains("not begun in this browser"), "{page}");
    let linked = "SELECT count(*) FROM identities x JOIN users u ON u.id = x.user \
                  WHERE u.name = 'dave'";
    assert_eq!(db_rows(&s, linked), ["0"]);

    // Let back in (lane y, P10d): her link kept while she was disabled
    // goes, and with it signing in through corp, under that name.
    s.pkgpod("user set carol --disabled false");
    let claims = json!({"sub": "c-1", "preferred_username": "carol", "groups": []});
    let (st, page, _) = sso_sign_in(&s, &corp, "corp", claims);
    assert_eq!(st, 403, "{page}");
    assert!(page.contains("the user name carol is taken here"), "{page}");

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
/// the places go with the tokens (a master token's host token too) and
/// the session, and a place given by hand stays. Lane y (P10d): the
/// links stay while the user is locked out, so the provider's account
/// is refused as a disabled user's, and makes no new user where the
/// integration lets new people in (alice, whose name there is not hers
/// here), nor does the directory's password. Letting the user back in
/// unlinks them, and brings none of it back.
#[test]
fn offboard_keeps_links_until_let_back_in_and_takes_the_places_rules_gave() {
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
    // alice, made by an admin, linked as asmith there.
    s.add_user("alice", &[]);
    let (_, asid, _) = console_login(&s, "alice", "alice-password");
    let (to, flow) = sso_begin(
        &s,
        "/login/sso/corp?link=1",
        &format!("pkgpod_session={asid}"),
    );
    let asmith = json!({"sub": "a-1", "preferred_username": "asmith", "groups": ["acme:devs"]});
    let (st, page, _) = sso_back(&s, &corp, "corp", &to, &flow, asmith.clone());
    assert_eq!(st, 200, "{page}");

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
    assert!(
        p["summary"]
            .as_str()
            .unwrap()
            .contains("keep 1 linked account(s) until let back in"),
        "{p}"
    );
    // A device code carol approved and nobody took yet, and a link she
    // began: they would pay out after she is let back in.
    sql(
        &s,
        "INSERT INTO device_codes (hash, user_code, name, state, user, created, expires)
           SELECT x'01', 'BCDF-GHJK', 'laptop', 'approved', id, 0, 4000000000
           FROM users WHERE name = 'carol';
         INSERT INTO login_flows (state, idp, nonce, verifier, purpose, user, created, expires)
           SELECT 'st', i.id, 'n', 'v', 'link', u.id, 0, 4000000000
           FROM users u, idps i WHERE u.name = 'carol' AND i.name = 'corp';",
    );
    let pending = "SELECT (SELECT count(*) FROM device_codes) + (SELECT count(*) FROM login_flows \
                   WHERE user IS NOT NULL)";
    assert_eq!(db_rows(&s, pending), ["2"]);
    for u in ["carol", "bob", "alice"] {
        let out = s.pkgpod(&format!("user offboard {u} --yes"));
        assert!(out.contains(&format!("offboarded {u}")), "{out}");
    }
    assert_eq!(places(&s, "carol"), ["hand member hand"]);
    let linked = "SELECT count(*) FROM identities x JOIN users u ON u.id = x.user \
                  WHERE u.name IN ('carol', 'bob', 'alice')";
    assert_eq!(db_rows(&s, linked), ["3"], "kept while locked out");
    assert_eq!(db_rows(&s, pending), ["0"]);
    assert_eq!(file(), 401);
    assert_eq!(carol.get("/account").send().unwrap().status().as_u16(), 303);
    // Their accounts there sign in nobody, and make nobody.
    let users = db_rows(&s, "SELECT count(*) FROM users");
    for (who, claims) in [
        (
            "carol",
            json!({"sub": "c-1", "preferred_username": "carol"}),
        ),
        ("alice", asmith),
    ] {
        let (st, page, h) = sso_sign_in(&s, &corp, "corp", claims);
        assert_eq!(st, 403, "{who}: {page}");
        assert!(page.contains("Your account is disabled"), "{who}: {page}");
        assert_eq!(cookie_set(&h, "pkgpod_session"), None);
    }
    assert_eq!(db_rows(&s, "SELECT count(*) FROM users"), users);
    assert!(db_rows(&s, "SELECT name FROM users WHERE name = 'asmith'").is_empty());
    assert_eq!(places(&s, "alice"), Vec::<String>::new());
    let n = binds();
    assert_eq!(form(&s, "bob", "bob12345"), (200, None));
    assert_eq!(form(&s, "Bob", "bob12345"), (200, None));
    assert_eq!(db_rows(&s, "SELECT count(*) FROM users"), users);
    assert_eq!(binds(), n + 1, "Bob is asked of the directory, bob not");

    // Let back in: the links go, and none of it comes back.
    for u in ["carol", "bob"] {
        s.pkgpod(&format!("user set {u} --disabled false"));
    }
    assert_eq!(db_rows(&s, linked), ["1"], "alice's alone");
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

/// Lane y (P10d): with its last group rule removed, an integration's
/// next sign-in that reads a list of groups takes the person out of the
/// teams its rules gave, as removing one rule of several does; one with
/// no list leaves them, and a place given by hand stays.
#[test]
fn signin_the_last_rule_removed_takes_its_places_out() {
    let s = Server::start();
    let corp = oidc_signin(&s, "corp", true);
    for t in ["devs", "hand"] {
        s.pkgpod(&format!("team add {t}"));
    }
    s.pkgpod("signin groups corp --set acme:devs=devs");
    signs_in(&s, &corp, "corp", "c-1", "carol", json!(["acme:devs"]));
    s.pkgpod("team join hand carol");
    assert_eq!(
        places(&s, "carol"),
        ["devs member corp", "hand member hand"]
    );
    s.pkgpod("signin groups corp --clear");
    let none = json!({"sub": "c-1", "preferred_username": "carol"});
    let (st, page, _) = sso_sign_in(&s, &corp, "corp", none);
    assert_eq!(st, 200, "{page}");
    assert_eq!(
        places(&s, "carol"),
        ["devs member corp", "hand member hand"]
    );
    signs_in(&s, &corp, "corp", "c-1", "carol", json!(["acme:devs"]));
    assert_eq!(places(&s, "carol"), ["hand member hand"]);
    let rows = db_rows(
        &s,
        "SELECT actor || ' ' || detail FROM audit WHERE action = 'team member' \
         AND detail = '-carol'",
    );
    assert_eq!(rows, ["signin:corp -carol"]);
}

/// Lane y (P10d): sign-ins under way are capped per client address
/// (behind a trusted proxy), so a client that begins many pushes out
/// its own oldest flow, not another client's.
#[test]
fn signin_flows_are_capped_per_client_address() {
    let s = Server::start();
    let corp = oidc_signin(&s, "corp", true);
    s.pkgpod("settings --trusted-proxies 127.0.0.1");
    let begin = |from: &str| {
        let r = plain_browser()
            .get(format!("{}/login/sso/corp", s.api))
            .header("x-forwarded-for", from)
            .send()
            .unwrap();
        let h = r.headers().clone();
        assert_eq!(r.status().as_u16(), 303, "{}", r.text().unwrap());
        let to = h["location"].to_str().unwrap().to_string();
        (to, cookie_set(&h, "pkgpod_sso").expect("a flow cookie"))
    };
    let (other_to, other) = begin("198.51.100.2");
    let (first_to, first) = begin("198.51.100.1");
    for _ in 0..50 {
        begin("198.51.100.1");
    }
    let claims = json!({"sub": "c-1", "preferred_username": "carol"});
    let (st, page, _) = sso_back(&s, &corp, "corp", &first_to, &first, claims.clone());
    assert_eq!(st, 400, "{page}");
    assert!(page.contains("not begun in this browser"), "{page}");
    let (st, page, _) = sso_back(&s, &corp, "corp", &other_to, &other, claims);
    assert_eq!(st, 200, "{page}");
    let kept = "SELECT count(*) FROM login_flows WHERE addr = '198.51.100.1'";
    assert_eq!(db_rows(&s, kept), ["50"]);
}

/// Lane y (P10d): the access review shows the address a token was last
/// used from to server admins alone, as People does, whatever they
/// review; a repository's admin sees the token without it.
#[test]
fn access_review_shows_addresses_to_server_admins_alone() {
    let s = Server::start();
    s.add_repo("hello files");
    s.add_user("lead", &[("hello", "admin")]);
    s.add_user("dev", &[("hello", "write")]);
    let (st, v, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens",
        As::User("dev", "dev-password"),
        json!({"name": "ci", "repos": ["hello"]}),
    );
    assert_eq!(st, 201, "{v}");
    sql(
        &s,
        "UPDATE tokens SET used = 1700000000, used_addr = '198.51.100.7' WHERE name = 'ci'",
    );
    let pw = admin_password(&s);
    let detail = |who: As, path: &str| {
        let (st, v, _) = call(&s, Method::GET, path, who, Value::Null);
        assert_eq!(st, 200, "{v}");
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "token" && i["subject"] == "dev/ci")
            .unwrap_or_else(|| panic!("{v}"))["detail"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let at = "/api/v1/access-review?repo=hello";
    let lead = detail(As::User("lead", "lead-password"), at);
    assert!(!lead.contains("198.51.100.7"), "{lead}");
    for path in [at, "/api/v1/access-review"] {
        let all = detail(As::User("admin", &pw), path);
        assert!(all.contains("last from 198.51.100.7"), "{path}: {all}");
    }
}

/// Lane y (P10d): unlinking one's linked account through a token takes
/// one of role admin that names no repository; the one `pkgpod login`
/// makes (it writes) unlinks nothing.
#[test]
fn signin_a_limited_token_unlinks_nothing() {
    let s = Server::start();
    s.add_repo("hello files");
    let corp = oidc_signin(&s, "corp", false);
    s.add_user("alice", &[("hello", "write")]);
    link(&s, &corp, "corp", "alice", "a-1");
    let id = db_rows(&s, "SELECT id FROM identities")[0].clone();
    let token = |body: Value| {
        let (st, v, _) = call(
            &s,
            Method::POST,
            "/api/v1/tokens",
            As::User("alice", "alice-password"),
            body,
        );
        assert_eq!(st, 201, "{v}");
        v["token"].as_str().unwrap().to_string()
    };
    let path = format!("/api/v1/me/identities/{id}");
    let unlink = |t: &str| call(&s, Method::DELETE, &path, As::Token(t), Value::Null);
    for t in [
        token(json!({"name": "w", "role": "write"})),
        token(json!({"name": "r", "repos": ["hello"]})),
        token(json!({"name": "a1", "role": "admin", "repos": ["hello"]})),
    ] {
        let (st, v, _) = unlink(&t);
        assert_eq!(st, 403, "{v}");
        assert!(v.to_string().contains("token of role admin"), "{v}");
    }
    assert_eq!(db_rows(&s, "SELECT count(*) FROM identities"), ["1"]);
    let (st, v, _) = unlink(&token(json!({"name": "a", "role": "admin"})));
    assert_eq!(st, 204, "{v}");
    assert_eq!(db_rows(&s, "SELECT count(*) FROM identities"), ["0"]);
}

/// Lane a (P10e): with auto sign-up off, a signed-in person links their
/// directory entry under My account by its name and password there. A
/// wrong password counts with the login form's guesses at that name;
/// an entry linked to someone else, and a second one there, are
/// refused. They then sign in with the directory's password: linking
/// asks for their password here and drops it (their sessions end, their
/// tokens stay); a wrong one, or a wrong one at the directory, changes
/// nothing. One with no password here is asked none.
#[test]
fn signin_a_directory_entry_is_linked_without_auto_signup() {
    let s = Server::start();
    let (url, seen) = fake(Mode::Answer);
    s.pkgpod(&format!(
        "signin add dir --kind ldap --config ldap.url={url} --config ldap.plain=true \
         --config ldap.user_dn=uid={{user}},ou=people,dc=example,dc=org"
    ));
    let binds = move || seen.lock().unwrap().binds.len();
    for u in ["carol", "dave", "erin"] {
        s.add_user(u, &[]);
    }
    // The directory alone lets nobody in.
    assert_eq!(form(&s, "alice", "hello123"), (200, None));
    assert_eq!(binds(), 0);

    let link = |c: &Console, user: &str, password: &str, old: &str| {
        c.send(
            "/c/me/directory/dir",
            &[("user", user), ("password", password), ("old", old)],
        )
    };
    let (st, _, _) = call(
        &s,
        Method::POST,
        "/api/v1/tokens",
        As::User("carol", "carol-password"),
        json!({"name": "ci"}),
    );
    assert_eq!(st, 201);
    let tokens = "SELECT count(*) FROM tokens t JOIN users u ON u.id = t.user \
                  WHERE u.name = 'carol'";
    let carol = Console::login(&s, "carol", "carol-password");
    let page = carol.text("/account");
    assert!(
        page.contains("data-modal=\"m-dir-1\">Link dir…</button>")
            && page.contains("hx-post=\"/c/me/directory/dir\"")
            && page.contains("Linking drops your password here, and you log in again.")
            && page.contains(
                "<span>Your current password here</span><input class=\"in\" \
                 type=\"password\" name=\"old\""
            ),
        "{page}"
    );
    let said = link(&carol, "alice", "wrong-password", "carol-password");
    assert!(
        said.contains("dir does not know that user name and password"),
        "{said}"
    );
    let said = carol.send(
        "/c/me/directory/nodir",
        &[("user", "alice"), ("password", "hello123")],
    );
    assert!(said.contains("no directory nodir"), "{said}");
    // A wrong password here links nothing, and keeps the session.
    let said = link(&carol, "alice", "hello123", "wrong-password");
    assert!(said.contains("current password is wrong"), "{said}");
    assert_eq!(db_rows(&s, "SELECT count(*) FROM identities"), ["0"]);
    assert!(carol.text("/account").contains("Link dir…"));
    assert!(form(&s, "carol", "carol-password").1.is_some());
    let r = carol
        .post("/c/me/directory/dir")
        .form(&[
            ("user", "alice"),
            ("password", "hello123"),
            ("old", "carol-password"),
        ])
        .send()
        .unwrap();
    assert_eq!(r.headers()["hx-redirect"], "/login");
    let said = r.text().unwrap();
    assert!(
        said.contains("Linked your dir account alice. Log in again with your dir password."),
        "{said}"
    );
    assert_eq!(audited_rows(&s, "carol", "identity link"), ["dir alice"]);
    assert_eq!(
        audited_rows(&s, "carol", "password"),
        ["dropped: signs in through dir"]
    );
    // Her password here is gone, her sessions with it; the directory's
    // signs her in, and her token stays.
    assert_eq!(db_rows(&s, tokens), ["1"]);
    assert!(!carol.text("/account").contains("Linked accounts"));
    assert_eq!(form(&s, "carol", "carol-password"), (200, None));
    assert!(form(&s, "carol", "hello123").1.is_some());
    let carol = Console::login(&s, "carol", "hello123");
    let page = carol.text("/account");
    assert!(!page.contains("m-dir-"), "linked: offered no more");
    assert!(page.contains("<td class=\"name\">dir</td><td>alice</td>"));
    let said = link(&carol, "bob", "bob12345", "");
    assert!(
        said.contains("Your account is linked to another dir account"),
        "{said}"
    );
    let dave = Console::login(&s, "dave", "dave-password");
    let said = link(&dave, "alice", "hello123", "dave-password");
    assert!(said.contains("linked to another user"), "{said}");
    assert_eq!(db_rows(&s, "SELECT count(*) FROM identities"), ["1"]);
    assert!(form(&s, "dave", "dave-password").1.is_some());

    // erin, with no password here, links bob's entry and signs in with
    // its password from then on.
    let erin = Console::login(&s, "erin", "erin-password");
    sql(&s, "UPDATE users SET password = NULL WHERE name = 'erin'");
    let page = erin.text("/account");
    assert!(
        page.contains("Once linked, you sign in here with your name here and your dir password."),
        "{page}"
    );
    assert!(!page.contains("Linking drops"), "{page}");
    let said = link(&erin, "bob", "bob12345", "");
    assert!(said.contains("Linked your dir account bob."), "{said}");
    assert!(!said.contains("Log in again"), "{said}");
    assert!(form(&s, "erin", "bob12345").1.is_some());

    // Wrong passwords of Alice through Link count as the login form's
    // of alice: eleven lock both, the right password too.
    std::thread::scope(|sc| {
        for _ in 0..11 {
            sc.spawn(|| link(&dave, "Alice", "wrong-password", "dave-password"));
        }
    });
    let said = link(&dave, "alice", "hello123", "dave-password");
    assert!(said.contains("failed logins"), "{said}");
    assert_eq!(form(&s, "alice", "hello123").0, 429);
    // A name no user may have is not sent to the directory.
    let n = binds();
    let said = link(&dave, "a b", "hello123", "dave-password");
    assert!(said.contains("does not know"), "{said}");
    assert_eq!(binds(), n);
}

/// Lane a (P10e): wrong current passwords sent with Link count toward
/// the person's lock, though the directory takes their entry's (of
/// their own name, whose count a taken password clears): ten, then an
/// eleventh, lock them, and the right one then links nothing.
#[test]
fn signin_linking_counts_wrong_current_passwords() {
    let s = Server::start();
    let (url, _) = fake(Mode::Answer);
    s.pkgpod(&format!(
        "signin add dir --kind ldap --config ldap.url={url} --config ldap.plain=true \
         --config ldap.user_dn=uid={{user}},ou=people,dc=example,dc=org"
    ));
    s.add_user("alice", &[]);
    let alice = Console::login(&s, "alice", "alice-password");
    let link = |old: &str| {
        alice.send(
            "/c/me/directory/dir",
            &[("user", "alice"), ("password", "hello123"), ("old", old)],
        )
    };
    std::thread::scope(|sc| {
        for _ in 0..10 {
            sc.spawn(|| link("wrong-password"));
        }
    });
    let said = link("wrong-password");
    assert!(said.contains("failed logins"), "{said}");
    let said = link("alice-password");
    assert!(said.contains("failed logins"), "{said}");
    assert_eq!(db_rows(&s, "SELECT count(*) FROM identities"), ["0"]);
    assert_eq!(form(&s, "alice", "alice-password").0, 429);
}

/// Lane a (P10e): once a rule goes, the last one or one of several, the
/// console's rules of its integration still show who that rule put in
/// a team, until their next sign-in through it takes them out.
#[test]
fn signin_places_of_removed_rules_are_shown_until_taken_out() {
    let s = Server::start();
    let corp = oidc_signin(&s, "corp", true);
    for t in ["devs", "ops"] {
        s.pkgpod(&format!("team add {t}"));
    }
    s.pkgpod("signin groups corp --set acme:devs=devs --set acme:ops=ops");
    let both = json!(["acme:devs", "acme:ops"]);
    signs_in(&s, &corp, "corp", "c-1", "carol", both.clone());
    signs_in(&s, &corp, "corp", "d-1", "dave", both);
    let boss = Console::admin(&s, "boss");
    let rules = || boss.text("/admin/server/signin/rules?name=corp");
    let gone = "Put in by rules removed since, and taken out at their next sign-in with corp:";
    let r = rules();
    assert!(!r.contains(gone), "{r}");
    s.pkgpod("signin groups corp --set acme:devs=devs");
    let r = rules();
    assert!(
        r.contains(gone) && r.contains("<tr><td>ops</td><td>carol, dave</td></tr>"),
        "{r}"
    );
    s.pkgpod("signin groups corp --clear");
    let r = rules();
    assert!(
        r.contains("No rules: corp puts nobody in a team any more.")
            && r.contains("<tr><td>devs</td><td>carol, dave</td></tr>")
            && r.contains("<tr><td>ops</td><td>carol, dave</td></tr>"),
        "{r}"
    );
    signs_in(&s, &corp, "corp", "c-1", "carol", json!(["acme:devs"]));
    let r = rules();
    assert!(
        r.contains("<tr><td>devs</td><td>dave</td></tr>")
            && r.contains("<tr><td>ops</td><td>dave</td></tr>"),
        "{r}"
    );
    signs_in(&s, &corp, "corp", "d-1", "dave", json!([]));
    let r = rules();
    assert!(
        r.contains("No rules: corp puts nobody in a team.") && !r.contains(gone),
        "{r}"
    );
}
