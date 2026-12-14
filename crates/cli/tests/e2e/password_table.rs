// SPDX-License-Identifier: AGPL-3.0-only

//! Lane e (P10c): phase 10's password table, end to end. Each kind of
//! user at each way in, as the phase's plan and the decisions of
//! 2026-12-12 say: a password alone lets one in everywhere; with
//! two-step sign-in (or the two_factor policy asking for it) the
//! console and POST /api/v1/login ask for the second step (or its
//! turning on) and HTTP Basic asks for a token; an LDAP directory's
//! password is taken by the console and the login API, never by Basic;
//! one who signs in only through a sign-in integration has no password
//! anywhere; disabled and offboarded, nothing lets one in; locked out
//! by failed logins, no password does; a token is never taken where a
//! password is, and is taken everywhere else unless its user is
//! disabled.

use reqwest::Method;
use serde_json::{Value, json};

use pkgpod_deb::testutil::{build_deb, have};
use pkgpod_server::sso::ldap::testutil::{Mode, fake};

use crate::common::*;
use crate::formats::main_key;
use crate::twostep::Session;

/// A way in.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// The console's login form, with the password.
    Form,
    /// POST /api/v1/login with the password (no code).
    Login,
    /// The password in Basic at the API (GET /api/v1/me).
    BasicApi,
    /// The password in Basic at the serving listener: a file.
    BasicFile,
    /// The password in Basic at the serving listener: a deb
    /// repository's InRelease, as apt asks for it first.
    BasicDeb,
    /// The user's token as the console form's password.
    TokenForm,
    /// The user's token as POST /api/v1/login's password.
    TokenLogin,
    /// The token as Bearer at the API (GET /api/v1/me).
    TokenApi,
    /// The token in Basic (user "token") at the serving listener: a
    /// file.
    TokenFile,
    /// The token in Basic, as apt sends it: the deb's InRelease.
    TokenDeb,
}

use self::Way::{
    BasicApi, BasicDeb, BasicFile, Form, Login, TokenApi, TokenDeb, TokenFile, TokenForm,
    TokenLogin,
};

const WAYS: [Way; 10] = [
    Form, Login, BasicApi, BasicFile, BasicDeb, TokenForm, TokenLogin, TokenApi, TokenFile,
    TokenDeb,
];

/// What a way in answered.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    /// Let in: a full console session, a login token, the answer.
    In,
    /// The second step asked for: a console session for it alone (to
    /// /login/second), 401 second_factor.
    Second,
    /// Asked to turn two-step sign-in on first: a console session for
    /// the enrolment alone (to /login/second), 403
    /// second_factor_setup.
    Enrol,
    /// A token asked for instead of the password: 401 token_required.
    Token,
    /// What a wrong password (a token there is not, where tokens go)
    /// gets there: the same answer.
    Wrong,
    /// Logins locked: 429, with the seconds left.
    Locked,
}

use self::Outcome::{Enrol, In, Locked, Second, Token, Wrong};

/// An LDAP user's password in Basic: the answer a name no user has gets
/// (lane s, P10c; 10b asked for a token, token_required), so that Basic
/// does not tell an LDAP user's name, and the directory is never asked
/// (see the binds below).
const LDAP_BASIC: Outcome = Wrong;

/// The table: each user, and what each of [`WAYS`] answers them.
#[rustfmt::skip]
const TABLE: [(&str, [Outcome; 10]); 8] = [
    //         Form    Login   BasicApi    BasicFile   BasicDeb    TokenForm TokenLogin TokenApi TokenFile TokenDeb
    ("pat",   [In,     In,     In,         In,         In,         Wrong,    Wrong,     In,      In,       In]),
    ("tess",  [Second, Second, Token,      Token,      Token,      Wrong,    Wrong,     In,      In,       In]),
    ("enid",  [Enrol,  Enrol,  Token,      Token,      Token,      Wrong,    Wrong,     In,      In,       In]),
    ("alice", [In,     In,     LDAP_BASIC, LDAP_BASIC, LDAP_BASIC, Wrong,    Wrong,     In,      In,       In]),
    ("sam",   [Wrong,  Wrong,  Wrong,      Wrong,      Wrong,      Wrong,    Wrong,     In,      In,       In]),
    ("dora",  [Wrong,  Wrong,  Wrong,      Wrong,      Wrong,      Wrong,    Wrong,     Wrong,   Wrong,    Wrong]),
    ("lou",   [Locked, Locked, Locked,     Locked,     Locked,     Wrong,    Wrong,     In,      In,       In]),
    ("olga",  [Wrong,  Wrong,  Wrong,      Wrong,      Wrong,      Wrong,    Wrong,     Wrong,   Wrong,    Wrong]),
];

/// The file of repository f, and the deb repository's first index.
const FILE: &str = "/f/a.txt";
const DEB: &str = "/debs/dists/noble/InRelease";

/// A way's answer.
#[derive(Clone, Debug)]
struct Answer {
    status: u16,
    /// Where it sends the browser (console form), else empty.
    location: String,
    /// The console session cookie it set, if one.
    sid: Option<String>,
    /// Whether it says when to try again (Retry-After).
    retry: bool,
    /// Its body, the console form's CSRF token in it made `CSRF`.
    body: String,
}

/// `user` coming in at `way`, with `password` where a password goes and
/// `token` where a token goes.
fn attempt(s: &Server, way: Way, user: &str, password: &str, token: &str) -> Answer {
    let c = plain_browser();
    let r = match way {
        Form | TokenForm => {
            let r = c.get(format!("{}/login", s.api)).send().unwrap();
            let lc = cookie_set(r.headers(), "pkgpod_login").expect("the form's cookie");
            let pw = if matches!(way, Form) { password } else { token };
            c.post(format!("{}/login", s.api))
                .header("cookie", format!("pkgpod_login={lc}"))
                .form(&[("user", user), ("password", pw), ("csrf", &lc)])
        }
        Login | TokenLogin => {
            let pw = if matches!(way, Login) {
                password
            } else {
                token
            };
            c.post(format!("{}/api/v1/login", s.api))
                .json(&json!({"user": user, "password": pw}))
        }
        BasicApi => c
            .get(format!("{}/api/v1/me", s.api))
            .basic_auth(user, Some(password)),
        TokenApi => c.get(format!("{}/api/v1/me", s.api)).bearer_auth(token),
        BasicFile => c.get(s.url(FILE)).basic_auth(user, Some(password)),
        BasicDeb => c.get(s.url(DEB)).basic_auth(user, Some(password)),
        TokenFile => c.get(s.url(FILE)).basic_auth("token", Some(token)),
        TokenDeb => c.get(s.url(DEB)).basic_auth("token", Some(token)),
    };
    let r = r.send().unwrap();
    let (status, h) = (r.status().as_u16(), r.headers().clone());
    let mut body = without_id(&r.text().unwrap());
    // The form again, with a CSRF token of its own.
    if let Some(again) = cookie_set(&h, "pkgpod_login") {
        body = body.replace(&again, "CSRF");
    }
    Answer {
        status,
        location: h
            .get("location")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default(),
        sid: cookie_set(&h, "pkgpod_session"),
        retry: h.contains_key("retry-after"),
        body,
    }
}

/// The state of the console session of cookie `sid`: full, pending or
/// enroll.
fn session_state(s: &Server, sid: &str) -> String {
    use sha2::Digest;
    let hash: String = sha2::Sha256::digest(sid.as_bytes())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let q = format!("SELECT state FROM sessions WHERE hash = X'{hash}'");
    db_rows(s, &q).pop().unwrap_or_else(|| "none".into())
}

/// What `a`, `way`'s answer to `user`, is.
fn seen(s: &Server, way: Way, user: &str, a: &Answer) -> Outcome {
    let code = serde_json::from_str::<Value>(&a.body)
        .ok()
        .and_then(|v| v["code"].as_str().map(String::from))
        .unwrap_or_default();
    let odd = || -> Outcome { panic!("{user} at {way:?}: {a:?}") };
    match (way, a.status) {
        (_, 429) => {
            assert!(a.retry, "{user} at {way:?}: no Retry-After: {a:?}");
            Locked
        }
        (Form | TokenForm, 303) => {
            let Some(sid) = a.sid.as_deref() else {
                return odd();
            };
            match session_state(s, sid).as_str() {
                "full" if a.location == "/" => In,
                "pending" if a.location.starts_with("/login/second") => Second,
                "enroll" if a.location.starts_with("/login/second") => Enrol,
                _ => odd(),
            }
        }
        (Form | TokenForm, 200) if a.sid.is_none() => Wrong,
        (Login | TokenLogin, 201) => {
            let v: Value = serde_json::from_str(&a.body).unwrap();
            assert_eq!(v["info"]["kind"], "login", "{user} at {way:?}: {v}");
            In
        }
        (Login, 401) if code == "second_factor" => Second,
        (Login, 403) if code == "second_factor_setup" => Enrol,
        (_, 401) if code == "token_required" => Token,
        (_, 401) => Wrong,
        (BasicApi | TokenApi, 200) => {
            let v: Value = serde_json::from_str(&a.body).unwrap();
            assert_eq!(v["user"]["name"], user, "{way:?}: {v}");
            In
        }
        (BasicFile | TokenFile, 200) if a.body == "a" => In,
        (BasicDeb | TokenDeb, 200) if a.body.contains("BEGIN PGP SIGNED MESSAGE") => In,
        _ => odd(),
    }
}

/// A token of `user` named `name` that writes, made with the password
/// in Basic, as a script makes one.
fn token_named(s: &Server, user: &str, password: &str, name: &str) -> String {
    let (st, v, _) = call(
        s,
        Method::POST,
        "/api/v1/tokens",
        As::User(user, password),
        json!({"name": name, "role": "write"}),
    );
    assert_eq!(st, 201, "{user}: {v}");
    v["token"].as_str().unwrap().to_string()
}

/// The users of [`TABLE`], set up as their rows say, each with read on
/// f and debs and a token made before their state was: a password
/// checked once already (Basic remembers a right one) lets nobody past
/// two-step sign-in, a lock or a disabled account. An LDAP directory
/// (alice, password hello123) and a sign-in integration (sam) of their
/// own; the two_factor policy asks server admins (enid). Each user at
/// each way in, then: a wrong one's answer is what a wrong password of
/// pat's (a token deleted, where tokens go) gets there, which in Basic is
/// what a name no user has gets; Basic never asks the directory; tess's
/// code gets her in where her second step was asked for.
#[test]
fn password_table_every_user_at_every_way_in() {
    if !have("dpkg-deb") {
        return;
    }
    let s = Server::start();
    main_key(&s);
    s.add_repo("f files");
    s.upload_text("f", "a.txt", "a");
    s.add_repo("debs deb");
    s.pkgpod("op debs dist-set name=noble components=main -y");
    let work = s.dir.path().join("debwork");
    std::fs::create_dir_all(&work).unwrap();
    let deb = build_deb(&work, "hello", "1.0.0", "all", "gzip", "");
    s.cli(&["upload", "debs", deb.to_str().unwrap()]).unwrap();

    // alice, an LDAP directory's, made at her first sign-in.
    let (url, ldap) = fake(Mode::Answer);
    let binds = || ldap.lock().unwrap().binds.len();
    s.pkgpod(&format!(
        "signin create dir --kind ldap --auto-signup true --config ldap.url={url} \
         --config ldap.plain=true --config ldap.user_dn=uid={{user}},ou=people,dc=example,dc=org"
    ));
    let a = attempt(&s, Form, "alice", "hello123", "");
    assert_eq!(seen(&s, Form, "alice", &a), In);
    // sam, made at the first sign-in through corp; no password.
    let idp = oidc_signin(&s, "corp", true);
    let (st, page, h) = sso_sign_in(
        &s,
        &idp,
        "corp",
        json!({"sub": "s-1", "preferred_username": "sam"}),
    );
    assert_eq!(st, 200, "{page}");
    let sam = console_of(&s, &cookie_set(&h, "pkgpod_session").unwrap());
    let r = sam.post("/api/v1/tokens");
    let v: Value = r
        .json(&json!({"name": "t", "role": "write"}))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let sam_token = v["token"].as_str().expect("sam's token").to_string();
    assert_eq!(
        db_rows(&s, "SELECT password IS NULL FROM users WHERE name = 'sam'"),
        ["1"]
    );
    // The others, with passwords; enid a server admin.
    for u in ["pat", "tess", "dora", "lou", "olga"] {
        s.add_user(u, &[]);
    }
    s.cli_in(
        &["user", "create", "enid", "--admin", "--password-stdin"],
        "enid-password",
    )
    .unwrap();
    for (u, _) in TABLE {
        s.pkgpod(&format!("grant set f user:{u} read"));
        s.pkgpod(&format!("grant set debs user:{u} read"));
    }
    let password = |u: &str| match u {
        "alice" => "hello123".to_string(),
        u => format!("{u}-password"),
    };
    let mut tokens = std::collections::HashMap::new();
    for u in ["pat", "tess", "enid", "dora", "lou", "olga"] {
        tokens.insert(u, token_named(&s, u, &password(u), "t"));
    }
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&json!({"user": "alice", "password": "hello123"}))
        .send()
        .unwrap();
    let v: Value = r.json().unwrap();
    tokens.insert("alice", v["token"].as_str().expect("alice's").to_string());
    tokens.insert("sam", sam_token);
    // The token of a wrong one: pat's, deleted.
    let gone = token_named(&s, "pat", "pat-password", "gone");
    sql(&s, "DELETE FROM tokens WHERE name = 'gone'");

    // Their states.
    let tess = Session::of(&s, "tess", "tess-password");
    let (phone, _) = tess.turn_on_app();
    s.pkgpod("user set dora --disabled true");
    sql(
        &s,
        &format!(
            "INSERT INTO login_locks (user, addr, until, failures) VALUES ('lou', '', {}, 11)",
            pkgpod_base_now() + 900
        ),
    );
    let olga = ConsoleUser::login(&s, "olga", "olga-password");
    let out = s.pkgpod("user offboard olga --yes");
    assert!(out.contains("offboarded olga"), "{out}");
    assert_eq!(olga.get("/account").0, 303, "olga's session ended");
    s.pkgpod("settings set --two-factor admins");

    // What a wrong one gets at each way.
    let mut wrong: Vec<Answer> = Vec::new();
    for (i, &w) in WAYS.iter().enumerate() {
        let a = match w {
            TokenApi | TokenFile | TokenDeb => attempt(&s, w, "pat", "", &gone),
            // A token where a password goes is told as a wrong password.
            TokenForm | TokenLogin => wrong[i - 5].clone(),
            w => attempt(&s, w, "pat", "not-pats-password", ""),
        };
        wrong.push(a);
    }
    for (w, a) in WAYS.iter().zip(&wrong) {
        assert_eq!(seen(&s, *w, "pat", a), Wrong, "{w:?}");
    }
    // A name no user has gets the same in Basic.
    for (i, &w) in WAYS.iter().enumerate() {
        if matches!(w, BasicApi | BasicFile | BasicDeb) {
            let a = attempt(&s, w, "nobody", "hello123", "");
            let like = &wrong[i];
            assert_eq!(
                (a.status, &a.body),
                (like.status, &like.body),
                "a name no user has at {w:?}"
            );
        }
    }

    let mut cells = Vec::new();
    for (user, want) in TABLE {
        let before = binds();
        let pw = password(user);
        for (i, &way) in WAYS.iter().enumerate() {
            let a = attempt(&s, way, user, &pw, &tokens[user]);
            let got = seen(&s, way, user, &a);
            if got != want[i] {
                cells.push(format!("{user} at {way:?}: {got:?}, not {:?}", want[i]));
            }
            if got == Wrong {
                let like = &wrong[i];
                assert_eq!(
                    (a.status, &a.body),
                    (like.status, &like.body),
                    "{user} at {way:?} told apart from a wrong one"
                );
            }
        }
        // The directory: asked by the console and the login API alone.
        let asked = binds() - before;
        assert_eq!(asked, if user == "alice" { 2 } else { 0 }, "{user}");
    }
    assert!(cells.is_empty(), "{}", cells.join("\n"));

    // tess's second step: her code, and she is in.
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&json!({"user": "tess", "password": "tess-password", "code": phone.code()}))
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "{}", r.text().unwrap());
}
