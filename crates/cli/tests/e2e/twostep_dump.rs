// SPDX-License-Identifier: AGPL-3.0-only

//! Lane e (P10c): two-step sign-in across a dump. A dump made with
//! --secrets carries the authenticator apps' seeds and the sign-in
//! integrations' secrets, which the import seals with the new server's
//! own key; security keys and recovery codes come in any dump.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use reqwest::Method;
use serde_json::{Value, json};

use pkgpod_server::mfa::soft_key::SoftKey;

use crate::common::*;
use crate::server::{admin_of, serve, write_config};
use crate::twostep::{Session, Signing};

/// A data directory `name` of `s`'s directory for a server on `s`'s own
/// management address (the console_url it has), and its configuration.
fn data_at_same_address(s: &Server, name: &str) -> (PathBuf, PathBuf) {
    let (cfg, data) = (
        s.dir.path().join(format!("{name}.toml")),
        s.dir.path().join(name),
    );
    let listen = s.api.trim_start_matches("http://");
    write_config(&cfg, &data, listen, "log = \"warn\"\n");
    (cfg, data)
}

/// The server of `s` stopped, and one of the data `dump` is taken into
/// (by `pkgpod admin import`) started in its place: what the import
/// said.
fn moved_to(s: &mut Server, dump: &Path, name: &str) -> (PathBuf, String) {
    let _ = s.child.kill();
    let _ = s.child.wait();
    let (cfg, data) = data_at_same_address(s, name);
    let (ok, out) = admin_of(&cfg, &["import", dump.to_str().unwrap()]);
    assert!(ok, "{out}");
    s.child = serve(&cfg, Stdio::inherit());
    s.wait_api();
    (data, out)
}

/// A data attribute of a page, its HTML escapes undone.
fn attr(page: &str, name: &str) -> String {
    page.split(&format!("{name}=\""))
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("no {name}: {page}"))
        .replace("&#34;", "\"")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&#38;", "&")
        .replace("&amp;", "&")
}

/// kim signing in at the console with the security key `key`: the
/// second step's page asks for it, and its answer makes a full session.
fn key_signs_in(s: &Server, key: &SoftKey) {
    let (b, to, _) = Signing::start(s, "kim", "kim-password", "/account");
    let (st, page) = b.get(&to);
    assert_eq!(st, 200, "{page}");
    let opts: Value = serde_json::from_str(&attr(&page, "data-key-sign-in")).unwrap();
    let mut answer = key.assert(&opts, &s.api);
    answer["next"] = json!("/account");
    let r = plain_browser()
        .post(format!("{}/login/second/key", s.api))
        .header("cookie", format!("pkgpod_session={}", b.sid))
        .header("x-csrf-token", attr(&page, "data-csrf"))
        .json(&answer)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().unwrap());
    assert_eq!(b.get("/account").0, 200, "a full session");
}

/// `POST /api/v1/login` of kim with `code`: its status and answer.
fn kim_login(s: &Server, code: &str) -> (u16, Value) {
    let r = reqwest::blocking::Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&json!({"user": "kim", "password": "kim-password", "code": code}))
        .send()
        .unwrap();
    (r.status().as_u16(), r.json().unwrap_or(Value::Null))
}

/// A user's authenticator app (its seed sealed for the user), a
/// security key and recovery codes (one spent), and a sign-in
/// integration's secret, through a dump. With --secrets: the seed is in
/// the dump (unsealed, in hex) and is sealed with the new server's key,
/// for the user's id there (another: users are taken in by name); the
/// app's codes, the key, the codes not spent and the integration sign
/// in as before. Without: no seed in the dump, and the import says
/// whose app and which secret to set again; the key and the codes
/// still sign in, the app's codes no more.
#[test]
fn twostep_a_dump_carries_apps_keys_and_secrets() {
    let mut s = Server::start();
    // Made before kim, taken in after: kim's id there is another.
    s.add_user("zed", &[]);
    s.add_user("yul", &[]);
    s.add_user("kim", &[]);
    let idp = oidc_signin(&s, "corp", true);
    let ann = json!({"sub": "a-1", "preferred_username": "ann"});
    let (st, page, _) = sso_sign_in(&s, &idp, "corp", ann.clone());
    assert_eq!(st, 200, "{page}");
    let me = Session::of(&s, "kim", "kim-password");
    let (phone, codes) = me.turn_on_app();
    let key = SoftKey::new(9);
    let step = json!({"code": phone.code()});
    let (st, o) = me.call(Method::POST, "/api/v1/me/keys/options", step);
    assert_eq!(st, 200, "{o}");
    let mut body = key.register(&o, &s.api);
    body["name"] = json!("Blue key");
    let (st, v) = me.call(Method::POST, "/api/v1/me/keys", body);
    assert_eq!(st, 201, "{v}");
    assert_eq!(kim_login(&s, &codes[0]).0, 201);
    let kim_id = |data: &Path| {
        let c = rusqlite::Connection::open(data.join("pkgpod.db")).unwrap();
        c.query_row("SELECT id FROM users WHERE name = 'kim'", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    let sealed = |data: &Path| {
        let c = rusqlite::Connection::open(data.join("pkgpod.db")).unwrap();
        c.query_row("SELECT seed FROM user_totp", [], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
    };
    let old = s.dir.path().join("data");
    let (old_id, old_seed) = (kim_id(&old), sealed(&old));

    let _ = s.child.kill();
    let _ = s.child.wait();
    let with = s.dir.path().join("dump-secrets");
    let without = s.dir.path().join("dump");
    for (to, flags) in [
        (&with, &["--tokens", "--secrets"][..]),
        (&without, &["--tokens"]),
    ] {
        let mut args = vec!["export", to.to_str().unwrap()];
        args.extend(flags);
        let (ok, out) = s.admin(&args);
        assert!(ok, "{out}");
    }
    let seed: String = phone.seed.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!files_holding(&with, &seed).is_empty(), "the seed, in hex");
    assert_eq!(files_holding(&without, &seed), Vec::<PathBuf>::new());

    // With --secrets: everything signs in as before.
    let (data, out) = moved_to(&mut s, &with, "taken");
    assert!(
        !out.contains("not taken in") && !out.contains("set it again"),
        "{out}"
    );
    let file = |d: &Path| std::fs::read(d.join("secrets.key")).unwrap();
    assert_ne!(file(&data), file(&old), "the new server's own key");
    assert_ne!(kim_id(&data), old_id, "kim's id moved");
    assert_ne!(sealed(&data), old_seed, "sealed again");
    let (st, v) = kim_login(&s, &phone.code());
    assert_eq!(st, 201, "the app's code: {v}");
    let (st, v) = kim_login(&s, &codes[0]);
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "spent");
    assert_eq!(kim_login(&s, &codes[1]).0, 201);
    key_signs_in(&s, &key);
    let (st, page, _) = sso_sign_in(&s, &idp, "corp", ann.clone());
    assert_eq!(st, 200, "the integration's secret: {page}");

    // Without: the app is to be turned on again, the secret set again.
    let (_, out) = moved_to(&mut s, &without, "taken-without");
    for said in [
        "1 authenticator app(s) not taken in (a dump made without --secrets holds no seed): kim",
        "the secret of sign-in corp is not in a dump made without --secrets: set it again",
    ] {
        assert!(out.contains(said), "{said}: {out}");
    }
    let now = pkgpod_base_now();
    let code = pkgpod_server::mfa::totp::code(&phone.seed, now / 30 * 30);
    let (st, v) = kim_login(&s, &code);
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    assert_eq!(kim_login(&s, &codes[2]).0, 201);
    key_signs_in(&s, &key);
    let (st, page, _) = sso_sign_in(&s, &idp, "corp", ann);
    assert_eq!(st, 502, "no secret: {page}");
}
