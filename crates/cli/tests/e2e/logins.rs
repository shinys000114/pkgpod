// SPDX-License-Identifier: AGPL-3.0-only

//! Password logins: slowed down and locked after failures, by user and
//! client address, and unlocked; the console session's cookie; a user
//! who signs in in two steps, and the API's login.

use std::time::{Duration, Instant};

use reqwest::blocking::Client;
use serde_json::{Value, json};

use crate::common::*;

/// GET `url` as `user` with password `pw`, from `xff` (as a proxy says
/// in X-Forwarded-For, if it does): its status, Retry-After and body.
fn get_as(url: &str, user: &str, pw: &str, xff: Option<&str>) -> (u16, Option<u64>, String) {
    let mut r = Client::new().get(url).basic_auth(user, Some(pw));
    if let Some(x) = xff {
        r = r.header("x-forwarded-for", x);
    }
    let r = r.send().unwrap();
    let retry = r
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().parse().unwrap());
    (r.status().as_u16(), retry, r.text().unwrap_or_default())
}

/// Eleven wrong passwords of `user` at `url` at once, from `xff`, each
/// sent again once its Retry-After has passed while it is answered 503
/// (one client address holds 8 places of the management listener's,
/// where `trusted_proxies` is set): their statuses, sorted.
fn eleven_wrong(url: &str, user: &str, xff: Option<&str>) -> Vec<u16> {
    let wrong = || {
        let t = Instant::now();
        loop {
            let (st, retry, _) = get_as(url, user, "not-the-password", xff);
            if st != 503 {
                return st;
            }
            assert!(t.elapsed() < Duration::from_secs(60), "503 for a minute");
            std::thread::sleep(Duration::from_secs(retry.unwrap_or(1)));
        }
    };
    let mut st: Vec<u16> = std::thread::scope(|sc| {
        let all: Vec<_> = (0..11).map(|_| sc.spawn(wrong)).collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    st.sort();
    st
}

/// The console's login form posted with `user` and `password`: its
/// status and page.
fn console_try(s: &Server, user: &str, password: &str) -> (u16, String) {
    let c = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix("pkgpod_login="))
        .map(|v| v.split(';').next().unwrap().to_string())
        .unwrap();
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[("user", user), ("password", password), ("csrf", &lc)])
        .send()
        .unwrap();
    (r.status().as_u16(), r.text().unwrap())
}

/// More than ten wrong passwords in a row lock a user's password logins
/// for 15 minutes: on the API, the serving listeners and the console
/// alike, the right password too (429, Retry-After); the answers wait
/// from the third. `pkgpod admin unlock` lifts it; tokens are never
/// locked.
#[test]
fn login_lock_after_ten_failures_until_unlocked() {
    let s = Server::start();
    s.add_repo("f files");
    s.add_user("dev", &[("f", "write")]);
    s.upload_text("f", "a.txt", "a");
    let tok = token_of(&s, "dev", "dev-password");
    let me = format!("{}/api/v1/me", s.api);
    // The third wrong one in a row is answered a second later at least
    // (the first two at once: the unit tests time those).
    for _ in 0..2 {
        assert_eq!(get_as(&me, "dev", "not-the-password", None).0, 401);
    }
    let t = Instant::now();
    assert_eq!(get_as(&me, "dev", "not-the-password", None).0, 401);
    let took = t.elapsed();
    assert!(took >= Duration::from_secs(1), "{took:?}");
    // A success clears the count.
    assert_eq!(get_as(&me, "dev", "dev-password", None).0, 200);
    assert_eq!(
        eleven_wrong(&me, "dev", None),
        [[401; 10].as_slice(), &[429]].concat()
    );
    let (st, retry, body) = get_as(&me, "dev", "dev-password", None);
    assert_eq!(st, 429, "{body}");
    assert!(retry.is_some_and(|r| r > 880 && r <= 900), "{retry:?}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&v["code"], &v["class"]),
        (&json!("rate_limited"), &json!("rate"))
    );
    assert!(v["error"].as_str().unwrap().contains("15 minutes"), "{v}");
    let (st, retry, _) = get_as(&s.url("/f/a.txt"), "dev", "dev-password", None);
    assert_eq!((st, retry.is_some()), (429, true));
    let (st, page) = console_try(&s, "dev", "dev-password");
    assert_eq!(st, 429);
    assert!(page.contains("Too many failed logins"), "{page}");
    // A token is not a password: it goes on working.
    assert_eq!(
        send_as(reqwest::Method::GET, &me, Who::Bearer(&tok), "").status,
        200
    );
    // A name that is no user's: the same answers.
    assert_eq!(eleven_wrong(&me, "nobody", None).last(), Some(&429));
    assert_eq!(get_as(&me, "nobody", "dev-password", None).0, 429);
    let rows = audited_rows(&s, "dev", "login lock");
    assert_eq!(rows.len(), 1, "{rows:?}");
    // Lifted on the server's machine, the right password logs in.
    let (ok, out) = s.admin(&["unlock", "dev"]);
    assert!(ok && out.contains("dev unlocked (1 lock lifted)"), "{out}");
    assert_eq!(get_as(&me, "dev", "dev-password", None).0, 200);
    assert_eq!(
        get_as(&s.url("/f/a.txt"), "dev", "dev-password", None).0,
        200
    );
    assert_eq!(console_try(&s, "dev", "dev-password").0, 303);
    let (ok, out) = s.admin(&["unlock", "nobody"]);
    assert!(!ok && out.contains("no user nobody"), "{out}");
}

/// Behind the proxies `trusted_proxies` lists, failures are counted by
/// the client's address, the last hop of X-Forwarded-For that is not
/// one of them: a client's failures lock it alone, not the user for
/// everyone. A server admin lifts the locks through the API.
#[test]
fn login_lock_by_client_address_behind_trusted_proxies() {
    let s = Server::start();
    s.add_user("dev", &[]);
    let out = s.pkgpod("settings --trusted-proxies 127.0.0.1,10.0.0.0/8");
    assert!(
        out.contains("trusted_proxies = 127.0.0.1, 10.0.0.0/8"),
        "{out}"
    );
    let me = format!("{}/api/v1/me", s.api);
    // The first hop is the client's to write: not the one counted.
    let attacker = "192.0.2.1, 198.51.100.9, 10.1.1.1";
    assert_eq!(eleven_wrong(&me, "dev", Some(attacker)).last(), Some(&429));
    let get = |xff| get_as(&me, "dev", "dev-password", xff).0;
    assert_eq!(get(Some("198.51.100.9")), 429);
    assert_eq!(get(Some("192.0.2.1, 198.51.100.9")), 429);
    assert_eq!(get(Some("198.51.100.10")), 200);
    // Without a hop, the proxy's own address.
    assert_eq!(get(None), 200);
    let admin = admin_password(&s);
    let (st, v, _) = call(
        &s,
        reqwest::Method::DELETE,
        "/api/v1/users/dev/locks",
        As::User("admin", &admin),
        Value::Null,
    );
    assert_eq!((st, &v["unlocked"]), (200, &json!(1)), "{v}");
    assert_eq!(get(Some("198.51.100.9")), 200);
    let rows = audited_rows(&s, "dev", "login unlock");
    assert_eq!(rows.len(), 1, "{rows:?}");
    // Cleared, a user's failures lock it from every address.
    s.cli(&["settings", "--trusted-proxies", ""]).unwrap();
    assert_eq!(
        eleven_wrong(&me, "dev", Some("198.51.100.9")).last(),
        Some(&429)
    );
    assert_eq!(get(Some("198.51.100.10")), 429);
    assert_eq!(get(None), 429);
}

/// The console's login over https (as a proxy says, X-Forwarded-Proto)
/// sets `__Host-pkgpod_session`: Secure, Path=/, no Domain. Only that
/// one is read over https, and only the plain `pkgpod_session` over
/// http; logging out clears the one it was served.
#[test]
fn cookie_host_prefix_over_https() {
    let s = Server::start();
    s.add_user("dev", &[]);
    let c = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let set_cookie = |r: &reqwest::blocking::Response, name: &str| {
        r.headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(&format!("{name}=")))
            .map(String::from)
    };
    let login = |https: bool| {
        let proto = if https { "https" } else { "http" };
        let r = c
            .get(format!("{}/login", s.api))
            .header("x-forwarded-proto", proto)
            .send()
            .unwrap();
        let lc = set_cookie(&r, "pkgpod_login").unwrap();
        let lc = lc["pkgpod_login=".len()..]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        c.post(format!("{}/login", s.api))
            .header("x-forwarded-proto", proto)
            .header("cookie", format!("pkgpod_login={lc}"))
            .form(&[("user", "dev"), ("password", "dev-password"), ("csrf", &lc)])
            .send()
            .unwrap()
    };
    let r = login(true);
    assert_eq!(r.status().as_u16(), 303);
    assert_eq!(set_cookie(&r, "pkgpod_session"), None);
    let full = set_cookie(&r, "__Host-pkgpod_session").expect("a __Host- cookie");
    let attrs: Vec<&str> = full.split(';').map(str::trim).collect();
    for a in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(attrs.contains(&a), "{full}");
    }
    assert!(!full.to_ascii_lowercase().contains("domain="), "{full}");
    let sid = attrs[0]["__Host-pkgpod_session=".len()..].to_string();
    // The user it is, by API and console, by that name over https only.
    let me = |proto: &str, name: &str| -> Value {
        c.get(format!("{}/api/v1/me", s.api))
            .header("x-forwarded-proto", proto)
            .header("cookie", format!("{name}={sid}"))
            .send()
            .unwrap()
            .json()
            .unwrap_or(Value::Null)
    };
    assert_eq!(me("https", "__Host-pkgpod_session")["user"]["name"], "dev");
    assert!(me("https", "pkgpod_session")["user"].is_null());
    assert!(me("http", "__Host-pkgpod_session")["user"].is_null());
    let home = |proto: &str, name: &str| {
        c.get(format!("{}/", s.api))
            .header("x-forwarded-proto", proto)
            .header("cookie", format!("{name}={sid}"))
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(home("https", "__Host-pkgpod_session"), 200);
    assert_eq!(home("https", "pkgpod_session"), 303);
    // Logged out over https: that cookie cleared, the session ended.
    let page = c
        .get(format!("{}/", s.api))
        .header("x-forwarded-proto", "https")
        .header("cookie", format!("__Host-pkgpod_session={sid}"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let csrf = page
        .split("\"X-CSRF-Token\": \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let r = c
        .post(format!("{}/logout", s.api))
        .header("x-forwarded-proto", "https")
        .header("cookie", format!("__Host-pkgpod_session={sid}"))
        .header("x-csrf-token", csrf)
        .send()
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let gone = set_cookie(&r, "__Host-pkgpod_session").expect("cleared");
    assert!(
        gone.contains("Max-Age=0") && gone.contains("Secure"),
        "{gone}"
    );
    assert_eq!(home("https", "__Host-pkgpod_session"), 303);
    // Over plain http: the plain name, not Secure.
    let r = login(false);
    let plain = set_cookie(&r, "pkgpod_session").expect("a plain cookie");
    assert!(!plain.contains("Secure"), "{plain}");
    assert_eq!(set_cookie(&r, "__Host-pkgpod_session"), None);
}

/// POST /api/v1/login with `body`: its status and JSON.
fn api_login(s: &Server, body: Value) -> (u16, Value) {
    let r = Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&body)
        .send()
        .unwrap();
    (r.status().as_u16(), r.json().unwrap_or(Value::Null))
}

/// What a recovery code is kept as: the sha256 (hex) of its letters
/// and digits, lower case.
fn recovery_hash(code: &str) -> String {
    use sha2::Digest;
    let norm: String = code
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    sha2::Sha256::digest(norm.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A user who signs in in two steps (a security key, here): HTTP Basic
/// refuses the password, on the API and the serving listeners alike,
/// with a code that says to use a token, and takes the user's token;
/// the API's login asks for the second step's code, takes a recovery
/// code once (an authenticator's code matches nothing in this build:
/// the unit tests take one through a double), and the console's form
/// goes on to the second step's page. One the server asks to turn it
/// on first is refused there (403); a user without one logs in as
/// before.
#[test]
fn logins_two_step_basic_and_the_login_api() {
    let s = Server::start();
    s.add_repo("f files");
    s.add_user("dev", &[("f", "write")]);
    s.add_user("hello", &[("f", "read")]);
    s.upload_text("f", "a.txt", "a");
    let tok = token_of(&s, "dev", "dev-password");
    sql(
        &s,
        &format!(
            "INSERT INTO webauthn_keys (user, name, credential, public_key, alg, created)
               SELECT id, 'key', X'0102', X'0a0b', -7, 1 FROM users WHERE name = 'dev';
             INSERT INTO recovery_codes (user, hash)
               SELECT id, '{}' FROM users WHERE name = 'dev';",
            recovery_hash("hello-acme1")
        ),
    );
    let me = format!("{}/api/v1/me", s.api);
    let said = "This account uses two-step sign-in: use a token instead of the password.";
    for url in [me.clone(), s.url("/f/a.txt")] {
        let (st, _, body) = get_as(&url, "dev", "dev-password", None);
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        assert_eq!(
            (st, &v["code"], &v["error"]),
            (401, &json!("token_required"), &json!(said)),
            "{url}: {body}"
        );
        let r = send_as(reqwest::Method::GET, &url, Who::Bearer(&tok), "");
        assert_eq!(r.status, 200, "{url}: {}", r.body);
    }
    // A wrong password is a wrong password.
    let (st, _, body) = get_as(&me, "dev", "not-the-password", None);
    assert_eq!(st, 401);
    assert!(body.contains("\"unauthorized\""), "{body}");

    // The API's login: the code asked for; a recovery code, once.
    let pw = json!({"user": "dev", "password": "dev-password"});
    let (st, v) = api_login(&s, pw.clone());
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    let with = |code: &str| {
        let mut b = pw.clone();
        b["code"] = json!(code);
        b
    };
    let (st, v) = api_login(&s, with("123456"));
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    let (st, v) = api_login(&s, with("HELLO-ACME1"));
    assert_eq!(st, 201, "{v}");
    assert_eq!(
        (&v["info"]["kind"], &v["info"]["role"]),
        (&json!("login"), &json!("write"))
    );
    let t = v["token"].as_str().unwrap();
    let r = send_as(reqwest::Method::GET, &s.url("/f/a.txt"), Who::Bearer(t), "");
    assert_eq!((r.status, r.body.as_str()), (200, "a"));
    let (st, v) = api_login(&s, with("hello-acme1"));
    assert_eq!(
        (st, &v["code"]),
        (401, &json!("second_factor")),
        "used: {v}"
    );
    let rows = audited_rows(&s, "dev", "login");
    assert!(rows.iter().any(|r| r.contains("api, recovery")), "{rows:?}");

    // The console's form: on to the second step's page.
    let c = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = c.get(format!("{}/login", s.api)).send().unwrap();
    let lc = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix("pkgpod_login="))
        .map(|v| v.split(';').next().unwrap().to_string())
        .unwrap();
    let r = c
        .post(format!("{}/login", s.api))
        .header("cookie", format!("pkgpod_login={lc}"))
        .form(&[("user", "dev"), ("password", "dev-password"), ("csrf", &lc)])
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    assert_eq!(r.headers()["location"], "/login/second");
    let sid = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix("pkgpod_session="))
        .map(|v| v.split(';').next().unwrap().to_string())
        .unwrap();
    // Not signed in yet.
    let v: Value = c
        .get(&me)
        .header("cookie", format!("pkgpod_session={sid}"))
        .send()
        .unwrap()
        .json()
        .unwrap_or(Value::Null);
    assert!(v["user"].is_null(), "{v}");

    // Without a second step: as before, until the server asks for one.
    assert_eq!(get_as(&me, "hello", "hello-password", None).0, 200);
    let hello = json!({"user": "hello", "password": "hello-password"});
    assert_eq!(api_login(&s, hello.clone()).0, 201);
    s.pkgpod("settings --two-factor everyone");
    let (st, v) = api_login(&s, hello.clone());
    assert_eq!(
        (st, &v["code"]),
        (403, &json!("second_factor_setup")),
        "{v}"
    );
    assert_eq!(v["error"], "Turn on two-step sign-in in the console first.");
    let (st, _, body) = get_as(&me, "hello", "hello-password", None);
    assert_eq!(st, 401);
    assert!(body.contains("\"token_required\""), "{body}");
    s.pkgpod("settings --two-factor off");
    assert_eq!(api_login(&s, hello).0, 201);
    assert_eq!(get_as(&me, "hello", "hello-password", None).0, 200);
}
