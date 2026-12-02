// SPDX-License-Identifier: AGPL-3.0-only

//! Password logins: slowed down and locked after failures, by user and
//! client address, and unlocked.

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

/// Eleven wrong passwords of `user` at `url` at once, from `xff`: their
/// statuses, sorted.
fn eleven_wrong(url: &str, user: &str, xff: Option<&str>) -> Vec<u16> {
    let mut st: Vec<u16> = std::thread::scope(|sc| {
        let all: Vec<_> = (0..11)
            .map(|_| sc.spawn(|| get_as(url, user, "not-the-password", xff).0))
            .collect();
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
