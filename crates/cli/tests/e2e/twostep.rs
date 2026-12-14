// SPDX-License-Identifier: AGPL-3.0-only

//! Two-step sign-in end to end (lane a, P10b): an authenticator app set
//! up through the API from a console session, the console's second step
//! and its enrolment page, the API's login with a code or a recovery
//! code, the server's policy, and the CLI's login.

use std::cell::Cell;

use reqwest::blocking::{Client, Response};
use serde_json::{Value, json};

use crate::common::*;

/// An authenticator app, as a phone keeps it: its seed, and the step of
/// the last code it gave (each works once, later steps only).
pub(crate) struct Phone {
    pub(crate) seed: Vec<u8>,
    last: Cell<i64>,
}

impl Phone {
    /// The app set up with the base32 `secret` the server gave.
    pub(crate) fn of(secret: &str) -> Phone {
        Phone {
            seed: pkgpod_server::mfa::base32::decode(secret).expect("a base32 seed"),
            last: Cell::new(i64::MIN),
        }
    }

    /// A code the server takes now: of a step after the last given, of
    /// the three it takes around now (the one before not in the last
    /// seconds of a step, as the server's clock may pass it meanwhile).
    /// A step not taken yet is waited for: seconds, at the end of a step.
    pub(crate) fn code(&self) -> String {
        let now = pkgpod_base_now();
        let first = if now % 30 >= 28 {
            now / 30
        } else {
            now / 30 - 1
        };
        let step = first.max(self.last.get() + 1);
        while pkgpod_base_now() / 30 + 1 < step {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        self.last.set(step);
        pkgpod_server::mfa::totp::code(&self.seed, step * 30)
    }
}

/// A client that follows no redirect.
fn client() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The value cookie `name` is set to by `r`, and the rest of its line.
fn set_cookie(r: &Response, name: &str) -> Option<(String, String)> {
    r.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&format!("{name}=")))
        .map(|v| {
            let (val, rest) = v.split_once(';').unwrap_or((v, ""));
            (val.to_string(), rest.to_string())
        })
}

/// The value of the hidden field `name` of a page.
fn hidden(page: &str, name: &str) -> String {
    page.split(&format!("name=\"{name}\" value=\""))
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("no field {name}: {page}"))
        .to_string()
}

/// A browser signing in at the console: the session cookie it was given
/// at the password (one whose second step is to come, or that may only
/// turn one on).
pub(crate) struct Signing<'a> {
    s: &'a Server,
    c: Client,
    pub(crate) sid: String,
}

impl<'a> Signing<'a> {
    /// The login form posted with `user`, `password` and `next`: the
    /// redirect it answers and the session cookie it sets, with its
    /// attributes.
    pub(crate) fn start(
        s: &'a Server,
        user: &str,
        password: &str,
        next: &str,
    ) -> (Signing<'a>, String, String) {
        let c = client();
        let r = c.get(format!("{}/login", s.api)).send().unwrap();
        let (lc, _) = set_cookie(&r, "pkgpod_login").unwrap();
        let r = c
            .post(format!("{}/login", s.api))
            .header("cookie", format!("pkgpod_login={lc}"))
            .form(&[
                ("user", user),
                ("password", password),
                ("csrf", &lc),
                ("next", next),
            ])
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 303, "{user}");
        let to = r.headers()["location"].to_str().unwrap().to_string();
        let (sid, attrs) = set_cookie(&r, "pkgpod_session").expect("a session cookie");
        (Signing { s, c, sid }, to, attrs)
    }

    /// GET `path` with the session: status and page.
    pub(crate) fn get(&self, path: &str) -> (u16, String) {
        let r = self
            .c
            .get(format!("{}{path}", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    }

    /// The form of the page at `page` posted to `/login/second` with
    /// `code`: the answer.
    pub(crate) fn second(&self, page: &str, code: &str) -> Response {
        let (st, html) = self.get(page);
        assert_eq!(st, 200, "{html}");
        let csrf = hidden(&html, "csrf");
        let mut form = vec![("csrf", csrf.as_str()), ("code", code)];
        let next;
        if html.contains("name=\"next\"") {
            next = hidden(&html, "next");
            form.push(("next", next.as_str()));
        }
        self.c
            .post(format!("{}/login/second", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .form(&form)
            .send()
            .unwrap()
    }

    /// The API called with the session (and its CSRF token, read from
    /// `page`): status and JSON.
    pub(crate) fn api(
        &self,
        m: reqwest::Method,
        path: &str,
        csrf: &str,
        body: Value,
    ) -> (u16, Value) {
        let r = self
            .c
            .request(m, format!("{}{path}", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .header("x-csrf-token", csrf)
            .json(&body)
            .send()
            .unwrap();
        (r.status().as_u16(), r.json().unwrap_or(Value::Null))
    }
}

/// A full console session's API calls: its cookie and CSRF token.
pub(crate) struct Session<'a> {
    pub(crate) s: &'a Server,
    pub(crate) c: Client,
    pub(crate) sid: String,
    pub(crate) csrf: String,
}

impl<'a> Session<'a> {
    pub(crate) fn of(s: &'a Server, user: &str, password: &str) -> Session<'a> {
        let (c, sid, csrf) = console_login(s, user, password);
        Session { s, c, sid, csrf }
    }

    /// `m path` with `body` (none when null): status and JSON.
    pub(crate) fn call(&self, m: reqwest::Method, path: &str, body: Value) -> (u16, Value) {
        let mut r = self
            .c
            .request(m, format!("{}{path}", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .header("x-csrf-token", &self.csrf);
        if !body.is_null() {
            r = r.json(&body);
        }
        let r = r.send().unwrap();
        (r.status().as_u16(), r.json().unwrap_or(Value::Null))
    }

    /// An authenticator app set up and turned on: the phone, and the
    /// recovery codes made with it.
    pub(crate) fn turn_on_app(&self) -> (Phone, Vec<String>) {
        use reqwest::Method;
        let (st, v) = self.call(Method::POST, "/api/v1/me/totp", Value::Null);
        assert_eq!(st, 201, "{v}");
        assert!(
            v["uri"].as_str().unwrap().starts_with("otpauth://totp/"),
            "{v}"
        );
        assert!(v["qr"].as_str().unwrap().starts_with("<svg"), "{v}");
        let phone = Phone::of(v["secret"].as_str().unwrap());
        let (st, v) = self.call(
            Method::POST,
            "/api/v1/me/totp/confirm",
            json!({"code": phone.code()}),
        );
        assert_eq!(st, 200, "{v}");
        let codes = v["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        (phone, codes)
    }
}

/// `POST /api/v1/login` with `body`: status and JSON.
fn login(s: &Server, body: Value) -> (u16, Value) {
    let r = Client::new()
        .post(format!("{}/api/v1/login", s.api))
        .json(&body)
        .send()
        .unwrap();
    (r.status().as_u16(), r.json().unwrap_or(Value::Null))
}

/// An authenticator app set up through the API from a console session
/// (a code computed from the seed it answers); then the console asks
/// for its code after the password, and the session is a full one, for
/// 12 hours, where the user was going. A wrong code says so. Not from a
/// token or a password.
#[test]
fn two_step_an_app_set_up_then_asked_at_the_console() {
    use reqwest::Method;
    let s = Server::start();
    s.add_user("dev", &[]);
    let me = Session::of(&s, "dev", "dev-password");
    let (st, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (&v["app"], &v["recovery_codes"], &v["required"]),
        (&json!(false), &json!(0), &json!(false))
    );
    // A wrong first code turns nothing on.
    let (st, v) = me.call(Method::POST, "/api/v1/me/totp", Value::Null);
    assert_eq!(st, 201, "{v}");
    let (st, v) = me.call(
        Method::POST,
        "/api/v1/me/totp/confirm",
        json!({"code": "000000"}),
    );
    assert_eq!((st, &v["field"]), (400, &json!("code")), "{v}");
    let (phone, codes) = me.turn_on_app();
    assert_eq!(codes.len(), 10);
    let (_, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!(
        (&v["app"], &v["recovery_codes"]),
        (&json!(true), &json!(10))
    );
    // One on is not set up again.
    let (st, _) = me.call(Method::POST, "/api/v1/me/totp", Value::Null);
    assert_eq!(st, 409);
    // Not with a token, nor a password sent along.
    let token = s.add_token("dev-token");
    let r = Client::new()
        .get(format!("{}/api/v1/me/two-step", s.api))
        .bearer_auth(&token)
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/me/two-step",
        As::User("admin", &admin_password(&s)),
        Value::Null,
    );
    assert_eq!(st, 403);
    let audited = audited_rows(&s, "dev", "two-step on");
    assert_eq!(audited, ["authenticator app"]);

    // The console: the password, then the code, back where it was going.
    let (b, to, attrs) = Signing::start(&s, "dev", "dev-password", "/account");
    assert_eq!(to, "/login/second?next=%2Faccount");
    assert!(attrs.contains("Max-Age=300"), "{attrs}");
    let (st, _) = b.get("/account");
    assert_eq!(st, 303, "not signed in yet");
    let (st, page) = b.get(&to);
    assert_eq!(st, 200);
    assert!(page.contains("Code from your authenticator app"), "{page}");
    assert!(page.contains("Use a recovery code"), "{page}");
    let r = b.second(&to, "123 000");
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.text().unwrap().contains("Wrong code"));
    let code = phone.code();
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    let r = b.second(&to, &spaced);
    assert_eq!(r.status().as_u16(), 303);
    assert_eq!(r.headers()["location"], "/account");
    let (_, attrs) = set_cookie(&r, "pkgpod_session").expect("the cookie again");
    assert!(attrs.contains("Max-Age=43200"), "{attrs}");
    let (st, page) = b.get("/account");
    assert_eq!(st, 200, "{page}");
    // Signed in: nothing more to do there.
    let (st, _) = b.get("/login/second");
    assert_eq!(st, 303);
    let logins = audited_rows(&s, "dev", "login");
    assert!(logins.iter().any(|d| d == "console, totp"), "{logins:?}");

    // A recovery code at the console, once.
    let (b, to, _) = Signing::start(&s, "dev", "dev-password", "");
    assert_eq!(to, "/login/second");
    let r = b.second(&to, &codes[0].to_uppercase());
    assert_eq!(r.status().as_u16(), 303);
    assert_eq!(r.headers()["location"], "/");
    let (b, _, _) = Signing::start(&s, "dev", "dev-password", "");
    let r = b.second("/login/second", &codes[0]);
    assert!(r.text().unwrap().contains("Wrong code"));

    // A next that leads elsewhere is not followed.
    let (_, to, _) = Signing::start(&s, "dev", "dev-password", "//elsewhere.example");
    assert_eq!(to, "/login/second");
    // Lane a (P10e): a code sent once the step's session is gone goes
    // back to log in, where the person was going kept.
    let r = client()
        .post(format!("{}/login/second", s.api))
        .form(&[("csrf", "x"), ("code", "123456"), ("next", "/account")])
        .send()
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    assert_eq!(r.headers()["location"], "/login?next=%2Faccount");
}

/// The API's login (what the CLI sends): the code asked for, then
/// taken once; a recovery code once. A current code turns the app off
/// and makes new recovery codes; a wrong one is refused.
#[test]
fn two_step_the_api_login_takes_a_code_or_a_recovery_code() {
    use reqwest::Method;
    let s = Server::start();
    s.add_user("ops", &[]);
    let me = Session::of(&s, "ops", "ops-password");
    let (phone, codes) = me.turn_on_app();
    let pw = json!({"user": "ops", "password": "ops-password", "name": "cli acme"});
    let (st, v) = login(&s, pw.clone());
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    let with = |code: &str| {
        let mut b = pw.clone();
        b["code"] = json!(code);
        b
    };
    let code = phone.code();
    let (st, v) = login(&s, with(&code));
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["info"]["name"], "cli acme");
    let (st, v) = login(&s, with(&code));
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "used");
    let (st, v) = login(&s, with(&codes[1]));
    assert_eq!(st, 201, "{v}");
    let (st, _) = login(&s, with(&codes[1]));
    assert_eq!(st, 401, "a recovery code works once");
    // The password alone is refused on HTTP Basic.
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/me",
        As::User("ops", "ops-password"),
        Value::Null,
    );
    assert_eq!((st, &v["code"]), (401, &json!("token_required")), "{v}");

    // New recovery codes, the old ones void; a wrong code changes
    // nothing.
    let (st, v) = me.call(
        Method::POST,
        "/api/v1/me/recovery-codes",
        json!({"code": "000000"}),
    );
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    let (st, v) = me.call(
        Method::POST,
        "/api/v1/me/recovery-codes",
        json!({"code": codes[2]}),
    );
    assert_eq!(st, 200, "{v}");
    let fresh = v["recovery_codes"].as_array().unwrap().clone();
    assert_eq!(fresh.len(), 10);
    let (st, _) = login(&s, with(&codes[3]));
    assert_eq!(st, 401, "the old codes are void");
    // Turned off with a recovery code: the password alone again.
    let (st, v) = me.call(Method::DELETE, "/api/v1/me/totp", json!({"code": fresh[0]}));
    assert_eq!(st, 204, "{v}");
    let (st, v) = login(&s, pw.clone());
    assert_eq!(st, 201, "{v}");
    let (_, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!(
        (&v["app"], &v["recovery_codes"]),
        (&json!(false), &json!(0))
    );
    assert_eq!(
        audited_rows(&s, "ops", "two-step off"),
        ["authenticator app"]
    );
}

/// The server's policy: one it covers who has no second step gets a
/// session that may only set one up (the enrolment page, its code, the
/// recovery codes shown once, then where it was going), and HTTP Basic
/// refuses its password; the API's login says to turn it on first.
#[test]
fn two_step_the_policy_asks_for_an_app_first() {
    use reqwest::Method;
    let s = Server::start();
    s.add_user("qa", &[]);
    s.pkgpod("settings set --two-factor everyone");
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/me",
        As::User("qa", "qa-password"),
        Value::Null,
    );
    assert_eq!((st, &v["code"]), (401, &json!("token_required")), "{v}");
    let (st, v) = login(&s, json!({"user": "qa", "password": "qa-password"}));
    assert_eq!(
        (st, &v["code"]),
        (403, &json!("second_factor_setup")),
        "{v}"
    );
    let (b, to, attrs) = Signing::start(&s, "qa", "qa-password", "/account");
    assert_eq!(to, "/login/second?next=%2Faccount");
    assert!(attrs.contains("Max-Age=300"), "{attrs}");
    let (st, _) = b.get("/account");
    assert_eq!(st, 303, "only the enrolment");
    let (st, page) = b.get(&to);
    assert_eq!(st, 200);
    assert!(page.contains("Turn on two-step sign-in"), "{page}");
    assert!(page.contains("<svg"), "{page}");
    assert!(!page.contains("style="), "{page}");
    let secret = page
        .split("<p class=\"mono secret\">")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap();
    // The page shown again shows the same seed.
    let (_, again) = b.get(&to);
    assert!(again.contains(secret));
    let phone = Phone::of(secret);
    let r = b.second(&to, &phone.code());
    assert_eq!(r.status().as_u16(), 200);
    let (_, attrs) = set_cookie(&r, "pkgpod_session").expect("the cookie again");
    assert!(attrs.contains("Max-Age=43200"), "{attrs}");
    let page = r.text().unwrap();
    assert!(page.contains("Save your recovery codes"), "{page}");
    assert_eq!(page.matches("<li>").count(), 10, "{page}");
    assert!(page.contains("href=\"/account\""), "{page}");
    let (st, _) = b.get("/account");
    assert_eq!(st, 200, "a full session");
    // The policy keeps the last second step.
    let (st, page) = b.get("/");
    assert_eq!(st, 200);
    let csrf = page
        .split("\"X-CSRF-Token\": \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let (st, v) = b.api(
        Method::DELETE,
        "/api/v1/me/totp",
        &csrf,
        json!({"code": phone.code()}),
    );
    assert_eq!(st, 403, "{v}");
    s.pkgpod("settings set --two-factor off");
}

/// The CLI: a password and the code from PKGPOD_OTP (--password-stdin);
/// a pasted token, checked before it is saved.
#[test]
fn two_step_the_cli_logs_in_with_a_code_or_a_token() {
    let s = Server::start();
    s.add_user("dev", &[]);
    let me = Session::of(&s, "dev", "dev-password");
    let (phone, _) = me.turn_on_app();
    let home = s.dir.path().join("dev-cfg");
    let run = |args: &[&str], stdin: &str, otp: Option<&str>| {
        use std::io::Write;
        let mut c = s.cmd();
        c.env("XDG_CONFIG_HOME", &home).args(args);
        if let Some(o) = otp {
            c.env("PKGPOD_OTP", o);
        }
        let mut ch = c
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let _ = ch
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{stdin}\n").as_bytes());
        let o = ch.wait_with_output().unwrap();
        (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        )
    };
    let login = ["login", "-u", "dev", "--password-stdin"];
    let (ok, out) = run(&login, "dev-password", None);
    assert!(!ok && out.contains("PKGPOD_OTP"), "{out}");
    let (ok, out) = run(&login, "dev-password", Some("000000"));
    assert!(!ok && out.contains("authenticator app"), "{out}");
    let (ok, out) = run(&login, "dev-password", Some(&phone.code()));
    assert!(ok && out.contains("logged in as dev"), "{out}");
    let (ok, out) = run(&["status"], "", None);
    assert!(ok && out.contains("dev"), "{out}");
    // Named for the machine it was made on.
    let v = me
        .call(reqwest::Method::GET, "/api/v1/tokens", Value::Null)
        .1;
    let named = |t: &Value| t["name"].as_str().is_some_and(|n| n.starts_with("cli"));
    assert!(v.as_array().unwrap().iter().any(named), "{v}");

    // A token pasted: checked, then saved; a wrong one is not.
    let token = s.add_token("pasted");
    let (ok, out) = run(&["login", "--password-stdin"], "pkgpod_nothing", None);
    assert!(!ok, "{out}");
    let (ok, out) = run(&["login", "--password-stdin"], &token, None);
    assert!(
        ok && out.contains("logged in as admin with a token"),
        "{out}"
    );
    let (ok, out) = run(&["status"], "", None);
    assert!(ok && out.contains("admin"), "{out}");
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

impl Signing<'_> {
    /// A security key's answer posted as the page's script does: the
    /// answer.
    fn key(&self, csrf: &str, body: &Value) -> Response {
        self.c
            .post(format!("{}/login/second/key", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .header("x-csrf-token", csrf)
            .json(body)
            .send()
            .unwrap()
    }
}

/// Security keys, with a key in software: none without console_url (the
/// keys' relying party); registered from a console session (the first
/// second step makes the recovery codes), renamed, the same key not
/// twice; at the console the second step takes the key's answer to the
/// page's challenge, once and from the console's origin alone; a user
/// the policy asks registers one at the enrolment; the policy keeps the
/// last one; removed, the recovery codes go with it.
#[test]
fn two_step_security_keys_register_and_sign_in() {
    use pkgpod_server::mfa::soft_key::SoftKey;
    use reqwest::Method;
    let s = Server::start();
    s.add_user("kim", &[]);
    let me = Session::of(&s, "kim", "kim-password");
    let options = "/api/v1/me/keys/options";
    let (st, v) = me.call(Method::POST, options, Value::Null);
    assert_eq!(st, 409, "{v}");
    assert!(v["error"].as_str().unwrap().contains("console_url"), "{v}");
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    let origin = s.api.trim_end_matches('/').to_string();
    let key = SoftKey::new(5);
    let (st, o) = me.call(Method::POST, options, Value::Null);
    assert_eq!((st, &o["rp"]["id"]), (200, &json!("127.0.0.1")), "{o}");
    let mut body = key.register(&o, &origin);
    body["name"] = json!("Blue key");
    let (st, v) = me.call(Method::POST, "/api/v1/me/keys", body.clone());
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["recovery_codes"].as_array().unwrap().len(), 10, "{v}");
    let id = v["key"]["id"].as_i64().unwrap();
    let code = v["recovery_codes"][0].clone();
    // The challenge is spent; the key is registered once.
    let (st, v) = me.call(Method::POST, "/api/v1/me/keys", body);
    assert_eq!(st, 400, "{v}");
    // Lane x (P10d): another key asks a current step.
    let (_, o) = me.call(Method::POST, options, json!({"code": code}));
    assert_eq!(o["excludeCredentials"][0]["id"], key.id(), "{o}");
    let mut again = key.register(&o, &origin);
    again["name"] = json!("Again");
    let (st, v) = me.call(Method::POST, "/api/v1/me/keys", again);
    assert_eq!(st, 409, "{v}");
    let path = format!("/api/v1/me/keys/{id}");
    let (st, v) = me.call(Method::PATCH, &path, json!({"name": "Red key"}));
    assert_eq!((st, &v["name"]), (200, &json!("Red key")), "{v}");
    let (_, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!(
        (&v["app"], &v["keys"][0]["name"]),
        (&json!(false), &json!("Red key"))
    );
    assert!(v["keys"][0]["used"].is_null(), "{v}");

    // The console asks for the key, not for an app's code.
    let (b, to, _) = Signing::start(&s, "kim", "kim-password", "/account");
    let (st, page) = b.get(&to);
    assert_eq!(st, 200);
    assert!(page.contains("Use a security key"), "{page}");
    assert!(!page.contains("Code from your authenticator app"), "{page}");
    let opts: Value = serde_json::from_str(&attr(&page, "data-key-sign-in")).unwrap();
    let csrf = attr(&page, "data-csrf");
    let mut answer = key.assert(&opts, &origin);
    answer["next"] = json!("/account");
    let r = b.key("not-the-token", &answer);
    assert_eq!(r.status().as_u16(), 403);
    let r = b.key(&csrf, &answer);
    assert_eq!(r.status().as_u16(), 200);
    let (_, attrs) = set_cookie(&r, "pkgpod_session").expect("the cookie again");
    assert!(attrs.contains("Max-Age=43200"), "{attrs}");
    assert_eq!(r.json::<Value>().unwrap()["go"], "/account");
    let (st, _) = b.get("/account");
    assert_eq!(st, 200, "a full session");
    let logins = audited_rows(&s, "kim", "login");
    assert!(
        logins.iter().any(|d| d == "console, webauthn"),
        "{logins:?}"
    );
    let (_, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert!(v["keys"][0]["used"].is_i64(), "{v}");
    // Another site's answer is refused, and spends the challenge.
    let (b, to, _) = Signing::start(&s, "kim", "kim-password", "");
    let (_, page) = b.get(&to);
    let opts: Value = serde_json::from_str(&attr(&page, "data-key-sign-in")).unwrap();
    let csrf = attr(&page, "data-csrf");
    let r = b.key(&csrf, &key.assert(&opts, "https://elsewhere.example"));
    assert_eq!(r.status().as_u16(), 400);
    let r = b.key(&csrf, &key.assert(&opts, &origin));
    assert_eq!(r.status().as_u16(), 400, "spent");
    let (st, _) = b.get("/account");
    assert_eq!(st, 303, "not signed in");

    // The policy: one with no second step registers a key at the
    // enrolment, which then is a full session.
    s.add_user("lee", &[]);
    s.pkgpod("settings set --two-factor everyone");
    let (b, to, _) = Signing::start(&s, "lee", "lee-password", "");
    let (_, page) = b.get(&to);
    assert!(page.contains("Use a security key instead"), "{page}");
    let csrf = attr(&page, "data-csrf");
    let (st, o) = b.api(Method::POST, options, &csrf, json!({}));
    assert_eq!(st, 200, "{o}");
    let mut body = SoftKey::new(6).register(&o, &origin);
    body["name"] = json!("Green key");
    let (st, v) = b.api(Method::POST, "/api/v1/me/keys", &csrf, body);
    assert_eq!(st, 201, "{v}");
    let (st, _) = b.get("/account");
    assert_eq!(st, 200, "a full session");
    // The last key stays while the policy asks for one: refused before
    // any step is asked.
    let (st, v) = me.call(Method::DELETE, &path, Value::Null);
    assert_eq!(st, 403, "{v}");
    s.pkgpod("settings set --two-factor off");
    // Removed with a touch of the key itself (lane a, P10c).
    let (st, v) = me.call(Method::DELETE, &path, Value::Null);
    assert_eq!((st, &v["field"]), (400, &json!("code")), "{v}");
    let (st, o) = me.call(Method::POST, "/api/v1/me/keys/challenge", Value::Null);
    assert_eq!(st, 200, "{o}");
    let touch = json!({"key": key.assert(&o, &origin)});
    let (st, v) = me.call(Method::DELETE, &path, touch);
    assert_eq!(st, 204, "{v}");
    let (_, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!((&v["keys"], &v["recovery_codes"]), (&json!([]), &json!(0)));
    assert_eq!(
        audited_rows(&s, "kim", "two-step off"),
        ["security key Red key"]
    );
}

/// Lane a (P10c): a change of one's second steps asks one current
/// step: an app's code, a recovery code, or a touch of a security key
/// (to the session's challenge, once). The policy's refusal of the last
/// one comes first. A key-only user makes new codes with the key, and
/// adds an app from a full session.
#[test]
fn two_step_changes_ask_one_current_step() {
    use pkgpod_server::mfa::soft_key::SoftKey;
    use reqwest::Method;
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    let origin = s.api.trim_end_matches('/').to_string();
    s.add_user("rho", &[]);
    let me = Session::of(&s, "rho", "rho-password");
    let (phone, _) = me.turn_on_app();
    let challenge = "/api/v1/me/keys/challenge";
    let (st, v) = me.call(Method::POST, challenge, Value::Null);
    assert_eq!(st, 409, "no key yet: {v}");
    let key = SoftKey::new(7);
    // Lane x (P10d): a key added asks a current step too.
    let options = "/api/v1/me/keys/options";
    let (st, v) = me.call(Method::POST, options, Value::Null);
    assert_eq!((st, &v["field"]), (400, &json!("code")), "{v}");
    let (_, o) = me.call(Method::POST, options, json!({"code": phone.code()}));
    let mut body = key.register(&o, &origin);
    body["name"] = json!("Green key");
    let (st, v) = me.call(Method::POST, "/api/v1/me/keys", body);
    assert_eq!(st, 201, "{v}");
    assert_eq!(v["recovery_codes"], json!([]), "not the first step");
    let id = v["key"]["id"].as_i64().unwrap();
    let touch = || {
        let (st, o) = me.call(Method::POST, challenge, Value::Null);
        assert_eq!(st, 200, "{o}");
        json!({"key": key.assert(&o, &origin)})
    };

    // The app turned off: nothing, a wrong code, then a touch of the
    // key; the touch is taken once.
    let (st, v) = me.call(Method::DELETE, "/api/v1/me/totp", json!({}));
    assert_eq!((st, &v["field"]), (400, &json!("code")), "{v}");
    let (st, v) = me.call(Method::DELETE, "/api/v1/me/totp", json!({"code": "000000"}));
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    let t = touch();
    let (st, v) = me.call(Method::DELETE, "/api/v1/me/totp", t.clone());
    assert_eq!(st, 204, "{v}");
    let (st, v) = me.call(Method::POST, "/api/v1/me/recovery-codes", t);
    assert_eq!(st, 400, "spent: {v}");
    // Another site's answer is refused.
    let (_, o) = me.call(Method::POST, challenge, Value::Null);
    let away = json!({"key": key.assert(&o, "https://elsewhere.example")});
    let (st, v) = me.call(Method::POST, "/api/v1/me/recovery-codes", away);
    assert_eq!(st, 400, "{v}");

    // Key only: new codes with the key, and an app added.
    let (st, v) = me.call(Method::POST, "/api/v1/me/recovery-codes", touch());
    assert_eq!(st, 200, "{v}");
    let codes: Vec<String> = v["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert_eq!(codes.len(), 10);
    // Lane x (P10d): so does an app added; a touch of the key does.
    let (st, v) = me.call(Method::POST, "/api/v1/me/totp", Value::Null);
    assert_eq!((st, &v["field"]), (400, &json!("code")), "{v}");
    let (st, v) = me.call(Method::POST, "/api/v1/me/totp", touch());
    assert_eq!(st, 201, "{v}");
    let phone = Phone::of(v["secret"].as_str().unwrap());
    let (st, v) = me.call(
        Method::POST,
        "/api/v1/me/totp/confirm",
        json!({"code": phone.code()}),
    );
    assert_eq!((st, &v["recovery_codes"]), (200, &json!([])), "{v}");

    // The key removed: a wrong code, then a recovery code.
    let path = format!("/api/v1/me/keys/{id}");
    let (st, v) = me.call(Method::DELETE, &path, json!({"code": "000000"}));
    assert_eq!(st, 401, "{v}");
    let (st, v) = me.call(Method::DELETE, &path, json!({"code": codes[0]}));
    assert_eq!(st, 204, "{v}");
    let (_, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!((&v["app"], &v["keys"]), (&json!(true), &json!([])), "{v}");
    assert_eq!(v["recovery_codes"], json!(9), "{v}");

    // The last step while the policy asks for one: refused first, the
    // code not taken.
    s.pkgpod("settings set --two-factor everyone");
    let code = phone.code();
    let (st, v) = me.call(Method::DELETE, "/api/v1/me/totp", json!({"code": code}));
    assert_eq!(st, 403, "{v}");
    let (st, v) = me.call(
        Method::POST,
        "/api/v1/me/recovery-codes",
        json!({"code": code}),
    );
    assert_eq!(st, 200, "the code was not taken: {v}");
    assert_eq!(
        audited_rows(&s, "rho", "two-step off"),
        ["security key Green key", "authenticator app"]
    );
}

/// Lane x (P10d): an authenticator app being set up is the session's
/// that began it: another session of the user (one that knew the
/// password before) neither sees its seed nor confirms it, and the one
/// the user then confirms is their own. One who has a second step adds
/// another only with one of them; a challenge asked for a step is not
/// one a new key answers, nor the other way round. Turning off an app
/// one does not have takes no step.
#[test]
fn two_step_a_setup_is_its_session_s_and_adding_asks_a_step() {
    use pkgpod_server::mfa::soft_key::SoftKey;
    use reqwest::Method;
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    let origin = s.api.trim_end_matches('/').to_string();
    s.add_user("ana", &[]);
    let mallory = Session::of(&s, "ana", "ana-password");
    let (st, v) = mallory.call(Method::POST, "/api/v1/me/totp", Value::Null);
    assert_eq!(st, 201, "{v}");
    let planted = Phone::of(v["secret"].as_str().unwrap());
    let planted_secret = v["secret"].as_str().unwrap().to_string();
    // Ana sets up her app in her own browser: a seed of her own.
    let ana = Session::of(&s, "ana", "ana-password");
    let (st, part) = ana.page("/account/app");
    assert_eq!(st, 200, "{part}");
    let secret = between(&part, "<p class=\"mono secret\">", "<").to_string();
    assert_ne!(secret, planted_secret);
    let (st, again) = ana.page("/account/app");
    assert_eq!(st, 200);
    assert!(again.contains(&secret), "the same page again: {again}");
    // The other session's seed is gone, and its code turns nothing on.
    let (st, v) = mallory.call(
        Method::POST,
        "/api/v1/me/totp/confirm",
        json!({"code": planted.code()}),
    );
    assert_eq!(st, 409, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap()
            .contains("no authenticator app is being set up in this browser"),
        "{v}"
    );
    let phone = Phone::of(&secret);
    let (_, said) = ana.form("/c/me/totp/confirm", &[("code", &phone.code())]);
    assert!(said.contains("Save your recovery codes"), "{said}");
    let (st, v) = login(
        &s,
        json!({"user": "ana", "password": "ana-password", "code": planted.code()}),
    );
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");

    // The stolen session adds no key of its own without a step.
    let options = "/api/v1/me/keys/options";
    let (st, v) = mallory.call(Method::POST, options, Value::Null);
    assert_eq!((st, &v["field"]), (400, &json!("code")), "{v}");
    let (st, v) = mallory.call(Method::POST, options, json!({"code": "000000"}));
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    let (st, v) = mallory.call(Method::POST, "/api/v1/me/totp", Value::Null);
    assert_eq!(st, 409, "an app is on: {v}");
    // A key added with a step; then the challenge of a step is not one a
    // new key answers.
    let blue = SoftKey::new(31);
    ana.add_key(&blue, "Blue key", json!({"code": phone.code()}));
    let (st, o) = mallory.call(Method::POST, "/api/v1/me/keys/challenge", Value::Null);
    assert_eq!(st, 200, "{o}");
    let forged = json!({"rp": {"id": o["rpId"]}, "challenge": o["challenge"]});
    let mut body = SoftKey::new(32).register(&forged, &origin);
    body["name"] = json!("Not ana's");
    let (st, v) = mallory.call(Method::POST, "/api/v1/me/keys", body);
    assert_eq!(st, 400, "{v}");
    // Nor is a new key's challenge a step's.
    let (st, o) = ana.call(Method::POST, options, json!({"code": phone.code()}));
    assert_eq!(st, 200, "{o}");
    let as_step = json!({"rpId": o["rp"]["id"], "challenge": o["challenge"]});
    let touch = json!({"key": blue.assert(&as_step, &origin)});
    let (st, v) = ana.call(Method::POST, "/api/v1/me/recovery-codes", touch);
    assert_eq!(st, 400, "{v}");
    let (_, v) = ana.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!(v["keys"].as_array().unwrap().len(), 1, "{v}");

    // A key-only user: no app to turn off, and the code given is kept.
    let (st, o) = ana.call(Method::POST, "/api/v1/me/keys/challenge", Value::Null);
    assert_eq!(st, 200, "{o}");
    let touch = json!({"key": blue.assert(&o, &origin)});
    let (st, v) = ana.call(Method::DELETE, "/api/v1/me/totp", touch);
    assert_eq!(st, 204, "{v}");
    let (st, v) = ana.call(Method::POST, "/api/v1/me/keys/challenge", Value::Null);
    assert_eq!(st, 200, "{v}");
    let touch = json!({"key": blue.assert(&v, &origin)});
    let (st, v) = ana.call(Method::POST, "/api/v1/me/recovery-codes", touch);
    assert_eq!(st, 200, "{v}");
    let code = v["recovery_codes"][0].as_str().unwrap().to_string();
    let (st, v) = ana.call(Method::DELETE, "/api/v1/me/totp", json!({"code": code}));
    assert_eq!(st, 404, "{v}");
    let (st, v) = ana.call(
        Method::POST,
        "/api/v1/me/recovery-codes",
        json!({"code": code}),
    );
    assert_eq!(st, 200, "the code was not taken: {v}");
}

/// Lane x (P10d): wrong codes count for the user from every client
/// address. Behind trusted_proxies, more than ten from as many
/// addresses lock the code step from all of them, the right code too,
/// in one lock that `pkgpod admin unlock` on the host lifts in the
/// running server.
#[test]
fn two_step_wrong_codes_from_many_addresses_lock_the_user() {
    let s = Server::start();
    s.pkgpod("settings set --trusted-proxies 127.0.0.1");
    s.add_user("eve", &[]);
    let me = Session::of(&s, "eve", "eve-password");
    let (_, codes) = me.turn_on_app();
    let from = |xff: &str, code: &str| {
        Client::new()
            .post(format!("{}/api/v1/login", s.api))
            .header("x-forwarded-for", xff)
            .json(&json!({"user": "eve", "password": "eve-password", "code": code}))
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    let mut st: Vec<u16> = std::thread::scope(|sc| {
        let all: Vec<_> = (0..11)
            .map(|i| {
                let from = &from;
                sc.spawn(move || from(&format!("198.51.100.{i}"), "000000"))
            })
            .collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    st.sort();
    assert_eq!(st, [401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 429]);
    assert_eq!(from("203.0.113.7", &codes[0]), 429);
    let (ok, out) = s.admin(&["unlock", "eve"]);
    assert!(ok && out.contains("eve unlocked (1 lock lifted)"), "{out}");
    assert_eq!(from("203.0.113.7", &codes[0]), 201);
}

/// Links `user` (signed in already, or not) to an account at sign-in
/// integration `idp` and takes their password away: a directory's user
/// for an LDAP integration, an external sign-in's alone for another.
pub(crate) fn passwordless(s: &Server, user: &str, idp: &str) {
    sql(
        s,
        &format!(
            "INSERT INTO identities (user, idp, subject, username, created)
             SELECT u.id, d.id, 'sub-{user}', '{user}', 1 FROM users u, idps d
             WHERE u.name = '{user}' AND d.name = '{idp}';
             UPDATE users SET password = NULL WHERE name = '{user}';"
        ),
    );
}

/// An LDAP integration `name`, of a directory nobody reaches.
pub(crate) fn ldap_integration(s: &Server, name: &str) {
    s.cli(&[
        "signin",
        "create",
        name,
        "--kind",
        "ldap",
        "--config",
        "ldap.url=ldaps://ldap.example.org",
        "--config",
        "ldap.user_dn=uid={user},ou=people,dc=example,dc=org",
    ])
    .unwrap();
}

/// Lane a (P10c): the two_factor preview counts a directory's users
/// (whom an enabled LDAP integration signs in with its password, and
/// the policy sends to enrol); such a user is told to link another
/// account before unlinking their only one, not to set a password.
#[test]
fn two_step_the_preview_counts_directory_users() {
    use reqwest::Method;
    let s = Server::start();
    ldap_integration(&s, "corp-ldap");
    s.add_user("carol", &[]);
    let me = Session::of(&s, "carol", "carol-password");
    passwordless(&s, "carol", "corp-ldap");
    let pw = admin_password(&s);
    let preview = |v: &str| {
        let path = format!("/api/v1/settings/two-factor-preview?value={v}");
        let (st, v, _) = call(&s, Method::GET, &path, As::User("admin", &pw), Value::Null);
        assert_eq!(st, 200, "{v}");
        v["users"].clone()
    };
    assert_eq!(preview("everyone"), json!(["admin", "carol"]));
    assert_eq!(preview("admins"), json!(["admin"]));
    s.cli(&["signin", "set", "corp-ldap", "--enabled", "false"])
        .unwrap();
    assert_eq!(preview("everyone"), json!(["admin"]), "not signing in");
    s.cli(&["signin", "set", "corp-ldap", "--enabled", "true"])
        .unwrap();

    let (_, v) = me.call(Method::GET, "/api/v1/me/identities", Value::Null);
    let id = v[0]["id"].as_i64().unwrap();
    let (st, v) = me.call(
        Method::DELETE,
        &format!("/api/v1/me/identities/{id}"),
        Value::Null,
    );
    assert_eq!(st, 409, "{v}");
    assert_eq!(
        v["error"], "Your corp-ldap account is how you sign in: link another account first.",
        "{v}"
    );
}

/// A sign-in integration `name` of a Gitea, for the login page's
/// "Continue with" (nobody reaches it).
pub(crate) fn gitea_integration(s: &Server, name: &str) {
    s.cli_in(
        &[
            "signin",
            "create",
            name,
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
}

/// Lane a (P10c): the console's pages of signing in. The login page
/// offers the integrations as plain links and says who types a
/// directory's password; the second step offers a key, an app's code
/// and a recovery code; the enrolment the policy asks for says whom it
/// asks, and has the recovery codes' screen (filled by the page's
/// script after a key) with its tick; a full session has nothing to do
/// there.
#[test]
fn two_step_console_pages_of_signing_in() {
    use pkgpod_server::mfa::soft_key::SoftKey;
    use reqwest::Method;
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    let origin = s.api.trim_end_matches('/').to_string();
    ldap_integration(&s, "corp-ldap");
    gitea_integration(&s, "corp-sso");
    let login = Client::new()
        .get(format!("{}/login?next=/account", s.api))
        .send()
        .unwrap()
        .text()
        .unwrap();
    for want in [
        "<p class=\"foot\">People in the corp-ldap directory use their directory password here.</p>",
        "<div class=\"or\">or</div>",
        "<a class=\"btn\" href=\"/login/sso/corp-sso?next=/account\">Continue with corp-sso</a>",
    ] {
        assert!(login.contains(want), "{want}: {login}");
    }
    assert!(!login.contains("hx-get"), "{login}");
    s.cli(&["signin", "set", "corp-ldap", "--enabled", "false"])
        .unwrap();
    let login = Client::new()
        .get(format!("{}/login", s.api))
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(!login.contains("directory password"), "{login}");

    // An app and a key: one of these ways.
    s.add_user("dev", &[]);
    let me = Session::of(&s, "dev", "dev-password");
    let (phone, _) = me.turn_on_app();
    let step = json!({"code": phone.code()});
    let (_, o) = me.call(Method::POST, "/api/v1/me/keys/options", step);
    let mut body = SoftKey::new(8).register(&o, &origin);
    body["name"] = json!("Blue key");
    let (st, v) = me.call(Method::POST, "/api/v1/me/keys", body);
    assert_eq!(st, 201, "{v}");
    let (b, to, _) = Signing::start(&s, "dev", "dev-password", "");
    let (_, page) = b.get(&to);
    for want in [
        "Your password was right. Now show it is you, one of these ways.",
        ">Use a security key</button>",
        "<div class=\"or\">or</div>",
        "Code from your authenticator app",
        "<summary>Use a recovery code</summary>",
        "Each works once.",
        "dev · <a href=\"/login\">Log in as someone else</a>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("style="), "{page}");

    // The policy asks server admins: one turns a step on, a key here.
    s.pkgpod("settings set --two-factor admins");
    s.cli_in(
        &["user", "create", "gina", "--admin", "--password-stdin"],
        "gina-password",
    )
    .unwrap();
    let (b, to, _) = Signing::start(&s, "gina", "gina-password", "/account");
    let (_, page) = b.get(&to);
    for want in [
        "This server asks server admins for a second step after the password.",
        "<summary>Use a security key instead</summary>",
        "gina · Until then, your password works for nothing else",
        "<div class=\"codes-box\" data-codes hidden>",
        "<h1>Save your recovery codes</h1>",
        "<input type=\"checkbox\" data-codes-saved> I have put them somewhere safe",
        "data-codes-go aria-disabled=\"true\">Continue</a>",
        "data-next=\"/account\"",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let csrf = attr(&page, "data-csrf");
    let (_, o) = b.api(Method::POST, "/api/v1/me/keys/options", &csrf, json!({}));
    let mut body = SoftKey::new(9).register(&o, &origin);
    body["name"] = json!("Red key");
    let (st, v) = b.api(Method::POST, "/api/v1/me/keys", &csrf, body);
    assert_eq!(
        (st, v["recovery_codes"].as_array().unwrap().len()),
        (201, 10)
    );
    // A full session: nothing to set up here.
    let (st, _) = b.get("/login/second?next=/account");
    assert_eq!(st, 303);
    let r = b.second_post(&csrf, "123456");
    assert_eq!(r.status().as_u16(), 303);
    assert_eq!(r.headers()["location"], "/");

    // Log in a device: off, said so; on, a code in its alphabet.
    let (st, page) = b.get("/device");
    assert_eq!(st, 403, "{page}");
    assert!(
        page.contains("A server admin turns it on under Server, Sign-in."),
        "{page}"
    );
    s.pkgpod("settings set --device-login true");
    let (st, page) = b.get("/device");
    assert_eq!(st, 200, "{page}");
    assert!(page.contains("placeholder=\"BCDF-GHJK\""), "{page}");
    let (st, page) = b.get("/device?code=BCDF-GHJK");
    assert_eq!(st, 200, "{page}");
    assert!(
        page.contains("No device waits for code BCDF-GHJK: it may have ended, or been used."),
        "{page}"
    );
}

impl Signing<'_> {
    /// `/login/second` posted with `code` and the session's CSRF token,
    /// whatever page it shows: the answer.
    fn second_post(&self, csrf: &str, code: &str) -> Response {
        self.c
            .post(format!("{}/login/second", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .form(&[("csrf", csrf), ("code", code)])
            .send()
            .unwrap()
    }
}

impl Session<'_> {
    /// The console's page (or part) at `path`: status and body.
    fn page(&self, path: &str) -> (u16, String) {
        let r = self
            .c
            .get(format!("{}{path}", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .send()
            .unwrap();
        (r.status().as_u16(), r.text().unwrap())
    }

    /// A console form posted to `path` with `form`, as htmx sends it:
    /// its headers and body.
    fn form(&self, path: &str, form: &[(&str, &str)]) -> (reqwest::header::HeaderMap, String) {
        let r = self
            .c
            .post(format!("{}{path}", self.s.api))
            .header("cookie", format!("pkgpod_session={}", self.sid))
            .header("x-csrf-token", &self.csrf)
            .header("hx-request", "true")
            .form(form)
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{path}");
        let h = r.headers().clone();
        (h, r.text().unwrap())
    }

    /// A security key added through the API (its name `name`), `step`
    /// one of the user's steps if they have one (lane x, P10d): its id,
    /// and its recovery codes if it was the first second step.
    fn add_key(
        &self,
        key: &pkgpod_server::mfa::soft_key::SoftKey,
        name: &str,
        step: Value,
    ) -> (i64, Vec<String>) {
        use reqwest::Method;
        let origin = self.s.api.trim_end_matches('/').to_string();
        let (st, o) = self.call(Method::POST, "/api/v1/me/keys/options", step);
        assert_eq!(st, 200, "{o}");
        let mut body = key.register(&o, &origin);
        body["name"] = json!(name);
        let (st, v) = self.call(Method::POST, "/api/v1/me/keys", body);
        assert_eq!(st, 201, "{v}");
        let codes = v["recovery_codes"].as_array().map_or_else(Vec::new, |a| {
            a.iter().map(|c| c.as_str().unwrap().to_string()).collect()
        });
        (
            v["key"]["id"].as_i64().unwrap_or_else(|| panic!("{v}")),
            codes,
        )
    }
}

/// The text between `from` and the next `to` of `page`.
fn between<'p>(page: &'p str, from: &str, to: &str) -> &'p str {
    page.split(from)
        .nth(1)
        .and_then(|r| r.split(to).next())
        .unwrap_or_else(|| panic!("no {from}: {page}"))
}

/// Lane a (P10c): My account's two-step sign-in, from a full session.
/// An app set up in its drawer (the recovery codes' screen with the
/// first step), new codes for a current step, a key renamed and
/// removed by its own touch, the app turned off; other browsers logged
/// out. A key-only user sets up an app; the policy keeps the last step.
#[test]
fn two_step_my_account_in_the_console() {
    use pkgpod_server::mfa::soft_key::SoftKey;
    use reqwest::Method;
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    let origin = s.api.trim_end_matches('/').to_string();
    s.add_user("dev", &[]);
    let me = Session::of(&s, "dev", "dev-password");
    let (st, page) = me.page("/account");
    assert_eq!(st, 200, "{page}");
    for want in [
        "<a href=\"#a-2fa\" class=\"on\">Two-step sign-in</a>",
        "Off.</span> You sign in with your password alone.",
        "data-drawer=\"d-totp\">Set up…</button>",
        "data-src=\"/account/app\"",
        "<span>Current</span>",
        "Change password</button>",
        "<span class=\"sub\">This browser</span>",
        "data-modal=\"m-keyadd\">Add a security key</button>",
        "id=\"tokens\"",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("style="), "{page}");

    // The app set up in its drawer: the first step's codes, once.
    let (st, part) = me.page("/account/app");
    assert_eq!(st, 200, "{part}");
    assert!(part.contains("<svg"), "{part}");
    let phone = Phone::of(between(&part, "<p class=\"mono secret\">", "<"));
    let (_, said) = me.form("/c/me/totp/confirm", &[("code", "000000")]);
    assert!(said.contains("the code does not match"), "{said}");
    let (h, said) = me.form("/c/me/totp/confirm", &[("code", &phone.code())]);
    assert_eq!(h["hx-retarget"], "#totp-body");
    assert!(said.contains("<h2>Save your recovery codes</h2>"), "{said}");
    assert_eq!(said.matches("<li>").count(), 10, "{said}");
    assert!(said.contains(">Continue</a>"), "{said}");
    let (_, page) = me.page("/account");
    for want in [
        "On.</span> After your password, you give a code from your authenticator app.",
        "10 of 10 left.",
        "data-modal=\"m-appoff\">Turn off…</button>",
        "Two-step sign-in goes off, and your 10 recovery codes stop working.",
        "<span>A code from your authenticator app, or a recovery code</span>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }

    // New codes for a current step, shown once in the modal.
    let (_, said) = me.form("/c/me/recovery-codes", &[("code", "")]);
    assert!(
        said.contains("one of your current steps is needed"),
        "{said}"
    );
    let (h, said) = me.form("/c/me/recovery-codes", &[("code", &phone.code())]);
    assert_eq!(h["hx-retarget"], "#newcodes-body");
    assert!(
        said.contains("Any codes you had before no longer work."),
        "{said}"
    );
    assert!(said.contains(">Done</a>"), "{said}");

    // A key: renamed; removed by its own touch.
    let key = SoftKey::new(21);
    let (id, codes) = me.add_key(&key, "Blue key", json!({"code": phone.code()}));
    assert_eq!(codes.len(), 0, "not the first step");
    let (_, page) = me.page("/account");
    for want in [
        "you give a code from your authenticator app or touch a security key.",
        "Blue key: added ",
        ", used never.",
        &format!("data-modal=\"m-key-{id}-rm\">Remove…</button>"),
        "<p>Your authenticator app still signs you in.</p>",
        "<button class=\"btn\" type=\"button\" data-key-step>Touch your security key</button>",
        "<span>or a code from your authenticator app, or a recovery code</span>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    let (h, said) = me.form(&format!("/c/me/keys/{id}/rename"), &[("name", "Green key")]);
    assert!(
        said.contains("Renamed the security key Green key."),
        "{said}"
    );
    assert_eq!(h["hx-refresh"], "true");
    let (_, o) = me.call(Method::POST, "/api/v1/me/keys/challenge", Value::Null);
    let a = key.assert(&o, &origin);
    let field = |k: &str| a[k].as_str().unwrap().to_string();
    let (cred, cd, ad, sig) = (
        field("credential_id"),
        field("client_data_json"),
        field("authenticator_data"),
        field("signature"),
    );
    let (_, said) = me.form(
        &format!("/c/me/keys/{id}/delete"),
        &[
            ("code", ""),
            ("credential_id", &cred),
            ("client_data_json", &cd),
            ("authenticator_data", &ad),
            ("signature", &sig),
        ],
    );
    assert!(said.contains("Removed the security key."), "{said}");
    let (_, said) = me.form("/c/me/totp/delete", &[("code", &phone.code())]);
    assert!(
        said.contains("Turned off your authenticator app."),
        "{said}"
    );
    let audited = audited_rows(&s, "dev", "two-step off");
    assert_eq!(audited, ["authenticator app", "security key Green key"]);

    // Other browsers: one logged out, then the rest.
    let other = Session::of(&s, "dev", "dev-password");
    let (_, page) = me.page("/account");
    let sid = between(&page, "hx-post=\"/c/me/sessions/", "/delete\"").to_string();
    let (h, said) = me.form(&format!("/c/me/sessions/{sid}/delete"), &[]);
    assert_eq!(said, "");
    let told = h["hx-trigger"].to_str().unwrap();
    assert!(told.contains("Logged out "), "{told}");
    assert_eq!(other.page("/account").0, 303, "logged out");
    let _third = Session::of(&s, "dev", "dev-password");
    let (_, said) = me.form("/c/me/sessions/delete", &[]);
    assert!(said.contains("Logged out 1 other browser."), "{said}");
    assert_eq!(me.page("/account").0, 200, "this one stays");

    // A key-only user: the last step, which the policy keeps; an app
    // set up beside it.
    s.add_user("dave", &[]);
    let dave = Session::of(&s, "dave", "dave-password");
    let (id, codes) = dave.add_key(&SoftKey::new(22), "Yellow key", Value::Null);
    assert_eq!(codes.len(), 10, "the first step");
    let (_, page) = dave.page("/account");
    for want in [
        "On.</span> After your password, you touch your security key.",
        "You have no authenticator app: making new ones asks for one of these, or a touch of \
         your key.",
        "data-drawer=\"d-totp\">Set up…</button>",
        "<p class=\"never\">It is your last second step.</p>",
        "<span>or one of your recovery codes</span>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    s.pkgpod("settings set --two-factor everyone");
    let (_, page) = dave.page("/account");
    assert!(page.contains("This server asks it of everyone."), "{page}");
    assert!(
        page.contains("It is your last second step, and this server asks you for one"),
        "{page}"
    );
    let (_, said) = dave.form(&format!("/c/me/keys/{id}/delete"), &[("code", "x")]);
    assert!(
        said.contains("this server asks you for two-step sign-in"),
        "{said}"
    );
    // Lane x (P10d): Set up… asks one of dave's steps first, and shows
    // no app to set up until then.
    let (_, part) = dave.page("/account/app");
    for want in [
        "<p class=\"lead\">First show it is you, with a step you have now.</p>",
        "hx-post=\"/c/me/totp/begin\"",
        "data-key-step>Touch your security key</button>",
        "<span>or one of your recovery codes</span>",
    ] {
        assert!(part.contains(want), "{want}: {part}");
    }
    assert!(!part.contains("secret"), "{part}");
    let (_, said) = dave.form("/c/me/totp/begin", &[("code", "")]);
    assert!(
        said.contains("one of your current steps is needed"),
        "{said}"
    );
    let (h, part) = dave.form("/c/me/totp/begin", &[("code", &codes[0])]);
    assert_eq!(h["hx-retarget"], "#totp-app");
    let phone = Phone::of(between(&part, "<p class=\"mono secret\">", "<"));
    let (h, said) = dave.form("/c/me/totp/confirm", &[("code", &phone.code())]);
    assert!(said.contains("Turned on your authenticator app."), "{said}");
    assert_eq!(h["hx-refresh"], "true");
}

/// Lane a (P10c): My account of who has no password. A directory's
/// user changes it there and cannot unlink the directory; one who signs
/// in elsewhere sets a password with no current one, then logs in with
/// it.
#[test]
fn two_step_my_account_without_a_password() {
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    ldap_integration(&s, "corp-ldap");
    gitea_integration(&s, "corp-sso");
    s.add_user("carol", &[]);
    let carol = Session::of(&s, "carol", "carol-password");
    passwordless(&s, "carol", "corp-ldap");
    let (_, page) = carol.page("/account");
    for want in [
        "Off.</span> You sign in with your corp-ldap password alone.",
        "Your password is the corp-ldap directory's. Change it there; it works here at once.",
        "<button class=\"btn small\" type=\"button\" disabled>Unlink…</button><span \
         class=\"why-off\">How you sign in: link another account first.</span>",
        "href=\"/login/sso/corp-sso?link=1\">Link corp-sso</a>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("name=\"old\""), "{page}");

    s.add_user("erin", &[]);
    let erin = Session::of(&s, "erin", "erin-password");
    passwordless(&s, "erin", "corp-sso");
    let (_, page) = erin.page("/account");
    for want in [
        "Off.</span> You sign in with corp-sso, which asks its own second step if it has one.",
        "You have no password here: you sign in with corp-sso.",
        "Set password</button>",
        "Your only way to sign in: set a password, or link another account, first.",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("name=\"old\""), "{page}");
    let (h, said) = erin.form(
        "/c/password",
        &[("new", "erin-new-password"), ("again", "erin-new-password")],
    );
    assert!(said.contains("Password set. Log in again"), "{said}");
    assert_eq!(h["hx-redirect"], "/login");
    let again = Session::of(&s, "erin", "erin-new-password");
    let (_, page) = again.page("/account");
    assert!(page.contains("Change password</button>"), "{page}");
    assert!(page.contains("data-modal=\"m-unlink-"), "{page}");
}

/// Lane p (P10e): one who has no password and signs in in two steps
/// sets a first one with one of those steps, not with their session
/// alone: the API asks a code (or a key's touch) and counts a wrong
/// one; My account's form asks it under New and Again.
#[test]
fn two_step_a_first_password_asks_a_step() {
    use reqwest::Method;
    let s = Server::start();
    s.pkgpod(&format!("settings set --console-url {}", s.api));
    gitea_integration(&s, "corp-sso");
    s.add_user("fay", &[]);
    let fay = Session::of(&s, "fay", "fay-password");
    let (_, codes) = fay.turn_on_app();
    passwordless(&s, "fay", "corp-sso");
    let (_, page) = fay.page("/account");
    for want in [
        "<form hx-post=\"/c/password\" hx-target=\"next .result\" data-step-form>",
        "Then show it is you, with a step you have now.",
        "A code from your authenticator app, or a recovery code</span><input class=\"in\" \
         name=\"code\"",
        "Set password</button>",
    ] {
        assert!(page.contains(want), "{want}: {page}");
    }
    assert!(!page.contains("name=\"old\""), "{page}");
    let path = "/api/v1/me/password";
    let (st, v) = fay.call(Method::POST, path, json!({"new": "fay-new-password"}));
    assert_eq!((st, &v["field"]), (400, &json!("code")), "{v}");
    let wrong = json!({"new": "fay-new-password", "code": "000000"});
    let (st, v) = fay.call(Method::POST, path, wrong);
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
    let (h, said) = fay.form(
        "/c/password",
        &[
            ("new", "fay-new-password"),
            ("again", "fay-new-password"),
            ("code", &codes[0]),
        ],
    );
    assert!(said.contains("Password set. Log in again"), "{said}");
    assert_eq!(h["hx-redirect"], "/login");
}

/// Lane a (P10e): one who signs in in two steps links their entry at a
/// directory with one of those steps, not their password here, which
/// goes with it: the directory's then signs them in, still in two
/// steps. Without a step nothing is linked.
#[test]
fn two_step_linking_a_directory_entry_asks_a_step() {
    use pkgpod_server::sso::ldap::testutil::{Mode, fake};
    let s = Server::start();
    let (url, _) = fake(Mode::Answer);
    s.pkgpod(&format!(
        "signin create dir --kind ldap --config ldap.url={url} --config ldap.plain=true \
         --config ldap.user_dn=uid={{user}},ou=people,dc=example,dc=org"
    ));
    s.add_user("gus", &[]);
    let gus = Session::of(&s, "gus", "gus-password");
    let (_, codes) = gus.turn_on_app();
    let (_, page) = gus.page("/account");
    let modal = between(&page, "id=\"m-dir-1\"", "</form>");
    for want in [
        "<form hx-post=\"/c/me/directory/dir\" hx-target=\"#m-dir-1-result\" data-step-form>",
        "Linking drops your password here, and you log in again.",
        "Then show it is you, with a step you have now.",
        "name=\"code\"",
    ] {
        assert!(modal.contains(want), "{want}: {modal}");
    }
    assert!(!modal.contains("name=\"old\""), "{modal}");
    let entry = [("user", "alice"), ("password", "hello123")];
    let with = |more: &[(&'static str, &str)]| {
        let mut f: Vec<(&str, &str)> = entry.to_vec();
        f.extend_from_slice(more);
        gus.form("/c/me/directory/dir", &f)
    };
    let (_, said) = with(&[("old", "gus-password")]);
    assert!(
        said.contains("one of your current steps is needed"),
        "{said}"
    );
    let (_, said) = with(&[("code", "000000")]);
    assert!(said.contains("Enter the code"), "{said}");
    assert_eq!(db_rows(&s, "SELECT count(*) FROM identities"), ["0"]);
    let (h, said) = with(&[("code", &codes[0])]);
    assert!(
        said.contains("Linked your dir account alice. Log in again with your dir password."),
        "{said}"
    );
    assert_eq!(h["hx-redirect"], "/login");
    let (st, v) = login(&s, json!({"user": "gus", "password": "gus-password"}));
    assert_eq!(st, 401, "{v}");
    assert_ne!(v["code"], "second_factor", "{v}");
    let (st, v) = login(&s, json!({"user": "gus", "password": "hello123"}));
    assert_eq!((st, &v["code"]), (401, &json!("second_factor")), "{v}");
}

/// `pkgpod admin <args>` on `s`'s data with `stdin`: (ok, output).
fn admin_in(s: &Server, args: &[&str], stdin: &str) -> (bool, String) {
    use std::io::Write;
    let mut ch = std::process::Command::new(env!("CARGO_BIN_EXE_pkgpod"))
        .arg("admin")
        .arg("-c")
        .arg(s.dir.path().join("pkgpod.toml"))
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let _ = ch
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{stdin}\n").as_bytes());
    let o = ch.wait_with_output().unwrap();
    let out = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    (o.status.success(), out)
}

/// A server admin's resets: who `two_factor` would ask (the preview);
/// a user's two-step sign-in turned off through the API (`pkgpod user
/// reset-2fa`) and on the server's machine (`pkgpod admin reset-2fa`,
/// a server admin's own whatever the policy), audited.
#[test]
fn two_step_an_admin_resets_it_and_previews_the_policy() {
    use reqwest::Method;
    let s = Server::start();
    s.add_user("dev", &[]);
    s.add_user("ops", &[]);
    let preview = |value: &str| {
        let (st, v, _) = call(
            &s,
            Method::GET,
            &format!("/api/v1/settings/two-factor-preview?value={value}"),
            As::User("admin", &admin_password(&s)),
            Value::Null,
        );
        assert_eq!(st, 200, "{v}");
        let mut names: Vec<String> = v["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u.as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    };
    let dev = Session::of(&s, "dev", "dev-password");
    dev.turn_on_app();
    assert_eq!(preview("everyone"), ["admin", "ops"]);
    assert_eq!(preview("admins"), ["admin"]);
    assert!(preview("off").is_empty());
    let (st, v, _) = call(
        &s,
        Method::GET,
        "/api/v1/settings/two-factor-preview?value=some",
        As::User("admin", &admin_password(&s)),
        Value::Null,
    );
    assert_eq!((st, &v["field"]), (400, &json!("value")), "{v}");
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/settings/two-factor-preview?value=admins",
        As::User("ops", "ops-password"),
        Value::Null,
    );
    assert_eq!(st, 403, "server admins only");

    // Through the API, by a server admin.
    let out = s.pkgpod("user reset-2fa dev -y");
    assert!(
        out.contains("the authenticator app, 10 recovery codes"),
        "{out}"
    );
    let (st, v) = login(&s, json!({"user": "dev", "password": "dev-password"}));
    assert_eq!(st, 201, "the password alone again: {v}");
    let audited = audited_rows(&s, "dev", "two-step reset");
    assert_eq!(audited, ["the authenticator app, 10 recovery codes"]);
    let (st, _, _) = call(
        &s,
        Method::DELETE,
        "/api/v1/users/ops/two-step",
        As::User("dev", "dev-password"),
        Value::Null,
    );
    assert_eq!(st, 403, "server admins only");

    // On the server's machine, whatever the policy: the admin's own.
    let me = Session::of(&s, "admin", &admin_password(&s));
    me.turn_on_app();
    s.pkgpod("settings set --two-factor admins");
    let (ok, out) = s.admin(&["reset-2fa", "admin"]);
    assert!(ok, "{out}");
    assert!(out.contains("the authenticator app"), "{out}");
    let pw = admin_password(&s);
    let (st, v) = login(&s, json!({"user": "admin", "password": pw}));
    assert_eq!(
        (st, &v["code"]),
        (403, &json!("second_factor_setup")),
        "{v}"
    );
    s.pkgpod("settings set --two-factor off");
    let audited = audited_rows(&s, "admin", "two-step reset");
    assert_eq!(
        audited,
        ["the authenticator app, 10 recovery codes; on the server's machine"]
    );
    let (ok, out) = s.admin(&["reset-2fa", "nobody"]);
    assert!(!ok, "{out}");
}

/// The first admin's password file goes when that password changes,
/// not when another user's does; `pkgpod admin reset-password` lifts
/// the user's locks and is audited, as `admin unlock` is.
#[test]
fn two_step_the_first_admin_s_file_goes_with_its_password() {
    use reqwest::Method;
    let s = Server::start();
    s.add_user("dev", &[]);
    let file = s.dir.path().join("data/admin-password");
    let pw = admin_password(&s);
    // Another user's password: the file stays.
    let (ok, out) = admin_in(
        &s,
        &["reset-password", "dev", "--password-stdin"],
        "dev-password-2",
    );
    assert!(ok, "{out}");
    assert!(file.exists());
    let audited = audited_rows(&s, "dev", "password");
    assert!(
        audited[0].starts_with("reset on the server's machine"),
        "{audited:?}"
    );
    // Locked by wrong passwords, lifted by the reset. At once: the
    // answers after the second wait, each its own time; one the server
    // was too busy for (503) is sent again.
    let wrong = || {
        for _ in 0..10 {
            let (st, _, _) = call(
                &s,
                Method::GET,
                "/api/v1/me",
                As::User("dev", "not-the-password"),
                Value::Null,
            );
            if st != 503 {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    };
    std::thread::scope(|sc| {
        for _ in 0..11 {
            sc.spawn(wrong);
        }
    });
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/me",
        As::User("dev", "dev-password-2"),
        Value::Null,
    );
    assert_eq!(st, 429, "locked");
    let (ok, out) = admin_in(
        &s,
        &["reset-password", "dev", "--password-stdin"],
        "dev-password-3",
    );
    assert!(ok && out.contains("1 lock(s) lifted"), "{out}");
    let (st, _, _) = call(
        &s,
        Method::GET,
        "/api/v1/me",
        As::User("dev", "dev-password-3"),
        Value::Null,
    );
    assert_eq!(st, 200, "unlocked");
    let (ok, out) = s.admin(&["unlock", "dev"]);
    assert!(ok, "{out}");
    let audited = audited_rows(&s, "dev", "login unlock");
    assert_eq!(audited, ["0 lock(s), on the server's machine"]);
    // The first admin's, through the API: gone.
    let (st, v, _) = call(
        &s,
        Method::PATCH,
        "/api/v1/users/admin",
        As::User("admin", &pw),
        json!({"password": "admin-password-2"}),
    );
    assert_eq!(st, 200, "{v}");
    assert!(!file.exists(), "the file went with the password");
}

/// One's console sessions: listed (the one asking marked), one ended by
/// its id, all the others ended; a server admin ends all of a user's.
#[test]
fn two_step_sessions_are_listed_and_logged_out() {
    use reqwest::Method;
    let s = Server::start();
    s.add_user("dev", &[]);
    let a = Session::of(&s, "dev", "dev-password");
    let b = Session::of(&s, "dev", "dev-password");
    let c = Session::of(&s, "dev", "dev-password");
    let (st, v) = a.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    assert_eq!(st, 200, "{v}");
    let all = v.as_array().unwrap();
    assert_eq!(all.len(), 3, "{v}");
    let mine: Vec<&Value> = all.iter().filter(|x| x["current"] == true).collect();
    assert_eq!(mine.len(), 1, "{v}");
    assert_eq!(
        (&mine[0]["method"], &mine[0]["state"]),
        (&json!("password"), &json!("full"))
    );
    assert!(!v.to_string().contains(&a.sid), "no cookie in the list");
    // b's id, as b sees it.
    let (_, bv) = b.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    let bid = bv
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["current"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _) = a.call(
        Method::DELETE,
        &format!("/api/v1/me/sessions/{bid}"),
        Value::Null,
    );
    assert_eq!(st, 204);
    let (st, _) = b.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    assert_eq!(st, 401, "b ended");
    let (st, _) = a.call(
        Method::DELETE,
        &format!("/api/v1/me/sessions/{bid}"),
        Value::Null,
    );
    assert_eq!(st, 404);
    // Another's session is not one's own.
    s.add_user("ops", &[]);
    let o = Session::of(&s, "ops", "ops-password");
    let (_, ov) = o.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    let oid = ov[0]["id"].as_str().unwrap().to_string();
    let (st, _) = a.call(
        Method::DELETE,
        &format!("/api/v1/me/sessions/{oid}"),
        Value::Null,
    );
    assert_eq!(st, 404);
    // All but this one.
    let (st, v) = a.call(Method::DELETE, "/api/v1/me/sessions", Value::Null);
    assert_eq!((st, &v["ended"]), (200, &json!(1)), "{v}");
    let (st, _) = c.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    assert_eq!(st, 401, "c ended");
    let (st, _) = a.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    assert_eq!(st, 200, "this one stays");
    assert!(!audited_rows(&s, "dev", "logout").is_empty());
    // A server admin ends all of a user's.
    let (st, v, _) = call(
        &s,
        Method::DELETE,
        "/api/v1/users/dev/sessions",
        As::User("admin", &admin_password(&s)),
        Value::Null,
    );
    assert_eq!((st, &v["ended"]), (200, &json!(1)), "{v}");
    let (st, _) = a.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    assert_eq!(st, 401);
    let (st, _) = o.call(Method::GET, "/api/v1/me/sessions", Value::Null);
    assert_eq!(st, 200, "another user's stays");
}
