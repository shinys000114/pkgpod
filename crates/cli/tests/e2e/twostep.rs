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
    s.pkgpod("settings --two-factor everyone");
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
    s.pkgpod("settings --two-factor off");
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
    s.pkgpod(&format!("settings --console-url {}", s.api));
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
    // The challenge is spent; the key is registered once.
    let (st, v) = me.call(Method::POST, "/api/v1/me/keys", body);
    assert_eq!(st, 400, "{v}");
    let (_, o) = me.call(Method::POST, options, Value::Null);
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
    s.pkgpod("settings --two-factor everyone");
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
    // The last key stays while the policy asks for one.
    let (st, v) = me.call(Method::DELETE, &path, Value::Null);
    assert_eq!(st, 403, "{v}");
    s.pkgpod("settings --two-factor off");
    let (st, v) = me.call(Method::DELETE, &path, Value::Null);
    assert_eq!(st, 204, "{v}");
    let (_, v) = me.call(Method::GET, "/api/v1/me/two-step", Value::Null);
    assert_eq!((&v["keys"], &v["recovery_codes"]), (&json!([]), &json!(0)));
    assert_eq!(
        audited_rows(&s, "kim", "two-step off"),
        ["security key Red key"]
    );
}
