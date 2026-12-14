// SPDX-License-Identifier: AGPL-3.0-only

//! Logging in and out.

use std::time::Duration;

use axum::extract::FromRequest;

use crate::auth::lockout::{ClientAddr, Refused};
use crate::auth::{NewSession, SessionState, Step};

use super::*;

// ---- login ----

#[derive(Template)]
#[template(path = "login.html")]
pub(crate) struct LoginPage {
    pub(crate) s: Shell,
    pub(crate) error: Option<String>,
    pub(crate) csrf: String,
    /// Where the first admin's password is: said until someone logs in.
    pub(crate) first: bool,
    /// The console's page to go to once logged in ([`local_path`]):
    /// empty for the repositories.
    pub(crate) next: String,
    /// Lane a (P10c): the sign-in integrations to continue with, and
    /// the LDAP ones whose people use this form ([`super::sso::login_ways`]).
    pub(crate) sso: Vec<String>,
    pub(crate) ldap: Vec<String>,
}

impl LoginPage {
    /// The login page, saying `error`, with a new CSRF token.
    fn of(app: &App, csrf: &str, error: Option<String>, next: &str) -> LoginPage {
        let (sso, ldap) = super::sso::login_ways(app);
        LoginPage {
            // Lane k (P12a): the server's name and logo.
            s: Shell {
                brand: crate::ops::brand::Brand::read(&app.db),
                ..Shell::anon()
            },
            error,
            csrf: csrf.to_string(),
            first: first_login(app),
            next: next_of(next),
            sso,
            ldap,
        }
    }
}

/// The login page's query: where to go once logged in.
#[derive(Deserialize, Default)]
pub(crate) struct NextQ {
    #[serde(default)]
    pub(crate) next: String,
}

/// `next` if it is a page of the console's own ([`local_path`]), else
/// empty: a link to log in leads nowhere else.
pub(crate) fn next_of(next: &str) -> String {
    local_path(next).unwrap_or_default()
}

/// The marker (in `state`) set at the console's first login: from then
/// on the login page no longer tells anyone where the first admin's
/// password is kept.
const LOGGED_IN: &str = "console_logged_in";

/// Notes the console's first login ([`LOGGED_IN`]), once.
pub(crate) fn mark_logged_in(app: &App) {
    if matches!(crate::auth::keys::get_state(&app.db, LOGGED_IN), Ok(None))
        && let Err(e) =
            crate::auth::keys::set_state(&app.db, LOGGED_IN, Some(&pkgpod_base::now().to_string()))
    {
        tracing::warn!("{LOGGED_IN}: {e}");
    }
}

/// Does the login page say where the first admin's password is? While
/// its file is there and nobody has logged in here yet.
fn first_login(app: &App) -> bool {
    app.cfg.data_dir.join("admin-password").exists()
        && matches!(crate::auth::keys::get_state(&app.db, LOGGED_IN), Ok(None))
}

#[derive(Template)]
#[template(path = "notfound.html")]
pub(crate) struct NotFoundPage {
    pub(crate) s: Shell,
}

/// What the management listener answers for a path it has nothing at: a
/// page for people, JSON under /api/.
pub async fn not_found(uri: axum::http::Uri) -> Response {
    if uri.path().starts_with("/api/") {
        return Error::NotFound("not found".into()).into_response();
    }
    let mut r = render(&NotFoundPage { s: Shell::anon() });
    *r.status_mut() = StatusCode::NOT_FOUND;
    r
}

pub(crate) fn cookie_header(name: &str, value: &str, max_age: i64, secure: bool) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    ))
    .expect("cookie value")
}

/// Whether the console is served over https: by TLS of its own, or
/// behind a proxy that says so (`X-Forwarded-Proto`).
pub(crate) fn secure(app: &App, h: &HeaderMap) -> bool {
    app.cfg.tls_cert.is_some()
        || h.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https")
}

pub(crate) async fn login_page(State(app): St, h: HeaderMap, Query(q): Query<NextQ>) -> Response {
    let csrf = pkgpod_base::random_hex(16);
    let mut r = render(&LoginPage::of(&app, &csrf, None, &q.next));
    r.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(LOGIN_CSRF, &csrf, 600, secure(&app, &h)),
    );
    r
}

#[derive(Deserialize)]
pub(crate) struct LoginForm {
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) csrf: String,
    #[serde(default)]
    pub(crate) next: String,
}

/// Where a sign-in whose second step is to come (or must be turned on
/// first) goes: the page that asks for it.
pub(crate) const SECOND_STEP_PAGE: &str = "/login/second";

/// A login with the form's user and password. The form is read before
/// anyone is known: whole within ten seconds and no larger than 16 KiB
/// ([`crate::ops::limit::small_body`]), else its page says so, 408 or
/// 413. A user who signs in in two steps (or must turn that on first)
/// gets a session for that alone, for 5 minutes, and goes to
/// [`SECOND_STEP_PAGE`].
pub(crate) async fn login(
    State(app): St,
    ClientAddr(addr): ClientAddr,
    h: HeaderMap,
    req: Request,
) -> Response {
    let again_to = |e: &str, next: &str| {
        let csrf = pkgpod_base::random_hex(16);
        let mut r = render(&LoginPage::of(&app, &csrf, Some(e.to_string()), next));
        r.headers_mut().append(
            header::SET_COOKIE,
            cookie_header(LOGIN_CSRF, &csrf, 600, secure(&app, &h)),
        );
        r
    };
    let form = |st: StatusCode, _: &str| {
        again_to(
            match st {
                StatusCode::REQUEST_TIMEOUT => {
                    "The login form was not sent within 10 seconds; try again."
                }
                StatusCode::PAYLOAD_TOO_LARGE => "The login form is too large.",
                _ => "The login form could not be read; try again.",
            },
            "",
        )
    };
    let req = match crate::ops::limit::small_body(req, crate::ops::limit::LOGIN_BODY, form).await {
        Ok(req) => req,
        Err(r) => return *r,
    };
    let f = match Form::<LoginForm>::from_request(req, &()).await {
        Ok(Form(f)) => f,
        Err(e) => return e.into_response(),
    };
    let again = |e: &str| again_to(e, &f.next);
    if api::cookie(&h, LOGIN_CSRF).as_deref() != Some(f.csrf.as_str()) {
        return again("The login form expired; try again.");
    }
    let (app2, user, pw, at) = (
        app.clone(),
        f.user.clone(),
        f.password.clone(),
        addr.clone(),
    );
    let who =
        pkgpod_proto::client::spawn_blocking(move || app2.auth.sign_in(&user, &pw, "console", &at))
            .await
            .unwrap_or(Err(Refused::Wrong(Duration::ZERO)));
    let (u, step) = match who {
        // Tokens are for programs, not for the console.
        Ok((
            Caller {
                user: Some(u),
                scope: None,
            },
            step,
        )) => (u, step),
        Err(Refused::Locked(secs)) => {
            let mut r = again(&format!(
                "Too many failed logins: try again in {} minutes.",
                secs.div_ceil(60)
            ));
            *r.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            r.headers_mut().insert(header::RETRY_AFTER, secs.into());
            return r;
        }
        Err(Refused::Wrong(d)) => {
            tokio::time::sleep(d).await;
            return again("Wrong user or password.");
        }
        Ok(_) | Err(Refused::SecondFactor | Refused::Enroll) => {
            return again("Wrong user or password.");
        }
    };
    let state = match step {
        Step::Done => SessionState::Full,
        Step::Second => SessionState::Pending,
        Step::Enroll => SessionState::Enroll,
    };
    let ua = h
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let new = NewSession {
        state,
        // Lane b (P10b): a password an LDAP directory checked.
        method: crate::auth::ldap::method(&app.auth, &u),
        addr: &addr,
        ua,
    };
    let (sid, _) = match app.auth.start_session(&u, &new) {
        Ok(s) => s,
        Err(e) => return again(&told(e)),
    };
    let sec = secure(&app, &h);
    if state != SessionState::Full {
        // The password was right; the sign-in is not done.
        app.auth.audit(
            &u.name,
            "login password",
            &u.name,
            &format!("console, {}", state.as_str()),
        );
        // Where the user was going, carried through the second step.
        let to = match next_of(&f.next) {
            n if n.is_empty() => SECOND_STEP_PAGE.to_string(),
            n => format!("{SECOND_STEP_PAGE}?next={}", super::second::enc(&n)),
        };
        let mut r = Redirect::to(&to).into_response();
        let secs = crate::auth::steps::STEP_SECS;
        r.headers_mut().append(
            header::SET_COOKIE,
            cookie_header(api::session_cookie(&app, &h), &sid, secs, sec),
        );
        r.headers_mut()
            .append(header::SET_COOKIE, cookie_header(LOGIN_CSRF, "", 0, sec));
        return r;
    }
    app.auth.audit(&u.name, "login", &u.name, "console");
    mark_logged_in(&app);
    let to = match next_of(&f.next) {
        n if n.is_empty() => "/".to_string(),
        n => n,
    };
    let mut r = Redirect::to(&to).into_response();
    r.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(
            api::session_cookie(&app, &h),
            &sid,
            crate::auth::SESSION_SECS,
            sec,
        ),
    );
    r.headers_mut()
        .append(header::SET_COOKIE, cookie_header(LOGIN_CSRF, "", 0, sec));
    r
}

pub(crate) async fn logout(State(app): St, h: HeaderMap, v: Viewer) -> Response {
    let Who(c) = v.who();
    let name = api::session_cookie(&app, &h);
    if let Some(sid) = api::cookie(&h, name) {
        app.auth.end_session(&sid);
    }
    app.auth.audit(c.name(), "logout", c.name(), "");
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut()
        .insert("HX-Redirect", HeaderValue::from_static("/login"));
    r.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(name, "", 0, secure(&app, &h)),
    );
    r
}
