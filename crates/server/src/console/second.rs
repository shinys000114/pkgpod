// SPDX-License-Identifier: AGPL-3.0-only

//! The second step of signing in (lane a, P10b): after a right
//! password, an authenticator app's code or a recovery code (or a
//! security key) makes the session a full one; a user the server asks
//! to turn two-step sign-in on first sets up an authenticator app here,
//! and keeps the recovery codes shown once. A signed-in user without a
//! second step sets one up on the same page. Where the user was going
//! (`next`, a page of the console's own) is carried through.

use std::time::Duration;

use axum::extract::FromRequest;

use crate::auth::lockout::{ClientAddr, Refused};
use crate::auth::{SessionState, User};

use super::login::{NextQ, cookie_header, mark_logged_in, next_of, secure};
use super::*;

#[derive(Template)]
#[template(path = "second.html")]
pub(crate) struct SecondPage {
    pub(crate) s: Shell,
    pub(crate) error: Option<String>,
    /// The session's CSRF token, sent back with the form.
    pub(crate) csrf: String,
    pub(crate) next: String,
    pub(crate) user: String,
    /// What the page asks: "code" (the second step), "enrol" (turning
    /// one on) or "codes" (recovery codes to keep).
    pub(crate) mode: &'static str,
    /// The server asks the user for two-step sign-in.
    pub(crate) required: bool,
    /// Enrolment: the QR code (SVG) and the seed in base32.
    pub(crate) qr: String,
    pub(crate) secret: String,
    /// Recovery codes, shown once, and where to go on.
    pub(crate) codes: Vec<String>,
    pub(crate) go: String,
    /// The session is signing in (not a full one).
    pub(crate) signing_in: bool,
}

impl SecondPage {
    fn new(s: Shell, csrf: &str, next: &str, user: &User, mode: &'static str) -> SecondPage {
        SecondPage {
            s,
            error: None,
            csrf: csrf.to_string(),
            next: next.to_string(),
            user: user.name.clone(),
            mode,
            required: false,
            qr: String::new(),
            secret: String::new(),
            codes: Vec::new(),
            go: onward(next),
            signing_in: true,
        }
    }
}

/// The login page, coming back to `next` after.
fn to_login(next: &str) -> Response {
    Redirect::to(&match next_of(next) {
        n if n.is_empty() => "/login".to_string(),
        n => format!("/login?next={}", enc(&n)),
    })
    .into_response()
}

/// `next` in a query string.
pub(crate) fn enc(next: &str) -> String {
    crate::serving::percent_encode(next).replace('+', "%2B")
}

/// Where a finished sign-in goes: `next`, else the repositories.
fn onward(next: &str) -> String {
    match next_of(next) {
        n if n.is_empty() => "/".to_string(),
        n => n,
    }
}

/// The frame of these pages: no menu; the session's CSRF token for the
/// page's script ([`Shell::csrf`]).
fn shell(csrf: &str) -> Shell {
    Shell {
        csrf: csrf.to_string(),
        ..Shell::anon()
    }
}

/// The session of the request, of any state: its id, user, CSRF token
/// and state.
async fn session_of(app: &Arc<App>, h: &HeaderMap) -> Option<(String, User, String, SessionState)> {
    let sid = api::cookie(h, api::session_cookie(app, h))?;
    let (app2, s) = (app.clone(), sid.clone());
    let (u, csrf, state) = tokio::task::spawn_blocking(move || app2.auth.session_state(&s))
        .await
        .ok()??;
    Some((sid, u, csrf, state))
}

/// The page for a session in `state` of `u`: the code asked for, or
/// an authenticator app to set up; `error` said on it.
async fn page_for(
    app: &Arc<App>,
    u: &User,
    csrf: &str,
    state: SessionState,
    next: &str,
    error: Option<String>,
) -> Response {
    let (app2, u2) = (app.clone(), u.clone());
    let read = tokio::task::spawn_blocking(move || -> Result<_> {
        let on = app2.auth.two_step_on(u2.id)?;
        let required = app2.auth.policy_covers(&u2)?;
        let enrol = match (state, on) {
            (SessionState::Pending, _) | (SessionState::Full, true) => None,
            _ => Some(app2.totp_enrolment(&u2, false)?),
        };
        Ok((on, required, enrol))
    })
    .await;
    let (on, required, enrol) = match read {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return page_err(shell(csrf), e),
        Err(e) => return page_err(shell(csrf), e.into()),
    };
    if state == SessionState::Full && on {
        // Nothing to do here: signed in, with a second step.
        return Redirect::to(&onward(next)).into_response();
    }
    let mut p = match enrol {
        None => SecondPage::new(shell(csrf), csrf, next, u, "code"),
        Some(e) => {
            let mut p = SecondPage::new(shell(csrf), csrf, next, u, "enrol");
            p.qr = e.qr;
            p.secret = e.secret;
            p
        }
    };
    p.required = required;
    p.error = error;
    p.signing_in = state != SessionState::Full;
    render(&p)
}

pub(crate) async fn second_page(State(app): St, h: HeaderMap, Query(q): Query<NextQ>) -> Response {
    let next = next_of(&q.next);
    match session_of(&app, &h).await {
        Some((_, u, csrf, state)) => page_for(&app, &u, &csrf, state, &next, None).await,
        None => to_login(&next),
    }
}

#[derive(Deserialize)]
pub(crate) struct SecondForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    next: String,
}

/// A session made full: its cookie again for 12 hours, the login
/// audited, on to `next`.
fn signed_in(
    app: &App,
    h: &HeaderMap,
    sid: &str,
    u: &User,
    method: &str,
    to: Response,
) -> Response {
    app.auth
        .audit(&u.name, "login", &u.name, &format!("console, {method}"));
    mark_logged_in(app);
    let mut r = to;
    let sec = secure(app, h);
    r.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(
            api::session_cookie(app, h),
            sid,
            crate::auth::SESSION_SECS,
            sec,
        ),
    );
    r
}

/// The second step's form: a code (an authenticator app's or a
/// recovery code) of a session whose second step is to come, which
/// then is a full one; or the first code of the authenticator app being
/// set up, which turns it on (and a session that could only do that is
/// then a full one) and shows the recovery codes made with it. Read as
/// small and quick as the login form.
pub(crate) async fn second(
    State(app): St,
    ClientAddr(addr): ClientAddr,
    h: HeaderMap,
    req: Request,
) -> Response {
    let Some((sid, u, csrf, state)) = session_of(&app, &h).await else {
        return to_login("");
    };
    let form = |st: StatusCode, _: &str| {
        let mut r = msg(false, "The form could not be read; try again.");
        *r.status_mut() = st;
        r
    };
    let req = match crate::ops::limit::small_body(req, crate::ops::limit::LOGIN_BODY, form).await {
        Ok(req) => req,
        Err(r) => return *r,
    };
    let f = match Form::<SecondForm>::from_request(req, &()).await {
        Ok(Form(f)) => f,
        Err(e) => return e.into_response(),
    };
    let next = next_of(&f.next);
    let again = |e: String| page_for(&app, &u, &csrf, state, &next, Some(e));
    if f.csrf != csrf {
        return again("The form expired; try again.".into()).await;
    }
    match state {
        SessionState::Pending => {
            let (app2, u2, code, at) = (app.clone(), u.clone(), f.code.clone(), addr.clone());
            let r =
                tokio::task::spawn_blocking(move || app2.second_step(&u2, &code, "console", &at))
                    .await
                    .unwrap_or(Err(Refused::Wrong(Duration::ZERO)));
            match r {
                Ok(method) => match app.auth.finish_session(&sid, method) {
                    Ok(true) => signed_in(
                        &app,
                        &h,
                        &sid,
                        &u,
                        method,
                        Redirect::to(&onward(&next)).into_response(),
                    ),
                    Ok(false) => to_login(&next),
                    Err(e) => again(told(e)).await,
                },
                Err(Refused::Locked(secs)) => {
                    let mut r = again(format!(
                        "Too many wrong codes: try again in {} minutes.",
                        secs.div_ceil(60)
                    ))
                    .await;
                    *r.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                    r.headers_mut().insert(header::RETRY_AFTER, secs.into());
                    r
                }
                Err(Refused::Wrong(d)) => {
                    tokio::time::sleep(d).await;
                    again("Wrong code: try again.".into()).await
                }
                Err(Refused::SecondFactor | Refused::Enroll) => {
                    again("Wrong code: try again.".into()).await
                }
            }
        }
        SessionState::Enroll | SessionState::Full => {
            let (app2, u2, code) = (app.clone(), u.clone(), f.code.clone());
            let r = tokio::task::spawn_blocking(move || app2.totp_confirm(&u2, &code)).await;
            let codes = match r {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return again(told(e)).await,
                Err(e) => return again(told(Error::from(e))).await,
            };
            let go = onward(&next);
            let to = if codes.is_empty() {
                Redirect::to(&go).into_response()
            } else {
                let mut p = SecondPage::new(shell(&csrf), &csrf, &next, &u, "codes");
                p.codes = codes;
                p.go = go;
                render(&p)
            };
            if state == SessionState::Enroll {
                match app.auth.finish_session(&sid, "totp") {
                    Ok(true) => signed_in(&app, &h, &sid, &u, "totp", to),
                    _ => to_login(&next),
                }
            } else {
                to
            }
        }
    }
}
