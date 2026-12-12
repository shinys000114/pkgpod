// SPDX-License-Identifier: AGPL-3.0-only

//! One's own two-step sign-in (lane a, P10b): what is on, an
//! authenticator app set up and confirmed, turned off, new recovery
//! codes. These are a console session's alone ([`Own`]): never a
//! token's, nor a password's sent with each request, so a token that
//! leaks cannot turn the second step off or set up its own. A session
//! that may only turn a second step on (the server's `two_factor`
//! asks it) reaches the routes that set one up; once one is on it is a
//! full session.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::now;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{blocking, cookie, cross_site_write, session_cookie};
use crate::auth::lockout::{ClientAddr, Refused};
use crate::auth::seal::Bound;
use crate::auth::{SESSION_SECS, SessionState, User, steps};
use crate::mfa::{base32, qr, totp};
use crate::{App, Error, Result};

type St = State<Arc<App>>;

/// What a token or a password is told at these routes.
const IN_THE_CONSOLE: &str = "two-step sign-in is set up in the console (My account), signed in \
     there: not with a token or a password";

/// The caller of a route of one's own two-step sign-in: a console
/// session, its CSRF token sent with a change. One whose second step is
/// still to come reaches nothing here (401); one that may only turn a
/// second step on reaches only the routes that say so ([`Own::full`]).
pub struct Own {
    pub user: User,
    pub state: SessionState,
    /// The session's cookie value.
    pub sid: String,
}

impl FromRequestParts<Arc<App>> for Own {
    type Rejection = Error;

    async fn from_request_parts(p: &mut Parts, app: &Arc<App>) -> Result<Self> {
        let host = p
            .headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(String::from)
            .or_else(|| p.uri.authority().map(|a| a.to_string()))
            .unwrap_or_default();
        if cross_site_write(&p.method, &p.headers, &host) {
            return Err(Error::Forbidden(
                "a change sent from another site is refused".into(),
            ));
        }
        if p.headers.contains_key(header::AUTHORIZATION) {
            return Err(Error::Forbidden(IN_THE_CONSOLE.into()));
        }
        let sid = cookie(&p.headers, session_cookie(app, &p.headers)).ok_or(Error::Unauthorized)?;
        let (app2, s) = (app.clone(), sid.clone());
        let (user, csrf, state) = tokio::task::spawn_blocking(move || app2.auth.session_state(&s))
            .await?
            .ok_or(Error::Unauthorized)?;
        let safe = p.method == Method::GET || p.method == Method::HEAD;
        let sent = p.headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
        if !safe && sent != Some(csrf.as_str()) {
            return Err(Error::Forbidden("missing or wrong X-CSRF-Token".into()));
        }
        if state == SessionState::Pending {
            return Err(Error::Unauthorized);
        }
        Ok(Own { user, state, sid })
    }
}

impl Own {
    /// Refused unless the session is a full one.
    pub fn full(&self) -> Result<()> {
        match self.state {
            SessionState::Full => Ok(()),
            _ => Err(Error::Forbidden(
                "turn two-step sign-in on first: this session may do nothing else".into(),
            )),
        }
    }
}

/// An authenticator app being set up: its seed in base32 (to type in),
/// the `otpauth://` URI and that URI as a QR code (SVG) to scan.
pub struct Enrolment {
    pub secret: String,
    pub uri: String,
    pub qr: String,
}

impl Enrolment {
    pub fn json(&self) -> Value {
        json!({"secret": self.secret, "uri": self.uri, "qr": self.qr})
    }
}

impl App {
    /// The name an authenticator app shows its codes under: the
    /// console's host where `console_url` is set, else pkgpod.
    fn issuer(&self) -> String {
        crate::ops::cli_dl::console_url(self)
            .and_then(|u| u.split_once("://").map(|x| x.1.to_string()))
            .unwrap_or_else(|| "pkgpod".into())
    }

    /// The authenticator app `user` sets up: a new seed (in place of one
    /// not confirmed) when `fresh` or none is being set up, else the one
    /// being set up (a page shown again shows the same code to scan).
    pub fn totp_enrolment(&self, user: &User, fresh: bool) -> Result<Enrolment> {
        let kept = if fresh {
            None
        } else {
            self.auth
                .unconfirmed_totp(user.id)?
                .and_then(|s| self.open_for(Bound::Seed(user.id), &s).ok())
        };
        let seed = match kept {
            Some(s) => s,
            None => {
                let seed = totp::new_seed().to_vec();
                let sealed = self.seal_for(Bound::Seed(user.id), &seed)?;
                self.auth.begin_totp(user.id, &sealed)?;
                seed
            }
        };
        let uri = totp::uri(&self.issuer(), &user.name, &seed);
        Ok(Enrolment {
            secret: base32::encode(&seed),
            qr: qr::svg(&uri),
            uri,
        })
    }

    /// Confirms the authenticator app `user` set up by its first `code`
    /// (as typed): it is on, and the code taken. The recovery codes made
    /// with it when it is the user's first second step (shown once),
    /// else none. Audited.
    pub fn totp_confirm(&self, user: &User, code: &str) -> Result<Vec<String>> {
        let sealed = self.auth.unconfirmed_totp(user.id)?.ok_or_else(|| {
            Error::Conflict(
                "no authenticator app is being set up: start again (POST /api/v1/me/totp)".into(),
            )
        })?;
        let seed = self.open_for(Bound::Seed(user.id), &sealed)?;
        let Some(step) = (self.auth.totp_check)(&seed, &steps::typed_code(code), now(), None)
        else {
            return Err(Error::field(
                "code",
                "the code does not match: type the six digits your authenticator app shows now",
            ));
        };
        let first = self.auth.confirm_totp(user.id, step)?;
        let codes = if first {
            self.auth.make_recovery_codes(user.id)?
        } else {
            Vec::new()
        };
        self.auth
            .audit(&user.name, "two-step on", &user.name, "authenticator app");
        Ok(codes)
    }

    /// Checks `code`, a current code or a recovery code of `user`, before
    /// a change of its second steps (counted as at sign-in when wrong).
    pub fn code_for_change(&self, user: &User, code: &str, addr: &str) -> Result<()> {
        if code.trim().is_empty() {
            return Err(Error::field(
                "code",
                "a code from your authenticator app or a recovery code is needed",
            ));
        }
        match self.second_step(user, code, "api", addr) {
            Ok(_) => Ok(()),
            Err(Refused::Wrong(d)) => Err(Error::SecondFactor(d)),
            Err(r) => Err(r.into()),
        }
    }
}

/// A session just made full answers with its cookie again, for 12
/// hours (it was set for the minutes a second step waits).
pub(crate) fn full_cookie(app: &App, h: &HeaderMap, sid: &str, r: &mut Response) {
    let sec = crate::console::login::secure(app, h);
    r.headers_mut().append(
        header::SET_COOKIE,
        crate::console::login::cookie_header(session_cookie(app, h), sid, SESSION_SECS, sec),
    );
}

/// Makes `own`'s session full once a second step is on, if it may only
/// turn one on (signed in by its password then): audited as a login.
fn enrolled(app: &App, own: &Own, h: &HeaderMap, method: &'static str, r: &mut Response) {
    if own.state == SessionState::Enroll
        && app.auth.finish_session(&own.sid, method).unwrap_or(false)
    {
        app.auth.audit(
            &own.user.name,
            "login",
            &own.user.name,
            &format!("console, {method}"),
        );
        full_cookie(app, h, &own.sid, r);
    }
}

pub(crate) async fn two_step_get(State(app): St, own: Own) -> Result<Json<Value>> {
    own.full()?;
    blocking(&app, move |app| {
        Ok(Json(json!(app.auth.two_step(&own.user)?)))
    })
    .await
}

pub(crate) async fn totp_begin(State(app): St, own: Own) -> Result<Response> {
    blocking(&app, move |app| {
        let e = app.totp_enrolment(&own.user, true)?;
        Ok((StatusCode::CREATED, Json(e.json())).into_response())
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodeReq {
    #[serde(default)]
    pub(crate) code: String,
}

pub(crate) async fn totp_confirm(
    State(app): St,
    own: Own,
    h: HeaderMap,
    Json(req): Json<CodeReq>,
) -> Result<Response> {
    blocking(&app, move |app| {
        let codes = app.totp_confirm(&own.user, &req.code)?;
        let mut r = Json(json!({"recovery_codes": codes})).into_response();
        enrolled(app, &own, &h, "totp", &mut r);
        Ok(r)
    })
    .await
}

pub(crate) async fn totp_delete(
    State(app): St,
    own: Own,
    ClientAddr(addr): ClientAddr,
    Json(req): Json<CodeReq>,
) -> Result<StatusCode> {
    own.full()?;
    let r = blocking(&app, move |app| {
        // The policy's refusal first: no code is taken for nothing.
        if !app.auth.two_step_on(own.user.id)? {
            return Err(Error::NotFound("no authenticator app is on".into()));
        }
        let t = app.auth.two_step(&own.user)?;
        app.auth
            .keep_a_step(&own.user, !t.keys.is_empty(), "the authenticator app")?;
        app.code_for_change(&own.user, &req.code, &addr)?;
        app.auth.totp_off(&own.user)?;
        app.auth.audit(
            &own.user.name,
            "two-step off",
            &own.user.name,
            "authenticator app",
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await;
    match r {
        Err(e) => Err(crate::auth::lockout::after_delay(e).await),
        ok => ok,
    }
}

pub(crate) async fn recovery_codes_new(
    State(app): St,
    own: Own,
    ClientAddr(addr): ClientAddr,
    Json(req): Json<CodeReq>,
) -> Result<Json<Value>> {
    own.full()?;
    let r = blocking(&app, move |app| {
        if !app.auth.two_step_on(own.user.id)? {
            return Err(Error::Conflict(
                "turn two-step sign-in on first: recovery codes go with it".into(),
            ));
        }
        app.code_for_change(&own.user, &req.code, &addr)?;
        let codes = app.auth.make_recovery_codes(own.user.id)?;
        let n = codes.len();
        app.auth.audit(
            &own.user.name,
            "recovery codes",
            &own.user.name,
            &format!("{n} new, the old ones void"),
        );
        Ok(Json(json!({"recovery_codes": codes})))
    })
    .await;
    match r {
        Err(e) => Err(crate::auth::lockout::after_delay(e).await),
        ok => ok,
    }
}
