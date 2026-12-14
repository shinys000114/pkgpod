// SPDX-License-Identifier: AGPL-3.0-only

//! One's own two-step sign-in (lane a, P10b): what is on, an
//! authenticator app set up and confirmed, turned off, new recovery
//! codes. These are a console session's alone ([`Own`]): never a
//! token's, nor a password's sent with each request, so a token that
//! leaks cannot turn the second step off or set up its own. A session
//! that may only turn a second step on (the server's `two_factor`
//! asks it) reaches the routes that set one up; once one is on it is a
//! full session. P10d: one who has a second step gives one of them
//! before another is set up (a stolen session adds none of its own to
//! stand for one), and an authenticator app being set up is its
//! session's alone.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pkgpod_base::now;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{blocking, cookie, cross_site_write, session_cookie};
use crate::auth::factors::NOT_BEING_SET_UP;
use crate::auth::lockout::{ClientAddr, Refused};
use crate::auth::seal::Bound;
use crate::auth::{SESSION_SECS, SessionState, User, steps};
use crate::mfa::webauthn::{self, Rp};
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
        let (user, csrf, state) =
            pkgpod_proto::client::spawn_blocking(move || app2.auth.session_state(&s))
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

    /// The authenticator app `user` sets up from session `sid`: a new
    /// seed (in place of one not confirmed) when `fresh` or none is
    /// being set up there, else the one that session set up (a page
    /// shown again shows the same code to scan). Never one another
    /// session began, nor one older than [`SETUP_SECS`].
    ///
    /// [`SETUP_SECS`]: crate::auth::factors::SETUP_SECS
    pub fn totp_enrolment(&self, user: &User, sid: &str, fresh: bool) -> Result<Enrolment> {
        let kept = if fresh {
            None
        } else {
            self.auth
                .unconfirmed_totp(user.id, sid)?
                .and_then(|s| self.open_for(Bound::Seed(user.id), &s).ok())
        };
        let seed = match kept {
            Some(s) => s,
            None => {
                let seed = totp::new_seed().to_vec();
                let sealed = self.seal_for(Bound::Seed(user.id), &seed)?;
                self.auth.begin_totp(user.id, sid, &sealed)?;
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

    /// Confirms the authenticator app `user` set up from session `sid`
    /// by its first `code` (as typed): it is on, and the code taken. The
    /// recovery codes made with it when it is the user's first second
    /// step (shown once), else none. Audited.
    pub fn totp_confirm(&self, user: &User, sid: &str, code: &str) -> Result<Vec<String>> {
        let sealed = self
            .auth
            .unconfirmed_totp(user.id, sid)?
            .ok_or_else(|| Error::Conflict(NOT_BEING_SET_UP.into()))?;
        let seed = self.open_for(Bound::Seed(user.id), &sealed)?;
        let Some(step) = (self.auth.totp_check)(&seed, &steps::typed_code(code), now(), None)
        else {
            return Err(Error::field(
                "code",
                "the code does not match: type the six digits your authenticator app shows now",
            ));
        };
        let first = self.auth.confirm_totp(user.id, sid, &sealed, step)?;
        let codes = if first {
            self.auth.make_recovery_codes(user.id)?
        } else {
            Vec::new()
        };
        self.auth
            .audit(&user.name, "two-step on", &user.name, "authenticator app");
        Ok(codes)
    }

    /// Checks `step`, one current second step of `user` asked before a
    /// change of its second steps (on session `sid`): a security key's
    /// answer to the challenge kept on the session ([`App::key_assert`],
    /// POST /api/v1/me/keys/challenge), or a current code of the
    /// authenticator app or a recovery code (counted as at sign-in when
    /// wrong).
    pub fn step_for_change(
        &self,
        user: &User,
        sid: &str,
        step: &StepReq,
        addr: &str,
    ) -> Result<()> {
        if let Some(key) = &step.key {
            return self.key_assert(user, sid, key);
        }
        if step.code.trim().is_empty() {
            return Err(Error::field(
                "code",
                "one of your current steps is needed: a code from your authenticator app, a \
                 recovery code, or a touch of your security key",
            ));
        }
        match self.second_step(user, &step.code, "api", addr) {
            Ok(_) => Ok(()),
            Err(Refused::Wrong(d)) => Err(Error::SecondFactor(d)),
            Err(r) => Err(r.into()),
        }
    }

    /// Checks `step` as [`App::step_for_change`] does before another
    /// second step of `user` is set up, when one is on: a session (one
    /// stolen too) adds none of its own to stand for a step of the
    /// user's. The first one asks none.
    pub fn step_for_new(&self, user: &User, sid: &str, step: &StepReq, addr: &str) -> Result<()> {
        if self.auth.two_step_on(user.id)? {
            self.step_for_change(user, sid, step, addr)?;
        }
        Ok(())
    }

    /// An authenticator app set up by `user` from session `sid`, one
    /// current step given when another is on ([`App::step_for_new`]); a
    /// new seed when `fresh`. Refused first while an app is on, so that
    /// no step is taken for nothing.
    pub fn totp_setup(
        &self,
        user: &User,
        sid: &str,
        step: &StepReq,
        addr: &str,
        fresh: bool,
    ) -> Result<Enrolment> {
        if self.auth.two_step(user)?.app {
            return Err(Error::Conflict(
                "an authenticator app is on already: turn it off first to set up another".into(),
            ));
        }
        self.step_for_new(user, sid, step, addr)?;
        self.totp_enrolment(user, sid, fresh)
    }
}

/// One current second step, asked before a change of one's second
/// steps ([`App::step_for_change`]): a code, or a security key's answer.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StepReq {
    /// A code from the authenticator app, or a recovery code.
    #[serde(default)]
    pub code: String,
    /// A security key's answer to the session's challenge.
    #[serde(default)]
    pub key: Option<Assertion>,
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
        crate::console::login::mark_logged_in(app);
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

pub(crate) async fn totp_begin(
    State(app): St,
    own: Own,
    ClientAddr(addr): ClientAddr,
    req: Option<Json<StepReq>>,
) -> Result<Response> {
    let req = req.map(|Json(r)| r).unwrap_or_default();
    let r = blocking(&app, move |app| {
        let e = app.totp_setup(&own.user, &own.sid, &req, &addr, true)?;
        Ok((StatusCode::CREATED, Json(e.json())).into_response())
    })
    .await;
    match r {
        Err(e) => Err(crate::auth::lockout::after_delay(e).await),
        ok => ok,
    }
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
        let codes = app.totp_confirm(&own.user, &own.sid, &req.code)?;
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
    Json(req): Json<StepReq>,
) -> Result<StatusCode> {
    own.full()?;
    let r = blocking(&app, move |app| {
        // No app, then the policy's refusal, first: no step is taken for
        // nothing.
        let t = app.auth.two_step(&own.user)?;
        if !t.app {
            return Err(Error::NotFound("no authenticator app is on".into()));
        }
        app.auth
            .keep_a_step(&own.user, !t.keys.is_empty(), "the authenticator app")?;
        app.step_for_change(&own.user, &own.sid, &req, &addr)?;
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
    Json(req): Json<StepReq>,
) -> Result<Json<Value>> {
    own.full()?;
    let r = blocking(&app, move |app| {
        if !app.auth.two_step_on(own.user.id)? {
            return Err(Error::Conflict(
                "turn two-step sign-in on first: recovery codes go with it".into(),
            ));
        }
        app.step_for_change(&own.user, &own.sid, &req, &addr)?;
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

// Security keys (lane a, P10b): registered from a console session (one
// that may only turn a second step on too) against a challenge kept on
// the session; their relying party is the console's address alone.

/// The server as security keys know it: its RP ID (the console's host)
/// and origin (`console_url`).
pub struct RelyingParty {
    pub id: String,
    pub origin: String,
}

impl RelyingParty {
    pub fn rp(&self) -> Rp<'_> {
        Rp {
            id: &self.id,
            origin: &self.origin,
        }
    }
}

/// What a challenge kept on a session for a new key to answer begins
/// with ([`keys_options`]): only [`key_add`] takes it, and no key of the
/// user's answers it as a current step. Without it, a challenge asked
/// for a step (POST /api/v1/me/keys/challenge, no step given) could be
/// answered by a key registered then, which needs a step.
const FOR_NEW_KEY: &str = "create:";

/// `text`, base64url (padded or not), or a 400 naming `field`.
pub(crate) fn unb64(field: &str, text: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim().trim_end_matches('='))
        .map_err(|_| Error::field(field, format!("{field} is not base64url")))
}

impl App {
    /// The relying party of security keys: from `console_url`, without
    /// which none is registered or asked for.
    pub fn relying_party(&self) -> Result<RelyingParty> {
        let origin = crate::ops::cli_dl::console_url(self).ok_or_else(|| {
            Error::Conflict(
                "security keys need the console's address: a server admin sets console_url \
                 (pkgpod settings set --console-url https://...)"
                    .into(),
            )
        })?;
        let host = origin.split_once("://").map_or(origin.as_str(), |x| x.1);
        let id = match host.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host,
        };
        Ok(RelyingParty {
            id: id.to_string(),
            origin: origin.clone(),
        })
    }

    /// The options of `navigator.credentials.get()` for `user`'s keys,
    /// their challenge kept on session `sid`; none when the user has no
    /// key or no relying party is set.
    pub fn key_request(&self, user: &User, sid: &str) -> Result<Option<Value>> {
        let creds = self.auth.key_credentials(user.id)?;
        let Ok(rp) = self.relying_party() else {
            return Ok(None);
        };
        if creds.is_empty() {
            return Ok(None);
        }
        let ch = webauthn::challenge();
        self.auth.set_challenge(sid, &ch)?;
        Ok(Some(webauthn::request_options(&rp.id, &ch, &creds)))
    }

    /// Checks an assertion of one of `user`'s keys against the challenge
    /// kept on session `sid` (taken, matched or not): its counter is
    /// stored.
    pub fn key_assert(&self, user: &User, sid: &str, a: &Assertion) -> Result<()> {
        let rp = self.relying_party()?;
        let ch = self
            .auth
            .take_challenge(sid)?
            .filter(|c| !c.starts_with(FOR_NEW_KEY))
            .unwrap_or_default();
        let credential = unb64("credential_id", &a.credential_id)?;
        let key = self
            .auth
            .key_of(user.id, &credential)?
            .ok_or_else(|| Error::Invalid("this security key is not one of yours".into()))?;
        let stored = webauthn::StoredKey {
            public_key: &key.public_key,
            alg: key.alg,
            sign_count: key.sign_count,
        };
        let count = webauthn::assert(
            &rp.rp(),
            &ch,
            &stored,
            &unb64("client_data_json", &a.client_data_json)?,
            &unb64("authenticator_data", &a.authenticator_data)?,
            &unb64("signature", &a.signature)?,
        )
        .map_err(|e| Error::Invalid(format!("{e}: try again")))?;
        self.auth.key_used(key.id, count)
    }
}

/// What the browser sends of `navigator.credentials.get()`, base64url.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    /// The console's: where the user was going.
    #[serde(default)]
    pub next: String,
}

/// The options of a security key's registration, one current step
/// given when another is on ([`App::step_for_new`]: checked here, as the
/// session keeps one challenge, which the key's touch takes); refused
/// first without `console_url`.
pub(crate) async fn keys_options(
    State(app): St,
    own: Own,
    ClientAddr(addr): ClientAddr,
    req: Option<Json<StepReq>>,
) -> Result<Json<Value>> {
    let req = req.map(|Json(r)| r).unwrap_or_default();
    let r = blocking(&app, move |app| {
        let rp = app.relying_party()?;
        app.step_for_new(&own.user, &own.sid, &req, &addr)?;
        let ch = webauthn::challenge();
        app.auth
            .set_challenge(&own.sid, &format!("{FOR_NEW_KEY}{ch}"))?;
        let creds = app.auth.key_credentials(own.user.id)?;
        Ok(Json(webauthn::creation_options(
            "pkgpod",
            &rp.id,
            &own.user.id.to_be_bytes(),
            &own.user.name,
            &ch,
            &creds,
        )))
    })
    .await;
    match r {
        Err(e) => Err(crate::auth::lockout::after_delay(e).await),
        ok => ok,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyReq {
    #[serde(default)]
    name: String,
    client_data_json: String,
    attestation_object: String,
}

pub(crate) async fn key_add(
    State(app): St,
    own: Own,
    h: HeaderMap,
    Json(req): Json<KeyReq>,
) -> Result<Response> {
    blocking(&app, move |app| {
        let name = crate::auth::factors::key_name(&req.name)?;
        let rp = app.relying_party()?;
        let ch = app
            .auth
            .take_challenge(&own.sid)?
            .and_then(|c| c.strip_prefix(FOR_NEW_KEY).map(String::from))
            .unwrap_or_default();
        let new = webauthn::register(
            &rp.rp(),
            &ch,
            &unb64("client_data_json", &req.client_data_json)?,
            &unb64("attestation_object", &req.attestation_object)?,
        )
        .map_err(|e| Error::Invalid(format!("{e}: try again")))?;
        let (key, first) = app.auth.add_key(own.user.id, &name, &new)?;
        let codes = if first {
            app.auth.make_recovery_codes(own.user.id)?
        } else {
            Vec::new()
        };
        app.auth.audit(
            &own.user.name,
            "two-step on",
            &own.user.name,
            &format!("security key {name}"),
        );
        let mut r = (
            StatusCode::CREATED,
            Json(json!({"key": key, "recovery_codes": codes})),
        )
            .into_response();
        enrolled(app, &own, &h, "webauthn", &mut r);
        Ok(r)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyName {
    name: String,
}

pub(crate) async fn key_rename(
    State(app): St,
    own: Own,
    Path(id): Path<i64>,
    Json(req): Json<KeyName>,
) -> Result<Json<Value>> {
    own.full()?;
    blocking(&app, move |app| {
        let name = crate::auth::factors::key_name(&req.name)?;
        Ok(Json(json!(app.auth.rename_key(own.user.id, id, &name)?)))
    })
    .await
}

pub(crate) async fn key_challenge(State(app): St, own: Own) -> Result<Json<Value>> {
    own.full()?;
    blocking(&app, move |app| {
        app.relying_party()?;
        let o = app.key_request(&own.user, &own.sid)?.ok_or_else(|| {
            Error::Conflict(
                "you have no security key: give a code from your authenticator app or a \
                 recovery code"
                    .into(),
            )
        })?;
        Ok(Json(o))
    })
    .await
}

pub(crate) async fn key_delete(
    State(app): St,
    own: Own,
    ClientAddr(addr): ClientAddr,
    Path(id): Path<i64>,
    req: Option<Json<StepReq>>,
) -> Result<StatusCode> {
    own.full()?;
    let req = req.map(|Json(r)| r).unwrap_or_default();
    let r = blocking(&app, move |app| {
        // The key and the policy's refusal first: no step is taken for
        // nothing.
        app.auth.key_to_delete(&own.user, id)?;
        app.step_for_change(&own.user, &own.sid, &req, &addr)?;
        let name = app.auth.delete_key(&own.user, id)?;
        app.auth.audit(
            &own.user.name,
            "two-step off",
            &own.user.name,
            &format!("security key {name}"),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await;
    match r {
        Err(e) => Err(crate::auth::lockout::after_delay(e).await),
        ok => ok,
    }
}

// A server admin's: a user's two-step sign-in turned off (a lost phone
// or key), and who a `two_factor` value would send to turn it on.

pub(crate) async fn user_two_step_reset(
    State(app): St,
    super::Who(c): super::Who,
    Path(user): Path<String>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    blocking(&app, move |app| {
        let u = app.auth.user(&user)?;
        let r = app.auth.reset_two_step(u.id)?;
        let said = r.said();
        app.auth.audit(c.name(), "two-step reset", &user, &said);
        Ok(Json(json!({
            "user": user,
            "app": r.app,
            "keys": r.keys,
            "recovery_codes": r.recovery_codes,
            "said": said,
        })))
    })
    .await
}

#[derive(Deserialize)]
pub(crate) struct PreviewQ {
    #[serde(default)]
    value: String,
}

impl App {
    /// The users `two_factor` set to `value` would ask to turn two-step
    /// sign-in on: enabled, who sign in with a password (their own, or
    /// a directory's: an account linked at an enabled LDAP integration,
    /// whom [`crate::auth::ldap`] sends to turn it on too), and no
    /// second step yet.
    pub fn two_factor_preview(&self, value: &str) -> Result<Vec<String>> {
        let ldap: Vec<i64> = self.db.read(|c| {
            c.prepare(
                "SELECT DISTINCT i.user FROM identities i JOIN idps d ON d.id = i.idp
                 WHERE d.kind = 'ldap' AND d.enabled",
            )?
            .query_map([], |r| r.get(0))?
            .collect()
        })?;
        let mut out = Vec::new();
        for u in self.auth.users()? {
            if !u.disabled
                && steps::policy_covers(Some(value), u.admin)
                && (ldap.contains(&u.id) || self.auth.has_password(u.id)?)
                && !self.auth.two_step_on(u.id)?
            {
                out.push(u.name);
            }
        }
        Ok(out)
    }
}

pub(crate) async fn two_factor_preview(
    State(app): St,
    super::Who(c): super::Who,
    axum::extract::Query(q): axum::extract::Query<PreviewQ>,
) -> Result<Json<Value>> {
    app.require_admin(&c)?;
    let value = q.value.trim().to_ascii_lowercase();
    if !matches!(value.as_str(), "off" | "admins" | "everyone") {
        return Err(Error::field(
            "value",
            "value is off, admins (server admins) or everyone",
        ));
    }
    blocking(&app, move |app| {
        let users = app.two_factor_preview(&value)?;
        Ok(Json(json!({"value": value, "users": users})))
    })
    .await
}
