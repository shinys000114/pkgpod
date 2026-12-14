// SPDX-License-Identifier: AGPL-3.0-only

//! Device logins through the API ([`crate::auth::device`]): a device
//! asks for codes (`POST /api/v1/device`), then asks every few seconds
//! for its token (`POST /api/v1/device/token`) until someone signed in
//! to the console approves or denies it at `/device`. Both are asked
//! before anyone is known, so their bodies are as small and quick as an
//! OIDC token's exchange's ([`crate::ops::limit::small_body`]). Only
//! where the server setting `device_login` is on and `console_url` is
//! set: elsewhere 403 or 404, saying why.

use axum::Json;
use axum::extract::{FromRequest, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{St, TokenReq, blocking};
use crate::auth::device::{INTERVAL, LIFE, Poll};
use crate::auth::{Caller, Role};
use crate::ops::settings::{CONSOLE_URL, DEVICE_LOGIN};
use crate::{App, Error, Result};

/// The console's page a person types a device's code at, where device
/// logins are on: else why not (403: the setting is off; 404: the
/// console's address is not set).
pub(crate) fn device_page(app: &App) -> Result<String> {
    if !DEVICE_LOGIN.flag(&app.db) {
        return Err(Error::Forbidden(
            "device login is off: a server admin turns it on with \
             pkgpod settings set --device-login true"
                .into(),
        ));
    }
    match CONSOLE_URL.text(&app.db) {
        Some(url) => Ok(format!("{}/device", url.trim_end_matches('/'))),
        None => Err(Error::NotFound(
            "device login needs the console's address: a server admin sets \
             console_url (pkgpod settings set --console-url https://...)"
                .into(),
        )),
    }
}

/// The body of a request asked before anyone is known: small, whole
/// within seconds, JSON of `T`.
async fn small_json<T: serde::de::DeserializeOwned>(
    req: Request,
) -> std::result::Result<T, Box<Response>> {
    let told = |st: StatusCode, words: &str| {
        crate::envelope::answer(st, crate::envelope::code_of(st), words, None, words)
    };
    let req = crate::ops::limit::small_body(req, crate::ops::limit::TOKEN_BODY, told).await?;
    match Json::<T>::from_request(req, &()).await {
        Ok(Json(v)) => Ok(v),
        Err(e) => Err(Box::new(e.into_response())),
    }
}

/// What `POST /api/v1/device` takes: the device's name, which its
/// token's takes (`device <name>`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartReq {
    name: String,
}

/// A device's login asked for: its codes, for [`LIFE`] seconds (RFC
/// 8628's answer).
pub(crate) async fn device_start(State(app): St, req: Request) -> Response {
    let peer = crate::auth::lockout::peer_of(req.extensions());
    let addr = crate::auth::lockout::client_addr(&app.auth.trusted_proxies(), peer, req.headers());
    let page = match device_page(&app) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let ask: StartReq = match small_json(req).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let made = blocking(&app, move |app| app.auth.device_start(&ask.name, &addr)).await;
    match made {
        Ok(d) => Json(json!({
            "device_code": d.device_code,
            "user_code": d.user_code,
            "verification_uri": page,
            "verification_uri_complete": format!("{page}?code={}", d.user_code),
            "expires_in": LIFE,
            "interval": INTERVAL,
        }))
        .into_response(),
        Err(e) => e.into_response(),
    }
}

/// What `POST /api/v1/device/token` takes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PollReq {
    device_code: String,
}

/// RFC 8628's refusal `code` (400), saying `why`.
fn refused(code: &str, why: &str) -> Response {
    crate::envelope::answer(StatusCode::BAD_REQUEST, code, why, None, why)
}

/// A device's ask for its token: 400 with code `authorization_pending`,
/// `slow_down`, `access_denied` or `expired_token`, or, once approved,
/// a login token of the one who approved (role write, named `device
/// <name>`), once.
pub(crate) async fn device_token(State(app): St, req: Request) -> Response {
    if let Err(e) = device_page(&app) {
        return e.into_response();
    }
    let ask: PollReq = match small_json(req).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let made = blocking(&app, move |app| {
        Ok(match app.auth.device_poll(ask.device_code.trim())? {
            Poll::Approved(user, name) => {
                let c = Caller {
                    user: Some(user.clone()),
                    scope: None,
                };
                let req = TokenReq {
                    name: format!("device {name}"),
                    repos: Vec::new(),
                    role: Role::Write,
                    expires_days: None,
                    login: true,
                };
                app.auth
                    .audit(&user.name, "login", &user.name, "api, device");
                Ok(app.make_token(&c, &user.name, req)?)
            }
            p => Err(p),
        })
    })
    .await;
    match made {
        Ok(Ok((token, info))) => Json(json!({"token": token, "info": info})).into_response(),
        Ok(Err(Poll::Pending)) => refused(
            "authorization_pending",
            "nobody has approved it yet: ask again in a few seconds",
        ),
        Ok(Err(Poll::SlowDown)) => refused(
            "slow_down",
            &format!("asked too soon: wait {INTERVAL} seconds between asks"),
        ),
        Ok(Err(Poll::Denied)) => refused("access_denied", "the device's login was denied"),
        Ok(Err(_)) => refused(
            "expired_token",
            "the device's code expired, or was used: start again",
        ),
        Err(e) => e.into_response(),
    }
}
