// SPDX-License-Identifier: AGPL-3.0-only

//! Tokens of more kinds than [`super::TokenReq`] makes: a master token,
//! which only makes host tokens ([`crate::auth::hosts`]), and a token
//! that may do what cannot be undone (`destroy`,
//! [`crate::auth::Auth::may_destroy`]). `POST /api/v1/tokens` takes
//! both; `POST /api/v1/tokens/host`, sent with a master token alone,
//! answers a host's token.

use axum::Json;
use axum::extract::{FromRequest, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{St, TokenReq, Who, blocking};
use crate::auth::{Caller, Role};
use crate::{App, Error, Result};

/// Days a login token that may destroy lasts at most, and by default.
pub const DESTROY_LOGIN_DAYS: i64 = 1;

/// What a token asked for is besides [`TokenReq`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Extra {
    /// A master token: role read, never a login token, never destroys.
    pub(crate) master: bool,
    /// It may do what cannot be undone, as its user may.
    pub(crate) destroy: bool,
}

impl Extra {
    /// Refuses what `c` may not ask for with `req`: a host token makes
    /// no token (one it made would outlive its master and the host's
    /// next token); a token without destroy makes none with it; a
    /// master token reads, and is no login token; lane p (P10e): destroy
    /// goes with role admin alone (a token that writes at most deletes
    /// nothing for good, so the tick would say what it cannot do).
    pub(crate) fn check(&self, app: &App, c: &Caller, req: &TokenReq) -> Result<()> {
        if self.destroy && !self.master && req.role != Role::Admin {
            return Err(Error::field("destroy", "destroy needs an admin token"));
        }
        if let Some(s) = &c.scope {
            if let Some(id) = s.id
                && app.auth.token_kind(id)?.as_deref() == Some("host")
            {
                return Err(Error::Forbidden(
                    "a host token makes no token: its master token makes the host's".into(),
                ));
            }
            if self.destroy && !s.destroy {
                return Err(Error::Forbidden(
                    "a token that may not destroy makes none that may: log in with \
                     pkgpod login --admin --destroy"
                        .into(),
                ));
            }
        }
        if self.master {
            if req.login {
                return Err(Error::field(
                    "kind",
                    "a master token is no login token: leave login out",
                ));
            }
            if req.role != Role::Read {
                return Err(Error::field(
                    "role",
                    "a master token reads at most: its host tokens are of role read",
                ));
            }
            if self.destroy {
                return Err(Error::field("destroy", "a master token never destroys"));
            }
        }
        Ok(())
    }

    /// The audit row's detail of token `name` made so.
    pub(crate) fn detail(&self, name: &str) -> String {
        match (self.master, self.destroy) {
            (true, _) => format!("{name} (master)"),
            (_, true) => format!("{name} (destroy)"),
            _ => name.to_string(),
        }
    }
}

/// What `POST /api/v1/tokens` takes: [`TokenReq`]'s fields, its kind
/// (`user`, the default, or `master`) and whether it may destroy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenAsk {
    name: String,
    #[serde(default)]
    repos: Vec<String>,
    #[serde(default)]
    role: Role,
    #[serde(default)]
    expires_days: Option<i64>,
    #[serde(default)]
    login: bool,
    /// `user` (left out) or `master`.
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    destroy: bool,
}

/// Makes the token asked for ([`App::make_token_with`]): shown once.
pub(crate) async fn token_create(
    State(app): St,
    Who(c): Who,
    Json(ask): Json<TokenAsk>,
) -> Result<(StatusCode, Json<Value>)> {
    let master = match ask.kind.as_deref() {
        None | Some("user") => false,
        Some("master") => true,
        Some(k) => {
            return Err(Error::field(
                "kind",
                format!("kind {k:?}: user (the default) or master"),
            ));
        }
    };
    let extra = Extra {
        master,
        destroy: ask.destroy,
    };
    let req = TokenReq {
        name: ask.name,
        repos: ask.repos,
        role: ask.role,
        expires_days: ask.expires_days,
        login: ask.login,
    };
    let (token, info) = blocking(&app, move |app| {
        app.make_token_with(&c, c.name(), req, extra)
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"token": token, "info": info})),
    ))
}

/// What `POST /api/v1/tokens/host` takes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostAsk {
    host: String,
    /// Days it lasts, if fewer than its master token has left.
    #[serde(default)]
    expires_days: Option<i64>,
}

/// The token of host `host` that the master token sent as the request's
/// only credential makes (Bearer, `Token`, or alone): role read, what
/// the master names, until the master expires at the latest; the
/// host's token made before goes. Any other credential is refused as
/// a wrong token. Its body, read before anyone is known, is as small
/// and quick as an OIDC token's exchange's
/// ([`crate::ops::limit::small_body`]).
pub(crate) async fn host_token_create(State(app): St, req: Request) -> Response {
    let told = |st: StatusCode, words: &str| {
        crate::envelope::answer(st, crate::envelope::code_of(st), words, None, words)
    };
    let peer = crate::auth::lockout::peer_of(req.extensions());
    let addr = crate::auth::lockout::client_addr(&app.auth.trusted_proxies(), peer, req.headers());
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("Token "))
                .unwrap_or(v)
                .trim()
                .to_string()
        });
    let req = match crate::ops::limit::small_body(req, crate::ops::limit::TOKEN_BODY, told).await {
        Ok(req) => req,
        Err(r) => return *r,
    };
    let ask = match Json::<HostAsk>::from_request(req, &()).await {
        Ok(Json(ask)) => ask,
        Err(e) => return e.into_response(),
    };
    let Some(token) = token else {
        return Error::Unauthorized.into_response();
    };
    let made = blocking(&app, move |app| {
        let m = app.auth.master(&token, &addr).ok_or(Error::Unauthorized)?;
        let (token, info, replaced) = app.auth.host_token(&m, &ask.host, ask.expires_days)?;
        let host = info.host.clone().unwrap_or_default();
        let detail = if replaced {
            format!("{host} (host, replaced)")
        } else {
            format!("{host} (host)")
        };
        app.auth
            .audit(&m.user.name, "token create", &m.user.name, &detail);
        Ok(json!({"token": token, "info": info, "replaced": replaced}))
    })
    .await;
    match made {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The header that tells a client its token ends soon: when, in Unix
/// seconds ([`crate::ops::token_care::ends_soon`]). The CLI warns of it.
pub const ENDS_HEADER: &str = "pkgpod-token-ends";

/// Where a request's token's end is put for [`token_ends`] to answer.
#[derive(Clone, Default)]
pub(crate) struct Ends(std::sync::Arc<std::sync::OnceLock<i64>>);

/// Notes in the request's [`Ends`] when caller `c`'s token ends, as the
/// API reads its credentials: of a person's token (not a trust rule's),
/// from what its lookup read ([`crate::auth::Scope::made`]).
pub(crate) fn ends_seen(ext: &axum::http::Extensions, c: &Caller) {
    if let (Some(at), Some(s)) = (ext.get::<Ends>(), &c.scope)
        && let (Some(made), false) = (s.made, s.exchanged)
        && let Some(e) = crate::ops::token_care::ends_soon(made, s.expires, pkgpod_base::now())
    {
        let _ = at.0.set(e);
    }
}

/// Answers with [`ENDS_HEADER`] where the request's token (of a person:
/// not a trust rule's) ends within 7 days and was made to last longer.
/// Lane s (P10c): no read of its own, per request.
pub(crate) async fn token_ends(mut req: Request, next: axum::middleware::Next) -> Response {
    let ends = Ends::default();
    req.extensions_mut().insert(ends.clone());
    let mut r = next.run(req).await;
    if let Some(t) = ends.0.get().copied()
        && let Ok(v) = axum::http::HeaderValue::from_str(&t.to_string())
    {
        r.headers_mut().insert(ENDS_HEADER, v);
    }
    r
}
