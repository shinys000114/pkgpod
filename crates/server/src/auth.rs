// SPDX-License-Identifier: AGPL-3.0-only
//! Local login and scoped credentials. Persist PHC strings and token digests only.
use super::{
    App, Payload, Service, body,
    error::{ApiError, ApiResult, bad, internal},
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json,
    extract::{FromRequestParts, Path, State},
    http::{HeaderMap, header, request::Parts},
    response::{IntoResponse, Response},
};
use pkgpod_model::{self as m, Error, Identity};
use pkgpod_sqlite::Database;
use sha2::{Digest, Sha256};
use std::{path::Path as FsPath, sync::Arc};

pub(super) const LOGIN_SECONDS: u32 = 12 * 60 * 60;
const SESSION_COOKIE: &str = "pkgpod_session";
pub(super) fn random<const N: usize>() -> m::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| Error::Internal(e.to_string()))?;
    Ok(bytes)
}
pub(super) fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

pub(super) fn hash_password(value: &str) -> m::Result<String> {
    if !(12..=1024).contains(&value.len()) {
        return Err(Error::Invalid("Password must contain 12–1024 bytes".into()));
    }
    let salt =
        SaltString::encode_b64(&random::<16>()?).map_err(|e| Error::Internal(e.to_string()))?;
    Argon2::default()
        .hash_password(value.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| Error::Internal(e.to_string()))
}
pub fn initialize(root: &FsPath, admin: &str, password: &str) -> Result<(), String> {
    if !m::valid_repo(admin) {
        return Err("Invalid administrator name".into());
    }
    let hash = hash_password(password).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    Database::open(root.join("catalog.sqlite"))
        .and_then(|db| db.initialize(admin, &hash))
        .map_err(|e| e.to_string())
}
pub(super) async fn no_store(mut response: Response) -> Response {
    if response
        .extensions()
        .get::<super::console::Immutable>()
        .is_some()
    {
        return response;
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
pub(super) fn credential(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        let (scheme, token) = auth.to_str().ok()?.split_once(' ')?;
        return scheme.eq_ignore_ascii_case("bearer").then_some(token);
    }
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(k, v)| (k == SESSION_COOKIE).then_some(v))
}

impl FromRequestParts<App> for Service {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &App) -> ApiResult<Self> {
        let actor = if let Some(allowed) = parts.extensions.get::<super::delegation::Authorized>() {
            allowed.0.clone()
        } else if let Some(super::mcp::Subject(actor)) =
            parts.extensions.get::<super::mcp::Subject>()
        {
            actor.clone()
        } else if state.dev {
            m::Actor::Development
        } else {
            let raw = credential(&parts.headers)
                .filter(|v| !v.is_empty())
                .ok_or(Error::Unauthenticated)?;
            m::Actor::Session(digest(raw))
        };
        // Each transaction resolves the scoped actor against the current membership.
        Ok(state.service(actor))
    }
}

impl App {
    pub(super) fn service(&self, actor: m::Actor) -> Service {
        let state = self;
        Service {
            scheme: state.scheme,
            uploads: state.uploads.clone(),
            staging: state.staging.clone(),
            db: Arc::new(state.database.scoped(actor)),
            store: state.store.clone(),
            remote: state.remote.clone(),
            signing: state.signing.clone(),
            compiling: state.compiling.clone(),
            dev: state.dev,
            hashing: state.hashing.clone(),
        }
    }
}

async fn authenticate(app: &App, payload: Payload<m::Login>) -> ApiResult<m::Issued> {
    if app.dev {
        return Err(bad("Development mode does not use login"));
    }
    let credentials = body(payload)?;
    let hash = verify_password(app, &credentials.name, credentials.password).await?;
    let token = hex::encode(random::<32>()?);
    let db = app.database.clone();
    let issued = tokio::task::spawn_blocking(move || -> m::Result<m::Issued> {
        let expires_at = db.login(&credentials.name, &hash, &digest(&token), LOGIN_SECONDS)?;
        Ok(m::Issued { token, expires_at })
    })
    .await
    .map_err(internal)??;
    Ok(issued)
}

pub(super) async fn verify_password(app: &App, name: &str, password: String) -> ApiResult<String> {
    let name = name.to_owned();
    if !m::valid_repo(&name) || !(12..=1024).contains(&password.len()) {
        return Err(Error::Unauthenticated.into());
    }
    let db = app.database.clone();
    let permit = app
        .hashing
        .clone()
        .acquire_owned()
        .await
        .map_err(internal)?;
    let hash = tokio::task::spawn_blocking(move || -> m::Result<String> {
        let _permit = permit;
        let hash = db.password_hash(&name)?;
        let Some(hash) = hash else {
            // Keep the work comparable for a name without a local login.
            hash_password(&password)?;
            return Err(Error::Unauthenticated);
        };
        let phc = PasswordHash::new(&hash)
            .map_err(|_| Error::Internal("unreadable password hash".into()))?;
        Argon2::default()
            .verify_password(password.as_bytes(), &phc)
            .map_err(|_| Error::Unauthenticated)?;
        Ok(hash)
    })
    .await
    .map_err(internal)??;
    Ok(hash)
}

pub(super) fn session_cookie(value: &str, ttl: u32, app: &App) -> String {
    let flag = if app.scheme == "https"
        || app
            .passkeys
            .as_ref()
            .is_some_and(|p| p.origin.starts_with("https://"))
    {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{SESSION_COOKIE}={value}; Path=/api/v1; HttpOnly; SameSite=Strict; Max-Age={ttl}{flag}"
    )
}
pub(super) async fn login(
    State(app): State<App>,
    input: Payload<m::Login>,
) -> ApiResult<impl IntoResponse> {
    let issued = authenticate(&app, input).await?;
    browser_session(&app, &issued.token).await
}
pub(super) async fn browser_session(app: &App, token: &str) -> ApiResult<Response> {
    let db = app.database.scoped(m::Actor::Session(digest(token)));
    let session = tokio::task::spawn_blocking(move || db.me())
        .await
        .map_err(internal)??;
    Ok((
        [(
            header::SET_COOKIE,
            session_cookie(token, LOGIN_SECONDS, app),
        )],
        Json(session),
    )
        .into_response())
}
pub(super) async fn cli(
    State(app): State<App>,
    input: Payload<m::Login>,
) -> ApiResult<Json<m::Issued>> {
    authenticate(&app, input).await.map(Json)
}
pub(super) async fn me(s: Service) -> ApiResult<Json<m::Session>> {
    s.query(|db| db.me()).await.map(Json)
}
pub(super) async fn logout(State(app): State<App>, s: Service) -> ApiResult<impl IntoResponse> {
    s.query(|db| db.logout()).await?;
    Ok((
        [(header::SET_COOKIE, session_cookie("", 0, &app))],
        Json(m::OkResult { ok: true }),
    ))
}
pub(super) async fn tokens(s: Service) -> ApiResult<Json<Vec<m::TokenInfo>>> {
    s.query(|db| db.tokens()).await.map(Json)
}
pub(super) async fn issue(s: Service, input: Payload<m::TokenInput>) -> ApiResult<Json<m::Issued>> {
    let input = body(input)?;
    let token = hex::encode(random::<32>()?);
    let hash = digest(&token);
    let expires_at = s.query(move |db| db.issue_token(&input, &hash)).await?;
    Ok(Json(m::Issued { token, expires_at }))
}
pub(super) async fn revoke(s: Service, Path(id): Path<String>) -> ApiResult<Json<m::OkResult>> {
    s.query(move |db| db.revoke_token(&id)).await?;
    Ok(Json(m::OkResult { ok: true }))
}

pub(super) fn protocol_actor(app: &App, req: &axum::extract::Request) -> m::Result<m::Actor> {
    if let Some(allowed) = req.extensions().get::<super::delegation::Authorized>() {
        return Ok(allowed.0.clone());
    }
    match incoming_actor(app, req)? {
        m::Actor::Delegated(_) => Err(Error::Forbidden),
        actor => Ok(actor),
    }
}
pub(super) fn incoming_actor(app: &App, req: &axum::extract::Request) -> m::Result<m::Actor> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    if app.dev {
        return Ok(m::Actor::Development);
    }
    let invalid = || m::Error::Unauthenticated;
    let (scheme, secret) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .ok_or_else(invalid)?;
    let decoded;
    let token = if scheme.eq_ignore_ascii_case("Basic") {
        decoded = STANDARD.decode(secret).map_err(|_| invalid())?;
        std::str::from_utf8(&decoded)
            .ok()
            .and_then(|v| v.split_once(':'))
            .filter(|(name, _)| !name.is_empty())
            .ok_or_else(invalid)?
            .1
    } else if scheme.eq_ignore_ascii_case("Bearer") {
        secret
    } else {
        return Err(invalid());
    };
    if token.is_empty() {
        return Err(invalid());
    }
    Ok(if token.starts_with("ppd_") {
        m::Actor::Delegated(digest(token))
    } else {
        m::Actor::Session(digest(token))
    })
}
