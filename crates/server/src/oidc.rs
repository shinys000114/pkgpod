// SPDX-License-Identifier: AGPL-3.0-only
//! Optional browser login. Membership imports remain an administrator action.
mod identity;
use super::{
    App, Service, auth,
    error::{ApiResult, internal},
};
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use pkgpod_model::{Error, OidcAccount, Result};
use reqwest::{Client, RequestBuilder, Url};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

const CALLBACK: &str = "/api/v1/auth/oidc/callback";
const TTL: Duration = Duration::from_secs(300);
const COOKIE: &str = "pkgpod_oidc";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    issuer: String,
    origin: String,
    client_id: String,
    client_secret_file: Option<PathBuf>,
}
#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}
struct Pending {
    started: Instant,
    metadata: Metadata,
    state: String,
    nonce: String,
    verifier: String,
}
pub(super) struct Provider {
    settings: Settings,
    client: Client,
    secret: Option<String>,
    pending: Mutex<HashMap<String, Pending>>,
    slots: tokio::sync::Semaphore,
}

fn endpoint(text: &str) -> Option<Url> {
    let url = Url::parse(text).ok()?;
    let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    (url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https" || (local && url.scheme() == "http")))
        .then_some(url)
}

impl Provider {
    pub(super) fn load(path: &Path, scheme: &str) -> std::result::Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|_| "Cannot read OIDC configuration")?;
        let settings: Settings =
            toml::from_str(&text).map_err(|_| "Expected OIDC issuer, origin and client_id")?;
        let issuer = endpoint(&settings.issuer).ok_or("Invalid OIDC issuer URL")?;
        let origin = endpoint(&settings.origin).ok_or("Invalid OIDC console origin")?;
        if origin.origin().ascii_serialization() != settings.origin
            || origin.scheme() != scheme
            || settings.issuer.len() > 512
            || settings.client_id.trim().is_empty()
            || settings.client_id.len() > 512
            || settings.client_id.contains(char::is_control)
        {
            return Err("Expected a canonical console origin matching the server scheme and a valid OIDC client ID".into());
        }
        let secret = settings
            .client_secret_file
            .as_ref()
            .map(|file| {
                let value = std::fs::read_to_string(file)
                    .map_err(|_| "Cannot read OIDC client secret file")?;
                let value = value.trim_end_matches(['\r', '\n']);
                if value.is_empty() || value.len() > 16384 || value.contains(char::is_control) {
                    return Err("Expected one OIDC client secret line");
                }
                Ok(value.to_owned())
            })
            .transpose()?;
        let client = pkgpod_http::builder(issuer.scheme() == "https")
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "Cannot initialize OIDC client")?;
        Ok(Self {
            settings,
            client,
            secret,
            pending: Mutex::new(HashMap::new()),
            slots: tokio::sync::Semaphore::new(8),
        })
    }
    fn redirect(&self) -> String {
        format!("{}{CALLBACK}", self.settings.origin)
    }
    async fn discover(&self) -> Result<Metadata> {
        let issuer = &self.settings.issuer;
        let metadata: Metadata = fetch(self.client.get(format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        )))
        .await?;
        let origin = endpoint(issuer).ok_or(Error::Unauthenticated)?.origin();
        if metadata.issuer != *issuer
            || [
                &metadata.authorization_endpoint,
                &metadata.token_endpoint,
                &metadata.jwks_uri,
            ]
            .iter()
            .any(|v| endpoint(v).is_none_or(|url| url.origin() != origin))
        {
            return Err(Error::Unauthenticated);
        }
        Ok(metadata)
    }

    async fn begin(&self) -> Result<(String, String)> {
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Error::Unauthenticated)?;
        let metadata = self.discover().await?;
        let key = random()?;
        let pending = Pending {
            started: Instant::now(),
            metadata,
            state: random()?,
            nonce: random()?,
            verifier: random()?,
        };
        let mut target =
            endpoint(&pending.metadata.authorization_endpoint).ok_or(Error::Unauthenticated)?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pending.verifier.as_bytes()));
        target.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("scope", "openid"),
            ("client_id", &self.settings.client_id),
            ("redirect_uri", &self.redirect()),
            ("state", &pending.state),
            ("nonce", &pending.nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
        ]);
        let mut attempts = self.pending.lock().map_err(|_| Error::Unauthenticated)?;
        attempts.retain(|_, flow| flow.started.elapsed() < TTL);
        if attempts.len() >= 256 {
            return Err(Error::Unauthenticated);
        }
        attempts.insert(key.clone(), pending);
        Ok((key, target.into()))
    }

    async fn finish(&self, headers: &HeaderMap, reply: Reply) -> Result<String> {
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Error::Unauthenticated)?;
        let key = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|p| p.trim().split_once('='))
            .find_map(|(name, value)| (name == COOKIE).then_some(value))
            .ok_or(Error::Unauthenticated)?;
        let pending = self
            .pending
            .lock()
            .map_err(|_| Error::Unauthenticated)?
            .remove(key)
            .ok_or(Error::Unauthenticated)?;
        if pending.started.elapsed() >= TTL
            || reply.state.as_ref() != Some(&pending.state)
            || reply
                .iss
                .as_ref()
                .is_some_and(|v| v != &self.settings.issuer)
            || reply.error.is_some()
        {
            return Err(Error::Unauthenticated);
        }
        let code = reply
            .code
            .filter(|v| !v.is_empty())
            .ok_or(Error::Unauthenticated)?;
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("client_id", &self.settings.client_id),
                ("redirect_uri", &self.redirect()),
                ("code", &code),
                ("code_verifier", &pending.verifier),
            ])
            .finish();
        let mut request = self
            .client
            .post(pending.metadata.token_endpoint)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        if let Some(secret) = &self.secret {
            let encode =
                |v: &str| form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
            request = request.basic_auth(encode(&self.settings.client_id), Some(encode(secret)));
        }
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let tokens: Tokens = fetch(request).await?;
        identity::subject(
            self,
            &pending.metadata.jwks_uri,
            &tokens.id_token,
            &pending.nonce,
        )
        .await
    }
}

fn random() -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(auth::random::<32>()?))
}
async fn fetch<T: DeserializeOwned>(request: RequestBuilder) -> Result<T> {
    let mut response = request.send().await.map_err(|_| Error::Unauthenticated)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(Error::Unauthenticated);
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unauthenticated)? {
        if data.len() + chunk.len() > 1_048_576 {
            return Err(Error::Unauthenticated);
        }
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| Error::Unauthenticated)
}

#[derive(Deserialize)]
pub(super) struct Reply {
    state: Option<String>,
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

pub(super) async fn config(State(app): State<App>) -> Json<Value> {
    Json(match &app.oidc {
        Some(p) => json!({"issuer":p.settings.issuer,"origin":p.settings.origin}),
        None => json!({"issuer":"","origin":""}),
    })
}

pub(super) async fn account(
    State(app): State<App>,
    service: Service,
) -> ApiResult<Json<Vec<OidcAccount>>> {
    let issuer = app
        .oidc
        .as_ref()
        .map(|p| p.settings.issuer.clone())
        .unwrap_or_default();
    service
        .query(move |db| db.oidc_account(&issuer))
        .await
        .map(|account| Json(account.into_iter().collect()))
}

fn redirect(app: &App, target: &str, key: &str) -> Response {
    let mut response = Redirect::to(target).into_response();
    let ttl = if key.is_empty() { 0 } else { TTL.as_secs() };
    let secure = if app.scheme == "https" {
        "; Secure"
    } else {
        ""
    };
    let cookie =
        format!("{COOKIE}={key}; HttpOnly; SameSite=Lax; Path={CALLBACK}; Max-Age={ttl}{secure}");
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("base64url cookie"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

pub(super) async fn start(State(app): State<App>) -> ApiResult<Response> {
    let provider = app.oidc.as_ref().ok_or(Error::NotFound)?;
    Ok(match provider.begin().await {
        Ok((key, target)) => redirect(&app, &target, &key),
        Err(_) => redirect(&app, "/?oidc=unavailable", ""),
    })
}
pub(super) async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    Query(reply): Query<Reply>,
) -> ApiResult<Response> {
    let provider = app.oidc.as_ref().ok_or(Error::NotFound)?;
    let failed = || redirect(&app, "/?oidc=failed", "");
    let Ok(subject) = provider.finish(&headers, reply).await else {
        return Ok(failed());
    };
    let issuer = provider.settings.issuer.clone();
    let db = app.database.clone();
    let raw = hex::encode(auth::random::<32>()?);
    let digest = auth::digest(&raw);
    let result = tokio::task::spawn_blocking(move || {
        db.oidc_login(&issuer, &subject, &digest, auth::LOGIN_SECONDS)
    })
    .await
    .map_err(internal)?;
    if matches!(result, Err(Error::Unauthenticated)) {
        return Ok(failed());
    }
    result?;
    let mut response = redirect(&app, "/", "");
    let cookie = auth::session_cookie(&raw, auth::LOGIN_SECONDS, &app);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(internal)?,
    );
    Ok(response)
}
