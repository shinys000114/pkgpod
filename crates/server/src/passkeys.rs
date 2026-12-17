// SPDX-License-Identifier: AGPL-3.0-only
//! Username-first passkey sign-in. WebAuthn state is single-use, short-lived
//! and server-side. Registration is also bound to the originating session.
use crate::{
    App, Payload, auth, body,
    error::{ApiError, ApiResult, bad, internal},
    m,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use pkgpod_model::{Error, Identity};
use pkgpod_sqlite::Database;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use webauthn_rs::prelude::*;

const LIFETIME: Duration = Duration::from_secs(120);
enum Ceremony {
    Register {
        state: PasskeyRegistration,
        session: String,
        label: String,
        hash: String,
    },
    Authenticate {
        state: PasskeyAuthentication,
        credentials: Vec<(String, String)>,
    },
}
struct Pending {
    owner: String,
    created: Instant,
    kind: Ceremony,
}
pub(super) struct Provider {
    pub origin: String,
    web: Webauthn,
    pending: Mutex<HashMap<String, Pending>>,
}

impl Provider {
    pub fn new(value: &str) -> Result<Self, String> {
        let invalid = "Passkey origin must be a canonical HTTPS origin or http://localhost with an optional port";
        let url = Url::parse(value).map_err(|_| invalid)?;
        let domain = url.domain().ok_or(invalid)?;
        let origin = url.origin().ascii_serialization();
        if origin != value
            || !(url.scheme() == "https" || (url.scheme() == "http" && domain == "localhost"))
        {
            return Err(invalid.into());
        }
        let web = WebauthnBuilder::new(domain, &url)
            .map_err(|_| invalid)?
            .rp_name("pkgpod")
            .timeout(LIFETIME)
            .build()
            .map_err(|_| invalid)?;
        Ok(Self {
            origin,
            web,
            pending: Mutex::new(HashMap::new()),
        })
    }
    fn insert(
        &self,
        owner: String,
        kind: Ceremony,
        options: impl serde::Serialize,
    ) -> ApiResult<Json<Value>> {
        let id = hex::encode(auth::random::<32>()?);
        let mut pending = self.pending.lock().map_err(internal)?;
        pending.retain(|_, p| p.created.elapsed() < LIFETIME);
        if pending.len() >= 256 {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "challenge_limit",
                "Try again in two minutes".into(),
            ));
        }
        pending.insert(
            id.clone(),
            Pending {
                owner,
                kind,
                created: Instant::now(),
            },
        );
        Ok(Json(json!({"id":id,"options":options})))
    }
    fn take(&self, id: &str) -> ApiResult<Pending> {
        self.pending
            .lock()
            .map_err(internal)?
            .remove(id)
            .filter(|p| p.created.elapsed() < LIFETIME)
            .ok_or_else(|| {
                ApiError(
                    StatusCode::GONE,
                    "challenge_expired",
                    "Please start a new passkey request".into(),
                )
            })
    }
}
fn provider(app: &App) -> ApiResult<Arc<Provider>> {
    app.passkeys.clone().ok_or_else(|| Error::NotFound.into())
}
fn account(app: &App, headers: &HeaderMap) -> ApiResult<(Database, String)> {
    let session = auth::digest(
        auth::credential(headers)
            .filter(|c| !c.is_empty())
            .ok_or(Error::Unauthenticated)?,
    );
    Ok((
        app.database.scoped(m::Actor::Session(session.clone())),
        session,
    ))
}
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(work).await.map_err(internal)?
}
pub(super) async fn config(State(app): State<App>) -> Json<Value> {
    Json(json!({"origin":app.passkeys.as_ref().map_or("",|p|p.origin.as_str())}))
}
pub(super) async fn list(
    State(app): State<App>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<m::PasskeyInfo>>> {
    let (db, _) = account(&app, &headers)?;
    blocking(move || Ok(Json(db.passkeys()?))).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    label: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Password {
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finish<T> {
    id: String,
    credential: T,
}

async fn confirm(app: &App, db: Database, password: String) -> ApiResult<(String, String)> {
    let owner = blocking(move || {
        db.passkeys()?;
        Ok(db.me()?.name)
    })
    .await?;
    let hash = auth::verify_password(app, &owner, password).await?;
    Ok((owner, hash))
}
pub(super) async fn register(
    State(app): State<App>,
    headers: HeaderMap,
    payload: Payload<Registration>,
) -> ApiResult<Json<Value>> {
    let p = provider(&app)?;
    let Registration { label, password } = body(payload)?;
    if label.trim().is_empty() || label.len() > 80 || label.chars().any(char::is_control) {
        return Err(bad("Expected a 1–80 byte label"));
    }
    let (db, session) = account(&app, &headers)?;
    let (owner, hash) = confirm(&app, db, password).await?;
    blocking(move || {
        let existing = app.database.passkey_credentials(&owner)?;
        let exclude = existing
            .iter()
            .map(|(_, data)| serde_json::from_str::<Passkey>(data).map(|k| k.cred_id().clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(internal)?;
        let digest = Sha256::digest(format!("pkgpod:{}:{owner}", p.origin));
        let handle = Uuid::from_slice(&digest[..16]).map_err(internal)?;
        let (options, state) = p
            .web
            .start_passkey_registration(handle, &owner, &owner, Some(exclude))
            .map_err(internal)?;
        p.insert(
            owner,
            Ceremony::Register {
                session,
                state,
                label,
                hash,
            },
            options,
        )
    })
    .await
}
fn identifier(id: &CredentialID) -> String {
    hex::encode(Sha256::digest(id.as_slice()))
}
pub(super) async fn save(
    State(app): State<App>,
    headers: HeaderMap,
    payload: Payload<Finish<RegisterPublicKeyCredential>>,
) -> ApiResult<Json<m::PasskeyInfo>> {
    let p = provider(&app)?;
    let input = body(payload)?;
    let (db, current) = account(&app, &headers)?;
    let Pending {
        owner,
        kind:
            Ceremony::Register {
                session,
                state,
                label,
                hash,
            },
        ..
    } = p.take(&input.id)?
    else {
        return Err(Error::Unauthenticated.into());
    };
    if current != session {
        return Err(Error::Forbidden.into());
    }
    blocking(move || {
        let key = p
            .web
            .finish_passkey_registration(&input.credential, &state)
            .map_err(|_| bad("Passkey registration could not be verified"))?;
        let data = serde_json::to_string(&key).map_err(internal)?;
        Ok(Json(db.add_passkey(
            &owner,
            &hash,
            &identifier(key.cred_id()),
            &label,
            &data,
        )?))
    })
    .await
}
pub(super) async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Payload<Password>,
) -> ApiResult<Json<m::OkResult>> {
    let (db, _) = account(&app, &headers)?;
    let (owner, hash) = confirm(&app, db.clone(), body(payload)?.password).await?;
    blocking(move || {
        db.remove_passkey(&owner, &hash, &id)?;
        Ok(Json(m::OkResult { ok: true }))
    })
    .await
}
pub(super) async fn start(
    State(app): State<App>,
    payload: Payload<m::Create>,
) -> ApiResult<Json<Value>> {
    let p = provider(&app)?;
    let owner = body(payload)?.name;
    if !m::valid_repo(&owner) {
        return Err(Error::Unauthenticated.into());
    }
    blocking(move || {
        let credentials = app.database.passkey_credentials(&owner)?;
        if credentials.is_empty() {
            return Err(Error::Unauthenticated.into());
        }
        let keys = credentials
            .iter()
            .map(|(_, v)| serde_json::from_str::<Passkey>(v))
            .collect::<Result<Vec<_>, _>>()
            .map_err(internal)?;
        let (options, state) = p
            .web
            .start_passkey_authentication(&keys)
            .map_err(internal)?;
        p.insert(
            owner,
            Ceremony::Authenticate { state, credentials },
            options,
        )
    })
    .await
}
pub(super) async fn login(
    State(app): State<App>,
    payload: Payload<Finish<PublicKeyCredential>>,
) -> ApiResult<Response> {
    let p = provider(&app)?;
    let input = body(payload)?;
    let Pending {
        owner,
        kind: Ceremony::Authenticate { state, credentials },
        ..
    } = p.take(&input.id)?
    else {
        return Err(Error::Unauthenticated.into());
    };
    let db = app.database.clone();
    let token = blocking(move || {
        let result = p
            .web
            .finish_passkey_authentication(&input.credential, &state)
            .map_err(|_| Error::Unauthenticated)?;
        if !result.user_verified() {
            return Err(Error::Unauthenticated.into());
        }
        let id = identifier(result.cred_id());
        let (_, previous) = credentials
            .into_iter()
            .find(|(key, _)| key == &id)
            .ok_or(Error::Unauthenticated)?;
        let mut key: Passkey = serde_json::from_str(&previous).map_err(internal)?;
        key.update_credential(&result)
            .ok_or(Error::Unauthenticated)?;
        let updated = serde_json::to_string(&key).map_err(internal)?;
        let token = hex::encode(auth::random::<32>()?);
        db.passkey_login(
            &owner,
            &id,
            &previous,
            &updated,
            &auth::digest(&token),
            auth::LOGIN_SECONDS,
        )?;
        Ok(token)
    })
    .await?;
    auth::browser_session(&app, &token).await
}
