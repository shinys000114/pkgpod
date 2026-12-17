// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    App, Payload, Service, auth, body,
    error::{ApiResult, internal},
    m,
};
use axum::{
    Json,
    extract::{ConnectInfo, MatchedPath, Path, Request},
};

#[derive(Clone)]
pub(super) struct Authorized(pub m::Actor, pub m::Delegation);
#[derive(Clone)]
pub(super) struct Peer(pub std::net::IpAddr);
impl
    axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>>
    for Peer
{
    fn connect_info(target: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Self(target.remote_addr().ip().to_canonical())
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, super::tls::Tls>>
    for Peer
{
    fn connect_info(target: axum::serve::IncomingStream<'_, super::tls::Tls>) -> Self {
        Self(target.remote_addr().ip().to_canonical())
    }
}

pub(super) fn operation(method: &str, route: &str) -> Option<(&'static str, &'static str)> {
    if route == "/mcp/local" && method == "POST" {
        return Some(("mcp", m::READ));
    }
    if route.starts_with("/v2/")
        || route == "/v2"
        || route == "/_packages/{repo}/{format}/{*path}"
        || route.starts_with("/dav/")
        || route == "/dav"
    {
        return Some((
            "package",
            match method {
                "GET" | "HEAD" | "PROPFIND" | "OPTIONS" => m::DOWNLOAD,
                "POST" | "PATCH" | "PUT" if route.starts_with("/v2/") => "stage",
                _ => return None,
            },
        ));
    }
    let path = route.strip_prefix("/api/v1")?;
    let action = match (method, path) {
        (
            "GET",
            "/auth/me"
            | "/auth/context"
            | "/repos"
            | "/repos/{name}/files"
            | "/repos/{name}/paths"
            | "/repos/{name}/access"
            | "/repos/{name}/versions"
            | "/search",
        ) => m::READ,
        ("GET", "/repos/{name}/download") => m::DOWNLOAD,
        ("GET", "/repos/{name}/diff") => m::COMPARE,
        ("POST", "/previews") => m::PLAN,
        ("POST", "/plans") => m::PLAN,
        ("GET", "/plans/{id}" | "/plans/{id}/review") => "inspect_plan",
        ("POST", "/plans/{id}/apply") => m::APPLY,
        ("POST", "/repos/{name}/distribution/refresh") => m::APT_REFRESH,
        ("POST", "/repos/{name}/publish") => "publish",
        ("GET", "/repos/{name}/upload-limits")
        | ("PUT", "/blobs" | "/repos/{name}/uploads/{id}")
        | ("POST", "/repos/{name}/uploads" | "/repos/{name}/uploads/{id}/finish") => "stage",
        _ => return None,
    };
    Some(("api", action))
}
pub(super) async fn authorize(app: &App, req: &mut Request, digest: String) -> ApiResult<m::Actor> {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .ok_or(m::Error::Forbidden)?
        .as_str();
    let (channel, action) = operation(req.method().as_str(), route).ok_or(m::Error::Forbidden)?;
    let ip = req
        .extensions()
        .get::<ConnectInfo<Peer>>()
        .ok_or(m::Error::Forbidden)?
        .0
        .0;
    let db = app.database.clone();
    let actor = m::Actor::Delegated(digest.clone());
    let policy =
        tokio::task::spawn_blocking(move || db.admit_delegation(&digest, channel, action, ip))
            .await
            .map_err(internal)??;
    req.extensions_mut()
        .insert(Authorized(actor.clone(), policy));
    Ok(actor)
}
pub(super) async fn preview(
    s: Service,
    input: Payload<m::Delegation>,
) -> ApiResult<Json<Vec<m::Decision>>> {
    let input = body(input)?;
    s.query(move |db| db.preview_delegation(input))
        .await
        .map(Json)
}
pub(super) async fn list(s: Service) -> ApiResult<Json<Vec<m::DelegationInfo>>> {
    s.query(|db| db.delegations()).await.map(Json)
}
pub(super) async fn issue(s: Service, input: Payload<m::Delegation>) -> ApiResult<Json<m::Issued>> {
    let input = body(input)?;
    let token = format!("ppd_{}", hex::encode(auth::random::<32>()?));
    let hash = auth::digest(&token);
    let expires_at = s.query(move |db| db.issue_delegation(input, &hash)).await?;
    Ok(Json(m::Issued { token, expires_at }))
}
pub(super) async fn permissions(
    s: Service,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<m::Decision>>> {
    s.query(move |db| db.delegation_permissions(&id))
        .await
        .map(Json)
}
pub(super) async fn history(
    s: Service,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<m::DelegationEvent>>> {
    s.query(move |db| db.delegation_history(&id))
        .await
        .map(Json)
}
pub(super) async fn restrict(
    s: Service,
    Path(id): Path<String>,
    input: Payload<m::Reduction>,
) -> ApiResult<Json<Vec<m::Decision>>> {
    let remove = body(input)?;
    s.query(move |db| db.reduce_delegation(&id, remove))
        .await
        .map(Json)
}

pub(super) async fn rotate(
    s: Service,
    Path(id): Path<String>,
    input: Payload<m::Rotation>,
) -> ApiResult<Json<m::Issued>> {
    let input = body(input)?;
    let token = format!("ppd_{}", hex::encode(auth::random::<32>()?));
    let hash = auth::digest(&token);
    let expires_at = s
        .query(move |db| db.rotate_delegation(&id, &hash, input.grace_seconds))
        .await?;
    Ok(Json(m::Issued { token, expires_at }))
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Retirement {
    #[serde(default)]
    family: bool,
}
pub(super) async fn revoke(
    s: Service,
    Path(id): Path<String>,
    options: super::Params<Retirement>,
) -> ApiResult<Json<m::OkResult>> {
    let family = super::params(options)?.family;
    s.query(move |db| db.revoke_delegation(&id, family)).await?;
    Ok(Json(m::OkResult { ok: true }))
}
