// SPDX-License-Identifier: AGPL-3.0-only
//! First-party pairing for the local MCP transport. This is not an OAuth issuer.
//! Only a digest is kept here. A new credential is inert until the user
//! confirms the repository and code in their signed-in browser.
use super::*;
use crate::{
    Service, auth,
    error::{ApiResult, bad},
};
use axum::Extension;
use std::{collections::HashMap, time::Instant};
const WINDOW: Duration = Duration::from_secs(300);
struct RequestState {
    repo: String,
    start: Instant,
    digest: String,
    state: &'static str,
}
type Pending = Arc<tokio::sync::Mutex<HashMap<String, RequestState>>>;
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/mcp/device/start", post(start))
        .route("/mcp/device/decision", post(decision))
        .route("/mcp/device/status", post(status))
        .layer(DefaultBodyLimit::max(2048))
        .layer(Extension(Pending::default()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    repo: String,
}
async fn start(
    Extension(queue): Extension<Pending>,
    headers: HeaderMap,
    Json(input): Json<Start>,
) -> ApiResult<Json<Value>> {
    if headers.contains_key(header::ORIGIN) || !m::valid_repo(&input.repo) {
        return Err(bad("Start pairing from the CLI with one repository"));
    }
    let mut pending = queue.lock().await;
    pending.retain(|_, p| p.start.elapsed() < WINDOW);
    if pending.len() >= 128 {
        return Err(m::Error::RateLimited.into());
    }
    let token = format!("ppd_{}", hex::encode(auth::random::<32>()?));
    let code = hex::encode_upper(auth::random::<6>()?);
    if pending.contains_key(&code) {
        return Err(m::Error::RateLimited.into());
    }
    pending.insert(
        code.clone(),
        RequestState {
            start: Instant::now(),
            repo: input.repo,
            digest: auth::digest(&token),
            state: "pending",
        },
    );
    Ok(Json(
        json!({"credential":token,"user_code":code,"expires_in":WINDOW.as_secs()}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    repo: String,
    code: String,
    approve: bool,
}
async fn decision(
    s: Service,
    Extension(queue): Extension<Pending>,
    headers: HeaderMap,
    Json(input): Json<Decision>,
) -> ApiResult<Json<Value>> {
    if headers.contains_key(header::AUTHORIZATION)
        || !headers.contains_key(header::COOKIE)
        || headers
            .get("sec-fetch-site")
            .is_none_or(|v| v != "same-origin")
    {
        return Err(m::Error::Forbidden.into());
    }
    s.query(|db| db.me()).await?;
    let digest = {
        let mut pending = queue.lock().await;
        let req = pending
            .get_mut(&input.code)
            .filter(|p| p.repo == input.repo && p.state == "pending" && p.start.elapsed() < WINDOW)
            .ok_or_else(|| bad("Check the pairing code, repository and expiry"))?;
        if !input.approve {
            req.state = "denied";
            return Ok(Json(json!({"status":"denied"})));
        }
        req.state = "approving";
        req.digest.clone()
    };
    let grant = m::Delegation {
        name: format!("MCP device {}", &input.code[..4]),
        audience: "mcp".into(),
        team: None,
        service: None,
        repos: vec![input.repo],
        prefixes: vec![],
        packages: vec![],
        publish_packages: vec![],
        actions: vec![m::READ.into()],
        tools: [
            "repository_list",
            "repository_get",
            "version_list",
            "artifact_get",
            "artifact_search",
            "artifact_history",
        ]
        .map(str::to_string)
        .into(),
        ttl_seconds: 3600,
        networks: vec![],
        requests_per_minute: 60,
        mcp_utc_hours: vec![],
        mcp_concurrency: Some(2),
        idle_seconds: 0,
        upload_bytes: 0,
    };
    let issued = s.query(move |db| db.issue_delegation(grant, &digest)).await;
    if let Some(req) = queue.lock().await.get_mut(&input.code) {
        req.state = if issued.is_ok() { "approved" } else { "denied" }
    }
    Ok(Json(json!({"status":"approved","expires_at":issued?})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Poll {
    code: String,
    digest: String,
}
async fn status(
    Extension(queue): Extension<Pending>,
    headers: HeaderMap,
    Json(input): Json<Poll>,
) -> ApiResult<Json<Value>> {
    if headers.contains_key(header::ORIGIN) {
        return Err(m::Error::Forbidden.into());
    }
    let mut pending = queue.lock().await;
    let state = pending
        .get(&input.code)
        .filter(|p| p.start.elapsed() < WINDOW && p.digest == input.digest)
        .ok_or(m::Error::Forbidden)?
        .state;
    if matches!(state, "approved" | "denied") {
        pending.remove(&input.code);
    }
    Ok(Json(json!({"status":state})))
}
