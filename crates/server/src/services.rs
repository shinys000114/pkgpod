// SPDX-License-Identifier: AGPL-3.0-only
use super::{Payload, Service, auth, body, error::ApiResult};
use axum::{Json, extract::Path};
use pkgpod_model as m;

pub(super) async fn list(s: Service) -> ApiResult<Json<Vec<m::ServiceAccount>>> {
    s.query(|db| db.services()).await.map(Json)
}
pub(super) async fn set(
    s: Service,
    Path(name): Path<String>,
    p: Payload<m::ServiceInput>,
) -> ApiResult<Json<m::ServiceAccount>> {
    let input = body(p)?;
    s.query(move |db| db.set_service(&name, &input))
        .await
        .map(Json)
}
pub(super) async fn disable(
    s: Service,
    Path(name): Path<String>,
    p: Payload<m::ServiceDisable>,
) -> ApiResult<Json<m::ServiceAccount>> {
    let input = body(p)?;
    s.query(move |db| db.disable_service(&name, input.revision))
        .await
        .map(Json)
}
pub(super) async fn tokens(
    s: Service,
    Path(name): Path<String>,
) -> ApiResult<Json<Vec<m::TokenInfo>>> {
    s.query(move |db| db.service_tokens(&name)).await.map(Json)
}
pub(super) async fn issue(
    s: Service,
    Path(name): Path<String>,
    p: Payload<m::ServiceIssue>,
) -> ApiResult<Json<m::Issued>> {
    let input = body(p)?;
    let token = hex::encode(auth::random::<32>()?);
    let hash = auth::digest(&token);
    let expires_at = s
        .query(move |db| db.issue_service(&name, &input, &hash))
        .await?;
    Ok(Json(m::Issued { token, expires_at }))
}
pub(super) async fn revoke(
    s: Service,
    Path((name, id)): Path<(String, String)>,
) -> ApiResult<Json<m::OkResult>> {
    s.query(move |db| db.revoke_service(&name, &id)).await?;
    Ok(Json(m::OkResult { ok: true }))
}
