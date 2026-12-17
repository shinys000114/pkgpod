// SPDX-License-Identifier: AGPL-3.0-only
use super::{Payload, Service, body, error::ApiResult, files, request_id};
use axum::{Json, extract::Path};
use pkgpod_model as m;

pub(super) async fn list(s: Service, Path(name): Path<String>) -> ApiResult<Json<m::References>> {
    s.query(move |db| db.references(&name)).await.map(Json)
}
pub(super) async fn edit(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::RefEdit>,
) -> ApiResult<Json<m::References>> {
    let input = body(payload)?;
    s.query(move |db| db.edit_ref(&name, &input))
        .await
        .map(Json)
}
pub(super) async fn publish(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::BranchPublish>,
) -> ApiResult<Json<m::Version>> {
    let input = body(payload)?;
    files::verify_publish(&s, &name, &input.change).await?;
    s.query(move |db| db.branch_publish(&name, &input))
        .await
        .map(Json)
}
pub(super) async fn preview(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::BranchMerge>,
) -> ApiResult<Json<m::MergePreview>> {
    let input = body(payload)?;
    request_id(&input.request_id)?;
    s.query(move |db| db.branch_preview(&name, &input))
        .await
        .map(Json)
}
pub(super) async fn merge(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::BranchMerge>,
) -> ApiResult<Json<m::Version>> {
    let input = body(payload)?;
    request_id(&input.request_id)?;
    s.query(move |db| db.branch_merge(&name, &input))
        .await
        .map(Json)
}

pub(super) async fn preview_selection(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::BranchSelection>,
) -> ApiResult<Json<m::MergePreview>> {
    let input = body(payload)?;
    request_id(&input.source.request_id)?;
    s.query(move |db| db.selection_preview(&name, &input))
        .await
        .map(Json)
}
pub(super) async fn selection(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::BranchSelection>,
) -> ApiResult<Json<m::Version>> {
    let input = body(payload)?;
    request_id(&input.source.request_id)?;
    s.query(move |db| db.select_changes(&name, &input))
        .await
        .map(Json)
}
