// SPDX-License-Identifier: AGPL-3.0-only
use super::{Params, Payload, Service, body, error::ApiResult, m, params};
use axum::{Json, extract::Path};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    after: Option<u64>,
    limit: Option<u64>,
}

pub(super) async fn list(s: Service, page: Params<Page>) -> ApiResult<Json<Vec<m::SyncJob>>> {
    let page = params(page)?;
    s.query(move |db| db.queue(page.after.unwrap_or(0), page.limit.unwrap_or(50)))
        .await
        .map(Json)
}
pub(super) async fn show(s: Service, Path(id): Path<u64>) -> ApiResult<Json<m::SyncJob>> {
    s.query(move |db| db.sync_job(id)).await.map(Json)
}
pub(super) async fn enqueue(
    s: Service,
    input: Payload<m::QueueInput>,
) -> ApiResult<Json<m::SyncJob>> {
    let input = body(input)?;
    s.query(move |db| db.enqueue(input)).await.map(Json)
}
pub(super) async fn decide(
    s: Service,
    Path(id): Path<u64>,
    input: Payload<m::QueueDecision>,
) -> ApiResult<Json<m::SyncJob>> {
    let input = body(input)?;
    s.query(move |db| db.decide(id, input)).await.map(Json)
}
