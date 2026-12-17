// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Payload, Service, body,
    error::{ApiResult, bad},
    m, request_id,
};
use axum::{Json, extract::Path};

fn validate(payload: Payload<m::PlanInput>) -> ApiResult<m::PlanInput> {
    let input = body(payload)?;
    request_id(&input.request_id)?;
    if !m::valid_repo(&input.repo) {
        return Err(bad("Invalid repository name"));
    }
    Ok(input)
}

pub(super) async fn preview(
    s: Service,
    payload: Payload<m::PlanInput>,
) -> ApiResult<Json<m::Preview>> {
    let input = validate(payload)?;
    s.query(move |db| db.preview(&input)).await.map(Json)
}
pub(super) async fn save(s: Service, payload: Payload<m::PlanInput>) -> ApiResult<Json<m::Plan>> {
    let input = validate(payload)?;
    s.query(move |db| db.save_plan(&input)).await.map(Json)
}
pub(super) async fn show(s: Service, Path(id): Path<String>) -> ApiResult<Json<m::Plan>> {
    s.query(move |db| db.plan(&id)).await.map(Json)
}
pub(super) async fn apply(s: Service, Path(id): Path<String>) -> ApiResult<Json<m::Version>> {
    s.query(move |db| db.apply_plan(&id)).await.map(Json)
}
