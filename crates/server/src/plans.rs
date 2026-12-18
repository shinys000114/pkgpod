// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Payload, Service, body,
    error::{ApiError, ApiResult, bad},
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
// The request ID reserves the original preview, including its deadline.
// Ordinary retries remain correct when only the response was lost.
pub(super) fn review_again(mut problem: ApiError) -> ApiError {
    if matches!(
        problem.1,
        "plan_expired" | "version_conflict" | "already_exists"
    ) {
        problem
            .2
            .push_str(". Review the current state and save a new plan with a new request ID.");
    }
    problem
}

pub(super) async fn apply(s: Service, Path(id): Path<String>) -> ApiResult<Json<m::Version>> {
    s.query(move |db| db.apply_plan(&id))
        .await
        .map(Json)
        .map_err(review_again)
}

pub(super) async fn operation_preview(
    s: Service,
    payload: Payload<m::OperationInput>,
) -> ApiResult<Json<m::OperationPreview>> {
    let input = body(payload)?;
    s.query(move |db| db.operation_preview(&input))
        .await
        .map(Json)
}

pub(super) async fn operation_pending(s: Service) -> ApiResult<Json<Vec<m::OperationPlan>>> {
    s.query(|db| db.operation_pending()).await.map(Json)
}
pub(super) async fn operation_reject(
    s: Service,
    Path(id): Path<String>,
) -> ApiResult<Json<m::OperationPlan>> {
    s.query(move |db| db.operation_reject(&id)).await.map(Json)
}
pub(super) async fn operation_save(
    s: Service,
    payload: Payload<m::OperationInput>,
) -> ApiResult<Json<m::OperationPlan>> {
    let input = body(payload)?;
    s.query(move |db| db.operation_save(&input)).await.map(Json)
}

pub(super) async fn operation_show(
    s: Service,
    Path(id): Path<String>,
) -> ApiResult<Json<m::OperationPlan>> {
    s.query(move |db| db.operation_plan(&id)).await.map(Json)
}
