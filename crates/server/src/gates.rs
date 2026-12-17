// SPDX-License-Identifier: AGPL-3.0-only
use super::{Payload, Service, body, error::ApiResult, m};
use axum::{Json, extract::Path};
pub(super) async fn policy(s: Service, Path(name): Path<String>) -> ApiResult<Json<m::GatePolicy>> {
    s.query(move |db| db.gate_policy(&name)).await.map(Json)
}
pub(super) async fn save(
    s: Service,
    payload: Payload<m::GatePolicy>,
) -> ApiResult<Json<m::GatePolicy>> {
    let value = body(payload)?;
    s.query(move |db| db.set_gate(&value)).await.map(Json)
}
pub(super) async fn report(
    s: Service,
    payload: Payload<m::GateTarget>,
) -> ApiResult<Json<m::GateReport>> {
    let value = body(payload)?;
    s.query(move |db| db.gate_report(&value)).await.map(Json)
}
pub(super) async fn record(
    s: Service,
    payload: Payload<m::CheckRecord>,
) -> ApiResult<Json<m::CheckStatus>> {
    let value = body(payload)?;
    s.query(move |db| db.record_check(&value)).await.map(Json)
}

pub(super) async fn result(
    s: Service,
    Path(sequence): Path<u64>,
) -> ApiResult<Json<m::CheckRecord>> {
    s.query(move |db| db.check_result(sequence)).await.map(Json)
}
