// SPDX-License-Identifier: AGPL-3.0-only
use super::{Payload, Service, body, error::ApiResult};
use axum::{Json, extract::Path};
use pkgpod_model as m;

pub(super) async fn list(s: Service) -> ApiResult<Json<Vec<m::TrashItem>>> {
    s.query(move |db| db.trash()).await.map(Json)
}
pub(super) async fn discard(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::TrashInput>,
) -> ApiResult<Json<m::TrashItem>> {
    let input = body(payload)?;
    s.query(move |db| db.discard(&name, &input)).await.map(Json)
}
pub(super) async fn recover(
    s: Service,
    Path(name): Path<String>,
    payload: Payload<m::RecoverInput>,
) -> ApiResult<Json<m::Repo>> {
    let input = body(payload)?;
    s.query(move |db| db.recover(&name, &input)).await.map(Json)
}
