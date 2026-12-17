// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    Payload, Service, body,
    error::{ApiResult, bad},
    m,
};
use axum::{Json, extract::Path};

pub(super) async fn templates(s: Service) -> ApiResult<Json<Vec<m::Template>>> {
    s.query(|db| db.templates()).await.map(Json)
}
pub(super) async fn define(
    s: Service,
    payload: Payload<m::TemplateInput>,
) -> ApiResult<Json<m::Template>> {
    let input = body(payload)?;
    s.query(move |db| db.define_template(&input))
        .await
        .map(Json)
}
pub(super) async fn create(
    s: Service,
    payload: Payload<m::TemplateCreate>,
) -> ApiResult<Json<m::Repo>> {
    let input = body(payload)?;
    s.query(move |db| db.create_from_template(&input))
        .await
        .map(Json)
}
pub(super) async fn retire(
    s: Service,
    Path((name, version)): Path<(String, String)>,
) -> ApiResult<Json<m::Template>> {
    let version = version
        .parse::<u64>()
        .ok()
        .filter(|v| (1..=i64::MAX as u64).contains(v))
        .ok_or_else(|| bad("Expected a positive template version"))?;
    s.query(move |db| db.retire_template(&name, version))
        .await
        .map(Json)
}
pub(super) async fn settings(s: Service, Path(repo): Path<String>) -> ApiResult<Json<m::Settings>> {
    s.query(move |db| db.settings(&repo)).await.map(Json)
}
pub(super) async fn change(
    s: Service,
    Path(repo): Path<String>,
    payload: Payload<m::SettingsInput>,
) -> ApiResult<Json<m::Settings>> {
    let input = body(payload)?;
    s.query(move |db| db.set_settings(&repo, &input))
        .await
        .map(Json)
}
