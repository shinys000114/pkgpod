// SPDX-License-Identifier: AGPL-3.0-only
use super::{Payload, Service, body, error::ApiResult};
use axum::{Json, extract::Path};
use pkgpod_model as m;

pub(super) async fn schedules(s: Service) -> ApiResult<Json<Vec<m::Expiry>>> {
    s.query(|db| db.expiries()).await.map(Json)
}
pub(super) async fn change(
    s: Service,
    p: Payload<m::ExpiryInput>,
) -> ApiResult<Json<Vec<m::Expiry>>> {
    let input = body(p)?;
    s.query(move |db| db.expiry(&input)).await.map(Json)
}
pub(super) async fn rules(
    s: Service,
    Path(repo): Path<String>,
) -> ApiResult<Json<Vec<m::RetentionRule>>> {
    s.query(move |db| db.retention_rules(&repo)).await.map(Json)
}
pub(super) async fn set(
    s: Service,
    Path(repo): Path<String>,
    p: Payload<m::RetentionRule>,
) -> ApiResult<Json<m::RetentionRule>> {
    let input = body(p)?;
    s.query(move |db| db.set_retention(&repo, &input))
        .await
        .map(Json)
}
pub(super) async fn preview(
    s: Service,
    Path(repo): Path<String>,
    p: Payload<m::RetentionRule>,
) -> ApiResult<Json<Vec<m::RetentionDecision>>> {
    let input = body(p)?;
    s.query(move |db| db.preview_retention(&repo, &input))
        .await
        .map(Json)
}

pub(super) async fn timer(database: pkgpod_sqlite::Database) {
    loop {
        let db = database.clone();
        match tokio::task::spawn_blocking(move || db.expire_due()).await {
            Ok(Ok(())) => (),
            Ok(Err(error)) => eprintln!("Expiry postponed: {error}"),
            Err(error) => eprintln!("Expiry worker stopped: {error}"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }
}
