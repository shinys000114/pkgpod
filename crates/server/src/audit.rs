// SPDX-License-Identifier: AGPL-3.0-only
use super::{Params, Payload, Service, body, error::ApiResult, m, params};
use axum::Json;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    after: Option<u64>,
    through: Option<u64>,
    limit: Option<u64>,
}

pub(super) async fn list(s: Service, input: Params<Page>) -> ApiResult<Json<m::AuditPage>> {
    let page = params(input)?;
    s.query(move |db| db.audit_page(page.after, page.through, page.limit.unwrap_or(100)))
        .await
        .map(Json)
}

pub(super) async fn verify(s: Service) -> ApiResult<Json<m::AuditReport>> {
    s.query(|db| db.audit_report()).await.map(Json)
}

pub(super) async fn preview(
    s: Service,
    input: Payload<m::AuditPolicy>,
) -> ApiResult<Json<m::AuditPreview>> {
    let policy = body(input)?;
    s.query(move |db| db.audit_preview(policy.keep_days))
        .await
        .map(Json)
}

pub(super) async fn apply(
    s: Service,
    input: Payload<m::AuditPreview>,
) -> ApiResult<Json<m::AuditReport>> {
    let preview = body(input)?;
    s.query(move |db| db.audit_apply(&preview)).await.map(Json)
}

/// Run once on startup, then every 24 hours. A failed check leaves both
/// history and retention endpoints untouched.
pub(super) async fn daily(db: pkgpod_sqlite::Database) {
    loop {
        let catalog = db.clone();
        match tokio::task::spawn_blocking(move || catalog.check_publication_history()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("Publication audit check failed: {e}"),
            Err(e) => eprintln!("Publication audit task failed: {e}"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(86400)).await;
    }
}
