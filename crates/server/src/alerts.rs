// SPDX-License-Identifier: AGPL-3.0-only
use super::{ApiResult, Json, Payload, Service, body, m};
use pkgpod_sqlite::Database;

pub(super) async fn run(db: Database) {
    let mut clock = tokio::time::interval(std::time::Duration::from_secs(5));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        clock.tick().await;
        let db = db.clone();
        if !matches!(
            tokio::task::spawn_blocking(move || db.alert_tick()).await,
            Ok(Ok(()))
        ) {
            eprintln!("Alert processing failed. Pending observations will be retried.");
        }
    }
}

pub(super) async fn list(s: Service) -> ApiResult<Json<m::AlertReport>> {
    s.query(|db| db.alerts()).await.map(Json)
}
pub(super) async fn save(s: Service, p: Payload<m::AlertRule>) -> ApiResult<Json<m::AlertStatus>> {
    let input = body(p)?;
    s.query(move |db| db.alert_rule(&input)).await.map(Json)
}
pub(super) async fn trial(
    s: Service,
    p: Payload<m::AlertTrial>,
) -> ApiResult<Json<m::AlertReport>> {
    let input = body(p)?;
    s.query(move |db| db.alert_trial(&input)).await.map(Json)
}
pub(super) async fn control(
    s: Service,
    p: Payload<m::AlertControl>,
) -> ApiResult<Json<m::AlertStatus>> {
    let input = body(p)?;
    s.query(move |db| db.alert_control(&input)).await.map(Json)
}
pub(super) async fn process(s: Service) -> ApiResult<Json<m::AlertReport>> {
    s.query(|db| db.alert_process()).await.map(Json)
}
