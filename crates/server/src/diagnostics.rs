// SPDX-License-Identifier: AGPL-3.0-only
//! Prometheus text exposition with bounded labels. Repository names, paths,
//! addresses, credentials, and raw error messages do not become labels.
use super::{Service, error::ApiResult};
use axum::{http::header, response::IntoResponse};
use std::fmt::Write;

#[derive(serde::Serialize)]
pub(super) struct Snapshot {
    observed_at: u64,
    scheduler: super::load::Status,
    catalog: pkgpod_sqlite::diagnostics::Metrics,
    volumes: Vec<pkgpod_storage::Capacity>,
    cache: Option<pkgpod_storage::CacheStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    bandwidth: Vec<super::traffic::Status>,
}

// Both representations share the same administrator check and live values.
pub(super) async fn snapshot(service: Service) -> ApiResult<axum::Json<Snapshot>> {
    let catalog = service.query(|db| db.diagnostics()).await?;
    let store = service.store.clone();
    let (volumes, cache) =
        tokio::task::spawn_blocking(move || (store.capacity(), store.cache_status()))
            .await
            .map_err(crate::error::internal)?;
    let observed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(crate::error::internal)?
        .as_secs();
    Ok(axum::Json(Snapshot {
        observed_at,
        scheduler: service.remote.load.status(),
        bandwidth: service.remote.traffic.snapshot(),
        catalog,
        volumes,
        cache,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlacementQuery {
    mode: pkgpod_storage::placement::Mode,
    from: usize,
    to: usize,
    sha256: Option<String>,
}

pub(super) async fn placement(
    service: Service,
    input: super::Params<PlacementQuery>,
) -> ApiResult<axum::Json<pkgpod_storage::placement::Estimate>> {
    use super::error::{ApiError, bad, internal};
    use axum::http::StatusCode;
    static SCAN: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    super::distribution::admin(&service).await?;
    let p = super::params(input)?;
    let slot = SCAN.try_acquire().map_err(|_| {
        ApiError(
            StatusCode::CONFLICT,
            "placement_busy",
            "Another placement preview is running.".into(),
        )
    })?;
    let store = service.store.clone();
    let estimate = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        store.estimate_placement(p.mode, p.from, p.to, p.sha256)
    })
    .await
    .map_err(internal)?
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            bad(e.to_string())
        } else {
            ApiError(
                StatusCode::CONFLICT,
                "placement_unavailable",
                "Check volume availability, copy sizes and placement policy before retrying."
                    .into(),
            )
        }
    })?;
    Ok(axum::Json(estimate))
}

pub(super) async fn metrics(service: Service) -> ApiResult<impl IntoResponse> {
    let axum::Json(Snapshot {
        scheduler,
        catalog: state,
        volumes,
        cache,
        ..
    }) = snapshot(service).await?;
    let mut body = String::new();
    macro_rules! gauge {
        ($name:literal,$help:literal,$value:expr) => {
            writeln!(
                body,
                concat!(
                    "# HELP pkgpod_",
                    $name,
                    " ",
                    $help,
                    "\n# TYPE pkgpod_",
                    $name,
                    " gauge\npkgpod_",
                    $name,
                    " {}"
                ),
                $value
            )
            .expect("writing to a String")
        };
    }
    gauge!(
        "sync_pass_limit",
        "Maximum jobs in a scheduler pass.",
        scheduler.limit
    );
    gauge!(
        "sync_constrained",
        "One during sustained scheduler pressure.",
        u8::from(scheduler.constrained)
    );
    gauge!(
        "repositories",
        "Repositories including groups and sources.",
        state.repositories
    );
    gauge!(
        "repository_versions",
        "Stored immutable repository versions.",
        state.versions
    );
    gauge!(
        "known_objects",
        "Distinct content addresses known to the catalog.",
        state.known_objects
    );
    gauge!(
        "known_object_bytes",
        "Logical bytes of distinct objects including unfetched proxy content.",
        state.known_object_bytes
    );
    gauge!("sources", "Configured upstream sources.", state.sources);
    gauge!(
        "sources_scheduled",
        "Sources with automatic refresh enabled.",
        state.scheduled_sources
    );
    gauge!(
        "sources_due",
        "Scheduled sources due for refresh.",
        state.due_sources
    );
    gauge!(
        "sources_last_error",
        "Sources whose most recent check failed.",
        state.source_errors
    );
    gauge!(
        "webhook_configured",
        "One when a webhook endpoint is configured.",
        state.webhook_configured
    );
    gauge!(
        "webhook_last_attempt_errors",
        "Deliveries whose latest attempt completed with an error.",
        state.webhook_errors
    );
    body.push_str("# HELP pkgpod_webhook_deliveries Deliveries by current queue state.\n# TYPE pkgpod_webhook_deliveries gauge\n");
    for (label, count) in [
        ("pending", state.webhook_pending),
        ("paused", state.webhook_paused),
        ("delivered", state.webhook_delivered),
        ("failed", state.webhook_failed),
        ("unconfirmed", state.webhook_unconfirmed),
    ] {
        writeln!(
            body,
            "pkgpod_webhook_deliveries{{state=\"{label}\"}} {count}"
        )
        .expect("writing to a String");
    }
    gauge!(
        "cache_configured",
        "One when the optional read cache is configured.",
        u8::from(cache.is_some())
    );
    if let Some(cache) = cache {
        gauge!(
            "cache_online",
            "One when the configured cache roots are available.",
            u8::from(cache.online)
        );
        gauge!(
            "cache_limit_bytes",
            "Configured read cache payload limit.",
            cache.limit_bytes
        );
        gauge!(
            "cache_hits",
            "Verified cache hits on first lookup since startup.",
            cache.hits
        );
        gauge!(
            "cache_misses",
            "Eligible reads missing on first lookup since startup.",
            cache.misses
        );
        gauge!(
            "cache_fallbacks",
            "Reads falling back to canonical storage after cache I/O errors since startup.",
            cache.fallbacks
        );
    }
    macro_rules! volume_gauge {
        ($attr:ident, $help:literal) => {{
            let name = concat!("pkgpod_volume_", stringify!($attr));
            writeln!(body, "# HELP {name} {}\n# TYPE {name} gauge", $help)
                .expect("writing to a String");
            for (index, volume) in volumes.iter().enumerate() {
                let value: u64 = volume.$attr.into();
                writeln!(body, "{name}{{index=\"{index}\"}} {value}").expect("writing to a String");
            }
        }};
    }
    volume_gauge!(
        filesystem_index,
        "First volume index sharing this filesystem."
    );
    volume_gauge!(attached, "Whether the configured root identity is intact.");
    volume_gauge!(
        reserve_blocked,
        "Last measured capacity was below one free block above the reserve."
    );
    volume_gauge!(
        online,
        "Whether the configured object root and filesystem are available."
    );
    volume_gauge!(
        total_bytes,
        "Filesystem capacity. Roots can share one filesystem."
    );
    volume_gauge!(
        available_bytes,
        "Filesystem bytes available to the service."
    );
    volume_gauge!(reserve_bytes, "Configured free space floor.");
    volume_gauge!(
        in_flight_bytes,
        "Bytes reserved for in-flight writes in this process."
    );
    volume_gauge!(usable_bytes, "Available space above reservations.");
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}

pub(super) async fn inspect(
    service: Service,
    params: super::Params<pkgpod_sqlite::inspection::Inspection>,
) -> ApiResult<axum::Json<serde_json::Value>> {
    let q = super::params(params)?;
    let health = q.view.is_empty() || q.view == "health" || q.view == "usage";
    let mut report = service.query(move |db| db.inspect(q)).await?;
    if health {
        let store = service.store.clone();
        let (volumes, cache) =
            tokio::task::spawn_blocking(move || (store.capacity(), store.cache_status()))
                .await
                .map_err(crate::error::internal)?;
        // Capacity is shared by all roots on a device. Never sum overlapping
        // roots or project an individual repository onto all server disks.
        if let Some(weekly) = report["new_unique_bytes_7d"].as_u64() {
            let mut devices = std::collections::BTreeMap::new();
            for volume in volumes.iter().filter(|v| v.attached && v.online) {
                devices
                    .entry(volume.filesystem_index)
                    .and_modify(|v: &mut u64| *v = (*v).min(volume.usable_bytes))
                    .or_insert(volume.usable_bytes);
            }
            let usable = devices.values().copied().fold(0u64, u64::saturating_add);
            report["estimate"] = serde_json::json!({
                "additional_logical_bytes_30d":weekly.saturating_mul(30)/7,
                "writable_bytes":usable,"filesystems":devices.len(),
                "assumption":"Repeat the last seven days of distinct content. Excludes replicas, cleanup and remote caching."
            });
        }
        report["volumes"] = serde_json::json!(volumes);
        report["cache"] = serde_json::json!(cache);
        report["scheduler"] = serde_json::json!(service.remote.load.status());
    }
    Ok(axum::Json(report))
}

pub(super) async fn import(
    service: Service,
    payload: super::Payload<pkgpod_sqlite::inspection::Import>,
) -> ApiResult<axum::Json<serde_json::Value>> {
    let input = super::body(payload)?;
    service
        .query(move |db| db.import_config(input))
        .await
        .map(axum::Json)
}
