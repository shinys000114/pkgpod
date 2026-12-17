// SPDX-License-Identifier: AGPL-3.0-only
//! Prometheus text exposition with bounded labels. Repository names, paths,
//! addresses, credentials, and raw error messages do not become labels.
use super::{Service, error::ApiResult};
use axum::{http::header, response::IntoResponse};
use std::fmt::Write;

pub(super) async fn metrics(service: Service) -> ApiResult<impl IntoResponse> {
    let state = service.query(|db| db.diagnostics()).await?;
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
    let store = service.store.clone();
    let volumes = tokio::task::spawn_blocking(move || store.capacity())
        .await
        .map_err(crate::error::internal)?;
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
