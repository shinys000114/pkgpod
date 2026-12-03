// SPDX-License-Identifier: AGPL-3.0-only

//! The server's daily run, the first an hour after it starts: the
//! cleanup ([`cleanup::daily`]: ended jobs past `jobs_days`, the audit
//! log checked and pruned, the repositories' cleanup rules), formats'
//! state past its expiry ([`kv::sweep`]), then a garbage collection
//! with a grace of a day.

use std::sync::Arc;
use std::time::Duration;

use crate::App;
use crate::jobs::cleanup;
use crate::protocols::kv;

/// How long after the server starts the first run is.
const FIRST: Duration = Duration::from_secs(3600);

/// How long between two runs.
const EVERY: Duration = Duration::from_secs(86400);

/// Runs [`once`] every day, the first time an hour after start, until
/// aborted.
pub fn spawn(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut every = tokio::time::interval_at(tokio::time::Instant::now() + FIRST, EVERY);
        loop {
            every.tick().await;
            let app = app.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || once(&app)).await {
                tracing::error!("daily run: {e}");
            }
        }
    })
}

/// One daily run, now. Blocking.
pub fn once(app: &App) {
    // Cleanup rules first: what they remove goes with the versions
    // retention lets go.
    cleanup::daily(app);
    kv::sweep(app);
    match app.engine.gc(pkgpod_engine::GRACE, false) {
        Ok(r) => {
            tracing::info!(
                "gc: {} versions, {} objects, {} blobs ({} bytes) removed",
                r.versions,
                r.objects,
                r.blobs,
                r.bytes
            );
            app.auth.audit(
                "pkgpod",
                "gc",
                "",
                &format!("daily: {} blobs, {} bytes", r.blobs, r.bytes),
            );
        }
        Err(e) => tracing::error!("gc: {e}"),
    }
}
