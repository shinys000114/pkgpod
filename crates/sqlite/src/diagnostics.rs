// SPDX-License-Identifier: AGPL-3.0-only
//! One authorized read snapshot, independent of object store I/O. Logical
//! bytes include proxy bodies that may not have been fetched locally yet.
use crate::{Database, access, storage};
use pkgpod_model::Result;
use rusqlite::Connection;

#[derive(Debug, Default, serde::Serialize)]
pub struct Metrics {
    pub repositories: u64,
    pub versions: u64,
    pub known_objects: u64,
    pub known_object_bytes: u128,
    pub sources: u64,
    pub scheduled_sources: u64,
    pub due_sources: u64,
    pub source_errors: u64,
    pub webhook_configured: u64,
    pub webhook_pending: u64,
    pub webhook_paused: u64,
    pub webhook_delivered: u64,
    pub webhook_failed: u64,
    pub webhook_unconfirmed: u64,
    pub webhook_errors: u64,
}

pub trait Diagnostics: Send + Sync {
    fn import_config(&self, input: crate::inspection::Import) -> Result<serde_json::Value>;
    fn inspect(&self, q: crate::inspection::Inspection) -> Result<serde_json::Value>;
    fn diagnostics(&self) -> Result<Metrics>;
}

// Count each content address once across repository history, generated
// indexes, aliases, and outstanding uploads. Accumulate outside SQL so a
// large logical catalog cannot overflow SQLite's signed 64-bit sum().
fn objects(db: &Connection, result: &mut Metrics) -> Result<()> {
    let mut stmt = db
        .prepare_cached(
            "SELECT max(size) FROM (
          SELECT sha256,size FROM entries WHERE sha256 IS NOT NULL
          UNION ALL SELECT sha256,size FROM registry_cache
          UNION ALL SELECT sha256,size FROM release_files
          UNION ALL SELECT sha256,size FROM staged_objects WHERE expires_at>unixepoch()
         ) GROUP BY sha256",
        )
        .map_err(storage)?;
    let mut sizes = stmt.query([]).map_err(storage)?;
    while let Some(row) = sizes.next().map_err(storage)? {
        result.known_objects += 1;
        result.known_object_bytes += u128::from(row.get::<_, u64>(0).map_err(storage)?);
    }
    Ok(())
}

// A delivery from a previous target is retained but cannot be dispatched
// against today's subscription. A final send interrupted before a response
// is distinct from a recorded permanent failure.
fn deliveries(db: &Connection, result: &mut Metrics) -> Result<()> {
    db.query_row(
        "SELECT count(*) FILTER (WHERE d.next_attempt IS NOT NULL AND s.target IS NOT NULL),
                count(*) FILTER (WHERE d.next_attempt IS NOT NULL AND s.target IS NULL),
                count(*) FILTER (WHERE d.delivered_at IS NOT NULL),
                count(*) FILTER (WHERE d.next_attempt IS NULL AND d.delivered_at IS NULL
                                  AND a.finished_at IS NOT NULL),
                count(*) FILTER (WHERE d.next_attempt IS NULL AND d.delivered_at IS NULL
                                  AND a.finished_at IS NULL),
                count(*) FILTER (WHERE a.finished_at IS NOT NULL
                                  AND (a.status IS NULL OR a.status NOT BETWEEN 200 AND 299))
         FROM webhook_deliveries d
         LEFT JOIN webhook_subscription s ON s.target=d.target
         LEFT JOIN webhook_attempts a ON a.seq=d.seq AND a.attempt=d.attempts",
        [],
        |r| {
            result.webhook_pending = r.get(0)?;
            result.webhook_paused = r.get(1)?;
            result.webhook_delivered = r.get(2)?;
            result.webhook_failed = r.get(3)?;
            result.webhook_unconfirmed = r.get(4)?;
            result.webhook_errors = r.get(5)?;
            Ok(())
        },
    )
    .map_err(storage)
}

impl Diagnostics for Database {
    fn import_config(&self, input: crate::inspection::Import) -> Result<serde_json::Value> {
        self.write(|db| crate::inspection::import(db, &self.actor, input))
    }
    fn inspect(&self, q: crate::inspection::Inspection) -> Result<serde_json::Value> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            crate::inspection::inspect(db, q)
        })
    }
    fn diagnostics(&self) -> Result<Metrics> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let mut result = db
                .query_row(
                    "SELECT (SELECT count(*) FROM repositories),
                        (SELECT count(*) FROM versions),
                        (SELECT count(*) FROM webhook_subscription),
                        count(*),
                        count(*) FILTER (WHERE interval>0),
                        count(*) FILTER (WHERE interval>0 AND checked_at+interval<=unixepoch()),
                        count(*) FILTER (WHERE last_error<>'')
                 FROM sources",
                    [],
                    |r| {
                        Ok(Metrics {
                            repositories: r.get(0)?,
                            versions: r.get(1)?,
                            webhook_configured: r.get(2)?,
                            sources: r.get(3)?,
                            scheduled_sources: r.get(4)?,
                            due_sources: r.get(5)?,
                            source_errors: r.get(6)?,
                            ..Metrics::default()
                        })
                    },
                )
                .map_err(storage)?;
            objects(db, &mut result)?;
            deliveries(db, &mut result)?;
            Ok(result)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::Queue;
    use pkgpod_model::{Entry, Publish, Repository};

    #[test]
    fn logical_catalog_and_delivery_states() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        let db = Database::open(root.path().join("catalog.sqlite"))?;
        let queue = Queue::configure(db.clone(), Some([1; 32]))?.unwrap();
        db.create("archive")?;
        for base in 0..3 {
            db.publish(
                "archive",
                &Publish {
                    request_id: format!("id-{base}"),
                    base,
                    put: vec![Entry {
                        path: format!("p-{base}"),
                        size: i64::MAX as u64,
                        sha256: if base < 2 {
                            "a".repeat(64)
                        } else {
                            "b".repeat(64)
                        },
                    }],
                    delete: vec![],
                },
            )?;
        }
        let fresh = db.diagnostics()?;
        assert_eq!((fresh.repositories, fresh.versions), (1, 3));
        assert_eq!(fresh.known_objects, 2);
        assert_eq!(fresh.known_object_bytes, 2 * i64::MAX as u128);
        assert_eq!(fresh.webhook_pending, 3);
        queue.finish(&queue.claim()?.unwrap(), Some(204))?;
        queue.finish(&queue.claim()?.unwrap(), Some(400))?;
        queue.finish(&queue.claim()?.unwrap(), Some(503))?;
        let state = db.diagnostics()?;
        assert_eq!(state.webhook_pending, 1);
        assert_eq!(state.webhook_delivered, 1);
        assert_eq!(state.webhook_failed, 1);
        assert_eq!(state.webhook_errors, 2);
        Queue::configure(db.clone(), None)?;
        let paused = db.diagnostics()?;
        assert_eq!(paused.webhook_configured, 0);
        assert_eq!(paused.webhook_paused, 1);
        assert_eq!(paused.webhook_pending, 0);
        Ok(())
    }
}
