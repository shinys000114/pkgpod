// SPDX-License-Identifier: AGPL-3.0-only
//! Durable version deliveries. No network I/O takes place under a database lock.

use super::{Database, storage};
use pkgpod_model::{Actor, Error, Result};
use rusqlite::{OptionalExtension, params};

// Five retries after the initial attempt. An interrupted send becomes
// eligible again after the lease, longer than the worker's request timeout.
const RETRIES: [i64; 5] = [2, 8, 30, 120, 600];
const LEASE: i64 = 12;

#[derive(Clone)]
pub struct Queue {
    database: Database,
    target: [u8; 32],
}

pub struct Delivery {
    seq: i64,
    pub id: String,
    pub attempt: usize,
    pub payload: String,
}

impl Queue {
    /// Configure the trigger before accepting publications. Old deliveries
    /// remain bound to their original target even while the worker is off.
    pub fn configure(database: Database, target: Option<[u8; 32]>) -> Result<Option<Self>> {
        if !matches!(database.actor, Actor::Development) {
            return Err(Error::Forbidden);
        }
        database.write(|db| {
            if let Some(digest) = target {
                db.execute(
                    "INSERT INTO webhook_subscription(singleton, target) VALUES (1, ?1)
                     ON CONFLICT(singleton) DO UPDATE SET target = excluded.target
                     WHERE target <> excluded.target",
                    [digest],
                )
            } else {
                db.execute("DELETE FROM webhook_subscription", [])
            }
            .map_err(storage)?;
            Ok(())
        })?;
        Ok(target.map(|target| Self { database, target }))
    }

    pub fn claim(&self) -> Result<Option<Delivery>> {
        // Poll an indexed reader without taking the global writer when idle.
        let due: Option<i64> = self.database.read(|db| {
            db.query_row(
                "SELECT seq FROM webhook_deliveries
                 WHERE target = ?1 AND next_attempt <= unixepoch()
                 ORDER BY next_attempt, seq LIMIT 1",
                [self.target],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)
        })?;
        let Some(seq) = due else { return Ok(None) };
        self.database.write(|db| {
            // NULL next_attempt with no delivered_at retains an exhausted
            // delivery, including a crash while sending the final attempt.
            let delivery = db
                .query_row(
                    "UPDATE webhook_deliveries
                 SET attempts = attempts + 1,
                     next_attempt = CASE WHEN attempts < ?3 THEN unixepoch() + ?4 END
                 WHERE seq = ?1 AND target = ?2 AND next_attempt <= unixepoch()
                   AND EXISTS (SELECT 1 FROM webhook_subscription WHERE target = ?2)
                 RETURNING delivery_id, attempts, payload",
                    params![seq, self.target, RETRIES.len(), LEASE],
                    |r| {
                        Ok(Delivery {
                            seq,
                            id: r.get(0)?,
                            attempt: r.get(1)?,
                            payload: r.get(2)?,
                        })
                    },
                )
                .optional()
                .map_err(storage)?;
            if let Some(ref event) = delivery {
                db.execute(
                    "INSERT INTO webhook_attempts(seq,attempt) VALUES (?1,?2)",
                    params![seq, event.attempt],
                )
                .map_err(storage)?;
            }
            Ok(delivery)
        })
    }

    pub fn finish(&self, event: &Delivery, status: Option<u16>) -> Result<()> {
        let success = matches!(status, Some(200..=299));
        let retryable = matches!(status, None | Some(408 | 425 | 429 | 500..=599));
        let delay = RETRIES.get(event.attempt - 1).filter(|_| retryable);
        self.database.write(|db| {
            let changed = db
                .execute(
                    "UPDATE webhook_attempts SET finished_at = unixepoch(), status = ?3
                 WHERE seq = ?1 AND attempt = ?2 AND finished_at IS NULL",
                    params![event.seq, event.attempt, status],
                )
                .map_err(storage)?;
            if changed != 0 {
                // A late response from an expired lease cannot overwrite
                // the disposition of a newer attempt.
                db.execute(
                    "UPDATE webhook_deliveries
                     SET delivered_at = CASE WHEN ?4 THEN unixepoch() END,
                         next_attempt = unixepoch() + ?5
                     WHERE seq = ?1 AND attempts = ?2 AND target = ?3",
                    params![event.seq, event.attempt, self.target, success, delay],
                )
                .map_err(storage)?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgpod_model::{Entry, Publish, Repository};

    #[test]
    fn bounded_attempts_and_late_responses() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let root = tempfile::tempdir()?;
        let db = Database::open(root.path().join("catalog.sqlite"))?;
        let q = Queue::configure(db.clone(), Some([1; 32]))?.unwrap();
        db.create("archive")?;
        db.publish(
            "archive",
            &Publish {
                request_id: "first".into(),
                base: 0,
                delete: vec![],
                put: vec![Entry {
                    path: "app".into(),
                    size: 1,
                    sha256: "ab".repeat(32),
                }],
            },
        )?;
        let expire = || {
            db.write(|conn| {
                conn.execute(
                    "UPDATE webhook_deliveries SET next_attempt = 0 WHERE next_attempt IS NOT NULL",
                    [],
                )
                .map_err(storage)?;
                Ok(())
            })
        };
        let first = q.claim()?.unwrap();
        assert!(q.claim()?.is_none());
        expire()?;
        for attempt in 2..=RETRIES.len() + 1 {
            let current = q.claim()?.unwrap();
            assert_eq!(current.id, first.id);
            assert_eq!(current.payload, first.payload);
            assert_eq!(current.attempt, attempt);
            if attempt == 2 {
                // A late completion must not cancel or modify the newer attempt.
                q.finish(&first, Some(204))?;
            }
            q.finish(&current, Some(503))?;
            assert!(q.claim()?.is_none());
            expire()?;
        }
        assert!(q.claim()?.is_none());
        let saved: usize = db.read(|conn| {
            conn.query_row(
                "SELECT count(*) FROM webhook_attempts JOIN webhook_deliveries USING(seq)
             WHERE delivered_at IS NULL AND next_attempt IS NULL AND status = 503",
                [],
                |r| r.get(0),
            )
            .map_err(storage)
        })?;
        assert_eq!(saved, RETRIES.len());
        Ok(())
    }
}
