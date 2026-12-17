// SPDX-License-Identifier: AGPL-3.0-only
//! Durable event deliveries. No network I/O takes place under a database lock.

pub mod template;
use super::{Database, access, storage};
use pkgpod_model::{Actor, Error, Result, WebhookAttempt, WebhookDetail, WebhookEvent, Webhooks};
use rusqlite::{Connection, OptionalExtension, params};
use template::Policy;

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
    pub revision: Option<String>,
}

pub(super) struct Subscription {
    target: [u8; 32],
    policy: Policy,
}

impl Subscription {
    // Freeze exactly the bytes to sign while retaining queue metadata even
    // when a messenger accepts only a specific JSON object. Alert actions
    // have their own explicitly selected rule and pinned destination.
    pub(super) fn prepare(&self, db: &Connection, first: i64, last: Option<i64>) -> Result<()> {
        let rows = super::query::rows(
            db,
            "SELECT seq,payload FROM webhook_deliveries WHERE seq>=?1 AND (?2 IS NULL OR seq<=?2)
               AND target=?3 AND attempts=0 AND json_extract(payload,'$._revision') IS NULL
               AND json_extract(payload,'$.event') <> 'alert.changed'",
            params![first, last, self.target],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )?;
        for (seq, raw) in rows {
            let mut event: serde_json::Value = serde_json::from_str(&raw).map_err(storage)?;
            if !self.policy.accepts(&event) {
                db.execute("DELETE FROM webhook_deliveries WHERE seq=?1", [seq])
                    .map_err(storage)?;
                continue;
            }
            let body = self.policy.body(&event).map_err(storage)?.unwrap_or(raw);
            event["_body"] = body.into();
            event["_revision"] = self.policy.revision().into();
            db.execute(
                "UPDATE webhook_deliveries SET payload=?1 WHERE seq=?2",
                params![event.to_string(), seq],
            )
            .map_err(storage)?;
        }
        Ok(())
    }
}

impl Queue {
    pub fn selected(database: Database, target: [u8; 32], policy: Policy) -> Result<Option<Self>> {
        let all = policy.extended();
        let queue = Self::subscribe(database.clone(), Some(target), all)?;
        database
            .pool
            .webhook
            .set(Subscription { target, policy })
            .map_err(|_| Error::Invalid("Webhook policy already configured".into()))?;
        Ok(queue)
    }

    /// Configure the trigger before accepting publications. Old deliveries
    /// remain bound to their original target even while the worker is off.
    pub fn configure(database: Database, target: Option<[u8; 32]>) -> Result<Option<Self>> {
        Self::subscribe(database, target, false)
    }

    pub fn subscribe(
        database: Database,
        target: Option<[u8; 32]>,
        all_events: bool,
    ) -> Result<Option<Self>> {
        if !matches!(database.actor, Actor::Development) {
            return Err(Error::Forbidden);
        }
        database.write(|db| {
            if let Some(digest) = target {
                db.execute(
                    "INSERT INTO webhook_subscription(singleton, target, all_events) VALUES (1, ?1, ?2)
                     ON CONFLICT(singleton) DO UPDATE SET target = excluded.target, all_events = excluded.all_events
                     WHERE target <> excluded.target OR all_events <> excluded.all_events",
                    params![digest, all_events],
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
            // External workers have their own writer connection. Freeze
            // their untouched events at the first claim, never on retries.
            if let Some(policy) = self.database.pool.webhook.get() {
                policy.prepare(db, seq, Some(seq))?;
            }
            // NULL next_attempt with no delivered_at retains an exhausted
            // delivery, including a crash while sending the final attempt.
            let delivery = db
                .query_row(
                    "UPDATE webhook_deliveries
                 SET attempts = attempts + 1,
                     next_attempt = CASE WHEN attempts < ?3 THEN unixepoch() + ?4 END
                 WHERE seq = ?1 AND target = ?2 AND next_attempt <= unixepoch()
                   AND EXISTS (SELECT 1 FROM webhook_subscription WHERE target = ?2)
                 RETURNING delivery_id, attempts, coalesce(json_extract(payload,'$._body'),payload),
                    json_extract(payload,'$._revision')",
                    params![seq, self.target, RETRIES.len(), LEASE],
                    |r| {
                        Ok(Delivery {
                            seq,
                            id: r.get(0)?,
                            attempt: r.get(1)?,
                            payload: r.get(2)?,
                            revision: r.get(3)?,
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

fn event(row: &rusqlite::Row<'_>) -> rusqlite::Result<WebhookEvent> {
    Ok(WebhookEvent {
        seq: row.get(0)?,
        delivery_id: row.get(1)?,
        event: row.get(2)?,
        created_at: row.get(3)?,
        state: row.get(4)?,
        attempts: row.get(5)?,
        next_attempt: row.get(6)?,
        delivered_at: row.get(7)?,
    })
}

fn lookup(db: &Connection, id: &str) -> Result<(WebhookEvent, String)> {
    db.query_row(
        concat!(
            include_str!("webhook_status.sql"),
            " WHERE d.delivery_id=?2"
        ),
        params![LEASE, id],
        |row| Ok((event(row)?, row.get(8)?)),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::NotFound)
}

impl Webhooks for Database {
    fn webhook_events(&self, after: u64, limit: u32) -> Result<Vec<WebhookEvent>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            if after > i64::MAX as u64 || !(1..=200).contains(&limit) {
                return Err(Error::Invalid(
                    "Expected a valid sequence and a limit of 1–200".into(),
                ));
            }
            db.prepare(concat!(
                include_str!("webhook_status.sql"),
                " WHERE d.seq>?2 ORDER BY d.seq LIMIT ?3"
            ))
            .map_err(storage)?
            .query_map(params![LEASE, after, limit], event)
            .map_err(storage)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage)
        })
    }

    fn webhook_detail(&self, id: &str) -> Result<WebhookDetail> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let (delivery, payload) = lookup(db, id)?;
            let history = db
                .prepare(
                    "SELECT attempt, started_at, finished_at, status
                 FROM webhook_attempts WHERE seq=?1 ORDER BY attempt",
                )
                .map_err(storage)?
                .query_map([delivery.seq], |row| {
                    Ok(WebhookAttempt {
                        attempt: row.get(0)?,
                        started_at: row.get(1)?,
                        finished_at: row.get(2)?,
                        status: row.get(3)?,
                    })
                })
                .map_err(storage)?
                .collect::<rusqlite::Result<_>>()
                .map_err(storage)?;
            Ok(WebhookDetail {
                delivery,
                payload,
                history,
            })
        })
    }

    fn webhook_retry(&self, id: &str, expected_attempt: u64) -> Result<WebhookEvent> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let (delivery, _) = lookup(db, id)?;
            if delivery.state != "failed" || delivery.attempts != expected_attempt {
                return Err(Error::Policy("Only a failed delivery at the current destination and expected attempt can be retried".into()));
            }
            // Close an expired final lease. A late finish must not change this
            // admin decision between enqueue and claim.
            db.execute("UPDATE webhook_attempts SET finished_at=unixepoch()
                WHERE seq=?1 AND attempt=?2 AND finished_at IS NULL",
                params![delivery.seq, expected_attempt]).map_err(storage)?;
            db.execute("UPDATE webhook_deliveries SET next_attempt=unixepoch() WHERE seq=?1",
                [delivery.seq]).map_err(storage)?;
            Ok(lookup(db, id)?.0)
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

        // Manual retry can recover an exhausted delivery. A lost response
        // on that attempt keeps the delivery locked until the lease expires.
        let retry = db.webhook_retry(&first.id, (RETRIES.len() + 1) as u64)?;
        assert_eq!(retry.state, "pending");
        let lost = q.claim()?.unwrap();
        assert_eq!(lost.payload, first.payload);
        let expected = lost.attempt as u64;
        assert!(matches!(
            db.webhook_retry(&first.id, expected),
            Err(Error::Policy(_))
        ));
        db.write(|conn| {
            conn.execute(
                "UPDATE webhook_attempts SET started_at=0 WHERE seq=?1 AND attempt=?2",
                params![lost.seq, lost.attempt],
            )
            .map_err(storage)?;
            Ok(())
        })?;
        db.webhook_retry(&first.id, expected)?;
        q.finish(&lost, Some(204))?;
        let recovered = q.claim()?.unwrap();
        assert_eq!(recovered.id, first.id);
        q.finish(&recovered, Some(204))?;
        let detail = db.webhook_detail(&first.id)?;
        assert_eq!(detail.delivery.state, "delivered");
        assert_eq!(detail.history.len(), RETRIES.len() + 3);
        Ok(())
    }
}
