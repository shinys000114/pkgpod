// SPDX-License-Identifier: AGPL-3.0-only
//! SQLite adapter for the Files repository contract.
//!
//! A writer and a small fixed set of independent readers use WAL. Every
//! operation resolves a repository and its head in the same transaction
//! that interprets the selected version. Version 0 is the empty initial tree.

mod access;
mod addresses;
mod alerts;
mod audit;
pub mod backup;
mod branding;
mod centers;
pub mod diagnostics;
mod distribution;
mod expiry;
mod fold;
mod gates;
mod github;
mod groups;
mod history;
mod identity;
pub mod inspection;
pub mod inventory;
mod jobs;
mod listing;
mod merge;
mod operations;
mod paths;
mod permissions;
mod plans;
mod projects;
mod publish;
mod query;
pub mod queue;
mod recycle;
mod refs;
pub mod registry_cache;
mod releases;
mod requests;
mod retention;
mod sources;
mod standards;
mod traffic;
pub mod webhook;

#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pkgpod_model::{Actor, Error, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};

const APPLICATION: i32 = 0x504b5044; // PKPD
mod delegation;
const SCHEMA: i32 = 38;
const READERS: usize = 3;

#[derive(Clone)]
pub struct Database {
    pool: Arc<Connections>,
    actor: Actor,
    worker: bool,
    publication_check: Option<Arc<dyn Fn() -> std::io::Result<()> + Send + Sync>>,
}

struct Connections {
    _activity: std::fs::File,
    writer: Mutex<Connection>,
    webhook: std::sync::OnceLock<webhook::Subscription>,
    readers: Vec<Mutex<Connection>>,
    next: AtomicUsize,
    writer_wait_ms: std::sync::atomic::AtomicU64,
}

impl Database {
    /// Fail the whole transaction, including jobs and webhook events, if
    /// backing media changed between staging and the final publication.
    pub fn with_publication_check(
        mut self,
        check: impl Fn() -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Result<Self> {
        self.pool
            .writer
            .lock()
            .map_err(storage)?
            .execute_batch(
                "CREATE TEMP TABLE check_media (singleton INTEGER PRIMARY KEY);
             CREATE TEMP TRIGGER check_version AFTER INSERT ON main.versions
                BEGIN INSERT OR IGNORE INTO check_media VALUES(1); END;
             CREATE TEMP TRIGGER check_release AFTER INSERT ON main.releases
                BEGIN INSERT OR IGNORE INTO check_media VALUES(1); END;
             CREATE TEMP TRIGGER check_package AFTER INSERT ON main.registry_cache
                BEGIN INSERT OR IGNORE INTO check_media VALUES(1); END;
             CREATE TEMP TRIGGER update_package AFTER UPDATE ON main.registry_cache
                BEGIN INSERT OR IGNORE INTO check_media VALUES(1); END;
             CREATE TEMP TRIGGER check_channel AFTER INSERT ON main.channel_history
                BEGIN INSERT OR IGNORE INTO check_media VALUES(1); END;",
            )
            .map_err(storage)?;
        self.publication_check = Some(Arc::new(check));
        Ok(self)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let activity =
            inventory::shared(path.parent().unwrap_or(Path::new("."))).map_err(storage)?;
        let mut db = Connection::open(path).map_err(storage)?;
        configure(&db).map_err(storage)?;
        migrate(&mut db)?;
        let mode: String = db
            .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
            .map_err(storage)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(Error::Internal("SQLite WAL is unavailable".into()));
        }
        db.pragma_update(None, "synchronous", "FULL")
            .map_err(storage)?;
        // Private to the writer. A failed transaction rolls back the staging
        // rows too, so another writer can never pick them up.
        db.execute_batch(
            "CREATE TEMP TABLE pending (
                path TEXT PRIMARY KEY,
                sha256 TEXT,
                size INTEGER
             ) STRICT, WITHOUT ROWID",
        )
        .map_err(storage)?;
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            let reader = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(storage)?;
            configure(&reader).map_err(storage)?;
            readers.push(Mutex::new(reader));
        }
        Ok(Self {
            pool: Arc::new(Connections {
                _activity: activity,
                writer: Mutex::new(db),
                webhook: Default::default(),
                readers,
                next: AtomicUsize::new(0),
                writer_wait_ms: Default::default(),
            }),
            actor: Actor::Development,
            worker: false,
            publication_check: None,
        })
    }

    /// Share connections without caching permissions between transactions.
    pub fn scoped(&self, actor: Actor) -> Self {
        Self {
            pool: Arc::clone(&self.pool),
            actor,
            worker: self.worker,
            publication_check: self.publication_check.clone(),
        }
    }

    fn read<T>(&self, read: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if self.worker {
            return Err(Error::Forbidden);
        }
        self.read_transaction(read)
    }

    fn read_transaction<T>(&self, read: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let index = self.pool.next.fetch_add(1, Ordering::Relaxed) % READERS;
        // A large history scan must not stall a point lookup while another
        // reader is idle. Keep round-robin ordering when all slots are busy.
        let mut db = match (0..READERS)
            .find_map(|n| self.pool.readers[(index + n) % READERS].try_lock().ok())
        {
            Some(reader) => reader,
            None => self.pool.readers[index].lock().map_err(storage)?,
        };
        let tx = db.transaction().map_err(storage)?;
        read(&tx)
    }

    fn write<T>(&self, write: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if self.worker {
            return Err(Error::Forbidden);
        }
        self.transaction(write)
    }

    /// Longest wait for the in-process writer and SQLite transaction
    /// since the scheduler's previous sample. Shared by scoped handles.
    pub fn take_writer_wait_ms(&self) -> u64 {
        self.pool.writer_wait_ms.swap(0, Ordering::Relaxed)
    }

    fn transaction<T>(&self, write: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let start = std::time::Instant::now();
        let mut db = self.pool.writer.lock().map_err(storage)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate);
        self.pool
            .writer_wait_ms
            .fetch_max(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        let tx = tx.map_err(storage)?;
        let subscription = self.pool.webhook.get();
        let first = if subscription.is_some() {
            tx.query_row(
                "SELECT coalesce(max(seq),0)+1 FROM webhook_deliveries",
                [],
                |row| row.get(0),
            )
            .map_err(storage)?
        } else {
            0
        };
        let result = write(&tx)?;
        if let Some(policy) = subscription {
            policy.prepare(&tx, first, None)?;
        }
        if let Some(check) = &self.publication_check
            && tx
                .execute("DELETE FROM temp.check_media", [])
                .map_err(storage)?
                != 0
        {
            check().map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(result)
    }
}

fn storage(error: impl std::fmt::Display) -> Error {
    Error::Internal(error.to_string())
}

fn configure(db: &Connection) -> rusqlite::Result<()> {
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "foreign_keys", true)
}

fn migrate(db: &mut Connection) -> Result<()> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    let app: i32 = tx
        .pragma_query_one(None, "application_id")
        .map_err(storage)?;
    let schema: i32 = tx.pragma_query_one(None, "user_version").map_err(storage)?;
    match (app, schema) {
        (APPLICATION, 1..=SCHEMA) => {}
        (0, 0)
            if tx
                .query_row(
                    "SELECT NOT EXISTS (SELECT 1 FROM sqlite_schema)",
                    [],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(storage)? =>
        {
            tx.execute_batch(include_str!("schema.sql"))
                .map_err(storage)?;
            tx.pragma_update(None, "application_id", APPLICATION)
                .map_err(storage)?;
        }
        _ => {
            return Err(Error::Internal(
                "unrecognized database or unsupported schema".into(),
            ));
        }
    }
    if schema < 2 {
        tx.execute_batch(include_str!("plans.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 2).map_err(storage)?;
    }
    if schema < 3 {
        tx.execute_batch(include_str!("identity.sql"))
            .map_err(storage)?;
        tx.execute_batch(include_str!("permissions.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 3).map_err(storage)?;
    }
    if schema < 4 {
        tx.execute_batch(include_str!("distribution.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 4).map_err(storage)?;
    }
    if schema < 5 {
        tx.execute_batch(include_str!("groups.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 5).map_err(storage)?;
    }
    if schema < 6 {
        tx.execute_batch(include_str!("sources.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 6).map_err(storage)?;
    }
    if schema < 7 {
        tx.execute_batch(include_str!("retention.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 7).map_err(storage)?;
    }
    if schema < 8 {
        tx.execute_batch(include_str!("releases.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 8).map_err(storage)?;
    }
    if schema < 9 {
        tx.execute_batch(include_str!("merge.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 9).map_err(storage)?;
    }
    if schema < 10 {
        tx.execute_batch(include_str!("webhook.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 10)
            .map_err(storage)?;
    }
    if schema < 11 {
        tx.execute_batch(include_str!("standards.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 11)
            .map_err(storage)?;
    }
    if schema < 12 {
        tx.execute_batch(include_str!("passkeys.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 12)
            .map_err(storage)?;
    }
    if schema < 13 {
        tx.execute_batch(include_str!("registry_cache.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 13)
            .map_err(storage)?;
    }
    if schema < 14 {
        tx.execute_batch(include_str!("operations.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 14)
            .map_err(storage)?;
    }
    if schema < 15 {
        tx.execute_batch(include_str!("refs.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 15)
            .map_err(storage)?;
    }
    if schema < 16 {
        tx.execute_batch(include_str!("key_hosts.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 16)
            .map_err(storage)?;
    }
    if schema < 17 {
        tx.execute_batch(include_str!("apt_origin.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 17)
            .map_err(storage)?;
    }
    if schema < 18 {
        tx.execute_batch(include_str!("webhook_events.sql"))
            .map_err(storage)?;
        tx.execute_batch(include_str!("webhook_refs.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 18)
            .map_err(storage)?;
    }
    if schema < 19 {
        tx.execute_batch(include_str!("recycle.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 19)
            .map_err(storage)?;
    }
    if schema < 20 {
        tx.execute_batch(include_str!("projects.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 20)
            .map_err(storage)?;
    }
    if schema < 21 {
        audit::migrate(&tx)?;
        tx.pragma_update(None, "user_version", 21)
            .map_err(storage)?;
    }
    if schema < 22 {
        tx.execute_batch(include_str!("alerts.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 22)
            .map_err(storage)?;
    }
    if schema < 23 {
        tx.execute_batch(include_str!("expiry.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 23)
            .map_err(storage)?;
    }
    if schema < 24 {
        tx.execute_batch(include_str!("gates.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 24)
            .map_err(storage)?;
    }
    if schema < 25 {
        tx.execute_batch(include_str!("queue.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 25)
            .map_err(storage)?;
    }
    if schema < 26 {
        tx.execute_batch(include_str!("centers.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 26)
            .map_err(storage)?;
    }
    if schema < 27 {
        tx.execute_batch(include_str!("services.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 27)
            .map_err(storage)?;
    }
    if schema < 28 {
        tx.execute_batch(include_str!("directory.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 28)
            .map_err(storage)?;
    }
    if schema < 29 {
        tx.execute_batch(include_str!("requests.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 29)
            .map_err(storage)?;
    }
    if schema < 30 {
        tx.execute_batch(include_str!("issuance.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 30)
            .map_err(storage)?;
    }
    if schema < 31 {
        tx.execute_batch(include_str!("oidc.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 31)
            .map_err(storage)?;
    }
    if schema < 32 {
        tx.execute_batch(include_str!("paths.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 32)
            .map_err(storage)?;
    }
    if schema < 33 {
        tx.execute_batch(include_str!("permanent.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 33)
            .map_err(storage)?;
    }
    if schema < 34 {
        tx.execute_batch(include_str!("addresses.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 34)
            .map_err(storage)?;
    }
    if schema < 35 {
        tx.execute_batch(include_str!("github.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 35)
            .map_err(storage)?;
    }
    if schema < 36 {
        tx.execute_batch(include_str!("profiles.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 36)
            .map_err(storage)?;
    }
    if schema < 37 {
        tx.execute_batch(include_str!("delegation.sql"))
            .map_err(storage)?;
        tx.pragma_update(None, "user_version", 37)
            .map_err(storage)?;
    }
    if schema < 38 {
        tx.execute_batch(
            "CREATE TABLE instance_branding (
          id INTEGER PRIMARY KEY CHECK (id=1),
          document TEXT NOT NULL CHECK (json_valid(document)),
          updated_by TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        ) STRICT;",
        )
        .map_err(storage)?;
        tx.pragma_update(None, "user_version", 38)
            .map_err(storage)?;
    }
    tx.commit().map_err(storage)
}

struct Head {
    latest: u64,
    id: i64,
    number: u64,
}

impl Head {
    fn lookup(db: &Connection, name: &str) -> Result<Self> {
        db.query_row(
            "SELECT id, head, max(coalesce((SELECT max(version) FROM versions WHERE repo=r.id),0),
                    coalesce((SELECT through FROM issuance_limits WHERE kind='repository' AND name=r.name),0)) FROM repositories r WHERE name = ?1 AND NOT EXISTS (SELECT 1 FROM trash WHERE repo=r.id AND restored_at IS NULL)",
            [name],
            |r| {
                Ok(Self {
                    id: r.get(0)?,
                    number: r.get(1)?, latest:r.get(2)?,
                })
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)
    }

    fn resolve(&self, db: &Connection, version: Option<u64>) -> Result<u64> {
        // An offline recovery can reserve numbers for versions issued after
        // its backup. Never serve interval contents at those missing numbers.
        match version {
            Some(v) if v > self.latest => Err(Error::NotFound),
            Some(v)
                if v != 0
                    && v != self.number
                    && !db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM versions WHERE repo=?1 AND version=?2)",
                            rusqlite::params![self.id, v],
                            |r| r.get::<_, bool>(0),
                        )
                        .map_err(storage)? =>
            {
                Err(Error::NotFound)
            }
            Some(v) => Ok(v),
            None => Ok(self.number),
        }
    }
}
