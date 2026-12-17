// SPDX-License-Identifier: AGPL-3.0-only
//! SQLite adapter for the Files repository contract.
//!
//! A writer and a small fixed set of independent readers use WAL. Every
//! operation resolves a repository and its head in the same transaction
//! that interprets the selected version. Version 0 is the empty initial tree.

mod access;
pub mod backup;
pub mod diagnostics;
mod distribution;
mod fold;
mod groups;
mod identity;
pub mod inventory;
mod merge;
mod permissions;
mod plans;
mod publish;
mod query;
mod releases;
mod retention;
mod sources;
mod standards;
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
const SCHEMA: i32 = 12;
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
    readers: Vec<Mutex<Connection>>,
    next: AtomicUsize,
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
                readers,
                next: AtomicUsize::new(0),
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
        let index = self.pool.next.fetch_add(1, Ordering::Relaxed) % READERS;
        let mut db = self.pool.readers[index].lock().map_err(storage)?;
        let tx = db.transaction().map_err(storage)?;
        read(&tx)
    }

    fn write<T>(&self, write: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if self.worker {
            return Err(Error::Forbidden);
        }
        self.transaction(write)
    }

    fn transaction<T>(&self, write: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut db = self.pool.writer.lock().map_err(storage)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let result = write(&tx)?;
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
    tx.commit().map_err(storage)
}

struct Head {
    id: i64,
    number: u64,
}

impl Head {
    fn lookup(db: &Connection, name: &str) -> Result<Self> {
        db.query_row(
            "SELECT id, head FROM repositories WHERE name = ?1",
            [name],
            |r| {
                Ok(Self {
                    id: r.get(0)?,
                    number: r.get(1)?,
                })
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)
    }

    fn resolve(&self, version: Option<u64>) -> Result<u64> {
        // Numbers are contiguous and no published version can currently expire.
        match version {
            Some(v) if v > self.number => Err(Error::NotFound),
            Some(v) => Ok(v),
            None => Ok(self.number),
        }
    }
}
