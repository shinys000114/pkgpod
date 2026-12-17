// SPDX-License-Identifier: AGPL-3.0-only
//! Offline collection uses an exclusive data-directory lock. Inspect a
//! private copy, including any WAL, so a preview cannot recover or modify
//! the operator's database or create sidecar files alongside it.
use rusqlite::{Connection, OpenFlags};
use std::{
    fs::{self, File},
    io,
    path::Path,
};

pub struct Inventory {
    db: Connection,
    _work: tempfile::TempDir,
    _guard: File,
}

pub(super) fn shared(root: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join("catalog.lock"))?;
    file.try_lock_shared().map_err(io::Error::other)?;
    Ok(file)
}

impl Inventory {
    pub fn offline(root: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let guard = File::options()
            .read(true)
            .write(true)
            .open(root.join("catalog.lock"))?;
        guard
            .try_lock()
            .map_err(|_| "Stop the server and worker before planning or applying cleanup")?;
        let work = tempfile::tempdir()?;
        for name in [
            "catalog.sqlite",
            "catalog.sqlite-wal",
            "catalog.sqlite-journal",
        ] {
            let src = root.join(name);
            if name != "catalog.sqlite" && !src.try_exists()? {
                continue;
            }
            if !src.symlink_metadata()?.is_file() {
                return Err("Expected a regular SQLite file".into());
            }
            fs::copy(src, work.path().join(name))?;
        }
        let db = Connection::open_with_flags(
            work.path().join("catalog.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        super::configure(&db)?;
        let app: i32 = db.pragma_query_one(None, "application_id")?;
        let schema: i32 = db.pragma_query_one(None, "user_version")?;
        if app != super::APPLICATION || schema != super::SCHEMA {
            return Err("Cleanup requires an initialized catalog with the current schema".into());
        }
        let status: String = db.pragma_query_one(None, "integrity_check")?;
        if status != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
            return Err("Catalog integrity check failed".into());
        }
        // Every historical entry and retained release protects its objects.
        // Keep even expired staging receipts until the catalog reaps them.
        db.execute_batch(
            "CREATE TEMP TABLE live(hash TEXT PRIMARY KEY) WITHOUT ROWID;
             INSERT OR IGNORE INTO live SELECT sha256 FROM entries WHERE sha256 IS NOT NULL;
             INSERT OR IGNORE INTO live SELECT sha256 FROM release_files;
             INSERT OR IGNORE INTO live SELECT sha256 FROM registry_cache;
             INSERT OR IGNORE INTO live SELECT sha256 FROM staged_objects;
             INSERT OR IGNORE INTO live SELECT sha256 FROM live_submissions;",
        )?;
        Ok(Self {
            db,
            _work: work,
            _guard: guard,
        })
    }
    pub fn contains(&self, sha256: &str) -> io::Result<bool> {
        self.db
            .prepare_cached("SELECT 1 FROM temp.live WHERE hash=?1")
            .and_then(|mut query| query.exists([sha256]))
            .map_err(io::Error::other)
    }
}
