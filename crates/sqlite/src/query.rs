// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{
    Change, Entry, Error, Plan, PlanInput, Preview, Publish, Repo, Repository, Result, Revision,
    Rollback, Snapshot, Version,
};
use rusqlite::{Connection, OptionalExtension, Params, Row, params};

use crate::{Database, Head, access, plans, storage};

fn rows<T>(
    db: &Connection,
    sql: &str,
    params: impl Params,
    map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    db.prepare_cached(sql)
        .map_err(storage)?
        .query_map(params, map)
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)
}

fn entry(row: &Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        path: row.get(0)?,
        sha256: row.get(1)?,
        size: row.get(2)?,
    })
}

fn maybe_entry(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<Entry>> {
    Ok(match row.get(column)? {
        Some(sha256) => Some(Entry {
            path: row.get(0)?,
            sha256,
            size: row.get(column + 1)?,
        }),
        None => None,
    })
}

fn version(row: &Row<'_>) -> rusqlite::Result<Version> {
    Ok(Version {
        version: row.get(0)?,
        created_at: row.get(1)?,
        request_id: row.get(2)?,
        rollback_from: row.get(3)?,
    })
}

pub(super) struct Job {
    pub result: Version,
    pub fingerprint: Vec<u8>,
    pub requester: String,
}

pub(super) fn job(db: &Connection, repo: i64, request_id: &str) -> Result<Option<Job>> {
    db.query_row(
        "SELECT version, created_at, request_id, rollback_from, fingerprint, coalesce(requester, '')
         FROM jobs WHERE repo = ?1 AND request_id = ?2",
        params![repo, request_id],
        |row| Ok(Job {
            result: version(row)?,
            fingerprint: row.get(4)?,
            requester: row.get(5)?,
        }),
    )
    .optional()
    .map_err(storage)
}

impl Head {
    fn ceiling(&self, before: Option<u64>) -> u64 {
        before.map_or(self.number, |n| self.number.min(n.saturating_sub(1)))
    }
}

impl Repository for Database {
    fn create(&self, name: &str) -> Result<Repo> {
        if name.is_empty() {
            return Err(Error::Invalid("empty repository name".into()));
        }
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            if db
                .execute(
                    "INSERT INTO repositories(name) VALUES (?1) ON CONFLICT(name) DO NOTHING",
                    [name],
                )
                .map_err(storage)?
                == 0
            {
                return Err(Error::Exists);
            }
            Ok(Repo {
                name: name.into(),
                head: 0,
                group: false,
            })
        })
    }

    fn repos(&self) -> Result<Vec<Repo>> {
        self.read(|db| access::visible(db, &self.actor))
    }

    fn publish(&self, name: &str, op: &Publish) -> Result<Version> {
        self.apply(name, crate::publish::Operation::Publish(op))
    }

    fn rollback(&self, name: &str, op: &Rollback) -> Result<Version> {
        self.apply(name, crate::publish::Operation::Rollback(op))
    }

    fn snapshot(&self, name: &str, version: Option<u64>) -> Result<Snapshot> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            let version = head.resolve(version)?;
            let files = if version == head.number {
                rows(
                    db,
                    "SELECT path, sha256, size FROM entries
                     WHERE repo = ?1 AND until IS NULL AND sha256 IS NOT NULL ORDER BY path",
                    [head.id],
                    entry,
                )?
            } else {
                rows(
                    db,
                    "SELECT path, sha256, size FROM entries
                     WHERE repo = ?1 AND version <= ?2 AND (until IS NULL OR until > ?2)
                       AND sha256 IS NOT NULL ORDER BY path",
                    params![head.id, version],
                    entry,
                )?
            };
            Ok(Snapshot { version, files })
        })
    }

    fn file(&self, name: &str, version: Option<u64>, path: &str) -> Result<Entry> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            let version = head.resolve(version)?;
            db.query_row(
                "SELECT path, sha256, size FROM entries
                 WHERE repo = ?1 AND path = ?2 AND version <= ?3
                 ORDER BY version DESC LIMIT 1",
                params![head.id, path, version],
                |r| maybe_entry(r, 1),
            )
            .optional()
            .map_err(storage)?
            .flatten()
            .ok_or(Error::NotFound)
        })
    }

    fn versions(&self, name: &str, before: Option<u64>, limit: u32) -> Result<Vec<Version>> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            rows(
                db,
                "SELECT v.version, j.created_at, j.request_id, j.rollback_from
                 FROM versions v JOIN jobs j USING(repo, request_id)
                 WHERE v.repo = ?1 AND v.version <= ?2 ORDER BY v.version DESC LIMIT ?3",
                params![head.id, head.ceiling(before), limit],
                version,
            )
        })
    }

    fn history(
        &self,
        name: &str,
        path: &str,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<Revision>> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            rows(
                db,
                "SELECT path, sha256, size, version FROM entries
                 WHERE repo = ?1 AND path = ?2 AND version <= ?3 ORDER BY version DESC LIMIT ?4",
                params![head.id, path, head.ceiling(before), limit],
                |r| {
                    Ok(Revision {
                        version: r.get(3)?,
                        entry: maybe_entry(r, 1)?,
                    })
                },
            )
        })
    }

    fn diff(&self, name: &str, from: u64, to: u64) -> Result<Vec<Change>> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            head.resolve(Some(from))?;
            head.resolve(Some(to))?;
            changes(db, head.id, from, to)
        })
    }

    fn job(&self, name: &str, request_id: &str) -> Result<Version> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            job(db, head.id, request_id)?
                .map(|job| job.result)
                .ok_or(Error::NotFound)
        })
    }

    fn preview(&self, input: &PlanInput) -> Result<Preview> {
        self.read(|db| plans::preview(db, &self.actor, input))
    }

    fn save_plan(&self, input: &PlanInput) -> Result<Plan> {
        let id = self.write(|db| plans::reserve(db, &self.actor, input))?;
        // Reconstruct the immutable comparison outside the writer lock.
        self.plan(&id)
    }

    fn plan(&self, id: &str) -> Result<Plan> {
        self.read(|db| plans::get(db, &self.actor, id))
    }

    fn apply_plan(&self, id: &str) -> Result<Version> {
        self.write(|db| plans::apply(db, &self.actor, id))
    }
}

pub(super) fn changes(db: &Connection, repo: i64, from: u64, to: u64) -> Result<Vec<Change>> {
    rows(
        db,
        concat!(include_str!("diff.sql"), " ORDER BY 1"),
        params![repo, from, to],
        |r| {
            Ok(Change {
                path: r.get(0)?,
                before: maybe_entry(r, 1)?,
                after: maybe_entry(r, 3)?,
            })
        },
    )
}
