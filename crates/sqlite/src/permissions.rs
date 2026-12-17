// SPDX-License-Identifier: AGPL-3.0-only
//! Repository grants and staging proofs are checked by the caller's active
//! transaction, so a scoped database never holds a stale role decision.

use pkgpod_model::{Access, Actor, Error, Governance, Result, Review};
use rusqlite::{Connection, params};

use crate::{Database, Head, access, plans, storage};

impl Head {
    pub(super) fn authorized(db: &Connection, actor: &Actor, name: &str) -> Result<(Head, Access)> {
        let head = Self::lookup(db, name)?;
        let rights = access::effective(db, actor, head.id)?;
        if !rights.read {
            return Err(Error::Forbidden);
        }
        Ok((head, rights))
    }
}

impl Governance for Database {
    fn stage(&self, repo: &str, sha256: &str, size: u64) -> Result<()> {
        self.write(|db| {
            let (head, scope) = crate::paths::scope(db, &self.actor, repo)?;
            if !scope.stage() {
                return Err(Error::Forbidden);
            }
            let owner = access::identify(db, &self.actor)?;
            receipt(db, head.id, &owner, sha256, size)
        })
    }

    fn review(&self, id: &str) -> Result<Review> {
        self.read(|db| plans::review(db, &self.actor, id))
    }

    fn approve(&self, id: &str) -> Result<Review> {
        self.write(|db| plans::approve(db, &self.actor, id))
    }
}

pub(super) fn receipt(
    db: &Connection,
    repo: i64,
    owner: &str,
    sha256: &str,
    size: u64,
) -> Result<()> {
    if owner.is_empty() {
        return Ok(());
    }
    // Reclaim a bounded batch of expired receipts, never their blobs.
    db.execute(
        "DELETE FROM staged_objects WHERE (repo, owner, sha256) IN (
            SELECT repo, owner, sha256 FROM staged_objects
            WHERE expires_at <= unixepoch() ORDER BY expires_at LIMIT 16
         )",
        [],
    )
    .map_err(storage)?;
    db.execute(
        "INSERT INTO staged_objects(repo, owner, sha256, size, expires_at)
         VALUES (?1, ?2, ?3, ?4, unixepoch() + 86400)
         ON CONFLICT(repo, owner, sha256) DO UPDATE
         SET size = excluded.size, expires_at = excluded.expires_at",
        params![repo, owner, sha256, size],
    )
    .map_err(storage)?;
    Ok(())
}

pub(super) fn check_uploads(db: &Connection, repo: i64, owner: &str) -> Result<()> {
    if owner.is_empty() {
        return Ok(());
    }
    let missing: bool = db
        .query_row(
            "SELECT EXISTS (
            SELECT 1 FROM pending p WHERE p.sha256 IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM staged_objects s
                WHERE s.repo = ?1 AND s.owner = ?2 AND s.sha256 = p.sha256
                  AND s.size = p.size AND s.expires_at > unixepoch()
            )
         )",
            params![repo, owner],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if missing {
        return Err(Error::Forbidden);
    }
    Ok(())
}
