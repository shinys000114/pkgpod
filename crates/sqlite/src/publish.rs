// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{Error, Publish, Result, Rollback, Version};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

use crate::{Database, Head, access, permissions, plans, query, storage};

pub(super) enum Operation<'a> {
    Publish(&'a Publish),
    Image(&'a Publish, &'a str, Option<(&'a str, &'a str)>),
    Restore(&'a pkgpod_model::Restore),
    Rollback(&'a Rollback),
}

pub(super) fn fingerprint(payload: serde_json::Result<Vec<u8>>) -> Result<[u8; 32]> {
    Ok(Sha256::digest(payload.map_err(storage)?).into())
}

impl Database {
    pub(super) fn apply(&self, name: &str, operation: Operation<'_>) -> Result<Version> {
        let (base, request_id, payload) = match operation {
            Operation::Publish(op) | Operation::Image(op, ..) => {
                (op.base, &op.request_id, serde_json::to_vec(op))
            }
            Operation::Restore(op) => (op.base, &op.request_id, serde_json::to_vec(op)),
            Operation::Rollback(op) => (op.base, &op.request_id, serde_json::to_vec(op)),
        };
        if request_id.is_empty() {
            return Err(Error::Invalid("empty request ID".into()));
        }
        let hash = fingerprint(payload)?;
        self.write(|db| {
            let (head, rights) = match operation {
                Operation::Publish(op) => {
                    let (head, scope) = crate::paths::scope(db, &self.actor, name)?;
                    if !scope.publish(op) {
                        return Err(Error::Forbidden);
                    }
                    (head, scope.full)
                }
                Operation::Image(op, image, mount) => {
                    crate::identity::images::publication(db, &self.actor, name, image, op, mount)?
                }
                _ => Head::authorized(db, &self.actor, name)?,
            };
            let permitted = match operation {
                Operation::Publish(_) | Operation::Image(..) => true,
                Operation::Restore(op) => {
                    rights.publish && rights.release && (!op.delete || rights.maintain)
                }
                Operation::Rollback(_) => rights.release,
            };
            if !permitted {
                return Err(Error::Forbidden);
            }
            let requester = access::identify(db, &self.actor)?;
            // Replays precede CAS: a successfully committed request can be
            // retried after another writer publishes or the process restarts.
            if let Some(job) = query::job(db, head.id, request_id)? {
                if job.fingerprint != hash[..] || job.requester != requester {
                    return Err(Error::Reused);
                }
                return Ok(job.result);
            }
            if rights.approval_required
                && matches!(operation, Operation::Rollback(_) | Operation::Restore(_))
            {
                return Err(Error::ApprovalRequired);
            }
            if plans::reserved(db, head.id, request_id)?.is_some() {
                return Err(Error::Reused);
            }
            if base != head.number {
                return Err(Error::Conflict(head.number));
            }
            match operation {
                Operation::Publish(op) | Operation::Image(op, ..) => {
                    if matches!(operation, Operation::Image(..)) {
                        crate::identity::images::receipts(db, head.id, &requester, op)?;
                    }
                    crate::delegation::publication(db, &self.actor, head.id, op)?;
                    let changed = stage(db, head.id, op, &requester)?;
                    record(db, head, request_id, &hash, None, changed, &requester)
                }
                Operation::Restore(op) => restore(db, head, op, &hash, &requester),
                Operation::Rollback(op) => rollback(db, head, op, &hash, &requester),
            }
        })
    }
}

fn restore(
    db: &Connection,
    head: Head,
    op: &pkgpod_model::Restore,
    hash: &[u8],
    requester: &str,
) -> Result<Version> {
    head.resolve(db, Some(op.target))?;
    // Match the literal path, including the separator on a directory.
    // A misspelled source must never become a deletion-only operation.
    let present: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entries WHERE repo=?1 AND version<=?2
        AND (until IS NULL OR until>?2) AND sha256 IS NOT NULL
        AND (?3='/' OR path=?3 OR (substr(?3,-1)='/' AND instr(path,?3)=1)))",
            params![head.id, op.target, op.path],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if !present {
        return Err(Error::NotFound);
    }
    let count = db
        .execute(
            concat!(
                "INSERT INTO pending(path, sha256, size)
             SELECT path, new_hash, new_size FROM (",
                include_str!("diff.sql"),
                ") WHERE (?4='/' OR path=?4 OR (substr(?4,-1)='/' AND instr(path,?4)=1))
             AND (?5 OR new_hash IS NOT NULL)"
            ),
            params![head.id, op.base, op.target, op.path, op.delete],
        )
        .map_err(storage)?;
    record(
        db,
        head,
        &op.request_id,
        hash,
        Some(op.target),
        count > 0,
        requester,
    )
}

pub(super) fn rollback(
    db: &Connection,
    head: Head,
    op: &Rollback,
    hash: &[u8],
    requester: &str,
) -> Result<Version> {
    let base = op.base;

    plans::check_target(db, &head, op.target)?;
    db.execute(
        concat!(
            "INSERT INTO pending(path, sha256, size)
             SELECT path, new_hash, new_size FROM (",
            include_str!("diff.sql"),
            ")"
        ),
        params![head.id, base, op.target],
    )
    .map_err(storage)?;
    // An explicit rollback records its provenance even if the
    // two distinct versions happen to have identical contents.
    let changed = base != op.target;

    record(
        db,
        head,
        &op.request_id,
        hash,
        Some(op.target),
        changed,
        requester,
    )
}

pub(super) fn stage(db: &Connection, repo: i64, op: &Publish, requester: &str) -> Result<bool> {
    if op.put.is_empty() && op.delete.is_empty() {
        return Err(Error::Invalid("empty publication".into()));
    }
    let mut insert = db
        .prepare_cached(
            "INSERT INTO pending(path, sha256, size) VALUES (?1, ?2, ?3)
         ON CONFLICT(path) DO NOTHING",
        )
        .map_err(storage)?;
    let puts = op
        .put
        .iter()
        .map(|e| (&e.path, Some(&e.sha256), Some(e.size)));
    let deletes = op.delete.iter().map(|path| (path, None, None));
    for (path, digest, size) in puts.chain(deletes) {
        if path.is_empty() || size.is_some_and(|n| n > i64::MAX as u64) {
            return Err(Error::Invalid("invalid path or size".into()));
        }
        if insert
            .execute(params![path, digest, size])
            .map_err(storage)?
            == 0
        {
            return Err(Error::Invalid("duplicate path in publication".into()));
        }
    }
    permissions::check_uploads(db, repo, requester)?;
    let missing: bool = db
        .query_row(
            "SELECT EXISTS (
           SELECT 1 FROM pending p
           LEFT JOIN working_entries e ON e.repo = ?1 AND e.path = p.path
           WHERE p.sha256 IS NULL AND e.sha256 IS NULL
        )",
            [repo],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if missing {
        return Err(Error::NotFound);
    }
    // Only changed paths get a new revision. A repeated upload never
    // shortens the interval of an unchanged file.
    let skipped = skip_unchanged(db, repo)?;
    Ok(skipped < op.put.len() + op.delete.len())
}

fn skip_unchanged(db: &Connection, repo: i64) -> Result<usize> {
    db.execute(
        "DELETE FROM pending AS p WHERE EXISTS (
           SELECT 1 FROM working_entries e WHERE e.repo = ?1 AND e.path = p.path AND e.sha256 = p.sha256 AND e.size = p.size
        )",
        [repo],
    )
    .map_err(storage)
}

/// A group publication is a full replacement, including an explicit version
/// for changes confined to membership, signing policy or provenance.
pub(super) fn group(
    db: &Connection,
    head: Head,
    group: &pkgpod_model::Group,
    requester: &str,
) -> Result<()> {
    let mut insert = db
        .prepare_cached("INSERT INTO pending(path,sha256,size) VALUES (?1,?2,?3)")
        .map_err(storage)?;
    for choice in &group.preview.choices {
        let selected = choice
            .selected
            .as_ref()
            .ok_or(Error::Conflict(head.number))?;
        insert
            .execute(params![
                choice.path,
                selected.file.sha256,
                selected.file.size
            ])
            .map_err(storage)?;
    }
    let hash = fingerprint(serde_json::to_vec(&group.preview.input))?;
    replace(db, head, "group", &hash, requester)
}

/// Complete a replacement tree already staged in this writer's private table.
pub(super) fn replace(
    db: &Connection,
    head: Head,
    action: &str,
    hash: &[u8],
    requester: &str,
) -> Result<()> {
    db.execute(
        "INSERT INTO pending(path) SELECT path FROM working_entries
         WHERE repo = ?1 AND sha256 IS NOT NULL
           AND path NOT IN (SELECT path FROM pending)",
        [head.id],
    )
    .map_err(storage)?;
    skip_unchanged(db, head.id)?;
    let key = format!("{action}-{}", head.latest + 1);
    record(db, head, &key, hash, None, true, requester)?;
    Ok(())
}

pub(super) fn record(
    db: &Connection,
    head: Head,
    request_id: &str,
    fingerprint: &[u8],
    target: Option<u64>,
    changed: bool,
    requester: &str,
) -> Result<Version> {
    crate::standards::check_publication(db, head.id)?;
    let version = if changed {
        head.latest + 1
    } else {
        head.number
    };
    let created_at = db
        .query_row(
            "INSERT INTO jobs(repo, request_id, fingerprint, version, created_at, rollback_from, requester)
             VALUES (?1, ?2, ?3, ?4, unixepoch(), ?5, nullif(?6, '')) RETURNING created_at",
            params![head.id, request_id, fingerprint, version, target, requester],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if changed {
        // Intervals span the global publication order. Carry over only
        // differing paths from this parent, leaving explicit edits intact.
        if head.number != head.latest {
            db.execute(
                concat!(
                    "INSERT OR IGNORE INTO pending(path,sha256,size)
                 SELECT path,new_hash,new_size FROM (",
                    include_str!("diff.sql"),
                    ")"
                ),
                params![head.id, head.latest, head.number],
            )
            .map_err(storage)?;
        }
        publish(db, head.id, version, request_id)?;
        db.execute(
            "INSERT INTO ancestry(repo,version,branch,parent)
            SELECT id,?2,default_branch,?3 FROM repositories WHERE id=?1",
            params![head.id, version, head.number],
        )
        .map_err(storage)?;
        db.execute(
            "UPDATE repo_refs SET version=?2 WHERE repo=?1 AND name=(
            SELECT default_branch FROM repositories WHERE id=?1)",
            params![head.id, version],
        )
        .map_err(storage)?;
    }
    crate::audit::append(db, head.id, request_id, head.number)?;
    Ok(Version {
        version,
        created_at,
        request_id: request_id.into(),
        rollback_from: target,
    })
}

fn publish(db: &Connection, repo: i64, version: u64, request_id: &str) -> Result<()> {
    db.execute(
        "INSERT INTO versions(repo, version, request_id) VALUES (?1, ?2, ?3)",
        params![repo, version, request_id],
    )
    .map_err(storage)?;
    db.execute(
        "UPDATE entries SET until = ?2 WHERE repo = ?1 AND until IS NULL
         AND path IN (SELECT path FROM pending)",
        params![repo, version],
    )
    .map_err(storage)?;
    db.execute(
        "INSERT INTO entries(repo, path, version, sha256, size)
         SELECT ?1, path, ?2, sha256, size FROM pending",
        params![repo, version],
    )
    .map_err(storage)?;
    db.execute("DELETE FROM pending", []).map_err(storage)?;
    db.execute(
        "UPDATE repositories SET head = ?2 WHERE id = ?1",
        params![repo, version],
    )
    .map_err(storage)?;
    db.execute(
        "INSERT INTO outbox(repo, version) VALUES (?1, ?2)",
        params![repo, version],
    )
    .map_err(storage)?;
    Ok(())
}
