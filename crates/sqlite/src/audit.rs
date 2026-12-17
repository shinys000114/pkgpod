// SPDX-License-Identifier: AGPL-3.0-only
//! Immutable publication receipts, read in sequence order. The chain is
//! a consistency check. A separately retained export can pin a known head.
use crate::{Database, access, storage};
use pkgpod_model::{
    Audit, AuditEntry, AuditPage, AuditPoint, AuditPreview, AuditReport, Error, Result,
};
use rusqlite::{Connection, params};

fn state(db: &Connection) -> Result<AuditReport> {
    db.query_row(
        "SELECT anchor,anchor_hash, head,head_hash, keep_days FROM audit_state WHERE singleton=1",
        [],
        |r| {
            Ok(AuditReport {
                anchor: AuditPoint {
                    seq: r.get(0)?,
                    digest: r.get(1)?,
                },
                head: AuditPoint {
                    seq: r.get(2)?,
                    digest: r.get(3)?,
                },
                keep_days: r.get(4)?,
            })
        },
    )
    .map_err(storage)
}

// Page even during migration and full verification to bound memory. The
// job, plan and repository identity are fixed for the life of each job.
fn entries(db: &Connection, after: u64, through: u64, limit: u64) -> Result<Vec<AuditEntry>> {
    let mut stmt = db
        .prepare_cached(
            "SELECT a.seq,j.created_at,r.name,a.request_id,j.requester,p.plan_id,
                a.approvers,a.previous,j.version,j.rollback_from,a.event_id,a.digest
         FROM audit a JOIN jobs j USING(repo,request_id)
         JOIN repositories r ON r.id=a.repo
         LEFT JOIN rollback_plans p ON p.repo=a.repo AND p.request_id=a.request_id
         WHERE a.seq>?1 AND a.seq<=?2 ORDER BY a.seq LIMIT ?3",
        )
        .map_err(storage)?;
    let mut rows = stmt
        .query(params![after, through, limit])
        .map_err(storage)?;
    let mut data = Vec::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let decode = || -> rusqlite::Result<AuditEntry> {
            let raw: String = row.get(6)?;
            Ok(AuditEntry {
                seq: row.get(0)?,
                created_at: row.get(1)?,
                repo: row.get(2)?,
                request_id: row.get(3)?,
                requester: row.get(4)?,
                plan_id: row.get(5)?,
                approvers: serde_json::from_str(&raw).map_err(|_| rusqlite::Error::InvalidQuery)?,
                previous: row.get(7)?,
                version: row.get(8)?,
                rollback_from: row.get(9)?,
                event_id: row.get(10)?,
                digest: row.get(11)?,
            })
        };
        data.push(decode().map_err(storage)?);
    }
    Ok(data)
}

fn seal(db: &Connection, head: &mut AuditPoint, mut row: AuditEntry, legacy: bool) -> Result<()> {
    if row.seq != head.seq + 1 {
        return Err(Error::Policy(
            "Nonconsecutive publication audit records".into(),
        ));
    }
    if let Some(plan) = &row.plan_id {
        // Historic rows can only report the approvals on file. For new
        // publications freeze eligible approvers before membership changes.
        let repo: i64 = db
            .query_row("SELECT repo FROM audit WHERE seq=?1", [row.seq], |r| {
                r.get(0)
            })
            .map_err(storage)?;
        let revision = access::revision(db, repo)?;
        let mut stmt = db
            .prepare_cached(
                "SELECT DISTINCT approver FROM approvals WHERE plan_id=?1
            AND (?2 OR policy_revision=?3) ORDER BY approver",
            )
            .map_err(storage)?;
        for approver in stmt
            .query_map(params![plan, legacy, revision], |r| r.get::<_, String>(0))
            .map_err(storage)?
        {
            let name = approver.map_err(storage)?;
            if legacy || access::for_user(db, &name, repo)?.approve {
                row.approvers.push(name);
            }
        }
    }
    if row.version != row.previous {
        row.event_id = db
            .query_row(
                "SELECT max(seq) FROM outbox WHERE repo=(SELECT repo FROM audit WHERE seq=?1)
            AND version=?2",
                params![row.seq, row.version],
                |r| r.get(0),
            )
            .map_err(storage)?;
    }
    head.digest = row.checksum(&head.digest);
    head.seq = row.seq;
    db.execute(
        "UPDATE audit SET digest=?1,approvers=?2,event_id=?3 WHERE seq=?4",
        params![
            head.digest,
            serde_json::to_string(&row.approvers).map_err(storage)?,
            row.event_id,
            row.seq
        ],
    )
    .map_err(storage)?;
    Ok(())
}

fn save_head(db: &Connection, head: &AuditPoint) -> Result<()> {
    db.execute(
        "UPDATE audit_state SET head=?1,head_hash=?2 WHERE singleton=1",
        params![head.seq, head.digest],
    )
    .map_err(storage)?;
    Ok(())
}

pub(super) fn migrate(db: &Connection) -> Result<()> {
    db.execute_batch(include_str!("audit.sql"))
        .map_err(storage)?;
    let mut head = state(db)?.head;
    let last: u64 = db
        .query_row("SELECT coalesce(max(seq),0) FROM audit", [], |r| r.get(0))
        .map_err(storage)?;
    while head.seq < last {
        let page = entries(db, head.seq, last, 256)?;
        if page.is_empty() {
            return Err(Error::Policy("Incomplete audit history".into()));
        }
        for entry in page {
            seal(db, &mut head, entry, true)?;
        }
    }
    save_head(db, &head)
}

pub(super) fn append(db: &Connection, repo: i64, request: &str, previous: u64) -> Result<()> {
    let mut head = state(db)?.head;
    db.execute(
        "INSERT INTO audit(seq,repo,request_id,previous) VALUES(?1,?2,?3,?4)",
        params![head.seq + 1, repo, request, previous],
    )
    .map_err(storage)?;
    let row = entries(db, head.seq, head.seq + 1, 1)?
        .pop()
        .ok_or_else(|| storage("Missing audit job"))?;
    seal(db, &mut head, row, false)?;
    save_head(db, &head)
}

pub(super) fn verify(db: &Connection) -> Result<AuditReport> {
    let report = state(db)?;
    let mut current = report.anchor.clone();
    let count: u64 = db
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
        .map_err(storage)?;
    while current.seq < report.head.seq {
        let page = entries(db, current.seq, report.head.seq, 256)?;
        if page.is_empty() {
            break;
        }
        for row in page {
            current.advance(&row)?;
        }
    }
    if current != report.head
        || report.anchor.seq.checked_add(count) != Some(report.head.seq)
        || (report.anchor.seq == 0 && report.anchor.digest != "0".repeat(64))
    {
        return Err(Error::Policy(format!(
            "Audit chain incomplete after record {}",
            current.seq
        )));
    }
    Ok(report)
}

fn preview(db: &Connection, days: u64, now: i64) -> Result<AuditPreview> {
    if days > 36500 {
        return Err(Error::Invalid("Expected 0 to 36500 retention days".into()));
    }
    let report = verify(db)?;
    let mut through = report.anchor.clone();
    if days > 0 {
        let cutoff = now.saturating_sub(days as i64 * 86400);
        // Clocks can move backwards. Never drop an ineligible row between
        // two old ones. Stop at the first retained record.
        let mut stmt = db
            .prepare_cached(
                "SELECT a.seq,a.digest,j.created_at FROM audit a
                JOIN jobs j USING(repo,request_id) ORDER BY a.seq",
            )
            .map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            if row.get::<_, i64>(2).map_err(storage)? >= cutoff {
                break;
            }
            through = AuditPoint {
                seq: row.get(0).map_err(storage)?,
                digest: row.get(1).map_err(storage)?,
            };
        }
    }
    Ok(AuditPreview {
        keep_days: days,
        previous_days: report.keep_days,
        anchor: report.anchor,
        through,
    })
}

fn apply(db: &Connection, input: &AuditPreview, now: i64) -> Result<AuditReport> {
    let actual = preview(db, input.keep_days, now)?;
    if actual != *input {
        return Err(Error::Policy(
            "Audit retention changed. Preview again.".into(),
        ));
    }
    db.execute("DELETE FROM audit WHERE seq<=?1", [input.through.seq])
        .map_err(storage)?;
    db.execute(
        "UPDATE audit_state SET anchor=?1,anchor_hash=?2,keep_days=?3 WHERE singleton=1",
        params![input.through.seq, input.through.digest, input.keep_days],
    )
    .map_err(storage)?;
    state(db)
}
fn time(db: &Connection) -> Result<i64> {
    db.query_row("SELECT unixepoch()", [], |r| r.get(0))
        .map_err(storage)
}

impl Audit for Database {
    fn audit_report(&self) -> Result<AuditReport> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            verify(db)
        })
    }
    fn audit_page(
        &self,
        after: Option<u64>,
        through: Option<u64>,
        limit: u64,
    ) -> Result<AuditPage> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            if !(1..=256).contains(&limit) {
                return Err(Error::Invalid("Expected 1 to 256 records".into()));
            }
            let report = state(db)?;
            let first = after.unwrap_or(report.anchor.seq);
            let last = through.unwrap_or(report.head.seq);
            if first < report.anchor.seq || last > report.head.seq || first > last {
                return Err(Error::Policy(
                    "Audit page outside the retained range".into(),
                ));
            }
            Ok(AuditPage {
                report,
                entries: entries(db, first, last, limit)?,
            })
        })
    }
    fn audit_preview(&self, days: u64) -> Result<AuditPreview> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            preview(db, days, time(db)?)
        })
    }
    fn audit_apply(&self, input: &AuditPreview) -> Result<AuditReport> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            apply(db, input, time(db)?)
        })
    }
}

impl Database {
    /// Called by the server's internal timer, never with request parameters.
    pub fn check_publication_history(&self) -> Result<()> {
        if !matches!(self.actor, pkgpod_model::Actor::Development) {
            return Err(Error::Forbidden);
        }
        let cut = self.read(|db| preview(db, state(db)?.keep_days, time(db)?))?;
        if cut.anchor != cut.through {
            self.write(|db| apply(db, &cut, time(db)?))?;
        }
        Ok(())
    }
}
