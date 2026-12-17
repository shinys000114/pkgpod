// SPDX-License-Identifier: AGPL-3.0-only
//! Leave check documents out of summary reads. A scan is a submission
//! against a bundle that pins this repository, including superseded checks.
use crate::{Database, Head, access, query::rows};
use pkgpod_model::{JobKind, JobPage, JobSummary, Result};
use rusqlite::{Row, params};

fn summary(row: &Row<'_>) -> rusqlite::Result<JobSummary> {
    Ok(JobSummary {
        sequence: row.get(0)?,
        version: row.get(1)?,
        created_at: row.get(2)?,
        request_id: row.get(3)?,
        state: row.get(4)?,
        channel: row.get(5)?,
        bundle: row.get(6)?,
        tool: row.get(7)?,
    })
}

impl Database {
    pub(super) fn job_page(
        &self,
        name: &str,
        kind: JobKind,
        before: Option<u64>,
        limit: u32,
    ) -> Result<JobPage> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let repo = Head::lookup(db, name)?.id;
            let ceiling = before.map_or(i64::MAX as u64, |v| v.saturating_sub(1).min(i64::MAX as u64));
            let jobs = match kind {
                JobKind::Publish | JobKind::Rollback => rows(
                    db,
                    "SELECT v.version,v.version,j.created_at,j.request_id,'committed',NULL,NULL,NULL
                     FROM versions v JOIN jobs j USING(repo,request_id)
                     WHERE v.repo=?1 AND v.version<=?2 AND (j.rollback_from IS NOT NULL)=?4
                     ORDER BY v.version DESC LIMIT ?3",
                    params![repo, ceiling, limit, matches!(kind, JobKind::Rollback)],
                    summary,
                ),
                JobKind::Sync => rows(
                    db,
                    "SELECT id,version,queued_at,request_id,state,NULL,NULL,NULL
                     FROM sync_jobs WHERE repo=?1 AND id<=?2 ORDER BY id DESC LIMIT ?3",
                    params![repo, ceiling, limit],
                    summary,
                ),
                JobKind::Scan => rows(
                    db,
                    "SELECT g.seq,p.version,g.created_at,g.request_id,'submitted',g.channel,g.bundle,g.tool
                     FROM gate_results g JOIN bundle_pins p ON p.bundle=g.bundle
                     WHERE p.repo=?1 AND g.seq<=?2 ORDER BY g.seq DESC LIMIT ?3",
                    params![repo, ceiling, limit],
                    summary,
                ),
            }?;
            Ok(JobPage {
                kind: kind.name().to_owned(),
                kinds: JobKind::names().map(str::to_owned).into(),
                jobs,
            })
        })
    }
}
