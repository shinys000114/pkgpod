// SPDX-License-Identifier: AGPL-3.0-only
//! Only report policy candidates. A candidate is never authority to reclaim a blob.
use crate::{expiry::branch_head, storage};
use pkgpod_model::{Error, Result, RetentionDecision, RetentionRule, valid_path};
use rusqlite::{Connection, params};

pub(super) fn rules(db: &Connection, id: i64) -> Result<Vec<RetentionRule>> {
    db.prepare_cached("SELECT branch,path,keep_last,keep_days,revision FROM history_rules WHERE repo=?1 ORDER BY branch,path").map_err(storage)?
        .query_map([id],|r|Ok(RetentionRule{branch:r.get(0)?,path:r.get(1)?,keep_last:r.get(2)?,keep_days:r.get(3)?,revision:r.get(4)?})).map_err(storage)?
        .collect::<rusqlite::Result<_>>().map_err(storage)
}

fn validate(db: &Connection, id: i64, rule: &RetentionRule) -> Result<u64> {
    if (!rule.path.is_empty() && !valid_path(&rule.path))
        || rule.keep_days > 36500
        || rule.keep_last > 1_000_000
    {
        return Err(Error::Invalid(
            "expected a file path, up to 36500 days and up to one million revisions".into(),
        ));
    }
    branch_head(db, id, &rule.branch)
}

pub(super) fn set(db: &Connection, id: i64, rule: &RetentionRule) -> Result<RetentionRule> {
    validate(db, id, rule)?;
    let current:u64=db.query_row("SELECT coalesce((SELECT revision FROM history_rules WHERE repo=?1 AND branch=?2 AND path=?3),0)",
        params![id,rule.branch,rule.path],|r|r.get(0)).map_err(storage)?;
    if current != rule.revision {
        return Err(Error::Conflict(current));
    }
    let revision = current + 1;
    db.execute("INSERT INTO history_rules(repo,branch,path,keep_last,keep_days,revision) VALUES(?1,?2,?3,?4,?5,?6)
        ON CONFLICT(repo,branch,path) DO UPDATE SET keep_last=excluded.keep_last,keep_days=excluded.keep_days,revision=excluded.revision",
        params![id,rule.branch,rule.path,rule.keep_last,rule.keep_days,revision]).map_err(storage)?;
    Ok(RetentionRule {
        revision,
        ..rule.clone()
    })
}

fn window(rule: &RetentionRule, position: u64, at: i64, now: i64) -> Option<&'static str> {
    if rule.keep_last == 0 && rule.keep_days == 0 {
        Some("keep_all")
    } else if position <= rule.keep_last {
        Some("recent_count")
    } else if rule.keep_days > 0 && at >= now - (rule.keep_days as i64) * 86400 {
        Some("recent_days")
    } else {
        None
    }
}

pub(super) fn preview(
    db: &Connection,
    id: i64,
    rule: &RetentionRule,
) -> Result<Vec<RetentionDecision>> {
    let version = validate(db, id, rule)?;
    let snapshot = rules(db, id)?
        .into_iter()
        .find(|p| p.branch == rule.branch && p.path.is_empty());
    let now: i64 = db
        .query_row("SELECT unixepoch()", [], |r| r.get(0))
        .map_err(storage)?;
    let mut stmt = db
        .prepare_cached(include_str!("history_preview.sql"))
        .map_err(storage)?;
    let mut rows = stmt
        .query(params![id, version, rule.path])
        .map_err(storage)?;
    let mut decisions = Vec::new();
    let mut position = 0;
    let mut required = false;
    let mut protection = None;
    while let Some(row) = rows.next().map_err(storage)? {
        position += 1;
        let version = row.get(0).map_err(storage)?;
        let created_at = row.get(1).map_err(storage)?;
        let pin: Option<String> = row.get(2).map_err(storage)?;
        // Descend to the edit that supplied the path to each retained tree.
        // A branch switch can split a physical interval without editing the file.
        if protection.is_none() {
            protection = pin;
        }
        if !rule.path.is_empty() {
            required |= snapshot
                .as_ref()
                .is_none_or(|r| window(r, position, created_at, now).is_some());
            if !row.get::<_, bool>(3).map_err(storage)? {
                continue;
            }
        }
        let reason = protection.take().or_else(|| {
            window(rule, decisions.len() as u64 + 1, created_at, now).map(str::to_owned)
        });
        let keep = reason.is_some();
        let body_required = (keep || required) && row.get::<_, bool>(4).map_err(storage)?;
        decisions.push(RetentionDecision {
            version,
            created_at,
            keep,
            reason: reason.unwrap_or_else(|| "outside_policy".into()),
            body_required,
        });
        required = false;
    }
    Ok(decisions)
}
