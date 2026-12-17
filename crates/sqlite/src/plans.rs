// SPDX-License-Identifier: AGPL-3.0-only
//! A plan freezes both repository version numbers at review time.
//! Reads rebuild the same diff. Applying it uses the normal publication path
//! inside one immediate transaction, including job, audit and event writes.

use pkgpod_model::{
    Access, Actor, Error, Plan, PlanInput, Preview, Result, Review, Rollback, Version,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{Head, access, publish, query, storage};

fn check(db: &Connection, head: &Head, input: &PlanInput) -> Result<()> {
    if input.request_id.is_empty() {
        return Err(Error::Invalid("empty request ID".into()));
    }
    if head.number != input.base {
        return Err(Error::Conflict(head.number));
    }
    check_target(db, head, input.target)
}

pub(super) fn check_target(db: &Connection, head: &Head, target: u64) -> Result<()> {
    head.resolve(db, Some(target))?;
    if target > head.number {
        return Err(Error::Invalid(
            "Cannot roll forward to a newer branch version. Use branch merge or promote".into(),
        ));
    }
    Ok(())
}

fn compare(db: &Connection, repo: i64, input: &PlanInput) -> Result<Preview> {
    Ok(Preview {
        repo: input.repo.clone(),
        base: input.base,
        target: input.target,
        request_id: input.request_id.clone(),
        changes: query::changes(db, repo, input.base, input.target)?,
    })
}

pub(super) fn preview(db: &Connection, actor: &Actor, input: &PlanInput) -> Result<Preview> {
    let (head, rights) = Head::authorized(db, actor, &input.repo)?;
    if !rights.release {
        return Err(Error::Forbidden);
    }
    check(db, &head, input)?;
    compare(db, head.id, input)
}

pub(super) struct Reservation {
    id: String,
    base: u64,
    target: u64,
    requester: String,
}

pub(super) fn reserved(db: &Connection, repo: i64, request: &str) -> Result<Option<Reservation>> {
    db.query_row(
        "SELECT plan_id, base, target, coalesce(requester, '')
         FROM rollback_plans WHERE repo = ?1 AND request_id = ?2",
        params![repo, request],
        |r| {
            Ok(Reservation {
                id: r.get(0)?,
                base: r.get(1)?,
                target: r.get(2)?,
                requester: r.get(3)?,
            })
        },
    )
    .optional()
    .map_err(storage)
}

pub(super) fn reserve(db: &Connection, actor: &Actor, input: &PlanInput) -> Result<String> {
    crate::delegation::require_operation(db, actor, pkgpod_model::PLAN)?;
    let (head, rights) = Head::authorized(db, actor, &input.repo)?;
    if !rights.release {
        return Err(Error::Forbidden);
    }
    let requester = access::identify(db, actor)?;
    // A repeated request neither refreshes the expiry nor changes the base.
    if let Some(prior) = reserved(db, head.id, &input.request_id)? {
        if (prior.base, prior.target) != (input.base, input.target) || prior.requester != requester
        {
            return Err(Error::Reused);
        }
        return Ok(prior.id);
    }
    if query::job(db, head.id, &input.request_id)?.is_some() {
        return Err(Error::Reused);
    }
    check(db, &head, input)?;
    db.query_row(
        "INSERT INTO rollback_plans(plan_id, repo, request_id, base, target, expires_at, requester)
         VALUES (lower(hex(randomblob(16))), ?1, ?2, ?3, ?4, unixepoch() + 3600, nullif(?5, ''))
         RETURNING plan_id",
        params![
            head.id,
            input.request_id,
            input.base,
            input.target,
            requester
        ],
        |row| row.get(0),
    )
    .map_err(storage)
}

struct Saved {
    requester: String,
    head: Head,
    input: PlanInput,
    expires_at: i64,
    expired: bool,
    result: Option<Version>,
}

fn load(db: &Connection, actor: &Actor, id: &str) -> Result<(Saved, Access)> {
    let saved = db
        .query_row(
            "SELECT p.repo, r.head, r.name, p.request_id, p.base, p.target,
                p.expires_at, p.expires_at <= unixepoch(),
                j.version, j.created_at, j.rollback_from, coalesce(p.requester, ''), max(coalesce((SELECT max(version) FROM versions WHERE repo=r.id),0),
                    coalesce((SELECT through FROM issuance_limits WHERE kind='repository' AND name=r.name),0))
             FROM rollback_plans p JOIN repositories r ON p.repo = r.id
             LEFT JOIN jobs j ON j.repo = p.repo AND j.request_id = p.request_id
             WHERE p.plan_id = ?1",
            [id],
            |r| {
                Ok(Saved {
                    requester: r.get(11)?,
                    head: Head { latest:r.get(12)?,
                        id: r.get(0)?,
                        number: r.get(1)?,
                    },
                    input: PlanInput {
                        repo: r.get(2)?,
                        request_id: r.get(3)?,
                        base: r.get(4)?,
                        target: r.get(5)?,
                    },
                    expires_at: r.get(6)?,
                    expired: r.get(7)?,
                    result: match r.get(8)? {
                        Some(version) => Some(Version {
                            version,
                            request_id: r.get(3)?,
                            created_at: r.get(9)?,
                            rollback_from: r.get(10)?,
                        }),
                        None => None,
                    },
                })
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let rights = access::effective(db, actor, saved.head.id)?;
    if !rights.release && !rights.approve {
        return Err(Error::Forbidden);
    }
    Ok((saved, rights))
}

pub(super) fn get(db: &Connection, actor: &Actor, id: &str) -> Result<Plan> {
    let (saved, _) = load(db, actor, id)?;
    Ok(Plan {
        plan_id: id.into(),
        expires_at: saved.expires_at,
        preview: compare(db, saved.head.id, &saved.input)?,
        result: saved.result,
    })
}

pub(super) fn apply(db: &Connection, actor: &Actor, id: &str) -> Result<Version> {
    crate::delegation::require_operation(db, actor, pkgpod_model::APPLY)?;
    let (saved, rights) = load(db, actor, id)?;
    if !rights.release || access::identify(db, actor)? != saved.requester {
        return Err(Error::Forbidden);
    }
    // Completed jobs remain observable even after the review window closes.
    if let Some(result) = saved.result {
        return Ok(result);
    }
    if saved.expired {
        return Err(Error::Expired);
    }
    check(db, &saved.head, &saved.input)?;
    if rights.approval_required && !decisions(db, id, &saved, &rights)?.approved {
        return Err(Error::ApprovalRequired);
    }
    let op = Rollback {
        request_id: saved.input.request_id,
        base: saved.input.base,
        target: saved.input.target,
    };
    let hash = publish::fingerprint(serde_json::to_vec(&op))?;
    publish::rollback(db, saved.head, &op, &hash, &saved.requester)
}

// Re-evaluate stored decisions, including current team membership and account
// status. A policy edit invalidates decisions made against the old revision.
fn decisions(db: &Connection, id: &str, saved: &Saved, rights: &Access) -> Result<Review> {
    let revision = access::revision(db, saved.head.id)?;
    let mut query = db
        .prepare_cached(
            "SELECT approver FROM approvals WHERE plan_id = ?1 AND policy_revision = ?2
             AND approver <> ?3 ORDER BY approver",
        )
        .map_err(storage)?;
    let users = query
        .query_map(params![id, revision, saved.requester], |row| {
            row.get::<_, String>(0)
        })
        .map_err(storage)?;
    let mut approvers = Vec::new();
    for user in users {
        let name = user.map_err(storage)?;
        if access::for_user(db, &name, saved.head.id)?.approve {
            approvers.push(name);
        }
    }
    Ok(Review {
        requester: saved.requester.clone(),
        approved: !approvers.is_empty(),
        required: rights.approval_required,
        approvers,
    })
}

pub(super) fn review(db: &Connection, actor: &Actor, id: &str) -> Result<Review> {
    let (saved, rights) = load(db, actor, id)?;
    decisions(db, id, &saved, &rights)
}

pub(super) fn approve(db: &Connection, actor: &Actor, id: &str) -> Result<Review> {
    let (saved, rights) = load(db, actor, id)?;
    let user = access::identify(db, actor)?;
    if !rights.approve || user.is_empty() || user == saved.requester {
        return Err(Error::Forbidden);
    }
    if saved.result.is_some() {
        return Err(Error::Invalid("plan already applied".into()));
    }
    if saved.expired {
        return Err(Error::Expired);
    }
    check(db, &saved.head, &saved.input)?;
    let revision = access::revision(db, saved.head.id)?;
    db.execute(
        "INSERT INTO approvals(plan_id, approver, policy_revision, approved_at)
         VALUES (?1, ?2, ?3, unixepoch())
         ON CONFLICT(plan_id, approver, policy_revision) DO NOTHING",
        params![id, user, revision],
    )
    .map_err(storage)?;
    decisions(db, id, &saved, &rights)
}
