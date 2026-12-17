// SPDX-License-Identifier: AGPL-3.0-only
//! Durable mirror and proxy refreshes. The scheduler holds the existing
//! exclusive process lock from recovery through the last blocking commit.
use crate::{Database, Head, access, sources, storage};
use pkgpod_model::{
    Actor, Error, PreparedSync, QueueDecision, QueueInput, Result, SourceInput, SyncAttempt,
    SyncEdge, SyncJob, SyncParent, SyncQueue, valid_request_id,
};
use rusqlite::{Connection, OptionalExtension, params};

const CAPACITY: i64 = 1024;

#[derive(serde::Serialize)]
pub struct Timer {
    pub name: String,
    pub repo: String,
    pub open: bool,
    pub due: Option<i64>,
}

fn key(id: u64) -> Result<i64> {
    i64::try_from(id).map_err(|_| Error::Invalid("Job ID out of range".into()))
}

fn load(db: &Connection, id: u64) -> Result<SyncJob> {
    let mut job = db
        .query_row(
            "SELECT r.name,j.version,coalesce(j.request_id,''),j.priority,j.approval_required,
                j.owner,j.reviewer,j.queued_at,j.state,j.generation,j.result_version,j.reason,j.ended_at
         FROM sync_jobs j JOIN repositories r ON j.repo=r.id WHERE j.id=?1",
            [key(id)?],
            |r| {
                Ok(SyncJob {
                    id,
                    input: QueueInput {
                        repo: r.get(0)?,
                        version: r.get(1)?,
                        request_id: r.get(2)?,
                        priority: r.get(3)?,
                        approval_required: r.get(4)?,
                        after: Vec::new(),
                    },
                    owner: r.get(5)?,
                    reviewer: r.get(6)?,
                    queued_at: r.get(7)?,
                    state: r.get(8)?,
                    generation: r.get(9)?,
                    result_version: r.get(10)?,
                    reason: r.get(11)?,
                    ended_at: r.get(12)?,
                    parents: Vec::new(),
                    attempts: Vec::new(),
                })
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let mut statement = db
        .prepare_cached(
            "SELECT p.id,e.condition,r.name,p.state,p.result_version,p.ended_at IS NULL
         FROM sync_edges e JOIN sync_jobs p ON e.parent=p.id JOIN repositories r ON r.id=p.repo
         WHERE e.job=?1 ORDER BY e.parent",
        )
        .map_err(storage)?;
    let dependencies = statement
        .query_map([id], |r| {
            let id = r.get(0)?;
            Ok((
                SyncEdge { id, on: r.get(1)? },
                SyncParent {
                    id,
                    repo: r.get(2)?,
                    state: r.get(3)?,
                    result_version: r.get(4)?,
                },
                r.get::<_, bool>(5)?,
            ))
        })
        .map_err(storage)?;
    if job.state == "waiting" {
        job.reason = "waiting for approval".into();
    }
    for row in dependencies {
        let (edge, parent, pending) = row.map_err(storage)?;
        if pending && job.state == "queued" && job.reason.is_empty() {
            job.reason = format!("waiting for job {}", edge.id);
        }
        job.input.after.push(edge);
        job.parents.push(parent);
    }
    job.attempts = db
        .prepare_cached("SELECT seq,generation,started_at,ended_at,state FROM sync_attempts WHERE job=?1 ORDER BY generation")
        .map_err(storage)?
        .query_map([id], |r| {
            Ok(SyncAttempt {
                seq: r.get(0)?,
                generation: r.get(1)?,
                started_at: r.get(2)?,
                ended_at: r.get(3)?,
                state: r.get(4)?,
            })
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<_>>()
        .map_err(storage)?;
    Ok(job)
}

// A terminal mismatch is final. Propagate it even through approval gates,
// but leave unconditional completion handlers and independent work runnable.
fn propagate(db: &Connection) -> Result<()> {
    while db
        .execute(
            "UPDATE sync_jobs AS j SET state='skipped',ended_at=unixepoch(),reason='dependency condition not met'
         WHERE j.ended_at IS NULL AND j.state IN ('queued','waiting') AND EXISTS (
           SELECT 1 FROM sync_edges e JOIN sync_jobs p ON p.id=e.parent
           WHERE e.job=j.id AND p.ended_at IS NOT NULL AND
            ((e.condition='success' AND p.state!='succeeded') OR
             (e.condition='failure' AND p.state NOT IN ('failed','rejected'))))",
            [],
        )
        .map_err(storage)?
        != 0
    {}
    Ok(())
}

fn available(db: &Connection) -> Result<i64> {
    db.query_row(
        "SELECT max(0,?1-count(*)) FROM sync_jobs WHERE ended_at IS NULL",
        [CAPACITY],
        |r| r.get(0),
    )
    .map_err(storage)
}

impl SyncQueue for Database {
    fn queue(&self, after: u64, limit: u64) -> Result<Vec<SyncJob>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            if !(1..=100).contains(&limit) {
                return Err(Error::Invalid("Expected 1 to 100 jobs".into()));
            }
            let ids: Vec<u64> = db
                .prepare_cached("SELECT id FROM sync_jobs WHERE id>?1 ORDER BY id LIMIT ?2")
                .map_err(storage)?
                .query_map(params![key(after)?, limit], |r| r.get(0))
                .map_err(storage)?
                .collect::<rusqlite::Result<_>>()
                .map_err(storage)?;
            ids.into_iter().map(|id| load(db, id)).collect()
        })
    }
    fn sync_job(&self, id: u64) -> Result<SyncJob> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            load(db, id)
        })
    }
    fn enqueue(&self, mut input: QueueInput) -> Result<SyncJob> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let owner = access::identify(db, &self.actor)?;
            if input.priority > 4 || input.version == 0 || !valid_request_id(&input.request_id) || input.after.len() > 32 {
                return Err(Error::Invalid("Expected P0–P4, a pinned version, a request ID and at most 32 dependencies".into()));
            }
            input.after.sort_by_key(|edge| edge.id);
            if let Some(id) = db
                .query_row("SELECT id FROM sync_jobs WHERE owner=?1 AND request_id=?2", params![owner, input.request_id], |r| r.get(0))
                .optional()
                .map_err(storage)?
            {
                let old = load(db, id)?;
                return if old.input == input { Ok(old) } else { Err(Error::Reused) };
            }
            let head = Head::lookup(db, &input.repo)?;
            if !sources::is_source(db, head.id)? {
                return Err(Error::NotFound);
            }
            if head.number != input.version {
                return Err(Error::Conflict(head.number));
            }
            if available(db)? == 0 {
                return Err(Error::Policy("Sync queue full. Retry later.".into()));
            }
            let mut previous = 0;
            for edge in &input.after {
                if edge.id == previous
                    || !matches!(edge.on.as_str(), "success" | "failure" | "finished")
                    || !db.query_row("SELECT EXISTS(SELECT 1 FROM sync_jobs WHERE id=?1)", [key(edge.id)?], |r| r.get::<_, bool>(0)).map_err(storage)?
                {
                    return Err(Error::Invalid("Expected unique earlier jobs and success, failure or finished".into()));
                }
                previous = edge.id;
            }
            let id = db
                .query_row(
                    "INSERT INTO sync_jobs(repo,version,owner,request_id,priority,approval_required,state)
                VALUES(?1,?2,?3,?4,?5,?6,CASE WHEN ?6 THEN 'waiting' ELSE 'queued' END) RETURNING id",
                    params![head.id, input.version, owner, input.request_id, input.priority, input.approval_required],
                    |r| r.get::<_, u64>(0),
                )
                .map_err(storage)?;
            for edge in input.after {
                db.execute("INSERT INTO sync_edges(job,parent,condition) VALUES(?1,?2,?3)", params![id, edge.id, edge.on]).map_err(storage)?;
            }
            propagate(db)?;
            load(db, id)
        })
    }
    fn decide(&self, id: u64, input: QueueDecision) -> Result<SyncJob> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let actor = access::identify(db, &self.actor)?;
            let job = load(db, id)?;
            let state = match input.action.as_str() {
                "approve" | "reject" if job.state == "waiting" => {
                    if !actor.is_empty() && actor == job.owner {
                        return Err(Error::Forbidden);
                    }
                    if input.action == "approve" {
                        let head = Head::lookup(db, &job.input.repo)?;
                        if head.number != job.input.version {
                            return Err(Error::Conflict(head.number));
                        }
                        "queued"
                    } else {
                        "rejected"
                    }
                }
                "cancel" if matches!(job.state.as_str(), "waiting" | "queued") => "cancelled",
                "approve" | "reject" | "cancel" => return Err(Error::Policy("Job no longer accepts this decision".into())),
                _ => return Err(Error::Invalid("Expected approve, reject or cancel".into())),
            };
            db.execute(
                "UPDATE sync_jobs SET state=?2, reviewer=CASE WHEN ?2='cancelled' THEN reviewer ELSE ?3 END,
                ended_at=CASE WHEN ?2='queued' THEN NULL ELSE unixepoch() END WHERE id=?1",
                params![id, state, actor],
            )
            .map_err(storage)?;
            propagate(db)?;
            load(db, id)
        })
    }
}

#[derive(Clone)]
pub struct Run {
    id: u64,
    generation: u64,
    repo: i64,
    pub input: SourceInput,
    pub current: u64,
    pub authorized: bool,
}

// Queued requests outlive their login sessions. Recheck the accounts
// at dispatch and inside the transaction publishing the refresh.
fn authorized(db: &Connection, id: u64) -> Result<bool> {
    db.query_row(
        "SELECT request_id IS NULL OR
          (owner='' AND request_id GLOB '!timer:*') OR
          (owner='' AND NOT EXISTS(SELECT 1 FROM users)) OR
          (EXISTS(SELECT 1 FROM users WHERE name=j.owner AND enabled AND admin)
           AND (NOT approval_required OR EXISTS(
             SELECT 1 FROM users WHERE name=j.reviewer AND enabled AND admin)))
         FROM sync_jobs j WHERE id=?1",
        [id],
        |row| row.get(0),
    )
    .map_err(storage)
}

impl Database {
    fn scheduler<T>(&self, change: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        if !self.worker || !matches!(self.actor, Actor::Development) {
            return Err(Error::Forbidden);
        }
        self.transaction(change)
    }

    /// Approval gates and blocked children do not age the runnable backlog.
    pub fn runnable_syncs(&self) -> Result<(u64, u64)> {
        if !matches!(self.actor, Actor::Development) {
            return Err(Error::Forbidden);
        }
        self.read(|db| {
            db.query_row(
                "SELECT count(*),max(0,coalesce(unixepoch()-min(queued_at),0)) FROM sync_jobs j
             WHERE j.state='queued' AND j.ended_at IS NULL AND j.reason!='outside schedule window' AND NOT EXISTS (
                SELECT 1 FROM sync_edges e JOIN sync_jobs p ON p.id=e.parent
                WHERE e.job=j.id AND p.ended_at IS NULL)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)
        })
    }

    /// Called between passes under the scheduler lock. No live worker can
    /// still commit the abandoned generation.
    pub fn recover_syncs(&self) -> Result<()> {
        self.scheduler(|db| {
            db.execute("UPDATE sync_attempts SET state='interrupted',ended_at=unixepoch() WHERE ended_at IS NULL", []).map_err(storage)?;
            db.execute("UPDATE sync_jobs SET state='queued',reason='worker interrupted' WHERE state='running' AND ended_at IS NULL", [])
                .map_err(storage)?;
            Ok(())
        })
    }

    pub fn schedule_syncs(&self) -> Result<()> {
        self.schedule_calendar(&[])
    }

    pub fn schedule_calendar(&self, timers: &[Timer]) -> Result<()> {
        let data = serde_json::to_string(timers).map_err(storage)?;
        self.scheduler(|db| {
            // Timer keys contain punctuation unavailable in API request IDs.
            // Commit the exact due time with the job so replaying a clock
            // slot after a restart returns the same durable request.
            db.execute(
                "WITH gate AS (
                    SELECT j.id,CASE WHEN EXISTS(
                        SELECT 1 FROM json_each(?1) t
                        WHERE json_extract(t.value,'$.open')
                        AND json_extract(t.value,'$.repo')=r.name
                        AND j.request_id GLOB '!timer:'||json_extract(t.value,'$.name')||':*'
                    ) THEN '' ELSE 'outside schedule window' END AS new_reason
                    FROM sync_jobs j JOIN repositories r ON r.id=j.repo
                    WHERE j.state='queued' AND j.ended_at IS NULL AND j.request_id GLOB '!timer:*'
                )
                UPDATE sync_jobs SET reason=gate.new_reason FROM gate
                WHERE sync_jobs.id=gate.id AND sync_jobs.reason!=gate.new_reason",
                [&data],
            ).map_err(storage)?;
            for timer in timers.iter().filter(|t| t.open) {
                let Some(due) = timer.due else { continue };
                if !pkgpod_model::valid_request_id(&timer.name) {
                    return Err(Error::Invalid("Invalid timer".into()));
                }
                let id = format!("!timer:{}:{due}", timer.name);
                db.execute(
                    "INSERT INTO sync_jobs(repo,version,owner,request_id,priority,approval_required,state)
                     SELECT s.repo,r.head,'',?2,3,0,'queued' FROM sources s JOIN repositories r ON r.id=s.repo
                     WHERE r.name=?1 AND ?3>0
                     AND NOT EXISTS(SELECT 1 FROM sync_jobs WHERE owner='' AND request_id=?2)
                     AND NOT EXISTS(SELECT 1 FROM sync_jobs WHERE repo=s.repo AND ended_at IS NULL
                         AND (request_id IS NULL OR request_id GLOB '!timer:*'))",
                    params![timer.repo,id,available(db)?],
                ).map_err(storage)?;
            }
            // Leave excess due sources in the interval schedule. A slow
            // source never fills the queue with copies of the same run.
            db.execute(
                "INSERT INTO sync_jobs(repo,version,owner,priority,approval_required,state)
                SELECT s.repo,r.head,'',3,0,'queued' FROM sources s JOIN repositories r ON r.id=s.repo
                WHERE s.interval>0 AND s.checked_at+s.interval<=unixepoch()
                AND NOT EXISTS (SELECT 1 FROM json_each(?2) WHERE json_extract(value,'$.repo')=r.name)
                AND NOT EXISTS (SELECT 1 FROM sync_jobs WHERE repo=s.repo AND request_id IS NULL AND ended_at IS NULL)
                ORDER BY s.checked_at+s.interval,r.name LIMIT ?1",
                params![available(db)?,data],
            )
            .map_err(storage)?;
            Ok(())
        })
    }

    pub fn claim_sync(&self, busy: bool) -> Result<Option<Run>> {
        self.scheduler(|db| {
            // Promote once per five minutes. At equal effective priority
            // prefer the repository least recently served, then FIFO.
            let Some((id, repo, version, generation)) = db
                .query_row(
                    "SELECT j.id,j.repo,j.version,j.generation+1 FROM sync_jobs j
                 WHERE j.ended_at IS NULL AND j.state='queued'
                 AND j.reason!='outside schedule window'
                 AND (?1=0 OR j.priority<3 OR j.queued_at<=unixepoch()-300)
                 AND NOT EXISTS (SELECT 1 FROM sync_edges e JOIN sync_jobs p ON p.id=e.parent
                    WHERE e.job=j.id AND p.ended_at IS NULL)
                 ORDER BY max(0,j.priority-max(0,unixepoch()-j.queued_at)/300),
                    coalesce((SELECT max(seq) FROM sync_attempts WHERE repo=j.repo),0), j.id LIMIT 1",
                    [busy],
                    |r| Ok((r.get::<_, u64>(0)?, r.get::<_, i64>(1)?, r.get::<_, u64>(2)?, r.get::<_, u64>(3)?)),
                )
                .optional()
                .map_err(storage)?
            else {
                return Ok(None);
            };
            db.execute("UPDATE sync_jobs SET state='running',generation=?2,reason='' WHERE id=?1", params![id, generation]).map_err(storage)?;
            db.execute("INSERT INTO sync_attempts(job,repo,generation,state) VALUES(?1,?2,?3,'running')", params![id, repo, generation])
                .map_err(storage)?;
            let source = sources::load(db, repo)?;
            let mut input = source.input;
            input.config.version = version;
            Ok(Some(Run {
                id,
                generation,
                repo,
                input,
                current: source.version,
                authorized: authorized(db, id)?,
            }))
        })
    }

    pub fn publish_sync(&self, run: &Run, p: &PreparedSync) -> Result<()> {
        if p.input != run.input {
            return Err(Error::Forbidden);
        }
        let description = sources::describe(&p.input, &p.release, &p.files, &p.entries)?;
        self.scheduler(|db| {
            let owner = run.check(db)?;
            if !authorized(db, run.id)? {
                return Err(Error::Forbidden);
            }
            let source = sources::commit_sync(
                db,
                &owner,
                &p.input,
                &p.release,
                &p.files,
                &p.entries,
                description,
            )?;
            run.finish(db, Some(source.version), "")
        })
    }

    pub fn fail_sync(&self, run: &Run, message: &str) -> Result<()> {
        self.scheduler(|db| {
            run.check(db)?;
            let reason = message.chars().take(512).collect::<String>();
            db.execute(
                "UPDATE sources SET checked_at=unixepoch(),last_error=?3
                WHERE repo=?1 AND checked_at<=unixepoch() AND (SELECT head FROM repositories WHERE id=?1)=?2",
                params![run.repo, run.input.config.version, reason],
            )
            .map_err(storage)?;
            run.finish(db, None, &reason)
        })
    }
}

impl Run {
    pub fn attempt(&self) -> (u64, u64) {
        (self.id, self.generation)
    }
    fn check(&self, db: &Connection) -> Result<String> {
        db.query_row(
            "SELECT j.owner FROM sync_jobs j JOIN repositories r ON r.id=j.repo
            WHERE j.id=?1 AND j.generation=?2 AND j.state='running' AND j.repo=?3 AND j.version=?4 AND r.name=?5",
            params![self.id, self.generation, self.repo, self.input.config.version, self.input.name],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?
        .ok_or_else(|| Error::Policy("Stale sync attempt".into()))
    }

    fn finish(&self, db: &Connection, version: Option<u64>, reason: &str) -> Result<()> {
        let state = if version.is_some() {
            "succeeded"
        } else {
            "failed"
        };
        db.execute(
            "UPDATE sync_jobs SET state=?2,ended_at=unixepoch(),result_version=?3,reason=?4 WHERE id=?1",
            params![self.id, state, version, reason],
        )
        .map_err(storage)?;
        db.execute(
            "UPDATE sync_attempts SET state=?3,ended_at=unixepoch() WHERE job=?1 AND generation=?2",
            params![self.id, self.generation, state],
        )
        .map_err(storage)?;
        propagate(db)
    }
}
