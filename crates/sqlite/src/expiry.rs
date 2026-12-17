// SPDX-License-Identifier: AGPL-3.0-only
//! Recheck all holds and journal the exact head under the catalog writer lock.
use crate::{Database, Head, access, groups, history, recycle, refs, sources, standards, storage};
use pkgpod_model::{
    Error, Expiry, ExpiryInput, Lifecycle, RefEdit, Result, RetentionDecision, RetentionRule,
    valid_repo,
};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) fn hosted(db: &Connection, name: &str) -> Result<Head> {
    let head = Head::lookup(db, name)?;
    if groups::is_group(db, head.id)? || sources::is_source(db, head.id)? {
        return Err(Error::Invalid("expected a hosted repository".into()));
    }
    Ok(head)
}

pub(super) fn branch_head(db: &Connection, id: i64, branch: &str) -> Result<u64> {
    db.query_row(
        "SELECT version FROM repo_refs WHERE repo=?1 AND name=?2 AND kind='branch'",
        params![id, branch],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::NotFound)
}

fn now(db: &Connection) -> Result<i64> {
    db.query_row("SELECT unixepoch()", [], |r| r.get(0))
        .map_err(storage)
}

fn blocked(db: &Connection, id: i64, branch: &str) -> Result<Option<String>> {
    if let Err(error) = recycle::eligible(db, id) {
        return match error {
            Error::Policy(why) => Ok(Some(why)),
            other => Err(other),
        };
    }
    db.query_row(
        "SELECT CASE
         WHEN default_branch=?2 THEN 'Default branch'
         WHEN EXISTS(SELECT 1 FROM repository_settings WHERE repo=?1 AND archived) THEN 'Repository is archived'
         WHEN EXISTS(SELECT 1 FROM repo_refs WHERE repo=?1 AND kind='fixed' AND
           (?2='' OR version=(SELECT version FROM repo_refs WHERE repo=?1 AND name=?2))) THEN 'Protected by a fixed label'
         WHEN EXISTS(SELECT 1 FROM operation_plans WHERE receipt IS NULL AND expires_at>unixepoch()
           AND json_extract(preview,'$.input.target')=r.name) THEN 'Open operation plan'
         WHEN EXISTS(SELECT 1 FROM staged_objects s WHERE s.repo=?1 AND s.expires_at>unixepoch()
           AND NOT EXISTS(SELECT 1 FROM entries e WHERE e.repo=s.repo AND e.sha256=s.sha256)) THEN 'Unpublished staged files'
         WHEN ?2='' AND EXISTS(SELECT 1 FROM expiry WHERE repo=?1 AND branch<>'' AND hold<>'') THEN 'Branch on hold'
         END FROM repositories r WHERE id=?1",params![id,branch],|r|r.get(0)).map_err(storage)
}

fn schedules(db: &Connection, due_only: bool) -> Result<Vec<Expiry>> {
    let time = now(db)?;
    let mut sql = String::from(
        "SELECT e.id,r.name,e.branch,coalesce(b.version,r.head),e.expires_at,e.hold,r.id
         FROM expiry e JOIN repositories r ON r.id=e.repo
         LEFT JOIN repo_refs b ON b.repo=e.repo AND b.name=e.branch",
    );
    if due_only {
        sql.push_str(" WHERE e.expires_at<=unixepoch() AND e.hold=''");
    }
    sql.push_str(" ORDER BY e.expires_at,e.id");
    let mut stmt = db.prepare_cached(&sql).map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut result = Vec::new();
    while let Some(r) = rows.next().map_err(storage)? {
        let mut item = Expiry {
            id: r.get(0).map_err(storage)?,
            repo: r.get(1).map_err(storage)?,
            branch: r.get(2).map_err(storage)?,
            version: r.get(3).map_err(storage)?,
            expires_at: r.get(4).map_err(storage)?,
            reason: r.get(5).map_err(storage)?,
            state: String::new(),
            eligible_at: 0,
        };
        if item.reason.is_empty() {
            item.reason =
                blocked(db, r.get(6).map_err(storage)?, &item.branch)?.unwrap_or_default();
        }
        item.state = if !item.reason.is_empty() {
            "held"
        } else if item.expires_at <= time {
            "due"
        } else {
            "scheduled"
        }
        .into();
        result.push(item);
    }
    if !due_only {
        let mut stmt=db.prepare_cached("SELECT t.id,r.name,t.branch,t.version,t.expires_at,t.deleted_at+86400 FROM branch_trash t JOIN repositories r ON t.repo=r.id WHERE t.restored_at IS NULL ORDER BY t.id").map_err(storage)?;
        for row in stmt
            .query_map([], |r| {
                Ok(Expiry {
                    id: r.get(0)?,
                    repo: r.get(1)?,
                    branch: r.get(2)?,
                    version: r.get(3)?,
                    expires_at: r.get(4)?,
                    state: "trashed".into(),
                    reason: String::new(),
                    eligible_at: r.get(5)?,
                })
            })
            .map_err(storage)?
        {
            result.push(row.map_err(storage)?);
        }
    }
    Ok(result)
}

fn edit_branch(
    db: &Connection,
    head: Head,
    branch: &str,
    version: u64,
    create: bool,
    actor: &str,
) -> Result<()> {
    let id = head.id;
    let op = RefEdit {
        action: if create { "branch" } else { "delete" }.into(),
        name: branch.into(),
        expected: if create { 0 } else { version },
        version: if create { version } else { 0 },
    };
    refs::edit(db, head, &op, false)?;
    db.execute(
        "INSERT INTO ref_log(repo,actor,action,name,previous,version) VALUES(?1,?2,?3,?4,?5,?6)",
        params![id, actor, op.action, branch, op.expected, op.version],
    )
    .map_err(storage)?;
    Ok(())
}

fn sweep(db: &Connection, actor: &str) -> Result<()> {
    for item in schedules(db, true)? {
        if item.state != "due" {
            continue;
        }
        // An earlier repository move also cancels that repository's branch timers.
        if !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM expiry WHERE id=?1)",
                [item.id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(storage)?
        {
            continue;
        }
        let head = hosted(db, &item.repo)?;
        if item.branch.is_empty() {
            recycle::move_to_trash(db, &item.repo, &head, 30, actor)?;
        } else {
            db.execute(
                "INSERT INTO branch_trash(id,repo,branch,version,expires_at,deleted_at)
                VALUES(?1,?2,?3,?4,?5,unixepoch())",
                params![item.id, head.id, item.branch, item.version, item.expires_at],
            )
            .map_err(storage)?;
            edit_branch(db, head, &item.branch, item.version, false, actor)?;
        }
    }
    Ok(())
}

fn change(db: &Connection, x: &ExpiryInput, actor: &str) -> Result<()> {
    let action = x.action.as_str();
    let create = matches!(action, "create" | "set");
    if x.id > i64::MAX as u64
        || (create
            && (!valid_repo(&x.repo)
                || (!x.branch.is_empty() && !valid_repo(&x.branch))
                || x.id != 0))
        || (!create
            && (!x.repo.is_empty()
                || !x.branch.is_empty()
                || x.expected_version != 0
                || ((x.id == 0) != (action == "run"))))
        || (matches!(action, "create" | "set" | "extend")
            && (x.expires_at <= now(db)? || x.expires_at > 253402300799))
        || (!matches!(action, "create" | "set" | "extend") && x.expires_at != 0)
        || (action == "hold"
            && (x.reason.trim().is_empty()
                || x.reason.len() > 512
                || x.reason.chars().any(char::is_control)))
        || (action != "hold" && !x.reason.is_empty())
    {
        return Err(Error::Invalid(
            "invalid schedule, expiry must be a future Unix time".into(),
        ));
    }
    if action == "run" {
        return sweep(db, actor);
    }
    if action == "restore" {
        let (name,branch,version):(String,String,u64)=db.query_row(
            "UPDATE branch_trash SET restored_at=unixepoch() WHERE id=?1 AND restored_at IS NULL
             RETURNING (SELECT name FROM repositories WHERE id=branch_trash.repo),branch,version",[x.id],
             |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(storage)?.ok_or(Error::NotFound)?;
        return edit_branch(db, hosted(db, &name)?, &branch, version, true, actor);
    }
    let (repo, branch, time, reason) = if create {
        if action == "create" && x.branch.is_empty() {
            if x.expected_version != 0 {
                return Err(Error::Invalid(
                    "a new repository starts at version zero".into(),
                ));
            }
            if db
                .execute(
                    "INSERT INTO repositories(name) VALUES(?1) ON CONFLICT(name) DO NOTHING",
                    [&x.repo],
                )
                .map_err(storage)?
                == 0
            {
                return Err(Error::Exists);
            }
        }
        let head = hosted(db, &x.repo)?;
        let id = head.id;
        standards::require_active(db, id)?;
        if action == "create" && !x.branch.is_empty() {
            edit_branch(db, head, &x.branch, x.expected_version, true, actor)?;
        } else {
            let actual = if x.branch.is_empty() {
                head.number
            } else {
                branch_head(db, id, &x.branch)?
            };
            if actual != x.expected_version {
                return Err(Error::Conflict(actual));
            }
        }
        (id, x.branch.clone(), x.expires_at, String::new())
    } else {
        let (id, branch, time, hold): (i64, String, i64, String) = db
            .query_row(
                "DELETE FROM expiry WHERE id=?1 RETURNING repo,branch,expires_at,hold",
                [x.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)?;
        match action {
            "convert" => return Ok(()),
            "extend" if x.expires_at > time => (id, branch, x.expires_at, hold),
            "hold" => (id, branch, time, x.reason.clone()),
            "resume" if !hold.is_empty() => (id, branch, time, String::new()),
            _ => {
                return Err(Error::Invalid(
                    "expected a later expiry or a valid schedule action".into(),
                ));
            }
        }
    };
    if db.execute("INSERT INTO expiry(repo,branch,expires_at,hold) VALUES(?1,?2,?3,?4) ON CONFLICT(repo,branch) DO NOTHING",params![repo,branch,time,reason]).map_err(storage)?==0 {return Err(Error::Exists);}
    Ok(())
}

impl Database {
    /// Server timer. No caller-provided target, time, or principal.
    pub fn expire_due(&self) -> Result<()> {
        if !matches!(self.actor, pkgpod_model::Actor::Development) {
            return Err(Error::Forbidden);
        }
        if self.read(|db| {
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM expiry WHERE expires_at<=unixepoch() AND hold='')",
                [],
                |r| r.get::<_, bool>(0),
            )
            .map_err(storage)
        })? {
            self.write(|db| sweep(db, "@expiry"))?;
        }
        Ok(())
    }
}

impl Lifecycle for Database {
    fn expiries(&self) -> Result<Vec<Expiry>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            schedules(db, false)
        })
    }
    fn expiry(&self, x: &ExpiryInput) -> Result<Vec<Expiry>> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            change(db, x, &access::identify(db, &self.actor)?)?;
            schedules(db, false)
        })
    }
    fn retention_rules(&self, repo: &str) -> Result<Vec<RetentionRule>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            history::rules(db, hosted(db, repo)?.id)
        })
    }
    fn set_retention(&self, repo: &str, input: &RetentionRule) -> Result<RetentionRule> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            history::set(db, hosted(db, repo)?.id, input)
        })
    }
    fn preview_retention(
        &self,
        repo: &str,
        input: &RetentionRule,
    ) -> Result<Vec<RetentionDecision>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            history::preview(db, hosted(db, repo)?.id, input)
        })
    }
}
