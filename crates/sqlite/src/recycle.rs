// SPDX-License-Identifier: AGPL-3.0-only
//! Reserve names and retain all reachability while a repository is hidden.
//! Journal and archive settings always commit with the visibility change.
use crate::{Database, Head, access, standards, storage};
use pkgpod_model::{Error, RecoverInput, Recycle, Repo, Result, TrashInput, TrashItem};
use rusqlite::{Connection, OptionalExtension, Row, params};

pub(super) fn hidden(db: &Connection, id: i64) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM trash WHERE repo=?1 AND restored_at IS NULL)",
        [id],
        |r| r.get(0),
    )
    .map_err(storage)
}

pub(super) fn eligible(db: &Connection, id: i64) -> Result<()> {
    let reason:Option<String>=db.query_row(
        "SELECT CASE
         WHEN is_group OR EXISTS (SELECT 1 FROM sources WHERE repo=?1) THEN 'Only hosted repositories and forks can be moved to trash'
         WHEN approval_required THEN 'Repository requires approval'
         WHEN EXISTS (SELECT 1 FROM releases WHERE repo=?1 AND active) THEN 'Withdraw the public distribution first'
         WHEN EXISTS (SELECT 1 FROM group_members m JOIN repositories g ON g.id=m.repo AND g.head=m.version WHERE m.member=?1) THEN 'Repository is pinned in a current group'
         WHEN EXISTS (SELECT 1 FROM shares WHERE repo=?1 AND revoked_at IS NULL AND expires_at>unixepoch()) THEN 'Revoke active shares first'
         WHEN EXISTS (SELECT 1 FROM project_targets t JOIN project_views v ON t.project=v.id WHERE t.repo=?1 AND NOT v.closed) THEN 'Close the active project view first'
         WHEN EXISTS (SELECT 1 FROM bundle_pins WHERE repo=?1) THEN 'Repository is pinned in a release bundle'
         WHEN EXISTS (SELECT 1 FROM rollback_plans p WHERE repo=?1 AND expires_at>unixepoch()
                     AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.repo=p.repo AND j.request_id=p.request_id)) THEN 'Repository has an open rollback plan'
         END FROM repositories WHERE id=?1",
        [id], |r|r.get(0)).map_err(storage)?;
    match reason {
        Some(reason) => Err(Error::Policy(reason)),
        None => Ok(()),
    }
}

fn item(r: &Row<'_>) -> rusqlite::Result<TrashItem> {
    Ok(TrashItem {
        repo: r.get(0)?,
        version: r.get(1)?,
        deleted_at: r.get(2)?,
        eligible_at: r.get(3)?,
        actor: r.get(4)?,
        id: r.get(5)?,
    })
}

impl Recycle for Database {
    fn trash(&self) -> Result<Vec<TrashItem>> {
        self.read(|db|{
            access::require_admin(db,&self.actor)?;
            db.prepare_cached("SELECT r.name,t.version,t.deleted_at,t.eligible_at,t.actor,t.id FROM trash t JOIN repositories r ON r.id=t.repo WHERE t.restored_at IS NULL ORDER BY t.id DESC")
                .map_err(storage)?.query_map([],item).map_err(storage)?.collect::<rusqlite::Result<_>>().map_err(storage)
        })
    }

    fn discard(&self, repo: &str, input: &TrashInput) -> Result<TrashItem> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let actor = access::session(db, &self.actor)?.name;
            if !(1..=3650).contains(&input.days) {
                return Err(Error::Invalid("expected 1 to 3650 days".into()));
            }
            let head = Head::lookup(db, repo)?;
            if head.number != input.expected_version {
                return Err(Error::Conflict(head.number));
            }
            eligible(db, head.id)?;
            move_to_trash(db, repo, &head, input.days, &actor)
        })
    }

    fn recover(&self, repo: &str, input: &RecoverInput) -> Result<Repo> {
        self.write(|db| recover(db, &self.actor, repo, input))
    }
}

pub(super) fn move_to_trash(
    db: &Connection,
    repo: &str,
    head: &Head,
    days: u32,
    actor: &str,
) -> Result<TrashItem> {
    let settings = standards::settings(db, head.id)?;
    db.execute(
        "INSERT INTO repository_settings(repo,revision,archived,rules) VALUES(?1,1,1,?2)
                ON CONFLICT(repo) DO UPDATE SET revision=revision+1,archived=1",
        params![
            head.id,
            serde_json::to_string(&settings.rules).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    db.query_row(
        "INSERT INTO trash(repo,version,deleted_at,eligible_at,actor)
                VALUES(?1,?2,unixepoch(),unixepoch()+?3*86400,?4)
                RETURNING ?5,version,deleted_at,eligible_at,actor,id",
        params![head.id, head.number, days, actor, repo],
        item,
    )
    .map_err(storage)
}

pub(super) fn recover(
    db: &Connection,
    actor: &pkgpod_model::Actor,
    repo: &str,
    input: &RecoverInput,
) -> Result<Repo> {
    access::require_admin(db, actor)?;
    let actor = access::session(db, actor)?.name;
    let id = i64::try_from(input.id).map_err(|_| Error::NotFound)?;
    let head=db.query_row("UPDATE trash SET restored_at=unixepoch(),restored_by=?1
                  WHERE repo=(SELECT id FROM repositories WHERE name=?2) AND id=?3 AND restored_at IS NULL
                  RETURNING version",params![actor,repo,id],|r|r.get(0))
                .optional().map_err(storage)?.ok_or(Error::NotFound)?;
    Ok(Repo {
        name: repo.to_owned(),
        head,
        group: false,
    })
}
