// SPDX-License-Identifier: AGPL-3.0-only
//! Service accounts are publication actors. Ownership never conveys grants.
use super::{Head, access, credentials, list, storage};
use pkgpod_model::{
    Error, Result, ServiceAccount, ServiceInput, ServiceIssue, TokenInput, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

const SELECT: &str =
    "SELECT s.name,s.kind,CASE WHEN s.admin_owner IS NULL THEN 'team' ELSE 'admin' END,
    coalesce(s.admin_owner,s.team_owner),r.name,s.role,s.enabled,s.expires_at,s.revision,s.state,
    s.created_by,s.updated_by FROM service_status s JOIN repositories r ON r.id=s.repo";

fn row(r: &Row<'_>) -> rusqlite::Result<ServiceAccount> {
    Ok(ServiceAccount {
        name: r.get(0)?,
        config: ServiceInput {
            kind: r.get(1)?,
            owner_type: r.get(2)?,
            owner: r.get(3)?,
            repo: r.get(4)?,
            role: r.get(5)?,
            enabled: r.get(6)?,
            expires_at: r.get(7)?,
            revision: r.get(8)?,
        },
        state: r.get(9)?,
        created_by: r.get(10)?,
        updated_by: r.get(11)?,
    })
}

pub(super) fn list_services(db: &Connection) -> Result<Vec<ServiceAccount>> {
    list(db, &format!("{SELECT} ORDER BY s.name"), [], row)
}

pub(super) fn get(db: &Connection, name: &str) -> Result<ServiceAccount> {
    db.query_row(&format!("{SELECT} WHERE s.name=?1"), [name], row)
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)
}

pub(super) fn suspend_unowned(db: &Connection, actor: &str) -> Result<()> {
    // Rejoining a team must not resurrect personal credentials delegated through it.
    db.execute(
        "DELETE FROM sessions WHERE digest IN (
          SELECT d.digest FROM delegations d JOIN sessions s USING(digest)
          WHERE json_extract(d.policy,'$.service') IS NULL
            AND json_extract(d.policy,'$.team') IS NOT NULL
            AND NOT EXISTS(SELECT 1 FROM all_members m
              WHERE m.member=s.owner AND m.team=json_extract(d.policy,'$.team')))",
        [],
    )
    .map_err(storage)?;
    // Run once after all team members have been replaced, never midway through.
    db.execute(
        "UPDATE service_accounts SET enabled=0,revision=revision+1,updated_by=?1
       WHERE enabled AND name IN (SELECT name FROM service_status WHERE state='owner_inactive')",
        [actor],
    )
    .map_err(storage)?;
    Ok(())
}

fn current(db: &Connection, name: &str, revision: u64) -> Result<ServiceAccount> {
    let account = get(db, name)?;
    if account.config.revision != revision {
        return Err(Error::Conflict(account.config.revision));
    }
    Ok(account)
}

pub(super) fn disable(
    db: &Connection,
    actor: &str,
    name: &str,
    revision: u64,
) -> Result<ServiceAccount> {
    current(db, name, revision)?;
    db.execute(
        "UPDATE service_accounts SET enabled=0,revision=revision+1,updated_by=?2 WHERE name=?1",
        params![name, actor],
    )
    .map_err(storage)?;
    get(db, name)
}

pub(super) fn set(
    db: &Connection,
    actor: &str,
    name: &str,
    input: &ServiceInput,
) -> Result<ServiceAccount> {
    let now: i64 = db
        .query_row("SELECT unixepoch()", [], |r| r.get(0))
        .map_err(storage)?;
    if !valid_repo(name)
        || !matches!(input.kind.as_str(), "service" | "ci")
        || !matches!(input.owner_type.as_str(), "admin" | "team")
        || !valid_repo(&input.owner)
        || input.expires_at <= now
        || input.expires_at > 253402300799
    {
        return Err(Error::Invalid(
            "expected a named service or CI account, an admin or team owner and a future expiry"
                .into(),
        ));
    }
    access::token_scope(&input.role)?;
    let id = Head::lookup(db, &input.repo)?.id;
    crate::groups::require_regular(db, id)?;
    if input.role != "reader" && crate::sources::is_source(db, id)? {
        return Err(Error::Forbidden);
    }
    let admin = (input.owner_type == "admin").then_some(&input.owner);
    let team = (input.owner_type == "team").then_some(&input.owner);
    let owned:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE name=?1 AND admin AND enabled)
          OR EXISTS(SELECT 1 FROM all_members m JOIN users u ON u.name=m.member WHERE m.team=?2 AND u.enabled)",
        params![admin,team],|r|r.get(0)).map_err(storage)?;
    if !owned {
        return Err(Error::Invalid(
            "expected an active administrator or a team with active members".into(),
        ));
    }
    if input.revision == 0 {
        // A reserved, non-login identity keeps historical requester foreign keys intact.
        if db.execute("INSERT INTO users(name,password_hash,admin) VALUES(?1,'!',0) ON CONFLICT(name) DO NOTHING",[name]).map_err(storage)?==0{return Err(Error::Exists);}
    } else if current(db, name, input.revision)?.config.kind != input.kind {
        return Err(Error::Invalid("the account kind is immutable".into()));
    }
    db.execute("INSERT INTO service_accounts(name,kind,admin_owner,team_owner,repo,role,enabled,expires_at,revision,created_by,updated_by)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1,?9,?9)
        ON CONFLICT(name) DO UPDATE SET admin_owner=excluded.admin_owner,team_owner=excluded.team_owner,
            repo=excluded.repo,role=excluded.role,enabled=excluded.enabled,expires_at=excluded.expires_at,
            revision=revision+1,updated_by=excluded.updated_by",
        params![name,input.kind,admin,team,id,input.role,input.enabled,input.expires_at,actor]).map_err(storage)?;
    get(db, name)
}

pub(super) fn issue(
    db: &Connection,
    name: &str,
    input: &ServiceIssue,
    digest: &str,
) -> Result<i64> {
    let service = current(db, name, input.revision)?;
    if service.state != "active" {
        return Err(Error::Policy("service account is inactive".into()));
    }
    let config = service.config;
    if config.kind == "ci" && input.ttl_seconds > 3600 {
        return Err(Error::Invalid("CI tokens expire within one hour".into()));
    }
    let expires = credentials::issue(
        db,
        name,
        &TokenInput {
            repo: config.repo,
            role: config.role,
            ttl_seconds: input.ttl_seconds,
        },
        digest,
    )?;
    if expires > config.expires_at {
        return Err(Error::Invalid(
            "requested token would outlive the service account".into(),
        ));
    }
    Ok(expires)
}
