// SPDX-License-Identifier: AGPL-3.0-only
//! Evaluate access using the operation's transaction. A scoped token supplies
//! a ceiling; it cannot replace the owner's live permissions.

use crate::storage;
use pkgpod_model::{Access, Actor, Error, Repo, Result, Session};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) fn initialized(db: &Connection) -> Result<bool> {
    db.query_row("SELECT EXISTS (SELECT 1 FROM users)", [], |r| r.get(0))
        .map_err(storage)
}

struct Principal {
    name: String,
    owner_admin: bool,
    repo: Option<i64>,
    role: Option<String>,
}

fn principal(db: &Connection, actor: &Actor) -> Result<Principal> {
    let Actor::Session(digest) = actor else {
        if initialized(db)? {
            return Err(Error::Unauthenticated);
        }
        return Ok(Principal {
            name: String::new(),
            owner_admin: true,
            repo: None,
            role: None,
        });
    };
    db.query_row(
        "SELECT u.name, u.admin, s.repo, s.role
           FROM sessions s JOIN users u ON s.owner = u.name
          WHERE s.digest = ?1 AND s.expires_at > unixepoch() AND u.enabled",
        [digest],
        |r| {
            Ok(Principal {
                name: r.get(0)?,
                owner_admin: r.get(1)?,
                repo: r.get(2)?,
                role: r.get(3)?,
            })
        },
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::Unauthenticated)
}

pub(super) fn session(db: &Connection, actor: &Actor) -> Result<Session> {
    let p = principal(db, actor)?;
    let dev = p.name.is_empty();
    Ok(Session {
        name: if dev { "dev".into() } else { p.name },
        admin: p.owner_admin && p.repo.is_none(),
        dev,
    })
}

pub(super) fn identify(db: &Connection, actor: &Actor) -> Result<String> {
    Ok(principal(db, actor)?.name)
}

pub(super) fn require_admin(db: &Connection, actor: &Actor) -> Result<()> {
    let p = principal(db, actor)?;
    if p.owner_admin && p.repo.is_none() {
        Ok(())
    } else {
        Err(Error::Forbidden)
    }
}

pub(super) fn unscoped(db: &Connection, actor: &Actor) -> Result<String> {
    let p = principal(db, actor)?;
    if p.repo.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(p.name)
}

pub(super) fn token_owner(db: &Connection, actor: &Actor) -> Result<String> {
    let name = unscoped(db, actor)?;
    if name.is_empty() {
        return Err(Error::Forbidden);
    }
    Ok(name)
}

pub(super) fn visible(db: &Connection, actor: &Actor) -> Result<Vec<Repo>> {
    let p = principal(db, actor)?;
    db.prepare_cached(
        "SELECT name, head, is_group FROM repositories
           WHERE (?2 IS NULL OR id = ?2)
           AND (?3 OR id IN (SELECT repo FROM effective_roles WHERE name = ?1))
           ORDER BY name",
    )
    .map_err(storage)?
    .query_map(params![p.name, p.repo, p.owner_admin], |r| {
        Ok(Repo {
            name: r.get(0)?,
            head: r.get(1)?,
            group: r.get(2)?,
        })
    })
    .map_err(storage)?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(storage)
}

pub(super) fn revision(db: &Connection, repo: i64) -> Result<i64> {
    db.query_row(
        "SELECT policy_revision FROM repositories WHERE id = ?1",
        [repo],
        |r| r.get(0),
    )
    .map_err(storage)
}

pub(super) fn effective(db: &Connection, actor: &Actor, repo: i64) -> Result<Access> {
    let p = principal(db, actor)?;
    if p.repo.is_some_and(|id| id != repo) {
        return Ok(none());
    }
    let mut access = user_roles(db, &p.name, p.owner_admin, repo)?;
    if let Some(scope) = p.role {
        let ceiling = token_scope(&scope)?;
        access.publish &= ceiling.publish;
        access.maintain &= ceiling.maintain;
        access.release &= ceiling.release;
        access.approve = false;
        access.manage = false;
    }
    Ok(access)
}

pub(super) fn for_user(db: &Connection, name: &str, repo: i64) -> Result<Access> {
    let admin: Option<bool> = db
        .query_row(
            "SELECT admin FROM users WHERE name = ?1 AND enabled",
            [name],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    match admin {
        None => Ok(none()),
        Some(admin) => user_roles(db, name, admin, repo),
    }
}

fn user_roles(db: &Connection, name: &str, admin: bool, repo: i64) -> Result<Access> {
    if crate::groups::is_group(db, repo)? {
        return Ok(Access {
            read: admin,
            ..none()
        });
    }
    if admin {
        if crate::sources::is_source(db, repo)? {
            return Ok(Access {
                read: true,
                ..none()
            });
        }
        return full(db, repo);
    }
    let mut access = none();
    let mut stmt = db
        .prepare_cached("SELECT role FROM effective_roles WHERE name = ?1 AND repo = ?2")
        .map_err(storage)?;
    let mut roles = stmt.query(params![name, repo]).map_err(storage)?;
    while let Some(row) = roles.next().map_err(storage)? {
        add_role(&mut access, &row.get::<_, String>(0).map_err(storage)?)?;
    }
    if access.read {
        access.approval_required = approval_required(db, repo)?;
    }
    Ok(access)
}

fn approval_required(db: &Connection, repo: i64) -> Result<bool> {
    db.query_row(
        "SELECT approval_required FROM repositories WHERE id = ?1",
        [repo],
        |r| r.get(0),
    )
    .map_err(storage)
}

fn none() -> Access {
    Access {
        read: false,
        publish: false,
        maintain: false,
        release: false,
        approve: false,
        manage: false,
        approval_required: false,
    }
}

fn full(db: &Connection, repo: i64) -> Result<Access> {
    let mut access = none();
    add_role(&mut access, "repository_admin")?;
    access.approval_required = approval_required(db, repo)?;
    Ok(access)
}

fn add_role(access: &mut Access, role: &str) -> Result<()> {
    match role {
        "reader" => {}
        "publisher" => access.publish = true,
        "maintainer" => {
            access.publish = true;
            access.maintain = true;
        }
        "release_manager" => access.release = true,
        "approver" => access.approve = true,
        "repository_admin" => {
            access.publish = true;
            access.maintain = true;
            access.release = true;
            access.approve = true;
            access.manage = true;
        }
        _ => return Err(Error::Invalid("unknown repository role".into())),
    }
    access.read = true;
    Ok(())
}

pub(super) fn validate_role(role: &str) -> Result<()> {
    add_role(&mut none(), role)
}

pub(super) fn token_scope(role: &str) -> Result<Access> {
    let mut scope = none();
    add_role(&mut scope, role)?;
    if scope.approve || scope.manage {
        return Err(Error::Invalid(
            "role is unavailable for scoped tokens".into(),
        ));
    }
    Ok(scope)
}
