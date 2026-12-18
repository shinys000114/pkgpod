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
    if let Actor::Delegated(digest) = actor {
        let c = crate::delegation::load(db, digest)?;
        return Ok(Principal {
            name: c.owner,
            owner_admin: false,
            repo: Some(c.ids[0]),
            role: Some("delegated".into()),
        });
    }
    if let Actor::Mcp { name, expires_at } = actor {
        return db
            .query_row(
                "SELECT name, admin FROM users WHERE name=?1 AND enabled AND unixepoch() < ?2",
                params![name, expires_at],
                |row| {
                    Ok(Principal {
                        name: row.get(0)?,
                        owner_admin: row.get(1)?,
                        repo: None,
                        role: None,
                    })
                },
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::Unauthenticated);
    }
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
          WHERE s.digest = ?1 AND NOT EXISTS(SELECT 1 FROM delegations d WHERE d.digest=s.digest) AND s.expires_at > unixepoch() AND u.enabled
           AND NOT EXISTS(SELECT 1 FROM service_status a WHERE a.name=u.name AND (a.state<>'active' OR s.token_id IS NULL))",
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

/// The account role and the ceiling of a repository token are distinct.
/// Use the live role intersection even if the owner changed teams.
pub(super) fn request_context(
    db: &Connection,
    actor: &Actor,
) -> Result<pkgpod_model::RequestContext> {
    let p = principal(db, actor)?;
    let dev = p.name.is_empty();
    let service: Option<String> = db
        .query_row(
            "SELECT kind FROM service_accounts WHERE name=?1",
            [&p.name],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    let account_role = if dev {
        "development"
    } else if p.owner_admin {
        "administrator"
    } else {
        service.as_deref().unwrap_or("user")
    };
    let mut request_role = account_role;
    let mut rights = None;
    let mut repo = None;
    if matches!(actor, Actor::Delegated(_)) {
        request_role = "delegated";
    } else if let Some(id) = p.repo {
        let a = effective(db, actor, id)?;
        request_role = scoped_role(db, actor, id, &a)?;
        repo = Some(
            db.query_row("SELECT name FROM repositories WHERE id=?1", [id], |row| {
                row.get(0)
            })
            .map_err(storage)?,
        );
        rights = Some(a);
    }
    Ok(pkgpod_model::RequestContext {
        name: if dev { "dev".into() } else { p.name },
        account_role: account_role.into(),
        request_role: request_role.into(),
        token_role: p.role,
        repo,
        rights,
    })
}

// Preserve repository-wide rights. Never promote a directory grant to
// repository scope just to give a scoped token an accurate display name.
fn scoped_role(db: &Connection, actor: &Actor, repo: i64, rights: &Access) -> Result<&'static str> {
    if rights.maintain {
        return Ok("maintainer");
    }
    if rights.release {
        return Ok("release_manager");
    }
    if crate::recycle::hidden(db, repo)? {
        return Ok("none");
    }
    let paths = directories(db, actor, repo)?;
    Ok(if paths.iter().any(|p| p.2) {
        "path_maintainer"
    } else if rights.publish {
        "publisher"
    } else if paths.iter().any(|p| p.1) {
        "path_publisher"
    } else if rights.read {
        "reader"
    } else if !paths.is_empty() {
        "path_reader"
    } else {
        "none"
    })
}

pub(super) fn describe_grant(
    grant: pkgpod_model::Grant,
    approval_required: bool,
) -> Result<pkgpod_model::GrantDetails> {
    let mut rights = none();
    add_role(&mut rights, &grant.role)?;
    rights.approval_required = approval_required;
    Ok(pkgpod_model::GrantDetails {
        grant,
        permanent_delete: rights.permanent_delete,
        change_approval: rights.unprotect,
        rights,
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

/// Only unscoped sessions can use the batch role lookup. A scoped token
/// always goes through the caller-specific ceiling and directory checks.
pub(super) enum ProfileScope {
    All,
    Member(String),
    Scoped,
}

pub(super) fn profile_scope(db: &Connection, actor: &Actor) -> Result<ProfileScope> {
    let p = principal(db, actor)?;
    Ok(if p.repo.is_some() || p.role.is_some() {
        ProfileScope::Scoped
    } else if p.owner_admin {
        ProfileScope::All
    } else {
        ProfileScope::Member(p.name)
    })
}

pub(super) fn visible(db: &Connection, actor: &Actor) -> Result<Vec<Repo>> {
    visible_named(db, actor, None)
}
pub(super) fn visible_named(
    db: &Connection,
    actor: &Actor,
    filter: Option<&str>,
) -> Result<Vec<Repo>> {
    if let Actor::Delegated(digest) = actor {
        let c = crate::delegation::load(db, digest)?;
        let mut out = Vec::new();
        for (i, &id) in c.ids.iter().enumerate() {
            if filter.is_some_and(|name| name != c.policy.repos[i]) {
                continue;
            }
            if c.rights(db, id)?.read || !c.dirs(db, id)?.is_empty() {
                let head = crate::Head::lookup(db, &c.policy.repos[i])?;
                out.push(Repo {
                    name: c.policy.repos[i].clone(),
                    head: head.number,
                    group: false,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        return Ok(out);
    }
    let p = principal(db, actor)?;
    let sql = "SELECT name, head, is_group FROM repositories
           WHERE (?2 IS NULL OR id = ?2)
           AND NOT EXISTS (SELECT 1 FROM trash WHERE repo=repositories.id AND restored_at IS NULL)
           AND (?3 OR id IN (SELECT repo FROM effective_roles WHERE name = ?1)
                OR id IN (SELECT repo FROM file_roles WHERE member = ?1))
           ";
    let query = if filter.is_some() {
        format!("{sql} AND name=?4")
    } else {
        format!("{sql} AND ?4 IS NULL ORDER BY name")
    };
    db.prepare_cached(&query)
        .map_err(storage)?
        .query_map(params![p.name, p.repo, p.owner_admin, filter], |r| {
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

pub(super) fn directories(
    db: &Connection,
    actor: &Actor,
    repo: i64,
) -> Result<Vec<(String, bool, bool)>> {
    if let Actor::Delegated(digest) = actor {
        let c = crate::delegation::load(db, digest)?;
        return c.dirs(db, repo);
    }
    let p = principal(db, actor)?;
    if p.repo.is_some_and(|id| id != repo) {
        return Ok(Vec::new());
    }
    let ceiling = p.role.as_deref().map(token_scope).transpose()?;
    db.prepare_cached("SELECT prefix,role FROM file_roles WHERE member=?1 AND repo=?2")
        .map_err(storage)?
        .query_map(params![p.name, repo], |r| {
            let prefix: String = r.get(0)?;
            let role: String = r.get(1)?;
            Ok((
                format!("{prefix}/"),
                role != "reader" && ceiling.as_ref().is_none_or(|c| c.publish),
                role == "maintainer" && ceiling.as_ref().is_none_or(|c| c.maintain),
            ))
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<_>>()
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
    if let Actor::Delegated(digest) = actor {
        let c = crate::delegation::load(db, digest)?;
        return c.rights(db, repo);
    }
    let p = principal(db, actor)?;
    if p.repo.is_some_and(|id| id != repo) || crate::recycle::hidden(db, repo)? {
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
        access.permanent_delete = false;
        access.unprotect = false;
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
    if admin && crate::sources::is_source(db, repo)? {
        return Ok(Access {
            read: true,
            ..none()
        });
    }
    let mut access = none();
    if admin {
        add_role(&mut access, "repository_admin")?;
        // Server administrators retain their existing policy authority.
        // Permanent deletion is always an explicit, reserved grant.
        access.unprotect = true;
    }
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

pub(super) fn none() -> Access {
    Access {
        read: false,
        publish: false,
        maintain: false,
        release: false,
        approve: false,
        manage: false,
        permanent_delete: false,
        unprotect: false,
        approval_required: false,
    }
}

pub(super) fn add_role(access: &mut Access, role: &str) -> Result<()> {
    match role {
        "reader" => {}
        "publisher" => access.publish = true,
        "maintainer" => {
            access.publish = true;
            access.maintain = true;
        }
        "release_manager" => access.release = true,
        "approver" => access.approve = true,
        "permanent_delete" => access.permanent_delete = true,
        "unprotect" => access.unprotect = true,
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
    if scope.approve || scope.manage || scope.permanent_delete || scope.unprotect {
        return Err(Error::Invalid(
            "role is unavailable for scoped tokens".into(),
        ));
    }
    Ok(scope)
}
