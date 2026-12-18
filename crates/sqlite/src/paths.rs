// SPDX-License-Identifier: AGPL-3.0-only
//! Additive Files-only directory grants. A scoped Files operation must never
//! turn a directory grant into a whole-repository role.
use crate::{Head, access, storage};
use pkgpod_model::{Access, Actor, Error, PathGrant, PathRules, Publish, Result};
use rusqlite::{Connection, OptionalExtension};

fn revision(db: &Connection, repo: i64) -> Result<u64> {
    Ok(db
        .query_row(
            "SELECT revision FROM path_revisions WHERE repo=?1",
            [repo],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?
        .unwrap_or(0))
}

pub(super) fn rules(db: &Connection, repo: i64) -> Result<PathRules> {
    let grants = db
        .prepare_cached(
            "SELECT subject,name,prefix,role FROM path_grants
             WHERE repo=?1 ORDER BY subject,name,prefix",
        )
        .map_err(storage)?
        .query_map([repo], |r| {
            Ok(PathGrant {
                subject: r.get(0)?,
                name: r.get(1)?,
                prefix: r.get(2)?,
                role: r.get(3)?,
            })
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<_>>()
        .map_err(storage)?;
    Ok(PathRules {
        revision: revision(db, repo)?,
        grants,
    })
}

pub(super) fn visible_rules(db: &Connection, actor: &Actor, name: &str) -> Result<PathRules> {
    if access::session(db, actor)?.admin {
        return rules(db, Head::lookup(db, name)?.id);
    }
    let (_, scope) = crate::paths::scope(db, actor, name)?;
    let user = access::identify(db, actor)?;
    Ok(PathRules {
        revision: 0,
        grants: scope.personal_grants(&user),
    })
}

impl Scope {
    pub(super) fn personal_grants(self, user: &str) -> Vec<PathGrant> {
        self.dirs
            .into_iter()
            .map(|(prefix, write, delete)| PathGrant {
                subject: "user".into(),
                name: user.to_owned(),
                prefix: prefix.trim_end_matches('/').to_owned(),
                role: if delete {
                    "maintainer"
                } else if write {
                    "publisher"
                } else {
                    "reader"
                }
                .into(),
            })
            .collect()
    }
}

fn validate(db: &Connection, grant: &PathGrant) -> Result<()> {
    let find = match grant.subject.as_str() {
        "user" => "SELECT EXISTS(SELECT 1 FROM users WHERE name=?1)",
        "team" => "SELECT EXISTS(SELECT 1 FROM teams WHERE name=?1)",
        _ => return Err(Error::Invalid("Choose user or team".into())),
    };
    if !pkgpod_model::valid_path(&grant.prefix)
        || grant.prefix.len() > 4094
        || !matches!(grant.role.as_str(), "reader" | "publisher" | "maintainer")
        || !db
            .prepare_cached(find)
            .map_err(storage)?
            .query_row([&grant.name], |r| r.get::<_, bool>(0))
            .map_err(storage)?
    {
        return Err(Error::Invalid("Choose an existing user or team, a directory without a trailing slash and a Files role".into()));
    }
    Ok(())
}

/// Called inside the same write transaction as the policy revision bump.
pub(super) fn replace(
    db: &Connection,
    actor: &Actor,
    name: &str,
    input: PathRules,
) -> Result<PathRules> {
    access::require_admin(db, actor)?;
    let repo = Head::lookup(db, name)?.id;
    crate::groups::require_regular(db, repo)?;
    if crate::sources::is_source(db, repo)? {
        return Err(Error::Forbidden);
    }
    let current = revision(db, repo)?;
    if input.revision != current {
        return Err(Error::Conflict(current));
    }
    if input.grants.len() > 256 {
        return Err(Error::Invalid("Use at most 256 directory rules".into()));
    }
    db.execute("DELETE FROM path_grants WHERE repo=?1", [repo])
        .map_err(storage)?;
    let mut insert = db
        .prepare_cached(
            "INSERT INTO path_grants(repo,subject,name,prefix,role) VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT DO NOTHING",
        )
        .map_err(storage)?;
    for grant in input.grants {
        validate(db, &grant)?;
        let rows = insert
            .execute(rusqlite::params![
                repo,
                grant.subject,
                grant.name,
                grant.prefix,
                grant.role
            ])
            .map_err(storage)?;
        if rows == 0 {
            return Err(Error::Invalid(
                "Duplicate directory for the same subject".into(),
            ));
        }
    }
    db.execute(
        "INSERT INTO path_revisions(repo,revision) VALUES(?1,1)
                ON CONFLICT(repo) DO UPDATE SET revision=revision+1",
        [repo],
    )
    .map_err(storage)?;
    db.execute(
        "UPDATE repositories SET policy_revision=policy_revision+1 WHERE id=?1",
        [repo],
    )
    .map_err(storage)?;
    rules(db, repo)
}

pub(super) struct Scope {
    pub(super) full: Access,
    pub(super) dirs: Vec<(String, bool, bool)>,
}
impl Scope {
    pub(super) fn read(&self, path: &str) -> bool {
        self.full.read || self.dirs.iter().any(|(p, _, _)| path.starts_with(p))
    }
    pub(super) fn stage(&self) -> bool {
        self.full.publish || self.dirs.iter().any(|(_, write, _)| *write)
    }
    pub(super) fn publish(&self, input: &Publish) -> bool {
        self.stage()
            && input.put.iter().all(|e| {
                self.full.publish
                    || self
                        .dirs
                        .iter()
                        .any(|(p, write, _)| *write && e.path.starts_with(p))
            })
            && input.delete.iter().all(|path| {
                self.full.maintain
                    || self
                        .dirs
                        .iter()
                        .any(|(p, _, delete)| *delete && path.starts_with(p))
            })
    }
}
pub(super) fn scope(db: &Connection, actor: &Actor, name: &str) -> Result<(Head, Scope)> {
    let head = Head::lookup(db, name)?;
    let full = access::effective(db, actor, head.id)?;
    let dirs = if full.maintain {
        Vec::new()
    } else {
        access::directories(db, actor, head.id)?
    };
    if !full.read && dirs.is_empty() {
        return Err(Error::Forbidden);
    }
    Ok((head, Scope { full, dirs }))
}
