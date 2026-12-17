// SPDX-License-Identifier: AGPL-3.0-only
use super::{access, list, storage};
use pkgpod_model::{Error, Grant, Result, Team, User, valid_repo};
use rusqlite::{Connection, OptionalExtension, Row, params};

pub(super) fn user(r: &Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        name: r.get(0)?,
        admin: r.get(1)?,
        enabled: r.get(2)?,
    })
}

pub(super) fn add_user(
    db: &Connection,
    name: &str,
    password_hash: &str,
    admin: bool,
) -> Result<User> {
    if !valid_repo(name) || password_hash.is_empty() {
        return Err(Error::Invalid("invalid account".into()));
    }
    db.query_row(
        "INSERT INTO users(name, password_hash, admin) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO NOTHING RETURNING name, admin, enabled",
        params![name, password_hash, admin],
        user,
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::Exists)
}

pub(super) fn set_enabled(db: &Connection, name: &str, enabled: bool) -> Result<User> {
    let updated = db
        .query_row(
            "UPDATE users SET enabled = ?2 WHERE name = ?1 RETURNING name, admin, enabled",
            params![name, enabled],
            user,
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    if !enabled {
        let has_admin: bool = db
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM users WHERE enabled AND admin)",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !has_admin {
            return Err(Error::Invalid(
                "cannot disable the last active administrator".into(),
            ));
        }
        // Re-enabling an account preserves team membership but does not
        // reactivate previously issued credentials.
        db.execute("DELETE FROM sessions WHERE owner = ?1", [name])
            .map_err(storage)?;
    }
    Ok(updated)
}

pub(super) fn add_team(db: &Connection, name: &str) -> Result<Team> {
    if !valid_repo(name) {
        return Err(Error::Invalid("invalid team name".into()));
    }
    if db
        .execute(
            "INSERT INTO teams(name) VALUES (?1) ON CONFLICT(name) DO NOTHING",
            [name],
        )
        .map_err(storage)?
        == 0
    {
        return Err(Error::Exists);
    }
    Ok(Team {
        name: name.into(),
        members: Vec::new(),
    })
}

pub(super) fn teams(db: &Connection) -> Result<Vec<Team>> {
    let mut stmt = db
        .prepare_cached(
            "SELECT t.name, m.member FROM teams t LEFT JOIN team_members m ON t.name = m.team
         ORDER BY t.name, m.member",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    let mut teams: Vec<Team> = Vec::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let name: String = row.get(0).map_err(storage)?;
        if teams.last().is_none_or(|team| team.name != name) {
            teams.push(Team {
                name,
                members: Vec::new(),
            });
        }
        if let Some(member) = row.get::<_, Option<String>>(1).map_err(storage)? {
            teams
                .last_mut()
                .expect("team added above")
                .members
                .push(member);
        }
    }
    Ok(teams)
}

pub(super) fn set_members(db: &Connection, name: &str, members: &[String]) -> Result<Team> {
    let exists: bool = db
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM teams WHERE name = ?1)",
            [name],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if !exists {
        return Err(Error::NotFound);
    }
    db.execute("DELETE FROM team_members WHERE team = ?1", [name])
        .map_err(storage)?;
    let mut add = db
        .prepare_cached(
            "INSERT INTO team_members (team, member) SELECT ?1, name FROM users
         WHERE name = ?2 ON CONFLICT DO NOTHING",
        )
        .map_err(storage)?;
    for member in members {
        if add.execute(params![name, member]).map_err(storage)? == 0 {
            return Err(Error::Invalid("unknown or duplicate team member".into()));
        }
    }
    let mut members = members.to_vec();
    members.sort_unstable();
    Ok(Team {
        name: name.into(),
        members,
    })
}

pub(super) fn grants(db: &Connection, repo: i64) -> Result<Vec<Grant>> {
    list(
        db,
        "SELECT CASE WHEN user_name IS NOT NULL THEN 'user' ELSE 'team' END,
                coalesce(user_name, team_name), role
           FROM repo_grants WHERE repo = ?1 ORDER BY 1, 2, 3",
        [repo],
        |r| {
            Ok(Grant {
                subject: r.get(0)?,
                name: r.get(1)?,
                role: r.get(2)?,
            })
        },
    )
}

pub(super) fn set_grants(db: &Connection, repo: i64, grants: &[Grant]) -> Result<Vec<Grant>> {
    db.execute("DELETE FROM repo_grants WHERE repo = ?1", [repo])
        .map_err(storage)?;
    let mut user = db
        .prepare_cached(
            "INSERT INTO repo_grants(repo, user_name, role) SELECT ?1, name, ?3 FROM users
         WHERE name = ?2 ON CONFLICT DO NOTHING",
        )
        .map_err(storage)?;
    let mut team = db
        .prepare_cached(
            "INSERT INTO repo_grants(repo, team_name, role) SELECT ?1, name, ?3 FROM teams
         WHERE name = ?2 ON CONFLICT DO NOTHING",
        )
        .map_err(storage)?;
    for grant in grants {
        access::validate_role(&grant.role)?;
        let stmt = match grant.subject.as_str() {
            "user" => &mut user,
            "team" => &mut team,
            _ => return Err(Error::Invalid("grant subject must be user or team".into())),
        };
        if stmt
            .execute(params![repo, grant.name, grant.role])
            .map_err(storage)?
            == 0
        {
            return Err(Error::Invalid("unknown subject or duplicate grant".into()));
        }
    }
    self::grants(db, repo)
}
