// SPDX-License-Identifier: AGPL-3.0-only
//! Each provider manages its own contributions. A local team edit cannot
//! adopt or erase them, and unlinking never changes local account status.
use super::{Database, access, list, storage};
use pkgpod_model::{
    Directory, DirectoryInput, DirectoryLink, DirectoryPreview, DirectoryScope, Error, Result,
    valid_repo,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

fn links(
    db: &Connection,
    provider: Option<&str>,
    user: Option<&str>,
) -> Result<Vec<DirectoryLink>> {
    let mut stmt = db
        .prepare_cached(
            "SELECT d.member,d.provider,d.subject,d.synced_at,d.rules,m.team
        FROM directory_links d LEFT JOIN directory_members m USING(provider,member)
        WHERE (?1 IS NULL OR d.provider=?1) AND (?2 IS NULL OR d.member=?2)
        ORDER BY d.provider,d.member,m.team",
        )
        .map_err(storage)?;
    let mut rows = stmt.query(params![provider, user]).map_err(storage)?;
    let mut result: Vec<DirectoryLink> = Vec::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let user: String = row.get(0).map_err(storage)?;
        let provider: String = row.get(1).map_err(storage)?;
        if result
            .last()
            .is_none_or(|d| d.user != user || d.provider != provider)
        {
            let rules: String = row.get(4).map_err(storage)?;
            result.push(DirectoryLink {
                user,
                provider,
                subject: row.get(2).map_err(storage)?,
                synced_at: row.get(3).map_err(storage)?,
                rules: serde_json::from_str(&rules).map_err(storage)?,
                teams: Vec::new(),
            });
        }
        if let Some(team) = row.get::<_, Option<String>>(5).map_err(storage)? {
            result.last_mut().expect("current link").teams.push(team);
        }
    }
    Ok(result)
}

type Names = BTreeSet<String>;

fn scopes(
    db: &Connection,
    user: &str,
    before: &Names,
    after: &Names,
) -> Result<Vec<DirectoryScope>> {
    // List the roles that would apply to an enabled account. Include direct
    // grants and other teams so overlapping grants remain visible.
    let mut stmt = db
        .prepare_cached(
            "SELECT r.name,g.team_name,g.role FROM repo_grants g
        JOIN repositories r ON r.id=g.repo
        WHERE (g.user_name=?1 OR g.team_name IS NOT NULL)
          AND NOT EXISTS(SELECT 1 FROM trash t WHERE t.repo=g.repo AND t.restored_at IS NULL)
        ORDER BY r.name,g.role",
        )
        .map_err(storage)?;
    let mut rows = stmt.query([user]).map_err(storage)?;
    let mut roles = BTreeMap::<String, (Names, Names)>::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let team: Option<String> = row.get(1).map_err(storage)?;
        let had = team.as_ref().is_none_or(|t| before.contains(t));
        let has = team.as_ref().is_none_or(|t| after.contains(t));
        if !had && !has {
            continue;
        }
        let sets = roles.entry(row.get(0).map_err(storage)?).or_default();
        let role: String = row.get(2).map_err(storage)?;
        if had {
            sets.0.insert(role.clone());
        }
        if has {
            sets.1.insert(role);
        }
    }
    Ok(roles
        .into_iter()
        .map(|(repo, (old, new))| DirectoryScope {
            repo,
            before: old.into_iter().collect(),
            after: new.into_iter().collect(),
        })
        .collect())
}

fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.trim() == value
        && !value.contains(char::is_control)
}

fn preview(db: &Connection, input: &DirectoryInput) -> Result<DirectoryPreview> {
    let DirectoryInput {
        action,
        provider,
        subject,
        user,
        groups,
        rules,
    } = input;
    let unlink = action == "unlink";
    if !valid_repo(user)
        || !label(provider)
        || !label(subject)
        || (!unlink && action != "sync")
        || (unlink && (!groups.is_empty() || !rules.is_empty()))
        || groups.len() > 512
        || rules.len() > 256
        || groups.iter().any(|g| !label(g))
    {
        return Err(Error::Invalid(
            "Expected a complete directory sync or explicit unlink".into(),
        ));
    }
    let (enabled, admin, revision) = db
        .query_row(
            "SELECT enabled,admin,revision FROM users CROSS JOIN directory_state
            WHERE name=?1 AND name NOT IN (SELECT name FROM service_accounts)",
            [user],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let previous = links(db, Some(provider), Some(user))?.pop();
    let assigned = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM directory_links
             WHERE provider=?1 AND subject=?2 AND member<>?3)",
            params![provider, subject, user],
            |r| r.get::<_, bool>(0),
        )
        .map_err(storage)?;
    if assigned
        || previous
            .as_ref()
            .is_some_and(|link| link.subject != *subject)
    {
        return Err(Error::Policy(
            "Unlink the existing directory account before reassignment".into(),
        ));
    }
    if unlink && previous.is_none() {
        return Err(Error::NotFound);
    }
    let mut mapped = Names::new();
    let mut checked = BTreeSet::new();
    let mut exists = db
        .prepare_cached("SELECT 1 FROM teams WHERE name=?1")
        .map_err(storage)?;
    for rule in rules {
        if !label(&rule.group)
            || !checked.insert((&rule.group, &rule.team))
            || !exists.exists([&rule.team]).map_err(storage)?
        {
            return Err(Error::Invalid(
                "Unknown team or invalid directory mapping".into(),
            ));
        }
        if groups.contains(&rule.group) {
            mapped.insert(rule.team.clone());
        }
    }
    let manual = list(
        db,
        "SELECT team FROM team_members WHERE member=?1 ORDER BY team",
        [user],
        |r| r.get(0),
    )?;
    let mut base: Names = manual.iter().cloned().collect();
    base.extend(list(
        db,
        "SELECT team FROM directory_members WHERE member=?1 AND provider<>?2",
        params![user, provider],
        |r| r.get::<_, String>(0),
    )?);
    let mut before = base.clone();
    if let Some(link) = &previous {
        before.extend(link.teams.iter().cloned());
    }
    let mut after = base;
    after.extend(mapped.iter().cloned());
    // Only the last enabled member leaving a team suspends its automation.
    let removed: Vec<_> = before.difference(&after).cloned().collect();
    let suspended = if enabled && !removed.is_empty() {
        list(
            db,
            "SELECT name,team_owner FROM service_accounts s
             WHERE enabled AND team_owner IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM all_members m JOIN users u ON u.name=m.member
                WHERE m.team=s.team_owner AND u.enabled AND m.member<>?1
             ) ORDER BY name",
            [user],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )?
        .into_iter()
        .filter_map(|(name, team)| removed.contains(&team).then_some(name))
        .collect()
    } else {
        Vec::new()
    };
    Ok(DirectoryPreview {
        suspended,
        input: input.clone(),
        previous,
        revision,
        enabled,
        admin,
        manual,
        managed: mapped.into_iter().collect(),
        added: after.difference(&before).cloned().collect(),
        removed,
        retained: before.intersection(&after).cloned().collect(),
        scopes: scopes(db, user, &before, &after)?,
    })
}

impl Directory for Database {
    fn oidc_account(&self, provider: &str) -> Result<Option<pkgpod_model::OidcAccount>> {
        self.read(|db| {
            let user = access::token_owner(db, &self.actor)?;
            db.query_row(
                "SELECT subject,last_login FROM directory_links WHERE provider=?1 AND member=?2",
                params![provider, user],
                |r| {
                    Ok(pkgpod_model::OidcAccount {
                        issuer: provider.to_owned(),
                        subject: r.get(0)?,
                        last_login: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(storage)
        })
    }
    fn directory_links(&self) -> Result<Vec<DirectoryLink>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            links(db, None, None)
        })
    }
    fn directory_preview(&self, input: &DirectoryInput) -> Result<DirectoryPreview> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            preview(db, input)
        })
    }
    fn directory_apply(&self, plan: &DirectoryPreview) -> Result<DirectoryPreview> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let input = &plan.input;
            if &preview(db, input)? != plan {
                return Err(Error::Policy(
                    "Directory state or grants changed. Preview again.".into(),
                ));
            }
            if input.action == "unlink" {
                db.execute(
                    "DELETE FROM directory_links WHERE provider=?1 AND member=?2",
                    params![input.provider, input.user],
                )
                .map_err(storage)?;
            } else {
                // Resync replaces assignments only. Keep the subject's login history
                // and active browser sessions until the operator unlinks it.
                db.execute(
                    "DELETE FROM directory_members WHERE provider=?1 AND member=?2",
                    params![input.provider, input.user],
                )
                .map_err(storage)?;
                db.execute(
                    "INSERT INTO directory_links(provider,subject,member,synced_at,rules)
                    VALUES(?1,?2,?3,unixepoch(),?4)
                    ON CONFLICT(provider,subject) DO UPDATE SET
                        synced_at=excluded.synced_at,rules=excluded.rules",
                    params![
                        input.provider,
                        input.subject,
                        input.user,
                        serde_json::to_string(&input.rules).map_err(storage)?
                    ],
                )
                .map_err(storage)?;
                let mut add = db
                    .prepare_cached(
                        "INSERT INTO directory_members(provider,member,team) VALUES(?1,?2,?3)",
                    )
                    .map_err(storage)?;
                for team in &plan.managed {
                    add.execute(params![input.provider, input.user, team])
                        .map_err(storage)?;
                }
            }
            super::services::suspend_unowned(db, &access::identify(db, &self.actor)?)?;
            db.execute("UPDATE directory_state SET revision=revision+1", [])
                .map_err(storage)?;
            Ok(plan.clone())
        })
    }
}

impl Database {
    /// The caller has verified the OIDC response. Resolve the exact subject at
    /// session creation, independently of the directory's team assignments.
    pub fn oidc_login(&self, issuer: &str, subject: &str, digest: &str, ttl: u32) -> Result<()> {
        self.write(|db| {
            let user: String = db
                .query_row(
                    "UPDATE directory_links SET last_login=unixepoch()
                 WHERE provider=?1 AND subject=?2 RETURNING member",
                    params![issuer, subject],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?
                .ok_or(Error::Unauthenticated)?;
            super::credentials::start_session(db, &user, digest, ttl)?;
            db.execute(
                "INSERT INTO oidc_sessions(digest,provider,subject) VALUES(?1,?2,?3)",
                params![digest, issuer, subject],
            )
            .map_err(storage)?;
            Ok(())
        })
    }
}
