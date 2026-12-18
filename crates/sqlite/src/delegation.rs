// SPDX-License-Identifier: AGPL-3.0-only
//! Server-side delegation. Re-read the ceiling and the owner in every transaction.
use crate::{Database, Head, access, storage};
use pkgpod_model::{self as m, Access, Actor, Decision, Delegation, DelegationInfo, Error, Result};
use rusqlite::{Connection, OptionalExtension, params};
use std::net::IpAddr;

pub(super) struct Cap {
    pub owner: String,
    pub policy: Delegation,
    pub ids: Vec<i64>,
    pub id: String,
}

fn invalid(msg: &str) -> Error {
    Error::Invalid(msg.into())
}
fn validate(p: &Delegation) -> Result<()> {
    if (p.audience != "mcp" && (!p.mcp_utc_hours.is_empty() || p.mcp_concurrency.is_some()))
        || p.mcp_utc_hours.len() > 24
        || p.mcp_utc_hours
            .iter()
            .enumerate()
            .any(|(i, h)| *h >= 24 || p.mcp_utc_hours[..i].contains(h))
        || p.mcp_concurrency.is_some_and(|n| !(1..=32).contains(&n))
    {
        return Err(invalid(
            "MCP only: choose distinct UTC hours 0-23 and concurrency 1-32",
        ));
    }
    if p.name.trim().is_empty()
        || p.name.len() > 96
        || p.name.chars().any(char::is_control)
        || !(60..=2592000).contains(&p.ttl_seconds)
        || p.idle_seconds > p.ttl_seconds
        || !(1..=32).contains(&p.repos.len())
        || p.prefixes.len() + p.packages.len() > 64
        || p.networks.len() > 16
        || p.upload_bytes > i64::MAX as u64
        || p.networks
            .iter()
            .any(|n| n.parse::<ipnet::IpNet>().is_err())
        || !matches!(p.audience.as_str(), "api" | "package" | "mcp")
    {
        return Err(invalid(
            "Check token name, audience, expiry, CIDRs and resource limits",
        ));
    }
    for list in [
        &p.publish_packages,
        &p.repos,
        &p.actions,
        &p.prefixes,
        &p.packages,
        &p.tools,
    ] {
        if list.len() > 64 || list.iter().enumerate().any(|(i, x)| list[..i].contains(x)) {
            return Err(invalid("Duplicate or excessive selectors"));
        }
    }
    if p.directories()?
        .iter()
        .any(|s| !m::valid_path(s) || s.len() > 4094)
    {
        return Err(invalid("Use a directory without a trailing slash"));
    }
    if p.has(m::APT_REFRESH)
        && (p.team.is_some()
            || p.service.is_some()
            || p.repos.len() != 1
            || !p.packages.is_empty()
            || p.prefixes.len() != 1
            || !matches!(
                p.prefixes[0].split('/').collect::<Vec<_>>().as_slice(),
                ["pool", _, _]
            )
            || p.publish_packages.is_empty()
            || p.publish_packages.iter().any(|s| !s.starts_with("deb:")))
    {
        return Err(invalid(
            "APT refresh needs a personal API token, one repository, one pool/component/suite directory and deb package selectors",
        ));
    }
    if !p.publish_packages.is_empty()
        && (p.audience != "api"
            || !p.has(m::CREATE)
            || p.actions.iter().any(|op| {
                !matches!(
                    op.as_str(),
                    m::READ | m::DOWNLOAD | m::CREATE | m::APT_REFRESH
                )
            })
            || p.publish_packages.iter().any(|item| {
                let mut parts = item.split(':');
                let format = parts.next().unwrap_or_default();
                let valid = |s: &str| {
                    !s.is_empty()
                        && s.len() <= 255
                        && s.bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"-._+".contains(&c))
                };
                !matches!(format, "deb" | "rpm" | "pypi" | "cargo" | "helm")
                    || !parts.next().is_some_and(valid)
                    || parts
                        .next()
                        .is_some_and(|a| !matches!(format, "deb" | "rpm") || !valid(a))
                    || parts.next().is_some()
            }))
    {
        return Err(invalid(
            "Package identity limits require API create-only access and format:name[:architecture]",
        ));
    }
    if !p.has(m::READ)
        || p.actions.iter().any(|a| !m::ACTIONS.contains(&a.as_str()))
        || (!p.directories()?.is_empty()
            && [m::COMPARE, m::PLAN, m::APPLY].iter().any(|a| p.has(a)))
        || (p.audience == "mcp") != !p.tools.is_empty()
        || p.tools
            .iter()
            .any(|t| !m::tool_permission(t).is_some_and(|a| p.has(a)))
        || (p.audience == "mcp"
            && p.actions
                .iter()
                .any(|a| !matches!(a.as_str(), m::READ | m::COMPARE | m::PLAN | m::APPLY)))
        || (p.audience == "package"
            && (!p.has(m::DOWNLOAD)
                || [m::DELETE, m::COMPARE, m::PLAN, m::APPLY]
                    .iter()
                    .any(|a| p.has(a))))
    {
        return Err(invalid(
            "Choose artifact.read and compatible actions, targets and MCP tools. Package clients also require artifact.download",
        ));
    }
    Ok(())
}

fn active(db: &Connection, p: &Delegation, owner: &str) -> Result<()> {
    if let Some(service) = &p.service {
        let ok: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM service_status
             WHERE name=? AND state='active' AND team_owner IS ?)",
                params![service, p.team],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !ok || owner != service {
            return Err(Error::Forbidden);
        }
    } else if let Some(team) = &p.team {
        let member: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM all_members WHERE team=? AND member=?)",
                params![team, owner],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !member {
            return Err(Error::Forbidden);
        }
    }
    Ok(())
}

pub(super) fn load(db: &Connection, digest: &str) -> Result<Cap> {
    let (owner, raw, ids, id): (String, String, String, String) = db
        .query_row(
            "SELECT s.owner,d.policy,d.repo_ids,s.token_id
         FROM delegations d JOIN sessions s USING(digest) JOIN users u ON u.name=s.owner
         WHERE d.digest=? AND u.enabled AND s.expires_at>unixepoch()
           AND (json_extract(d.policy,'$.idle_seconds')=0 OR
             coalesce(d.last_used,d.created)+json_extract(d.policy,'$.idle_seconds')>unixepoch())",
            [digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::Unauthenticated)?;
    let policy = serde_json::from_str(&raw).map_err(storage)?;
    active(db, &policy, &owner)?;
    Ok(Cap {
        owner,
        policy,
        ids: serde_json::from_str(&ids).map_err(storage)?,
        id,
    })
}

fn live(db: &Connection, c: &Cap, repo: i64, prefix: Option<&str>) -> Result<Access> {
    let mut a = access::for_user(db, &c.owner, repo)?;
    if let Some(dir) = prefix {
        add_paths(db, &mut a, repo, &c.owner, false, dir)?;
    }
    if let Some(team) = &c.policy.team {
        let mut t = access::none();
        let mut q = db
            .prepare_cached("SELECT role FROM repo_grants WHERE team_name=? AND repo=?")
            .map_err(storage)?;
        for role in q
            .query_map(params![team, repo], |r| r.get::<_, String>(0))
            .map_err(storage)?
        {
            access::add_role(&mut t, &role.map_err(storage)?)?;
        }
        if let Some(dir) = prefix {
            add_paths(db, &mut t, repo, team, true, dir)?;
        }
        a.read &= t.read;
        a.publish &= t.publish;
        a.maintain &= t.maintain;
        a.release &= t.release;
    }
    Ok(a)
}
fn add_paths(
    db: &Connection,
    a: &mut Access,
    repo: i64,
    subject: &str,
    team: bool,
    dir: &str,
) -> Result<()> {
    let mut stmt = db
        .prepare_cached(if team {
            "SELECT prefix,role FROM path_grants WHERE subject='team' AND name=? AND repo=?"
        } else {
            "SELECT prefix,role FROM file_roles WHERE member=? AND repo=?"
        })
        .map_err(storage)?;
    for row in stmt
        .query_map(params![subject, repo], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(storage)?
    {
        let (prefix, role) = row.map_err(storage)?;
        if dir == prefix
            || dir
                .strip_prefix(&prefix)
                .is_some_and(|s| s.starts_with('/'))
        {
            access::add_role(a, &role)?;
        }
    }
    Ok(())
}
pub(super) fn apt_target(db: &Connection, c: &Cap, repo: i64) -> Result<Option<m::Distribution>> {
    if !c.policy.has(m::APT_REFRESH)
        || !c.bound(db, repo)?
        || !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE name=? AND enabled AND admin)",
                [&c.owner],
                |r| r.get::<_, bool>(0),
            )
            .map_err(storage)?
        || access::for_user(db, &c.owner, repo)?.approval_required
        || crate::sources::is_source(db, repo)?
    {
        return Ok(None);
    }
    let Some(release) = crate::distribution::current(db, repo)? else {
        return Ok(None);
    };
    let config = &release.config;
    if config.format != "deb"
        || !config.apt_suites().any(|suite| {
            config
                .components
                .iter()
                .any(|component| c.policy.prefixes[0] == format!("pool/{component}/{suite}"))
        })
    {
        return Ok(None);
    }
    Ok(Some(release))
}
fn permits(a: &Access, op: &str) -> bool {
    match op {
        m::CREATE | m::OVERWRITE => a.publish,
        m::DELETE => a.maintain,
        m::PLAN | m::APPLY => a.release,
        m::READ | m::DOWNLOAD | m::COMPARE => a.read,
        _ => false,
    }
}
impl Cap {
    pub(super) fn bound(&self, db: &Connection, repo: i64) -> Result<bool> {
        let Some(i) = self.ids.iter().position(|id| *id == repo) else {
            return Ok(false);
        };
        Ok(!crate::recycle::hidden(db, repo)?
            && db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM repositories WHERE id=? AND name=?)",
                    params![repo, self.policy.repos[i]],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(storage)?)
    }
    pub fn rights(&self, db: &Connection, repo: i64) -> Result<Access> {
        let p = &self.policy;
        if !self.bound(db, repo)? || !p.directories()?.is_empty() {
            return Ok(access::none());
        }
        let a = live(db, self, repo, None)?;
        Ok(Access {
            read: a.read,
            publish: a.publish && (p.has(m::CREATE) || p.has(m::OVERWRITE) || p.has(m::DELETE)),
            maintain: a.maintain && p.has(m::DELETE),
            release: a.release && (p.has(m::PLAN) || p.has(m::APPLY)),
            approval_required: a.approval_required || p.has(m::APPLY) || p.has(m::PLAN),
            ..access::none()
        })
    }
    pub fn dirs(&self, db: &Connection, repo: i64) -> Result<Vec<(String, bool, bool)>> {
        let mut out = vec![];
        if self.bound(db, repo)? {
            for dir in self.policy.directories()? {
                let a = live(db, self, repo, Some(&dir))?;
                if a.read {
                    out.push((
                        format!("{dir}/"),
                        a.publish
                            && (self.policy.has(m::CREATE)
                                || self.policy.has(m::OVERWRITE)
                                || self.policy.has(m::DELETE)),
                        a.maintain && self.policy.has(m::DELETE),
                    ));
                }
            }
        }
        Ok(out)
    }
    fn decisions(&self, db: &Connection) -> Result<Vec<Decision>> {
        let mut out = vec![];
        let dirs = self.policy.directories()?;
        let paths = if dirs.is_empty() {
            vec![None]
        } else {
            dirs.into_iter().map(Some).collect()
        };
        for (name, &repo) in self.policy.repos.iter().zip(&self.ids) {
            for path in &paths {
                let a = live(db, self, repo, path.as_deref())?;
                let bound = self.bound(db, repo)?;
                for &op in m::ACTIONS {
                    let reason = if !self.policy.has(op) {
                        "token"
                    } else if !bound {
                        "repository"
                    } else if op == m::APT_REFRESH {
                        if apt_target(db, self, repo)?.is_some() {
                            "allowed"
                        } else {
                            "owner_or_target"
                        }
                    } else if !permits(&a, op) {
                        "owner_or_team"
                    } else {
                        "allowed"
                    };
                    out.push(Decision {
                        repo: name.clone(),
                        action: op.into(),
                        path: path.clone(),
                        allowed: reason == "allowed",
                        reason: reason.into(),
                    });
                }
            }
        }
        Ok(out)
    }
}

pub(super) fn require_operation(db: &Connection, actor: &Actor, action: &str) -> Result<()> {
    if let Actor::Delegated(digest) = actor
        && !load(db, digest)?.policy.has(action)
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

pub(super) fn publication(
    db: &Connection,
    actor: &Actor,
    repo: i64,
    op: &m::Publish,
) -> Result<()> {
    let Actor::Delegated(d) = actor else {
        return Ok(());
    };
    let c = load(db, d)?;
    let mut bytes = 0_u64;
    if !op.delete.is_empty() && !c.policy.has(m::DELETE) {
        return Err(Error::Forbidden);
    }
    let mut exists = db
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM working_entries
         WHERE repo=? AND path=? AND sha256 IS NOT NULL)",
        )
        .map_err(storage)?;
    for file in &op.put {
        let prev: bool = exists
            .query_row(params![repo, file.path], |r| r.get(0))
            .map_err(storage)?;
        if !c.policy.has(if prev { m::OVERWRITE } else { m::CREATE }) {
            return Err(Error::Forbidden);
        }
        bytes = bytes.checked_add(file.size).ok_or(Error::Forbidden)?;
    }
    let changed = db
        .execute(
            "UPDATE delegations SET published=published+?1
        WHERE digest=?2 AND (?3=0 OR published<=?3-?1)",
            params![bytes, d, c.policy.upload_bytes],
        )
        .map_err(storage)?;
    if changed != 1 {
        return Err(Error::Forbidden);
    }
    event(
        db,
        &c,
        "published",
        "",
        &format!("repo:{repo} request:{}", op.request_id),
    )?;
    Ok(())
}

fn prepare(db: &Connection, actor: &Actor, p: Delegation) -> Result<Cap> {
    validate(&p)?;
    if p.has(m::APT_REFRESH) {
        access::require_admin(db, actor)?;
    }
    let mut owner = access::token_owner(db, actor)?;
    if let Some(service) = &p.service {
        access::require_admin(db, actor)?;
        owner = service.clone();
        let ok: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM service_status WHERE name=?1
              AND expires_at>=unixepoch()+?2 AND (kind<>'ci' OR ?2<=3600))",
                params![service, p.ttl_seconds],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !ok {
            return Err(invalid("Check service expiry and CI lifetime"));
        }
    }
    active(db, &p, &owner)?;
    let mut ids = vec![];
    for repo in &p.repos {
        let id = Head::lookup(db, repo)?.id;
        crate::groups::require_regular(db, id)?;
        ids.push(id);
    }
    Ok(Cap {
        policy: p,
        owner,
        ids,
        id: String::new(),
    })
}
fn event(db: &Connection, c: &Cap, kind: &str, peer: &str, operation: &str) -> Result<()> {
    db.execute(
        "INSERT INTO delegation_events(token_id,owner,event,peer,operation) VALUES(?,?,?,?,?)",
        params![c.id, c.owner, kind, peer, operation],
    )
    .map_err(storage)?;
    Ok(())
}
fn insert(db: &Connection, mut c: Cap, digest: &str, by: &str) -> Result<i64> {
    if c.decisions(db)?
        .iter()
        .any(|r| !r.allowed && r.reason != "token")
    {
        return Err(Error::Forbidden);
    }
    db.execute(
        "DELETE FROM sessions WHERE digest IN (
           SELECT digest FROM sessions WHERE expires_at<=unixepoch() ORDER BY expires_at LIMIT 128)",
        []
    ).map_err(storage)?;
    // The anchor satisfies the existing session constraints. Only the delegation
    // path can resolve this digest, and it uses the complete bound ID list.
    let (id, expiry) = db
        .query_row(
            "INSERT INTO sessions(digest,owner,token_id,repo,role,expires_at)
         VALUES(?,?,lower(hex(randomblob(16))),?,'reader',unixepoch()+?)
         RETURNING token_id,expires_at",
            params![digest, c.owner, c.ids[0], c.policy.ttl_seconds],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(storage)?;
    c.id = id;
    db.execute(
        "INSERT INTO delegations(digest,policy,repo_ids) VALUES(?,?,?)",
        params![
            digest,
            serde_json::to_string(&c.policy).map_err(storage)?,
            serde_json::to_string(&c.ids).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    event(db, &c, "issued", "", by)?;
    Ok(expiry)
}
fn owned(db: &Connection, actor: &Actor, id: &str) -> Result<String> {
    let owner = access::token_owner(db, actor)?;
    let admin = access::session(db, actor)?.admin;
    db.query_row(
        "SELECT digest FROM delegations JOIN sessions USING(digest)
         WHERE token_id=? AND (owner=? OR (? AND owner IN (SELECT name FROM service_accounts)))",
        params![id, owner, admin],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::NotFound)
}
impl m::Delegations for Database {
    fn preview_delegation(&self, p: Delegation) -> Result<Vec<Decision>> {
        self.read(|db| prepare(db, &self.actor, p)?.decisions(db))
    }
    fn issue_delegation(&self, p: Delegation, digest: &str) -> Result<i64> {
        self.write(|db| {
            insert(
                db,
                prepare(db, &self.actor, p)?,
                digest,
                &access::identify(db, &self.actor)?,
            )
        })
    }
    fn delegation_permissions(&self, id: &str) -> Result<Vec<Decision>> {
        self.read(|db| load(db, &owned(db, &self.actor, id)?)?.decisions(db))
    }
    fn delegations(&self) -> Result<Vec<DelegationInfo>> {
        self.read(|db| {
            let owner=access::token_owner(db,&self.actor)?;
            let admin=access::session(db,&self.actor)?.admin;
            let mut stmt=db.prepare(
                "SELECT s.token_id,s.owner,d.policy,s.expires_at,d.last_used,d.last_ip,d.published
                 FROM sessions s JOIN delegations d USING(digest)
                 WHERE (s.owner=? OR (? AND s.owner IN (SELECT name FROM service_accounts)))
                    AND s.expires_at>unixepoch()
                    AND (json_extract(d.policy,'$.idle_seconds')=0 OR
                        coalesce(d.last_used,d.created)+json_extract(d.policy,'$.idle_seconds')>unixepoch())
                 ORDER BY s.expires_at,s.token_id"
            ).map_err(storage)?;
            let mut rows=stmt.query(params![owner,admin]).map_err(storage)?;
            let mut out=vec![];
            while let Some(r)=rows.next().map_err(storage)?{
                let raw:String=r.get(2).map_err(storage)?;
                out.push(DelegationInfo{
                    id:r.get(0).map_err(storage)?,
                    owner:r.get(1).map_err(storage)?,
                    policy:serde_json::from_str(&raw).map_err(storage)?,
                    expires_at:r.get(3).map_err(storage)?,
                    last_used:r.get(4).map_err(storage)?,
                    last_ip:r.get(5).map_err(storage)?,
                    published_bytes:r.get(6).map_err(storage)?
                });
            }
            Ok(out)
        })
    }
    fn revoke_delegation(&self, id: &str, family: bool) -> Result<()> {
        self.write(|db| {
            let d = owned(db, &self.actor, id)?;
            if family {
                // Follow only server-created rotation links, always within the same owner.
                db.execute("WITH RECURSIVE family(id) AS (
                  VALUES(?1) UNION SELECT e.operation FROM delegation_events e JOIN family f ON e.token_id=f.id
                  WHERE e.event IN ('predecessor','successor') AND e.owner=(SELECT owner FROM sessions WHERE digest=?2))
                  DELETE FROM sessions WHERE owner=(SELECT owner FROM sessions WHERE digest=?2)
                  AND token_id IN (SELECT id FROM family) AND digest IN (SELECT digest FROM delegations)",params![id,d]).map_err(storage)?;
            }else{db.execute("DELETE FROM sessions WHERE digest=?", [d]).map_err(storage)?;}
            Ok(())
        })
    }
    // Apply a subtraction to the latest policy inside the writer. A stale UI
    // can never restore a permission another operator has already removed.
    fn reduce_delegation(&self, id: &str, remove: m::Reduction) -> Result<Vec<Decision>> {
        self.write(|db| {
            let digest = owned(db, &self.actor, id)?;
            let mut cap = load(db, &digest)?;
            let p = &mut cap.policy;
            for (requested, current) in [
                (&remove.actions, &p.actions),
                (&remove.tools, &p.tools),
                (&remove.repos, &p.repos),
            ] {
                if requested.iter().any(|v| !current.contains(v)) {
                    return Err(invalid(
                        "Only existing grants can be removed. Refresh the token details.",
                    ));
                }
            }
            if remove.repos.is_empty() && remove.actions.is_empty() && remove.tools.is_empty() {
                return Err(invalid("Select at least one permission to remove"));
            }
            p.actions.retain(|v| !remove.actions.contains(v));
            p.tools.retain(|v| {
                !remove.tools.contains(v)
                    && m::tool_permission(v).is_some_and(|a| p.actions.iter().any(|op| op == a))
            });
            if !p.has(m::CREATE) {
                p.publish_packages.clear();
                p.actions.retain(|op| op != m::APT_REFRESH);
            }
            let retained: Vec<_> = p
                .repos
                .drain(..)
                .zip(cap.ids.drain(..))
                .filter(|(name, _)| !remove.repos.contains(name))
                .collect();
            (p.repos, cap.ids) = retained.into_iter().unzip();
            validate(p)?;
            db.execute(
                "UPDATE delegations SET policy=?,repo_ids=? WHERE digest=?",
                params![
                    serde_json::to_string(p).map_err(storage)?,
                    serde_json::to_string(&cap.ids).map_err(storage)?,
                    digest
                ],
            )
            .map_err(storage)?;
            db.execute(
                "UPDATE sessions SET repo=? WHERE digest=?",
                params![cap.ids[0], digest],
            )
            .map_err(storage)?;
            event(
                db,
                &cap,
                "restricted",
                "",
                &access::identify(db, &self.actor)?,
            )?;
            cap.decisions(db)
        })
    }

    fn rotate_delegation(&self, id: &str, digest: &str, grace: u32) -> Result<i64> {
        self.write(|db| {
            if grace > 3600 {
                return Err(invalid("Grace period cannot exceed one hour"));
            }
            let d = owned(db, &self.actor, id)?;
            let c = load(db, &d)?;
            let new = prepare(db, &self.actor, c.policy.clone())?;
            if c.ids != new.ids {
                return Err(Error::Forbidden);
            }
            let expires = insert(db, new, digest, &access::identify(db, &self.actor)?)?;
            let successor = load(db, digest)?;
            event(db, &c, "successor", "", &successor.id)?;
            event(db, &successor, "predecessor", "", &c.id)?;
            event(db, &c, "rotated", "", &access::identify(db, &self.actor)?)?;
            db.execute(
                "UPDATE sessions SET expires_at=min(expires_at,unixepoch()+?) WHERE digest=?",
                params![grace, d],
            )
            .map_err(storage)?;
            Ok(expires)
        })
    }
    fn delegation_history(&self, id: &str) -> Result<Vec<m::DelegationEvent>> {
        self.read(|db| {
            let owner = access::token_owner(db, &self.actor)?;
            let admin = access::session(db, &self.actor)?.admin;
            let mut stmt = db
                .prepare_cached(
                    "SELECT event,at,peer,operation FROM delegation_events
                 WHERE token_id=? AND (owner=? OR ?) ORDER BY seq DESC LIMIT 100",
                )
                .map_err(storage)?;
            stmt.query_map(params![id, owner, admin], |r| {
                Ok(m::DelegationEvent {
                    event: r.get(0)?,
                    at: r.get(1)?,
                    peer: r.get(2)?,
                    operation: r.get(3)?,
                })
            })
            .map_err(storage)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage)
        })
    }
}

impl Database {
    /// Log an admitted RPC tool by canonical name, without arguments or credentials.
    pub fn record_tool(&self, tool: &str) -> Result<()> {
        let Actor::Delegated(digest) = &self.actor else {
            return Err(Error::Forbidden);
        };
        self.write(|db| {
            let c = load(db, digest)?;
            if c.policy.audience != "mcp" || !c.policy.tools.iter().any(|t| t == tool) {
                return Err(Error::Forbidden);
            }
            if c.policy.requests_per_minute>0 && db.execute(
                "UPDATE delegations SET hits=CASE WHEN window=unixepoch()/60 THEN hits+1 ELSE 1 END,
                 window=unixepoch()/60 WHERE digest=?1 AND (window<>unixepoch()/60 OR hits<?2)",
                 params![digest,c.policy.requests_per_minute]).map_err(storage)?!=1 {
                 return Err(Error::RateLimited);
            }
            event(db, &c, "tool", "", tool)
        })
    }
    /// Only the canonical operation and HTTP result are retained. Never log a URI or body.
    pub fn record_response(&self, digest: &str, operation: &str, status: u16) -> Result<()> {
        self.write(|db|{
          let c=load(db,digest)?;
          let kind=match status {401|403=>"denied",200..=399=>"response",_=>"failed"};
          event(db,&c,kind,"",&format!("{operation} HTTP {status}"))?;
          db.execute("DELETE FROM delegation_events WHERE seq IN (SELECT seq FROM delegation_events WHERE token_id=? AND event NOT IN ('predecessor','successor') ORDER BY seq DESC LIMIT 16 OFFSET 256)",[&c.id]).map_err(storage)?;
          Ok(())
        })
    }
    pub fn admit_delegation(
        &self,
        digest: &str,
        channel: &str,
        action: &str,
        ip: IpAddr,
    ) -> Result<Delegation> {
        self.write(|db| {
            let c = load(db, digest)?;
            let p = &c.policy;
            if !p.mcp_utc_hours.is_empty(){
                let hour=db.query_row("SELECT (unixepoch()/3600)%24",[],|r|r.get::<_,u8>(0)).map_err(storage)?;
                if !p.mcp_utc_hours.contains(&hour){return Err(Error::Forbidden);}
            }
            let network = p.networks.is_empty()
                || p.networks
                    .iter()
                    .any(|n| n.parse::<ipnet::IpNet>().is_ok_and(|net| net.contains(&ip)));
            let allowed = match action {
                "publish" => p.has(m::CREATE) || p.has(m::OVERWRITE) || p.has(m::DELETE),
                "stage" => p.has(m::CREATE) || p.has(m::OVERWRITE),
                "inspect_plan" => p.has(m::PLAN) || p.has(m::APPLY),
                _ => p.has(action),
            };
            if p.audience != channel || !network || !allowed {
                return Err(Error::Forbidden);
            }
            let peer = ip.to_string();
            // The MCP transport also carries initialization, discovery and notifications.
            // Charge its tool budget only in record_tool, after authentication.
            let changed = if channel=="mcp" {
                db.execute("UPDATE delegations SET last_ip=?,last_used=unixepoch() WHERE digest=?",params![peer,digest]).map_err(storage)?
            } else {db
                .execute(
                    "UPDATE delegations SET last_ip=?1,last_used=unixepoch(),
                   hits=CASE WHEN window=unixepoch()/60 THEN hits+1 ELSE 1 END,
                   window=unixepoch()/60
                 WHERE digest=?2 AND (?3=0 OR window<>unixepoch()/60 OR hits<?3)",
                    params![peer, digest, p.requests_per_minute],
                )
                .map_err(storage)?};
            if changed != 1 {
                return Err(Error::RateLimited);
            }
            event(db, &c, "admitted", &peer, action)?;
            db.execute(
                "DELETE FROM delegation_events WHERE seq IN (
                  SELECT seq FROM delegation_events WHERE token_id=? AND event NOT IN ('predecessor','successor')
                    ORDER BY seq DESC LIMIT 16 OFFSET 256)",
                [&c.id],
            )
            .map_err(storage)?;
            Ok(c.policy)
        })
    }
}
