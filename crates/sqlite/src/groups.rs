// SPDX-License-Identifier: AGPL-3.0-only
//! Freeze a compiled group, its source references, the working snapshot and
//! its public release in one transaction. The public index is prepared before
//! we acquire the SQLite writer, so member eligibility must be checked here.

use std::collections::{HashMap, HashSet};

use pkgpod_model::{Entry, Error, Group, GroupInput, Groups, Result, valid_path, valid_repo};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{Database, Head, access, distribution, publish, storage};

pub(super) fn is_group(db: &Connection, repo: i64) -> Result<bool> {
    db.query_row(
        "SELECT is_group FROM repositories WHERE id = ?1",
        [repo],
        |r| r.get(0),
    )
    .map_err(storage)
}

pub(super) fn require_regular(db: &Connection, repo: i64) -> Result<()> {
    if is_group(db, repo)? {
        return Err(Error::Forbidden);
    }
    Ok(())
}

pub(super) fn load(db: &Connection, repo: i64, version: u64) -> Result<Group> {
    let manifest: String = db
        .query_row(
            "SELECT manifest FROM group_versions WHERE repo = ?1 AND version = ?2",
            params![repo, version],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    serde_json::from_str(&manifest).map_err(storage)
}

fn destination(db: &Connection, input: &GroupInput) -> Result<Head> {
    if !valid_repo(&input.name) {
        return Err(Error::Invalid("invalid group name".into()));
    }
    match Head::lookup(db, &input.name) {
        Ok(head) if !is_group(db, head.id)? => Err(Error::Exists),
        Err(Error::NotFound) if input.config.version != 0 => Err(Error::Conflict(0)),
        Err(Error::NotFound) => {
            let id = db
                .query_row(
                    "INSERT INTO repositories(name, is_group) VALUES (?1, 1) ON CONFLICT(name) DO NOTHING RETURNING id",
                    [&input.name],
                    |r| r.get(0),
                )
                .optional().map_err(storage)?.ok_or(Error::Exists)?;
            Ok(Head {
                id,
                number: 0,
                latest: 0,
            })
        }
        result => result,
    }
}

pub(super) fn canonical(input: &GroupInput) -> GroupInput {
    let mut input = input.clone();
    input.members.sort_unstable_by(|a, b| a.repo.cmp(&b.repo));
    input
        .preferred
        .sort_unstable_by(|a, b| a.package.cmp(&b.package));
    input
}

fn sources<'a>(db: &Connection, input: &'a GroupInput) -> Result<HashMap<&'a str, (i64, u64)>> {
    input.validate_membership()?;
    // The live source is a routing decision, not a snapshot dependency.
    // Recheck its eligibility in the same transaction that publishes it.
    if !input.live_proxy.is_empty() {
        crate::registry_cache::maven_proxy(db, &input.live_proxy)?;
    }
    if !input.write_target.is_empty() {
        let target = Head::lookup(db, &input.write_target)?;
        if crate::sources::is_source(db, target.id)? {
            return Err(Error::Invalid("Write target must be hosted".into()));
        }
        crate::standards::require_active(db, target.id)?;
    }
    let mut members = HashMap::new();
    let mut remaining = 10_000;
    for member in &input.members {
        let head = Head::lookup(db, &member.repo)?;
        require_regular(db, head.id)?;
        if member.version == 0
            || members
                .insert(member.repo.as_str(), (head.id, member.version))
                .is_some()
        {
            return Err(Error::Invalid(
                "duplicate member or unpinned version".into(),
            ));
        }
        head.resolve(db, Some(member.version))?;
        let protected: bool = db
            .query_row(
                "SELECT approval_required FROM repositories WHERE id = ?1",
                [head.id],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if protected {
            return Err(Error::Forbidden);
        }
        let count: i32 = db
            .query_row(
                "SELECT count(*) FROM (SELECT 1 FROM entries
             WHERE repo = ?1 AND version <= ?2 AND (until IS NULL OR until > ?2)
             AND sha256 IS NOT NULL LIMIT ?3)",
                params![head.id, member.version, remaining + 1],
                |r| r.get(0),
            )
            .map_err(storage)?;
        remaining -= count;
        if remaining < 0 {
            return Err(Error::Invalid("group exceeds 10000 source files".into()));
        }
    }
    Ok(members)
}

fn validate(
    db: &Connection,
    group: &Group,
    sources: &HashMap<&str, (i64, u64)>,
    entries: &[Entry],
) -> Result<()> {
    let input = &group.preview.input;
    let mut config = input.config.clone();
    config.version += 1;
    if group.distribution.repo != input.name || group.distribution.config != config {
        return Err(Error::Invalid("group and release differ".into()));
    }
    let mut lookup = db
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM entries WHERE repo = ?1 AND path = ?2
         AND version <= ?3 AND (until IS NULL OR until > ?3) AND sha256 = ?4 AND size = ?5)",
        )
        .map_err(storage)?;
    let public: HashMap<_, _> = entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let mut paths = HashSet::new();
    let by_path = !matches!(config.format.as_str(), "deb" | "rpm");
    for choice in &group.preview.choices {
        let selected = choice
            .selected
            .as_ref()
            .ok_or(Error::Conflict(input.config.version))?;
        if !valid_path(&choice.path)
            || !paths.insert(&choice.path)
            || !choice.candidates.contains(selected)
        {
            return Err(Error::Invalid(
                "invalid or duplicate group selection".into(),
            ));
        }
        for source in &choice.candidates {
            if by_path && (choice.path != source.file.path || choice.package != choice.path) {
                return Err(Error::Invalid(
                    "group must preserve the exact input path".into(),
                ));
            }
            let Some(&(repo, version)) = sources.get(source.repo.as_str()) else {
                return Err(Error::Invalid("origin is not a member".into()));
            };
            let valid: bool = lookup
                .query_row(
                    params![
                        repo,
                        source.file.path,
                        version,
                        source.file.sha256,
                        source.file.size
                    ],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if version != source.version || !valid {
                return Err(Error::Invalid("origin differs from pinned member".into()));
            }
        }
        let path = if config.prefix.is_empty() {
            choice.path.clone()
        } else {
            format!("{}/{}", config.prefix, choice.path)
        };
        if !public.get(path.as_str()).is_some_and(|entry| {
            entry.sha256 == selected.file.sha256 && entry.size == selected.file.size
        }) {
            return Err(Error::Invalid(
                "selected content missing in public release".into(),
            ));
        }
    }
    Ok(())
}

fn save_provenance(
    db: &Connection,
    repo: i64,
    group: &Group,
    members: HashMap<&str, (i64, u64)>,
) -> Result<()> {
    let release = &group.distribution;
    let version = release.config.version;
    let json = serde_json::to_string(group).map_err(storage)?;
    db.execute(
        "INSERT INTO group_versions(repo, version, generation, manifest)
         VALUES (?1, ?2, ?3, ?4)",
        params![repo, version, release.generation, json],
    )
    .map_err(storage)?;
    let mut pin = db
        .prepare_cached(
            "INSERT INTO group_members(repo, version, member, source_version)
         VALUES (?1, ?2, ?3, ?4)",
        )
        .map_err(storage)?;
    for (member, source_version) in members.values() {
        pin.execute(params![repo, version, member, source_version])
            .map_err(storage)?;
    }
    Ok(())
}

pub(super) fn publish_in(
    db: &Connection,
    actor: &pkgpod_model::Actor,
    group: &Group,
    entries: &[Entry],
) -> Result<Group> {
    access::require_admin(db, actor)?;
    let input = &group.preview.input;
    let head = destination(db, input)?;
    let base = input.config.version;
    if base < head.number {
        // A response may have been lost even if newer versions exist.
        let prior = load(db, head.id, base + 1)?;
        if canonical(&prior.preview.input) == canonical(input) {
            return Ok(prior);
        }
    }
    if base != head.number || group.preview.conflicts != 0 {
        return Err(Error::Conflict(head.number));
    }
    let release = &group.distribution;
    let members = sources(db, input)?;
    validate(db, group, &members, entries)?;
    let shared = distribution::validate(&release.config, entries)?;
    let requester = access::identify(db, actor)?;
    let repo = head.id;
    publish::group(db, head, group, &requester)?;
    distribution::store(db, repo, release, entries, &shared)?;
    save_provenance(db, repo, group, members)?;
    Ok(group.clone())
}

mod upload;

impl Groups for Database {
    fn project_upload(
        &self,
        name: &str,
        op: &pkgpod_model::GroupUpload,
    ) -> Result<(GroupInput, Option<pkgpod_model::Snapshot>)> {
        self.read(|db| upload::project(db, &self.actor, name, op))
    }

    fn commit_upload(
        &self,
        group: &Group,
        entries: &[Entry],
        op: &pkgpod_model::GroupUpload,
    ) -> Result<Group> {
        self.write(|db| upload::commit(db, &self.actor, group, entries, op))
    }

    fn publish_group(&self, group: &Group, entries: &[Entry]) -> Result<Group> {
        self.write(|db| publish_in(db, &self.actor, group, entries))
    }

    fn group(&self, name: &str, version: Option<u64>) -> Result<Group> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let head = Head::lookup(db, name)?;
            load(db, head.id, head.resolve(db, version)?)
        })
    }

    fn groups(&self) -> Result<Vec<Group>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let mut stmt = db
                .prepare_cached(
                    "SELECT g.manifest FROM repositories r JOIN group_versions g
                 ON g.repo = r.id AND g.version = r.head ORDER BY r.name",
                )
                .map_err(storage)?;
            let mut rows = stmt.query([]).map_err(storage)?;
            let mut result = Vec::new();
            while let Some(row) = rows.next().map_err(storage)? {
                let manifest: String = row.get(0).map_err(storage)?;
                result.push(serde_json::from_str(&manifest).map_err(storage)?);
            }
            Ok(result)
        })
    }
}
