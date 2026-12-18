// SPDX-License-Identifier: AGPL-3.0-only

use pkgpod_model::{
    Change, Entry, Error, FileMatch, Plan, PlanInput, Preview, ProfileInput, Publish, Repo,
    Repository, RepositoryContext, RepositoryProfile, Result, Revision, Rollback, SearchMode,
    Snapshot, Version,
};
use rusqlite::{Connection, OptionalExtension, Params, Row, params};

use crate::{Database, Head, access, plans, storage};

pub(super) fn rows<T>(
    db: &Connection,
    sql: &str,
    params: impl Params,
    map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    db.prepare_cached(sql)
        .map_err(storage)?
        .query_map(params, map)
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)
}

pub(super) fn entry(row: &Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        path: row.get(0)?,
        sha256: row.get(1)?,
        size: row.get(2)?,
    })
}

fn maybe_entry(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<Entry>> {
    Ok(match row.get(column)? {
        Some(sha256) => Some(Entry {
            path: row.get(0)?,
            sha256,
            size: row.get(column + 1)?,
        }),
        None => None,
    })
}

fn version(row: &Row<'_>) -> rusqlite::Result<Version> {
    Ok(Version {
        version: row.get(0)?,
        created_at: row.get(1)?,
        request_id: row.get(2)?,
        rollback_from: row.get(3)?,
    })
}

pub(super) struct Job {
    pub result: Version,
    pub fingerprint: Vec<u8>,
    pub requester: String,
}

pub(super) fn job(db: &Connection, repo: i64, request_id: &str) -> Result<Option<Job>> {
    db.query_row(
        "SELECT version, created_at, request_id, rollback_from, fingerprint, coalesce(requester, '')
         FROM jobs WHERE repo = ?1 AND request_id = ?2",
        params![repo, request_id],
        |row| Ok(Job {
            result: version(row)?,
            fingerprint: row.get(4)?,
            requester: row.get(5)?,
        }),
    )
    .optional()
    .map_err(storage)
}

impl Head {
    fn ceiling(&self, before: Option<u64>) -> u64 {
        before.map_or(self.latest, |n| self.latest.min(n.saturating_sub(1)))
    }
}

impl Database {
    /// Read the visible part of one hosted directory at HEAD. Apply the same
    /// Files scope as snapshot() before counting entries or deriving the
    /// publication time used by generated Maven metadata.
    pub fn hosted_snapshot(
        &self,
        name: &str,
        directory: &str,
        limit: usize,
    ) -> Result<(Snapshot, i64)> {
        self.read(|db| {
            let (head, scope) = crate::paths::scope(db, &self.actor, name)?;
            if crate::groups::is_group(db, head.id)? || crate::sources::is_source(db, head.id)? {
                return Err(Error::NotFound);
            }
            let version = head.resolve(db, None)?;
            // In binary collation '0' immediately follows '/'. This range
            // uses the path index and never includes a sibling directory.
            let mut stmt = db
                .prepare_cached(
                    "SELECT path,sha256,size,version FROM entries
                 WHERE repo=?1 AND path>=?2 AND path<?3 AND version<=?4
                   AND (until IS NULL OR until>?4) AND sha256 IS NOT NULL ORDER BY path",
                )
                .map_err(storage)?;
            let mut rows = stmt
                .query(params![
                    head.id,
                    format!("{directory}/"),
                    format!("{directory}0"),
                    version
                ])
                .map_err(storage)?;
            let mut files = Vec::new();
            let mut latest = 0u64;
            while let Some(row) = rows.next().map_err(storage)? {
                let file = entry(row).map_err(storage)?;
                if scope.read(&file.path) {
                    if files.len() == limit {
                        return Err(Error::Invalid("Too many registry files".into()));
                    }
                    latest = latest.max(row.get(3).map_err(storage)?);
                    files.push(file);
                }
            }
            let updated = if latest == 0 {
                0
            } else {
                db.query_row(
                    "SELECT j.created_at FROM versions v JOIN jobs j USING(repo,request_id)
                     WHERE v.repo=?1 AND v.version=?2",
                    params![head.id, latest],
                    |r| r.get(0),
                )
                .map_err(storage)?
            };
            Ok((Snapshot { version, files }, updated))
        })
    }
}

const PROFILE_SELECT: &str = "SELECT r.name,
      coalesce(json_extract(s.declaration,'$.config.format'),p.format,json_extract(d.config,'$.format'),'files'),
      CASE WHEN r.is_group THEN 'group' WHEN f.repo IS NOT NULL THEN 'fork' ELSE coalesce(s.mode,'hosted') END,
      coalesce(p.browse,0),coalesce(p.revision,0),json_extract(d.config,'$.format'),
      CASE WHEN d.id IS NOT NULL THEN coalesce(d.source_version,0) END
      FROM repositories r
      LEFT JOIN repository_profiles p ON p.repo=r.id
      LEFT JOIN sources s ON s.repo=r.id
      LEFT JOIN fork_origins f ON f.repo=r.id
      LEFT JOIN releases d ON d.repo=r.id AND d.active=1
      WHERE NOT EXISTS (SELECT 1 FROM trash WHERE repo=r.id AND restored_at IS NULL)";

fn profile(r: &Row<'_>) -> rusqlite::Result<RepositoryProfile> {
    Ok(RepositoryProfile {
        name: r.get(0)?,
        format: r.get(1)?,
        mode: r.get(2)?,
        browse: r.get(3)?,
        revision: r.get(4)?,
        published: r.get(5)?,
        version: r.get(6)?,
    })
}

pub(super) fn profiles(db: &Connection, name: Option<&str>) -> Result<Vec<RepositoryProfile>> {
    // A nullable parameter in an OR predicate prevents an indexed name lookup.
    match name {
        Some(name) => rows(
            db,
            &format!("{PROFILE_SELECT} AND r.name=?1"),
            [name],
            profile,
        ),
        None => rows(
            db,
            &format!("{PROFILE_SELECT} ORDER BY r.name"),
            [],
            profile,
        ),
    }
}

impl Repository for Database {
    fn repository_context(&self, name: &str) -> Result<RepositoryContext> {
        self.read(|db| {
            if matches!(self.actor, pkgpod_model::Actor::Delegated(_)) {
                return Err(Error::Forbidden);
            }
            let session = access::session(db, &self.actor)?;
            let (head, scope) = crate::paths::scope(db, &self.actor, name)?;
            let repo = Repo {
                name: name.into(),
                head: head.number,
                group: crate::groups::is_group(db, head.id)?,
            };
            if !scope.full.read {
                return Ok(RepositoryContext {
                    paths: Some(scope.personal_grants(&session.name)),
                    session,
                    repo,
                    access: None,
                    profile: None,
                    settings: None,
                });
            }
            let profile = profiles(db, Some(name))?.pop().ok_or(Error::NotFound)?;
            let settings = if repo.group || crate::sources::is_source(db, head.id)? {
                None
            } else {
                Some(crate::standards::settings(db, head.id)?)
            };
            Ok(RepositoryContext {
                session,
                repo,
                profile: Some(profile),
                access: Some(scope.full),
                settings,
                paths: None,
            })
        })
    }

    fn published_page(
        &self,
        query: &pkgpod_model::PublishedQuery,
    ) -> Result<pkgpod_model::PublishedPage> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            crate::listing::managed(db, query)
        })
    }
    fn readable_profiles(&self) -> Result<Vec<RepositoryProfile>> {
        self.read(|db| {
            match access::profile_scope(db, &self.actor)? {
                access::ProfileScope::All => return profiles(db, None),
                // Every effective repository role confers read (access::add_role).
                // Group access requires admin and file_roles only cover paths.
                access::ProfileScope::Member(name) => {
                    return rows(
                        db,
                        &format!(
                            "{PROFILE_SELECT} AND NOT r.is_group
                        AND r.id IN (SELECT repo FROM effective_roles WHERE name=?1)
                        ORDER BY r.name"
                        ),
                        [name],
                        profile,
                    );
                }
                access::ProfileScope::Scoped => {}
            }
            let mut out = Vec::new();
            for repo in access::visible(db, &self.actor)? {
                let head = Head::lookup(db, &repo.name)?;
                if access::effective(db, &self.actor, head.id)?.read {
                    out.extend(profiles(db, Some(&repo.name))?);
                }
            }
            Ok(out)
        })
    }

    fn profiles(&self) -> Result<Vec<RepositoryProfile>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            profiles(db, None)
        })
    }
    fn save_profile(&self, input: &ProfileInput) -> Result<RepositoryProfile> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let name = &input.name;
            if !pkgpod_model::valid_repo(name) || !pkgpod_model::REPOSITORY_FORMATS.contains(&input.format.as_str()) {
                return Err(Error::Invalid("Invalid repository name or format".into()));
            }
            let current = || profiles(db, Some(name))?.pop().ok_or(Error::NotFound);
            if let Some(revision) = input.expected_revision {
                let profile = current()?;
                if profile.revision != revision {
                    return Err(Error::Conflict(profile.revision));
                }
                if matches!(profile.mode.as_str(), "mirror" | "proxy" | "group") && input.format != profile.format {
                    return Err(Error::Invalid("Change this format through its source or group".into()));
                }
            } else {
                let created = db.execute(
                    "INSERT INTO repositories(name) VALUES (?1) ON CONFLICT(name) DO NOTHING",
                    [name],
                ).map_err(storage)?;
                if created == 0 {
                    return Err(Error::Exists);
                }
            }
            db.execute(
                "INSERT INTO repository_profiles(repo,format,browse,revision)
                 SELECT id,?2,?3,1 FROM repositories WHERE name=?1
                 ON CONFLICT(repo) DO UPDATE SET format=excluded.format,browse=excluded.browse,revision=revision+1",
                params![name, input.format, input.browse],
            ).map_err(storage)?;
            current()
        })
    }

    fn create(&self, name: &str) -> Result<Repo> {
        if name.is_empty() {
            return Err(Error::Invalid("empty repository name".into()));
        }
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            if db
                .execute(
                    "INSERT INTO repositories(name) VALUES (?1) ON CONFLICT(name) DO NOTHING",
                    [name],
                )
                .map_err(storage)?
                == 0
            {
                return Err(Error::Exists);
            }
            Ok(Repo {
                name: name.into(),
                head: 0,
                group: false,
            })
        })
    }

    fn named_repo(&self, name: &str) -> Result<Vec<Repo>> {
        self.read(|db| access::visible_named(db, &self.actor, Some(name)))
    }
    fn repos(&self) -> Result<Vec<Repo>> {
        self.read(|db| access::visible(db, &self.actor))
    }

    fn publish(&self, name: &str, op: &Publish) -> Result<Version> {
        self.apply(name, crate::publish::Operation::Publish(op))
    }

    fn restore(&self, name: &str, op: &pkgpod_model::Restore) -> Result<Version> {
        op.validate()?;
        self.apply(name, crate::publish::Operation::Restore(op))
    }

    fn rollback(&self, name: &str, op: &Rollback) -> Result<Version> {
        self.apply(name, crate::publish::Operation::Rollback(op))
    }

    fn snapshot(&self, name: &str, version: Option<u64>) -> Result<Snapshot> {
        self.search_snapshot(name, version, "", SearchMode::Contains, usize::MAX)
    }

    fn file_window(
        &self,
        name: &str,
        version: Option<u64>,
        filter: FileMatch<'_>,
        after: &str,
        limit: usize,
    ) -> Result<Snapshot> {
        self.read(|db| {
            let (head, scope) = crate::paths::scope(db, &self.actor, name)?;
            let version = head.resolve(db, version)?;
            let current = version == head.latest;
            let sql = if current {
                "SELECT path, sha256, size FROM entries
                 WHERE repo = ?1 AND until IS NULL AND sha256 IS NOT NULL"
            } else {
                "SELECT path, sha256, size FROM entries
                 WHERE repo = ?1 AND version <= ?2 AND (until IS NULL OR until > ?2)
                   AND sha256 IS NOT NULL"
            };
            // Seek directly into the path index. A prefix binds the inclusive
            // start of the range until a later exclusive cursor is supplied.
            let (constraint, start) = match filter {
                FileMatch::Search(SearchMode::Exact, key) => {
                    if key <= after {
                        return Ok(Snapshot {
                            version,
                            files: Vec::new(),
                        });
                    }
                    (" AND path = ?3", key)
                }
                FileMatch::Search(SearchMode::Prefix, key) if key > after => {
                    (" AND path >= ?3", key)
                }
                _ => (" AND path > ?3", after),
            };
            let sql = format!("{sql}{constraint} ORDER BY path");
            let mut statement = db.prepare_cached(&sql).map_err(storage)?;
            // At head the query has no version predicate. Slot 2 remains unused.
            let mut rows = statement
                .query(params![head.id, version, start])
                .map_err(storage)?;
            let mut files = Vec::new();
            // SQLite lower() folds ASCII only. Keep Unicode matching in Rust
            // and stop only after counting visible results.
            while files.len() < limit {
                let Some(row) = rows.next().map_err(storage)? else {
                    break;
                };
                let path = row.get_ref(0).map_err(storage)?.as_str().map_err(storage)?;
                // Binary path ordering makes each literal prefix one contiguous range.
                if let FileMatch::Search(SearchMode::Prefix, prefix) = filter
                    && !path.starts_with(prefix)
                {
                    break;
                }
                if !scope.read(path) {
                    continue;
                }
                match filter {
                    FileMatch::Literal(q) if !path.contains(q) => continue,
                    FileMatch::Browse(q) | FileMatch::Search(SearchMode::Contains, q)
                        if !q.is_empty() =>
                    {
                        let digest = row.get_ref(1).map_err(storage)?.as_str().map_err(storage)?;
                        let matched = if matches!(filter, FileMatch::Browse(_)) {
                            digest.contains(q)
                        } else {
                            digest.starts_with(q)
                        };
                        if !matched && !path.to_lowercase().contains(q) {
                            continue;
                        }
                    }
                    _ => {}
                }
                files.push(entry(row).map_err(storage)?);
            }
            Ok(Snapshot { version, files })
        })
    }

    fn file(&self, name: &str, version: Option<u64>, path: &str) -> Result<Entry> {
        self.read(|db| {
            let (head, scope) = crate::paths::scope(db, &self.actor, name)?;
            if !scope.read(path) {
                return Err(Error::NotFound);
            }
            let version = head.resolve(db, version)?;
            db.query_row(
                "SELECT path, sha256, size FROM entries
                 WHERE repo = ?1 AND path = ?2 AND version <= ?3
                 ORDER BY version DESC LIMIT 1",
                params![head.id, path, version],
                |r| maybe_entry(r, 1),
            )
            .optional()
            .map_err(storage)?
            .flatten()
            .ok_or(Error::NotFound)
        })
    }

    fn jobs(
        &self,
        name: &str,
        kind: pkgpod_model::JobKind,
        before: Option<u64>,
        limit: u32,
    ) -> Result<pkgpod_model::JobPage> {
        self.job_page(name, kind, before, limit)
    }

    fn versions(&self, name: &str, before: Option<u64>, limit: u32) -> Result<Vec<Version>> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            rows(
                db,
                "SELECT v.version, j.created_at, j.request_id, j.rollback_from
                 FROM versions v JOIN jobs j USING(repo, request_id)
                 WHERE v.repo = ?1 AND v.version <= ?2 ORDER BY v.version DESC LIMIT ?3",
                params![head.id, head.ceiling(before), limit],
                version,
            )
        })
    }

    fn history(
        &self,
        name: &str,
        path: &str,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<Revision>> {
        self.read(|db| {
            let (head, scope) = crate::paths::scope(db, &self.actor, name)?;
            if !scope.read(path){return Err(Error::NotFound)}
            rows(
                db,
                // Intervals copied only to bridge branch changes are not
                // edits. Follow first parents and compare actual values.
                "WITH RECURSIVE lineage(v) AS (
                    SELECT ?5 UNION ALL
                    SELECT a.parent FROM lineage l JOIN ancestry a ON a.repo=?1 AND a.version=l.v
                 )
                 SELECT e.path,e.sha256,e.size,e.version FROM lineage l
                 JOIN ancestry a ON a.repo=?1 AND a.version=l.v
                 JOIN entries e ON e.repo=?1 AND e.path=?2 AND e.version=l.v
                 LEFT JOIN entries p ON p.repo=?1 AND p.path=?2 AND p.version<=a.parent
                   AND (p.until IS NULL OR p.until>a.parent)
                 WHERE l.v<=?3 AND (a.parent+1=e.version OR p.sha256 IS NOT e.sha256 OR p.size IS NOT e.size)
                 ORDER BY l.v DESC LIMIT ?4",
                params![head.id, path, head.ceiling(before), limit, head.number],
                |r| {
                    Ok(Revision {
                        version: r.get(3)?,
                        entry: maybe_entry(r, 1)?,
                    })
                },
            )
        })
    }

    fn diff_page(
        &self,
        name: &str,
        from: u64,
        to: u64,
        after: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<Change>> {
        self.read(|db| {
            let (head, scope) = crate::paths::scope(db, &self.actor, name)?;
            head.resolve(db, Some(from))?;
            head.resolve(db, Some(to))?;
            // Stop only after collecting visible rows. Hidden paths must neither
            // consume a page nor escape as cursors.
            let mut stmt = db
                .prepare_cached(concat!(
                    "SELECT * FROM (",
                    include_str!("diff.sql"),
                    ") WHERE path > ?4 ORDER BY path"
                ))
                .map_err(storage)?;
            let mut rows = stmt
                .query(params![head.id, from, to, after.unwrap_or_default()])
                .map_err(storage)?;
            let mut result = Vec::new();
            while let Some(row) = rows.next().map_err(storage)? {
                let path: String = row.get(0).map_err(storage)?;
                if !scope.read(&path) {
                    continue;
                }
                result.push(Change {
                    path,
                    before: maybe_entry(row, 1).map_err(storage)?,
                    after: maybe_entry(row, 3).map_err(storage)?,
                });
                if Some(result.len()) == limit {
                    break;
                }
            }
            Ok(result)
        })
    }

    fn job(&self, name: &str, request_id: &str) -> Result<Version> {
        self.read(|db| {
            let (head, _) = Head::authorized(db, &self.actor, name)?;
            job(db, head.id, request_id)?
                .map(|job| job.result)
                .ok_or(Error::NotFound)
        })
    }

    fn preview(&self, input: &PlanInput) -> Result<Preview> {
        self.read(|db| plans::preview(db, &self.actor, input))
    }

    fn save_plan(&self, input: &PlanInput) -> Result<Plan> {
        let id = self.write(|db| plans::reserve(db, &self.actor, input))?;
        // Reconstruct the immutable comparison outside the writer lock.
        self.plan(&id)
    }

    fn plan(&self, id: &str) -> Result<Plan> {
        self.read(|db| plans::get(db, &self.actor, id))
    }

    fn apply_plan(&self, id: &str) -> Result<Version> {
        self.write(|db| plans::apply(db, &self.actor, id))
    }
}

pub(super) fn changes(db: &Connection, repo: i64, from: u64, to: u64) -> Result<Vec<Change>> {
    rows(
        db,
        concat!(include_str!("diff.sql"), " ORDER BY 1"),
        params![repo, from, to],
        |r| {
            Ok(Change {
                path: r.get(0)?,
                before: maybe_entry(r, 1)?,
                after: maybe_entry(r, 3)?,
            })
        },
    )
}
