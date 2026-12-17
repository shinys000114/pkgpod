// SPDX-License-Identifier: AGPL-3.0-only
//! Build a proposed release in the same transaction as checking other active
//! mounts. Only a completed generation can answer a public file lookup.

use std::collections::HashMap;

use pkgpod_model::{
    AptSigner, Distribution, DistributionInput, Distributions, Entry, Error, Result, valid_path,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{Database, Head, access, retention, storage};

fn decode(row: &Row<'_>) -> rusqlite::Result<Distribution> {
    let json: String = row.get(1)?;
    let config = serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(Distribution {
        repo: row.get(0)?,
        config,
        fingerprint: row.get(2)?,
        created_at: row.get(3)?,
        generation: row.get(4)?,
    })
}

pub(super) fn current(db: &Connection, repo: i64) -> Result<Option<Distribution>> {
    db.query_row(
        "SELECT r.name, d.config, d.fingerprint, d.created_at, d.generation
         FROM releases d JOIN repositories r ON r.id = d.repo
         WHERE d.repo = ?1 AND d.active = 1",
        [repo],
        decode,
    )
    .optional()
    .map_err(storage)
}

// Choose the suite from each generation's original configuration. A
// release may also contain files that were never published as APT suites.
const APT_INDEX: &str = "
    json_extract(d.config,'$.format')='deb'
    AND (?2 IS NULL OR ?2=json_extract(d.config,'$.suite')
         OR ?2 IN (SELECT value FROM json_each(d.config,'$.additional_suites')))
    AND f.path=CASE WHEN d.prefix='' THEN '' ELSE d.prefix||'/' END ||
        'dists/'||coalesce(?2,json_extract(d.config,'$.suite'))||'/InRelease'";

// A CI credential may advance an existing signed archive by its own single
// addition. Recheck ownership, base, path and live policy at commit time.
fn refresh_target(
    db: &Connection,
    actor: &pkgpod_model::Actor,
    head: &Head,
    version: u64,
) -> Result<Distribution> {
    let pkgpod_model::Actor::Delegated(digest) = actor else {
        return Err(Error::Forbidden);
    };
    let cap = crate::delegation::load(db, digest)?;
    let active = crate::delegation::apt_target(db, &cap, head.id)?.ok_or(Error::Forbidden)?;
    crate::groups::require_regular(db, head.id)?;
    crate::standards::require_active(db, head.id)?;
    if version != head.number {
        return Err(Error::Conflict(head.number));
    }
    if active.config.version == version {
        return Ok(active);
    }
    let prefix = format!("{}/", cap.policy.prefixes[0]);
    let own: bool = db
        .query_row(
            "SELECT EXISTS (
          SELECT 1 FROM versions v JOIN audit a USING(repo,request_id)
          JOIN delegation_events e ON e.token_id=?3 AND e.event='published'
            AND e.operation='repo:'||v.repo||' request:'||v.request_id
          WHERE v.repo=?1 AND v.version=?2 AND a.previous=?4
        ) AND EXISTS (SELECT 1 FROM entries WHERE repo=?1 AND version=?2)
        AND NOT EXISTS (
          SELECT 1 FROM entries WHERE repo=?1 AND
            ((until=?2 AND sha256 IS NOT NULL) OR (version=?2 AND
             (sha256 IS NULL OR substr(path,1,length(?5))<>?5 OR substr(path,-4)<>'.deb')))
        )",
            params![head.id, version, cap.id, active.config.version, prefix],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if !own || active.config.version.checked_add(1) != Some(version) {
        return Err(Error::Forbidden);
    }
    Ok(active)
}

impl Distributions for Database {
    fn apt_refresh_input(&self, repo: &str, version: u64) -> Result<(Distribution, Vec<Entry>)> {
        self.read(|db| {
            let head = Head::lookup(db, repo)?;
            let active = refresh_target(db, &self.actor, &head, version)?;
            let files = if active.config.version == version {
                vec![]
            } else {
                crate::query::rows(
                    db,
                    "SELECT path, sha256, size FROM working_entries
                     WHERE repo=? AND sha256 IS NOT NULL ORDER BY path",
                    [head.id],
                    crate::query::entry,
                )?
            };
            Ok((active, files))
        })
    }

    fn publish_distribution(
        &self,
        release: &Distribution,
        entries: &[Entry],
        previous: Option<&str>,
    ) -> Result<Distribution> {
        self.write(|db| {
            let delegated = matches!(self.actor, pkgpod_model::Actor::Delegated(_));
            if !delegated {
                access::require_admin(db, &self.actor)?;
            }
            let head = Head::lookup(db, &release.repo)?;
            if delegated {
                let mut original = refresh_target(db, &self.actor, &head, release.config.version)?;
                original.config.version = release.config.version;
                if original.config != release.config || original.fingerprint != release.fingerprint
                {
                    return Err(Error::Forbidden);
                }
            }
            crate::groups::require_regular(db, head.id)?;
            if crate::sources::is_source(db, head.id)?
                || access::effective(db, &self.actor, head.id)?.approval_required
            {
                return Err(Error::Forbidden);
            }
            crate::standards::require_active(db, head.id)?;
            let active = current(db, head.id)?;
            if active.as_ref().map(|d| d.generation.as_str()) != previous {
                return Err(Error::Conflict(active.map_or(0, |d| d.config.version)));
            }
            let config = &release.config;
            head.resolve(db, Some(config.version))?;
            let shared = validate(config, entries)?;
            if let Some(old) = active
                && old.config == *config
                && old.fingerprint == release.fingerprint
            {
                return Ok(old);
            }
            store(db, head.id, release, entries, &shared)?;
            Ok(release.clone())
        })
    }

    fn apt_origin(&self, repo: &str) -> Result<Option<Entry>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let id = Head::lookup(db, repo)?.id;
            db.query_row(
                "SELECT f.path,f.sha256,f.size FROM fork_origins o
                 JOIN releases d ON d.id=o.apt_release AND d.repo=o.source
                    AND d.source_version=o.source_version
                 JOIN release_files f ON f.release=d.id
                 WHERE o.repo=?1 AND f.path IN (
                    (CASE d.prefix WHEN '' THEN '' ELSE d.prefix||'/' END)
                      ||'dists/'||json_extract(d.config,'$.suite')||'/Release',
                    (CASE d.prefix WHEN '' THEN '' ELSE d.prefix||'/' END)
                      ||'dists/'||json_extract(d.config,'$.suite')||'/InRelease'
                 ) ORDER BY length(f.path) LIMIT 1",
                [id],
                |r| {
                    Ok(Entry {
                        path: r.get(0)?,
                        sha256: r.get(1)?,
                        size: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(storage)
        })
    }

    fn distribution(&self, repo: &str) -> Result<Option<Distribution>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            current(db, Head::lookup(db, repo)?.id)
        })
    }

    fn check_key_paths(
        &self,
        repo: &str,
        config: &DistributionInput,
        digest: &str,
        signer: (&str, &str),
    ) -> Result<()> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let head = Head::lookup(db, repo)?;
            head.resolve(db, Some(config.version))?;
            let mut stmt = db
                .prepare_cached(
                    "SELECT r.name FROM releases d JOIN release_files f ON f.release=d.id
                 JOIN repositories r ON r.id=d.repo
                 WHERE d.active=1 AND coalesce(f.key_host,d.host)=?1 AND r.name<>?2 AND f.path=?3
                   AND NOT (?4 AND f.shared_key AND f.sha256=?5) LIMIT 1",
                )
                .map_err(storage)?;
            let mut paths: Vec<_> = config
                .key_paths()
                .into_iter()
                .map(|(p, share)| (p, share, digest.to_owned()))
                .collect();
            for (fp, path) in config.pinned_keys() {
                let hash = if fp == signer.0 {
                    signer.1.to_owned()
                } else {
                    retained(db, head.id, fp)?.0
                };
                paths.push((path, true, hash));
            }
            for (path, shared, digest) in paths {
                let owner: Option<String> = stmt
                    .query_row(
                        params![config.key_host(&path, shared), repo, path, shared, digest],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(storage)?;
                if let Some(owner) = owner {
                    return Err(Error::Invalid(format!(
                        "Public path /{path} is in use by {owner}. Try {repo}-key.asc"
                    )));
                }
            }
            Ok(())
        })
    }

    fn apt_history_for(&self, repo: &str, suite: Option<&str>) -> Result<Vec<AptSigner>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let head = Head::lookup(db, repo)?;
            db.prepare_cached(&format!(
                "SELECT d.generation, coalesce(d.source_version,0), d.fingerprint, d.created_at,
                 d.active, k.release IS NOT NULL, f.sha256
              FROM releases d JOIN release_files f ON f.release=d.id
              LEFT JOIN release_files k ON k.release=d.id AND k.path='' AND k.key_host=''
              WHERE d.repo=?1 AND {APT_INDEX}
              ORDER BY d.id DESC"
            ))
            .map_err(storage)?
            .query_map(params![head.id, suite], |row| {
                Ok(AptSigner {
                    generation: row.get(0)?,
                    version: row.get(1)?,
                    fingerprint: row.get(2)?,
                    created_at: row.get(3)?,
                    active: row.get(4)?,
                    available: row.get(5)?,
                    sha256: row.get(6)?,
                })
            })
            .map_err(storage)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage)
        })
    }

    fn apt_proof_for(
        &self,
        repo: &str,
        generation: &str,
        suite: Option<&str>,
    ) -> Result<(Entry, Entry)> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let head = Head::lookup(db, repo)?;
            db.query_row(
                &format!(
                    "SELECT f.path,f.sha256,f.size,k.sha256,k.size
              FROM releases d JOIN release_files f ON f.release=d.id
              JOIN release_files k ON k.release=d.id AND k.path='' AND k.key_host=''
              WHERE d.repo=?1 AND d.generation=?3 AND {APT_INDEX}"
                ),
                params![head.id, suite, generation],
                |row| {
                    Ok((
                        Entry {
                            path: row.get(0)?,
                            sha256: row.get(1)?,
                            size: row.get(2)?,
                        },
                        Entry {
                            path: String::new(),
                            sha256: row.get(3)?,
                            size: row.get(4)?,
                        },
                    ))
                },
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)
        })
    }

    fn distributions(&self) -> Result<Vec<Distribution>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            let entries = db
                .prepare_cached(
                    "SELECT r.name, d.config, d.fingerprint, d.created_at, d.generation, d.repo
                 FROM releases d JOIN repositories r ON r.id = d.repo
                 WHERE d.active = 1 ORDER BY r.name",
                )
                .map_err(storage)?
                .query_map([], |r| Ok((r.get::<_, i64>(5)?, decode(r)?)))
                .map_err(storage)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(storage)?;
            let mut result = Vec::with_capacity(entries.len());
            for (id, mut entry) in entries {
                crate::addresses::prefer(db, id, &mut entry)?;
                result.push(entry);
            }
            Ok(result)
        })
    }

    fn public_resource(&self, host: &str, path: &str) -> Result<(Entry, String)> {
        let (result, usage) = self.read(|db| {
            let (origin, original, alias) = crate::addresses::resolve(db, host, path)?;
            let active = db
                .query_row(
                    "SELECT f.sha256,f.size,json_extract(d.config,'$.format'),d.repo,d.prefix,d.generation,
                     NOT f.shared_key AND f.key_host IS NULL AND NOT EXISTS(
                       SELECT 1 FROM address_usage u WHERE u.repo=d.repo AND u.host=?3
                       AND u.prefix=coalesce(?4,d.prefix) AND u.last_used=unixepoch() AND u.generation=d.generation)
                 FROM releases d JOIN release_files f ON f.release = d.id
                 WHERE d.active = 1 AND coalesce(f.key_host,d.host) = ?1 AND f.path = ?2 AND f.path<>''
                   AND json_extract(d.config,'$.format') <> 'oci'
                   AND (?4 IS NULL OR (d.host=?1 AND f.key_host IS NULL AND NOT f.shared_key)
                         OR (?1=?3 AND ?2=?5)) LIMIT 1",
                    params![origin, original, host, alias, path],
                    |r| {
                        let file = Entry {
                            path: path.to_owned(),
                            sha256: r.get(0)?,
                            size: r.get(1)?,
                        };
                        let usage = if r.get::<_, bool>(6)? {
                            Some((r.get::<_, i64>(3)?, alias.clone().unwrap_or(r.get(4)?), r.get::<_, String>(5)?))
                        } else {
                            None
                        };
                        Ok(((file, r.get(2)?), usage))
                    },
                )
                .optional()
                .map_err(storage)?;
            if let Some(record) = active {
                return Ok(record);
            }
            let mut retained = retention::lookup(db, &origin, &original)?;
            retained.path = path.to_owned();
            Ok(((retained, String::new()), None))
        })?;
        if let Some((repo, prefix, generation)) = usage {
            // Keep a read available even if usage tracking is temporarily unavailable.
            let _ = self.write(|db| {
                db.execute(
                    "INSERT INTO address_usage(repo,host,prefix,last_used,generation)
                    VALUES(?1,?2,?3,unixepoch(),?4)
                    ON CONFLICT(repo,host,prefix) DO UPDATE SET last_used=unixepoch(),generation=excluded.generation",
                    params![repo, host, prefix, generation],
                )
                .map_err(storage)?;
                Ok(())
            });
        }
        Ok(result)
    }
}

// Sharing a path requires explicit key publication by every participant.
pub(super) fn validate(config: &DistributionInput, entries: &[Entry]) -> Result<Vec<String>> {
    if config.host.is_empty()
        || config.host != config.host.to_ascii_lowercase()
        || config.host.contains('/')
        || config.host.chars().any(char::is_whitespace)
        || (!config.prefix.is_empty() && !valid_path(&config.prefix))
    {
        return Err(Error::Invalid("invalid distribution host or prefix".into()));
    }
    if (config.host_key || config.central_key || config.repo_key)
        && (config.format == "files" || !pkgpod_model::valid_repo(&config.key))
    {
        return Err(Error::Invalid("invalid distribution key".into()));
    }
    config.validate_suites()?;
    config.validate_key_routes()?;
    let (shared, local): (Vec<_>, Vec<_>) = config
        .key_paths()
        .into_iter()
        .partition(|(_, share)| *share);
    let shared: Vec<_> = shared.into_iter().map(|(path, _)| path).collect();
    let local: Vec<_> = local.into_iter().map(|(path, _)| path).collect();
    let prefix = if config.prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", config.prefix)
    };
    let mut files = HashMap::with_capacity(entries.len());
    for entry in entries {
        if entry.path.is_empty() && config.format == "deb" {
            continue;
        }
        let discovery = config.format == "terraform" && entry.path == ".well-known/terraform.json";
        if !valid_path(&entry.path)
            || (!discovery && !entry.path.starts_with(&prefix) && !shared.contains(&entry.path))
            || files.insert(entry.path.as_str(), entry).is_some()
        {
            return Err(Error::Invalid(format!(
                "invalid or duplicate public path: {}",
                entry.path
            )));
        }
    }
    let mut key = None;
    for path in shared.iter().chain(&local) {
        let entry = files
            .get(path.as_str())
            .ok_or_else(|| Error::Invalid(format!("missing public key: {path}")))?;
        let body = (&entry.sha256, entry.size);
        if key.replace(body).is_some_and(|other| other != body) {
            return Err(Error::Invalid("public key contents differ".into()));
        }
    }
    Ok(shared)
}

fn retained(db: &Connection, repo: i64, fp: &str) -> Result<(String, u64)> {
    db.query_row(
        "SELECT k.sha256,k.size FROM releases d
      JOIN release_files k ON k.release=d.id AND k.path='' AND k.key_host=''
      WHERE d.repo=?1 AND d.fingerprint=?2 ORDER BY d.id DESC LIMIT 1",
        params![repo, fp],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(storage)?
    .ok_or_else(|| {
        Error::Invalid(format!(
            "No retained APT signer certificate for {fp} in this repository"
        ))
    })
}

pub(super) fn store(
    db: &Connection,
    repo: i64,
    release: &Distribution,
    entries: &[Entry],
    shared: &[String],
) -> Result<()> {
    let id = insert(db, repo, release)?;
    let mut add = db
        .prepare_cached(
            "INSERT INTO release_files(release, path, sha256, size, shared_key, key_host)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .map_err(storage)?;
    for entry in entries {
        let share = shared.iter().any(|p| p == &entry.path);
        let host = if entry.path.is_empty() {
            Some("")
        } else if share && entry.path.starts_with("keys/") {
            Some(release.config.central_host())
        } else {
            None
        };
        add.execute(params![
            id,
            entry.path,
            entry.sha256,
            entry.size,
            share,
            host
        ])
        .map_err(storage)?;
    }
    for (fp, path) in release.config.pinned_keys() {
        let (sha, size) = retained(db, repo, fp)?;
        add.execute(params![
            id,
            path,
            sha,
            size,
            true,
            release.config.central_host()
        ])
        .map_err(storage)?;
    }
    activate(db, repo, id, &release.config)
}

fn insert(db: &Connection, repo: i64, release: &Distribution) -> Result<i64> {
    if release.generation.is_empty() {
        return Err(Error::Invalid("empty generation".into()));
    }
    let config = &release.config;
    let json = serde_json::to_string(config).map_err(storage)?;
    db.query_row(
        "INSERT INTO releases(repo, generation, source_version, host, prefix, config, fingerprint, created_at)
         VALUES (?1, ?2, nullif(?3, 0), ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(repo, generation) DO NOTHING RETURNING id",
        params![repo, release.generation, config.version, config.host, config.prefix, json, release.fingerprint, release.created_at],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::Reused)
}

fn activate(db: &Connection, repo: i64, id: i64, config: &DistributionInput) -> Result<()> {
    crate::addresses::check_publish(db, repo, id, config)?;
    crate::centers::check_mount(db, &config.host, &config.prefix)?;
    let occupied: bool = db
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM releases WHERE active = 1
         AND host = ?1 AND prefix = ?2 AND repo <> ?3)",
            params![config.host, config.prefix, repo],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if occupied {
        return Err(Error::Invalid(
            "distribution prefix is already in use".into(),
        ));
    }
    let collision: Option<(String, String)> = db
        .query_row(
            "SELECT n.path,r.name FROM release_files n
         JOIN release_files o ON o.path = n.path
         JOIN releases d ON d.id = o.release JOIN repositories r ON r.id=d.repo
         WHERE n.release = ?1 AND d.active = 1 AND coalesce(o.key_host,d.host) = coalesce(n.key_host,?2)
         AND n.path<>'' AND d.repo <> ?3
         AND NOT (n.shared_key AND o.shared_key AND n.sha256 = o.sha256 AND n.size = o.size)
         LIMIT 1",
            params![id, config.host, repo],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?;
    if let Some((path, owner)) = collision {
        return Err(Error::Invalid(format!(
            "public path /{path} is already in use by {owner}. Choose another name or prefix"
        )));
    }
    retention::retire(db, repo, config)?;
    db.execute("UPDATE releases SET active = 1 WHERE id = ?1", [id])
        .map_err(storage)?;
    Ok(())
}

// A registry pull can use only a published OCI tree on the requested host.
// Keep these links off the generic public file route. One reader transaction
// resolves both the generation and all image links used by the request.
impl Database {
    pub fn has_public_oci(&self, host: &str) -> Result<bool> {
        self.read(|db| {
            db.query_row(
                "SELECT EXISTS (SELECT 1 FROM releases WHERE active=1 AND host=?1
             AND json_extract(config,'$.format')='oci')",
                [host],
                |r| r.get(0),
            )
            .map_err(storage)
        })
    }

    pub fn public_oci(&self, host: &str, repo: &str, image_prefix: &str) -> Result<Vec<Entry>> {
        self.read(|db| {
            let id: i64 = db
                .query_row(
                    "SELECT d.id FROM releases d JOIN repositories r ON r.id=d.repo
                 WHERE d.active=1 AND d.host=?1 AND d.prefix=?2 AND r.name=?2
                   AND json_extract(d.config,'$.format')='oci'",
                    params![host, repo],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage)?
                .ok_or(Error::Unauthenticated)?;
            let start = format!("{repo}/{image_prefix}");
            let end = format!("{}0", start.trim_end_matches('/'));
            db.prepare_cached(
                "SELECT substr(path,?4),sha256,size FROM release_files
                 WHERE release=?1 AND path>=?2 AND path<?3 ORDER BY path",
            )
            .map_err(storage)?
            .query_map(params![id, start, end, repo.len() + 2], |row| {
                Ok(Entry {
                    path: row.get(0)?,
                    sha256: row.get(1)?,
                    size: row.get(2)?,
                })
            })
            .map_err(storage)?
            .collect::<rusqlite::Result<_>>()
            .map_err(storage)
        })
    }
}
