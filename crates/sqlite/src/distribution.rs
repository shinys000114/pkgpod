// SPDX-License-Identifier: AGPL-3.0-only
//! Build a proposed release in the same transaction as checking other active
//! mounts. Only a completed generation can answer a public file lookup.

use std::collections::HashMap;

use pkgpod_model::{
    Distribution, DistributionInput, Distributions, Entry, Error, Result, valid_path,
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

fn current(db: &Connection, repo: i64) -> Result<Option<Distribution>> {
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

impl Distributions for Database {
    fn publish_distribution(
        &self,
        release: &Distribution,
        entries: &[Entry],
        previous: Option<&str>,
    ) -> Result<Distribution> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            let head = Head::lookup(db, &release.repo)?;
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
            head.resolve(Some(config.version))?;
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

    fn distribution(&self, repo: &str) -> Result<Option<Distribution>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            current(db, Head::lookup(db, repo)?.id)
        })
    }

    fn distributions(&self) -> Result<Vec<Distribution>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            db.prepare_cached(
                "SELECT r.name, d.config, d.fingerprint, d.created_at, d.generation
                 FROM releases d JOIN repositories r ON r.id = d.repo
                 WHERE d.active = 1 ORDER BY r.name",
            )
            .map_err(storage)?
            .query_map([], decode)
            .map_err(storage)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage)
        })
    }

    fn public_resource(&self, host: &str, path: &str) -> Result<(Entry, String)> {
        self.read(|db| {
            let active = db
                .query_row(
                    "SELECT f.path, f.sha256, f.size,json_extract(d.config,'$.format') FROM releases d
                 JOIN release_files f ON f.release = d.id
                 WHERE d.active = 1 AND d.host = ?1 AND f.path = ?2 LIMIT 1",
                    params![host, path],
                    |row| {
                        Ok((Entry {
                            path: row.get(0)?,
                            sha256: row.get(1)?,
                            size: row.get(2)?,
                        },row.get(3)?))
                    },
                )
                .optional()
                .map_err(storage)?;
            match active {
                Some(file) => Ok(file),
                None => retention::lookup(db, host, path).map(|e|(e,String::new())),
            }
        })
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
    let mut shared = Vec::new();
    if config.host_key {
        shared.push("_key.asc".to_owned());
    }
    if config.central_key {
        shared.push(format!("keys/{}/key.asc", config.key));
    }
    let prefix = if config.prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", config.prefix)
    };
    let mut files = HashMap::with_capacity(entries.len());
    for entry in entries {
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
    let local = config.repo_key.then(|| format!("{prefix}key.asc"));
    if local.as_ref().is_some_and(|path| shared.contains(path)) {
        return Err(Error::Invalid("public key paths overlap".into()));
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
            "INSERT INTO release_files(release, path, sha256, size, shared_key)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .map_err(storage)?;
    for entry in entries {
        let share = shared.iter().any(|p| p == &entry.path);
        add.execute(params![id, entry.path, entry.sha256, entry.size, share])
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
        params![repo, release.generation, config.version, config.host, config.prefix, json,
                release.fingerprint, release.created_at],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::Reused)
}

fn activate(db: &Connection, repo: i64, id: i64, config: &DistributionInput) -> Result<()> {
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
    let collision: Option<String> = db
        .query_row(
            "SELECT n.path FROM release_files n
         JOIN release_files o ON o.path = n.path
         JOIN releases d ON d.id = o.release
         WHERE n.release = ?1 AND d.active = 1 AND d.host = ?2 AND d.repo <> ?3
         AND NOT (n.shared_key AND o.shared_key AND n.sha256 = o.sha256 AND n.size = o.size)
         LIMIT 1",
            params![id, config.host, repo],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if let Some(path) = collision {
        return Err(Error::Invalid(format!(
            "public path is already in use: {path}"
        )));
    }
    retention::retire(db, repo, config)?;
    db.execute("UPDATE releases SET active = 1 WHERE id = ?1", [id])
        .map_err(storage)?;
    Ok(())
}
