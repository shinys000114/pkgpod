// SPDX-License-Identifier: AGPL-3.0-only
//! Source definitions are immutable. Synchronization advances both the raw
//! snapshot and the public generation, or only refreshes the check time.

use pkgpod_model::{
    Actor, Distribution, Entry, Error, ForkInput, Forked, Result, Source, SourceInput, Sources,
    valid_path, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use sha2::{Digest, Sha256};

use crate::{Database, Head, access, distribution, publish, storage};

pub(super) fn is_source(db: &Connection, repo: i64) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM sources WHERE repo = ?1)",
        [repo],
        |r| r.get(0),
    )
    .map_err(storage)
}

fn decode(row: &Row<'_>) -> rusqlite::Result<Source> {
    let json: String = row.get(0)?;
    let input = serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(Source {
        input,
        version: row.get(1)?,
        checked_at: row.get(2)?,
        last_error: row.get(3)?,
        files: row.get(4)?,
        bytes: row.get(5)?,
    })
}

fn load(db: &Connection, repo: i64) -> Result<Source> {
    db.query_row(
        "SELECT s.declaration, r.head, s.checked_at, s.last_error, s.files, s.bytes
         FROM sources s JOIN repositories r ON r.id = s.repo WHERE s.repo = ?1",
        [repo],
        decode,
    )
    .optional()
    .map_err(storage)?
    .ok_or(Error::NotFound)
}

fn list(db: &Connection, now: Option<i64>) -> Result<Vec<Source>> {
    db.prepare_cached(
        "SELECT s.declaration, r.head, s.checked_at, s.last_error, s.files, s.bytes
         FROM sources s JOIN repositories r ON r.id = s.repo
         WHERE ?1 IS NULL OR (s.interval > 0 AND s.checked_at + s.interval <= ?1)
         ORDER BY r.name",
    )
    .map_err(storage)?
    .query_map([now], decode)
    .map_err(storage)?
    .collect::<rusqlite::Result<_>>()
    .map_err(storage)
}

impl Database {
    /// The background handle can only refresh already registered sources.
    /// All other operations use read/write, which reject this handle.
    pub fn worker(&self) -> Self {
        Self {
            worker: true,
            ..self.clone()
        }
    }

    pub fn due_sources(&self, now: i64) -> Result<Vec<Source>> {
        if !matches!(self.actor, Actor::Development) {
            return Err(Error::Forbidden);
        }
        self.read(|db| list(db, Some(now)))
    }

    /// Return the original relative object name, including for pinned older
    /// snapshots. The download layer rechecks upstream policy and the bytes.
    pub fn proxy_url(&self, entry: &Entry) -> Result<Option<(String, String)>> {
        self.read(|db| {
            db.query_row(
                "SELECT s.base_url, e.path FROM entries e JOIN sources s ON s.repo = e.repo
                 WHERE s.mode = 'proxy' AND e.sha256 = ?1 AND e.size = ?2
                 ORDER BY (e.until IS NULL) DESC, (e.path = ?3) DESC,
                          e.version DESC, e.repo, e.path LIMIT 1",
                params![entry.sha256, entry.size, entry.path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)
        })
    }

    fn refresh<T>(&self, perform: impl FnOnce(&Connection, &str) -> Result<T>) -> Result<T> {
        self.transaction(|db| {
            if self.worker {
                if !matches!(self.actor, Actor::Development) {
                    return Err(Error::Forbidden);
                }
                return perform(db, "");
            }
            access::require_admin(db, &self.actor)?;
            perform(db, &access::identify(db, &self.actor)?)
        })
    }
}

impl Sources for Database {
    fn sources(&self) -> Result<Vec<Source>> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            list(db, None)
        })
    }

    fn source(&self, name: &str) -> Result<Source> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            load(db, Head::lookup(db, name)?.id)
        })
    }

    fn sync_source(
        &self,
        input: &SourceInput,
        release: &Distribution,
        files: &[Entry],
        entries: &[Entry],
    ) -> Result<Source> {
        let base = input.config.version;
        if self.worker && base == 0 {
            return Err(Error::Forbidden);
        }
        let (manifest, bytes) = describe(input, release, files, entries)?;
        let mut declaration = input.clone();
        declaration.config.version = 0;
        self.refresh(|db, requester| {
            let head = destination(db, &declaration, base)?;
            let repo = head.id;
            let changed = db.execute(
                "UPDATE sources SET manifest = ?2, files = ?3, bytes = ?4
                 WHERE repo = ?1 AND (?5 = 0 OR manifest <> ?2)",
                params![repo, manifest.as_slice(), files.len() as u64, bytes, base],
            ).map_err(storage)?;
            if changed != 0 {
                let keys = distribution::validate(&release.config, entries)?;
                let mut stage = db.prepare_cached(
                    "INSERT INTO pending(path, sha256, size) VALUES (?1, ?2, ?3)"
                ).map_err(storage)?;
                for file in files {
                    stage.execute(params![file.path, file.sha256, file.size]).map_err(storage)?;
                }
                publish::replace(db, head, "sync", &manifest, requester)?;
                distribution::store(db, repo, release, entries, &keys)?;
            }
            db.execute(
                "UPDATE sources SET checked_at = max(checked_at, ?2), last_error = '' WHERE repo = ?1",
                params![repo, release.created_at],
            ).map_err(storage)?;
            load(db, repo)
        })
    }

    fn source_failed(
        &self,
        name: &str,
        version: u64,
        checked_at: i64,
        message: &str,
    ) -> Result<()> {
        self.refresh(|db, _| {
            let head = Head::lookup(db, name)?;
            if !is_source(db, head.id)? {
                return Err(Error::NotFound);
            }
            if version != head.number {
                return Err(Error::Conflict(head.number));
            }
            db.execute(
                "UPDATE sources SET checked_at = ?2, last_error = ?3
                 WHERE repo = ?1 AND checked_at <= ?2",
                params![head.id, checked_at, message],
            )
            .map_err(storage)?;
            Ok(())
        })
    }

    fn fork(&self, name: &str, input: &ForkInput) -> Result<Forked> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            if input.version == 0 {
                return Err(Error::Invalid("expected a pinned source version".into()));
            }
            let source = Head::lookup(db, name)?;
            if access::effective(db, &self.actor, source.id)?.approval_required {
                return Err(Error::Forbidden);
            }
            let version = source.resolve(Some(input.version))?;
            let head = create(db, &input.name)?;
            db.execute(
                "INSERT INTO pending(path,sha256,size)
                 SELECT path,sha256,size FROM entries
                 WHERE repo = ?1 AND version <= ?2 AND (until IS NULL OR until > ?2)
                   AND sha256 IS NOT NULL",
                params![source.id, version],
            )
            .map_err(storage)?;
            db.execute(
                "INSERT INTO fork_origins(repo,source,source_version) VALUES (?1,?2,?3)",
                params![head.id, source.id, version],
            )
            .map_err(storage)?;
            let fork = Forked {
                name: input.name.clone(),
                source: name.into(),
                source_version: version,
                version: 1,
            };
            let hash = publish::fingerprint(serde_json::to_vec(&fork))?;
            let requester = access::identify(db, &self.actor)?;
            publish::replace(db, head, "fork", &hash, &requester)?;
            Ok(fork)
        })
    }
}

fn create(db: &Connection, name: &str) -> Result<Head> {
    if !valid_repo(name) {
        return Err(Error::Invalid("invalid repository name".into()));
    }
    let id = db
        .query_row(
            "INSERT INTO repositories(name) VALUES (?1) ON CONFLICT(name) DO NOTHING RETURNING id",
            [name],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::Exists)?;
    Ok(Head { id, number: 0 })
}

fn destination(db: &Connection, declaration: &SourceInput, base: u64) -> Result<Head> {
    let head = match Head::lookup(db, &declaration.name) {
        Err(Error::NotFound) if base == 0 => {
            let head = create(db, &declaration.name)?;
            db.execute(
                "INSERT INTO sources(repo,declaration,mode,base_url,interval,checked_at,manifest,files,bytes)
                 VALUES (?1,?2,?3,?4,?5,0,zeroblob(32),0,0)",
                params![
                    head.id,
                    serde_json::to_string(declaration).map_err(storage)?,
                    declaration.mode,
                    declaration.url,
                    declaration.interval,
                ],
            ).map_err(storage)?;
            return Ok(head);
        }
        result => result?,
    };
    if !is_source(db, head.id)? {
        return Err(Error::Exists);
    }
    if head.number != base {
        return Err(Error::Conflict(head.number));
    }
    if load(db, head.id)?.input != *declaration {
        return Err(Error::Forbidden);
    }
    Ok(head)
}

// Omit generation and check time from the identity. The same input reordered
// by the origin must not create another release or another audit event.
fn describe(
    input: &SourceInput,
    release: &Distribution,
    files: &[Entry],
    entries: &[Entry],
) -> Result<([u8; 32], u64)> {
    let mut expected = input.config.clone();
    expected.version = expected
        .version
        .checked_add(1)
        .ok_or_else(|| Error::Invalid("invalid source version".into()))?;
    if release.repo != input.name
        || release.config != expected
        || !matches!(input.mode.as_str(), "proxy" | "mirror")
        || (input.interval != 0 && !(60..=604800).contains(&input.interval))
    {
        return Err(Error::Invalid(
            "invalid source declaration or release".into(),
        ));
    }
    let mut hash = Sha256::new();
    hash.update(release.fingerprint.as_bytes());
    let mut bytes = 0u64;
    for section in [files, entries] {
        let mut sorted: Vec<_> = section.iter().collect();
        sorted.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let mut previous = None;
        hash.update((section.len() as u64).to_le_bytes());
        for item in sorted {
            if !valid_path(&item.path) || previous == Some(&item.path) {
                return Err(Error::Invalid("invalid or duplicate source path".into()));
            }
            previous = Some(&item.path);
            hash.update(serde_json::to_vec(item).map_err(storage)?);
        }
    }
    for item in files {
        bytes = bytes
            .checked_add(item.size)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or_else(|| Error::Invalid("excessive source size".into()))?;
    }
    Ok((hash.finalize().into(), bytes))
}
