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

// Keep backup eligibility aligned with the download resolver.
pub(super) const PROXY_SOURCE: &str = "s.mode = 'proxy' AND json_extract(s.declaration,'$.config.format') IN ('files','rpm','deb','oci','arch','apk','helm','ipk','conda')";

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

pub(super) fn load(db: &Connection, repo: i64) -> Result<Source> {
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

    /// Called only after the registry checked the host or image grant.
    /// A worker may refresh a live proxy, never reactivate a retired route.
    pub fn active_pull_source(&self, name: &str) -> Result<Option<Source>> {
        if !self.worker || !matches!(self.actor, Actor::Development) {
            return Err(Error::Forbidden);
        }
        self.read_transaction(|db| {
            let id: Option<i64> = db.query_row(
                "SELECT r.id FROM repositories r JOIN sources s ON r.id=s.repo
                 JOIN releases d ON d.repo=r.id AND d.active=1 AND d.source_version=r.head
                 WHERE r.name=?1 AND s.mode='proxy' AND json_extract(s.declaration,'$.config.format')='oci'",
                [name],
                |row| row.get(0),
            ).optional().map_err(storage)?;
            id.map(|id| load(db, id))
                .transpose()
                .map(|source| source.filter(|s| s.input.pull_through()))
        })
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
                &format!(
                    "SELECT s.base_url, e.path, json_extract(s.declaration,'$.config.format')='oci'
                 FROM entries e JOIN sources s ON s.repo = e.repo
                 WHERE {PROXY_SOURCE}
                  AND e.sha256 = ?1 AND e.size = ?2
                 ORDER BY (e.until IS NULL) DESC, (e.path = ?3) DESC,
                          e.version DESC, e.repo, e.path LIMIT 1"
                ),
                params![entry.sha256, entry.size, entry.path],
                |r| Ok((r.get(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?)),
            )
            .optional()
            .map_err(storage)
            .map(|row| {
                row.and_then(|(url, path, oci)| {
                    if !oci {
                        return Some((url, path));
                    }
                    let (name, hash) = path.strip_prefix("oci/")?.split_once("/@/blobs/")?;
                    Some((url, format!("{name}/blobs/sha256:{hash}")))
                })
            })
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

    fn source_files(&self, name: &str, version: u64) -> Result<Vec<Entry>> {
        self.read_transaction(|db| {
            if self.worker && !matches!(self.actor, Actor::Development) {
                return Err(Error::Forbidden);
            }
            if !self.worker {
                access::require_admin(db, &self.actor)?;
            }
            let head = Head::lookup(db, name)?;
            let input = load(db, head.id)?.input;
            if input.mode != "mirror" && !input.pull_through() {
                return Err(Error::Forbidden);
            }
            if version != head.number {
                return Err(Error::Conflict(head.number));
            }
            db.prepare_cached(
                "SELECT path,sha256,size FROM entries
                WHERE repo=?1 AND until IS NULL AND sha256 IS NOT NULL ORDER BY path",
            )
            .map_err(storage)?
            .query_map([head.id], |row| {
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
        self.refresh(|db, requester| {
            commit_sync(
                db,
                requester,
                input,
                release,
                files,
                entries,
                (manifest, bytes),
            )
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
            let version = source.resolve(db, Some(input.version))?;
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
                "INSERT INTO fork_origins(repo,source,source_version,apt_release)
                 VALUES (?1,?2,?3,(
                    SELECT id FROM releases WHERE repo=?2 AND source_version=?3
                      AND json_extract(config,'$.format')='deb' ORDER BY id DESC LIMIT 1
                 ))",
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
    Ok(Head {
        id,
        number: 0,
        latest: 0,
    })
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
pub(super) fn describe(
    input: &SourceInput,
    release: &Distribution,
    files: &[Entry],
    entries: &[Entry],
) -> Result<([u8; 32], u64)> {
    input.validate_files_mode()?;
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
    // Reuse one serialization buffer for both inventories. The manifest
    // remains byte-for-byte compatible with earlier catalog versions.
    let mut encoded = Vec::new();
    for (is_index, section) in [(false, files), (true, entries)] {
        // The retained public certificate is not an upstream object. The
        // fingerprint is already in the hash. Adding offline verification
        // to an existing source must not create a spurious new version.
        let mut sorted: Vec<_> = section
            .iter()
            .filter(|e| !(is_index && e.path.is_empty() && input.config.format == "deb"))
            .collect();
        sorted.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let mut previous = None;
        hash.update((sorted.len() as u64).to_le_bytes());
        for item in sorted {
            if !valid_path(&item.path) || previous == Some(&item.path) {
                return Err(Error::Invalid("invalid or duplicate source path".into()));
            }
            previous = Some(&item.path);
            encoded.clear();
            serde_json::to_writer(&mut encoded, item).map_err(storage)?;
            hash.update(&encoded);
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

pub(super) fn commit_sync(
    db: &Connection,
    requester: &str,
    input: &SourceInput,
    release: &Distribution,
    files: &[Entry],
    entries: &[Entry],
    (manifest, bytes): ([u8; 32], u64),
) -> Result<Source> {
    let base = input.config.version;
    let mut declaration = input.clone();
    declaration.config.version = 0;

    let head = destination(db, &declaration, base)?;
    let repo = head.id;
    if base > 0 && input.pull_through() && !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM releases WHERE repo=?1 AND active=1 AND source_version=?2)",
        params![repo, base],
        |row| row.get::<_, bool>(0),
    ).map_err(storage)? {
        return Err(Error::Conflict(head.number));
    }
    let captured;
    let (files, manifest, bytes) = if input.mode == "proxy"
        && (input.files_mode == "on-demand"
            || input.config.format == "cran"
            || pkgpod_model::registry_proxy(&input.config.format))
    {
        captured = crate::registry_cache::checkpoint(db, repo)?;
        let (digest, size) = describe(input, release, &captured, entries)?;
        (captured.as_slice(), digest, size)
    } else {
        (files, manifest, bytes)
    };
    let changed = db
        .execute(
            "UPDATE sources SET manifest = ?2, files = ?3, bytes = ?4
                 WHERE repo = ?1 AND (?5 = 0 OR manifest <> ?2)",
            params![repo, manifest.as_slice(), files.len() as u64, bytes, base],
        )
        .map_err(storage)?;
    if changed != 0 {
        let keys = distribution::validate(&release.config, entries)?;
        let mut stage = db
            .prepare_cached("INSERT INTO pending(path, sha256, size) VALUES (?1, ?2, ?3)")
            .map_err(storage)?;
        for file in files {
            stage
                .execute(params![file.path, file.sha256, file.size])
                .map_err(storage)?;
        }
        publish::replace(db, head, "sync", &manifest, requester)?;
        distribution::store(db, repo, release, entries, &keys)?;
    }
    db.execute(
        "UPDATE sources SET checked_at = max(checked_at, ?2), last_error = '' WHERE repo = ?1",
        params![repo, release.created_at],
    )
    .map_err(storage)?;
    load(db, repo)
}
