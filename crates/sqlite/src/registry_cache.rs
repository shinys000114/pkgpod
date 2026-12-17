// SPDX-License-Identifier: AGPL-3.0-only
//! Mutable read-through cache. A sync checkpoints it into the versioned
//! catalog, without making ordinary package reads create repository versions.
use crate::{Database, storage};
use pkgpod_model::{Entry, Error, Result, SourceInput};
use rusqlite::{Connection, OptionalExtension, params};

pub struct RegistryMount {
    pub id: i64,
    pub input: SourceInput,
}
pub struct CachedPackage {
    pub file: Entry,
    pub fresh: bool,
}

pub(super) fn maven_proxy(db: &Connection, name: &str) -> Result<RegistryMount> {
    let (id, raw): (i64, String) = db
        .query_row(
            "SELECT r.id,s.declaration FROM repositories r
         JOIN sources s ON s.repo=r.id AND s.mode='proxy'
         JOIN releases d ON d.repo=r.id AND d.active=1
         WHERE r.name=?1 AND r.approval_required=0 AND r.is_group=0
           AND json_extract(d.config,'$.format')='maven'",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let input: SourceInput = serde_json::from_str(&raw).map_err(storage)?;
    if input.config.format != "maven" || input.mode != "proxy" {
        return Err(Error::Invalid("Expected a Maven proxy".into()));
    }
    Ok(RegistryMount { id, input })
}

/// An early budget check before streaming large Files, repeated under the
/// write transaction because another path can be filled concurrently.
fn remaining(db: &Connection, repo: i64, path: &str) -> Result<u64> {
    let (count, bytes): (i64, u64) = db
        .query_row(
            "SELECT count(*),coalesce(sum(size),0) FROM registry_cache
         WHERE repo=?1 AND path<>?2",
            params![repo, path],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(storage)?;
    if count >= 10000 {
        return Err(cache_full());
    }
    Ok((16u64 << 30).saturating_sub(bytes))
}

fn cache_full() -> Error {
    Error::Invalid("Registry cache limit reached (10,000 paths or 16 GiB)".into())
}

impl Database {
    pub fn files_cache_budget(&self, repo: i64, path: &str) -> Result<u64> {
        self.read(|db| remaining(db, repo, path))
    }

    pub fn remove_stale_file(&self, repo: i64, path: &str) -> Result<()> {
        self.write(|db| {
            db.execute(
                "DELETE FROM registry_cache WHERE repo=?1 AND path=?2 AND mutable=1 AND fresh=0",
                params![repo, path],
            )
            .map_err(storage)?;
            Ok(())
        })
    }

    pub fn registry_mount(&self, host: &str, path: &str) -> Result<Option<RegistryMount>> {
        self.read(|db| {
            // A deeper hosted mount also shadows a root proxy on misses.
            let row = db
                .query_row(
                    "SELECT d.repo, s.declaration, d.prefix,
                        CASE WHEN json_extract(d.config,'$.format')='maven'
                        THEN json_extract(g.manifest,'$.preview.input.live_proxy') END
                 FROM releases d
                 LEFT JOIN group_versions g ON g.repo=d.repo AND g.generation=d.generation
                 LEFT JOIN sources s ON s.repo=d.repo AND s.mode='proxy'
                 WHERE d.active=1 AND d.host=?1 AND
                  (d.prefix='' OR substr(?2,1,length(d.prefix)+1)=d.prefix||'/')
                 ORDER BY length(d.prefix) DESC LIMIT 1",
                    params![host, path],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, Option<String>>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(storage)?;
            let Some((id, raw, prefix, live)) = row else {
                return Ok(None);
            };
            if let Some(live) = live {
                let mut proxy = maven_proxy(db, &live)?;
                // Strip the group's mount prefix, but fill the backing
                // proxy's cache using its original registry-relative path.
                proxy.input.config.prefix = prefix;
                return Ok(Some(proxy));
            }
            let Some(raw) = raw else { return Ok(None) };
            let input: SourceInput = serde_json::from_str(&raw).map_err(storage)?;
            Ok(
                ((input.config.format == "files" && input.files_mode == "on-demand")
                    || input.config.format == "cran"
                    || pkgpod_model::registry_proxy(&input.config.format))
                .then_some(RegistryMount { id, input }),
            )
        })
    }

    pub fn cached_package(&self, repo: i64, path: &str) -> Result<Option<CachedPackage>> {
        self.read(|db| {
            db.query_row(
                "SELECT sha256,size,fresh FROM registry_cache WHERE repo=?1 AND path=?2",
                params![repo, path],
                |row| {
                    Ok(CachedPackage {
                        file: Entry {
                            path: path.to_owned(),
                            sha256: row.get(0)?,
                            size: row.get(1)?,
                        },
                        fresh: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(storage)
        })
    }

    pub fn cache_package(&self, repo: i64, file: &Entry, mutable: bool) -> Result<()> {
        self.cache_packages(repo, std::slice::from_ref(file), mutable)
    }

    /// Publish every related artifact in one transaction, so a concurrent
    /// checkpoint never captures a provider without its signed checksums.
    pub fn cache_packages(&self, repo: i64, files: &[Entry], mutable: bool) -> Result<()> {
        self.write(|db| {
            for file in files {
                if file.size > remaining(db, repo, &file.path)? {
                    return Err(cache_full());
                }
                let changed = db.execute(
                    "INSERT INTO registry_cache(repo,path,sha256,size,mutable,fresh)
                     VALUES(?1,?2,?3,?4,?5,1)
                     ON CONFLICT(repo,path) DO UPDATE SET sha256=excluded.sha256,size=excluded.size,fresh=1
                     WHERE registry_cache.mutable=1 OR registry_cache.sha256=excluded.sha256",
                    params![repo, file.path, file.sha256, file.size, mutable],
                ).map_err(storage)?;
                if changed != 1 {
                    return Err(Error::Reused);
                }
            }
            Ok(())
        })
    }
}

pub(super) fn checkpoint(db: &Connection, id: i64) -> Result<Vec<Entry>> {
    let mut stmt = db
        .prepare("SELECT path,sha256,size FROM registry_cache WHERE repo=?1 ORDER BY path")
        .map_err(storage)?;
    let files = stmt
        .query_map([id], |r| {
            Ok(Entry {
                path: r.get(0)?,
                sha256: r.get(1)?,
                size: r.get(2)?,
            })
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<_>>()
        .map_err(storage)?;
    db.execute(
        "UPDATE registry_cache SET fresh=0 WHERE repo=?1 AND mutable=1 AND fresh=1",
        [id],
    )
    .map_err(storage)?;
    Ok(files)
}
