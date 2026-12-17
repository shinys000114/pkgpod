// SPDX-License-Identifier: AGPL-3.0-only
//! Clients may still be downloading from an index read just before a switch.
//! Retain only content-addressed indexes and unambiguous package bodies.
use pkgpod_model::{DistributionInput, Entry, Error, Result};
use rusqlite::{Connection, OptionalExtension, params};

use crate::storage;

pub(super) fn retire(db: &Connection, repo: i64, next: &DistributionInput) -> Result<()> {
    // A namespace change ends every prior grace period, even if the operator
    // later switches back. Same-namespace switches never renew an old timer.
    let continued = db
        .query_row(
            "UPDATE releases SET active = 0, retain_until = CASE
             WHEN host = ?2 AND prefix = ?3 AND ?4 IN ('deb','rpm')
                  AND json_extract(config, '$.format') = ?4 THEN unixepoch() + 86400
         END WHERE repo = ?1 AND active = 1 RETURNING retain_until IS NOT NULL",
            params![repo, next.host, next.prefix, next.format],
            |row| row.get::<_, bool>(0),
        )
        .optional()
        .map_err(storage)?;
    if continued == Some(false) {
        db.execute(
            "UPDATE releases SET retain_until = NULL WHERE repo = ?1 AND retain_until IS NOT NULL",
            [repo],
        )
        .map_err(storage)?;
    }
    Ok(())
}

fn eligible(format: &str, relative: &str, sha256: &str, raw: bool) -> bool {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    match format {
        "deb" if relative.starts_with("dists/") => relative
            .rsplit_once("/by-hash/SHA256/")
            .is_some_and(|(_, digest)| digest == sha256),
        "rpm" if relative.starts_with("repodata/") => relative["repodata/".len()..]
            .split_once('-')
            .is_some_and(|(digest, name)| {
                digest == sha256 && !name.is_empty() && !name.contains('/')
            }),
        "deb" => raw && (relative.ends_with(".deb") || relative.starts_with("pool/")),
        "rpm" => raw && relative.ends_with(".rpm"),
        _ => false,
    }
}

/// Called only on an active miss, in the same snapshot as the initial lookup.
/// Resolve raw package membership at the pinned version, never at today's head.
pub(super) fn lookup(db: &Connection, host: &str, path: &str) -> Result<Entry> {
    let mut stmt = db
        .prepare_cached(
            "SELECT f.sha256, f.size, d.prefix, json_extract(d.config, '$.format'),
                EXISTS (SELECT 1 FROM entries e
                        WHERE e.repo = d.repo
                          AND e.path = CASE WHEN d.prefix = '' THEN f.path
                                            ELSE substr(f.path, length(d.prefix) + 2) END
                          AND e.version <= d.source_version
                          AND (e.until IS NULL OR e.until > d.source_version)
                          AND e.sha256 = f.sha256 AND e.size = f.size)
         FROM releases d JOIN release_files f ON f.release = d.id
         JOIN releases a ON a.repo = d.repo AND a.active = 1
                        AND a.host = d.host AND a.prefix = d.prefix
                        AND json_extract(a.config, '$.format') = json_extract(d.config, '$.format')
         WHERE d.host = ?1 AND f.path = ?2 AND d.active = 0 AND d.retain_until > unixepoch()",
        )
        .map_err(storage)?;
    let candidates = stmt
        .query_map(params![host, path], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, bool>(4)?,
            ))
        })
        .map_err(storage)?;
    let mut selected = None;
    for candidate in candidates {
        let (sha256, size, prefix, format, raw) = candidate.map_err(storage)?;
        let relative = if prefix.is_empty() {
            path
        } else if let Some(relative) = path.strip_prefix(&prefix).and_then(|p| p.strip_prefix('/'))
        {
            relative
        } else {
            continue;
        };
        if !eligible(&format, relative, &sha256, raw) {
            continue;
        }
        let file = Entry {
            path: path.into(),
            sha256,
            size,
        };
        if selected.as_ref().is_some_and(|other| other != &file) {
            return Err(Error::NotFound);
        }
        selected = Some(file);
    }
    selected.ok_or(Error::NotFound)
}
