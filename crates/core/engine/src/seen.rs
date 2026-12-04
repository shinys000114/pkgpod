// SPDX-License-Identifier: AGPL-3.0-only

//! Where and when each blob appeared: every path of a repository's
//! served trees that held it, from the version that first held it there
//! (the `seen` table). Rows are written as versions are committed, and
//! kept when the path, the version or the blob goes: they answer which
//! repositories had a file and since when (the blob API), and which
//! blob a kept version's path named (its by-hash names).

use pkgpod_base::Digest;
use rusqlite::{Transaction, params};
use serde::Serialize;

use crate::format::RepoInfo;
use crate::tree::{Change, Entry};
use crate::{Engine, Result, Version};

/// A path of a repository's served trees that held a blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Seen {
    pub repo: String,
    pub path: String,
    /// The number of the version that first held it there.
    pub version: i64,
    /// When that version was made.
    pub added: i64,
}

/// Records the blobs `changes` (of a served tree, to version `seq` of
/// repository `repo`, made at `added`) put at their paths, where a path
/// had not held the blob before.
pub(crate) fn record(
    tx: &Transaction,
    repo: i64,
    seq: i64,
    added: i64,
    changes: &[Change],
) -> rusqlite::Result<()> {
    let mut put = tx.prepare_cached(
        "INSERT OR IGNORE INTO seen (repo, path, sha256, version, added)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for c in changes {
        if let Some(Entry::Blob { sha256, .. }) = &c.new {
            put.execute(params![repo, c.path, sha256, seq, added])?;
        }
    }
    Ok(())
}

impl Engine {
    /// Every path of every repository that held blob `sha256`, the
    /// earliest first.
    pub fn seen(&self, sha256: &Digest) -> Result<Vec<Seen>> {
        Ok(self.db().read(|c| {
            let mut st = c.prepare(
                "SELECT r.name, s.path, s.version, s.added FROM seen s
                 JOIN repos r ON r.id = s.repo
                 WHERE s.sha256 = ?1 ORDER BY s.added, r.name, s.path",
            )?;
            st.query_map([sha256], |r| {
                Ok(Seen {
                    repo: r.get(0)?,
                    path: r.get(1)?,
                    version: r.get(2)?,
                    added: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?)
    }

    /// The versions of repository `r` kept now whose served tree holds
    /// blob `sha256` at `path`, newest first.
    pub fn holding(&self, r: &RepoInfo, path: &str, sha256: &Digest) -> Result<Vec<Version>> {
        let mut out = Vec::new();
        for v in self.versions_where(r.id, "?2 = ?2", 0)? {
            if let Some(Entry::Blob { sha256: d, .. }) =
                self.objects().resolve(&v.served(), path)?
                && d == *sha256
            {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// The file at `path` in a version of repository `r` before version
    /// `seq` that is kept now (not a detached one): looked for through
    /// the record, in the [`HELD_WALK`] kept versions from the first
    /// that held a file there on (an index's by-hash name is held from
    /// that one until the index changes). None at once where no version
    /// before held a file there, as for most paths asked; none where
    /// retention took every one that did, as the record outlives them,
    /// or where none of those it looks in holds it: an anonymous request
    /// costs that many reads at most, however many versions are kept.
    pub fn held_before(&self, r: &RepoInfo, path: &str, seq: i64) -> Result<Option<Entry>> {
        let served: Vec<Digest> = self.db().read(|c| {
            let first: Option<i64> = c.query_row(
                "SELECT min(version) FROM seen WHERE repo = ?1 AND path = ?2 AND version < ?3",
                params![r.id, path, seq],
                |x| x.get(0),
            )?;
            let Some(first) = first else {
                return Ok::<_, rusqlite::Error>(Vec::new());
            };
            let mut st = c.prepare_cached(
                "SELECT root, view FROM versions
                 WHERE repo = ?1 AND seq >= ?2 AND seq < ?3 AND NOT detached
                 ORDER BY seq LIMIT ?4",
            )?;
            st.query_map(params![r.id, first, seq, HELD_WALK], |x| {
                match x.get::<_, Option<Digest>>(1)? {
                    Some(view) => Ok(view),
                    None => x.get(0),
                }
            })?
            .collect()
        })?;
        for root in served {
            if let Some(e @ Entry::Blob { .. }) = self.objects().resolve(&root, path)? {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }
}

/// How many kept versions [`Engine::held_before`] looks in at most.
pub const HELD_WALK: i64 = 50;
